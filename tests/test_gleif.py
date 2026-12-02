"""Tests for GLEIF Global LEI client, ISO 17442 validation, and investigate LEI pivots (#23)."""
from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

from proviso.cli import EXIT_USAGE, main
from proviso.core import conformance, extract, investigate, limits, registry
from proviso.core.http import use_transport
from proviso.core.results import AccessBlocker, Blocker, Hit, VerifiedAbsence
from proviso.core.store import Store
from proviso.sources import gleif


SUB_LEI = "549300PROBESUB000139"
DIR_LEI = "549300PROBEDIR000153"
ULT_LEI = "549300PROBEULT000187"
REAL_LEI_1 = "5493001KJTIIGC8Y1R12"
REAL_LEI_2 = "HWUPKR0MPOU8FGXBT394"


class _SpyTransport:
    def __init__(self, responder):
        self.responder = responder
        self.calls: list[dict] = []

    def get(self, url: str, *, source: str, query: str = "", headers=None, **kw):
        self.calls.append({"url": url, "source": source, "query": query, "headers": headers})
        return self.responder(url, source=source, query=query)

    def post_json(self, url: str, payload: dict, *, source: str, query: str = "", **kw):
        raise AssertionError("gleif should not issue POST requests")

    def download_file(self, url: str, dest, *, source: str, query: str, **kw):
        raise AssertionError("gleif should not download bulk files")


def _lei_record(
    lei: str,
    name: str,
    *,
    jurisdiction: str = "US-DE",
    category: str = "GENERAL",
    status: str = "ACTIVE",
    reg_status: str = "ISSUED",
    registered_as: str | None = "1234567",
    reg_auth: str | None = "RA000602",
    relationships: dict | None = None,
) -> dict:
    return {
        "id": lei,
        "attributes": {
            "lei": lei,
            "entity": {
                "legalName": {"name": name},
                "otherNames": [{"name": f"{name} Holdings"}],
                "jurisdiction": jurisdiction,
                "category": category,
                "status": status,
                "registeredAs": registered_as,
                "registeredAt": {"id": reg_auth} if reg_auth else {},
                "legalAddress": {
                    "addressLines": ["100 Main St"],
                    "city": "Nashville",
                    "region": "US-TN",
                    "postalCode": "37215",
                    "country": "US",
                },
                "headquartersAddress": {
                    "addressLines": ["200 HQ Blvd"],
                    "city": "Brentwood",
                    "region": "US-TN",
                    "postalCode": "37027",
                    "country": "US",
                },
            },
            "registration": {"status": reg_status},
            "bic": ["PROBEUS1"],
        },
        "relationships": relationships or {},
    }


def test_is_valid_lei_and_extract_identifiers():
    assert extract.is_valid_lei(REAL_LEI_1) is True
    assert extract.is_valid_lei(REAL_LEI_2.lower()) is True
    assert extract.is_valid_lei(SUB_LEI) is True

    # Single character typo fails Mod-97 checksum
    corrupted = REAL_LEI_1[:-1] + ("3" if REAL_LEI_1[-1] != "3" else "4")
    assert extract.is_valid_lei(corrupted) is False
    # Wrong length / non-checksummed 20-char hex fails
    assert extract.is_valid_lei("5493001KJTIIGC8Y1R1") is False
    assert extract.is_valid_lei("ABCDEF01234567890000") is False
    assert extract.is_valid_lei("") is False

    sample_text = (
        f"Issuer LEI: {REAL_LEI_1}. Invalid 20-char token: 549300PROBESUB000199. "
        f"Also seen: {DIR_LEI} and random words WITHOUTDIGITS00000000."
    )
    ids = extract.identifiers(sample_text, is_html=False)
    assert ids["lei"] == sorted([REAL_LEI_1, DIR_LEI])


def test_bad_lei_fails_fast_with_zero_http_and_ledger_calls(tmp_path):
    spy = _SpyTransport(lambda url, **kw: ("{}", None))

    class _CountingLimiter:
        def __init__(self):
            self.reserved = 0

        def reserve(self, source, **kw):
            self.reserved += 1
            return True, 0.0, ""

        def note_outcome(self, *a, **kw):
            pass

    lim = _CountingLimiter()
    with Store(tmp_path / "store.db") as st, use_transport(spy):
        out_h = gleif.hierarchy("BAD-LEI-123", store=st, limiter=lim)
        out_c = gleif.children("5493001KJTIIGC8Y1R99", store=st, limiter=lim)

    for out in (out_h, out_c):
        assert isinstance(out, AccessBlocker)
        assert out.mechanism == Blocker.WRONG_ID_TYPE
    assert spy.calls == []
    assert lim.reserved == 0


def test_search_query_modes_country_and_collision_caveat(tmp_path):
    def _resp(url: str, **kw):
        qs = parse_qs(urlsplit(url).query)
        if qs.get("filter[entity.legalName]") == ["CORECIVIC, INC."]:
            return json.dumps({
                "meta": {"pagination": {"total": 1}},
                "data": [_lei_record(REAL_LEI_1, "CORECIVIC, INC.")],
            }), None
        return json.dumps({
            "meta": {"pagination": {"total": 2}},
            "data": [
                _lei_record(SUB_LEI, "CoreCivic LLC"),
                _lei_record(DIR_LEI, "CoreCivic Trust", category="FUND"),
            ],
        }), None

    spy = _SpyTransport(_resp)
    with Store(tmp_path / "store.db") as st, use_transport(spy):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False

        # Unquoted sweep -> filter[fulltext], exact_match_supported=False, multi-LEI entity_caveat
        out_ft = gleif.search("CoreCivic", country="us", store=st, limiter=lim, use_cache=False)
        assert isinstance(out_ft, Hit)
        assert len(out_ft.results) == 2
        assert out_ft.probes[0].exact_match_supported is False
        qs_ft = parse_qs(urlsplit(spy.calls[0]["url"]).query)
        assert qs_ft["filter[fulltext]"] == ["CoreCivic"]
        assert qs_ft["filter[entity.legalAddress.country]"] == ["US"]
        assert spy.calls[0]["headers"] == {"Accept": "application/vnd.api+json"}
        assert "MATCHED 2 DISTINCT LEI RECORDS" in out_ft.results[0].meta["entity_caveat"]

        # Exact legalName & BIC/ISIN
        out_ex = gleif.search('"CORECIVIC, INC."', store=st, limiter=lim, use_cache=False)
        assert isinstance(out_ex, Hit)
        assert out_ex.probes[0].exact_match_supported is True
        qs_ex = parse_qs(urlsplit(spy.calls[1]["url"]).query)
        assert qs_ex["filter[entity.legalName]"] == ["CORECIVIC, INC."]
        assert out_ex.results[0].meta.get("entity_caveat") is None

        out_bic = gleif.search(bic="probeus1", store=st, limiter=lim, use_cache=False)
        assert isinstance(out_bic, Hit)
        assert out_bic.probes[0].exact_match_supported is True
        qs_bic = parse_qs(urlsplit(spy.calls[2]["url"]).query)
        assert qs_bic["filter[bic]"] == ["PROBEUS1"]

        out_isin = gleif.search(isin="us21871n1019", store=st, limiter=lim, use_cache=False)
        assert isinstance(out_isin, Hit)
        assert out_isin.probes[0].exact_match_supported is True
        qs_isin = parse_qs(urlsplit(spy.calls[3]["url"]).query)
        assert qs_isin["filter[isin]"] == ["US21871N1019"]


def test_malformed_json_api_errors_and_page_past_end_never_certify_absence(tmp_path):
    responses = [
        json.dumps({"errors": [{"status": "400", "title": "Invalid filter"}]}),
        "{}",
        json.dumps({"data": [], "meta": {"pagination": {"total": 5}}}),
    ]
    idx = {"i": 0}

    def _resp(url: str, **kw):
        body = responses[idx["i"]]
        idx["i"] += 1
        return body, None

    with Store(tmp_path / "store.db") as st, use_transport(_SpyTransport(_resp)):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        for _ in range(3):
            out = gleif.search("Probe Corp", store=st, limiter=lim, use_cache=False)
            assert isinstance(out, AccessBlocker)
            assert not isinstance(out, VerifiedAbsence)


def test_hierarchy_resolution_parents_exceptions_and_partial_rate_limit(tmp_path):
    # (a) Subsidiary with both direct-parent and ultimate-parent
    def _resp_parents(url: str, **kw):
        if url.endswith("/direct-parent"):
            return json.dumps({"data": _lei_record(DIR_LEI, "Direct Parent Corp")}), None
        if url.endswith("/ultimate-parent"):
            return json.dumps({"data": _lei_record(ULT_LEI, "Ultimate Holdings Inc")}), None
        return json.dumps({
            "data": _lei_record(
                SUB_LEI,
                "Subsidiary Operating LLC",
                relationships={
                    "direct-parent": {"links": {"related": f"{gleif.API}/lei-records/{SUB_LEI}/direct-parent"}},
                    "ultimate-parent": {"links": {"related": f"{gleif.API}/lei-records/{SUB_LEI}/ultimate-parent"}},
                },
            )
        }), None

    with Store(tmp_path / "s1.db") as st, use_transport(_SpyTransport(_resp_parents)):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        out = gleif.hierarchy(SUB_LEI, store=st, limiter=lim, use_cache=False)
        assert isinstance(out, Hit)
        meta = out.results[0].meta
        assert meta["hierarchy_resolved"] is True
        assert meta["direct_parent"]["lei"] == DIR_LEI
        assert meta["direct_parent"]["legal_name"] == "Direct Parent Corp"
        assert meta["ultimate_parent"]["lei"] == ULT_LEI
        assert meta["ultimate_parent"]["legal_name"] == "Ultimate Holdings Inc"
        stored = st.get_record(f"gleif:{SUB_LEI}")
        assert stored["payload"]["ultimate_parent"]["lei"] == ULT_LEI

    # (b) Reporting exceptions (NATURAL_PERSONS / NO_KNOWN_PERSON)
    def _resp_exceptions(url: str, **kw):
        if url.endswith("/direct-parent-reporting-exception"):
            return json.dumps({"data": {"attributes": {"reason": "NATURAL_PERSONS"}}}), None
        if url.endswith("/ultimate-parent-reporting-exception"):
            return json.dumps({"data": [{"attributes": {"reason": "NO_KNOWN_PERSON"}}]}), None
        return json.dumps({
            "data": _lei_record(
                REAL_LEI_1,
                "Top Public Co",
                relationships={
                    "direct-parent-reporting-exception": {
                        "links": {"related": f"{gleif.API}/lei-records/{REAL_LEI_1}/direct-parent-reporting-exception"}
                    },
                    "ultimate-parent-reporting-exception": {
                        "links": {"related": f"{gleif.API}/lei-records/{REAL_LEI_1}/ultimate-parent-reporting-exception"}
                    },
                },
            )
        }), None

    with Store(tmp_path / "s2.db") as st, use_transport(_SpyTransport(_resp_exceptions)):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        out_exc = gleif.hierarchy(REAL_LEI_1, store=st, limiter=lim, use_cache=False)
        assert isinstance(out_exc, Hit)
        m2 = out_exc.results[0].meta
        assert m2["direct_parent"] == {"exception": "NATURAL_PERSONS"}
        assert m2["ultimate_parent"] == {"exception": "NO_KNOWN_PERSON"}
        assert "hierarchy_incomplete" not in m2

    # (c) Rate-limited parent sub-call preserves base Hit and marks hierarchy_incomplete
    class _OneShotLimiter:
        def __init__(self):
            self.n = 0

        def reserve(self, source, **kw):
            self.n += 1
            if self.n == 1:
                return True, 0.0, ""
            return False, 15.0, "budget exhausted"

        def note_outcome(self, *a, **kw):
            pass

    with Store(tmp_path / "s3.db") as st, use_transport(_SpyTransport(_resp_parents)):
        out_partial = gleif.hierarchy(SUB_LEI, store=st, limiter=_OneShotLimiter(), use_cache=False)
        assert isinstance(out_partial, Hit)
        assert out_partial.results[0].meta["lei"] == SUB_LEI
        assert "rate-limited" in out_partial.results[0].meta["hierarchy_incomplete"]


def test_children_and_cli_preflight(tmp_path, monkeypatch, capsys):
    spy = _SpyTransport(lambda url, **kw: (
        json.dumps({"meta": {"pagination": {"total": 1}}, "data": [_lei_record(SUB_LEI, "Child OpCo")]}),
        None,
    ))
    with Store(tmp_path / "s.db") as st, use_transport(spy):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        out = gleif.children(ULT_LEI, ultimate=True, store=st, limiter=lim, use_cache=False)
        assert isinstance(out, Hit)
        assert f"/lei-records/{ULT_LEI}/ultimate-children" in spy.calls[0]["url"]

    monkeypatch.setenv("PROVISO_STORE_PATH", str(tmp_path / "cli_store.db"))
    assert main(["gleif"]) == EXIT_USAGE
    assert "gleif needs a query" in capsys.readouterr().err
    assert not (tmp_path / "cli_store.db").exists()


def test_investigate_lei_pivot_and_conformance(tmp_path):
    seen_urls: list[str] = []

    def _resp(url: str, **kw):
        seen_urls.append(url)
        if url.endswith(f"/lei-records/{SUB_LEI}"):
            return json.dumps({
                "data": _lei_record(
                    SUB_LEI,
                    "Probe Sub Inc",
                    relationships={
                        "direct-parent": {"links": {"related": f"{gleif.API}/lei-records/{SUB_LEI}/direct-parent"}},
                    },
                )
            }), None
        if url.endswith("/direct-parent"):
            return json.dumps({"data": _lei_record(DIR_LEI, "Probe Parent Corp")}), None
        return json.dumps({
            "meta": {"pagination": {"total": 1}},
            "data": [_lei_record(SUB_LEI, "Probe Sub Inc")],
        }), None

    with Store(tmp_path / "inv.db") as st, use_transport(_SpyTransport(_resp)):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        rep = investigate.run_investigation(
            "Probe Sub",
            sources=["gleif"],
            store=st,
            limiter=lim,
            use_cache=False,
        )
    assert SUB_LEI in rep["pivots"]["lei"]
    assert f"gleif:hierarchy:{SUB_LEI}" in rep["pivot_outcomes"]
    piv_out = rep["pivot_outcomes"][f"gleif:hierarchy:{SUB_LEI}"]
    assert piv_out["results"][0]["meta"]["direct_parent"]["lei"] == DIR_LEI
    # Unquoted sweep in investigate used filter[fulltext]
    assert "filter%5Bfulltext%5D=Probe+Sub" in seen_urls[0] or "filter[fulltext]=Probe+Sub" in seen_urls[0]

    # Direct LEI primary query does not trigger duplicate gleif:hierarchy:<LEI> pivot
    with Store(tmp_path / "inv2.db") as st2, use_transport(_SpyTransport(_resp)):
        lim2 = limits.Limiter(st2)
        lim2.wait_for_spacing = False
        rep2 = investigate.run_investigation(
            SUB_LEI,
            sources=["gleif"],
            store=st2,
            limiter=lim2,
            use_cache=False,
        )
    assert f"gleif:hierarchy:{SUB_LEI}" not in rep2["pivot_outcomes"]
    assert "gleif" in investigate.DEFAULT_SOURCES
    assert "gleif" in registry.SOURCE_PACKS

    chk = conformance.check_source("gleif")
    assert chk["passed"] is True, chk["errors"]
    assert chk["entry_points"] == ["gleif.search", "gleif.hierarchy"]


def test_hierarchy_refuses_non_gleif_relationship_host(tmp_path):
    class _EvilRelTransport:
        def get(self, url, **kw):
            return json.dumps({
                "data": _lei_record(
                    SUB_LEI,
                    "Probe Sub Inc",
                    relationships={
                        "direct-parent": {"links": {"related": "https://evil.example/leak"}},
                    },
                )
            }), None

        def post_json(self, url, payload, **kw):
            return "{}", None

        def download_file(self, url, dest, **kw):
            return dest, None

    with Store(tmp_path / "evilrel.db") as st, use_transport(_EvilRelTransport()):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        out = gleif.hierarchy(SUB_LEI, store=st, limiter=lim, use_cache=False)
    assert isinstance(out, Hit)
    assert out.results[0].meta["direct_parent"] is None
    assert "refused non-GLEIF relationship host" in str(out.results[0].meta.get("hierarchy_incomplete", ""))
