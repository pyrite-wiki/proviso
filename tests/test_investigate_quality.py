"""Tests for issue #53: investigate scope (`not_queried`), match quality, pivot gating, and failure isolation."""
from __future__ import annotations

import json

import pytest

from proviso import mcp_server
from proviso.core import investigate
from proviso.core.env import RequestCancelled
from proviso.core.limits import Limiter
from proviso.core.results import (
    Blocker,
    Coverage,
    Hit,
    Probe,
    Result,
    verified_absence,
)
from proviso.core.store import Store


def _kit(tmp_path, name: str = "inv_q.db"):
    s = Store(tmp_path / name)
    L = Limiter(s)
    L.wait_for_spacing = False
    return s, L


def _hit(source: str, query: str, results: list[Result]) -> Hit:
    return Hit(
        query=query,
        coverage=Coverage(queried=[source], responsive=[source], indexes=[source]),
        results=results,
        probes=[Probe(source=source, query=query, result_count=len(results), exact_match_supported=True)],
    )


def _absence(source: str, query: str) -> object:
    return verified_absence(
        query,
        Coverage(queried=[source], responsive=[source], indexes=[source]),
        f"{source} ({query})",
        probes=[Probe(source=source, query=query, result_count=0, exact_match_supported=True)],
    )


@pytest.mark.parametrize("max_workers", [1, 4])
def test_failure_isolation_source_exception_becomes_blocker(tmp_path, monkeypatch, max_workers):
    """One source raising KeyError becomes an AccessBlocker(exception) while the rest of the sweep completes."""
    def _stub(source_name, query, **kw):
        if source_name == "samgov":
            raise KeyError("missing_field")
        if source_name == "usaspending":
            return _hit(
                "usaspending",
                query,
                [Result(url="https://usaspending.gov/1", title="GEO Group, Inc. — Award 1", source="usaspending")],
            )
        return _absence(source_name, query)

    monkeypatch.setattr(investigate, "run_single_source", _stub)

    with Store(tmp_path / f"fail_{max_workers}.db") as st:
        lim = Limiter(st)
        lim.wait_for_spacing = False
        rep = investigate.run_investigation(
            "GEO Group",
            sources=["usaspending", "samgov", "gleif"],
            store=st,
            limiter=lim,
            use_cache=False,
            max_workers=max_workers,
        )

    assert rep["sources_queried"] == ["usaspending", "samgov", "gleif"]
    assert rep["outcomes"]["usaspending"]["outcome"] == "Hit"
    assert rep["outcomes"]["gleif"]["outcome"] == "VerifiedAbsence"

    sam = rep["outcomes"]["samgov"]
    assert sam["outcome"] == "AccessBlocker"
    assert sam["mechanism"] == Blocker.SERVER_ERROR.value
    assert sam["coverage"]["queried"] == ["samgov"]
    assert sam["coverage"]["errored"] == {"samgov": "exception"}
    assert "KeyError" in sam["detail"]
    assert "source failed inside investigate; NOT an absence" in sam["detail"]

    assert "samgov" in rep["summary"]["incomplete_sources"]
    assert rep["summary"]["is_complete"] is False
    assert rep["outcome"] == "Hit"


@pytest.mark.parametrize("max_workers", [1, 4])
def test_request_cancelled_still_propagates(tmp_path, monkeypatch, max_workers):
    """RequestCancelled must never be swallowed into an AccessBlocker."""
    def _stub(source_name, query, **kw):
        if source_name == "samgov":
            raise RequestCancelled("cancelled by caller")
        return _absence(source_name, query)

    monkeypatch.setattr(investigate, "run_single_source", _stub)

    with Store(tmp_path / f"cancel_{max_workers}.db") as st:
        lim = Limiter(st)
        lim.wait_for_spacing = False
        with pytest.raises(RequestCancelled):
            investigate.run_investigation(
                "GEO Group",
                sources=["usaspending", "samgov"],
                store=st,
                limiter=lim,
                use_cache=False,
                max_workers=max_workers,
            )


def test_default_sources_include_courtlistener_and_fedreg_with_token_gate_and_not_queried(tmp_path, monkeypatch):
    """DEFAULT_SOURCES includes courtlistener + fedreg; missing CL token skips CL into not_queried."""
    assert "courtlistener" in investigate.DEFAULT_SOURCES
    assert "fedreg" in investigate.DEFAULT_SOURCES

    monkeypatch.delenv("COURTLISTENER_TOKEN", raising=False)
    monkeypatch.setenv("COURTLISTENER_TOKEN_FILE", str(tmp_path / "does-not-exist-token"))

    called: list[tuple[str, str, dict | None]] = []

    def _stub(source_name, query, *, extra=None, **kw):
        called.append((source_name, query, extra))
        return _absence(source_name, query)

    monkeypatch.setattr(investigate, "run_single_source", _stub)

    with Store(tmp_path / "not_queried.db") as st:
        lim = Limiter(st)
        lim.wait_for_spacing = False
        rep = investigate.run_investigation(
            "GEO Group",
            store=st,
            limiter=lim,
            use_cache=False,
            max_workers=1,
        )

    called_names = [src for src, _, _ in called]
    assert "courtlistener" not in called_names
    assert "fedreg" in called_names
    # fedreg gets exact-phrase quoting for multi-word entity names
    fedreg_call = next((q, ex) for src, q, ex in called if src == "fedreg")
    assert fedreg_call[0] == '"GEO Group"'

    nq_by_src = {entry["source"]: entry["reason"] for entry in rep["not_queried"]}
    assert nq_by_src["courtlistener"] == "CourtListener token not configured"
    assert nq_by_src["crossref"] == "not in the investigate suite"
    assert nq_by_src["oscn"] == "optional pack disabled"
    for cold_bulk in ("fara", "sanctions", "icij"):
        assert cold_bulk in nq_by_src
        assert "proviso bulk warm" in nq_by_src[cold_bulk]

    text = investigate.format_investigation_report(rep)
    assert "Not queried:" in text
    assert "CourtListener token not configured: courtlistener" in text
    assert "not in the investigate suite:" in text
    assert "optional pack disabled:" in text


def test_courtlistener_runs_with_exact_phrase_when_token_configured(tmp_path, monkeypatch):
    """When a CourtListener token is configured, courtlistener runs in the default suite with exact=True."""
    monkeypatch.setenv("COURTLISTENER_TOKEN", "valid-test-token")

    called: list[tuple[str, str, dict | None]] = []

    def _stub(source_name, query, *, extra=None, **kw):
        called.append((source_name, query, extra))
        return _absence(source_name, query)

    monkeypatch.setattr(investigate, "run_single_source", _stub)

    with Store(tmp_path / "cl_ok.db") as st:
        lim = Limiter(st)
        lim.wait_for_spacing = False
        rep = investigate.run_investigation(
            "GEO Group",
            sources=["sec", "courtlistener", "fedreg"],
            store=st,
            limiter=lim,
            use_cache=False,
            max_workers=1,
        )

    by_src = {src: (q, ex) for src, q, ex in called}
    assert by_src["sec"] == ("GEO Group", {"exact": True})
    assert by_src["courtlistener"] == ("GEO Group", {"exact": True})
    assert by_src["fedreg"] == ('"GEO Group"', None)
    assert all(e["source"] != "courtlistener" for e in rep["not_queried"])

    # Boolean query must NOT be wrapped as a single phrase on any of them
    called.clear()
    with Store(tmp_path / "cl_bool.db") as st:
        lim = Limiter(st)
        lim.wait_for_spacing = False
        investigate.run_investigation(
            "GEO OR CoreCivic",
            sources=["sec", "courtlistener", "fedreg"],
            store=st,
            limiter=lim,
            use_cache=False,
            max_workers=1,
        )
    by_src_bool = {src: (q, ex) for src, q, ex in called}
    assert by_src_bool["sec"] == ("GEO OR CoreCivic", None)
    assert by_src_bool["courtlistener"] == ("GEO OR CoreCivic", None)
    assert by_src_bool["fedreg"] == ("GEO OR CoreCivic", None)


def test_match_quality_classification():
    """match_quality distinguishes exact, strong, and weak entity matches."""
    assert investigate.match_quality("GEO Group", "THE GEO GROUP, INC.") in ("strong", "exact")
    assert investigate.match_quality("GEO Group", "GEO GROUP INC") == "exact"
    assert investigate.match_quality("GEO Group", "GEOTHERMAL TAX GROUP") == "weak"
    assert investigate.match_quality("GEO Group", "Geo Homeschool Group") == "weak"
    assert investigate.match_quality("GEO Group", "Geo Bio Team Group SRL") == "weak"
    assert investigate.match_quality("GEO Group", "SYSTEM DELTA 84 MISSILE WARNING") == "weak"

    # Legal suffixes stripped, but "group" preserved
    assert investigate.match_quality("Acme", "Acme, L.L.C.") == "exact"
    assert investigate.match_quality("Acme", "Acme Corporation") == "exact"
    assert investigate.match_quality("GEO", "GEO Group") == "strong"
    assert investigate.match_quality("GEO Group", "GEO Group — 10-K (2025)") == "strong"

    # Empty / punctuation-only never matches as exact
    assert investigate.match_quality("", "") == "weak"
    assert investigate.match_quality("GEO Group", "") == "weak"
    assert investigate.match_quality("---", "---") == "weak"


def test_weak_result_ein_not_pivoted_while_strong_ein_is_pivoted(tmp_path, monkeypatch):
    """Weak results stay visible but never feed pivots; strong results feed pivots and pivot results count as exact."""
    from proviso.sources import nonprofit

    ein_calls: list[str] = []

    def _stub(source_name, query, **kw):
        if source_name == "nonprofit":
            return _hit(
                "nonprofit",
                query,
                [
                    Result(
                        url="https://projects.propublica.org/nonprofits/organizations/991111111",
                        title="Geo Homeschool Group (99-1111111)",
                        snippet="EIN 99-1111111 | homeschool co-op",
                        source="nonprofit",
                        meta={"ein": "99-1111111"},
                    ),
                    Result(
                        url="https://projects.propublica.org/nonprofits/organizations/123456789",
                        title="THE GEO GROUP, INC. Foundation (12-3456789)",
                        snippet="EIN 12-3456789 | corporate foundation",
                        source="nonprofit",
                        meta={"ein": "12-3456789"},
                    ),
                ],
            )
        if source_name == "crtsh":
            return _hit(
                "crtsh",
                query,
                [
                    Result(
                        url="https://crt.sh/?id=1",
                        title="*.geogroup.com",
                        snippet="TLS cert",
                        source="crtsh",
                    )
                ],
            )
        return _absence(source_name, query)

    monkeypatch.setattr(investigate, "run_single_source", _stub)
    monkeypatch.setattr(
        nonprofit,
        "by_ein",
        lambda ein, **kw: (
            ein_calls.append(ein)
            or _hit(
                "nonprofit",
                ein,
                [
                    Result(
                        url=f"https://projects.propublica.org/nonprofits/organizations/{ein.replace('-', '')}",
                        title="Foundation Form 990 (FY2024)",
                        snippet="990 filing",
                        source="nonprofit",
                    )
                ],
            )
        ),
    )

    with Store(tmp_path / "pivots.db") as st:
        lim = Limiter(st)
        lim.wait_for_spacing = False
        rep = investigate.run_investigation(
            "GEO Group",
            sources=["nonprofit"],
            domain="geogroup.com",
            store=st,
            limiter=lim,
            use_cache=False,
            max_workers=1,
        )

    assert rep["pivots"]["ein"] == ["12-3456789"]
    assert ein_calls == ["12-3456789"]

    np_results = rep["outcomes"]["nonprofit"]["results"]
    assert len(np_results) == 2
    assert np_results[0]["title"].startswith("Geo Homeschool Group")
    assert np_results[0]["meta"]["match_quality"] == "weak"
    assert np_results[1]["meta"]["match_quality"] == "strong"

    # Pivot results and explicit --domain results count as exact by construction
    piv_res = rep["pivot_outcomes"]["nonprofit:ein:12-3456789"]["results"][0]
    assert piv_res["meta"]["match_quality"] == "exact"
    crt_res = rep["outcomes"]["crtsh"]["results"][0]
    assert crt_res["meta"]["match_quality"] == "exact"

    assert rep["hits_by_quality"] == {"exact": 2, "strong": 1, "weak": 1}
    assert rep.get("only_weak_matches") is None

    text = investigate.format_investigation_report(rep)
    assert "Hits:" in text
    assert "Possible (weak) matches:" in text
    assert "Geo Homeschool Group" in text.split("Possible (weak) matches:", 1)[1]


def test_only_weak_matches_outcome_and_mcp_serialization(tmp_path, monkeypatch):
    """A sweep whose only matches are weak reports Hit with only_weak_matches=True (not VerifiedAbsence)."""
    def _stub(source_name, query, **kw):
        if source_name == "samgov":
            return _hit(
                "samgov",
                query,
                [
                    Result(
                        url="https://sam.gov/opp/1/view",
                        title="SYSTEM DELTA 84 MISSILE WARNING",
                        snippet="unrelated solicitation",
                        source="samgov",
                    )
                ],
            )
        if source_name == "lda":
            return _hit(
                "lda",
                query,
                [
                    Result(
                        url="https://lda.senate.gov/1",
                        title="GEOTHERMAL TAX GROUP — Lobbyist LLC",
                        snippet="unrelated lobbying filing",
                        source="lda",
                    )
                ],
            )
        return _absence(source_name, query)

    monkeypatch.setattr(investigate, "run_single_source", _stub)

    with Store(tmp_path / "weak_only.db") as st:
        lim = Limiter(st)
        lim.wait_for_spacing = False
        rep = investigate.run_investigation(
            "GEO Group",
            sources=["samgov", "lda", "gleif"],
            store=st,
            limiter=lim,
            use_cache=False,
            max_workers=1,
        )

        assert rep["outcome"] == "Hit"
        assert rep["only_weak_matches"] is True
        assert rep["outcome_counts"].get("Hit", 0) == 0
        assert rep["outcome_counts"]["WeakHit"] == 2
        assert rep["outcome_counts"]["VerifiedAbsence"] == 1
        assert rep["hits_by_quality"] == {"exact": 0, "strong": 0, "weak": 2}
        assert rep["summary"]["hit_sources"] == []
        assert rep["summary"]["weak_match_sources"] == ["samgov", "lda"]

        text = investigate.format_investigation_report(rep)
        assert text.splitlines()[0] == "== Hit =="
        assert "only weak matches" in text
        assert "Possible (weak) matches:" in text
        assert "\nHits:\n" not in text
        assert "Not queried:" in text

        # MCP compact=True and compact=False both preserve not_queried, hits_by_quality, only_weak_matches
        for compact in (True, False):
            mres = mcp_server.call_mcp_tool(
                "proviso_investigate",
                {"query": "GEO Group", "sources": ["samgov", "lda", "gleif"], "compact": compact},
                store=st,
                limiter=lim,
            )
            assert mres["isError"] is False
            mdata = json.loads(mres["content"][0]["text"])
            assert mdata["outcome"] == "Hit"
            assert mdata["only_weak_matches"] is True
            assert mdata["hits_by_quality"] == {"exact": 0, "strong": 0, "weak": 2}
            assert any(e["source"] == "courtlistener" for e in mdata["not_queried"])
            if compact:
                top_q = mdata["results_by_source"]["samgov"]["top_results"][0]["match_quality"]
                assert top_q == "weak"


def test_identifier_primary_query_stays_exact(tmp_path, monkeypatch):
    """Primary queries that are identifiers (EIN/CIK/UEI/LEI) count as exact by construction."""
    def _stub(source_name, query, **kw):
        return _hit(
            source_name,
            query,
            [Result(url="https://example.org/1", title="Unrelated Official Record Name", source=source_name)],
        )

    monkeypatch.setattr(investigate, "run_single_source", _stub)

    with Store(tmp_path / "id_q.db") as st:
        lim = Limiter(st)
        lim.wait_for_spacing = False
        rep = investigate.run_investigation(
            "12-3456789",
            sources=["nonprofit"],
            store=st,
            limiter=lim,
            use_cache=False,
            max_workers=1,
        )

    assert rep["outcomes"]["nonprofit"]["results"][0]["meta"]["match_quality"] == "exact"
    assert rep["hits_by_quality"] == {"exact": 1, "strong": 0, "weak": 0}
    assert rep["summary"]["hit_sources"] == ["nonprofit"]
    assert rep.get("only_weak_matches") is None


def test_header_labels_source_and_row_units_124():
    """#124: one outcome header, and source counts are not mixed with row counts."""
    from proviso.core.investigate import format_investigation_report
    report = {
        "query": "CoreCivic", "outcome": "Hit", "sources_queried": ["sec", "lda"],
        "summary": {"hit_sources": ["sec", "sec:cik:0001070985"], "verified_absence_sources": ["lda"],
                    "weak_match_sources": ["samgov"],
                    "incomplete_sources": {"fara": {"type": "ColdBulkSkipped", "detail": ""},
                                           "epa": {"type": "AccessBlocker", "detail": "x"}}},
        "hits_by_quality": {"exact": 14, "strong": 3, "weak": 1},
        "results": {}, "pivots": {},
    }
    lines = format_investigation_report(report).splitlines()
    assert lines[0].startswith("== ")
    assert sum(1 for ln in lines if ln.startswith("== ")) == 1
    assert "investigate: 'CoreCivic'" in lines
    assert ("sources: 1 with hits, 1 weak matches only, 1 verified absent, 1 incomplete"
            "  |  identifier-pivot searches: 1 with hits") in lines
    assert "result rows by match quality: 14 exact, 3 strong, 1 weak" in lines
