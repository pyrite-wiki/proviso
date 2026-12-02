"""Tests for honest result headers: non-citable unquoted counts and applied-filter scope (#52, #61).

Every number proviso prints must state the scope it holds under, and must never
tell a reader to cite an inflated unquoted token count as a real total.
"""
from __future__ import annotations

import pathlib
import tempfile
import time

from proviso.cli import _emit
from proviso.core.limits import Limiter
from proviso.core.results import Coverage, Hit, Probe, Result, VerifiedAbsence
from proviso.core.store import Store
from proviso.sources import usaspending as usa


def _cov(source: str = "courtlistener") -> Coverage:
    return Coverage(queried=[source], responsive=[source])


def _results(n: int, *, source: str = "courtlistener", meta: dict | None = None) -> list[Result]:
    return [
        Result(
            url=f"https://example.org/{i}",
            title=f"Record {i}",
            source=source,
            engines=[source],
            meta=dict(meta or {}) if i == 0 else {},
        )
        for i in range(n)
    ]


def _kit():
    s = Store(pathlib.Path(tempfile.mkdtemp()) / "honest_headers.db")
    return s, Limiter(s)


# ---- Problem 1 (#52): unquoted counts must not be presented as citable -------


def test_unquoted_probe_warns_not_citable_and_marks_json_false(capsys):
    """Previously `_emit` printed `cite 25445, not 3` even for unquoted queries whose
    upstream count was an inflated token-match total rather than a phrase count."""
    hit = Hit(
        query="GEO Group",
        coverage=_cov("courtlistener"),
        results=_results(3, source="courtlistener", meta={"total_matches": 25445}),
        probes=[
            Probe(
                source="courtlistener",
                query="GEO Group",
                params={"kind": "r"},
                result_count=3,
                exact_match_supported=False,
                at=time.time(),
            )
        ],
    )
    _emit(hit, as_json=False)
    out = capsys.readouterr().out
    assert "UNQUOTED" in out
    assert "not citable" in out
    assert "cite 25445" not in out
    assert (
        "results:  3 of ~25445 token matches  "
        "(UNQUOTED: inflated count, not citable -- quote the phrase or pass --exact for a citable total)"
    ) in out

    d = hit.to_dict()
    assert d["total_matches"] == 25445
    assert d["counts_citable"] is False


def test_any_unquoted_probe_disqualifies_combined_count(capsys):
    """Previously a Hit combining an exact probe and a fuzzy probe still told the
    user to cite the total as though every probe had exact-matched."""
    hit = Hit(
        query="GEO Group",
        coverage=_cov("sec"),
        results=_results(2, source="sec", meta={"total_matches": 900}),
        probes=[
            Probe(source="sec", query='"GEO Group"', result_count=1, exact_match_supported=True),
            Probe(source="sec", query="GEO Group", result_count=1, exact_match_supported=False),
        ],
    )
    _emit(hit, as_json=False)
    out = capsys.readouterr().out
    assert "UNQUOTED" in out
    assert "cite 900" not in out
    assert hit.to_dict()["counts_citable"] is False


def test_exact_probe_keeps_citable_header_and_marks_json_true(capsys):
    """Exact-match probes produce real counts; over-suppressing them would hide
    genuinely citable totals that researchers rely on."""
    hit = Hit(
        query='"GEO Group"',
        coverage=_cov("courtlistener"),
        results=_results(3, source="courtlistener", meta={"total_matches": 5236}),
        probes=[
            Probe(
                source="courtlistener",
                query='"GEO Group"',
                params={"kind": "r"},
                result_count=3,
                exact_match_supported=True,
                at=time.time(),
            )
        ],
    )
    _emit(hit, as_json=False)
    out = capsys.readouterr().out
    assert "results:  3 of 5236 total_matches  (this page only -- cite 5236, not 3)" in out
    assert "UNQUOTED" not in out

    d = hit.to_dict()
    assert d["total_matches"] == 5236
    assert d["counts_citable"] is True


def test_unknown_exact_match_keeps_existing_line_and_omits_counts_citable(capsys):
    """When exact_match_supported is None (unknown), claiming counts_citable is True
    or False would fabricate certainty the probe does not have."""
    hit = Hit(
        query="GEO Group",
        coverage=_cov("custom_src"),
        results=_results(3, source="custom_src", meta={"total_matches": 412}),
        probes=[
            Probe(
                source="custom_src",
                query="GEO Group",
                params={},
                result_count=3,
                exact_match_supported=None,
                at=time.time(),
            )
        ],
    )
    _emit(hit, as_json=False)
    out = capsys.readouterr().out
    assert "results:  3 of 412 total_matches  (this page only -- cite 412, not 3)" in out
    assert "UNQUOTED" not in out

    d = hit.to_dict()
    assert d["total_matches"] == 412
    assert "counts_citable" not in d


def test_counts_citable_omitted_when_no_total_matches():
    """Emitting counts_citable when no total_matches exists would imply a countable
    total where the source reported none."""
    hit = Hit(
        query='"GEO Group"',
        coverage=_cov("courtlistener"),
        results=_results(2, source="courtlistener"),
        probes=[Probe(source="courtlistener", query='"GEO Group"', exact_match_supported=True)],
    )
    d = hit.to_dict()
    assert "total_matches" not in d
    assert "counts_citable" not in d


# ---- Problem 2 (#61): text output must echo applied filters ------------------


def test_scope_line_prints_only_active_filters_and_drops_transport_keys(capsys):
    """Previously text output dropped probe filters such as --agency, so a human
    copying the header into a memo lost the scope the count held under."""
    hit = Hit(
        query="GEO Group",
        coverage=_cov("usaspending"),
        results=_results(1, source="usaspending"),
        probes=[
            Probe(
                source="usaspending",
                query="GEO Group",
                params={"agency": "ICE", "cursor": "x", "limit": 25, "exact": False},
                result_count=1,
                exact_match_supported=True,
            )
        ],
    )
    _emit(hit, as_json=False)
    lines = capsys.readouterr().out.splitlines()
    assert "scope:    agency=ICE" in lines
    assert lines.index("scope:    agency=ICE") == lines.index("query:    GEO Group") + 1


def test_scope_line_sorts_keys_formats_lists_and_drops_empty_or_default_kind(capsys):
    """Previously multi-filter queries hid both the filter list and non-default
    corpus types, while showing empty or paging-only keys would add false scope."""
    hit = Hit(
        query="GEO Group",
        coverage=_cov("courtlistener"),
        results=_results(1, source="courtlistener"),
        probes=[
            Probe(
                source="courtlistener",
                query="GEO Group",
                params={
                    "types": ["A", "B", "C", "D"],
                    "agency": "ICE",
                    "kind": "r",       # courtlistener default -> dropped
                    "mode": "count",   # transport -> dropped
                    "epss": True,      # transport -> dropped
                    "page": 2,         # paging -> dropped
                    "page_size": 50,   # paging -> dropped
                    "offset": 10,      # paging -> dropped
                    "empty_s": "",
                    "none_v": None,
                    "empty_l": [],
                    "empty_d": {},
                },
                result_count=1,
                exact_match_supported=True,
            )
        ],
    )
    _emit(hit, as_json=False)
    lines = capsys.readouterr().out.splitlines()
    assert "scope:    agency=ICE, types=A,B,C,D" in lines

    # Non-default kind on courtlistener MUST be preserved, and unknown source keeps kind.
    hit_opinions = Hit(
        query="GEO Group",
        coverage=_cov("courtlistener"),
        results=_results(1, source="courtlistener"),
        probes=[
            Probe(
                source="courtlistener",
                query="GEO Group",
                params={"kind": "o", "court": "ca9"},
                result_count=1,
                exact_match_supported=True,
            )
        ],
    )
    _emit(hit_opinions, as_json=False)
    assert "scope:    court=ca9, kind=o" in capsys.readouterr().out.splitlines()

    hit_unknown = Hit(
        query="GEO Group",
        coverage=_cov("mystery_source"),
        results=_results(1, source="mystery_source"),
        probes=[
            Probe(
                source="mystery_source",
                query="GEO Group",
                params={"kind": "special"},
                result_count=1,
            )
        ],
    )
    _emit(hit_unknown, as_json=False)
    assert "scope:    kind=special" in capsys.readouterr().out.splitlines()


def test_no_scope_line_when_no_filter_params_remain(capsys):
    """Printing an empty `scope:` line when no filters were applied adds noise and
    implies filtering where the query was unscoped."""
    hit = Hit(
        query="GEO Group",
        coverage=_cov("courtlistener"),
        results=_results(1, source="courtlistener"),
        probes=[
            Probe(
                source="courtlistener",
                query="GEO Group",
                params={"kind": "r", "cursor": "", "limit": 25, "court": None},
                result_count=1,
                exact_match_supported=True,
            )
        ],
    )
    _emit(hit, as_json=False)
    out = capsys.readouterr().out
    assert "scope:" not in out


def test_verified_absence_prints_scope_line_and_keeps_asked_block(capsys):
    """Previously a VerifiedAbsence buried applied filters inside the ASKED line;
    echoing `scope:` right under `query:` makes the filter boundary unmistakable
    at the top of the header while preserving the full ASKED block."""
    va = VerifiedAbsence(
        query="Nobody Corp",
        coverage=_cov("usaspending"),
        searched="usaspending awards",
        probes=[
            Probe(
                source="usaspending",
                query="Nobody Corp",
                params={"agency": "ICE", "mode": "count", "limit": 25},
                result_count=0,
                exact_match_supported=True,
                at=time.time(),
            )
        ],
    )
    _emit(va, as_json=False)
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert "scope:    agency=ICE" in lines
    assert lines.index("scope:    agency=ICE") == lines.index("query:    Nobody Corp") + 1
    assert "ASKED:" in out
    assert "'Nobody Corp'" in out


# ---- USAspending count title and page-based `more:` header -------------------


def test_usaspending_count_title_includes_agency_filter(monkeypatch):
    """Previously `usaspending --agency ICE --count` printed `237 federal awards
    matching 'GEO Group'` with no mention of ICE, indistinguishable from the
    816-award all-agencies figure when copied into notes."""
    monkeypatch.setattr(
        usa,
        "_post",
        lambda p, b, timeout=45.0: ({"results": {"contracts": 237}}, None),
    )
    s, lim = _kit()
    out = usa.counts("GEO Group", agency="ICE", store=s, limiter=lim, use_cache=False)
    assert isinstance(out, Hit)
    assert "(agency=ICE)" in out.results[0].title
    assert out.results[0].title == "237 federal awards matching 'GEO Group' (agency=ICE)"
    # Unfiltered count title should stay clean with no empty parens.
    s2, lim2 = _kit()
    unfiltered = usa.counts("GEO Group", store=s2, limiter=lim2, use_cache=False)
    assert isinstance(unfiltered, Hit)
    assert unfiltered.results[0].title == "237 federal awards matching 'GEO Group'"


def test_usaspending_listing_sets_more_available_and_emits_page_hint(monkeypatch, capsys):
    """Previously `usaspending` listing pages dropped `hasNext` from the text
    header, making page 1 of a multi-page listing look like the entire result set."""
    monkeypatch.setattr(
        usa,
        "_post",
        lambda p, b, timeout=45.0: (
            {
                "results": [
                    {
                        "Award ID": "70CDCR20D00000011",
                        "Recipient Name": "THE GEO GROUP, INC.",
                        "Awarding Agency": "Department of Homeland Security",
                        "Award Amount": 1_000_000.0,
                        "internal_id": 123456,
                    }
                ],
                "page_metadata": {"hasNext": True, "page": b.get("page", 1)},
            },
            None,
        ),
    )
    s, lim = _kit()
    out = usa.search("GEO Group", agency="ICE", page=1, store=s, limiter=lim, use_cache=False)
    assert isinstance(out, Hit)
    assert out.results[0].meta["more_available"] is True
    assert out.results[0].meta["has_next_page"] is True

    _emit(out, as_json=False)
    txt = capsys.readouterr().out
    assert "more:     yes (pass --page 2)" in txt

    # Page 2 should point to --page 3.
    s2, lim2 = _kit()
    out2 = usa.search("GEO Group", agency="ICE", page=2, store=s2, limiter=lim2, use_cache=False)
    _emit(out2, as_json=False)
    assert "more:     yes (pass --page 3)" in capsys.readouterr().out

    # Last page (hasNext=False) must NOT print a misleading `more:` line.
    monkeypatch.setattr(
        usa,
        "_post",
        lambda p, b, timeout=45.0: (
            {
                "results": [
                    {
                        "Award ID": "70CDCR20D00000011",
                        "Recipient Name": "THE GEO GROUP, INC.",
                        "internal_id": 123456,
                    }
                ],
                "page_metadata": {"hasNext": False, "page": 1},
            },
            None,
        ),
    )
    s3, lim3 = _kit()
    last = usa.search("GEO Group", page=1, store=s3, limiter=lim3, use_cache=False)
    assert last.results[0].meta["more_available"] is False
    _emit(last, as_json=False)
    assert "more:" not in capsys.readouterr().out


def test_fuzzy_by_design_source_count_stays_citable(capsys):
    """usaspending recipient search is fuzzy but reports a real corpus count; only sources
    where quoting/--exact changes the meaning get the UNQUOTED wording (#52)."""
    import time as _t
    from proviso.cli import _emit
    from proviso.core.results import Coverage, Hit, Probe, Result

    hit = Hit(
        query="GEO Group",
        coverage=Coverage(queried=["usaspending"], responsive=["usaspending"]),
        results=[Result(title="r", url="https://x", meta={"total_matches": 816})],
        probes=[Probe(source="usaspending", endpoint="https://api.usaspending.gov", query="GEO Group",
                      exact_match_supported=False, at=_t.time())],
    )
    _emit(hit, as_json=False)
    out = capsys.readouterr().out
    assert "cite 816" in out and "UNQUOTED" not in out
    assert "counts_citable" not in hit.to_dict()


def test_scope_line_drops_web_transport_noise_and_keeps_provider_and_real_filters(capsys):
    """Web default params (categories=general, pageno=1, format, safesearch, language=all/'')
    must be omitted from `scope:`, while `provider` and active non-default filters stay."""
    hit_default = Hit(
        query="detention contract",
        coverage=_cov("web"),
        results=_results(1, source="web"),
        probes=[
            Probe(
                source="web",
                query="detention contract",
                params={
                    "provider": "brave",
                    "categories": "general",
                    "pageno": 1,
                    "format": "json",
                    "safesearch": 0,
                    "language": "all",
                    "limit": 25,
                },
                result_count=1,
                exact_match_supported=False,
            )
        ],
    )
    _emit(hit_default, as_json=False)
    lines = capsys.readouterr().out.splitlines()
    assert "scope:    provider=brave" in lines

    # Empty language is dropped too; non-general categories and specific language are kept.
    hit_filtered = Hit(
        query="detention contract",
        coverage=_cov("web"),
        results=_results(1, source="web"),
        probes=[
            Probe(
                source="web",
                query="detention contract",
                params={
                    "provider": "serper",
                    "categories": "news",
                    "pageno": 2,
                    "format": "json",
                    "safesearch": 1,
                    "language": "es",
                },
                result_count=1,
                exact_match_supported=False,
            )
        ],
    )
    _emit(hit_filtered, as_json=False)
    lines_f = capsys.readouterr().out.splitlines()
    assert "scope:    categories=news, language=es, provider=serper" in lines_f

    hit_empty_lang = Hit(
        query="detention contract",
        coverage=_cov("gdelt"),
        results=_results(1, source="gdelt"),
        probes=[
            Probe(
                source="gdelt",
                query="detention contract",
                params={"format": "json", "language": "", "safesearch": 1},
                result_count=1,
            )
        ],
    )
    _emit(hit_empty_lang, as_json=False)
    assert "scope:" not in capsys.readouterr().out
