"""Regression tests for CourtListener docket exact-match and partial-entry guards (#46).

Every test documents why the previous behaviour could certify a false-negative
`VerifiedAbsence` (either by selecting a different case via substring / `rows[0]`
fallback, or by grepping only the capped search-API `recap_documents` preview
when the full docket HTML page was not read).
"""
from __future__ import annotations

import json

from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Blocker, Hit, RateLimited, VerifiedAbsence
from proviso.core.store import Store
from proviso.sources import courtlistener as cl


def _kit(tmp_path, name: str = "test.db") -> tuple[Store, Limiter]:
    store = Store(tmp_path / name)
    return store, Limiter(store)


def _search_payload(rows: list[dict]) -> str:
    return json.dumps({"count": len(rows), "results": rows})


_SAMPLE_DOCKET_HTML = """
<html><body>
  <h1>Acme Corp v. Beta LLC</h1>
  <p>Last Updated: Sept. 18, 2026</p>
  <p>Date of Last Known Filing: Sept. 16, 2026</p>
  <table>
    <tr id="entry-1">
      <td>1</td><td>2026-09-10</td>
      <td>COMPLAINT filed by Acme Corp.</td>
    </tr>
    <tr id="entry-2">
      <td>2</td><td>2026-09-16</td>
      <td>ANSWER to Complaint by Beta LLC.</td>
    </tr>
  </table>
</body></html>
"""


def test_normalize_docket_number_rules():
    """Old behaviour compared raw lowercase strings and accepted substrings
    (`1:20-cv-1` in `1:20-cv-123`), so a short sequence matched a different
    case and a subsequent grep certified VerifiedAbsence over the wrong case."""
    assert cl._normalize_docket_number("1:20-cv-00123-ABC") == "1:20-cv-123"
    assert cl._normalize_docket_number("1:20-cv-123") == "1:20-cv-123"
    assert cl._normalize_docket_number("  1:20-CV-00123-JRG-RSP  ") == "1:20-cv-123"
    assert cl._normalize_docket_number("0:26-cr-00042") == "0:26-cr-42"
    assert cl._normalize_docket_number("20-cv-00123-XYZ") == "20-cv-123"
    assert cl._normalize_docket_number("1:20-cv-1") == "1:20-cv-1"
    assert cl._normalize_docket_number("") == ""

    assert cl._docket_numbers_match("1:20-cv-00123", "1:20-cv-123-ABC")
    assert cl._docket_numbers_match("20-cv-123", "1:20-cv-123")
    assert cl._docket_numbers_match("1:20-cv-123", "20-cv-00123-XYZ")
    assert not cl._docket_numbers_match("1:20-cv-1", "1:20-cv-123")
    assert not cl._docket_numbers_match("1:20-cv-123", "2:20-cv-123")
    assert not cl._docket_numbers_match("20-cv-123", "1:20-cr-123")
    assert not cl._docket_numbers_match("1:20-cv-123", "")


def test_substring_docket_number_rejected_not_absence(tmp_path, monkeypatch):
    """Old behaviour matched `docket_num.lower() in dn.lower()`, so querying
    `1:20-cv-1` silently selected `1:20-cv-123` and a `--grep` with no match
    certified VerifiedAbsence over the wrong case's entries."""
    api_json = _search_payload([
        {
            "docket_id": 1001,
            "caseName": "Wrong Case v. United States",
            "docketNumber": "1:20-cv-123",
            "docket_absolute_url": "/docket/1001/wrong-case/",
            "dateModified": "2026-09-18",
            "recap_documents": [
                {"entry_number": 1, "date_filed": "2026-09-10", "description": "Complaint"},
            ],
        },
    ])

    calls: list[str] = []

    def _fake_fetch(url, **kw):
        calls.append(url)
        if "/api/rest/v4/search/" in url:
            return api_json, None
        return _SAMPLE_DOCKET_HTML, None

    monkeypatch.setattr(cl, "fetch", _fake_fetch)
    store, lim = _kit(tmp_path)
    try:
        out = cl.docket("dcd:1:20-cv-1", grep_pattern="INJUNCTION",
                        store=store, limiter=lim, use_cache=True)
        assert isinstance(out, AccessBlocker)
        assert out.mechanism is Blocker.WRONG_ID_TYPE
        assert "Wrong Case v. United States (1:20-cv-123)" in out.detail
        assert "THIS IS NOT AN ABSENCE" in out.detail
        # Must not fetch the wrong docket's HTML page or cache the blocker
        assert len(calls) == 1
        out2 = cl.docket("dcd:1:20-cv-1", grep_pattern="INJUNCTION",
                         store=store, limiter=lim, use_cache=True)
        assert isinstance(out2, AccessBlocker)
        assert len(calls) == 2
    finally:
        store.close()


def test_no_match_never_falls_back_to_rows_zero_and_caps_candidates(tmp_path, monkeypatch):
    """Old behaviour fell back to `primary = rows[0]` whenever nothing matched,
    silently inspecting an unrelated case and allowing `--grep` / `--since` to
    certify VerifiedAbsence over that unrelated case."""
    rows = [
        {
            "docket_id": 2000 + i,
            "caseName": f"Unrelated Case {i}",
            "docketNumber": f"1:20-cv-0090{i}",
            "docket_absolute_url": f"/docket/{2000 + i}/unrelated-{i}/",
            "dateModified": "2026-09-18",
        }
        for i in range(6)
    ]
    monkeypatch.setattr(cl, "fetch", lambda url, **kw: (_search_payload(rows), None))
    store, lim = _kit(tmp_path)
    try:
        out = cl.docket("dcd:1:20-cv-00555", grep_pattern="MOTION",
                        store=store, limiter=lim, use_cache=False)
        assert isinstance(out, AccessBlocker)
        assert out.mechanism is Blocker.WRONG_ID_TYPE
        assert "THIS IS NOT AN ABSENCE" in out.detail
        # Up to 5 candidates listed
        for i in range(5):
            assert f"Unrelated Case {i} (1:20-cv-0090{i})" in out.detail
        assert "Unrelated Case 5" not in out.detail
    finally:
        store.close()


def test_leading_zeros_and_judge_suffix_match(tmp_path, monkeypatch):
    """Old behaviour relied on raw substring matching; tightening to exact match
    without normalizing leading zeros and judge-initials suffixes would reject
    valid dockets like `1:20-cv-123-ABC` when queried as `1:20-cv-00123`,
    causing false blockers or missed matches."""
    api_json = _search_payload([
        {
            "docket_id": 3002,
            "caseName": "Related Action v. Beta LLC",
            "docketNumber": "1:20-cv-999-XYZ",
            "docket_absolute_url": "/docket/3002/related/",
        },
        {
            "docket_id": 3001,
            "caseName": "Acme Corp v. Beta LLC",
            "docketNumber": "1:20-cv-123-ABC",
            "docket_absolute_url": "/docket/3001/acme-v-beta/",
            "recap_documents": [
                {"entry_number": 1, "date_filed": "2026-09-10", "description": "COMPLAINT filed by Acme Corp."},
            ],
        },
    ])

    def _fake_fetch(url, **kw):
        if "/api/rest/v4/search/" in url:
            return api_json, None
        return _SAMPLE_DOCKET_HTML, None

    monkeypatch.setattr(cl, "fetch", _fake_fetch)
    store, lim = _kit(tmp_path)
    try:
        out = cl.docket("dcd:1:20-cv-00123", store=store, limiter=lim, use_cache=False)
        assert isinstance(out, Hit)
        assert out.results[0].meta["docket_id"] == 3001
        assert out.probes[0].params["entries_source"] == "docket-page"
        assert "entity_caveat" not in out.results[0].meta
        assert any("Related Action v. Beta LLC (1:20-cv-999-XYZ)" in rc
                   for rc in out.results[0].meta["related_cases"])
    finally:
        store.close()


def test_missing_office_prefix_matches_single_office_row(tmp_path, monkeypatch):
    """Old behaviour only matched `20-cv-123` against `1:20-cv-123` via unsafe
    substring containment (which also matched `1:20-cv-1234` and caused false
    negatives on the wrong case); normalized year+type+sequence matching
    accepts `1:20-cv-123` while still rejecting `1:20-cv-1234`."""
    api_json = _search_payload([
        {
            "docket_id": 4002,
            "caseName": "Other Case v. Gamma",
            "docketNumber": "1:20-cv-1234",
            "docket_absolute_url": "/docket/4002/other/",
            "recap_documents": [],
        },
        {
            "docket_id": 4001,
            "caseName": "Acme Corp v. Beta LLC",
            "docketNumber": "1:20-cv-123",
            "docket_absolute_url": "/docket/4001/acme-v-beta/",
            "recap_documents": [],
        },
    ])

    def _fake_fetch(url, **kw):
        if "/api/rest/v4/search/" in url:
            return api_json, None
        return _SAMPLE_DOCKET_HTML, None

    monkeypatch.setattr(cl, "fetch", _fake_fetch)
    store, lim = _kit(tmp_path)
    try:
        out = cl.docket("dcd:20-cv-123", store=store, limiter=lim, use_cache=False)
        assert isinstance(out, Hit)
        assert out.results[0].meta["docket_id"] == 4001
        assert out.results[0].meta["docket_number"] == "1:20-cv-123"
    finally:
        store.close()


def test_ambiguous_multi_office_match_returns_wrong_id_type(tmp_path, monkeypatch):
    """Old behaviour grabbed the first matching row (`primary is None`), so
    querying `20-cv-123` when both office 1 (`1:20-cv-123`) and office 2
    (`2:20-cv-123`) existed silently picked one and could certify VerifiedAbsence
    for a filing that lived in the other office's docket."""
    api_json = _search_payload([
        {
            "docket_id": 5001,
            "caseName": "Office One v. Defendant",
            "docketNumber": "1:20-cv-00123",
            "docket_absolute_url": "/docket/5001/office-one/",
        },
        {
            "docket_id": 5002,
            "caseName": "Office Two v. Defendant",
            "docketNumber": "2:20-cv-00123",
            "docket_absolute_url": "/docket/5002/office-two/",
        },
    ])
    monkeypatch.setattr(cl, "fetch", lambda url, **kw: (api_json, None))
    store, lim = _kit(tmp_path)
    try:
        out = cl.docket("dcd:20-cv-123", store=store, limiter=lim, use_cache=False)
        assert isinstance(out, AccessBlocker)
        assert out.mechanism is Blocker.WRONG_ID_TYPE
        assert "<court>:<office>:<yy>-<type>-<seq>" in out.detail
        assert "Office One v. Defendant (1:20-cv-00123)" in out.detail
        assert "Office Two v. Defendant (2:20-cv-00123)" in out.detail
        assert "THIS IS NOT AN ABSENCE" in out.detail
    finally:
        store.close()


def test_grep_no_match_with_page_reservation_refused_returns_rate_limited(tmp_path, monkeypatch):
    """Old behaviour silently fell back to grepping the capped search-API
    `recap_documents` preview when `limiter.reserve('host:courtlistener.com')`
    refused the docket page, certifying VerifiedAbsence for filings omitted
    from the preview."""
    api_json = _search_payload([
        {
            "docket_id": 6001,
            "caseName": "Acme Corp v. Beta LLC",
            "docketNumber": "1:20-cv-00123",
            "docket_absolute_url": "/docket/6001/acme-v-beta/",
            "dateModified": "2026-09-18",
            "recap_documents": [
                {"entry_number": 1, "date_filed": "2026-09-10", "description": "COMPLAINT"},
            ],
        },
    ])
    monkeypatch.setattr(cl, "fetch", lambda url, **kw: (api_json, None))
    store, lim = _kit(tmp_path)
    orig_reserve = lim.reserve

    def _refuse_host(source, *a, **kw):
        if source == "host:courtlistener.com":
            return False, 42.5, "host:courtlistener.com window full"
        return orig_reserve(source, *a, **kw)

    monkeypatch.setattr(lim, "reserve", _refuse_host)
    try:
        out = cl.docket("dcd:1:20-cv-00123", grep_pattern="PRELIMINARY INJUNCTION",
                        store=store, limiter=lim, use_cache=False)
        assert isinstance(out, RateLimited)
        assert out.retry_after_s == 43
        assert "host:courtlistener.com" in out.coverage.rate_limited
        assert "recap_documents" in out.detail
        assert "NOT AN ABSENCE" in out.detail
    finally:
        store.close()


def test_grep_no_match_with_docket_page_blocked_returns_access_blocker(tmp_path, monkeypatch):
    """Old behaviour ignored `page_blocked` from the docket HTML fetch and
    grepped only the partial `recap_documents` preview, turning an AWS WAF /
    403 wall into a false VerifiedAbsence."""
    api_json = _search_payload([
        {
            "docket_id": 7001,
            "caseName": "Acme Corp v. Beta LLC",
            "docketNumber": "1:20-cv-00123",
            "docket_absolute_url": "/docket/7001/acme-v-beta/",
            "dateModified": "2026-09-18",
            "recap_documents": [
                {"entry_number": 1, "date_filed": "2026-09-10", "description": "COMPLAINT"},
            ],
        },
    ])

    def _fake_fetch(url, **kw):
        if "/api/rest/v4/search/" in url:
            return api_json, None
        return None, AccessBlocker(
            query=kw.get("query", ""),
            mechanism=Blocker.AWS_WAF,
            url=url,
            detail="HTTP 202 -- AWS WAF challenge",
        )

    monkeypatch.setattr(cl, "fetch", _fake_fetch)
    store, lim = _kit(tmp_path)
    try:
        out = cl.docket("dcd:1:20-cv-00123", grep_pattern="PRELIMINARY INJUNCTION",
                        store=store, limiter=lim, use_cache=False)
        assert isinstance(out, AccessBlocker)
        assert out.mechanism is Blocker.AWS_WAF
        assert "recap_documents" in out.detail
        assert "NOT AN ABSENCE" in out.detail
    finally:
        store.close()


def test_grep_no_match_with_unparsed_docket_html_returns_server_error_blocker(tmp_path, monkeypatch):
    """Old behaviour fell back to the partial `recap_documents` preview whenever
    `_parse_docket_html` returned zero entries (e.g. layout change or stub page),
    certifying VerifiedAbsence without having read the full entry list."""
    api_json = _search_payload([
        {
            "docket_id": 7501,
            "caseName": "Acme Corp v. Beta LLC",
            "docketNumber": "1:20-cv-00123",
            "docket_absolute_url": "/docket/7501/acme-v-beta/",
            "dateModified": "2026-09-18",
            "recap_documents": [
                {"entry_number": 1, "date_filed": "2026-09-10", "description": "COMPLAINT"},
            ],
        },
    ])
    empty_html = "<html><body><h1>Acme Corp v. Beta LLC</h1><p>Last Updated: Sept. 18, 2026</p></body></html>"

    def _fake_fetch(url, **kw):
        if "/api/rest/v4/search/" in url:
            return api_json, None
        return empty_html, None

    monkeypatch.setattr(cl, "fetch", _fake_fetch)
    store, lim = _kit(tmp_path)
    try:
        out = cl.docket("dcd:1:20-cv-00123", since="2026-09-15",
                        store=store, limiter=lim, use_cache=False)
        assert isinstance(out, AccessBlocker)
        assert out.mechanism is Blocker.SERVER_ERROR
        assert "recap_documents" in out.detail
        assert "NOT AN ABSENCE" in out.detail
    finally:
        store.close()


def test_grep_no_match_with_full_docket_page_still_certifies_verified_absence(tmp_path, monkeypatch):
    """Old behaviour could produce false negatives on partial previews; this
    guard must NOT over-block when the exact docket matched, the full docket
    HTML page was fetched with parsed entries, and Last Updated is present."""
    api_json = _search_payload([
        {
            "docket_id": 8001,
            "caseName": "Acme Corp v. Beta LLC",
            "docketNumber": "1:20-cv-00123",
            "docket_absolute_url": "/docket/8001/acme-v-beta/",
            "recap_documents": [
                {"entry_number": 1, "date_filed": "2026-09-10", "description": "COMPLAINT"},
            ],
        },
    ])

    def _fake_fetch(url, **kw):
        if "/api/rest/v4/search/" in url:
            return api_json, None
        return _SAMPLE_DOCKET_HTML, None

    monkeypatch.setattr(cl, "fetch", _fake_fetch)
    store, lim = _kit(tmp_path)
    try:
        out = cl.docket("dcd:1:20-cv-00123", grep_pattern="PRELIMINARY INJUNCTION",
                        store=store, limiter=lim, use_cache=False)
        assert isinstance(out, VerifiedAbsence)
        assert out.probes[0].params["entries_source"] == "docket-page"
        assert "Sept. 18, 2026" in out.searched
    finally:
        store.close()


def test_grep_match_in_partial_recap_documents_returns_hit_with_caveat(tmp_path, monkeypatch):
    """Old behaviour returned partial `recap_documents` hits with no warning,
    making an incomplete entry list indistinguishable from a full docket scan
    (so readers wrongly concluded no other matching entries existed)."""
    api_json = _search_payload([
        {
            "docket_id": 9001,
            "caseName": "Acme Corp v. Beta LLC",
            "docketNumber": "1:20-cv-00123",
            "docket_absolute_url": "/docket/9001/acme-v-beta/",
            "dateModified": "2026-09-18",
            "recap_documents": [
                {"entry_number": 1, "date_filed": "2026-09-10", "description": "COMPLAINT for injunctive relief"},
            ],
        },
    ])

    def _fake_fetch(url, **kw):
        if "/api/rest/v4/search/" in url:
            return api_json, None
        return None, AccessBlocker(
            query=kw.get("query", ""),
            mechanism=Blocker.FORBIDDEN,
            url=url,
            detail="HTTP 403",
        )

    monkeypatch.setattr(cl, "fetch", _fake_fetch)
    store, lim = _kit(tmp_path)
    try:
        out = cl.docket("dcd:1:20-cv-00123", grep_pattern="COMPLAINT",
                        store=store, limiter=lim, use_cache=False)
        assert isinstance(out, Hit)
        assert len(out.results) == 1
        assert out.probes[0].params["entries_source"] == "recap_documents (partial)"
        caveat = out.results[0].meta.get("entity_caveat") or ""
        assert "partial" in caveat.lower()
        assert "recap_documents" in caveat
    finally:
        store.close()
