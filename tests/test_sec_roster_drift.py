"""Regression tests for GitHub issue #49: SEC roster schema drift must never become VerifiedAbsence."""
from __future__ import annotations

import json

from proviso.core import http as core_http
from proviso.core.results import AccessBlocker, Blocker, Hit, VerifiedAbsence
from proviso.core.store import cache_key
from proviso.sources import sec

ROSTER_KEY = cache_key(f"{sec.SOURCE}:tickers:v1", "all")


def _make_valid_roster(count: int, *, include: tuple[int, str, str] | None = None) -> dict[str, dict]:
    rows = {
        str(i): {
            "cik_str": 100000 + i,
            "ticker": f"T{i:04d}",
            "title": f"SYNTHETIC ISSUER {i} CORP",
        }
        for i in range(count)
    }
    if include is not None:
        cik_int, ticker, title = include
        rows[str(count)] = {"cik_str": cik_int, "ticker": ticker, "title": title}
    return rows


def _stub_tickers(monkeypatch, payload_text: str):
    def _fake_fetch(url, **kw):
        assert "company_tickers.json" in url, f"unexpected fetch URL: {url}"
        return payload_text, None

    monkeypatch.setattr(sec, "fetch", _fake_fetch)
    monkeypatch.setattr(core_http, "fetch", _fake_fetch)


def _assert_parse_blocker_and_uncached(out, store):
    assert not isinstance(out, VerifiedAbsence)
    assert isinstance(out, AccessBlocker)
    assert out.mechanism == Blocker.SERVER_ERROR
    assert out.url == sec.TICKERS_URL
    assert out.coverage.queried == [sec.SOURCE]
    assert out.coverage.errored == {sec.SOURCE: "parse"}
    assert "payload shape changed" in out.detail.lower()
    assert "not an absence" in out.detail.lower()
    assert store.get(ROSTER_KEY) is None


def test_error_object_payload_is_blocker_not_absence(monkeypatch, kit):
    """An HTTP 200 JSON error object is an upstream failure, not an issuer directory.

    Reporting VerifiedAbsence here would falsely certify that the company has no
    SEC filings when we never obtained a roster to search against.
    """
    store, limiter = kit
    _stub_tickers(monkeypatch, json.dumps({"error": "Request rate threshold exceeded"}))

    out = sec.submissions("Some Company Name", store=store, limiter=limiter)

    _assert_parse_blocker_and_uncached(out, store)


def test_empty_object_payload_is_blocker_not_absence(monkeypatch, kit):
    """An empty JSON object `{}` carries zero SEC issuers, which is impossible for EDGAR.

    Certifying VerifiedAbsence from an empty directory would falsely claim no
    company matches and poison the cache for 24 hours.
    """
    store, limiter = kit
    _stub_tickers(monkeypatch, "{}")

    out = sec.submissions("Some Company Name", store=store, limiter=limiter)

    _assert_parse_blocker_and_uncached(out, store)


def test_empty_list_payload_is_blocker_not_absence(monkeypatch, kit):
    """An empty JSON list `[]` cannot represent SEC's ~10k-issuer directory.

    Treating an empty list as a valid corpus would turn an upstream empty
    response into a false-negative VerifiedAbsence for every company name lookup.
    """
    store, limiter = kit
    _stub_tickers(monkeypatch, "[]")

    out = sec.submissions("Some Company Name", store=store, limiter=limiter)

    _assert_parse_blocker_and_uncached(out, store)


def test_renamed_keys_payload_is_blocker_not_absence(monkeypatch, kit):
    """If SEC renames `cik_str`/`ticker`/`title`, filtering yields an empty roster without raising.

    Reporting VerifiedAbsence when 0 of 2,000 rows matched our expected schema
    would misattribute our own parser mismatch to the company not existing.
    """
    store, limiter = kit
    drifted = {
        str(i): {"cik": i + 1, "ticker_symbol": f"X{i}", "name": f"Company {i}"}
        for i in range(2000)
    }
    _stub_tickers(monkeypatch, json.dumps(drifted))

    out = sec.submissions("Some Company Name", store=store, limiter=limiter)

    _assert_parse_blocker_and_uncached(out, store)


def test_half_valid_rows_payload_is_blocker_not_absence(monkeypatch, kit):
    """When only 50% of dict entries parse into valid rows, half the directory was silently dropped.

    Even with >= MIN_ROSTER_ROWS surviving rows, searching an incomplete half-parsed
    corpus cannot prove a missing company is absent from SEC EDGAR.
    """
    store, limiter = kit
    mixed = _make_valid_roster(sec.MIN_ROSTER_ROWS)
    for i in range(sec.MIN_ROSTER_ROWS):
        mixed[f"bad_{i}"] = {"cik_str": "not-a-cik", "ticker": f"B{i}", "title": f"BAD ROW {i}"}
    _stub_tickers(monkeypatch, json.dumps(mixed))

    out = sec.submissions("Some Company Name", store=store, limiter=limiter)

    _assert_parse_blocker_and_uncached(out, store)


def test_small_roster_below_default_min_is_blocker_not_absence(monkeypatch, kit):
    """A roster far smaller than the real ~10k SEC directory signals truncation or partial output.

    Using a truncated roster to emit VerifiedAbsence would falsely clear companies
    that simply fell outside the truncated slice.
    """
    assert sec.MIN_ROSTER_ROWS == 1000
    store, limiter = kit
    truncated = _make_valid_roster(200)
    _stub_tickers(monkeypatch, json.dumps(truncated))

    out = sec.submissions("Some Company Name", store=store, limiter=limiter)

    _assert_parse_blocker_and_uncached(out, store)


def test_cached_empty_roster_heals_via_refetch(monkeypatch, kit):
    """An empty roster cached by an older version must not keep producing false VerifiedAbsences.

    Treating a cached empty (or sub-minimum) roster as a cache miss lets the next
    lookup refetch a healthy directory and overwrite the poisoned cache entry.
    """
    store, limiter = kit
    store.put(ROSTER_KEY, sec.SOURCE, [], ttl_s=86400, is_metadata=True)

    healthy_roster = json.dumps(
        _make_valid_roster(
            sec.MIN_ROSTER_ROWS,
            include=(1070985, "CXW", "CORECIVIC, INC."),
        )
    )
    sub_json = json.dumps({
        "cik": "1070985",
        "name": "CORECIVIC, INC.",
        "tickers": ["CXW"],
        "sic": "8744",
        "sicDescription": "FACILITIES SUPPORT MANAGEMENT SERVICES",
        "filings": {
            "recent": {
                "accessionNumber": ["0001070985-26-000012"],
                "form": ["10-Q"],
                "filingDate": ["2026-08-05"],
                "reportDate": ["2026-06-30"],
                "primaryDocument": ["cxw-20260630.htm"],
                "primaryDocDescription": ["10-Q"],
            }
        },
    })
    ticker_fetches = 0

    def _fake_fetch(url, **kw):
        nonlocal ticker_fetches
        if "company_tickers.json" in url:
            ticker_fetches += 1
            return healthy_roster, None
        return sub_json, None

    monkeypatch.setattr(sec, "fetch", _fake_fetch)
    monkeypatch.setattr(core_http, "fetch", _fake_fetch)

    out = sec.submissions("CoreCivic", store=store, limiter=limiter, use_cache=False)

    assert isinstance(out, Hit)
    assert ticker_fetches == 1
    assert out.results[0].meta["cik"] == "0001070985"
    cached = store.get(ROSTER_KEY)
    assert isinstance(cached, list)
    assert len(cached) == sec.MIN_ROSTER_ROWS + 1


def test_cached_sub_minimum_roster_heals_via_refetch(monkeypatch, kit):
    """A small roster below MIN_ROSTER_ROWS cached by an older build is incomplete and cannot prove absence.

    Refetching when the cached list falls below MIN_ROSTER_ROWS prevents a
    truncated cache entry from causing silent false negatives for 24 hours.
    """
    store, limiter = kit
    store.put(
        ROSTER_KEY,
        sec.SOURCE,
        [{"cik": "0000000001", "ticker": "AAA", "title": "ONLY ONE CORP"}],
        ttl_s=86400,
        is_metadata=True,
    )

    healthy_roster = json.dumps(_make_valid_roster(sec.MIN_ROSTER_ROWS + 5))
    ticker_fetches = 0

    def _fake_fetch(url, **kw):
        nonlocal ticker_fetches
        assert "company_tickers.json" in url
        ticker_fetches += 1
        return healthy_roster, None

    monkeypatch.setattr(sec, "fetch", _fake_fetch)
    monkeypatch.setattr(core_http, "fetch", _fake_fetch)

    out = sec.submissions("Some Company Name", store=store, limiter=limiter)

    assert isinstance(out, VerifiedAbsence)
    assert ticker_fetches == 1
    cached = store.get(ROSTER_KEY)
    assert isinstance(cached, list)
    assert len(cached) == sec.MIN_ROSTER_ROWS + 5


def test_valid_large_roster_with_no_match_returns_verified_absence(monkeypatch, kit):
    """A valid, full-sized roster genuinely searched without a match must still yield VerifiedAbsence.

    Over-blocking healthy rosters would destroy legitimate negative answers; a
    valid directory of >= MIN_ROSTER_ROWS issuers proves the name is not listed there.
    """
    store, limiter = kit
    healthy = _make_valid_roster(sec.MIN_ROSTER_ROWS + 200)
    _stub_tickers(monkeypatch, json.dumps(healthy))

    out = sec.submissions("Some Company Name", store=store, limiter=limiter)

    assert isinstance(out, VerifiedAbsence)
    cached = store.get(ROSTER_KEY)
    assert isinstance(cached, list)
    assert len(cached) == sec.MIN_ROSTER_ROWS + 200
