"""Regression tests for GitHub issue #44: renamed upstream row fields must never
become a clean VerifiedAbsence on non-bulk sources that filter rows client-side.
"""
from __future__ import annotations

import json

import pytest

from proviso.core import http as core_http
from proviso.core.results import AccessBlocker, Blocker, Hit, VerifiedAbsence
from proviso.core.source import require_row_fields
from proviso.sources import courtlistener, kev, lda, nonprofit, osv, samgov, sec


# ---------------------------------------------------------------------------
# Unit tests for require_row_fields
# ---------------------------------------------------------------------------

def test_require_row_fields_all_present_passes():
    """Valid rows carrying all required keys must pass so legitimate empty searches still certify absence.

    Without a clean pass path on healthy schemas, the guard would over-block
    every source it protects.
    """
    rows = [{"cveID": f"CVE-2024-{i:04d}", "vendorProject": "Acme"} for i in range(10)]
    require_row_fields(rows, ("cveID", "vendorProject"), source="kev")


def test_require_row_fields_more_than_half_missing_raises():
    """Rows where >50% lack required keys indicate upstream schema drift, not an empty corpus.

    Previously, client-side filters read missing keys via `.get()`, silently
    dropped every row, and turned schema drift into a false-negative VerifiedAbsence.
    """
    # Exactly half present (2/4 == 0.5) is allowed by default min_fraction=0.5
    half_rows = [
        {"cveID": "CVE-2024-0001"},
        {"cveID": "CVE-2024-0002"},
        {"cve_id": "CVE-2024-0003"},
        {"cve_id": "CVE-2024-0004"},
    ]
    require_row_fields(half_rows, ("cveID",), source="kev")

    # Fewer than half present (1/4 == 0.25 < 0.5) must raise ValueError
    bad_rows = [
        {"cveID": "CVE-2024-0001"},
        {"cve_id": "CVE-2024-0002"},
        {"cve_id": "CVE-2024-0003"},
        {"cve_id": "CVE-2024-0004"},
    ]
    with pytest.raises(
        ValueError,
        match=r"kev: 1/4 rows carry \('cveID',\) -- upstream row schema changed; NOT an absence",
    ):
        require_row_fields(bad_rows, ("cveID",), source="kev")


def test_require_row_fields_any_of():
    """With any_of=True, rows carrying at least one expected key pass while wholly renamed rows fail.

    Sources that filter across alternative columns (e.g. vendorProject or product)
    would otherwise drop every row and certify VerifiedAbsence when all of those
    columns are renamed.
    """
    rows_ok = [
        {"vendorProject": "Ivanti"},
        {"product": "Connect Secure"},
        {"other": "x"},
    ]
    require_row_fields(rows_ok, ("vendorProject", "product"), source="kev", any_of=True)

    rows_bad = [
        {"vendor_project": "Ivanti"},
        {"product_name": "Connect Secure"},
        {"vendorProject": "Ivanti"},
    ]
    with pytest.raises(
        ValueError,
        match=r"kev: 1/3 rows carry \('vendorProject', 'product'\) -- upstream row schema changed; NOT an absence",
    ):
        require_row_fields(rows_bad, ("vendorProject", "product"), source="kev", any_of=True)


def test_require_row_fields_zero_rows_passes():
    """Zero dict rows must be a no-op so empty-corpus handling stays with each source.

    Blocking on an empty list would wrongly break legitimate zero-row responses
    that each source already validates with its own envelope checks.
    """
    require_row_fields([], ("cveID",), source="kev")
    require_row_fields(["not-a-dict", 123, None], ("cveID",), source="kev")


def test_require_row_fields_empty_value_counts_as_present():
    """A key whose value is empty or None still proves the schema has not been renamed.

    Treating empty values as missing keys would cause false blockers on legitimate
    records that happen to have blank optional fields.
    """
    rows = [
        {"cveID": "", "vendorProject": None},
        {"cveID": "CVE-2024-0001", "vendorProject": ""},
        {"cveID": "", "vendorProject": []},
    ]
    require_row_fields(rows, ("cveID", "vendorProject"), source="kev")


# ---------------------------------------------------------------------------
# KEV
# ---------------------------------------------------------------------------

def test_kev_renamed_keys_1400_rows_returns_access_blocker(monkeypatch, kit):
    """A 1,400-row KEV catalog with renamed fields must fail closed as AccessBlocker.

    Previously, `_parse_kev` read `cveID`/`vendorProject`/`product` via `.get()`,
    dropped all 1,400 rows, returned `RecognizedEmpty`, and certified a false
    `VerifiedAbsence` claiming Ivanti had no CISA KEV entries.
    """
    store, limiter = kit
    catalog = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "vulnerabilities": [
            {
                "cve_id": f"CVE-2024-{i:05d}",
                "vendor_project": "Ivanti" if i == 0 else f"Vendor {i}",
                "product_name": "Connect Secure" if i == 0 else f"Product {i}",
                "vuln_name": "Command Injection",
                "short_desc": "Critical vulnerability",
                "ransomware_use": "Known",
            }
            for i in range(1400)
        ],
    }
    body = json.dumps(catalog)
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (body, None))

    out = kev.search("Ivanti", store=store, limiter=limiter, use_cache=False)

    assert not isinstance(out, VerifiedAbsence)
    assert isinstance(out, AccessBlocker)
    assert out.mechanism is Blocker.SERVER_ERROR
    assert "payload shape changed" in out.detail.lower()
    assert "0/1400" in out.detail

    # Also verify keeping `cveID` while renaming `vendorProject`/`product` still fails closed.
    partial_drift = json.dumps({
        "title": "CISA KEV",
        "vulnerabilities": [
            {
                "cveID": f"CVE-2024-{i:05d}",
                "vendor_project": "Ivanti",
                "product_name": "Connect Secure",
            }
            for i in range(50)
        ],
    })
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (partial_drift, None))
    out2 = kev.search("Ivanti", store=store, limiter=limiter, use_cache=False)
    assert not isinstance(out2, VerifiedAbsence)
    assert isinstance(out2, AccessBlocker)
    assert out2.mechanism is Blocker.SERVER_ERROR
    assert "vendorProject" in out2.detail


def test_kev_ransomware_only_renamed_key_returns_access_blocker(monkeypatch, kit):
    """Renaming `knownRansomwareCampaignUse` under `ransomware_only=True` must not certify absence.

    Previously, `ransom.lower() != 'known'` filtered out every row when the
    ransomware field was renamed, reporting VerifiedAbsence for known ransomware CVEs.
    """
    store, limiter = kit
    catalog = {
        "title": "CISA KEV",
        "vulnerabilities": [
            {
                "cveID": f"CVE-2024-{i:05d}",
                "vendorProject": "Ivanti",
                "product": "Connect Secure",
                "x_knownRansomwareCampaignUse": "Known",
            }
            for i in range(20)
        ],
    }
    body = json.dumps(catalog)
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (body, None))

    out = kev.search("Ivanti", ransomware_only=True, store=store, limiter=limiter, use_cache=False)

    assert not isinstance(out, VerifiedAbsence)
    assert isinstance(out, AccessBlocker)
    assert out.mechanism is Blocker.SERVER_ERROR


def test_kev_valid_catalog_no_match_is_absence_and_match_is_hit(monkeypatch, kit):
    """A correctly shaped KEV catalog must still certify VerifiedAbsence on a real miss and Hit on a match.

    Ensures the schema guard only trips on renamed keys and never over-blocks valid catalogs.
    """
    store, limiter = kit
    catalog = {
        "title": "CISA KEV",
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-21887",
                "vendorProject": "Ivanti",
                "product": "Connect Secure",
                "vulnerabilityName": "Ivanti Connect Secure Command Injection",
                "shortDescription": "Command injection vulnerability.",
                "knownRansomwareCampaignUse": "Known",
            },
            {
                "cveID": "CVE-2023-0001",
                "vendorProject": "Acme",
                "product": "Widget",
                "vulnerabilityName": "Acme Widget Bug",
                "shortDescription": "Buffer overflow.",
                "knownRansomwareCampaignUse": "Unknown",
            },
        ],
    }
    body = json.dumps(catalog)
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (body, None))

    miss = kev.search("NonexistentVendorXYZ", store=store, limiter=limiter, use_cache=False)
    assert isinstance(miss, VerifiedAbsence)

    hit = kev.search("Ivanti", store=store, limiter=limiter, use_cache=False)
    assert isinstance(hit, Hit)
    assert hit.results[0].meta["cve_id"] == "CVE-2024-21887"


# ---------------------------------------------------------------------------
# LDA (`--bill` client-side filtering)
# ---------------------------------------------------------------------------

def test_lda_bill_renamed_keys_returns_access_blocker(monkeypatch, kit):
    """Renamed `lobbying_activities` or activity `description` keys must fail closed when `--bill` filters client-side.

    Previously, `_activity_matches` read `filing.get('lobbying_activities')` and
    `a.get('description')`, silently yielding zero hits and returning a false
    `VerifiedAbsence` claiming the client never lobbied the bill.
    """
    store, limiter = kit

    # Case 1: lobbying_activities renamed on filing rows
    renamed_filings = json.dumps({
        "count": 10,
        "next": None,
        "results": [
            {
                "filing_uuid": f"u-{i}",
                "x_lobbying_activities": [{"description": "National Pain Care Policy Act (H.R. 2994)"}],
            }
            for i in range(10)
        ],
    })
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (renamed_filings, None))
    out1 = lda.search(client_name="Purdue", bill="H.R. 2994", store=store, limiter=limiter, use_cache=False)
    assert not isinstance(out1, VerifiedAbsence)
    assert isinstance(out1, AccessBlocker)
    assert out1.mechanism is Blocker.SERVER_ERROR

    # Case 2: description renamed inside lobbying_activities
    renamed_desc = json.dumps({
        "count": 10,
        "next": None,
        "results": [
            {
                "filing_uuid": f"u-{i}",
                "lobbying_activities": [{"x_description": "National Pain Care Policy Act (H.R. 2994)"}],
            }
            for i in range(10)
        ],
    })
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (renamed_desc, None))
    out2 = lda.search(client_name="Purdue", bill="H.R. 2994", store=store, limiter=limiter, use_cache=False)
    assert not isinstance(out2, VerifiedAbsence)
    assert isinstance(out2, AccessBlocker)
    assert out2.mechanism is Blocker.SERVER_ERROR


def test_lda_bill_valid_filings_no_overblocking(monkeypatch, kit):
    """Valid LDA filings with no matching bill (or empty activities lists) must still certify VerifiedAbsence.

    Ensures the schema guard preserves legitimate negatives and hits on healthy LDA responses.
    """
    store, limiter = kit
    valid_payload = json.dumps({
        "count": 2,
        "next": None,
        "results": [
            {
                "filing_uuid": "u-1",
                "client": {"name": "PURDUE PHARMA LP"},
                "registrant": {"name": "PURDUE PHARMA LP"},
                "filing_year": 2008,
                "filing_period": "first_quarter",
                "lobbying_activities": [{"description": "National Pain Care Policy Act (H.R. 2994)"}],
            },
            {
                "filing_uuid": "u-2",
                "client": {"name": "PURDUE PHARMA LP"},
                "registrant": {"name": "PURDUE PHARMA LP"},
                "filing_year": 2008,
                "filing_period": "second_quarter",
                "lobbying_activities": [],
            },
        ],
    })
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (valid_payload, None))

    miss = lda.search(client_name="Purdue", bill="H.R. 9999", store=store, limiter=limiter, use_cache=False)
    assert isinstance(miss, VerifiedAbsence)

    hit = lda.search(client_name="Purdue", bill="H.R. 2994", store=store, limiter=limiter, use_cache=False)
    assert isinstance(hit, Hit)
    assert len(hit.results) == 1


# ---------------------------------------------------------------------------
# Nonprofit (`by_ein` `--year` client-side filtering)
# ---------------------------------------------------------------------------

def test_nonprofit_by_ein_year_renamed_key_returns_access_blocker(monkeypatch, kit):
    """Renaming `tax_prd_yr` on Form 990 filing rows must fail closed when filtering by `year`.

    Previously, `f.get('tax_prd_yr') == year` dropped every filing and returned
    `RecognizedEmpty`, falsely certifying the nonprofit had no filing for that tax year.
    """
    store, limiter = kit
    payload = json.dumps({
        "organization": {"ein": 522166327, "name": "DONORS TRUST INC", "city": "ALEXANDRIA", "state": "VA"},
        "filings_with_data": [{"x_tax_prd_yr": 2024, "totrevenue": 1000} for _ in range(10)],
        "filings_without_data": [],
    })
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (payload, None))

    out = nonprofit.by_ein("52-2166327", year=2024, store=store, limiter=limiter, use_cache=False)
    assert not isinstance(out, VerifiedAbsence)
    assert isinstance(out, AccessBlocker)
    assert out.mechanism is Blocker.SERVER_ERROR


def test_nonprofit_by_ein_year_valid_no_overblocking(monkeypatch, kit):
    """Valid Form 990 filings carrying `tax_prd_yr` must still certify VerifiedAbsence on an unfiled year and Hit on a match.

    Confirms no over-blocking when upstream schema matches expectations.
    """
    store, limiter = kit
    payload = json.dumps({
        "organization": {"ein": 522166327, "name": "DONORS TRUST INC", "city": "ALEXANDRIA", "state": "VA"},
        "filings_with_data": [{"tax_prd_yr": 2024, "formtype": 0, "totrevenue": 1000}],
        "filings_without_data": [],
    })
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (payload, None))

    miss = nonprofit.by_ein("52-2166327", year=1998, store=store, limiter=limiter, use_cache=False)
    assert isinstance(miss, VerifiedAbsence)

    hit = nonprofit.by_ein("52-2166327", year=2024, store=store, limiter=limiter, use_cache=False)
    assert isinstance(hit, Hit)
    assert hit.results[0].meta["tax_year"] == 2024


# ---------------------------------------------------------------------------
# SAM.gov (`attachments`)
# ---------------------------------------------------------------------------

def test_samgov_attachments_renamed_keys_returns_access_blocker(monkeypatch, kit):
    """Renaming `attachments`/`resourceId` in `opportunityAttachmentList` must fail closed.

    Previously, every group dict was skipped and `if not files:` returned
    `RecognizedEmpty`, falsely certifying that a solicitation had no attachments.
    """
    store, limiter = kit
    payload = json.dumps({
        "_embedded": {
            "opportunityAttachmentList": [
                {"x_attachments": [{"x_resourceId": f"res-{i}", "x_name": "sow.pdf"}]}
                for i in range(10)
            ]
        }
    })
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (payload, None))

    out = samgov.attachments("opp123", store=store, limiter=limiter, use_cache=False)
    assert not isinstance(out, VerifiedAbsence)
    assert isinstance(out, AccessBlocker)
    assert out.mechanism is Blocker.SERVER_ERROR


def test_samgov_attachments_valid_no_overblocking(monkeypatch, kit):
    """Valid SAM.gov attachment groups with empty `attachments: []` must still certify VerifiedAbsence, and real files return Hit.

    Confirms present-but-empty `attachments` lists are not over-blocked.
    """
    store, limiter = kit
    empty_group = json.dumps({"_embedded": {"opportunityAttachmentList": [{"attachments": []}]}})
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (empty_group, None))
    miss = samgov.attachments("opp123", store=store, limiter=limiter, use_cache=False)
    assert isinstance(miss, VerifiedAbsence)

    with_file = json.dumps({
        "_embedded": {
            "opportunityAttachmentList": [
                {"attachments": [{"resourceId": "res999", "name": "SOW.pdf", "accessLevel": "public"}]}
            ]
        }
    })
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (with_file, None))
    hit = samgov.attachments("opp123", store=store, limiter=limiter, use_cache=False)
    assert isinstance(hit, Hit)
    assert hit.results[0].meta["resource_id"] == "res999"


# ---------------------------------------------------------------------------
# OSV (`querybatch` coordinate lookup and `--lockfile`)
# ---------------------------------------------------------------------------

def test_osv_renamed_vuln_id_returns_access_blocker(monkeypatch, kit, tmp_path):
    """Renaming `id` on OSV `/v1/querybatch` vuln stubs must fail closed instead of certifying zero vulnerabilities.

    Previously, stubs missing `id` were filtered out in `_coord_post_transport`,
    `_parse_coord`, and `query_lockfile`, turning a schema change on vulnerable
    packages into a false-negative `VerifiedAbsence`.
    """
    store, limiter = kit
    drifted = json.dumps({
        "results": [
            {"vulns": [{"x_id": f"GHSA-0000-0000-{i:04d}", "x_modified": "2026-01-01T00:00:00Z"} for i in range(10)]}
        ]
    })
    monkeypatch.setattr(osv, "post_json", lambda *a, **k: (drifted, None))

    out_coord = osv.search("jinja2", ecosystem="PyPI", version="2.4.1", epss=False,
                           store=store, limiter=limiter, use_cache=False)
    assert not isinstance(out_coord, VerifiedAbsence)
    assert isinstance(out_coord, AccessBlocker)
    assert out_coord.mechanism is Blocker.SERVER_ERROR

    req_file = tmp_path / "requirements.txt"
    req_file.write_text("jinja2==2.4.1\n", encoding="utf-8")
    out_lock = osv.query_lockfile(req_file, epss=False, store=store, limiter=limiter, use_cache=False)
    assert not isinstance(out_lock, VerifiedAbsence)
    assert isinstance(out_lock, AccessBlocker)
    assert out_lock.mechanism is Blocker.SERVER_ERROR


def test_osv_valid_empty_and_hit_no_overblocking(monkeypatch, kit, tmp_path):
    """Valid OSV empty results (`{"results": [{}]}`) must still certify VerifiedAbsence and valid stubs return Hit.

    Confirms the row-shape guard does not over-block healthy OSV querybatch responses.
    """
    store, limiter = kit
    monkeypatch.setattr(osv, "post_json", lambda *a, **k: ('{"results": [{}]}', None))
    miss = osv.search("httpx", ecosystem="PyPI", version="0.28.1", epss=False,
                      store=store, limiter=limiter, use_cache=False)
    assert isinstance(miss, VerifiedAbsence)

    req_file = tmp_path / "requirements.txt"
    req_file.write_text("httpx==0.28.1\n", encoding="utf-8")
    miss_lock = osv.query_lockfile(req_file, epss=False, store=store, limiter=limiter, use_cache=False)
    assert isinstance(miss_lock, VerifiedAbsence)

    def _post_hit(url, payload, **kw):
        if url.endswith("/v1/querybatch"):
            return json.dumps({"results": [{"vulns": [{"id": "GHSA-462w-v97r-4m45"}]}]}), None
        return json.dumps({"vulns": [{"id": "GHSA-462w-v97r-4m45", "summary": "Jinja2 issue"}]}), None

    monkeypatch.setattr(osv, "post_json", _post_hit)
    hit = osv.search("jinja2", ecosystem="PyPI", version="2.4.1", epss=False,
                     store=store, limiter=limiter, use_cache=False)
    assert isinstance(hit, Hit)
    assert hit.results[0].meta["id"] == "GHSA-462w-v97r-4m45"


# ---------------------------------------------------------------------------
# SEC (`company_tickers.json` roster & `submissions(..., forms=...)`)
# ---------------------------------------------------------------------------

def test_sec_renamed_ticker_title_and_renamed_form_return_access_blocker(monkeypatch, kit):
    """Renaming `ticker`/`title` in `company_tickers.json` or `form` in `filings.recent` must fail closed.

    Previously, keeping `cik_str` while renaming `ticker`/`title` produced a
    >=1,000-row roster of empty names that emitted `VerifiedAbsence` for every
    company lookup; likewise renaming `form` under `--forms` dropped every filing
    to `RecognizedEmpty`.
    """
    store, limiter = kit
    drifted_roster = json.dumps({
        str(i): {"cik_str": 100000 + i, "x_ticker": f"T{i:04d}", "x_title": "CORECIVIC, INC."}
        for i in range(sec.MIN_ROSTER_ROWS + 50)
    })
    monkeypatch.setattr(sec, "fetch", lambda *a, **k: (drifted_roster, None))
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (drifted_roster, None))

    out_roster = sec.submissions("CoreCivic", store=store, limiter=limiter, use_cache=False)
    assert not isinstance(out_roster, VerifiedAbsence)
    assert isinstance(out_roster, AccessBlocker)
    assert out_roster.mechanism is Blocker.SERVER_ERROR

    drifted_sub = json.dumps({
        "name": "CORECIVIC, INC.",
        "filings": {
            "recent": {
                "accessionNumber": [f"0001070985-26-{i:06d}" for i in range(20)],
                "x_form": ["10-K"] * 20,
            }
        },
    })
    monkeypatch.setattr(sec, "fetch", lambda *a, **k: (drifted_sub, None))
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (drifted_sub, None))

    out_forms = sec.submissions("0001070985", forms="10-K", store=store, limiter=limiter, use_cache=False)
    assert not isinstance(out_forms, VerifiedAbsence)
    assert isinstance(out_forms, AccessBlocker)
    assert out_forms.mechanism is Blocker.SERVER_ERROR


def test_sec_submissions_forms_valid_no_overblocking(monkeypatch, kit):
    """Valid SEC submissions carrying `form` must still certify VerifiedAbsence on an unfiled form type and Hit on a match.

    Confirms the columnar `form` guard does not over-block valid CIK submissions.
    """
    store, limiter = kit
    sub = json.dumps({
        "name": "CORECIVIC, INC.",
        "filings": {
            "recent": {
                "accessionNumber": ["0001070985-26-000012"],
                "form": ["10-Q"],
                "filingDate": ["2026-08-05"],
            }
        },
    })
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (sub, None))

    miss = sec.submissions("0001070985", forms="8-K", store=store, limiter=limiter, use_cache=False)
    assert isinstance(miss, VerifiedAbsence)

    hit = sec.submissions("0001070985", forms="10-Q", store=store, limiter=limiter, use_cache=False)
    assert isinstance(hit, Hit)
    assert hit.results[0].meta["form"] == "10-Q"


# ---------------------------------------------------------------------------
# CourtListener (`docket(..., grep_pattern=...)` over API `recap_documents`)
# ---------------------------------------------------------------------------
