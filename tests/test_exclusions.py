"""Tests for SAM.gov Federal Exclusions bulk & live v4 API client (#21)."""
from __future__ import annotations

import io
import json
from pathlib import Path
import zipfile

from proviso.cli import EXIT_USAGE, main
from proviso.core import bulk as core_bulk
from proviso.core import conformance, doctor, investigate, limits
from proviso.core.http import use_transport
from proviso.core.store import Store
from proviso.core.results import AccessBlocker, Blocker, Hit, VerifiedAbsence
from proviso.sources import exclusions


CSV_HEADER = (
    "Classification,Name,Prefix,First,Middle,Last,Suffix,Address 1,Address 2,"
    "City,State/Province,Country,Zip Code,Unique Entity ID,DUNS,CAGE,SAM Number,"
    "Excluding Agency,Exclusion Program,Exclusion Type,CT Code,Active Date,"
    "Termination Date,Record Status,Cross-Reference,Additional Comments\n"
)

SAMPLE_CSV = CSV_HEADER + (
    'Firm,Acme Security Contractors LLC,,,,,,,,Reston,VA,USA,20190,VG1HDQR1Y1P5,,4ZVJ2,S4MR3Q101,GSA,Reciprocal,Ineligible (Proceedings Completed),01,01/15/2025,Indefinite,Active,"AKA: Acme Defense Holdings",\n'
    'Individual,,Mr.,John,Q,Contractor,,,,Alexandria,VA,USA,22314,,,,S4MR3Q102,DOD,NonProcurement,Prohibition/Restriction,02,02/01/2025,Indefinite,Active,"DBA: John Q Exec",\n'
    'Firm,Expired Old Builders Inc,,,,,,,,Austin,TX,USA,78701,AB12CD34EF56,,9XYZ1,S4MR3Q103,HHS,Procurement,Ineligible (Proceedings Expired),03,01/01/2018,01/01/2020,Inactive,,\n'
)


def _zip_bytes(csv_text: str = SAMPLE_CSV) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("SAM_Exclusions_Public_Extract_V2.CSV", csv_text)
    return buf.getvalue()


class _FakeExclusionsTransport:
    def __init__(self, *, listfiles_body: str | None = None, zip_payload: bytes | None = None, v4_fn=None):
        self.listfiles_body = listfiles_body or json.dumps({
            "_embedded": {
                "customS3ObjectSummaryList": [
                    {"key": "Exclusions/Public V2/SAM_Exclusions_Public_Extract_V2_26336.ZIP"}
                ]
            }
        })
        self.zip_payload = zip_payload if zip_payload is not None else _zip_bytes()
        self.v4_fn = v4_fn
        self.calls: list[dict] = []

    def get(self, url: str, *, source: str, query: str = "", headers=None, **kw):
        self.calls.append({"method": "GET", "url": url, "headers": headers or {}, "source": source})
        if "api.sam.gov/entity-information/v4/exclusions" in url:
            if self.v4_fn is not None:
                return self.v4_fn(url, headers=headers or {})
            return json.dumps({"totalRecords": 0, "excludedEntity": []}), None
        return self.listfiles_body, None

    def post_json(self, url: str, payload: dict, *, source: str, query: str = "", **kw):
        raise AssertionError("exclusions should not POST JSON")

    def download_file(self, url: str, dest: Path, *, source: str, query: str, **kw):
        self.calls.append({"method": "DOWNLOAD", "url": url, "dest": str(dest), "source": source})
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(self.zip_payload)
        return dest, None


def test_source_hosts_prefix_order():
    assert limits.bucket_for_url("https://sam.gov/api/prod/fileextractservices/v1/api/listfiles?domain=Exclusions") == "exclusions"
    assert limits.bucket_for_url("https://sam.gov/api/prod/fileextractservices/v1/api/download/Exclusions/Public%20V2/x.ZIP") == "exclusions"
    assert limits.bucket_for_url("https://api.sam.gov/entity-information/v4/exclusions?ueiSAM=VG1HDQR1Y1P5") == "exclusions"
    assert limits.bucket_for_url("https://sam.gov/api/prod/sgs/v1/search?index=opp") == "samgov"


def test_uei_and_cli_validation_fails_fast_zero_calls(tmp_path, monkeypatch, capsys):
    tr = _FakeExclusionsTransport()
    with Store(tmp_path / "store.db") as st, use_transport(tr):
        # 9-digit DUNS or malformed string fails fast with WRONG_ID_TYPE and 0 HTTP calls
        out_duns = exclusions.by_uei("123456789", store=st, cache_dir=tmp_path / "excl")
        out_alpha = exclusions.search("", uei="ONLYLETTERSAA", store=st, cache_dir=tmp_path / "excl")
        out_cage = exclusions.search("", cage="BAD", store=st, cache_dir=tmp_path / "excl")
        for out in (out_duns, out_alpha, out_cage):
            assert isinstance(out, AccessBlocker)
            assert out.mechanism == Blocker.WRONG_ID_TYPE
    assert tr.calls == []

    monkeypatch.setenv("PROVISO_STORE_PATH", str(tmp_path / "cli_store.db"))
    assert main(["exclusions"]) == EXIT_USAGE
    assert "exclusions needs a query" in capsys.readouterr().err
    assert not (tmp_path / "cli_store.db").exists()


def test_bulk_indexing_firm_individual_aliases_inactive_and_caveats(tmp_path):
    excl_dir = tmp_path / "excl_bulk"
    tr = _FakeExclusionsTransport()

    with Store(tmp_path / "store.db") as st, use_transport(tr):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False

        # 1. Exact UEI match
        hit_uei = exclusions.by_uei("VG1HDQR1Y1P5", store=st, limiter=lim, cache_dir=excl_dir, use_cache=False)
        assert isinstance(hit_uei, Hit)
        assert len(hit_uei.results) == 1
        r0 = hit_uei.results[0]
        assert r0.meta["sam_number"] == "S4MR3Q101"
        assert r0.meta["cage"] == "4ZVJ2"
        assert r0.meta["excluding_agency"] == "GSA"
        assert st.get_record("exclusions:S4MR3Q101") is not None

        # 2. Cross-reference AKA alias lookup
        hit_aka = exclusions.search("Acme Defense Holdings", store=st, limiter=lim, cache_dir=excl_dir, use_cache=False)
        assert isinstance(hit_aka, Hit)
        assert hit_aka.results[0].meta["sam_number"] == "S4MR3Q101"

        # 3. Individual First/Middle/Last and Last First indexing + entity_caveat
        hit_ind = exclusions.search("Contractor John", classification="individual", store=st, limiter=lim, cache_dir=excl_dir, use_cache=False)
        assert isinstance(hit_ind, Hit)
        assert hit_ind.results[0].meta["sam_number"] == "S4MR3Q102"
        assert "omits SSN/TIN" in hit_ind.results[0].meta["entity_caveat"]

        # 4. Inactive / expired exclusion hidden by default, returned with include_inactive=True
        abs_exp = exclusions.search("Expired Old Builders", store=st, limiter=lim, cache_dir=excl_dir, use_cache=False)
        assert isinstance(abs_exp, VerifiedAbsence)
        assert any("sha256=" in c for c in abs_exp.caveats)
        assert any("exclusions indexed" in c for c in abs_exp.caveats)

        hit_exp = exclusions.search(
            "Expired Old Builders",
            include_inactive=True,
            store=st,
            limiter=lim,
            cache_dir=excl_dir,
            use_cache=False,
        )
        assert isinstance(hit_exp, Hit)
        assert hit_exp.results[0].meta["sam_number"] == "S4MR3Q103"
        assert hit_exp.results[0].meta["is_active"] is False

        # 5. CAGE + agency filters
        hit_cage = exclusions.search("", cage="4ZVJ2", agency="GSA", store=st, limiter=lim, cache_dir=excl_dir, use_cache=False)
        assert isinstance(hit_cage, Hit)
        assert hit_cage.results[0].meta["uei"] == "VG1HDQR1Y1P5"


def test_malformed_payloads_never_certify_absence(tmp_path):
    # 1. Malformed listfiles JSON ({})
    tr_bad_list = _FakeExclusionsTransport(listfiles_body="{}")
    with Store(tmp_path / "s1.db") as st, use_transport(tr_bad_list):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        out1 = exclusions.search("Acme", store=st, limiter=lim, cache_dir=tmp_path / "b1", use_cache=False)
        assert isinstance(out1, AccessBlocker)
        assert not isinstance(out1, VerifiedAbsence)

    # 2. HTML/garbage ZIP payload & header-without-rows / <50% valid rows
    for bad_bytes in (
        b"<!doctype html><html>Cloudflare</html>",
        b"PK-not-a-real-zip",
        _zip_bytes(CSV_HEADER + "Firm,,,,,,,,,,\n" * 3),
    ):
        tr_bad_zip = _FakeExclusionsTransport(zip_payload=bad_bytes)
        d = tmp_path / f"b_{abs(hash(bad_bytes))}"
        with Store(tmp_path / f"s_{abs(hash(bad_bytes))}.db") as st, use_transport(tr_bad_zip):
            lim = limits.Limiter(st)
            lim.wait_for_spacing = False
            out = exclusions.search("Acme", store=st, limiter=lim, cache_dir=d, use_cache=False)
            assert isinstance(out, AccessBlocker)
            assert out.mechanism == Blocker.SERVER_ERROR


def test_live_v4_api_secret_hygiene_and_unanswerable(tmp_path, monkeypatch):
    # Missing SAM_API_KEY -> AUTH_WALL
    monkeypatch.delenv("SAM_API_KEY", raising=False)
    with Store(tmp_path / "s0.db") as st:
        out_missing = exclusions.search("Acme", live_api=True, store=st)
        assert isinstance(out_missing, AccessBlocker)
        assert out_missing.mechanism == Blocker.AUTH_WALL

    secret = "sam-secret-key-998877"
    monkeypatch.setenv("SAM_API_KEY", secret)

    def _v4_resp(url: str, headers: dict):
        assert headers.get("X-Api-Key") == secret
        assert secret not in url
        if "UEIUNANSW123" in url:
            return json.dumps({"totalRecords": 3, "excludedEntity": []}), None
        if "ZEROCORP" in url.upper():
            return json.dumps({"totalRecords": 0, "excludedEntity": []}), None
        return json.dumps({
            "totalRecords": 1,
            "excludedEntity": [{
                "exclusionIdentification": {
                    "samNumber": "S4MR99001",
                    "name": "Live Debarred Co",
                    "ueiSAM": "VG1HDQR1Y1P5",
                    "cageCode": "4ZVJ2",
                },
                "exclusionDetails": {
                    "classificationType": "Firm",
                    "excludingAgencyCode": "DOD",
                    "exclusionProgram": "Reciprocal",
                    "exclusionType": "Ineligible (Proceedings Completed)",
                },
                "exclusionActions": {
                    "listOfActions": [{"activateDate": "2025-03-01", "terminationDate": "Indefinite"}]
                },
                "exclusionPrimaryAddress": {"city": "Arlington", "stateOrProvinceCode": "VA", "countryCode": "USA"},
            }],
        }), None

    tr = _FakeExclusionsTransport(v4_fn=_v4_resp)
    with Store(tmp_path / "s_v4.db") as st, use_transport(tr):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        hit = exclusions.search("Live Debarred", live_api=True, store=st, limiter=lim)
        assert isinstance(hit, Hit)
        assert hit.results[0].meta["sam_number"] == "S4MR99001"
        assert secret not in hit.probes[0].endpoint

        unans = exclusions.search("", uei="UEIUNANSW123", live_api=True, store=st, limiter=lim, use_cache=False)
        assert isinstance(unans, AccessBlocker)

        v_abs = exclusions.search("ZEROCORP", live_api=True, store=st, limiter=lim, use_cache=False)
        assert isinstance(v_abs, VerifiedAbsence)
        assert secret not in v_abs.probes[0].endpoint

    # Confirm secret never leaked into store.db
    raw_db = (tmp_path / "s_v4.db").read_bytes()
    assert secret.encode() not in raw_db


def test_readonly_bulk_status_doctor_and_bulk_warm(tmp_path, monkeypatch):
    excl_dir = tmp_path / "ro_excl"
    monkeypatch.setenv("PROVISO_EXCLUSIONS_DIR", str(excl_dir))
    monkeypatch.setenv("PROVISO_STORE_PATH", str(tmp_path / "doc_store.db"))

    status_before = core_bulk.inspect_bulk_status("exclusions")
    assert status_before["bulk_ready"] is False
    assert not excl_dir.exists()

    diag = doctor.collect_diagnostics()
    assert "exclusions" in diag["storage"]["bulk_dirs"]
    assert diag["storage"]["bulk_dirs"]["exclusions"]["bulk_ready"] is False
    assert not excl_dir.exists()

    tr = _FakeExclusionsTransport()
    with Store(tmp_path / "warm.db") as st, use_transport(tr):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        rep = core_bulk.warm_bulk_source("exclusions", store=st, limiter=lim)
    assert rep["ok"] is True
    assert rep["bulk_ready"] is True
    assert core_bulk.inspect_bulk_status("exclusions")["bulk_ready"] is True


def test_investigate_uei_pivot_and_conformance(tmp_path, monkeypatch):
    excl_dir = tmp_path / "inv_excl"
    monkeypatch.setenv("PROVISO_EXCLUSIONS_DIR", str(excl_dir))
    monkeypatch.delenv("SAM_API_KEY", raising=False)

    from proviso.sources import usaspending

    # Warm exclusions bulk index first
    tr = _FakeExclusionsTransport()
    with Store(tmp_path / "warm_inv.db") as st, use_transport(tr):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        assert core_bulk.warm_bulk_source("exclusions", store=st, limiter=lim)["ok"] is True

        monkeypatch.setattr(
            usaspending,
            "_post",
            lambda endpoint, payload: (
                {
                    "results": [
                        {
                            "Award ID": "70B03C26P000001",
                            "Recipient Name": "Acme Security Contractors LLC",
                            "Awarding Agency": "GSA (UEI VG1HDQR1Y1P5)",
                            "Award Amount": 250000.0,
                            "generated_internal_id": "CONT_AWD_70B03",
                        }
                    ],
                    "page_metadata": {"hasNext": False},
                },
                None,
            ),
        )
        rep = investigate.run_investigation(
            "Acme Security",
            sources=["usaspending"],
            store=st,
            limiter=lim,
            use_cache=False,
        )

    assert "VG1HDQR1Y1P5" in rep["pivots"]["uei"]
    assert "exclusions:uei:VG1HDQR1Y1P5" in rep["pivot_outcomes"]
    piv_res = rep["pivot_outcomes"]["exclusions:uei:VG1HDQR1Y1P5"]
    assert piv_res["outcome"] == "Hit"
    assert piv_res["results"][0]["meta"]["sam_number"] == "S4MR3Q101"

    chk = conformance.check_source("exclusions")
    assert chk["passed"] is True, chk["errors"]


def test_fuzzy_fts_fallback_and_live_v4_exact_semantics(tmp_path, monkeypatch):
    """Fuzzy FTS5 must not miss near-misses via full-scan fallback, and live v4 enforces exact_only / exact_match_supported."""
    excl_dir = tmp_path / "fuzzy_excl"
    monkeypatch.setenv("PROVISO_EXCLUSIONS_DIR", str(excl_dir))
    monkeypatch.delenv("SAM_API_KEY", raising=False)

    csv_custom = (
        "Classification,Name,First,Middle,Last,Address 1,Address 2,City,State/Province,Country,Zip Code,"
        "Unique Entity ID,Duns,CAGE,SAM Number,Excluding Agency,Exclusion Program,Exclusion Type,CT Code,"
        "Active Date,Termination Date,Record Status,Cross-Reference,Additional Comments\n"
        'Individual,,Mohammad,,Al-Rashid,,,Alexandria,VA,USA,22314,,,,S4MR3Q701,DOD,Reciprocal,Ineligible,01,01/15/2025,Indefinite,Active,,\n'
        'Individual,,Mohammed,,Unrelated,,,Alexandria,VA,USA,22314,,,,S4MR3Q702,DOD,Reciprocal,Ineligible,01,01/15/2025,Indefinite,Active,,\n'
    )
    conn = exclusions.conn_for(excl_dir)
    try:
        ents, als = exclusions.parse_exclusions_payload(csv_custom, filename="custom.csv")
        exclusions.index_exclusions_data(conn, ents, als, sha256="abc", filename="custom.csv")
    finally:
        conn.close()

    with Store(tmp_path / "fuz.db") as st:
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        # Querying "Mohammed Al-Rashid" must match S4MR3Q701 even though S4MR3Q702 shares "Mohammed"
        hit = exclusions.search("Mohammed Al-Rashid", cache_dir=excl_dir, store=st, limiter=lim, use_cache=False)
        assert isinstance(hit, Hit)
        assert any(r.meta.get("sam_number") == "S4MR3Q701" for r in hit.results)

    # Live v4 exact_match_supported=False for name query, True for exact_only or uei
    monkeypatch.setenv("SAM_API_KEY", "SECRET-KEY-TEST")
    v4_multi = json.dumps({
        "totalRecords": 1,
        "excludedEntity": [{
            "exclusionIdentification": {"samNumber": "S4MR3Q888", "name": "Alpha Beta Holdings LLC", "ueiSAM": "VG1HDQR1Y1P5"},
            "exclusionDetails": {"classificationType": "Firm", "excludingAgencyCode": "GSA"},
            "exclusionActions": {"listOfActions": [{"activateDate": "2025-01-15", "terminationDate": "Indefinite"}]},
            "exclusionPrimaryAddress": {"city": "Boston", "stateOrProvinceCode": "MA", "countryCode": "USA"},
        }],
    })

    class _V4ExactTransport:
        def get(self, url, **kw):
            return v4_multi, None

        def post_json(self, url, payload, **kw):
            return "{}", None

        def download_file(self, url, dest, **kw):
            return dest, None

    with Store(tmp_path / "v4ex.db") as st2, use_transport(_V4ExactTransport()):
        lim2 = limits.Limiter(st2)
        lim2.wait_for_spacing = False
        fuzzy_out = exclusions.search("Alpha Beta", live_api=True, store=st2, limiter=lim2, use_cache=False)
        assert isinstance(fuzzy_out, Hit)
        assert fuzzy_out.probes[0].exact_match_supported is False

        exact_miss = exclusions.search(
            "Alpha Beta", live_api=True, exact_only=True, store=st2, limiter=lim2, use_cache=False
        )
        assert isinstance(exact_miss, VerifiedAbsence)
        assert exact_miss.probes[0].exact_match_supported is True
