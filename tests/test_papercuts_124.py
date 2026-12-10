"""Focused offline regression tests for GitHub issue #124 output papercuts (items 3-6)."""
from __future__ import annotations

import json
from pathlib import Path

from proviso import cli
from proviso.core import archive as archive_mod
from proviso.core import doctor as doctor_mod
from proviso.core import http as core_http
from proviso.core import store as store_mod
from proviso.core.limits import Limiter
from proviso.core.results import Coverage, Hit, Result
from proviso.core.store import Store
from proviso.sources import lda, usaspending as usa


# ---- Item 3: usaspending --count reads plainly as a count, not a page --------


def test_usaspending_count_header_reads_plainly_without_page_framing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        usa,
        "_post",
        lambda p, b, timeout=45.0: (
            {"results": {"contracts": 250, "idvs": 15, "grants": 0, "loans": 0}},
            None,
        ),
    )

    rc = cli.main(["usaspending", "CoreCivic", "--count"])
    out = capsys.readouterr().out
    assert rc == cli.EXIT_HIT
    assert "count:    265 matching awards (by award type: contracts: 250, idvs: 15)" in out
    assert "results:  1 of" not in out
    assert "this page only" not in out
    assert "cite 265, not 1" not in out

    # JSON preserves existing keys and marks count rows explicitly.
    rc_json = cli.main(["--json", "usaspending", "CoreCivic", "--count"])
    payload = json.loads(capsys.readouterr().out)
    assert rc_json == cli.EXIT_HIT
    assert payload["outcome"] == "Hit"
    assert payload["total_matches"] == 265
    assert payload["results"][0]["meta"]["total_awards"] == 265
    assert payload["results"][0]["meta"]["by_type"]["contracts"] == 250
    assert payload["results"][0]["meta"]["is_count"] is True


def test_usaspending_count_singular_and_regular_paged_hits_unchanged(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        usa,
        "_post",
        lambda p, b, timeout=45.0: ({"results": {"contracts": 1}}, None),
    )
    rc = cli.main(["usaspending", "SingleAward LLC", "--count"])
    out = capsys.readouterr().out
    assert rc == cli.EXIT_HIT
    assert "count:    1 matching award (by award type: contracts: 1)" in out
    assert "results:" not in out

    # Regular paged Hit (not a count query) still emits the page-vs-total warning.
    paged = Hit(
        query="Acme",
        coverage=Coverage(queried=["fedreg"], responsive=["fedreg"]),
        results=[
            Result(url="https://ex/1", title="R1", source="fedreg", meta={"total_matches": 40}),
            Result(url="https://ex/2", title="R2", source="fedreg", meta={}),
        ],
    )
    cli._emit(paged, as_json=False)
    paged_out = capsys.readouterr().out
    assert "results:  2 of 40 total_matches  (this page only -- cite 40, not 2)" in paged_out


# ---- Item 4: usaspending listing without --count prints total hint -----------


def test_usaspending_listing_with_more_pages_prints_count_hint_with_single_request(monkeypatch, capsys):
    calls: list[str] = []

    def fake_post(path, body, timeout=45.0):
        calls.append(path)
        return (
            {
                "results": [
                    {
                        "Award ID": "70CDCR20FR000001",
                        "Recipient Name": "CORECIVIC, INC.",
                        "Awarding Agency": "Department of Homeland Security",
                        "Award Amount": 1_000_000.0,
                        "internal_id": 1001,
                    }
                ],
                "page_metadata": {"hasNext": True, "page": body.get("page", 1)},
            },
            None,
        )

    monkeypatch.setattr(usa, "_post", fake_post)
    rc = cli.main(["usaspending", "CoreCivic"])
    out = capsys.readouterr().out
    assert rc == cli.EXIT_HIT
    assert len(calls) == 1, "listing must not issue a second count request by default"
    assert "results:  1" in out
    assert "more:     yes (pass --page 2)" in out
    assert "total:    not reported by this endpoint -- pass --count for real totals by award type" in out


def test_usaspending_listing_no_hint_on_last_page_or_idv_orders(monkeypatch, capsys):
    # Last page (hasNext=False): no more: or total: hint.
    monkeypatch.setattr(
        usa,
        "_post",
        lambda p, b, timeout=45.0: (
            {
                "results": [
                    {
                        "Award ID": "70CDCR20FR000001",
                        "Recipient Name": "CORECIVIC, INC.",
                        "internal_id": 1001,
                    }
                ],
                "page_metadata": {"hasNext": False, "page": 1},
            },
            None,
        ),
    )
    rc = cli.main(["usaspending", "CoreCivic"])
    out = capsys.readouterr().out
    assert rc == cli.EXIT_HIT
    assert "more:" not in out
    assert "total:" not in out

    # --idv with hasNext=True: --count does not apply to child orders, so omit the --count hint.
    monkeypatch.setattr(
        usa,
        "_post",
        lambda p, b, timeout=45.0: (
            {
                "results": [
                    {
                        "piid": "70CDCR21F0000001",
                        "recipient_name": "CORECIVIC, INC.",
                        "obligated_amount": 500_000.0,
                        "generated_internal_id": "CONT_AWD_1",
                    }
                ],
                "page_metadata": {"hasNext": True, "page": 1},
            },
            None,
        ),
    )
    rc_idv = cli.main(["usaspending", "--idv", "70CDCR20D00000011"])
    out_idv = capsys.readouterr().out
    assert rc_idv == cli.EXIT_HIT
    assert "more:     yes (pass --page 2)" in out_idv
    assert "pass --count" not in out_idv


# ---- Item 5: LDA filing period formatting ------------------------------------


def test_lda_filing_period_titles_read_clearly(tmp_path, monkeypatch):
    payload = {
        "count": 5,
        "next": None,
        "previous": None,
        "results": [
            {
                "filing_uuid": "u-q1",
                "client": {"name": "PURDUE PHARMA LP"},
                "registrant": {"name": "PURDUE PHARMA, LP"},
                "filing_year": 2008,
                "filing_period": "first_quarter",
                "filing_period_display": "1st Quarter (Jan 1 - Mar 31)",
                "filing_type": "Q1",
                "filing_type_display": "1st Quarter - Report",
                "filing_document_url": "https://lda.gov/filings/u-q1",
                "lobbying_activities": [],
            },
            {
                "filing_uuid": "u-mid",
                "client": {"name": "ACME CORP"},
                "registrant": {"name": "K STREET PARTNERS"},
                "filing_year": 2000,
                "filing_period": "mid_year",
                "filing_period_display": "Mid-Year (Jan 1 - Jun 30)",
                "filing_type": "MM",
                "filing_type_display": "Mid-Year Report",
                "filing_document_url": "https://lda.gov/filings/u-mid",
                "lobbying_activities": [],
            },
            {
                "filing_uuid": "u-ye",
                "client": {"name": "ACME CORP"},
                "registrant": {"name": "K STREET PARTNERS"},
                "filing_year": 2000,
                "filing_period": "year_end",
                "filing_period_display": "Year-End (Jul 1 - Dec 31)",
                "filing_type": "YY",
                "filing_type_display": "Year-End Report",
                "filing_document_url": "https://lda.gov/filings/u-ye",
                "lobbying_activities": [],
            },
            {
                "filing_uuid": "u-none",
                "client": {"name": "ACME CORP"},
                "registrant": {"name": "K STREET PARTNERS"},
                "filing_year": 2000,
                "filing_period": None,
                "filing_period_display": None,
                "filing_type": "",
                "filing_type_display": "",
                "filing_document_url": "https://lda.gov/filings/u-none",
                "lobbying_activities": [],
            },
            {
                "filing_uuid": "u-undet",
                "client": {"name": "ACME CORP"},
                "registrant": {"name": "K STREET PARTNERS"},
                "filing_year": 2000,
                "filing_period": "undetermined",
                "filing_period_display": "Undetermined",
                "filing_type": "RR",
                "filing_type_display": "Registration",
                "filing_document_url": "https://lda.gov/filings/u-undet",
                "lobbying_activities": [],
            },
        ],
    }

    monkeypatch.setattr(core_http, "fetch", lambda url, **kw: (json.dumps(payload), None))
    with Store(tmp_path / "lda.db") as st:
        out = lda.search(client_name="ACME", store=st, limiter=Limiter(st), use_cache=False)

    assert isinstance(out, Hit)
    by_uuid = {r.meta["filing_uuid"]: r for r in out.results}

    assert by_uuid["u-q1"].title == "PURDUE PHARMA LP — PURDUE PHARMA, LP: LD-2 Q1 2008 (1st Quarter - Report)"
    assert by_uuid["u-q1"].meta["filing_period"] == "first_quarter"

    assert by_uuid["u-mid"].title == "ACME CORP — K STREET PARTNERS: LD-2 mid-year 2000 (Mid-Year Report)"
    assert by_uuid["u-ye"].title == "ACME CORP — K STREET PARTNERS: LD-2 year-end 2000 (Year-End Report)"

    assert by_uuid["u-none"].title == "ACME CORP — K STREET PARTNERS: LD-2 2000 (period not reported)"
    assert "LD-2  2000" not in by_uuid["u-none"].title
    assert "()" not in by_uuid["u-none"].title

    assert by_uuid["u-undet"].title == (
        "ACME CORP — K STREET PARTNERS: LD-1 2000 (period not reported; Registration)"
    )


# ---- Item 6: doctor storage text resolves HOME / PROVISO_DB ------------------


def test_doctor_storage_text_uses_resolved_paths_for_proviso_db_and_home(tmp_path, monkeypatch, capsys):
    fake_home = tmp_path / "custom_home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setattr(store_mod, "DEFAULT_DB", store_mod._INITIAL_DEFAULT_DB)
    monkeypatch.setattr(archive_mod, "DEFAULT_ARCHIVE", archive_mod._INITIAL_DEFAULT_ARCHIVE)

    # Case 1: PROVISO_DB set to a tmp path (PROVISO_ARCHIVE unset -> resolved under HOME).
    custom_db = tmp_path / "override" / "my_store.db"
    monkeypatch.setenv("PROVISO_DB", str(custom_db))
    monkeypatch.delenv("PROVISO_ARCHIVE", raising=False)

    rc = cli.main(["doctor"])
    out = capsys.readouterr().out
    assert rc == 0
    assert str(custom_db) in out
    assert "in use: PROVISO_DB is set" in out
    expected_archive = fake_home / ".proviso" / "archive"
    assert f"no store found; {expected_archive} will be created" in out
    assert "~/.proviso/store.db" not in out
    assert "~/.proviso/archive" not in out
    assert not custom_db.exists()

    # Case 2: PROVISO_DB unset, HOME points to fake_home -> prints resolved path, never literal ~/.proviso.
    monkeypatch.delenv("PROVISO_DB", raising=False)
    rc2 = cli.main(["doctor"])
    out2 = capsys.readouterr().out
    assert rc2 == 0
    expected_db = fake_home / ".proviso" / "store.db"
    assert f"no store found; {expected_db} will be created" in out2
    assert "~/.proviso/store.db" not in out2
    assert not expected_db.exists()

    # Case 3: DB exists under fake_home -> prints resolved path in `exists` reason.
    expected_db.parent.mkdir(parents=True, exist_ok=True)
    with Store(expected_db):
        pass
    rep = doctor_mod.collect_diagnostics()
    assert rep["storage"]["db_why"] == f"{expected_db} exists"
    assert "~/.proviso" not in rep["storage"]["db_why"]


def test_lda_registration_is_ld1():
    from proviso.sources.lda import _filing_result
    r = _filing_result({"client": {"name": "C"}, "registrant": {"name": "R"}, "filing_year": 2000,
                        "filing_period": "mid_year", "filing_type": "RR",
                        "filing_type_display": "Registration"}, None)
    assert r.title == "C — R: LD-1 mid-year 2000 (Registration)"
