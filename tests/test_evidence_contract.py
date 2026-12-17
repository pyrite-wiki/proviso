"""Offline contract tests for docs/evidence-contract.md (v1)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from proviso import cli, mcp_server
from proviso.core import archive as core_archive
from proviso.core import http as core_http
from proviso.core import investigate as core_investigate
from proviso.core import pdf as core_pdf
from proviso.core.limits import Limiter
from proviso.core.results import (
    AccessBlocker,
    AwaitingHuman,
    Blocker,
    Coverage,
    GateType,
    Held,
    Hit,
    Probe,
    RateLimited,
    Result,
    VerifiedAbsence,
)
from proviso.core.store import Store


def test_coverage_to_dict_serializes_is_clean_and_cache_refusal_stays_clean():
    clean = Coverage(queried=["sec"], responsive=["sec"], indexes=["sec"])
    assert clean.to_dict()["is_clean"] is True

    # cache_write_refused is a storage problem, never a retrieval failure
    clean_refused = Coverage(
        queried=["web"],
        responsive=["web"],
        indexes=["web"],
        cache_write_refused="CachePoisoned",
    )
    assert clean_refused.to_dict()["is_clean"] is True

    assert Coverage().to_dict()["is_clean"] is False
    assert Coverage(queried=["sec"], rate_limited=["sec"]).to_dict()["is_clean"] is False
    assert Coverage(queried=["sec"], errored={"sec": "http-403"}).to_dict()["is_clean"] is False


def test_all_six_outcomes_serialize_coverage_is_clean_with_outcome_first():
    outcomes = [
        (
            Hit(
                query='"CoreCivic"',
                coverage=Coverage(queried=["sec"], responsive=["sec"], indexes=["sec"]),
                results=[Result(url="https://www.sec.gov/1", title="10-K", source="sec")],
                probes=[Probe(source="sec", query='"CoreCivic"', result_count=1, exact_match_supported=True)],
            ),
            True,
        ),
        (
            VerifiedAbsence(
                query='"NoSuchEntity"',
                coverage=Coverage(queried=["sec"], responsive=["sec"], indexes=["sec"]),
                searched="sec",
                probes=[Probe(source="sec", query='"NoSuchEntity"', result_count=0, exact_match_supported=True)],
            ),
            True,
        ),
        (
            AccessBlocker(
                query="Acme",
                coverage=Coverage(queried=["oscn"], errored={"oscn": "cloudflare"}),
                mechanism=Blocker.CLOUDFLARE,
                url="https://www.oscn.net/",
            ),
            False,
        ),
        (
            RateLimited(
                query="Acme",
                coverage=Coverage(queried=["sec"], rate_limited=["sec"]),
                source="sec",
                retry_after_s=10,
            ),
            False,
        ),
        (
            AwaitingHuman(
                query="Acme",
                coverage=Coverage(queried=["oscn"], errored={"oscn": "captcha"}),
                gate_type=GateType.CAPTCHA,
                url="https://www.oscn.net/",
                resume_token="tok-1",
            ),
            False,
        ),
        (
            Held(
                query="https://example.gov/doc",
                coverage=Coverage(queried=["extract"], responsive=["extract"]),
                url="https://example.gov/doc",
                reason="hidden text",
                resume_token="tok-2",
            ),
            True,
        ),
    ]
    for outcome, expected_clean in outcomes:
        d = outcome.to_dict()
        assert list(d.keys())[0] == "outcome"
        assert d["coverage"]["is_clean"] is expected_clean


def test_cli_and_mcp_search_outputs_include_coverage_is_clean(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "search_contract.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(tmp_path / "arch"))

    # Empty offline search via mock source runner or existing local bulk / usage error
    with Store(tmp_path / "mcp_search.db") as st:
        res = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "nonexistent_source", "query": "test"},
            store=st,
            limiter=Limiter(st),
        )
    data = json.loads(res["content"][0]["text"])
    assert data["outcome"] == "AccessBlocker"
    assert data["coverage"]["is_clean"] is False

    # CLI JSON VerifiedAbsence from mocked source via run_single_source
    va = VerifiedAbsence(
        query='"NoSuchEntity"',
        coverage=Coverage(queried=["fedreg"], responsive=["fedreg"], indexes=["fedreg"]),
        searched="Federal Register API v1",
        probes=[Probe(source="fedreg", query='"NoSuchEntity"', result_count=0, exact_match_supported=False)],
        not_searched=["unpublished agency directives"],
    )
    monkeypatch.setattr("proviso.sources.federal_register.search", lambda *a, **kw: va)
    rc = cli.main(["--json", "fedreg", '"NoSuchEntity"', "--no-cache"])
    assert rc == cli.EXIT_VERIFIED_ABSENCE == 11
    cli_data = json.loads(capsys.readouterr().out)
    assert list(cli_data.keys())[0] == "outcome"
    assert cli_data["outcome"] == "VerifiedAbsence"
    assert cli_data["coverage"]["is_clean"] is True


def test_extract_json_contract_for_remote_hit_local_file_verbatim_miss_and_ocr_miss(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "extract_contract.db"))
    arch_dir = tmp_path / "arch"
    monkeypatch.setenv("PROVISO_ARCHIVE", str(arch_dir))

    # 1. Remote URL Hit: coverage.is_clean, raw_sha256 == archived.sha256, extracted layer, verbatim_text_layer=True
    html_bytes = (
        "<html><body><main><p>"
        + "Contract 70CDCR26FR0000001 awarded for detention services. " * 10
        + "</p></main></body></html>"
    ).encode("utf-8")
    expected_sha = hashlib.sha256(html_bytes).hexdigest()
    monkeypatch.setattr(core_http, "fetch", lambda url, **kw: (html_bytes, None))

    rc_hit = cli.main(["--json", "extract", "https://www.example.gov/contract.html", "--text"])
    assert rc_hit == cli.EXIT_HIT == 10
    hit_data = json.loads(capsys.readouterr().out)
    assert list(hit_data.keys())[0] == "outcome"
    assert hit_data["outcome"] == "Hit"
    assert hit_data["coverage"]["is_clean"] is True
    assert hit_data["raw_sha256"] == expected_sha
    assert hit_data["archived"]["sha256"] == expected_sha
    assert hit_data["archived"]["extracted"]["sha256"]
    assert hit_data["provenance"]["verbatim_text_layer"] is True

    # 2. Local file Hit via MCP: carries coverage.is_clean and raw_sha256 even without archived
    local_txt = tmp_path / "local_record.txt"
    local_bytes = b"Contract 70CDCR26FR0000001 obligated $4,250,000.00."
    local_txt.write_bytes(local_bytes)
    with Store(tmp_path / "mcp_ext.db") as st:
        mcp_res = mcp_server.call_mcp_tool(
            "proviso_extract",
            {"target": str(local_txt), "text": True},
            store=st,
            limiter=Limiter(st),
        )
    assert mcp_res["isError"] is False
    mcp_data = json.loads(mcp_res["content"][0]["text"])
    assert list(mcp_data.keys())[0] == "outcome"
    assert mcp_data["outcome"] == "Hit"
    assert mcp_data["coverage"]["is_clean"] is True
    assert mcp_data["raw_sha256"] == hashlib.sha256(local_bytes).hexdigest()

    # 3. Verbatim grep miss -> VerifiedAbsence with coverage.is_clean=True and raw_sha256
    rc_abs = cli.main(["--json", "extract", "https://www.example.gov/contract2.html", "--grep", "Jane Doe"])
    assert rc_abs == cli.EXIT_VERIFIED_ABSENCE == 11
    abs_data = json.loads(capsys.readouterr().out)
    assert list(abs_data.keys())[0] == "outcome"
    assert abs_data["outcome"] == "VerifiedAbsence"
    assert abs_data["coverage"]["is_clean"] is True
    assert abs_data["raw_sha256"] == expected_sha
    assert abs_data["asked"][0]["params"]["sha256"] == expected_sha
    assert abs_data["not_searched"]

    # 4. OCR grep miss -> stays Hit (exit 10), grep_matched=False, verbatim_text_layer=False, coverage.is_clean=True
    scan_pdf = tmp_path / "scan.pdf"
    pdf_bytes = b"%PDF-1.4\n%fake-pdf\n"
    scan_pdf.write_bytes(pdf_bytes)
    monkeypatch.setattr(core_pdf, "text_layer", lambda p, timeout=120: "  ")
    monkeypatch.setattr(
        core_pdf,
        "ocr",
        lambda *a, **k: (
            "scanned words here",
            {"ocr": True, "human_verified": False, "pages_ocred": 1, "page_cap": 50, "dpi": 300},
        ),
    )
    rc_ocr = cli.main(["--json", "extract", str(scan_pdf), "--grep", "INDEMNIFY"])
    assert rc_ocr == cli.EXIT_HIT == 10
    ocr_data = json.loads(capsys.readouterr().out)
    assert list(ocr_data.keys())[0] == "outcome"
    assert ocr_data["outcome"] == "Hit"
    assert ocr_data["coverage"]["is_clean"] is True
    assert ocr_data["raw_sha256"] == hashlib.sha256(pdf_bytes).hexdigest()
    assert ocr_data["grep_matched"] is False
    assert ocr_data["provenance"]["verbatim_text_layer"] is False


def test_investigate_json_nested_outcomes_include_coverage_is_clean(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "inv_contract.db"))

    def _fake_single(source_name, query, **kw):
        if source_name == "usaspending":
            return VerifiedAbsence(
                query=query,
                coverage=Coverage(queried=["usaspending"], responsive=["usaspending"], indexes=["usaspending"]),
                searched=f"usaspending for {query!r}",
                probes=[Probe(source="usaspending", query=query, result_count=0, exact_match_supported=True)],
            )
        return AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source_name], errored={source_name: "http-403"}),
            mechanism=Blocker.FORBIDDEN,
            url=f"https://{source_name}.example.gov",
        )

    monkeypatch.setattr(core_investigate, "run_single_source", _fake_single)
    rc = cli.main(["--json", "investigate", "NoSuchEntity999", "--sources", "usaspending,epa", "--full"])
    assert rc == cli.EXIT_ACCESS_BLOCKER == 12
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["is_complete"] is False
    assert data["outcomes"]["usaspending"]["coverage"]["is_clean"] is True
    assert data["outcomes"]["epa"]["coverage"]["is_clean"] is False


def test_archive_capture_triple_manifest_contract_and_verify(tmp_path):
    raw_bytes = b"<html><body><p>Primary filing</p></body></html>"
    png_bytes = b"\x89PNG\r\n\x1a\n" + b"0" * 32
    rec = core_archive.archive_capture_triple(
        raw_bytes,
        "filing.html",
        "https://www.example.gov/filing.html",
        "proviso:extract",
        extracted_text="Primary filing",
        screenshot_bytes=png_bytes,
        archive_dir=tmp_path,
    )
    cap_id = rec["capture_id"]
    assert cap_id == hashlib.sha256(raw_bytes).hexdigest()[:12]

    manifest_lines = (tmp_path / core_archive.MANIFEST).read_text(encoding="utf-8").splitlines()
    assert len(manifest_lines) == 3
    cols = [line.split("\t") for line in manifest_lines]
    assert all(len(c) in (6, 7) and len(c[2]) == 64 for c in cols)
    assert cols[0][4] == f"proviso:extract#cap={cap_id}"
    assert cols[1][4] == f"proviso:extract:extracted#cap={cap_id}"
    assert cols[2][4] == f"proviso:extract:screenshot#cap={cap_id}"
    assert Path(rec["extracted"]["path"]).name == "filing.extracted.txt"
    assert Path(rec["screenshot"]["path"]).name == "filing.screenshot.png"

    rep = core_archive.verify(tmp_path)
    assert rep["entries"] == 3
    assert rep["ok"] == 3
    assert not rep["missing"]
    assert not rep["mismatched"]
    assert not rep["unrecorded"]
