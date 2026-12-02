"""Tests for doctor diagnostics, archive verify CLI, SourceSpec options/--brief,
MCP parity tools, parallel investigate execution, bulk_lock, and open_store.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import threading
import time

from proviso import mcp_server
from proviso.cli import main
from proviso.core import archive as core_archive
from proviso.core import doctor as core_doctor
from proviso.core import gates as core_gates
from proviso.core import investigate as core_investigate
from proviso.core.bulk import bulk_lock
from proviso.core.limits import Limiter
from proviso.core.registry import all_specs, get_spec
from proviso.core.results import Coverage, GateType, Hit, Probe, Result
from proviso.core.store import Store, open_store


def test_doctor_read_only_and_no_secret_leak(tmp_path, monkeypatch, capsys):
    secret_brave = "sk-brave-top-secret-999"
    secret_sam = "sam-gov-key-do-not-leak-888"
    db_path = tmp_path / "missing_dir" / "store.db"
    arch_dir = tmp_path / "missing_archive"
    monkeypatch.setenv("PROVISO_DB", str(db_path))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(arch_dir))
    monkeypatch.setenv("PROVISO_PLUGINS_DIR", str(tmp_path / "missing_plugins"))
    monkeypatch.setenv("PROVISO_LIMITS_FILE", str(tmp_path / "missing_limits.conf"))
    monkeypatch.setenv("BRAVE_API_KEY", secret_brave)
    monkeypatch.setenv("SAM_API_KEY", secret_sam)

    rep = core_doctor.collect_diagnostics()
    serialized = json.dumps(rep)
    assert secret_brave not in serialized
    assert secret_sam not in serialized
    assert rep["web"]["keys"]["BRAVE_API_KEY"] is True
    assert rep["source_keys"]["SAM_API_KEY"] is True
    assert rep["storage"]["db_exists"] is False
    assert not db_path.exists()
    assert not arch_dir.exists()

    rc = main(["doctor"])
    out = capsys.readouterr().out
    assert rc == 0
    assert secret_brave not in out
    assert secret_sam not in out
    assert "proviso doctor" in out
    assert not db_path.exists()

    # With an existing DB containing an open gate, read-only inspection surfaces it cleanly
    with Store(db_path) as st:
        core_gates.open_gate(st, source="oscn", url="https://oscn.net/test", query="Smith")
    rep_with_gate = core_doctor.collect_diagnostics()
    assert rep_with_gate["storage"]["db_exists"] is True
    assert len(rep_with_gate["limits"]["open_gates"]) == 1
    assert rep_with_gate["limits"]["open_gates"][0]["source"] == "oscn"


def test_archive_verify_cli_clean_and_tampered(tmp_path, monkeypatch, capsys):
    arch = tmp_path / "archive"
    monkeypatch.setenv("PROVISO_ARCHIVE", str(arch))
    rec = core_archive.archive(b"verified pdf bytes", "doc.pdf", "https://ex.gov/doc.pdf", "test", archive_dir=arch)

    rc = main(["archive", "verify"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "1 ok" in out

    Path(rec["path"]).write_bytes(b"corrupted bytes")
    rc_bad = main(["--json", "archive", "verify", str(arch)])
    rep = json.loads(capsys.readouterr().out)
    assert rc_bad == 1
    assert len(rep["mismatched"]) == 1


def test_sources_brief_and_spec_options(capsys):
    web_spec = get_spec("web")
    assert web_spec is not None
    full = web_spec.to_dict()
    assert "options" in full
    assert "provider" in full["options"]
    brief = web_spec.to_brief_dict()
    assert set(brief) == {
        "name",
        "summary",
        "pack",
        "tier",
        "driver",
        "requires_key",
        "exact_match_supported",
        "counts",
    }

    assert main(["sources", "--brief"]) == 0
    txt = capsys.readouterr().out
    assert "Registered sources (brief index)" in txt
    assert "usaspending" in txt

    assert main(["--json", "sources", "--brief"]) == 0
    items = json.loads(capsys.readouterr().out)
    assert len(items) == len(all_specs())
    assert all("not_searched" not in item and "options" not in item for item in items)


def test_mcp_parity_tools_gates_archive_doctor(tmp_path, monkeypatch):
    db_path = tmp_path / "mcp_parity.db"
    arch_dir = tmp_path / "mcp_arch"
    monkeypatch.setenv("PROVISO_DB", str(db_path))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(arch_dir))

    # Calling proviso_doctor without a store creates no DB file
    doc_res = mcp_server.call_mcp_tool("proviso_doctor", {})
    assert doc_res["isError"] is False
    assert not db_path.exists()

    # Open a gate and verify proviso_gate_list / proviso_gate_cancel parity
    with Store(db_path) as st:
        gate = core_gates.open_gate(st, source="oscn", url="https://oscn.net/g1", query="Acme")
        listed = mcp_server.call_mcp_tool("proviso_gate_list", {}, store=st)
        assert listed["isError"] is False
        gates_data = json.loads(listed["content"][0]["text"])["gates"]
        assert len(gates_data) == 1
        assert gates_data[0]["token"] == gate.resume_token

        bad_dur = mcp_server.call_mcp_tool(
            "proviso_gate_cancel", {"older_than": "notaduration"}, store=st
        )
        assert bad_dur["isError"] is True

        cancelled = mcp_server.call_mcp_tool(
            "proviso_gate_cancel",
            {"token": gate.resume_token, "reason": "done in test"},
            store=st,
        )
        assert cancelled["isError"] is False
        assert json.loads(cancelled["content"][0]["text"])["cancelled"] == [gate.resume_token]

        empty_list = mcp_server.call_mcp_tool("proviso_gate_list", {}, store=st)
        assert json.loads(empty_list["content"][0]["text"])["gates"] == []

    # proviso_archive_verify parity
    core_archive.archive(b"abc123", "a.txt", "https://ex.org/a", "test", archive_dir=arch_dir)
    av_res = mcp_server.call_mcp_tool("proviso_archive_verify", {"archive_dir": str(arch_dir)})
    assert av_res["isError"] is False
    av_data = json.loads(av_res["content"][0]["text"])
    assert av_data["clean"] is True
    assert av_data["ok"] == 1


def test_parallel_run_investigation_order_and_thread_safety(tmp_path, monkeypatch):
    seen_threads: dict[str, int] = {}
    barrier_seen = 0
    lock = threading.Lock()
    two_started = threading.Event()

    def _mock_source(source_name, query, *, limit=5, store=None, limiter=None, use_cache=True, extra=None):
        nonlocal barrier_seen
        # Assert each parallel worker receives a working Store connected to the same DB path
        assert store is not None
        assert limiter is not None
        with lock:
            seen_threads[source_name] = threading.get_ident()
            barrier_seen += 1
            if barrier_seen >= 2:
                two_started.set()
        two_started.wait(timeout=0.5)
        cov = Coverage(queried=[source_name], responsive=[source_name])
        pr = Probe(source=source_name, endpoint=f"https://{source_name}.ex", query=query, result_count=1, at=time.time())
        return Hit(
            query=query,
            coverage=cov,
            results=[Result(url=f"https://{source_name}.ex/1", title=source_name, snippet="ok", source=source_name)],
            probes=[pr],
        )

    monkeypatch.setattr(core_investigate, "run_single_source", _mock_source)

    with Store(tmp_path / "inv.db") as st:
        lim = Limiter(st)
        sources = ["usaspending", "fedreg", "gdelt", "crossref"]
        rep = core_investigate.run_investigation(
            "ACME", sources=sources, store=st, limiter=lim, use_cache=False, max_workers=4
        )
        assert rep["sources_queried"] == sources
        assert len(set(seen_threads.values())) >= 2

        # max_workers=1 falls back to deterministic single-threaded execution
        seen_threads.clear()
        rep_seq = core_investigate.run_investigation(
            "ACME", sources=sources, store=st, limiter=lim, use_cache=False, max_workers=1
        )
        assert rep_seq["sources_queried"] == sources
        assert len(set(seen_threads.values())) == 1


def test_bulk_lock_serializes_concurrent_threads(tmp_path):
    active = 0
    max_active = 0
    guard = threading.Lock()

    def _worker(_idx: int) -> None:
        nonlocal active, max_active
        with bulk_lock(tmp_path):
            with guard:
                active += 1
                max_active = max(max_active, active)
            time.sleep(0.03)
            with guard:
                active -= 1

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_worker, range(4)))

    assert max_active == 1


def test_open_store_lifecycle_and_try_put_record(tmp_path, monkeypatch):
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "owned.db"))

    with open_store(None) as owned:
        assert owned.conn is not None
        assert owned.try_put_record("r1", "web", "q", {"a": 1}) is True
    assert owned.conn is None
    assert owned.try_put_record("r2", "web", "q", {"a": 2}) is False

    caller = Store(tmp_path / "caller.db")
    try:
        with open_store(caller) as kept:
            assert kept is caller
        assert caller.conn is not None
    finally:
        caller.close()


def test_doctor_distinguishes_embedded_pdf_text_from_scanned_ocr(tmp_path, monkeypatch, capsys):
    """`proviso doctor` reports embedded pypdf readiness separately from missing OCR binaries."""
    db_path = tmp_path / "ro_store.db"
    arch_dir = tmp_path / "ro_archive"
    monkeypatch.setenv("PROVISO_DB", str(db_path))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(arch_dir))
    monkeypatch.setenv("PROVISO_PLUGINS_DIR", str(tmp_path / "missing_plugins"))
    monkeypatch.setattr(core_doctor.shutil, "which", lambda cmd: None)

    rep = core_doctor.collect_diagnostics()
    assert rep["status"] == "ok"
    assert rep["pdf"]["embedded_text_ready"] is True
    assert rep["pdf"]["embedded_text_backend"] == "pypdf"
    assert rep["pdf"]["pypdf_installed"] is True
    assert rep["pdf"]["pdftotext_installed"] is False
    assert rep["pdf"]["scanned_ocr_ready"] is False
    assert rep["pdf"]["ocr_missing_binaries"] == ["pdftoppm", "tesseract"]
    assert not db_path.exists()

    rc = main(["doctor"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "embedded_text=ok (pypdf)" in out
    assert "scanned_ocr=missing (pdftoppm, tesseract)" in out
