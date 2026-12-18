"""Unit and CLI/MCP integration tests for opt-in `proviso extract --archive`."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from proviso import cli, mcp_server
from proviso.core import archive as core_archive
from proviso.core import extract as core_extract
from proviso.core import http as core_http
from proviso.core import pdf as core_pdf
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Blocker, Coverage
from proviso.core.store import Store


def test_default_local_extract_is_non_mutating(tmp_path, monkeypatch, capsys):
    arch_dir = tmp_path / "arch"
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "store.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(arch_dir))

    sample = tmp_path / "contract_note.txt"
    raw_bytes = b"Contract 70CDCR26FR0000001 obligated $4,250,000.00."
    sample.write_bytes(raw_bytes)
    expected_sha = hashlib.sha256(raw_bytes).hexdigest()

    rc = cli.main(["--json", "extract", str(sample), "--text"])
    assert rc == cli.EXIT_HIT
    data = json.loads(capsys.readouterr().out)
    assert data["outcome"] == "Hit"
    assert data["raw_sha256"] == expected_sha
    assert "archived" not in data
    assert not arch_dir.exists()

    # Even when a legacy archive directory already exists with MANIFEST-evidence-search.txt,
    # default local extract must leave it completely untouched.
    arch_dir.mkdir(parents=True)
    legacy_manifest = arch_dir / core_archive.LEGACY_MANIFEST
    legacy_manifest.write_text("", encoding="utf-8")

    rc_abs = cli.main(["--json", "extract", str(sample), "--grep", "MissingTermXYZ"])
    assert rc_abs == cli.EXIT_VERIFIED_ABSENCE
    abs_data = json.loads(capsys.readouterr().out)
    assert abs_data["outcome"] == "VerifiedAbsence"
    assert "archived" not in abs_data
    assert legacy_manifest.read_text(encoding="utf-8") == ""
    assert sorted(p.name for p in arch_dir.iterdir()) == [core_archive.LEGACY_MANIFEST]


def test_local_extract_with_archive_flag_stores_blob_and_manifest(tmp_path, monkeypatch, capsys):
    arch_dir = tmp_path / "arch"
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "store.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(arch_dir))

    sample = tmp_path / "filing.txt"
    raw_bytes = b"Contract 70CDCR26FR0000001 awarded to Acme Corp for $1,250,000.00.\n"
    sample.write_bytes(raw_bytes)
    expected_sha = hashlib.sha256(raw_bytes).hexdigest()

    rc = cli.main(["--json", "extract", str(sample), "--archive", "--text"])
    assert rc == cli.EXIT_HIT
    data = json.loads(capsys.readouterr().out)
    assert data["outcome"] == "Hit"
    assert data["raw_sha256"] == expected_sha

    archived = data.get("archived")
    assert isinstance(archived, dict)
    assert archived["sha256"] == expected_sha
    assert archived["bytes"] == len(raw_bytes)
    assert archived["existing"] is False
    assert archived["capture_id"] == expected_sha[:12]
    assert Path(archived["path"]).read_bytes() == raw_bytes
    assert archived["extracted"] is not None
    assert Path(archived["extracted"]["path"]).is_file()

    rep = core_archive.verify(arch_dir)
    assert rep["entries"] == 2
    assert rep["ok"] == 2
    assert not rep["missing"] and not rep["mismatched"] and not rep["unrecorded"]

    # Re-archiving the same local file marks existing=True and keeps verify() clean.
    rc2 = cli.main(["--json", "extract", str(sample), "--archive", "--grep", "Acme"])
    assert rc2 == cli.EXIT_HIT
    data2 = json.loads(capsys.readouterr().out)
    assert data2["archived"]["existing"] is True
    assert data2["archived"]["sha256"] == expected_sha
    assert core_archive.verify(arch_dir)["ok"] == 4


def test_local_extract_archive_respects_legacy_manifest_and_pdf_and_collision(
    tmp_path, monkeypatch, capsys
):
    arch_dir = tmp_path / "legacy-arch"
    arch_dir.mkdir()
    legacy_manifest = arch_dir / core_archive.LEGACY_MANIFEST
    legacy_manifest.write_text("", encoding="utf-8")

    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "store.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(arch_dir))

    # 1. Local PDF with --archive
    local_pdf = tmp_path / "order.pdf"
    pdf_bytes = b"%PDF-1.4\n%local-test-pdf\n"
    local_pdf.write_bytes(pdf_bytes)
    expected_pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()

    monkeypatch.setattr(
        core_pdf,
        "text_layer",
        lambda p, timeout=120: (
            "Order of the Court: judgment entered in favor of plaintiff for $900,000.00 under contract 70CDCR26FR0000001. "
            * 3
        ),
    )
    rc_pdf = cli.main(["--json", "extract", str(local_pdf), "--archive", "--ids"])
    assert rc_pdf == cli.EXIT_HIT
    pdf_data = json.loads(capsys.readouterr().out)
    assert pdf_data["raw_sha256"] == expected_pdf_sha
    assert pdf_data["archived"]["sha256"] == expected_pdf_sha
    assert pdf_data["archived"]["name"].endswith(".pdf")
    assert Path(pdf_data["archived"]["path"]).read_bytes() == pdf_bytes
    assert legacy_manifest.is_file()
    assert not (arch_dir / core_archive.MANIFEST).exists()
    assert expected_pdf_sha in legacy_manifest.read_text(encoding="utf-8")

    # 2. Same-basename local file with different content does not overwrite
    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()
    f1 = dir_a / "memo"
    f2 = dir_b / "memo"
    f1.write_bytes(b"first memo bytes")
    f2.write_bytes(b"second memo bytes")

    with Store(tmp_path / "unit.db") as st:
        lim = Limiter(st)
        r1 = core_extract.extract_target(str(f1), store=st, limiter=lim, archive=True)
        r2 = core_extract.extract_target(str(f2), store=st, limiter=lim, archive=True)

    assert r1["archived"]["name"] == "memo.txt"
    assert r2["archived"]["name"] != r1["archived"]["name"]
    assert Path(r1["archived"]["path"]).read_bytes() == b"first memo bytes"
    assert Path(r2["archived"]["path"]).read_bytes() == b"second memo bytes"

    rep = core_archive.verify(arch_dir)
    assert rep["entries"] == 6
    assert rep["ok"] == 6
    assert not rep["missing"] and not rep["mismatched"] and not rep["unrecorded"]


def test_mcp_extract_archive_parity_and_url_no_double_write(tmp_path, monkeypatch, capsys):
    arch_dir = tmp_path / "mcp-arch"
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "store.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(arch_dir))

    local_html = tmp_path / "notice.html"
    local_html.write_text(
        "<html><body><main><p>Notice 15DDNE21P00000038 for $50,000.</p></main></body></html>",
        encoding="utf-8",
    )

    with Store(tmp_path / "mcp.db") as st:
        lim = Limiter(st)
        # Default MCP extract on local file does not archive
        res_no = mcp_server.call_mcp_tool(
            "proviso_extract",
            {"target": str(local_html), "ids": True},
            store=st,
            limiter=lim,
        )
        assert res_no["isError"] is False
        body_no = json.loads(res_no["content"][0]["text"])
        assert "archived" not in body_no
        assert not arch_dir.exists()

        # Opt-in archive=True on MCP extract archives local file cleanly
        res_yes = mcp_server.call_mcp_tool(
            "proviso_extract",
            {"target": str(local_html), "ids": True, "archive": True},
            store=st,
            limiter=lim,
        )
        assert res_yes["isError"] is False
        body_yes = json.loads(res_yes["content"][0]["text"])
        assert body_yes["archived"]["sha256"] == body_yes["raw_sha256"]
        assert core_archive.verify(arch_dir)["entries"] == 2

    # Passing --archive on a URL target does not double-write
    url_arch = tmp_path / "url-arch"
    monkeypatch.setenv("PROVISO_ARCHIVE", str(url_arch))
    remote_bytes = (
        b"<html><body><main><p>"
        + b"Contract 70CDCR26FR0000001 awarded for services. " * 10
        + b"</p></main></body></html>"
    )
    monkeypatch.setattr(core_http, "fetch", lambda url, **kw: (remote_bytes, None))
    rc_url = cli.main(["--json", "extract", "https://www.example.gov/doc.html", "--archive", "--text"])
    assert rc_url == cli.EXIT_HIT
    url_data = json.loads(capsys.readouterr().out)
    assert url_data["archived"]["sha256"] == hashlib.sha256(remote_bytes).hexdigest()
    assert core_archive.verify(url_arch)["entries"] == 2

    # Blocked URL with --archive must not write to archive
    blocked_arch = tmp_path / "blocked-arch"
    monkeypatch.setenv("PROVISO_ARCHIVE", str(blocked_arch))
    monkeypatch.setattr(
        core_http,
        "fetch",
        lambda url, **kw: (
            None,
            AccessBlocker(
                query=url,
                coverage=Coverage(queried=["host:example.gov"], errored={"host:example.gov": "http-403"}),
                mechanism=Blocker.FORBIDDEN,
                url=url,
                detail="HTTP 403",
            ),
        ),
    )
    rc_blk = cli.main(["--json", "extract", "https://www.example.gov/403.html", "--archive", "--text"])
    assert rc_blk == cli.EXIT_ACCESS_BLOCKER
    capsys.readouterr()
    assert not blocked_arch.exists()

    # Missing local file with --archive must not create archive
    rc_missing = cli.main(["extract", str(tmp_path / "missing.txt"), "--archive"])
    assert rc_missing == cli.EXIT_NO_LOCAL_DATA
    capsys.readouterr()
    assert not blocked_arch.exists()
