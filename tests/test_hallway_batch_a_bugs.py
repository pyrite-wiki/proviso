"""Regression tests for Batch A hallway bugs:
1. extract --tables on Markdown pipe tables & CSV/TSV (+ caveat on plain text)
2. extract --cite with --tables and --ids
3. gate ui --port 0 prints bound ephemeral port instead of :0
4. MCP proviso_bulk rejects invalid action before opening/creating store.db
5. README Outcomes table documents UsageError separately from AccessBlocker (usage-error)
"""
from __future__ import annotations

import json
from pathlib import Path
from http.server import HTTPServer

from proviso import cli
from proviso.core import gateui
from proviso.core.store import Store
from proviso.mcp_server import call_mcp_tool


def test_extract_tables_markdown_and_csv_and_plain_note(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "st.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(tmp_path / "arch"))

    md = tmp_path / "report.md"
    md.write_text(
        "# Findings\n\n"
        "| Agency | Award | Amount |\n"
        "| --- | --- | ---: |\n"
        "| ICE | 70CDCR26FR0000001 | $12.5M |\n"
        "| CBP | 70B01C26C00000002 | $4.2M |\n",
        encoding="utf-8",
    )
    rc = cli.main(["--json", "extract", str(md), "--tables"])
    assert rc == cli.EXIT_HIT
    data = json.loads(capsys.readouterr().out)
    assert data["outcome"] == "Hit"
    assert len(data["tables"]) == 1
    assert data["tables"][0][0] == ["Agency", "Award", "Amount"]
    assert data["tables"][0][1] == ["ICE", "70CDCR26FR0000001", "$12.5M"]
    assert "tables_note" not in data

    csv_file = tmp_path / "awards.csv"
    csv_file.write_text(
        "vendor,amount,year\n"
        '"Acme, Inc.",1200000,2025\n'
        "CoreCivic,3400000,2026\n",
        encoding="utf-8",
    )
    rc = cli.main(["--json", "extract", str(csv_file), "--tables"])
    assert rc == cli.EXIT_HIT
    csv_data = json.loads(capsys.readouterr().out)
    assert csv_data["outcome"] == "Hit"
    assert len(csv_data["tables"]) == 1
    assert csv_data["tables"][0][0] == ["vendor", "amount", "year"]
    assert csv_data["tables"][0][1] == ["Acme, Inc.", "1200000", "2025"]
    assert "tables_note" not in csv_data

    txt_file = tmp_path / "plain.txt"
    txt_file.write_text("Just a plain paragraph with no tabular data.\n", encoding="utf-8")
    rc = cli.main(["--json", "extract", str(txt_file), "--tables"])
    assert rc == cli.EXIT_HIT
    txt_data = json.loads(capsys.readouterr().out)
    assert txt_data["tables"] == []
    assert "tables_note" in txt_data


def test_extract_cite_includes_tables_and_ids(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "st.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(tmp_path / "arch"))

    md = tmp_path / "filing.md"
    md.write_text(
        "# Summary\n\n"
        "Taxpayer EIN 52-2166327 filed docket 1:24-cv-01234.\n\n"
        "| Entity | EIN |\n"
        "| --- | --- |\n"
        "| Example Org | 52-2166327 |\n",
        encoding="utf-8",
    )

    rc = cli.main(["extract", str(md), "--tables", "--cite"])
    assert rc == cli.EXIT_HIT
    out_tables = capsys.readouterr().out
    assert "| Entity | EIN |" in out_tables
    assert "| Example Org | 52-2166327 |" in out_tables
    assert "- Source:" in out_tables

    rc = cli.main(["extract", str(md), "--ids", "--cite"])
    assert rc == cli.EXIT_HIT
    out_ids = capsys.readouterr().out
    assert "Identifiers (" in out_ids
    assert "52-2166327" in out_ids
    assert "- Source:" in out_ids


def test_gateui_port_zero_prints_bound_ephemeral_port(tmp_path, monkeypatch, capsys):
    bound_ports: list[int] = []

    def fake_serve_forever(self):
        bound_ports.append(self.server_address[1])
        raise KeyboardInterrupt

    monkeypatch.setattr(HTTPServer, "serve_forever", fake_serve_forever)

    with Store(tmp_path / "gate.db") as st:
        rc = gateui.serve(store=st, open_browser=False, host="127.0.0.1", port=0)

    assert rc == 0
    assert len(bound_ports) == 1 and bound_ports[0] > 0
    out = capsys.readouterr().out
    assert f"http://127.0.0.1:{bound_ports[0]}/" in out
    assert "http://127.0.0.1:0/" not in out


def test_mcp_proviso_bulk_invalid_action_does_not_create_store_db(tmp_path, monkeypatch):
    db_path = tmp_path / "should-not-exist.db"
    monkeypatch.setenv("PROVISO_DB", str(db_path))

    res = call_mcp_tool("proviso_bulk", {"action": "bogus"})
    assert res.get("isError") is True
    assert "Invalid bulk action" in res["content"][0]["text"]
    assert not db_path.exists()


def test_readme_documents_usage_error_distinct_from_access_blocker():
    readme = Path("/Users/markr/proviso/README.md").read_text(encoding="utf-8")
    assert "| `UsageError` | `2` |" in readme
    assert "| `AccessBlocker` (`usage-error`) | `2` |" in readme
