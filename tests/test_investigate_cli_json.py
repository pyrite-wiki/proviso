"""CLI `investigate --json` matches MCP: compact digest by default, sweep rows trimmed to --limit."""
from __future__ import annotations

import json

from proviso import cli
from proviso.core import investigate as inv
from proviso.core.results import Coverage, Hit, Result


def _fake_hit(src: str, n: int) -> Hit:
    rows = [Result(source=src, title=f"{src} row {i}", url=f"https://records.gov/{src}/{i}",
                   snippet="x" * 400, meta={"total_matches": n}) for i in range(n)]
    return Hit(query="Acme", results=rows, coverage=Coverage(queried=[src], responsive=[src]))


def _patch(monkeypatch, n=120):
    monkeypatch.setattr(inv, "run_single_source", lambda src, q, **kw: _fake_hit(src, n))


def _run(capsys, *argv):
    rc = cli.main(["--json", "investigate", "Acme", "--sources", "lda,sec", *argv])
    return rc, json.loads(capsys.readouterr().out)


def test_full_report_trims_rows_to_limit(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "db.sqlite"))
    _patch(monkeypatch)
    rc, rep = _run(capsys, "--limit", "3", "--full")
    assert rc == 10
    for src in ("lda", "sec"):
        out = rep["outcomes"][src]
        assert len(out["results"]) == 3
        assert out["trimmed"] == {"shown": 3, "fetched": 120}
        assert out["total_matches"] == 120


def test_default_json_is_compact_and_small(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "db.sqlite"))
    _patch(monkeypatch)
    rc, rep = _run(capsys)
    assert rc == 10
    assert next(iter(rep)) == "outcome"
    assert "results_by_source" in rep and "outcomes" not in rep
    entry = rep["results_by_source"]["lda"]
    assert len(entry["top_results"]) <= 3
    assert entry["trimmed"] == {"shown": 5, "fetched": 120}
    assert entry["total_matches"] == 120
    assert "summary" in rep and "not_queried" in rep
    _patch(monkeypatch)
    _, full = _run(capsys, "--full")
    assert len(json.dumps(rep)) < len(json.dumps(full))


def test_mcp_alias_still_exported():
    from proviso import mcp_server
    assert mcp_server._compact_investigation_report is inv.compact_investigation_report
