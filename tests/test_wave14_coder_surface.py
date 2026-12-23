"""Tests for Ecosystem Wave 1.4 coder-surface improvements:

1. Line-range locators (`path:L1-L20`, `--lines`) with exact line numbers and content hashes.
2. `proviso recheck <evidence-file-or-dir>` offline drift detection.
3. Core local-file allowlist/path-policy enforcement below MCP.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from proviso import cli
from proviso.core.extract import (
    build_extract_json_payload,
    extract_target,
    format_extract_citation,
    parse_line_range_spec,
    parse_target_line_range,
)
from proviso.core.limits import Limiter
from proviso.core.path_policy import local_path_allowed
from proviso.core.recheck import recheck_evidence
from proviso.core.results import AccessBlocker, Blocker
from proviso.core.store import Store
from proviso import mcp_server


def _make_store_and_limiter(tmp_path: Path) -> tuple[Store, Limiter]:
    db = tmp_path / "store.db"
    store = Store(db)
    limiter = Limiter(store)
    return store, limiter


def _run_cli(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, args: list[str], capsys) -> tuple[int, str, str]:
    monkeypatch.setenv("PROVISO_STORE", str(tmp_path / "cli_store.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(tmp_path / "archive"))
    rc = cli.main(args)
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


class TestLineRangeLocators:
    def test_parse_line_range_spec(self):
        assert parse_line_range_spec("5") == (5, 5)
        assert parse_line_range_spec("L5") == (5, 5)
        assert parse_line_range_spec("2-10") == (2, 10)
        assert parse_line_range_spec("L2-L10") == (2, 10)
        assert parse_line_range_spec("L2-10") == (2, 10)
        with pytest.raises(ValueError):
            parse_line_range_spec("0-3")
        with pytest.raises(ValueError):
            parse_line_range_spec("5-2")
        with pytest.raises(ValueError):
            parse_line_range_spec("abc")

    def test_parse_target_line_range(self, tmp_path: Path):
        f = tmp_path / "sample.py"
        f.write_text("a\nb\nc\n", encoding="utf-8")
        assert parse_target_line_range(f"{f}:L2-L3") == (str(f), (2, 3))
        assert parse_target_line_range(f"{f}:L2") == (str(f), (2, 2))
        assert parse_target_line_range(str(f)) == (str(f), None)
        assert parse_target_line_range("https://example.com/a.py:L1-L2") == (
            "https://example.com/a.py:L1-L2",
            None,
        )

    def test_extract_local_target_with_line_range_suffix(self, tmp_path: Path):
        src = tmp_path / "billing.py"
        lines = [
            "MAX_REFUND_CENTS = 4250000\n",
            "MIN_REFUND_CENTS = 100\n",
            "def refund(amount_cents: int) -> int:\n",
            "    if amount_cents > MAX_REFUND_CENTS:\n",
            "        raise ValueError('too large')\n",
            "    return amount_cents\n",
        ]
        src.write_text("".join(lines), encoding="utf-8")
        store, limiter = _make_store_and_limiter(tmp_path)

        res = extract_target(f"{src}:L2-L4", store=store, limiter=limiter, want_text=True)
        assert res["outcome"] is None
        payload = build_extract_json_payload(f"{src}:L2-L4", res, cite=True)
        assert payload["outcome"] == "Hit"
        expected_slice = "".join(lines[1:4])
        expected_line_sha = hashlib.sha256(expected_slice.encode("utf-8")).hexdigest()
        expected_file_sha = hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()

        assert payload["text"] == expected_slice
        loc = payload["locator"]
        assert loc["path"] == str(src)
        assert loc["start_line"] == 2
        assert loc["end_line"] == 4
        assert loc["range"] == "L2-L4"
        assert loc["line_sha256"] == expected_line_sha
        assert loc["file_sha256"] == expected_file_sha
        assert loc["total_lines"] == 6

        # Citation should NOT duplicate the :L2-L4 range suffix.
        cite = payload["citation"]
        assert f"`{src}:L2-L4`" in cite
        assert ":L2-L4:L2-L4" not in cite

    def test_extract_grep_records_line_numbers_and_line_sha(self, tmp_path: Path):
        src = tmp_path / "mod.py"
        content = "line one\nalpha = 1\nbeta = 2\nalpha = 3\n"
        src.write_text(content, encoding="utf-8")
        store, limiter = _make_store_and_limiter(tmp_path)

        res = extract_target(str(src), store=store, limiter=limiter, grep_patterns=[r"beta = \d+"])
        assert res["outcome"] is None
        m = res["payload"]["matches"][0]
        assert m["start_line"] == 3
        assert m["end_line"] == 3
        assert m["line_sha256"] == hashlib.sha256(b"beta = 2\n").hexdigest()
        loc = res["payload"]["locator"]
        assert loc["range"] == "L3"
        assert loc["start_line"] == 3
        assert loc["end_line"] == 3

    def test_extract_out_of_bounds_line_range_returns_usage_error(self, tmp_path: Path):
        src = tmp_path / "short.py"
        src.write_text("only one line\n", encoding="utf-8")
        store, limiter = _make_store_and_limiter(tmp_path)

        res = extract_target(str(src), store=store, limiter=limiter, line_range=(5, 10))
        assert isinstance(res["outcome"], AccessBlocker)
        assert res["outcome"].mechanism is Blocker.USAGE_ERROR
        assert res["outcome"].coverage.errored["extract"] == "invalid-line-range"

    def test_extract_directory_returns_usage_error(self, tmp_path: Path):
        store, limiter = _make_store_and_limiter(tmp_path)
        res = extract_target(str(tmp_path), store=store, limiter=limiter)
        assert isinstance(res["outcome"], AccessBlocker)
        assert res["outcome"].mechanism is Blocker.USAGE_ERROR
        assert res["outcome"].coverage.errored["extract"] == "target-is-directory"


class TestRecheck:
    def test_cli_extract_then_recheck_unchanged_and_drifted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
    ):
        src = tmp_path / "calc.py"
        src.write_text("a = 1\nb = 2\nc = 3\nd = 4\n", encoding="utf-8")
        ev_file = tmp_path / "evidence.json"

        rc, out, _ = _run_cli(
            monkeypatch, tmp_path,
            ["extract", f"{src}:L2-L3", "--text", "--json", "--exit-zero", "--out", str(ev_file)],
            capsys,
        )
        assert rc == 0
        assert ev_file.is_file()

        # Unchanged -> exit 0
        rc, out, _ = _run_cli(monkeypatch, tmp_path, ["recheck", str(ev_file), "--json"], capsys)
        assert rc == 0
        rep = json.loads(out)
        assert rep["outcome"] == "Hit"
        assert rep["status"] == "unchanged"
        assert rep["unchanged"] == 1
        assert rep["drifted"] == 0

        # Edit line inside quoted range -> non-zero exit + content_changed drift
        src.write_text("a = 1\nb = 999\nc = 3\nd = 4\n", encoding="utf-8")
        rc, out, _ = _run_cli(monkeypatch, tmp_path, ["recheck", str(ev_file), "--json"], capsys)
        assert rc == 11
        rep = json.loads(out)
        assert rep["outcome"] == "VerifiedAbsence"
        assert rep["status"] == "drifted"
        assert rep["drifted"] == 1
        assert rep["results"][0]["drift_kind"] == "content_changed"

    def test_recheck_outside_range_and_moved_and_missing(self, tmp_path: Path):
        src = tmp_path / "rules.py"
        src.write_text("h1 = 1\nrule_a = 10\nrule_b = 20\nfooter = 0\n", encoding="utf-8")
        store, limiter = _make_store_and_limiter(tmp_path)
        res = extract_target(str(src), store=store, limiter=limiter, line_range=(2, 3), want_text=True)
        ev = build_extract_json_payload(str(src), res)
        ev_file = tmp_path / "ev.json"
        ev_file.write_text(json.dumps(ev), encoding="utf-8")

        # Edit outside quoted range
        src.write_text("h1 = 1\nrule_a = 10\nrule_b = 20\nfooter = 999\n", encoding="utf-8")
        rep = recheck_evidence(ev_file)
        assert rep["drifted"] == 1
        assert rep["results"][0]["drift_kind"] == "outside_range"

        # Prepend lines so quoted text moves
        src.write_text("new1 = 0\nnew2 = 0\nh1 = 1\nrule_a = 10\nrule_b = 20\nfooter = 0\n", encoding="utf-8")
        rep = recheck_evidence(ev_file)
        assert rep["drifted"] == 1
        assert rep["results"][0]["drift_kind"] == "moved"
        assert rep["results"][0]["new_locator"]["range"] == "L4-L5"

        # Remove source file
        src.unlink()
        rep = recheck_evidence(ev_file)
        assert rep["outcome"] == "AccessBlocker"
        assert rep["missing"] == 1
        assert rep["results"][0]["drift_kind"] == "file_missing"

    def test_recheck_directory_mixed(self, tmp_path: Path):
        ev_dir = tmp_path / "ev_dir"
        ev_dir.mkdir()
        f1 = tmp_path / "one.py"
        f2 = tmp_path / "two.py"
        f1.write_text("x = 1\n", encoding="utf-8")
        f2.write_text("y = 2\n", encoding="utf-8")
        store, limiter = _make_store_and_limiter(tmp_path)

        for name, fp in [("one.json", f1), ("two.json", f2)]:
            res = extract_target(str(fp), store=store, limiter=limiter, want_text=True)
            (ev_dir / name).write_text(json.dumps(build_extract_json_payload(str(fp), res)), encoding="utf-8")

        f2.write_text("y = 200\n", encoding="utf-8")
        rep = recheck_evidence(ev_dir)
        assert rep["checked"] == 2
        assert rep["unchanged"] == 1
        assert rep["drifted"] == 1
        assert rep["outcome"] == "VerifiedAbsence"


class TestCorePathPolicy:
    def test_sensitive_files_refused_by_core_and_extract_and_mcp(self, tmp_path: Path):
        env_file = tmp_path / ".env"
        env_file.write_text("SECRET=abc\n", encoding="utf-8")
        env_local = tmp_path / ".env.local"
        env_local.write_text("SECRET=xyz\n", encoding="utf-8")

        ok, msg = local_path_allowed(str(env_file))
        assert not ok and "sensitive" in msg.lower()
        assert mcp_server._mcp_local_path_allowed(str(env_file)) == (ok, msg)

        store, limiter = _make_store_and_limiter(tmp_path)
        for bad in (env_file, env_local):
            res = extract_target(str(bad), store=store, limiter=limiter)
            assert isinstance(res["outcome"], AccessBlocker)
            assert res["outcome"].coverage.errored["extract"] == "path-policy-refused"

    def test_recheck_blocks_sensitive_file(self, tmp_path: Path):
        env_file = tmp_path / ".env"
        env_file.write_text("SECRET=abc\n", encoding="utf-8")
        ev_file = tmp_path / "bad_ev.json"
        ev_file.write_text(json.dumps({
            "outcome": "Hit",
            "target": str(env_file),
            "raw_sha256": hashlib.sha256(b"SECRET=abc\n").hexdigest(),
        }), encoding="utf-8")

        rep = recheck_evidence(ev_file)
        assert rep["outcome"] == "AccessBlocker"
        assert rep["blocked"] == 1
        assert rep["results"][0]["drift_kind"] == "path_policy_refused"

    def test_outside_root_refused_unless_allowlisted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        outside_path = Path("/etc/hosts")
        ok, _ = local_path_allowed(str(outside_path))
        assert not ok

        # Explicit env allowlist permits custom root
        monkeypatch.setenv("PROVISO_EXTRACT_ROOTS", "/etc")
        ok2, _ = local_path_allowed(str(outside_path))
        assert ok2
