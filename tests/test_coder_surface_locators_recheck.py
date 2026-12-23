"""Tests for line-range locators, offline `proviso recheck`, and core path policy."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from proviso import cli
from proviso import mcp_server
from proviso.core import extract as extract_mod
from proviso.core import path_policy
from proviso.core import recheck as recheck_mod
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Blocker
from proviso.core.store import Store


def _make_store_limiter(tmp_path: Path):
    store = Store(tmp_path / "test.db")
    limiter = Limiter(store)
    return store, limiter


def test_parse_line_range_spec_and_target_suffix(tmp_path: Path):
    assert extract_mod.parse_line_range_spec("5") == (5, 5)
    assert extract_mod.parse_line_range_spec("2-10") == (2, 10)
    assert extract_mod.parse_line_range_spec("L2-L10") == (2, 10)

    with pytest.raises(ValueError):
        extract_mod.parse_line_range_spec("0-5")
    with pytest.raises(ValueError):
        extract_mod.parse_line_range_spec("10-2")
    with pytest.raises(ValueError):
        extract_mod.parse_line_range_spec("abc")

    f = tmp_path / "sample.py"
    f.write_text("a = 1\nb = 2\n")
    assert extract_mod.parse_target_line_range(f"{f}:L1-L2") == (str(f), (1, 2))
    assert extract_mod.parse_target_line_range(f"{f}:L2") == (str(f), (2, 2))
    # URLs are left untouched
    url = "https://example.com/file.py:L1-L5"
    assert extract_mod.parse_target_line_range(url) == (url, None)


def test_extract_line_range_preserves_newlines_and_hashes(tmp_path: Path):
    src = tmp_path / "billing.py"
    content = (
        "HEADER = 'v1'\n"
        "MAX_REFUND_CENTS = 4250000\n"
        "def refund(amount: int) -> int:\n"
        "    if amount > MAX_REFUND_CENTS:\n"
        "        raise ValueError('too big')\n"
        "    return amount\n"
    )
    src.write_text(content, encoding="utf-8")
    store, limiter = _make_store_limiter(tmp_path)

    res = extract_mod.extract_target(f"{src}:L2-L4", store=store, limiter=limiter)
    assert res["outcome"] is None
    payload = res["payload"]
    expected_slice = (
        "MAX_REFUND_CENTS = 4250000\n"
        "def refund(amount: int) -> int:\n"
        "    if amount > MAX_REFUND_CENTS:\n"
    )
    assert payload["text"] == expected_slice

    expected_file_sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
    expected_line_sha = hashlib.sha256(expected_slice.encode("utf-8")).hexdigest()
    assert res["raw_sha256"] == expected_file_sha

    loc = payload["locator"]
    assert loc["path"] == str(src)
    assert loc["start_line"] == 2
    assert loc["end_line"] == 4
    assert loc["range"] == "L2-L4"
    assert loc["line_sha256"] == expected_line_sha
    assert loc["file_sha256"] == expected_file_sha
    assert loc["total_lines"] == 6

    out_json = extract_mod.build_extract_json_payload(str(src), res, cite=True)
    assert list(out_json.keys())[0] == "outcome"
    assert out_json["outcome"] == "Hit"
    assert out_json["locator"]["line_sha256"] == expected_line_sha
    assert ":L2-L4" in out_json["citation"]
    assert "line_sha256:" in out_json["citation"]


def test_extract_grep_adds_line_numbers_with_slice_offset(tmp_path: Path):
    src = tmp_path / "app.py"
    src.write_text(
        "line1 = 1\n"
        "line2 = 2\n"
        "TARGET_A = 100\n"
        "line4 = 4\n"
        "TARGET_B = 200\n",
        encoding="utf-8",
    )
    store, limiter = _make_store_limiter(tmp_path)

    res = extract_mod.extract_target(
        str(src),
        store=store,
        limiter=limiter,
        grep_patterns=["TARGET_B"],
        line_range=(3, 5),
    )
    assert res["outcome"] is None
    matches = res["payload"]["matches"]
    assert len(matches) == 1
    assert matches[0]["start_line"] == 5
    assert matches[0]["end_line"] == 5
    assert matches[0]["spans"][0]["start_line"] == 5
    assert matches[0]["line_sha256"] == hashlib.sha256(b"TARGET_B = 200\n").hexdigest()


def test_extract_out_of_bounds_and_directory_return_usage_error(tmp_path: Path):
    src = tmp_path / "short.txt"
    src.write_text("one\ntwo\n", encoding="utf-8")
    store, limiter = _make_store_limiter(tmp_path)

    res_oob = extract_mod.extract_target(f"{src}:L5-L10", store=store, limiter=limiter)
    assert isinstance(res_oob["outcome"], AccessBlocker)
    assert res_oob["outcome"].mechanism is Blocker.USAGE_ERROR

    res_dir = extract_mod.extract_target(str(tmp_path), store=store, limiter=limiter)
    assert isinstance(res_dir["outcome"], AccessBlocker)
    assert res_dir["outcome"].mechanism is Blocker.USAGE_ERROR


def test_recheck_unchanged_drifted_moved_outside_and_missing(tmp_path: Path):
    src = tmp_path / "policy.py"
    original = (
        "# header\n"
        "LIMIT = 10\n"
        "MODE = 'strict'\n"
        "FOOTER = True\n"
    )
    src.write_text(original, encoding="utf-8")
    store, limiter = _make_store_limiter(tmp_path)

    res = extract_mod.extract_target(f"{src}:L2-L3", store=store, limiter=limiter)
    ev = extract_mod.build_extract_json_payload(str(src), res)
    ev_file = tmp_path / "evidence.json"
    ev_file.write_text(json.dumps(ev, indent=2), encoding="utf-8")

    # 1. Unchanged
    rep_ok = recheck_mod.recheck_evidence(ev_file)
    assert list(rep_ok.keys())[0] == "outcome"
    assert rep_ok["outcome"] == "Hit"
    assert rep_ok["status"] == "unchanged"
    assert rep_ok["unchanged"] == 1
    assert rep_ok["drifted"] == 0

    # 2. Edit outside range
    src.write_text(original.replace("# header", "# header v2"), encoding="utf-8")
    rep_out = recheck_mod.recheck_evidence(ev_file)
    assert rep_out["status"] == "drifted"
    assert rep_out["drifted"] == 1
    assert rep_out["results"][0]["drift_kind"] == "outside_range"

    # 3. Move quoted text down by 2 lines
    src.write_text("# a\n# b\n" + original, encoding="utf-8")
    rep_moved = recheck_mod.recheck_evidence(ev_file)
    assert rep_moved["status"] == "drifted"
    assert rep_moved["results"][0]["drift_kind"] == "moved"
    assert rep_moved["results"][0]["new_locator"]["range"] == "L4-L5"

    # 4. Change 1 line inside quoted range
    src.write_text(original.replace("LIMIT = 10", "LIMIT = 99"), encoding="utf-8")
    rep_chg = recheck_mod.recheck_evidence(ev_file)
    assert rep_chg["outcome"] == "VerifiedAbsence"
    assert rep_chg["status"] == "drifted"
    assert rep_chg["results"][0]["drift_kind"] == "content_changed"

    # 5. Missing file
    src.unlink()
    rep_miss = recheck_mod.recheck_evidence(ev_file)
    assert rep_miss["outcome"] == "AccessBlocker"
    assert rep_miss["missing"] == 1
    assert rep_miss["results"][0]["status"] == "missing"


def test_recheck_dir_and_remote_url_skipped(tmp_path: Path):
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()
    src = tmp_path / "doc.txt"
    src.write_text("alpha\nbeta\n", encoding="utf-8")
    store, limiter = _make_store_limiter(tmp_path)

    res = extract_mod.extract_target(f"{src}:L1-L2", store=store, limiter=limiter)
    (ev_dir / "a.json").write_text(
        json.dumps(extract_mod.build_extract_json_payload(str(src), res)),
        encoding="utf-8",
    )
    (ev_dir / "b.json").write_text(
        json.dumps({"outcome": "Hit", "target": "https://example.com/report.html"}),
        encoding="utf-8",
    )

    rep = recheck_mod.recheck_evidence(ev_dir)
    assert rep["checked"] == 2
    assert rep["unchanged"] == 1
    assert rep["skipped"] == 1
    assert rep["drifted"] == 0
    assert rep["outcome"] == "Hit"


def test_core_path_policy_enforced_below_mcp(tmp_path: Path, monkeypatch):
    fake_home = tmp_path / "home"
    (fake_home / ".ssh").mkdir(parents=True)
    (fake_home / ".proviso").mkdir(parents=True)
    secret_key = fake_home / ".ssh" / "id_rsa"
    secret_key.write_text("PRIVATE KEY DATA")
    proviso_cfg = fake_home / ".proviso" / "config.json"
    proviso_cfg.write_text("{}")
    env_file = tmp_path / ".env.local"
    env_file.write_text("TOKEN=secret")

    from proviso.core import archive as archive_mod
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.delenv("PROVISO_ARCHIVE", raising=False)
    monkeypatch.setattr(archive_mod, "DEFAULT_ARCHIVE", None)
    monkeypatch.chdir(fake_home)

    store, limiter = _make_store_limiter(tmp_path)
    for sensitive in (secret_key, proviso_cfg, env_file):
        # Core path_policy and MCP helper agree
        ok_core, err_core = path_policy.local_path_allowed(str(sensitive))
        ok_mcp, err_mcp = mcp_server._mcp_local_path_allowed(str(sensitive))
        assert ok_core is False and ok_mcp is False
        assert "Refused" in err_core and "Refused" in err_mcp

        # Library extract_target enforces the same boundary by default
        res = extract_mod.extract_target(str(sensitive), store=store, limiter=limiter)
        assert isinstance(res["outcome"], AccessBlocker)
        assert res["outcome"].mechanism is Blocker.USAGE_ERROR

    # Recheck also enforces path policy
    ev_bad = tmp_path / "bad_ev.json"
    ev_bad.write_text(
        json.dumps({"outcome": "Hit", "target": str(secret_key), "raw_sha256": "0" * 64}),
        encoding="utf-8",
    )
    rep_bad = recheck_mod.recheck_evidence(ev_bad)
    assert rep_bad["blocked"] == 1
    assert rep_bad["results"][0]["status"] == "blocked"
    assert rep_bad["results"][0]["drift_kind"] == "path_policy_refused"


def test_cli_extract_lines_and_recheck_end_to_end(tmp_path: Path, monkeypatch, capsys):
    db = tmp_path / "cli.db"
    monkeypatch.setenv("PROVISO_DB", str(db))
    src = tmp_path / "config.py"
    src.write_text("A = 1\nB = 2\nC = 3\n", encoding="utf-8")
    ev_file = tmp_path / "ev.json"

    rc_ex = cli.main(["extract", f"{src}:L2-L3", "--json", "--out", str(ev_file)])
    assert rc_ex == cli.EXIT_HIT
    capsys.readouterr()

    ev = json.loads(ev_file.read_text(encoding="utf-8"))
    assert ev["locator"]["range"] == "L2-L3"
    assert ev["text"] == "B = 2\nC = 3\n"

    # Unchanged -> exit 0
    rc_ok = cli.main(["recheck", str(ev_file), "--json"])
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["outcome"] == "Hit"
    assert out_ok["status"] == "unchanged"

    # Edit 1 line inside range -> exit non-zero (EXIT_VERIFIED_ABSENCE = 11) with drift
    src.write_text("A = 1\nB = 999\nC = 3\n", encoding="utf-8")
    rc_drift = cli.main(["recheck", str(ev_file), "--json"])
    assert rc_drift == cli.EXIT_VERIFIED_ABSENCE
    out_drift = json.loads(capsys.readouterr().out)
    assert out_drift["outcome"] == "VerifiedAbsence"
    assert out_drift["status"] == "drifted"
    assert out_drift["drifted"] == 1
    assert out_drift["results"][0]["drift_kind"] == "content_changed"
