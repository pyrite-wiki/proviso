"""Friction log: private-by-default destination, `proviso feedback`, and the docs.

The property: usability friction has a documented place to go, and that place
is not accidentally public. A raw note can name the task, the subject and local
paths, so the default file is gitignored, created owner-only, and the command
warns if pointed somewhere git would track.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from proviso import cli
from proviso.core import feedback as fb

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def cwd(tmp_path, monkeypatch):
    d = tmp_path / "work"
    d.mkdir()
    monkeypatch.chdir(d)
    monkeypatch.delenv(fb.ENV, raising=False)
    return d


def test_default_destination_is_feedback_local_md_in_cwd(cwd):
    assert fb.feedback_path() == cwd / "FEEDBACK.local.md"


def test_env_overrides_destination(cwd, monkeypatch, tmp_path):
    monkeypatch.setenv(fb.ENV, str(tmp_path / "elsewhere" / "notes.md"))
    res = fb.append_entry("x")
    assert Path(res["path"]) == tmp_path / "elsewhere" / "notes.md"     # parent created
    assert not (cwd / "FEEDBACK.local.md").exists()


def test_append_writes_timestamped_entry_and_never_rewrites(cwd):
    first = fb.append_entry("first thing", severity="high")
    second = fb.append_entry("second thing")
    text = (cwd / "FEEDBACK.local.md").read_text()
    assert first["created"] is True and second["created"] is False
    assert re.search(r"^## \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ \[high\]\n\nfirst thing\n", text, re.M)
    assert re.search(r"^## \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\n\nsecond thing\n", text, re.M)
    assert text.index("first thing") < text.index("second thing")
    assert "\n\n## " in text                                            # entries are separated


def test_new_file_is_owner_only(cwd):
    fb.append_entry("x")
    assert stat.S_IMODE((cwd / "FEEDBACK.local.md").stat().st_mode) == 0o600


def test_empty_text_and_bad_severity_are_refused(cwd):
    with pytest.raises(ValueError):
        fb.append_entry("   ")
    with pytest.raises(ValueError):
        fb.append_entry("x", severity="catastrophic")
    assert not (cwd / "FEEDBACK.local.md").exists()


def test_cli_appends_and_prints_path(cwd, capsys):
    assert cli.main(["feedback", "sec", "returned", "RateLimited", "--severity", "low"]) == 0
    assert str(cwd / "FEEDBACK.local.md") in capsys.readouterr().out
    assert "sec returned RateLimited" in (cwd / "FEEDBACK.local.md").read_text()


def test_cli_json_and_stdin(cwd, capsys, monkeypatch):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO("multi\nline note\n"))
    assert cli.main(["--json", "feedback", "-"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["created"] is True and out["path"].endswith("FEEDBACK.local.md")
    assert "multi\nline note" in (cwd / "FEEDBACK.local.md").read_text()


def test_cli_empty_text_exits_usage(cwd, capsys):
    assert cli.main(["feedback", " "]) == cli.EXIT_USAGE
    assert "empty" in capsys.readouterr().err


def test_feedback_never_opens_or_creates_a_store(cwd, tmp_path, monkeypatch):
    db = tmp_path / "must-not-exist.db"
    monkeypatch.setenv("PROVISO_DB", str(db))
    assert cli.main(["feedback", "note"]) == 0
    assert not db.exists()


# --- private by default ------------------------------------------------------

def _git(*args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_warns_when_destination_would_be_tracked(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git("init", "-q", cwd=repo)
    monkeypatch.setenv(fb.ENV, str(repo / "notes.md"))
    assert cli.main(["feedback", "note"]) == 0
    assert "not ignored" in capsys.readouterr().err
    (repo / ".gitignore").write_text("notes.md\n")
    assert cli.main(["feedback", "note two"]) == 0
    assert capsys.readouterr().err == ""


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_default_file_is_quiet_in_a_repo_that_ignores_it(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git("init", "-q", cwd=repo)
    (repo / ".gitignore").write_text((ROOT / ".gitignore").read_text())
    monkeypatch.chdir(repo)
    monkeypatch.delenv(fb.ENV, raising=False)
    assert cli.main(["feedback", "note"]) == 0
    assert capsys.readouterr().err == ""


def test_gitignore_covers_feedback_local_md():
    lines = {ln.strip() for ln in (ROOT / ".gitignore").read_text().splitlines()}
    assert "FEEDBACK.local.md" in lines


@pytest.mark.skipif(shutil.which("git") is None or not (ROOT / ".git").exists(),
                    reason="needs a git checkout")
def test_git_agrees_the_file_is_ignored():
    r = subprocess.run(["git", "check-ignore", "-q", "FEEDBACK.local.md"], cwd=ROOT)
    assert r.returncode == 0


# --- shipped pieces ----------------------------------------------------------

def test_template_and_protocol_exist_and_agree():
    example = (ROOT / "FEEDBACK.example.md").read_text()
    doc = (ROOT / "docs" / "feedback.md").read_text()
    for needle in ("Tried", "Happened", "Expected", "Severity"):
        assert needle in example
    for needle in ("What you tried", "What happened", "What you expected", "Severity",
                   "FEEDBACK.local.md", "PROVISO_FEEDBACK", "friction.md", "redact"):
        assert needle.lower() in doc.lower(), needle


def test_friction_issue_template_has_front_matter():
    text = (ROOT / ".github" / "ISSUE_TEMPLATE" / "friction.md").read_text()
    head = text.split("---")[1]
    assert "name:" in head and "labels: friction" in head
    for section in ("What did you try?", "What happened?", "What did you expect?", "Severity"):
        assert section in text


@pytest.mark.parametrize("rel", ["skills/proviso-usage/SKILL.md",
                                 "proviso/_skills/proviso-usage/SKILL.md"])
def test_usage_skill_points_at_the_protocol(rel):
    text = (ROOT / rel).read_text()
    assert "FEEDBACK.local.md" in text and "docs/feedback.md" in text
    assert "PROVISO_FEEDBACK" in text and "feedback" in text.lower()


def test_mcp_feedback_appends_0600_warns_git_and_never_creates_store(cwd, tmp_path, monkeypatch, capsys):
    """#11: MCP proviso_feedback writes 0600 notes, warns if git-tracked without stdout leak, and never opens store.db."""
    from proviso import mcp_server

    db = tmp_path / "mcp-no-store.db"
    monkeypatch.setenv("PROVISO_DB", str(db))

    r1 = mcp_server.call_mcp_tool(
        "proviso_feedback",
        {"text": "EDGAR 403 on default UA", "severity": "high"},
    )
    assert r1["isError"] is False
    p1 = json.loads(r1["content"][0]["text"])
    fb_file = cwd / "FEEDBACK.local.md"
    assert Path(p1["path"]) == fb_file
    assert p1["created"] is True
    assert p1["severity"] == "high"
    assert stat.S_IMODE(fb_file.stat().st_mode) == 0o600
    assert "EDGAR 403 on default UA" in fb_file.read_text()
    assert not db.exists()
    assert capsys.readouterr().out == ""

    # Git-tracked feedback location warns inside payload without polluting stdout
    if shutil.which("git") is not None:
        repo = tmp_path / "grepo"
        repo.mkdir()
        _git("init", "-q", cwd=repo)
        monkeypatch.setenv(fb.ENV, str(repo / "notes.md"))
        r2 = mcp_server.call_mcp_tool("proviso_feedback", {"text": "tracked note"})
        assert r2["isError"] is False
        p2 = json.loads(r2["content"][0]["text"])
        assert p2["tracked"] is True and "warning" in p2
        assert capsys.readouterr().out == ""

    # Validation errors return isError=True
    for bad_args in ({"text": "   "}, {"text": "ok", "severity": "fatal"}):
        bad = mcp_server.call_mcp_tool("proviso_feedback", bad_args)
        assert bad["isError"] is True


def test_mcp_feedback_falls_back_when_cwd_unwritable(tmp_path, monkeypatch):
    """#11: when CWD is unwritable (e.g. GUI MCP cwd='/') and PROVISO_FEEDBACK is unset, fall back to ~/.proviso."""
    from proviso import mcp_server

    monkeypatch.delenv(fb.ENV, raising=False)
    fallback_expected = Path.home() / ".proviso" / fb.DEFAULT_NAME
    orig_append = fb.append_entry

    def _fail_cwd(text, severity=None, path=None):
        if path is None:
            raise PermissionError("read-only root '/'")
        return orig_append(text, severity, path=path)

    monkeypatch.setattr(fb, "append_entry", _fail_cwd)
    res = mcp_server.call_mcp_tool("proviso_feedback", {"text": "gui host fallback"})
    assert res["isError"] is False
    data = json.loads(res["content"][0]["text"])
    assert Path(data["path"]) == fallback_expected
    assert "gui host fallback" in fallback_expected.read_text()
    assert stat.S_IMODE(fallback_expected.stat().st_mode) == 0o600
