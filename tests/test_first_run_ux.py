"""First-run UX: start screen, `proviso setup`, doctor readiness, and the not-configured outcome."""
from __future__ import annotations

import io
import json
import os
import stat

import pytest

from proviso import cli
from proviso.core import doctor, setup_wizard
from proviso.core.results import AccessBlocker, Blocker


@pytest.fixture
def fresh(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("PROVISO_CONFIG_FILE", str(home / ".proviso" / "config.json"))
    for var in ("PROVISO_CONTACT_EMAIL", "PROVISO_SEC_UA", "COURTLISTENER_TOKEN", "COURTLISTENER_TOKEN_FILE",
                "BRAVE_API_KEY", "SERPER_API_KEY", "TAVILY_API_KEY", "SEARXNG_URL", "PROVISO_DB",
                "PROVISO_ARCHIVE"):
        monkeypatch.delenv(var, raising=False)
    for var in ("PROVISO_FARA_DIR", "PROVISO_SANCTIONS_DIR", "PROVISO_ICIJ_DIR"):
        monkeypatch.setenv(var, str(tmp_path / var.lower()))
    return home


def test_bare_proviso_prints_start_screen(capsys):
    assert cli.main([]) == 0
    out = capsys.readouterr().out
    assert "proviso setup" in out and "proviso doctor" in out and "proviso --help" in out


def test_setup_is_listed_in_help(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "setup" in capsys.readouterr().out


def test_setup_non_interactive_reports_missing_and_writes_nothing(fresh, capsys):
    assert cli.main(["setup", "--non-interactive", "--no-warm"]) == 0
    out = capsys.readouterr().out
    assert "proviso config set contact-email" in out
    assert "COURTLISTENER_TOKEN" in out
    assert not (fresh / ".proviso" / "config.json").exists()


def test_setup_flag_email_saved_and_placeholder_rejected(fresh, capsys):
    assert cli.main(["setup", "--non-interactive", "--no-warm", "--contact-email", "you@example.org"]) == 2
    assert cli.main(["setup", "--non-interactive", "--no-warm",
                     "--contact-email", "analyst@newsroom-research.dev"]) == 0
    cfg = json.loads((fresh / ".proviso" / "config.json").read_text())
    assert cfg["contact_email"] == "analyst@newsroom-research.dev"


def test_setup_interactive_saves_email_token_and_warms(fresh):
    answers = iter(["not-an-email", "analyst@newsroom-research.dev", "y"])
    warmed = []
    out = io.StringIO()
    rc = setup_wizard.run_setup(
        interactive=True,
        input_fn=lambda prompt: next(answers),
        secret_fn=lambda prompt: "tok123abc",
        out=out,
        warm_fn=lambda: warmed.append(True) or {"all_ok": True},
    )
    assert rc == 0
    text = out.getvalue()
    assert "tok123abc" not in text, "the token must never be echoed"
    tok_path = fresh / ".config" / "courtlistener" / "token"
    assert tok_path.read_text().strip() == "tok123abc"
    assert stat.S_IMODE(os.stat(tok_path).st_mode) == 0o600
    assert warmed == [True]
    cfg = json.loads((fresh / ".proviso" / "config.json").read_text())
    assert cfg["contact_email"] == "analyst@newsroom-research.dev"


def test_doctor_readiness_and_next_steps(fresh):
    rep = doctor.collect_diagnostics()
    rd = rep["readiness"]
    assert {n["source"] for n in rd["needs_setup"]} == {"sec", "courtlistener"}
    assert rd["sources_ready"] == rd["sources_total"] - 2
    assert set(rd["watchlists"]["cold"]) == {"fara", "sanctions", "icij"}
    assert rd["next_steps"][0].startswith("Run `proviso setup`")
    assert any("proviso bulk warm" in s for s in rd["next_steps"])
    text = doctor.format_doctor_report(rep)
    assert text.splitlines()[1].startswith("ready:")
    assert "Next steps:" in text


def test_doctor_readiness_when_configured(fresh, monkeypatch):
    monkeypatch.setenv("PROVISO_CONTACT_EMAIL", "analyst@newsroom-research.dev")
    monkeypatch.setenv("COURTLISTENER_TOKEN", "tok")
    rd = doctor.collect_diagnostics()["readiness"]
    assert rd["needs_setup"] == []
    assert rd["sources_ready"] == rd["sources_total"]


def test_sec_unset_is_not_configured_exit_2_with_setup_hint(fresh, capsys):
    rc = cli.main(["sec", "CoreCivic"])
    out = capsys.readouterr().out
    assert rc == cli.EXIT_USAGE
    assert "mechanism: not-configured" in out
    assert "SETUP NEEDED" in out and "proviso setup" in out
    assert "the request was invalid" not in out


def test_not_configured_is_not_a_wall():
    b = AccessBlocker(query="q", mechanism=Blocker.NOT_CONFIGURED)
    assert not b.is_wall


def test_setup_web_step_reflects_active_provider(fresh, monkeypatch):
    out = io.StringIO()
    setup_wizard.run_setup(interactive=False, warm=False, out=out)
    assert "keyless Mwmbl" in out.getvalue()
    monkeypatch.setenv("BRAVE_API_KEY", "k")
    out2 = io.StringIO()
    setup_wizard.run_setup(interactive=False, warm=False, out=out2)
    assert "Web search: using brave" in out2.getvalue()
    assert "keyless Mwmbl" not in out2.getvalue()
