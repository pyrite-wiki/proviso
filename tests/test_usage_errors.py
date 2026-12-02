"""Caller mistakes must report as usage errors with suggestions, never as access blocks (issue #60)."""
from __future__ import annotations

import json

import pytest

from proviso import cli, mcp_server
from proviso.cli import EXIT_ACCESS_BLOCKER, EXIT_USAGE
from proviso.core import investigate
from proviso.core.limits import Limiter, is_callers_fault
from proviso.core.results import AccessBlocker, Blocker
from proviso.core.store import Store


def test_unknown_source_returns_usage_error_with_did_you_mean(tmp_path):
    """Reporting a mistyped source name as WRONG_ID_TYPE made agents log a fake
    access barrier instead of fixing their typo, and offered no suggestion."""
    with Store(tmp_path / "store.db") as store:
        limiter = Limiter(store)
        out = investigate.run_single_source("courtlistner", "CoreCivic", store=store, limiter=limiter)
        assert isinstance(out, AccessBlocker)
        assert out.mechanism is Blocker.USAGE_ERROR
        assert out.mechanism.value == "usage-error"
        assert out.is_wall is False
        assert "Did you mean: courtlistener?" in out.detail

        # Usage errors are caller-side mistakes: never cached, never trigger backoff.
        assert is_callers_fault(out) is True
        for _ in range(5):
            limiter.note_outcome("courtlistner", out)
        assert limiter.backoff_remaining("courtlistner") == (0.0, 0, "")
        assert store.conn.execute("SELECT COUNT(*) FROM cache").fetchone()[0] == 0

        # A typo of a disabled optional-pack source still suggests it and says how to enable its pack.
        out_opt_typo = investigate.run_single_source("ocsn", "Mercer", store=store, limiter=limiter)
        assert isinstance(out_opt_typo, AccessBlocker)
        assert out_opt_typo.mechanism is Blocker.USAGE_ERROR
        assert "Did you mean: oscn" in out_opt_typo.detail
        assert "us-state-local" in out_opt_typo.detail
        assert "proviso plugin enable us-state-local" in out_opt_typo.detail

        # Exact disabled optional-pack source also uses usage-error while keeping its guidance text.
        out_disabled = investigate.run_single_source(
            "oscn", "", extra={"county": "caddo", "lname": "Mercer"}, store=store, limiter=limiter
        )
        assert isinstance(out_disabled, AccessBlocker)
        assert out_disabled.mechanism is Blocker.USAGE_ERROR
        assert out_disabled.is_wall is False
        assert "proviso plugin enable us-state-local" in out_disabled.detail


def test_unknown_option_and_bad_choice_return_usage_error_with_suggestions(tmp_path):
    """Returning WRONG_ID_TYPE for a mistyped option name, bad option type, or bad
    choice value caused the CLI to print 'Access was blocked' and exit 12, hiding
    a local syntax mistake behind an upstream-block facade."""
    with Store(tmp_path / "store.db") as store:
        out_opt = investigate.run_single_source(
            "sec", "CoreCivic", extra={"form": "10-K"}, store=store
        )
        assert isinstance(out_opt, AccessBlocker)
        assert out_opt.mechanism is Blocker.USAGE_ERROR
        assert out_opt.is_wall is False
        assert "valid options:" in out_opt.detail
        assert "Did you mean: forms" in out_opt.detail

        out_choice = investigate.run_single_source(
            "usaspending", "Acme", extra={"group": "contrcts"}, store=store
        )
        assert isinstance(out_choice, AccessBlocker)
        assert out_choice.mechanism is Blocker.USAGE_ERROR
        assert out_choice.is_wall is False
        assert "Did you mean: contracts?" in out_choice.detail

        out_type = investigate.run_single_source(
            "nonprofit", "Acme", extra={"year": "not-a-year"}, store=store
        )
        assert isinstance(out_type, AccessBlocker)
        assert out_type.mechanism is Blocker.USAGE_ERROR
        assert out_type.is_wall is False


def test_cli_mistyped_subcommand_prints_single_suggestion_without_choice_dump(capsys):
    """Default argparse dumped the 50-name subcommand list twice on a single typo
    and offered no suggestion, burying the mistake in wall-of-text noise."""
    with pytest.raises(SystemExit) as exc:
        cli.main(["courtlistner", "x"])
    assert exc.value.code == EXIT_USAGE

    cap = capsys.readouterr()
    assert cap.out == ""
    assert "usage: proviso" in cap.err
    assert "proviso: unknown command 'courtlistner'. Did you mean: courtlistener?" in cap.err
    assert "choose from" not in cap.err
    assert cap.err.count("usaspending") == 0

    # A typo of a disabled optional pack names the pack to enable.
    with pytest.raises(SystemExit) as exc_opt:
        cli.main(["ocsn", "x"])
    assert exc_opt.value.code == EXIT_USAGE
    err_opt = capsys.readouterr().err
    assert "Did you mean: oscn" in err_opt
    assert "us-state-local" in err_opt
    assert "proviso plugin enable us-state-local" in err_opt


def test_cli_json_usage_error_prints_json_to_stdout_and_exits_2(capsys):
    """Previously, --json usage errors wrote plain argparse text to stderr with empty
    stdout, breaking JSON-parsing callers and hiding typo suggestions."""
    for argv in (["--json", "courtlistner", "x"], ["courtlistner", "x", "--json"]):
        with pytest.raises(SystemExit) as exc:
            cli.main(argv)
        assert exc.value.code == EXIT_USAGE
        cap = capsys.readouterr()
        assert cap.err == ""
        payload = json.loads(cap.out)
        assert payload["outcome"] == "UsageError"
        assert payload["mechanism"] == "usage-error"
        assert "courtlistner" in payload["message"]
        assert payload["did_you_mean"] == ["courtlistener"]

    # Subcommand flag typos with --json also emit structured JSON to stdout.
    with pytest.raises(SystemExit) as exc_flag:
        cli.main(["sec", "CoreCivic", "--frms", "10-K", "--json"])
    assert exc_flag.value.code == EXIT_USAGE
    cap_flag = capsys.readouterr()
    assert cap_flag.err == ""
    payload_flag = json.loads(cap_flag.out)
    assert payload_flag["outcome"] == "UsageError"
    assert payload_flag["mechanism"] == "usage-error"
    assert "--forms" in payload_flag["did_you_mean"]


def test_cli_unknown_option_routed_through_source_exits_2_without_blocked_prose(
    monkeypatch, tmp_path, capsys
):
    """Previously, any AccessBlocker produced by investigate/invoke_source_spec
    rendered as 'NOT a negative finding. Access was blocked.' and exited 12,
    tricking workers into recording a fake access barrier for an invalid option."""
    monkeypatch.setenv("PROVISO_STORE_PATH", str(tmp_path / "store.db"))

    rc = cli.main(["plugin", "run", "sec", "CoreCivic", "--opt", "form=10-K"])
    assert rc == EXIT_USAGE
    out = capsys.readouterr().out
    assert "mechanism: usage-error" in out
    assert "NOT a negative finding, and NOT a block -- the request was invalid; nothing was searched." in out
    assert "Access was blocked" not in out
    assert "Did you mean: forms" in out

    # JSON output keeps the AccessBlocker outcome schema while exiting 2.
    rc_json = cli.main(["--json", "plugin", "run", "sec", "CoreCivic", "--opt", "form=10-K"])
    assert rc_json == EXIT_USAGE
    payload = json.loads(capsys.readouterr().out)
    assert payload["outcome"] == "AccessBlocker"
    assert payload["mechanism"] == "usage-error"
    assert "Did you mean: forms" in payload["detail"]


def test_source_module_wrong_id_type_remains_exit_12_and_wrong_identifier_type(
    monkeypatch, tmp_path, capsys
):
    """Reclassifying syntax/usage errors must not swallow source-module WRONG_ID_TYPE
    checks (right corpus, wrong key format such as a docket without a court prefix),
    which remain an AccessBlocker with exit 12."""
    monkeypatch.setenv("PROVISO_STORE_PATH", str(tmp_path / "store.db"))

    rc = cli.main(["courtlistener", "--docket", "1:26-cv-01352"])
    assert rc == EXIT_ACCESS_BLOCKER
    out = capsys.readouterr().out
    assert "mechanism: wrong-identifier-type" in out

    rc_json = cli.main(["--json", "courtlistener", "--docket", "1:26-cv-01352"])
    assert rc_json == EXIT_ACCESS_BLOCKER
    payload = json.loads(capsys.readouterr().out)
    assert payload["outcome"] == "AccessBlocker"
    assert payload["mechanism"] == "wrong-identifier-type"


def test_mcp_proviso_search_unknown_source_returns_usage_error_and_suggestion(tmp_path):
    """MCP callers passing a mistyped source name previously received
    wrong-identifier-type with no hint, causing agents to misdiagnose a typo as
    an identifier mismatch or access barrier."""
    with Store(tmp_path / "mcp.db") as store:
        res = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "courtlistner", "query": "CoreCivic"},
            store=store,
        )
        assert res["isError"] is False
        data = json.loads(res["content"][0]["text"])
        assert data["outcome"] == "AccessBlocker"
        assert data["mechanism"] == "usage-error"
        assert "Did you mean: courtlistener?" in data["detail"]
