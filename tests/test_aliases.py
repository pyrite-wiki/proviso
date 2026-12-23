"""Deprecated evidence-search names: EVIDENCE_* variables, --beat(s), MCP `beat`.

They keep working for one deprecation window, with one stderr warning per
process that names the new spelling and the removal release (0.3.0). Silently
ignoring them would change behaviour with no signal: a custom rate limit or a
blocked-host override would just stop applying.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import proviso
from proviso import cli, mcp_server
from proviso.core import env as env_mod
from proviso.core.env import ENV_ALIASES, REMOVAL_RELEASE, env_get

PAIRS = sorted(ENV_ALIASES.items())


def test_removal_release_is_0_3_0():
    assert REMOVAL_RELEASE == "0.3.0"


def test_every_proviso_variable_in_the_source_has_an_alias():
    """Drift guard: a new PROVISO_* variable needs a decision about its old name."""
    src = Path(proviso.__file__).parent
    found = set()
    for py in src.rglob("*.py"):
        if py.name == "env.py":
            continue
        found |= set(re.findall(r"PROVISO_[A-Z0-9_]+", py.read_text()))
    # PROVISO_DB / PROVISO_ARCHIVE: legacy names live in store.resolve_location.
    # PROVISO_FEEDBACK / PROVISO_CONFIG_FILE / PROVISO_EXIT_ZERO / PROVISO_EXCLUSIONS_* / PROVISO_<SRC>_MAX_AGE_S
    # are new in Proviso: evidence-search had no such variables.
    missing = found - set(ENV_ALIASES) - {
        "PROVISO_DB",
        "PROVISO_ARCHIVE",
        "PROVISO_FEEDBACK",
        "PROVISO_CONFIG_FILE",
        "PROVISO_EXIT_ZERO",
        "PROVISO_EXCLUSIONS_DIR",
        "PROVISO_EXCLUSIONS_URL",
        "PROVISO_SAFETY_CLASSIFIER",
        "PROVISO_REGEX_TIMEOUT_S",
        "PROVISO_EXTRACT_ROOTS",
        *(f"PROVISO_{src}_MAX_AGE_S" for src in ("SANCTIONS", "FARA", "ICIJ", "FEC", "BROKERS", "EXCLUSIONS")),
    }
    assert not missing, f"no EVIDENCE_* alias decided for {sorted(missing)}"


def test_renamed_variables_map_to_their_new_names():
    assert ENV_ALIASES["PROVISO_LIMITS"] == "EVIDENCE_SEARCH_LIMITS"
    assert ENV_ALIASES["PROVISO_LIMITS_FILE"] == "EVIDENCE_SEARCH_LIMITS_FILE"
    assert ENV_ALIASES["PROVISO_ENABLED_PACKS"] == "EVIDENCE_ENABLED_BEATS"
    assert ENV_ALIASES["PROVISO_ENABLED_PACKS_FILE"] == "EVIDENCE_ENABLED_BEATS_FILE"


@pytest.mark.parametrize("new,old", PAIRS)
def test_old_variable_is_accepted_with_one_warning(new, old, monkeypatch, capsys):
    monkeypatch.delenv(new, raising=False)    # conftest pins a few for isolation
    monkeypatch.setenv(old, "legacy-value")
    assert env_get(new) == "legacy-value"
    assert env_get(new) == "legacy-value"          # still works, warns once
    err = capsys.readouterr().err
    assert err.count(old) == 1 and err.count("\n") == 1
    assert f"use {new}" in err
    assert f"removed in {REMOVAL_RELEASE}" in err


@pytest.mark.parametrize("new,old", PAIRS)
def test_new_variable_wins_when_both_are_set(new, old, monkeypatch, capsys):
    monkeypatch.setenv(old, "old-value")
    monkeypatch.setenv(new, "new-value")
    assert env_get(new) == "new-value"
    err = capsys.readouterr().err
    assert f"{old} is ignored because {new} is also set" in err
    assert REMOVAL_RELEASE in err


def test_no_warning_when_only_the_new_name_is_used(monkeypatch, capsys):
    monkeypatch.setenv("PROVISO_LIMITS", "x = 1/min")
    assert env_get("PROVISO_LIMITS") == "x = 1/min"
    assert env_get("PROVISO_TASK") is None
    assert capsys.readouterr().err == ""


def test_empty_old_variable_is_unset(monkeypatch, capsys):
    monkeypatch.setenv("EVIDENCE_TASK", "")
    assert env_get("PROVISO_TASK") is None
    assert capsys.readouterr().err == ""


def test_old_limits_variable_changes_policy_end_to_end(monkeypatch, capsys):
    from proviso.core.limits import effective_policy
    monkeypatch.setenv("EVIDENCE_SEARCH_LIMITS", "courtlistener = 7/min")
    pol, origin = effective_policy("courtlistener")[:2]
    assert origin == "PROVISO_LIMITS"
    assert next(iter(pol.windows))[1] == 7
    assert "EVIDENCE_SEARCH_LIMITS is deprecated; use PROVISO_LIMITS" in capsys.readouterr().err


def test_old_plugins_dir_is_used(monkeypatch, tmp_path, capsys):
    from proviso.core.registry import plugins_dir
    monkeypatch.setenv("EVIDENCE_PLUGINS_DIR", str(tmp_path / "plug"))
    assert plugins_dir() == tmp_path / "plug"
    assert "use PROVISO_PLUGINS_DIR" in capsys.readouterr().err


def test_old_store_variables_warn_and_name_the_release(tmp_path, monkeypatch, capsys):
    from proviso.core import store as store_mod
    monkeypatch.setattr(store_mod, "DEFAULT_DB", store_mod._INITIAL_DEFAULT_DB)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setenv("EVIDENCE_DB", str(tmp_path / "old.db"))
    assert store_mod.default_db_path() == tmp_path / "old.db"
    err = capsys.readouterr().err
    assert "EVIDENCE_DB is deprecated; use PROVISO_DB" in err and REMOVAL_RELEASE in err
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "new.db"))
    env_mod._warned.clear()
    assert store_mod.default_db_path() == tmp_path / "new.db"
    assert "EVIDENCE_DB is ignored because PROVISO_DB is also set" in capsys.readouterr().err


# --- CLI flags ---------------------------------------------------------------

def _run(argv, capsys):
    rc = cli.main(argv)
    out = capsys.readouterr()
    return rc, out.out, out.err


def test_beats_flag_is_an_alias_of_packs(capsys):
    rc, out, err = _run(["--json", "plugin", "list", "--beats"], capsys)
    rc2, out2, err2 = _run(["--json", "plugin", "list", "--packs"], capsys)
    assert rc == rc2 == 0 and out == out2
    assert "--beats is deprecated; use --packs" in err and REMOVAL_RELEASE in err
    assert err.count("\n") == 1 and err2 == ""


def test_beat_flag_is_an_alias_of_pack_on_plugin_list(capsys):
    _, out, err = _run(["--json", "plugin", "list", "--beat", "courts-legal"], capsys)
    _, out2, _ = _run(["--json", "plugin", "list", "--pack", "courts-legal"], capsys)
    assert out == out2
    assert "--beat is deprecated; use --pack" in err and REMOVAL_RELEASE in err


def test_beat_flag_on_sources_and_beats_on_sources(capsys):
    _, out, err = _run(["--json", "sources", "--beat", "courts-legal"], capsys)
    _, out2, _ = _run(["--json", "sources", "--pack", "courts-legal"], capsys)
    assert out == out2 and "--beat is deprecated; use --pack" in err
    env_mod._warned.clear()
    _, out3, err3 = _run(["--json", "sources", "--beats"], capsys)
    _, out4, _ = _run(["--json", "sources", "--packs"], capsys)
    assert out3 == out4 and "--beats is deprecated; use --packs" in err3


def test_beat_flag_on_plugin_init(tmp_path):
    """Subprocess: `plugin init` registers a plugin, which would leak into this process."""
    import subprocess
    import sys
    from _env import clean_subprocess_env
    out_dir = tmp_path / "plugins"
    env = clean_subprocess_env(
        tmp_path,
        HOME=str(tmp_path),
        PROVISO_DB=str(tmp_path / "s.db"),
        PROVISO_ARCHIVE=str(tmp_path / "ar"),
    )
    root = str(Path(proviso.__file__).resolve().parent.parent)
    r = subprocess.run(
        [sys.executable, "-m", "proviso.cli", "plugin", "init", "mysrc", "--driver", "rest",
         "--endpoint", "https://example.com/api", "--dir", str(out_dir), "--beat", "mypack"],
        capture_output=True, text=True, env=env, cwd=root)
    assert r.returncode == 0, r.stderr
    assert "--beat is deprecated; use --pack" in r.stderr and REMOVAL_RELEASE in r.stderr
    manifests = list(out_dir.rglob("mysrc.json"))
    assert manifests and json.loads(manifests[0].read_text())["pack"] == "mypack"


def test_new_flag_wins_when_both_given(capsys):
    _, out, err = _run(["--json", "plugin", "list", "--pack", "courts-legal", "--beat", "us-state-local"], capsys)
    _, expect, _ = _run(["--json", "plugin", "list", "--pack", "courts-legal"], capsys)
    assert out == expect
    assert "--beat is ignored because --pack is also set" in err and REMOVAL_RELEASE in err


def test_resolve_flag_aliases_unit():
    import argparse
    ns = argparse.Namespace(pack=None, beat_alias="x")
    env_mod.resolve_flag_aliases(ns, (("pack", "beat_alias", "--pack", "--beat"),))
    assert ns.pack == "x" and not hasattr(ns, "beat_alias")


def test_beat_is_hidden_from_help(capsys):
    with pytest.raises(SystemExit):
        cli.main(["plugin", "list", "--help"])
    assert "--beat" not in capsys.readouterr().out


# --- MCP argument ------------------------------------------------------------

def _mcp_sources(args, **kw):
    resp = mcp_server.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "proviso_sources", "arguments": args}}, **kw)
    return json.loads(resp["result"]["content"][0]["text"])


def test_mcp_beat_argument_is_an_alias_of_pack(capsys):
    assert _mcp_sources({"beat": "courts-legal"}) == _mcp_sources({"pack": "courts-legal"})
    err = capsys.readouterr().err
    assert "beat is deprecated; use pack" in err and REMOVAL_RELEASE in err
    assert err.count("\n") == 1


def test_mcp_list_beats_is_an_alias_of_list_packs(capsys):
    assert _mcp_sources({"list_beats": True}) == _mcp_sources({"list_packs": True})
    assert "list_beats is deprecated; use list_packs" in capsys.readouterr().err


def test_mcp_pack_wins_when_both_given(capsys):
    got = _mcp_sources({"pack": "courts-legal", "beat": "us-state-local"})
    assert got == _mcp_sources({"pack": "courts-legal"})
    assert "beat is ignored because pack is also set" in capsys.readouterr().err


def test_mcp_unknown_old_pack_is_still_an_error(capsys):
    assert "Unknown pack" in _mcp_sources({"beat": "nope"})["error"]


def test_json_output_uses_pack_only(capsys):
    _, out, _ = _run(["--json", "plugin", "list", "--packs"], capsys)
    rows = json.loads(out)
    assert rows and all("pack" in r and "beat" not in r for r in rows)


# --- plugin manifests and the SDK ---------------------------------------------

def _manifest(**extra):
    return {"name": "mysrc", "driver": "rest", "endpoint": "https://example.com/api", **extra}


def test_manifest_beat_key_is_read_as_pack(capsys):
    from proviso.core.registry import spec_from_manifest
    spec = spec_from_manifest(_manifest(beat="mypack"))
    assert spec.pack == "mypack"
    err = capsys.readouterr().err
    assert "beat is deprecated; use pack" in err and "manifest key" in err and REMOVAL_RELEASE in err
    assert err.count("\n") == 1


def test_manifest_pack_wins_over_beat(capsys):
    from proviso.core.registry import spec_from_manifest
    spec = spec_from_manifest(_manifest(pack="newpack", beat="oldpack"))
    assert spec.pack == "newpack"
    assert "beat is ignored because pack is also set" in capsys.readouterr().err


def test_manifest_without_beat_is_silent(capsys):
    from proviso.core.registry import spec_from_manifest
    assert spec_from_manifest(_manifest(pack="p")).pack == "p"
    assert capsys.readouterr().err == ""


def test_manifest_beat_warning_is_once_per_process(capsys):
    from proviso.core.registry import spec_from_manifest
    spec_from_manifest(_manifest(beat="a"))
    spec_from_manifest(_manifest(beat="b"))
    assert capsys.readouterr().err.count("\n") == 1


def test_default_beat_keyword_on_spec_from_manifest(capsys):
    from proviso.core.registry import spec_from_manifest
    assert spec_from_manifest(_manifest(), default_beat="viabeat").pack == "viabeat"
    assert "default_beat is deprecated; use default_pack" in capsys.readouterr().err


def test_sdk_sourcespec_beat_keyword(capsys):
    from proviso.plugin_api import SourceSpec
    base = {"name": "n", "policy_name": "n", "summary": "s", "corpus": "c"}
    spec = SourceSpec(**base, beat="oldpack")
    assert spec.pack == "oldpack"
    err = capsys.readouterr().err
    assert "beat is deprecated; use pack" in err and "keyword" in err and REMOVAL_RELEASE in err
    assert SourceSpec(**base, pack="new", beat="old").pack == "new"
    assert SourceSpec(**base).pack == "general"


def test_sdk_sourcespec_pack_wins_with_warning(capsys):
    from proviso.plugin_api import SourceSpec
    SourceSpec(name="n", policy_name="n", summary="s", corpus="c", pack="new", beat="old")
    assert "beat is ignored because pack is also set" in capsys.readouterr().err


def test_sdk_replace_still_works_on_sourcespec():
    from dataclasses import replace
    from proviso.plugin_api import SourceSpec
    spec = SourceSpec(name="n", policy_name="n", summary="s", corpus="c")
    assert replace(spec, pack="x").pack == "x"


def test_all_specs_beat_keyword(capsys):
    from proviso.core.registry import all_specs
    assert [s.name for s in all_specs(beat="courts-legal")] == \
        [s.name for s in all_specs(pack="courts-legal")]
    assert "beat is deprecated; use pack" in capsys.readouterr().err
    env_mod._warned.clear()     # one warning per name per process; start over
    got = all_specs(pack="courts-legal", beat="discovery")
    assert got == all_specs(pack="courts-legal")
    assert "beat is ignored because pack is also set" in capsys.readouterr().err


def test_scaffold_manifest_beat_keyword(tmp_path):
    """Subprocess: scaffolding registers a plugin, which would leak into this process."""
    import subprocess
    import sys
    from _env import clean_subprocess_env
    code = (
        "from proviso.core.registry import scaffold_manifest;"
        f"p = scaffold_manifest('scaf', driver='rest', endpoint='https://example.com/api',"
        f" beat='mypack', target_dir={str(tmp_path)!r}); print(p)")
    env = clean_subprocess_env(
        tmp_path,
        HOME=str(tmp_path),
        PROVISO_DB=str(tmp_path / "s.db"),
        PROVISO_ARCHIVE=str(tmp_path / "ar"),
    )
    root = str(Path(proviso.__file__).resolve().parent.parent)
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, cwd=root)
    assert r.returncode == 0, r.stderr
    assert json.loads(Path(r.stdout.strip()).read_text())["pack"] == "mypack"
    assert "beat is deprecated; use pack" in r.stderr and REMOVAL_RELEASE in r.stderr
