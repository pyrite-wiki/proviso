"""Tests for #20 moving `oscn` into the opt-in `us-state-local` pack."""
from __future__ import annotations

import json
from pathlib import Path

from proviso import mcp_server
from proviso.cli import EXIT_USAGE, main
from proviso.core import investigate, registry
from proviso.core.http import use_transport
from proviso.core.results import AccessBlocker, VerifiedAbsence
from proviso.core.store import Store


def test_oscn_disabled_by_default_and_listed_as_optional():
    assert registry.get_spec("oscn") is None
    assert registry.SOURCE_PACKS["oscn"] == "us-state-local"
    assert registry.get_spec("oscn", include_optional=True) is not None

    opt_by_name = {item["name"]: item for item in registry.available_optional_plugins()}
    assert "oscn" in opt_by_name
    assert opt_by_name["oscn"]["pack"] == "us-state-local"
    assert opt_by_name["oscn"]["enabled"] is False
    assert registry.disabled_optional_plugin("oscn")["pack"] == "us-state-local"


def test_oscn_cli_disabled_gives_actionable_guidance_without_opening_store(monkeypatch, tmp_path, capsys):
    store_path = tmp_path / "store.db"
    monkeypatch.setenv("PROVISO_STORE_PATH", str(store_path))

    rc = main(["oscn", "--county", "caddo", "--lname", "Mercer"])
    assert rc == EXIT_USAGE
    err = capsys.readouterr().err
    assert "us-state-local" in err
    assert "proviso plugin enable us-state-local" in err
    assert "PROVISO_ENABLED_PACKS=us-state-local" in err
    assert not store_path.exists()

    rc_json = main(["oscn", "--county", "caddo", "--lname", "Mercer", "--json"])
    assert rc_json == EXIT_USAGE
    payload = json.loads(capsys.readouterr().out)
    assert payload["disabled"] is True
    assert payload["pack"] == "us-state-local"
    assert payload["enable_cmd"] == "proviso plugin enable us-state-local"
    assert not store_path.exists()


def test_oscn_sources_cli_and_mcp_disabled_guidance(monkeypatch, tmp_path, capsys):
    store_path = tmp_path / "store.db"
    monkeypatch.setenv("PROVISO_STORE_PATH", str(store_path))

    rc = main(["sources", "oscn"])
    assert rc == EXIT_USAGE
    err = capsys.readouterr().err
    assert "proviso plugin enable us-state-local" in err

    res_disabled = mcp_server.call_mcp_tool("proviso_sources", {"source": "oscn"})
    assert res_disabled["isError"] is True
    err_data = json.loads(res_disabled["content"][0]["text"])
    assert err_data["disabled"] is True
    assert err_data["pack"] == "us-state-local"
    assert "proviso_pack_manage" in err_data["error"]

    res_opt = mcp_server.call_mcp_tool(
        "proviso_sources",
        {"source": "oscn", "include_optional": True},
    )
    assert res_opt["isError"] is False
    spec_data = json.loads(res_opt["content"][0]["text"])
    assert spec_data["name"] == "oscn"
    assert spec_data["pack"] == "us-state-local"
    assert "county" in spec_data["options"]


def test_oscn_investigate_and_mcp_search_disabled_blocker(tmp_path):
    with Store(tmp_path / "store.db") as store:
        out = investigate.run_single_source(
            "oscn",
            "",
            extra={"county": "caddo", "lname": "Mercer"},
            store=store,
        )
        assert isinstance(out, AccessBlocker)
        assert out.coverage.errored == {"oscn": "pack-disabled"}
        assert "proviso plugin enable us-state-local" in out.detail
        assert "proviso_pack_manage" in out.detail

        mcp_out = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "oscn", "query": "", "options": {"county": "caddo", "lname": "Mercer"}},
            store=store,
        )
        data = json.loads(mcp_out["content"][0]["text"])
        assert data["outcome"] == "AccessBlocker"
        assert data["coverage"]["errored"] == {"oscn": "pack-disabled"}
        assert "proviso_pack_manage" in data["detail"]


def test_oscn_restored_after_enabling_us_state_local(monkeypatch, tmp_path, capsys):
    store_path = tmp_path / "store.db"
    monkeypatch.setenv("PROVISO_STORE_PATH", str(store_path))

    assert main(["plugin", "enable", "us-state-local"]) == 0
    capsys.readouterr()
    assert registry.get_spec("oscn") is not None
    assert registry.disabled_optional_plugin("oscn") is None

    # Fresh store_path check for --list-counties without touching DB
    store_path2 = tmp_path / "store2.db"
    monkeypatch.setenv("PROVISO_STORE_PATH", str(store_path2))
    assert main(["oscn", "--list-counties"]) == 0
    out_txt = capsys.readouterr().out
    assert "Counties (77):" in out_txt
    assert not store_path2.exists()

    class _FakeOSCNTransport:
        def get(self, url: str, *, source: str, query: str = "", **kw):
            return "<html><body>Found No Records</body></html>", None

        def post_json(self, url: str, payload: dict, *, source: str, query: str = "", **kw):
            return "{}", None

        def download_file(self, url: str, dest: Path, *, source: str, query: str, **kw):
            return dest, None

    with Store(store_path) as store, use_transport(_FakeOSCNTransport()):
        out = investigate.run_single_source(
            "oscn",
            "",
            extra={"county": "caddo", "lname": "Mercer"},
            store=store,
            use_cache=False,
        )
        assert isinstance(out, VerifiedAbsence)
