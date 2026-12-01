"""Tests for pack-organized plugin structure, catalog index, --pack filtering, and plugin_api."""
from __future__ import annotations

import json
from pathlib import Path

from proviso import mcp_server, plugin_api
from proviso.cli import main
from proviso.core import registry

PLUGINS_ROOT = Path(__file__).resolve().parent.parent / "proviso" / "plugins"


def test_plugin_catalog_index_matches_pack_manifests_on_disk():
    index_path = PLUGINS_ROOT / "index.json"
    assert index_path.is_file()
    catalog = json.loads(index_path.read_text())
    assert catalog["schema_version"] == 1

    for pack_slug in registry.PACK_DESCRIPTIONS:
        assert pack_slug in catalog["packs"]

    disk_manifests = {
        mf.relative_to(PLUGINS_ROOT).as_posix(): json.loads(mf.read_text())
        for mf in sorted(PLUGINS_ROOT.rglob("*.json"))
        if mf.name != "index.json" and not mf.name.startswith("_")
    }
    indexed_by_path = {entry["path"]: entry for entry in catalog["plugins"] if entry.get("path")}
    assert set(indexed_by_path) == set(disk_manifests)
    opt_py = [entry for entry in catalog["plugins"] if not entry.get("path")]
    assert any(entry["name"] == "docs" and entry["pack"] == "vendor-docs" for entry in opt_py)
    for entry in opt_py:
        assert (PLUGINS_ROOT / entry["pack"] / "README.md").is_file()

    for rel_path, manifest in disk_manifests.items():
        entry = indexed_by_path[rel_path]
        expected_pack = rel_path.split("/", 1)[0]
        assert entry["name"] == manifest["name"]
        assert entry["pack"] == manifest["pack"] == expected_pack
        assert entry["driver"] == manifest["driver"]
        assert entry["summary"] == manifest["summary"]
        assert entry["tier"] == manifest.get("tier", 1)
        assert (PLUGINS_ROOT / expected_pack / "README.md").is_file()


def test_all_registered_sources_carry_canonical_packs(monkeypatch):
    monkeypatch.setenv("PROVISO_ENABLED_PACKS", "all")
    specs = registry.all_specs()
    assert len(specs) >= 32
    for sp in specs:
        assert sp.pack in registry.PACK_DESCRIPTIONS, f"{sp.name} has unknown pack {sp.pack!r}"
    assert registry.get_spec("montana_cadastral").origin == "builtin-manifest:us-state-local/montana_cadastral.json"
    assert registry.get_spec("datagov_catalog").origin == "builtin-manifest:federal-open-data/datagov_catalog.json"


def test_recursive_load_plugins_and_scaffold_manifest_with_pack(tmp_path, monkeypatch):
    pdir = tmp_path / "plugins"
    pack_dir = pdir / "us-state-local"
    pack_dir.mkdir(parents=True)

    # Ignored catalog / underscore files must not break or register spurious sources
    (pdir / "index.json").write_text(json.dumps({"schema_version": 1, "plugins": []}))
    (pack_dir / "_template.json").write_text("{not valid")

    sample = {
        "name": "wa_lobby_test",
        "driver": "socrata",
        "domain": "data.wa.gov",
        "dataset_id": "abcd-1234",
        "summary": "Washington PDC lobbying portal",
        "corpus": "WA PDC Socrata dataset abcd-1234.",
        "not_searched": ["Other states"],
    }
    (pack_dir / "wa_lobby_test.json").write_text(json.dumps(sample))

    monkeypatch.setenv("PROVISO_PLUGINS_DIR", str(pdir))
    try:
        registry.load_plugins(pdir, force=True)
        loaded = registry.get_spec("wa_lobby_test")
        assert loaded is not None
        assert loaded.pack == "us-state-local"
        assert loaded.origin == "manifest:us-state-local/wa_lobby_test.json"

        nested_path = registry.scaffold_manifest(
            "va_contracts_test",
            driver="socrata",
            domain="data.virginia.gov",
            dataset_id="efgh-5678",
            pack="us-state-local",
            target_dir=pdir,
        )
        assert nested_path == pdir / "us-state-local" / "va_contracts_test.json"
        assert json.loads(nested_path.read_text())["pack"] == "us-state-local"
        assert registry.get_spec("va_contracts_test").pack == "us-state-local"

        flat_path = registry.scaffold_manifest(
            "flat_plugin_test",
            driver="rest",
            endpoint="https://example.org/api",
            target_dir=pdir,
        )
        assert flat_path == pdir / "flat_plugin_test.json"
        assert registry.get_spec("flat_plugin_test").pack == "custom"
    finally:
        for name in ("wa_lobby_test", "va_contracts_test", "flat_plugin_test"):
            registry.REGISTRY.pop(name, None)


def test_cli_and_mcp_pack_filtering(monkeypatch, capsys):
    monkeypatch.setenv("PROVISO_ENABLED_PACKS", "all")
    assert main(["--json", "sources", "--pack", "courts-legal"]) == 0
    courts = json.loads(capsys.readouterr().out)
    assert {s["name"] for s in courts} == {"courtlistener", "fedreg", "oscn"}

    assert main(["sources", "--brief", "--pack", "us-state-local"]) == 0
    brief_txt = capsys.readouterr().out
    assert "montana_cadastral" in brief_txt
    assert "pack=us-state-local" in brief_txt

    assert main(["--json", "plugin", "list", "--pack", "federal-open-data"]) == 0
    fod = json.loads(capsys.readouterr().out)
    assert [s["name"] for s in fod] == ["datagov_catalog"]

    mcp_res = mcp_server.call_mcp_tool(
        "proviso_sources", {"pack": "us-state-local", "brief": True}
    )
    assert mcp_res["isError"] is False
    items = json.loads(mcp_res["content"][0]["text"])
    assert {item["name"] for item in items} >= {"montana_cadastral", "nyc_contracts", "chicago_contracts"}
    assert all(item["pack"] == "us-state-local" for item in items)


def test_plugin_api_exports_complete():
    for symbol in plugin_api.__all__:
        assert getattr(plugin_api, symbol, None) is not None


def test_custom_plugin_args_conformance_cli_and_mcp(tmp_path, monkeypatch, capsys):
    from proviso import cli
    from proviso.core import conformance, investigate
    from proviso.core.results import Blocker, Coverage, Hit, Probe, Result

    seen_calls: list[dict] = []

    def _run_mock_registry(
        query: str = "",
        *,
        state: str = "ALL",
        min_score: int = 0,
        limit: int = 10,
        store=None,
        limiter=None,
        use_cache: bool = True,
    ):
        seen_calls.append({"query": query, "state": state, "min_score": min_score, "limit": limit})
        return plugin_api.run_source(
            query,
            source="mock_state_corp",
            url=f"https://example.gov/search?q={query}&state={state}",
            searched=f"mock_state_corp ({state}) for {query}",
            parse=lambda body: (
                plugin_api.RecognizedEmpty("empty array")
                if body == "[]"
                else [
                    Result(
                        url="https://example.gov/corp/1",
                        title=f"{query} [{state}] score={min_score}",
                        snippet="active corporation",
                        source="mock_state_corp",
                    )
                    for _ in json.loads(body)
                ]
            ),
            store=store,
            limiter=limiter,
            use_cache=use_cache,
            corpus="Mock state corporate registry.",
            not_searched=["Federal SEC filings"],
        )

    spec = plugin_api.SourceSpec(
        name="mock_state_corp",
        policy_name="mock_state_corp",
        summary="Mock state corporate registry plugin",
        corpus="Mock state corporate registry.",
        not_searched=("Federal SEC filings",),
        policy=plugin_api.Policy(windows=[(60, 30)], min_interval_s=0.0),
        pack="us-state-local",
        origin="entrypoint:mock_state_corp",
        args=(
            plugin_api.Arg(flags=("--state",), default="ALL", help="2-letter state"),
            plugin_api.Arg(flags=("--min-score",), default=0, type=int, help="Minimum score"),
        ),
        conformance_fixtures={
            "positive": json.dumps([{"id": 1}]),
            "empty": "[]",
        },
        canary_query="ACME",
        run=_run_mock_registry,
    )
    plugin_api.register(spec)
    try:
        # 1. Conformance uses custom conformance_fixtures and passes all 6 offline checks
        rep = conformance.check_source("mock_state_corp")
        assert rep["passed"] is True, rep

        # 2. CLI dynamic top-level subcommand forwards --state and --min-score
        from proviso.core import http as core_http
        monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (json.dumps([{"id": 1}]), None))

        db = tmp_path / "args.db"
        monkeypatch.setenv("PROVISO_DB", str(db))
        rc = main(["mock_state_corp", "Acme", "--state", "WA", "--min-score", "7"])
        out = capsys.readouterr().out
        assert rc == 10
        assert "Acme [WA] score=7" in out
        assert seen_calls[-1]["state"] == "WA"
        assert seen_calls[-1]["min_score"] == 7

        # 3. `plugin run --opt` forwards options too
        rc2 = main(["plugin", "run", "mock_state_corp", "Beta", "--opt", "state=OR"])
        assert rc2 == 10
        assert seen_calls[-1]["state"] == "OR"

        # 4. investigate & MCP forward extra `Arg` options
        with plugin_api.Store(tmp_path / "inv_args.db") as st:
            res = mcp_server.call_mcp_tool(
                "proviso_search",
                {"source": "mock_state_corp", "query": "Gamma", "options": {"state": "TX", "min_score": 3}, "use_cache": False},
                store=st,
            )
            assert res["isError"] is False
            payload = json.loads(res["content"][0]["text"])
            assert payload["outcome"] == "Hit"
            assert "Gamma [TX] score=3" in payload["results"][0]["title"]
    finally:
        registry.REGISTRY.pop("mock_state_corp", None)


def test_rest_manifest_root_array_apikey_post_and_conformance(tmp_path, monkeypatch):
    from proviso.core import conformance, http as core_http

    pdir = tmp_path / "plugins" / "consumer-cyber"
    pdir.mkdir(parents=True)
    manifest = {
        "name": "post_array_keyed_test",
        "driver": "rest",
        "method": "POST",
        "endpoint": "https://api.example.org/search",
        "body_template": {"term": "{query}", "max": "{limit}"},
        "api_key_env": "TEST_MOCK_API_KEY",
        "api_key_header": "X-Api-Key",
        "rows_path": "$",
        "title_fields": ["nested.title"],
        "item_url_template": "https://api.example.org/items/{nested.id}",
        "summary": "Test POST root-array API with env key",
        "corpus": "Test POST root-array API corpus.",
        "not_searched": ["Unpublished items"],
    }
    (pdir / "post_array_keyed_test.json").write_text(json.dumps(manifest))
    monkeypatch.setenv("PROVISO_PLUGINS_DIR", str(tmp_path / "plugins"))

    try:
        registry.load_plugins(tmp_path / "plugins", force=True)
        sp = registry.get_spec("post_array_keyed_test")
        assert sp is not None
        assert sp.pack == "consumer-cyber"

        # Offline conformance injects dummy api_key_env and synthesizes root array fixtures
        rep = conformance.check_source("post_array_keyed_test")
        assert rep["passed"] is True, rep

        with plugin_api.Store(tmp_path / "rest_adv.db") as st:
            lim = plugin_api.Limiter(st)
            # Missing key -> AUTH_REQUIRED blocker cleanly
            monkeypatch.delenv("TEST_MOCK_API_KEY", raising=False)
            blocked = sp.run("widget", store=st, limiter=lim, use_cache=False)
            assert isinstance(blocked, plugin_api.AccessBlocker)
            assert blocked.mechanism is plugin_api.Blocker.AUTH_WALL

            # Present key -> POST body, X-Api-Key header, root array, dotted URL template
            captured: dict = {}

            def _fake_post(url, payload, *, source, query="", headers=None, timeout=45.0):
                captured["url"] = url
                captured["payload"] = payload
                captured["headers"] = dict(headers or {})
                return json.dumps([{"nested": {"id": "42", "title": "Widget Hazard"}}]), None

            monkeypatch.setenv("TEST_MOCK_API_KEY", "secret-key-123")
            from proviso.sources import rest_manifest
            monkeypatch.setattr(rest_manifest, "post_json", _fake_post)
            monkeypatch.setattr(core_http, "post_json", _fake_post)

            hit = sp.run("widget", limit=5, store=st, limiter=lim, use_cache=False)
            assert isinstance(hit, plugin_api.Hit)
            assert hit.results[0].url == "https://api.example.org/items/42"
            assert hit.results[0].title == "Widget Hazard"
            assert captured["payload"] == {"term": "widget", "max": "5"}
            assert captured["headers"]["X-Api-Key"] == "secret-key-123"
    finally:
        registry.REGISTRY.pop("post_array_keyed_test", None)


def test_reserved_cli_command_and_malformed_plugin_visibility(tmp_path, monkeypatch, capsys):
    from proviso.core import doctor as core_doctor

    # 1. A plugin named "doctor" cannot break the built-in CLI subcommand
    reserved = plugin_api.SourceSpec(
        name="doctor",
        policy_name="doctor_plug",
        summary="Colliding name",
        corpus="Test.",
        not_searched=("None",),
        policy=plugin_api.Policy(windows=[(60, 10)]),
        run=lambda q, **k: plugin_api.Hit(query=q, coverage=plugin_api.Coverage(), results=[]),
    )
    registry.REGISTRY["doctor"] = reserved
    try:
        rc = main(["doctor"])
        assert rc == 0
        assert "proviso doctor" in capsys.readouterr().out
    finally:
        registry.REGISTRY.pop("doctor", None)

    # 2. Malformed manifest is recorded in PLUGIN_LOAD_ERRORS, surfaced in doctor & plugin check
    pdir = tmp_path / "plugins_err"
    pdir.mkdir()
    (pdir / "broken_manifest.json").write_text("{invalid json")
    monkeypatch.setenv("PROVISO_PLUGINS_DIR", str(pdir))
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "no_db.db"))
    try:
        registry.load_plugins(pdir, force=True)
        errs = registry.plugin_load_errors()
        assert any("broken_manifest.json" in e["origin"] for e in errs)

        doc = core_doctor.collect_diagnostics()
        assert doc["status"] == "warn"
        assert any("broken_manifest.json" in e["origin"] for e in doc["sources"]["load_errors"])

        assert main(["--json", "sources", "--packs"]) == 0
        packs_list = json.loads(capsys.readouterr().out)
        assert any(b["pack"] == "us-state-local" for b in packs_list)

        assert main(["sources", "--pack", "does-not-exist"]) == 2
        capsys.readouterr()

        mcp_packs = mcp_server.call_mcp_tool("proviso_sources", {"list_packs": True})
        assert mcp_packs["isError"] is False
        assert any(b["pack"] == "courts-legal" for b in json.loads(mcp_packs["content"][0]["text"]))
    finally:
        registry.PLUGIN_LOAD_ERRORS.clear()
