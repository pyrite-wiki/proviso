"""Phase 4 (Tier 2 packaging, skill install, plugin --discover, ecosystem manifests) tests."""
from __future__ import annotations

import json
from pathlib import Path

from proviso.cli import EXIT_USAGE, main
from proviso.core import conformance, http as core_http, registry

ROOT = Path(__file__).resolve().parent.parent


def test_skill_install_copies_bundled_skill_without_creating_store_db(tmp_path, monkeypatch, capsys):
    db_path = tmp_path / "never_created.db"
    monkeypatch.setenv("PROVISO_DB", str(db_path))
    dest = tmp_path / "agent-skills" / "proviso-usage"

    rc = main(["--json", "skill", "install", "--dir", str(dest)])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert Path(payload["destination"]) == dest
    assert (dest / "SKILL.md").is_file()
    assert (dest / "references" / "sources.md").is_file()
    assert not (dest / "references" / "feedback-protocol.md").exists()
    assert not db_path.exists()

    # Refuses overwrite without --force
    rc_dup = main(["skill", "install", "--dir", str(dest)])
    assert rc_dup == EXIT_USAGE
    assert main(["skill", "install", "--dir", str(dest), "--force"]) == 0
    _ = capsys.readouterr()


def test_bundled_package_skill_stays_in_sync_with_repo_skills_dir():
    repo_dir = ROOT / "skills" / "proviso-usage"
    pkg_dir = ROOT / "proviso" / "_skills" / "proviso-usage"
    for rel in ("SKILL.md", "references/sources.md"):
        assert (pkg_dir / rel).is_file(), f"Missing bundled wheel copy: {rel}"
        assert (pkg_dir / rel).read_text(encoding="utf-8") == (repo_dir / rel).read_text(encoding="utf-8")


def test_plugin_init_discover_socrata_and_arcgis(tmp_path, monkeypatch, capsys):
    pdir = tmp_path / "discovered_plugins"
    monkeypatch.setenv("PROVISO_PLUGINS_DIR", str(pdir))

    # 1. Socrata schema introspection
    socrata_view = json.dumps({
        "name": "City Vendor Payments",
        "description": "Payments issued to municipal contractors since 2020.",
        "columns": [
            {"fieldName": ":id", "dataTypeName": "meta_data"},
            {"fieldName": "payment_date", "dataTypeName": "calendar_date"},
            {"fieldName": "vendor_name", "dataTypeName": "text"},
            {"fieldName": "contract_id", "dataTypeName": "text"},
            {"fieldName": "amount", "dataTypeName": "number"},
        ],
    })
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (socrata_view, None))
    try:
        rc = main([
            "--json",
            "plugin", "init", "disc_city_pay",
            "--driver", "socrata",
            "--domain", "data.example.gov",
            "--dataset", "abcd-9876",
            "--discover",
        ])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["discovered"]["search_field"] == "vendor_name"
        assert out["discovered"]["date_field"] == "payment_date"
        manifest = json.loads((pdir / "disc_city_pay.json").read_text())
        assert manifest["search_field"] == "vendor_name"
        assert "vendor_name" in manifest["title_fields"]
        assert "City Vendor Payments" in manifest["summary"]
        assert conformance.check_source("disc_city_pay")["passed"] is True

        # 2. ArcGIS schema introspection skipping OID / Geometry / GlobalID / Shape_* noise
        arc_layer = json.dumps({
            "name": "County Business Parcels",
            "description": "Parcel ownership and situs registry.",
            "fields": [
                {"name": "OBJECTID", "type": "esriFieldTypeOID"},
                {"name": "Shape", "type": "esriFieldTypeGeometry"},
                {"name": "Shape_Area", "type": "esriFieldTypeDouble"},
                {"name": "GlobalID", "type": "esriFieldTypeGlobalID"},
                {"name": "PARCEL_PIN", "type": "esriFieldTypeString"},
                {"name": "OWNER_NAME", "type": "esriFieldTypeString"},
                {"name": "SITE_ADDRESS", "type": "esriFieldTypeString"},
            ],
        })
        monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (arc_layer, None))
        rc_arc = main([
            "--json",
            "plugin", "init", "disc_parcels",
            "--driver", "arcgis",
            "--layer-url", "https://gis.example.gov/arcgis/rest/services/Parcels/FeatureServer/0",
            "--discover",
        ])
        assert rc_arc == 0
        arc_out = json.loads(capsys.readouterr().out)
        assert arc_out["discovered"]["search_field"] == "OWNER_NAME"
        arc_manifest = json.loads((pdir / "disc_parcels.json").read_text())
        assert "OBJECTID" not in (arc_manifest.get("out_fields") or "")
        assert "Shape_Area" not in (arc_manifest.get("out_fields") or "")
        assert "OWNER_NAME" in (arc_manifest.get("out_fields") or "")
        assert conformance.check_source("disc_parcels")["passed"] is True
    finally:
        registry.REGISTRY.pop("disc_city_pay", None)
        registry.REGISTRY.pop("disc_parcels", None)


def test_ecosystem_manifests_and_oss_docs_exist_and_parse():
    plugin_json = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
    assert plugin_json["name"] == "proviso"
    assert "./skills/proviso-usage" in plugin_json["skills"]
    assert "proviso" in plugin_json["mcpServers"]

    market_json = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
    assert market_json["plugins"][0]["name"] == "proviso"

    server_json = json.loads((ROOT / "server.json").read_text())
    assert server_json["packages"][0]["identifier"] == "proviso-research"  # PyPI distribution (the "proviso" PyPI name is an unrelated project)
    assert server_json["packages"][0]["transport"]["type"] == "stdio"

    for doc in ("SECURITY.md", "CHANGELOG.md", "docs/architecture.md", "docs/adding-a-source.md"):
        assert (ROOT / doc).is_file(), f"Missing OSS file {doc}"


def test_mcp_resources_resolve_from_bundled_package_skills(tmp_path, monkeypatch):
    """#7: MCP resources resolve cleanly from packaged proviso/_skills even without repo-root skills/."""
    from proviso import mcp_server

    db_path = tmp_path / "never-created-by-resources.db"
    monkeypatch.setenv("PROVISO_DB", str(db_path))

    assert mcp_server.skill_asset_dir() == (ROOT / "proviso" / "_skills" / "proviso-usage")
    contents = mcp_server.read_mcp_resource("proviso://skill/proviso-usage")
    assert len(contents) == 1 and contents[0]["mimeType"] == "text/markdown"
    assert "VerifiedAbsence" in contents[0]["text"]
    assert not db_path.exists()


def _pep440_to_semver(v: str) -> str:
    import re
    m = re.fullmatch(r"(\d+\.\d+\.\d+)(?:(a|b|rc)(\d+))?", v)
    assert m, f"Unsupported version format: {v!r}"
    base, pre, num = m.groups()
    tag = {"a": "alpha", "b": "beta", "rc": "rc"}.get(pre or "")
    return f"{base}-{tag}.{num}" if tag else base


def test_packaging_manifests_version_and_mcp_registry_parity():
    """#16: pyproject, package __version__, server.json, plugin manifests, scripts, and README match."""
    import re
    import proviso
    from proviso.cli import build_parser

    raw_pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    try:
        import tomllib
        py_data = tomllib.loads(raw_pyproject)
        py_ver = py_data["project"]["version"]
        scripts = py_data["project"]["scripts"]
    except ImportError:  # Python 3.10
        m = re.search(r'^version\s*=\s*"([^"]+)"', raw_pyproject, re.M)
        assert m
        py_ver = m.group(1)
        scripts = {
            "proviso": "proviso.cli:cli" if 'proviso = "proviso.cli:cli"' in raw_pyproject else "",
            "proviso-mcp": "proviso.mcp_server:main" if 'proviso-mcp = "proviso.mcp_server:main"' in raw_pyproject else "",
        }

    assert py_ver == proviso.__version__
    expected_semver = _pep440_to_semver(proviso.__version__)

    srv = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    plug = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    mkt = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))

    assert srv["version"] == expected_semver
    assert srv["packages"][0]["version"] == expected_semver
    assert plug["version"] == expected_semver
    assert mkt["plugins"][0]["version"] == expected_semver
    assert scripts["proviso"] == "proviso.cli:cli"
    assert scripts["proviso-mcp"] == "proviso.mcp_server:main"

    # server.json `packageArguments[0]` must stay a valid CLI subcommand
    arg0 = srv["packages"][0]["packageArguments"][0]["value"]
    assert arg0 == "mcp"
    parser, _dyn = build_parser()
    parsed = parser.parse_args([arg0, "--list-tools"])
    assert parsed.cmd == "mcp" and parsed.list_tools is True

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "<!-- mcp-name: io.github.pyrite-wiki/proviso -->" in readme
    assert "uvx" in readme and "proviso" in readme


def test_pypi_distribution_name_and_uvx_alias():
    """The PyPI name `proviso` belongs to an unrelated project, so we ship as `proviso-research`
    with a same-named console script so `uvx proviso-research mcp` (server.json) resolves."""
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    text = (root / "pyproject.toml").read_text()  # no tomllib on Python 3.10
    assert re.search(r'(?m)^name\s*=\s*"proviso-research"\s*$', text)
    assert re.search(r'(?m)^proviso-research\s*=\s*"proviso\.cli:cli"\s*$', text)
    assert re.search(r'(?m)^proviso\s*=\s*"proviso\.cli:cli"\s*$', text)
