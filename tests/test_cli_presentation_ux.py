"""Tests for CLI presentation polish: grouped --help, compact `sources`, and OFAC programme brackets."""
from __future__ import annotations

import argparse
import json
import re
import time
from pathlib import Path

import pytest

from proviso import cli
from proviso.core.registry import all_specs, get_spec
from proviso.core.results import Hit
from proviso.sources import sanctions


def _subcommand_action(parser: argparse.ArgumentParser) -> argparse._SubParsersAction:
    sub = next(
        (act for act in parser._actions if isinstance(act, argparse._SubParsersAction)),
        None,
    )
    assert sub is not None
    return sub


def _extract_group_commands(help_text: str) -> dict[str, list[tuple[str, str]]]:
    """Parse grouped command sections (`Start here:`, `Sources:`, `Evidence:`, `Admin:`) from help text."""
    headings = ("Start here:", "Sources:", "Evidence:", "Admin:")
    groups: dict[str, list[tuple[str, str]]] = {}
    current: str | None = None
    for line in help_text.splitlines():
        if line in headings:
            current = line[:-1]
            groups[current] = []
            continue
        if current is not None:
            if not line.strip():
                current = None
                continue
            m = re.match(r"^  ([A-Za-z0-9_-]+)(?:\s+(.*))?$", line)
            if m:
                groups[current].append((m.group(1), (m.group(2) or "").strip()))
    return groups


def test_help_groups_order_epilog_and_no_jargon(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out

    # Four group headings appear in exact required order
    positions = [out.index(h) for h in ("Start here:", "Sources:", "Evidence:", "Admin:")]
    assert positions == sorted(positions)

    groups = _extract_group_commands(out)
    assert set(groups) == {"Start here", "Sources", "Evidence", "Admin"}

    start_names = [n for n, _ in groups["Start here"]]
    source_names = [n for n, _ in groups["Sources"]]
    evidence_names = [n for n, _ in groups["Evidence"]]
    admin_names = [n for n, _ in groups["Admin"]]

    expected_start = ["investigate", "doctor", "config", "sources", "mcp", "skill"]
    assert [n for n in start_names if n != "setup"] == expected_start
    assert start_names[0] in ("setup", "investigate")
    assert evidence_names == ["extract", "record", "archive", "browser"]
    assert "fedreg" in source_names
    assert out.index("fedreg") > out.index("Start here:")
    assert source_names == sorted(source_names)
    assert "gate" in admin_names

    # Epilog contains examples and exit codes
    assert "examples:" in out
    assert "exit codes:" in out
    assert "10 Hit" in out and "11 VerifiedAbsence" in out and "2 usage error" in out
    assert out.index("exit codes:") > out.index("Admin:")

    # Jargon removed
    assert "humanomation" not in out.lower()
    assert "local dynamic filtering" not in out.lower()

    # Source descriptions kept to one line each (<= 70 chars)
    for name, desc in groups["Sources"]:
        assert "\n" not in desc
        assert len(desc) <= 70, f"source {name!r} description too long ({len(desc)}): {desc!r}"

    # Subcommand --help keeps standard argparse output (no top-level groups)
    with pytest.raises(SystemExit) as sub_exc:
        cli.main(["gate", "--help"])
    assert sub_exc.value.code == 0
    sub_out = capsys.readouterr().out
    assert "Start here:" not in sub_out
    assert "exit codes:" not in sub_out


def test_help_unlisted_subcommand_dynamic_plugin_and_uniqueness(tmp_path, monkeypatch):
    # 1. Every subparser choice appears exactly once
    p, _ = cli.build_parser()
    sub = _subcommand_action(p)
    help_text = p.format_help()
    groups = _extract_group_commands(help_text)
    rendered = [name for entries in groups.values() for name, _ in entries]
    assert len(rendered) == len(set(rendered)), "duplicate subcommand in --help"
    assert set(rendered) == set(sub.choices)

    # 2. An unlisted subcommand added directly to subparsers falls into Admin, never dropped
    sub.add_parser("custom_unlisted_cmd", help="an unlisted command for testing")
    help_with_extra = p.format_help()
    groups_extra = _extract_group_commands(help_with_extra)
    rendered_extra = [name for entries in groups_extra.values() for name, _ in entries]
    assert len(rendered_extra) == len(set(rendered_extra))
    assert set(rendered_extra) == set(sub.choices)
    assert "custom_unlisted_cmd" in [n for n, _ in groups_extra["Admin"]]

    # 3. A dynamic plugin manifest lands in Sources alphabetically and appears once
    plug_dir = tmp_path / "plugins"
    plug_dir.mkdir()
    (plug_dir / "aa_demo_plugin.json").write_text(
        json.dumps({
            "name": "aa_demo_plugin",
            "driver": "rest",
            "endpoint": "https://api.example.gov/demo",
            "rows_path": "results",
            "summary": "Demo dynamic plugin for testing help grouping",
            "corpus": "Demo records",
            "not_searched": ["Other records"],
            "caveats": ["Test only"],
        }),
        encoding="utf-8",
    )
    monkeypatch.setenv("PROVISO_PLUGINS_DIR", str(plug_dir))
    from proviso.core import limits as limits_mod, registry as registry_mod

    try:
        p2, dyn = cli.build_parser()
        assert "aa_demo_plugin" in dyn
        sub2 = _subcommand_action(p2)
        groups2 = _extract_group_commands(p2.format_help())
        source_names2 = [n for n, _ in groups2["Sources"]]
        rendered2 = [name for entries in groups2.values() for name, _ in entries]
        assert "aa_demo_plugin" in source_names2
        assert source_names2 == sorted(source_names2)
        assert len(rendered2) == len(set(rendered2))
        assert set(rendered2) == set(sub2.choices)
    finally:
        registry_mod.REGISTRY.pop("aa_demo_plugin", None)
        limits_mod.POLICIES.pop("aa_demo_plugin", None)


def test_sources_compact_default_detail_and_json_unchanged(capsys):
    specs = all_specs()

    # Default text output is compact: <= len(specs) + 6 lines, has header and summary
    assert cli.main(["sources"]) == 0
    compact_out = capsys.readouterr().out
    lines = compact_out.strip().splitlines()
    assert len(lines) <= len(specs) + 7
    assert re.match(r"^SOURCE\s+READY\s+KEY/SETUP\s+WHAT IT COVERS$", lines[0])
    assert lines[-1] == "Details: proviso sources --detail (or proviso sources <name>)"
    assert any(re.match(rf"^{len(specs)} sources, \d+ ready", ln) for ln in lines)
    for sp in specs:
        assert any(ln.startswith(f"{sp.name} ") or ln == sp.name for ln in lines[1:-1])

    # --detail equals the previous full renderer
    assert cli.main(["sources", "--detail"]) == 0
    detail_out = capsys.readouterr().out
    assert detail_out == cli._format_sources_detail(specs) + "\n"
    assert "== Registered sources & epistemic boundaries ==" in detail_out
    assert "NOT searched:" in detail_out

    # Single named source still prints full detail
    assert cli.main(["sources", "fedreg"]) == 0
    single_out = capsys.readouterr().out
    assert single_out == cli._format_sources_detail([get_spec("fedreg")]) + "\n"
    assert "NOT searched:" in single_out

    # --json output is unchanged and identical with or without --detail
    assert cli.main(["--json", "sources"]) == 0
    json_default_raw = capsys.readouterr().out
    assert cli.main(["--json", "sources", "--detail"]) == 0
    json_detail_raw = capsys.readouterr().out
    assert json_default_raw == json_detail_raw
    payload = json.loads(json_default_raw)
    assert len(payload) == len(specs)
    expected_keys = {
        "name", "policy_name", "summary", "pack", "corpus", "not_searched",
        "caveats", "exact_match_supported", "counts", "requires_key",
        "tier", "driver", "origin", "options", "limits",
    }
    for item in payload:
        assert expected_keys <= set(item.keys())


def _parse_sources_table(text: str) -> dict[str, tuple[str, str]]:
    """Return `{source_name: (ready, rest_of_line)}` from compact `proviso sources` output."""
    rows: dict[str, tuple[str, str]] = {}
    for line in text.splitlines()[1:]:
        if not line.strip() or " sources, " in line or line.startswith(("Details:", "1 build", "2 build", "3 build", "4 build", "5 build", "6 build", "7 build", "8 build")):
            continue
        parts = line.split(None, 2)
        if len(parts) >= 2:
            rows[parts[0]] = (parts[1], parts[2] if len(parts) > 2 else "")
    return rows


def test_sources_ready_column_sec_courtlistener_and_bulk(monkeypatch, tmp_path, capsys):
    # No contact email, no CourtListener token, cold bulk dirs
    monkeypatch.delenv("PROVISO_CONTACT_EMAIL", raising=False)
    monkeypatch.delenv("PROVISO_SEC_UA", raising=False)
    monkeypatch.delenv("COURTLISTENER_TOKEN", raising=False)
    monkeypatch.setenv("COURTLISTENER_TOKEN_FILE", str(tmp_path / "no-such-token"))

    assert cli.main(["sources"]) == 0
    out_unset = capsys.readouterr().out
    rows_unset = _parse_sources_table(out_unset)
    assert rows_unset["sec"][0] == "no"
    assert "contact email" in rows_unset["sec"][1]
    assert rows_unset["courtlistener"][0] == "no"
    assert "COURTLISTENER_TOKEN" in rows_unset["courtlistener"][1]
    assert rows_unset["sanctions"][0] == "yes"
    assert "index on first use" in rows_unset["sanctions"][1]
    assert "need setup (courtlistener, sec): run `proviso setup`" in out_unset
    assert rows_unset["fedreg"][0] == "yes"

    # Set non-placeholder contact email -> sec becomes ready
    monkeypatch.setenv("PROVISO_CONTACT_EMAIL", "analyst@newsroom-research.dev")
    assert cli.main(["sources"]) == 0
    out_sec = capsys.readouterr().out
    rows_sec = _parse_sources_table(out_sec)
    assert rows_sec["sec"][0] == "yes"
    assert rows_sec["courtlistener"][0] == "no"

    # Set CourtListener token -> courtlistener becomes ready
    monkeypatch.setenv("COURTLISTENER_TOKEN", "cl-test-token")
    assert cli.main(["sources"]) == 0
    rows_cl = _parse_sources_table(capsys.readouterr().out)
    assert rows_cl["courtlistener"][0] == "yes"

    # Warm a local sanctions index -> the first-use note goes away
    sanc_dir = tmp_path / "sanctions_warm"
    monkeypatch.setenv("PROVISO_SANCTIONS_DIR", str(sanc_dir))
    conn = sanctions.conn_for(sanc_dir)
    try:
        for lst in sanctions.ALL_LISTS:
            sanctions.index_sanctions_data(
                conn,
                lst,
                [{"list_name": lst, "entity_id": "1", "primary_name": "Test Entity", "programme": "TEST"}],
                [{"list_name": lst, "entity_id": "1", "alias_name": "Test Entity",
                  "norm_name": "test entity", "is_primary": 1}],
            )
    finally:
        conn.close()
    assert cli.main(["sources"]) == 0
    rows_warm = _parse_sources_table(capsys.readouterr().out)
    assert rows_warm["sanctions"][0] == "yes"
    assert "index on first use" not in rows_warm["sanctions"][1]


def test_sanctions_normalize_programme_unit_and_parsers():
    assert sanctions.normalize_programme("UKRAINE-EO13662] [RUSSIA-EO14024") == "UKRAINE-EO13662, RUSSIA-EO14024"
    assert sanctions.normalize_programme("[UKRAINE-EO13662] [RUSSIA-EO14024]") == "UKRAINE-EO13662, RUSSIA-EO14024"
    assert sanctions.normalize_programme("UKRAINE-EO13662] [RUSSIA-EO14024] [CYBER2") == "UKRAINE-EO13662, RUSSIA-EO14024, CYBER2"
    assert sanctions.normalize_programme("SDGT") == "SDGT"
    assert sanctions.normalize_programme("[SDGT]") == "SDGT"
    assert sanctions.normalize_programme("") == ""
    assert sanctions.normalize_programme(None) == ""
    assert sanctions.normalize_programme("   ") == ""
    assert sanctions.normalize_programme("UKRAINE-EO13662, RUSSIA-EO14024") == "UKRAINE-EO13662, RUSSIA-EO14024"
    assert sanctions.normalize_programme("The Russia (Sanctions) (EU Exit) Regulations 2019") == (
        "The Russia (Sanctions) (EU Exit) Regulations 2019"
    )
    assert sanctions.normalize_programme("Regime [2024]") == "Regime [2024]"

    # Parse-time normalization in OFAC SDN CSV
    ofac_csv = (
        '101,"MULTI PROG CORP",-0-,"UKRAINE-EO13662] [RUSSIA-EO14024",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-\n'
        '102,"SINGLE PROG CORP",-0-,"SDGT",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-\n'
        '103,"EMPTY PROG CORP",-0-,"-0-",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-\n'
    )
    ents, _ = sanctions.parse_ofac_csv(ofac_csv)
    by_id = {e["entity_id"]: e for e in ents}
    assert by_id["101"]["programme"] == "UKRAINE-EO13662, RUSSIA-EO14024"
    assert by_id["102"]["programme"] == "SDGT"
    assert by_id["103"]["programme"] == ""

    # EU / UK / UN parsers also normalize bracketed programmes if present
    eu_csv = (
        "Entity_LogicalId;NameAlias_WholeName;Entity_Regulation_Programme\n"
        "501;EU MULTI CORP;RUS] [BLR\n"
    )
    eu_ents, _ = sanctions.parse_eu_csv(eu_csv)
    assert eu_ents[0]["programme"] == "RUS, BLR"

    uk_csv = (
        "Unique ID,Designation Type,Regime Name,Name Type,Name 6,Name 1,Name 2,Name 3,Name 4,Name 5\n"
        'UK501,Entity,"RUS] [BLR",Primary Name,UK MULTI CORP,,,,,\n'
    )
    uk_ents, _ = sanctions.parse_uk_csv(uk_csv)
    assert uk_ents[0]["programme"] == "RUS, BLR"

    un_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b"<CONSOLIDATED_LIST><ENTITIES><ENTITY>"
        b"<DATAID>9001</DATAID><FIRST_NAME>UN MULTI CORP</FIRST_NAME>"
        b"<UN_LIST_TYPE>ISIL] [Al-Qaida</UN_LIST_TYPE>"
        b"</ENTITY></ENTITIES></CONSOLIDATED_LIST>"
    )
    un_ents, _ = sanctions.parse_un_xml(un_xml)
    assert un_ents[0]["programme"] == "ISIL, Al-Qaida"


def test_sanctions_display_and_json_normalize_legacy_warm_index(tmp_path, kit):
    """Pre-existing indexes holding raw `A] [B` values still render normalized at query time."""
    store, limiter = kit
    cdir = tmp_path / "legacy_sanctions"
    conn = sanctions.conn_for(cdir)
    try:
        now = time.time()
        conn.execute(
            "INSERT INTO sanctions_entities VALUES (?,?,?,?,?,?,?,?,?)",
            (
                "ofac",
                "777",
                "LEGACY BRACKET CORP",
                "entity",
                "UKRAINE-EO13662] [RUSSIA-EO14024",
                "",
                "",
                "https://sanctionssearch.ofac.treas.gov/",
                "",
            ),
        )
        conn.execute(
            "INSERT INTO sanctions_aliases (list_name, entity_id, alias_name, norm_name, is_primary) "
            "VALUES (?,?,?,?,?)",
            ("ofac", "777", "LEGACY BRACKET CORP", "legacy bracket", 1),
        )
        conn.execute(
            "INSERT OR REPLACE INTO sanctions_indexed_files "
            "(list_name, indexed_at, entity_count, alias_count, sha256, source_date) "
            "VALUES (?,?,?,?,?,?)",
            ("ofac", now, 1, 1, "abc123", ""),
        )
        conn.commit()
    finally:
        conn.close()

    out = sanctions.search(
        "LEGACY BRACKET CORP",
        lists="ofac",
        store=store,
        limiter=limiter,
        cache_dir=cdir,
        use_cache=False,
    )
    assert isinstance(out, Hit)
    assert len(out.results) == 1
    res = out.results[0]
    assert res.meta["programme"] == "UKRAINE-EO13662, RUSSIA-EO14024"
    assert "programme: UKRAINE-EO13662, RUSSIA-EO14024" in res.snippet
    assert "] [" not in res.snippet
    payload = out.to_dict()
    assert payload["results"][0]["meta"]["programme"] == "UKRAINE-EO13662, RUSSIA-EO14024"
