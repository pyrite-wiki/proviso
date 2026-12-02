"""Keep documentation facts aligned with the code registry, MCP tools, and CLI."""
from __future__ import annotations

import json
import pathlib
import re

from proviso.cli import EXIT_BY_OUTCOME
from proviso.core import bulk, registry
from proviso.core.results import Outcome
from proviso.mcp_server import list_mcp_tools

ROOT = pathlib.Path(__file__).resolve().parent.parent
README_PATH = ROOT / "README.md"
ARCH_PATH = ROOT / "docs" / "architecture.md"
PYPROJECT_PATH = ROOT / "pyproject.toml"
PLUGIN_JSON_PATH = ROOT / ".claude-plugin" / "plugin.json"
SKILL_PATHS = (
    ROOT / "skills" / "proviso-usage" / "SKILL.md",
    ROOT / "proviso" / "_skills" / "proviso-usage" / "SKILL.md",
)


def _pyproject_description() -> str:
    raw = PYPROJECT_PATH.read_text(encoding="utf-8")
    try:
        import tomllib  # Python 3.11+

        return str(tomllib.loads(raw)["project"]["description"])
    except ModuleNotFoundError:
        m = re.search(r'^description\s*=\s*"([^"]+)"', raw, re.MULTILINE)
        assert m is not None, "Could not parse [project].description from pyproject.toml"
        return m.group(1)


def _extract_markdown_table(text: str, header_pattern: str) -> list[list[str]]:
    """Return data rows (list of cell strings) for the first table matching `header_pattern`."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.lstrip().startswith("|") and re.search(header_pattern, line, re.IGNORECASE):
            rows: list[list[str]] = []
            for row_line in lines[i + 2 :]:
                if not row_line.lstrip().startswith("|"):
                    break
                cells = [c.strip() for c in row_line.strip().strip("|").split("|")]
                rows.append(cells)
            return rows
    raise AssertionError(f"Could not find markdown table matching header {header_pattern!r}")


def test_builtin_source_count_matches_registry():
    default_count = len(registry.all_specs())
    optional_count = len(registry.all_specs(include_optional=True)) - default_count
    assert default_count > 0

    for doc_path in (README_PATH, *SKILL_PATHS):
        text = doc_path.read_text(encoding="utf-8")
        assert re.search(rf"\b{default_count}\s+built-in\b", text, re.IGNORECASE), (
            f"{doc_path.relative_to(ROOT)} must mention '{default_count} built-in'"
        )
        # No stale "<M> built-in" count elsewhere in the same doc.
        found_builtin = [int(n) for n in re.findall(r"\b(\d+)\s+built-in\b", text, re.IGNORECASE)]
        assert all(n == default_count for n in found_builtin), (
            f"{doc_path.relative_to(ROOT)} has conflicting built-in counts: {found_builtin} "
            f"(expected {default_count})"
        )

    for skill_path in SKILL_PATHS:
        text = skill_path.read_text(encoding="utf-8")
        assert re.search(rf"\b{optional_count}\s+optional\b", text, re.IGNORECASE), (
            f"{skill_path.relative_to(ROOT)} must mention '{optional_count} optional'"
        )

    plugin_desc = str(json.loads(PLUGIN_JSON_PATH.read_text(encoding="utf-8"))["description"])
    pyproject_desc = _pyproject_description()
    for label, desc in (("plugin.json", plugin_desc), ("pyproject.toml", pyproject_desc)):
        counts = [int(n) for n in re.findall(r"\b(\d+)\+?\b(?=[^.;]*\bsources?\b)", desc, re.IGNORECASE)]
        assert all(n == default_count for n in counts), (
            f"{label} description states source count(s) {counts}, expected {default_count}: {desc!r}"
        )


def test_readme_sources_table_lists_every_default_source():
    default_names = {s.name for s in registry.all_specs()}
    optional_only = {s.name for s in registry.all_specs(include_optional=True)} - default_names

    readme = README_PATH.read_text(encoding="utf-8")
    rows = _extract_markdown_table(readme, r"Built-in Sources")
    assert rows, "README.md Built-in Sources table is empty"

    table_sources: set[str] = set()
    for cells in rows:
        if len(cells) >= 2:
            table_sources.update(re.findall(r"`([a-z0-9_]+)`", cells[1]))

    missing = sorted(default_names - table_sources)
    assert not missing, f"Default-enabled sources missing from README.md sources table: {missing}"

    misplaced_optional = sorted(optional_only & table_sources)
    assert not misplaced_optional, (
        f"Optional-only sources listed in README.md Built-in Sources table: {misplaced_optional}"
    )


def test_readme_mcp_tools_match_server():
    tools = list_mcp_tools()
    tool_names = [t["name"] for t in tools]
    expected_count = len(tools)
    assert expected_count > 0

    readme = README_PATH.read_text(encoding="utf-8")
    m = re.search(r"###\s+(?:\d+\.\s+)?MCP Server.*?(?=\n###\s+|\n---|\Z)", readme, re.DOTALL)
    assert m is not None, "Could not locate MCP Server section in README.md"
    mcp_section = m.group(0)

    assert re.search(rf"\b{expected_count}\s+(?:[\w/-]+\s+){{0,3}}tools?\b", mcp_section, re.IGNORECASE), (
        f"README.md MCP Server section does not state {expected_count} tools"
    )
    exposed_counts = [
        int(n) for n in re.findall(r"\bexposing\s+(\d+)\s+(?:[\w/-]+\s+){0,3}tools?\b", mcp_section, re.IGNORECASE)
    ]
    assert all(n == expected_count for n in exposed_counts), (
        f"README.md MCP tool count(s) {exposed_counts} do not match list_mcp_tools() ({expected_count})"
    )

    missing_tools = [name for name in tool_names if not re.search(rf"\b{re.escape(name)}\b", readme)]
    assert not missing_tools, f"MCP tools missing from README.md: {missing_tools}"


def test_architecture_countability_matches_registry():
    specs_by_name = {s.name: s for s in registry.all_specs(include_optional=True)}
    arch = ARCH_PATH.read_text(encoding="utf-8")

    countable_lines = [line for line in arch.splitlines() if re.search(r"counts:\s*true", line, re.IGNORECASE)]
    uncountable_lines = [line for line in arch.splitlines() if re.search(r"counts:\s*false", line, re.IGNORECASE)]
    assert countable_lines, "docs/architecture.md missing 'counts: true' list"
    assert uncountable_lines, "docs/architecture.md missing 'counts: false' list"

    countable_named = [
        tok for line in countable_lines for tok in re.findall(r"`([a-z0-9_]+)`", line) if tok in specs_by_name
    ]
    uncountable_named = [
        tok for line in uncountable_lines for tok in re.findall(r"`([a-z0-9_]+)`", line) if tok in specs_by_name
    ]
    assert countable_named, "No known source names found on countable line in docs/architecture.md"
    assert uncountable_named, "No known source names found on uncountable line in docs/architecture.md"

    wrong_countable = [name for name in countable_named if not specs_by_name[name].counts]
    wrong_uncountable = [name for name in uncountable_named if specs_by_name[name].counts]
    assert not wrong_countable, (
        f"docs/architecture.md lists counts=False source(s) under countable: {wrong_countable}"
    )
    assert not wrong_uncountable, (
        f"docs/architecture.md lists counts=True source(s) under uncountable: {wrong_uncountable}"
    )


def test_architecture_outcomes_table_matches_cli_exit_codes():
    # Verify EXIT_BY_OUTCOME itself covers all concrete Outcome subclasses.
    outcome_subclasses = set(Outcome.__subclasses__())
    assert outcome_subclasses == set(EXIT_BY_OUTCOME.keys()), (
        f"EXIT_BY_OUTCOME keys {set(EXIT_BY_OUTCOME)} diverge from Outcome subclasses {outcome_subclasses}"
    )

    arch = ARCH_PATH.read_text(encoding="utf-8")
    rows = _extract_markdown_table(arch, r"Outcome\s*\|\s*Exit")
    assert rows, "docs/architecture.md Outcomes table is empty"

    documented: dict[str, int] = {}
    for cells in rows:
        if len(cells) < 2:
            continue
        name_m = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", cells[0])
        code_m = re.search(r"\b(\d+)\b", cells[1])
        if name_m and code_m:
            documented[name_m.group(1)] = int(code_m.group(1))

    for outcome_cls, exit_code in EXIT_BY_OUTCOME.items():
        name = outcome_cls.__name__
        assert name in documented, f"Outcome {name!r} missing from docs/architecture.md outcomes table"
        assert documented[name] == exit_code, (
            f"docs/architecture.md documents {name} as exit {documented[name]}, expected {exit_code}"
        )


def test_bulk_cli_help_lists_all_bulk_sources(capsys):
    from proviso.cli import main

    for argv in (["--help"], ["bulk", "warm", "--help"]):
        try:
            main(argv)
        except SystemExit as exc:
            assert exc.code == 0
        out = capsys.readouterr().out
        missing = [src for src in bulk.ALL_BULK_SOURCES if not re.search(rf"\b{re.escape(src)}\b", out)]
        assert not missing, f"CLI {' '.join(argv)} help omits bulk source(s): {missing}"
