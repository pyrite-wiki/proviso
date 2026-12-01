"""Regression guards keeping README.md and skill docs aligned with actual CLI flags."""
from __future__ import annotations

import argparse
import pathlib
import re
import shlex

from proviso.cli import main

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _extract_fenced_evidence_cmds(md_text: str) -> list[str]:
    """Return every standalone `proviso ...` command inside fenced bash blocks."""
    cmds: list[str] = []
    in_bash = False
    buf = ""
    for raw_line in md_text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            if buf:
                cmds.append(buf)
                buf = ""
            in_bash = not in_bash and stripped.startswith("```bash")
            continue
        if not in_bash:
            continue
        if buf:
            cont = raw_line.strip()
            if cont.endswith("\\"):
                buf = buf[:-1].rstrip() + " " + cont
            else:
                cmds.append(buf[:-1].rstrip() + " " + cont)
                buf = ""
            continue
        if stripped.startswith("proviso "):
            if stripped.endswith("\\"):
                buf = stripped
            else:
                cmds.append(stripped)
    if buf:
        cmds.append(buf)
    return cmds


def test_readme_command_examples_parse_cleanly(monkeypatch):
    """Every `proviso ...` bash example in README.md must parse without argparse errors."""
    readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
    cmd_lines = _extract_fenced_evidence_cmds(readme_text)
    assert len(cmd_lines) >= 25

    orig_parse = argparse.ArgumentParser.parse_args

    class _ParsedOK(Exception):
        pass

    def _spy_parse(self, args=None, namespace=None):
        ns = orig_parse(self, args, namespace)
        raise _ParsedOK(ns)

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", _spy_parse)

    for raw in cmd_lines:
        body = raw[len("proviso "):].split(" | ", 1)[0].replace(">/dev/null", "")
        body = re.sub(r"\[(--[^\]]+)\]", r"\1", body)
        tokens = shlex.split(body, comments=True)
        tokens = [re.sub(r"<[^>]+>", "stub", t) for t in tokens]
        try:
            main(tokens)
        except _ParsedOK:
            continue
        except SystemExit as e:
            raise AssertionError(f"README.md example failed CLI parse ({raw!r}): exit {e.code}") from e


def test_sources_md_inline_flags_exist_in_cli(monkeypatch):
    """Every inline backticked `<source> ... --flag` synopsis in references/sources.md must name real flags."""
    sources_path = ROOT / "skills" / "proviso-usage" / "references" / "sources.md"
    text = sources_path.read_text(encoding="utf-8")

    # Collect valid option strings per subcommand from the real ArgumentParser.
    orig_parse = argparse.ArgumentParser.parse_args
    subparsers_map: dict[str, set[str]] = {}

    class _CapturedParser(Exception):
        pass

    def _spy_root(self, args=None, namespace=None):
        for act in self._actions:
            if isinstance(act, argparse._SubParsersAction):
                for name, sp in act.choices.items():
                    opts: set[str] = set()
                    for sa in sp._actions:
                        opts.update(o for o in sa.option_strings if o.startswith("--"))
                    subparsers_map[name] = opts
        raise _CapturedParser()

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", _spy_root)
    try:
        main(["sources"])
    except _CapturedParser:
        pass
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", orig_parse)

    # Check inline code spans starting with a documented subcommand name.
    checked = 0
    for code in re.findall(r"`([^`]+)`", text):
        parts = code.strip().split()
        if not parts:
            continue
        sub = parts[0]
        if sub not in subparsers_map:
            continue
        for tok in parts[1:]:
            clean = tok.strip("[](),")
            if clean.startswith("--") and clean != "--all-types":
                checked += 1
                assert clean in subparsers_map[sub], (
                    f"sources.md references unknown flag {clean!r} for subcommand {sub!r} "
                    f"(known: {sorted(subparsers_map[sub])})"
                )

    # Also validate standalone `--flag` tokens in single-source paragraphs (`samgov`, `nonprofit`, `sec`, `sanctions`).
    sec_split = text.split("**SEC EDGAR (`sec`).**", 1)
    if len(sec_split) == 2:
        sec_para = sec_split[1].split("\n\n", 1)[0]
        assert "--since" not in sec_para and "--until" not in sec_para
        for flag in re.findall(r"`(--[a-z0-9-]+)", sec_para):
            checked += 1
            assert flag in subparsers_map["sec"], f"unknown sec flag {flag!r} in sources.md"

    np_split = text.split("**Nonprofit 990s (`nonprofit`) and entity collisions.**", 1)
    if len(np_split) == 2:
        np_para = np_split[1].split("\n\n", 1)[0]
        for flag in re.findall(r"`(--[a-z0-9-]+)", np_para):
            checked += 1
            assert flag in subparsers_map["nonprofit"], f"unknown nonprofit flag {flag!r} in sources.md"

    assert checked >= 12

    # Also verify known retired bogus flags/paths do not appear anywhere in sources.md.
    for retired in ("--notice-type", "--contributor", "--index-bulk", "--ntee", "--until", "bulk/sanctions", "--lobbyist", "--issue", "--employer"):
        assert retired not in text, f"Retired or drifted token {retired!r} found in references/sources.md"
