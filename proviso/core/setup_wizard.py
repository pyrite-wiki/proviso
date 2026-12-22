"""`proviso setup`: a guided first run (contact email, CourtListener token, watchlists).

Everything it writes goes where the rest of proviso already reads it:
the contact email through `config.set_config_value` (`~/.proviso/config.json`, 0600),
the CourtListener token to the token file `courtlistener._token()` reads (0600).
It never prints a token and never sends one anywhere.
"""
from __future__ import annotations

import getpass
import os
import sys
from typing import Callable, TextIO

from . import config as _config
from . import http as _http

CL_TOKEN_URL = "https://www.courtlistener.com/sign-in/ (Profile -> Developer Tools -> API token)"


def _cl_token_file() -> str:
    from ..sources.courtlistener import _token_file
    return _token_file()


def _cl_token_configured() -> bool:
    from ..sources.courtlistener import _token
    return bool(_token())


def save_courtlistener_token(token: str) -> str:
    """Write the token to the CourtListener token file with 0600 permissions; return the path."""
    tok = token.strip()
    if not tok or any(c.isspace() for c in tok):
        raise ValueError("token must be a single non-empty string with no spaces")
    path = _cl_token_file()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(tok + "\n")
    os.chmod(path, 0o600)
    return path


def run_setup(
    *,
    contact_email: str | None = None,
    warm: bool | None = None,
    interactive: bool | None = None,
    input_fn: Callable[[str], str] = input,
    secret_fn: Callable[[str], str] = getpass.getpass,
    out: TextIO | None = None,
    warm_fn: Callable[[], dict] | None = None,
) -> int:
    """Walk through first-run setup. Returns 0 on success, 2 on an invalid value given as a flag."""
    out = out or sys.stdout
    if interactive is None:
        interactive = sys.stdin.isatty()

    def say(msg: str = "") -> None:
        print(msg, file=out)

    say("== proviso setup ==")
    say("Proviso needs a few one-time settings. Press Enter to skip any step.\n")

    # 1. Contact email (SEC fair-access policy; Crossref/OpenAlex polite pool).
    email, src = _http.contact_email_info()
    say("1. Contact email: SEC EDGAR requires one in the User-Agent; Crossref and OpenAlex use it for their polite pool.")
    if contact_email is not None:
        try:
            path, _ = _config.set_config_value("contact-email", contact_email)
        except ValueError as exc:
            say(f"   ERROR: {exc}")
            return 2
        say(f"   saved to {path}")
    elif email:
        say(f"   already set ({src}).")
    elif interactive:
        while True:
            val = input_fn("   your email (Enter to skip): ").strip()
            if not val:
                say("   skipped; sec stays disabled until set.")
                break
            try:
                path, _ = _config.set_config_value("contact-email", val)
            except ValueError as exc:
                say(f"   {exc}")
                continue
            say(f"   saved to {path}")
            break
    else:
        say("   not set. Run: proviso config set contact-email <your-email>")

    # 2. CourtListener token.
    say("\n2. CourtListener token: its API refuses anonymous requests. A free account token works.")
    if _cl_token_configured():
        say("   already set.")
    elif interactive:
        say(f"   get one at {CL_TOKEN_URL}")
        val = secret_fn("   paste token (hidden; Enter to skip): ").strip()
        if val:
            try:
                path = save_courtlistener_token(val)
                say(f"   saved to {path} (mode 600)")
            except ValueError as exc:
                say(f"   not saved: {exc}")
        else:
            say("   skipped; courtlistener requests will be refused until set.")
    else:
        say(f"   not set. Get one at {CL_TOKEN_URL}, then export COURTLISTENER_TOKEN "
            f"or save it to {_cl_token_file()}")

    # 3. Watchlists for investigate.
    from .bulk import INVESTIGATE_BULK_SOURCES, inspect_bulk_status
    cold = [s for s in INVESTIGATE_BULK_SOURCES if not inspect_bulk_status(s).get("bulk_ready")]
    say("\n3. Watchlists: `investigate` screens FARA, sanctions (OFAC/EU/UK/UN) and ICIJ Offshore Leaks from local indexes.")
    if not cold:
        say("   already downloaded.")
    else:
        do_warm = warm
        if do_warm is None and interactive:
            ans = input_fn(f"   download {', '.join(cold)} now? one-time, a few minutes [y/N]: ").strip().lower()
            do_warm = ans in ("y", "yes")
        if do_warm:
            say("   downloading...")
            if warm_fn is None:
                from .bulk import warm_bulk_sources
                rep = warm_bulk_sources(cold, progress_cb=lambda m: say(f"   {m}"))
            else:
                rep = warm_fn()
            say("   done." if rep.get("all_ok") else "   some downloads failed; retry with `proviso bulk warm`.")
        else:
            say("   skipped. Run `proviso bulk warm` later; until then investigate skips them.")

    # 4. Optional web search key.
    from ..engines import web as _web
    provider = _web.resolve_provider("auto")
    if provider == "mwmbl":
        say("\n4. Optional: web search is using keyless Mwmbl. For much better results, export BRAVE_API_KEY")
        say("   (https://brave.com/search/api/) in your shell profile.")
    else:
        say(f"\n4. Web search: using {provider}.")

    from .doctor import collect_diagnostics
    rd = collect_diagnostics().get("readiness") or {}
    say(f"\nready: {rd.get('sources_ready')} of {rd.get('sources_total')} sources.")
    say('Next: proviso investigate "<organization>"   |   for agents: proviso skill install, or add the MCP server (see README).')
    return 0


SUPPORTED_CLIENTS: tuple[str, ...] = ("claude", "cursor", "codex", "antigravity", "pi")


def client_skill_dir(client: str) -> Path:
    """Return the skill installation directory for `client`."""
    from pathlib import Path

    home = Path.home()
    mapping = {
        "claude": home / ".claude" / "skills" / "proviso-usage",
        "codex": home / ".codex" / "skills" / "proviso-usage",
        "cursor": home / ".cursor" / "skills" / "proviso-usage",
        "antigravity": home / ".gemini" / "antigravity" / "skills" / "proviso-usage",
        "pi": home / ".pi" / "agent" / "skills" / "proviso-usage",
    }
    key = (client or "").strip().lower()
    if key not in mapping:
        raise ValueError(f"Unknown client {client!r}; expected one of: {', '.join(SUPPORTED_CLIENTS)}")
    return mapping[key]


def install_skill_files(
    dest_dir: Path,
    *,
    force: bool = False,
    dry_run: bool = False,
    require_empty_unless_force: bool = True,
) -> tuple[list[str], str]:
    """Copy bundled `proviso-usage` SKILL.md and references into `dest_dir`.

    Returns `(files, status)` where `status` is `'installed'`, `'updated'`, or `'already_installed'`.
    Raises `FileExistsError` when `require_empty_unless_force=True` and `SKILL.md` exists without `force`.
    """
    import shutil as _shutil
    from ..mcp_server import skill_asset_dir

    src_dir = skill_asset_dir()
    if not (src_dir / "SKILL.md").is_file():
        raise FileNotFoundError("bundled proviso-usage skill not found")

    exists = (dest_dir / "SKILL.md").exists()
    if exists and not force:
        if require_empty_unless_force:
            raise FileExistsError(f"{dest_dir} already contains SKILL.md (re-run with --force to overwrite)")
        return [str(dest_dir / "SKILL.md")], "already_installed"

    planned = [str(dest_dir / "SKILL.md")]
    ref_src = src_dir / "references"
    ref_files: list[Path] = []
    if ref_src.is_dir():
        for f in sorted(ref_src.iterdir()):
            if f.is_file() and f.name != "feedback-protocol.md":
                ref_files.append(f)
                planned.append(str(dest_dir / "references" / f.name))

    status = "updated" if exists else "installed"
    if dry_run:
        return planned, status

    dest_dir.mkdir(parents=True, exist_ok=True)
    _shutil.copy2(src_dir / "SKILL.md", dest_dir / "SKILL.md")
    if ref_files:
        ref_dst = dest_dir / "references"
        ref_dst.mkdir(parents=True, exist_ok=True)
        for f in ref_files:
            _shutil.copy2(f, ref_dst / f.name)
    return planned, status


def _resolve_mcp_command() -> tuple[str, list[str]]:
    from pathlib import Path
    import shutil as _shutil

    if _shutil.which("proviso-mcp"):
        return "proviso-mcp", []
    exe_path = Path(sys.executable)
    for cand_name in ("proviso-mcp", "proviso-mcp.exe"):
        venv_mcp = exe_path.with_name(cand_name)
        if venv_mcp.is_file() and os.access(venv_mcp, os.X_OK):
            return str(venv_mcp), []
    if _shutil.which("uvx"):
        return "uvx", ["proviso-research", "mcp"]
    return sys.executable, ["-m", "proviso.mcp_server"]


def _client_mcp_target(client: str) -> tuple[Path | None, str]:
    from pathlib import Path

    home = Path.home()
    key = client.strip().lower()
    if key == "claude":
        return home / ".claude.json", "json"
    if key == "cursor":
        return home / ".cursor" / "mcp.json", "json"
    if key == "antigravity":
        return home / ".gemini" / "antigravity" / "mcp_config.json", "json"
    if key == "codex":
        return home / ".codex" / "config.toml", "toml"
    if key == "pi":
        return None, "none"
    raise ValueError(f"Unknown client {client!r}")


def _toml_quote(val: str) -> str:
    escaped = val.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _format_codex_toml_block(command: str, args: list[str], email: str | None) -> str:
    args_lit = ", ".join(_toml_quote(a) for a in args)
    lines = [
        "[mcp_servers.proviso]",
        f"command = {_toml_quote(command)}",
        f"args = [{args_lit}]",
    ]
    if email:
        lines.extend([
            "",
            "[mcp_servers.proviso.env]",
            f"PROVISO_CONTACT_EMAIL = {_toml_quote(email)}",
        ])
    return "\n".join(lines) + "\n"


def _remove_toml_section(text: str, section_prefix: str) -> str:
    lines = text.splitlines(keepends=True)
    kept: list[str] = []
    skipping = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            header = stripped[1:-1].strip()
            if header == section_prefix or header.startswith(section_prefix + "."):
                skipping = True
                continue
            skipping = False
        if not skipping:
            kept.append(line)
    return "".join(kept)


def init_client(
    client: str,
    *,
    contact_email: str | None = None,
    force: bool = False,
    dry_run: bool = False,
) -> dict[str, object]:
    """Zero-config setup for `claude|cursor|codex|antigravity|pi` (skill + MCP config)."""
    import json
    import re as _re

    key = (client or "").strip().lower()
    if key not in SUPPORTED_CLIENTS:
        raise ValueError(f"Unknown client {client!r}; expected one of: {', '.join(SUPPORTED_CLIENTS)}")

    cleaned_email: str | None = None
    email_path: str | None = None
    if contact_email is not None:
        cleaned_email = _config.validate_contact_email(contact_email)
        if dry_run:
            email_path = str(_config.config_path())
        else:
            p_cfg, _ = _config.set_config_value("contact-email", cleaned_email)
            email_path = str(p_cfg)
    else:
        eff_email, _src = _http.contact_email_info()
        if eff_email:
            cleaned_email = eff_email

    skill_dest = client_skill_dir(key)
    skill_files, skill_status = install_skill_files(
        skill_dest,
        force=force,
        dry_run=dry_run,
        require_empty_unless_force=False,
    )

    mcp_path, fmt = _client_mcp_target(key)
    command, args = _resolve_mcp_command()
    mcp_status = "not_applicable"
    if mcp_path is not None and fmt == "json":
        existing_obj: dict = {}
        if mcp_path.exists():
            raw_txt = mcp_path.read_text(encoding="utf-8").strip()
            if raw_txt:
                parsed = json.loads(raw_txt)
                if not isinstance(parsed, dict):
                    raise ValueError(f"{mcp_path} must contain a top-level JSON object")
                existing_obj = parsed
        servers = existing_obj.get("mcpServers")
        if servers is None:
            servers = {}
        elif not isinstance(servers, dict):
            raise ValueError(f"{mcp_path} 'mcpServers' must be a JSON object")
        had_entry = "proviso" in servers
        if had_entry and not force:
            mcp_status = "already_configured"
        else:
            entry: dict[str, object] = {"command": command, "args": list(args)}
            if cleaned_email:
                entry["env"] = {"PROVISO_CONTACT_EMAIL": cleaned_email}
            servers = dict(servers)
            servers["proviso"] = entry
            updated_obj = dict(existing_obj)
            updated_obj["mcpServers"] = servers
            mcp_status = "updated" if had_entry else "configured"
            if not dry_run:
                mcp_path.parent.mkdir(parents=True, exist_ok=True)
                mcp_path.write_text(json.dumps(updated_obj, indent=2) + "\n", encoding="utf-8")
    elif mcp_path is not None and fmt == "toml":
        existing_txt = mcp_path.read_text(encoding="utf-8") if mcp_path.exists() else ""
        has_section = bool(_re.search(r"^\s*\[mcp_servers\.proviso(?:\]|\.)", existing_txt, _re.M))
        if has_section and not force:
            mcp_status = "already_configured"
        else:
            base_txt = _remove_toml_section(existing_txt, "mcp_servers.proviso") if has_section else existing_txt
            if base_txt and not base_txt.endswith("\n"):
                base_txt += "\n"
            if base_txt.strip():
                base_txt = base_txt.rstrip() + "\n\n"
            new_txt = base_txt + _format_codex_toml_block(command, args, cleaned_email)
            mcp_status = "updated" if has_section else "configured"
            if not dry_run:
                mcp_path.parent.mkdir(parents=True, exist_ok=True)
                mcp_path.write_text(new_txt, encoding="utf-8")

    return {
        "client": key,
        "dry_run": bool(dry_run),
        "skill_dir": str(skill_dest),
        "skill_status": skill_status,
        "skill_files": skill_files,
        "mcp_config": str(mcp_path) if mcp_path is not None else None,
        "mcp_status": mcp_status,
        "mcp_command": [command, *args] if mcp_path is not None else None,
        "contact_email_configured": bool(cleaned_email),
        "config_path": email_path,
    }
