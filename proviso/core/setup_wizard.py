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
