"""proviso CLI.

Primary interface for Claude Code workers: Bash-native, pipeable, and it costs
no context until invoked. Also exposes an MCP JSON-RPC 2.0 server over the same core.
"""
from __future__ import annotations

import argparse
import contextvars
import json
import os
import re
import sys
import tempfile
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

from . import version_banner
from .core.results import AccessBlocker, AwaitingHuman, Blocker, Held, Hit, RateLimited, VerifiedAbsence
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .core.limits import Limiter
    from .core.store import Store


EXIT_USAGE = 2
EXIT_NO_LOCAL_DATA = 3
EXIT_INTERNAL_ERROR = 70  # sysexits.h EX_SOFTWARE

EXIT_HIT = 10
EXIT_VERIFIED_ABSENCE = 11
EXIT_ACCESS_BLOCKER = 12
EXIT_RATE_LIMITED = 13
EXIT_AWAITING_HUMAN = 14
EXIT_HELD = 15

EXIT_BY_OUTCOME = {
    Hit: EXIT_HIT,
    VerifiedAbsence: EXIT_VERIFIED_ABSENCE,
    AccessBlocker: EXIT_ACCESS_BLOCKER,
    RateLimited: EXIT_RATE_LIMITED,
    AwaitingHuman: EXIT_AWAITING_HUMAN,
    Held: EXIT_HELD,
}
EXIT_BY_OUTCOME_NAME = {cls.__name__: code for cls, code in EXIT_BY_OUTCOME.items()}
OUTCOME_EXIT_CODES = frozenset(EXIT_BY_OUTCOME.values())
_CLI_OUT_PATH: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "_CLI_OUT_PATH", default=None
)
_CLI_OUT_ERRORS: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "_CLI_OUT_ERRORS", default=None
)


class _OutWriteError(Exception):
    """Raised when writing --out <path> fails."""


def _extract_out_from_args(raw_args: list[str]) -> str | None:
    """Return the `--out` path from raw CLI tokens before `--`, if present."""
    head = raw_args[: raw_args.index("--")] if "--" in raw_args else raw_args
    out_val: str | None = None
    i = 0
    while i < len(head):
        tok = head[i]
        if tok == "--out" and i + 1 < len(head):
            out_val = head[i + 1]
            i += 2
        elif tok.startswith("--out="):
            out_val = tok.split("=", 1)[1]
            i += 1
        else:
            i += 1
    return out_val or None


def _emit_cli_error(
    message: str,
    *,
    exit_code: int = EXIT_USAGE,
    as_json: bool = False,
    out_path: str | None = None,
    outcome: str | None = None,
    mechanism: str | None = None,
    did_you_mean: list[str] | None = None,
    extra: dict[str, Any] | None = None,
) -> int:
    """Emit a canonical CLI error (JSON envelope under --json/--out, stderr otherwise)."""
    dest = out_path if out_path is not None else _CLI_OUT_PATH.get()
    if outcome is None:
        if exit_code == EXIT_NO_LOCAL_DATA:
            outcome = "NoLocalData"
        elif exit_code == EXIT_INTERNAL_ERROR:
            outcome = "InternalError"
        else:
            outcome = "UsageError"
    if mechanism is None:
        if exit_code == EXIT_NO_LOCAL_DATA:
            mechanism = "no-local-data"
        elif exit_code == EXIT_INTERNAL_ERROR:
            mechanism = "internal-error"
        else:
            mechanism = Blocker.USAGE_ERROR.value
    payload: dict[str, Any] = {
        "outcome": outcome,
        "mechanism": mechanism,
        "message": message,
        "error": message,
        "exit_code": exit_code,
    }
    if did_you_mean is not None:
        payload["did_you_mean"] = did_you_mean
    if extra:
        payload.update(extra)
    if dest:
        _write_json_out(payload, dest)
    if as_json:
        print(json.dumps(payload, indent=2, default=str))
    else:
        print(message, file=sys.stderr)
    return exit_code


def _env_truthy(name: str) -> bool:
    """Return True when env var `name` is set to a truthy toggle (1/true/yes/on)."""
    from .core.env import env_get

    val = env_get(name)
    return (val or "").strip().lower() in ("1", "true", "yes", "on")


def _finalize_exit_code(rc: int, *, exit_zero: bool) -> int:
    """Map typed outcome codes (10-15) to 0 when `exit_zero` is enabled; never mask errors."""
    if exit_zero and rc in OUTCOME_EXIT_CODES:
        return 0
    return rc


def _write_json_out(payload: Any, out_path: str | None) -> None:
    """Atomically write `payload` as formatted JSON to `out_path`."""
    if not out_path:
        return
    dest = Path(out_path).expanduser()
    rendered = json.dumps(payload, indent=2, default=str) + "\n"
    tmp_path: str | None = None
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".proviso-out-", suffix=".tmp", dir=str(dest.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(rendered)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        os.replace(tmp_path, dest)
        tmp_path = None
    except OSError as exc:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        print(f"proviso: --out {out_path!r}: {exc}", file=sys.stderr)
        raise _OutWriteError(str(exc)) from exc


def _asked_strings(outcome) -> list[str]:
    """The exact query strings sent, one line per distinct (source, query, params)."""
    seen: list[str] = []
    for pr in getattr(outcome, "probes", []) or []:
        q = (pr.query or "").strip()
        if not q:
            continue
        scope = ", ".join(f"{k}={v}" for k, v in sorted((pr.params or {}).items()) if v not in (None, ""))
        line = f"{q!r}" + (f"   [{scope}]" if scope else "")
        line = f"{line}   via {pr.source}"
        if pr.exact_match_supported is False:
            line += "   (FUZZY -- endpoint does not honour exact-phrase matching)"
        if line not in seen:
            seen.append(line)
    return seen


_SCOPE_DROP_KEYS = frozenset({
    "cursor",
    "offset",
    "page",
    "pageno",
    "limit",
    "page_size",
    "epss",
    "mode",
    "format",
    "safesearch",
})


def _default_kind_for_source(source: str) -> Any:
    """Return the spec default for a source's `kind` param, or None if unknown."""
    if not source:
        return None
    from .core.registry import get_spec

    sp = get_spec(source)
    if sp is None:
        return None
    for arg in getattr(sp, "args", ()) or ():
        if arg.dest_name() == "kind" or "kind" in (arg.aliases or ()):
            return arg.default
    return None


def _scope_string(outcome) -> str:
    """Format non-empty filter params from an outcome's probes as `k=v, ...`."""
    collected: dict[str, list[str]] = {}
    for pr in getattr(outcome, "probes", None) or ():
        src = getattr(pr, "source", "") or ""
        for k, v in (getattr(pr, "params", None) or {}).items():
            if k in _SCOPE_DROP_KEYS:
                continue
            if v is None or v is False or v == "" or v == [] or v == {}:
                continue
            if k == "kind":
                default_kind = _default_kind_for_source(src)
                if default_kind is not None and v == default_kind:
                    continue
            if k == "categories" and str(v).strip().lower() == "general":
                continue
            if k == "language" and str(v).strip().lower() in ("", "all"):
                continue
            rendered = ",".join(str(x) for x in v) if isinstance(v, (list, tuple)) else str(v)
            vals = collected.setdefault(k, [])
            if rendered not in vals:
                vals.append(rendered)
    if not collected:
        return ""
    return ", ".join(f"{k}={'|'.join(collected[k])}" for k in sorted(collected))


def _next_page_number(outcome: Hit) -> int | None:
    """Return N+1 when a Hit signals more_available and uses --page pagination."""
    if not any((r.meta or {}).get("more_available") is True for r in outcome.results):
        return None
    page_num: int | None = None
    for r in outcome.results:
        p = (r.meta or {}).get("page")
        if isinstance(p, int) and not isinstance(p, bool) and p >= 1:
            page_num = p
            break
    if page_num is None:
        for pr in outcome.probes or ():
            p = (pr.params or {}).get("page")
            if isinstance(p, int) and not isinstance(p, bool) and p >= 1:
                page_num = p
                break
    src = ""
    if outcome.probes:
        src = outcome.probes[0].source or ""
    if not src and outcome.results:
        src = outcome.results[0].source or ""
    if src:
        from .core.registry import get_spec

        sp = get_spec(src)
        if sp is not None:
            has_page_opt = any(
                "--page" in (getattr(arg, "flags", ()) or ())
                for arg in (getattr(sp, "args", ()) or ())
            )
            if not has_page_opt:
                return None
            if page_num is None:
                page_num = 1
    if page_num is None:
        return None
    return page_num + 1


def _emit(
    outcome,
    as_json: bool,
    limit: int | None = None,
    *,
    verbose: bool = False,
    out_path: str | None = None,
) -> int:
    """Print, optionally write `--out` JSON, and return an exit code encoding OUTCOME TYPE."""
    trimmed_from: int | None = None
    if limit is not None and isinstance(outcome, Hit) and limit < len(outcome.results):
        trimmed_from = len(outcome.results)
        outcome = replace(outcome, results=list(outcome.results[:limit]))
    dest = out_path if out_path is not None else _CLI_OUT_PATH.get()
    payload: dict[str, Any] | None = None
    if as_json or dest:
        payload = outcome.to_dict(verbose=verbose)
        if trimmed_from is not None:
            payload["trimmed"] = {"shown": len(outcome.results), "fetched": trimmed_from}
            if payload.get("total_matches") is None:
                payload["corpus_total_reported"] = False
    if dest and payload is not None:
        _write_json_out(payload, dest)
    if as_json and payload is not None:
        print(json.dumps(payload, indent=2, default=str))
    else:
        kind = type(outcome).__name__
        print(f"== {kind} ==")
        print(f"query:    {outcome.query}")
        scope_str = _scope_string(outcome)
        if scope_str:
            print(f"scope:    {scope_str}")
        print(f"coverage: {outcome.coverage.summary()}")
        if isinstance(outcome, Hit):
            total = next((r.meta.get("total_matches") for r in outcome.results
                          if r.meta.get("total_matches") is not None), None)
            nxt = outcome.next_page()
            more_page = _next_page_number(outcome) if nxt is None else None
            end_hdr = "" if (nxt is not None or more_page is not None) else "\n"
            unquoted = outcome.has_unquoted_phrase_probe()
            count_row = (
                outcome.results[0]
                if len(outcome.results) == 1
                and (
                    (outcome.results[0].meta or {}).get("is_count") is True
                    or (
                        (outcome.results[0].meta or {}).get("total_awards") is not None
                        and isinstance((outcome.results[0].meta or {}).get("by_type"), dict)
                    )
                )
                else None
            )
            count_total = (
                (count_row.meta or {}).get("total_awards")
                if count_row is not None
                else None
            )
            if count_total is None and count_row is not None:
                count_total = total
            if count_row is not None and count_total is not None:
                by_type = (count_row.meta or {}).get("by_type")
                breakdown = ""
                if isinstance(by_type, dict):
                    type_parts = [f"{k}: {v}" for k, v in by_type.items() if v]
                    if type_parts:
                        breakdown = f" (by award type: {', '.join(type_parts)})"
                noun = "matching award" if count_total == 1 else "matching awards"
                print(f"count:    {count_total} {noun}{breakdown}{end_hdr}")
            elif total is not None and total > len(outcome.results):
                if unquoted:
                    print(f"results:  {len(outcome.results)} of ~{total} token matches"
                          f"  (UNQUOTED: inflated count, not citable -- quote the phrase or pass --exact for a citable total){end_hdr}")
                else:
                    print(f"results:  {len(outcome.results)} of {total} total_matches"
                          f"  (this page only -- cite {total}, not {len(outcome.results)}){end_hdr}")
            elif trimmed_from is not None:
                print(f"results:  {len(outcome.results)} of {trimmed_from} fetched"
                      f"  (trimmed by --limit; corpus total not reported){end_hdr}")
            else:
                print(f"results:  {len(outcome.results)}{end_hdr}")
            if nxt is not None:
                parts: list[str] = []
                if nxt["cursor"]:
                    parts.append(f"--cursor {nxt['cursor']!r}")
                if nxt["offset"] > 0:
                    parts.append(f"--offset {nxt['offset']}")
                hint = "more results on this page" if nxt["offset"] > 0 else "next page"
                print(f"next:     {' '.join(parts)}   ({hint})\n")
            elif more_page is not None:
                total_hint = None
                if total is None:
                    if any(
                        r.source == "usaspending" and (r.meta or {}).get("page_note")
                        for r in outcome.results
                    ):
                        total_hint = (
                            "not reported by this endpoint -- "
                            "pass --count for real totals by award type"
                        )
                if total_hint:
                    print(f"more:     yes (pass --page {more_page})")
                    print(f"total:    {total_hint}\n")
                else:
                    print(f"more:     yes (pass --page {more_page})\n")
            for i, r in enumerate(outcome.results, 1):
                mark = " *UNIQUE*" if r.unique_to_engine and len(r.engines) else ""
                print(f"{i:3}. {r.title[:100]}{mark}")
                if r.meta.get("citable") is False:
                    pub = r.meta.get("publisher") or "publisher"
                    print(f"     [{pub}] -- redirect only, not citable; find it on "
                          f"{pub}'s site or via `web`")
                else:
                    print(f"     {r.url}")
                if r.snippet:
                    print(f"     {r.snippet[:140]}")
                if r.meta.get("entity_caveat"):
                    print(f"     !! {r.meta['entity_caveat']}")
            if outcome.not_searched:
                print(f"NOT searched: {', '.join(outcome.not_searched)}")
        elif isinstance(outcome, VerifiedAbsence):
            asked = _asked_strings(outcome)
            if asked:
                print("ASKED:")
                for line in asked:
                    print(f"  {line}")
                print("  ^ this is an absence OF THESE STRINGS. A variant spelling,")
                print("    married name, or transliteration is a DIFFERENT question.")
                print()
            print(f"searched: {outcome.searched}")
            for pr in outcome.probes:
                print(f"  probe:  {pr.describe()}")
                if pr.corpus:
                    print(f"          corpus: {pr.corpus}")
            if outcome.not_searched:
                print(f"NOT searched: {', '.join(outcome.not_searched)}")
            for c in outcome.caveats:
                print(f"  !! {c}")
            print()
            if outcome.is_absolute:
                print("VERIFIED NEGATIVE: every endpoint exact-matched, nothing left")
                print("unsearched, no caveats. This is a finding, not a failure.")
            else:
                print("BOUNDED NEGATIVE -- citable AS SCOPED, not as an absolute:")
                print(f"  {outcome.claim()}")
        elif isinstance(outcome, AccessBlocker):
            print(f"mechanism: {outcome.mechanism.value}")
            if outcome.mechanism is Blocker.NOT_CONFIGURED:
                print("\nSETUP NEEDED -- not a negative finding and not a block; nothing was searched.")
                if outcome.detail:
                    print(f"detail:    {outcome.detail}")
                print("fix:       run `proviso setup` (guided), or see `proviso doctor`.")
            elif outcome.mechanism is Blocker.USAGE_ERROR:
                print("\nNOT a negative finding, and NOT a block -- the request was invalid; nothing was searched.")
                if outcome.detail:
                    print(f"detail:    {outcome.detail}")
            else:
                print(f"url:       {outcome.url}")
                print(f"detail:    {outcome.detail}")
                if outcome.mechanism is Blocker.TIMEOUT:
                    print("\nNOT a negative finding, and NOT a rate limit or block -- the upstream request timed out.")
                    print("Narrow heavy queries (e.g. add --year, --from/--to, --state, or --agency) or retry.")
                elif outcome.mechanism is Blocker.NETWORK:
                    print("\nNOT a negative finding, and NOT a block -- the host could not be reached (DNS/connection failure). Check the URL or your network, then retry.")
                elif outcome.is_wall:
                    print("\nNOT a negative finding. Access was blocked.")
                    if outcome.escalate_to_browser:
                        print("ESCALATABLE: a real browser session could plausibly pass this gate.")
                else:
                    print("\nNOT a negative finding, and NOT a block -- the URL does not exist.")
                    print("Check the path (e.g. /about vs /about-us). On an enumerated id range,")
                    print("a 404 usually means that id was never issued or has been pruned.")
        elif isinstance(outcome, RateLimited):
            print(f"source:    {outcome.source}")
            if outcome.retry_after_s is not None and outcome.retry_after_s > 0:
                print(f"retry after: {outcome.retry_after_s}s")
            else:
                print("retry after: unspecified by the source")
            print(f"detail:    {outcome.detail}")
            det_low = (outcome.detail or "").lower()
            if "min interval" in det_low or "spacing" in det_low:
                print("hint:      local politeness spacing between calls -- omit --no-wait or pass --wait-max 5 to wait automatically.")
            elif (outcome.detail or "").startswith("HTTP 429"):
                print("origin:    upstream HTTP 429 response (recorded as a shared block in `proviso limits`).")
            elif "recent velocity:" in det_low:
                print("hint:      shared local budget window saturated -- pass --wait-max N or inspect `proviso limits`.")
            print("\nTOOLING-LIMITED NEGATIVE -- explicitly NOT content-exhausted. Retry.")
        elif isinstance(outcome, AwaitingHuman):
            print(f"gate:  {outcome.gate_type.value}")
            print(f"url:   {outcome.url}")
            print(f"token: {outcome.resume_token}")
            print(f"\n{outcome.instructions}")
        elif isinstance(outcome, Held):
            cap_id = (outcome.archive_ref or {}).get("capture_id", "")
            print(f"HELD (safety quarantine)  reason={outcome.reason}")
            print(f"url:        {outcome.url}")
            print(f"token:      {outcome.resume_token}")
            if cap_id:
                print(f"capture_id: {cap_id}")
            if outcome.mechanical_flags:
                print(
                    f"flags:      {outcome.mechanical_flags.get('hidden_span_count', 0)} span(s), "
                    f"{outcome.mechanical_flags.get('hidden_chars', 0)} hidden char(s) "
                    f"({', '.join(outcome.mechanical_flags.get('mechanisms') or [])})"
                )
            print(f"\n{outcome.instructions}")
    if isinstance(outcome, AccessBlocker) and outcome.mechanism in (Blocker.USAGE_ERROR, Blocker.NOT_CONFIGURED):
        return EXIT_USAGE
    return EXIT_BY_OUTCOME.get(type(outcome), EXIT_INTERNAL_ERROR)


EXTRACT_MIN_VISIBLE_CHARS = 200
FETCH_WAIT_S = 10.0


def _reserve_fetch(limiter, url: str, via_browser: bool = False):
    """Claim a ledger slot for a fetch of an arbitrary URL."""
    import math
    from .core.limits import bucket_for_url
    from .core.results import Coverage as _Cv
    bucket = bucket_for_url(url)
    ok, retry, why = limiter.reserve(bucket, wait_s=FETCH_WAIT_S,
                                     honor_backoff=not via_browser)
    if ok:
        return bucket, None
    return bucket, RateLimited(
        query=url, coverage=_Cv(queried=[bucket], rate_limited=[bucket]),
        source=bucket, retry_after_s=math.ceil(retry) if retry else None,
        detail=f"{why}. Nothing was fetched; `proviso limits` shows the state.")


def _read_pdf(path, target: str, allow_ocr: bool, max_pages: int, label: str = ""):
    """Decode a PDF for `extract`: (text, provenance, blocker_or_None)."""
    from .core.pdf import read_with_outcome
    return read_with_outcome(path, target, allow_ocr=allow_ocr, max_pages=max_pages, label=label)


_ADMIN_CMDS = frozenset({
    "investigate",
    "mcp",
    "plugin",
    "skill",
    "browser",
    "gate",
    "extract",
    "recheck",
    "record",
    "limits",
    "hosts",
    "sources",
    "feedback",
    "config",
    "setup",
    "init",
    "doctor",
    "archive",
    "store",
    "bulk",
})


def _print_oscn_counties() -> int:
    from .sources import oscn

    print("Counties (77):")
    for i, c_ in enumerate(sorted(oscn.COUNTIES)):
        print(f"  {c_:16}", end="\n" if i % 4 == 3 else "")
    print("\n\nAppellate:", ", ".join(sorted(oscn.APPELLATE)))
    return 0


def _cli_preflight(a: Any) -> int | None:
    """Enforce per-source required argument combinations with ``EXIT_USAGE``."""
    cmd = a.cmd
    if cmd == "oscn" and getattr(a, "list_counties", False):
        return _print_oscn_counties()

    from .core.preflight import validate_source_options

    query = getattr(a, "query", None) or ""
    options = {k: v for k, v in vars(a).items() if k not in ("cmd", "query")}
    blocker = validate_source_options(cmd, query, options)
    if blocker is not None:
        if getattr(a, "json", False) or getattr(a, "out", None) or _CLI_OUT_PATH.get():
            return _emit(
                blocker,
                bool(getattr(a, "json", False)),
                verbose=bool(getattr(a, "verbose", False)),
                out_path=getattr(a, "out", None),
            )
        print(blocker.detail, file=sys.stderr)
        return EXIT_USAGE
    return None


def _dispatch_source_cmd(a, store: Store, limiter: Limiter, use_cache: bool,
                         dynamic_plugins: dict[str, object]) -> int | None:
    """Dispatch built-in and dynamic source/plugin subcommands; returns exit code or None."""
    if a.cmd in _ADMIN_CMDS:
        return None

    preflight_rc = _cli_preflight(a)
    if preflight_rc is not None:
        return preflight_rc

    from .core.investigate import invoke_source_spec
    from .core.registry import get_spec

    sp = dynamic_plugins.get(a.cmd) or get_spec(a.cmd)
    if sp is None or getattr(sp, "run", None) is None:
        return None

    qa = getattr(sp, "query_arg", None)
    qname = qa.name if qa is not None else "query"
    query_val = getattr(a, qname, None) or ""

    extra_opts: dict[str, object] = {}
    if getattr(sp, "origin", "builtin") != "builtin" and getattr(a, "where", None) is not None:
        extra_opts["where"] = a.where
    for arg in getattr(sp, "args", ()) or ():
        if getattr(arg, "option_only", False):
            continue
        dname = arg.dest_name()
        if getattr(arg, "cli_only", False) and dname != "cache_dir":
            continue
        if hasattr(a, dname):
            extra_opts[dname] = getattr(a, dname)

    limit_dest = getattr(sp, "limit_dest", "limit") or "limit"
    limit_default = getattr(sp, "limit_default", 25)
    if hasattr(a, limit_dest) and getattr(a, limit_dest) is not None:
        limit_val = int(getattr(a, limit_dest))
    else:
        limit_val = int(limit_default) if limit_default is not None else 25

    outcome = invoke_source_spec(
        sp,
        query_val,
        limit=limit_val,
        store=store,
        limiter=limiter,
        use_cache=use_cache,
        extra=extra_opts,
    )

    if a.cmd == "usaspending" and getattr(a, "detail", None) and query_val:
        from .core.results import Hit as _Hit_t
        if isinstance(outcome, _Hit_t) and outcome.results:
            got = (outcome.results[0].meta.get("recipient") or "")
            if query_val.strip().lower() not in got.lower():
                print(
                    f"proviso: NOTE -- you passed query {query_val!r}, but "
                    f"--detail is keyed on the award id and returned "
                    f"{got!r}. The query was NOT used to select this record.",
                    file=sys.stderr,
                )

    use_json = bool(a.json or (a.cmd == "courtlistener" and getattr(a, "format", None) == "json"))
    emit_limit = limit_val if getattr(sp, "trim_emit_limit", True) else None
    return _emit(outcome, use_json, emit_limit, verbose=bool(getattr(a, "verbose", False)))


def _collect_value_flags(parser: argparse.ArgumentParser) -> frozenset[str]:
    """Auto-derive all value-taking CLI flags from parser actions (including subparsers)."""
    flags: set[str] = set()
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for sp in action.choices.values():
                flags.update(_collect_value_flags(sp))
        elif action.option_strings and action.nargs != 0:
            flags.update(action.option_strings)
    return frozenset(flags)


def _register_source_subparser(sub: Any, sp: Any) -> None:
    """Register one `SourceSpec` CLI subparser from its declarative metadata."""
    if getattr(sp, "origin", "builtin") == "builtin":
        help_text = getattr(sp, "cli_help", None) or sp.summary
    else:
        help_text = f"[plugin:{sp.pack}] {sp.summary}"

    dp = sub.add_parser(sp.name, help=help_text)
    qa = getattr(sp, "query_arg", None)
    qname = qa.name if qa is not None else "query"
    qmode = qa.mode if qa is not None else "optional_empty"
    qhelp = qa.help if qa is not None else ""

    if qmode == "required":
        kw_pos: dict[str, Any] = {}
        if qhelp:
            kw_pos["help"] = qhelp
        dp.add_argument(qname, **kw_pos)
    elif qmode == "optional_none":
        dp.add_argument(qname, nargs="?", default=None, help=qhelp or f"query for {sp.name}")
    elif qmode == "optional_empty":
        dp.add_argument(qname, nargs="?", default="", help=qhelp or f"query for {sp.name}")

    seen_flags: set[str] = set()
    if getattr(sp, "origin", "builtin") != "builtin" and sp.driver in ("socrata", "arcgis"):
        has_where = any("--where" in (ag.flags or ()) for ag in (sp.args or ()))
        if not has_where:
            dp.add_argument("--where", help="optional SoQL / ArcGIS SQL WHERE filter")
            seen_flags.add("--where")

    for arg in (getattr(sp, "args", ()) or ()):
        if getattr(arg, "option_only", False) or not (arg.flags or ()):
            continue
        if any(f in seen_flags for f in arg.flags):
            continue
        kw: dict[str, Any] = {"default": arg.default}
        if arg.help:
            kw["help"] = arg.help
        if getattr(arg, "metavar", None) is not None:
            kw["metavar"] = arg.metavar
        if getattr(arg, "required", False):
            kw["required"] = True
        if arg.action is not None:
            kw["action"] = arg.action
            if arg.action == "append" and arg.type is not None:
                kw["type"] = arg.type
        else:
            if arg.type is not None:
                kw["type"] = arg.type
            if arg.choices is not None:
                kw["choices"] = list(arg.choices)
        dp.add_argument(*arg.flags, dest=arg.dest_name(), **kw)
        seen_flags.update(arg.flags)

    limit_default = getattr(sp, "limit_default", 25)
    if limit_default is not None:
        limit_flags = getattr(sp, "limit_flags", ("--limit",)) or ("--limit",)
        limit_dest = getattr(sp, "limit_dest", "limit") or "limit"
        limit_help = getattr(sp, "limit_help", "max results shown (the header still reports the true total)")
        if not any(f in seen_flags for f in limit_flags):
            dp.add_argument(
                *limit_flags,
                dest=limit_dest,
                type=int,
                default=limit_default,
                help=limit_help,
            )


_CLI_JSON_ERRORS: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "_CLI_JSON_ERRORS", default=False
)
_INVALID_CHOICE_RE = re.compile(
    r"^argument\s+(.+?):\s+invalid choice:\s+'([^']*)'\s+\(choose from\s+.+\)$",
    re.S,
)
_UNRECOGNIZED_ARGS_RE = re.compile(r"^unrecognized arguments:\s+(.+)$", re.S)


_HELP_START_HERE: tuple[str, ...] = (
    "setup",
    "init",
    "investigate",
    "doctor",
    "config",
    "sources",
    "mcp",
    "skill",
)
_HELP_EVIDENCE: tuple[str, ...] = (
    "extract",
    "record",
    "archive",
    "browser",
)
_HELP_ADMIN: tuple[str, ...] = (
    "bulk",
    "limits",
    "hosts",
    "gate",
    "store",
    "plugin",
    "feedback",
)
_HELP_EPILOG = (
    "examples:\n"
    "  proviso setup                                   one-time: contact email, CourtListener token, watchlists\n"
    "  proviso doctor                                  check setup and what is ready\n"
    "  proviso investigate \"Acme Corp\" --domain acme.com\n"
    "  proviso sec --company CXW                       one source, typed outcome\n"
    "  proviso extract https://example.gov/report.pdf --grep \"contract\"\n"
    "  proviso --json fedreg '\"private prison\"'        machine-readable output\n"
    "exit codes: 10 Hit, 11 VerifiedAbsence, 12 AccessBlocker, 13 RateLimited, 14 AwaitingHuman, 15 Held, 2 usage error"
)


def _truncate_one_line(text: str, max_len: int = 70) -> str:
    """Collapse whitespace and truncate `text` to a single line of at most `max_len` chars."""
    clean = " ".join((text or "").split())
    if len(clean) <= max_len:
        return clean
    cut = clean[: max_len - 1]
    if " " in cut and cut.rfind(" ") >= max_len // 2:
        cut = cut[: cut.rfind(" ")]
    return cut.rstrip(" ,;:-(") + "…"


class _ProvisoArgumentParser(argparse.ArgumentParser):
    """ArgumentParser with grouped top-level help, typo suggestions, and JSON usage errors."""

    def format_help(self) -> str:
        if not getattr(self, "_grouped_help", False):
            return super().format_help()

        sub_act = next(
            (act for act in self._actions if isinstance(act, argparse._SubParsersAction)),
            None,
        )
        if sub_act is None:
            return super().format_help()

        formatter = self._get_formatter()
        formatter.add_usage(self.usage, self._actions, self._mutually_exclusive_groups)
        formatter.add_text(self.description)
        for action_group in self._action_groups:
            group_actions = [
                act for act in action_group._group_actions
                if not isinstance(act, argparse._SubParsersAction)
            ]
            if not group_actions:
                continue
            formatter.start_section(action_group.title)
            formatter.add_text(action_group.description)
            formatter.add_arguments(group_actions)
            formatter.end_section()

        head = formatter.format_help().rstrip("\n")

        suppressed = {
            act.dest
            for act in getattr(sub_act, "_choices_actions", ())
            if act.help is argparse.SUPPRESS
        }
        help_map = {
            act.dest: (act.help or "")
            for act in getattr(sub_act, "_choices_actions", ())
            if act.help is not argparse.SUPPRESS
        }
        all_cmds = [name for name in sub_act.choices if name not in suppressed]
        all_cmds_set = set(all_cmds)
        source_set = set(getattr(self, "_source_commands", ()))

        placed: set[str] = set()

        def _take(names) -> list[str]:
            out: list[str] = []
            for n in names:
                if n in all_cmds_set and n not in placed:
                    out.append(n)
                    placed.add(n)
            return out

        start_cmds = _take(_HELP_START_HERE)
        source_cmds = _take(sorted(c for c in all_cmds if c in source_set))
        evidence_cmds = _take(_HELP_EVIDENCE)
        admin_cmds = _take(_HELP_ADMIN)
        admin_cmds.extend(_take(sorted(c for c in all_cmds if c not in placed)))

        col_width = max(16, max((len(c) for c in all_cmds), default=14) + 2)

        def _render_group(title: str, cmds: list[str], *, truncate: bool = False) -> str:
            lines = [f"{title}:"]
            for c in cmds:
                raw_desc = help_map.get(c, "")
                desc = _truncate_one_line(raw_desc, 70) if truncate else " ".join(raw_desc.split())
                if desc:
                    lines.append(f"  {c:<{col_width}}{desc}")
                else:
                    lines.append(f"  {c}")
            return "\n".join(lines)

        sections = [head]
        for title, cmds, trunc in (
            ("Start here", start_cmds, False),
            ("Sources", source_cmds, True),
            ("Evidence", evidence_cmds, False),
            ("Admin", admin_cmds, False),
        ):
            if cmds:
                sections.append(_render_group(title, cmds, truncate=trunc))
        if self.epilog:
            sections.append(self.epilog.strip("\n"))
        return "\n\n".join(sections) + "\n"

    def parse_known_args(self, args=None, namespace=None):
        raw = list(sys.argv[1:] if args is None else args)
        head = raw[: raw.index("--")] if "--" in raw else raw
        json_active = (
            _CLI_JSON_ERRORS.get()
            or ("--json" in head)
            or bool(getattr(namespace, "json", False))
        )
        out_active = (
            _CLI_OUT_ERRORS.get()
            or _extract_out_from_args(head)
            or getattr(namespace, "out", None)
        )
        self._last_namespace = None
        token = _CLI_JSON_ERRORS.set(json_active)
        out_tok = _CLI_OUT_ERRORS.set(out_active)
        try:
            ns, extras = super().parse_known_args(args, namespace)
            self._last_namespace = ns
            return ns, extras
        finally:
            _CLI_OUT_ERRORS.reset(out_tok)
            _CLI_JSON_ERRORS.reset(token)

    def error(self, message: str) -> None:
        from .core.investigate import _close_matches
        from .core.registry import all_specs, disabled_optional_plugin

        json_mode = _CLI_JSON_ERRORS.get()
        did_you_mean: list[str] = []
        is_subcommand_error = False
        clean_msg = message

        sub_act = next(
            (act for act in self._actions if isinstance(act, argparse._SubParsersAction)),
            None,
        )
        m_choice = _INVALID_CHOICE_RE.match(message)
        if m_choice:
            arg_label, bad_val = m_choice.group(1), m_choice.group(2)
            if sub_act is not None and not arg_label.startswith("-"):
                is_subcommand_error = True
                if self.prog == "proviso":
                    disabled = disabled_optional_plugin(bad_val)
                    if disabled is not None:
                        pack = disabled["pack"]
                        clean_msg = (
                            f"{self.prog}: unknown command {bad_val!r}; it belongs to the "
                            f"optional {pack!r} source pack, which is currently disabled. "
                            f"Enable it with `proviso plugin enable {pack}` "
                            f"(or set PROVISO_ENABLED_PACKS={pack})."
                        )
                    else:
                        cand_set = set(sub_act.choices)
                        cand_set.update(sp.name for sp in all_specs(include_optional=True))
                        did_you_mean = _close_matches(bad_val, sorted(cand_set))
                        if did_you_mean:
                            clean_msg = (
                                f"{self.prog}: unknown command {bad_val!r}. "
                                f"Did you mean: {', '.join(did_you_mean)}?"
                            )
                            disabled_notes: list[str] = []
                            for cand in did_you_mean:
                                d_info = disabled_optional_plugin(cand)
                                if d_info is not None:
                                    d_pack = d_info["pack"]
                                    disabled_notes.append(
                                        f"{cand!r} belongs to the disabled optional {d_pack!r} pack "
                                        f"(enable with `proviso plugin enable {d_pack}` "
                                        f"or set PROVISO_ENABLED_PACKS={d_pack})"
                                    )
                            if disabled_notes:
                                clean_msg += " Note: " + "; ".join(disabled_notes) + "."
                        else:
                            clean_msg = (
                                f"{self.prog}: unknown command {bad_val!r}. "
                                f"Run `{self.prog} --help` to see available commands."
                            )
                else:
                    valid_sub = sorted(sub_act.choices)
                    did_you_mean = _close_matches(bad_val, valid_sub)
                    if did_you_mean:
                        clean_msg = (
                            f"{self.prog}: unknown command {bad_val!r}. "
                            f"Did you mean: {', '.join(did_you_mean)}?"
                        )
                    else:
                        clean_msg = (
                            f"{self.prog}: unknown command {bad_val!r} "
                            f"(valid: {', '.join(valid_sub)})."
                        )
            else:
                choices: list[str] = []
                for act in self._actions:
                    if not act.choices:
                        continue
                    labels = set(act.option_strings) | {act.dest}
                    if act.metavar:
                        labels.add(str(act.metavar))
                    if arg_label in labels or any(tok in labels for tok in arg_label.split("/")):
                        choices = [str(c) for c in act.choices]
                        break
                if choices:
                    did_you_mean = _close_matches(bad_val, choices)
                    if did_you_mean:
                        clean_msg = f"{message}. Did you mean: {', '.join(did_you_mean)}?"
        else:
            m_unrec = _UNRECOGNIZED_ARGS_RE.match(message)
            if m_unrec:
                parsers_to_check: list[argparse.ArgumentParser] = [self]
                cur_p: argparse.ArgumentParser = self
                ns = getattr(self, "_last_namespace", None)
                while ns is not None:
                    cur_sub = next(
                        (act for act in cur_p._actions if isinstance(act, argparse._SubParsersAction)),
                        None,
                    )
                    if cur_sub is None or not cur_sub.dest:
                        break
                    chosen = getattr(ns, cur_sub.dest, None)
                    if chosen and chosen in cur_sub.choices:
                        cur_p = cur_sub.choices[chosen]
                        parsers_to_check.append(cur_p)
                    else:
                        break
                known_flags: list[str] = []
                for pr in parsers_to_check:
                    for act in pr._actions:
                        if act.help is argparse.SUPPRESS:
                            continue
                        for fl in act.option_strings:
                            if fl.startswith("--") and fl not in known_flags:
                                known_flags.append(fl)
                for tok in m_unrec.group(1).split():
                    if tok.startswith("-"):
                        flag_name = tok.split("=", 1)[0]
                        for cand in _close_matches(flag_name, known_flags):
                            if cand not in did_you_mean:
                                did_you_mean.append(cand)
                if did_you_mean:
                    clean_msg = f"{message}. Did you mean: {', '.join(did_you_mean)}?"

        out_path = _CLI_OUT_ERRORS.get() or _CLI_OUT_PATH.get()
        if json_mode or out_path:
            err_payload = {
                "outcome": "UsageError",
                "mechanism": Blocker.USAGE_ERROR.value,
                "message": clean_msg,
                "error": clean_msg,
                "exit_code": EXIT_USAGE,
                "did_you_mean": did_you_mean,
            }
            if out_path:
                try:
                    _write_json_out(err_payload, out_path)
                except _OutWriteError:
                    self.exit(EXIT_USAGE)
            if json_mode:
                print(json.dumps(err_payload, indent=2))
                self.exit(EXIT_USAGE)

        self.print_usage(sys.stderr)
        if is_subcommand_error:
            self.exit(EXIT_USAGE, f"{clean_msg}\n")
        self.exit(EXIT_USAGE, f"{self.prog}: error: {clean_msg}\n")


def build_parser() -> tuple[argparse.ArgumentParser, dict[str, object]]:
    """Build the top-level ArgumentParser and dynamic plugin map."""
    p = _ProvisoArgumentParser(
        prog="proviso",
        description="Federated research client with typed outcomes.",
        epilog=_HELP_EPILOG,
    )
    p._grouped_help = True
    p._source_commands = set()
    p.add_argument("--version", action="version", version=version_banner("%(prog)s"))
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--exit-zero", dest="exit_zero", action="store_true",
                   help="exit 0 for valid typed outcomes (10-15) instead of outcome-encoded exit codes; "
                        "tool/usage errors still exit non-zero (also via PROVISO_EXIT_ZERO=1)")
    p.add_argument("--out", metavar="PATH", default=None,
                   help="write the full JSON outcome envelope to PATH while keeping normal stdout "
                        "(compact summary unless --json is also set)")
    p.add_argument("--verbose", action="store_true",
                   help="with --json, include full probes, default Result fields, and up to 10 CourtListener recap_documents")
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--wait", action="store_true",
                   help="absorb short per-source politeness spacing waits "
                        "(now the default; kept for compatibility; use --no-wait to disable, "
                        "or --wait-max N for budget windows and 429 blocks)")
    p.add_argument("--no-wait", dest="no_wait", action="store_true",
                   help="return RateLimited immediately on per-source politeness spacing "
                        "instead of waiting out the min-interval gap")
    p.add_argument("--wait-max", type=float, default=0.0, metavar="SECONDS",
                   help="wait up to SECONDS for a slot (spacing, the per-minute "
                        "window, a shared 429 block or backoff) instead of returning "
                        "RateLimited; an hour/day window or session cap still "
                        "returns at once. Default 0: do not wait")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    def _limit(sp, default=25):
        sp.add_argument("--limit", type=int, default=default,
                        help="max results shown (the header still reports the true total)")

    inv = sub.add_parser("investigate", help="cross-source sweep with automatic CIK/EIN/UEI/domain pivots")
    inv.add_argument("query", help="target entity, contractor, or organization name")
    inv.add_argument("--sources", help="comma-separated sources to query (default: core investigative suite)")
    inv.add_argument("--domain", help="optional domain to include crtsh, wayback, and TLS subdomain pivots")
    inv.add_argument("--full", action="store_true",
                     help="with --json, emit the full per-source report instead of the compact digest "
                          "(same as MCP compact=false)")
    inv.add_argument("--include-cold-bulk", action="store_true",
                     help="download/query un-warmed bulk sources (fara, sanctions, icij) instead of skipping them")
    inv.add_argument("--ready", action="store_true",
                     help="query only configured/keyless live sources (skip unconfigured APIs and cold bulk cleanly so is_complete succeeds)")
    inv.add_argument("--format", choices=["rich", "md", "html"], default="rich",
                     help="human output format: rich (terminal), md (Markdown brief), or html (self-contained brief)")
    _limit(inv, default=5)

    bk = sub.add_parser("bulk", help="inspect or pre-warm local SQLite bulk source indexes (fara, sanctions, icij, brokers, fec, exclusions)")
    bks = bk.add_subparsers(dest="bulk_cmd", required=True)
    bks.add_parser("status", help="read-only readiness status of local bulk SQLite indexes")
    bkw = bks.add_parser("warm", help="download and build local SQLite bulk index(es) before investigating")
    bkw.add_argument("sources", nargs="*", help="bulk source names (default: investigate suite fara sanctions icij)")
    bkw.add_argument("--all", action="store_true", help="warm all 6 bulk sources (fara, sanctions, icij, brokers, fec, exclusions)")
    bkw.add_argument("--refresh", action="store_true", help="force re-download and re-index even if already warm")
    bkw.add_argument("--cycles", default="2024", help="comma-separated FEC election cycles when warming fec (default: 2024)")

    mp = sub.add_parser("mcp", help="MCP JSON-RPC 2.0 server over stdio")
    mp.add_argument("--list-tools", action="store_true", help="print MCP tool schemas as JSON and exit")
    mp.add_argument("--call", metavar="TOOL", help="call one MCP tool synchronously and print JSON result")
    mp.add_argument("--args", default="{}", help="JSON arguments object for --call (default: '{}')")

    pl = sub.add_parser("plugin", help="plugin ecosystem: list, check, init, or run plugins")
    pls = pl.add_subparsers(dest="plugin_cmd", required=True)
    pll = pls.add_parser("list", help="list all built-in, entry-point, and declarative manifest plugins")
    pll.add_argument("--pack", help="filter registered sources and plugins by pack slug (e.g. us-state-local)")
    pll.add_argument("--beat", dest="beat_alias", help=argparse.SUPPRESS)  # deprecated alias of --pack
    pll.add_argument("--packs", action="store_true", help="list available source pack slugs and descriptions")
    pll.add_argument("--beats", dest="beats_alias", action="store_true", help=argparse.SUPPRESS)  # deprecated alias of --packs
    pll.add_argument("--available", action="store_true", help="list shipped optional source-pack plugins (enabled and disabled)")
    plc = pls.add_parser("check", help="run 6-point epistemic-manifest and absence-safety conformance suite")
    plc.add_argument("source", nargs="?", default=None, help="optional source/plugin name to check (default: all)")
    plc.add_argument("--live", action="store_true", help="also execute a live network canary against the upstream API")
    plc.add_argument("--all-optional", action="store_true",
                     help="include all shipped optional source packs even when not enabled")
    plc.add_argument("--report", metavar="PATH", default=None,
                     help="write a JSON summary report of check results to PATH")
    ple = pls.add_parser("enable", help="enable a shipped optional source pack (or 'all')")
    ple.add_argument("pack", help="pack slug (e.g. us-state-local, federal-open-data, or all)")
    pld = pls.add_parser("disable", help="disable a shipped optional source pack (or 'all')")
    pld.add_argument("pack", help="pack slug (e.g. us-state-local, federal-open-data, or all)")
    plr = pls.add_parser("run", help="run a declarative manifest or registered plugin by name or .json path")
    plr.add_argument("name", help="registered plugin name or path/to/manifest.json (searches $PROVISO_PLUGINS_DIR)")
    plr.add_argument("query", nargs="?", default="", help="search query")
    plr.add_argument("--where", help="optional SoQL / SQL WHERE filter for socrata/arcgis manifest plugins")
    plr.add_argument("--opt", action="append", default=[], metavar="KEY=VALUE",
                     help="optional plugin argument as key=value (repeatable)")
    _limit(plr)
    pli = pls.add_parser("init", help="scaffold a validated declarative JSON plugin manifest")
    pli.add_argument("name", help="plugin command name (e.g. texas_contracts)")
    pli.add_argument("--driver", required=True, choices=["socrata", "arcgis", "rest"])
    pli.add_argument("--domain", help="Socrata portal host (for --driver socrata)")
    pli.add_argument("--dataset", help="Socrata 4x4 dataset ID (for --driver socrata)")
    pli.add_argument("--layer-url", dest="layer_url", help="ArcGIS FeatureServer/MapServer layer URL (for --driver arcgis)")
    pli.add_argument("--endpoint", help="REST JSON endpoint URL (for --driver rest)")
    pli.add_argument("--rows-path", dest="rows_path", help="dotted key path to row array (for --driver rest, default: results)")
    pli.add_argument("--total-path", dest="total_path", help="dotted key path to total count (for --driver rest)")
    pli.add_argument("--search-field", dest="search_field", help="default column name for text queries")
    pli.add_argument("--summary", help="one-line description for `proviso sources`")
    pli.add_argument("--pack", help="optional pack subfolder & metadata tag (e.g. us-state-local)")
    pli.add_argument("--beat", dest="beat_alias", help=argparse.SUPPRESS)  # deprecated alias of --pack
    pli.add_argument("--discover", action="store_true",
                     help="fetch Socrata/ArcGIS schema metadata to auto-populate fields and summary")
    pli.add_argument("--dir", dest="target_dir",
                     help="override output directory (default: $PROVISO_PLUGINS_DIR or ~/.proviso/plugins)")

    sk = sub.add_parser("skill", help="install the bundled proviso usage skill for coding agents")
    sks = sk.add_subparsers(dest="skill_cmd", required=True)
    ski = sks.add_parser("install", help="copy SKILL.md and references to an agent skill directory")
    ski.add_argument("--target", choices=["claude", "codex", "cursor", "antigravity", "pi"], default="claude",
                     help="agent client skill directory preset (default: claude)")
    ski.add_argument("--dir", dest="target_dir", help="custom destination skill folder (overrides --target)")
    ski.add_argument("--force", action="store_true", help="overwrite existing installed skill files")

    b = sub.add_parser("browser", help="fetch a public-records page with a real browser")
    b.add_argument("url")
    b.add_argument("--headed", action="store_true", help="visible browser (passes most gates)")
    b.add_argument("--wait-ms", type=int, default=4000)
    b.add_argument("--save", help="write the HTML here and archive it")

    g = sub.add_parser("gate", help="list, resume or cancel steps waiting on a person (CAPTCHAs, logins)")
    gs = g.add_subparsers(dest="gate_cmd", required=True)
    gl = gs.add_parser("list", help="list gate jobs (default: awaiting_human)")
    gl.add_argument("--state", choices=["awaiting_human", "done", "cancelled", "rejected", "all"],
                    default="awaiting_human", help="filter gates by state (default: awaiting_human)")
    gl.add_argument("--source", default=None, help="optional source filter")
    gg = gs.add_parser("get", help="inspect a gate job by resume_token")
    gg.add_argument("token", help="gate resume_token")
    gu = gs.add_parser("ui", help="open the gate worklist in a browser (easiest path)")
    gu.add_argument("--port", type=int, default=8787)
    gu.add_argument("--no-open", action="store_true", help="print the URL, do not launch a browser")
    gr = gs.add_parser("resume"); gr.add_argument("token"); gr.add_argument("--file", action="append")
    grev = gs.add_parser("review", help="approve or reject a Held SAFETY_REVIEW gate by token")
    grev.add_argument("token", help="SAFETY_REVIEW gate resume_token")
    grev_grp = grev.add_mutually_exclusive_group(required=True)
    grev_grp.add_argument("--approve", action="store_true", help="approve stripped text and mark capture human-verified")
    grev_grp.add_argument("--reject", action="store_true", help="reject capture as adversarial")
    grev.add_argument("--note", default="", help="optional operator calibration note")
    gc = gs.add_parser("cancel", help="dismiss one gate by token, or bulk-cancel by --older-than / --source")
    gc.add_argument("token", nargs="?", default=None, help="gate token to cancel")
    gc.add_argument("--older-than", dest="older_than",
                    help="bulk-cancel gates older than duration (e.g. 30d, 24h, 60m)")
    gc.add_argument("--source", help="bulk-cancel gates from this source")
    gc.add_argument("--reason", default="", help="reason recorded in the ledger")

    ex = sub.add_parser("extract", help="fetch a document and quote it exactly (PDF/HTML grep, page numbers, sha256)")
    ex.add_argument("target", help="URL or local file")
    ex.add_argument("--grep", action="append", help="regex; repeatable. Returns matching passages only")
    ex.add_argument("--ids", action="store_true", help="extract government identifiers")
    ex.add_argument("--tables", action="store_true", help="extract tables as rows")
    ex.add_argument("--text", action="store_true", help="readable text, chrome stripped")
    ex.add_argument("--max-chars", type=int, default=None,
                    help="max text characters (0 for unlimited; default: 12000 in terminal, "
                         "unlimited with --json or --out; MCP proviso_extract defaults to 12000 to protect the context window)")
    ex.add_argument("--no-truncate", action="store_true",
                    help="print full extracted text in terminal without display truncation (alias for --max-chars 0)")
    ex.add_argument("--browser", action="store_true", help="fetch via browser tier")
    ex.add_argument("--no-ocr", action="store_true",
                    help="do not OCR a scanned PDF; report it as unreadable instead")
    ex.add_argument("--ocr-pages", type=int, default=50,
                    help="page cap when OCR is used (default 50)")
    ex.add_argument("--archive", action="store_true",
                    help="archive local file and extracted text to PROVISO_ARCHIVE (URLs always archive on capture)")
    ex.add_argument("--safety-policy", choices=["auto", "strict", "off"], default="auto",
                    help="quarantine policy for suspect/hidden text (default: auto)")
    ex.add_argument("--resume-token", default=None,
                    help="release human-verified stripped text from an approved SAFETY_REVIEW token")
    ex.add_argument("--cite", action="store_true",
                    help="format an evidentiary Markdown citation with retrieval timestamp, provenance, and SHA-256")
    ex.add_argument("--lines", default=None,
                    help="1-based inclusive line range for local files (e.g. 1-20, L1-L20, or 5); "
                         "also supported via path:L1-L20")

    rc = sub.add_parser(
        "recheck",
        help="re-hash quoted local source files/line ranges and report drift offline",
    )
    rc.add_argument("path", help="evidence JSON file or directory of evidence JSON files")

    rec = sub.add_parser("record", help="fetch the FULL upstream record behind a result")
    rec.add_argument("record_id", nargs="?",
                     help="record_id from a result's meta (e.g. courtlistener:5409345)")
    rec.add_argument("--list", action="store_true", help="list stored records")
    rec.add_argument("--source", help="filter --list by source")
    rec.add_argument("--query", help="filter --list by the query that produced it")
    rec.add_argument("--limit", type=int, default=50,
                     help="max records shown in --list (default: 50)")
    rec.add_argument("--fields", help="comma-separated fields to return")

    lim = sub.add_parser(
        "limits", help="show per-source rate policy, usage, 429 blocks and backoff",
        description="With no arguments: every source's windows and usage, any shared "
                    "429 block, and the failure backoff. `limits reserve SOURCE` "
                    "claims one call in the shared ledger for an EXTERNAL tool "
                    "(exit 0 reserved, 13 refused); `limits block SOURCE RETRY_AFTER` "
                    "records a 429 that tool received.")
    lim.add_argument("action", nargs="?", choices=["reserve", "block"])
    lim.add_argument("source", nargs="?", help="a source name, or a URL (charged to its bucket)")
    lim.add_argument("retry_after", nargs="?",
                     help="block only: the Retry-After value (seconds or HTTP-date)")
    sub.add_parser("hosts", help="show the browser-tier public-records allow-list")
    sr = sub.add_parser("sources", help="show the source manifest catalog and epistemic boundaries")
    sr.add_argument("source", nargs="?", default=None, help="optional source name to inspect")
    sr.add_argument("--pack", help="filter sources by pack slug (e.g. courts-legal, us-state-local)")
    sr.add_argument("--beat", dest="beat_alias", help=argparse.SUPPRESS)  # deprecated alias of --pack
    sr.add_argument("--packs", action="store_true", help="list available source pack slugs and descriptions")
    sr.add_argument("--beats", dest="beats_alias", action="store_true", help=argparse.SUPPRESS)  # deprecated alias of --packs
    sr.add_argument("--brief", action="store_true",
                    help="compact summary table (name, tier, driver, auth, summary) without full boundaries")
    sr.add_argument("--detail", action="store_true",
                    help="show full corpus, counts, NOT searched, and caveats for every source")
    fb = sub.add_parser(
        "feedback",
        help="append a timestamped friction note to FEEDBACK.local.md (or $PROVISO_FEEDBACK); see docs/feedback.md")
    fb.add_argument("text", nargs="+",
                    help="what you tried, what happened, what you expected (use '-' to read stdin)")
    fb.add_argument("--severity", choices=["low", "medium", "high"], help="how much it cost you")
    stp_w = sub.add_parser("setup", help="guided first run: contact email, CourtListener token, watchlists")
    stp_w.add_argument("--contact-email", help="set the contact email without prompting")
    stp_w.add_argument("--warm", dest="warm", action="store_true", default=None,
                       help="download the investigate watchlists (fara, sanctions, icij) without asking")
    stp_w.add_argument("--no-warm", dest="warm", action="store_false", help="skip the watchlist download")
    stp_w.add_argument("--non-interactive", action="store_true",
                       help="never prompt; report what is missing (default when stdin is not a terminal)")
    ini = sub.add_parser("init", help="zero-config setup for Claude, Cursor, Codex, Antigravity, or Pi")
    ini.add_argument("--client", required=True, choices=["claude", "cursor", "codex", "antigravity", "pi"],
                     help="target coding-agent client")
    ini.add_argument("--contact-email", help="optional contact email for SEC EDGAR & polite pool")
    ini.add_argument("--force", action="store_true", help="overwrite existing skill files and MCP entry")
    ini.add_argument("--dry-run", action="store_true", help="preview changes without writing files")
    cfg = sub.add_parser("config", help="show or set persistent user defaults (e.g. contact-email) without opening store.db")
    cfgs = cfg.add_subparsers(dest="config_cmd", required=True)
    cfgs.add_parser("show", help="show effective config values and contact-email source (read-only)")
    cfgs_set = cfgs.add_parser("set", help="persist a config value cleanly (0600 JSON)")
    cfgs_set.add_argument("key", help="config key (e.g. contact-email)")
    cfgs_set.add_argument("value", help="config value")
    cfgs_unset = cfgs.add_parser("unset", help="remove a persisted config key")
    cfgs_unset.add_argument("key", help="config key (e.g. contact-email)")
    sub.add_parser("doctor", help="read-only check of keys, binaries, web backend, storage, gates, and archive")
    ar = sub.add_parser("archive", help="inspect and verify locally archived evidence files")
    ars = ar.add_subparsers(dest="archive_cmd", required=True)
    arv = ars.add_parser("verify", help="verify archived file SHA-256 checksums against manifest")
    arv.add_argument("dir", nargs="?", default=None, help="optional archive directory (default: ~/.proviso/archive)")

    stp = sub.add_parser("store", help="maintain the local SQLite cache, call ledger, and stored records")
    stps = stp.add_subparsers(dest="store_cmd", required=True)
    stpm = stps.add_parser(
        "migrate",
        help="copy a legacy evidence-search store (ledger, gates, archive) into ~/.proviso; never moves it")
    stpm.add_argument("--to", metavar="PATH", help="destination directory (default ~/.proviso)")
    stpm.add_argument("--dry-run", action="store_true",
                      help="show what would be copied and verified; write nothing")
    stpr = stps.add_parser("prune", help="delete expired cache rows, old call timestamps, and optional old records")
    stpr.add_argument("--calls-older-than", dest="calls_older_than", default="7d",
                      help="prune call ledger rows older than duration (default: 7d)")
    stpr.add_argument("--records-older-than", dest="records_older_than", default=None,
                      help="optional duration to prune stored upstream records (e.g. 90d)")
    stpr.add_argument("--vacuum", action="store_true", help="checkpoint WAL and VACUUM SQLite store after pruning")

    # Source subcommands (built-in + plugin) registered AFTER admin commands so reserved names never collide
    from .core.registry import all_specs as _reg_all_specs
    _dynamic_plugins: dict[str, object] = {}
    for _sp in _reg_all_specs():
        if _sp.run is not None and _sp.name not in sub.choices:
            _register_source_subparser(sub, _sp)
            p._source_commands.add(_sp.name)
            if getattr(_sp, "origin", "builtin") != "builtin":
                _dynamic_plugins[_sp.name] = _sp

    return p, _dynamic_plugins


_KEY_ENV_VAR_RE = re.compile(r"\b[A-Z][A-Z0-9_]{3,}\b")


def _source_readiness(spec: Any) -> tuple[str, str]:
    """Return `(ready, key_or_setup)` for `proviso sources` without network calls.

    `ready` is `'yes'` or `'no'` (missing required key/setup). A bulk source whose
    local index is not downloaded yet is still ready: it builds the index on first
    use, so it reports `'yes'` with an "index on first use" note.
    """
    if spec.name == "sec":
        from .core.http import sec_contact_configured

        return ("yes", "-") if sec_contact_configured() else ("no", "contact email")

    if spec.name == "courtlistener":
        from .sources import courtlistener as _cl

        return ("yes", "-") if _cl.token_configured() else ("no", "COURTLISTENER_TOKEN")

    if spec.driver == "bulk":
        from .core.bulk import inspect_bulk_status

        st = inspect_bulk_status(spec.name)
        if not st["bulk_ready"]:
            return "yes", "index on first use"
        if st.get("stale"):
            return "yes", "index stale; refreshes on use"
        return "yes", "-"

    req = (spec.requires_key or "").strip()
    if req:
        if "optional" in req.lower():
            return "yes", "-"
        from .core.env import env_get

        env_vars = [tok for tok in _KEY_ENV_VAR_RE.findall(req) if "_" in tok]
        if env_vars and any((env_get(v) or "").strip() for v in env_vars):
            return "yes", "-"
        label = ", ".join(env_vars) if env_vars else req
        return "no", label

    return "yes", "-"


def _format_sources_compact(specs: list[Any]) -> str:
    """Render the default compact readiness table for `proviso sources`."""
    rows: list[tuple[str, str, str, str]] = []
    for s in specs:
        ready, key_setup = _source_readiness(s)
        rows.append((s.name, ready, key_setup, _truncate_one_line(s.summary or "", 72)))

    src_w = max(len("SOURCE"), max((len(r[0]) for r in rows), default=0))
    rdy_w = max(len("READY"), max((len(r[1]) for r in rows), default=0))
    key_w = max(len("KEY/SETUP"), max((len(r[2]) for r in rows), default=0))

    lines = [f"{'SOURCE':<{src_w}}  {'READY':<{rdy_w}}  {'KEY/SETUP':<{key_w}}  WHAT IT COVERS"]
    for name, ready, key_setup, covers in rows:
        lines.append(f"{name:<{src_w}}  {ready:<{rdy_w}}  {key_setup:<{key_w}}  {covers}")
    needs = [r for r in rows if r[1] != "yes"]
    first_use = [r[0] for r in rows if r[2] == "index on first use"]
    summary = f"{len(rows)} sources, {len(rows) - len(needs)} ready"
    if needs:
        summary += f"; {len(needs)} need setup ({', '.join(r[0] for r in needs)}): run `proviso setup`"
    lines.append("")
    lines.append(summary + ".")
    if first_use:
        lines.append(f"{len(first_use)} build a local index on first use; `proviso bulk warm --all` does it now.")
    lines.append("Details: proviso sources --detail (or proviso sources <name>)")
    return "\n".join(lines)


def _format_sources_detail(specs: list[Any]) -> str:
    """Render the full epistemic-boundaries catalog for `proviso sources --detail`."""
    from .core.bulk import inspect_bulk_status

    lines = ["== Registered sources & epistemic boundaries ==", ""]
    for s in specs:
        exact = ("yes" if s.exact_match_supported is True
                 else "no (FUZZY)" if s.exact_match_supported is False
                 else "query-dependent")
        cnt = "yes (countable)" if s.counts else "no (not countable)"
        bulk_tag = ""
        if s.driver == "bulk":
            st = inspect_bulk_status(s.name)
            bulk_tag = f" [bulk: {('stale' if st.get('stale') else 'warm') if st['bulk_ready'] else 'cold'}]"
        lines.append(f"{s.name:<15} [{s.policy_name}]{bulk_tag} — {s.summary}")
        lines.append(f"  corpus:       {s.corpus}")
        lines.append(f"  counts:       {cnt}   |   exact match: {exact}")
        if s.requires_key:
            lines.append(f"  auth/key:     {s.requires_key}")
        lines.append(f"  NOT searched: {'; '.join(s.not_searched)}")
        for c_ in s.caveats:
            lines.append(f"  caveat:       !! {c_}")
        lines.append("")
    return "\n".join(lines)


START_SCREEN = """proviso: primary-record search with typed outcomes (Hit, VerifiedAbsence, AccessBlocker, ...).

Start here:
  proviso setup                                   one-time: contact email, CourtListener token, watchlists
  proviso doctor                                  what is ready, and what to do next
  proviso investigate "Acme Corp"                 cross-source sweep with ID pivots
  proviso sec --company CXW                       ask one source; the exit code is the outcome
  proviso sources                                 every source and what it does NOT cover

For agents:
  proviso skill install                           install the usage skill for a coding agent
  proviso mcp                                     MCP server over stdio (see README: Agent Integration)

All commands: proviso --help"""


def main(argv=None) -> int:
    p, _dynamic_plugins = build_parser()

    _raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not _raw_argv:
        print(START_SCREEN)
        return 0
    if "--" in _raw_argv:
        _dd = _raw_argv.index("--")
        _head, _tail = _raw_argv[:_dd], _raw_argv[_dd:]
    else:
        _head, _tail = _raw_argv, []

    _hoisted: list[str] = []
    _rest: list[str] = []
    _idx = 0
    _VALUE_FLAGS = _collect_value_flags(p) - {"--wait-max", "--out"}
    while _idx < len(_head):
        _tok = _head[_idx]
        if _tok in ("--json", "--verbose", "--no-cache", "--wait", "--no-wait", "--exit-zero"):
            if _tok not in _hoisted:
                _hoisted.append(_tok)
            _idx += 1
        elif _tok in ("--wait-max", "--out") and _idx + 1 < len(_head):
            _hoisted.extend([_tok, _head[_idx + 1]])
            _idx += 2
        elif _tok.startswith(("--wait-max=", "--out=")):
            _hoisted.append(_tok)
            _idx += 1
        elif _tok in _VALUE_FLAGS and _idx + 1 < len(_head):
            _rest.extend([_tok, _head[_idx + 1]])
            _idx += 2
        else:
            _rest.append(_tok)
            _idx += 1
    _argv = _hoisted + _rest + _tail
    if _rest and not _rest[0].startswith("-"):
        sub_acts = next((act for act in p._actions if isinstance(act, argparse._SubParsersAction)), None)
        valid_cmds = set(sub_acts.choices) if sub_acts is not None else set()
        if _rest[0] not in valid_cmds:
            from .core.registry import disabled_optional_plugin

            disabled = disabled_optional_plugin(_rest[0])
            if disabled is not None:
                pack = disabled["pack"]
                msg = (
                    f"{_rest[0]!r} belongs to the optional {pack!r} source pack, which is currently disabled. "
                    f"Enable it with `proviso plugin enable {pack}` (or set PROVISO_ENABLED_PACKS={pack})."
                )
                try:
                    return _emit_cli_error(
                        msg,
                        exit_code=EXIT_USAGE,
                        as_json=("--json" in _hoisted),
                        out_path=_extract_out_from_args(_hoisted),
                        extra={
                            "source": disabled["name"],
                            "pack": pack,
                            "disabled": True,
                            "enable_cmd": f"proviso plugin enable {pack}",
                            "env_override": f"PROVISO_ENABLED_PACKS={pack}",
                        },
                    )
                except _OutWriteError:
                    return EXIT_USAGE
    _json_err_tok = _CLI_JSON_ERRORS.set("--json" in _head)
    _out_err_tok = _CLI_OUT_ERRORS.set(_extract_out_from_args(_head))
    try:
        a = p.parse_args(_argv)
        from .core.env import resolve_flag_aliases
        resolve_flag_aliases(a, (
            ("pack", "beat_alias", "--pack", "--beat"),
            ("packs", "beats_alias", "--packs", "--beats"),
        ))
        if a.wait_max < 0:
            p.error("--wait-max must be 0 or more seconds")
        if getattr(a, "cmd", None) == "extract" and a.max_chars is not None and a.max_chars < 0:
            p.error("--max-chars must be 0 or more")
    finally:
        _CLI_OUT_ERRORS.reset(_out_err_tok)
        _CLI_JSON_ERRORS.reset(_json_err_tok)

    exit_zero = bool(getattr(a, "exit_zero", False) or _env_truthy("PROVISO_EXIT_ZERO"))
    _out_tok = _CLI_OUT_PATH.set(getattr(a, "out", None))
    try:
        rc = _dispatch_parsed(a, _dynamic_plugins)
    except _OutWriteError:
        return EXIT_USAGE
    finally:
        _CLI_OUT_PATH.reset(_out_tok)
    return _finalize_exit_code(rc, exit_zero=exit_zero)


def _dispatch_parsed(a: Any, _dynamic_plugins: dict[str, object]) -> int:
    if a.cmd == "feedback":
        # Before `Store()` below: logging friction must not open or create a store.
        from .core import feedback as _feedback
        text = sys.stdin.read() if a.text == ["-"] else " ".join(a.text)
        try:
            res = _feedback.append_entry(text, a.severity)
        except (ValueError, OSError) as e:
            return _emit_cli_error(f"feedback: {e}", exit_code=EXIT_USAGE, as_json=a.json, out_path=a.out)
        if res["tracked"]:
            print(f"feedback: {res['path']} is in a git checkout and not ignored; raw notes may "
                  "name your task and local paths. Ignore it or set PROVISO_FEEDBACK.",
                  file=sys.stderr)
        if a.json or a.out:
            fb_payload = {"path": res["path"], "created": res["created"]}
            if a.out:
                _write_json_out(fb_payload, a.out)
            if a.json:
                print(json.dumps(fb_payload, indent=2))
            else:
                print(f"Appended to {res['path']}")
        else:
            print(f"Appended to {res['path']}")
        return 0

    if a.cmd == "setup":
        from .core.setup_wizard import run_setup
        return run_setup(
            contact_email=a.contact_email,
            warm=a.warm,
            interactive=False if a.non_interactive else None,
        )

    if a.cmd == "init":
        # Before `Store()` below: client setup must never create store.db.
        from .core.setup_wizard import init_client
        try:
            rep = init_client(
                a.client,
                contact_email=a.contact_email,
                force=bool(a.force),
                dry_run=bool(a.dry_run),
            )
        except (ValueError, OSError) as e:
            return _emit_cli_error(
                f"init: {e}",
                exit_code=EXIT_USAGE,
                as_json=a.json,
                out_path=a.out,
            )
        if a.out:
            _write_json_out(rep, a.out)
        if a.json:
            print(json.dumps(rep, indent=2))
        else:
            prefix = "[dry-run] " if rep["dry_run"] else ""
            print(f"{prefix}proviso init ({rep['client']}):")
            print(f"  skill: {rep['skill_status']} -> {rep['skill_dir']}")
            if rep["mcp_config"]:
                print(f"  mcp:   {rep['mcp_status']} -> {rep['mcp_config']}")
            else:
                print("  mcp:   not needed (Pi uses skill + `proviso --exit-zero` directly)")
            if rep["contact_email_configured"]:
                print("  email: configured")
            else:
                print("  email: unset (optional; set with `proviso config set contact-email <email>` for SEC EDGAR)")
        return 0

    if a.cmd == "config":
        # Before `Store()` below: config management must never create or open store.db.
        from .core import config as _cfg
        from .core.http import contact_email_info, sec_contact_configured
        if a.config_cmd == "show":
            p_cfg = _cfg.config_path()
            vals = _cfg.load_config()
            email, src = contact_email_info()
            sec_ok = sec_contact_configured()
            rep = {
                "path": str(p_cfg),
                "exists": p_cfg.is_file(),
                "values": vals,
                "effective": {
                    "contact_email": email,
                    "contact_email_source": src,
                    "sec_contact_configured": sec_ok,
                },
            }
            if a.json:
                print(json.dumps(rep, indent=2))
            else:
                print(f"config:   {rep['path']} ({'exists' if rep['exists'] else 'not created'})")
                shown_email = email or "(unset)"
                print(f"contact:  {shown_email} (source={src}, sec_configured={sec_ok})")
                if vals:
                    for k, v in sorted(vals.items()):
                        print(f"  {k} = {v}")
            return 0
        if a.config_cmd == "set":
            try:
                p_cfg, vals = _cfg.set_config_value(a.key, a.value)
            except (ValueError, OSError) as e:
                return _emit_cli_error(f"config set: {e}", exit_code=EXIT_USAGE, as_json=a.json, out_path=a.out)
            if a.json or a.out:
                cfg_payload = {"path": str(p_cfg), "values": vals}
                if a.out:
                    _write_json_out(cfg_payload, a.out)
                if a.json:
                    print(json.dumps(cfg_payload, indent=2))
                else:
                    print(f"Updated {p_cfg}: {a.key} -> {vals}")
            else:
                print(f"Updated {p_cfg}: {a.key} -> {vals}")
            return 0
        if a.config_cmd == "unset":
            try:
                p_cfg, vals = _cfg.unset_config_value(a.key)
            except (ValueError, OSError) as e:
                return _emit_cli_error(f"config unset: {e}", exit_code=EXIT_USAGE, as_json=a.json, out_path=a.out)
            if a.json or a.out:
                cfg_payload = {"path": str(p_cfg), "values": vals}
                if a.out:
                    _write_json_out(cfg_payload, a.out)
                if a.json:
                    print(json.dumps(cfg_payload, indent=2))
                else:
                    print(f"Updated {p_cfg}: unset {a.key}")
            else:
                print(f"Updated {p_cfg}: unset {a.key}")
            return 0

    if a.cmd == "bulk" and a.bulk_cmd == "status":
        # Before `Store()` below: `bulk status` is strictly read-only and never creates store.db or *_bulk.
        from .core import bulk as _bulk
        statuses = _bulk.inspect_all_bulk_statuses()
        if a.json:
            print(json.dumps(statuses, indent=2))
        else:
            print("== Local bulk source indexes ==\n")
            for src_name in _bulk.ALL_BULK_SOURCES:
                st = statuses[src_name]
                state = ("STALE" if st.get("stale") else "WARM") if st["bulk_ready"] else "COLD"
                sz = f", {st['index_bytes']} bytes" if st["index_db_exists"] else ""
                extra = ""
                if st.get("stale"):
                    old_ds = sorted(k for k, d in st["datasets"].items() if isinstance(d, dict) and d.get("stale"))
                    age = _bulk.fmt_duration(st["max_age_s"]) if st.get("max_age_s") else "?"
                    extra = (f" -- older than max age {age}: {', '.join(old_ds)}; "
                             "`proviso bulk warm` refreshes it")
                print(f"  {src_name:<12} {state:<5} ({st['cache_dir']}{sz}){extra}")
        return 0

    if a.cmd == "sources":
        # Before `Store()` below: `sources` catalog inspection must never create store.db.
        from .core.registry import all_specs, get_spec, known_packs
        if getattr(a, "packs", False):
            packs = known_packs()
            counts = {b: len(all_specs(pack=b)) for b in packs}
            if a.json:
                print(json.dumps(
                    [{"pack": b, "description": desc, "count": counts[b]} for b, desc in sorted(packs.items())],
                    indent=2,
                ))
                return 0
            print("== Source packs ==\n")
            for b, desc in sorted(packs.items()):
                print(f"  {b:<22} ({counts[b]:>2} sources)  {desc}")
            return 0
        if a.source:
            from .core.investigate import _close_matches
            from .core.registry import disabled_optional_plugin

            spec = get_spec(a.source)
            if spec is None:
                disabled = disabled_optional_plugin(a.source)
                if disabled is not None:
                    pack = disabled["pack"]
                    msg = (
                        f"sources: {a.source!r} is in the optional {pack!r} pack (disabled). "
                        f"Enable it with `proviso plugin enable {pack}` (or set PROVISO_ENABLED_PACKS={pack})."
                    )
                    return _emit_cli_error(
                        msg,
                        exit_code=EXIT_USAGE,
                        as_json=a.json,
                        out_path=a.out,
                        extra={
                            "source": disabled["name"],
                            "pack": pack,
                            "disabled": True,
                            "enable_cmd": f"proviso plugin enable {pack}",
                            "env_override": f"PROVISO_ENABLED_PACKS={pack}",
                        },
                    )
                known_list = [s.name for s in all_specs()]
                known = ", ".join(known_list)
                all_cand = [s.name for s in all_specs(include_optional=True)]
                suggestions = _close_matches(a.source, all_cand)
                msg = f"sources: unknown source {a.source!r} (known: {known})"
                if suggestions:
                    msg += f". Did you mean: {', '.join(suggestions)}?"
                return _emit_cli_error(
                    msg,
                    exit_code=EXIT_USAGE,
                    as_json=a.json,
                    out_path=a.out,
                    did_you_mean=suggestions,
                    extra={"source": a.source},
                )
            specs = [spec]
        else:
            if a.pack and a.pack.strip().lower() not in known_packs():
                from .core.investigate import _close_matches
                valid_list = sorted(known_packs())
                valid = ", ".join(valid_list)
                suggestions = _close_matches(a.pack, valid_list)
                return _emit_cli_error(
                    f"sources: unknown pack {a.pack!r} (valid: {valid})",
                    exit_code=EXIT_USAGE,
                    as_json=a.json,
                    out_path=a.out,
                    did_you_mean=suggestions,
                    extra={"pack": a.pack},
                )
            specs = all_specs(pack=a.pack)
        if a.json or a.out:
            if a.brief:
                payload = specs[0].to_brief_dict() if a.source else [s.to_brief_dict() for s in specs]
            else:
                payload = specs[0].to_dict() if a.source else [s.to_dict() for s in specs]
            if a.out:
                _write_json_out(payload, a.out)
            if a.json:
                print(json.dumps(payload, indent=2))
                return 0
        if a.brief:
            from .core.bulk import inspect_bulk_status
            print("== Registered sources (brief index) ==\n")
            for s in specs:
                auth = s.requires_key or "none"
                bulk_tag = ""
                if s.driver == "bulk":
                    st = inspect_bulk_status(s.name)
                    bulk_tag = f" [bulk: {('stale' if st.get('stale') else 'warm') if st['bulk_ready'] else 'cold'}]"
                print(f"{s.name:<15} pack={s.pack:<20} tier={s.tier}  driver={s.driver:<7} auth={auth}{bulk_tag} — {s.summary}")
            return 0
        if a.source or getattr(a, "detail", False):
            print(_format_sources_detail(specs))
            return 0
        print(_format_sources_compact(specs))
        return 0

    if a.cmd == "store" and a.store_cmd == "migrate":
        # Before `Store()` below: opening the default store would create the
        # very target this command refuses to overwrite.
        from pathlib import Path
        from .core import migrate as _migrate
        try:
            rep = _migrate.migrate(Path(a.to) if a.to else None, dry_run=a.dry_run)
        except _migrate.MigrationError as e:
            rc = EXIT_NO_LOCAL_DATA if e.code == "no-legacy" else (
                EXIT_USAGE if e.code == "target-exists" else EXIT_INTERNAL_ERROR)
            return _emit_cli_error(
                f"store migrate: {e}",
                exit_code=rc,
                as_json=a.json,
                out_path=a.out,
                extra={"code": e.code},
            )
        if a.json:
            print(json.dumps(rep, indent=2))
        else:
            verb = "Would copy" if rep["dry_run"] else "Copied"
            print(f"{verb} {rep['files']} file(s), {rep['bytes']} bytes, to {rep['to']}")
            print(f"  store:   {rep['from']['db'] or '(none)'}")
            print(f"  archive: {rep['from']['archive'] or '(none)'} ({rep['archive_files']} files)")
            if rep["tables"]:
                print("  rows:    " + ", ".join(f"{k}={v}" for k, v in rep["tables"].items()))
            for item in rep["copy"]:
                print(f"  {item['from']} -> {item['to']}")
            if rep["dry_run"]:
                print("Dry run: nothing was written.")
            else:
                print("Verified: file hashes and row counts match. The legacy store was not touched.")
                if rep["to"] != str(Path.home() / ".proviso"):
                    print(f"Point Proviso at it: PROVISO_DB={rep['to']}/store.db "
                          f"PROVISO_ARCHIVE={rep['to']}/archive")
        return 0

    if a.cmd == "doctor":
        from .core import doctor as _doctor
        rep = _doctor.collect_diagnostics()
        if a.json:
            print(json.dumps(rep, indent=2, default=str))
        else:
            print(_doctor.format_doctor_report(rep))
        return 0

    if a.cmd == "archive":
        if a.archive_cmd == "verify":
            from pathlib import Path
            from .core import archive as _archive
            target_dir = Path(a.dir) if a.dir else _archive.default_archive_path()
            rep = _archive.verify(target_dir)
            if a.json:
                print(json.dumps(rep, indent=2))
            else:
                print(
                    f"{rep['archive']}: {rep['entries']} entries, {rep['ok']} ok, "
                    f"{len(rep['missing'])} missing, {len(rep['mismatched'])} hash-mismatched, "
                    f"{rep['malformed']} malformed lines, {len(rep['unrecorded'])} unrecorded files"
                )
                for kind in ("missing", "mismatched"):
                    for e in rep[kind]:
                        print(f"  {kind}\t{e['retrieved']}\t{e['name']}\t{e['sha256'][:12]}")
            return 1 if rep["missing"] or rep["mismatched"] else 0
        return EXIT_USAGE

    if a.cmd == "skill":
        if a.skill_cmd == "install":
            from pathlib import Path as _SkillPath
            from .core.setup_wizard import client_skill_dir, install_skill_files

            dest_dir = (
                _SkillPath(a.target_dir).expanduser()
                if a.target_dir
                else client_skill_dir(a.target)
            )
            try:
                copied, _status = install_skill_files(
                    dest_dir,
                    force=bool(a.force),
                    dry_run=False,
                    require_empty_unless_force=True,
                )
            except FileNotFoundError as e:
                return _emit_cli_error(
                    f"skill install: {e}",
                    exit_code=EXIT_INTERNAL_ERROR,
                    as_json=a.json,
                    out_path=a.out,
                )
            except FileExistsError as e:
                return _emit_cli_error(
                    f"skill install: {e}",
                    exit_code=EXIT_USAGE,
                    as_json=a.json,
                    out_path=a.out,
                    extra={"destination": str(dest_dir)},
                )

            if a.json:
                print(json.dumps({
                    "target": a.target if not a.target_dir else "custom",
                    "destination": str(dest_dir),
                    "files": copied,
                }, indent=2))
            else:
                print(f"installed proviso-usage skill to {dest_dir} ({len(copied)} files)")
            return 0
        return EXIT_USAGE

    if a.cmd == "oscn" and getattr(a, "list_counties", False):
        return _print_oscn_counties()

    from .core.limits import Limiter
    from .core.store import Store

    if a.cmd == "mcp":
        # Before `Store()` below: `proviso mcp` uses lazy store creation like `proviso-mcp`.
        from . import mcp_server
        if a.list_tools:
            print(json.dumps(mcp_server.list_mcp_tools(), indent=2))
            return 0
        if a.call:
            try:
                call_args = json.loads(a.args or "{}")
            except json.JSONDecodeError as e:
                return _emit_cli_error(
                    f"mcp --args: invalid JSON: {e}",
                    exit_code=EXIT_USAGE,
                    as_json=a.json,
                    out_path=a.out,
                )
            res = mcp_server.call_mcp_tool(a.call, call_args)
            print(json.dumps(res, indent=2, default=str))
            return EXIT_USAGE if res.get("isError") else 0
        if a.wait_max > 0:
            with Store() as mcp_store:
                mcp_lim = Limiter(mcp_store)
                mcp_lim.wait_for_spacing = True
                mcp_lim.wait_max_s = a.wait_max
                return mcp_server.serve_stdio(store=mcp_store, limiter=mcp_lim)
        return mcp_server.serve_stdio()

    store = Store()
    try:
        limiter = Limiter(store)
        use_cache = not a.no_cache
        limiter.wait_for_spacing = not getattr(a, "no_wait", False)
        limiter.wait_max_s = a.wait_max
        return _run_parsed(a, store, limiter, use_cache, _dynamic_plugins)
    finally:
        store.close()


def _run_parsed(a, store: Store, limiter: Limiter, use_cache: bool, _dynamic_plugins: dict) -> int:
    src_rc = _dispatch_source_cmd(a, store, limiter, use_cache, _dynamic_plugins)
    if src_rc is not None:
        return src_rc

    if a.cmd == "investigate":
        from .core import investigate as _inv
        sources = [s.strip() for s in a.sources.split(",") if s.strip()] if a.sources else None
        report = _inv.run_investigation(
            a.query, sources=sources, domain=a.domain,
            limit=a.limit or 5, store=store, limiter=limiter, use_cache=use_cache,
            include_cold_bulk=bool(a.include_cold_bulk),
            ready_only=bool(getattr(a, "ready", False)),
            verbose=bool(getattr(a, "verbose", False)),
        )
        fmt = getattr(a, "format", "rich") or "rich"

        def _human_brief() -> str:
            if fmt == "md":
                return _inv.format_investigation_markdown(report)
            if fmt == "html":
                return _inv.format_investigation_html(report)
            return _inv.format_investigation_report(report)

        if a.json or a.out:
            payload = report if getattr(a, "full", False) else _inv.compact_investigation_report(
                report, verbose=bool(getattr(a, "verbose", False)))
            if a.out:
                _write_json_out(payload, a.out)
            if a.json:
                print(json.dumps(payload, indent=2, default=str))
            else:
                print(_human_brief())
        else:
            print(_human_brief())
        summary_outcome, _ = _inv.ensure_investigation_outcome(report)
        return EXIT_BY_OUTCOME_NAME.get(summary_outcome, EXIT_ACCESS_BLOCKER)

    if a.cmd == "plugin":
        from pathlib import Path as _PlugPath
        from .core.registry import (
            all_specs,
            available_optional_plugins,
            discover_manifest_fields,
            get_spec,
            include_optional_plugins,
            known_packs,
            load_manifest_file,
            plugin_load_errors,
            plugins_dir,
            scaffold_manifest,
            set_pack_enabled,
        )
        from .core.conformance import check_all_sources, check_source
        from .core.investigate import invoke_source_spec
        if a.plugin_cmd in ("enable", "disable"):
            enable = a.plugin_cmd == "enable"
            try:
                enabled_list = set_pack_enabled(a.pack, enable)
            except ValueError as e:
                return _emit_cli_error(
                    f"plugin {a.plugin_cmd}: {e}",
                    exit_code=EXIT_USAGE,
                    as_json=a.json,
                    out_path=a.out,
                    extra={"pack": a.pack},
                )
            opt_rows = available_optional_plugins()
            if a.json or a.out:
                plug_payload = {
                    "action": a.plugin_cmd,
                    "pack": a.pack.strip().lower(),
                    "enabled_packs": enabled_list,
                    "optional_plugins": opt_rows,
                }
                if a.out:
                    _write_json_out(plug_payload, a.out)
                if a.json:
                    print(json.dumps(plug_payload, indent=2))
                    return 0
            state_lbl = "enabled" if enable else "disabled"
            print(f"{state_lbl}: {a.pack.strip().lower()} (active optional packs: {', '.join(enabled_list) or 'none'})")
            return 0
        if a.plugin_cmd == "list":
            if getattr(a, "available", False):
                opt_rows = available_optional_plugins()
                if a.json:
                    print(json.dumps(opt_rows, indent=2))
                    return 0
                print(f"== {len(opt_rows)} shipped optional source-pack plugin(s) ==\n")
                for row in opt_rows:
                    tag = "enabled" if row["enabled"] else "disabled"
                    print(f"  {row['name']:<20} [{row['pack']:<18} | {tag:<8} | {row['driver']:<7}]  {row['summary']}")
                if any(not r["enabled"] for r in opt_rows):
                    print("\nEnable a source pack with: proviso plugin enable <pack>")
                return 0
            if getattr(a, "packs", False):
                packs = known_packs()
                counts = {b: len(all_specs(pack=b)) for b in packs}
                if a.json:
                    print(json.dumps(
                        [{"pack": b, "description": desc, "count": counts[b]} for b, desc in sorted(packs.items())],
                        indent=2,
                    ))
                    return 0
                print("== Source packs ==\n")
                for b, desc in sorted(packs.items()):
                    print(f"  {b:<22} ({counts[b]:>2} sources)  {desc}")
                return 0
            if a.pack and a.pack.strip().lower() not in known_packs():
                from .core.investigate import _close_matches
                valid_list = sorted(known_packs())
                valid = ", ".join(valid_list)
                return _emit_cli_error(
                    f"plugin list: unknown pack {a.pack!r} (valid: {valid})",
                    exit_code=EXIT_USAGE,
                    as_json=a.json,
                    out_path=a.out,
                    did_you_mean=_close_matches(a.pack, valid_list),
                    extra={"pack": a.pack},
                )
            specs = all_specs(pack=a.pack)
            if a.json:
                print(json.dumps([s.to_dict() for s in specs], indent=2))
                return 0
            label = f" (pack={a.pack})" if a.pack else ""
            print(f"== {len(specs)} registered source plugins{label} ==\n")
            for s in specs:
                print(f"  {s.name:<20} [{s.pack:<20} | {s.origin:<28} | {s.driver:<7}]  {s.summary}")
            disabled_opt = [r for r in available_optional_plugins() if not r["enabled"]]
            if disabled_opt and not a.pack:
                print(
                    f"\n{len(disabled_opt)} optional source-pack source(s) available "
                    "-- run `proviso plugin list --available` or `plugin enable <pack>`."
                )
            return 0
        if a.plugin_cmd == "check":
            if getattr(a, "all_optional", False):
                if a.source:
                    with include_optional_plugins():
                        reports = [check_source(a.source, live=a.live)]
                else:
                    reports = check_all_sources(live=a.live, include_optional=True)
            else:
                reports = [check_source(a.source, live=a.live)] if a.source else check_all_sources(live=a.live)
            load_errs = [] if a.source else plugin_load_errors()
            all_ok = all(r["passed"] for r in reports) and not load_errs

            if getattr(a, "report", None):
                report_rows = []
                for r in reports:
                    lv = r.get("live") or {}
                    report_rows.append({
                        "name": r["name"],
                        "passed": bool(r["passed"]),
                        "live_status": lv.get("live_status"),
                        "live_outcome": lv.get("live_outcome"),
                        "live_failure_kind": lv.get("live_failure_kind"),
                        "live_skip_reason": lv.get("live_skip_reason"),
                        "errors": list(r.get("errors") or []),
                    })
                report_path = _PlugPath(a.report)
                report_path.parent.mkdir(parents=True, exist_ok=True)
                report_path.write_text(json.dumps(report_rows, indent=2) + "\n", encoding="utf-8")

            if not a.live:
                exit_code = 0 if all_ok else EXIT_INTERNAL_ERROR
                transient_live: list[str] = []
            else:
                hard_kinds = {"drift-suspected", "blocked", "exception"}
                hard_live_failed = any(
                    (r.get("live") or {}).get("live_failure_kind") in hard_kinds
                    for r in reports
                )
                transient_live = [
                    r["name"]
                    for r in reports
                    if (r.get("live") or {}).get("live_failure_kind") == "transient"
                ]
                offline_failed = bool(load_errs) or any(
                    not r["passed"] and (
                        (r.get("live") or {}).get("live_failure_kind") != "transient"
                        or not r.get("checks")
                        or any(not ok for ck, ok in (r.get("checks") or {}).items() if ck != "live_canary_ok")
                    )
                    for r in reports
                )
                if hard_live_failed:
                    exit_code = 1
                elif offline_failed:
                    exit_code = EXIT_INTERNAL_ERROR
                else:
                    exit_code = 0

            if a.json:
                payload = {"passed": all_ok, "reports": reports}
                if not a.source:
                    payload["load_errors"] = load_errs
                print(json.dumps(payload, indent=2))
                if transient_live and exit_code == 0:
                    print(
                        f"WARNING: {len(transient_live)} live canary transient failure(s) "
                        f"({', '.join(transient_live)}); exiting 0.",
                        file=sys.stderr,
                    )
                return exit_code
            skipped_live = [r["name"] for r in reports if r.get("live_skipped")]
            for r in reports:
                status = "PASS" if r["passed"] else "FAIL"
                if r["passed"] and r.get("live_skipped"):
                    status = "SKIP"  # offline checks passed; live canary explicitly not run
                print(f"[{status}] {r['name']:<20} (origin={r.get('origin','?')}, driver={r.get('driver','?')})")
                for ck, ok in (r.get("checks") or {}).items():
                    print(f"       {'ok' if ok else '!!'} {ck}")
                if r.get("live"):
                    lv = r["live"]
                    kind = lv.get("live_failure_kind")
                    kind_tag = f" [{kind}]" if kind else ""
                    print(f"       live: {lv.get('live_outcome')}{kind_tag} ({lv.get('live_elapsed_ms')}ms)")
                    if lv.get("live_skip_reason"):
                        print(f"       SKIPPED: {lv['live_skip_reason']}")
                for err in (r.get("errors") or []):
                    print(f"       ERROR: {err}")
            for le in load_errs:
                print(f"[LOAD ERROR] {le['origin']}: {le['error']}", file=sys.stderr)
            if skipped_live:
                print(
                    f"NOTE: {len(skipped_live)} live canary skip(s), not counted as passes "
                    f"({', '.join(skipped_live)}).",
                    file=sys.stderr,
                )
            if transient_live and exit_code == 0:
                print(
                    f"WARNING: {len(transient_live)} live canary transient failure(s) "
                    f"({', '.join(transient_live)}); exiting 0.",
                    file=sys.stderr,
                )
            return exit_code
        if a.plugin_cmd == "run":
            spec = get_spec(a.name)
            if spec is None and (a.name.endswith(".json") or _PlugPath(a.name).expanduser().is_file()):
                try:
                    spec = load_manifest_file(a.name)
                except Exception as e:
                    return _emit_cli_error(
                        f"plugin run: failed to load manifest file {a.name!r}: {e}",
                        exit_code=EXIT_USAGE,
                        as_json=a.json,
                        out_path=a.out,
                        extra={"name": a.name},
                    )
            if spec is None or spec.run is None:
                disc = plugins_dir()
                return _emit_cli_error(
                    f"plugin run: {a.name!r} is not a runnable manifest/callable plugin "
                    f"(searched {disc} and built-in plugins; set PROVISO_PLUGINS_DIR=<dir> "
                    f"or pass a path/to/manifest.json)",
                    exit_code=EXIT_USAGE,
                    as_json=a.json,
                    out_path=a.out,
                    extra={"name": a.name},
                )
            extra_opts: dict[str, object] = {"where": a.where} if a.where is not None else {}
            for raw_opt in (a.opt or []):
                if "=" not in raw_opt:
                    return _emit_cli_error(
                        f"plugin run: --opt must be KEY=VALUE, got {raw_opt!r}",
                        exit_code=EXIT_USAGE,
                        as_json=a.json,
                        out_path=a.out,
                    )
                ok_k, ok_v = raw_opt.split("=", 1)
                extra_opts[ok_k.strip().replace("-", "_")] = ok_v
            return _emit(
                invoke_source_spec(
                    spec,
                    a.query,
                    limit=a.limit or 20,
                    store=store,
                    limiter=limiter,
                    use_cache=use_cache,
                    extra=extra_opts,
                ),
                a.json,
                a.limit,
                verbose=bool(getattr(a, "verbose", False)),
            )
        if a.plugin_cmd == "init":
            discovered: dict = {}
            if getattr(a, "discover", False):
                try:
                    discovered = discover_manifest_fields(
                        a.driver,
                        domain=a.domain,
                        dataset_id=a.dataset,
                        layer_url=a.layer_url,
                    )
                except ValueError as e:
                    return _emit_cli_error(
                        f"plugin init --discover: {e}",
                        exit_code=EXIT_USAGE,
                        as_json=a.json,
                        out_path=a.out,
                    )
            try:
                out_path = scaffold_manifest(
                    a.name,
                    driver=a.driver,
                    domain=a.domain,
                    dataset_id=a.dataset,
                    layer_url=a.layer_url,
                    endpoint=a.endpoint,
                    rows_path=a.rows_path,
                    total_path=a.total_path,
                    search_field=a.search_field or discovered.get("search_field"),
                    title_fields=discovered.get("title_fields"),
                    out_fields=discovered.get("out_fields"),
                    date_field=discovered.get("date_field"),
                    corpus=discovered.get("corpus"),
                    summary=a.summary or discovered.get("summary"),
                    pack=a.pack,
                    target_dir=a.target_dir,
                )
            except ValueError as e:
                return _emit_cli_error(
                    f"plugin init: {e}",
                    exit_code=EXIT_USAGE,
                    as_json=a.json,
                    out_path=a.out,
                )
            rep = check_source(out_path.stem)
            disc_dir = plugins_dir().resolve()
            out_resolved = out_path.resolve()
            on_disc = (out_resolved.parent == disc_dir or disc_dir in out_resolved.parents)
            if a.json:
                payload = {
                    "manifest_path": str(out_path),
                    "discovery_dir": str(disc_dir),
                    "on_discovery_path": on_disc,
                    "conformance": rep,
                }
                if discovered:
                    payload["discovered"] = discovered
                print(json.dumps(payload, indent=2))
            else:
                print(f"created: {out_path}")
                if discovered:
                    print(
                        f"discovered: search_field={discovered.get('search_field')}, "
                        f"title_fields={discovered.get('title_fields')}"
                    )
                print(f"conformance [{('PASS' if rep['passed'] else 'FAIL')}]: {', '.join(k for k, v in rep['checks'].items() if v)}")
                if not on_disc:
                    print(
                        f"note: {out_path.parent} is not on the default plugin search path ({disc_dir}). "
                        f"Run directly via `proviso plugin run {out_path}`, "
                        f"set PROVISO_PLUGINS_DIR={out_path.parent}, or omit --dir."
                    )
            return 0 if rep["passed"] else EXIT_INTERNAL_ERROR

    if a.cmd == "browser":
        from .core import browser
        from .core.archive import archive as _archive
        if browser.host_allowed(a.url)[0]:
            _, _refused = _reserve_fetch(limiter, a.url, via_browser=True)
            if _refused:
                return _emit(_refused, a.json)
        backend = browser.current_backend(headless=not a.headed)
        html, out = browser.fetch(a.url, source="browser", query=a.url,
                                  wait_ms=a.wait_ms, headless=not a.headed, store=store)
        if out:
            return _emit(out, a.json)
        from pathlib import Path as _P
        from urllib.parse import urlsplit as _us
        if a.save:
            _P(a.save).write_text(html)
            arch_name = _P(a.save).name
        else:
            leaf = (_us(a.url).path.rsplit("/", 1)[-1] or "").strip()
            arch_name = leaf if (leaf and "." in leaf) else f"{leaf or 'browser'}.html"
        rec = _archive(html.encode(), arch_name, a.url, "proviso:browser")
        from .core.results import Hit as _Hit, Result as _R, Coverage as _C
        return _emit(_Hit(query=a.url, coverage=_C(queried=["browser"], responsive=["browser"]),
                          results=[_R(url=a.url, title=f"{len(html)} bytes retrieved",
                                      source="browser", engines=["browser"],
                                      meta={"archived": rec, "bytes": len(html),
                                            "render_backend": backend})]), a.json,
                     verbose=bool(getattr(a, "verbose", False)))

    if a.cmd == "gate":
        from .core import gates
        if a.gate_cmd == "ui":
            from .core.gateui import serve
            return serve(store, open_browser=not a.no_open, port=a.port)
        if a.gate_cmd == "list":
            rows = gates.list_gates(store, state=a.state, source=a.source)
            if a.out:
                _write_json_out(rows, a.out)
            if a.json:
                print(json.dumps(rows, indent=2, default=str)); return 0
            if not rows:
                print(f"No gates in state={a.state!r}."); return 0
            print(f"{len(rows)} gate(s) (state={a.state}):\n")
            for j in rows:
                p = j["payload"]
                req = f"  (task: {p['requested_by']})" if p.get("requested_by") else ""
                print(f"  {j['token']}  [{j['state']}] [{p.get('gate_type','?')}]  {j['source']}{req}")
                print(f"    {p.get('url','')}")
                if p.get("capture"):
                    print(f"    capture: {', '.join(p['capture'])}")
            return EXIT_AWAITING_HUMAN if a.state == "awaiting_human" else 0
        if a.gate_cmd == "get":
            job = store.get_job(a.token)
            if not job:
                return _emit_cli_error(
                    f"gate get: no gate with token {a.token!r}",
                    exit_code=EXIT_NO_LOCAL_DATA,
                    as_json=a.json,
                    out_path=a.out,
                    extra={"token": a.token},
                )
            if a.out:
                _write_json_out(job, a.out)
            if a.json:
                print(json.dumps(job, indent=2, default=str))
            else:
                p = job.get("payload") or {}
                print(f"gate:   {job['token']} [{job['state']}]  source={job['source']}")
                print(f"url:    {p.get('url', '')}")
                res_obj = job.get("result") or {}
                if res_obj.get("outcome"):
                    print(f"outcome: {res_obj['outcome'].get('outcome')} (cached={res_obj.get('cached')})")
            return 0
        if a.gate_cmd == "cancel":
            older_s = None
            if a.older_than:
                try:
                    older_s = gates.parse_duration(a.older_than)
                except ValueError as e:
                    return _emit_cli_error(
                        f"gate cancel: {e}",
                        exit_code=EXIT_USAGE,
                        as_json=a.json,
                        out_path=a.out,
                    )
            cancelled, err = gates.cancel(store, a.token, older_than_s=older_s,
                                          source=a.source, reason=a.reason)
            if err:
                code = EXIT_USAGE if "specify a gate token" in err else EXIT_INTERNAL_ERROR
                return _emit_cli_error(
                    f"ERROR: {err}",
                    exit_code=code,
                    as_json=a.json,
                    out_path=a.out,
                    extra={"token": a.token} if a.token else None,
                )
            if a.out:
                _write_json_out({"cancelled": cancelled, "count": len(cancelled)}, a.out)
            if a.json:
                print(json.dumps({"cancelled": cancelled, "count": len(cancelled)}, indent=2))
            else:
                if not cancelled:
                    print("No matching open gates to cancel.")
                    return EXIT_NO_LOCAL_DATA
                print(f"Cancelled {len(cancelled)} gate(s): {', '.join(cancelled)}")
            return 0
        if a.gate_cmd == "review":
            verdict = "approve" if a.approve else "reject"
            rev_obj, err = gates.review_safety_gate(store, a.token, verdict=verdict, note=a.note)
            if err:
                return _emit_cli_error(
                    f"gate review: {err}",
                    exit_code=EXIT_NO_LOCAL_DATA if "no gate" in err else EXIT_USAGE,
                    as_json=a.json,
                    out_path=a.out,
                    extra={"token": a.token},
                )
            if a.out:
                _write_json_out(rev_obj, a.out)
            if a.json:
                print(json.dumps(rev_obj, indent=2))
            else:
                print(f"Safety review recorded ({rev_obj['verdict']} -> state={rev_obj['state']}) for {a.token}")
            return 0
        res, err = gates.resume(store, a.token, a.file or [])
        if err:
            return _emit_cli_error(
                f"ERROR: {err}",
                exit_code=EXIT_INTERNAL_ERROR,
                as_json=a.json,
                out_path=a.out,
                extra={"token": a.token},
            )
        return _emit(res, a.json, verbose=bool(getattr(a, "verbose", False)), out_path=a.out)

    if a.cmd == "extract":
        from .core import extract as _x
        from .core.http import fetch as _fetch

        unlimited = bool(a.no_truncate or a.max_chars == 0)
        extract_max_chars = 0 if (unlimited or a.max_chars is None) else a.max_chars
        display_cap: int | None = None if unlimited else (
            a.max_chars if a.max_chars is not None else _x.DEFAULT_EXTRACT_MAX_CHARS
        )
        line_range = None
        if getattr(a, "lines", None):
            try:
                line_range = _x.parse_line_range_spec(a.lines)
            except ValueError as exc:
                return _emit_cli_error(
                    f"extract: {exc}",
                    exit_code=EXIT_USAGE,
                    as_json=a.json,
                    out_path=a.out,
                )

        res = _x.extract_target(
            a.target,
            store=store,
            limiter=limiter,
            grep_patterns=a.grep,
            want_ids=a.ids,
            want_tables=a.tables,
            want_text=a.text,
            max_chars=extract_max_chars,
            use_browser=a.browser,
            allow_ocr=not a.no_ocr,
            ocr_pages=a.ocr_pages,
            archive=a.archive,
            fetch_wait_s=FETCH_WAIT_S,
            min_visible_chars=EXTRACT_MIN_VISIBLE_CHARS,
            http_fetch=_fetch,
            read_pdf_fn=_read_pdf,
            safety_policy=a.safety_policy,
            resume_token=a.resume_token,
            line_range=line_range,
        )
        if res.get("file_not_found"):
            return _emit_cli_error(
                f"extract: file not found: {res['file_not_found']}",
                exit_code=EXIT_NO_LOCAL_DATA,
                as_json=a.json,
                out_path=a.out,
                extra={"target": res["file_not_found"]},
            )
        if res.get("outcome") is not None:
            return _emit(
                res["outcome"],
                a.json,
                verbose=bool(getattr(a, "verbose", False)),
                out_path=a.out,
            )

        payload = res["payload"]
        _pdf_provenance = res["pdf_provenance"]
        _render_backend = res["render_backend"]
        _visible = res["visible"]
        stats = res["stats"]
        if a.json or a.out:
            out_j = _x.build_extract_json_payload(a.target, res, cite=bool(getattr(a, "cite", False)))
            if a.out:
                _write_json_out(out_j, a.out)
        if a.json:
            print(json.dumps(out_j, indent=2, default=str))
        elif getattr(a, "cite", False):
            print(_x.format_extract_citation(a.target, res))
        else:
            print(f"== Extract == {a.target}")
            if _render_backend:
                print(f"rendered: {_render_backend}")
            if _pdf_provenance:
                src = _pdf_provenance["source"]
                if src == "ocr":
                    print(f"source:   OCR ({_pdf_provenance['pages_ocred']} pages) "
                          f"-- NOT verbatim, NOT human-verified")
                else:
                    _via = f", {_pdf_provenance['backend']}" if _pdf_provenance.get("backend") else ""
                    print(f"source:   PDF text layer ({_pdf_provenance.get('chars', 0):,} chars, exact{_via})")
            _delta = (f"{stats['reduction_pct']}% reduction" if not stats.get("expanded")
                      else f"EXPANDED by {stats['extracted_tokens_est'] - stats['raw_tokens_est']:,} tok "
                           f"-- the source was already small")
            print(f"raw ~{stats['raw_tokens_est']:,} tok -> extracted ~{stats['extracted_tokens_est']:,} tok "
                  f"({_delta})\n")
            _mech = payload.get("mechanical_checks") or {}
            if _mech.get("hidden_text_detected"):
                print(
                    f"  !! WARNING: stripped {_mech.get('hidden_span_count', 0)} hidden-text span(s) "
                    f"({_mech.get('hidden_chars', 0)} chars; {', '.join(_mech.get('mechanisms') or [])})"
                )
            for _pw in payload.get("pattern_warnings") or []:
                print(f"proviso: warning: {_pw}", file=sys.stderr)
            if "matches" in payload and not [m for m in payload["matches"]
                                             if m["pattern"] != "__truncated__"]:
                pats = ", ".join(repr(x) for x in (a.grep or []))
                sha = res.get("raw_sha256") or ""
                sha_note = f" (sha256 {sha})" if sha else ""
                print(f"  NO MATCHES for {pats} in {max(1, _visible // _x.CHARS_PER_TOKEN):,} tokens "
                      f"of visible text{sha_note}.\n  This is an absence IN THIS DOCUMENT ONLY -- the "
                      "document was read, the terms are not in it.")
            for m in payload.get("matches", []):
                if m["pattern"] == "__truncated__":
                    print(f"  !! {m['context']}")
                    continue
                _page_tag = ""
                if "page" in m:
                    _span_pages = [s["page"] for s in (m.get("spans") or []) if "page" in s]
                    if _span_pages and min(_span_pages) != max(_span_pages):
                        _page_tag = f" p.{min(_span_pages)}-{max(_span_pages)}"
                    else:
                        _page_tag = f" p.{m['page']}"
                elif not res.get("is_html") and "start_line" in m and "end_line" in m:
                    _page_tag = f" {_x._format_line_range(m['start_line'], m['end_line'])}"
                print(f"  [{m['pattern']}]{_page_tag} ...{m['context']}...")
            if payload.get("identifiers") and (_pdf_provenance or {}).get("ocr"):
                print("  !! identifiers below came from OCR -- verify each against "
                      "the page image before citing")
            for k, v in (payload.get("identifiers") or {}).items():
                print(f"  {k:14} {', '.join(v[:10])}")
            extracted_tables = payload.get("tables") or []
            max_tables = 5
            max_rows = 10
            max_cols = 8
            for i, t in enumerate(extracted_tables[:max_tables], 1):
                print(f"  table {i}: {len(t)} rows")
                for row in t[:max_rows]:
                    cells = [str(c)[:60] for c in row[:max_cols]]
                    col_note = (
                        f" (+{len(row) - max_cols} more cols; use --json)"
                        if len(row) > max_cols
                        else ""
                    )
                    print(f"    {' | '.join(cells)}{col_note}")
                if len(t) > max_rows:
                    print(f"    ... (+{len(t) - max_rows} more rows; use --json)")
            if len(extracted_tables) > max_tables:
                print(f"  ... (+{len(extracted_tables) - max_tables} more tables; use --json)")
            if "text" in payload:
                txt = payload["text"]
                total_chars = int(payload.get("total_chars", len(txt)))
                shown = txt[:display_cap] if (display_cap is not None and len(txt) > display_cap) else txt
                print(shown)
                if total_chars > len(shown):
                    omitted = total_chars - len(shown)
                    out_note = f" Full text was written to {a.out}." if a.out else ""
                    print(f"\n[TRUNCATED for display: {total_chars:,} chars total, "
                          f"{omitted:,} not shown. Use --json, --out, or --max-chars 0 (--no-truncate) "
                          f"for the full text, or --max-chars N to raise this cap.{out_note}]")
            _archived = res.get("archived") or {}
            _sha = res.get("raw_sha256") or _archived.get("sha256") or "-"
            _cap = _archived.get("capture_id") or "-"
            _retrieved = _archived.get("retrieved") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            if _pdf_provenance:
                _text_kind = (
                    "OCR"
                    if (_pdf_provenance.get("source") == "ocr" or _pdf_provenance.get("ocr"))
                    else "text-layer"
                )
            elif res.get("is_html"):
                _text_kind = "HTML"
            else:
                _text_kind = "plain-text"
            print(
                f"\nsource: {a.target}  sha256: {_sha}  capture: {_cap}  "
                f"retrieved: {_retrieved}  text: {_text_kind}"
            )
            _loc = payload.get("locator") or {}
            if _loc.get("range"):
                _lsha = f"  line_sha256: {_loc['line_sha256']}" if _loc.get("line_sha256") else ""
                print(f"locator: {_loc.get('path', a.target)}:{_loc['range']}{_lsha}")
        return EXIT_VERIFIED_ABSENCE if res.get("grep_absence") else EXIT_HIT

    if a.cmd == "recheck":
        from .core import recheck as _rc

        try:
            rep = _rc.recheck_evidence(a.path)
        except FileNotFoundError as exc:
            return _emit_cli_error(
                f"recheck: {exc}",
                exit_code=EXIT_NO_LOCAL_DATA,
                as_json=a.json,
                out_path=a.out,
            )
        except ValueError as exc:
            return _emit_cli_error(
                f"recheck: {exc}",
                exit_code=EXIT_USAGE,
                as_json=a.json,
                out_path=a.out,
            )

        if a.out:
            _write_json_out(rep, a.out)
        if a.json:
            print(json.dumps(rep, indent=2))
        else:
            print(
                f"== Recheck == {rep['outcome']} ({rep['status']}): "
                f"{rep['checked']} checked, {rep['unchanged']} unchanged, "
                f"{rep['drifted']} drifted, {rep['missing']} missing, "
                f"{rep['blocked']} blocked, {rep['skipped']} skipped"
            )
            for item in rep["results"]:
                tag = item["status"]
                if item.get("drift_kind") and item["drift_kind"] != "none":
                    tag = f"{tag}:{item['drift_kind']}"
                loc_info = ""
                if isinstance(item.get("expected_locator"), dict) and item["expected_locator"].get("range"):
                    loc_info = f":{item['expected_locator']['range']}"
                print(f"  [{tag}] {item.get('target', '')}{loc_info} -- {item.get('detail', '')}")

        if rep["drifted"] > 0:
            return EXIT_VERIFIED_ABSENCE
        if rep["missing"] > 0 or rep["blocked"] > 0:
            return EXIT_ACCESS_BLOCKER
        return 0

    if a.cmd == "record":
        from .core.records import (
            AVAILABLE_KEYS_DISPLAY_LIMIT,
            format_field_map,
            format_unmatched,
            select_fields,
        )

        if a.list or not a.record_id:
            if a.limit < 1:
                return _emit_cli_error(
                    "record: --limit must be a positive integer",
                    exit_code=EXIT_USAGE,
                    as_json=a.json,
                    out_path=a.out,
                )
            rows = store.find_records(source=a.source, query=a.query, limit=a.limit)
            total = max(store.count_records(source=a.source, query=a.query), len(rows))
            truncated = len(rows) < total
            if a.out:
                _write_json_out(rows, a.out)
            if a.json:
                if truncated:
                    print(
                        f"{len(rows)} of {total} record(s), newest first "
                        "(narrow with --source/--query, or --limit N)",
                        file=sys.stderr,
                    )
                print(json.dumps(rows, indent=2, default=str)); return 0
            if not rows:
                print("No stored records. They are written as searches run."); return EXIT_NO_LOCAL_DATA
            if truncated:
                print(
                    f"{len(rows)} of {total} record(s), newest first "
                    "(narrow with --source/--query, or --limit N):\n"
                )
            else:
                print(f"{total} record(s):\n")
            for r in rows:
                line = f"  {r['record_id']:44} {r['source']:16} {(r['query'] or '')[:40]:24}"
                if r.get("title"):
                    line += f"  {r['title']}"
                if r.get("url"):
                    line += f"  {r['url']}"
                print(line.rstrip())
            return 0

        rec = store.get_record(a.record_id)
        if not rec:
            return _emit_cli_error(
                f"No record {a.record_id!r}. List with: proviso record --list",
                exit_code=EXIT_NO_LOCAL_DATA,
                as_json=a.json,
                out_path=a.out,
                extra={"record_id": a.record_id},
            )
        payload = rec["payload"]
        field_map: dict[str, str | list[str]] = {}
        unmatched: dict[str, list[str]] = {}
        filtered = False
        if a.fields:
            want = [f.strip() for f in a.fields.split(",") if f.strip()]
            if want:
                filtered = True
                selected, field_map, unmatched = select_fields(payload, want)
                if not selected:
                    avail = sorted(payload.keys()) if isinstance(payload, dict) else []
                    shown_keys = avail[:AVAILABLE_KEYS_DISPLAY_LIMIT]
                    if a.json or a.out:
                        return _emit_cli_error(
                            f"unknown field(s): {format_unmatched(unmatched)}",
                            exit_code=EXIT_USAGE,
                            as_json=a.json,
                            out_path=a.out,
                            extra={
                                "record_id": a.record_id,
                                "unmatched_fields": unmatched,
                                "available_keys": shown_keys,
                                "available_keys_total": len(avail),
                            },
                        )
                    print(f"unknown field(s): {format_unmatched(unmatched)}", file=sys.stderr)
                    suffix = (
                        f", ... (+{len(avail) - AVAILABLE_KEYS_DISPLAY_LIMIT} more)"
                        if len(avail) > AVAILABLE_KEYS_DISPLAY_LIMIT
                        else ""
                    )
                    if shown_keys:
                        print(f"available keys ({len(avail)}): {', '.join(shown_keys)}{suffix}",
                              file=sys.stderr)
                    else:
                        print("available keys (0): (record payload has no keys)", file=sys.stderr)
                    return EXIT_USAGE
                if field_map:
                    print(f"field map: {format_field_map(field_map)}", file=sys.stderr)
                if unmatched:
                    print(f"unknown field(s): {format_unmatched(unmatched)}", file=sys.stderr)
                payload = selected
        if a.json or a.out:
            out = {**rec, "payload": payload}
            if filtered:
                out["field_map"] = field_map
                out["unmatched_fields"] = unmatched
            if a.out:
                _write_json_out(out, a.out)
        if a.json:
            print(json.dumps(out, indent=2, default=str))
        else:
            print(f"== Record == {rec['record_id']}")
            print(f"source: {rec['source']}   query: {rec['query']}\n")
            for k, v in sorted(payload.items()):
                if not filtered and v in (None, "", [], {}):
                    continue
                val_str = repr(v) if v in (None, "", [], {}) else str(v)[:150]
                print(f"  {k:26} {val_str}")
        return 0

    if a.cmd == "limits":
        from .core.limits import HOST_PREFIX, POLICIES, bucket_for_url, effective_policy
        if a.action:
            name = a.source or ""
            if name.startswith(("http://", "https://")):
                name = bucket_for_url(name)
            if name and name not in POLICIES and not name.startswith(HOST_PREFIX):
                from .core.registry import get_spec as _get_spec
                sp = _get_spec(name, include_optional=True)
                if sp is not None and sp.policy_name in POLICIES:
                    name = sp.policy_name
            if name not in POLICIES and not name.startswith(HOST_PREFIX):
                from .core.investigate import _close_matches
                return _emit_cli_error(
                    f"limits {a.action}: unknown source {a.source!r} "
                    f"(known: {', '.join(sorted(POLICIES))}, or a URL)",
                    exit_code=EXIT_USAGE,
                    as_json=a.json,
                    out_path=a.out,
                    did_you_mean=_close_matches(name, sorted(POLICIES)),
                    extra={"source": a.source},
                )
            if a.action == "block":
                from .core.http import retry_after_seconds
                import time as _t
                secs = retry_after_seconds(a.retry_after)
                store.block_until(name, _t.time() + secs, "HTTP 429 (reported by an external tool)")
                if a.out:
                    _write_json_out({"source": name, "blocked_for_s": secs}, a.out)
                print(json.dumps({"source": name, "blocked_for_s": secs}) if a.json
                      else f"{name}: blocked for every process for {secs}s")
                return 0
            ok, retry, why = limiter.reserve(name)
            if ok:
                if a.out:
                    _write_json_out({"source": name, "reserved": True}, a.out)
                print(json.dumps({"source": name, "reserved": True}) if a.json
                      else f"{name}: reserved one call")
                return 0
            import math
            from .core.results import Coverage as _Cv
            return _emit(RateLimited(
                query=f"limits reserve {name}",
                coverage=_Cv(queried=[name], rate_limited=[name]), source=name,
                retry_after_s=math.ceil(retry) if retry else None, detail=why), a.json, out_path=a.out)

        import time as _t
        rows = []
        for name in sorted(POLICIES) + store.active_sources(HOST_PREFIX):
            pol, origin = effective_policy(name)
            st = limiter.status(name)
            used = [f"{u['used']}/{u['max']} per {int(u['window_s'])}s" for u in st["usage"]]
            rows.append({"source": name, "windows": used, "cacheable": pol.cacheable,
                         "index_origin": pol.index_origin, "note": pol.note,
                         **{k: v for k, v in st.items() if k != "source"}})
        if a.json:
            print(json.dumps(rows, indent=2))
        else:
            for r in rows:
                print(f"\n{r['source']}")
                print(f"  usage:     {', '.join(r['windows'])}")
                c = r.get("contention") or {}
                if c.get("calls_last_60s", 0) > 0:
                    print(f"  velocity:  {c['calls_last_10s']} in 10s, {c['calls_last_60s']} in 60s ({c['regime']})")
                if r["session"]:
                    ss = r["session"]
                    print(f"  session:   {ss['used']}/{ss['max']} per {int(ss['window_s'])}s")
                if r["windows_from"] != "built-in":
                    print(f"  OVERRIDE:  windows set by {r['windows_from']}; "
                          "the note below describes the built-in policy")
                if r["blocked_until"]:
                    when = _t.strftime("%Y-%m-%d %H:%M:%S", _t.localtime(r["blocked_until"]))
                    print(f"  blocked:   until {when} ({int(r['blocked_for_s']) + 1}s left) "
                          f"-- {r['blocked_reason']}; shared by every process")
                else:
                    print("  blocked:   no")
                bo = r["backoff"]
                if bo["remaining_s"] > 0:
                    print(f"  backoff:   {bo['consecutive_failures']} consecutive failures "
                          f"({bo['last_reason']}), {int(bo['remaining_s']) + 1}s left")
                elif bo["consecutive_failures"]:
                    print(f"  backoff:   clear ({bo['consecutive_failures']} consecutive "
                          f"failure(s) on record: {bo['last_reason']})")
                else:
                    print("  backoff:   clear")
                print("  next call: " + ("allowed" if r["next_call"] == "allowed"
                                         else f"REFUSED -- {r['next_call']}"))
                print(f"  cacheable: {r['cacheable']}   index: {r['index_origin']}")
                if r["note"]:
                    print(f"  note:      {r['note']}")
        return 0

    if a.cmd == "bulk" and a.bulk_cmd == "warm":
        from .core import bulk as _bulk
        if a.all:
            targets = list(_bulk.ALL_BULK_SOURCES)
        elif a.sources:
            targets = [s.strip().lower() for s in a.sources if s.strip()]
        else:
            targets = list(_bulk.INVESTIGATE_BULK_SOURCES)
        bad = [t for t in targets if t not in _bulk.ALL_BULK_SOURCES]
        if bad:
            return _emit_cli_error(
                f"bulk warm: unknown bulk source(s) {', '.join(bad)} "
                f"(valid: {', '.join(_bulk.ALL_BULK_SOURCES)})",
                exit_code=EXIT_USAGE,
                as_json=a.json,
                out_path=a.out,
            )
        try:
            cycles_tuple = tuple(int(c.strip()) for c in str(a.cycles).split(",") if c.strip()) or (2024,)
        except ValueError:
            return _emit_cli_error(
                f"bulk warm: invalid --cycles {a.cycles!r}; expected comma-separated years (e.g. 2024)",
                exit_code=EXIT_USAGE,
                as_json=a.json,
                out_path=a.out,
            )
        rep = _bulk.warm_bulk_sources(
            targets,
            store=store,
            limiter=limiter,
            refresh=bool(a.refresh),
            cycles=cycles_tuple,
            progress_cb=lambda m: print(f"proviso: {m}", file=sys.stderr),
        )
        if a.json:
            print(json.dumps(rep, indent=2))
        else:
            for sname in targets:
                info = rep["sources"][sname]
                state = "WARM" if info["ok"] else "FAILED"
                print(f"  {sname:<12} {state}  ({info['cache_dir']})")
                if not info["ok"] and info.get("outcome"):
                    det = info["outcome"].get("detail") if isinstance(info["outcome"], dict) else info["outcome"]
                    print(f"    {det}", file=sys.stderr)
        return 0 if rep["all_ok"] else EXIT_ACCESS_BLOCKER

    if a.cmd == "store":
        if a.store_cmd == "prune":
            from .core import gates as _gates
            try:
                calls_age = _gates.parse_duration(a.calls_older_than)
                rec_age = _gates.parse_duration(a.records_older_than) if a.records_older_than else None
            except ValueError as e:
                return _emit_cli_error(
                    f"store prune: {e}",
                    exit_code=EXIT_USAGE,
                    as_json=a.json,
                    out_path=a.out,
                )
            stats = store.prune(
                calls_max_age_s=calls_age,
                records_max_age_s=rec_age,
                vacuum=bool(a.vacuum),
            )
            if a.json:
                print(json.dumps(stats, indent=2))
            else:
                print(
                    f"Pruned store ({store.path}): "
                    f"{stats['expired_cache_deleted']} expired cache, "
                    f"{stats['old_calls_deleted']} old calls, "
                    f"{stats['expired_blocks_deleted']} expired blocks, "
                    f"{stats['old_records_deleted']} old records."
                )
            return 0
        return EXIT_USAGE

    if a.cmd == "hosts":
        from .core.browser import ALLOWED_HOSTS, load_user_hosts
        user = load_user_hosts()
        if a.json:
            print(json.dumps({"shipped": ALLOWED_HOSTS, "user": user}, indent=2))
        else:
            print("== Browser-tier allow-list (public records only) ==\n")
            for host, why in sorted(ALLOWED_HOSTS.items()):
                print(f"  {host:<32} {why}")
            if user:
                print("\n  -- local additions --")
                for host, why in sorted(user.items()):
                    print(f"  {host:<32} {why}")
            else:
                print("\n  No local additions. To add one (public records only --"
                      "\n  never a paywall, an auth boundary, or personal data):"
                      "\n    ~/.proviso/allowed_hosts.json"
                      '\n    {"sos.example.gov": "State SOS -- public business registry"}')
        return 0

    return EXIT_USAGE


def cli() -> int:
    """Console entry point."""
    try:
        return main()
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001
        raw_argv = list(sys.argv[1:])
        head = raw_argv[: raw_argv.index("--")] if "--" in raw_argv else raw_argv
        as_json = "--json" in head
        out_path = _extract_out_from_args(head)
        if as_json or out_path:
            try:
                return _emit_cli_error(
                    f"proviso: internal error: {type(exc).__name__}: {exc}",
                    exit_code=EXIT_INTERNAL_ERROR,
                    as_json=as_json,
                    out_path=out_path,
                )
            except _OutWriteError:
                return EXIT_INTERNAL_ERROR
        print(f"proviso: internal error: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        print("This is a TOOL FAILURE, not a finding about the world.",
              file=sys.stderr)
        return EXIT_INTERNAL_ERROR


if __name__ == "__main__":
    sys.exit(cli())
