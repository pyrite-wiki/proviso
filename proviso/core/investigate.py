"""Cross-source identifier pivoting and unified dispatch (`proviso investigate`).

Runs a target query across a curated set of primary sources (plus any requested
manifest plugins), extracts structured identifiers discovered in `Hit.results`
(`CIK`, `EIN`, `UEI`, `award_id`/`piid`, `reg_number`, `docket_number`, and
domains), executes secondary deep-dive pivot queries against authoritative
record endpoints (`nonprofit.by_ein`, `sec.submissions`, `crtsh.search`), and
returns a provenance-preserving investigation report separating hits, bounded
verified absences, and incomplete/blocked sources.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import contextvars
import difflib
import inspect
import re
from typing import Any, Callable, Sequence
from urllib.parse import urlsplit

from . import extract as _extract
from .env import RequestCancelled, as_bool as _as_bool, check_cancelled, env_get
from .limits import Limiter
from .registry import all_specs, disabled_optional_plugin, get_spec
from .results import (
    AccessBlocker,
    AwaitingHuman,
    Blocker,
    Coverage,
    Held,
    Hit,
    Outcome,
    RateLimited,
    VerifiedAbsence,
)
from .store import Store, open_store

DEFAULT_SOURCES: tuple[str, ...] = (
    "usaspending",
    "samgov",
    "sec",
    "gleif",
    "nonprofit",
    "lda",
    "fara",
    "sanctions",
    "icij",
    "epa",
    "cfpb",
)

_EIN_RE = re.compile(_extract.IDENTIFIERS["ein"])
_CIK_URL_RE = re.compile(r"(?:CIK=|/edgar/browse/\?CIK=)(\d{4,10})", re.I)
_UEI_RE = re.compile(_extract.IDENTIFIERS["uei"])
_LEI_RE = re.compile(_extract.IDENTIFIERS["lei"])
_AWARD_RE = re.compile(_extract.IDENTIFIERS["federal_award"])
_DOCKET_RE = re.compile(_extract.IDENTIFIERS["docket"])
_CVE_RE = re.compile(_extract.IDENTIFIERS["cve"], re.I)
_GHSA_RE = re.compile(_extract.IDENTIFIERS["ghsa"], re.I)
_DOMAIN_SUFFIX_GOV = (".gov", ".mil", "sec.gov", "courtlistener.com", "usaspending.gov",
                      "sam.gov", "propublica.org", "efile.fara.gov", "icij.org")


def run_single_source(
    source_name: str,
    query: str,
    *,
    limit: int = 5,
    store: Store | None = None,
    limiter: Limiter | None = None,
    use_cache: bool = True,
    extra: dict[str, Any] | None = None,
    allow_goggle_files: bool = True,
) -> Outcome:
    """Invoke any registered built-in source or plugin by name and return an Outcome."""
    with open_store(store) as active_store:
        return _run_single_source_with_store(
            source_name,
            query,
            limit=limit,
            store=active_store,
            limiter=limiter,
            use_cache=use_cache,
            extra=extra,
            allow_goggle_files=allow_goggle_files,
        )


def _invoke_plugin_run(
    run_fn: Callable,
    query: str,
    *,
    limit: int,
    store: Store,
    limiter: Limiter,
    use_cache: bool,
    extra: dict[str, Any] | None = None,
    allow_goggle_files: bool = True,
    transport: Any = None,
) -> Outcome:
    """Invoke a plugin `spec.run(...)` forwarding accepted `Arg` options cleanly."""
    ex = dict(extra or {})
    try:
        sig = inspect.signature(run_fn)
    except (TypeError, ValueError):
        return run_fn(query, where=ex.get("where"), limit=limit, store=store, limiter=limiter, use_cache=use_cache)

    params = sig.parameters
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    kwargs: dict[str, Any] = {}
    base: dict[str, Any] = {
        "limit": limit,
        "store": store,
        "limiter": limiter,
        "use_cache": use_cache,
    }
    if "where" in ex or "where" in params:
        base["where"] = ex.get("where")
    if "allow_goggle_files" in params or has_var_kw:
        base["allow_goggle_files"] = allow_goggle_files
    if transport is not None and ("transport" in params or has_var_kw):
        base["transport"] = transport
    for k, v in base.items():
        if k in params or has_var_kw:
            kwargs[k] = v
    for k, v in ex.items():
        if k in base or v is None:
            continue
        if k in params or has_var_kw:
            kwargs[k] = v
    return run_fn(query, **kwargs)


def _opt(ex: dict[str, Any], primary: str, *aliases: str, default: Any = None) -> Any:
    """Return the first non-None option value across `primary` and `aliases`."""
    for key in (primary, *aliases):
        if key in ex and ex[key] is not None:
            return ex[key]
    return default


def _close_matches(
    word: str,
    candidates: Sequence[str],
    *,
    n: int = 3,
    cutoff: float = 0.6,
) -> list[str]:
    """Return closest canonical candidate spellings for a mistyped name or value."""
    target = (word or "").strip().lower()
    if not target:
        return []
    lower_to_canon: dict[str, str] = {}
    for cand in candidates:
        lower_to_canon.setdefault(str(cand).lower(), str(cand))
    hits = difflib.get_close_matches(target, list(lower_to_canon), n=n, cutoff=cutoff)
    if not hits and "-" in target:
        hits = difflib.get_close_matches(
            target.replace("-", "_"), list(lower_to_canon), n=n, cutoff=cutoff
        )
    return [lower_to_canon[h] for h in hits]


def _unknown_opts_error(
    source_name: str,
    query: str,
    ex: dict[str, Any],
    allowed_opts: set[str],
) -> AccessBlocker | None:
    unknown_opts = sorted(k for k in ex if k not in allowed_opts)
    if not unknown_opts:
        return None
    sorted_allowed = sorted(allowed_opts)
    opts_desc = ", ".join(sorted_allowed) if sorted_allowed else "(none)"
    suggestions: list[str] = []
    for opt in unknown_opts:
        for match in _close_matches(opt, sorted_allowed):
            if match not in suggestions:
                suggestions.append(match)
    detail = (
        f"Unknown option(s) {', '.join(unknown_opts)} for {source_name!r}; "
        f"valid options: {opts_desc}"
    )
    if suggestions:
        detail += f". Did you mean: {', '.join(suggestions)}?"
    return AccessBlocker(
        query=query,
        coverage=Coverage(queried=[source_name], errored={source_name: "unknown-options"}),
        mechanism=Blocker.USAGE_ERROR,
        url="",
        detail=detail,
    )


def _coerce_spec_options(
    spec: Any,
    query: str,
    ex: dict[str, Any],
    *,
    label: str,
) -> tuple[dict[str, Any], AccessBlocker | None]:
    """Fold declared aliases to canonical `dest_name()` and coerce typed options."""
    canonical = dict(ex)
    alias_to_dest: dict[str, str] = {}
    arg_by_dest: dict[str, Any] = {}

    for arg in getattr(spec, "args", ()) or ():
        dname = arg.dest_name()
        if not dname:
            continue
        arg_by_dest[dname] = arg
        for al in getattr(arg, "aliases", ()) or ():
            if al and al != dname:
                alias_to_dest[al] = dname

    for al, dname in alias_to_dest.items():
        if al in canonical:
            val = canonical.pop(al)
            if dname not in canonical or canonical[dname] is None:
                canonical[dname] = val

    for key, val in list(canonical.items()):
        if val is None:
            continue
        arg = arg_by_dest.get(key)
        if arg is None:
            continue
        if getattr(arg, "action", None) == "store_true" or getattr(arg, "type", None) is bool:
            canonical[key] = _as_bool(val, False)
            continue
        expected_type = getattr(arg, "type", None)
        if expected_type is not None:
            if getattr(arg, "action", None) == "append" and isinstance(val, (list, tuple)):
                try:
                    canonical[key] = [expected_type(item) for item in val]
                except (ValueError, TypeError) as exc:
                    return {}, AccessBlocker(
                        query=query,
                        coverage=Coverage(queried=[label], errored={label: "bad-option"}),
                        mechanism=Blocker.USAGE_ERROR,
                        url="",
                        detail=f"Invalid option value for {key!r} on {label!r}: {exc}",
                    )
            else:
                try:
                    canonical[key] = expected_type(val)
                except (ValueError, TypeError) as exc:
                    return {}, AccessBlocker(
                        query=query,
                        coverage=Coverage(queried=[label], errored={label: "bad-option"}),
                        mechanism=Blocker.USAGE_ERROR,
                        url="",
                        detail=f"Invalid option value for {key!r} on {label!r}: {exc}",
                    )
        choices = getattr(arg, "choices", None)
        if choices:
            sval = str(canonical[key])
            if sval not in choices and sval.lower() not in choices:
                suggestions = _close_matches(sval, list(choices))
                detail = f"Unknown {label} {key} {canonical[key]!r}; valid: {', '.join(choices)}"
                if suggestions:
                    detail += f". Did you mean: {', '.join(suggestions)}?"
                return {}, AccessBlocker(
                    query=query,
                    coverage=Coverage(queried=[label], errored={label: "bad-option"}),
                    mechanism=Blocker.USAGE_ERROR,
                    url="",
                    detail=detail,
                )
    return canonical, None


def invoke_source_spec(
    spec: Any,
    query: str,
    *,
    limit: int = 25,
    store: Store,
    limiter: Limiter | None = None,
    use_cache: bool = True,
    extra: dict[str, Any] | None = None,
    allow_goggle_files: bool = True,
    transport: Any = None,
    label: str | None = None,
) -> Outcome:
    """Validate options against `spec` and invoke `spec.run(...)`."""
    limiter = limiter or Limiter(store)
    ex = dict(extra or {})
    cap = max(1, int(limit))
    err_label = label or spec.name

    allowed = (
        spec.allowed_option_keys()
        if hasattr(spec, "allowed_option_keys")
        else set(spec.resolved_options())
    )
    bad = _unknown_opts_error(err_label, query, ex, allowed)
    if bad is not None:
        return bad

    canonical, coerce_err = _coerce_spec_options(spec, query, ex, label=err_label)
    if coerce_err is not None:
        return coerce_err

    return _invoke_plugin_run(
        spec.run,
        query,
        limit=cap,
        store=store,
        limiter=limiter,
        use_cache=use_cache,
        extra=canonical,
        allow_goggle_files=allow_goggle_files,
        transport=transport,
    )


def _run_single_source_with_store(
    source_name: str,
    query: str,
    *,
    limit: int = 5,
    store: Store,
    limiter: Limiter | None = None,
    use_cache: bool = True,
    extra: dict[str, Any] | None = None,
    allow_goggle_files: bool = True,
    transport: Any = None,
) -> Outcome:
    limiter = limiter or Limiter(store)
    cap = max(1, int(limit))
    lookup_name = "web" if source_name == "searxng" else source_name
    spec = get_spec(source_name) or get_spec(lookup_name)
    if spec is not None and spec.run is not None:
        return invoke_source_spec(
            spec,
            query,
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
            extra=extra,
            allow_goggle_files=allow_goggle_files,
            transport=transport,
            label=source_name,
        )
    disabled = disabled_optional_plugin(source_name)
    if disabled is not None:
        pack = disabled["pack"]
        return AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source_name], errored={source_name: "pack-disabled"}),
            mechanism=Blocker.USAGE_ERROR,
            url="",
            detail=(
                f"Source {source_name!r} belongs to the optional {pack!r} pack, which is currently disabled. "
                f"Enable it via `proviso plugin enable {pack}`, MCP "
                f"`proviso_pack_manage(pack={pack!r}, enable=True)`, or set "
                f"PROVISO_ENABLED_PACKS={pack}."
            ),
        )
    all_source_names = [sp.name for sp in all_specs(include_optional=True)]
    suggestions = _close_matches(source_name, all_source_names)
    detail = f"Source {source_name!r} is not registered or requires explicit target flags."
    if suggestions:
        detail += f" Did you mean: {', '.join(suggestions)}?"
        disabled_notes: list[str] = []
        for s_name in suggestions:
            d_info = disabled_optional_plugin(s_name)
            if d_info is not None:
                d_pack = d_info["pack"]
                disabled_notes.append(
                    f"{s_name!r} belongs to the disabled optional {d_pack!r} pack "
                    f"(enable via `proviso plugin enable {d_pack}`, MCP "
                    f"`proviso_pack_manage(pack={d_pack!r}, enable=True)`, or "
                    f"PROVISO_ENABLED_PACKS={d_pack})"
                )
        if disabled_notes:
            detail += " Note: " + "; ".join(disabled_notes) + "."
    return AccessBlocker(
        query=query,
        coverage=Coverage(queried=[source_name], errored={source_name: "unknown-source"}),
        mechanism=Blocker.USAGE_ERROR,
        url="",
        detail=detail,
    )


def _add_unique(bucket: list[str], value: Any) -> None:
    if value is None:
        return
    s = str(value).strip()
    if s and s not in bucket:
        bucket.append(s)


def _normalize_domain(raw: str) -> str:
    s = (raw or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        s = (urlsplit(s).hostname or "").lower()
    s = s.lstrip("*.").split("/", 1)[0].split(":", 1)[0]
    if "." not in s or any(s.endswith(g) for g in _DOMAIN_SUFFIX_GOV):
        return ""
    return s


def extract_pivots(
    outcomes: dict[str, Outcome],
    *,
    seed_domain: str | None = None,
    seed_query: str | None = None,
) -> dict[str, list[str]]:
    """Extract deduplicated entity identifiers from completed `Hit` results."""
    pivots: dict[str, list[str]] = {
        "cik": [],
        "ein": [],
        "uei": [],
        "lei": [],
        "award_ids": [],
        "fara_reg_numbers": [],
        "dockets": [],
        "domains": [],
        "cve": [],
        "ghsa": [],
    }
    if seed_domain:
        dom = _normalize_domain(seed_domain)
        if dom:
            _add_unique(pivots["domains"], dom)
    if seed_query:
        for m in _CVE_RE.finditer(seed_query):
            _add_unique(pivots["cve"], m.group(0).upper())
        for m in _GHSA_RE.finditer(seed_query):
            _add_unique(pivots["ghsa"], "GHSA-" + m.group(0)[5:].lower())

    for out in outcomes.values():
        if not isinstance(out, Hit):
            continue
        for r in out.results:
            meta = r.meta or {}
            # CIK
            if meta.get("cik"):
                _add_unique(pivots["cik"], str(meta["cik"]).zfill(10) if str(meta["cik"]).isdigit() else meta["cik"])
            for c_item in meta.get("ciks") or []:
                s = str(c_item).strip()
                if s:
                    _add_unique(pivots["cik"], s.zfill(10) if s.isdigit() else s)
            # EIN
            if meta.get("ein"):
                _add_unique(pivots["ein"], str(meta["ein"]).strip())
            # UEI
            for ukey in ("uei", "recipient_uei"):
                if meta.get(ukey):
                    _add_unique(pivots["uei"], str(meta[ukey]).upper())
            # LEI (ISO 17442 verified)
            if meta.get("lei"):
                lei_cand = str(meta["lei"]).strip().upper()
                if _extract.is_valid_lei(lei_cand):
                    _add_unique(pivots["lei"], lei_cand)
            # Awards / PIIDs
            for akey in ("award_id", "piid"):
                if meta.get(akey):
                    _add_unique(pivots["award_ids"], meta[akey])
            # FARA registration number
            if meta.get("reg_number") and r.source == "fara":
                _add_unique(pivots["fara_reg_numbers"], meta["reg_number"])
            # Dockets
            if meta.get("docket_number"):
                _add_unique(pivots["dockets"], meta["docket_number"])
            # Domains from websites or SANs
            for dkey in ("website", "domain"):
                if meta.get(dkey):
                    dom = _normalize_domain(str(meta[dkey]))
                    if dom:
                        _add_unique(pivots["domains"], dom)

            blob = f"{r.url} {r.snippet}"
            for m in _CIK_URL_RE.finditer(blob):
                _add_unique(pivots["cik"], m.group(1).zfill(10))
            for m in _EIN_RE.finditer(blob):
                _add_unique(pivots["ein"], m.group(0))
            for m in _AWARD_RE.finditer(blob):
                _add_unique(pivots["award_ids"], m.group(0))
            for m in _UEI_RE.finditer(blob):
                tok = m.group(0)
                if (
                    not _AWARD_RE.fullmatch(tok)
                    and not re.fullmatch(r"\d{2}[A-Z]{2,6}\d{2}[A-Z]\d{3,8}[A-Z]?", tok)
                    and tok not in pivots["award_ids"]
                ):
                    _add_unique(pivots["uei"], tok)
            for m in _DOCKET_RE.finditer(blob):
                _add_unique(pivots["dockets"], m.group(0))
            for m in _LEI_RE.finditer(blob):
                lei_tok = m.group(0).upper()
                if _extract.is_valid_lei(lei_tok):
                    _add_unique(pivots["lei"], lei_tok)
            if meta.get("cve_id"):
                _add_unique(pivots["cve"], str(meta["cve_id"]).strip().upper())
            for c_tok in meta.get("cves") or []:
                _add_unique(pivots["cve"], str(c_tok).strip().upper())
            for a_tok in meta.get("aliases") or []:
                sa = str(a_tok).strip()
                if _CVE_RE.fullmatch(sa):
                    _add_unique(pivots["cve"], sa.upper())
                elif _GHSA_RE.fullmatch(sa):
                    _add_unique(pivots["ghsa"], "GHSA-" + sa[5:].lower())
            if meta.get("id"):
                sid = str(meta["id"]).strip()
                if _CVE_RE.fullmatch(sid):
                    _add_unique(pivots["cve"], sid.upper())
                elif _GHSA_RE.fullmatch(sid):
                    _add_unique(pivots["ghsa"], "GHSA-" + sid[5:].lower())
            for m in _CVE_RE.finditer(blob):
                _add_unique(pivots["cve"], m.group(0).upper())
            for m in _GHSA_RE.finditer(blob):
                _add_unique(pivots["ghsa"], "GHSA-" + m.group(0)[5:].lower())

    return pivots


def _run_batch(
    tasks: list[tuple[str, Callable[[Store, Limiter], Outcome]]],
    *,
    store: Store,
    limiter: Limiter,
    max_workers: int,
    on_task_done: Callable[[str, Outcome], None] | None = None,
) -> dict[str, Outcome]:
    """Run independent source calls concurrently using per-thread Store handles."""
    if not tasks:
        return {}
    check_cancelled()
    can_parallel = (
        max_workers > 1
        and len(tasks) > 1
        and str(store.path) != ":memory:"
        and type(limiter) is Limiter
    )
    ordered: dict[str, Outcome] = {}
    if not can_parallel:
        for name, fn in tasks:
            check_cancelled()
            out = fn(store, limiter)
            check_cancelled()
            ordered[name] = out
            if on_task_done is not None:
                on_task_done(name, out)
        return ordered

    def _exec(fn: Callable[[Store, Limiter], Outcome]) -> Outcome:
        check_cancelled()
        with Store(store.path) as t_store:
            t_limiter = Limiter(t_store)
            t_limiter.wait_for_spacing = limiter.wait_for_spacing
            t_limiter.wait_max_s = limiter.wait_max_s
            return fn(t_store, t_limiter)

    with ThreadPoolExecutor(max_workers=min(max_workers, len(tasks))) as pool:
        futures = {pool.submit(contextvars.copy_context().run, _exec, fn): name for name, fn in tasks}
        try:
            for fut in as_completed(futures):
                check_cancelled()
                out = fut.result()
                check_cancelled()
                name = futures[fut]
                ordered[name] = out
                if on_task_done is not None:
                    on_task_done(name, out)
        except RequestCancelled:
            for f in futures:
                f.cancel()
            raise
    return {name: ordered[name] for name, _ in tasks}


_PHRASE_CAPABLE_SOURCES: frozenset[str] = frozenset({"sec", "courtlistener"})
_BOOL_QUERY_RE = re.compile(r"\b(?:AND|OR|NOT)\b")
COLD_BULK_DETAIL = (
    "local bulk index not yet warmed; run `proviso bulk warm` "
    "or pass --include-cold-bulk"
)
STALE_BULK_DETAIL = (
    "local bulk index is stale (older than its max age{age}); querying it would first "
    "re-download it inline. Run `proviso bulk warm` to refresh it, "
    "or pass --include-cold-bulk"
)


def _needs_entity_phrase_exact(query: str) -> bool:
    q = (query or "").strip()
    if len(q.split()) < 2:
        return False
    if q.startswith('"') or '"' in q or _BOOL_QUERY_RE.search(q):
        return False
    return True


def run_investigation(
    query: str,
    *,
    sources: Sequence[str] | None = None,
    domain: str | None = None,
    limit: int = 5,
    store: Store | None = None,
    limiter: Limiter | None = None,
    use_cache: bool = True,
    max_workers: int = 4,
    include_cold_bulk: bool = False,
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> dict[str, Any]:
    """Run a coordinated multi-source sweep and automatic secondary identifier pivots."""
    from .bulk import fmt_duration, inspect_bulk_status

    with open_store(store) as active_store:
        active_limiter = limiter or Limiter(active_store)

        requested = list(sources) if sources else list(DEFAULT_SOURCES)
        use_exact_entity = _needs_entity_phrase_exact(query)

        active_sources: list[str] = []
        skipped_cold_bulk: list[str] = []
        # A stale index is skipped like a cold one: the first query against it
        # would trigger an inline refresh (a ~500 MB download for ICIJ) in the
        # middle of the sweep (#48).
        skip_detail: dict[str, str] = {}
        for src in requested:
            sp = get_spec(src)
            if not include_cold_bulk and sp is not None and sp.driver == "bulk":
                st = inspect_bulk_status(src)
                if not st["bulk_ready"]:
                    skipped_cold_bulk.append(src)
                    skip_detail[src] = COLD_BULK_DETAIL
                    continue
                if st.get("stale"):
                    skipped_cold_bulk.append(src)
                    age = f" of {fmt_duration(st['max_age_s'])}" if st.get("max_age_s") else ""
                    skip_detail[src] = STALE_BULK_DETAIL.format(age=age)
                    continue
            active_sources.append(src)

        primary_tasks: list[tuple[str, Callable[[Store, Limiter], Outcome]]] = [
            (
                src,
                lambda s, l, src=src, src_extra=({"exact": True} if (use_exact_entity and src in _PHRASE_CAPABLE_SOURCES) else None): run_single_source(
                    src, query, limit=limit, store=s, limiter=l, use_cache=use_cache, extra=src_extra
                ),
            )
            for src in active_sources
        ]
        clean_domain = _normalize_domain(domain) if domain else ""
        if clean_domain:
            if "crtsh" not in requested:
                primary_tasks.append((
                    "crtsh",
                    lambda s, l: run_single_source(
                        "crtsh", clean_domain, limit=limit, store=s, limiter=l, use_cache=use_cache
                    ),
                ))
            if "wayback" not in requested:
                primary_tasks.append((
                    "wayback",
                    lambda s, l: run_single_source(
                        "wayback", f"https://{clean_domain}/", limit=limit, store=s, limiter=l, use_cache=use_cache
                    ),
                ))

        completed_tasks = 0

        def _on_primary(name: str, _out: Outcome) -> None:
            nonlocal completed_tasks
            completed_tasks += 1
            if progress_cb is not None:
                progress_cb(completed_tasks, len(primary_tasks), f"Completed {name}")

        outcomes = _run_batch(
            primary_tasks,
            store=active_store,
            limiter=active_limiter,
            max_workers=max_workers,
            on_task_done=_on_primary if progress_cb is not None else None,
        )

        pivots = extract_pivots(outcomes, seed_domain=clean_domain or None, seed_query=query)

        from ..sources import crtsh, exclusions, gleif, kev, nonprofit, osv, sec

        pivot_tasks: list[tuple[str, Callable[[Store, Limiter], Outcome]]] = []
        for ein in pivots["ein"][:3]:
            pivot_tasks.append((
                f"nonprofit:ein:{ein}",
                lambda s, l, ein=ein: nonprofit.by_ein(
                    ein, store=s, limiter=l, use_cache=use_cache
                ),
            ))
        for cik in pivots["cik"][:3]:
            pivot_tasks.append((
                f"sec:cik:{cik}",
                lambda s, l, cik=cik: sec.submissions(
                    cik, limit=limit, store=s, limiter=l, use_cache=use_cache
                ),
            ))
        if pivots["uei"] and (
            (lambda st: st["bulk_ready"] and not st.get("stale"))(inspect_bulk_status("exclusions"))
            or bool((env_get("SAM_API_KEY") or "").strip())
        ):
            for uei in pivots["uei"][:3]:
                if exclusions.is_valid_uei(uei):
                    pivot_tasks.append((
                        f"exclusions:uei:{uei}",
                        lambda s, l, uei=uei: exclusions.by_uei(
                            uei, store=s, limiter=l, use_cache=use_cache
                        ),
                    ))
        already_hierarchy_leis: set[str] = set()
        for out in outcomes.values():
            if not isinstance(out, Hit):
                continue
            for res in out.results:
                meta = res.meta or {}
                if meta.get("hierarchy_resolved") and meta.get("lei"):
                    already_hierarchy_leis.add(str(meta["lei"]).strip().upper())
        for lei in pivots["lei"][:2]:
            if lei not in already_hierarchy_leis:
                pivot_tasks.append((
                    f"gleif:hierarchy:{lei}",
                    lambda s, l, lei=lei: gleif.hierarchy(
                        lei, store=s, limiter=l, use_cache=use_cache
                    ),
                ))
        already_domains = {clean_domain} if "crtsh" in outcomes and clean_domain else set()
        for dom in pivots["domains"][:2]:
            if dom not in already_domains:
                pivot_tasks.append((
                    f"crtsh:domain:{dom}",
                    lambda s, l, dom=dom: crtsh.search(
                        dom, limit=limit, store=s, limiter=l, use_cache=use_cache
                    ),
                ))
        already_osv_ids: set[str] = set()
        if "osv" in outcomes and isinstance(outcomes["osv"], Hit):
            for r in outcomes["osv"].results:
                if (r.meta or {}).get("id"):
                    already_osv_ids.add(str(r.meta["id"]).upper())
        for adv_id in (pivots["cve"] + pivots["ghsa"])[:3]:
            if adv_id.upper() not in already_osv_ids:
                pivot_tasks.append((
                    f"osv:id:{adv_id}",
                    lambda s, l, adv_id=adv_id: osv.by_id(
                        adv_id, store=s, limiter=l, use_cache=use_cache
                    ),
                ))
        already_kev_cves: set[str] = set()
        if "kev" in outcomes and isinstance(outcomes["kev"], Hit):
            for r in outcomes["kev"].results:
                if (r.meta or {}).get("cve_id"):
                    already_kev_cves.add(str(r.meta["cve_id"]).upper())
        for cve_id in pivots["cve"][:3]:
            if cve_id.upper() not in already_kev_cves:
                pivot_tasks.append((
                    f"kev:cve:{cve_id}",
                    lambda s, l, cve_id=cve_id: kev.search(
                        cve_id=cve_id, limit=limit, store=s, limiter=l, use_cache=use_cache
                    ),
                ))

        total_all = len(primary_tasks) + len(pivot_tasks)

        def _on_pivot(name: str, _out: Outcome) -> None:
            nonlocal completed_tasks
            completed_tasks += 1
            if progress_cb is not None:
                progress_cb(completed_tasks, total_all, f"Completed {name}")

        pivot_outcomes = _run_batch(
            pivot_tasks,
            store=active_store,
            limiter=active_limiter,
            max_workers=max_workers,
            on_task_done=_on_pivot if progress_cb is not None else None,
        )

    all_outcomes: dict[str, Outcome] = {**outcomes, **pivot_outcomes}
    hit_sources = [k for k, o in all_outcomes.items() if isinstance(o, Hit)]
    absence_sources = [k for k, o in all_outcomes.items() if isinstance(o, VerifiedAbsence)]
    incomplete_sources: dict[str, dict[str, str]] = {
        k: {"type": type(o).__name__, "detail": getattr(o, "detail", "") or getattr(o, "reason", "")}
        for k, o in all_outcomes.items()
        if isinstance(o, (AccessBlocker, RateLimited, AwaitingHuman, Held))
    }
    for src in skipped_cold_bulk:
        incomplete_sources[src] = {
            "type": "ColdBulkSkipped",
            "detail": skip_detail.get(src, COLD_BULK_DETAIL),
        }

    summary_outcome, outcome_counts = summarize_investigation_outcome(
        {k: type(o).__name__ for k, o in all_outcomes.items()},
        skipped_cold_bulk=skipped_cold_bulk,
    )

    return {
        "outcome": summary_outcome,
        "query": query,
        "outcome_counts": outcome_counts,
        "domain": clean_domain or None,
        "sources_queried": list(outcomes.keys()),
        "skipped_cold_bulk": skipped_cold_bulk,
        "pivots": pivots,
        "outcomes": {k: o.to_dict() for k, o in outcomes.items()},
        "pivot_outcomes": {k: o.to_dict() for k, o in pivot_outcomes.items()},
        "summary": {
            "hit_sources": hit_sources,
            "verified_absence_sources": absence_sources,
            "incomplete_sources": incomplete_sources,
            "is_complete": not incomplete_sources,
        },
    }


_OUTCOME_COUNT_ORDER: tuple[str, ...] = (
    "Hit",
    "VerifiedAbsence",
    "AccessBlocker",
    "RateLimited",
    "AwaitingHuman",
    "Held",
    "ColdBulkSkipped",
)


def summarize_investigation_outcome(
    outcomes_by_source: dict[str, str],
    skipped_cold_bulk: Sequence[str] = (),
) -> tuple[str, dict[str, int]]:
    """Compute top-level summary outcome and per-outcome counts for an investigation.

    Rules:
    - `Hit` if any source returned a Hit;
    - otherwise `VerifiedAbsence` only if every queried source returned VerifiedAbsence
      (and nothing was skipped);
    - otherwise `RateLimited` if any source was rate-limited;
    - otherwise `AccessBlocker`.
    """
    raw_counts: dict[str, int] = {}
    for outcome_name in outcomes_by_source.values():
        key = outcome_name or "AccessBlocker"
        raw_counts[key] = raw_counts.get(key, 0) + 1
    if skipped_cold_bulk:
        raw_counts["ColdBulkSkipped"] = raw_counts.get("ColdBulkSkipped", 0) + len(skipped_cold_bulk)

    ordered_counts: dict[str, int] = {
        k: raw_counts[k] for k in _OUTCOME_COUNT_ORDER if k in raw_counts
    }
    for k, v in raw_counts.items():
        if k not in ordered_counts:
            ordered_counts[k] = v

    if raw_counts.get("Hit", 0) > 0:
        summary_outcome = "Hit"
    elif (
        bool(outcomes_by_source)
        and not skipped_cold_bulk
        and raw_counts.get("VerifiedAbsence", 0) == len(outcomes_by_source)
    ):
        summary_outcome = "VerifiedAbsence"
    elif raw_counts.get("RateLimited", 0) > 0:
        summary_outcome = "RateLimited"
    else:
        summary_outcome = "AccessBlocker"
    return summary_outcome, ordered_counts


def ensure_investigation_outcome(report: dict[str, Any]) -> tuple[str, dict[str, int]]:
    """Return `(outcome, outcome_counts)` from `report`, deriving them if absent."""
    existing_outcome = report.get("outcome")
    existing_counts = report.get("outcome_counts")
    if isinstance(existing_outcome, str) and existing_outcome and isinstance(existing_counts, dict):
        return existing_outcome, existing_counts
    by_source: dict[str, str] = {}
    for bucket in ("outcomes", "pivot_outcomes"):
        for src, out_d in (report.get(bucket) or {}).items():
            if isinstance(out_d, dict) and out_d.get("outcome"):
                by_source[src] = str(out_d["outcome"])
    return summarize_investigation_outcome(
        by_source,
        skipped_cold_bulk=report.get("skipped_cold_bulk") or (),
    )


def format_investigation_report(report: dict[str, Any]) -> str:
    """Format an investigation dict for human terminal consumption."""
    summary_outcome, _ = ensure_investigation_outcome(report)
    lines = [
        f"== {summary_outcome} ==",
        f"== Investigate == {report['query']!r}",
        f"sources queried: {', '.join(report['sources_queried'])}",
    ]
    if report.get("skipped_cold_bulk"):
        lines.append(f"skipped cold bulk: {', '.join(report['skipped_cold_bulk'])}")
    summ = report["summary"]
    lines.append(
        f"hits: {len(summ['hit_sources'])}  |  verified absences: {len(summ['verified_absence_sources'])}  |  incomplete: {len(summ['incomplete_sources'])}"
    )

    non_empty_pivots = {k: v for k, v in (report.get("pivots") or {}).items() if v}
    if non_empty_pivots:
        lines.append("\nDiscovered identifier pivots:")
        for k, vals in non_empty_pivots.items():
            lines.append(f"  {k}: {', '.join(vals[:8])}")

    if summ["hit_sources"]:
        lines.append("\nHits:")
        for src in summ["hit_sources"]:
            out_d = report["outcomes"].get(src) or report["pivot_outcomes"].get(src) or {}
            res = out_d.get("results") or []
            lines.append(f"  [{src}] {len(res)} result(s)")
            for item in res[:3]:
                lines.append(f"    - {str(item.get('title') or '')[:100]}  ({item.get('url')})")

    if summ["verified_absence_sources"]:
        lines.append("\nBounded verified absences:")
        for src in summ["verified_absence_sources"]:
            note = " (leaks only — does not rule out non-leaked offshore entities)" if src == "icij" else ""
            lines.append(f"  [{src}] 0 matches{note}")

    if summ["incomplete_sources"]:
        lines.append("\nIncomplete / blocked sources (DO NOT claim negative):")
        for src, info in summ["incomplete_sources"].items():
            lines.append(f"  [{src}] {info['type']}: {info['detail']}")

    return "\n".join(lines)
