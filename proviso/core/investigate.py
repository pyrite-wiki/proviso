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
from dataclasses import replace
import difflib
import inspect
import re
from typing import Any, Callable, Sequence
from urllib.parse import urlsplit

from . import extract as _extract
from .env import RequestCancelled, as_bool as _as_bool, check_cancelled, env_get
from .limits import Limiter
from .registry import all_specs, available_optional_plugins, disabled_optional_plugin, get_spec
from .results import (
    AccessBlocker,
    AwaitingHuman,
    Blocker,
    Coverage,
    Held,
    Hit,
    Outcome,
    RateLimited,
    Result,
    VerifiedAbsence,
)
from .source import ensure_exact_phrase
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
    "courtlistener",
    "fedreg",
)
_DEFAULT_ORDER_INDEX: dict[str, int] = {name: idx for idx, name in enumerate(DEFAULT_SOURCES)}


def default_investigate_sources() -> list[str]:
    """Return default `investigate` sources derived from `SourceSpec.investigate_default`."""
    flagged = [sp.name for sp in all_specs() if getattr(sp, "investigate_default", False)]
    if not flagged:
        return list(DEFAULT_SOURCES)
    return sorted(flagged, key=lambda name: (_DEFAULT_ORDER_INDEX.get(name, len(DEFAULT_SOURCES)), name))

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


_LEGAL_SUFFIXES: frozenset[str] = frozenset({
    "inc",
    "llc",
    "corp",
    "corporation",
    "co",
    "ltd",
    "plc",
    "lp",
    "llp",
})
_DOTTED_INITIALISM_RE = re.compile(r"(?<!\w)(?:[a-z]\.){2,}")
_NON_ALNUM_RE = re.compile(r"[^\w\s]|_")
_CIK_QUERY_RE = re.compile(r"^(?:CIK\s*)?\d{6,10}$", re.I)
_UEI_STRICT_RE = re.compile(r"^(?=[A-Z0-9]{12}$)(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{12}$")


def _normalize_match_tokens(text: str) -> list[str]:
    """Normalise an entity query or result title into comparable word tokens."""
    s = (text or "").casefold()
    if not s:
        return []
    s = _DOTTED_INITIALISM_RE.sub(lambda m: m.group(0).replace(".", ""), s)
    s = _NON_ALNUM_RE.sub(" ", s)
    raw_tokens = s.split()
    if not raw_tokens:
        return []
    stripped = [tok for tok in raw_tokens if tok not in _LEGAL_SUFFIXES]
    return stripped or raw_tokens


def match_quality(query: str, title: str) -> str:
    """Classify how well a result `title` matches `query`: 'exact', 'strong', or 'weak'.

    Normalises both strings (casefold, strip punctuation, drop common legal
    suffixes while preserving 'group', collapse whitespace):
    - 'exact': normalised token sequences are equal;
    - 'strong': every query token appears as a whole word in `title`, contiguously
      and in order;
    - 'weak': anything else.
    """
    q_tokens = _normalize_match_tokens(query)
    t_tokens = _normalize_match_tokens(title)
    if not q_tokens or not t_tokens:
        return "weak"
    if q_tokens == t_tokens:
        return "exact"
    q_len = len(q_tokens)
    if q_len <= len(t_tokens):
        for idx in range(len(t_tokens) - q_len + 1):
            if t_tokens[idx : idx + q_len] == q_tokens:
                return "strong"
    return "weak"


def _is_identifier_query(query: str) -> bool:
    """Return True when `query` itself is a structured identifier (CIK, EIN, UEI, LEI, CVE, GHSA)."""
    q = (query or "").strip()
    if not q:
        return False
    if _EIN_RE.fullmatch(q) or _CIK_QUERY_RE.fullmatch(q):
        return True
    if _CVE_RE.fullmatch(q) or _GHSA_RE.fullmatch(q):
        return True
    q_up = q.upper()
    if _LEI_RE.fullmatch(q_up) and _extract.is_valid_lei(q_up):
        return True
    if q == q_up and _UEI_STRICT_RE.fullmatch(q_up):
        return True
    return False


def _annotate_hit_quality(
    outcomes: dict[str, Outcome],
    query: str,
    *,
    force_exact_sources: set[str] | None = None,
    force_all_exact: bool = False,
) -> None:
    """Annotate every Result in every Hit outcome with `meta['match_quality']` without mutating inputs."""
    exact_srcs = force_exact_sources or set()
    for src, out in list(outcomes.items()):
        if not isinstance(out, Hit):
            continue
        is_exact_src = force_all_exact or (src in exact_srcs)
        annotated: list[Result] = []
        for r in out.results:
            qual = "exact" if is_exact_src else match_quality(query, r.title)
            new_meta = dict(r.meta or {})
            new_meta["match_quality"] = qual
            annotated.append(replace(r, meta=new_meta))
        outcomes[src] = replace(out, results=annotated)


def extract_pivots(
    outcomes: dict[str, Outcome],
    *,
    seed_domain: str | None = None,
    seed_query: str | None = None,
) -> dict[str, list[str]]:
    """Extract deduplicated entity identifiers from exact/strong `Hit` results."""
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

    seed_is_id = bool(seed_query and _is_identifier_query(seed_query))
    for out in outcomes.values():
        if not isinstance(out, Hit):
            continue
        for r in out.results:
            meta = r.meta or {}
            qual = meta.get("match_quality")
            if qual is None and seed_query:
                qual = "exact" if seed_is_id else match_quality(seed_query, r.title)
            if qual is not None and qual not in ("exact", "strong"):
                continue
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
    query: str = "",
) -> dict[str, Outcome]:
    """Run independent source calls concurrently using per-thread Store handles."""
    if not tasks:
        return {}
    check_cancelled()

    def _exception_blocker(name: str, exc: BaseException) -> AccessBlocker:
        return AccessBlocker(
            query=query,
            mechanism=Blocker.SERVER_ERROR,
            coverage=Coverage(queried=[name], errored={name: "exception"}),
            detail=f"{type(exc).__name__}: {exc} -- source failed inside investigate; NOT an absence",
        )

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
            try:
                out = fn(store, limiter)
            except RequestCancelled:
                raise
            except Exception as e:
                out = _exception_blocker(name, e)
            check_cancelled()
            ordered[name] = out
            if on_task_done is not None:
                on_task_done(name, out)
        return ordered

    def _exec(name: str, fn: Callable[[Store, Limiter], Outcome]) -> Outcome:
        check_cancelled()
        try:
            with Store(store.path) as t_store:
                t_limiter = Limiter(t_store)
                t_limiter.wait_for_spacing = limiter.wait_for_spacing
                t_limiter.wait_max_s = limiter.wait_max_s
                return fn(t_store, t_limiter)
        except RequestCancelled:
            raise
        except Exception as e:
            return _exception_blocker(name, e)

    with ThreadPoolExecutor(max_workers=min(max_workers, len(tasks))) as pool:
        futures = {
            pool.submit(contextvars.copy_context().run, _exec, name, fn): name
            for name, fn in tasks
        }
        try:
            for fut in as_completed(futures):
                check_cancelled()
                name = futures[fut]
                try:
                    out = fut.result()
                except RequestCancelled:
                    raise
                except Exception as e:
                    out = _exception_blocker(name, e)
                check_cancelled()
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


def _outcome_dict(o: Outcome, limit: int, verbose: bool) -> dict[str, Any]:
    """Serialize one sweep outcome, trimming Hit rows to `limit` (pivots are already extracted).

    Sources such as lda and sec fetch whole pages regardless of `limit`; without this the
    report carried every fetched row (hundreds of KB). `total_matches` is untouched and a
    `trimmed` marker records how many rows were fetched, matching single-source output.
    """
    d = o.to_dict(verbose=verbose)
    rows = d.get("results")
    cap = max(1, int(limit))
    if isinstance(rows, list) and len(rows) > cap:
        d["results"] = rows[:cap]
        d["trimmed"] = {"shown": cap, "fetched": len(rows)}
    return d


_KEY_ENV_RE = re.compile(r"\b[A-Z][A-Z0-9_]{3,}\b")


def _source_ready_status(src: str, sp: Any, *, cl_token_ok: bool, sec_contact_ok: bool, bulk_status_fn: Any, fmt_duration_fn: Any) -> tuple[bool, str, str]:
    """Return `(is_ready, skip_kind, detail)` for one source inside `run_investigation`.

    `skip_kind` is `""` when ready, `"unconfigured"` for missing credentials/contact,
    or `"cold_bulk"` for un-warmed/stale bulk indexes.
    """
    if src == "courtlistener" and not cl_token_ok:
        return False, "unconfigured", "CourtListener token not configured"
    if src == "sec" and not sec_contact_ok:
        return False, "unconfigured", "SEC contact email not configured (`proviso config set contact-email <email>` or PROVISO_CONTACT_EMAIL)"
    if sp is not None:
        req = (getattr(sp, "requires_key", None) or "").strip()
        if req and "optional" not in req.lower() and src not in ("courtlistener", "sec"):
            env_vars = [tok for tok in _KEY_ENV_RE.findall(req) if "_" in tok]
            if env_vars and not any((env_get(v) or "").strip() for v in env_vars):
                return False, "unconfigured", f"Required key {', '.join(env_vars)} not configured"
        if sp.driver == "bulk":
            st = bulk_status_fn(src)
            if not st["bulk_ready"]:
                return False, "cold_bulk", COLD_BULK_DETAIL
            if st.get("stale"):
                age = f" of {fmt_duration_fn(st['max_age_s'])}" if st.get("max_age_s") else ""
                return False, "cold_bulk", STALE_BULK_DETAIL.format(age=age)
    return True, "", ""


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
    ready_only: bool = False,
    progress_cb: Callable[[int, int, str], None] | None = None,
    verbose: bool = False,
) -> dict[str, Any]:
    """Run a coordinated multi-source sweep and automatic secondary identifier pivots."""
    from .bulk import fmt_duration, inspect_bulk_status
    from .http import sec_contact_configured
    from ..sources import courtlistener as _courtlistener

    with open_store(store) as active_store:
        active_limiter = limiter or Limiter(active_store)

        requested = list(sources) if sources else default_investigate_sources()
        use_exact_entity = _needs_entity_phrase_exact(query)
        cl_token_ok = _courtlistener.token_configured()
        sec_contact_ok = sec_contact_configured()

        active_sources: list[str] = []
        skipped_cold_bulk: list[str] = []
        skipped_unconfigured: list[str] = []
        skipped_ready: list[tuple[str, str]] = []
        # A stale index is skipped like a cold one: the first query against it
        # would trigger an inline refresh (a ~500 MB download for ICIJ) in the
        # middle of the sweep (#48).
        skip_detail: dict[str, str] = {}
        for src in requested:
            sp = get_spec(src)
            if ready_only:
                is_ready, kind, reason = _source_ready_status(
                    src,
                    sp,
                    cl_token_ok=cl_token_ok,
                    sec_contact_ok=sec_contact_ok,
                    bulk_status_fn=inspect_bulk_status,
                    fmt_duration_fn=fmt_duration,
                )
                if not is_ready:
                    if not (include_cold_bulk and kind == "cold_bulk"):
                        skipped_ready.append((src, f"{reason} (skipped by --ready)"))
                        continue
            if src == "courtlistener" and not cl_token_ok:
                skipped_unconfigured.append(src)
                continue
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
                lambda s, l, src=src, src_query=(
                    ensure_exact_phrase(query, True)
                    if (use_exact_entity and src == "fedreg")
                    else query
                ), src_extra=(
                    {"exact": True}
                    if (use_exact_entity and src in _PHRASE_CAPABLE_SOURCES)
                    else None
                ): run_single_source(
                    src, src_query, limit=limit, store=s, limiter=l, use_cache=use_cache, extra=src_extra
                ),
            )
            for src in active_sources
        ]
        clean_domain = _normalize_domain(domain) if domain else ""
        domain_primary_sources: set[str] = set()
        if clean_domain:
            if "crtsh" not in requested:
                domain_primary_sources.add("crtsh")
                primary_tasks.append((
                    "crtsh",
                    lambda s, l: run_single_source(
                        "crtsh", clean_domain, limit=limit, store=s, limiter=l, use_cache=use_cache
                    ),
                ))
            if "wayback" not in requested:
                domain_primary_sources.add("wayback")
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
            query=query,
        )

        _annotate_hit_quality(
            outcomes,
            query,
            force_exact_sources=domain_primary_sources,
            force_all_exact=_is_identifier_query(query),
        )

        pivots = extract_pivots(outcomes, seed_domain=clean_domain or None, seed_query=query)

        from ..sources import crtsh, exclusions, gleif, kev, nonprofit, osv, sec

        specs_by_name = {sp.name: sp for sp in all_specs()}
        pivot_capable: dict[str, list[Any]] = {}
        for sp in specs_by_name.values():
            for p_kind in getattr(sp, "accepts_pivots", ()) or ():
                pivot_capable.setdefault(p_kind, []).append(sp)

        pivot_tasks: list[tuple[str, Callable[[Store, Limiter], Outcome]]] = []
        already_hierarchy_leis: set[str] = set()
        for out in outcomes.values():
            if not isinstance(out, Hit):
                continue
            for res in out.results:
                meta = res.meta or {}
                if meta.get("hierarchy_resolved") and meta.get("lei"):
                    already_hierarchy_leis.add(str(meta["lei"]).strip().upper())
        already_domains = {clean_domain} if "crtsh" in outcomes and clean_domain else set()
        already_osv_ids: set[str] = set()
        if "osv" in outcomes and isinstance(outcomes["osv"], Hit):
            for r in outcomes["osv"].results:
                if (r.meta or {}).get("id"):
                    already_osv_ids.add(str(r.meta["id"]).upper())
        already_kev_cves: set[str] = set()
        if "kev" in outcomes and isinstance(outcomes["kev"], Hit):
            for r in outcomes["kev"].results:
                if (r.meta or {}).get("cve_id"):
                    already_kev_cves.add(str(r.meta["cve_id"]).upper())

        seen_pivot_keys: set[str] = set()

        def _add_pivot(pkey: str, fn: Callable[[Store, Limiter], Outcome]) -> None:
            if pkey not in seen_pivot_keys:
                seen_pivot_keys.add(pkey)
                pivot_tasks.append((pkey, fn))

        if any(sp.name == "nonprofit" for sp in pivot_capable.get("ein", ())):
            for ein in pivots["ein"][:3]:
                _add_pivot(
                    f"nonprofit:ein:{ein}",
                    lambda s, l, ein=ein: nonprofit.by_ein(
                        ein, store=s, limiter=l, use_cache=use_cache
                    ),
                )
        if any(sp.name == "sec" for sp in pivot_capable.get("cik", ())) and not (ready_only and not sec_contact_ok):
            for cik in pivots["cik"][:3]:
                _add_pivot(
                    f"sec:cik:{cik}",
                    lambda s, l, cik=cik: sec.submissions(
                        cik, limit=limit, store=s, limiter=l, use_cache=use_cache
                    ),
                )
        if (
            any(sp.name == "exclusions" for sp in pivot_capable.get("uei", ()))
            and pivots["uei"]
            and (
                (lambda st: st["bulk_ready"] and not st.get("stale"))(inspect_bulk_status("exclusions"))
                or bool((env_get("SAM_API_KEY") or "").strip())
            )
        ):
            for uei in pivots["uei"][:3]:
                if exclusions.is_valid_uei(uei):
                    _add_pivot(
                        f"exclusions:uei:{uei}",
                        lambda s, l, uei=uei: exclusions.by_uei(
                            uei, store=s, limiter=l, use_cache=use_cache
                        ),
                    )
        if any(sp.name == "gleif" for sp in pivot_capable.get("lei", ())):
            for lei in pivots["lei"][:2]:
                if lei not in already_hierarchy_leis:
                    _add_pivot(
                        f"gleif:hierarchy:{lei}",
                        lambda s, l, lei=lei: gleif.hierarchy(
                            lei, store=s, limiter=l, use_cache=use_cache
                        ),
                    )
        if any(sp.name == "crtsh" for sp in pivot_capable.get("domains", ())):
            for dom in pivots["domains"][:2]:
                if dom not in already_domains:
                    _add_pivot(
                        f"crtsh:domain:{dom}",
                        lambda s, l, dom=dom: crtsh.search(
                            dom, limit=limit, store=s, limiter=l, use_cache=use_cache
                        ),
                    )
        if any(sp.name == "osv" for sp in (pivot_capable.get("cve", ()) + pivot_capable.get("ghsa", ()))):
            for adv_id in (pivots["cve"] + pivots["ghsa"])[:3]:
                if adv_id.upper() not in already_osv_ids:
                    _add_pivot(
                        f"osv:id:{adv_id}",
                        lambda s, l, adv_id=adv_id: osv.by_id(
                            adv_id, store=s, limiter=l, use_cache=use_cache
                        ),
                    )
        if any(sp.name == "kev" for sp in pivot_capable.get("cve", ())):
            for cve_id in pivots["cve"][:3]:
                if cve_id.upper() not in already_kev_cves:
                    _add_pivot(
                        f"kev:cve:{cve_id}",
                        lambda s, l, cve_id=cve_id: kev.search(
                            cve_id=cve_id, limit=limit, store=s, limiter=l, use_cache=use_cache
                        ),
                    )
        # Capability-driven pivot dispatch for any custom/plugin SourceSpec declaring accepts_pivots
        _builtin_pivot_names = {"nonprofit", "sec", "exclusions", "gleif", "crtsh", "osv", "kev"}
        for p_kind, cap_specs in pivot_capable.items():
            vals = pivots.get(p_kind) or []
            if not vals:
                continue
            for sp in cap_specs:
                if sp.name in _builtin_pivot_names or sp.run is None:
                    continue
                for val in vals[:2]:
                    _add_pivot(
                        f"{sp.name}:{p_kind}:{val}",
                        lambda s, l, sp=sp, val=val: invoke_source_spec(
                            sp, str(val), limit=limit, store=s, limiter=l, use_cache=use_cache
                        ),
                    )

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
            query=query,
        )

        _annotate_hit_quality(pivot_outcomes, query, force_all_exact=True)

    queried_primary = set(outcomes.keys())
    not_queried: list[dict[str, str]] = []
    seen_nq: set[str] = set()
    for src, reason in skipped_ready:
        if src not in queried_primary and src not in seen_nq:
            not_queried.append({"source": src, "reason": reason})
            seen_nq.add(src)
    for src in skipped_cold_bulk:
        if src not in queried_primary and src not in seen_nq:
            not_queried.append({
                "source": src,
                "reason": skip_detail.get(src, COLD_BULK_DETAIL),
            })
            seen_nq.add(src)
    if not cl_token_ok and "courtlistener" not in queried_primary and "courtlistener" not in seen_nq:
        not_queried.append({
            "source": "courtlistener",
            "reason": "CourtListener token not configured",
        })
        seen_nq.add("courtlistener")
    for sp in all_specs(include_optional=False):
        if sp.name not in queried_primary and sp.name not in seen_nq:
            not_queried.append({
                "source": sp.name,
                "reason": "not in the investigate suite",
            })
            seen_nq.add(sp.name)
    for opt in available_optional_plugins():
        opt_name = str(opt.get("name") or "").strip()
        if not opt_name or opt.get("enabled"):
            continue
        if opt_name not in queried_primary and opt_name not in seen_nq:
            not_queried.append({
                "source": opt_name,
                "reason": "optional pack disabled",
            })
            seen_nq.add(opt_name)

    all_outcomes: dict[str, Outcome] = {**outcomes, **pivot_outcomes}
    hits_by_quality: dict[str, int] = {"exact": 0, "strong": 0, "weak": 0}
    hit_sources: list[str] = []
    weak_only_sources: list[str] = []
    for k, o in all_outcomes.items():
        if not isinstance(o, Hit):
            continue
        has_strong = False
        has_weak = False
        for r in o.results:
            q = (r.meta or {}).get("match_quality")
            if q in hits_by_quality:
                hits_by_quality[q] += 1
            if q in ("exact", "strong"):
                has_strong = True
            elif q == "weak":
                has_weak = True
        if has_strong:
            hit_sources.append(k)
        elif has_weak:
            weak_only_sources.append(k)

    absence_sources = [k for k, o in all_outcomes.items() if isinstance(o, VerifiedAbsence)]
    incomplete_sources: dict[str, dict[str, str]] = {}
    for k, o in all_outcomes.items():
        if not isinstance(o, (AccessBlocker, RateLimited, AwaitingHuman, Held)):
            continue
        detail = getattr(o, "detail", "") or getattr(o, "reason", "") or getattr(o, "instructions", "")
        entry_inc: dict[str, str] = {"type": type(o).__name__, "detail": detail}
        tok = getattr(o, "resume_token", "")
        if tok:
            entry_inc["resume_token"] = str(tok)
        incomplete_sources[k] = entry_inc
    for src in skipped_cold_bulk:
        incomplete_sources[src] = {
            "type": "ColdBulkSkipped",
            "detail": skip_detail.get(src, COLD_BULK_DETAIL),
        }
    for src in skipped_unconfigured:
        incomplete_sources[src] = {
            "type": "NotConfigured",
            "detail": (
                _courtlistener._TOKEN_REQUIRED_DETAIL
                if src == "courtlistener"
                else f"{src} is not configured"
            ),
        }

    only_weak_matches = (not hit_sources) and bool(weak_only_sources)

    summary_outcome, outcome_counts = summarize_investigation_outcome(
        {k: type(o).__name__ for k, o in all_outcomes.items()},
        skipped_cold_bulk=skipped_cold_bulk,
        skipped_unconfigured=skipped_unconfigured,
        weak_only_sources=weak_only_sources,
    )

    report: dict[str, Any] = {
        "outcome": summary_outcome,
        "query": query,
        "outcome_counts": outcome_counts,
    }
    if only_weak_matches:
        report["only_weak_matches"] = True
        report["outcome_note"] = "only weak matches"
    if ready_only:
        report["ready_only"] = True
    report.update({
        "hits_by_quality": hits_by_quality,
        "domain": clean_domain or None,
        "sources_queried": list(outcomes.keys()),
        "skipped_cold_bulk": skipped_cold_bulk,
        "not_queried": not_queried,
        "pivots": pivots,
        "outcomes": {k: _outcome_dict(o, limit, verbose) for k, o in outcomes.items()},
        "pivot_outcomes": {k: _outcome_dict(o, limit, verbose) for k, o in pivot_outcomes.items()},
        "summary": {
            "hit_sources": hit_sources,
            "weak_match_sources": weak_only_sources,
            "verified_absence_sources": absence_sources,
            "incomplete_sources": incomplete_sources,
            "is_complete": not incomplete_sources,
        },
    })
    return report


_OUTCOME_COUNT_ORDER: tuple[str, ...] = (
    "Hit",
    "WeakHit",
    "VerifiedAbsence",
    "AccessBlocker",
    "RateLimited",
    "AwaitingHuman",
    "Held",
    "ColdBulkSkipped",
    "NotConfigured",
)


def summarize_investigation_outcome(
    outcomes_by_source: dict[str, str],
    skipped_cold_bulk: Sequence[str] = (),
    *,
    skipped_unconfigured: Sequence[str] = (),
    weak_only_sources: Sequence[str] = (),
) -> tuple[str, dict[str, int]]:
    """Compute top-level summary outcome and per-outcome counts for an investigation.

    Rules:
    - `Hit` if any source returned an exact/strong Hit (or weak-only Hit — never
      claim VerifiedAbsence when weak matches exist; weak-only sources are
      counted under `WeakHit` rather than `Hit`);
    - otherwise `VerifiedAbsence` only if every queried source returned VerifiedAbsence
      (and nothing was skipped);
    - otherwise `RateLimited` if any source was rate-limited;
    - otherwise `AccessBlocker`.
    """
    weak_set = set(weak_only_sources)
    raw_counts: dict[str, int] = {}
    for src, outcome_name in outcomes_by_source.items():
        if outcome_name == "Hit" and src in weak_set:
            key = "WeakHit"
        else:
            key = outcome_name or "AccessBlocker"
        raw_counts[key] = raw_counts.get(key, 0) + 1
    if skipped_cold_bulk:
        raw_counts["ColdBulkSkipped"] = raw_counts.get("ColdBulkSkipped", 0) + len(skipped_cold_bulk)
    if skipped_unconfigured:
        raw_counts["NotConfigured"] = raw_counts.get("NotConfigured", 0) + len(skipped_unconfigured)

    ordered_counts: dict[str, int] = {
        k: raw_counts[k] for k in _OUTCOME_COUNT_ORDER if k in raw_counts
    }
    for k, v in raw_counts.items():
        if k not in ordered_counts:
            ordered_counts[k] = v

    if raw_counts.get("Hit", 0) > 0 or raw_counts.get("WeakHit", 0) > 0:
        summary_outcome = "Hit"
    elif (
        bool(outcomes_by_source)
        and not skipped_cold_bulk
        and not skipped_unconfigured
        and raw_counts.get("VerifiedAbsence", 0) == len(outcomes_by_source)
    ):
        summary_outcome = "VerifiedAbsence"
    elif raw_counts.get("Held", 0) > 0:
        summary_outcome = "Held"
    elif raw_counts.get("AwaitingHuman", 0) > 0:
        summary_outcome = "AwaitingHuman"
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
    weak_only: list[str] = []
    for bucket in ("outcomes", "pivot_outcomes"):
        for src, out_d in (report.get(bucket) or {}).items():
            if isinstance(out_d, dict) and out_d.get("outcome"):
                out_name = str(out_d["outcome"])
                by_source[src] = out_name
                if out_name == "Hit":
                    rows = out_d.get("results") or []
                    quals = [
                        (r.get("meta") or {}).get("match_quality")
                        for r in rows
                        if isinstance(r, dict)
                    ]
                    if any(q is not None for q in quals):
                        if not any(q in ("exact", "strong") for q in quals) and any(q == "weak" for q in quals):
                            weak_only.append(src)
    inc = (report.get("summary") or {}).get("incomplete_sources") or {}
    unconf = [
        k for k, v in inc.items()
        if isinstance(v, dict) and v.get("type") == "NotConfigured"
    ]
    return summarize_investigation_outcome(
        by_source,
        skipped_cold_bulk=report.get("skipped_cold_bulk") or (),
        skipped_unconfigured=unconf,
        weak_only_sources=weak_only,
    )


def format_investigation_report(report: dict[str, Any]) -> str:
    """Format an investigation dict for human terminal consumption."""
    summary_outcome, _ = ensure_investigation_outcome(report)
    lines = [
        f"== {summary_outcome} ==",
        f"investigate: {report['query']!r}",
        f"sources queried: {', '.join(report['sources_queried'])}",
    ]
    if report.get("only_weak_matches"):
        lines.append("note: only weak matches (no exact or strong hits; not a verified absence)")
    if report.get("skipped_cold_bulk"):
        lines.append(f"skipped cold bulk: {', '.join(report['skipped_cold_bulk'])}")
    summ = report["summary"]
    hbq = report.get("hits_by_quality")
    # Source counts and row counts are different units: one source can return
    # many rows, so label both (#124).
    # Pivot searches (``sec:cik:...``) are follow-ups on discovered identifiers,
    # not extra sources; count them apart so the totals match "sources queried".
    def _split(keys: list[str]) -> tuple[int, int]:
        piv = sum(1 for k in keys if ":" in k)
        return len(keys) - piv, piv

    h_src, h_piv = _split(summ["hit_sources"])
    a_src, a_piv = _split(summ["verified_absence_sources"])
    w_src, w_piv = _split(summ.get("weak_match_sources") or [])
    # Cold bulk skips are listed on their own line above; they were not queried.
    queried_incomplete = [k for k, v in (summ["incomplete_sources"] or {}).items()
                          if not (isinstance(v, dict) and v.get("type") == "ColdBulkSkipped")]
    i_src, i_piv = _split(queried_incomplete)
    src_line = f"sources: {h_src} with hits"
    if w_src:
        src_line += f", {w_src} weak matches only"
    src_line += f", {a_src} verified absent, {i_src} incomplete"
    piv_bits = [f"{n} {label}" for n, label in ((h_piv, "with hits"), (w_piv, "weak matches only"),
                                                 (a_piv, "verified absent"), (i_piv, "incomplete")) if n]
    if piv_bits:
        src_line += f"  |  identifier-pivot searches: {', '.join(piv_bits)}"
    lines.append(src_line)
    if isinstance(hbq, dict) and summ["hit_sources"]:
        lines.append(
            f"result rows by match quality: {hbq.get('exact', 0)} exact, "
            f"{hbq.get('strong', 0)} strong, {hbq.get('weak', 0)} weak"
        )

    non_empty_pivots = {k: v for k, v in (report.get("pivots") or {}).items() if v}
    if non_empty_pivots:
        lines.append("\nDiscovered identifier pivots:")
        for k, vals in non_empty_pivots.items():
            lines.append(f"  {k}: {', '.join(vals[:8])}")

    strong_rows_by_src: list[tuple[str, list[dict[str, Any]]]] = []
    weak_rows_by_src: list[tuple[str, list[dict[str, Any]]]] = []
    candidate_hit_srcs: list[str] = list(summ.get("hit_sources") or [])
    for src in summ.get("weak_match_sources") or []:
        if src not in candidate_hit_srcs:
            candidate_hit_srcs.append(src)
    for bucket in ("outcomes", "pivot_outcomes"):
        for src, out_d in (report.get(bucket) or {}).items():
            if isinstance(out_d, dict) and out_d.get("outcome") == "Hit" and src not in candidate_hit_srcs:
                candidate_hit_srcs.append(src)

    seen_hit_srcs: set[str] = set()
    for src in candidate_hit_srcs:
        if src in seen_hit_srcs:
            continue
        seen_hit_srcs.add(src)
        out_d = (report.get("outcomes") or {}).get(src) or (report.get("pivot_outcomes") or {}).get(src) or {}
        res = out_d.get("results") or []
        strong_items: list[dict[str, Any]] = []
        weak_items: list[dict[str, Any]] = []
        for item in res:
            if not isinstance(item, dict):
                continue
            q = (item.get("meta") or {}).get("match_quality")
            if q == "weak":
                weak_items.append(item)
            else:
                strong_items.append(item)
        if strong_items:
            strong_rows_by_src.append((src, strong_items))
        elif not res and src in (summ.get("hit_sources") or []):
            strong_rows_by_src.append((src, []))
        if weak_items:
            weak_rows_by_src.append((src, weak_items))

    if strong_rows_by_src:
        lines.append("\nHits:")
        for src, res in strong_rows_by_src:
            lines.append(f"  [{src}] {len(res)} result(s)")
            for item in res[:3]:
                lines.append(f"    - {str(item.get('title') or '')[:100]}  ({item.get('url')})")

    if weak_rows_by_src:
        lines.append("\nPossible (weak) matches:")
        for src, res in weak_rows_by_src:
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
            tok_note = f" (resume_token={info['resume_token']})" if info.get("resume_token") else ""
            lines.append(f"  [{src}] {info['type']}: {info['detail']}{tok_note}")

    not_queried = report.get("not_queried") or []
    if not_queried:
        lines.append("\nNot queried:")
        grouped: dict[str, list[str]] = {}
        for entry in not_queried:
            if not isinstance(entry, dict):
                continue
            src_name = str(entry.get("source") or "").strip()
            reason = str(entry.get("reason") or "not queried").strip()
            if src_name:
                grouped.setdefault(reason, []).append(src_name)
        for reason, srcs in grouped.items():
            lines.append(f"  {reason}: {', '.join(srcs)}")

    return "\n".join(lines)


def _compact_coverage(raw_cov: Any) -> dict[str, Any] | None:
    """Build a compact, provenance-preserving coverage dict from a serialized Coverage."""
    if not isinstance(raw_cov, dict) or not raw_cov:
        return None
    queried = list(raw_cov.get("queried") or [])
    responsive = list(raw_cov.get("responsive") or [])
    rate_limited = list(raw_cov.get("rate_limited") or [])
    errored = dict(raw_cov.get("errored") or {})
    indexes = list(raw_cov.get("indexes") or [])
    cache_hits = int(raw_cov.get("cache_hits") or 0)
    cache_age_s = raw_cov.get("cache_age_s")
    elapsed_ms = int(raw_cov.get("elapsed_ms") or 0)
    is_clean = (
        bool(raw_cov["is_clean"])
        if "is_clean" in raw_cov
        else (bool(queried) and not rate_limited and not errored)
    )
    summary = raw_cov.get("summary")
    if not isinstance(summary, str) or not summary:
        summary = Coverage(
            queried=queried,
            responsive=responsive,
            rate_limited=rate_limited,
            errored=errored,
            indexes=indexes,
            cache_hits=cache_hits,
            cache_age_s=cache_age_s,
            elapsed_ms=elapsed_ms,
        ).summary()
    compact_cov: dict[str, Any] = {
        "is_clean": is_clean,
        "summary": summary,
    }
    if cache_hits:
        compact_cov["cache_hits"] = cache_hits
    if cache_age_s is not None:
        compact_cov["cache_age_s"] = cache_age_s
    if rate_limited:
        compact_cov["rate_limited"] = rate_limited
    if errored:
        compact_cov["errored"] = errored
    return compact_cov


def compact_investigation_report(report: dict[str, Any], *, verbose: bool = False) -> dict[str, Any]:
    """Summarize nested investigate outcomes to save agent context tokens while keeping provenance."""
    compact_outcomes: dict[str, Any] = {}
    for bucket in ("outcomes", "pivot_outcomes"):
        for src, out_d in (report.get(bucket) or {}).items():
            entry: dict[str, Any] = {
                "outcome": out_d.get("outcome"),
                "coverage": _compact_coverage(out_d.get("coverage")),
            }
            if out_d.get("asked"):
                entry["asked"] = out_d["asked"]
            if verbose and out_d.get("probes"):
                entry["probes"] = out_d["probes"]
            if out_d.get("total_matches") is not None:
                entry["total_matches"] = out_d["total_matches"]
            if out_d.get("outcome") == "Hit":
                rows = out_d.get("results") or []
                entry["result_count"] = len(rows)
                if out_d.get("trimmed"):
                    entry["trimmed"] = out_d["trimmed"]
                if out_d.get("caveats"):
                    entry["search_caveats"] = out_d["caveats"]
                if out_d.get("not_searched"):
                    entry["not_searched"] = out_d["not_searched"]
                top_rows = []
                for r in rows[:3]:
                    rmeta = r.get("meta") or {}
                    item: dict[str, Any] = {
                        "title": r.get("title"),
                        "url": r.get("url"),
                        "snippet": str(r.get("snippet") or "")[:180],
                    }
                    if rmeta.get("record_id"):
                        item["record_id"] = rmeta["record_id"]
                    if rmeta.get("match_quality"):
                        item["match_quality"] = rmeta["match_quality"]
                    if rmeta.get("entity_caveat"):
                        item["entity_caveat"] = rmeta["entity_caveat"]
                    top_rows.append(item)
                entry["top_results"] = top_rows
            elif out_d.get("outcome") == "VerifiedAbsence":
                entry["not_searched"] = out_d.get("not_searched") or []
                entry["caveats"] = out_d.get("caveats") or []
                if out_d.get("entity_caveat"):
                    entry["entity_caveat"] = out_d["entity_caveat"]
            else:
                for key_field in (
                    "detail",
                    "reason",
                    "mechanism",
                    "source",
                    "retry_after_s",
                    "gate_type",
                    "url",
                    "resume_token",
                    "instructions",
                    "archive_ref",
                    "mechanical_flags",
                    "classifier_trace",
                ):
                    if out_d.get(key_field) not in (None, ""):
                        entry[key_field] = out_d[key_field]
            compact_outcomes[src] = entry
    summary_outcome, outcome_counts = ensure_investigation_outcome(report)
    compact: dict[str, Any] = {
        "outcome": summary_outcome,
        "query": report.get("query"),
        "outcome_counts": outcome_counts,
    }
    if report.get("only_weak_matches"):
        compact["only_weak_matches"] = True
        if report.get("outcome_note"):
            compact["outcome_note"] = report["outcome_note"]
    if report.get("hits_by_quality") is not None:
        compact["hits_by_quality"] = report["hits_by_quality"]
    compact.update({
        "domain": report.get("domain"),
        "sources_queried": report.get("sources_queried"),
        "skipped_cold_bulk": report.get("skipped_cold_bulk") or [],
        "not_queried": report.get("not_queried") or [],
        "pivots": report.get("pivots"),
        "summary": report.get("summary"),
        "results_by_source": compact_outcomes,
    })
    return compact


def _collect_hit_rows_by_source(report: dict[str, Any]) -> tuple[list[tuple[str, list[dict[str, Any]]]], list[tuple[str, list[dict[str, Any]]]]]:
    summ = report.get("summary") or {}
    candidate_hit_srcs: list[str] = list(summ.get("hit_sources") or [])
    for src in summ.get("weak_match_sources") or []:
        if src not in candidate_hit_srcs:
            candidate_hit_srcs.append(src)
    for bucket in ("outcomes", "pivot_outcomes"):
        for src, out_d in (report.get(bucket) or {}).items():
            if isinstance(out_d, dict) and out_d.get("outcome") == "Hit" and src not in candidate_hit_srcs:
                candidate_hit_srcs.append(src)

    strong_rows: list[tuple[str, list[dict[str, Any]]]] = []
    weak_rows: list[tuple[str, list[dict[str, Any]]]] = []
    seen: set[str] = set()
    for src in candidate_hit_srcs:
        if src in seen:
            continue
        seen.add(src)
        out_d = (report.get("outcomes") or {}).get(src) or (report.get("pivot_outcomes") or {}).get(src) or {}
        res = out_d.get("results") or []
        strong_items: list[dict[str, Any]] = []
        weak_items: list[dict[str, Any]] = []
        for item in res:
            if not isinstance(item, dict):
                continue
            q = (item.get("meta") or {}).get("match_quality")
            if q == "weak":
                weak_items.append(item)
            else:
                strong_items.append(item)
        if strong_items:
            strong_rows.append((src, strong_items))
        elif not res and src in (summ.get("hit_sources") or []):
            strong_rows.append((src, []))
        if weak_items:
            weak_rows.append((src, weak_items))
    return strong_rows, weak_rows


def format_investigation_markdown(report: dict[str, Any]) -> str:
    """Render an investigation report as a shareable Markdown evidence brief."""
    summary_outcome, outcome_counts = ensure_investigation_outcome(report)
    summ = report.get("summary") or {}
    lines: list[str] = [
        f"# Proviso Investigation: {report.get('query', '')}",
        "",
        f"- **Outcome:** `{summary_outcome}`",
        f"- **Complete sweep (`is_complete`):** `{bool(summ.get('is_complete'))}`",
        f"- **Sources queried:** {', '.join(f'`{s}`' for s in (report.get('sources_queried') or [])) or '(none)'}",
    ]
    if report.get("domain"):
        lines.append(f"- **Domain:** `{report['domain']}`")
    if outcome_counts:
        counts_txt = ", ".join(f"{k}: {v}" for k, v in outcome_counts.items())
        lines.append(f"- **Outcome counts:** {counts_txt}")
    if report.get("only_weak_matches"):
        lines.append("- **Note:** Only weak matches (no exact/strong hits; not a verified absence).")

    non_empty_pivots = {k: v for k, v in (report.get("pivots") or {}).items() if v}
    if non_empty_pivots:
        lines.extend(["", "## Discovered Identifier Pivots", ""])
        for k, vals in non_empty_pivots.items():
            lines.append(f"- **{k}:** {', '.join(f'`{v}`' for v in vals[:10])}")

    strong_rows, weak_rows = _collect_hit_rows_by_source(report)
    if strong_rows:
        lines.extend(["", "## Hits", ""])
        for src, items in strong_rows:
            out_d = (report.get("outcomes") or {}).get(src) or (report.get("pivot_outcomes") or {}).get(src) or {}
            tot = out_d.get("total_matches")
            tot_txt = f" (total_matches={tot})" if tot is not None else ""
            lines.append(f"### `{src}` — {len(items)} shown{tot_txt}")
            lines.append("")
            for item in items[:10]:
                title = str(item.get("title") or item.get("url") or "Result").strip()
                url = str(item.get("url") or "").strip()
                meta = item.get("meta") or {}
                qual = meta.get("match_quality")
                rid = meta.get("record_id")
                badge = f" [{qual}]" if qual else ""
                rid_txt = f" (`{rid}`)" if rid else ""
                link = f"[{title}]({url})" if url else title
                lines.append(f"- {link}{badge}{rid_txt}")
                snip = " ".join(str(item.get("snippet") or "").split())
                if snip:
                    lines.append(f"  > {snip[:240]}")
            lines.append("")

    if weak_rows:
        lines.extend(["", "## Possible (Weak) Matches", ""])
        for src, items in weak_rows:
            lines.append(f"### `{src}` — {len(items)} weak match(es)")
            lines.append("")
            for item in items[:5]:
                title = str(item.get("title") or item.get("url") or "Result").strip()
                url = str(item.get("url") or "").strip()
                link = f"[{title}]({url})" if url else title
                lines.append(f"- {link}")
            lines.append("")

    abs_srcs = summ.get("verified_absence_sources") or []
    if abs_srcs:
        lines.extend(["## Bounded Verified Absences", ""])
        for src in abs_srcs:
            out_d = (report.get("outcomes") or {}).get(src) or (report.get("pivot_outcomes") or {}).get(src) or {}
            ns = ", ".join(out_d.get("not_searched") or [])
            cav = " ".join(out_d.get("caveats") or [])
            detail_bits = [b for b in (f"not_searched: {ns}" if ns else "", f"caveats: {cav}" if cav else "") if b]
            suffix = f" — {'; '.join(detail_bits)}" if detail_bits else ""
            lines.append(f"- **`{src}`:** 0 matches{suffix}")
        lines.append("")

    inc = summ.get("incomplete_sources") or {}
    if inc:
        lines.extend(["## Incomplete / Blocked Sources (DO NOT Claim Negative)", ""])
        for src, info in inc.items():
            tok = f" (resume_token=`{info['resume_token']}`)" if info.get("resume_token") else ""
            lines.append(f"- **`{src}` ({info.get('type', 'Incomplete')}):** {info.get('detail', '')}{tok}")
        lines.append("")

    not_queried = report.get("not_queried") or []
    if not_queried:
        lines.extend(["## Not Queried", ""])
        for entry in not_queried:
            if isinstance(entry, dict) and entry.get("source"):
                lines.append(f"- **`{entry['source']}`:** {entry.get('reason', 'not queried')}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def format_investigation_html(report: dict[str, Any]) -> str:
    """Render an investigation report as a self-contained HTML brief using gate_page typography."""
    import html as _html
    from .gate_page import CSS as _GATE_CSS, _safe_url

    summary_outcome, outcome_counts = ensure_investigation_outcome(report)
    summ = report.get("summary") or {}
    query = str(report.get("query") or "")
    strong_rows, weak_rows = _collect_hit_rows_by_source(report)

    extra_css = """
.badge{display:inline-block;padding:2px 8px;border:1px solid var(--rule);
       font-family:"IBM Plex Mono",monospace;font-size:11px;letter-spacing:.08em;
       text-transform:uppercase;background:var(--paper);color:var(--ink)}
.badge.ok{border-color:var(--verified);color:var(--verified)}
.badge.warn{border-color:var(--stamp);color:var(--stamp)}
.brief-section{margin:0 0 24px}
.brief-section h2{font-size:22px;margin:0 0 12px;border-bottom:1px solid var(--rule);padding-bottom:6px;font-weight:600}
.brief-card{background:var(--card);border:1px solid var(--rule);border-left:4px solid var(--ink);
            box-shadow:var(--shadow);padding:16px 20px;margin:0 0 14px}
.brief-card.hit{border-left-color:var(--verified)}
.brief-card.warn{border-left-color:var(--stamp)}
.brief-card h3{margin:0 0 8px;font-size:18px;font-weight:600}
.brief-list{margin:8px 0 0;padding-left:20px}
.brief-list li{margin:6px 0}
.snip{color:var(--muted);font-size:14.5px;margin-top:2px}
"""

    parts: list[str] = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>Proviso Investigation — {_html.escape(query)}</title>",
        f"<style>{_GATE_CSS}{extra_css}</style></head><body>",
        "<header>",
        "<p class='kicker'>Proviso Evidence Brief</p>",
        f"<h1>{_html.escape(query)}</h1>",
        "<p class='standfirst'>",
        f"<span class='badge {'ok' if summ.get('is_complete') else 'warn'}'>{_html.escape(summary_outcome)}</span> ",
        f"<span class='mono'>is_complete={str(bool(summ.get('is_complete'))).lower()}</span>",
    ]
    if outcome_counts:
        counts_str = " · ".join(f"{k}: {v}" for k, v in outcome_counts.items())
        parts.append(f" · <span class='mono'>{_html.escape(counts_str)}</span>")
    parts.append("</p></header><main>")

    if report.get("sources_queried"):
        src_badges = " ".join(f"<span class='badge'>{_html.escape(str(s))}</span>" for s in report["sources_queried"])
        parts.append(f"<section class='brief-section'><h2>Sources Queried</h2><p>{src_badges}</p></section>")

    non_empty_pivots = {k: v for k, v in (report.get("pivots") or {}).items() if v}
    if non_empty_pivots:
        parts.append("<section class='brief-section'><h2>Discovered Identifier Pivots</h2><dl class='meta'>")
        for k, vals in non_empty_pivots.items():
            parts.append(
                f"<div><dt>{_html.escape(str(k))}</dt>"
                f"<dd class='mono'>{_html.escape(', '.join(str(v) for v in vals[:10]))}</dd></div>"
            )
        parts.append("</dl></section>")

    if strong_rows:
        parts.append("<section class='brief-section'><h2>Hits</h2>")
        for src, items in strong_rows:
            out_d = (report.get("outcomes") or {}).get(src) or (report.get("pivot_outcomes") or {}).get(src) or {}
            tot = out_d.get("total_matches")
            tot_txt = f" · total_matches={tot}" if tot is not None else ""
            parts.append(f"<article class='brief-card hit'><h3>{_html.escape(src)} <span class='age'>({len(items)} shown{_html.escape(tot_txt)})</span></h3><ul class='brief-list'>")
            for item in items[:10]:
                title = str(item.get("title") or item.get("url") or "Result")
                url = str(item.get("url") or "")
                meta = item.get("meta") or {}
                qual = str(meta.get("match_quality") or "")
                rid = str(meta.get("record_id") or "")
                snip = " ".join(str(item.get("snippet") or "").split())[:240]
                link_html = (
                    f"<a href='{_html.escape(_safe_url(url), quote=True)}'>{_html.escape(title)}</a>"
                    if url else _html.escape(title)
                )
                extra = " ".join(b for b in (
                    f"<span class='badge'>{_html.escape(qual)}</span>" if qual else "",
                    f"<span class='mono'>{_html.escape(rid)}</span>" if rid else "",
                ) if b)
                snip_html = f"<div class='snip'>{_html.escape(snip)}</div>" if snip else ""
                parts.append(f"<li>{link_html} {extra}{snip_html}</li>")
            parts.append("</ul></article>")
        parts.append("</section>")

    if weak_rows:
        parts.append("<section class='brief-section'><h2>Possible (Weak) Matches</h2>")
        for src, items in weak_rows:
            parts.append(f"<article class='brief-card'><h3>{_html.escape(src)} <span class='age'>({len(items)} weak)</span></h3><ul class='brief-list'>")
            for item in items[:5]:
                title = str(item.get("title") or item.get("url") or "Result")
                url = str(item.get("url") or "")
                link_html = (
                    f"<a href='{_html.escape(_safe_url(url), quote=True)}'>{_html.escape(title)}</a>"
                    if url else _html.escape(title)
                )
                parts.append(f"<li>{link_html}</li>")
            parts.append("</ul></article>")
        parts.append("</section>")

    abs_srcs = summ.get("verified_absence_sources") or []
    if abs_srcs:
        parts.append("<section class='brief-section'><h2>Bounded Verified Absences</h2><article class='brief-card hit'><ul class='brief-list'>")
        for src in abs_srcs:
            out_d = (report.get("outcomes") or {}).get(src) or (report.get("pivot_outcomes") or {}).get(src) or {}
            ns = ", ".join(out_d.get("not_searched") or [])
            cav = " ".join(out_d.get("caveats") or [])
            meta_txt = " — ".join(b for b in (f"not_searched: {ns}" if ns else "", f"caveats: {cav}" if cav else "") if b)
            parts.append(f"<li><strong>{_html.escape(src)}</strong>: 0 matches" + (f" <span class='snip'>({_html.escape(meta_txt)})</span>" if meta_txt else "") + "</li>")
        parts.append("</ul></article></section>")

    inc = summ.get("incomplete_sources") or {}
    if inc:
        parts.append("<section class='brief-section'><h2>Incomplete / Blocked Sources (DO NOT Claim Negative)</h2>")
        for src, info in inc.items():
            tok = f" · resume_token={info['resume_token']}" if info.get("resume_token") else ""
            parts.append(
                f"<article class='brief-card warn'><h3>{_html.escape(src)} · {_html.escape(str(info.get('type', 'Incomplete')))}</h3>"
                f"<p class='snip'>{_html.escape(str(info.get('detail', '')) + tok)}</p></article>"
            )
        parts.append("</section>")

    not_queried = report.get("not_queried") or []
    if not_queried:
        parts.append("<section class='brief-section'><h2>Not Queried</h2><ul class='brief-list'>")
        for entry in not_queried:
            if isinstance(entry, dict) and entry.get("source"):
                parts.append(f"<li><strong>{_html.escape(str(entry['source']))}</strong>: {_html.escape(str(entry.get('reason', 'not queried')))}</li>")
        parts.append("</ul></section>")

    parts.append("</main><footer>Generated by <code>proviso investigate --format html</code>.</footer></body></html>")
    return "\n".join(parts)
