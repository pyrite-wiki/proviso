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
import inspect
from pathlib import Path
import re
from typing import Any, Callable, Sequence
from urllib.parse import urlsplit

from . import extract as _extract
from .builtin_specs import SOURCE_OPTIONS
from .env import RequestCancelled, cancel_event_var, check_cancelled
from .limits import Limiter
from .registry import get_spec, include_optional_plugins
from .results import (
    AccessBlocker,
    AwaitingHuman,
    Blocker,
    Coverage,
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
_AWARD_RE = re.compile(_extract.IDENTIFIERS["federal_award"])
_DOCKET_RE = re.compile(_extract.IDENTIFIERS["docket"])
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
    base = {
        "where": ex.get("where"),
        "limit": limit,
        "store": store,
        "limiter": limiter,
        "use_cache": use_cache,
    }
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


def _as_bool(v: Any, default: bool = False) -> bool:
    if v is None:
        return default
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("false", "0", "no", "off", ""):
            return False
        if s in ("true", "1", "yes", "on"):
            return True
    return bool(v)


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
) -> Outcome:
    limiter = limiter or Limiter(store)
    ex = dict(extra or {})
    cap = max(1, int(limit))

    def _unknown_opts_error(allowed_opts: set[str]) -> AccessBlocker | None:
        unknown_opts = sorted(k for k in ex if k not in allowed_opts)
        if not unknown_opts:
            return None
        opts_desc = ", ".join(sorted(allowed_opts)) if allowed_opts else "(none)"
        return AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source_name], errored={source_name: "unknown-options"}),
            mechanism=Blocker.WRONG_ID_TYPE,
            url="",
            detail=(
                f"Unknown option(s) {', '.join(unknown_opts)} for {source_name!r}; "
                f"valid options: {opts_desc}"
            ),
        )

    spec = get_spec(source_name)
    if spec is not None and spec.run is not None:
        allowed_plugin_opts = set(spec.resolved_options())
        if spec.driver in ("socrata", "arcgis"):
            allowed_plugin_opts.add("where")
        bad_plugin = _unknown_opts_error(allowed_plugin_opts)
        if bad_plugin is not None:
            return bad_plugin
        return _invoke_plugin_run(
            spec.run,
            query,
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
            extra=ex,
        )

    name = "web" if source_name == "searxng" else source_name
    _BULK_CACHE_DIRS = {"fec", "sanctions", "fara", "icij", "brokers"}
    if name in SOURCE_OPTIONS:
        allowed_opts = set(SOURCE_OPTIONS[name])
        if name in _BULK_CACHE_DIRS:
            allowed_opts.add("cache_dir")
        bad_builtin = _unknown_opts_error(allowed_opts)
        if bad_builtin is not None:
            return bad_builtin

    def _cache_dir_opt() -> Path | None:
        raw_cd = ex.get("cache_dir")
        return Path(str(raw_cd)).expanduser() if raw_cd not in (None, "") else None

    from ..engines import news_rss, web
    from ..sources import (
        arcgis,
        brokers,
        cfpb,
        courtlistener,
        crossref,
        crtsh,
        docs,
        epa,
        fara,
        fec,
        federal_register,
        gdelt,
        icij,
        kev,
        lda,
        nonprofit,
        openalex,
        openfda,
        oscn,
        propublica_disclosures,
        samgov,
        sanctions,
        sec,
        socrata,
        usaspending,
        wayback,
    )

    def _courtlistener() -> Outcome:
        if ex.get("docket"):
            return courtlistener.docket(
                str(ex["docket"]),
                since=ex.get("since"),
                grep_pattern=_opt(ex, "grep", "docket_grep"),
                store=store,
                limiter=limiter,
                use_cache=use_cache,
            )
        cl_kind = str(_opt(ex, "type", "kind", default="r"))
        return courtlistener.search(
            query, cl_kind, ex.get("court"), store, limiter, use_cache,
            cursor=ex.get("cursor"), exact=_as_bool(ex.get("exact"), False),
        )

    def _usaspending() -> Outcome:
        if ex.get("detail"):
            return usaspending.detail(str(ex["detail"]), store, limiter)
        if ex.get("idv"):
            return usaspending.idv_orders(
                str(ex["idv"]), limit=cap, page=int(ex.get("page") or 1),
                store=store, limiter=limiter, use_cache=use_cache,
            )
        tx_id = _opt(ex, "transactions", "modifications")
        if tx_id:
            return usaspending.transactions(
                str(tx_id), limit=cap, page=int(ex.get("page") or 1),
                store=store, limiter=limiter, use_cache=use_cache,
            )
        if "keywords" in ex:
            by_rec = not bool(ex["keywords"])
        elif "by_recipient" in ex:
            by_rec = bool(ex["by_recipient"])
        else:
            by_rec = True
        date_from = _opt(ex, "date_from", "from")
        date_to = _opt(ex, "date_to", "to")
        agency = ex.get("agency")
        group = str(ex.get("group") or "contracts").strip()
        if group not in usaspending.AWARD_GROUPS:
            return AccessBlocker(
                query=query,
                coverage=Coverage(queried=["usaspending"], errored={"usaspending": "bad-option"}),
                mechanism=Blocker.WRONG_ID_TYPE,
                url="",
                detail=(
                    f"Unknown usaspending group {group!r}; valid: "
                    f"{', '.join(sorted(usaspending.AWARD_GROUPS))}"
                ),
            )
        award_types = (
            None
            if group == "contracts" and usaspending._piid_instrument(query) in usaspending._IDV_INSTRUMENTS
            else usaspending.AWARD_GROUPS[group]
        )
        if ex.get("count"):
            cnt_types = (
                usaspending.ALL_AWARD_TYPES
                if ex.get("all_types")
                else (usaspending.CONTRACT_TYPES if award_types is None else award_types)
            )
            return usaspending.counts(
                query, by_recipient=by_rec, award_types=cnt_types,
                date_from=date_from, date_to=date_to, agency=agency,
                store=store, limiter=limiter, use_cache=use_cache,
            )
        if ex.get("sum") or ex.get("do_sum"):
            return usaspending.dollar_sum(
                query, by_recipient=by_rec, award_types=award_types,
                date_from=date_from, date_to=date_to, agency=agency,
                max_pages=int(ex.get("max_pages") or 10),
                store=store, limiter=limiter, use_cache=use_cache,
            )
        return usaspending.search(
            query, by_recipient=by_rec, award_types=award_types,
            date_from=date_from, date_to=date_to, agency=agency,
            limit=cap, page=int(ex.get("page") or 1),
            store=store, limiter=limiter, use_cache=use_cache,
        )

    def _samgov() -> Outcome:
        if ex.get("attachments"):
            return samgov.attachments(
                str(ex["attachments"]), download=bool(ex.get("download", False)),
                store=store, limiter=limiter, use_cache=use_cache,
            )
        opp_id = _opt(ex, "detail", "opp_id")
        if opp_id:
            return samgov.detail(str(opp_id), store=store, limiter=limiter, use_cache=use_cache)
        return samgov.search(
            query, active_only=bool(ex.get("active_only", False)),
            notice_type=_opt(ex, "notice_type", "type"),
            limit=cap, page=int(ex.get("page") or 1),
            store=store, limiter=limiter, use_cache=use_cache,
        )

    def _fec() -> Outcome:
        raw_cycles = ex.get("cycles")
        if isinstance(raw_cycles, (list, tuple)) and raw_cycles:
            cycle_nums = [int(y) for y in raw_cycles]
            c_from, c_to = min(cycle_nums), max(cycle_nums)
        else:
            c_from, c_to = fec.parse_cycle_range(str(raw_cycles or "2024"))
        if ex.get("committee"):
            return fec.lookup_committee(
                str(ex["committee"]), c_from, c_to, store=store, limiter=limiter,
                cache_dir=_cache_dir_opt(), use_cache=use_cache,
            )
        fc = str(ex.get("from_committee") or "").strip()
        tc = str(ex.get("to_committee") or "").strip()
        if not (fc and tc):
            return AccessBlocker(
                query=query,
                coverage=Coverage(queried=["fec"], errored={"fec": "missing-committee-options"}),
                mechanism=Blocker.WRONG_ID_TYPE,
                url="",
                detail="fec requires options {'committee': ..., 'cycles': ...} or both 'from_committee' and 'to_committee'.",
            )
        return fec.between(
            fc, tc, c_from, c_to, store=store, limiter=limiter,
            cache_dir=_cache_dir_opt(), use_cache=use_cache,
        )

    def _oscn() -> Outcome:
        county = str(ex.get("county") or ex.get("court") or "oklahoma")
        if ex.get("case"):
            return oscn.case(county, str(ex["case"]), store, limiter)
        return oscn.search(
            county, str(ex.get("lname") or query), str(ex.get("fname") or ""),
            int(ex["year"]) if ex.get("year") is not None else None, store, limiter, use_cache,
        )

    def _lda() -> Outcome:
        raw_yr = ex.get("year")
        if isinstance(raw_yr, (list, tuple)):
            yrs = [int(y) for y in raw_yr]
        elif raw_yr is not None and str(raw_yr).strip():
            yrs = [int(raw_yr)]
        else:
            yrs = None
        client = ex.get("client")
        reg = ex.get("registrant")
        if not client and not reg and query:
            client = query
        return lda.search(
            client_name=client,
            registrant_name=reg,
            years=yrs,
            bill=ex.get("bill"),
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )

    def _sanctions() -> Outcome:
        lc = str(_opt(ex, "list_choice", "list", default="all")).strip().lower()
        if lc not in ("all", "ofac", "eu"):
            return AccessBlocker(
                query=query,
                coverage=Coverage(queried=["sanctions"], errored={"sanctions": "bad-option"}),
                mechanism=Blocker.WRONG_ID_TYPE,
                url="",
                detail=f"Unknown sanctions list_choice {lc!r}; expected 'all', 'ofac', or 'eu'",
            )
        lists = ("ofac", "eu") if lc == "all" else (lc,)
        return sanctions.search(
            query,
            lists=lists,
            exact_only=bool(ex.get("exact", False)),
            threshold=float(ex.get("threshold") or 0.85),
            refresh=bool(ex.get("refresh", False)),
            store=store,
            limiter=limiter,
            cache_dir=_cache_dir_opt(),
            use_cache=use_cache,
        )

    dispatch: dict[str, Callable[[], Outcome]] = {
        "news": lambda: news_rss.search(query, store, limiter, use_cache),
        "web": lambda: web.search(
            query,
            ex.get("categories", "general"),
            int(ex.get("page") or 1),
            ex.get("base"),
            store,
            limiter,
            use_cache,
            provider=ex.get("provider", "auto"),
            limit=cap,
            freshness=ex.get("freshness"),
            goggles=([_opt(ex, "goggles", "goggle")]
                     if isinstance(_opt(ex, "goggles", "goggle"), str)
                     else _opt(ex, "goggles", "goggle")),
            allow_goggle_files=allow_goggle_files,
        ),
        "oscn": _oscn,
        "courtlistener": _courtlistener,
        "propublica": lambda: propublica_disclosures.search(query, store, limiter, use_cache),
        "usaspending": _usaspending,
        "crossref": lambda: crossref.search(query, int(_opt(ex, "rows", default=cap)), store, limiter, use_cache),
        "fedreg": lambda: federal_register.search(
            query,
            doc_type=_opt(ex, "doc_type", "type"),
            agency=ex.get("agency"),
            date_from=_opt(ex, "date_from", "from"),
            date_to=_opt(ex, "date_to", "to"),
            per_page=int(_opt(ex, "per_page", default=cap)),
            page=int(ex.get("page") or 1),
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        ),
        "docs": lambda: docs.search(
            query, ex.get("site", "claude-code"), int(ex.get("fetch_top") or 0),
            store, limiter, use_cache,
        ),
        "lda": _lda,
        "fec": _fec,
        "samgov": _samgov,
        "nonprofit": lambda: (
            nonprofit.by_ein(
                str(ex["ein"]),
                year=(int(ex["year"]) if ex.get("year") not in (None, "") else None),
                store=store,
                limiter=limiter,
                use_cache=use_cache,
            )
            if ex.get("ein")
            else nonprofit.search(
                query, state=ex.get("state"), page=int(ex.get("page") or 1),
                store=store, limiter=limiter, use_cache=use_cache,
            )
        ),
        "sec": lambda: (
            sec.submissions(
                str(_opt(ex, "company", "cik")), forms=ex.get("forms"),
                limit=cap, store=store, limiter=limiter, use_cache=use_cache,
            )
            if _opt(ex, "company", "cik")
            else sec.fulltext(
                str(_opt(ex, "fulltext") or query),
                forms=ex.get("forms"),
                date_from=_opt(ex, "date_from", "from"),
                date_to=_opt(ex, "date_to", "to"),
                entity=ex.get("entity"),
                exact=_as_bool(ex.get("exact"), False),
                page=int(ex.get("page") or 1),
                limit=cap,
                store=store,
                limiter=limiter,
                use_cache=use_cache,
            )
        ),
        "sanctions": _sanctions,
        "fara": lambda: fara.search(
            query,
            principal=ex.get("principal"),
            registrant=ex.get("registrant"),
            country=ex.get("country"),
            reg_number=ex.get("reg_number"),
            active_only=bool(ex.get("active_only", False)),
            refresh=bool(ex.get("refresh", False)),
            limit=cap,
            store=store,
            limiter=limiter,
            cache_dir=_cache_dir_opt(),
            use_cache=use_cache,
        ),
        "wayback": lambda: wayback.search(
            query,
            match_type=str(ex.get("match_type") or "exact"),
            date_from=_opt(ex, "date_from", "from"),
            date_to=_opt(ex, "date_to", "to"),
            status_code=ex.get("status_code"),
            collapse_digest=bool(ex.get("collapse_digest", False)),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        ),
        "openalex": lambda: openalex.search(
            query,
            author=ex.get("author"),
            institution=ex.get("institution"),
            funder=ex.get("funder"),
            doi=ex.get("doi"),
            year=str(ex["year"]) if ex.get("year") is not None else None,
            retracted_only=bool(ex.get("retracted_only", False)),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        ),
        "kev": lambda: kev.search(
            query,
            vendor=ex.get("vendor"),
            product=ex.get("product"),
            cve_id=_opt(ex, "cve_id", "cve"),
            ransomware_only=bool(ex.get("ransomware_only", False)),
            nvd=bool(ex.get("nvd", False)),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        ),
        "crtsh": lambda: crtsh.search(
            query,
            active_only=bool(ex.get("active_only", False)),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        ),
        "epa": lambda: epa.search(
            query,
            state=ex.get("state"),
            zip_code=_opt(ex, "zip_code", "zip"),
            violators_only=bool(ex.get("violators_only", False)),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        ),
        "openfda": lambda: openfda.search(
            query,
            endpoint=str(ex.get("endpoint") or "recall"),
            firm=ex.get("firm"),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        ),
        "cfpb": lambda: cfpb.search(
            query,
            company=ex.get("company"),
            product=ex.get("product"),
            state=ex.get("state"),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        ),
        "icij": lambda: icij.search(
            query,
            node_type=str(_opt(ex, "node_type", "type", default="all")),
            jurisdiction=ex.get("jurisdiction"),
            dataset=ex.get("dataset"),
            refresh=bool(ex.get("refresh", False)),
            limit=cap,
            store=store,
            limiter=limiter,
            cache_dir=_cache_dir_opt(),
            use_cache=use_cache,
        ),
        "brokers": lambda: brokers.search(
            query,
            state=str(ex.get("state") or "all"),
            exact_only=bool(ex.get("exact", False)),
            refresh=bool(ex.get("refresh", False)),
            limit=cap,
            store=store,
            limiter=limiter,
            cache_dir=_cache_dir_opt(),
            use_cache=use_cache,
        ),
        "gdelt": lambda: gdelt.search(
            query,
            domain=ex.get("domain"),
            country=ex.get("country"),
            language=ex.get("language"),
            timespan=ex.get("timespan"),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        ),
        "socrata": lambda: socrata.query(
            str(ex.get("domain") or ""),
            str(ex.get("dataset") or ex.get("dataset_id") or ""),
            query,
            where=ex.get("where"),
            select=ex.get("select"),
            order=ex.get("order"),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        ),
        "arcgis": lambda: arcgis.query(
            str(ex.get("layer_url") or ""),
            query,
            field=ex.get("field"),
            where=ex.get("where"),
            out_fields=str(ex.get("out_fields") or "*"),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        ),
    }
    fn = dispatch.get(name)
    if fn is None:
        return AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source_name], errored={source_name: "unknown-source"}),
            mechanism=Blocker.WRONG_ID_TYPE,
            url="",
            detail=f"Source {source_name!r} is not registered or requires explicit target flags.",
        )
    return fn()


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
) -> dict[str, list[str]]:
    """Extract deduplicated entity identifiers from completed `Hit` results."""
    pivots: dict[str, list[str]] = {
        "cik": [],
        "ein": [],
        "uei": [],
        "award_ids": [],
        "fara_reg_numbers": [],
        "dockets": [],
        "domains": [],
    }
    if seed_domain:
        dom = _normalize_domain(seed_domain)
        if dom:
            _add_unique(pivots["domains"], dom)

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

    parent_cancel = cancel_event_var.get()

    def _exec(fn: Callable[[Store, Limiter], Outcome]) -> Outcome:
        tok = cancel_event_var.set(parent_cancel)
        try:
            check_cancelled()
            with Store(store.path) as t_store:
                t_limiter = Limiter(t_store)
                t_limiter.wait_for_spacing = limiter.wait_for_spacing
                t_limiter.wait_max_s = limiter.wait_max_s
                return fn(t_store, t_limiter)
        finally:
            cancel_event_var.reset(tok)

    with ThreadPoolExecutor(max_workers=min(max_workers, len(tasks))) as pool:
        futures = {pool.submit(_exec, fn): name for name, fn in tasks}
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
    from .bulk import inspect_bulk_status

    with open_store(store) as active_store:
        active_limiter = limiter or Limiter(active_store)

        requested = list(sources) if sources else list(DEFAULT_SOURCES)
        use_exact_entity = _needs_entity_phrase_exact(query)

        active_sources: list[str] = []
        skipped_cold_bulk: list[str] = []
        for src in requested:
            sp = get_spec(src)
            if (
                not include_cold_bulk
                and sp is not None
                and sp.driver == "bulk"
                and not inspect_bulk_status(src)["bulk_ready"]
            ):
                skipped_cold_bulk.append(src)
            else:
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

        pivots = extract_pivots(outcomes, seed_domain=clean_domain or None)

        from ..sources import crtsh, nonprofit, sec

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
        already_domains = {clean_domain} if "crtsh" in outcomes and clean_domain else set()
        for dom in pivots["domains"][:2]:
            if dom not in already_domains:
                pivot_tasks.append((
                    f"crtsh:domain:{dom}",
                    lambda s, l, dom=dom: crtsh.search(
                        dom, limit=limit, store=s, limiter=l, use_cache=use_cache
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
        k: {"type": type(o).__name__, "detail": getattr(o, "detail", "")}
        for k, o in all_outcomes.items()
        if isinstance(o, (AccessBlocker, RateLimited, AwaitingHuman))
    }
    for src in skipped_cold_bulk:
        incomplete_sources[src] = {
            "type": "ColdBulkSkipped",
            "detail": COLD_BULK_DETAIL,
        }

    return {
        "query": query,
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


def format_investigation_report(report: dict[str, Any]) -> str:
    """Format an investigation dict for human terminal consumption."""
    lines = [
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
