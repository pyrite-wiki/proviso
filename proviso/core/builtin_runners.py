"""Built-in source runner adapters connecting ``SourceSpec.run`` to source/engine modules.

Each ``_run_<name>`` adapter exposes a single uniform entry point used by CLI
subcommands, ``proviso.core.investigate``, MCP tools, and conformance probes.
Source modules are imported lazily inside each adapter to avoid circular imports
with ``proviso.core.registry`` at import time.
"""
from __future__ import annotations

import contextlib
from pathlib import Path
from typing import Any

from .env import as_bool as _as_bool, warn_once
from .http import using_placeholder_sec_ua
from .results import AccessBlocker, Blocker, Coverage, Outcome


def _cache_dir_opt(raw_cd: Any) -> Path | None:
    return Path(str(raw_cd)).expanduser() if raw_cd not in (None, "") else None


@contextlib.contextmanager
def _transport_ctx(transport: Any):
    if transport is None:
        yield
    else:
        from .http import use_transport

        with use_transport(transport):
            yield


def _run_news(
    query: str = "",
    *,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..engines import news_rss

    with _transport_ctx(transport):
        return news_rss.search(query, store, limiter, use_cache)


def _run_web(
    query: str = "",
    *,
    provider: str = "auto",
    categories: str = "general",
    page: int = 1,
    base: str | None = None,
    freshness: str | None = None,
    goggles: Any = None,
    goggle: Any = None,
    allow_goggle_files: bool = True,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..engines import web

    raw_goggles = goggles if goggles is not None else goggle
    goggles_arg = [raw_goggles] if isinstance(raw_goggles, str) else raw_goggles
    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return web.search(
            query,
            categories or "general",
            int(page or 1),
            base,
            store,
            limiter,
            use_cache,
            provider=provider or "auto",
            limit=cap,
            freshness=freshness,
            goggles=goggles_arg,
            allow_goggle_files=allow_goggle_files,
        )


def _run_oscn(
    query: str = "",
    *,
    county: str | None = None,
    lname: str | None = None,
    fname: str | None = None,
    year: int | None = None,
    case: str | None = None,
    list_counties: bool = False,
    limit: int | None = None,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import oscn

    active_county = str(county or "oklahoma")
    yr = int(year) if year not in (None, "") else None
    with _transport_ctx(transport):
        if case:
            return oscn.case(active_county, str(case), store, limiter)
        return oscn.search(
            active_county,
            str(lname if lname not in (None, "") else query),
            str(fname or ""),
            yr,
            store,
            limiter,
            use_cache,
        )


def _run_courtlistener(
    query: str = "",
    *,
    type: str = "r",
    court: str | None = None,
    docket: str | None = None,
    since: str | None = None,
    docket_grep: str | None = None,
    exact: bool = False,
    cursor: str | None = None,
    offset: int = 0,
    format: str = "rich",
    limit: int | None = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import courtlistener

    with _transport_ctx(transport):
        if docket:
            return courtlistener.docket(
                str(docket),
                since=since,
                grep_pattern=docket_grep,
                store=store,
                limiter=limiter,
                use_cache=use_cache,
            )
        return courtlistener.search(
            query,
            str(type or "r"),
            court,
            store,
            limiter,
            use_cache,
            cursor=cursor,
            exact=_as_bool(exact, False),
            limit=int(limit) if limit is not None else None,
            offset=int(offset) if offset is not None else 0,
        )


def _run_propublica(
    query: str = "",
    *,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import propublica_disclosures

    with _transport_ctx(transport):
        return propublica_disclosures.search(query, store, limiter, use_cache)


def _run_usaspending(
    query: str = "",
    *,
    detail: str | None = None,
    idv: str | None = None,
    transactions: str | None = None,
    agency: str | None = None,
    do_sum: bool = False,
    max_pages: int = 10,
    count: bool = False,
    keywords: bool | None = None,
    by_recipient: bool | None = None,
    all_types: bool = False,
    group: str = "contracts",
    date_from: str | None = None,
    date_to: str | None = None,
    page: int = 1,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import usaspending

    cap = max(1, int(limit or 25))
    pg = max(1, int(page or 1))
    with _transport_ctx(transport):
        if detail:
            return usaspending.detail(str(detail), store, limiter)
        if idv:
            return usaspending.idv_orders(
                str(idv), limit=cap, page=pg, store=store, limiter=limiter, use_cache=use_cache,
            )
        if transactions:
            return usaspending.transactions(
                str(transactions), limit=cap, page=pg, store=store, limiter=limiter, use_cache=use_cache,
            )
        if keywords is not None:
            by_rec = not _as_bool(keywords, False)
        elif by_recipient is not None:
            by_rec = _as_bool(by_recipient, True)
        else:
            by_rec = True

        grp = str(group or "contracts").strip()
        if grp not in usaspending.AWARD_GROUPS:
            return AccessBlocker(
                query=query,
                coverage=Coverage(queried=["usaspending"], errored={"usaspending": "bad-option"}),
                mechanism=Blocker.WRONG_ID_TYPE,
                url="",
                detail=(
                    f"Unknown usaspending group {grp!r}; valid: "
                    f"{', '.join(sorted(usaspending.AWARD_GROUPS))}"
                ),
            )
        award_types = (
            None
            if grp == "contracts" and usaspending._piid_instrument(query) in usaspending._IDV_INSTRUMENTS
            else usaspending.AWARD_GROUPS[grp]
        )
        if _as_bool(count, False):
            cnt_types = (
                usaspending.ALL_AWARD_TYPES
                if _as_bool(all_types, False)
                else (usaspending.CONTRACT_TYPES if award_types is None else award_types)
            )
            return usaspending.counts(
                query,
                by_recipient=by_rec,
                award_types=cnt_types,
                date_from=date_from,
                date_to=date_to,
                agency=agency,
                store=store,
                limiter=limiter,
                use_cache=use_cache,
            )
        if _as_bool(do_sum, False):
            return usaspending.dollar_sum(
                query,
                by_recipient=by_rec,
                award_types=award_types,
                date_from=date_from,
                date_to=date_to,
                agency=agency,
                max_pages=max(1, int(max_pages or 10)),
                store=store,
                limiter=limiter,
                use_cache=use_cache,
            )
        return usaspending.search(
            query,
            by_recipient=by_rec,
            award_types=award_types,
            date_from=date_from,
            date_to=date_to,
            agency=agency,
            limit=cap,
            page=pg,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_crossref(
    query: str = "",
    *,
    rows: int | None = None,
    limit: int | None = None,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import crossref

    n = max(1, int(rows)) if rows is not None else max(1, int(limit or 10))
    with _transport_ctx(transport):
        return crossref.search(query, n, store, limiter, use_cache)


def _run_fedreg(
    query: str = "",
    *,
    doc_type: str | None = None,
    agency: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    per_page: int | None = None,
    page: int = 1,
    limit: int | None = None,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import federal_register

    pp = max(1, int(per_page)) if per_page is not None else max(1, int(limit or 20))
    with _transport_ctx(transport):
        return federal_register.search(
            query,
            doc_type=doc_type,
            agency=agency,
            date_from=date_from,
            date_to=date_to,
            per_page=pp,
            page=int(page or 1),
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_lda(
    query: str = "",
    *,
    client: str | None = None,
    registrant: str | None = None,
    year: int | list[int] | tuple[int, ...] | None = None,
    bill: str | None = None,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import lda

    if isinstance(year, (list, tuple)):
        yrs: list[int] | None = [int(y) for y in year]
    elif year not in (None, ""):
        yrs = [int(year)]
    else:
        yrs = None

    cl = client
    if not cl and not registrant and query:
        cl = query
    with _transport_ctx(transport):
        return lda.search(
            client_name=cl,
            registrant_name=registrant,
            years=yrs,
            bill=bill,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_fec(
    query: str = "",
    *,
    committee: str | None = None,
    from_committee: str | None = None,
    to_committee: str | None = None,
    cycles: str | list[int] | tuple[int, ...] | None = None,
    cache_dir: str | Path | None = None,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import fec

    if isinstance(cycles, (list, tuple)) and cycles:
        cycle_nums = [int(y) for y in cycles]
        c_from, c_to = min(cycle_nums), max(cycle_nums)
    else:
        try:
            c_from, c_to = fec.parse_cycle_range(str(cycles or "2024"))
        except ValueError as exc:
            return AccessBlocker(
                query=query,
                coverage=Coverage(queried=["fec"], errored={"fec": "bad-option"}),
                mechanism=Blocker.WRONG_ID_TYPE,
                url="",
                detail=f"fec: {exc}",
            )

    cdir = _cache_dir_opt(cache_dir)
    with _transport_ctx(transport):
        if committee:
            return fec.lookup_committee(
                str(committee),
                c_from,
                c_to,
                store=store,
                limiter=limiter,
                cache_dir=cdir,
                use_cache=use_cache,
            )
        fc = str(from_committee or "").strip()
        tc = str(to_committee or "").strip()
        if not (fc and tc):
            return AccessBlocker(
                query=query,
                coverage=Coverage(queried=["fec"], errored={"fec": "missing-committee-options"}),
                mechanism=Blocker.WRONG_ID_TYPE,
                url="",
                detail="fec requires options {'committee': ..., 'cycles': ...} or both 'from_committee' and 'to_committee'.",
            )
        return fec.between(
            fc,
            tc,
            c_from,
            c_to,
            store=store,
            limiter=limiter,
            cache_dir=cdir,
            use_cache=use_cache,
        )


def _run_samgov(
    query: str = "",
    *,
    detail: str | None = None,
    opp_id: str | None = None,
    attachments: str | None = None,
    download: bool = False,
    active_only: bool = False,
    notice_type: str | None = None,
    page: int = 1,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import samgov

    target_opp = detail or opp_id
    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        if attachments:
            return samgov.attachments(
                str(attachments),
                download=_as_bool(download, False),
                store=store,
                limiter=limiter,
                use_cache=use_cache,
            )
        if target_opp:
            return samgov.detail(
                str(target_opp), store=store, limiter=limiter, use_cache=use_cache,
            )
        return samgov.search(
            query,
            active_only=_as_bool(active_only, False),
            notice_type=notice_type,
            limit=cap,
            page=int(page or 1),
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_nonprofit(
    query: str = "",
    *,
    ein: str | None = None,
    year: int | None = None,
    state: str | None = None,
    page: int = 1,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import nonprofit

    with _transport_ctx(transport):
        if ein:
            return nonprofit.by_ein(
                str(ein),
                year=(int(year) if year not in (None, "") else None),
                store=store,
                limiter=limiter,
                use_cache=use_cache,
            )
        return nonprofit.search(
            query,
            state=state,
            page=int(page or 1),
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_sec(
    query: str = "",
    *,
    company: str | None = None,
    fulltext: str | None = None,
    forms: str | None = None,
    entity: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    exact: bool = False,
    page: int = 1,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import sec

    if using_placeholder_sec_ua():
        warn_once(
            "sec:placeholder-contact-email",
            "SEC EDGAR requests are using the shared placeholder User-Agent (bob@example.com), "
            "which SEC Fair Access may 403-throttle. Set your own once via: "
            "`proviso config set contact-email you@domain.com` (or export PROVISO_CONTACT_EMAIL).",
        )
    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        if company:
            return sec.submissions(
                str(company),
                forms=forms,
                limit=cap,
                store=store,
                limiter=limiter,
                use_cache=use_cache,
            )
        return sec.fulltext(
            str(fulltext or query),
            forms=forms,
            date_from=date_from,
            date_to=date_to,
            entity=entity,
            exact=_as_bool(exact, False),
            page=int(page or 1),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_sanctions(
    query: str = "",
    *,
    list_choice: str = "all",
    exact: bool = False,
    threshold: float = 0.85,
    refresh: bool = False,
    cache_dir: str | Path | None = None,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import sanctions

    try:
        lists = sanctions.parse_list_selection(list_choice)
    except ValueError as exc:
        return AccessBlocker(
            query=query,
            coverage=Coverage(queried=["sanctions"], errored={"sanctions": "bad-option"}),
            mechanism=Blocker.WRONG_ID_TYPE,
            url="",
            detail=str(exc),
        )
    with _transport_ctx(transport):
        return sanctions.search(
            query,
            lists=lists,
            exact_only=_as_bool(exact, False),
            threshold=float(threshold if threshold not in (None, "") else 0.85),
            refresh=_as_bool(refresh, False),
            store=store,
            limiter=limiter,
            cache_dir=_cache_dir_opt(cache_dir),
            use_cache=use_cache,
        )


def _run_fara(
    query: str = "",
    *,
    principal: str | None = None,
    registrant: str | None = None,
    country: str | None = None,
    reg_number: str | None = None,
    active_only: bool = False,
    refresh: bool = False,
    cache_dir: str | Path | None = None,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import fara

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return fara.search(
            query,
            principal=principal,
            registrant=registrant,
            country=country,
            reg_number=reg_number,
            active_only=_as_bool(active_only, False),
            refresh=_as_bool(refresh, False),
            limit=cap,
            store=store,
            limiter=limiter,
            cache_dir=_cache_dir_opt(cache_dir),
            use_cache=use_cache,
        )


def _run_wayback(
    query: str = "",
    *,
    match_type: str = "exact",
    date_from: str | None = None,
    date_to: str | None = None,
    status_code: str | None = None,
    collapse_digest: bool = False,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import wayback

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return wayback.search(
            query,
            match_type=str(match_type or "exact"),
            date_from=date_from,
            date_to=date_to,
            status_code=status_code,
            collapse_digest=_as_bool(collapse_digest, False),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_openalex(
    query: str = "",
    *,
    author: str | None = None,
    institution: str | None = None,
    funder: str | None = None,
    doi: str | None = None,
    year: str | int | None = None,
    retracted_only: bool = False,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import openalex

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return openalex.search(
            query,
            author=author,
            institution=institution,
            funder=funder,
            doi=doi,
            year=str(year) if year not in (None, "") else None,
            retracted_only=_as_bool(retracted_only, False),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_socrata(
    query: str = "",
    *,
    domain: str = "",
    dataset: str = "",
    where: str | None = None,
    select: str | None = None,
    order: str | None = None,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import socrata

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return socrata.query(
            str(domain or ""),
            str(dataset or ""),
            query,
            where=where,
            select=select,
            order=order,
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_arcgis(
    query: str = "",
    *,
    layer_url: str = "",
    field: str | None = None,
    where: str | None = None,
    out_fields: str = "*",
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import arcgis

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return arcgis.query(
            str(layer_url or ""),
            query,
            field=field,
            where=where,
            out_fields=str(out_fields or "*"),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_kev(
    query: str = "",
    *,
    vendor: str | None = None,
    product: str | None = None,
    cve_id: str | None = None,
    ransomware_only: bool = False,
    nvd: bool = False,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import kev

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return kev.search(
            query,
            vendor=vendor,
            product=product,
            cve_id=cve_id,
            ransomware_only=_as_bool(ransomware_only, False),
            nvd=_as_bool(nvd, False),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_crtsh(
    query: str = "",
    *,
    active_only: bool = False,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import crtsh

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return crtsh.search(
            query,
            active_only=_as_bool(active_only, False),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_epa(
    query: str = "",
    *,
    state: str | None = None,
    zip_code: str | None = None,
    violators_only: bool = False,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import epa

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return epa.search(
            query,
            state=state,
            zip_code=zip_code,
            violators_only=_as_bool(violators_only, False),
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_openfda(
    query: str = "",
    *,
    endpoint: str = "recall",
    firm: str | None = None,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import openfda

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return openfda.search(
            query,
            endpoint=str(endpoint or "recall"),
            firm=firm,
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_cfpb(
    query: str = "",
    *,
    company: str | None = None,
    product: str | None = None,
    state: str | None = None,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import cfpb

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return cfpb.search(
            query,
            company=company,
            product=product,
            state=state,
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_icij(
    query: str = "",
    *,
    node_type: str = "all",
    jurisdiction: str | None = None,
    dataset: str | None = None,
    refresh: bool = False,
    cache_dir: str | Path | None = None,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import icij

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return icij.search(
            query,
            node_type=str(node_type or "all"),
            jurisdiction=jurisdiction,
            dataset=dataset,
            refresh=_as_bool(refresh, False),
            limit=cap,
            store=store,
            limiter=limiter,
            cache_dir=_cache_dir_opt(cache_dir),
            use_cache=use_cache,
        )


def _run_brokers(
    query: str = "",
    *,
    state: str = "all",
    exact: bool = False,
    refresh: bool = False,
    cache_dir: str | Path | None = None,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import brokers

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return brokers.search(
            query,
            state=str(state or "all"),
            exact_only=_as_bool(exact, False),
            refresh=_as_bool(refresh, False),
            limit=cap,
            store=store,
            limiter=limiter,
            cache_dir=_cache_dir_opt(cache_dir),
            use_cache=use_cache,
        )


def _run_gdelt(
    query: str = "",
    *,
    domain: str | None = None,
    country: str | None = None,
    language: str | None = None,
    timespan: str | None = None,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import gdelt

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return gdelt.search(
            query,
            domain=domain,
            country=country,
            language=language,
            timespan=timespan,
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_gleif(
    query: str = "",
    *,
    lei: str | None = None,
    parents: bool | None = None,
    children: str | None = None,
    ultimate_children: bool = False,
    bic: str | None = None,
    isin: str | None = None,
    country: str | None = None,
    exact: bool = False,
    page: int = 1,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import gleif

    cap = max(1, int(limit or 25))
    pg = max(1, int(page or 1))
    with _transport_ctx(transport):
        if children:
            return gleif.children(
                str(children),
                ultimate=_as_bool(ultimate_children, False),
                page=pg,
                limit=cap,
                store=store,
                limiter=limiter,
                use_cache=use_cache,
            )
        if lei:
            return gleif.hierarchy(
                str(lei),
                include_parents=(True if parents is None else _as_bool(parents, True)),
                store=store,
                limiter=limiter,
                use_cache=use_cache,
            )
        if _as_bool(parents, False) and gleif.is_valid_lei(query):
            return gleif.hierarchy(
                query,
                include_parents=True,
                store=store,
                limiter=limiter,
                use_cache=use_cache,
            )
        return gleif.search(
            query,
            exact=_as_bool(exact, False),
            bic=bic,
            isin=isin,
            country=country,
            page=pg,
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_exclusions(
    query: str = "",
    *,
    uei: str | None = None,
    cage: str | None = None,
    agency: str | None = None,
    classification: str | None = None,
    include_inactive: bool = False,
    exact: bool = False,
    live_api: bool = False,
    refresh: bool = False,
    cache_dir: str | Path | None = None,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import exclusions

    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return exclusions.search(
            query,
            uei=uei,
            cage=cage,
            agency=agency,
            classification=classification,
            include_inactive=_as_bool(include_inactive, False),
            exact_only=_as_bool(exact, False),
            live_api=_as_bool(live_api, False),
            refresh=_as_bool(refresh, False),
            limit=cap,
            store=store,
            limiter=limiter,
            cache_dir=_cache_dir_opt(cache_dir),
            use_cache=use_cache,
        )


def _run_packages(
    query: str = "",
    *,
    registry: str | None = None,
    ecosystem: str | None = None,
    limit: int = 10,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import packages

    reg = registry if registry not in (None, "") else ecosystem
    cap = max(1, int(limit or 10))
    with _transport_ctx(transport):
        return packages.search(
            query,
            registry=reg,
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )


def _run_osv(
    query: str = "",
    *,
    ecosystem: str | None = None,
    registry: str | None = None,
    version: str | None = None,
    vuln_id: str | None = None,
    id: str | None = None,
    lockfile: str | None = None,
    no_epss: Any = None,
    epss: Any = None,
    limit: int = 25,
    store: Any = None,
    limiter: Any = None,
    use_cache: bool = True,
    transport: Any = None,
) -> Outcome:
    from ..sources import osv

    eco = ecosystem if ecosystem not in (None, "") else registry
    adv_id = vuln_id if vuln_id not in (None, "") else id
    if no_epss is not None and _as_bool(no_epss, False):
        use_epss = False
    elif epss is not None:
        use_epss = _as_bool(epss, True)
    else:
        use_epss = True
    cap = max(1, int(limit or 25))
    with _transport_ctx(transport):
        return osv.search(
            query,
            ecosystem=eco,
            version=version,
            vuln_id=adv_id,
            lockfile=lockfile,
            epss=use_epss,
            limit=cap,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )
