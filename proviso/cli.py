"""proviso CLI.

Primary interface for Claude Code workers: Bash-native, pipeable, and it costs
no context until invoked. Also exposes an MCP JSON-RPC 2.0 server over the same core.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import replace

from . import __version__, version_banner
from .core.results import AccessBlocker, AwaitingHuman, Blocker, Hit, RateLimited, VerifiedAbsence
from .core.store import Store
from .core.limits import Limiter


EXIT_USAGE = 2
EXIT_NO_LOCAL_DATA = 3
EXIT_INTERNAL_ERROR = 70  # sysexits.h EX_SOFTWARE

EXIT_HIT = 10
EXIT_VERIFIED_ABSENCE = 11
EXIT_ACCESS_BLOCKER = 12
EXIT_RATE_LIMITED = 13
EXIT_AWAITING_HUMAN = 14

EXIT_BY_OUTCOME = {
    Hit: EXIT_HIT,
    VerifiedAbsence: EXIT_VERIFIED_ABSENCE,
    AccessBlocker: EXIT_ACCESS_BLOCKER,
    RateLimited: EXIT_RATE_LIMITED,
    AwaitingHuman: EXIT_AWAITING_HUMAN,
}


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


def _emit(outcome, as_json: bool, limit: int | None = None) -> int:
    """Print, and return an exit code that encodes the OUTCOME TYPE."""
    trimmed_from: int | None = None
    if limit is not None and isinstance(outcome, Hit) and limit < len(outcome.results):
        trimmed_from = len(outcome.results)
        outcome = replace(outcome, results=list(outcome.results[:limit]))
    if as_json:
        print(json.dumps(outcome.to_dict(), indent=2, default=str))
    else:
        kind = type(outcome).__name__
        print(f"== {kind} ==")
        print(f"query:    {outcome.query}")
        print(f"coverage: {outcome.coverage.summary()}")
        if isinstance(outcome, Hit):
            total = next((r.meta.get("total_matches") for r in outcome.results
                          if r.meta.get("total_matches") is not None), None)
            if total is not None and total > len(outcome.results):
                print(f"results:  {len(outcome.results)} of {total} total_matches"
                      f"  (this page only -- cite {total}, not {len(outcome.results)})\n")
            elif trimmed_from is not None:
                print(f"results:  {len(outcome.results)} of {trimmed_from} fetched"
                      "  (trimmed by --limit; corpus total not reported)\n")
            else:
                print(f"results:  {len(outcome.results)}\n")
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
            print(f"url:       {outcome.url}")
            print(f"detail:    {outcome.detail}")
            if outcome.mechanism is Blocker.TIMEOUT:
                print("\nNOT a negative finding, and NOT a rate limit or block -- the upstream request timed out.")
                print("Narrow heavy queries (e.g. add --year, --from/--to, --state, or --agency) or retry.")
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
                print("hint:      local politeness spacing between calls -- pass --wait or --wait-max 5 to wait automatically.")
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


def _dispatch_source_cmd(a, store: Store, limiter: Limiter, use_cache: bool,
                         dynamic_plugins: dict[str, object]) -> int | None:
    """Dispatch built-in and dynamic source/plugin subcommands; returns exit code or None."""
    from pathlib import Path as _Path

    if a.cmd in dynamic_plugins:
        from .core.investigate import _invoke_plugin_run
        sp = dynamic_plugins[a.cmd]
        extra_opts: dict[str, object] = {}
        if getattr(a, "where", None) is not None:
            extra_opts["where"] = a.where
        for arg in getattr(sp, "args", ()) or ():
            dname = arg.dest_name()
            if hasattr(a, dname):
                extra_opts[dname] = getattr(a, dname)
        return _emit(
            _invoke_plugin_run(
                sp.run,
                a.query,
                limit=a.limit or 20,
                store=store,
                limiter=limiter,
                use_cache=use_cache,
                extra=extra_opts,
            ),
            a.json,
            a.limit,
        )

    def _run_simple() -> int | None:
        cmd = a.cmd
        if cmd == "news":
            from .engines.news_rss import search
            return _emit(search(a.query, store, limiter, use_cache), a.json, a.limit)
        if cmd == "propublica":
            from .sources import propublica_disclosures
            return _emit(propublica_disclosures.search(a.query, store, limiter, use_cache), a.json, a.limit)
        if cmd == "web":
            from .engines.web import search as web_search
            return _emit(web_search(a.query, a.categories, a.page, a.base, store, limiter, use_cache,
                                    provider=a.provider, limit=a.limit,
                                    freshness=a.freshness, goggles=a.goggle), a.json, a.limit)
        if cmd == "crossref":
            from .sources import crossref as cr_src
            return _emit(cr_src.search(a.query, a.rows, store, limiter, use_cache), a.json)
        if cmd == "fedreg":
            from .sources import federal_register as fr_src
            return _emit(fr_src.search(a.query, a.doc_type, a.agency, a.date_from,
                                       a.date_to, a.per_page, a.page, store, limiter, use_cache), a.json)
        if cmd == "wayback":
            from .sources import wayback as wb_src
            return _emit(wb_src.search(a.url, match_type=a.match_type, date_from=a.date_from,
                                       date_to=a.date_to, status_code=a.status_code,
                                       collapse_digest=a.collapse_digest, limit=a.limit or 25,
                                       store=store, limiter=limiter, use_cache=use_cache), a.json, a.limit)
        if cmd == "socrata":
            from .sources import socrata as soc_src
            return _emit(soc_src.query(a.domain, a.dataset, a.query, where=a.where, select=a.select,
                                       order=a.order, limit=a.limit or 20, store=store,
                                       limiter=limiter, use_cache=use_cache), a.json, a.limit)
        if cmd == "arcgis":
            from .sources import arcgis as arc_src
            return _emit(arc_src.query(a.layer_url, a.query, field=a.field, where=a.where,
                                       out_fields=a.out_fields, limit=a.limit or 20, store=store,
                                       limiter=limiter, use_cache=use_cache), a.json, a.limit)
        if cmd == "kev":
            from .sources import kev as kev_src
            return _emit(kev_src.search(a.query, vendor=a.vendor, product=a.product, cve_id=a.cve_id,
                                        ransomware_only=a.ransomware_only, nvd=a.nvd,
                                        limit=a.limit or 25, store=store, limiter=limiter,
                                        use_cache=use_cache), a.json, a.limit)
        if cmd == "crtsh":
            from .sources import crtsh as crt_src
            return _emit(crt_src.search(a.domain, active_only=a.active_only, limit=a.limit or 50,
                                        store=store, limiter=limiter, use_cache=use_cache), a.json, a.limit)
        if cmd == "openfda":
            from .sources import openfda as fda_src
            return _emit(fda_src.search(a.query, endpoint=a.endpoint, firm=a.firm, limit=a.limit or 25,
                                        store=store, limiter=limiter, use_cache=use_cache), a.json, a.limit)
        if cmd == "cfpb":
            from .sources import cfpb as cfpb_src
            return _emit(cfpb_src.search(a.query, company=a.company, product=a.product, state=a.state,
                                         limit=a.limit or 25, store=store, limiter=limiter,
                                         use_cache=use_cache), a.json, a.limit)
        if cmd == "icij":
            from .sources import icij as icij_src
            cdir = _Path(a.cache_dir).expanduser() if a.cache_dir else None
            return _emit(icij_src.search(a.query, node_type=a.node_type, jurisdiction=a.jurisdiction,
                                         dataset=a.dataset, refresh=a.refresh, limit=a.limit or 25,
                                         store=store, limiter=limiter, cache_dir=cdir,
                                         use_cache=use_cache), a.json, a.limit)
        if cmd == "brokers":
            from .sources import brokers as brok_src
            cdir = _Path(a.cache_dir).expanduser() if a.cache_dir else None
            return _emit(brok_src.search(a.query, state=a.state, exact_only=a.exact,
                                         refresh=a.refresh, limit=a.limit or 25, store=store,
                                         limiter=limiter, cache_dir=cdir, use_cache=use_cache),
                         a.json, a.limit)
        if cmd == "gdelt":
            from .sources import gdelt as gd_src
            return _emit(gd_src.search(a.query, domain=a.domain, country=a.country, language=a.language,
                                       timespan=a.timespan, limit=a.limit or 25, store=store,
                                       limiter=limiter, use_cache=use_cache), a.json, a.limit)
        if cmd == "sanctions":
            from .sources import sanctions as sn_src
            lists = ("ofac", "eu") if a.list_choice == "all" else (a.list_choice,)
            cdir = _Path(a.cache_dir).expanduser() if a.cache_dir else None
            return _emit(sn_src.search(a.query, lists=lists, exact_only=a.exact, threshold=a.threshold,
                                       refresh=a.refresh, store=store, limiter=limiter,
                                       cache_dir=cdir, use_cache=use_cache), a.json, a.limit)
        return None

    simple_rc = _run_simple()
    if simple_rc is not None:
        return simple_rc

    if a.cmd == "oscn":
        from .sources import oscn
        if a.list_counties:
            print("Counties (77):")
            for i, c_ in enumerate(sorted(oscn.COUNTIES)):
                print(f"  {c_:16}", end="\n" if i % 4 == 3 else "")
            print("\n\nAppellate:", ", ".join(sorted(oscn.APPELLATE)))
            return 0
        if a.case:
            return _emit(oscn.case(a.county, a.case, store, limiter), a.json)
        if not a.county:
            print("--county is required (or use --list-counties)", file=sys.stderr)
            return EXIT_USAGE
        return _emit(oscn.search(a.county, a.lname or "", a.fname or "", a.year, store, limiter, use_cache), a.json)

    if a.cmd == "courtlistener":
        from .sources import courtlistener
        if a.docket:
            return _emit(courtlistener.docket(a.docket, since=a.since, grep_pattern=a.docket_grep,
                                              store=store, limiter=limiter, use_cache=use_cache),
                         a.json or a.format == "json", a.limit)
        if not a.query:
            print("courtlistener needs a query (or --docket <court>:<number>)", file=sys.stderr)
            return EXIT_USAGE
        return _emit(courtlistener.search(a.query, a.type, a.court, store, limiter, use_cache, cursor=a.cursor, exact=a.exact),
                     a.json or a.format == "json", a.limit)

    if a.cmd == "usaspending":
        from .sources import usaspending as usa
        from .core.results import Hit as _Hit_t
        if not a.query and not a.detail and not a.idv and not a.transactions:
            print("usaspending needs a recipient name (or --detail / --idv / --transactions)", file=sys.stderr)
            return EXIT_USAGE
        if a.detail:
            out = usa.detail(a.detail, store, limiter)
            if a.query and isinstance(out, _Hit_t):
                got = (out.results[0].meta.get("recipient") or "")
                if a.query.strip().lower() not in got.lower():
                    print(f"proviso: NOTE -- you passed query {a.query!r}, but "
                          f"--detail is keyed on the award id and returned "
                          f"{got!r}. The query was NOT used to select this record.",
                          file=sys.stderr)
            return _emit(out, a.json)
        if a.idv:
            return _emit(usa.idv_orders(a.idv, limit=a.limit, page=a.page, store=store,
                                        limiter=limiter, use_cache=use_cache), a.json)
        if a.transactions:
            return _emit(usa.transactions(a.transactions, limit=a.limit, page=a.page, store=store,
                                          limiter=limiter, use_cache=use_cache), a.json)
        if a.do_sum:
            types = (None if a.group == "contracts" and usa._piid_instrument(a.query) in usa._IDV_INSTRUMENTS
                     else usa.AWARD_GROUPS[a.group])
            return _emit(usa.dollar_sum(a.query, by_recipient=not a.keywords, award_types=types,
                                        date_from=a.date_from, date_to=a.date_to, agency=a.agency,
                                        max_pages=a.max_pages, store=store, limiter=limiter,
                                        use_cache=use_cache), a.json)
        if a.count:
            types = usa.ALL_AWARD_TYPES if a.all_types else usa.CONTRACT_TYPES
            return _emit(usa.counts(a.query, by_recipient=not a.keywords, award_types=types,
                                    date_from=a.date_from, date_to=a.date_to, agency=a.agency,
                                    store=store, limiter=limiter, use_cache=use_cache), a.json)
        types = (None if a.group == "contracts" and usa._piid_instrument(a.query) in usa._IDV_INSTRUMENTS
                 else usa.AWARD_GROUPS[a.group])
        return _emit(usa.search(a.query, by_recipient=not a.keywords, award_types=types,
                                date_from=a.date_from, date_to=a.date_to, agency=a.agency,
                                limit=a.limit, page=a.page, store=store,
                                limiter=limiter, use_cache=use_cache), a.json)

    if a.cmd == "fec":
        from .sources import fec as fec_src
        if not a.cycles:
            print("fec needs --cycles, e.g. --cycles 2006-2014", file=sys.stderr)
            return EXIT_USAGE
        try:
            c_from, c_to = fec_src.parse_cycle_range(a.cycles)
        except ValueError as e:
            print(f"fec: {e}", file=sys.stderr)
            return EXIT_USAGE
        cache_dir = _Path(a.cache_dir).expanduser() if a.cache_dir else None
        if a.committee:
            return _emit(fec_src.lookup_committee(a.committee, c_from, c_to, store=store,
                                                  limiter=limiter, cache_dir=cache_dir,
                                                  use_cache=use_cache), a.json, a.limit)
        if not a.from_committee or not a.to_committee:
            print("fec needs --from-committee and --to-committee (or --committee to look up an ID)", file=sys.stderr)
            return EXIT_USAGE
        return _emit(fec_src.between(a.from_committee, a.to_committee, c_from, c_to,
                                     store=store, limiter=limiter, cache_dir=cache_dir,
                                     use_cache=use_cache), a.json, a.limit)

    if a.cmd == "lda":
        from .sources import lda as lda_src
        if not a.client and not a.registrant:
            print("lda needs --client and/or --registrant", file=sys.stderr)
            return EXIT_USAGE
        return _emit(lda_src.search(client_name=a.client, registrant_name=a.registrant,
                                    years=a.year, bill=a.bill, store=store,
                                    limiter=limiter, use_cache=use_cache), a.json, a.limit)

    if a.cmd == "samgov":
        from .sources import samgov as sg_src
        if a.attachments:
            return _emit(sg_src.attachments(a.attachments, download=a.download, store=store,
                                            limiter=limiter, use_cache=use_cache), a.json, a.limit)
        if a.opp_id:
            return _emit(sg_src.detail(a.opp_id, store=store, limiter=limiter, use_cache=use_cache), a.json)
        if not a.query:
            print("samgov needs a query (or --detail <opp-id> / --attachments <opp-id>)", file=sys.stderr)
            return EXIT_USAGE
        return _emit(sg_src.search(a.query, active_only=a.active_only, notice_type=a.notice_type,
                                   limit=a.limit, page=a.page, store=store,
                                   limiter=limiter, use_cache=use_cache), a.json, a.limit)

    if a.cmd == "nonprofit":
        from .sources import nonprofit as np_src
        if a.ein:
            return _emit(np_src.by_ein(a.ein, year=a.year, store=store, limiter=limiter, use_cache=use_cache),
                         a.json, a.limit)
        if not a.query:
            print("nonprofit needs an organization name (or --ein <EIN>)", file=sys.stderr)
            return EXIT_USAGE
        return _emit(np_src.search(a.query, state=a.state, page=a.page, store=store,
                                   limiter=limiter, use_cache=use_cache), a.json, a.limit)

    if a.cmd == "sec":
        from .core.env import warn_once
        from .core.http import using_placeholder_sec_ua
        from .sources import sec as sec_src
        if using_placeholder_sec_ua():
            warn_once(
                "sec:placeholder-contact-email",
                "SEC EDGAR requests are using the shared placeholder User-Agent (bob@example.com), "
                "which SEC Fair Access may 403-throttle. Set your own once via: "
                "`proviso config set contact-email you@domain.com` (or export PROVISO_CONTACT_EMAIL).",
            )
        if a.company:
            return _emit(sec_src.submissions(a.company, forms=a.forms, limit=a.limit, store=store,
                                             limiter=limiter, use_cache=use_cache), a.json, a.limit)
        q = a.fulltext or a.query
        if not q:
            print("sec needs a query, --fulltext <query>, or --company <name|ticker|CIK>", file=sys.stderr)
            return EXIT_USAGE
        return _emit(sec_src.fulltext(q, forms=a.forms, date_from=a.date_from, date_to=a.date_to,
                                      entity=a.entity, exact=a.exact, page=a.page, limit=a.limit,
                                      store=store, limiter=limiter, use_cache=use_cache), a.json, a.limit)

    if a.cmd == "fara":
        from .sources import fara as fara_src
        if not any([a.query, a.principal, a.registrant, a.country, a.reg_number]):
            print("fara needs a query or at least one filter (--principal, --registrant, --country, --reg-number)",
                  file=sys.stderr)
            return EXIT_USAGE
        cache_dir = _Path(a.cache_dir).expanduser() if a.cache_dir else None
        return _emit(fara_src.search(a.query, principal=a.principal, registrant=a.registrant,
                                     country=a.country, reg_number=a.reg_number,
                                     active_only=a.active_only, refresh=a.refresh,
                                     limit=a.limit or 25, store=store, limiter=limiter,
                                     cache_dir=cache_dir, use_cache=use_cache), a.json, a.limit)

    if a.cmd == "openalex":
        from .sources import openalex as oa_src
        if not any([a.query, a.author, a.institution, a.funder, a.doi, a.year, a.retracted_only]):
            print("openalex needs a query or at least one filter (--author, --institution, --funder, --doi, --year, --retracted-only)",
                  file=sys.stderr)
            return EXIT_USAGE
        return _emit(oa_src.search(a.query, author=a.author, institution=a.institution,
                                   funder=a.funder, doi=a.doi, year=a.year,
                                   retracted_only=a.retracted_only, limit=a.limit or 25,
                                   store=store, limiter=limiter, use_cache=use_cache), a.json, a.limit)

    if a.cmd == "epa":
        from .sources import epa as epa_src
        if not any([a.query, a.state, a.zip_code]):
            print("epa needs a facility name query or --state / --zip", file=sys.stderr)
            return EXIT_USAGE
        return _emit(epa_src.search(a.query, state=a.state, zip_code=a.zip_code,
                                    violators_only=a.violators_only, limit=a.limit or 25,
                                    store=store, limiter=limiter, use_cache=use_cache), a.json, a.limit)

    return None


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


def build_parser() -> tuple[argparse.ArgumentParser, dict[str, object]]:
    """Build the top-level ArgumentParser and dynamic plugin map."""
    p = argparse.ArgumentParser(prog="proviso",
                                description="Federated research client with typed outcomes.")
    p.add_argument("--version", action="version", version=version_banner("%(prog)s"))
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--wait", action="store_true",
                   help="block for short spacing waits instead of returning RateLimited "
                        "(sub-minute only; never waits out a real budget window)")
    p.add_argument("--wait-max", type=float, default=0.0, metavar="SECONDS",
                   help="wait up to SECONDS for a slot (spacing, the per-minute "
                        "window, a shared 429 block or backoff) instead of returning "
                        "RateLimited; an hour/day window or session cap still "
                        "returns at once. Default 0: do not wait")
    sub = p.add_subparsers(dest="cmd", required=True)

    def _limit(sp, default=25):
        sp.add_argument("--limit", type=int, default=default,
                        help="max results shown (the header still reports the true total)")

    n = sub.add_parser("news", help="Google News RSS (free, keyless)")
    n.add_argument("query"); _limit(n)

    o = sub.add_parser("oscn", help="Oklahoma State Courts Network")
    o.add_argument("--county",
                   help="Oklahoma county lowercased, no spaces (caddo, oklahoma, "
                        "tulsa, rogermills) or an appellate db (oksc/okca/okcr). "
                        "--list-counties to see all 77.")
    o.add_argument("--lname"); o.add_argument("--fname")
    o.add_argument("--year", type=int); o.add_argument("--case")
    o.add_argument("--list-counties", action="store_true", help="print valid db= values")

    c = sub.add_parser("courtlistener", help="CourtListener (5/min, 50/hr, 125/day)")
    c.add_argument("query", nargs="?", default=None,
                   help='QUOTE phrases when counting: "Force Science '
                        'Institute" -> 155 matches, unquoted -> 51,622')
    c.add_argument("--type", default="r", choices=["r", "rd", "o", "p"])
    c.add_argument("--court")
    c.add_argument("--docket", metavar="COURT:NUMBER",
                   help="docket-watch mode, e.g. dcd:1:26-cv-01352")
    c.add_argument("--since", help="--docket only: entries filed on/after YYYY-MM-DD")
    c.add_argument("--grep", dest="docket_grep",
                   help="--docket only: filter docket entries by regex")
    c.add_argument("--format", choices=["rich", "json"], default="rich",
                   help="json is equivalent to the global --json")
    c.add_argument("--exact", action="store_true",
                   help="wrap query in phrase quotes for exact-phrase matching")
    c.add_argument("--cursor",
                   help="next page: pass meta.next_cursor from a prior result "
                        "(v4 pages by cursor, not page number)")
    _limit(c)

    pp = sub.add_parser("propublica", help="ProPublica Trump-team financial disclosures")
    pp.add_argument("query"); _limit(pp)

    w = sub.add_parser("web", help="general web search (zero-daemon Mwmbl default; optional API/SearXNG)")
    w.add_argument("query"); _limit(w)
    w.add_argument("--provider", default="auto",
                   choices=["auto", "mwmbl", "brave", "serper", "tavily", "searxng"],
                   help="search backend (default: auto-detect keys/SEARXNG_URL, else keyless Mwmbl)")
    w.add_argument("--categories", default="general",
                   help="general, news, science, files, images…")
    w.add_argument("--page", type=int, default=1)
    w.add_argument("--base", help="optional SearXNG instance URL (implies --provider searxng)")
    w.add_argument("--freshness", default=None,
                   help="Brave only: pd, pw, pm, py, or YYYY-MM-DDtoYYYY-MM-DD")
    w.add_argument("--goggle", action="append", default=None,
                   help="Brave only, repeatable up to 3: a goggle URL, inline rules, or a local .goggle file")

    us = sub.add_parser("usaspending", help="federal awards (no key; real counts)")
    us.add_argument("query", nargs="?", default=None,
                    help="recipient name (omit when using --detail, --idv, or --transactions)")
    us.add_argument("--detail", metavar="RECORD_ID",
                    help="full FPDS detail for one award (PSC, NAICS, competition) -- "
                         "pass meta.record_id or the bare numeric id")
    us.add_argument("--idv", metavar="PIID",
                    help="child delivery/task orders issued under an IDV/IDIQ")
    us.add_argument("--transactions", "--modifications", metavar="AWARD_ID",
                    dest="transactions",
                    help="per-award modification and transaction history")
    us.add_argument("--agency",
                    help="filter by awarding agency (e.g. ICE, CBP, DHS, DOD, or full name)")
    us.add_argument("--sum", action="store_true", dest="do_sum",
                    help="total Award Amount across pages; says whether it is complete "
                         "or a floor")
    us.add_argument("--max-pages", type=int, default=10,
                    help="page cap for --sum (100 awards per page)")
    us.add_argument("--count", action="store_true",
                    help="return the REAL total by award type instead of a page of awards")
    us.add_argument("--keywords", action="store_true",
                    help="full-text keyword search (FUZZY) instead of recipient-name match "
                         "(also the mode to use for award IDs and PIIDs)")
    us.add_argument("--all-types", action="store_true",
                    help="COUNT only: include every award group in the total")
    us.add_argument("--group",
                    choices=["contracts", "idvs", "grants", "loans",
                             "direct_payments", "other_assistance"],
                    default="contracts",
                    help="which award group to LIST (the API rejects a mixed list)")
    us.add_argument("--from", dest="date_from", help="award start on/after YYYY-MM-DD")
    us.add_argument("--to", dest="date_to", help="award start on/before YYYY-MM-DD")
    us.add_argument("--page", type=int, default=1)
    us.add_argument("--limit", type=int, default=25)

    cr = sub.add_parser("crossref", help="scholarly records; DOI lookup is exact")
    cr.add_argument("query", help="a DOI (exact) or title words (FUZZY discovery)")
    cr.add_argument("--limit", "--rows", type=int, default=10, dest="rows",
                    help="max results (alias: --rows)")

    fr = sub.add_parser("fedreg", help="Federal Register rules/notices (real counts)")
    fr.add_argument("query")
    fr.add_argument("--type", dest="doc_type",
                    choices=["rule", "proposed", "notice", "presidential"],
                    help="filter by document type")
    fr.add_argument("--agency", help="agency slug, e.g. homeland-security-department")
    fr.add_argument("--from", dest="date_from", help="published on/after YYYY-MM-DD")
    fr.add_argument("--to", dest="date_to", help="published on/before YYYY-MM-DD")
    fr.add_argument("--page", type=int, default=1)
    fr.add_argument("--limit", "--per-page", type=int, default=20, dest="per_page",
                    help="max results per page (alias: --per-page)")

    fc = sub.add_parser("fec", help="FEC campaign finance (bulk-first, local index)")
    fc.add_argument("--from-committee", dest="from_committee", help="giving committee ID, e.g. C00370643")
    fc.add_argument("--to-committee", dest="to_committee", help="receiving committee ID")
    fc.add_argument("--committee", help="look up committee ID(s) by name (warns on multiple matches)")
    fc.add_argument("--cycles", help="FEC cycle or range, e.g. '2008' or '2006-2014' (required)")
    fc.add_argument("--cache-dir", help="local bulk-file cache (default ~/.proviso/fec_bulk)")
    _limit(fc)

    ld = sub.add_parser("lda", help="Senate LDA lobbying filings (LD-2; no key)")
    ld.add_argument("--client", help="client name (case-insensitive substring match)")
    ld.add_argument("--registrant", help="registrant/lobbying firm name (substring match)")
    ld.add_argument("--year", action="append", type=int,
                    help="filing year; repeat for multiple years (e.g. --year 2008 --year 2009)")
    ld.add_argument("--bill", help='bill number to find named in a filing, e.g. '
                                   '"H.R. 2994" or "S. 2160" (spacing/periods normalized)')
    _limit(ld)

    sg = sub.add_parser("samgov", help="SAM.gov contract opportunities and public attachments")
    sg.add_argument("query", nargs="?", default=None,
                    help="keywords or quoted solicitation number")
    sg.add_argument("--detail", "--opp-id", dest="opp_id",
                    help="full notice narrative for one SAM.gov opportunity ID")
    sg.add_argument("--attachments", metavar="OPP_ID",
                    help="list public attachments for an opportunity ID")
    sg.add_argument("--download", action="store_true",
                    help="with --attachments: download and archive public files")
    sg.add_argument("--active-only", action="store_true",
                    help="only active opportunities")
    sg.add_argument("--type", dest="notice_type",
                    help="filter by notice type code")
    sg.add_argument("--page", type=int, default=1)
    _limit(sg)

    np_p = sub.add_parser("nonprofit", help="ProPublica Nonprofit Explorer IRS Form 990 search")
    np_p.add_argument("query", nargs="?", default=None,
                      help="organization name or EIN")
    np_p.add_argument("--ein", help="lookup organization and Form 990 filing history by EIN")
    np_p.add_argument("--year", type=int, help="tax year filter for --ein")
    np_p.add_argument("--state", help="two-letter state filter, e.g. VA")
    np_p.add_argument("--page", type=int, default=1)
    _limit(np_p)

    sc = sub.add_parser("sec", help="SEC EDGAR full-text search (EFTS) and company submissions")
    sc.add_argument("query", nargs="?", default=None,
                    help="full-text search query -- quote phrases as '\"exact phrase\"' so the shell "
                         "preserves quotes (unquoted matches words separately; or use --company)")
    sc.add_argument("--fulltext",
                    help="search full text of SEC filings (2001+; quote phrases as '\"exact phrase\"' for exact match)")
    sc.add_argument("--company", "--cik", dest="company",
                    help="list company submissions by name, ticker, or 10-digit CIK")
    sc.add_argument("--forms", help="comma-separated form types, e.g. 10-K,10-Q,8-K")
    sc.add_argument("--entity", help="filter --fulltext to a CIK or entity name")
    sc.add_argument("--from", dest="date_from", help="filing date on/after YYYY-MM-DD")
    sc.add_argument("--to", dest="date_to", help="filing date on/before YYYY-MM-DD")
    sc.add_argument("--exact", action="store_true",
                    help="wrap full-text query in phrase quotes for exact-phrase EFTS matching")
    sc.add_argument("--page", type=int, default=1)
    _limit(sc)

    sn = sub.add_parser("sanctions", help="OFAC SDN and EU Consolidated sanctions screening")
    sn.add_argument("query", help="entity or individual name to screen")
    sn.add_argument("--list", dest="list_choice", choices=["all", "ofac", "eu"], default="all")
    sn.add_argument("--exact", action="store_true",
                    help="exact normalized name/alias match only (disable fuzzy scoring)")
    sn.add_argument("--threshold", type=float, default=0.85,
                    help="similarity threshold for possible_match (default 0.85)")
    sn.add_argument("--refresh", action="store_true",
                    help="force re-download of bulk sanctions CSVs")
    sn.add_argument("--cache-dir", help="local bulk index cache directory")
    _limit(sn)

    fa = sub.add_parser("fara", help="DOJ Foreign Agents Registration Act (FARA) foreign principals and registrants")
    fa.add_argument("query", nargs="?", default="", help="search across foreign principal, registrant, country, or reg number")
    fa.add_argument("--principal", help="foreign principal name (substring match)")
    fa.add_argument("--registrant", help="U.S. registrant / lobbying firm name (substring match)")
    fa.add_argument("--country", help="foreign country / location represented")
    fa.add_argument("--reg-number", dest="reg_number", help="exact FARA registration number")
    fa.add_argument("--active-only", action="store_true", help="only currently active foreign-principal registrations")
    fa.add_argument("--refresh", action="store_true", help="force re-download of bulk FARA dataset")
    fa.add_argument("--cache-dir", help="local FARA bulk SQLite cache directory")
    _limit(fa)

    wb = sub.add_parser("wayback", help="Internet Archive Wayback Machine CDX historical URL capture index")
    wb.add_argument("url", help="target URL or domain to look up in the Wayback Machine")
    wb.add_argument("--match-type", dest="match_type", choices=["exact", "prefix", "host", "domain"],
                    default="exact", help="CDX URL matching mode (default: exact)")
    wb.add_argument("--from", dest="date_from", help="captures on/after YYYY-MM-DD or YYYYMMDD")
    wb.add_argument("--to", dest="date_to", help="captures on/before YYYY-MM-DD or YYYYMMDD")
    wb.add_argument("--status-code", dest="status_code", help="filter by HTTP status at capture time, e.g. 200")
    wb.add_argument("--collapse-digest", action="store_true",
                    help="deduplicate consecutive captures with identical SHA-1 content digest")
    _limit(wb)

    oa = sub.add_parser("openalex", help="OpenAlex scholarly works, authors, institutions, grants, and retractions")
    oa.add_argument("query", nargs="?", default="", help="title/abstract/fulltext keywords")
    oa.add_argument("--author", help="author name, ORCID (0000-...), or OpenAlex author ID")
    oa.add_argument("--institution", help="institution name, ROR URL, or OpenAlex institution ID")
    oa.add_argument("--funder", help="funding agency or grant funder name")
    oa.add_argument("--doi", help="exact DOI lookup")
    oa.add_argument("--year", help="publication year or range (e.g. 2024 or 2020-2025)")
    oa.add_argument("--retracted-only", action="store_true",
                    help="only return works flagged as retracted (Retraction Watch / OpenAlex)")
    _limit(oa)

    soc = sub.add_parser("socrata", help="Generic Socrata / Tyler SODA v2 open-data portal driver (state/city checkbooks)")
    soc.add_argument("query", nargs="?", default="", help="full-text search ($q) across the Socrata dataset")
    soc.add_argument("--domain", required=True, help="Socrata portal hostname, e.g. data.cityofnewyork.us")
    soc.add_argument("--dataset", required=True, help="Socrata 4x4 dataset identifier, e.g. abcd-1234")
    soc.add_argument("--where", help="exact SoQL $where filter expression")
    soc.add_argument("--select", help="SoQL $select projection")
    soc.add_argument("--order", help="SoQL $order clause")
    _limit(soc)

    arc = sub.add_parser("arcgis", help="Generic Esri ArcGIS REST FeatureServer / MapServer driver (county parcels, GIS)")
    arc.add_argument("query", nargs="?", default="", help="value to match against --field (or SQL WHERE clause)")
    arc.add_argument("--layer-url", dest="layer_url", required=True,
                     help="ArcGIS REST layer URL (.../FeatureServer/0 or .../MapServer/0)")
    arc.add_argument("--field", help="attribute column name for substring search")
    arc.add_argument("--where", help="explicit ArcGIS SQL WHERE clause")
    arc.add_argument("--out-fields", dest="out_fields", default="*", help="comma-separated output fields (default: *)")
    _limit(arc)

    kv = sub.add_parser("kev", help="CISA Known Exploited Vulnerabilities (KEV) & NIST NVD CVE 2.0")
    kv.add_argument("query", nargs="?", default="", help="CVE ID, vendor, product, or keyword")
    kv.add_argument("--vendor", help="filter CISA KEV by vendorProject")
    kv.add_argument("--product", help="filter CISA KEV by product")
    kv.add_argument("--cve", dest="cve_id", help="exact CVE ID (e.g. CVE-2024-21887)")
    kv.add_argument("--ransomware-only", action="store_true", help="only KEVs with known ransomware campaign use")
    kv.add_argument("--nvd", action="store_true", help="query NIST NVD CVE 2.0 API instead of CISA KEV catalog")
    _limit(kv)

    ct = sub.add_parser("crtsh", help="crt.sh Certificate Transparency log search (subdomains & shared SANs)")
    ct.add_argument("domain", help="domain or wildcard (e.g. example.gov or %%.example.gov)")
    ct.add_argument("--active-only", action="store_true", help="exclude expired certificates")
    _limit(ct)

    ep = sub.add_parser("epa", help="EPA ECHO regulated facilities, non-compliance quarters & penalties")
    ep.add_argument("query", nargs="?", default="", help="facility name")
    ep.add_argument("--state", help="two-letter state filter")
    ep.add_argument("--zip", dest="zip_code", help="5-digit ZIP code filter")
    ep.add_argument("--violators-only", action="store_true", help="only facilities currently in non-compliance")
    _limit(ep)

    of = sub.add_parser("openfda", help="OpenFDA device recalls, 510(k) clearances, enforcement & FAERS")
    of.add_argument("query", nargs="?", default="", help="device, drug, or Lucene query")
    of.add_argument("--endpoint", choices=["recall", "510k", "enforcement", "drug_event"], default="recall",
                    help="OpenFDA endpoint (default: recall)")
    of.add_argument("--firm", help="exact recalling_firm / applicant filter")
    _limit(of)

    cf = sub.add_parser("cfpb", help="CFPB Consumer Complaint Database search and narratives")
    cf.add_argument("query", nargs="?", default="", help="full-text search across complaint narratives")
    cf.add_argument("--company", help="exact company name filter")
    cf.add_argument("--product", help="product category filter")
    cf.add_argument("--state", help="two-letter state filter")
    _limit(cf)

    ic = sub.add_parser("icij", help="ICIJ Offshore Leaks bulk SQLite database")
    ic.add_argument("query", help="entity, officer, or intermediary name")
    ic.add_argument("--type", dest="node_type", choices=["all", "entity", "officer", "intermediary"],
                    default="all", help="node type filter (default: all)")
    ic.add_argument("--jurisdiction", help="jurisdiction substring filter (e.g. British Virgin Islands)")
    ic.add_argument("--dataset", help="source leak dataset filter (e.g. Panama Papers)")
    ic.add_argument("--refresh", action="store_true", help="force re-download of bulk ICIJ archive")
    ic.add_argument("--cache-dir", help="local bulk index cache directory")
    _limit(ic)

    br = sub.add_parser("brokers", help="State statutory data-broker registries (CA, VT, TX, OR)")
    br.add_argument("query", help="company name, DBA, or domain")
    br.add_argument("--state", default="all", help="state code (CA, VT, TX, OR, or all)")
    br.add_argument("--exact", action="store_true", help="exact normalized name/DBA match only")
    br.add_argument("--refresh", action="store_true", help="force re-download of state broker CSV feeds")
    br.add_argument("--cache-dir", help="local bulk index cache directory")
    _limit(br)

    gd = sub.add_parser("gdelt", help="GDELT DOC 2.0 global news article discovery API")
    gd.add_argument("query", help="search phrase or keywords")
    gd.add_argument("--domain", help="restrict to domain (domain:...)")
    gd.add_argument("--country", help="source country filter (sourcecountry:...)")
    gd.add_argument("--language", help="source language filter (sourcelang:...)")
    gd.add_argument("--timespan", help="window such as 7d, 24h, 3m")
    _limit(gd)

    inv = sub.add_parser("investigate", help="cross-source sweep with automatic CIK/EIN/UEI/domain pivots")
    inv.add_argument("query", help="target entity, contractor, or organization name")
    inv.add_argument("--sources", help="comma-separated sources to query (default: core investigative suite)")
    inv.add_argument("--domain", help="optional domain to include crtsh, wayback, and TLS subdomain pivots")
    inv.add_argument("--include-cold-bulk", action="store_true",
                     help="download/query un-warmed bulk sources (fara, sanctions, icij) instead of skipping them")
    _limit(inv, default=5)

    bk = sub.add_parser("bulk", help="inspect or pre-warm local SQLite bulk source indexes (fara, sanctions, icij, brokers, fec)")
    bks = bk.add_subparsers(dest="bulk_cmd", required=True)
    bks.add_parser("status", help="read-only readiness status of local bulk SQLite indexes")
    bkw = bks.add_parser("warm", help="download and build local SQLite bulk index(es) before investigating")
    bkw.add_argument("sources", nargs="*", help="bulk source names (default: investigate suite fara sanctions icij)")
    bkw.add_argument("--all", action="store_true", help="warm all 5 bulk sources (fara, sanctions, icij, brokers, fec)")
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
    ski.add_argument("--target", choices=["claude", "codex", "cursor", "antigravity"], default="claude",
                     help="agent client skill directory preset (default: claude)")
    ski.add_argument("--dir", dest="target_dir", help="custom destination skill folder (overrides --target)")
    ski.add_argument("--force", action="store_true", help="overwrite existing installed skill files")

    b = sub.add_parser("browser", help="fetch a public-records page with a real browser")
    b.add_argument("url")
    b.add_argument("--headed", action="store_true", help="visible browser (passes most gates)")
    b.add_argument("--wait-ms", type=int, default=4000)
    b.add_argument("--save", help="write the HTML here and archive it")

    g = sub.add_parser("gate", help="humanomation: list, inspect, resume, and cancel human gates")
    gs = g.add_subparsers(dest="gate_cmd", required=True)
    gl = gs.add_parser("list", help="list gate jobs (default: awaiting_human)")
    gl.add_argument("--state", choices=["awaiting_human", "done", "cancelled", "all"],
                    default="awaiting_human", help="filter gates by state (default: awaiting_human)")
    gl.add_argument("--source", default=None, help="optional source filter")
    gg = gs.add_parser("get", help="inspect a gate job by resume_token")
    gg.add_argument("token", help="gate resume_token")
    gu = gs.add_parser("ui", help="open the gate worklist in a browser (easiest path)")
    gu.add_argument("--port", type=int, default=8787)
    gu.add_argument("--no-open", action="store_true", help="print the URL, do not launch a browser")
    gr = gs.add_parser("resume"); gr.add_argument("token"); gr.add_argument("--file", action="append")
    gc = gs.add_parser("cancel", help="dismiss one gate by token, or bulk-cancel by --older-than / --source")
    gc.add_argument("token", nargs="?", default=None, help="gate token to cancel")
    gc.add_argument("--older-than", dest="older_than",
                    help="bulk-cancel gates older than duration (e.g. 30d, 24h, 60m)")
    gc.add_argument("--source", help="bulk-cancel gates from this source")
    gc.add_argument("--reason", default="", help="reason recorded in the ledger")

    ex = sub.add_parser("extract", help="local dynamic filtering: fields, not pages")
    ex.add_argument("target", help="URL or local file")
    ex.add_argument("--grep", action="append", help="regex; repeatable. Returns matching passages only")
    ex.add_argument("--ids", action="store_true", help="extract government identifiers")
    ex.add_argument("--tables", action="store_true", help="extract tables as rows")
    ex.add_argument("--text", action="store_true", help="readable text, chrome stripped")
    ex.add_argument("--max-chars", type=int, default=None,
                    help="max text characters (0 for unlimited; default: 12000 in terminal, unlimited with --json)")
    ex.add_argument("--no-truncate", action="store_true",
                    help="print full extracted text in terminal without display truncation (alias for --max-chars 0)")
    ex.add_argument("--browser", action="store_true", help="fetch via browser tier")
    ex.add_argument("--no-ocr", action="store_true",
                    help="do not OCR a scanned PDF; report it as unreadable instead")
    ex.add_argument("--ocr-pages", type=int, default=50,
                    help="page cap when OCR is used (default 50)")

    rec = sub.add_parser("record", help="fetch the FULL upstream record behind a result")
    rec.add_argument("record_id", nargs="?",
                     help="record_id from a result's meta (e.g. courtlistener:5409345)")
    rec.add_argument("--list", action="store_true", help="list stored records")
    rec.add_argument("--source", help="filter --list by source")
    rec.add_argument("--query", help="filter --list by the query that produced it")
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
    fb = sub.add_parser(
        "feedback",
        help="append a timestamped friction note to FEEDBACK.local.md (or $PROVISO_FEEDBACK); see docs/feedback.md")
    fb.add_argument("text", nargs="+",
                    help="what you tried, what happened, what you expected (use '-' to read stdin)")
    fb.add_argument("--severity", choices=["low", "medium", "high"], help="how much it cost you")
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

    # Dynamic top-level subcommands registered AFTER built-ins so reserved names can never collide
    from .core.registry import all_specs as _reg_all_specs
    _dynamic_plugins: dict[str, object] = {}
    for _sp in _reg_all_specs():
        if _sp.run is not None and _sp.name not in sub.choices:
            _dp = sub.add_parser(_sp.name, help=f"[plugin:{_sp.pack}] {_sp.summary}")
            _dp.add_argument("query", nargs="?", default="", help=f"query for {_sp.name}")
            seen_flags: set[str] = set()
            if _sp.driver in ("socrata", "arcgis"):
                seen_flags.add("--where")
                _has_where = any("--where" in (ag.flags or ()) for ag in (_sp.args or ()))
                if not _has_where:
                    _dp.add_argument("--where", help="optional SoQL / ArcGIS SQL WHERE filter")
            for _arg in (_sp.args or ()):
                _kw: dict[str, object] = {"help": _arg.help, "default": _arg.default}
                if _arg.action is not None:
                    _kw["action"] = _arg.action
                else:
                    if _arg.type is not None:
                        _kw["type"] = _arg.type
                    if _arg.choices is not None:
                        _kw["choices"] = _arg.choices
                if not any(f in seen_flags for f in (_arg.flags or ())):
                    _dp.add_argument(*_arg.flags, dest=_arg.dest_name(), **_kw)
                    seen_flags.update(_arg.flags or ())
            _limit(_dp)
            _dynamic_plugins[_sp.name] = _sp

    return p, _dynamic_plugins


def main(argv=None) -> int:
    p, _dynamic_plugins = build_parser()

    _raw_argv = list(sys.argv[1:] if argv is None else argv)
    if "--" in _raw_argv:
        _dd = _raw_argv.index("--")
        _head, _tail = _raw_argv[:_dd], _raw_argv[_dd:]
    else:
        _head, _tail = _raw_argv, []

    _hoisted: list[str] = []
    _rest: list[str] = []
    _idx = 0
    _VALUE_FLAGS = _collect_value_flags(p) - {"--wait-max"}
    while _idx < len(_head):
        _tok = _head[_idx]
        if _tok in ("--json", "--no-cache", "--wait"):
            if _tok not in _hoisted:
                _hoisted.append(_tok)
            _idx += 1
        elif _tok == "--wait-max" and _idx + 1 < len(_head):
            _hoisted.extend([_tok, _head[_idx + 1]])
            _idx += 2
        elif _tok.startswith("--wait-max="):
            _hoisted.append(_tok)
            _idx += 1
        elif _tok in _VALUE_FLAGS and _idx + 1 < len(_head):
            _rest.extend([_tok, _head[_idx + 1]])
            _idx += 2
        else:
            _rest.append(_tok)
            _idx += 1
    _argv = _hoisted + _rest + _tail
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

    if a.cmd == "feedback":
        # Before `Store()` below: logging friction must not open or create a store.
        from .core import feedback as _feedback
        text = sys.stdin.read() if a.text == ["-"] else " ".join(a.text)
        try:
            res = _feedback.append_entry(text, a.severity)
        except (ValueError, OSError) as e:
            print(f"feedback: {e}", file=sys.stderr)
            return EXIT_USAGE
        if res["tracked"]:
            print(f"feedback: {res['path']} is in a git checkout and not ignored; raw notes may "
                  "name your task and local paths. Ignore it or set PROVISO_FEEDBACK.",
                  file=sys.stderr)
        if a.json:
            print(json.dumps({"path": res["path"], "created": res["created"]}, indent=2))
        else:
            print(f"Appended to {res['path']}")
        return 0

    if a.cmd == "config":
        # Before `Store()` below: config management must never create or open store.db.
        from .core import config as _cfg
        from .core.http import contact_email_info, using_placeholder_sec_ua
        if a.config_cmd == "show":
            p_cfg = _cfg.config_path()
            vals = _cfg.load_config()
            email, src = contact_email_info()
            rep = {
                "path": str(p_cfg),
                "exists": p_cfg.is_file(),
                "values": vals,
                "effective": {
                    "contact_email": email,
                    "contact_email_source": src,
                    "placeholder_sec_ua": using_placeholder_sec_ua(),
                },
            }
            if a.json:
                print(json.dumps(rep, indent=2))
            else:
                print(f"config:   {rep['path']} ({'exists' if rep['exists'] else 'not created'})")
                print(f"contact:  {email} (source={src}, placeholder={rep['effective']['placeholder_sec_ua']})")
                if vals:
                    for k, v in sorted(vals.items()):
                        print(f"  {k} = {v}")
            return 0
        if a.config_cmd == "set":
            try:
                p_cfg, vals = _cfg.set_config_value(a.key, a.value)
            except (ValueError, OSError) as e:
                print(f"config set: {e}", file=sys.stderr)
                return EXIT_USAGE
            if a.json:
                print(json.dumps({"path": str(p_cfg), "values": vals}, indent=2))
            else:
                print(f"Updated {p_cfg}: {a.key} -> {vals}")
            return 0
        if a.config_cmd == "unset":
            try:
                p_cfg, vals = _cfg.unset_config_value(a.key)
            except (ValueError, OSError) as e:
                print(f"config unset: {e}", file=sys.stderr)
                return EXIT_USAGE
            if a.json:
                print(json.dumps({"path": str(p_cfg), "values": vals}, indent=2))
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
                state = "WARM" if st["bulk_ready"] else "COLD"
                sz = f", {st['index_bytes']} bytes" if st["index_db_exists"] else ""
                print(f"  {src_name:<12} {state:<5} ({st['cache_dir']}{sz})")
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
            spec = get_spec(a.source)
            if spec is None:
                known = ", ".join(s.name for s in all_specs())
                print(f"sources: unknown source {a.source!r} (known: {known})", file=sys.stderr)
                return EXIT_USAGE
            specs = [spec]
        else:
            if a.pack and a.pack.strip().lower() not in known_packs():
                valid = ", ".join(sorted(known_packs()))
                print(f"sources: unknown pack {a.pack!r} (valid: {valid})", file=sys.stderr)
                return EXIT_USAGE
            specs = all_specs(pack=a.pack)
        if a.json:
            if a.brief:
                payload = specs[0].to_brief_dict() if a.source else [s.to_brief_dict() for s in specs]
            else:
                payload = specs[0].to_dict() if a.source else [s.to_dict() for s in specs]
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
                    bulk_tag = f" [bulk: {'warm' if st['bulk_ready'] else 'cold'}]"
                print(f"{s.name:<15} pack={s.pack:<20} tier={s.tier}  driver={s.driver:<7} auth={auth}{bulk_tag} — {s.summary}")
            return 0
        from .core.bulk import inspect_bulk_status
        print("== Registered sources & epistemic boundaries ==\n")
        for s in specs:
            exact = ("yes" if s.exact_match_supported is True
                     else "no (FUZZY)" if s.exact_match_supported is False
                     else "query-dependent")
            cnt = "yes (countable)" if s.counts else "no (not countable)"
            bulk_tag = ""
            if s.driver == "bulk":
                st = inspect_bulk_status(s.name)
                bulk_tag = f" [bulk: {'warm' if st['bulk_ready'] else 'cold'}]"
            print(f"{s.name:<15} [{s.policy_name}]{bulk_tag} — {s.summary}")
            print(f"  corpus:       {s.corpus}")
            print(f"  counts:       {cnt}   |   exact match: {exact}")
            if s.requires_key:
                print(f"  auth/key:     {s.requires_key}")
            print(f"  NOT searched: {'; '.join(s.not_searched)}")
            for c_ in s.caveats:
                print(f"  caveat:       !! {c_}")
            print()
        return 0

    if a.cmd == "store" and a.store_cmd == "migrate":
        # Before `Store()` below: opening the default store would create the
        # very target this command refuses to overwrite.
        from pathlib import Path
        from .core import migrate as _migrate
        try:
            rep = _migrate.migrate(Path(a.to) if a.to else None, dry_run=a.dry_run)
        except _migrate.MigrationError as e:
            print(f"store migrate: {e}", file=sys.stderr)
            return EXIT_NO_LOCAL_DATA if e.code == "no-legacy" else (
                EXIT_USAGE if e.code == "target-exists" else EXIT_INTERNAL_ERROR)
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
            import shutil as _shutil
            from .mcp_server import skill_asset_dir

            src_dir = skill_asset_dir()
            if not (src_dir / "SKILL.md").is_file():
                print("skill install: bundled proviso-usage skill not found", file=sys.stderr)
                return EXIT_INTERNAL_ERROR

            target_map = {
                "claude": _SkillPath.home() / ".claude" / "skills" / "proviso-usage",
                "codex": _SkillPath.home() / ".codex" / "skills" / "proviso-usage",
                "cursor": _SkillPath.home() / ".cursor" / "skills" / "proviso-usage",
                "antigravity": _SkillPath.home() / ".gemini" / "antigravity" / "skills" / "proviso-usage",
            }
            dest_dir = _SkillPath(a.target_dir).expanduser() if a.target_dir else target_map[a.target]
            if (dest_dir / "SKILL.md").exists() and not a.force:
                print(
                    f"skill install: {dest_dir} already contains SKILL.md (re-run with --force to overwrite)",
                    file=sys.stderr,
                )
                return EXIT_USAGE

            dest_dir.mkdir(parents=True, exist_ok=True)
            copied: list[str] = []
            _shutil.copy2(src_dir / "SKILL.md", dest_dir / "SKILL.md")
            copied.append(str(dest_dir / "SKILL.md"))
            ref_src = src_dir / "references"
            if ref_src.is_dir():
                ref_dst = dest_dir / "references"
                ref_dst.mkdir(parents=True, exist_ok=True)
                for f in sorted(ref_src.iterdir()):
                    if f.is_file() and f.name != "feedback-protocol.md":
                        _shutil.copy2(f, ref_dst / f.name)
                        copied.append(str(ref_dst / f.name))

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
                print(f"mcp --args: invalid JSON: {e}", file=sys.stderr)
                return EXIT_USAGE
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
        if getattr(a, "wait", False):
            limiter.wait_for_spacing = True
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
        )
        if a.json:
            print(json.dumps(report, indent=2, default=str))
        else:
            print(_inv.format_investigation_report(report))
        summ = report["summary"]
        if summ["hit_sources"]:
            return EXIT_HIT
        if not summ["is_complete"]:
            return EXIT_ACCESS_BLOCKER
        if summ["verified_absence_sources"]:
            return EXIT_VERIFIED_ABSENCE
        return 0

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
        from .core.investigate import _invoke_plugin_run
        if a.plugin_cmd in ("enable", "disable"):
            enable = a.plugin_cmd == "enable"
            try:
                enabled_list = set_pack_enabled(a.pack, enable)
            except ValueError as e:
                print(f"plugin {a.plugin_cmd}: {e}", file=sys.stderr)
                return EXIT_USAGE
            opt_rows = available_optional_plugins()
            if a.json:
                print(json.dumps({
                    "action": a.plugin_cmd,
                    "pack": a.pack.strip().lower(),
                    "enabled_packs": enabled_list,
                    "optional_plugins": opt_rows,
                }, indent=2))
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
                valid = ", ".join(sorted(known_packs()))
                print(f"plugin list: unknown pack {a.pack!r} (valid: {valid})", file=sys.stderr)
                return EXIT_USAGE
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
            if a.json:
                payload = {"passed": all_ok, "reports": reports}
                if not a.source:
                    payload["load_errors"] = load_errs
                print(json.dumps(payload, indent=2))
                return 0 if all_ok else EXIT_INTERNAL_ERROR
            for r in reports:
                status = "PASS" if r["passed"] else "FAIL"
                print(f"[{status}] {r['name']:<20} (origin={r.get('origin','?')}, driver={r.get('driver','?')})")
                for ck, ok in (r.get("checks") or {}).items():
                    print(f"       {'ok' if ok else '!!'} {ck}")
                if r.get("live"):
                    lv = r["live"]
                    print(f"       live: {lv.get('live_outcome')} ({lv.get('live_elapsed_ms')}ms)")
                for err in (r.get("errors") or []):
                    print(f"       ERROR: {err}")
            for le in load_errs:
                print(f"[LOAD ERROR] {le['origin']}: {le['error']}", file=sys.stderr)
            return 0 if all_ok else EXIT_INTERNAL_ERROR
        if a.plugin_cmd == "run":
            spec = get_spec(a.name)
            if spec is None and (a.name.endswith(".json") or _PlugPath(a.name).expanduser().is_file()):
                try:
                    spec = load_manifest_file(a.name)
                except Exception as e:
                    print(f"plugin run: failed to load manifest file {a.name!r}: {e}", file=sys.stderr)
                    return EXIT_USAGE
            if spec is None or spec.run is None:
                disc = plugins_dir()
                print(
                    f"plugin run: {a.name!r} is not a runnable manifest/callable plugin "
                    f"(searched {disc} and built-in plugins; set PROVISO_PLUGINS_DIR=<dir> "
                    f"or pass a path/to/manifest.json)",
                    file=sys.stderr,
                )
                return EXIT_USAGE
            extra_opts: dict[str, object] = {"where": a.where} if a.where is not None else {}
            for raw_opt in (a.opt or []):
                if "=" not in raw_opt:
                    print(f"plugin run: --opt must be KEY=VALUE, got {raw_opt!r}", file=sys.stderr)
                    return EXIT_USAGE
                ok_k, ok_v = raw_opt.split("=", 1)
                extra_opts[ok_k.strip().replace("-", "_")] = ok_v
            return _emit(
                _invoke_plugin_run(
                    spec.run,
                    a.query,
                    limit=a.limit or 20,
                    store=store,
                    limiter=limiter,
                    use_cache=use_cache,
                    extra=extra_opts,
                ),
                a.json,
                a.limit,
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
                    print(f"plugin init --discover: {e}", file=sys.stderr)
                    return EXIT_USAGE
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
                print(f"plugin init: {e}", file=sys.stderr)
                return EXIT_USAGE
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
                                            "render_backend": backend})]), a.json)

    if a.cmd == "gate":
        from .core import gates
        if a.gate_cmd == "ui":
            from .core.gateui import serve
            return serve(store, open_browser=not a.no_open, port=a.port)
        if a.gate_cmd == "list":
            rows = gates.list_gates(store, state=a.state, source=a.source)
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
                print(f"gate get: no gate with token {a.token!r}", file=sys.stderr)
                return EXIT_NO_LOCAL_DATA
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
                    print(f"gate cancel: {e}", file=sys.stderr)
                    return EXIT_USAGE
            cancelled, err = gates.cancel(store, a.token, older_than_s=older_s,
                                          source=a.source, reason=a.reason)
            if err:
                code = EXIT_USAGE if "specify a gate token" in err else EXIT_INTERNAL_ERROR
                print(f"ERROR: {err}", file=sys.stderr)
                return code
            if a.json:
                print(json.dumps({"cancelled": cancelled, "count": len(cancelled)}, indent=2))
            else:
                if not cancelled:
                    print("No matching open gates to cancel.")
                    return EXIT_NO_LOCAL_DATA
                print(f"Cancelled {len(cancelled)} gate(s): {', '.join(cancelled)}")
            return 0
        res, err = gates.resume(store, a.token, a.file or [])
        if err:
            print(f"ERROR: {err}"); return EXIT_INTERNAL_ERROR
        return _emit(res, a.json)

    if a.cmd == "extract":
        from .core import extract as _x
        from .core.http import fetch as _fetch

        unlimited = bool(a.no_truncate or a.max_chars == 0)
        extract_max_chars = 0 if (unlimited or a.max_chars is None) else a.max_chars
        display_cap: int | None = None if unlimited else (
            a.max_chars if a.max_chars is not None else _x.DEFAULT_EXTRACT_MAX_CHARS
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
            fetch_wait_s=FETCH_WAIT_S,
            min_visible_chars=EXTRACT_MIN_VISIBLE_CHARS,
            http_fetch=_fetch,
            read_pdf_fn=_read_pdf,
        )
        if res.get("file_not_found"):
            print(f"extract: file not found: {res['file_not_found']}", file=sys.stderr)
            return EXIT_NO_LOCAL_DATA
        if res.get("outcome") is not None:
            return _emit(res["outcome"], a.json)

        payload = res["payload"]
        _pdf_provenance = res["pdf_provenance"]
        _render_backend = res["render_backend"]
        _archived = res.get("archived")
        _visible = res["visible"]
        stats = res["stats"]
        if a.json:
            out_j = {"target": a.target, **payload, "savings": stats}
            if _archived:
                out_j["archived"] = _archived
            print(json.dumps(out_j, indent=2, default=str))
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
            if "matches" in payload and not [m for m in payload["matches"]
                                             if m["pattern"] != "__truncated__"]:
                pats = ", ".join(repr(x) for x in (a.grep or []))
                print(f"  NO MATCHES for {pats} in {max(1, _visible // _x.CHARS_PER_TOKEN):,} tokens "
                      "of visible text.\n  This is an absence IN THIS DOCUMENT ONLY -- the "
                      "document was read, the terms are not in it.")
            for m in payload.get("matches", []):
                if m["pattern"] == "__truncated__":
                    print(f"  !! {m['context']}")
                    continue
                print(f"  [{m['pattern']}] ...{m['context']}...")
            if payload.get("identifiers") and (_pdf_provenance or {}).get("ocr"):
                print("  !! identifiers below came from OCR -- verify each against "
                      "the page image before citing")
            for k, v in (payload.get("identifiers") or {}).items():
                print(f"  {k:14} {', '.join(v[:10])}")
            for i, t in enumerate(payload.get("tables", [])[:5], 1):
                print(f"  table {i}: {len(t)} rows | {' | '.join(t[0][:5])}")
            if "text" in payload:
                txt = payload["text"]
                total_chars = int(payload.get("total_chars", len(txt)))
                shown = txt[:display_cap] if (display_cap is not None and len(txt) > display_cap) else txt
                print(shown)
                if total_chars > len(shown):
                    omitted = total_chars - len(shown)
                    print(f"\n[TRUNCATED for display: {total_chars:,} chars total, "
                          f"{omitted:,} not shown. Use --json or --max-chars 0 (--no-truncate) "
                          f"for the full text, or --max-chars N to raise this cap.]")
        return 0

    if a.cmd == "record":
        if a.list or not a.record_id:
            rows = store.find_records(source=a.source, query=a.query)
            if a.json:
                print(json.dumps(rows, indent=2, default=str)); return 0
            if not rows:
                print("No stored records. They are written as searches run."); return EXIT_NO_LOCAL_DATA
            print(f"{len(rows)} record(s):\n")
            for r in rows:
                print(f"  {r['record_id']:44} {r['source']:16} {r['query'][:40]}")
            return 0

        rec = store.get_record(a.record_id)
        if not rec:
            print(f"No record {a.record_id!r}. List with: proviso record --list",
                  file=sys.stderr)
            return EXIT_NO_LOCAL_DATA
        payload = rec["payload"]
        if a.fields:
            want = [f.strip() for f in a.fields.split(",") if f.strip()]
            payload = {k: v for k, v in payload.items() if k in want}
        if a.json:
            print(json.dumps({**rec, "payload": payload}, indent=2, default=str))
        else:
            print(f"== Record == {rec['record_id']}")
            print(f"source: {rec['source']}   query: {rec['query']}\n")
            for k, v in sorted(payload.items()):
                if v in (None, "", [], {}):
                    continue
                print(f"  {k:26} {str(v)[:150]}")
        return 0

    if a.cmd == "limits":
        from .core.limits import HOST_PREFIX, POLICIES, bucket_for_url, effective_policy
        if a.action:
            name = a.source or ""
            if name.startswith(("http://", "https://")):
                name = bucket_for_url(name)
            if name not in POLICIES and not name.startswith(HOST_PREFIX):
                print(f"limits {a.action}: unknown source {a.source!r} "
                      f"(known: {', '.join(sorted(POLICIES))}, or a URL)", file=sys.stderr)
                return EXIT_USAGE
            if a.action == "block":
                from .core.http import retry_after_seconds
                import time as _t
                secs = retry_after_seconds(a.retry_after)
                store.block_until(name, _t.time() + secs, "HTTP 429 (reported by an external tool)")
                print(json.dumps({"source": name, "blocked_for_s": secs}) if a.json
                      else f"{name}: blocked for every process for {secs}s")
                return 0
            ok, retry, why = limiter.reserve(name)
            if ok:
                print(json.dumps({"source": name, "reserved": True}) if a.json
                      else f"{name}: reserved one call")
                return 0
            import math
            from .core.results import Coverage as _Cv
            return _emit(RateLimited(
                query=f"limits reserve {name}",
                coverage=_Cv(queried=[name], rate_limited=[name]), source=name,
                retry_after_s=math.ceil(retry) if retry else None, detail=why), a.json)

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
            print(
                f"bulk warm: unknown bulk source(s) {', '.join(bad)} "
                f"(valid: {', '.join(_bulk.ALL_BULK_SOURCES)})",
                file=sys.stderr,
            )
            return EXIT_USAGE
        try:
            cycles_tuple = tuple(int(c.strip()) for c in str(a.cycles).split(",") if c.strip()) or (2024,)
        except ValueError:
            print(f"bulk warm: invalid --cycles {a.cycles!r}; expected comma-separated years (e.g. 2024)", file=sys.stderr)
            return EXIT_USAGE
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
                print(f"store prune: {e}", file=sys.stderr)
                return EXIT_USAGE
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
        print(f"proviso: internal error: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        print("This is a TOOL FAILURE, not a finding about the world.",
              file=sys.stderr)
        return EXIT_INTERNAL_ERROR


if __name__ == "__main__":
    sys.exit(cli())
