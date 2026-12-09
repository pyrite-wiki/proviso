"""Senate LDA — lobbying disclosure filings (LD-1/LD-2), keyless.

Probed 2026-09-29 (issue #19, following #7's "re-probe before trusting the
tier" rule — #7 had filed LDA as Tier 5, interactive/blocked). It is not:
`lda.senate.gov` 301-redirects to `https://lda.gov/api/v1/`, which answers
plain, unauthenticated JSON —
`/filings/?client_name=<name>&filing_year=<yyyy>&page_size=50`. No key, no
browser, no session.

The research question this answers: **did a registrant's LD-2 name a specific
bill, in a given year or range** — "no LD-2 naming H.R. N for client X in
years Y-Z" is the negative a draft needs before it can claim a bill was not
lobbied. `client_name` / `registrant_name` are case-insensitive SUBSTRING
matches (verified: `client_name=Purdue` also returns Purdue Research
Foundation and Purdue University), not an exact-entity lookup — so a result's
own `meta.client` / `meta.registrant` must be checked, the same discipline
usaspending's recipient-name caveat already asks for.

`--bill` filters client-side: the API has no bill-text search, so every
filing in scope is fetched and each one's `lobbying_activities[].description`
is scanned for the bill number, spacing and periods normalized ("H.R. 2994",
"H.R.2994", "HR 2994" and "hr2994" all match the same filing).

Regression case (the one that got LDA re-probed): Purdue Pharma LP's 2008 Q1
and Q2 LD-2s name "National Pain Care Policy Act (H.R. 2994)".
"""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlencode

from ..core.limits import Limiter
from ..core.results import (AccessBlocker, Blocker, Coverage, Hit, Probe,
                            RateLimited, Result, absence_meta, replay_cached,
                            verified_absence)
from ..core.source import RecognizedEmpty, Unanswerable, json_rows, require_row_fields
from ..core.store import CachePoisoned, Store, cache_key, open_store

SOURCE = "lda"
API = "https://lda.gov/api/v1"

#: Electronic LD-2 filing was mandated by the Honest Leadership and Open
#: Government Act of 2007, building on the LDA's 1999 e-filing requirement.
#: Filings from before this are not in the API at all -- they are the
#: "paper-era" boundary named in every absence below.
COVERAGE_START_YEAR = 1999

#: lda.gov paginates like a standard DRF list view. 5 pages * 50 is enough
#: headroom for any one registrant/client across a multi-year range (Purdue
#: Pharma's busiest year was 4 filings); a query that still has more after
#: that is named as a partial read rather than silently truncated.
DEFAULT_PAGE_SIZE = 50
MAX_PAGES = 5

#: A human-entered bill reference, loosely punctuated: "H.R. 2994", "HR2994",
#: "H.R.2994", "S. 2160", "H.Res. 123", "S.Res. 45". Chamber letters, then an
#: optional trailing period before the number.
_BILL_RE = re.compile(
    r"^\s*(H\.?\s*RES\.?|S\.?\s*RES\.?|H\.?\s*R\.?|S\.?)\s*\.?\s*(\d+)\s*$", re.I)


def _parse_bill(bill: str):
    """('HR'|'S'|'HRES'|'SRES', '2994') from a human string, or None if unrecognised."""
    m = _BILL_RE.match((bill or "").strip())
    if not m:
        return None
    chamber = re.sub(r"[.\s]", "", m.group(1)).upper()
    return chamber, m.group(2)


def _bill_pattern(chamber: str, number: str) -> re.Pattern:
    """A regex that finds `chamber number` in free text regardless of spacing/periods.

    Built letter-by-letter so "H.R. 2994", "H R 2994" and "HR2994" all match
    the same compiled pattern -- LD-2 descriptions use all three in the wild.
    `(?!\\d)` stops "H.R. 2994" from matching inside "H.R. 29945".
    """
    letters = list(chamber)
    parts = []
    for i, ch in enumerate(letters):
        parts.append(re.escape(ch))
        if i < len(letters) - 1:
            parts.append(r"\.?\s*")
    chamber_pat = "".join(parts)
    return re.compile(rf"(?<![A-Za-z0-9]){chamber_pat}\.?\s*{number}(?!\d)", re.I)


def _activity_matches(filing: dict, pattern: re.Pattern) -> list[dict]:
    return [a for a in (filing.get("lobbying_activities") or [])
            if isinstance(a, dict) and pattern.search(a.get("description") or "")]


_PERIOD_LABELS: dict[str, str] = {
    "first_quarter": "Q1",
    "second_quarter": "Q2",
    "third_quarter": "Q3",
    "fourth_quarter": "Q4",
    "q1": "Q1",
    "q2": "Q2",
    "q3": "Q3",
    "q4": "Q4",
    "mid_year": "mid-year",
    "mid-year": "mid-year",
    "year_end": "year-end",
    "year-end": "year-end",
}

_PERIOD_DISPLAY_PREFIXES: tuple[tuple[str, str], ...] = (
    ("1st quarter", "Q1"),
    ("2nd quarter", "Q2"),
    ("3rd quarter", "Q3"),
    ("4th quarter", "Q4"),
    ("mid-year", "mid-year"),
    ("mid year", "mid-year"),
    ("year-end", "year-end"),
    ("year end", "year-end"),
)

_UNREPORTED_PERIODS = frozenset({"", "none", "null", "undetermined", "unknown", "n/a"})


def _format_period(filing: dict) -> str | None:
    """Normalize LDA filing_period / filing_period_display into a concise label.

    Returns None when the API omits the period or marks it undetermined (e.g.
    LD-1 registrations or legacy records without a reporting period).
    """
    raw = str(filing.get("filing_period") or "").strip()
    disp = str(filing.get("filing_period_display") or "").strip()
    year_str = str(filing.get("filing_year") or "").strip()

    for candidate in (raw, disp):
        low = candidate.lower()
        if not low or low in _UNREPORTED_PERIODS or (year_str and low == year_str):
            continue
        if low in _PERIOD_LABELS:
            return _PERIOD_LABELS[low]
        for prefix, label in _PERIOD_DISPLAY_PREFIXES:
            if low.startswith(prefix):
                return label
        return candidate
    return None


def _filing_result(filing: dict, matched: list[dict] | None) -> Result:
    client = (filing.get("client") or {}).get("name") or "?"
    registrant = (filing.get("registrant") or {}).get("name") or "?"
    uuid = filing.get("filing_uuid") or ""
    period_label = _format_period(filing)
    year = filing.get("filing_year")
    year_str = str(year) if year not in (None, "") else ""
    ftype = (filing.get("filing_type_display") or filing.get("filing_type") or "").strip()
    if period_label and year_str:
        when = f"{period_label} {year_str}"
        parens = [ftype] if ftype else []
    elif period_label:
        when = period_label
        parens = [ftype] if ftype else []
    elif year_str:
        when = year_str
        parens = ["period not reported", *([ftype] if ftype else [])]
    else:
        when = ""
        parens = ["period/year not reported", *([ftype] if ftype else [])]
    suffix = f" ({'; '.join(parens)})" if parens else ""
    # Registrations (RR/RA) are form LD-1; activity reports are LD-2.
    is_reg = (str(filing.get("filing_type") or "").upper() in ("RR", "RA")
              or ftype.lower().startswith("registration"))
    form = "LD-1" if is_reg else "LD-2"
    ld2_part = f"{form} {when}{suffix}" if when else f"{form}{suffix}"
    issues = sorted({a.get("general_issue_code_display") for a in
                     (filing.get("lobbying_activities") or [])
                     if isinstance(a, dict) and a.get("general_issue_code_display")})
    if matched:
        snippet = " | ".join((a.get("description") or "")[:200].replace("\n", " ")
                             for a in matched[:2])
    else:
        snippet = ", ".join(issues[:4])
    return Result(
        url=filing.get("filing_document_url") or filing.get("url") or "",
        title=f"{client} — {registrant}: {ld2_part}",
        snippet=snippet,
        source=SOURCE, engines=[SOURCE], index_origin=["n/a"],
        meta={"record_id": f"{SOURCE}:{uuid}", "filing_uuid": uuid,
              "client": client, "registrant": registrant, "filing_year": year,
              "filing_period": filing.get("filing_period"),
              "filing_type": filing.get("filing_type"),
              "filing_type_display": ftype, "dt_posted": filing.get("dt_posted"),
              "filing_document_url": filing.get("filing_document_url"),
              "issues": issues,
              "matched_activities": [
                  {"description": a.get("description"),
                   "general_issue_code": a.get("general_issue_code_display")}
                  for a in (matched or [])],
              "income": filing.get("income"), "expenses": filing.get("expenses")},
    )


_NOT_SEARCHED = [
    f"LD-2 filings before {COVERAGE_START_YEAR} (lda.gov's electronic coverage start)",
    "LD-203 (semiannual lobbyist/registrant political contribution reports)",
    "paper-era filings never entered into the LDA electronic system",
]

_FUZZY_NAME_CAVEAT = (
    "client_name/registrant_name is a case-insensitive SUBSTRING match, not an "
    "exact-entity lookup -- querying 'Purdue' also returns Purdue Research "
    "Foundation and Purdue University. Check meta.client/meta.registrant on "
    "each result before attributing a filing.")

_AMENDMENT_CAVEAT = (
    "amendment filings (filing_type values like '1A') are not reconciled "
    "against the report they amend -- if a later amendment superseded one of "
    "these filings, that supersession is not flagged here.")


def search(client_name: str | None = None, registrant_name: str | None = None,
           years: list[int] | None = None, bill: str | None = None,
           store: Store | None = None, limiter: Limiter | None = None,
           use_cache: bool = True, page_size: int = DEFAULT_PAGE_SIZE,
           max_pages: int = MAX_PAGES):
    """Search LD-2 filings by client and/or registrant and year(s).

    `bill` filters client-side across every filing fetched; omit it to list
    filings themselves.
    """
    with open_store(store) as store:
        limiter = limiter or Limiter(store)
        years = sorted(set(years or []))

        pattern = None
        if bill:
            parsed = _parse_bill(bill)
            if parsed is None:
                return AccessBlocker(
                    query=bill,
                    coverage=Coverage(queried=[SOURCE], errored={SOURCE: "bad-bill-format"}),
                    mechanism=Blocker.WRONG_ID_TYPE, url=f"{API}/filings/",
                    detail=(f"{bill!r} does not look like a bill number. Expected a "
                            "form like 'H.R. 2994', 'S. 2160', 'H.Res. 123' or "
                            "'S.Res. 45' (spacing and periods are normalized)."))
            pattern = _bill_pattern(*parsed)

        who = ", ".join(x for x in (
            f"client={client_name!r}" if client_name else None,
            f"registrant={registrant_name!r}" if registrant_name else None) if x) or "?"
        years_txt = f"{years[0]}-{years[-1]}" if years else "all years"
        query = f"{who} years={years_txt}" + (f" bill={bill!r}" if bill else "")

        key = cache_key(SOURCE, query, bill=bill or "", page_size=page_size)
        if use_cache:
            entry = store.get_entry(key, with_meta=True)
            if entry is not None:
                replayed = replay_cached(query, entry[0], entry[1], source=SOURCE,
                                         searched=f"LDA filings ({query})", meta=entry[2])
                if replayed is not None:
                    return replayed

        params = []
        if client_name:
            params.append(("client_name", client_name))
        if registrant_name:
            params.append(("registrant_name", registrant_name))
        for y in years:
            params.append(("filing_year", str(y)))
        params.append(("page_size", str(page_size)))
        first_url = f"{API}/filings/?{urlencode(params)}"

        from ..core.http import DEFAULT_TRANSPORT, active_transport, fetch as http_fetch

        eff_tx = active_transport()
        fetch_call = (
            eff_tx.get
            if (eff_tx is not None and eff_tx is not DEFAULT_TRANSPORT)
            else http_fetch
        )

        filings: list[dict] = []
        pages_read = 0
        more = False
        api_total: int | None = None
        url = first_url
        t0 = time.time()
        shape_marker = "results: []"
        while url and pages_read < max_pages:
            allowed, retry, why = limiter.reserve(SOURCE)
            if not allowed:
                if retry and retry <= 5 and "min interval" in why:
                    time.sleep(retry)
                    allowed, retry, why = limiter.reserve(SOURCE)
                if not allowed:
                    return RateLimited(
                        query=query, coverage=Coverage(queried=[SOURCE], rate_limited=[SOURCE]),
                        source=SOURCE, retry_after_s=int(retry) if retry else None,
                        detail=(f"{why} -- read {pages_read} page(s) before stopping. "
                                "This is a PARTIAL read; do not report an absence from it."))

            body, blocked = fetch_call(url, source=SOURCE, query=query)
            limiter.note_outcome(SOURCE, blocked)
            if blocked:
                blocked.coverage = Coverage(queried=[SOURCE], errored={SOURCE: "blocked"},
                                            elapsed_ms=int((time.time() - t0) * 1000))
                return blocked

            try:
                data = json.loads(body)
            except (json.JSONDecodeError, TypeError) as e:
                return AccessBlocker(
                    query=query, coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
                    mechanism=Blocker.SERVER_ERROR, url=url,
                    detail=f"payload shape changed ({e}) -- the source may have altered its format")
            try:
                rows = json_rows(data, "results", total_key="count")
            except Unanswerable as e:
                return AccessBlocker(
                    query=query,
                    coverage=Coverage(queried=[SOURCE], errored={SOURCE: "not-an-answer"}),
                    mechanism=Blocker.SERVER_ERROR, url=url, detail=str(e))
            except ValueError as e:
                return AccessBlocker(
                    query=query, coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
                    mechanism=Blocker.SERVER_ERROR, url=url,
                    detail=f"payload shape changed ({e}) -- the source may have altered its format")

            if pages_read == 0:
                raw_cnt = data.get("count")
                if isinstance(raw_cnt, int) and not isinstance(raw_cnt, bool) and raw_cnt >= 0:
                    api_total = raw_cnt

            if isinstance(rows, RecognizedEmpty):
                shape_marker = rows.marker
                if pages_read == 0 and data.get("next"):
                    return AccessBlocker(
                        query=query,
                        coverage=Coverage(queried=[SOURCE], errored={SOURCE: "unread-pages"}),
                        mechanism=Blocker.SERVER_ERROR, url=url,
                        detail="page 1 returned no rows but the API reports a next page -- NOT an absence.")
            else:
                if any(not isinstance(r, dict) for r in rows):
                    return AccessBlocker(
                        query=query, coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
                        mechanism=Blocker.SERVER_ERROR, url=url,
                        detail="payload shape changed (a filing row is not an object) -- NOT an absence.")

            from ..core.archive import archive as _archive
            try:
                _archive(body.encode() if isinstance(body, str) else body,
                         f"lda_filings_{key}_p{pages_read}.json", url, "proviso:lda")
            except Exception:
                pass

            filings.extend(rows)
            pages_read += 1
            nxt = data.get("next")
            more = bool(nxt) and pages_read >= max_pages
            url = nxt if nxt and pages_read < max_pages else None

        for f in filings:
            try:
                store.put_record(f"{SOURCE}:{f.get('filing_uuid')}", SOURCE, query, f)
            except Exception:
                pass

        cov = Coverage(queried=[SOURCE], responsive=[SOURCE], indexes=["n/a"],
                       elapsed_ms=int((time.time() - t0) * 1000))

        not_searched = list(_NOT_SEARCHED)
        caveats = [_FUZZY_NAME_CAVEAT, _AMENDMENT_CAVEAT]
        if more:
            caveats.append(
                f"stopped at the {max_pages}-page cap ({pages_read * page_size} filings "
                "read) with more available upstream -- this is a PARTIAL read, not a "
                "complete one; narrow by registrant or year to close it")

        params_for_probe = {"client_name": client_name or "", "registrant_name": registrant_name or "",
                            "years": ",".join(map(str, years)) or "all", "bill": bill or ""}

        if bill:
            try:
                require_row_fields(filings, ("lobbying_activities",), source=SOURCE)
                activities = [
                    a for f in filings
                    for a in (f.get("lobbying_activities") or [])
                    if isinstance(a, dict)
                ]
                require_row_fields(activities, ("description",), source=SOURCE)
            except ValueError as e:
                return AccessBlocker(
                    query=query, coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
                    mechanism=Blocker.SERVER_ERROR, url=first_url,
                    detail=f"payload shape changed ({e}) -- the source may have altered its format")
            scored = [(f, _activity_matches(f, pattern)) for f in filings]
            hits = [(f, m) for f, m in scored if m]
            probes = [Probe(source=SOURCE, endpoint=f"{API}/filings/", query=query,
                            params=params_for_probe,
                            corpus="Senate LDA LD-2 filings (lda.gov/api/v1/filings/), "
                                   "lobbying_activities descriptions scanned client-side "
                                   "for the bill number",
                            result_count=len(hits), exact_match_supported=False, at=time.time())]
            if not hits:
                marker = (f"scanned {len(filings)} filings, 0 matched {bill}"
                          if filings else shape_marker)
                if use_cache:
                    try:
                        store.put(key, SOURCE, [], ttl_s=86400,
                                  meta=absence_meta(probes, not_searched, caveats, marker))
                    except CachePoisoned:
                        pass
                return verified_absence(
                    query, cov, f"no LD-2 naming {bill} for {who} in {years_txt}",
                    probes=probes, not_searched=not_searched, caveats=caveats)
            results = [_filing_result(f, m) for f, m in hits]
        else:
            probes = [Probe(source=SOURCE, endpoint=f"{API}/filings/", query=query,
                            params=params_for_probe,
                            corpus="Senate LDA LD-2 filings (lda.gov/api/v1/filings/)",
                            result_count=len(filings), exact_match_supported=False, at=time.time())]
            if not filings:
                if use_cache:
                    try:
                        store.put(key, SOURCE, [], ttl_s=86400,
                                  meta=absence_meta(probes, not_searched, caveats, shape_marker))
                    except CachePoisoned:
                        pass
                return verified_absence(
                    query, cov, f"no LD-2 filings for {who} in {years_txt}",
                    probes=probes, not_searched=not_searched, caveats=caveats)
            results = [_filing_result(f, None) for f in filings]

        for r in results:
            r.meta["search_caveats"] = list(caveats)
            if not bill and api_total is not None and r.meta.get("total_matches") is None:
                r.meta["total_matches"] = api_total

        if use_cache:
            try:
                store.put(
                    key,
                    SOURCE,
                    [r.__dict__ for r in results],
                    ttl_s=86400,
                    meta={"probes": [p.__dict__ for p in probes]},
                )
            except CachePoisoned as e:
                cov.cache_write_refused = str(e)

        return Hit(query=query, coverage=cov, results=results, probes=probes)
