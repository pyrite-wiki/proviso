"""Federal Register — rules, notices, and proclamations, with a real count.

The daily journal of federal agency action: proposed and final rules, notices,
executive orders, presidential proclamations. On a capture track this is where a
policy change becomes citable text with a date and a document number.

Unlike Crossref, its counts ARE measurements. `count` reflects documents matching
the query across the corpus, and the search is scoped to a defined body of
government documents rather than matching loosely across 150M records. "How many
Federal Register documents mention X, and when did they cluster" is a question
this can actually answer.

No key, no advertised limit.
"""
from __future__ import annotations

import json
from urllib.parse import urlencode

from ..core.limits import Limiter
from ..core.results import Blocker, Result
from ..core.source import RecognizedEmpty, Unanswerable, run_source
from ..core.store import Store, open_store

SOURCE = "federal_register"
API = "https://www.federalregister.gov/api/v1"

FIELDS = ["document_number", "title", "type", "abstract", "publication_date",
          "html_url", "pdf_url", "agencies", "excerpts", "action", "docket_ids",
          "regulation_id_numbers", "effective_on", "comments_close_on",
          "president", "executive_order_number"]

#: type= filters the API accepts (includes API-style aliases prorule/presdocu).
DOC_TYPES = {
    "rule": "RULE",
    "proposed": "PRORULE",
    "prorule": "PRORULE",
    "notice": "NOTICE",
    "presidential": "PRESDOCU",
    "presdocu": "PRESDOCU",
}


def _parse(body: str, query: str, page: int, store) -> list[Result]:
    """Rows plus the corpus-wide total.

    Unlike Crossref, `count` here is a MEASUREMENT -- the corpus is defined --
    so it rides on every Result as total_matches. Dropping it would turn "how
    many Federal Register documents mention X" into a per-page floor.
    """
    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        # run_source reports a ValueError from a parser as a blocked/errored
        # outcome, never as an absence: a payload shape change is not evidence
        # that a thing does not exist.
        raise ValueError(f"non-JSON response: {e}") from e

    if not isinstance(data, dict):
        raise ValueError(f"expected a JSON object, got {type(data).__name__}")
    # `count` is the positive marker: every search response carries it, and an
    # error body ({"errors": ...}) does not. `results` may be omitted when the
    # count is zero, so its absence alone is not treated as a shape change.
    total = data.get("count")
    rows = data.get("results")
    if rows is None:
        rows = []
    if not isinstance(rows, list):
        raise ValueError(f"`results` is {type(rows).__name__}, not a list")
    if not rows:
        if isinstance(total, bool) or not isinstance(total, int):
            raise ValueError(
                "no rows and no integer `count` in response "
                f"(keys: {', '.join(sorted(map(str, data))) or 'none'})")
        if total > 0:
            raise Unanswerable(
                f"the Federal Register reports {total} matching documents but page "
                f"{page} carries none -- a page past the end, NOT an absence. "
                "Re-run with --page 1.")
        return RecognizedEmpty("count: 0")
    total = total or 0
    out = []
    for r in rows:
        agencies = [a.get("name") for a in (r.get("agencies") or []) if a.get("name")]
        docnum = r.get("document_number") or ""
        rid = f"{SOURCE}:{docnum}"
        try:
            store.put_record(rid, SOURCE, query, r)
        except Exception:
            pass
        out.append(Result(
            url=r.get("html_url") or "",
            title=(r.get("title") or "")[:300],
            snippet=" | ".join(x for x in (
                r.get("type"), r.get("publication_date"),
                ", ".join(agencies[:2])) if x),
            source=SOURCE, engines=[SOURCE], index_origin=["n/a"],
            meta={"record_id": rid, "document_number": docnum,
                  "type": r.get("type"), "agencies": agencies,
                  "publication_date": r.get("publication_date"),
                  "effective_on": r.get("effective_on"),
                  "comments_close_on": r.get("comments_close_on"),
                  "docket_ids": r.get("docket_ids"),
                  "regulation_id_numbers": r.get("regulation_id_numbers"),
                  "executive_order_number": r.get("executive_order_number"),
                  "president": (r.get("president") or {}).get("name")
                               if isinstance(r.get("president"), dict) else r.get("president"),
                  "pdf_url": r.get("pdf_url"), "abstract": r.get("abstract"),
                  "total_matches": total, "page": page,
                  "returned_this_page": len(rows)},
        ))
    return out


#: The API 404s a zero-result search instead of returning an empty list.
#:
#: That is an ABSENCE, not a wall, and conflating them would be exactly the
#: error this package exists to prevent. Every other status stays a blocker --
#: a transient 503 was observed live mid-session.
#:
#: Declared to run_source rather than handled in an on_blocked callback, which
#: built the absence by hand with no probes, no not_searched and no caveats
#: ("Not found"), and left the 404 counted as a failure toward backoff. The
#: caveat is the honest limit of the reading: a 404 body is discarded by the
#: transport, so a moved endpoint is indistinguishable from a zero-result one.
_404_IS_ZERO_RESULTS = {Blocker.NOT_FOUND: (
    "This negative rests on an HTTP 404, which the Federal Register API returns "
    "for a search with no matches. A 404 for any other reason (a moved or "
    "renamed endpoint) would read the same; confirm with a query known to match "
    "before relying on it.")}


def search(query: str, doc_type: str | None = None, agency: str | None = None,
           date_from: str | None = None, date_to: str | None = None,
           per_page: int = 20, page: int = 1, store: Store | None = None,
           limiter: Limiter | None = None, use_cache: bool = True):
    """Search Federal Register documents. `count` is a real total."""
    # Resolve the store here rather than letting run_source default it, so the
    # parser has somewhere to persist full records even when the caller passed
    # nothing. Otherwise records vanish exactly for the simplest call sites.
    with open_store(store) as store:

        params = [("conditions[term]", query), ("per_page", str(per_page)),
                  ("page", str(page)), ("order", "newest")]
        params += [("fields[]", f) for f in FIELDS]
        if doc_type:
            t = DOC_TYPES.get(doc_type.lower(), doc_type.upper())
            params.append(("conditions[type][]", t))
        if agency:
            params.append(("conditions[agencies][]", agency))
        if date_from:
            params.append(("conditions[publication_date][gte]", date_from))
        if date_to:
            params.append(("conditions[publication_date][lte]", date_to))

        return run_source(
            query, source=SOURCE, url=f"{API}/documents.json?{urlencode(params)}",
            searched=f"federal register search for {query!r}",
            parse=lambda b: _parse(b, query, page, store),
            store=store, limiter=limiter, use_cache=use_cache,
            answer_on=_404_IS_ZERO_RESULTS,
            corpus=("Federal Register: proposed and final rules, notices, and "
                    "presidential documents. A defined corpus, so counts are "
                    "measurements rather than estimates."),
            exact_match_supported=False,
            not_searched=["agency actions never published in the Federal Register",
                          "the underlying rulemaking dockets on regulations.gov"],
            cache_params={"doc_type": doc_type, "agency": agency,
                          "date_from": date_from, "date_to": date_to,
                          "page": page, "per_page": per_page},
        )
