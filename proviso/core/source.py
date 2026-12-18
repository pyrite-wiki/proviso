"""One template for every source's outer shell.

Each source repeated the same ~20 lines: check cache, reserve a slot, fetch,
parse, return absence-or-hit. That duplication was not cosmetic -- it is why
`docs` computed a rate check and discarded it, and why the cached-absence
defect existed five times identically. A bug in the shell had to be fixed once
per source, and whichever bug the shell carried was copied into the next source
someone added.

Here the shell lives once. A source supplies only what is genuinely its own:
how to build the URL, and how to turn a response body into Results.
"""
from __future__ import annotations

import contextlib
from dataclasses import asdict
import math
import time
from typing import Any, Callable

from .limits import Limiter
from .results import (AccessBlocker, Blocker, Coverage, Hit, Outcome, Probe,
                      RateLimited, Result, absence_meta, replay_cached,
                      verified_absence)
from .session import FetchPlan, FetchStep, SourceSession, StepResult
from .store import CachePoisoned, Store, cache_key, open_store


class Unanswerable(ValueError):
    """The response was read, and it is not an answer to the question asked.

    Raised by a parser for a body that is well-formed but cannot support
    either a Hit or an absence: a total of 155 beside an empty page, a page
    number past the end of a listing. run_source reports it as a blocker with
    the parser's own sentence, since "payload shape changed" would misdescribe
    it.
    """


class RecognizedEmpty(list):
    """A parser's affirmative statement: "this is a valid response with zero results".

    The ONLY value a parser can return that run_source will certify as an
    absence. A plain empty list is refused, because it is also what a parser
    returns for a JSON error body, a bot-wall page served with a 200, or a
    payload whose results key was renamed -- every one of which used to be
    reported, and cached for a day, as "we searched and it is not there".

    `marker` names what was recognised (`results: []`, `count: 0`, the page's
    own no-records sentence). It is stored with the cached absence, so a
    replayed negative can only come from a response whose empty shape was
    positively identified.
    """

    def __init__(self, marker: str):
        super().__init__()
        if not marker or not str(marker).strip():
            raise ValueError("RecognizedEmpty needs the marker that was recognised")
        self.marker = str(marker)


def json_rows(data, key: str = "results", total_key: str | None = "count"):
    """Return `data[key]`, having checked that it can carry an answer.

    Raises ValueError when `data` is not an object or `key` is missing or not
    a list (an error body, a renamed field), and Unanswerable when the response
    reports a positive total beside an empty page -- that is truncation or a
    page past the end, not an absence. On a valid empty page it returns a
    RecognizedEmpty, so a parser that maps rows and returns early on
    `isinstance(rows, RecognizedEmpty)` cannot certify anything else.
    """
    if not isinstance(data, dict):
        raise ValueError(f"expected a JSON object, got {type(data).__name__}")
    if key not in data:
        raise ValueError(
            f"no `{key}` in response (keys: {', '.join(sorted(map(str, data))) or 'none'})")
    rows = data[key]
    if not isinstance(rows, list):
        raise ValueError(f"`{key}` is {type(rows).__name__}, not a list")
    if rows:
        return rows
    total = data.get(total_key) if total_key else None
    if isinstance(total, bool):
        total = None
    if isinstance(total, (int, float)) and total > 0:
        raise Unanswerable(
            f"the response reports {total_key}={total} but this page carries no rows "
            "-- truncation or a page past the end, NOT an absence. Re-run from the "
            "first page.")
    return RecognizedEmpty(f"{key}: []" + (f", {total_key}: {total}"
                                           if total_key and total is not None else ""))


def require_row_fields(rows, required: tuple[str, ...], *, source: str,
                       min_fraction: float = 0.5, any_of: bool = False) -> None:
    """Fail closed when upstream renames the row fields client-side filters read.

    Sources that download a list of rows and filter them in Python with
    ``row.get("field")`` silently drop every row if upstream renames a key,
    turning a schema change into a ``RecognizedEmpty`` / ``VerifiedAbsence``.
    Checking key presence across dict rows before filtering turns a renamed
    schema into ``ValueError`` (which ``run_source`` reports as an
    ``AccessBlocker``) instead of a silent false negative.

    A key counts as present when it exists in the row dict even if its value
    is empty or ``None`` (a missing key is the schema signal; an empty value
    is not). Zero dict rows is a no-op so each source's existing empty-corpus
    handling stays in charge.
    """
    n = 0
    n_ok = 0
    for r in rows:
        if not isinstance(r, dict):
            continue
        n += 1
        if any_of:
            ok = any(k in r for k in required)
        else:
            ok = all(k in r for k in required)
        if ok:
            n_ok += 1
    if n == 0:
        return
    if (n_ok / n) < min_fraction:
        raise ValueError(
            f"{source}: {n_ok}/{n} rows carry {required} -- upstream row schema changed; NOT an absence"
        )


def is_single_quoted_phrase(query: str) -> bool:
    """True when `query` is wrapped as a single exact phrase `"..."` with no inner quotes."""
    q = (query or "").strip()
    return len(q) >= 2 and q.startswith('"') and q.endswith('"') and '"' not in q[1:-1]


def ensure_exact_phrase(query: str, exact: bool = False) -> str:
    """Wrap `query` in double quotes when `exact=True`, avoiding nested `""...""` quotes."""
    q = (query or "").strip()
    if not exact or not q:
        return query
    if is_single_quoted_phrase(q):
        return q
    inner = q.strip('"').replace('"', " ").strip()
    return f'"{inner}"' if inner else query


def run_source(
    query: str,
    *,
    source: str,
    url: str,
    searched: str,
    parse: Callable[[str], list[Result]],
    store: Store | None = None,
    limiter: Limiter | None = None,
    use_cache: bool = True,
    index_origin: str = "n/a",
    cache_params: dict | None = None,
    ttl_s: int = 86400,
    headers: dict | None = None,
    verify=None,
    on_blocked=None,
    escalate: bool = False,
    absent_when=None,
    answer_on: dict[Blocker, str] | None = None,
    archive_as: str | None = None,
    exact_match_supported: bool | None = None,
    corpus: str = "",
    not_searched: list[str] | None = None,
    caveats: list[str] | None = None,
    transport=None,
):
    """Run one source end to end and return a typed Outcome.

    `parse` receives the response body and returns Results; raising
    ValueError from it means "the payload shape changed", which is reported as
    a blocked/errored outcome rather than an absence -- a parse failure is
    never evidence that a thing does not exist.

    AN ABSENCE NEEDS A POSITIVE MARKER. Zero rows is not one: it is also what
    a parser yields for an error body or a wall served with a 200. A
    VerifiedAbsence is returned only when (a) `parse` returns a
    RecognizedEmpty, (b) `absent_when(body)` matches the source's own
    no-records sentinel, or (c) the source declared the response status an
    answer through `answer_on`. A parser that returns a plain empty list gets
    an AccessBlocker, so a new source cannot certify an absence by omission.

    `answer_on` maps a Blocker mechanism to the caveat that goes with reading
    it as an answer, e.g. {Blocker.NOT_FOUND: "..."} for an API that 404s a
    zero-result query. Every other non-2xx status is a blocker. Such an absence
    carries the same probes, not_searched and caveats as any other, is not
    counted as a failure toward backoff, and is never cached: nothing in the
    response distinguishes it from a moved endpoint.

    `verify(body)` may return a refusal string to reject a response that looks
    successful but is not (e.g. an endpoint that echoes back an empty filter and
    serves its whole unfiltered index).

    `escalate=True` retries a browser-passable block in a real browser, and
    surfaces an AwaitingHuman gate if the browser cannot clear it either. The
    resulting coverage names BOTH attempts, so a reader can see the plain fetch
    and the browser both failed rather than assuming one path was never tried.

    `absent_when(body)` recognises a source's own "nothing here" sentinel. OSCN
    answers an empty docket with the words "Found No Records" in an otherwise
    normal page: that is a publishable negative, and distinguishing it from a
    parser that simply found no rows is the difference between a finding and a
    silent failure. `parse` always runs first so real rows are never overridden
    by a stray sentinel phrase; `absent_when` is consulted only when `parse`
    yields no rows or raises `ValueError`/`Unanswerable`. For an HTML source it
    is the positive marker; without it, or a RecognizedEmpty from the parser,
    there is no route to an absence.

    `archive_as(query)` returns a filename; the fetched bytes are archived with
    a SHA-256 on retrieval, never as an afterthought.

    `transport(url, source=, query=, headers=)` replaces the default GET,
    returning the same (payload, outcome_or_None) pair. USAspending is a
    POST-body API, and before this it had to re-implement the whole shell --
    cache, reserve, absence, backoff -- around one differently-shaped request.
    Everything except the request itself is identical, so only the request is
    swapped. A transport that returns a non-str payload skips archiving, which
    expects bytes or text.
    """
    with open_store(store) as active_store:
        return _run_source_with_store(
            query,
            source=source,
            url=url,
            searched=searched,
            parse=parse,
            store=active_store,
            limiter=limiter,
            use_cache=use_cache,
            index_origin=index_origin,
            cache_params=cache_params,
            ttl_s=ttl_s,
            headers=headers,
            verify=verify,
            on_blocked=on_blocked,
            escalate=escalate,
            absent_when=absent_when,
            answer_on=answer_on,
            archive_as=archive_as,
            exact_match_supported=exact_match_supported,
            corpus=corpus,
            not_searched=not_searched,
            caveats=caveats,
            transport=transport,
        )


def _run_source_with_store(
    query: str,
    *,
    source: str,
    url: str,
    searched: str,
    parse: Callable[[str], list[Result]],
    store: Store,
    limiter: Limiter | None = None,
    use_cache: bool = True,
    index_origin: str = "n/a",
    cache_params: dict | None = None,
    ttl_s: int = 86400,
    headers: dict | None = None,
    verify=None,
    on_blocked=None,
    escalate: bool = False,
    absent_when=None,
    answer_on: dict[Blocker, str] | None = None,
    archive_as: str | None = None,
    exact_match_supported: bool | None = None,
    corpus: str = "",
    not_searched: list[str] | None = None,
    caveats: list[str] | None = None,
    transport=None,
):
    from .http import DEFAULT_TRANSPORT, Transport, active_transport, fetch as http_fetch, use_transport
    from .results import Blocker

    eff_tx = transport if transport is not None else active_transport()
    tx_cm = (
        use_transport(eff_tx)
        if isinstance(eff_tx, Transport)
        else contextlib.nullcontext()
    )
    if isinstance(eff_tx, Transport):
        request = http_fetch if eff_tx is DEFAULT_TRANSPORT else eff_tx.get
    elif callable(transport):
        request = transport
    else:
        request = http_fetch

    if answer_on:
        for k in answer_on:
            if not isinstance(k, Blocker):
                raise TypeError(f"answer_on keys must be Blocker enum members, got {k!r}")

    limiter = limiter or Limiter(store)
    key = cache_key(source, query, **(cache_params or {}))

    if use_cache:
        entry = store.get_entry(key, with_meta=True)
        if entry is not None:
            replayed = replay_cached(query, entry[0], entry[1], source=source,
                                     searched=searched, index_origin=index_origin,
                                     meta=entry[2])
            # None: a cached empty result with no shape marker, written before
            # absences needed one. It is not evidence; ask again.
            if replayed is not None:
                return replayed

    allowed, retry, why = limiter.reserve(source)
    if not allowed:
        return RateLimited(
            query=query, coverage=Coverage(queried=[source], rate_limited=[source]),
            source=source, retry_after_s=math.ceil(retry) if retry else None, detail=why)

    with tx_cm:
        t0 = time.time()
        body, blocked = request(url, source=source, query=query, headers=headers)
        queried = [source]

        answered = (blocked is not None and bool(answer_on)
                    and getattr(blocked, "mechanism", None) in answer_on)
        limiter.note_outcome(source, None if answered else blocked)

        def _probe(n: int) -> list[Probe]:
            """One probe per endpoint hit -- the auditable record of the question."""
            return [Probe(source=source, endpoint=url, query=query,
                          params=dict(cache_params or {}), corpus=corpus or searched,
                          result_count=n, exact_match_supported=exact_match_supported,
                          at=time.time())]

        if answered:
            return verified_absence(
                query,
                Coverage(queried=queried, responsive=[source], indexes=[index_origin],
                         elapsed_ms=int((time.time() - t0) * 1000)),
                searched, probes=_probe(0), not_searched=not_searched,
                caveats=list(caveats or []) + [answer_on[blocked.mechanism]])

        if blocked and escalate and getattr(blocked, "escalate_to_browser", False):
            from . import browser as _browser
            queried.append(f"{source}:browser")
            b_ok, b_retry, b_why = limiter.reserve(
                source, wait_s=Limiter.MAX_SPACING_WAIT_S, honor_backoff=False)
            if not b_ok:
                return RateLimited(
                    query=query,
                    coverage=Coverage(queried=queried, errored={source: "blocked"},
                                      rate_limited=[f"{source}:browser"],
                                      elapsed_ms=int((time.time() - t0) * 1000)),
                    source=source, retry_after_s=math.ceil(b_retry) if b_retry else None,
                    detail=(f"The plain fetch was blocked ({blocked.mechanism.value}) and the "
                            f"browser retry was refused a slot: {b_why}. Neither attempt "
                            "read the source."))
            gate_context = {
                "kind": "run_source",
                "source": source,
                "query": query,
                "url": url,
                "cache_key": key,
                "cache_params": dict(cache_params or {}),
                "use_cache": bool(use_cache),
                "ttl_s": int(ttl_s),
                "searched": searched,
                "corpus": corpus or searched,
                "index_origin": index_origin,
                "exact_match_supported": exact_match_supported,
                "not_searched": list(not_searched or []),
                "caveats": list(caveats or []),
                "archive_as": archive_as,
            }
            b_body, b_out = _browser.fetch(
                url, source=source, query=query, store=store, gate_context=gate_context
            )
            if b_body:
                body, blocked = b_body, None
            elif b_out is not None:
                b_out.coverage = Coverage(
                    queried=queried,
                    errored={source: "blocked", f"{source}:browser": "blocked"},
                    elapsed_ms=int((time.time() - t0) * 1000))
                return b_out

        if blocked:
            if on_blocked is not None:
                handled = on_blocked(blocked, body)
                if handled is not None:
                    return handled
            mech = getattr(blocked, "mechanism", None)
            err_kind = (
                "timeout" if mech is Blocker.TIMEOUT
                else "network" if mech is Blocker.NETWORK
                else "blocked"
            )
            blocked.coverage = Coverage(
                queried=queried,
                errored={s_: err_kind for s_ in queried},
                elapsed_ms=int((time.time() - t0) * 1000))
            return blocked

        return _finalize_parsed_body(
            body,
            query=query,
            source=source,
            url=url,
            searched=searched,
            parse=parse,
            store=store,
            key=key,
            use_cache=use_cache,
            ttl_s=ttl_s,
            cache_params=cache_params,
            index_origin=index_origin,
            verify=verify,
            absent_when=absent_when,
            archive_as=archive_as,
            exact_match_supported=exact_match_supported,
            corpus=corpus,
            not_searched=not_searched,
            caveats=caveats,
            queried=queried,
            elapsed_ms=int((time.time() - t0) * 1000),
        )


_CHALLENGE_BLOCKERS = frozenset({
    Blocker.TURNSTILE,
    Blocker.CLOUDFLARE,
    Blocker.RECAPTCHA,
    Blocker.DATADOME,
    Blocker.AWS_WAF,
    Blocker.IMPERVA,
})


def _finalize_parsed_body(
    body: Any,
    *,
    query: str,
    source: str,
    url: str,
    searched: str,
    parse: Callable[[str], list[Result]],
    store: Store,
    key: str,
    use_cache: bool,
    ttl_s: int,
    cache_params: dict | None,
    index_origin: str,
    verify=None,
    absent_when=None,
    archive_as: str | None = None,
    exact_match_supported: bool | None = None,
    corpus: str = "",
    not_searched: list[str] | None = None,
    caveats: list[str] | None = None,
    queried: list[str] | None = None,
    elapsed_ms: int | None = None,
    gate_token: str = "",
    archive_rec: dict[str, Any] | None = None,
    on_valid_capture: Callable[[], dict[str, Any] | None] | None = None,
) -> Outcome:
    eff_queried = list(queried or [source])

    if verify is not None and (refusal := verify(body)):
        return AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "query-not-applied"}),
            mechanism=Blocker.SERVER_ERROR, url=url, detail=refusal)

    sentinel = False
    results: list = []
    parse_error: tuple[str, str] | None = None
    try:
        results = parse(body)
    except Unanswerable as e:
        parse_error = ("not-an-answer", str(e))
    except ValueError as e:
        parse_error = (
            "parse",
            f"payload shape changed ({e}) -- the source may have altered its format",
        )

    if parse_error is not None or not results:
        sentinel = bool(absent_when is not None and absent_when(body))
        if not sentinel:
            if parse_error is not None:
                err_code, detail = parse_error
                return AccessBlocker(
                    query=query,
                    coverage=Coverage(queried=eff_queried, errored={source: err_code}),
                    mechanism=Blocker.SERVER_ERROR, url=url, detail=detail)
            if not isinstance(results, RecognizedEmpty):
                return AccessBlocker(
                    query=query,
                    coverage=Coverage(queried=eff_queried, errored={source: "unrecognised-response"}),
                    mechanism=Blocker.SERVER_ERROR, url=url,
                    detail=("the response yielded no rows and did not match this source's "
                            "known zero-results shape. It may be an error page, a challenge "
                            "served with a 200, or a changed format. NOT an absence."))

    eff_archive = on_valid_capture() if on_valid_capture is not None else archive_rec
    if archive_as and on_valid_capture is None and isinstance(body, (str, bytes, bytearray)):
        from .archive import archive as _archive
        eff_archive = _archive(body.encode() if isinstance(body, str) else body,
                               archive_as, url, f"proviso:{source}")

    cov = Coverage(queried=eff_queried, responsive=[source], indexes=[index_origin],
                   elapsed_ms=elapsed_ms)

    probe_params = dict(cache_params or {})
    if gate_token:
        probe_params["humanomation_gate"] = gate_token

    def _mk_probes(n: int) -> list[Probe]:
        return [Probe(source=source, endpoint=url, query=query,
                      params=dict(probe_params), corpus=corpus or searched,
                      result_count=n, exact_match_supported=exact_match_supported,
                      at=time.time())]

    eff_caveats = list(caveats or [])
    sha = str((eff_archive or {}).get("sha256") or "")
    if gate_token:
        sha_part = f" (archived sha256:{sha[:12]})." if sha else "."
        prov_note = f"Captured via humanomation gate {gate_token}{sha_part}"
        if prov_note not in eff_caveats:
            eff_caveats.append(prov_note)

    if not results:
        marker = "absent_when sentinel" if sentinel else results.marker
        probes_0 = _mk_probes(0)
        if use_cache:
            store.put(key, source, [], ttl_s=ttl_s,
                      meta=absence_meta(probes_0, not_searched, eff_caveats, marker))
        return verified_absence(query, cov, searched, probes=probes_0,
                                not_searched=not_searched, caveats=eff_caveats)

    if gate_token:
        hm_info = {
            "gate_token": gate_token,
            "sha256": sha,
            "path": (eff_archive or {}).get("path"),
        }
        for r in results:
            if r.meta is None:
                r.meta = {}
            r.meta["humanomation"] = dict(hm_info)

    if eff_archive and results:
        arch_sha = str(eff_archive.get("sha256") or "")
        for r in results:
            rid = (r.meta or {}).get("record_id") if isinstance(r.meta, dict) else None
            if rid:
                try:
                    store.put_record_provenance(
                        str(rid),
                        source,
                        {"url": url, "archive_ref": eff_archive, "raw_sha256": arch_sha, "method": f"proviso:{source}"},
                    )
                except Exception:
                    pass

    hit_probes = _mk_probes(len(results))
    if use_cache:
        try:
            meta_obj: dict[str, Any] = {"probes": [asdict(p) for p in hit_probes]}
            if gate_token:
                meta_obj["humanomation_gate"] = gate_token
            store.put(
                key,
                source,
                [r.__dict__ for r in results],
                ttl_s=ttl_s,
                meta=meta_obj,
            )
        except CachePoisoned as e:
            cov.cache_write_refused = str(e)

    return Hit(query=query, coverage=cov, results=list(results),
               probes=hit_probes)


def ingest_captured_body(
    body: str,
    *,
    store: Store,
    source_context: dict[str, Any],
    parse: Callable[[str], list[Result]],
    absent_when=None,
    verify=None,
    gate_token: str = "",
    archive_rec: dict[str, Any] | None = None,
    on_valid_capture: Callable[[], dict[str, Any] | None] | None = None,
) -> Outcome:
    """Parse human-captured response body using full source epistemic rules (no network/limiter)."""
    from . import browser as _browser, http as _http

    source = str(source_context.get("source") or "unknown")
    query = str(source_context.get("query") or "")
    url = str(source_context.get("url") or "")

    # Reject unsolved challenge HTML before attempting source parsing or caching
    head = (body or "")[:20000]
    still_challenged = bool(_browser._HUMAN_GATE.search(head) or _browser._GATE_TITLE.search(head[:4000]))
    blk = _http.detect_blocker(200, body or "")
    if still_challenged or (blk is not None and blk in _CHALLENGE_BLOCKERS):
        mech = blk if (blk is not None and blk in _CHALLENGE_BLOCKERS) else Blocker.TURNSTILE
        return AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "still-challenged"}),
            mechanism=mech,
            url=url,
            detail="Captured HTML still contains an unsolved human challenge; pass the gate before capturing.",
        )

    cparams = dict(source_context.get("cache_params") or {})
    key = str(source_context.get("cache_key") or cache_key(source, query, **cparams))
    return _finalize_parsed_body(
        body,
        query=query,
        source=source,
        url=url,
        searched=str(source_context.get("searched") or source),
        parse=parse,
        store=store,
        key=key,
        use_cache=bool(source_context.get("use_cache", True)),
        ttl_s=int(source_context.get("ttl_s", 86400)),
        cache_params=cparams,
        index_origin=str(source_context.get("index_origin") or "n/a"),
        verify=verify,
        absent_when=absent_when,
        exact_match_supported=source_context.get("exact_match_supported"),
        corpus=str(source_context.get("corpus") or ""),
        not_searched=list(source_context.get("not_searched") or []),
        caveats=list(source_context.get("caveats") or []),
        queried=[source],
        gate_token=gate_token,
        archive_rec=archive_rec,
        on_valid_capture=on_valid_capture,
    )
