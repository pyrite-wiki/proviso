"""SearXNG — the general-web gap, on our terms.

SearXNG is 251 maintained engine scrapers behind one JSON API. That catalogue
is the asset: it closes the "asked an open-ended question, got the wrong thing"
gap without us writing and maintaining scrapers for Google, Bing, and Marginalia.

What we do NOT adopt is its failure semantics. Two things in its source are
disqualifying for a tool whose product is a defensible negative:

  * `json_engine.py:400` returns an EMPTY LIST when an engine gets an HTTP
    status in `no_result_for_http_status`. A blocked engine and an engine that
    genuinely found nothing are indistinguishable in the results array.

  * failures are tracked in a PARALLEL channel (`unresponsive_engines`) that an
    operator can switch off per engine via `display_error_messages`. A
    suppressed failure vanishes entirely.

So this adapter treats the results array as untrusted on its own, and rebuilds
Coverage from the two facts the API does expose honestly:

    queried    = engines enabled on the instance      (/config, cached)
    failed     = unresponsive_engines                 (per search)
    responsive = queried - failed

An absence is then only publishable when EVERY enabled engine answered. A
search where 3 of 8 engines were suspended cannot certify that a thing does not
exist -- which is the guarantee `verified_absence()` enforces, now extended
across a federated tier.

Scoring is ours, not theirs. `calculate_score` in searx/results.py multiplies
weight by len(positions), so a result four engines agree on scores 4x. That is
consensus ranking, and on this domain it buries the obscure trade-press hit or
agency subpage that only one index carries. We keep SearXNG's per-result
`engines` set and let `unique_to_engine` mark those as worth a look.
"""
from __future__ import annotations

import json
import sys
import time
from urllib.parse import quote

from ..core.env import env_get
from ..core.extract import strip_html_tags
from ..core.http import fetch
from ..core.limits import Limiter
from ..core.results import (AccessBlocker, Blocker, Coverage, Hit, Probe, RateLimited,
                            Result, absence_meta, replay_cached, verified_absence)
from ..core.store import CachePoisoned, Store, cache_key, normalize_url, open_store

SOURCE = "searxng"
_INITIAL_DEFAULT_BASE = "http://127.0.0.1:8888"
DEFAULT_BASE = _INITIAL_DEFAULT_BASE


def default_base() -> str:
    """Resolve the active SearXNG base URL dynamically from `SEARXNG_URL`."""
    env_val = (env_get("SEARXNG_URL") or "").strip()
    if env_val:
        return env_val
    return DEFAULT_BASE or _INITIAL_DEFAULT_BASE

# --- failure classification ---------------------------------------------------
#
# SearXNG does NOT expose the stable identifier. `UnresponsiveEngine` carries
# `error_type` (an exception class name) and `suspended` (a bool), but
# `get_translated_errors` in searx/webutils.py collapses both into ONE
# gettext()-translated string before the JSON is built:
#
#     error_msg = gettext(exception_classname_to_text[e.error_type])
#     if e.suspended: error_msg = gettext('Suspended') + ': ' + error_msg
#
# So the only signal that reaches us is prose, in whatever locale the request
# negotiated. Verified against a live instance: an Accept-Language of de-DE
# turns "too many requests" into "zu viele Anfragen" and "Suspended:" into
# "Ausgesetzt:". SearXNG ships 60 locales, so string-matching English alone is
# a silent misclassification waiting to happen.
#
# Three defenses, in order:
#   1. PIN the locale. We send `locale=en` and `Accept-Language: en-US` so the
#      instance answers in the language we can read. This is the real fix.
#   2. Match the English strings from `exception_classname_to_text`, plus the
#      few non-English forms most likely to survive a misconfigured instance.
#   3. NEVER guess. An unrecognised message is recorded as UNKNOWN and dirties
#      coverage, so it can still never certify an absence -- but it is labelled
#      as unclassified rather than silently filed as a hard error.

#: Throttling: tooling-limited, explicitly not content-exhausted.
_RATE_LIMIT_SIGNALS = (
    "too many requests", "timeout", "timed out",
    # a suspended engine is one SearXNG itself backed off from
    "suspended",
    # highest-traffic locales, as insurance against an instance that ignores
    # our pinned locale
    "zu viele anfragen", "trop de requêtes", "demasiadas peticiones",
    "ausgesetzt", "suspendu", "suspendido",
)

#: A wall: the door was shut, which is not an empty shelf.
_BLOCK_SIGNALS = (
    "captcha", "access denied", "http error", "connection error",
    "protocol error", "network error", "proxy error", "ssl error",
    "server api error", "parsing error", "unexpected crash",
    "zugriff verweigert", "accès refusé", "acceso denegado",
)

_CONFIG_TTL = 3600


def _enabled_engines(base: str, store: Store, categories: str = "") -> list[str]:
    """Engines the instance will query FOR THESE CATEGORIES. Cached: it changes
    at deploy time.

    Without this the results array alone cannot distinguish "nobody found it"
    from "nobody was asked".

    The roster is filtered to the requested categories. It used to be every
    enabled engine on the instance, so a `general` search with nothing found
    reported "across N engines" counting the music, science and map engines
    that were never asked -- and counted each of them as having answered.
    An engine whose config entry lists no categories is kept: we cannot show
    it was not asked.
    """
    # v3: the value is now {engine: [categories]}. As with v2 (namespacing),
    # the key is versioned so a format change is never served a stale entry.
    key = cache_key(f"{SOURCE}:config:v3", base)
    roster = store.get(key)
    if not isinstance(roster, dict):
        limiter = Limiter(store)
        allowed, _, _ = limiter.reserve(SOURCE)
        if not allowed:
            return []
        body, blocked = fetch(f"{base}/config", source=SOURCE, query="config")
        limiter.note_outcome(SOURCE, blocked)
        if blocked or not body:
            return []
        try:
            cfg = json.loads(body)
            roster = {f"searxng:{e['name']}": list(e.get("categories") or [])
                      for e in cfg.get("engines", []) if e.get("enabled", True)}
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
            return []
        # The engine roster is bookkeeping, not results: a metered policy must
        # not cost us a /config fetch on every single search.
        store.put(key, SOURCE, roster, ttl_s=_CONFIG_TTL, is_metadata=True)
    wanted = {c.strip().lower() for c in (categories or "").split(",") if c.strip()}
    return sorted(name for name, cats in roster.items()
                  if not wanted or not cats
                  or wanted & {str(c).lower() for c in cats})


def _classify(errors: list) -> tuple[list[str], dict[str, str], list[str]]:
    """Split unresponsive engines into (rate_limited, errored, unclassified).

    Returns the unclassified names too, so a message we cannot read is visible
    as such rather than being quietly filed under a category we guessed at.
    Either way it dirties coverage: an unreadable failure is still a failure.
    """
    # Namespaced `searxng:<engine>`, because these are UPSTREAM engines the
    # instance proxies -- NOT sources in our own ledger. A live worker read
    # "RATE-LIMITED: brave", checked `proviso limits`, saw brave at
    # 0/20, and reasonably concluded the tool was contradicting itself. Our
    # limiter governs calls WE make; this governs what Brave did to SearXNG.
    # Same word, two namespaces, no way to tell them apart without the prefix.
    rate_limited: list[str] = []
    errored: dict[str, str] = {}
    unknown: list[str] = []

    for item in errors or []:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            name, msg = str(item[0]), str(item[1])
        else:
            name, msg = str(item), ""
        low = msg.lower()

        # Check blocks FIRST: "Suspended: CAPTCHA" is a wall the instance has
        # additionally backed off from, and the wall is the more actionable
        # fact -- a CAPTCHA will not clear itself by waiting.
        tag = f"searxng:{name}"
        if any(sig in low for sig in _BLOCK_SIGNALS):
            errored[tag] = msg
        elif any(sig in low for sig in _RATE_LIMIT_SIGNALS):
            rate_limited.append(tag)
        else:
            unknown.append(tag)
            errored[tag] = f"unclassified: {msg}" if msg else "unclassified"

    return rate_limited, errored, unknown


#: SearXNG's engine model declares `paging`, `time_range_support`, `safesearch`,
#: `language_support` -- and NOTHING about exact-phrase support. There is no way
#: to ask an engine whether it honours quotes, and observation says most do not:
#: against a live instance, `"<person-h>"` returned 26 results and the
#: unquoted form 28, with the same near-miss profile matches on top.
#:
#: We deliberately do NOT filter locally to compensate. Local filtering over one
#: page of an N-page result set produces a number that looks like a count and is
#: not one: filtering 30 results down to 23 says nothing about how many exact
#: matches exist across the other pages. That is the CourtListener page-cap bug
#: in a new place -- a confident figure with no basis -- and on this domain a bad
#: count is worse than no count.
#:
#: So `web` is honest about what it is: a DISCOVERY tier whose result sets are
#: fuzzy and whose totals are not countable. When a count or a defensible
#: absence is the deliverable, use a source whose corpus and query semantics are
#: known -- `courtlistener` reports a real `total_matches` on a quoted phrase.
EXACT_PHRASE_SUPPORTED = False


def search(query: str, categories: str = "general", pageno: int = 1,
           base: str | None = None, store: Store | None = None,
           limiter: Limiter | None = None, use_cache: bool = True):
    """Query a SearXNG instance and rebuild honest coverage from its metadata.

    Result sets from this tier are FUZZY: the upstream engines largely ignore
    quoted phrases and SearXNG exposes no capability flag that would let us know
    which ones do. Treat `web` as discovery, not census -- see
    EXACT_PHRASE_SUPPORTED above for why we do not paper over this locally.
    """
    with open_store(store) as store:
        limiter = limiter or Limiter(store)
        base = (base or default_base()).rstrip("/")

        key = cache_key(SOURCE, query, categories=categories, pageno=pageno, base=base)
        if use_cache:
            entry = store.get_entry(key, with_meta=True)
            if entry is not None:
                # With its sidecar: a replayed absence used to come back as a bare
                # "Not found", without the DISCOVERY-tier caveat the first answer
                # carried. None means a cached empty result with no shape marker
                # (written before one was required); ask again.
                replayed = replay_cached(query, entry[0], entry[1], source=SOURCE,
                                         searched=f"searxng ({categories})",
                                         index_origin="mixed", meta=entry[2])
                if replayed is not None:
                    return replayed

        allowed, retry, why = limiter.reserve(SOURCE)
        if not allowed:
            return RateLimited(query=query, coverage=Coverage(queried=[SOURCE], rate_limited=[SOURCE]),
                               source=SOURCE, retry_after_s=int(retry) if retry else None, detail=why)

        t0 = time.time()
        # Pin the locale: the failure channel is prose, and we must be able to read
        # it. Without this the instance answers in whatever the request negotiated.
        url = (f"{base}/search?q={quote(query)}&format=json"
               f"&categories={quote(categories)}&pageno={pageno}&locale=en")
        body, blocked = fetch(url, source=SOURCE, query=query,
                              headers={"Accept-Language": "en-US,en;q=0.9"})
        limiter.note_outcome(SOURCE, blocked)
        if blocked:
            mech = getattr(blocked, "mechanism", None)
            err_kind = (
                "timeout" if mech is Blocker.TIMEOUT
                else "network" if mech is Blocker.NETWORK
                else "blocked"
            )
            blocked.coverage = Coverage(queried=[SOURCE], errored={SOURCE: err_kind},
                                        elapsed_ms=int((time.time() - t0) * 1000))
            detail = str(getattr(blocked, "detail", ""))
            if "refused" in detail.lower() or getattr(blocked, "mechanism", None) is Blocker.NOT_FOUND:
                blocked.detail = (
                    f"No SearXNG instance at {base} ({detail}). Start a local "
                    "SearXNG instance (e.g., via Docker/Podman or searxng-run) or "
                    "point elsewhere with SEARXNG_URL (or switch engines with --engine brave)."
                )
            return blocked

        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            return AccessBlocker(
                query=query, coverage=Coverage(queried=[SOURCE], errored={SOURCE: "non-json"}),
                mechanism=Blocker.SERVER_ERROR, url=url,
                detail=("Instance did not return JSON. SearXNG ships with the json "
                        "format DISABLED; add `formats: [html, json]` under `search:` "
                        "in settings.yml."))

        # The results array must BE there. A JSON body without one ({"error": ...},
        # a proxy's own reply) is not a search that found nothing.
        rows = data.get("results") if isinstance(data, dict) else None
        if not isinstance(rows, list):
            return AccessBlocker(
                query=query, coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
                mechanism=Blocker.SERVER_ERROR, url=url,
                detail=("payload shape changed (no `results` list in the instance's "
                        "JSON) -- NOT an absence."))

        rate_limited, errored, unclassified = _classify(data.get("unresponsive_engines"))
        enabled = _enabled_engines(base, store, categories)
        failed = set(rate_limited) | set(errored)
        # Fall back to the engines that actually returned rows if /config is
        # unavailable -- degraded, but never silently optimistic. An engine that
        # failed was asked, whatever the roster says.
        queried = (sorted(set(enabled) | failed) if enabled else
                   sorted({f"searxng:{e}" for r in rows if isinstance(r, dict)
                           for e in (r.get("engines") or [])} | failed))
        responsive = [e for e in queried if e not in failed]

        cov = Coverage(queried=queried, responsive=responsive,
                       rate_limited=rate_limited, errored=errored,
                       indexes=["mixed"], elapsed_ms=int((time.time() - t0) * 1000))
        if unclassified:
            # Loud, not silent: if this fires, the instance is answering in a locale
            # we did not expect and the signal map needs updating.
            print(f"proviso: unclassified searxng failure(s) for "
                  f"{', '.join(unclassified)} -- treated as errors, coverage dirty. "
                  f"Is the instance ignoring `locale=en`?", file=sys.stderr)

        # SearXNG hashes results with NO url normalization (its own docs say so), so
        # the same page recurs under tracking params and reads as independent
        # corroboration when it is one page counted twice. Fold on the normalized
        # url and MERGE provenance rather than dropping the later copy: the engine
        # list is evidence, and unique_to_engine is computed from it.
        out = []
        by_url: dict[str, Result] = {}
        for r in rows:
            if not isinstance(r, dict):
                continue
            engines = sorted(r.get("engines") or ([r["engine"]] if r.get("engine") else []))
            # `positions` is a list of ranks and `engines` a set of names; they are
            # parallel only by convention, so pair them positionally and only when
            # the lengths agree. Guessing would invent provenance. Note both empty
            # satisfies `0 == 0`, so read positions through .get() -- indexing it
            # raised KeyError on results carrying neither field.
            positions = r.get("positions") or []
            ranks = dict(zip(engines, positions)) if len(positions) == len(engines) else {}

            # NOT `key` -- that name holds the cache key this function writes under.
            norm = normalize_url(r.get("url", ""))
            if (prior := by_url.get(norm)) is not None:
                prior.engines = sorted(set(prior.engines) | set(engines))
                for eng, rank in ranks.items():
                    # Keep the BEST rank. setdefault kept whichever copy arrived
                    # first, so a tracking-param duplicate at position 9 could mask
                    # the same engine surfacing the page at position 1.
                    cur = prior.rank_by_engine.get(eng)
                    prior.rank_by_engine[eng] = rank if cur is None else min(cur, rank)
                if not prior.snippet:
                    prior.snippet = strip_html_tags(r.get("content") or "")[:400]
                # The fold is provenance: record that this Result stands for more
                # than one upstream row, since meta/score keep only the first copy.
                prior.meta["folded_from"] = prior.meta.get("folded_from", 1) + 1
                continue
            item = Result(
                url=r.get("url", ""), title=strip_html_tags(r.get("title", "")),
                snippet=strip_html_tags(r.get("content") or "")[:400],
                source=SOURCE, engines=engines, index_origin=["mixed"],
                rank_by_engine=ranks,
                meta={"published": r.get("publishedDate"), "category": r.get("category"),
                      "searxng_score": r.get("score"), "engine": r.get("engine")},
            )
            by_url[norm] = item
            out.append(item)

        hit_probes = [Probe(
            source=f"searxng:{categories}", endpoint=url, query=query,
            params={"categories": categories, "pageno": pageno},
            corpus=f"{len(queried)} upstream web engines, mixed indexes",
            result_count=len(out), exact_match_supported=EXACT_PHRASE_SUPPORTED,
            at=time.time())]
        absence_probes = [Probe(
            source=f"searxng:{categories}", endpoint=url, query=query,
            params={"categories": categories, "pageno": pageno},
            corpus=f"{len(queried)} upstream web engines, mixed indexes",
            result_count=0, exact_match_supported=EXACT_PHRASE_SUPPORTED,
            at=hit_probes[0].at)]
        absence_not_searched = ["anything the upstream engines do not index",
                                "paywalled, login-gated, and robots-excluded pages"]
        absence_caveats = [
            "DISCOVERY tier: the engines do not reliably honour quoted phrases and "
            "SearXNG exposes no per-engine flag saying which do, so this negative is "
            "materially weaker than one from a corpus with known query semantics. "
            "Do not publish it as an absence without a second, exact-matched source.",
            "SearXNG reports an engine that was blocked upstream and returned an "
            "empty list the same way as one that found nothing, unless the instance "
            "lists it as unresponsive. 'Every engine answered' means 'none was "
            "reported failing'."]
        if pageno > 1:
            absence_caveats.append(
                f"This is page {pageno}. An empty page past the first is the end of "
                "the results, not an absence -- page 1 answers whether anything matched.")
        if rows and not out:
            # Rows were sent and none could be read.
            return AccessBlocker(
                query=query, coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
                mechanism=Blocker.SERVER_ERROR, url=url,
                detail=(f"payload shape changed ({len(rows)} result row(s), none "
                        "readable) -- NOT an absence."))

        if use_cache and cov.is_clean:
            # Only cache a CLEAN sweep. Caching a partial one would replay a
            # degraded search as though every engine had answered. An empty one
            # is stored with its scope, so the replay states the same limits.
            try:
                store.put(key, SOURCE, [x.__dict__ for x in out], ttl_s=3600,
                          meta=({"probes": [p.__dict__ for p in hit_probes]} if out else absence_meta(
                              absence_probes, absence_not_searched, absence_caveats,
                              "results: []")))
            except CachePoisoned as e:
                # Refusing to cache is right, but the caller still asked a question:
                # serve this run and let the next call re-fetch. This must NOT touch
                # coverage -- coverage records WHO ANSWERED, and marking it errored
                # would flip is_clean and downgrade a legitimate absence to
                # RateLimited, conflating a storage problem with a retrieval one.
                cov.cache_write_refused = str(e)

        if not out:
            # A zero from a fuzzy tier is a weak negative. Say so in the artifact
            # rather than letting it read like a corpus-backed absence.
            return verified_absence(
                query, cov, f"searxng ({categories}) across {len(queried)} engines",
                probes=absence_probes, not_searched=absence_not_searched,
                caveats=absence_caveats)
        return Hit(query=query, coverage=cov, results=out, probes=hit_probes)
