"""Typed outcomes — the heart of the tool.

The single most valuable output of a research pass is a DEFENSIBLE NEGATIVE.
An empty list cannot tell you whether you searched properly and found nothing,
or whether the door was shut in your face. This module makes that distinction
structural rather than a judgment call a tired worker makes at 2am.

Consumers branch on outcome type, never on emptiness.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


def _default_index_origin(source: str) -> str:
    """Return the configured default `index_origin` for `source` (usually `'n/a'`)."""
    from .limits import DEFAULT_POLICY, POLICIES

    if not source:
        return DEFAULT_POLICY.index_origin
    pol = POLICIES.get(source)
    if pol is None:
        try:
            from .registry import get_spec

            sp = get_spec(source)
            if sp is not None:
                pol = POLICIES.get(sp.policy_name)
        except Exception:
            pol = None
    return (pol or DEFAULT_POLICY).index_origin


class Blocker(str, Enum):
    """Named access-blocking mechanisms.

    Naming the mechanism is what separates 'we were blocked' from 'it isn't there'.
    Every value here was observed in production on 2026-08-19.
    """
    CLOUDFLARE = "cloudflare-managed-challenge"   # Montana SOS
    TURNSTILE = "cloudflare-turnstile"            # OSCN, after ~10 fetches
    RECAPTCHA = "recaptcha"                       # Nebraska SOS
    DATADOME = "datadome"                         # Alaska interactive UI
    FORBIDDEN = "http-403"                        # dea.gov, justice.gov, courtlistener.com/recap
    AUTH_WALL = "auth-required"                   # CourtListener dockets endpoint
    JS_ONLY = "js-only-spa"                       # SAM.gov entity detail, SBA DSBS
    AWS_WAF = "aws-waf-challenge"                 # CourtListener, site-wide from 2026-08-28
    NOT_FOUND = "http-404"
    SERVER_ERROR = "http-5xx"
    # Added 2026-11-16 from a code review, not from production sightings.
    # Any other non-2xx: a 400 with a JSON error body used to pass as content.
    HTTP_STATUS = "http-unexpected-status"
    IMPERVA = "imperva-incapsula"                 # 200 stub carrying only the challenge script
    AKAMAI = "akamai-access-denied"               # 200/403 "Access Denied ... Reference #"
    WRONG_ID_TYPE = "wrong-identifier-type"       # caller-side: right corpus, wrong key
    USAGE_ERROR = "usage-error"                   # caller-side mistake (unknown source, option or value); nothing was searched
    NOT_CONFIGURED = "not-configured"             # setup needed (contact email, API token) before this source can be asked; nothing was searched
    TIMEOUT = "upstream-timeout"                  # connect/read/pool timeout; NOT a 429 or wall
    NETWORK = "network-unreachable"               # DNS failure, refused or reset connection, TLS failure; no HTTP response; NOT an absence, and not a block by the site


class GateType(str, Enum):
    """Human gates (spec P8, humanomation). Different gates, different handoffs."""
    CAPTCHA = "captcha"                # seconds
    LOGIN = "login"                    # minutes
    PAYMENT = "payment"                # minutes, needs authorization
    RECORDS_REQUEST = "records-request" # weeks
    PHONE_CALL = "phone-call"          # days
    SAFETY_REVIEW = "safety-review"    # human quarantine review for suspect captures


@dataclass
class Coverage:
    """What was actually asked, and who answered.

    Without this, '0 results' is uninterpretable. With it, '0 results across 5
    responsive engines spanning 3 distinct indexes' is a publishable finding.
    """
    queried: list[str] = field(default_factory=list)
    responsive: list[str] = field(default_factory=list)
    rate_limited: list[str] = field(default_factory=list)
    errored: dict[str, str] = field(default_factory=dict)
    indexes: list[str] = field(default_factory=list)  # distinct index_origin values
    cache_hits: int = 0
    cache_age_s: float | None = None   # age of a REPLAYED result, seconds
    elapsed_ms: int = 0
    #: Set when a payload was served but refused local caching. Deliberately
    #: NOT part of is_clean: a storage problem is not a retrieval problem.
    cache_write_refused: str | None = None

    @property
    def is_clean(self) -> bool:
        """True only if every engine asked actually answered.

        A negative finding may ONLY be reported as a verified absence when this
        is True. Otherwise it is a tooling-limited negative and warrants retry.
        """
        return bool(self.queried) and not self.rate_limited and not self.errored

    def summary(self) -> str:
        parts = [f"{len(self.responsive)}/{len(self.queried)} responsive"]
        if self.indexes:
            parts.append(f"{len(set(self.indexes))} distinct index(es)")
        if self.rate_limited:
            parts.append(f"RATE-LIMITED: {', '.join(self.rate_limited)}")
        if self.errored:
            parts.append(f"ERRORED: {', '.join(self.errored)}")
        if self.cache_hits:
            age = ""
            if self.cache_age_s is not None:
                age = (f", {int(self.cache_age_s // 3600)}h old" if self.cache_age_s >= 3600
                       else f", {int(self.cache_age_s // 60)}m old" if self.cache_age_s >= 60
                       else ", fresh")
            parts.append(f"{self.cache_hits} cached{age}")
        return " | ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        """Serialize coverage fields plus the derived `is_clean` invariant."""
        out = asdict(self)
        out["is_clean"] = self.is_clean
        return out


@dataclass
class Result:
    url: str
    title: str = ""
    snippet: str = ""
    source: str = ""
    engines: list[str] = field(default_factory=list)
    rank_by_engine: dict[str, int] = field(default_factory=dict)
    index_origin: list[str] = field(default_factory=list)
    score: float = 0.0
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def unique_to_engine(self) -> bool:
        """Found by exactly one engine.

        On this domain these are often the MOST valuable results — obscure trade
        press, agency subpages, old forum posts. Naive rank fusion buries them;
        we surface them. This is the <person-h> failure mode (spec P4).
        """
        return len(self.engines) == 1

    def to_dict(self, *, verbose: bool = False) -> dict[str, Any]:
        """Serialize a Result for JSON/MCP output.

        In default mode (`verbose=False`), omits empty/default padding keys
        (`engines`, `rank_by_engine`, `index_origin`, `score`, `unique_to_engine`)
        unless they carry information, and trims CourtListener `recap_documents`
        to the first 2 entries alongside `recap_document_count`.
        """
        meta = copy.deepcopy(self.meta) if self.meta else {}
        if isinstance(meta.get("recap_documents"), list):
            docs = meta["recap_documents"]
            if not verbose:
                if "recap_document_count" not in meta:
                    meta["recap_document_count"] = len(docs)
                meta["recap_documents"] = docs[:2]
            elif len(docs) > 10:
                if "recap_document_count" not in meta:
                    meta["recap_document_count"] = len(docs)
                meta["recap_documents"] = docs[:10]

        if verbose:
            return {
                "url": self.url,
                "title": self.title,
                "snippet": self.snippet,
                "source": self.source,
                "engines": list(self.engines),
                "rank_by_engine": dict(self.rank_by_engine),
                "index_origin": list(self.index_origin),
                "score": self.score,
                "meta": meta,
            }

        out: dict[str, Any] = {
            "url": self.url,
            "title": self.title,
            "snippet": self.snippet,
            "source": self.source,
        }
        if self.engines and (not self.source or self.engines != [self.source]):
            out["engines"] = list(self.engines)
        if self.rank_by_engine:
            out["rank_by_engine"] = dict(self.rank_by_engine)
        if self.index_origin:
            default_origin = _default_index_origin(self.source)
            if self.index_origin != [default_origin] and self.index_origin != ["n/a"]:
                out["index_origin"] = list(self.index_origin)
        if self.score != 0.0:
            out["score"] = self.score
        if self.unique_to_engine and self.source in ("", "searxng"):
            out["unique_to_engine"] = True
        out["meta"] = meta
        return out


# ---- Outcomes ----------------------------------------------------------------

@dataclass
class Outcome:
    """Base. Never return a bare list; always return one of these."""
    query: str
    coverage: Coverage = field(default_factory=Coverage)

    def to_dict(self, *, verbose: bool = False) -> dict:
        raw = asdict(self)
        out: dict[str, Any] = {"outcome": type(self).__name__}
        if "query" in raw:
            out["query"] = raw.pop("query")
        out.update(raw)
        if "coverage" in out:
            out["coverage"] = self.coverage.to_dict()
        return out


@dataclass
class Hit(Outcome):
    results: list[Result] = field(default_factory=list)
    probes: list["Probe"] = field(default_factory=list)
    not_searched: list[str] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.results)

    def next_page(self) -> dict[str, Any] | None:
        """Lift pagination pointer from result metadata, or None when no next page exists."""
        for r in self.results:
            meta = r.meta or {}
            raw_cursor = meta.get("next_cursor")
            raw_offset = meta.get("next_offset")
            cursor = raw_cursor if isinstance(raw_cursor, str) else ""
            offset: int | None = (
                raw_offset
                if isinstance(raw_offset, int) and not isinstance(raw_offset, bool)
                else None
            )
            if cursor or (offset is not None and offset > 0):
                return {"cursor": cursor, "offset": offset if offset is not None else 0}
        return None

    def has_unquoted_phrase_probe(self) -> bool:
        """True when a probe ran fuzzy on a source where quoting/`--exact` would make it exact.

        Only those totals are inflated token counts (#52). Sources that are fuzzy by
        design but still report a real corpus count (e.g. usaspending recipient
        search) are not flagged: their total is citable as scoped by ASKED.
        """
        try:
            from .registry import get_spec
        except Exception:  # pragma: no cover - registry import failure
            return False
        for p in self.probes:
            if p.exact_match_supported is not False:
                continue
            spec = get_spec(p.source) if p.source else None
            args = getattr(spec, "args", ()) or ()
            if any(getattr(a, "dest_name", lambda: "")() == "exact" for a in args):
                return True
        return False

    def to_dict(self, *, verbose: bool = False) -> dict:
        total = next((r.meta.get("total_matches") for r in self.results
                      if r.meta.get("total_matches") is not None), None)
        counts_citable: bool | None = None
        if total is not None:
            if self.has_unquoted_phrase_probe():
                counts_citable = False
            elif self.probes and all(p.exact_match_supported is True for p in self.probes):
                counts_citable = True
        nxt = self.next_page()
        seen: list[dict] = []
        for pr in self.probes:
            q = (pr.query or "").strip()
            if not q:
                continue
            entry = {
                "query": q,
                "source": pr.source,
                "params": {k: v for k, v in (pr.params or {}).items() if v not in (None, "")},
                "exact_match_supported": pr.exact_match_supported,
            }
            if entry not in seen:
                seen.append(entry)
        if not seen and (self.query or "").strip():
            src = (self.results[0].source if self.results else
                   (self.coverage.queried[0] if self.coverage.queried else ""))
            seen.append({"query": self.query.strip(), "source": src,
                         "params": {}, "exact_match_supported": None})

        out: dict[str, Any] = {
            "outcome": type(self).__name__,
            "query": self.query,
        }
        if total is not None:
            out["total_matches"] = total
        if nxt is not None:
            out["next"] = nxt
        if counts_citable is not None:
            out["counts_citable"] = counts_citable
        out["coverage"] = self.coverage.to_dict()
        out["results"] = [r.to_dict(verbose=verbose) for r in self.results]
        out["probes"] = [p.to_dict(verbose=verbose) for p in self.probes]
        if self.not_searched:
            out["not_searched"] = list(self.not_searched)
        out["asked"] = seen
        return out


@dataclass
class Probe:
    """One endpoint asked one exact question, and got nothing back.

    A negative is only as good as the record of what was actually asked. Prose
    like "searched OSCN" cannot be audited, re-run, or challenged; this can.
    """
    source: str                      # e.g. "courtlistener"
    endpoint: str = ""               # the URL or API path actually hit
    query: str = ""                  # the EXACT query string sent
    params: dict[str, Any] = field(default_factory=dict)   # filters that scoped it
    corpus: str = ""                 # what that endpoint covers, in one line
    result_count: int = 0
    exact_match_supported: bool | None = None   # None = unknown, see below
    at: float = 0.0                  # unix time of the probe

    def describe(self) -> str:
        bits = [f"{self.source}: {self.query!r} -> {self.result_count} results"]
        if self.params:
            bits.append("(" + ", ".join(f"{k}={v}" for k, v in self.params.items()) + ")")
        if self.exact_match_supported is False:
            bits.append("[FUZZY: endpoint does not honour exact-phrase matching]")
        return " ".join(bits)

    def to_dict(self, *, verbose: bool = False) -> dict[str, Any]:
        if verbose:
            return asdict(self)
        return {
            "source": self.source,
            "endpoint": self.endpoint,
            "result_count": self.result_count,
            "corpus": self.corpus,
        }


@dataclass
class VerifiedAbsence(Outcome):
    """Searched the right corpora by the right methods; it is not there.

    CITABLE -- but citable claims about absence need to state their own
    limits, because proving a negative in absolute terms is usually impossible.
    What is actually provable is narrower and worth saying precisely: THESE
    endpoints, asked THESE exact questions, returned nothing at THIS time.

    So the record is structured rather than prose. `probes` carries one entry
    per endpoint actually queried, with the exact query and the filters that
    scoped it, which makes the negative auditable, reproducible, and arguable.
    A reader can see what was NOT asked as easily as what was.

    `searched` remains as the human-readable summary, derived from the probes.
    """
    searched: str = ""
    probes: list[Probe] = field(default_factory=list)
    #: Corpora a reader should know were NOT consulted -- the honest boundary of
    #: the claim. A state-court silence is not a federal-court silence.
    not_searched: list[str] = field(default_factory=list)
    #: Why this negative might still be wrong. Populated by the source when it
    #: knows its own blind spots (fuzzy matching, page caps, coverage gaps).
    caveats: list[str] = field(default_factory=list)

    def __post_init__(self):
        """Refuse to exist on dirty coverage.

        This is the one invariant the tool is named for, and it was previously
        guarded only by verified_absence() -- so the obvious constructor
        bypassed it in silence, producing an object that renders as publishable
        and exits 11 while resting on engines that never answered. Convention is
        too thin for the claim this type makes.

        Callers should use verified_absence(), which downgrades to RateLimited
        rather than raising. Reaching the constructor directly with incomplete
        coverage is a programming error, so it is loud.
        """
        if not self.coverage.is_clean:
            raise ValueError(
                "VerifiedAbsence requires clean coverage; got "
                f"{self.coverage.summary()}. A tooling-limited negative is not "
                "an absence -- use verified_absence(), which downgrades to "
                "RateLimited."
            )

    @property
    def is_absolute(self) -> bool:
        """True only if every probe was exact-matched and nothing was left unsearched.

        Almost never true, and that is the point: the property exists so callers
        stop treating a bounded negative as an unbounded one.
        """
        return (bool(self.probes)
                and all(p.exact_match_supported for p in self.probes)
                and not self.not_searched
                and not self.caveats)

    def claim(self) -> str:
        """The bounded negative statement that can be cited."""
        n = len(self.probes)
        head = (f"Not found in {n} searched corpus/corpora"
                if n else "Not found")
        if self.not_searched:
            head += f"; NOT searched: {', '.join(self.not_searched)}"
        if self.caveats:
            head += f". Caveats: {'; '.join(self.caveats)}"
        return head

    def to_dict(self, *, verbose: bool = False) -> dict:
        """Lift the exact strings asked to the TOP LEVEL.

        They were always present, nested one level down inside probes[].query.
        Reaching them meant walking the structure -- the same defect the
        total_matches fix addressed on Hit. A consumer deciding whether to
        trust a negative should not have to dig for the thing the negative is
        ABOUT. `asked` is the specification; `outcome` is the verdict on it.
        """
        seen: list[dict] = []
        for pr in self.probes:
            q = (pr.query or "").strip()
            if not q:
                continue
            entry = {
                "query": q,
                "source": pr.source,
                "params": {k: v for k, v in (pr.params or {}).items() if v not in (None, "")},
                "exact_match_supported": pr.exact_match_supported,
            }
            if entry not in seen:
                seen.append(entry)
        return {
            "outcome": type(self).__name__,
            "query": self.query,
            "coverage": self.coverage.to_dict(),
            "searched": self.searched,
            "probes": [p.to_dict(verbose=verbose) for p in self.probes],
            "not_searched": list(self.not_searched),
            "caveats": list(self.caveats),
            "asked": seen,
            "asked_note": ("An absence of THESE STRINGS. A variant spelling, married "
                           "name, transliteration, or data-entry variant is a "
                           "different question and was not asked."),
        }

@dataclass
class AccessBlocker(Outcome):
    """Blocked. NOT a negative finding. Name the mechanism."""
    mechanism: Blocker = Blocker.FORBIDDEN
    url: str = ""
    detail: str = ""
    escalate_to_browser: bool = False

    def __post_init__(self):
        # Mechanisms a real browser can plausibly get past (spec 3a).
        self.escalate_to_browser = self.mechanism in {
            Blocker.CLOUDFLARE, Blocker.TURNSTILE, Blocker.RECAPTCHA,
            Blocker.DATADOME, Blocker.JS_ONLY, Blocker.AWS_WAF, Blocker.IMPERVA,
        }

    @property
    def is_wall(self) -> bool:
        """True when something actively refused us; False for 404s, timeouts, network failures, or usage errors.

        A 404 is not a wall, a slow/timed-out or unreachable host is not censorship or
        a shared 429 quota limit, a usage error means the request was
        invalid, and not-configured means setup is missing; in both nothing was searched.
        """
        return self.mechanism not in {Blocker.NOT_FOUND, Blocker.TIMEOUT, Blocker.NETWORK, Blocker.USAGE_ERROR,
                                      Blocker.NOT_CONFIGURED}


@dataclass
class RateLimited(Outcome):
    """Budget or throttle exhausted. EXPLICITLY NOT content-exhausted.

    The corpus logged this failure mode three separate times before the tool
    existed; each cost a full dispatch cycle. Warrants retry, not a writeup.
    """
    source: str = ""
    retry_after_s: int | None = None
    detail: str = ""

    def __post_init__(self):
        if self.retry_after_s is not None and not isinstance(self.retry_after_s, bool):
            import math
            self.retry_after_s = max(1, math.ceil(float(self.retry_after_s)))


@dataclass
class AwaitingHuman(Outcome):
    """Humanomation gate (spec P8).

    The pipeline automated to here. A human does the one thing only a human can
    do. Then the pipeline resumes. Instructions must be actionable in minutes —
    exact URL, exact query, exact field — never a prompt to re-derive the task.
    """
    gate_type: GateType = GateType.CAPTCHA
    instructions: str = ""
    url: str = ""
    resume_token: str = ""
    capture: list[str] = field(default_factory=list)  # what to bring back


@dataclass
class Held(Outcome):
    """Retrieved, archived, and SHA-256 hashed, but quarantined by a safety check.

    Claim nothing until human review approves or rejects the capture via
    `proviso gate ui` or `proviso gate review <token>`.
    """
    url: str = ""
    reason: str = ""
    archive_ref: dict[str, Any] = field(default_factory=dict)
    mechanical_flags: dict[str, Any] = field(default_factory=dict)
    classifier_trace: dict[str, Any] | None = None
    resume_token: str = ""
    instructions: str = ""


def verified_absence(query: str, coverage: Coverage, searched: str,
                     probes: "list[Probe] | None" = None,
                     not_searched: list[str] | None = None,
                     caveats: list[str] | None = None):
    """Construct a VerifiedAbsence, or refuse.

    Guard rail: if any engine was rate-limited or errored, this is NOT a
    verified absence -- it is a tooling-limited negative, and the corpus is
    emphatic that the two must never be conflated.

    `probes` records what was ACTUALLY asked, endpoint by endpoint, with the
    exact query. Proving a negative in absolute terms is usually impossible;
    what IS provable is "these endpoints, asked these questions, returned
    nothing at this time." A caller that passes probes gets an auditable
    negative; one that passes none gets a prose-only claim, which is weaker and
    now visibly so.
    """
    if not coverage.is_clean:
        return RateLimited(
            query=query, coverage=coverage, source=searched,
            detail=("Cannot certify absence: coverage incomplete "
                    f"({coverage.summary()}). Tooling-limited negative, NOT content-exhausted."),
        )
    return VerifiedAbsence(query=query, coverage=coverage, searched=searched,
                           probes=probes or [], not_searched=not_searched or [],
                           caveats=caveats or [])


def absence_meta(probes: "list[Probe]", not_searched: list[str] | None,
                 caveats: list[str] | None, shape_verified: str) -> dict:
    """The sidecar stored with a cached absence.

    `shape_verified` names the positive marker the response carried. A cached
    empty result without it is not replayed -- see replay_cached.
    """
    if not shape_verified:
        raise ValueError("a cached absence must name the shape marker it rests on")
    return {"probes": [asdict(p) for p in probes],
            "not_searched": list(not_searched or []),
            "caveats": list(caveats or []),
            "shape_verified": shape_verified}


def replay_cached(query: str, rows, fetched_at: float, *, source: str,
                  searched: str, index_origin: str = "n/a", meta: dict | None = None):
    """Rebuild an outcome from cache, disclosing that it IS from cache.

    Returns None for a cached EMPTY result that carries no `shape_verified`
    marker. Such a row was written when zero parsed rows was enough to cache
    an absence, so it may record an error body or a challenge page; the caller
    treats None as a cache miss and asks the source again.

    Every source previously synthesised a clean Coverage at read time, which
    asserted responsiveness that was never re-tested and dated the finding
    'now'. A replayed VerifiedAbsence is a claim about the world when the
    search ran -- so it carries that age, and says so in `searched`.
    """
    import time as _t
    age = max(0.0, _t.time() - fetched_at)
    cov = Coverage(queried=[source], responsive=[source], indexes=[index_origin],
                   cache_hits=1, cache_age_s=age)
    m = meta or {}
    raw_probes = m.get("probes") or []
    rebuilt_probes: list[Probe] = []
    for p in raw_probes:
        if isinstance(p, dict):
            try:
                rebuilt_probes.append(Probe(**p))
            except TypeError:
                pass
    if rows:
        return Hit(
            query=query,
            coverage=cov,
            results=[Result(**r) for r in rows],
            probes=rebuilt_probes,
            not_searched=list(m.get("not_searched") or []),
        )
    mins = int(age // 60)
    when = f"{mins}m ago" if mins < 60 else f"{mins // 60}h ago"
    # An absence's SCOPE is part of the claim, not decoration. Replaying without
    # it produced claim() == "Not found" for a negative that, on the cache MISS
    # minutes earlier, had named its unsearched corpora and its caveats. Same
    # question, same exit 11, materially weaker sentence -- and the caveat is
    # exactly what the README says keeps a published claim defensible.
    if not m.get("shape_verified"):
        return None
    return verified_absence(
        query, cov, f"{searched} [cached, established {when}]",
        probes=[Probe(**p) for p in m.get("probes", [])],
        not_searched=m.get("not_searched") or [],
        caveats=m.get("caveats") or [])
