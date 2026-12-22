"""SQLite-backed cache, rate limiter, and job queue.

All three share one database because all three are PROCESS-SHARED state. The
2026-08-19 session ran ~12 parallel workers, each of which assumed it owned the
whole search budget; they collectively exhausted 200 calls. Rate limits are a
property of the SOURCE, not of the worker, so the ledger must be shared.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

#: Locations an evidence-search (or older cascade-search) install used, newest
#: first. Proviso reads them only as a fallback, in place; see `resolve_location`.
LEGACY_ROOTS = (".evidence-search", ".cascade-search")

#: The release that removes legacy-store support (the fallback and its notice).
LEGACY_REMOVAL_RELEASE = "0.3.0"

#: PROVISO_* variable -> the legacy variables that used to set the same path.
LEGACY_ENV = {
    "PROVISO_DB": ("EVIDENCE_DB", "CASCADE_DB"),
    "PROVISO_ARCHIVE": ("EVIDENCE_ARCHIVE", "CASCADE_ARCHIVE"),
}


class Location:
    """Where one store path resolved to, and why (`doctor` prints `why`)."""

    __slots__ = ("path", "why", "legacy", "notice")

    def __init__(self, path: Path, why: str, legacy: bool = False, notice: str = ""):
        self.path, self.why, self.legacy, self.notice = path, why, legacy, notice


def _safe_exists(path: Path) -> bool:
    """Return True if `path` exists; treat unreadable/permission-denied paths as absent."""
    try:
        return path.exists()
    except OSError:
        return False


def _safe_home() -> Path | None:
    """Return Path.home() or None when $HOME cannot be resolved."""
    try:
        return Path.home()
    except RuntimeError:
        return None


def find_legacy(env_var: str, leaf: str) -> Location | None:
    """First legacy location for `leaf` that is set or exists, else None.

    Order: the legacy environment variables (an explicit path is honoured even
    if nothing is there yet, as evidence-search did), then the legacy default
    roots, taken only when they hold the leaf.
    """
    for var in LEGACY_ENV.get(env_var, ()):
        explicit = os.environ.get(var)
        if explicit:
            return Location(Path(explicit).expanduser(), f"{var} is set (legacy evidence-search variable)",
                            True, f"{var}={explicit}")
    home = _safe_home()
    if home is None:
        return None
    for root in LEGACY_ROOTS:
        cand = home / root / leaf
        if _safe_exists(cand):
            return Location(cand, f"no {home / '.proviso' / leaf}; found legacy {cand}", True,
                            str(home / root))
    return None


def resolve_location(env_var: str, leaf: str) -> Location:
    """Resolve a store path without printing anything.

    Precedence: PROVISO_* env > ~/.proviso/<leaf> if it exists > legacy env
    (EVIDENCE_*, then CASCADE_*) > ~/.evidence-search/<leaf> >
    ~/.cascade-search/<leaf> > create ~/.proviso/<leaf>.

    The legacy fallback exists because a rename that silently starts an empty
    store is not cosmetic: the rate-limit ledger and the open gates live in
    store.db, and an empty one reads as "no calls spent, nothing pending", so
    the next parallel run walks into upstream 429s and forgets its gates. The
    archive is an append-only provenance chain; starting a second one beside
    the first puts a seam in it. So a legacy store is used in place, with a
    notice, until `proviso store migrate` copies it.
    """
    explicit = os.environ.get(env_var)
    if explicit:
        return Location(Path(explicit).expanduser(), f"{env_var} is set")
    home = _safe_home()
    if home is None:
        fallback = Path(leaf)
        return Location(fallback, f"$HOME unavailable; defaulting to {fallback}")
    current = home / ".proviso" / leaf
    if _safe_exists(current):
        return Location(current, f"{current} exists")
    legacy = find_legacy(env_var, leaf)
    if legacy is not None:
        return legacy
    return Location(current, f"no store found; {current} will be created")


_announced: set[str] = set()


def check_store_aliases(env_var: str, loc: Location) -> None:
    """Warn about a deprecated EVIDENCE_DB / EVIDENCE_ARCHIVE name (removal: see env.py).

    Only when the old name matters (it is in use, or it is set beside the new
    one and ignored). Never at import time: resolving a path must stay silent.
    """
    from .env import deprecated_name_warning, warn_once
    old = LEGACY_ENV[env_var][0]
    if not os.environ.get(old):
        return
    if os.environ.get(env_var):
        warn_once(old, deprecated_name_warning(old, env_var, ignored=True, kind="variable"))
    elif loc.legacy and loc.notice.startswith(old + "="):
        warn_once(old, deprecated_name_warning(old, env_var, kind="variable"))


def announce_legacy(loc: Location) -> None:
    """Print one deprecation notice per process per legacy source, to stderr."""
    if not loc.legacy or loc.notice in _announced:
        return
    _announced.add(loc.notice)
    print(
        f"proviso: no ~/.proviso store; using the legacy evidence-search store "
        f"({loc.notice}) in place; legacy store support is removed in "
        f"{LEGACY_REMOVAL_RELEASE}; run `proviso store migrate` to copy it to ~/.proviso.",
        file=sys.stderr,
    )


def _resolve(env_var: str, leaf: str) -> Path:
    """Storage path for `leaf`; see `resolve_location` for the precedence."""
    return resolve_location(env_var, leaf).path


#: The call ledger and cache. Override with PROVISO_DB.
#:
#: This is SHARED STATE by design -- the rate limiter's whole point is that
#: parallel workers spend one budget, not one each. That makes an override
#: necessary rather than merely convenient: a test suite (or a second profile)
#: must be able to get its own ledger instead of racing the real one.
#: Resolved lazily via `db_location()` / `default_db_path()` so importing
#: `proviso.core.store` (or running `proviso --help` in read-only $HOME
#: sandboxes) never touches the filesystem.
_INITIAL_DEFAULT_DB: Path | None = None
DEFAULT_DB: Path | None = _INITIAL_DEFAULT_DB


def db_location() -> Location:
    """The active ledger location and why, honouring monkeypatched DEFAULT_DB."""
    if os.environ.get("PROVISO_DB"):
        return resolve_location("PROVISO_DB", "store.db")
    if DEFAULT_DB is not None and DEFAULT_DB != _INITIAL_DEFAULT_DB:
        return Location(Path(DEFAULT_DB), "DEFAULT_DB override")
    return resolve_location("PROVISO_DB", "store.db")


def default_db_path(announce: bool = True) -> Path:
    """Resolve the active SQLite ledger path dynamically while honoring monkeypatches."""
    loc = db_location()
    if announce:
        check_store_aliases("PROVISO_DB", loc)
        announce_legacy(loc)
    return loc.path

SCHEMA = """
CREATE TABLE IF NOT EXISTS cache (
    key TEXT PRIMARY KEY, source TEXT NOT NULL, payload TEXT NOT NULL,
    fetched_at REAL NOT NULL, expires_at REAL
);
CREATE INDEX IF NOT EXISTS idx_cache_expires ON cache(expires_at) WHERE expires_at IS NOT NULL;
CREATE TABLE IF NOT EXISTS calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL, at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_calls_source_at ON calls(source, at);
CREATE INDEX IF NOT EXISTS idx_calls_at ON calls(at);
-- Full upstream records, verbatim.
--
-- The cache stores what we EMIT; this stores what we RECEIVED. Those diverged
-- badly on CourtListener, whose parser kept 4 of 30 fields: a worker counting an
-- industry lost `firm` and `attorney` (who retained the expert -- the money
-- question), `cause`, and `recap_documents`, and fell back to raw HTTP to get
-- fields we had already fetched and discarded.
--
-- Returning all 30 in every result is the opposite error: it spends the
-- caller's context on fields nobody asked for, which is what `extract` exists
-- to prevent. So: persist everything once, return a curated view, and let the
-- caller fetch the rest by id when a specific record turns out to matter.
CREATE TABLE IF NOT EXISTS records (
    record_id TEXT PRIMARY KEY,   -- <source>:<stable upstream id or content hash>
    source TEXT NOT NULL,
    query TEXT NOT NULL,
    payload TEXT NOT NULL,        -- the upstream object, verbatim
    fetched_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_records_source_q ON records(source, query);
CREATE TABLE IF NOT EXISTS record_provenance (
    record_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    url TEXT,
    raw_sha256 TEXT,
    archive_path TEXT,
    capture_id TEXT,
    method TEXT,
    recorded_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_record_prov_sha ON record_provenance(raw_sha256);
-- Consecutive failures per source, for escalating backoff.
--
-- Fixed windows assume every call has an equal chance of working. A source
-- that is hard-down does not: retrying it on schedule burns budget and wall
-- clock to learn what the last four calls already established. SearXNG models
-- this with continuous_errors driving ban_time_on_fail up to a ceiling; this
-- is the same idea over the shared ledger, so the backoff is shared too.
CREATE TABLE IF NOT EXISTS failures (
    source TEXT PRIMARY KEY,
    consecutive INTEGER NOT NULL,
    last_at REAL NOT NULL,
    reason TEXT
);
-- A shared "do not call before T", written when a source answers 429.
--
-- The process that received the 429 knew to stop. Every other process did
-- not: its reservation passed the windows (which count OUR calls, not the
-- source's view of them) and it walked into the same wall. On 2026-11-03 that
-- is how parallel agents starved a limit they were each individually under.
CREATE TABLE IF NOT EXISTS blocks (
    source TEXT PRIMARY KEY,
    until REAL NOT NULL,
    set_at REAL NOT NULL,
    reason TEXT
);
CREATE TABLE IF NOT EXISTS jobs (
    token TEXT PRIMARY KEY, source TEXT NOT NULL, state TEXT NOT NULL,
    payload TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL,
    result TEXT
);
CREATE TABLE IF NOT EXISTS safety_calibrations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT NOT NULL,
    url TEXT NOT NULL,
    capture_id TEXT NOT NULL,
    raw_sha256 TEXT NOT NULL,
    extracted_sha256 TEXT,
    mechanical_flags TEXT NOT NULL,
    classifier_trace TEXT,
    human_verdict TEXT NOT NULL,
    operator_note TEXT,
    decided_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_safety_cal_sha ON safety_calibrations(raw_sha256);
"""


def normalize_url(url: str) -> str:
    """Normalize before hashing.

    SearXNG dedups on hash(result) with NO url normalization -- its own docs say
    so -- which lets the same page appear repeatedly under tracking params. Strip
    them, drop www., lowercase host, normalize the trailing slash.
    """
    try:
        p = urlsplit(url.strip())
    except ValueError:
        return url.strip()
    host = (p.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if p.port:
        host = f"{host}:{p.port}"
    # Strip ANALYTICS params only. `ref` and `source` were previously stripped
    # as tracking, but on government sites they are frequently SEMANTIC -- a
    # docket's source system, a registry's referring dataset -- and dropping
    # them collapses two distinct records into one in the dedup path.
    q = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
         if not (k.lower().startswith(("utm_", "fbclid", "gclid", "mc_"))
                 or k.lower() in {"_ga", "_gl", "igshid", "mkt_tok"})]
    path = p.path.rstrip("/") or "/"
    return urlunsplit((p.scheme.lower() or "https", host, path, urlencode(q), ""))


def cache_key(source: str, query: str, **params) -> str:
    blob = json.dumps({"s": source, "q": query.strip().lower(), "p": params}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:32]


class CachePoisoned(Exception):
    """Refused to store a payload that looks like a parse failure.

    A transient parser bug becomes a 24-hour silent wrong answer once it is
    cached. On 2026-08-19 a ProPublica parse regression wrote 35 rows all
    titled "(unnamed appointee)" pointing at one fallback URL; every later
    call served them, looking like a healthy broad hit.
    """


# Placeholder titles a parser emits when it failed to find the real field.
_PLACEHOLDERS = ("(unnamed", "(untitled", "(unknown", "(none)", "n/a", "")


def looks_degenerate(rows) -> bool:
    """True if a multi-row result set collapses to one placeholder identity.

    Deliberately conservative: it fires only when EVERY row shares a single
    title AND that title reads as a parser fallback, or when every row shares
    one URL. Genuine result sets vary in at least one of those.
    """
    if not isinstance(rows, list) or len(rows) < 3:
        return False
    dicts = [r for r in rows if isinstance(r, dict)]
    if len(dicts) != len(rows):
        return False

    titles = {(r.get("title") or "").strip().lower() for r in dicts}
    if len(titles) == 1:
        only = next(iter(titles))
        if any(only.startswith(p) for p in _PLACEHOLDERS if p) or only == "":
            return True

    urls = {(r.get("url") or "").strip() for r in dicts}
    if len(urls) == 1 and len(titles) == 1:
        return True
    return False


_SCHEMA_VERSION = 3


class Store:
    def __init__(self, db_path: Path | None = None):
        self.path = Path(db_path) if db_path is not None else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        self.conn.execute("PRAGMA busy_timeout=30000")
        self.conn.execute("PRAGMA journal_mode=WAL")  # concurrent workers
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self._auto_prune_every: int = 128
        uv_row = self.conn.execute("PRAGMA user_version").fetchone()
        has_calls = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='calls'"
        ).fetchone()
        if not has_calls or (uv_row and uv_row[0] < _SCHEMA_VERSION):
            self.conn.executescript(SCHEMA)
            self.conn.execute(f"PRAGMA user_version={_SCHEMA_VERSION}")

    def close(self) -> None:
        """Release the sqlite handle. Idempotent.

        Long-lived processes that open a Store per unit of work (the gate UI
        opens one per HTTP request) otherwise leak a connection each time.
        """
        conn = getattr(self, "conn", None)
        if conn is not None:
            conn.close()
            self.conn = None

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ---- cache -------------------------------------------------------------
    def get(self, key: str):
        row = self.conn.execute(
            "SELECT payload, expires_at FROM cache WHERE key=?", (key,)).fetchone()
        if not row:
            return None
        payload, expires = row
        if expires and time.time() > expires:
            self.conn.execute("DELETE FROM cache WHERE key=?", (key,))
            return None
        return json.loads(payload)

    def get_entry(self, key: str, with_meta: bool = False):
        """Return (payload, fetched_at) or None.

        A cached VerifiedAbsence is a claim about the world at a point in time.
        Replaying it without that timestamp presents a stale negative as fresh.

        `with_meta` returns (payload, fetched_at, meta) instead. Rows written
        before the sidecar existed, or without one, yield an empty dict -- so an
        existing store keeps working and simply replays the weaker claim.
        """
        row = self.conn.execute(
            "SELECT payload, expires_at, fetched_at FROM cache WHERE key=?", (key,)).fetchone()
        if not row:
            return None
        payload, expires, fetched_at = row
        if expires and time.time() > expires:
            self.conn.execute("DELETE FROM cache WHERE key=?", (key,))
            return None
        data = json.loads(payload)
        meta: dict = {}
        if isinstance(data, dict) and "__rows__" in data:
            data, meta = data["__rows__"], data.get("__meta__") or {}
        if with_meta:
            return data, fetched_at, meta
        return data, fetched_at

    def put(self, key: str, source: str, payload, ttl_s: int | None = 86400,
            is_metadata: bool = False, meta: dict | None = None) -> bool:
        """Store a response, unless the source's policy forbids it.

        Returns True if written, False if policy refused. Callers that care
        whether the cache is warm must check: a silent no-op would present an
        all-miss cache as a TTL or key bug rather than as policy.

        Spec §5: payloads from engines whose terms forbid storage must not be
        cached -- we record the call, never the results. That was documented
        here but enforced nowhere, so a future cacheable=False source would
        have been silently cached. No policy sets it today; the check exists so
        that adding one is sufficient.

        `is_metadata` exempts writes that are not results. A source's key is
        also used for its own bookkeeping (SearXNG caches its /config engine
        roster under SOURCE), and cacheable is about storing RESULTS -- letting
        it disable the roster cache would force a /config fetch per search and
        degrade coverage arithmetic when that fetch fails.
        """
        from .limits import POLICIES
        pol = POLICIES.get(source)
        if pol is None and source:
            try:
                from .registry import get_spec

                sp = get_spec(source)
                if sp is not None:
                    pol = POLICIES.get(sp.policy_name) or sp.policy
            except Exception:
                pol = None
        if not is_metadata and pol is not None and not pol.cacheable:
            return False
        if looks_degenerate(payload):
            raise CachePoisoned(
                f"refusing to cache {len(payload)} {source} rows that collapse to a "
                "single placeholder identity -- this is a parse failure, not a result set")
        now = time.time()
        body = json.dumps(payload)
        if meta:
            # An absence's SCOPE travels with it or the replay is weaker than
            # the original. Wrapped rather than schema-changed so an existing
            # store keeps reading: get_entry unwraps, and a row written by an
            # older version is still a bare list.
            body = json.dumps({"__rows__": payload, "__meta__": meta})
        self.conn.execute(
            "INSERT OR REPLACE INTO cache VALUES (?,?,?,?,?)",
            (key, source, body, now, now + ttl_s if ttl_s else None))
        return True

    # ---- failure backoff --------------------------------------------------
    def record_failure(self, source: str, reason: str = "") -> int:
        """Atomically increment consecutive failure count. Returns new streak length."""
        now = time.time()
        reason_s = reason[:200]
        try:
            row = self.conn.execute(
                "INSERT INTO failures (source, consecutive, last_at, reason) VALUES (?, 1, ?, ?) "
                "ON CONFLICT(source) DO UPDATE SET "
                "consecutive = failures.consecutive + 1, "
                "last_at = excluded.last_at, "
                "reason = excluded.reason "
                "RETURNING consecutive",
                (source, now, reason_s),
            ).fetchone()
            return int(row[0])
        except sqlite3.OperationalError:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                row = self.conn.execute(
                    "SELECT consecutive FROM failures WHERE source=?", (source,)).fetchone()
                n = (row[0] if row else 0) + 1
                self.conn.execute("INSERT OR REPLACE INTO failures VALUES (?,?,?,?)",
                                  (source, n, now, reason_s))
                self.conn.execute("COMMIT")
                return n
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise

    def clear_failures(self, source: str) -> None:
        """A success resets the streak. Backoff punishes a RUN, not a blip."""
        self.conn.execute("DELETE FROM failures WHERE source=?", (source,))

    def failure_state(self, source: str):
        row = self.conn.execute(
            "SELECT consecutive, last_at, reason FROM failures WHERE source=?",
            (source,)).fetchone()
        if not row:
            return 0, 0.0, ""
        return row[0], row[1], row[2] or ""

    # ---- shared upstream block (429) -------------------------------------
    def block_until(self, source: str, until: float, reason: str = "") -> float:
        """Refuse every reservation for `source` until `until`. Returns the
        deadline in force. Never shortens a block another process already set:
        two 429s with different Retry-After values keep the later deadline."""
        now = time.time()
        self.conn.execute(
            "INSERT INTO blocks VALUES (?,?,?,?) ON CONFLICT(source) DO UPDATE SET "
            "set_at=excluded.set_at, reason=excluded.reason, "
            "until=MAX(until, excluded.until)",
            (source, until, now, reason[:200]))
        return self.blocked_until(source)[0]

    def blocked_until(self, source: str) -> tuple[float, str]:
        """(deadline, reason) of an ACTIVE block, or (0.0, "") when clear."""
        row = self.conn.execute(
            "SELECT until, reason FROM blocks WHERE source=? AND until > ?",
            (source, time.time())).fetchone()
        return (row[0], row[1] or "") if row else (0.0, "")

    def clear_block(self, source: str, force: bool = False) -> None:
        """Drop a block that has run out (any block, with `force`).

        Called on a success. A block still in force is kept: no call can be
        reserved while it stands, so a success arriving during it belongs to a
        request sent BEFORE the 429 and says nothing about whether the source
        has reopened.
        """
        if force:
            self.conn.execute("DELETE FROM blocks WHERE source=?", (source,))
        else:
            self.conn.execute("DELETE FROM blocks WHERE source=? AND until <= ?",
                              (source, time.time()))

    def active_sources(self, prefix: str, window_s: float = 3600.0) -> list[str]:
        """Ledger names starting with `prefix` that have recent calls, a block
        or a failure streak. Per-host buckets are not in POLICIES, so this is
        how `limits` finds the ones worth showing."""
        like = prefix.replace("%", "") + "%"
        rows = self.conn.execute(
            "SELECT DISTINCT source FROM calls WHERE source LIKE ? AND at > ? "
            "UNION SELECT source FROM blocks WHERE source LIKE ? AND until > ? "
            "UNION SELECT source FROM failures WHERE source LIKE ?",
            (like, time.time() - window_s, like, time.time(), like)).fetchall()
        return sorted(r[0] for r in rows)

    # ---- full upstream records ------------------------------------------
    def put_record(
        self,
        record_id: str,
        source: str,
        query: str,
        payload: dict,
        *,
        provenance: dict | None = None,
    ) -> None:
        """Persist one upstream object verbatim, keyed for later retrieval."""
        now = time.time()
        self.conn.execute(
            "INSERT OR REPLACE INTO records VALUES (?,?,?,?,?)",
            (record_id, source, query, json.dumps(payload), now))
        if provenance:
            self.put_record_provenance(record_id, source, provenance, recorded_at=now)

    def try_put_record(
        self,
        record_id: str,
        source: str,
        query: str,
        payload: dict,
        *,
        provenance: dict | None = None,
    ) -> bool:
        """Persist one upstream object, returning False rather than raising on DB errors."""
        try:
            self.put_record(record_id, source, query, payload, provenance=provenance)
            return True
        except Exception:
            return False

    def put_record_provenance(
        self,
        record_id: str,
        source: str,
        provenance: dict,
        *,
        recorded_at: float | None = None,
    ) -> None:
        """Align a stored record with its retrieval URL and `$PROVISO_ARCHIVE` SHA-256."""
        arch = provenance.get("archive_ref") if isinstance(provenance.get("archive_ref"), dict) else {}
        raw_sha = str(provenance.get("raw_sha256") or arch.get("sha256") or "")
        arch_path = str(provenance.get("archive_path") or arch.get("path") or "")
        cap_id = str(provenance.get("capture_id") or arch.get("capture_id") or "")
        url = str(provenance.get("url") or "")
        method = str(provenance.get("method") or "")
        self.conn.execute(
            "INSERT OR REPLACE INTO record_provenance "
            "(record_id, source, url, raw_sha256, archive_path, capture_id, method, recorded_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (
                record_id,
                source,
                url or None,
                raw_sha or None,
                arch_path or None,
                cap_id or None,
                method or None,
                float(recorded_at if recorded_at is not None else time.time()),
            ),
        )

    def get_record_provenance(self, record_id: str) -> dict | None:
        """Return aligned archive/URL provenance for `record_id`, if recorded."""
        try:
            row = self.conn.execute(
                "SELECT url, raw_sha256, archive_path, capture_id, method, recorded_at "
                "FROM record_provenance WHERE record_id=?",
                (record_id,),
            ).fetchone()
        except sqlite3.Error:
            return None
        if not row:
            return None
        out = {
            "url": row[0],
            "raw_sha256": row[1],
            "archive_path": row[2],
            "capture_id": row[3],
            "method": row[4],
            "recorded_at": row[5],
        }
        return {k: v for k, v in out.items() if v is not None}

    def get_record(self, record_id: str):
        row = self.conn.execute(
            "SELECT payload, source, query, fetched_at FROM records WHERE record_id=?",
            (record_id,)).fetchone()
        if not row:
            return None
        rec = {"record_id": record_id, "source": row[1], "query": row[2],
               "fetched_at": row[3], "payload": json.loads(row[0])}
        prov = self.get_record_provenance(record_id)
        if prov:
            rec["provenance"] = prov
        return rec

    def _records_where(self, source: str | None = None, query: str | None = None) -> tuple[str, list]:
        where, args = [], []
        if source:
            where.append("source=?"); args.append(source)
        if query:
            where.append("query LIKE ?"); args.append(f"%{query}%")
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        return clause, args

    def count_records(self, source: str | None = None, query: str | None = None) -> int:
        """Count stored records matching the same filters as ``find_records``."""
        clause, args = self._records_where(source=source, query=query)
        row = self.conn.execute(f"SELECT COUNT(*) FROM records{clause}", args).fetchone()
        return int(row[0]) if row else 0

    def find_records(self, source: str | None = None, query: str | None = None,
                     limit: int = 50) -> list[dict]:
        from .records import record_summary

        clause, args = self._records_where(source=source, query=query)
        sql = (
            "SELECT record_id, source, query, fetched_at, payload FROM records"
            f"{clause} ORDER BY fetched_at DESC LIMIT ?"
        )
        args.append(limit)
        rows: list[dict] = []
        for r in self.conn.execute(sql, args).fetchall():
            try:
                payload = json.loads(r[4]) if r[4] else {}
            except (ValueError, TypeError):
                payload = {}
            summary = record_summary(payload)
            rows.append({
                "record_id": r[0],
                "source": r[1],
                "query": r[2],
                "fetched_at": r[3],
                "title": summary["title"],
                "url": summary["url"],
            })
        return rows

    # ---- rate limiting -----------------------------------------------------
    def record_call(self, source: str) -> None:
        self.conn.execute("INSERT INTO calls (source, at) VALUES (?,?)", (source, time.time()))

    def reserve_call(self, source: str, windows, min_interval_s: float = 0.0,
                     session_max: int | None = None, session_window_s: float = 3600.0):
        """Atomically claim one call against every window, or refuse.

        check-then-record is a TOCTOU race: N workers all read the same
        under-limit count before any of them writes, and all N proceed. That is
        precisely how the 2026-08-19 session burned 200 calls with ~12 workers.

        Here the claim is INSERTed first and validated inside a single
        BEGIN IMMEDIATE transaction, so SQLite serialises concurrent claimants.
        A claim that would breach a limit is rolled back, leaving no phantom
        call in the ledger.

        Returns (allowed, retry_after_s, reason).
        """
        return self.reserve_call_ex(source, windows, min_interval_s,
                                    session_max, session_window_s)[:3]

    def reserve_call_ex(self, source: str, windows, min_interval_s: float = 0.0,
                        session_max: int | None = None,
                        session_window_s: float = 3600.0):
        """reserve_call, plus WHAT refused: (allowed, retry_after_s, reason, kind).

        `kind` is "" when allowed, else one of "busy", "blocked", "spacing",
        "session" or "window:<seconds>". A caller deciding whether a refusal is
        worth sleeping through needs that, and parsing it back out of the
        reason string is how `--wait` came to key on the words "min interval".
        """
        try:
            self.conn.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as e:
            return False, 1.0, f"{source}: ledger busy ({e})", "busy"
        # Take the timestamp only once the write lock is held: BEGIN IMMEDIATE can
        # wait up to busy_timeout (30s) under contention, and a claim stamped before
        # that wait would expire early and let a window be overrun (#71).
        now = time.time()
        try:
            # An upstream 429 another process received. Read inside the same
            # transaction as the claim, so a block written a moment ago cannot
            # be missed by a reservation already in progress.
            row = self.conn.execute(
                "SELECT until, reason FROM blocks WHERE source=?", (source,)).fetchone()
            if row and row[0] > now:
                self.conn.execute("ROLLBACK")
                left = row[0] - now
                return False, round(max(1.0, left), 1), (
                    f"{source}: upstream said stop ({row[1] or 'HTTP 429'}) -- shared "
                    f"block for every process, {int(left) + 1}s left"), "blocked"

            # Validate spacing, session cap, and ALL rate-limit windows BEFORE
            # INSERT using one covering-index scan over `idx_calls_source_at`,
            # avoiding dirty-page writes + WAL rollback churn on refused calls.
            spans: list[float] = []
            if min_interval_s > 0:
                spans.append(float(min_interval_s))
            if session_max is not None:
                spans.append(float(session_window_s))
            for w_s, _ in windows:
                spans.append(float(w_s))

            if spans:
                select_exprs = [
                    "MAX(at)",
                    "COUNT(CASE WHEN at > ? THEN 1 END)",
                    "COUNT(CASE WHEN at > ? THEN 1 END)",
                ]
                sql_args: list[float | str] = [now - 10.0, now - 60.0]
                if session_max is not None:
                    s_cut = now - session_window_s
                    select_exprs.append("COUNT(CASE WHEN at > ? THEN 1 END)")
                    select_exprs.append("MIN(CASE WHEN at > ? THEN at END)")
                    sql_args.extend([s_cut, s_cut])
                for w_s, _ in windows:
                    w_cut = now - w_s
                    select_exprs.append("COUNT(CASE WHEN at > ? THEN 1 END)")
                    select_exprs.append("MIN(CASE WHEN at > ? THEN at END)")
                    sql_args.extend([w_cut, w_cut])

                max_lookback = max([*spans, 60.0])
                sql = f"SELECT {', '.join(select_exprs)} FROM calls WHERE source = ? AND at > ?"
                sql_args.extend([source, now - max_lookback])
                stats = self.conn.execute(sql, sql_args).fetchone()
                c10 = int(stats[1] or 0)
                c60 = int(stats[2] or 0)
                idx = 3

                if min_interval_s > 0:
                    last = stats[0] if stats and stats[0] else None
                    if last is not None and (gap := now - last) < min_interval_s:
                        self.conn.execute("ROLLBACK")
                        return False, round(min_interval_s - gap, 3), (
                            f"{source}: min interval {min_interval_s}s "
                            f"({round(min_interval_s - gap, 2)}s remaining; "
                            f"recent velocity: {c10} in 10s, {c60} in 60s)"), "spacing"

                if session_max is not None:
                    used = int(stats[idx] or 0)
                    oldest = stats[idx + 1]
                    idx += 2
                    if used >= session_max:
                        self.conn.execute("ROLLBACK")
                        retry = max(1.0, (oldest + session_window_s) - now) if oldest else None
                        return False, retry, (
                            f"session cap {session_max} reached for {source} "
                            f"in the last {int(session_window_s)}s"), "session"

                worst = None
                for window_s, max_calls in windows:
                    prior_count = int(stats[idx] or 0)
                    prior_oldest = stats[idx + 1]
                    idx += 2
                    if prior_count >= max_calls:
                        eff_oldest = min(prior_oldest, now) if prior_oldest is not None else now
                        retry = max(1.0, (eff_oldest + window_s) - now)
                        if worst is None or retry > worst[0]:
                            worst = (
                                retry,
                                f"{source}: {prior_count}/{max_calls} calls in {int(window_s)}s window "
                                f"(reopens in {round(retry, 1)}s; recent velocity: {c10} in 10s, {c60} in 60s)",
                                f"window:{window_s:g}",
                            )
                if worst is not None:
                    self.conn.execute("ROLLBACK")
                    return False, worst[0], worst[1], worst[2]

            cur = self.conn.execute("INSERT INTO calls (source, at) VALUES (?,?)", (source, now))
            call_id = int(cur.lastrowid or 0)
            self.conn.execute("COMMIT")
            if self._auto_prune_every > 0 and call_id > 0 and call_id % self._auto_prune_every == 0:
                self._maybe_opportunistic_prune(now, extra_max_window_s=max(spans, default=0.0))
            return True, None, "", ""
        except BaseException:
            try:
                self.conn.execute("ROLLBACK")
            except sqlite3.OperationalError:
                pass
            raise

    def _maybe_opportunistic_prune(self, now: float, *, extra_max_window_s: float = 0.0) -> None:
        """Bounded post-COMMIT ledger maintenance (never blocks or fails a reservation)."""
        from .limits import max_configured_window_s

        retention_s = max(7 * 86400.0, max_configured_window_s(), float(extra_max_window_s))
        try:
            self.conn.execute("DELETE FROM blocks WHERE until <= ?", (now,))
            self.conn.execute(
                "DELETE FROM calls WHERE id IN (SELECT id FROM calls WHERE at <= ? LIMIT 500)",
                (now - retention_s,),
            )
            self.conn.execute(
                "DELETE FROM cache WHERE key IN ("
                "SELECT key FROM cache WHERE expires_at IS NOT NULL AND expires_at <= ? LIMIT 200)",
                (now,),
            )
        except sqlite3.Error:
            pass

    def count_calls(self, source: str, window_s: float) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) FROM calls WHERE source=? AND at > ?",
            (source, time.time() - window_s)).fetchone()
        return row[0] if row else 0

    def oldest_call_in_window(self, source: str, window_s: float) -> float | None:
        row = self.conn.execute(
            "SELECT MIN(at) FROM calls WHERE source=? AND at > ?",
            (source, time.time() - window_s)).fetchone()
        return row[0] if row and row[0] else None

    def recent_call_telemetry(
        self,
        source: str,
        *,
        now: float | None = None,
        capacity_60s: int | None = None,
    ) -> dict:
        """Read-only call velocity in the shared ledger over the last 10s and 60s."""
        t_now = time.time() if now is None else now
        rows = self.conn.execute(
            "SELECT at FROM calls WHERE source=? AND at > ? ORDER BY at ASC",
            (source, t_now - 60.0),
        ).fetchall()
        ts = [float(r[0]) for r in rows]
        c60 = len(ts)
        c10 = sum(1 for t in ts if t > t_now - 10.0)
        last_age = round(max(0.0, t_now - ts[-1]), 2) if ts else None
        if c60 == 0:
            regime = "idle"
        elif capacity_60s is not None and c60 >= capacity_60s:
            regime = "saturated"
        elif c10 >= 5 or (c60 >= 4 and c10 >= max(3, (c60 + 1) // 2)):
            regime = "burst"
        else:
            regime = "steady"
        return {
            "calls_last_10s": c10,
            "calls_last_60s": c60,
            "last_call_age_s": last_age,
            "regime": regime,
        }

    # ---- jobs (incl. humanomation gates, spec P8) --------------------------
    def create_job(self, source: str, state: str, payload: dict) -> str:
        """Create a job, or return the token of an equivalent one already open.

        Gates are content-addressable in practice: same source, same URL, same
        thing for a human to do. Minting a fresh token per attempt meant one
        OSCN search parked three times under three tokens, and a person clearing
        the queue would have solved the identical Turnstile three times. Nine
        open gates covered five distinct URLs.

        Deduping here rather than at either call site covers both paths --
        `gates.open_gate` and `browser.fetch` -- which drifted independently.
        """
        url = (payload or {}).get("url")
        gate_type = str((payload or {}).get("gate_type") or "captcha")
        capture_id = str((payload or {}).get("capture_id") or "")
        now = time.time()
        token = uuid.uuid4().hex[:12]
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            if url and state == "awaiting_human":
                row = self.conn.execute(
                    "SELECT token, payload FROM jobs WHERE source=? AND state=? "
                    "AND json_extract(payload, '$.url')=? "
                    "AND COALESCE(json_extract(payload, '$.gate_type'), 'captcha')=? "
                    "AND COALESCE(json_extract(payload, '$.capture_id'), '')=? "
                    "ORDER BY created_at LIMIT 1",
                    (source, state, url, gate_type, capture_id)).fetchone()
                if row:
                    # Refresh updated_at so the queue reflects renewed interest,
                    # but keep the ORIGINAL token: anything already holding it stays valid.
                    # If the existing job lacked `source_context` and we now have it, enrich it.
                    new_ctx = (payload or {}).get("source_context")
                    if new_ctx:
                        try:
                            cur_payload = json.loads(row[1]) if row[1] else {}
                        except Exception:
                            cur_payload = {}
                        if isinstance(cur_payload, dict) and not cur_payload.get("source_context"):
                            cur_payload["source_context"] = new_ctx
                            self.conn.execute(
                                "UPDATE jobs SET updated_at=?, payload=? WHERE token=?",
                                (now, json.dumps(cur_payload), row[0]),
                            )
                            self.conn.execute("COMMIT")
                            return row[0]
                    self.conn.execute("UPDATE jobs SET updated_at=? WHERE token=?",
                                      (now, row[0]))
                    self.conn.execute("COMMIT")
                    return row[0]

            self.conn.execute("INSERT INTO jobs VALUES (?,?,?,?,?,?,?)",
                              (token, source, state, json.dumps(payload), now, now, None))
            self.conn.execute("COMMIT")
            return token
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise

    def set_job(self, token: str, state: str, result=None) -> None:
        self.conn.execute("UPDATE jobs SET state=?, updated_at=?, result=? WHERE token=?",
                          (state, time.time(), json.dumps(result) if result is not None else None, token))

    def get_job(self, token: str):
        row = self.conn.execute(
            "SELECT token, source, state, payload, created_at, updated_at, result "
            "FROM jobs WHERE token=?", (token,)).fetchone()
        if not row:
            return None
        return {"token": row[0], "source": row[1], "state": row[2],
                "payload": json.loads(row[3]), "created_at": row[4],
                "updated_at": row[5], "result": json.loads(row[6]) if row[6] else None}

    def list_jobs(self, state: str | None = None) -> list[dict]:
        if state:
            rows = self.conn.execute(
                "SELECT token FROM jobs WHERE state=? ORDER BY created_at", (state,)).fetchall()
        else:
            rows = self.conn.execute("SELECT token FROM jobs ORDER BY created_at").fetchall()
        return [self.get_job(r[0]) for r in rows]

    # ---- safety calibrations (Layer 4/5 human provenance log) ------------
    def record_safety_calibration(
        self,
        *,
        token: str,
        url: str,
        capture_id: str,
        raw_sha256: str,
        extracted_sha256: str | None,
        mechanical_flags: dict,
        classifier_trace: dict | None,
        human_verdict: str,
        operator_note: str = "",
    ) -> int:
        now = time.time()
        cur = self.conn.execute(
            "INSERT INTO safety_calibrations "
            "(token, url, capture_id, raw_sha256, extracted_sha256, mechanical_flags, "
            "classifier_trace, human_verdict, operator_note, decided_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                token,
                url,
                capture_id,
                raw_sha256,
                extracted_sha256,
                json.dumps(mechanical_flags or {}),
                json.dumps(classifier_trace) if classifier_trace is not None else None,
                human_verdict,
                operator_note or "",
                now,
            ),
        )
        return int(cur.lastrowid or 0)

    def get_safety_calibration(self, raw_sha256: str) -> dict | None:
        if not raw_sha256:
            return None
        row = self.conn.execute(
            "SELECT id, token, url, capture_id, raw_sha256, extracted_sha256, "
            "mechanical_flags, classifier_trace, human_verdict, operator_note, decided_at "
            "FROM safety_calibrations WHERE raw_sha256=? ORDER BY decided_at DESC, id DESC LIMIT 1",
            (raw_sha256,),
        ).fetchone()
        if not row:
            return None
        return {
            "id": row[0],
            "token": row[1],
            "url": row[2],
            "capture_id": row[3],
            "raw_sha256": row[4],
            "extracted_sha256": row[5],
            "mechanical_flags": json.loads(row[6]) if row[6] else {},
            "classifier_trace": json.loads(row[7]) if row[7] else None,
            "human_verdict": row[8],
            "operator_note": row[9] or "",
            "decided_at": row[10],
        }

    def list_safety_calibrations(self, limit: int = 50) -> list[dict]:
        rows = self.conn.execute(
            "SELECT id, token, url, capture_id, raw_sha256, extracted_sha256, "
            "human_verdict, operator_note, decided_at "
            "FROM safety_calibrations ORDER BY decided_at DESC, id DESC LIMIT ?",
            (max(1, int(limit or 50)),),
        ).fetchall()
        return [
            {
                "id": r[0],
                "token": r[1],
                "url": r[2],
                "capture_id": r[3],
                "raw_sha256": r[4],
                "extracted_sha256": r[5],
                "human_verdict": r[6],
                "operator_note": r[7] or "",
                "decided_at": r[8],
            }
            for r in rows
        ]

    def prune(
        self,
        *,
        calls_max_age_s: float = 7 * 86400.0,
        records_max_age_s: float | None = None,
        vacuum: bool = False,
    ) -> dict[str, int]:
        """Delete expired cache entries, stale call timestamps, expired blocks, and optional old records."""
        now = time.time()
        c_cache = self.conn.execute(
            "DELETE FROM cache WHERE expires_at IS NOT NULL AND expires_at <= ?",
            (now,),
        ).rowcount
        c_calls = self.conn.execute(
            "DELETE FROM calls WHERE at <= ?",
            (now - max(0.0, float(calls_max_age_s)),),
        ).rowcount
        c_blocks = self.conn.execute(
            "DELETE FROM blocks WHERE until <= ?",
            (now,),
        ).rowcount
        c_records = 0
        c_prov = 0
        if records_max_age_s is not None:
            c_records = self.conn.execute(
                "DELETE FROM records WHERE fetched_at <= ?",
                (now - max(0.0, float(records_max_age_s)),),
            ).rowcount
            try:
                c_prov = self.conn.execute(
                    "DELETE FROM record_provenance "
                    "WHERE record_id NOT IN (SELECT record_id FROM records)"
                ).rowcount
            except sqlite3.OperationalError:
                c_prov = 0
        if vacuum:
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self.conn.execute("VACUUM")
        return {
            "expired_cache_deleted": max(0, int(c_cache or 0)),
            "old_calls_deleted": max(0, int(c_calls or 0)),
            "expired_blocks_deleted": max(0, int(c_blocks or 0)),
            "old_records_deleted": max(0, int(c_records or 0)),
            "orphaned_record_provenance_deleted": max(0, int(c_prov or 0)),
        }


@contextlib.contextmanager
def open_store(store: Store | None = None):
    """Yield caller-supplied `store` (unclosed) or open and close a default `Store()`."""
    if store is not None:
        yield store
        return
    owned = Store()
    try:
        yield owned
    finally:
        owned.close()
