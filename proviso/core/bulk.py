"""Shared local bulk-dataset manager for Tier 3 bulk sources (`fec`, `sanctions`).

Issues #16 (FEC) and #3 (OFAC SDN + EU Consolidated sanctions) share the same
access shape: open, keyless bulk files (5-36 MB CSV/ZIP) that are downloaded
once per cycle or refresh window, parsed with a strict format-change threshold,
and indexed into a local SQLite database (`WAL` mode + `synchronous=NORMAL`)
for sub-second querying.

Centralising the download, rate-limit reservation, RFC 9110 Retry-After
handling, SHA-256 tracking, and `indexed_files` provenance table here prevents
each bulk source from re-implementing its own shell and drifting from the
absence invariant.
"""
from __future__ import annotations

import contextlib
import hashlib
import math
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

from urllib.parse import urljoin

import httpx

from .env import env_get
from .http import (
    _ORIG_HTTPX_STREAM,
    _SsrfBlockedError,
    _check_redirect_ssrf,
    _private_hosts_allowed,
    _validate_public_target_for_proxy,
    SsrfGuardUnavailable,
    client_uses_proxy,
    DEFAULT_TRANSPORT,
    Transport,
    active_transport,
    get_pooled_client,
    is_blocked_private_url,
    retry_after_seconds,
)
from .limits import Limiter
from .results import (
    AccessBlocker,
    Blocker,
    Coverage,
    Hit,
    Probe,
    RateLimited,
    Result,
    VerifiedAbsence,
    absence_meta,
    replay_cached,
    verified_absence,
)
from .store import CachePoisoned, Store, cache_key


def bulk_root(source: str, env_var: str | None = None) -> Path:
    """Resolve the local bulk cache directory for `source`."""
    if env_var and env_get(env_var):
        return Path(env_get(env_var))
    if env_get("PROVISO_BULK_DIR"):
        return Path(env_get("PROVISO_BULK_DIR")) / source
    return Path.home() / ".proviso" / f"{source}_bulk"


BULK_ENV_VARS: dict[str, tuple[str, ...]] = {
    "fara": ("PROVISO_FARA_DIR",),
    "sanctions": ("PROVISO_SANCTIONS_CACHE", "PROVISO_SANCTIONS_DIR"),
    "icij": ("PROVISO_ICIJ_DIR",),
    "brokers": ("PROVISO_BROKERS_DIR",),
    "fec": ("PROVISO_FEC_CACHE", "PROVISO_FEC_DIR"),
    "exclusions": ("PROVISO_EXCLUSIONS_DIR",),
}
INVESTIGATE_BULK_SOURCES: tuple[str, ...] = ("fara", "sanctions", "icij")
ALL_BULK_SOURCES: tuple[str, ...] = ("fara", "sanctions", "icij", "brokers", "fec", "exclusions")
_BROKER_STATES: tuple[str, ...] = ("CA",)
_SANCTIONS_LISTS: tuple[str, ...] = ("ofac", "eu", "uk", "un")
_FEC_FILES: frozenset[str] = frozenset({"cm", "pas2", "oth"})


def resolve_bulk_dir(source: str, cache_dir: Path | None = None) -> Path:
    """Resolve the active cache directory for `source` using canonical env precedence."""
    if cache_dir is not None:
        return Path(cache_dir)
    for ev in BULK_ENV_VARS.get(source, ()):
        if (env_get(ev) or "").strip():
            return bulk_root(source, ev)
    return bulk_root(source)


_BULK_THREADS_GUARD = threading.Lock()
_BULK_THREAD_LOCKS: dict[str, threading.Lock] = {}


@contextlib.contextmanager
def bulk_lock(cache_dir: Path | str):
    """Acquire an advisory inter-thread and inter-process lock for `cache_dir`."""
    root = Path(cache_dir)
    root.mkdir(parents=True, exist_ok=True)
    lock_path = root / ".bulk.lock"
    key = str(lock_path.resolve())
    with _BULK_THREADS_GUARD:
        tlock = _BULK_THREAD_LOCKS.setdefault(key, threading.Lock())
    tlock.acquire()
    fh = lock_path.open("a+", encoding="utf-8")
    try:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield lock_path
    finally:
        try:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()
            tlock.release()


def open_index_db(cache_dir: Path, schema: str) -> sqlite3.Connection:
    """Open `index.db` under `cache_dir` with WAL + NORMAL synchronous durability."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(cache_dir / "index.db")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(schema)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS bulk_indexed_meta (
            dataset_key TEXT PRIMARY KEY,
            indexed_at REAL NOT NULL,
            row_count INTEGER NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS bulk_refusals (
            dataset_key TEXT PRIMARY KEY,
            refused_at REAL NOT NULL,
            reason TEXT NOT NULL,
            file_size INTEGER,
            file_sha256 TEXT
        )
        """
    )
    return conn


def mark_bulk_indexed(conn: sqlite3.Connection, dataset_key: str, row_count: int) -> float:
    """Record when `dataset_key` was indexed in `bulk_indexed_meta`."""
    now = time.time()
    conn.execute(
        "INSERT OR REPLACE INTO bulk_indexed_meta (dataset_key, indexed_at, row_count) "
        "VALUES (?, ?, ?)",
        (dataset_key, now, int(row_count)),
    )
    conn.commit()
    return now


def bulk_freshness_caveat(
    conn: sqlite3.Connection, dataset_keys: list[str] | tuple[str, ...] | None = None
) -> tuple[str | None, float]:
    """Return `(freshness_caveat, newest_ts)` from `bulk_indexed_meta`, or `(None, 0.0)`."""
    if dataset_keys:
        placeholders = ",".join("?" * len(dataset_keys))
        rows = conn.execute(
            f"SELECT dataset_key, indexed_at, row_count FROM bulk_indexed_meta "
            f"WHERE dataset_key IN ({placeholders}) ORDER BY dataset_key",
            list(dataset_keys),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT dataset_key, indexed_at, row_count FROM bulk_indexed_meta ORDER BY dataset_key"
        ).fetchall()
    if not rows:
        return None, 0.0
    now = time.time()
    parts: list[str] = []
    for k, ts, _cnt in rows:
        age_s = max(0.0, now - float(ts))
        if age_s >= 48 * 3600:
            age_txt = f"{int(age_s // 86400)}d ago"
        else:
            age_txt = f"{int(age_s // 3600)}h ago"
        parts.append(f"{k} indexed {age_txt}")
    newest = max(float(ts) for _, ts, _ in rows)
    return f"Local bulk index freshness: {'; '.join(parts)} (pass --refresh to re-download).", newest


# --- snapshot freshness & regression guards (#48) ------------------------------
#
# A local bulk index is a snapshot of a publisher's list. Searching a stale one
# and finding nothing proves only that the name was absent from an OLD list, so
# a stale index may still yield a Hit (with a caveat) but never a
# VerifiedAbsence. Each source declares its own max age as a module-level
# constant, overridable through `PROVISO_<SRC>_MAX_AGE_S`.

#: Refuse a re-index whose row count falls more than this fraction below the
#: previous snapshot's, unless the operator passed `--refresh` explicitly. A
#: truncated but well-formed download passes every per-row shape check.
SNAPSHOT_SHRINK_LIMIT = 0.20


_WARNED_MAX_AGE_VARS: set[str] = set()


def bulk_max_age_s(source: str, default: float) -> float:
    """Max index age for `source`: `PROVISO_<SRC>_MAX_AGE_S` when set to a positive finite number.

    An unusable value (non-numeric, zero, negative, nan, inf) falls back to the
    default with one stderr warning per variable per process.
    """
    var = f"PROVISO_{source.upper()}_MAX_AGE_S"
    raw = (env_get(var) or "").strip()
    if raw:
        try:
            val = float(raw)
        except ValueError:
            val = float("nan")
        if math.isfinite(val) and val > 0:
            return val
        if var not in _WARNED_MAX_AGE_VARS:
            _WARNED_MAX_AGE_VARS.add(var)
            print(
                f"proviso: ignoring {var}={raw!r} (expected a positive number of seconds); "
                f"using the default {fmt_duration(default)}.",
                file=sys.stderr,
            )
    return float(default)


def fmt_duration(seconds: float) -> str:
    """Compact human duration: 90s, 45m, 1.5h, 24h, 7d."""
    s = max(0.0, float(seconds))
    if s >= 2 * 86400:
        return f"{s / 86400:g}d" if s % 86400 else f"{int(s // 86400)}d"
    if s >= 3600:
        return f"{int(s // 3600)}h" if s % 3600 == 0 else f"{s / 3600:.1f}h"
    if s >= 60:
        return f"{int(s // 60)}m"
    return f"{int(s)}s"


#: Ceiling on how long a refused refresh suppresses re-downloads. The actual
#: cool-off is `min(max_age, REFUSAL_COOLOFF_CAP_S)`.
REFUSAL_COOLOFF_CAP_S = 6 * 3600


def refusal_cooloff_s(max_age_s: float) -> float:
    return min(float(max_age_s), REFUSAL_COOLOFF_CAP_S)


def _payload_fingerprint(payload: Path | bytes | str | None) -> tuple[int | None, str | None]:
    try:
        if payload is None:
            return None, None
        if isinstance(payload, Path):
            return payload.stat().st_size, file_sha256(payload)
        data = payload.encode("utf-8", errors="replace") if isinstance(payload, str) else payload
        return len(data), hashlib.sha256(data).hexdigest()
    except OSError:
        return None, None


def record_refusal(conn: sqlite3.Connection, dataset_key: str, reason: str,
                   payload: Path | bytes | str | None = None) -> None:
    """Remember that a downloaded snapshot for `dataset_key` was refused (regression or parse failure).

    Without this, every later call finds the index still stale and downloads,
    parses and refuses the same file again -- an unbounded loop of large
    downloads for ICIJ and FEC.
    """
    size, sha = _payload_fingerprint(payload)
    if conn.in_transaction:
        conn.rollback()
    conn.execute(
        "INSERT OR REPLACE INTO bulk_refusals (dataset_key, refused_at, reason, file_size, file_sha256) "
        "VALUES (?, ?, ?, ?, ?)",
        (dataset_key, time.time(), reason[:2000], size, sha),
    )
    conn.commit()


def clear_refusal(conn: sqlite3.Connection, dataset_key: str) -> None:
    conn.execute("DELETE FROM bulk_refusals WHERE dataset_key = ?", (dataset_key,))
    conn.commit()


def recent_refusal(conn: sqlite3.Connection, dataset_key: str, max_age_s: float
                   ) -> tuple[float, str, int | None, str | None] | None:
    """`(refused_at, reason, file_size, file_sha256)` if a refusal is still inside its cool-off."""
    try:
        row = conn.execute(
            "SELECT refused_at, reason, file_size, file_sha256 FROM bulk_refusals WHERE dataset_key = ?",
            (dataset_key,),
        ).fetchone()
    except sqlite3.Error:
        return None
    if not row or (time.time() - float(row[0])) >= refusal_cooloff_s(max_age_s):
        return None
    return float(row[0]), str(row[1]), row[2], row[3]


def refuse_snapshot(conn: sqlite3.Connection, limiter: Any, source: str, dataset_key: str,
                    outcome: AccessBlocker, payload: Path | bytes | str | None = None, *,
                    discard: Path | None = None) -> AccessBlocker:
    """Record a refused download, count it as a source failure, and return `outcome`.

    `payload` (the rejected file or body) is fingerprinted; `discard` is the
    cached raw file to delete so the next attempt after the cool-off re-downloads.
    """
    reason = (outcome.detail or "refused").replace(" -- NOT an absence.", "")
    record_refusal(conn, dataset_key, reason, payload)
    if limiter is not None:
        limiter.note_outcome(source, outcome)
    if discard is not None:
        discard.unlink(missing_ok=True)
    return outcome


def cooloff_outcome(conn: sqlite3.Connection, dataset_key: str, max_age_s: float, *,
                    query: str, source: str, url: str, dataset: str) -> AccessBlocker | None:
    """The outcome to return instead of re-downloading while a refusal is inside its cool-off."""
    ref = recent_refusal(conn, dataset_key, max_age_s)
    if ref is None:
        return None
    return refusal_cooloff_outcome(query, source, url, dataset, ref, max_age_s)


def refusal_cooloff_outcome(query: str, source: str, url: str, dataset: str,
                            refusal: tuple[float, str, int | None, str | None],
                            max_age_s: float) -> AccessBlocker:
    refused_at, reason, size, sha = refusal
    retry_at = refused_at + refusal_cooloff_s(max_age_s)
    file_txt = f" [rejected file {size} bytes, sha256={sha[:12]}]" if size is not None and sha else ""
    return AccessBlocker(
        query=query,
        coverage=Coverage(queried=[source], errored={source: "refresh-refused"}),
        mechanism=Blocker.SERVER_ERROR,
        url=url,
        detail=(
            f"{dataset} refresh was refused at {fmt_indexed_at(refused_at)}: {reason}{file_txt}. "
            f"Not re-downloading until {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(retry_at))}; "
            "pass --refresh to retry now. NOT an absence."
        ),
    )


def index_is_stale(indexed_at: float | None, max_age_s: float) -> bool:
    """True when the snapshot is older than `max_age_s` or its index time is unknown."""
    if not indexed_at:
        return True
    return (time.time() - float(indexed_at)) >= max_age_s


def raw_file_is_fresh(path: Path, max_age_s: float) -> bool:
    """True when a previously downloaded raw file exists, is non-empty and younger than `max_age_s`."""
    try:
        st = path.stat()
    except OSError:
        return False
    return st.st_size > 0 and (time.time() - st.st_mtime) < max_age_s


def fmt_indexed_at(ts: float | None) -> str:
    """Render an index timestamp as ISO-8601 UTC plus its age."""
    if not ts:
        return "unknown"
    age_s = max(0.0, time.time() - float(ts))
    age_txt = f"{int(age_s // 86400)}d ago" if age_s >= 48 * 3600 else f"{int(age_s // 3600)}h ago"
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(ts))) + f" ({age_txt})"


class SnapshotRegression(Exception):
    """A new snapshot shrank too far below the previous one; the old index is kept."""

    def __init__(self, dataset: str, prev_rows: int, new_rows: int):
        self.dataset = dataset
        self.prev_rows = int(prev_rows)
        self.new_rows = int(new_rows)
        drop = 100.0 * (1 - self.new_rows / self.prev_rows) if self.prev_rows else 0.0
        super().__init__(
            f"refused new {dataset} snapshot: {self.new_rows} rows is {drop:.0f}% below the "
            f"previous {self.prev_rows} (limit {int(SNAPSHOT_SHRINK_LIMIT * 100)}%); the download "
            "is probably truncated. Kept the previous index; pass --refresh to accept the smaller list."
        )


def check_snapshot_regression(dataset: str, prev_rows: int | None, new_rows: int, *,
                              accept_shrink: bool) -> None:
    """Raise `SnapshotRegression` if `new_rows` drops more than the limit below `prev_rows`."""
    if accept_shrink or not prev_rows or prev_rows <= 0:
        return
    if new_rows < prev_rows * (1.0 - SNAPSHOT_SHRINK_LIMIT):
        raise SnapshotRegression(dataset, prev_rows, new_rows)


# --- upstream schema drift (#44) ---------------------------------------------
#
# Bulk sources map upstream columns to index fields at ingest and filter in SQL.
# A renamed column leaves those fields empty (or drops every row), and every
# later query is a clean, citable VerifiedAbsence. Each source declares the
# columns its search reads and refuses a snapshot that lacks them.

#: A key field must be non-empty in at least this fraction of parsed rows.
SCHEMA_MIN_POPULATED = 0.5


class SchemaDrift(ValueError):
    """An upstream file no longer carries the columns a source's search reads."""

    def __init__(self, dataset: str, missing: list[str] | tuple[str, ...]):
        self.dataset = dataset
        self.missing = list(missing)
        super().__init__(f"{dataset}: upstream schema changed: missing columns {', '.join(self.missing)}")


def require_columns(dataset: str, present, required: dict[str, tuple[str, ...]]) -> None:
    """Raise `SchemaDrift` unless, for every logical field in `required`, one of its accepted column names is in `present`.

    `required` maps a display name (the upstream header we expect) to the
    accepted, already-normalised column names.
    """
    have = set(present or ())
    missing = [label for label, accepted in required.items() if not (have & set(accepted))]
    if missing:
        raise SchemaDrift(dataset, missing)


def require_populated(dataset: str, total_rows: int, populated: dict[str, int], *,
                      min_fraction: float = SCHEMA_MIN_POPULATED) -> None:
    """Raise `SchemaDrift` when a key field is non-empty in fewer than `min_fraction` of `total_rows`.

    `populated` maps a key field's display name to the number of rows where it
    was non-empty. Zero input rows is not drift (emptiness is judged elsewhere).
    """
    if total_rows <= 0:
        return
    thin = [
        f"{label} (non-empty in {n}/{total_rows} rows)"
        for label, n in populated.items()
        if n < total_rows * min_fraction
    ]
    if thin:
        raise SchemaDrift(dataset, thin)


def schema_drift_outcome(query: str, source: str, url: str, exc: SchemaDrift) -> AccessBlocker:
    return AccessBlocker(
        query=query,
        coverage=Coverage(queried=[source], errored={source: "schema-drift"}),
        mechanism=Blocker.SERVER_ERROR,
        url=url,
        detail=f"{exc} -- NOT an absence.",
    )


def snapshot_regression_outcome(query: str, source: str, url: str,
                                exc: SnapshotRegression) -> AccessBlocker:
    return AccessBlocker(
        query=query,
        coverage=Coverage(queried=[source], errored={source: "snapshot-regression"}),
        mechanism=Blocker.SERVER_ERROR,
        url=url,
        detail=f"{exc} -- NOT an absence.",
    )


def stale_index_outcome(query: str, source: str, dataset: str, indexed_at: float | None,
                        refresh_err: Any, *, max_age_s: float | None = None) -> AccessBlocker | RateLimited:
    """Non-absence returned when an old index could not be refreshed.

    A RateLimited refresh stays RateLimited (retry later); anything else is an
    AccessBlocker carrying the refresh failure's mechanism.
    """
    why = getattr(refresh_err, "detail", "") or type(refresh_err).__name__
    limit_txt = f", max age {fmt_duration(max_age_s)}" if max_age_s else ""
    detail = (
        f"stale index, last indexed {fmt_indexed_at(indexed_at)}{limit_txt}: {dataset} "
        f"could not be refreshed ({why}). An empty result over an old snapshot is NOT an absence."
    )
    if isinstance(refresh_err, RateLimited):
        return RateLimited(
            query=query,
            coverage=Coverage(queried=[source], rate_limited=[source]),
            source=source,
            retry_after_s=refresh_err.retry_after_s,
            detail=detail,
        )
    mech = getattr(refresh_err, "mechanism", None) or Blocker.SERVER_ERROR
    return AccessBlocker(
        query=query,
        coverage=Coverage(queried=[source], errored={source: "stale-index"}),
        mechanism=mech,
        url=getattr(refresh_err, "url", "") or "",
        detail=detail,
    )


def degrade_hit(hit: Hit, source: str, degraded: AccessBlocker | RateLimited) -> Hit:
    """Mark a Hit served from an index that could not be refreshed: dirty coverage plus a caveat."""
    note = getattr(degraded, "detail", "") or "local index could not be refreshed"
    if isinstance(degraded, RateLimited):
        if source not in hit.coverage.rate_limited:
            hit.coverage.rate_limited.append(source)
    else:
        hit.coverage.errored.setdefault(source, "stale-index")
    for r in hit.results:
        r.meta["stale_index_caveat"] = note
    return hit


def bulk_meta_snapshot(conn: sqlite3.Connection, dataset_keys: list[str] | tuple[str, ...]
                       ) -> dict[str, tuple[float, int]]:
    """`{dataset_key: (indexed_at, row_count)}` from `bulk_indexed_meta` for `dataset_keys`."""
    if not dataset_keys:
        return {}
    ph = ",".join("?" * len(dataset_keys))
    try:
        rows = conn.execute(
            f"SELECT dataset_key, indexed_at, row_count FROM bulk_indexed_meta WHERE dataset_key IN ({ph})",
            list(dataset_keys),
        ).fetchall()
    except sqlite3.Error:
        return {}
    return {str(k): (float(ts or 0.0), int(rc or 0)) for k, ts, rc in rows}


def snapshot_id(parts: dict[str, Any]) -> str:
    """Stable cache-key component naming the snapshot(s) a result was computed on."""
    if not parts:
        return "none"
    return ";".join(f"{k}@{parts[k]}" for k in sorted(parts))


def download_bulk_file(url: str, dest: Path, *, source: str, query: str,
                       timeout: float = 180.0, force: bool = False,
                       max_bytes: int = 500 * 1024 * 1024,
                       progress_cb: Callable[[str], None] | None = None,
                       transport: Transport | None = None):
    """Stream `url` to `dest` atomically via a `.part` file with SSRF and size checks.

    Returns (path, None) on success or (None, Outcome) on failure/block/429.

    With `force=False` a non-empty file already at `dest` is reused as-is;
    callers decide whether it is still fresh (`raw_file_is_fresh`) and pass
    `force=True` when re-indexing a stale snapshot (#48).
    """
    eff_transport = transport or active_transport()
    if eff_transport is not None and eff_transport is not DEFAULT_TRANSPORT:
        return eff_transport.download_file(
            url,
            dest,
            source=source,
            query=query,
            timeout=timeout,
            force=force,
            max_bytes=max_bytes,
        )
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not force and dest.exists() and dest.stat().st_size > 0:
        if progress_cb:
            progress_cb(f"[{source}] using cached {dest.name} ({dest.stat().st_size} bytes)")
        return dest, None
    # No SearXNG exemption here: bulk downloads never target the SearXNG daemon.
    priv_allowed = _private_hosts_allowed()
    if not priv_allowed:
        bad_url, reason = is_blocked_private_url(url)
        if bad_url:
            return None, AccessBlocker(
                query=query,
                coverage=Coverage(queried=[source], errored={source: "private-url"}),
                mechanism=Blocker.FORBIDDEN, url=url,
                detail=f"Blocked non-public URL ({reason})",
            )

    def _consume_response(r):
        if not priv_allowed:
            redir_blk = _check_redirect_ssrf(r, url, query)
            if redir_blk is not None:
                return None, redir_blk
        if r.status_code == 404:
            return None, AccessBlocker(
                query=query,
                coverage=Coverage(queried=[source], errored={source: "not-found"}),
                mechanism=Blocker.NOT_FOUND, url=url,
                detail=f"no bulk file published at {url} (HTTP 404)")
        if r.status_code == 429:
            ra = retry_after_seconds(r.headers.get("Retry-After"))
            return None, RateLimited(
                query=query,
                coverage=Coverage(queried=[source], rate_limited=[source]),
                source=source, retry_after_s=ra, detail="HTTP 429")
        if r.status_code >= 400:
            return None, AccessBlocker(
                query=query,
                coverage=Coverage(queried=[source], errored={source: "status"}),
                mechanism=Blocker.SERVER_ERROR, url=url,
                detail=f"HTTP {r.status_code}")
        if 300 <= r.status_code < 400:
            # A redirect we could not follow (no Location, or a 304 to a request
            # that sent no validators) carries no dataset. Saving its body would
            # index an empty or HTML stub as the list itself (#48).
            return None, AccessBlocker(
                query=query,
                coverage=Coverage(queried=[source], errored={source: "status"}),
                mechanism=Blocker.HTTP_STATUS, url=url,
                detail=f"HTTP {r.status_code} without a usable Location header -- not a dataset")
        cl_hdr = r.headers.get("Content-Length") or r.headers.get("content-length")
        if cl_hdr and str(cl_hdr).strip().isdigit() and int(cl_hdr) > max_bytes:
            return None, AccessBlocker(
                query=query,
                coverage=Coverage(queried=[source], errored={source: "oversize"}),
                mechanism=Blocker.SERVER_ERROR, url=url,
                detail=f"Bulk Content-Length ({cl_hdr} bytes) exceeds {max_bytes // (1024 * 1024)} MB cap")
        tmp = dest.with_suffix(dest.suffix + ".part")
        seen_bytes = 0
        if progress_cb:
            size_hint = f" ({cl_hdr} bytes)" if cl_hdr and str(cl_hdr).strip().isdigit() else ""
            progress_cb(f"[{source}] downloading {dest.name}{size_hint}...")
        try:
            with open(tmp, "wb") as fh:
                for chunk in r.iter_bytes():
                    seen_bytes += len(chunk)
                    if seen_bytes > max_bytes:
                        raise ValueError(
                            f"Bulk download exceeded {max_bytes // (1024 * 1024)} MB safety cap"
                        )
                    fh.write(chunk)
            tmp.rename(dest)
            if progress_cb:
                progress_cb(f"[{source}] downloaded {dest.name} ({seen_bytes} bytes)")
        except ValueError as ve:
            tmp.unlink(missing_ok=True)
            return None, AccessBlocker(
                query=query,
                coverage=Coverage(queried=[source], errored={source: "oversize"}),
                mechanism=Blocker.SERVER_ERROR, url=url, detail=str(ve))
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        return dest, None

    try:
        if httpx.stream is not _ORIG_HTTPX_STREAM:
            with httpx.stream("GET", url, timeout=timeout, follow_redirects=True,
                              headers={"User-Agent": "proviso"}) as r:
                return _consume_response(r)
        client = get_pooled_client(allow_private=priv_allowed)
        cur_url = url
        for hop in range(11):
            if not priv_allowed and client_uses_proxy(client):
                _validate_public_target_for_proxy(cur_url)
            with client.stream("GET", cur_url, timeout=timeout,
                               headers={"User-Agent": "proviso"}) as r:
                if r.status_code in (301, 302, 303, 307, 308):
                    loc = r.headers.get("location") or r.headers.get("Location")
                    if loc:
                        if hop >= 10:
                            raise httpx.TooManyRedirects("Exceeded 10 redirects")
                        next_url = urljoin(str(r.url or cur_url), loc)
                        if not priv_allowed:
                            bad_redir, why = is_blocked_private_url(next_url)
                            if bad_redir:
                                return None, AccessBlocker(
                                    query=query,
                                    coverage=Coverage(queried=[source], errored={source: "private-url"}),
                                    mechanism=Blocker.FORBIDDEN, url=url,
                                    detail=f"Blocked redirect to non-public target ({why})",
                                )
                        cur_url = next_url
                        continue
                return _consume_response(r)
    except SsrfGuardUnavailable as e:
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "ssrf-guard"}),
            mechanism=Blocker.FORBIDDEN, url=url, detail=f"Refusing to send unguarded: {e}")
    except _SsrfBlockedError as e:
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "private-url"}),
            mechanism=Blocker.FORBIDDEN, url=url, detail=str(e))
    except httpx.NetworkError as e:
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "network"}),
            mechanism=Blocker.NETWORK,
            url=url,
            detail=str(e),
        )
    except httpx.TimeoutException as e:
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "timeout"}),
            mechanism=Blocker.TIMEOUT,
            url=url,
            detail=f"timeout: {e}",
        )
    except httpx.HTTPError as e:
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "http"}),
            mechanism=Blocker.SERVER_ERROR, url=url, detail=str(e))
    return dest, None


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_bulk_cache(
    query: str,
    *,
    source: str,
    searched: str,
    store: Store,
    use_cache: bool,
    index_origin: str = "own-index",
    cache_params: dict | None = None,
) -> Hit | VerifiedAbsence | None:
    """Return a cached Hit/VerifiedAbsence for a bulk SQLite query when present."""
    if not use_cache:
        return None
    key = cache_key(source, query, **(cache_params or {}))
    entry = store.get_entry(key, with_meta=True)
    if entry is None:
        return None
    return replay_cached(
        query,
        entry[0],
        entry[1],
        source=source,
        searched=searched,
        index_origin=index_origin,
        meta=entry[2],
    )


def finalize_bulk_query(
    query: str,
    *,
    source: str,
    endpoint: str,
    searched: str,
    results: list[Result],
    probe_params: dict,
    corpus: str,
    not_searched: list[str],
    caveats: list[str],
    store: Store,
    use_cache: bool = True,
    exact_match_supported: bool = True,
    index_origin: str = "own-index",
    cache_params: dict | None = None,
    ttl_s: int = 86400,
    degraded: AccessBlocker | RateLimited | None = None,
    hit_not_searched: list[str] | None = None,
) -> Hit | VerifiedAbsence | AccessBlocker | RateLimited:
    """Build complete Probe + Coverage, write Store cache, and return Hit or VerifiedAbsence.

    `degraded` is the outcome of a refresh that failed (or was refused) over an
    index that still holds an older snapshot. Matches from that snapshot are
    returned as a Hit with dirty coverage and a staleness caveat; an empty
    result returns `degraded` itself, never a VerifiedAbsence. Neither is cached.
    """
    probe = Probe(
        source=source,
        endpoint=endpoint,
        query=query,
        params=probe_params,
        corpus=corpus,
        result_count=len(results),
        exact_match_supported=exact_match_supported,
        at=time.time(),
    )
    cov = Coverage(queried=[source], responsive=[source], indexes=[index_origin])
    key = cache_key(source, query, **(cache_params or {}))

    eff_hit_ns = list(hit_not_searched) if hit_not_searched else []

    if degraded is not None:
        if not results:
            return degraded
        return degrade_hit(
            Hit(query=query, coverage=cov, results=results, probes=[probe],
                not_searched=eff_hit_ns),
            source,
            degraded,
        )

    if not results:
        if use_cache:
            store.put(
                key,
                source,
                [],
                ttl_s=ttl_s,
                meta=absence_meta(
                    [probe],
                    not_searched,
                    caveats,
                    f"{source}: 0 local SQLite matches",
                ),
            )
        return verified_absence(
            query,
            cov,
            searched,
            probes=[probe],
            not_searched=list(not_searched),
            caveats=list(caveats),
        )

    if use_cache:
        try:
            hit_meta: dict[str, Any] = {"probes": [probe.__dict__]}
            if eff_hit_ns:
                hit_meta["not_searched"] = eff_hit_ns
            store.put(
                key,
                source,
                [r.__dict__ for r in results],
                ttl_s=ttl_s,
                meta=hit_meta,
            )
        except CachePoisoned as e:
            cov.cache_write_refused = str(e)

    return Hit(query=query, coverage=cov, results=results, probes=[probe],
               not_searched=eff_hit_ns)


def _ro_table_exists(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?",
        (table,),
    ).fetchone()
    return bool(row)


def inspect_bulk_status(source: str, cache_dir: Path | None = None) -> dict[str, Any]:
    """Strictly read-only inspection of local bulk SQLite readiness for `source`.

    Never creates directories, lockfiles, `index.db`, or WAL/SHM sidecars.
    """
    root = resolve_bulk_dir(source, cache_dir)
    db_path = root / "index.db"
    try:
        dir_exists = root.is_dir()
        db_exists = db_path.is_file()
        index_bytes = db_path.stat().st_size if db_exists else 0
    except OSError:
        dir_exists = False
        db_exists = False
        index_bytes = 0
    base: dict[str, Any] = {
        "source": source,
        "cache_dir": str(root),
        "dir_exists": dir_exists,
        "index_db_exists": db_exists,
        "index_bytes": index_bytes,
        "bulk_ready": False,
        "bulk_indexed_at": None,
        "stale": False,
        "max_age_s": source_max_age_s(source),
        "datasets": {},
    }
    if not db_exists:
        return base

    uri = db_path.resolve().as_uri() + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
    except sqlite3.Error:
        return base

    try:
        has_meta = _ro_table_exists(conn, "bulk_indexed_meta")
        meta_rows: dict[str, tuple[float, int]] = {}
        if has_meta:
            for dk, ts, rc in conn.execute(
                "SELECT dataset_key, indexed_at, row_count FROM bulk_indexed_meta"
            ).fetchall():
                meta_rows[str(dk)] = (float(ts), int(rc or 0))

        if source == "fara":
            row_cnt = 0
            if _ro_table_exists(conn, "fara_principals"):
                row_cnt = int(conn.execute("SELECT COUNT(*) FROM fara_principals").fetchone()[0] or 0)
            if "fara" in meta_rows:
                ts, rc = meta_rows["fara"]
                base["bulk_ready"] = True
                base["bulk_indexed_at"] = ts
                base["datasets"] = {"fara": {"ready": True, "indexed_at": ts, "row_count": max(rc, row_cnt)}}
            elif row_cnt > 0:
                base["bulk_ready"] = True
                base["datasets"] = {"fara": {"ready": True, "indexed_at": None, "row_count": row_cnt}}
        elif source == "icij":
            node_cnt = 0
            if _ro_table_exists(conn, "icij_nodes"):
                node_cnt = int(conn.execute("SELECT COUNT(*) FROM icij_nodes").fetchone()[0] or 0)
            if "icij" in meta_rows and node_cnt > 0:
                ts, rc = meta_rows["icij"]
                base["bulk_ready"] = True
                base["bulk_indexed_at"] = ts
                base["datasets"] = {"icij": {"ready": True, "indexed_at": ts, "row_count": max(rc, node_cnt)}}
            else:
                base["datasets"] = {"icij": {"ready": False, "indexed_at": meta_rows.get("icij", (None, 0))[0], "row_count": node_cnt}}
        elif source == "brokers":
            from ..sources import brokers as brokers_src
            broker_states = tuple(brokers_src.STATE_FEEDS)
            has_tbl = _ro_table_exists(conn, "data_brokers")
            state_counts: dict[str, int] = {}
            if has_tbl:
                for st_code, cnt in conn.execute(
                    "SELECT state, COUNT(*) FROM data_brokers GROUP BY state"
                ).fetchall():
                    state_counts[str(st_code).upper()] = int(cnt or 0)
            ds: dict[str, Any] = {}
            ready_ts: list[float] = []
            all_states_ok = bool(broker_states)
            for st_code in broker_states:
                if st_code in meta_rows:
                    ts, rc = meta_rows[st_code]
                    cnt = max(rc, state_counts.get(st_code, 0))
                    ds[st_code] = {"ready": True, "indexed_at": ts, "row_count": cnt}
                    ready_ts.append(ts)
                elif state_counts.get(st_code, 0) > 0:
                    ds[st_code] = {"ready": True, "indexed_at": None, "row_count": state_counts[st_code]}
                else:
                    all_states_ok = False
                    ds[st_code] = {"ready": False, "indexed_at": None, "row_count": 0}
            base["datasets"] = ds
            base["bulk_ready"] = all_states_ok
            if all_states_ok and len(ready_ts) == len(broker_states):
                base["bulk_indexed_at"] = min(ready_ts)
        elif source == "sanctions":
            ds = {}
            sanc_rows: dict[str, tuple[float, int, int]] = {}
            if _ro_table_exists(conn, "sanctions_indexed_files"):
                for ln, ts, ec, ac in conn.execute(
                    "SELECT list_name, indexed_at, entity_count, alias_count FROM sanctions_indexed_files"
                ).fetchall():
                    sanc_rows[str(ln).lower()] = (float(ts), int(ec or 0), int(ac or 0))
            ready_ts = []
            all_ok = True
            for lst in _SANCTIONS_LISTS:
                if lst in sanc_rows and sanc_rows[lst][1] > 0:
                    ts, ec, ac = sanc_rows[lst]
                    ds[lst] = {"ready": True, "indexed_at": ts, "entity_count": ec, "alias_count": ac}
                    ready_ts.append(ts)
                else:
                    all_ok = False
                    ec = sanc_rows[lst][1] if lst in sanc_rows else 0
                    ds[lst] = {"ready": False, "indexed_at": sanc_rows[lst][0] if lst in sanc_rows else None, "entity_count": ec}
            base["datasets"] = ds
            base["bulk_ready"] = all_ok
            if all_ok and ready_ts:
                base["bulk_indexed_at"] = min(ready_ts)
        elif source == "fec":
            by_cycle: dict[int, dict[str, tuple[float, int]]] = {}
            if _ro_table_exists(conn, "fec_indexed_files"):
                for f_name, cyc, ts, rc in conn.execute(
                    "SELECT file, cycle, indexed_at, row_count FROM fec_indexed_files"
                ).fetchall():
                    c_int = int(cyc)
                    by_cycle.setdefault(c_int, {})[str(f_name).lower()] = (float(ts or 0.0), int(rc or 0))
            complete_ts: list[float] = []
            ds_cycles: dict[str, Any] = {}
            for cyc, files in sorted(by_cycle.items()):
                is_comp = _FEC_FILES <= set(files)
                ds_cycles[str(cyc)] = {
                    "ready": is_comp,
                    "indexed_at": min(v[0] for v in files.values()) if files else None,
                    "files": sorted(files),
                    "row_counts": {k: v[1] for k, v in sorted(files.items())},
                }
                if is_comp:
                    complete_ts.append(max(v[0] for k, v in files.items() if k in _FEC_FILES))
            base["datasets"] = ds_cycles
            base["bulk_ready"] = bool(complete_ts)
            if complete_ts:
                base["bulk_indexed_at"] = max(complete_ts)
        elif source == "exclusions":
            row_cnt = 0
            if _ro_table_exists(conn, "sam_exclusions"):
                row_cnt = int(conn.execute("SELECT COUNT(*) FROM sam_exclusions").fetchone()[0] or 0)
            file_row = None
            if _ro_table_exists(conn, "exclusions_indexed_files"):
                file_row = conn.execute(
                    "SELECT indexed_at, entity_count, sha256, filename FROM exclusions_indexed_files WHERE dataset_key = ?",
                    ("exclusions",),
                ).fetchone()
            if file_row and int(file_row[1] or 0) > 0:
                ts = float(file_row[0])
                cnt = max(int(file_row[1] or 0), row_cnt)
                base["bulk_ready"] = True
                base["bulk_indexed_at"] = ts
                base["datasets"] = {
                    "exclusions": {
                        "ready": True,
                        "indexed_at": ts,
                        "entity_count": cnt,
                        "sha256": file_row[2],
                        "filename": file_row[3],
                    }
                }
            elif "exclusions" in meta_rows and row_cnt > 0:
                ts, rc = meta_rows["exclusions"]
                base["bulk_ready"] = True
                base["bulk_indexed_at"] = ts
                base["datasets"] = {"exclusions": {"ready": True, "indexed_at": ts, "entity_count": max(rc, row_cnt)}}
            else:
                base["datasets"] = {"exclusions": {"ready": False, "indexed_at": None, "entity_count": row_cnt}}
    except sqlite3.Error:
        return base
    finally:
        conn.close()
    _annotate_staleness(base)
    return base


def source_max_age_s(source: str) -> float | None:
    """The effective max index age of bulk `source` (its `current_max_age_s()`), or None."""
    import importlib
    try:
        mod = importlib.import_module(f"..sources.{source}", __package__)
    except ImportError:
        return None
    fn = getattr(mod, "current_max_age_s", None)
    return float(fn()) if callable(fn) else None


def _annotate_staleness(status: dict[str, Any]) -> None:
    """Mark each ready dataset `stale` when older than the source's max age (or of unknown age).

    A stale index is usable for hits but cannot certify an absence, and the
    first query against it triggers a refresh -- for ICIJ a ~500 MB download.
    `investigate` therefore treats a stale index like a cold one (#48).
    """
    max_age = status.get("max_age_s")
    if not max_age:
        return
    any_stale = False
    for ds in status.get("datasets", {}).values():
        if not isinstance(ds, dict):
            continue
        ready = bool(ds.get("ready"))
        stale = ready and index_is_stale(ds.get("indexed_at"), max_age)
        ds["stale"] = stale
        any_stale = any_stale or stale
    status["stale"] = bool(status.get("bulk_ready")) and any_stale


def inspect_all_bulk_statuses() -> dict[str, dict[str, Any]]:
    """Return read-only bulk readiness diagnostics across all 5 bulk sources."""
    return {src: inspect_bulk_status(src) for src in ALL_BULK_SOURCES}


def warm_bulk_source(
    source: str,
    *,
    store: Store | None = None,
    limiter: Limiter | None = None,
    refresh: bool = False,
    cycles: tuple[int, ...] = (2024,),
    cache_dir: Path | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Download and index the local SQLite database for a single bulk source."""
    from .session import SourceSession

    src = (source or "").strip().lower()
    if src not in ALL_BULK_SOURCES:
        raise ValueError(f"Unknown bulk source {source!r}; expected one of {', '.join(ALL_BULK_SOURCES)}.")

    with SourceSession(src, f"warm:{src}", store=store, limiter=limiter, use_cache=False) as sess:
        active_limiter = sess.limiter
        assert active_limiter is not None
        root = resolve_bulk_dir(src, cache_dir)
        if progress_cb:
            progress_cb(f"[{src}] checking local bulk index at {root}...")

        err: Any = None
        if src == "fara":
            from ..sources import fara as fara_src
            conn = fara_src.conn_for(cache_dir)
            try:
                _ok, err = fara_src.ensure_indexed(
                    conn, root, active_limiter,
                    force_refresh=refresh, query="warm:fara", progress_cb=progress_cb,
                )
            finally:
                conn.close()
        elif src == "icij":
            from ..sources import icij as icij_src
            conn = icij_src.conn_for(cache_dir)
            try:
                _ok, err = icij_src.ensure_indexed(
                    conn, root, active_limiter,
                    force_refresh=refresh, query="warm:icij", progress_cb=progress_cb,
                )
            finally:
                conn.close()
        elif src == "brokers":
            from ..sources import brokers as brokers_src
            conn = brokers_src.conn_for(cache_dir)
            try:
                _ok, err = brokers_src.ensure_indexed(
                    conn, root, active_limiter,
                    force_refresh=refresh, query="warm:brokers", progress_cb=progress_cb,
                )
            finally:
                conn.close()
        elif src == "sanctions":
            from ..sources import sanctions as sanc_src
            conn = sanc_src.conn_for(cache_dir)
            try:
                for lst in _SANCTIONS_LISTS:
                    ok, _ts, e = sanc_src.ensure_list_indexed(
                        lst, conn, root, active_limiter,
                        force_refresh=refresh, progress_cb=progress_cb,
                    )
                    if not ok:
                        err = e
                        break
            finally:
                conn.close()
        elif src == "fec":
            from ..sources import fec as fec_src
            conn = fec_src.conn_for(cache_dir)
            try:
                for cyc in (cycles or (2024,)):
                    for base in ("cm", "pas2", "oth"):
                        ok, e = fec_src.ensure_indexed(
                            base, int(cyc), conn, root, active_limiter,
                            force_refresh=refresh, progress_cb=progress_cb,
                        )
                        if not ok:
                            err = e
                            break
                    if err is not None:
                        break
            finally:
                conn.close()
        elif src == "exclusions":
            from ..sources import exclusions as excl_src
            conn = excl_src.conn_for(cache_dir)
            try:
                _ok, err = excl_src.ensure_indexed(
                    conn, root, active_limiter,
                    force_refresh=refresh, query="warm:exclusions", progress_cb=progress_cb,
                )
            finally:
                conn.close()

    status = inspect_bulk_status(src, cache_dir=cache_dir)
    if status.get("bulk_ready"):
        with SourceSession(src, f"warm:{src}", store=store, limiter=limiter, use_cache=False) as sess:
            sess.record_provenance(
                f"{src}:bulk_index",
                {
                    "source": src,
                    "cache_dir": status["cache_dir"],
                    "bulk_indexed_at": status.get("bulk_indexed_at"),
                    "datasets": status.get("datasets"),
                },
                query=f"warm:{src}",
                url=str(status["cache_dir"]),
            )
    res: dict[str, Any] = {**status, "ok": err is None and bool(status["bulk_ready"])}
    if err is not None:
        res["outcome"] = err.to_dict() if hasattr(err, "to_dict") else str(err)
    return res


def warm_bulk_sources(
    sources: list[str] | tuple[str, ...] | None = None,
    *,
    store: Store | None = None,
    limiter: Limiter | None = None,
    refresh: bool = False,
    cycles: tuple[int, ...] = (2024,),
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Warm multiple bulk sources sequentially and return aggregate status."""
    targets = list(sources) if sources else list(INVESTIGATE_BULK_SOURCES)
    reports: dict[str, dict[str, Any]] = {}
    for src in targets:
        reports[src] = warm_bulk_source(
            src, store=store, limiter=limiter, refresh=refresh, cycles=cycles, progress_cb=progress_cb
        )
    return {
        "targets": targets,
        "all_ok": all(r["ok"] for r in reports.values()),
        "sources": reports,
    }
