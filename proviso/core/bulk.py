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
import os
import sqlite3
import threading
import time
from pathlib import Path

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


def download_bulk_file(url: str, dest: Path, *, source: str, query: str,
                       timeout: float = 180.0, force: bool = False,
                       max_bytes: int = 500 * 1024 * 1024):
    """Stream `url` to `dest` atomically via a `.part` file with SSRF and size checks.

    Returns (path, None) on success or (None, Outcome) on failure/block/429.
    """
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not force and dest.exists() and dest.stat().st_size > 0:
        return dest, None
    priv_allowed = _private_hosts_allowed(source=source)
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
        cl_hdr = r.headers.get("Content-Length") or r.headers.get("content-length")
        if cl_hdr and str(cl_hdr).strip().isdigit() and int(cl_hdr) > max_bytes:
            return None, AccessBlocker(
                query=query,
                coverage=Coverage(queried=[source], errored={source: "oversize"}),
                mechanism=Blocker.SERVER_ERROR, url=url,
                detail=f"Bulk Content-Length ({cl_hdr} bytes) exceeds {max_bytes // (1024 * 1024)} MB cap")
        tmp = dest.with_suffix(dest.suffix + ".part")
        seen_bytes = 0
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
    except _SsrfBlockedError as e:
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "private-url"}),
            mechanism=Blocker.FORBIDDEN, url=url, detail=str(e))
    except httpx.TimeoutException as e:
        return None, RateLimited(
            query=query,
            coverage=Coverage(queried=[source], rate_limited=[source]),
            source=source, retry_after_s=60, detail=f"timeout: {e}")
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
) -> Hit | VerifiedAbsence:
    """Build complete Probe + Coverage, write Store cache, and return Hit or VerifiedAbsence."""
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
            store.put(
                key,
                source,
                [r.__dict__ for r in results],
                ttl_s=ttl_s,
                meta={"probes": [probe.__dict__]},
            )
        except CachePoisoned as e:
            cov.cache_write_refused = str(e)

    return Hit(query=query, coverage=cov, results=results, probes=[probe])
