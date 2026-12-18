"""Composable `SourceSession` / `FetchPlan` execution kernel for multi-step sources.

Unifies multi-step source workflows (`bulk`, `courtlistener.docket`, `usaspending`,
`sec`, `osv`, `packages`) around shared SSRF pinning, WAL rate budgets (`Limiter`),
cache lookup/persistence (`Store`), `$PROVISO_ARCHIVE` capture, and aligned
`store.db:records` + `record_provenance` recording.
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
import hashlib
import math
import time
from typing import Any, Callable

from .limits import Limiter
from .results import AccessBlocker, Blocker, Coverage, Outcome, RateLimited
from .store import CachePoisoned, Store, open_store


@dataclass(frozen=True)
class FetchStep:
    """One declarative HTTP/transport step inside a `FetchPlan`."""

    url: str
    method: str = "GET"
    bucket: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    json_body: dict[str, Any] | None = None
    timeout: float = 45.0
    max_bytes: int | None = None
    binary: bool = False
    wait_spacing: bool = False
    honor_backoff: bool = True
    count_failure: bool = True
    ignore_mechanisms: frozenset[Blocker] = field(default_factory=frozenset)
    cache_key: str | None = None
    cache_ttl_s: int = 86400
    cache_is_metadata: bool = False
    archive_as: str | None = None
    archive_method: str | None = None
    query_label: str = ""
    http_source: str = ""


@dataclass
class FetchPlan:
    """Composable multi-step fetch plan executed via `SourceSession`."""

    source: str
    query: str
    steps: list[FetchStep] = field(default_factory=list)
    corpus: str = ""
    not_searched: list[str] = field(default_factory=list)
    caveats: list[str] = field(default_factory=list)
    index_origin: str = "n/a"

    def add_step(self, step: FetchStep) -> FetchPlan:
        self.steps.append(step)
        return self


@dataclass
class StepResult:
    """Typed outcome of executing one `FetchStep` inside a `SourceSession`."""

    body: Any = None
    outcome: Outcome | None = None
    from_cache: bool = False
    archive_ref: dict[str, Any] | None = None
    raw_sha256: str = ""
    url: str = ""
    bucket: str = ""
    cached_at: float | None = None

    @property
    def ok(self) -> bool:
        return self.outcome is None


class SourceSession:
    """Shared execution session coordinating SSRF-pinned HTTP, WAL rate limits, cache, and provenance."""

    def __init__(
        self,
        source: str,
        query: str,
        *,
        store: Store | None = None,
        limiter: Limiter | None = None,
        use_cache: bool = True,
        transport: Any = None,
        index_origin: str = "n/a",
        fetch_fn: Callable[..., tuple[Any, Any]] | None = None,
        post_json_fn: Callable[..., tuple[Any, Any]] | None = None,
    ) -> None:
        self.source = source
        self.query = query
        self._passed_store = store
        self._store_cm: Any = None
        self.store: Store | None = store
        self.limiter: Limiter | None = limiter
        self.use_cache = bool(use_cache)
        self.transport = transport
        self.index_origin = index_origin
        self._fetch_fn = fetch_fn
        self._post_json_fn = post_json_fn
        self._tx_cm: Any = None
        self.started_at = time.time()
        self.queried: list[str] = []
        self.responsive: list[str] = []
        self.rate_limited: list[str] = []
        self.errored: dict[str, str] = {}
        self.cache_hits = 0
        self.oldest_cached_at: float | None = None
        self.archive_refs: list[dict[str, Any]] = []
        self.last_archive_ref: dict[str, Any] | None = None
        self.last_raw_sha256: str = ""

    def __enter__(self) -> SourceSession:
        from .http import DEFAULT_TRANSPORT, Transport, use_transport

        self._store_cm = open_store(self._passed_store)
        self.store = self._store_cm.__enter__()
        if self.limiter is None:
            self.limiter = Limiter(self.store)
        if isinstance(self.transport, Transport) and self.transport is not DEFAULT_TRANSPORT:
            self._tx_cm = use_transport(self.transport)
            self._tx_cm.__enter__()
        else:
            self._tx_cm = contextlib.nullcontext()
            self._tx_cm.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            if self._tx_cm is not None:
                self._tx_cm.__exit__(exc_type, exc, tb)
        finally:
            if self._store_cm is not None:
                self._store_cm.__exit__(exc_type, exc, tb)

    def _ensure_ready(self) -> tuple[Store, Limiter]:
        if self.store is None:
            raise RuntimeError("SourceSession must be entered via `with SourceSession(...) as sess:`")
        if self.limiter is None:
            self.limiter = Limiter(self.store)
        return self.store, self.limiter

    def _mark_queried(self, bucket: str) -> None:
        if bucket and bucket not in self.queried:
            self.queried.append(bucket)

    def _mark_responsive(self, bucket: str) -> None:
        self._mark_queried(bucket)
        if bucket and bucket not in self.responsive:
            self.responsive.append(bucket)

    def reserve(
        self,
        bucket: str | None = None,
        *,
        wait_spacing: bool = False,
        wait_s: float | None = None,
        honor_backoff: bool = True,
        query: str | None = None,
    ) -> tuple[bool, RateLimited | None]:
        """Reserve one call slot in the shared WAL `Limiter`."""
        _store, limiter = self._ensure_ready()
        b = bucket or self.source
        self._mark_queried(b)
        kwargs: dict[str, Any] = {
            "wait_spacing": wait_spacing,
            "honor_backoff": honor_backoff,
        }
        if wait_s is not None:
            kwargs["wait_s"] = wait_s
        allowed, retry, why = limiter.reserve(b, **kwargs)
        if allowed:
            return True, None
        if b not in self.rate_limited:
            self.rate_limited.append(b)
        return False, RateLimited(
            query=query or self.query,
            coverage=self.coverage(),
            source=b,
            retry_after_s=math.ceil(retry) if retry else None,
            detail=why,
        )

    def note_outcome(
        self,
        bucket: str | None,
        err: Any,
        *,
        count_failure: bool = True,
        ignore_mechanisms: frozenset[Blocker] = frozenset(),
    ) -> None:
        """Record call outcome against backoff/shared 429 blocks."""
        _store, limiter = self._ensure_ready()
        b = bucket or self.source
        note_err = (
            None
            if (err is not None and getattr(err, "mechanism", None) in ignore_mechanisms)
            else err
        )
        limiter.note_outcome(b, note_err, count_failure=count_failure)

    def _dispatch_http(self, step: FetchStep) -> tuple[Any, Outcome | None]:
        from .http import DEFAULT_TRANSPORT, MAX_FETCH_BYTES, active_transport, fetch, post_json

        eff_tx = self.transport if self.transport is not None else active_transport()
        q = step.query_label or self.query
        max_b = step.max_bytes if step.max_bytes is not None else MAX_FETCH_BYTES
        method = step.method.upper()

        if method == "POST":
            if self._post_json_fn is not None:
                return self._post_json_fn(
                    step.url,
                    step.json_body or {},
                    source=self.source,
                    query=q,
                    headers=step.headers or None,
                    timeout=step.timeout,
                    max_bytes=max_b,
                )
            if eff_tx is not None and eff_tx is not DEFAULT_TRANSPORT:
                return eff_tx.post_json(
                    step.url,
                    step.json_body or {},
                    source=self.source,
                    query=q,
                    headers=step.headers or None,
                    timeout=step.timeout,
                    max_bytes=max_b,
                )
            return post_json(
                step.url,
                step.json_body or {},
                source=self.source,
                query=q,
                headers=step.headers or None,
                timeout=step.timeout,
                max_bytes=max_b,
            )

        if self._fetch_fn is not None:
            kw: dict[str, Any] = {
                "source": step.http_source or step.bucket or self.source,
                "query": q,
                "headers": step.headers or None,
            }
            if step.binary:
                kw["binary"] = True
            if step.max_bytes is not None:
                kw["max_bytes"] = step.max_bytes
            return self._fetch_fn(step.url, **kw)
        if eff_tx is not None and eff_tx is not DEFAULT_TRANSPORT:
            return eff_tx.get(
                step.url,
                source=step.http_source or step.bucket or self.source,
                query=q,
                headers=step.headers or None,
                timeout=step.timeout,
                binary=step.binary,
                max_bytes=max_b,
            )
        return fetch(
            step.url,
            source=step.http_source or step.bucket or self.source,
            query=q,
            headers=step.headers or None,
            timeout=step.timeout,
            binary=step.binary,
            max_bytes=max_b,
        )

    def execute_step(self, step: FetchStep) -> StepResult:
        """Execute one `FetchStep` with cache lookup, WAL reservation, SSRF HTTP, and archiving."""
        store, _limiter = self._ensure_ready()
        bucket = step.bucket or self.source
        self._mark_queried(bucket)

        if self.use_cache and step.cache_key:
            entry = store.get_entry(step.cache_key, with_meta=True)
            if entry is not None:
                self.cache_hits += 1
                self.oldest_cached_at = (
                    entry[1] if self.oldest_cached_at is None else min(self.oldest_cached_at, entry[1])
                )
                self._mark_responsive(bucket)
                return StepResult(
                    body=entry[0],
                    from_cache=True,
                    url=step.url,
                    bucket=bucket,
                    cached_at=entry[1],
                )

        allowed, rl_out = self.reserve(
            bucket,
            wait_spacing=step.wait_spacing,
            honor_backoff=step.honor_backoff,
            query=step.query_label or self.query,
        )
        if not allowed:
            return StepResult(outcome=rl_out, url=step.url, bucket=bucket)

        body, blocked = self._dispatch_http(step)
        self.note_outcome(
            bucket,
            blocked,
            count_failure=step.count_failure,
            ignore_mechanisms=step.ignore_mechanisms,
        )
        if blocked is not None:
            if isinstance(blocked, RateLimited):
                if bucket not in self.rate_limited:
                    self.rate_limited.append(bucket)
            else:
                mech = getattr(blocked, "mechanism", None)
                self.errored[bucket] = mech.value if isinstance(mech, Blocker) else "blocked"
            return StepResult(outcome=blocked, url=step.url, bucket=bucket)

        self._mark_responsive(bucket)
        raw_sha = ""
        arch_ref: dict[str, Any] | None = None
        if isinstance(body, (bytes, bytearray)):
            raw_sha = hashlib.sha256(bytes(body)).hexdigest()
        elif isinstance(body, str):
            raw_sha = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()
        self.last_raw_sha256 = raw_sha

        if step.archive_as and isinstance(body, (str, bytes, bytearray)):
            from .archive import archive as _archive

            raw_bytes = body.encode("utf-8", errors="replace") if isinstance(body, str) else bytes(body)
            arch_ref = _archive(
                raw_bytes,
                step.archive_as,
                step.url,
                step.archive_method or f"proviso:{self.source}",
            )
            self.last_archive_ref = arch_ref
            self.archive_refs.append(arch_ref)

        if self.use_cache and step.cache_key and body is not None:
            try:
                store.put(
                    step.cache_key,
                    bucket,
                    body,
                    ttl_s=step.cache_ttl_s,
                    is_metadata=step.cache_is_metadata,
                )
            except CachePoisoned:
                pass

        return StepResult(
            body=body,
            archive_ref=arch_ref,
            raw_sha256=raw_sha,
            url=step.url,
            bucket=bucket,
        )

    def get(self, url: str, **kwargs: Any) -> StepResult:
        """Convenience wrapper for a GET `FetchStep`."""
        return self.execute_step(FetchStep(url=url, method="GET", **kwargs))

    def post_json(self, url: str, json_body: dict[str, Any], **kwargs: Any) -> StepResult:
        """Convenience wrapper for a JSON POST `FetchStep`."""
        return self.execute_step(FetchStep(url=url, method="POST", json_body=json_body, **kwargs))

    def run_plan(self, plan: FetchPlan, *, stop_on_error: bool = True) -> list[StepResult]:
        """Execute every step in `plan` sequentially through this session."""
        results: list[StepResult] = []
        for step in plan.steps:
            res = self.execute_step(step)
            results.append(res)
            if stop_on_error and not res.ok:
                break
        return results

    def download_file(
        self,
        url: str,
        dest: Any,
        *,
        bucket: str | None = None,
        wait_spacing: bool = False,
        force: bool = False,
        timeout: float = 180.0,
        max_bytes: int = 500 * 1024 * 1024,
        progress_cb: Callable[[str], None] | None = None,
        download_fn: Callable[..., tuple[Any, Any]] | None = None,
        reserve: bool = True,
    ) -> StepResult:
        """Execute a streaming SSRF-pinned file download through this session."""
        from pathlib import Path as _Path
        from .bulk import download_bulk_file, file_sha256

        _store, _lim = self._ensure_ready()
        b = bucket or self.source
        self._mark_queried(b)
        if reserve:
            allowed, rl_out = self.reserve(b, wait_spacing=wait_spacing)
            if not allowed:
                return StepResult(outcome=rl_out, url=url, bucket=b)

        dl_fn = download_fn or download_bulk_file
        dest_path = _Path(dest)
        path, err = dl_fn(
            url,
            dest_path,
            source=b,
            query=self.query,
            timeout=timeout,
            force=force,
            max_bytes=max_bytes,
            progress_cb=progress_cb,
            transport=self.transport,
        )
        if reserve:
            self.note_outcome(b, err)
        if err is not None:
            if isinstance(err, RateLimited):
                if b not in self.rate_limited:
                    self.rate_limited.append(b)
            else:
                mech = getattr(err, "mechanism", None)
                self.errored[b] = mech.value if isinstance(mech, Blocker) else "blocked"
            return StepResult(outcome=err, url=url, bucket=b)

        self._mark_responsive(b)
        sha = file_sha256(path) if path is not None else ""
        if sha:
            self.last_raw_sha256 = sha
        return StepResult(body=path, raw_sha256=sha or "", url=url, bucket=b)

    def record_provenance(
        self,
        record_id: str,
        payload: dict[str, Any],
        *,
        query: str | None = None,
        url: str = "",
        archive_ref: dict[str, Any] | None = None,
        raw_sha256: str = "",
    ) -> bool:
        """Persist a verbatim record in `store.db:records` aligned with archive/URL provenance."""
        store, _ = self._ensure_ready()
        eff_arch = archive_ref if archive_ref is not None else self.last_archive_ref
        eff_sha = raw_sha256 or (eff_arch or {}).get("sha256") or self.last_raw_sha256
        prov: dict[str, Any] | None = None
        if url or eff_arch or eff_sha:
            prov = {
                "url": url,
                "raw_sha256": eff_sha,
                "archive_ref": eff_arch,
                "method": f"proviso:{self.source}",
            }
        return store.try_put_record(
            record_id,
            self.source,
            query if query is not None else self.query,
            payload,
            provenance=prov,
        )

    def coverage(self) -> Coverage:
        """Build a cumulative `Coverage` reflecting every step executed in this session."""
        age_s = (
            round(time.time() - self.oldest_cached_at, 1)
            if self.oldest_cached_at is not None
            else None
        )
        return Coverage(
            queried=list(self.queried),
            responsive=list(self.responsive),
            rate_limited=list(self.rate_limited),
            errored=dict(self.errored),
            indexes=[self.index_origin],
            cache_hits=self.cache_hits,
            cache_age_s=age_s,
            elapsed_ms=int((time.time() - self.started_at) * 1000),
        )
