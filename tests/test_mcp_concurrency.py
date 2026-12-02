"""Tests for concurrent MCP stdio execution, cooperative cancellation, progress, and registry safety."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
import threading
import time

import pytest

from proviso import mcp_server
from proviso.core import investigate as inv_mod
from proviso.core import limits as limits_mod
from proviso.core import registry as reg_mod
from proviso.core.env import RequestCancelled
from proviso.core.limits import Limiter, Policy
from proviso.core.results import Hit, Result
from proviso.core.store import Store


def _start_pipe_server(db_path):
    """Spawn `serve_stdio` in a thread wired via OS pipes and return (send, recv_line, close_and_join)."""
    c2s_r, c2s_w = os.pipe()
    s2c_r, s2c_w = os.pipe()
    in_f = os.fdopen(c2s_r, "r", encoding="utf-8")
    out_f = os.fdopen(s2c_w, "w", encoding="utf-8", buffering=1)
    req_w = os.fdopen(c2s_w, "w", encoding="utf-8", buffering=1)
    resp_r = os.fdopen(s2c_r, "r", encoding="utf-8")

    with Store(db_path):
        pass

    def _run():
        with Store(db_path) as srv_store:
            try:
                mcp_server.serve_stdio(in_f, out_f, store=srv_store)
            finally:
                try:
                    out_f.close()
                except Exception:
                    pass
                try:
                    in_f.close()
                except Exception:
                    pass

    th = threading.Thread(target=_run, daemon=True)
    th.start()

    def send(msg: dict) -> None:
        req_w.write(json.dumps(msg) + "\n")
        req_w.flush()

    def read_frame() -> dict | None:
        line = resp_r.readline()
        if not line:
            return None
        return json.loads(line)

    def finish() -> list[dict]:
        try:
            req_w.close()
        except Exception:
            pass
        rest: list[dict] = []
        while True:
            frame = read_frame()
            if frame is None:
                break
            rest.append(frame)
        try:
            resp_r.close()
        except Exception:
            pass
        th.join(timeout=5.0)
        assert not th.is_alive(), "serve_stdio thread did not exit cleanly"
        return rest

    return send, read_frame, finish


def test_mcp_head_of_line_nonblocking_ping_and_tools_list(tmp_path, monkeypatch):
    """Control-plane `ping` & `tools/list` respond immediately while a slow `proviso_search` is in flight."""
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "store.db"))
    started = threading.Event()
    release = threading.Event()

    def _slow_source(source, query, **kwargs):
        started.set()
        release.wait(timeout=3.0)
        return Hit(query=query, results=[Result(source="sec", title="FastDone", url="https://example.org/1")])

    monkeypatch.setattr(inv_mod, "run_single_source", _slow_source)

    send, read_frame, finish = _start_pipe_server(tmp_path / "store.db")
    try:
        send({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "proviso_search", "arguments": {"source": "sec", "query": "acme"}},
        })
        assert started.wait(timeout=2.0)

        t0 = time.monotonic()
        send({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        send({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})

        f1 = read_frame()
        f2 = read_frame()
        elapsed = time.monotonic() - t0
        assert f1 is not None and f2 is not None
        assert [f1["id"], f2["id"]] == [2, 3]
        assert elapsed < 0.5, f"control-plane blocked behind slow tools/call ({elapsed:.3f}s)"
    finally:
        release.set()

    rest = finish()
    assert len(rest) == 1 and rest[0]["id"] == 1
    payload = json.loads(rest[0]["result"]["content"][0]["text"])
    assert payload["outcome"] == "Hit"


def test_mcp_parallel_tools_call_fanout(tmp_path, monkeypatch):
    """Four simultaneous `proviso_search` calls execute genuinely in parallel over shared SQLite."""
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "store.db"))
    barrier = threading.Barrier(4, timeout=2.0)

    def _barrier_source(source, query, **kwargs):
        barrier.wait()
        return Hit(query=query, results=[Result(source=source, title=f"Hit:{query}", url="https://example.org")])

    monkeypatch.setattr(inv_mod, "run_single_source", _barrier_source)

    send, _read_frame, finish = _start_pipe_server(tmp_path / "store.db")
    for idx in range(1, 5):
        send({
            "jsonrpc": "2.0",
            "id": idx,
            "method": "tools/call",
            "params": {"name": "proviso_search", "arguments": {"source": "sec", "query": f"q{idx}"}},
        })

    frames = finish()
    by_id = {f["id"]: f for f in frames}
    assert set(by_id) == {1, 2, 3, 4}
    for idx in range(1, 5):
        payload = json.loads(by_id[idx]["result"]["content"][0]["text"])
        assert payload["outcome"] == "Hit"
        assert payload["results"][0]["title"] == f"Hit:q{idx}"


@pytest.mark.real_spacing
def test_mcp_notification_cancelled_wakes_limiter_sleep_with_zero_response(tmp_path, monkeypatch):
    """`notifications/cancelled` wakes `Limiter.reserve` spacing wait in <0.4s and suppresses response."""
    db_path = tmp_path / "store.db"
    monkeypatch.setenv("PROVISO_DB", str(db_path))
    monkeypatch.setitem(
        limits_mod.POLICIES,
        "cancel_test",
        Policy(windows=[(60, 100)], min_interval_s=1.8, note="test spacing policy"),
    )
    with Store(db_path) as st:
        ok, _, _ = Limiter(st).reserve("cancel_test")
        assert ok

    entered_sleep = threading.Event()
    cancelled_seen = threading.Event()

    def _waiting_source(source, query, *, store=None, limiter=None, **kwargs):
        entered_sleep.set()
        try:
            limiter.reserve("cancel_test", wait_spacing=True)
        except RequestCancelled:
            cancelled_seen.set()
            raise
        return Hit(query=query, results=[])

    monkeypatch.setattr(inv_mod, "run_single_source", _waiting_source)

    send, read_frame, finish = _start_pipe_server(db_path)
    send({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "proviso_search",
            "arguments": {"source": "sec", "query": "cancel-me"},
        },
    })
    assert entered_sleep.wait(timeout=2.0)
    time.sleep(0.05)

    t0 = time.monotonic()
    send({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {"requestId": 10},
    })
    assert cancelled_seen.wait(timeout=0.5), "Limiter.reserve wait did not wake on cancellation"
    wake_elapsed = time.monotonic() - t0
    assert wake_elapsed < 0.5, f"cancellation took too long ({wake_elapsed:.3f}s)"

    send({"jsonrpc": "2.0", "id": 11, "method": "ping"})
    frames = finish()
    ids = [f.get("id") for f in frames]
    assert 10 not in ids, f"cancelled request emitted leaked response: {frames}"
    assert 11 in ids


def test_mcp_investigate_progress_notifications_monotonic_and_no_post_cancel_leak(tmp_path, monkeypatch):
    """`proviso_investigate` with `progressToken` emits monotonic `notifications/progress` and stops cleanly on cancel."""
    db_path = tmp_path / "store.db"
    monkeypatch.setenv("PROVISO_DB", str(db_path))
    monkeypatch.setenv("COURTLISTENER_TOKEN", "test-cl-token")

    def _fast_source(source, query, **kwargs):
        return Hit(query=query, results=[Result(source=source, title=f"{source}:{query}", url="https://example.org")])

    monkeypatch.setattr(inv_mod, "run_single_source", _fast_source)

    send, _read_frame, finish = _start_pipe_server(db_path)
    send({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {
            "name": "proviso_investigate",
            "arguments": {
                "query": "Acme",
                "sources": ["sec", "courtlistener", "crossref", "gdelt"],
            },
            "_meta": {"progressToken": "tok-complete"},
        },
    })
    frames = finish()
    progress_frames = [
        f for f in frames
        if f.get("method") == "notifications/progress"
        and (f.get("params") or {}).get("progressToken") == "tok-complete"
    ]
    resp_idx = next(i for i, f in enumerate(frames) if f.get("id") == 20)
    assert len(progress_frames) == 4
    assert [f["params"]["progress"] for f in progress_frames] == [1, 2, 3, 4]
    assert all(f["params"]["total"] == 4 for f in progress_frames)
    # Zero progress notifications after the response frame
    assert not any(
        f.get("method") == "notifications/progress"
        for f in frames[resp_idx + 1:]
    )


@pytest.mark.real_spacing
def test_mcp_investigate_progress_suppressed_after_cancel(tmp_path, monkeypatch):
    """Cancelling `proviso_investigate` stops progress emissions and suppresses final response."""
    db_path = tmp_path / "store.db"
    monkeypatch.setenv("PROVISO_DB", str(db_path))
    slow_started = threading.Event()
    release = threading.Event()
    monkeypatch.setitem(
        limits_mod.POLICIES,
        "inv_cancel_slow",
        Policy(windows=[(60, 100)], min_interval_s=1.8),
    )
    with Store(db_path) as st:
        Limiter(st).reserve("inv_cancel_slow")

    def _mixed_source(source, query, *, store=None, limiter=None, **kwargs):
        if source in ("sec", "crossref"):
            return Hit(query=query, results=[])
        slow_started.set()
        limiter.reserve("inv_cancel_slow", wait_spacing=True)
        release.wait(timeout=2.0)
        return Hit(query=query, results=[])

    monkeypatch.setattr(inv_mod, "run_single_source", _mixed_source)

    send, read_frame, finish = _start_pipe_server(db_path)
    try:
        send({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "proviso_investigate",
                "arguments": {
                    "query": "Acme",
                    "sources": ["sec", "crossref", "courtlistener", "gdelt"],
                },
                "_meta": {"progressToken": "tok-cancel"},
            },
        })
        assert slow_started.wait(timeout=2.0)
        time.sleep(0.05)
        send({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 21},
        })
        send({"jsonrpc": "2.0", "id": 22, "method": "ping"})

        seen: list[dict] = []
        while True:
            fr = read_frame()
            if fr is None:
                break
            seen.append(fr)
            if fr.get("id") == 22:
                break
    finally:
        release.set()

    seen.extend(finish())
    assert not any(f.get("id") == 21 for f in seen), f"cancelled response leaked: {seen}"
    assert any(f.get("id") == 22 for f in seen)
    ping_idx = next(i for i, f in enumerate(seen) if f.get("id") == 22)
    assert not any(
        f.get("method") == "notifications/progress"
        for f in seen[ping_idx + 1:]
    )


def test_mcp_sources_include_optional_does_not_mutate_global_registry():
    """Concurrent `proviso_sources(include_optional=True)` never leaks disabled packs to other callers."""
    disabled = [r["name"] for r in reg_mod.available_optional_plugins() if not r.get("enabled")]
    assert disabled, "expected at least one disabled optional plugin in test environment"
    sentinel_name = disabled[0]

    # Ensure clean baseline
    reg_mod.load_plugins(force=True)
    assert sentinel_name not in reg_mod.REGISTRY

    def _worker(idx: int) -> None:
        include_opt = (idx % 2 == 0)
        for _ in range(15):
            res = mcp_server.call_mcp_tool(
                "proviso_sources",
                {"include_optional": include_opt, "brief": True},
            )
            names = {row["name"] for row in json.loads(res["content"][0]["text"])}
            if include_opt:
                assert sentinel_name in names
            else:
                assert sentinel_name not in names
            assert sentinel_name not in reg_mod.REGISTRY

    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(_worker, i) for i in range(8)]
        for f in futs:
            f.result()
