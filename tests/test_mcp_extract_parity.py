"""Parity tests for shared `extract_target`, MCP error containment, and `Store` lifecycle."""
from __future__ import annotations

import gc
import json
import sys
import types
import warnings

import pytest

from proviso import mcp_server
from proviso.cli import main
from proviso.core import browser as core_browser
from proviso.core import http as core_http
from proviso.core.limits import Limiter
from proviso.core.store import Store


def test_store_context_manager_and_cli_close(tmp_path):
    """Store closes deterministically under `with Store()` and after `cli.main` without ResourceWarning."""
    db_path = tmp_path / "cm.db"
    gc.collect()
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always", ResourceWarning)
        with Store(db_path) as st:
            st.put("k1", "web", [{"url": "https://example.org", "title": "T"}])
        assert st.conn is None
        rc = main(["sources", "web"])
        assert rc == 0
        gc.collect()
    assert not [w for w in seen if issubclass(w.category, ResourceWarning)]


def test_mcp_proviso_forwards_brave_options_and_returns_blocker_on_invalid(tmp_path, monkeypatch):
    """MCP `proviso_search` forwards `freshness`/`goggles` to Brave and never crashes on bad options."""
    from urllib.parse import parse_qs, urlparse
    from proviso.engines import web

    monkeypatch.setenv("BRAVE_API_KEY", "brave-mcp-key")
    seen_urls: list[str] = []

    def _brave(url, *, source, query="", headers=None, **kw):
        seen_urls.append(url)
        return json.dumps({
            "type": "search",
            "query": {"original": query},
            "web": {"results": [{"url": "https://ex.gov/1", "title": "One", "description": "d"}]},
        }), None

    monkeypatch.setattr(web, "fetch", _brave)
    s = Store(tmp_path / "mcp.db")
    try:
        res = mcp_server.call_mcp_tool(
            "proviso_search",
            {
                "source": "web",
                "query": "detention audit",
                "limit": 3,
                "use_cache": False,
                "options": {
                    "provider": "brave",
                    "freshness": "pw",
                    "goggles": ["$boost=3,site=courtlistener.com"],
                },
            },
            store=s,
            limiter=Limiter(s),
        )
        assert res["isError"] is False
        q = parse_qs(urlparse(seen_urls[0]).query)
        assert q["freshness"] == ["pw"]
        assert q["goggles"] == ["$boost=3,site=courtlistener.com"]

        bad = mcp_server.call_mcp_tool(
            "proviso_search",
            {
                "source": "web",
                "query": "detention audit",
                "use_cache": False,
                "options": {"provider": "mwmbl", "freshness": "pw"},
            },
            store=s,
            limiter=Limiter(s),
        )
        assert bad["isError"] is False
        payload = json.loads(bad["content"][0]["text"])
        assert payload["outcome"] == "AccessBlocker"
        assert payload["mechanism"] == "wrong-identifier-type"
    finally:
        s.close()


def test_mcp_extract_parity_cdp_script_grep_and_browser_flag(tmp_path, monkeypatch):
    """MCP `proviso_extract` exposes `browser`/`no_ocr` and matches CLI's `<script>` zero-grep CDP fallback."""
    schemas = {t["name"]: t["inputSchema"] for t in mcp_server.list_mcp_tools()}
    ex_props = schemas["proviso_extract"]["properties"]
    assert "browser" in ex_props and ex_props["browser"]["type"] == "boolean"
    assert "no_ocr" in ex_props and ex_props["no_ocr"]["type"] == "boolean"
    from proviso.core import extract as core_extract
    assert ex_props["max_chars"]["default"] == core_extract.DEFAULT_EXTRACT_MAX_CHARS

    ssr_shell = (
        "<html><head><script src='/app.js'></script></head><body><nav>"
        + "Procurement Portal Navigation Menu Items " * 8
        + "</nav><div id='__next'></div></body></html>"
    )
    monkeypatch.setattr(core_http, "fetch", lambda url, **kw: (ssr_shell, None))
    monkeypatch.setenv("PROVISO_BROWSER_CDP", "ws://127.0.0.1:9222/devtools/browser/test")

    class _FakePage:
        def goto(self, url, **kw):
            pass
        def wait_for_selector(self, *a, **kw):
            pass
        def wait_for_timeout(self, ms):
            pass
        def content(self):
            return (
                "<html><body><main><h1>70CDCR26FR0000001</h1><p>"
                + "Hydrated contract details visible after CDP render. " * 10
                + "</p></main></body></html>"
            )
        def title(self):
            return "Rendered Page"
        def close(self):
            pass

    class _FakeBrowser:
        contexts = []
        def new_context(self, **kw):
            class _Ctx:
                def new_page(self):
                    return _FakePage()
            return _Ctx()
        def close(self):
            pass

    class _FakePW:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass
        @property
        def chromium(self):
            class _C:
                def connect_over_cdp(self, url):
                    return _FakeBrowser()
            return _C()

    fake_sync = types.SimpleNamespace(sync_playwright=lambda: _FakePW(), TimeoutError=TimeoutError)
    monkeypatch.setitem(sys.modules, "playwright", types.SimpleNamespace(sync_api=fake_sync))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync)

    s = Store(tmp_path / "cdp.db")
    try:
        res = mcp_server.call_mcp_tool(
            "proviso_extract",
            {"target": "https://www.highergov.com/contract/70CDCR26FR0000001/", "grep": ["70CDCR26FR0000001"]},
            store=s,
            limiter=Limiter(s),
        )
        assert res["isError"] is False
        data = json.loads(res["content"][0]["text"])
        assert data["render_backend"].startswith("cdp:")
        assert any("70CDCR26FR0000001" in m["match"] for m in data["matches"])

        # Explicit browser=True respects ALLOWED_HOSTS when CDP is unset
        monkeypatch.delenv("PROVISO_BROWSER_CDP", raising=False)
        blocked = mcp_server.call_mcp_tool(
            "proviso_extract",
            {"target": "https://not-allowed.example.com/page", "browser": True},
            store=s,
            limiter=Limiter(s),
        )
        assert blocked["isError"] is False
        blocked_body = json.loads(blocked["content"][0]["text"])
        assert blocked_body["outcome"] == "AccessBlocker"
        assert blocked_body["mechanism"] == "http-403"
        assert "coverage" in blocked_body
    finally:
        s.close()


def test_mcp_search_and_extract_outcome_envelope_parity(tmp_path, monkeypatch):
    """proviso_search and proviso_extract share uniform Outcome envelopes (isError=False) vs tool errors (isError=True)."""
    from proviso.core.results import AccessBlocker, AwaitingHuman, Blocker, Coverage, GateType, RateLimited

    s = Store(tmp_path / "parity.db")
    try:
        # 1. RateLimited parity (exhausted window)
        lim = Limiter(s)
        for _ in range(30):
            s.record_call("host:example.gov")
        for _ in range(30):
            s.record_call("usaspending")

        ex_rl = mcp_server.call_mcp_tool(
            "proviso_extract",
            {"target": "https://example.gov/doc.html", "text": True, "wait_max_s": 0},
            store=s,
            limiter=lim,
        )
        sr_rl = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "usaspending", "query": "CoreCivic", "use_cache": False, "wait_max_s": 0},
            store=s,
            limiter=lim,
        )
        for res in (ex_rl, sr_rl):
            assert res["isError"] is False
            body = json.loads(res["content"][0]["text"])
            assert body["outcome"] == "RateLimited"
            assert "query" in body and "coverage" in body
            assert body["retry_after_s"] is not None

        # 2. AccessBlocker parity (HTTP 403 / wall)
        monkeypatch.setattr(
            core_http,
            "fetch",
            lambda url, **kw: (
                None,
                AccessBlocker(query=url, mechanism=Blocker.FORBIDDEN, url=url, detail="HTTP 403"),
            ),
        )
        ex_blk = mcp_server.call_mcp_tool(
            "proviso_extract",
            {"target": "https://other.example.gov/file.html", "text": True, "wait_max_s": 0},
            store=s,
            limiter=lim,
        )
        sr_blk = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "fedreg", "query": "detention", "use_cache": False, "wait_max_s": 0},
            store=s,
            limiter=lim,
        )
        for res in (ex_blk, sr_blk):
            assert res["isError"] is False
            body = json.loads(res["content"][0]["text"])
            assert body["outcome"] == "AccessBlocker"
            assert body["mechanism"] == "http-403"
            assert "query" in body and "coverage" in body

        # 3. AwaitingHuman parity
        monkeypatch.setattr(
            core_browser,
            "fetch",
            lambda url, **kw: (
                "",
                AwaitingHuman(
                    query=url,
                    coverage=Coverage(queried=["oscn"], errored={"oscn": "human-gate"}),
                    gate_type=GateType.CAPTCHA,
                    url=url,
                    resume_token="tok-parity-1",
                    instructions="Solve gate",
                ),
            ),
        )
        ex_gate = mcp_server.call_mcp_tool(
            "proviso_extract",
            {"target": "https://www.oscn.net/dockets/Results.aspx", "browser": True, "wait_max_s": 0},
            store=s,
            limiter=lim,
        )
        assert ex_gate["isError"] is False
        gate_body = json.loads(ex_gate["content"][0]["text"])
        assert gate_body["outcome"] == "AwaitingHuman"
        assert gate_body["resume_token"] == "tok-parity-1"
        assert "coverage" in gate_body

        # 4. Usage / local-file / BrowserToolMissing errors stay isError=True
        missing_target = mcp_server.call_mcp_tool("proviso_extract", {"target": ""}, store=s, limiter=lim)
        assert missing_target["isError"] is True

        missing_file = mcp_server.call_mcp_tool(
            "proviso_extract",
            {"target": str(tmp_path / "missing.pdf"), "text": True},
            store=s,
            limiter=lim,
        )
        assert missing_file["isError"] is True

        def _raise_missing(*a, **kw):
            raise core_browser.BrowserToolMissing("playwright missing")

        monkeypatch.setattr(core_browser, "fetch", _raise_missing)
        missing_browser = mcp_server.call_mcp_tool(
            "proviso_extract",
            {"target": "https://www.oscn.net/dockets/Results.aspx", "browser": True, "wait_max_s": 0},
            store=s,
            limiter=lim,
        )
        assert missing_browser["isError"] is True
        assert "BrowserToolMissing" in json.loads(missing_browser["content"][0]["text"])["error"]
    finally:
        s.close()


def test_mcp_call_tool_contains_unexpected_exceptions(tmp_path, monkeypatch):
    """Unexpected exceptions in a tool handler return isError=True rather than crashing serve_stdio."""
    monkeypatch.setattr(mcp_server, "_tool_sources", lambda args: (_ for _ in ()).throw(RuntimeError("boom")))
    s = Store(tmp_path / "err.db")
    try:
        res = mcp_server.call_mcp_tool("proviso_sources", {}, store=s, limiter=Limiter(s))
        assert res["isError"] is True
        body = json.loads(res["content"][0]["text"])
        assert "RuntimeError: boom" in body["error"]

        for bad_mc in (-1, -50, True, "abc"):
            bad_res = mcp_server.call_mcp_tool(
                "proviso_extract",
                {"target": "https://example.gov/doc.html", "max_chars": bad_mc},
                store=s,
                limiter=Limiter(s),
            )
            assert bad_res["isError"] is True
            assert "max_chars" in json.loads(bad_res["content"][0]["text"])["error"]
    finally:
        s.close()
