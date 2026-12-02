"""Regression tests for P0-P2 security, storage lifecycle, archiving, and module boundaries."""
from __future__ import annotations

from http.server import HTTPServer
import json
from pathlib import Path
import socket
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse
import urllib.request

import pytest

from proviso import cli
from proviso import mcp_server
from proviso.core import archive as archive_mod
from proviso.core import browser as browser_mod
from proviso.core import builtin_specs
from proviso.core import extract as extract_mod
from proviso.core import gate_page
from proviso.core import gateui
from proviso.core import http as http_mod
from proviso.core import pdf as pdf_mod
from proviso.core import registry
from proviso.core import store as store_mod
from proviso.core.results import AccessBlocker, Blocker, Hit, VerifiedAbsence
from proviso.sources import arcgis, socrata


# ---------------------------------------------------------------------------
# 1. Dependency diet & module boundary refactoring
# ---------------------------------------------------------------------------


def test_pyproject_drops_unused_lxml_dependency():
    """`lxml` must remain optional (`[fast]`/`[dev]`), never in required core `dependencies`."""
    pyproject = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text()
    deps_block = pyproject.split("dependencies = [", 1)[1].split("]", 1)[0]
    assert "lxml" not in deps_block


def test_builtin_specs_split_and_reexported():
    assert registry.SOURCE_OPTIONS is builtin_specs.SOURCE_OPTIONS
    assert registry.PACK_DESCRIPTIONS is builtin_specs.PACK_DESCRIPTIONS
    assert registry.SOURCE_PACKS is builtin_specs.SOURCE_PACKS
    built = builtin_specs.build_builtin_specs(
        registry.SourceSpec, registry.Arg, registry.QueryArg, registry.ConformanceProbe
    )
    assert len(registry.BUILTIN_SPECS) == len(built)
    builtin_names = {s.name for s in registry.BUILTIN_SPECS}
    assert {"sec", "gleif", "exclusions", "sanctions"} <= builtin_names
    assert "oscn" not in builtin_names
    # Core extract and MCP server do not pull cli on module import.
    extract_src = Path(extract_mod.__file__).read_text()
    mcp_src = Path(mcp_server.__file__).read_text()
    assert "from ..cli import" not in extract_src
    assert "from .cli import" not in mcp_src
    assert callable(pdf_mod.read_with_outcome)


# ---------------------------------------------------------------------------
# 2. Dynamic PROVISO_DB / PROVISO_ARCHIVE resolution & Store.prune
# ---------------------------------------------------------------------------


def test_dynamic_env_paths_resolved_at_call_time(tmp_path, monkeypatch):
    runtime_db = tmp_path / "runtime-env" / "custom.db"
    runtime_arch = tmp_path / "runtime-env" / "custom-archive"
    monkeypatch.setenv("PROVISO_DB", str(runtime_db))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(runtime_arch))

    assert store_mod.default_db_path() == runtime_db
    assert archive_mod.default_archive_path() == runtime_arch

    with store_mod.Store() as s:
        assert s.path == runtime_db
        assert runtime_db.exists()

    rec = archive_mod.archive(
        b"<html>ok</html>",
        "report.html",
        "https://example.gov/report.html",
        "http",
    )
    assert Path(rec["path"]).parent == runtime_arch.resolve()
    v = archive_mod.verify()
    assert v["ok"] == 1 and v["mismatched"] == [] and v["missing"] == []


def test_store_prune_and_cli_store_prune(tmp_path, monkeypatch, capsys):
    db_path = tmp_path / "prune.db"
    monkeypatch.setenv("PROVISO_DB", str(db_path))

    now = time.time()
    with store_mod.Store() as s:
        # Insert 2 old calls (10 and 9 days ago) and 1 fresh call
        s.conn.execute("INSERT INTO calls (source, at) VALUES (?, ?)", ("sec", now - 10 * 86400))
        s.conn.execute("INSERT INTO calls (source, at) VALUES (?, ?)", ("fda", now - 9 * 86400))
        s.conn.execute("INSERT INTO calls (source, at) VALUES (?, ?)", ("sec", now - 60))
        # Insert 1 old record (45 days ago) and 1 fresh record
        s.conn.execute(
            "INSERT INTO records (record_id, source, query, payload, fetched_at) VALUES (?, ?, ?, ?, ?)",
            ("sec:old", "sec", "q", '{"a":1}', now - 45 * 86400),
        )
        s.conn.execute(
            "INSERT INTO records (record_id, source, query, payload, fetched_at) VALUES (?, ?, ?, ?, ?)",
            ("sec:new", "sec", "q", '{"a":2}', now - 60),
        )

    rc = cli.main([
        "store", "prune",
        "--calls-older-than", "7d",
        "--records-older-than", "30d",
        "--vacuum",
        "--json",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["old_calls_deleted"] == 2
    assert out["old_records_deleted"] == 1

    with store_mod.Store() as s:
        assert s.conn.execute("SELECT COUNT(*) FROM calls").fetchone()[0] == 1
        assert s.get_record("sec:old") is None
        assert s.get_record("sec:new") is not None


# ---------------------------------------------------------------------------
# 3. HTTP, Redirect, Curl, and Browser SSRF & Size Caps
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1:8787/resume",
        "http://localhost:9222/json",
        "http://[::1]:8080/admin",
        "http://169.254.169.254/latest/meta-data/iam/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://10.0.0.5/internal",
        "http://192.168.1.1/router",
        "file:///etc/passwd",
        "ftp://example.com/pub",
    ],
)
def test_ssrf_url_guard_blocks_private_loopback_metadata_and_schemes(bad_url):
    is_bad, reason = http_mod.is_blocked_private_url(bad_url)
    assert is_bad is True and reason

    body1, out1 = http_mod.fetch(bad_url, source="web")
    assert body1 is None
    assert isinstance(out1, AccessBlocker)
    assert out1.mechanism == Blocker.FORBIDDEN

    body2, out2 = http_mod.post_json(bad_url, {"q": "x"}, source="usaspending")
    assert body2 is None
    assert isinstance(out2, AccessBlocker)
    assert out2.mechanism == Blocker.FORBIDDEN


def test_searxng_source_allows_configured_local_loopback(monkeypatch):
    calls: list[str] = []

    class _FakeResp:
        status_code = 200
        headers = {"content-type": "application/json"}
        content = b'{"results":[]}'
        text = '{"results":[]}'
        url = "http://127.0.0.1:8888/search?q=test&format=json"
        history = []

    def _fake_get(url, **kw):
        calls.append(url)
        return _FakeResp()

    monkeypatch.setattr(http_mod.httpx, "get", _fake_get)
    body, err = http_mod.fetch("http://127.0.0.1:8888/search?q=test&format=json", source="searxng")
    assert err is None and body == '{"results":[]}'
    assert calls == ["http://127.0.0.1:8888/search?q=test&format=json"]


def test_redirect_to_loopback_blocked_after_hop(monkeypatch):
    class _Hop:
        url = "https://93.184.216.34/start"
        headers = {"location": "http://127.0.0.1:8787/internal"}

    class _RedirResp:
        status_code = 200
        headers = {"content-type": "text/html"}
        content = b"secret"
        text = "secret"
        url = "http://127.0.0.1:8787/internal"
        history = [_Hop()]

    monkeypatch.setattr(http_mod.httpx, "get", lambda *a, **kw: _RedirResp())
    body, err = http_mod.fetch("https://93.184.216.34/start", source="web")
    assert body is None
    assert isinstance(err, AccessBlocker)
    assert err.mechanism == Blocker.FORBIDDEN
    assert "redirect" in err.detail.lower()


def test_fetch_enforces_max_bytes_cap(monkeypatch):
    class _OversizeResp:
        status_code = 200
        headers = {"content-type": "text/plain"}
        content = b"x" * 4096
        text = "x" * 4096
        url = "https://93.184.216.34/huge.txt"
        history = []

    monkeypatch.setattr(http_mod.httpx, "get", lambda *a, **kw: _OversizeResp())
    body, err = http_mod.fetch("https://93.184.216.34/huge.txt", source="docs", max_bytes=1024)
    assert body is None
    assert isinstance(err, AccessBlocker)
    assert "exceeds" in err.detail


def test_curl_fallback_hardens_protocols_size_and_arg_terminator(monkeypatch):
    captured = {}

    class _Proc:
        returncode = 0
        stdout = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/html\r\n"
            b"\r\n"
            b"hello world\n"
        )

    def _fake_run(cmd, capture_output=False):
        captured["cmd"] = cmd
        return _Proc()

    monkeypatch.setattr(http_mod.shutil, "which", lambda _: "/usr/bin/curl")
    monkeypatch.setattr(http_mod.subprocess, "run", _fake_run)
    resp = http_mod._curl_verified_fetch(
        "https://93.184.216.34/doc",
        {"Accept": "text/html"},
        timeout=10,
        max_bytes=4096,
    )
    assert resp is not None and resp.status_code == 200
    cmd = captured["cmd"]
    assert "--proto" in cmd and "=https,http" in cmd
    assert "--proto-redir" in cmd
    assert "--max-filesize" in cmd and "4096" in cmd
    assert cmd[-2] == "--"
    assert cmd[-1] == "https://93.184.216.34/doc"


def test_curl_fallback_peels_proxy_connect_headers_only(monkeypatch):
    monkeypatch.setattr(http_mod.shutil, "which", lambda _: "/usr/bin/curl")

    class _ProxyProc:
        returncode = 0
        stdout = (
            b"HTTP/1.1 200 Connection established\r\n"
            b"Proxy-Agent: test\r\n"
            b"\r\n"
            b"HTTP/2 200 \r\n"
            b"content-type: application/json\r\n"
            b"\r\n"
            b'{"ok":true}'
        )

    monkeypatch.setattr(http_mod.subprocess, "run", lambda *a, **kw: _ProxyProc())
    resp = http_mod._curl_verified_fetch(
        "https://93.184.216.34/doc",
        {"Accept": "application/json"},
        timeout=10,
        max_bytes=4096,
    )
    assert resp is not None
    assert resp.status_code == 200
    assert resp.text == '{"ok":true}'
    assert resp.headers.get("content-type") == "application/json"

    class _LiteralBodyProc:
        returncode = 0
        stdout = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"HTTP/1.1 fake\r\n\r\n"
        )

    monkeypatch.setattr(http_mod.subprocess, "run", lambda *a, **kw: _LiteralBodyProc())
    resp2 = http_mod._curl_verified_fetch(
        "https://93.184.216.34/doc",
        {"Accept": "text/plain"},
        timeout=10,
        max_bytes=4096,
    )
    assert resp2 is not None
    assert resp2.status_code == 200
    assert resp2.text == "HTTP/1.1 fake\r\n\r\n"


def test_pooled_client_preserves_proxy_mounts_and_ssrf_guard(monkeypatch):
    http_mod._close_pooled_clients()
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:8888")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    try:
        client = http_mod.get_pooled_client(allow_private=False)
        assert any("https" in str(pat.pattern) for pat in client._mounts)
        assert isinstance(client._transport._pool._network_backend, http_mod._SsrfSafeNetworkBackend)

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, type=0: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))
            ],
        )
        body, err = http_mod.fetch("https://rebind.example.com/secret", source="web", query="rebind")
        assert body is None
        assert isinstance(err, AccessBlocker)
        assert err.mechanism is Blocker.FORBIDDEN
        assert "169.254.169.254" in err.detail
    finally:
        http_mod._close_pooled_clients()


def test_browser_blocks_private_targets_and_isolates_cdp_context(tmp_path, monkeypatch):
    hosts_file = tmp_path / "allowed.json"
    hosts_file.write_text(json.dumps({"127.0.0.1": "test", "93.184.216.34": "public test ip"}))
    monkeypatch.setenv("PROVISO_ALLOWED_HOSTS", str(hosts_file))

    html_b, blocked = browser_mod.fetch(
        "http://127.0.0.1:8080/docket",
        source="extract",
        allow_ungated_js=True,
    )
    assert html_b is None
    assert isinstance(blocked, AccessBlocker)
    assert blocked.mechanism == Blocker.FORBIDDEN

    closed = {"ctx": 0, "page": 0, "browser": 0}

    class _FakePage:
        url = "https://93.184.216.34/app"

        def goto(self, *a, **kw):
            return type("R", (), {"status": 200})()

        def wait_for_load_state(self, *a, **kw):
            pass

        def wait_for_timeout(self, *a, **kw):
            pass

        def wait_for_selector(self, *a, **kw):
            pass

        def content(self):
            return "<html><body>" + ("Public procurement notice record. " * 20) + "</body></html>"

        def title(self):
            return "Notice"

        def close(self):
            closed["page"] += 1

    class _FakeContext:
        def new_page(self):
            return _FakePage()

        def close(self):
            closed["ctx"] += 1

    class _FakeBrowser:
        contexts = ["operator_logged_in_context_must_not_be_reused"]

        def new_context(self, **kw):
            return _FakeContext()

        def close(self):
            closed["browser"] += 1

    class _FakeChromium:
        def connect_over_cdp(self, ep):
            return _FakeBrowser()

    class _FakePlaywrightCM:
        def __enter__(self):
            return type("PW", (), {"chromium": _FakeChromium()})()

        def __exit__(self, *exc):
            return False

    fake_sync_api = type(
        "M",
        (),
        {"sync_playwright": lambda: _FakePlaywrightCM(), "TimeoutError": TimeoutError},
    )
    monkeypatch.setitem(sys.modules, "playwright", type("P", (), {"sync_api": fake_sync_api}))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)
    monkeypatch.setenv("PROVISO_BROWSER_CDP", "http://127.0.0.1:9222")

    html, out = browser_mod.fetch("https://93.184.216.34/app", source="extract", allow_ungated_js=True)
    assert out is None and html and "Public procurement notice" in html
    assert closed["ctx"] == 1
    assert closed["page"] == 1


# ---------------------------------------------------------------------------
# 4. Gate UI Privacy (No Google Fonts), CSP, and POST Size Cap
# ---------------------------------------------------------------------------


def test_gate_page_makes_zero_external_font_requests():
    html = gate_page.render([])
    assert "fonts.googleapis.com" not in html
    assert "fonts.gstatic.com" not in html


def test_gateui_csp_headers_and_body_limits(tmp_path):
    db = tmp_path / "gate.db"
    with store_mod.Store(db) as s:
        s.create_job("oscn", "awaiting_human", {"url": "https://www.oscn.net/dockets/1", "query": "x"})

    httpd = HTTPServer(("127.0.0.1", 0), gateui._handler(db))
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
            csp = r.headers.get("Content-Security-Policy") or ""
            assert "default-src 'self'" in csp
            assert "fonts.googleapis.com" not in csp
            assert r.headers.get("X-Content-Type-Options") == "nosniff"

        # Invalid Content-Length -> 400
        raw_bad_len = (
            f"POST /resume HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: not-a-number\r\n"
            f"Connection: close\r\n\r\n"
        ).encode()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(raw_bad_len)
            resp = sock.recv(4096)
        assert int(resp.split(b" ")[1]) == 400

        # Oversized Content-Length -> 413 without reading 30 MB
        raw_huge = (
            f"POST /resume HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {gateui.MAX_POST_BYTES + 1024}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(raw_huge)
            resp = sock.recv(4096)
        assert int(resp.split(b" ")[1]) == 413
    finally:
        httpd.shutdown()
        httpd.server_close()


# ---------------------------------------------------------------------------
# 5. MCP Local Path Traversal & Credential Protection
# ---------------------------------------------------------------------------


def test_mcp_extract_blocks_arbitrary_files_and_credentials(tmp_path, kit):
    store, lim = kit
    # Outside workspace/archive/temp
    r_etc = mcp_server.call_mcp_tool(
        "proviso_extract", {"target": "/etc/passwd", "text": True}, store=store, limiter=lim
    )
    assert r_etc.get("isError") is True

    # Sensitive credential filename even inside allowed temp dir
    fake_env = tmp_path / ".env"
    fake_env.write_text("SECRET=123\n")
    r_env = mcp_server.call_mcp_tool(
        "proviso_extract", {"target": str(fake_env), "text": True}, store=store, limiter=lim
    )
    assert r_env.get("isError") is True

    fake_ssh = tmp_path / ".ssh" / "config"
    fake_ssh.parent.mkdir()
    fake_ssh.write_text("Host internal\n")
    r_ssh = mcp_server.call_mcp_tool(
        "proviso_extract", {"target": str(fake_ssh), "text": True}, store=store, limiter=lim
    )
    assert r_ssh.get("isError") is True

    # Legitimate document inside tmp_path succeeds
    ok_doc = tmp_path / "filing.txt"
    ok_doc.write_text("Contract 15DDNE21P00000038 obligated $1,250,000.\n")
    r_ok = mcp_server.call_mcp_tool(
        "proviso_extract", {"target": str(ok_doc), "ids": True}, store=store, limiter=lim
    )
    assert r_ok.get("isError") is not True
    payload = json.loads(r_ok["content"][0]["text"])
    assert "$1,250,000" in payload["identifiers"]["money"]


# ---------------------------------------------------------------------------
# 6. Auto-Archiving on extract, Missing File Exit Code, & Global Flag Hoisting
# ---------------------------------------------------------------------------


def test_extract_archives_remote_html_and_remote_pdf(tmp_path, monkeypatch, kit):
    store, lim = kit
    arch_dir = tmp_path / "auto-arch"
    monkeypatch.setenv("PROVISO_ARCHIVE", str(arch_dir))

    def _fake_fetch_html(url, **kw):
        return (
            "<html><body><p>Contract 15DDNE21P00000038 for $4,500,000.</p></body></html>",
            None,
        )

    html_res = extract_mod.extract_target(
        "https://93.184.216.34/notice.html",
        want_ids=True,
        store=store,
        limiter=lim,
        http_fetch=_fake_fetch_html,
    )
    assert html_res["outcome"] is None
    assert html_res["archived"] and Path(html_res["archived"]["path"]).exists()

    def _fake_fetch_pdf(url, **kw):
        if kw.get("binary"):
            return b"%PDF-1.4 fake pdf bytes", None
        return "%PDF-1.4 fake pdf text", None

    pdf_res = extract_mod.extract_target(
        "https://93.184.216.34/filing.pdf",
        want_ids=True,
        store=store,
        limiter=lim,
        http_fetch=_fake_fetch_pdf,
        read_pdf_fn=lambda path, target, *a: (
            "Extracted PDF text with $9,000,000.",
            {"source": "text", "chars": 34},
            None,
        ),
    )
    assert pdf_res["outcome"] is None
    assert pdf_res["archived"]["path"].endswith(".pdf")
    v = archive_mod.verify()
    # Both the remote HTML and remote PDF archive a linked capture pair (raw + .extracted.txt).
    assert v["ok"] == 4 and v["entries"] == 4 and v["unrecorded"] == []
    assert v["mismatched"] == [] and v["missing"] == []


def test_cli_extract_missing_local_file_returns_exit_no_local_data(tmp_path, capsys):
    missing = tmp_path / "no-such-document.pdf"
    rc = cli.main(["extract", str(missing)])
    assert rc == cli.EXIT_NO_LOCAL_DATA
    err = capsys.readouterr().err
    assert "file not found" in err


def test_cli_global_flag_hoisting_respects_value_flags_and_double_dash(monkeypatch, capsys):
    captured: dict[str, object] = {}

    def _fake_socrata_query(domain, dataset_id, text_query="", **kw):
        captured["where"] = kw.get("where")
        captured["text_query"] = text_query
        return Hit(query=text_query, results=[])

    monkeypatch.setattr(socrata, "query", _fake_socrata_query)
    # `--json` follows `--` as the literal positional query and must NOT be hoisted!
    rc = cli.main([
        "socrata",
        "--domain", "data.cityofnewyork.us",
        "--dataset", "abcd-1234",
        "--where", "vendor='ACME'",
        "--",
        "--json",
    ])
    assert rc == cli.EXIT_HIT
    out = capsys.readouterr().out
    assert not out.lstrip().startswith("{")
    assert captured["where"] == "vendor='ACME'"
    assert captured["text_query"] == "--json"


# ---------------------------------------------------------------------------
# 7. ArcGIS SQL Precedence & Socrata _verify_empty Rate-Limit Accounting
# ---------------------------------------------------------------------------


def test_arcgis_field_precedence_escapes_queries_containing_like(monkeypatch, kit):
    store, lim = kit
    captured_urls: list[str] = []

    def _fake_fetch(url, **kw):
        captured_urls.append(url)
        return (
            json.dumps({"features": [{"attributes": {"OBJECTID": 1, "OwnerName": "SMITH LIKE JONES LLC"}}]}),
            None,
        )

    monkeypatch.setattr(http_mod, "fetch", _fake_fetch)
    out = arcgis.query(
        layer_url="https://gis.example.gov/arcgis/rest/services/Parcels/FeatureServer/0",
        text_query="Smith like Jones",
        field="OwnerName",
        store=store,
        limiter=lim,
    )
    assert isinstance(out, Hit)
    qs = parse_qs(urlparse(captured_urls[0]).query)
    assert qs["where"][0] == "UPPER(OwnerName) LIKE '%SMITH LIKE JONES%'"


def test_socrata_verify_empty_reserves_limiter_slot(monkeypatch, kit):
    store, lim = kit
    calls: list[str] = []

    def _fake_fetch(url, **kw):
        calls.append(url)
        if "count" in url:
            return json.dumps([{"count": "0"}]), None
        return "[]", None

    monkeypatch.setattr(http_mod, "fetch", _fake_fetch)
    monkeypatch.setattr(socrata, "fetch", _fake_fetch)
    out = socrata.query(
        "data.cityofnewyork.us",
        "abcd-1234",
        "NonexistentVendorXYZ",
        store=store,
        limiter=lim,
    )
    assert isinstance(out, VerifiedAbsence)
    # Both the primary query AND `_verify_empty` count query must reserve a call slot!
    assert len(calls) == 2
    assert store.count_calls("socrata", 60) == 2
