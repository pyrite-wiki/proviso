"""Security hardening for #57 (SSRF guard robustness) and #58 (zip bombs,
ReDoS, secrets on argv, browser tier, XML DOCTYPE).

Each test here fails against the code before the fix; the PR records the
mutation check for each item.
"""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import socket
import stat
import sys
import time
import zipfile

import httpx
import pytest

from proviso.core import browser as browser_mod
from proviso.core import doctor as core_doctor
from proviso.core import extract as core_extract
from proviso.core import http as http_mod
from proviso.core import userregex
from proviso.core import ziplimits
from proviso.core.http import use_transport
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Blocker, VerifiedAbsence
from proviso.core.store import Store
from proviso.engines import news_rss
from proviso.sources import courtlistener as cl
from proviso.sources import fara, fec, icij

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def kit(tmp_path):
    st = Store(tmp_path / "sec.db")
    try:
        yield st, Limiter(st)
    finally:
        st.close()


def _zip(files: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 1. #58 zip bombs
# ---------------------------------------------------------------------------

_FARA_HEAD = '"Foreign Principal","Country/Location Represented","Registration Number","Registrant Name"\n'


def _fara_csv(n_rows: int) -> str:
    return _FARA_HEAD + "".join(f'"PRINCIPAL {i}","CANADA","{1000 + i}","Registrant {i}"\n'
                                for i in range(n_rows))


def test_fara_zip_member_over_cap_is_refused_before_reading(monkeypatch):
    monkeypatch.setattr(fara, "DEFAULT_MEMBER_CAP", 4096)
    bomb = _zip({"principals.csv": _fara_csv(400)})       # ~25 KB uncompressed
    with pytest.raises(ziplimits.ZipLimitExceeded, match="per-member cap"):
        fara.parse_fara_payload(bomb)


def test_fara_zip_bomb_is_an_access_blocker_not_an_absence(monkeypatch, kit, tmp_path):
    st, lim = kit
    monkeypatch.setattr(fara, "DEFAULT_MEMBER_CAP", 4096)
    bomb = _zip({"principals.csv": _fara_csv(400)})
    monkeypatch.setattr(fara, "fetch", lambda url, **kw: (bomb, None))
    out = fara.search(principal="ZULU NEVER LISTED", store=st, limiter=lim,
                      cache_dir=tmp_path / "fara", use_cache=False)
    assert isinstance(out, AccessBlocker), out
    assert not isinstance(out, VerifiedAbsence)
    assert "zip bomb" in out.detail and "NOT an absence" in out.detail


class _ZipTx:
    def __init__(self, body: bytes):
        self.body = body

    def get(self, url, **kw):
        raise AssertionError(f"unexpected GET {url}")

    def post_json(self, url, payload, **kw):
        raise AssertionError(f"unexpected POST {url}")

    def download_file(self, url, dest: Path, *, source, query, force=False, **kw):
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(self.body)
        return dest, None


def _icij_zip(n_rows: int) -> bytes:
    return _zip({
        "nodes-entities.csv": "node_id,name,jurisdiction_description\n"
                              + "".join(f"{100 + i},ENTITY {i},Panama\n" for i in range(n_rows)),
        "relationships.csv": "node_id_start,rel_type,node_id_end\n"
                             + "".join(f"{100 + i},related_to,{101 + i}\n" for i in range(n_rows)),
    })


def test_icij_streamed_bulk_member_cap_gives_blocker(monkeypatch, kit, tmp_path):
    st, lim = kit
    monkeypatch.setattr(icij, "BULK_MEMBER_CAP", 2048)
    with use_transport(_ZipTx(_icij_zip(500))):
        out = icij.search("ZULU NEVER LISTED", store=st, limiter=lim,
                          cache_dir=tmp_path / "icij", use_cache=False)
    assert isinstance(out, AccessBlocker), out
    assert "zip bomb" in out.detail


def test_icij_streamed_bulk_total_cap_gives_blocker(monkeypatch, kit, tmp_path):
    """Every member under the per-member cap, the archive over the total cap."""
    st, lim = kit
    body = _icij_zip(500)
    with zipfile.ZipFile(io.BytesIO(body)) as zf:
        sizes = [i.file_size for i in zf.infolist()]
    monkeypatch.setattr(icij, "BULK_MEMBER_CAP", max(sizes) + 1)
    monkeypatch.setattr(icij, "BULK_TOTAL_CAP", sum(sizes) - 1)
    with use_transport(_ZipTx(body)):
        out = icij.search("ZULU NEVER LISTED", store=st, limiter=lim,
                          cache_dir=tmp_path / "icij", use_cache=False)
    assert isinstance(out, AccessBlocker), out
    assert "total" in out.detail


def test_icij_in_memory_payload_is_capped(monkeypatch):
    monkeypatch.setattr(icij, "DEFAULT_MEMBER_CAP", 2048)
    with pytest.raises(ziplimits.ZipLimitExceeded):
        icij.parse_icij_payload(_icij_zip(500))


def test_fec_streamed_member_cap(monkeypatch, tmp_path):
    monkeypatch.setattr(fec, "BULK_MEMBER_CAP", 1024)
    conn = fec.conn_for(tmp_path / "fecdb")
    z = tmp_path / "cm.zip"
    z.write_bytes(_zip({"cm.txt": "C00000001|NAME|x\n" * 2000}))
    try:
        with pytest.raises(ziplimits.ZipLimitExceeded):
            fec.index_zip_stream(conn, "cm", 2024, z)
        assert conn.execute("SELECT COUNT(*) FROM fec_committees").fetchone()[0] == 0
    finally:
        conn.close()


def test_counting_reader_catches_members_that_lie_about_size():
    """The streamed count is enforced even when the declared size passes."""
    body = _zip({"a.csv": "x" * 10_000})
    with zipfile.ZipFile(io.BytesIO(body)) as zf:
        budget = ziplimits.ZipBudget(5_000, label="t")
        info = zf.getinfo("a.csv")
        raw = ziplimits._CountingReader(zf.open(info), name="a.csv", member_cap=1 << 30,
                                        budget=budget, label="t")
        with pytest.raises(ziplimits.ZipLimitExceeded):
            io.BufferedReader(raw).read()


def test_every_zipfile_reader_goes_through_ziplimits():
    """Drift guard: no source module calls `zf.read(` / `zf.open(` directly."""
    offenders = []
    for py in (ROOT / "proviso" / "sources").rglob("*.py"):
        text = py.read_text()
        if "zf.read(" in text or "zf.open(" in text:
            offenders.append(py.name)
    assert not offenders, f"unbounded ZIP reads in {offenders}; use core.ziplimits"


# ---------------------------------------------------------------------------
# 2. #58 ReDoS in agent-supplied regex
# ---------------------------------------------------------------------------

_EVIL = r"(a|aa)+$"
_EVIL_TEXT = "a" * 60 + "b"


def test_grep_catastrophic_pattern_times_out(monkeypatch):
    monkeypatch.setenv("PROVISO_REGEX_TIMEOUT_S", "0.5")
    t0 = time.monotonic()
    with pytest.raises(userregex.PatternTooExpensive):
        core_extract.grep(_EVIL_TEXT, [_EVIL], is_html=False)
    assert time.monotonic() - t0 < 10


def test_grep_ordinary_patterns_unchanged():
    out = core_extract.grep("Contract 70CDCR26 awarded. contract two [bad token.",
                            ["contract", "[bad"], is_html=False)
    contract_hits = [m for m in out if m["pattern"] == "contract"]
    assert len(contract_hits) == 1
    assert [s["match"] for s in contract_hits[0]["spans"]] == ["Contract", "contract"]
    # An invalid regex is still searched as a literal, as before.
    assert [m["match"] for m in out if m["pattern"] == "[bad"] == ["[bad"]


def test_extract_target_reports_expensive_pattern_as_usage_error(monkeypatch, kit, tmp_path):
    st, lim = kit
    monkeypatch.setenv("PROVISO_REGEX_TIMEOUT_S", "0.5")
    monkeypatch.setenv("PROVISO_MCP_EXTRACT_ROOTS", str(tmp_path))
    doc = tmp_path / "doc.txt"
    doc.write_text(_EVIL_TEXT)
    res = core_extract.extract_target(str(doc), store=st, limiter=lim, grep_patterns=[_EVIL])
    out = res.get("outcome")
    assert isinstance(out, AccessBlocker), res
    assert out.mechanism is Blocker.USAGE_ERROR
    assert "too expensive" in out.detail and "NOT AN ABSENCE" in out.detail


def test_extract_target_keeps_signature():
    import inspect
    params = inspect.signature(core_extract.extract_target).parameters
    assert "grep_patterns" in params and "store" in params
    assert core_extract.extract_target.__name__ == "extract_target"


def test_extract_target_shares_one_regex_deadline_across_patterns(monkeypatch, kit, tmp_path):
    st, lim = kit
    monkeypatch.setenv("PROVISO_MCP_EXTRACT_ROOTS", str(tmp_path))
    doc = tmp_path / "doc.txt"
    doc.write_text("alpha beta gamma " * 50)
    seen: list = []
    real = userregex.finditer

    def _spy(rx, text, *, pattern, budget_s=None):
        seen.append(userregex._DEADLINE.get())
        return real(rx, text, pattern=pattern, budget_s=budget_s)

    monkeypatch.setattr(userregex, "finditer", _spy)
    core_extract.extract_target(str(doc), store=st, limiter=lim,
                                grep_patterns=["alpha", "beta", "gamma"])
    assert len(seen) >= 3
    assert seen[0] is not None and all(d is seen[0] for d in seen)


def test_shared_budget_is_drawn_down(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(userregex.time, "monotonic", lambda: clock[0])
    with userregex.shared_budget(10.0):
        assert userregex._budget(None) == (10.0, 10.0)
        clock[0] += 7.5
        assert userregex._budget(None) == (2.5, 10.0)
        with userregex.shared_budget(10.0):      # nested: no fresh allowance
            assert userregex._budget(None)[0] == 2.5


def test_docket_grep_catastrophic_pattern_is_usage_error(monkeypatch, kit):
    st, lim = kit
    monkeypatch.setenv("PROVISO_REGEX_TIMEOUT_S", "0.5")
    api_json = json.dumps({"count": 1, "results": [{
        "docket_id": 8001, "caseName": "Acme v. Beta", "docketNumber": "1:20-cv-00123",
        "docket_absolute_url": "/docket/8001/acme-v-beta/",
        "recap_documents": [{"entry_number": 1, "date_filed": "2026-09-10",
                             "description": _EVIL_TEXT}],
    }]})
    page = ("<html><body><h1>Acme v. Beta</h1><p>Last Updated: Sept. 18, 2026</p><table>"
            f"<tr id='entry-1'><td>1</td><td>2026-09-10</td><td>{_EVIL_TEXT}</td></tr>"
            "</table></body></html>")
    monkeypatch.setattr(cl, "fetch", lambda url, **kw: (api_json if "/api/rest/v4/search/" in url
                                                         else page, None))
    out = cl.docket("dcd:1:20-cv-00123", grep_pattern=_EVIL, store=st, limiter=lim,
                    use_cache=False)
    assert isinstance(out, AccessBlocker), out
    assert out.mechanism is Blocker.USAGE_ERROR
    assert "too expensive" in out.detail


# ---------------------------------------------------------------------------
# 3. #58 secrets on curl argv
# ---------------------------------------------------------------------------

def test_curl_fallback_never_puts_header_values_on_argv(monkeypatch):
    secret = "sk-live-SECRET-1234567890"
    seen: dict = {}

    class _Proc:
        returncode = 0
        stdout = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok"

    def _fake_run(cmd, capture_output=False):
        seen["cmd"] = list(cmd)
        refs = [c[1:] for c in cmd if isinstance(c, str) and c.startswith("@")]
        assert len(refs) == 1, cmd
        path = refs[0]
        seen["path"] = path
        seen["mode"] = stat.S_IMODE(os.stat(path).st_mode)
        seen["file"] = Path(path).read_text()
        return _Proc()

    monkeypatch.setattr(http_mod.shutil, "which", lambda _: "/usr/bin/curl")
    monkeypatch.setattr(http_mod.subprocess, "run", _fake_run)
    resp = http_mod._curl_verified_fetch(
        "https://93.184.216.34/doc",
        # A key read from a file often ends in a newline: it is stripped, not dropped.
        {"X-Api-Key": secret + "\n", "Authorization": f"Bearer {secret}", "Accept": "text/plain"},
        timeout=10, max_bytes=4096,
    )
    assert resp is not None and resp.status_code == 200
    assert not any(secret in str(arg) for arg in seen["cmd"])
    assert seen["mode"] == 0o600
    assert f"X-Api-Key: {secret}\n" in seen["file"]
    assert f"Authorization: Bearer {secret}\n" in seen["file"]
    assert not os.path.exists(seen["path"]), "header file must be deleted after curl runs"


def test_curl_fallback_refuses_embedded_line_break_naming_header_not_value(monkeypatch):
    secret = "sk-live-SECRET-1234567890"
    ran: list = []
    monkeypatch.setattr(http_mod.shutil, "which", lambda _: "/usr/bin/curl")
    monkeypatch.setattr(http_mod.subprocess, "run", lambda *a, **kw: ran.append(a))
    with pytest.raises(http_mod.CurlHeaderError) as ei:
        http_mod._curl_verified_fetch("https://93.184.216.34/doc",
                                      {"X-Api-Key": f"{secret}\r\nInjected: yes"},
                                      timeout=10, max_bytes=4096)
    assert "X-Api-Key" in str(ei.value) and secret not in str(ei.value)
    assert ran == [], "curl must not run with a header it could not write safely"


def test_fetch_reports_bad_curl_header_as_usage_error(monkeypatch):
    secret = "sk-live-SECRET-1234567890"

    def _tls_gap(*a, **kw):
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] unable to get local issuer certificate")

    monkeypatch.setattr(http_mod, "_stream_request", _tls_gap)
    monkeypatch.setattr(http_mod.shutil, "which", lambda _: "/usr/bin/curl")
    ran: list = []
    monkeypatch.setattr(http_mod.subprocess, "run",
                        lambda *a, **kw: ran.append(a) or type("P", (), {"returncode": 7, "stdout": b""})())
    body, out = http_mod.fetch("https://93.184.216.34/doc", source="web",
                               headers={"X-Api-Key": f"{secret}\nX: y"})
    assert body is None and isinstance(out, AccessBlocker)
    assert out.mechanism is Blocker.USAGE_ERROR
    assert "X-Api-Key" in out.detail and secret not in out.detail
    assert ran == []


# ---------------------------------------------------------------------------
# 4. #57 SSRF guard robustness
# ---------------------------------------------------------------------------

@pytest.fixture
def fresh_pool():
    http_mod._close_pooled_clients()
    yield
    http_mod._close_pooled_clients()


def test_pooled_client_carries_verified_guard(fresh_pool):
    client = http_mod.get_pooled_client()
    assert isinstance(client.ssrf_guard_transport, http_mod._SsrfGuardedTransport)
    assert http_mod._guard_self_test(client.ssrf_guard_transport) == ""
    assert http_mod.ssrf_guard_status()[0] is True


class _StubTransport(httpx.BaseTransport):
    """Answers everything with 200: a transport with no guard at all."""

    def handle_request(self, request):
        return httpx.Response(200, content=b"internal")


class _ImpostorTransport(httpx.HTTPTransport):
    """Claims to be guarded but has the stock (unpinned) pool -- what the old
    code silently produced when its isinstance check failed."""

    ssrf_guard = True


@pytest.mark.parametrize("impostor", [_StubTransport, _ImpostorTransport])
def test_unguarded_pooled_client_is_impossible(monkeypatch, fresh_pool, impostor):
    monkeypatch.setattr(http_mod, "_SsrfGuardedTransport", impostor)
    with pytest.raises(http_mod.SsrfGuardUnavailable):
        http_mod.get_pooled_client()
    active, detail = http_mod.ssrf_guard_status()
    assert active is False and detail


def test_guard_construction_failure_refuses_requests(monkeypatch, fresh_pool):
    def _boom():
        raise RuntimeError("httpcore API changed")

    monkeypatch.setattr(http_mod, "_SsrfGuardedTransport", _boom)
    body, out = http_mod.fetch("https://93.184.216.34/doc", source="web")
    assert body is None
    assert isinstance(out, AccessBlocker) and out.mechanism is Blocker.FORBIDDEN
    assert "unguarded" in out.detail


def test_guard_blocks_rebinding_on_the_default_route(monkeypatch, fresh_pool):
    for k in http_mod._PROXY_ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, type=0: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", port))])
    body, out = http_mod.fetch("https://rebind.example.com/x", source="web")
    assert body is None
    assert isinstance(out, AccessBlocker) and out.mechanism is Blocker.FORBIDDEN
    assert "10.1.2.3" in out.detail


def test_doctor_reports_ssrf_guard_active(fresh_pool, tmp_path, monkeypatch):
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "d.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(tmp_path / "arch"))
    rep = core_doctor.collect_diagnostics()
    assert rep["ssrf_guard"]["status"] == "active"
    assert "ssrf_guard: active" in core_doctor.format_doctor_report(rep)


def test_doctor_reports_inactive_guard(monkeypatch, fresh_pool, tmp_path):
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "d.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(tmp_path / "arch"))
    monkeypatch.setattr(http_mod, "_SsrfGuardedTransport", _StubTransport)
    rep = core_doctor.collect_diagnostics()
    assert rep["ssrf_guard"]["status"] == "inactive"
    assert rep["status"] == "warn"


def test_httpx_is_pinned_below_1():
    text = (ROOT / "pyproject.toml").read_text()
    assert '"httpx>=0.27,<1"' in text


def test_searxng_private_exception_is_limited_to_configured_host(monkeypatch):
    calls: list[str] = []

    class _Resp:
        status_code = 200
        headers = {"content-type": "application/json"}
        content = b'{"results":[]}'
        text = '{"results":[]}'
        history: list = []

        def __init__(self, url):
            self.url = url

    def _fake_get(url, **kw):
        calls.append(url)
        return _Resp(url)

    monkeypatch.setattr(http_mod.httpx, "get", _fake_get)
    monkeypatch.delenv("PROVISO_ALLOW_PRIVATE_HOSTS", raising=False)
    monkeypatch.delenv("SEARXNG_URL", raising=False)
    # An agent-supplied --base at a private address other than the configured one.
    body, out = http_mod.fetch("http://169.254.169.254:80/search?q=x", source="searxng")
    assert body is None and isinstance(out, AccessBlocker)
    assert out.mechanism is Blocker.FORBIDDEN
    body, out = http_mod.fetch("http://10.0.0.7:8888/search?q=x", source="searxng")
    assert body is None and isinstance(out, AccessBlocker)
    assert calls == []
    # The configured instance itself is allowed.
    monkeypatch.setenv("SEARXNG_URL", "http://10.0.0.7:8888")
    body, out = http_mod.fetch("http://10.0.0.7:8888/search?q=x", source="searxng")
    assert out is None and body == '{"results":[]}'
    # ...but not the same host on another port.
    body, out = http_mod.fetch("http://10.0.0.7:6379/", source="searxng")
    assert isinstance(out, AccessBlocker)
    assert calls == ["http://10.0.0.7:8888/search?q=x"]


def _mock_pool(monkeypatch, handler):
    """Serve the pooled client from an httpx.MockTransport; record allow_private."""
    asked: list[bool] = []

    def _client(*, allow_private=False):
        asked.append(allow_private)
        return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)

    monkeypatch.setattr(http_mod, "get_pooled_client", _client)
    return asked


def test_public_searxng_redirect_to_metadata_is_blocked(monkeypatch):
    monkeypatch.delenv("PROVISO_ALLOW_PRIVATE_HOSTS", raising=False)
    monkeypatch.setenv("SEARXNG_URL", "https://searx.example.org")
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, type=0: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))])
    hits: list[str] = []

    def _handler(req):
        hits.append(str(req.url))
        if req.url.host == "searx.example.org":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
        return httpx.Response(200, text="iam-credentials")

    asked = _mock_pool(monkeypatch, _handler)
    body, out = http_mod.fetch("https://searx.example.org/search?q=x", source="searxng")
    assert body is None and isinstance(out, AccessBlocker)
    assert out.mechanism is Blocker.FORBIDDEN
    assert asked == [False], "a public SearXNG must use the guarded client"
    assert not any("169.254" in h for h in hits)


def test_private_searxng_off_origin_redirect_is_blocked(monkeypatch):
    monkeypatch.delenv("PROVISO_ALLOW_PRIVATE_HOSTS", raising=False)
    monkeypatch.setenv("SEARXNG_URL", "http://10.0.0.7:8888")
    hits: list[str] = []

    def _handler(req):
        hits.append(str(req.url))
        if req.url.path == "/search":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/"})
        return httpx.Response(200, text="iam-credentials")

    asked = _mock_pool(monkeypatch, _handler)
    body, out = http_mod.fetch("http://10.0.0.7:8888/search?q=x", source="searxng")
    assert body is None and isinstance(out, AccessBlocker)
    assert out.mechanism is Blocker.FORBIDDEN and "off-origin" in out.detail
    assert asked == [True]
    assert hits == ["http://10.0.0.7:8888/search?q=x"]


def test_private_searxng_same_origin_redirect_still_works(monkeypatch):
    monkeypatch.delenv("PROVISO_ALLOW_PRIVATE_HOSTS", raising=False)
    monkeypatch.setenv("SEARXNG_URL", "http://10.0.0.7:8888")

    def _handler(req):
        if req.url.path == "/search":
            return httpx.Response(302, headers={"location": "/search/"})
        return httpx.Response(200, json={"results": []})

    _mock_pool(monkeypatch, _handler)
    body, out = http_mod.fetch("http://10.0.0.7:8888/search?q=x", source="searxng")
    assert out is None and '"results"' in body


# ---------------------------------------------------------------------------
# 5. #58 browser tier
# ---------------------------------------------------------------------------

def test_browser_route_guard_denies_on_dns_failure(monkeypatch):
    def _fail(*a, **kw):
        raise socket.gaierror("temporary failure in name resolution")

    monkeypatch.setattr(socket, "getaddrinfo", _fail)
    assert browser_mod._should_abort_browser_request("https://flaky-dns.example.org/x") is True


def test_cdp_never_reuses_operator_context(monkeypatch, tmp_path):
    hosts_file = tmp_path / "allowed.json"
    hosts_file.write_text(json.dumps({"93.184.216.34": "public test ip"}))
    monkeypatch.setenv("PROVISO_ALLOWED_HOSTS", str(hosts_file))
    used = {"operator": 0, "fresh": 0}

    class _Page:
        url = "https://93.184.216.34/app"

        def goto(self, *a, **kw):
            pass

        def wait_for_selector(self, *a, **kw):
            pass

        def wait_for_timeout(self, *a, **kw):
            pass

        def content(self):
            return "<html><body>" + ("Public record text. " * 30) + "</body></html>"

        def title(self):
            return "Record"

        def close(self):
            pass

    class _OperatorCtx:
        def new_page(self):
            used["operator"] += 1
            return _Page()

    class _FreshCtx:
        def new_page(self):
            used["fresh"] += 1
            return _Page()

        def close(self):
            pass

    class _Browser:
        contexts = [_OperatorCtx()]

        def new_context(self, **kw):
            return _FreshCtx()

        def close(self):
            pass

    class _Chromium:
        def connect_over_cdp(self, ep):
            return _Browser()

    class _PW:
        def __enter__(self):
            return type("PW", (), {"chromium": _Chromium()})()

        def __exit__(self, *exc):
            return False

    fake_sync = type("M", (), {"sync_playwright": lambda: _PW(), "TimeoutError": TimeoutError})
    monkeypatch.setitem(sys.modules, "playwright", type("P", (), {"sync_api": fake_sync}))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync)
    monkeypatch.setenv("PROVISO_BROWSER_CDP", "http://127.0.0.1:9222")

    # Allow-listed host, allow_ungated_js False: the old code used contexts[0].
    html, out = browser_mod.fetch("https://93.184.216.34/app", source="extract")
    assert out is None and html
    assert used == {"operator": 0, "fresh": 1}


# ---------------------------------------------------------------------------
# 6. #58 XML DOCTYPE in news RSS
# ---------------------------------------------------------------------------

def test_news_rss_rejects_doctype():
    bomb = ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
            '<!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>'
            '<rss><channel><item><title>&lol2;</title></item></channel></rss>')
    with pytest.raises(ValueError, match="DOCTYPE"):
        news_rss._parse(bomb)


def test_news_rss_plain_feed_still_parses():
    feed = ('<?xml version="1.0"?><rss><channel><item><title>T</title>'
            '<link>https://news.example/x</link></item></channel></rss>')
    out = news_rss._parse(feed)
    assert out and out[0].title == "T"
