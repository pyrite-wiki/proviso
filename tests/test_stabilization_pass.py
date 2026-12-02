"""Regression tests for the P0/P1/P2 stabilization pass."""
from __future__ import annotations

import contextlib
import io
import json
import time
from pathlib import Path
import sqlite3
import zipfile

import httpx
import pytest

from proviso import mcp_server
from proviso.cli import main
from proviso.core import (
    browser as core_browser,
    bulk as core_bulk,
    doctor as core_doctor,
    extract as core_extract,
    http as core_http,
    investigate,
    registry,
)
from proviso.core.limits import Limiter
from proviso.core.results import (
    AccessBlocker,
    Blocker,
    Coverage,
    Hit,
    RateLimited,
    Result,
)
from proviso.core.store import Store
from proviso.engines import searxng
from proviso.sources import (
    courtlistener,
    fec,
    icij,
    rest_manifest,
    sanctions,
    usaspending,
)


def _kit(tmp_path: Path, name: str = "test.db") -> tuple[Store, Limiter]:
    st = Store(tmp_path / name)
    return st, Limiter(st)


# ---------------------------------------------------------------------------
# P0 / P1 HTTP SSRF, Redirect Stripping, & HTML Visibility
# ---------------------------------------------------------------------------


def test_http_ssrf_cidr_and_visible_len_unclosed_tags():
    assert core_http.is_blocked_private_url("http://[fec0::1]/secret")[0] is True
    assert core_http.is_blocked_private_url("http://100.64.0.1/status")[0] is True
    assert core_http._visible_len("<html><body><!-- unclosed comment secret") == 0
    assert core_http._visible_len("<html><body>hello <div hidden") == 5


def test_stream_request_strips_sensitive_headers_and_blocks_cross_origin_307_post(monkeypatch):
    seen_calls: list[dict] = []

    class _FakeResp:
        def __init__(self, status_code: int, headers: dict[str, str], body: bytes = b"ok"):
            self.status_code = status_code
            self.headers = httpx.Headers(headers)
            self._body = body
            self.url = ""

        def iter_bytes(self, chunk_size=None):
            yield self._body

        def close(self):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class _FakeClient:
        def stream(self, method, url, headers=None, timeout=None, json=None):
            seen_calls.append({"method": method, "url": url, "headers": dict(headers or {}), "json": json})
            if len(seen_calls) == 1:
                return _FakeResp(302, {"Location": "https://other.example/next"})
            return _FakeResp(200, {}, b"done")

    monkeypatch.setattr(core_http, "get_pooled_client", lambda allow_private=False: _FakeClient())
    resp = core_http._stream_request(
        "GET",
        "https://first.example/start",
        headers={
            "Authorization": "Bearer secret",
            "Cookie": "sid=abc",
            "X-Api-Key": "topsecret",
            "Accept": "application/json",
        },
        timeout=5.0,
        max_bytes=1024,
        allow_private=False,
    )
    assert resp.status_code == 200
    assert len(seen_calls) == 2
    assert "Authorization" not in seen_calls[1]["headers"]
    assert "Cookie" not in seen_calls[1]["headers"]
    assert "X-Api-Key" not in seen_calls[1]["headers"]
    assert seen_calls[1]["headers"].get("Accept") == "application/json"

    class _Fake307Client:
        def stream(self, method, url, headers=None, timeout=None, json=None):
            return _FakeResp(307, {"Location": "https://evil.example/steal"})

    monkeypatch.setattr(core_http, "get_pooled_client", lambda allow_private=False: _Fake307Client())
    with pytest.raises(core_http._SsrfBlockedError):
        core_http._stream_request(
            "POST",
            "https://api.example/submit",
            headers={"Accept": "application/json"},
            timeout=5.0,
            max_bytes=1024,
            allow_private=False,
            json_body={"token": "sensitive"},
        )


# ---------------------------------------------------------------------------
# vendor-docs Source Pack
# ---------------------------------------------------------------------------


def test_vendor_docs_opt_in_pack_lifecycle(monkeypatch, capsys):
    assert registry.get_spec("docs") is None
    avail = {r["name"]: r for r in registry.available_optional_plugins()}
    assert "docs" in avail and avail["docs"]["pack"] == "vendor-docs" and avail["docs"]["enabled"] is False

    monkeypatch.setenv("PROVISO_ENABLED_PACKS", "vendor-docs")
    registry.load_plugins(force=True)
    try:
        docs_spec = registry.get_spec("docs")
        assert docs_spec is not None and docs_spec.pack == "vendor-docs"
        opts = docs_spec.resolved_options()
        assert "site" in opts and "fetch_top" in opts

        buf = io.StringIO()
        with contextlib.suppress(SystemExit), contextlib.redirect_stdout(buf):
            main(["docs", "--help"])
        help_txt = buf.getvalue()
        assert "--site" in help_txt and "--fetch-top" in help_txt and "--limit" in help_txt
        assert "--where" not in help_txt
    finally:
        monkeypatch.delenv("PROVISO_ENABLED_PACKS", raising=False)
        registry.load_plugins(force=True)
    assert registry.get_spec("docs") is None


# ---------------------------------------------------------------------------
# Sanctions FTS5 Short Tokens, Fuzzy Zero-False-Negative, Rollback, & Cached Probes
# ---------------------------------------------------------------------------


def test_sanctions_fts5_zero_false_negative_rollback_and_cached_probes(tmp_path):
    st, lim = _kit(tmp_path, "sanc.db")
    cdir = tmp_path / "sanctions_bulk"
    try:
        conn = sanctions.conn_for(cdir)
        try:
            entities = [
                {
                    "list_name": "ofac",
                    "entity_id": "10",
                    "primary_name": "AL QA",
                    "entity_type": "Organization",
                    "programme": "SDGT",
                    "birth_year": "",
                    "country": "",
                    "pub_url": "https://sanctionssearch.ofac.treas.gov/",
                    "remarks": "",
                },
                {
                    "list_name": "ofac",
                    "entity_id": "20",
                    "primary_name": "ACME HOLDINGS GROUP",
                    "entity_type": "Entity",
                    "programme": "CYBER2",
                    "birth_year": "",
                    "country": "",
                    "pub_url": "https://sanctionssearch.ofac.treas.gov/",
                    "remarks": "",
                },
            ]
            aliases = [
                {"list_name": "ofac", "entity_id": "10", "alias_name": "AL QA", "norm_name": "al qa", "is_primary": 1},
                {
                    "list_name": "ofac",
                    "entity_id": "20",
                    "alias_name": "ACME HOLDINGS GROUP",
                    "norm_name": "acme holdings",
                    "is_primary": 1,
                },
            ]
            sanctions.index_sanctions_data(conn, "ofac", entities, aliases)
            # Atomic rollback on bad write preserves existing data
            with pytest.raises((KeyError, TypeError, sqlite3.Error)):
                sanctions.index_sanctions_data(conn, "ofac", [{"list_name": "ofac"}], [])
            cnt = conn.execute("SELECT count(*) FROM sanctions_entities WHERE list_name='ofac'").fetchone()[0]
            assert cnt == 2
        finally:
            conn.close()

        # Short-token exact match (< 3-char tokens) must bypass FTS5 trigrams and hit cleanly
        h_short = sanctions.search("Al Qa", lists=("ofac",), exact_only=True, store=st, limiter=lim, cache_dir=cdir)
        assert isinstance(h_short, Hit) and h_short.results[0].meta["entity_id"] == "10"

        # Fuzzy permissive threshold must never miss via FTS5 truncation
        h_fuzzy = sanctions.search(
            "akme holdng", lists=("ofac",), exact_only=False, threshold=0.65, store=st, limiter=lim, cache_dir=cdir
        )
        assert isinstance(h_fuzzy, Hit) and h_fuzzy.results[0].meta["entity_id"] == "20"

        # Cached Hit replay preserves probes
        h_cached = sanctions.search("Al Qa", lists=("ofac",), exact_only=True, store=st, limiter=lim, cache_dir=cdir)
        assert isinstance(h_cached, Hit) and h_cached.coverage.cache_hits == 1
        assert h_cached.probes and h_cached.probes[0].source == "sanctions:ofac"
    finally:
        st.close()


# ---------------------------------------------------------------------------
# ICIJ BadZipFile & Atomic Rollback + Bulk .part Cleanup & Cached Probes
# ---------------------------------------------------------------------------


def test_icij_unrecognized_zip_rolls_back_and_bad_zip_is_blocker(tmp_path, monkeypatch):
    db_dir = tmp_path / "icij_dir"
    conn = icij.open_index_db(db_dir, icij.SCHEMA)
    try:
        icij.index_icij_data(
            conn,
            [
                {
                    "node_id": "101",
                    "node_type": "entity",
                    "name": "Existing Corp",
                    "name_norm": "existing corp",
                    "jurisdiction": "BVI",
                    "country_codes": "VGB",
                    "source_dataset": "Panama Papers",
                    "incorporation_date": "",
                    "status": "",
                }
            ],
            [],
        )
        bad_schema_zip = tmp_path / "unrecognized.zip"
        with zipfile.ZipFile(bad_schema_zip, "w") as zf:
            zf.writestr("weird.csv", "foo,bar\n1,2\n")
        with pytest.raises(ValueError):
            icij.index_icij_zip_file(conn, bad_schema_zip)
        # Transaction rolled back; existing row intact
        row = conn.execute("SELECT name FROM icij_nodes WHERE node_id='101'").fetchone()
        assert row == ("Existing Corp",)
    finally:
        conn.close()

    corrupt_zip = tmp_path / "corrupt.zip"
    corrupt_zip.write_bytes(b"not a zip at all")
    monkeypatch.setattr(icij, "download_bulk_file", lambda *a, **k: (corrupt_zip, None))
    st, lim = _kit(tmp_path, "icij_store.db")
    try:
        out = icij.search("Acme", store=st, limiter=lim, cache_dir=tmp_path / "icij_corrupt", refresh=True)
        assert isinstance(out, AccessBlocker)
        assert out.mechanism is Blocker.SERVER_ERROR
    finally:
        st.close()


def test_bulk_part_cleanup_and_cached_hit_probes(tmp_path, monkeypatch):
    class _BrokenStreamResp:
        status_code = 200
        headers = {"Content-Length": "100"}

        def iter_bytes(self):
            yield b"partial"
            raise httpx.ReadError("connection reset")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(httpx, "stream", lambda *a, **k: _BrokenStreamResp())
    dest = tmp_path / "dl" / "feed.csv"
    dl_path, dl_err = core_bulk.download_bulk_file("https://93.184.216.34/feed.csv", dest, source="fara", query="Acme", force=True)
    assert dl_path is None and isinstance(dl_err, AccessBlocker)
    assert not dest.exists()
    assert not dest.with_suffix(".csv.part").exists()

    st, lim = _kit(tmp_path, "probes_cache.db")
    try:
        from proviso.core.store import cache_key as _cache_key
        res = [Result(url="https://efile.fara.gov/1", title="Acme Principal", snippet="El Salvador", source="fara")]
        h1 = core_bulk.finalize_bulk_query(
            "Acme",
            source="fara",
            endpoint="https://efile.fara.gov/",
            searched="FARA for Acme",
            results=res,
            probe_params={"q": "Acme"},
            corpus="FARA SQLite index",
            not_searched=["state lobbying"],
            caveats=["indexed locally"],
            store=st,
            use_cache=True,
            exact_match_supported=False,
        )
        assert isinstance(h1, Hit) and h1.probes
        entry = st.get_entry(_cache_key("fara", "Acme"), with_meta=True)
        assert entry is not None and entry[2]["probes"]

        # SearXNG cached Hit preserves probes
        monkeypatch.setattr(
            searxng,
            "fetch",
            lambda *a, **k: (
                json.dumps({"results": [{"url": "https://example.org/a", "title": "A", "content": "hi", "engines": ["bing"]}]}),
                None,
            ),
        )
        sh1 = searxng.search("acme", base="https://searx.example.org", store=st, limiter=lim, use_cache=True)
        sh2 = searxng.search("acme", base="https://searx.example.org", store=st, limiter=lim, use_cache=True)
        assert isinstance(sh1, Hit) and sh1.probes
        assert isinstance(sh2, Hit) and sh2.coverage.cache_hits == 1 and sh2.probes

        # FEC between cached Hit preserves probes
        fec_dir = tmp_path / "fec_bulk"
        fconn = fec.conn_for(fec_dir)
        try:
            fec._index_rows(
                fconn,
                "pas2",
                2024,
                [{
                    "CMTE_ID": "C00000001",
                    "OTHER_ID": "C00000002",
                    "CAND_ID": "P80000001",
                    "NAME": "Acme PAC",
                    "TRANSACTION_DT": "01102024",
                    "TRANSACTION_AMT": "5000",
                    "TRANSACTION_TP": "24K",
                    "SUB_ID": "1",
                }],
            )
            # A current index time: since #48 a snapshot past FEC's max age is
            # refreshed first and never served from (or written to) the cache.
            fconn.execute("INSERT OR REPLACE INTO fec_indexed_files VALUES ('pas2', 2024, ?, 1)", (time.time(),))
            fconn.execute("INSERT OR REPLACE INTO fec_indexed_files VALUES ('oth', 2024, ?, 0)", (time.time(),))
            fconn.commit()
        finally:
            fconn.close()
        fec.between("C00000001", "C00000002", 2024, 2024, store=st, limiter=lim, cache_dir=fec_dir, use_cache=True)
        fh2 = fec.between("C00000001", "C00000002", 2024, 2024, store=st, limiter=lim, cache_dir=fec_dir, use_cache=True)
        assert isinstance(fh2, Hit) and fh2.coverage.cache_hits == 1 and fh2.probes

        # CourtListener docket cached Hit preserves probes
        docket_body = json.dumps({
            "results": [{
                "docket_id": 123,
                "caseName": "Acme v. State",
                "docketNumber": "1:26-cv-01352",
                "court_id": "dcd",
                "dateFiled": "2026-01-01",
                "recap_documents": [{"entry_number": 1, "date_filed": "2026-01-02", "description": "Complaint", "is_available": True, "filepath_local": "gov.uscourts.dcd.1.pdf"}],
            }]
        })
        monkeypatch.setattr(courtlistener, "fetch", lambda *a, **k: (docket_body, None))
        courtlistener.docket("dcd:1:26-cv-01352", store=st, limiter=lim, use_cache=True)
        ch2 = courtlistener.docket("dcd:1:26-cv-01352", store=st, limiter=lim, use_cache=True)
        assert isinstance(ch2, Hit) and ch2.coverage.cache_hits == 1 and ch2.probes
    finally:
        st.close()


# ---------------------------------------------------------------------------
# USAspending -> core.http + investigate Options & Routing
# ---------------------------------------------------------------------------


def test_usaspending_uses_core_http_and_investigate_routing(tmp_path, monkeypatch):
    seen_post: list[str] = []
    monkeypatch.setattr(
        core_http,
        "post_json",
        lambda url, payload, **kw: seen_post.append(url) or (json.dumps({"results": []}), None),
    )
    data, err = usaspending._post("/search/spending_by_award/", {"filters": {}})
    assert err is None and data == {"results": []} and seen_post

    monkeypatch.setattr(
        core_http,
        "post_json",
        lambda url, payload, **kw: (None, RateLimited(query="", source="usaspending", retry_after_s=42, detail="HTTP 429")),
    )
    data_rl, err_rl = usaspending._post("/search/spending_by_award/", {})
    assert data_rl is None and err_rl == ("rate", "42")

    st, lim = _kit(tmp_path, "inv.db")
    try:
        captured: dict = {}
        monkeypatch.setattr(
            usaspending,
            "search",
            lambda q, **kw: captured.update({"q": q, **kw}) or Hit(query=q, coverage=Coverage(queried=["usaspending"], responsive=["usaspending"]), results=[]),
        )
        investigate.run_single_source("usaspending", "70CDCR20D00000011", store=st, limiter=lim)
        assert captured["award_types"] is None

        bad_grp = investigate.run_single_source("usaspending", "Acme", extra={"group": "not_a_group"}, store=st, limiter=lim)
        assert isinstance(bad_grp, AccessBlocker) and bad_grp.coverage.errored == {"usaspending": "bad-option"}

        bad_san = investigate.run_single_source("sanctions", "Acme", extra={"list_choice": "invalid"}, store=st, limiter=lim)
        assert isinstance(bad_san, AccessBlocker) and bad_san.coverage.errored == {"sanctions": "bad-option"}

        for src_name in ("crossref", "news", "propublica"):
            bad_opt = investigate.run_single_source(src_name, "Acme", extra={"bogus_flag": True}, store=st, limiter=lim)
            assert isinstance(bad_opt, AccessBlocker) and bad_opt.coverage.errored == {src_name: "unknown-options"}

        with registry.include_optional_plugins():
            bad_plug = investigate.run_single_source("montana_cadastral", "Smith", extra={"bogus": "1"}, store=st, limiter=lim)
            assert isinstance(bad_plug, AccessBlocker) and bad_plug.coverage.errored == {"montana_cadastral": "unknown-options"}
    finally:
        st.close()


# ---------------------------------------------------------------------------
# MCP Fixes, rest_manifest, extract, browser, & discovery
# ---------------------------------------------------------------------------


def test_mcp_wait_override_limit_slicing_compact_and_goggle_guard(tmp_path, monkeypatch):
    st, injected_lim = _kit(tmp_path, "mcp.db")
    try:
        injected_lim.wait_max_s = 0.0
        seen: dict = {}

        def _fake_run(source_name, query, *, limit=5, store=None, limiter=None, use_cache=True, extra=None, allow_goggle_files=True):
            seen["limiter_wait"] = limiter.wait_max_s
            seen["allow_goggle_files"] = allow_goggle_files
            return Hit(
                query=query,
                coverage=Coverage(queried=[source_name], responsive=[source_name]),
                results=[
                    Result(url=f"https://ex.gov/{i}", title=f"Row {i}", snippet="s", source=source_name)
                    for i in range(6)
                ],
            )

        monkeypatch.setattr(investigate, "run_single_source", _fake_run)
        res = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "sec", "query": "Acme", "limit": 2, "wait_max_s": 0.25},
            store=st,
            limiter=injected_lim,
        )
        assert res["isError"] is False
        assert seen["limiter_wait"] == 0.25
        assert injected_lim.wait_max_s == 0.0
        assert seen["allow_goggle_files"] is False
        payload = json.loads(res["content"][0]["text"])
        assert len(payload["results"]) == 2
        monkeypatch.undo()

        # Compact report preserves entity_caveat, search_caveats, retry_after_s, and HumanGate fields
        compact = mcp_server._compact_investigation_report({
            "query": "Acme",
            "domain": None,
            "sources_queried": ["nonprofit", "sec", "oscn"],
            "pivots": {},
            "summary": {},
            "outcomes": {
                "nonprofit": {
                    "outcome": "Hit",
                    "coverage": {"summary": "1/1"},
                    "caveats": ["990 name match warning"],
                    "results": [{"title": "Acme", "url": "https://ex.org/1", "snippet": "s", "meta": {"entity_caveat": "Multiple EINs"}}],
                },
                "sec": {"outcome": "RateLimited", "coverage": {}, "source": "sec", "retry_after_s": 42, "detail": "HTTP 429"},
                "oscn": {
                    "outcome": "AwaitingHuman",
                    "coverage": {},
                    "gate_type": "turnstile",
                    "url": "https://oscn.net/gate",
                    "resume_token": "tok_123",
                    "instructions": "solve in gate ui",
                },
            },
            "pivot_outcomes": {},
        })
        rbs = compact["results_by_source"]
        assert rbs["nonprofit"]["search_caveats"] == ["990 name match warning"]
        assert rbs["nonprofit"]["top_results"][0]["entity_caveat"] == "Multiple EINs"
        assert rbs["sec"]["source"] == "sec" and rbs["sec"]["retry_after_s"] == 42
        assert rbs["oscn"]["resume_token"] == "tok_123" and rbs["oscn"]["gate_type"] == "turnstile"

        # MCP list_packs=True surfaces optional_available and include_optional scopes cleanly
        beats_res = json.loads(mcp_server.call_mcp_tool("proviso_sources", {"list_packs": True})["content"][0]["text"])
        vdocs = next(b for b in beats_res if b["pack"] == "vendor-docs")
        assert vdocs["optional_available"] == 1 and "docs" in vdocs["optional_sources"]

        with_opt = json.loads(mcp_server.call_mcp_tool("proviso_sources", {"include_optional": True})["content"][0]["text"])
        assert any(s["name"] == "docs" for s in with_opt)
        assert registry.get_spec("docs") is None

        # Goggle local-file read blocked over MCP
        gfile = tmp_path / "secret.goggle"
        gfile.write_text("$boost=5,site=example.com\n")
        monkeypatch.setenv("BRAVE_API_KEY", "test-key")
        g_res = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "web", "query": "test", "options": {"provider": "brave", "goggles": str(gfile)}},
            store=st,
            limiter=injected_lim,
        )
        g_out = json.loads(g_res["content"][0]["text"])
        assert g_out["outcome"] == "AccessBlocker"
        assert "MCP" in g_out["detail"] or "goggle" in g_out["detail"].lower()

        # Doctor exposes optional_available
        doc_rep = core_doctor.collect_diagnostics(store=st)
        assert len(doc_rep["sources"]["optional_available"]) == 6
    finally:
        st.close()


def test_rest_manifest_truncation_extract_nested_table_browser_dns_and_discover(tmp_path, monkeypatch):
    wide_row = {f"col_{i}": f"v{i}" for i in range(16)}
    parsed = rest_manifest._parse_rest(
        json.dumps({"results": [wide_row], "count": 1}),
        query_url="https://api.example.org/search",
        source_name="wide_rest",
        rows_path="results",
        total_path="count",
        url_field=None,
        item_url_template=None,
        title_fields=None,
        snippet_fields=None,
        store=None,
    )
    assert len(parsed[0].meta["row"]) == 12
    assert parsed[0].meta["row_truncated"] is True
    assert len(parsed[0].meta["field_names"]) == 16

    html_mixed = (
        "<table>"
        "<tr><th>Firm</th><th>Amount</th></tr>"
        "<tr><td>Acme<table><tr><td>inline note</td></tr></table></td><td>$500</td></tr>"
        "</table>"
    )
    tbls = core_extract.tables(html_mixed)
    assert len(tbls) == 1 and tbls[0][0] == ["Firm", "Amount"]

    monkeypatch.setattr(
        core_http,
        "_resolve_public_ips",
        lambda host, port: (_ for _ in ()).throw(core_http._SsrfBlockedError("Blocked private IP 10.0.0.1")),
    )
    assert core_browser._should_abort_browser_request("https://rebind.example/secret") is True

    seen_urls: list[str] = []
    monkeypatch.setattr(
        core_http,
        "fetch",
        lambda url, **kw: seen_urls.append(url) or (
            json.dumps({"name": "Portal", "columns": [{"fieldName": "vendor", "dataTypeName": "text"}]}),
            None,
        ),
    )
    registry.discover_manifest_fields("socrata", domain="https://data.example.gov/", dataset_id="abcd-1234")
    assert seen_urls == ["https://data.example.gov/api/views/abcd-1234.json"]

    pdir = tmp_path / "plugs"
    monkeypatch.setenv("PROVISO_PLUGINS_DIR", str(pdir))
    try:
        rc = main([
            "--json",
            "plugin", "init", "My.Bad Name!",
            "--driver", "rest",
            "--endpoint", "https://api.example.org/items",
        ])
        assert rc == 0
    finally:
        registry.REGISTRY.pop("my_bad_name", None)
        monkeypatch.delenv("PROVISO_PLUGINS_DIR", raising=False)
        registry.load_plugins(force=True)
