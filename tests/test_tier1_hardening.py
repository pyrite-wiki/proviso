"""Phase 3 (Tier 1 Hardening) regression tests."""
from __future__ import annotations

import json
from pathlib import Path
import socket
import zipfile

import httpx
import pytest

from proviso import cli
from proviso.core import browser as core_browser, bulk as core_bulk, http as core_http
from proviso.core.bulk import open_index_db
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Blocker, Hit
from proviso.core.store import Store


def test_is_blocked_private_url_blocks_cgnat_multicast_and_v4mapped_v6():
    for bad in (
        "http://100.64.0.1/internal",
        "http://100.127.255.254/",
        "http://224.0.0.1/",
        "http://[::ffff:127.0.0.1]/admin",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "file:///etc/passwd",
        "gopher://example.com:70/",
    ):
        blocked, reason = core_http.is_blocked_private_url(bad)
        assert blocked is True, f"Expected {bad!r} to be blocked (got reason={reason!r})"

    ok_blocked, _ = core_http.is_blocked_private_url("https://api.usaspending.gov/api/v2/")
    assert ok_blocked is False


def test_connect_time_dns_rebinding_ssrf_guard(monkeypatch):
    backend = core_http._SsrfSafeNetworkBackend()

    # Rebound to metadata link-local IP at connect_tcp time
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))
        ],
    )
    with pytest.raises(core_http._SsrfBlockedError, match="169.254.169.254"):
        backend.connect_tcp("rebind.example.com", 80)

    # Also catch mixed answer where any resolved IP is non-global (e.g. CGNAT)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.1.5", port)),
        ],
    )
    with pytest.raises(core_http._SsrfBlockedError, match="100.64.1.5"):
        backend.connect_tcp("dual.example.com", 443)

    # Valid public IP is pinned cleanly when passing through to SyncBackend.connect_tcp
    pinned: list[tuple[str, int]] = []
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )
    monkeypatch.setattr(
        core_http.httpcore.SyncBackend,
        "connect_tcp",
        lambda self, host, port, **kw: pinned.append((host, port)) or "fake-stream",
    )
    assert backend.connect_tcp("example.com", 443) == "fake-stream"
    assert pinned == [("93.184.216.34", 443)]


def test_pooled_streaming_fetch_aborts_oversized_response_early(monkeypatch):
    yielded = {"chunks": 0}

    class _OversizedStream(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(100):
                yielded["chunks"] += 1
                yield b"A" * 4096

    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, stream=_OversizedStream(), request=req)
    )
    client = httpx.Client(transport=transport, follow_redirects=False)
    monkeypatch.setattr(core_http, "get_pooled_client", lambda *, allow_private=False: client)

    try:
        body, err = core_http.fetch(
            "https://example.org/huge.html",
            source="web",
            query="huge",
            max_bytes=10_000,
        )
        assert body is None
        assert isinstance(err, AccessBlocker)
        assert err.mechanism is Blocker.SERVER_ERROR
        assert "exceeds" in err.detail
        # Stopped as soon as threshold crossed (~3 chunks), never consumed all 100 chunks
        assert yielded["chunks"] < 10
    finally:
        client.close()


def test_browser_route_guard_blocks_private_and_file_requests():
    assert core_browser._should_abort_browser_request("http://127.0.0.1:8080/") is True
    assert core_browser._should_abort_browser_request("http://169.254.169.254/latest/") is True
    assert core_browser._should_abort_browser_request("http://100.64.0.1/status") is True
    assert core_browser._should_abort_browser_request("file:///etc/passwd") is True
    assert core_browser._should_abort_browser_request("https://www.courtlistener.com/api/") is False
    assert core_browser._should_abort_browser_request("about:blank") is False
    assert core_browser._should_abort_browser_request("data:text/plain,ok") is False


def test_fec_streaming_zip_index_is_idempotent(tmp_path):
    from proviso.sources import fec

    zpath = tmp_path / "cm24.zip"
    row_line = "|".join([
        "C00999001", "ACME TEST PAC", "TREASURER", "123 ST", "", "WASHINGTON", "DC", "20001",
        "U", "Q", "UNK", "Q", "", "N", "H0DC00001",
    ])
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("cm.txt", row_line + "\n")

    conn = open_index_db(tmp_path / "fec.db", fec.SCHEMA)
    try:
        n1 = fec.index_zip_stream(conn, "cm", 2024, zpath, batch_size=1)
        assert n1 == 1
        # Re-indexing same cycle clears & replaces atomically without duplicating rows
        n2 = fec.index_zip_stream(conn, "cm", 2024, zpath, batch_size=1)
        assert n2 == 1
        rows = conn.execute("SELECT cmte_id, cmte_nm FROM fec_committees WHERE cycle=2024").fetchall()
        assert rows == [("C00999001", "ACME TEST PAC")]
    finally:
        conn.close()


def test_sanctions_fts5_trigram_prefilter_and_fallback(tmp_path):
    from proviso.sources import sanctions

    cdir = tmp_path / "sanctions_cache"
    with Store(tmp_path / "st.db") as st:
        lim = Limiter(st)
        conn = sanctions.conn_for(cdir)
        try:
            entities = [
                {
                    "list_name": "ofac",
                    "entity_id": "1001",
                    "primary_name": "INTELLEXA S.A.",
                    "entity_type": "Entity",
                    "programme": "CYBER2",
                    "birth_year": "",
                    "country": "GR",
                    "pub_url": "https://sanctionssearch.ofac.treas.gov/",
                    "remarks": "",
                },
                {
                    "list_name": "ofac",
                    "entity_id": "1002",
                    "primary_name": "JOHN SMITH",
                    "entity_type": "Individual",
                    "programme": "SDGT",
                    "birth_year": "1970",
                    "country": "",
                    "pub_url": "https://sanctionssearch.ofac.treas.gov/",
                    "remarks": "",
                },
            ]
            aliases = [
                {"list_name": "ofac", "entity_id": "1001", "alias_name": "INTELLEXA S.A.", "norm_name": "intellexa", "is_primary": 1},
                {"list_name": "ofac", "entity_id": "1002", "alias_name": "JOHN SMITH", "norm_name": "john smith", "is_primary": 1},
            ]
            sanctions.index_sanctions_data(conn, "ofac", entities, aliases)
            has_fts = conn.execute(
                "SELECT count(*) FROM sanctions_aliases_fts"
            ).fetchone()[0]
            assert has_fts == 2

            cands = sanctions._fts_prefilter_aliases(conn, ["ofac"], "intellexa", exact_only=False)
            assert cands is not None and len(cands) == 1
        finally:
            conn.close()

        # Fuzzy match >= 6 chars hits via FTS5 trigram pre-filter
        hit1 = sanctions.search("intellexa", lists=("ofac",), store=st, limiter=lim, cache_dir=cdir, use_cache=False)
        assert isinstance(hit1, Hit)
        assert hit1.results[0].meta["entity_id"] == "1001"

        # Drop FTS5 table to verify graceful fallback still finds the exact same match
        conn = sanctions.conn_for(cdir)
        try:
            conn.execute("DROP TABLE sanctions_aliases_fts")
            conn.commit()
        finally:
            conn.close()
        hit2 = sanctions.search("intellexa", lists=("ofac",), store=st, limiter=lim, cache_dir=cdir, use_cache=False)
        assert isinstance(hit2, Hit)
        assert hit2.results[0].meta["entity_id"] == "1001"


def test_py_typed_exists_and_auto_derived_value_flags(capsys):
    assert (Path(__file__).resolve().parent.parent / "proviso" / "py.typed").is_file()
    # Trailing global --json after multi-word options must still hoist cleanly
    rc = cli.main(["sources", "--pack", "courts-legal", "--json"])
    assert rc == 0
    rows = json.loads(capsys.readouterr().out)
    assert any(r["name"] == "courtlistener" for r in rows)
