"""Regression tests for pre-announcement fresh-install polish fixes."""
from __future__ import annotations

from pathlib import Path
import socket
import time

import httpx
import pytest

from proviso import cli
from proviso.core import bulk, conformance, http as core_http
from proviso.core.limits import Limiter
from proviso.core.registry import SourceSpec
from proviso.core.results import AccessBlocker, Blocker, Coverage, Hit, Probe, Result
from proviso.core.source import RecognizedEmpty, run_source
from proviso.core.store import Store, cache_key


REPO_ROOT = Path(__file__).resolve().parents[1]


# ---- 1. DNS / connection failures -> Blocker.NETWORK (network-unreachable) ---


def test_dns_failure_returns_network_unreachable_not_cached_and_renders_honestly(
    tmp_path: Path, monkeypatch, capsys
):
    """DNS resolution failure must report Blocker.NETWORK (not http-5xx), render as
    host unreachable (not 'Access was blocked'), count toward backoff like TIMEOUT,
    and never be cached."""
    calls = 0

    def _dns_fail(*args, **kwargs):
        nonlocal calls
        calls += 1
        raise httpx.ConnectError("DNS resolution failed for 'example.gov': [Errno 8] nodename nor servname provided")

    monkeypatch.setattr(httpx, "get", _dns_fail)

    with Store(tmp_path / "net_dns.db") as store:
        limiter = Limiter(store)
        out = run_source(
            "report",
            source="federal_register",
            url="https://example.gov/report.pdf",
            searched="example.gov",
            parse=lambda _b: RecognizedEmpty("empty"),
            store=store,
            limiter=limiter,
            use_cache=True,
        )

        assert isinstance(out, AccessBlocker)
        assert out.mechanism is Blocker.NETWORK
        assert out.mechanism.value == "network-unreachable"
        assert out.is_wall is False
        assert out.escalate_to_browser is False
        assert out.coverage.errored == {"federal_register": "network"}

        # Not cached: store has no entry for this key, and a second call hits transport again.
        key = cache_key("federal_register", "report")
        assert store.get_entry(key, with_meta=True) is None

        # CLI rendering distinguishes host unreachable from an access block or 404.
        rc = cli._emit(out, as_json=False)
        rendered = capsys.readouterr().out
        assert rc == cli.EXIT_ACCESS_BLOCKER
        assert "mechanism: network-unreachable" in rendered
        assert "could not be reached" in rendered
        assert "Access was blocked" not in rendered
        assert "does not exist" not in rendered
        assert "ESCALATABLE" not in rendered

        # Backoff mirrors TIMEOUT: two consecutive network failures trigger escalating backoff.
        out2 = run_source(
            "report",
            source="federal_register",
            url="https://example.gov/report.pdf",
            searched="example.gov",
            parse=lambda _b: RecognizedEmpty("empty"),
            store=store,
            limiter=limiter,
            use_cache=True,
        )
        assert isinstance(out2, AccessBlocker)
        assert out2.mechanism is Blocker.NETWORK
        assert calls == 2
        remaining, streak, reason = limiter.backoff_remaining("federal_register")
        assert streak == 2
        assert remaining > 0
        assert reason == "network-unreachable"

    # End-to-end `proviso extract` CLI path with a DNS ConnectError
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "extract_dns.db"))
    rc_ext = cli.main(["extract", "https://example.gov/report.pdf", "--ids"])
    ext_out = capsys.readouterr().out
    assert rc_ext == cli.EXIT_ACCESS_BLOCKER
    assert "mechanism: network-unreachable" in ext_out
    assert "could not be reached" in ext_out
    assert "Access was blocked" not in ext_out


@pytest.mark.parametrize(
    "exc",
    [
        httpx.ConnectError("DNS resolution failed for 'nope.invalid': gaierror"),
        httpx.ConnectError("[Errno 61] Connection refused"),
        httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate"),
        httpx.ReadError("[Errno 54] Connection reset by peer"),
        httpx.WriteError("[Errno 32] Broken pipe"),
    ],
)
def test_connection_level_errors_map_to_network_across_fetch_post_and_bulk(
    tmp_path: Path, monkeypatch, exc
):
    """DNS, connection refused/reset, and TLS failures map to Blocker.NETWORK across
    fetch, post_json, and download_bulk_file, while timeouts stay Blocker.TIMEOUT."""
    monkeypatch.setattr(httpx, "get", lambda *a, **k: (_ for _ in ()).throw(exc))
    monkeypatch.setattr(httpx, "post", lambda *a, **k: (_ for _ in ()).throw(exc))
    monkeypatch.setattr(httpx, "stream", lambda *a, **k: (_ for _ in ()).throw(exc))

    b_get, o_get = core_http.fetch("https://example.com/a", source="docs", query="q")
    b_post, o_post = core_http.post_json("https://example.com/b", {"q": 1}, source="usaspending", query="q")
    p_blk, o_blk = bulk.download_bulk_file(
        "https://example.com/c.zip", tmp_path / "c.zip", source="fara", query="q"
    )

    for payload, out, src in (
        (b_get, o_get, "docs"),
        (b_post, o_post, "usaspending"),
        (p_blk, o_blk, "fara"),
    ):
        assert payload is None
        assert isinstance(out, AccessBlocker)
        assert out.mechanism is Blocker.NETWORK
        assert out.is_wall is False
        assert out.coverage.errored == {src: "network"}


def test_ssrf_block_is_not_reported_as_network_unreachable(tmp_path: Path, monkeypatch):
    """_SsrfBlockedError subclasses httpx.ConnectError; SSRF refusals must keep
    Blocker.FORBIDDEN and never be downgraded to network-unreachable."""
    # 1. Pre-flight private/loopback URL refusal
    body_priv, out_priv = core_http.fetch("http://127.0.0.1/admin", source="docs", query="q")
    assert body_priv is None
    assert isinstance(out_priv, AccessBlocker)
    assert out_priv.mechanism is Blocker.FORBIDDEN
    assert out_priv.mechanism is not Blocker.NETWORK
    assert out_priv.is_wall is True

    # 2. Connect-time _SsrfBlockedError (e.g. DNS rebinding to loopback) across fetch/post/bulk
    def _raise_ssrf(*args, **kwargs):
        raise core_http._SsrfBlockedError("Blocked non-public resolved IP 127.0.0.1 for 'rebind.example'")

    monkeypatch.setattr(httpx, "get", _raise_ssrf)
    monkeypatch.setattr(httpx, "post", _raise_ssrf)
    monkeypatch.setattr(httpx, "stream", _raise_ssrf)

    _, f_out = core_http.fetch("https://rebind.example/doc", source="docs", query="q")
    _, p_out = core_http.post_json("https://rebind.example/api", {"q": 1}, source="usaspending", query="q")
    _, b_out = bulk.download_bulk_file(
        "https://rebind.example/feed.zip", tmp_path / "feed.zip", source="fara", query="q"
    )

    for out in (f_out, p_out, b_out):
        assert isinstance(out, AccessBlocker)
        assert out.mechanism is Blocker.FORBIDDEN
        assert out.mechanism is not Blocker.NETWORK
        assert out.is_wall is True

    # 3. Direct DNS resolution returning loopback raises _SsrfBlockedError, not plain ConnectError
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))],
    )
    with pytest.raises(core_http._SsrfBlockedError):
        core_http._resolve_public_ips("rebind.example", 443)


# ---- 2. Live canary scoring treats NETWORK as transient ----------------------


def test_score_live_outcome_counts_network_blocker_as_transient():
    spec = SourceSpec(
        name="dummy_canary",
        policy_name="dummy_canary",
        summary="Dummy offline canary source",
        corpus="Dummy corpus",
        not_searched=("nothing else",),
        counts=True,
        exact_match_supported=True,
    )
    blk = AccessBlocker(
        query="known-positive",
        coverage=Coverage(queried=["dummy_canary"], errored={"dummy_canary": "network"}),
        mechanism=Blocker.NETWORK,
        url="https://example.com/api",
        detail="DNS resolution failed",
    )
    ok, kind, label = conformance._score_live_outcome(spec, blk)
    assert ok is False
    assert kind == "transient"
    assert label == "AccessBlocker (network-unreachable)"


# ---- 3. Web scope line omits pageno and default categories -------------------


def test_web_scope_line_omits_pageno_and_default_categories(capsys):
    hit = Hit(
        query="detention contract",
        coverage=Coverage(queried=["web"], responsive=["web"]),
        results=[Result(url="https://example.org/a", title="A", source="web", engines=["brave"])],
        probes=[
            Probe(
                source="web",
                query="detention contract",
                params={
                    "provider": "brave",
                    "categories": "general",
                    "pageno": 1,
                    "limit": 25,
                    "freshness": "",
                    "goggles": [],
                },
                result_count=1,
                exact_match_supported=False,
                at=time.time(),
            )
        ],
    )
    cli._emit(hit, as_json=False)
    out = capsys.readouterr().out
    scope_lines = [ln for ln in out.splitlines() if ln.startswith("scope:")]
    assert scope_lines == ["scope:    provider=brave"]
    assert "pageno" not in out
    assert "categories" not in out


# ---- 4. next: line omits pointless --offset 0 --------------------------------


def test_next_line_omits_offset_zero_and_keeps_hints(capsys):
    # Cursor with offset 0 -> only --cursor '<c>' and (next page)
    hit_next_page = Hit(
        query='"GEO Group"',
        coverage=Coverage(queried=["courtlistener"], responsive=["courtlistener"]),
        results=[
            Result(
                url="https://www.courtlistener.com/docket/1/",
                title="Case 1",
                source="courtlistener",
                meta={"next_cursor": "CUR123", "next_offset": 0},
            )
        ],
    )
    cli._emit(hit_next_page, as_json=False)
    out1 = capsys.readouterr().out
    assert "next:     --cursor 'CUR123'   (next page)" in out1
    assert "--offset 0" not in out1

    # Offset > 0 with empty cursor -> only --offset N and (more results on this page)
    hit_same_page = Hit(
        query='"GEO Group"',
        coverage=Coverage(queried=["courtlistener"], responsive=["courtlistener"]),
        results=[
            Result(
                url="https://www.courtlistener.com/docket/1/",
                title="Case 1",
                source="courtlistener",
                meta={"next_cursor": "", "next_offset": 5},
            )
        ],
    )
    cli._emit(hit_same_page, as_json=False)
    out2 = capsys.readouterr().out
    assert "next:     --offset 5   (more results on this page)" in out2
    assert "--cursor" not in out2


# ---- 5. README extract example uses a resolvable PDF URL ---------------------


def test_readme_extract_lines_do_not_use_example_gov_and_skills_stay_identical():
    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    extract_lines = [
        ln.strip() for ln in readme_text.splitlines() if ln.strip().startswith("proviso extract")
    ]
    assert extract_lines, "expected at least one `proviso extract` line in README.md"
    for line in extract_lines:
        assert "example.gov" not in line
    assert any(
        "https://www.oig.dhs.gov/sites/default/files/assets/2018-10/OIG-18-86-Sep18.pdf" in line
        for line in extract_lines
    )

    skill_a = (REPO_ROOT / "skills" / "proviso-usage" / "SKILL.md").read_bytes()
    skill_b = (REPO_ROOT / "proviso" / "_skills" / "proviso-usage" / "SKILL.md").read_bytes()
    assert skill_a == skill_b
