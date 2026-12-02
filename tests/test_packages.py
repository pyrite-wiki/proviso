"""Tests for `packages` (#37): PyPI, npm, and crates.io slopsquatting guard."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest

from proviso import mcp_server
from proviso.cli import EXIT_ACCESS_BLOCKER, EXIT_HIT, EXIT_VERIFIED_ABSENCE, main
from proviso.core import conformance, limits, registry
from proviso.core.http import use_transport
from proviso.core.results import AccessBlocker, Blocker, Coverage, Hit, VerifiedAbsence
from proviso.core.store import Store
from proviso.sources import packages


class _PkgTransport:
    def __init__(self, routes: dict[str, tuple[str | None, AccessBlocker | None]] | None = None, handler=None):
        self.routes = routes or {}
        self.handler = handler
        self.seen_urls: list[str] = []
        self.seen_headers: list[dict] = []

    def get(self, url: str, *, source: str, query: str = "", headers: dict | None = None, **kw):
        self.seen_urls.append(url)
        self.seen_headers.append(dict(headers or {}))
        if self.handler is not None:
            return self.handler(url, headers=headers or {}, query=query)
        if url in self.routes:
            return self.routes[url]
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "404"}),
            mechanism=Blocker.NOT_FOUND,
            url=url,
            detail="HTTP 404 Not Found",
        )

    def post_json(self, url: str, payload: dict, **kw):
        return "{}", None

    def download_file(self, url: str, dest: Path, **kw):
        return dest, None


def test_pypi_pep503_normalization_and_slopsquatting_under_30d(tmp_path):
    """PEP 503 normalizes underscores/dots/case, populates ASKED, and flags packages <30 days old."""
    recent = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat().replace("+00:00", "Z")
    payload = json.dumps({
        "info": {
            "name": "Foo.Bar_Baz",
            "version": "0.0.1",
            "summary": "Suspicious freshly published package",
            "yanked": False,
        },
        "ownership": {"roles": [{"role": "Owner", "user": "anon99"}]},
        "releases": {"0.0.1": [{"upload_time_iso_8601": recent}]},
    })
    tr = _PkgTransport({"https://pypi.org/pypi/foo-bar-baz/json": (payload, None)})
    with Store(tmp_path / "pkg.db") as st, use_transport(tr):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        out = packages.search("Foo_Bar..Baz", registry="pypi", store=st, limiter=lim, use_cache=False)

    assert isinstance(out, Hit)
    assert out.probes[0].exact_match_supported is True
    assert out.probes[0].query == "foo-bar-baz"
    meta = out.results[0].meta
    assert meta["normalized_name"] == "foo-bar-baz"
    assert meta["release_count"] == 1
    assert meta["maintainer_count"] == 1
    assert meta["slopsquat_risk"] == "new_package_under_30d"
    assert "Slopsquatting warning" in meta["entity_caveat"]
    assert "User-Agent" in tr.seen_headers[0]
    assert "mailto:" in tr.seen_headers[0]["User-Agent"]


def test_npm_scoped_url_encoding_corgi_fallback_and_tombstone(tmp_path):
    """Scoped @scope/pkg encodes `/` as `%2F`, retries oversized packuments with corgi Accept, and catches tombstones."""
    calls: list[tuple[str, str]] = []

    def _npm_handler(url: str, *, headers: dict, query: str):
        accept = headers.get("Accept", "")
        calls.append((url, accept))
        if "tombstone" in url:
            return json.dumps({
                "_id": "tombstone-pkg",
                "name": "tombstone-pkg",
                "time": {"unpublished": {"name": "gone", "time": "2026-01-01T00:00:00Z"}},
            }), None
        if "vnd.npm.install-v1+json" not in accept:
            return None, AccessBlocker(
                query=query,
                mechanism=Blocker.SERVER_ERROR,
                url=url,
                detail="Response Content-Length (70000000 bytes) exceeds 50 MB safety cap",
            )
        return json.dumps({
            "name": "@types/node",
            "dist-tags": {"latest": "22.10.0"},
            "versions": {"22.9.0": {}, "22.10.0": {}},
        }), None

    tr = _PkgTransport(handler=_npm_handler)
    with Store(tmp_path / "npm.db") as st, use_transport(tr):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        out = packages.search("@types/node", store=st, limiter=lim, use_cache=False)
        assert isinstance(out, Hit)
        assert calls[0][0] == "https://registry.npmjs.org/@types%2Fnode"
        assert "vnd.npm.install-v1+json" in calls[1][1]
        assert out.results[0].meta["abbreviated_packument"] is True
        assert out.results[0].meta["release_count"] == 2

        tomb = packages.search("tombstone-pkg", registry="npm", store=st, limiter=lim, use_cache=False)
        assert isinstance(tomb, VerifiedAbsence)


def test_crates_canonical_and_403_must_stay_access_blocker(tmp_path):
    """crates.io 403 (bad/missing UA) MUST return AccessBlocker, never VerifiedAbsence, while 404 is bounded VerifiedAbsence."""
    crates_hit = json.dumps({
        "crate": {
            "id": "serde",
            "name": "serde",
            "created_at": "2014-11-01T00:00:00Z",
            "newest_version": "1.0.215",
            "num_versions": 316,
            "downloads": 500000000,
            "description": "A generic serialization/deserialization framework",
        },
        "versions": [
            {"num": "1.0.215", "published_by": {"login": "dtolnay"}},
            {"num": "1.0.214", "published_by": {"login": "dtolnay"}},
        ],
    })
    tr_ok = _PkgTransport({"https://crates.io/api/v1/crates/serde-json": (crates_hit, None)})
    with Store(tmp_path / "cr1.db") as st, use_transport(tr_ok):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        hit = packages.search("crates:serde-json", store=st, limiter=lim, use_cache=False)
        assert isinstance(hit, Hit)
        assert hit.results[0].meta["crates_canonical"] == "serde_json"
        assert hit.results[0].meta["maintainer_count"] == 1

        miss = packages.search("totally-missing-crate", registry="crates", store=st, limiter=lim, use_cache=False)
        assert isinstance(miss, VerifiedAbsence)
        assert any("deleted" in ns or "Private" in ns for ns in miss.not_searched)
        assert any("slopsquatting" in c.lower() for c in miss.caveats)

    def _crates_403(url: str, **kw):
        return None, AccessBlocker(
            query="serde",
            mechanism=Blocker.FORBIDDEN,
            url=url,
            detail="HTTP 403 Forbidden: identifying User-Agent required",
        )

    with Store(tmp_path / "cr403.db") as st2, use_transport(_PkgTransport(handler=_crates_403)):
        lim2 = limits.Limiter(st2)
        lim2.wait_for_spacing = False
        blk = packages.search("serde", registry="crates", store=st2, limiter=lim2, use_cache=False)
    assert isinstance(blk, AccessBlocker)
    assert blk.mechanism == Blocker.FORBIDDEN


def test_packages_all_registries_cli_mcp_and_conformance(tmp_path, monkeypatch, capsys):
    """Multi-registry sweep aggregates Hits/404s cleanly and CLI/MCP/conformance wiring stay consistent."""
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "cli.db"))

    pypi_hit = json.dumps({
        "info": {"name": "requests", "version": "2.32.3", "summary": "HTTP for Humans"},
        "releases": {"2.32.3": [{"upload_time_iso_8601": "2011-02-14T00:00:00Z"}]},
    })
    tr = _PkgTransport({"https://pypi.org/pypi/requests/json": (pypi_hit, None)})

    with use_transport(tr):
        # Found on PyPI, 404 on npm & crates -> Hit noting Not found (404) on npm, crates
        rc_hit = main(["--json", "packages", "requests", "--registry", "all"])
        assert rc_hit == EXIT_HIT
        hdata = json.loads(capsys.readouterr().out)
        assert hdata["outcome"] == "Hit"
        assert "npm, crates" in hdata["results"][0]["meta"]["entity_caveat"]

        # 404 across all 3 -> clean VerifiedAbsence
        rc_miss = main(["--json", "packages", "nonexistent-slop-name-xyz", "--registry", "all"])
        assert rc_miss == EXIT_VERIFIED_ABSENCE
        mdata = json.loads(capsys.readouterr().out)
        assert mdata["outcome"] == "VerifiedAbsence"
        assert len(mdata["probes"]) == 3

        # Malformed PyPI name fails closed as AccessBlocker
        rc_bad = main(["--json", "packages", "not valid package name!", "--registry", "pypi"])
        assert rc_bad == EXIT_ACCESS_BLOCKER
        capsys.readouterr()

        # MCP parity + ecosystem alias
        with Store(tmp_path / "mcp.db") as mst:
            mlim = limits.Limiter(mst)
            mlim.wait_for_spacing = False
            res = mcp_server.call_mcp_tool(
                "proviso_search",
                {"source": "packages", "query": "requests", "use_cache": False, "options": {"ecosystem": "pypi"}},
                store=mst,
                limiter=mlim,
            )
            assert res["isError"] is False
            m_out = json.loads(res["content"][0]["text"])
            assert m_out["outcome"] == "Hit"
            assert m_out["results"][0]["meta"]["registry"] == "pypi"

    assert "packages" in {s.name for s in registry.all_specs()}
    chk = conformance.check_source("packages")
    assert chk["passed"] is True, chk["errors"]


@pytest.mark.real_spacing
def test_packages_registry_all_real_spacing_no_self_throttle(tmp_path):
    """Multi-registry sweep across PyPI/npm/crates uses per-host spacing without self-throttling on `packages`."""
    pypi_hit = json.dumps({
        "info": {"name": "requests", "version": "2.32.3", "summary": "HTTP for Humans"},
        "releases": {"2.32.3": [{"upload_time_iso_8601": "2011-02-14T00:00:00Z"}]},
    })
    npm_hit = json.dumps({
        "name": "requests",
        "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": {}},
        "time": {"created": "2015-01-01T00:00:00Z"},
    })
    crates_hit = json.dumps({
        "crate": {"id": "requests", "name": "requests", "newest_version": "0.1.0", "created_at": "2020-01-01T00:00:00Z", "num_versions": 1},
        "versions": [],
    })
    tr = _PkgTransport({
        "https://pypi.org/pypi/requests/json": (pypi_hit, None),
        "https://registry.npmjs.org/requests": (npm_hit, None),
        "https://crates.io/api/v1/crates/requests": (crates_hit, None),
    })
    with Store(tmp_path / "real_spacing.db") as st, use_transport(tr):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        out = packages.search("requests", registry="all", store=st, limiter=lim, use_cache=False)

    assert isinstance(out, Hit)
    assert out.coverage.responsive == ["packages:pypi", "packages:npm", "packages:crates"]
    assert out.coverage.rate_limited == []
    assert [r.meta["registry"] for r in out.results] == ["pypi", "npm", "crates"]


def test_packages_scoped_purl_and_local_ratelimit_never_poisons_backoff(tmp_path):
    """Unencoded scoped npm purls resolve properly, and local spacing refusals never trigger primary backoff."""
    npm_scoped = json.dumps({
        "name": "@types/node",
        "dist-tags": {"latest": "22.10.0"},
        "versions": {"22.10.0": {}},
        "time": {"created": "2016-01-01T00:00:00Z"},
    })
    tr = _PkgTransport({"https://registry.npmjs.org/@types%2Fnode": (npm_scoped, None)})
    with Store(tmp_path / "purl_rl.db") as st, use_transport(tr):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False

        h1 = packages.search("pkg:npm/@types/node", store=st, limiter=lim, use_cache=False)
        assert isinstance(h1, Hit)
        assert h1.results[0].meta["package"] == "@types/node"

        h2 = packages.search("pkg:npm/@types/node@22.10.0", store=st, limiter=lim, use_cache=False)
        assert isinstance(h2, Hit)

        from proviso.core.results import RateLimited
        local_rl = RateLimited(query="x", source="packages", retry_after_s=1, detail="packages_pypi: min interval 1.0s")
        lim.note_outcome("packages", local_rl)
        lim.note_outcome("packages", local_rl)
        assert lim.backoff_remaining("packages")[0] == 0.0
