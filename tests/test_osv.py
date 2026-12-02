"""Tests for `osv` (#38): OSV.dev vulnerabilities, `--lockfile` batch scan, FIRST EPSS, and CVE/GHSA pivots."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import time

import pytest

from proviso import mcp_server
from proviso.cli import EXIT_ACCESS_BLOCKER, EXIT_HIT, EXIT_VERIFIED_ABSENCE, main
from proviso.core import conformance, extract, investigate, limits, registry
from proviso.core.http import use_transport
from proviso.core.results import AccessBlocker, Blocker, Coverage, Hit, VerifiedAbsence
from proviso.core.store import Store
from proviso.sources import osv


class _OsvTransport:
    def __init__(self, *, get_handler=None, post_handler=None):
        self.get_handler = get_handler
        self.post_handler = post_handler
        self.gets: list[str] = []
        self.posts: list[tuple[str, dict]] = []

    def get(self, url: str, *, source: str, query: str = "", **kw):
        self.gets.append(url)
        if self.get_handler is not None:
            return self.get_handler(url, query=query)
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "404"}),
            mechanism=Blocker.NOT_FOUND,
            url=url,
            detail="HTTP 404 Not Found",
        )

    def post_json(self, url: str, payload: dict, *, source: str, query: str = "", **kw):
        self.posts.append((url, payload))
        if self.post_handler is not None:
            return self.post_handler(url, payload, query=query)
        return json.dumps({"results": [{}]}), None

    def download_file(self, url: str, dest: Path, **kw):
        return dest, None


def test_osv_coordinate_hit_with_epss_and_empty_epss_is_never_absence(tmp_path):
    """Package version hit enriches with FIRST EPSS score/date, and EPSS total=0 stays a valid Hit (unscored_or_unknown)."""
    epss_mode = {"empty": False}

    def _get(url: str, *, query: str):
        if "api.first.org" in url:
            if epss_mode["empty"]:
                return json.dumps({"status": "OK", "status-code": 200, "total": 0, "data": []}), None
            return json.dumps({
                "status": "OK",
                "status-code": 200,
                "total": 1,
                "data": [{"cve": "CVE-2019-10906", "epss": "0.42150", "percentile": "0.97400", "date": "2026-12-01"}],
            }), None
        return "{}", None

    def _post(url: str, payload: dict, *, query: str):
        if url.endswith("/v1/querybatch"):
            return json.dumps({"results": [{"vulns": [{"id": "GHSA-462w-v97r-4m45", "modified": "2024-09-24T21:03:59Z"}]}]}), None
        return json.dumps({
            "vulns": [{
                "id": "GHSA-462w-v97r-4m45",
                "summary": "Jinja2 sandbox escape via string formatting",
                "aliases": ["CVE-2019-10906"],
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
            }]
        }), None

    tr = _OsvTransport(get_handler=_get, post_handler=_post)
    with Store(tmp_path / "osv1.db") as st, use_transport(tr):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        hit = osv.search("jinja2@2.4.1", ecosystem="PyPI", store=st, limiter=lim, use_cache=False)
        assert isinstance(hit, Hit)
        assert hit.probes[0].exact_match_supported is True
        meta = hit.results[0].meta
        assert meta["id"] == "GHSA-462w-v97r-4m45"
        assert meta["epss"] == {
            "cve": "CVE-2019-10906",
            "score": 0.4215,
            "percentile": 0.974,
            "date": "2026-12-01",
        }
        assert "EPSS=0.42150" in hit.results[0].snippet

        epss_mode["empty"] = True
        hit_unscored = osv.search("pypi:Jinja_2@2.4.1", store=st, limiter=lim, use_cache=False)
        assert isinstance(hit_unscored, Hit)
        assert hit_unscored.results[0].meta["epss"] is None
        assert hit_unscored.results[0].meta["epss_status"] == "unscored_or_unknown"
        assert "unscored" in hit_unscored.results[0].meta["entity_caveat"]


def test_osv_bare_empty_dict_fails_closed_while_querybatch_empty_certifies_absence(tmp_path):
    """Bare `{}` from OSV MUST return AccessBlocker; `{\"results\": [{}]}` returns VerifiedAbsence."""
    tr_bare = _OsvTransport(post_handler=lambda u, p, **kw: ("{}", None))
    with Store(tmp_path / "bare.db") as st, use_transport(tr_bare):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        blk = osv.search("httpx", ecosystem="PyPI", version="999.999.999", store=st, limiter=lim, use_cache=False)
    assert isinstance(blk, AccessBlocker)

    tr_empty = _OsvTransport(post_handler=lambda u, p, **kw: ('{"results": [{}]}', None))
    with Store(tmp_path / "empty.db") as st2, use_transport(tr_empty):
        lim2 = limits.Limiter(st2)
        lim2.wait_for_spacing = False
        miss = osv.search("httpx", ecosystem="PyPI", version="999.999.999", store=st2, limiter=lim2, use_cache=False)
    assert isinstance(miss, VerifiedAbsence)
    assert "Withdrawn advisories" in " ".join(miss.not_searched)


def test_osv_by_id_withdrawn_and_404(tmp_path):
    """GET /v1/vulns/<id> surfaces withdrawn caveats on Hits and maps 404 to bounded VerifiedAbsence."""
    def _get(url: str, *, query: str):
        if "GHSA-jfh8-c2jp-5v3q" in url:
            return json.dumps({
                "id": "GHSA-jfh8-c2jp-5v3q",
                "summary": "Remote code injection in Log4j",
                "aliases": ["CVE-2021-44228"],
                "withdrawn": "2025-01-01T00:00:00Z",
            }), None
        if "api.first.org" in url:
            return json.dumps({
                "status": "OK",
                "total": 1,
                "data": [{"cve": "CVE-2021-44228", "epss": "0.99999", "percentile": "1.0", "date": "2026-12-01"}],
            }), None
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=["osv"], errored={"osv": "404"}),
            mechanism=Blocker.NOT_FOUND,
            url=url,
            detail="HTTP 404 Vulnerability not found",
        )

    with Store(tmp_path / "id.db") as st, use_transport(_OsvTransport(get_handler=_get)):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        hit = osv.search("GHSA-jfh8-c2jp-5v3q", store=st, limiter=lim, use_cache=False)
        assert isinstance(hit, Hit)
        assert hit.results[0].meta["withdrawn"] == "2025-01-01T00:00:00Z"
        assert "Withdrawn advisory" in hit.results[0].meta["entity_caveat"]
        assert hit.results[0].meta["epss"]["score"] == 0.99999

        miss = osv.search("CVE-2099-9999999", store=st, limiter=lim, use_cache=False)
        assert isinstance(miss, VerifiedAbsence)
        assert "404" in " ".join(miss.caveats)


def test_lockfile_parsers_cli_and_mcp_containment(tmp_path, monkeypatch, capsys):
    """Lockfile scans support requirements.txt, uv.lock, Cargo.lock (Python 3.10 fallback too), package-lock.json, and MCP path confinement."""
    req_file = tmp_path / "requirements.txt"
    req_file.write_text(
        "# comment\n"
        "Jinja2==2.4.1\n"
        "requests>=2.30.0\n"
        "httpx[http2]==0.28.1 ; python_version >= '3.10'\n",
        encoding="utf-8",
    )
    uv_file = tmp_path / "uv.lock"
    uv_file.write_text(
        'version = 1\n'
        '[[package]]\n'
        'name = "demo-app"\n'
        'version = "0.1.0"\n'
        'source = { virtual = "." }\n\n'
        '[[package]]\n'
        'name = "jinja2"\n'
        'version = "2.4.1"\n',
        encoding="utf-8",
    )
    cargo_file = tmp_path / "Cargo.lock"
    cargo_file.write_text(
        'version = 3\n[[package]]\nname = "serde"\nversion = "1.0.215"\n',
        encoding="utf-8",
    )
    npm_file = tmp_path / "package-lock.json"
    npm_file.write_text(json.dumps({
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.20"},
            "node_modules/@types/node": {"version": "22.10.0"},
        },
    }), encoding="utf-8")

    coords_req, notes_req = osv.parse_lockfile(req_file)
    assert [q["package"]["name"] for q in coords_req] == ["jinja2", "httpx"]
    assert notes_req and "unpinned" in notes_req[0].lower()
    assert len(osv.parse_lockfile(npm_file)[0]) == 2
    assert osv.parse_lockfile(cargo_file)[0][0] == {"package": {"name": "serde", "ecosystem": "crates.io"}, "version": "1.0.215"}

    # Force Python 3.10 fallback TOML parser path and verify uv.lock skips virtual local project
    monkeypatch.setitem(sys.modules, "tomllib", None)
    uv_coords, _ = osv.parse_lockfile(uv_file)
    assert uv_coords == [{"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "2.4.1"}]
    monkeypatch.delitem(sys.modules, "tomllib", raising=False)

    def _lock_post(url: str, payload: dict, *, query: str):
        if url.endswith("/v1/querybatch"):
            res = []
            for q in payload["queries"]:
                if q["package"]["name"] == "jinja2":
                    res.append({"vulns": [{"id": "GHSA-462w-v97r-4m45", "modified": "2024-09-24T21:03:59Z"}]})
                else:
                    res.append({})
            return json.dumps({"results": res}), None
        return "{}", None

    def _lock_get(url: str, *, query: str):
        if "GHSA-462w-v97r-4m45" in url:
            return json.dumps({"id": "GHSA-462w-v97r-4m45", "summary": "Jinja2 escape", "aliases": ["CVE-2019-10906"]}), None
        return json.dumps({"status": "OK", "total": 0, "data": []}), None

    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "cli_lock.db"))
    with use_transport(_OsvTransport(get_handler=_lock_get, post_handler=_lock_post)):
        rc = main(["--json", "osv", "--lockfile", str(req_file), "--no-epss"])
        assert rc == EXIT_HIT
        cli_hit = json.loads(capsys.readouterr().out)
        assert cli_hit["results"][0]["meta"]["package"] == {"ecosystem": "PyPI", "name": "jinja2", "version": "2.4.1"}

        rc_clean = main(["--json", "osv", "--lockfile", str(cargo_file), "--no-epss"])
        assert rc_clean == EXIT_VERIFIED_ABSENCE
        capsys.readouterr()

        # Symlink lockfile fails closed
        sym = tmp_path / "sym_req.txt"
        sym.symlink_to(req_file)
        assert main(["--json", "osv", "--lockfile", str(sym)]) == EXIT_ACCESS_BLOCKER
        capsys.readouterr()

    # MCP lockfile outside allowed roots refuses with AccessBlocker(FORBIDDEN)
    outside = Path("/etc/hosts")
    with Store(tmp_path / "mcp_osv.db") as mst:
        mlim = limits.Limiter(mst)
        mlim.wait_for_spacing = False
        refused = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "osv", "query": "", "options": {"lockfile": str(outside)}},
            store=mst,
            limiter=mlim,
        )
        assert refused["isError"] is False
        ref_body = json.loads(refused["content"][0]["text"])
        assert ref_body["outcome"] == "AccessBlocker"
        assert ref_body["mechanism"] == "http-403"


def test_investigate_cve_and_ghsa_pivots_and_conformance(tmp_path, monkeypatch):
    """extract + investigate detect CVE & GHSA pivots and dispatch to osv.by_id / kev.search."""
    ids = extract.identifiers("Advisory GHSA-jfh8-c2jp-5v3q (CVE-2021-44228) affected Log4j.")
    assert "CVE-2021-44228" in ids["cve"]
    assert "GHSA-jfh8-c2jp-5v3q" in ids["ghsa"]

    def _get(url: str, *, query: str):
        if "services.nvd.nist.gov" in url:
            return json.dumps({
                "totalResults": 1,
                "vulnerabilities": [{"cve": {"id": "CVE-2021-44228", "descriptions": [{"lang": "en", "value": "Log4Shell"}]}}],
            }), None
        if "known_exploited_vulnerabilities" in url:
            return json.dumps({
                "title": "CISA KEV",
                "vulnerabilities": [{
                    "cveID": "CVE-2021-44228",
                    "vendorProject": "Apache",
                    "product": "Log4j",
                    "vulnerabilityName": "Log4Shell RCE",
                    "dateAdded": "2021-12-10",
                    "dueDate": "2021-12-24",
                    "knownRansomwareCampaignUse": "Known",
                }],
            }), None
        if "GHSA-jfh8-c2jp-5v3q" in url or "CVE-2021-44228" in url:
            return json.dumps({
                "id": "GHSA-jfh8-c2jp-5v3q",
                "summary": "Remote code injection in Log4j",
                "aliases": ["CVE-2021-44228"],
            }), None
        return json.dumps({"status": "OK", "total": 0, "data": []}), None

    with Store(tmp_path / "inv.db") as st, use_transport(_OsvTransport(get_handler=_get)):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        rep = investigate.run_investigation(
            "CVE-2021-44228",
            sources=["kev"],
            store=st,
            limiter=lim,
            use_cache=False,
        )
        rep_ghsa = investigate.run_investigation(
            "GHSA-jfh8-c2jp-5v3q",
            sources=["osv"],
            store=st,
            limiter=lim,
            use_cache=False,
        )

    assert "CVE-2021-44228" in rep["pivots"]["cve"]
    assert "osv:id:CVE-2021-44228" in rep["pivot_outcomes"]
    assert rep["pivot_outcomes"]["osv:id:CVE-2021-44228"]["outcome"] == "Hit"
    assert "GHSA-jfh8-c2jp-5v3q" in rep_ghsa["pivots"]["ghsa"]
    assert "CVE-2021-44228" in rep_ghsa["pivots"]["cve"]
    assert rep_ghsa["pivot_outcomes"]["kev:cve:CVE-2021-44228"]["outcome"] == "Hit"

    assert "osv" in {s.name for s in registry.all_specs()}
    chk = conformance.check_source("osv")
    assert chk["passed"] is True, chk["errors"]
    assert chk["entry_points"] == ["osv.search", "osv.by_id"]


@pytest.mark.real_spacing
def test_osv_real_spacing_hydration_and_withdrawn_filtering(tmp_path):
    """Hydration waits out sub-second spacing cleanly, and withdrawn advisories are excluded from coord/lockfile searches."""
    mode = {"withdrawn_only": False}

    def _get(url: str, *, query: str):
        if "api.first.org" in url:
            return json.dumps({
                "status": "OK",
                "total": 1,
                "data": [{"cve": "CVE-2019-10906", "epss": "0.42150", "percentile": "0.97400", "date": "2026-12-01"}],
            }), None
        if "GHSA-wdrn-0000-0001" in url:
            return json.dumps({
                "id": "GHSA-wdrn-0000-0001",
                "summary": "Withdrawn advisory",
                "withdrawn": "2025-02-01T00:00:00Z",
            }), None
        return "{}", None

    def _post(url: str, payload: dict, *, query: str):
        if url.endswith("/v1/querybatch"):
            if mode["withdrawn_only"]:
                return json.dumps({"results": [{"vulns": [{"id": "GHSA-wdrn-0000-0001", "modified": "2025-02-01T00:00:00Z"}]}]}), None
            return json.dumps({"results": [{"vulns": [{"id": "GHSA-462w-v97r-4m45", "modified": "2024-09-24T21:03:59Z"}]}]}), None
        if mode["withdrawn_only"]:
            return json.dumps({
                "vulns": [{
                    "id": "GHSA-wdrn-0000-0001",
                    "summary": "Withdrawn advisory",
                    "withdrawn": "2025-02-01T00:00:00Z",
                }]
            }), None
        return json.dumps({
            "vulns": [{
                "id": "GHSA-462w-v97r-4m45",
                "summary": "Jinja2 sandbox escape via string formatting",
                "aliases": ["CVE-2019-10906"],
            }]
        }), None

    req = tmp_path / "requirements.txt"
    req.write_text("Jinja2==2.4.1\n", encoding="utf-8")

    with Store(tmp_path / "osv_spacing.db") as st, use_transport(_OsvTransport(get_handler=_get, post_handler=_post)):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False

        hit = osv.search("jinja2@2.4.1", ecosystem="PyPI", store=st, limiter=lim, use_cache=False)
        assert isinstance(hit, Hit)
        assert hit.results[0].meta["aliases"] == ["CVE-2019-10906"]
        assert hit.results[0].meta["epss"]["score"] == 0.4215

        mode["withdrawn_only"] = True
        time.sleep(0.25)
        coord_miss = osv.search("jinja2@2.4.1", ecosystem="PyPI", store=st, limiter=lim, use_cache=False)
        assert isinstance(coord_miss, VerifiedAbsence)
        assert any("withdrawn" in c.lower() for c in coord_miss.caveats)

        time.sleep(0.25)
        lock_miss = osv.query_lockfile(req, store=st, limiter=lim, use_cache=False)
        assert isinstance(lock_miss, VerifiedAbsence)
        assert any("withdrawn" in c.lower() for c in lock_miss.caveats)

        time.sleep(0.25)
        direct_hit = osv.by_id("GHSA-wdrn-0000-0001", store=st, limiter=lim, use_cache=False)
        assert isinstance(direct_hit, Hit)
        assert "Withdrawn advisory" in direct_hit.results[0].meta["entity_caveat"]


def test_osv_review_regressions_mcp_epss_purl_lockfile_continuations_and_shape(tmp_path):
    """Covers PR #43 review fixes: MCP options.epss=False, scoped npm purl, hashed/option lockfiles, non-dict querybatch elements."""
    hashed_req = tmp_path / "hashed_requirements.txt"
    hashed_req.write_text(
        "-r base.txt\n"
        "-e .\n"
        "--index-url https://pypi.org/simple\n"
        "Jinja2==2.4.1 \\\n"
        "    --hash=sha256:abcdef123456\n",
        encoding="utf-8",
    )
    coords, notes = osv.parse_lockfile(hashed_req)
    assert coords == [{"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "2.4.1"}]
    assert any("Skipped 2" in n for n in notes)

    seen_epss_calls = []

    def _get(url: str, *, query: str):
        if "api.first.org" in url:
            seen_epss_calls.append(url)
            return json.dumps({
                "status": "OK",
                "total": 1,
                "data": [{"cve": "CVE-2019-10906", "epss": "0.42150", "percentile": "0.97400", "date": "2026-12-01"}],
            }), None
        return "{}", None

    post_mode = {"null_lockfile_elem": False}
    seen_batch_payloads = []

    def _post(url: str, payload: dict, *, query: str):
        seen_batch_payloads.append((url, payload))
        if url.endswith("/v1/querybatch"):
            if post_mode["null_lockfile_elem"]:
                return json.dumps({"results": [None]}), None
            return json.dumps({"results": [{"vulns": [{"id": "GHSA-462w-v97r-4m45"}]}]}), None
        return json.dumps({
            "vulns": [{"id": "GHSA-462w-v97r-4m45", "summary": "Jinja2 sandbox escape", "aliases": ["CVE-2019-10906"]}]
        }), None

    with Store(tmp_path / "reg.db") as st, use_transport(_OsvTransport(get_handler=_get, post_handler=_post)):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False

        # MCP epss=False must disable FIRST EPSS lookups
        res = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "osv", "query": "jinja2", "use_cache": False, "options": {"ecosystem": "PyPI", "version": "2.4.1", "epss": False}},
            store=st,
            limiter=lim,
        )
        assert res["isError"] is False
        out = json.loads(res["content"][0]["text"])
        assert out["outcome"] == "Hit"
        assert out["results"][0]["meta"]["epss_status"] == "disabled"
        assert seen_epss_calls == []

        # Scoped npm purls parse without breaking @scope
        h_purl = osv.search("pkg:npm/@types/node", store=st, limiter=lim, use_cache=False)
        assert isinstance(h_purl, Hit)
        assert seen_batch_payloads[-2][1]["queries"][0]["package"] == {"name": "@types/node", "ecosystem": "npm"}
        h_purl_v = osv.search("pkg:npm/@types/node@22.10.0", store=st, limiter=lim, use_cache=False)
        assert isinstance(h_purl_v, Hit)
        assert seen_batch_payloads[-2][1]["queries"][0] == {"package": {"name": "@types/node", "ecosystem": "npm"}, "version": "22.10.0"}

        # Non-dict results[] element in query_lockfile fails closed as AccessBlocker
        post_mode["null_lockfile_elem"] = True
        blk = osv.query_lockfile(hashed_req, store=st, limiter=lim, use_cache=False)
        assert isinstance(blk, AccessBlocker)


def test_osv_missing_ecosystem_fails_closed_without_network(tmp_path):
    """Previously canonical_ecosystem('') defaulted to PyPI, so `proviso osv lodash@4.17.20`
    queried PyPI instead of npm, received `results: [{}]`, and certified an npm package clean
    via VerifiedAbsence without ever checking npm.
    """
    canon, err = osv.canonical_ecosystem("")
    assert canon is None and err is not None
    assert "not an absence" in err.lower()

    tr = _OsvTransport()
    with Store(tmp_path / "no_eco.db") as st, use_transport(tr):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        out = osv.search("lodash@4.17.20", store=st, limiter=lim, use_cache=False)

    assert isinstance(out, AccessBlocker)
    assert out.mechanism is Blocker.WRONG_ID_TYPE
    assert out.coverage.queried == ["osv"]
    assert out.coverage.errored == {"osv": "bad-input"}
    assert tr.gets == [] and tr.posts == []
    assert "--ecosystem" in out.detail
    assert "not an absence" in out.detail.lower()
    assert "proviso osv lodash@4.17.20 --ecosystem npm" in out.detail
    assert "pkg:npm/lodash@4.17.20" in out.detail
    for eco in ("PyPI", "npm", "crates.io", "Debian", "Alpine"):
        assert eco in out.detail


def test_osv_unknown_ecosystem_rejected_with_did_you_mean(tmp_path, monkeypatch, capsys):
    """Previously canonical_ecosystem() accepted any regex token like `--ecosystem banana` or
    `--ecosystem pipy`, sent it upstream to OSV, received `results: [{}]`, and falsely returned
    VerifiedAbsence for a nonexistent ecosystem name.
    """
    tr = _OsvTransport()
    with Store(tmp_path / "bad_eco.db") as st, use_transport(tr):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False
        blk_banana = osv.search("lodash@4.17.20", ecosystem="banana", store=st, limiter=lim, use_cache=False)
        blk_pipy = osv.search("requests@2.31.0", ecosystem="pipy", store=st, limiter=lim, use_cache=False)
        blk_empty_rel = osv.search("openssl@1.1.1", ecosystem="Debian:", store=st, limiter=lim, use_cache=False)

    for blk in (blk_banana, blk_pipy, blk_empty_rel):
        assert isinstance(blk, AccessBlocker)
        assert blk.mechanism is Blocker.WRONG_ID_TYPE
        assert blk.coverage.queried == ["osv"]
        assert blk.coverage.errored == {"osv": "bad-input"}
        assert "not an absence" in blk.detail.lower()
    assert "PyPI" in blk_pipy.detail and "Did you mean" in blk_pipy.detail
    assert "Did you mean" not in blk_banana.detail
    assert tr.gets == [] and tr.posts == []

    # Also verify CLI flag path returns EXIT_ACCESS_BLOCKER with zero network calls
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "cli_bad_eco.db"))
    with use_transport(tr):
        rc_banana = main(["--json", "osv", "lodash@4.17.20", "--ecosystem", "banana"])
        out_banana = json.loads(capsys.readouterr().out)
        rc_pipy = main(["--json", "osv", "requests@2.31.0", "--ecosystem", "pipy"])
        out_pipy = json.loads(capsys.readouterr().out)
    assert rc_banana == EXIT_ACCESS_BLOCKER
    assert out_banana["outcome"] == "AccessBlocker"
    assert rc_pipy == EXIT_ACCESS_BLOCKER
    assert "PyPI" in out_pipy["detail"]
    assert tr.gets == [] and tr.posts == []


def test_osv_inferred_npm_and_versioned_distro_ecosystems(tmp_path):
    """Previously inferred ecosystems were indistinguishable from the silent PyPI fallback,
    and versioned distro names were only accepted via an unvalidated regex that failed to
    canonicalize casing (e.g. `alpine:v3.18` queried the wrong case-sensitive OSV ecosystem
    and returned a false clean absence).
    """
    tr = _OsvTransport(post_handler=lambda u, p, **kw: (json.dumps({"results": [{}]}), None))
    with Store(tmp_path / "infer.db") as st, use_transport(tr):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False

        cases = [
            ("pkg:npm/lodash@4.17.20", None, "npm", "lodash", "4.17.20", "purl"),
            ("npm:lodash@4.17.20", None, "npm", "lodash", "4.17.20", "prefix"),
            ("@babel/core@7.0.0", None, "npm", "@babel/core", "7.0.0", "scoped-npm-name"),
            ("openssl@1.1.1", "Debian:11", "Debian:11", "openssl", "1.1.1", "flag"),
            ("musl@1.2.3", "alpine:v3.18", "Alpine:v3.18", "musl", "1.2.3", "flag"),
            ("openssl@3.0.2", "ubuntu:22.04:LTS", "Ubuntu:22.04:LTS", "openssl", "3.0.2", "flag"),
        ]
        for query, eco, exp_eco, exp_name, exp_ver, exp_src in cases:
            miss = osv.search(query, ecosystem=eco, store=st, limiter=lim, use_cache=False)
            assert isinstance(miss, VerifiedAbsence)
            assert tr.posts[-1][1]["queries"][0] == {
                "package": {"name": exp_name, "ecosystem": exp_eco},
                "version": exp_ver,
            }
            assert miss.probes[0].params["ecosystem_source"] == exp_src
            asked = miss.to_dict()["asked"][0]
            assert asked["params"]["ecosystem_source"] == exp_src


def test_osv_coordinate_absence_caveat_and_non_coord_paths_unchanged(tmp_path):
    """Previously a clean coordinate VerifiedAbsence did not warn that OSV cannot distinguish
    a nonexistent or misspelled package from one with zero advisories, nor record where the
    ecosystem came from; advisory-ID lookups and lockfile scans are distinct paths and must
    retain their existing behaviour without coordinate-only caveats.
    """
    req = tmp_path / "requirements.txt"
    req.write_text("httpx==0.28.1\n", encoding="utf-8")

    def _get(url: str, *, query: str):
        if "GHSA-jfh8-c2jp-5v3q" in url:
            return json.dumps({
                "id": "GHSA-jfh8-c2jp-5v3q",
                "summary": "Remote code injection in Log4j",
                "aliases": ["CVE-2021-44228"],
            }), None
        if "api.first.org" in url:
            return json.dumps({"status": "OK", "total": 0, "data": []}), None
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=["osv"], errored={"osv": "404"}),
            mechanism=Blocker.NOT_FOUND,
            url=url,
            detail="HTTP 404 Vulnerability not found",
        )

    tr = _OsvTransport(
        get_handler=_get,
        post_handler=lambda u, p, **kw: (json.dumps({"results": [{} for _ in p["queries"]]}), None),
    )
    with Store(tmp_path / "caveats.db") as st, use_transport(tr):
        lim = limits.Limiter(st)
        lim.wait_for_spacing = False

        # Coordinate absence carries the nonexistent/misspelled caveat and ecosystem_source
        coord_miss = osv.search("nonexistent-pkg-xyz@1.0.0", ecosystem="npm", store=st, limiter=lim, use_cache=False)
        assert isinstance(coord_miss, VerifiedAbsence)
        assert any(
            "OSV cannot distinguish a nonexistent or misspelled package from one with no known advisories" in c
            and "proviso packages <name> --registry <eco>" in c
            for c in coord_miss.caveats
        )
        assert coord_miss.probes[0].params["ecosystem_source"] == "flag"
        assert coord_miss.to_dict()["asked"][0]["params"]["ecosystem_source"] == "flag"

        # Advisory-ID lookup (GHSA hit and CVE 404 absence) works without an ecosystem and omits coordinate caveat
        ghsa_hit = osv.search("GHSA-jfh8-c2jp-5v3q", store=st, limiter=lim, use_cache=False)
        assert isinstance(ghsa_hit, Hit)
        assert ghsa_hit.results[0].meta["id"] == "GHSA-jfh8-c2jp-5v3q"

        cve_miss = osv.search("CVE-2099-9999999", store=st, limiter=lim, use_cache=False)
        assert isinstance(cve_miss, VerifiedAbsence)
        assert not any("nonexistent or misspelled package" in c for c in cve_miss.caveats)
        assert "ecosystem_source" not in cve_miss.probes[0].params

        # Lockfile scan works without an ecosystem flag and omits coordinate-only caveat
        lock_miss = osv.search("", lockfile=str(req), epss=False, store=st, limiter=lim, use_cache=False)
        assert isinstance(lock_miss, VerifiedAbsence)
        assert not any("nonexistent or misspelled package" in c for c in lock_miss.caveats)
        assert "ecosystem_source" not in lock_miss.probes[0].params


def test_release_suffix_only_on_distro_ecosystems():
    """`PyPI:foo` is not an OSV ecosystem; sending it upstream would return a meaningless clean absence."""
    from proviso.sources import osv as _osv
    eco, err = _osv.canonical_ecosystem("PyPI:foo")
    assert eco is None and "NOT an absence" in err
    assert _osv.canonical_ecosystem("debian:12") == ("Debian:12", None)
