"""Tests for declarative REST driver (`rest_manifest`), `investigate`, and Phase 2 MCP server."""
from __future__ import annotations

import io
import json
import pathlib
import tempfile

from proviso import mcp_server
from proviso.cli import EXIT_ACCESS_BLOCKER, EXIT_HIT, main
from proviso.core import conformance, investigate, registry
from proviso.core import http as core_http
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Blocker, Hit, VerifiedAbsence
from proviso.core.store import Store


def _kit(tmp_path: pathlib.Path | None = None):
    root = tmp_path or pathlib.Path(tempfile.mkdtemp())
    s = Store(root / "next_features.db")
    return s, Limiter(s)


def test_rest_manifest_driver_and_datagov_catalog_plugin(tmp_path, monkeypatch, capsys):
    """Generic `'driver': 'rest'` powers `datagov_catalog` + CKAN dotted paths + `plugin init --driver rest`."""
    from proviso.sources import rest_manifest

    monkeypatch.setenv("PROVISO_ENABLED_PACKS", "federal-open-data")

    v1_hit = json.dumps({
        "results": [{
            "slug": "federal-detention-contracts-2026",
            "dcat": {"title": "Federal Detention Contracts Dataset"},
            "description": "Quarterly facility award table",
            "organization": {"title": "Department of Homeland Security"},
        }],
        "sort": "relevance",
    })
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (v1_hit, None))

    rc = main(["--json", "datagov_catalog", "detention contracts", "--limit", "5"])
    assert rc == EXIT_HIT
    payload = json.loads(capsys.readouterr().out)
    assert payload["results"][0]["url"] == "https://catalog.data.gov/dataset/federal-detention-contracts-2026"
    assert "Federal Detention Contracts Dataset" in payload["results"][0]["title"]
    assert "Department of Homeland Security" in payload["results"][0]["snippet"]

    # Also verify dotted `rows_path` / `total_path` (e.g., CKAN style) via rest_manifest.run_manifest
    ckan_hit = json.dumps({
        "success": True,
        "result": {
            "count": 7,
            "results": [{"name": "ckan-ds", "title": "CKAN Dataset", "notes": "Note body"}],
        },
    })
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (ckan_hit, None))
    s, L = _kit(tmp_path)
    ck_out = rest_manifest.run_manifest(
        {
            "name": "ckan_probe",
            "endpoint": "https://ckan.example.gov/api/3/action/package_search",
            "rows_path": "result.results",
            "total_path": "result.count",
            "title_fields": ["title"],
            "item_url_template": "https://ckan.example.gov/dataset/{name}",
        },
        "audit",
        store=s, limiter=L, use_cache=False,
    )
    assert isinstance(ck_out, Hit)
    assert ck_out.results[0].meta["total_matches"] == 7
    assert ck_out.results[0].url == "https://ckan.example.gov/dataset/ckan-ds"

    # HTTP-200 error payload must become AccessBlocker, never VerifiedAbsence
    monkeypatch.setattr(
        core_http,
        "fetch",
        lambda *a, **k: (json.dumps({"success": False, "error": {"message": "Bad query"}}), None),
    )
    spec = registry.get_spec("datagov_catalog")
    assert spec is not None and spec.run is not None
    blocked = spec.run("bad", store=s, limiter=L, use_cache=False)
    assert isinstance(blocked, AccessBlocker)

    # Empty envelope returns VerifiedAbsence
    monkeypatch.setattr(
        core_http,
        "fetch",
        lambda *a, **k: (json.dumps({"results": [], "sort": "relevance"}), None),
    )
    abs_out = spec.run("nothinghere", store=s, limiter=L, use_cache=False)
    assert isinstance(abs_out, VerifiedAbsence)

    # Conformance harness passes cleanly on datagov_catalog
    rep = conformance.check_source("datagov_catalog")
    assert rep["passed"] is True, rep

    # `plugin init --driver rest` scaffolds and validates a custom REST plugin
    pdir = tmp_path / "rest_plugins"
    monkeypatch.setenv("PROVISO_PLUGINS_DIR", str(pdir))
    try:
        rc_init = main([
            "plugin", "init", "custom_open_catalog",
            "--driver", "rest",
            "--endpoint", "https://data.example.gov/api/search",
            "--rows-path", "results",
            "--total-path", "count",
        ])
        assert rc_init == 0
        capsys.readouterr()
        assert (pdir / "custom_open_catalog.json").exists()
        assert conformance.check_source("custom_open_catalog")["passed"] is True
    finally:
        registry.REGISTRY.pop("custom_open_catalog", None)


def test_investigate_cross_source_pivots_and_cli(tmp_path, monkeypatch, capsys):
    """`investigate` extracts CIK/EIN/UEI/domains and runs secondary deep-dive pivots."""
    from proviso.sources import crtsh, nonprofit, sec, wayback

    def _mock_dispatch(source_name, query, *, limit=5, store=None, limiter=None, use_cache=True, extra=None):
        s_dummy, _ = _kit(tmp_path)
        from proviso.core.results import Coverage, Probe, Result, verified_absence

        cov = Coverage(queried=[source_name], responsive=[source_name])
        pr = Probe(source=source_name, query=query, corpus=source_name)
        if source_name == "usaspending":
            return Hit(
                query=query,
                coverage=cov,
                results=[Result(
                    url="https://www.usaspending.gov/award/CONT_001",
                    title="ACME CORP — $5,000,000",
                    snippet="UEI: ABCDEF123456 | PIID 70CDCR26FR0000001",
                    source="usaspending",
                    meta={"recipient_uei": "ABCDEF123456", "award_id": "CONT_001"},
                )],
                probes=[pr],
            )
        if source_name == "sec":
            return Hit(
                query=query,
                coverage=cov,
                results=[Result(
                    url="https://www.sec.gov/edgar/browse/?CIK=0001070985",
                    title="ACME CORP 10-K",
                    snippet="EIN 12-3456789 | vendor https://acme-corp.example.com/gov",
                    source="sec",
                    meta={"ciks": ["0001070985"], "website": "https://acme-corp.example.com"},
                )],
                probes=[pr],
            )
        if source_name == "nonprofit":
            return verified_absence(query, cov, f"nonprofit ({query})", probes=[pr])
        if source_name == "fara":
            return AccessBlocker(
                query=query,
                coverage=Coverage(queried=["fara"], errored={"fara": "blocked"}),
                mechanism=Blocker.SERVER_ERROR,
                url="https://efile.fara.gov/",
                detail="simulated upstream 503",
            )
        return verified_absence(query, cov, f"{source_name} ({query})", probes=[pr])

    monkeypatch.setattr(investigate, "run_single_source", _mock_dispatch)

    ein_calls: list[str] = []
    cik_calls: list[str] = []
    crt_calls: list[str] = []

    monkeypatch.setattr(
        nonprofit,
        "by_ein",
        lambda ein, **kw: (
            ein_calls.append(ein)
            or Hit(
                query=ein,
                coverage=__import__("proviso.core.results", fromlist=["Coverage"]).Coverage(
                    queried=["nonprofit"], responsive=["nonprofit"]
                ),
                results=[],
                probes=[],
            )
        ),
    )
    monkeypatch.setattr(
        sec,
        "submissions",
        lambda cik, **kw: (
            cik_calls.append(cik)
            or Hit(
                query=cik,
                coverage=__import__("proviso.core.results", fromlist=["Coverage"]).Coverage(
                    queried=["sec"], responsive=["sec"]
                ),
                results=[],
                probes=[],
            )
        ),
    )
    monkeypatch.setattr(
        crtsh,
        "search",
        lambda dom, **kw: (
            crt_calls.append(dom)
            or Hit(
                query=dom,
                coverage=__import__("proviso.core.results", fromlist=["Coverage"]).Coverage(
                    queried=["crtsh"], responsive=["crtsh"]
                ),
                results=[],
                probes=[],
            )
        ),
    )
    _ = wayback

    s, L = _kit(tmp_path)
    report = investigate.run_investigation(
        "ACME CORP",
        sources=["usaspending", "sec", "nonprofit", "fara"],
        store=s,
        limiter=L,
        use_cache=False,
    )
    assert report["pivots"]["cik"] == ["0001070985"]
    assert report["pivots"]["ein"] == ["12-3456789"]
    assert report["pivots"]["uei"] == ["ABCDEF123456"]
    assert "70CDCR26FR0000001" in report["pivots"]["award_ids"]
    assert report["pivots"]["domains"] == ["acme-corp.example.com"]
    assert cik_calls == ["0001070985"]
    assert ein_calls == ["12-3456789"]
    assert crt_calls == ["acme-corp.example.com"]
    assert "fara" in report["summary"]["incomplete_sources"]
    assert report["summary"]["is_complete"] is False

    # CLI `investigate` formats human output and sets EXIT_HIT when hits exist
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "cli_inv.db"))
    rc = main(["investigate", "ACME CORP", "--sources", "usaspending,sec,nonprofit,fara"])
    out = capsys.readouterr().out
    assert rc == EXIT_HIT
    assert "Discovered identifier pivots:" in out
    assert "0001070985" in out

    # Blocked/incomplete-only investigation returns EXIT_ACCESS_BLOCKER, not EXIT_VERIFIED_ABSENCE
    rc_blk = main(["--json", "investigate", "ACME CORP", "--sources", "fara"])
    assert rc_blk == EXIT_ACCESS_BLOCKER
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["summary"]["is_complete"] is False


def test_mcp_server_jsonrpc_and_cli_tools(tmp_path, monkeypatch, capsys):
    """Phase 2 MCP server handles JSON-RPC lifecycle, tool dispatch, and stdio transport."""
    s, L = _kit(tmp_path)

    # 1. Initialize + instructions + resources + ping + notifications + unknown method
    init_resp = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp["result"]["protocolVersion"] == mcp_server.PROTOCOL_VERSION
    assert init_resp["result"]["serverInfo"]["name"] == "proviso"
    assert init_resp["result"]["capabilities"] == {"tools": {"listChanged": True}, "resources": {}}
    instr = init_resp["result"]["instructions"]
    assert 800 <= len(instr) <= 1600
    for term in (
        "Hit",
        "VerifiedAbsence",
        "AccessBlocker",
        "RateLimited",
        "AwaitingHuman",
        "not_searched",
        "total_matches",
        "proviso_sources",
        "bulk_ready",
        "proviso_pack_manage",
        "proviso_feedback",
        "proviso://skill/proviso-usage",
        "proviso://references/sources",
    ):
        assert term in instr

    res_list = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 101, "method": "resources/list"})
    res_uris = {r["uri"]: r for r in res_list["result"]["resources"]}
    assert set(res_uris) == {"proviso://skill/proviso-usage", "proviso://references/sources"}
    assert all(r["mimeType"] == "text/markdown" for r in res_uris.values())

    tmpl_list = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 102, "method": "resources/templates/list"})
    assert tmpl_list["result"] == {"resourceTemplates": []}

    root_dir = pathlib.Path(__file__).resolve().parent.parent
    r_skill = mcp_server.handle_jsonrpc_message({
        "jsonrpc": "2.0", "id": 103, "method": "resources/read",
        "params": {"uri": "proviso://skill/proviso-usage"},
    })
    assert r_skill["result"]["contents"][0]["text"] == (
        root_dir / "proviso" / "_skills" / "proviso-usage" / "SKILL.md"
    ).read_text(encoding="utf-8")
    r_refs = mcp_server.handle_jsonrpc_message({
        "jsonrpc": "2.0", "id": 104, "method": "resources/read",
        "params": {"uri": "proviso://references/sources"},
    })
    assert r_refs["result"]["contents"][0]["text"] == (
        root_dir / "proviso" / "_skills" / "proviso-usage" / "references" / "sources.md"
    ).read_text(encoding="utf-8")
    for bad_uri in ("proviso://skill/nope", "proviso://../../etc/passwd"):
        r_bad = mcp_server.handle_jsonrpc_message({
            "jsonrpc": "2.0", "id": 105, "method": "resources/read", "params": {"uri": bad_uri},
        })
        assert r_bad["error"]["code"] == -32002
    r_missing = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 106, "method": "resources/read", "params": {}})
    assert r_missing["error"]["code"] == -32602

    assert mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})["result"] == {}
    unknown = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 3, "method": "no/such/method"})
    assert unknown["error"]["code"] == -32601

    # 2. tools/list lists all MCP tools
    listed = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 4, "method": "tools/list"})
    tool_names = {t["name"] for t in listed["result"]["tools"]}
    assert {
        "proviso_sources",
        "proviso_search",
        "proviso_investigate",
        "proviso_extract",
        "proviso_record",
        "proviso_limits",
        "proviso_bulk",
        "proviso_hosts",
        "proviso_gate_list",
        "proviso_gate_get",
        "proviso_gate_cancel",
        "proviso_archive_verify",
        "proviso_doctor",
        "proviso_feedback",
        "proviso_pack_manage",
    } == tool_names

    # 3. tools/call on proviso_sources, proviso_extract, proviso_limits, proviso
    src_call = mcp_server.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "proviso_sources", "arguments": {"source": "openalex"}}},
        store=s, limiter=L,
    )
    assert src_call["result"]["isError"] is False
    assert json.loads(src_call["result"]["content"][0]["text"])["name"] == "openalex"

    sample_file = tmp_path / "brief.txt"
    sample_file.write_text("Contract 70CDCR26C001 awarded with UEI XYZ987654321 and EIN 98-7654321.")
    ex_call = mcp_server.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {"name": "proviso_extract", "arguments": {"target": str(sample_file), "grep": ["70CDCR26C001"], "ids": True}},
        },
        store=s, limiter=L,
    )
    ex_data = json.loads(ex_call["result"]["content"][0]["text"])
    assert ex_data["matches"][0]["pattern"] == "70CDCR26C001"

    monkeypatch.setattr(
        core_http,
        "fetch",
        lambda *a, **k: (json.dumps({"articles": [{"url": "https://ex.org/1", "title": "MCP GDELT Hit", "domain": "ex.org"}]}), None),
    )
    search_call = mcp_server.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "proviso_search", "arguments": {"source": "gdelt", "query": "test", "use_cache": False}},
        },
        store=s, limiter=L,
    )
    s_data = json.loads(search_call["result"]["content"][0]["text"])
    assert s_data["outcome"] == "Hit"
    assert s_data["results"][0]["title"] == "MCP GDELT Hit"

    # 4. serve_stdio handles newline-delimited JSON-RPC + parse errors cleanly
    in_buf = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 10, "method": "ping"}) + "\n"
        + "{broken json\n"
    )
    out_buf = io.StringIO()
    assert mcp_server.serve_stdio(in_buf, out_buf, store=s, limiter=L) == 0
    lines = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
    assert lines[0]["id"] == 10 and lines[0]["result"] == {}
    assert lines[1]["error"]["code"] == -32700

    # 5. CLI `mcp --list-tools` and `mcp --call proviso_limits`
    assert main(["mcp", "--list-tools"]) == 0
    assert "proviso_gate_get" in {t["name"] for t in json.loads(capsys.readouterr().out)}
    assert main(["mcp", "--call", "proviso_limits", "--args", '{"source": "web"}']) == 0
    lim_out = json.loads(capsys.readouterr().out)
    assert lim_out["isError"] is False
    assert json.loads(lim_out["content"][0]["text"])["limits"][0]["source"] == "web"


def test_brokers_per_state_incremental_indexing_and_refresh(tmp_path, monkeypatch):
    """Querying CA first must support refresh and incremental indexing if another bulk state is configured,
    while VT (which has no bulk feed) returns AccessBlocker without fetching."""
    from proviso.sources import brokers

    ca_csv_v1 = "Broker Name,State,Registration Number\nCA Broker One,CA,CA-10\n"
    ca_csv_v2 = "Broker Name,State,Registration Number\nCA Broker Refreshed,CA,CA-99\n"
    wa_csv = "Broker Name,State,Registration Number\nWA Broker One,WA,WA-10\n"
    ca_version = [ca_csv_v1]
    seen_fetches: list[str] = []

    def _fake_fetch(url, *, source, query="", **kw):
        seen_fetches.append(url)
        if "cppa.ca.gov" in url:
            return ca_version[0], None
        if "example.gov/wa" in url:
            return wa_csv, None
        raise AssertionError(f"unexpected broker fetch URL: {url}")

    monkeypatch.setattr(brokers, "fetch", _fake_fetch)
    bdir = tmp_path / "brok_inc"
    s, L = _kit(tmp_path)

    # 1. Index CA
    ca_hit = brokers.search("CA Broker", state="CA", store=s, limiter=L, cache_dir=bdir, use_cache=True)
    assert isinstance(ca_hit, Hit) and len(ca_hit.results) == 1
    assert any("cppa.ca.gov" in u for u in seen_fetches)

    # 2. VT has no bulk feed: must return JS_ONLY AccessBlocker without fetching
    fetches_before_vt = len(seen_fetches)
    vt_blk = brokers.search("VT Broker One", state="VT", store=s, limiter=L, cache_dir=bdir, use_cache=True)
    assert isinstance(vt_blk, AccessBlocker) and vt_blk.mechanism is Blocker.JS_ONLY
    assert len(seen_fetches) == fetches_before_vt

    # 3. Refresh CA with updated upstream export
    ca_version[0] = ca_csv_v2
    ca_ref = brokers.search("CA Broker Refreshed", state="CA", refresh=True, store=s, limiter=L, cache_dir=bdir, use_cache=True)
    assert isinstance(ca_ref, Hit) and ca_ref.results[0].meta["reg_number"] == "CA-99"

    # 4. If a second bulk state feed is added to STATE_FEEDS later, indexing it incrementally works
    monkeypatch.setitem(brokers.STATE_FEEDS, "WA", "https://example.gov/wa.csv")
    wa_hit = brokers.search("WA Broker One", state="WA", store=s, limiter=L, cache_dir=bdir, use_cache=True)
    assert isinstance(wa_hit, Hit) and wa_hit.results[0].meta["reg_number"] == "WA-10"


def test_put_record_coverage_across_drivers_and_bulk_sources(tmp_path, monkeypatch):
    """socrata, arcgis, rest_manifest, crtsh, fara, icij, brokers, and fec all populate Store records."""
    from proviso.sources import arcgis, brokers, crtsh, fara, fec, icij, rest_manifest, socrata

    s, L = _kit(tmp_path)

    # socrata
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (json.dumps([{"id": "SOC-1", "vendor": "V1"}]), None))
    monkeypatch.setattr(socrata, "fetch", lambda *a, **k: (json.dumps([{"id": "SOC-1", "vendor": "V1"}]), None))
    soc_out = socrata.query("data.example.gov", "abcd-1234", "V1", store=s, limiter=L, use_cache=False)
    soc_rid = soc_out.results[0].meta["record_id"]
    assert s.get_record(soc_rid)["payload"]["vendor"] == "V1"

    # arcgis
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (json.dumps({"features": [{"attributes": {"OBJECTID": 77, "OwnerName": "ACME"}}]}), None))
    arc_out = arcgis.query("https://gis.example.gov/FeatureServer/0", "ACME", field="OwnerName", store=s, limiter=L, use_cache=False)
    arc_rid = arc_out.results[0].meta["record_id"]
    assert s.get_record(arc_rid)["payload"]["OwnerName"] == "ACME"

    # rest_manifest
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (json.dumps({"results": [{"slug": "ds-1", "title": "Dataset 1"}]}), None))
    rest_out = rest_manifest.run_manifest({"name": "rest_p", "endpoint": "https://ex.gov/api"}, "ds", store=s, limiter=L, use_cache=False)
    rest_rid = rest_out.results[0].meta["record_id"]
    assert s.get_record(rest_rid)["payload"]["title"] == "Dataset 1"

    # crtsh
    crt_row = {"id": 9001, "common_name": "sub.ex.gov", "name_value": "sub.ex.gov"}
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (json.dumps([crt_row]), None))
    monkeypatch.setattr(crtsh, "fetch", lambda *a, **k: (json.dumps([crt_row]), None))
    crt_out = crtsh.search("sub.ex.gov", store=s, limiter=L, use_cache=False)
    assert s.get_record(crt_out.results[0].meta["record_id"])["payload"]["id"] == 9001

    # fara
    fdir = tmp_path / "f_rec"
    fara.index_fara_rows(fara.conn_for(fdir), fara.parse_fara_payload('"Foreign Principal","Country/Location Represented","Registration Number","Registrant Name"\n"Gov X","X","555","Lobby Y"\n'))
    f_out = fara.search("Gov X", store=s, limiter=L, cache_dir=fdir, use_cache=False)
    assert s.get_record(f_out.results[0].meta["record_id"])["payload"]["reg_number"] == "555"

    # icij
    idir = tmp_path / "i_rec"
    ns, rs = icij.parse_icij_payload(json.dumps({"nodes": [{"node_id": "N9", "node_type": "entity", "name": "OFFSHORE CO"}], "relationships": []}))
    icij.index_icij_data(icij.conn_for(idir), ns, rs)
    i_out = icij.search("OFFSHORE", store=s, limiter=L, cache_dir=idir, use_cache=False)
    assert s.get_record(i_out.results[0].meta["record_id"])["payload"]["node_id"] == "N9"

    # brokers & fec
    bdir = tmp_path / "b_rec"
    brokers.index_brokers(brokers.conn_for(bdir), brokers.parse_brokers_payload("Broker Name,State,Registration Number\nData Co,CA,CA-88\n"), state="CA")
    b_out = brokers.search("Data Co", state="CA", store=s, limiter=L, cache_dir=bdir, use_cache=False)
    assert s.get_record(b_out.results[0].meta["record_id"])["payload"]["reg_number"] == "CA-88"

    fedir = tmp_path / "fec_rec"
    conn_fec = fec.conn_for(fedir)
    fec._index_rows(conn_fec, "cm", 2008, [{"CMTE_ID": "C00999999", "CMTE_NM": "TEST PAC", "CMTE_ST": "DC", "CMTE_TP": "Q", "CMTE_PTY_AFFILIATION": "UNK", "CAND_ID": ""}])
    fec._mark_indexed(conn_fec, "cm", 2008, 1)
    conn_fec.close()
    cm_out = fec.lookup_committee("TEST PAC", 2008, 2008, store=s, limiter=L, cache_dir=fedir, use_cache=False)
    assert s.get_record(cm_out.results[0].meta["record_id"])["payload"]["committee_id"] == "C00999999"


def test_run_single_source_submodes_and_fec_comma_cycles(tmp_path, monkeypatch):
    from proviso.sources import fec, nonprofit, sec

    assert fec.parse_cycle_range("2006,2008") == (2006, 2008)
    assert fec.parse_cycle_range("2012, 2008, 2010") == (2008, 2012)

    s, L = _kit(tmp_path)
    called: list[str] = []
    monkeypatch.setattr(nonprofit, "by_ein", lambda ein, **kw: called.append(f"ein:{ein}") or VerifiedAbsence(query=ein, coverage=__import__("proviso.core.results", fromlist=["Coverage"]).Coverage(queried=["nonprofit"], responsive=["nonprofit"]), searched="nonprofit"))
    monkeypatch.setattr(sec, "submissions", lambda comp, **kw: called.append(f"sec:{comp}") or VerifiedAbsence(query=comp, coverage=__import__("proviso.core.results", fromlist=["Coverage"]).Coverage(queried=["sec"], responsive=["sec"]), searched="sec"))

    investigate.run_single_source("nonprofit", "x", extra={"ein": "52-2166327"}, store=s, limiter=L, use_cache=False)
    investigate.run_single_source("sec", "x", extra={"cik": "CXW"}, store=s, limiter=L, use_cache=False)
    assert called == ["ein:52-2166327", "sec:CXW"]

    # CLI sec --cik alias parses cleanly
    import argparse
    orig_parse = argparse.ArgumentParser.parse_args
    captured_ns = []
    class _Stop(Exception):
        pass
    def _spy(self, args=None, namespace=None):
        captured_ns.append(orig_parse(self, args, namespace))
        raise _Stop()
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", _spy)
    try:
        main(["sec", "--cik", "CXW", "--forms", "8-K"])
    except _Stop:
        pass
    assert captured_ns[0].company == "CXW"


def test_skill_md_command_examples_parse_cleanly(monkeypatch):
    """Every `$CS ...` example in SKILL.md must parse without argparse usage errors."""
    import argparse
    import re
    import shlex

    skill_path = pathlib.Path(__file__).resolve().parent.parent / "skills" / "proviso-usage" / "SKILL.md"
    lines = skill_path.read_text().splitlines()
    cmd_lines = [ln.strip() for ln in lines if ln.strip().startswith("$CS ")]
    assert len(cmd_lines) >= 25

    orig_parse = argparse.ArgumentParser.parse_args

    class _ParsedOK(Exception):
        pass

    def _spy_parse(self, args=None, namespace=None):
        ns = orig_parse(self, args, namespace)
        raise _ParsedOK(ns)

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", _spy_parse)

    for raw in cmd_lines:
        body = raw[len("$CS "):].split(" | ", 1)[0].replace(">/dev/null", "")
        body = re.sub(r"\[(--[^\]]+)\]", r"\1", body)
        tokens = shlex.split(body, comments=True)
        tokens = [re.sub(r"<[^>]+>", "stub", t) for t in tokens]
        try:
            main(tokens)
        except _ParsedOK:
            continue
        except SystemExit as e:
            raise AssertionError(f"SKILL.md example failed CLI parse ({raw!r}): exit {e.code}") from e


def test_no_python310_incompatible_fstring_backslashes():
    """Guard against PEP 701 f-string backslashes that fail syntax on Python 3.10."""
    import ast
    import sys

    root = pathlib.Path(__file__).resolve().parent.parent
    bad: list[str] = []
    for base_dir in ("proviso", "tests"):
        for py in sorted((root / base_dir).rglob("*.py")):
            src = py.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(py))
            if sys.version_info < (3, 12):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.JoinedStr):
                    for val in node.values:
                        if isinstance(val, ast.FormattedValue):
                            seg = ast.get_source_segment(src, val) or ""
                            if "\\" in seg:
                                bad.append(f"{py.relative_to(root)}:{node.lineno}: {seg}")
    assert not bad, "Python 3.10-incompatible backslash inside f-string expression:\n" + "\n".join(bad)


def test_exact_phrase_cli_mcp_and_investigate_entity_quoting(tmp_path, monkeypatch, capsys):
    """#9: CLI --exact, MCP options.exact, and run_investigation auto-quote multi-word entities on sec/courtlistener."""
    from proviso.cli import EXIT_VERIFIED_ABSENCE
    seen: list[tuple[str, str]] = []

    def _fake_fetch(url, *, source, query="", **kw):
        seen.append((source, url))
        if source == "sec":
            return json.dumps({"hits": {"total": {"value": 0}, "hits": []}}), None
        if source == "courtlistener":
            return json.dumps({"count": 0, "results": []}), None
        return "{}", None

    from proviso.core import conformance as _conf
    saved = _conf.patch_fetch_targets(_fake_fetch)
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "exact_cli.db"))
    monkeypatch.setenv("COURTLISTENER_TOKEN", "test-cl-token")
    try:
        # CLI --exact
        rc_sec = main(["--json", "sec", "Purdue Pharma", "--exact"])
        assert rc_sec == EXIT_VERIFIED_ABSENCE
        sec_j = json.loads(capsys.readouterr().out)
        assert sec_j["asked"][0]["query"] == '"Purdue Pharma"'
        assert sec_j["asked"][0]["exact_match_supported"] is True

        rc_cl = main(["--json", "courtlistener", "Purdue Pharma", "--exact"])
        assert rc_cl == EXIT_VERIFIED_ABSENCE
        cl_j = json.loads(capsys.readouterr().out)
        assert cl_j["asked"][0]["query"] == '"Purdue Pharma"'

        # MCP options={"exact": True}
        with Store(tmp_path / "exact_mcp.db") as st:
            res = mcp_server.call_mcp_tool(
                "proviso_search",
                {"source": "sec", "query": "CoreCivic Holdings", "use_cache": False, "options": {"exact": True}},
                store=st, limiter=Limiter(st),
            )
            assert res["isError"] is False
            data = json.loads(res["content"][0]["text"])
            assert data["asked"][0]["query"] == '"CoreCivic Holdings"'
            assert data["asked"][0]["exact_match_supported"] is True

            # run_investigation quotes multi-word entity automatically on sec/courtlistener
            seen.clear()
            rep = investigate.run_investigation(
                "Purdue Pharma",
                sources=["sec", "courtlistener"],
                store=st,
                limiter=Limiter(st),
                use_cache=False,
            )
            assert rep["outcomes"]["sec"]["asked"][0]["query"] == '"Purdue Pharma"'
            assert rep["outcomes"]["courtlistener"]["asked"][0]["query"] == '"Purdue Pharma"'
            assert any("q=%22Purdue+Pharma%22" in u for src, u in seen if src == "sec")
            assert any("q=%22Purdue%20Pharma%22" in u for src, u in seen if src == "courtlistener")

            # Boolean query is NOT wrapped as a single phrase
            seen.clear()
            rep_bool = investigate.run_investigation(
                "Purdue OR Sackler",
                sources=["sec"],
                store=st,
                limiter=Limiter(st),
                use_cache=False,
            )
            assert rep_bool["outcomes"]["sec"]["asked"][0]["query"] == "Purdue OR Sackler"
    finally:
        _conf._restore_fetches(saved)


def test_investigate_skips_cold_bulk_unless_included_or_warmed(tmp_path, monkeypatch):
    """#10: cold bulk sources are skipped safely without VerifiedAbsence unless warmed or --include-cold-bulk."""
    from proviso.core import conformance as _conf

    seen: list[str] = []

    def _fake_fetch(url, *, source, query="", **kw):
        seen.append(source)
        if source == "sec":
            return json.dumps({"hits": {"total": {"value": 0}, "hits": []}}), None
        if source == "fara":
            return '"Foreign Principal","Country/Location Represented","Registration Number","Registrant Name"\n"Other","UK","1","R"\n', None
        return "{}", None

    saved = _conf.patch_fetch_targets(_fake_fetch)
    try:
        with Store(tmp_path / "cold_inv.db") as st:
            lim = Limiter(st)
            rep = investigate.run_investigation(
                "CoreCivic",
                sources=["sec", "fara", "sanctions", "icij"],
                store=st,
                limiter=lim,
                use_cache=False,
            )
            assert seen == ["sec"]
            assert rep["sources_queried"] == ["sec"]
            assert rep["skipped_cold_bulk"] == ["fara", "sanctions", "icij"]
            assert rep["summary"]["is_complete"] is False
            for blk_src in ("fara", "sanctions", "icij"):
                assert rep["summary"]["incomplete_sources"][blk_src]["type"] == "ColdBulkSkipped"
                assert "proviso bulk warm" in rep["summary"]["incomplete_sources"][blk_src]["detail"]
                assert "--include-cold-bulk" in rep["summary"]["incomplete_sources"][blk_src]["detail"]
                assert blk_src not in rep["summary"]["verified_absence_sources"]

            # MCP compact surface carries skipped_cold_bulk
            mcp_res = mcp_server.call_mcp_tool(
                "proviso_investigate",
                {"query": "CoreCivic", "sources": ["sec", "fara"], "use_cache": False, "compact": True},
                store=st,
                limiter=lim,
            )
            assert mcp_res["isError"] is False
            mcp_body = json.loads(mcp_res["content"][0]["text"])
            assert mcp_body["skipped_cold_bulk"] == ["fara"]

            # include_cold_bulk=True runs FARA directly
            seen.clear()
            rep_inc = investigate.run_investigation(
                "CoreCivic",
                sources=["sec", "fara"],
                store=st,
                limiter=lim,
                use_cache=False,
                include_cold_bulk=True,
            )
            assert set(rep_inc["sources_queried"]) == {"sec", "fara"}
            assert rep_inc["skipped_cold_bulk"] == []
            assert "fara" in rep_inc["summary"]["verified_absence_sources"]

            # Once FARA is warm (now indexed above!), default run_investigation queries it without include_cold_bulk
            seen.clear()
            rep_warm = investigate.run_investigation(
                "CoreCivic",
                sources=["sec", "fara", "icij"],
                store=st,
                limiter=lim,
                use_cache=False,
            )
            assert set(rep_warm["sources_queried"]) == {"sec", "fara"}
            assert rep_warm["skipped_cold_bulk"] == ["icij"]
            assert "fara" not in seen  # answered purely from warmed SQLite!
    finally:
        _conf._restore_fetches(saved)


