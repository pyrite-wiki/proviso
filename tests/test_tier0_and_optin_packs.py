"""Phase 2 (Tier 0 + opt-in source packs + contact email) regression tests."""
from __future__ import annotations

import io
import json
import zipfile

import pytest

from proviso import mcp_server
from proviso.cli import EXIT_HIT, EXIT_USAGE, main
from proviso.core import doctor, http as core_http, investigate, registry
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Blocker, Coverage, Hit, Result, VerifiedAbsence
from proviso.core.source import run_source
from proviso.core.store import Store


def test_contact_email_default_override_headers_and_doctor_note(monkeypatch):
    from proviso.sources import crossref, openalex

    assert core_http.contact_email() == "bob@example.com"
    assert "bob@example.com" in core_http.sec_user_agent()
    assert "bob@example.com" in crossref._headers()["User-Agent"]

    monkeypatch.setenv("PROVISO_CONTACT_EMAIL", "researcher@example.org")
    assert core_http.contact_email() == "researcher@example.org"
    assert "researcher@example.org" in core_http.sec_user_agent()
    assert "researcher@example.org" in crossref._headers()["User-Agent"]

    seen_urls: list[str] = []
    monkeypatch.setattr(
        core_http,
        "fetch",
        lambda url, **kw: (seen_urls.append(url) or json.dumps({"results": [], "meta": {"count": 0}}), None),
    )
    out = openalex.search("audit", use_cache=False)
    assert isinstance(out, VerifiedAbsence)
    assert "mailto=researcher%40example.org" in seen_urls[0]

    monkeypatch.delenv("PROVISO_CONTACT_EMAIL")
    rep = doctor.collect_diagnostics()
    assert any("bob@example.com" in n for n in rep["notes"])


def test_openfda_404_is_verified_absence_and_run_source_rejects_int_keys(tmp_path, monkeypatch):
    from proviso.sources import openfda

    with Store(tmp_path / "openfda.db") as st:
        lim = Limiter(st)
        monkeypatch.setattr(
            core_http,
            "fetch",
            lambda url, **kw: (
                None,
                AccessBlocker(
                    query=kw.get("query", ""),
                    mechanism=Blocker.NOT_FOUND,
                    url=url,
                    detail="HTTP 404 Not Found",
                ),
            ),
        )
        out = openfda.search("no-such-device-xyz", store=st, limiter=lim, use_cache=False)
        assert isinstance(out, VerifiedAbsence)
        assert any("HTTP 404" in c for c in out.caveats)

        with pytest.raises(TypeError, match="Blocker"):
            run_source(
                "bad",
                source="openfda",
                url="https://api.fda.gov/device/recall.json?search=x",
                parse=lambda _: [],
                searched="test",
                store=st,
                limiter=lim,
                answer_on={404: "legacy int key"},  # type: ignore[dict-item]
                corpus="test",
                not_searched=["none"],
            )


def test_cli_does_not_fabricate_total_matches_and_preserves_real_counts_and_cached_probes(tmp_path, monkeypatch, capsys):
    from proviso.sources import lda, usaspending

    # 1. Uncounted --limit trimming must not fabricate total_matches
    cov = Coverage(queried=["gdelt"], responsive=["gdelt"])
    items = [
        Result(url=f"https://example.org/{i}", title=f"Doc {i}", snippet="s", source="gdelt")
        for i in range(6)
    ]
    hit = Hit(query="q", coverage=cov, results=items)
    from proviso.cli import _emit
    rc = _emit(hit, as_json=False, limit=2)
    assert rc == EXIT_HIT
    text_out = capsys.readouterr().out
    assert "2 of 6 fetched" in text_out
    assert "corpus total not reported" in text_out
    assert "total_matches" not in text_out

    # 2. USAspending --count sets total_matches on Hit
    monkeypatch.setattr(
        usaspending,
        "_post",
        lambda path, pl: ({"results": {"contracts": 17, "idvs": 3}}, None),
    )
    cnt_out = usaspending.counts("ACME CORP", use_cache=False)
    assert isinstance(cnt_out, Hit)
    assert cnt_out.results[0].meta["total_matches"] == 20
    assert cnt_out.to_dict()["total_matches"] == 20

    # 3. LDA preserves api total_matches and replays cached Hit with probes
    with Store(tmp_path / "lda.db") as st:
        lim = Limiter(st)
        lda_payload = json.dumps({
            "count": 42,
            "next": None,
            "results": [{
                "filing_uuid": "u1",
                "dt_posted": "2024-01-15",
                "filing_type_display": "Q1 Report",
                "filing_year": 2024,
                "expenses": "10000",
                "income": None,
                "client": {"name": "Acme Inc"},
                "registrant": {"name": "Lobby LLP"},
                "filing_document_url": "https://lda.gov/u1",
                "lobbying_activities": [],
            }],
        })
        monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (lda_payload, None))
        first = lda.search(client_name="Acme Inc", store=st, limiter=lim, use_cache=True)
        assert isinstance(first, Hit)
        assert first.results[0].meta["total_matches"] == 42
        assert len(first.probes) == 1

        monkeypatch.setattr(core_http, "fetch", lambda *a, **k: pytest.fail("should replay cache"))
        replayed = lda.search(client_name="Acme Inc", store=st, limiter=lim, use_cache=True)
        assert isinstance(replayed, Hit)
        assert replayed.coverage.cache_hits == 1
        assert replayed.results[0].meta["total_matches"] == 42
        assert len(replayed.probes) == 1


def test_mcp_hardening_options_parity_compact_and_extract_metadata(tmp_path, monkeypatch):
    # Protocol version, tool annotations, and dynamic source enum
    init = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init["result"]["protocolVersion"] == "2025-03-26"
    tools = {t["name"]: t for t in mcp_server.list_mcp_tools()}
    assert tools["proviso_search"]["annotations"]["readOnlyHint"] is True
    assert tools["proviso_gate_cancel"]["annotations"]["destructiveHint"] is True
    assert "socrata" in tools["proviso_search"]["inputSchema"]["properties"]["source"]["enum"]

    with Store(tmp_path / "mcp.db") as st:
        lim = Limiter(st)

        # Unknown option fails closed as AccessBlocker(wrong-identifier-type)
        bad_opt = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "sec", "query": '"CoreCivic"', "options": {"bogus_flag": True}},
            store=st,
            limiter=lim,
        )
        assert bad_opt["isError"] is False
        bad_data = json.loads(bad_opt["content"][0]["text"])
        assert bad_data["outcome"] == "AccessBlocker"
        assert bad_data["mechanism"] == "wrong-identifier-type"
        assert "bogus_flag" in bad_data["detail"]

        # Filter-only query (empty query with non-empty options) works on socrata
        seen: list[str] = []
        socrata_rows = json.dumps([
            {"vendor_name": "Acme Builders", "amount": "5000", "f1": 1, "f2": 2, "f3": 3, "f4": 4,
             "f5": 5, "f6": 6, "f7": 7, "f8": 8, "f9": 9, "f10": 10, "f11": 11, "f12": 12}
        ])
        monkeypatch.setattr(core_http, "fetch", lambda u, **kw: (seen.append(u) or socrata_rows, None))
        soc_res = mcp_server.call_mcp_tool(
            "proviso_search",
            {
                "source": "socrata",
                "query": "",
                "use_cache": False,
                "options": {"domain": "data.example.gov", "dataset": "abcd-1234", "where": "amount > 100"},
            },
            store=st,
            limiter=lim,
        )
        assert soc_res["isError"] is False
        soc_data = json.loads(soc_res["content"][0]["text"])
        assert soc_data["outcome"] == "Hit"
        assert soc_data["results"][0]["meta"]["row_truncated"] is True
        assert "field_names" in soc_data["results"][0]["meta"]

        # proviso_sources defaults brief=True
        srcs = mcp_server.call_mcp_tool("proviso_sources", {})
        srcs_data = json.loads(srcs["content"][0]["text"])
        assert isinstance(srcs_data, list) and len(srcs_data) == len(registry.BUILTIN_SPECS)
        assert {s["name"] for s in srcs_data} == {s.name for s in registry.BUILTIN_SPECS}
        assert "not_searched" not in srcs_data[0]

        # proviso_investigate defaults compact=True
        monkeypatch.setattr(
            investigate,
            "run_investigation",
            lambda q, **kw: {
                "query": q,
                "domain": None,
                "sources_queried": ["gdelt"],
                "pivots": {},
                "summary": {"hit_sources": ["gdelt"], "verified_absence_sources": [], "blocked_sources": [], "rate_limited_sources": [], "is_complete": True},
                "outcomes": {
                    "gdelt": {
                        "outcome": "Hit",
                        "total_matches": None,
                        "results": [{"title": "Hit 1", "url": "https://ex.org/1", "snippet": "abc", "meta": {"record_id": "gdelt:1", "huge_blob": "x" * 5000}}],
                    }
                },
            },
        )
        inv_res = mcp_server.call_mcp_tool("proviso_investigate", {"query": "Acme"}, store=st, limiter=lim)
        inv_data = json.loads(inv_res["content"][0]["text"])
        assert "results_by_source" in inv_data
        assert "huge_blob" not in json.dumps(inv_data)

        # extract strips iXBRL hidden tags, dedups layout tables, reports truncation metadata
        html_file = tmp_path / "filing.html"
        html_file.write_text(
            "<html><body>"
            "<ix:header><ix:hidden>0000123456 HIDDEN TAXONOMY</ix:hidden></ix:header>"
            "<table><tr><td><table><tr><th>Col A</th><th>Col B</th></tr>"
            "<tr><td>Cell A</td><td>Cell B</td></tr></table></td></tr>"
            "<tr><td>layout footer</td></tr></table>"
            "<p>" + ("Paragraph text. " * 20) + "</p>"
            "</body></html>"
        )
        ex_res = mcp_server.call_mcp_tool(
            "proviso_extract",
            {"target": str(html_file), "text": True, "tables": True, "max_chars": 80},
            store=st,
            limiter=lim,
        )
        ex_data = json.loads(ex_res["content"][0]["text"])
        assert "HIDDEN TAXONOMY" not in ex_data["text"]
        assert ex_data["truncated"] is True
        assert ex_data["returned_chars"] == 80
        assert ex_data["total_chars"] > 80
        assert len(ex_data["tables"]) == 1
        assert ex_data["tables"][0] == [["Col A", "Col B"], ["Cell A", "Cell B"]]


def test_http_visible_len_handles_large_unclosed_script_and_icij_streaming_zip(tmp_path):
    from proviso.core.bulk import open_index_db
    from proviso.sources import icij

    big_script = "<html><head><script>" + ("var x = 1;" * 2000) + "</head><body>Hi</body></html>"
    assert core_http._visible_len(big_script) == 0

    zpath = tmp_path / "icij.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr(
            "nodes-entities.csv",
            "node_id,name,jurisdiction_description,countries,sourceID,incorporation_date,status\n"
            "101,Acme Offshore Ltd,BVI,VGB,Panama Papers,2010-01-01,Active\n",
        )
        zf.writestr(
            "relationships.csv",
            "node_id_start,rel_type,node_id_end\n102,officer_of,101\n",
        )
        zf.writestr(
            "nodes-officers.csv",
            "node_id,name,countries,sourceID\n102,Jane Director,USA,Panama Papers\n",
        )

    conn = open_index_db(tmp_path / "icij.db", icij.SCHEMA)
    try:
        n = icij.index_icij_zip_file(conn, zpath)
        assert n == 2
        row = conn.execute("SELECT name, node_type FROM icij_nodes WHERE node_id = '101'").fetchone()
        assert row == ("Acme Offshore Ltd", "entity")
    finally:
        conn.close()


def test_optin_source_packs_default_and_cli_enable_disable(tmp_path, capsys):
    # Default registry matches BUILTIN_SPECS, with all optional source packs disabled
    base_count = len(registry.BUILTIN_SPECS)
    optional = registry.available_optional_plugins()
    us_pack_count = sum(1 for p in optional if p["pack"] == "us-state-local")
    opt_count = len(optional)
    specs = registry.all_specs()
    assert len(specs) == base_count
    assert {"gleif", "exclusions", "sanctions", "sec"} <= {s.name for s in specs}
    assert registry.get_spec("oscn") is None
    assert registry.get_spec("montana_cadastral") is None
    assert registry.get_spec("datagov_catalog") is None
    assert registry.get_spec("docs") is None

    assert main(["--json", "plugin", "list", "--available"]) == 0
    avail = json.loads(capsys.readouterr().out)
    assert {a["name"] for a in avail} == {p["name"] for p in optional}
    assert all(not a["enabled"] for a in avail)

    assert main(["plugin", "enable", "us-state-local"]) == 0
    _ = capsys.readouterr()
    assert len(registry.all_specs()) == base_count + us_pack_count
    assert registry.get_spec("montana_cadastral") is not None
    assert registry.get_spec("datagov_catalog") is None

    assert main(["--json", "plugin", "disable", "us-state-local"]) == 0
    dis_data = json.loads(capsys.readouterr().out)
    assert dis_data["enabled_packs"] == []
    assert registry.get_spec("montana_cadastral") is None

    assert main(["--json", "plugin", "check", "--all-optional"]) == 0
    chk = json.loads(capsys.readouterr().out)
    assert chk["passed"] is True
    assert len(chk["reports"]) == base_count + opt_count
    assert registry.get_spec("montana_cadastral") is None  # restored cleanly afterward

    bad_rc = main(["plugin", "enable", "nonexistent-pack"])
    assert bad_rc == EXIT_USAGE


def test_persistent_contact_email_config_validation_and_sec_ua_warning(tmp_path, monkeypatch, capsys):
    from proviso.core import config as core_config, env as core_env
    from proviso.sources import crossref, openalex, sec

    db_path = tmp_path / "proviso.db"
    cfg_path = tmp_path / "cfg" / "config.json"
    monkeypatch.setenv("PROVISO_DB", str(db_path))
    monkeypatch.setenv("PROVISO_CONFIG_FILE", str(cfg_path))

    # 1. `proviso config show --json` is strictly read-only on uninitialized profile
    assert main(["--json", "config", "show"]) == 0
    show_init = json.loads(capsys.readouterr().out)
    assert show_init["exists"] is False
    assert show_init["effective"]["contact_email"] == "bob@example.com"
    assert show_init["effective"]["contact_email_source"] == "default"
    assert show_init["effective"]["placeholder_sec_ua"] is True
    assert not db_path.exists()
    assert not cfg_path.exists()

    # 2. Invalid, placeholder, or CRLF emails fail with EXIT_USAGE
    for bad in ("not-an-email", "bob@example.com", "user@example.org", "a@b.com\r\nX: 1"):
        assert main(["config", "set", "contact-email", bad]) == EXIT_USAGE
    _ = capsys.readouterr()
    assert not cfg_path.exists()

    # 3. Valid `proviso config set` writes 0600 JSON without creating store.db
    assert main(["--json", "config", "set", "contact-email", "researcher@university.edu"]) == 0
    _ = capsys.readouterr()
    assert not db_path.exists()
    assert cfg_path.is_file()
    assert (cfg_path.stat().st_mode & 0o777) == 0o600
    assert core_config.load_config()["contact_email"] == "researcher@university.edu"

    # Crossref, OpenAlex, and SEC headers read config.json automatically
    assert core_http.contact_email() == "researcher@university.edu"
    assert "researcher@university.edu" in core_http.sec_user_agent()
    assert "researcher@university.edu" in crossref._headers()["User-Agent"]
    assert core_http.using_placeholder_sec_ua() is False

    # Doctor clears placeholder note and never echoes raw personal email
    rep = doctor.collect_diagnostics()
    assert not any("bob@example.com" in n for n in rep["notes"])
    assert rep["contact_email"] == {"configured": True, "source": "config", "sec_ua_override": False}
    assert "researcher@university.edu" not in json.dumps(rep)
    assert "researcher@university.edu" not in doctor.format_doctor_report(rep)

    # Env var overrides config.json
    monkeypatch.setenv("PROVISO_CONTACT_EMAIL", "desk@newsroom.org")
    assert core_http.contact_email_info() == ("desk@newsroom.org", "env")
    monkeypatch.delenv("PROVISO_CONTACT_EMAIL")

    # 4. Unset returns to placeholder state; SEC emits post-cache ua_warning + once-per-process stderr warning
    assert main(["config", "unset", "contact-email"]) == 0
    _ = capsys.readouterr()
    assert core_http.using_placeholder_sec_ua() is True

    efts_hit = json.dumps({
        "hits": {
            "total": {"value": 1},
            "hits": [{
                "_id": "0001-24-000001:doc.htm",
                "_source": {
                    "ciks": ["0001070985"],
                    "display_names": ["CoreCivic, Inc. (CXW)"],
                    "form": "10-K",
                    "file_date": "2024-02-20",
                    "adsh": "0001-24-000001",
                },
            }],
        }
    })
    monkeypatch.setattr(core_http, "fetch", lambda url, **kw: (efts_hit, None))

    core_env._warned.clear()
    rc = main(["--json", "sec", "CoreCivic"])
    assert rc == 10
    cap = capsys.readouterr()
    payload = json.loads(cap.out)
    assert payload["outcome"] == "Hit"
    assert "ua_warning" in payload["results"][0]["meta"]
    assert "proviso config set contact-email" in cap.err

    # Second call in same process does not duplicate stderr warning
    assert main(["--json", "sec", "CoreCivic"]) == 10
    cap2 = capsys.readouterr()
    assert cap2.err == ""
    payload2 = json.loads(cap2.out)
    assert "ua_warning" in payload2["results"][0]["meta"]

    # Configuring contact-email immediately removes ua_warning even on SQLite cache hit
    assert main(["config", "set", "contact-email", "researcher@university.edu"]) == 0
    _ = capsys.readouterr()
    out_cached = sec.fulltext("CoreCivic", use_cache=True)
    assert out_cached.coverage.cache_hits == 1
    assert "ua_warning" not in out_cached.results[0].meta

    # Also verify VerifiedAbsence carries ua_warning caveat when unconfigured and clears when configured
    assert main(["config", "unset", "contact-email"]) == 0
    _ = capsys.readouterr()
    efts_empty = json.dumps({"hits": {"total": {"value": 0}, "hits": []}})
    monkeypatch.setattr(core_http, "fetch", lambda url, **kw: (efts_empty, None))
    abs_unconfigured = sec.fulltext("ZZZNonexistentXYZ", use_cache=True)
    assert isinstance(abs_unconfigured, VerifiedAbsence)
    assert any("Unconfigured SEC User-Agent" in c for c in abs_unconfigured.caveats)

    assert main(["config", "set", "contact-email", "researcher@university.edu"]) == 0
    _ = capsys.readouterr()
    abs_configured = sec.fulltext("ZZZNonexistentXYZ", use_cache=True)
    assert isinstance(abs_configured, VerifiedAbsence)
    assert not any("Unconfigured SEC User-Agent" in c for c in abs_configured.caveats)

    seen_oa_urls: list[str] = []
    monkeypatch.setattr(
        core_http,
        "fetch",
        lambda url, **kw: (seen_oa_urls.append(url) or json.dumps({"meta": {"count": 0}, "results": []}), None),
    )
    oa_out = openalex.search("test citation", use_cache=False)
    assert isinstance(oa_out, VerifiedAbsence)
    assert seen_oa_urls and "mailto=researcher%40university.edu" in seen_oa_urls[0]


def test_mcp_pack_manage_enables_disables_and_updates_tool_enum(tmp_path, monkeypatch):
    """#11: proviso_pack_manage persists packs, updates search tool enum immediately, emits notification, and never creates store.db."""
    from proviso import mcp_server

    db_path = tmp_path / "pack-no-store.db"
    monkeypatch.setenv("PROVISO_DB", str(db_path))

    def _search_enum() -> list[str]:
        t = next(t for t in mcp_server.list_mcp_tools() if t["name"] == "proviso_search")
        return list(t["inputSchema"]["properties"]["source"]["enum"])

    assert "montana_cadastral" not in _search_enum()

    # Non-boolean enable must fail loudly rather than coercing "false" -> True
    bad_bool = mcp_server.call_mcp_tool("proviso_pack_manage", {"pack": "us-state-local", "enable": "false"})
    assert bad_bool["isError"] is True
    bad_pack = mcp_server.call_mcp_tool("proviso_pack_manage", {"pack": "no-such-pack", "enable": True})
    assert bad_pack["isError"] is True

    # Stdio session enabling us-state-local emits notifications/tools/list_changed and creates zero store.db
    in_buf = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}) + "\n"
        + json.dumps({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "proviso_pack_manage", "arguments": {"pack": "us-state-local", "enable": True}},
        }) + "\n"
    )
    out_buf = io.StringIO()
    assert mcp_server.serve_stdio(in_buf, out_buf) == 0
    lines = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
    assert lines[0]["result"]["capabilities"]["tools"]["listChanged"] is True
    assert lines[1]["result"]["isError"] is False
    assert lines[2] == {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}

    assert not db_path.exists()
    enum_after = _search_enum()
    assert {"montana_cadastral", "nyc_contracts", "chicago_contracts"} <= set(enum_after)

    # Disabling while PROVISO_ENABLED_PACKS is set produces warning, then disabling cleanly removes
    monkeypatch.setenv("PROVISO_ENABLED_PACKS", "us-state-local")
    dis_env = mcp_server.call_mcp_tool("proviso_pack_manage", {"pack": "us-state-local", "enable": False})
    assert dis_env["isError"] is False
    dis_env_data = json.loads(dis_env["content"][0]["text"])
    assert "warning" in dis_env_data and dis_env_data["persisted_enabled_packs"] == []

    monkeypatch.delenv("PROVISO_ENABLED_PACKS")
    dis_clean = mcp_server.call_mcp_tool("proviso_pack_manage", {"pack": "us-state-local", "enable": False})
    assert dis_clean["isError"] is False
    assert "montana_cadastral" not in _search_enum()
    assert not db_path.exists()


