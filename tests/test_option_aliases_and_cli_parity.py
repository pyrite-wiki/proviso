"""Automated CLI-vs-MCP option parity audit and alias equivalence tests (#6)."""
from __future__ import annotations

import argparse
import json

from proviso import cli, mcp_server
from proviso.core import http as core_http
from proviso.core.builtin_specs import SOURCE_OPTIONS, build_builtin_specs
from proviso.core.limits import Limiter
from proviso.core.registry import SourceSpec
from proviso.core.store import Store

_NON_OPTION_FLAGS: frozenset[str] = frozenset({
    "help",
    "limit",
    "cache_dir",
    "format",
    "list_counties",
})


def test_builtin_cli_subparser_flags_match_source_options():
    """Every built-in CLI flag and dest must exist in SOURCE_OPTIONS so MCP callers never fail closed."""
    parser, _ = cli.build_parser()
    sub_action = next(
        a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
    )
    builtin_names = {s.name for s in build_builtin_specs(SourceSpec)}

    missing: list[str] = []
    for name in sorted(builtin_names):
        if name == "docs":
            continue
        sp = sub_action.choices.get(name)
        assert sp is not None, f"Missing CLI subparser for built-in {name!r}"
        allowed = set(SOURCE_OPTIONS.get(name, {}))
        for action in sp._actions:
            if not action.option_strings:
                continue
            if action.dest not in _NON_OPTION_FLAGS and action.dest not in allowed:
                missing.append(f"{name}: dest={action.dest!r}")
            for flag in action.option_strings:
                if not flag.startswith("--"):
                    continue
                key = flag[2:].replace("-", "_")
                if key not in _NON_OPTION_FLAGS and key not in allowed:
                    missing.append(f"{name}: flag={flag!r} ({key!r})")

    assert not missing, f"CLI options missing from SOURCE_OPTIONS: {missing}"


def test_mcp_cli_option_aliases_end_to_end(tmp_path, monkeypatch, capsys):
    """CLI-spelled MCP options (type, list, docket_grep, cve, zip, goggle, etc.) resolve cleanly without stderr."""
    seen_urls: list[str] = []

    def _fake_fetch(url, *, source, query="", headers=None, **kw):
        seen_urls.append(url)
        if source == "federal_register":
            return json.dumps({"count": 1, "results": [{
                "document_number": "2025-00001", "title": "Detention Rule",
                "type": "Rule", "publication_date": "2025-02-01",
                "html_url": "https://www.federalregister.gov/d/2025-00001",
                "agencies": [{"name": "DHS"}],
            }]}), None
        if source == "courtlistener":
            return json.dumps({"count": 1, "results": [{
                "docket_id": 123, "caseName": "Doe v. US", "docketNumber": "1:26-cv-01352",
                "docket_absolute_url": "/docket/123/doe-v-us/",
                "recap_documents": [{"entry_number": 1, "date_filed": "2026-09-16", "description": "Motion to DISMISS"}],
            }]}), None
        if source == "samgov":
            return json.dumps({
                "_embedded": {"results": [{"_id": "opp-1", "solicitationNumber": "70B", "title": "Opp"}]},
                "page": {"totalElements": 1},
            }), None
        if source == "kev":
            return json.dumps({"title": "CISA KEV", "vulnerabilities": [{
                "cveID": "CVE-2024-21887", "vendorProject": "Ivanti", "product": "Connect Secure",
                "vulnerabilityName": "Command Injection", "dateAdded": "2024-01-10",
                "dueDate": "2024-01-31", "knownRansomwareCampaignUse": "Known",
                "requiredAction": "Patch",
            }]}), None
        if source == "epa":
            return json.dumps({"Results": {"QueryRows": "1", "Facilities": [{
                "RegistryID": "110000000001", "FacName": "Test Plant", "FacState": "DC", "FacZip": "20500",
            }]}}), None
        if source == "web":
            return json.dumps({"type": "search", "query": {"original": query}, "web": {"results": [{
                "url": "https://ex.gov/1", "title": "Brave Hit", "description": "d",
            }]}}), None
        if source == "crossref":
            return json.dumps({"message": {"total-results": 2, "items": [
                {"DOI": "10.1000/a", "title": ["Paper A"], "URL": "https://doi.org/10.1000/a"},
                {"DOI": "10.1000/b", "title": ["Paper B"], "URL": "https://doi.org/10.1000/b"},
            ]}}), None
        return "{}", None

    from proviso.core import conformance as _conf
    saved = _conf.patch_fetch_targets(_fake_fetch)
    monkeypatch.setenv("BRAVE_API_KEY", "test-brave-key")

    s = Store(tmp_path / "aliases.db")
    try:
        lim = Limiter(s)

        # 1. fedreg: type + from/to + per_page + cache-key parity with doc_type
        r_fed_cli = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "fedreg", "query": "detention", "options": {"type": "rule", "from": "2025-01-01", "per_page": 5}},
            store=s, limiter=lim,
        )
        assert r_fed_cli["isError"] is False
        d_fed_cli = json.loads(r_fed_cli["content"][0]["text"])
        assert d_fed_cli["outcome"] == "Hit"
        assert "conditions%5Btype%5D%5B%5D=RULE" in seen_urls[-1]

        r_fed_py = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "fedreg", "query": "detention", "options": {"doc_type": "rule", "date_from": "2025-01-01", "per_page": 5}},
            store=s, limiter=lim,
        )
        d_fed_py = json.loads(r_fed_py["content"][0]["text"])
        assert d_fed_py["coverage"]["cache_hits"] == 1

        # 2. courtlistener: docket + docket_grep
        r_cl = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "courtlistener", "options": {"docket": "dcd:1:26-cv-01352", "docket_grep": "DISMISS"}},
            store=s, limiter=lim,
        )
        assert r_cl["isError"] is False
        assert json.loads(r_cl["content"][0]["text"])["outcome"] == "Hit"

        # 3. samgov: type -> notice_type
        r_sg = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "samgov", "query": "detention", "use_cache": False, "options": {"type": "o"}},
            store=s, limiter=lim,
        )
        assert r_sg["isError"] is False
        assert "notice_type=o" in seen_urls[-1]

        # 4. kev: cve -> cve_id
        r_kev = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "kev", "use_cache": False, "options": {"cve": "CVE-2024-21887"}},
            store=s, limiter=lim,
        )
        assert r_kev["isError"] is False
        assert json.loads(r_kev["content"][0]["text"])["outcome"] == "Hit"

        # 5. epa: zip -> zip_code
        r_epa = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "epa", "use_cache": False, "options": {"zip": "20500"}},
            store=s, limiter=lim,
        )
        assert r_epa["isError"] is False
        assert "p_zip=20500" in seen_urls[-1]

        # 6. web: goggle string -> goggles list
        r_web = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "web", "query": "audit", "use_cache": False, "options": {"provider": "brave", "goggle": "$boost=2"}},
            store=s, limiter=lim,
        )
        assert r_web["isError"] is False
        assert "goggles=" in seen_urls[-1]

        # 7. crossref: rows
        r_cr = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "crossref", "query": "detention", "limit": 1, "use_cache": False, "options": {"rows": 2}},
            store=s, limiter=lim,
        )
        assert r_cr["isError"] is False
        assert "rows=2" in seen_urls[-1]

        # 8. icij & sanctions aliases (local bulk)
        bulk_icij = tmp_path / "icij_bulk"
        from proviso.sources import icij, sanctions
        from proviso.core.bulk import mark_bulk_indexed, open_index_db
        with open_index_db(bulk_icij, icij.SCHEMA) as conn:
            conn.execute(
                "INSERT INTO icij_nodes VALUES ('1', 'entity', 'Holdings Ltd', 'holdings ltd', 'BVI', 'VG', 'Panama Papers', '', '')"
            )
            mark_bulk_indexed(conn, "icij", 1)
        monkeypatch.setenv("PROVISO_ICIJ_DIR", str(bulk_icij))
        r_icij = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "icij", "query": "Holdings", "use_cache": False, "options": {"type": "entity"}},
            store=s, limiter=lim,
        )
        assert r_icij["isError"] is False
        assert json.loads(r_icij["content"][0]["text"])["outcome"] == "Hit"

        bulk_sanc = tmp_path / "sanc_bulk"
        with open_index_db(bulk_sanc, sanctions.SCHEMA) as conn:
            conn.execute(
                "INSERT INTO sanctions_entities (list_name, entity_id, primary_name, entity_type, programme, birth_year, country, pub_url, remarks) "
                "VALUES ('ofac', '1', 'INTELLEXA SA', 'Entity', 'CYBER', '', '', '', '')"
            )
            conn.execute(
                "INSERT INTO sanctions_aliases (list_name, entity_id, alias_name, norm_name, is_primary) "
                "VALUES ('ofac', '1', 'INTELLEXA SA', 'intellexa', 1)"
            )
            conn.execute(
                "INSERT INTO sanctions_indexed_files (list_name, indexed_at, entity_count, alias_count) "
                "VALUES ('ofac', 1700000000.0, 1, 1)"
            )
            conn.execute(
                "INSERT INTO sanctions_indexed_files (list_name, indexed_at, entity_count, alias_count) "
                "VALUES ('eu', 1700000000.0, 1, 0)"
            )
            conn.commit()
        monkeypatch.setenv("PROVISO_SANCTIONS_DIR", str(bulk_sanc))
        r_sanc = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "sanctions", "query": "Intellexa", "use_cache": False, "options": {"list": "ofac"}},
            store=s, limiter=lim,
        )
        assert r_sanc["isError"] is False
        assert json.loads(r_sanc["content"][0]["text"])["outcome"] == "Hit"

        # MCP must refuse arbitrary cache_dir in proviso_search options
        blocked_cache_dir = tmp_path / "forbidden_bulk_dir"
        r_bad_cd = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "fara", "query": "x", "options": {"cache_dir": str(blocked_cache_dir)}},
            store=s, limiter=lim,
        )
        assert r_bad_cd["isError"] is True
        assert "cache_dir" in json.loads(r_bad_cd["content"][0]["text"])["error"]
        assert not blocked_cache_dir.exists()

        # Permanent bidirectional aliases must NEVER emit stderr deprecation warnings
        assert capsys.readouterr().err == ""
    finally:
        _conf._restore_fetches(saved)
        s.close()
