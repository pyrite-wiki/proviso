"""Payload efficiency, verbose mode, and caveat hygiene tests (GitHub issue #69)."""
from __future__ import annotations

import json
import time

from proviso import cli, mcp_server
from proviso.core import extract as core_extract
from proviso.core import http as core_http
from proviso.core import investigate as core_investigate
from proviso.core.limits import Limiter
from proviso.core.registry import get_spec
from proviso.core.results import Coverage, Hit, Probe, Result, VerifiedAbsence
from proviso.core.source import RecognizedEmpty
from proviso.core.store import Store
from proviso.engines import searxng as sx_engine
from proviso.engines import web as web_engine
from proviso.sources import courtlistener, sec


def _representative_hit(n: int = 20) -> Hit:
    """Build a representative 20-result Hit with typical meta and default padding."""
    results = [
        Result(
            url=f"https://www.sec.gov/Archives/edgar/data/1448900/0001448900260000{i:02d}/r{i:02d}.htm",
            title=f"Acme Corp — 10-K (2026-02-{(i % 28) + 1:02d})",
            snippet=f"Form 10-K | filed 2026-02-{(i % 28) + 1:02d} | accession 0001448900-26-0000{i:02d}",
            source="sec",
            engines=["sec"],
            rank_by_engine={},
            index_origin=["n/a"],
            score=0.0,
            meta={
                "record_id": f"sec:efts:0001448900-26-0000{i:02d}:r{i:02d}.htm",
                "cik": "0001448900",
                "form": "10-K",
                "file_date": f"2026-02-{(i % 28) + 1:02d}",
                "total_matches": 142,
            },
        )
        for i in range(n)
    ]
    return Hit(
        query='"Acme Corp"',
        coverage=Coverage(queried=["sec"], responsive=["sec"], indexes=["n/a"], elapsed_ms=180),
        results=results,
        probes=[
            Probe(
                source="sec",
                endpoint="https://efts.sec.gov/LATEST/search-index?q=%22Acme+Corp%22&forms=10-K",
                query='"Acme Corp"',
                params={"mode": "fulltext", "forms": "10-K", "page": 1},
                corpus="SEC EDGAR Full-Text Search (EFTS): electronic SEC filings from 2001 to present.",
                result_count=n,
                exact_match_supported=True,
                at=time.time(),
            )
        ],
        not_searched=[
            "SEC filings prior to 2001",
            "private companies without U.S. reporting obligations",
        ],
    )


def _courtlistener_hit(n_results: int = 5, n_docs: int = 10) -> Hit:
    """Build a CourtListener Hit with 10 recap_documents per result."""
    results = []
    for i in range(n_results):
        docs = [
            {
                "description": f"Filing {j + 1}: Declaration and Exhibit {j + 1} in Support of Motion for Summary Judgment",
                "url": f"/docket/5409{i:03d}/{j + 1}/1/",
                "entry_number": j + 1,
                "pdf_url": f"https://storage.courtlistener.com/recap/gov.uscourts.dcd.5409{i:03d}.{j + 1}.0.pdf",
            }
            for j in range(n_docs)
        ]
        results.append(
            Result(
                url=f"https://www.courtlistener.com/docket/5409{i:03d}/acme-v-us/",
                title=f"Acme Corp v. United States #{i + 1}",
                snippet=f"D.D.C. | 1:26-cv-010{i:02d} | 2026-01-{(i % 28) + 1:02d}",
                source="courtlistener",
                engines=["courtlistener"],
                rank_by_engine={},
                index_origin=["n/a"],
                score=0.0,
                meta={
                    "record_id": f"courtlistener:5409{i:03d}",
                    "docket_id": 5409000 + i,
                    "docketNumber": f"1:26-cv-010{i:02d}",
                    "court": "D.D.C.",
                    "dateFiled": f"2026-01-{(i % 28) + 1:02d}",
                    "total_matches": 85,
                    "recap_documents": docs,
                    "recap_document_count": n_docs,
                },
            )
        )
    return Hit(
        query='"Acme Corp"',
        coverage=Coverage(queried=["courtlistener"], responsive=["courtlistener"], indexes=["n/a"], elapsed_ms=240),
        results=results,
        probes=[
            Probe(
                source="courtlistener",
                endpoint="https://www.courtlistener.com/api/rest/v4/search/?q=%22Acme+Corp%22&type=r",
                query='"Acme Corp"',
                params={"kind": "r", "court": None, "cursor": None},
                corpus="CourtListener: federal + some state courts.",
                result_count=n_results,
                exact_match_supported=True,
                at=time.time(),
            )
        ],
        not_searched=[
            "state courts absent from CourtListener",
            "sealed and expunged matters",
        ],
    )


def _compact_json_bytes(obj: dict) -> int:
    return len(json.dumps(obj, separators=(",", ":"), default=str).encode("utf-8"))


def test_payload_size_reduction_and_scope_preservation():
    """Default JSON is >=30% smaller than verbose JSON while keeping every scope key."""
    rep_hit = _representative_hit(20)
    cl_hit = _courtlistener_hit(n_results=5, n_docs=10)
    va = VerifiedAbsence(
        query='"Acme Corp"',
        coverage=Coverage(queried=["sec"], responsive=["sec"], indexes=["n/a"], elapsed_ms=95),
        searched="sec edgar full-text search (EFTS, 2001+)",
        probes=[
            Probe(
                source="sec",
                endpoint="https://efts.sec.gov/LATEST/search-index?q=%22Acme+Corp%22",
                query='"Acme Corp"',
                params={"mode": "fulltext", "forms": None, "page": 1},
                corpus="SEC EDGAR Full-Text Search (EFTS): electronic SEC filings from 2001 to present.",
                result_count=0,
                exact_match_supported=True,
                at=time.time(),
            )
        ],
        not_searched=["SEC filings prior to 2001"],
        caveats=["EDGAR EFTS covers filings from 2001 onward."],
    )

    rep_default = rep_hit.to_dict()
    rep_verbose = rep_hit.to_dict(verbose=True)
    cl_default = cl_hit.to_dict()
    cl_verbose = cl_hit.to_dict(verbose=True)
    va_default = va.to_dict()
    va_verbose = va.to_dict(verbose=True)

    rep_def_b = _compact_json_bytes(rep_default)
    rep_verb_b = _compact_json_bytes(rep_verbose)
    cl_def_b = _compact_json_bytes(cl_default)
    cl_verb_b = _compact_json_bytes(cl_verbose)
    combined_def_b = rep_def_b + cl_def_b
    combined_verb_b = rep_verb_b + cl_verb_b

    assert rep_def_b < rep_verb_b
    assert cl_def_b <= cl_verb_b * 0.70, f"CourtListener default {cl_def_b}B vs verbose {cl_verb_b}B"
    assert combined_def_b <= combined_verb_b * 0.70, (
        f"Combined default {combined_def_b}B vs verbose {combined_verb_b}B"
    )
    assert _compact_json_bytes(va_default) < _compact_json_bytes(va_verbose)

    # Every scope key stays present in default mode
    for key in ("outcome", "query", "asked", "coverage", "total_matches", "not_searched"):
        assert key in rep_default, f"missing scope key {key!r} on Hit"
        assert key in cl_default, f"missing scope key {key!r} on CourtListener Hit"
    for key in ("outcome", "query", "asked", "coverage", "not_searched", "caveats"):
        assert key in va_default, f"missing scope key {key!r} on VerifiedAbsence"

    # CourtListener recap_documents trimmed to 2 + count in default, 10 in verbose
    for r in cl_default["results"]:
        assert r["meta"]["recap_document_count"] == 10
        assert len(r["meta"]["recap_documents"]) == 2
    for r in cl_verbose["results"]:
        assert r["meta"]["recap_document_count"] == 10
        assert len(r["meta"]["recap_documents"]) == 10

    # Original Result objects were NOT mutated by to_dict()
    assert len(cl_hit.results[0].meta["recap_documents"]) == 10


def test_result_to_dict_omits_default_padding_but_keeps_informative_fields():
    """Default Result.to_dict() drops empty/default padding and preserves informative multi-engine fields."""
    padded = Result(
        url="https://www.sec.gov/1",
        title="10-K",
        snippet="Filing",
        source="sec",
        engines=["sec"],
        rank_by_engine={},
        index_origin=["n/a"],
        score=0.0,
        meta={"record_id": "sec:1"},
    )
    d = padded.to_dict()
    assert "engines" not in d
    assert "rank_by_engine" not in d
    assert "index_origin" not in d
    assert "score" not in d
    assert "unique_to_engine" not in d
    assert d["url"] == "https://www.sec.gov/1"
    assert d["meta"] == {"record_id": "sec:1"}

    # Empty engines / source-default own-index also omitted
    bulk_default = Result(
        url="https://ofac.example/1",
        title="Entity",
        source="sanctions",
        engines=[],
        index_origin=["own-index"],
        score=0.0,
    )
    db = bulk_default.to_dict()
    assert "engines" not in db
    assert "index_origin" not in db
    assert "score" not in db
    assert "rank_by_engine" not in db
    assert "unique_to_engine" not in db

    # Multi-engine searxng result keeps engines, rank_by_engine, custom index_origin, non-zero score
    multi = Result(
        url="https://example.org/multi",
        title="Multi-engine hit",
        snippet="Snippet",
        source="searxng",
        engines=["google", "bing"],
        rank_by_engine={"google": 1, "bing": 3},
        index_origin=["google", "bing"],
        score=0.85,
    )
    dm = multi.to_dict()
    assert dm["engines"] == ["google", "bing"]
    assert dm["rank_by_engine"] == {"google": 1, "bing": 3}
    assert dm["index_origin"] == ["google", "bing"]
    assert dm["score"] == 0.85
    assert "unique_to_engine" not in dm  # False is omitted

    # Single-engine searxng find keeps engines and surfaces unique_to_engine=True
    unique = Result(
        url="https://obscure.example/1",
        title="Unique hit",
        source="searxng",
        engines=["marginalia"],
        rank_by_engine={"marginalia": 2},
        index_origin=["mixed"],  # equals searxng default -> omitted
    )
    du = unique.to_dict()
    assert du["engines"] == ["marginalia"]
    assert du["rank_by_engine"] == {"marginalia": 2}
    assert du["unique_to_engine"] is True
    assert "index_origin" not in du

    # Verbose mode restores all raw fields
    dv = padded.to_dict(verbose=True)
    assert dv["engines"] == ["sec"]
    assert dv["rank_by_engine"] == {}
    assert dv["index_origin"] == ["n/a"]
    assert dv["score"] == 0.0


def test_probes_slim_by_default_and_verbose_on_cli_and_mcp(tmp_path, monkeypatch, capsys):
    """Default JSON emits slim probes; CLI --verbose and MCP verbose=True emit full probes & 10 recap docs."""
    cl_hit = _courtlistener_hit(n_results=2, n_docs=10)

    # 1. Probe.to_dict slim vs verbose
    slim_p = cl_hit.to_dict()["probes"][0]
    assert set(slim_p.keys()) == {"source", "endpoint", "result_count", "corpus"}
    full_p = cl_hit.to_dict(verbose=True)["probes"][0]
    assert {"source", "endpoint", "query", "params", "corpus", "result_count", "exact_match_supported", "at"} <= set(full_p.keys())

    # 2. MCP tool schemas expose verbose (default False)
    tools = {t["name"]: t for t in mcp_server.list_mcp_tools()}
    assert tools["proviso_search"]["inputSchema"]["properties"]["verbose"]["default"] is False
    assert tools["proviso_investigate"]["inputSchema"]["properties"]["verbose"]["default"] is False

    # 3. MCP proviso_search default vs verbose=True
    monkeypatch.setattr(core_investigate, "run_single_source", lambda *a, **kw: cl_hit)
    with Store(tmp_path / "mcp.db") as st:
        lim = Limiter(st)
        res_def = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "courtlistener", "query": '"Acme Corp"'},
            store=st,
            limiter=lim,
        )
        d_def = json.loads(res_def["content"][0]["text"])
        assert set(d_def["probes"][0].keys()) == {"source", "endpoint", "result_count", "corpus"}
        assert len(d_def["results"][0]["meta"]["recap_documents"]) == 2
        assert d_def["results"][0]["meta"]["recap_document_count"] == 10
        assert "rank_by_engine" not in d_def["results"][0]

        res_verb = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "courtlistener", "query": '"Acme Corp"', "verbose": True},
            store=st,
            limiter=lim,
        )
        d_verb = json.loads(res_verb["content"][0]["text"])
        assert "query" in d_verb["probes"][0] and "params" in d_verb["probes"][0]
        assert len(d_verb["results"][0]["meta"]["recap_documents"]) == 10
        assert "rank_by_engine" in d_verb["results"][0]

        # 4. MCP proviso_investigate compact=False and compact=True default vs verbose=True
        monkeypatch.setattr(courtlistener, "token_configured", lambda: True)
        inv_cmp_def = mcp_server.call_mcp_tool(
            "proviso_investigate",
            {"query": "Acme Corp", "sources": ["courtlistener"], "compact": True},
            store=st,
            limiter=lim,
        )
        ic_def = json.loads(inv_cmp_def["content"][0]["text"])
        assert "probes" not in ic_def["results_by_source"]["courtlistener"]
        assert ic_def["results_by_source"]["courtlistener"]["asked"]

        inv_cmp_verb = mcp_server.call_mcp_tool(
            "proviso_investigate",
            {"query": "Acme Corp", "sources": ["courtlistener"], "compact": True, "verbose": True},
            store=st,
            limiter=lim,
        )
        ic_verb = json.loads(inv_cmp_verb["content"][0]["text"])
        assert "query" in ic_verb["results_by_source"]["courtlistener"]["probes"][0]

        inv_def = mcp_server.call_mcp_tool(
            "proviso_investigate",
            {"query": "Acme Corp", "sources": ["courtlistener"], "compact": False},
            store=st,
            limiter=lim,
        )
        id_def = json.loads(inv_def["content"][0]["text"])
        cl_out_def = id_def["outcomes"]["courtlistener"]
        assert set(cl_out_def["probes"][0].keys()) == {"source", "endpoint", "result_count", "corpus"}
        assert len(cl_out_def["results"][0]["meta"]["recap_documents"]) == 2

        inv_verb = mcp_server.call_mcp_tool(
            "proviso_investigate",
            {"query": "Acme Corp", "sources": ["courtlistener"], "compact": False, "verbose": True},
            store=st,
            limiter=lim,
        )
        id_verb = json.loads(inv_verb["content"][0]["text"])
        cl_out_verb = id_verb["outcomes"]["courtlistener"]
        assert "query" in cl_out_verb["probes"][0]
        assert len(cl_out_verb["results"][0]["meta"]["recap_documents"]) == 10

    # 5. CLI --json default vs --json --verbose (and flag hoisting after subcommand)
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "cli.db"))
    monkeypatch.setattr(core_investigate, "invoke_source_spec", lambda *a, **kw: cl_hit)

    rc_def = cli.main(["--json", "courtlistener", '"Acme Corp"'])
    assert rc_def == cli.EXIT_HIT
    cli_def = json.loads(capsys.readouterr().out)
    assert set(cli_def["probes"][0].keys()) == {"source", "endpoint", "result_count", "corpus"}
    assert len(cli_def["results"][0]["meta"]["recap_documents"]) == 2

    rc_verb = cli.main(["courtlistener", '"Acme Corp"', "--json", "--verbose"])
    assert rc_verb == cli.EXIT_HIT
    cli_verb = json.loads(capsys.readouterr().out)
    assert "query" in cli_verb["probes"][0]
    assert len(cli_verb["results"][0]["meta"]["recap_documents"]) == 10

    # CLI investigate --json default vs --verbose
    rc_inv_def = cli.main(["--json", "investigate", "Acme Corp", "--sources", "courtlistener", "--full"])
    assert rc_inv_def == cli.EXIT_HIT
    cli_inv_def = json.loads(capsys.readouterr().out)
    assert set(cli_inv_def["outcomes"]["courtlistener"]["probes"][0].keys()) == {
        "source", "endpoint", "result_count", "corpus"
    }
    assert len(cli_inv_def["outcomes"]["courtlistener"]["results"][0]["meta"]["recap_documents"]) == 2

    rc_inv_verb = cli.main(["investigate", "Acme Corp", "--sources", "courtlistener", "--json", "--verbose", "--full"])
    assert rc_inv_verb == cli.EXIT_HIT
    cli_inv_verb = json.loads(capsys.readouterr().out)
    assert "query" in cli_inv_verb["outcomes"]["courtlistener"]["probes"][0]
    assert len(cli_inv_verb["outcomes"]["courtlistener"]["results"][0]["meta"]["recap_documents"]) == 10

    # CLI text output remains unaffected
    rc_txt = cli.main(["courtlistener", '"Acme Corp"'])
    assert rc_txt == cli.EXIT_HIT
    txt = capsys.readouterr().out
    assert "== Hit ==" in txt
    assert "Acme Corp v. United States #1" in txt


def test_courtlistener_parse_recap_documents_count_and_cap():
    """Real courtlistener._parse() keeps 10 docs on Result, serialises 2 in default JSON and 10 in verbose."""
    body = json.dumps({
        "count": 1,
        "results": [{
            "caseName": "Acme v. United States",
            "docketNumber": "1:26-cv-01001",
            "docket_id": 5409001,
            "docket_absolute_url": "/docket/5409001/acme/",
            "court": "D.D.C.",
            "recap_documents": [
                {
                    "description": f"Document {i + 1}",
                    "absolute_url": f"/docket/5409001/{i + 1}/1/",
                    "entry_number": i + 1,
                    "filepath_local": f"recap/gov.uscourts.dcd.5409001.{i + 1}.0.pdf",
                }
                for i in range(12)
            ],
        }],
    })
    parsed = courtlistener._parse(body, query='"Acme"')
    assert len(parsed) == 1
    assert parsed[0].meta["recap_document_count"] == 12
    assert len(parsed[0].meta["recap_documents"]) == 10

    hit = Hit(
        query='"Acme"',
        coverage=Coverage(queried=["courtlistener"], responsive=["courtlistener"]),
        results=parsed,
    )
    d_def = hit.to_dict()
    assert d_def["results"][0]["meta"]["recap_document_count"] == 12
    assert len(d_def["results"][0]["meta"]["recap_documents"]) == 2

    d_verb = hit.to_dict(verbose=True)
    assert d_verb["results"][0]["meta"]["recap_document_count"] == 12
    assert len(d_verb["results"][0]["meta"]["recap_documents"]) == 10


def test_web_mwmbl_caveat_only_emitted_for_keyless_mwmbl(tmp_path, monkeypatch):
    """Mwmbl coverage caveat must not appear when provider is Brave/Serper/Tavily, and must appear for Mwmbl."""
    web_spec = get_spec("web")
    assert web_spec is not None
    assert not any("Mwmbl" in c for c in web_spec.caveats)

    # Brave VerifiedAbsence has NO Mwmbl caveat
    monkeypatch.setenv("BRAVE_API_KEY", "test-brave-key")
    monkeypatch.setattr(
        web_engine,
        "fetch",
        lambda *a, **k: (json.dumps({"type": "search", "query": {"original": "zzz"}}), None),
    )
    with Store(tmp_path / "web_cav.db") as st:
        lim = Limiter(st)
        brave_abs = web_engine.search("zzz", provider="brave", store=st, limiter=lim, use_cache=False)
        assert isinstance(brave_abs, VerifiedAbsence)
        assert any("Active web provider: brave." in c for c in brave_abs.caveats)
        assert not any("Mwmbl" in c or "BRAVE_API_KEY" in c for c in brave_abs.caveats)

        # Mwmbl emits the Mwmbl coverage caveat
        mwmbl_caveats = web_engine._caveats_for_provider("mwmbl")
        assert web_engine.MWMBL_COVERAGE_CAVEAT in mwmbl_caveats
        assert any("Mwmbl" in c and "BRAVE_API_KEY" in c for c in mwmbl_caveats)

        # Verify run_source wires Mwmbl caveats onto VerifiedAbsence if parser ever returns RecognizedEmpty
        monkeypatch.setattr(web_engine, "fetch", lambda *a, **k: ("[]", None))
        monkeypatch.setattr(
            web_engine,
            "_parse_mwmbl",
            lambda *a, **k: RecognizedEmpty("mwmbl: empty-test"),
        )
        mwmbl_abs = web_engine.search("zzz", provider="mwmbl", store=st, limiter=lim, use_cache=False)
        assert isinstance(mwmbl_abs, VerifiedAbsence)
        assert web_engine.MWMBL_COVERAGE_CAVEAT in mwmbl_abs.caveats


def test_sec_cik_not_duplicated_in_efts_caveat_or_submissions(tmp_path, monkeypatch):
    """SEC EFTS entity_caveat and CIK submissions never emit '(CIK X) (CIK X)'."""
    efts_body = json.dumps({
        "hits": {
            "total": {"value": 2},
            "hits": [
                {
                    "_id": "0001448900-26-000001:a.htm",
                    "_source": {
                        "ciks": ["0001448900"],
                        "display_names": ["Acme Holdings Inc (ACME) (CIK 0001448900)"],
                        "form": "10-K",
                        "file_date": "2026-03-01",
                        "adsh": "0001448900-26-000001",
                    },
                },
                {
                    "_id": "0001070985-26-000002:b.htm",
                    "_source": {
                        "ciks": ["0001070985"],
                        "display_names": ["Plain Name Without CIK"],
                        "form": "10-Q",
                        "file_date": "2026-04-01",
                        "adsh": "0001070985-26-000002",
                    },
                },
            ],
        }
    })
    rows = sec._parse_efts(efts_body, '"Acme"', None)
    caveat = rows[0].meta["entity_caveat"]
    assert "(CIK 0001448900) (CIK 0001448900)" not in caveat
    assert caveat.count("0001448900") == 1
    assert "Plain Name Without CIK (CIK 0001070985)" in caveat

    # Direct CIK submissions lookup must not duplicate CIK in searched/corpus/query/title
    monkeypatch.setenv("PROVISO_CONTACT_EMAIL", "test@proviso-research.dev")
    sub_body = json.dumps({
        "cik": "0001448900",
        "name": "Acme Holdings Inc (CIK 0001448900)",
        "filings": {
            "recent": {
                "accessionNumber": ["0001448900-26-000001"],
                "form": ["10-K"],
                "filingDate": ["2026-03-01"],
                "reportDate": ["2025-12-31"],
                "primaryDocument": ["a.htm"],
                "primaryDocDescription": ["10-K"],
            }
        },
    })
    monkeypatch.setattr(core_http, "fetch", lambda *a, **k: (sub_body, None))
    with Store(tmp_path / "sec.db") as st:
        out = sec.submissions("0001448900", store=st, limiter=Limiter(st), use_cache=False)
        assert isinstance(out, Hit)
        assert out.query.count("0001448900") == 1
        assert out.probes[0].corpus.count("0001448900") == 1
        assert out.results[0].title.count("0001448900") == 1


def test_web_snippets_strip_html_tags_and_preserve_plain_text(tmp_path, monkeypatch):
    """Web snippets strip <strong> and other HTML tags, decode entities, and preserve non-HTML < / >."""
    assert core_extract.strip_html_tags("The <strong>Acme</strong> &amp; <em>Beta</em> &#x27;deal&#x27;") == (
        "The Acme & Beta 'deal'"
    )
    assert core_extract.strip_html_tags("budget < $5M and > $1M") == "budget < $5M and > $1M"
    assert core_extract.strip_html_tags("Line one<br/>Line two") == "Line one Line two"

    brave_body = json.dumps({
        "type": "search",
        "web": {
            "results": [
                {
                    "url": "https://example.org/article",
                    "title": "<strong>Acme</strong> &amp; Associates",
                    "description": "Report on <strong>Acme Corp</strong>&#x27;s contract (budget &lt; $5M).",
                }
            ]
        },
    })
    brave_rows = web_engine._parse_brave(brave_body)
    assert "<strong>" not in brave_rows[0].snippet
    assert "</strong>" not in brave_rows[0].snippet
    assert "<strong>" not in brave_rows[0].title
    assert brave_rows[0].title == "Acme & Associates"
    assert brave_rows[0].snippet == "Report on Acme Corp's contract (budget < $5M)."

    mwmbl_rows = web_engine._parse_mwmbl(json.dumps([
        {
            "url": "https://ex.org/m",
            "title": [{"value": "<strong>Mwmbl</strong> Title", "is_bold": True}],
            "extract": "Extract with <strong>bold</strong> &amp; text",
            "source": "mwmbl",
        }
    ]))
    assert mwmbl_rows[0].title == "Mwmbl Title"
    assert mwmbl_rows[0].snippet == "Extract with bold & text"

    serper_rows = web_engine._parse_serper(json.dumps({
        "organic": [{"link": "https://ex.org/s", "title": "<b>Hit</b>", "snippet": "Found <strong>match</strong> here"}]
    }))
    assert serper_rows[0].title == "Hit"
    assert serper_rows[0].snippet == "Found match here"

    tavily_rows = web_engine._parse_tavily(json.dumps({
        "results": [{"url": "https://ex.org/t", "title": "<em>Title</em>", "content": "Text with <strong>bold</strong>"}]
    }))
    assert tavily_rows[0].title == "Title"
    assert tavily_rows[0].snippet == "Text with bold"

    # SearXNG also strips HTML tags from snippets
    monkeypatch.setattr(
        sx_engine,
        "fetch",
        lambda url, **kw: (
            json.dumps({"engines": [{"name": "google", "enabled": True, "categories": ["general"]}]})
            if url.endswith("/config")
            else json.dumps({
                "results": [{
                    "url": "https://ex.org/sx",
                    "title": "<strong>SX</strong>",
                    "content": "Snippet with <strong>tag</strong> &amp; text",
                    "engines": ["google"],
                }],
                "unresponsive_engines": [],
            }),
            None,
        ),
    )
    with Store(tmp_path / "sx.db") as st:
        sx_out = sx_engine.search("test", base="http://127.0.0.1:8888", store=st, limiter=Limiter(st), use_cache=False)
        assert isinstance(sx_out, Hit)
        assert "<strong>" not in sx_out.results[0].snippet
        assert sx_out.results[0].snippet == "Snippet with tag & text"
        assert sx_out.results[0].title == "SX"
