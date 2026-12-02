"""CLI and MCP parity regressions for GitHub issue #54.

Covers:
1. FEC missing cycles refused with USAGE_ERROR across MCP, CLI, and runner (no silent 2024 default).
2. Shared per-source preflight validation gives matching USAGE_ERROR messages on CLI and MCP.
3. MCP (and CLI --json) trimming emits `trimmed` and `corpus_total_reported: false` when uncounted.
4. CLI absorbs per-source min-interval spacing by default (`--no-wait` restores immediate RateLimited).
5. `extract` max_chars difference documented in MCP tool description and CLI help.
"""
from __future__ import annotations

import json
from pathlib import Path
import time

import pytest

from proviso import cli, mcp_server
from proviso.core import investigate
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Blocker, Coverage, Hit, RateLimited, Result
from proviso.core.store import Store


# ---------------------------------------------------------------------------
# 1. FEC cycle requirement: no silent 2024 default
# ---------------------------------------------------------------------------

def test_fec_missing_cycles_refused_in_mcp_cli_and_runner(tmp_path, monkeypatch, capsys):
    from proviso.sources import fec

    def _boom(*a, **kw):
        raise AssertionError("FEC source must not be called when cycles is missing")

    monkeypatch.setattr(fec, "lookup_committee", _boom)
    monkeypatch.setattr(fec, "between", _boom)

    with Store(tmp_path / "fec.db") as st:
        lim = Limiter(st)

        # MCP without cycles -> AccessBlocker(usage-error), never defaults to 2024
        for opts in (
            {"committee": "Acme PAC"},
            {"from_committee": "C00000001", "to_committee": "C00000002"},
            {"committee": "Acme PAC", "cycles": ""},
            {"committee": "Acme PAC", "cycles": []},
        ):
            res = mcp_server.call_mcp_tool(
                "proviso_search",
                {"source": "fec", "query": "", "options": opts},
                store=st,
                limiter=lim,
            )
            assert res["isError"] is False
            payload = json.loads(res["content"][0]["text"])
            assert payload["outcome"] == "AccessBlocker"
            assert payload["mechanism"] == "usage-error"
            assert "cycles" in payload["detail"].lower()
            assert "2024" in payload["detail"]
            assert "2020-2024" in payload["detail"]

        # Direct runner invocation also refuses missing cycles with USAGE_ERROR
        out_direct = investigate.run_single_source(
            "fec",
            "",
            extra={"committee": "Acme PAC"},
            store=st,
            limiter=lim,
        )
        assert isinstance(out_direct, AccessBlocker)
        assert out_direct.mechanism is Blocker.USAGE_ERROR
        assert out_direct.detail == payload["detail"]

    # CLI gives exit 2 with the exact same message stem
    rc = cli.main(["fec", "--committee", "Acme PAC"])
    assert rc == cli.EXIT_USAGE
    cli_err = capsys.readouterr().err.strip()
    assert cli_err == payload["detail"]

    # CLI --json gives exit 2 and matching JSON AccessBlocker
    rc_json = cli.main(["--json", "fec", "--committee", "Acme PAC"])
    assert rc_json == cli.EXIT_USAGE
    cli_json = json.loads(capsys.readouterr().out)
    assert cli_json["outcome"] == "AccessBlocker"
    assert cli_json["mechanism"] == "usage-error"
    assert cli_json["detail"] == payload["detail"]


def test_fec_explicit_cycles_string_and_list_still_dispatch(tmp_path, monkeypatch):
    from proviso.sources import fec

    seen: list[tuple[str, int, int]] = []

    def _fake_lookup(name, c_from, c_to, **kw):
        seen.append((name, c_from, c_to))
        return Hit(
            query=name,
            coverage=Coverage(queried=["fec"], responsive=["fec"]),
            results=[Result(url="https://www.fec.gov/data/committee/C00000001/", title=name, source="fec")],
        )

    monkeypatch.setattr(fec, "lookup_committee", _fake_lookup)

    with Store(tmp_path / "fec_ok.db") as st:
        lim = Limiter(st)
        r1 = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "fec", "options": {"committee": "Acme", "cycles": "2020-2024"}},
            store=st,
            limiter=lim,
        )
        assert json.loads(r1["content"][0]["text"])["outcome"] == "Hit"

        r2 = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "fec", "options": {"committee": "Acme", "cycles": [2022, 2024]}},
            store=st,
            limiter=lim,
        )
        assert json.loads(r2["content"][0]["text"])["outcome"] == "Hit"

    assert seen == [("Acme", 2020, 2024), ("Acme", 2022, 2024)]


# ---------------------------------------------------------------------------
# 2. Shared preflight validation parity across CLI and MCP
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("source", "cli_argv", "mcp_args", "expected_fragment"),
    [
        (
            "courtlistener",
            ["courtlistener", "--court", "dcd"],
            {"source": "courtlistener", "query": "", "options": {"court": "dcd"}},
            "courtlistener needs a query",
        ),
        (
            "usaspending",
            ["usaspending", "--agency", "ICE"],
            {"source": "usaspending", "query": "", "options": {"agency": "ICE"}},
            "usaspending needs a recipient name",
        ),
        (
            "epa",
            ["epa", "--violators-only"],
            {"source": "epa", "query": "", "options": {"violators_only": True}},
            "epa needs a facility name query",
        ),
        (
            "sec",
            ["sec", "--forms", "10-K"],
            {"source": "sec", "query": "", "options": {"forms": "10-K"}},
            "sec needs a query",
        ),
        (
            "gleif",
            ["gleif", "--country", "US"],
            {"source": "gleif", "query": "", "options": {"country": "US"}},
            "gleif needs a query",
        ),
        (
            "lda",
            ["lda", "--year", "2024"],
            {"source": "lda", "query": "", "options": {"year": 2024}},
            "lda needs --client and/or --registrant",
        ),
    ],
)
def test_preflight_parity_cli_and_mcp(
    source, cli_argv, mcp_args, expected_fragment, tmp_path, capsys
):
    rc = cli.main(cli_argv)
    assert rc == cli.EXIT_USAGE
    cli_err = capsys.readouterr().err.strip()
    assert expected_fragment in cli_err

    rc_json = cli.main(["--json", *cli_argv])
    assert rc_json == cli.EXIT_USAGE
    cli_json = json.loads(capsys.readouterr().out)
    assert cli_json["outcome"] == "AccessBlocker"
    assert cli_json["mechanism"] == "usage-error"
    assert cli_json["detail"] == cli_err

    with Store(tmp_path / f"pf_{source}.db") as st:
        res = mcp_server.call_mcp_tool(
            "proviso_search",
            mcp_args,
            store=st,
            limiter=Limiter(st),
        )
        assert res["isError"] is False
        mcp_payload = json.loads(res["content"][0]["text"])
        assert mcp_payload["outcome"] == "AccessBlocker"
        assert mcp_payload["mechanism"] == "usage-error"
        assert mcp_payload["detail"] == cli_err


def test_preflight_oscn_requires_county_or_case_on_both_cli_and_mcp(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PROVISO_ENABLED_PACKS", "us-state-local")

    rc = cli.main(["oscn", "--lname", "Mercer"])
    assert rc == cli.EXIT_USAGE
    cli_err = capsys.readouterr().err.strip()
    assert "--county is required" in cli_err

    with Store(tmp_path / "pf_oscn.db") as st:
        res = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "oscn", "query": "", "options": {"lname": "Mercer"}},
            store=st,
            limiter=Limiter(st),
        )
        assert res["isError"] is False
        mcp_payload = json.loads(res["content"][0]["text"])
        assert mcp_payload["outcome"] == "AccessBlocker"
        assert mcp_payload["mechanism"] == "usage-error"
        assert mcp_payload["detail"] == cli_err


def test_preflight_does_not_overreject_valid_aliases_or_lda_query(tmp_path, monkeypatch):
    from proviso.core.preflight import validate_source_options

    assert validate_source_options("epa", "", {"zip": "20500"}) is None
    assert validate_source_options("sec", "", {"cik": "0001070985"}) is None
    assert validate_source_options("usaspending", "", {"modifications": "CONT_AWD_1"}) is None
    assert validate_source_options("samgov", "", {"opp_id": "abc123"}) is None
    assert validate_source_options("oscn", "", {"court": "caddo", "lname": "Mercer"}) is None
    assert validate_source_options("lda", "Purdue Pharma", {}) is None
    assert validate_source_options("openalex", "", {"retracted_only": True}) is None


# ---------------------------------------------------------------------------
# 3. MCP (and CLI --json) trimming metadata
# ---------------------------------------------------------------------------

def test_mcp_and_cli_json_trimming_metadata(tmp_path, monkeypatch, capsys):
    uncounted_results = [
        Result(url=f"https://example.org/doc/{i}", title=f"Doc {i}", snippet="s", source="gdelt")
        for i in range(6)
    ]
    uncounted_hit = Hit(
        query="detention",
        coverage=Coverage(queried=["gdelt"], responsive=["gdelt"]),
        results=list(uncounted_results),
    )

    monkeypatch.setattr(investigate, "run_single_source", lambda *a, **kw: Hit(
        query=uncounted_hit.query,
        coverage=uncounted_hit.coverage,
        results=list(uncounted_results),
    ))

    with Store(tmp_path / "trim.db") as st:
        lim = Limiter(st)

        # Trimmed uncounted list -> trimmed + corpus_total_reported=False
        res = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "gdelt", "query": "detention", "limit": 2, "use_cache": False},
            store=st,
            limiter=lim,
        )
        assert res["isError"] is False
        payload = json.loads(res["content"][0]["text"])
        assert len(payload["results"]) == 2
        assert payload["trimmed"] == {"shown": 2, "fetched": 6}
        assert payload["corpus_total_reported"] is False
        assert "total_matches" not in payload

        # CLI --json emits identical trimming metadata
        rc = cli._emit(uncounted_hit, as_json=True, limit=2)
        assert rc == cli.EXIT_HIT
        cli_payload = json.loads(capsys.readouterr().out)
        assert cli_payload["trimmed"] == {"shown": 2, "fetched": 6}
        assert cli_payload["corpus_total_reported"] is False

        # Untrimmed list -> no `trimmed` key
        res_full = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "gdelt", "query": "detention", "limit": 10, "use_cache": False},
            store=st,
            limiter=lim,
        )
        full_payload = json.loads(res_full["content"][0]["text"])
        assert len(full_payload["results"]) == 6
        assert "trimmed" not in full_payload
        assert "corpus_total_reported" not in full_payload

        # Trimmed COUNTED list (total_matches present) -> trimmed present, no corpus_total_reported=False
        counted_results = [
            Result(
                url=f"https://example.org/award/{i}",
                title=f"Award {i}",
                snippet="s",
                source="usaspending",
                meta={"total_matches": 42},
            )
            for i in range(6)
        ]
        monkeypatch.setattr(investigate, "run_single_source", lambda *a, **kw: Hit(
            query="CoreCivic",
            coverage=Coverage(queried=["usaspending"], responsive=["usaspending"]),
            results=list(counted_results),
        ))
        res_cnt = mcp_server.call_mcp_tool(
            "proviso_search",
            {"source": "usaspending", "query": "CoreCivic", "limit": 2, "use_cache": False},
            store=st,
            limiter=lim,
        )
        cnt_payload = json.loads(res_cnt["content"][0]["text"])
        assert len(cnt_payload["results"]) == 2
        assert cnt_payload["total_matches"] == 42
        assert cnt_payload["trimmed"] == {"shown": 2, "fetched": 6}
        assert "corpus_total_reported" not in cnt_payload


# ---------------------------------------------------------------------------
# 4. CLI default spacing absorption vs --no-wait and budget windows
# ---------------------------------------------------------------------------

@pytest.mark.real_spacing
def test_cli_default_waits_out_spacing_and_no_wait_returns_rate_limited(monkeypatch, capsys):
    from proviso.sources import gdelt

    def _stub_gdelt_search(query, *, store=None, limiter=None, **kw):
        ok, retry, why = limiter.reserve("gdelt")
        if not ok:
            return RateLimited(
                query=query,
                coverage=Coverage(queried=["gdelt"], rate_limited=["gdelt"]),
                source="gdelt",
                retry_after_s=retry,
                detail=why,
            )
        return Hit(
            query=query,
            coverage=Coverage(queried=["gdelt"], responsive=["gdelt"]),
            results=[Result(url="https://example.org/1", title="Hit 1", source="gdelt")],
        )

    monkeypatch.setattr(gdelt, "search", _stub_gdelt_search)

    # Seed one call right now so the next call hits gdelt's 0.5s min_interval_s.
    with Store() as st:
        st.record_call("gdelt")

    # Default CLI absorbs the 0.5s spacing gap and returns Hit (not RateLimited).
    t0 = time.monotonic()
    rc_default = cli.main(["gdelt", "border surveillance", "--no-cache"])
    elapsed_default = time.monotonic() - t0
    capsys.readouterr()
    assert rc_default == cli.EXIT_HIT
    assert elapsed_default >= 0.3

    # --no-wait (before or after subcommand) restores immediate RateLimited.
    with Store() as st:
        st.record_call("gdelt")
    t1 = time.monotonic()
    rc_nowait_pre = cli.main(["--no-wait", "gdelt", "border surveillance", "--no-cache"])
    elapsed_nowait = time.monotonic() - t1
    capsys.readouterr()
    assert rc_nowait_pre == cli.EXIT_RATE_LIMITED
    assert elapsed_nowait < 0.4

    with Store() as st:
        st.record_call("gdelt")
    rc_nowait_post = cli.main(["gdelt", "border surveillance", "--no-cache", "--no-wait"])
    capsys.readouterr()
    assert rc_nowait_post == cli.EXIT_RATE_LIMITED

    # Budget window saturation (20 calls in 60s window for gdelt) still returns RateLimited immediately.
    with Store() as st:
        for _ in range(25):
            st.record_call("gdelt")
    t2 = time.monotonic()
    rc_window = cli.main(["gdelt", "border surveillance", "--no-cache"])
    elapsed_window = time.monotonic() - t2
    capsys.readouterr()
    assert rc_window == cli.EXIT_RATE_LIMITED
    assert elapsed_window < 1.0


# ---------------------------------------------------------------------------
# 5. Documentation parity: extract max_chars, CLI help, and byte-identical SKILL.md
# ---------------------------------------------------------------------------

def test_extract_max_chars_and_wait_docs_parity(capsys):
    tools = {t["name"]: t for t in mcp_server.list_mcp_tools()}
    ex_tool = tools["proviso_extract"]
    assert "12000" in ex_tool["description"]
    assert "context window" in ex_tool["description"].lower()
    assert "context window" in ex_tool["inputSchema"]["properties"]["max_chars"]["description"].lower()

    with pytest.raises(SystemExit) as exc_ex:
        cli.main(["extract", "--help"])
    assert exc_ex.value.code == 0
    ex_help = capsys.readouterr().out
    assert "12000" in ex_help
    assert "context window" in ex_help.lower()

    with pytest.raises(SystemExit) as exc_top:
        cli.main(["--help"])
    assert exc_top.value.code == 0
    top_help = capsys.readouterr().out
    assert "--no-wait" in top_help
    assert "default" in top_help.lower()

    root = Path(__file__).resolve().parent.parent
    skill_a = (root / "skills" / "proviso-usage" / "SKILL.md").read_bytes()
    skill_b = (root / "proviso" / "_skills" / "proviso-usage" / "SKILL.md").read_bytes()
    assert skill_a == skill_b
    skill_txt = skill_a.decode("utf-8")
    assert "--no-wait" in skill_txt
    assert "absorbed automatically" in skill_txt
