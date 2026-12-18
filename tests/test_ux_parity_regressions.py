"""Regression tests for gate ui paste/oscn, extract --tables/--out, courtlistener/Store.put/SOURCE_OPTIONS, and total --json/--out CLI error envelopes."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from proviso import cli
from proviso.core import builtin_specs, gate_page, gateui, gates, investigate, limits, registry
from proviso.core.limits import Limiter, effective_policy
from proviso.core.results import Coverage, Probe, VerifiedAbsence
from proviso.core.store import Store
from proviso.sources import oscn


# ---------------------------------------------------------------------------
# 1. gate ui HTML paste collision & oscn urlencode / plain-text fallback
# ---------------------------------------------------------------------------


def test_gate_page_paste_js_captures_text_html_alongside_plain_text():
    rendered = gate_page.render([
        {
            "token": "tok123",
            "url": "https://www.oscn.net/dockets/Results.aspx?db=caddo&lname=Mercer",
            "source": "oscn",
            "gate": "captcha",
            "capture": ["page HTML"],
            "seeking": "Mercer in Caddo County",
            "age": "just now",
            "also": [],
        }
    ])
    assert "getData('text/html')" in rendered
    assert "getData('text')" in rendered
    assert "extra.html = html" in rendered
    assert "extra.text = plain" in rendered


def test_gateui_select_resume_body_prefers_html_over_rendered_plain_text():
    plain = "CF-2013-00001\t01/15/2013\tMERCER, JANE"
    html_clip = (
        "<html><body><table><tr>"
        "<td><a href='GetCaseInformation.aspx?db=caddo&number=CF-2013-00001'>CF-2013-00001</a></td>"
        "<td>01/15/2013</td><td>MERCER, JANE</td>"
        "</tr></table></body></html>"
    )
    # When plain text is paired with clipboard text/html, prefer the HTML containing links.
    chosen = gateui._select_resume_body({"body": plain, "html": html_clip, "text": plain})
    assert chosen == html_clip

    # When user pasted raw HTML source into plain text (e.g. View Source), keep raw HTML.
    view_src_html = "<!doctype html><html><body><a href='GetCaseInformation.aspx?db=caddo&number=CF-2013-00001'>x</a></body></html>"
    highlighted = "<pre>&lt;html&gt;highlighted&lt;/html&gt;</pre>"
    assert gateui._select_resume_body({"body": view_src_html, "html": highlighted, "text": view_src_html}) == view_src_html


def test_oscn_urlencode_and_plain_text_fallback(tmp_path, monkeypatch):
    # 1. Query string building encodes special characters via urlencode()
    url = oscn._url("caddo", "O'Brien & Co", "Mary Jane", 2013)
    parsed = urlsplit(url)
    qs = parse_qs(parsed.query)
    assert qs["db"] == ["caddo"]
    assert qs["lname"] == ["O'Brien & Co"]
    assert qs["fname"] == ["Mary Jane"]
    assert qs["FiledDateL"] == ["1/1/2013"]
    assert qs["FiledDateH"] == ["12/31/2013"]
    assert "O'Brien & Co" not in parsed.query  # '&' and spaces must be percent-encoded

    # 2. Plain-text fallback parses tab-delimited and multiline copied OSCN rows
    tab_text = (
        "OSCN Case Search Results\n"
        "CF-2013-00001\t01/15/2013\tSTATE OF OKLAHOMA vs. MERCER, JANE\tMERCER, JANE\n"
        "CM-2014-00042\t03/22/2014\tSTATE OF OKLAHOMA vs. MERCER, JANE\tMERCER, JANE\n"
    )
    res_tab = oscn._parse_results(tab_text, "caddo")
    assert [r.meta["case_number"] for r in res_tab] == ["CF-2013-00001", "CM-2014-00042"]
    assert res_tab[0].meta["filed"] == "01/15/2013"
    assert res_tab[0].meta["party"] == "MERCER, JANE"

    multiline_text = (
        "CF-2013-00001\n"
        "01/15/2013\n"
        "MERCER, JANE\n"
    )
    res_ml = oscn._parse_results(multiline_text, "caddo")
    assert len(res_ml) == 1
    assert res_ml[0].meta["case_number"] == "CF-2013-00001"
    assert res_ml[0].meta["filed"] == "01/15/2013"

    # 3. Unrelated HTML page without links still yields [] (refused as unrecognised-response)
    assert oscn._parse_results("<html><body><p>Maintenance page CF-2013-00001</p></body></html>", "caddo") == []

    # 4. End-to-end gates.resume with plain-text OSCN copy-paste produces a Hit
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "oscn_plain.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(tmp_path / "arch"))
    with Store(tmp_path / "oscn_plain.db") as st:
        ah = gates.open_gate(
            st,
            source="oscn",
            url=oscn._url("caddo", "Mercer", "", 2013),
            query="Mercer caddo 2013",
        )
        pasted = tmp_path / "pasted.txt"
        pasted.write_text(tab_text + ("Mercer caddo " * 15), encoding="utf-8")
        out, err = gates.resume(st, ah.resume_token, [str(pasted)])
        assert err is None
        assert len(out.results) == 2


# ---------------------------------------------------------------------------
# 2. extract --tables terminal data rows & --out max_chars parity
# ---------------------------------------------------------------------------


def test_extract_tables_renders_data_rows_and_clipping_pointers(tmp_path, capsys):
    rows_html = "\n".join(
        f"<tr>" + "".join(f"<td>R{r}C{c}</td>" for c in range(10)) + "</tr>"
        for r in range(1, 13)
    )
    extra_tables = "\n".join(
        f"<table><tr><th>T{t}H</th></tr><tr><td>T{t}D</td></tr></table>"
        for t in range(2, 8)
    )
    doc = tmp_path / "tables.html"
    doc.write_text(
        f"<html><body><table><tr>"
        + "".join(f"<th>H{c}</th>" for c in range(10))
        + f"</tr>{rows_html}</table>{extra_tables}</body></html>",
        encoding="utf-8",
    )

    rc = cli.main(["extract", str(doc), "--tables"])
    assert rc == cli.EXIT_HIT
    out = capsys.readouterr().out
    assert "table 1: 13 rows" in out
    assert "H0 | H1" in out
    assert "R1C0 | R1C1" in out
    assert "(+2 more cols; use --json)" in out
    assert "(+3 more rows; use --json)" in out
    assert "(+2 more tables; use --json)" in out


def test_extract_out_matches_json_max_chars_behavior(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "ex.db"))
    big = tmp_path / "big.txt"
    big.write_text("A" * 15_000, encoding="utf-8")

    out_full = tmp_path / "full.json"
    rc_out = cli.main(["extract", str(big), "--text", "--out", str(out_full)])
    assert rc_out == cli.EXIT_HIT
    stdout_txt = capsys.readouterr().out
    assert "TRUNCATED for display" in stdout_txt
    assert "--out" in stdout_txt

    rc_json = cli.main(["extract", str(big), "--text", "--json"])
    assert rc_json == cli.EXIT_HIT
    json_payload = json.loads(capsys.readouterr().out)
    out_payload = json.loads(out_full.read_text(encoding="utf-8"))
    assert out_payload["truncated"] is False
    assert out_payload["returned_chars"] == 15_000
    assert out_payload["text"] == json_payload["text"]

    # Explicit --max-chars 200 truncates both --out and --json identically
    out_cap = tmp_path / "capped.json"
    rc_cap = cli.main(["extract", str(big), "--text", "--max-chars", "200", "--out", str(out_cap)])
    assert rc_cap == cli.EXIT_HIT
    _ = capsys.readouterr()
    cap_payload = json.loads(out_cap.read_text(encoding="utf-8"))
    assert cap_payload["truncated"] is True
    assert cap_payload["returned_chars"] == 200
    assert len(cap_payload["text"]) == 200


# ---------------------------------------------------------------------------
# 3. investigate courtlistener completeness, Store.put policy, dead SOURCE_OPTIONS
# ---------------------------------------------------------------------------


def test_investigate_unconfigured_courtlistener_marks_incomplete(tmp_path, monkeypatch):
    monkeypatch.delenv("COURTLISTENER_TOKEN", raising=False)
    monkeypatch.setenv("COURTLISTENER_TOKEN_FILE", str(tmp_path / "no-token"))

    def _absence(source_name, query, **kw):
        return VerifiedAbsence(
            query=query,
            coverage=Coverage(queried=[source_name], responsive=[source_name], indexes=[source_name]),
            searched=source_name,
            probes=[Probe(source=source_name, query=query, result_count=0, exact_match_supported=True)],
        )

    monkeypatch.setattr(investigate, "run_single_source", _absence)
    with Store(tmp_path / "inv_cl.db") as st:
        lim = Limiter(st)
        lim.wait_for_spacing = False
        rep = investigate.run_investigation(
            "Acme Corp",
            sources=["sec", "courtlistener"],
            store=st,
            limiter=lim,
            use_cache=False,
            max_workers=1,
        )

    assert rep["summary"]["is_complete"] is False
    assert "courtlistener" in rep["summary"]["incomplete_sources"]
    assert rep["summary"]["incomplete_sources"]["courtlistener"]["type"] == "NotConfigured"
    assert rep["outcome"] != "VerifiedAbsence"
    assert rep["outcome_counts"]["NotConfigured"] == 1

    # When courtlistener is NOT requested, investigation can still be complete
    with Store(tmp_path / "inv_sec.db") as st:
        lim = Limiter(st)
        lim.wait_for_spacing = False
        rep_sec = investigate.run_investigation(
            "Acme Corp",
            sources=["sec"],
            store=st,
            limiter=lim,
            use_cache=False,
            max_workers=1,
        )
    assert rep_sec["summary"]["is_complete"] is True
    assert rep_sec["outcome"] == "VerifiedAbsence"


@pytest.mark.parametrize(
    ("source_name", "policy_key"),
    [
        ("fedreg", "federal_register"),
        ("news", "news_rss"),
        ("propublica", "propublica_disclosures"),
    ],
)
def test_store_put_and_effective_policy_resolve_spec_policy_name(
    tmp_path, monkeypatch, source_name, policy_key
):
    monkeypatch.setitem(limits.POLICIES, policy_key, replace(limits.POLICIES[policy_key], cacheable=False))

    pol, _ = effective_policy(source_name)
    assert pol.cacheable is False
    assert pol.windows == limits.POLICIES[policy_key].windows

    with Store(tmp_path / f"{source_name}.db") as st:
        assert st.put("k-res", source_name, [{"url": "https://example.gov/1", "title": "T"}]) is False
        assert st.get("k-res") is None
        # Metadata writes remain exempt from cacheable=False
        assert st.put("k-meta", source_name, {"meta": 1}, is_metadata=True) is True
        assert st.get("k-meta") == {"meta": 1}


def test_builtin_specs_does_not_define_shadowed_source_options_block():
    src_text = Path(builtin_specs.__file__).read_text(encoding="utf-8")
    assert '"propublica": {}' not in src_text
    assert registry.SOURCE_OPTIONS is builtin_specs.SOURCE_OPTIONS
    assert "doc_type" in registry.SOURCE_OPTIONS["fedreg"]


# ---------------------------------------------------------------------------
# 4. Total --json and --out failure uniformity
# ---------------------------------------------------------------------------


def _assert_error_envelope(payload: dict, *, expected_outcome: str, expected_mechanism: str, expected_exit: int):
    assert payload["outcome"] == expected_outcome
    assert payload["mechanism"] == expected_mechanism
    assert payload["exit_code"] == expected_exit
    assert payload["message"]
    assert payload["error"] == payload["message"]


def test_cli_failures_emit_canonical_json_under_json_and_out(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "errs.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(tmp_path / "arch"))

    # 1. record missing
    out_rec = tmp_path / "err_record.json"
    rc = cli.main(["--json", "--out", str(out_rec), "record", "missing:123"])
    assert rc == cli.EXIT_NO_LOCAL_DATA
    cap = capsys.readouterr()
    assert cap.err == ""
    rec_payload = json.loads(cap.out)
    _assert_error_envelope(rec_payload, expected_outcome="NoLocalData", expected_mechanism="no-local-data", expected_exit=cli.EXIT_NO_LOCAL_DATA)
    assert json.loads(out_rec.read_text()) == rec_payload

    # --out only (human stderr preserved, JSON written to --out)
    out_rec_only = tmp_path / "err_record_only.json"
    rc2 = cli.main(["--out", str(out_rec_only), "record", "missing:123"])
    assert rc2 == cli.EXIT_NO_LOCAL_DATA
    cap2 = capsys.readouterr()
    assert "No record 'missing:123'" in cap2.err
    assert json.loads(out_rec_only.read_text())["outcome"] == "NoLocalData"

    # 2. gate get missing
    out_gg = tmp_path / "err_gate_get.json"
    assert cli.main(["--json", "--out", str(out_gg), "gate", "get", "missing-tok"]) == cli.EXIT_NO_LOCAL_DATA
    cap = capsys.readouterr()
    assert cap.err == ""
    _assert_error_envelope(json.loads(cap.out), expected_outcome="NoLocalData", expected_mechanism="no-local-data", expected_exit=cli.EXIT_NO_LOCAL_DATA)
    assert json.loads(out_gg.read_text())["token"] == "missing-tok"

    # 3. gate resume missing
    out_gr = tmp_path / "err_gate_resume.json"
    assert cli.main(["--json", "--out", str(out_gr), "gate", "resume", "missing-tok"]) == cli.EXIT_INTERNAL_ERROR
    cap = capsys.readouterr()
    assert cap.err == ""
    _assert_error_envelope(json.loads(cap.out), expected_outcome="InternalError", expected_mechanism="internal-error", expected_exit=cli.EXIT_INTERNAL_ERROR)
    assert json.loads(out_gr.read_text())["token"] == "missing-tok"

    # 4. extract file-not-found
    missing_file = tmp_path / "does_not_exist.pdf"
    out_ex = tmp_path / "err_extract.json"
    assert cli.main(["--json", "--out", str(out_ex), "extract", str(missing_file)]) == cli.EXIT_NO_LOCAL_DATA
    cap = capsys.readouterr()
    assert cap.err == ""
    ex_payload = json.loads(cap.out)
    _assert_error_envelope(ex_payload, expected_outcome="NoLocalData", expected_mechanism="no-local-data", expected_exit=cli.EXIT_NO_LOCAL_DATA)
    assert json.loads(out_ex.read_text()) == ex_payload

    # 5. unknown sources
    out_src = tmp_path / "err_sources.json"
    assert cli.main(["--json", "--out", str(out_src), "sources", "fedregg"]) == cli.EXIT_USAGE
    cap = capsys.readouterr()
    assert cap.err == ""
    src_payload = json.loads(cap.out)
    _assert_error_envelope(src_payload, expected_outcome="UsageError", expected_mechanism="usage-error", expected_exit=cli.EXIT_USAGE)
    assert "fedreg" in src_payload["did_you_mean"]
    assert json.loads(out_src.read_text()) == src_payload

    # 6. disabled optional pack (both direct subcommand and `sources <disabled>`)
    out_opt1 = tmp_path / "err_opt1.json"
    assert cli.main(["oscn", "--county", "caddo", "--lname", "Mercer", "--out", str(out_opt1)]) == cli.EXIT_USAGE
    cap = capsys.readouterr()
    assert "us-state-local" in cap.err
    opt1_payload = json.loads(out_opt1.read_text())
    _assert_error_envelope(opt1_payload, expected_outcome="UsageError", expected_mechanism="usage-error", expected_exit=cli.EXIT_USAGE)
    assert opt1_payload["disabled"] is True
    assert opt1_payload["pack"] == "us-state-local"

    out_opt2 = tmp_path / "err_opt2.json"
    assert cli.main(["--json", "--out", str(out_opt2), "sources", "oscn"]) == cli.EXIT_USAGE
    cap = capsys.readouterr()
    assert cap.err == ""
    opt2_payload = json.loads(cap.out)
    _assert_error_envelope(opt2_payload, expected_outcome="UsageError", expected_mechanism="usage-error", expected_exit=cli.EXIT_USAGE)
    assert opt2_payload["disabled"] is True
    assert json.loads(out_opt2.read_text()) == opt2_payload

    # 7. argparse errors under --out (both with and without --json)
    out_arg = tmp_path / "err_argparse.json"
    with pytest.raises(SystemExit) as exc:
        cli.main(["courtlistner", "x", "--out", str(out_arg)])
    assert exc.value.code == cli.EXIT_USAGE
    cap = capsys.readouterr()
    assert "courtlistner" in cap.err
    arg_payload = json.loads(out_arg.read_text())
    _assert_error_envelope(arg_payload, expected_outcome="UsageError", expected_mechanism="usage-error", expected_exit=cli.EXIT_USAGE)
    assert arg_payload["did_you_mean"] == ["courtlistener"]
