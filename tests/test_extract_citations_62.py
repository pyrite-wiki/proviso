"""Citation-grade extract tests: PDF pages, text-mode footer, honest provenance, merged windows, regex warnings (#62)."""
from __future__ import annotations

import hashlib
import json
import re

from proviso import cli
from proviso.core import extract, http as core_http, pdf
from proviso.core.limits import Limiter
from proviso.core.store import Store


def _write_fake_pdf(tmp_path, name: str = "filing.pdf") -> tuple:
    pdf_bytes = b"%PDF-1.7\n%stub-pdf-bytes\n" + b"0" * 64
    p = tmp_path / name
    p.write_bytes(pdf_bytes)
    return p, hashlib.sha256(pdf_bytes).hexdigest()


def test_pdf_match_reports_page_number_and_cli_shows_p_n(tmp_path, monkeypatch, capsys):
    """A match on page 3 reports `page == 3` in JSON/extract_target and `p.3` in CLI text output."""
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "p3.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(tmp_path / "arch"))
    pdf_path, _sha = _write_fake_pdf(tmp_path, "brief.pdf")

    page1 = "Page one introductory summary. " * 10
    page2 = "Page two procedural background. " * 10
    page3 = "Page three findings: Award 70CDCR26FR0000001 totaled $313,769,023. " * 4
    fake_text = f"{page1}\f{page2}\f{page3}\f"
    monkeypatch.setattr(pdf, "text_layer", lambda p, timeout=120: fake_text)

    with Store(tmp_path / "st.db") as st:
        res = extract.extract_target(
            str(pdf_path),
            store=st,
            limiter=Limiter(st),
            grep_patterns=["70CDCR26FR0000001"],
        )
    assert res.get("outcome") is None
    json_payload = extract.build_extract_json_payload(str(pdf_path), res)
    matches = [m for m in json_payload["matches"] if m["pattern"] != "__truncated__"]
    assert len(matches) == 1
    assert matches[0]["page"] == 3
    assert all(s["page"] == 3 for s in matches[0]["spans"])
    assert fake_text[matches[0]["start_char"]:matches[0]["end_char"]] == "70CDCR26FR0000001"

    rc = cli.main(["extract", str(pdf_path), "--grep", "70CDCR26FR0000001"])
    out = capsys.readouterr().out
    assert rc == cli.EXIT_HIT
    assert "[70CDCR26FR0000001] p.3" in out


def test_overlapping_and_touching_match_windows_merge_into_one_match(tmp_path, monkeypatch):
    """Two hits inside one window merge into a single match with 2 spans; disjoint windows stay separate."""
    pdf_path, _sha = _write_fake_pdf(tmp_path, "merged.pdf")
    body = (
        ("Introductory text. " * 15)
        + "First TARGET_ID appears here, and soon after TARGET_ID appears again."
        + (" Trailing text. " * 30)
        + "Much later on the same page TARGET_ID appears far away."
        + (" Ending text. " * 15)
    )
    monkeypatch.setattr(pdf, "text_layer", lambda p, timeout=120: body)

    with Store(tmp_path / "st.db") as st:
        res = extract.extract_target(
            str(pdf_path),
            store=st,
            limiter=Limiter(st),
            grep_patterns=["TARGET_ID"],
        )
    matches = [m for m in res["payload"]["matches"] if m["pattern"] != "__truncated__"]
    assert len(matches) == 2
    assert len(matches[0]["spans"]) == 2
    assert [s["match"] for s in matches[0]["spans"]] == ["TARGET_ID", "TARGET_ID"]
    assert matches[0]["spans"][0]["start_char"] < matches[0]["spans"][1]["start_char"]
    assert len(matches[1]["spans"]) == 1

    # Boundary check: touching windows (a2 == b1) merge; 1-char gap (a2 == b1 + 1) does not.
    touching = ("a" * 20) + "HIT" + ("b" * 20) + "HIT" + ("c" * 20)
    # context_chars=10 -> hit1 window [10, 33], hit2 starts at 43 -> window [33, 56] (touches at 33)
    m_touch = extract.grep(touching, ["HIT"], context_chars=10, is_html=False)
    assert len(m_touch) == 1
    assert len(m_touch[0]["spans"]) == 2

    disjoint = ("a" * 20) + "HIT" + ("b" * 21) + "HIT" + ("c" * 20)
    # context_chars=10 -> hit1 window [10, 33], hit2 starts at 44 -> window [34, 57] (gap of 1)
    m_sep = extract.grep(disjoint, ["HIT"], context_chars=10, is_html=False)
    assert len(m_sep) == 2
    assert len(m_sep[0]["spans"]) == 1 and len(m_sep[1]["spans"]) == 1


def test_text_mode_provenance_footer_for_text_layer_ocr_and_archived_url(tmp_path, monkeypatch, capsys):
    """CLI text output prints provenance footer with sha256, capture_id, ISO UTC retrieved, and text kind."""
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "footer.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(tmp_path / "arch"))
    pdf_path, expected_sha = _write_fake_pdf(tmp_path, "report.pdf")

    # 1. Text-layer local PDF
    monkeypatch.setattr(
        pdf,
        "text_layer",
        lambda p, timeout=120: "Contract 70CDCR26FR0000001 details. " * 20,
    )
    rc = cli.main(["extract", str(pdf_path), "--grep", "70CDCR26FR0000001"])
    out = capsys.readouterr().out
    assert rc == cli.EXIT_HIT
    footer_lines = [ln for ln in out.splitlines() if ln.startswith("source: ") and "sha256:" in ln]
    assert len(footer_lines) == 1
    footer = footer_lines[0]
    assert f"source: {pdf_path}" in footer
    assert f"sha256: {expected_sha}" in footer
    assert "capture: -" in footer
    assert re.search(r"retrieved: \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", footer)
    assert footer.endswith("text: text-layer")

    # 2. OCR PDF: footer shows `text: OCR`, and existing NOT verbatim warning stays intact
    monkeypatch.setattr(pdf, "text_layer", lambda p, timeout=120: "  ")
    monkeypatch.setattr(
        pdf,
        "ocr",
        lambda *a, **k: (
            "Scanned contract 70CDCR26FR0000001 text on page one.",
            {
                "ocr": True,
                "verbatim_text_layer": False,
                "human_verified": False,
                "pages_ocred": 1,
                "page_cap": 50,
                "dpi": 300,
                "caution": "OCR text is NOT verbatim.",
            },
        ),
    )
    rc_ocr = cli.main(["extract", str(pdf_path), "--grep", "70CDCR26FR0000001"])
    captured_ocr = capsys.readouterr()
    assert rc_ocr == cli.EXIT_HIT
    assert "NOT verbatim" in captured_ocr.out
    assert "NOT verbatim" in captured_ocr.err
    ocr_footer = [ln for ln in captured_ocr.out.splitlines() if ln.startswith("source: ") and "sha256:" in ln]
    assert len(ocr_footer) == 1
    assert f"sha256: {expected_sha}" in ocr_footer[0]
    assert ocr_footer[0].endswith("text: OCR")

    # 3. Remote archived URL includes real capture_id and `text: HTML`
    html_bytes = (
        "<html><body><main><p>"
        + "Procurement record 70CDCR26FR0000001 approved by committee. " * 10
        + "</p></main></body></html>"
    ).encode("utf-8")
    html_sha = hashlib.sha256(html_bytes).hexdigest()
    monkeypatch.setattr(core_http, "fetch", lambda url, **kw: (html_bytes, None))
    rc_html = cli.main(["extract", "https://example.gov/filing.html", "--grep", "70CDCR26FR0000001"])
    out_html = capsys.readouterr().out
    assert rc_html == cli.EXIT_HIT
    html_footer = [ln for ln in out_html.splitlines() if ln.startswith("source: ") and "sha256:" in ln]
    assert len(html_footer) == 1
    assert f"sha256: {html_sha}" in html_footer[0]
    assert f"capture: {html_sha[:12]}" in html_footer[0]
    assert html_footer[0].endswith("text: HTML")


def test_honest_verbatim_text_layer_and_deprecated_human_verified(tmp_path, monkeypatch):
    """`verbatim_text_layer` is True for text-layer and HTML, False for OCR; `human_verified` is False everywhere."""
    pdf_path, _sha = _write_fake_pdf(tmp_path, "honest.pdf")
    html_path = tmp_path / "page.html"
    html_path.write_text(
        "<html><body><main><p>" + "Verbatim HTML record body. " * 20 + "</p></main></body></html>",
        encoding="utf-8",
    )

    with Store(tmp_path / "st.db") as st:
        lim = Limiter(st)

        # Text-layer PDF
        monkeypatch.setattr(pdf, "text_layer", lambda p, timeout=120: "Verbatim embedded PDF text. " * 20)
        tl_res = extract.extract_target(str(pdf_path), store=st, limiter=lim, want_text=True)
        tl_prov = tl_res["payload"]["provenance"]
        assert tl_prov["verbatim_text_layer"] is True
        assert tl_prov["human_verified"] is False
        assert tl_prov["ocr"] is False

        # OCR PDF
        monkeypatch.setattr(pdf, "text_layer", lambda p, timeout=120: "")
        monkeypatch.setattr(
            pdf,
            "ocr",
            lambda *a, **k: (
                "OCR output text from scan.",
                {
                    "ocr": True,
                    "verbatim_text_layer": False,
                    "human_verified": False,
                    "pages_ocred": 1,
                    "page_cap": 50,
                    "dpi": 300,
                    "caution": "OCR text is NOT verbatim.",
                },
            ),
        )
        ocr_res = extract.extract_target(str(pdf_path), store=st, limiter=lim, want_text=True)
        ocr_prov = ocr_res["payload"]["provenance"]
        assert ocr_prov["verbatim_text_layer"] is False
        assert ocr_prov["human_verified"] is False
        assert ocr_prov["ocr"] is True
        assert "NOT verbatim" in ocr_prov["caution"]

        # HTML document
        html_res = extract.extract_target(str(html_path), store=st, limiter=lim, want_text=True)
        html_prov = html_res["payload"]["provenance"]
        assert html_prov["verbatim_text_layer"] is True
        assert html_prov["human_verified"] is False


def test_invalid_regex_warns_in_payload_and_cli_stderr_while_searching_literally(tmp_path, monkeypatch, capsys):
    """`--grep "("` adds `pattern_warnings`, warns on CLI stderr, and still matches literal `(`."""
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "rx.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(tmp_path / "arch"))
    doc = tmp_path / "clause.txt"
    doc.write_text("Section 4(a) governs procurement oversight and reporting.", encoding="utf-8")

    expected_warning = "'(' is not a valid regex; searched as a literal string"

    with Store(tmp_path / "st.db") as st:
        res = extract.extract_target(str(doc), store=st, limiter=Limiter(st), grep_patterns=["("])
    assert res["payload"]["pattern_warnings"] == [expected_warning]
    matches = [m for m in res["payload"]["matches"] if m["pattern"] != "__truncated__"]
    assert len(matches) == 1
    assert matches[0]["match"] == "("
    json_out = extract.build_extract_json_payload(str(doc), res)
    assert json_out["pattern_warnings"] == [expected_warning]

    # CLI text mode emits warning on stderr and still prints literal match on stdout
    rc = cli.main(["extract", str(doc), "--grep", "("])
    cap = capsys.readouterr()
    assert rc == cli.EXIT_HIT
    assert expected_warning in cap.err
    assert "[(]" in cap.out

    # CLI --json mode carries `pattern_warnings` and matches literally
    rc_json = cli.main(["--json", "extract", str(doc), "--grep", "("])
    json_cap = capsys.readouterr()
    assert rc_json == cli.EXIT_HIT
    cli_json = json.loads(json_cap.out)
    assert cli_json["pattern_warnings"] == [expected_warning]
    assert cli_json["matches"][0]["match"] == "("

    # Valid regex omits `pattern_warnings`
    with Store(tmp_path / "st2.db") as st2:
        ok_res = extract.extract_target(str(doc), store=st2, limiter=Limiter(st2), grep_patterns=[r"Section \d"])
    assert "pattern_warnings" not in ok_res["payload"]


def test_html_extraction_has_no_page_key(tmp_path, monkeypatch, capsys):
    """HTML grep matches must omit the `page` key in JSON and omit `p.N` in CLI text mode."""
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "html.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(tmp_path / "arch"))
    html_file = tmp_path / "minutes.html"
    html_file.write_text(
        "<html><body><main><p>"
        + "First section text. " * 15
        + "\fSecond section mentions 70CDCR26FR0000001 explicitly."
        + "</p></main></body></html>",
        encoding="utf-8",
    )

    with Store(tmp_path / "st.db") as st:
        res = extract.extract_target(
            str(html_file),
            store=st,
            limiter=Limiter(st),
            grep_patterns=["70CDCR26FR0000001"],
        )
    json_payload = extract.build_extract_json_payload(str(html_file), res)
    matches = [m for m in json_payload["matches"] if m["pattern"] != "__truncated__"]
    assert len(matches) == 1
    assert "page" not in matches[0]
    assert all("page" not in s for s in matches[0]["spans"])

    rc = cli.main(["extract", str(html_file), "--grep", "70CDCR26FR0000001"])
    out = capsys.readouterr().out
    assert rc == cli.EXIT_HIT
    assert "[70CDCR26FR0000001] ..." in out
    assert "[70CDCR26FR0000001] p." not in out
