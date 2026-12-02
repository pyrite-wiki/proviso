"""Parity tests between stdlib `html.parser` and optional fast `lxml` HTML builder."""
from __future__ import annotations

import warnings

import pytest

from proviso.core import extract
from proviso.core.limits import Limiter
from proviso.core.store import Store


_IXBRL_HTML = """<?xml version="1.0" encoding="utf-8"?>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:ix="http://www.xbrl.org/2013/inlineXBRL">
<head><title>10-K Filing</title><script>window.x = 1;</script></head>
<body>
<header><nav>Top Global Navigation</nav></header>
<ix:header>
  <ix:hidden><ix:nonNumeric>0001070985 DEI SECRET HIDDEN TAXONOMY</ix:nonNumeric></ix:hidden>
  <ix:resources><xbrli:context id="c1">CTX</xbrli:context></ix:resources>
</ix:header>
<IX:HIDDEN>LEGACY HIDDEN BLOCK</IX:HIDDEN>
<main>
  <article>
    <header><h1>Annual Procurement Report</h1><p>By Jane Doe</p></header>
    <p>Contract 70CDCR26FR0000001 reported revenues of <ix:nonFraction name="us-gaap:Revenues">$313,769,023</ix:nonFraction> across facilities.</p>
    <p>Note: broken tags <br> stay readable without strict XML failure.</p>
  </article>
</main>
<footer>Footer Legal Disclaimer</footer>
</body>
</html>
"""


@pytest.fixture(
    params=[
        "html.parser",
        pytest.param(
            "lxml",
            marks=pytest.mark.skipif(not extract.has_lxml(), reason="lxml not installed"),
        ),
    ]
)
def html_parser_name(request) -> str:
    return request.param


def test_ixbrl_stripping_and_visible_text_parity(html_parser_name):
    """SEC iXBRL hidden blocks stay stripped while inline figures & article headers survive cleanly."""
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        txt = extract.page_text(_IXBRL_HTML, html_parser=html_parser_name)
        hits = extract.grep(_IXBRL_HTML, ["70CDCR26FR0000001", "SECRET"], html_parser=html_parser_name)
        ids = extract.identifiers(_IXBRL_HTML, html_parser=html_parser_name)

    assert "DEI SECRET HIDDEN TAXONOMY" not in txt
    assert "LEGACY HIDDEN BLOCK" not in txt
    assert "Top Global Navigation" not in txt
    assert "Footer Legal Disclaimer" not in txt
    assert "Annual Procurement Report" in txt
    assert "By Jane Doe" in txt
    assert "$313,769,023" in txt
    assert "70CDCR26FR0000001" in txt

    assert any(m["pattern"] == "70CDCR26FR0000001" for m in hits)
    assert not any(m["pattern"] == "SECRET" for m in hits)
    assert "70CDCR26FR0000001" in ids.get("federal_award", [])
    assert "$313,769,023" in ids.get("money", [])


def test_ixbrl_byte_identical_between_parsers():
    """When `lxml` is available, `html.parser` and `lxml` produce identical extracted outputs."""
    if not extract.has_lxml():
        pytest.skip("lxml not installed")
    assert extract.page_text(_IXBRL_HTML, html_parser="lxml") == extract.page_text(
        _IXBRL_HTML, html_parser="html.parser"
    )
    assert extract.grep(_IXBRL_HTML, ["70CDCR26FR0000001"], html_parser="lxml") == extract.grep(
        _IXBRL_HTML, ["70CDCR26FR0000001"], html_parser="html.parser"
    )
    assert extract.identifiers(_IXBRL_HTML, html_parser="lxml") == extract.identifiers(
        _IXBRL_HTML, html_parser="html.parser"
    )


def test_layout_and_data_table_parity(html_parser_name):
    """Bare <tr> tables, implicit tbody, outer layout wrappers, and inline sub-tables match identically."""
    html = """
    <html><body>
      <table><tr><td>
        <table>
          <thead><tr><th>Contractor</th><th>Award</th></tr></thead>
          <tbody>
            <tr><td>Acme <table><tr><td>LLC</td></tr></table></td><td>$1,200,000</td></tr>
            <tr><td>Beta Corp</td><td>$300,000</td></tr>
          </tbody>
        </table>
      </td></tr></table>
      <table>
        <tr><td>Row1A</td><td>Row1B</td></tr>
        <tr><td>Row2A</td><td>Row2B</td></tr>
      </table>
    </body></html>
    """
    parsed = extract.tables(html, html_parser=html_parser_name)
    assert len(parsed) == 2
    assert parsed[0] == [
        ["Contractor", "Award"],
        ["Acme LLC", "$1,200,000"],
        ["Beta Corp", "$300,000"],
    ]
    assert parsed[1] == [["Row1A", "Row1B"], ["Row2A", "Row2B"]]


def test_embedded_nul_bytes_and_graceful_fallback(tmp_path, monkeypatch, html_parser_name):
    """Embedded NUL bytes never truncate extraction; missing `lxml` falls back cleanly."""
    nul_html = "<html><body><p>Before\x00After 70CDCR26FR0000001</p></body></html>"
    txt = extract.page_text(nul_html, html_parser=html_parser_name)
    assert "70CDCR26FR0000001" in txt
    assert "After" in txt

    p = tmp_path / "doc.html"
    p.write_text(nul_html, encoding="utf-8")
    monkeypatch.setattr(extract, "has_lxml", lambda: False)
    assert extract.default_html_parser() == "html.parser"
    with Store(tmp_path / "s.db") as st:
        res = extract.extract_target(str(p), store=st, limiter=Limiter(st), want_text=True)
    assert "70CDCR26FR0000001" in res["payload"]["text"]
