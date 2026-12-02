"""Local dynamic filtering: return the fields, not the page.

The Claude API's `web_search_20260209+` dynamic filtering runs code that filters
search results BEFORE they enter the context window. That is an API-level tool
parameter and is not exposed as a Claude Code setting -- so we cannot switch it
on for workers. But we can do the same job locally, and for the sources this
pipeline actually uses we can do it better, because we know the schemas.

Measured baseline (2026-08-19 session): 13 workers, 2,317,424 tokens, 1,168 tool
calls -- ~1,984 tokens per tool call. The heaviest workers were not
reasoning-heavy; they were fetch-and-scan loops. Preservation spent 269K across
140 calls; ownership 218K across 126. A worker fetched a page, most of it landed
in context, and it extracted three fields.

This module extracts the fields first. Same information, a fraction of the
tokens, and -- because extraction is deterministic -- no loss of fidelity on the
parts that matter.
"""
from __future__ import annotations

import importlib.util
import re
import warnings

from bs4 import BeautifulSoup

try:
    from bs4 import XMLParsedAsHTMLWarning
except ImportError:  # pragma: no cover
    XMLParsedAsHTMLWarning = UserWarning  # type: ignore[misc,assignment]

# Cheap, conservative estimate. Good enough to report savings honestly.
CHARS_PER_TOKEN = 4
DEFAULT_EXTRACT_MAX_CHARS = 12_000  # ~3,000 tokens; shared by CLI display and MCP proviso_extract


def est_tokens(s: str) -> int:
    return max(1, len(s) // CHARS_PER_TOKEN)


_CHROME_TAGS = ("script", "style", "nav", "footer", "aside", "noscript", "svg")
_IXBRL_HIDDEN_TAGS = ("ix:header", "ix:hidden", "ix:resources")
_IXBRL_LOCAL_NAMES = frozenset({"header", "hidden", "resources"})


def has_lxml() -> bool:
    """Return True when `lxml` is importable for fast HTML/iXBRL parsing."""
    return importlib.util.find_spec("lxml") is not None


def default_html_parser() -> str:
    """Return `'lxml'` when installed, else stdlib `'html.parser'`."""
    return "lxml" if has_lxml() else "html.parser"


def make_html_soup(html: str, *, parser: str | None = None) -> BeautifulSoup:
    """Parse HTML/iXBRL using `lxml` HTML builder when available, with safe `html.parser` fallback.

    Always uses an HTML treebuilder (`'lxml'` or `'html.parser'`), NEVER `'xml'` /
    `'lxml-xml'`, so inline XBRL tags keep their `ix:*` names and malformed HTML
    recovers cleanly. Strips embedded NUL bytes (`\\x00`) beforehand so libxml2 C
    strings never truncate mid-document.
    """
    clean_html = html.replace("\x00", "") if "\x00" in html else html
    chosen = parser or default_html_parser()
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)
        if chosen == "lxml":
            try:
                return BeautifulSoup(clean_html, "lxml")
            except Exception:
                if parser == "lxml":
                    raise
                return BeautifulSoup(clean_html, "html.parser")
        return BeautifulSoup(clean_html, chosen)


def _clean_text_from_soup(soup: BeautifulSoup) -> str:
    """Extract readable text in place from an already-parsed soup, stripping chrome & iXBRL hidden tags."""
    # 1. Strip hidden iXBRL metadata blocks FIRST (before generic <header> inspection)
    for tag in list(soup.find_all(True)):
        if getattr(tag, "decomposed", False):
            continue
        tname = (tag.name or "").lower()
        tprefix = (getattr(tag, "prefix", None) or "").lower()
        if tname in _IXBRL_HIDDEN_TAGS or (tprefix == "ix" and tname in _IXBRL_LOCAL_NAMES):
            tag.decompose()

    # 2. Strip site-level <header> chrome while preserving <article>/<main>/<h1> headers
    for tag in list(soup.find_all("header")):
        if getattr(tag, "decomposed", False):
            continue
        if tag.find_parent(["article", "main"]) is None and tag.find("h1") is None:
            tag.decompose()

    # 3. Strip remaining non-prose chrome tags
    for tag in list(soup.find_all(list(_CHROME_TAGS))):
        if not getattr(tag, "decomposed", False):
            tag.decompose()

    text = soup.get_text("\n")
    text = re.sub(r"[ \t]+", " ", text)
    return re.sub(r"\n\s*\n+", "\n\n", text).strip()


def page_text(html: str, max_chars: int = 0, *, html_parser: str | None = None) -> str:
    """Readable text from HTML, keeping the document's structure.

    Removes script/style/nav/header/footer/aside/iXBRL hidden tags -- the parts
    that cost tokens and carry no readable prose for a researcher.
    """
    text = _clean_text_from_soup(make_html_soup(html, parser=html_parser))
    return text[:max_chars] if max_chars else text


def grep(html_or_text: str, patterns: list[str], context_chars: int = 160,
         is_html: bool = True, max_hits: int = 40,
         *, html_parser: str | None = None) -> list[dict]:
    """Return matching passages. `max_hits` is PER PATTERN, not global.

    Every pattern is always searched to completion, and a pattern that exceeds
    the cap reports its true total rather than silently showing a prefix.
    """
    """Return only the passages matching the caller's patterns.

    This is the highest-leverage primitive here: a worker asking 'does this page
    mention <person-h> or a manager roster?' should receive four matching
    lines, not a 90KB page.
    """
    text = page_text(html_or_text, html_parser=html_parser) if is_html else html_or_text
    out: list[dict] = []
    # Per-pattern accounting. The cap used to be global with an early `return`,
    # so a first pattern with 40 matches meant later patterns were NEVER
    # SEARCHED -- reported as zero matches at "100.0% reduction", exit 0. A
    # false absence produced by the search path itself, which is the failure
    # this package exists to prevent. Found by a worker whose terms were
    # provably present in the document.
    truncated: dict[str, int] = {}
    for pat in patterns:
        try:
            rx = re.compile(pat, re.I)
        except re.error:
            rx = re.compile(re.escape(pat), re.I)
        n = 0
        for m in rx.finditer(text):
            n += 1
            if n > max_hits:
                continue          # keep counting; stop collecting
            a = max(0, m.start() - context_chars)
            b = min(len(text), m.end() + context_chars)
            out.append({"pattern": pat, "match": m.group(0),
                        "context": re.sub(r"\s+", " ", text[a:b]).strip()})
        if n > max_hits:
            truncated[pat] = n
    if truncated:
        # Say so rather than letting a capped result read as a complete one.
        out.append({"pattern": "__truncated__", "match": "",
                    "context": "; ".join(
                        f"{p!r} matched {c} times, showing first {max_hits}"
                        for p, c in truncated.items())})
    return out


# Identifier patterns this domain uses constantly.
# Tightened 2026-08-19 after a first cut matched "BROADCASTING" as a UEI and
# "COURT" as a CAGE code. Government identifiers are alphanumeric MIXTURES; an
# all-letter token is a word. Every pattern below requires at least one digit,
# and the short ones (UEI/CAGE) require both a letter and a digit.
IDENTIFIERS = {
    # e.g. 15DDNE21P00000038, 70CDCR21P00000057, 47QSWA20D002K
    "federal_award":  r"\b\d{2}[A-Z]{2,6}\d{2}[A-Z][A-Z]?\d{5,8}[A-Z]?\b",
    # 1:16-cv-02237, 4:14-cv-00385, CF-2013-00001, CIV-15-188-M
    "docket":         r"\b\d{1,2}:\d{2}-[a-z]{2}-\d{4,6}\b"
                      r"|\bC[FVJMR]-\d{4}-\d{3,5}\b"
                      r"|\bCIV-\d{2}-\d{2,4}-[A-Z]\b",
    # 12 chars, must contain BOTH a letter and a digit (e.g. VG1HDQR1Y1P5)
    "uei":            r"\b(?=[A-Z0-9]{12}\b)(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{12}\b",
    # 5 chars, same mixture requirement (e.g. 4ZVJ2)
    "cage":           r"\b(?=[A-Z0-9]{5}\b)(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{5}\b",
    "ein":            r"\b\d{2}-\d{7}\b",
    # Three forms, because reporting writes money three ways and missing one
    # produces a confident-looking wrong answer. A worker ran --ids on an article
    # headlined "$313 Million Contract" and got back exactly one figure --
    # $70,035,000 -- at "100.0% reduction", because only the digit-grouped form
    # matched. The headline number was invisible.
    #   1. digit-grouped:  $313,769,023   $250,000.00
    #   2. scaled prose:   $313 million   $1.2 billion   $4.5bn
    #   3. trailing-unit:  70 million dollars
    # Bare "$1" stays excluded as noise: thousands, cents, or a scale word.
    "money":          r"\$\d{1,3}(?:,\d{3})+(?:\.\d{2})?\b"
                      r"|\$\d+\.\d{2}\b"
                      r"|\$\s?\d+(?:\.\d+)?\s*(?:million|billion|trillion|thousand|[mbk]n?\b)"
                      r"|\b\d+(?:\.\d+)?\s*(?:million|billion|trillion)\s+dollars\b",
    "date":           r"\b(?:19|20)\d{2}-\d{2}-\d{2}\b|\b\d{1,2}/\d{1,2}/(?:19|20)\d{2}\b",
    "usc_statute":    r"\b\d+\s+U\.?S\.?C\.?\s*§*\s*\d+[a-z]?\b|\b\d+\s+ILCS\s+[\d/.]+\b"
                      r"|\b\d+\s+O\.S\.\s*§*\s*\d+\b",
    "naics_psc":      r"\bNAICS\s*:?\s*\d{6}\b|\bPSC\s*:?\s*[A-Z]\d{3}\b",
    "cve":            r"\bCVE-\d{4}-\d{4,7}\b",
    "orcid":          r"\b\d{4}-\d{4}-\d{4}-\d{3}[\dX]\b",
}


def identifiers(html_or_text: str, kinds: list[str] | None = None,
                is_html: bool = True, *, html_parser: str | None = None) -> dict[str, list[str]]:
    """Pull structured identifiers. Deterministic, and far cheaper than reading."""
    text = page_text(html_or_text, html_parser=html_parser) if is_html else html_or_text
    found: dict[str, list[str]] = {}
    for kind in (kinds or IDENTIFIERS):
        rx = IDENTIFIERS.get(kind)
        if not rx:
            continue
        hits = sorted(set(re.findall(rx, text)))
        if hits:
            found[kind] = hits[:60]
    return found


def _tables_from_soup(soup: BeautifulSoup, min_rows: int = 2) -> list[list[list[str]]]:
    """Extract non-layout data tables from an already-parsed soup (avoids nested layout duplication)."""
    out = []
    for t in soup.find_all("table"):
        # Skip outer layout wrapper tables only when a nested table is itself a
        # multi-row table (so data tables containing tiny inline formatting sub-tables
        # are preserved).
        nested_tables = t.find_all("table")
        if any(len(nt.find_all("tr")) >= min_rows for nt in nested_tables):
            continue
        tr_nodes: list = []
        for child in t.children:
            cname = getattr(child, "name", None)
            if cname == "tr":
                tr_nodes.append(child)
            elif cname in ("thead", "tbody", "tfoot"):
                tr_nodes.extend(child.find_all("tr", recursive=False))
        rows = []
        for tr in tr_nodes:
            cells = [c.get_text(" ", strip=True) for c in tr.find_all(["td", "th"], recursive=False)]
            cells = [c for c in cells if c]
            if cells:
                rows.append(cells)
        if len(rows) >= min_rows:
            out.append(rows)
    return out


def tables(html: str, min_rows: int = 2, *, html_parser: str | None = None) -> list[list[list[str]]]:
    """Extract tables as rows of cells.

    Registry and docket pages carry their payload in tables; a worker needs the
    cells, never the markup.
    """
    return _tables_from_soup(make_html_soup(html, parser=html_parser), min_rows=min_rows)


def savings(raw: str, extracted: str) -> dict:
    """Report honestly what the filtering saved -- including when it saved nothing.

    A negative "reduction" is not a saving and should never be printed as one.
    It happens legitimately: OCR output plus its provenance block can exceed a
    short scanned page's decoded text. Report that as expansion, plainly, rather
    than as a percentage with a minus sign that reads like a malfunction.
    """
    r, e = est_tokens(raw), est_tokens(extracted)
    pct = round(100 * (1 - e / r), 1) if r else 0.0
    return {"raw_tokens_est": r, "extracted_tokens_est": e,
            "saved_est": r - e,
            "reduction_pct": pct,
            "expanded": e > r}


def extract_target(
    target: str,
    *,
    store,
    limiter,
    grep_patterns: list[str] | None = None,
    want_ids: bool = False,
    want_tables: bool = False,
    want_text: bool = False,
    max_chars: int = 0,
    use_browser: bool = False,
    allow_ocr: bool = True,
    ocr_pages: int = 50,
    fetch_wait_s: float = 10.0,
    min_visible_chars: int = 200,
    http_fetch=None,
    read_pdf_fn=None,
    html_parser: str | None = None,
) -> dict:
    """Fetch a URL or read a local file and extract fields/grep/tables/text.

    Shared by both `proviso extract` (CLI) and `proviso_extract` (MCP)
    so rate-limit accounting, CDP ungated-JS rendering fallback, PDF/OCR reads,
    and visibility checks behave identically.
    """
    import json
    import math
    import os
    from pathlib import Path
    import tempfile

    from urllib.parse import urlsplit
    from . import archive as _archive
    from . import browser as _browser
    from .env import env_get
    from . import http as _http
    from . import pdf as _pdf
    from .limits import bucket_for_url
    from .results import AccessBlocker, Blocker, Coverage, RateLimited

    fetch_fn = http_fetch or _http.fetch
    if read_pdf_fn is None:
        read_pdf_fn = _pdf.read_with_outcome

    def _archive_name(url: str, *, default_ext: str = ".html") -> str:
        leaf = (urlsplit(url).path.rsplit("/", 1)[-1] or "").strip()
        if not leaf or leaf in (".", ".."):
            leaf = f"extract{default_ext}"
        elif "." not in leaf:
            leaf = f"{leaf}{default_ext}"
        return leaf

    def _reserve(url: str, *, via_browser: bool = False):
        bucket = bucket_for_url(url)
        ok, retry, why = limiter.reserve(
            bucket, wait_s=fetch_wait_s, honor_backoff=not via_browser
        )
        if ok:
            return bucket, None
        return bucket, RateLimited(
            query=url,
            coverage=Coverage(queried=[bucket], rate_limited=[bucket]),
            source=bucket,
            retry_after_s=math.ceil(retry) if retry else None,
            detail=f"{why}. Nothing was fetched; `proviso limits` shows the state.",
        )

    pdf_provenance = None
    render_backend = None
    archived_rec = None
    is_url = target.startswith(("http://", "https://"))
    raw = ""

    if is_url:
        cdp_active = bool((env_get(_browser.CDP_ENV) or "").strip())
        if use_browser:
            if _browser.host_allowed(target)[0] or cdp_active:
                _, refused = _reserve(target, via_browser=True)
                if refused is not None:
                    return {"outcome": refused}
            render_backend = _browser.current_backend(headless=True)
            raw, out = _browser.fetch(
                target,
                source="extract",
                query=target,
                store=store,
                allow_ungated_js=cdp_active,
            )
        else:
            bucket, refused = _reserve(target)
            if refused is not None:
                return {"outcome": refused}
            raw_resp, out = fetch_fn(target, source=bucket, query=target, binary=True)
            limiter.note_outcome(bucket, out, count_failure=False)

            needs_cdp = False
            cached_soup: BeautifulSoup | None = None
            if cdp_active:
                is_pdf_bytes = (
                    isinstance(raw_resp, (bytes, bytearray))
                    and raw_resp.lstrip()[:5].startswith(b"%PDF")
                ) or (
                    isinstance(raw_resp, str)
                    and raw_resp.lstrip()[:5].startswith("%PDF")
                )
                if out is not None and isinstance(out, AccessBlocker) and out.mechanism is Blocker.JS_ONLY:
                    needs_cdp = True
                elif out is None and raw_resp and not is_pdf_bytes:
                    preview_html = (
                        raw_resp.decode("utf-8", errors="replace")
                        if isinstance(raw_resp, (bytes, bytearray))
                        else raw_resp
                    )
                    cached_soup = make_html_soup(preview_html, parser=html_parser)
                    preview_text = _clean_text_from_soup(cached_soup)
                    if len(preview_text) < min_visible_chars:
                        needs_cdp = True
                    elif grep_patterns and "<script" in preview_html.lower():
                        pre = [m for m in grep(preview_text, list(grep_patterns), is_html=False)
                               if m["pattern"] != "__truncated__"]
                        if not pre:
                            needs_cdp = True
            if needs_cdp:
                cached_soup = None
                _, refused = _reserve(target, via_browser=True)
                if refused is None:
                    b_raw, b_out = _browser.fetch(
                        target,
                        source="extract",
                        query=target,
                        store=store,
                        allow_ungated_js=True,
                    )
                    if b_raw and not b_out:
                        raw_resp, out = b_raw, None
                        render_backend = _browser.current_backend(headless=True)
        if not use_browser:
            raw = raw_resp

        if out is not None:
            return {"outcome": out}

        raw_is_bytes = isinstance(raw, (bytes, bytearray))
        is_remote_pdf = (
            raw.lstrip()[:5].startswith(b"%PDF")
            if raw_is_bytes
            else (raw or "").lstrip()[:5].startswith("%PDF")
        )
        if is_remote_pdf:
            bin_bytes = bytes(raw) if raw_is_bytes else (raw or "").encode("latin-1", errors="replace")
            try:
                archived_rec = _archive.archive(
                    bin_bytes,
                    _archive_name(target, default_ext=".pdf"),
                    target,
                    "proviso:extract",
                )
            except OSError:
                archived_rec = None
            with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tf:
                tf.write(bin_bytes)
                tmp_pdf = Path(tf.name)
            try:
                raw, pdf_provenance, pdf_blk = read_pdf_fn(
                    tmp_pdf, target, allow_ocr, ocr_pages, "remote PDF"
                )
            finally:
                tmp_pdf.unlink(missing_ok=True)
            if pdf_blk is not None:
                return {"outcome": pdf_blk}
        else:
            if raw_is_bytes:
                raw_bytes = bytes(raw)
                raw = raw_bytes.decode("utf-8", errors="replace")
            else:
                raw = raw or ""
                raw_bytes = raw.encode("utf-8", errors="replace")
            try:
                archived_rec = _archive.archive(
                    raw_bytes,
                    _archive_name(target, default_ext=".html"),
                    target,
                    "proviso:extract",
                )
            except OSError:
                archived_rec = None
    else:
        p = Path(target).expanduser()
        if not p.exists():
            return {"file_not_found": target}
        head = b""
        try:
            with open(p, "rb") as fh:
                head = fh.read(5)
        except OSError:
            pass
        if head.startswith(b"%PDF"):
            raw, pdf_provenance, pdf_blk = read_pdf_fn(p, target, allow_ocr, ocr_pages)
            if pdf_blk is not None:
                return {"outcome": pdf_blk}
        else:
            raw = p.read_text(errors="replace")

    is_html = (is_url or target.endswith((".html", ".htm"))) and not pdf_provenance
    payload: dict = {}
    parsed_tables: list[list[list[str]]] | None = None
    if is_html:
        soup = cached_soup if (is_url and not use_browser and cached_soup is not None) else make_html_soup(raw, parser=html_parser)
        if want_tables:
            parsed_tables = _tables_from_soup(soup)
        clean_doc = _clean_text_from_soup(soup)
        visible = len(clean_doc)
    else:
        clean_doc = raw
        visible = len(raw.strip())

    if grep_patterns:
        payload["matches"] = grep(clean_doc, list(grep_patterns), is_html=False)
        found = [m for m in payload["matches"] if m["pattern"] != "__truncated__"]
        if not found and is_html and visible < min_visible_chars:
            return {
                "outcome": AccessBlocker(
                    query=target,
                    coverage=Coverage(queried=["extract"], errored={"extract": "no-visible-text"}),
                    mechanism=Blocker.SERVER_ERROR,
                    url=target,
                    detail=(
                        f"Only {visible} characters of visible text were served "
                        f"({len(raw):,} characters fetched). That is too little to "
                        "be the document: a stub, a script-rendered page or an "
                        "unrecognised wall. NO MATCHES here is NOT an absence. "
                        "Run with --text to see what was served."
                        + ("" if (not is_url or use_browser) else " Then retry with --browser.")
                    ),
                )
            }
    if want_ids:
        payload["identifiers"] = identifiers(clean_doc, is_html=False)
    if want_tables:
        payload["tables"] = parsed_tables if (is_html and parsed_tables is not None) else []
    if want_text or not payload:
        full_text = clean_doc
        total_chars = len(full_text)
        if max_chars and total_chars > max_chars:
            payload["text"] = full_text[:max_chars]
            payload["truncated"] = True
            payload["returned_chars"] = max_chars
        else:
            payload["text"] = full_text
            payload["truncated"] = False
            payload["returned_chars"] = total_chars
        payload["total_chars"] = total_chars

    if pdf_provenance:
        payload["provenance"] = pdf_provenance
    if render_backend:
        payload["render_backend"] = render_backend

    stats = savings(raw, json.dumps(payload, default=str))
    return {
        "outcome": None,
        "payload": payload,
        "raw": raw,
        "is_html": is_html,
        "visible": visible,
        "pdf_provenance": pdf_provenance,
        "render_backend": render_backend,
        "archived": archived_rec,
        "stats": stats,
    }
