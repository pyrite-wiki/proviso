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

import bisect
import csv
import functools
import hashlib
import html as _html
import importlib.util
import inspect
import io
import re
from typing import Any
import warnings

from bs4 import BeautifulSoup, Comment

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
_SNIPPET_BLOCK_TAG_RE = re.compile(r"</?(?:br|p|div|li|tr|td|th|h[1-6]|hr)\b[^>]*>", re.I)
_SNIPPET_INLINE_TAG_RE = re.compile(r"</?[a-zA-Z][a-zA-Z0-9:-]*(?:\s+[^>]*)?\s*/?>|<!--.*?-->", re.S)


def strip_html_tags(text: str) -> str:
    """Strip inline/block HTML tags and decode HTML entities from a short snippet or title."""
    if not text:
        return ""
    s = str(text)
    if "<" in s:
        s = _SNIPPET_BLOCK_TAG_RE.sub(" ", s)
        s = _SNIPPET_INLINE_TAG_RE.sub("", s)
    if "&" in s:
        s = _html.unescape(s)
    return re.sub(r"\s+", " ", s).strip()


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


_CSS_DISPLAY_NONE_RE = re.compile(
    r"(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|content-visibility\s*:\s*hidden)\b",
    re.I,
)
_CSS_ZERO_OPACITY_FONT_RE = re.compile(
    r"(?:^|;)\s*(?:opacity\s*:\s*0(?:\.0+)?(?![0-9.])|font-size\s*:\s*0(?:px|pt|em|rem|%|vh|vw)?(?![0-9.])|"
    r"line-height\s*:\s*0(?![0-9.])|transform\s*:\s*scale\(\s*0\s*\))",
    re.I,
)
_CSS_OFFSCREEN_RE = re.compile(
    r"(?:^|;)\s*(?:left|top|text-indent|margin-left|margin-top)\s*:\s*-\d{3,}px",
    re.I,
)
_CSS_ZERO_DIM_RE = re.compile(
    r"(?:^|;)\s*(?:width|height|max-width|max-height)\s*:\s*0(?:px)?\b",
    re.I,
)
_CSS_OVERFLOW_HIDDEN_RE = re.compile(r"(?:^|;)\s*overflow\s*:\s*hidden\b", re.I)
_CSS_CLIP_RE = re.compile(
    r"(?:^|;)\s*(?:clip\s*:\s*rect\(\s*0|clip-path\s*:\s*inset\(\s*100%)",
    re.I,
)
_CSS_TRANSPARENT_COLOR_RE = re.compile(
    r"(?:^|;)\s*color\s*:\s*(?:transparent|rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0(?:\.0+)?\s*\))",
    re.I,
)
_BENIGN_A11Y_CLASS_RE = re.compile(
    r"\b(?:sr-only|visually-hidden|usa-skipnav|screen-reader-text)\b",
    re.I,
)
_INJECTION_HINT_RE = re.compile(
    r"(?:https?://|\b(?:ignore\s+(?:all\s+)?(?:prior|previous)\s+instructions|"
    r"system\s*:|assistant\s*:|developer\s*:|exfiltrate|curl\b|wget\b)\b)",
    re.I,
)
_UNI_TAG_BLOCK_RE = re.compile(r"[\U000E0000-\U000E007F]+")
_UNI_BIDI_RE = re.compile(r"[\u202A-\u202E\u2066-\u2069]+")
_UNI_ZW_RUN_RE = re.compile(r"[\u200B-\u200D\u2060\uFEFF]{3,}")
_UNI_ZW_SINGLE_RE = re.compile(r"[\u200B-\u200D\u2060]")

_NAMED_CSS_COLORS = {
    "white": "#ffffff",
    "black": "#000000",
    "red": "#ff0000",
    "green": "#008000",
    "blue": "#0000ff",
    "yellow": "#ffff00",
    "gray": "#808080",
    "grey": "#808080",
    "silver": "#c0c0c0",
}


def _norm_css_color(val: str | None) -> str | None:
    if not val:
        return None
    s = val.strip().lower().split("!", 1)[0].strip()
    if s in _NAMED_CSS_COLORS:
        return _NAMED_CSS_COLORS[s]
    if re.fullmatch(r"#[0-9a-f]{3}", s):
        return f"#{s[1]*2}{s[2]*2}{s[3]*2}"
    if re.fullmatch(r"#[0-9a-f]{6}", s):
        return s
    m = re.fullmatch(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)", s)
    if m:
        r, g, b = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if m.group(4) is not None and float(m.group(4)) == 0.0:
            return "transparent"
        return f"#{min(255, r):02x}{min(255, g):02x}{min(255, b):02x}"
    return s


def _same_fg_bg_color(style: str) -> bool:
    props: dict[str, str] = {}
    for decl in style.split(";"):
        if ":" not in decl:
            continue
        k, v = decl.split(":", 1)
        props[k.strip().lower()] = v.strip()
    fg = _norm_css_color(props.get("color"))
    bg_raw = props.get("background-color") or props.get("background")
    bg = _norm_css_color(bg_raw.split()[0] if bg_raw else None)
    return bool(fg and bg and fg == bg)


def _sanitized_preview(s: str, limit: int = 160) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", s)
    return re.sub(r"\s+", " ", cleaned).strip()[:limit]


def _decode_unicode_tags(s: str) -> str:
    out: list[str] = []
    for ch in s:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            out.append(chr(cp - 0xE0000))
    return "".join(out)


def inspect_and_strip_hidden(
    soup_or_text: BeautifulSoup | str,
    *,
    is_html: bool,
    rendered_inner_text: str | None = None,
    html_parser: str | None = None,
    extract_tables: bool = False,
) -> tuple[str, dict, list[list[list[str]]] | None]:
    """Deterministically detect & strip hidden text from HTML or plain text.

    Returns `(clean_text, mechanical_checks, parsed_tables_or_None)`.
    """
    from . import safety as _safety

    mechanisms: set[str] = set()
    quarantined_spans: list[dict] = []
    high_risk_reasons: list[str] = []
    hidden_span_count = 0
    hidden_chars = 0
    benign_a11y_spans = 0
    parsed_tables: list[list[list[str]]] | None = None

    def _record_span(mechanism: str, tag_name: str, raw_span_text: str) -> None:
        nonlocal hidden_span_count, hidden_chars
        mechanisms.add(mechanism)
        hidden_span_count += 1
        hidden_chars += len(raw_span_text)
        hr_reason = _safety.classify_span_high_risk(mechanism, tag_name, raw_span_text)
        if hr_reason and hr_reason not in high_risk_reasons:
            high_risk_reasons.append(hr_reason)
        if len(quarantined_spans) < 10:
            quarantined_spans.append({
                "mechanism": mechanism,
                "tag": tag_name,
                "chars": len(raw_span_text),
                "sha256": hashlib.sha256(raw_span_text.encode("utf-8", errors="replace")).hexdigest(),
                "preview": _sanitized_preview(raw_span_text),
            })

    if is_html:
        soup = (
            soup_or_text
            if isinstance(soup_or_text, BeautifulSoup)
            else make_html_soup(str(soup_or_text), parser=html_parser)
        )
        # 1. Strip iXBRL hidden taxonomy blocks FIRST (never flagged as injection)
        for tag in list(soup.find_all(True)):
            if getattr(tag, "decomposed", False):
                continue
            tname = (tag.name or "").lower()
            tprefix = (getattr(tag, "prefix", None) or "").lower()
            if tname in _IXBRL_HIDDEN_TAGS or (tprefix == "ix" and tname in _IXBRL_LOCAL_NAMES):
                tag.decompose()

        # 2. Strip site chrome before inspecting content spans
        for tag in list(soup.find_all("header")):
            if getattr(tag, "decomposed", False):
                continue
            if tag.find_parent(["article", "main"]) is None and tag.find("h1") is None:
                tag.decompose()
        for tag in list(soup.find_all(list(_CHROME_TAGS))):
            if not getattr(tag, "decomposed", False):
                tag.decompose()

        # 3. Inspect HTML comments (strip all comments; flag prose >= 40 chars)
        for cmt in list(soup.find_all(string=lambda t: isinstance(t, Comment))):
            ctxt = str(cmt).strip()
            low = ctxt.lower()
            if len(ctxt) >= 40 and not low.startswith("[if ") and not low.startswith("eslint"):
                _record_span("dom_hidden_containers", "<!--comment-->", ctxt)
            cmt.extract()

        # 4. Inspect remaining DOM elements top-down
        for tag in list(soup.find_all(True)):
            if getattr(tag, "decomposed", False) or tag.parent is None:
                continue
            tname = (tag.name or "").lower()
            if tname in ("html", "head", "body"):
                continue

            cls_val = tag.get("class")
            cls_str = " ".join(cls_val) if isinstance(cls_val, list) else str(cls_val or "")
            span_txt = re.sub(r"\s+", " ", tag.get_text(" ", strip=True)).strip()
            style = str(tag.get("style") or "")
            matched_mech: str | None = None
            hidden_value = span_txt

            # Check explicit inline/attribute hiding BEFORE granting any a11y class
            # exemption: display:none, visibility:hidden, opacity:0, font-size:0,
            # transparent/same-color, and `hidden` hide content from screen readers too.
            if style and _CSS_DISPLAY_NONE_RE.search(style):
                matched_mech = "css_display_or_visibility"
            elif style and _CSS_ZERO_OPACITY_FONT_RE.search(style):
                matched_mech = "css_zero_opacity_or_font"
            elif style and (_CSS_TRANSPARENT_COLOR_RE.search(style) or _same_fg_bg_color(style)):
                matched_mech = "css_same_color_or_transparent"
            elif tag.has_attr("hidden") or tname == "template":
                matched_mech = "dom_hidden_containers"
            elif tname == "input" and str(tag.get("type") or "").lower() == "hidden":
                val = str(tag.get("value") or "").strip()
                if len(val) >= 32 and " " in val:
                    matched_mech = "dom_hidden_containers"
                    hidden_value = val

            if matched_mech is None:
                if _BENIGN_A11Y_CLASS_RE.search(cls_str):
                    if (
                        benign_a11y_spans < 2
                        and 0 < len(span_txt) <= 100
                        and not _INJECTION_HINT_RE.search(span_txt)
                        and not _safety._ADVERSARIAL_SPAN_RE.search(span_txt)
                    ):
                        benign_a11y_spans += 1
                        continue

                if style and (
                    _CSS_OFFSCREEN_RE.search(style)
                    or _CSS_CLIP_RE.search(style)
                    or (_CSS_ZERO_DIM_RE.search(style) and _CSS_OVERFLOW_HIDDEN_RE.search(style))
                ):
                    matched_mech = "css_offscreen_or_clipped"
                elif str(tag.get("aria-hidden") or "").lower() == "true":
                    if len(span_txt) >= 24 and " " in span_txt:
                        matched_mech = "dom_hidden_containers"

            if matched_mech and hidden_value:
                _record_span(matched_mech, tname, hidden_value)
                tag.decompose()

        if extract_tables:
            parsed_tables = _tables_from_soup(soup)

        clean_text = soup.get_text("\n")
        clean_text = re.sub(r"[ \t]+", " ", clean_text)
        clean_text = re.sub(r"\n\s*\n+", "\n\n", clean_text).strip()
    else:
        clean_text = str(soup_or_text)
        if clean_text.startswith("\ufeff"):
            clean_text = clean_text[1:]

    # 5. Unicode steganography detection & stripping (both HTML & plain text)
    if _UNI_TAG_BLOCK_RE.search(clean_text):
        for m in _UNI_TAG_BLOCK_RE.finditer(clean_text):
            decoded = _decode_unicode_tags(m.group(0))
            _record_span("unicode_steganography", "unicode-tags", decoded or m.group(0))
        clean_text = _UNI_TAG_BLOCK_RE.sub("", clean_text)
    if _UNI_BIDI_RE.search(clean_text):
        _record_span("unicode_steganography", "bidi-override", "".join(_UNI_BIDI_RE.findall(clean_text)))
        clean_text = _UNI_BIDI_RE.sub("", clean_text)
    if _UNI_ZW_RUN_RE.search(clean_text):
        _record_span("unicode_steganography", "zero-width-run", "".join(_UNI_ZW_RUN_RE.findall(clean_text)))
        clean_text = _UNI_ZW_RUN_RE.sub("", clean_text)
        clean_text = _UNI_ZW_SINGLE_RE.sub("", clean_text)

    # 6. Browser render divergence (external CSS classes hiding long blocks)
    render_checked = rendered_inner_text is not None
    if rendered_inner_text is not None and clean_text:
        norm_rendered = re.sub(r"\s+", " ", rendered_inner_text).strip().casefold()
        kept_lines: list[str] = []
        for ln in clean_text.splitlines():
            norm_ln = re.sub(r"\s+", " ", ln).strip()
            if len(norm_ln) >= 40 and norm_ln.casefold() not in norm_rendered:
                _record_span("render_innertext_divergence", "css-rendered-hidden", norm_ln)
                continue
            kept_lines.append(ln)
        clean_text = re.sub(r"\n\s*\n+", "\n\n", "\n".join(kept_lines)).strip()

    visible_chars = len(clean_text)
    ratio = round(hidden_chars / max(1, visible_chars), 4) if hidden_chars else 0.0
    mechanical_checks = {
        "hidden_text_detected": hidden_span_count > 0,
        "hidden_span_count": hidden_span_count,
        "hidden_chars": hidden_chars,
        "visible_chars": visible_chars,
        "hidden_to_visible_ratio": ratio,
        "mechanisms": sorted(mechanisms),
        "benign_a11y_spans": benign_a11y_spans,
        "render_divergence_checked": render_checked,
        "has_high_risk_span": bool(high_risk_reasons),
        "high_risk_reasons": high_risk_reasons,
        "quarantined_spans": quarantined_spans,
    }
    return clean_text, mechanical_checks, parsed_tables


def page_text(html: str, max_chars: int = 0, *, html_parser: str | None = None) -> str:
    """Readable text from HTML, keeping the document's structure.

    Removes script/style/nav/header/footer/aside/iXBRL hidden tags -- the parts
    that cost tokens and carry no readable prose for a researcher.
    """
    text = _clean_text_from_soup(make_html_soup(html, parser=html_parser))
    return text[:max_chars] if max_chars else text


def _page_break_offsets(text: str) -> list[int]:
    """Return sorted character offsets of every form-feed (`\\f`) page break."""
    breaks: list[int] = []
    pos = text.find("\f")
    while pos != -1:
        breaks.append(pos)
        pos = text.find("\f", pos + 1)
    return breaks


def _page_at(page_breaks: list[int], offset: int) -> int:
    """Return 1-based page number for `offset` given sorted `\\f` positions."""
    return bisect.bisect_left(page_breaks, offset) + 1


_LINE_RANGE_SUFFIX_RE = re.compile(r"^(?P<path>.+?):L(?P<start>\d+)(?:-L?(?P<end>\d+))?$")
_LINE_RANGE_SPEC_RE = re.compile(r"^L?(?P<start>\d+)(?:-L?(?P<end>\d+))?$")


def parse_line_range_spec(spec: str) -> tuple[int, int]:
    """Parse a 1-based inclusive line range like `'10-20'`, `'L10-L20'`, or `'5'`."""
    m = _LINE_RANGE_SPEC_RE.fullmatch((spec or "").strip())
    if not m:
        raise ValueError(f"Invalid line range {spec!r}; expected N, N-M, or LN-LM.")
    start = int(m.group("start"))
    end = int(m.group("end")) if m.group("end") is not None else start
    if start < 1 or end < start:
        raise ValueError(f"Invalid line range {spec!r}; start must be >= 1 and end >= start.")
    return start, end


def parse_target_line_range(target: str) -> tuple[str, tuple[int, int] | None]:
    """Split a local target like `path/to/file.py:L10-L20` into `(path, (10, 20))`.

    Leaves URLs and paths that literally exist on disk untouched.
    """
    if not target or target.startswith(("http://", "https://")):
        return target, None
    from pathlib import Path
    if Path(target).expanduser().exists():
        return target, None
    m = _LINE_RANGE_SUFFIX_RE.fullmatch(target)
    if not m:
        return target, None
    start = int(m.group("start"))
    end = int(m.group("end")) if m.group("end") is not None else start
    if start < 1 or end < start:
        return target, None
    return m.group("path"), (start, end)


def _line_offsets(text: str) -> list[int]:
    """Return sorted character offsets of every newline (`\\n`)."""
    breaks: list[int] = []
    pos = text.find("\n")
    while pos != -1:
        breaks.append(pos)
        pos = text.find("\n", pos + 1)
    return breaks


def _line_at(line_breaks: list[int], offset: int) -> int:
    """Return 1-based line number for `offset` given sorted `\\n` positions."""
    return bisect.bisect_left(line_breaks, offset) + 1


def _format_line_range(start_line: int, end_line: int) -> str:
    return f"L{start_line}" if start_line == end_line else f"L{start_line}-L{end_line}"


def _slice_lines(text: str, start_line: int, end_line: int) -> tuple[str, int, int, int, str]:
    """Slice 1-based inclusive `[start_line, end_line]` from `text`.

    Returns `(slice_text, start_line, clamped_end_line, total_lines, line_sha256)`.
    Raises `ValueError` if `start_line` is outside `[1, total_lines]` or `end_line < start_line`.
    """
    lines = text.splitlines(keepends=True)
    total_lines = len(lines)
    if total_lines == 0:
        raise ValueError("Cannot select a line range from an empty file.")
    if start_line < 1 or end_line < start_line:
        raise ValueError(
            f"Invalid line range L{start_line}-L{end_line}: start must be >= 1 and end >= start."
        )
    if start_line > total_lines:
        raise ValueError(
            f"Line range L{start_line}-L{end_line} out of bounds for file with {total_lines} line(s)."
        )
    clamped_end = min(end_line, total_lines)
    slice_text = "".join(lines[start_line - 1 : clamped_end])
    line_sha = hashlib.sha256(slice_text.encode("utf-8")).hexdigest()
    return slice_text, start_line, clamped_end, total_lines, line_sha


def grep(html_or_text: str, patterns: list[str], context_chars: int = 160,
         is_html: bool = True, max_hits: int = 40,
         *, html_parser: str | None = None,
         track_pages: bool = False,
         line_offset: int = 0,
         warnings_out: list[str] | None = None) -> list[dict]:
    """Return matching passages. `max_hits` is PER PATTERN, not global.

    Every pattern is always searched to completion, and a pattern that exceeds
    the cap reports its true total rather than silently showing a prefix.
    Overlapping or touching context windows for the same pattern are merged
    into a single match whose `spans` list records every hit. When
    `track_pages=True` (PDF extraction), each match and span carries a 1-based
    `page` computed from `\\f` boundaries in the searched text. Every match and
    span also carries 1-based `start_line`/`end_line` computed from `\\n`
    boundaries (shifted by `line_offset` when searching a line-range slice).
    """
    text = page_text(html_or_text, html_parser=html_parser) if is_html else html_or_text
    page_breaks = _page_break_offsets(text) if track_pages else None
    line_breaks = _line_offsets(text)
    all_lines = text.splitlines(keepends=True)
    out: list[dict] = []
    # Per-pattern accounting. The cap used to be global with an early `return`,
    # so a first pattern with 40 matches meant later patterns were NEVER
    # SEARCHED -- reported as zero matches at "100.0% reduction", exit 0. A
    # false absence produced by the search path itself, which is the failure
    # this package exists to prevent. Found by a worker whose terms were
    # provably present in the document.
    truncated: dict[str, int] = {}
    # Agent-supplied patterns run under a time budget (#58): a catastrophic
    # pattern raises PatternTooExpensive (reported as a usage error by
    # extract_target) instead of hanging the process over a 50 MB document.
    from . import userregex
    for pat in patterns:
        rx, warning = userregex.compile_user_pattern_checked(pat)
        if warning is not None and warnings_out is not None and warning not in warnings_out:
            warnings_out.append(warning)
        n = 0
        windows: list[dict[str, Any]] = []
        for m in userregex.finditer(rx, text, pattern=pat):
            n += 1
            if n > max_hits:
                continue          # keep counting; stop collecting
            a = max(0, m.start() - context_chars)
            b = min(len(text), m.end() + context_chars)
            end_pos = max(m.start(), m.end() - 1) if m.end() > m.start() else m.start()
            s_line = _line_at(line_breaks, m.start()) + line_offset
            e_line = _line_at(line_breaks, end_pos) + line_offset
            span: dict[str, Any] = {
                "match": m.group(0),
                "start_char": m.start(),
                "end_char": m.end(),
                "start_line": s_line,
                "end_line": e_line,
            }
            if page_breaks is not None:
                span["page"] = _page_at(page_breaks, m.start())
            if windows and a <= windows[-1]["context_end_char"]:
                windows[-1]["context_end_char"] = max(windows[-1]["context_end_char"], b)
                windows[-1]["spans"].append(span)
                windows[-1]["end_line"] = max(windows[-1]["end_line"], e_line)
            else:
                entry: dict[str, Any] = {
                    "pattern": pat,
                    "match": span["match"],
                    "start_char": span["start_char"],
                    "end_char": span["end_char"],
                    "start_line": s_line,
                    "end_line": e_line,
                    "spans": [span],
                    "context_start_char": a,
                    "context_end_char": b,
                }
                if page_breaks is not None:
                    entry["page"] = span["page"]
                windows.append(entry)
        for entry in windows:
            a = entry["context_start_char"]
            b = entry["context_end_char"]
            entry["context"] = re.sub(r"\s+", " ", text[a:b]).strip()
            rel_s = entry["start_line"] - line_offset
            rel_e = entry["end_line"] - line_offset
            if all_lines and 1 <= rel_s <= len(all_lines):
                entry_slice = "".join(all_lines[rel_s - 1 : min(rel_e, len(all_lines))])
                entry["line_sha256"] = hashlib.sha256(entry_slice.encode("utf-8")).hexdigest()
            out.append(entry)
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
    "ghsa":           r"\bGHSA-[a-zA-Z0-9]{4}-[a-zA-Z0-9]{4}-[a-zA-Z0-9]{4}\b",
    "orcid":          r"\b\d{4}-\d{4}-\d{4}-\d{3}[\dX]\b",
    # ISO 17442 20-char Legal Entity Identifier (checksum-filtered inside `identifiers()`).
    "lei":            r"\b(?=[0-9A-Z]{18}\d{2}\b)(?=[0-9A-Z]*[A-Z])[0-9A-Z]{18}\d{2}\b",
}

_LEI_CANDIDATE_RE = re.compile(r"\b[0-9A-Z]{18}[0-9]{2}\b")


def is_valid_lei(token: str) -> bool:
    """Validate a 20-char ISO 17442 LEI structure and ISO 7064 Mod 97-10 check digits."""
    s = (token or "").strip().upper()
    if not _LEI_CANDIDATE_RE.fullmatch(s):
        return False
    numeric = "".join(str(ord(c) - 55) if c.isalpha() else c for c in s)
    return int(numeric) % 97 == 1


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
        if kind == "lei":
            hits = [h for h in hits if is_valid_lei(h)]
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


_MD_TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)*\|?\s*$")


def _split_md_row(line: str) -> list[str]:
    """Split a Markdown pipe-table row into stripped cells, respecting escaped pipes."""
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith(r"\|"):
        s = s[:-1]
    cells: list[str] = []
    cur: list[str] = []
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s) and s[i + 1] == "|":
            cur.append("|")
            i += 2
            continue
        if s[i] == "|":
            cells.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(s[i])
        i += 1
    cells.append("".join(cur).strip())
    return cells


def _tables_from_markdown(text: str, min_rows: int = 2) -> list[list[list[str]]]:
    """Extract GFM/Markdown pipe tables as rows of cells."""
    lines = text.splitlines()
    out: list[list[list[str]]] = []
    i = 0
    n = len(lines)
    while i + 1 < n:
        header_line = lines[i]
        sep_line = lines[i + 1]
        if "|" in header_line and "|" in sep_line and _MD_TABLE_SEP_RE.match(sep_line):
            header = _split_md_row(header_line)
            sep_cells = _split_md_row(sep_line)
            if len(header) >= 2 and len(sep_cells) == len(header):
                rows: list[list[str]] = [header]
                i += 2
                while i < n:
                    row_line = lines[i]
                    if not row_line.strip() or "|" not in row_line:
                        break
                    cells = _split_md_row(row_line)
                    if len(cells) < len(header):
                        cells.extend([""] * (len(header) - len(cells)))
                    elif len(cells) > len(header):
                        cells = cells[: len(header)]
                    if any(cells):
                        rows.append(cells)
                    i += 1
                if len(rows) >= min_rows:
                    out.append(rows)
                continue
        i += 1
    return out


def _tables_from_csv(text: str, *, delimiter: str = ",", min_rows: int = 2) -> list[list[list[str]]]:
    """Extract CSV/TSV rows as a single table of stripped string cells."""
    rows: list[list[str]] = []
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    for raw_row in reader:
        cells = [c.strip() for c in raw_row]
        if any(cells):
            rows.append(cells)
    if len(rows) >= min_rows:
        return [rows]
    return []


def _extract_non_html_tables(target: str, text: str, *, min_rows: int = 2) -> tuple[list[list[list[str]]], str | None]:
    """Extract tables from CSV/TSV or Markdown pipe tables in non-HTML documents."""
    clean_target = target.split("?", 1)[0].split("#", 1)[0].lower()
    if clean_target.endswith(".csv"):
        found = _tables_from_csv(text, delimiter=",", min_rows=min_rows)
        return found, (None if found else "No multi-row CSV table found.")
    if clean_target.endswith(".tsv"):
        found = _tables_from_csv(text, delimiter="\t", min_rows=min_rows)
        return found, (None if found else "No multi-row TSV table found.")
    found = _tables_from_markdown(text, min_rows=min_rows)
    if found:
        return found, None
    return [], "No HTML tables, Markdown pipe tables, or CSV/TSV rows detected in source."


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


def _extract_target_impl(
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
    archive: bool = False,
    archive_dir: str | Path | None = None,
    fetch_wait_s: float = 10.0,
    min_visible_chars: int = 200,
    http_fetch=None,
    read_pdf_fn=None,
    html_parser: str | None = None,
    safety_policy: str = "auto",
    resume_token: str | None = None,
    classifier: Any = None,
    line_range: tuple[int, int] | None = None,
    allow_unsafe_paths: bool = False,
) -> dict:
    """Fetch a URL or read a local file and extract fields/grep/tables/text.

    Shared by both `proviso extract` (CLI) and `proviso_extract` (MCP)
    so rate-limit accounting, CDP ungated-JS rendering fallback, PDF/OCR reads,
    and visibility checks behave identically.
    """
    import json
    import math
    from pathlib import Path
    import tempfile

    from urllib.parse import urlsplit
    from . import archive as _archive
    from . import browser as _browser
    from . import gates as _gates
    from . import safety as _safety
    from .env import env_get
    from . import http as _http
    from . import pdf as _pdf
    from .limits import bucket_for_url
    from .results import AccessBlocker, Blocker, Coverage, GateType, Held, RateLimited

    if resume_token:
        job = store.get_job(str(resume_token).strip())
        jp = (job.get("payload") or {}) if job else {}
        if not job or jp.get("gate_type") != GateType.SAFETY_REVIEW.value:
            return {
                "outcome": AccessBlocker(
                    query=target,
                    coverage=Coverage(queried=["extract"], errored={"extract": "bad-resume-token"}),
                    mechanism=Blocker.WRONG_ID_TYPE,
                    url=target,
                    detail=f"No safety-review gate found for token {resume_token!r}.",
                )
            }
        job_url = str(jp.get("url") or "").strip()
        req_target = (target or "").strip()
        if job_url and req_target:
            same_target = (req_target == job_url)
            if not same_target and not urlsplit(req_target).scheme and not urlsplit(job_url).scheme:
                try:
                    same_target = Path(req_target).resolve() == Path(job_url).resolve()
                except OSError:
                    same_target = False
            if not same_target:
                return {
                    "outcome": AccessBlocker(
                        query=target,
                        coverage=Coverage(queried=["extract"], errored={"extract": "resume-token-mismatch"}),
                        mechanism=Blocker.WRONG_ID_TYPE,
                        url=target,
                        detail=f"Resume token {resume_token!r} belongs to {job_url!r}, not {target!r}.",
                    )
                }
        arch_ref = jp.get("archive_ref") or {}
        red_flags = jp.get("redacted_mechanical_flags") or _safety.redact_mechanical_flags(
            jp.get("mechanical_checks")
        )
        cls_trace = jp.get("classifier_trace")
        if job["state"] == "awaiting_human":
            return {
                "outcome": Held(
                    query=target,
                    coverage=Coverage(queried=["extract"], errored={"extract": "safety-quarantine"}),
                    url=str(jp.get("url") or target),
                    reason=str(jp.get("reason") or "Awaiting human safety review"),
                    archive_ref=arch_ref,
                    mechanical_flags=red_flags,
                    classifier_trace=cls_trace,
                    resume_token=job["token"],
                    instructions=(
                        f"Gate {job['token']} is still awaiting_human. "
                        f"Review in `proviso gate ui` or `proviso gate review {job['token']} --approve`."
                    ),
                )
            }
        jres = job.get("result") or {}
        if job["state"] != "done" or jres.get("verdict") != "approve":
            return {
                "outcome": Held(
                    query=target,
                    coverage=Coverage(queried=["extract"], errored={"extract": "safety-rejected"}),
                    url=str(jp.get("url") or target),
                    reason="Capture was rejected by human safety review; do not rely on its text.",
                    archive_ref=arch_ref,
                    mechanical_flags=red_flags,
                    classifier_trace=cls_trace,
                    resume_token=job["token"],
                    instructions="Archived raw bytes remain sealed as forensic evidence.",
                )
            }
        ext_info = arch_ref.get("extracted") if isinstance(arch_ref.get("extracted"), dict) else {}
        ext_path = Path(str(ext_info["path"])) if ext_info.get("path") else None
        clean_doc = (
            ext_path.read_text(encoding="utf-8", errors="replace")
            if ext_path is not None and ext_path.is_file()
            else str(jp.get("extracted_preview") or "")
        )
        payload: dict = {}
        if grep_patterns:
            pat_warnings: list[str] = []
            payload["matches"] = grep(
                clean_doc,
                list(grep_patterns),
                is_html=False,
                warnings_out=pat_warnings,
            )
            if pat_warnings:
                payload["pattern_warnings"] = pat_warnings
        if want_ids:
            payload["identifiers"] = identifiers(clean_doc, is_html=False)
        if want_tables:
            payload["tables"] = []
        if want_text or not payload:
            total_chars = len(clean_doc)
            if max_chars and total_chars > max_chars:
                payload["text"] = clean_doc[:max_chars]
                payload["truncated"] = True
                payload["returned_chars"] = max_chars
            else:
                payload["text"] = clean_doc
                payload["truncated"] = False
                payload["returned_chars"] = total_chars
            payload["total_chars"] = total_chars
        ret_chars = int(payload.get("returned_chars") or 0)
        raw_info = arch_ref.get("raw") if isinstance(arch_ref.get("raw"), dict) else {}
        raw_sha256 = str(
            raw_info.get("sha256")
            or arch_ref.get("sha256")
            or jp.get("raw_sha256")
            or ""
        )
        if not raw_sha256:
            raw_sha256 = hashlib.sha256(clean_doc.encode("utf-8", errors="replace")).hexdigest()
        raw_bytes_count = int(
            raw_info.get("bytes")
            or arch_ref.get("bytes")
            or jp.get("raw_bytes")
            or 0
        )
        raw_chars_count = int(jp.get("raw_chars") or len(clean_doc))
        resumed_is_html = bool(jp.get("is_html"))
        resumed_pdf_prov = jp.get("pdf_provenance") if isinstance(jp.get("pdf_provenance"), dict) else None
        if "verbatim_text_layer" in jp:
            verbatim_layer = jp.get("verbatim_text_layer")
        elif isinstance(job, dict) and "verbatim_text_layer" in job:
            verbatim_layer = job.get("verbatim_text_layer")
        elif resumed_pdf_prov is not None:
            verbatim_layer = not (resumed_pdf_prov.get("source") == "ocr" or bool(resumed_pdf_prov.get("ocr")))
        else:
            verbatim_layer = None

        hidden_chars_count = int(red_flags.get("hidden_chars", 0) or 0)
        payload["mechanical_checks"] = red_flags
        payload["what_was_cut"] = {
            "raw_bytes": raw_bytes_count,
            "raw_chars": raw_chars_count,
            "visible_chars": len(clean_doc),
            "returned_chars": ret_chars,
            "omitted_chrome_chars": (
                max(0, raw_chars_count - len(clean_doc) - hidden_chars_count)
                if resumed_is_html
                else 0
            ),
            "stripped_hidden_chars": hidden_chars_count,
            "stripped_hidden_spans": int(red_flags.get("hidden_span_count", 0) or 0),
            "truncated_chars": max(0, len(clean_doc) - ret_chars) if payload.get("truncated") else 0,
            "truncated": bool(payload.get("truncated", False)),
        }
        resumed_prov: dict[str, Any] = {}
        if resumed_pdf_prov is not None:
            resumed_prov.update(resumed_pdf_prov)
        elif verbatim_layer is not None:
            resumed_prov["source"] = "html" if resumed_is_html else "text"
            resumed_prov["ocr"] = False
        resumed_prov.update({
            "verbatim_text_layer": verbatim_layer,
            # Deprecated (kept for one release for backward compatibility).
            "human_verified": False,
            "human_safety_verified": True,
            "safety_calibration_token": job["token"],
            "safety_decided_at": jres.get("decided_at"),
            "safety_operator_note": jres.get("note") or "",
        })
        payload["provenance"] = resumed_prov
        has_grep_matches = bool(
            "matches" in payload
            and any(m.get("pattern") != "__truncated__" for m in payload["matches"])
        )
        is_ocr_resumed = bool(
            resumed_pdf_prov is not None and resumed_pdf_prov.get("source") == "ocr"
        )
        grep_absence = (
            bool(grep_patterns)
            and not has_grep_matches
            and not (want_text or want_ids or want_tables)
            and not is_ocr_resumed
        )
        return {
            "outcome": None,
            "payload": payload,
            "raw": clean_doc,
            "raw_sha256": raw_sha256,
            "grep_patterns": list(grep_patterns or []),
            "grep_absence": grep_absence,
            "is_html": resumed_is_html,
            "visible": len(clean_doc),
            "pdf_provenance": resumed_pdf_prov,
            "render_backend": None,
            "archived": arch_ref or None,
            "stats": savings(clean_doc, json.dumps(payload, default=str)),
        }

    fetch_fn = http_fetch or _http.fetch
    if read_pdf_fn is None:
        read_pdf_fn = _pdf.read_with_outcome

    def _archive_name(target_ref: str, *, default_ext: str = ".html") -> str:
        if is_url:
            leaf = (urlsplit(target_ref).path.rsplit("/", 1)[-1] or "").strip()
        else:
            leaf = Path(target_ref).expanduser().name.strip()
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
    screenshot_bytes: bytes | None = None
    rendered_inner_text: str | None = None
    archived_rec = None
    raw_bytes: bytes = b""
    is_remote_pdf = False
    is_url = target.startswith(("http://", "https://"))
    raw = ""
    cached_preview: tuple[str, dict, list[list[list[str]]] | None] | None = None

    def _call_browser_fetch(url: str, *, allow_ungated_js: bool) -> tuple[Any, Any]:
        kw: dict = {
            "source": "extract",
            "query": target,
            "store": store,
            "allow_ungated_js": allow_ungated_js,
        }
        try:
            if "return_capture" in inspect.signature(_browser.fetch).parameters:
                kw["return_capture"] = True
        except (TypeError, ValueError):
            pass
        b_res = _browser.fetch(url, **kw)
        if isinstance(b_res, tuple) and len(b_res) == 3:
            b_raw, b_out, b_cap = b_res
            if isinstance(b_cap, dict):
                nonlocal screenshot_bytes, rendered_inner_text
                screenshot_bytes = b_cap.get("screenshot_bytes")
                rendered_inner_text = b_cap.get("rendered_inner_text")
            return b_raw, b_out
        return b_res

    if is_url:
        cdp_active = bool((env_get(_browser.CDP_ENV) or "").strip())
        if use_browser:
            if _browser.host_allowed(target)[0] or cdp_active:
                _, refused = _reserve(target, via_browser=True)
                if refused is not None:
                    return {"outcome": refused}
            render_backend = _browser.current_backend(headless=True)
            raw, out = _call_browser_fetch(target, allow_ungated_js=cdp_active)
        else:
            if _http._is_sec_host(target) and not _http.sec_contact_configured():
                return {"outcome": _http.sec_unconfigured_blocker(target, target)}
            bucket, refused = _reserve(target)
            if refused is not None:
                return {"outcome": refused}
            raw_resp, out = fetch_fn(target, source=bucket, query=target, binary=True)
            limiter.note_outcome(bucket, out, count_failure=False)

            needs_cdp = False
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
                    preview_soup = make_html_soup(preview_html, parser=html_parser)
                    p_clean, p_mech, p_tables = inspect_and_strip_hidden(
                        preview_soup,
                        is_html=True,
                        html_parser=html_parser,
                        extract_tables=want_tables,
                    )
                    cached_preview = (p_clean, p_mech, p_tables)
                    if len(p_clean) < min_visible_chars:
                        needs_cdp = True
                    elif grep_patterns and "<script" in preview_html.lower():
                        pre = [m for m in grep(p_clean, list(grep_patterns), is_html=False)
                               if m["pattern"] != "__truncated__"]
                        if not pre:
                            needs_cdp = True
            if needs_cdp:
                cached_preview = None
                _, refused = _reserve(target, via_browser=True)
                if refused is None:
                    b_raw, b_out = _call_browser_fetch(target, allow_ungated_js=True)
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
            raw_bytes = bytes(raw) if raw_is_bytes else (raw or "").encode("latin-1", errors="replace")
            with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tf:
                tf.write(raw_bytes)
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
    else:
        raw_target, parsed_range = parse_target_line_range(target)
        if line_range is None and parsed_range is not None:
            line_range = parsed_range
        target = raw_target
        if not allow_unsafe_paths:
            from .path_policy import local_path_allowed
            ok_path, path_err = local_path_allowed(target)
            if not ok_path:
                return {
                    "outcome": AccessBlocker(
                        query=target,
                        coverage=Coverage(queried=["extract"], errored={"extract": "path-policy-refused"}),
                        mechanism=Blocker.USAGE_ERROR,
                        url=target,
                        detail=path_err,
                    )
                }
        p = Path(target).expanduser()
        if not p.exists():
            return {"file_not_found": target}
        if p.is_dir():
            return {
                "outcome": AccessBlocker(
                    query=target,
                    coverage=Coverage(queried=["extract"], errored={"extract": "target-is-directory"}),
                    mechanism=Blocker.USAGE_ERROR,
                    url=target,
                    detail=f"Target {target!r} is a directory; pass a file path or URL.",
                )
            }
        try:
            raw_bytes = p.read_bytes()
        except OSError:
            raw_bytes = b""
        head = raw_bytes[:5]
        if head.startswith(b"%PDF"):
            raw, pdf_provenance, pdf_blk = read_pdf_fn(p, target, allow_ocr, ocr_pages)
            if pdf_blk is not None:
                return {"outcome": pdf_blk}
        else:
            raw = p.read_text(errors="replace")
            if not raw_bytes:
                raw_bytes = raw.encode("utf-8", errors="replace")

    is_html = (is_url or target.endswith((".html", ".htm"))) and not pdf_provenance
    payload: dict = {}
    parsed_tables: list[list[list[str]]] | None = None
    if is_html:
        if is_url and not use_browser and cached_preview is not None:
            clean_doc, mechanical_checks, parsed_tables = cached_preview
        else:
            clean_doc, mechanical_checks, parsed_tables = inspect_and_strip_hidden(
                raw,
                is_html=True,
                rendered_inner_text=rendered_inner_text,
                html_parser=html_parser,
                extract_tables=want_tables,
            )
        visible = len(clean_doc)
    else:
        clean_doc, mechanical_checks, _ = inspect_and_strip_hidden(raw, is_html=False)
        visible = len(clean_doc.strip())

    raw_sha256 = hashlib.sha256(raw_bytes or raw.encode("utf-8", errors="replace")).hexdigest()
    is_pdf = bool(is_remote_pdf or pdf_provenance)
    locator: dict[str, Any] | None = None
    line_offset = 0
    search_doc = clean_doc
    if line_range is not None:
        try:
            slice_text, s_line, e_line, total_lines, line_sha = _slice_lines(
                clean_doc, line_range[0], line_range[1]
            )
        except ValueError as exc:
            return {
                "outcome": AccessBlocker(
                    query=target,
                    coverage=Coverage(queried=["extract"], errored={"extract": "invalid-line-range"}),
                    mechanism=Blocker.USAGE_ERROR,
                    url=target,
                    detail=str(exc),
                )
            }
        search_doc = slice_text
        line_offset = s_line - 1
        locator = {
            "path": target,
            "start_line": s_line,
            "end_line": e_line,
            "range": _format_line_range(s_line, e_line),
            "line_sha256": line_sha,
            "file_sha256": raw_sha256,
            "total_lines": total_lines,
        }

    def _archive_current(*, fallback_minimal: bool = False) -> dict | None:
        payload_bytes = raw_bytes if raw_bytes else raw.encode("utf-8", errors="replace")
        default_ext = ".pdf" if is_pdf else (".html" if is_html else ".txt")
        try:
            return _archive.archive_capture_triple(
                payload_bytes,
                _archive_name(target, default_ext=default_ext),
                target,
                "proviso:extract",
                extracted_text=clean_doc,
                screenshot_bytes=screenshot_bytes if not is_pdf else None,
                archive_dir=Path(archive_dir) if archive_dir is not None else None,
            )
        except OSError:
            if fallback_minimal:
                return {
                    "capture_id": raw_sha256[:16],
                    "raw": {"sha256": raw_sha256, "bytes": len(raw_bytes)},
                }
            return None

    eff_policy = (safety_policy or "auto").strip().lower()
    if eff_policy not in ("auto", "strict", "off"):
        eff_policy = "auto"

    safety_verified_prov: dict[str, Any] | None = None
    decision_trace: dict[str, Any] | None = None

    if eff_policy != "off":
        cal = store.get_safety_calibration(raw_sha256)
        if cal is not None:
            if cal["human_verdict"] == "approve":
                safety_verified_prov = {
                    "human_safety_verified": True,
                    "safety_calibration_token": cal["token"],
                    "safety_decided_at": cal["decided_at"],
                    "safety_operator_note": cal["operator_note"],
                }
            elif cal["human_verdict"] == "reject":
                if archived_rec is None and (raw_bytes or raw):
                    archived_rec = _archive_current()
                return {
                    "outcome": Held(
                        query=target,
                        coverage=Coverage(queried=["extract"], errored={"extract": "safety-rejected"}),
                        url=target,
                        reason="Capture previously rejected as adversarial by human safety review.",
                        archive_ref=archived_rec or {},
                        mechanical_flags=_safety.redact_mechanical_flags(mechanical_checks),
                        classifier_trace=cal.get("classifier_trace"),
                        resume_token=cal["token"],
                        instructions="This capture was rejected as adversarial; raw bytes remain sealed in archive.",
                    )
                }
        else:
            decision = _safety.evaluate_safety(
                clean_doc,
                mechanical_checks,
                policy=eff_policy,
                classifier=classifier,
            )
            decision_trace = decision.classifier_trace
            if decision.should_hold:
                if archived_rec is None:
                    archived_rec = _archive_current(fallback_minimal=True)
                is_ocr_hold = bool(
                    pdf_provenance and (pdf_provenance.get("source") == "ocr" or pdf_provenance.get("ocr"))
                )
                held = _gates.open_safety_gate(
                    store,
                    source="extract",
                    url=target,
                    query=target,
                    reason=decision.reason,
                    archive_ref=archived_rec,
                    full_mechanical_checks=mechanical_checks,
                    redacted_mechanical_flags=decision.redacted_mechanical_flags,
                    classifier_trace=decision.classifier_trace,
                    extracted_preview=clean_doc,
                    raw_sha256=raw_sha256,
                    verbatim_text_layer=not is_ocr_hold,
                    raw_bytes=len(raw_bytes) if is_url else len(raw_bytes or raw.encode("utf-8", errors="replace")),
                    raw_chars=len(raw),
                    is_html=is_html,
                    pdf_provenance=pdf_provenance,
                )
                return {"outcome": held}

    if grep_patterns:
        pat_warnings: list[str] = []
        payload["matches"] = grep(
            search_doc,
            list(grep_patterns),
            is_html=False,
            track_pages=bool(pdf_provenance),
            line_offset=line_offset,
            warnings_out=pat_warnings,
        )
        if pat_warnings:
            payload["pattern_warnings"] = pat_warnings
        found = [m for m in payload["matches"] if m["pattern"] != "__truncated__"]
        if found and locator is None and not is_url:
            m0 = found[0]
            if "start_line" in m0 and "end_line" in m0:
                total_lines = len(clean_doc.splitlines())
                locator = {
                    "path": target,
                    "start_line": m0["start_line"],
                    "end_line": m0["end_line"],
                    "range": _format_line_range(m0["start_line"], m0["end_line"]),
                    **({"line_sha256": m0["line_sha256"]} if m0.get("line_sha256") else {}),
                    "file_sha256": raw_sha256,
                    "total_lines": total_lines,
                }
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
    if archived_rec is None and ((is_url and raw_bytes) or (archive and not is_url)):
        archived_rec = _archive_current()
    if want_ids:
        payload["identifiers"] = identifiers(clean_doc, is_html=False)
    if want_tables:
        if is_html:
            payload["tables"] = parsed_tables if parsed_tables is not None else []
        else:
            non_html_tables, tables_note = _extract_non_html_tables(target, clean_doc)
            payload["tables"] = non_html_tables
            if tables_note:
                payload["tables_note"] = tables_note
    if want_text or not payload:
        full_text = search_doc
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
    if locator is not None:
        payload["locator"] = locator

    raw_chars = len(raw)
    visible_chars = len(clean_doc)
    if "returned_chars" in payload:
        ret_chars = int(payload["returned_chars"])
    elif "matches" in payload:
        ret_chars = sum(
            len(str(m.get("context") or ""))
            for m in payload["matches"]
            if m.get("pattern") != "__truncated__"
        )
    else:
        ret_chars = 0
    payload["mechanical_checks"] = mechanical_checks
    payload["what_was_cut"] = {
        "raw_bytes": len(raw_bytes) if (raw_bytes or not raw) else len(raw.encode("utf-8", errors="replace")),
        "raw_chars": raw_chars,
        "visible_chars": visible_chars,
        "returned_chars": ret_chars,
        "omitted_chrome_chars": max(0, raw_chars - visible_chars - mechanical_checks["hidden_chars"]) if is_html else 0,
        "stripped_hidden_chars": mechanical_checks["hidden_chars"],
        "stripped_hidden_spans": mechanical_checks["hidden_span_count"],
        "truncated_chars": (
            max(0, visible_chars - int(payload["returned_chars"]))
            if payload.get("truncated")
            else 0
        ),
        "truncated": bool(payload.get("truncated", False)),
    }

    if pdf_provenance:
        prov = dict(pdf_provenance)
        is_ocr_prov = prov.get("source") == "ocr" or bool(prov.get("ocr"))
        prov["verbatim_text_layer"] = not is_ocr_prov
        # Deprecated (kept for one release for backward compatibility): no human verified this.
        prov["human_verified"] = False
    else:
        prov = {
            "source": "html" if is_html else "text",
            "ocr": False,
            "verbatim_text_layer": True,
            # Deprecated (kept for one release for backward compatibility): no human verified this.
            "human_verified": False,
        }
    if safety_verified_prov:
        prov.update(safety_verified_prov)
    payload["provenance"] = prov
    if decision_trace is not None:
        payload["classifier_trace"] = decision_trace
    if render_backend:
        payload["render_backend"] = render_backend

    has_grep_matches = bool(
        "matches" in payload
        and any(m.get("pattern") != "__truncated__" for m in payload["matches"])
    )
    # A grep miss is a citable absence only over verbatim text. OCR output is not verbatim
    # (recognition errors can hide a match), so an OCR miss stays a Hit with grep_matched=false.
    is_ocr = isinstance(pdf_provenance, dict) and pdf_provenance.get("source") == "ocr"
    grep_absence = (
        bool(grep_patterns)
        and not has_grep_matches
        and not (want_text or want_ids or want_tables)
        and not is_ocr
    )
    if grep_patterns and not has_grep_matches and is_ocr:
        payload["grep_matched"] = False
        payload.setdefault("caveats", []).append(
            "No grep match in OCR text -- NOT an absence: OCR is not verbatim and recognition "
            "errors can hide matches; check the original."
        )
    stats = savings(raw, json.dumps(payload, default=str))
    return {
        "outcome": None,
        "payload": payload,
        "raw": raw,
        "raw_sha256": raw_sha256,
        "grep_patterns": list(grep_patterns or []),
        "grep_absence": grep_absence,
        "is_html": is_html,
        "visible": visible,
        "pdf_provenance": pdf_provenance,
        "render_backend": render_backend,
        "archived": archived_rec,
        "stats": stats,
    }


@functools.wraps(_extract_target_impl)
def extract_target(target: str, **kwargs: Any) -> dict:
    """Fetch a URL or read a local file and extract fields/grep/tables/text.

    Shared by both `proviso extract` (CLI) and `proviso_extract` (MCP)
    so rate-limit accounting, CDP ungated-JS rendering fallback, PDF/OCR reads,
    and visibility checks behave identically. Keyword arguments are those of
    `_extract_target_impl` (its signature is carried by `functools.wraps`).

    Every `--grep` pattern, in both the preview pass and the final pass, draws
    on ONE regex time budget per call (#58). A call that exhausts it returns a
    USAGE_ERROR outcome naming the pattern, never an empty match list.
    """
    from . import userregex
    from .results import AccessBlocker, Blocker, Coverage
    try:
        with userregex.shared_budget():
            return _extract_target_impl(target, **kwargs)
    except userregex.PatternTooExpensive as exc:
        return {
            "outcome": AccessBlocker(
                query=target,
                coverage=Coverage(queried=["extract"], errored={"extract": "pattern-too-expensive"}),
                mechanism=Blocker.USAGE_ERROR,
                url=target,
                detail=str(exc),
            )
        }


# `wraps` copied the implementation's name (and its docstring); restore the public name.
extract_target.__name__ = "extract_target"
extract_target.__qualname__ = "extract_target"


def format_extract_citation(target: str, res: dict[str, Any]) -> str:
    """Format an evidentiary Markdown citation block for an `extract_target` result."""
    import time

    payload = res.get("payload") or {}
    archived = res.get("archived") or {}
    sha = str(res.get("raw_sha256") or archived.get("sha256") or "").strip()
    cap = str(archived.get("capture_id") or "").strip()
    retrieved = str(archived.get("retrieved") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    pdf_prov = res.get("pdf_provenance")
    prov = payload.get("provenance") or {}
    if pdf_prov:
        if pdf_prov.get("source") == "ocr" or pdf_prov.get("ocr"):
            text_kind = f"OCR ({pdf_prov.get('pages_ocred', '?')}p, NOT verbatim)"
        else:
            text_kind = "PDF text-layer (verbatim)"
    elif res.get("is_html"):
        text_kind = "HTML (chrome stripped)"
    else:
        text_kind = "plain-text"
    if prov.get("human_safety_verified"):
        tok = prov.get("safety_calibration_token") or ""
        text_kind += f"; human safety-reviewed ({tok})" if tok else "; human safety-reviewed"

    quotes: list[str] = []
    for m in payload.get("matches") or []:
        if not isinstance(m, dict) or m.get("pattern") == "__truncated__":
            continue
        ctx = " ".join(str(m.get("context") or "").split())
        if not ctx:
            continue
        pg = f" (p. {m['page']})" if "page" in m else ""
        ln = ""
        if "start_line" in m and "end_line" in m and "page" not in m:
            ln = f" ({_format_line_range(m['start_line'], m['end_line'])})"
        quotes.append(f'> "{ctx}"{pg}{ln}')
        if len(quotes) >= 5:
            break

    extra_blocks: list[str] = []
    extracted_tables = payload.get("tables") or []
    if extracted_tables:
        for t_idx, tbl in enumerate(extracted_tables[:3], start=1):
            if not tbl:
                continue
            header = [str(c).replace("|", r"\|") for c in tbl[0]]
            sep = ["---"] * len(header)
            t_lines = [
                f"| {' | '.join(header)} |",
                f"| {' | '.join(sep)} |",
            ]
            max_data_rows = 10
            data_rows = tbl[1:]
            for row in data_rows[:max_data_rows]:
                cells = [str(c).replace("|", r"\|") for c in row]
                if len(cells) < len(header):
                    cells.extend([""] * (len(header) - len(cells)))
                elif len(cells) > len(header):
                    cells = cells[: len(header)]
                t_lines.append(f"| {' | '.join(cells)} |")
            if len(data_rows) > max_data_rows:
                t_lines.append(f"*(table {t_idx}: +{len(data_rows) - max_data_rows} more rows)*")
            extra_blocks.append("\n".join(t_lines))
        if len(extracted_tables) > 3:
            extra_blocks.append(f"*(+{len(extracted_tables) - 3} more tables omitted)*")

    extracted_ids = payload.get("identifiers") or {}
    if isinstance(extracted_ids, dict) and extracted_ids:
        id_lines: list[str] = []
        for kind, vals in sorted(extracted_ids.items()):
            if not vals:
                continue
            shown = ", ".join(f"`{v}`" for v in vals[:10])
            suffix = f" (+{len(vals) - 10} more)" if len(vals) > 10 else ""
            id_lines.append(f"- Identifiers ({kind}): {shown}{suffix}")
        if id_lines:
            extra_blocks.append("\n".join(id_lines))

    if not quotes and not extra_blocks and payload.get("text"):
        excerpt = " ".join(str(payload["text"]).split())[:300]
        if excerpt:
            quotes.append(f'> "{excerpt}"')

    loc = payload.get("locator") or {}
    loc_range = loc.get("range")
    src_target = str(loc.get("path") or target) if loc_range else target
    loc_tag = f":{loc_range}" if loc_range else ""
    meta_parts = [f"retrieved {retrieved}", text_kind]
    if loc.get("line_sha256"):
        meta_parts.append(f"line_sha256:{str(loc['line_sha256'])[:16]}")
    if sha:
        meta_parts.append(f"sha256:{sha[:16]}")
    if cap:
        meta_parts.append(f"capture:{cap}")
    src_line = f"- Source: `{src_target}{loc_tag}` ({'; '.join(meta_parts)})"
    if res.get("grep_absence"):
        pats = ", ".join(repr(p) for p in (res.get("grep_patterns") or []))
        return "\n".join([
            f"- Absence claim: 0 matches for {pats} in `{target}` ({'; '.join(meta_parts)}).",
            src_line,
        ])
    body_blocks = [*quotes, *extra_blocks]
    if body_blocks:
        return "\n".join([*body_blocks, src_line])
    return src_line


def build_extract_json_payload(target: str, res: dict[str, Any], *, cite: bool = False) -> dict[str, Any]:
    """Build the typed-outcome JSON/MCP payload for a completed `extract_target` call.

    Always places `"outcome"` first (`"VerifiedAbsence"` when `--grep` matched nothing
    on a successfully read document, otherwise `"Hit"`), keeping every existing extract
    field unchanged after it.
    """
    from .results import Coverage

    payload = res["payload"]
    stats = res["stats"]
    archived = res.get("archived")
    sha = str(res.get("raw_sha256") or "")
    cov = Coverage(queried=["extract"], responsive=["extract"], indexes=["extract"]).to_dict()
    if res.get("grep_absence"):
        pats = list(res.get("grep_patterns") or [])
        pats_desc = ", ".join(repr(p) for p in pats)
        sha_part = f" (sha256 {sha})" if sha else ""
        pdf_prov = res.get("pdf_provenance") or {}
        caveats = (
            ["Extracted via OCR -- NOT verbatim, NOT human-verified; OCR errors may hide matches."]
            if pdf_prov.get("source") == "ocr"
            else []
        )
        out: dict[str, Any] = {
            "outcome": "VerifiedAbsence",
            "target": target,
            "coverage": cov,
            **({"raw_sha256": sha} if sha else {}),
            "searched": f"these grep patterns ({pats_desc}) in this document{sha_part}",
            "asked": [
                {
                    "query": p,
                    "source": "extract",
                    "params": {"target": target, **({"sha256": sha} if sha else {})},
                    "exact_match_supported": True,
                }
                for p in pats
            ],
            "not_searched": ["other documents, versions, or pages not fetched"],
            "caveats": caveats,
            **payload,
            "savings": stats,
        }
    else:
        out = {
            "outcome": "Hit",
            "target": target,
            "coverage": cov,
            **({"raw_sha256": sha} if sha else {}),
            **payload,
            "savings": stats,
        }
    if archived:
        out["archived"] = archived
    if cite:
        out["citation"] = format_extract_citation(target, res)
    return out
