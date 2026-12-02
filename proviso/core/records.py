"""Helpers for inspecting and summarising stored upstream records.

Shared by both the CLI (`proviso record`) and MCP (`proviso_record`) so field
matching, suggestions, and listing summaries stay strictly identical.
"""
from __future__ import annotations

import difflib
import json
from typing import Any, Iterable

TITLE_KEYS: tuple[str, ...] = (
    "title",
    "caseName",
    "case_name",
    "name",
    "entity_name",
    "Recipient Name",
    "recipient_name",
    "registrant_name",
    "organization_name",
    "legal_name",
    "company_name",
    "description",
)

URL_KEYS: tuple[str, ...] = (
    "url",
    "absolute_url",
    "html_url",
    "link",
    "href",
    "uri",
)

TITLE_MAX_CHARS = 60
AVAILABLE_KEYS_DISPLAY_LIMIT = 40
MIN_SUBSTRING_CHARS = 3


def normalise_field_name(name: str) -> str:
    """Lowercase and strip every non-alphanumeric character."""
    return "".join(ch for ch in str(name).lower() if ch.isalnum())


def select_fields(
    payload: dict[str, Any],
    wanted: Iterable[str],
) -> tuple[dict[str, Any], dict[str, str | list[str]], dict[str, list[str]]]:
    """Select requested fields from ``payload`` with normalised fallback matching.

    Matching precedence for each requested field ``w``:
      1. Exact key present in ``payload`` (not recorded in ``field_map``).
      2. Exact normalised match (lowercase, alphanumeric only).
      3. Normalised substring match (unique or multiple; when several keys
         match, all of them are included and recorded as a list in ``field_map``).
      4. Unmatched: recorded in ``unmatched`` mapped to close-match suggestions
         from ``difflib.get_close_matches`` over the normalised keys, mapped
         back to the real key names.

    Returns ``(selected, field_map, unmatched)``.
    """
    if not isinstance(payload, dict):
        payload = {}

    # Preserve original key order while indexing normalised keys -> real keys.
    norm_to_keys: dict[str, list[str]] = {}
    for key in payload:
        nk = normalise_field_name(key)
        if nk:
            norm_to_keys.setdefault(nk, []).append(key)
    norm_candidates = list(norm_to_keys.keys())

    selected: dict[str, Any] = {}
    field_map: dict[str, str | list[str]] = {}
    unmatched: dict[str, list[str]] = {}
    seen_wanted: set[str] = set()

    for raw in wanted:
        w = str(raw).strip()
        if not w or w in seen_wanted:
            continue
        seen_wanted.add(w)

        # 1. Exact literal key match — works unchanged, no remapping needed.
        if w in payload:
            selected[w] = payload[w]
            continue

        w_norm = normalise_field_name(w)
        if not w_norm:
            unmatched[w] = []
            continue

        # 2. Exact normalised match.
        matched_keys = list(norm_to_keys.get(w_norm, ()))

        # 3. Normalised substring match (3+ chars: `a` or `id` would match most keys).
        if not matched_keys and len(w_norm) >= MIN_SUBSTRING_CHARS:
            matched_keys = [
                key
                for nk, keys in norm_to_keys.items()
                if w_norm in nk
                for key in keys
            ]

        if matched_keys:
            for k in matched_keys:
                selected[k] = payload[k]
            field_map[w] = matched_keys[0] if len(matched_keys) == 1 else matched_keys
        else:
            close_norms = difflib.get_close_matches(w_norm, norm_candidates, n=3, cutoff=0.6)
            suggestions: list[str] = []
            for cn in close_norms:
                for real_key in norm_to_keys[cn]:
                    if real_key not in suggestions:
                        suggestions.append(real_key)
            unmatched[w] = suggestions

    return selected, field_map, unmatched


def format_field_map(field_map: dict[str, str | list[str]]) -> str:
    """Format ``field_map`` for CLI stderr diagnostics."""
    parts: list[str] = []
    for req, mapped in field_map.items():
        if isinstance(mapped, list):
            joined = ", ".join(json.dumps(k) for k in mapped)
            parts.append(f"{req} -> {joined} (ambiguous: matched {len(mapped)} keys)")
        else:
            parts.append(f"{req} -> {json.dumps(mapped)}")
    return ", ".join(parts)


def format_unmatched(unmatched: dict[str, list[str]]) -> str:
    """Format ``unmatched`` fields and suggestions for CLI stderr / MCP errors."""
    parts: list[str] = []
    for req, suggestions in unmatched.items():
        if suggestions:
            parts.append(f"{req} (did you mean: {', '.join(suggestions)}?)")
        else:
            parts.append(req)
    return ", ".join(parts)


def _extract_text(value: Any) -> str:
    """Coerce a scalar or single-string-list payload value into collapsed text."""
    if isinstance(value, str):
        return " ".join(value.split())
    if isinstance(value, list) and value and isinstance(value[0], str):
        return " ".join(value[0].split())
    return ""


def record_summary(payload: dict[str, Any] | None) -> dict[str, str]:
    """Derive compact ``title`` (<=60 chars) and ``url`` from a stored payload."""
    if not isinstance(payload, dict):
        return {"title": "", "url": ""}

    title = ""
    for key in TITLE_KEYS:
        if key in payload:
            text = _extract_text(payload[key])
            if text:
                title = text[:TITLE_MAX_CHARS]
                break

    url = ""
    for key in URL_KEYS:
        if key in payload:
            val = payload[key]
            if isinstance(val, str) and val.strip():
                url = val.strip()
                break

    return {"title": title, "url": url}
