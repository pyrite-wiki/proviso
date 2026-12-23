"""Offline drift recheck for previously extracted local source evidence.

Given a JSON evidence file (or directory of JSON evidence files) emitted by
`proviso extract --json` / `--out`, re-reads each quoted local source file
under `path_policy.local_path_allowed`, re-hashes both the full file and any
line-range locator, and returns a typed drift report with `"outcome"` first.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .extract import _format_line_range, _slice_lines, parse_target_line_range
from .path_policy import local_path_allowed


def _is_url(ref: str) -> bool:
    return ref.startswith(("http://", "https://"))


def _find_moved_range(full_text: str, snippet: str) -> dict[str, Any] | None:
    if not snippet:
        return None
    idx = full_text.find(snippet)
    if idx < 0:
        return None
    start_line = full_text.count("\n", 0, idx) + 1
    end_pos = max(idx, idx + len(snippet) - 1)
    end_line = full_text.count("\n", 0, end_pos) + 1
    return {
        "start_line": start_line,
        "end_line": end_line,
        "range": _format_line_range(start_line, end_line),
    }


def _recheck_record(
    record: dict[str, Any],
    *,
    evidence_file: str,
    allow_unsafe_paths: bool = False,
) -> dict[str, Any]:
    loc = record.get("locator") if isinstance(record.get("locator"), dict) else {}
    raw_target = str(loc.get("path") or record.get("target") or "").strip()
    if not raw_target:
        return {
            "evidence_file": evidence_file,
            "target": "",
            "status": "skipped",
            "drift_kind": "no_target",
            "outcome": "AccessBlocker",
            "detail": "Evidence record has no `target` or `locator.path`.",
        }

    if _is_url(raw_target):
        return {
            "evidence_file": evidence_file,
            "target": raw_target,
            "status": "skipped",
            "drift_kind": "remote_url",
            "outcome": "Hit",
            "detail": "Remote URL target skipped by offline local recheck.",
        }

    source_path_str, parsed_range = parse_target_line_range(raw_target)
    if not allow_unsafe_paths:
        ok_path, path_err = local_path_allowed(source_path_str)
        if not ok_path:
            return {
                "evidence_file": evidence_file,
                "target": source_path_str,
                "status": "blocked",
                "drift_kind": "path_policy_refused",
                "outcome": "AccessBlocker",
                "detail": path_err,
            }

    p = Path(source_path_str).expanduser()
    if not p.exists() or p.is_dir():
        return {
            "evidence_file": evidence_file,
            "target": source_path_str,
            "status": "missing",
            "drift_kind": "file_missing" if not p.exists() else "target_is_directory",
            "outcome": "AccessBlocker",
            "detail": f"Local source file is missing or not a regular file: {source_path_str}",
        }

    raw_bytes = p.read_bytes()
    current_file_sha = hashlib.sha256(raw_bytes).hexdigest()
    expected_file_sha = str(loc.get("file_sha256") or record.get("raw_sha256") or "").strip()
    current_text = raw_bytes.decode("utf-8", errors="replace")

    start_line = loc.get("start_line")
    end_line = loc.get("end_line")
    if (start_line is None or end_line is None) and parsed_range is not None:
        start_line, end_line = parsed_range

    expected_line_sha = str(loc.get("line_sha256") or "").strip()
    expected_text = record.get("text") if isinstance(record.get("text"), str) else ""

    base: dict[str, Any] = {
        "evidence_file": evidence_file,
        "target": source_path_str,
        **({"expected_file_sha256": expected_file_sha} if expected_file_sha else {}),
        "current_file_sha256": current_file_sha,
    }

    if isinstance(start_line, int) and isinstance(end_line, int):
        base["expected_locator"] = {
            "start_line": start_line,
            "end_line": end_line,
            "range": _format_line_range(start_line, end_line),
            **({"line_sha256": expected_line_sha} if expected_line_sha else {}),
        }
        try:
            current_slice, _s, _e, total_lines, current_line_sha = _slice_lines(
                current_text, start_line, end_line
            )
        except ValueError as exc:
            moved = _find_moved_range(current_text, expected_text) if expected_text else None
            out = {
                **base,
                "status": "drifted",
                "drift_kind": "moved" if moved else "line_range_out_of_bounds",
                "outcome": "Hit" if moved else "VerifiedAbsence",
                "detail": str(exc),
            }
            if moved:
                out["new_locator"] = moved
            return out

        base["current_line_sha256"] = current_line_sha
        base["current_total_lines"] = total_lines

        range_matches = (
            (current_line_sha == expected_line_sha)
            if expected_line_sha
            else (not expected_text or current_slice == expected_text)
        )
        file_matches = (not expected_file_sha) or (current_file_sha == expected_file_sha)

        if range_matches and file_matches:
            return {
                **base,
                "status": "unchanged",
                "drift_kind": "none",
                "outcome": "Hit",
                "detail": f"{source_path_str}:{_format_line_range(start_line, end_line)} unchanged.",
            }
        if range_matches and not file_matches:
            return {
                **base,
                "status": "drifted",
                "drift_kind": "outside_range",
                "outcome": "Hit",
                "detail": (
                    f"{source_path_str}:{_format_line_range(start_line, end_line)} content is intact, "
                    "but the underlying file hash changed outside the quoted range."
                ),
            }
        moved = _find_moved_range(current_text, expected_text) if expected_text else None
        if moved and (moved["start_line"] != start_line or moved["end_line"] != end_line):
            return {
                **base,
                "status": "drifted",
                "drift_kind": "moved",
                "outcome": "Hit",
                "new_locator": moved,
                "detail": (
                    f"Quoted text moved from {_format_line_range(start_line, end_line)} "
                    f"to {moved['range']}."
                ),
            }
        return {
            **base,
            "status": "drifted",
            "drift_kind": "content_changed",
            "outcome": "VerifiedAbsence",
            "detail": (
                f"{source_path_str}:{_format_line_range(start_line, end_line)} changed "
                "since extraction."
            ),
        }

    # Whole-file fallback (no line-range locator recorded).
    if expected_file_sha and current_file_sha == expected_file_sha:
        return {
            **base,
            "status": "unchanged",
            "drift_kind": "none",
            "outcome": "Hit",
            "detail": f"{source_path_str} unchanged (sha256 matches).",
        }
    return {
        **base,
        "status": "drifted",
        "drift_kind": "file_changed",
        "outcome": "VerifiedAbsence",
        "detail": f"{source_path_str} hash changed since extraction.",
    }


def _collect_evidence_files(evidence_path: Path) -> list[Path]:
    if evidence_path.is_file():
        return [evidence_path]
    files: list[Path] = []
    for p in sorted(evidence_path.rglob("*.json")):
        if any(part.startswith(".") for part in p.relative_to(evidence_path).parts):
            continue
        if p.is_file():
            files.append(p)
    return files


def recheck_evidence(
    evidence_path: str | Path,
    *,
    allow_unsafe_paths: bool = False,
) -> dict[str, Any]:
    """Recheck one evidence JSON file or a directory of evidence JSON files."""
    path = Path(evidence_path).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"Evidence path not found: {evidence_path}")

    files = _collect_evidence_files(path)
    results: list[dict[str, Any]] = []
    for fpath in files:
        try:
            data = json.loads(fpath.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            if path.is_file():
                raise ValueError(f"Invalid evidence JSON in {fpath}: {exc}") from exc
            results.append({
                "evidence_file": str(fpath),
                "target": "",
                "status": "skipped",
                "drift_kind": "invalid_json",
                "outcome": "AccessBlocker",
                "detail": str(exc),
            })
            continue

        if isinstance(data, dict):
            records = [data]
        elif isinstance(data, list):
            records = [item for item in data if isinstance(item, dict)]
        else:
            if path.is_file():
                raise ValueError(f"Evidence JSON in {fpath} must be an object or array of objects.")
            continue

        for rec in records:
            results.append(
                _recheck_record(
                    rec,
                    evidence_file=str(fpath),
                    allow_unsafe_paths=allow_unsafe_paths,
                )
            )

    counts = {
        "unchanged": sum(1 for r in results if r["status"] == "unchanged"),
        "drifted": sum(1 for r in results if r["status"] == "drifted"),
        "missing": sum(1 for r in results if r["status"] == "missing"),
        "blocked": sum(1 for r in results if r["status"] == "blocked"),
        "skipped": sum(1 for r in results if r["status"] == "skipped"),
    }
    if counts["drifted"] > 0:
        top_outcome = "VerifiedAbsence"
        top_status = "drifted"
    elif counts["missing"] > 0 or counts["blocked"] > 0:
        top_outcome = "AccessBlocker"
        top_status = "blocked" if counts["blocked"] > 0 else "missing"
    else:
        top_outcome = "Hit"
        top_status = "unchanged"

    return {
        "outcome": top_outcome,
        "status": top_status,
        "checked": len(results),
        **counts,
        "results": results,
    }
