"""Zero-dependency MCP JSON-RPC 2.0 server over `proviso`.

Exposes `proviso_sources`, `proviso_search`, `proviso_investigate`,
`proviso_extract`, `proviso_record`, `proviso_limits`, `proviso_bulk`,
`proviso_hosts`, `proviso_gate_list`, `proviso_gate_cancel`,
`proviso_archive_verify`, `proviso_doctor`, `proviso_feedback`, and
`proviso_pack_manage` as standard Model Context Protocol (MCP) tools returning
structured JSON payloads.

Run as stdio server via `proviso mcp` or `proviso-mcp`.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import contextvars
import copy
from dataclasses import dataclass, field, replace
import json
import math
import os
from pathlib import Path
import sys
import tempfile
import threading
from typing import Any, Callable, TextIO

from .core.env import RequestCancelled, arg_get, cancel_event_var, env_get
from . import __version__
from .core import archive as _archive
from .core.archive import default_archive_path
from .core import doctor as _doctor
from .core import extract as _extract
from .core import feedback as _feedback
from .core import gates as _gates
from .core import http as _http
from .core import investigate as _investigate
from .core import pdf as _pdf
from .core.preflight import validate_source_options
from .core.limits import Limiter, POLICIES
from .core.registry import (
    all_specs,
    available_optional_plugins,
    disabled_optional_plugin,
    enabled_packs,
    get_spec,
    known_packs,
    set_pack_enabled,
)
from .core.results import Hit
from .core.store import Store, db_location

_MCP_SENSITIVE_PARTS = frozenset({
    ".ssh", ".aws", ".gnupg", ".kube", ".env", ".netrc", ".npmrc", ".pypirc",
    ".zsh_history", ".bash_history",
})
_MCP_SENSITIVE_NAMES = frozenset({
    "id_rsa", "id_ed25519", "id_ecdsa", "credentials",
    "store.db", "store.db-wal", "store.db-shm", "store.db-journal",
    ".zsh_history", ".bash_history",
})
_MCP_SENSITIVE_SUBPATHS: tuple[tuple[str, ...], ...] = (
    (".config", "courtlistener"),
)


def _has_sensitive_subpath(parts_low: tuple[str, ...]) -> bool:
    for sub in _MCP_SENSITIVE_SUBPATHS:
        n = len(sub)
        if n <= len(parts_low):
            for i in range(len(parts_low) - n + 1):
                if parts_low[i : i + n] == sub:
                    return True
    return False


def _mcp_local_path_allowed(target: str) -> tuple[bool, str]:
    """Restrict MCP local file extraction to safe roots and non-credential files."""
    try:
        resolved = Path(target).expanduser().resolve()
    except OSError as e:
        return False, f"Invalid local path: {e}"
    archive_root = default_archive_path().resolve()
    try:
        rel_to_archive = resolved.relative_to(archive_root)
        in_archive = True
    except ValueError:
        rel_to_archive = None
        in_archive = False

    parts_low_tuple = tuple(part.lower() for part in resolved.parts)
    parts_low = set(parts_low_tuple)
    proviso_blocked = ".proviso" in parts_low and not in_archive
    if in_archive and rel_to_archive is not None:
        if any(part.lower() == ".proviso" for part in rel_to_archive.parts):
            proviso_blocked = True

    if (
        proviso_blocked
        or (parts_low & _MCP_SENSITIVE_PARTS)
        or _has_sensitive_subpath(parts_low_tuple)
        or resolved.name.lower() in _MCP_SENSITIVE_NAMES
        or resolved.name.lower().startswith(".env.")
    ):
        return False, f"Refused: {target!r} points to a sensitive credential or ledger file."
    roots = [
        Path.cwd().resolve(),
        archive_root,
        Path(tempfile.gettempdir()).resolve(),
    ]
    extra_roots = (env_get("PROVISO_MCP_EXTRACT_ROOTS") or "").strip()
    if extra_roots:
        for raw_r in extra_roots.split(os.pathsep):
            if raw_r.strip():
                roots.append(Path(raw_r.strip()).expanduser().resolve())
    for root in roots:
        try:
            resolved.relative_to(root)
            return True, ""
        except ValueError:
            continue
    return (
        False,
        "Refused: MCP local file access is restricted to HTTP(S) URLs or local files inside "
        "the workspace, archive, or temp directory (extend via PROVISO_MCP_EXTRACT_ROOTS).",
    )

PROTOCOL_VERSION = "2025-03-26"

MCP_INSTRUCTIONS = (
    "proviso is an evidentiary public-records research server. Follow this contract strictly:\n"
    "1. Six Outcomes (all return with isError=false via `outcome`): `Hit`, `VerifiedAbsence` "
    "(bounded zero-result proof), `AccessBlocker` (403/404/WAF/SPA/bad-id -- NEVER absence), "
    "`RateLimited` (check `proviso_limits`, do not loop), `AwaitingHuman` (`resume_token`; inspect "
    "via `proviso_gate_get`), and `Held` (safety quarantine with redacted flags + `resume_token`; "
    "STOP for human review in `proviso gate ui` -- never bypass or self-approve).\n"
    "2. Bounded negatives: `VerifiedAbsence` holds ONLY for `asked` (`exact_match_supported=false` "
    "means fuzzy) bounded by `not_searched` and `caveats`. Never state an unqualified negative.\n"
    "3. Counts & phrases: cite `total_matches` only when present (`counts=true`), never `len(results)` "
    "trimmed by `limit`. Pass `options={\"exact\": true}` (or quote `'\"Phrase\"'`) on `sec`/`courtlistener`.\n"
    "4. Discovery & bulk: call `proviso_sources(source=...)` before `options`; check `bulk_ready` "
    "(`proviso_investigate` skips cold bulk unless `include_cold_bulk=true` or `proviso bulk warm`). "
    "Use `proviso_pack_manage` for optional packs and `proviso_feedback` to log friction.\n"
    "5. Verbatim extraction: use `proviso_extract` for quotes/IDs/PDFs (check `provenance.source==\"ocr\"`). "
    "Read `proviso://skill/proviso-usage` and `proviso://references/sources` via `resources/read`."
)

MCP_RESOURCES: tuple[tuple[str, str, str, str], ...] = (
    (
        "proviso://skill/proviso-usage",
        "proviso-usage",
        "Epistemic contract, typed Outcome rules, CLI/MCP workflows, and verbatim extraction guide (SKILL.md).",
        "SKILL.md",
    ),
    (
        "proviso://references/sources",
        "proviso-sources-reference",
        "Per-source syntax, identifier formats, counting rules, and caveats across built-in and optional sources.",
        "references/sources.md",
    ),
)


def skill_asset_dir() -> Path:
    """Return bundled `_skills/proviso-usage` (or repo `skills/proviso-usage` in editable checkouts)."""
    pkg_root = Path(__file__).resolve().parent
    bundled = pkg_root / "_skills" / "proviso-usage"
    if (bundled / "SKILL.md").is_file():
        return bundled
    return pkg_root.parent / "skills" / "proviso-usage"


def list_mcp_resources() -> list[dict[str, Any]]:
    """Return MCP resource descriptors exposed via `resources/list`."""
    return [
        {
            "uri": uri,
            "name": name,
            "description": desc,
            "mimeType": "text/markdown",
        }
        for uri, name, desc, _rel in MCP_RESOURCES
    ]


def read_mcp_resource(uri: str) -> list[dict[str, Any]]:
    """Read an allowlisted MCP markdown resource without initializing store.db."""
    base = skill_asset_dir()
    for res_uri, _name, _desc, rel_path in MCP_RESOURCES:
        if uri == res_uri:
            target = base / rel_path
            if not target.is_file():
                raise FileNotFoundError(f"Bundled resource file missing: {rel_path}")
            return [{
                "uri": res_uri,
                "mimeType": "text/markdown",
                "text": target.read_text(encoding="utf-8"),
            }]
    raise KeyError(uri)


def list_mcp_tools() -> list[dict[str, Any]]:
    """Return MCP tool definitions exposing proviso capabilities."""
    source_names = [s.name for s in all_specs()]
    return [
        {
            "name": "proviso_sources",
            "description": "List registered proviso sources/plugins with corpus, counts, and epistemic caveats.",
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": {"type": "string", "description": "Optional single source/plugin name."},
                    "pack": {"type": "string", "description": "Optional pack slug filter (e.g. us-state-local, corporate-finance, courts-legal)."},
                    "list_packs": {"type": "boolean", "default": False, "description": "Return available pack slugs, descriptions, and source counts (including optional_available)."},
                    "brief": {"type": "boolean", "description": "Compact summary mode (default: true when listing all sources, false when inspecting one source)."},
                    "include_optional": {"type": "boolean", "default": False, "description": "Temporarily include opt-in source-pack sources when inspecting sources."},
                },
            },
        },
        {
            "name": "proviso_search",
            "description": "Search one registered source or plugin and return a typed Outcome (Hit, VerifiedAbsence, AccessBlocker, RateLimited, AwaitingHuman, Held).",
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True},
            "inputSchema": {
                "type": "object",
                "required": ["source"],
                "properties": {
                    "source": {
                        "type": "string",
                        **({"enum": source_names} if source_names else {}),
                        "description": "Source or plugin name (call proviso_sources(source=...) to inspect valid options keys).",
                    },
                    "query": {"type": "string", "default": "", "description": "Search query string (optional when options specifies detail, ein, company, idv, case, committee, etc.)."},
                    "limit": {"type": "integer", "default": 10},
                    "use_cache": {"type": "boolean", "default": True},
                    "wait_max_s": {"type": "number", "default": 5.0, "description": "Max seconds to wait for politeness spacing / short minute windows (default: 5.0)."},
                    "verbose": {"type": "boolean", "default": False, "description": "Include full probes, default Result fields, and up to 10 CourtListener recap_documents (default: false)."},
                    "options": {"type": "object", "description": "Source-specific flags validated fail-closed against `proviso_sources(source=...)`."},
                },
            },
        },
        {
            "name": "proviso_investigate",
            "description": "Run a coordinated cross-source sweep and automatic secondary identifier pivots (CIK, EIN, UEI, domains).",
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True},
            "inputSchema": {
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": {"type": "string", "description": "Target entity, contractor, or organization name."},
                    "sources": {"type": "array", "items": {"type": "string"}},
                    "domain": {"type": "string", "description": "Optional domain to run crtsh + wayback + TLS pivots."},
                    "limit": {"type": "integer", "default": 5},
                    "use_cache": {"type": "boolean", "default": True},
                    "include_cold_bulk": {
                        "type": "boolean",
                        "default": False,
                        "description": "Download/query un-warmed local bulk sources (fara, sanctions, icij) instead of skipping them cleanly.",
                    },
                    "ready_only": {
                        "type": "boolean",
                        "default": False,
                        "description": "Run only configured/keyless live sources (skipping unconfigured APIs and cold/stale bulk sources cleanly without marking incomplete).",
                    },
                    "compact": {"type": "boolean", "default": True, "description": "Return compact digest (top-3 hits + asked + caveats per source) instead of full raw tree."},
                    "verbose": {"type": "boolean", "default": False, "description": "Include full probes, default Result fields, and up to 10 CourtListener recap_documents (default: false)."},
                    "wait_max_s": {"type": "number", "default": 5.0},
                },
            },
        },
        {
            "name": "proviso_extract",
            "description": (
                "Fetch a URL or local text/HTML/PDF file with shared rate-limit accounting and extract grep matches, "
                "identifiers, tables, or readable text. Defaults to max_chars=12000 to protect the context window "
                "(pass max_chars=0 for unlimited; CLI --json is unlimited by default). On walls, rate limits, safety "
                "quarantines, or CAPTCHA gates, returns a typed Outcome (AccessBlocker, RateLimited, AwaitingHuman, "
                "Held) with isError=false."
            ),
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True},
            "inputSchema": {
                "type": "object",
                "required": ["target"],
                "properties": {
                    "target": {"type": "string", "description": "HTTP(S) URL or allowed local file path."},
                    "grep": {"type": "array", "items": {"type": "string"}},
                    "ids": {"type": "boolean", "default": False},
                    "tables": {"type": "boolean", "default": False},
                    "text": {"type": "boolean", "default": False},
                    "max_chars": {
                        "type": "integer",
                        "default": _extract.DEFAULT_EXTRACT_MAX_CHARS,
                        "description": (
                            "Max text characters to return (default: 12000 to protect the context window; "
                            "pass 0 for unlimited; CLI --json is unlimited by default). "
                            "Truncation sets truncated=true and total_chars."
                        ),
                    },
                    "browser": {"type": "boolean", "default": False},
                    "no_ocr": {"type": "boolean", "default": False},
                    "ocr_pages": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 50,
                        "description": "Maximum PDF pages to OCR when OCR fallback is used (default: 50; 0 for unlimited).",
                    },
                    "archive": {
                        "type": "boolean",
                        "default": False,
                        "description": "Archive local file and extracted text to PROVISO_ARCHIVE (URLs always archive on capture).",
                    },
                    "safety_policy": {
                        "type": "string",
                        "enum": ["auto", "strict", "off"],
                        "default": "auto",
                        "description": "Safety quarantine policy for hidden/adversarial text (default: auto).",
                    },
                    "resume_token": {
                        "type": "string",
                        "description": "SAFETY_REVIEW gate resume_token after human approval via `proviso gate ui` or `proviso gate review`.",
                    },
                    "cite": {
                        "type": "boolean",
                        "default": False,
                        "description": "Include a formatted evidentiary Markdown citation block (`citation`) with provenance and SHA-256.",
                    },
                },
            },
        },
        {
            "name": "proviso_record",
            "description": (
                "List or inspect full raw upstream records stored automatically in SQLite by searches. "
                "When listing (no record_id), returns rows with title and url plus count, total, and "
                "truncated (default limit 50). When inspecting with fields, matches keys using "
                "normalised exact/substring matching and returns field_map and unmatched_fields."
            ),
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "record_id": {"type": "string", "description": "Stored record_id to inspect (omit to list records)."},
                    "source": {"type": "string", "description": "Filter listing by source name."},
                    "query": {"type": "string", "description": "Filter listing by query substring."},
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "default": 50,
                        "description": "Maximum number of records to return when listing (default: 50).",
                    },
                    "fields": {
                        "type": "string",
                        "description": (
                            "Comma-separated payload fields to keep (supports normalised exact and "
                            "substring matching, e.g. 'description,amount' -> 'Description', 'Award Amount')."
                        ),
                    },
                },
            },
        },
        {
            "name": "proviso_limits",
            "description": "Inspect shared SQLite rate-limit usage, active 429 blocks, and backoff timers.",
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": {"type": "string", "description": "Optional source name filter."},
                },
            },
        },
        {
            "name": "proviso_gate_list",
            "description": "List CAPTCHA/login gates filtered by state (default: awaiting_human; also done, cancelled, or all) and optional source.",
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "state": {
                        "type": "string",
                        "enum": ["awaiting_human", "done", "cancelled", "rejected", "all"],
                        "default": "awaiting_human",
                        "description": "Filter by gate state (default: awaiting_human).",
                    },
                    "source": {"type": "string", "description": "Optional source name filter."},
                },
            },
        },
        {
            "name": "proviso_gate_get",
            "description": "Inspect a humanomation gate job by resume_token (awaiting_human, done, or cancelled), including its archived files and parsed Outcome when completed.",
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
            "inputSchema": {
                "type": "object",
                "required": ["token"],
                "properties": {
                    "token": {"type": "string", "description": "Gate resume_token from AwaitingHuman."},
                },
            },
        },
        {
            "name": "proviso_gate_cancel",
            "description": "Dismiss one open gate by token, or bulk-cancel gates by age (`older_than`, e.g. '24h', '30d') or `source`.",
            "annotations": {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "token": {"type": "string", "description": "Gate token to cancel."},
                    "older_than": {"type": "string", "description": "Duration threshold for bulk cancel (e.g. '24h', '30d')."},
                    "source": {"type": "string", "description": "Filter bulk cancel by source name."},
                    "reason": {"type": "string", "description": "Optional audit reason recorded in the ledger."},
                },
            },
        },
        {
            "name": "proviso_archive_verify",
            "description": "Verify archived evidence files and SHA-256 checksums against the archive manifest.",
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "archive_dir": {"type": "string", "description": "Optional archive directory override."},
                },
            },
        },
        {
            "name": "proviso_doctor",
            "description": "Run read-only diagnostics covering API keys (booleans only), web backend, binaries, storage, limits, gates, and archive health.",
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {},
            },
        },
        {
            "name": "proviso_feedback",
            "description": (
                "Append a private, owner-only (0600) timestamped usability friction note to "
                "FEEDBACK.local.md (or $PROVISO_FEEDBACK) without opening store.db."
            ),
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False},
            "inputSchema": {
                "type": "object",
                "required": ["text"],
                "properties": {
                    "text": {
                        "type": "string",
                        "description": "What you tried, what happened, and what you expected (keep local/private; redact before public GitHub issues).",
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["low", "medium", "high"],
                        "default": "medium",
                        "description": "Friction severity: low (papercut), medium (cost time), high (blocked task or risked wrong conclusion).",
                    },
                },
            },
        },
        {
            "name": "proviso_pack_manage",
            "description": (
                "Enable or disable an opt-in shipped source pack (e.g. 'us-state-local', 'federal-open-data', "
                "'vendor-docs', or 'all'), persisting to enabled-packs.json and refreshing active sources immediately."
            ),
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False},
            "inputSchema": {
                "type": "object",
                "required": ["pack", "enable"],
                "properties": {
                    "pack": {
                        "type": "string",
                        "description": "Optional source pack slug (e.g. 'us-state-local', 'federal-open-data', 'vendor-docs', or 'all').",
                    },
                    "enable": {
                        "type": "boolean",
                        "description": "True to enable the pack, False to disable it.",
                    },
                },
            },
        },
        {
            "name": "proviso_bulk",
            "description": (
                "Inspect local SQLite bulk index readiness (`action='status'`, read-only, never creates store.db) "
                "or download and index bulk sources (`action='warm'`)."
            ),
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["status", "warm"],
                        "default": "status",
                        "description": "'status' (read-only readiness inspection) or 'warm' (download and index local SQLite bulk sources).",
                    },
                    "sources": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Bulk source names (fara, sanctions, icij, brokers, fec, exclusions). Defaults to all for 'status' or investigate suite (fara, sanctions, icij) for 'warm'.",
                    },
                    "all": {
                        "type": "boolean",
                        "default": False,
                        "description": "For action='warm': warm all 6 bulk sources.",
                    },
                    "refresh": {
                        "type": "boolean",
                        "default": False,
                        "description": "For action='warm': force re-download and re-index even if already warm.",
                    },
                    "cycles": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "default": [2024],
                        "description": "For action='warm' with fec: election cycles (default: [2024]).",
                    },
                },
            },
        },
        {
            "name": "proviso_hosts",
            "description": "List the browser-tier public-records host allow-list (shipped defaults plus ~/.proviso/allowed_hosts.json).",
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {},
            },
        },
    ]


def _text_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"), default=str)}],
        "isError": is_error,
    }


_compact_investigation_report = _investigate.compact_investigation_report


def _tool_sources(args: dict[str, Any]) -> dict[str, Any]:
    include_optional = bool(args.get("include_optional", False))
    if arg_get(args, "list_packs", "list_beats", False):
        opt_rows = available_optional_plugins()
        packs = known_packs(include_optional=include_optional)
        counts = {b: len(all_specs(pack=b, include_optional=include_optional)) for b in packs}
        out_packs = []
        for b, desc in sorted(packs.items()):
            opt_for_pack = [r["name"] for r in opt_rows if r.get("pack") == b and not r.get("enabled")]
            item_b: dict[str, Any] = {
                "pack": b,
                "description": desc,
                "count": counts[b],
                "optional_available": len(opt_for_pack),
            }
            if opt_for_pack:
                item_b["optional_sources"] = opt_for_pack
            out_packs.append(item_b)
        return _text_result(out_packs)

    src = args.get("source")
    pack = arg_get(args, "pack", "beat")
    if src:
        brief = bool(args.get("brief", False))
        sp = get_spec(str(src), include_optional=include_optional)
        if sp is None:
            disabled = disabled_optional_plugin(str(src))
            if disabled is not None:
                pack = disabled["pack"]
                return _text_result(
                    {
                        "error": (
                            f"Source {src!r} belongs to the optional {pack!r} pack (currently disabled). "
                            f"Call proviso_pack_manage(pack={pack!r}, enable=True) to enable it, "
                            "run `proviso plugin enable " + pack + "`, or pass include_optional=True to inspect its schema."
                        ),
                        "source": disabled["name"],
                        "pack": pack,
                        "disabled": True,
                        "enable_tool": "proviso_pack_manage",
                    },
                    is_error=True,
                )
            return _text_result({"error": f"Unknown source {src!r}"}, is_error=True)
        return _text_result(sp.to_brief_dict() if brief else sp.to_dict())
    brief = bool(args.get("brief", True))
    valid_packs = known_packs(include_optional=include_optional)
    if pack and str(pack).strip().lower() not in valid_packs:
        valid = ", ".join(sorted(valid_packs))
        return _text_result({"error": f"Unknown pack {pack!r} (valid: {valid})"}, is_error=True)
    specs = all_specs(pack=str(pack) if pack else None, include_optional=include_optional)
    return _text_result([s.to_brief_dict() if brief else s.to_dict() for s in specs])


def _tool_search(args: dict[str, Any], *, store: Store, limiter: Limiter) -> dict[str, Any]:
    source = str(args.get("source") or "").strip()
    query = str(args.get("query") or "")
    extra = dict(args["options"]) if isinstance(args.get("options"), dict) else None
    if extra is not None:
        if extra.get("cache_dir") not in (None, ""):
            return _text_result(
                {
                    "error": (
                        "Refused: 'cache_dir' cannot be set via MCP proviso_search options "
                        "(use PROVISO_BULK_DIR or source-specific env vars)."
                    )
                },
                is_error=True,
            )
        if isinstance(extra.get("goggles"), str):
            extra["goggles"] = [extra["goggles"]]
        if isinstance(extra.get("goggle"), str):
            extra["goggle"] = [extra["goggle"]]
        if source == "osv" and extra.get("lockfile") not in (None, ""):
            from .core.results import AccessBlocker, Blocker, Coverage

            ok_path, path_err = _mcp_local_path_allowed(str(extra["lockfile"]))
            if not ok_path:
                return _text_result(
                    AccessBlocker(
                        query=query,
                        coverage=Coverage(queried=["osv"], errored={"osv": "forbidden-path"}),
                        mechanism=Blocker.FORBIDDEN,
                        url="",
                        detail=path_err,
                    ).to_dict()
                )
    if not source:
        return _text_result({"error": "'source' and non-empty 'query' or 'options' are required"}, is_error=True)

    lookup_name = "web" if source == "searxng" else source
    spec = get_spec(source) or get_spec(lookup_name)
    if spec is not None:
        if extra:
            allowed = (
                spec.allowed_option_keys()
                if hasattr(spec, "allowed_option_keys")
                else set(spec.resolved_options())
            )
            bad_opt = _investigate._unknown_opts_error(source, query, extra, allowed)
            if bad_opt is not None:
                return _text_result(bad_opt.to_dict())
            canonical_opts, coerce_err = _investigate._coerce_spec_options(
                spec, query, extra, label=source
            )
            if coerce_err is not None:
                return _text_result(coerce_err.to_dict())
        else:
            canonical_opts = {}
        preflight_err = validate_source_options(source, query, canonical_opts)
        if preflight_err is not None:
            return _text_result(preflight_err.to_dict())

    if not query and not extra:
        return _text_result({"error": "'source' and non-empty 'query' or 'options' are required"}, is_error=True)
    limit = max(1, int(args.get("limit") or 10))
    use_cache = bool(args.get("use_cache", True))
    verbose = bool(args.get("verbose", False))
    out = _investigate.run_single_source(
        source,
        query,
        limit=limit,
        store=store,
        limiter=limiter,
        use_cache=use_cache,
        extra=extra,
        allow_goggle_files=False,
    )
    if isinstance(out, Hit):
        fetched = len(out.results)
        trimmed = fetched > limit
        if trimmed:
            out = replace(out, results=list(out.results[:limit]))
        payload = out.to_dict(verbose=verbose)
        if trimmed:
            payload["trimmed"] = {"shown": len(out.results), "fetched": fetched}
            if payload.get("total_matches") is None:
                payload["corpus_total_reported"] = False
        return _text_result(payload)
    return _text_result(out.to_dict(verbose=verbose))


def _tool_investigate(
    args: dict[str, Any],
    *,
    store: Store,
    limiter: Limiter,
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> dict[str, Any]:
    query = str(args.get("query") or "").strip()
    if not query:
        return _text_result({"error": "'query' is required"}, is_error=True)
    verbose = bool(args.get("verbose", False))
    report = _investigate.run_investigation(
        query,
        sources=args.get("sources"),
        domain=args.get("domain"),
        limit=int(args.get("limit") or 5),
        store=store,
        limiter=limiter,
        use_cache=bool(args.get("use_cache", True)),
        include_cold_bulk=bool(args.get("include_cold_bulk", False)),
        ready_only=bool(args.get("ready_only", False)),
        progress_cb=progress_cb,
        verbose=verbose,
    )
    if bool(args.get("compact", True)):
        return _text_result(_compact_investigation_report(report, verbose=verbose))
    summary_outcome, outcome_counts = _investigate.ensure_investigation_outcome(report)
    if next(iter(report), None) != "outcome" or "outcome_counts" not in report:
        rest = {k: v for k, v in report.items() if k not in ("outcome", "query", "outcome_counts")}
        report = {
            "outcome": summary_outcome,
            "query": report.get("query"),
            "outcome_counts": outcome_counts,
            **rest,
        }
    return _text_result(report)


def _tool_extract(args: dict[str, Any], *, store: Store, limiter: Limiter) -> dict[str, Any]:
    target = str(args.get("target") or "").strip()
    if not target:
        return _text_result({"error": "'target' is required"}, is_error=True)

    if not target.startswith(("http://", "https://")):
        ok_path, path_err = _mcp_local_path_allowed(target)
        if not ok_path:
            return _text_result({"error": path_err}, is_error=True)

    raw_max_chars = args.get("max_chars")
    if raw_max_chars is not None:
        if isinstance(raw_max_chars, bool):
            return _text_result({"error": "'max_chars' must be a non-negative integer (0 for unlimited)"}, is_error=True)
        try:
            max_chars = int(raw_max_chars)
        except (TypeError, ValueError):
            return _text_result({"error": "'max_chars' must be a non-negative integer (0 for unlimited)"}, is_error=True)
        if max_chars < 0:
            return _text_result({"error": "'max_chars' must be a non-negative integer (0 for unlimited)"}, is_error=True)
    else:
        max_chars = _extract.DEFAULT_EXTRACT_MAX_CHARS

    raw_ocr_pages = args.get("ocr_pages")
    if raw_ocr_pages is not None:
        if isinstance(raw_ocr_pages, bool):
            return _text_result({"error": "'ocr_pages' must be a non-negative integer"}, is_error=True)
        try:
            ocr_pages = int(raw_ocr_pages)
        except (TypeError, ValueError):
            return _text_result({"error": "'ocr_pages' must be a non-negative integer"}, is_error=True)
        if ocr_pages < 0:
            return _text_result({"error": "'ocr_pages' must be a non-negative integer"}, is_error=True)
    else:
        ocr_pages = 50

    res = _extract.extract_target(
        target,
        store=store,
        limiter=limiter,
        grep_patterns=list(args["grep"]) if args.get("grep") else None,
        want_ids=bool(args.get("ids")),
        want_tables=bool(args.get("tables")),
        want_text=bool(args.get("text")),
        max_chars=max_chars,
        use_browser=bool(args.get("browser", False)),
        allow_ocr=not bool(args.get("no_ocr", False)),
        ocr_pages=ocr_pages,
        archive=bool(args.get("archive", False)),
        http_fetch=_http.fetch,
        read_pdf_fn=_pdf.read_with_outcome,
        safety_policy=str(args.get("safety_policy") or "auto"),
        resume_token=str(args["resume_token"]) if args.get("resume_token") else None,
    )
    if res.get("file_not_found"):
        return _text_result({"error": f"File not found: {target}"}, is_error=True)
    out = res.get("outcome")
    if out is not None:
        return _text_result(out.to_dict())
    return _text_result(_extract.build_extract_json_payload(target, res, cite=bool(args.get("cite", False))))


def _tool_record(args: dict[str, Any], *, store: Store) -> dict[str, Any]:
    from .core.records import AVAILABLE_KEYS_DISPLAY_LIMIT, format_unmatched, select_fields

    rec_id = args.get("record_id")
    if rec_id:
        rec = store.get_record(str(rec_id))
        if not rec:
            return _text_result({"error": f"No record {rec_id!r}"}, is_error=True)
        if args.get("fields"):
            raw_fields = args["fields"]
            if isinstance(raw_fields, list):
                want = [str(f).strip() for f in raw_fields if str(f).strip()]
            else:
                want = [f.strip() for f in str(raw_fields).split(",") if f.strip()]
            if want:
                payload = rec["payload"]
                selected, field_map, unmatched = select_fields(payload, want)
                if not selected:
                    avail = sorted(payload.keys()) if isinstance(payload, dict) else []
                    return _text_result(
                        {
                            "error": f"No fields matched: {format_unmatched(unmatched)}",
                            "unmatched_fields": unmatched,
                            "available_keys": avail[:AVAILABLE_KEYS_DISPLAY_LIMIT],
                            "available_keys_total": len(avail),
                        },
                        is_error=True,
                    )
                rec = {
                    **rec,
                    "payload": selected,
                    "field_map": field_map,
                    "unmatched_fields": unmatched,
                }
        return _text_result(rec)

    raw_limit = args.get("limit")
    if raw_limit is not None:
        if isinstance(raw_limit, bool) or (isinstance(raw_limit, float) and not raw_limit.is_integer()):
            return _text_result({"error": "'limit' must be a positive integer"}, is_error=True)
        try:
            limit = int(raw_limit)
        except (TypeError, ValueError):
            return _text_result({"error": "'limit' must be a positive integer"}, is_error=True)
        if limit < 1:
            return _text_result({"error": "'limit' must be a positive integer"}, is_error=True)
    else:
        limit = 50

    source = args.get("source")
    query = args.get("query")
    rows = store.find_records(source=source, query=query, limit=limit)
    total = max(store.count_records(source=source, query=query), len(rows))
    return _text_result(
        {
            "records": rows,
            "count": len(rows),
            "total": total,
            "truncated": len(rows) < total,
        }
    )


def _tool_limits(args: dict[str, Any], *, limiter: Limiter) -> dict[str, Any]:
    from .core.limits import HOST_PREFIX, bucket_for_url, effective_policy

    raw_src = args.get("source")
    if raw_src is not None and str(raw_src).strip():
        cand = str(raw_src).strip()
        if cand.startswith(("http://", "https://")):
            resolved = bucket_for_url(cand)
        elif cand in POLICIES or cand.startswith(HOST_PREFIX):
            resolved = cand
        else:
            sp = get_spec(cand, include_optional=True)
            if sp is not None and sp.policy_name in POLICIES:
                resolved = sp.policy_name
            else:
                return _text_result({"error": f"Unknown policy source {cand!r}"}, is_error=True)
        names = [resolved]
    else:
        names = sorted(POLICIES) + limiter.store.active_sources(HOST_PREFIX)

    rows = []
    for name in names:
        pol, _ = effective_policy(name)
        st = limiter.status(name)
        rows.append({"source": name, "cacheable": pol.cacheable, **st})
    return _text_result({"limits": rows})


def _sanitize_job_for_mcp(job: dict[str, Any]) -> dict[str, Any]:
    """Strip unredacted quarantine previews before returning safety-review jobs to MCP agents."""
    from .core.safety import redact_mechanical_flags

    out = dict(job)
    payload = out.get("payload")
    if isinstance(payload, dict) and payload.get("gate_type") == "safety-review":
        sanitized = dict(payload)
        sanitized["mechanical_checks"] = sanitized.get("redacted_mechanical_flags") or redact_mechanical_flags(
            sanitized.get("mechanical_checks")
        )
        sanitized.pop("extracted_preview", None)
        out["payload"] = sanitized
    return out


def _tool_gate_list(args: dict[str, Any] | None = None, *, store: Store | None = None) -> dict[str, Any]:
    params = dict(args or {})
    state = str(params.get("state") or "awaiting_human").strip().lower()
    if state not in ("awaiting_human", "done", "cancelled", "rejected", "all"):
        return _text_result({"error": f"Invalid state {state!r}; expected awaiting_human, done, cancelled, rejected, or all."}, is_error=True)
    source = str(params.get("source") or "").strip() or None
    if store is None and not db_location().path.is_file():
        return _text_result({"gates": []})
    if store is None:
        with Store() as tmp_store:
            gates = [_sanitize_job_for_mcp(g) for g in _gates.list_gates(tmp_store, state=state, source=source)]
            return _text_result({"gates": gates})
    gates = [_sanitize_job_for_mcp(g) for g in _gates.list_gates(store, state=state, source=source)]
    return _text_result({"gates": gates})


def _tool_gate_get(args: dict[str, Any], *, store: Store | None = None) -> dict[str, Any]:
    token = str(args.get("token") or "").strip()
    if not token:
        return _text_result({"error": "'token' is required"}, is_error=True)
    if store is None and not db_location().path.is_file():
        return _text_result({"error": f"No gate with token {token!r}"}, is_error=True)
    if store is None:
        with Store() as tmp_store:
            job = tmp_store.get_job(token)
    else:
        job = store.get_job(token)
    if not job:
        return _text_result({"error": f"No gate with token {token!r}"}, is_error=True)
    return _text_result(_sanitize_job_for_mcp(job))


def _tool_gate_cancel(args: dict[str, Any], *, store: Store) -> dict[str, Any]:
    token = args.get("token")
    older_than_raw = args.get("older_than")
    source = args.get("source")
    reason = str(args.get("reason") or "")
    older_than_s: float | None = None
    if older_than_raw is not None and str(older_than_raw).strip():
        try:
            older_than_s = _gates.parse_duration(str(older_than_raw))
        except ValueError as e:
            return _text_result({"error": str(e)}, is_error=True)
    cancelled, err = _gates.cancel(
        store,
        token=str(token) if token else None,
        older_than_s=older_than_s,
        source=str(source) if source else None,
        reason=reason,
    )
    if err:
        return _text_result({"error": err, "cancelled": cancelled}, is_error=True)
    return _text_result({"cancelled": cancelled, "count": len(cancelled)})


def _tool_archive_verify(args: dict[str, Any]) -> dict[str, Any]:
    raw_dir = args.get("archive_dir")
    if raw_dir is not None and str(raw_dir).strip():
        raw_str = str(raw_dir).strip()
        ok_path, path_err = _mcp_local_path_allowed(raw_str)
        if not ok_path:
            return _text_result({"error": path_err}, is_error=True)
        target = Path(raw_str).expanduser()
    else:
        target = default_archive_path()
    rep = _archive.verify(target)
    return _text_result({**rep, "clean": not rep["missing"] and not rep["mismatched"]})


def _tool_doctor(*, store: Store | None = None) -> dict[str, Any]:
    return _text_result(_doctor.collect_diagnostics(store=store))


def _tool_feedback(args: dict[str, Any]) -> dict[str, Any]:
    text = str(args.get("text") or "").strip()
    severity = args.get("severity", "medium")
    if severity is not None and (not isinstance(severity, str) or severity not in _feedback.SEVERITIES):
        return _text_result(
            {"error": f"severity must be one of {', '.join(_feedback.SEVERITIES)}"},
            is_error=True,
        )
    try:
        explicit = (os.environ.get(_feedback.ENV) or "").strip()
        try:
            res = _feedback.append_entry(text, severity)
        except OSError:
            if explicit:
                raise
            fallback_path = Path.home() / ".proviso" / _feedback.DEFAULT_NAME
            res = _feedback.append_entry(text, severity, path=fallback_path)
    except (ValueError, OSError) as e:
        return _text_result({"error": str(e)}, is_error=True)
    payload: dict[str, Any] = {
        "path": res["path"],
        "created": res["created"],
        "severity": severity,
        "tracked": res["tracked"],
    }
    if res["tracked"]:
        payload["warning"] = (
            f"{res['path']} is inside a git checkout and not gitignored; "
            "raw notes may name your task and local paths. Add it to .gitignore or set PROVISO_FEEDBACK."
        )
    return _text_result(payload)


def _tool_pack_manage(args: dict[str, Any]) -> dict[str, Any]:
    pack = str(args.get("pack") or "").strip().lower()
    enable = args.get("enable")
    if not isinstance(enable, bool):
        return _text_result(
            {"error": f"'enable' must be a JSON boolean (true or false), got {enable!r}"},
            is_error=True,
        )
    try:
        persisted_packs = set_pack_enabled(pack, enable)
    except ValueError as e:
        return _text_result({"error": str(e)}, is_error=True)

    effective = sorted(enabled_packs())
    opt_rows = available_optional_plugins()
    warn_msg = None
    if not enable and (
        pack in effective
        or "all" in effective
        or "*" in effective
        or (pack == "all" and bool(effective))
    ):
        warn_msg = (
            "enabled-packs.json was updated on disk, but PROVISO_ENABLED_PACKS "
            "in the process environment keeps the pack active for this process."
        )
    out: dict[str, Any] = {
        "action": "enable" if enable else "disable",
        "pack": pack,
        "persisted_enabled_packs": persisted_packs,
        "effective_enabled_packs": effective,
        "active_sources": [s.name for s in all_specs()],
        "optional_plugins": opt_rows,
    }
    if warn_msg:
        out["warning"] = warn_msg
    return _text_result(out)


def _tool_hosts() -> dict[str, Any]:
    from .core.browser import ALLOWED_HOSTS, load_user_hosts

    return _text_result({"shipped": ALLOWED_HOSTS, "user": load_user_hosts()})


def _tool_bulk(
    args: dict[str, Any],
    *,
    store: Store | None = None,
    limiter: Limiter | None = None,
) -> dict[str, Any]:
    from .core import bulk as _bulk

    action = str(args.get("action") or "status").strip().lower()
    if action not in ("status", "warm"):
        return _text_result(
            {"error": f"Invalid bulk action {action!r}; expected 'status' or 'warm'."},
            is_error=True,
        )

    raw_sources = args.get("sources")
    if raw_sources is not None:
        if not isinstance(raw_sources, list):
            return _text_result({"error": "'sources' must be an array of bulk source names"}, is_error=True)
        norm_sources = [str(s).strip().lower() for s in raw_sources if str(s).strip()]
        bad = [s for s in norm_sources if s not in _bulk.ALL_BULK_SOURCES]
        if bad:
            return _text_result(
                {
                    "error": (
                        f"Unknown bulk source(s) {', '.join(bad)} "
                        f"(valid: {', '.join(_bulk.ALL_BULK_SOURCES)})"
                    )
                },
                is_error=True,
            )
    else:
        norm_sources = None

    if action == "status":
        statuses = _bulk.inspect_all_bulk_statuses()
        if norm_sources is not None:
            statuses = {k: statuses[k] for k in norm_sources}
        return _text_result(statuses)

    if bool(args.get("all", False)):
        targets: list[str] = list(_bulk.ALL_BULK_SOURCES)
    elif norm_sources:
        targets = norm_sources
    else:
        targets = list(_bulk.INVESTIGATE_BULK_SOURCES)

    raw_cycles = args.get("cycles")
    if raw_cycles is not None:
        if not isinstance(raw_cycles, list):
            return _text_result({"error": "'cycles' must be an array of integer election years"}, is_error=True)
        try:
            cycles_tuple = tuple(int(c) for c in raw_cycles) or (2024,)
        except (TypeError, ValueError):
            return _text_result({"error": "'cycles' must contain valid integers (e.g. [2024])"}, is_error=True)
    else:
        cycles_tuple = (2024,)

    rep = _bulk.warm_bulk_sources(
        targets,
        store=store,
        limiter=limiter,
        refresh=bool(args.get("refresh", False)),
        cycles=cycles_tuple,
    )
    return _text_result(rep)


_NO_STORE_TOOLS: frozenset[str] = frozenset({
    "proviso_sources",
    "proviso_archive_verify",
    "proviso_doctor",
    "proviso_gate_list",
    "proviso_gate_get",
    "proviso_feedback",
    "proviso_pack_manage",
    "proviso_hosts",
})


_STORE_TOOL_NAMES = frozenset({
    "proviso_search",
    "proviso_investigate",
    "proviso_extract",
    "proviso_record",
    "proviso_limits",
    "proviso_gate_cancel",
    "proviso_bulk",
})


def _parse_wait_max_s(raw: Any) -> float | None:
    """Validate optional `wait_max_s` argument as a finite non-negative float."""
    if raw is None:
        return None
    if isinstance(raw, bool):
        raise ValueError("Invalid wait_max_s: must be a finite number >= 0, not bool")
    try:
        val = float(raw)
    except (ValueError, TypeError) as exc:
        raise ValueError("Invalid wait_max_s: must be a finite number >= 0") from exc
    if not math.isfinite(val) or val < 0:
        raise ValueError("Invalid wait_max_s: must be a finite number >= 0")
    return val


def call_mcp_tool(
    name: str,
    arguments: dict[str, Any] | None = None,
    *,
    store: Store | None = None,
    limiter: Limiter | None = None,
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> dict[str, Any]:
    """Execute one named MCP tool synchronously against core proviso modules."""
    args = dict(arguments or {})

    no_store_handlers = {
        "proviso_sources": lambda: _tool_sources(args),
        "proviso_archive_verify": lambda: _tool_archive_verify(args),
        "proviso_doctor": lambda: _tool_doctor(store=store),
        "proviso_gate_list": lambda: _tool_gate_list(args, store=store),
        "proviso_gate_get": lambda: _tool_gate_get(args, store=store),
        "proviso_feedback": lambda: _tool_feedback(args),
        "proviso_pack_manage": lambda: _tool_pack_manage(args),
        "proviso_hosts": lambda: _tool_hosts(),
    }
    if name in no_store_handlers:
        try:
            return no_store_handlers[name]()
        except Exception as e:
            return _text_result({"error": f"{type(e).__name__}: {e}"}, is_error=True)

    if name == "proviso_bulk" and str(args.get("action") or "status").strip().lower() == "status":
        try:
            return _tool_bulk(args)
        except Exception as e:
            return _text_result({"error": f"{type(e).__name__}: {e}"}, is_error=True)

    if name not in _STORE_TOOL_NAMES:
        return _text_result({"error": f"Unknown tool {name!r}"}, is_error=True)

    try:
        req_wait = _parse_wait_max_s(args.get("wait_max_s"))
    except (ValueError, TypeError) as exc:
        return _text_result({"error": str(exc)}, is_error=True)

    owns_store = store is None
    active_store = store or Store()
    try:
        if limiter is None:
            call_limiter = Limiter(active_store)
            call_limiter.wait_for_spacing = True
            if req_wait is not None:
                call_limiter.wait_max_s = req_wait
            elif name in ("proviso_search", "proviso_investigate", "proviso_extract"):
                call_limiter.wait_max_s = 5.0
        elif req_wait is not None:
            call_limiter = copy.copy(limiter)
            call_limiter.wait_for_spacing = True if req_wait > 0 else limiter.wait_for_spacing
            call_limiter.wait_max_s = req_wait
        else:
            call_limiter = limiter

        handlers = {
            "proviso_search": lambda: _tool_search(args, store=active_store, limiter=call_limiter),
            "proviso_investigate": lambda: _tool_investigate(
                args, store=active_store, limiter=call_limiter, progress_cb=progress_cb
            ),
            "proviso_extract": lambda: _tool_extract(args, store=active_store, limiter=call_limiter),
            "proviso_record": lambda: _tool_record(args, store=active_store),
            "proviso_limits": lambda: _tool_limits(args, limiter=call_limiter),
            "proviso_gate_cancel": lambda: _tool_gate_cancel(args, store=active_store),
            "proviso_bulk": lambda: _tool_bulk(args, store=active_store, limiter=call_limiter),
        }
        return handlers[name]()
    except Exception as e:
        return _text_result({"error": f"{type(e).__name__}: {e}"}, is_error=True)
    finally:
        if owns_store:
            active_store.close()


def handle_jsonrpc_message(
    message: dict[str, Any],
    *,
    store: Store | None = None,
    limiter: Limiter | None = None,
) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP message and return response dict (None for notifications)."""
    method = str(message.get("method") or "")
    msg_id = message.get("id")

    if method == "notifications/initialized" or msg_id is None:
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": True}, "resources": {}},
                "serverInfo": {"name": "proviso", "version": __version__},
                "instructions": MCP_INSTRUCTIONS,
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resources": list_mcp_resources()}}
    if method == "resources/templates/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resourceTemplates": []}}
    if method == "resources/read":
        params = message.get("params") or {}
        uri = params.get("uri") if isinstance(params, dict) else None
        if not isinstance(uri, str) or not uri.strip():
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: 'uri' string is required"},
            }
        try:
            contents = read_mcp_resource(uri.strip())
        except KeyError:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": -32002,
                    "message": f"Resource not found: {uri}",
                    "data": {"uri": uri},
                },
            }
        except FileNotFoundError as e:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32603, "message": f"Internal error: {e}"},
            }
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"contents": contents}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": list_mcp_tools()}}
    if method == "tools/call":
        params = message.get("params") or {}
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments") or {}
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": call_mcp_tool(tool_name, tool_args, store=store, limiter=limiter),
        }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


_STORE_TOOLS: frozenset[str] = _STORE_TOOL_NAMES


def _req_key(req_id: Any) -> tuple[type, Any] | None:
    """Hashable key distinguishing JSON-RPC int vs str ids (rejecting None/bool)."""
    if req_id is None or isinstance(req_id, bool):
        return None
    if isinstance(req_id, (str, int, float)):
        return (type(req_id), req_id)
    return None


@dataclass
class _InFlightRequest:
    cancel_event: threading.Event = field(default_factory=threading.Event)
    done_or_suppressed: bool = False


def serve_stdio(
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
    *,
    store: Store | None = None,
    limiter: Limiter | None = None,
) -> int:
    """Serve newline-delimited JSON-RPC 2.0 MCP requests over stdio."""
    reader = in_stream or sys.stdin
    writer = out_stream or sys.stdout
    owns_store = store is None
    active_store = store
    active_limiter = limiter
    run_inline = (
        (store is not None and str(store.path) == ":memory:")
        or (limiter is not None and type(limiter) is not Limiter)
    )
    store_path = store.path if store is not None else None

    inflight: dict[tuple[type, Any], _InFlightRequest] = {}
    inflight_lock = threading.Lock()
    write_lock = threading.Lock()

    def _write_frame_locked(payload: dict[str, Any]) -> None:
        writer.write(json.dumps(payload, default=str) + "\n")
        writer.flush()

    def _send_inline(payload: dict[str, Any]) -> None:
        with write_lock:
            _write_frame_locked(payload)

    def _send_for_request(
        rkey: tuple[type, Any],
        entry: _InFlightRequest,
        payloads: list[dict[str, Any]],
        *,
        finish: bool = False,
    ) -> None:
        with inflight_lock:
            if finish:
                inflight.pop(rkey, None)
            if entry.done_or_suppressed or entry.cancel_event.is_set():
                return
            if finish:
                entry.done_or_suppressed = True
            with write_lock:
                for p in payloads:
                    _write_frame_locked(p)

    def _ensure_inline_store() -> tuple[Store, Limiter]:
        nonlocal active_store, active_limiter
        if active_store is None:
            active_store = Store()
        if active_limiter is None:
            active_limiter = Limiter(active_store)
            active_limiter.wait_for_spacing = True
            active_limiter.wait_max_s = 5.0
        return active_store, active_limiter

    pool = None if run_inline else ThreadPoolExecutor(max_workers=4, thread_name_prefix="proviso-mcp")
    try:
        for line in reader:
            raw = line.strip()
            if not raw:
                continue
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError as e:
                _send_inline({
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {e}"},
                })
                continue

            if not isinstance(msg, dict):
                _send_inline({
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
                })
                continue

            method = str(msg.get("method") or "")
            msg_id = msg.get("id")
            raw_params = msg.get("params")

            if method == "notifications/cancelled":
                if isinstance(raw_params, dict):
                    ckey = _req_key(raw_params.get("requestId"))
                    if ckey is not None:
                        with inflight_lock:
                            cen = inflight.get(ckey)
                            if cen is not None:
                                cen.done_or_suppressed = True
                                cen.cancel_event.set()
                continue

            if method == "notifications/initialized" or msg_id is None:
                continue

            if method != "tools/call":
                resp = handle_jsonrpc_message(msg, store=active_store, limiter=active_limiter)
                if resp is not None:
                    _send_inline(resp)
                continue

            if raw_params is not None and not isinstance(raw_params, dict):
                _send_inline({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32602, "message": "Invalid params: expected object"},
                })
                continue
            params = raw_params or {}
            tool_name = str(params.get("name") or "")
            raw_args = params.get("arguments")
            if raw_args is not None and not isinstance(raw_args, dict):
                _send_inline({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32602, "message": "Invalid params: 'arguments' must be an object"},
                })
                continue
            tool_args = dict(raw_args or {})
            meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else None
            raw_ptok = meta.get("progressToken") if meta is not None else None
            progress_token = (
                raw_ptok
                if isinstance(raw_ptok, (str, int)) and not isinstance(raw_ptok, bool)
                else None
            )

            if run_inline or pool is None:
                call_store = active_store
                call_limiter = active_limiter
                needs_store = (
                    tool_name in _STORE_TOOLS
                    and not (
                        tool_name == "proviso_bulk"
                        and str(tool_args.get("action") or "status").strip().lower() == "status"
                    )
                )
                if needs_store:
                    call_store, call_limiter = _ensure_inline_store()

                def _inline_progress(
                    progress: int,
                    total: int,
                    message_text: str,
                    *,
                    _ptok: str | int | None = progress_token,
                ) -> None:
                    if _ptok is None:
                        return
                    _send_inline({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {
                            "progressToken": _ptok,
                            "progress": progress,
                            "total": total,
                            "message": message_text,
                        },
                    })

                res = call_mcp_tool(
                    tool_name,
                    tool_args,
                    store=call_store,
                    limiter=call_limiter,
                    progress_cb=_inline_progress if progress_token is not None else None,
                )
                _send_inline({"jsonrpc": "2.0", "id": msg_id, "result": res})
                if (
                    tool_name == "proviso_pack_manage"
                    and isinstance(res, dict)
                    and not res.get("isError")
                ):
                    _send_inline({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
                continue

            rkey = _req_key(msg_id)
            if rkey is None:
                _send_inline({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32600, "message": "Invalid Request: invalid 'id'"},
                })
                continue
            entry = _InFlightRequest()
            with inflight_lock:
                is_dup = rkey in inflight
                if not is_dup:
                    inflight[rkey] = entry
            if is_dup:
                _send_inline({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32600, "message": "Invalid Request: duplicate in-flight id"},
                })
                continue

            def _run_tool(
                *,
                _msg_id: Any = msg_id,
                _rkey: tuple[type, Any] = rkey,
                _entry: _InFlightRequest = entry,
                _tool_name: str = tool_name,
                _tool_args: dict[str, Any] = tool_args,
                _progress_token: str | int | None = progress_token,
            ) -> None:
                def _progress(progress: int, total: int, message_text: str) -> None:
                    if _progress_token is None:
                        return
                    _send_for_request(
                        _rkey,
                        _entry,
                        [{
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": {
                                "progressToken": _progress_token,
                                "progress": progress,
                                "total": total,
                                "message": message_text,
                            },
                        }],
                        finish=False,
                    )

                tok = cancel_event_var.set(_entry.cancel_event)
                try:
                    if _entry.cancel_event.is_set():
                        raise RequestCancelled("Request cancelled before execution")
                    needs_store = (
                        _tool_name in _STORE_TOOLS
                        and not (
                            _tool_name == "proviso_bulk"
                            and str(_tool_args.get("action") or "status").strip().lower() == "status"
                        )
                    )
                    if needs_store:
                        resolved_path = store_path if store_path is not None else db_location().path
                        with Store(resolved_path) as w_store:
                            w_limiter = Limiter(w_store)
                            if limiter is not None:
                                w_limiter.wait_for_spacing = limiter.wait_for_spacing
                                w_limiter.wait_max_s = limiter.wait_max_s
                            else:
                                w_limiter.wait_for_spacing = True
                                w_limiter.wait_max_s = 5.0
                            res = call_mcp_tool(
                                _tool_name,
                                _tool_args,
                                store=w_store,
                                limiter=w_limiter,
                                progress_cb=_progress if _progress_token is not None else None,
                            )
                    else:
                        res = call_mcp_tool(
                            _tool_name,
                            _tool_args,
                            store=None,
                            limiter=None,
                            progress_cb=_progress if _progress_token is not None else None,
                        )
                    resp_payload: dict[str, Any] = {
                        "jsonrpc": "2.0",
                        "id": _msg_id,
                        "result": res,
                    }
                    out_frames: list[dict[str, Any]] = [resp_payload]
                    if (
                        _tool_name == "proviso_pack_manage"
                        and isinstance(res, dict)
                        and not res.get("isError")
                    ):
                        out_frames.append({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
                    _send_for_request(_rkey, _entry, out_frames, finish=True)
                except RequestCancelled:
                    with inflight_lock:
                        _entry.done_or_suppressed = True
                        inflight.pop(_rkey, None)
                except Exception as exc:
                    _send_for_request(
                        _rkey,
                        _entry,
                        [{
                            "jsonrpc": "2.0",
                            "id": _msg_id,
                            "error": {"code": -32603, "message": f"Internal error: {exc}"},
                        }],
                        finish=True,
                    )
                finally:
                    cancel_event_var.reset(tok)

            pool.submit(contextvars.copy_context().run, _run_tool)
        return 0
    finally:
        if pool is not None:
            pool.shutdown(wait=True)
        if owns_store and active_store is not None:
            active_store.close()


def main() -> int:
    """Console entry point for `proviso-mcp`."""
    return serve_stdio()


if __name__ == "__main__":
    sys.exit(main())
