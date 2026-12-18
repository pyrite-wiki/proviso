"""Read-only environment, storage, key, binary, and health diagnostics (`doctor`).

Strictly read-only: never leaks secret values (booleans only) and never creates
`store.db`, archive directories, or config files when inspecting an uninitialized
profile.
"""
from __future__ import annotations

import importlib.util
import json
import platform
import re
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any

from .env import env_get
from .. import __version__, build_commit
from ..engines import web as _web
from .archive import archive_location
from . import archive as _archive
from . import gates as _gates
from .browser import CDP_ENV, load_user_hosts
from .bulk import bulk_root
from .limits import LimitsConfigError, load_overrides
from .registry import all_specs, available_optional_plugins, plugin_load_errors, plugins_dir
from .store import Store, db_location

_KNOWN_KEY_VARS = (
    "BRAVE_API_KEY",
    "SERPER_API_KEY",
    "TAVILY_API_KEY",
    "COURTLISTENER_TOKEN",
    "SAM_API_KEY",
    "DATA_GOV_API_KEY",
    "CONGRESS_API_KEY",
    "NCBI_API_KEY",
)

_BULK_SOURCES = (
    ("fara", ("PROVISO_FARA_DIR",)),
    ("fec", ("PROVISO_FEC_CACHE", "PROVISO_FEC_DIR")),
    ("sanctions", ("PROVISO_SANCTIONS_CACHE", "PROVISO_SANCTIONS_DIR")),
    ("icij", ("PROVISO_ICIJ_DIR",)),
    ("brokers", ("PROVISO_BROKERS_DIR",)),
    ("exclusions", ("PROVISO_EXCLUSIONS_DIR",)),
)


def _env_set(name: str) -> bool:
    return bool((env_get(name) or "").strip())


def _read_db_summary_ro(db_path: Path, store: Store | None) -> tuple[list[dict], list[dict]]:
    """Return `(open_gates, active_blocks)` without creating or writing `db_path`."""
    now = time.time()
    open_gates: list[dict] = []
    active_blocks: list[dict] = []

    if store is not None and store.conn is not None:
        for job in _gates.list_gates(store):
            payload = job.get("payload") or {}
            open_gates.append({
                "token": job.get("token"),
                "source": job.get("source"),
                "gate_type": payload.get("gate_type"),
                "url": payload.get("url"),
                "created_at": job.get("created_at"),
            })
        rows = store.conn.execute(
            "SELECT source, until, reason FROM blocks WHERE until > ? ORDER BY until",
            (now,),
        ).fetchall()
        for src, until, reason in rows:
            active_blocks.append({
                "source": src,
                "remaining_s": max(0, int(float(until) - now)),
                "reason": reason or "",
            })
        return open_gates, active_blocks

    if not db_path.exists():
        return open_gates, active_blocks

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        job_rows = conn.execute(
            "SELECT token, source, payload, created_at FROM jobs "
            "WHERE state='awaiting_human' ORDER BY created_at"
        ).fetchall()
        for token, src, payload_raw, created_at in job_rows:
            try:
                payload = json.loads(payload_raw)
            except Exception:
                payload = {}
            open_gates.append({
                "token": token,
                "source": src,
                "gate_type": payload.get("gate_type"),
                "url": payload.get("url"),
                "created_at": created_at,
            })
        block_rows = conn.execute(
            "SELECT source, until, reason FROM blocks WHERE until > ? ORDER BY until",
            (now,),
        ).fetchall()
        for src, until, reason in block_rows:
            active_blocks.append({
                "source": src,
                "remaining_s": max(0, int(float(until) - now)),
                "reason": reason or "",
            })
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return open_gates, active_blocks


def collect_diagnostics(store: Store | None = None) -> dict[str, Any]:
    """Collect read-only environment, configuration, storage, and health diagnostics."""
    specs = all_specs()
    load_errs = plugin_load_errors()
    opt_available = [
        {"name": item["name"], "pack": item["pack"], "driver": item["driver"]}
        for item in available_optional_plugins()
        if not item.get("enabled")
    ]

    explicit_store = store is not None and str(store.path) != ":memory:"
    db_loc = db_location()
    db_path = Path(store.path) if explicit_store else db_loc.path
    db_why = "store passed by the caller" if explicit_store else db_loc.why
    archive_loc = archive_location()
    archive_dir = archive_loc.path
    plug_dir = plugins_dir()

    db_exists = db_path.exists()
    db_bytes = db_path.stat().st_size if db_exists and db_path.is_file() else 0

    key_vars: list[str] = list(_KNOWN_KEY_VARS)
    for sp in specs:
        if sp.requires_key:
            for tok in re.findall(r"\b[A-Z][A-Z0-9_]{3,}\b", sp.requires_key):
                if "_" in tok and tok != "SEARXNG_URL" and tok not in key_vars:
                    key_vars.append(tok)
    source_keys = {var: _env_set(var) for var in sorted(key_vars)}

    active_provider = _web.resolve_provider("auto")
    web_info = {
        "active_provider": active_provider,
        "searxng_url_set": _env_set("SEARXNG_URL"),
        "keys": {
            "BRAVE_API_KEY": _env_set("BRAVE_API_KEY"),
            "SERPER_API_KEY": _env_set("SERPER_API_KEY"),
            "TAVILY_API_KEY": _env_set("TAVILY_API_KEY"),
        },
    }

    from .bulk import inspect_bulk_status
    bulk_dirs = {}
    for src, env_vars in _BULK_SOURCES:
        chosen = env_vars[0]
        for ev in env_vars:
            if (env_get(ev) or "").strip():
                chosen = ev
                break
        root = bulk_root(src, chosen)
        b_status = inspect_bulk_status(src, cache_dir=root)
        bulk_dirs[src] = {
            "path": str(root),
            "exists": b_status["dir_exists"],
            "index_db_exists": b_status["index_db_exists"],
            "bulk_ready": b_status["bulk_ready"],
            "bulk_indexed_at": b_status["bulk_indexed_at"],
            "stale": b_status.get("stale", False),
            "max_age_s": b_status.get("max_age_s"),
        }

    binaries = {
        cmd: shutil.which(cmd)
        for cmd in ("pdftotext", "pdftoppm", "tesseract", "curl")
    }
    pypdf_ok = importlib.util.find_spec("pypdf") is not None
    ocr_missing = [cmd for cmd in ("pdftoppm", "tesseract") if not binaries[cmd]]
    pdf_info = {
        "embedded_text_ready": bool(binaries["pdftotext"] or pypdf_ok),
        "embedded_text_backend": (
            "pdftotext" if binaries["pdftotext"] else ("pypdf" if pypdf_ok else None)
        ),
        "pdftotext_installed": bool(binaries["pdftotext"]),
        "pypdf_installed": pypdf_ok,
        "scanned_ocr_ready": len(ocr_missing) == 0,
        "ocr_missing_binaries": ocr_missing,
    }

    browser_info = {
        "playwright_installed": importlib.util.find_spec("playwright") is not None,
        "cdp_url_set": _env_set(CDP_ENV),
        "user_hosts_count": len(load_user_hosts()),
    }

    override_error: str | None = None
    overrides_loaded: list[str] = []
    try:
        overrides_loaded = sorted(load_overrides().keys())
    except LimitsConfigError as exc:
        override_error = str(exc)

    open_gates, active_blocks = _read_db_summary_ro(db_path, store)

    from .store import _safe_exists

    if _safe_exists(archive_dir):
        archive_health = {"exists": True, **_archive.verify(archive_dir)}
    else:
        archive_health = {
            "exists": False,
            "archive": str(archive_dir),
            "entries": 0,
            "ok": 0,
            "malformed": 0,
            "missing": [],
            "mismatched": [],
            "unrecorded": [],
        }

    notes: list[str] = []
    if load_errs:
        notes.append(
            f"{len(load_errs)} plugin manifest/entry-point load error(s); "
            "run `proviso plugin check` or check JSON syntax."
        )
    if override_error:
        notes.append(f"Limits override error: {override_error}")
    if archive_health["missing"] or archive_health["mismatched"]:
        notes.append(
            f"Archive issues detected ({len(archive_health['missing'])} missing, "
            f"{len(archive_health['mismatched'])} hash-mismatched); inspect with `proviso archive verify`."
        )
    if not binaries["pdftotext"] and pypdf_ok:
        notes.append(
            "Embedded PDF text uses pure-Python pypdf; install poppler (`brew install poppler` / "
            "`apt-get install poppler-utils`) for faster C++ pdftotext extraction on large filings."
        )
    elif not binaries["pdftotext"] and not pypdf_ok:
        notes.append(
            "Neither pdftotext nor pypdf found; install `pypdf` or poppler (`brew install poppler`) "
            "for embedded PDF text extraction."
        )
    if ocr_missing:
        notes.append(
            f"Scanned-PDF OCR unavailable (missing: {', '.join(ocr_missing)}); install via "
            "`brew install poppler tesseract` or `sudo apt-get install poppler-utils tesseract-ocr`."
        )
    if active_provider == "mwmbl":
        notes.append("Web backend is keyless Mwmbl; set BRAVE_API_KEY, SERPER_API_KEY, or TAVILY_API_KEY for commercial breadth.")
    if open_gates:
        notes.append(f"{len(open_gates)} human gate(s) awaiting review (`proviso gate list`).")
    if active_blocks:
        notes.append(f"{len(active_blocks)} source(s) currently in 429 cooldown (`proviso limits`).")
    if db_bytes > 100 * 1024 * 1024:
        notes.append(
            f"SQLite store is {db_bytes // (1024 * 1024)} MB; run `proviso store prune` to reclaim expired cache and call rows."
        )
    if (db_loc.legacy and not explicit_store) or archive_loc.legacy:
        notes.append(
            f"Using a legacy evidence-search store in place (nothing at {Path.home() / '.proviso'}); "
            "legacy store support is removed in 0.3.0. Run `proviso store migrate --dry-run`, then `proviso store migrate`, to copy it."
        )
    from . import http as http_mod
    email_src = http_mod.contact_email_info()[1]
    sec_ua_override = _env_set("PROVISO_SEC_UA")
    sec_configured = http_mod.sec_contact_configured()
    sec_contact_status = "configured" if sec_configured else "unset"
    if not sec_configured:
        notes.append(
            "SEC EDGAR is disabled until a real contact email is set: run "
            "`proviso config set contact-email <your-email>` or export "
            "PROVISO_CONTACT_EMAIL (or PROVISO_SEC_UA). Crossref and OpenAlex "
            "use the anonymous pool until set."
        )
    from ..sources import courtlistener as courtlistener_mod
    cl_token_configured = courtlistener_mod.token_configured()
    cl_token_status = "configured" if cl_token_configured else "unset"
    if not cl_token_configured:
        notes.append(
            "CourtListener's API now requires a free account token: create one at "
            "https://www.courtlistener.com/sign-in/ (Profile → Developer Tools → API token), "
            "then export COURTLISTENER_TOKEN or save it to ~/.config/courtlistener/token "
            "(or $COURTLISTENER_TOKEN_FILE)."
        )

    # SSRF guard self-test (#57): build the pooled client and confirm a loopback
    # probe is refused at connect time. Construction raises rather than run
    # unguarded, so "inactive" here means every pooled request is refused.
    guard_ok, guard_detail = http_mod.ssrf_guard_status()
    ssrf_guard = {"status": "active" if guard_ok else "inactive", "detail": guard_detail}
    if not guard_ok:
        notes.append(
            f"SSRF guard is INACTIVE ({guard_detail}); proviso refuses outbound pooled "
            "requests until it is restored. Check the installed httpx/httpcore versions "
            "(supported: httpx>=0.27,<1; httpcore>=1,<2)."
        )

    status = (
        "warn"
        if (load_errs or override_error or archive_health["missing"] or archive_health["mismatched"]
            or not guard_ok)
        else "ok"
    )

    readiness = _readiness(
        total=len(specs),
        sec_configured=sec_configured,
        cl_token_configured=cl_token_configured,
        bulk_dirs=bulk_dirs,
        web_provider=active_provider,
    )

    return {
        "status": status,
        "version": __version__,
        "readiness": readiness,
        "commit": build_commit(),
        "package_dir": str(Path(__file__).resolve().parent.parent),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "sources": {
            "total": len(specs),
            "builtin": sum(1 for s in specs if s.origin == "builtin"),
            "plugins": sum(1 for s in specs if s.origin != "builtin"),
            "optional_available": opt_available,
            "load_errors": load_errs,
        },
        "web": web_info,
        "source_keys": source_keys,
        "sec_contact": sec_contact_status,
        "courtlistener_token": cl_token_status,
        "ssrf_guard": ssrf_guard,
        "contact_email": {
            "configured": sec_configured,
            "source": email_src,
            "sec_ua_override": sec_ua_override,
        },
        "storage": {
            "db_path": str(db_path),
            "db_why": db_why,
            "db_legacy": db_loc.legacy and not explicit_store,
            "archive_why": archive_loc.why,
            "archive_legacy": archive_loc.legacy,
            "db_exists": db_exists,
            "db_bytes": db_bytes,
            "archive_dir": str(archive_dir),
            "archive_exists": archive_dir.exists(),
            "plugins_dir": str(plug_dir),
            "plugins_dir_exists": plug_dir.exists(),
            "bulk_dirs": bulk_dirs,
        },
        "binaries": binaries,
        "pdf": pdf_info,
        "browser": browser_info,
        "limits": {
            "overrides_loaded": overrides_loaded,
            "override_error": override_error,
            "open_gates": open_gates,
            "active_blocks": active_blocks,
        },
        "archive_health": archive_health,
        "notes": notes,
    }


def _readiness(*, total: int, sec_configured: bool, cl_token_configured: bool,
               bulk_dirs: dict[str, dict[str, Any]], web_provider: str) -> dict[str, Any]:
    """Summarize what works right now and the ordered next steps (no network)."""
    from .bulk import INVESTIGATE_BULK_SOURCES

    needs_setup: list[dict[str, str]] = []
    if not sec_configured:
        needs_setup.append({"source": "sec", "missing": "contact email"})
    if not cl_token_configured:
        needs_setup.append({"source": "courtlistener", "missing": "COURTLISTENER_TOKEN"})
    watch_ready = [s for s in INVESTIGATE_BULK_SOURCES if (bulk_dirs.get(s) or {}).get("bulk_ready")]
    watch_cold = [s for s in INVESTIGATE_BULK_SOURCES if s not in watch_ready]

    steps: list[str] = []
    if needs_setup:
        what = ", ".join(f"{n['missing']} ({n['source']})" for n in needs_setup)
        steps.append(f"Run `proviso setup` to add: {what}.")
    if watch_cold:
        steps.append(
            f"Download the watchlists `investigate` screens ({', '.join(watch_cold)}): "
            "`proviso bulk warm` (one-time, a few minutes). Until then investigate skips them."
        )
    if web_provider == "mwmbl":
        steps.append("Optional: export BRAVE_API_KEY for much better `web` results than keyless Mwmbl.")
    steps.append('Try: proviso investigate "<organization>"   then read the outcome and NOT searched lines.')
    return {
        "sources_total": total,
        "sources_ready": total - len(needs_setup),
        "needs_setup": needs_setup,
        "watchlists": {"ready": watch_ready, "cold": watch_cold},
        "next_steps": steps,
    }


def format_doctor_report(report: dict[str, Any]) -> str:
    """Format diagnostics dictionary for human terminal output."""
    commit_tag = f" ({report['commit']})" if report.get("commit") else ""
    lines = [
        f"== proviso doctor ({report['status'].upper()}) ==",
        f"version:  {report['version']}{commit_tag}  (Python {report['python']})",
        f"sources:  {report['sources']['total']} registered "
        f"({report['sources']['builtin']} built-in, {report['sources']['plugins']} plugins)",
    ]
    rd = report.get("readiness") or {}
    if rd:
        wl = rd.get("watchlists") or {}
        n_wl = len(wl.get("ready") or []) + len(wl.get("cold") or [])
        setup_txt = ", ".join(n["source"] for n in rd.get("needs_setup") or [])
        lines.insert(1, (
            f"ready:    {rd['sources_ready']} of {rd['sources_total']} sources"
            + (f" (needs setup: {setup_txt})" if setup_txt else "")
            + f" | watchlists downloaded: {len(wl.get('ready') or [])} of {n_wl}"
        ))
    for err in report["sources"].get("load_errors") or []:
        lines.append(f"  PLUGIN ERROR [{err['origin']}]: {err['error']}")
    opt_avail = report["sources"].get("optional_available") or []
    if opt_avail:
        lines.append(
            f"optional: {len(opt_avail)} opt-in source-pack source(s) available "
            "(`proviso plugin list --available`)"
        )
    w = report["web"]
    set_keys = [k for k, v in report["source_keys"].items() if v]
    lines.append(
        f"web:      active={w['active_provider']} | searxng_url_set={w['searxng_url_set']}"
    )
    lines.append(
        "keys set: " + (", ".join(set_keys) if set_keys else "(none — keyless sources ready)")
    )
    sec_contact_val = report.get("sec_contact")
    lines.append(
        "sec_contact: "
        + ("configured" if sec_contact_val == "configured" else "unset (sec disabled until set)")
    )
    cl_token_val = report.get("courtlistener_token")
    lines.append(
        "courtlistener_token: "
        + (
            "configured"
            if cl_token_val == "configured"
            else "unset (courtlistener requests will be refused)"
        )
    )
    guard = report.get("ssrf_guard") or {}
    lines.append(
        f"ssrf_guard: {guard.get('status', 'unknown')}"
        + (f" ({guard['detail']})" if guard.get("status") != "active" and guard.get("detail") else "")
    )
    st = report["storage"]
    lines.append(
        f"db:       {st['db_path']} "
        + (f"({st['db_bytes']} bytes)" if st["db_exists"] else "(not yet initialized)")
    )
    lines.append(f"  in use: {st['db_why']}")
    ah = report["archive_health"]
    lines.append(
        f"archive:  {st['archive_dir']} "
        + (
            f"({ah['ok']}/{ah['entries']} ok, {len(ah['missing'])} missing, "
            f"{len(ah['mismatched'])} mismatched)"
            if ah.get("exists")
            else "(not yet created)"
        )
    )
    lines.append(f"  in use: {st['archive_why']}")
    bins = ", ".join(
        f"{k}={'ok' if v else 'missing'}" for k, v in report["binaries"].items()
    )
    lines.append(f"binaries: {bins}")
    pdf_cap = report.get("pdf") or {}
    emb = (
        f"ok ({pdf_cap.get('embedded_text_backend')})"
        if pdf_cap.get("embedded_text_ready")
        else "missing"
    )
    ocr_cap = (
        "ok (pdftoppm+tesseract)"
        if pdf_cap.get("scanned_ocr_ready")
        else f"missing ({', '.join(pdf_cap.get('ocr_missing_binaries') or [])})"
    )
    lines.append(f"pdf:      embedded_text={emb} | scanned_ocr={ocr_cap}")
    br = report["browser"]
    lines.append(
        f"browser:  playwright={'installed' if br['playwright_installed'] else 'not installed'}, "
        f"cdp_set={br['cdp_url_set']}, user_hosts={br['user_hosts_count']}"
    )
    lim = report["limits"]
    lines.append(
        f"limits:   overrides={len(lim['overrides_loaded'])}, "
        f"open_gates={len(lim['open_gates'])}, active_blocks={len(lim['active_blocks'])}"
    )
    if lim.get("override_error"):
        lines.append(f"  ERROR:  {lim['override_error']}")
    if report["notes"]:
        lines.append("\nNotes:")
        for note in report["notes"]:
            lines.append(f"  - {note}")
    steps = (report.get("readiness") or {}).get("next_steps") or []
    if steps:
        lines.append("\nNext steps:")
        for i, step in enumerate(steps, 1):
            lines.append(f"  {i}. {step}")
    return "\n".join(lines)
