"""Humanomation: automate to the gate, hand off, resume, or cancel (spec P8).

The pattern Mark named from his Compound Thinking writing: the pipeline
automates up to a human gate, the human does only what a human must do, and the
pipeline automates again from there.

On 2026-08-19 this happened by hand. Five automated passes hit Montana's
Cloudflare wall; the conductor hand-wrote a ticket naming the entity number and
the exact field; Mark passed the gate in ~5 minutes; the conductor manually
OCR'd and filed the PDFs. It worked -- but every step of the handoff was bespoke.

This module makes it a protocol.
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from .env import env_get
from .archive import archive
from .results import AccessBlocker, AwaitingHuman, GateType, Hit, Outcome, Result, Coverage
from .source import ingest_captured_body
from .store import Store, cache_key

_DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhd]|sec|min|hr|day|days|hours|mins|secs)?\s*$", re.I)
_DURATION_UNITS = {
    "": 1.0, "s": 1.0, "sec": 1.0, "secs": 1.0,
    "m": 60.0, "min": 60.0, "mins": 60.0,
    "h": 3600.0, "hr": 3600.0, "hours": 3600.0,
    "d": 86400.0, "day": 86400.0, "days": 86400.0,
}


def parse_duration(spec: str) -> float:
    """Parse '30d', '24h', '15m', '90s' into seconds. Raises ValueError."""
    m = _DURATION_RE.match(str(spec or ""))
    if not m:
        raise ValueError(f"cannot read duration {spec!r} (use e.g. 30d, 24h, 15m, 60s)")
    val = float(m.group(1))
    unit = (m.group(2) or "").lower()
    return val * _DURATION_UNITS[unit]


def open_gate(store: Store, *, source: str, url: str, query: str,
              gate_type: GateType = GateType.CAPTCHA,
              capture: list[str] | None = None, instructions: str = "",
              requested_by: str | None = None,
              gate_context: dict[str, Any] | None = None) -> AwaitingHuman:
    """Park a job at a human gate and return the handoff."""
    req = (requested_by if requested_by is not None
           else env_get("PROVISO_TASK") or "").strip()
    payload: dict[str, Any] = {
        "url": url, "query": query, "gate_type": gate_type.value,
        "capture": capture or [], "instructions": instructions,
    }
    if req:
        payload["requested_by"] = req
    if gate_context is not None:
        payload["source_context"] = dict(gate_context)
    token = store.create_job(source, "awaiting_human", payload)
    return AwaitingHuman(
        query=query, coverage=Coverage(queried=[source], errored={source: "human-gate"}),
        gate_type=gate_type, url=url, resume_token=token, capture=capture or [],
        instructions=instructions or f"Open {url}, pass the gate, then:\n"
                                     f"  proviso gate resume {token} --file <saved>")


def list_gates(
    store: Store,
    *,
    state: str | None = "awaiting_human",
    source: str | None = None,
) -> list[dict]:
    """List gate jobs filtered by `state` (default `'awaiting_human'`, or `'all'`) and optional `source`."""
    eff_state = None if state in (None, "all", "*") else state
    rows = store.list_jobs(eff_state)
    if source:
        want = source.strip().lower()
        rows = [j for j in rows if str(j.get("source") or "").lower() == want]
    return rows


def resolve_gate_parser(
    source: str,
    payload: dict[str, Any],
) -> tuple[dict[str, Any], Callable[[str], list[Result]], Callable[[str], bool] | None] | None:
    """Resolve `(source_context, parse_fn, absent_when_fn)` for a structured gated source, else `None`."""
    ctx = dict((payload or {}).get("source_context") or {})
    url = str(ctx.get("url") or (payload or {}).get("url") or "")
    if source != "oscn" or not url:
        return None

    from ..sources import oscn as oscn_src

    parts = urlsplit(url)
    path_low = parts.path.lower()
    qs = parse_qs(parts.query, keep_blank_values=True)
    db = (qs.get("db") or [""])[0].strip().lower().replace(" ", "").replace("_", "")
    if db not in oscn_src.VALID_DBS:
        return None

    if path_low.endswith("results.aspx"):
        lname = (qs.get("lname") or [""])[0].strip()
        fname = (qs.get("fname") or [""])[0].strip()
        year: int | None = None
        fdate = (qs.get("FiledDateL") or [""])[0].strip()
        ym = re.search(r"(\d{4})$", fdate)
        if ym:
            year = int(ym.group(1))
        cparams = dict(ctx.get("cache_params") or {})
        cparams.setdefault("county", db)
        cparams.setdefault("lname", lname)
        cparams.setdefault("fname", fname)
        cparams.setdefault("year", year)
        q = str(ctx.get("query") or (payload or {}).get("query") or " ".join(f"{lname} {fname} {db} {year or ''}".split()))
        ctx.setdefault("kind", "run_source")
        ctx.setdefault("source", "oscn")
        ctx.setdefault("query", q)
        ctx.setdefault("url", url)
        ctx["cache_params"] = cparams
        ctx.setdefault("cache_key", cache_key("oscn", q, **cparams))
        ctx.setdefault("use_cache", True)
        ctx.setdefault("ttl_s", 86400)
        ctx.setdefault("searched", f"oscn:{db} district court docket index")
        ctx.setdefault("corpus", f"Oklahoma State Courts Network, {db} County district court docket index")
        ctx.setdefault("index_origin", "n/a")
        ctx.setdefault("exact_match_supported", True)
        ctx.setdefault("not_searched", [
            f"Oklahoma counties other than {db}",
            "federal courts",
            "sealed, expunged, or juvenile matters",
            "cases filed under a different name spelling",
        ])
        ctx.setdefault("caveats", [
            "OSCN indexes FILINGS. A person with no filing in this county and year "
            "is absent from this index, which is not the same as having no record."
        ])
        return ctx, (lambda html, c=db: oscn_src._parse_results(html, c)), oscn_src._no_records

    if path_low.endswith("getcaseinformation.aspx"):
        number = (qs.get("number") or [""])[0].strip()
        if not number:
            return None
        q = str(ctx.get("query") or (payload or {}).get("query") or f"{db} {number}")
        ctx.setdefault("kind", "run_source")
        ctx.setdefault("source", "oscn")
        ctx.setdefault("query", q)
        ctx.setdefault("url", url)
        ctx["use_cache"] = False
        ctx.setdefault("searched", f"oscn:{db} case {number}")
        ctx.setdefault("corpus", ctx["searched"])
        ctx.setdefault("index_origin", "n/a")
        return ctx, oscn_src._parse_case(db, number), None

    return None


def _close_same_url_duplicates(store: Store, primary_token: str, job: dict, result_payload: dict) -> None:
    url = (job.get("payload") or {}).get("url")
    if not url:
        return
    for j in list_gates(store, state="awaiting_human", source=job.get("source")):
        if j["token"] != primary_token and (j.get("payload") or {}).get("url") == url:
            store.set_job(j["token"], "done", result_payload)


def cancel(store: Store, token: str | None = None, *,
           older_than_s: float | None = None, source: str | None = None,
           reason: str = "") -> tuple[list[str], str | None]:
    """Dismiss one gate by token (plus any duplicate of its URL) or bulk-cancel
    by age/source (#14).

    Returns (cancelled_tokens, error_or_None). The reason and timestamp are
    kept in `jobs.result` so the audit trail shows why the gate was cleared.
    """
    now = time.time()
    rec = {"cancelled_at": now, "reason": reason.strip() or "dismissed by operator"}

    if token:
        job = store.get_job(token)
        if not job:
            return [], f"no job with token {token!r}"
        if job["state"] != "awaiting_human":
            return [], f"job {token} is in state {job['state']!r}, not awaiting_human"
        url = (job.get("payload") or {}).get("url")
        cancelled = []
        for j in list_gates(store):
            if j["token"] == token or (url and (j.get("payload") or {}).get("url") == url
                                       and j.get("source") == job.get("source")):
                store.set_job(j["token"], "cancelled", rec)
                cancelled.append(j["token"])
        return cancelled, None

    if older_than_s is None and not source:
        return [], "specify a gate token, or pass --older-than / --source for bulk cancel"

    cancelled = []
    for j in list_gates(store):
        if source and j.get("source") != source:
            continue
        if older_than_s is not None and (now - j.get("created_at", now)) < older_than_s:
            continue
        store.set_job(j["token"], "cancelled", rec)
        cancelled.append(j["token"])
    return cancelled, None


def resume(store: Store, token: str, files: list[str] | None = None,
           do_archive: bool = True):
    """Resume a gated job with artifacts the human brought back.

    Archives each file with SHA-256, marks the job done, and returns a Hit
    carrying the archive records so downstream steps can proceed.
    """
    job = store.get_job(token)
    if not job:
        return None, f"no job with token {token!r}"
    if job["state"] != "awaiting_human":
        return None, f"job {token} is in state {job['state']!r}, not awaiting_human"

    file_paths = [Path(f).expanduser() for f in (files or [])]
    for p in file_paths:
        if not p.exists():
            return None, f"file not found: {p}"

    resolved = resolve_gate_parser(job["source"], job.get("payload") or {})
    if resolved is not None and file_paths:
        ctx, parse_fn, absent_fn = resolved
        html_path = next(
            (p for p in file_paths if p.suffix.lower() in (".html", ".htm", ".txt")),
            file_paths[0],
        )
        body = html_path.read_bytes().decode("utf-8", errors="replace")
        records: list[dict] = []

        def _archive_on_valid() -> dict | None:
            for p in file_paths:
                rec = archive(
                    p.read_bytes(), p.name, job["payload"].get("url", ""),
                    f"humanomation:gate:{token}",
                ) if do_archive else {"path": str(p), "sha256": ""}
                rec["source_file"] = str(p)
                records.append(rec)
            return records[0] if records else None

        outcome = ingest_captured_body(
            body,
            store=store,
            source_context=ctx,
            parse=parse_fn,
            absent_when=absent_fn,
            gate_token=token,
            on_valid_capture=_archive_on_valid,
        )
        if isinstance(outcome, AccessBlocker):
            return None, outcome.detail

        res_payload = {
            "files": records,
            "resumed_at": time.time(),
            "outcome": outcome.to_dict(),
            "cached": bool(ctx.get("use_cache", True)),
        }
        store.set_job(token, "done", res_payload)
        _close_same_url_duplicates(store, token, job, res_payload)
        return outcome, None

    records = []
    for p in file_paths:
        rec = archive(p.read_bytes(), p.name, job["payload"].get("url", ""),
                      f"humanomation:gate:{token}") if do_archive else {"path": str(p)}
        rec["source_file"] = str(p)
        records.append(rec)

    res_payload = {"files": records, "resumed_at": time.time()}
    store.set_job(token, "done", res_payload)
    _close_same_url_duplicates(store, token, job, res_payload)
    return Hit(query=job["payload"].get("query", ""),
               coverage=Coverage(queried=[job["source"]], responsive=[job["source"]]),
               results=[Result(url=job["payload"].get("url", ""),
                               title=f"resumed gate {token}", source=job["source"],
                               engines=[job["source"]],
                               meta={"archived": records, "job": job})]), None
