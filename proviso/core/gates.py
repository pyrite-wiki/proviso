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

import re
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from .env import env_get
from .archive import archive
from .results import AccessBlocker, AwaitingHuman, Blocker, GateType, Held, Hit, Result, Coverage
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


def _job_dedup_key(job: dict) -> tuple[str, str, str]:
    p = (job.get("payload") or {})
    return (
        str(p.get("url") or ""),
        str(p.get("gate_type") or "captcha"),
        str(p.get("capture_id") or ""),
    )


def _close_same_url_duplicates(
    store: Store,
    primary_token: str,
    job: dict,
    result_payload: dict,
    *,
    state: str = "done",
) -> None:
    target_key = _job_dedup_key(job)
    if not target_key[0]:
        return
    for j in list_gates(store, state="awaiting_human", source=job.get("source")):
        if j["token"] != primary_token and _job_dedup_key(j) == target_key:
            store.set_job(j["token"], state, result_payload)


def open_safety_gate(
    store: Store,
    *,
    source: str,
    url: str,
    query: str,
    reason: str,
    archive_ref: dict[str, Any],
    full_mechanical_checks: dict[str, Any],
    redacted_mechanical_flags: dict[str, Any],
    classifier_trace: dict[str, Any] | None = None,
    extracted_preview: str = "",
    requested_by: str | None = None,
    raw_sha256: str = "",
    verbatim_text_layer: bool | None = None,
    raw_bytes: int | None = None,
    raw_chars: int | None = None,
    is_html: bool | None = None,
    pdf_provenance: dict[str, Any] | None = None,
) -> Held:
    """Quarantine a captured document behind a `SAFETY_REVIEW` human gate and return `Held`."""
    req = (requested_by if requested_by is not None else env_get("PROVISO_TASK") or "").strip()
    raw_info = archive_ref.get("raw") if isinstance(archive_ref.get("raw"), dict) else archive_ref
    ext_info = archive_ref.get("extracted") if isinstance(archive_ref.get("extracted"), dict) else {}
    capture_id = str(archive_ref.get("capture_id") or "")
    raw_sha = str(raw_sha256 or (raw_info or {}).get("sha256") or archive_ref.get("sha256") or "")
    ext_sha = str((ext_info or {}).get("sha256") or "")

    payload: dict[str, Any] = {
        "url": url,
        "query": query,
        "gate_type": GateType.SAFETY_REVIEW.value,
        "capture_id": capture_id,
        "raw_sha256": raw_sha,
        "extracted_sha256": ext_sha,
        "archive_ref": archive_ref,
        "reason": reason,
        "mechanical_checks": full_mechanical_checks,
        "redacted_mechanical_flags": redacted_mechanical_flags,
        "classifier_trace": classifier_trace,
        "extracted_preview": (extracted_preview or "")[:4000],
        "capture": ["human safety verdict (approve stripped text or reject as adversarial)"],
    }
    if verbatim_text_layer is not None:
        payload["verbatim_text_layer"] = bool(verbatim_text_layer)
    if raw_bytes is not None:
        payload["raw_bytes"] = int(raw_bytes)
    if raw_chars is not None:
        payload["raw_chars"] = int(raw_chars)
    if is_html is not None:
        payload["is_html"] = bool(is_html)
    if pdf_provenance is not None:
        payload["pdf_provenance"] = dict(pdf_provenance)
    if req:
        payload["requested_by"] = req
    token = store.create_job(source, "awaiting_human", payload)
    instructions = (
        f"Quarantined by safety check: {reason}\n"
        f"Review the full capture trace in:\n"
        f"  proviso gate ui\n"
        f"or inspect & decide via terminal:\n"
        f"  proviso gate review {token} --approve   # or --reject"
    )
    return Held(
        query=query,
        coverage=Coverage(queried=[source], errored={source: "safety-quarantine"}),
        url=url,
        reason=reason,
        archive_ref=archive_ref,
        mechanical_flags=redacted_mechanical_flags,
        classifier_trace=classifier_trace,
        resume_token=token,
        instructions=instructions,
    )


def review_safety_gate(
    store: Store,
    token: str,
    *,
    verdict: str,
    note: str = "",
) -> tuple[dict[str, Any] | None, str | None]:
    """Record a human operator verdict ('approve' | 'reject') on a SAFETY_REVIEW gate."""
    clean_verdict = (verdict or "").strip().lower()
    if clean_verdict not in ("approve", "reject"):
        return None, f"invalid safety verdict {verdict!r}; expected 'approve' or 'reject'"

    job = store.get_job(token)
    if not job:
        return None, f"no gate with token {token!r}"
    if job["state"] != "awaiting_human":
        return None, f"gate {token} is in state {job['state']!r}, not awaiting_human"

    payload = job.get("payload") or {}
    if payload.get("gate_type") != GateType.SAFETY_REVIEW.value:
        return None, f"gate {token} is gate_type={payload.get('gate_type')!r}, not {GateType.SAFETY_REVIEW.value!r}"

    archive_ref = payload.get("archive_ref") or {}
    raw_info = archive_ref.get("raw") if isinstance(archive_ref.get("raw"), dict) else archive_ref
    ext_info = archive_ref.get("extracted") if isinstance(archive_ref.get("extracted"), dict) else {}
    capture_id = str(payload.get("capture_id") or archive_ref.get("capture_id") or "")
    raw_sha = str(payload.get("raw_sha256") or (raw_info or {}).get("sha256") or "")
    ext_sha = str(payload.get("extracted_sha256") or (ext_info or {}).get("sha256") or "") or None
    mech_flags = payload.get("redacted_mechanical_flags") or payload.get("mechanical_checks") or {}
    cls_trace = payload.get("classifier_trace")

    cal_id = store.record_safety_calibration(
        token=token,
        url=str(payload.get("url") or ""),
        capture_id=capture_id,
        raw_sha256=raw_sha,
        extracted_sha256=ext_sha,
        mechanical_flags=mech_flags,
        classifier_trace=cls_trace,
        human_verdict=clean_verdict,
        operator_note=note,
    )

    new_state = "done" if clean_verdict == "approve" else "rejected"
    decided_at = time.time()
    result_payload = {
        "verdict": clean_verdict,
        "note": note,
        "calibration_id": cal_id,
        "decided_at": decided_at,
        "archive_ref": archive_ref,
        "raw_sha256": raw_sha,
        "extracted_sha256": ext_sha,
    }
    store.set_job(token, new_state, result_payload)
    _close_same_url_duplicates(store, token, job, result_payload, state=new_state)
    return {
        "token": token,
        "state": new_state,
        "verdict": clean_verdict,
        "calibration_id": cal_id,
        "capture_id": capture_id,
        "raw_sha256": raw_sha,
        "extracted_sha256": ext_sha,
        "decided_at": decided_at,
        "note": note,
    }, None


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
        target_key = _job_dedup_key(job)
        cancelled = []
        for j in list_gates(store):
            if j["token"] == token or (target_key[0] and _job_dedup_key(j) == target_key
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


_UNSOLVED_CHALLENGE_BLOCKERS = frozenset({
    Blocker.TURNSTILE,
    Blocker.CLOUDFLARE,
    Blocker.RECAPTCHA,
    Blocker.DATADOME,
    Blocker.AWS_WAF,
    Blocker.IMPERVA,
    Blocker.AKAMAI,
})
_AWS_WAF_CHALLENGE_BODY_RE = re.compile(
    r"(?:captcha\.awswaf\.com|token\.awswaf\.com|aws-waf-captcha|awswaf\.com/[^\"'>\s]*challenge)",
    re.I,
)


def detect_unsolved_challenge(body: str) -> str | None:
    """Return a refusal message if `body` is still an unsolved challenge/block page."""
    from . import browser as _browser, http as _http

    if not body:
        return None
    blk = _http.detect_blocker(200, body)
    if blk is not None and blk in _UNSOLVED_CHALLENGE_BLOCKERS:
        return (
            f"This is still a challenge/block page ({blk.value}). "
            "Pass it first, then capture."
        )
    head = body[:20000]
    if _browser._HUMAN_GATE.search(head) or _browser._GATE_TITLE.search(head[:4000]):
        return "This is still the challenge page. Pass it first, then capture."
    snippet = body[:8000]
    if _http._visible_len(snippet) <= _http._CHALLENGE_PROSE_MAX and _AWS_WAF_CHALLENGE_BODY_RE.search(snippet):
        return (
            f"This is still a challenge/block page ({Blocker.AWS_WAF.value}). "
            "Pass it first, then capture."
        )
    return None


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

    for p in file_paths:
        raw_bytes = p.read_bytes()
        if raw_bytes.lstrip()[:5].startswith(b"%PDF") or b"\x00" in raw_bytes[:1024]:
            continue
        chal_err = detect_unsolved_challenge(raw_bytes.decode("utf-8", errors="replace"))
        if chal_err is not None:
            return None, chal_err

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
