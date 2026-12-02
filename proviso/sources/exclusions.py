"""SAM.gov Federal Exclusions (debarments & suspensions) client (#21).

Answers: *has this contractor, company, executive, or grant recipient been
debarred, suspended, or declared ineligible from receiving U.S. federal
contracts or assistance under FAR Subpart 9.4 or 2 CFR Part 180?*

Access modes:
  1. Primary (keyless, Tier 3 bulk SQLite): downloads the official GSA SAM.gov
     Public Exclusions V2 extract (discovered via `fileextractservices/v1/api/listfiles`),
     parses Firm/Individual/Special Entity Designation/Vessel rows and
     cross-reference aliases, and indexes into local SQLite (`~/.proviso/exclusions_bulk/index.db`).
  2. Optional live API (`--live-api` or automatic when bulk index is cold and
     `SAM_API_KEY` is set): queries `https://api.sam.gov/entity-information/v4/exclusions`
     sending `SAM_API_KEY` **exclusively** via the `X-Api-Key` HTTP header (never
     in URL query strings, `Probe.endpoint`, or persisted SQLite cache/records).
"""
from __future__ import annotations

import csv
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re
import sqlite3
import time
from urllib.parse import quote, urlencode, urlsplit
import zipfile

from ..core.bulk import (
    SchemaDrift,
    SnapshotRegression,
    bulk_freshness_caveat,
    bulk_lock,
    bulk_max_age_s,
    check_bulk_cache,
    check_snapshot_regression,
    clear_refusal,
    cooloff_outcome,
    download_bulk_file,
    finalize_bulk_query,
    index_is_stale,
    inspect_bulk_status,
    mark_bulk_indexed,
    open_index_db,
    raw_file_is_fresh,
    refuse_snapshot,
    require_columns,
    require_populated,
    resolve_bulk_dir,
    schema_drift_outcome,
    snapshot_id,
    snapshot_regression_outcome,
    stale_index_outcome,
)
from ..core.env import env_get
from ..core.http import fetch
from ..core.limits import Limiter
from ..core.results import (
    AccessBlocker,
    Blocker,
    Coverage,
    Outcome,
    RateLimited,
    Result,
)
from ..core.source import RecognizedEmpty, Unanswerable, run_source
from ..core.store import Store, open_store
from .sanctions import _fts_trigram_query, normalize_name, similarity_score, token_sort_key

SOURCE = "exclusions"
LISTFILES_URL = (
    "https://sam.gov/api/prod/fileextractservices/v1/api/listfiles"
    "?domain=Exclusions/Public%20V2&privacy=Public"
)
DOWNLOAD_BASE = "https://sam.gov/api/prod/fileextractservices/v1/api/download/Exclusions/Public%20V2/"
V4_API = "https://api.sam.gov/entity-information/v4/exclusions"

#: GSA publishes a fresh Public Exclusions extract daily; a week was the
#: original refresh window and is kept (#48). Override with
#: PROVISO_EXCLUSIONS_MAX_AGE_S.
MAX_AGE_S = 7 * 86400


def current_max_age_s() -> float:
    return bulk_max_age_s(SOURCE, MAX_AGE_S)

_UEI_STRICT_RE = re.compile(r"^(?=[A-Z0-9]{12}$)(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{12}$")
_CAGE_STRICT_RE = re.compile(r"^[A-Z0-9]{5}$")
_CLASSIFICATION_MAP: dict[str, str] = {
    "firm": "Firm",
    "individual": "Individual",
    "vessel": "Vessel",
    "special": "Special Entity Designation",
    "special entity designation": "Special Entity Designation",
}

_CORPUS = (
    "U.S. GSA SAM.gov Federal Exclusions "
    "(debarments, suspensions, and ineligibility actions under FAR 9.4 and 2 CFR Part 180)."
)
_NOT_SEARCHED = [
    "Historical/expired exclusions terminated prior to this snapshot "
    "(unless --include-inactive or archival extract is queried)",
    "State-level and municipal contractor debarment lists",
    "HHS OIG LEIE healthcare exclusions not cross-posted to SAM.gov, agency OIG "
    "investigative referrals without formal debarment, and responsibility/FAPIIS "
    "administrative agreements",
    "OFAC SDN / EU / UK / UN financial sanctions unless separately designated in "
    "SAM.gov (use `proviso sanctions`)",
]
_BASE_CAVEATS = [
    "SAM.gov public exclusion extracts omit SSN/TINs on individuals and may lag "
    "same-day agency entries; verify city/state, excluding agency, and dates before attributing.",
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS sam_exclusions (
    sam_number TEXT PRIMARY KEY,
    classification TEXT NOT NULL,
    primary_name TEXT NOT NULL,
    norm_name TEXT NOT NULL,
    uei TEXT,
    cage TEXT,
    duns TEXT,
    excluding_agency TEXT,
    exclusion_program TEXT,
    exclusion_type TEXT,
    ct_code TEXT,
    active_date TEXT,
    termination_date TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    city TEXT,
    state TEXT,
    country TEXT,
    zip_code TEXT,
    cross_reference TEXT,
    additional_comments TEXT
);
CREATE TABLE IF NOT EXISTS sam_exclusion_aliases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sam_number TEXT NOT NULL,
    alias_name TEXT NOT NULL,
    norm_name TEXT NOT NULL,
    is_primary INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS exclusions_indexed_files (
    dataset_key TEXT PRIMARY KEY,
    indexed_at REAL NOT NULL,
    entity_count INTEGER NOT NULL,
    alias_count INTEGER NOT NULL,
    sha256 TEXT,
    filename TEXT
);
CREATE INDEX IF NOT EXISTS idx_excl_uei ON sam_exclusions(uei);
CREATE INDEX IF NOT EXISTS idx_excl_cage ON sam_exclusions(cage);
CREATE INDEX IF NOT EXISTS idx_excl_agency ON sam_exclusions(excluding_agency);
CREATE INDEX IF NOT EXISTS idx_excl_active ON sam_exclusions(is_active);
CREATE INDEX IF NOT EXISTS idx_excl_alias_norm ON sam_exclusion_aliases(norm_name);
"""

_FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS sam_exclusion_aliases_fts
    USING fts5(sam_number UNINDEXED, norm_name, tokenize='trigram');
"""


def is_valid_uei(value: str | None) -> bool:
    """True when `value` is a 12-char SAM UEI containing both a letter and a digit."""
    s = (value or "").strip().upper()
    return bool(_UEI_STRICT_RE.fullmatch(s))


def _bad_input(query: str, detail: str, *, code: str = "bad-id") -> AccessBlocker:
    return AccessBlocker(
        query=query,
        coverage=Coverage(queried=[SOURCE], errored={SOURCE: code}),
        mechanism=Blocker.WRONG_ID_TYPE,
        url="",
        detail=detail,
    )


def conn_for(cache_dir: Path | None = None) -> sqlite3.Connection:
    root = resolve_bulk_dir(SOURCE, cache_dir)
    return open_index_db(root, SCHEMA)


def _fts_available(conn: sqlite3.Connection) -> bool:
    try:
        conn.execute(_FTS_SCHEMA)
        return True
    except sqlite3.OperationalError:
        return False


def _norm_col(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", (name or "").strip().lower()).strip("_")


def _normalize_date(raw: str | None) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    if s.lower() == "indefinite":
        return "Indefinite"
    m_us = re.fullmatch(r"(\d{1,2})/(\d{1,2})/(\d{4})", s)
    if m_us:
        mm, dd, yyyy = m_us.groups()
        return f"{yyyy}-{int(mm):02d}-{int(dd):02d}"
    m_iso = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2}).*", s)
    if m_iso:
        return f"{m_iso.group(1)}-{m_iso.group(2)}-{m_iso.group(3)}"
    return s


def _is_active_row(record_status: str, termination_date: str, *, as_of_date: str | None = None) -> int:
    st = (record_status or "").strip().lower()
    if st in ("inactive", "terminated", "expired", "archived"):
        return 0
    td = _normalize_date(termination_date)
    if not td or td == "Indefinite":
        return 1
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", td):
        ref = as_of_date or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return 1 if td >= ref else 0
    return 1


def _decode_payload_text(raw: bytes | str, filename: str = "") -> str:
    if isinstance(raw, bytes):
        if raw[:4] == b"PK\x03\x04" or filename.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                    csv_names = [n for n in zf.namelist() if n.lower().endswith(".csv")]
                    if not csv_names:
                        raise ValueError("SAM Exclusions ZIP archive contains no .csv file")
                    zinfo = zf.getinfo(csv_names[0])
                    if zinfo.file_size > 512 * 1024 * 1024:
                        raise ValueError(
                            f"SAM Exclusions ZIP member uncompressed size ({zinfo.file_size} bytes) exceeds 512 MB cap"
                        )
                    data = zf.read(csv_names[0])
            except zipfile.BadZipFile as exc:
                raise ValueError(f"corrupt SAM Exclusions ZIP archive: {exc}") from exc
            try:
                text = data.decode("utf-8-sig")
            except UnicodeDecodeError:
                text = data.decode("latin-1", errors="replace")
        else:
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                text = raw.decode("latin-1", errors="replace")
    else:
        text = raw
    if "\x00" in text:
        raise ValueError("NUL bytes in SAM Exclusions CSV payload")
    return text


def _split_cross_ref_aliases(cross_ref: str) -> list[str]:
    if not cross_ref or cross_ref.strip() in ("-0-", "N/A", "NONE"):
        return []
    cleaned = re.sub(r"\b(?:AKA|DBA|FKA|SEE ALSO)\s*:?\s*", ";", cross_ref, flags=re.I)
    out: list[str] = []
    for part in re.split(r"[;|]+", cleaned):
        cand = re.sub(r"^\s*\((?:also|aka|dba|fka)\s*", "", part.strip(), flags=re.I).rstrip(") ").strip()
        if len(cand) >= 3 and cand not in out:
            out.append(cand)
    return out


#: V2 extract columns the exclusions search reads (display name -> accepted
#: normalised header keys). Firm names come from `Name`, individuals from
#: `First`/`Last`; losing either silently drops that whole class of record (#44).
REQUIRED_COLUMNS: dict[str, tuple[str, ...]] = {
    "Classification": ("classification",),
    "Excluding Agency": ("excluding_agency",),
    "Active Date": ("active_date",),
    "SAM Number / Unique Entity ID": ("sam_number", "unique_entity_id", "uei"),
    "Name": ("name", "entity_name"),
    "First": ("first", "first_name"),
    "Last": ("last", "last_name"),
}


def parse_exclusions_payload(
    raw: bytes | str,
    *,
    filename: str = "",
    as_of_date: str | None = None,
) -> tuple[list[dict], list[tuple[str, str, str, int]]]:
    """Parse GSA SAM.gov Exclusions V2 CSV or ZIP payload into normalized entity & alias rows."""
    text = _decode_payload_text(raw, filename=filename)
    stripped = text.strip()
    if not stripped:
        raise ValueError("empty SAM Exclusions payload")
    low_head = stripped[:200].lower()
    if low_head.startswith(("<!doctype", "<html", "<xml", "{", "[")):
        raise ValueError("unexpected HTML/JSON/XML instead of SAM Exclusions V2 CSV")

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("SAM Exclusions CSV missing header row")

    col_map = {_norm_col(h): h for h in reader.fieldnames if h}
    norm_cols = set(col_map)
    require_columns("SAM.gov Exclusions V2 CSV", norm_cols, REQUIRED_COLUMNS)

    entities: list[dict] = []
    aliases: list[tuple[str, str, str, int]] = []
    seen_aliases: set[tuple[str, str]] = set()
    total_rows = 0

    def _get(row: dict, *keys: str) -> str:
        for k in keys:
            orig = col_map.get(k)
            if orig and row.get(orig) is not None:
                val = str(row[orig]).strip()
                if val:
                    return val
        return ""

    for idx, row in enumerate(reader, start=1):
        total_rows += 1
        classification = _get(row, "classification")
        firm_name = _get(row, "name", "entity_name")
        first = _get(row, "first", "first_name")
        middle = _get(row, "middle", "middle_name")
        last = _get(row, "last", "last_name")
        suffix = _get(row, "suffix")
        if classification.lower() == "individual" or not firm_name:
            person_parts = [p for p in (first, middle, last, suffix) if p]
            primary_name = " ".join(person_parts) if person_parts else firm_name
        else:
            primary_name = firm_name

        if not primary_name:
            continue

        norm_primary = normalize_name(primary_name)
        if not norm_primary:
            continue

        uei = _get(row, "unique_entity_id", "uei").upper()
        cage = _get(row, "cage", "cage_code").upper()
        duns = _get(row, "duns")
        sam_number = _get(row, "sam_number") or f"ROW-{idx}-{uei or cage or norm_primary[:16]}"
        excl_agency = _get(row, "excluding_agency")
        excl_prog = _get(row, "exclusion_program")
        excl_type = _get(row, "exclusion_type")
        ct_code = _get(row, "ct_code")
        active_date = _normalize_date(_get(row, "active_date"))
        term_date = _normalize_date(_get(row, "termination_date"))
        rec_status = _get(row, "record_status")
        is_active = _is_active_row(rec_status, term_date, as_of_date=as_of_date)
        city = _get(row, "city")
        state = _get(row, "state_province", "state")
        country = _get(row, "country")
        zip_code = _get(row, "zip_code", "zip")
        cross_ref = _get(row, "cross_reference")
        comments = _get(row, "additional_comments")

        entities.append({
            "sam_number": sam_number,
            "classification": classification or "Firm",
            "primary_name": primary_name,
            "norm_name": norm_primary,
            "uei": uei or None,
            "cage": cage or None,
            "duns": duns or None,
            "excluding_agency": excl_agency or None,
            "exclusion_program": excl_prog or None,
            "exclusion_type": excl_type or None,
            "ct_code": ct_code or None,
            "active_date": active_date or None,
            "termination_date": term_date or None,
            "is_active": is_active,
            "city": city or None,
            "state": state or None,
            "country": country or None,
            "zip_code": zip_code or None,
            "cross_reference": cross_ref or None,
            "additional_comments": comments or None,
        })

        def _add_alias(raw_al: str, is_primary: int = 0, *, _sn: str = sam_number) -> None:
            na = normalize_name(raw_al)
            if na and (_sn, na) not in seen_aliases:
                seen_aliases.add((_sn, na))
                aliases.append((_sn, raw_al.strip(), na, is_primary))

        _add_alias(primary_name, is_primary=1)
        if firm_name and firm_name != primary_name:
            _add_alias(firm_name, is_primary=0)
        if first and last:
            _add_alias(f"{last} {first}", is_primary=0)
            _add_alias(f"{first} {last}", is_primary=0)
        for aka in _split_cross_ref_aliases(cross_ref):
            _add_alias(aka, is_primary=0)

    if total_rows == 0:
        raise ValueError("SAM Exclusions V2 CSV has a header but no rows")
    require_populated("SAM.gov Exclusions extract", total_rows, {"entity name": len(entities)})
    return entities, aliases


def index_exclusions_data(
    conn: sqlite3.Connection,
    entities: list[dict],
    aliases: list[tuple[str, str, str, int]],
    *,
    sha256: str = "",
    filename: str = "",
) -> tuple[int, int]:
    """Atomically replace exclusions index rows and FTS5 index."""
    now = time.time()
    conn.execute("BEGIN")
    try:
        conn.execute("DELETE FROM sam_exclusions")
        conn.execute("DELETE FROM sam_exclusion_aliases")
        conn.executemany(
            """
            INSERT OR REPLACE INTO sam_exclusions (
                sam_number, classification, primary_name, norm_name, uei, cage, duns,
                excluding_agency, exclusion_program, exclusion_type, ct_code,
                active_date, termination_date, is_active, city, state, country,
                zip_code, cross_reference, additional_comments
            ) VALUES (
                :sam_number, :classification, :primary_name, :norm_name, :uei, :cage, :duns,
                :excluding_agency, :exclusion_program, :exclusion_type, :ct_code,
                :active_date, :termination_date, :is_active, :city, :state, :country,
                :zip_code, :cross_reference, :additional_comments
            )
            """,
            entities,
        )
        conn.executemany(
            "INSERT INTO sam_exclusion_aliases (sam_number, alias_name, norm_name, is_primary) "
            "VALUES (?, ?, ?, ?)",
            aliases,
        )
        if _fts_available(conn):
            conn.execute("DELETE FROM sam_exclusion_aliases_fts")
            conn.execute(
                "INSERT INTO sam_exclusion_aliases_fts (sam_number, norm_name) "
                "SELECT sam_number, norm_name FROM sam_exclusion_aliases"
            )
        conn.execute(
            "INSERT OR REPLACE INTO exclusions_indexed_files "
            "(dataset_key, indexed_at, entity_count, alias_count, sha256, filename) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (SOURCE, now, len(entities), len(aliases), sha256 or None, filename or None),
        )
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    mark_bulk_indexed(conn, SOURCE, len(entities))
    return len(entities), len(aliases)


def _extract_v2_filename(body: str) -> str:
    try:
        doc = json.loads(body)
    except json.JSONDecodeError as exc:
        raise ValueError(f"non-JSON SAM.gov listfiles response: {exc}") from exc

    candidates: list[str] = []
    items: list = []
    if isinstance(doc, dict):
        emb = doc.get("_embedded")
        if isinstance(emb, dict) and isinstance(emb.get("customS3ObjectSummaryList"), list):
            items = emb["customS3ObjectSummaryList"]
        elif isinstance(doc.get("files"), list):
            items = doc["files"]
        else:
            raise ValueError(
                f"unexpected SAM.gov listfiles keys: {', '.join(sorted(map(str, doc))) or 'none'}"
            )
    elif isinstance(doc, list):
        items = doc
    else:
        raise ValueError(f"unexpected SAM.gov listfiles JSON type: {type(doc).__name__}")

    for item in items:
        if isinstance(item, str):
            candidates.append(Path(item).name)
        elif isinstance(item, dict):
            raw_key = item.get("fileName") or item.get("name") or item.get("key") or item.get("url") or ""
            if raw_key:
                candidates.append(Path(str(raw_key)).name)

    v2 = [c for c in candidates if "sam_exclusions_public_extract_v2" in c.lower() and c.lower().endswith((".zip", ".csv"))]
    chosen_pool = v2 or [c for c in candidates if c.lower().endswith((".zip", ".csv"))]
    if not chosen_pool:
        raise ValueError("SAM.gov listfiles response contained no Exclusions V2 archive")
    return sorted(chosen_pool)[-1]


def _discover_latest_filename(limiter: Limiter, query: str) -> tuple[str | None, Outcome | None]:
    ok, wait_s, reason = limiter.reserve(SOURCE, wait_spacing=True)
    if not ok:
        return None, RateLimited(
            query=query,
            coverage=Coverage(queried=[SOURCE], rate_limited=[SOURCE]),
            source=SOURCE,
            retry_after_s=int(wait_s) if wait_s else None,
            detail=reason,
        )
    body, err = fetch(LISTFILES_URL, source=SOURCE, query=query or "listfiles")
    limiter.note_outcome(SOURCE, err)
    if err is not None:
        return None, err
    try:
        return _extract_v2_filename(body or ""), None
    except ValueError as exc:
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
            mechanism=Blocker.SERVER_ERROR,
            url=LISTFILES_URL,
            detail=f"SAM.gov Exclusions listfiles payload invalid ({exc}) -- NOT an absence.",
        )


def ensure_indexed(
    conn: sqlite3.Connection,
    cache_dir: Path,
    limiter: Limiter,
    *,
    force_refresh: bool = False,
    max_age_s: float | None = None,
    query: str = "",
    progress_cb=None,
) -> tuple[bool, Outcome | None]:
    """Ensure local SAM.gov Exclusions SQLite index is warm and current.

    If a refresh of a stale index fails, `err` is a non-absence naming the
    stale snapshot; the old rows stay searchable for hits.
    """
    # `max_age_s=0` keeps its old meaning: always refresh.
    max_age = float(max_age_s) if max_age_s is not None else current_max_age_s()
    with bulk_lock(cache_dir):
        row = conn.execute(
            "SELECT indexed_at, entity_count FROM exclusions_indexed_files WHERE dataset_key = ?",
            (SOURCE,),
        ).fetchone()
        prev_rows = int(row[1] or 0) if row else 0
        prev_ts = float(row[0]) if row and prev_rows > 0 else 0.0
        if prev_rows > 0 and not force_refresh and not index_is_stale(prev_ts, max_age):
            return True, None

        def _fail(err):
            if prev_rows > 0 and index_is_stale(prev_ts, max_age):
                err = stale_index_outcome(query or SOURCE, SOURCE, "SAM.gov Exclusions extract",
                                          prev_ts, err, max_age_s=max_age)
            return False, err

        if not force_refresh:
            cooled = cooloff_outcome(conn, SOURCE, max_age, query=query or SOURCE, source=SOURCE,
                                     url=LISTFILES_URL, dataset="SAM.gov Exclusions extract")
            if cooled is not None:
                return _fail(cooled)

        override_url = (env_get("PROVISO_EXCLUSIONS_URL") or "").strip()
        if override_url:
            dl_url = override_url
            raw_fname = Path(urlsplit(dl_url).path).name
            fname = (
                "SAM_Exclusions_Public_Extract_V2.ZIP"
                if raw_fname in ("", ".", "..")
                else raw_fname
            )
        else:
            fname, disc_err = _discover_latest_filename(limiter, query or "exclusions:listfiles")
            if disc_err is not None:
                return _fail(disc_err)
            assert fname is not None
            dl_url = f"{DOWNLOAD_BASE}{quote(fname, safe='')}?privacy=Public"

        ok, wait_s, reason = limiter.reserve(SOURCE, wait_spacing=True)
        if not ok:
            return _fail(RateLimited(
                query=query or fname,
                coverage=Coverage(queried=[SOURCE], rate_limited=[SOURCE]),
                source=SOURCE,
                retry_after_s=int(wait_s) if wait_s else None,
                detail=reason,
            ))

        dest = cache_dir / "raw" / fname
        path, dl_err = download_bulk_file(
            dl_url,
            dest,
            source=SOURCE,
            query=query or fname,
            # The listfiles name is dated, but PROVISO_EXCLUSIONS_URL is not:
            # never re-index a stale snapshot from the file that went stale.
            force=force_refresh or prev_rows > 0 or not raw_file_is_fresh(dest, max_age),
            max_bytes=250 * 1024 * 1024,
            progress_cb=progress_cb,
        )
        limiter.note_outcome(SOURCE, dl_err)
        if dl_err is not None:
            return _fail(dl_err)
        assert path is not None

        try:
            raw_bytes = path.read_bytes()
            digest = hashlib.sha256(raw_bytes).hexdigest()
            entities, aliases = parse_exclusions_payload(raw_bytes, filename=path.name)
        except SchemaDrift as exc:
            if progress_cb:
                progress_cb(f"[{SOURCE}] {exc}")
            return _fail(refuse_snapshot(conn, limiter, SOURCE, SOURCE,
                                         schema_drift_outcome(query or fname, SOURCE, dl_url, exc),
                                         Path(path), discard=dest))
        except Exception as exc:
            return _fail(refuse_snapshot(conn, limiter, SOURCE, SOURCE, AccessBlocker(
                query=query or fname,
                coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
                mechanism=Blocker.SERVER_ERROR,
                url=dl_url,
                detail=f"SAM.gov Exclusions extract shape invalid ({exc}) -- NOT an absence.",
            ), Path(path), discard=dest))

        try:
            check_snapshot_regression("SAM.gov Exclusions extract", prev_rows, len(entities),
                                      accept_shrink=force_refresh)
        except SnapshotRegression as exc:
            if progress_cb:
                progress_cb(f"[{SOURCE}] {exc}")
            return _fail(refuse_snapshot(conn, limiter, SOURCE, SOURCE,
                                         snapshot_regression_outcome(query or fname, SOURCE, dl_url, exc),
                                         Path(path), discard=dest))

        if progress_cb:
            progress_cb(f"[{SOURCE}] indexing {len(entities)} exclusion record(s)...")
        index_exclusions_data(conn, entities, aliases, sha256=digest, filename=path.name)
        clear_refusal(conn, SOURCE)
        if progress_cb:
            progress_cb(f"[{SOURCE}] indexed {len(entities)} exclusion record(s)")
        return True, None


def _snapshot(conn: sqlite3.Connection) -> tuple[str, bool]:
    """`(snapshot_id, fresh)` of the local exclusions index, for cache keys (#48)."""
    row = conn.execute(
        "SELECT indexed_at, entity_count FROM exclusions_indexed_files WHERE dataset_key = ?",
        (SOURCE,),
    ).fetchone()
    if not row or not int(row[1] or 0):
        return "none", False
    return snapshot_id({SOURCE: f"{float(row[0]):.6f}"}), not index_is_stale(row[0], current_max_age_s())


def _bulk_freshness_note(conn: sqlite3.Connection) -> list[str]:
    notes = list(_BASE_CAVEATS)
    base_fresh, _ = bulk_freshness_caveat(conn, [SOURCE])
    row = conn.execute(
        "SELECT sha256, filename FROM exclusions_indexed_files WHERE dataset_key = ?",
        (SOURCE,),
    ).fetchone()
    if base_fresh:
        digest = (row[0] or "")[:12] if row else ""
        fname = row[1] if row and row[1] else ""
        extra = ", ".join(x for x in (f"file={fname}" if fname else "", f"sha256={digest}" if digest else "") if x)
        notes.insert(0, f"{base_fresh} [{extra}]" if extra else base_fresh)
    return notes


def _row_to_result(
    row: dict,
    *,
    query: str,
    store: Store,
    match_quality: str = "exact_match",
    similarity: float = 1.0,
    matched_alias: str | None = None,
) -> Result:
    sam_num = str(row.get("sam_number") or "").strip()
    classification = str(row.get("classification") or "Firm")
    name = str(row.get("primary_name") or sam_num)
    uei = row.get("uei") or None
    cage = row.get("cage") or None
    agency = row.get("excluding_agency") or None
    excl_type = row.get("exclusion_type") or None
    prog = row.get("exclusion_program") or None
    active_date = row.get("active_date") or None
    term_date = row.get("termination_date") or None
    is_act = bool(row.get("is_active", 1))
    city = row.get("city") or None
    state = row.get("state") or None
    country = row.get("country") or None
    loc = ", ".join(x for x in (city, state, country) if x)

    rid = f"{SOURCE}:{sam_num}"
    store.try_put_record(rid, SOURCE, query, row)

    entity_caveat: str | None = None
    if classification.lower() == "individual":
        entity_caveat = (
            "Individual exclusion record (SAM.gov omits SSN/TIN from public extracts); "
            "confirm middle name, city/state, excluding agency, and active dates before attributing."
        )
    elif match_quality != "exact_match":
        entity_caveat = (
            f"Fuzzy match (similarity={similarity:.2f} on alias {matched_alias!r}); "
            "verify exact entity name, UEI/CAGE, and jurisdiction before attributing."
        )

    meta: dict[str, object] = {
        "record_id": rid,
        "sam_number": sam_num,
        "classification": classification,
        "name": name,
        "uei": uei,
        "cage": cage,
        "duns": row.get("duns") or None,
        "excluding_agency": agency,
        "exclusion_program": prog,
        "exclusion_type": excl_type,
        "ct_code": row.get("ct_code") or None,
        "active_date": active_date,
        "termination_date": term_date,
        "is_active": is_act,
        "city": city,
        "state": state,
        "country": country,
        "match_quality": match_quality,
        "similarity": round(float(similarity), 3),
    }
    if entity_caveat:
        meta["entity_caveat"] = entity_caveat

    snip_bits = [b for b in (
        classification,
        f"UEI {uei}" if uei else "",
        f"CAGE {cage}" if cage else "",
        f"agency {agency}" if agency else "",
        excl_type or prog or "",
        f"active {active_date}" if active_date else "",
        f"term {term_date}" if term_date else "",
        loc,
        "ACTIVE" if is_act else "INACTIVE",
    ) if b]

    return Result(
        url=f"https://sam.gov/exclusions-new?samNumber={quote(sam_num, safe='')}",
        title=f"{name} ({sam_num})",
        snippet=" | ".join(snip_bits),
        source=SOURCE,
        engines=[SOURCE],
        index_origin=["own-index"],
        score=float(similarity),
        meta=meta,
    )


def _search_live_v4(
    query: str,
    *,
    uei: str | None,
    cage: str | None,
    agency: str | None,
    classification: str | None,
    include_inactive: bool,
    exact_only: bool = False,
    limit: int,
    store: Store,
    limiter: Limiter | None,
    use_cache: bool,
) -> Outcome:
    api_key = (env_get("SAM_API_KEY") or "").strip()
    if not api_key:
        return AccessBlocker(
            query=query or uei or cage or "",
            coverage=Coverage(queried=[SOURCE], errored={SOURCE: "auth-required"}),
            mechanism=Blocker.AUTH_WALL,
            url=V4_API,
            detail=(
                "SAM_API_KEY is required for live v4 Exclusions API (--live-api). "
                "Omit --live-api to query the keyless local bulk extract, or set SAM_API_KEY."
            ),
        )

    params: list[tuple[str, str]] = []
    if uei:
        params.append(("ueiSAM", uei))
    if cage:
        params.append(("cageCode", cage))
    if agency:
        params.append(("excludingAgencyCode", agency.strip().upper()))
    if classification:
        params.append(("classification", classification))
    if query.strip():
        params.append(("exclusionName", query.strip()))
    params.append(("includeInactive", "true" if include_inactive else "false"))
    params.append(("page", "0"))
    params.append(("size", str(max(1, min(int(limit or 25), 100)))))

    # CRITICAL SECRET HYGIENE: SAM_API_KEY travels strictly in `headers`, NEVER in `url`.
    url = f"{V4_API}?{urlencode(params)}"
    q_label = query.strip() or (f"uei:{uei}" if uei else (f"cage:{cage}" if cage else (agency or classification or "")))

    def _parse_v4(body: str) -> list[Result]:
        try:
            doc = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ValueError(f"non-JSON SAM.gov v4 Exclusions response: {exc}") from exc
        if not isinstance(doc, dict):
            raise ValueError(f"expected JSON object from SAM.gov v4 API, got {type(doc).__name__}")
        rows = doc.get("excludedEntity")
        total = doc.get("totalRecords")
        if not isinstance(rows, list) or isinstance(total, bool) or not isinstance(total, int):
            raise ValueError(
                "expected `excludedEntity` list and integer `totalRecords` in SAM.gov v4 response "
                f"(keys: {', '.join(sorted(map(str, doc))) or 'none'})"
            )
        if not rows:
            if total > 0:
                raise Unanswerable(
                    f"SAM.gov v4 Exclusions reports totalRecords={total} but returned 0 rows — NOT an absence."
                )
            return RecognizedEmpty("excludedEntity: [], totalRecords: 0")

        exact_norm_q = normalize_name(query) if (exact_only and query.strip() and not (uei or cage)) else ""
        q_sorted_live = token_sort_key(exact_norm_q) if exact_norm_q else ""

        out: list[Result] = []
        for item in rows:
            if not isinstance(item, dict):
                continue
            ident = item.get("exclusionIdentification") if isinstance(item.get("exclusionIdentification"), dict) else {}
            details = item.get("exclusionDetails") if isinstance(item.get("exclusionDetails"), dict) else {}
            actions = item.get("exclusionActions") if isinstance(item.get("exclusionActions"), dict) else {}
            primary_addr = (item.get("exclusionPrimaryAddress") if isinstance(item.get("exclusionPrimaryAddress"), dict) else {})
            list_act = actions.get("listOfActions") if isinstance(actions.get("listOfActions"), list) else []
            act0 = list_act[0] if list_act and isinstance(list_act[0], dict) else {}

            sam_num = str(ident.get("samNumber") or item.get("samNumber") or "").strip()
            p_name = str(ident.get("name") or " ".join(
                p for p in (ident.get("firstName"), ident.get("middleName"), ident.get("lastName")) if p
            ) or sam_num).strip()
            p_norm = normalize_name(p_name)
            if exact_norm_q and p_norm != exact_norm_q and token_sort_key(p_norm) != q_sorted_live:
                continue
            cls_name = str(details.get("classificationType") or item.get("classification") or "Firm")
            act_dt = _normalize_date(str(act0.get("activateDate") or ""))
            term_dt = _normalize_date(str(act0.get("terminationDate") or ""))
            row_dict = {
                "sam_number": sam_num or f"V4-{len(out)+1}",
                "classification": cls_name,
                "primary_name": p_name,
                "norm_name": p_norm,
                "uei": str(ident.get("ueiSAM") or "").upper() or None,
                "cage": str(ident.get("cageCode") or "").upper() or None,
                "duns": str(ident.get("duns") or "") or None,
                "excluding_agency": str(details.get("excludingAgencyCode") or "") or None,
                "exclusion_program": str(details.get("exclusionProgram") or "") or None,
                "exclusion_type": str(details.get("exclusionType") or "") or None,
                "ct_code": None,
                "active_date": act_dt or None,
                "termination_date": term_dt or None,
                "is_active": 1 if (not term_dt or term_dt == "Indefinite") else _is_active_row("", term_dt),
                "city": primary_addr.get("city"),
                "state": primary_addr.get("stateOrProvinceCode"),
                "country": primary_addr.get("countryCode"),
                "zip_code": primary_addr.get("zipCode"),
                "cross_reference": None,
                "additional_comments": None,
                "total_matches": total,
            }
            res = _row_to_result(row_dict, query=q_label, store=store)
            res.meta["total_matches"] = total
            if exact_norm_q:
                res.meta["match_quality"] = "exact_match"
                res.meta["similarity"] = 1.0
            out.append(res)
        if exact_norm_q and not out:
            if total > len(rows):
                raise Unanswerable(
                    f"SAM.gov v4 Exclusions returned {len(rows)} of {total} candidate rows; "
                    "cannot certify exact_only absence over a truncated page."
                )
            return RecognizedEmpty(
                f"excludedEntity exact_only filter matched 0 of {total} v4 candidate record(s)"
            )
        return out

    return run_source(
        q_label,
        source=SOURCE,
        url=url,
        searched=f"SAM.gov v4 Exclusions API ({q_label})",
        parse=_parse_v4,
        store=store,
        limiter=limiter,
        use_cache=use_cache,
        headers={"X-Api-Key": api_key, "Accept": "application/json"},
        exact_match_supported=bool(uei or cage or (exact_only and query.strip())),
        corpus=_CORPUS,
        not_searched=list(_NOT_SEARCHED),
        caveats=list(_BASE_CAVEATS),
        cache_params={
            "mode": "v4",
            "uei": uei or "",
            "cage": cage or "",
            "agency": (agency or "").upper(),
            "classification": classification or "",
            "include_inactive": include_inactive,
            "exact_only": exact_only,
            "limit": limit,
        },
    )


def search(
    query: str = "",
    *,
    uei: str | None = None,
    cage: str | None = None,
    agency: str | None = None,
    classification: str | None = None,
    include_inactive: bool = False,
    exact_only: bool = False,
    live_api: bool = False,
    refresh: bool = False,
    limit: int = 25,
    store: Store | None = None,
    limiter: Limiter | None = None,
    cache_dir: Path | None = None,
    use_cache: bool = True,
) -> Outcome:
    """Search federal contractor & individual exclusions in SAM.gov (#21)."""
    clean_uei: str | None = None
    if uei is not None and str(uei).strip():
        cand = str(uei).strip().upper()
        if not is_valid_uei(cand):
            return _bad_input(
                cand,
                f"{cand!r} is not a valid 12-character SAM UEI (expected 12 alphanumeric chars "
                "containing at least one letter and one digit; legacy 9-digit DUNS must be "
                "searched by entity name instead).",
            )
        clean_uei = cand

    clean_cage: str | None = None
    if cage is not None and str(cage).strip():
        cand_cage = str(cage).strip().upper()
        if not _CAGE_STRICT_RE.fullmatch(cand_cage):
            return _bad_input(
                cand_cage,
                f"{cand_cage!r} is not a valid 5-character CAGE/NCAGE code.",
            )
        clean_cage = cand_cage

    clean_cls: str | None = None
    if classification is not None and str(classification).strip():
        cls_key = str(classification).strip().lower()
        if cls_key not in _CLASSIFICATION_MAP:
            return _bad_input(
                str(classification),
                f"Unknown exclusions classification {classification!r}; "
                "valid: firm, individual, vessel, special.",
            )
        clean_cls = _CLASSIFICATION_MAP[cls_key]

    raw_q = (query or "").strip()
    if not any([raw_q, clean_uei, clean_cage, agency, clean_cls]):
        return _bad_input(
            query,
            "exclusions requires a query or at least one filter (--uei, --cage, --agency, --classification).",
            code="empty-query",
        )

    cap = max(1, int(limit or 25))
    clean_agency = agency.strip().upper() if (agency and agency.strip()) else None

    with open_store(store) as active_store:
        active_limiter = limiter or Limiter(active_store)
        if live_api:
            return _search_live_v4(
                raw_q,
                uei=clean_uei,
                cage=clean_cage,
                agency=clean_agency,
                classification=clean_cls,
                include_inactive=include_inactive,
                exact_only=exact_only,
                limit=cap,
                store=active_store,
                limiter=active_limiter,
                use_cache=use_cache,
            )

        if (
            not refresh
            and cache_dir is None
            and not inspect_bulk_status(SOURCE)["bulk_ready"]
            and (env_get("SAM_API_KEY") or "").strip()
        ):
            return _search_live_v4(
                raw_q,
                uei=clean_uei,
                cage=clean_cage,
                agency=clean_agency,
                classification=clean_cls,
                include_inactive=include_inactive,
                exact_only=exact_only,
                limit=cap,
                store=active_store,
                limiter=active_limiter,
                use_cache=use_cache,
            )

        q_label = raw_q or (
            f"uei:{clean_uei}" if clean_uei else (
                f"cage:{clean_cage}" if clean_cage else (clean_agency or clean_cls or "")
            )
        )
        c_params = {
            "mode": "bulk",
            "uei": clean_uei or "",
            "cage": clean_cage or "",
            "agency": clean_agency or "",
            "classification": clean_cls or "",
            "include_inactive": include_inactive,
            "exact": exact_only,
            "limit": cap,
        }
        searched = f"SAM.gov Exclusions local bulk SQLite index ({q_label})"
        root = resolve_bulk_dir(SOURCE, cache_dir)
        conn = open_index_db(root, SCHEMA)
        degraded = None
        try:
            snap, fresh = _snapshot(conn)
            if not refresh and fresh:
                cached = check_bulk_cache(
                    q_label,
                    source=SOURCE,
                    searched=searched,
                    store=active_store,
                    use_cache=use_cache,
                    cache_params={**c_params, "snapshot": snap},
                )
                if cached is not None:
                    return cached

            ok, err = ensure_indexed(
                conn,
                root,
                active_limiter,
                force_refresh=refresh,
                query=q_label,
            )
            if not ok:
                assert err is not None
                if _snapshot(conn)[0] == "none":
                    return err
                degraded = err
            c_params["snapshot"] = _snapshot(conn)[0]

            conn.row_factory = sqlite3.Row
            where: list[str] = []
            args: list[object] = []
            if not include_inactive:
                where.append("e.is_active = 1")
            if clean_uei:
                where.append("e.uei = ?")
                args.append(clean_uei)
            if clean_cage:
                where.append("e.cage = ?")
                args.append(clean_cage)
            if clean_agency:
                where.append("UPPER(e.excluding_agency) = ?")
                args.append(clean_agency)
            if clean_cls:
                where.append("LOWER(e.classification) = ?")
                args.append(clean_cls.lower())

            where_sql = (" WHERE " + " AND ".join(where)) if where else ""
            scored_rows: list[tuple[dict, str, float, str | None]] = []

            if raw_q:
                q_norm = normalize_name(raw_q)
                if not q_norm:
                    return _bad_input(
                        raw_q,
                        "Query contains no alphanumeric characters after normalization. NOT an absence.",
                        code="empty-query",
                    )
                q_sorted = token_sort_key(q_norm)
                has_fts = _fts_available(conn)

                def _full_scan_exclusions() -> list[sqlite3.Row]:
                    scan_sql = (
                        f"SELECT a.sam_number, a.alias_name, a.norm_name "
                        f"FROM sam_exclusion_aliases a "
                        f"JOIN sam_exclusions e ON e.sam_number = a.sam_number "
                        f"{where_sql}"
                    )
                    if exact_only:
                        scan_sql += (" AND " if where_sql else " WHERE ") + "length(a.norm_name) = ?"
                        return conn.execute(scan_sql, [*args, len(q_norm)]).fetchall()
                    return conn.execute(scan_sql, args).fetchall()

                def _score_exclusion_aliases(rows_to_score: list[sqlite3.Row]) -> dict[str, tuple[str, float, str]]:
                    scored: dict[str, tuple[str, float, str]] = {}
                    for ar in rows_to_score:
                        sam_n = str(ar["sam_number"])
                        al_raw = str(ar["alias_name"])
                        al_norm = str(ar["norm_name"])
                        if al_norm == q_norm or token_sort_key(al_norm) == q_sorted:
                            qual, sc = "exact_match", 1.0
                        elif exact_only:
                            continue
                        else:
                            sc = similarity_score(q_norm, al_norm)
                            if sc < 0.85:
                                continue
                            qual = "possible_match"
                        prev = scored.get(sam_n)
                        if prev is None or sc > prev[1] or (sc == prev[1] and qual == "exact_match"):
                            scored[sam_n] = (qual, sc, al_raw)
                    return scored

                cand_aliases: list[sqlite3.Row] = []
                used_fts = False
                tokens_all = [t for t in q_norm.split() if t]
                fts_eligible = (
                    has_fts
                    and (
                        (exact_only and len(q_norm) >= 3 and all(len(t) >= 3 for t in tokens_all))
                        or (not exact_only and len(q_norm) >= 8)
                    )
                )
                match_expr = _fts_trigram_query(q_norm) if fts_eligible else None
                if match_expr:
                    try:
                        has_base = conn.execute("SELECT 1 FROM sam_exclusion_aliases LIMIT 1").fetchone()
                        has_fts_rows = conn.execute("SELECT 1 FROM sam_exclusion_aliases_fts LIMIT 1").fetchone()
                        if has_base and has_fts_rows:
                            cand_aliases = conn.execute(
                                f"""
                                SELECT DISTINCT a.sam_number, a.alias_name, a.norm_name
                                FROM sam_exclusion_aliases_fts f
                                JOIN sam_exclusion_aliases a ON a.sam_number = f.sam_number
                                JOIN sam_exclusions e ON e.sam_number = a.sam_number
                                {where_sql + (" AND " if where_sql else " WHERE ")}
                                sam_exclusion_aliases_fts MATCH ?
                                """,
                                [*args, match_expr],
                            ).fetchall()
                            used_fts = True
                    except sqlite3.Error:
                        cand_aliases = []
                        used_fts = False

                if not used_fts:
                    cand_aliases = _full_scan_exclusions()

                best_by_sam = _score_exclusion_aliases(cand_aliases)
                # Mirror sanctions.py: if OR'd trigram pre-filtering yielded 0 scored matches,
                # fall back to a full scan so fuzzy/typo variants never become false negatives.
                if used_fts and not best_by_sam:
                    best_by_sam = _score_exclusion_aliases(_full_scan_exclusions())

                if best_by_sam:
                    ph = ",".join("?" * len(best_by_sam))
                    ent_rows = conn.execute(
                        f"SELECT * FROM sam_exclusions WHERE sam_number IN ({ph})",
                        list(best_by_sam.keys()),
                    ).fetchall()
                    for er in ent_rows:
                        d = dict(er)
                        qual, sc, al_raw = best_by_sam[d["sam_number"]]
                        scored_rows.append((d, qual, sc, al_raw))
            else:
                ent_rows = conn.execute(
                    f"SELECT * FROM sam_exclusions e{where_sql}",
                    args,
                ).fetchall()
                for er in ent_rows:
                    scored_rows.append((dict(er), "exact_match", 1.0, None))

            scored_rows.sort(
                key=lambda item: (
                    0 if item[1] == "exact_match" else 1,
                    -item[2],
                    0 if item[0].get("is_active") else 1,
                    str(item[0].get("primary_name") or ""),
                )
            )
            total_matches = len(scored_rows)
            results: list[Result] = []
            for d, qual, sc, al_raw in scored_rows[:cap]:
                res = _row_to_result(
                    d,
                    query=q_label,
                    store=active_store,
                    match_quality=qual,
                    similarity=sc,
                    matched_alias=al_raw,
                )
                res.meta["total_matches"] = total_matches
                results.append(res)

            caveats = _bulk_freshness_note(conn)
            return finalize_bulk_query(
                q_label,
                source=SOURCE,
                endpoint="local://exclusions_bulk/index.db",
                searched=searched,
                results=results,
                probe_params={k: v for k, v in c_params.items()
                              if k != "snapshot" and v not in ("", False, None)},
                corpus=_CORPUS,
                not_searched=_NOT_SEARCHED,
                caveats=caveats,
                store=active_store,
                use_cache=use_cache and not refresh,
                exact_match_supported=True,
                cache_params=c_params,
                degraded=degraded,
            )
        finally:
            conn.close()


def by_uei(
    uei: str,
    *,
    include_inactive: bool = False,
    live_api: bool = False,
    store: Store | None = None,
    limiter: Limiter | None = None,
    cache_dir: Path | None = None,
    use_cache: bool = True,
) -> Outcome:
    """Look up federal exclusions for an exact 12-character SAM UEI (#21)."""
    return search(
        "",
        uei=uei,
        include_inactive=include_inactive,
        live_api=live_api,
        store=store,
        limiter=limiter,
        cache_dir=cache_dir,
        use_cache=use_cache,
    )
