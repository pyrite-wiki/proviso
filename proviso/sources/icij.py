"""ICIJ Offshore Leaks bulk SQLite client (`proviso icij`, Issue #5).

Indexes ICIJ's official Offshore Leaks Database CSV/ZIP release
(`full-oldb.LATEST.zip`: entities, officers, intermediaries, and
relationships across the Panama Papers, Paradise Papers, Pandora Papers,
Bahamas Leaks, and Offshore Leaks) into a local SQLite database via
`core/bulk.py`.

Every matching entity/officer automatically resolves its 1-hop relationships
(shareholders, directors, intermediaries, registered jurisdictions).
"""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path
import re
import sqlite3
import zipfile

from ..core.bulk import (
    SchemaDrift,
    SnapshotRegression,
    bulk_freshness_caveat,
    bulk_lock,
    bulk_max_age_s,
    bulk_meta_snapshot,
    bulk_root,
    check_bulk_cache,
    check_snapshot_regression,
    clear_refusal,
    cooloff_outcome,
    download_bulk_file,
    finalize_bulk_query,
    index_is_stale,
    mark_bulk_indexed,
    open_index_db,
    raw_file_is_fresh,
    refuse_snapshot,
    require_columns,
    require_populated,
    schema_drift_outcome,
    snapshot_id,
    snapshot_regression_outcome,
    stale_index_outcome,
)
from ..core.http import fetch
from ..core.limits import Limiter
from ..core.registry import spec_bounds
from ..core.results import AccessBlocker, Blocker, Coverage, RateLimited, Result
from ..core.store import Store, open_store
from ..core.ziplimits import (DEFAULT_MEMBER_CAP, DEFAULT_TOTAL_CAP, ZipBudget, open_member,
                              read_member)

#: Caps for the streamed bulk index (#58), set far above the real Offshore
#: Leaks release (whose download is itself capped at 500 MB compressed) so a
#: zip bomb is refused before it fills the disk through SQLite. Hitting one is
#: an AccessBlocker, never an absence; raise it if a genuine release ever does.
BULK_MEMBER_CAP = 2 * 1024 * 1024 * 1024
BULK_TOTAL_CAP = 4 * 1024 * 1024 * 1024

_DEFAULT_HTTP_FETCH = fetch

SOURCE = "icij"
ICIJ_BULK_URL = "https://offshoreleaks-data.icij.org/offshoreleaks/csv/full-oldb.LATEST.zip"

#: The Offshore Leaks database is a static release: ICIJ re-publishes
#: `full-oldb.LATEST.zip` only when it adds a new leak, months or years apart.
#: A 90-day ceiling still picks up a new tranche within a quarter without
#: re-downloading ~500 MB weekly (#48). Override with PROVISO_ICIJ_MAX_AGE_S.
MAX_AGE_S = 90 * 86400


def current_max_age_s() -> float:
    return bulk_max_age_s(SOURCE, MAX_AGE_S)

CORPUS, NOT_SEARCHED, STANDING_CAVEATS = spec_bounds(
    SOURCE,
    corpus="ICIJ Offshore Leaks Database (Panama Papers, Paradise Papers, Pandora Papers, Offshore Leaks, Bahamas Leaks).",
    not_searched=(
        "Offshore entities in non-leaked corporate registries (BVI, Cayman, Delaware, Wyoming)",
        "Post-leak beneficial ownership changes not reflected in the leaked document tranche",
    ),
    caveats=(
        "Name matching across transliterated offshore filings can miss initials or nominee-director structures; inclusion in ICIJ Offshore Leaks does not itself establish illegality.",
    ),
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS icij_nodes (
    node_id TEXT PRIMARY KEY,
    node_type TEXT NOT NULL,
    name TEXT NOT NULL,
    name_norm TEXT NOT NULL,
    jurisdiction TEXT,
    country_codes TEXT,
    source_dataset TEXT,
    incorporation_date TEXT,
    status TEXT
);
CREATE TABLE IF NOT EXISTS icij_relationships (
    start_id TEXT NOT NULL,
    rel_type TEXT NOT NULL,
    end_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_icij_norm ON icij_nodes(name_norm);
CREATE INDEX IF NOT EXISTS idx_icij_rel_start ON icij_relationships(start_id);
CREATE INDEX IF NOT EXISTS idx_icij_rel_end ON icij_relationships(end_id);
"""


def _norm_name(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (s or "").lower()).strip()


#: Columns the ICIJ search and its 1-hop expansion read. Every `nodes-*.csv`
#: in the release must carry the node columns and `relationships.csv` the
#: edge columns; a renamed header is schema drift, not an empty file (#44).
REQUIRED_NODE_COLUMNS: dict[str, tuple[str, ...]] = {"node_id": ("node_id",), "name": ("name",)}
REQUIRED_REL_COLUMNS: dict[str, tuple[str, ...]] = {
    "node_id_start": ("node_id_start", "START_ID"),
    "node_id_end": ("node_id_end", "END_ID"),
}


def _check_icij_file(cname: str, fields: set[str]) -> None:
    """Refuse a release whose node or relationship file lost its key columns."""
    base = Path(cname).name.lower()
    if "relationship" in base:
        require_columns(f"ICIJ {Path(cname).name}", fields, REQUIRED_REL_COLUMNS)
    elif base.startswith("nodes"):
        require_columns(f"ICIJ {Path(cname).name}", fields, REQUIRED_NODE_COLUMNS)


def _counts_toward_names(cname: str) -> bool:
    # Address nodes routinely have an empty `name`; they would skew the check.
    return "address" not in Path(cname).name.lower()


def _infer_node_type(filename: str, row: dict) -> str:
    low = (filename or "").lower()
    if "officer" in low:
        return "officer"
    if "intermediar" in low:
        return "intermediary"
    if "address" in low:
        return "address"
    return str(row.get("node_type") or row.get("type") or "entity").lower()


def parse_icij_payload(raw: str | bytes) -> tuple[list[dict], list[dict]]:
    """Parse ICIJ Offshore Leaks bulk ZIP, CSV, or JSON payload."""
    nodes: list[dict] = []
    rels: list[dict] = []

    if isinstance(raw, bytes) and raw[:4] == b"PK\x03\x04":
        z_total = z_named = 0
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            csv_names = [n for n in zf.namelist() if n.lower().endswith(".csv")]
            if not csv_names:
                raise ValueError("ICIJ zip archive contained no CSV files")
            budget = ZipBudget(DEFAULT_TOTAL_CAP, label="ICIJ ZIP")
            for cname in csv_names:
                text = read_member(zf, cname, member_cap=DEFAULT_MEMBER_CAP, budget=budget,
                                   label="ICIJ ZIP").decode("utf-8-sig", errors="replace")
                if "\x00" in text:
                    raise ValueError(f"ICIJ CSV entry {cname!r} contains NUL bytes")
                try:
                    reader = csv.DictReader(io.StringIO(text))
                    fields = set(reader.fieldnames or [])
                    _check_icij_file(cname, fields)
                    if "node_id" in fields and "name" in fields:
                        for row in reader:
                            nid = str(row.get("node_id") or "").strip()
                            nm = str(row.get("name") or "").strip()
                            if _counts_toward_names(cname):
                                z_total += 1
                                z_named += bool(nid and nm)
                            if nid and nm:
                                nodes.append({
                                    "node_id": nid,
                                    "node_type": _infer_node_type(cname, row),
                                    "name": nm,
                                    "name_norm": _norm_name(nm),
                                    "jurisdiction": str(row.get("jurisdiction_description") or row.get("jurisdiction") or ""),
                                    "country_codes": str(row.get("country_codes") or row.get("countries") or ""),
                                    "source_dataset": str(row.get("sourceID") or ""),
                                    "incorporation_date": str(row.get("incorporation_date") or ""),
                                    "status": str(row.get("status") or ""),
                                })
                    elif {"node_id_start", "node_id_end"} <= fields or {"START_ID", "END_ID"} <= fields:
                        for row in reader:
                            s_id = str(row.get("node_id_start") or row.get("START_ID") or "").strip()
                            e_id = str(row.get("node_id_end") or row.get("END_ID") or "").strip()
                            r_tp = str(row.get("rel_type") or row.get("TYPE") or "related_to").strip()
                            if s_id and e_id:
                                rels.append({"start_id": s_id, "rel_type": r_tp, "end_id": e_id})
                except csv.Error as e:
                    raise ValueError(f"invalid ICIJ CSV payload: {e}") from e
        if not nodes and not rels:
            raise ValueError("ICIJ zip contained no recognizable node or relationship headers")
        require_populated("ICIJ Offshore Leaks nodes", z_total, {"node_id + name": z_named})
        return nodes, rels

    text = raw.decode("utf-8-sig", errors="replace") if isinstance(raw, bytes) else (raw or "")
    text = text.strip()
    if not text:
        raise ValueError("empty ICIJ payload")

    if text.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"invalid ICIJ JSON: {e}") from e
        if not isinstance(data, dict) or not isinstance(data.get("nodes"), list):
            raise ValueError("ICIJ JSON missing `nodes` list")
        raw_nodes = data["nodes"]
        if not raw_nodes and not isinstance(data.get("relationships"), list):
            raise ValueError("ICIJ JSON `nodes: []` missing `relationships` envelope")
        for row in raw_nodes:
            if not isinstance(row, dict) or "node_id" not in row or "name" not in row:
                raise SchemaDrift("ICIJ JSON nodes", [k for k in REQUIRED_NODE_COLUMNS
                                                      if not isinstance(row, dict) or k not in row])
            nid = str(row.get("node_id") or "").strip()
            nm = str(row.get("name") or "").strip()
            if nid and nm:
                nodes.append({
                    "node_id": nid,
                    "node_type": str(row.get("node_type") or "entity").lower(),
                    "name": nm,
                    "name_norm": _norm_name(nm),
                    "jurisdiction": str(row.get("jurisdiction") or ""),
                    "country_codes": str(row.get("country_codes") or ""),
                    "source_dataset": str(row.get("source_dataset") or row.get("sourceID") or ""),
                    "incorporation_date": str(row.get("incorporation_date") or ""),
                    "status": str(row.get("status") or ""),
                })
        for row in (data.get("relationships") or []):
            if isinstance(row, dict) and row.get("start_id") and row.get("end_id"):
                rels.append({
                    "start_id": str(row["start_id"]),
                    "rel_type": str(row.get("rel_type") or "related_to"),
                    "end_id": str(row["end_id"]),
                })
        return nodes, rels

    if "\x00" in text:
        raise ValueError("ICIJ CSV payload contains NUL bytes")
    try:
        reader = csv.DictReader(io.StringIO(text))
        fields = set(reader.fieldnames or [])
        require_columns("ICIJ CSV", fields, REQUIRED_NODE_COLUMNS)
        c_total = c_named = 0
        for row in reader:
            nid = str(row.get("node_id") or "").strip()
            nm = str(row.get("name") or "").strip()
            c_total += 1
            c_named += bool(nid and nm)
            if nid and nm:
                nodes.append({
                    "node_id": nid,
                    "node_type": _infer_node_type("", row),
                    "name": nm,
                    "name_norm": _norm_name(nm),
                    "jurisdiction": str(row.get("jurisdiction_description") or row.get("jurisdiction") or ""),
                    "country_codes": str(row.get("country_codes") or row.get("countries") or ""),
                    "source_dataset": str(row.get("sourceID") or ""),
                    "incorporation_date": str(row.get("incorporation_date") or ""),
                    "status": str(row.get("status") or ""),
                })
    except csv.Error as e:
        raise ValueError(f"invalid ICIJ CSV payload: {e}") from e
    require_populated("ICIJ Offshore Leaks nodes", c_total, {"node_id + name": c_named})
    return nodes, rels


def conn_for(cache_dir: Path | None = None) -> sqlite3.Connection:
    return open_index_db(cache_dir or bulk_root(SOURCE, "PROVISO_ICIJ_DIR"), SCHEMA)


def index_icij_zip_file(conn: sqlite3.Connection, zip_path: Path, *,
                        prev_rows: int = 0, accept_shrink: bool = True) -> int:
    """Stream-index an ICIJ Offshore Leaks ZIP directly into SQLite in 10k-row batches.

    With `accept_shrink=False`, a node count more than `SNAPSHOT_SHRINK_LIMIT`
    below `prev_rows` raises `SnapshotRegression` before commit, so the
    previous index survives intact.
    """
    node_count = 0
    saw_recognized = False
    batch_size = 10000
    name_total = name_ok = 0
    with zipfile.ZipFile(zip_path) as zf:
        csv_names = [n for n in zf.namelist() if n.lower().endswith(".csv")]
        if not csv_names:
            raise ValueError("ICIJ zip archive contained no CSV files")
        with conn:
            conn.execute("DELETE FROM icij_nodes")
            conn.execute("DELETE FROM icij_relationships")
            budget = ZipBudget(BULK_TOTAL_CAP, label="ICIJ bulk ZIP")
            for cname in csv_names:
                with open_member(zf, cname, member_cap=BULK_MEMBER_CAP, budget=budget,
                                 label="ICIJ bulk ZIP") as raw_fh:
                    text_fh = io.TextIOWrapper(raw_fh, encoding="utf-8-sig", errors="replace", newline="")
                    try:
                        reader = csv.DictReader(text_fh)
                        fields = set(reader.fieldnames or [])
                        _check_icij_file(cname, fields)
                        if "node_id" in fields and "name" in fields:
                            saw_recognized = True
                            nbuf: list[tuple] = []
                            counts = _counts_toward_names(cname)
                            for row in reader:
                                nid = str(row.get("node_id") or "").strip()
                                nm = str(row.get("name") or "").strip()
                                if "\x00" in nid or "\x00" in nm:
                                    raise ValueError(f"ICIJ CSV entry {cname!r} contains NUL bytes")
                                if counts:
                                    name_total += 1
                                    name_ok += bool(nid and nm)
                                if nid and nm:
                                    nbuf.append((
                                        nid,
                                        _infer_node_type(cname, row),
                                        nm,
                                        _norm_name(nm),
                                        str(row.get("jurisdiction_description") or row.get("jurisdiction") or ""),
                                        str(row.get("country_codes") or row.get("countries") or ""),
                                        str(row.get("sourceID") or ""),
                                        str(row.get("incorporation_date") or ""),
                                        str(row.get("status") or ""),
                                    ))
                                    node_count += 1
                                    if len(nbuf) >= batch_size:
                                        conn.executemany(
                                            "INSERT OR REPLACE INTO icij_nodes "
                                            "(node_id, node_type, name, name_norm, jurisdiction, country_codes, "
                                            " source_dataset, incorporation_date, status) "
                                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                            nbuf,
                                        )
                                        nbuf.clear()
                            if nbuf:
                                conn.executemany(
                                    "INSERT OR REPLACE INTO icij_nodes "
                                    "(node_id, node_type, name, name_norm, jurisdiction, country_codes, "
                                    " source_dataset, incorporation_date, status) "
                                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                    nbuf,
                                )
                        elif {"node_id_start", "node_id_end"} <= fields or {"START_ID", "END_ID"} <= fields:
                            saw_recognized = True
                            rbuf: list[tuple] = []
                            for row in reader:
                                s_id = str(row.get("node_id_start") or row.get("START_ID") or "").strip()
                                e_id = str(row.get("node_id_end") or row.get("END_ID") or "").strip()
                                r_tp = str(row.get("rel_type") or row.get("TYPE") or "related_to").strip()
                                if "\x00" in s_id or "\x00" in e_id:
                                    raise ValueError(f"ICIJ CSV entry {cname!r} contains NUL bytes")
                                if s_id and e_id:
                                    rbuf.append((s_id, r_tp, e_id))
                                    if len(rbuf) >= batch_size:
                                        conn.executemany(
                                            "INSERT INTO icij_relationships (start_id, rel_type, end_id) VALUES (?, ?, ?)",
                                            rbuf,
                                        )
                                        rbuf.clear()
                            if rbuf:
                                conn.executemany(
                                    "INSERT INTO icij_relationships (start_id, rel_type, end_id) VALUES (?, ?, ?)",
                                    rbuf,
                                )
                    except csv.Error as e:
                        raise ValueError(f"invalid ICIJ CSV payload: {e}") from e
            if not saw_recognized:
                raise ValueError("ICIJ zip contained no recognizable node or relationship headers")
            require_populated("ICIJ Offshore Leaks nodes", name_total, {"node_id + name": name_ok})
            check_snapshot_regression("ICIJ Offshore Leaks nodes", prev_rows, node_count,
                                      accept_shrink=accept_shrink)
    mark_bulk_indexed(conn, SOURCE, node_count)
    return node_count


def index_icij_data(conn: sqlite3.Connection, nodes: list[dict], rels: list[dict]) -> int:
    with conn:
        conn.execute("DELETE FROM icij_nodes")
        conn.execute("DELETE FROM icij_relationships")
        conn.executemany(
            "INSERT OR REPLACE INTO icij_nodes "
            "(node_id, node_type, name, name_norm, jurisdiction, country_codes, "
            " source_dataset, incorporation_date, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (n["node_id"], n["node_type"], n["name"], n["name_norm"],
                 n["jurisdiction"], n["country_codes"], n["source_dataset"],
                 n["incorporation_date"], n["status"])
                for n in nodes
            ],
        )
        conn.executemany(
            "INSERT INTO icij_relationships (start_id, rel_type, end_id) VALUES (?, ?, ?)",
            [(r["start_id"], r["rel_type"], r["end_id"]) for r in rels],
        )
    mark_bulk_indexed(conn, SOURCE, len(nodes))
    return len(nodes)


def ensure_indexed(conn: sqlite3.Connection, cache_dir: Path, limiter: Limiter, *,
                   force_refresh: bool = False, query: str = "icij",
                   progress_cb=None, transport=None):
    """Ensure local ICIJ Offshore Leaks SQLite tables are populated and fresh. Returns `(ok, err)`.

    Past `MAX_AGE_S` the release is re-fetched; if that fails, `err` is a
    non-absence naming the stale snapshot and the old rows stay searchable.
    """
    max_age = current_max_age_s()

    def _state() -> tuple[int, float]:
        count_row = conn.execute("SELECT COUNT(*) FROM icij_nodes").fetchone()
        meta = bulk_meta_snapshot(conn, [SOURCE]).get(SOURCE)
        return (int(count_row[0]) if count_row else 0), (meta[0] if meta else 0.0)

    n_rows, ts = _state()
    if n_rows > 0 and not force_refresh and not index_is_stale(ts, max_age):
        return True, None
    with bulk_lock(cache_dir):
        prev_rows, prev_ts = _state()
        if prev_rows > 0 and not force_refresh and not index_is_stale(prev_ts, max_age):
            return True, None

        def _fail(err):
            if prev_rows > 0 and index_is_stale(prev_ts, max_age):
                err = stale_index_outcome(query, SOURCE, "ICIJ Offshore Leaks release",
                                          prev_ts, err, max_age_s=max_age)
            return False, err

        if not force_refresh:
            cooled = cooloff_outcome(conn, SOURCE, max_age, query=query, source=SOURCE,
                                     url=ICIJ_BULK_URL, dataset="ICIJ Offshore Leaks release")
            if cooled is not None:
                return _fail(cooled)

        allowed, retry, why = limiter.reserve(SOURCE, wait_spacing=True)
        if not allowed:
            return _fail(RateLimited(
                query=query,
                coverage=Coverage(queried=[SOURCE], rate_limited=[SOURCE]),
                source=SOURCE,
                retry_after_s=int(retry) if retry else None,
                detail=why,
            ))
        if transport is not None or fetch is _DEFAULT_HTTP_FETCH:
            zip_dest = cache_dir / "full-oldb.LATEST.zip"
            force_dl = force_refresh or prev_rows > 0 or not raw_file_is_fresh(zip_dest, max_age)
            if transport is not None:
                dl_path, err = download_bulk_file(
                    ICIJ_BULK_URL,
                    zip_dest,
                    source=SOURCE,
                    query=query,
                    force=force_dl,
                    max_bytes=500 * 1024 * 1024,
                    progress_cb=progress_cb,
                    transport=transport,
                )
            else:
                dl_path, err = download_bulk_file(
                    ICIJ_BULK_URL,
                    zip_dest,
                    source=SOURCE,
                    query=query,
                    force=force_dl,
                    max_bytes=500 * 1024 * 1024,
                    progress_cb=progress_cb,
                )
            limiter.note_outcome(SOURCE, err)
            if err:
                return _fail(err)
            try:
                if progress_cb:
                    progress_cb(f"[{SOURCE}] indexing ICIJ CSV archive...")
                cnt = index_icij_zip_file(conn, dl_path, prev_rows=prev_rows,
                                          accept_shrink=force_refresh)
                if progress_cb:
                    progress_cb(f"[{SOURCE}] done ({cnt} nodes)")
            except SnapshotRegression as exc:
                if progress_cb:
                    progress_cb(f"[{SOURCE}] {exc}")
                return _fail(refuse_snapshot(
                    conn, limiter, SOURCE, SOURCE,
                    snapshot_regression_outcome(query, SOURCE, ICIJ_BULK_URL, exc),
                    Path(dl_path), discard=zip_dest))
            except SchemaDrift as exc:
                if progress_cb:
                    progress_cb(f"[{SOURCE}] {exc}")
                return _fail(refuse_snapshot(
                    conn, limiter, SOURCE, SOURCE, schema_drift_outcome(query, SOURCE, ICIJ_BULK_URL, exc),
                    Path(dl_path), discard=zip_dest))
            except (ValueError, zipfile.BadZipFile) as e:
                return _fail(refuse_snapshot(conn, limiter, SOURCE, SOURCE, AccessBlocker(
                    query=query,
                    coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse-failed"}),
                    mechanism=Blocker.SERVER_ERROR,
                    url=ICIJ_BULK_URL,
                    detail=f"{e} -- NOT an absence.",
                ), Path(dl_path), discard=zip_dest))
        else:
            if progress_cb:
                progress_cb(f"[{SOURCE}] fetching {ICIJ_BULK_URL}...")
            body, err = fetch(
                ICIJ_BULK_URL,
                source=SOURCE,
                query=query,
                binary=True,
                timeout=120.0,
                max_bytes=500 * 1024 * 1024,
            )
            limiter.note_outcome(SOURCE, err)
            if err:
                return _fail(err)
            try:
                nodes, rels = parse_icij_payload(body or b"")
                check_snapshot_regression("ICIJ Offshore Leaks nodes", prev_rows, len(nodes),
                                          accept_shrink=force_refresh)
                if progress_cb:
                    progress_cb(f"[{SOURCE}] indexing {len(nodes)} ICIJ nodes...")
                index_icij_data(conn, nodes, rels)
                if progress_cb:
                    progress_cb(f"[{SOURCE}] done ({len(nodes)} nodes)")
            except SnapshotRegression as exc:
                if progress_cb:
                    progress_cb(f"[{SOURCE}] {exc}")
                return _fail(refuse_snapshot(
                    conn, limiter, SOURCE, SOURCE,
                    snapshot_regression_outcome(query, SOURCE, ICIJ_BULK_URL, exc), body))
            except SchemaDrift as exc:
                if progress_cb:
                    progress_cb(f"[{SOURCE}] {exc}")
                return _fail(refuse_snapshot(
                    conn, limiter, SOURCE, SOURCE, schema_drift_outcome(query, SOURCE, ICIJ_BULK_URL, exc), body))
            except ValueError as e:
                return _fail(refuse_snapshot(conn, limiter, SOURCE, SOURCE, AccessBlocker(
                    query=query,
                    coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse-failed"}),
                    mechanism=Blocker.SERVER_ERROR,
                    url=ICIJ_BULK_URL,
                    detail=f"{e} -- NOT an absence.",
                ), body))
        clear_refusal(conn, SOURCE)
    return True, None


def _snapshot(conn: sqlite3.Connection) -> tuple[str, bool]:
    """`(snapshot_id, fresh)` of the local ICIJ index, for cache keys (#48)."""
    meta = bulk_meta_snapshot(conn, [SOURCE]).get(SOURCE)
    if not meta:
        return "none", False
    return snapshot_id({SOURCE: f"{meta[0]:.6f}"}), not index_is_stale(meta[0], current_max_age_s())


def search(query: str, *, node_type: str = "all", jurisdiction: str | None = None,
           dataset: str | None = None, refresh: bool = False, limit: int = 25,
           store: Store | None = None, limiter: Limiter | None = None,
           cache_dir: Path | None = None, use_cache: bool = True,
           transport=None):
    """Search ICIJ Offshore Leaks entities, officers, and intermediaries."""
    with open_store(store) as store:
        limiter = limiter or Limiter(store)

        q_clean = (query or "").strip()
        q_norm = _norm_name(q_clean)
        if not q_norm:
            return AccessBlocker(
                query=q_clean,
                coverage=Coverage(queried=[SOURCE], errored={SOURCE: "empty-query"}),
                mechanism=Blocker.WRONG_ID_TYPE,
                url=ICIJ_BULK_URL,
                detail="ICIJ query must contain alphanumeric characters.",
            )

        searched = f"ICIJ Offshore Leaks ({q_clean})"
        cache_params = {
            "node_type": node_type,
            "jurisdiction": jurisdiction or "",
            "dataset": dataset or "",
            "limit": limit,
            "cache_dir": str(cache_dir or ""),
        }
        root = cache_dir or bulk_root(SOURCE, "PROVISO_ICIJ_DIR")
        conn = conn_for(cache_dir)
        results: list[Result] = []
        degraded = None
        try:
            snap, fresh = _snapshot(conn)
            if (
                not refresh
                and fresh
                and (cached := check_bulk_cache(
                    q_clean,
                    source=SOURCE,
                    searched=searched,
                    store=store,
                    use_cache=use_cache,
                    cache_params={**cache_params, "snapshot": snap},
                )) is not None
            ):
                return cached

            _ok, err = ensure_indexed(
                conn, root, limiter, force_refresh=refresh, query=q_clean, transport=transport
            )
            if err is not None:
                count_row = conn.execute("SELECT COUNT(*) FROM icij_nodes").fetchone()
                if not (count_row and count_row[0] > 0):
                    return err
                degraded = err
            cache_params["snapshot"] = _snapshot(conn)[0]

            clauses = ["name_norm LIKE ?"]
            params: list[str] = [f"%{q_norm}%"]
            if node_type and node_type != "all":
                clauses.append("node_type = ?")
                params.append(node_type.lower())
            if jurisdiction:
                clauses.append("UPPER(jurisdiction) LIKE ?")
                params.append(f"%{jurisdiction.strip().upper()}%")
            if dataset:
                clauses.append("UPPER(source_dataset) LIKE ?")
                params.append(f"%{dataset.strip().upper()}%")

            where_sql = " AND ".join(clauses)
            matched = conn.execute(
                f"SELECT node_id, node_type, name, jurisdiction, country_codes, source_dataset, incorporation_date, status "
                f"FROM icij_nodes WHERE {where_sql} LIMIT ?",
                (*params, max(1, limit)),
            ).fetchall()
            tot_row = conn.execute(f"SELECT COUNT(*) FROM icij_nodes WHERE {where_sql}", tuple(params)).fetchone()
            total_matches = int(tot_row[0]) if tot_row else len(matched)
            freshness_note, _ = bulk_freshness_caveat(conn, [SOURCE])

            probe_params = {
                k: v
                for k, v in {
                    "node_type": node_type,
                    "jurisdiction": jurisdiction,
                    "dataset": dataset,
                }.items()
                if v and v != "all"
            }

            for nid, ntype, name, jur, cc, src_ds, inc_dt, status in matched:
                conns_out = conn.execute(
                    "SELECT r.rel_type, n.node_id, n.name, n.node_type "
                    "FROM icij_relationships r JOIN icij_nodes n ON r.end_id = n.node_id "
                    "WHERE r.start_id = ? LIMIT 10",
                    (nid,),
                ).fetchall()
                conns_in = conn.execute(
                    "SELECT r.rel_type, n.node_id, n.name, n.node_type "
                    "FROM icij_relationships r JOIN icij_nodes n ON r.start_id = n.node_id "
                    "WHERE r.end_id = ? LIMIT 10",
                    (nid,),
                ).fetchall()
                connections = [
                    f"{n_nm} [{rt} ->]" for rt, _, n_nm, _ in conns_out
                ] + [
                    f"{n_nm} [<- {rt}]" for rt, _, n_nm, _ in conns_in
                ]
                rid = f"{SOURCE}:{nid}"
                rec_payload = {
                    "node_id": nid, "node_type": ntype, "name": name,
                    "jurisdiction": jur, "country_codes": cc,
                    "source_dataset": src_ds, "incorporation_date": inc_dt,
                    "status": status, "connections": connections,
                }
                store.try_put_record(rid, SOURCE, q_clean, rec_payload)
                url = f"https://offshoreleaks.icij.org/nodes/{nid}"
                title = f"[{ntype.upper()} #{nid}] {name} ({jur or cc or '?'})"
                snippet = " | ".join(p for p in (
                    f"dataset: {src_ds}" if src_ds else "",
                    f"status: {status}" if status else "",
                    f"links: {', '.join(connections[:3])}" if connections else "",
                ) if p)
                results.append(Result(
                    url=url,
                    title=title[:180],
                    snippet=snippet[:360],
                    source=SOURCE,
                    engines=[SOURCE],
                    index_origin=["own-index"],
                    meta={**rec_payload, "record_id": rid, "total_matches": total_matches},
                ))
        finally:
            conn.close()

        caveats = list(STANDING_CAVEATS)
        if freshness_note:
            caveats.append(freshness_note)
        return finalize_bulk_query(
            q_clean,
            source=SOURCE,
            endpoint=ICIJ_BULK_URL,
            searched=searched,
            results=results,
            probe_params=probe_params,
            corpus=CORPUS,
            not_searched=NOT_SEARCHED,
            caveats=caveats,
            store=store,
            use_cache=use_cache,
            exact_match_supported=False,
            cache_params=cache_params,
            degraded=degraded,
        )
