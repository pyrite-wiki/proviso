"""California data-broker registry client (`proviso brokers`, Issue #20).

Covers the California CPPA statutory data-broker registry with DBA /
legal-suffix normalization and explicit registry snapshot dating on
`VerifiedAbsence`. Vermont, Texas, and Oregon publish JS-only search apps
with no bulk download (see `NO_BULK_FEED`) and are explicitly reported as
unsearched or blocked (`Blocker.JS_ONLY`).
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sqlite3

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
    finalize_bulk_query,
    index_is_stale,
    mark_bulk_indexed,
    open_index_db,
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

SOURCE = "brokers"
STATE_FEEDS: dict[str, str] = {
    "CA": "https://cppa.ca.gov/data_broker_registry/registry.csv",
}

#: Verified 2026-12-02: Vermont, Texas, and Oregon publish their data-broker
#: registries only as JS-only search apps with no bulk download (the old CSV
#: URLs return 404). Each entry is `(official_page, search_url)`.
NO_BULK_FEED: dict[str, tuple[str, str]] = {
    "VT": (
        "https://sos.vermont.gov/business-services/other-filings/data-broker",
        "https://bizfilings.vermont.gov/databrokersearch/Search",
    ),
    "TX": (
        "https://texas-sos.appianportalsgov.com/data-broker-registry",
        "https://texas-sos.appianportalsgov.com/data-broker-registry",
    ),
    "OR": (
        "https://dfr.oregon.gov/business/licensing/data-broker-registry",
        "https://ordcbs.mylicense.com/Verification/Search.aspx?facility=Y",
    ),
}

_STATE_NAMES: dict[str, str] = {
    "CA": "California",
    "VT": "Vermont",
    "TX": "Texas",
    "OR": "Oregon",
}

#: State registries take new data-broker registrations year-round (most land
#: around each state's January deadline). A month-old copy is the oldest that
#: can still certify a broker is unregistered (#48). Override with
#: PROVISO_BROKERS_MAX_AGE_S.
MAX_AGE_S = 30 * 86400


def current_max_age_s() -> float:
    return bulk_max_age_s(SOURCE, MAX_AGE_S)


_LEGAL_SUFFIX_RE = re.compile(
    r"\b(?:inc|incorporated|llc|l\.l\.c|corp|corporation|ltd|limited|lp|llp|co|company)\b\.?",
    re.I,
)

_NO_BULK_NOT_SEARCHED = (
    "Vermont, Texas and Oregon data-broker registries "
    "(no bulk feed; search them at "
    + ", ".join(search_url for _page, search_url in NO_BULK_FEED.values())
    + ")"
)

CORPUS, NOT_SEARCHED, STANDING_CAVEATS = spec_bounds(
    SOURCE,
    corpus="California CPPA statutory data-broker registration list indexed locally.",
    not_searched=(
        _NO_BULK_NOT_SEARCHED,
        "Data brokers exempt under state revenue/record thresholds or operating solely with direct-relationship exemptions",
        "U.S. states without a statutory data-broker registration law",
    ),
    caveats=(
        "Data brokers frequently register under parent holding companies while operating consumer websites under DBAs.",
    ),
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS data_brokers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    state TEXT NOT NULL,
    broker_name TEXT NOT NULL,
    name_norm TEXT NOT NULL,
    dba_names TEXT,
    dba_norm TEXT,
    reg_number TEXT,
    reg_date TEXT,
    website TEXT,
    address TEXT
);
CREATE INDEX IF NOT EXISTS idx_brokers_state ON data_brokers(state);
CREATE INDEX IF NOT EXISTS idx_brokers_norm ON data_brokers(name_norm);
"""


#: The broker name is the one column every state registry must carry: the
#: search matches on it (DBA and website are optional per state). Accepted
#: normalised header keys; a CSV without any of them is schema drift (#44).
REQUIRED_COLUMNS: dict[str, tuple[str, ...]] = {
    "Broker Name": ("broker_name", "business_name", "name", "organization_name", "legal_name",
                    "data_broker_name"),
}


def normalize_broker_name(name: str) -> str:
    s = _LEGAL_SUFFIX_RE.sub(" ", (name or "").lower())
    return re.sub(r"[^a-z0-9]+", " ", s).strip()


def parse_brokers_payload(raw: str | bytes, default_state: str = "CA") -> list[dict]:
    """Parse a CSV or JSON data-broker registry export."""
    text = raw.decode("utf-8-sig", errors="replace") if isinstance(raw, bytes) else (raw or "")
    text = text.strip()
    if not text:
        raise ValueError("empty data-brokers payload")

    if text.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"invalid data-brokers JSON: {e}") from e
        if not isinstance(data, dict) or "brokers" not in data or not isinstance(data["brokers"], list):
            raise ValueError("data-brokers JSON missing `brokers` list")
        out: list[dict] = []
        n_json = sum(1 for row in data["brokers"] if isinstance(row, dict))
        for row in data["brokers"]:
            if not isinstance(row, dict):
                continue
            nm = str(row.get("broker_name") or row.get("name") or "").strip()
            dba = str(row.get("dba_names") or row.get("dba") or "").strip()
            if nm:
                out.append({
                    "state": str(row.get("state") or default_state).upper(),
                    "broker_name": nm,
                    "name_norm": normalize_broker_name(nm),
                    "dba_names": dba,
                    "dba_norm": normalize_broker_name(dba),
                    "reg_number": str(row.get("reg_number") or ""),
                    "reg_date": str(row.get("reg_date") or ""),
                    "website": str(row.get("website") or ""),
                    "address": str(row.get("address") or ""),
                })
        require_populated(f"{default_state} data-broker registry", n_json, {"Broker Name": len(out)})
        return out

    if "\x00" in text:
        raise ValueError("data-brokers CSV payload contains NUL bytes")
    try:
        reader = csv.DictReader(io.StringIO(text))
        headers = {re.sub(r"[^a-z0-9]+", "_", h.strip().lower()).strip("_"): h for h in (reader.fieldnames or []) if h}
        require_columns(f"{default_state} data-broker registry CSV", headers, REQUIRED_COLUMNS)
        name_col = next(headers[k] for k in REQUIRED_COLUMNS["Broker Name"] if k in headers)
        dba_col = next((headers[k] for k in ("dba", "dba_names", "doing_business_as", "trade_name",
                                              "doing_business_as_dba_if_applicable") if k in headers), None)
        reg_col = next((headers[k] for k in ("registration_number", "reg_number", "id", "filing_number", "broker_id") if k in headers), None)
        dt_col = next((headers[k] for k in ("registration_date", "reg_date", "effective_date", "date_registered") if k in headers), None)
        web_col = next((headers[k] for k in ("website", "url", "domain", "website_url", "data_broker_primary_website") if k in headers), None)
        st_col = next((headers[k] for k in ("state", "registry_state") if k in headers), None)
        addr_col = next((headers[k] for k in ("address", "mailing_address", "primary_address",
                                                   "data_broker_primary_street_address") if k in headers), None)

        out = []
        total = 0
        for row in reader:
            if not any((v or "").strip() for v in row.values() if isinstance(v, str)):
                continue
            total += 1
            nm = str(row.get(name_col) or "").strip()
            if not nm:
                continue
            dba = str(row.get(dba_col) or "").strip() if dba_col else ""
            out.append({
                "state": str(row.get(st_col) or default_state).upper()[:2] if st_col else default_state,
                "broker_name": nm,
                "name_norm": normalize_broker_name(nm),
                "dba_names": dba,
                "dba_norm": normalize_broker_name(dba),
                "reg_number": str(row.get(reg_col) or "").strip() if reg_col else "",
                "reg_date": str(row.get(dt_col) or "").strip() if dt_col else "",
                "website": str(row.get(web_col) or "").strip() if web_col else "",
                "address": str(row.get(addr_col) or "").strip() if addr_col else "",
            })
    except csv.Error as e:
        raise ValueError(f"invalid data-brokers CSV payload: {e}") from e
    require_populated(f"{default_state} data-broker registry", total, {"Broker Name": len(out)})
    return out


def conn_for(cache_dir: Path | None = None) -> sqlite3.Connection:
    return open_index_db(cache_dir or bulk_root(SOURCE, "PROVISO_BROKERS_DIR"), SCHEMA)


def index_brokers(conn: sqlite3.Connection, rows: list[dict], *, state: str | None = None) -> int:
    with conn:
        if state:
            conn.execute("DELETE FROM data_brokers WHERE state = ?", (state.upper(),))
        else:
            conn.execute("DELETE FROM data_brokers")
        conn.executemany(
            "INSERT INTO data_brokers "
            "(state, broker_name, name_norm, dba_names, dba_norm, reg_number, reg_date, website, address) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (r["state"], r["broker_name"], r["name_norm"], r["dba_names"],
                 r["dba_norm"], r["reg_number"], r["reg_date"], r["website"], r["address"])
                for r in rows
            ],
        )
    if state:
        mark_bulk_indexed(conn, state.upper(), len(rows))
    else:
        counts_by_state: dict[str, int] = {}
        for r in rows:
            st_k = str(r.get("state") or "").upper()
            if st_k:
                counts_by_state[st_k] = counts_by_state.get(st_k, 0) + 1
        for st_k, cnt in counts_by_state.items():
            mark_bulk_indexed(conn, st_k, cnt)
    return len(rows)


def ensure_state_indexed(st_code: str, conn: sqlite3.Connection, cache_dir: Path,
                         limiter: Limiter, *, force_refresh: bool = False,
                         query: str = "brokers", progress_cb=None):
    """Ensure one state's data-broker table is indexed and fresh. Returns `(ok, err)`.

    Past `MAX_AGE_S` the registry is re-fetched; if that fails, `err` is a
    non-absence naming the stale snapshot and the old rows stay searchable.
    """
    if st_code not in STATE_FEEDS:
        return True, None
    max_age = current_max_age_s()

    def _state() -> tuple[int, float]:
        st_row = conn.execute(
            "SELECT COUNT(*) FROM data_brokers WHERE state = ?",
            (st_code,),
        ).fetchone()
        meta = bulk_meta_snapshot(conn, [st_code]).get(st_code)
        return (int(st_row[0]) if st_row else 0), (meta[0] if meta else 0.0)

    n_rows, ts = _state()
    if n_rows > 0 and not force_refresh and not index_is_stale(ts, max_age):
        return True, None
    with bulk_lock(cache_dir):
        prev_rows, prev_ts = _state()
        if prev_rows > 0 and not force_refresh and not index_is_stale(prev_ts, max_age):
            return True, None

        def _fail(err):
            if prev_rows > 0 and index_is_stale(prev_ts, max_age):
                err = stale_index_outcome(query, SOURCE, f"{st_code} data-broker registry",
                                          prev_ts, err, max_age_s=max_age)
            return False, err

        if not force_refresh:
            cooled = cooloff_outcome(conn, f"brokers:{st_code}", max_age, query=query, source=SOURCE,
                                     url=STATE_FEEDS[st_code], dataset=f"{st_code} data-broker registry")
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
        if progress_cb:
            progress_cb(f"[{SOURCE}] fetching {st_code} registry ({STATE_FEEDS[st_code]})...")
        body, err = fetch(STATE_FEEDS[st_code], source=SOURCE, query=f"{st_code}:{query}", timeout=30.0)
        limiter.note_outcome(SOURCE, err)
        if err:
            return _fail(err)
        try:
            rows = parse_brokers_payload(body or "", default_state=st_code)
            check_snapshot_regression(f"{st_code} data-broker registry", prev_rows, len(rows),
                                      accept_shrink=force_refresh)
            if progress_cb:
                progress_cb(f"[{SOURCE}] indexing {len(rows)} {st_code} rows...")
            if rows:
                index_brokers(conn, rows, state=st_code)
            else:
                with conn:
                    conn.execute("DELETE FROM data_brokers WHERE state = ?", (st_code,))
                mark_bulk_indexed(conn, st_code, 0)
        except SnapshotRegression as exc:
            if progress_cb:
                progress_cb(f"[{SOURCE}] {exc}")
            return _fail(refuse_snapshot(conn, limiter, SOURCE, f"brokers:{st_code}",
                                         snapshot_regression_outcome(query, SOURCE, STATE_FEEDS[st_code], exc),
                                         body or ""))
        except SchemaDrift as exc:
            if progress_cb:
                progress_cb(f"[{SOURCE}] {exc}")
            return _fail(refuse_snapshot(conn, limiter, SOURCE, f"brokers:{st_code}",
                                         schema_drift_outcome(query, SOURCE, STATE_FEEDS[st_code], exc),
                                         body or ""))
        except ValueError as e:
            return _fail(refuse_snapshot(conn, limiter, SOURCE, f"brokers:{st_code}", AccessBlocker(
                query=query,
                coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse-failed"}),
                mechanism=Blocker.SERVER_ERROR,
                url=STATE_FEEDS[st_code],
                detail=f"{e} -- NOT an absence.",
            ), body or ""))
        clear_refusal(conn, f"brokers:{st_code}")
    return True, None


def ensure_indexed(conn: sqlite3.Connection, cache_dir: Path, limiter: Limiter, *,
                   states: tuple[str, ...] | None = None,
                   force_refresh: bool = False, query: str = "brokers",
                   progress_cb=None):
    """Ensure indexed states in `STATE_FEEDS` are present and fresh. Returns `(ok, first_err)`.

    Every requested state in `STATE_FEEDS` is attempted even after one fails,
    so a single unreachable registry does not leave the others un-refreshed.
    """
    active_states = tuple(STATE_FEEDS) if states is None else tuple(st for st in states if st in STATE_FEEDS)
    first_err = None
    for st_code in active_states:
        ok, err = ensure_state_indexed(
            st_code, conn, cache_dir, limiter,
            force_refresh=force_refresh, query=query, progress_cb=progress_cb,
        )
        if not ok and first_err is None:
            first_err = err
    if first_err is not None:
        return False, first_err
    if progress_cb:
        progress_cb(f"[{SOURCE}] done ({', '.join(active_states)})")
    return True, None


def _snapshot(conn: sqlite3.Connection, states) -> tuple[str, bool]:
    """`(snapshot_id, all_fresh)` of the local registries for `states`, for cache keys (#48)."""
    keys = [st for st in states if st in STATE_FEEDS]
    meta = bulk_meta_snapshot(conn, keys)
    max_age = current_max_age_s()
    fresh = bool(keys) and all(k in meta and not index_is_stale(meta[k][0], max_age) for k in keys)
    return snapshot_id({k: f"{meta[k][0]:.6f}" for k in keys if k in meta}), fresh


def search(query: str, *, state: str = "all", exact_only: bool = False,
           refresh: bool = False, limit: int = 25, store: Store | None = None,
           limiter: Limiter | None = None, cache_dir: Path | None = None,
           use_cache: bool = True):
    """Search indexed state data-broker registrations (currently CA; VT/TX/OR have no bulk feed)."""
    with open_store(store) as store:
        limiter = limiter or Limiter(store)

        q_clean = (query or "").strip()
        q_norm = normalize_broker_name(q_clean)
        if not q_norm:
            return AccessBlocker(
                query=q_clean,
                coverage=Coverage(queried=[SOURCE], errored={SOURCE: "empty-query"}),
                mechanism=Blocker.WRONG_ID_TYPE,
                url=STATE_FEEDS["CA"],
                detail="brokers search requires an entity name or domain.",
            )

        st_filter = (state or "all").strip().upper()
        if st_filter in NO_BULK_FEED:
            official_page, search_url = NO_BULK_FEED[st_filter]
            st_name = _STATE_NAMES.get(st_filter, st_filter)
            page_note = (
                f" (official registry page: {official_page})"
                if official_page != search_url
                else ""
            )
            return AccessBlocker(
                query=q_clean,
                coverage=Coverage(queried=[SOURCE], errored={SOURCE: "no-bulk-feed"}),
                mechanism=Blocker.JS_ONLY,
                url=search_url,
                detail=(
                    f"{st_name} ({st_filter}) has no bulk data-broker download; its registry is a "
                    f"JavaScript-only search app. Search it directly at {search_url}{page_note}. "
                    "THIS IS NOT AN ABSENCE."
                ),
            )
        if st_filter != "ALL" and st_filter not in STATE_FEEDS:
            indexed = ", ".join(STATE_FEEDS)
            no_bulk = ", ".join(NO_BULK_FEED)
            return AccessBlocker(
                query=q_clean,
                coverage=Coverage(queried=[SOURCE], errored={SOURCE: "unsupported-state"}),
                mechanism=Blocker.USAGE_ERROR,
                url=STATE_FEEDS["CA"],
                detail=(
                    f"Unknown or unsupported broker registry state {st_filter!r}. "
                    f"Indexed bulk feeds: {indexed} (or 'all'). "
                    f"JS-only registries without a bulk feed: {no_bulk}. "
                    "Nothing was searched. THIS IS NOT AN ABSENCE."
                ),
            )

        target_states = tuple(STATE_FEEDS) if st_filter == "ALL" else (st_filter,)
        states_label = ", ".join(target_states)
        if target_states == ("CA",):
            searched = f"California CPPA data-broker registry (CA: {q_clean!r}, norm={q_norm!r})"
        else:
            searched = f"State data-broker registries ({states_label}: {q_clean!r}, norm={q_norm!r})"
        cache_params = {
            "state": states_label,
            "exact_only": exact_only,
            "limit": limit,
            "cache_dir": str(cache_dir or ""),
        }
        root = cache_dir or bulk_root(SOURCE, "PROVISO_BROKERS_DIR")
        conn = conn_for(cache_dir)
        degraded = None
        try:
            snap, fresh = _snapshot(conn, target_states)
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
                conn, root, limiter,
                states=target_states, force_refresh=refresh, query=q_clean,
            )
            if err is not None:
                # Degrade to a hits-only search only when every requested
                # registry still holds an older snapshot to search.
                for st in target_states:
                    if st not in STATE_FEEDS:
                        continue
                    row = conn.execute("SELECT COUNT(*) FROM data_brokers WHERE state = ?", (st,)).fetchone()
                    if not (row and row[0] > 0):
                        return err
                degraded = err
            cache_params["snapshot"] = _snapshot(conn, target_states)[0]

            if exact_only:
                clauses = ["(name_norm = ? OR dba_norm = ?)"]
                sql_params: list[str] = [q_norm, q_norm]
            else:
                pat = f"%{q_norm}%"
                raw_pat = f"%{q_clean.lower()}%"
                clauses = ["(name_norm LIKE ? OR dba_norm LIKE ? OR LOWER(website) LIKE ?)"]
                sql_params = [pat, pat, raw_pat]

            placeholders = ",".join("?" for _ in target_states)
            clauses.append(f"state IN ({placeholders})")
            sql_params.extend(target_states)

            where_sql = " AND ".join(clauses)
            matched = conn.execute(
                f"SELECT state, broker_name, dba_names, reg_number, reg_date, website, address "
                f"FROM data_brokers WHERE {where_sql} ORDER BY state, broker_name LIMIT ?",
                (*sql_params, max(1, limit)),
            ).fetchall()
            tot_row = conn.execute(f"SELECT COUNT(*) FROM data_brokers WHERE {where_sql}", tuple(sql_params)).fetchone()
            total_matches = int(tot_row[0]) if tot_row else len(matched)
            target_keys = [st for st in target_states if st in STATE_FEEDS]
            freshness_note, _ = bulk_freshness_caveat(conn, target_keys)
        finally:
            conn.close()

        probe_params = {"normalized_variant": q_norm, "state": states_label, "exact_only": exact_only}
        endpoint = STATE_FEEDS.get(target_states[0], STATE_FEEDS["CA"])

        results: list[Result] = []
        for st_c, nm, dba, reg_num, reg_dt, web, addr in matched:
            reg_key = reg_num or hashlib.sha256(nm.encode()).hexdigest()[:8]
            rid = f"{SOURCE}:{st_c}:{reg_key}"
            rec_payload = {
                "state": st_c, "broker_name": nm, "dba_names": dba,
                "reg_number": reg_num, "reg_date": reg_dt,
                "website": web, "address": addr,
            }
            store.try_put_record(rid, SOURCE, q_clean, rec_payload)
            url = web or STATE_FEEDS.get(st_c, STATE_FEEDS["CA"])
            title = f"[{st_c}] {nm}" + (f" (DBA: {dba})" if dba else "")
            snippet = " | ".join(p for p in (
                f"reg: {reg_num}" if reg_num else "",
                f"date: {reg_dt}" if reg_dt else "",
                f"website: {web}" if web else "",
                addr,
            ) if p)
            results.append(Result(
                url=url,
                title=title[:180],
                snippet=snippet[:360],
                source=SOURCE,
                engines=[f"{SOURCE}:{st_c.lower()}"],
                index_origin=["own-index"],
                meta={**rec_payload, "record_id": rid, "total_matches": total_matches},
            ))
        caveats = list(STANDING_CAVEATS)
        if freshness_note:
            caveats.append(freshness_note)
        return finalize_bulk_query(
            q_clean,
            source=SOURCE,
            endpoint=endpoint,
            searched=searched,
            results=results,
            probe_params=probe_params,
            corpus=CORPUS,
            not_searched=NOT_SEARCHED,
            caveats=caveats,
            store=store,
            use_cache=use_cache,
            exact_match_supported=True,
            cache_params=cache_params,
            degraded=degraded,
            hit_not_searched=NOT_SEARCHED,
        )
