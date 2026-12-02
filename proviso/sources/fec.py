"""FEC campaign finance — committee-to-committee and committee-to-candidate
transactions, bulk first.

**Access shape, verified 2026-09-29 (#16):** the OpenFEC API's `DEMO_KEY`
returned `429` with `Retry-After: 34289` on its first call that day -- exhausted
by unrelated traffic before any use. The bulk files need no key at all:
`https://www.fec.gov/files/bulk-downloads/<cycle>/{pas2,oth}<yy>.zip`, 9-36 MB
per cycle. This source downloads them once per cycle into a local cache, builds
a small SQLite index over committee IDs, and answers from the index after that
-- which is also why it answers "did committee X give to committee Y" in
seconds instead of a live-search round trip per query.

**Two bulk files, and they OVERLAP for committee-to-candidate rows.** `pas2`
(`itpas2.txt`, 22 fields) is "any committee transaction to a candidate" --
in practice this captures the GIVING committee's own Schedule B report; the
RECEIVING candidate committee's matching Schedule A receipt usually does not
appear here at all (verified: Rogers for Congress and Mike Rogers for
Congress never separately report Purdue Pharma PAC's contributions in this
file -- only Purdue PAC's own filing does). `oth` (`itoth.txt`, 21 fields) is
documented as committee-to-committee transactions, but it is NOT disjoint
from `pas2`: every one of those same Purdue-PAC-to-Rogers contributions ALSO
appears in `oth`, byte-identical down to `SUB_ID` (FEC's own globally unique
schedule-line identifier). `_dedupe_by_sub_id` collapses that duplication so
a contribution is counted once; querying both files is still necessary,
because `oth` is also where GENUINE independent corroboration lives -- Purdue
Pharma PAC's $1,000 to its allies' leadership PAC in 2006 appears as a
Schedule B disbursement filed by C00370643 AND, under a DIFFERENT `SUB_ID`,
as a Schedule A receipt filed by C00370791. `between()` queries both files
and both directions and says, per transaction, whether only one side's
report is in hand.

**Refunds are netted, never dropped.** A negative `TRANSACTION_AMT` IS a
refund row (FEC's own convention -- no separate "refund" flag), and silently
filtering `amount > 0` would hide it. Verified case: Purdue Pharma PAC gave
Mike Rogers' Alabama committee (C00367862) $1,000 on 2007-10-09 and the SAME
pair shows a -$1,000 row on 2007-12-31 -- net $0, two line items, both shown.

**Committee-name lookup is a substring match over the committee master file
(`cm<yy>.zip`), and warns on more than one committee ID.** Two different
people named Mike Rogers filed separate House committees in the same era
(Michigan's "ROGERS FOR CONGRESS", C00343863, and Alabama's "MIKE ROGERS FOR
CONGRESS", C00367862) -- the exact same-surname trap usaspending's recipient
search already warns about.
"""
from __future__ import annotations

import io
import re
import sqlite3
import time
import zipfile
from pathlib import Path

from ..core.env import env_get
from ..core.bulk import (SchemaDrift, SnapshotRegression, bulk_lock, require_populated,
                         schema_drift_outcome, clear_refusal, cooloff_outcome,
                         refuse_snapshot, bulk_max_age_s, bulk_root,
                         check_bulk_cache, check_snapshot_regression, download_bulk_file,
                         index_is_stale, open_index_db, raw_file_is_fresh, snapshot_id,
                         snapshot_regression_outcome, stale_index_outcome)
from ..core.limits import Limiter
from ..core.results import (AccessBlocker, Blocker, Coverage, Hit, Probe,
                            RateLimited, Result, absence_meta,
                            verified_absence)
from ..core.store import Store, cache_key, open_store
from ..core.ziplimits import open_member

#: Per-member uncompressed cap for the streamed FEC index (#58). The pas2/oth
#: archives are 9-36 MB compressed, so a member near this size is a zip bomb;
#: it is refused (AccessBlocker, never an absence) before it fills the disk
#: through SQLite.
BULK_MEMBER_CAP = 4 * 1024 * 1024 * 1024

SOURCE = "fec"
BULK_BASE = "https://www.fec.gov/files/bulk-downloads"

#: FEC regenerates its bulk files as filings are processed (weekly at least,
#: including late amendments to closed cycles), so a local copy older than a
#: week cannot certify that a transfer was never reported (#48). Override with
#: PROVISO_FEC_MAX_AGE_S.
MAX_AGE_S = 7 * 86400


def current_max_age_s() -> float:
    return bulk_max_age_s(SOURCE, MAX_AGE_S)

#: itpas2.txt -- committee transactions TO a candidate's committee. The giving
#: committee's own report; the receiving candidate committee rarely re-reports
#: the same transaction here (see module docstring).
PAS2_FIELDS = ["CMTE_ID", "AMNDT_IND", "RPT_TP", "TRANSACTION_PGI", "IMAGE_NUM",
              "TRANSACTION_TP", "ENTITY_TP", "NAME", "CITY", "STATE", "ZIP_CODE",
              "EMPLOYER", "OCCUPATION", "TRANSACTION_DT", "TRANSACTION_AMT",
              "OTHER_ID", "CAND_ID", "TRAN_ID", "FILE_NUM", "MEMO_CD",
              "MEMO_TEXT", "SUB_ID"]

#: itoth.txt -- committee-to-committee transactions (no candidate on either
#: side). Both committees routinely file their own side of the same transfer.
OTH_FIELDS = ["CMTE_ID", "AMNDT_IND", "RPT_TP", "TRANSACTION_PGI", "IMAGE_NUM",
             "TRANSACTION_TP", "ENTITY_TP", "NAME", "CITY", "STATE", "ZIP_CODE",
             "EMPLOYER", "OCCUPATION", "TRANSACTION_DT", "TRANSACTION_AMT",
             "OTHER_ID", "TRAN_ID", "FILE_NUM", "MEMO_CD", "MEMO_TEXT", "SUB_ID"]

#: cm.txt -- the committee master file, one row per registered committee ID.
CM_FIELDS = ["CMTE_ID", "CMTE_NM", "TRES_NM", "CMTE_ST1", "CMTE_ST2", "CMTE_CITY",
            "CMTE_ST", "CMTE_ZIP", "CMTE_DSGN", "CMTE_TP", "CMTE_PTY_AFFILIATION",
            "CMTE_FILING_FREQ", "ORG_TP", "CONNECTED_ORG_NM", "CAND_ID"]

FIELDS = {"pas2": PAS2_FIELDS, "oth": OTH_FIELDS, "cm": CM_FIELDS}

#: Positional fields the FEC queries read. The bulk files have no header, so
#: drift shows up as a changed field count (caught above) or as these fields
#: coming back empty or malformed; either refuses the snapshot (#44).
#: `CMTE_ID` must look like a committee ID (C + 8 digits).
REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    "cm": ("CMTE_ID", "CMTE_NM"),
    "pas2": ("CMTE_ID",),
    "oth": ("CMTE_ID",),
}
_CMTE_ID_RE = re.compile(r"^C\d{8}$")
TXT_NAME = {"pas2": "itpas2.txt", "oth": "itoth.txt", "cm": "cm.txt"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS fec_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file TEXT NOT NULL, cycle INTEGER NOT NULL,
    cmte_id TEXT NOT NULL, other_id TEXT, cand_id TEXT,
    name TEXT, city TEXT, state TEXT,
    transaction_tp TEXT, entity_tp TEXT, transaction_dt TEXT, transaction_amt REAL,
    image_num TEXT, tran_id TEXT, file_num TEXT, memo_cd TEXT, memo_text TEXT,
    sub_id TEXT, rpt_tp TEXT, transaction_pgi TEXT, amndt_ind TEXT
);
CREATE INDEX IF NOT EXISTS idx_fec_cmte ON fec_transactions(cmte_id, cycle);
CREATE INDEX IF NOT EXISTS idx_fec_other ON fec_transactions(other_id, cycle);
CREATE TABLE IF NOT EXISTS fec_committees (
    cmte_id TEXT, cycle INTEGER, cmte_nm TEXT, cmte_st TEXT, cmte_tp TEXT,
    cmte_pty TEXT, cand_id TEXT, PRIMARY KEY (cmte_id, cycle)
);
CREATE INDEX IF NOT EXISTS idx_fec_cmte_name ON fec_committees(cmte_nm);
CREATE TABLE IF NOT EXISTS fec_indexed_files (
    file TEXT, cycle INTEGER, indexed_at REAL, row_count INTEGER,
    PRIMARY KEY (file, cycle)
);
"""


def _cache_dir() -> Path:
    """Where downloaded bulk zips and the derived SQLite index live.

    A RUNTIME cache, never checked in -- override with PROVISO_FEC_CACHE. The
    default sits alongside the existing ~/.proviso/ store and archive
    rather than inside the repo, so there is nothing here for a developer to
    gitignore by hand; .gitignore still carries a belt-and-suspenders entry
    for anyone who points the override at a path under the repo.
    """
    if (env_get("PROVISO_FEC_CACHE") or "").strip():
        return bulk_root(SOURCE, "PROVISO_FEC_CACHE")
    return bulk_root(SOURCE, "PROVISO_FEC_DIR")


def conn_for(cache_dir: Path | None = None) -> sqlite3.Connection:
    return open_index_db(cache_dir or _cache_dir(), SCHEMA)


def _bulk_url(base: str, cycle: int) -> str:
    return f"{BULK_BASE}/{cycle}/{base}{cycle % 100:02d}.zip"


#: A 2-year FEC cycle is named by its even year (2005-2006 is cycle "2006").
def _cycles_in_range(start_year: int, end_year: int) -> list[int]:
    lo = start_year + (start_year % 2)
    hi = end_year + (end_year % 2)
    return list(range(lo, hi + 1, 2))


_CYCLE_RANGE_RE = re.compile(r"^\s*(\d{4})\s*(?:-\s*(\d{4}))?\s*$")


_CYCLE_TOKEN_RE = re.compile(r"^\d{4}$")


def parse_cycle_range(s: str) -> tuple[int, int]:
    """'2006-2014', '2006,2008', or '2008' -> (lo, hi). Raises ValueError."""
    raw = (s or "").strip()
    if "," in raw:
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        if not parts or not all(_CYCLE_TOKEN_RE.match(p) for p in parts):
            raise ValueError(f"{s!r} is not a cycle, comma list, or range, e.g. '2008' or '2006-2014'")
        nums = [int(p) for p in parts]
        return min(nums), max(nums)
    m = _CYCLE_RANGE_RE.match(raw)
    if not m:
        raise ValueError(f"{s!r} is not a cycle or cycle range, e.g. '2008' or '2006-2014'")
    lo = int(m.group(1))
    hi = int(m.group(2)) if m.group(2) else lo
    if hi < lo:
        raise ValueError(f"{s!r}: end year is before the start year")
    return lo, hi


def _parse_row(base: str, line: str) -> dict | None:
    parts = line.rstrip("\r\n").split("|")
    fields = FIELDS[base]
    if len(parts) != len(fields):
        return None
    return dict(zip(fields, parts))


def _download(base: str, cycle: int, cache_dir: Path, timeout: float = 180.0, *, transport=None):
    """Download+cache one bulk zip. Returns (path, None) or (None, Outcome)."""
    dest = cache_dir / "raw" / f"{base}{cycle}.zip"
    return download_bulk_file(
        _bulk_url(base, cycle),
        dest,
        source=SOURCE,
        query=f"{base}{cycle}",
        timeout=timeout,
        transport=transport,
    )


def _row_tuple(base: str, cycle: int, d: dict) -> tuple:
    if base == "cm":
        return (
            d.get("CMTE_ID"), cycle, d.get("CMTE_NM"), d.get("CMTE_ST"),
            d.get("CMTE_TP"), d.get("CMTE_PTY_AFFILIATION"), d.get("CAND_ID"),
        )

    v = d.get("TRANSACTION_AMT")
    try:
        amt = float(v) if v not in (None, "") else None
    except ValueError:
        amt = None
    return (
        base, cycle, d.get("CMTE_ID"), d.get("OTHER_ID"), d.get("CAND_ID"),
        d.get("NAME"), d.get("CITY"), d.get("STATE"), d.get("TRANSACTION_TP"),
        d.get("ENTITY_TP"), d.get("TRANSACTION_DT"), amt, d.get("IMAGE_NUM"),
        d.get("TRAN_ID"), d.get("FILE_NUM"), d.get("MEMO_CD"), d.get("MEMO_TEXT"),
        d.get("SUB_ID"), d.get("RPT_TP"), d.get("TRANSACTION_PGI"), d.get("AMNDT_IND"),
    )


def _insert_batch(conn: sqlite3.Connection, base: str, batch: list[tuple]) -> None:
    if not batch:
        return
    if base == "cm":
        conn.executemany("INSERT OR REPLACE INTO fec_committees VALUES (?,?,?,?,?,?,?)", batch)
        return
    conn.executemany(
        "INSERT INTO fec_transactions (file, cycle, cmte_id, other_id, cand_id, "
        "name, city, state, transaction_tp, entity_tp, transaction_dt, "
        "transaction_amt, image_num, tran_id, file_num, memo_cd, memo_text, "
        "sub_id, rpt_tp, transaction_pgi, amndt_ind) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        batch,
    )


def _index_rows(conn: sqlite3.Connection, base: str, cycle: int, rows: list[dict]) -> int:
    """Insert already-parsed rows into the local index. Pure, no I/O."""
    batch = [_row_tuple(base, cycle, d) for d in rows]
    _insert_batch(conn, base, batch)
    conn.commit()
    return len(batch)


def index_zip_stream(
    conn: sqlite3.Connection,
    base: str,
    cycle: int,
    zpath: Path,
    *,
    batch_size: int = 10000,
    prev_rows: int = 0,
    accept_shrink: bool = True,
) -> int:
    """Stream an FEC bulk zip into SQLite in batches within one transaction.

    With `accept_shrink=False`, a row count more than `SNAPSHOT_SHRINK_LIMIT`
    below `prev_rows` raises `SnapshotRegression` and rolls back, keeping the
    previous rows.
    """
    fname = TXT_NAME[base]
    total_lines = 0
    bad_lines = 0
    inserted = 0
    batch: list[tuple] = []
    populated = {f: 0 for f in REQUIRED_FIELDS[base]}

    with zipfile.ZipFile(zpath) as zf:
        names = zf.namelist()
        if fname not in names:
            raise SchemaDrift(f"FEC {base}{cycle} archive", [f"{fname} (archive has {names})"])
        if conn.in_transaction:
            conn.rollback()
        conn.execute("BEGIN IMMEDIATE")
        try:
            if base == "cm":
                conn.execute("DELETE FROM fec_committees WHERE cycle=?", (cycle,))
            else:
                conn.execute("DELETE FROM fec_transactions WHERE file=? AND cycle=?", (base, cycle))

            with open_member(zf, fname, member_cap=BULK_MEMBER_CAP,
                             label=f"FEC {base}{cycle} ZIP") as raw_member:
                wrapper = io.TextIOWrapper(raw_member, encoding="latin-1", errors="replace")
                for ln in wrapper:
                    if not ln.strip():
                        continue
                    total_lines += 1
                    d = _parse_row(base, ln)
                    if d is None:
                        bad_lines += 1
                        continue
                    for f in populated:
                        v = (d.get(f) or "").strip()
                        if v and (f != "CMTE_ID" or _CMTE_ID_RE.match(v)):
                            populated[f] += 1
                    batch.append(_row_tuple(base, cycle, d))
                    if len(batch) >= batch_size:
                        _insert_batch(conn, base, batch)
                        inserted += len(batch)
                        batch.clear()

            if total_lines and bad_lines / total_lines > 0.5:
                raise SchemaDrift(f"FEC {base}{cycle}", [
                    f"{len(FIELDS[base])}-field rows ({bad_lines}/{total_lines} lines had another "
                    "field count; the bulk file format may have changed)"
                ])
            require_populated(f"FEC {base}{cycle}", total_lines - bad_lines, populated)
            if batch:
                _insert_batch(conn, base, batch)
                inserted += len(batch)
            check_snapshot_regression(f"FEC {base}{cycle}", prev_rows, inserted,
                                      accept_shrink=accept_shrink)
            conn.execute(
                "INSERT OR REPLACE INTO fec_indexed_files VALUES (?,?,?,?)",
                (base, cycle, time.time(), inserted),
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
    return inserted


def _mark_indexed(conn: sqlite3.Connection, base: str, cycle: int, n: int) -> None:
    conn.execute("INSERT OR REPLACE INTO fec_indexed_files VALUES (?,?,?,?)",
                (base, cycle, time.time(), n))
    conn.commit()


def is_indexed(conn: sqlite3.Connection, base: str, cycle: int) -> bool:
    return conn.execute(
        "SELECT 1 FROM fec_indexed_files WHERE file=? AND cycle=?", (base, cycle)
    ).fetchone() is not None


def _indexed_row(conn: sqlite3.Connection, base: str, cycle: int) -> tuple[float, int] | None:
    row = conn.execute(
        "SELECT indexed_at, row_count FROM fec_indexed_files WHERE file=? AND cycle=?", (base, cycle)
    ).fetchone()
    if row is None:
        return None
    return float(row[0] or 0.0), int(row[1] or 0)


def is_fresh(conn: sqlite3.Connection, base: str, cycle: int) -> bool:
    row = _indexed_row(conn, base, cycle)
    return row is not None and not index_is_stale(row[0], current_max_age_s())


def _snapshot(conn: sqlite3.Connection, pairs: list[tuple[str, int]]) -> tuple[str, bool]:
    """`(snapshot_id, all_fresh)` for `(base, cycle)` pairs, for cache keys (#48)."""
    parts: dict[str, str] = {}
    fresh = bool(pairs)
    for base, cyc in pairs:
        row = _indexed_row(conn, base, cyc)
        if row is None or index_is_stale(row[0], current_max_age_s()):
            fresh = False
        parts[f"{base}{cyc}"] = f"{row[0]:.6f}" if row else "none"
    return snapshot_id(parts), fresh


def _fec_freshness_caveat(conn: sqlite3.Connection, pairs: list[tuple[str, int]]) -> str | None:
    if not pairs:
        return None
    now = time.time()
    parts: list[str] = []
    for base, cyc in pairs:
        row = conn.execute(
            "SELECT indexed_at FROM fec_indexed_files WHERE file=? AND cycle=?",
            (base, cyc),
        ).fetchone()
        if row and row[0] is not None:
            age_s = max(0.0, now - float(row[0]))
            age_txt = f"{int(age_s // 86400)}d ago" if age_s >= 48 * 3600 else f"{int(age_s // 3600)}h ago"
            parts.append(f"{base}{cyc} indexed {age_txt}")
    if not parts:
        return None
    return f"Local bulk index freshness: {'; '.join(parts)}."


def ensure_indexed(base: str, cycle: int, conn: sqlite3.Connection, cache_dir: Path,
                   limiter: Limiter, *, force_refresh: bool = False, progress_cb=None,
                   transport=None):
    """Make sure (base, cycle) is in the local index and fresh, downloading it if not.

    Past `MAX_AGE_S` the file is re-fetched; if that fails, `err` is a
    non-absence naming the stale snapshot and the old rows stay searchable.
    """
    if not force_refresh and is_fresh(conn, base, cycle):
        return True, None

    with bulk_lock(cache_dir):
        if not force_refresh and is_fresh(conn, base, cycle):
            return True, None
        max_age = current_max_age_s()
        prev = _indexed_row(conn, base, cycle)
        prev_rows = prev[1] if prev else 0
        label = f"{base}{cycle}"

        def _fail(err):
            if prev is not None and index_is_stale(prev[0], max_age):
                err = stale_index_outcome(label, SOURCE, f"FEC {label}", prev[0], err, max_age_s=max_age)
            return False, err

        if not force_refresh:
            cooled = cooloff_outcome(conn, f"fec:{label}", max_age, query=label, source=SOURCE,
                                     url=_bulk_url(base, cycle), dataset=f"FEC {label}")
            if cooled is not None:
                return _fail(cooled)

        allowed, retry, why = limiter.reserve(SOURCE, wait_spacing=True)
        if not allowed:
            return _fail(RateLimited(
                query=label, coverage=Coverage(queried=[SOURCE], rate_limited=[SOURCE]),
                source=SOURCE, retry_after_s=int(retry) if retry else None, detail=why))

        raw_zip = cache_dir / "raw" / f"{base}{cycle}.zip"
        # Re-indexing must fetch a new file: the one on disk is the stale snapshot.
        if force_refresh or prev is not None or not raw_file_is_fresh(raw_zip, max_age):
            raw_zip.unlink(missing_ok=True)
        if progress_cb:
            progress_cb(f"[{SOURCE}] fetching {base}{cycle}...")
        zpath, err = (
            _download(base, cycle, cache_dir, transport=transport)
            if transport is not None
            else _download(base, cycle, cache_dir)
        )
        limiter.note_outcome(SOURCE, err)
        if err is not None:
            return _fail(err)

        try:
            if progress_cb:
                progress_cb(f"[{SOURCE}] indexing {base}{cycle}...")
            cnt = index_zip_stream(conn, base, cycle, zpath, prev_rows=prev_rows,
                                   accept_shrink=force_refresh)
            if progress_cb:
                progress_cb(f"[{SOURCE}] done ({base}{cycle}: {cnt} rows)")
        except SnapshotRegression as exc:
            if progress_cb:
                progress_cb(f"[{SOURCE}] {exc}")
            return _fail(refuse_snapshot(
                conn, limiter, SOURCE, f"fec:{label}",
                snapshot_regression_outcome(label, SOURCE, _bulk_url(base, cycle), exc),
                Path(zpath), discard=raw_zip))
        except SchemaDrift as exc:
            if progress_cb:
                progress_cb(f"[{SOURCE}] {exc}")
            return _fail(refuse_snapshot(
                conn, limiter, SOURCE, f"fec:{label}",
                schema_drift_outcome(label, SOURCE, _bulk_url(base, cycle), exc),
                Path(zpath), discard=raw_zip))
        except zipfile.BadZipFile as e:
            return _fail(refuse_snapshot(conn, limiter, SOURCE, f"fec:{label}", AccessBlocker(
                query=f"{base}{cycle}", coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
                mechanism=Blocker.SERVER_ERROR, url=_bulk_url(base, cycle),
                detail=f"downloaded file is not a valid zip ({e})"), Path(zpath), discard=raw_zip))
        except ValueError as e:
            return _fail(refuse_snapshot(conn, limiter, SOURCE, f"fec:{label}", AccessBlocker(
                query=f"{base}{cycle}", coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
                mechanism=Blocker.SERVER_ERROR, url=_bulk_url(base, cycle),
                detail=str(e)), Path(zpath), discard=raw_zip))
        clear_refusal(conn, f"fec:{label}")
        return True, None


# --- querying ------------------------------------------------------------------

def _with_failure_detail(out, failed: dict):
    """Append why each file failed (schema drift, HTTP error, ...) to a downgraded absence."""
    if failed and isinstance(out, RateLimited):
        why = "; ".join(
            f"{k if isinstance(k, str) else ''.join(map(str, k))}: {getattr(e, 'detail', '') or type(e).__name__}"
            for k, e in failed.items())
        out.detail = f"{out.detail} Failed: {why}"
    return out

def _rows_between(conn: sqlite3.Connection, a: str, b: str, cycles: list[int]) -> list[dict]:
    if not cycles:
        return []
    placeholders = ",".join("?" * len(cycles))
    q = (f"SELECT file, cycle, cmte_id, other_id, cand_id, name, transaction_dt, "
        f"transaction_amt, image_num, tran_id, sub_id, rpt_tp, transaction_tp, "
        f"memo_text FROM fec_transactions WHERE cycle IN ({placeholders}) AND "
        f"((cmte_id=? AND other_id=?) OR (cmte_id=? AND other_id=?)) "
        f"ORDER BY transaction_dt, file")
    args = list(cycles) + [a, b, b, a]
    cur = conn.execute(q, args)
    cols = [c[0] for c in cur.description]
    return _dedupe_by_sub_id([dict(zip(cols, r)) for r in cur.fetchall()])


def _dedupe_by_sub_id(rows: list[dict]) -> list[dict]:
    """The SAME FEC schedule line can appear in BOTH pas2 and oth."""
    best: dict[str, dict] = {}
    order: list[str] = []
    for r in rows:
        key = r.get("sub_id") or f"{r['file']}:{r['tran_id']}:{r['image_num']}"
        if key not in best:
            order.append(key)
            best[key] = r
        elif r["file"] == "pas2" and best[key]["file"] != "pas2":
            best[key] = r
    return [best[k] for k in order]


def _row_result(r: dict, totals: dict, counted_in_total: bool) -> Result:
    amt = r["transaction_amt"]
    is_refund = amt is not None and amt < 0
    amt_txt = f"${amt:,.2f}" if amt is not None else "(unreadable amount)"
    return Result(
        url=(f"https://www.fec.gov/data/receipts/?committee_id={r['cmte_id']}"
            f"&two_year_transaction_period={r['cycle']}"),
        title=(f"{r['cmte_id']} → {r['other_id']}: {'REFUND ' if is_refund else ''}"
              f"{amt_txt} on {r['transaction_dt']}"),
        snippet=(f"{r['file']} {r['cycle']} | image {r['image_num']} | "
                f"tran {r['tran_id']} | rpt {r['rpt_tp']} | type {r['transaction_tp']}"),
        source=SOURCE, engines=[SOURCE], index_origin=["own-index"],
        meta={"record_id": f"{SOURCE}:{r['file']}:{r['sub_id'] or r['tran_id'] or r['image_num']}",
              "file": r["file"], "cycle": r["cycle"], "filer_committee": r["cmte_id"],
              "counted_in_total": counted_in_total,
              "counterparty_committee": r["other_id"], "amount": amt, "date": r["transaction_dt"],
              "image_num": r["image_num"], "transaction_id": r["tran_id"],
              "report_type": r["rpt_tp"], "transaction_type": r["transaction_tp"],
              "is_refund": is_refund, **totals},
    )


def between(from_committee: str, to_committee: str, cycle_from: int, cycle_to: int,
           store: Store | None = None, limiter: Limiter | None = None,
           cache_dir: Path | None = None, use_cache: bool = True,
           transport=None):
    """committee X -> committee Y across cycles C1-C2, both sides where both
    reported, refunds netted and shown.
    """
    cache_dir = cache_dir or _cache_dir()
    with open_store(store) as store:
        limiter = limiter or Limiter(store)

        cycles = _cycles_in_range(cycle_from, cycle_to)
        query = f"{from_committee} -> {to_committee}, cycles {cycle_from}-{cycle_to}"

        pairs = [(base, cyc) for base in ("pas2", "oth") for cyc in cycles]
        conn = conn_for(cache_dir)
        try:
            # The snapshot id keys the cache, so a re-index invalidates cached
            # absences; a stale or missing file skips the cache (#48).
            snap, fresh = _snapshot(conn, pairs)
            if fresh and (cached := check_bulk_cache(
                query,
                source=SOURCE,
                searched=f"FEC transactions ({query})",
                store=store,
                use_cache=use_cache,
                cache_params={"cycles": ",".join(map(str, cycles)), "snapshot": snap},
            )) is not None:
                return cached

            indexed: list[tuple[str, int]] = []
            failed: dict[tuple[str, int], object] = {}
            stale: list[tuple[str, int]] = []
            for base, cyc in pairs:
                ok, err = ensure_indexed(base, cyc, conn, cache_dir, limiter, transport=transport)
                if ok:
                    indexed.append((base, cyc))
                else:
                    failed[(base, cyc)] = err
                    if is_indexed(conn, base, cyc):
                        stale.append((base, cyc))

            if not indexed and not stale:
                return next(iter(failed.values()))

            key = cache_key(SOURCE, query, cycles=",".join(map(str, cycles)),
                            snapshot=_snapshot(conn, pairs)[0])
            freshness_note = _fec_freshness_caveat(conn, indexed + stale)
            rows = _rows_between(conn, from_committee, to_committee, cycles)
        finally:
            conn.close()

        errored = {f"{b}{c}": type(e).__name__ for (b, c), e in failed.items()}
        rate_limited = [f"{b}{c}" for (b, c), e in failed.items() if isinstance(e, RateLimited)]
        cov = Coverage(queried=[f"{b}{c}" for b, c in indexed] + list(errored),
                       responsive=[f"{b}{c}" for b, c in indexed],
                       rate_limited=rate_limited, errored=errored,
                       indexes=["own-index"])

        disbursements = [r for r in rows if (r["transaction_tp"] or "")[:1] == "2"]
        basis = disbursements or rows
        basis_ids = {id(r) for r in basis}
        gross = sum(r["transaction_amt"] for r in basis if r["transaction_amt"] and r["transaction_amt"] > 0)
        refunded = -sum(r["transaction_amt"] for r in basis if r["transaction_amt"] and r["transaction_amt"] < 0)
        a_filed = any(r["cmte_id"] == from_committee for r in rows)
        b_filed = any(r["cmte_id"] == to_committee for r in rows)
        totals = {"gross_contributed": round(gross, 2), "refunded": round(refunded, 2),
                 "net": round(gross - refunded, 2),
                 "both_sides_reported": a_filed and b_filed,
                 "cycles_indexed": sorted({c for _, c in indexed}),
                 "cycles_not_indexed": sorted({c for _, c in failed}) if failed else []}

        not_searched = [
            "unitemized receipts under the itemization threshold",
            "transactions reported by only the side that files, where the other "
            "side's own report was not found in this pull (check "
            "meta.both_sides_reported on each row)",
            "reports filed for the current cycle but not yet processed into the "
            "bulk file FEC publishes",
            "individual (non-committee) contributions -- the itemized 'indiv' file",
        ]
        if failed:
            not_searched.append(
                "cycles that could not be indexed: " +
                ", ".join(f"{b} {c} ({type(e).__name__})" for (b, c), e in failed.items()))

        probes = [Probe(source=SOURCE, endpoint=f"{BULK_BASE}/<cycle>/{{pas2,oth}}<yy>.zip",
                        query=query, params={"from": from_committee, "to": to_committee,
                                             "cycles": ",".join(map(str, cycles))},
                        corpus="FEC bulk pas2 (committee->candidate) + oth "
                               "(committee->committee), both directions",
                        result_count=len(rows), exact_match_supported=True, at=time.time())]

        abs_caveats = [freshness_note] if freshness_note else []
        if not rows and stale:
            stale_err = failed[stale[0]]
            stale_err.coverage = cov
            return stale_err
        if not rows:
            if use_cache and cov.is_clean:
                try:
                    store.put(key, SOURCE, [], ttl_s=86400,
                             meta=absence_meta(probes, not_searched, abs_caveats,
                                               "fec_transactions: 0 matching rows in indexed cycles"))
                except Exception:
                    pass
            return _with_failure_detail(verified_absence(
                query, cov,
                f"no transactions between {from_committee} and {to_committee} in "
                f"FEC bulk data, cycles {cycle_from}-{cycle_to}",
                probes=probes, not_searched=not_searched, caveats=abs_caveats), failed)

        results = [_row_result(r, totals, id(r) in basis_ids) for r in rows]
        stale_set = set(stale)
        for res in results:
            pair = (res.meta.get("file"), res.meta.get("cycle"))
            if pair in stale_set:
                res.meta["stale_index_caveat"] = getattr(failed[pair], "detail", "") or "stale index"
        for res, raw_row in zip(results, rows):
            rid = res.meta.get("record_id")
            if rid:
                store.try_put_record(rid, SOURCE, query, raw_row)
        if use_cache and cov.is_clean:
            try:
                store.put(
                    key,
                    SOURCE,
                    [r.__dict__ for r in results],
                    ttl_s=86400,
                    meta={"probes": [p.__dict__ for p in probes]},
                )
            except Exception as e:
                cov.cache_write_refused = str(e)
        return Hit(query=query, coverage=cov, results=results, probes=probes)


# --- committee-name lookup -------------------------------------------------

def lookup_committee(name: str, cycle_from: int, cycle_to: int,
                     store: Store | None = None, limiter: Limiter | None = None,
                     cache_dir: Path | None = None, use_cache: bool = True,
                     transport=None):
    """Resolve a committee name to ID(s). Warns rather than guessing when more
    than one distinct committee ID matches -- same-surname candidates in
    different states/offices are common (two Mike Rogers committees, #16)."""
    cache_dir = cache_dir or _cache_dir()
    with open_store(store) as store:
        limiter = limiter or Limiter(store)
        cycles = _cycles_in_range(cycle_from, cycle_to)
        query = f"committee name {name!r}, cycles {cycle_from}-{cycle_to}"
        c_params = {"mode": "committee", "cycles": ",".join(map(str, cycles))}
        pairs = [("cm", c) for c in cycles]
        conn = conn_for(cache_dir)
        try:
            snap, fresh = _snapshot(conn, pairs)
            if fresh and (cached := check_bulk_cache(
                query,
                source=SOURCE,
                searched=f"FEC committee lookup ({query})",
                store=store,
                use_cache=use_cache,
                cache_params={**c_params, "snapshot": snap},
            )) is not None:
                return cached

            indexed, failed, stale = [], {}, []
            for cyc in cycles:
                ok, err = ensure_indexed("cm", cyc, conn, cache_dir, limiter, transport=transport)
                if ok:
                    indexed.append(cyc)
                else:
                    failed[cyc] = err
                    if is_indexed(conn, "cm", cyc):
                        stale.append(cyc)
            if not indexed and not stale:
                return next(iter(failed.values()))

            key = cache_key(SOURCE, query, **c_params, snapshot=_snapshot(conn, pairs)[0])
            searched_cycles = indexed + stale
            freshness_note = _fec_freshness_caveat(conn, [("cm", c) for c in searched_cycles])
            rows = conn.execute(
                "SELECT DISTINCT cmte_id, cmte_nm, cmte_st, cmte_tp, cmte_pty, cand_id "
                "FROM fec_committees WHERE cycle IN ({}) AND UPPER(cmte_nm) LIKE ?".format(
                    ",".join("?" * len(searched_cycles))),
                [*searched_cycles, f"%{name.upper()}%"]).fetchall()
        finally:
            conn.close()

        cov = Coverage(queried=[f"cm{c}" for c in indexed] + [f"cm{c}" for c in failed],
                       responsive=[f"cm{c}" for c in indexed],
                       rate_limited=[f"cm{c}" for c, e in failed.items() if isinstance(e, RateLimited)],
                       errored={f"cm{c}": type(e).__name__ for c, e in failed.items()
                                if not isinstance(e, RateLimited)},
                       indexes=["own-index"])
        not_searched = ["committee names changed or merged outside the cycles indexed",
                        "candidates/committees never registered with the FEC"]
        probes = [Probe(source=SOURCE, endpoint=f"{BULK_BASE}/<cycle>/cm<yy>.zip",
                        query=query, params={"name": name, "cycles": ",".join(map(str, cycles))},
                        corpus="FEC committee master file (cm.txt), substring match on name",
                        result_count=len(rows), exact_match_supported=False, at=time.time())]

        caveats = ["name search is a case-insensitive SUBSTRING match"]
        if freshness_note:
            caveats.append(freshness_note)
        if not rows and stale:
            stale_err = failed[stale[0]]
            stale_err.coverage = cov
            return stale_err
        if not rows:
            if use_cache and cov.is_clean:
                try:
                    store.put(key, SOURCE, [], ttl_s=86400,
                              meta=absence_meta(probes, not_searched, caveats,
                                                "fec_committees: 0 matching committees in indexed cycles"))
                except Exception:
                    pass
            return _with_failure_detail(verified_absence(
                query, cov, f"no committee name matching {name!r} in cycles {cycle_from}-{cycle_to}",
                probes=probes, not_searched=not_searched,
                caveats=caveats), failed)

        distinct_ids = sorted({r[0] for r in rows})
        warning = (
            f"{len(distinct_ids)} DISTINCT COMMITTEE IDs matched {name!r}: "
            f"{', '.join(distinct_ids)}. Confirm which one before using it -- "
            "same-surname candidates in different states/offices file separate "
            "committees (verified case: 'Rogers for Congress' C00343863, Michigan, "
            "vs 'Mike Rogers for Congress' C00367862, Alabama)."
            if len(distinct_ids) > 1 else None)

        results = []
        for cmte_id, nm, st, tp, pty, cand_id in rows:
            rid = f"{SOURCE}:cm:{cmte_id}"
            rec_payload = {
                "committee_id": cmte_id, "committee_name": nm, "state": st,
                "committee_type": tp, "party": pty, "candidate_id": cand_id,
            }
            store.try_put_record(rid, SOURCE, query, rec_payload)
            results.append(Result(
                url=f"https://www.fec.gov/data/committee/{cmte_id}/",
                title=f"{nm} ({cmte_id})", snippet=f"{st or '?'} | {tp or '?'} | {pty or '?'}",
                source=SOURCE, engines=[SOURCE], index_origin=["own-index"],
                meta={**rec_payload, "record_id": rid,
                      "multiple_committees_warning": warning,
                      "entity_caveat": warning},
            ))
            if stale:
                results[-1].meta["stale_index_caveat"] = (
                    getattr(failed[stale[0]], "detail", "") or "stale index")
        if use_cache and cov.is_clean:
            try:
                store.put(
                    key,
                    SOURCE,
                    [r.__dict__ for r in results],
                    ttl_s=86400,
                    meta={"probes": [p.__dict__ for p in probes]},
                )
            except Exception as e:
                cov.cache_write_refused = str(e)
        return Hit(query=query, coverage=cov, results=results, probes=probes)
