"""`proviso store migrate`: copy a legacy evidence-search store into ~/.proviso.

COPIES, never moves: the legacy directory is left exactly as it was, so a
failed or doubted migration costs nothing. What is copied is the part that
cannot be rebuilt:

  * `store.db` -- the rate-limit ledger, open gates, cache and stored records;
  * `archive/` -- the append-only evidence files and their manifest, byte for
    byte (the manifest keeps its legacy name; see archive._names);
  * the settings that live beside them in the legacy root: `limits.conf`,
    `allowed_hosts.json`, `plugins/`, the bulk indexes (`*_bulk/`) and the
    source-pack list (`enabled-beats.json`, written as `enabled-packs.json`).

Everything is staged beside the destination and renamed into place only after
every file hash and every table row count matches, so a failure leaves no
half-store behind that Proviso would then treat as the real one. It refuses
to overwrite anything: if any destination path exists, nothing is written.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import sqlite3
import secrets
from pathlib import Path
from typing import Any

from .store import LEGACY_ROOTS, find_legacy

_TABLES = (
    "cache",
    "calls",
    "records",
    "record_provenance",
    "failures",
    "blocks",
    "jobs",
    "safety_calibrations",
)
_DB_SIDECARS = ("-wal", "-shm")


class MigrationError(Exception):
    """Refused or failed; `code` is 'no-legacy', 'target-exists' or 'verify'."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _files(root: Path) -> list[Path]:
    """Regular files under `root`, relative, sorted. Symlinks are not followed."""
    out = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for n in sorted(filenames):
            p = Path(dirpath) / n
            if p.is_symlink() or not p.is_file():
                continue
            out.append(p.relative_to(root))
    return out


def _table_counts(db: Path, read_only: bool) -> dict[str, int]:
    uri = f"file:{db}?mode=ro" if read_only else f"file:{db}"
    conn = sqlite3.connect(uri, uri=True, timeout=30)
    try:
        counts = {}
        for t in _TABLES:
            try:
                counts[t] = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            except sqlite3.OperationalError:
                counts[t] = 0       # an older store without this table
        return counts
    finally:
        conn.close()


#: Root-level files copied beside the store: (legacy name, name under the new root).
_ROOT_FILES = (
    ("limits.conf", "limits.conf"),
    ("allowed_hosts.json", "allowed_hosts.json"),
    ("enabled-beats.json", "enabled-packs.json"),
)


def _legacy_root(db_src: Path | None, ar_src: Path | None) -> Path | None:
    """The legacy root directory whose settings should travel with the store."""
    home = Path.home()
    roots = [home / r for r in LEGACY_ROOTS]
    for src in (db_src, ar_src):
        if src is not None:
            for root in roots:
                if root in src.parents:
                    return root
    return next((r for r in roots if r.is_dir()), None)


def _settings(root: Path | None) -> list[tuple[Path, Path]]:
    out: list[tuple[Path, Path]] = []
    if root is None or not root.is_dir():
        return out
    for old, new in _ROOT_FILES:
        f = root / old
        if f.is_file() and not f.is_symlink():
            out.append((f, Path(new)))
    for d in sorted(root.iterdir()):
        if d.is_dir() and not d.is_symlink() and (d.name == "plugins" or d.name.endswith("_bulk")):
            out.extend((d / rel, Path(d.name) / rel) for rel in _files(d))
    return out


def plan(to: Path | None = None) -> dict[str, Any]:
    """What a migration would copy and where. Read-only; raises MigrationError."""
    dest = Path(to) if to is not None else Path.home() / ".proviso"
    db = find_legacy("PROVISO_DB", "store.db")
    ar = find_legacy("PROVISO_ARCHIVE", "archive")
    db_src = db.path if db and db.path.is_file() else None
    ar_src = ar.path if ar and ar.path.is_dir() else None
    if db_src is None and ar_src is None:
        raise MigrationError(
            "no-legacy",
            "no legacy evidence-search store found (looked at EVIDENCE_DB/CASCADE_DB, "
            "EVIDENCE_ARCHIVE/CASCADE_ARCHIVE, ~/.evidence-search, ~/.cascade-search)")

    items: list[tuple[Path, Path]] = []     # (source file, destination relative to dest)
    if db_src is not None:
        items.append((db_src, Path("store.db")))
        for suffix in _DB_SIDECARS:
            side = db_src.with_name(db_src.name + suffix)
            if side.is_file():
                items.append((side, Path("store.db" + suffix)))
    if ar_src is not None:
        items.extend((ar_src / rel, Path("archive") / rel) for rel in _files(ar_src))

    items.extend(_settings(_legacy_root(db_src, ar_src)))

    clash = sorted({str(dest / rel.parts[0]) for _, rel in items if (dest / rel.parts[0]).exists()
                    or (dest / rel.parts[0]).is_symlink()})
    # a bare store.db-wal at the target is as much a clash as store.db itself
    if db_src is not None:
        clash += [str(dest / ("store.db" + s)) for s in _DB_SIDECARS
                  if (dest / ("store.db" + s)).exists() and str(dest / ("store.db" + s)) not in clash]
    if clash:
        raise MigrationError(
            "target-exists",
            "refusing to migrate: the target already exists and would be overwritten: "
            + ", ".join(clash) + ". Nothing was written. Choose another --to, "
            "or remove the target yourself if it is empty and unwanted.")

    return {
        "from": {"db": str(db_src) if db_src else None, "archive": str(ar_src) if ar_src else None},
        "to": str(dest),
        "files": len(items),
        "bytes": sum(src.stat().st_size for src, _ in items),
        "archive_files": sum(1 for _, rel in items if rel.parts[0] == "archive"),
        "copy": [{"from": str(src), "to": str(dest / rel), "bytes": src.stat().st_size}
                 for src, rel in items],
        "tables": _table_counts(db_src, read_only=True) if db_src else {},
        "_items": items,
    }


def migrate(to: Path | None = None, dry_run: bool = False) -> dict[str, Any]:
    """Copy the legacy store; verify counts and hashes; return a report."""
    p = plan(to)
    items = p.pop("_items")
    dest = Path(p["to"])
    report = {**p, "dry_run": dry_run, "copied": False, "verified": False}
    if dry_run:
        return report

    dest.mkdir(parents=True, exist_ok=True)
    stage = dest / f".migrating-{secrets.token_hex(4)}"
    stage.mkdir()
    try:
        hashes = {}
        for src, rel in items:
            out = stage / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, out)
            hashes[rel] = _sha256(src)
        # Verify the copies byte for byte before anything is opened: opening a
        # store checkpoints its WAL and so changes the file.
        for src, rel in items:
            if _sha256(stage / rel) != hashes[rel]:
                raise MigrationError("verify", f"hash mismatch copying {src}")
        for top in sorted({rel.parts[0] for _, rel in items if len(rel.parts) > 1}):
            want = sum(1 for _, rel in items if rel.parts[0] == top)
            if len(_files(stage / top)) != want:
                raise MigrationError("verify", f"{top}/ file count mismatch after copy")
        if (stage / "store.db").exists():
            got = _table_counts(stage / "store.db", read_only=False)
            if got != report["tables"]:
                raise MigrationError(
                    "verify", f"store row counts differ: legacy {report['tables']} vs copy {got}")
            conn = sqlite3.connect(stage / "store.db")
            try:
                if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise MigrationError("verify", "copied store.db failed its integrity check")
            finally:
                conn.close()
        # Move into place; the clash check above guarantees nothing is replaced.
        for entry in sorted(stage.iterdir()):
            target = dest / entry.name
            if os.path.lexists(target):
                raise MigrationError("target-exists", f"{target} appeared during migration")
            os.rename(entry, target)
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    shutil.rmtree(stage, ignore_errors=True)
    report["copied"] = report["verified"] = True
    return report
