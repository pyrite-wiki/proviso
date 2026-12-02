"""Legacy evidence-search store fallback, notice, `store migrate`, and `doctor`.

Why this exists: a rename that silently starts an EMPTY store loses the
rate-limit ledger (so the next parallel run walks into upstream 429s) and the
open human gates. Whenever a legacy store exists and no Proviso store does,
Proviso must use the legacy one in place and say so, never start fresh.

Every test runs under a throwaway HOME (see conftest); nothing here reads or
writes a real ~/.evidence-search or ~/.proviso.
"""
from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest

from proviso import cli
from proviso.core import archive as arch
from proviso.core import migrate as mig
from proviso.core import store as store_mod
from proviso.core.store import Store, resolve_location

DB, AR = "PROVISO_DB", "PROVISO_ARCHIVE"


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir(exist_ok=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: h))
    return h


def _touch(p: Path, text="x") -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


# --- precedence, one test per step ---------------------------------------

def test_1_proviso_env_beats_everything(home, monkeypatch):
    _touch(home / ".proviso" / "store.db")
    _touch(home / ".evidence-search" / "store.db")
    monkeypatch.setenv("EVIDENCE_DB", "/legacy/env.db")
    monkeypatch.setenv(DB, "/explicit/new.db")
    loc = resolve_location(DB, "store.db")
    assert loc.path == Path("/explicit/new.db") and not loc.legacy


def test_2_existing_proviso_store_beats_legacy_env_and_dirs(home, monkeypatch):
    _touch(home / ".proviso" / "store.db")
    _touch(home / ".evidence-search" / "store.db")
    monkeypatch.setenv("EVIDENCE_DB", "/legacy/env.db")
    monkeypatch.setenv("CASCADE_DB", "/older/env.db")
    loc = resolve_location(DB, "store.db")
    assert loc.path == home / ".proviso" / "store.db" and not loc.legacy


def test_3_evidence_env_beats_cascade_env_and_dirs(home, monkeypatch):
    _touch(home / ".evidence-search" / "store.db")
    monkeypatch.setenv("EVIDENCE_DB", "/e/env.db")
    monkeypatch.setenv("CASCADE_DB", "/c/env.db")
    loc = resolve_location(DB, "store.db")
    assert loc.path == Path("/e/env.db") and loc.legacy


def test_4_cascade_env_beats_legacy_dirs(home, monkeypatch):
    _touch(home / ".evidence-search" / "store.db")
    monkeypatch.setenv("CASCADE_DB", "/c/env.db")
    loc = resolve_location(DB, "store.db")
    assert loc.path == Path("/c/env.db") and loc.legacy


def test_5_evidence_search_dir_beats_cascade_search_dir(home):
    _touch(home / ".evidence-search" / "store.db")
    _touch(home / ".cascade-search" / "store.db")
    loc = resolve_location(DB, "store.db")
    assert loc.path == home / ".evidence-search" / "store.db" and loc.legacy


def test_6_cascade_search_dir_used_when_it_is_the_only_one(home):
    _touch(home / ".cascade-search" / "store.db")
    loc = resolve_location(DB, "store.db")
    assert loc.path == home / ".cascade-search" / "store.db" and loc.legacy


def test_7_nothing_found_creates_proviso(home):
    loc = resolve_location(DB, "store.db")
    assert loc.path == home / ".proviso" / "store.db" and not loc.legacy
    assert not (home / ".proviso").exists()      # resolving creates nothing


def test_archive_follows_the_same_precedence(home, monkeypatch):
    (home / ".evidence-search" / "archive").mkdir(parents=True)
    assert resolve_location(AR, "archive").path == home / ".evidence-search" / "archive"
    monkeypatch.setenv("EVIDENCE_ARCHIVE", "/e/arch")
    assert resolve_location(AR, "archive").path == Path("/e/arch")
    (home / ".proviso" / "archive").mkdir(parents=True)
    assert resolve_location(AR, "archive").path == home / ".proviso" / "archive"


# --- the property: never a silent empty store ------------------------------

def _legacy_store(home: Path, root=".evidence-search") -> Path:
    db = home / root / "store.db"
    db.parent.mkdir(parents=True, exist_ok=True)
    with Store(db) as s:
        s.conn.execute("INSERT INTO calls(source, at) VALUES ('sec', 1.0), ('sec', 2.0)")
        s.conn.execute(
            "INSERT INTO jobs(token, source, state, payload, created_at, updated_at) "
            "VALUES ('g1', 'oscn', 'awaiting_human', '{}', 1.0, 1.0)")
    return db


def test_legacy_store_is_used_in_place_with_one_notice(home, monkeypatch, capsys):
    db = _legacy_store(home)
    monkeypatch.setattr(store_mod, "DEFAULT_DB", store_mod._INITIAL_DEFAULT_DB)
    before = db.stat().st_mtime_ns
    assert store_mod.default_db_path() == db
    assert store_mod.default_db_path() == db          # second call: no second notice
    err = capsys.readouterr().err
    assert err.count("legacy evidence-search store") == 1
    assert str(home / ".evidence-search") in err
    assert "proviso store migrate" in err
    assert not (home / ".proviso").exists()           # no empty store started
    assert db.stat().st_mtime_ns == before


def test_ledger_and_gates_survive_through_the_legacy_path(home, monkeypatch, capsys):
    _legacy_store(home)
    monkeypatch.setattr(store_mod, "DEFAULT_DB", store_mod._INITIAL_DEFAULT_DB)
    with Store() as s:
        assert s.conn.execute("SELECT COUNT(*) FROM calls").fetchone()[0] == 2
        assert s.conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 1
    assert not (home / ".proviso").exists()


def test_no_notice_for_a_proviso_store(home, monkeypatch, capsys):
    _touch(home / ".proviso" / "store.db")
    _touch(home / ".evidence-search" / "store.db")
    monkeypatch.setattr(store_mod, "DEFAULT_DB", store_mod._INITIAL_DEFAULT_DB)
    store_mod.default_db_path()
    assert capsys.readouterr().err == ""


def test_legacy_archive_keeps_one_manifest_chain(home, monkeypatch, capsys):
    legacy = home / ".evidence-search" / "archive"
    legacy.mkdir(parents=True)
    old = "2026-01-01 00:00:00\ta.txt\t" + arch.sha256_bytes(b"old") + "\t3\tget\thttp://x\n"
    (legacy / arch.LEGACY_MANIFEST).write_text(old)
    (legacy / "a.txt").write_bytes(b"old")
    monkeypatch.setattr(arch, "DEFAULT_ARCHIVE", arch._INITIAL_DEFAULT_ARCHIVE)
    rec = arch.archive(b"new", "b.txt", "http://y", "get")
    assert Path(rec["path"]).parent == legacy
    assert not (legacy / arch.MANIFEST).exists()      # no second manifest started
    rep = arch.verify()
    assert (rep["entries"], rep["ok"], rep["unrecorded"]) == (2, 2, [])
    assert capsys.readouterr().err.count("legacy evidence-search store") == 1


# --- store migrate ---------------------------------------------------------

def _legacy_archive(home: Path) -> Path:
    a = home / ".evidence-search" / "archive"
    a.mkdir(parents=True, exist_ok=True)
    (a / "doc.txt").write_bytes(b"evidence")
    (a / "sub").mkdir()
    (a / "sub" / "n.bin").write_bytes(b"\x00\x01")
    line = "t\tdoc.txt\t" + arch.sha256_bytes(b"evidence") + "\t8\tget\tu\n"
    (a / arch.LEGACY_MANIFEST).write_text(line)
    return a


def test_migrate_dry_run_writes_nothing(home):
    db = _legacy_store(home)
    _legacy_archive(home)
    rep = mig.migrate(dry_run=True)
    assert rep["dry_run"] and not rep["copied"]
    assert rep["tables"]["calls"] == 2 and rep["tables"]["jobs"] == 1
    assert rep["archive_files"] == 3
    assert not (home / ".proviso").exists()
    assert db.exists()


def test_migrate_copies_verifies_and_leaves_legacy_untouched(home):
    db = _legacy_store(home)
    a = _legacy_archive(home)
    legacy_hash = {p: mig._sha256(p) for p in a.rglob("*") if p.is_file()}
    rep = mig.migrate()
    assert rep["copied"] and rep["verified"]
    dest = home / ".proviso"
    with sqlite3.connect(dest / "store.db") as c:
        assert c.execute("SELECT COUNT(*) FROM calls").fetchone()[0] == 2
        assert c.execute("SELECT state FROM jobs WHERE token='g1'").fetchone()[0] == "awaiting_human"
    for p, h in legacy_hash.items():
        assert mig._sha256(dest / "archive" / p.relative_to(a)) == h
        assert p.exists()                             # copied, not moved
    assert db.exists()
    assert not [p for p in dest.iterdir() if p.name.startswith(".migrating")]
    assert arch.verify(dest / "archive")["ok"] == 1


def test_after_migrate_proviso_uses_the_new_store_silently(home, monkeypatch, capsys):
    _legacy_store(home)
    mig.migrate()
    monkeypatch.setattr(store_mod, "DEFAULT_DB", store_mod._INITIAL_DEFAULT_DB)
    assert store_mod.default_db_path() == home / ".proviso" / "store.db"
    assert capsys.readouterr().err == ""


def test_migrate_custom_target(home, tmp_path):
    _legacy_store(home)
    target = tmp_path / "elsewhere"
    rep = mig.migrate(to=target)
    assert rep["verified"] and (target / "store.db").is_file()
    assert not (home / ".proviso").exists()


def test_migrate_refuses_when_target_exists_and_writes_nothing(home):
    _legacy_store(home)
    _touch(home / ".proviso" / "store.db", "precious")
    with pytest.raises(mig.MigrationError) as e:
        mig.migrate()
    assert e.value.code == "target-exists"
    assert (home / ".proviso" / "store.db").read_text() == "precious"
    assert sorted(p.name for p in (home / ".proviso").iterdir()) == ["store.db"]


def test_migrate_refuses_existing_archive_target(home):
    _legacy_archive(home)
    (home / ".proviso" / "archive").mkdir(parents=True)
    with pytest.raises(mig.MigrationError) as e:
        mig.migrate(dry_run=True)
    assert e.value.code == "target-exists"


def test_migrate_without_a_legacy_store_says_so(home):
    with pytest.raises(mig.MigrationError) as e:
        mig.migrate()
    assert e.value.code == "no-legacy"


def test_migrate_failed_verification_leaves_no_half_store(home, monkeypatch):
    _legacy_store(home)
    monkeypatch.setattr(mig, "_table_counts",
                        lambda db, read_only: {"calls": 99} if not read_only else {"calls": 2})
    with pytest.raises(mig.MigrationError) as e:
        mig.migrate()
    assert e.value.code == "verify"
    assert not (home / ".proviso" / "store.db").exists()
    assert not any(p.name.startswith(".migrating") for p in (home / ".proviso").iterdir())


def test_migrate_cli_exit_codes_and_output(home, capsys):
    assert cli.main(["store", "migrate"]) == cli.EXIT_NO_LOCAL_DATA
    _legacy_store(home)
    assert cli.main(["--json", "store", "migrate", "--dry-run"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["dry_run"] is True and rep["tables"]["calls"] == 2
    assert not (home / ".proviso").exists()
    assert cli.main(["store", "migrate"]) == 0
    assert (home / ".proviso" / "store.db").exists()
    assert cli.main(["store", "migrate"]) == cli.EXIT_USAGE    # target now exists


# --- doctor ----------------------------------------------------------------

def test_doctor_reports_store_in_use_and_why(home, monkeypatch, capsys):
    from proviso.core import doctor
    _legacy_store(home)
    monkeypatch.setattr(store_mod, "DEFAULT_DB", store_mod._INITIAL_DEFAULT_DB)
    rep = doctor.collect_diagnostics()
    assert rep["storage"]["db_path"] == str(home / ".evidence-search" / "store.db")
    assert rep["storage"]["db_legacy"] is True
    assert "legacy" in rep["storage"]["db_why"]
    assert "legacy evidence-search store" in doctor.format_doctor_report(rep)
    assert capsys.readouterr().err == ""          # doctor reads; the report is its notice
    assert not (home / ".proviso").exists()


def test_doctor_names_env_override(home, monkeypatch):
    from proviso.core import doctor
    monkeypatch.setenv(DB, str(home / "x.db"))
    rep = doctor.collect_diagnostics()
    assert rep["storage"]["db_why"] == "PROVISO_DB is set"


# --- settings that live beside the store --------------------------------------

def _legacy_settings(home: Path) -> Path:
    root = home / ".evidence-search"
    _touch(root / "limits.conf", "courtlistener = 7/min\n")
    _touch(root / "allowed_hosts.json", '{"records.example.gov": "county records"}')
    _touch(root / "enabled-beats.json", '["us-state-local"]')
    _touch(root / "plugins" / "us-state-local" / "my_portal.json", '{"name": "my_portal"}')
    _touch(root / "fec_bulk" / "index.db", "not really sqlite")
    _touch(root / "sanctions_bulk" / "sub" / "x.csv", "a,b")
    return root


def test_migrate_dry_run_lists_every_file(home, capsys):
    _legacy_store(home)
    root = _legacy_settings(home)
    rep = mig.migrate(dry_run=True)
    dests = {Path(c["to"]).relative_to(home / ".proviso").as_posix() for c in rep["copy"]}
    assert {"store.db", "limits.conf", "allowed_hosts.json", "enabled-packs.json",
            "plugins/us-state-local/my_portal.json", "fec_bulk/index.db",
            "sanctions_bulk/sub/x.csv"} <= dests
    assert not (home / ".proviso").exists()
    assert cli.main(["store", "migrate", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert str(root / "limits.conf") in out and "enabled-packs.json" in out
    assert "fec_bulk/index.db" in out


def test_migrate_copies_and_verifies_settings(home):
    _legacy_store(home)
    root = _legacy_settings(home)
    rep = mig.migrate()
    assert rep["verified"]
    dest = home / ".proviso"
    for rel_old, rel_new in [("limits.conf", "limits.conf"),
                             ("allowed_hosts.json", "allowed_hosts.json"),
                             ("enabled-beats.json", "enabled-packs.json"),
                             ("plugins/us-state-local/my_portal.json",
                              "plugins/us-state-local/my_portal.json"),
                             ("fec_bulk/index.db", "fec_bulk/index.db"),
                             ("sanctions_bulk/sub/x.csv", "sanctions_bulk/sub/x.csv")]:
        assert mig._sha256(dest / rel_new) == mig._sha256(root / rel_old), rel_new
        assert (root / rel_old).exists()                       # copied, not moved
    assert not (dest / "enabled-beats.json").exists()          # written under the new name


def test_migrate_refuses_when_a_settings_target_exists(home):
    _legacy_store(home)
    _legacy_settings(home)
    _touch(home / ".proviso" / "limits.conf", "mine")
    with pytest.raises(mig.MigrationError) as e:
        mig.migrate()
    assert e.value.code == "target-exists"
    assert (home / ".proviso" / "limits.conf").read_text() == "mine"
    assert not (home / ".proviso" / "store.db").exists()


def test_migrate_settings_failed_verification_leaves_nothing(home, monkeypatch):
    _legacy_store(home)
    _legacy_settings(home)
    real = mig._sha256
    def flaky(path):
        return "bad" if Path(path).name == "limits.conf" and ".migrating" in str(path) else real(path)
    monkeypatch.setattr(mig, "_sha256", flaky)
    with pytest.raises(mig.MigrationError) as e:
        mig.migrate()
    assert e.value.code == "verify"
    assert not (home / ".proviso" / "limits.conf").exists()


def test_old_enabled_beats_file_is_still_read(home, monkeypatch):
    from proviso.core import registry
    monkeypatch.delenv("PROVISO_ENABLED_PACKS_FILE", raising=False)
    monkeypatch.delenv("PROVISO_ENABLED_PACKS", raising=False)
    _touch(home / ".proviso" / "enabled-beats.json", '["us-state-local"]')
    assert "us-state-local" in registry.enabled_packs()
    _touch(home / ".proviso" / "enabled-packs.json", '["courts-legal"]')
    assert registry.enabled_packs() == {"courts-legal"}        # the new name wins


def test_notice_names_the_removal_release(home, monkeypatch, capsys):
    _legacy_store(home)
    monkeypatch.setattr(store_mod, "DEFAULT_DB", store_mod._INITIAL_DEFAULT_DB)
    store_mod.default_db_path()
    err = capsys.readouterr().err
    assert "legacy store support is removed in 0.3.0; run `proviso store migrate`" in err
