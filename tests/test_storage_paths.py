"""Storage root resolution tests for `~/.proviso` and `PROVISO_*` overrides."""
import os
from pathlib import Path

import pytest

from proviso.core.archive import default_archive_path
from proviso.core.store import _resolve, default_db_path

DB_ENV = "PROVISO_DB"
ARCHIVE_ENV = "PROVISO_ARCHIVE"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv(DB_ENV, raising=False)
    monkeypatch.delenv(ARCHIVE_ENV, raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    return tmp_path


def test_fresh_install_uses_proviso_root(home):
    assert _resolve(DB_ENV, "store.db") == home / ".proviso" / "store.db"
    assert _resolve(ARCHIVE_ENV, "archive") == home / ".proviso" / "archive"


def test_explicit_env_overrides_default_roots(home):
    os.environ[DB_ENV] = "/tmp/explicit-proviso.db"
    os.environ[ARCHIVE_ENV] = "/tmp/explicit-proviso-archive"
    try:
        assert default_db_path() == Path("/tmp/explicit-proviso.db")
        assert default_archive_path() == Path("/tmp/explicit-proviso-archive")
    finally:
        os.environ.pop(DB_ENV, None)
        os.environ.pop(ARCHIVE_ENV, None)
