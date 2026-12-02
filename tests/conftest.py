"""Test isolation: a private store, and no sub-second call spacing.

Two things here are deliberately SHARED global state -- the call ledger (so
parallel workers spend one budget, not one each) and the cache. Both are right
in production and wrong in a test run, where they make the suite spend real
source budget, poison the real cache, and race itself.

The spacing delay (`min_interval_s`) is the other half. It is a politeness
pause between calls, and honouring it in tests meant a real sleep racing a real
clock: the suite passed on a quiet laptop and failed on a loaded CI runner, in
a different test each time. Zeroing it changes no assertion -- the BUDGET
WINDOWS, which are the part with meaning, are left exactly as configured, and
the two tests that assert on spacing itself opt out with @pytest.mark.real_spacing.
"""
from __future__ import annotations

from dataclasses import replace

import pytest

import proviso.core.limits as limits_mod


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "real_spacing: keep min_interval_s as configured (for tests that "
        "assert on the spacing policy itself)")


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path, monkeypatch, request):
    import proviso.core.archive as archive_mod
    import proviso.core.store as store_mod

    # A developer's own ~/.proviso/limits.conf must not change what the
    # suite asserts about the built-in policies.
    monkeypatch.setenv("PROVISO_LIMITS_FILE", str(tmp_path / "no-limits.conf"))
    monkeypatch.delenv("PROVISO_LIMITS", raising=False)

    # Clear host credentials, API tokens, and path overrides so workstation
    # env vars or ~/.config/* files never leak into unit tests.
    for var in (
        "BRAVE_API_KEY", "SERPER_API_KEY", "TAVILY_API_KEY", "SEARXNG_URL",
        "COURTLISTENER_TOKEN", "COURTLISTENER_TOKEN_FILE", "SOCRATA_APP_TOKEN",
        "SAM_API_KEY", "DATA_GOV_API_KEY", "CONGRESS_API_KEY", "NCBI_API_KEY",
        "PROVISO_DB", "PROVISO_ARCHIVE",
        "EVIDENCE_DB", "EVIDENCE_ARCHIVE", "CASCADE_DB", "CASCADE_ARCHIVE",
        "PROVISO_BROWSER_CDP", "PROVISO_ALLOWED_HOSTS", "PROVISO_BULK_DIR",
        "PROVISO_FEC_CACHE", "PROVISO_FEC_DIR",
        "PROVISO_SANCTIONS_CACHE", "PROVISO_SANCTIONS_DIR",
        "PROVISO_FARA_DIR", "PROVISO_ICIJ_DIR", "PROVISO_BROKERS_DIR",
        "PROVISO_PLUGINS_DIR", "PROVISO_ALLOW_PRIVATE_HOSTS",
        "PROVISO_MCP_EXTRACT_ROOTS", "PROVISO_SEC_UA", "PROVISO_CONTACT_EMAIL",
        "PROVISO_CONFIG_FILE", "PROVISO_ENABLED_PACKS",
    ):
        monkeypatch.delenv(var, raising=False)
    from proviso.core import env as env_mod
    for var in env_mod.LEGACY_ENV_NAMES:
        monkeypatch.delenv(var, raising=False)
    env_mod._warned.clear()
    monkeypatch.setenv("PROVISO_ENABLED_PACKS_FILE", str(tmp_path / "no-enabled-packs.json"))
    # A developer's real ~/.evidence-search or ~/.proviso must never be read.
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    store_mod._announced.clear()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))

    monkeypatch.setattr(store_mod, "DEFAULT_DB", tmp_path / "store.db")
    monkeypatch.setattr(archive_mod, "DEFAULT_ARCHIVE", tmp_path / "archive")

    # Keep every real policy -- several tests assert on them directly -- but
    # drop min_interval_s to zero. The BUDGET WINDOWS are the part with
    # meaning; the sub-second spacing is a politeness delay whose only effect
    # in a test run is a real sleep racing a real clock. Zeroing it removes the
    # race without weakening a single assertion about limits.
    if request.node.get_closest_marker("real_spacing"):
        yield
        return

    monkeypatch.setattr(
        limits_mod, "POLICIES",
        {k: replace(v, min_interval_s=0.0) for k, v in limits_mod.POLICIES.items()})
    monkeypatch.setattr(
        limits_mod, "DEFAULT_POLICY",
        replace(limits_mod.DEFAULT_POLICY, min_interval_s=0.0))
    monkeypatch.setattr(
        limits_mod, "HOST_POLICY",
        replace(limits_mod.HOST_POLICY, min_interval_s=0.0))
    yield


@pytest.fixture
def kit(tmp_path):
    """Shared `(store, limiter)` pair backed by an auto-closed temp SQLite DB."""
    from proviso.core.store import Store

    with Store(tmp_path / "kit.db") as s:
        yield s, limits_mod.Limiter(s)
