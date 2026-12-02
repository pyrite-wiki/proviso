"""Offline tests for live canary skips (LIVE_SKIP, needs-secret), flaky-5xx
handling and the explicit known-positive canary table (issue #94).

The first real canary run (2026-12-02) failed 13 of 36 sources, and six bulk
sources "failed" with a VerifiedAbsence in ~2 ms: their canary fell through to
the conformance probe, whose cache_dir still held the EMPTY-fixture index from
the offline checks, so they never touched live data.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from proviso.cli import main
from proviso.core import conformance
from proviso.core.registry import SourceSpec, all_specs, get_spec
from proviso.core.results import AccessBlocker, Blocker, Coverage, Hit, Result
from proviso.sources import kev as kev_src


def _dummy_spec(name: str = "dummy_canary") -> SourceSpec:
    return SourceSpec(
        name=name,
        policy_name=name,
        summary="Dummy offline canary source",
        corpus="Dummy corpus",
        not_searched=("nothing else",),
        counts=True,
        exact_match_supported=True,
    )


def _hit(source: str = "dummy_canary") -> Hit:
    return Hit(
        query="known-positive",
        coverage=Coverage(queried=[source], responsive=[source], indexes=[source]),
        results=[Result(url="https://example.org/1", title="Record", source=source)],
    )


def _blocker(mech: Blocker, source: str = "dummy_canary") -> AccessBlocker:
    return AccessBlocker(
        query="known-positive",
        coverage=Coverage(queried=[source], errored={source: mech.value}),
        mechanism=mech,
        detail=f"simulated {mech.value}",
    )


# --- LIVE_SKIP -------------------------------------------------------------

def test_live_skip_source_is_reported_skipped_without_running(tmp_path: Path, monkeypatch):
    """A LIVE_SKIP source never calls upstream and reports status `skipped`, not a pass."""
    monkeypatch.setitem(conformance.LIVE_SKIP, "dummy_canary", "dataset too heavy for a runner")
    calls = 0

    def _ep(s, L):
        nonlocal calls
        calls += 1
        return _hit()

    res = conformance._run_live_canary(_dummy_spec(), _ep, tmp_path)
    assert calls == 0
    assert res["live_canary_ok"] is None
    assert res["live_status"] == "skipped"
    assert res["live_failure_kind"] == "skipped"
    assert res["live_skip_reason"] == "dataset too heavy for a runner"


def test_cli_live_skip_prints_skip_exits_0_and_reports_status(tmp_path: Path, monkeypatch, capsys):
    """`plugin check <src> --live` on a LIVE_SKIP source: [SKIP], exit 0, report says skipped."""
    monkeypatch.setitem(conformance.LIVE_SKIP, "kev", "test: deliberately skipped")
    real_search = kev_src.search

    def _search(query, *a, **kw):
        if query == "Ivanti":  # the live canary query; offline checks use "probe"
            pytest.fail("skipped canary ran")
        return real_search(query, *a, **kw)

    monkeypatch.setattr(kev_src, "search", _search)
    report = tmp_path / "report.json"
    rc = main(["plugin", "check", "kev", "--live", "--report", str(report)])
    out = capsys.readouterr()
    assert rc == 0
    assert "[SKIP] kev" in out.out
    assert "SKIPPED: test: deliberately skipped" in out.out
    assert "not counted as passes" in out.err
    rows = json.loads(report.read_text(encoding="utf-8"))
    assert rows[0]["live_status"] == "skipped"
    assert rows[0]["live_skip_reason"] == "test: deliberately skipped"
    assert rows[0]["live_failure_kind"] == "skipped"


def test_check_source_skip_keeps_live_check_out_of_checks(monkeypatch):
    """A skip neither adds a passing `live_canary_ok` check nor an error."""
    monkeypatch.setitem(conformance.LIVE_SKIP, "kev", "test skip")
    rep = conformance.check_source("kev", live=True)
    assert "live_canary_ok" not in rep["checks"]
    assert rep["live_skipped"] == "test skip"
    assert rep["passed"] is True
    assert rep["errors"] == []


# --- needs-secret ------------------------------------------------------------

def test_courtlistener_auth_required_without_token_is_needs_secret(tmp_path: Path, monkeypatch):
    """No COURTLISTENER_TOKEN + auth-required -> explicit `needs-secret` skip, not `blocked`."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "no-config"))
    spec = get_spec("courtlistener")
    monkeypatch.setattr(
        conformance, "_invoke_live_canary",
        lambda *a, **kw: _blocker(Blocker.AUTH_WALL, "courtlistener"),
    )
    res = conformance._run_live_canary(spec, lambda s, L: None, tmp_path)
    assert res["live_canary_ok"] is None
    assert res["live_status"] == "needs-secret"
    assert res["live_failure_kind"] == "needs-secret"
    assert "COURTLISTENER_TOKEN" in res["live_outcome"]
    assert "COURTLISTENER_TOKEN" in res["live_skip_reason"]


def test_courtlistener_auth_required_with_token_is_hard_blocked(tmp_path: Path, monkeypatch):
    """With a token set, auth-required means a bad/revoked token: hard `blocked`."""
    monkeypatch.setenv("COURTLISTENER_TOKEN", "revoked-token")
    spec = get_spec("courtlistener")
    monkeypatch.setattr(
        conformance, "_invoke_live_canary",
        lambda *a, **kw: _blocker(Blocker.AUTH_WALL, "courtlistener"),
    )
    res = conformance._run_live_canary(spec, lambda s, L: None, tmp_path)
    assert res["live_canary_ok"] is False
    assert res["live_status"] == "fail"
    assert res["live_failure_kind"] == "blocked"


def test_auth_required_on_source_without_secret_entry_is_blocked(tmp_path: Path):
    res = conformance._run_live_canary(
        _dummy_spec(), lambda s, L: _blocker(Blocker.AUTH_WALL), tmp_path
    )
    assert res["live_failure_kind"] == "blocked"


def test_cli_needs_secret_exits_0(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "no-config"))
    real = conformance._invoke_live_canary

    def _fake(spec, *a, **kw):
        if spec.name == "courtlistener":
            return _blocker(Blocker.AUTH_WALL, "courtlistener")
        return real(spec, *a, **kw)

    monkeypatch.setattr(conformance, "_invoke_live_canary", _fake)
    report = tmp_path / "r.json"
    rc = main(["plugin", "check", "courtlistener", "--live", "--report", str(report)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[SKIP] courtlistener" in out
    rows = json.loads(report.read_text(encoding="utf-8"))
    assert rows[0]["live_status"] == "needs-secret"
    assert rows[0]["passed"] is True


# --- flaky 5xx ---------------------------------------------------------------

def test_crtsh_5xx_retries_after_long_sleep_and_reports_transient(tmp_path: Path, monkeypatch):
    slept: list[float] = []
    monkeypatch.setattr(conformance, "_sleep", lambda secs: slept.append(secs))
    calls = 0

    def _fake(*a, **kw):
        nonlocal calls
        calls += 1
        return _blocker(Blocker.SERVER_ERROR, "crtsh")

    monkeypatch.setattr(conformance, "_invoke_live_canary", _fake)
    res = conformance._run_live_canary(get_spec("crtsh"), lambda s, L: None, tmp_path)
    assert calls == 2
    assert slept == [conformance.LIVE_5XX_RETRY_SLEEP_S]
    assert res["live_failure_kind"] == "transient"
    assert res["live_status"] == "transient"


def test_crtsh_5xx_then_hit_passes(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(conformance, "_sleep", lambda secs: None)
    outs = iter([_blocker(Blocker.SERVER_ERROR, "crtsh"), _hit("crtsh")])
    monkeypatch.setattr(conformance, "_invoke_live_canary", lambda *a, **kw: next(outs))
    res = conformance._run_live_canary(get_spec("crtsh"), lambda s, L: None, tmp_path)
    assert res["live_canary_ok"] is True
    assert res["live_status"] == "pass"


def test_network_unreachable_stays_transient_alongside_new_branches(tmp_path: Path, monkeypatch):
    """#97's NETWORK -> transient survives the needs-secret / flaky-5xx branches."""
    slept: list[float] = []
    monkeypatch.setattr(conformance, "_sleep", lambda secs: slept.append(secs))
    res = conformance._run_live_canary(
        _dummy_spec(), lambda s, L: _blocker(Blocker.NETWORK), tmp_path
    )
    assert slept == [conformance.LIVE_TRANSIENT_RETRY_SLEEP_S]
    assert res["live_failure_kind"] == "transient"


def test_5xx_on_other_sources_stays_hard_blocked(tmp_path: Path, monkeypatch):
    slept: list[float] = []
    monkeypatch.setattr(conformance, "_sleep", lambda secs: slept.append(secs))
    res = conformance._run_live_canary(
        _dummy_spec(), lambda s, L: _blocker(Blocker.SERVER_ERROR), tmp_path
    )
    assert slept == []
    assert res["live_failure_kind"] == "blocked"


# --- explicit known-positive canaries ----------------------------------------

def test_every_shipped_source_has_an_explicit_live_canary():
    """No shipped source may fall back to its conformance probe (designed to miss)."""
    missing = [
        s.name for s in all_specs(include_optional=True)
        if not conformance.has_explicit_live_canary(s)
    ]
    assert missing == [], f"add these to LIVE_CANARY_PROBES or LIVE_SKIP: {missing}"


def test_live_tables_reference_real_sources():
    names = {s.name for s in all_specs(include_optional=True)}
    for table in (conformance.LIVE_CANARY_PROBES, conformance.LIVE_SKIP,
                  conformance.LIVE_NEEDS_SECRET, conformance.LIVE_TRANSIENT_5XX):
        assert set(table) <= names
    assert conformance._DIRECT_CANARIES <= names


@pytest.mark.parametrize("name", ["fara", "brokers", "exclusions", "sanctions", "icij", "fec"])
def test_bulk_canary_uses_fresh_live_dir_not_fixture_index(name, tmp_path: Path, monkeypatch):
    """Bulk canaries get a cache_dir under the fresh live dir, with valid options."""
    import proviso.core.investigate as inv

    seen: dict = {}

    def _fake_invoke(spec, query, *, extra=None, **kw):
        seen["query"] = query
        seen["extra"] = dict(extra or {})
        return _hit(name)

    monkeypatch.setattr(inv, "invoke_source_spec", _fake_invoke)
    # Simulate the leftover empty-fixture index the offline checks used to leave behind.
    (tmp_path / name).mkdir()
    (tmp_path / name / "index.db").write_text("fixture")

    res = conformance._run_live_canary(get_spec(name), lambda s, L: pytest.fail("fell back"), tmp_path)
    assert res["live_status"] == "pass"
    cache_dir = Path(seen["extra"]["cache_dir"])
    assert cache_dir.parent == tmp_path / "live"
    assert not cache_dir.exists() or not any(cache_dir.iterdir())


@pytest.mark.parametrize("name", sorted(conformance.LIVE_CANARY_PROBES))
def test_live_canary_probe_options_validate_against_spec(name, tmp_path: Path, monkeypatch):
    """Every canary's options pass the source's own option validation (no live call)."""
    from proviso.core import investigate as inv
    from proviso.core.registry import include_optional_plugins

    with include_optional_plugins():
        spec = get_spec(name, include_optional=True)
    assert spec is not None
    probe = conformance.LIVE_CANARY_PROBES[name]
    opts = {
        k: (v.replace("{live_dir}", str(tmp_path)) if isinstance(v, str) else v)
        for k, v in probe.options.items()
    }
    allowed = spec.allowed_option_keys() if hasattr(spec, "allowed_option_keys") else set(spec.resolved_options())
    assert inv._unknown_opts_error(name, probe.query, opts, allowed) is None
    _, err = inv._coerce_spec_options(spec, probe.query, opts, label=name)
    assert err is None
