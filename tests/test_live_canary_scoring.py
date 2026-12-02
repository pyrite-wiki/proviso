"""Offline tests for live canary outcome scoring, transient retry, and CLI reporting."""
from __future__ import annotations

import json
from pathlib import Path

from proviso.cli import EXIT_INTERNAL_ERROR, main
from proviso.core import conformance
from proviso.core.registry import SourceSpec, get_spec
from proviso.core.results import (
    AccessBlocker,
    Blocker,
    Coverage,
    Hit,
    Probe,
    RateLimited,
    Result,
    VerifiedAbsence,
)
from proviso.sources import kev as kev_src


def _clean_coverage(source: str = "dummy_canary") -> Coverage:
    return Coverage(queried=[source], responsive=[source], indexes=[source])


def _make_hit(source: str = "dummy_canary", count: int = 1) -> Hit:
    results = [
        Result(url=f"https://example.org/{i}", title=f"Record {i}", source=source)
        for i in range(count)
    ]
    return Hit(query="known-positive", coverage=_clean_coverage(source), results=results)


def _make_absence(source: str = "dummy_canary") -> VerifiedAbsence:
    return VerifiedAbsence(
        query="known-positive",
        coverage=_clean_coverage(source),
        searched=source,
        probes=[Probe(source=source, query="known-positive", result_count=0)],
        not_searched=["other corpora"],
    )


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


def test_live_canary_hit_with_one_result_passes(tmp_path: Path):
    """A Hit with >=1 result passes live scoring with live_failure_kind=None.

    The old scoring used `isinstance(out, (Hit, VerifiedAbsence))` without checking
    result count or failure kind, so a passing Hit and a drift-induced absence or
    empty Hit looked identical.
    """
    spec = _dummy_spec()
    res = conformance._run_live_canary(spec, lambda s, L: _make_hit(count=1), tmp_path)
    assert res["live_canary_ok"] is True
    assert res["live_failure_kind"] is None
    assert res["live_outcome"] == "Hit (1 hits)"
    assert isinstance(res["live_elapsed_ms"], int)


def test_live_canary_hit_below_min_results_fails_as_drift(tmp_path: Path):
    """A Hit with fewer than min_results fails as drift-suspected.

    The old scoring only checked `isinstance(out, Hit)`, so an upstream schema change
    that produced an empty Hit (0 results) still scored OK and hid drift.
    """
    spec = _dummy_spec()
    res_empty = conformance._run_live_canary(spec, lambda s, L: _make_hit(count=0), tmp_path)
    assert res_empty["live_canary_ok"] is False
    assert res_empty["live_failure_kind"] == "drift-suspected"
    assert res_empty["live_outcome"] == "Hit (0 hits)"

    res_short = conformance._run_live_canary(
        spec, lambda s, L: _make_hit(count=1), tmp_path, min_results=2
    )
    assert res_short["live_canary_ok"] is False
    assert res_short["live_failure_kind"] == "drift-suspected"


def test_live_canary_verified_absence_on_known_positive_fails_as_drift(tmp_path: Path, monkeypatch):
    """A VerifiedAbsence on a known-positive canary query fails with drift-suspected.

    The old scoring ended with `ok = isinstance(out, (Hit, VerifiedAbsence))`, which
    scored a drift-induced VerifiedAbsence on a known positive (like kev 'Ivanti') as
    OK and silently masked upstream schema drift.
    """
    spec = get_spec("kev")
    assert spec is not None
    monkeypatch.setattr(kev_src, "search", lambda *a, **kw: _make_absence("kev"))

    res = conformance._run_live_canary(spec, lambda s, L: _make_absence("kev"), tmp_path)
    assert res["live_canary_ok"] is False
    assert res["live_failure_kind"] == "drift-suspected"
    assert res["live_outcome"] == "VerifiedAbsence"


def test_live_canary_expect_absence_source_passes_on_absence(tmp_path: Path, monkeypatch):
    """A source explicitly listed in EXPECT_ABSENCE passes when it returns VerifiedAbsence.

    Previously every VerifiedAbsence passed implicitly (`isinstance(out, (Hit, VerifiedAbsence))`),
    hiding real drift; now only sources explicitly opt-in via EXPECT_ABSENCE may pass on absence.
    """
    spec = _dummy_spec("sentinel_negative")
    monkeypatch.setitem(
        conformance.EXPECT_ABSENCE,
        "sentinel_negative",
        "canary query intentionally probes a known-absent sentinel",
    )

    res = conformance._run_live_canary(
        spec, lambda s, L: _make_absence("sentinel_negative"), tmp_path
    )
    assert res["live_canary_ok"] is True
    assert res["live_failure_kind"] is None
    assert res["live_outcome"] == "VerifiedAbsence"


def test_live_canary_rate_limited_then_hit_passes_after_single_retry(tmp_path: Path, monkeypatch):
    """RateLimited followed by Hit sleeps once (5s) and passes on the single retry.

    The old canary had no transient classification or retry, and the workflow masked all
    failures with `continue-on-error: true`, making it impossible to separate brief upstream
    throttling from real schema drift.
    """
    slept: list[float] = []
    monkeypatch.setattr(conformance, "_sleep", lambda secs: slept.append(secs))

    outcomes = iter([
        RateLimited(
            query="known-positive",
            coverage=Coverage(queried=["dummy_canary"], rate_limited=["dummy_canary"]),
            source="dummy_canary",
            retry_after_s=5,
        ),
        _make_hit(count=1),
    ])
    calls = 0

    def _ep(s, L):
        nonlocal calls
        calls += 1
        return next(outcomes)

    res = conformance._run_live_canary(_dummy_spec(), _ep, tmp_path)
    assert calls == 2
    assert slept == [5.0]
    assert res["live_canary_ok"] is True
    assert res["live_failure_kind"] is None
    assert res["live_outcome"] == "Hit (1 hits)"


def test_live_canary_rate_limited_twice_reports_transient(tmp_path: Path, monkeypatch):
    """RateLimited on both attempts sleeps once and reports live_failure_kind='transient'.

    Without distinguishing transient rate limits from schema drift (and with the old workflow
    ignoring all failures via `continue-on-error: true`), weekly canaries could not fail on
    drift without paging on temporary upstream throttling.
    """
    slept: list[float] = []
    monkeypatch.setattr(conformance, "_sleep", lambda secs: slept.append(secs))
    calls = 0

    def _ep(s, L):
        nonlocal calls
        calls += 1
        return RateLimited(
            query="known-positive",
            coverage=Coverage(queried=["dummy_canary"], rate_limited=["dummy_canary"]),
            source="dummy_canary",
            retry_after_s=10,
        )

    res = conformance._run_live_canary(_dummy_spec(), _ep, tmp_path)
    assert calls == 2
    assert slept == [5.0]
    assert res["live_canary_ok"] is False
    assert res["live_failure_kind"] == "transient"
    assert res["live_outcome"] == "RateLimited"


def test_live_canary_timeout_is_transient_and_other_blocker_is_blocked(tmp_path: Path, monkeypatch):
    """AccessBlocker(TIMEOUT) retries once as transient; non-timeout AccessBlocker fails as blocked.

    The old canary returned no `live_failure_kind`, collapsing transient timeouts, WAF blocks,
    and drift into undifferentiated outcomes ignored by `continue-on-error: true`.
    """
    slept: list[float] = []
    monkeypatch.setattr(conformance, "_sleep", lambda secs: slept.append(secs))

    timeout_calls = 0

    def _timeout_ep(s, L):
        nonlocal timeout_calls
        timeout_calls += 1
        return AccessBlocker(
            query="known-positive",
            coverage=Coverage(queried=["dummy_canary"], errored={"dummy_canary": "timeout"}),
            mechanism=Blocker.TIMEOUT,
            detail="read timed out",
        )

    res_timeout = conformance._run_live_canary(_dummy_spec(), _timeout_ep, tmp_path)
    assert timeout_calls == 2
    assert slept == [5.0]
    assert res_timeout["live_canary_ok"] is False
    assert res_timeout["live_failure_kind"] == "transient"

    slept.clear()
    blocked_calls = 0

    def _blocked_ep(s, L):
        nonlocal blocked_calls
        blocked_calls += 1
        return AccessBlocker(
            query="known-positive",
            coverage=Coverage(queried=["dummy_canary"], errored={"dummy_canary": "403"}),
            mechanism=Blocker.FORBIDDEN,
            detail="HTTP 403",
        )

    res_blocked = conformance._run_live_canary(_dummy_spec(), _blocked_ep, tmp_path)
    assert blocked_calls == 1
    assert slept == []
    assert res_blocked["live_canary_ok"] is False
    assert res_blocked["live_failure_kind"] == "blocked"


def test_live_canary_exception_reports_exception_without_retry(tmp_path: Path, monkeypatch):
    """An unhandled exception during a canary run fails immediately with live_failure_kind='exception'.

    The old exception handler returned no `live_failure_kind` and the workflow's `continue-on-error`
    silently swallowed crashes alongside schema drift.
    """
    slept: list[float] = []
    monkeypatch.setattr(conformance, "_sleep", lambda secs: slept.append(secs))
    calls = 0

    def _boom(s, L):
        nonlocal calls
        calls += 1
        raise RuntimeError("parser exploded on drifted payload")

    res = conformance._run_live_canary(_dummy_spec(), _boom, tmp_path)
    assert calls == 1
    assert slept == []
    assert res["live_canary_ok"] is False
    assert res["live_failure_kind"] == "exception"
    assert "RuntimeError" in res["live_outcome"]
    assert "parser exploded" in res["live_outcome"]


def test_cli_plugin_check_live_report_exits_1_on_drift_and_0_on_transient(
    tmp_path: Path, monkeypatch, capsys
):
    """CLI `plugin check <src> --live --report` writes JSON, exits 1 on drift, and exits 0 on transient-only.

    Previously `VerifiedAbsence` passed live scoring (hiding drift behind exit 0), there was no
    `--report` artifact for CI alerting, and transient upstream outages could not be separated
    from hard drift/block/exception failures.
    """
    monkeypatch.setattr(conformance, "_sleep", lambda secs: None)
    real_kev_search = kev_src.search

    # 1. Drift-suspected (VerifiedAbsence on known-positive 'Ivanti') -> exit 1 + JSON report
    def _kev_drift(query, *args, **kwargs):
        if query == "Ivanti":
            return _make_absence("kev")
        return real_kev_search(query, *args, **kwargs)

    monkeypatch.setattr(kev_src, "search", _kev_drift)
    drift_report = tmp_path / "drift-report.json"
    rc_drift = main(["plugin", "check", "kev", "--live", "--report", str(drift_report)])
    assert rc_drift == 1
    assert drift_report.is_file()
    rows = json.loads(drift_report.read_text(encoding="utf-8"))
    assert len(rows) == 1
    assert set(rows[0].keys()) == {
        "name", "passed", "live_status", "live_outcome", "live_failure_kind", "live_skip_reason", "errors",
    }
    assert rows[0]["live_status"] == "fail"
    assert rows[0]["name"] == "kev"
    assert rows[0]["passed"] is False
    assert rows[0]["live_outcome"] == "VerifiedAbsence"
    assert rows[0]["live_failure_kind"] == "drift-suspected"
    assert rows[0]["errors"]

    # 2. Transient-only (RateLimited twice) -> exit 0 with stderr warning + JSON report
    def _kev_transient(query, *args, **kwargs):
        if query == "Ivanti":
            return RateLimited(
                query=query,
                coverage=Coverage(queried=["kev"], rate_limited=["kev"]),
                source="kev",
                retry_after_s=15,
            )
        return real_kev_search(query, *args, **kwargs)

    monkeypatch.setattr(kev_src, "search", _kev_transient)
    capsys.readouterr()
    transient_report = tmp_path / "transient-report.json"
    rc_transient = main(["plugin", "check", "kev", "--live", "--report", str(transient_report)])
    captured = capsys.readouterr()
    assert rc_transient == 0
    assert "transient" in captured.err.lower()
    rows_t = json.loads(transient_report.read_text(encoding="utf-8"))
    assert len(rows_t) == 1
    assert rows_t[0]["name"] == "kev"
    assert rows_t[0]["passed"] is False
    assert rows_t[0]["live_outcome"] == "RateLimited"
    assert rows_t[0]["live_failure_kind"] == "transient"
    assert rows_t[0]["errors"]

    # 3. Blocked (AccessBlocker FORBIDDEN) -> exit 1
    def _kev_blocked(query, *args, **kwargs):
        if query == "Ivanti":
            return AccessBlocker(
                query=query,
                coverage=Coverage(queried=["kev"], errored={"kev": "403"}),
                mechanism=Blocker.FORBIDDEN,
                detail="HTTP 403",
            )
        return real_kev_search(query, *args, **kwargs)

    monkeypatch.setattr(kev_src, "search", _kev_blocked)
    blocked_report = tmp_path / "blocked-report.json"
    rc_blocked = main(["plugin", "check", "kev", "--live", "--report", str(blocked_report)])
    assert rc_blocked == 1
    rows_b = json.loads(blocked_report.read_text(encoding="utf-8"))
    assert rows_b[0]["live_failure_kind"] == "blocked"

    # 4. Non-live failure keeps original EXIT_INTERNAL_ERROR (70) exit code
    rc_nonlive_fail = main(["plugin", "check", "does_not_exist_source"])
    assert rc_nonlive_fail == EXIT_INTERNAL_ERROR
