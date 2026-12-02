"""Coverage honesty tests for `proviso brokers` (CA-only bulk feed; VT/TX/OR JS-only).

Claiming a 4-state search when VT, TX, and OR have no bulk download misstates
coverage: every default search used to fail 3 of 4 feeds or pretend to cover
states proviso cannot index.
"""
from __future__ import annotations

import json
import pytest

from proviso.cli import main
from proviso.core import bulk as core_bulk
from proviso.core import registry
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Blocker, Hit, VerifiedAbsence
from proviso.core.store import Store
from proviso.sources import brokers


_CA_SAMPLE_CSV = (
    "Broker ID,Data broker name:,Doing Business As (DBA), if applicable:,Data broker primary website:\n"
    "1001,LiveRamp Holdings Inc,LiveRamp,https://liveramp.com\n"
    "1002,Acxiom LLC,Acxiom,https://acxiom.com\n"
)


def _kit(tmp_path):
    store = Store(tmp_path / "store.db")
    return store, Limiter(store)


def _assert_names_three_unsearched_states(not_searched: list[str]) -> None:
    joined = " ".join(not_searched)
    for state_name in ("Vermont", "Texas", "Oregon"):
        assert state_name in joined, f"missing {state_name} in not_searched: {not_searched}"
    for _official_page, search_url in brokers.NO_BULK_FEED.values():
        assert search_url in joined, f"missing search URL {search_url} in not_searched: {not_searched}"


def test_default_search_hit_reports_unsearched_states_and_fetches_ca_only(tmp_path, monkeypatch):
    """Claiming a 4-state search when 3 feeds don't exist misstates coverage:
    a default search matching CA must yield a Hit whose `not_searched` names
    Vermont, Texas, and Oregon (both live and from cache) and must fetch only CA."""
    fetched: list[str] = []

    def _stub_fetch(url, **kw):
        fetched.append(url)
        assert url == brokers.STATE_FEEDS["CA"], f"unexpected fetch URL: {url}"
        return _CA_SAMPLE_CSV, None

    monkeypatch.setattr(brokers, "fetch", _stub_fetch)
    store, limiter = _kit(tmp_path)
    cache_dir = tmp_path / "brokers_hit"
    try:
        out = brokers.search("LiveRamp", store=store, limiter=limiter, cache_dir=cache_dir, use_cache=True)
        assert isinstance(out, Hit), out
        assert len(out.results) == 1
        assert out.results[0].meta["state"] == "CA"
        assert fetched == [brokers.STATE_FEEDS["CA"]]
        _assert_names_three_unsearched_states(out.not_searched)
        _assert_names_three_unsearched_states(out.to_dict()["not_searched"])

        # Replayed cached Hit must preserve not_searched without re-fetching.
        cached = brokers.search("LiveRamp", store=store, limiter=limiter, cache_dir=cache_dir, use_cache=True)
        assert isinstance(cached, Hit) and cached.coverage.cache_hits == 1
        assert len(fetched) == 1
        _assert_names_three_unsearched_states(cached.not_searched)
    finally:
        store.close()


def test_default_search_absence_is_scoped_to_ca_and_names_three_unsearched_states(tmp_path, monkeypatch):
    """Claiming a 4-state search when 3 feeds don't exist misstates coverage:
    a default search with no CA match must return VerifiedAbsence scoped to CA
    with `not_searched` naming Vermont, Texas, and Oregon."""
    fetched: list[str] = []

    def _stub_fetch(url, **kw):
        fetched.append(url)
        assert url == brokers.STATE_FEEDS["CA"], f"unexpected fetch URL: {url}"
        return _CA_SAMPLE_CSV, None

    monkeypatch.setattr(brokers, "fetch", _stub_fetch)
    store, limiter = _kit(tmp_path)
    cache_dir = tmp_path / "brokers_abs"
    try:
        out = brokers.search("NoSuchDataBrokerXYZ", store=store, limiter=limiter, cache_dir=cache_dir, use_cache=False)
        assert isinstance(out, VerifiedAbsence), out
        assert fetched == [brokers.STATE_FEEDS["CA"]]
        assert "CA" in out.searched and "California" in out.searched
        assert out.probes and out.probes[0].params["state"] == "CA"
        assert "California" in out.probes[0].corpus
        assert "Vermont" not in out.probes[0].corpus
        _assert_names_three_unsearched_states(out.not_searched)
    finally:
        store.close()


@pytest.mark.parametrize("state_arg", ["VT", "vt", "TX", "OR"])
def test_no_bulk_feed_states_return_js_only_blocker_without_fetching(tmp_path, monkeypatch, state_arg):
    """Claiming a 4-state search when 3 feeds don't exist misstates coverage:
    requesting VT, TX, or OR must immediately return AccessBlocker(JS_ONLY) with
    the official search URL and THIS IS NOT AN ABSENCE, making zero network calls."""
    def _fail_if_called(url, **kw):
        raise AssertionError(f"network fetch must not be called for state={state_arg!r}, got {url}")

    monkeypatch.setattr(brokers, "fetch", _fail_if_called)
    store, limiter = _kit(tmp_path)
    cache_dir = tmp_path / "brokers_no_bulk"
    try:
        out = brokers.search("LiveRamp", state=state_arg, store=store, limiter=limiter, cache_dir=cache_dir)
        assert isinstance(out, AccessBlocker), out
        assert out.mechanism is Blocker.JS_ONLY
        assert out.coverage.queried == ["brokers"]
        assert out.coverage.errored == {"brokers": "no-bulk-feed"}
        assert not out.coverage.is_clean
        _official_page, search_url = brokers.NO_BULK_FEED[state_arg.upper()]
        assert out.url == search_url
        assert search_url in out.detail
        assert "THIS IS NOT AN ABSENCE" in out.detail
        assert not cache_dir.exists()
    finally:
        store.close()


def test_unknown_state_returns_usage_error_without_claiming_absence(tmp_path, monkeypatch):
    """Claiming a 4-state search when 3 feeds don't exist misstates coverage:
    asking for an unsupported state (e.g. NY) must fail closed as USAGE_ERROR
    rather than certifying a VerifiedAbsence for a registry proviso cannot search."""
    def _fail_if_called(url, **kw):
        raise AssertionError(f"network fetch must not be called for unsupported state, got {url}")

    monkeypatch.setattr(brokers, "fetch", _fail_if_called)
    store, limiter = _kit(tmp_path)
    try:
        out = brokers.search("LiveRamp", state="NY", store=store, limiter=limiter, cache_dir=tmp_path / "ny")
        assert isinstance(out, AccessBlocker), out
        assert out.mechanism is Blocker.USAGE_ERROR
    finally:
        store.close()


def test_bulk_status_and_warm_list_only_ca_for_brokers(tmp_path, monkeypatch, capsys):
    """Claiming a 4-state search when 3 feeds don't exist misstates coverage:
    `bulk status` and `bulk warm` must iterate only STATE_FEEDS (CA) and never
    report VT, TX, or OR as cold datasets."""
    br_dir = tmp_path / "brokers_bulk"
    monkeypatch.setenv("PROVISO_BROKERS_DIR", str(br_dir))
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "store.db"))

    fetched: list[str] = []

    def _stub_fetch(url, **kw):
        fetched.append(url)
        assert url == brokers.STATE_FEEDS["CA"], f"unexpected warm fetch URL: {url}"
        return _CA_SAMPLE_CSV, None

    monkeypatch.setattr(brokers, "fetch", _stub_fetch)

    # Empty DB: only CA is reported as a dataset (never VT/TX/OR).
    conn = brokers.conn_for(br_dir)
    conn.close()
    cold = core_bulk.inspect_bulk_status("brokers", cache_dir=br_dir)
    assert list(cold["datasets"]) == ["CA"]
    assert cold["bulk_ready"] is False
    for dropped in ("VT", "TX", "OR"):
        assert dropped not in cold["datasets"]

    # Warming brokers fetches only CA and flips bulk_ready to True.
    warmed = core_bulk.warm_bulk_source("brokers", cache_dir=br_dir)
    assert warmed["ok"] is True
    assert warmed["bulk_ready"] is True
    assert list(warmed["datasets"]) == ["CA"]
    assert fetched == [brokers.STATE_FEEDS["CA"]]

    # CLI `bulk status --json` agrees: datasets contains only CA.
    assert main(["--json", "bulk", "status"]) == 0
    cli_status = json.loads(capsys.readouterr().out)["brokers"]
    assert cli_status["bulk_ready"] is True
    assert list(cli_status["datasets"]) == ["CA"]


def test_spec_and_source_bounds_stay_consistent_and_ca_scoped():
    """Claiming a 4-state search when 3 feeds don't exist misstates coverage:
    the builtin SourceSpec and brokers module must agree on CA-only corpus and
    unsearched VT/TX/OR registries."""
    spec = registry.get_spec("brokers")
    assert spec is not None
    assert tuple(brokers.STATE_FEEDS) == ("CA",)
    assert set(brokers.NO_BULK_FEED) == {"VT", "TX", "OR"}
    assert list(spec.not_searched) == brokers.NOT_SEARCHED
    assert spec.corpus == brokers.CORPUS
    assert "California" in spec.corpus
    assert "Vermont" not in spec.corpus
    _assert_names_three_unsearched_states(list(spec.not_searched))


def test_cli_brokers_vt_exits_blocked_with_search_url_and_no_fetch(tmp_path, monkeypatch, capsys):
    """Claiming a 4-state search when 3 feeds don't exist misstates coverage:
    running `proviso brokers <q> --state VT` via CLI must exit 12 (AccessBlocker,
    js-only-spa) with the Vermont search URL rather than exit 2 or attempting a fetch."""
    def _fail_if_called(url, **kw):
        raise AssertionError(f"CLI must not fetch for --state VT, got {url}")

    monkeypatch.setattr(brokers, "fetch", _fail_if_called)
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "cli_store.db"))
    monkeypatch.setenv("PROVISO_BROKERS_DIR", str(tmp_path / "cli_brokers"))

    rc = main(["brokers", "LiveRamp", "--state", "VT"])
    out = capsys.readouterr().out
    assert rc == 12
    assert "js-only-spa" in out
    assert brokers.NO_BULK_FEED["VT"][1] in out
    assert "THIS IS NOT AN ABSENCE" in out
