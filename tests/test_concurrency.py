"""Regression tests for the guarantee the tool exists to provide.

The 2026-08-19 session exhausted a 200-call budget because ~12 parallel workers
each assumed they owned it. These tests fail against the pre-fix limiter.
"""
import pathlib
import tempfile
import threading

import pytest

from proviso.core.limits import Limiter
from proviso.core.store import Store


def _db():
    return pathlib.Path(tempfile.mkdtemp()) / "t.db"


#: A source with no policy of its own, so it resolves to DEFAULT_POLICY.
#:
#: This was `"brave"`, from a policy deleted in an earlier pass. Nothing failed
#: -- it silently fell through to DEFAULT_POLICY, whose window happens to be the
#: same 20 the assertion checks, while the comment claimed "20 per 1s" against
#: an actual 20 per 60s. The name is now honest about the fallthrough, and
#: _assert_probe_policy() below makes the dependency explicit so that adding a
#: real policy under this name breaks loudly instead of quietly retargeting the
#: test.
PROBE = "_test_default_policy_probe"


def _assert_probe_policy(L):
    """Pin what this probe actually resolves to.

    The race these tests exercise is in the WINDOW path. A probe that grew a
    min_interval_s would be serialised by spacing instead, masking the race --
    and would still pass, which is the failure mode worth preventing.
    """
    pol = L.policy(PROBE)
    assert pol.windows == [(60, 20)], (
        f"probe resolved to {pol.windows}; this test assumes DEFAULT_POLICY's "
        "20-per-60s window")
    return pol


def test_reservation_is_atomic_under_parallel_workers():
    """THE original bug: N workers must not collectively exceed the window.

    The probe deliberately resolves to DEFAULT_POLICY, whose min_interval_s the
    conftest zeroes. Sources with real spacing are accidentally serialised by
    it, which MASKS the race rather than preventing it.
    """
    db = _db()
    Store(db)
    _assert_probe_policy(Limiter(Store(db)))
    n_workers, limit = 40, 20          # DEFAULT_POLICY: 20 per 60s
    barrier = threading.Barrier(n_workers)
    granted, lock = [], threading.Lock()

    def worker(i):
        L = Limiter(Store(db))
        barrier.wait()                 # force genuine simultaneity
        if L.reserve(PROBE)[0]:
            with lock:
                granted.append(i)

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(n_workers)]
    [t.start() for t in ts]
    [t.join() for t in ts]

    assert len(granted) <= limit, (
        f"{len(granted)} workers granted against a {limit}-per-60s limit -- "
        "check() and record() are not atomic")
    assert granted, "reservation deadlocked: nobody got through"


def test_session_cap_is_shared_across_processes():
    """OSCN's cap exists to stay under the ~10-fetch Turnstile threshold.

    An in-memory per-Limiter counter cannot do that under fan-out: the cap must
    live in the shared ledger or it protects nothing.
    """
    db = _db()
    first = Limiter(Store(db))
    for _ in range(8):                 # session_max for oscn
        first.record("oscn")

    second = Limiter(Store(db))        # a different worker process
    allowed, _, why = second.check("oscn")
    assert not allowed, "session cap not enforced across processes"
    assert "session cap" in why


def test_reserve_rolls_back_when_over_limit():
    """A refused reservation must not leave a phantom call in the ledger."""
    db = _db()
    s = Store(db)
    L = Limiter(s)
    _assert_probe_policy(L)
    for _ in range(20):
        L.reserve(PROBE)
    before = s.count_calls(PROBE, 60.0)
    assert not L.reserve(PROBE)[0]
    assert s.count_calls(PROBE, 60.0) == before, "refused reservation still recorded a call"


@pytest.mark.real_spacing
def test_wait_covers_spacing_but_never_a_budget_window(monkeypatch):
    """--wait may absorb sub-second spacing; it must NOT hide a real limit.

    Sleeping out a 50/hr cap would turn an informative RateLimited into a hang,
    which is exactly the ambiguity this tool exists to remove.
    """
    db = _db()
    L = Limiter(Store(db))
    L.wait_for_spacing = True

    # Assert that --wait ACTUALLY SLEEPS for the spacing gap, rather than
    # asserting the second reserve happens to succeed. The latter depends on
    # wall-clock behaviour of a real sleep against a real window boundary,
    # which is fine on a quiet laptop and flaky on a shared CI runner. What we
    # care about is the decision: a sub-second spacing gap is slept through.
    # Patch sleep ONLY inside the limits module. An earlier version of this
    # test replaced time.sleep globally, which silently disabled the identical
    # spacing-wait inside usaspending.dollar_sum's paging loop and turned a
    # sibling test's complete sum into a RateLimited partial. Reaching into a
    # stdlib module from a test is how one test breaks another.
    slept: list[float] = []
    import proviso.core.limits as limits_mod
    monkeypatch.setattr(limits_mod.time, "sleep", lambda s: slept.append(s),
                        raising=False)

    assert L.reserve("news_rss")[0]
    L.reserve("news_rss")

    assert slept, "--wait should absorb a sub-second spacing gap by sleeping"
    assert all(s <= Limiter.MAX_SPACING_WAIT_S for s in slept), (
        f"--wait must never sleep longer than the spacing cap; slept {slept}")

    # Exhaust courtlistener's 5/min budget window; --wait must still refuse.
    L2 = Limiter(Store(_db()))
    L2.wait_for_spacing = True
    for _ in range(5):
        L2.store.record_call("courtlistener")
    allowed, retry, why = L2.reserve("courtlistener")
    assert not allowed, "--wait must never wait out a budget window"
    # WHICH refusal fires is timing-dependent: record_call does not advance the
    # clock, so on a fast runner the min-interval check can trip before the
    # window check. Either is a correct refusal. The invariant with teeth is
    # that --wait did NOT sleep the caller through a real budget window.
    assert not any(s > Limiter.MAX_SPACING_WAIT_S for s in slept), (
        "--wait slept longer than the spacing cap, which means it waited out a "
        f"budget window: {slept}")


def test_backoff_escalates_on_a_run_of_failures_not_a_blip():
    """A source that is hard-down should not be retried on a healthy schedule.

    brave and startpage failed on every query across an afternoon of real work;
    fixed windows retried them identically each time, spending budget to relearn
    what the previous calls had established.
    """
    L = Limiter(Store(_db()))
    assert L.backoff_remaining("news_rss")[0] == 0

    L.note_failure("news_rss", "CAPTCHA")
    assert L.backoff_remaining("news_rss")[0] == 0, "one failure is a blip"

    for _ in range(3):
        L.note_failure("news_rss", "CAPTCHA")
    wait, streak, reason = L.backoff_remaining("news_rss")
    assert streak == 4 and wait > 0 and "CAPTCHA" in reason

    L.note_success("news_rss")
    assert L.backoff_remaining("news_rss")[0] == 0, "success must reset the streak"


def test_backoff_refuses_the_reservation_before_spending_a_slot():
    """Refuse early: do not burn a ledger slot on a call that has failed 4 times."""
    s = Store(_db())
    L = Limiter(s)
    for _ in range(4):
        L.note_failure("news_rss", "CAPTCHA")
    allowed, retry, why = L.reserve("news_rss")
    assert not allowed and "backing off" in why
    assert s.count_calls("news_rss", 60) == 0, "no ledger row for a refused call"


def test_backoff_is_capped():
    L = Limiter(Store(_db()))
    for _ in range(40):
        L.note_failure("news_rss", "down")
    assert L.backoff_remaining("news_rss")[0] <= L.policy("news_rss").backoff_max_s


def test_reserve_call_ex_uses_single_calls_scan_and_zero_inserts_on_refusal(tmp_path):
    """#18: multi-window reserve_call_ex issues 1 SELECT on calls and 0 INSERTs when refused."""
    import time as _time

    s = Store(tmp_path / "trace.db")
    s._auto_prune_every = 0
    now = _time.time()
    for i in range(5):
        s.conn.execute("INSERT INTO calls (source, at) VALUES (?, ?)", ("courtlistener", now - 30 + i))

    sqls: list[str] = []
    s.conn.set_trace_callback(sqls.append)
    try:
        ok, retry, why, kind = s.reserve_call_ex(
            "courtlistener",
            [(60, 5), (3600, 50), (86400, 125)],
            min_interval_s=1.0,
            session_max=10,
            session_window_s=1800.0,
        )
    finally:
        s.conn.set_trace_callback(None)

    assert not ok and kind in ("spacing", "window:60")
    selects_on_calls = [q for q in sqls if q.lstrip().upper().startswith("SELECT") and "FROM CALLS" in q.upper()]
    inserts_on_calls = [q for q in sqls if "INSERT INTO CALLS" in q.upper()]
    assert len(selects_on_calls) == 1
    assert len(inserts_on_calls) == 0


def test_opportunistic_pruning_respects_recent_active_blocks_records_and_long_windows(tmp_path, monkeypatch):
    """#18: opportunistic pruning runs every N reservations and honors max_configured_window_s()."""
    import time as _time

    s = Store(tmp_path / "autoprune.db")
    now = _time.time()
    # Seed stale 10d call, recent 1h call, expired block, active block, expired cache, and record
    s.conn.execute("INSERT INTO calls (source, at) VALUES (?, ?)", ("sec", now - 10 * 86400))
    s.conn.execute("INSERT INTO calls (source, at) VALUES (?, ?)", ("sec", now - 3600))
    s.conn.execute("INSERT INTO blocks (source, until, set_at, reason) VALUES (?, ?, ?, ?)", ("old_src", now - 10, now - 20, "429"))
    s.conn.execute("INSERT INTO blocks (source, until, set_at, reason) VALUES (?, ?, ?, ?)", ("busy_src", now + 300, now, "429"))
    s.put("expired_key", "sec", [{"a": 1}], ttl_s=-10)
    s.try_put_record("sec:1", "sec", "q", {"keep": True})

    # Trigger opportunistic prune cleanly on 5th reservation (id=2+5 -> force id%5==0 by setting _auto_prune_every=7 or checking count)
    next_id = (s.conn.execute("SELECT MAX(id) FROM calls").fetchone()[0] or 0) + 1
    s._auto_prune_every = next_id + 4
    for _ in range(5):
        ok, _, _, _ = s.reserve_call_ex("gdelt", [(60, 100)], min_interval_s=0.0)
        assert ok

    rem_calls = s.conn.execute("SELECT source, at FROM calls WHERE source = 'sec'").fetchall()
    assert len(rem_calls) == 1 and rem_calls[0][1] > now - 7200
    assert s.blocked_until("old_src")[0] == 0.0
    assert s.blocked_until("busy_src")[0] > now
    assert s.conn.execute("SELECT COUNT(*) FROM cache WHERE key = 'expired_key'").fetchone()[0] == 0
    assert s.get_record("sec:1") is not None

    # Long custom window (14d) prevents pruning 10d-old call rows
    s2 = Store(tmp_path / "longwin.db")
    monkeypatch.setenv("PROVISO_LIMITS", "courtlistener = 1000/14d")
    s2.conn.execute("INSERT INTO calls (source, at) VALUES (?, ?)", ("courtlistener", now - 10 * 86400))
    next_id2 = (s2.conn.execute("SELECT MAX(id) FROM calls").fetchone()[0] or 0) + 1
    s2._auto_prune_every = next_id2
    assert s2.reserve_call_ex("gdelt", [(60, 100)], min_interval_s=0.0)[0] is True
    assert s2.conn.execute("SELECT COUNT(*) FROM calls WHERE source = 'courtlistener'").fetchone()[0] == 1
    s.close()
    s2.close()
