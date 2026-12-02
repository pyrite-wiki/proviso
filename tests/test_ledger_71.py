"""#71: the ledger timestamps a claim only after the write lock is held, and a failed outcome
write is reported (once) instead of silently swallowed."""
from __future__ import annotations

import threading
import time

from proviso.core.limits import Limiter
from proviso.core.store import Store


def test_claim_is_timestamped_after_the_lock_is_acquired(tmp_path):
    """A claim that waited on BEGIN IMMEDIATE must not carry the pre-wait time; otherwise it
    expires early and a window can be overrun."""
    db = tmp_path / "s.db"
    Store(db)  # create schema
    locked, t_release = threading.Event(), {}

    def _hold():
        h = Store(db)
        h.conn.execute("BEGIN IMMEDIATE")          # another process holds the write lock
        locked.set()
        time.sleep(0.6)
        t_release["at"] = time.time()
        h.conn.execute("ROLLBACK")

    th = threading.Thread(target=_hold)
    th.start()
    locked.wait(5)
    claimant = Store(db)
    ok, _, why = claimant.reserve_call("docs", [(60, 100)])[:3]
    th.join()
    assert ok, why
    at = claimant.conn.execute("SELECT MAX(at) FROM calls WHERE source='docs'").fetchone()[0]
    assert at >= t_release["at"] - 0.05, (at, t_release["at"])


def test_note_outcome_failure_is_reported(tmp_path, monkeypatch, capsys):
    """A broken backoff write used to vanish; it must warn so stale 429 state is visible."""
    from proviso.core import env
    monkeypatch.setattr(env, "_WARNED", set(), raising=False)
    L = Limiter(Store(tmp_path / "s.db"))
    monkeypatch.setattr(L, "note_failure", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")))
    from proviso.core.results import AccessBlocker, Blocker, Coverage
    blk = AccessBlocker(query="q", coverage=Coverage(queried=["docs"], errored={"docs": "x"}),
                        mechanism=Blocker.SERVER_ERROR, url="", detail="HTTP 500")
    L.note_outcome("docs", blk)
    assert "could not record a rate-limit outcome" in capsys.readouterr().err
