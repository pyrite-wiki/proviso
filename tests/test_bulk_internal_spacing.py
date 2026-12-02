"""One bulk ingest makes several requests (exclusions: listfiles then download; sanctions: four
lists; fec: several files). Before 2026-12-02 the second reservation inside the SAME call was refused
by the source's own 1s politeness spacing, so `proviso exclusions <name>` on a cold index returned
RateLimited unless the user passed --wait. Internal follow-up reservations now wait out the short
spacing gap (never the budget windows)."""
from __future__ import annotations

import pytest

from proviso.core.limits import Limiter
from proviso.core.store import Store
from proviso.core.results import AccessBlocker, Blocker, Coverage
from proviso.sources import exclusions


def _stop():
    return AccessBlocker(query="x", coverage=Coverage(queried=["exclusions"], errored={"exclusions": "stop"}),
                         mechanism=Blocker.SERVER_ERROR, url="", detail="test stop after download reservation")


@pytest.mark.real_spacing
def test_exclusions_cold_ingest_does_not_rate_limit_itself(tmp_path, monkeypatch):
    calls = []

    def _fake_discover(limiter, query):
        ok, _, why = limiter.reserve(exclusions.SOURCE, wait_spacing=True)
        assert ok, why
        calls.append("listfiles")
        return "SAM_Exclusions_Public_Extract_V2_26336.ZIP", None

    monkeypatch.setattr(exclusions, "_discover_latest_filename", _fake_discover)
    monkeypatch.setattr(exclusions, "download_bulk_file",
                        lambda url, dest, **kw: (calls.append("download") or (None, _stop())))
    with Store(tmp_path / "s.db") as st:
        lim = Limiter(st)
        assert lim.policy(exclusions.SOURCE).min_interval_s >= 1.0
        monkeypatch.setenv("PROVISO_EXCLUSIONS_DIR", str(tmp_path / "ex"))
        out = exclusions.search("Acme", store=st, limiter=lim, use_cache=False)
        assert type(out).__name__ != "RateLimited", out
    assert calls == ["listfiles", "download"], calls
