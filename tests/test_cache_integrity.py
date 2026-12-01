"""The cache must not be trusted more than the network.

Two failures motivated these tests, both observed in production:
  * A transient parse bug wrote 35 ProPublica rows all titled
    "(unnamed appointee)" under a 24h TTL; every later call served them.
  * A cached VerifiedAbsence replayed as freshly publishable, with synthesised
    clean coverage and no indication of when the search actually ran.
"""
import pathlib
import tempfile
import time

import pytest

from proviso.core.results import VerifiedAbsence
from proviso.core.store import Store, CachePoisoned, looks_degenerate


def _store():
    return Store(pathlib.Path(tempfile.mkdtemp()) / "t.db")


def test_rejects_degenerate_rows_on_write():
    """Every row sharing one placeholder title is the ProPublica poisoning."""
    rows = [{"url": "https://x/?search=q", "title": "(unnamed appointee)"} for _ in range(35)]
    assert looks_degenerate(rows)
    s = _store()
    with pytest.raises(CachePoisoned):
        s.put("k", "propublica_disclosures", rows)
    assert s.get("k") is None, "poisoned payload must not be stored"


def test_allows_legitimately_uniform_small_payloads():
    """Do not over-fire: a single row, or genuinely distinct rows, are fine."""
    assert not looks_degenerate([{"url": "u", "title": "Jared Taylor Isaacman"}])
    assert not looks_degenerate(
        [{"url": f"u{i}", "title": f"Person {i}"} for i in range(35)])
    assert not looks_degenerate([])


def test_cached_absence_carries_its_real_age():
    """A replayed absence must disclose when it was actually established."""
    s = _store()
    s.put("k", "news_rss", [], ttl_s=3600)
    time.sleep(0.05)
    entry = s.get_entry("k")
    assert entry is not None
    payload, fetched_at = entry
    assert payload == []
    assert time.time() - fetched_at >= 0.05


def test_absence_from_cache_reports_cache_age(monkeypatch):
    """The outcome a caller receives says the negative is cached, and how old."""
    from proviso.engines import news_rss
    s = _store()
    key = __import__("proviso.core.store", fromlist=["cache_key"]).cache_key(
        "news_rss", "nothing here")
    # A cached absence is only replayable with the shape marker it rests on.
    from proviso.core.results import absence_meta
    s.put(key, "news_rss", [], ttl_s=3600,
          meta=absence_meta([], ["x"], ["y"], "rss channel with no items"))

    out = news_rss.search("nothing here", s, None, True)
    assert isinstance(out, VerifiedAbsence)
    assert out.coverage.cache_hits == 1
    assert out.coverage.cache_age_s is not None, "replayed absence must be dated"
    assert "cache" in out.searched.lower()


def test_put_honours_a_non_cacheable_policy(monkeypatch):
    """`cacheable` was a documented policy enforced nowhere. No source sets it
    False today, so this pins the enforcement rather than a current source."""
    import pathlib, tempfile
    from dataclasses import replace
    import proviso.core.limits as limits_mod
    from proviso.core.store import Store

    s = Store(pathlib.Path(tempfile.mkdtemp()) / "t.db")
    pol = replace(limits_mod.DEFAULT_POLICY, cacheable=False)
    monkeypatch.setitem(limits_mod.POLICIES, "nostore", pol)

    s.put("k1", "nostore", [{"url": "https://example.gov/a"}])
    assert s.get("k1") is None, "cached a payload from a source that forbids storage"

    s.put("k2", "oscn", [{"url": "https://example.gov/a"}])
    assert s.get("k2") is not None, "a cacheable source must still be cached"


def test_put_reports_whether_it_wrote(monkeypatch):
    """A silent no-op would read as a TTL or key bug rather than as policy."""
    import pathlib, tempfile
    from dataclasses import replace
    import proviso.core.limits as limits_mod
    from proviso.core.store import Store

    s = Store(pathlib.Path(tempfile.mkdtemp()) / "t.db")
    monkeypatch.setitem(limits_mod.POLICIES, "nostore",
                        replace(limits_mod.DEFAULT_POLICY, cacheable=False))
    assert s.put("k", "nostore", [{"url": "https://ex.gov/a"}]) is False
    assert s.put("k2", "oscn", [{"url": "https://ex.gov/a"}]) is True


def test_cacheable_does_not_disable_metadata_caching(monkeypatch):
    """cacheable is about storing RESULTS. SearXNG caches its /config engine
    roster under the same source name; disabling that would force a /config
    fetch per search and degrade coverage arithmetic when it fails."""
    import pathlib, tempfile
    from dataclasses import replace
    import proviso.core.limits as limits_mod
    from proviso.core.store import Store

    s = Store(pathlib.Path(tempfile.mkdtemp()) / "t.db")
    monkeypatch.setitem(limits_mod.POLICIES, "searxng",
                        replace(limits_mod.DEFAULT_POLICY, cacheable=False))
    assert s.put("roster", "searxng", ["searxng:google"], is_metadata=True) is True
    assert s.get("roster") == ["searxng:google"]
    assert s.put("results", "searxng", [{"url": "https://ex.gov/a"}]) is False


def test_cached_absence_keeps_its_scope(tmp_path, monkeypatch):
    """A replayed negative must make the SAME claim, not a weaker one.

    The cache stored only result rows, so a replay rebuilt the outcome without
    probes, not_searched or caveats: claim() degraded from a scoped sentence to
    the bare string "Not found" while still exiting 11. Same question minutes
    apart, same "publishable" signal, materially weaker claim -- and the scope
    caveat is exactly what the README's own worked example says keeps a
    published absence defensible against a lawyer.

    Staleness disclosure must survive too: a cached claim is a claim about the
    world when the search ran.
    """
    from proviso.core.store import Store
    import proviso.core.http as http_mod
    from proviso.sources import oscn

    store = Store(tmp_path / "s.db")
    monkeypatch.setattr(http_mod, "fetch",
                        lambda url, **kw: ("<html>Found No Records</html>", None))

    miss = oscn.search("caddo", lname="mercer", store=store)
    hit = oscn.search("caddo", lname="mercer", store=store)

    assert miss.claim() == hit.claim(), "the cached negative makes a weaker claim"
    assert hit.probes and hit.caveats and hit.not_searched
    assert "[cached" in hit.searched, "a replayed absence must disclose its age"


def test_legacy_cache_rows_still_read(tmp_path):
    """Rows written before the scope sidecar existed must keep working.

    The sidecar wraps the payload, so an existing store would otherwise read
    its own history as a malformed object. Old rows simply replay the weaker
    claim they were written with.
    """
    import json
    import time
    from proviso.core.store import Store, cache_key

    store = Store(tmp_path / "s.db")
    key = cache_key("legacy", "q")
    store.conn.execute("INSERT OR REPLACE INTO cache VALUES (?,?,?,?,?)",
                       (key, "legacy", json.dumps([]), time.time(), time.time() + 9999))

    assert store.get_entry(key) == ([], pytest.approx(time.time(), abs=5))
    rows, _at, meta = store.get_entry(key, with_meta=True)
    assert rows == [] and meta == {}
