"""Bulk-index freshness, snapshot regression and snapshot-keyed caching (#48).

A local bulk index is a snapshot of a publisher's list. Before #48 the
sanctions, FARA, ICIJ, FEC and data-broker indexes never expired, a truncated
download replaced a full one, a 3xx without `Location` was saved as the
dataset, and cached absences outlived a re-index. Each of those let an empty
search over the wrong corpus come back as `VerifiedAbsence` (exit 11).

Every download here is stubbed: a `Transport` for `download_bulk_file`
callers (sanctions, FEC, ICIJ zip, exclusions) and a monkeypatched module
`fetch` for the sources that fetch directly (FARA, brokers).
"""
from __future__ import annotations

import io
import json
import sqlite3
import time
import zipfile
from pathlib import Path

import httpx
import pytest

from proviso.core import bulk as core_bulk
from proviso.core.http import use_transport
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Blocker, Hit, RateLimited, VerifiedAbsence
from proviso.core.store import Store
from proviso.sources import brokers, exclusions, fara, fec, icij, sanctions

NON_ABSENCE = (AccessBlocker, RateLimited)
DAY = 86400


# --- payload builders ---------------------------------------------------------

def _ofac_csv(names: list[str]) -> str:
    return "".join(
        f'{i + 1},"{nm}",-0-,"CUBA",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-\n' for i, nm in enumerate(names)
    )


def _fara_csv(names: list[str]) -> str:
    head = '"Foreign Principal","Country/Location Represented","Registration Number","Registrant Name"\n'
    return head + "".join(f'"{nm}","CANADA","{1000 + i}","Registrant {i}"\n' for i, nm in enumerate(names))


def _brokers_csv(names: list[str]) -> str:
    return "Broker Name,State,Registration Number\n" + "".join(
        f"{nm},CA,CA-{i}\n" for i, nm in enumerate(names)
    )


def _icij_json(names: list[str]) -> bytes:
    return json.dumps({
        "nodes": [{"node_id": str(100 + i), "node_type": "entity", "name": nm, "jurisdiction": "Panama"}
                  for i, nm in enumerate(names)],
        "relationships": [],
    }).encode()


def _icij_zip(names: list[str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("nodes-entities.csv", "node_id,name,jurisdiction\n" + "".join(
            f"{100 + i},{nm},Panama\n" for i, nm in enumerate(names)))
    return buf.getvalue()


def _fec_cm_zip(names: list[str]) -> bytes:
    lines = []
    for i, nm in enumerate(names):
        row = [""] * len(fec.CM_FIELDS)
        row[0] = f"C{9000000 + i:08d}"
        row[1] = nm
        row[6] = "VA"
        lines.append("|".join(row))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("cm.txt", "\n".join(lines) + "\n")
    return buf.getvalue()


def _excl_csv(names: list[str]) -> str:
    head = (
        "Classification,Name,First,Middle,Last,Address 1,Address 2,City,State/Province,Country,Zip Code,"
        "Unique Entity ID,Duns,CAGE,SAM Number,Excluding Agency,Exclusion Program,Exclusion Type,CT Code,"
        "Active Date,Termination Date,Record Status,Cross-Reference,Additional Comments\n"
    )
    return head + "".join(
        f"Firm,{nm},,,,,,Reston,VA,USA,20190,,,,S4MR{i:05d},GSA,Reciprocal,Ineligible,01,"
        "01/15/2025,Indefinite,Active,,\n"
        for i, nm in enumerate(names)
    )


def _names(prefix: str, n: int) -> list[str]:
    words = ["ALPHA", "BRAVO", "CHARLIE", "DELTA", "ECHO", "FOXTROT", "GOLF", "HOTEL", "INDIA", "JULIET"]
    return [f"{prefix} {words[i % 10]} {chr(65 + i // 10)}" for i in range(n)]


# --- stub transports ----------------------------------------------------------

class _Tx:
    """Transport stub. `payload(url)` returns bytes/str or an Outcome to fail with.

    Like the real `download_bulk_file`, it reuses a file already on disk unless
    `force=True` -- which is how a stale raw file used to be re-indexed.
    """

    def __init__(self, payload):
        self.payload = payload
        self.downloads: list[dict] = []

    def get(self, url, **kw):
        raise AssertionError(f"unexpected GET {url}")

    def post_json(self, url, payload, **kw):
        raise AssertionError(f"unexpected POST {url}")

    def download_file(self, url, dest: Path, *, source, query, force=False, **kw):
        self.downloads.append({"url": url, "force": force})
        if not force and dest.exists() and dest.stat().st_size > 0:
            return dest, None
        body = self.payload(url)
        if isinstance(body, (AccessBlocker, RateLimited)):
            return None, body
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body if isinstance(body, bytes) else body.encode())
        return dest, None


class _NoNetworkTx(_Tx):
    def __init__(self):
        super().__init__(lambda url: (_ for _ in ()).throw(AssertionError(f"unexpected download {url}")))


_ACTIVE: list = []


def _activate(tx: _Tx) -> _Tx:
    """Install `tx` as the active transport until the test ends."""
    cm = use_transport(tx)
    cm.__enter__()
    _ACTIVE.append(cm)
    return tx


def _blocked(url="https://example.invalid/feed"):
    return AccessBlocker(query="q", mechanism=Blocker.SERVER_ERROR, url=url, detail="HTTP 503")


def _no_fetch(*a, **k):
    raise AssertionError("a fresh index must not touch the network")


def _backdate(conn: sqlite3.Connection, sql: str, age_s: float, *args) -> None:
    conn.execute(sql, (time.time() - age_s, *args))
    conn.commit()


@pytest.fixture
def kit(tmp_path):
    st = Store(tmp_path / "fresh.db")
    try:
        yield st, Limiter(st)
    finally:
        st.close()


# --- per-source adapters --------------------------------------------------------
#
# seed(dir, names, age_s)      index `names` directly, `age_s` seconds old
# serve(monkeypatch, payload)  stub the network; payload is names or an Outcome
# search(dir, q, st, lim, **)  run the source's search
# rows(dir)                    row count of the local index

class _Sanctions:
    name = "sanctions"
    max_age = 24 * 3600  # sanctions.MAX_AGE_S

    @staticmethod
    def seed(d, names, age_s=0.0):
        conn = sanctions.conn_for(d)
        ents, als = sanctions.parse_ofac_csv(_ofac_csv(names))
        sanctions.index_sanctions_data(conn, "ofac", ents, als, sha256="seed")
        _backdate(conn, "UPDATE sanctions_indexed_files SET indexed_at=? WHERE list_name='ofac'", age_s)
        conn.close()

    @staticmethod
    def serve(monkeypatch, payload):
        tx = _Tx(lambda url: payload if isinstance(payload, (AccessBlocker, RateLimited)) else _ofac_csv(payload))
        return _activate(tx)

    @staticmethod
    def search(d, q, st, lim, **kw):
        return sanctions.search(q, lists="ofac", store=st, limiter=lim, cache_dir=d, **kw)

    @staticmethod
    def rows(d):
        conn = sanctions.conn_for(d)
        try:
            return conn.execute("SELECT entity_count FROM sanctions_indexed_files WHERE list_name='ofac'").fetchone()[0]
        finally:
            conn.close()


class _Fara:
    name = "fara"
    max_age = 7 * DAY  # fara.MAX_AGE_S

    @staticmethod
    def seed(d, names, age_s=0.0):
        conn = fara.conn_for(d)
        fara.index_fara_rows(conn, fara.parse_fara_payload(_fara_csv(names)))
        _backdate(conn, "UPDATE bulk_indexed_meta SET indexed_at=? WHERE dataset_key='fara'", age_s)
        conn.close()

    @staticmethod
    def serve(monkeypatch, payload):
        if isinstance(payload, (AccessBlocker, RateLimited)):
            monkeypatch.setattr(fara, "fetch", lambda url, **kw: (None, payload))
        else:
            monkeypatch.setattr(fara, "fetch", lambda url, **kw: (_fara_csv(payload), None))

    @staticmethod
    def search(d, q, st, lim, **kw):
        return fara.search(q, store=st, limiter=lim, cache_dir=d, **kw)

    @staticmethod
    def rows(d):
        conn = fara.conn_for(d)
        try:
            return conn.execute("SELECT COUNT(*) FROM fara_principals").fetchone()[0]
        finally:
            conn.close()


class _Icij:
    name = "icij"
    max_age = 90 * DAY  # icij.MAX_AGE_S

    @staticmethod
    def seed(d, names, age_s=0.0):
        conn = icij.conn_for(d)
        nodes, rels = icij.parse_icij_payload(_icij_json(names))
        icij.index_icij_data(conn, nodes, rels)
        _backdate(conn, "UPDATE bulk_indexed_meta SET indexed_at=? WHERE dataset_key='icij'", age_s)
        conn.close()

    @staticmethod
    def serve(monkeypatch, payload):
        # The streamed-zip path: `download_bulk_file` through the active transport.
        tx = _Tx(lambda url: payload if isinstance(payload, (AccessBlocker, RateLimited)) else _icij_zip(payload))
        return _activate(tx)

    @staticmethod
    def search(d, q, st, lim, **kw):
        return icij.search(q, store=st, limiter=lim, cache_dir=d, **kw)

    @staticmethod
    def rows(d):
        conn = icij.conn_for(d)
        try:
            return conn.execute("SELECT COUNT(*) FROM icij_nodes").fetchone()[0]
        finally:
            conn.close()


class _Brokers:
    name = "brokers"
    max_age = 30 * DAY  # brokers.MAX_AGE_S

    @staticmethod
    def seed(d, names, age_s=0.0):
        conn = brokers.conn_for(d)
        brokers.index_brokers(conn, brokers.parse_brokers_payload(_brokers_csv(names), default_state="CA"), state="CA")
        _backdate(conn, "UPDATE bulk_indexed_meta SET indexed_at=? WHERE dataset_key='CA'", age_s)
        conn.close()

    @staticmethod
    def serve(monkeypatch, payload):
        if isinstance(payload, (AccessBlocker, RateLimited)):
            monkeypatch.setattr(brokers, "fetch", lambda url, **kw: (None, payload))
        else:
            monkeypatch.setattr(brokers, "fetch", lambda url, **kw: (_brokers_csv(payload), None))

    @staticmethod
    def search(d, q, st, lim, **kw):
        return brokers.search(q, state="CA", store=st, limiter=lim, cache_dir=d, **kw)

    @staticmethod
    def rows(d):
        conn = brokers.conn_for(d)
        try:
            return conn.execute("SELECT COUNT(*) FROM data_brokers WHERE state='CA'").fetchone()[0]
        finally:
            conn.close()


class _Fec:
    name = "fec"
    max_age = 7 * DAY  # fec.MAX_AGE_S

    @staticmethod
    def seed(d, names, age_s=0.0):
        conn = fec.conn_for(d)
        zpath = d / "seed.zip"
        zpath.write_bytes(_fec_cm_zip(names))
        fec.index_zip_stream(conn, "cm", 2024, zpath)
        _backdate(conn, "UPDATE fec_indexed_files SET indexed_at=? WHERE file='cm' AND cycle=2024", age_s)
        conn.close()

    @staticmethod
    def serve(monkeypatch, payload):
        tx = _Tx(lambda url: payload if isinstance(payload, (AccessBlocker, RateLimited)) else _fec_cm_zip(payload))
        return _activate(tx)

    @staticmethod
    def search(d, q, st, lim, refresh=False, **kw):
        return fec.lookup_committee(q, 2024, 2024, store=st, limiter=lim, cache_dir=d, **kw)

    @staticmethod
    def rows(d):
        conn = fec.conn_for(d)
        try:
            return conn.execute("SELECT COUNT(*) FROM fec_committees WHERE cycle=2024").fetchone()[0]
        finally:
            conn.close()


class _Exclusions:
    name = "exclusions"
    max_age = 7 * DAY  # exclusions.MAX_AGE_S

    @staticmethod
    def seed(d, names, age_s=0.0):
        conn = exclusions.conn_for(d)
        ents, als = exclusions.parse_exclusions_payload(_excl_csv(names), filename="seed.csv")
        exclusions.index_exclusions_data(conn, ents, als, sha256="seed", filename="seed.csv")
        _backdate(conn, "UPDATE exclusions_indexed_files SET indexed_at=? WHERE dataset_key='exclusions'", age_s)
        conn.close()

    @staticmethod
    def serve(monkeypatch, payload):
        monkeypatch.setenv("PROVISO_EXCLUSIONS_URL", "https://sam.gov/x/extract.csv")
        tx = _Tx(lambda url: payload if isinstance(payload, (AccessBlocker, RateLimited)) else _excl_csv(payload))
        return _activate(tx)

    @staticmethod
    def search(d, q, st, lim, **kw):
        return exclusions.search(q, store=st, limiter=lim, cache_dir=d, **kw)

    @staticmethod
    def rows(d):
        conn = exclusions.conn_for(d)
        try:
            return conn.execute("SELECT COUNT(*) FROM sam_exclusions").fetchone()[0]
        finally:
            conn.close()


@pytest.fixture(autouse=True)
def _close_transports():
    yield
    while _ACTIVE:
        _ACTIVE.pop().__exit__(None, None, None)


# The five sources that never expired before #48 (exclusions already did).
STALE_SOURCES = [_Sanctions, _Fara, _Icij, _Brokers, _Fec]
ALL_SOURCES = STALE_SOURCES + [_Exclusions]
_ids = lambda ad: ad.name  # noqa: E731


# --- 1. max age constants -----------------------------------------------------

def test_max_age_constants_and_env_override(monkeypatch):
    """Each source states its own ceiling, overridable per source.

    Before #48 only exclusions had a ceiling, so a months-old OFAC copy kept
    certifying absences indefinitely.
    """
    assert sanctions.MAX_AGE_S == 24 * 3600
    assert fara.MAX_AGE_S == 7 * DAY
    assert icij.MAX_AGE_S == 90 * DAY
    assert fec.MAX_AGE_S == 7 * DAY
    assert brokers.MAX_AGE_S == 30 * DAY
    assert exclusions.MAX_AGE_S == 7 * DAY
    monkeypatch.setenv("PROVISO_SANCTIONS_MAX_AGE_S", "60")
    assert sanctions.current_max_age_s() == 60
    monkeypatch.setenv("PROVISO_SANCTIONS_MAX_AGE_S", "garbage")
    assert sanctions.current_max_age_s() == sanctions.MAX_AGE_S


# --- 2. stale index + refresh failure -------------------------------------------

@pytest.mark.parametrize("ad", STALE_SOURCES, ids=_ids)
def test_stale_index_with_failed_refresh_is_never_an_absence(ad, tmp_path, kit, monkeypatch):
    """A stale index whose refresh fails cannot certify an absence.

    Before #48 the old index was reused with no age check at all, so a name
    added to the list after the snapshot came back as VerifiedAbsence (exit 11)
    with only a freshness caveat -- a false negative.
    """
    st, lim = kit
    d = tmp_path / ad.name
    ad.seed(d, ["OLDCO HOLDINGS"], age_s=ad.max_age * 2)
    ad.serve(monkeypatch, _blocked())

    miss = ad.search(d, "NEWLY LISTED VENTURE", st, lim, use_cache=False)
    assert not isinstance(miss, VerifiedAbsence)
    assert isinstance(miss, NON_ABSENCE)
    assert "stale index, last indexed" in miss.detail

    # A Hit on the old snapshot is still worth returning, but flagged.
    hit = ad.search(d, "OLDCO HOLDINGS", st, lim, use_cache=False)
    assert isinstance(hit, Hit)
    assert not hit.coverage.is_clean
    assert "stale index" in hit.results[0].meta["stale_index_caveat"]


def test_stale_sanctions_with_rate_limited_refresh_stays_rate_limited(tmp_path, kit, monkeypatch):
    """A 429 on the refresh is a retry-later, not an absence.

    Before #48 no refresh was attempted, so the 429 never surfaced and the stale
    list answered VerifiedAbsence.
    """
    st, lim = kit
    d = tmp_path / "sanc429"
    _Sanctions.seed(d, ["OLDCO HOLDINGS"], age_s=3 * DAY)
    _Sanctions.serve(monkeypatch, RateLimited(query="ofac", source="sanctions", retry_after_s=30, detail="HTTP 429"))
    out = _Sanctions.search(d, "NEWLY LISTED VENTURE", st, lim, use_cache=False)
    assert isinstance(out, RateLimited)
    assert out.retry_after_s == 30
    assert "stale index, last indexed" in out.detail


def test_env_override_shortens_max_age(tmp_path, kit, monkeypatch):
    """`PROVISO_FARA_MAX_AGE_S` makes a two-minute-old FARA index stale.

    Before #48 there was no ceiling to override, so the index was reused.
    """
    st, lim = kit
    d = tmp_path / "fara_env"
    _Fara.seed(d, ["OLDCO HOLDINGS"], age_s=120)
    monkeypatch.setenv("PROVISO_FARA_MAX_AGE_S", "60")
    _Fara.serve(monkeypatch, _blocked())
    out = _Fara.search(d, "NEWLY LISTED VENTURE", st, lim, use_cache=False)
    assert isinstance(out, NON_ABSENCE) and "stale index" in out.detail


# --- 3. stale index + refresh success -------------------------------------------

@pytest.mark.parametrize("ad", STALE_SOURCES, ids=_ids)
def test_stale_index_refreshes_automatically(ad, tmp_path, kit, monkeypatch):
    """Past max age the index is re-fetched and searched fresh.

    Before #48 the old snapshot was searched, so a name added since came back
    as VerifiedAbsence even though the publisher listed it.
    """
    st, lim = kit
    d = tmp_path / ad.name
    ad.seed(d, ["OLDCO HOLDINGS"], age_s=ad.max_age * 2)
    ad.serve(monkeypatch, ["OLDCO HOLDINGS", "NEWLY LISTED VENTURE"])

    hit = ad.search(d, "NEWLY LISTED VENTURE", st, lim, use_cache=False)
    assert isinstance(hit, Hit)
    assert hit.coverage.is_clean
    assert "stale_index_caveat" not in hit.results[0].meta

    miss = ad.search(d, "NEVER LISTED ANYWHERE", st, lim, use_cache=False)
    assert isinstance(miss, VerifiedAbsence)


def test_stale_refresh_redownloads_instead_of_reusing_the_raw_file(tmp_path, kit, monkeypatch):
    """Re-indexing a stale list must fetch a new file, not re-parse the old one.

    Before #48 `download_bulk_file(force=False)` returned the raw file already
    on disk, so even a re-index would rebuild the same stale snapshot.
    """
    st, lim = kit
    d = tmp_path / "sanc_raw"
    _Sanctions.seed(d, ["OLDCO HOLDINGS"], age_s=3 * DAY)
    raw = d / "raw" / "ofac.csv"
    raw.parent.mkdir(parents=True, exist_ok=True)
    raw.write_text(_ofac_csv(["OLDCO HOLDINGS"]), encoding="utf-8")
    tx = _Sanctions.serve(monkeypatch, ["OLDCO HOLDINGS", "NEWLY LISTED VENTURE"])

    hit = _Sanctions.search(d, "NEWLY LISTED VENTURE", st, lim, use_cache=False)
    assert isinstance(hit, Hit)
    assert tx.downloads and tx.downloads[0]["force"] is True


# --- 4. row-count regression guard ------------------------------------------------

@pytest.mark.parametrize("ad", [_Sanctions, _Fara, _Icij, _Brokers, _Fec, _Exclusions], ids=_ids)
def test_truncated_snapshot_is_refused_and_old_index_kept(ad, tmp_path, kit, monkeypatch):
    """A re-download with 40% of the previous rows is refused; the old index stays.

    Before #48 the only ingest guard was `valid/total >= 0.5` per file, which a
    truncated but well-formed download passes. The truncated list replaced the
    full one and every name in the missing 60% became a VerifiedAbsence.
    """
    st, lim = kit
    d = tmp_path / ad.name
    full = _names("LISTED", 10)
    ad.seed(d, full, age_s=ad.max_age * 2)
    ad.serve(monkeypatch, full[:4])

    dropped = full[9]
    out = ad.search(d, dropped, st, lim, use_cache=False)
    # The old index was kept, so the dropped name is still found (flagged stale).
    assert isinstance(out, Hit), out
    assert "refused new" in out.results[0].meta["stale_index_caveat"]
    assert ad.rows(d) == 10

    miss = ad.search(d, "NEVER LISTED ANYWHERE", st, lim, use_cache=False)
    assert isinstance(miss, NON_ABSENCE)
    assert "refused new" in miss.detail and "Kept the previous index" in miss.detail


def test_explicit_refresh_accepts_a_shrunken_snapshot(tmp_path, kit, monkeypatch):
    """`--refresh` is the operator saying the smaller list is real (delistings happen)."""
    st, lim = kit
    d = tmp_path / "sanc_accept"
    full = _names("LISTED", 10)
    _Sanctions.seed(d, full, age_s=3 * DAY)
    _Sanctions.serve(monkeypatch, full[:4])
    out = _Sanctions.search(d, full[9], st, lim, use_cache=False, refresh=True, exact_only=True)
    assert isinstance(out, VerifiedAbsence)
    assert _Sanctions.rows(d) == 4


def test_regression_guard_rolls_back_streamed_ingest(tmp_path):
    """The streamed FEC/ICIJ ingests check the count before commit, so a refusal leaves no half-written table.

    Before #48 the streamed ingest committed whatever the truncated zip held.
    """
    conn = fec.conn_for(tmp_path / "fecdb")
    z = tmp_path / "cm.zip"
    z.write_bytes(_fec_cm_zip(_names("CMTE", 10)))
    fec.index_zip_stream(conn, "cm", 2024, z)
    z.write_bytes(_fec_cm_zip(_names("CMTE", 4)))
    with pytest.raises(core_bulk.SnapshotRegression):
        fec.index_zip_stream(conn, "cm", 2024, z, prev_rows=10, accept_shrink=False)
    assert conn.execute("SELECT COUNT(*) FROM fec_committees").fetchone()[0] == 10
    conn.close()


# --- 5. 3xx without Location ------------------------------------------------------

class _Resp:
    def __init__(self, status, headers=None, body=b"<html>moved</html>"):
        self.status_code = status
        self.headers = httpx.Headers(headers or {})
        self._body = body
        self.url = ""
        self.history = []

    def iter_bytes(self, chunk_size=None):
        yield self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_redirect_without_location_is_an_error_not_a_dataset(tmp_path, monkeypatch):
    """A 302 with no Location header is not the sanctions list.

    Before #48 the redirect loop fell through to `_consume_response`, which
    wrote the 3xx body to disk as the dataset; an empty or HTML stub then
    parsed into a near-empty index that answered VerifiedAbsence.
    """
    class _Client:
        def stream(self, method, url, **kw):
            return _Resp(302)

    monkeypatch.setattr(core_bulk, "get_pooled_client", lambda allow_private=False: _Client())
    dest = tmp_path / "dl" / "ofac.csv"
    path, err = core_bulk.download_bulk_file("https://93.184.216.34/SDN.CSV", dest, source="sanctions",
                                             query="ofac", force=True)
    assert path is None
    assert isinstance(err, AccessBlocker) and err.mechanism == Blocker.HTTP_STATUS
    assert not dest.exists()

    # The patched-httpx.stream path (follow_redirects=True) hands back the 3xx too.
    monkeypatch.setattr(httpx, "stream", lambda *a, **k: _Resp(304))
    path2, err2 = core_bulk.download_bulk_file("https://93.184.216.34/SDN.CSV", dest, source="sanctions",
                                               query="ofac", force=True)
    assert path2 is None and isinstance(err2, AccessBlocker)
    assert not dest.exists()


def test_redirect_with_location_is_still_followed(tmp_path, monkeypatch):
    """No over-blocking: an ordinary redirect still downloads the file."""
    calls = []

    class _Client:
        def stream(self, method, url, **kw):
            calls.append(url)
            if len(calls) == 1:
                return _Resp(302, {"Location": "https://93.184.216.34/real.csv"})
            return _Resp(200, body=b"1,ACME\n")

    monkeypatch.setattr(core_bulk, "get_pooled_client", lambda allow_private=False: _Client())
    dest = tmp_path / "dl" / "f.csv"
    path, err = core_bulk.download_bulk_file("https://93.184.216.34/f.csv", dest, source="sanctions",
                                             query="ofac", force=True)
    assert err is None and path == dest and dest.read_bytes() == b"1,ACME\n"


# --- 6. snapshot id in cache keys ---------------------------------------------------

@pytest.mark.parametrize("ad", ALL_SOURCES, ids=_ids)
def test_reindex_invalidates_cached_absence(ad, tmp_path, kit, monkeypatch):
    """A re-index changes the cache key, so an absence cached on the old snapshot is not replayed.

    Before #48 `cache_params` carried no snapshot id: after a re-index that
    added the name, the cached VerifiedAbsence from the old snapshot replayed
    for up to 24h.
    """
    st, lim = kit
    d = tmp_path / ad.name
    ad.seed(d, ["OLDCO HOLDINGS"])
    if ad is _Exclusions:
        monkeypatch.setenv("PROVISO_EXCLUSIONS_URL", "https://sam.gov/x/extract.csv")
    with use_transport(_NoNetworkTx()):
        monkeypatch.setattr(fara, "fetch", _no_fetch)
        monkeypatch.setattr(brokers, "fetch", _no_fetch)
        first = ad.search(d, "NEWLY LISTED VENTURE", st, lim, use_cache=True)
        assert isinstance(first, VerifiedAbsence)
        replay = ad.search(d, "NEWLY LISTED VENTURE", st, lim, use_cache=True)
        assert isinstance(replay, VerifiedAbsence) and replay.coverage.cache_hits == 1

        time.sleep(0.01)
        ad.seed(d, ["OLDCO HOLDINGS", "NEWLY LISTED VENTURE"])  # the re-index
        after = ad.search(d, "NEWLY LISTED VENTURE", st, lim, use_cache=True)
    assert isinstance(after, Hit), after
    assert after.coverage.cache_hits == 0


def test_stale_index_skips_cache_replay(tmp_path, kit, monkeypatch):
    """A cached absence does not outlive the index it was computed on going stale.

    The absence cache lives up to 24h; without this check an absence cached
    just before the index crossed its max age would replay over a stale index.
    """
    st, lim = kit
    d = tmp_path / "fara_cache_stale"
    _Fara.seed(d, ["OLDCO HOLDINGS"])
    monkeypatch.setattr(fara, "fetch", _no_fetch)
    assert isinstance(_Fara.search(d, "NEWLY LISTED VENTURE", st, lim, use_cache=True), VerifiedAbsence)
    conn = fara.conn_for(d)
    _backdate(conn, "UPDATE bulk_indexed_meta SET indexed_at=? WHERE dataset_key='fara'", 8 * DAY)
    conn.close()
    _Fara.serve(monkeypatch, _blocked())
    out = _Fara.search(d, "NEWLY LISTED VENTURE", st, lim, use_cache=True)
    assert isinstance(out, NON_ABSENCE) and out.coverage.cache_hits == 0


# --- 7. no over-blocking --------------------------------------------------------------

@pytest.mark.parametrize("ad", ALL_SOURCES, ids=_ids)
def test_fresh_index_still_certifies_a_genuine_miss(ad, tmp_path, kit, monkeypatch):
    """A fresh index answers from disk: a real miss is still a VerifiedAbsence, with no download.

    Guards against the fix over-blocking -- refusing every absence, or
    re-downloading on every query, would make the tool useless rather than honest.
    """
    st, lim = kit
    d = tmp_path / ad.name
    ad.seed(d, ["OLDCO HOLDINGS"], age_s=60)
    if ad is _Exclusions:
        monkeypatch.setenv("PROVISO_EXCLUSIONS_URL", "https://sam.gov/x/extract.csv")
    with use_transport(_NoNetworkTx()):
        monkeypatch.setattr(fara, "fetch", _no_fetch)
        monkeypatch.setattr(brokers, "fetch", _no_fetch)
        miss = ad.search(d, "NEVER LISTED ANYWHERE", st, lim, use_cache=False)
        hit = ad.search(d, "OLDCO HOLDINGS", st, lim, use_cache=False)
    assert isinstance(miss, VerifiedAbsence), miss
    assert isinstance(hit, Hit) and hit.coverage.is_clean
    assert "stale_index_caveat" not in hit.results[0].meta
