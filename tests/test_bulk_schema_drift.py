"""Bulk snapshots whose upstream schema drifted are refused, never indexed (#44 part 2).

Bulk sources map upstream columns to index fields at ingest and filter in
SQL. When a publisher renames a header (or shifts a positional column), the
old code either indexed rows with the key field empty or indexed nothing at
all and still marked the dataset indexed -- after which every query was a
clean, citable VerifiedAbsence. Each source now declares the columns its
search reads and refuses a snapshot that lacks them, through the same path
as the row-count regression guard: old index kept, refusal recorded with a
cool-off, outcome "upstream schema changed: missing columns ... -- NOT an
absence".

All downloads are stubbed: a `Transport` for `download_bulk_file` callers
(sanctions, ICIJ, FEC, exclusions) and a monkeypatched module `fetch` for
FARA and brokers.
"""
from __future__ import annotations

import io
import time
import zipfile
from pathlib import Path

import pytest

from proviso.core import bulk as core_bulk
from proviso.core.http import use_transport
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Hit, RateLimited, VerifiedAbsence
from proviso.core.store import Store
from proviso.sources import brokers, exclusions, fara, fec, icij, sanctions

NON_ABSENCE = (AccessBlocker, RateLimited)
DRIFT = "upstream schema changed: missing columns"
NAMES = ["ALPHA HOLDINGS", "BRAVO TRADING", "CHARLIE SHIPPING", "DELTA METALS"]
MISS = "ZULU NEVER LISTED"


# --- stub transport ---------------------------------------------------------------

class _Tx:
    def __init__(self, payload):
        self.payload = payload
        self.downloads: list[str] = []

    def get(self, url, **kw):
        raise AssertionError(f"unexpected GET {url}")

    def post_json(self, url, payload, **kw):
        raise AssertionError(f"unexpected POST {url}")

    def download_file(self, url, dest: Path, *, source, query, force=False, **kw):
        self.downloads.append(url)
        body = self.payload(url)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body if isinstance(body, bytes) else body.encode())
        return dest, None


_ACTIVE: list = []


def _activate(tx):
    cm = use_transport(tx)
    cm.__enter__()
    _ACTIVE.append(cm)
    return tx


@pytest.fixture(autouse=True)
def _close_transports():
    yield
    while _ACTIVE:
        _ACTIVE.pop().__exit__(None, None, None)


@pytest.fixture
def kit(tmp_path):
    st = Store(tmp_path / "drift.db")
    try:
        yield st, Limiter(st)
    finally:
        st.close()


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _backdate(conn, sql, *args):
    conn.execute(sql, (time.time() - 400 * 86400, *args))
    conn.commit()
    conn.close()


# --- per-dataset specs --------------------------------------------------------------
#
# good() / drifted()          payloads
# serve(monkeypatch, body)    stub the network with `body`
# search(d, q, st, lim)       run the source's search for `q`
# backdate(d) / rows(d)       make the local index stale / count its rows

class _SanctionsList:
    def __init__(self, lst, good, drifted, missing):
        self.lst, self._good, self._drifted, self.missing = lst, good, drifted, missing
        self.id = f"sanctions-{lst}"

    def good(self):
        return self._good(NAMES)

    def drifted(self):
        return self._drifted(NAMES)

    def serve(self, monkeypatch, body):
        _activate(_Tx(lambda url: body))

    def search(self, d, q, st, lim):
        return sanctions.search(q, lists=self.lst, exact_only=True, store=st, limiter=lim,
                                cache_dir=d, use_cache=False)

    def backdate(self, d):
        _backdate(sanctions.conn_for(d), "UPDATE sanctions_indexed_files SET indexed_at=? WHERE list_name=?", self.lst)

    def rows(self, d):
        conn = sanctions.conn_for(d)
        try:
            return conn.execute("SELECT COUNT(*) FROM sanctions_entities WHERE list_name=?", (self.lst,)).fetchone()[0]
        finally:
            conn.close()


def _ofac(names, *, blank_name=False):
    return "".join(
        f'{i + 1},"{"" if blank_name else nm}",-0-,"CUBA",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-\n'
        for i, nm in enumerate(names))


def _eu(names, name_col="NameAlias_WholeName"):
    return f"Entity_LogicalId;{name_col};Entity_Regulation_Programme\n" + "".join(
        f"{900 + i};{nm};UKRAINE\n" for i, nm in enumerate(names))


def _uk(names, id_col="Unique ID"):
    return f"Report Date: 2026-11-30\n{id_col},Designation Type,Name 6\n" + "".join(
        f"UK{i},Entity,{nm}\n" for i, nm in enumerate(names))


def _un(names, name_tag="FIRST_NAME"):
    ents = "".join(
        f"<ENTITY><DATAID>{700 + i}</DATAID><{name_tag}>{nm}</{name_tag}></ENTITY>" for i, nm in enumerate(names))
    return f'<?xml version="1.0"?><CONSOLIDATED_LIST><ENTITIES>{ents}</ENTITIES></CONSOLIDATED_LIST>'


class _Fara:
    id = "fara"
    missing = "Foreign Principal"

    @staticmethod
    def _csv(names, principal_col="Foreign Principal"):
        head = f'"{principal_col}","Country/Location Represented","Registration Number","Registrant Name"\n'
        return head + "".join(f'"{nm}","CANADA","{1000 + i}","Registrant {i}"\n' for i, nm in enumerate(names))

    def good(self):
        return self._csv(NAMES)

    def drifted(self):
        # Upstream renames the principal column; the registration number still
        # satisfies the old "any FARA header" check.
        return self._csv(NAMES, principal_col="Principal Name")

    def serve(self, monkeypatch, body):
        monkeypatch.setattr(fara, "fetch", lambda url, **kw: (body, None))

    def search(self, d, q, st, lim):
        return fara.search(principal=q, store=st, limiter=lim, cache_dir=d, use_cache=False)

    def backdate(self, d):
        _backdate(fara.conn_for(d), "UPDATE bulk_indexed_meta SET indexed_at=? WHERE dataset_key='fara'")

    def rows(self, d):
        conn = fara.conn_for(d)
        try:
            return conn.execute("SELECT COUNT(*) FROM fara_principals").fetchone()[0]
        finally:
            conn.close()


class _Icij:
    id = "icij"
    missing = "name"

    @staticmethod
    def _zip(names, name_col="name"):
        return _zip({
            "nodes-entities.csv": f"node_id,{name_col},jurisdiction_description\n" + "".join(
                f"{100 + i},{nm},Panama\n" for i, nm in enumerate(names)),
            "relationships.csv": "node_id_start,rel_type,node_id_end\n100,related_to,101\n",
        })

    def good(self):
        return self._zip(NAMES)

    def drifted(self):
        # The entities file is renamed out of recognition while the relationship
        # file still parses, so the old ingest "succeeded" with zero nodes.
        return self._zip(NAMES, name_col="entity_name")

    def serve(self, monkeypatch, body):
        _activate(_Tx(lambda url: body))

    def search(self, d, q, st, lim):
        return icij.search(q, store=st, limiter=lim, cache_dir=d, use_cache=False)

    def backdate(self, d):
        _backdate(icij.conn_for(d), "UPDATE bulk_indexed_meta SET indexed_at=? WHERE dataset_key='icij'")

    def rows(self, d):
        conn = icij.conn_for(d)
        try:
            return conn.execute("SELECT COUNT(*) FROM icij_nodes").fetchone()[0]
        finally:
            conn.close()


class _Brokers:
    missing = "Broker Name"

    def __init__(self, state):
        self.state = state
        self.id = f"brokers-{state}"

    def _csv(self, names, name_col="Broker Name"):
        return f"{name_col},State,Registration Number\n" + "".join(
            f"{nm},{self.state},{self.state}-{i}\n" for i, nm in enumerate(names))

    def good(self):
        return self._csv(NAMES)

    def drifted(self):
        return self._csv(NAMES, name_col="Registrant")

    def serve(self, monkeypatch, body):
        monkeypatch.setattr(brokers, "fetch", lambda url, **kw: (body, None))

    def search(self, d, q, st, lim):
        return brokers.search(q, state=self.state, exact_only=True, store=st, limiter=lim,
                              cache_dir=d, use_cache=False)

    def backdate(self, d):
        _backdate(brokers.conn_for(d), "UPDATE bulk_indexed_meta SET indexed_at=? WHERE dataset_key=?", self.state)

    def rows(self, d):
        conn = brokers.conn_for(d)
        try:
            return conn.execute("SELECT COUNT(*) FROM data_brokers WHERE state=?", (self.state,)).fetchone()[0]
        finally:
            conn.close()


class _Exclusions:
    id = "exclusions"
    missing = "Name"

    @staticmethod
    def _csv(names, name_col="Name"):
        head = (
            f"Classification,{name_col},First,Middle,Last,City,State/Province,Country,Unique Entity ID,CAGE,"
            "SAM Number,Excluding Agency,Exclusion Program,Exclusion Type,Active Date,Termination Date,"
            "Record Status\n"
        )
        return head + "".join(
            f"Firm,{nm},,,,Reston,VA,USA,,,S4MR{i:05d},GSA,Reciprocal,Ineligible,01/15/2025,Indefinite,Active\n"
            for i, nm in enumerate(names))

    def good(self):
        return self._csv(NAMES)

    def drifted(self):
        return self._csv(NAMES, name_col="Firm Name")

    def serve(self, monkeypatch, body):
        monkeypatch.setenv("PROVISO_EXCLUSIONS_URL", "https://sam.gov/x/extract.csv")
        _activate(_Tx(lambda url: body))

    def search(self, d, q, st, lim):
        return exclusions.search(q, exact_only=True, store=st, limiter=lim, cache_dir=d, use_cache=False)

    def backdate(self, d):
        _backdate(exclusions.conn_for(d),
                  "UPDATE exclusions_indexed_files SET indexed_at=? WHERE dataset_key='exclusions'")

    def rows(self, d):
        conn = exclusions.conn_for(d)
        try:
            return conn.execute("SELECT COUNT(*) FROM sam_exclusions").fetchone()[0]
        finally:
            conn.close()


def _fec_line(base: str, vals: dict, *, rotate=False) -> str:
    fields = [vals.get(f, "") for f in fec.FIELDS[base]]
    if rotate:  # same field count, every value shifted one column right
        fields = fields[-1:] + fields[:-1]
    return "|".join(fields)


def _fec_cm(names, rotate=False):
    return _zip({"cm.txt": "\n".join(
        _fec_line("cm", {"CMTE_ID": f"C{9000000 + i:08d}", "CMTE_NM": nm, "CMTE_ST": "VA"}, rotate=rotate)
        for i, nm in enumerate(names)) + "\n"})


def _fec_tx(base, rotate=False):
    name = fec.TXT_NAME[base]
    lines = [
        _fec_line(base, {"CMTE_ID": "C00000001", "AMNDT_IND": "N", "OTHER_ID": f"C{10000000 + i:08d}",
                         "TRANSACTION_TP": "24K", "TRANSACTION_DT": "01102024", "TRANSACTION_AMT": "500",
                         "SUB_ID": f"{base}{i}", "NAME": "ACME PAC"}, rotate=rotate)
        for i in range(4)
    ]
    return _zip({name: "\n".join(lines) + "\n"})


class _FecCm:
    id = "fec-cm"
    missing = "CMTE_ID"

    def good(self):
        return _fec_cm(NAMES)

    def drifted(self):
        return _fec_cm(NAMES, rotate=True)

    def serve(self, monkeypatch, body):
        _activate(_Tx(lambda url: body))

    def search(self, d, q, st, lim):
        return fec.lookup_committee(q, 2024, 2024, store=st, limiter=lim, cache_dir=d, use_cache=False)

    def backdate(self, d):
        _backdate(fec.conn_for(d), "UPDATE fec_indexed_files SET indexed_at=? WHERE file='cm'")

    def rows(self, d):
        conn = fec.conn_for(d)
        try:
            return conn.execute("SELECT COUNT(*) FROM fec_committees").fetchone()[0]
        finally:
            conn.close()


class _FecTx:
    """pas2 / oth: `between` indexes both files; only `base` drifts."""
    missing = "CMTE_ID"

    def __init__(self, base):
        self.base = base
        self.id = f"fec-{base}"

    def good(self):
        return {"pas2": _fec_tx("pas2"), "oth": _fec_tx("oth")}

    def drifted(self):
        other = "oth" if self.base == "pas2" else "pas2"
        return {self.base: _fec_tx(self.base, rotate=True), other: _fec_tx(other)}

    def serve(self, monkeypatch, body):
        _activate(_Tx(lambda url: body["pas2"] if "pas2" in url else body["oth"]))

    def search(self, d, q, st, lim):
        a, b = (q.split("->") if "->" in q else ("C00000001", "C99999999"))
        return fec.between(a, b, 2024, 2024, store=st, limiter=lim, cache_dir=d, use_cache=False)

    def backdate(self, d):
        _backdate(fec.conn_for(d), "UPDATE fec_indexed_files SET indexed_at=? WHERE file=?", self.base)

    def rows(self, d):
        conn = fec.conn_for(d)
        try:
            return conn.execute("SELECT COUNT(*) FROM fec_transactions WHERE file=?", (self.base,)).fetchone()[0]
        finally:
            conn.close()


SPECS = [
    _SanctionsList("ofac", _ofac, lambda n: _ofac(n, blank_name=True), "SDN_Name"),
    _SanctionsList("eu", _eu, lambda n: _eu(n, name_col="NameAlias_FullName"), "NameAlias_WholeName"),
    _SanctionsList("uk", _uk, lambda n: _uk(n, id_col="Group ID"), "Unique ID"),
    _SanctionsList("un", _un, lambda n: _un(n, name_tag="NAME_1"), "FIRST_NAME"),
    _Fara(),
    _Icij(),
    *(_Brokers(st) for st in brokers.STATE_FEEDS),
    _Exclusions(),
    _FecCm(),
    _FecTx("pas2"),
    _FecTx("oth"),
]
_ids = [s.id for s in SPECS]


def _hit_q(spec) -> str:
    return "C00000001->C10000000" if isinstance(spec, _FecTx) else NAMES[0]


def _miss_q(spec) -> str:
    return "C00000001->C99999999" if isinstance(spec, _FecTx) else MISS


# --- the matrix ---------------------------------------------------------------------

@pytest.mark.parametrize("spec", SPECS, ids=_ids)
def test_drifted_snapshot_is_refused_and_old_index_kept(spec, tmp_path, kit, monkeypatch):
    """A renamed header on refresh is refused; the previous index stays and no absence is certified.

    Before #44 part 2 the drifted file was indexed over the good one (key
    fields empty, or zero rows), so a name on the real list came back as a
    VerifiedAbsence.
    """
    st, lim = kit
    d = tmp_path / spec.id
    spec.serve(monkeypatch, spec.good())
    assert isinstance(spec.search(d, _hit_q(spec), st, lim), Hit)
    before = spec.rows(d)
    assert before > 0

    spec.backdate(d)
    spec.serve(monkeypatch, spec.drifted())
    miss = spec.search(d, _miss_q(spec), st, lim)
    assert isinstance(miss, NON_ABSENCE), miss
    assert DRIFT in miss.detail and spec.missing in miss.detail
    assert "NOT an absence" in miss.detail
    assert spec.rows(d) == before

    # The kept (stale) snapshot still answers hits, flagged.
    hit = spec.search(d, _hit_q(spec), st, lim)
    assert isinstance(hit, Hit), hit
    assert not hit.coverage.is_clean


@pytest.mark.parametrize("spec", SPECS, ids=_ids)
def test_drifted_snapshot_on_cold_index_is_a_non_absence(spec, tmp_path, kit, monkeypatch):
    """With no previous index, a drifted file yields a non-absence, not an empty index.

    Before, a cold ingest of a drifted file could mark the dataset indexed with
    empty key fields (or no rows) and answer VerifiedAbsence immediately.
    """
    st, lim = kit
    d = tmp_path / spec.id
    spec.serve(monkeypatch, spec.drifted())
    out = spec.search(d, _miss_q(spec), st, lim)
    assert isinstance(out, NON_ABSENCE), out
    assert DRIFT in out.detail and spec.missing in out.detail


@pytest.mark.parametrize("spec", SPECS, ids=_ids)
def test_correct_file_still_indexes_and_certifies_a_genuine_miss(spec, tmp_path, kit, monkeypatch):
    """No over-blocking: a well-formed file indexes, finds its rows, and a real miss is still VerifiedAbsence."""
    st, lim = kit
    d = tmp_path / spec.id
    spec.serve(monkeypatch, spec.good())
    assert isinstance(spec.search(d, _hit_q(spec), st, lim), Hit)
    miss = spec.search(d, _miss_q(spec), st, lim)
    assert isinstance(miss, VerifiedAbsence), miss


def test_drift_refusal_uses_the_cooloff(tmp_path, kit, monkeypatch):
    """A drifted file is recorded like a regression refusal: no re-download inside the cool-off."""
    st, lim = kit
    d = tmp_path / "icij_cool"
    tx = _activate(_Tx(lambda url: _Icij._zip(NAMES, name_col="entity_name")))
    first = icij.search(MISS, store=st, limiter=lim, cache_dir=d, use_cache=False)
    second = icij.search(MISS, store=st, limiter=lim, cache_dir=d, use_cache=False)
    assert isinstance(first, NON_ABSENCE) and isinstance(second, NON_ABSENCE)
    assert DRIFT in second.detail and "Not re-downloading" in second.detail
    assert len(tx.downloads) == 1


# --- key fields present as columns but mostly empty ------------------------------------

def test_populated_check_eu_names_mostly_empty():
    """The header survives but the name values moved: most rows have no WholeName.

    Before, such rows were indexed with the logical id as the entity's name.
    """
    body = "Entity_LogicalId;NameAlias_WholeName;NameAlias_NewName\n" + "".join(
        f"{i};;Person {i}\n" for i in range(9)) + "99;Real Name;\n"
    with pytest.raises(core_bulk.SchemaDrift, match="NameAlias_WholeName"):
        sanctions.parse_eu_csv(body)


def test_populated_check_icij_names_mostly_empty():
    """A nodes file whose `name` column is present but empty is drift (address files excepted)."""
    body = _zip({"nodes-entities.csv": "node_id,name\n" + "".join(f"{i},\n" for i in range(9)) + "9,ACME\n"})
    with pytest.raises(core_bulk.SchemaDrift, match="node_id \\+ name"):
        icij.parse_icij_payload(body)
    addr_only_blank = _zip({
        "nodes-entities.csv": "node_id,name\n1,ACME\n",
        "nodes-addresses.csv": "node_id,name,address\n" + "".join(f"{10 + i},,Street {i}\n" for i in range(9)),
    })
    nodes, _ = icij.parse_icij_payload(addr_only_blank)
    assert [n["name"] for n in nodes] == ["ACME"]


def test_populated_check_fec_malformed_committee_ids(tmp_path):
    """Same field count, wrong content: `CMTE_ID` no longer looks like C + 8 digits."""
    conn = fec.conn_for(tmp_path / "fecdb")
    z = tmp_path / "cm.zip"
    z.write_bytes(_fec_cm(NAMES, rotate=True))
    with pytest.raises(core_bulk.SchemaDrift, match="CMTE_ID"):
        fec.index_zip_stream(conn, "cm", 2024, z)
    assert conn.execute("SELECT COUNT(*) FROM fec_committees").fetchone()[0] == 0
    conn.close()


def test_required_column_constants_are_declared():
    """Each bulk dataset names the upstream columns its search reads."""
    assert set(sanctions.REQUIRED_FIELDS) == {"ofac", "eu", "uk", "un"}
    assert "Foreign Principal" in fara.REQUIRED_COLUMNS
    assert "Broker Name" in brokers.REQUIRED_COLUMNS
    assert {"node_id", "name"} <= set(icij.REQUIRED_NODE_COLUMNS)
    assert {"Name", "First", "Last"} <= set(exclusions.REQUIRED_COLUMNS)
    assert set(fec.REQUIRED_FIELDS) == {"cm", "pas2", "oth"}
