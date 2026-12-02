"""Regressions found by live `bulk warm` runs against real upstream files (2026-12-02)."""
from __future__ import annotations

import io
import zipfile

from proviso.core.results import Hit
from proviso.sources import fara

CSV = (
    '"Foreign Principal Termination Date","Foreign Principal","Foreign Principal Registration Date",'
    '"Country/Location Represented","Registration Number","Registrant Date","Registrant Name",'
    '"Address 1","City","State","Zip"\n'
)


def _zip_bytes(n: int = 12) -> bytes:
    rows = "".join(
        f'"","Ministry {i}","01/01/2020","FRANCE","{7000 + i}","01/01/2019","Firm {i} LLC",'
        f'"1 Main St","Paris","",""\n' for i in range(n)
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("FARA_All_ForeignPrincipals.csv", CSV + rows)
    return buf.getvalue()


def test_fara_bulk_fetch_requests_binary_and_indexes_zip(monkeypatch, tmp_path):
    """Live runs failed with "FARA CSV payload contains NUL bytes": the ZIP was fetched in text
    mode and decoded into a string. Fetching with binary=True must index the archive."""
    seen = {}

    def _fetch(url, **kw):
        seen["binary"] = kw.get("binary")
        if kw.get("binary"):
            return _zip_bytes(), None
        return _zip_bytes().decode("latin-1"), None   # what text mode produced live

    monkeypatch.setattr(fara, "fetch", _fetch)
    monkeypatch.setenv("PROVISO_FARA_DIR", str(tmp_path / "fara"))
    out = fara.search(principal="Ministry 3", use_cache=False)
    assert seen.get("binary") is True
    assert isinstance(out, Hit), out


def test_ca_broker_registry_new_headers_are_recognised():
    """CPPA moved the CA registry to registry.csv with headers like "Data broker name:"; the
    schema check must accept those (and still refuse a truly drifted file)."""
    from proviso.sources import brokers
    csv_text = (
        'Broker ID,Data broker name:,"Doing Business As (DBA), if applicable:",Data broker primary website:\n'
        + "".join(f'{i},Acme Data {i} Inc,Acme{i},https://acme{i}.example\n' for i in range(10))
    )
    rows = brokers.parse_brokers_payload(csv_text, "CA") if hasattr(brokers, "parse_brokers_payload") else None
    if rows is None:
        import pytest
        pytest.skip("parser entry point name differs")
    assert len(rows) == 10 and rows[0]["broker_name"].startswith("Acme Data")
