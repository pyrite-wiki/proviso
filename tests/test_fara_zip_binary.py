"""FARA's bulk file is a ZIP; it must be fetched as bytes (live regression)."""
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
