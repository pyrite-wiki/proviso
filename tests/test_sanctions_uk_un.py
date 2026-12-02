"""Tests for #22 UK FCDO Sanctions List & UN Security Council XML in `sanctions`."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from proviso.cli import main
from proviso.core import investigate
from proviso.core.bulk import inspect_bulk_status, open_index_db
from proviso.core.http import use_transport
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Hit, RateLimited, VerifiedAbsence
from proviso.core.store import Store
from proviso.sources import sanctions

UK_CSV_SAMPLE = (
    "Report Date: 2026-11-30\n"
    "Unique ID,OFSI Group ID,Designation Type,Regime Name,Name Type,Name 6,Name 1,Name 2,Name 3,Name 4,Name 5,Name Non-Latin Script,DOB,Country,Other Information\n"
    "UK1001,,Individual,Russia,Primary Name,VOLKOV,Dmitri,Sergeevich,,,,,1974-05-12,Russia,Sanctioned financier (no OFSI Group ID)\n"
    "UK1001,,Individual,Russia,Alias,VOLKOV,Dima,S.,,,,,1974-05-12,Russia,\n"
    "UK1002,15500,Entity,Russia,Primary Name,BASTION HOLDINGS LTD,,,,,,,,United Kingdom,Holding vehicle\n"
)

UN_XML_SAMPLE = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n'
    b'<CONSOLIDATED_LIST dateGenerated="2026-11-28T00:00:00Z">\n'
    b"  <INDIVIDUALS>\n"
    b"    <INDIVIDUAL>\n"
    b"      <DATAID>6908555</DATAID>\n"
    b"      <FIRST_NAME>Tariq</FIRST_NAME>\n"
    b"      <SECOND_NAME>AL-MANSOOR</SECOND_NAME>\n"
    b"      <UN_LIST_TYPE>Al-Qaida</UN_LIST_TYPE>\n"
    b"      <INDIVIDUAL_DATE_OF_BIRTH><YEAR>1979</YEAR></INDIVIDUAL_DATE_OF_BIRTH>\n"
    b"      <NATIONALITY><VALUE>Syria</VALUE></NATIONALITY>\n"
    b"      <INDIVIDUAL_ALIAS><ALIAS_NAME>Abu Tariq</ALIAS_NAME></INDIVIDUAL_ALIAS>\n"
    b"      <COMMENTS1>Facilitator</COMMENTS1>\n"
    b"    </INDIVIDUAL>\n"
    b"  </INDIVIDUALS>\n"
    b"  <ENTITIES>\n"
    b"    <ENTITY>\n"
    b"      <DATAID>6909999</DATAID>\n"
    b"      <FIRST_NAME>AL-NOUR SHIPPING GROUP</FIRST_NAME>\n"
    b"      <UN_LIST_TYPE>ISIL</UN_LIST_TYPE>\n"
    b"      <ENTITY_ALIAS><ALIAS_NAME>Nour Maritime Co</ALIAS_NAME></ENTITY_ALIAS>\n"
    b"      <ENTITY_ADDRESS><COUNTRY>Yemen</COUNTRY></ENTITY_ADDRESS>\n"
    b"      <COMMENTS1>Maritime front</COMMENTS1>\n"
    b"    </ENTITY>\n"
    b"  </ENTITIES>\n"
    b"</CONSOLIDATED_LIST>\n"
)


def test_parse_uk_csv_banner_skip_name_reconstruction_and_optional_ofsi():
    ents, aliases = sanctions.parse_uk_csv(UK_CSV_SAMPLE)
    assert len(ents) == 2
    by_id = {e["entity_id"]: e for e in ents}
    assert by_id["UK1001"]["primary_name"] == "Dmitri Sergeevich VOLKOV"
    assert by_id["UK1001"]["birth_year"] == "1974"
    assert by_id["UK1002"]["primary_name"] == "BASTION HOLDINGS LTD"
    assert "OFSI Group ID: 15500" in by_id["UK1002"]["remarks"]

    volkov_aliases = {a["alias_name"] for a in aliases if a["entity_id"] == "UK1001"}
    assert "Dmitri Sergeevich VOLKOV" in volkov_aliases
    assert "Dima S. VOLKOV" in volkov_aliases


def test_parse_un_xml_entities_aliases_and_rejects_doctype():
    ents, aliases = sanctions.parse_un_xml(UN_XML_SAMPLE)
    assert len(ents) == 2
    by_id = {e["entity_id"]: e for e in ents}
    assert by_id["6908555"]["primary_name"] == "Tariq AL-MANSOOR"
    assert by_id["6908555"]["birth_year"] == "1979"
    assert by_id["6908555"]["country"] == "Syria"
    assert by_id["6909999"]["primary_name"] == "AL-NOUR SHIPPING GROUP"

    alias_names = {a["alias_name"] for a in aliases}
    assert {"Tariq AL-MANSOOR", "Abu Tariq", "AL-NOUR SHIPPING GROUP", "Nour Maritime Co"} <= alias_names

    bomb_xml = b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><CONSOLIDATED_LIST/>'
    with pytest.raises(ValueError, match="DOCTYPE"):
        sanctions.parse_un_xml(bomb_xml)


def test_sanctions_uk_un_cli_and_sha256_caveats(monkeypatch, tmp_path, capsys):
    cdir = tmp_path / "sanctions_cache"
    monkeypatch.setenv("PROVISO_STORE_PATH", str(tmp_path / "store.db"))

    class _FourListTx:
        def get(self, url: str, *, source: str, query: str = "", **kw):
            return None, None

        def post_json(self, url: str, payload: dict, *, source: str, query: str = "", **kw):
            return "{}", None

        def download_file(self, url: str, dest: Path, *, source: str, query: str, **kw):
            dest.parent.mkdir(parents=True, exist_ok=True)
            if "SDN.CSV" in url or dest.name.startswith("ofac"):
                dest.write_text('36,"OFAC DUMMY",-0-,"CUBA",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-\n', encoding="utf-8")
            elif "UK-Sanctions-List" in url or dest.name.startswith("uk"):
                dest.write_text(UK_CSV_SAMPLE, encoding="utf-8")
            elif "consolidated.xml" in url or dest.name.startswith("un"):
                dest.write_bytes(UN_XML_SAMPLE)
            else:
                dest.write_text(
                    "Entity_LogicalId;NameAlias_WholeName;Entity_Regulation_Programme\n"
                    "900;EU DUMMY;UKRAINE\n",
                    encoding="utf-8",
                )
            return dest, None

    with use_transport(_FourListTx()):
        assert main(["sanctions", "Dmitri Volkov", "--list", "uk", "--cache-dir", str(cdir), "--json"]) == 10
        uk_hit = json.loads(capsys.readouterr().out)
        assert uk_hit["results"][0]["meta"]["list"] == "uk"

        assert main(["sanctions", "Nour Maritime", "--list", "un", "--cache-dir", str(cdir), "--json"]) == 10
        un_hit = json.loads(capsys.readouterr().out)
        assert un_hit["results"][0]["meta"]["list"] == "un"

        assert main(["sanctions", "Nobody Present", "--list", "uk,un", "--cache-dir", str(cdir), "--json"]) == 11
        abs_out = json.loads(capsys.readouterr().out)
        assert abs_out["outcome"] == "VerifiedAbsence"
        freshness = abs_out["caveats"][0]
        assert "sha256=" in freshness
        assert "date=2026-11-30" in freshness
        assert "date=2026-11-28" in freshness

    # Bad list option fails closed as AccessBlocker(WRONG_ID_TYPE)
    with Store(tmp_path / "store.db") as st:
        bad = investigate.run_single_source(
            "sanctions",
            "Dmitri Volkov",
            extra={"list": "ofac,mars"},
            store=st,
        )
        assert isinstance(bad, AccessBlocker)
        assert bad.coverage.errored == {"sanctions": "bad-option"}


def test_sanctions_partial_list_failure_never_yields_verified_absence(tmp_path):
    class _PartialFailTx:
        def get(self, url: str, *, source: str, query: str = "", **kw):
            return None, None

        def post_json(self, url: str, payload: dict, *, source: str, query: str = "", **kw):
            return "{}", None

        def download_file(self, url: str, dest: Path, *, source: str, query: str, **kw):
            dest.parent.mkdir(parents=True, exist_ok=True)
            if "consolidated.xml" in url or dest.name.startswith("un"):
                return None, AccessBlocker(
                    query=query,
                    coverage=None,
                    mechanism="server-error",
                    url=url,
                    detail="UN XML HTTP 503",
                )
            if "SDN.CSV" in url or dest.name.startswith("ofac"):
                dest.write_text('36,"OFAC ONLY TARGET",-0-,"CUBA",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-\n', encoding="utf-8")
            elif "UK-Sanctions-List" in url or dest.name.startswith("uk"):
                dest.write_text(UK_CSV_SAMPLE, encoding="utf-8")
            else:
                dest.write_text(
                    "Entity_LogicalId;NameAlias_WholeName;Entity_Regulation_Programme\n"
                    "900;EU DUMMY;UKRAINE\n",
                    encoding="utf-8",
                )
            return dest, None

    with Store(tmp_path / "pfail.db") as st, use_transport(_PartialFailTx()):
        lim = Limiter(st)
        # 3 clean + 1 error with 0 matches -> RateLimited (NOT VerifiedAbsence!)
        out_abs = sanctions.search(
            "Completely Absent Name",
            store=st,
            limiter=lim,
            cache_dir=tmp_path / "sanc_pf",
            use_cache=False,
        )
        assert not isinstance(out_abs, VerifiedAbsence)
        assert isinstance(out_abs, RateLimited)

        # Positive match still returns Hit with dirty coverage noted
        out_hit = sanctions.search(
            "Dmitri Volkov",
            store=st,
            limiter=lim,
            cache_dir=tmp_path / "sanc_pf",
            use_cache=False,
        )
        assert isinstance(out_hit, Hit)
        assert out_hit.coverage.errored == {"sanctions:un": "AccessBlocker"}


def test_sanctions_v1_sqlite_schema_migrates_in_place(tmp_path):
    cdir = tmp_path / "v1_sanc"
    cdir.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(cdir / "index.db")
    db.executescript(
        """
        CREATE TABLE sanctions_entities (
            list_name TEXT NOT NULL, entity_id TEXT NOT NULL, primary_name TEXT NOT NULL,
            entity_type TEXT, programme TEXT, birth_year TEXT, country TEXT,
            pub_url TEXT, remarks TEXT, PRIMARY KEY (list_name, entity_id)
        );
        CREATE TABLE sanctions_aliases (
            id INTEGER PRIMARY KEY AUTOINCREMENT, list_name TEXT NOT NULL, entity_id TEXT NOT NULL,
            alias_name TEXT NOT NULL, norm_name TEXT NOT NULL, is_primary INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE sanctions_indexed_files (
            list_name TEXT PRIMARY KEY, indexed_at REAL NOT NULL,
            entity_count INTEGER NOT NULL, alias_count INTEGER NOT NULL
        );
        INSERT INTO sanctions_indexed_files VALUES ('ofac', 1700000000.0, 1, 1);
        """
    )
    db.commit()
    db.close()

    conn = sanctions.conn_for(cdir)
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(sanctions_indexed_files)").fetchall()}
        assert {"sha256", "source_date"} <= cols
        u_ent, u_ali = sanctions.parse_uk_csv(UK_CSV_SAMPLE)
        sanctions.index_sanctions_data(conn, "uk", u_ent, u_ali, sha256="abc123def456", source_date="2026-11-30")
    finally:
        conn.close()

    st = inspect_bulk_status("sanctions", cache_dir=cdir)
    assert st["datasets"]["uk"]["ready"] is True
    assert st["datasets"]["ofac"]["ready"] is True
    assert st["bulk_ready"] is False  # eu and un not yet indexed
