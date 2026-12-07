"""Sanctions — OFAC SDN and EU Consolidated Financial Sanctions lists (#3).

Verified live 2026-08-19 and 2026-10-30:
  * OFAC SDN (open bulk CSV, no key, ~5.6 MB):
    `https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV`
  * EU Consolidated Financial Sanctions (open bulk CSV, no key, ~25 MB, `;`-delimited):
    `https://webgate.ec.europa.eu/fsd/fsf/public/files/csvFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw`

The research question this answers: *is this entity or individual under U.S. or
EU sanction, under which programme, and since when?*

Architecture & Transliteration Discipline (transliteration and multi-row alias discipline):
  1. Built on the shared local SQLite bulk-index architecture (`~/.proviso/sanctions_bulk/index.db`,
     overridable via `PROVISO_SANCTIONS_CACHE`).
  2. In the EU CSV, one subject spans many rows (each alias, birth date, address,
     and regulation is its own row sharing `Entity_LogicalId`). We group by
     `Entity_LogicalId` and index every `NameAlias_WholeName` as a searchable
     alias of that entity. In OFAC SDN, we index the primary name plus any `-0-`
     aka/fka remarks extracted from the remarks column.
  3. Two-tier matching:
     * Normalize strings with NFKD, diacritic stripping, casefolding, punctuation
       removal, and legal-suffix removal (`LLC`, `INC`, `LTD`, `GMBH`, `PJSC`,
       `JSC`, `OOO`, `AO`, `SA`, `BV`).
     * `exact_match`: normalized query equals a normalized primary name or
       registered alias (or token-set exact match).
     * `possible_match`: token-sort Jaro-Winkler similarity >= threshold (default
       0.85). Fuzzy hits are ALWAYS labelled `possible_match`, never `exact_match`.
  4. Absence semantics: a `VerifiedAbsence` requires every requested list (`ofac`
     and `eu` by default) to be indexed and healthy, and states the index age
     and transliteration bounds in `caveats`.
"""
from __future__ import annotations

import csv
import io
import re
import sqlite3
import time
import unicodedata
from pathlib import Path
import xml.etree.ElementTree as ET

from ..core.env import env_get
from ..core.bulk import (SchemaDrift, SnapshotRegression, bulk_lock, require_columns,
                         require_populated, schema_drift_outcome, clear_refusal, cooloff_outcome,
                         refuse_snapshot, bulk_max_age_s, bulk_root,
                         check_snapshot_regression, download_bulk_file, file_sha256,
                         index_is_stale, open_index_db, raw_file_is_fresh,
                         snapshot_id, snapshot_regression_outcome, stale_index_outcome)
from ..core.limits import Limiter
from ..core.results import (AccessBlocker, Blocker, Coverage, Hit, Probe,
                            RateLimited, Result, absence_meta, replay_cached,
                            verified_absence)
from ..core.store import Store, cache_key, open_store

SOURCE = "sanctions"

URLS = {
    "ofac": "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV",
    "eu": "https://webgate.ec.europa.eu/fsd/fsf/public/files/csvFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw",
    "uk": "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv",
    "un": "https://scsanctions.un.org/resources/xml/en/consolidated.xml",
}
ALL_LISTS: tuple[str, ...] = ("ofac", "eu", "uk", "un")

#: OFAC, the EU, the UK FCDO and the UN all amend their lists without notice,
#: often several times a week, so a local snapshot older than a day cannot
#: certify that a name is absent (#48). Override with PROVISO_SANCTIONS_MAX_AGE_S.
MAX_AGE_S = 24 * 3600


def current_max_age_s() -> float:
    return bulk_max_age_s(SOURCE, MAX_AGE_S)


def parse_list_selection(value: str | list[str] | tuple[str, ...] | None = "all") -> tuple[str, ...]:
    """Parse a sanctions list selector into a canonical deduplicated tuple."""
    if value is None:
        return ALL_LISTS
    if isinstance(value, str):
        raw_tokens = [tok.strip().lower() for tok in value.split(",") if tok.strip()]
    else:
        raw_tokens = [str(tok).strip().lower() for tok in value if str(tok).strip()]
    if not raw_tokens or "all" in raw_tokens:
        return ALL_LISTS
    bad = [tok for tok in raw_tokens if tok not in ALL_LISTS]
    if bad:
        raise ValueError(
            f"Unknown sanctions list(s) {', '.join(bad)}; valid: all, {', '.join(ALL_LISTS)}"
        )
    chosen = set(raw_tokens)
    return tuple(lst for lst in ALL_LISTS if lst in chosen)


#: Upstream fields each list's search reads (#44). OFAC's SDN.CSV has no
#: header row, so its fields are positional; the others are named. A file
#: missing them, or with the key name empty in most rows, is refused as
#: schema drift rather than indexed into an index that matches nothing.
REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    "ofac": ("ent_num (column 1, numeric)", "SDN_Name (column 2)"),
    "eu": ("Entity_LogicalId", "NameAlias_WholeName"),
    "uk": ("Unique ID", "Name 6"),
    "un": ("DATAID or REFERENCE_NUMBER", "FIRST_NAME or NAME_ORIGINAL_SCRIPT"),
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS sanctions_entities (
    list_name TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    primary_name TEXT NOT NULL,
    entity_type TEXT,
    programme TEXT,
    birth_year TEXT,
    country TEXT,
    pub_url TEXT,
    remarks TEXT,
    PRIMARY KEY (list_name, entity_id)
);
CREATE TABLE IF NOT EXISTS sanctions_aliases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    list_name TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    alias_name TEXT NOT NULL,
    norm_name TEXT NOT NULL,
    is_primary INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sanctions_norm ON sanctions_aliases(norm_name);
CREATE INDEX IF NOT EXISTS idx_sanctions_ent ON sanctions_aliases(list_name, entity_id);
CREATE TABLE IF NOT EXISTS sanctions_indexed_files (
    list_name TEXT PRIMARY KEY,
    indexed_at REAL NOT NULL,
    entity_count INTEGER NOT NULL,
    alias_count INTEGER NOT NULL,
    sha256 TEXT,
    source_date TEXT
);
"""

_LEGAL_SUFFIXES = {
    "llc", "inc", "incorporated", "ltd", "limited", "corp", "corporation",
    "co", "company", "gmbh", "ag", "sa", "sarl", "bv", "nv", "plc",
    "pjsc", "ojsc", "jsc", "ooo", "ao", "zao", "pao", "srl", "spa",
}


def normalize_name(name: str) -> str:
    """NFKD, strip diacritics, lowercase, remove punctuation and legal suffixes."""
    if not name:
        return ""
    nfkd = unicodedata.normalize("NFKD", name)
    ascii_str = "".join(c for c in nfkd if not unicodedata.combining(c))
    # Replace punctuation (including commas in "LAST, First") with spaces
    tokens = re.findall(r"[a-z0-9]+", ascii_str.lower())
    filtered = [t for t in tokens if t not in _LEGAL_SUFFIXES] or tokens
    return " ".join(filtered)


def token_sort_key(norm: str) -> str:
    return " ".join(sorted(norm.split()))


def _jaro_winkler(s1: str, s2: str) -> float:
    """Pure-Python Jaro-Winkler similarity in [0.0, 1.0]."""
    if s1 == s2:
        return 1.0
    len1, len2 = len(s1), len(s2)
    if not len1 or not len2:
        return 0.0
    match_dist = max(0, (max(len1, len2) // 2) - 1)
    s1_matches = [False] * len1
    s2_matches = [False] * len2
    matches = 0
    for i in range(len1):
        start = max(0, i - match_dist)
        end = min(i + match_dist + 1, len2)
        for j in range(start, end):
            if not s2_matches[j] and s1[i] == s2[j]:
                s1_matches[i] = s2_matches[j] = True
                matches += 1
                break
    if not matches:
        return 0.0
    t = 0
    k = 0
    for i in range(len1):
        if s1_matches[i]:
            while not s2_matches[k]:
                k += 1
            if s1[i] != s2[k]:
                t += 1
            k += 1
    jaro = ((matches / len1) + (matches / len2) + ((matches - t / 2) / matches)) / 3.0
    prefix = 0
    for c1, c2 in zip(s1[:4], s2[:4]):
        if c1 == c2:
            prefix += 1
        else:
            break
    return jaro + prefix * 0.1 * (1.0 - jaro)


def similarity_score(query_norm: str, target_norm: str) -> float:
    """Token-sort Jaro-Winkler combined with token-set overlap."""
    if not query_norm or not target_norm:
        return 0.0
    if query_norm == target_norm:
        return 1.0
    q_sorted = token_sort_key(query_norm)
    t_sorted = token_sort_key(target_norm)
    if q_sorted == t_sorted:
        return 1.0
    jw = max(_jaro_winkler(query_norm, target_norm),
             _jaro_winkler(q_sorted, t_sorted))
    q_toks = set(query_norm.split())
    t_toks = set(target_norm.split())
    if q_toks and q_toks <= t_toks:
        # Query tokens are a strict subset (e.g. missing middle name / patronymic)
        jw = max(jw, 0.88 + 0.10 * (len(q_toks) / len(t_toks)))
    return round(min(0.999, jw), 4)


_INDIVIDUAL_TYPES = {"individual", "person", "p"}
_NAME_PARTICLES = {"al", "el", "bin", "ibn", "abu", "de", "da", "del", "van", "von", "der", "la", "le"}


def query_surname_tokens(query: str) -> set[str]:
    """Best guess at the surname tokens of a person-name query.

    ``"LAST, First"`` puts the surname before the comma; otherwise the last
    token is taken (Western order). Single-token queries return an empty set:
    there is no first/last distinction to make.
    """
    raw = query or ""
    if "," in raw:
        part = normalize_name(raw.split(",", 1)[0])
        toks = part.split()
    else:
        all_toks = normalize_name(raw).split()
        if len(all_toks) < 2:
            return set()
        toks = all_toks[-1:]
    core = {t for t in toks if t not in _NAME_PARTICLES}
    return core or set(toks)


def surname_matched(surname_toks: set[str], alias_norm: str) -> bool:
    """True when any surname token equals or nearly equals (JW >= 0.9) an alias token."""
    if not surname_toks:
        return True
    alias_toks = alias_norm.split()
    return any(st == at or _jaro_winkler(st, at) >= 0.9
               for st in surname_toks for at in alias_toks)


def _cache_dir() -> Path:
    if (env_get("PROVISO_SANCTIONS_CACHE") or "").strip():
        return bulk_root(SOURCE, "PROVISO_SANCTIONS_CACHE")
    return bulk_root(SOURCE, "PROVISO_SANCTIONS_DIR")


def conn_for(cache_dir: Path | None = None) -> sqlite3.Connection:
    conn = open_index_db(cache_dir or _cache_dir(), SCHEMA)
    cols = {str(r[1]).lower() for r in conn.execute("PRAGMA table_info(sanctions_indexed_files)").fetchall()}
    altered = False
    if "sha256" not in cols:
        conn.execute("ALTER TABLE sanctions_indexed_files ADD COLUMN sha256 TEXT")
        altered = True
    if "source_date" not in cols:
        conn.execute("ALTER TABLE sanctions_indexed_files ADD COLUMN source_date TEXT")
        altered = True
    if altered:
        conn.commit()
    return conn


_AKA_RE = re.compile(r"a\.k\.a\.\s*'([^']+)'|f\.k\.a\.\s*'([^']+)'", re.I)
_DOB_YEAR_RE = re.compile(r"\bDOB\s+[^;]*?\b((?:19|20)\d{2})\b", re.I)
_PROGRAMME_SPLIT_RE = re.compile(r"\]\s*\[")


def normalize_programme(raw: str | None) -> str:
    """Normalize bracket-delimited sanctions programme strings (e.g. OFAC SDN).

    OFAC's SDN.CSV encodes multiple programmes as ``UKRAINE-EO13662] [RUSSIA-EO14024``.
    Splits on ``] [`` (stripping outer ``[``/``]`` on each segment) and joins with ``, ``.
    """
    text = (raw or "").strip()
    if not text:
        return ""
    if _PROGRAMME_SPLIT_RE.search(text):
        parts = []
        for part in _PROGRAMME_SPLIT_RE.split(text):
            cleaned = part.strip().lstrip("[").rstrip("]").strip()
            if cleaned:
                parts.append(cleaned)
        return ", ".join(parts)
    if text.startswith("[") and text.endswith("]"):
        return text[1:-1].strip()
    return text


def parse_ofac_csv(raw_text: str) -> tuple[list[dict], list[dict]]:
    """Parse OFAC SDN.CSV into `(entities, aliases)`. Raises ValueError on bad shape."""
    entities: list[dict] = []
    aliases: list[dict] = []
    reader = csv.reader(io.StringIO(raw_text))
    total_rows = 0
    valid_rows = 0
    named_rows = 0
    for row in reader:
        if not row or len(row) == 1 and row[0].strip() in ("", "\x1a"):
            continue
        total_rows += 1
        if len(row) < 4 or not str(row[0]).strip().isdigit():
            continue
        valid_rows += 1
        ent_num = row[0].strip()
        name = row[1].strip().strip('"')
        if name and name != "-0-":
            named_rows += 1
        sdn_type = row[2].strip()
        program_raw = row[3].strip()
        program = normalize_programme(program_raw) if program_raw != "-0-" else ""
        remarks = row[11].strip() if len(row) > 11 else ""
        if remarks == "-0-":
            remarks = ""
        dob_m = _DOB_YEAR_RE.search(remarks)
        birth_year = dob_m.group(1) if dob_m else ""
        entities.append({
            "list_name": "ofac",
            "entity_id": ent_num,
            "primary_name": name,
            "entity_type": sdn_type if sdn_type != "-0-" else "entity",
            "programme": program,
            "birth_year": birth_year,
            "country": "",
            "pub_url": "https://sanctionssearch.ofac.treas.gov/",
            "remarks": remarks,
        })
        norm = normalize_name(name)
        if norm:
            aliases.append({
                "list_name": "ofac", "entity_id": ent_num,
                "alias_name": name, "norm_name": norm, "is_primary": 1,
            })
        for m in _AKA_RE.finditer(remarks):
            aka = (m.group(1) or m.group(2) or "").strip()
            aka_norm = normalize_name(aka)
            if aka_norm and aka_norm != norm:
                aliases.append({
                    "list_name": "ofac", "entity_id": ent_num,
                    "alias_name": aka, "norm_name": aka_norm, "is_primary": 0,
                })
    if not valid_rows or (total_rows and valid_rows / total_rows < 0.5):
        raise SchemaDrift("OFAC SDN CSV", [
            f"{REQUIRED_FIELDS['ofac'][0]} with >= 4 columns (valid in {valid_rows}/{total_rows} rows)"])
    require_populated("OFAC SDN CSV", valid_rows, {REQUIRED_FIELDS["ofac"][1]: named_rows})
    return entities, aliases


def parse_eu_csv(raw_text: str) -> tuple[list[dict], list[dict]]:
    """Parse EU Consolidated semicolon-delimited CSV into `(entities, aliases)`.

    Groups rows by `Entity_LogicalId` so every `NameAlias_WholeName` row is
    indexed as a searchable alias of that logical entity (#3).
    """
    sio = io.StringIO(raw_text.lstrip("\ufeff"))
    reader = csv.DictReader(sio, delimiter=";")
    headers = set(reader.fieldnames or [])
    require_columns("EU sanctions CSV", headers, {c: (c,) for c in REQUIRED_FIELDS["eu"]})

    by_id: dict[str, dict] = {}
    aliases_by_id: dict[str, dict[str, tuple[str, int]]] = {}
    # One EU subject spans many rows (aliases, addresses, birth dates, ...), and
    # non-alias rows legitimately carry no WholeName, so names are judged per
    # logical entity, ids per row.
    eu_total = eu_with_id = 0
    named_ids: set[str] = set()
    for row in reader:
        if not any((v or "").strip() for v in row.values() if isinstance(v, str)):
            continue
        eu_total += 1
        eid = (row.get("Entity_LogicalId") or "").strip()
        if not eid:
            continue
        eu_with_id += 1
        whole = (row.get("NameAlias_WholeName") or "").strip()
        if whole:
            named_ids.add(eid)
        prog = normalize_programme(row.get("Entity_Regulation_Programme"))
        pub_url = (row.get("Entity_Regulation_PublicationUrl") or "").strip()
        stype = (row.get("Entity_SubjectType_ClassificationCode") or row.get("Entity_SubjectType") or "").strip()
        byear = (row.get("BirthDate_Year") or "").strip()
        country = (row.get("Address_CountryIso2Code") or row.get("Citizenship_CountryIso2Code") or "").strip()
        remark = (row.get("Entity_Remark") or "").strip()

        ent = by_id.get(eid)
        if ent is None:
            ent = {
                "list_name": "eu",
                "entity_id": eid,
                "primary_name": whole or eid,
                "entity_type": stype,
                "programme": prog,
                "birth_year": byear,
                "country": country,
                "pub_url": pub_url,
                "remarks": remark,
            }
            by_id[eid] = ent
            aliases_by_id[eid] = {}
        else:
            if not ent["primary_name"] and whole:
                ent["primary_name"] = whole
            if not ent["programme"] and prog:
                ent["programme"] = prog
            if not ent["birth_year"] and byear:
                ent["birth_year"] = byear
            if not ent["country"] and country:
                ent["country"] = country
            if not ent["pub_url"] and pub_url:
                ent["pub_url"] = pub_url

        if whole:
            norm = normalize_name(whole)
            if norm and norm not in aliases_by_id[eid]:
                is_prim = 1 if whole == ent["primary_name"] else 0
                aliases_by_id[eid][norm] = (whole, is_prim)

    require_populated("EU sanctions CSV", eu_total, {"Entity_LogicalId": eu_with_id})
    require_populated("EU sanctions CSV", len(by_id), {"NameAlias_WholeName (per entity)": len(named_ids)})
    if not by_id:
        raise ValueError("EU sanctions CSV contained zero logical entities")

    entities = list(by_id.values())
    aliases = [
        {"list_name": "eu", "entity_id": eid, "alias_name": raw_alias,
         "norm_name": norm, "is_primary": is_prim}
        for eid, amap in aliases_by_id.items()
        for norm, (raw_alias, is_prim) in amap.items()
    ]
    return entities, aliases


_UK_REPORT_DATE_RE = re.compile(r"Report Date\s*:\s*([^\r\n,]+)", re.I)
_XML_DANGEROUS_DECL_RE = re.compile(rb"<!\s*(?:doctype|entity)\b", re.I)


def _extract_uk_source_date(raw_text: str) -> str:
    for ln in raw_text.splitlines()[:5]:
        m = _UK_REPORT_DATE_RE.search(ln)
        if m:
            return m.group(1).strip()
    return ""


def _extract_un_source_date(raw_bytes: bytes | str) -> str:
    data = raw_bytes.encode("utf-8", errors="replace") if isinstance(raw_bytes, str) else raw_bytes
    if _XML_DANGEROUS_DECL_RE.search(data):
        return ""
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return ""
    return str(root.attrib.get("dateGenerated") or "").strip()


def parse_uk_csv(raw_text: str) -> tuple[list[dict], list[dict]]:
    """Parse UK FCDO Consolidated Sanctions CSV into `(entities, aliases)`.

    Skips preamble banner lines (such as `Report Date:...`), reconstructs
    `Individual` full names from `Name 1..5` + `Name 6` (surname) and
    `Entity`/`Ship` names from `Name 6`, treats `OFSI Group ID` as optional,
    and groups primary/alias rows by `Unique ID`.
    """
    if not raw_text or "\x00" in raw_text:
        raise ValueError("UK Sanctions CSV is empty or contains NUL bytes")
    low_head = raw_text[:1024].lstrip("\ufeff\r\n\t ").lower()
    if low_head.startswith(("<html", "<!doctype html", "<script", "<?xml")):
        raise ValueError("UK Sanctions CSV returned HTML/XML instead of CSV")

    lines = raw_text.lstrip("\ufeff").splitlines()
    hdr_idx: int | None = None
    for idx, ln in enumerate(lines):
        if not ln.strip():
            continue
        cols = [c.strip() for c in next(csv.reader([ln]))]
        col_set = set(cols)
        if "Unique ID" in col_set and "Name 6" in col_set:
            hdr_idx = idx
            break
    if hdr_idx is None:
        raise SchemaDrift("UK Sanctions CSV", list(REQUIRED_FIELDS["uk"]))

    reader = csv.DictReader(io.StringIO("\n".join(lines[hdr_idx:])))
    by_id: dict[str, dict] = {}
    aliases_by_id: dict[str, dict[str, tuple[str, int]]] = {}
    total_rows = 0
    valid_rows = 0

    for row in reader:
        if not row or not any((v or "").strip() for v in row.values()):
            continue
        total_rows += 1
        uid = (row.get("Unique ID") or "").strip()
        if not uid:
            continue
        dtype = (
            row.get("Designation Type")
            or row.get("Individual, Entity, Ship")
            or row.get("Group Type")
            or ""
        ).strip()
        name_parts = [(row.get(f"Name {i}") or "").strip() for i in range(1, 6)]
        surname_or_org = (row.get("Name 6") or "").strip()
        given = " ".join(p for p in name_parts if p)
        if dtype.lower() == "individual" or given:
            full_name = " ".join(p for p in (given, surname_or_org) if p).strip()
        else:
            full_name = surname_or_org
        non_latin = (row.get("Name Non-Latin Script") or row.get("Non-Latin Script Name") or "").strip()
        if not full_name and not non_latin:
            continue
        valid_rows += 1

        name_type = (row.get("Name Type") or "").strip().lower()
        is_primary_row = 1 if ("primary" in name_type or not name_type) else 0
        programme = normalize_programme(row.get("Regime Name") or row.get("Regime"))
        dob_raw = (row.get("DOB") or row.get("Date of Birth") or "").strip()
        dob_m = _DOB_YEAR_RE.search(dob_raw) or re.search(r"\b((?:19|20)\d{2})\b", dob_raw)
        birth_year = dob_m.group(1) if dob_m else ""
        country = (row.get("Country") or row.get("Nationality(/ies)") or "").strip()
        ofsi_id = (row.get("OFSI Group ID") or "").strip()
        other_info = (row.get("Other Information") or "").strip()
        remarks_parts = [p for p in (other_info, f"OFSI Group ID: {ofsi_id}" if ofsi_id else "") if p]
        remarks = "; ".join(remarks_parts)

        ent = by_id.get(uid)
        if ent is None:
            ent = {
                "list_name": "uk",
                "entity_id": uid,
                "primary_name": full_name or non_latin or uid,
                "entity_type": dtype or "entity",
                "programme": programme,
                "birth_year": birth_year,
                "country": country,
                "pub_url": "https://sanctionslist.fcdo.gov.uk/",
                "remarks": remarks,
            }
            by_id[uid] = ent
            aliases_by_id[uid] = {}
        else:
            if is_primary_row and full_name:
                ent["primary_name"] = full_name
            if not ent["programme"] and programme:
                ent["programme"] = programme
            if not ent["birth_year"] and birth_year:
                ent["birth_year"] = birth_year
            if not ent["country"] and country:
                ent["country"] = country
            if remarks and not ent["remarks"]:
                ent["remarks"] = remarks

        for candidate in (full_name, non_latin):
            if not candidate:
                continue
            norm = normalize_name(candidate)
            if norm:
                prev = aliases_by_id[uid].get(norm)
                prim_flag = 1 if candidate == ent["primary_name"] else is_primary_row
                if prev is None or prim_flag > prev[1]:
                    aliases_by_id[uid][norm] = (candidate, prim_flag)

    if not by_id or not valid_rows or (total_rows and valid_rows / total_rows < 0.5):
        raise SchemaDrift("UK Sanctions CSV", [
            f"Unique ID + Name 1-6 / Name Non-Latin Script (populated in {valid_rows}/{total_rows} rows)"])

    entities = list(by_id.values())
    aliases = [
        {
            "list_name": "uk",
            "entity_id": eid,
            "alias_name": raw_alias,
            "norm_name": norm,
            "is_primary": is_prim,
        }
        for eid, amap in aliases_by_id.items()
        for norm, (raw_alias, is_prim) in amap.items()
    ]
    return entities, aliases


def _xml_text(elem: ET.Element | None, path: str) -> str:
    if elem is None:
        return ""
    child = elem.find(path)
    if child is None or child.text is None:
        return ""
    return child.text.strip()


def parse_un_xml(raw_bytes: bytes | str) -> tuple[list[dict], list[dict]]:
    """Parse UN Security Council `consolidated.xml` into `(entities, aliases)`.

    Rejects `<!DOCTYPE` / `<!ENTITY` declarations prior to XML parsing to block
    DTD entity expansion attacks.
    """
    data = raw_bytes.encode("utf-8", errors="replace") if isinstance(raw_bytes, str) else raw_bytes
    if not data or b"\x00" in data:
        raise ValueError("UN Consolidated XML is empty or contains NUL bytes")
    if _XML_DANGEROUS_DECL_RE.search(data):
        raise ValueError("UN Consolidated XML rejected unsafe DOCTYPE/ENTITY declaration")

    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ValueError(f"UN Consolidated XML parse failed: {exc}") from exc

    if root.tag.split("}")[-1].upper() != "CONSOLIDATED_LIST":
        raise ValueError(f"UN Consolidated XML unexpected root element {root.tag!r}")

    entities: list[dict] = []
    aliases: list[dict] = []

    def _ingest_node(node: ET.Element, kind: str, alias_tag: str, addr_tag: str) -> bool:
        eid = _xml_text(node, "DATAID") or _xml_text(node, "REFERENCE_NUMBER")
        if not eid:
            return False
        name_parts = [
            _xml_text(node, tag)
            for tag in ("FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME")
        ]
        primary_name = " ".join(p for p in name_parts if p).strip()
        orig_script = _xml_text(node, "NAME_ORIGINAL_SCRIPT")
        if not primary_name:
            primary_name = orig_script
        if not primary_name:
            return False

        prog = normalize_programme(_xml_text(node, "UN_LIST_TYPE") or _xml_text(node, "LIST_TYPE/VALUE"))
        comments = _xml_text(node, "COMMENTS1")
        byear = ""
        if kind == "individual":
            for dob in node.findall("INDIVIDUAL_DATE_OF_BIRTH"):
                cand_yr = _xml_text(dob, "YEAR") or _xml_text(dob, "DATE")
                ym = re.search(r"\b((?:19|20)\d{2})\b", cand_yr)
                if ym:
                    byear = ym.group(1)
                    break
        country = ""
        if kind == "individual":
            for nat in node.findall("NATIONALITY"):
                val = _xml_text(nat, "VALUE")
                if val:
                    country = val
                    break
        if not country:
            for addr in node.findall(addr_tag):
                val = _xml_text(addr, "COUNTRY")
                if val:
                    country = val
                    break

        entities.append({
            "list_name": "un",
            "entity_id": eid,
            "primary_name": primary_name,
            "entity_type": kind,
            "programme": prog,
            "birth_year": byear,
            "country": country,
            "pub_url": "https://main.un.org/securitycouncil/en/sanctions/un-sc-consolidated-list",
            "remarks": comments,
        })

        seen_norms: dict[str, tuple[str, int]] = {}

        def _add_alias(raw_name: str, is_prim: int) -> None:
            norm = normalize_name(raw_name)
            if not norm:
                return
            prev = seen_norms.get(norm)
            if prev is None or is_prim > prev[1]:
                seen_norms[norm] = (raw_name, is_prim)

        _add_alias(primary_name, 1)
        if orig_script and orig_script != primary_name:
            _add_alias(orig_script, 0)
        for al_el in node.findall(alias_tag):
            al_name = _xml_text(al_el, "ALIAS_NAME")
            if al_name:
                _add_alias(al_name, 0)

        for norm, (raw_name, is_prim) in seen_norms.items():
            aliases.append({
                "list_name": "un",
                "entity_id": eid,
                "alias_name": raw_name,
                "norm_name": norm,
                "is_primary": is_prim,
            })
        return True

    un_nodes = un_ok = 0
    for ind in root.findall("./INDIVIDUALS/INDIVIDUAL"):
        un_nodes += 1
        un_ok += _ingest_node(ind, "individual", "INDIVIDUAL_ALIAS", "INDIVIDUAL_ADDRESS")
    for ent in root.findall("./ENTITIES/ENTITY"):
        un_nodes += 1
        un_ok += _ingest_node(ent, "entity", "ENTITY_ALIAS", "ENTITY_ADDRESS")

    if not un_nodes:
        raise SchemaDrift("UN Consolidated XML", ["INDIVIDUALS/INDIVIDUAL or ENTITIES/ENTITY elements"])
    require_populated("UN Consolidated XML", un_nodes,
                      {" + ".join(REQUIRED_FIELDS["un"]): un_ok})
    if not entities:
        raise ValueError("UN Consolidated XML contained 0 valid entities")
    return entities, aliases


def _ensure_fts_table(conn: sqlite3.Connection) -> bool:
    """Create optional SQLite FTS5 trigram pre-filter table if supported by local SQLite."""
    try:
        conn.execute(
            "CREATE VIRTUAL TABLE IF NOT EXISTS sanctions_aliases_fts "
            "USING fts5(list_name UNINDEXED, entity_id UNINDEXED, norm_name, tokenize='trigram')"
        )
        return True
    except sqlite3.OperationalError:
        return False


def _fts_trigram_query(q_norm: str) -> str | None:
    clean = q_norm.replace('"', " ").strip()
    grams: list[str] = []
    seen: set[str] = set()
    for i in range(max(0, len(clean) - 2)):
        g = clean[i:i + 3]
        if len(g) == 3 and g not in seen:
            seen.add(g)
            grams.append(f'"{g}"')
    if not grams:
        return None
    return " OR ".join(grams)


def _fts_prefilter_aliases(
    conn: sqlite3.Connection,
    lists: list[str],
    q_norm: str,
    *,
    exact_only: bool,
    threshold: float = 0.85,
) -> list[tuple] | None:
    """Return candidate `sanctions_aliases` rows via FTS5 trigram pre-filter, or None to scan."""
    tokens = [t for t in q_norm.split() if t]
    if exact_only:
        # Short tokens (< 3 chars) cannot match FTS5 trigrams reliably across word boundaries
        if len(q_norm) < 3 or any(len(t) < 3 for t in tokens):
            return None
    else:
        # FTS5 OR'd trigrams can miss short strings or permissive thresholds where Jaro-Winkler still scores
        if threshold < 0.85 or len(q_norm) < 8:
            return None
    match_expr = _fts_trigram_query(q_norm)
    if not match_expr:
        return None
    try:
        tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sanctions_aliases_fts'"
        ).fetchone()
        if not tbl:
            return None
        placeholders = ",".join("?" * len(lists))
        # Ensure the FTS table has actually been populated for the indexed lists
        for ln in lists:
            has_base = conn.execute(
                "SELECT 1 FROM sanctions_aliases WHERE list_name=? LIMIT 1", (ln,)
            ).fetchone()
            if has_base:
                has_fts = conn.execute(
                    "SELECT 1 FROM sanctions_aliases_fts WHERE list_name=? LIMIT 1", (ln,)
                ).fetchone()
                if not has_fts:
                    return None

        cand_sql = (
            f"SELECT DISTINCT a.list_name, a.entity_id, a.alias_name, a.norm_name, a.is_primary "
            f"FROM sanctions_aliases_fts f "
            f"JOIN sanctions_aliases a ON a.list_name = f.list_name AND a.entity_id = f.entity_id "
            f"WHERE f.list_name IN ({placeholders}) AND sanctions_aliases_fts MATCH ?"
        )
        args: list[object] = list(lists) + [match_expr]
        if exact_only:
            cand_sql += " AND length(a.norm_name) = ?"
            args.append(len(q_norm))
        return conn.execute(cand_sql, args).fetchall()
    except sqlite3.OperationalError:
        return None


def index_sanctions_data(
    conn: sqlite3.Connection,
    list_name: str,
    entities: list[dict],
    aliases: list[dict],
    *,
    sha256: str = "",
    source_date: str = "",
) -> None:
    """Replace `list_name` rows in the local SQLite index atomically."""
    _ensure_fts_table(conn)
    if conn.in_transaction:
        conn.rollback()
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS bulk_indexed_meta ("
            "dataset_key TEXT PRIMARY KEY, indexed_at REAL NOT NULL, row_count INTEGER NOT NULL)"
        )
        conn.execute("DELETE FROM sanctions_entities WHERE list_name=?", (list_name,))
        conn.execute("DELETE FROM sanctions_aliases WHERE list_name=?", (list_name,))
        conn.executemany(
            "INSERT OR REPLACE INTO sanctions_entities VALUES (?,?,?,?,?,?,?,?,?)",
            [(e["list_name"], e["entity_id"], e["primary_name"], e.get("entity_type"),
              e.get("programme"), e.get("birth_year"), e.get("country"),
              e.get("pub_url"), e.get("remarks")) for e in entities],
        )
        conn.executemany(
            "INSERT INTO sanctions_aliases (list_name, entity_id, alias_name, norm_name, is_primary) "
            "VALUES (?,?,?,?,?)",
            [(a["list_name"], a["entity_id"], a["alias_name"], a["norm_name"], a.get("is_primary", 0))
             for a in aliases],
        )
        try:
            conn.execute("DELETE FROM sanctions_aliases_fts WHERE list_name=?", (list_name,))
            conn.executemany(
                "INSERT INTO sanctions_aliases_fts (list_name, entity_id, norm_name) VALUES (?,?,?)",
                [(a["list_name"], a["entity_id"], a["norm_name"]) for a in aliases],
            )
        except sqlite3.OperationalError:
            pass
        now = time.time()
        conn.execute(
            "INSERT OR REPLACE INTO sanctions_indexed_files "
            "(list_name, indexed_at, entity_count, alias_count, sha256, source_date) "
            "VALUES (?,?,?,?,?,?)",
            (list_name, now, len(entities), len(aliases), sha256 or "", source_date or ""),
        )
        conn.execute(
            "INSERT OR REPLACE INTO bulk_indexed_meta (dataset_key, indexed_at, row_count) "
            "VALUES (?,?,?)",
            (list_name, now, len(entities)),
        )
        conn.commit()
    except BaseException:
        if conn.in_transaction:
            conn.rollback()
        raise


def ensure_list_indexed(list_name: str, conn: sqlite3.Connection, cache_dir: Path,
                        limiter: Limiter, force_refresh: bool = False,
                        progress_cb=None, transport=None):
    """Ensure `list_name` ('ofac', 'eu', 'uk', or 'un') is indexed in SQLite and fresh.

    Returns `(ok, indexed_at, err)`. When a refresh fails over an older
    snapshot, `ok` is False, `indexed_at` is the old snapshot's time (so the
    caller may still search it for hits) and `err` is a non-absence outcome.
    """
    max_age = current_max_age_s()

    def _current():
        return conn.execute(
            "SELECT indexed_at, entity_count FROM sanctions_indexed_files WHERE list_name=?",
            (list_name,),
        ).fetchone()

    row = _current()
    if row and row[1] > 0 and not force_refresh and not index_is_stale(row[0], max_age):
        return True, row[0], None

    with bulk_lock(cache_dir):
        row = _current()
        if row and row[1] > 0 and not force_refresh and not index_is_stale(row[0], max_age):
            return True, row[0], None
        prev_rows = int(row[1]) if row else 0
        prev_ts = float(row[0]) if row and prev_rows > 0 else 0.0
        prev_stale = prev_rows > 0 and index_is_stale(prev_ts, max_age)

        def _fail(err):
            if prev_rows <= 0:
                return False, 0.0, err
            if prev_stale:
                err = stale_index_outcome(list_name, SOURCE, f"{list_name.upper()} sanctions list",
                                          prev_ts, err, max_age_s=max_age)
            return False, prev_ts, err

        url = URLS[list_name]
        if not force_refresh:
            cooled = cooloff_outcome(conn, list_name, max_age, query=list_name, source=SOURCE,
                                     url=url, dataset=f"{list_name.upper()} sanctions list")
            if cooled is not None:
                return _fail(cooled)

        allowed, retry, why = limiter.reserve(SOURCE, wait_spacing=True)
        if not allowed:
            return _fail(RateLimited(
                query=list_name, coverage=Coverage(queried=[SOURCE], rate_limited=[SOURCE]),
                source=SOURCE, retry_after_s=int(retry) if retry else None, detail=why))

        ext = "xml" if list_name == "un" else "csv"
        dest = cache_dir / "raw" / f"{list_name}.{ext}"
        # Re-indexing an existing snapshot must fetch a new file: the raw file on
        # disk is the very snapshot that went stale.
        force_dl = force_refresh or prev_rows > 0 or not raw_file_is_fresh(dest, max_age)
        if transport is not None:
            path, err = download_bulk_file(
                url, dest, source=SOURCE, query=list_name, force=force_dl,
                progress_cb=progress_cb, transport=transport,
            )
        else:
            path, err = download_bulk_file(
                url, dest, source=SOURCE, query=list_name, force=force_dl,
                progress_cb=progress_cb,
            )
        limiter.note_outcome(SOURCE, err)
        if err is not None:
            return _fail(err)

        src_date = ""
        try:
            digest = file_sha256(path)
            if list_name == "un":
                raw_bytes = path.read_bytes()
                entities, aliases = parse_un_xml(raw_bytes)
                src_date = _extract_un_source_date(raw_bytes)
            else:
                raw_text = path.read_text(encoding="utf-8", errors="replace")
                if list_name == "ofac":
                    entities, aliases = parse_ofac_csv(raw_text)
                elif list_name == "uk":
                    entities, aliases = parse_uk_csv(raw_text)
                    src_date = _extract_uk_source_date(raw_text)
                else:
                    entities, aliases = parse_eu_csv(raw_text)
        except SchemaDrift as e:
            if progress_cb:
                progress_cb(f"[{SOURCE}] {e}")
            return _fail(refuse_snapshot(conn, limiter, SOURCE, list_name,
                                         schema_drift_outcome(list_name, SOURCE, url, e),
                                         Path(path), discard=dest))
        except Exception as e:
            return _fail(refuse_snapshot(conn, limiter, SOURCE, list_name, AccessBlocker(
                query=list_name, coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
                mechanism=Blocker.SERVER_ERROR, url=url,
                detail=f"payload shape changed on {list_name} sanctions feed ({e}) -- NOT an absence."),
                Path(path), discard=dest))

        try:
            check_snapshot_regression(f"{list_name.upper()} sanctions list", prev_rows,
                                      len(entities), accept_shrink=force_refresh)
        except SnapshotRegression as exc:
            if progress_cb:
                progress_cb(f"[{SOURCE}] {exc}")
            return _fail(refuse_snapshot(conn, limiter, SOURCE, list_name,
                                         snapshot_regression_outcome(list_name, SOURCE, url, exc),
                                         Path(path), discard=dest))

        if progress_cb:
            progress_cb(f"[{SOURCE}] indexing {len(entities)} {list_name} entities...")
        index_sanctions_data(conn, list_name, entities, aliases, sha256=digest, source_date=src_date)
        clear_refusal(conn, list_name)
        if progress_cb:
            progress_cb(f"[{SOURCE}] done ({list_name}: {len(entities)} entities)")
        now = time.time()
        return True, now, None


def _list_snapshots(conn: sqlite3.Connection, lists) -> tuple[str, bool]:
    """`(snapshot_id, all_fresh)` for `lists` from `sanctions_indexed_files`."""
    max_age = current_max_age_s()
    parts: dict[str, str] = {}
    all_fresh = True
    for lst in lists:
        row = conn.execute(
            "SELECT indexed_at, entity_count FROM sanctions_indexed_files WHERE list_name=?",
            (lst,),
        ).fetchone()
        if not row or not row[1] or index_is_stale(row[0], max_age):
            all_fresh = False
        parts[lst] = f"{float(row[0]):.6f}" if row and row[1] else "none"
    return snapshot_id(parts), all_fresh


def _search_cache_key(q_norm: str, lists, exact_only: bool, threshold: float, snap: str) -> str:
    return cache_key(SOURCE, q_norm, lists=",".join(lists), exact=exact_only,
                     threshold=threshold, snapshot=snap)


def search(query: str, *, lists: tuple[str, ...] | list[str] | str = ALL_LISTS,
           exact_only: bool = False, threshold: float = 0.85,
           refresh: bool = False,
           store: Store | None = None, limiter: Limiter | None = None,
           cache_dir: Path | None = None, use_cache: bool = True,
           transport=None):
    """Screen a name against OFAC SDN, EU, UK FCDO, and UN SC sanctions lists (#3, #22)."""
    cache_dir = cache_dir or _cache_dir()
    with open_store(store) as store:
        limiter = limiter or Limiter(store)

        try:
            req_lists = parse_list_selection(lists)
        except ValueError as exc:
            return AccessBlocker(
                query=query,
                coverage=Coverage(queried=[SOURCE], errored={SOURCE: "bad-option"}),
                mechanism=Blocker.WRONG_ID_TYPE,
                url="",
                detail=str(exc),
            )

        q_norm = normalize_name(query)
        if not q_norm:
            return AccessBlocker(
                query=query, coverage=Coverage(queried=[SOURCE], errored={SOURCE: "empty-query"}),
                mechanism=Blocker.WRONG_ID_TYPE, url="",
                detail="Query contains no alphanumeric characters after normalization. NOT an absence.")

        conn = conn_for(cache_dir)
        try:
            # The cache key names the snapshot each list was indexed from, so a
            # re-index invalidates absences computed on the previous one (#48);
            # a stale or missing list skips the cache entirely.
            snap, all_fresh = _list_snapshots(conn, req_lists)
            if use_cache and not refresh and all_fresh:
                entry = store.get_entry(_search_cache_key(q_norm, req_lists, exact_only, threshold, snap),
                                        with_meta=True)
                if entry is not None:
                    replayed = replay_cached(query, entry[0], entry[1], source=SOURCE,
                                             searched=f"sanctions ({','.join(req_lists)})",
                                             index_origin="own-index", meta=entry[2])
                    if replayed is not None:
                        return replayed

            indexed: dict[str, float] = {}
            failed: dict[str, object] = {}
            # Lists whose refresh failed but whose older snapshot is still on
            # disk: searched for hits, never allowed to certify an absence.
            stale_lists: dict[str, float] = {}
            for lst in req_lists:
                ok, ts, err = ensure_list_indexed(
                    lst, conn, cache_dir, limiter, force_refresh=refresh, transport=transport
                )
                if ok:
                    indexed[lst] = ts
                else:
                    failed[lst] = err
                    if ts:
                        stale_lists[lst] = ts

            if not indexed and not stale_lists:
                return next(iter(failed.values()))
            key = _search_cache_key(q_norm, req_lists, exact_only, threshold,
                                    _list_snapshots(conn, req_lists)[0])
            searched_lists: dict[str, float] = {**indexed, **stale_lists}

            errored = {f"{SOURCE}:{k}": type(e).__name__ for k, e in failed.items()
                       if not isinstance(e, RateLimited)}
            rate_limited = [f"{SOURCE}:{k}" for k, e in failed.items() if isinstance(e, RateLimited)]
            cov = Coverage(
                queried=[f"{SOURCE}:{k}" for k in req_lists],
                responsive=[f"{SOURCE}:{k}" for k in indexed],
                rate_limited=rate_limited,
                errored=errored,
                indexes=["own-index"],
            )

            placeholders = ",".join("?" * len(searched_lists))
            q_sorted = token_sort_key(q_norm)

            surname_toks = query_surname_tokens(query)

            def _score_aliases(rows_to_score: list[tuple]) -> dict[tuple[str, str], tuple[str, float, str, bool]]:
                # Value: (quality, score, matched alias, surname matched). Among an
                # entity's aliases, a surname match beats a higher score without one.
                scored: dict[tuple[str, str], tuple[str, float, str, bool]] = {}
                for l_name, eid, raw_alias, norm_alias, _is_prim in rows_to_score:
                    if norm_alias == q_norm or token_sort_key(norm_alias) == q_sorted:
                        qual, sc, sn = "exact_match", 1.0, True
                    elif exact_only:
                        continue
                    else:
                        sc = similarity_score(q_norm, norm_alias)
                        if sc < threshold:
                            continue
                        qual = "possible_match"
                        sn = surname_matched(surname_toks, norm_alias)
                    ekey = (l_name, eid)
                    prev = scored.get(ekey)
                    cand = (qual, sc, raw_alias, sn)
                    if prev is None or (qual == "exact_match") > (prev[0] == "exact_match") or (
                        (qual == "exact_match") == (prev[0] == "exact_match")
                        and (sn, sc) > (prev[3], prev[1])
                    ):
                        scored[ekey] = cand
                return scored

            def _full_scan_aliases() -> list[tuple]:
                alias_sql = (
                    f"SELECT list_name, entity_id, alias_name, norm_name, is_primary "
                    f"FROM sanctions_aliases WHERE list_name IN ({placeholders})"
                )
                alias_args: list[object] = list(searched_lists.keys())
                if exact_only:
                    alias_sql += " AND length(norm_name) = ?"
                    alias_args.append(len(q_norm))
                return conn.execute(alias_sql, alias_args).fetchall()

            # Fetch candidate aliases via FTS5 trigram pre-filter when eligible, else full scan.
            # If the FTS pre-filter yields zero scored matches, fall back to full scan to prevent false negatives.
            alias_rows = _fts_prefilter_aliases(
                conn, list(searched_lists.keys()), q_norm, exact_only=exact_only, threshold=threshold,
            )
            used_fts = alias_rows is not None
            if alias_rows is None:
                alias_rows = _full_scan_aliases()

            best_by_entity = _score_aliases(alias_rows)
            if used_fts and not best_by_entity:
                best_by_entity = _score_aliases(_full_scan_aliases())

            now = time.time()
            meta_by_list: dict[str, tuple[str, str]] = {}
            for r_ln, r_sha, r_dt in conn.execute(
                f"SELECT list_name, sha256, source_date FROM sanctions_indexed_files WHERE list_name IN ({placeholders})",
                list(searched_lists.keys()),
            ).fetchall():
                meta_by_list[str(r_ln).lower()] = (str(r_sha or ""), str(r_dt or ""))

            age_notes: list[str] = []
            for k, ts in searched_lists.items():
                note = f"{k.upper()} indexed {int(max(0, now - ts) // 3600)}h ago"
                r_sha, r_dt = meta_by_list.get(k, ("", ""))
                bits: list[str] = []
                if r_dt:
                    bits.append(f"date={r_dt}")
                if r_sha:
                    bits.append(f"sha256={r_sha[:12]}")
                if bits:
                    note += f" ({', '.join(bits)})"
                age_notes.append(note)

            caveats = [
                f"Local index freshness: {'; '.join(age_notes)} (pass --refresh to re-download).",
                "Arabic, Cyrillic, and CJK names romanize inconsistently across jurisdictions; "
                "aliases cover common variants, but try alternative transliterations before citing.",
            ]
            if exact_only:
                caveats.append("EXACT-MATCH ONLY (--exact): fuzzy/transliteration scoring was disabled.")
            else:
                caveats.append(f"Fuzzy threshold {threshold}: candidates below it were excluded, and "
                               "matches below 1.0 are marked `possible_match` (verify BirthDate_Year and programme).")

            not_searched = [
                "OFAC non-SDN lists (Sectoral Sanctions Identifications / FSE) and BIS/DDTC export-control lists",
                "entities subject to OFAC, UK OFSI/FCDO, or EU 50% ownership/control rules that are not explicitly designated by name",
            ]
            if failed:
                not_searched.append("lists that failed to index: " + ", ".join(failed.keys()))

            probes = [
                Probe(source=f"{SOURCE}:{k}", endpoint=URLS[k], query=query,
                      params={"normalized": q_norm, "exact_only": exact_only, "threshold": threshold},
                      corpus=f"{k.upper()} consolidated sanctions list (indexed locally)",
                      result_count=sum(1 for (ln, _) in best_by_entity if ln == k),
                      exact_match_supported=True, at=now)
                for k in searched_lists
            ]

            if not best_by_entity and stale_lists:
                stale_err = failed[next(iter(stale_lists))]
                stale_err.coverage = cov
                return stale_err

            if not best_by_entity:
                marker = f"sanctions_aliases ({','.join(searched_lists)}): 0 matches >= {1.0 if exact_only else threshold}"
                if use_cache and cov.is_clean:
                    try:
                        store.put(key, SOURCE, [], ttl_s=3600,
                                  meta=absence_meta(probes, not_searched, caveats, marker))
                    except Exception:
                        pass
                return verified_absence(
                    query, cov,
                    f"sanctions screening ({', '.join(k.upper() for k in indexed)}) for {query!r}",
                    probes=probes, not_searched=not_searched, caveats=caveats)

            # Sort exact_match first, then surname matches, then by score descending
            ranked = sorted(best_by_entity.items(),
                            key=lambda kv: (0 if kv[1][0] == "exact_match" else 1,
                                            0 if kv[1][3] else 1, -kv[1][1], kv[0][0], kv[0][1]))
            results: list[Result] = []
            for (l_name, eid), (qual, sc, matched_alias, sn) in ranked[:50]:
                ent = conn.execute(
                    "SELECT primary_name, entity_type, programme, birth_year, country, pub_url, remarks "
                    "FROM sanctions_entities WHERE list_name=? AND entity_id=?",
                    (l_name, eid),
                ).fetchone()
                if not ent:
                    continue
                p_name, e_type, prog, byear, country, pub_url, remarks = ent
                # Weak: a fuzzy match on a person whose surname does not match the
                # query's (e.g. only the first name lines up). Kept, but ranked
                # last and labelled so it is not read as a designation of the subject.
                weak = (qual == "possible_match" and not sn
                        and str(e_type or "").strip().lower() in _INDIVIDUAL_TYPES)
                prog = normalize_programme(prog)
                all_aliases = [r[0] for r in conn.execute(
                    "SELECT DISTINCT alias_name FROM sanctions_aliases WHERE list_name=? AND entity_id=?",
                    (l_name, eid),
                ).fetchall()]
                rid = f"{SOURCE}:{l_name}:{eid}"
                store.try_put_record(rid, SOURCE, query, {
                    "list": l_name, "entity_id": eid, "primary_name": p_name,
                    "entity_type": e_type, "programme": prog, "birth_year": byear,
                    "country": country, "pub_url": pub_url, "remarks": remarks,
                    "aliases": all_aliases, "matched_alias": matched_alias,
                    "match_quality": qual, "score": sc, "weak_match": weak,
                })

                snip_bits = [b for b in (
                    f"{l_name.upper()} #{eid}",
                    f"{qual}{' (WEAK: surname does not match)' if weak else ''} (score {sc:.2f} on {matched_alias!r})",
                    f"programme: {prog}" if prog else "",
                    f"born: {byear}" if byear else "",
                    f"country: {country}" if country else "",
                    e_type,
                ) if b]

                results.append(Result(
                    url=pub_url or URLS[l_name],
                    title=f"[{l_name.upper()} · {qual.upper()}{' · WEAK' if weak else ''}] {p_name}"
                          + (f" (matched alias: {matched_alias})" if matched_alias != p_name else ""),
                    snippet=" | ".join(snip_bits),
                    source=SOURCE, engines=[f"{SOURCE}:{l_name}"], index_origin=["own-index"],
                    score=sc,
                    meta={
                        "record_id": rid,
                        "list": l_name,
                        "entity_id": eid,
                        "primary_name": p_name,
                        "matched_alias": matched_alias,
                        "match_quality": qual,
                        "similarity_score": sc,
                        "weak_match": weak,
                        "surname_matched": sn if surname_toks else None,
                        "programme": prog or None,
                        "birth_year": byear or None,
                        "country": country or None,
                        "entity_type": e_type or None,
                        "publication_url": pub_url or None,
                        "alias_count": len(all_aliases),
                        "verify_note": (None if qual == "exact_match" else
                                        "WEAK MATCH: the surname does not match the query (only other "
                                        "name parts are similar); almost certainly a different person "
                                        "unless DOB, programme and remarks say otherwise." if weak else
                                        "POSSIBLE MATCH (fuzzy score < 1.0): confirm BirthDate_Year, "
                                        "programme and remarks before attributing a designation."),
                    },
                ))
                if l_name in stale_lists:
                    results[-1].meta["stale_index_caveat"] = (
                        getattr(failed[l_name], "detail", "")
                        or f"{l_name.upper()} list could not be refreshed")
        finally:
            conn.close()

        if use_cache and cov.is_clean:
            try:
                store.put(
                    key,
                    SOURCE,
                    [r.__dict__ for r in results],
                    ttl_s=3600,
                    meta={"probes": [p.__dict__ for p in probes]},
                )
            except Exception as e:
                cov.cache_write_refused = str(e)
        return Hit(query=query, coverage=cov, results=results, probes=probes)
