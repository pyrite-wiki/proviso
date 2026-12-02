"""OSV.dev package vulnerabilities, `--lockfile` batch scan, and FIRST EPSS enrichment (#38).

Answers: *Does this exact package version (or lockfile dependency set) have known
vulnerabilities in OSV — and is this advisory or CVE ID real?*

Endpoints:
  * Query batch:  POST https://api.osv.dev/v1/querybatch (32 MiB cap, next_page_token pagination)
  * Full query:   POST https://api.osv.dev/v1/query      (hydrates severity, aliases, summary, references)
  * Advisory ID:  GET  https://api.osv.dev/v1/vulns/<id>
  * EPSS enrich:  GET  https://api.first.org/data/v1/epss?cve=<CVE-IDs>
"""
from __future__ import annotations

import difflib
import json
import math
from pathlib import Path
import re
from typing import Any
from urllib.parse import quote, unquote, urlencode

from ..core.http import DEFAULT_TRANSPORT, active_transport, fetch, post_json
from ..core.limits import Limiter
from ..core.registry import spec_bounds
from ..core.results import (
    AccessBlocker,
    Blocker,
    Coverage,
    Hit,
    Outcome,
    Probe,
    RateLimited,
    Result,
    verified_absence,
)
from ..core.source import RecognizedEmpty, require_row_fields, run_source
from ..core.store import Store, cache_key, open_store
from .packages import normalize_pypi_name

SOURCE = "osv"

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
EPSS_API_URL = "https://api.first.org/data/v1/epss"

OSV_MAX_BODY_BYTES = 32 * 1024 * 1024
_BATCH_CHUNK_SIZE = 500
_MAX_BATCH_PAGES = 10
_MAX_LOCKFILE_BYTES = 25 * 1024 * 1024

CORPUS, NOT_SEARCHED, STANDING_CAVEATS = spec_bounds(
    SOURCE,
    corpus=(
        "OSV.dev open-source vulnerability database (GitHub Advisories, PyPA, "
        "RustSec, Go, Maven, npm, Debian, Alpine) with optional FIRST EPSS enrichment."
    ),
    not_searched=(
        "Proprietary/closed-source software CVEs and NVD-only CVEs lacking an open-source ecosystem mapping (use `proviso kev --nvd`)",
        "Withdrawn advisories when scanning by package coordinate (OSV omits withdrawn records from /v1/query and /v1/querybatch; only GET /v1/vulns/<id> returns them)",
        "Local vendor patches/backports applied downstream by Linux distributions or vendored forks",
    ),
    caveats=(
        "A 404 on GET /v1/vulns/<id> confirms the ID is absent from OSV (or failed upstream import); it is not proof a CVE was never assigned elsewhere.",
        "EPSS scores update daily and cannot separate unscored CVEs from nonexistent CVEs (`total: 0` is reported as unscored_or_unavailable, never VerifiedAbsence).",
    ),
)

_VULN_ID_RE = re.compile(
    r"^(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|"
    r"PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d+|GO-\d{4}-\d+|OSV-\d{4}-\d+|MAL-\d{4}-\d+)$",
    re.I,
)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)

KNOWN_OSV_ECOSYSTEMS: frozenset[str] = frozenset({
    "PyPI",
    "npm",
    "crates.io",
    "Go",
    "Maven",
    "NuGet",
    "Packagist",
    "RubyGems",
    "Hex",
    "Pub",
    "Hackage",
    "CRAN",
    "Bioconductor",
    "SwiftURL",
    "GitHub Actions",
    "Debian",
    "Ubuntu",
    "Alpine",
    "Rocky Linux",
    "AlmaLinux",
    "Linux",
    "Android",
    "OSS-Fuzz",
    "Chainguard",
    "Wolfi",
    "openSUSE",
    "SUSE",
    "Red Hat",
    "Photon OS",
    "Mageia",
    "MinimOS",
    "Bitnami",
    "ConanCenter",
})

_KNOWN_ECOSYSTEMS_LOWER: dict[str, str] = {eco.lower(): eco for eco in KNOWN_OSV_ECOSYSTEMS}
# Only OS/distro ecosystems take an OSV `<Ecosystem>:<release>` suffix; `PyPI:foo` is not an ecosystem.
_VERSIONED_ECOSYSTEMS: frozenset[str] = frozenset({
    "Debian", "Ubuntu", "Alpine", "Rocky Linux", "AlmaLinux", "Android", "Chainguard", "Wolfi",
    "openSUSE", "SUSE", "Red Hat", "Photon OS", "Mageia", "MinimOS", "Bitnami",
})

_ECOSYSTEM_ALIASES: dict[str, str] = {
    "pypi": "PyPI",
    "pypi.org": "PyPI",
    "pip": "PyPI",
    "python": "PyPI",
    "npm": "npm",
    "npmjs": "npm",
    "node": "npm",
    "js": "npm",
    "crates": "crates.io",
    "crates.io": "crates.io",
    "cargo": "crates.io",
    "rust": "crates.io",
    "go": "Go",
    "golang": "Go",
    "maven": "Maven",
    "nuget": "NuGet",
    "rubygems": "RubyGems",
    "gem": "RubyGems",
    "packagist": "Packagist",
    "composer": "Packagist",
    "pub": "Pub",
    "hex": "Hex",
}

_ECOSYSTEM_LOOKUP: dict[str, str] = {**_KNOWN_ECOSYSTEMS_LOWER, **_ECOSYSTEM_ALIASES}
_DISTRO_RELEASE_RE = re.compile(r"^[A-Za-z0-9._:+~/-]+(?:\s+[A-Za-z0-9._:+~/-]+)*$")

_COORD_NONEXISTENT_CAVEAT = (
    "OSV cannot distinguish a nonexistent or misspelled package from one with no "
    "known advisories; confirm the package exists (e.g. `proviso packages <name> --registry <eco>` "
    "for PyPI/npm/crates.io)."
)

_404_VULN_NOT_FOUND = {
    Blocker.NOT_FOUND: (
        "HTTP 404 from OSV /v1/vulns/<id> indicates no imported OSV record with that ID "
        "(CVEs without ecosystem mappings or failed upstream imports return 404)."
    )
}


def is_vuln_id(raw: str | None) -> bool:
    return bool(_VULN_ID_RE.fullmatch((raw or "").strip()))


def normalize_vuln_id(raw: str) -> str:
    s = (raw or "").strip()
    up = s.upper()
    if up.startswith("GHSA-"):
        return "GHSA-" + s[5:].lower()
    return up


def _supported_ecosystems_str() -> str:
    return ", ".join(sorted(KNOWN_OSV_ECOSYSTEMS, key=str.casefold))


def _missing_ecosystem_detail() -> str:
    return (
        "An OSV ecosystem is required for package-coordinate lookups (no default ecosystem is assumed) — "
        "this is NOT an absence. Pass `--ecosystem <eco>`, use a purl, or use a known `eco:` prefix. "
        "Example: `proviso osv lodash@4.17.20 --ecosystem npm` or `pkg:npm/lodash@4.17.20`. "
        f"Supported ecosystems: {_supported_ecosystems_str()} "
        "(and versioned distro forms like `Debian:11`, `Alpine:v3.18`, `Ubuntu:22.04:LTS`)."
    )


def _unknown_ecosystem_detail(raw: str) -> str:
    clean = raw.strip()
    probe = clean.split(":", 1)[0].strip().lower() if ":" in clean else clean.lower()
    raw_matches = difflib.get_close_matches(probe, sorted(_ECOSYSTEM_LOOKUP.keys()), n=6, cutoff=0.6)
    suggestions: list[str] = []
    for m in raw_matches:
        canon = _ECOSYSTEM_LOOKUP[m]
        if canon not in suggestions:
            suggestions.append(canon)
        if len(suggestions) >= 3:
            break
    hint = f" Did you mean: {', '.join(suggestions)}?" if suggestions else ""
    return (
        f"Unsupported OSV ecosystem {raw!r} — this is NOT an absence.{hint} "
        f"Supported ecosystems: {_supported_ecosystems_str()} "
        "(and versioned distro forms like `Debian:11`, `Alpine:v3.18`, `Ubuntu:22.04:LTS`)."
    )


def canonical_ecosystem(raw: str | None) -> tuple[str | None, str | None]:
    clean = (raw or "").strip()
    if not clean:
        return None, _missing_ecosystem_detail()
    low = clean.lower()
    mapped = _ECOSYSTEM_ALIASES.get(low)
    if mapped:
        return mapped, None
    known = _KNOWN_ECOSYSTEMS_LOWER.get(low)
    if known:
        return known, None
    if ":" in clean:
        base_raw, release_raw = clean.split(":", 1)
        base_canon = _KNOWN_ECOSYSTEMS_LOWER.get(base_raw.strip().lower())
        if base_canon is not None and base_canon in _VERSIONED_ECOSYSTEMS:
            rel = release_raw.strip()
            if rel and len(rel) <= 64 and _DISTRO_RELEASE_RE.fullmatch(rel):
                return f"{base_canon}:{rel}", None
            return None, (
                f"Invalid versioned OSV ecosystem {raw!r} — this is NOT an absence. "
                f"Use `{base_canon}` or `{base_canon}:<release>` (e.g. `Debian:11`, `Alpine:v3.18`, `Ubuntu:22.04:LTS`)."
            )
    return None, _unknown_ecosystem_detail(clean)


def normalize_package_name(ecosystem: str, name: str) -> str:
    s = (name or "").strip()
    if ecosystem == "PyPI":
        return normalize_pypi_name(s)
    if ecosystem in ("crates.io", "NuGet"):
        return s.lower()
    return s


def _resolve_coord(
    query: str,
    ecosystem: str | None,
    version: str | None,
) -> tuple[str | None, str | None, str | None, str | None, str | None]:
    """Resolve `(ecosystem, name, version, ecosystem_source, error)` from CLI/MCP inputs, prefix, or purl."""
    raw = (query or "").strip()
    eff_eco = (ecosystem or "").strip() or None
    eco_source: str | None = "flag" if eff_eco is not None else None
    eff_ver = (version or "").strip() or None
    pkg_name = raw

    if raw.lower().startswith("pkg:"):
        body = raw[4:].lstrip("/")
        if "/" not in body:
            return None, None, None, None, f"Malformed purl {query!r}; expected pkg:<ecosystem>/<name>@<version>."
        eco_part, rest = body.split("/", 1)
        decoded = unquote(rest.split("#", 1)[0].split("?", 1)[0].strip())
        if decoded.startswith("@") and "/" in decoded:
            scope_part, name_ver = decoded.split("/", 1)
            if "@" in name_ver:
                n_only, v_only = name_ver.rsplit("@", 1)
                pkg_name = f"{scope_part}/{n_only}"
                if eff_ver is None:
                    eff_ver = v_only.strip() or None
            else:
                pkg_name = decoded
        elif "@" in decoded:
            rest_name, rest_ver = decoded.rsplit("@", 1)
            pkg_name = rest_name.strip()
            if eff_ver is None:
                eff_ver = rest_ver.strip() or None
        else:
            pkg_name = decoded.strip()
        if eff_eco is None:
            eff_eco = eco_part.strip() or None
            if eff_eco is not None:
                eco_source = "purl"
    else:
        if ":" in pkg_name and not pkg_name.startswith("@"):
            pfx, rest = pkg_name.split(":", 1)
            pfx_low = pfx.strip().lower()
            is_known_prefix = pfx_low in _ECOSYSTEM_ALIASES or (
                pfx_low in _KNOWN_ECOSYSTEMS_LOWER
                and (eff_eco is None or _KNOWN_ECOSYSTEMS_LOWER[pfx_low] == _ECOSYSTEM_LOOKUP.get(eff_eco.lower()))
            )
            if is_known_prefix:
                if eff_eco is None:
                    eff_eco = pfx.strip()
                    eco_source = "prefix"
                pkg_name = rest.strip()
        # Separate trailing @version carefully so scoped npm `@scope/pkg` without @ver works
        if "@" in pkg_name:
            if pkg_name.startswith("@"):
                if "/" in pkg_name and "@" in pkg_name.split("/", 1)[1]:
                    scope_part, name_ver = pkg_name.split("/", 1)
                    n_only, v_only = name_ver.rsplit("@", 1)
                    pkg_name = f"{scope_part}/{n_only}"
                    if eff_ver is None:
                        eff_ver = v_only.strip() or None
            else:
                n_only, v_only = pkg_name.rsplit("@", 1)
                pkg_name = n_only
                if eff_ver is None:
                    eff_ver = v_only.strip() or None

    if not pkg_name:
        return None, None, None, None, "Package name, advisory ID, or --lockfile is required."
    if eff_eco is None and pkg_name.startswith("@") and "/" in pkg_name:
        scope_part, _, scoped_pkg = pkg_name[1:].partition("/")
        if scope_part and scoped_pkg:
            eff_eco = "npm"
            eco_source = "scoped-npm-name"

    canon_eco, eco_err = canonical_ecosystem(eff_eco)
    if eco_err or canon_eco is None:
        return None, None, None, None, eco_err or "Unsupported ecosystem."

    norm_name = normalize_package_name(canon_eco, pkg_name)
    if not norm_name:
        return None, None, None, None, f"Invalid package name {pkg_name!r}."
    return canon_eco, norm_name, eff_ver, eco_source, None


def _strip_toml_comment(raw_line: str) -> str:
    """Strip unquoted TOML `#` comments without breaking `#fragment` URLs inside quotes."""
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(raw_line):
        if escaped:
            escaped = False
            continue
        if in_quote == '"' and ch == "\\":
            escaped = True
            continue
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
            continue
        if ch == "#" and in_quote is None:
            return raw_line[:idx].strip()
    return raw_line.strip()


def _parse_tomlish_packages(text: str) -> list[dict[str, str]]:
    """Minimal deterministic `[[package]]` extractor for uv.lock / Cargo.lock on Python 3.10."""
    try:
        import tomllib  # Python 3.11+
        parsed = tomllib.loads(text)
        pkgs = parsed.get("package") or []
        out: list[dict[str, str]] = []
        for p in pkgs:
            if isinstance(p, dict) and p.get("name") and p.get("version"):
                src = p.get("source")
                out.append({
                    "name": str(p["name"]),
                    "version": str(p["version"]),
                    "source": str(src) if src is not None else "",
                })
        return out
    except ImportError:
        pass

    out = []
    cur: dict[str, str] | None = None
    in_pkg_subtable = False
    for raw_line in text.splitlines():
        line = _strip_toml_comment(raw_line)
        if not line:
            continue
        if line == "[[package]]":
            if cur and cur.get("name") and cur.get("version"):
                out.append(cur)
            cur = {}
            in_pkg_subtable = False
            continue
        if line.startswith("["):
            in_pkg_subtable = True
            continue
        if cur is None or in_pkg_subtable or "=" not in line:
            continue
        k, v = [p.strip() for p in line.split("=", 1)]
        if len(v) >= 2 and v[0] in ('"', "'") and v[-1] == v[0]:
            v = v[1:-1]
        if k in ("name", "version", "source"):
            cur[k] = v
    if cur and cur.get("name") and cur.get("version"):
        out.append(cur)
    return out


def parse_lockfile(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse pinned `(ecosystem, name, version)` OSV query descriptors from a local lockfile."""
    if not path.exists() or not path.is_file() or path.is_symlink():
        raise ValueError(f"Lockfile must be a regular non-symlink file: {path}")
    if path.stat().st_size > _MAX_LOCKFILE_BYTES:
        raise ValueError(f"Lockfile exceeds {_MAX_LOCKFILE_BYTES // (1024 * 1024)} MB safety limit: {path}")

    raw_text = path.read_text(encoding="utf-8-sig", errors="replace")
    fname = path.name.lower()
    queries: list[dict[str, Any]] = []
    notes: list[str] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(eco: str, name: str, version: str) -> None:
        norm = normalize_package_name(eco, name)
        ver = version.strip()
        if not norm or not ver:
            return
        k = (eco, norm, ver)
        if k not in seen:
            seen.add(k)
            queries.append({"package": {"name": norm, "ecosystem": eco}, "version": ver})

    if fname.endswith("package-lock.json") or fname.endswith(".json"):
        data = json.loads(raw_text)
        if not isinstance(data, dict):
            raise ValueError("package-lock.json must contain a top-level JSON object")
        pkgs_obj = data.get("packages")
        if isinstance(pkgs_obj, dict):
            for pkg_path, info in pkgs_obj.items():
                if not pkg_path or not isinstance(info, dict) or info.get("link"):
                    continue
                ver = str(info.get("version") or "").strip()
                if not ver:
                    continue
                if "node_modules/" in pkg_path:
                    pname = pkg_path.rsplit("node_modules/", 1)[1]
                else:
                    pname = str(info.get("name") or "").strip()
                if pname:
                    _add("npm", pname, ver)
        deps_obj = data.get("dependencies")
        if isinstance(deps_obj, dict) and not queries:
            stack = [deps_obj]
            while stack:
                cur = stack.pop()
                for dname, dinfo in cur.items():
                    if not isinstance(dinfo, dict):
                        continue
                    dver = str(dinfo.get("version") or "").strip()
                    if dver and not dver.startswith(("file:", "git+", "http:", "https:")):
                        _add("npm", dname, dver)
                    if isinstance(dinfo.get("dependencies"), dict):
                        stack.append(dinfo["dependencies"])
    elif fname == "cargo.lock" or fname == "uv.lock" or fname.endswith(".lock"):
        eco = "crates.io" if "cargo" in fname else "PyPI"
        for pkg in _parse_tomlish_packages(raw_text):
            src = pkg.get("source", "").lower()
            if eco == "PyPI" and ("virtual" in src or "editable" in src):
                continue
            _add(eco, pkg["name"], pkg["version"])
    else:
        logical_lines: list[str] = []
        buf = ""
        for phys in raw_text.splitlines():
            clean = phys.rstrip()
            if clean.endswith("\\"):
                buf = (buf + " " + clean[:-1].strip()).strip()
                continue
            buf = (buf + " " + clean).strip() if buf else clean
            logical_lines.append(buf)
            buf = ""
        if buf:
            logical_lines.append(buf)

        skipped = 0
        for raw_line in logical_lines:
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith(("-", "--")):
                low_line = line.lower()
                if low_line.startswith(("-r", "--requirement", "-c", "--constraint", "-e", "--editable")):
                    skipped += 1
                continue
            no_marker = line.split(";", 1)[0].strip()
            # Strip trailing inline options/hashes (`--hash=...`) when joined across lines
            no_marker = re.split(r"\s+(?:--|-[cehr]\b)", no_marker, maxsplit=1)[0].strip()
            m = re.fullmatch(r"([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*===\s*([^\s,]+)|([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*==\s*([^\s,]+)", no_marker)
            if m:
                pname = m.group(1) or m.group(3)
                pver = m.group(2) or m.group(4)
                if "*" in pver:
                    skipped += 1
                    continue
                _add("PyPI", pname, pver)
            else:
                skipped += 1
        if skipped:
            notes.append(f"Skipped {skipped} unpinned/range/include/editable line(s) in {path.name} (exact `==` pins required).")

    if not queries:
        raise ValueError(f"No pinned package coordinates extracted from {path.name}.")
    return queries, notes


def fetch_epss(
    cve_ids: list[str],
    *,
    store: Store,
    limiter: Limiter,
    use_cache: bool = True,
) -> tuple[dict[str, dict[str, Any]], str]:
    """Enrich unique CVE IDs with daily FIRST EPSS probabilities.

    Returns `(by_cve_dict, status_str)`. Empty EPSS responses (`total: 0`) NEVER
    promote to `VerifiedAbsence` — they yield an unscored/unavailable status.
    """
    unique = sorted({c.strip().upper() for c in cve_ids if _CVE_RE.fullmatch((c or "").strip())})
    if not unique:
        return {}, "none"

    found: dict[str, dict[str, Any]] = {}
    any_error = False
    tx = active_transport()
    get_fn = fetch if (tx is None or tx is DEFAULT_TRANSPORT) else tx.get

    for start in range(0, len(unique), 100):
        chunk = unique[start : start + 100]
        ck = cache_key("epss", ",".join(chunk))
        body: str | None = None
        if use_cache:
            cached = store.get_entry(ck)
            if cached is not None:
                body = cached[0] if isinstance(cached[0], str) else json.dumps(cached[0])

        if body is None:
            ok, _wait, _why = limiter.reserve("epss", wait_spacing=(start > 0))
            if not ok:
                any_error = True
                continue
            url = f"{EPSS_API_URL}?{urlencode({'cve': ','.join(chunk)})}"
            raw_body, err = get_fn(
                url,
                source=SOURCE,
                query=",".join(chunk),
                headers={"Accept": "application/json"},
            )
            limiter.note_outcome("epss", err)
            if err is not None or not raw_body:
                any_error = True
                continue
            body = raw_body
            if use_cache:
                store.put(ck, "epss", body, is_metadata=True)

        try:
            doc = json.loads(body)
        except json.JSONDecodeError:
            any_error = True
            continue
        rows = doc.get("data") if isinstance(doc, dict) else None
        if not isinstance(rows, list):
            any_error = True
            continue
        for item in rows:
            if not isinstance(item, dict):
                continue
            cid = str(item.get("cve") or "").strip().upper()
            if not cid:
                continue
            try:
                score = float(item["epss"])
                pct = float(item["percentile"])
            except (KeyError, TypeError, ValueError):
                continue
            found[cid] = {
                "cve": cid,
                "score": score,
                "percentile": pct,
                "date": str(item.get("date") or "").strip(),
            }

    status = "ok" if found else ("unavailable" if any_error else "unscored_or_unknown")
    return found, status


def _extract_cvss_summary(vuln: dict[str, Any]) -> str | None:
    sevs = vuln.get("severity")
    if isinstance(sevs, list) and sevs:
        first = sevs[0]
        if isinstance(first, dict) and first.get("score"):
            return f"{first.get('type', 'CVSS')}: {first['score']}"
    db_spec = vuln.get("database_specific")
    if isinstance(db_spec, dict) and db_spec.get("severity"):
        return str(db_spec["severity"])
    return None


def _vuln_to_result(
    vuln: dict[str, Any],
    *,
    query: str,
    epss_map: dict[str, dict[str, Any]],
    epss_status: str,
    context_pkg: tuple[str, str, str] | None = None,
    store: Store | None = None,
) -> Result:
    vid = str(vuln.get("id") or "").strip()
    aliases = [str(a).strip() for a in (vuln.get("aliases") or []) if a]
    cves = [vid.upper()] if _CVE_RE.fullmatch(vid) else []
    cves.extend(a.upper() for a in aliases if _CVE_RE.fullmatch(a) and a.upper() not in cves)

    best_epss: dict[str, Any] | None = None
    for cid in cves:
        if cid in epss_map:
            cand = epss_map[cid]
            if best_epss is None or cand["score"] > best_epss["score"]:
                best_epss = cand

    summary = str(vuln.get("summary") or "").strip()
    if not summary:
        summary = str(vuln.get("details") or "").strip().splitlines()[0][:140] if vuln.get("details") else vid
    withdrawn = str(vuln.get("withdrawn") or "").strip() or None
    modified = str(vuln.get("modified") or "").strip() or None
    published = str(vuln.get("published") or "").strip() or None
    sev = _extract_cvss_summary(vuln)

    if store is not None and vid:
        store.try_put_record(f"{SOURCE}:{vid}", SOURCE, query, vuln)

    meta: dict[str, Any] = {
        "record_id": f"{SOURCE}:{vid}" if vid else None,
        "id": vid,
        "aliases": aliases,
        "cves": cves,
        "severity": sev,
        "published": published,
        "modified": modified,
        "withdrawn": withdrawn,
        "epss": best_epss,
        "epss_status": "ok" if best_epss is not None else (epss_status if cves else "no_cve_alias"),
    }
    if context_pkg is not None:
        meta["package"] = {"ecosystem": context_pkg[0], "name": context_pkg[1], "version": context_pkg[2]}

    caveats: list[str] = []
    if withdrawn:
        caveats.append(f"Withdrawn advisory ({withdrawn}); retained because queried directly by ID.")
    if cves and best_epss is None:
        caveats.append(
            f"EPSS score for {', '.join(cves[:2])} is unscored/unavailable (FIRST total:0 does not negate CVE validity)."
        )
    if caveats:
        meta["entity_caveat"] = " ".join(caveats)

    pkg_prefix = f"{context_pkg[0]}:{context_pkg[1]}@{context_pkg[2]} | " if context_pkg else ""
    snippet_parts = [
        pkg_prefix.rstrip(" |"),
        f"aliases={','.join(aliases[:3])}" if aliases else "",
        f"severity={sev}" if sev else "",
        (
            f"EPSS={best_epss['score']:.5f} (pct={best_epss['percentile']:.3f}, date={best_epss['date']})"
            if best_epss
            else ""
        ),
        f"WITHDRAWN {withdrawn}" if withdrawn else "",
    ]
    snippet = " | ".join(p for p in snippet_parts if p) or summary[:240]
    title = f"[{vid}] {summary}"[:180]
    return Result(
        url=f"https://osv.dev/vulnerability/{vid}" if vid else "https://osv.dev/",
        title=title,
        snippet=snippet[:360],
        source=SOURCE,
        engines=[SOURCE],
        meta=meta,
    )


def _post_osv(url: str, payload: dict[str, Any], *, query: str) -> tuple[dict[str, Any] | None, Outcome | None]:
    body, blocked = post_json(
        url,
        payload,
        source=SOURCE,
        query=query,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        max_bytes=OSV_MAX_BODY_BYTES,
    )
    if blocked is not None:
        return None, blocked
    if not body:
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[SOURCE], errored={SOURCE: "empty-body"}),
            mechanism=Blocker.SERVER_ERROR,
            url=url,
            detail="OSV API returned empty response body — NOT an absence.",
        )
    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
            mechanism=Blocker.SERVER_ERROR,
            url=url,
            detail=f"OSV API returned non-JSON: {e}",
        )
    if not isinstance(data, dict):
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[SOURCE], errored={SOURCE: "shape"}),
            mechanism=Blocker.SERVER_ERROR,
            url=url,
            detail=f"OSV API returned {type(data).__name__}, expected object.",
        )
    return data, None


def _hydrate_advisories(
    vuln_stubs: list[dict[str, Any]],
    *,
    coord_query: dict[str, Any] | None = None,
    query_label: str,
    limiter: Limiter | None = None,
) -> list[dict[str, Any]]:
    """Best-effort hydrate stub `{id, modified}` items from `/v1/query` or `/v1/vulns/<id>`."""
    by_id: dict[str, dict[str, Any]] = {}
    if coord_query is not None:
        token: str | None = None
        for _ in range(_MAX_BATCH_PAGES):
            if limiter is not None:
                ok, _w, _r = limiter.reserve(SOURCE, wait_spacing=True)
                if not ok:
                    break
            pl = dict(coord_query)
            if token:
                pl["page_token"] = token
            doc, err = _post_osv(OSV_QUERY_URL, pl, query=query_label)
            if limiter is not None:
                limiter.note_outcome(SOURCE, err if isinstance(err, (AccessBlocker, RateLimited)) else None)
            if err is not None or doc is None or not isinstance(doc.get("vulns"), list):
                break
            for v in doc["vulns"]:
                if isinstance(v, dict) and v.get("id"):
                    by_id[str(v["id"])] = v
            token = doc.get("next_page_token")
            if not token:
                break
    else:
        tx = active_transport()
        get_fn = fetch if (tx is None or tx is DEFAULT_TRANSPORT) else tx.get
        for stub in vuln_stubs[:50]:
            vid = str(stub.get("id") or "").strip()
            if not vid or vid in by_id:
                continue
            if limiter is not None:
                ok, _w, _r = limiter.reserve(SOURCE, wait_spacing=True)
                if not ok:
                    break
            body, err = get_fn(
                f"{OSV_VULN_URL}/{quote(vid, safe='')}",
                source=SOURCE,
                query=vid,
                headers={"Accept": "application/json"},
            )
            if limiter is not None:
                limiter.note_outcome(SOURCE, err if isinstance(err, (AccessBlocker, RateLimited)) else None)
            if err is None and body:
                try:
                    parsed = json.loads(body)
                    if isinstance(parsed, dict) and parsed.get("id"):
                        by_id[vid] = parsed
                except json.JSONDecodeError:
                    pass

    hydrated: list[dict[str, Any]] = []
    for stub in vuln_stubs:
        vid = str(stub.get("id") or "").strip()
        hydrated.append(by_id.get(vid, stub))
    return hydrated


def by_id(
    vuln_id: str,
    *,
    epss: bool = True,
    store: Store | None = None,
    limiter: Limiter | None = None,
    use_cache: bool = True,
) -> Outcome:
    """Look up one OSV advisory or CVE ID via `GET /v1/vulns/<id>`."""
    raw = (vuln_id or "").strip()
    if not is_vuln_id(raw):
        return AccessBlocker(
            query=raw,
            coverage=Coverage(queried=[SOURCE], errored={SOURCE: "bad-id"}),
            mechanism=Blocker.WRONG_ID_TYPE,
            url="",
            detail=f"Invalid OSV/CVE advisory ID {vuln_id!r} (expected CVE-..., GHSA-..., PYSEC-..., RUSTSEC-..., GO-...).",
        )
    norm_id = normalize_vuln_id(raw)
    url = f"{OSV_VULN_URL}/{quote(norm_id, safe='')}"

    with open_store(store) as active_store:
        active_limiter = limiter or Limiter(active_store)
        epss_map: dict[str, dict[str, Any]] = {}
        epss_status = "disabled"

        def _parse_vuln(body: str) -> list[Result]:
            nonlocal epss_map, epss_status
            try:
                data = json.loads(body)
            except json.JSONDecodeError as e:
                raise ValueError(f"OSV /v1/vulns returned non-JSON: {e}") from e
            if not isinstance(data, dict) or not data.get("id"):
                raise ValueError(
                    "OSV /v1/vulns payload missing `id` "
                    f"(keys: {', '.join(sorted(map(str, data))) if isinstance(data, dict) else type(data).__name__})"
                )
            vid = str(data["id"])
            aliases = [str(a) for a in (data.get("aliases") or []) if a]
            if epss:
                cves = [x for x in [vid, *aliases] if _CVE_RE.fullmatch(x.strip())]
                if cves:
                    epss_map, epss_status = fetch_epss(
                        cves, store=active_store, limiter=active_limiter, use_cache=use_cache
                    )
            res = _vuln_to_result(
                data,
                query=norm_id,
                epss_map=epss_map,
                epss_status=epss_status,
                store=active_store,
            )
            res.meta["total_matches"] = 1
            return [res]

        return run_source(
            norm_id,
            source=SOURCE,
            url=url,
            searched=f"OSV advisory lookup ({norm_id})",
            parse=_parse_vuln,
            store=active_store,
            limiter=active_limiter,
            use_cache=use_cache,
            headers={"Accept": "application/json"},
            cache_params={"mode": "by_id", "id": norm_id, "epss": epss},
            answer_on=_404_VULN_NOT_FOUND,
            exact_match_supported=True,
            corpus=CORPUS,
            not_searched=list(NOT_SEARCHED),
            caveats=list(STANDING_CAVEATS),
        )


def query_lockfile(
    lockfile_path: str | Path,
    *,
    epss: bool = True,
    limit: int = 50,
    store: Store | None = None,
    limiter: Limiter | None = None,
    use_cache: bool = True,
) -> Outcome:
    """Batch-check all pinned dependencies in a lockfile via `POST /v1/querybatch`."""
    p = Path(str(lockfile_path)).expanduser()
    try:
        coords, parse_notes = parse_lockfile(p)
    except Exception as exc:
        return AccessBlocker(
            query=str(lockfile_path),
            coverage=Coverage(queried=[SOURCE], errored={SOURCE: "bad-lockfile"}),
            mechanism=Blocker.WRONG_ID_TYPE,
            url="",
            detail=str(exc),
        )

    cap = max(1, int(limit or 50))
    label = f"lockfile:{p.name} ({len(coords)} deps)"

    with open_store(store) as active_store:
        active_limiter = limiter or Limiter(active_store)
        all_matches: list[tuple[tuple[str, str, str], dict[str, Any]]] = []
        probes: list[Probe] = []

        for chunk_start in range(0, len(coords), _BATCH_CHUNK_SIZE):
            chunk = coords[chunk_start : chunk_start + _BATCH_CHUNK_SIZE]
            allowed, wait_s, reason = active_limiter.reserve(SOURCE, wait_spacing=(chunk_start > 0))
            if not allowed:
                return RateLimited(
                    query=label,
                    coverage=Coverage(queried=[SOURCE], rate_limited=[SOURCE]),
                    source=SOURCE,
                    retry_after_s=math.ceil(wait_s) if wait_s else None,
                    detail=reason,
                )
            data, err_out = _post_osv(OSV_QUERYBATCH_URL, {"queries": chunk}, query=label)
            active_limiter.note_outcome(SOURCE, err_out if isinstance(err_out, (AccessBlocker, RateLimited)) else None)
            if err_out is not None or data is None:
                return err_out or AccessBlocker(
                    query=label,
                    coverage=Coverage(queried=[SOURCE], errored={SOURCE: "querybatch"}),
                    mechanism=Blocker.SERVER_ERROR,
                    url=OSV_QUERYBATCH_URL,
                    detail="OSV /v1/querybatch failed.",
                )
            res_list = data.get("results")
            if not isinstance(res_list, list) or len(res_list) != len(chunk):
                return AccessBlocker(
                    query=label,
                    coverage=Coverage(queried=[SOURCE], errored={SOURCE: "shape"}),
                    mechanism=Blocker.SERVER_ERROR,
                    url=OSV_QUERYBATCH_URL,
                    detail=(
                        f"OSV /v1/querybatch shape mismatch: expected {len(chunk)} results, "
                        f"got {len(res_list) if isinstance(res_list, list) else type(res_list).__name__}."
                    ),
                )
            chunk_hits = 0
            for q_obj, r_obj in zip(chunk, res_list):
                if not isinstance(r_obj, dict):
                    return AccessBlocker(
                        query=label,
                        coverage=Coverage(queried=[SOURCE], errored={SOURCE: "shape"}),
                        mechanism=Blocker.SERVER_ERROR,
                        url=OSV_QUERYBATCH_URL,
                        detail=(
                            "OSV /v1/querybatch results[] element has unexpected type "
                            f"{type(r_obj).__name__}, expected object — NOT an absence."
                        ),
                    )
                if r_obj.get("next_page_token"):
                    return AccessBlocker(
                        query=label,
                        coverage=Coverage(queried=[SOURCE], errored={SOURCE: "truncated-batch"}),
                        mechanism=Blocker.SERVER_ERROR,
                        url=OSV_QUERYBATCH_URL,
                        detail="OSV querybatch entry returned next_page_token exceeding single-package page cap.",
                    )
                vulns = r_obj.get("vulns")
                if vulns is None:
                    vulns = []
                if not isinstance(vulns, list):
                    return AccessBlocker(
                        query=label,
                        coverage=Coverage(queried=[SOURCE], errored={SOURCE: "shape"}),
                        mechanism=Blocker.SERVER_ERROR,
                        url=OSV_QUERYBATCH_URL,
                        detail="OSV /v1/querybatch `vulns` is not a list — NOT an absence.",
                    )
                try:
                    require_row_fields(vulns, ("id",), source=SOURCE)
                except ValueError as e:
                    return AccessBlocker(
                        query=label,
                        coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
                        mechanism=Blocker.SERVER_ERROR,
                        url=OSV_QUERYBATCH_URL,
                        detail=f"payload shape changed ({e}) -- the source may have altered its format",
                    )
                pkg_meta = (q_obj["package"]["ecosystem"], q_obj["package"]["name"], q_obj["version"])
                entry_hits = 0
                for stub in vulns:
                    if isinstance(stub, dict) and stub.get("id"):
                        all_matches.append((pkg_meta, stub))
                        chunk_hits += 1
                        entry_hits += 1
                if vulns and entry_hits == 0:
                    return AccessBlocker(
                        query=label,
                        coverage=Coverage(queried=[SOURCE], errored={SOURCE: "parse"}),
                        mechanism=Blocker.SERVER_ERROR,
                        url=OSV_QUERYBATCH_URL,
                        detail="OSV /v1/querybatch returned vulns entries with no usable `id` — NOT an absence.",
                    )
            probes.append(Probe(
                source=SOURCE,
                endpoint=OSV_QUERYBATCH_URL,
                query=label,
                params={"lockfile": p.name, "packages_checked": len(chunk)},
                corpus=CORPUS,
                result_count=chunk_hits,
                exact_match_supported=True,
            ))

        cov = Coverage(queried=[SOURCE], responsive=[SOURCE])
        caveats = list(STANDING_CAVEATS) + parse_notes

        if not all_matches:
            return verified_absence(
                label,
                cov,
                f"OSV batch check across {len(coords)} pinned dependencies in {p.name}",
                probes=probes,
                not_searched=list(NOT_SEARCHED),
                caveats=caveats,
            )

        stubs_unique = list({str(s["id"]): s for _, s in all_matches}.values())
        hydrated = _hydrate_advisories(stubs_unique, query_label=label, limiter=active_limiter)
        hyd_by_id = {str(v.get("id")): v for v in hydrated if v.get("id")}

        active_matches = [
            (pkg_meta, stub)
            for pkg_meta, stub in all_matches
            if not str(hyd_by_id.get(str(stub["id"]), stub).get("withdrawn") or "").strip()
        ]
        withdrawn_count = len(all_matches) - len(active_matches)
        if withdrawn_count > 0:
            caveats.append(f"Excluded {withdrawn_count} withdrawn OSV advisory(ies).")

        if not active_matches:
            return verified_absence(
                label,
                cov,
                f"OSV batch check across {len(coords)} pinned dependencies in {p.name}",
                probes=probes,
                not_searched=list(NOT_SEARCHED),
                caveats=caveats,
            )

        cve_candidates: list[str] = []
        for _, stub in active_matches[:cap]:
            v = hyd_by_id.get(str(stub["id"]), stub)
            vid = str(v.get("id") or "")
            if _CVE_RE.fullmatch(vid):
                cve_candidates.append(vid)
            for al in v.get("aliases") or []:
                if _CVE_RE.fullmatch(str(al)):
                    cve_candidates.append(str(al))
        epss_map, epss_status = (
            fetch_epss(cve_candidates, store=active_store, limiter=active_limiter, use_cache=use_cache)
            if epss and cve_candidates
            else ({}, "disabled" if not epss else "none")
        )

        results: list[Result] = []
        for pkg_meta, stub in active_matches[:cap]:
            full_v = hyd_by_id.get(str(stub["id"]), stub)
            res = _vuln_to_result(
                full_v,
                query=label,
                epss_map=epss_map,
                epss_status=epss_status,
                context_pkg=pkg_meta,
                store=active_store,
            )
            res.meta["total_matches"] = len(active_matches)
            results.append(res)
        if withdrawn_count > 0 and results:
            prev_cav = str(results[0].meta.get("entity_caveat") or "").strip()
            w_msg = f"Excluded {withdrawn_count} withdrawn OSV advisory(ies)."
            results[0].meta["entity_caveat"] = f"{prev_cav} {w_msg}".strip() if prev_cav else w_msg

        return Hit(query=label, coverage=cov, results=results, probes=probes)


def search(
    query: str = "",
    *,
    ecosystem: str | None = None,
    version: str | None = None,
    vuln_id: str | None = None,
    lockfile: str | None = None,
    epss: bool = True,
    limit: int = 25,
    store: Store | None = None,
    limiter: Limiter | None = None,
    use_cache: bool = True,
) -> Outcome:
    """Query OSV vulnerabilities by package coordinate, advisory ID, or `--lockfile`."""
    if lockfile:
        return query_lockfile(
            lockfile,
            epss=epss,
            limit=limit,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )

    if vuln_id:
        return by_id(vuln_id, epss=epss, store=store, limiter=limiter, use_cache=use_cache)

    if not ecosystem and not version and is_vuln_id(query):
        return by_id(query, epss=epss, store=store, limiter=limiter, use_cache=use_cache)

    canon_eco, norm_name, eff_ver, eco_source, err_msg = _resolve_coord(query, ecosystem, version)
    if err_msg or canon_eco is None or norm_name is None or eco_source is None:
        return AccessBlocker(
            query=query,
            coverage=Coverage(queried=[SOURCE], errored={SOURCE: "bad-input"}),
            mechanism=Blocker.WRONG_ID_TYPE,
            url="",
            detail=err_msg or "Invalid OSV coordinate.",
        )

    q_payload: dict[str, Any] = {"package": {"name": norm_name, "ecosystem": canon_eco}}
    if eff_ver:
        q_payload["version"] = eff_ver
    asked_str = f"{canon_eco}:{norm_name}" + (f"@{eff_ver}" if eff_ver else "")
    cap = max(1, int(limit or 25))

    with open_store(store) as active_store:
        active_limiter = limiter or Limiter(active_store)
        search_caveats = list(STANDING_CAVEATS) + [_COORD_NONEXISTENT_CAVEAT]

        def _coord_post_transport(req_url: str, *, source: str, query: str = "", headers: dict | None = None):
            all_stubs: list[dict[str, Any]] = []
            page_token: str | None = None
            has_more = False
            for page_idx in range(_MAX_BATCH_PAGES):
                if page_idx > 0:
                    ok_p, p_retry, p_why = active_limiter.reserve(SOURCE, wait_spacing=True)
                    if not ok_p:
                        return None, RateLimited(
                            query=query,
                            coverage=Coverage(queried=[source], rate_limited=[source]),
                            source=source,
                            retry_after_s=math.ceil(p_retry) if p_retry else None,
                            detail=p_why,
                        )
                one_q = dict(q_payload)
                if page_token:
                    one_q["page_token"] = page_token
                raw_body, err = post_json(
                    req_url,
                    {"queries": [one_q]},
                    source=source,
                    query=query,
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                    max_bytes=OSV_MAX_BODY_BYTES,
                )
                if page_idx > 0 and err is None:
                    active_limiter.note_outcome(SOURCE, None)
                if err is not None:
                    return None, err
                try:
                    parsed = json.loads(raw_body or "")
                except json.JSONDecodeError:
                    return raw_body, None
                if not isinstance(parsed, dict) or not isinstance(parsed.get("results"), list) or len(parsed["results"]) != 1:
                    return raw_body, None
                entry = parsed["results"][0]
                if not isinstance(entry, dict):
                    return raw_body, None
                entry_vulns = entry.get("vulns")
                if entry_vulns is not None and not isinstance(entry_vulns, list):
                    return raw_body, None
                for stub in entry_vulns or []:
                    all_stubs.append(stub)
                page_token = entry.get("next_page_token")
                if not page_token:
                    break
                if page_idx == _MAX_BATCH_PAGES - 1:
                    has_more = True
            return json.dumps({
                "results": [{
                    "vulns": all_stubs,
                    **({"truncated_pagination": True} if has_more else {}),
                }]
            }), None

        def _parse_coord(body: str) -> list[Result]:
            try:
                data = json.loads(body)
            except json.JSONDecodeError as e:
                raise ValueError(f"OSV /v1/querybatch returned non-JSON: {e}") from e
            if not isinstance(data, dict) or not isinstance(data.get("results"), list) or len(data["results"]) != 1:
                raise ValueError(
                    "OSV /v1/querybatch returned unexpected envelope (bare `{}` or missing `results[0]`) — NOT an absence"
                )
            entry = data["results"][0]
            if not isinstance(entry, dict):
                raise ValueError("OSV /v1/querybatch `results[0]` is not an object")
            raw_vulns = entry.get("vulns")
            if raw_vulns is None:
                raw_vulns = []
            if not isinstance(raw_vulns, list):
                raise ValueError("OSV /v1/querybatch `results[0].vulns` is not a list")
            require_row_fields(raw_vulns, ("id",), source=SOURCE)
            stubs = [s for s in raw_vulns if isinstance(s, dict) and s.get("id")]
            if not stubs:
                if raw_vulns:
                    raise ValueError("OSV /v1/querybatch returned vulns entries with no usable `id`")
                if entry.get("truncated_pagination") or entry.get("next_page_token"):
                    raise ValueError("OSV /v1/querybatch returned pagination token with 0 stubs — NOT an absence")
                return RecognizedEmpty("osv querybatch: results[0] has 0 vulnerabilities")

            full_vulns = _hydrate_advisories(
                stubs,
                coord_query=q_payload,
                query_label=asked_str,
                limiter=active_limiter,
            )
            active_vulns = [v for v in full_vulns if not str(v.get("withdrawn") or "").strip()]
            withdrawn_count = len(full_vulns) - len(active_vulns)
            if withdrawn_count > 0:
                search_caveats.append(f"Excluded {withdrawn_count} withdrawn OSV advisory(ies).")
            if not active_vulns:
                return RecognizedEmpty(f"osv querybatch: all {withdrawn_count} advisory(ies) withdrawn")

            cve_ids: list[str] = []
            for v in active_vulns[:cap]:
                vid = str(v.get("id") or "")
                if _CVE_RE.fullmatch(vid):
                    cve_ids.append(vid)
                for al in v.get("aliases") or []:
                    if _CVE_RE.fullmatch(str(al)):
                        cve_ids.append(str(al))
            epss_map, epss_status = (
                fetch_epss(cve_ids, store=active_store, limiter=active_limiter, use_cache=use_cache)
                if epss and cve_ids
                else ({}, "disabled" if not epss else "none")
            )
            results: list[Result] = []
            for v in active_vulns[:cap]:
                r = _vuln_to_result(
                    v,
                    query=asked_str,
                    epss_map=epss_map,
                    epss_status=epss_status,
                    context_pkg=(canon_eco, norm_name, eff_ver or "*"),
                    store=active_store,
                )
                r.meta["total_matches"] = len(active_vulns)
                cav_extras: list[str] = []
                if withdrawn_count > 0:
                    cav_extras.append(f"Excluded {withdrawn_count} withdrawn OSV advisory(ies).")
                if entry.get("truncated_pagination"):
                    t_msg = f"OSV pagination truncated after {_MAX_BATCH_PAGES} pages."
                    cav_extras.append(t_msg)
                    if t_msg not in search_caveats:
                        search_caveats.append(t_msg)
                if cav_extras:
                    prev_cav = str(r.meta.get("entity_caveat") or "").strip()
                    joined = " ".join(cav_extras)
                    r.meta["entity_caveat"] = f"{prev_cav} {joined}".strip() if prev_cav else joined
                results.append(r)
            return results

        return run_source(
            asked_str,
            source=SOURCE,
            url=OSV_QUERYBATCH_URL,
            searched=f"OSV coordinate lookup ({asked_str})",
            parse=_parse_coord,
            store=active_store,
            limiter=active_limiter,
            use_cache=use_cache,
            cache_params={
                "mode": "coord",
                "ecosystem": canon_eco,
                "ecosystem_source": eco_source,
                "name": norm_name,
                "version": eff_ver or "",
                "epss": epss,
                "limit": cap,
            },
            exact_match_supported=True,
            corpus=CORPUS,
            not_searched=list(NOT_SEARCHED),
            caveats=search_caveats,
            transport=_coord_post_transport,
        )
