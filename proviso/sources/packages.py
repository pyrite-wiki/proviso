"""Software registry package-existence & slopsquatting guard (#37).

Answers: *Does the package an agent is about to install exist under this exact
normalised name on PyPI, npm, or crates.io — and is it old and established
enough to trust against slopsquatting?*

Endpoints (all keyless JSON APIs):
  * PyPI:      GET https://pypi.org/pypi/<pep503_name>/json
  * npm:       GET https://registry.npmjs.org/<name>
               (automatic fallback to abbreviated `application/vnd.npm.install-v1+json`
               corgi manifest if full packument exceeds safety byte cap)
  * crates.io: GET https://crates.io/api/v1/crates/<name>
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import math
import re
from urllib.parse import quote, unquote

from ..core.env import warn_once
from ..core.http import (
    DEFAULT_TRANSPORT,
    active_transport,
    contact_email,
    fetch,
    using_placeholder_sec_ua,
)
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
    VerifiedAbsence,
    verified_absence,
)
from ..core.source import RecognizedEmpty, run_source
from ..core.store import Store, open_store

SOURCE = "packages"

PYPI_API = "https://pypi.org/pypi"
NPM_API = "https://registry.npmjs.org"
CRATES_API = "https://crates.io/api/v1/crates"

ALL_REGISTRIES: tuple[str, ...] = ("pypi", "npm", "crates")
_REGISTRY_ALIASES: dict[str, str] = {
    "pypi": "pypi",
    "pypi.org": "pypi",
    "pip": "pypi",
    "python": "pypi",
    "npm": "npm",
    "npmjs": "npm",
    "npmjs.org": "npm",
    "node": "npm",
    "js": "npm",
    "javascript": "npm",
    "crates": "crates",
    "crates.io": "crates",
    "cargo": "crates",
    "rust": "crates",
}

CORPUS, NOT_SEARCHED, STANDING_CAVEATS = spec_bounds(
    SOURCE,
    corpus="Public open-source package registries: PyPI, npm, and crates.io.",
    not_searched=(
        "Private/internal enterprise package indexes, JFrog Artifactory / Nexus mirrors, and vendor channels",
        "Git URLs, local wheels/tarballs, and packages removed/deleted before retrieval (PyPI returns 404 for both deleted and never-registered names)",
        "Deep static source-code malware analysis or build-script inspection inside tarballs",
    ),
    caveats=(
        "A VerifiedAbsence is strictly timestamp-bounded: anyone can register an unregistered package name afterward (slopsquatting).",
        "A Hit proves registry existence only, not benign intent — inspect age (<30 days), release count, and maintainers before trusting.",
    ),
)

_PYPI_RAW_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_NPM_UNSCOPED_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,213}$")
_NPM_SCOPED_RE = re.compile(r"^@[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
_CRATES_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")

NEW_PACKAGE_AGE_DAYS = 30

_404_NOT_REGISTERED = {
    Blocker.NOT_FOUND: (
        "HTTP 404 from public package registry indicates no package currently published "
        "under this normalised name at retrieval time (cannot distinguish never-existed from deleted)."
    )
}


def _headers(*, accept: str = "application/json") -> dict[str, str]:
    email = contact_email()
    if using_placeholder_sec_ua():
        warn_once(
            "packages_placeholder_ua",
            "packages queries are using placeholder contact email (bob@example.com); "
            "crates.io/PyPI recommend a real contact address via `proviso config set contact-email you@domain.com`.",
        )
    return {
        "User-Agent": f"proviso/0.1 (mailto:{email}; +https://github.com/pyrite-wiki/proviso)",
        "Accept": accept,
    }


def normalize_pypi_name(name: str) -> str:
    """Apply PEP 503 package name normalization (runs of `[-_.]+` -> `-`, lowercase)."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _normalize_registries(registry: str | None) -> tuple[list[str], str | None]:
    raw = (registry or "").strip().lower()
    if not raw or raw == "all":
        return list(ALL_REGISTRIES), None
    out: list[str] = []
    for part in raw.split(","):
        tok = part.strip().lower()
        if not tok:
            continue
        if tok == "all":
            for r in ALL_REGISTRIES:
                if r not in out:
                    out.append(r)
            continue
        mapped = _REGISTRY_ALIASES.get(tok)
        if mapped is None:
            return [], (
                f"Unknown package registry {tok!r}; expected one of: pypi, npm, crates, all "
                "(or comma-separated list)."
            )
        if mapped not in out:
            out.append(mapped)
    if not out:
        return [], "Empty --registry filter; expected pypi, npm, crates, or all."
    return out, None


def _resolve_target(query: str, registry: str | None) -> tuple[list[str], str, str | None]:
    """Parse purl / `<registry>:<name>` prefixes and validate `(registries, pkg_name, error)`."""
    raw = (query or "").strip()
    if not raw:
        return [], "", "Package name query is required (e.g. `httpx`, `npm:@types/node`, `crates:serde`)."

    explicit_reg = (registry or "").strip() or None
    pkg_name = raw

    if raw.lower().startswith("pkg:"):
        body = raw[4:].lstrip("/")
        if "/" in body:
            eco, rest = body.split("/", 1)
            mapped = _REGISTRY_ALIASES.get(eco.strip().lower())
            if mapped is None:
                return [], "", f"Unsupported purl ecosystem {eco!r}; expected pkg:pypi/, pkg:npm/, or pkg:cargo/."
            decoded = unquote(rest.split("#", 1)[0].split("?", 1)[0].strip())
            if decoded.startswith("@") and "/" in decoded:
                scope_part, name_ver = decoded.split("/", 1)
                pkg_name = f"{scope_part}/{name_ver.rsplit('@', 1)[0]}" if "@" in name_ver else decoded
            else:
                pkg_name = decoded.rsplit("@", 1)[0] if "@" in decoded else decoded
            if explicit_reg is None:
                explicit_reg = mapped
    elif ":" in raw and not raw.startswith("@"):
        pfx, rest = raw.split(":", 1)
        mapped = _REGISTRY_ALIASES.get(pfx.strip().lower())
        if mapped is not None:
            pkg_name = rest.strip()
            if explicit_reg is None:
                explicit_reg = mapped

    if explicit_reg is None:
        if pkg_name.startswith("@"):
            regs = ["npm"]
        else:
            regs = ["pypi"]
    else:
        regs, reg_err = _normalize_registries(explicit_reg)
        if reg_err:
            return [], "", reg_err

    return regs, pkg_name, None


def normalize_package_for_registry(reg: str, pkg_name: str) -> tuple[str | None, str | None]:
    """Return `(normalized_name, error_message)` for one registry."""
    raw = (pkg_name or "").strip()
    if (
        not raw
        or raw in (".", "..")
        or any(ch.isspace() or ord(ch) < 32 for ch in raw)
        or "\\" in raw
        or any(seg in ("", ".", "..") for seg in raw.lstrip("@").split("/"))
    ):
        return None, f"Invalid {reg} package name {pkg_name!r}."

    if reg == "pypi":
        if not _PYPI_RAW_RE.fullmatch(raw):
            return None, f"Invalid PyPI package name {pkg_name!r} (expected PEP 503 alphanumeric/._-)."
        return normalize_pypi_name(raw), None

    if reg == "npm":
        low = raw.lower()
        if low.startswith("@"):
            if not _NPM_SCOPED_RE.fullmatch(low) or len(low) > 214:
                return None, f"Invalid scoped npm package name {pkg_name!r}."
        elif not _NPM_UNSCOPED_RE.fullmatch(low):
            return None, f"Invalid npm package name {pkg_name!r}."
        return low, None

    if reg == "crates":
        if not _CRATES_RE.fullmatch(raw):
            return None, f"Invalid crates.io crate name {pkg_name!r} (max 64 alphanumeric/_/-)."
        return raw.lower(), None

    return None, f"Unsupported registry {reg!r}."


def _age_days(iso_ts: str | None) -> int | None:
    if not iso_ts:
        return None
    s = str(iso_ts).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = datetime.now(timezone.utc) - dt.astimezone(timezone.utc)
    return max(0, int(delta.total_seconds() // 86400))


def _slopsquat_caveats(
    *,
    reg: str,
    first_release_date: str | None,
    age_days: int | None,
    release_count: int | None,
    yanked: bool = False,
    deprecated_msg: str | None = None,
) -> tuple[list[str], str | None]:
    notes: list[str] = []
    risk: str | None = None
    if age_days is not None and age_days < NEW_PACKAGE_AGE_DAYS:
        risk = "new_package_under_30d"
        notes.append(
            f"Slopsquatting warning: first release on {reg} is only {age_days} day(s) old "
            f"(published {first_release_date}); verify exact package provenance before installing."
        )
    elif release_count is not None and release_count <= 1:
        risk = "single_release_only"
        noun = "version" if release_count == 1 else "versions"
        notes.append(
            f"Low-release package on {reg} ({release_count} published {noun}); verify maintainer and download provenance."
        )
    if yanked:
        notes.append("Latest PyPI release is marked yanked by maintainers.")
    if deprecated_msg:
        notes.append(f"Latest npm release is deprecated: {str(deprecated_msg)[:140]}")
    return notes, risk


def _parse_pypi(body: str, norm_name: str, store: Store | None) -> list[Result]:
    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        raise ValueError(f"PyPI returned non-JSON: {e}") from e
    if not isinstance(data, dict):
        raise ValueError(f"PyPI returned {type(data).__name__}, expected object")
    info = data.get("info")
    releases = data.get("releases")
    if not isinstance(info, dict) or not info.get("name") or not isinstance(releases, dict):
        raise ValueError(
            "PyPI payload missing required `info`/`releases` objects "
            f"(keys: {', '.join(sorted(map(str, data))) or 'none'})"
        )

    real_name = str(info.get("name") or norm_name).strip()
    latest = str(info.get("version") or "").strip()
    yanked = bool(info.get("yanked", False))
    times: list[str] = []
    for files in releases.values():
        if isinstance(files, list):
            for f in files:
                if isinstance(f, dict) and f.get("upload_time_iso_8601"):
                    times.append(str(f["upload_time_iso_8601"]))
    if not times and isinstance(data.get("urls"), list):
        for f in data["urls"]:
            if isinstance(f, dict) and f.get("upload_time_iso_8601"):
                times.append(str(f["upload_time_iso_8601"]))
    first_rel = min(times) if times else None
    rel_count = len(releases)

    ownership = data.get("ownership") if isinstance(data.get("ownership"), dict) else {}
    roles = ownership.get("roles") if isinstance(ownership.get("roles"), list) else []
    maintainers = sorted({str(r.get("user")) for r in roles if isinstance(r, dict) and r.get("user")})
    if maintainers:
        maint_count: int | None = len(maintainers)
    elif info.get("author") or info.get("maintainer"):
        maint_count = len({x for x in (info.get("author"), info.get("maintainer")) if x})
    else:
        maint_count = None

    age_d = _age_days(first_rel)
    caveat_notes, risk = _slopsquat_caveats(
        reg="pypi",
        first_release_date=first_rel,
        age_days=age_d,
        release_count=rel_count,
        yanked=yanked,
    )
    rid = f"{SOURCE}:pypi:{norm_name}"
    if store is not None:
        store.try_put_record(
            rid,
            SOURCE,
            norm_name,
            {
                "registry": "pypi",
                "name": real_name,
                "normalized_name": norm_name,
                "latest_version": latest,
                "first_release_date": first_rel,
                "release_count": rel_count,
                "maintainer_count": maint_count,
                "maintainers": maintainers,
                "yanked": yanked,
                "license": info.get("license_expression") or info.get("license"),
                "summary": info.get("summary"),
                "project_urls": info.get("project_urls"),
            },
        )

    meta: dict[str, object] = {
        "record_id": rid,
        "registry": "pypi",
        "package": real_name,
        "normalized_name": norm_name,
        "latest_version": latest,
        "first_release_date": first_rel,
        "age_days": age_d,
        "release_count": rel_count,
        "maintainer_count": maint_count,
        "yanked": yanked,
        "slopsquat_risk": risk,
        "total_matches": 1,
    }
    if caveat_notes:
        meta["entity_caveat"] = " ".join(caveat_notes)

    snippet = " | ".join(
        p for p in (
            "pypi",
            f"v{latest}" if latest else "",
            f"first={first_rel[:10]}" if first_rel else "",
            f"releases={rel_count}",
            f"maintainers={maint_count}" if maint_count is not None else "",
            str(info.get("summary") or "")[:140],
        ) if p
    )
    return [
        Result(
            url=str(info.get("package_url") or f"https://pypi.org/project/{real_name}/"),
            title=f"[pypi] {real_name} {latest}".strip(),
            snippet=snippet,
            source=SOURCE,
            engines=[f"{SOURCE}:pypi"],
            meta=meta,
        )
    ]


def _parse_npm(
    body: str,
    norm_name: str,
    store: Store | None,
    *,
    abbreviated: bool = False,
) -> list[Result]:
    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        raise ValueError(f"npm returned non-JSON: {e}") from e
    if not isinstance(data, dict):
        raise ValueError(f"npm returned {type(data).__name__}, expected object")
    if data.get("error"):
        err_s = str(data["error"]).lower()
        if "not found" in err_s:
            return RecognizedEmpty(f"npm error: {data['error']}")
        raise ValueError(f"npm error: {data['error']}")

    pkg_id = str(data.get("name") or "").strip()
    versions = data.get("versions")
    if not pkg_id or not isinstance(versions, dict):
        t_obj = data.get("time") if isinstance(data.get("time"), dict) else {}
        if t_obj.get("unpublished"):
            return RecognizedEmpty("npm package unpublished (tombstone record)")
        raise ValueError(
            "npm packument missing `name` or `versions` "
            f"(keys: {', '.join(sorted(map(str, data))) or 'none'})"
        )
    if not versions:
        t_obj = data.get("time") if isinstance(data.get("time"), dict) else {}
        if t_obj.get("unpublished"):
            return RecognizedEmpty("npm package unpublished (tombstone record)")
        return RecognizedEmpty("npm package has 0 published versions")

    dist_tags = data.get("dist-tags") if isinstance(data.get("dist-tags"), dict) else {}
    latest = str(dist_tags.get("latest") or "").strip() or (sorted(versions)[-1] if versions else "")
    latest_obj = versions.get(latest) if isinstance(versions.get(latest), dict) else {}
    time_map = data.get("time") if isinstance(data.get("time"), dict) else {}
    first_rel = str(time_map.get("created") or "") or None
    if not first_rel and time_map:
        ver_times = [str(v) for k, v in time_map.items() if k not in ("created", "modified", "unpublished") and isinstance(v, str)]
        if ver_times:
            first_rel = min(ver_times)

    rel_count = len(versions)
    maintainers = data.get("maintainers") if isinstance(data.get("maintainers"), list) else []
    maint_count: int | None = len(maintainers) if "maintainers" in data else None
    deprecated_msg = str(latest_obj.get("deprecated") or "") or None
    age_d = _age_days(first_rel)
    caveat_notes, risk = _slopsquat_caveats(
        reg="npm",
        first_release_date=first_rel,
        age_days=age_d,
        release_count=rel_count,
        deprecated_msg=deprecated_msg,
    )
    if abbreviated:
        caveat_notes.append(
            "Fetched abbreviated npm install manifest (corgi) after full packument exceeded size cap; "
            "first_release_date/maintainer_count omitted."
        )

    rid = f"{SOURCE}:npm:{norm_name}"
    if store is not None:
        store.try_put_record(
            rid,
            SOURCE,
            norm_name,
            {
                "registry": "npm",
                "name": pkg_id,
                "latest_version": latest,
                "dist_tags": dist_tags,
                "first_release_date": first_rel,
                "release_count": rel_count,
                "maintainer_count": maint_count,
                "deprecated": deprecated_msg,
                "abbreviated_packument": abbreviated,
                "description": data.get("description"),
                "license": data.get("license"),
            },
        )

    meta: dict[str, object] = {
        "record_id": rid,
        "registry": "npm",
        "package": pkg_id,
        "normalized_name": norm_name,
        "latest_version": latest,
        "first_release_date": first_rel,
        "age_days": age_d,
        "release_count": rel_count,
        "maintainer_count": maint_count,
        "deprecated": deprecated_msg,
        "abbreviated_packument": abbreviated,
        "slopsquat_risk": risk,
        "total_matches": 1,
    }
    if caveat_notes:
        meta["entity_caveat"] = " ".join(caveat_notes)

    snippet = " | ".join(
        p for p in (
            "npm",
            f"v{latest}" if latest else "",
            f"first={first_rel[:10]}" if first_rel else "",
            f"releases={rel_count}",
            f"maintainers={maint_count}" if maint_count is not None else "",
            str(data.get("description") or "")[:140],
        ) if p
    )
    return [
        Result(
            url=f"https://www.npmjs.com/package/{pkg_id}",
            title=f"[npm] {pkg_id} {latest}".strip(),
            snippet=snippet,
            source=SOURCE,
            engines=[f"{SOURCE}:npm"],
            meta=meta,
        )
    ]


def _parse_crates(body: str, norm_name: str, store: Store | None) -> list[Result]:
    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        raise ValueError(f"crates.io returned non-JSON: {e}") from e
    if not isinstance(data, dict):
        raise ValueError(f"crates.io returned {type(data).__name__}, expected object")
    crate = data.get("crate")
    if not isinstance(crate, dict) or not crate.get("id"):
        if isinstance(data.get("errors"), list) and any(
            isinstance(e, dict) and "does not exist" in str(e.get("detail") or "").lower()
            for e in data["errors"]
        ):
            return RecognizedEmpty("crates.io errors[].detail: crate does not exist")
        raise ValueError(
            "crates.io payload missing `crate` object "
            f"(keys: {', '.join(sorted(map(str, data))) or 'none'})"
        )

    cid = str(crate.get("name") or crate["id"]).strip()
    latest = str(
        crate.get("newest_version")
        or crate.get("max_stable_version")
        or crate.get("max_version")
        or ""
    ).strip()
    first_rel = str(crate.get("created_at") or "") or None
    versions = data.get("versions") if isinstance(data.get("versions"), list) else []
    rel_count = int(crate.get("num_versions") or len(versions) or 0)
    pubs = {
        str(v["published_by"]["login"])
        for v in versions
        if isinstance(v, dict) and isinstance(v.get("published_by"), dict) and v["published_by"].get("login")
    }
    maint_count: int | None = len(pubs) if pubs else None
    age_d = _age_days(first_rel)
    caveat_notes, risk = _slopsquat_caveats(
        reg="crates",
        first_release_date=first_rel,
        age_days=age_d,
        release_count=rel_count,
    )

    rid = f"{SOURCE}:crates:{cid.lower()}"
    if store is not None:
        store.try_put_record(
            rid,
            SOURCE,
            cid,
            {
                "registry": "crates",
                "name": cid,
                "latest_version": latest,
                "first_release_date": first_rel,
                "release_count": rel_count,
                "maintainer_count": maint_count,
                "downloads": crate.get("downloads"),
                "recent_downloads": crate.get("recent_downloads"),
                "repository": crate.get("repository"),
                "description": crate.get("description"),
            },
        )

    meta: dict[str, object] = {
        "record_id": rid,
        "registry": "crates",
        "package": cid,
        "normalized_name": norm_name,
        "crates_canonical": norm_name.replace("-", "_"),
        "latest_version": latest,
        "first_release_date": first_rel,
        "age_days": age_d,
        "release_count": rel_count,
        "maintainer_count": maint_count,
        "downloads": crate.get("downloads"),
        "slopsquat_risk": risk,
        "total_matches": 1,
    }
    if caveat_notes:
        meta["entity_caveat"] = " ".join(caveat_notes)

    snippet = " | ".join(
        p for p in (
            "crates.io",
            f"v{latest}" if latest else "",
            f"first={first_rel[:10]}" if first_rel else "",
            f"releases={rel_count}",
            f"publishers={maint_count}" if maint_count is not None else "",
            str(crate.get("description") or "")[:140],
        ) if p
    )
    return [
        Result(
            url=f"https://crates.io/crates/{cid}",
            title=f"[crates.io] {cid} {latest}".strip(),
            snippet=snippet,
            source=SOURCE,
            engines=[f"{SOURCE}:crates"],
            meta=meta,
        )
    ]


def _search_one_registry(
    reg: str,
    pkg_name: str,
    *,
    store: Store,
    limiter: Limiter,
    use_cache: bool,
) -> Outcome:
    norm_name, name_err = normalize_package_for_registry(reg, pkg_name)
    if name_err or norm_name is None:
        return AccessBlocker(
            query=pkg_name,
            coverage=Coverage(queried=[f"{SOURCE}:{reg}"], errored={f"{SOURCE}:{reg}": "bad-package-name"}),
            mechanism=Blocker.WRONG_ID_TYPE,
            url="",
            detail=name_err or "Invalid package name.",
        )

    corgi_used = {"flag": False}

    def _parse(body: str) -> list[Result]:
        if reg == "pypi":
            return _parse_pypi(body, norm_name, store)
        if reg == "npm":
            return _parse_npm(body, norm_name, store, abbreviated=corgi_used["flag"])
        return _parse_crates(body, norm_name, store)

    if reg == "pypi":
        url = f"{PYPI_API}/{quote(norm_name, safe='')}/json"
    elif reg == "npm":
        encoded = f"@{quote(norm_name[1:], safe='')}" if norm_name.startswith("@") else quote(norm_name, safe="")
        url = f"{NPM_API}/{encoded}"
    else:
        url = f"{CRATES_API}/{quote(norm_name, safe='')}"

    bucket = f"{SOURCE}_{reg}"

    def _guarded_get(req_url: str, *, source: str, query: str = "", headers: dict | None = None):
        allowed, retry, why = limiter.reserve(bucket)
        if not allowed:
            return None, RateLimited(
                query=query,
                coverage=Coverage(queried=[source], rate_limited=[source]),
                source=source,
                retry_after_s=math.ceil(retry) if retry else None,
                detail=why,
            )
        tx = active_transport()
        req_fn = fetch if (tx is None or tx is DEFAULT_TRANSPORT) else tx.get
        body, err = req_fn(req_url, source=source, query=query, headers=headers)
        # Never charge 404/NOT_FOUND as a rate-limit error streak on registry existence checks
        note_err = None if (err is not None and getattr(err, "mechanism", None) == Blocker.NOT_FOUND) else err
        limiter.note_outcome(bucket, note_err)

        # Large npm packuments (e.g. @types/node) can hit byte caps; retry once with corgi Accept header
        if (
            reg == "npm"
            and err is not None
            and "safety cap" in str(getattr(err, "detail", "")).lower()
        ):
            ok2, retry2, why2 = limiter.reserve(bucket, wait_spacing=True)
            if not ok2:
                return None, RateLimited(
                    query=query,
                    coverage=Coverage(queried=[source], rate_limited=[source]),
                    source=source,
                    retry_after_s=math.ceil(retry2) if retry2 else None,
                    detail=why2,
                )
            corgi_hdrs = _headers(accept="application/vnd.npm.install-v1+json")
            body, err = req_fn(req_url, source=source, query=query, headers=corgi_hdrs)
            note_err2 = None if (err is not None and getattr(err, "mechanism", None) == Blocker.NOT_FOUND) else err
            limiter.note_outcome(bucket, note_err2)
            if err is None and body is not None:
                corgi_used["flag"] = True
        return body, err

    c_params: dict[str, object] = {"registry": reg, "normalized": norm_name}
    if reg == "crates":
        c_params["crates_canonical"] = norm_name.replace("-", "_")

    other_regs = [r for r in ALL_REGISTRIES if r != reg]
    reg_not_searched = list(NOT_SEARCHED) + [
        f"Other public software registries not queried in this call ({', '.join(other_regs)}); "
        "pass --registry all to sweep PyPI, npm, and crates.io"
    ]

    out = run_source(
        norm_name,
        source=SOURCE,
        url=url,
        searched=f"{reg} registry exact lookup ({norm_name})",
        parse=_parse,
        store=store,
        limiter=limiter,
        use_cache=use_cache,
        headers=_headers(),
        cache_params=c_params,
        answer_on=_404_NOT_REGISTERED,
        exact_match_supported=True,
        corpus=CORPUS,
        not_searched=reg_not_searched,
        caveats=list(STANDING_CAVEATS),
        transport=_guarded_get,
    )
    return out


def search(
    query: str,
    *,
    registry: str | None = None,
    limit: int = 10,
    store: Store | None = None,
    limiter: Limiter | None = None,
    use_cache: bool = True,
) -> Outcome:
    """Check whether `query` exists as an exact package on PyPI, npm, and/or crates.io."""
    regs, pkg_name, err_msg = _resolve_target(query, registry)
    if err_msg:
        return AccessBlocker(
            query=query,
            coverage=Coverage(queried=[SOURCE], errored={SOURCE: "bad-input"}),
            mechanism=Blocker.WRONG_ID_TYPE,
            url="",
            detail=err_msg,
        )

    with open_store(store) as active_store:
        active_limiter = limiter or Limiter(active_store)
        if len(regs) == 1:
            return _search_one_registry(
                regs[0],
                pkg_name,
                store=active_store,
                limiter=active_limiter,
                use_cache=use_cache,
            )

        outcomes: dict[str, Outcome] = {
            reg: _search_one_registry(
                reg,
                pkg_name,
                store=active_store,
                limiter=active_limiter,
                use_cache=use_cache,
            )
            for reg in regs
        }

    queried = [f"{SOURCE}:{r}" for r in regs]
    responsive: list[str] = []
    rate_limited: list[str] = []
    errored: dict[str, str] = {}
    hits: list[Result] = []
    probes: list[Probe] = []
    cache_hits = 0
    total_ms = 0
    caveat_notes: list[str] = list(STANDING_CAVEATS)
    absent_regs: list[str] = []
    blocked_notes: list[str] = []

    for reg in regs:
        o = outcomes[reg]
        key = f"{SOURCE}:{reg}"
        oc = getattr(o, "coverage", None)
        if oc is not None:
            cache_hits += int(getattr(oc, "cache_hits", 0) or 0)
            total_ms += int(getattr(oc, "elapsed_ms", 0) or 0)
        probes.extend(getattr(o, "probes", None) or [])

        if isinstance(o, Hit):
            responsive.append(key)
            hits.extend(o.results)
        elif isinstance(o, VerifiedAbsence):
            responsive.append(key)
            absent_regs.append(reg)
        elif isinstance(o, RateLimited):
            rate_limited.append(key)
            blocked_notes.append(f"{reg}: rate-limited ({o.detail})")
        elif isinstance(o, AccessBlocker):
            errored[key] = o.mechanism.value
            blocked_notes.append(f"{reg}: {o.mechanism.value} ({o.detail})")
        else:
            errored[key] = type(o).__name__
            blocked_notes.append(f"{reg}: {type(o).__name__}")

    cov = Coverage(
        queried=queried,
        responsive=responsive,
        rate_limited=rate_limited,
        errored=errored,
        cache_hits=cache_hits,
        elapsed_ms=total_ms,
    )

    if hits:
        for h in hits:
            h.meta["total_matches"] = len(hits)
        partial_notes: list[str] = []
        if absent_regs:
            partial_notes.append(f"Not found (404) on: {', '.join(absent_regs)}.")
        if blocked_notes:
            partial_notes.append(f"Incomplete on: {'; '.join(blocked_notes)}.")
        if partial_notes:
            existing = str(hits[0].meta.get("entity_caveat") or "").strip()
            joined = " ".join(partial_notes)
            hits[0].meta["entity_caveat"] = f"{existing} {joined}".strip() if existing else joined
        cap = max(1, int(limit or 10))
        return Hit(
            query=pkg_name,
            coverage=cov,
            results=hits[:cap],
            probes=probes,
        )

    if cov.is_clean and absent_regs:
        return verified_absence(
            pkg_name,
            cov,
            f"package registries ({', '.join(regs)}) for {pkg_name!r}",
            probes=probes,
            not_searched=list(NOT_SEARCHED),
            caveats=caveat_notes,
        )

    if rate_limited:
        first_rl = next(o for o in outcomes.values() if isinstance(o, RateLimited))
        return RateLimited(
            query=pkg_name,
            coverage=cov,
            source=SOURCE,
            retry_after_s=first_rl.retry_after_s,
            detail="; ".join(blocked_notes),
        )

    first_blk = next((o for o in outcomes.values() if isinstance(o, AccessBlocker)), None)
    return AccessBlocker(
        query=pkg_name,
        coverage=cov,
        mechanism=first_blk.mechanism if first_blk else Blocker.SERVER_ERROR,
        url=first_blk.url if first_blk else "",
        detail="; ".join(blocked_notes),
    )
