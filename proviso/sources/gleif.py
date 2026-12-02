"""GLEIF Global LEI Index client — Level 1 corporate identity & Level 2 hierarchy (#23).

Keyless JSON:API v1 at ``https://api.gleif.org/api/v1/lei-records`` covering
2.7M+ legal entities across 200+ jurisdictions (CC0 open data).

Level 1 ("who is who"): legal name, ISO 17442 Legal Entity Identifier (LEI),
jurisdiction of formation, local registration authority & business register ID,
legal & headquarters addresses, and BIC mappings.

Level 2 ("who owns whom"): direct accounting-consolidating parent, ultimate
parent, direct/ultimate subsidiaries, and RR-CDF reporting exceptions (e.g.
``NATURAL_PERSONS``, ``NO_KNOWN_PERSON``, ``NON_CONSOLIDATING``).
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlencode, urlsplit

from ..core.extract import is_valid_lei
from ..core.http import fetch
from ..core.limits import Limiter
from ..core.results import AccessBlocker, Blocker, Coverage, Hit, Outcome, Result
from ..core.source import (
    RecognizedEmpty,
    Unanswerable,
    is_single_quoted_phrase,
    run_source,
)
from ..core.store import Store, cache_key, open_store

SOURCE = "gleif"
API = "https://api.gleif.org/api/v1"
HEADERS = {"Accept": "application/vnd.api+json"}
_COUNTRY_RE = re.compile(r"^[A-Za-z]{2}$")

_CORPUS = (
    "Global Legal Entity Identifier Foundation (GLEIF) Global LEI Index "
    "(Level 1 entity registration & Level 2 parent/subsidiary ownership relationships)."
)
_NOT_SEARCHED = [
    "Domestic operating LLCs, private holding companies, trusts, and shell entities "
    "that have never applied for an LEI (LEIs are primarily mandatory for "
    "capital-markets/derivatives counterparties and optional for most private companies)",
    "Non-consolidating beneficial owners, minority shareholders (<50% / "
    "non-accounting-consolidated), and natural-person owners (GLEIF Level 2 records "
    "accounting-consolidation parents only, reporting NATURAL_PERSONS as an exception)",
    "Natural persons / individuals (except sole proprietors acting as commercial "
    "counterparties with an issued LEI)",
]
_CAVEATS = [
    "Absence of an LEI is NOT evidence that a corporation does not exist — check "
    "state/national corporate registries and SEC/nonprofit filings.",
    "LAPSED registration_status means annual LEI renewal lapsed; the underlying legal "
    "entity may still be active.",
]


def _bad_id_blocker(query: str, detail: str, *, url: str = f"{API}/lei-records") -> AccessBlocker:
    return AccessBlocker(
        query=query,
        coverage=Coverage(queried=[SOURCE], errored={SOURCE: "bad-id"}),
        mechanism=Blocker.WRONG_ID_TYPE,
        url=url,
        detail=detail,
    )


def _fmt_addr(addr: object) -> str | None:
    if not isinstance(addr, dict):
        return None
    parts: list[str] = []
    lines = addr.get("addressLines")
    if isinstance(lines, list):
        parts.extend(str(x).strip() for x in lines if str(x or "").strip())
    for key in ("city", "region", "postalCode", "country"):
        val = str(addr.get(key) or "").strip()
        if val:
            parts.append(val)
    return ", ".join(parts) if parts else None


def _parse_json_api(body: str) -> dict:
    try:
        doc = json.loads(body)
    except json.JSONDecodeError as exc:
        raise ValueError(f"non-JSON response from GLEIF: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"expected JSON:API object from GLEIF, got {type(doc).__name__}")
    if "errors" in doc:
        raise ValueError(f"GLEIF JSON:API error payload: {str(doc['errors'])[:200]}")
    return doc


def _summarize_parent(node: dict | None, exc_reasons: list[str] | None = None) -> dict | None:
    if exc_reasons:
        return {"exception": exc_reasons[0] if len(exc_reasons) == 1 else exc_reasons}
    if not isinstance(node, dict):
        return None
    attrs = node.get("attributes")
    if not isinstance(attrs, dict):
        return None
    entity = attrs.get("entity") if isinstance(attrs.get("entity"), dict) else {}
    legal_name_obj = entity.get("legalName") if isinstance(entity.get("legalName"), dict) else {}
    lei = str(node.get("id") or attrs.get("lei") or "").strip().upper()
    legal_name = str(legal_name_obj.get("name") or lei).strip()
    return {
        "lei": lei or None,
        "legal_name": legal_name or None,
        "jurisdiction": entity.get("jurisdiction") or None,
        "entity_status": entity.get("status") or None,
    }


def _parent_label(summary: object) -> str:
    if not isinstance(summary, dict):
        return ""
    if summary.get("exception"):
        return f"exception={summary['exception']}"
    lei = summary.get("lei") or ""
    nm = summary.get("legal_name") or ""
    if nm and lei:
        return f"{nm} ({lei})"
    return nm or lei


def _record_to_result(
    rec: dict,
    *,
    query: str,
    store: Store | None,
    total_matches: int | None = None,
    entity_caveat: str | None = None,
    direct_parent: dict | None = None,
    ultimate_parent: dict | None = None,
    hierarchy_resolved: bool = False,
    hierarchy_incomplete: str | None = None,
) -> Result:
    if not isinstance(rec, dict):
        raise ValueError(f"GLEIF record is {type(rec).__name__}, not object")
    attrs = rec.get("attributes")
    if not isinstance(attrs, dict):
        raise ValueError("GLEIF record missing `attributes` object")

    entity = attrs.get("entity") if isinstance(attrs.get("entity"), dict) else {}
    reg = attrs.get("registration") if isinstance(attrs.get("registration"), dict) else {}
    lei = str(rec.get("id") or attrs.get("lei") or "").strip().upper()
    if not lei:
        raise ValueError("GLEIF record missing `id` / `attributes.lei`")

    legal_name_obj = entity.get("legalName") if isinstance(entity.get("legalName"), dict) else {}
    legal_name = str(legal_name_obj.get("name") or lei).strip()
    other_names: list[str] = []
    for item in entity.get("otherNames") or []:
        if isinstance(item, dict) and item.get("name"):
            other_names.append(str(item["name"]).strip())

    jurisdiction = entity.get("jurisdiction") or None
    category = entity.get("category") or None
    entity_status = entity.get("status") or None
    registration_status = reg.get("status") or None
    registered_as = entity.get("registeredAs") or None
    reg_at = entity.get("registeredAt") if isinstance(entity.get("registeredAt"), dict) else {}
    registration_authority = reg_at.get("id") or None
    legal_address = _fmt_addr(entity.get("legalAddress"))
    hq_address = _fmt_addr(entity.get("headquartersAddress"))
    raw_bic = attrs.get("bic")
    bic = [str(b).strip() for b in raw_bic if str(b or "").strip()] if isinstance(raw_bic, list) else []

    record_id = f"{SOURCE}:{lei}"
    if store is not None:
        store.try_put_record(
            record_id,
            SOURCE,
            query,
            {
                "id": lei,
                "attributes": attrs,
                "relationships": rec.get("relationships") if isinstance(rec.get("relationships"), dict) else {},
                "direct_parent": direct_parent,
                "ultimate_parent": ultimate_parent,
            },
        )

    meta: dict[str, object] = {
        "record_id": record_id,
        "lei": lei,
        "legal_name": legal_name,
        "other_names": other_names,
        "jurisdiction": jurisdiction,
        "category": category,
        "entity_status": entity_status,
        "registration_status": registration_status,
        "registered_as": registered_as,
        "registration_authority": registration_authority,
        "legal_address": legal_address,
        "hq_address": hq_address,
        "bic": bic,
        "direct_parent": direct_parent,
        "ultimate_parent": ultimate_parent,
        "total_matches": total_matches,
    }
    if entity_caveat:
        meta["entity_caveat"] = entity_caveat
    if hierarchy_resolved:
        meta["hierarchy_resolved"] = True
    if hierarchy_incomplete:
        meta["hierarchy_incomplete"] = hierarchy_incomplete

    dp_txt = _parent_label(direct_parent)
    up_txt = _parent_label(ultimate_parent)
    snip_bits = [b for b in (
        f"LEI {lei}",
        f"jurisdiction {jurisdiction}" if jurisdiction else "",
        "/".join(x for x in (entity_status, registration_status) if x),
        f"reg {registration_authority}:{registered_as}" if (registration_authority and registered_as) else (
            f"reg {registered_as}" if registered_as else ""
        ),
        f"HQ: {hq_address}" if hq_address else (f"Legal addr: {legal_address}" if legal_address else ""),
        f"direct parent: {dp_txt}" if dp_txt else "",
        f"ultimate parent: {up_txt}" if up_txt else "",
    ) if b]

    return Result(
        url=f"https://search.gleif.org/#/record/{lei}",
        title=f"{legal_name} ({lei})",
        snippet=" | ".join(snip_bits),
        source=SOURCE,
        engines=[SOURCE],
        index_origin=["n/a"],
        meta=meta,
    )


def _collision_caveat(data: list[dict], total: int) -> str | None:
    if total <= 1 and len(data) <= 1:
        return None
    count = max(total, len(data))
    preview: list[str] = []
    for rec in data[:4]:
        attrs = rec.get("attributes") if isinstance(rec.get("attributes"), dict) else {}
        ent = attrs.get("entity") if isinstance(attrs.get("entity"), dict) else {}
        ln = ((ent.get("legalName") or {}).get("name") or rec.get("id") or "?").strip()
        jur = ent.get("jurisdiction") or "?"
        lei = str(rec.get("id") or "").strip()
        preview.append(f"{ln} ({jur}, {lei})")
    return (
        f"MATCHED {count} DISTINCT LEI RECORDS: {'; '.join(preview)}. "
        "Large corporate groups and asset managers hold multiple fund/SPV/subsidiary LEIs — "
        "confirm the target entity and jurisdiction with `--country` or `--exact`."
    )


def _parse_list(body: str, query: str, page: int, store: Store | None) -> list[Result]:
    doc = _parse_json_api(body)
    data = doc.get("data")
    meta = doc.get("meta")
    if not isinstance(data, list) or not isinstance(meta, dict) or not isinstance(meta.get("pagination"), dict):
        raise ValueError(
            "expected GLEIF JSON:API `data` list and `meta.pagination` object "
            f"(keys: {', '.join(sorted(map(str, doc))) or 'none'})"
        )
    total = meta["pagination"].get("total")
    if isinstance(total, bool) or not isinstance(total, int):
        raise ValueError(f"unreadable GLEIF `meta.pagination.total`: {total!r}")

    if not data:
        if total > 0:
            raise Unanswerable(
                f"GLEIF reports meta.pagination.total={total} but page {page} carries no rows "
                "— a page past the end, NOT an absence."
            )
        return RecognizedEmpty("data: [], meta.pagination.total: 0")

    caveat = _collision_caveat(data, total)
    return [
        _record_to_result(
            rec,
            query=query,
            store=store,
            total_matches=total,
            entity_caveat=caveat,
        )
        for rec in data
    ]


def search(
    query: str = "",
    *,
    exact: bool = False,
    bic: str | None = None,
    isin: str | None = None,
    country: str | None = None,
    page: int = 1,
    limit: int = 25,
    store: Store | None = None,
    limiter: Limiter | None = None,
    use_cache: bool = True,
) -> Outcome:
    """Search GLEIF LEI records by legal name, fulltext, BIC, ISIN, or auto-routed LEI."""
    if country is not None and country != "" and not _COUNTRY_RE.fullmatch(country.strip()):
        return _bad_id_blocker(
            query or country,
            f"Invalid --country code {country!r}; expected 2-letter ISO 3166 country code (e.g. US, GB).",
        )

    pg = max(1, int(page or 1))
    sz = min(max(1, int(limit or 25)), 200)
    raw_q = (query or "").strip()

    with open_store(store) as active_store:
        if (
            raw_q
            and is_valid_lei(raw_q)
            and not bic
            and not isin
            and not country
            and not exact
            and pg == 1
        ):
            return hierarchy(raw_q, store=active_store, limiter=limiter, use_cache=use_cache)

        params: list[tuple[str, str]] = []
        if bic and bic.strip():
            norm_bic = bic.strip().upper()
            params.append(("filter[bic]", norm_bic))
            exact_flag = True
            q_label = f"bic:{norm_bic}"
            searched = f"GLEIF LEI index (exact BIC={norm_bic})"
        elif isin and isin.strip():
            norm_isin = isin.strip().upper()
            params.append(("filter[isin]", norm_isin))
            exact_flag = True
            q_label = f"isin:{norm_isin}"
            searched = f"GLEIF LEI index (exact ISIN={norm_isin})"
        else:
            if not raw_q:
                return _bad_id_blocker(
                    query,
                    "GLEIF search requires a query, --lei <LEI>, --children <LEI>, --bic <BIC>, or --isin <ISIN>.",
                )
            quoted = is_single_quoted_phrase(raw_q)
            if exact or quoted:
                clean_q = raw_q[1:-1].strip() if quoted else raw_q
                if not clean_q:
                    return _bad_id_blocker(query, "GLEIF legal-name search query cannot be empty.")
                params.append(("filter[entity.legalName]", clean_q))
                exact_flag = True
                q_label = clean_q
                searched = f"GLEIF LEI index (exact legalName={clean_q!r})"
            else:
                params.append(("filter[fulltext]", raw_q))
                exact_flag = False
                q_label = raw_q
                searched = f"GLEIF LEI index (fulltext={raw_q!r})"

        country_up = country.strip().upper() if (country and country.strip()) else ""
        if country_up:
            params.append(("filter[entity.legalAddress.country]", country_up))

        params.extend([("page[size]", str(sz)), ("page[number]", str(pg))])
        url = f"{API}/lei-records?{urlencode(params)}"
        not_searched = list(_NOT_SEARCHED) + (
            [f"legal entities registered outside country={country_up}"] if country_up else []
        )

        return run_source(
            q_label,
            source=SOURCE,
            url=url,
            searched=searched,
            parse=lambda b: _parse_list(b, q_label, pg, active_store),
            store=active_store,
            limiter=limiter,
            use_cache=use_cache,
            headers=HEADERS,
            exact_match_supported=exact_flag,
            corpus=_CORPUS,
            not_searched=not_searched,
            caveats=list(_CAVEATS),
            cache_params={
                "mode": "search",
                "exact": exact_flag,
                "bic": (bic or "").strip().upper(),
                "isin": (isin or "").strip().upper(),
                "country": country_up,
                "page": pg,
                "limit": sz,
            },
        )


def _extract_exception_reasons(doc: dict) -> list[str]:
    data = doc.get("data")
    items = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
    reasons: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
        reason = attrs.get("reason")
        if isinstance(reason, str) and reason.strip():
            reasons.append(reason.strip())
        elif isinstance(reason, list):
            reasons.extend(str(x).strip() for x in reason if str(x or "").strip())
    return reasons


def hierarchy(
    lei: str,
    *,
    include_parents: bool = True,
    store: Store | None = None,
    limiter: Limiter | None = None,
    use_cache: bool = True,
) -> Outcome:
    """Fetch one LEI record and resolve its Level 2 direct and ultimate parents."""
    norm = (lei or "").strip().upper()
    if not is_valid_lei(norm):
        return _bad_id_blocker(
            lei,
            "Invalid 20-character ISO 17442 LEI (failed length or Mod-97 checksum). "
            "Pass --exact '<Legal Name>' to search by name.",
        )

    url = f"{API}/lei-records/{norm}"
    raw_rec_holder: dict[str, dict] = {}

    with open_store(store) as active_store:
        active_limiter = limiter or Limiter(active_store)

        def _parse_single(body: str) -> list[Result]:
            doc = _parse_json_api(body)
            rec = doc.get("data")
            if not isinstance(rec, dict) or not isinstance(rec.get("attributes"), dict):
                raise ValueError(
                    "expected GLEIF JSON:API single-record `data` object "
                    f"(keys: {', '.join(sorted(map(str, doc))) or 'none'})"
                )
            raw_rec_holder["data"] = rec
            return [_record_to_result(rec, query=norm, store=active_store, total_matches=1)]

        out = run_source(
            norm,
            source=SOURCE,
            url=url,
            searched=f"GLEIF LEI record {norm}",
            parse=_parse_single,
            store=active_store,
            limiter=active_limiter,
            use_cache=use_cache,
            headers=HEADERS,
            exact_match_supported=True,
            answer_on={Blocker.NOT_FOUND: f"GLEIF returned HTTP 404: no LEI record issued for {norm}."},
            corpus=_CORPUS,
            not_searched=list(_NOT_SEARCHED),
            caveats=list(_CAVEATS),
            cache_params={"mode": "record", "lei": norm},
        )

        if not isinstance(out, Hit) or not out.results or not include_parents:
            return out

        rec = raw_rec_holder.get("data")
        if rec is None:
            stored = active_store.get_record(f"{SOURCE}:{norm}")
            rec = (stored or {}).get("payload") if isinstance(stored, dict) else None
        relationships = rec.get("relationships") if isinstance(rec, dict) and isinstance(rec.get("relationships"), dict) else {}

        def _fetch_rel_json(rel_url: str) -> tuple[dict | None, str | None]:
            parsed_rel = urlsplit(rel_url)
            if parsed_rel.scheme.lower() != "https" or (parsed_rel.hostname or "").lower() != "api.gleif.org":
                return None, f"refused non-GLEIF relationship host {parsed_rel.hostname!r}"
            ck = cache_key(SOURCE, f"rel:{rel_url}")
            if use_cache:
                cached = active_store.get_entry(ck)
                if cached is not None:
                    cached_body = cached[0]
                    if isinstance(cached_body, dict):
                        return cached_body, None
                    try:
                        return _parse_json_api(str(cached_body)), None
                    except ValueError:
                        pass

            ok, wait_s, reason = active_limiter.reserve(SOURCE)
            if not ok:
                wait_txt = f"; retry in ~{int(wait_s)}s" if wait_s else ""
                return None, f"rate-limited ({reason}{wait_txt})"

            body, err = fetch(rel_url, source=SOURCE, query=norm, headers=HEADERS)
            active_limiter.note_outcome(SOURCE, err)
            if err is not None:
                return None, f"{type(err).__name__}: {getattr(err, 'detail', str(err))}"
            try:
                doc = _parse_json_api(body or "")
            except ValueError as exc:
                return None, f"malformed relationship payload: {exc}"
            if use_cache:
                active_store.put(ck, SOURCE, doc, is_metadata=True)
            return doc, None

        resolved: dict[str, dict | None] = {"direct_parent": None, "ultimate_parent": None}
        incomplete_reasons: list[str] = []

        for field_name, parent_rel_key, exc_rel_key in (
            ("direct_parent", "direct-parent", "direct-parent-reporting-exception"),
            ("ultimate_parent", "ultimate-parent", "ultimate-parent-reporting-exception"),
        ):
            parent_url = ((relationships.get(parent_rel_key) or {}).get("links") or {}).get("related")
            exc_url = ((relationships.get(exc_rel_key) or {}).get("links") or {}).get("related")
            if parent_url:
                p_doc, p_err = _fetch_rel_json(str(parent_url))
                if p_err:
                    incomplete_reasons.append(f"{field_name}: {p_err}")
                elif isinstance((p_doc or {}).get("data"), dict):
                    resolved[field_name] = _summarize_parent(p_doc["data"])
                    if resolved[field_name] is None:
                        incomplete_reasons.append(f"{field_name}: parent record missing attributes")
                else:
                    incomplete_reasons.append(f"{field_name}: unexpected relationship response shape")
            elif exc_url:
                e_doc, e_err = _fetch_rel_json(str(exc_url))
                if e_err:
                    incomplete_reasons.append(f"{field_name}: {e_err}")
                else:
                    reasons = _extract_exception_reasons(e_doc or {})
                    if reasons:
                        resolved[field_name] = _summarize_parent(None, reasons)
                    else:
                        incomplete_reasons.append(f"{field_name}: empty reporting exception payload")

        res = out.results[0]
        res.meta["direct_parent"] = resolved["direct_parent"]
        res.meta["ultimate_parent"] = resolved["ultimate_parent"]
        res.meta["hierarchy_resolved"] = True
        if incomplete_reasons:
            res.meta["hierarchy_incomplete"] = "; ".join(incomplete_reasons)

        extra_bits = [b for b in (
            f"direct parent: {_parent_label(resolved['direct_parent'])}" if resolved["direct_parent"] else "",
            f"ultimate parent: {_parent_label(resolved['ultimate_parent'])}" if resolved["ultimate_parent"] else "",
            f"hierarchy incomplete: {res.meta['hierarchy_incomplete']}" if incomplete_reasons else "",
        ) if b]
        if extra_bits:
            res.snippet = f"{res.snippet} | {' | '.join(extra_bits)}" if res.snippet else " | ".join(extra_bits)

        if isinstance(rec, dict):
            active_store.try_put_record(
                f"{SOURCE}:{norm}",
                SOURCE,
                norm,
                {
                    "id": norm,
                    "attributes": rec.get("attributes") or {},
                    "relationships": relationships,
                    "direct_parent": resolved["direct_parent"],
                    "ultimate_parent": resolved["ultimate_parent"],
                },
            )
        return out


def children(
    lei: str,
    *,
    ultimate: bool = False,
    page: int = 1,
    limit: int = 25,
    store: Store | None = None,
    limiter: Limiter | None = None,
    use_cache: bool = True,
) -> Outcome:
    """List direct or ultimate accounting-consolidated subsidiaries of `lei`."""
    norm = (lei or "").strip().upper()
    if not is_valid_lei(norm):
        return _bad_id_blocker(
            lei,
            "Invalid 20-character ISO 17442 LEI (failed length or Mod-97 checksum). "
            "Pass --exact '<Legal Name>' to search by name.",
        )

    pg = max(1, int(page or 1))
    sz = min(max(1, int(limit or 25)), 200)
    rel_path = "ultimate-children" if ultimate else "direct-children"
    url = f"{API}/lei-records/{norm}/{rel_path}?{urlencode([('page[size]', str(sz)), ('page[number]', str(pg))])}"

    with open_store(store) as active_store:
        return run_source(
            norm,
            source=SOURCE,
            url=url,
            searched=f"GLEIF {rel_path} for {norm}",
            parse=lambda b: _parse_list(b, norm, pg, active_store),
            store=active_store,
            limiter=limiter,
            use_cache=use_cache,
            headers=HEADERS,
            exact_match_supported=True,
            answer_on={
                Blocker.NOT_FOUND: (
                    f"GLEIF returned HTTP 404: no {'ultimate' if ultimate else 'direct'} "
                    f"children or LEI record for {norm}."
                )
            },
            corpus=_CORPUS,
            not_searched=list(_NOT_SEARCHED),
            caveats=list(_CAVEATS),
            cache_params={"mode": rel_path, "lei": norm, "page": pg, "limit": sz},
        )
