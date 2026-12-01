"""Generic Esri ArcGIS REST FeatureServer / MapServer driver (`proviso arcgis`).

Nearly every county property assessor / cadastral parcel database (such as the
Montana Cadastral ArcGIS server, county recorder parcel layers, and state
environmental / zoning / facility registries) exposes an Esri ArcGIS REST
`FeatureServer/<layerId>` or `MapServer/<layerId>` endpoint supporting
`/query?where=...&outFields=*&returnGeometry=false&f=json`.

Critical epistemic guard: ArcGIS REST servers return HTTP 200 even on failures,
putting `{"error": {"code": 400, "message": "..."}}` inside a 200 response body.
This driver explicitly rejects any `"error"` key and requires a valid
`"features"` list via `json_rows(data, "features")` so an invalid SQL `WHERE`
clause or an expired token never becomes a false `VerifiedAbsence`.
"""
from __future__ import annotations

import hashlib
import json
from urllib.parse import urlencode

from ..core.http import fetch
from ..core.limits import Limiter
from ..core.registry import get_spec, spec_bounds
from ..core.results import AccessBlocker, Blocker, Coverage, Result
from ..core.source import RecognizedEmpty, json_rows, run_source
from ..core.store import Store, open_store

SOURCE = "arcgis"

_GEOM_OR_NOISE_EXACT = frozenset({
    "objectid", "objectid_1", "fid", "globalid", "shape", "geom", "geometry",
    "gdb_geomattr_data", "maplegend",
})
_GEOM_PREFIXES = ("shape_", "shape__", "st_area", "st_length", "st_perimeter")
_PRIORITY_SUBSTRINGS = (
    "parcel", "apn", "pin", "tax", "business", "owner", "name",
    "address", "site", "situs", "city", "county", "use", "desc",
)


def _is_noise_attr(key: str) -> bool:
    kl = key.strip().lower()
    if kl in _GEOM_OR_NOISE_EXACT:
        return True
    return any(kl.startswith(p) for p in _GEOM_PREFIXES)


def _ordered_display_items(
    attrs: dict,
    *,
    search_field: str | None = None,
) -> list[tuple[str, object]]:
    """Order scalar attributes so parcel/entity/address fields lead and GIS geometry noise drops."""
    primary: list[tuple[str, object]] = []
    prioritized: list[tuple[str, object]] = []
    regular: list[tuple[str, object]] = []
    fallback_noise: list[tuple[str, object]] = []
    sf_low = (search_field or "").strip().lower()

    for k, v in attrs.items():
        if v in (None, "") or isinstance(v, (dict, list)):
            continue
        kl = k.strip().lower()
        if sf_low and kl == sf_low:
            primary.append((k, v))
        elif _is_noise_attr(k):
            fallback_noise.append((k, v))
        elif any(sub in kl for sub in _PRIORITY_SUBSTRINGS):
            prioritized.append((k, v))
        else:
            regular.append((k, v))

    meaningful = primary + prioritized + regular
    return meaningful if meaningful else fallback_noise


def _parse_arcgis(body: str, *, layer_url: str, source_name: str,
                  limit: int = 20, search_field: str | None = None,
                  title_fields: list[str] | None = None,
                  count_fn=None,
                  store: Store | None = None) -> list[Result]:
    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        raise ValueError(f"arcgis returned non-JSON: {e}") from e

    if not isinstance(data, dict):
        raise ValueError("arcgis response is not a JSON object")
    if "error" in data and data["error"]:
        err = data["error"]
        msg = err.get("message") if isinstance(err, dict) else str(err)
        code = err.get("code") if isinstance(err, dict) else "?"
        raise ValueError(f"ArcGIS error {code}: {msg}")

    features = json_rows(data, "features", total_key=None)
    if isinstance(features, RecognizedEmpty):
        return features

    # Determine true total: only trust `len(features)` when strictly below `limit`
    # AND the server did not flag `exceededTransferLimit`. Otherwise ask ArcGIS
    # `returnCountOnly=true`; if unavailable, leave `total_matches` as None rather
    # than misreporting `--limit` as the corpus total.
    exceeded = bool(data.get("exceededTransferLimit"))
    if not exceeded and len(features) < max(1, limit):
        total: int | None = len(features)
    elif count_fn is not None:
        total = count_fn()
    else:
        total = None

    oid_field = str(data.get("objectIdFieldName") or "").strip()
    out: list[Result] = []
    for feat in features:
        if not isinstance(feat, dict):
            continue
        attrs = feat.get("attributes") if isinstance(feat.get("attributes"), dict) else feat
        if not isinstance(attrs, dict):
            continue
        ordered = _ordered_display_items(attrs, search_field=search_field)
        title = ""
        if title_fields:
            parts = [str(attrs.get(f) or "").strip() for f in title_fields if attrs.get(f) not in (None, "")]
            title = " — ".join(parts)[:180]
        if not title:
            parts = [f"{k}={v}" for k, v in ordered[:4]]
            title = " | ".join(parts)[:180] or "ArcGIS feature"
        snippet_parts = [f"{k}: {v}" for k, v in ordered[:7]]

        raw_oid = (
            (attrs.get(oid_field) if oid_field else None)
            or attrs.get("OBJECTID")
            or attrs.get("objectid")
            or attrs.get("FID")
        )
        oid = str(
            raw_oid
            or attrs.get("PARCELID")
            or attrs.get("PARCEL_ID")
            or attrs.get("TaxParcelNumber")
            or ""
        ).strip()
        if not oid:
            oid = hashlib.sha256(json.dumps(attrs, sort_keys=True, default=str).encode()).hexdigest()[:12]
        rid = f"{source_name}:{oid}"
        if store is not None:
            store.try_put_record(rid, source_name, layer_url, attrs)

        if raw_oid is not None and str(raw_oid).strip().isdigit():
            feat_url = (
                f"{layer_url}/query?"
                + urlencode({
                    "objectIds": str(raw_oid).strip(),
                    "outFields": "*",
                    "returnGeometry": "false",
                    "f": "json",
                })
            )
        else:
            feat_url = layer_url

        compact_attrs = (
            attrs
            if len(attrs) <= 12
            else {k: v for k, v in ordered[:10]}
        )
        meta_dict: dict[str, object] = {
            "record_id": rid,
            "layer_url": layer_url,
            "field_names": list(attrs.keys()),
            "attributes": compact_attrs,
        }
        if len(attrs) > 12:
            meta_dict["attributes_truncated"] = True
        if total is not None:
            meta_dict["total_matches"] = total

        out.append(Result(
            url=feat_url,
            title=title,
            snippet=" | ".join(snippet_parts)[:360],
            source=source_name,
            engines=[source_name],
            meta=meta_dict,
        ))
    if not out:
        raise ValueError("ArcGIS features list contained no valid feature dicts")
    return out


def query(layer_url: str, text_query: str = "", *,
          field: str | None = None, where: str | None = None,
          out_fields: str = "*", limit: int = 20,
          source_name: str = SOURCE, corpus: str | None = None,
          not_searched: list[str] | None = None, caveats: list[str] | None = None,
          title_fields: list[str] | None = None,
          store: Store | None = None, limiter: Limiter | None = None,
          use_cache: bool = True):
    """Query an Esri ArcGIS REST FeatureServer/MapServer layer."""
    with open_store(store) as active_store:
        limiter = limiter or Limiter(active_store)

        clean_layer = (layer_url or "").strip().rstrip("/")
        if clean_layer.endswith("/query"):
            clean_layer = clean_layer[:-6]
        if not clean_layer.startswith(("http://", "https://")):
            return AccessBlocker(
                query=text_query or where or "",
                coverage=Coverage(queried=[source_name], errored={source_name: "bad-layer-url"}),
                mechanism=Blocker.WRONG_ID_TYPE,
                url=clean_layer or "https://arcgis.com/",
                detail="arcgis requires `--layer-url https://<host>/.../FeatureServer/<layerId>`.",
            )

        where_clean = (where or "").strip()
        q_clean = (text_query or "").strip()
        field_clean = (field or "").strip()
        if not where_clean:
            if q_clean and field_clean:
                escaped = q_clean.replace("'", "''").upper()
                where_clean = f"UPPER({field_clean}) LIKE '%{escaped}%'"
            elif not field_clean and q_clean and ("=" in q_clean or " LIKE " in q_clean.upper()):
                where_clean = q_clean
            else:
                return AccessBlocker(
                    query=q_clean,
                    coverage=Coverage(queried=[source_name], errored={source_name: "missing-where"}),
                    mechanism=Blocker.WRONG_ID_TYPE,
                    url=clean_layer,
                    detail="arcgis requires either `--where \"<SQL>\"` or `--field <column> <query>`.",
                )

        eff_out_fields = (out_fields or "*").strip()
        cap = max(1, min(limit, 1000))
        params = {
            "where": where_clean,
            "outFields": eff_out_fields,
            "returnGeometry": "false",
            "resultRecordCount": str(cap),
            "f": "json",
        }
        url = f"{clean_layer}/query?{urlencode(params)}"
        spec_key = source_name if get_spec(source_name) is not None else SOURCE
        _, default_ns, default_cav = spec_bounds(spec_key)
        eff_corpus = corpus or f"ArcGIS REST layer {clean_layer}."
        eff_not_searched = list(not_searched) if not_searched is not None else default_ns
        eff_caveats = list(caveats) if caveats is not None else default_cav

        def _fetch_count() -> int | None:
            allowed, _, _ = limiter.reserve(source_name)
            if not allowed:
                return None
            cnt_url = f"{clean_layer}/query?{urlencode({'where': where_clean, 'returnCountOnly': 'true', 'f': 'json'})}"
            c_body, c_err = fetch(cnt_url, source=source_name, query=where_clean, headers={"Accept": "application/json"})
            limiter.note_outcome(source_name, c_err)
            if c_err or not c_body:
                return None
            try:
                c_data = json.loads(c_body)
            except json.JSONDecodeError:
                return None
            if not isinstance(c_data, dict) or ("error" in c_data and c_data["error"]):
                return None
            cnt = c_data.get("count")
            if isinstance(cnt, int) and not isinstance(cnt, bool) and cnt >= 0:
                return cnt
            return None

        return run_source(
            where_clean,
            source=source_name,
            url=url,
            parse=lambda body: _parse_arcgis(
                body, layer_url=clean_layer, source_name=source_name,
                limit=cap, search_field=field_clean or None,
                title_fields=title_fields, count_fn=_fetch_count,
                store=active_store,
            ),
            searched=f"ArcGIS {clean_layer} WHERE {where_clean}",
            store=active_store,
            limiter=limiter,
            use_cache=use_cache,
            headers={"Accept": "application/json"},
            cache_params={
                "layer": clean_layer,
                "where": where_clean,
                "out_fields": eff_out_fields,
                "title_fields": ",".join(title_fields) if title_fields else "",
                "limit": cap,
            },
            exact_match_supported=True,
            corpus=eff_corpus,
            not_searched=eff_not_searched,
            caveats=eff_caveats,
        )


def run_manifest(manifest: dict, text_query: str = "", *, where: str | None = None,
                 out_fields: str | None = None, field: str | None = None,
                 limit: int = 20, store: Store | None = None,
                 limiter: Limiter | None = None, use_cache: bool = True,
                 **_extra: object):
    """Execute a declarative ArcGIS JSON manifest plugin."""
    return query(
        layer_url=str(manifest["layer_url"]),
        text_query=text_query,
        field=field or manifest.get("search_field"),
        where=where,
        out_fields=str(out_fields or manifest.get("out_fields") or "*"),
        limit=limit,
        source_name=str(manifest.get("name") or SOURCE),
        corpus=manifest.get("corpus"),
        not_searched=manifest.get("not_searched"),
        caveats=manifest.get("caveats"),
        title_fields=manifest.get("title_fields"),
        store=store,
        limiter=limiter,
        use_cache=use_cache,
    )
