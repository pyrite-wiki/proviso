# Adding Sources & Authoring Plugins

Every `proviso` source registers a validated [`SourceSpec`](../proviso/core/registry.py) and must pass the 6-point epistemic conformance suite (`proviso plugin check`).

## Option 1: Declarative JSON Plugins (No Python Required)

Three generic drivers cover most government and public-records endpoints:
- **`socrata`**: Tyler Data & Insights / SODA v2 open-data portals (`https://<domain>/resource/<dataset_id>.json`)
- **`arcgis`**: Esri ArcGIS REST `FeatureServer` / `MapServer` layers
- **`rest`**: Generic JSON REST search endpoints (`rows_path`, optional `total_path`). For root-array endpoints (`"rows_path": "$"` or `""`), a bare `[]` is refused as an `AccessBlocker` by default because it has no envelope distinguishing empty results from an error; set `"empty_array_is_absence": true` only when the upstream API explicitly documents `[]` as its zero-results shape.

### Quick Scaffold with Schema Discovery

Use `--discover` on `socrata` or `arcgis` sources to fetch `/api/views/<dataset_id>.json` or `?f=pjson` and auto-select `search_field`, `title_fields`, `out_fields`, and dataset metadata (automatically skipping `OID`, `Geometry`, `GlobalID`, and `Shape_*` noise columns):

```bash
proviso plugin init tx_contracts \
  --driver socrata \
  --domain data.texas.gov \
  --dataset abcd-1234 \
  --discover

proviso plugin init county_parcels \
  --driver arcgis \
  --layer-url https://gis.example.gov/arcgis/rest/services/Parcels/FeatureServer/0 \
  --discover
```

Without `--dir`, manifests write to `$PROVISO_PLUGINS_DIR` (or `~/.proviso/plugins`), automatically appear as top-level subcommands (`proviso tx_contracts "Acme"`), register in MCP (`proviso_sources` / `proviso_search`), and immediately validate all 6 conformance checks.

If you scaffolded into a custom directory with `--dir ./my-plugins`, either:
- Run directly by path: `proviso plugin run ./my-plugins/tx_contracts.json "Acme"`, or
- Point discovery at that folder: `PROVISO_PLUGINS_DIR=./my-plugins proviso tx_contracts "Acme"`.

## Option 2: Shipped Opt-In Source Packs

Optional source packs ship built-in (`us-state-local`, `federal-open-data`, `vendor-docs`; declarative manifests live inside [`proviso/plugins/`](../proviso/plugins/README.md)) and their optional members stay **disabled by default** so baseline CLI/MCP tool lists remain compact:

```bash
proviso plugin list --available
proviso plugin enable us-state-local
proviso plugin disable us-state-local
```

Or enable via environment variable for scripted runs:

```bash
PROVISO_ENABLED_PACKS=us-state-local,federal-open-data proviso sources --brief
```

## Option 3: External Python Entry-Point Plugins

Out-of-tree Python packages should import exclusively from the public [`proviso.plugin_api`](../proviso/plugin_api.py) facade and expose an entry point in `pyproject.toml`:

```toml
[project.entry-points."proviso.sources"]
my_registry = "my_pkg.source:get_specs"
```

Use `run_source(...)` and `spec_bounds(...)` from `proviso.plugin_api` so caching, atomic rate limiting, archive writing, `OpenStore` lifecycle management, and `VerifiedAbsence` guarantees come built-in. Every parser must:
1. Raise `ValueError` on unexpected payload shapes (never return `[]` on error JSON/HTML).
2. Return `RecognizedEmpty("<shape marker>")` when the upstream API confirms 0 matching rows.
3. Explicitly declare `corpus`, non-empty `not_searched`, `exact_match_supported`, and `counts`.

## Conformance Audit (`plugin check`)

Every registered source and plugin is tested offline against six epistemic contracts (plus optional `--live` network canary):

1. `manifest_valid` — required `corpus`, `not_searched`, `counts`, `exact_match_supported`, valid `policy_name`.
2. `transport_failure_safe` — network/HTTP errors never produce `VerifiedAbsence`.
3. `rate_limit_safe` — exhausted `Limiter` returns `RateLimited`.
4. `malformed_payload_safe` — `{}` / error envelopes / challenge HTML never yield `VerifiedAbsence`.
5. `positive_fixture_ok` — positive fixture yields `Hit` with `>= 1` result.
6. `empty_fixture_ok` — recognized empty response yields `VerifiedAbsence` with `probes` and `not_searched`.

```bash
proviso plugin check                  # audit all active sources (30 built-ins + enabled plugins)
proviso plugin check --all-optional   # include all shipped optional source packs (36 sources)
proviso plugin check usaspending --live --report canary-report.json
```

With `--live`, each canary queries a known positive and requires a `Hit` with at least one result; `VerifiedAbsence` fails as `drift-suspected` (unless the source is listed in `EXPECT_ABSENCE`), while transient rate limits or timeouts retry once after 5s and exit 0 with a warning. Hard failures (`drift-suspected`, `blocked`, `exception`) exit 1, and `--report PATH` writes a JSON summary report with a `live_status` per source (`pass`, `fail`, `transient`, `skipped`, `needs-secret`).

The known-positive query comes from, in order: a hard-coded call in `_invoke_live_canary`, the `LIVE_CANARY_PROBES` table in `proviso/core/conformance.py`, or a manifest's `canary_query`. Never rely on the conformance probes for this: they are designed to miss. Bulk canaries get a fresh cache directory (`{live_dir}`) so they download and index the real dataset. A shipped source without an explicit canary fails the test suite. Three other tables account for sources on purpose:

- `LIVE_SKIP` (name -> reason): the canary is not run and is reported as `skipped`, never as a pass.
- `LIVE_NEEDS_SECRET` (name -> env var): `auth-required` without the credential is reported as `needs-secret`; with the credential it is a hard `blocked`.
- `LIVE_TRANSIENT_5XX` (name -> justification): HTTP 5xx is retried after 30s and then scored `transient`, for upstreams with evidence of routine 5xx.
