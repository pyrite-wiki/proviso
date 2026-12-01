# Proviso Plugin Catalog (Pack-Organized)

Optional and declarative plugins under `proviso/plugins/` are grouped by subject **pack** (`<pack>/<plugin>.json`) with a machine-readable catalog in [`index.json`](index.json). Keeping each pack in its own self-contained subdirectory makes it straightforward to split one pack—or the entire optional plugin tree—into a standalone repository later while keeping full commit history.

## Pack Directories

- `federal-open-data/` — Federal open-data catalogs (`datagov_catalog.json`)
- `us-state-local/` — State & municipal Socrata/ArcGIS portals (`chicago_contracts.json`, `montana_cadastral.json`, `nyc_contracts.json`)

Inspect every registered source and plugin filtered by pack:

```bash
proviso sources --brief --pack us-state-local
proviso plugin list --pack us-state-local
proviso plugin check --live
```

## Authoring New Pack Plugins

### 1. Declarative JSON Manifest (Socrata, ArcGIS, generic REST)

```bash
proviso plugin init my_portal --driver socrata --domain data.example.gov --dataset abcd-1234 --pack us-state-local
```

This writes `~/.proviso/plugins/us-state-local/my_portal.json` (which `load_plugins()` discovers recursively across `~/.proviso/plugins/**/<name>.json`) and validates it with `plugin check`.

### 2. Python Entry-Point Package (`proviso.plugin_api`)

Python source packs in external repositories should depend only on the thin public SDK in [`proviso.plugin_api`](../plugin_api.py) (`SourceSpec`, `run_source`, `fetch`, `post_json`, `Hit`, `VerifiedAbsence`, `Store`, `Limiter`, `bulk_lock`, `PACK_DESCRIPTIONS`) and register under `[project.entry-points."proviso.sources"]`.

## Exporting to Standalone Repositories with Git History

### Export the entire optional plugin catalog (`proviso-plugins`)

Using built-in `git subtree split`:

```bash
git subtree split --prefix=proviso/plugins -b export-plugins
mkdir ../proviso-plugins && git -C ../proviso-plugins init
git -C ../proviso-plugins pull "$(pwd)" export-plugins
```

Or with [`git-filter-repo`](https://github.com/newren/git-filter-repo) (preserves renames cleanly when run on a fresh clone):

```bash
git filter-repo --path proviso/plugins/ --path-rename proviso/plugins/:packs/
```

### Export a single pack folder with history

```bash
git subtree split --prefix=proviso/plugins/us-state-local -b pack-us-state-local
```
