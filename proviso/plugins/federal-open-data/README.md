# `federal-open-data` Pack Plugins

Open-data catalogs, CKAN portals, and cross-agency dataset indices.

## Plugins in this Beat

- [`datagov_catalog.json`](datagov_catalog.json) — Data.gov U.S. federal open-data dataset catalog (`driver: rest`).

## Quick Usage

```bash
proviso plugin enable federal-open-data
proviso sources --pack federal-open-data --brief
proviso plugin list --pack federal-open-data
proviso datagov_catalog "detention contracts"
proviso plugin check datagov_catalog --live
```

## Extracting This Beat to Its Own Repository

```bash
git subtree split --prefix=proviso/plugins/federal-open-data -b pack-federal-open-data
```
