# `us-state-local` Pack Plugins

State, county, and municipal procurement portals, property cadastral parcels, and regional registries.

## Plugins in this Beat

- [`chicago_contracts.json`](chicago_contracts.json) — City of Chicago Department of Procurement Services contracts (`driver: socrata`).
- [`montana_cadastral.json`](montana_cadastral.json) — Montana Statewide Cadastral Parcel Registry (`driver: arcgis`).
- [`nyc_contracts.json`](nyc_contracts.json) — New York City Open Data procurement & contracts portal (`driver: socrata`).

## Quick Usage

```bash
proviso plugin enable us-state-local
proviso sources --pack us-state-local --brief
proviso plugin list --pack us-state-local
proviso montana_cadastral "BIGHORN RANCH"
proviso plugin init texas_contracts --driver socrata --domain data.texas.gov --dataset abcd-1234 --pack us-state-local
```

## Extracting This Beat to Its Own Repository

```bash
git subtree split --prefix=proviso/plugins/us-state-local -b pack-us-state-local
```
