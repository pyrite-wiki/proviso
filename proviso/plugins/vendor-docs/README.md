# `vendor-docs` Source Pack (Optional)

Documentation index lookups via vendor `llms.txt` files (`docs` source, currently supporting `claude-code` and `claude-api`). This source pack is opt-in so default `proviso` builds stay focused on civic, corporate, legal, and public-records investigations.

## Included sources

- `docs` (`vendor-docs`): Searches published `llms.txt` documentation indexes by site key (`--site claude-code` or `--site claude-api`), with optional `--fetch-top N` page-body retrieval.

## Enable this source pack

Persistently for CLI and MCP:

```bash
proviso plugin enable vendor-docs
```

Or per process via environment variable:

```bash
export PROVISO_ENABLED_PACKS=vendor-docs
```
