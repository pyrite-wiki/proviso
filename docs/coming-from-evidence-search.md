# Coming from evidence-search

Proviso is the renamed successor to evidence-search. This page is for people
who already have an evidence-search install and want to switch without losing
anything.

## Your store is found, not abandoned

evidence-search kept its state in `~/.evidence-search` (earlier,
`~/.cascade-search`). The part that cannot be rebuilt is `store.db`, which holds
the **rate-limit ledger** and the **open human gates**, plus the **archive** of
retrieved evidence and its manifest. A tool that quietly started an empty store
would forget how many calls you had already spent (the next parallel run walks
into upstream 429s) and would lose track of pages waiting for you.

So Proviso never starts an empty store while a legacy one exists. If there is
no Proviso store but there is a legacy one, Proviso uses the legacy store **in
place** and prints one notice to stderr naming it:

```
proviso: no ~/.proviso store; using the legacy evidence-search store (/home/you/.evidence-search) in place. Run `proviso store migrate` to copy it to ~/.proviso.
```

Where each path comes from, first match wins (applied to the store and the
archive separately):

1. `PROVISO_DB` / `PROVISO_ARCHIVE`
2. `~/.proviso/store.db` / `~/.proviso/archive`, if it exists
3. `EVIDENCE_DB` / `EVIDENCE_ARCHIVE` (legacy)
4. `CASCADE_DB` / `CASCADE_ARCHIVE` (legacy)
5. `~/.evidence-search/...` (legacy)
6. `~/.cascade-search/...` (legacy)
7. otherwise `~/.proviso/...` is created

`proviso doctor` shows which store is in use and why.

An evidence-search archive manifest is named `MANIFEST-evidence-search.txt`.
Proviso keeps appending to that file in a legacy archive rather than starting a
second manifest beside it, so the provenance chain stays whole and
`proviso archive verify` still accounts for every earlier file.

## Copy it to ~/.proviso

```bash
proviso store migrate --dry-run     # what would be copied; writes nothing
proviso store migrate               # copy, verify, done
proviso store migrate --to PATH     # a destination other than ~/.proviso
```

`store migrate` **copies**; it never moves or edits the legacy store, so you can
fall back to evidence-search at any time. It copies `store.db` (with its WAL
file, if present) and the whole `archive/` tree, then checks every file's
SHA-256 and every table's row count against the original. Files are staged
beside the destination and renamed into place only after the checks pass, so a
failure leaves no half-built store. It refuses, writing nothing, if any
destination path already exists. After it runs, `~/.proviso` exists and Proviso
uses it. With `--to PATH`, point Proviso at the copy with `PROVISO_DB` and
`PROVISO_ARCHIVE`.

Exit codes: `0` copied (or dry run), `2` refused because the target exists,
`3` no legacy store found, `70` verification failed.

Not copied: `limits.conf`, `allowed_hosts.json`, the plugin directory, the
source-pack enable list (evidence-search named it `enabled-beats.json`; Proviso
reads `enabled-packs.json`) and the bulk indexes such as `fec_bulk/`. Copy or
re-create those by hand if you use them.

## The old names still work, with a warning, until 0.3.0

Everything below is **deprecated and will be removed in 0.3.0**. Each use prints
one warning to stderr per process naming the new spelling and that release.
When both the old and the new name are set, the new name wins and the warning
says the old one is ignored.

### Environment variables

Every `EVIDENCE_*` variable that has a `PROVISO_*` counterpart is accepted when
the `PROVISO_*` one is unset:

| Old | New |
| --- | --- |
| `EVIDENCE_SEARCH_LIMITS` | `PROVISO_LIMITS` |
| `EVIDENCE_SEARCH_LIMITS_FILE` | `PROVISO_LIMITS_FILE` |
| `EVIDENCE_ENABLED_BEATS` | `PROVISO_ENABLED_PACKS` |
| `EVIDENCE_ENABLED_BEATS_FILE` | `PROVISO_ENABLED_PACKS_FILE` |
| `EVIDENCE_DB`, `EVIDENCE_ARCHIVE` | `PROVISO_DB`, `PROVISO_ARCHIVE` (also a store location; see above) |
| `EVIDENCE_<NAME>` | `PROVISO_<NAME>` for `ALLOW_PRIVATE_HOSTS`, `ALLOWED_HOSTS`, `BROKERS_DIR`, `BROWSER_CDP`, `BULK_DIR`, `CONTACT_EMAIL`, `FARA_DIR`, `FEC_CACHE`, `FEC_DIR`, `ICIJ_DIR`, `MCP_EXTRACT_ROOTS`, `PLUGINS_DIR`, `SANCTIONS_CACHE`, `SANCTIONS_DIR`, `SEC_UA`, `TASK` |

### "Beat" is now "pack"

- CLI: `--beat` / `--beats` are aliases of `--pack` / `--packs` (`plugin list`,
  `plugin init`, `sources`).
- MCP: the `proviso_sources` arguments `beat` and `list_beats` are aliases of
  `pack` and `list_packs`.

### JSON output has no alias

Output uses `pack` only. `beat` (and `enabled_beats`) in evidence-search's JSON
was renamed with no alias, so a script that reads those keys must be updated.
