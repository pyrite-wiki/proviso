---
name: proviso-usage
description: Operate proviso — the federated primary-record research client with typed outcomes (Hit / VerifiedAbsence / AccessBlocker / RateLimited / AwaitingHuman / Held) over 30 built-in and 6 optional source-pack public, legal, regulatory, corporate, software-supply-chain, scholarly, and open-data sources. Use when research needs a court docket, federal contract/grant/solicitation/exclusion, SEC/FEC/LDA/FARA/990/GLEIF filing, sanctions check, package existence or OSV vulnerability check, verbatim page extraction via `extract` (instead of LLM paraphrase), or a defensible bounded negative (`VerifiedAbsence`).
---

# proviso-usage

Use `proviso` (CLI or MCP server `proviso-mcp`) for verifiable public-records search, verbatim document extraction, and defensible negative findings.

```bash
CS=proviso          # if installed on PATH
```

## Typed Outcomes & Exit Codes

An empty JSON array `[]` cannot distinguish "nothing exists" from "blocked, rate-limited, or unconfigured." Every `proviso` call returns one typed `Outcome`:

| Outcome | Exit | Meaning & What You May Claim |
|---|---|---|
| `Hit` | `10` | Matching records found; check `total_matches` vs `--limit`, `meta.entity_caveat`, and `asked`. |
| `VerifiedAbsence` | `11` | **Defensible negative (as scoped):** every required upstream engine answered cleanly with 0 matches. Cite `asked`, `not_searched`, and `caveats`. |
| `AccessBlocker` | `12` | **Blocked, not absent:** HTTP 403/404, Cloudflare, Turnstile, JS-only SPA, or wrong identifier format. Record the `mechanism` and claim nothing about existence. |
| `AccessBlocker` (`usage-error`) | `2` | **Caller mistake, nothing searched:** unknown source, option, or invalid choice (`mechanism: usage-error`). Never an absence or a block. |
| `AccessBlocker` (`not-configured`) | `2` | **Setup needed, nothing searched:** SEC contact email or CourtListener token missing. Tell the human to run `proviso setup` (or the `detail`'s one command); never an absence. |
| `RateLimited` | `13` | **Tooling-limited, not content-exhausted:** budget exhausted, shared HTTP 429 block, or incomplete coverage. Retry later; never report as absence. |
| `AwaitingHuman` | `14` | Human challenge queued (`$CS gate ui`) with a `resume_token`. |
| `Held` | `15` | **Safety quarantine:** hidden-text / adversarial capture held behind `SAFETY_REVIEW`; raw payload redacted. Human approves/rejects in `$CS gate ui` or `$CS gate review <token>` before releasing stripped text (`$CS extract <target> --resume-token <token>`). |

Exit codes **below `10`** (`1` uncaught exception, `2` usage error, `3` no local data, `70` internal failure) indicate a tool error, never an empirical negative.

### Critical Epistemic Checks

1. **Read `ASKED` (or `asked` in JSON):** Exact-phrase semantics depend on quoting (`"..."`) on `courtlistener` and `sec`, and are unsupported (`FUZZY`) on sources like `web`, `fedreg`, `nonprofit`, `crossref`, `gdelt`. A `VerifiedAbsence` on `"Mercer"` does not exclude `"Merser"`.
2. **Know which sources produce real counts:**
   - **Real countable totals (`counts: true`):** `usaspending`, `fedreg`, `lda`, `fec`, `samgov`, `exclusions`, `gleif`, `nonprofit`, `epa`, `openfda`, `cfpb`, `brokers`, `packages`, `osv`, `socrata`, `arcgis`; plus `courtlistener` and `sec` **only when quoted**.
   - **Uncountable / fuzzy (`counts: false`):** `icij`, `crossref`, `web`, `news`, `gdelt`, `wayback` (truncated CDX cap), plus optional `docs`. Cite `total_matches` only when the source reports it cleanly; when trimmed by `--limit` without a corpus total, the CLI prints `N of M fetched (trimmed by --limit; corpus total not reported)`.
3. **Read coverage & entity caveats:** Inspect `coverage` (`queried` / `responsive` / `errored`) and `entity_caveat` warnings (`usaspending`, `fec`, `nonprofit`, `sec`, `sanctions` / `exclusions` `possible_match` vs `exact_match`).

## Core CLI & MCP Workflows

### 1. Preflight, Discovery & Optional Source Packs

- **Health & config check:** `$CS doctor` (keys, extraction binaries `pdftotext`/`tesseract`, SQLite DB size, contact email config, plugin errors).
- **SEC & polite-pool identity:** `$CS config set contact-email <email>` (persists `0600` `~/.proviso/config.json` without creating `store.db`), or set `PROVISO_CONTACT_EMAIL` / `PROVISO_SEC_UA`. Required for SEC EDGAR (there is no default; unconfigured SEC calls return `AccessBlocker(not-configured)`, exit `2`, without sending a request); optional for Crossref and OpenAlex (anonymous pool otherwise).
- **Local bulk indexes (`fara`, `sanctions`, `icij`, `brokers`, `fec`, `exclusions`):** `$CS bulk status` (read-only) and `$CS bulk warm` (pre-warms the investigate suite `fara`, `sanctions`, `icij` by default, or pass `--all` for all 6 including `brokers`, `fec`, `exclusions`; `investigate` skips cold bulk indexes safely as `ColdBulkSkipped` unless warmed or passed `--include-cold-bulk`). Each index has a max age (sanctions 24h, `fara`/`fec`/`exclusions` 7d, `brokers` 30d, `icij` 90d; override with `PROVISO_<SRC>_MAX_AGE_S`) and refreshes itself past it. If that refresh fails, or is refused because the new file has >20% fewer rows than the old one (pass `--refresh` to accept a smaller list), the outcome is `RateLimited`/`AccessBlocker` ("stale index, last indexed ..."), never `VerifiedAbsence`; hits from the old snapshot still return with `meta.stale_index_caveat`.
- **Maintenance:** `$CS store prune --calls-older-than 7d --vacuum` to reclaim old ledger timestamps and cache space.
- **Inspect sources & options before querying:**
  - `$CS sources --brief` (compact table of active sources)
  - `$CS sources --packs` (source pack slugs)
  - `$CS sources <name>` (options, `counts`, `exact_match_supported`, `not_searched`, limits)
- **Optional source-pack members (`us-state-local`, `federal-open-data`, `vendor-docs`):** Packs group related sources (e.g., `socrata`, `arcgis`, and `brokers` are default-enabled members of `us-state-local`), while 6 opt-in members stay disabled by default to keep the CLI/MCP tool list focused:
  ```bash
  $CS plugin list --available              # inspect optional source packs (enabled/disabled)
  $CS plugin enable us-state-local        # enable oscn, montana_cadastral, nyc_contracts, chicago_contracts
  $CS plugin enable vendor-docs           # enable llms.txt vendor docs index (docs)
  $CS plugin disable us-state-local       # disable when no longer needed
  ```

### 2. High-Signal Search Patterns

```bash
$CS web "detention contract"                                  # keyless Mwmbl default (or Brave/Serper/Tavily/SearXNG)
$CS web "detention audit" --provider brave --freshness pw
$CS investigate "CoreCivic" --domain corecivic.com            # multi-source sweep + CIK/EIN/UEI/domain pivots
$CS investigate "CoreCivic" --include-cold-bulk               # include cold bulk indexes in this sweep
$CS usaspending "Booz Allen Hamilton" --count                 # real federal contract total
$CS usaspending "GEO Group" --agency ICE --sum                # obligated dollar sum across pages
$CS samgov "detention" --active-only                          # pre-award solicitations, RFIs, J&As
$CS exclusions "Acme Corp"                                    # SAM.gov Federal Debarment & Suspension registry
$CS gleif "CoreCivic" --exact                                 # GLEIF Global LEI & parent hierarchy
$CS packages "httpx" --registry pypi                         # Verify package existence & slopsquat age (<30d) on PyPI/npm/crates.io
$CS osv "jinja2@2.4.1" --ecosystem PyPI                       # Check OSV.dev vulnerabilities + FIRST EPSS risk (or `--lockfile uv.lock`)
$CS courtlistener '"CoreCivic"' --type r                      # quoted phrase for real docket count
$CS courtlistener "Purdue Pharma" --exact                     # auto-quote multi-word phrase on CourtListener
$CS courtlistener --docket dcd:1:26-cv-01352                  # full docket entries + Last Updated bound
$CS sec '"CoreCivic"' --forms 10-K,10-Q,8-K                   # SEC EDGAR full-text (exact phrase requires quotes)
$CS sec "CoreCivic" --exact                                   # auto-quote exact-phrase EFTS search
$CS sec --company CXW --forms 8-K                             # submissions by CIK, ticker, or name
$CS fedreg "immigration detention" --type rule                # Federal Register rules/notices (real count)
$CS lda --client "Purdue Pharma" --year 2008                  # Senate LD-1/LD-2 filings (1999-present)
$CS fec --committee "Purdue" --cycles 2006,2008               # bulk SQLite FEC committees & PAC transfers
$CS nonprofit --ein 52-2166327 --year 2024                    # ProPublica IRS Form 990 filings
$CS sanctions "Intellexa" --exact                             # OFAC SDN + EU + UK FCDO + UN bulk index
$CS fara --country "El Salvador"                              # DOJ FARA foreign principals & registrants
$CS socrata "Vendor" --domain data.cityofnewyork.us --dataset abcd-1234
$CS arcgis "Holdings LLC" --layer-url https://.../FeatureServer/0 --field OwnerName
$CS record <record_id> --fields title,award_amount            # inspect cached full upstream record JSON
$CS --json web "query" | jq '.results[].url'
```

See [references/sources.md](references/sources.md) for per-source syntax, traps, and caveats across all 30 built-in sources and 6 optional source-pack sources.

### 3. Rate Limits & Global Flags

- `--json`, `--exit-zero`, `--out <path>`, `--no-wait`, `--wait`, and `--wait-max SECONDS` work before or after the subcommand.
- **Agent-shell exit codes (`--exit-zero` / `PROVISO_EXIT_ZERO=1`):** Harnesses whose `bash` tool flags any non-zero exit as an error (such as Pi) or `set -o pipefail` pipelines can pass `--exit-zero` (or set `PROVISO_EXIT_ZERO=1`) so valid typed outcomes (`10`–`15`) exit `0`—since `"outcome"` / `== Outcome ==` is already explicit in output—while real tool/usage errors (`<10`: `1`, `2`, `3`, `70`) remain non-zero.
- **Compact stdout + untouched JSON artifact (`--out <path>`):** Pass `--out /tmp/result.json` to write the full JSON outcome envelope atomically to disk while keeping compact human summary on stdout (preventing 50 KB / 2,000-line bash tail-truncation and enabling one-line KB handoffs such as `proviso sec '"NoSuchCo"' --exit-zero --out /tmp/sec.json`).
- Per-source politeness spacing (0.5–2s min-interval) is absorbed automatically by the CLI (pass `--no-wait` to return `RateLimited` immediately instead); use `--wait-max N` for multi-agent contention on a shared budget (`~/.proviso/store.db`).
- Over MCP (`proviso_search`, `proviso_investigate`, `proviso_extract`), politeness spacing (`wait_max_s=5.0`) is enabled automatically. On `RateLimited`, inspect `$CS limits` rather than polling in a tight loop.

### 4. MCP Tools Quick Map

When connected via `proviso mcp` / `proviso-mcp`:
- `proviso_sources`: Defaults to `brief=True` when listing all sources (includes `bulk_ready` on `driver == "bulk"`); pass `source="<name>"` for full `options` schema and `not_searched` scope.
- `proviso_search`: Pass `source`, `query` (or `options={...}` for filter-only queries like `sec --cik` or `usaspending --idv`; `options={"exact": true}` on `sec`/`courtlistener`). Unknown `options` fail closed as `AccessBlocker(usage-error)`.
- `proviso_investigate`: Defaults to `compact=True` (pivots + top 3 hits per source; skips cold bulk sources unless `include_cold_bulk=True` or warmed via `proviso bulk warm`; pass `compact=False` for full objects).
- `proviso_extract`: Strips chrome and iXBRL hidden metadata, extracts tables cleanly, reads PDFs verbatim, and reports `truncated` / `total_chars` / `returned_chars` (`max_chars=12000` default; `0` for unlimited). Every Outcome returns with `isError=false`.
- `proviso_gate_list` / `proviso_gate_get`: Inspect pending, completed (`state="done"` with cached `Outcome`), or cancelled gates by `resume_token`.
- `proviso_pack_manage` / `proviso_feedback`: Toggle opt-in packs or append private `0600` usability friction notes without creating `store.db`.
- **Resources (`resources/list`, `resources/read`):** Read `proviso://skill/proviso-usage` (`SKILL.md`) and `proviso://references/sources` (`references/sources.md`) on demand.

## `extract` — Verbatim Quotes, Tables & PDFs

Use `extract` whenever you need exact wording, dollar figures, IDs, or table rows (never rely on an LLM summary to quote):

```bash
$CS extract <url-or-file> --grep "DEFENDANT" --grep "DISMISS|JUDGMENT"
$CS extract <url-or-file> --ids                # PIIDs, dockets, UEI, CAGE, EIN, dollar figures
$CS extract <url-or-file> --tables --text
$CS extract <url-or-file> --text --max-chars 12000
$CS extract <url-or-file> --text --no-truncate  # disable terminal cap
```

- **PDFs:** Reads embedded text layer verbatim when present (`PDF text layer`). If scanned without embedded text, falls back to OCR unless `--no-ocr` is set and marks output `source: OCR (...) -- NOT verbatim`. Verify OCR'd identifiers before citing.
- **Typed outcomes & exit codes:** `extract` follows the same exit-code contract as search — a successful extraction exits `10` (`"outcome": "Hit"` first in JSON/MCP), a `--grep` that matches nothing in a read document exits `11` (`"outcome": "VerifiedAbsence"`, scoped to that document's `sha256`), and blocked/rate-limited/gated/quarantined extractions keep `12`/`13`/`14`/`15`. `investigate` likewise emits a top-level summary `outcome` first (`10`–`13`). `investigate --json` prints the same compact digest as MCP (top results, `asked`, caveats, `trimmed` per source); add `--full` for the per-source tree, whose rows are capped at `--limit`.
- **Rate limits:** Remote `extract` and `browser` requests consume a slot in the target host/source bucket.

## Walls, 404s, Public-Records Browser Tier & Scope Limits

- **Allow-listed browser tier (`$CS hosts`):** Only state/county public-records portals and configured allow-listed hosts can use `browser` or `extract --browser`. If blocked on a non-allow-listed commercial/publisher domain (or behind Cloudflare/paywall), record the `AccessBlocker` and stop on that source — never bypass walls.
- **Human gates:** When an allow-listed host triggers a human challenge, `AwaitingHuman` returns a `resume_token`. Clear gates manually in `$CS gate ui`, list via `$CS gate list --state all`, inspect via `$CS gate get <token>`, resume from saved HTML with `$CS gate resume <token> --file <saved.html>` (parses + warms cache automatically), or dismiss stale gates via `$CS gate cancel <token>`. In interactive TUI coding agents (like Pi), **do not** run blocking `$CS gate ui` inside `bash`; print the `resume_token` and exact `proviso gate ui` / `proviso gate review <token>` command for the human to run in a separate terminal pane, then resume via `--resume-token <token>`.
- **HTTP 404:** Usually `AccessBlocker` (`wrong path` vs upstream outage) unless a source explicitly declares 404 as absence (`fedreg`, `samgov` detail, `nonprofit` EIN, `openfda`). Never report a generic 404 as non-existence.
- **Out of scope:** Publication-coverage volume counts ("how many articles has Site X ever published about Y") are outside this tool's epistemic contract — never extrapolate site search totals into a census.

## Log friction

When something confuses you, a flag does not mean what its name suggests, an
outcome is true but not useful, or you work around the tool, log it, even if you
solved it. Append to the private, gitignored `FEEDBACK.local.md` in the working
directory (or the path in `PROVISO_FEEDBACK`):

```bash
$CS feedback "what you tried; what happened; what you expected" --severity medium
```

Say what you tried, what happened, what you expected, and the severity (`low`,
`medium`, `high`). Never put raw notes in a public place. Public reports go to
GitHub issues, redacted, using the `friction` template; the protocol is in
`docs/feedback.md` of the proviso repository.
