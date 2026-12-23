# Proviso *(v0.3.0, beta)*

**Verifiable primary-record search, verbatim document extraction, and typed epistemic outcomes for researchers and AI agents.**

Bare search APIs return `[]` whether **nothing exists**, **your request was blocked (403/WAF)**, or **you hit a rate limit**. Writing up an empty array from a broken query produces a false negative. `proviso` replaces ambiguous empty lists with six typed outcomes (`Hit`, `VerifiedAbsence`, `AccessBlocker`, `RateLimited`, `AwaitingHuman`, `Held`) enforced structurally in Python, CLI exit codes (`10`–`15`), and MCP JSON responses — so every positive finding carries its source hash and every negative states the exact proviso (`ASKED`, `not_searched`, and `caveats`) under which it holds.

### Two 15-Second Workflows

1. **Coding-Agent Supply-Chain & Docs Grounding** — verify package existence against slopsquatting (`packages`), check pinned lockfiles + EPSS risk (`osv`), and cite upstream docs verbatim with SHA-256 provenance (`extract --cite`):

```bash
proviso packages httpx --registry pypi
proviso osv --lockfile requirements.txt
proviso extract https://packaging.python.org/en/latest/specifications/simple-repository-api/ --grep "PEP 503" --cite
```

2. **OSINT, Due Diligence & Public-Records Capture** — run a keyless-ready cross-source sweep (`investigate --ready`), inspect federal awards (`usaspending`), and export a self-contained HTML/Markdown brief (`--format html|md`):

```bash
proviso investigate "CoreCivic" --ready --format html
proviso usaspending "CoreCivic" --count
```

```text
$ proviso usaspending "CoreCivic" --count
== Hit ==
query:    CoreCivic
scope:    recipient=True, types=A,B,C,D
coverage: 1/1 responsive | 1 distinct index(es)
count:    265 matching awards (by award type: contracts: 265)

  1. 265 federal awards matching 'CoreCivic' *UNIQUE*
     https://www.usaspending.gov/search?keywords=CoreCivic
     contracts: 265

$ proviso fedreg "NoSuchAgencyDirective999"
== VerifiedAbsence ==
query:    NoSuchAgencyDirective999
coverage: 1/1 responsive | 1 distinct index(es)
ASKED:
  'NoSuchAgencyDirective999'   via fedreg   (FUZZY -- endpoint does not honour exact-phrase matching)
  ^ this is an absence OF THESE STRINGS. A variant spelling,
    married name, or transliteration is a DIFFERENT question.

searched: Federal Register API v1 for 'NoSuchAgencyDirective999'
  probe:  fedreg: 'NoSuchAgencyDirective999' -> 0 results [FUZZY: endpoint does not honour exact-phrase matching]
          corpus: Federal Register API v1
NOT searched: agency actions never published in the Federal Register, regulations.gov comment dockets
  !! HTTP 404 or empty array indicates 0 Federal Register publications matching the query.

BOUNDED NEGATIVE -- citable AS SCOPED, not as an absolute:
  Not found in 1 searched corpus/corpora; NOT searched: agency actions never published in the Federal Register, regulations.gov comment dockets. Caveats: HTTP 404 or empty array indicates 0 Federal Register publications matching the query.
```

## Who Uses Proviso

- **Due Diligence & Compliance:** Screen counterparties, corporate LEI hierarchies, debarments, PACs, lobbying ties, and sanctions lists across `sec`, `gleif`, `exclusions` (SAM.gov Exclusions), `sanctions` (OFAC + EU + UK + UN), `icij`, `lda`, `fara`, `fec`, and the California data-broker registry (`brokers`).
- **Legal & Policy Research:** Search federal/state dockets, regulations, awards, and IRS 990 nonprofits across `courtlistener`, `fedreg`, `usaspending`, `samgov`, `nonprofit`, and opt-in `oscn` (`us-state-local`).
- **Academic & Regulatory Research:** Cross-check retracted literature, grants, environmental citations, and safety recalls via `openalex`, `crossref`, `epa`, `openfda`, and `cfpb`.
- **Security, OSINT & Investigations:** Inspect known exploited vulnerabilities (`kev`), open-source advisories/lockfiles + EPSS (`osv`), public package registries (`packages` on PyPI/npm/crates.io), Certificate Transparency logs (`crtsh`), archived URLs (`wayback`), Socrata/ArcGIS portals, and verbatim PDF/HTML extractions (`extract`).

---

## Quickstart

New here? See the [first five minutes](docs/first-five-minutes.md) walkthrough.

Proviso (`proviso-research` in `pyproject.toml` / `server.json`, staged for PyPI release) installs from GitHub with `uv` (recommended) or `pipx` (Python `>=3.10`; zero API keys required for keyless sources). It installs the commands `proviso`, `proviso-research`, and `proviso-mcp`, and works as a CLI and MCP server for Claude Code, Codex, Cursor, Antigravity, and Pi:

```bash
uv tool install git+https://github.com/pyrite-wiki/proviso@v0.3.0     # or: pipx install git+https://github.com/pyrite-wiki/proviso@v0.3.0
# latest main (unreleased):
uv tool install git+https://github.com/pyrite-wiki/proviso
```

Configure your coding agent in one command (`proviso init`), run the guided setup if you want optional SEC/CourtListener/bulk watchlists, or run a keyless-ready sweep immediately:

```bash
proviso init --client claude    # also: cursor, codex, antigravity, pi
proviso setup                   # optional: contact email, CourtListener token, watchlists, web key
proviso doctor
proviso web "detention contract"
proviso usaspending "GEO Group" --agency ICE --count
proviso investigate "CoreCivic" --ready --format md
# CourtListener requires a free account token (COURTLISTENER_TOKEN or ~/.config/courtlistener/token):
proviso courtlistener '"CoreCivic"' --type r
# SEC EDGAR requires a real contact email (no placeholder default):
proviso config set contact-email <your-email>
proviso sec '"CoreCivic"' --forms 10-K,10-Q,8-K
proviso investigate "CoreCivic" --domain corecivic.com
proviso extract https://www.oig.dhs.gov/sites/default/files/assets/2018-10/OIG-18-86-Sep18.pdf --grep "noose|detention standards" --ids --cite
```

State is stored locally in `~/.proviso/store.db` (`$PROVISO_DB`) and retrieved files in `~/.proviso/archive` (`$PROVISO_ARCHIVE`). Zero telemetry is ever sent.

---

## Agent Integration (MCP + Skills)

### 1. MCP Server (`proviso-mcp`)

Run `proviso init --client claude|cursor|codex|antigravity|pi` for one-command setup, run straight from GitHub via `uvx`, or point to `proviso-mcp` installed with `uv tool install` (`protocolVersion` `2025-03-26`, exposing 15 tools: `proviso_sources`, `proviso_search`, `proviso_investigate`, `proviso_extract`, `proviso_record`, `proviso_limits`, `proviso_bulk`, `proviso_hosts`, `proviso_gate_list`, `proviso_gate_get`, `proviso_gate_cancel`, `proviso_archive_verify`, `proviso_doctor`, `proviso_feedback`, `proviso_pack_manage` — 11 read-only, while `proviso_gate_cancel` (`destructiveHint: true`), `proviso_bulk` (`action="warm"`), `proviso_pack_manage`, and `proviso_feedback` change local state):

```json
{
  "mcpServers": {
    "proviso": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/pyrite-wiki/proviso@v0.3.0", "proviso-mcp"],
      "env": {
        "PROVISO_CONTACT_EMAIL": "<your-email>"
      }
    }
  }
}
```

If you installed with `uv tool install`, `"command": "proviso-mcp"` with `"args": []` runs identically. Claude Code: `claude mcp add proviso -- uvx --from git+https://github.com/pyrite-wiki/proviso@v0.3.0 proviso-mcp`.

### 2. Install the Agent Skill (`SKILL.md` + `references/`)

Install the bundled `proviso-usage` skill (teaching agents how to read `ASKED`, `counts`, `total_matches`, and `extract` provenance) directly into your client:

```bash
proviso skill install --target claude
proviso skill install --target codex
proviso skill install --target cursor
proviso skill install --target antigravity
proviso skill install --target pi
```

For Pi (`pi.dev`), you can also install the skill and zero-dependency extension (`extensions/proviso.ts`, providing `/proviso-audit`, `/proviso-cite`, and `/proviso-gates`) directly as a Pi package via `pi install git:github.com/pyrite-wiki/proviso`.

> **0.3.0 note:** This release is CLI-first for the new coder-verification surface (`proviso recheck` and `extract --lines`). MCP parity for those two features is queued for **0.3.1**.

---

## Outcomes & Exit Codes

Shell callers branch directly on exit code without parsing output:

| Outcome | Exit | Meaning |
| --- | --- | --- |
| `Hit` | `10` | Matches found (`total_matches` reported when source is countable) |
| `VerifiedAbsence` | `11` | Clean sweep (`coverage.is_clean == True`), citable **as scoped by `ASKED` / `NOT SEARCHED`** |
| `AccessBlocker` | `12` | Blocked (403, Cloudflare, Turnstile, JS-only SPA, wrong ID format) — **never an absence** |
| `UsageError` | `2` | CLI argument, flag, or subcommand error (`mechanism: usage-error`); nothing was searched |
| `AccessBlocker` (`usage-error`) | `2` | Source/MCP caller mistake (unknown source option or invalid filter value; `mechanism: usage-error`); nothing was searched |
| `AccessBlocker` (`not-configured`) | `2` | Setup needed (SEC contact email, CourtListener token); nothing was searched. Run `proviso setup` |
| `RateLimited` | `13` | Shared budget, spacing, 429 block, or dirty coverage — retry later |
| `AwaitingHuman` | `14` | Public-records gate queued with `resume_token` (`proviso gate ui`) |
| `Held` | `15` | Retrieved & hashed, quarantined by safety check (`proviso gate ui` / `proviso gate review`) |
| Tool error | `< 10` | `1` exception, `2` usage error, `3` no local record, `70` internal error |

`extract` and `investigate` follow the same exit codes (`extract` exits `10` with `"outcome": "Hit"` on success or `11` with `"outcome": "VerifiedAbsence"` when `--grep` finds no match in a read document; `investigate` exits with its top-level summary outcome).

For agent `bash` harnesses (like Pi) or `set -o pipefail` pipelines where non-zero outcome exits (`10`–`15`) would be misread as command failures, pass `--exit-zero` (or set `PROVISO_EXIT_ZERO=1`) to exit `0` on valid typed outcomes while keeping tool/usage errors (`< 10`) non-zero. Pass `--out <path>` to write the untouched JSON envelope to a file while keeping a compact human summary on stdout.

---

## CLI Cheat Sheet & Sources

**30 built-in sources** ship enabled by default, spanning procurement, federal courts, corporate filings, campaign finance, lobbying, sanctions, regulators, software supply chain, scholarly metadata, and open data:

| Domain | Built-in Sources |
| --- | --- |
| **Contracts & Ethics** | `usaspending`, `samgov`, `exclusions`, `propublica` |
| **Courts & Rulemaking** | `courtlistener`, `fedreg` |
| **Corporate, Lobbying & Finance** | `sec`, `gleif`, `lda`, `fec`, `fara`, `nonprofit`, `sanctions`, `icij` |
| **Regulators, Cyber & Consumer** | `epa`, `openfda`, `cfpb`, `kev`, `osv`, `packages`, `crtsh`, `brokers` |
| **Web, News & Scholarly** | `web` (keyless Mwmbl + Brave/Serper/Tavily/SearXNG), `news`, `gdelt`, `crossref`, `openalex`, `wayback` |
| **Open Data Drivers** | `socrata`, `arcgis` |

```bash
proviso sources --brief
proviso sources usaspending
PROVISO_ENABLED_PACKS=us-state-local proviso oscn --county caddo --lname Mercer --year 2013
proviso samgov "detention" --active-only
proviso exclusions "Acme Corp" --include-inactive
proviso lda --client "Purdue Pharma" --year 2008
proviso fec --committee "Purdue" --cycles 2006,2008
proviso gleif "CoreCivic" --country US
proviso nonprofit --ein 52-2166327 --year 2024
proviso sanctions "Intellexa" --exact
proviso fara --country "El Salvador"
proviso openalex --author "0000-0002-1234-5678" --retracted-only
proviso socrata "detention" --domain data.cityofnewyork.us --dataset abcd-1234
proviso arcgis "Holdings LLC" --layer-url https://.../FeatureServer/0 --field OwnerName
proviso kev "Ivanti" --ransomware-only
proviso crtsh "%.contractor.gov" --active-only
proviso epa "Exxon" --state TX --violators-only
proviso openfda "infusion pump" --endpoint recall
proviso cfpb "fees" --company "SECURUS TECHNOLOGIES"
proviso icij "Holdings" --type entity
proviso brokers "LiveRamp" --state CA
proviso gdelt "border surveillance" --country US
proviso crossref 10.1177/10986111251357498
PROVISO_ENABLED_PACKS=vendor-docs proviso docs "prompt caching" --site claude-api
proviso wayback "https://vendor.example.com/contracts" --collapse-digest
proviso record --list --source courtlistener
proviso limits
proviso hosts
proviso archive verify
proviso recheck evidence/                # offline drift check for saved evidence JSON
proviso extract README.md --lines 1-20   # 1-based line range (also: path:L1-L20)
proviso store prune --calls-older-than 7d --vacuum
```

### Source Packs, Opt-In Sources & Custom Plugins

A **pack** groups related sources by domain — some pack members ship enabled by default (for example, `socrata`, `arcgis`, and `brokers` belong to `us-state-local` and are built-in), while six optional pack members stay disabled until enabled, keeping CLI/MCP tool surfaces concise:

- `us-state-local` (opt-in members): `oscn`, `montana_cadastral`, `nyc_contracts`, `chicago_contracts`
- `federal-open-data` (opt-in): `datagov_catalog`
- `vendor-docs` (opt-in): `docs`

```bash
proviso plugin list --available
proviso plugin enable us-state-local
proviso plugin enable vendor-docs
proviso plugin init tx_contracts --driver socrata --domain data.texas.gov --dataset abcd-1234 --discover
proviso plugin check --all-optional
```

---

## Configuration & Optional Dependencies

- **Contact Email (`PROVISO_CONTACT_EMAIL`):** Required for SEC EDGAR (there is no default; set via `proviso config set contact-email <email>`, `PROVISO_CONTACT_EMAIL`, or override SEC specifically with `PROVISO_SEC_UA`). Optional for Crossref and OpenAlex, which use the anonymous pool without it and the polite pool when set.
- **CourtListener token (required for `courtlistener`):** Free account token via `COURTLISTENER_TOKEN` or `~/.config/courtlistener/token` (or `$COURTLISTENER_TOKEN_FILE`). Create one at `https://www.courtlistener.com/sign-in/` (Profile → Developer Tools → API token).
- **Optional API Keys:** `BRAVE_API_KEY`, `SERPER_API_KEY`, `TAVILY_API_KEY`, `SEARXNG_URL` (for broader `web` results), `SOCRATA_APP_TOKEN`.
- **Local Bulk Archives:** First queries to `fec`, `fara`, `sanctions`, `exclusions`, `icij`, and `brokers` download official bulk CSV/ZIP/XML feeds (~5 MB to ~300+ MB) once into `~/.proviso/*_bulk/` and index them into local SQLite for fast repeatable offline queries (`--refresh` forces re-download).
- **Optional System Binaries:** PDF text extraction uses `pdftotext` (`poppler`); scanned-PDF OCR fallback uses `pdftoppm` + `tesseract`. macOS: `brew install poppler tesseract`. Debian/Ubuntu: `sudo apt-get install poppler-utils tesseract-ocr`.
- **Optional Browser Escalation:** `uv tool install "proviso-research[browser] @ git+https://github.com/pyrite-wiki/proviso@v0.3.0" && playwright install chromium` (or `PROVISO_BROWSER_CDP`) for allow-listed public-records portals (`proviso hosts`).

---

## When to Use `proviso` (vs. General Search / Scrapers)

| Need | General Web Search / Scraper MCP | `proviso` |
| --- | --- | --- |
| **Claims of non-existence** | Returns `[]` cleanly even when 403/WAF/429 happened | Enforces `VerifiedAbsence` vs `AccessBlocker` / `RateLimited` with `ASKED`, `not_searched`, and `caveats` |
| **Multi-agent rate limits** | Each shell call/subagent fires uncoordinated requests | Shared SQLite ledger (`store.db`) enforces spacing and process-wide 429 cooldowns |
| **Exact filing / PDF / table proof** | Truncated snippets or LLM-paraphrased web text | Verbatim `extract` (`--grep`, `--ids`, `--tables`), SHA-256 archive provenance, and local bulk SQLite indexes |

---

## Documentation & Quality

- **[docs/architecture.md](docs/architecture.md):** Epistemic contract, `ASKED`/`counts` guarantees, SQLite atomic rate limiter, SSRF/DNS-rebinding transport, `extract` internals, and human-in-the-loop gates.
- **[docs/evidence-contract.md](docs/evidence-contract.md):** Normative JSON outcome, `extract` provenance, and `$PROVISO_ARCHIVE` / `MANIFEST-proviso.txt` contract for downstream KBs (e.g. FeS2).
- **[docs/feedback.md](docs/feedback.md):** Logging usability friction privately (`FEEDBACK.local.md`, `proviso feedback`) and reporting it publicly, redacted.
- **[docs/coming-from-evidence-search.md](docs/coming-from-evidence-search.md):** Switching from evidence-search: legacy store fallback, `proviso store migrate`, and the old names that still work.
- **[docs/adding-a-source.md](docs/adding-a-source.md):** Declarative Socrata/ArcGIS/REST plugins, `--discover`, Python entry points (`proviso.plugin_api`), and 6-point conformance testing.
- **[SECURITY.md](SECURITY.md):** Vulnerability reporting and SSRF/sandbox threat model.
- **[CHANGELOG.md](CHANGELOG.md):** Release history.

Requires Python `>=3.10`; tested offline in CI on Python 3.10–3.14 on Linux and 3.12 on macOS (over 1,500 offline unit & contract tests, zero live network calls in CI). Apache-2.0 licensed — see [LICENSE](LICENSE).

**Live canary:** a separate weekly workflow (`.github/workflows/live-canary.yml`) runs one known-positive query per source against the real upstream, including downloading and indexing the bulk datasets, and opens a `canary-failure` issue on drift. Sources it deliberately does not run show as `[SKIP]` rather than passing: `courtlistener` needs a `COURTLISTENER_TOKEN` repository secret (CourtListener's search API now returns 401 to anonymous clients), and without it the canary reports `needs-secret`. crt.sh 5xx responses are retried and then reported as `transient`, because that service routinely returns 5xx under load.

<!-- mcp-name: io.github.pyrite-wiki/proviso -->
