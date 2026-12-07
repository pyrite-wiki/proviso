# proviso: Per-Source Reference & Known Traps

Concise usage, epistemic limits, and real-world traps for all **30 built-in sources** and **6 optional source-pack sources** (`plugin enable <pack>`).

## Contents
- Federal Contracts, Solicitations & Exclusions (`usaspending`, `samgov`, `exclusions`)
- Courts & Federal Rules (`courtlistener`, `fedreg`)
- Corporate Finance, Nonprofits & Offshore Leaks (`sec`, `gleif`, `nonprofit`, `sanctions`, `icij`)
- Politics, Lobbying & Influence (`fec`, `lda`, `fara`, `propublica`)
- Environment, Health, Consumer & Cyber (`epa`, `openfda`, `cfpb`, `kev`, `osv`, `packages`, `crtsh`, `brokers`)
- Discovery & Generic Drivers (`web`, `news`, `gdelt`, `crossref`, `openalex`, `wayback`, `socrata`, `arcgis`)
- Optional Source Packs (`us-state-local`, `federal-open-data`, `vendor-docs`)

---

## Federal Contracts & Solicitations (`federal-procurement`)

### `usaspending` (USAspending.gov procurement & assistance awards; `counts: true`)
- **Flags:** `usaspending <query> --count`, `usaspending <query> --sum`, `usaspending <id> --detail`, `usaspending --idv <piid>`, `usaspending --transactions <award_id>`, `--agency`, `--from`, `--to`, `--group`, `--keywords`, `--all-types`, `--limit`.
- **Traps & rules:**
  - Run `usaspending <record_id> --detail` to get the contracting officer's PSC and NAICS codes (search results carry only summaries).
  - Never add two `--sum` totals across parent and subsidiary queries without checking `meta.recipient_names_matched` for overlapping PIIDs.
  - Default `--count` matches **recipient name** across contract codes (`CONTRACT_TYPES`); add `--all-types` for IDVs/grants/loans/direct payments. `--keywords` runs a fuzzy full-text search (not an entity lookup).
  - Assistance awards (grants/loans) match loosely by name — always verify UEI and state.
  - Parent IDV/BPA records carry `$0` obligated on the header; obligated dollars sit on child task/delivery orders (`usaspending --idv <PIID>`).
  - DoD procurement carries a statutory 90-day reporting lag.

### `samgov` (SAM.gov pre-award solicitations & J&As; `counts: true`)
- **Flags:** `samgov <query> --active-only --type p`, `samgov --detail <opp_id>`, `samgov --attachments <opp_id> --download`.
- **Traps & rules:** Covers pre-award RFPs, RFIs, Sources Sought, and sole-source J&As missing from `usaspending`. Executed contract awards live on `usaspending`. Unquoted queries token-match across notice text; quote a solicitation number (PIID) before claiming absence. Entity-registration detail pages are JS SPAs and not covered here.

### `exclusions` (SAM.gov Federal Debarment & Suspension Exclusions; `counts: true`)
- **Flags:** `exclusions "Acme Corp" --include-inactive`, `exclusions --uei VG1HDQR1Y1P5`, `exclusions --cage 4ZVJ2 --exact`, `--agency GSA`, `--classification firm|individual|vessel|special`, `--live-api`, `--refresh`.
- **Traps & rules:** Local bulk SQLite index (`PROVISO_EXCLUSIONS_DIR` or `~/.proviso/exclusions_bulk/`) of GSA Public Exclusions V2 extracts, with optional live v4 API fallback (`SAM_API_KEY` sent strictly via `X-Api-Key`). Public extracts omit SSN/TIN on `Individual` rows; verify middle name, city/state, and excluding agency. Excludes state debarment lists, HHS OIG LEIE, and OFAC/EU financial sanctions (`proviso sanctions`).

### `propublica` (ProPublica Federal Ethics Disclosures; `counts: true`)
- **Flags:** `propublica <query> --limit`.
- **Traps & rules:** Covers ProPublica's Trump-era / federal financial-disclosure index only; does not cover current congressional STOCK Act filings on Clerk/Senate portals.

---

## Courts & Federal Rulemaking (`courts-legal`)

### `courtlistener` (RECAP federal dockets & opinions; `counts: true` when quoted)
- **Flags:** `courtlistener '"Exact Name"' --type r --court dcd`, `courtlistener --docket dcd:1:26-cv-01352 --since YYYY-MM-DD --grep REGEX`, `--cursor`, `--limit`. (`--type`: `r` dockets, `rd` documents, `o` opinions, `p` people.)
- **Traps & rules:**
  - **API token required:** CourtListener's v4 API rejects anonymous requests (HTTP 401 -> `AccessBlocker` `auth-required`, never an absence). Create a free account token at `https://www.courtlistener.com/sign-in/` (Profile → Developer Tools → API token) and set `COURTLISTENER_TOKEN` or save it to `~/.config/courtlistener/token` (or `$COURTLISTENER_TOKEN_FILE`).
  - Always quote multi-word entity names (`'"Acme Holdings"'`); unquoted queries tokenise and inflate `total_matches` by orders of magnitude.
  - A name match can reflect attorney-of-record appearance rather than party status — inspect roles before attributing.
  - `--docket <court>:<number>` requires the court slug because bare docket numbers collide across 94 federal districts. Any `VerifiedAbsence` from `--docket` is explicitly bounded by RECAP's `Last Updated` timestamp (crowd-sourced mirror, not real-time PACER). PDF links resolve via `storage.courtlistener.com` cleanly for `extract`.

### `fedreg` (Federal Register API v1; `counts: true`)
- **Flags:** `fedreg <query> --type rule|proposed|notice|presidential --agency <slug> --from YYYY-MM-DD --to YYYY-MM-DD --page --per-page`.
- **Traps & rules:** Results are relevance-ranked across ~20 rows per page (`total_matches` carries the real corpus count, not `len(results)`). HTTP 404 is treated as 0 results and explained in `VerifiedAbsence.caveats`. Excludes underlying public comment dockets on `regulations.gov`.

---

## Corporate Filings, Lobbying, Campaign Finance & Sanctions

### `sec` (SEC EDGAR EFTS & submissions; `counts: true` when quoted)
- **Flags:** `sec '"Exact Phrase"' --forms 10-K,10-Q,8-K --entity <cik_or_name> --from YYYY-MM-DD --to YYYY-MM-DD`, `sec --company <name_or_ticker> --forms 8-K`, `sec --cik <cik>`.
- **Traps & rules:** Quote multi-word phrases for exact matching in EFTS (`total_matches` is inflated without quotes). All SEC queries and direct `sec.gov` fetches require a real contact email (`proviso config set contact-email <email>`, `PROVISO_CONTACT_EMAIL`, or `PROVISO_SEC_UA`) — there is no default, and unconfigured calls return `AccessBlocker` (`not-configured`, exit `2`) without making a request. Excludes private companies and pre-2001 paper filings.

### `gleif` (GLEIF Global LEI Index & Level 2 Hierarchy; `counts: true`)
- **Flags:** `gleif CoreCivic --country US --exact --page 1`, `gleif --lei 5493001KJTIIGC8Y1R12`, `gleif --children 5493001KJTIIGC8Y1R12 --ultimate-children`, `--bic <BIC>`, `--isin <ISIN>`.
- **Traps & rules:** Unquoted name queries use `filter[fulltext]`; pass `--exact` (or quote) for `filter[entity.legalName]`. LEIs are mandatory primarily for capital-markets/derivatives counterparties and optional for domestic operating LLCs — absence of an LEI does NOT mean corporate non-existence. `LAPSED` registration status only indicates missed annual renewal, not dissolution. Level 2 parent lookups capture accounting-consolidating parents and report exceptions (`NATURAL_PERSONS`, `NO_KNOWN_PERSON`).

### `lda` (U.S. Senate Lobbying Disclosure LD-1/LD-2; `counts: true`)
- **Flags:** `lda --client "Purdue Pharma" --registrant "Firm" --year 2008 --bill "H.R. 2994" --limit`.
- **Traps & rules:** Covers federal LD-1/LD-2 filings from 1999–present. `client_name` / `registrant_name` are substring matches (always verify `meta.client` / `meta.registrant`). `--bill` filters client-side across filing descriptions (note: `total_matches` reports upstream API total only when `--bill` is omitted). Excludes LD-203 contributions, FARA, and state lobbying.

### `fec` (FEC Bulk SQLite Index; `counts: true`)
- **Flags:** `fec --committee <name> --cycles 2022,2024`, `fec --from-committee C00... --to-committee C00... --cycles 2020-2024`, `--cache-dir`, `--limit`.
- **Traps & rules:** Bulk-first local SQLite index (`PROVISO_FEC_CACHE` / `PROVISO_FEC_DIR`, or `~/.proviso/fec_bulk/`) covering committee master (`cm`), `pas2`, and `oth` transfers. Individual donor (`indiv`) itemizations are not indexed here.

### `fara` (DOJ FARA Foreign Agents Registration Act; `counts: true`)
- **Flags:** `fara <query> --country "El Salvador" --principal <name> --registrant <name> --reg-number <n> --active-only --refresh --cache-dir --limit`.
- **Traps & rules:** Bulk CSV SQLite index of DOJ FARA active and historical registrants and foreign principals; verify relationship active/terminated dates before citing.

### `nonprofit` (ProPublica Nonprofit Explorer IRS Form 990; `counts: true`)
- **Flags:** `nonprofit "Donors Trust" --state NE --page 1`, `nonprofit --ein 52-2166327 --year 2024`.
- **Traps & rules:** Name searches are fuzzy and prone to multi-EIN collisions (`entity_caveat` lists distinct EINs). Verify by EIN with `nonprofit --ein`. Public 990s redact Schedule B donor lists and report grants made (Schedule I), not grants received.

### `sanctions` (OFAC SDN + EU + UK FCDO + UN Consolidated Lists; `counts: true`)
- **Flags:** `sanctions "Intellexa" --list ofac|eu|uk|un|all --exact --threshold 0.85 --refresh --cache-dir --limit` (comma-separated lists supported, e.g. `--list uk,un`).
- **Traps & rules:** Local bulk SQLite index (`PROVISO_SANCTIONS_CACHE` / `PROVISO_SANCTIONS_DIR`) with optional FTS5 trigram pre-filtering across OFAC SDN, EU Consolidated Financial Sanctions, UK FCDO Sanctions List, and UN Security Council Consolidated List. Hits carry `exact_match` vs `possible_match` (Jaro-Winkler >= 0.85) and per-list `source_date` / `sha256` freshness metadata. Does not automatically expand OFAC's 50% ownership rule for unnamed subsidiaries (cross-reference with `gleif` / `icij`).

### `icij` (ICIJ Offshore Leaks Bulk SQLite; `counts: false`)
- **Flags:** `icij <query> --type entity|officer|intermediary|all --jurisdiction <str> --dataset <str> --refresh --cache-dir --limit`.
- **Traps & rules:** Normalized substring SQLite index over Panama/Paradise/Pandora Papers, Bahamas Leaks, and Offshore Leaks CSVs. Entity names appear as leaked in registry extracts; includes 1-hop relationship context.

---

## Regulators, Cyber & Consumer Registries

### `epa` (EPA ECHO Facilities; `counts: true`)
- **Flags:** `epa <facility_name> --state TX --zip 77001 --violators-only --limit`.
- **Traps & rules:** Covers Clean Air, Clean Water, RCRA, and SDWA regulated facilities reported to EPA ECHO. Permit holder / operator names may differ from parent holding companies; check street address and parent name. Excludes state-only citations not reported to EPA.

### `openfda` (FDA Recalls, 510(k), Enforcement & Adverse Events; `counts: true`)
- **Flags:** `openfda <query> --endpoint recall|510k|enforcement|drug_event --firm <name> --limit`.
- **Traps & rules:** OpenFDA returns HTTP 404 when a well-formed search has zero matching records (mapped to `VerifiedAbsence` with explicit caveats). Adverse events (`drug_event`) reflect unverified FAERS submissions rather than established causation.

### `cfpb` (CFPB Consumer Complaint Database; `counts: true`)
- **Flags:** `cfpb <query> --company "SECURUS TECHNOLOGIES" --product <cat> --state TX --limit`.
- **Traps & rules:** Use `--company` for exact upstream company-name matching (official CFPB legal/parent spelling) and keyword query for narrative text. Narratives appear only when consumers opt in and represent consumer allegations, not adjudicated findings.

### `kev` (CISA KEV & NIST NVD CVE 2.0; `counts: true`)
- **Flags:** `kev <query> --vendor <v> --product <p> --cve CVE-YYYY-NNNN --ransomware-only --nvd --limit`.
- **Traps & rules:** Default queries CISA's mandatory federal remediation catalog (BOD 22-01); add `--nvd` for broader NIST NVD CVE 2.0 records. Vendor/product strings vary over acquisitions (e.g., Pulse Secure vs Ivanti).

### `crtsh` (crt.sh Certificate Transparency Logs; `counts: true` per query)
- **Flags:** `crtsh "%.example.gov" --active-only --limit`.
- **Traps & rules:** Empty results trigger a control lookup (`?id=1`) before certifying `VerifiedAbsence`. Self-signed internal certificates and unencrypted HTTP services are never in public CT logs.

### `packages` (PyPI, npm, and crates.io Slopsquatting Guard; `counts: true`)
- **Flags:** `packages <name> --registry pypi|npm|crates|all` (`--registry` accepts comma-separated lists; auto-detects `pypi:`, `npm:`, `crates:`, `@scope/pkg`, and `pkg:<eco>/<name>` purls).
- **Traps & rules:** Normalizes names per PEP 503 (PyPI) and `-`/`_` equivalence (crates.io); `ASKED` records the normalized identifier. Raises a `<30d` `entity_caveat` on freshly registered packages. `VerifiedAbsence` holds at retrieval timestamp only (cannot prevent post-check slopsquatting or separate deleted PyPI projects). `crates.io` `403` (missing User-Agent) stays `AccessBlocker`, never `VerifiedAbsence`.

### `osv` (OSV.dev Vulnerabilities, `--lockfile` Batch Scan & EPSS Enrichment; `counts: true`)
- **Flags:** `osv <pkg@ver> --ecosystem PyPI|npm|crates.io|Go|Maven --version V`, `osv --id GHSA-jfh8-c2jp-5v3q`, `osv --lockfile uv.lock`, `--no-epss`.
- **Traps & rules:** `--ecosystem` is required for package-coordinate lookups (no default ecosystem) unless inferred from a purl (`pkg:npm/lodash@4.17.20`), known `eco:` prefix (`npm:lodash@4.17.20`), or scoped npm name (`@scope/pkg`); missing or unknown ecosystems return `AccessBlocker` (never `VerifiedAbsence`). Known OSV ecosystems and versioned distro forms (e.g. `Debian:11`, `Alpine:v3.18`) are validated against an allowlist. Package-version lookups query `POST /v1/querybatch` (`{"results": [{}]}` distinguishes clean absence from bare `{}` parse errors) and hydrate details via `/v1/query`; OSV cannot distinguish a nonexistent or misspelled package from one with no known advisories, so coordinate absences carry a caveat to confirm package existence (e.g. `packages <name> --registry <eco>` for PyPI/npm/crates.io). Withdrawn advisories disappear from coordinate queries yet resolve via `--id`. FIRST EPSS scores include `date`; empty `total: 0` EPSS responses report `unscored_or_unknown` metadata and NEVER produce `VerifiedAbsence`. Unsupported unpinned `requirements.txt` lines are skipped with a caveat.

### `brokers` (California Data-Broker Registry CA CPPA; `counts: true`)
- **Flags:** `brokers <query> --state all|CA --exact --refresh --cache-dir --limit` (`VT`, `TX`, `OR` return `AccessBlocker` `js-only-spa` — no bulk feed).
- **Traps & rules:** Normalizes legal suffixes/DBAs (`--exact` enforces exact normalized name/DBA equality). Currently covers only California's CPPA data-broker registry (`all` = `CA`); Vermont, Texas, and Oregon publish JS-only search apps with no bulk download and are listed in `not_searched` with their official search URLs.

---

## Discovery, Scholarly & Generic Open-Data Drivers (`discovery`, `us-state-local`)

### `web` (Zero-daemon General Web Metasearch; `counts: false`)
- **Flags:** `web <query> --provider auto|mwmbl|brave|serper|tavily|searxng --categories general|news --page 1 --freshness pd|pw|pm|py --goggle <rule_or_url> --base <searxng_url> --limit`.
- **Traps & rules:** Discovery tier only (`counts: false`, `exact_match_supported: false`). Default keyless provider is Mwmbl, which downgrades 0-hit queries to `RateLimited` rather than certifying a general-web `VerifiedAbsence`. Configure `BRAVE_API_KEY`, `SERPER_API_KEY`, `TAVILY_API_KEY`, or `SEARXNG_URL` for broader coverage.

### `news` (Google News RSS; `counts: false`)
- **Flags:** `news <query> --limit`.
- **Traps & rules:** Keyless discovery feed returning time-bounded Google News RSS items (`news.google.com` redirect URLs; resolve/cite underlying publisher pages via `extract` when accessible).

### `gdelt` (GDELT DOC 2.0 Global News API; `counts: false`)
- **Flags:** `gdelt <query> --domain example.com --country US --language English --timespan 7d --limit`.
- **Traps & rules:** Discovery tier with rolling 3-month window and relevance truncation (`counts: false`).

### `crossref` (Crossref Scholarly Metadata; `counts: false`)
- **Flags:** `crossref <doi_or_query> --rows N --limit N`.
- **Traps & rules:** Direct DOI lookup is exact; title/keyword searches match loosely across 150M+ works (`counts: false` — ignore total result counts). Uses `PROVISO_CONTACT_EMAIL` for the polite pool (otherwise uses the anonymous pool).

### `openalex` (OpenAlex Works, Grants & Retractions; `counts: true`)
- **Flags:** `openalex <query> --author <name_or_orcid> --doi <doi> --funder <id_or_name> --institution <id_or_name> --year 2024 --retracted-only --limit`.
- **Traps & rules:** Set `PROVISO_CONTACT_EMAIL` for polite-pool priority (otherwise uses the anonymous pool). Use `--retracted-only` to check Retraction Watch flags on a corpus or researcher.

### `wayback` (Internet Archive Wayback CDX; `counts: false`)
- **Flags:** `wayback <url_or_prefix> --match-type exact|prefix|host|domain --from YYYYMMDD --to YYYYMMDD --status-code 200 --collapse-digest --limit`.
- **Traps & rules:** `counts: false` when result count reaches the row cap (CDX rows reflect capture snapshots, not full corpus size). Empty CDX responses run a control check before returning `VerifiedAbsence`.

### `socrata` & `arcgis` (Generic Open-Data & GIS Drivers; `counts: true`)
- **Socrata flags:** `socrata <query> --domain data.cityofnewyork.us --dataset abcd-1234 --where "status='ACTIVE'" --select "col1,col2" --order "date DESC" --limit`.
- **ArcGIS flags:** `arcgis <query> --layer-url https://.../FeatureServer/0 --field OwnerName --where "1=1" --out-fields "OWNER,PARCELID" --limit`.
- **Traps & rules:** Always check which fields exist and use `--where` for exact column equality or numeric/date predicates. `out_fields` / `select` is folded into cache keys so changing projected columns never replays stale cached rows. Map/feature queries truncate attribute dictionaries >12 keys in output and expose `field_names` in `meta`.

---

## Optional Shipped Source Packs (`plugin enable <pack>`)

Optional source packs ship inside the package but stay disabled by default so the baseline tool surface remains focused. Enable them per environment (`PROVISO_ENABLED_PACKS=us-state-local,federal-open-data,vendor-docs`) or persistently via CLI:

```bash
proviso plugin list --available
proviso plugin enable us-state-local
proviso plugin enable federal-open-data
proviso plugin enable vendor-docs
```

- **`us-state-local` source pack (`driver: rest` / `arcgis` / `socrata`):**
  - `oscn` (`oscn --county tulsa --lname Smith --fname Jane --year 2020`, `oscn --case CF-2013-00001 --county tulsa`, `--list-counties`; `counts: true`): Oklahoma State Courts Network district/appellate dockets (Cloudflare-gated HTML portal; strict 8/30min session budget; non-OSCN municipal/federal Oklahoma courts excluded).
  - `montana_cadastral`: Montana Statewide Cadastral Parcel Registry (`OwnerName` ArcGIS FeatureServer; unrecorded deeds/non-MT parcels excluded).
  - `nyc_contracts`: NYC Open Data City Record / procurement contracts Socrata dataset.
  - `chicago_contracts`: City of Chicago Department of Procurement Services contracts Socrata dataset.
- **`federal-open-data` source pack (`driver: rest`):**
  - `datagov_catalog`: Data.gov federal open-data CKAN/DCAT dataset metadata catalog (searches dataset catalog records, not underlying CSV/database rows).
- **`vendor-docs` source pack (`driver: llms_txt`):**
  - `docs` (`docs <query> --site claude-code|claude-api --fetch-top N --limit`): Searches published `llms.txt` vendor documentation indexes by title/URL unless `--fetch-top > 0`. Unknown `--site` names fail closed as `AccessBlocker`.
