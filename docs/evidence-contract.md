# Proviso Evidence & Artifact Contract (`v1`)

This document specifies the stable JSON and on-disk archive contract emitted by `proviso` (CLI `--json`, MCP tools, and Python adapters) for downstream knowledge bases and verification engines such as **FeS2** (`fes2` / `fes`).

---

## 1. Architectural Boundary & Separation of Concerns

`proviso` and downstream knowledge bases are decoupled by this contract:

- **Proviso owns factual acquisition, extraction, archival, and typed execution outcomes:**
  - Queries volatile upstream APIs and public-records portals under shared SQLite rate limits (`~/.proviso/store.db`).
  - Emits typed execution outcomes (`Hit`, `VerifiedAbsence`, `AccessBlocker`, `RateLimited`, `AwaitingHuman`, `Held`) with explicit `coverage.is_clean`, `asked`, `probes`, `not_searched`, and `caveats`.
  - Extracts and archives primary documents with SHA-256 digests (`raw_sha256`, `archived`) and text-layer provenance (`provenance.verbatim_text_layer`) inside `$PROVISO_ARCHIVE` (`~/.proviso/archive`).
- **Downstream KBs (such as FeS2) own claim graphs, editorial lifecycle, and source tiering:**
  - `proviso` does **not** assign editorial truth status or primary-source tiers (`1A`, `1B`, `2`, `3`); policy rules (such as refusing Tier `3` web/news commentary as standalone verification or refusing `kb:*` self-citations) live in the KB engine.
  - Downstream KBs read `$PROVISO_ARCHIVE` strictly read-only via its manifest rather than copying binaries or expecting raw files to be named by SHA-256.

---

## 2. Typed Outcome JSON Envelope

Every `proviso` search command (`--json`) and MCP tool returns a JSON object whose **first key is `"outcome"`**:

| `outcome` | CLI Exit | Empirical Meaning | Downstream Sweep Rule |
| :--- | :--- | :--- | :--- |
| `"Hit"` | `10` | Matched ≥ 1 record, or `extract` read a document cleanly | May corroborate (`verification` / `corroborates` sweep) subject to KB tier policy |
| `"VerifiedAbsence"` | `11` | Clean sweep (`coverage.is_clean == true`) with 0 matches, scoped strictly by `asked`, `not_searched`, and `caveats` | Accepted as bounded negative sweep (`supports_absence`) |
| `"AccessBlocker"` | `12` | Blocked (403, WAF, Cloudflare, JS-only SPA, 404, timeout, usage/config error) | **MUST NOT** be recorded as an absence; log as operational `work_log` only |
| `"RateLimited"` | `13` | Budget exhausted, 429 cooldown, or dirty coverage downgrade | **MUST NOT** be recorded as an absence; log as operational `work_log` only |
| `"AwaitingHuman"` | `14` | Interactive CAPTCHA/login/records gate parked with `resume_token` | **MUST NOT** be recorded as an absence; log as operational `work_log` only |
| `"Held"` | `15` | Captured & archived, quarantined by safety check (`SAFETY_REVIEW`) | **MUST NOT** be cited or verified until human gate release |

CLI exit codes `< 10` (`1` uncaught exception, `2` usage error, `3` missing local record, `70` internal error) indicate tool failures, never empirical findings.

### 2.1 `coverage` Object

Every outcome includes a `coverage` object:

```json
{
  "queried": ["usaspending"],
  "responsive": ["usaspending"],
  "rate_limited": [],
  "errored": {},
  "indexes": ["usaspending"],
  "cache_hits": 0,
  "cache_age_s": null,
  "elapsed_ms": 142,
  "cache_write_refused": null,
  "is_clean": true
}
```

- **Authoritative invariant:** `coverage.is_clean` is `true` iff `bool(queried) and not rate_limited and not errored`. `cache_write_refused` is deliberately excluded from `is_clean` (a local cache-write refusal is not a retrieval failure).
- **Legacy v0.2.0 fallback:** Older Proviso builds omitted `coverage.is_clean` in JSON (since `is_clean` was a Python `@property`). Consumers supporting older payloads MAY derive cleanliness from `len(coverage.queried) > 0 && len(coverage.rate_limited) == 0 && len(coverage.errored) == 0` when `coverage.is_clean` is absent, and MUST reject `is_clean: false` even if `outcome` claims otherwise.

### 2.2 `VerifiedAbsence` JSON Shape

```json
{
  "outcome": "VerifiedAbsence",
  "query": "\"CoreCivic\"",
  "coverage": {
    "queried": ["sec"],
    "responsive": ["sec"],
    "rate_limited": [],
    "errored": {},
    "indexes": ["sec"],
    "cache_hits": 0,
    "cache_age_s": null,
    "elapsed_ms": 180,
    "cache_write_refused": null,
    "is_clean": true
  },
  "searched": "SEC EDGAR full-text search for '\"CoreCivic\"'",
  "probes": [
    {
      "source": "sec",
      "endpoint": "https://efts.sec.gov/LATEST/search-index",
      "result_count": 0,
      "corpus": "SEC EDGAR filings (EFTS)"
    }
  ],
  "not_searched": ["state corporate registries"],
  "caveats": [],
  "asked": [
    {
      "query": "\"CoreCivic\"",
      "source": "sec",
      "params": {"forms": "10-K,10-Q"},
      "exact_match_supported": true
    }
  ],
  "asked_note": "An absence of THESE STRINGS. A variant spelling, married name, transliteration, or data-entry variant is a different question and was not asked."
}
```

- Consumers mapping `VerifiedAbsence` to a KB sweep record SHOULD derive default `scope` from `asked[0].source` / `probes[0].source` / `target` (never falling back to raw `query` before checking sources), and preserve `searched`, `asked`, `probes`, `not_searched`, `caveats`, and `coverage`.

### 2.3 `Hit` JSON Shape & `as_of` Derivation

`Hit` puts `"outcome"` and `"query"` first, optional `"total_matches"`, `"next"`, `"counts_citable"`, then `"coverage"`, `"results"` (`url`, `title`, `snippet`, `source`, optional `engines`/`rank_by_engine`/`index_origin`/`score`, and `meta` — including `meta.record_id` when persisted in `store.db`), `"probes"`, optional `"not_searched"`, and `"asked"`.

- **Deriving `as_of`:** Proviso outcomes report live retrieval or cache replay age (`coverage.cache_hits`, `coverage.cache_age_s` in seconds). Consumers attaching a KB verification record SHOULD compute `as_of` as `ingest_utc_timestamp - coverage.cache_age_s` when `coverage.cache_age_s` is non-null, or the current UTC timestamp / archive manifest `retrieved` timestamp otherwise.

---

## 3. `extract` JSON Payload & Layered Provenance Contract

`proviso extract <target> --json` (and MCP `proviso_extract`) emit `"outcome"` first:

- `"VerifiedAbsence"` (exit `11`) **only** when `--grep` ran over a cleanly read **verbatim** text layer (`!provenance.ocr`), returned 0 matches, and `--text` / `--ids` / `--tables` were not requested.
- `"Hit"` (exit `10`) for successful extractions, including grep misses over OCR text (which set `grep_matched: false` and add an OCR caveat because OCR errors can hide terms).
- `"AccessBlocker"` (`12`), `"RateLimited"` (`13`), `"AwaitingHuman"` (`14`), or `"Held"` (`15`) via the standard `Outcome` envelope on blocks/quarantine.

### 3.1 `extract` Provenance & Archive Fields

Both `Hit` and `VerifiedAbsence` payloads from `build_extract_json_payload()` include:

- `"outcome"`: `"Hit"` or `"VerifiedAbsence"`
- `"target"`: requested URL or local file path
- `"coverage"`: `{"queried": ["extract"], "responsive": ["extract"], ..., "is_clean": true}`
- `"raw_sha256"`: lowercase 64-char hex SHA-256 of the raw fetched/read bytes (present for both remote URLs and local files)
- `"provenance"`:
  - `"source"`: `"html"` | `"text"` | `"pdf-text"` | `"ocr"` (or held-release value)
  - `"ocr"`: boolean
  - `"verbatim_text_layer"`: `true` for native HTML/text/embedded PDF text; `false` for OCR; `null` if unknown on a released `Held` job
- `"archived"` (when archived to `$PROVISO_ARCHIVE`):
  - `"path"`, `"name"`, `"sha256"`, `"bytes"`, `"existing"`, `"capture_id"` (`sha256[:12]`)
  - `"extracted"`: archive record (`path`, `name`, `sha256`, `bytes`, `existing`) for `<stem>.extracted.txt`
  - `"screenshot"`: archive record for `<stem>.screenshot.png` (optional, CDP captures)
- `"matches"` (when `--grep` ran): list of `{ "pattern", "match", "start_char", "end_char", "spans": [{"match", "start_char", "end_char", "page"?}], "context_start_char", "context_end_char", "context", "page"? }` (plus optional `"__truncated__"` summary entry)
- `"identifiers"`, `"tables"`, `"text"` / `"truncated"` / `"returned_chars"` / `"total_chars"`
- `"mechanical_checks"`, `"what_was_cut"`, `"savings"`

### 3.2 Downstream Tiering Rule for `extract`

Because `proviso extract` accepts arbitrary URLs and local files, downstream KBs **MUST NOT** automatically assign primary-source `source_tier: "1A"` solely from an `extract` JSON payload without explicit operator/caller tier selection or URL/provenance policy, and **MUST** propagate `provenance.verbatim_text_layer == false` loudly whenever OCR text is used.

---

## 4. `investigate` Multi-Source Bundle Contract

`proviso investigate <query> --json` (and MCP `proviso_investigate`) emit:

- `"outcome"`: rolled-up summary outcome (`"Hit"`, `"VerifiedAbsence"`, `"RateLimited"`, `"AccessBlocker"`, `"AwaitingHuman"`, `"Held"`)
- `"query"`, `"outcome_counts"`, optional `"only_weak_matches"` / `"outcome_note"`
- `"summary"`: `{"hit_sources": [...], "weak_match_sources": [...], "verified_absence_sources": [...], "incomplete_sources": [...], "is_complete": bool}`
- With `--full` (or MCP `compact: false`): `"outcomes"` and `"pivot_outcomes"`, mapping `<source> -> <single-source Outcome dict>` (each carrying `coverage.is_clean`, `probes`, `asked`, etc.).
- Default compact digest (without `--full` / MCP `compact: true`): `"results_by_source"`, carrying per-source `outcome`, `top_results`, or `not_searched`/`caveats`.

Downstream KBs importing an `investigate` `VerifiedAbsence` bundle MUST verify `summary.is_complete == true` (and `outcome == "VerifiedAbsence"`), and preserve per-source `outcomes` (or `results_by_source`) coverage and caveats.

---

## 5. `$PROVISO_ARCHIVE` Directory & Manifest Read Contract

Proviso stores retrieved documents in `$PROVISO_ARCHIVE` (default `~/.proviso/archive`) using **immutable, human-readable filenames** indexed by an **append-only tab-separated manifest** — **not** a `<sha256>` directory tree.

### 5.1 Files & Naming

- Files live directly under `$PROVISO_ARCHIVE` (flat directory, never overwritten, symlinks refused via `O_NOFOLLOW`).
- Primary candidate name is `safe_name(filename)`. If another payload already holds that name with a different SHA-256, bytes are placed at `<stem>.<sha12><ext>` or `<stem>.<sha256><ext>`.
- Dot-prefixed files (`.MANIFEST-proviso.txt`, `.MANIFEST-proviso.lock`, `.tmp-*`) are internal control/lock files.

### 5.2 Manifest Format (`MANIFEST-proviso.txt`)

- Primary manifest filename: `MANIFEST-proviso.txt` (read fallback to `MANIFEST-evidence-search.txt` if `MANIFEST-proviso.txt` does not exist).
- Each non-empty line is 6 or 7 tab-separated UTF-8 fields:
  ```text
  <retrieved>	<stored-name>	<sha256>	<bytes>	<method>	<url>	[requested-name]
  ```
  - `<retrieved>`: local timestamp (`YYYY-MM-DD HH:MM:SS`)
  - `<stored-name>`: single plain path component relative to `$PROVISO_ARCHIVE` (no `/`, not `.` or `..`)
  - `<sha256>`: 64-character lowercase hex digest
  - `<bytes>`: decimal byte count
  - `<method>`: retrieval method tag (tabs/CR/LF percent-encoded as `%09`, `%0D`, `%0A`)
  - `<url>`: source URL or local target path (tabs/CR/LF percent-encoded)
  - `[requested-name]`: optional 7th field present when `<stored-name>` differs from requested filename

### 5.3 Capture Triples (`#cap=<capture_id>`)

`archive_capture_triple()` groups a raw primary source and its derived layers using `#cap=<capture_id>` (`capture_id = raw_sha256[:12]`) in `<method>`:

| Role | Manifest `<method>` Suffix | Typical `<stored-name>` | Downstream Artifact Role |
| :--- | :--- | :--- | :--- |
| Raw source blob | `<method>#cap=<id>` | `<stem>.pdf` / `<stem>.html` | `source_hash` (`sha256:<raw>`) |
| Extracted / clean text | `<method>:extracted#cap=<id>` | `<stem>.extracted.txt` | `layer_hash` (`extracted_text`) |
| Rendered screenshot | `<method>:screenshot#cap=<id>` | `<stem>.screenshot.png` | `layer_hash` (`screenshot`) |

### 5.4 Read-Only Consumer Rules

External tools (such as `fes2 artifact verify` / `fes2 artifact ingest`) reading `$PROVISO_ARCHIVE`:
1. Resolve `sha256:<hex>` digests by scanning `MANIFEST-proviso.txt` (or `MANIFEST-evidence-search.txt`) rather than assuming `$PROVISO_ARCHIVE/<sha256>`.
2. Enforce path containment (`stored-name` has no `/` or `..`, is a regular file opened without following symlinks) and verify SHA-256 bytes on disk match the manifest digest.
3. Never mutate `$PROVISO_ARCHIVE` or its manifest from external consumers.

---

## 6. Shell Piping & Non-Zero Exit Codes (`10`–`15`)

Because `proviso` encodes empirical outcomes in exit codes (`10` = `Hit`, `11` = `VerifiedAbsence`, `12`–`15` = blockers/throttles/gates), piping directly under `set -o pipefail`:

```bash
# AVOID with `set -e` / `set -o pipefail` (exit 10/11 aborts pipeline):
proviso sec '"NoSuchCo"' --json | fes meta sweep c-1 --from-proviso -
```

Instead, either use `--exit-zero` (or `PROVISO_EXIT_ZERO=1`) with `--out <path>`—which exits `0` on valid typed outcomes (`10`–`15`) while keeping `< 10` tool errors non-zero and writing the untouched JSON envelope to disk alongside compact stdout:

```bash
proviso sec '"NoSuchCo"' --exit-zero --out /tmp/sec.json && fes meta sweep c-1 --from-proviso /tmp/sec.json
```

Or, when preserving strict `10`–`15` exit codes, capture stdout and check `$?` explicitly:

```bash
tmp=$(mktemp)
proviso sec '"NoSuchCo"' --json >"$tmp"
rc=$?
if [ "$rc" -eq 11 ]; then
  fes meta sweep c-1 --from-proviso "$tmp"
fi
rm -f "$tmp"
```
