# Changelog

All notable changes to `proviso` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0a2] - 2026-12-02

### Added
- **Legacy store fallback.** When no Proviso store exists and an evidence-search one does, Proviso uses it in place and prints one deprecation notice to stderr naming it and the removal release (legacy store support is removed in **0.3.0**), instead of starting an empty store (which would lose the rate-limit ledger and open gates). Precedence: `PROVISO_*` env, `~/.proviso` if it exists, `EVIDENCE_*` env, `CASCADE_*` env, `~/.evidence-search`, `~/.cascade-search`, then create `~/.proviso`. A legacy archive's `MANIFEST-evidence-search.txt` is kept as the manifest rather than split from a second one.
- **`proviso store migrate [--to PATH] [--dry-run]`.** Copies (never moves) the legacy `store.db`, `archive/`, `limits.conf`, `allowed_hosts.json`, `plugins/`, the bulk indexes and the source-pack list (`enabled-beats.json`, written as `enabled-packs.json`; the old name is still read) into `~/.proviso`, verifying file hashes and table row counts, and refuses if any target exists. `--dry-run` lists every file.
- **`proviso doctor`** reports which store is in use and why (`db_why`, `archive_why`, `db_legacy`, `archive_legacy` in `--json`).
- **Old names accepted with a warning.** Every `EVIDENCE_*` environment variable that has a `PROVISO_*` counterpart (including `EVIDENCE_SEARCH_LIMITS` -> `PROVISO_LIMITS`, `EVIDENCE_ENABLED_BEATS` -> `PROVISO_ENABLED_PACKS`) is honoured when the `PROVISO_*` one is unset; `--beat` / `--beats` work as aliases of `--pack` / `--packs`; the MCP arguments `beat` and `list_beats` work as aliases of `pack` and `list_packs`; the `beat` key in user plugin manifests and the SDK keyword `beat=` work as aliases of `pack`. Each prints one stderr warning per process. When both names are set the new one wins and the warning says the old one is ignored.
- **Friction log.** A documented, private-by-default destination for usability friction: `FEEDBACK.local.md` in the working directory (gitignored), or the path in `PROVISO_FEEDBACK`. `FEEDBACK.example.md` is the template, `docs/feedback.md` the protocol (what you tried, what happened, what you expected, severity; public reports go to GitHub issues, redacted, via the new `friction` issue template).
- **`proviso feedback "text" [--severity low|medium|high]`** appends a timestamped entry (created `0600`; warns if the destination is in a git checkout that would track it). It never opens the store.
- The bundled `proviso-usage` skill points agents at this protocol.
- Docs: "Coming from evidence-search" ([docs/coming-from-evidence-search.md](docs/coming-from-evidence-search.md)).

### Deprecated
- Legacy evidence-search store support (the in-place fallback and its notice) is removed in **0.3.0**; run `proviso store migrate` before then.
- The `EVIDENCE_*` environment variables, `--beat` / `--beats`, the MCP arguments `beat` / `list_beats`, the `beat` key in plugin manifests, and the SDK keyword `beat=` are deprecated and will be removed in **0.3.0**. Use the `PROVISO_*` variables, `--pack` / `--packs`, and `pack` / `list_packs`.

### Changed
- JSON output uses `pack` only. `beat` (and `enabled_beats`) in evidence-search's JSON output was renamed with no alias; scripts that read those keys must be updated.

## [0.1.0a1] - 2026-12-01

### Added
- **Initial Alpha Release (`proviso`):** Federated primary-record search and verbatim extraction across **27 built-in sources** (plus **5 optional source-pack sources** across `us-state-local`, `federal-open-data`, and `vendor-docs`), built for researchers, analysts, and AI coding/research agents.
- **Typed Epistemic Outcomes:** `Hit` (exit `10`), `VerifiedAbsence` (exit `11`), `AccessBlocker` (exit `12`), `RateLimited` (exit `13`), and `AwaitingHuman` (exit `14`), plus `ASKED` query provenance, `not_searched`, and `caveats`.
- **Deterministic Extraction & Archival:** `proviso extract` for verbatim HTML/PDF text (`pdftotext` + optional OCR), identifier extraction, layout-safe HTML tables, and append-only SHA-256 archival (`MANIFEST-proviso.txt`).
- **Process-Shared Coordination & Bulk Indexes:** Atomic SQLite ledger (`~/.proviso/store.db`) enforcing per-source rate limits and cross-process 429 cooldowns; streaming local SQLite indexes with optional FTS5 `trigram` screening for bulk feeds (`fec`, `fara`, `sanctions`, `icij`, `brokers`).
- **Agent Distribution & Extensibility:** Zero-dependency MCP stdio server (`proviso-mcp`, protocol `2025-03-26`), `proviso skill install` (`claude`, `codex`, `cursor`, `antigravity`), schema-discovering declarative Socrata/ArcGIS/REST plugins (`proviso plugin init --discover`), Python SDK (`proviso.plugin_api`), and 6-point conformance suite (`proviso plugin check`).
- **SSRF & Sandbox Hardening:** DNS-pinned pooled `httpx.Client` blocking private/CGNAT/site-local CIDRs and cross-origin sensitive redirect headers, context-level Playwright subrequest guards, and fail-closed MCP option and path validation.
