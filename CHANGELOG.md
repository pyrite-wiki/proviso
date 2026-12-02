# Changelog

All notable changes to `proviso` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **Friction log.** A documented, private-by-default destination for usability friction: `FEEDBACK.local.md` in the working directory (gitignored), or the path in `PROVISO_FEEDBACK`. `FEEDBACK.example.md` is the template, `docs/feedback.md` the protocol (what you tried, what happened, what you expected, severity; public reports go to GitHub issues, redacted, via the new `friction` issue template).
- **`proviso feedback "text" [--severity low|medium|high]`** appends a timestamped entry (created `0600`; warns if the destination is in a git checkout that would track it). It never opens the store.
- The bundled `proviso-usage` skill points agents at this protocol.

## [0.1.0a1] - 2026-12-01

### Added
- **Initial Alpha Release (`proviso`):** Federated primary-record search and verbatim extraction across **27 built-in sources** (plus **5 optional source-pack sources** across `us-state-local`, `federal-open-data`, and `vendor-docs`), built for researchers, analysts, and AI coding/research agents.
- **Typed Epistemic Outcomes:** `Hit` (exit `10`), `VerifiedAbsence` (exit `11`), `AccessBlocker` (exit `12`), `RateLimited` (exit `13`), and `AwaitingHuman` (exit `14`), plus `ASKED` query provenance, `not_searched`, and `caveats`.
- **Deterministic Extraction & Archival:** `proviso extract` for verbatim HTML/PDF text (`pdftotext` + optional OCR), identifier extraction, layout-safe HTML tables, and append-only SHA-256 archival (`MANIFEST-proviso.txt`).
- **Process-Shared Coordination & Bulk Indexes:** Atomic SQLite ledger (`~/.proviso/store.db`) enforcing per-source rate limits and cross-process 429 cooldowns; streaming local SQLite indexes with optional FTS5 `trigram` screening for bulk feeds (`fec`, `fara`, `sanctions`, `icij`, `brokers`).
- **Agent Distribution & Extensibility:** Zero-dependency MCP stdio server (`proviso-mcp`, protocol `2025-03-26`), `proviso skill install` (`claude`, `codex`, `cursor`, `antigravity`), schema-discovering declarative Socrata/ArcGIS/REST plugins (`proviso plugin init --discover`), Python SDK (`proviso.plugin_api`), and 6-point conformance suite (`proviso plugin check`).
- **SSRF & Sandbox Hardening:** DNS-pinned pooled `httpx.Client` blocking private/CGNAT/site-local CIDRs and cross-origin sensitive redirect headers, context-level Playwright subrequest guards, and fail-closed MCP option and path validation.
