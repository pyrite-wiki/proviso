# Architecture & Epistemic Model

`proviso` separates **finding nothing** from **failing to search** structurally rather than leaving that distinction to caller discipline.

## 1. Typed Outcomes

Every command and Python adapter returns one of six dataclasses from [`proviso/core/results.py`](../proviso/core/results.py):

| Outcome | Exit | Invariant |
|---|---|---|
| `Hit` | `10` | Matched records with `results`, `asked`, `probes`, `coverage`, and real `total_matches` when the source reports a countable corpus total. |
| `VerifiedAbsence` | `11` | **Constructible only when `coverage.is_clean` is `True`** (`queried` non-empty, `rate_limited == []`, `errored == {}`) and a source-specific positive empty marker (`RecognizedEmpty`, `absent_when`, or explicit `answer_on={Blocker.NOT_FOUND: ...}`) confirms the query ran cleanly. |
| `AccessBlocker` | `12` | Named block (`Blocker.CLOUDFLARE`, `TURNSTILE`, `RECAPTCHA`, `DATADOME`, `AWS_WAF`, `IMPERVA`, `AKAMAI`, `FORBIDDEN`, `AUTH_WALL`, `JS_ONLY`, `NOT_FOUND`, `SERVER_ERROR`, `HTTP_STATUS`, `WRONG_ID_TYPE`, `TIMEOUT`). Never cached or presented as absence. |
| `RateLimited` | `13` | Budget exhausted, shared 429 block active, backoff window open, or dirty partial coverage downgraded automatically. |
| `AwaitingHuman` | `14` | Public-records host could not clear an interactive gate headlessly; parked with a `resume_token` in SQLite. |
| `Held` | `15` | Retrieved and SHA-256 hashed, quarantined by a safety check (`SAFETY_REVIEW`); claim nothing until released through `proviso gate ui` or `proviso gate review <token>`. |

Exit codes below `10` (`1` uncaught exception, `2` CLI usage error, `3` empty local record store, `70` internal error) always indicate tool errors, never empirical findings.

### Specification vs. Execution (`ASKED` / `asked`)

Typed outcomes verify **execution**, not query specification:
- Unquoted multi-word queries on `courtlistener` or `sec` tokenise across documents; quote exact phrases (`'"Acme Corp"'`).
- Discovery sources (`web`, `crossref` title search, `gdelt`, `docs`, `fedreg`, `nonprofit` name search) run fuzzy matching (`exact_match_supported: false`).
- Every `VerifiedAbsence` leads with `ASKED:` (`asked` in JSON), `not_searched`, and `caveats` so a narrow or fuzzy negative cannot silently expand in prose.

### Countability & `--limit` Honesty

Each source declares `counts: bool`:
- **Countable (`counts: true`):** `usaspending`, `fedreg`, `lda`, `fec`, `samgov`, `nonprofit`, `epa`, `openfda`, `cfpb`, `brokers`, `socrata`, `arcgis`, and quoted `courtlistener` / `sec`.
- **Uncountable (`counts: false`):** `icij`, `crossref`, `web`, `news`, `gdelt`, `docs`, `wayback` (CDX cap).

When `--limit` trims an uncounted result list without a corpus total, `cli._emit` prints `N of M fetched (trimmed by --limit; corpus total not reported)` instead of fabricating `total_matches`.

## 2. Shared Storage, Caching & Atomic Rate Limiting

All runtime state shares one SQLite database (`~/.proviso/store.db` or `$PROVISO_DB`, `WAL` mode, `synchronous=NORMAL`, `busy_timeout=30000`, `PRAGMA user_version` schema versioning):

- **Atomic ledger (`Limiter.reserve`):** Claims call slots inside a `BEGIN IMMEDIATE` SQLite transaction across windows (second/minute/hour/day), session caps, minimum per-request spacing, shared 429 `blocked_until` blocks, and failure backoffs (`LIMIT 100` calls per process do not multiply past a shared cap).
- **Coordinated contention (`--wait` / `--wait-max N`):** Sequential shell callers use `--wait` to absorb sub-second politeness spacing; parallel agents use `--wait-max N` to wait out short per-minute windows with jitter rather than hammering simultaneously.
- **24h Sidecar Cache:** Cached `Hit` and `VerifiedAbsence` entries persist `probes`, `not_searched`, `caveats`, and positive shape markers so replayed negatives keep their original scope (`replay_cached`). Sources marked `cacheable=False` refuse cache writes (`CachePoisoned`) without dirtying `coverage.is_clean`.
- **Full Upstream Records & Archival:** Complete upstream JSON objects persist in `records` (`proviso record <record_id>`), and fetched documents/PDFs archive under `~/.proviso/archive` (`$PROVISO_ARCHIVE`) with SHA-256 verification (`proviso archive verify`). Reclaim old call logs and expired cache rows with `proviso store prune --calls-older-than 7d --vacuum`.

## 3. Transport Hardening & `extract`

- **Pooled Streaming HTTP & SSRF Guard (`core/http.py`, `core/bulk.py`):** Uses a shared `httpx.Client` pool backed by `_SsrfSafeNetworkBackend` (`httpcore.SyncBackend.connect_tcp`), rejecting non-HTTP(S) schemes and resolving/pinning only globally routable IPs (`not ip.is_global`, CGNAT `100.64.0.0/10`, multicast, loopback, RFC1918, link-local metadata, IPv4-mapped IPv6) to prevent DNS rebinding and redirect SSRF. Streamed bodies abort immediately when exceeding `max_bytes` (default 50 MB HTTP / 500 MB bulk).
- **Local Dynamic Extraction (`core/extract.py`):** Single-pass `BeautifulSoup` parsing strips chrome (`script`, `style`, `nav`, `footer`, `aside`, `svg`) and iXBRL metadata (`ix:header`, `ix:hidden`, `ix:resources`), deduplicates outer layout tables, pulls deterministic identifiers (PIID, docket, UEI, CAGE, EIN, currency, statutes), and reads embedded PDF text layers via `pdftotext` before optional `pdftoppm`/`tesseract` OCR (loudly marked `human_verified: false`).

## 4. Browser Escalation & Humanomation Gates

- **Public-Records Boundary (`core/browser.py`):** Playwright / optional CDP (`PROVISO_BROWSER_CDP`) runs **only** for hosts in `ALLOWED_HOSTS` (plus operator-justified entries in `~/.proviso/allowed_hosts.json`) and attaches `page.route("**/*", ...)` to block private-IP and `file://` subrequests.
- **Gate Queue (`core/gates.py`, `core/gateui.py`):** Persistent interactive CAPTCHAs park as `AwaitingHuman` with a `resume_token` resolved manually in `proviso gate ui` (localhost-only UI) or `gate resume` / `gate cancel`.
