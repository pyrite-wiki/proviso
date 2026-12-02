# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (SSRF bypasses, credential leaks, sandbox/path-traversal bugs, or cache poisoning).

Instead, report privately via [GitHub Security Advisories](https://github.com/pyrite-wiki/proviso/security/advisories/new) with:
- Affected version or commit SHA
- Minimal reproduction steps or failing test case
- Impact assessment (e.g., arbitrary local file read, internal network pivot, secret exposure)

We aim to acknowledge reports within 72 hours and ship a tested fix before coordinated disclosure.

## Threat Model & Built-In Safeguards

`proviso` accepts untrusted URLs, third-party API payloads, HTML/PDF documents, and declarative JSON plugin manifests while operating under autonomous LLM agents:

1. **SSRF & DNS Rebinding Protection (`core/http.py`, `core/bulk.py`, `core/browser.py`):**
   - Outbound HTTP/HTTPS requests reject non-HTTP(S) schemes (`file://`, `gopher://`, `ftp://`, etc.) and resolve-time non-global IP addresses (loopback, RFC1918 private, link-local / cloud metadata `169.254.169.254`, CGNAT `100.64.0.0/10`, multicast, unspecified, IPv4-mapped IPv6).
   - TCP connections pin validated public IP addresses inside `httpcore.SyncBackend.connect_tcp()` to block DNS-rebinding TOCTOU attacks while preserving TLS SNI validation. The pinning backend lives in an `httpcore.ConnectionPool` that proviso builds itself, behind a custom `httpx.BaseTransport` (no private-attribute surgery on httpx). httpx is pinned `<1`.
   - The guard **fails closed**: every pooled client runs a loopback self-test at construction (a request to `127.0.0.1` must be refused at connect time); if the guard cannot be built or the self-test fails, construction raises `SsrfGuardUnavailable` and requests return `AccessBlocker` rather than leave unguarded. `proviso doctor` reports `ssrf_guard: active` (or `inactive` with the reason).
   - HTTP redirects (`follow_redirects=False` manually stepped up to 10 hops) are validated on every hop.
   - With an environment proxy (`HTTPS_PROXY` etc.), the proxy does its own DNS: proxied requests are pre-checked by resolving and validating the target, which leaves a rebinding window between that check and the proxy's lookup. Do not route proviso through a proxy that can reach your internal network.
   - Playwright browser escalation enforces `ALLOWED_HOSTS` (plus operator-justified `~/.proviso/allowed_hosts.json`) and attaches a context/page `route("**/*", ...)` network interceptor blocking private-IP, private-DNS, and `file://` subrequests. A DNS failure in that interceptor **denies** the request (Chromium resolves names itself, so an unverifiable name is not let through). The one route past the allow-list is `extract` rendering an ungated JS-only page through an explicitly configured CDP render backend (`PROVISO_BROWSER_CDP`, #26); it still gets the private-URL check and the route guard. This is a **deliberate operator opt-in**: it is active only when the operator has configured `PROVISO_BROWSER_CDP` themselves, and it then lets an agent have the operator's browser load any public page (the operator's IP and machine do the fetching; cookies and sessions are not exposed because a fresh context is used). Operators who do not want that should not set `PROVISO_BROWSER_CDP`; a per-host confirmation flag is tracked as a follow-up. CDP calls always open a fresh browser context, never an existing one (which may be the operator's logged-in session). Known gap: `page.route` does not intercept WebSocket connections.
   - Local-host overrides apply only when explicitly configured (`PROVISO_ALLOW_PRIVATE_HOSTS=1`), or for the `searxng` source talking to the host **and port** of the operator-configured `SEARXNG_URL` (default `127.0.0.1:8888`) when that host is itself non-public. Even then only same-origin redirects are followed, so the instance cannot bounce a request elsewhere on the private network. A public `SEARXNG_URL` uses the normal guarded path, and a `--base` naming any other private address is blocked.
2. **Memory, Disk & CPU Safety:**
   - Streamed HTTP responses abort as soon as `max_bytes` is exceeded (default 50 MB for `fetch`/`post_json`, 500 MB for bulk archives).
   - ZIP/CSV bulk ingestion streams directly into SQLite transactions with schema/shape validation and NUL-byte rejection.
   - ZIP archives are read through `core/ziplimits.py`: each member's declared uncompressed size is checked before reading and the bytes actually produced are counted while streaming, against a per-member and a per-archive total cap (512 MB / 1 GB for in-memory reads; 2 GB / 4 GB for the ICIJ streamed index; 4 GB per FEC member). A zip bomb is refused as `AccessBlocker` ("NOT an absence"), never indexed.
   - Agent-supplied regular expressions (`extract --grep`, CourtListener docket `grep`) run on the `regex` engine with one time budget per request (`PROVISO_REGEX_TIMEOUT_S`, default 10 s, shared by every pattern and pass of an `extract` call or a docket filter). A catastrophic-backtracking pattern returns `AccessBlocker` (`mechanism: usage-error`) naming the pattern instead of hanging the CLI or MCP server.
   - XML feeds (`news_rss`, the UN sanctions list) refuse any `<!DOCTYPE`/`<!ENTITY` declaration before parsing.
3. **Filesystem & Credential Hygiene:**
   - MCP `proviso_extract` blocks sensitive dotfiles/directories (`~/.ssh`, `~/.aws`, `/etc/shadow`, `.env`) outside `PROVISO_MCP_EXTRACT_ROOTS`.
   - `proviso doctor --json` reports boolean presence of keys (`BRAVE_API_KEY`, `COURTLISTENER_TOKEN`, etc.) and never outputs credential values.
   - The macOS `curl` TLS fallback passes request headers (API keys included) through a `0600` temp file read with `-H @file` and deleted afterwards, never on argv, where `ps` would show them. A value with a line break inside it is refused as a usage error naming the header, never silently dropped.
   - `proviso` sends **zero** telemetry, crash reports, or usage analytics.
