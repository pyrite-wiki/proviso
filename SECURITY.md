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
   - TCP connections pin validated public IP addresses inside `httpcore.SyncBackend.connect_tcp()` to block DNS-rebinding TOCTOU attacks while preserving TLS SNI validation.
   - HTTP redirects (`follow_redirects=False` manually stepped up to 10 hops) are validated on every hop.
   - Playwright browser escalation enforces `ALLOWED_HOSTS` (plus operator-justified `~/.proviso/allowed_hosts.json`) and attaches a context/page `route("**/*", ...)` network interceptor blocking private-IP, private-DNS, and `file://` subrequests.
   - Local-host overrides apply only when explicitly configured (`PROVISO_ALLOW_PRIVATE_HOSTS=1`) or for the explicit `searxng` local daemon.
2. **Memory & Disk Safety:**
   - Streamed HTTP responses abort as soon as `max_bytes` is exceeded (default 50 MB for `fetch`/`post_json`, 500 MB for bulk archives).
   - ZIP/CSV bulk ingestion streams directly into SQLite transactions with schema/shape validation and NUL-byte rejection.
3. **Filesystem & Credential Hygiene:**
   - MCP `proviso_extract` blocks sensitive dotfiles/directories (`~/.ssh`, `~/.aws`, `/etc/shadow`, `.env`) outside `PROVISO_MCP_EXTRACT_ROOTS`.
   - `proviso doctor --json` reports boolean presence of keys (`BRAVE_API_KEY`, `COURTLISTENER_TOKEN`, etc.) and never outputs credential values.
   - `proviso` sends **zero** telemetry, crash reports, or usage analytics.
