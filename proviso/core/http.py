"""HTTP with blocker detection.

Recognising *which* wall you hit is the difference between a retryable event, a
browser-escalation candidate, and a genuine absence.
"""
from __future__ import annotations

import atexit
import contextlib
import contextvars
from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import threading
import time
from typing import Any, Callable, Protocol, runtime_checkable
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx
import httpx._api as _httpx_api

from .config import is_placeholder_email, load_config
from .env import check_cancelled, env_get, warn_once
from .results import AccessBlocker, Blocker, Coverage, RateLimited

_ORIG_HTTPX_GET = _httpx_api.get
_ORIG_HTTPX_POST = _httpx_api.post
_ORIG_HTTPX_STREAM = _httpx_api.stream

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")
CONTACT_EMAIL_ENV = "PROVISO_CONTACT_EMAIL"
# Kept solely to detect and reject explicitly configured placeholder identities.
DEFAULT_CONTACT_EMAIL = "bob@example.com"

MAX_FETCH_BYTES = 50 * 1024 * 1024
_PRIVATE_ENV = "PROVISO_ALLOW_PRIVATE_HOSTS"


def _clean_header_token(val: str | None) -> str:
    s = (val or "").strip()
    if not s or "\r" in s or "\n" in s:
        return ""
    return s


def _is_placeholder(value: str) -> bool:
    return value.lower() == DEFAULT_CONTACT_EMAIL or is_placeholder_email(value)


def contact_email_info() -> tuple[str, str]:
    """Return `(email, source)` where `source` is `'env'`, `'config'`, or `'unset'`.

    A placeholder address (`bob@example.com`, or any `example.com/.net/.org`,
    `.invalid`, `.test` or `localhost` domain, e.g. the README's `you@example.org`)
    is treated as unset and emits a one-time warning to stderr.
    """
    env_val = _clean_header_token(env_get(CONTACT_EMAIL_ENV))
    if env_val:
        if _is_placeholder(env_val):
            warn_once(
                "http:placeholder-contact-email",
                f"Ignoring placeholder contact email ({env_val}) in {CONTACT_EMAIL_ENV}; "
                "set your real email with `proviso config set contact-email <your-email>` or "
                f"`export {CONTACT_EMAIL_ENV}=<your-email>`.",
            )
        else:
            return env_val, "env"
    cfg_val = _clean_header_token(str(load_config().get("contact_email") or ""))
    if cfg_val:
        if _is_placeholder(cfg_val):
            warn_once(
                "http:placeholder-contact-email",
                f"Ignoring placeholder contact email ({cfg_val}) in config; "
                "set your real email with `proviso config set contact-email <your-email>`.",
            )
        else:
            return cfg_val, "config"
    return "", "unset"


def contact_email() -> str:
    """Return configured contact email (`PROVISO_CONTACT_EMAIL` or config file), or `''` if unset."""
    return contact_email_info()[0]


def sec_contact_configured() -> bool:
    """True when `PROVISO_SEC_UA` (without placeholder) or a non-placeholder contact email is set."""
    return bool(sec_user_agent())


def sec_user_agent() -> str:
    """Return the SEC fair-access User-Agent, or `''` when SEC contact is not configured."""
    explicit = _clean_header_token(env_get("PROVISO_SEC_UA"))
    if explicit:
        if DEFAULT_CONTACT_EMAIL in explicit.lower() or is_placeholder_email(explicit):
            warn_once(
                "http:placeholder-sec-ua",
                f"Ignoring placeholder identity in PROVISO_SEC_UA ({explicit}); "
                "set a real contact email with `proviso config set contact-email <your-email>`, "
                "`export PROVISO_CONTACT_EMAIL=<your-email>`, or a full `PROVISO_SEC_UA`.",
            )
        else:
            return explicit
    email = contact_email()
    if not email:
        return ""
    from proviso import __version__

    return f"proviso/{__version__} (mailto:{email})"


def sec_unconfigured_blocker(query: str, url: str = "") -> AccessBlocker:
    """Return a non-absence `NOT_CONFIGURED` outcome when SEC contact identity is unset."""
    return AccessBlocker(
        query=query,
        coverage=Coverage(queried=["sec"], errored={"sec": "contact-unset"}),
        mechanism=Blocker.NOT_CONFIGURED,
        url=url,
        detail=(
            "SEC EDGAR requires a real contact email in the User-Agent (SEC fair-access policy). "
            "Set one with `proviso config set contact-email <your-email>` or "
            "`export PROVISO_CONTACT_EMAIL=<your-email>` (or a full `PROVISO_SEC_UA`). "
            "Nothing was searched. THIS IS NOT AN ABSENCE."
        ),
    )


def _is_sec_host(url: str) -> bool:
    """True when `url` targets `sec.gov` or any `*.sec.gov` subdomain (EDGAR Archives, EFTS, data)."""
    try:
        host = (urlsplit(str(url or "").strip()).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    return host == "sec.gov" or host.endswith(".sec.gov")


#: The SearXNG daemon's default address when `SEARXNG_URL` is unset
#: (mirrors `engines.searxng.DEFAULT_BASE`).
SEARXNG_DEFAULT_BASE = "http://127.0.0.1:8888"


def _searxng_origin() -> tuple[str, int] | None:
    """`(host, port)` of the operator-configured SearXNG (`SEARXNG_URL`, else the default)."""
    base = (env_get("SEARXNG_URL") or "").strip() or SEARXNG_DEFAULT_BASE
    try:
        _scheme, host, port = _origin_tuple(base)
    except ValueError:
        return None
    return (host, port) if host else None


def _env_private_allowed() -> bool:
    return (env_get(_PRIVATE_ENV) or "").strip().lower() in ("1", "true", "yes")


def _host_is_non_public(host: str, port: int) -> bool:
    """True only when `host` is provably non-public (a private literal or name,
    or a name that resolves to a non-public address). A DNS failure is False."""
    literal = f"[{host}]" if ":" in host else host
    if is_blocked_private_url(f"http://{literal}/")[0]:
        return True
    try:
        _resolve_public_ips(host, port)
    except _SsrfBlockedError:
        return True
    except httpx.ConnectError:
        return False
    return False


def _searxng_exempt(source: str, url: str) -> bool:
    """The `searxng` private-network exemption (#57).

    Granted only when `url` is the host and port of the operator-configured
    `SEARXNG_URL` (default `127.0.0.1:8888`) AND that host is itself
    non-public. A public SearXNG gets the normal guarded path, so a public or
    compromised instance cannot use the exemption to redirect into the private
    network. Callers that use the exemption must also refuse off-origin
    redirects (see `_stream_request(same_origin_only=True)`).
    """
    if source != "searxng" or not url:
        return False
    configured = _searxng_origin()
    if configured is None:
        return False
    try:
        _scheme, host, port = _origin_tuple(url)
    except ValueError:
        return False
    if (host, port) != configured:
        return False
    return _host_is_non_public(host, port)


def _private_hosts_allowed(allow_private: bool = False, *, source: str = "", url: str = "") -> bool:
    """True when a request may target a non-public host.

    Three ways, all explicit: the caller passed `allow_private`; the operator
    set `PROVISO_ALLOW_PRIVATE_HOSTS=1`; or `_searxng_exempt` -- the `searxng`
    source talking to the private SearXNG instance the operator configured.
    A `--base` naming any other private address (which an agent can supply)
    is blocked like every other source.
    """
    if allow_private or _env_private_allowed():
        return True
    return _searxng_exempt(source, url)


def _searxng_same_origin_only(allow_private: bool, source: str, url: str) -> bool:
    """True when private access rests only on the SearXNG exemption, so every
    redirect must stay on the configured origin."""
    return not allow_private and not _env_private_allowed() and _searxng_exempt(source, url)


def _check_same_origin(resp: Any, original_url: str, query: str) -> AccessBlocker | None:
    """For the SearXNG exemption: every hop and the final URL must share `original_url`'s origin."""
    origin = _origin_tuple(original_url)
    candidates = [str(getattr(h, "url", "") or "") for h in (getattr(resp, "history", None) or ())]
    candidates.append(str(getattr(resp, "url", "") or ""))
    for cand in candidates:
        if cand and _origin_tuple(cand) != origin:
            return AccessBlocker(
                query=query, mechanism=Blocker.FORBIDDEN, url=original_url,
                detail=(f"Blocked off-origin redirect from the private SearXNG instance "
                        f"(to {_origin_tuple(cand)[1]!r}); only same-origin redirects are allowed"),
            )
    return None


_CGNAT_V4 = ipaddress.ip_network("100.64.0.0/10")
_SITE_LOCAL_V6 = ipaddress.ip_network("fec0::/10")
_SENSITIVE_REDIRECT_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-subscription-token",
    "api-key",
    "x-auth-token",
})


def _origin_tuple(url: str) -> tuple[str, str, int]:
    p = urlsplit(str(url or "").strip())
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").lower().rstrip(".")
    try:
        port = p.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def _strip_headers_ci(headers: dict[str, str], drop: frozenset[str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in drop}


def _resolve_public_ips(host: str, port: int) -> list[str]:
    """Resolve `host` and validate every returned address is globally routable."""
    literal = host.strip("[]").split("%", 1)[0]
    try:
        lit_ip = ipaddress.ip_address(literal)
    except ValueError:
        lit_ip = None
    if lit_ip is not None:
        # An IP literal needs no lookup (and must not depend on one).
        if _is_disallowed_ip(lit_ip):
            raise _SsrfBlockedError(f"Blocked non-public IP {literal} for {host!r}")
        return [literal]
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise httpx.ConnectError(f"DNS resolution failed for {host!r}: {exc}") from exc
    if not infos:
        raise httpx.ConnectError(f"DNS resolution returned no addresses for {host!r}")

    validated_ips: list[str] = []
    for info in infos:
        raw_addr = info[4][0].split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(raw_addr)
        except ValueError as exc:
            raise _SsrfBlockedError(f"Invalid resolved address {raw_addr!r} for {host!r}") from exc
        if _is_disallowed_ip(ip):
            raise _SsrfBlockedError(
                f"Blocked non-public resolved IP {raw_addr} for {host!r}"
            )
        if raw_addr not in validated_ips:
            validated_ips.append(raw_addr)
    return validated_ips


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True unless `ip` (unwrapping IPv4-mapped IPv6) is globally routable."""
    addr = getattr(ip, "ipv4_mapped", None) or ip
    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_V4:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr in _SITE_LOCAL_V6:
        return True
    return False


def is_blocked_private_url(url: str) -> tuple[bool, str]:
    """Return `(True, reason)` if `url` uses a non-HTTP(S) scheme or targets a
    non-global, loopback, RFC1918 private, CGNAT, link-local/metadata, or internal host."""
    try:
        parsed = urlsplit(str(url or "").strip())
    except ValueError as e:
        return True, f"malformed URL ({e})"
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return True, f"unsupported URL scheme {scheme or '(empty)'!r}"
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return True, "missing hostname"
    if host in ("localhost", "metadata.google.internal", "metadata", "instance-data") or host.endswith(
        (".localhost", ".internal")
    ):
        return True, f"private/local host {host!r} is blocked"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False, ""
    if _is_disallowed_ip(ip):
        return True, f"non-public IP address {host} is blocked"
    return False, ""


class _SsrfBlockedError(httpx.ConnectError):
    """Raised when connect-time resolution hits a non-public IP address."""


class _ResponseTooLargeError(Exception):
    """Raised when streamed response body exceeds `max_bytes`."""


class _SsrfSafeNetworkBackend(httpcore.SyncBackend):
    """Resolve and validate public IPs right before TCP connect to block DNS rebinding."""

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ):
        validated_ips = _resolve_public_ips(host, port)
        deadline = (time.monotonic() + float(timeout)) if timeout is not None else None
        last_exc: Exception | None = None
        for idx, pinned_ip in enumerate(validated_ips):
            attempt_timeout = timeout
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0 and idx > 0:
                    break
                attempt_timeout = max(0.1, remaining)
            try:
                return super().connect_tcp(
                    pinned_ip,
                    port,
                    timeout=attempt_timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
        assert last_exc is not None
        raise last_exc


_CLIENT_LOCK = threading.Lock()
_POOLED_CLIENT: httpx.Client | None = None
_PRIVATE_POOLED_CLIENT: httpx.Client | None = None
_POOLED_ENV_SIG: tuple[str, ...] | None = None
_PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)


def _proxy_env_sig() -> tuple[str, ...]:
    return tuple(os.environ.get(k, "") for k in _PROXY_ENV_KEYS)


def _validate_public_target_for_proxy(url: str) -> None:
    """Enforce SSRF + DNS-rebinding checks before routing via a proxy mount."""
    bad_url, why = is_blocked_private_url(url)
    if bad_url:
        raise _SsrfBlockedError(f"Blocked non-public URL ({why})")
    parsed = urlsplit(str(url or "").strip())
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise _SsrfBlockedError("Blocked non-public URL (missing hostname)")
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise _SsrfBlockedError(f"Blocked non-public URL (invalid port: {exc})") from exc
    port = parsed_port or (443 if (parsed.scheme or "").lower() == "https" else 80)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        _resolve_public_ips(host, port)


_POOL_MAX_CONNECTIONS = 20
_POOL_MAX_KEEPALIVE = 10

_HTTPCORE_EXC_MAP: tuple[tuple[type[Exception], type[Exception]], ...] = (
    (httpcore.ConnectTimeout, httpx.ConnectTimeout),
    (httpcore.ReadTimeout, httpx.ReadTimeout),
    (httpcore.WriteTimeout, httpx.WriteTimeout),
    (httpcore.PoolTimeout, httpx.PoolTimeout),
    (httpcore.TimeoutException, httpx.TimeoutException),
    (httpcore.ConnectError, httpx.ConnectError),
    (httpcore.ReadError, httpx.ReadError),
    (httpcore.WriteError, httpx.WriteError),
    (httpcore.NetworkError, httpx.NetworkError),
    (httpcore.ProxyError, httpx.ProxyError),
    (httpcore.UnsupportedProtocol, httpx.UnsupportedProtocol),
    (httpcore.RemoteProtocolError, httpx.RemoteProtocolError),
    (httpcore.LocalProtocolError, httpx.LocalProtocolError),
    (httpcore.ProtocolError, httpx.ProtocolError),
)


@contextlib.contextmanager
def _map_httpcore_exceptions():
    try:
        yield
    except Exception as exc:
        if isinstance(exc, httpx.HTTPError):
            raise                     # e.g. _SsrfBlockedError from the backend
        for core_t, httpx_t in _HTTPCORE_EXC_MAP:
            if isinstance(exc, core_t):
                raise httpx_t(str(exc)) from exc
        raise


class _GuardedResponseStream(httpx.SyncByteStream):
    def __init__(self, core_stream: Any) -> None:
        self._core_stream = core_stream

    def __iter__(self):
        with _map_httpcore_exceptions():
            yield from self._core_stream

    def close(self) -> None:
        close = getattr(self._core_stream, "close", None)
        if callable(close):
            close()


class _SsrfGuardedTransport(httpx.BaseTransport):
    """Default transport of the pooled client: an `httpcore.ConnectionPool` we
    construct ourselves with `_SsrfSafeNetworkBackend`, behind httpx's public
    `BaseTransport` interface (#57).

    This replaces reaching into `client._transport._pool` after construction,
    which was skipped -- silently -- whenever an `isinstance` check on a
    private attribute failed. Only public httpx and httpcore APIs are used.
    """

    ssrf_guard = True

    def __init__(self) -> None:
        self._pool = httpcore.ConnectionPool(
            ssl_context=httpx.create_ssl_context(),
            max_connections=_POOL_MAX_CONNECTIONS,
            max_keepalive_connections=_POOL_MAX_KEEPALIVE,
            network_backend=_SsrfSafeNetworkBackend(),
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        with _map_httpcore_exceptions():
            resp = self._pool.handle_request(req)
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_GuardedResponseStream(resp.stream),
            extensions=resp.extensions,
        )

    def close(self) -> None:
        self._pool.close()


class SsrfGuardUnavailable(RuntimeError):
    """The DNS-pinning SSRF guard could not be installed or failed its self-test.

    Raised at client construction: proviso refuses to build an unguarded
    pooled client rather than fall back to one silently (#57).
    """


class _PooledClient(httpx.Client):
    """`httpx.Client` that records, as plain attributes, how it was built."""

    ssrf_guard_transport: httpx.BaseTransport | None = None
    proxied: bool = False


def client_uses_proxy(client: Any) -> bool:
    """True when `client` routes some traffic through an environment proxy."""
    return bool(getattr(client, "proxied", False))


def _env_proxy_mounts() -> dict[str, str | None]:
    """Environment proxy routes, derived as httpx derives them, from public stdlib.

    httpx builds proxy mounts from the environment only when no custom
    `transport=` is passed, so with the guarded transport we derive them
    ourselves. `None` means "use the default (guarded) transport".
    """
    from urllib.request import getproxies

    info = getproxies()
    mounts: dict[str, str | None] = {}
    for scheme in ("http", "https", "all"):
        val = info.get(scheme)
        if val:
            mounts[f"{scheme}://"] = val if "://" in val else f"http://{val}"
    for raw in (info.get("no") or "").split(","):
        host = raw.strip()
        if host == "*":
            return {}
        if not host:
            continue
        if "://" in host:
            mounts[host] = None
            continue
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            ip = None
        if isinstance(ip, ipaddress.IPv6Address):
            mounts[f"all://[{ip}]"] = None
        elif ip is not None or host.lower() == "localhost":
            mounts[f"all://{host}"] = None
        else:
            mounts[f"all://*{host}"] = None
    return mounts


_GUARD_PROBE_URL = "http://127.0.0.1:9/proviso-ssrf-guard-selftest"


def _guard_self_test(transport: Any) -> str:
    """Return `''` if `transport` blocks a loopback target before connecting, else why not.

    Sends one request to a loopback literal through the transport. The guard
    must refuse it with `_SsrfBlockedError` at connect time (no DNS lookup,
    no socket). Anything else -- a refused connection, a response -- means
    traffic would leave unguarded.
    """
    if not getattr(transport, "ssrf_guard", False):
        return f"default transport {type(transport).__name__} is not the SSRF-guarded transport"
    try:
        resp = transport.handle_request(httpx.Request("GET", _GUARD_PROBE_URL))
    except _SsrfBlockedError:
        return ""
    except Exception as exc:  # noqa: BLE001 - any other outcome fails the self-test
        return f"loopback probe was not blocked by the guard ({type(exc).__name__}: {exc})"
    with contextlib.suppress(Exception):
        resp.close()
    return f"loopback probe got HTTP {resp.status_code} instead of being blocked"


def _build_pooled_client(*, ssrf_guard: bool) -> httpx.Client:
    limits = httpx.Limits(max_connections=_POOL_MAX_CONNECTIONS,
                          max_keepalive_connections=_POOL_MAX_KEEPALIVE)
    if not ssrf_guard:
        client = _PooledClient(limits=limits, follow_redirects=False)
        client.proxied = bool(_env_proxy_mounts())
        return client
    try:
        guarded = _SsrfGuardedTransport()
    except Exception as exc:
        raise SsrfGuardUnavailable(f"could not build the SSRF-guarded transport: {exc}") from exc
    why = _guard_self_test(guarded)
    if why:
        with contextlib.suppress(Exception):
            guarded.close()
        raise SsrfGuardUnavailable(f"SSRF guard self-test failed: {why}")
    mounts: dict[str, httpx.BaseTransport | None] = {
        pattern: (None if proxy is None else httpx.HTTPTransport(proxy=proxy, limits=limits))
        for pattern, proxy in _env_proxy_mounts().items()
    }
    client = _PooledClient(limits=limits, follow_redirects=False, transport=guarded,
                           mounts=mounts or None)
    client.ssrf_guard_transport = guarded
    client.proxied = any(t is not None for t in mounts.values())
    return client


def ssrf_guard_status() -> tuple[bool, str]:
    """`(active, detail)` for `doctor` and startup checks.

    Builds (or reuses) the pooled client -- which raises `SsrfGuardUnavailable`
    rather than run unguarded -- and re-runs the loopback self-test on the
    transport it actually holds.
    """
    try:
        client = get_pooled_client(allow_private=False)
    except SsrfGuardUnavailable as exc:
        return False, str(exc)
    transport = getattr(client, "ssrf_guard_transport", None)
    if transport is None:
        return False, "pooled client has no SSRF-guarded transport"
    why = _guard_self_test(transport)
    if why:
        return False, why
    detail = "DNS-pinning connect-time guard verified (loopback probe blocked)"
    if client_uses_proxy(client):
        detail += "; proxied routes are pre-checked by resolution (the proxy does its own DNS)"
    return True, detail


def get_pooled_client(*, allow_private: bool = False) -> httpx.Client:
    """Return a shared, connection-pooled `httpx.Client` (SSRF-pinned by default)."""
    global _POOLED_CLIENT, _PRIVATE_POOLED_CLIENT, _POOLED_ENV_SIG
    with _CLIENT_LOCK:
        cur_sig = _proxy_env_sig()
        if _POOLED_ENV_SIG is not None and cur_sig != _POOLED_ENV_SIG:
            for c in (_POOLED_CLIENT, _PRIVATE_POOLED_CLIENT):
                if c is not None and not c.is_closed:
                    try:
                        c.close()
                    except Exception:
                        pass
            _POOLED_CLIENT = None
            _PRIVATE_POOLED_CLIENT = None
            _POOLED_ENV_SIG = None
        if allow_private:
            if _PRIVATE_POOLED_CLIENT is None or _PRIVATE_POOLED_CLIENT.is_closed:
                _PRIVATE_POOLED_CLIENT = _build_pooled_client(ssrf_guard=False)
                _POOLED_ENV_SIG = cur_sig
            return _PRIVATE_POOLED_CLIENT
        if _POOLED_CLIENT is None or _POOLED_CLIENT.is_closed:
            _POOLED_CLIENT = _build_pooled_client(ssrf_guard=True)
            _POOLED_ENV_SIG = cur_sig
        return _POOLED_CLIENT


def _close_pooled_clients() -> None:
    global _POOLED_CLIENT, _PRIVATE_POOLED_CLIENT, _POOLED_ENV_SIG
    for c in (_POOLED_CLIENT, _PRIVATE_POOLED_CLIENT):
        if c is not None and not c.is_closed:
            try:
                c.close()
            except Exception:
                pass
    _POOLED_CLIENT = None
    _PRIVATE_POOLED_CLIENT = None
    _POOLED_ENV_SIG = None


atexit.register(_close_pooled_clients)


@dataclass
class _StreamResponse:
    status_code: int
    content: bytes
    headers: httpx.Headers
    url: str
    encoding: str | None = None
    history: list[Any] = field(default_factory=list)

    @property
    def text(self) -> str:
        enc = self.encoding or "utf-8"
        try:
            return self.content.decode(enc, errors="replace")
        except LookupError:
            return self.content.decode("utf-8", errors="replace")


def _extract_charset(content_type: str | None) -> str | None:
    if not content_type:
        return None
    m = re.search(r"charset=([^\s;\"']+)", content_type, re.I)
    return m.group(1).strip() if m else None


def _stream_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    timeout: float,
    max_bytes: int,
    allow_private: bool,
    json_body: dict[str, Any] | None = None,
    max_redirects: int = 10,
    same_origin_only: bool = False,
) -> _StreamResponse:
    """Execute an HTTP request via the pooled streaming client with manual SSRF-checked redirects.

    `same_origin_only` (set for the SearXNG private exemption) refuses any
    redirect that leaves the origin of `url`.
    """
    client = get_pooled_client(allow_private=allow_private)
    cur_url = url
    cur_method = method
    cur_json = json_body
    cur_headers = dict(headers)
    history: list[Any] = []

    for hop in range(max_redirects + 1):
        check_cancelled()
        if not allow_private and client_uses_proxy(client):
            _validate_public_target_for_proxy(cur_url)
        req_kwargs: dict[str, Any] = {"headers": cur_headers, "timeout": timeout}
        if cur_json is not None and cur_method == "POST":
            req_kwargs["json"] = cur_json
        with client.stream(cur_method, cur_url, **req_kwargs) as r:
            if r.status_code in (301, 302, 303, 307, 308):
                loc = r.headers.get("location") or r.headers.get("Location")
                if not loc:
                    pass
                elif hop >= max_redirects:
                    raise httpx.TooManyRedirects(f"Exceeded {max_redirects} redirects")
                else:
                    next_url = urljoin(str(r.url or cur_url), loc)
                    if same_origin_only and _origin_tuple(next_url) != _origin_tuple(url):
                        raise _SsrfBlockedError(
                            "Blocked off-origin redirect from the private SearXNG instance "
                            f"(to {_origin_tuple(next_url)[1]!r}); only same-origin redirects are allowed"
                        )
                    if not allow_private:
                        bad_redir, why = is_blocked_private_url(next_url)
                        if bad_redir:
                            raise _SsrfBlockedError(f"Blocked redirect to non-public target ({why})")
                    cross_origin = _origin_tuple(next_url) != _origin_tuple(str(r.url or cur_url))
                    if cross_origin:
                        if cur_method == "POST" and r.status_code in (307, 308) and cur_json is not None:
                            raise _SsrfBlockedError(
                                "Blocked cross-origin 307/308 POST redirect with JSON payload"
                            )
                        cur_headers = _strip_headers_ci(cur_headers, _SENSITIVE_REDIRECT_HEADERS)
                    history.append(_StreamResponse(
                        status_code=r.status_code,
                        content=b"",
                        headers=r.headers,
                        url=str(r.url or cur_url),
                    ))
                    cur_url = next_url
                    if r.status_code in (301, 302, 303) and cur_method == "POST":
                        cur_method = "GET"
                        cur_json = None
                        cur_headers = _strip_headers_ci(cur_headers, frozenset({"content-type", "content-length"}))
                    continue

            cl_hdr = r.headers.get("Content-Length") or r.headers.get("content-length")
            if cl_hdr and str(cl_hdr).strip().isdigit() and int(cl_hdr) > max_bytes:
                raise _ResponseTooLargeError(
                    f"Response Content-Length ({cl_hdr} bytes) exceeds {max_bytes // (1024 * 1024)} MB safety cap"
                )

            buf = bytearray()
            chunk_cap = max(1024, min(65536, max_bytes))
            for chunk in r.iter_bytes(chunk_cap):
                check_cancelled()
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise _ResponseTooLargeError(
                        f"Response size (> {max_bytes} bytes) exceeds {max_bytes // (1024 * 1024)} MB safety cap"
                    )
            return _StreamResponse(
                status_code=r.status_code,
                content=bytes(buf),
                headers=r.headers,
                url=str(r.url or cur_url),
                encoding=_extract_charset(r.headers.get("content-type")),
                history=history,
            )
    raise httpx.TooManyRedirects(f"Exceeded {max_redirects} redirects")


def _check_redirect_ssrf(resp: Any, original_url: str, query: str) -> AccessBlocker | None:
    """Verify no redirect hop or final URL landed on a private/loopback target."""
    candidates: list[str] = []
    for hop in getattr(resp, "history", None) or ():
        u = getattr(hop, "url", None)
        if u:
            candidates.append(str(u))
    final_u = getattr(resp, "url", None)
    if final_u:
        candidates.append(str(final_u))
    for cand in candidates:
        bad, why = is_blocked_private_url(cand)
        if bad:
            return AccessBlocker(
                query=query,
                mechanism=Blocker.FORBIDDEN,
                url=original_url,
                detail=f"Blocked redirect to non-public target ({why})",
            )
    return None

# Signatures observed in production 2026-08-19.
# A framework mount point or bundle reference -- evidence the emptiness is a
# shell awaiting hydration, not simply a short page.
_SPA_SHELL = re.compile(
    r'id=["\'](root|app|__next|__nuxt|ember-basic-dropdown-wormhole)["\']'
    r'|<div[^>]+data-reactroot'
    r'|src=["\'][^"\']*(bundle|runtime|polyfills|main)[.-][^"\']*\.js',
    re.I)

# Challenge signatures must match the challenge being MOUNTED, not merely named.
#
# These once matched bare words anywhere in the first 8KB, which is where a
# site-wide <head> lives: a `<script src=".../recaptcha/api.js">` on a court
# search form made a 200 carrying full results report as AccessBlocker, and
# fetch() discards the body on a blocker, so the results were unrecoverable. A
# privacy policy naming its vendors did the same. So did the English noun
# "turnstile" -- transit records are in scope for this corpus.
#
# Same discipline as _SPA_SHELL below: require evidence of the mechanism, not a
# mention of it. Widget containers, the vendor's own challenge host, and the
# interstitial's own copy -- never the vendor name alone.
_SIGNATURES = [
    (re.compile(r'class=["\'][^"\']*cf-turnstile'
                r'|challenges\.cloudflare\.com'
                r'|data-sitekey=["\'][^"\']*["\'][^>]*turnstile', re.I), Blocker.TURNSTILE),
    (re.compile(r"cf-browser-verification|managed challenge|challenge-platform"
                r"|checking your browser before accessing"
                # The interstitial's own copy, as served to OSCN callers with a
                # 200: none of the widget markers above appear in it.
                r"|verifying you are human\. this may take a few seconds"
                r"|needs to review the security of your connection", re.I),
     Blocker.CLOUDFLARE),
    (re.compile(r'class=["\'][^"\']*g-recaptcha'
                r'|www\.google\.com/recaptcha/api2/'
                r'|grecaptcha\.(?:render|execute|enterprise)', re.I), Blocker.RECAPTCHA),
    (re.compile(r'geo\.captcha-delivery\.com|captcha-delivery\.com/'
                r'|\bdatadome\.co\b|js\.datadome\.co|ct\.datadome\.co'
                r'|["\']?dd_cookie|window\.__dd|datadome[-_]?(?:captcha|challenge)', re.I),
     Blocker.DATADOME),
]

#: A challenge page's <title>. Unlike the body signatures this is checked with
#: no prose ceiling: the title is the interstitial naming itself, and a padded
#: challenge page (the OSCN one runs past 3000 visible characters) otherwise
#: skipped every signature and was parsed as a results page with no rows.
_CHALLENGE_TITLE = re.compile(
    r"<title>\s*(?:just a moment\.\.\.|attention required!\s*\|\s*cloudflare)\s*</title>",
    re.I)

#: Imperva/Incapsula. The resource script alone is furniture -- protected sites
#: inject it into pages they DO serve -- so it counts only on a page with no
#: content (see detect_blocker). The incident sentence is the block page itself.
_INCAPSULA_SCRIPT = re.compile(r"/_Incapsula_Resource\?", re.I)
_INCAPSULA_BLOCK = re.compile(
    r"Request unsuccessful\.\s*Incapsula incident ID|"
    r"_Incapsula_Resource\?[^\"'>]*incident_id=", re.I)

#: Akamai's edge refusal: the title, its sentence, and its reference number or
#: error host together. "Access Denied" alone is an English phrase.
_AKAMAI_DENIED = re.compile(
    r"<title>\s*Access Denied\s*</title>.*?You don't have permission to access"
    r".*?(?:Reference\s*(?:&#35;|#)\s*[\w.]+|errors\.edgesuite\.net)", re.I | re.S)

#: Text that survives tag-stripping. A challenge interstitial is mostly widget
#: and little prose; a served record page is the reverse. Cloudflare's "Sorry,
#: you have been blocked" boilerplate alone runs past 1200 chars, which the
#: first cut of this gate did not clear -- and an unrecognised wall is the worse
#: error, because the body then flows downstream as though it were content.
_CHALLENGE_PROSE_MAX = 3000

#: Below this much visible text, a challenge-shaped response carries no content.
#: Deliberately small: the question is "did we get a document or a stub", and a
#: real record page clears this by orders of magnitude. Anything larger starts
#: making judgements about whether a served page is long ENOUGH, which is a
#: different and much less defensible claim.
_SOFT_BLOCK_PROSE_MIN = 200


def _visible_len(body: str) -> int:
    """Length of human-readable text, stripping tags, comments, and script/style blocks.

    Also strips any unclosed trailing `<script|style|noscript>`, `<!-- ...`, or
    partial `<tag ...` cut off at the 8 KB `body[:8000]` slice boundary so
    truncated markup cannot inflate visible text past `_CHALLENGE_PROSE_MAX`.
    """
    stripped = re.sub(r"(?is)<(script|style|noscript)\b.*?</\1>", " ", body)
    stripped = re.sub(r"(?is)<(script|style|noscript)\b[\s\S]*$", " ", stripped)
    stripped = re.sub(r"(?s)<!--.*?-->", " ", stripped)
    stripped = re.sub(r"(?s)<!--[\s\S]*$", " ", stripped)
    stripped = re.sub(r"<[^>]+>", " ", stripped)
    stripped = re.sub(r"<[\s\S]*$", " ", stripped)
    return len(re.sub(r"\s+", " ", stripped).strip())


def detect_blocker(status: int, body: str, headers: dict | None = None) -> Blocker | None:
    # The signature scan is bounded, so measure prose over the SAME slice --
    # judging a page by its whole body while matching only its first 8KB made
    # large pages likelier to be skipped exactly where the scan is already blind.
    head = body[:8000]

    # A soft block: the wall answers with a SHAPE, not a signature.
    #
    # CourtListener turned on an AWS WAF JS-challenge that returns HTTP 202 with
    # a near-empty body and `x-amzn-waf-action: challenge`. It names no vendor in
    # the markup, so every _SIGNATURES pattern misses it, and 202 is a success
    # status -- so the body flowed downstream as content and `extract` printed
    # "the document was read, the terms are not in it" over a fetch that read
    # nothing. Reported 2026-08-28 and again 2026-09-17; the second caller
    # noted the only tell was a `raw ~1 tok` line they happened to have a
    # successful `raw ~54,024 tok` fetch above in scrollback to compare against.
    # That is a false negative manufactured by the tool, which is the single
    # failure this package exists to prevent.
    #
    # Detection is on the pair (challenge-ish response, no content), never on
    # size alone: a legitimately tiny page is common and must stay a Hit.
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    waf_action = hdrs.get("x-amzn-waf-action", "")
    if waf_action:
        return Blocker.AWS_WAF
    if status == 202 and _visible_len(head) < _SOFT_BLOCK_PROSE_MIN:
        # 202 Accepted for a GET of a document is not a normal way to serve a
        # record; paired with no prose it is a challenge handoff.
        return Blocker.AWS_WAF

    # A challenge REPLACES the content. If the page also carries substantive
    # prose, the widget is furniture on a page that served us -- not a wall.
    challenged = None
    if _visible_len(head) <= _CHALLENGE_PROSE_MAX:
        for pattern, mech in _SIGNATURES:
            if pattern.search(head):
                challenged = mech
                break
    if challenged is None and _CHALLENGE_TITLE.search(head):
        challenged = Blocker.CLOUDFLARE
    if challenged is None and (
            _INCAPSULA_BLOCK.search(head)
            or (_INCAPSULA_SCRIPT.search(head)
                and _visible_len(body[:65536]) < _SOFT_BLOCK_PROSE_MIN)):
        challenged = Blocker.IMPERVA
    if challenged is None and _AKAMAI_DENIED.search(head):
        challenged = Blocker.AKAMAI

    # A named mechanism outranks the status. 403 is the NORMAL status for a
    # Cloudflare wall, and only the named mechanisms set escalate_to_browser --
    # so falling through to FORBIDDEN reports a wall a headed browser could pass
    # as a flat refusal, which is the one thing this function exists to prevent.
    if challenged is not None:
        return challenged
    if status == 403:
        return Blocker.FORBIDDEN
    if status == 404:
        return Blocker.NOT_FOUND
    if status == 401:
        return Blocker.AUTH_WALL
    if status >= 500:
        return Blocker.SERVER_ERROR
    # Every other non-2xx is a blocker too. Only 401/403/404/5xx used to be,
    # so a 400 carrying {"detail": "Invalid cursor"} flowed on as content,
    # parsed to zero rows and was certified -- and cached -- as an absence. A
    # source for which some status IS an answer says so (run_source answer_on).
    if not 200 <= status < 300:
        return Blocker.HTTP_STATUS
    # A near-empty body with script tags and no text is an SPA shell.
    #
    # Thresholds are tuned against the shells observed 2026-08-19 (SAM.gov
    # entity detail, SBA DSBS): both were <2KB with a root div and bundle
    # tags. A false positive is not free -- JS_ONLY escalates to a browser,
    # which spends a Playwright launch -- so we additionally require a
    # mount-point or bundle signature rather than trusting size alone. A
    # legitimately small page (a 404 stub, a plain redirect notice) has
    # neither.
    if status == 200 and len(body.strip()) < 2000 and body.count("<script") >= 2 \
       and len(re.sub(r"<[^>]+>", "", body).strip()) < 200 \
       and _SPA_SHELL.search(body):
        return Blocker.JS_ONLY
    return None


#: Hosts whose HTML is Cloudflare-walled but which expose an unblocked machine
#: endpoint. Verified 2026-08-19; both halves matter, so neither is guessed.
#:
#: loc.gov: `/item/<id>/` HTML returns 403 while `/item/<id>/?fo=json` returns
#: 200 with the full catalog record. It is NOT a general bypass -- 
#: `/collections/...?fo=json` is blocked too -- so this is offered as a hint on
#: the blocked path, never as an automatic rewrite.
_JSON_ESCAPE_HATCH = {
    "www.loc.gov": ("loc.gov item pages are Cloudflare-walled, but the catalog "
                    "record is served unblocked at the same URL with `?fo=json` "
                    "(verified on /item/ paths; /collections/ is blocked either way)"),
    "loc.gov": ("loc.gov item pages are Cloudflare-walled, but the catalog record "
                "is served unblocked at the same URL with `?fo=json`"),
}


#: Retry-After, when a 429 carries none (or one we cannot read).
DEFAULT_RETRY_AFTER_S = 60
#: Ceiling on what a Retry-After may impose. The deadline is written to the
#: shared store and refuses every process, so one malformed header (a date in
#: 2099, a count in milliseconds) must not be able to lock a source out
#: indefinitely. A day is the longest window any policy here models.
MAX_RETRY_AFTER_S = 86400


def retry_after_seconds(value, now: float | None = None) -> int:
    """Seconds to wait, from a Retry-After header in either RFC 9110 form.

    `120` (delay-seconds) or `Wed, 21 Oct 2015 07:28:00 GMT` (HTTP-date). The
    date form used to fall through to the 60s default, which is a much shorter
    wait than the one the source asked for. Absent or unreadable gives
    DEFAULT_RETRY_AFTER_S; the result is always within 1..MAX_RETRY_AFTER_S.
    """
    import time as _time
    from email.utils import parsedate_to_datetime

    text = str(value or "").strip()
    seconds: float | None = None
    if re.fullmatch(r"\d+(\.\d+)?", text):
        seconds = float(text)
    elif text:
        try:
            when = parsedate_to_datetime(text)
            if when.tzinfo is None:        # RFC 9110: HTTP-dates are GMT
                from datetime import timezone
                when = when.replace(tzinfo=timezone.utc)
            seconds = when.timestamp() - (_time.time() if now is None else now)
        except (TypeError, ValueError, OverflowError):
            seconds = None
    if seconds is None:
        seconds = DEFAULT_RETRY_AFTER_S
    return int(min(MAX_RETRY_AFTER_S, max(1, -(-seconds // 1))))


@dataclass
class _CurlResponse:
    status_code: int
    content: bytes
    text: str
    headers: dict[str, str]
    url: str = ""
    history: list[Any] = field(default_factory=list)


class CurlHeaderError(ValueError):
    """A request header that cannot be written safely for curl's `-H @file`.

    The message names the header, never its value (which may be a secret).
    """


def _write_curl_header_file(hdrs: dict) -> str | None:
    """Write `hdrs` one per line to a fresh 0600 temp file for curl's `-H @file`.

    Returns the path (the caller deletes it), or None when there are no
    headers. Surrounding whitespace is stripped (an API key read from a file
    often ends in a newline). A CR/LF left INSIDE a name or value would inject
    a second header line, so it raises `CurlHeaderError` naming the header --
    silently dropping it would send the request unauthenticated.
    """
    import tempfile

    lines = []
    for k, v in hdrs.items():
        ks, vs = str(k).strip(), str(v).strip()
        if not ks:
            continue
        if any(c in ks + vs for c in "\r\n"):
            safe_name = ks.replace("\r", "\\r").replace("\n", "\\n")
            raise CurlHeaderError(
                f"request header {safe_name!r} contains a line break inside its "
                "name or value; refusing to send it (fix the configured value)"
            )
        lines.append(f"{ks}: {vs}\n")
    if not lines:
        return None
    fd, path = tempfile.mkstemp(prefix="proviso-curl-hdr-", suffix=".txt")
    try:
        if hasattr(os, "fchmod"):      # mkstemp already creates 0600 on POSIX
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.writelines(lines)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise
    return path


def _curl_verified_fetch(url: str, hdrs: dict, timeout: float, *, binary: bool = False,
                         max_bytes: int = MAX_FETCH_BYTES, allow_private: bool = False):
    """macOS system-trust fallback when httpx hits missing TLS intermediates (AIA).

    TLS certificate verification stays strictly ON (no `-k` / `--insecure`),
    protocols are restricted to HTTP(S), resolved IPs are pinned via
    `--resolve`, and redirects are validated hop-by-hop rather than delegating
    to `curl -L`.
    """
    curl_bin = shutil.which("curl")
    if not curl_bin:
        return None

    cur_url = url
    cur_hdrs = dict(hdrs)
    history: list[Any] = []

    for _hop in range(6):
        parsed = urlsplit(cur_url)
        scheme = (parsed.scheme or "https").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port or (443 if scheme == "https" else 80)
        resolve_args: list[str] = []
        if not allow_private:
            bad_url, why = is_blocked_private_url(cur_url)
            if bad_url:
                raise _SsrfBlockedError(f"Blocked non-public URL ({why})")
            if host:
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    ips = _resolve_public_ips(host, port)
                    resolve_args = ["--resolve", f"{host}:{port}:{ips[0]}"]

        cmd = [
            curl_bin, "-sS", "-i",
            "--proto", "=https,http",
            "--proto-redir", "=https,http",
            "--max-filesize", str(max_bytes),
            "--max-time", str(max(1, int(timeout))),
            *resolve_args,
        ]
        # Headers (API keys among them) go through a 0600 temp file read with
        # `-H @file`, never argv: argv is world-readable via `ps` (#58).
        hdr_path = _write_curl_header_file(cur_hdrs)
        if hdr_path is not None:
            cmd.extend(["-H", f"@{hdr_path}"])
        cmd.extend(["--", cur_url])
        try:
            proc = subprocess.run(cmd, capture_output=True)
        except OSError:
            return None
        finally:
            if hdr_path is not None:
                with contextlib.suppress(OSError):
                    os.unlink(hdr_path)
        if proc.returncode != 0:
            return None
        raw_out = proc.stdout
        hdr_block: list[str] = []
        body_bytes = b""
        status = 0
        for _ in range(5):
            sep_rn = raw_out.find(b"\r\n\r\n")
            sep_n = raw_out.find(b"\n\n")
            if sep_rn >= 0 and (sep_n < 0 or sep_rn < sep_n):
                sep, sep_len = sep_rn, 4
            elif sep_n >= 0:
                sep, sep_len = sep_n, 2
            else:
                return None
            hdr_block = raw_out[:sep].decode("iso-8859-1", errors="replace").splitlines()
            body_bytes = raw_out[sep + sep_len:]
            if not hdr_block:
                return None
            status_parts = hdr_block[0].split(None, 2)
            try:
                status = int(status_parts[1])
            except (IndexError, ValueError):
                return None
            is_intermediate = (
                (100 <= status < 200)
                or (status == 200 and "connection established" in hdr_block[0].lower())
            )
            trimmed_body = body_bytes.lstrip(b"\r\n")
            if is_intermediate and trimmed_body.startswith(b"HTTP/"):
                raw_out = trimmed_body
                continue
            break
        if len(body_bytes) > max_bytes:
            raise _ResponseTooLargeError(
                f"Response size ({len(body_bytes)} bytes) exceeds {max_bytes // (1024 * 1024)} MB safety cap"
            )
        resp_hdrs: dict[str, str] = {}
        for ln in hdr_block[1:]:
            if ":" in ln:
                hk, hv = ln.split(":", 1)
                resp_hdrs[hk.strip().lower()] = hv.strip()

        if status in (301, 302, 303, 307, 308) and resp_hdrs.get("location"):
            next_url = urljoin(cur_url, resp_hdrs["location"])
            if not allow_private:
                bad_redir, why = is_blocked_private_url(next_url)
                if bad_redir:
                    raise _SsrfBlockedError(f"Blocked redirect to non-public target ({why})")
            if _origin_tuple(next_url) != _origin_tuple(cur_url):
                cur_hdrs = _strip_headers_ci(cur_hdrs, _SENSITIVE_REDIRECT_HEADERS)
            history.append(_CurlResponse(status_code=status, content=b"", text="", headers=resp_hdrs, url=cur_url))
            cur_url = next_url
            continue

        return _CurlResponse(
            status_code=status,
            content=body_bytes,
            text="" if binary else body_bytes.decode("utf-8", errors="replace"),
            headers=resp_hdrs,
            url=cur_url,
        )
    return None


RequestCallable = Callable[..., tuple[Any, AccessBlocker | RateLimited | None]]


@runtime_checkable
class Transport(Protocol):
    """Injectable outbound HTTP/bulk transport preserving SSRF and blocker semantics."""

    def get(
        self,
        url: str,
        *,
        source: str,
        query: str = "",
        timeout: float = 45.0,
        headers: dict[str, str] | None = None,
        binary: bool = False,
        allow_private: bool = False,
        max_bytes: int = MAX_FETCH_BYTES,
    ) -> tuple[str | bytes | None, AccessBlocker | RateLimited | None]: ...

    def post_json(
        self,
        url: str,
        payload: dict[str, Any],
        *,
        source: str,
        query: str = "",
        headers: dict[str, str] | None = None,
        timeout: float = 45.0,
        allow_private: bool = False,
        max_bytes: int = MAX_FETCH_BYTES,
    ) -> tuple[str | None, AccessBlocker | RateLimited | None]: ...

    def download_file(
        self,
        url: str,
        dest: Path,
        *,
        source: str,
        query: str,
        timeout: float = 180.0,
        force: bool = False,
        max_bytes: int = 500 * 1024 * 1024,
    ) -> tuple[Path | None, Any]: ...


class HttpTransport:
    """Default pooled, DNS-pinning, SSRF-safe transport delegating to core http/bulk."""

    def get(self, url: str, **kwargs: Any) -> tuple[str | bytes | None, AccessBlocker | RateLimited | None]:
        with use_transport(None):
            return fetch(url, **kwargs)

    def post_json(
        self, url: str, payload: dict[str, Any], **kwargs: Any
    ) -> tuple[str | None, AccessBlocker | RateLimited | None]:
        with use_transport(None):
            return post_json(url, payload, **kwargs)

    def download_file(self, url: str, dest: Path, **kwargs: Any) -> tuple[Path | None, Any]:
        from .bulk import download_bulk_file
        with use_transport(None):
            return download_bulk_file(url, dest, **kwargs)


DEFAULT_TRANSPORT = HttpTransport()
_ACTIVE_TRANSPORT: contextvars.ContextVar[Transport | None] = contextvars.ContextVar(
    "proviso_active_transport", default=None
)


def active_transport() -> Transport | None:
    """Return the active context-local Transport override, if any."""
    return _ACTIVE_TRANSPORT.get()


@contextlib.contextmanager
def use_transport(transport: Transport | None):
    """Bind a thread/context-local Transport override for `fetch`, `post_json`, and `download_bulk_file`."""
    tok = _ACTIVE_TRANSPORT.set(transport)
    try:
        yield transport
    finally:
        _ACTIVE_TRANSPORT.reset(tok)


def fetch(url: str, *, source: str, query: str = "", timeout: float = 45.0,
          headers: dict | None = None, binary: bool = False,
          allow_private: bool = False, max_bytes: int = MAX_FETCH_BYTES):
    """Return (payload, outcome_or_None).

    On a block, payload is None and outcome is an AccessBlocker carrying the
    named mechanism and whether a browser could plausibly get past it.
    """
    check_cancelled()
    if _is_sec_host(url) and not sec_contact_configured():
        return None, sec_unconfigured_blocker(query or url, url)
    active_t = _ACTIVE_TRANSPORT.get()
    if active_t is not None and active_t is not DEFAULT_TRANSPORT:
        return active_t.get(
            url,
            source=source,
            query=query,
            timeout=timeout,
            headers=headers,
            binary=binary,
            allow_private=allow_private,
            max_bytes=max_bytes,
        )
    priv_allowed = _private_hosts_allowed(allow_private, source=source, url=url)
    same_origin = _searxng_same_origin_only(allow_private, source, url)
    if not priv_allowed:
        bad_url, reason = is_blocked_private_url(url)
        if bad_url:
            return None, AccessBlocker(
                query=query,
                mechanism=Blocker.FORBIDDEN,
                url=url,
                detail=f"Blocked non-public URL ({reason})",
            )

    default_ua = sec_user_agent() if _is_sec_host(url) else UA
    hdrs = {"User-Agent": default_ua, "Accept-Language": "en-US,en;q=0.9"}
    hdrs.update(headers or {})
    hdrs = {k: v for k, v in hdrs.items() if v is not None}
    try:
        if httpx.get is not _ORIG_HTTPX_GET:
            r = httpx.get(url, headers=hdrs, timeout=timeout, follow_redirects=True)
        else:
            r = _stream_request(
                "GET",
                url,
                headers=hdrs,
                timeout=timeout,
                max_bytes=max_bytes,
                allow_private=priv_allowed,
                same_origin_only=same_origin,
            )
    except SsrfGuardUnavailable as e:
        return None, AccessBlocker(query=query, mechanism=Blocker.FORBIDDEN, url=url,
                                   detail=f"Refusing to send unguarded: {e}")
    except _SsrfBlockedError as e:
        return None, AccessBlocker(query=query, mechanism=Blocker.FORBIDDEN, url=url, detail=str(e))
    except _ResponseTooLargeError as e:
        return None, AccessBlocker(query=query, mechanism=Blocker.SERVER_ERROR, url=url, detail=str(e))
    except httpx.ConnectError as e:
        msg = str(e)
        r = None
        # Not for the SearXNG exemption: curl's hop-by-hop redirects are not
        # same-origin-checked, and a private instance has no AIA gap to bridge.
        if (not same_origin and "CERTIFICATE_VERIFY_FAILED" in msg
                and "unable to get local issuer certificate" in msg):
            try:
                r = _curl_verified_fetch(
                    url, hdrs, timeout, binary=binary, max_bytes=max_bytes, allow_private=priv_allowed,
                )
            except _SsrfBlockedError as ssrf_err:
                return None, AccessBlocker(query=query, mechanism=Blocker.FORBIDDEN, url=url, detail=str(ssrf_err))
            except CurlHeaderError as hdr_err:
                return None, AccessBlocker(
                    query=query,
                    coverage=Coverage(queried=[source], errored={source: "bad-header"}),
                    mechanism=Blocker.USAGE_ERROR, url=url,
                    detail=f"{hdr_err}. Nothing was searched. THIS IS NOT AN ABSENCE.")
            except _ResponseTooLargeError as size_err:
                return None, AccessBlocker(query=query, mechanism=Blocker.SERVER_ERROR, url=url, detail=str(size_err))
            except httpx.ConnectError as dns_err:
                msg = str(dns_err)
                r = None
        if r is None:
            return None, AccessBlocker(
                query=query,
                coverage=Coverage(queried=[source], errored={source: "network"}),
                mechanism=Blocker.NETWORK,
                url=url,
                detail=msg,
            )
    except httpx.NetworkError as e:
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "network"}),
            mechanism=Blocker.NETWORK,
            url=url,
            detail=str(e),
        )
    except httpx.TimeoutException as e:
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "timeout"}),
            mechanism=Blocker.TIMEOUT,
            url=url,
            detail=f"timeout: {e}",
        )
    except httpx.HTTPError as e:
        return None, AccessBlocker(query=query, mechanism=Blocker.SERVER_ERROR,
                                   url=url, detail=str(e))

    if not priv_allowed:
        redir_blk = _check_redirect_ssrf(r, url, query)
        if redir_blk is not None:
            return None, redir_blk
    elif same_origin:
        redir_blk = _check_same_origin(r, url, query)
        if redir_blk is not None:
            return None, redir_blk

    raw_headers = dict(getattr(r, "headers", None) or {})
    r_headers = {str(k).lower(): v for k, v in raw_headers.items()}
    cl_hdr = r_headers.get("content-length")
    if cl_hdr and str(cl_hdr).strip().isdigit() and int(cl_hdr) > max_bytes:
        return None, AccessBlocker(
            query=query,
            mechanism=Blocker.SERVER_ERROR,
            url=url,
            detail=f"Response Content-Length ({cl_hdr} bytes) exceeds {max_bytes // (1024 * 1024)} MB safety cap",
        )
    raw_bytes = getattr(r, "content", None)
    if isinstance(raw_bytes, (bytes, bytearray)) and len(raw_bytes) > max_bytes:
        return None, AccessBlocker(
            query=query,
            mechanism=Blocker.SERVER_ERROR,
            url=url,
            detail=f"Response size ({len(raw_bytes)} bytes) exceeds {max_bytes // (1024 * 1024)} MB safety cap",
        )

    if r.status_code == 429:
        # The caller's limiter.note_outcome() writes this to the shared store,
        # so the next process's reservation is refused instead of repeating
        # the request. The detail must keep starting "HTTP 429": that is how
        # note_outcome tells a 429 from the timeout above.
        return None, RateLimited(query=query, source=source,
                                 retry_after_s=retry_after_seconds(r_headers.get("retry-after")),
                                 detail="HTTP 429")

    text = ""
    if not binary:
        raw_text = getattr(r, "text", None)
        if raw_text is not None:
            text = raw_text
        elif isinstance(raw_bytes, (bytes, bytearray)):
            text = bytes(raw_bytes).decode("utf-8", errors="replace")
        elif callable(getattr(r, "json", None)):
            import json as _json
            text = _json.dumps(r.json())
    # Headers are part of the evidence. The AWS WAF challenge announces itself
    # ONLY in `x-amzn-waf-action` -- the body it serves is empty and anonymous --
    # so discarding headers here is what let a soft block read as a document.
    mech = detect_blocker(r.status_code, text if not binary else "", raw_headers)
    if mech:
        # Name a known machine-readable route rather than letting a worker
        # rediscover it. One found the loc.gov JSON endpoint by hand after the
        # HTML 403'd, which is a good instinct and a wasted pass.
        from urllib.parse import urlsplit as _us
        hint = _JSON_ESCAPE_HATCH.get((_us(url).hostname or "").lower(), "")
        detail = f"HTTP {r.status_code}"
        if mech is Blocker.AWS_WAF:
            # The worker who hit this had the right instinct and still spent
            # several calls getting to it. Say the next move.
            detail += (" -- soft block: challenge response carried no document. "
                       "The session may be gated site-wide, not just this URL. "
                       "RETRY WITH --browser.")
        if hint and "fo=json" not in url:
            detail += f". TRY: {hint}"
        return None, AccessBlocker(query=query, mechanism=mech, url=url,
                                   detail=detail)
    return (getattr(r, "content", b"") if binary else text), None


def post_json(
    url: str,
    payload: dict[str, Any],
    *,
    source: str,
    query: str = "",
    headers: dict[str, str] | None = None,
    timeout: float = 45.0,
    allow_private: bool = False,
    max_bytes: int = MAX_FETCH_BYTES,
) -> tuple[str | None, AccessBlocker | RateLimited | None]:
    """POST JSON with `core/http.py`-compatible blocker & 429 semantics."""
    check_cancelled()
    if _is_sec_host(url) and not sec_contact_configured():
        return None, sec_unconfigured_blocker(query or url, url)
    active_t = _ACTIVE_TRANSPORT.get()
    if active_t is not None and active_t is not DEFAULT_TRANSPORT:
        return active_t.post_json(
            url,
            payload,
            source=source,
            query=query,
            headers=headers,
            timeout=timeout,
            allow_private=allow_private,
            max_bytes=max_bytes,
        )
    priv_allowed = _private_hosts_allowed(allow_private, source=source, url=url)
    same_origin = _searxng_same_origin_only(allow_private, source, url)
    if not priv_allowed:
        bad_url, reason = is_blocked_private_url(url)
        if bad_url:
            return None, AccessBlocker(
                query=query,
                mechanism=Blocker.FORBIDDEN,
                url=url,
                detail=f"Blocked non-public URL ({reason})",
            )
    post_hdrs: dict[str, str] = {
        "User-Agent": sec_user_agent() if _is_sec_host(url) else UA,
    }
    post_hdrs.update(headers or {})
    try:
        if httpx.post is not _ORIG_HTTPX_POST:
            r = httpx.post(
                url,
                json=payload,
                headers=post_hdrs,
                timeout=timeout,
                follow_redirects=True,
            )
        else:
            r = _stream_request(
                "POST",
                url,
                headers=post_hdrs,
                timeout=timeout,
                max_bytes=max_bytes,
                allow_private=priv_allowed,
                json_body=payload,
                same_origin_only=same_origin,
            )
    except SsrfGuardUnavailable as e:
        return None, AccessBlocker(query=query, mechanism=Blocker.FORBIDDEN, url=url,
                                   detail=f"Refusing to send unguarded: {e}")
    except _SsrfBlockedError as e:
        return None, AccessBlocker(query=query, mechanism=Blocker.FORBIDDEN, url=url, detail=str(e))
    except _ResponseTooLargeError as e:
        return None, AccessBlocker(query=query, mechanism=Blocker.SERVER_ERROR, url=url, detail=str(e))
    except httpx.NetworkError as e:
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "network"}),
            mechanism=Blocker.NETWORK,
            url=url,
            detail=str(e),
        )
    except httpx.TimeoutException as e:
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "timeout"}),
            mechanism=Blocker.TIMEOUT,
            url=url,
            detail=f"timeout: {e}",
        )
    except httpx.HTTPError as e:
        return None, AccessBlocker(
            query=query,
            mechanism=Blocker.SERVER_ERROR,
            url=url,
            detail=str(e),
        )

    if not priv_allowed:
        redir_blk = _check_redirect_ssrf(r, url, query)
        if redir_blk is not None:
            return None, redir_blk
    elif same_origin:
        redir_blk = _check_same_origin(r, url, query)
        if redir_blk is not None:
            return None, redir_blk

    raw_bytes = getattr(r, "content", None)
    if isinstance(raw_bytes, (bytes, bytearray)) and len(raw_bytes) > max_bytes:
        return None, AccessBlocker(
            query=query,
            mechanism=Blocker.SERVER_ERROR,
            url=url,
            detail=f"Response size ({len(raw_bytes)} bytes) exceeds {max_bytes // (1024 * 1024)} MB safety cap",
        )

    raw_headers = dict(getattr(r, "headers", None) or {})
    r_headers = {str(k).lower(): v for k, v in raw_headers.items()}
    if r.status_code == 429:
        return None, RateLimited(
            query=query,
            source=source,
            retry_after_s=retry_after_seconds(r_headers.get("retry-after")),
            detail="HTTP 429",
        )

    raw_text = getattr(r, "text", None)
    if raw_text is None:
        if isinstance(raw_bytes, (bytes, bytearray)):
            raw_text = bytes(raw_bytes).decode("utf-8", errors="replace")
        elif callable(getattr(r, "json", None)):
            import json as _json
            raw_text = _json.dumps(r.json())
        else:
            raw_text = ""

    mech = detect_blocker(r.status_code, raw_text, raw_headers)
    if mech:
        return None, AccessBlocker(
            query=query,
            mechanism=mech,
            url=url,
            detail=f"HTTP {r.status_code}",
        )
    return raw_text, None
