"""Zero-daemon general web search client (`proviso web`).

Replaces a local SearXNG daemon as the default `web` backend while preserving
SearXNG as an explicit opt-in override (`--provider searxng`, `--base`, or
`$SEARXNG_URL`).

Provider resolution (`--provider auto`, the default):
  1. Explicit `--base` or `$SEARXNG_URL` -> delegates to ``engines.searxng``.
  2. `$BRAVE_API_KEY`                    -> Brave Web Search REST API.
  3. `$SERPER_API_KEY`                   -> Serper Google Search REST API.
  4. `$TAVILY_API_KEY`                   -> Tavily Search REST API.
  5. Otherwise (zero-config default)     -> Mwmbl keyless JSON API.

Mwmbl returns a bare JSON list `[]` on zero hits. Because Mwmbl is a small
community index that misses most mainstream news, trade press, and government
pages, `_parse_mwmbl` raises `_MwmblVerifiedEmpty` on a live-verified `[]` so
`web.search` downgrades to incomplete coverage (`RateLimited`) instead of
certifying a general-web `VerifiedAbsence` (#27). When Mwmbl returns `[]` and
the `s=wikipedia` control query fails, it still raises `ValueError` so degraded
responses become `AccessBlocker`.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any
from urllib.parse import urlencode


from ..core.env import env_get
from ..core.extract import strip_html_tags
from ..core.http import fetch, post_json
from ..core.limits import Limiter
from ..core.registry import spec_bounds
from ..core.results import (
    AccessBlocker,
    Blocker,
    Coverage,
    Outcome,
    RateLimited,
    Result,
)
from ..core.source import RecognizedEmpty, run_source
from ..core.store import Store, normalize_url, open_store

SOURCE = "web"

MWMBL_URL = "https://api.mwmbl.org/api/v1/search/"
BRAVE_URL = "https://api.search.brave.com/res/v1/web/search"
SERPER_URL = "https://google.serper.dev/search"
TAVILY_URL = "https://api.tavily.com/search"

PROVIDERS = ("auto", "mwmbl", "brave", "serper", "tavily", "searxng")
_KEY_ENV: dict[str, str] = {
    "brave": "BRAVE_API_KEY",
    "serper": "SERPER_API_KEY",
    "tavily": "TAVILY_API_KEY",
}
_PROVIDER_URL: dict[str, str] = {
    "mwmbl": MWMBL_URL,
    "brave": BRAVE_URL,
    "serper": SERPER_URL,
    "tavily": TAVILY_URL,
}

CORPUS, NOT_SEARCHED, STANDING_CAVEATS = spec_bounds(
    SOURCE,
    corpus="General web search (zero-daemon keyless Mwmbl default; optional Brave/Serper/Tavily keys or SearXNG override).",
    not_searched=(
        "paywalled or login-walled sites",
        "deep-web databases not indexed by general web engines (PACER, state SOS postbacks)",
    ),
    caveats=(
        "Upstream web engines largely ignore quoted phrases; result sets are fuzzy and totals are not countable.",
    ),
)

MWMBL_COVERAGE_CAVEAT = (
    "Keyless Mwmbl coverage is smaller than commercial indices; configure "
    "BRAVE_API_KEY, SERPER_API_KEY, TAVILY_API_KEY, or SEARXNG_URL if needed."
)


def _caveats_for_provider(prov: str) -> list[str]:
    """Return runtime caveats scoped to the active web provider."""
    caveats = list(STANDING_CAVEATS)
    if prov == "mwmbl":
        caveats.append(MWMBL_COVERAGE_CAVEAT)
    caveats.append(f"Active web provider: {prov}.")
    return caveats


def _key_file(provider: str) -> str:
    """Path of the optional key file for a keyed provider: <config>/<provider>/api_key."""
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, provider, "api_key")


def _provider_key(provider: str) -> str:
    """The provider's API key: the environment first, then a file.

    The file exists for the same reason as CourtListener's token file: a key
    exported from a shell profile reaches login shells only, and agent tool
    shells, cron and cloud setup scripts start without it.
    """
    env_var = _KEY_ENV[provider]
    key = (env_get(env_var) or "").strip()
    if key:
        return key
    try:
        with open(_key_file(provider), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


_FRESHNESS_RE = re.compile(r"^(pd|pw|pm|py|\d{4}-\d{2}-\d{2}to\d{4}-\d{2}-\d{2})$")


def _check_freshness(freshness: str | None) -> str | None:
    """Brave's freshness: pd, pw, pm, py, or a YYYY-MM-DDtoYYYY-MM-DD range."""
    if freshness is None or not str(freshness).strip():
        return None
    f = str(freshness).strip()
    if not _FRESHNESS_RE.match(f):
        raise ValueError(
            f"freshness {freshness!r} must be pd, pw, pm, py or YYYY-MM-DDtoYYYY-MM-DD"
        )
    return f


def _goggle_values(goggles: list[str] | str | None, *, allow_files: bool = True) -> list[str]:
    """Up to three goggles: a URL, an inline definition, or a local file whose text is sent inline."""
    if isinstance(goggles, str):
        items = [goggles]
    else:
        items = list(goggles or [])
    out: list[str] = []
    for g in items:
        g = (g or "").strip()
        if not g:
            continue
        if not g.startswith(("http://", "https://")):
            path = os.path.expanduser(g)
            looks_like_path = (
                g.lower().endswith(".goggle")
                or (
                    not any(ch in g for ch in ("$", "!", "\n"))
                    and (os.path.sep in g or g.startswith(("~", ".")))
                )
            )
            if os.path.isfile(path) or (not allow_files and looks_like_path):
                if not allow_files:
                    raise ValueError(
                        "Local .goggle file paths are disabled over MCP; pass an https:// URL or inline goggle rules"
                    )
                with open(path, encoding="utf-8") as fh:
                    lines = [ln.rstrip() for ln in fh if ln.strip() and not ln.lstrip().startswith("!")]
                g = "\n".join(lines)
        out.append(g)
    if len(out) > 3:
        raise ValueError("Brave accepts at most 3 goggles per query")
    return out


def resolve_provider(provider: str = "auto", base: str | None = None) -> str:
    """Resolve which backend fulfills a `web` search call."""
    prov = (provider or "auto").strip().lower()
    if prov != "auto":
        if prov not in PROVIDERS:
            raise ValueError(
                f"Unknown web provider {provider!r}; expected one of {', '.join(PROVIDERS)}"
            )
        return prov
    if (base or "").strip() or (env_get("SEARXNG_URL") or "").strip():
        return "searxng"
    for candidate in ("brave", "serper", "tavily"):
        if _provider_key(candidate):
            return candidate
    return "mwmbl"


def _flatten_mwmbl_spans(val: Any) -> str:
    """Flatten Mwmbl highlight span arrays (`[{"value": ..., "is_bold": ...}]`) into text."""
    if isinstance(val, str):
        return val.strip()
    if isinstance(val, list):
        parts: list[str] = []
        for item in val:
            if isinstance(item, dict):
                parts.append(str(item.get("value") or ""))
            elif item is not None:
                parts.append(str(item))
        return "".join(parts).strip()
    return str(val).strip() if val is not None else ""


def _dedup_results(rows: list[Result], limit: int) -> list[Result]:
    out: list[Result] = []
    seen: set[str] = set()
    cap = max(1, int(limit))
    for item in rows:
        key = normalize_url(item.url)
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(item)
        if len(out) >= cap:
            break
    return out


def _verify_mwmbl_available(query: str, *, limiter: Limiter | None = None) -> bool:
    """Confirm Mwmbl is returning live search rows before classifying bare `[]`."""
    if limiter is not None:
        allowed, _, _ = limiter.reserve("web")
        if not allowed:
            return False
    ctrl = "python" if query.strip().lower() == "wikipedia" else "wikipedia"
    ctrl_url = f"{MWMBL_URL}?{urlencode({'s': ctrl})}"
    body, blocked = fetch(ctrl_url, source=SOURCE, query=f"ctrl:{ctrl}")
    if limiter is not None:
        limiter.note_outcome("web", blocked)
    if blocked is not None or not body:
        return False
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return False
    return (
        isinstance(data, list)
        and len(data) > 0
        and isinstance(data[0], dict)
        and bool(data[0].get("url"))
    )


class _MwmblVerifiedEmpty(Exception):
    """Mwmbl answered cleanly with `[]`, but cannot certify general-web absence."""


def _parse_mwmbl(
    body: str,
    *,
    limit: int = 25,
    verify_empty_fn=None,
) -> list[Result]:
    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        raise ValueError(f"Mwmbl returned non-JSON: {e}") from e

    if not isinstance(data, list):
        raise ValueError(f"Mwmbl returned unexpected JSON type {type(data).__name__}")

    if len(data) == 0:
        if verify_empty_fn is not None and verify_empty_fn():
            raise _MwmblVerifiedEmpty()
        raise ValueError("Mwmbl returned bare [] without availability verification")

    valid_rows = [r for r in data if isinstance(r, dict) and str(r.get("url") or "").strip()]
    if not valid_rows:
        raise ValueError("Mwmbl rows missing expected 'url' field")

    parsed = [
        Result(
            url=str(r["url"]).strip(),
            title=strip_html_tags(_flatten_mwmbl_spans(r.get("title"))),
            snippet=strip_html_tags(_flatten_mwmbl_spans(r.get("extract"))),
            source=SOURCE,
            engines=["mwmbl"],
            index_origin=["mwmbl"],
            meta={
                "provider": "mwmbl",
                "upstream": str(r.get("source") or "mwmbl"),
            },
        )
        for r in valid_rows
    ]
    return _dedup_results(parsed, limit)


def _parse_brave(body: str, *, limit: int = 25) -> list[Result]:
    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        raise ValueError(f"Brave Search returned non-JSON: {e}") from e

    if not isinstance(data, dict):
        raise ValueError(f"Brave Search returned unexpected JSON type {type(data).__name__}")

    web_obj = data.get("web")
    if isinstance(web_obj, dict) and isinstance(web_obj.get("results"), list):
        rows = web_obj["results"]
    elif data.get("type") == "search" and isinstance(data.get("query"), dict) and web_obj is None:
        return RecognizedEmpty("brave: search with no web results")
    else:
        raise ValueError("Brave Search payload missing expected 'web.results' list")

    if len(rows) == 0:
        return RecognizedEmpty("brave: web.results=[]")

    valid_rows = [r for r in rows if isinstance(r, dict) and str(r.get("url") or "").strip()]
    if not valid_rows:
        raise ValueError("Brave Search rows missing expected 'url' field")

    parsed = [
        Result(
            url=str(r["url"]).strip(),
            title=strip_html_tags(str(r.get("title") or "")),
            snippet=strip_html_tags(str(r.get("description") or "")),
            source=SOURCE,
            engines=["brave"],
            index_origin=["brave"],
            meta={
                "provider": "brave",
                "age": str(r.get("age") or "").strip(),
            },
        )
        for r in valid_rows
    ]
    return _dedup_results(parsed, limit)


def _parse_serper(body: str, *, limit: int = 25) -> list[Result]:
    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        raise ValueError(f"Serper returned non-JSON: {e}") from e

    if not isinstance(data, dict) or not isinstance(data.get("organic"), list):
        raise ValueError("Serper payload missing expected 'organic' list")

    rows = data["organic"]
    if len(rows) == 0:
        return RecognizedEmpty("serper: organic=[]")

    valid_rows = [r for r in rows if isinstance(r, dict) and str(r.get("link") or "").strip()]
    if not valid_rows:
        raise ValueError("Serper rows missing expected 'link' field")

    parsed = [
        Result(
            url=str(r["link"]).strip(),
            title=strip_html_tags(str(r.get("title") or "")),
            snippet=strip_html_tags(str(r.get("snippet") or "")),
            source=SOURCE,
            engines=["serper"],
            index_origin=["google-serper"],
            meta={
                "provider": "serper",
                "position": r.get("position"),
                "date": str(r.get("date") or "").strip(),
            },
        )
        for r in valid_rows
    ]
    return _dedup_results(parsed, limit)


def _parse_tavily(body: str, *, limit: int = 25) -> list[Result]:
    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        raise ValueError(f"Tavily returned non-JSON: {e}") from e

    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("Tavily payload missing expected 'results' list")

    rows = data["results"]
    if len(rows) == 0:
        return RecognizedEmpty("tavily: results=[]")

    valid_rows = [r for r in rows if isinstance(r, dict) and str(r.get("url") or "").strip()]
    if not valid_rows:
        raise ValueError("Tavily rows missing expected 'url' field")

    parsed = [
        Result(
            url=str(r["url"]).strip(),
            title=strip_html_tags(str(r.get("title") or "")),
            snippet=strip_html_tags(str(r.get("content") or "")),
            source=SOURCE,
            engines=["tavily"],
            index_origin=["tavily"],
            score=float(r.get("score") or 0.0),
            meta={
                "provider": "tavily",
                "published_date": str(r.get("published_date") or "").strip(),
            },
        )
        for r in valid_rows
    ]
    return _dedup_results(parsed, limit)


def _post_json(
    url: str,
    payload: dict[str, Any],
    *,
    source: str,
    query: str = "",
    headers: dict[str, str] | None = None,
    timeout: float = 45.0,
) -> tuple[str | None, Outcome | None]:
    """POST JSON with `core/http.py`-compatible blocker & 429 semantics."""
    return post_json(
        url,
        payload,
        source=source,
        query=query,
        headers=headers,
        timeout=timeout,
    )


def _get_text(
    url: str,
    *,
    source: str,
    query: str = "",
    headers: dict[str, str] | None = None,
) -> tuple[str | None, Outcome | None]:
    """Delegate GETs through this module's `fetch` reference."""
    return fetch(url, source=source, query=query, headers=headers)


def search(
    query: str,
    categories: str = "general",
    pageno: int = 1,
    base: str | None = None,
    store: Store | None = None,
    limiter: Limiter | None = None,
    use_cache: bool = True,
    *,
    provider: str = "auto",
    limit: int = 25,
    freshness: str | None = None,
    goggles: list[str] | str | None = None,
    allow_goggle_files: bool = True,
) -> Outcome:
    """Search the general web without requiring any background daemon.

    Uses keyless Mwmbl by default, commercial REST APIs when configured via env
    vars (`BRAVE_API_KEY`, `SERPER_API_KEY`, `TAVILY_API_KEY`), or delegates to
    SearXNG only when `--provider searxng`, `--base`, or `$SEARXNG_URL` is set.
    """
    try:
        prov = resolve_provider(provider, base=base)
    except ValueError as e:
        return AccessBlocker(
            query=query,
            coverage=Coverage(queried=[SOURCE], errored={SOURCE: "bad-provider"}),
            mechanism=Blocker.WRONG_ID_TYPE,
            url="",
            detail=str(e),
        )

    if prov == "searxng":
        from .searxng import search as _searxng_search

        return _searxng_search(
            query,
            categories=categories,
            pageno=pageno,
            base=base,
            store=store,
            limiter=limiter,
            use_cache=use_cache,
        )

    api_key = ""
    if prov in _KEY_ENV:
        env_var = _KEY_ENV[prov]
        api_key = _provider_key(prov)
        if not api_key:
            return AccessBlocker(
                query=query,
                coverage=Coverage(queried=[SOURCE], errored={SOURCE: "missing-api-key"}),
                mechanism=Blocker.AUTH_WALL,
                url=_PROVIDER_URL[prov],
                detail=(
                    f"{env_var} is not set and {_key_file(prov)} is absent for provider "
                    f"{prov!r}; omit --provider for keyless Mwmbl, set {env_var}, or write the key to that file."
                ),
            )

    try:
        fresh = _check_freshness(freshness)
        goggle_vals = _goggle_values(goggles, allow_files=allow_goggle_files)
        if (fresh or goggle_vals) and prov != "brave":
            raise ValueError(
                f"freshness and goggles are Brave options; provider {prov!r} would ignore them "
                "and return undated, unranked results (pass --provider brave or omit them)"
            )
    except (ValueError, OSError) as e:
        return AccessBlocker(
            query=query,
            coverage=Coverage(queried=[SOURCE], errored={SOURCE: "bad-options"}),
            mechanism=Blocker.WRONG_ID_TYPE,
            url="",
            detail=str(e),
        )

    headers: dict[str, str] | None = None
    transport = _get_text
    index_origin = prov
    cap = max(1, int(limit))

    if prov == "mwmbl":
        url = f"{MWMBL_URL}?{urlencode({'s': query})}"
        headers = {"Accept": "application/json"}
        parse_fn = lambda body: _parse_mwmbl(  # noqa: E731
            body, limit=cap, verify_empty_fn=lambda: _verify_mwmbl_available(query)
        )
    elif prov == "brave":
        params: dict[str, Any] = {"q": query, "count": min(cap, 20)}
        if pageno > 1:
            params["offset"] = pageno - 1
        if fresh:
            params["freshness"] = fresh
        if goggle_vals:
            params["goggles"] = goggle_vals
        url = f"{BRAVE_URL}?{urlencode(params, doseq=True)}"
        headers = {
            "Accept": "application/json",
            "X-Subscription-Token": api_key,
        }
        parse_fn = lambda body: _parse_brave(body, limit=cap)  # noqa: E731
    elif prov == "serper":
        url = SERPER_URL
        payload: dict[str, Any] = {"q": query, "num": min(cap, 50)}
        if pageno > 1:
            payload["page"] = pageno
        if categories == "news":
            payload["type"] = "news"
        headers = {
            "X-API-KEY": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        index_origin = "google-serper"
        transport = lambda u, *, source, query="", headers=None: _post_json(  # noqa: E731
            u, payload, source=source, query=query, headers=headers
        )
        parse_fn = lambda body: _parse_serper(body, limit=cap)  # noqa: E731
    else:  # tavily
        url = TAVILY_URL
        payload = {
            "api_key": api_key,
            "query": query,
            "max_results": min(cap, 20),
        }
        if categories == "news":
            payload["topic"] = "news"
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        transport = lambda u, *, source, query="", headers=None: _post_json(  # noqa: E731
            u, payload, source=source, query=query, headers=headers
        )
        parse_fn = lambda body: _parse_tavily(body, limit=cap)  # noqa: E731

    prov_not_searched = list(NOT_SEARCHED)
    if prov == "mwmbl":
        prov_not_searched.append(
            "most of the mainstream web: Mwmbl is a small community index "
            "(mainstream news, trade press, and government pages are largely absent)"
        )
    prov_caveats = _caveats_for_provider(prov)
    with open_store(store) as active_store:
        active_limiter = limiter or Limiter(active_store)
        if prov == "mwmbl":
            parse_fn = lambda body: _parse_mwmbl(  # noqa: E731
                body,
                limit=cap,
                verify_empty_fn=lambda: _verify_mwmbl_available(query, limiter=active_limiter),
            )
        try:
            return run_source(
                query,
                source=SOURCE,
                url=url,
                searched=f"web ({prov}) for {query!r}",
                parse=parse_fn,
                store=active_store,
                limiter=active_limiter,
                use_cache=use_cache,
                index_origin=index_origin,
                cache_params={
                    "provider": prov,
                    "categories": categories,
                    "pageno": pageno,
                    "limit": cap,
                    "freshness": fresh or "",
                    "goggles": goggle_vals,
                },
                headers=headers,
                transport=transport,
                exact_match_supported=False,
                corpus=CORPUS,
                not_searched=prov_not_searched,
                caveats=prov_caveats,
            )
        except _MwmblVerifiedEmpty:
            return RateLimited(
                query=query,
                coverage=Coverage(
                    queried=["web:mwmbl", "web:general-index"],
                    responsive=["web:mwmbl"],
                    rate_limited=["web:general-index"],
                    indexes=["mwmbl"],
                ),
                source=SOURCE,
                retry_after_s=None,
                detail=(
                    "Mwmbl returned 0 hits, and Mwmbl is a small community index that "
                    "misses most mainstream news, trade press, and government pages -- "
                    "cannot certify a general-web VerifiedAbsence without BRAVE_API_KEY, "
                    "SERPER_API_KEY, TAVILY_API_KEY, or SEARXNG_URL."
                ),
            )
