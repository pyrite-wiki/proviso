"""Declarative source-plugin registry (`SourceSpec`).

Every source declares its epistemic contract in one place:
  * `name`: CLI subcommand name (e.g. "usaspending", "courtlistener", "lda")
  * `policy_name`: key in `core.limits.POLICIES`
  * `summary`: one-line description for `proviso sources`
  * `corpus`: what the source actually indexes
  * `not_searched`: what a 0-result query here does NOT rule out
  * `caveats`: standing warnings attached to any VerifiedAbsence
  * `exact_match_supported`: True, False, or None (when query-dependent)
  * `counts`: whether `total_matches` from this source is a countable census
  * `requires_key`: optional environment variable / file name for auth
  * `tier`: 1 (keyless REST), 2 (optional/free key REST), 3 (bulk local SQLite),
            4 (local metasearch), 5 (browser-gated)
  * `driver`: "rest" | "bulk" | "socrata" | "arcgis" | "engine"
  * `origin`: "builtin" | "entrypoint" | "manifest"

This lets `proviso sources [--json]` and `proviso plugin` expose
every source's capabilities and absence boundaries to calling agents before they
run a query, and allows operators to add declarative JSON plugins in
`~/.proviso/plugins/*.json` (or `$PROVISO_PLUGINS_DIR`) or Python
entry-point plugins under group `"proviso.sources"`.
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass, field, replace
import importlib.metadata
import json
import os
from pathlib import Path
import tempfile
import threading
from typing import Any, Callable

from .env import env_get, fold_alias
from .limits import POLICIES, Policy, SOURCE_HOSTS


@dataclass(frozen=True)
class QueryArg:
    """Declarative CLI positional query specification for a SourceSpec."""
    name: str = "query"              # "query" | "url" | "domain"
    mode: str = "optional_empty"     # "required" | "optional_none" | "optional_empty" | "none"
    help: str = ""


@dataclass(frozen=True)
class Arg:
    """Declarative CLI & MCP option specification for a source or plugin."""
    flags: tuple[str, ...]
    help: str = ""
    default: object = None
    action: str | None = None
    type: type | None = None
    choices: tuple[str, ...] | None = None
    dest: str | None = None
    metavar: str | None = None
    required: bool = False           # enforced by argparse on CLI
    aliases: tuple[str, ...] = ()    # extra keys accepted in MCP/investigate `options` dict
    option_help: str | None = None   # optional override description for `proviso sources`
    cli_only: bool = False           # excluded from MCP `resolved_options()`
    option_only: bool = False        # accepted in `options` dict without registering a CLI flag

    def dest_name(self) -> str:
        if self.dest:
            return self.dest
        for fl in self.flags:
            if fl.startswith("--"):
                return fl[2:].replace("-", "_")
        return self.flags[0].lstrip("-").replace("-", "_") if self.flags else "opt"


@dataclass(frozen=True)
class ConformanceProbe:
    """Deterministic entry-point configuration exercised by `proviso plugin check`."""
    label: str
    query: str = "probe"
    options: dict[str, Any] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)


from .builtin_specs import (
    PACK_DESCRIPTIONS,
    SOURCE_PACKS,
    SOURCE_OPTIONS,
    build_builtin_specs,
    build_optional_python_specs,
)


@dataclass(frozen=True)
class SourceSpec:
    name: str
    policy_name: str
    summary: str
    corpus: str
    not_searched: tuple[str, ...] = field(default_factory=tuple)
    caveats: tuple[str, ...] = field(default_factory=tuple)
    exact_match_supported: bool | None = True
    counts: bool = True
    requires_key: str | None = None
    tier: int = 1
    driver: str = "rest"
    origin: str = "builtin"
    pack: str = "general"
    policy: Policy | None = None
    hosts: dict[str, str] = field(default_factory=dict)
    args: tuple[Arg, ...] = field(default_factory=tuple)
    run: Callable | None = None
    manifest: dict | None = None
    conformance_fixtures: dict[str, str] | None = None
    canary_query: str | None = None
    cli_help: str | None = None
    query_arg: QueryArg = field(default_factory=QueryArg)
    limit_default: int | None = 25
    limit_flags: tuple[str, ...] = ("--limit",)
    limit_dest: str = "limit"
    limit_help: str = "max results shown (the header still reports the true total)"
    trim_emit_limit: bool = True
    conformance_probes: tuple[ConformanceProbe, ...] = field(default_factory=tuple)
    investigate_default: bool = False
    provides_ids: tuple[str, ...] = field(default_factory=tuple)
    accepts_pivots: tuple[str, ...] = field(default_factory=tuple)

    def resolved_options(self) -> dict[str, str]:
        """Return documented source options derived from `args` merged with any legacy/driver options."""
        opts: dict[str, str] = {}
        if self.args:
            for arg in self.args:
                if arg.cli_only:
                    continue
                key = arg.dest_name()
                if not key:
                    continue
                if arg.option_help is not None:
                    desc = arg.option_help
                elif arg.action == "store_true":
                    desc = f"bool — {arg.help}" if arg.help else "bool"
                elif arg.choices:
                    choices_txt = " | ".join(arg.choices)
                    if arg.default not in (None, ""):
                        desc = f"{choices_txt} (default: {arg.default})"
                    else:
                        desc = choices_txt
                elif arg.help:
                    desc = arg.help
                elif arg.type is not None:
                    desc = f"{arg.type.__name__} (default: {arg.default})" if arg.default is not None else arg.type.__name__
                else:
                    desc = "option"
                if arg.aliases:
                    alias_note = f"alias: {', '.join(arg.aliases)}"
                    if alias_note not in desc:
                        desc = f"{desc} ({alias_note})" if "(" not in desc else f"{desc[:-1]}; {alias_note})"
                if key not in opts:
                    opts[key] = desc
                for al in arg.aliases:
                    if al and al not in opts:
                        opts[al] = f"alias for {key}"
        else:
            opts = dict(SOURCE_OPTIONS.get(self.name, {}))
        if self.origin != "builtin" and self.driver in ("socrata", "arcgis") and self.manifest is not None:
            for k, desc in SOURCE_OPTIONS.get(self.driver, {}).items():
                if k not in ("domain", "dataset", "dataset_id", "layer_url") and k not in opts:
                    opts[k] = desc
        return opts

    def allowed_option_keys(self) -> set[str]:
        """Return every valid key accepted in `extra` / `options` for this spec."""
        allowed = set(self.resolved_options())
        for arg in self.args:
            dname = arg.dest_name()
            if not arg.cli_only and dname:
                allowed.add(dname)
                allowed.update(arg.aliases)
            elif arg.cli_only and dname == "cache_dir":
                allowed.add("cache_dir")
        if self.driver == "bulk":
            allowed.add("cache_dir")
        if self.driver in ("socrata", "arcgis"):
            allowed.add("where")
        return allowed

    def to_brief_dict(self) -> dict:
        """Compact discovery summary omitting verbose boundary prose."""
        out: dict[str, Any] = {
            "name": self.name,
            "summary": self.summary,
            "pack": self.pack,
            "tier": self.tier,
            "driver": self.driver,
            "requires_key": self.requires_key,
            "exact_match_supported": self.exact_match_supported,
            "counts": self.counts,
        }
        if self.driver == "bulk":
            from .bulk import inspect_bulk_status
            st = inspect_bulk_status(self.name)
            out["bulk_ready"] = st["bulk_ready"]
            out["bulk_stale"] = bool(st.get("stale"))
            if st["bulk_ready"] and st["bulk_indexed_at"] is not None:
                out["bulk_indexed_at"] = st["bulk_indexed_at"]
        return out

    def to_dict(self) -> dict:
        pol = POLICIES.get(self.policy_name) or self.policy
        out: dict[str, Any] = {
            "name": self.name,
            "policy_name": self.policy_name,
            "summary": self.summary,
            "pack": self.pack,
            "corpus": self.corpus,
            "not_searched": list(self.not_searched),
            "caveats": list(self.caveats),
            "exact_match_supported": self.exact_match_supported,
            "counts": self.counts,
            "requires_key": self.requires_key,
            "tier": self.tier,
            "driver": self.driver,
            "origin": self.origin,
            "investigate_default": self.investigate_default,
            "provides_ids": list(self.provides_ids),
            "accepts_pivots": list(self.accepts_pivots),
            "options": self.resolved_options(),
            "limits": {
                "windows": list(pol.windows),
                "min_interval_s": pol.min_interval_s,
                "session_max": pol.session_max,
                "cacheable": pol.cacheable,
            } if pol else None,
        }
        if self.driver == "bulk":
            from .bulk import inspect_bulk_status
            st = inspect_bulk_status(self.name)
            out["bulk_ready"] = st["bulk_ready"]
            out["bulk_stale"] = bool(st.get("stale"))
            if st["bulk_ready"] and st["bulk_indexed_at"] is not None:
                out["bulk_indexed_at"] = st["bulk_indexed_at"]
        return out


REGISTRY: dict[str, SourceSpec] = {}
PLUGIN_LOAD_ERRORS: dict[str, str] = {}


def plugin_load_errors() -> list[dict[str, str]]:
    """Return recorded plugin load/validation errors as sorted dicts."""
    return [
        {"origin": origin, "error": err}
        for origin, err in sorted(PLUGIN_LOAD_ERRORS.items())
    ]


ENABLED_PACKS_ENV = "PROVISO_ENABLED_PACKS"
ENABLED_PACKS_FILE_ENV = "PROVISO_ENABLED_PACKS_FILE"
_INCLUDE_OPTIONAL_DEPTH = 0
_PLUGIN_LOCK = threading.RLock()
_LAST_PLUGIN_STATE: tuple | None = None


def _shipped_plugins_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "plugins"


def enabled_packs_path() -> Path:
    """Return the persisted JSON file storing user-enabled optional source packs."""
    env = (env_get(ENABLED_PACKS_FILE_ENV) or "").strip()
    if env:
        return Path(env).expanduser()
    return Path.home() / ".proviso" / "enabled-packs.json"


def enabled_packs() -> set[str]:
    """Return optional shipped pack slugs enabled via env or config file."""
    packs: set[str] = set()
    raw_env = (env_get(ENABLED_PACKS_ENV) or "").strip()
    if raw_env:
        for part in raw_env.split(","):
            slug = part.strip().lower()
            if slug:
                packs.add(slug)
    cfg = enabled_packs_path()
    try:
        if not cfg.is_file() and not (os.environ.get(ENABLED_PACKS_FILE_ENV) or "").strip():
            # evidence-search called this file enabled-beats.json; still read it
            # when it is all there is. Writing always uses the new name.
            legacy_cfg = cfg.with_name("enabled-beats.json")
            if legacy_cfg.is_file():
                cfg = legacy_cfg
        if cfg.is_file():
            data = json.loads(cfg.read_text())
            if isinstance(data, list):
                for item in data:
                    slug = str(item).strip().lower()
                    if slug:
                        packs.add(slug)
    except Exception:
        pass
    return packs


def available_optional_plugins() -> list[dict]:
    """Inspect shipped optional source-pack plugins (JSON manifests + optional Python sources)."""
    shipped_dir = _shipped_plugins_dir()
    enabled = enabled_packs()
    show_all = "*" in enabled or "all" in enabled
    items: list[dict] = []
    if shipped_dir.is_dir():
        for mf in sorted(shipped_dir.rglob("*.json")):
            if mf.name == "index.json" or mf.name.startswith("_"):
                continue
            rel = mf.relative_to(shipped_dir)
            inferred_pack = rel.parts[0] if len(rel.parts) > 1 else "custom"
            try:
                raw = json.loads(mf.read_text())
            except Exception as exc:
                items.append({
                    "name": mf.stem,
                    "pack": inferred_pack,
                    "driver": "unknown",
                    "summary": f"(invalid manifest: {exc})",
                    "enabled": False,
                    "origin": f"builtin-manifest:{rel.as_posix()}",
                    "path": str(mf),
                })
                continue
            pack = str(raw.get("pack") or inferred_pack).strip().lower()
            items.append({
                "name": str(raw.get("name") or mf.stem).strip(),
                "pack": pack,
                "driver": str(raw.get("driver") or "socrata").strip().lower(),
                "summary": str(raw.get("summary") or "").strip(),
                "enabled": show_all or pack in enabled,
                "origin": f"builtin-manifest:{rel.as_posix()}",
                "path": str(mf),
            })
    src_root = Path(__file__).resolve().parent.parent / "sources"
    for sp in build_optional_python_specs(SourceSpec, Arg, QueryArg, ConformanceProbe):
        items.append({
            "name": sp.name,
            "pack": sp.pack,
            "driver": sp.driver,
            "summary": sp.summary,
            "enabled": show_all or sp.pack in enabled,
            "origin": sp.origin,
            "path": str(src_root / f"{sp.name}.py"),
        })
    items.sort(key=lambda r: (r["pack"], r["name"]))
    return items


def disabled_optional_plugin(name: str) -> dict | None:
    """Return optional plugin metadata if `name` belongs to a shipped but disabled pack."""
    target = (name or "").strip().lower()
    if not target:
        return None
    for item in available_optional_plugins():
        if str(item.get("name") or "").strip().lower() == target and not item.get("enabled"):
            return item
    return None


def set_pack_enabled(pack: str, enabled: bool) -> list[str]:
    """Enable or disable a shipped optional source pack (or `'all'`) and persist it."""
    slug = (pack or "").strip().lower()
    with _PLUGIN_LOCK:
        available_packs = {item["pack"] for item in available_optional_plugins() if item.get("pack")}
        if slug != "all" and slug not in available_packs:
            valid = ", ".join(sorted(available_packs)) or "(none)"
            raise ValueError(f"Unknown optional source pack {pack!r} (available: {valid})")

        cfg = enabled_packs_path()
        current: set[str] = set()
        try:
            if cfg.is_file():
                data = json.loads(cfg.read_text())
                if isinstance(data, list):
                    current = {str(x).strip().lower() for x in data if str(x).strip()}
        except Exception:
            current = set()

        targets = available_packs if slug == "all" else {slug}
        if enabled:
            current.update(targets)
        else:
            current.difference_update(targets)

        updated = sorted(current)
        cfg.parent.mkdir(parents=True, exist_ok=True)
        tmp_name: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=cfg.parent,
                prefix=f".{cfg.name}.",
                suffix=".tmp",
                delete=False,
            ) as fh:
                tmp_name = fh.name
                fh.write(json.dumps(updated, indent=2) + "\n")
            os.replace(tmp_name, cfg)
        except BaseException:
            if tmp_name:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
            raise
        load_plugins(force=True)
        return updated


@contextlib.contextmanager
def include_optional_plugins():
    """Temporarily load all shipped optional source packs for inspection or conformance."""
    global _INCLUDE_OPTIONAL_DEPTH
    with _PLUGIN_LOCK:
        _INCLUDE_OPTIONAL_DEPTH += 1
        load_plugins(force=True, include_optional=True)
    try:
        yield
    finally:
        with _PLUGIN_LOCK:
            _INCLUDE_OPTIONAL_DEPTH = max(0, _INCLUDE_OPTIONAL_DEPTH - 1)
            load_plugins(force=True)


def _optional_specs_map() -> dict[str, SourceSpec]:
    """Build shipped optional Python & manifest SourceSpecs without mutating REGISTRY."""
    opts: dict[str, SourceSpec] = {}
    for opt_sp in build_optional_python_specs(SourceSpec, Arg, QueryArg, ConformanceProbe):
        if opt_sp.pack == "general" and opt_sp.name in SOURCE_PACKS:
            opt_sp = replace(opt_sp, pack=SOURCE_PACKS[opt_sp.name])
        if not validate_spec(opt_sp):
            opts[opt_sp.name] = opt_sp
    shipped_dir = _shipped_plugins_dir()
    if shipped_dir.is_dir():
        for mf in sorted(shipped_dir.rglob("*.json")):
            if mf.name == "index.json" or mf.name.startswith("_"):
                continue
            rel = mf.relative_to(shipped_dir)
            origin_key = f"builtin-manifest:{rel.as_posix()}"
            try:
                raw = json.loads(mf.read_text())
                inferred_pack = rel.parts[0] if len(rel.parts) > 1 else "custom"
                sp = spec_from_manifest(
                    raw,
                    origin=origin_key,
                    default_pack=inferred_pack,
                )
                if not validate_spec(sp):
                    opts[sp.name] = sp
            except Exception:
                continue
    return opts


def _merged_specs(*, include_optional: bool = False) -> dict[str, SourceSpec]:
    """Return a thread-safe snapshot of registered specs without mutating REGISTRY."""
    with _PLUGIN_LOCK:
        load_plugins()
        merged = dict(REGISTRY)
    if include_optional:
        for name, sp in _optional_specs_map().items():
            if name not in merged:
                merged[name] = sp
    return merged


def known_packs(*, include_optional: bool = False) -> dict[str, str]:
    """Return all canonical pack descriptions merged with any custom registered packs."""
    merged = _merged_specs(include_optional=include_optional)
    out = dict(PACK_DESCRIPTIONS)
    for sp in merged.values():
        if sp.pack and sp.pack not in out:
            out[sp.pack] = f"Custom plugin pack ({sp.pack})"
    return out


def validate_spec(spec: SourceSpec) -> list[str]:
    """Validate that a SourceSpec meets proviso's epistemic requirements.

    Returns a list of human-readable error strings (empty if valid).
    """
    errors: list[str] = []
    if not spec.name or not isinstance(spec.name, str):
        errors.append("missing `name`")
    if not spec.summary or not isinstance(spec.summary, str):
        errors.append("missing `summary`")
    if not spec.corpus or not isinstance(spec.corpus, str):
        errors.append("missing `corpus` (must state what the endpoint actually covers)")
    if not spec.not_searched or not isinstance(spec.not_searched, (tuple, list)):
        errors.append("missing `not_searched` (must state what a negative does NOT cover)")
    elif any(not isinstance(x, str) or not x.strip() for x in spec.not_searched):
        errors.append("`not_searched` entries must be non-empty strings")
    if spec.exact_match_supported not in (True, False, None):
        errors.append("`exact_match_supported` must be True, False, or None")
    if not isinstance(spec.counts, bool):
        errors.append("`counts` must be a boolean")
    if not spec.policy_name:
        errors.append("missing `policy_name`")
    elif spec.policy_name not in POLICIES and spec.policy is None:
        errors.append(f"`policy_name` {spec.policy_name!r} is not in POLICIES and no `policy` was supplied")
    if spec.driver == "rest" and isinstance(spec.manifest, dict):
        if "empty_array_is_absence" in spec.manifest and not isinstance(
            spec.manifest["empty_array_is_absence"], bool
        ):
            errors.append("`empty_array_is_absence` must be a boolean")
    for cap_field in ("provides_ids", "accepts_pivots"):
        vals = getattr(spec, cap_field, ())
        if vals and any(not isinstance(x, str) or not x.strip() for x in vals):
            errors.append(f"`{cap_field}` entries must be non-empty strings")
    return errors


def register(spec: SourceSpec, *, validate: bool = True) -> SourceSpec:
    if spec.pack == "general" and spec.name in SOURCE_PACKS:
        spec = replace(spec, pack=SOURCE_PACKS[spec.name])
    if spec.policy is not None and spec.policy_name not in POLICIES:
        POLICIES[spec.policy_name] = spec.policy
    for host, bucket in (spec.hosts or {}).items():
        entry = (host.lower().strip(), "", bucket or spec.policy_name)
        if entry not in SOURCE_HOSTS:
            SOURCE_HOSTS.append(entry)
    if validate:
        errs = validate_spec(spec)
        if errs:
            raise ValueError(f"Invalid SourceSpec {spec.name!r}: {'; '.join(errs)}")
    REGISTRY[spec.name] = spec
    return spec


def get_spec(name: str, *, include_optional: bool = False) -> SourceSpec | None:
    merged = _merged_specs(include_optional=include_optional)
    if name in merged:
        return merged[name]
    if name == "searxng" and "web" in merged:
        return merged["web"]
    for s in merged.values():
        if s.policy_name == name:
            return s
    return None


def spec_bounds(
    name: str,
    *,
    corpus: str = "",
    not_searched: tuple[str, ...] | list[str] = (),
    caveats: tuple[str, ...] | list[str] = (),
) -> tuple[str, list[str], list[str]]:
    """Return `(corpus, not_searched, caveats)` from the registry with fallback defaults."""
    s = get_spec(name)
    if s is None:
        return corpus, list(not_searched), list(caveats)
    return s.corpus or corpus, list(s.not_searched), list(s.caveats)


def all_specs(pack: str | None = None, *, include_optional: bool = False,
              beat: str | None = None) -> list[SourceSpec]:
    """Registered specs, optionally filtered by `pack` (`beat=` is a deprecated alias)."""
    pack = fold_alias(pack, beat, "pack", "beat", "keyword")
    merged = _merged_specs(include_optional=include_optional)
    specs = [merged[k] for k in sorted(merged)]
    if pack:
        wanted = pack.strip().lower()
        specs = [s for s in specs if s.pack == wanted]
    return specs


def plugins_dir(override: Path | str | None = None) -> Path:
    if override:
        return Path(override).expanduser()
    env = (env_get("PROVISO_PLUGINS_DIR") or "").strip()
    if env:
        return Path(env).expanduser()
    return Path.home() / ".proviso" / "plugins"


def spec_from_manifest(raw: dict, *, origin: str = "manifest", default_pack: str = "custom",
                       default_beat: str | None = None) -> SourceSpec:
    """Construct and validate a SourceSpec from a declarative JSON manifest dict.

    Supported drivers in declarative manifests:
      * `"socrata"`: requires `"domain"` and `"dataset_id"`
      * `"arcgis"`:  requires `"layer_url"`
      * `"rest"`:    requires `"url_template"` or `"endpoint"`
    """
    default_pack = fold_alias(default_pack if default_pack != "custom" else None, default_beat,
                              "default_pack", "default_beat", "keyword") or "custom"
    if "beat" in raw:
        # evidence-search manifests said `beat`; the key is read as `pack`.
        raw = dict(raw)
        raw["pack"] = fold_alias(raw.get("pack"), raw.pop("beat"), "pack", "beat", "manifest key")
    from urllib.parse import urlsplit as _urlsplit

    if not isinstance(raw, dict):
        raise ValueError("Plugin manifest must be a JSON object")
    name = str(raw.get("name") or "").strip()
    driver = str(raw.get("driver") or "socrata").strip().lower()
    if driver not in ("socrata", "arcgis", "rest"):
        raise ValueError(f"Unsupported declarative manifest driver {driver!r} (expected 'socrata', 'arcgis', or 'rest')")
    if driver == "socrata" and (not raw.get("domain") or not raw.get("dataset_id")):
        raise ValueError("Socrata plugin manifest requires 'domain' and 'dataset_id'")
    if driver == "arcgis" and not raw.get("layer_url"):
        raise ValueError("ArcGIS plugin manifest requires 'layer_url'")
    if driver == "rest":
        if not (raw.get("url_template") or raw.get("endpoint")):
            raise ValueError("REST plugin manifest requires 'url_template' or 'endpoint'")
        if "empty_array_is_absence" in raw and not isinstance(raw["empty_array_is_absence"], bool):
            raise ValueError("REST plugin manifest 'empty_array_is_absence' must be a boolean")

    policy_name = str(raw.get("policy_name") or name or driver).strip()
    pol = None
    if isinstance(raw.get("limits"), dict):
        lim = raw["limits"]
        wins: list[tuple[float, int]] = []
        if lim.get("per_second"):
            wins.append((1, int(lim["per_second"])))
        if lim.get("per_minute"):
            wins.append((60, int(lim["per_minute"])))
        if lim.get("per_hour"):
            wins.append((3600, int(lim["per_hour"])))
        if lim.get("per_day"):
            wins.append((86400, int(lim["per_day"])))
        if not wins:
            wins = [(60, 20)]
        pol = Policy(
            windows=wins,
            min_interval_s=float(lim.get("min_interval_s", 0.5)),
            note=str(raw.get("summary") or ""),
        )
    elif policy_name not in POLICIES:
        pol = Policy(
            windows=[(60, 20), (3600, 400)],
            min_interval_s=0.5,
            note=str(raw.get("summary") or ""),
        )

    hosts: dict[str, str] = {}
    if driver == "socrata" and raw.get("domain"):
        hosts[str(raw["domain"]).lower().strip()] = policy_name
    elif driver in ("arcgis", "rest"):
        raw_url = str(raw.get("layer_url") or raw.get("endpoint") or raw.get("url_template") or "").strip()
        host = (_urlsplit(raw_url).hostname or "").lower()
        if host:
            hosts[host] = policy_name

    def _runner(query: str = "", *, where: str | None = None, limit: int = 20,
                store=None, limiter=None, use_cache: bool = True, **extra: Any):
        if driver == "socrata":
            from ..sources import socrata as soc_mod
            return soc_mod.run_manifest(raw, query, where=where, limit=limit,
                                        store=store, limiter=limiter, use_cache=use_cache, **extra)
        if driver == "rest":
            from ..sources import rest_manifest as rest_mod
            return rest_mod.run_manifest(raw, query, where=where, limit=limit,
                                         store=store, limiter=limiter, use_cache=use_cache, **extra)
        from ..sources import arcgis as arc_mod
        return arc_mod.run_manifest(raw, query, where=where, limit=limit,
                                    store=store, limiter=limiter, use_cache=use_cache, **extra)

    fixtures_raw = raw.get("conformance_fixtures")
    conformance_fixtures: dict[str, str] | None = None
    if isinstance(fixtures_raw, dict):
        parsed_fx: dict[str, str] = {}
        for k in ("positive", "empty"):
            if k in fixtures_raw and fixtures_raw[k] is not None:
                v = fixtures_raw[k]
                parsed_fx[k] = v if isinstance(v, str) else json.dumps(v)
        if parsed_fx:
            conformance_fixtures = parsed_fx

    canary_query = (
        str(raw["canary_query"]).strip()
        if raw.get("canary_query") not in (None, "")
        else None
    )

    return SourceSpec(
        name=name,
        policy_name=policy_name,
        summary=str(raw.get("summary") or f"{driver} plugin {name}").strip(),
        corpus=str(raw.get("corpus") or "").strip(),
        not_searched=tuple(str(x).strip() for x in (raw.get("not_searched") or []) if str(x).strip()),
        caveats=tuple(str(x).strip() for x in (raw.get("caveats") or []) if str(x).strip()),
        exact_match_supported=raw.get("exact_match_supported", True),
        counts=bool(raw.get("counts", True)),
        requires_key=raw.get("requires_key"),
        tier=int(raw.get("tier", 1)),
        driver=driver,
        origin=origin,
        pack=str(raw.get("pack") or default_pack or "custom").strip().lower(),
        policy=pol,
        hosts=hosts,
        run=_runner,
        manifest=dict(raw),
        conformance_fixtures=conformance_fixtures,
        canary_query=canary_query,
        investigate_default=bool(raw.get("investigate_default", False)),
        provides_ids=tuple(str(x).strip() for x in (raw.get("provides_ids") or []) if str(x).strip()),
        accepts_pivots=tuple(str(x).strip() for x in (raw.get("accepts_pivots") or []) if str(x).strip()),
    )


def load_plugins(
    directory: Path | str | None = None,
    *,
    force: bool = False,
    include_optional: bool = False,
) -> list[SourceSpec]:
    """Load external entry-point plugins, optional source packs, and user JSON manifests.

    Shipped optional source packs (both declarative manifests under
    ``proviso/plugins/<pack>/`` and optional Python specs such as
    ``vendor-docs/docs``) are opt-in by default unless enabled via
    ``PROVISO_ENABLED_PACKS``, persisted in ``enabled-packs.json`` (via
    ``plugin enable <pack>``), or loaded with ``include_optional=True``. User
    manifests in ``~/.proviso/plugins`` (or ``$PROVISO_PLUGINS_DIR``)
    always load automatically.

    Safe to call repeatedly; protected by ``_PLUGIN_LOCK`` and skips
    re-scanning when plugin state has not changed and ``force`` is False.
    """
    global _LAST_PLUGIN_STATE
    with _PLUGIN_LOCK:
        loaded: list[SourceSpec] = []
        enabled = enabled_packs()
        show_all_optional = (
            include_optional
            or _INCLUDE_OPTIONAL_DEPTH > 0
            or "*" in enabled
            or "all" in enabled
        )
        pdir = plugins_dir(directory)
        user_sig: tuple[tuple[str, int], ...] = ()
        try:
            if pdir.is_dir():
                user_sig = tuple(
                    (p.relative_to(pdir).as_posix(), p.stat().st_mtime_ns)
                    for p in sorted(pdir.rglob("*.json"))
                    if p.name != "index.json" and not p.name.startswith("_")
                )
        except OSError:
            user_sig = ()
        state_sig = (str(pdir), tuple(sorted(enabled)), show_all_optional, user_sig)
        if not force and _LAST_PLUGIN_STATE == state_sig:
            return loaded

        # 1. Python package entry points: group="proviso.sources"
        for k in [k for k in PLUGIN_LOAD_ERRORS if k.startswith("entrypoint:")]:
            PLUGIN_LOAD_ERRORS.pop(k, None)
        try:
            eps = importlib.metadata.entry_points(group="proviso.sources")
        except Exception:
            eps = ()
        for ep in eps:
            err_key = f"entrypoint:{ep.name}"
            if ep.name in REGISTRY and not force:
                continue
            try:
                obj = ep.load()
                specs = obj() if callable(obj) else obj
                if isinstance(specs, SourceSpec):
                    specs = [specs]
                for sp in (specs or []):
                    if isinstance(sp, SourceSpec):
                        register(sp)
                        loaded.append(sp)
                PLUGIN_LOAD_ERRORS.pop(err_key, None)
            except Exception as exc:
                PLUGIN_LOAD_ERRORS[err_key] = f"{type(exc).__name__}: {exc}"
                continue

        # 2. Shipped optional Python source-pack sources (opt-in, e.g. vendor-docs/docs)
        for k in [k for k in PLUGIN_LOAD_ERRORS if k.startswith("builtin-optional:")]:
            PLUGIN_LOAD_ERRORS.pop(k, None)
        for opt_sp in build_optional_python_specs(SourceSpec, Arg, QueryArg, ConformanceProbe):
            origin_key = opt_sp.origin
            if not show_all_optional and opt_sp.pack not in enabled:
                cur = REGISTRY.get(opt_sp.name)
                if cur is not None and cur.origin == origin_key:
                    REGISTRY.pop(opt_sp.name, None)
                PLUGIN_LOAD_ERRORS.pop(origin_key, None)
                continue
            if opt_sp.name in REGISTRY and (REGISTRY[opt_sp.name].origin == "builtin" or not force):
                PLUGIN_LOAD_ERRORS.pop(origin_key, None)
                continue
            register(opt_sp)
            PLUGIN_LOAD_ERRORS.pop(origin_key, None)
            loaded.append(opt_sp)

        # 3. Shipped declarative JSON manifests inside proviso/plugins/[<pack>/]*.json (opt-in)
        #    and user manifests in ~/.proviso/plugins / $PROVISO_PLUGINS_DIR (always loaded).
        shipped_dir = _shipped_plugins_dir()
        for dir_path, origin_tag in ((shipped_dir, "builtin-manifest"), (pdir, "manifest")):
            for k in [k for k in PLUGIN_LOAD_ERRORS if k.startswith(f"{origin_tag}:")]:
                PLUGIN_LOAD_ERRORS.pop(k, None)
            try:
                if dir_path.is_dir():
                    for mf in sorted(dir_path.rglob("*.json")):
                        if mf.name == "index.json" or mf.name.startswith("_"):
                            continue
                        rel = mf.relative_to(dir_path)
                        origin_key = f"{origin_tag}:{rel.as_posix()}"
                        try:
                            raw = json.loads(mf.read_text())
                            inferred_pack = rel.parts[0] if len(rel.parts) > 1 else "custom"
                            sp = spec_from_manifest(
                                raw,
                                origin=origin_key,
                                default_pack=inferred_pack,
                            )
                            if origin_tag == "builtin-manifest" and not show_all_optional and sp.pack not in enabled:
                                cur = REGISTRY.get(sp.name)
                                if cur is not None and cur.origin == origin_key:
                                    REGISTRY.pop(sp.name, None)
                                PLUGIN_LOAD_ERRORS.pop(origin_key, None)
                                continue
                            if sp.name in REGISTRY and (REGISTRY[sp.name].origin == "builtin" or not force):
                                PLUGIN_LOAD_ERRORS.pop(origin_key, None)
                                continue
                            register(sp)
                            PLUGIN_LOAD_ERRORS.pop(origin_key, None)
                            loaded.append(sp)
                        except Exception as exc:
                            PLUGIN_LOAD_ERRORS[origin_key] = f"{type(exc).__name__}: {exc}"
                            continue
            except OSError:
                pass

        _LAST_PLUGIN_STATE = state_sig
        return loaded


def load_manifest_file(path: Path | str) -> SourceSpec:
    """Load, validate, and register a single declarative JSON manifest file by path."""
    mf = Path(path).expanduser().resolve()
    raw = json.loads(mf.read_text())
    sp = spec_from_manifest(raw, origin=f"file:{mf}")
    register(sp)
    return sp


def discover_manifest_fields(
    driver: str,
    *,
    domain: str | None = None,
    dataset_id: str | None = None,
    layer_url: str | None = None,
) -> dict:
    """Introspect a Socrata dataset view or ArcGIS layer metadata JSON (`--discover`)."""
    from urllib.parse import urlsplit as _urlsplit
    from .http import fetch as http_fetch

    drv = (driver or "").strip().lower()
    if drv == "socrata":
        if not domain or not dataset_id:
            raise ValueError("Socrata discovery requires --domain and --dataset")
        clean_domain = domain.strip()
        if "://" in clean_domain:
            clean_domain = _urlsplit(clean_domain).netloc or clean_domain
        clean_domain = clean_domain.strip("/")
        meta_url = f"https://{clean_domain}/api/views/{dataset_id.strip()}.json"
        body, err = http_fetch(
            meta_url,
            source="plugin-discover",
            query=dataset_id,
            headers={"Accept": "application/json"},
            timeout=20.0,
        )
        if err is not None:
            raise ValueError(f"Socrata discovery failed for {meta_url}: {getattr(err, 'detail', err)}")
        try:
            data = json.loads(body or "")
        except json.JSONDecodeError as exc:
            raise ValueError(f"Socrata discovery returned non-JSON from {meta_url}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("Socrata discovery response was not a JSON object")

        cols = [
            c for c in (data.get("columns") or [])
            if isinstance(c, dict)
            and c.get("fieldName")
            and not str(c.get("fieldName")).startswith(":")
            and str(c.get("dataTypeName") or "").lower() not in ("location", "point", "multipolygon", "polygon")
        ]
        name_hints = (
            "vendor", "contractor", "payee", "recipient", "company", "owner",
            "entity", "business", "organization", "applicant", "name", "title", "description",
        )
        text_cols = [
            str(c["fieldName"]) for c in cols
            if str(c.get("dataTypeName") or "text").lower() in ("text", "string", "")
        ]
        search_field = next(
            (fn for h in name_hints for fn in text_cols if h in fn.lower()),
            text_cols[0] if text_cols else (str(cols[0]["fieldName"]) if cols else "vendor_name"),
        )
        title_fields = [search_field]
        for c in cols:
            fn = str(c["fieldName"])
            if fn not in title_fields and any(k in fn.lower() for k in ("name", "title", "contract", "id", "amount", "county")):
                title_fields.append(fn)
            if len(title_fields) >= 3:
                break
        date_field = next(
            (str(c["fieldName"]) for c in cols if "date" in str(c.get("dataTypeName") or "").lower()),
            None,
        )
        raw_title = str(data.get("name") or "").strip()
        raw_desc = str(data.get("description") or "").strip().replace("\n", " ")
        summary = raw_title[:140] if raw_title else f"Socrata portal plugin ({domain}/{dataset_id})"
        corpus = f"{raw_title}: {raw_desc[:220]}".strip(": ") if (raw_title or raw_desc) else f"Socrata open-data dataset {dataset_id} on {domain}."
        return {
            "search_field": search_field,
            "title_fields": title_fields,
            "date_field": date_field,
            "summary": summary,
            "corpus": corpus,
            "discovered_columns": [str(c["fieldName"]) for c in cols[:25]],
        }

    if drv == "arcgis":
        if not layer_url:
            raise ValueError("ArcGIS discovery requires --layer-url")
        clean_layer = layer_url.strip().rstrip("/")
        if clean_layer.endswith("/query"):
            clean_layer = clean_layer[:-6]
        sep = "&" if "?" in clean_layer else "?"
        meta_url = f"{clean_layer}{sep}f=pjson"
        body, err = http_fetch(
            meta_url,
            source="plugin-discover",
            query=clean_layer,
            headers={"Accept": "application/json"},
            timeout=20.0,
        )
        if err is not None:
            raise ValueError(f"ArcGIS discovery failed for {meta_url}: {getattr(err, 'detail', err)}")
        try:
            data = json.loads(body or "")
        except json.JSONDecodeError as exc:
            raise ValueError(f"ArcGIS discovery returned non-JSON from {meta_url}: {exc}") from exc
        if not isinstance(data, dict) or data.get("error"):
            raise ValueError(f"ArcGIS discovery error from {meta_url}: {data.get('error') if isinstance(data, dict) else 'bad shape'}")

        skip_types = {
            "esriFieldTypeOID",
            "esriFieldTypeGeometry",
            "esriFieldTypeGlobalID",
            "esriFieldTypeBlob",
            "esriFieldTypeRaster",
        }
        skip_exact = {"objectid", "objectid_1", "fid", "globalid", "shape", "geom", "geometry", "maplegend"}
        skip_prefixes = ("shape_", "shape__", "st_area", "st_length", "st_perimeter")
        usable: list[dict] = []
        for f in (data.get("fields") or []):
            if not isinstance(f, dict) or not f.get("name"):
                continue
            fname = str(f["name"])
            ftype = str(f.get("type") or "")
            flow = fname.lower()
            if ftype in skip_types or flow in skip_exact or any(flow.startswith(p) for p in skip_prefixes):
                continue
            usable.append(f)

        str_fields = [str(f["name"]) for f in usable if f.get("type") == "esriFieldTypeString"]
        arc_hints = ("owner", "business", "name", "entity", "company", "parcel", "apn", "address", "site", "situs", "desc")
        search_field = next(
            (fn for h in arc_hints for fn in str_fields if h in fn.lower()),
            str_fields[0] if str_fields else (str(usable[0]["name"]) if usable else "OwnerName"),
        )
        title_fields = [search_field]
        for f in usable:
            fn = str(f["name"])
            if fn not in title_fields and any(h in fn.lower() for h in ("parcel", "apn", "owner", "name", "address", "county", "city")):
                title_fields.append(fn)
            if len(title_fields) >= 3:
                break
        out_fields = ",".join(str(f["name"]) for f in usable[:8]) if usable else None
        raw_name = str(data.get("name") or "").strip()
        raw_desc = str(data.get("description") or "").strip().replace("\n", " ")
        summary = raw_name[:140] if raw_name else "ArcGIS REST layer plugin"
        corpus = f"{raw_name}: {raw_desc[:220]}".strip(": ") if (raw_name or raw_desc) else f"Esri ArcGIS REST layer at {clean_layer}."
        return {
            "search_field": search_field,
            "title_fields": title_fields,
            "out_fields": out_fields,
            "summary": summary,
            "corpus": corpus,
            "discovered_fields": [str(f["name"]) for f in usable[:25]],
        }

    raise ValueError(f"--discover is supported for 'socrata' and 'arcgis' drivers (got {driver!r})")


def scaffold_manifest(
    name: str,
    *,
    driver: str,
    domain: str | None = None,
    dataset_id: str | None = None,
    layer_url: str | None = None,
    endpoint: str | None = None,
    rows_path: str | None = None,
    total_path: str | None = None,
    search_field: str | None = None,
    title_fields: list[str] | None = None,
    out_fields: str | None = None,
    date_field: str | None = None,
    corpus: str | None = None,
    summary: str | None = None,
    pack: str | None = None,
    target_dir: Path | str | None = None,
    beat: str | None = None,
) -> Path:
    """Create and validate a starter declarative JSON manifest plugin."""
    pack = fold_alias(pack, beat, "pack", "beat", "keyword")
    clean_name = "".join(c if (c.isalnum() or c in "_-") else "_" for c in name.strip().lower()).strip("_")
    if not clean_name:
        raise ValueError("Plugin name must contain alphanumeric characters")
    drv = driver.strip().lower()
    if drv not in ("socrata", "arcgis", "rest"):
        raise ValueError(f"Unsupported driver {driver!r}; choose 'socrata', 'arcgis', or 'rest'")

    if drv == "socrata":
        if not domain or not dataset_id:
            raise ValueError("Socrata plugin scaffold requires --domain and --dataset")
        from urllib.parse import urlsplit as _urlsplit
        clean_domain = domain.strip()
        if "://" in clean_domain:
            clean_domain = _urlsplit(clean_domain).netloc or clean_domain
        clean_domain = clean_domain.strip("/")
        eff_sf = (search_field or "vendor_name").strip()
        manifest = {
            "name": clean_name,
            "driver": "socrata",
            "policy_name": clean_name,
            "domain": clean_domain,
            "dataset_id": dataset_id.strip(),
            "search_field": eff_sf,
            "title_fields": list(title_fields) if title_fields else [eff_sf],
            **({"date_field": date_field} if date_field else {}),
            "summary": summary or f"Socrata portal plugin ({clean_domain}/{dataset_id})",
            "corpus": corpus or f"Socrata open-data dataset {dataset_id} on {clean_domain}.",
            "not_searched": [
                f"Other datasets on {clean_domain} not matching {dataset_id}",
                "Records redacted or excluded from the agency open-data export",
            ],
            "caveats": [
                "Search spellings reflect portal records; use `--where` for exact SoQL column filters.",
            ],
            "exact_match_supported": None,
            "counts": True,
            "tier": 1,
            "limits": {"per_minute": 20, "per_hour": 400, "min_interval_s": 0.5},
        }
    elif drv == "rest":
        if not endpoint:
            raise ValueError("REST plugin scaffold requires --endpoint")
        manifest = {
            "name": clean_name,
            "driver": "rest",
            "policy_name": clean_name,
            "endpoint": endpoint.strip(),
            "rows_path": (rows_path or "results").strip(),
            **({"total_path": total_path.strip()} if total_path else {}),
            "summary": summary or f"JSON REST plugin ({clean_name})",
            "corpus": corpus or f"JSON REST endpoint at {endpoint.strip()}.",
            "not_searched": [
                "Records excluded or paginated beyond the API endpoint query window",
            ],
            "caveats": [
                "Query semantics match the upstream JSON API defaults.",
            ],
            "exact_match_supported": False,
            "counts": bool(total_path),
            "tier": 1,
            "limits": {"per_minute": 20, "per_hour": 400, "min_interval_s": 0.5},
        }
    else:
        if not layer_url:
            raise ValueError("ArcGIS plugin scaffold requires --layer-url")
        eff_sf = (search_field or "OwnerName").strip()
        manifest = {
            "name": clean_name,
            "driver": "arcgis",
            "policy_name": clean_name,
            "layer_url": layer_url.strip(),
            "search_field": eff_sf,
            "title_fields": list(title_fields) if title_fields else [eff_sf],
            **({"out_fields": out_fields} if out_fields else {}),
            "summary": summary or f"ArcGIS REST layer plugin ({clean_name})",
            "corpus": corpus or f"Esri ArcGIS REST layer at {layer_url.strip()}.",
            "not_searched": [
                "Neighboring GIS services or unrecorded filings not synced to this ArcGIS layer",
            ],
            "caveats": [
                "Owner/entity spellings match the GIS layer attributes; use `--where` for custom SQL filters.",
            ],
            "exact_match_supported": True,
            "counts": True,
            "tier": 1,
            "limits": {"per_minute": 20, "per_hour": 400, "min_interval_s": 0.5},
        }

    clean_pack = (
        "".join(c if (c.isalnum() or c in "_-") else "-" for c in pack.strip().lower()).strip("-")
        if pack and pack.strip()
        else None
    )
    if clean_pack:
        manifest["pack"] = clean_pack

    sp = spec_from_manifest(
        manifest,
        origin=f"manifest:{clean_pack}/{clean_name}.json" if clean_pack else f"manifest:{clean_name}.json",
        default_pack=clean_pack or "custom",
    )
    register(sp)
    out_dir = plugins_dir(target_dir)
    target_parent = (out_dir / clean_pack) if clean_pack else out_dir
    target_parent.mkdir(parents=True, exist_ok=True)
    out_path = target_parent / f"{clean_name}.json"
    out_path.write_text(json.dumps(manifest, indent=2) + "\n")
    return out_path


# --- Built-in source specifications ---

_BUILTIN_SPECS: list[SourceSpec] = build_builtin_specs(
    SourceSpec, Arg, QueryArg, ConformanceProbe
)
BUILTIN_SPECS = _BUILTIN_SPECS

for _s in _BUILTIN_SPECS:
    register(_s)
    SOURCE_OPTIONS[_s.name] = _s.resolved_options()
load_plugins()


def _accept_beat_keyword() -> None:
    """`SourceSpec(beat=...)` still works, as an alias of `pack=` (removed in 0.3.0)."""
    original = SourceSpec.__init__

    def __init__(self, *args, beat=None, **kwargs):
        if beat is not None:
            kwargs["pack"] = fold_alias(kwargs.get("pack"), beat, "pack", "beat", "keyword")
        original(self, *args, **kwargs)

    __init__.__wrapped__ = original
    SourceSpec.__init__ = __init__


_accept_beat_keyword()
