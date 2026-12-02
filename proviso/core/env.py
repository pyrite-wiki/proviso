"""Deprecated names from evidence-search, accepted with a warning until 0.3.0.

Proviso is the renamed successor to evidence-search. Scripts, CI jobs and agent
configs written for it still set `EVIDENCE_*` variables and pass `--beat`.
Ignoring those silently would change behaviour with no signal (a custom rate
limit, a blocked-host override or a contact address would simply stop applying),
so the old names keep working, loudly, for one deprecation window.

* The new name always wins. If both are set the old one is ignored and the
  warning says so.
* One warning per process per name, to stderr (stdout is JSON and MCP framing).
* Removal release: `REMOVAL_RELEASE`. Every warning names it.

JSON output uses the new names only; no alias is emitted there.
"""
from __future__ import annotations

import contextlib
import contextvars
import os
import sys
import threading

#: The release that removes every alias in this module.
REMOVAL_RELEASE = "0.3.0"

#: PROVISO_* variable -> the EVIDENCE_* variable that used to set it.
#:
#: PROVISO_DB and PROVISO_ARCHIVE are not here: their legacy names are part of the
#: store-location precedence in `store.resolve_location`, which warns for them.
ENV_ALIASES: dict[str, str] = {
    "PROVISO_ALLOW_PRIVATE_HOSTS": "EVIDENCE_ALLOW_PRIVATE_HOSTS",
    "PROVISO_ALLOWED_HOSTS": "EVIDENCE_ALLOWED_HOSTS",
    "PROVISO_BROKERS_DIR": "EVIDENCE_BROKERS_DIR",
    "PROVISO_BROWSER_CDP": "EVIDENCE_BROWSER_CDP",
    "PROVISO_BULK_DIR": "EVIDENCE_BULK_DIR",
    "PROVISO_CONTACT_EMAIL": "EVIDENCE_CONTACT_EMAIL",
    "PROVISO_ENABLED_PACKS": "EVIDENCE_ENABLED_BEATS",
    "PROVISO_ENABLED_PACKS_FILE": "EVIDENCE_ENABLED_BEATS_FILE",
    "PROVISO_FARA_DIR": "EVIDENCE_FARA_DIR",
    "PROVISO_FEC_CACHE": "EVIDENCE_FEC_CACHE",
    "PROVISO_FEC_DIR": "EVIDENCE_FEC_DIR",
    "PROVISO_ICIJ_DIR": "EVIDENCE_ICIJ_DIR",
    "PROVISO_LIMITS": "EVIDENCE_SEARCH_LIMITS",
    "PROVISO_LIMITS_FILE": "EVIDENCE_SEARCH_LIMITS_FILE",
    "PROVISO_MCP_EXTRACT_ROOTS": "EVIDENCE_MCP_EXTRACT_ROOTS",
    "PROVISO_PLUGINS_DIR": "EVIDENCE_PLUGINS_DIR",
    "PROVISO_SANCTIONS_CACHE": "EVIDENCE_SANCTIONS_CACHE",
    "PROVISO_SANCTIONS_DIR": "EVIDENCE_SANCTIONS_DIR",
    "PROVISO_SEC_UA": "EVIDENCE_SEC_UA",
    "PROVISO_TASK": "EVIDENCE_TASK",
}

#: The same names, for the store module and for tests that clear the environment.
LEGACY_ENV_NAMES = tuple(sorted(ENV_ALIASES.values()))

_warned: set[str] = set()


def warn_once(key: str, message: str) -> None:
    """Print `message` to stderr the first time `key` is seen in this process."""
    if key in _warned:
        return
    _warned.add(key)
    print(f"proviso: {message}", file=sys.stderr)


def deprecated_name_warning(old: str, new: str, *, ignored: bool = False, kind: str = "") -> str:
    """The one wording every alias warning uses."""
    what = f"{kind} " if kind else ""
    if ignored:
        return (f"{old} is ignored because {new} is also set; {new} wins. "
                f"Remove the old {what}name: support for {old} ends in {REMOVAL_RELEASE}.")
    return (f"{old} is deprecated; use {new}. "
            f"The old {what}name will be removed in {REMOVAL_RELEASE}.")


env_override_var: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "proviso_env_overrides", default=None
)


@contextlib.contextmanager
def env_overrides(values: dict[str, str]):
    """Thread/context-local environment variable overrides (replaces mutating os.environ)."""
    cur = dict(env_override_var.get() or {})
    cur.update({k: str(v) for k, v in values.items()})
    tok = env_override_var.set(cur)
    try:
        yield cur
    finally:
        env_override_var.reset(tok)


def env_get(name: str, default: str | None = None) -> str | None:
    """`os.environ.get(name)`, falling back to the deprecated EVIDENCE_* alias.

    Empty counts as unset for both names, as it did for the call sites this
    replaces. Returns the raw value; callers keep their own `.strip()`.
    """
    overrides = env_override_var.get()
    if overrides and name in overrides:
        value: str | None = overrides[name]
    else:
        value = os.environ.get(name)
    old = ENV_ALIASES.get(name)
    if old is None:
        return value if value else default
    if overrides and old in overrides:
        old_value: str | None = overrides[old]
    else:
        old_value = os.environ.get(old)
    if value:
        if old_value:
            warn_once(old, deprecated_name_warning(old, name, ignored=True, kind="variable"))
        return value
    if old_value:
        warn_once(old, deprecated_name_warning(old, name, kind="variable"))
        return old_value
    return default


def resolve_flag_aliases(ns, pairs, flag_style: str = "flag") -> None:
    """Fold deprecated argparse aliases into their new dest, in place.

    `pairs` is `(new_dest, old_dest, new_flag, old_flag)`. Each old flag was
    parsed into its own dest so we can tell which was used; the new flag wins
    when both were given.
    """
    for new_dest, old_dest, new_flag, old_flag in pairs:
        if not hasattr(ns, old_dest):
            continue
        old_value = getattr(ns, old_dest)
        new_value = getattr(ns, new_dest, None)
        used_old = bool(old_value)           # None / False / "" mean "not given"
        used_new = bool(new_value)
        if used_old and used_new:
            warn_once(old_flag, deprecated_name_warning(old_flag, new_flag, ignored=True, kind=flag_style))
        elif used_old:
            warn_once(old_flag, deprecated_name_warning(old_flag, new_flag, kind=flag_style))
            setattr(ns, new_dest, old_value)
        delattr(ns, old_dest)


def arg_get(args: dict, new: str, old: str, default=None):
    """An MCP tool argument with a deprecated alias; the new name wins."""
    has_new = args.get(new) not in (None, "", False)
    has_old = args.get(old) not in (None, "", False)
    if has_new and has_old:
        warn_once(f"arg:{old}", deprecated_name_warning(old, new, ignored=True, kind="argument"))
        return args[new]
    if has_old:
        warn_once(f"arg:{old}", deprecated_name_warning(old, new, kind="argument"))
        return args[old]
    return args.get(new, default)


def fold_alias(new_value, old_value, new: str, old: str, kind: str):
    """Pick between a new name's value and a deprecated alias's value.

    For keyword arguments and manifest keys. The new name wins when both are
    given; one warning per process names the new spelling and the removal
    release. `None`, `""` and `False` mean "not given".
    """
    has_new = new_value not in (None, "", False)
    has_old = old_value not in (None, "", False)
    if has_new and has_old:
        warn_once(f"{kind}:{old}", deprecated_name_warning(old, new, ignored=True, kind=kind))
        return new_value
    if has_old:
        warn_once(f"{kind}:{old}", deprecated_name_warning(old, new, kind=kind))
        return old_value
    return new_value


class RequestCancelled(BaseException):
    """Raised when an in-flight MCP/agent request is cancelled cooperatively."""


cancel_event_var: contextvars.ContextVar[threading.Event | None] = contextvars.ContextVar(
    "proviso_cancel_event", default=None
)


def check_cancelled() -> None:
    """Raise RequestCancelled if the current context's cancel event is set."""
    ev = cancel_event_var.get()
    if ev is not None and ev.is_set():
        raise RequestCancelled("Request cancelled")


def as_bool(v: object, default: bool = False) -> bool:
    """Coerce flexible CLI/MCP/string boolean option values safely."""
    if v is None:
        return default
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("false", "0", "no", "off", ""):
            return False
        if s in ("true", "1", "yes", "on"):
            return True
    return bool(v)
