"""Persistent user configuration for Proviso (`~/.proviso/config.json`).

Stores non-secret operator defaults (such as polite-pool `contact_email`)
without initializing the SQLite `store.db` ledger.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any


CONFIG_FILE_ENV = "PROVISO_CONFIG_FILE"
KNOWN_CONFIG_KEYS: dict[str, str] = {
    "contact-email": "contact_email",
    "contact_email": "contact_email",
}
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PLACEHOLDER_DOMAINS = frozenset({
    "example.com",
    "example.net",
    "example.org",
    "invalid",
    "localhost",
    "test",
})


def config_path() -> Path:
    """Return the config JSON path (`$PROVISO_CONFIG_FILE` or `~/.proviso/config.json`)."""
    env = (os.environ.get(CONFIG_FILE_ENV) or "").strip()
    if env:
        return Path(env).expanduser()
    return Path.home() / ".proviso" / "config.json"


def load_config() -> dict[str, Any]:
    """Read-only load of persisted config; returns `{}` when absent or unreadable.

    Never creates directories or files.
    """
    path = config_path()
    try:
        if not path.is_file():
            return {}
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    return dict(raw)


def _normalize_key(key: str) -> str:
    k = (key or "").strip().lower()
    canonical = KNOWN_CONFIG_KEYS.get(k)
    if canonical is None:
        valid = ", ".join(sorted(k_name for k_name in KNOWN_CONFIG_KEYS if "-" in k_name))
        raise ValueError(f"Unknown config key {key!r}. Supported keys: {valid}")
    return canonical


def is_placeholder_email(value: str) -> bool:
    """True when `value` contains an email whose domain is a reserved placeholder domain.

    Matches the documentation domains (`example.com/.net/.org`) and the reserved TLDs
    (`.invalid`, `.test`, `localhost`), so copy-pasted examples such as
    `you@example.org` never become a shared identity sent to upstreams.
    """
    for m in re.finditer(r"[^@\s<>()\[\];:,]+@([^@\s<>()\[\];:,]+)", str(value or "")):
        dom = m.group(1).lower().rstrip(".")
        if dom in _PLACEHOLDER_DOMAINS or any(dom.endswith("." + ph) for ph in _PLACEHOLDER_DOMAINS):
            return True
    return False


def validate_contact_email(value: str) -> str:
    """Validate an operator email address for polite-pool / SEC Fair Access use."""
    raw = str(value or "")
    if "\r" in raw or "\n" in raw:
        raise ValueError("contact_email must not contain newline or carriage-return characters.")
    cleaned = raw.strip()
    if not cleaned or not _EMAIL_RE.match(cleaned):
        raise ValueError(f"Invalid email address {value!r}; expected format like name@domain.com.")
    local, domain = cleaned.rsplit("@", 1)
    if not local or not domain:
        raise ValueError(f"Invalid email address {value!r}.")
    if is_placeholder_email(cleaned):
        raise ValueError(
            f"Placeholder domain {domain!r} is not accepted for persisted config; "
            "provide your real contact email address."
        )
    return cleaned


def _write_config_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_name = fh.name
            fh.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    except BaseException:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise


def set_config_value(key: str, value: str) -> tuple[Path, dict[str, Any]]:
    """Validate `key`/`value` and atomically persist to `config_path()` (mode 0o600)."""
    canonical = _normalize_key(key)
    if canonical == "contact_email":
        clean_val: Any = validate_contact_email(value)
    else:
        clean_val = value
    path = config_path()
    current = load_config()
    current[canonical] = clean_val
    _write_config_atomic(path, current)
    return path, current


def unset_config_value(key: str) -> tuple[Path, dict[str, Any]]:
    """Remove `key` from `config_path()` if the file exists."""
    canonical = _normalize_key(key)
    path = config_path()
    current = load_config()
    if canonical in current:
        current.pop(canonical, None)
        _write_config_atomic(path, current)
    return path, current
