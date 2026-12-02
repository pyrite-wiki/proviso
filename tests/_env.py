"""Allowlisted environment builder for subprocess tests."""
from __future__ import annotations

import os
from pathlib import Path

_SUBPROCESS_ENV_ALLOWLIST = (
    "PATH",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "SYSTEMROOT",
    "PYTHONPATH",
    "VIRTUAL_ENV",
)


def clean_subprocess_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    """Build a scrubbed environment dict for child processes from a strict allowlist.

    Copies only minimal runtime variables (PATH, LANG, LC_ALL, TMPDIR,
    SYSTEMROOT, PYTHONPATH, VIRTUAL_ENV), points HOME at a throwaway directory
    under ``tmp_path``, and applies explicit ``extra`` overrides. Developer
    tokens (COURTLISTENER_TOKEN, SOCRATA_APP_TOKEN, GEMINI_API_KEY, etc.) and
    workstation config paths never leak into child processes.
    """
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    env: dict[str, str] = {}
    for key in _SUBPROCESS_ENV_ALLOWLIST:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env["HOME"] = str(home)
    env.update(extra)
    return env
