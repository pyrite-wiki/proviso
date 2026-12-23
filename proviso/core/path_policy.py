"""Shared local-file path allowlist and credential-file refusal policy.

Enforced in core (below MCP, CLI, and library callers) so every surface
shares the same safety boundary for local file extraction and recheck.
"""
from __future__ import annotations

import os
from pathlib import Path
import tempfile

from .archive import default_archive_path
from .env import env_get

SENSITIVE_PARTS = frozenset({
    ".ssh", ".aws", ".gnupg", ".kube", ".env", ".netrc", ".npmrc", ".pypirc",
    ".zsh_history", ".bash_history",
})
SENSITIVE_NAMES = frozenset({
    "id_rsa", "id_ed25519", "id_ecdsa", "credentials",
    "store.db", "store.db-wal", "store.db-shm", "store.db-journal",
    ".zsh_history", ".bash_history",
})
SENSITIVE_SUBPATHS: tuple[tuple[str, ...], ...] = (
    (".config", "courtlistener"),
)


def has_sensitive_subpath(parts_low: tuple[str, ...]) -> bool:
    for sub in SENSITIVE_SUBPATHS:
        n = len(sub)
        if n <= len(parts_low):
            for i in range(len(parts_low) - n + 1):
                if parts_low[i : i + n] == sub:
                    return True
    return False


def local_path_allowed(
    target: str,
    *,
    extra_roots: list[str | Path] | None = None,
) -> tuple[bool, str]:
    """Restrict local file access to safe roots and non-credential files.

    Allowed roots:
      * current working directory
      * Proviso archive directory (`default_archive_path()`)
      * system temp directory (`tempfile.gettempdir()`)
      * any directories listed in `PROVISO_EXTRACT_ROOTS` or
        `PROVISO_MCP_EXTRACT_ROOTS` (os.pathsep-separated)
      * any explicit `extra_roots` passed by the caller
    """
    try:
        resolved = Path(target).expanduser().resolve()
    except OSError as e:
        return False, f"Invalid local path: {e}"

    archive_root = default_archive_path().resolve()
    try:
        rel_to_archive = resolved.relative_to(archive_root)
        in_archive = True
    except ValueError:
        rel_to_archive = None
        in_archive = False

    parts_low_tuple = tuple(part.lower() for part in resolved.parts)
    parts_low = set(parts_low_tuple)
    proviso_blocked = ".proviso" in parts_low and not in_archive
    if in_archive and rel_to_archive is not None:
        if any(part.lower() == ".proviso" for part in rel_to_archive.parts):
            proviso_blocked = True

    if (
        proviso_blocked
        or (parts_low & SENSITIVE_PARTS)
        or has_sensitive_subpath(parts_low_tuple)
        or resolved.name.lower() in SENSITIVE_NAMES
        or resolved.name.lower().startswith(".env.")
    ):
        return False, f"Refused: {target!r} points to a sensitive credential or ledger file."

    roots = [
        Path.cwd().resolve(),
        archive_root,
        Path(tempfile.gettempdir()).resolve(),
    ]
    for env_name in ("PROVISO_EXTRACT_ROOTS", "PROVISO_MCP_EXTRACT_ROOTS"):
        raw_env = (env_get(env_name) or "").strip()
        if raw_env:
            for raw_r in raw_env.split(os.pathsep):
                if raw_r.strip():
                    roots.append(Path(raw_r.strip()).expanduser().resolve())
    if extra_roots:
        for raw_r in extra_roots:
            if str(raw_r).strip():
                roots.append(Path(raw_r).expanduser().resolve())

    for root in roots:
        try:
            resolved.relative_to(root)
            return True, ""
        except ValueError:
            continue

    return (
        False,
        "Refused: local file access is restricted to HTTP(S) URLs or local files inside "
        "the workspace, archive, or temp directory (extend via PROVISO_EXTRACT_ROOTS or "
        "PROVISO_MCP_EXTRACT_ROOTS).",
    )
