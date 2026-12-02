"""Friction log: a private, append-only place for agents to say what hurt.

A workaround nobody reports is the most expensive failure mode: it hides a
defect and costs the worker the time spent routing around it. So there is a
documented destination (see docs/feedback.md) and a command that appends to it.

Private by default: the file is `FEEDBACK.local.md` in the working directory
(gitignored), or the path in `PROVISO_FEEDBACK`. It is created `0600`, and a
destination inside a git checkout that git would track gets a warning, because
raw notes may name the task, the subject and local paths. Public reports are a
separate, redacted act (a GitHub issue; see the friction issue template).
"""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

ENV = "PROVISO_FEEDBACK"
DEFAULT_NAME = "FEEDBACK.local.md"
SEVERITIES = ("low", "medium", "high")


def feedback_path() -> Path:
    """`$PROVISO_FEEDBACK` if set, else `FEEDBACK.local.md` in the working directory."""
    explicit = (os.environ.get(ENV) or "").strip()
    return Path(explicit).expanduser() if explicit else Path.cwd() / DEFAULT_NAME


def tracked_by_git(path: Path) -> bool:
    """True if `path` sits in a git checkout and git would not ignore it.

    Best effort: no git, no checkout, or any error means False (stay quiet).
    """
    try:
        parent = path.resolve().parent
        probe = subprocess.run(
            ["git", "-C", str(parent), "check-ignore", "-q", "--", str(path.resolve())],
            capture_output=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False
    return probe.returncode == 1       # 0 = ignored, 128 = not a checkout


def append_entry(text: str, severity: str | None = None, path: Path | None = None) -> dict:
    """Append one timestamped entry; return `{path, entry, created, tracked}`."""
    text = text.strip()
    if not text:
        raise ValueError("feedback text is empty")
    if severity is not None and severity not in SEVERITIES:
        raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}")
    dest = Path(path) if path is not None else feedback_path()
    dest.parent.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    heading = f"## {stamp}" + (f" [{severity}]" if severity else "")
    entry = f"{heading}\n\n{text}\n"
    created = not dest.exists()
    fd = os.open(dest, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        # Entries are appended whole and separated by a blank line, so two
        # workers writing at once do not interleave inside one entry.
        size = os.fstat(fd).st_size
        os.write(fd, (("\n" if size else "") + entry).encode("utf-8"))
    finally:
        os.close(fd)
    return {"path": str(dest), "entry": entry, "created": created,
            "tracked": tracked_by_git(dest)}
