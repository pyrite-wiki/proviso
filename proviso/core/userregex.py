"""Bounded matching for agent-supplied regular expressions (#58).

`extract --grep` and the CourtListener docket `grep` run a pattern the caller
wrote over up to 50 MB of text. A pattern with catastrophic backtracking
(`(a|aa)+$`) under the standard-library `re` engine runs for hours, holds the
GIL the whole time, and cannot be interrupted by a signal or a watchdog
thread: one bad pattern hangs the CLI or wedges the MCP server.

The third-party `regex` engine checks a deadline inside its matching loop, so
`timeout=` really does stop a runaway match. Its default (VERSION0) syntax is
the `re` syntax, so existing patterns keep their meaning. A pattern that runs
out of time raises `PatternTooExpensive`; callers report it as a usage error
naming the pattern. It never becomes an empty match list, which would read as
"not in this document".
"""
from __future__ import annotations

import regex

from .env import env_get

#: Seconds one pattern may spend over one document (all of its matches). A
#: literal or simple alternation over 50 MB finishes in about a second; only a
#: pathological pattern comes near this.
DEFAULT_TIMEOUT_S = 10.0
_TIMEOUT_ENV = "PROVISO_REGEX_TIMEOUT_S"


class PatternTooExpensive(Exception):
    """An agent-supplied pattern exceeded its matching time budget."""

    def __init__(self, pattern: str, timeout_s: float) -> None:
        self.pattern = pattern
        self.timeout_s = timeout_s
        super().__init__(
            f"grep pattern {pattern!r} was too expensive: matching stopped after "
            f"{timeout_s:g}s (catastrophic backtracking, e.g. nested or overlapping "
            "quantifiers like `(a|aa)+`). Simplify the pattern or pass a literal. "
            "Nothing was concluded about the document. THIS IS NOT AN ABSENCE."
        )


def timeout_s() -> float:
    raw = (env_get(_TIMEOUT_ENV) or "").strip()
    try:
        val = float(raw) if raw else DEFAULT_TIMEOUT_S
    except ValueError:
        val = DEFAULT_TIMEOUT_S
    return val if val > 0 else DEFAULT_TIMEOUT_S


def compile_user_pattern(pattern: str):
    """Compile case-insensitively; an invalid regex is searched as a literal."""
    try:
        return regex.compile(pattern, regex.IGNORECASE)
    except (regex.error, ValueError, TypeError):
        return regex.compile(regex.escape(pattern), regex.IGNORECASE)


def finditer(rx, text: str, *, pattern: str, budget_s: float | None = None):
    """Yield matches of `rx` over `text`, raising `PatternTooExpensive` past the budget."""
    budget = timeout_s() if budget_s is None else budget_s
    try:
        yield from rx.finditer(text, timeout=budget)
    except TimeoutError as exc:
        raise PatternTooExpensive(pattern, budget) from exc


def search(rx, text: str, *, pattern: str, budget_s: float | None = None):
    budget = timeout_s() if budget_s is None else budget_s
    try:
        return rx.search(text, timeout=budget)
    except TimeoutError as exc:
        raise PatternTooExpensive(pattern, budget) from exc
