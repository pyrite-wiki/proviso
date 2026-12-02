# Contributing to Proviso

## The rule that matters most

**An empty result is never reported as an absence unless it is genuinely one.**

Every code path that can return `VerifiedAbsence` must be able to defend its bounds: the exact query string or filter (`ASKED`), what was excluded (`NOT searched`), and any upstream indexing or truncation limits (`caveats`). If any required engine was rate-limited or errored, `verified_absence()` downgrades the outcome to `RateLimited` — do not bypass that invariant.

When adding or modifying a source:

1. Ask what happens when the caller passes a plausible-but-wrong identifier type (e.g. a PIID to a numeric ID endpoint, or a domain to an entity endpoint). Returning `VerifiedAbsence` instead of `AccessBlocker` in that situation is a bug.
2. Route standard requests through `run_source()` so caching, `CachePoisoned` refusal, shape markers, and error typing stay uniform.
3. Add the new source to `tests/test_every_source_absence.py` and `proviso/core/conformance.py` so the 6-point epistemic contract (transport failures, HTTP 429, malformed payloads, positive fixtures, and empty fixtures) is verified automatically.

## Reporting issues

Use the GitHub issue templates in `.github/ISSUE_TEMPLATE/`:

- **`false-negative.md` (highest priority):** Include the exact command, full outcome/coverage output, the URL/query showing the record exists, and what you were investigating when the wrong identifier or endpoint failed.
- **`friction.md`:** Usability friction that did not produce a wrong answer. Redact first; the private-log protocol is in [docs/feedback.md](docs/feedback.md).
- **`new-source.md`:** Name the concrete research question the source answers, its access shape, and what a scoped absence means.

## Tests & packaging checks

```bash
python3 -m venv .venv && ./.venv/bin/pip install -e '.[test]'
./.venv/bin/python -m pytest
./.venv/bin/python -m proviso.cli plugin check --all-optional
./.venv/bin/python -m pip wheel --no-deps --no-build-isolation -w dist .
```

Regression tests for false-negative bugs should explain in their docstring *why* the negative was invalid.

## Browser tier boundaries

`ALLOWED_HOSTS` in `proviso/core/browser.py` is restricted to public records — court dockets, government registries, and public agency portals. Never add paywalls, authenticated accounts, or personal-data scrapers.

## Style

Match the surrounding code. Keep comments focused on *why* invariants, API quirks, and epistemic boundaries exist.
