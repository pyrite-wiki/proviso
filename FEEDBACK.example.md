# Proviso friction log (template)

Copy this file to `FEEDBACK.local.md` (gitignored), or set `PROVISO_FEEDBACK` to
another path. `proviso feedback "..."` appends an entry for you. Append only;
never edit an earlier entry. Rough notes beat polished ones, and a clean run is
a data point too: say so in one line.

Protocol: [docs/feedback.md](docs/feedback.md).

## 2026-01-01T00:00:00Z [medium]

- **Tried:** `proviso sec "Example Corp" --form 10-K` to find the filing list.
- **Happened:** `RateLimited` after one call, with no hint which window was exhausted.
- **Expected:** the outcome to say which window and when it reopens.
- **Workaround:** waited and re-ran; lost about two minutes.
- **Severity:** medium (cost time, did not change the answer).
