# Logging friction

Agents and people doing real work with Proviso hit friction: a flag that did not
mean what its name suggests, an outcome that was true but not useful, a source
that needed a detour. A silent workaround is the most expensive failure mode: it
hides a defect and costs you the time spent routing around it. Log it.

This is usability feedback, not a bug report and not a code review. If the tool
reported a **false absence**, that is a different, higher-priority channel: use
the `false-negative` issue template.

## Where to write: private by default

Raw notes go to a file only you can read:

- `FEEDBACK.local.md` in the working directory (the default), or
- the path in `PROVISO_FEEDBACK`.

`FEEDBACK.local.md` is in this repository's `.gitignore`, so it is never
committed by accident. The file is created readable only by you (`0600`). Raw
notes may name the task, the subject of an investigation, a ticket, or a local
path, which is why the default is private. `FEEDBACK.example.md` is the
template.

```bash
proviso feedback "sec --cik 320193 returned RateLimited with no window named; expected which window and when it reopens" --severity medium
```

`proviso feedback` appends a timestamped entry and prints the path it wrote. It
never opens the store. Pass `-` as the text to read the entry from stdin. If you
point `PROVISO_FEEDBACK` at a file inside a git checkout that git would track, it
warns on stderr.

## What to log

One entry per friction point. Say:

1. **What you tried**: the exact command or MCP call.
2. **What happened**: the outcome type and what was unclear, missing or wrong.
3. **What you expected**.
4. **Severity**: `low` (a papercut), `medium` (cost time, did not change the
   answer), `high` (blocked the task or risked a wrong conclusion).

Also worth a line: what you had to look up or guess, and what you did instead.
Append; never edit an earlier entry. Rough and precise beats polished. A clean
run is a data point too; say so in one line.

## Reporting it publicly

Public reports go to GitHub issues, **redacted**, using the
`friction` issue template (`.github/ISSUE_TEMPLATE/friction.md`). Before you
paste anything from your private log:

- replace people, organizations, vendors, committees and places with stable
  placeholders (`<person-a>`, `<vendor-a>`, `<county-a>`), the same placeholder
  for the same entity throughout;
- describe the task by its kind ("a federal-court docket watch"), not by its
  ticket or project name;
- remove local paths and identifiers of your own files and systems;
- keep public identifiers that *are* the bug: an endpoint, a PIID, a public
  government domain.

Redaction is the only edit you make to an entry when moving it from the private
log to an issue.
