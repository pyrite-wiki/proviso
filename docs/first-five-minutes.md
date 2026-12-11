# First five minutes with proviso

This walks from install to a cited quotation from a primary document. Every
command was run on a clean home directory; output is trimmed (`...` marks a
cut). Numbers will differ for you because the sources are live.

A search returns a typed outcome, not a bare empty list: "nothing exists",
"blocked" and "rate limited" are different outcomes with different exit codes.

## 1. Install

Proviso is alpha and installs from GitHub (it is not on PyPI yet). It installs
the commands `proviso` and `proviso-mcp`.

```bash
uv tool install git+https://github.com/pyrite-wiki/proviso@v0.2.0
# or
pipx install git+https://github.com/pyrite-wiki/proviso@v0.2.0
```

Bare `proviso` prints a start screen listing the commands below.

## 2. One-time setup

```text
$ proviso setup --non-interactive --no-warm
1. Contact email: SEC EDGAR requires one in the User-Agent; ...
   not set. Run: proviso config set contact-email <your-email>
2. CourtListener token: its API refuses anonymous requests. A free account token works.
   not set. Get one at https://www.courtlistener.com/sign-in/ ...
3. Watchlists: `investigate` screens FARA, sanctions (OFAC/EU/UK/UN) and ICIJ ...
   skipped. Run `proviso bulk warm` later; until then investigate skips them.
...
ready: 28 of 30 sources.
Next: proviso investigate "<organization>"   |   for agents: proviso skill install, ...
```

Without the flags, `proviso setup` prompts for each value.

1. **Contact email.** The SEC requires one; `sec` stays off until you set it.
2. **CourtListener token.** A free account gives you one.
3. **Watchlists.** `proviso bulk warm` downloads FARA, sanctions and ICIJ once
   (a few minutes). Until then `investigate` skips them and says so.

The rest of this page assumes `export PROVISO_CONTACT_EMAIL=<your-email>`.

## 3. Check what is ready

```text
$ proviso doctor
ready:    28 of 30 sources (needs setup: sec, courtlistener) | watchlists downloaded: 0 of 3
...
Next steps:
  1. Run `proviso setup` to add: contact email (sec), COURTLISTENER_TOKEN (courtlistener).
  2. Download the watchlists ...: `proviso bulk warm` (one-time, a few minutes). ...
  3. Try: proviso investigate "<organization>"   then read the outcome and NOT searched lines.
```

28 sources need no setup; the two that do are named.

## 4. A Hit

```text
$ proviso fedreg "Prison Rape Elimination Act"
== Hit ==
query:    Prison Rape Elimination Act
coverage: 1/1 responsive | 1 distinct index(es)
results:  20 of 237 total_matches  (this page only -- cite 237, not 20)

  1. Removing Gender Ideology From National Standards To Prevent, Detect, and Respond to Prison Rape *UNIQUE*
     https://www.federalregister.gov/documents/2026/12/03/2026-24581/...
     Proposed Rule | 2026-12-03 | Justice Department
...
$ echo $?
10
```

- `== Hit ==` is the outcome; exit code 10 lets a script branch on it.
- `query:` and `scope:` echo what was sent; `coverage: 1/1 responsive` means
  the one source you asked answered.
- `results: 20 of 237 total_matches` separates shown from total. The
  parenthesis says which to cite: 237 matched, 20 are on screen.
- Search is fuzzy (one result was a Medicare rule), so read titles.

Some sources give no total (`usaspending` prints `more: yes (pass --page 2)`).
Without a total, do not call the list complete.

## 5. An absence

```text
$ proviso fedreg "NoSuchAgencyDirective999"
== VerifiedAbsence ==
ASKED:
  'NoSuchAgencyDirective999'   [page=1, per_page=20]   via federal_register   (FUZZY -- endpoint does not honour exact-phrase matching)
  ^ this is an absence OF THESE STRINGS. A variant spelling,
    married name, or transliteration is a DIFFERENT question.
...
NOT searched: agency actions never published in the Federal Register, the underlying rulemaking dockets on regulations.gov

BOUNDED NEGATIVE -- citable AS SCOPED, not as an absolute:
  Not found in 1 searched corpus/corpora; NOT searched: ...
$ echo $?
11
```

`VerifiedAbsence` (exit 11): the source answered cleanly with nothing.

- **ASKED** lists the exact strings sent. A variant spelling, a married name or
  a transliteration is a different question; ask it separately.
- **NOT searched** names what this source cannot see.
- **BOUNDED NEGATIVE** is the sentence you may cite: not found in this corpus
  for these strings. Proviso prints VERIFIED NEGATIVE (absolute) only when
  every endpoint matched exactly, nothing was left unsearched and no caveat
  applies.

## 6. A non-answer

With a scratch `HOME` and no contact email, ask the SEC:

```text
$ proviso sec '"CoreCivic"'
== AccessBlocker ==
coverage: 0/1 responsive | ERRORED: sec
mechanism: not-configured

SETUP NEEDED -- not a negative finding and not a block; nothing was searched.
detail:    SEC EDGAR requires a real contact email ... Nothing was searched. THIS IS NOT AN ABSENCE.
fix:       run `proviso setup` (guided), or see `proviso doctor`.
$ echo $?
2
```

An `AccessBlocker` means the question was not asked (a 403, a bot wall, a
JavaScript-only page, a wrong ID format, or missing setup as here). It is never
an absence. Fix the cause and ask again.

| Exit | Outcome | Meaning |
| --- | --- | --- |
| 10 | Hit | Matches found |
| 11 | VerifiedAbsence | Clean search, nothing found; citable as scoped |
| 12 | AccessBlocker | Blocked or unreachable; never an absence |
| 13 | RateLimited | Budget, spacing or 429; retry later |
| 14 | AwaitingHuman | Queued for a person (`proviso gate ui`) |
| 15 | Held | Retrieved and hashed, quarantined by a safety check |
| 2 | usage error or not-configured | Nothing was searched |

## 7. Investigate an organization

```text
$ proviso investigate "CoreCivic"
== Hit ==
investigate: 'CoreCivic'
sources queried: usaspending, samgov, sec, gleif, nonprofit, lda, epa, cfpb, fedreg
skipped cold bulk: fara, sanctions, icij
sources: 7 with hits, 2 verified absent, 0 incomplete  |  identifier-pivot searches: 3 with hits
result rows by match quality: 14 exact, 236 strong, 6 weak

Discovered identifier pivots:
  cik: 0001070985
...
Bounded verified absences:
  [cfpb] 0 matches
  [fedreg] 0 matches

Incomplete / blocked sources (DO NOT claim negative):
  [fara] ColdBulkSkipped: local bulk index not yet warmed; run `proviso bulk warm` or pass --include-cold-bulk
  ...
Not queried:
  CourtListener token not configured: courtlistener
  not in the investigate suite: arcgis, brokers, crossref, ...
```

Read it from the bottom. The watchlists were skipped, so this run says nothing
about FARA, sanctions or offshore leaks, and CourtListener was not queried.
"Incomplete" and "Not queried" are what you may not claim as clean. The pivots
(CIK, EIN, LEI) are identifiers found along the way; they are more reliable
than name variants.

`--json` returns the same for programs. Check `summary` first:

```json
"summary": {"verified_absence_sources": ["cfpb", "fedreg"],
  "incomplete_sources": {"fara": {"type": "ColdBulkSkipped", ...}, ...},
  "is_complete": false}
```

`is_complete: false` means a source was skipped or blocked; with
`--sources usaspending,fedreg` it was `true`, though `not_queried` still lists
the rest. `--json` is a compact digest; `--full` adds the per-source report.

## 8. Quote a primary document

```text
$ proviso extract https://www.oig.dhs.gov/sites/default/files/assets/2018-10/OIG-18-86-Sep18.pdf --grep "noose"
== Extract == https://www.oig.dhs.gov/sites/default/files/assets/2018-10/OIG-18-86-Sep18.pdf
source:   PDF text layer (37,089 chars, exact, pdftotext)
  [noose] p.4 ...we observed braided bedsheets, referred to as “nooses” by center staff and  1 The Intergovernmental Service Agreement (IGSA) was established between the...
...
source: https://www.oig.dhs.gov/sites/default/files/assets/2018-10/OIG-18-86-Sep18.pdf  sha256: 66bb5c1e7da41e48107bfad288708c48fe6b6e48fe513e7ffd1ad89a172599a5  capture: 66bb5c1e7da4  retrieved: 2026-12-07T08:49:15Z  text: text-layer
```

Matches are verbatim, with page numbers. The last line is provenance: URL,
SHA-256 of the retrieved bytes, retrieval time. A citation from it:

> DHS Office of Inspector General, OIG-18-86 (Sept. 2018), p. 4: inspectors
> "observed braided bedsheets, referred to as 'nooses' by center staff."
> Retrieved 2026-12-07, sha256 66bb5c1e7da4...

A `--grep` with no match in a document that was read exits 11 and says "This is
an absence IN THIS DOCUMENT ONLY".

## 9. Use it from an agent

```bash
proviso skill install                  # default target: claude
proviso skill install --target codex   # also: cursor, antigravity
```

For an MCP client:

```json
{
  "mcpServers": {
    "proviso": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/pyrite-wiki/proviso@v0.2.0", "proviso-mcp"],
      "env": {
        "PROVISO_CONTACT_EMAIL": "<your-email>"
      }
    }
  }
}
```

If you installed with `uv tool install`, use `"command": "proviso-mcp"` with `"args": []`.

## 10. Where next

- `proviso sources` lists each source with what it does not cover.
- Docs: [architecture](architecture.md), [adding a source](adding-a-source.md),
  [coming from evidence-search](coming-from-evidence-search.md).
- [Logging friction](feedback.md), or run
  `proviso feedback "what you tried, what happened, what you expected"`.
