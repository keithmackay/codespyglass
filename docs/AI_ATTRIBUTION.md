# Declared AI authorship

The **Declared AI authorship** section of `report.html` and `report.md`, and the
`ai_attribution` block of `results.json`
([schema](../schemas/ai-attribution-v1.schema.json)), estimate how much of a
codebase and how many of its changes **declare** AI assistance.

It measures declared or attributable AI authorship, not true AI involvement.
Many assistants leave no trace, so the real share can be higher than the upper
bound. The figures feed no grade, priority or brief tile.

## What is reported

| Measure | Numerator (lower bound) | Denominator | Needs |
|---|---|---|---|
| Pull requests | Pull requests with explicit AI attribution | All pull requests the hosting service returned | `--hosted github` or `--hosted azure-devops` |
| Commits | Non-merge commits with explicit AI attribution | All non-merge commits in the window | Local Git |
| Code at HEAD | Non-blank source lines at HEAD whose introducing commit has explicit AI attribution | All attributable source lines at HEAD (introducing commit read and in the window) | Local Git with file contents |
| Lines added | Source lines added in the window by commits with explicit AI attribution | All source lines added in the window (Git numstat) | Local Git with file contents |

Every measure is a **range**:

- **Lower bound**: explicit attribution only. You can be confident that the
  history makes the claim. The claim itself is not verified.
- **Upper bound**: also counts suggestive signals (see below). Lower
  confidence. It is still not an estimate of undeclared AI use.

Each row also shows its denominator and how much could be classified at all
(for example, lines at the shallow-clone boundary or from commits older than the
commit limit cannot be attributed and are left out of the denominator, and the
"Classifiable" column says how many).

Pull requests need hosted data. Without `--hosted` the pull-request row reads
**Not available**, never 0%. Local Git cannot see pull requests, so the report
gives the commit ratio instead and labels it as commits.

When nothing carries a recognised declaration, the report says
**0 attributable (of N); blind spots apply**, never "0%" and never "0% AI".

Per-language figures use the same language classification as the rest of the
report. Per-developer figures appear only when developer tracking is on, under
the same pseudonymous labels (`dev 01`) as the contributor section, and with the
same small-sample thresholds as [line rework](DEVELOPER_ACTIVITY.md#line-rework):
a developer with fewer than 3 commits or fewer than 50 attributable lines shows
counts but no share.

## Signals

| Signal | Band | Strength | What it shows | What it cannot show |
|---|---|---|---|---|
| `Co-authored-by:` (or `Co-developed-by:`) trailer naming a listed assistant | explicit | strong claim | The committer declared an AI co-author (for example `Co-Authored-By: Claude <noreply@anthropic.com>`). | Which lines the assistant wrote, how much a person edited them, or whether the trailer is genuine. |
| `Assisted-by:` / `Generated-by:` / `AI-assisted-by:` trailer naming a listed assistant | explicit | strong claim | A declared assistant. | The extent of assistance. |
| "Generated with <assistant>" footer (often with a robot emoji) | explicit | strong claim | A declared generating tool (for example Claude Code's footer). | Which parts were generated. |
| AI-agent author account (Copilot coding agent, `claude[bot]`, `devin-ai-integration[bot]`, `Name (aider)` and others) | explicit | strong | The commit or pull request was authored by a listed AI-agent account. | Human edits before merge. |
| Agent branch name (`copilot/`, `claude/`, `codex/` and others in the table) | explicit | convention | A hosted pull request came from an agent branch-name convention. Hosted data only. | Anything if a person reused the convention. |
| Pull-request label such as `ai-generated` or `ai-assisted` | explicit | declaration | The team labelled the pull request. Hosted data only. | How consistently labels are applied. |
| Unlisted bot account whose name looks like an AI agent (`acme-ai-agent[bot]`) | suggestive | weak | Possible agent automation. | That the bot uses AI. Upper bound only. |
| Co-author trailer naming such an unlisted bot | suggestive | weak | As above. | As above. |
| Robot-emoji "generated" footer naming no listed tool | suggestive | weak | Some generator was declared. | Which tool, or that it was AI. Upper bound only. |
| AI-assistant configuration files at HEAD (`CLAUDE.md`, `AGENTS.md`, `.cursor/rules`, `.cursorrules`, `.github/copilot-instructions.md`, `GEMINI.md`, `.aider.conf.yml`, `.windsurfrules`) | context | context only | The team has configured assistants. | That any given change used AI. Never counted in a ratio. |

**Non-AI automation** (Dependabot, Renovate, GitHub Actions, pre-commit.ci,
semantic-release and unlisted bots that do not look like AI agents) is its own
category. Those commits and pull requests count in the denominator but in
neither bound, and the report states how many there were.

**Trailers are claims.** A forged-looking or mistaken trailer still counts as
claimed attribution. CodeSpyglass reports what the history declares; it does
not verify it.

**Deliberately excluded.** Statistical style, burstiness or "AI-looking code"
detectors are not implemented. They are unreliable, and mixing their guesses
into the ratio would give false precision. Commit prose other than trailer and
footer lines, and pull-request titles and descriptions, are not interpreted.

## Known blind spots

- Assistants and editors that leave no trace (inline completions, chat
  copy-paste, local agents without trailers) are invisible.
- Squash merges can drop co-author trailers and footers. GitHub copies
  co-authors into a squash commit, but other hosts and manual squashes may not.
  The report counts commits that look like hosted squash merges
  (`squash_merge_like_commits`) so you can judge the risk.
- Rebases keep messages, but amends and interactive rebases can drop or rewrite
  trailers.
- Copy-paste from an AI chat, and human edits to AI output, look like human
  code.
- AI used only for review, planning, tests run elsewhere or design is not
  visible in authorship.
- Code at HEAD uses `git blame`: a line belongs to the commit that last changed
  it, so a later human edit moves an AI line to that person, and the reverse.
  Whitespace-only changes are ignored (`-w`).
- Pull-request descriptions are not read, so a "Generated with" note that only
  appears there is not seen.

## How it is collected

Everything runs on the local clone, read-only, with argument-array Git commands,
timeouts and lazy fetching disabled. Scanned code is never executed. Per
repository:

1. One `git log -z` pass (newest first, at most 20,000 commits) reads each
   commit's author name/email, committer email, date and message, classifies it
   and keeps only the class. Merge commits are classified (their lines can
   survive at HEAD) but excluded from the commit ratio.
2. One `git log --numstat` pass over the window counts source lines added.
3. `git ls-tree` lists the files at HEAD; in-scope source files (at most 3,000
   per repository, sorted by path) are attributed with
   `git blame --porcelain -w HEAD`, four files at a time, 30 seconds per file and
   180 seconds overall, up to 3,000,000 lines.

Only team source code in **checked folders** counts for the line ratios
([folder selection](GETTING_STARTED.md)), with the same rules as the code
metrics: generated, vendored, excluded, documentation and configuration files
are skipped, and test folders are unchecked by default. The commit and
pull-request ratios cover whole commits and pull requests.

`--since` and `--until` set the window. Lines at HEAD whose introducing commit
is outside the window are reported as `outside_window_lines` and are not in the
denominator.

### Explicit states

Like the other history analyses, each repository has a `state`:

| State | Meaning |
|---|---|
| `completed` | Everything in scope was read. |
| `shallow` | Shallow clone: lines from the boundary commit are unattributable (`boundary_lines`). |
| `partial_clone` | Partial clone without file contents: commits are classified, line measures are **not available**. CodeSpyglass never fetches; use a full clone or `git fetch --refetch`. |
| `limit_reached` | The commit, file or line limit was reached; older commits' lines count as `unread_commit_lines`. |
| `timed_out` | A time limit stopped a read; files not read are counted. |
| `history_unavailable` | Git could not read the history (or part of it). |
| `skipped` | The repository was not read. |

Unmeasured figures are null, never zero.

## Options and privacy

- On by default for `codespyglass scan`; omitted with `--minimal` and when the
  `repository` section is not requested.
- `--no-developer-tracking`: repository-level ratios stay on because they store
  no identities; the per-developer breakdown is off. Commit classification at
  repository level is therefore not treated as developer tracking.
- Hosted pull-request figures need the existing `--hosted` opt-in. They reuse
  the pull-request list already fetched for the flow metrics; two fields were
  added to that same request (branch name and up to ten label names), read only
  to classify and never stored. No new network destination is contacted.

Never stored: commit messages or subjects, trailer values, author or committer
names and emails, commit ids, branch names, label names, file contents. Stored:
counts, shares, repository paths, language names, states and the methodology.
See [privacy](PRIVACY.md#declared-ai-authorship).

## Extending the assistant table

The reviewed list lives in
[`src/codespyglass/data/ai-assistants-v1.json`](../src/codespyglass/data/ai-assistants-v1.json)
and is shared with the bot-author predicate in `author_kinds.py` (line rework
treats listed AI-agent accounts as bots too). Each assistant has:

- `id` and `label`;
- `emails`: published commit addresses, as full-match regular expressions;
- `logins`: GitHub bot or app logins, without `[bot]`;
- `names`: product names that are not also common personal names (Claude,
  Devin and Jules match only with a product qualifier, a bot account or a
  published address);
- `footers`: full-line patterns for "Generated with" footers;
- `branch_prefixes`: agent branch-name prefixes for hosted pull requests.

`generic_labels` lists pull-request label patterns. To add or correct an entry:
cite the assistant's published convention in the pull request, edit the JSON,
bump `version` if matching changes meaning and update `reviewed`, then add a
case to `tests/unit/test_ai_attribution.py` (both a match and a person who must
not match). The table's id, version and review date are written into every
report's methodology.
