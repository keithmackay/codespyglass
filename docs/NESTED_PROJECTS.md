# Nested projects and report choices

CodeSpyglass can assess a folder that contains several repositories or package roots. It asks how the reader wants those scopes reported before starting an interactive scan. The report follows the same order at every scope:

1. **Composition:** size, language composition and detected project boundaries.
2. **Analysis:** evidence-based metric priorities, including independent language breakouts and repository activity.
3. **What is missing:** unavailable evidence, incomplete checks and the steps needed to close those gaps.

Detected boundaries describe checkout/package structure. They do not prove which applications or services are deployed.

## Choose report and activity presentation

```shell
# Overall report with per-project and per-language breakdowns
codespyglass scan PATH --report-layout overall --activity-view aggregate --output OUTPUT_DIR

# Separate scope reports
codespyglass scan PATH --report-layout subprojects --output OUTPUT_DIR

# Both overall and separate scope reports
codespyglass scan PATH --report-layout both --activity-view separate --output OUTPUT_DIR

# Remember explicit choices for later runs of this scan root
codespyglass scan PATH --report-layout overall --activity-view aggregate --save-project-preferences
```

The layout options are:

| Choice | Reader result |
|---|---|
| `overall` | One system report, with project composition, language-specific metrics and activity drilldowns. |
| `subprojects` | Separate report bundles for the detected scopes, with an index linking them. Shared/root files remain an explicit scope when present. |
| `both` | An overall report and separate scope bundles, linked through the collection index. |

An overall report uses the normal four output files. Subproject-only mode writes a top-level `report.html` collection index, `collection.json` and reconciled `files.csv`; it does not imply a root `results.json` or `report.md`. Both mode retains the normal overall bundle and adds `collection.json`. Child bundles live under `subprojects/<project-id>/`, including `subprojects/root/` for shared files when present. Each scope bundle contains the normal HTML, Markdown, inventory CSV and normalized JSON artifacts. Child scopes are analyzed independently; a parent scope excludes deeper detected scopes so the inventory is not counted twice. Aggregate system counts are descriptive totals, never an average of metric grades. Collection mode requires a dedicated output directory that is neither the scan root, a detected project root, nor an ancestor containing a project root; it checks planned output collisions before scanning. A collection supports at most one hundred report scopes, including shared/root files. A child JSON above 128 MiB remains available in its report, while the collection index marks its summary coverage partial rather than silently dropping evidence.

For an overall report, `--activity-view separate` leads with repository-level activity. `--activity-view aggregate` leads with combined observed repository-commit records and retains each repository's results in a drilldown. Both choices preserve coverage and the selected date window. Separate subproject reports default to separate activity when no activity preference is supplied.

On an interactive terminal, missing choices are prompted when nested scopes are found. Answering a prompt remembers the resulting preferences. A scan with saved preferences does not ask again. Unattended nested scans (no interactive terminal) use the flags or saved preferences, and otherwise fall back to `--report-layout overall` and `--activity-view aggregate`, printing a line to stderr for each value they chose; these fallbacks are not saved. `--report-layout subprojects` does not need an overall-activity choice.

Discovery does not treat a package manifest under a test, example or script folder (`test`, `tests`, `__tests__`, `spec`, `specs`, `e2e`, `testing`, `testdata`, `fixtures`, `example`, `examples`, `sample`, `samples`, `scripts`, at any depth, except a package named that way directly inside a workspace folder such as `packages/testing`) as a nested project: those files stay in the enclosing scope. A Git repository or worktree marker in such a folder still marks a nested project.

Explicit flags override saved values for that run. Add `--save-project-preferences` to retain the new values. These choices are independent of `--minimal`, networked dependency lookups and developer identity tracking.

## Preference storage

Preferences are local CodeSpyglass configuration, outside the scanned checkout. A SHA-256 filename keys the file to the canonical scan root; the stored JSON contains only `schema_version`, `report_layout`, `activity_view` and, when chosen, the relative `vendored` and `excludes` folder patterns, without the absolute scan path, project name or encryption seed.

An `--ai-delivery` answer of `yes` or `no` that was saved with `--save-project-preferences` is kept in the same file as `ai_delivery`; `auto` is not stored.

| Platform | Default folder |
|---|---|
| macOS | `~/Library/Application Support/CodeSpyglass/project-preferences/` |
| Windows with `APPDATA` | `%APPDATA%/CodeSpyglass/project-preferences/` |
| Linux and fallback | `${XDG_CONFIG_HOME:-~/.config}/codespyglass/project-preferences/` |

`CODESPYGLASS_CONFIG_DIR` can select an absolute CodeSpyglass configuration directory; preference files live in its `project-preferences` child. CodeSpyglass rejects a preference location inside the target checkout, symbolic-link preference files/directories, oversized or malformed files and unknown formats. Saving is atomic and uses an owner-private temporary file. Deleting the relevant keyed preference file makes the next nested interactive scan ask again. Moving a checkout changes its preference key.

## Scope detection and composition

Discovery recognizes `.git` directories and worktree `.git` files, plus conservative manifest-directory clues such as `package.json`, `pyproject.toml`, `pom.xml`, `go.mod`, `Cargo.toml`, `Gemfile`, `composer.json`, Gradle files and solution files. A nested manifest already covered by a child repository does not create another application automatically. Conventional workspace folders can expose monorepo package scopes; an ordinary example package inside a single root project does not automatically become an application. Individual `.csproj` files are not each treated as applications.

Discovery follows the normal hidden-file and exclusion settings, inspects Git markers without descending into Git metadata, and never follows source symlinks. Its default bounds are twelve directory levels and twenty thousand directories. Unreadable or bounded discovery is reported as partial. An output directory nested inside a project excludes that output subtree, not the project's ancestors.

Each inventoried file belongs once to its deepest detected boundary. Files outside child scopes belong to a shared/root scope. The composition section shows:

- total files and nonblank physical lines;
- languages, files, LOC and each language's percentage of total system LOC;
- each project's LOC and share of system LOC; and
- each language's share within a project and its contribution to the system total.

All inventoried text contributes to the denominator, including generated/vendor and unrecognized formats. Binary files contribute bytes and file counts but zero LOC. Percentages are independently rounded; an empty LOC population has zero percentage rather than NaN. These are size observations, not quality grades or verified runtime topology.

## Metric priorities by language

Every supported language row retains its capability profile, raw measurements, status and measured/applicable file denominators. Source-only priorities are calculated independently within the language and project boundary:

- imperative syntax profiles: branching, function length, nesting, selected security patterns and source-analysis completeness;
- SQL profiles: selected source-security evidence and analysis completeness, with callable metrics preserved as not applicable; and
- infrastructure profiles: selected configuration evidence and analysis completeness, with callable metrics not applicable.

Raw metrics retain all source origins. Findings that judge the team's code exclude generated and vendored files, and project-code priorities exclude generated, vendor and unknown-origin files. Folder-selection choices (`--include-folder`, `--exclude-folder`, guided and remembered choices) are re-rooted for each child scope the same way: anchored paths inside a child lose the child prefix, name-only patterns apply everywhere, and category flags apply unchanged; each child report shows its own folder tree. A `--vendored` or `--assess-vendored` glob is re-rooted for each child scope; a child project at or inside a vendored folder is vendored in full (`**`), so its own report grades none of it; `project` means no reviewed artifact rule matched, not verified authorship. A parser failure remains unavailable evidence rather than a favorable zero. Unsupported inventory formats can appear in composition without an invented source-quality grade.

Findings are filtered to the language and deepest scope by their evidence paths before grading. Global dependency, license, testing, documentation and repository metrics are not copied to every language or assigned through an ecosystem guess such as npm meaning JavaScript alone. A complete child scan may produce its own dependency/testing evidence for that child. There is no combined language, project or system quality score. See [the priority rubric](PRIORITY_RUBRIC.md) and [capability profiles](CAPABILITY_PROFILES.md).

## Repository activity

When the root has no Git history, CodeSpyglass can still review each discovered child repository. Each exact Git worktree root is collected independently; a plain subfolder cannot inherit the parent's history and masquerade as another repository. Duplicate canonical folders are reviewed once. The collector reads the selected local HEAD and UTC committer-date window, with an inclusive `--until` day; it does not fetch branches or missing history.

Per-repository evidence includes observed commits, numstat file-change entries, author-account counts and concentration, observed UTC range, yearly rows, shallow status, commit-cap coverage and any incomplete reason. It exposes no author names, emails, commit hashes or stable author pseudonyms. Detailed encrypted developer tracking is a separate feature and is not implied by ordinary repository activity.

The default bounds are 10,000 commits per repository, sixty seconds per history read (twenty per other Git command), one hundred repositories and a 120-second total collection budget. History is streamed and aggregated commit by commit, so the size of Git's output (large `--numstat` listings on busy repositories) never limits how much history is read; one commit keeps at most a bounded number of file entries. When a read reaches the commit limit, the time limit or a Git error, the newest whole commits are kept and the repository is partial, with a reason naming the bound and the commits and dates read. The repository-activity, developer-activity and git-history analyzer statuses each state the window they covered. Counts from shallow or capped history remain partial; so do partial clones (`--filter=blob:none`), whose file contents CodeSpyglass never fetches: commits, authors and changed paths are read from tree differences, renamed files count as one deletion and one addition, and line counts elsewhere in the report are unavailable rather than zero; failed or unreviewed histories use null values instead of zero. A valid empty repository or empty selected date window can have a measured zero.

Aggregate counts sum **repository-commit records**, not globally distinct commits. Clones and worktrees may share commits; that provenance stays explicit. Per-repository author-account counts are never added into a supposed unique team size, and aggregate `unique_author_accounts` remains null. File-change entries are neither unique files nor lines changed; Git's default merge behavior can omit merge file records. Activity is descriptive evidence, not employee productivity, ownership assurance or delivery performance.

## JSON and review boundaries

The outer results schema remains 1.0. `project_structure_contract_version: "1.0"` accompanies `project_structure`, and `repository_activity` has its own contract version. Scope records the chosen layout, activity presentation and relative subproject boundaries. [Output schema](OUTPUT_SCHEMA.md) describes the fields; [privacy guidance](PRIVACY.md) covers the full embedded evidence and local preferences.

The full evidence browser supports project/language filtering so a metric can lead to the records for its own scope. Loading a separate result remains a local display operation, with the original report's ratings clearly distinguished. Manual screen-reader, direct-file/platform, release and remaining SQL procedural/HANA/Sybase acceptance remain separate gates; passing nested-scope fixtures does not close them.

## Verified Ainstein example — 2026-11-30

The selected overall/aggregate run has 830 files and 143,733 nonblank physical LOC. All source files belong once to these scopes:

| Scope | LOC |
|---|---:|
| Shared / root files (three files) | 8,599 |
| AinsteinAIWebAPIs | 11,560 |
| Cube | 6,194 |
| finance | 43,904 |
| frontend | 22,287 |
| sports | 8,884 |
| SportsCube | 24,756 |
| ui-framework | 17,549 |
| Total | 143,733 |

All seven child Git histories complete and aggregate to 1,390 repository-commit records and 7,859 numstat file-change entries, with per-repository drilldowns and no summed author identities. Saved preferences are reused by an unattended scan without report/activity flags. The final [presentation verification](REPORT_PRESENTATION.md#nested-project-revision-verification--2026-11-30) records full tests, reconciliations and browser evidence; broader acceptance gates remain open independently.
