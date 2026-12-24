# Output artifacts

An overall scan writes six UTF-8 files. A scan with developer identity encryption also writes a separate encrypted identity map. Subproject-only and combined layouts add a collection index and child bundles as described under [nested project artifacts](#nested-project-artifacts).

Results written before the product rename (2026-12-18) carry `codescan_version` instead of `codespyglass_version`, `codescan.*` classifier/rule identifiers and, for collections, `artifact_type: "codescan.collection"`. The outer schema stays 1.0: the key holds the same value, every CodeSpyglass reader accepts the former spelling, and new output never writes it.

- `report.html`: self-contained offline reader report organized as **1. Composition; 2. Analysis; 3. What is missing**. System/project/language composition and LOC percentages appear before five-point metric priorities. Grades 1–3 show the observed problem, next action and drilldown; grades 4–5 and supporting technical records start collapsed; information gaps are collected in the third section. Metric details include conditional improvement targets, five criteria, coverage and at most ten path/measurement/package examples. Metric ratings are not blended into a score; the opening brief's area grades and overall grade are a separate heuristic roll-up (see [EXECUTIVE_BRIEF.md](EXECUTIVE_BRIEF.md)). The main page keeps selected component datasets and nearby metric/finding detail. Its top navigation uses existing five-point rating colors for the most urgent rated metric in each supported section; descriptive/unrated sections are grey. Complete data exploration is on the linked evidence page. The static priority overview remains readable with JavaScript disabled.
- `evidence.html`: self-contained offline complete evidence browser, embedding the exact normalized JSON with search, filters, paging, structured details, local JSON loading/reset and downloads. Main-report dataset links can select a section/filter through a safe encoded URL fragment. No sibling JSON fetch or external assets are required; Assessment and Action plan links return to the report bundle.
- `report.md`: starts, right after its header, with the executive brief built from the same `insights.brief` data as `report.html` (overall grade and verdict with the unmeasured-areas caveat, the eight-area scorecard table, What is good, Biggest risks, Fix in this order with why, how, at most five start-here examples and an evidence link, each area's Best practices steps with Now and Best practices lines (Code health and Dependencies show a dash instead of a grade and list last), and what the scan did not measure, including hosted evidence not collected and why); when no brief exists it says the brief is unavailable and why. Evidence links go to the matching metric section in `report.md`, otherwise to `report.html`. The rest is a text presentation of the same three-part flow, with system/project/language composition first, priorities and language-specific metric rows second, and missing evidence third; supporting findings, scope/profile, per-artifact coverage, dependency/advisory/license summaries, analyzer outcomes and limitations follow. It preserves grade labels and ungraded evidence gaps without deriving a separate score. It stays a readable summary on large repositories: each finding lists at most its first 20 evidence records (the order `report.html` shows them) with a count and link for the rest, priority examples are bounded the same way, and advisory and licence tables show at most 200 rows with a count and pointer to `evidence.html` and `results.json`.
- `findings.md`: every finding with its complete evidence list, grouped by category, with an anchor per finding that `report.md` links to. It ends with an "Analyzers with incomplete results" list naming each partial or failed analyzer and its reason, so a finding that could not be produced is not silently missing. It can be large; `results.json` holds the same evidence as structured data.
- `files.csv`: original columns `path`, `language`, `loc`, `blank_lines`, `bytes`, and `is_binary`, followed by additive `file_format`, `file_category`, `file_category_label` and `classification_basis`, sorted by relative path.
- `results.json`: normalized evidence with outer `schema_version: "1.0"`, scan ID/version, UTC timestamps, root label, scope/profile, analyzer statuses, findings, dependency/advisory/license records, application-layer classifications and file inventory. It retains legacy score-free `metric_assessments` plus their independent `metric_assessment_contract_version: "1.0"`, and adds `priority_assessments` with separate `priority_assessment_contract_version: "1.0"`. It also adds `project_structure_contract_version: "1.0"`, `project_structure` and `repository_activity`. These independently scoped priority, project/activity and language contracts are described below. Application-layer records retain relative paths, classifier/rule IDs, confidence and basis. Scope records user excludes, in-root output exclusion and sensitive developer-mapping exclusion. Vulnerabilities preserve supplied affected-range events, fixed versions and advisory timestamps, and expose validated CVE IDs and canonical overview links as described below.
- `developer-identities.enc.json` (standard scan): authenticated encrypted mapping from pseudonymous developer IDs to canonical names/emails, exact author aliases, aggregate activity, and UTC yearly activity. Names/emails do not appear in the Markdown/JSON report. `--minimal` and `--no-developer-tracking` omit it.

LOC currently means nonblank physical lines. It is not comment-aware and does not measure executable statements. A file is binary when it contains a NUL byte, starts with a known binary signature (PNG, GIF, JPEG, ZIP, gzip, 7-Zip, RAR or ELF; a `%PDF-` header counts only with a `%%EOF` marker in the last 1 KiB), or has an extension that only names binary formats (PDF, images other than SVG, fonts, office documents, compressed archives, WebAssembly, audio, video and SQLite). Extensions that also name text formats, such as `.lib`, `.db` and `.obj`, are judged by their content. An uncompressed PDF can contain no NUL byte, so the signature and extension rules keep its bytes out of line counts. Binary files remain in inventory with their byte count and extension-derived language, but line counts are zero and `is_binary` is true. Dependency lockfiles (see the file classification contract) stay in inventory with their measured `total_lines`, `blank_lines` and `bytes`, but report `loc` 0, so they add nothing to headline, category, language or project LOC. Invalid UTF-8 without NUL is decoded with replacement for line counting. Language is inferred only from filename extension; unknown extensions remain `unknown`. Unreadable discovered files are excluded from CSV and totals and named in a finding with partial inventory status. Absolute scan paths and file contents are not written to these artifacts.

Project-controlled strings are HTML-escaped in `report.html` and Markdown-escaped in `report.md`; invalid Unicode and HTML-forbidden C0/C1 control characters are normalized in the HTML presentation. Normalized evidence values remain unchanged in `results.json`. The HTML bundles its CSS and evidence-browser JavaScript and loads no remote scripts, fonts, analytics or other assets. Complete normalized evidence is embedded in evidence.html as inert escaped JSON so the browser does not depend on fetching a sibling JSON file. Direct `file://` browser/platform acceptance remains a separate verification gate; no sibling JSON is fetched automatically. Explicit CVE/advisory links navigate to external overviews only when a reader opens them. The sibling `files.csv` and `results.json` remain available independently.

The static summary clips individual dynamic text values above 2,000 characters and limits long evidence tables to 100 records; priority examples remain bounded at ten. These are summary display limits, not limits on collected evidence. Routine metric/finding/advisory/analyzer links open nearby bounded panels using the original detail nodes; closing or pressing Escape restores their order and focus. Dataset links open evidence.html with matching filters; individual record details open near their rows on that page. Top-level navigation remains navigational, and no-JavaScript links retain canonical anchors. In-report evidence navigation exposes complete matching records through pagination and readable record details. Raw JSON remains an expert alternative. Embedded data preserves the full normalized result; values are rendered as text, and characters that could terminate the inert JSON payload are escaped without changing their parsed values.

`package_license_missing` lists every exact package version the deps.dev HTTP license lookup queried without recording a license: `ecosystem`, `package`, `version` (the dependency's own spelling), `category` (`not found in registry`, `identity mismatch` or `no response`), `source_path` and, for a mismatch, the `returned_version`. It is empty when that lookup did not run. Dependency records carry `aliases`: install names an npm lockfile gave the registry package recorded in `name`.

Every analyzer status that is `partial` or `skipped` carries a specific `message` naming the limit or condition hit, with counts where they apply (for example the composition graph's node cap and how many files it left out, the history window a bounded Git read covered, or the per-file reasons a language pack could not measure); `tests/unit/test_analyzer_status_reasons.py` fails on an empty, generic or count-only reason.

Vulnerability results are absent when scanning is disabled or incomplete; check analyzer status to distinguish those cases from a completed scan with no findings. Online OSV and package-license checks are enabled by default for the standard CLI profile; use `--minimal` to omit them.

Dependency records include `source_path` for a primary manifest and `source_paths` for all manifests that contributed the same ecosystem/package/version/version-kind record.

## Advisory exceptions contract 1.0

Optional top-level `advisory_exceptions` is present only when the repository or
`--advisory-exceptions` supplies a record of accepted advisories. `vulnerabilities`
and every count and grade then hold open matches only. The object contains
`contract_version`, `checked_on` (the UTC date re-check dates were compared with),
`files` (path, format, folder covered, number of exceptions, read error),
`open_count` and `accepted_count` (distinct package-version/advisory pairs, aliases
counted once), and these lists:

- `accepted`: the match, its `exception` (`advisory_ids`, `package`, `reason`,
  `recheck_on`, `source`), any `also_recorded` exceptions that accept it too, and the
  full `vulnerabilities` records it removed.
- `not_applied`: an exception with `status` (`lapsed`, `no_reason`, `unusable` or
  `outside_folder`), a `detail` sentence and the `matches` it named.
- `stale` and `not_checked`: exceptions that matched nothing in a completed lookup,
  or that an incomplete lookup could not check.
- `notes`: limits of this run, such as advisories hidden by other scanner settings.

With `--report-layout subprojects`, `collection.json` has an `advisory_exceptions`
object without counts or `accepted`; its lists hold the repository-wide exceptions
that no project report could match.

## Run contact metadata

Optional top-level `run_contact` contains exactly `name`, `email`, and `phone`
(string or null for the optional phone). New interactive runs collect name/email
before analysis; unattended callers can provide flags or a typed RunContact.
The field is omitted for legacy/no-contact runs rather than invented from Git,
account profiles or private identity decoders. The same validated contact flows
to overall and child report bundles and is listed in Markdown.

Assessment and Complete evidence share a header component/style with the same
project/source UTC scan date/contact, differing in page title/active marker.
Email is a safely encoded mailbox-only mailto link; phone is optional text.
Header links are same-folder relative `report.html` and `evidence.html`. Invalid
legacy contact values are omitted from the header safely; complete raw evidence
remains available. Re-rendering does not replace the source date with today's.

Name/email/phone are intentionally present in these local artifacts; they are
not developer aliases and are excluded from all benchmark preview profiles.
Contact values are never saved in setup preferences or looked up online.

## Scan timing contract 1.0

New scans add `scan_timing.version: "1.0"` with monotonic elapsed seconds:
`collection_seconds`, `local_analysis_seconds`, `advisory_license_seconds` and
`optional_static_tools_seconds`. The last three components reconcile to the
collection total within floating-point rounding. Disabled tool blocks are zero.
Local analysis includes built-in analyzers, Git history, ratings and code map;
collection excludes setup, installation, pre-scan scope selection, rendering and
artifact writes. `project_discovery` distinguishes reuse from timed discovery.
Coarse environment fields contain OS, architecture and logical CPU count only.
This is elapsed scan time, not controlled throughput. Old or renderer-only
reports omit the object rather than invent a base runtime. See the
[public benchmark proposal](PUBLIC_BENCHMARKS_PROPOSAL.md) for comparability,
privacy and future public-data decisions. No benchmark data is uploaded.

## External tool contract 1.0

`external_tool_contract_version: "1.0"` and `external_tool_runs` retain normalized
optional upstream runs. Each run names its tool/version/license, original rule
and severity, relative path/line, overview references, metrics, status/reason,
preparation outcome, elapsed time, input coverage and execution/configuration
provenance. No raw logs, secret matches, source snippets or private executable
paths are intended in shareable records. Missing/incomplete tools do not become
clean results or contribute to native CodeSpyglass grades. OSV uses its existing
advisory/license evidence rather than duplicating findings. See [native tool
profiles](NATIVE_TOOLS.md).

## SonarQube contract 1.0

When `--extra-tool sonarqube` is selected, results.json adds
`sonarqube_contract_version: "1.0"` and a top-level `sonarqube` block
([schema](../schemas/sonarqube-section-v1.schema.json)); the matching
`external_tool_runs` entry (`tool_id: "sonarqube"`) keeps only the run summary and
has no findings. The block holds SonarQube's own values, never CodeSpyglass grades:

- `status` (`completed`, `partial`, `skipped`, `failed`) and an owned `reason`
  (for example "SonarQube not run: Java 21 or newer not found");
- `tool` (pinned and server-reported version, scanner version, licenses), `java`
  (`found`, `missing` or `too_old`, major version, source `bundled`, `JAVA_HOME` or
  `PATH`, never a path) and `rule_set` (quality profile names per language and the
  quality gate name);
- `quality_gate` (`OK`, `WARN`, `ERROR`, `NONE` or `not_available`, with conditions)
  and `ratings` (SonarQube's A to E reliability, security, maintainability and
  security-review ratings, with `basis` `multi_quality_rules` or
  `standard_experience`);
- `metrics`: numeric SonarQube measures by key where reported: `bugs`,
  `vulnerabilities`, `security_hotspots`, `security_hotspots_reviewed`,
  `code_smells`, `sqale_index` (minutes), `sqale_debt_ratio`, the
  `software_quality_*` issue counts, remediation effort and debt ratio,
  `duplicated_lines_density`, `duplicated_lines`, `duplicated_blocks`,
  `duplicated_files`, `ncloc`, `lines`, `files`, `functions`, `classes`,
  `statements`, `complexity`, `cognitive_complexity`, `comment_lines_density`, and
  `coverage`, `lines_to_cover`, `uncovered_lines` only when a coverage report was
  imported;
- `coverage` (`measured` or `not_available`, percent, number of report files);
- `languages`: per language, the selected-file count, coverage state
  (`analysed_from_source`, `analysed_without_binaries`, `skipped_needs_build`,
  `not_in_community_build`, `measured_only`) and SonarQube's lines of code;
- `issues`: complete `total` and facet counts (`by_severity` on the `impact` or
  `legacy` scale, `by_type`, `by_software_quality`, `by_language`), `top_rules` (up
  to 20), and at most `row_limit` (100) `rows`, most severe first, each with rule
  key and name, severity, legacy severity, type, software qualities, relative path
  and line. `rows_complete` says whether every issue is listed. No issue messages,
  source text, flows or authors;
- `analysis_warnings` (owned summaries, never SonarQube's text), `snapshot` counts,
  `timings`, `cleanup` (`deleted` or `failed`), and the fixed `data_handling`,
  `edition_limits` and `comparison_notes` texts plus run `limitations`.

## Developer activity contract 1.0

`developer_activity_contract_version` identifies the optional structured
`developer_activity` collection. The collection is null when omitted. It has
status, identity mode, collection time, requested/observed UTC bounds and limits;
`totals`, `developers`, `repositories`, `timeline`, `repository_developers` and
`areas` retain complete normalized pseudonymous evidence. Generic `dev01` IDs
and display labels are fixed within the report, including across its products,
but are not cross-report identity keys. No author names/emails, GitHub handles,
commit SHAs, private decoder paths or decoder records enter this collection.

Monthly rows group repository × developer × UTC committer month. Repository
rows retain individual coverage; unknown totals stay null. Changed areas use
directory-path proxies and include commits, repeated file-change entries,
numeric text additions/deletions and binary-entry counts. Area commit totals
overlap. Additive `language_activity` rows contain `repository`, `developer_id`,
`language`, integer UTC committer `year`, `additions`, `deletions`,
`file_change_entries` and `binary_file_entries`. `language_activity_coverage`
records path-only classification, unknown formats, history status, row limits
and omitted counters. Binary entries have unknown line changes and contribute
no numeric text counts; zero text counts do not mean unchanged binary content.
On a partial clone (`git clone --filter=blob:none`) CodeSpyglass never fetches the
missing file contents, so it reads changed paths without them: commits,
developers, dates and file-change entries stay measured, the repository is
`partial` with a reason, and every row (repository, totals, developer, area,
language, month, omitted counters) that includes such entries carries
`line_unmeasured_file_entries` with `additions` and `deletions` set to null,
never zero. Renamed files then count as one deletion and one addition. The
private identity map omits line counts it could not measure.
The collection contract remains 1.0 with additive fields; older evidence may
omit them. See [definitions, private decoder and limits](DEVELOPER_ACTIVITY.md).

The additive AI co-author revision adds `contribution_kind` to language/year
rows (`no_ai_coauthor_recorded`, `ai_coauthored`, `unknown`), first/last UTC
`first_commit_at` / `last_commit_at` bounds to those rows and
`repository_developers`, and up to twelve `monthly_changes` entries per annual
row. Each month has `month` (`YYYY-MM`) and the same four text/binary counters;
monthly counts reconcile to the annual row. Coverage includes a versioned
`coauthor_classifier` and `contribution_kind_counts` (commit counts, including
empty commits). Only final trailers and exact published identities classify AI;
no collected trailer identities or bodies are serialized. Absence is not proof
of no AI. See [rate formulas and interpretation](DEVELOPER_ACTIVITY.md).

The additive line-rework revision adds `developer_activity.rework`
([schema](../schemas/developer-rework-v1.schema.json), its own
`contract_version: "1.0"`). It is present only when developer tracking ran. It
has `status` (`completed`, `partial`, `skipped` or `failed`), a nullable
`reason`, `window_days`, `since`, `until`, `time_basis`, `definitions`,
`thresholds`, `limits`, a versioned `bot_classifier`, `totals`, `developers`,
`repositories`, `languages`, `noise` and `limitations`. Every metric row has
`authored_lines`, `authoring_commits`, `classified_lines`, `pending_lines`,
`untracked_lines`, `self_reworked_lines`, `others_reworked_lines`,
`bot_reworked_lines` (part of others), `revert_reworked_lines`,
`long_lived_lines`, the three shares `self_rework_share`, `others_rework_share`
and `long_lived_share` (fractions of `classified_lines`),
`median_survival_days`, `median_survival_lower_bound_days` and `sample`
(`measured`, `not_enough_history` or `not_measured`). Shares and the median are
null unless `sample` is `measured`. Developer rows add `developer_id`, `label`
(the same aliases as the rest of the collection) and `reworked_peer_lines`.
Repository rows add `path`, `state` (`completed`, `shallow`, `limit_reached`,
`timed_out`, `partial_clone`, `history_unavailable` or `skipped`), `status`,
`reason`, `commits_read`, first/last commit and `observed_until` UTC times, and
the `shallow`, `partial_clone`, `commit_limit_reached`, `line_limit_reached` and
`timed_out` flags. Unmeasured counts are null, never zero. `noise` counts merge
and revert commits and the formatting-only, moved, bot-authored, restored,
unattributed, shallow-boundary, skipped and desynchronised changes that were
excluded. The block feeds no grade or priority. See [line rework](DEVELOPER_ACTIVITY.md#line-rework).

## Local benchmark preview contract 1.0

`codespyglass benchmarks preview` creates a separate JSON envelope and HTML field
preview. It never uploads. The envelope contains `version`,
`publication_enabled: false`, `outgoing_payload`, `field_manifest` and
`local_only`. Only the allowlisted `outgoing_payload` is candidate future
submission data; the HTML download contains that payload alone. Default core
statistics use coarse bands/known definitions and exclude all contributor rows,
paths, names and source evidence. Catalog-asserted public libraries, exact
versions, dated references and existing critical/high CVE matches require a
separate explicit selection. See the [complete field contract and exclusions](BENCHMARK_PREVIEW.md).

## File classification contract 1.2

`category_classifier` identifies `codespyglass.file-classification` version `1.2`
(1.2 adds the `type_declarations` category and labels compiled and minified
bundles `generated_build`; 1.1 adds the `test_fixture` category; 1.0 results
have none), its filename/path method and limitations. Every file retains its
original measured
`language` and adds `file_format`, `file_category`, `file_category_label` and
`classification_basis`. Format recognition is independent of analyzer support;
JSON, YAML, HTML, CSS, Markdown and MSBuild formats can be named without claiming
that their behavior was analyzed.

Exclusive category IDs are `source_code`, `configuration_data`,
`localization_data`, `dependency_metadata`, `documentation`, `generated_build`,
`third_party`, `test_fixture`, `type_declarations`, `assets_binary` and `unknown`. `test_fixture` holds every file under
a `testdata/`, `test_data/` or `test-data/` folder (the Go convention for test input);
like generated and third-party files, these are not judged as the team's code
(`counts_as_team_code`), so they stay out of complexity, nesting, parse-coverage,
source security-rule, test/documentation evidence, developer-activity and
AI-attribution code totals. Their raw records stay in `files`, and their `code_origin`
is still `team`. `type_declarations` holds ambient type declarations, which describe an
API's types and are never executed: TypeScript `*.d.ts`/`*.d.mts`/`*.d.cts`, Flow
`*.js.flow`, and script files under a `flow-typed/` folder (elsewhere, `src/@types/`
included, only the declaration suffixes count, since such folders may hold runtime code). They are
excluded from team-code grading the same way, with `code_origin` `team`, and the
cryptography review does not read them (a declared TLS protocol union is not a use of
TLS 1.0); the review's `limitations` state how many were left out. Conventional vendor (`node_modules/@types/`), build-output and test-data rules
take precedence. Compiled and minified script/style bundles are `generated_build`
(`code_origin` `generated`): a `.js`, `.mjs`, `.cjs` or `.css` file (or a `.ts`
declaration file) whose sibling `<file>.map` source map is in the scan, and a `.js`,
`.mjs`, `.cjs` or `.css` file of at least 4,096 bytes that averages 250 or more bytes
per line. The second rule uses the inventory's byte and line counts, a size heuristic
that can also catch a hand-written file with very long lines. Categories use reviewed filename/path/binary-flag
rules, not verified authorship or runtime use.
`localization_data` covers translation catalog formats (`.po`, `.pot`, `.xlf`,
`.xliff`, `.arb`, `.strings`) and JSON, YAML, TOML or properties files in an
`i18n`, `l10n`, `locale(s)`, `translation(s)` or `lang(s)` folder; the latter
get a `<format> localization catalog` file format, so they form their own row in
the language breakdown. JavaScript named `*.bundle.js`, or `*-bundle.js` in a `static`, `public`
or `wwwroot` folder, is generated bundler output, like `*.min.js`. The classifier never reads source
contents. Test snapshots (any file under a `__snapshots__` folder, and text
`.snap`, `.snap.new` and `.snapshot` files from Jest, Vitest, Insta or turbopack) are
`generated_build` with the format `Test snapshot` (issue #199), so they leave source-code
LOC and no longer read as `Unrecognized`; the headline nonblank-line total still counts
every text file. Raw file/LOC/byte totals are preserved, including zero-line binaries.

ML tokenizer tables are the one content-based rule, and it is decided while the
inventory counts lines. A file is a tokenizer table when its name is a known
tokenizer name (`merges.txt`, `vocab.txt`, `vocab.json`, `<name>-merges.txt`,
`<name>-vocab.json`, `tokenizer.json`, `bpe_simple_vocab*.txt`) **and** its text has
at least 1,000 nonblank lines, of which at least 90% of up to 10,000 evenly spaced
lines are token, token-pair (`a b`) or token-to-id (`"tok": 12,`) entries; a
`tokenizer.json` must also contain `"model"` and `"vocab"` keys. Such a file is
`assets_binary` with format `Tokenizer vocabulary/merges table`, and like a binary
it adds no LOC: its row keeps the measured `total_lines`, `blank_lines` and
`bytes`, with `loc` 0, so headline, documentation, configuration and format LOC
leave it out. The name alone never qualifies: a short `docs/vocab.txt` glossary
stays documentation and a hand-written `tokenizer.json` stays configuration.
Generated and third-party path rules still take precedence. Path-only consumers
(Git-history churn in the work estimate, developer and AI-attribution reports,
and the pre-flight folder tree) cannot read contents and keep the filename rule;
the developer and AI-attribution reports count only source code, so these files
add nothing there either way.

Jupyter notebooks (`.ipynb`) are `source_code` with format `Jupyter notebook`.
Their inventory `loc`, `blank_lines` and `total_lines` count `code` cells only
(outputs, markdown/raw cells and metadata excluded), `language` comes from the
notebook's kernel metadata (reviewed names only, else `unknown`), and the file row
adds `loc_basis`, which states the cell count, the language basis, and that
notebook code is not parsed by language packs. A notebook that cannot be parsed
(malformed JSON, over 16 MiB, over 100,000 cells) records LOC 0 and says so in
`loc_basis`; its LOC is unavailable, not zero. Only notebook rows carry `loc_basis`.

System and project composition add `categories`, `source_loc`, `source_files`
and `category_classifier`. Each present category includes ID/label, file/LOC/byte
counts, percent of its scope and percent of system LOC. Category totals reconcile
with inventory; source-only totals include only `source_code`. They are descriptive
counts, not language-parser coverage denominators or quality grades. Composition's
`languages` uses known file formats when the legacy language is `unknown`.
Registered language-profile metric rows retain their original IDs and applicability.

Dependency lockfiles are machine-generated package-manager output, so they keep the
`dependency_metadata` category but add no LOC. The rule is the exact filename,
case-insensitive: `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`,
`pnpm-lock.yaml` (and `pnpm-lock.<name>.yaml`), `bun.lock`, `bun.lockb`, `uv.lock`,
`poetry.lock`, `pdm.lock`, `Pipfile.lock`, `Cargo.lock`, `Gemfile.lock`,
`composer.lock`, `go.sum`, `gradle.lockfile`, `packages.lock.json`,
`Package.resolved`, `Podfile.lock`, `pubspec.lock`, `mix.lock` and `conan.lock`
(`DEPENDENCY_LOCKFILE_NAMES` in `src/codespyglass/file_classification.py`). Their
`classification_basis` says so, and their inventory row has `loc` 0 with the measured
physical and blank line counts kept, so headline LOC, the dependency category's LOC,
the language and project composition and the pre-flight folder tree's line counts
leave them out. A lockfile under a conventional third-party or generated path keeps
that category, and still has `loc` 0. Dependency, licence and advisory readers parse
the files directly and are unaffected. Git-history consumers use the same filename
rule: the work estimate counts lockfile changes as dependency work, and the developer
and AI-attribution reports count only source code, so lockfile churn is already left
out there. Scans saved before this rule keep the LOC they recorded.

HTML/Markdown composition groups formats without rules and below 1% of system
LOC into an expandable Other row. The threshold uses exact whole-system format
LOC and the same eligible set across projects. This is presentation only: the
normalized `languages` arrays, per-file fields, CSV and embedded evidence remain
complete and unaggregated. A displayed Other group is not the `unknown` category.

The complete evidence browser filters inventory by category and lists largest
files first. Older imported JSON remains readable with explicit missing
classification labels rather than being reclassified as genuine unknowns.

Generated ORM migration schema snapshots are `generated_build`, with their own
`classification_basis`, and like binaries they add no LOC: the row keeps its measured
`total_lines`, `blank_lines` and `bytes`, with `loc` 0, so headline, category,
language and project LOC, the pre-flight folder tree and the setup's vendored-folder
suggestions leave them out. The rule needs the tool's folder layout and its generated
filename together: Drizzle Kit `<drizzle|migrations>/meta/<number>_snapshot.json` and
`<drizzle|migrations>/meta/_journal.json`, and Drift `drift_schema_v<number>.json`
anywhere under a `drift_schemas/` folder. Hand-written migration SQL and code, and
JSON that matches only the folder or only the filename, keep their usual category.
A Drizzle output folder with another name is not recognized. Conventional vendor
folders still take precedence.

## Suggested and declared vendored folders

`vendored_candidates` is a list of folders that look like upstream copies, largest first. Each row has `path`, `pattern` (a glob for exactly that folder), `files`, `loc`, `share_of_lines` (a fraction of all inventoried non-blank lines, or null), `confidence` (`high`, `medium`, `low`), `decision` (`undecided` or `declared_vendored`) and `signals` (`id`, `label`, `strong`, `detail`, `path`). It is a suggestion: file categories and origins do not depend on it. The `vendored_candidates` analyzer status says whether the check was complete or skipped, so an empty list alone is not a "none found" result.

`scope.folder_decisions` lists each declared `--vendored` and `--exclude` pattern with `decision` (`vendored` or `excluded`) and `reason`: where the choice came from and, for vendored folders, the supporting evidence. Excluded folders are not read, so only guided setup can state evidence for them. Both fields are additive within `schema_version: "1.0"`.

## Nested project artifacts

An `overall` report contains the standard four artifacts, plus `remediation.html` when critical advisory matches exist. `subprojects` writes a top-level `report.html` collection index, `collection.json` and reconciled `files.csv`, plus child report bundles at `subprojects/<project-id>/`. A shared/root scope uses `subprojects/root/` when it has files. A subproject-only index is not an overall scan result and does not imply a top-level `results.json` or Markdown report. `both` retains the standard overall bundle and adds `collection.json` plus children.

Each child bundle has its own normal report/CSV/JSON outputs and optional encrypted identity map. File/evidence paths are relative to that child scan; collection references retain the child's relative path from the original root. Deeper boundaries are excluded from a parent scope. Root collection `files.csv` and composition assign each file once, avoiding duplicate inventory totals. Shared dependency coordinates can still appear in several independent child results; do not sum those records into a supposedly deduplicated system inventory.

`collection.json` uses `artifact_type: "codespyglass.collection"` and `collection_contract_version: "1.0"`. It records root label, selected layout/activity view, timestamps, report-generation `status`, `analysis_coverage`, composition, child `reports`, `failed_projects`, limitations and an allowlisted scope. No seed or absolute target path is included. Each child reference contains its ID/path/name, relative `report_path` and `results_path`, generation status, analysis coverage, file/LOC totals, separate priority counts, missing metrics, coverage gaps and scope reconciliation. A written report can still have partial analysis; generation status is not a product grade. A child result exceeding the 128 MiB collection-summary limit keeps its own full report while the index summary is explicitly partial. Collections accept at most one hundred scopes including shared files.

## Project structure contract 1.0

`project_structure_contract_version` is `"1.0"`; `project_structure.contract_version` is also `"1.0"`. The block contains:

| Field | Meaning |
|---|---|
| `basis`, `boundaries` | LOC denominator, rounding and structural-scope limitations. |
| `files`, `loc` | Whole-scan inventory totals, reconciling with `files.csv`. |
| `languages` | Inventory language-label rows with `files`, `loc`, `percentage` and `percentage_of_system`. At system level both percentage denominators are system LOC. |
| `projects` | Nonoverlapping scopes: stable ID, relative path, display name, detection basis, Git marker flag, files/LOC/share, language composition and language metrics. The reserved `root` ID represents shared/root files. |
| `language_metrics` | Independently measured supported-pack rows for the whole scan. Each project has the same row shape for its own scope. |
| `discovery` | Discovery status, limitations, root Git marker and visited-directory count. |
| `repository_activity_coverage` | Activity mode/status and discovered/listed/measured repository counts; measured zero differs from unavailable. |
| `language_priority_basis` | Scope, origin exclusions and limits on assigning non-source evidence to languages. |
| `report_layout`, `subproject_reports` | Selected layout and generated child-report references when applicable. |

Within a project, `languages[*].percentage` is that language's LOC divided by project LOC; `percentage_of_system` divides it by all system LOC. Project `percentage_of_system` divides project LOC by system LOC. All inventoried text contributes, including generated/vendor and unrecognized formats; binary LOC is zero. Empty LOC gives zero percent. Rounding is independent, so displayed shares need not sum to exactly 100%.

A `language_metrics` row uses the registered pack's `language` ID and display `name`, `metric_profile`, file/status counts, capabilities and raw/project metric summaries. Inventory composition uses inventory language labels, which need not be the same string as a pack ID. Rows retain `raw_metrics`, `project_metrics`, project files/functions, excluded-origin count, branching/function-length/nesting maxima, counts above each review threshold and selected security candidates. Raw metric summaries preserve units, aggregation, applicability, measured/total denominators and null/N/A semantics.

`language_metrics[*].priority_assessments` contains normal priority-contract records scoped to that language and deepest project boundary. Imperative profiles emit branching, length, nesting, selected security and source completeness priorities; SQL emits selected security/completeness; infrastructure emits selected configuration/completeness. Callable N/A never becomes grade 5. Generated/vendor/unknown-origin files stay in raw measurements but outside project-code priorities. Global dependency/license/test/documentation/history metrics are not copied to each language. No blended language/project/system grade is emitted.

`scope` adds `report_layout`, `activity_view` and relative `subproject_boundaries`. User preference files are separate local configuration, not part of the scan result; see [nested projects](NESTED_PROJECTS.md).

## Composition graph contract 1.1

`composition_graph_contract_version` is `"1.1"` for new graphs. `composition_graph` is null
when no graph was collected, otherwise contains `version`, `node_unit: "file"`,
`status` (`completed`, `partial` or `unavailable`), `nodes`, directed `links`,
`coverage`, `sizing` and `limitations`. See [the code-map method](COMPOSITION_GRAPH.md).

Each node has relative `id`/`path`, basename `label`, `project_id`, `project_path`,
pack `language`, inventoried nonblank `loc`, continuous base pixel `diameter`,
resolved same-file `internal_calls`, nullable measured `callable_count` and
`purpose: {summary, basis: "path_heuristic", confidence: "low"}`. Purpose is
inferred from the filename/path rather than verified behavior. Version 1.1
removes the previous `septile` field. `sizing` records `method: "linear_diameter"`,
`minimum_diameter: 32`, `reference_maximum_diameter: 160`, `loc_to_diameter`
(160 divided by the largest eligible LOC, or zero) and
`unit: "css_px_at_base_zoom"`. Diameter is `max(32, LOC * loc_to_diameter)`;
filtering preserves the full-scan scale. Each link has node IDs
`source`/`target` and positive integer `calls` counting static call sites.
Reciprocal links are retained separately in JSON and summed for visual width.

The renderer can still display graph 1.0, deriving continuous diameters from LOC
and explaining when role/callable metadata was not collected. Serializing a
caller-supplied older graph retains its declared contract version. The initial/reset
overview fits the full displayed graph and can shrink nodes below their
base diameter. The saved LOC scale remains unchanged; zoom and tree/table/keyboard
selection provide detailed inspection views. Layout changes do not alter calls
or require changing the evidence contract.

Coverage includes `eligible_files`, `parsed_files`, `excluded_files`,
`omitted_files`, `limited_files`, `observed_call_sites`, `resolved_call_sites`,
`unresolved_call_sites`, nullable `omitted_call_sites`, `node_cap` (the
`--graph-max-nodes` value), `omitted_first_party_files`,
`omitted_generated_or_third_party_files`, `byte_cap` and `call_site_cap` (the
`--graph-max-bytes` and `--graph-max-call-sites` values), `byte_cap_reached`,
`call_site_cap_reached`, `read_bytes`, `unread_files` (graphed files never read)
with its causes `unread_byte_cap_files`, `unread_call_site_cap_files`,
`unread_file_size_files` and `unread_read_error_files`, and `unparsed_files`
(files read, or already read by the language pack, that could not be parsed for
calls; never includes unread files). Observed calls equal
resolved plus unresolved; resolved calls equal directed link counts plus all
node internal counts. Zero observed calls in a partial/unavailable map is not
evidence that the project makes no calls. Omitted call counts are null when
resource caps prevent establishing the total. No target source text or function
identifiers are stored. Complete graph data is embedded in HTML as well as JSON.

`inventory_files` contains every inventoried file, sorted by relative path, with
`path`, `loc`, inventory `language`, `project_id`, `project_path` and `mapped`.
Mapped files have a corresponding graph node; other entries include a
`mapping_reason`. Generated, unsupported, binary and source-graph-cap-omitted
files stay in this collection. Tree branch colors use the graph's shared
application palette. The full tree remains available even without eligible
source nodes or after an isolated call-analyzer failure.

## Repository activity contract 1.0

`repository_activity` is null when not supplied by a caller, otherwise a report with `contract_version: "1.0"`, `display_mode`, overall collection status, selected UTC `since`/`until`, per-repository `repositories`, optional `aggregate` and limitations. Only exact Git worktree roots are collected; a plain folder cannot inherit its parent's history as another repository.

Each repository has relative path/name, `status`, nullable `commits`, `file_change_entries`, `author_accounts`, `top_author_share`, observed first/last UTC timestamps, nullable shallow state, commit limit/reached flag, yearly rows and nullable reason. Yearly rows contain year, commits, numstat file-change entries, account count and top-account share. Completed empty scopes can have measured zeroes; unavailable or unreviewed history has null measurements. Partial data retains shallow/cap/time/output/encoding reasons.

Aggregate mode adds repositories-total/measured coverage, nullable `commit_records` and file-change totals, observed UTC range, yearly rows and an explicit counting basis. Aggregates count repository-commit records; shared commits in clones/worktrees are not globally deduplicated. Year rows include how many repositories had observed commits that year. `unique_author_accounts` remains null at aggregate and yearly aggregate levels: per-repository accounts are never summed into a unique team size. No names, emails, commit hashes or stable author pseudonyms are emitted by this collector. Detailed encrypted developer activity remains separate.

## AI-assisted delivery

`insights.ai_delivery` (version 1.0, additive) records the AI-assisted delivery inference: `status` (`likely`, `possible`, `not_seen` or `unavailable`), `reading` (`ai_delivery` or `people`, the one the grades use), `set_by` (`detection` or `user`), `choice`, `choice_saved`, `signals` (`id`, `found` as true, false or null when not measured, `detail`), `agent_rule_files` (relative paths; `../` marks the checkout around a scanned subfolder), `repositories_without_agent_rules`, `document_kinds`, `summary` and `basis`. The counts behind it are in `insights.delivery.aggregate.automation`; no account is identified. Hosted `pull_requests` add `automation_authored`, `operator_accounts`, `approving_accounts`, `merging_accounts` (null when not reported), `operator_pull_requests`, `operator_mergers_known` and `operator_since` (what the counts cover), and GitHub `merge_gates` add `merge_queue`. See [AI-assisted delivery](EXECUTIVE_BRIEF.md#ai-assisted-delivery).

## Hosted request budgets

With `--hosted`, `insights.hosted.github` and `insights.hosted.azure_devops` (present when that provider was selected) each carry a `request_budget` object of the same shape, one per provider:

| Key | Meaning |
|---|---|
| `max_requests` | that provider's request budget (`--hosted-max-requests`; default 2,000, at most 50,000) |
| `used` | requests made to that provider: the pull-request and issue (or work-item) flow plus the delivery-evidence groups |
| `stopped_by` | what ended collection: `budget`, `time` (`--hosted-max-seconds`), `rate_limited`, GitHub's `reserve`, or `null` when nothing stopped it |
| `max_seconds` | the time budget of the hosted stage (`--hosted-max-seconds`; default 900, at most 86,400), counted from when the stage began |
| `max_runs` | GitHub's workflow-run cap (`--hosted-max-runs`); `null` for Azure DevOps |
| `rate_limit_reserve`, `lowest_rate_limit_remaining` | GitHub's rate-limit reserve and the lowest remaining count it reported; `null` for Azure DevOps |

`azure_devops.request_budget` is new with issue #103; results written earlier have no such key and read as before. A stop keeps what was read: the affected repository, group or project says so in its `reason`, with `status` `partial`, `skipped` (groups and projects not started) or `unavailable` (a repository whose flow was not read: GitHub's "Not read: ...", or Azure DevOps's "No pull requests or work items were read; stopped by ...").

## Hosted window coverage

Each hosted list carries a `coverage` array ([schema](../schemas/hosted-coverage-v1.schema.json)), one record per list read: `noun`, `state` (`complete`, `partial`, `not_read` or `unavailable`; none of them means zero), `window` (`{from, to, days}` or null), `matched` (the provider's total, or null when it reported none), `read`, `covered_from`, `covered_to`, `covered_days` (the span read, or null), `stop` (`budget`, `time`, `rate_limited`, `reserve`, `page_cap`, `timeout`, `error`, `row_limit` or null), `limit` (the stop's number, or null) and `sentence` ("Read 1,200 of 3,400 pull requests over 90 of 365 days (2026-09-21 to 2026-12-19); stopped by the request budget (2,000 requests, --hosted-max-requests)."). It appears on each `insights.hosted.repositories[]` entry (pull requests, then issues or work items), on the `pipelines` group of each `insights.hosted.github.repositories[]` and `insights.hosted.azure_devops.projects[]` entry (workflow or pipeline runs), and on every `codespyglass integrate` output. See [window coverage](INTEGRATIONS.md#window-coverage) for the wording rules.

Migration (issue #105): `coverage` is additive. GitHub's existing fields are unchanged, including `window` (`from`, `covered_days`, `runs_total`, `runs_read`, `complete`, `incomplete_reason`, ...), `status` and every `reason`; `coverage.matched` is `window.runs_total`, `coverage.read` is `window.runs_read` and `coverage.stop` names the stop behind `window.incomplete_reason`. Azure DevOps flow and pipeline-run reasons and the `integrate` adapters' messages now use the coverage sentence where they used free text for a page cap, rate limit or budget stop ("Only the newest pull requests were collected.", "... pagination reached the configured 20-page limit.", "... API rate limit was reached.", "Stopped by the request budget (...); later requests were not made."). Results written before `coverage` have no such key and render as before.

GitHub's workflow-run `window` (issue #35): `runs_total` is the sum of GitHub's `total_count` over the `created` slices read (a halved slice counts as its halves; a slice left unread by a stop counts through its parent's `total_count`), so it is never below `runs_read`; it is `null` when that sum is unknown, with `runs_total_reason` (present only then) saying why, for example when GitHub's `total_count` for a slice was below the runs it returned. A busy day is read in hourly, then one-minute slices, so `truncated_days` lists only one-minute slices still above GitHub's 1,000-result limit, each `{day, from, to, runs_read, runs_total}` with `from`/`to` the slice's first and last second in UTC (`2026-12-15T11:59:00Z`, `2026-12-15T11:59:59Z`). `from`, `to` and `covered_days` describe the span of whole days read in full (a stop part-way through a day leaves that day out); when nothing stopped the reading the whole window was read, `covered_days` is the window's length and `from` is the oldest run's date. `requested_days` keeps the window asked for. Results written before #35 have day-only `truncated_days` rows (`{day, runs_read, runs_total}`).

Issue #106 (Azure DevOps on the shared paging, slicing and backoff) adds no field and changes no shape. What changes is the values: Azure DevOps pull-request and work-item coverage now reads the whole history in date slices, so `read` is no longer capped at 1,000; work-item `matched` is the project's real total (from the WIQL slice counts; `null` when a day stayed above the 20,000-id query limit); a `row_limit` stop now means one hour above 1,000 pull requests (`limit` 1,000), one day above 20,000 work items (`limit` 20,000) or the 200,000-record safety bound; a `page_cap` stop on a pipeline list or `integrate` adapter now means the 200-page (pipelines) or 1,000-page (adapters) safety bound; `timeout` appears when pages kept timing out at 5 rows; and `rate_limited` appears only after the throttling waits were used up. `azure_devops.request_budget.used` counts every retried request.

## Advisory and CVE evidence

Each vulnerability record retains `advisory_id`, `aliases`, ecosystem/package/version, severity, summary, source path, affected ranges, fixed versions and available advisory timestamps. Additive fields are:

| Field | Shape | Meaning |
|---|---|---|
| `cve_ids` | Array of strings | Unique, sorted uppercase CVE identifiers derived from the primary advisory ID and aliases. |
| `severity_advisory_id` | String or null | The alias record the severity, score and vector came from when the advisory carries none of its own. Null when the advisory is self-rated or unrated (`severity` is null). |
| `cve_overviews` | Array of `{id, url, source}` | A canonical NVD overview for each CVE; `source` is `"NVD"` and the URL is `https://nvd.nist.gov/vuln/detail/CVE-…`. |
| `cve_status` | `"available"` or `"not_supplied"` | Whether the source advisory supplies at least one valid CVE identifier. |
| `advisory_url` | String or null | A canonical page for the primary CVE, GHSA or supported OSV identifier. |
| `fixed_version` | String or null | The release that ends the affected range holding the installed version, for this package; null unless `fix_status` is `fixed`. `fixed_versions` still lists every fixed version the advisory publishes, for all its packages and release lines. |
| `fix_status` | `"fixed"`, `"none"` or `"unknown"` | `none`: the range holding the installed version is left open by the publisher. `unknown`: no usable range, only a last affected version, or versions CodeSpyglass does not order. |
| `bump_kind` | `"patch"`, `"minor"`, `"major"` or null | The first of the three version numbers that differs between the installed and fixed version. |
| `direct` | Boolean or null | From lockfile edges in `dependency_usage`: true for a direct dependency, false for a transitive one, null when not determined (including accepted advisories under `advisory_exceptions`). |
| `first_party_import` | `"production"`, `"test_or_tooling"`, `"not_found"` or null | Inferred from import statements. `not_found` is not proof the package is unused; null when imports were not read for that ecosystem. |
| `origin` | `"first_party"` or `"vendored"` | `vendored` when the source lockfile is in a vendored folder (declared with `--vendored` or a conventional third-party folder such as `third_party/`); a match also found in a first-party lockfile stays `first_party`. |
| `code_origin` | `"team"`, `"vendored"`, `"generated"` or `"unknown"` | The shared path classifier's label for the source lockfile (the same classifier as file categories and team-code scoping). `unknown` when no lockfile path was supplied or the path is outside the bounded rules; it is never assumed to be team code. Metadata only: every origin counts in the totals and grades. |
| `code_origin_reason` | String or null | The classifier's reason, for example "Conventional third-party dependency directory." or "Declared vendored path (--vendored)." |
| `other_source_paths` | List of strings | Other lockfiles in scope with the same package version and advisory. The match is recorded and counted once, under `source_path`. |

Dependency records carry the same additive `origin` field (`vendored` only when no source manifest is in team or unknown-origin code and at least one is vendored; `fixture` or `archived` only when every source manifest is in a test-fixture or archived folder, a folder-name heuristic). Vulnerability records also carry `origin_reason` (the heuristic's explanation for fixture/archived records, else null) and `counts_in_grade` (false for fixture and archived records, which are listed but not graded); `vulnerability_grading_counts` gives `{graded, fixture, archived}` record counts, and `vulnerability_origin_counts.first_party` counts only `origin: "first_party"` records. Lockfiles in vendored and generated folders are in the dependency and advisory scope; only `--exclude`, hidden-folder rules, default-ignored folders and the scan's own output leave a manifest out. The top-level `vulnerability_origin_counts` object gives `{first_party, vendored}` record counts, `vulnerability_code_origin_counts` gives `{team, vendored, generated, unknown}` counts of the same records, and `scope.vendored_patterns` lists the declared globs. These are additive within `schema_version: "1.0"`; records written before them have no `origin` and mean first-party, and records without `code_origin` predate the label.

`project_structure.vendored_trees` (`contract_version: "1.0"`) splits the vendored figures by upstream tree. A tree is a folder matched by a `--vendored` glob (the most specific glob owns a path), or a folder directly under a conventional third-party folder such as `third_party/`. `node_modules/` is one tree, and so is a `vendor/` folder laid out by host name.

| Field | Meaning |
|---|---|
| `trees[]` | One row per tree: `id`, `path`, `detection` (`declared` or `conventional`), `rule`, `files`, `loc`, `lines`, `advisories` by severity, `advisories_shared`, `secrets`, `cryptography`, `other_findings`, `code_metrics`, `licence`, `upstream` and `details` (at most `detail_row_limit` rows of each kind). |
| `trees[].files`, `loc`, `lines` | Every inventoried file of the tree, including folders unchecked in the [folder selection](#folder-selection-contract-10). Vendored folders are unchecked by default, so these files are usually not in the top-level `files` inventory. |
| `trees[].code_metrics` | Whether the folder selection kept the tree in the code metrics: `included`, `left_out` or `partly_left_out`. Null when no folder selection ran or no file of the tree is inventoried. Advisories, licences, secrets and cryptography cover a tree whichever it is; the reports show `other_findings` of a left-out tree as "Not reviewed: folder unchecked". |
| `trees[].advisories_shared` | Matches in this tree that are counted under another lockfile. They are not part of `advisories`, so rows never count a match twice. |
| `trees[].upstream` | What the tree states about its origin: `project` (`host/owner/name`) and `pin`, each with its source (`marker_file`, `submodule` or `manifest`) and path. Null when nothing is recorded. Not checked against the upstream project. |
| `trees[].licence` | Licence files nearest the tree root, each with a recognized identifier or null, and licences `declared` in the manifests nearest the root (null when manifests were not checked). Null when no file of the tree is in the inventory, so nothing was read. |
| `partial_checks` | Checks that ran but did not finish (`advisories`, `secrets`, `cryptography`); their counts may be too low. |
| `combined` | The vendored totals for the whole scan. `combined.files_left_out` counts the files of trees the folder selection left out of the code metrics (null when no folder selection ran). |
| `not_attributed` | Secret and cryptography matches in `combined` with no row, because `secrets_crypto_review` keeps a limited number of rows. |

A count is null when its check did not run, or when the advisory lookup failed without returning a match. `other_findings` is null when nothing is recorded: source security and code quality checks do not review vendored code, so that is not a clean result. Generated files inside a vendored tree keep their `generated` label and are not counted in these rows. `vendored_trees` is null when the breakdown itself failed.

`insights.vendored_assessment` (`contract_version: "1.0"`) is present only with `--assess-vendored`. `trees[]` has one entry per selected tree: `tree_id` (the `id` of its `vendored_trees` row), `path`, `source_files`, `complexity` (functions measured and `checks[]` with `level`, `worst`, `over_limit` and `examples`), `hotspots` (`status` is `not_checked`, with a `reason`, when no function was measured or no history covers the files; at most 12 `rows`), `code_patterns`, `dependencies` (null when the inventory did not run; `incomplete` when some manifest could not be read) and `duplication` (always `not_measured`). Code-pattern and dependency lists hold at most 25 rows beside a full `total`. `unmatched_patterns` lists globs that matched no inventoried vendored file. None of it feeds a grade. The tree's files are read for this section only: they are not added to `files`, `language_analysis` or `project_structure`, which match a run with `--vendored`.

## Folder selection contract 1.0

`folder_selection` ([schema](../schemas/folder-selection-v1.schema.json), `folder_selection_contract_version: "1.0"`) records which folders fed the code metrics (issue #161). `entries` lists the scan root's folders and files so the pre-flight tree can be rebuilt: every row has `path` (relative POSIX, `.` for the root), `type` (`folder` or `file`), `parent`, `checked` and `default_checked`; folder rows add `category` (`tests`, `build`, `vendored`, `hidden` or null), `reason` (why it is unchecked by default), `user_changed`, `decision` (`default`, `inherited`, `folder_flag`, `interactive`, `category_flag`, `saved` or `root`), `file_count` and `line_count` (nonblank lines, subtree totals), `line_count_complete`, `direct_file_count`, `contents_listed` (false for dependency, cache and build-output folders that were counted but not walked) and `file_count_capped`; file rows add `line_count`. Files in hidden folders are listed only when discovery admits them. `summary` gives folder counts and the files and lines left out, overall, by category and by default; `kept_inputs` names unchecked folders that purpose-built checks still read with counts by kind (`dependency_manifest`, `ci`, `infrastructure`, `test_presence`); `choices` echoes the flags, counts of guided and remembered choices and any `unmatched` patterns; `notes` states that Git history is not path-scoped and that the secret review reads every folder. `listing` bounds the size: above 20,000 rows file rows are dropped, above 10,000 folders only the shallowest folders plus every unchecked folder and its parents are kept, and `compacted`, `complete` and `notes` say so. `status` is `partial` when the walk stopped at 50,000 folders. No file contents are recorded. Analyzer `folder_selection` carries the same summary in its status message. The `files` inventory, `language_analysis` (apart from CI and infrastructure files kept for their checks) and the code metrics cover checked folders only; `dependencies`, advisories, licences and `secrets_crypto_review` still cover every in-scope folder.

## AI attribution contract 1.0

`ai_attribution` ([schema](../schemas/ai-attribution-v1.schema.json), `ai_attribution_contract_version: "1.0"`) reports declared or attributable AI authorship (issue #166), not true AI involvement; see [AI_ATTRIBUTION.md](AI_ATTRIBUTION.md). It is present unless `--minimal` was used or the `repository` section was not requested, and it feeds no grade or priority. It has `status` (`completed`, `partial`, `skipped` or `failed`), a nullable `reason`, `since`, `until`, `time_basis`, `elapsed_seconds`, `folder_selection_applied`, `developer_breakdown` (`included` or `off`), the four measures `commits`, `code_at_head`, `lines_added` and `pull_requests`, plus `languages`, `developers`, `repositories`, `repository_markers`, `thresholds`, `limits`, `methodology` and `limitations`. Every ratio object has `unit` (`commits`, `lines` or `pull_requests`), `result` (`attributed`, `none_attributable` or `not_available`), `denominator`, `explicit` (lower-bound numerator), `suggestive` (added for the upper bound), `lower_share`, `upper_share`, `classified`, `observed` and `classified_share`. A share is null when its count is zero (shown as "0 attributable", never 0%) or nothing was measured; null counts mean not measured. `commits` adds `automation_commits` (non-AI bots, in neither bound), `merge_commits_excluded`, `unclassifiable_commits`, `squash_merge_like_commits`, `by_signal` and `by_assistant`; `code_at_head` adds `head_lines`, `outside_window_lines`, `boundary_lines`, `unread_commit_lines`, `automation_lines`, `files_in_scope`, `files_read` and `files_not_read`. `pull_requests` has `status` (`not_available` without `--hosted`), `reason`, `providers`, `ratio`, `automation`, `by_signal`, `by_assistant` and per-repository rows with the hosted pull-request `coverage` records. Repository rows add `path`, `state` (`completed`, `shallow`, `limit_reached`, `timed_out`, `partial_clone`, `history_unavailable` or `skipped`), `status`, `reason`, `commits_read`, first/last UTC commit times and the `shallow`, `partial_clone`, `commit_limit_reached`, `file_limit_reached`, `line_limit_reached`, `timed_out` and `lines_measured` flags. Developer rows (only with developer tracking) carry the contributor section's `developer_id` and `label`, `sample` and `commits`/`code_at_head` ratios whose shares are null below the line-rework thresholds. `methodology` lists each signal's band, strength and what it can and cannot show, the excluded signals, the confidence of each band, the blind spots and the versioned assistant table. No commit messages, names, emails, commit ids, branch or label names or source text are stored. The hosted `pull_requests` flow summary gains an additive `ai_attribution` count object (`total`, `explicit`, `suggestive`, `automation`, `by_signal`, `by_assistant`).

## Secret and cryptography review origins

The `secrets_crypto_review` block ([schema](../schemas/secrets-crypto-review-v1.schema.json), `secrets_crypto_review_contract_version: "1.5"`) reviews every origin. Each secret row and cryptography row carries `path` (relative), `line` (the starting line: the first line of a multi-line match such as a PEM block; lines are counted on `\n` only, as Git does), `origin` (`team`, `vendored`, `generated` or `unknown`) and `origin_reason` (the classifier's reason). Key and certificate file rows carry the same two fields. `secrets.counts.by_origin`, `secrets.counts.live_looking_by_origin`, `cryptography.counts.by_origin` and `cryptography.counts.weak_outside_tests_by_origin` are complete per-origin totals even when the row lists are capped (500 secret and 1,000 cryptography rows); a capped list keeps at least five rows of every origin present. `remediation_by_origin` gives the vendored and generated hints. `secrets.working_tree.ignored_folders` reports `{state, files, message}` for committed files in default-ignored folders (`vendor/`, `node_modules/`, `dist/`, `build/` and so on) that the file inventory skips but this review reads; `state` is `completed`, `not_repository`, `timed_out` or `failed`, and the last two make the working-tree and cryptography results partial. Contract 1.0 results have none of these fields. Contract 1.2 adds `secret_name` to each secret row (the value reads as an identifier or the name of a secret kept elsewhere, so it is not `live_looking`), `secrets.counts.secret_name` (such rows outside test and example paths, no longer part of `placeholder_or_test`) and `secrets.remediation.secret_name`.

Contract 1.3 changes what `live_looking` means: it is true only for `assessment` `credential`, which needs evidence in the value. Each secret row is now one credential and adds `assessment` (`credential`, `development_default`, `named_like_secret`, `test_or_example`, `placeholder`), `basis` (`provider_format`, `key_block`, `connection_password`, `random_value`, `name_only`), `exposure` (`local`, `internal`, `public` or null; connection passwords only), `corroborated_by`, `location_count` and `locations` (at most 20 of `{path, line, source, commit, assessment, origin}`). The counts are per credential, with `locations` as the number of places, and add `live_looking_random`, `named_like_secret` and `development_default`. `secrets.corroboration` lists each other source with `status`, `reported`, `matched` and, for GitHub, `push_protection`. Contract 1.4 adds `upstream_example` to each secret row: a confirmed pattern found only in vendored code. Contract 1.5 adds the counts `credential_by_origin` (provider formats and private keys), `connection_public` and `connection_internal`, and the remediation texts `connection_password` and `random_value`.

CVE recognition uses an exact, case-insensitive ASCII `CVE-[0-9]{4}-[0-9]{4,}` match. Original IDs and aliases remain unchanged. A malformed value cannot become a clickable URL. An advisory without a CVE has empty CVE arrays and `cve_status: "not_supplied"`; it is not omitted or assigned an invented CVE. Its supported advisory page remains a fallback where available. Critical-first reader views keep the affected package version, overview link, supplied description, fixed-version evidence and source manifest together. Overview URLs are derived from validated identifier syntax; building a URL does not fetch the page or verify its publication status. A match does not establish reachability or deployed exposure.

## What was examined

`insights.examined` holds the rows of the report's **What was examined** table: `version`, `clone_notices` (text naming shallow or partial clones and the sections they limit) and `rows`. Each row has `id`, `analysis`, `unit`, `areas` (the brief areas it feeds), `examined` and `total` (each nullable; `total` is `null` when unknown and never below `examined`), `status` (`complete` or `partial`), `skipped` (what was left out and why) and `widen` (the option that would cover more, or `null`). `insights.brief.areas[].partial_rows` lists the ids of the partial rows behind a graded area; ungraded areas have none.

## AI readiness contract 1.0

The `ai_readiness` block (`ai_readiness_contract_version: "1.0"`) is written when the `ai-readiness` section runs, and is absent otherwise. It rates how easy the repository is for AI coding agents to work in. It is graded separately from the code-quality grades and priorities, and does not change them. `score` is 0 to 100 and `grade` is A to F (`grade_scale` gives the cut-offs); both are null when no signal could be assessed. `signals` lists eight weighted rows: `agent_guidance`, `file_size`, `function_size`, `directory_layout`, `module_docs`, `tests`, `deterministic_setup` and `guard_rails`. Each row has `id`, `label`, `weight`, `status` (`met`, `partial`, `not_met` or `not_assessed`), `points` (null when not assessed), `measurement`, `threshold` and `actions`. A signal that is not assessed is left out of the score's denominator. `function_size` reads the parsed functions that the code-quality section produces, so it is not assessed when that section does not run. `improvements` ranks every action by `points_available`, the points its signal is missing. `not_measured` names the proposed signals this version does not compute. `excluded_files` counts generated, build-output and vendored files left out of the size, layout and test signals. The signals read the same files as the other code metrics: files in folders unchecked in the pre-flight folder selection (see `folder_selection`) are left out, and repository-level checks (root guides, CI, hooks, lockfiles) still look at the repository root.

The analyzer reads only agent-guide files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.github/copilot-instructions.md`), top-level README and CONTRIBUTING files, `pyproject.toml` and `package.json`, each capped at 512 KiB. It records checks passed, counts, paths and thresholds. No text from those files is copied into the result, except backticked paths that an agent guide names and that do not exist in the repository. Token counts are estimated as bytes / 4.

## Embedded evidence browser

The separate evidence.html browser reads the same normalized result used for the static report. Friendly dataset views, search/filter counts, pagination and record details let readers inspect every supplied record without parsing JSON syntax. The raw JSON view is secondary. Complete nested structures remain accessible even when no specialized table covers a field.

An optional file picker can read a reader-selected local CodeSpyglass `results.json` of up to 100 MiB into the browser. This is a local display operation: it performs no upload, modifies no scan artifact and triggers no new analysis. Invalid or unsupported result files are rejected without discarding the current evidence. Loading another result identifies its project/scan and explains that the static priority overview still belongs to the original report. A reset returns to embedded evidence; opening a static overview evidence link also restores that report’s original dataset before filtering. The report and JSON carry the same full evidence exposure; see [privacy and sharing](PRIVACY.md).

## Priority assessment contract 1.0

`priority_assessment_contract_version` is `"1.0"`. Each `priority_assessments` record contains `metric_id`, `title`, nullable `level` (1–5), `summary`, `action`, `next_target`, nullable `target_level`, `evidence_refs`, `coverage`, `confidence`, `criteria`, `kind`, `rubric_version` and `examples`. The record schema is [`priority-assessment-v1.schema.json`](../schemas/priority-assessment-v1.schema.json).

Levels are **1 red Must fix; 2 orange Strongly recommend fixing; 3 yellow Fix opportunistically; 4 light green Improve for best practice; 5 dark green Best practice**. Null means ungraded; product/analysis gaps are labeled “Needs evidence”. Kind is `product`, `analysis` or `context`. Product/analysis records contain five `{level, criterion}` entries even when ungraded; descriptive context has no grade criteria. `rubric_version` is `"1.0"`; the top-level field carries the contract version.

Examples are at most ten `{path, line, detail, ref}` objects. Paths are relative and may be null, as may line/reference. Details contain allowed path/measurement/package context, never source, commands, secrets or raw developer identities. Targets are conditional next steps, not promised improvements. No aggregate score is emitted. See [the rubric](PRIORITY_RUBRIC.md) and [assessment contract](METRIC_ASSESSMENT_CONTRACT.md) for each metric's evidence rules and scope.

## Legacy evidence assessment contract 1.0

`metric_assessments` keep the existing six evidence statuses, confidence, structured coverage, references, limitations and optional interpretation/recommendation under [`metric-assessment-v1.schema.json`](../schemas/metric-assessment-v1.schema.json). They contain no numeric grade and are not mechanically converted to priorities. Existing readers may continue consuming this block independently. Legacy evidence references retain finding/analyzer/advisory targets; coverage percentages are shown only when a matching numerator and denominator exist.

## Language analysis contract 1.0

The additive `language_analysis` object contains `contract_version`, `metric_profile`, stable `metric_ids`, `limitations`, manifest `packs`, per-language `summary`, and per-file `files`. Existing normalized schema and historical Python assessment IDs remain at version 1.0.

Each file has relative `path`, language ID, `status`, `parser`, `parser_version`, `functions`, `security`, and nullable `reason`. Callable records have numeric `line`, `end_line`, `cyclomatic`, `nesting`; inclusive physical length is derived from the span. Security records have only `rule_id` and numeric `line`. There are no source excerpts/identifiers. Unavailable arrays are null; completed empty arrays represent measured zero. Summary fields are language/name/status, `files_total`, `files_analyzed`, `functions`, `hotspots`, `security_candidates`; absent languages are skipped with null totals. Coverage is in-scope parsed/candidate files, not runtime coverage. Rules differ by language, so security totals are not comparable risk scores. [Metric definitions](METRIC_STANDARDS.md#language-pack-syntax-profile-v1) identify the exact formulas, output mapping and limitations.

## Language analysis contract 2.0 and 2.1 (current)

The independently versioned `language_analysis` block is now 2.0 and supersedes the v1-only block description above. The outer result schema remains 1.0. `metric_profile` is `per-pack-capabilities-v2`; `metric_profiles` catalogs the three profiles; every file carries its own `metric_profile`, optional SQL `dialect` with `dialect_basis` (`explicit` or `inferred`), boolean `parsed`, normalized `metrics` list, `source_origin`, nullable `source_origin_reason`, nullable `parse_status` (`clean`, `recovered`, `not_measured`, `deadline` or `unparsed`), `unparsed_regions` and nullable `first_unparsed_line` ([parse status](LANGUAGE_BUNDLE_SPEC.md#parse-status-and-recovered-files)).

Each metric is `{metric_id,status,value,unit,reason,line}`. Status is completed/partial/failed/unsupported/not_applicable, value is a nonnegative integer or null, and unavailable/partial states require reasons. Callable raw records remain for fully supported imperative profiles; they are null when their fields cannot represent metric applicability safely.

Contract 2.1 (current) writes each per-callable metric (`complexity.cyclomatic.syntax`, `complexity.function.physical_lines`, `complexity.nesting.syntax`) once per file instead of once per callable, because the per-callable copies repeated `functions[]` exactly and made up most of `results.json` and `evidence.html` on large repositories. That one record is the file's largest value with the `line` of that callable, plus `aggregation: "max"` and `callables` (the number of callables measured). A file whose per-callable values were all collapsed this way carries `per_callable_values: "functions"`; every callable's own values are in its `functions` list (`cyclomatic`, `nesting`, and `end_line - line + 1` for length). A metric that is unavailable, not applicable or partial keeps its records unchanged. The block's `file_metrics_per_callable` text states the same rule. SQL/infrastructure use normalized query/schema/resource measurements. Historical Python-only findings/assessments remain separate.

Summary rows add capabilities, per-metric summaries, `files_completed`, `files_recovered` and `files_not_measured` alongside parsed `files_analyzed`. Per-metric counts aggregate by sum; callable complexity/span/nesting by labeled max. Every metric has `files_measured`, `files_applicable`, `files_total`; N/A files are excluded from applicability, partial numbers describe measured subsets only, and absent input has `not_assessed` state with null values. Scope adds `sql_dialect`, ordered `sql_dialect_overrides` and `c_header_language`, plus `sql_dialect_basis` (`explicit`, `inferred`, `ambiguous`, `unselected` or `not_applicable`), `sql_dialect_evidence` (the signals an inferred dialect rests on, or each candidate's signals when ambiguous) and `sql_dialect_candidates` (`[dialect, score]` pairs, highest first). See [CLI](CLI.md) for the inference rules. [The current contract](CAPABILITY_PROFILES.md) defines the exact states and formulas.

Source origin is a path-based classification (`project`, `generated` or `vendor`); `project` means no reviewed generated/vendor rule matched, not verified authorship. A path under a folder declared with `--vendored` is `vendor` with reason "Declared vendored path (--vendored)." unless a generated or conventional third-party rule matched first. The block declares `raw_metrics_include_generated_vendor: true`, `priority_source_origins: ["project"]` and an explanatory `source_origin_project_meaning`. Raw per-file measurements and summaries retain generated/vendor files. Modern source-function/security priorities use only explicit project-origin files; dependency advisory/license evidence remains in scope regardless of third-party origin.


## Critical-match action plan

When critical advisory matches exist, `remediation_plan_contract_version: "1.0"`
and `remediation_plan` preserve a separate action/review layer without changing
original severity, counts or scan evidence. `remediation.html` is linked from both
HTML and Markdown. The automatic plan is explicitly unreviewed; validated
scan-bound conclusions can add confidence, app ownership, exposure conditions,
false-match/copy explanations, primary references and verification steps. A full
review needs explicit dated conclusions for every finding group. Original
credential match counts remain distinct from grouped locations or distinct values.
See [the contract and review workflow](REMEDIATION.md).

## Display units and contributor timeline

Human-facing LOC and added/removed text-line counts/rates use rounded thousands
(k): nearest whole thousand, <1k for positive smaller values and 0k for measured
zero. Unknown remains Not measured. Raw JSON/CSV, plotting/sorting math, source
line coordinates and declared scoring-rule cutoffs remain exact. This changes
presentation, not the result contracts or metric grades.

Contributor rows show green/red monthly line sparklines under their names over
one shared 24-month axis, ending at collection month or an earlier requested
until month. The signed totals beside the contributor name cover that same 24-month window; separate
Average/Detail columns retain full-period measurements. Routine no-AI labels are
omitted. Unknown monthly data and language-row cap omissions never become quiet
zero months. Single-page pagination is hidden; real page boundaries disable the
unavailable direction.

For direct renderer compatibility, render_html_report defaults to its legacy
inline browser unless separate_evidence_page=True is selected. New CLI/wizard
scans always select the separate page and emit both artifacts.

## Independent website assessments

`codespyglass-web` writes a separate `results.json` with `schema_version: "1.0"`,
`target.url`, UTC `started_at`/`finished_at`, optional validated `run_contact`,
`device`, overall `status`, selected-tool `runs` and explicit `limitations`.
This is a website artifact, separate from the repository result contract.

Each run has a stable `tool_id` (`lighthouse`, `axe`, `pagespeed`), label, version,
status/reason, environment, scores, metrics, findings, manual checks and coverage
when available. Lighthouse/PageSpeed category scores use upstream 0–100 values;
axe has no invented numeric score. Local and hosted observations remain separate.
Axe findings keep the engine's impact; Lighthouse findings retain an individual
`audit_score` (0–1 or null) with severity unknown rather than inferring business
risk from audit scores. PageSpeed can retain separate scoped `field_data` and
query time; missing field observations are unavailable, never zero.

Each finding can also explain why it was flagged (published as
[`schemas/website-results-v1.schema.json`](../schemas/website-results-v1.schema.json);
all of these fields are optional, so older results remain valid). Lighthouse and
PageSpeed findings carry `measurement` (`value`/`unit`, a template-checked
`display_value`, a fixed `threshold` for the five lab metrics, `savings_ms`,
`savings_bytes`, optional `metric_savings`). axe findings carry `elements`
(structural `selector` hint, `fix_any`/`fix_all` check IDs) and
`check_explanations` (fixed text per check ID, or null). The top-level
`finding_detail` object records whether page-specific `evidence` was included
(`--finding-detail`); `evidence` appears on Lighthouse findings and axe elements
only in that case.

`report.html` embeds that exact normalized JSON as inert data and provides a
readable nested inspector and a relative sibling JSON download. Prepared tool
metadata and public-proxy exclusions remain inspectable; reports do not include
page source (beyond the bounded opt-in excerpts above), screenshots, raw provider
responses or API keys. `report.md` lists the same fix order as text. See
[Website assessment](WEBSITE_ASSESSMENT.md) for source/coverage and sharing limits.

Website failures additionally retain stable `failure_reason_code` (local browser)
or `error_code` (hosted service), a plain-language `reason`, and optional
`next_step`/official `help_url`. Lighthouse can retain allowlisted
`lighthouse_runtime_error_code` and `lighthouse_page_load_error_code` separately.
Hosted `provider_error` contains only allowlisted status/reason/service/quota
fields and whether a key was configured; consumer/project IDs, key values and raw
provider messages are excluded. Browser source errors are never copied verbatim.
Hosted transport failures may include allowlisted `transport_error` stage/reason
metadata, without raw exceptions or URLs.
