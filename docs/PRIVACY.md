# Privacy and data handling

The optional [developer dashboard](DEVELOPER_ACTIVITY.md) publishes generic
report-local labels and contribution aggregates, without names, emails, GitHub
handles or commit IDs. `--developer-pseudonyms` uses a fresh in-memory identity
namespace and retains no identity map. Commit patterns and paths can still be
identifying; pseudonymization does not establish anonymity. An explicitly
requested `--developer-decoder` writes a separate private CSV (mode 0600 on POSIX; Windows uses destination-folder access controls) outside
the target/report directories, containing recorded Git names/emails and resolved
or explicitly mapped handles. It is never embedded or downloadable in the HTML.
Opt-in GitHub lookup sends validated repository coordinates and sample commit
IDs, uses existing environment credentials if supplied, and retains no API body
or credentials. Non-GitHub origins remain unresolved. Private identity mappings
use exact author pairs, so aliases from different reports cannot silently rebind.

A separately supplied **run contact** is intentionally visible: name, email and
optional phone appear in the assessment/evidence headers and local JSON/Markdown.
It is not inferred from Git identities, account profiles or private decoders and
is not linked to generic contributor IDs. Interactive runs save validated details
in a separate local `contact/contact.json` under CodeSpyglass's user configuration
and ask whether to use them on later runs. Choosing No collects and saves a
replacement; cancellation preserves the previous profile. Unattended runs do not
silently reuse or update it: saved-contact use requires `--use-saved-contact`.
The file contains personal details in plain JSON, outside the scanned project,
with private POSIX permissions or inherited Windows user-folder access controls.
See [contact storage and removal](GETTING_STARTED.md#who-to-contact-about-a-run).
Benchmark previews exclude contact fields in every profile.
Email is a mailto link only; CodeSpyglass performs no contact lookup or email send.
Include these supplied personal details in your artifact-sharing review.

The standard local diligence scan makes online vulnerability and package-license lookups and prompts for an encryption seed for pseudonymous developer tracking. It does not execute project code. `--minimal` selects the exception profile that omits these three areas; individual flags can disable them for a custom profile. Reports disclose the selected profile and each analyzer's status. Review the output bundle before sharing it because filenames and project structure can still be sensitive.

Symlinks are skipped and common generated/vendor directories are excluded from the inventory. The local secret and cryptography review still reads files committed in those directories and the lines added there in Git history, and labels each finding with its origin (team, vendored, generated or unknown); like every other row it records only path, starting line, rule, category, confidence, origin, origin reason and a per-scan fingerprint, never a value. `--exclude` patterns apply to that review, the history scan and advisory lockfiles too: an excluded path is not read or reported. The AI readiness section reads agent-guide, README, CONTRIBUTING, `pyproject.toml` and `package.json` files locally and records only pass/fail checks, counts and paths, never their text. With the opt-in AI review and `--llm-excerpts`, it also sends the agent guides to the model provider; see [AI review of the agent guide](#ai-review-of-the-agent-guide-opt-in). Nested-project discovery reads filesystem/Git markers and manifest filenames within the selected scope; it does not execute manifests or target configuration. Network-backed checks are enabled by default for the standard diligence profile and send dependency metadata to the named services, not source code by design.

Dependency discovery is currently offline and parses supported files as static text/XML/JSON/TOML. It does not run package managers and does not contact vulnerability databases. Package names and versions are included in `results.json` and summarized in the Markdown report.

OSV-Scanner vulnerability scanning and deps.dev package-license lookup are enabled by default. Online mode sends package names, versions, and ecosystems to OSV.dev, and then the public CVE or GHSA IDs of matched advisories that carry no severity, to read their rating; license lookup sends package metadata to deps.dev through OSV-Scanner. If its gRPC license lookup fails, CodeSpyglass may repeat exact package coordinates/versions through deps.dev's HTTP batch API when `curl` is available. No source code is intentionally transmitted by CodeSpyglass. `--vulnerability-scan offline` reads a pre-existing local advisory database only; add `--no-license-scan` because deps.dev lookup is online-only. `--vulnerability-scan disabled` omits vulnerability matching, and `--no-license-scan` independently omits package-license metadata. `--minimal` disables both lookups and developer tracking. Local license-file detection only records common filenames and makes no legal determination. CodeSpyglass never invokes OSV-Scanner remediation. See [OSV-Scanner integration](OSV_SCANNER.md) for executable behavior and upstream privacy references.

Recorded advisory exceptions are read locally. The advisory IDs, package, reason and re-check date of each exception are copied into the reports, because the reason is what a reader needs to check; reasons are cut to 300 characters. E-mail addresses, local file paths and likely credentials are masked in all of these fields. Other table columns, such as an approver's name, are not copied. An `osv-scanner.toml` with `IgnoredVulns` causes a second advisory lookup that sends the same package data to the same service.

## AI review of the agent guide (opt-in)

When AI review is selected (`--llm claude-cli`, `--llm anthropic-api`, or the guided **ai-review** section) together with `--llm-excerpts` (consent to send file text), and the AI readiness section runs, CodeSpyglass asks the same model provider whether the repository's agent guide is clear, current and complete enough for an AI coding agent to act on. Nothing is sent without AI review; with AI review but without `--llm-excerpts`, no guide text is sent and the review is recorded as `skipped_needs_excerpts`; and nothing is sent when no guide file is found or none can be read.

- **Which files:** the first-party agent guides the AI readiness section already reads: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules` and `.windsurfrules` anywhere in the inventory, plus `.cursorrules`, `.windsurfrules` and `.github/copilot-instructions.md` at the root. Generated and vendored copies, symlinks, files outside the scan root and files over 512 KiB are skipped. A guide matching an `--exclude` pattern is never sent. No README, source or other file is sent. Without `--llm-excerpts` none of these files is sent.
- **How much:** each guide's relative path and text, with likely credentials and long opaque literals masked by the same pattern-based redaction used for source excerpts, cut to 12,000 characters per file and 36,000 in total, in one request (plus one retry if the reply is not JSON). The guide's own instructions are treated as untrusted data in the prompt.
- **To whom:** the selected provider only: Anthropic through the signed-in `claude` CLI (tool-less, settings-free, from an empty directory), or `api.anthropic.com` with `ANTHROPIC_API_KEY`.
- **What is stored:** in `ai_readiness.guide_review`, a rating of clarity, currency and completeness (`good`, `adequate` or `poor`), up to four short findings and three suggestions, the provider, model and prompt version, the paths sent, and a `data_transfer` sentence with the character count. The guide text is never stored; a finding or suggestion that copies a run of guide text is dropped. The reply is cached under `~/.cache/codespyglass/llm` like other AI review replies. Failures are stored as a fixed reason, never a response body.

Credential masking is pattern-based and cannot guarantee that nothing sensitive in a guide is sent. Do not select AI review for a repository whose guides you may not share with the provider. The commentary is not scored: the AI readiness score and grade are the same with or without it.

## Zendesk Support ticket flow (opt-in)

`codespyglass integrate zendesk SUBDOMAIN` runs only when invoked. It sends read-only HTTPS GET requests to `<subdomain>.zendesk.com` only (the subdomain must be a single host label, so no other host can be named), carrying the account email and API token (HTTP Basic), the created-date window and fixed query parameters. Nothing from the scanned project is sent. The token is read from `ZENDESK_API_TOKEN` (environment or the owner-only saved credentials file, entered with `codespyglass credentials set ZENDESK_API_TOKEN`) and never accepted on the command line; neither it nor the email is written to the output, messages or logs.

Read: ticket creation time, status, and the ticket-metrics sideload (first-reply time, first and full resolution time, reopen count, solved time). Zendesk returns other ticket fields in the same responses; they are discarded while parsing. Ticket ids are used only to join a ticket to its metrics and to request metrics, and are de-duplicated in memory as a per-run salted hash. Stored in the integration JSON: counts, rates, status-group counts, duration statistics (median and 90th percentile, calendar minutes), backlog age buckets and the shared coverage record. Never stored: ticket ids, subjects, descriptions, comments, tags, custom field values, requester, assignee, agent or organisation names or emails. Error messages are fixed text and never contain response bodies.

## Secrets and cryptography review

The secret and cryptography review runs locally whenever the security section is selected; it makes no network request and never tests whether a credential works.

- **What is read:** the inventoried text files of the working tree (files up to 2 MiB; hidden folders only with `--include-hidden`), and, for a Git repository at the scan root, the lines added by the most recent non-merge commits (500 by default; `--secret-history-commits N`, `0` to skip). Git runs read-only with prompts, lazy fetching and optional locks disabled.
- **What is stored in `results.json` and shown in the reports:** rule ID and title, category, confidence (confirmed pattern or heuristic), severity, relative path, line, the short commit ID for history rows, test/example and placeholder flags, what the value was taken for and on what basis, the other places holding the same value, whether another scanner reported the same place, and a 12-character fingerprint. The fingerprint is an HMAC-SHA-256 keyed by a random salt created for that scan and never written anywhere, so it groups repeats inside one report but cannot be reversed or matched across scans. Cryptography rows hold the algorithm, key size when stated, path and line.
- **What is never stored:** the matched value or any part of it, the source line, the PEM body, hard-coded key or IV values, author names or emails, and exception messages from the scanner. This applies to `results.json`, `report.html`, `report.md`, `evidence.html`, `files.csv`, the agent bundle, logs and console output; support bundles contain no findings at all.

Paths and line numbers still tell a reader where to look, so treat a report with live-looking rows as sensitive and rotate those credentials before sharing it.

## Suggested vendored folders

The check for copied upstream projects is local. It reads licence files, package manifests, vendoring metadata files, commit messages with `git-subtree` trailers, per-commit line counts and the `origin` remote address. Reports keep relative paths, fixed descriptions, declared project addresses (`host/owner/name` on shared hosts such as GitHub, only the host elsewhere, because a path can hold a token), npm scopes and shortened upstream commit ids. Copyright holder names, licence text, the repository's own remote and any credential or query in an address are not stored.

## Nested scopes, activity and saved choices

Report layout and activity presentation can be remembered for the canonical scan root. CodeSpyglass stores only `schema_version`, `report_layout`, `activity_view` and, when chosen, the relative `vendored` and `excludes` folder patterns in a small local preference file keyed by a SHA-256 root-path hash. The target path, project name, findings and encryption seed are not stored in that file. Default storage is in CodeSpyglass-owned user configuration outside the target; `CODESPYGLASS_CONFIG_DIR` may select an absolute configuration folder. Locations inside the scanned checkout and linked preference files/directories are rejected. Interactive choices are remembered automatically; explicit flags are saved only when requested with `--save-project-preferences`. See [nested reporting](NESTED_PROJECTS.md). Folder selection (which folders feed code metrics) is remembered the same way in a separate `<hash>.folders.json` file beside it: it holds only relative folder paths inside the project and whether each is checked, for folders that differ from the defaults. Reports and `results.json` list the project's relative folder and file paths with counts and reasons, never file contents.

An `--ai-delivery` answer of `yes` or `no` that was saved with `--save-project-preferences` is kept in the same file as `ai_delivery`; `auto` is not stored.

Nested history collection reads each exact local Git worktree independently, including child repositories when no root history exists. Shareable evidence includes repository names/relative paths, date windows, observed commits/file-change entries and account counts/concentration. Author names, emails, commit hashes and stable author pseudonyms do not appear in this activity block. Raw Git identity metadata is used transiently to count accounts and is not persisted in the result. Aggregate account counts stay null rather than being added across repositories. Disabling identity-based developer tracking does not suppress these anonymous repository observations.

Separate or combined layouts produce more report bundles and a collection index. Each child HTML embeds that child's complete normalized evidence, and the index exposes project names, relative report links, composition, priority counts and coverage summaries. Review the index and every child artifact before sharing; hiding a scope in a summary is not redaction. Overall and child evidence can describe overlapping repository history even though source-file ownership is nonoverlapping; aggregate commit totals retain that limitation.

## Developer identity pseudonymization

Detailed developer activity is enabled by default for standard local scans. CodeSpyglass prompts twice for a seed and never accepts it as a command-line argument. The seed derives stable, repository-independent pseudonymous IDs and encrypts a developer ID-to-name/email/activity map using PBKDF2-HMAC-SHA256 and Fernet authenticated encryption. A random salt is stored with the encrypted artifact at `developer-identities.enc.json`; the seed is not stored. The encrypted artifact is created with owner-only permissions where the operating system supports them. Use `--no-developer-tracking` or `--minimal` to omit this analysis.

The Markdown and JSON scan reports contain developer IDs and aggregate activity only, including yearly commit and changed-file counts. They do not contain developer names or email addresses. Keep the seed separately and share it only with authorized reviewers. A weak or reused seed can make identity protection weaker; use a long, unique passphrase and retain it securely. If the seed is lost, the encrypted identity map cannot be recovered. The seed is not an encryption key backup mechanism.

An optional user-supplied mapping file can explicitly consolidate known author aliases. It is accepted only with identity encryption enabled; if it is under the scan root, it is excluded from CodeSpyglass file analyzers and its path is omitted from report scope. Original alias pairs are stored only in the encrypted identity map.

To review identities, run `codespyglass decrypt-identities PATH/developer-identities.enc.json`. The tool prompts for the seed and writes decrypted CSV to standard output. Redirect that output only to a location approved for sensitive data. A wrong seed or modified artifact is rejected.

## Declared AI authorship

The [declared AI authorship](AI_ATTRIBUTION.md) section runs locally on every standard scan (not with `--minimal`) and makes no network request of its own.

- **What is read:** each commit's author name and email, committer email, date and full message (`git log`), the source lines added per commit (`git log --numstat`), the list of files at HEAD and `git blame --porcelain -w` output for in-scope source files in checked folders. Git runs read-only with prompts, lazy fetching and optional locks disabled; scanned code is never executed. With the existing `--hosted` opt-in, the pull-request list already requested for the flow metrics also returns each pull request's branch name and up to ten label names; no new destination is contacted.
- **What is stored:** counts, shares, ranges, states, repository paths, language names, the methodology and the assistant table's id/version/review date; per-developer rows only with developer tracking on, under the same pseudonymous labels as the contributor section.
- **What is never stored:** commit messages or subjects, trailer values, author or committer names and emails, commit ids, branch names, label names and source text, in `results.json`, `report.html`, `report.md`, `evidence.html` or any other artifact. Messages and blame text are classified in memory and discarded.
- **Developer tracking:** repository-level ratios store no identities and stay on with `--no-developer-tracking`; the per-developer breakdown is off with `--no-developer-tracking` and `--minimal`.

## Review before sharing report artifacts

The four standard outputs omit source contents and absolute scan-root paths, but they are not anonymous. Review each artifact for deal-specific names, internal structure, and findings that should be restricted:

| Artifact | Data that can identify or expose the target | Sharing check |
|---|---|---|
| `report.html` | Assessment summaries, inventory/code-map/contributor datasets, finding paths, package/advisory summaries, scope and technical details | Review hidden sections and embedded component data as well as the opening summary. Compact units and a smaller file do not redact evidence. Keep the linked bundle together. |
| `evidence.html` | Complete embedded normalized evidence, including inventory, findings, dependencies, timestamps and all structured records | Review with the same care as results.json; every embedded value is available even when not on the first page. |
| `report.md` | Project label, scope/options, per-language and layer totals, finding evidence and paths, dependency/advisory/license summaries, analyzer statuses, and limitations | Review paths and summaries for internal codenames, customer names, proprietary components, or sensitive architecture clues. |
| `findings.md` | Every finding with its complete evidence list: relative paths, evidence details and limitations | Review as you would `report.md`; it lists every path behind each finding. |
| `files.csv` | Relative file paths and language/LOC/blank-line/byte/binary metadata | Review folder and file names; directory structure alone may reveal products, customers, or unreleased work. |
| `results.json` | Full structured results, relative inventory and evidence paths, package/version records, scan metadata/scope, analyzer messages, and untruncated evidence | Review all findings and metadata before sharing. The evidence.html page embeds the same complete evidence even when its opening view is concise. |
| `collection.json` / collection index (nested layouts) | Project names/paths, composition, relative child links, priority counts, generation/coverage outcomes and scoped summaries | Review all scope names and follow links into every child bundle; an index does not sanitize its referenced reports. |
| `developer-identities.enc.json` (standard profile) | Encrypted identity-to-name/email and alias mapping plus pseudonymous activity data | This is sensitive even though encrypted. Share only with authorized custodians; transmit the seed separately and never include it in the standard report bundle. |

The evidence.html browser uses bundled JavaScript and embedded JSON; it does not upload the report or fetch external data in the background. Its optional file picker reads only a local result file chosen by the reader and changes the evidence shown in that browser session. It does not edit the source file, run a scan or persist imported results to a service. CVE and advisory hyperlinks contact their destination when deliberately opened; no external overview is loaded merely by viewing the report.

Collapsed details, filters, pagination and escaped JSON are presentation and execution-safety measures, not redaction or encryption. Sharing evidence.html shares the complete embedded result; report.html still includes sensitive component data and summaries. A reader can inspect embedded data even if a record is not visible on the first page. Review the complete evidence before disclosure, not only the opening summary. The embedded dataset can make HTML substantially larger than a summary-only report.

Developer activity reports can contain stable pseudonymous developer IDs and aggregate/yearly activity, so those records remain linkable across outputs created with the same seed. The ordinary report bundle does not include contributor names or email addresses. A scan with `--no-developer-tracking` or `--minimal` skips detailed developer activity, including [line rework](DEVELOPER_ACTIVITY.md#line-rework), which reads local file history only and publishes per-alias aggregate counts, never names, emails, commit ids, paths or source text. A user-supplied alias mapping file is excluded from scan analysis when configured and its path is omitted from report scope; review other explicit exclude patterns because they can reveal local project conventions.

The 2026-11-19 first-pass artifact check looked for email-like strings, home-directory paths, private-key markers, AWS access-key patterns, and bearer-token patterns in one generated self-scan. It found no matches. That check did not inspect encrypted identity maps, know organization-specific confidential names, detect every credential format, or establish that an artifact is safe to disclose. It supplements, but does not replace, the human sharing review above.

## Website reports and opt-in finding detail

A website assessment writes `report.html`, `report.md` and `results.json`. By default each finding explains why it was flagged using only numbers and fixed vocabulary: Lighthouse measured values in fixed numeric formats, a fixed "good" threshold table, reported savings, and axe-core check IDs with short explanations from a reviewed table. axe's own check messages are not copied, because they can include page data such as colors or text. Structural selector hints omit IDs, class names and attribute values. No page HTML, page text or resource URL is stored.

`--finding-detail` (or answering yes to the interactive question) adds page-specific evidence for local Lighthouse and axe-core findings: element selectors, HTML excerpts of up to 200 characters, resource URLs, axe failure summaries and Lighthouse detail items (layout shift scores, resource sizes, long-task durations). The runner removes query strings, fragments and URL credentials, drops non-HTTP(S) URLs, replaces likely tokens and credential-named attribute values with `[redacted]`, removes control characters and bounds every value. These are pattern-based protections, not a guarantee: excerpts can still contain names, prices, internal identifiers or other text that was on the page. Nothing extra is sent to any service; the evidence stays in the local report files. Both reports and results.json say whether detail was included, so an absent excerpt is not mistaken for nothing found. Review the full report, including collapsed sections and the embedded JSON, before sharing a report made with this option. Hosted PageSpeed results never keep page evidence.


## Guided setup and optional native tools

The launcher installs a pinned managed runtime and locked dependencies into
CodeSpyglass-owned user locations. The wizard remembers the last selected working
folder as an absolute path in its private local setup preferences, alongside
selected tool IDs and the metadata choice. The guided setup also stores the
selected report sections, selected/declined tool preferences, public website
associations, online-metadata choice and report/activity layout in a private
per-project profile. The settings filename uses a one-way digest of the canonical
project path; the path itself is not written to that profile. Profiles remain
on the local computer and are never added to assessment or support exports.
Per-project reporting preferences remain separately keyed as before. Neither
setup preferences nor cache paths are added to shared reports. Default reports
are outside the target checkout.

The guided runner keeps a private, local journal for each run. It records the
selected plan (including the local project/output paths, contact, and any public
website URLs), stage states, and verified artifact references. Repository input
verification adds an aggregate digest and byte/file counts; it does not store
source contents or individual filenames in the journal. These records stay on
the computer and are excluded from support bundles. Deleting CodeSpyglass's local
assessment-session data removes unfinished run history; keep completed report
folders separately if they are needed.

Optional tool preparation is explicit and verifies release hashes or full wheel
locks. Scans never auto-fetch missing extra tools. Reviewed static profiles see
bounded regular-text snapshots, owned settings and a clean environment; source
snippets, secret matches, raw logs and arbitrary upstream messages are omitted
from normalized evidence. Copies/temp outputs and tool installs stay outside the
selected working folder. Native processes retain host privileges and are not an
OS sandbox; network denial is not enforced. OSV advisory/license checks remain an
explicit online metadata choice in the wizard. See [profiles](NATIVE_TOOLS.md).

The **Vendored code by tree** table reads licence files, upstream marker files, manifests in vendored folders and the root `.gitmodules`. It stores a licence identifier or common licence name, the upstream as `host/owner/name` and a commit or version. Credentials and query strings in repository URLs, copyright holders and file text are not stored, and nothing is looked up online.

### Optional SonarQube Community Build

Only when `sonarqube` is explicitly selected (`--extra-tool sonarqube` or by name in
the guided setup):

- **Network:** only the one-time `codespyglass tools prepare sonarqube` download
  from binaries.sonarsource.com (about 0.9 GB, checked against SonarSource's
  published SHA-256). A scan makes no internet requests: the SonarQube server binds
  127.0.0.1, telemetry (`sonar.telemetry.enable=false`) and the update center
  (`sonar.updatecenter.activate=false`) are off, the scanner does not download a
  Java runtime, and nothing goes to SonarQube Cloud. Like the other native tools,
  network denial is not enforced by the operating system.
- **What is read:** a read-only copy of the selected text files in the system
  temporary folder (SonarQube project configuration files and C#/VB.NET files are
  left out). Git history, blame and author data are not read (`sonar.scm.disabled`).
- **What is stored:** results.json, report.html and report.md keep SonarQube's
  version, quality profiles and gate, measures, ratings, issue counts, and up to 100
  issue rows with rule key, rule name, severity, software quality, relative path and
  line number. Issue messages, source text, code flows, authors and raw logs are
  never copied. The server's database, search index and logs live in the temporary
  workspace and are deleted when the run ends; the report says whether deletion
  succeeded.
- **Credentials:** the one-time administrator password and analysis token exist
  only in memory for the run; they are never printed, logged, written to a file or
  put on a command line, and records are scrubbed for them before they are saved.

