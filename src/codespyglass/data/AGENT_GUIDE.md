# Agent guide: run an assessment for a user

*CodeSpyglass brings coding details into focus.*

**Read this if you are an AI agent and a person has asked you to assess a codebase with this tool.** It makes you the guide the tool's own setup flow would be: you ask the person the same questions, turn their answers into one command, run it, and report the results honestly.

**If you were asked to change this tool's code instead**, stop reading and follow [AGENTS.md](AGENTS.md) and [CLAUDE.md](CLAUDE.md). They are for contributors.

Verified against: version 0.1.0, commit `d9be4ac` (branch `feature/work-mix`), 2026-12-18. See [Keeping this guide current](#keeping-this-guide-current).

## 1. Operating rules

1. **Ask before acting. One decision at a time.** Do not run a scan until the person has seen the final command and said yes.
2. **Never run, build, install or test the scanned project's code.** The tool reads files as data. You must not run its scripts, package manager or test suite either.
3. **Nothing leaves the machine unless the person opts in to a named online feature** (section 4 lists each one and what it sends). Local-only is the default you propose.
4. **Do not paste scanned source, finding detail or secrets into the chat.** Summaries and paths are fine.
5. **Do not modify the scanned project.** Send output to a folder outside it. The tool's default output folder is inside the project (`PATH/codespyglass-output`), so always pass `--output`.
6. **Never weaken a control to make something work.** If a check fails, report it and offer the real fix. Do not disable verification, use `--force` blindly, install packages globally, or ask for administrator rights.
7. **Never handle secrets** (section 5). The person types tokens, keys and seeds into their own terminal.
8. Use plain language. The person may not know what OSV, a PAT or a pseudonym is. Explain in one sentence, then ask.

Keep three things distinct whenever you describe a result: **measured** (counted from files or history), **heuristic/inferred** (a rule of thumb, such as a grade roll-up), and **AI-written** (text from a model, present only if the person chose the AI review). Never turn "not measured", "skipped" or "unavailable" into "fine".

## 2. Set up the tool

The tool lives in this folder (the "tool folder"). The folder being assessed (the "target") is a different folder. Run every `codespyglass` command from the tool folder and pass the target as `PATH`.

**Option A: `uv` is installed** (check `uv --version`):

```shell
cd /path/to/tool-folder
uv run codespyglass --version        # first run creates the environment; expect "codespyglass 1.1.0"
```

**Option B: no Python or `uv`.** Use the launcher. It installs a pinned runtime and locked dependencies into the user's cache folder, with no admin rights:

```shell
bash codespyglass.sh --version        # macOS / Linux
.\CodeSpyglass.cmd --version          # Windows PowerShell
```

Every command below is written as `codespyglass ...`. Replace that prefix with `uv run codespyglass` (option A) or `bash codespyglass.sh` / `.\CodeSpyglass.cmd` (option B). On Windows use PowerShell quoting and `\` paths.

| Situation | What to do |
|---|---|
| Neither `uv` nor Python 3.11+ | Use option B. If a policy blocks the launcher, tell the person and stop; do not work around it. |
| No internet on first run | The first run must download the runtime or environment. Ask the person to connect once. |
| Already run once, now offline | `CODESPYGLASS_OFFLINE=1` reuses the cache and never downloads. Prepared optional tools are reused; unprepared ones are reported as unavailable. |
| Tool folder is a git checkout with local edits | Leave it alone. Do not `pull`, `reset` or `clean`. |

Never run `codespyglass start` yourself: it needs an interactive terminal and would block. Step 11 says when the person might run it themselves.

## 3. The interview

Work through the steps in order. Skip a step when its condition is not met, and say what you skipped. "Default" is what to use if the person says "you choose". Keep a running list of answers; section 5 turns it into one command.

### Step 1. Report sections

Ask: *"Which parts of the assessment do you want? I suggest the recommended set: everything about the code itself, fully offline except an optional dependency advisory lookup. You can name sections instead, or add extras."*

Show this list (ids and labels come from `src/codespyglass/sections.py`):

| id | Label | In recommended set | Notes |
|---|---|---|---|
| `composition` | Composition | yes | Size, languages, code map |
| `quality` | Code quality | yes | Complexity and maintainability |
| `security` | Source security | yes | Static source patterns, plus a local secret scan of files and recent Git history (`--secret-history-commits N`, default 500, `0` skips history; values are never stored) and a cryptography review |
| `dependencies` | Dependencies and advisories | yes | Package inventory; advisory lookup is a separate online choice (step 6) |
| `licenses` | Licenses | yes | Licence files and package licences |
| `tests` | Testing | yes | Looks for tests and coverage files; never runs tests |
| `documentation` | Documentation | yes | |
| `architecture` | Architecture and operations | yes | Layers, data, observability, frontend |
| `repository` | Repository activity | yes | Hygiene, delivery artifacts, Git history, declared AI authorship (a range, not true AI use; per developer only with tracking) |
| `developers` | Contributors | yes | Commits, changed areas, line changes and line rework (self, others, long-lived); a working-pattern view, not performance. Needs the choice in step 5 |
| `delivery-work` | Quarterly delivery work mix | guided default only | Local Git commit-count mix. In `codespyglass scan` the id is accepted, but `sections.py` marks its report attachment "in progress". Do not offer it as a deliverable. |
| `issue-tracker` | Issue tracker links and effort | no | Same status; do not offer. |
| `extras` | Additional static checks | no | Optional extra tools, step 7 |
| `website` | Website experience | no | A separate command, step 11 |
| `hosted-flow` | Hosted pull-request flow | no, opt-in | Step 9; never included by "all" |
| `ai-review` | AI review | no, opt-in | Step 10; never included by "all" |

Mapping to flags:

- **Recommended / "everything"**: pass no `--section`. All built-in sections run.
- **A subset**: repeat `--section ID` using only `composition quality security dependencies licenses tests documentation architecture repository developers extras`. Sections not named are not run and the report says "Not requested".
- `hosted-flow`, `ai-review` and `website` are never `--section` values. They map to `--hosted`, `--llm` and the separate web command. If the person chose a subset and wants the hosted flow, also add `--section repository` (the guided flow does the same).
- "All sections" in the guided flow means every section except `hosted-flow` and `ai-review`. Say so if the person asks for "all".

### Step 2. Target folder

Ask: *"Which folder holds the code? Please give the full path."* Do not look inside until they answer.

1. Confirm it exists and is a directory. Print the resolved absolute path back and get a yes. Quote paths with spaces.
2. Check it is not the tool folder, unless they really mean it.
3. Look for repositories with a read-only listing, for example `find TARGET -maxdepth 3 -name .git`. If there are **two or more repositories or package roots** (the tool calls them nested projects), tell the person and ask step 3. The scan prints "Detected N nested project(s)". Unattended, without the step 3 flags, it falls back to an overall report with aggregate activity and says so, so pass the flags the person chose.
4. Hidden folders (names starting with `.`) are skipped by default, including lockfiles inside them. Conventional CI configuration is always included without the flag (`.github/workflows`, `.github/actions`, `.github/dependabot.yml`, `.gitlab-ci.yml`, `.gitlab/ci`, `.circleci`, `.buildkite`, `.azure-pipelines`, `.drone.yml`, `.travis.yml`, `.woodpecker`); other hidden files such as `.env` stay out, and `--exclude` still removes CI files. If the person says other important files are in a hidden folder, ask whether to add `--include-hidden`.
5. **Look for copied upstream projects** as part of step 2a: the folder tree and the upstream-copy suggestions are one conversation, not two.

### Step 2a. Folders to analyse (always ask; never skip)

Code metrics (composition, complexity, quality, security rules, tests/docs metrics, dependency usage) use only **checked** folders. By default the tool unchecks three kinds of folder: **test files** (`test`, `tests`, `__tests__`, `spec`, `e2e` and language conventions such as `src/test`, `MyApp.Tests` or C/C++ `ut_*` folders; a `spec` folder inside `doc`/`docs` is documentation, not tests), **build files** (build output, caches, installed dependencies and editor/OS/CI metadata such as `node_modules`, `.venv`, `dist`, `build`, `target`, `.idea`, `.github`) and **vendored files** (`vendor`, `third_party`, `external`, each subfolder of a top-level `deps/` such as `deps/openssl`, bundled libraries and `--vendored` folders). Dependency manifests and lockfiles, CI workflows and infrastructure files inside unchecked folders are still read by their own checks, and the secret review reads every folder.

1. Before building the command, show the person the folder tree and the plain-words summary. Run the dry listing, which reads only folder names, file sizes and line counts, writes nothing and exits without scanning:

   ```shell
   codespyglass scan "/path/to/target" --list-folders
   ```

   Add any `--exclude`, `--vendored` or `--include-hidden` flags already agreed, so the listing matches the scan. Show the person the unchecked folders with their reasons and the files and lines they remove (summarise; do not paste a huge tree).

   Then run the quick upstream-copy pass. It reads local files and Git history only, makes no online lookup, writes nothing and changes no result:

   ```shell
   codespyglass suggest-vendored "TARGET" --format json
   ```

   Mark each folder in `vendored_candidates` that the listing shows **checked** as a *possible upstream copy*, with its size (`loc`, `share_of_lines`), `confidence` and signals. These are suggestions, not facts. A suggested folder the listing already shows unchecked needs no question.
2. **Ask, and wait for an answer to each:** *"Should test files be included in the code metrics? Should build files (build output, caches, installed dependencies, tool metadata) be included? Should vendored or third-party files be included? Is any folder here misidentified, or is there another folder to leave out? Which of the possible upstream copies are copies, and are there copied folders the list missed?"* Ask the last question even when there are no suggestions. Do not accept the defaults silently, even if the person said "you choose" earlier; say what the defaults are and get a yes.
3. Turn the answers into flags: `--include-tests` or `--exclude-tests`, `--include-build` or `--exclude-build`, `--include-vendored` or `--exclude-vendored` (pass one of each pair, so the command records the answer), plus `--include-folder PATH` / `--exclude-folder PATH` (repeatable) for individual folders. Pass each folder the person confirms as an upstream copy as `--vendored 'PATTERN'`, using the row's `pattern` value: that unchecks it and stops it counting as the team's code; use `--exclude 'PATTERN'` only for a folder to leave out of every check (step 8 explains the difference). Never add `--vendored` or `--exclude` on your own judgement; add `--save-project-preferences` if the person wants them reused, and if a scan prints that saved folders were reused, tell the person (`--no-saved-folders` ignores them). A folder name without `/` matches that name at any depth; a path with `/` is relative to the target. Precedence: folder flags beat category flags, which beat choices remembered for this target, which beat the defaults. If the answers change the tree, rerun `--list-folders` with the new flags and show the result.
4. Record the person's three answers (tests, build, vendored) and any folder changes; you must repeat them in the summary after the run (section 6).

Git history (repository activity, contributors, delivery insights, the secret history scan) is not path-scoped by this selection; say so if the person asks why history still covers test folders.

### Step 3. Layout and activity view (only for nested projects)

Ask: *"This folder contains several projects. Do you want one overall report with a breakdown per project, a separate report for each project, or both?"* Default overall.

If the answer is not "separate", also ask: *"Show repository activity combined, with a drilldown per repository, or separately for each repository?"* The guided flow's default is combined.

| Answer | Flags |
|---|---|
| overall report | `--report-layout overall` |
| separate reports | `--report-layout subprojects` (needs no activity flag) |
| both | `--report-layout both` |
| combined activity | `--activity-view aggregate` |
| per-repository activity | `--activity-view separate` |
| remember for next time | add `--save-project-preferences` (stored outside the project) |

For a single project, omit all of these. Details: [Nested projects](docs/NESTED_PROJECTS.md).

### Step 4. Run contact

Ask: *"Reports carry a contact name and email in the header so readers know whom to ask. What name and email should I use? A phone number is optional."* The contact appears in the report files. It is not sent anywhere and is not read from Git.

- Pass `--contact-name "NAME" --contact-email "EMAIL"`, optionally `--contact-phone "PHONE"`. Give both name and email or neither; a partial pair is rejected.
- Use `--use-saved-contact` only if the person says they saved one in an earlier guided run. It cannot be combined with the other contact flags and fails with "No saved report contact is available" if none exists.
- Without any contact flag an unattended scan still runs but the report has no contact. Ask anyway; never invent one.

### Step 5. Developer activity (contributors)

Ask: *"The contributors section counts commits by author. Choose one: (a) generic labels such as DEV-1, with no names or emails stored; (b) a protected identity map that only a secret passphrase you type yourself can unlock; (c) no per-person activity at all."*

| Choice | Flag | Notes |
|---|---|---|
| (a) generic labels (default, what the guided flow uses) | `--developer-pseudonyms` | Labels belong to one report; no seed, no identity map. |
| (b) seed-protected identities | `--encrypt-developer-identities` | Prompts twice for a secret seed on an interactive terminal. **You cannot and must not handle the seed.** Offer it only if the person will run the finished command themselves in their own terminal; otherwise steer to (a) or (c). |
| (c) none | `--no-developer-tracking` | |
| minimal profile | `--minimal` | Also turns off the online advisory and licence lookups and the Git working-practice insights. Only if the person wants the most reduced scan. |

**Always pass one of these.** Without one the tool prompts for a seed, and an unattended run stops with `codespyglass: seed entry requires an interactive terminal`. A private decoder file with real names and emails exists (`--developer-decoder`); do not offer it unless the person asks. See [Developer identities](docs/DEVELOPER_IDENTITIES.md) and [Developer activity](docs/DEVELOPER_ACTIVITY.md).

### Step 6. Dependency advisory and licence lookup (only if `dependencies` or `licenses` is included)

Ask: *"To find known vulnerabilities, the tool can send your dependencies' names, versions and ecosystems, and the public IDs of advisories that lack a severity (not your source), to OSV.dev, and package metadata to deps.dev for licences. Do you want that?"*

| Choice | Flags | Sends |
|---|---|---|
| Online (the tool's default) | none (or `--vulnerability-scan online`) | package names, versions, ecosystems and public IDs of advisories without a severity to OSV.dev; package metadata to deps.dev |
| Advisories only | `--no-license-scan` | OSV.dev only |
| Offline | `--vulnerability-scan offline --no-license-scan` | nothing; reads a local advisory database, and the result is marked partial because its age is unknown |
| Off | `--vulnerability-scan disabled --no-license-scan` | nothing; no advisory result. `--no-license-scan` is required, otherwise the tool exits with "--license-scan requires --vulnerability-scan online". |

Lookups need the OSV-Scanner program. If it is missing the scan still finishes, but the advisory result says "OSV-Scanner is not installed or not found. Run `codespyglass tools prepare osv` ...". So when the person chooses online, explain that `codespyglass tools prepare osv` downloads a pinned, hash-verified binary from the internet into the tool's cache, ask permission, then run it. Details: [OSV-Scanner](docs/OSV_SCANNER.md), [Dependencies](docs/DEPENDENCIES.md).

### Step 7. Extra static tools (only if the person wants them)

Ask: *"There are optional checks from reviewed third-party tools (secret detection, line counts, Python lint, Dockerfile lint). They run locally on copies of your files. Want to see which fit this folder?"*

```shell
codespyglass tools available TARGET          # reviewed tools that match this folder
codespyglass tools prepare gitleaks scc      # explicit download of pinned tools; ask first
```

Tool ids: `scc`, `gitleaks`, `ruff`, `bandit`, `hadolint`, `osv`, `sonarqube`. Add `--extra-tool ID` per chosen tool (repeatable) and, if `--section` is used, `--section extras`. A scan never downloads a missing tool; an unprepared one shows as unavailable. Each tool reads a capped copy of the files, first-party code first (defaults 50,000 files and 512 MiB); if a run reports first-party files omitted by snapshot limits, rerun with a higher `--tool-max-files N` or `--tool-max-bytes SIZE`. Details: [Native tools](docs/NATIVE_TOOLS.md).

`sonarqube` is opt-in only; offer it only if the person asks for SonarQube metrics or a deeper code-quality cross-check. Explain the cost before preparing it: a one-time download of about 0.9 GB from SonarSource, Java 21 (bundled for macOS, Linux x64/arm64 and Windows x64), about 4 GB of free memory and several minutes per scan. It runs a throw-away SonarQube server on 127.0.0.1 with telemetry off, never runs the project's build, deletes the server data afterwards and adds a separate SonarQube section whose A to E ratings are not CodeSpyglass grades. If the report says "SonarQube not run: Java 21 or newer not found", tell the person; do not install Java yourself.

### Step 8. Other options (ask only if relevant)

- **Date range**: `--since YYYY-MM-DD`, `--until YYYY-MM-DD` limit Git activity.
- **Exclusions**: `--exclude 'GLOB'`, repeatable, `**` spans folders. Excludes apply to every file-based check, including the secret and cryptography review, the Git-history secret scan and advisory results (OSV-Scanner reads the folder with its own ignore rules, but its results are limited to the scan scope). They are the only way to leave code out: otherwise vendored and generated code is scanned too, and each secret, cryptography and advisory finding is labelled with its file, starting line and origin.
- **Vendored copies**: use the folders the person named in step 2a. Pass each as `--vendored 'GLOB'` (repeatable, same syntax as `--exclude`). They stop counting as the team's code but their dependencies are still checked for advisories (counted in the totals, listed after the team's) and their secrets and cryptography are still reviewed, labelled vendored. Lockfiles in test-fixture or archived folders (`tests/fixtures/`, `testdata/`, `archived/` and similar names, matched by folder name, a heuristic) are different: their advisories are listed and labelled "Test fixture" or "Archived" but do not count toward the Dependencies grade. Say so when you report them.
- **Hidden folders**: `--include-hidden` (conventional CI configuration is always included).
- **AI-assisted delivery**: ask *"Do AI agents write and land most changes here under a shared account?"* Pass `--ai-delivery yes` or `no`; leave it out if the person is unsure, and the report infers it and shows the evidence. See [AI-assisted delivery](docs/EXECUTIVE_BRIEF.md#ai-assisted-delivery).
- **Thresholds**: *"Do you have a thresholds file that changes how grades are decided?"* `--thresholds FILE`, a JSON object of threshold id to value. An unknown id stops the run before any analysis. See [Thresholds](docs/EXECUTIVE_BRIEF.md#thresholds).
- **Assessing a vendored copy**: to see a vendored copy assessed in its own report section, pass `--assess-vendored 'GLOB'` in place of `--vendored 'GLOB'`. The team's grades do not change.
- **SQL dialect** (ask when the target has `.sql` files and no dialect is set): *"The project has SQL files. Which database do they target: PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite, BigQuery, Snowflake, Redshift, Databricks, Spark SQL, Db2 or Teradata?"* Pass `--sql-dialect NAME` (`postgres`, `mysql`, `mariadb`, `tsql`, `oracle`, `sqlite`, `bigquery`, `snowflake`, `redshift`, `databricks`, `sparksql`, `db2`, `teradata`), or `--sql-dialect-for 'GLOB=NAME'` per folder when several are mixed. If the person does not know, leave it out: CodeSpyglass infers a dialect only when drivers, database images or dialect-only syntax clearly point to one, labels it `inferred` with the evidence, and otherwise leaves SQL unparsed and names the candidates and the flag in the report. `.sql` alone never selects a dialect.
- **Accepted advisories**: *"Do you keep a record of dependency advisories you have reviewed and accepted?"* Common files in the repository (`osv-scanner.toml`, `.trivyignore`, `.nsprc`, `audit-ci` JSON, `advisory-exceptions.md` or `.csv`) are read automatically; pass one kept elsewhere with `--advisory-exceptions PATH`. Accepted advisories are listed apart and not graded. Tell the person about any exception reported as lapsed, without a reason, or stale. See [Recorded advisory exceptions](docs/DEPENDENCIES.md#recorded-advisory-exceptions).
- **Git insights**: `--no-insights` omits the Git working-practice insights.
- **Lookup time limit**: `--lookup-timeout SECONDS` (default 600) bounds the OSV-Scanner run and each deps.dev licence request; raise it only if a large tree reports that OSV-Scanner did not finish in time.

### Step 9. Hosted pull-request and issue flow (opt-in, online)

Offer this only if a repository's remote is GitHub or Azure DevOps. Detect it read-only in each repository:

```shell
git -C REPO remote get-url origin
```

`github.com` means offer GitHub. `dev.azure.com` or `*.visualstudio.com` means offer Azure DevOps Services. Anything else (GitLab, Bitbucket, Azure DevOps Server, no remote) is not supported by this flow; say so and move on.

Ask: *"This reads pull-request and issue timing, plus delivery evidence such as merge rules, pipelines and security-scanner status, with a read-only credential. It sends repository names and that credential to the service, never source code. Do you want it?"* Then handle credentials (section 4).

| Choice | Flag |
|---|---|
| GitHub | `--hosted github` |
| Azure DevOps | `--hosted azure-devops` |
| both | `--hosted github,azure-devops` |
| limit evidence groups | `--hosted-signals GROUPS`: `all` (default), `none`, or a comma list of `branch-policies,pipelines,tests,approvals,deploys,advanced-security,pr-checks,reviews,projects,governance` (the last four are GitHub only) |
| Azure DevOps review-thread reads | `--hosted-review-threads N` (default 50, `0` skips) |
| Request budget (per provider) | `--hosted-max-requests N` (default 2000, at most 50000): all requests of the scan to one provider; GitHub and Azure DevOps each get their own budget (`github.request_budget`, `azure_devops.request_budget`). Each group reads its whole window unless this budget (or, for GitHub, its rate-limit reserve of 10% of the hourly limit) stops it |
| GitHub run cap | `--hosted-max-runs N` (default 5000, at most 1000000): GitHub only; the newest workflow runs read for pipeline statistics; once reached, the statistics cover the newest N runs over the days they span (`window.run_cap_reached`, `window.incomplete_reason`) |
| Time budget (every provider) | `--hosted-max-seconds N` (default 900, at most 86400): wall-clock seconds for the hosted stage, GitHub and Azure DevOps alike. GitHub shares it evenly among its groups (a group that reaches its share is `partial` and later groups still run); when spent, what was read is kept, the group in progress is `partial` and groups not started are `skipped`, each with the reason; progress goes to standard error at most every 30 seconds |

Each group needs its own read permission. A group the credential lacks is reported "not collected", never as zero. Data-transfer detail: [GitHub](README.md#github-repositories), [Azure DevOps](docs/EXECUTIVE_BRIEF.md#azure-devops-setup-guide).

### Step 10. AI review (opt-in, online)

Ask: *"An AI model can write short explanations of modules and risky functions, and a summary. Measured results are unchanged and the AI text is labelled. Do you want it, and with which provider?"*

| Provider | Flag | Needs |
|---|---|---|
| Claude Code CLI | `--llm claude-cli` | the `claude` command installed and signed in (`claude --version`); no key |
| Anthropic API | `--llm anthropic-api` | an Anthropic API key; **usage is billed to the key's account** |

Then ask separately: *"By default the model sees only relative file paths, module names, sizes, measured values and up to 1,000 commit subjects from the last 90 days (or the newest 200 if that period has fewer than 10), which can contain names or ticket text. Also allow short, credential-masked source excerpts and, when the AI readiness section runs, the agent guide files (AGENTS.md, CLAUDE.md and similar, up to 36,000 characters)? Masking is pattern-based and cannot guarantee nothing sensitive is sent."* Default **no**. Yes adds `--llm-excerpts` (rejected without `--llm`) and enables security triage; without it triage is skipped and the report says so.

Optional `--llm-model NAME`: `claude-cli` takes names or aliases (default `sonnet`); `anthropic-api` needs a full model id (default `claude-sonnet-5-5`). Details: [Running with LLM enhancements](README.md#running-with-llm-enhancements).

### Step 11. Public website checks (optional, separate command)

Ask only if wanted: *"Do you also want to check a public website (speed and accessibility)? It needs the site's public URL and Node.js 22.19 or newer."*

`codespyglass scan` cannot take website targets. The combined repository-plus-website assessment, where the reports link to each other, exists **only** in the interactive `codespyglass start` flow. Offer honestly:

1. **Separate runs (you can do this).** Run the scan, then the website command. The two reports are independent and do not link to each other.
2. **Combined run (the person does this).** They run `codespyglass start TARGET` in their own terminal in the tool folder and choose `website` plus the repository sections. You cannot answer its prompts for them.

For option 1, confirm the URL and device (`mobile` or `desktop`), then:

```shell
codespyglass web tools prepare         # one-time download of pinned Lighthouse/axe tools; ask first
codespyglass web URL --output WEBOUT --device mobile --contact-name "NAME" --contact-email "EMAIL"
```

Local Lighthouse and axe-core run by default. `--pagespeed` (or `--all`) additionally **sends the URL to Google**; ask separately and default to no. Without Node.js the checks are reported unavailable. One URL and device per run; no crawling or sign-in. See [Website assessment](docs/WEBSITE_ASSESSMENT.md).

Each fix already shows why it was flagged (measured value against a fixed threshold, failing axe check names). Ask separately: *"Also keep page-specific evidence for each finding (element HTML excerpts, selectors and resource URLs) in the report? Nothing extra is sent anywhere, but the report then needs reviewing before it is shared."* Default **no**. Yes adds `--finding-detail`. The output folder holds `report.html`, `report.md` and `results.json`.

### Step 12. Output location

Ask: *"Where should the report go? It must be outside the code folder."* Suggest `~/codespyglass-reports/PROJECT-YYYY-MM-DD`. Use a new folder per run: if it already holds the tool's files the scan stops with "output already contains CodeSpyglass artifacts ... (use --force)". Add `--force` only if the person agrees to overwrite that earlier report. (The guided flow's own default is `~/Library/Application Support/CodeSpyglass/reports` on macOS, `%APPDATA%\CodeSpyglass\reports` on Windows, `~/.config/codespyglass/reports` on Linux.)

## 4. Credentials

**Why this matters.** Anything the person types into the chat is stored in the conversation and may be sent to the model provider. So:

- Do **not** ask the person to paste a token, API key or seed passphrase into the chat.
- Never echo, log or write a secret into a command line, file or report, and never export one in a command you run.
- Never read the saved credentials file or any `.env` file.
- Give the person the exact command to run **in their own terminal**, with hidden input, and wait for them to say it is done. If your harness lets the person run a shell command inside this session (some use a prefix character), you may mention that as a convenience; do not assume any particular syntax.

Saved credentials live in an owner-only `.env` in the tool's settings folder (`~/Library/Application Support/CodeSpyglass/.env` on macOS, `%APPDATA%\CodeSpyglass\.env` on Windows, `~/.config/codespyglass/.env` on Linux, or under `$CODESPYGLASS_CONFIG_DIR`). Lookup order: a value typed this run, the environment, that file, then a `.env` in the launch folder. A `.env` inside the scanned project is never read. Saved values stay in memory and are not passed to child processes. Accepted names: `ADO_TOKEN`, `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`, `ZENDESK_API_TOKEN`. `codespyglass credentials set` needs an interactive terminal, so you cannot run it for them.

### Azure DevOps

Ask which they prefer: a personal access token (PAT) or the Azure CLI sign-in.

**Option 1: a PAT.** Tell them to create it at `https://dev.azure.com/ORG` > User settings (gear icon) > Personal access tokens > New Token:

- **Organization**: that one organization only. **Expiration**: the shortest that covers the scan.
- **Scopes**: *Custom defined*, read-only.
  - Required: **Code (Read)** (`vso.code`: pull requests, review threads, branch policies, token check) and **Work Items (Read)** (`vso.work`: work-item flow).
  - Recommended optional: **Build (Read)** (`vso.build`: which pipelines run, approval waits), **Analytics (Read)** (`vso.analytics`: default-branch pass rate and recovery over a long window, deploy cadence; needs the View Analytics permission), **Test Management (Read)** (`vso.test`: pipeline test totals and pass share, never test names).
  - Optional: **Advanced Security (Read)** (`vso.advsec`: whether it is enabled and open alert counts; a paid feature that Microsoft flags as high privilege).
  - Do **not** tick Pull Request Threads, Audit Log, or any Read & write, Manage or Full access option.
  - A scope left out is reported "not collected" with the scope to grant; nothing is graded from it.
- Copy the token when shown; it appears once. Full scope table and Microsoft's guide link: [Azure DevOps setup guide](docs/EXECUTIVE_BRIEF.md#azure-devops-setup-guide).

Then they run, themselves:

```shell
codespyglass credentials set ADO_TOKEN        # hidden entry; saved to the private .env
```

**Option 2: no PAT.** They install the Azure CLI and run `az login` (add `--use-device-code` if no browser can open). The tool then asks `az` for a short-lived token. A non-empty `ADO_TOKEN` is used first when both exist.

### GitHub

Preferred: they run `gh auth login` themselves. Token lookup order: `GITHUB_TOKEN`, `GH_TOKEN` (environment or saved file), then the signed-in `gh` CLI. Only if they want project boards, they also run `gh auth refresh -s read:project`. Without `gh`, they can run `codespyglass credentials set GITHUB_TOKEN`. A fine-grained token needs read permissions only (Metadata, Pull requests, Issues required; Actions, Checks and Commit statuses, Contents, Dependabot alerts recommended; the rest optional; see the table in the [README](README.md#github-repositories)). Never any write permission.

### Anthropic API key (only for `--llm anthropic-api`)

They create a key in the Claude Console (`https://platform.claude.com/keys/api-keys`; shown once) and run `codespyglass credentials set ANTHROPIC_API_KEY` themselves. For `claude-cli` nothing is saved; they only need to be signed in to Claude Code.

### Zendesk Support (only for `codespyglass integrate zendesk`)

Only if the person asks for support-ticket flow. An admin creates an API token in Admin Center > Apps and integrations > APIs > API tokens (shown once); the person runs `codespyglass credentials set ZENDESK_API_TOKEN` themselves. You then run `codespyglass integrate zendesk SUBDOMAIN --email USER_EMAIL --since ... --until ... --output ...` with the subdomain only (`acme` for `acme.zendesk.com`) and the email of the Zendesk user the token acts as (an agent who can view the tickets; windows above 1,000 tickets are read fastest with an admin). It keeps counts, dates, durations and status groups only, never ticket text, ids or identities. See [Zendesk Support tickets](README.md#zendesk-support-tickets).

### Verify without revealing anything

Run these yourself; none prints a secret:

```shell
codespyglass credentials status    # names and where each is set, never values
gh auth status                 # GitHub CLI sign-in
az account show                # Azure CLI sign-in
claude --version               # Claude Code installed (sign-in is proven only by a run)
```

### Expired, rejected, replaced or removed

The tool's own messages (in the terminal or in the report's hosted or AI section) tell you which case applies:

| Message | Meaning and fix |
|---|---|
| `No Azure DevOps credential: set ADO_TOKEN ... or sign in with the Azure CLI.` | Nothing found. Do the Azure DevOps steps above. |
| `Azure DevOps denied access; check the credential's Code (Read) and Work Items (Read) scopes.` | Wrong or expired token, missing scope, wrong organization, or no access to the project. New PAT or `az login`. |
| `Azure DevOps returned a non-JSON response; the credential may be invalid or expired.` | Azure DevOps sent its sign-in page. New PAT or `az login` again. |
| `GitHub denied access; the token is invalid or expired.` | `gh auth login` again, or `codespyglass credentials set GITHUB_TOKEN`. |
| `GitHub refused the request or did not find the resource.` | A private repository the token cannot see, or a missing permission. |
| `The Anthropic API rejected the API key` / `The Anthropic API denied access` | Key wrong, revoked or expired. Create a new one. |
| `--llm anthropic-api needs an API key in the ANTHROPIC_API_KEY environment variable; it is not set.` | The scan stopped before starting (exit 2). Save a key, rerun. |
| `... rate limit was reached` / `stopped by the API rate limit` | Not a credential problem. Results are partial. Rerun later. |

To **replace** a credential the person runs `codespyglass credentials set NAME` again. To **remove** one, `codespyglass credentials remove NAME`. If the same name is also set in their environment, that value wins; they must update or unset it there.

**If the person pastes a secret into the chat anyway:** do not repeat or use it. Tell them to treat it as exposed and revoke or rotate it, then give them the `codespyglass credentials set NAME` command for the replacement.

## 5. Build, confirm and run the command

Turn the answers into **one** non-interactive command. Always include `PATH`, `--output`, a developer-activity flag and contact flags, plus `--report-layout` and `--activity-view` for nested projects.

Flags that stop each prompt (an unattended run must never wait):

| Would prompt for | Prevented by |
|---|---|
| encryption seed | `--developer-pseudonyms`, `--no-developer-tracking` or `--minimal` |
| nested-project layout or activity view | `--report-layout` and `--activity-view` (or saved preferences) |
| folder selection | never prompts in `scan`; pass the step 2a answers as `--include-*`/`--exclude-*` and folder flags |
| run contact | `--contact-name` and `--contact-email`, or `--use-saved-contact` |
| a missing credential | nothing prompts; the feature is recorded unavailable, or the scan exits with a message |

If the tool still asks something, or the shell hangs on input, stop and do not type guesses. Tell the person what it asked and handle it with them (a seed or token goes through them, section 4).

### Example (i): minimal, local only

Nothing leaves the machine: no advisory lookup, no developer tracking.

```shell
codespyglass scan "/path/to/target" --output "$HOME/codespyglass-reports/target-2026-12-18" \
  --minimal --contact-name "Example Owner" --contact-email owner@example.com \
  --exclude-tests --exclude-build --exclude-vendored
```

The last line records the person's step 2a answers (here: keep tests, build and vendored files out of the code metrics, the defaults).

### Example (ii): typical, with advisories, GitHub flow and AI review

Generic contributor labels, online OSV and deps.dev lookups (the default), GitHub flow, and the Claude Code CLI review without source excerpts.

```shell
codespyglass scan "/path/to/target" --output "$HOME/codespyglass-reports/target-2026-12-18" \
  --contact-name "Example Owner" --contact-email owner@example.com \
  --developer-pseudonyms --hosted github --llm claude-cli
```

### Example (iii): an Azure DevOps folder of several repositories

One overall report with per-repository breakdowns, combined activity, a date window and an exclusion. All evidence groups the credential allows are collected by default.

```shell
codespyglass scan "/path/to/many-repos" --output "$HOME/codespyglass-reports/many-repos-2026-12-18" \
  --contact-name "Example Owner" --contact-email owner@example.com \
  --developer-pseudonyms --report-layout overall --activity-view aggregate \
  --hosted azure-devops --since 2026-01-01 --exclude 'vendor/**'
```

Each repository needs its own `origin` remote on Azure DevOps Services; one without is reported unavailable and the rest continue. The credential must be able to see every project.

### Show and confirm

Show the exact command (it holds no secrets) and a short plain summary of what will be sent where. For example:

> I will scan `/path/to/target` and save the report in `/Users/you/codespyglass-reports/target-2026-12-18`, outside the project. Contributor names become generic labels. Package names and versions go to OSV.dev and deps.dev. GitHub is contacted with your signed-in `gh` token to read pull-request timing; no source code is sent. The AI review sends file paths, measurements and recent commit subjects, but no source text, to Claude. Nothing else leaves your machine. Shall I run it?

Wait for a clear yes. If anything changes, rebuild the command and confirm again.

### Run it

Run from the tool folder with a generous timeout, or in the background. A small repository takes seconds. Large ones, hosted collection and the AI review (up to about 8 requests of up to 240 seconds each) take minutes; this is normal, so do not interrupt or rerun. Exit codes: `0` success; `2` bad input or a refused run (the message names the fix; nothing was analysed); `1` the output could not be written. Success prints `CodeSpyglass report written to /full/output/path`.

## 6. After the run

Output folder contents (overall layout):

| File | Purpose |
|---|---|
| `report.html` | Start here. Offline report: graded brief, composition, analysis, what is missing. |
| `evidence.html` | Searchable complete evidence, including every dependency advisory by severity. Keep it beside `report.html`. |
| `report.md` | The assessment as text, starting with the same graded brief (grade, scorecard, fix order, Best practices): a summary with at most 20 examples per finding. |
| `findings.md` | Every finding with its complete evidence list. Can be very large; do not load it whole. |
| `files.csv` | File inventory: relative paths, languages, line counts. |
| `results.json` | Full normalized results. Can be hundreds of megabytes on a large repository; query it, do not load it whole. |
| `remediation.html` | Only when critical advisories matched: an action plan by project. |
| `collection.json`, `subprojects/` | Only for `subprojects` or `both` layouts; `report.html` is then an index. |

Open the report for the person: `open REPORT_DIR/report.html` (macOS), `xdg-open REPORT_DIR/report.html` (Linux), `start "" "REPORT_DIR\report.html"` (Windows). If you cannot, give the path. Reports describe the project's structure and findings; do not upload, email or share them. That is the person's decision.

### Read the agent bundle first

Do not read `report.md`, `findings.md` or `results.json` whole: on a large repository they run to megabytes and will not fit in your context. Create the agent bundle and read it instead. It is a redacted summary sized to fit (about 400 KB by default) and needs no network:

```shell
codespyglass agent-bundle REPORT_DIR/results.json --output REPORT_DIR/agent-bundle.json
```

It holds the executive brief (`brief`), the priority assessments (`priorities`), every finding with its first examples and a count of the rest (`evidence_total`, `evidence_omitted`), the vulnerabilities grouped by package and version (`vulnerabilities`), a dependency and licence summary (`dependencies`), the scope and analyzer coverage gaps (`scope`) and the analyzer statuses (`analyzers`). `budget` says whether examples were reduced to fit and by how much; a shown example list is not the complete list unless its omitted count is 0. `full_data.paths` names the `results.json` paths that hold the complete records for each section.

For detail the bundle leaves out, query `results.json` at those paths with a JSON tool and print only what you need, for example `jq '.findings[] | select(.id == "QUALITY-COMPLEXITY-001") | .evidence[:50]' REPORT_DIR/results.json` or `jq '[.vulnerabilities[] | select(.severity == "CRITICAL")] | length' REPORT_DIR/results.json`. The bundle is written into the report folder; it stays on the machine, like the rest of the report.

### Summarise from the bundle

`brief` mirrors `insights.brief` in `results.json`. It holds:

- `overall`: `grade` (A, B, C, D or F), `label`, `areas_graded` of `areas_total`, `basis` (a heuristic roll-up that excludes unmeasured areas rather than assuming them healthy) and `to_reach_a`.
- `areas[]`: `title`, `grade`, `headline`, `to_reach_a.steps`.
- `strengths[]` and `risks[]`: `title`, `detail`, `area`, `basis`.
- `actions[]`: ordered by `rank`, with `title`, `why`, `how`, `effort`.
- `unmeasured[]`: what could not be assessed and why.

If `brief.available` is false, the scan ran without insights; summarise from `priorities` instead. Also read `analyzers[]` (`name`, `status` such as `completed`, `partial`, `skipped` or failed, `message`), `scope.coverage_gaps`, `scope.scope.analysis_profile`, `scope.scope.sql_dialect` with `scope.scope.sql_dialect_basis` (say when the dialect was `inferred` and what from; when it is `ambiguous` or `unselected`, say SQL was not analysed and offer a rerun with `--sql-dialect`), and, if used, `insights.hosted` and `insights.llm` in `results.json` (each has `status` and `data_transfer`).

Tell the person, in this order and in plain language:

1. **What was measured**: the sections run, areas graded out of total, and the profile (full, custom or minimal). State the person's step 2a answers (test, build and vendored files included or not, and any folder changes) and the folder summary from `folder_selection.summary` in `results.json` (folders checked, files and lines left out), plus which unchecked folders were still read for purpose-built checks (`folder_selection.kept_inputs`).
2. **The grade** and the top two or three risks, naming the area and whether each is measured.
3. **First actions**: the first few `actions` in rank order, with effort.
4. **What was not covered**, explicitly: every analyzer `skipped` for a reason other than "no supported files here", every `partial` or failed one, each `unmeasured` entry, hosted groups "not collected", and any skipped AI task. Give the tool's stated reason and how to enable it (missing OSV-Scanner, a credential scope, an excluded section, `--include-hidden`).
5. **Where it came from**: grades are a heuristic roll-up of measured signals; anything from the AI review is AI-written and labelled; an advisory match shows a package is used, not that the vulnerable code is reached. If the person asks how much is AI-written, quote `ai_attribution` in `results.json` as its lower-to-upper range with the denominator, call it declared AI authorship (not true AI involvement), say "0 attributable" rather than 0%, and say the pull-request ratio is not available without `--hosted`. See [AI attribution](docs/AI_ATTRIBUTION.md).

Do not invent findings, soften "not measured" into "fine", or paste source, evidence tables or secrets into the chat. Point to `report.html` for detail, `evidence.html` for the full record, `findings.md` for every finding's complete evidence list, `remediation.html` when present, and [Grading criteria](docs/GRADING_CRITERIA.md) for what each grade means.

Offer next steps: rerun with an added option (advisory lookup, extra tools, hosted flow, AI review), adjust thresholds, exclude a folder, include hidden folders, run the website check, or go through one area of the report together.

## 7. Troubleshooting

| What you see | Cause and fix |
|---|---|
| `codespyglass: output already contains CodeSpyglass artifacts: ... (use --force)` | Folder reused. Choose a new folder, or `--force` with the person's agreement. |
| `codespyglass: no report layout chosen for an unattended scan; using --report-layout overall ...` | Step 3 flags missing; the scan used the fallback. Re-run with the person's choice if it differs. |
| `codespyglass: no activity view chosen for an unattended scan; using --activity-view aggregate ...` | Add `--activity-view` if the person wants separate activity. |
| `codespyglass: seed entry requires an interactive terminal` | Step 5 flag missing. |
| `codespyglass: --license-scan requires --vulnerability-scan online ...` | Add `--no-license-scan` when advisories are offline or disabled. |
| `codespyglass: path does not exist` / `path is not a directory` | Re-check the target path. |
| `codespyglass: --since must be on or before --until` | Fix the dates. |
| `codespyglass: --llm-excerpts requires --llm` | Add `--llm PROVIDER` or drop excerpts. |
| `codespyglass: --thresholds: ...; no analysis was started` | File unreadable, invalid, or naming an unknown id. |
| `codespyglass: unattended contact details require both --contact-name and --contact-email` | Give both. |
| `No saved report contact is available` | Nothing saved; pass contact flags. |
| `OSV-Scanner is not installed or not found. Run codespyglass tools prepare osv ...` | Ask, run `codespyglass tools prepare osv`, then rerun into a new output folder. |
| Advisory lookup `skipped`: "no supported lockfiles or manifests" | Nothing to check, or the lockfiles are in a hidden folder. Consider `--include-hidden`; the dependency analyzer message counts skipped files. |
| Hosted result "No remote is configured" or "not in a supported form" | The repository has no GitHub or Azure DevOps Services `origin`. |
| Hosted result partial with a rate-limit message | Rerun later; for Azure DevOps lower `--hosted-review-threads`. Azure DevOps throttling (HTTP 429, `Retry-After`) was already waited out and retried (at most three times, 60 seconds a wait, never past `--hosted-max-seconds`); a larger `--hosted-max-seconds` leaves room for longer waits. |
| Azure DevOps result partial: "stopped by timeouts at the smallest page size" | Azure DevOps kept timing out even on 5-row pages. Rerun later. |
| Hosted result partial, not read or unavailable (any provider) | Read its `coverage` records in `results.json` (or the brief's "<Noun> (<provider>, <where>) <state>: ..." lines): each says how many records were read of how many matched, over which days of the window, and what stopped it. Report that span; never treat `not_read` or `unavailable` as zero. |
| GitHub or Azure DevOps result partial, skipped or "Not read" / "No ... were read": "stopped by the request budget" | Rerun with a larger `--hosted-max-requests` (the reason says what was read; each provider has its own budget). "Stopped by the rate-limit reserve" means GitHub's hourly limit is nearly used: rerun after it resets. |
| GitHub or Azure DevOps result partial or skipped: "stopped by the time budget" / GitHub pipelines "stopped by the run cap" | Rerun with a larger `--hosted-max-seconds` or `--hosted-max-runs`; the reason names the span and runs covered. |
| AI review failed or partial | `claude` missing or signed out, key rejected, or timeout. The rest of the report is valid. See section 4. |
| Extra tool unavailable | Not prepared. `codespyglass tools prepare ID`, rerun. |
| Website check unavailable | Node.js 22.19 or newer missing, or `codespyglass web tools prepare` not run. |
| A download is blocked by a proxy or policy | Report it; do not disable verification. Continue with local checks. |
| Windows | Use `.\CodeSpyglass.cmd`, quote paths, use `$env:NAME` for variables. Windows ARM is not blanket-supported. See [Getting started](docs/GETTING_STARTED.md#troubleshooting-and-unattended-use). |
| A guided run ended with a run reference | `codespyglass support preview RUN_ID` shows the deidentified details. Create a package only if asked; never send it. |

## 8. Checklist and decision table

| # | Ask | Answer to flag | Default |
|---|---|---|---|
| 1 | Which sections? | none, or `--section ID` (repeat) | all built-in sections |
| 2 | Target folder (confirm resolved path) | `PATH` | required |
| 2a | Show `--list-folders` and `suggest-vendored`; include test, build and vendored files? Which suggested folders are upstream copies? Any folder to change? (always ask, record the answers) | `--vendored PATTERN`, `--include-tests`/`--exclude-tests`, `--include-build`/`--exclude-build`, `--include-vendored`/`--exclude-vendored`, `--include-folder PATH`, `--exclude-folder PATH` | all three left out; ask anyway |
| 3 | Nested layout and activity view | `--report-layout overall\|subprojects\|both`, `--activity-view separate\|aggregate` | overall, aggregate (nested only) |
| 4 | Contact | `--contact-name` `--contact-email` [`--contact-phone`], or `--use-saved-contact` | ask; supply in practice |
| 5 | Contributor mode | `--developer-pseudonyms` / `--no-developer-tracking` / `--encrypt-developer-identities` (person runs it) | pseudonyms |
| 6 | Advisories and licences | none / `--no-license-scan` / `--vulnerability-scan offline\|disabled` plus `--no-license-scan` | online (prepare `osv` first) |
| 7 | Extra tools | `--extra-tool ID` | none |
| 8 | Dates, excludes, hidden, thresholds, SQL dialect (ask if `.sql` files exist) | `--since` `--until` `--exclude` `--include-hidden` `--thresholds` `--sql-dialect` | none; SQL dialect inferred only when clear |
| 9 | Hosted flow | `--hosted github\|azure-devops` [`--hosted-signals`] [`--hosted-review-threads`] [`--hosted-max-requests`] [`--hosted-max-runs`] [`--hosted-max-seconds`] | off; budget 2000 per provider, 5000 GitHub runs, 900 s |
| 10 | AI review | `--llm claude-cli\|anthropic-api` [`--llm-model`] [`--llm-excerpts`] | off; excerpts off |
| 11 | Website | `codespyglass web ...` [`--finding-detail`] separately, or the person runs `codespyglass start` | off; finding detail off |
| 12 | Output folder | `--output DIR` (outside target, new) | required |
| 13 | Credentials | the person runs `codespyglass credentials set NAME`, `gh auth login` or `az login` | none |
| 14 | Confirm command and what is sent | wait for yes | |
| 15 | Run, open, create the agent bundle, summarise from it (query `results.json` for detail) | `codespyglass agent-bundle REPORT_DIR/results.json --output REPORT_DIR/agent-bundle.json` | |

**Do not:**

- run `codespyglass start` or any command that waits for input
- run, build, install or test the target's code, or install packages globally
- write into the target folder, or leave `--output` unset
- ask for, echo, log or store a token, key or seed, or read a `.env` file
- enable an online feature the person did not choose, or pick `--pagespeed`, `--llm-excerpts` or `--finding-detail` for them
- use `--force` or `--include-hidden` without asking
- accept the default folder selection silently: show `--list-folders` and confirm test, build and vendored files first (step 2a)
- call a skipped, partial or unavailable check "passed"
- load `report.md`, `findings.md` or `results.json` whole into your context; read the agent bundle and query `results.json`
- invent findings, or paste source or evidence into the chat
- upload, email or publish a report

## Keeping this guide current

This guide mirrors behaviour defined in these files. Recheck it when they change:

- `src/codespyglass/cli.py` and `codespyglass scan --help`: flags, validation messages, prompts, exit codes
- `src/codespyglass/sections.py`: section ids, labels, defaults, opt-in features
- `src/codespyglass/setup_wizard.py`: order and wording of guided questions, and what the guided flow forces (pseudonyms, adding `repository` for the hosted flow)
- `src/codespyglass/folder_selection.py`, `folder_cli.py` and `candidate_exclusions.py`: folder-selection defaults, reasons, flags, precedence and `--list-folders` output
- `src/codespyglass/credential_prompts.py`, `env_file.py`, `credential_checks.py`: credential commands, locations, precedence, rejection wording
- `src/codespyglass/integrations/azure_token.py` (`ADO_PAT_SCOPES`) and `github_token.py` (`GITHUB_PERMISSIONS`): token scopes
- `src/codespyglass/insights/hosted.py` and `insights/llm.py`: hosted providers, token resolution, error wording, AI providers and defaults
- `src/codespyglass/web_cli.py`, `install/bootstrap.sh`, `install/bootstrap.ps1`: website command and launcher behaviour
- `insights.brief` in `results.json` ([Output schema](docs/OUTPUT_SCHEMA.md)): the fields the summary step reads
- `src/codespyglass/agent_bundle.py` and [Agent bundle](docs/AGENT_BUNDLE.md): bundle sections, budget and `full_data` paths

Status: checked against the command-line help and by running a minimal local scan unattended. It has not yet been trialled end to end with a third-party agent.

Related: [README](README.md), [Getting started](docs/GETTING_STARTED.md), [CLI reference](docs/CLI.md), [Privacy](docs/PRIVACY.md). For interpreting a finished results bundle rather than running the tool, see [Agent instructions](docs/AGENT_INSTRUCTIONS.md) and [Agent assistants](docs/AGENT_ASSISTANTS.md).
