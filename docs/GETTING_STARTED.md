# Start using CodeSpyglass

## 1. Download and open

Download this repository with **Code → Download ZIP**, then extract it into a
folder you will keep. Git is not required. CodeSpyglass’s folder is the application;
the folder you analyze can be somewhere else.

| Your computer | Open this file |
|---|---|
| Windows, 64-bit | Double-click **CodeSpyglass.cmd** |
| macOS, Apple Silicon or Intel | Double-click **CodeSpyglass.command** |
| Linux, 64-bit | Run **bash codespyglass.sh** from the extracted folder |

The first launch downloads and verifies CodeSpyglass’s pinned runtime, managed Python
and locked dependencies. Later launches reuse them. You do not need to install
Python, activate a virtual environment, change your system Python, install Docker
or obtain administrator access. Keep the extracted CodeSpyglass folder; its launcher
always starts that copy of the application, regardless of the folder you analyze.

Allow a few minutes for first-time downloads. If your organization blocks
downloaded scripts or software downloads, use its approved installation process;
CodeSpyglass does not change global operating-system security settings.

## 2. Choose report sections, then the working folder

The guided launcher first asks which report sections to run: Composition, Code
quality, Source security, Dependencies and advisories, Licenses, Testing,
Documentation, AI readiness, Architecture and operations, Repository activity, Contributors,
Website experience, Additional static checks, and two opt-in online features,
Hosted pull-request flow (`hosted-flow`) and AI review (`ai-review`). Press Enter for the recommended
code assessment, enter section IDs separated by commas, or enter **all**.
Unselected repository analysis does not run. Repository activity includes a
[Declared AI authorship](AI_ATTRIBUTION.md) range (commits, surviving lines and,
with the hosted flow, pull requests that declare AI assistance); it is local
only and stores no commit text or identities. For Website experience, the wizard
asks for a public URL, whether to use Google PageSpeed (which shares the URL with
Google), and whether CodeSpyglass may download the pinned local browser tools. You
can select website checks alone or combine them with repository sections; their
results appear together in the assessment index while the original detailed
reports remain available by link.

The current guided flow uses CodeSpyglass's existing platform launchers. A signed,
standalone download that installs everything without first obtaining this
project folder remains in development; see the [guided assessment plan](plans/GUIDED_ASSESSMENT_PLAN.md).

At **Project folder**, paste or drag in the folder containing your code. Enter
**b** for a native Browse dialog when available. If Browse is unavailable, paste
the path instead. Paths with spaces and non-English characters are supported.

You can choose a single repository or a parent folder containing several
applications. CodeSpyglass previews the languages/file types it found. For nested
applications, **overall** gives one report with per-application breakdowns;
**separate** and **both** are also available. Aggregate repository activity is
the usual default, with repository details retained.

Next comes the **folder tree**: every folder with a checkbox, its file count and
its nonblank-line count. Only checked folders are analysed for code metrics
(composition, complexity, quality, security rules, tests/docs metrics and
dependency usage). Three kinds start unchecked, each with its reason beside it and a
plain summary of the files and lines that removes: **test folders** (`tests`,
`__tests__`, `spec`, `e2e`, `src/test`, `ut_*` and similar; `doc/specs` is not one), **build folders** (build output,
caches, installed dependencies and editor, OS or CI metadata such as `node_modules`,
`.venv`, `dist`, `build`, `target`, `.idea` and `.github`) and **vendored folders**
(`vendor`, `third_party`, `external`, each subfolder of a top-level `deps/`
such as `deps/openssl`, and bundled libraries). Type a folder's number
(or its path) to check or uncheck it, `+N` to open a folder and `-N` to close it,
**all** to check everything, **defaults** to restore the defaults, or **source** for
only folders holding source code; press Enter to continue. Dependency manifests,
lockfiles, CI workflows and infrastructure files inside unchecked folders are still
read by their own checks, the secret review still reads every folder, and Git
history is not limited by this choice. Your choice is remembered for this folder,
outside the project, and the report shows what was left out and why.
Folders that look like copies of upstream projects (a nested licence from another
copyright holder, a manifest naming another project, vendoring metadata, `git subtree`
trailers, a single large import and similar local evidence) are marked **possible
upstream copy** in the same tree, with their evidence. They keep their checkbox until
you change it; type **suggested** to uncheck them all. A suggested folder you leave
unchecked is also declared vendored (as with `--vendored`), so it stops counting as
the team's code in contributor figures too, and the choice is remembered for the next
run.

You can also drop a folder onto a launcher, or use `codespyglass start PATH` after a
manual installation. The wizard remembers your last folder and choices on this
computer, outside the scanned checkout.

## 3. Choose extra checks, then read the report

The selected built-in CodeSpyglass sections run. The wizard offers only matching reviewed
extra tools when Additional static checks is selected. Press Enter for its displayed selection, enter tool IDs to choose a
subset, or enter **skip**. Selected tools download once into CodeSpyglass’s cache;
CodeSpyglass never installs the target project’s packages or runs its tests/builds.

| Extra check | Offered for | Adds |
|---|---|---|
| Gitleaks | General code folders | Potential credential locations, with matched values removed |
| scc | General code folders | Independent source/comment/blank-line counts |
| Ruff | Python | Selected Python correctness/lint findings |
| Bandit | Python | Static Python security review candidates |
| Hadolint | Dockerfiles | Dockerfile and supported shell-rule findings |
| OSV-Scanner | Dependency manifests | Known advisory matches and package-license metadata through existing CodeSpyglass adapters |
| SonarQube Community Build (opt-in) | Python, JavaScript, TypeScript, Java, Go, PHP, Kotlin, web and IaC files | A separate SonarQube section: quality gate, A to E ratings, bugs, vulnerabilities, hotspots, code smells, debt, duplication, complexity and top issues by rule and location |

SonarQube is never pre-selected; type `sonarqube` to include it. It is heavy: a
one-time download of about 0.9 GB, Java 21 (bundled for macOS, Linux x64/arm64 and
Windows x64, otherwise set `JAVA_HOME`), about 4 GB of free memory and several
minutes per scan. It runs a throw-away SonarQube server on 127.0.0.1 with
telemetry off, never builds the project, and deletes the server's data afterwards.
Its ratings are SonarQube's and stay separate from CodeSpyglass's. Details:
[SonarQube in native tools](NATIVE_TOOLS.md#sonarqube-community-build-opt-in).

CodeSpyglass’s built-in language packs still handle JavaScript, TypeScript, Java,
C#, PHP and the other supported languages. Not every language has a dedicated
third-party add-on yet; general inventory/credential checks can still apply.

The wizard separately asks whether to include vulnerability and license checks.
Those online checks send package names, versions and ecosystems to OSV.dev and
deps.dev, and the public IDs of advisories without a severity to OSV.dev, not source files. Choose **No** for a local-only scan. Static extra
checks run from CodeSpyglass-owned file copies using managed settings; native tools
are not an operating-system sandbox. Downloads need internet access, but cached
static tools can be reused offline.

### Hosted pull-request flow and AI review (optional, online)

Both are off unless you name their sections; **all** does not select them. They are the only guided steps that can ask for a
token or API key, and every such question can be skipped by pressing Enter.

**Hosted pull-request flow** adds pull-request and issue (or Azure DevOps work-item) timing. It
also turns on Repository activity, because it runs for the Git repositories found there. CodeSpyglass
looks at each repository's `origin` remote and offers only GitHub or Azure DevOps, whichever it
finds. It sends repository names and a read credential to that service, never source code.

- *Azure DevOps:* if no `ADO_TOKEN` is set or saved and the Azure CLI is not signed in, the wizard
  shows how to create a read-only personal access token (one organization, shortest expiry,
  the required **Code (Read)** and **Work Items (Read)** (optional scopes are listed with what each adds; Build, Analytics, Test Management and Advanced Security are used when granted), with Microsoft's guide link and the `az login`
  alternative), then shows `Paste the Azure DevOps token (input hidden), or press Enter to skip:`.
  The token is checked with one read of the detected repository and saved for later runs. If you
  skip, the scan continues and the report shows Azure DevOps flow as unavailable.
- *GitHub:* the wizard uses `GITHUB_TOKEN`, `GH_TOKEN` or your `gh` login. If none is found it
  says so; save a token with `codespyglass credentials set GITHUB_TOKEN` if needed.

**AI review** asks `AI provider: claude-cli (your Claude Code sign-in), anthropic-api (an API key),
or skip`, then whether short, credential-masked source excerpts may be sent (default no). Without
excerpts it sends file paths, module names, sizes, measured values and recent commit subjects.

- *claude-cli:* no key. If the `claude` command is missing, the wizard links the Claude Code setup
  guide and lets you check again after installing, or skip.
- *anthropic-api:* if no `ANTHROPIC_API_KEY` is set or saved, the wizard shows how to create a key
  in the Claude Console, then shows `Paste the Anthropic API key (input hidden), or press Enter to
  skip:`. The key is checked by listing one model (no model request is made) and saved.

The provider and excerpt choices are remembered for the project. A saved token or key that is
rejected, when checked or during the scan, is reported as invalid or expired and you are asked for
a new one. A network error, rate limit or server error does not count as a rejection, and a saved
value is never deleted automatically.

Tokens and keys are saved only in CodeSpyglass's credentials file (see the table below), never in the
scanned folder, the report, remembered choices, run journals or support packages. You can also
place them in that file yourself, or in a `.env` next to the CodeSpyglass launcher; a `.env` inside the
project being scanned is never read. `codespyglass credentials status` shows which are set and where;
`codespyglass credentials remove NAME` removes one. See the README section
[Saving the token or key in the `.env` file](../README.md#saving-the-token-or-key-in-the-env-file).

If SQL is present, select its dialect when known or skip dialect-specific checks.
CodeSpyglass does not guess a dialect from a `.sql` extension.

The report opens automatically when the scan finishes. Its path is also printed
so you can reopen it if a browser cannot be started. Each run gets a new folder;
earlier reports are kept. If an extra tool cannot be installed or run, the built-in
scan continues and the report shows the missing/incomplete check.

## Where files are saved

The wizard keeps settings, tools and reports outside your code folder.

| System | Default reports folder |
|---|---|
| Windows | `%APPDATA%\CodeSpyglass\reports` |
| macOS | `~/Library/Application Support/CodeSpyglass/reports` |
| Linux | `~/.config/codespyglass/reports` (or your XDG configuration location) |

Saved tokens and API keys, if you choose to save any, are in a `.env` file in the settings folder:
`%APPDATA%\CodeSpyglass\.env` on Windows, `~/Library/Application Support/CodeSpyglass/.env` on macOS
and `~/.config/codespyglass/.env` on Linux (or `$CODESPYGLASS_CONFIG_DIR/.env`). It is readable only by
you. Delete it, or use `codespyglass credentials remove NAME`, to remove saved values.

Each report contains **report.html**, **evidence.html**, **report.md**, **findings.md**, **files.csv** and
**results.json**. Keep these files together when sharing the report. Critical advisory matches also create **remediation.html**, linked
as **Action plan**. It groups the review and fixes by app/project, with clear
review status and checks for each proposed fix. The HTML is the easiest starting point. Extra-tool evidence
names its tool/version, original rule/severity and coverage; it does not silently
change CodeSpyglass’s metric ratings. A partial or skipped check is not a clean result.

If a guided run stops after creating its private run journal, the wizard prints
a run reference. Preview the exact deidentified diagnostic fields with:

```shell
codespyglass support preview RUN_ID
```

To save the same preview as local JSON, HTML and ZIP files in a new folder
outside the project, use:

```shell
codespyglass support export RUN_ID --output /absolute/path/to/new-support-folder
```

The command shows the preview before prompting; `--yes` explicitly confirms
local package creation without a prompt. Nothing is sent automatically. The
package includes only CodeSpyglass version, OS/architecture, component identifiers,
stage states/durations and fixed error codes. It excludes project paths, contact
details, website URLs, source, findings, artifact paths and input digests. Review
the preview and files before choosing how to share them.

Click a metric or finding link to expand its details beside the link.
**Close panel** or Escape returns focus to where you were. The top navigation
still moves between report sections. Complete evidence opens a separate searchable
page; dataset links carry matching filters there. Action-plan finding links work the same
way, and links retain their normal destinations with JavaScript disabled.

Generic contributor names work without an encryption seed in the wizard. A
private identity decoder is a separate explicit advanced export; it is never
embedded in the shared HTML. See [developer reporting](DEVELOPER_ACTIVITY.md).
Displayed line counts use thousands (k). Section buttons show the most urgent
existing rating; grey means not graded.

Contributor charts come first, followed by the line-change table. All
contributors are selected, but the table initially previews three contributors
in the current sort order, keeping all their matching AI/language rows. Use
**Show all** to see the remaining contributors or **Show top 3** to return to the
preview. Filters and sorting apply to the full matching set.

The table starts with **Average** annualized additions/removals. Switch to
**Annual detail**, filter contributors and multiple languages, or show languages
separately. Hover over, focus or tap **all** to see a row's included languages;
do the same on the observed span for dates and rate details.

Signed green/red totals sit beside each contributor name, with a small line
chart below. These totals cover the displayed 24 months; other totals/rates keep
their labelled full period. Green additions stay above red removals where the
paths overlap. Partial years use the observed contribution period, with visible
short-history labels; exact data remains available. Click a column heading to
sort and again to reverse it. These are recorded changes, including repeated
edits, rather than a standalone productivity measure. Recognized AI co-author
trailers produce separate rows.
Review reports before sharing; filenames, structure and findings can be sensitive.

## Who to contact about a run

Before analysis, guided setup and interactive scan ask for the contact name,
email and optional phone. These details appear in the shared header on both
Assessment and Complete evidence, with a clickable email address. The header
links use `report.html` and `evidence.html`, so keep both pages in the same folder.
The date remains the source scan date when saved results are re-rendered.

The Complete evidence page starts with every known dependency advisory, grouped into collapsed Critical, High, Medium, Low and Unrated sections (click a severity to expand it). Nothing is truncated, and a skipped or failed advisory lookup is reported as such rather than as a clean result.

The first interactive entry is saved on this computer. Later guided repository
and website runs show the saved name, email and phone and ask whether to use
them. Choose No to enter and save a replacement; leaving the replacement phone
blank removes the previous phone. Cancelling contact entry keeps the previous
saved details. Explicit contact flags take precedence over the saved contact.

For unattended use, provide the details explicitly:

```shell
codespyglass scan PATH --output REPORT_DIR --contact-name "Example Owner" --contact-email owner@example.invalid --contact-phone "+1 (555) 123-4567"
```

Or add `--use-saved-contact` to deliberately reuse this computer's saved contact
without a prompt. It cannot be combined with individual contact flags. Missing
or invalid saved details produce a clear error when this flag is used.
Unattended runs without contact flags remain supported without a contact and do
not silently read or update the saved profile. Supplying complete unattended
contact flags affects that report only. Phone is optional; partial or invalid
supplied contact is rejected.

Saved details live in `contact/contact.json` under the local CodeSpyglass settings
folder: `~/Library/Application Support/CodeSpyglass` on macOS,
`%APPDATA%\\CodeSpyglass` on Windows, or `${XDG_CONFIG_HOME:-~/.config}/codespyglass` on
Linux. `CODESPYGLASS_CONFIG_DIR` can select a different settings folder outside the
scanned project. This file contains personal contact information in plain JSON;
CodeSpyglass restricts its permissions on macOS/Linux and uses the Windows user
configuration folder and its inherited permissions. Delete the file to forget
the saved contact. An unreadable or unsafe file is not silently accepted;
interactive runs let you enter details for the current report.

The contact also appears in local report JSON/Markdown and HTML, separately from
generic developer identities. Older saved results can omit it. It is excluded
from benchmark-sharing previews, and CodeSpyglass does not send email.

## Later runs, updates and removal

Open the same launcher again. It offers the previous folder and rechecks which
extra tools apply. For a fully cached offline launch, set `CODESPYGLASS_OFFLINE=1`
before starting, skip any unprepared extras and choose No for online metadata.
Offline mode cannot perform a first-time runtime or tool download.

To update CodeSpyglass, extract a fresh trusted ZIP and use its launcher. That copy
uses its own locked application environment; existing settings and reports stay
available. Tool versions change through reviewed CodeSpyglass updates rather than
automatically pulling an upstream `latest` release.

CodeSpyglass was called CodeScan until 2026-12-18. The first run after updating
moves the former `CodeScan` (or `codescan`) settings folder and tool caches to the
`CodeSpyglass` names once and says so in one line; nothing is uploaded or deleted
unless the move completed. If the move cannot happen, the old folder is left
unchanged and the message says to move it yourself. Former `CODESCAN_*`
environment variables are no longer read: a warning names the `CODESPYGLASS_*`
variable to set instead. Reports saved by CodeScan still open and load.

To remove CodeSpyglass, delete its extracted application folder. Optional runtime/tool
caches are under `~/Library/Caches/CodeSpyglass` on macOS, `%LOCALAPPDATA%\CodeSpyglass` on
Windows and `~/.cache/codespyglass` on Linux (a custom XDG/runtime location may differ).
Keep reports and private decoder exports you still need. Removing the settings
folder also removes the remembered working folder, saved tokens and API keys and, by default,
saved reports.

## Troubleshooting and unattended use

- **Browse does not open:** paste the folder path; no GUI package is required.
- **No browser opens:** open the printed `report.html` path yourself.
- **A download is blocked:** check your proxy/certificate or approved software
  process, then reopen the launcher. Checksums and TLS verification stay enabled.
  Built-in analysis can continue when an optional tool is unavailable.
- **Unsupported tool/platform:** the report says so; no other architecture or
  unreviewed tool version is substituted. Common x64 Windows, macOS Intel/ARM and
  Linux x64/ARM release assets are pinned, but package/platform acceptance is only
  claimed where the installation tests have passed. Windows ARM and Alpine/musl
  are not blanket-supported configurations.
- **Need scripts or CI:** the advanced CLI remains available. A no-argument call
  without an interactive terminal prints help instead of waiting for input.
- **Choose folders unattended:** `codespyglass scan PATH --list-folders` prints the
  folder tree with the default checks and reasons, then exits without scanning. Pass
  `--include-tests`, `--include-build` or `--include-vendored` (or the matching
  `--exclude-*`) to decide a whole kind of folder, and repeat `--include-folder PATH`
  or `--exclude-folder PATH` for single folders. Folder flags beat category flags,
  which beat choices remembered for this folder, which beat the defaults;
  `--save-project-preferences` remembers the result. An AI agent running the scan for
  you must show you this listing and ask whether test, build and vendored files
  should be included before it scans.

```shell
# Manual Python installation remains an advanced fallback (Python 3.11+)
python -m pip install .
codespyglass start

# An unattended local scan with already prepared optional checks
codespyglass tools prepare gitleaks scc
codespyglass scan PATH --minimal --developer-pseudonyms --extra-tool gitleaks --extra-tool scc --report-layout overall --activity-view aggregate --output REPORT_DIR
```

See [CLI reference](CLI.md) and [reviewed native tool profiles](NATIVE_TOOLS.md)
for installation paths, profile limits and contributor maintenance. Managed
runtime behavior follows uv’s [locked project workflow](https://docs.astral.sh/uv/concepts/projects/sync/)
and [managed Python installation](https://docs.astral.sh/uv/guides/install-python/).

## Preview possible benchmark sharing

`codespyglass benchmarks preview REPORT_DIR/results.json --output PRIVATE_DIR/benchmark-preview.json`
creates a local HTML/JSON field-by-field preview. It uploads nothing. Library/version/advisory data requires a separate explicit selection and reviewed public catalog. See [exact fields and exclusions](BENCHMARK_PREVIEW.md) and [Cloudflare capacity](CLOUDFLARE_BENCHMARK_CAPACITY.md).

## Optional public website checks

Use the same launcher with `web` to assess a public website independently of the code scan. Install Node.js 22.19 or newer, run `bash codespyglass.sh web tools prepare` once, then `bash codespyglass.sh web --interactive --open`. Windows uses `CodeSpyglass.cmd web` with the same arguments. The guided website run asks for the report contact and URL, offers hosted PageSpeed separately, and writes its own HTML/JSON. [Website assessment instructions](WEBSITE_ASSESSMENT.md) cover selected checks, data handling, browser setup and licenses.

When one guided run produces both a repository assessment and website assessments, the repository `report.html` and `evidence.html` link to every website report (labelled "Website report: <host> (<device>)"), and each website report links to the repository assessment and evidence page. The links sit in the header page list and are relative, so they keep working when the assessment folder is moved, zipped or opened from disk. Folder layout: repository pages in `code/`, website pages in `websites/<site-id>/<device>/`, and the combined index in `generations/<id>/` (opened through `assessment.json`'s pointer). A link appears only for a report that was produced: a repository-only or website-only run, or a skipped stage, adds none. A website that failed keeps a short "no results were produced" page so the repository link still opens, a partial repository result is labelled "(partial)", and the combined index links to the child reports but they do not link back to it. Reports from a plain `codespyglass scan` or `codespyglass-web` run never carry these links.
