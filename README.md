# CodeSpyglass

*Brings coding details into focus.*

[![CI](https://github.com/keithmackay/codespyglass/actions/workflows/ci.yml/badge.svg)](https://github.com/keithmackay/codespyglass/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

CodeSpyglass assesses a software project from a working folder and produces an evidence-based report you can open offline and share by email or in a data room. It measures what a project contains and how it is built and run, and it says plainly where it could not measure something instead of scoring a gap as zero.

It runs on macOS, Windows and Linux. The core scan is local: it never executes the code it scans and makes no network request unless you choose an online feature.

## What you get

- **Size and language composition:** nonblank lines by language, file purpose and project, with an offline code map of modules and calls.
- **Quality, tests and documentation:** parser-backed metrics for 15 languages, plus SQL dialects and infrastructure files (Terraform, Kubernetes, Helm, Dockerfile, CloudFormation, Bicep, CI). Each metric states what it could and could not measure.
- **Dependencies:** known vulnerabilities (OSV), license risk (deps.dev) and which files use each vulnerable package.
- **Delivery and people:** Git working practice, an estimated work mix, contributor concentration, and optional pull-request, issue and pipeline evidence from GitHub or Azure DevOps.
- **Optional AI review:** model-written interpretation of modules, hotspots and findings, clearly tagged and always additional to the measured values.
- **A report bundle:** `report.html` (opens with a one-screen executive brief), `report.md`, `evidence.html`, `files.csv` and `results.json`.

## Start here

1. Download this repository as a ZIP (or clone it) and extract it into a folder you will keep.
2. Open **CodeSpyglass.cmd** on Windows or **CodeSpyglass.command** on macOS; on Linux run `bash codespyglass.sh`.
3. Choose report sections first, then the working folder and any optional checks. CodeSpyglass opens the report when the scan completes.

The launchers install a verified, pinned runtime and locked dependencies into your user cache. No Python setup, virtual environment, Docker, Git or admin access is needed for baseline scanning. The CodeSpyglass folder and the code folder you analyze are separate.

- **[Getting started guide](docs/GETTING_STARTED.md):** first use, section selection, folder selection, extra tools, offline operation and troubleshooting.
- **Using an AI agent?** Point it at this folder and ask it to follow [AGENT_GUIDE.md](AGENT_GUIDE.md). It asks the same questions as the guided flow (sections, folder, contact, optional online checks, credentials you enter yourself) and then runs the assessment for you. From an installed package, `codespyglass agent-guide` prints the same guide. The shorter [install and assess prompt](docs/agents/INSTALL_AND_ASSESS_PROMPT.md) points to it.

## Privacy at a glance

- Local by default. Online features are opt-in, and each one is documented with what it sends: OSV.dev and deps.dev (dependency names and versions), `--hosted` (read-only requests to GitHub or Azure DevOps), `--llm` (file paths, measured values and commit subjects; source excerpts only with `--llm-excerpts`) and the public-website checks.
- Developer identities are pseudonymized or encrypted. Scanned source text and credentials are not copied into ordinary report artifacts.
- Reports can still reveal paths, dependency versions and repository structure. Read the [privacy guidance](docs/PRIVACY.md) before emailing or uploading one.

## Contents

- [What the report contains](#what-the-report-contains)
- [GitHub repositories](#github-repositories) and [Azure DevOps repositories](#azure-devops-ado-repositories)
- [Running with LLM enhancements](#running-with-llm-enhancements)
- [Zendesk Support tickets](#zendesk-support-tickets)
- [Assess a public website](#assess-a-public-website)
- [Advanced installation and language coverage](#advanced-installation-and-language-coverage)
- [Command-line usage](#command-line-usage), [reading the report](#reading-the-report) and [more capabilities](#more-capabilities)
- [Documentation](#documentation), [contributing](#contributing) and [license](#license)

## What the report contains

`report.html` opens with a one-screen brief: an overall grade (A to F), a scorecard by area, what is good, the biggest risks and a numbered fix list. The full assessment stays one click away. The brief adds local Git working-practice insights (branch lifetime, review flow, knowledge concentration, change hotspots), an estimated work mix (Innovation, KTLO, Maintenance, tests, docs and chores by changed lines, plus commit types, with file-type checkboxes; inferred by fixed rules, no model; see [Work mix](docs/EXECUTIVE_BRIEF.md#work-mix-estimated-from-git-history)) and a module dependency map.

Two opt-in flags add more: `--hosted github` (or `azure-devops`) pulls pull-request and issue flow, and `--llm claude-cli` or `--llm anthropic-api` adds an AI review that sends file paths, measured values and commit subjects to the model provider (add `--llm-excerpts` to also send bounded source excerpts). See [executive brief, insights and AI review](docs/EXECUTIVE_BRIEF.md) for what each option reads, sends and stores.

The guided flow can combine selected repository and public website checks in one assessment index. Signed release packaging and clean-machine acceptance are still open; see the [guided assessment specification](docs/specs/GUIDED_ASSESSMENT_SPEC.md), [plan](docs/plans/GUIDED_ASSESSMENT_PLAN.md) and [development releases](docs/DEVELOPMENT_RELEASES.md). The quarterly delivery work classification is specified in its [specification](docs/specs/DELIVERY_WORK_CLASSIFICATION_SPEC.md) and [plan](docs/plans/DELIVERY_WORK_CLASSIFICATION_PLAN.md): the local work-mix report, classification overlay, tracker evidence contract and offline validator are implemented, while authenticated provider history, estimate/actual comparisons and guided-report attachment remain in progress.

## GitHub repositories

`--hosted github` adds pull-request and issue flow, plus delivery evidence that Git history cannot
show, for a repository whose `origin` remote is on github.com. It is opt-in and only reads. The
token comes from `GITHUB_TOKEN` or `GH_TOKEN` (the environment or CodeSpyglass's saved credentials
file), else from the signed-in GitHub CLI (`gh auth login`).

```shell
codespyglass scan PATH --output OUT --hosted github
```

Once per repository, ten groups read: merge gates (active rulesets and branch protection on the
default branch), which workflows run and how often the default branch fails and recovers, whether
each merged pull request had passing checks before the merge, change requests and unresolved
threads at merge, test-like checks and report artifacts (GitHub has no test-result API, so no pass
rate is given), environment approvals, deployment records and releases, whether Dependabot alerts,
secret scanning and code scanning are on with open alert counts by source, severity and age
(only alerts in application code are graded; those in tests, scripts, generated and vendored code
are counted separately), projects and
milestones, and governance settings (merge methods, CODEOWNERS, community profile). "Not enabled",
"not permitted with this token" and "none found" are separate states; none is graded as zero.
Logins, titles, branch names other than the default branch, workflow, job, environment, project
and label names, secret values, advisory text and alert URLs are never stored; only the rule,
file path, line, package and age of up to ten application-code critical and high alerts per
repository are kept, so they can be triaged first. `--hosted-signals` limits the groups (for
example `--hosted-signals pr-checks,pipelines`, or `none`).

Each group reads its whole window (for example every pull request merged in the last 90 days, or
every workflow run of the last 365 days), not a fixed number of pages. One scan's GitHub requests,
flow included, share one budget: `--hosted-max-requests N` (default 2,000, at most 50,000). The
budget is per provider: Azure DevOps gets its own budget of the same size, reported separately.
Collection also stops when GitHub reports fewer than 10% of its hourly limit left (at least 100),
so the token keeps room for other tools. A group is reported `partial` only when the budget, that
reserve or the safety bound of 200 pages per list (counted in rows at the list's first page size)
actually stopped it, and its reason says which
and what was read, for example "Merged pull requests created from 2026-10-02 to 2026-12-18 of the
90-day window were read; stopped by the request budget (2,000 requests, --hosted-max-requests)."
The hosted output records the requests used, the budget and the lowest remaining rate limit under
`github.request_budget`. When GitHub times out on a page (HTTP 502, 503 or 504, a GraphQL
timeout error, or a body that is not valid JSON, as a gateway returns), CodeSpyglass asks for the same page again at half the size, down to 5 per page, and
keeps the smaller size for the rest of that list; each retry counts against the budget. A group
read that way lists it under `page_size_reductions`, and the brief says so. A connection that fails
once made (a handshake failure, a reset or an early close, as an intermediary does when it ends a
long request) or a request that gets no response within its timeout is handled the same way, with
`last_cause` naming it. A list that still fails at 5 per page keeps the pages already read and makes
its group `partial`.

GitHub returns at most 1,000 workflow runs for a query filtered by date, branch or status, and
paging simply ends there. CodeSpyglass compares the response's `total_count` with the rows it read and
reads the 365-day run window in `created` slices: the whole window first, then any slice over
1,000 runs halved, newest first, by days, then a busy day by hours and an hour by minutes (`created`
accepts UTC timestamps). Only a single minute with more than 1,000 runs keeps its newest 1,000 and
is listed as truncated (the default branch's runs are then read separately, so its health is still
complete). `window.runs_total` adds up GitHub's count for each slice, so it is never below
`runs_read`. GitHub reports a workflow-run total above 2,500 as 2,500, so when the total rests on
such a count for a slice left unread, `runs_total` is `null`, `runs_total_capped` is `true`, and
`runs_total_at_least` gives the lower bound; the reason then says the window holds at least that
many runs and that the full total is not known, rather than setting the runs read against 2,500.
A capped count cannot be told apart from a true total of exactly 2,500, so such a window is also
reported with an unknown total, and its coverage is never complete. When the budget stops the
reading, every pipelines statistic covers only
the newest span read in full, `window.from` is its start, and the reason names the dates, the runs
read against GitHub's total and the cause; default-branch health from a span shorter than 90 days
is shown but not graded.

Two more limits keep a busy repository from holding up the scan. `--hosted-max-runs N` (default
5,000) caps the workflow runs read for pipeline statistics, newest first: once reached, no older
slice or page is read, the statistics cover the newest runs and the days they span, and the brief
says so ("these figures cover the newest 4,980 runs over 21 days"); the `window` block records
`run_cap`, `run_cap_reached`, `runs_read`, `runs_total`, `covered_days`, `complete: false` and
`incomplete_reason`. `--hosted-max-seconds N` (default 900, at most 86,400) is a wall-clock budget
for the hosted stage, counted from when it starts and applied to every provider (GitHub and Azure
DevOps). Each GitHub group gets an even share of the time left and is `partial` if it reaches it, so
later groups still run. When the whole budget runs out, groups already read are kept, the group in
progress keeps what it read and
is `partial` with the reason, and groups not started are `skipped` with the reason
(`github.request_budget.stopped_by` is `time`). During a long hosted read CodeSpyglass prints the
repository label, the group and the requests used to standard error, at most every 30 seconds.
`--hosted-max-runs` is GitHub-only (workflow runs).

The GitHub CLI's default token covers everything except project boards. To add those, run
`gh auth refresh -s read:project` (optional; verified live: with it CodeSpyglass reads the repository's
linked Projects boards, counting items by status group; without it the report says project boards
were not read and still counts issues in projects and milestones). A fine-grained token needs the read
permissions below on the repository.

<!-- github-permissions:start (generated from GITHUB_PERMISSIONS in src/codespyglass/integrations/github_token.py) -->
| Permission (fine-grained token) | Classic token scope | Tier | What CodeSpyglass learns | Needs | Used by CodeSpyglass today |
|---|---|---|---|---|---|
| **Metadata (Read)** | `repo` for private repositories | Required | repository settings and default branch, active ruleset rules on the default branch, the community profile and whether a CODEOWNERS file exists | none noted | yes |
| **Pull requests (Read)** | `repo` for private repositories | Required | pull-request flow, and for merged pull requests their reviews and review threads (accounts compared in memory only) | none noted | yes |
| **Issues (Read)** | `repo` for private repositories | Required | issue flow, reopen and first-response times, project membership and milestones | none noted | yes |
| **Actions (Read)** | `repo` for private repositories | Recommended optional | which workflows ran in 30, 90 and 365 days, default-branch failed share and recovery, queue and run times, environments and runs waiting for approval, artifact names matched for test reports | none noted | yes |
| **Checks (Read) and Commit statuses (Read)** | `repo` for private repositories | Recommended optional | whether each merged pull request had passing checks before the merge, and test-like checks on default-branch commits (names matched in memory, never stored) | none noted | yes |
| **Contents (Read)** | `repo` for private repositories | Recommended optional | published releases and default-branch commit history for the checks above | none noted | yes |
| **Dependabot alerts (Read)** | `repo` or `security_events` (`public_repo` for public repositories) | Recommended optional | whether Dependabot alerts are on, and open alert counts by severity and age | none noted | yes |
| **Code scanning alerts (Read)** | `repo` or `security_events` (`public_repo` for public repositories) | Optional | whether code scanning is set up, and open alert counts by severity and age | free on public repositories; private ones need GitHub Code Security | yes |
| **Secret scanning alerts (Read)** | `repo` or `security_events` | Optional | whether secret scanning is on, the open alert count and the path and line of each open alert (never the secret) | repository admin or security manager; private repositories need GitHub Secret Protection | yes |
| **Deployments (Read)** | `repo` or `repo_deployment` | Optional | deployment records per day and environment count, as a cadence estimate | none noted | yes |
| **Administration (Read)** | `repo` plus the repository admin role | Optional | classic branch-protection details (admin bypass, required reviews), log retention, push protection and Dependabot security updates settings | repository admin; without it CodeSpyglass still reads rulesets and required checks | yes |
| **Projects (Read)** | `read:project` (add with `gh auth refresh -s read:project`) | Optional | linked project boards: item counts by status group and type, items without a status, oldest not-done item, done items in 90 days, stale not-done items, open issues on a board | not in the GitHub CLI's default scopes (verified live 2026-12-17 on a classic token with `read:project`, user-owned project); fine-grained tokens list Projects for organizations only, so user-owned projects need a classic token | yes |
<!-- github-permissions:end -->

Never needed: any write permission, `workflow`, `admin:org`, `delete_repo` or `write:discussion`. CodeSpyglass sends GET requests and read-only GraphQL queries only. On 2026-12-17 this was checked against one public, user-owned repository with
an owner's classic token: about 23 requests and 14 seconds for the groups, plus 4 GraphQL pages for
flow. Organization-owned and private repositories, non-admin tokens, fine-grained tokens and
GitHub Enterprise Server were not exercised. Details:
[GitHub delivery evidence](docs/EXECUTIVE_BRIEF.md#github-delivery-evidence).

## Azure DevOps (ADO) repositories

`--hosted azure-devops` adds pull-request and work-item flow for a repository whose Git remote
points at Azure DevOps Services (`dev.azure.com` or `*.visualstudio.com`). It is opt-in and only
reads. It needs one credential, either a personal access token (PAT) or a signed-in Azure CLI.

```shell
codespyglass scan PATH --output OUT --hosted azure-devops
```

CodeSpyglass reads the repository's `origin` remote to learn the organization, project and
repository. It uses `ADO_TOKEN` (from the environment or CodeSpyglass's saved credentials file, below)
and otherwise asks the Azure CLI for a token.

In the guided flow (`codespyglass start` or the launchers), select the **hosted-flow** section. CodeSpyglass
offers it only for a GitHub or Azure DevOps remote it finds. If no `ADO_TOKEN` is available and the
Azure CLI is not signed in, it shows the steps below, asks for the token with hidden input and checks
it with one read of the detected repository. Press Enter to skip; the report then shows Azure DevOps
flow as unavailable. An accepted token is saved so later runs do not ask again. If a saved token is
rejected (for example after it expires), the guided flow says so and asks for a new one; a network
error, rate limit or server error does not count as a rejection, and nothing is ever deleted.

### Option 1: personal access token

1. Sign in to `https://dev.azure.com/{your-organization}`.
2. Open user settings (the gear icon near your profile picture) and choose **Personal access tokens**.
3. Choose **New Token**.
4. Enter a name such as `codespyglass-read`, select **one** organization (not all accessible
   organizations) and set the shortest expiry that covers your scan.
5. Choose **Custom defined** and select the required scopes, read-only:
   - **Code (Read)** (`vso.code`) for pull requests and their comment threads.
   - **Work Items (Read)** (`vso.work`) for the work-item query and batch read.

   Optional read-only scopes are listed under [Optional token scopes](#optional-token-scopes).
   Build, Analytics and Test Management (recommended) and Advanced Security add pipeline,
   test, approval and security evidence; leave any of them out and the report says so.
6. Choose **Create**, then copy the token. Azure DevOps does not show it again.

Set it for the current shell session only, then run the scan:

```shell
# macOS / Linux
export ADO_TOKEN='paste-token-here'
codespyglass scan PATH --output OUT --hosted azure-devops
```

```powershell
# Windows PowerShell
$env:ADO_TOKEN = "paste-token-here"
codespyglass scan PATH --output OUT --hosted azure-devops
```

### Optional token scopes

The two required scopes give pull-request and work-item flow, plus whether each default branch
requires a build or a reviewer (branch policies need only Code (Read)). Four optional, read-only
scopes add evidence that Git history cannot show, collected once per project with
`--hosted azure-devops`:

- **Build (Read):** which pipelines exist and which have run in the last 30, 90 or 365 days or
  never; pending approvals and how long approval gates held a sample of runs.
- **Analytics (Read):** default-branch failed share and time from a failure to the next success
  over the last year, kept after the Build API deletes runs (10 to 30 days); a deploy-cadence
  estimate from Microsoft deploy task names.
- **Test Management (Read):** pipeline-published test totals per pipeline, and pipelines that
  report success while many of their tests fail. Test names are never read.
- **Advanced Security (Read):** whether Advanced Security is enabled, and open alert counts where
  it is. "Not enabled" is shown as such, never as zero alerts.

Only counts, shares, durations, dates and Microsoft task names are stored; pipeline, branch, test
and people names are not. A scope the token lacks is reported as not collected (with the scope
to grant) and nothing is graded from it. `--hosted-signals` limits which groups run, for example
`--hosted-signals branch-policies,pipelines`, or `none`. The other optional scopes below change
nothing in today's reports. Least privilege remains the recommendation: tick only what you want
collected. Details: [Pipeline and policy evidence](docs/EXECUTIVE_BRIEF.md#pipeline-and-policy-evidence-optional-scopes).

<!-- ado-pat-scopes:start (generated from ADO_PAT_SCOPES in src/codespyglass/integrations/azure_token.py) -->
| Scope | Identifier | Tier | What CodeSpyglass learns, or could learn | Needs | Used by CodeSpyglass today |
|---|---|---|---|---|---|
| **Code (Read)** | `vso.code` | Required | pull requests, their comment threads, repository metadata and branch policies (whether each default branch requires a build or a reviewer; also used to check the token) | read access to the repositories | yes |
| **Work Items (Read)** | `vso.work` | Required | work-item types, dates and comment counts through a WIQL query and batch read | project member | yes |
| **Build (Read)** | `vso.build` | Recommended optional | which pipelines exist and when each last ran, recent run outcomes when Analytics is not granted, pending approvals and approval-gate waits from a sample of run timelines (counts, dates and durations only) | build read permission | yes |
| **Analytics (Read)** | `vso.analytics` | Recommended optional | default-branch run outcomes kept after Build retention deletes them (failed share, time from a failure to the next success), deploy-task runs as a cadence estimate, and test totals when Test Management is not granted | View Analytics permission and Basic access; the pipeline and test data sets are preview API versions | yes |
| **Test Management (Read)** | `vso.test` | Recommended optional | pipeline-published test totals and pass share per pipeline, including pipelines whose successful runs carry failing tests (never test names) | Test Plans licence only to author plans and suites; pipeline-published results were readable without one (seen live on 2026-12-17) | yes |
| **Advanced Security (Read)** | `vso.advsec` | Optional | whether Advanced Security is enabled, and open alert counts by severity, state and type where it is (not enabled is reported as such, never as zero alerts) | GitHub Advanced Security for Azure DevOps (paid) and permission to view alerts; Microsoft flags this scope as high privilege | yes |
| **Release (Read)** | `vso.release` | Optional | deployment frequency and success rate, only where classic release pipelines are used | classic release pipelines in use | no; CodeSpyglass does not use it yet |
| **Project and Team (Read)** | `vso.project` | Optional | team count and project visibility | project member | no; CodeSpyglass does not use it yet |
| **Packaging (Read)** | `vso.packaging` | Optional | internal package feeds and their upstream sources | feed reader role | no; CodeSpyglass does not use it yet |
| **Wiki (Read)** | `vso.wiki` | Optional | whether a project or code wiki exists | read access to the wiki | no; CodeSpyglass does not use it yet |
| **Agent Pools (Read)** | `vso.agentpools` | Optional | whether builds use Microsoft-hosted or self-hosted agents | agent pool read access | no; CodeSpyglass does not use it yet |
<!-- ado-pat-scopes:end -->

Microsoft's REST and OAuth pages name the identifiers (`vso.*`) above. They do not spell out the
PAT picker's labels, so every label above, the new optional rows included, follows the OAuth
scope table's wording and may differ slightly in your portal; the identifiers are the reliable key.
Where a licence or role is noted, Microsoft's pages leave some details unverified (for example
whether pipeline-published test results need a Test Plans licence).

Not needed, do not tick: Pull Request Threads (vso.threads_full): Code (Read) already reads threads and that scope adds write access. Do not tick Audit Log (vso.auditlog): admin-only and identity-heavy, and CodeSpyglass does not use it. CodeSpyglass never needs a Read & write, Manage or Full access option.

### Saving the token or key in the `.env` file

Instead of exporting it in every shell, you can keep `ADO_TOKEN` (and `ANTHROPIC_API_KEY`,
`GITHUB_TOKEN`, `GH_TOKEN` or `ZENDESK_API_TOKEN`) in CodeSpyglass's saved credentials file. The guided flow writes it there
when you enter a token, or you can run `codespyglass credentials set ADO_TOKEN` (hidden entry, never on
the command line). The file is a plain `KEY=value` list:

| System | Saved credentials file |
|---|---|
| macOS | `~/Library/Application Support/CodeSpyglass/.env` |
| Windows | `%APPDATA%\CodeSpyglass\.env` |
| Linux | `$XDG_CONFIG_HOME/codespyglass/.env`, else `~/.config/codespyglass/.env` |

If `CODESPYGLASS_CONFIG_DIR` is set, the file is `$CODESPYGLASS_CONFIG_DIR/.env`. CodeSpyglass writes it
atomically with owner-only permissions (`0600`) on macOS and Linux; on Windows it relies on your
user profile folder's access control, as for CodeSpyglass's other private settings. It keeps any other
lines you add. The value is stored as plain text, so protect your user account and do not sync or
share that folder. `codespyglass credentials status` lists which names are set and where (never the
values); `codespyglass credentials remove ADO_TOKEN` removes the line. You can also edit or delete the
file yourself.

CodeSpyglass also reads (but never writes) a `.env` in the folder you start it from, so a `.env` next to
the launcher works. It never reads or writes a `.env` inside the project being scanned, even when
you start CodeSpyglass from that folder. Only the five names above are read; other lines are ignored.
Precedence: a variable set in your environment wins, then the saved credentials file, then the
launch-folder `.env`. Saved values stay inside CodeSpyglass and are not passed to Git, OSV-Scanner,
optional tools or the `claude` command. They never appear in reports, `results.json`, run journals
or support packages.

Never commit the token or put it on a command line. To revoke it, return to **Personal access
tokens**, select the token and choose **Revoke**. Organization policies can block PAT creation or
set a maximum lifetime; if you cannot create one, ask an organization owner or use Option 2.
### Option 2: Azure CLI, no PAT

Install the Azure CLI, then sign in:

```shell
brew update && brew install azure-cli          # macOS (Homebrew)
winget install --exact --id Microsoft.AzureCLI  # Windows (or use the MSI from Microsoft)
az login                                        # opens a browser
az login --use-device-code                      # if no browser can open
az login --tenant TENANT_ID_OR_DOMAIN           # to choose a Microsoft Entra tenant
```

On Linux use your distribution's package manager as described in Microsoft's
[install guide](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli-linux). Open a new
terminal after installing. The `azure-devops` CLI extension is not needed.

CodeSpyglass runs this command to get a short-lived Microsoft Entra token and sends it as a bearer
token. Run it yourself first to check that sign-in works (it prints a token, so do not share the
output):

```shell
az account get-access-token --resource 499b84ac-1321-427f-aa17-267ca6975798 --query accessToken -o tsv
```

This needs an Azure DevOps organization connected to the Microsoft Entra tenant you signed in
to. If `ADO_TOKEN` is set it is used and the Azure CLI is not asked.

### What to expect

Pull-request size is not available from Azure DevOps and its tile reads "N/A - ADO does not report lines changed per PR.". Time to
first review (the first vote or comment by someone other than the author) and the self-merge share
come from the threads of the newest merged pull requests (`--hosted-review-threads N`, default 50
per repository, one request each; 0 skips both), because the pull-request list does not say who
completed a pull request. Work items stand in for issues; a Resolved item that is not yet Closed
counts as open. A multi-repository scan pools all repositories for the brief. No source code is
sent. On 2026-12-17 this path was checked against one live Azure DevOps organization (ten
repositories, about 180 read-only requests); group reviewers, text review comments, more than 100
pull requests per repository and throttling were not exercised. The pipeline and policy groups
added about 40 requests and 10 seconds on the same project, and also contact
`analytics.dev.azure.com` and `advsec.dev.azure.com` when those scopes are granted.

**Large projects.** Pull requests and work items are read over their whole history up to the
scan, newest first, in creation-date slices, so a project with more than 1,000 of either is read
in full (within the budgets below). Pull requests are filtered with `searchCriteria.minTime` and
`searchCriteria.maxTime` (`searchCriteria.queryTimeRangeType=created`); a slice with more than
1,000 is halved, newer half first, down to one hour. Work items are listed by WIQL over
`[System.CreatedDate]` ranges; a range with 20,000 ids (the most one Azure DevOps query returns) is
halved down to one day. Rows are de-duplicated by id. A page that times out or gets HTTP
502/503/504 is asked again at half the size (`$top` 100, 50, ... down to 5). HTTP 429 is waited
out for its `Retry-After` time (or 1, 2 and 4 seconds) and retried up to three times, and a
`Retry-After` on a successful response is waited out before the next request; no wait is longer
than 60 seconds or runs past `--hosted-max-seconds`. Pipeline lists, the pipeline-to-repository
lookups and the `integrate` adapters work the same way. The fixed caps are gone: what remains is a
safety bound of 200,000 pull requests or work items per list, 200 pages per pipeline list and 1,000
repository lookups per project. The slicing and backoff have been tested with fake services only;
throttling and projects above 1,000 records have not yet been checked live.

Azure DevOps has its own request budget, `--hosted-max-requests N` (default 2,000, at most 50,000),
shared by the pull-request, review-thread and work-item reads and the pipeline and policy groups,
and stops once `--hosted-max-seconds` (default 900) has passed since the hosted stage began. Each
HTTP call, a retry included, counts. When either runs out, pull requests and work items already
read are kept and the repository's reason says how much was read and what stopped it ("Read 1,000
pull requests over 120 days (2026-08-22 to 2026-12-19); the provider did not report a total;
stopped by the request budget (2,000 requests, --hosted-max-requests)."), a repository not reached
says "No pull requests or work items were read; stopped by ...", the group in progress keeps what it read and is
`partial`, and groups and projects not started are `skipped`, each with the reason. Every hosted
list, GitHub's included, also carries a `coverage` record in `results.json` (window, matched, read,
span read, stop and state), and the brief lists each one that was partial, not read or unavailable
(see [window coverage](docs/INTEGRATIONS.md#window-coverage)).
`azure_devops.request_budget` records `max_requests`, `used`, `stopped_by` (`budget`, `time`,
`rate_limited` or null) and `max_seconds`, in the same shape as GitHub's (the GitHub-only
`max_runs`, `rate_limit_reserve` and `lowest_rate_limit_remaining` are null). Progress goes to
standard error at most every 30 seconds.

[Executive brief, insights and AI review](docs/EXECUTIVE_BRIEF.md#azure-devops-setup-guide) has
the endpoints, accepted remote URLs, troubleshooting and the older `codespyglass integrate` commands.

## Running With LLM Enhancements

`--llm claude-cli` or `--llm anthropic-api` adds model-written interpretation to the report: a purpose for each module,
explanations of the riskiest functions, triage of security candidates, a work-type mix of recent
commits, and a written summary with a 30/90-day plan. It supplements the measured values and never
replaces them. It is off by default.

Two providers are available. `claude-cli` uses the Claude Code CLI you are signed in to;
`anthropic-api` calls the Anthropic Messages API (`api.anthropic.com`) with an API key, so it works
without Claude Code. Everything below applies to both unless stated.

**Prerequisites for `claude-cli`.** Install the Claude Code CLI and sign in once; see the
[Claude Code setup guide](https://code.claude.com/docs/en/setup) for every install option. For example:

```shell
brew install --cask claude-code                 # macOS (Homebrew)
winget install Anthropic.ClaudeCode             # Windows (WinGet)
claude --version                                # check the install
claude                                          # first run: follow the browser sign-in
```

Anthropic's setup guide also lists a native installer script for macOS, Linux, WSL and Windows PowerShell; download and read it from that page before running it.
The account needs a plan that includes Claude Code. CodeSpyglass runs `claude` with all tools
disabled, no user or project settings and no saved session, from an empty temporary directory.

**Prerequisites for `anthropic-api`.** You need an Anthropic API key in the `ANTHROPIC_API_KEY`
environment variable or in CodeSpyglass's saved credentials file (see
[Saving the token or key in the `.env` file](#saving-the-token-or-key-in-the-env-file)); it is never
read from the scanned project. CodeSpyglass never logs or reports it, and stores it only in that file
when you ask it to.
To create a key, sign in to the [Claude Console](https://platform.claude.com/), open
[API keys](https://platform.claude.com/keys/api-keys), choose **Create key**, name it and copy it
when it is shown (the Console shows the full key only once). See Anthropic's
[Get your Claude API key](https://platform.claude.com/docs/en/get-api-key). Set it for the current
shell session only:

```shell
export ANTHROPIC_API_KEY="sk-ant-..."     # macOS, Linux, WSL (bash, zsh)
```

```powershell
$env:ANTHROPIC_API_KEY = "sk-ant-..."     # Windows PowerShell
```

Or save it for later runs without exporting it: `codespyglass credentials set ANTHROPIC_API_KEY`.

**In the guided flow** select the **ai-review** section, then choose `claude-cli` or
`anthropic-api` and whether short source excerpts may be sent (default no); the choices are
remembered for the project. For `anthropic-api` without a usable key, the steps above are shown and
the key is asked for with hidden input; press Enter to skip the AI review. An entered key is checked
by listing one model (no model request is made) and saved to the `.env` file. A key rejected by that
check or during the scan is reported as invalid or expired and you are offered to enter a new one.
For `claude-cli`, the flow checks that `claude` is installed and points to the setup guide if not.

API usage is billed by Anthropic to the account that owns the key (spend limits are set in the
Console); it is separate from any Claude Code login. A scan makes a handful of requests; the
default model is `claude-sonnet-5-5`. Without a key, `--llm anthropic-api` stops before the scan
starts and names the variable and the saved credentials file; the advanced CLI never prompts. A rejected or expired key is reported as such in the AI review's failure list, and the rest
of the report is still produced. The provider uses only the Python standard library for HTTPS and
the operating system's trusted certificates. It sends one request per task with no tools and no
streaming, and retries a rate-limit or server error once after a short wait.

**Level 1: names and measurements, no source text.**

```shell
codespyglass scan PATH --output OUT --llm claude-cli
codespyglass scan PATH --output OUT --llm claude-cli --llm-model opus   # optional model name or alias
codespyglass scan PATH --output OUT --llm anthropic-api                  # needs ANTHROPIC_API_KEY
codespyglass scan PATH --output OUT --llm anthropic-api --llm-model claude-haiku-5-5   # full model id
```

This sends relative file paths, module names, sizes, dependency edges, measured values and up to
1,000 commit subjects from the last 90 days (or the newest 200 if that period has fewer than 10).
Commit subjects are not source code but can contain names or ticket text. Security triage is
skipped in this mode.

**Level 2: add bounded source excerpts.**

```shell
codespyglass scan PATH --output OUT --llm claude-cli --llm-excerpts
codespyglass scan PATH --output OUT --llm anthropic-api --llm-excerpts
```

This also sends short excerpts: the first lines of up to two files per module, the first 110 lines of
each of the 6 most complex functions, and the lines around up to 15 security candidates. Values that look like
credentials and long opaque strings are masked first, but masking is pattern-based and cannot
guarantee that nothing sensitive is sent. Security triage runs only in this mode.

`--llm-model` overrides the model. With `claude-cli` it accepts any name or alias the `claude` CLI
accepts (default `sonnet`). With `anthropic-api` it needs a full model id such as
`claude-sonnet-5-5` (default) or `claude-haiku-5-5`, not an alias; check Anthropic's
[models overview](https://platform.claude.com/docs/en/about-claude/models/overview) for current ids.
`--llm-excerpts` without `--llm` is rejected.

**Where it is recorded.** The AI review section of `report.html` states the provider, model, mode
and a data-transfer sentence with the characters and requests sent. `results.json` holds the same
in the `llm` block: `excerpts_sent`, `files_excerpted`, `calls`, `cache_hits` and a `task_status`
for each task.

**Labels in the report.** Model text carries an **AI-written** tag. Without excerpts, module
purposes are marked as inferred from names and structure, with lower confidence, and a note says
**Security triage skipped** so that a skipped step is not read as "no issues found".

**Requests, time and cost.** A scan makes at most 8 requests: up to 4 for modules (6 modules per
request, the largest 24 non-test modules), and one each for hotspots (6 functions), security
triage (up to 15 candidates), work mix and the summary. An unparseable reply is retried once, so
the worst case is 16. Each request is capped at 60,000 characters and 240 seconds. CodeSpyglass does
not know your plan's pricing or usage limits, so no cost figure is given; the report states the
number of characters actually sent.

**Caching.** Replies are cached by prompt hash in `~/.cache/codespyglass/llm` (or
`$XDG_CACHE_HOME/codespyglass/llm`). An unchanged scan makes no new request. To clear the cache, delete
that folder.

**Failure.** If `claude` is missing, signed out, times out or returns unusable output, the affected
task is recorded as failed, the AI review is marked partial or unavailable, and the scan still
completes. In a nested scan the model runs once, on the overall report.

**When not to use it.** Do not use `--llm-excerpts` on code you may not share with the model
provider, and check that sending file paths and commit subjects is allowed before using
`--llm` alone. See [executive brief, insights and AI review](docs/EXECUTIVE_BRIEF.md#where-an-llm-adds-to-the-deterministic-result)
for the full table of what the model adds, step by step.

## Zendesk Support tickets

`codespyglass integrate zendesk` reads support-ticket flow from one Zendesk Support account:
tickets created in the window, status groups, created, solved and reopened rates, first-reply and
resolution times (median and 90th percentile) and the age of tickets still unsolved. It keeps
counts, dates, durations and status groups only, never ticket subjects, descriptions, comments,
tags, custom fields, ticket ids, or requester, agent or organisation names and emails. It is opt-in
and separate from `codespyglass scan`; it sends read-only HTTPS GET requests to
`<subdomain>.zendesk.com` only, carrying the account email and API token, the date window and fixed
query parameters.

1. **Pick the user.** The token acts as the Zendesk user whose email you give, with that user's
   permissions. Use an agent who can view the tickets to measure; a custom role that cannot edit
   tickets (Enterprise) or a light agent keeps it read-only in practice. CodeSpyglass only reads.
   Windows of more than 1,000 tickets are read fastest through the incremental export, which
   Zendesk allows only for admins; with an agent's token CodeSpyglass reads them through Search
   instead (more requests, and Search omits archived tickets closed more than 120 days ago).
2. **Create the token.** An admin opens Admin Center > Apps and integrations > APIs > API tokens,
   turns on token access if it is off, chooses **Add API token**, names it (for example
   "CodeSpyglass read") and copies it; Zendesk shows it once. See Zendesk's
   [API token guide](https://support.zendesk.com/hc/en-us/articles/4408889192858). Zendesk has
   announced that API tokens are being retired in favour of OAuth (unused tokens are deleted after
   30 days from July 2026); CodeSpyglass supports API tokens today.
3. **Save it** with hidden entry, never on a command line:

   ```shell
   codespyglass credentials set ZENDESK_API_TOKEN
   ```

4. **Run it** with the subdomain only (`acme` for `acme.zendesk.com`) and the user's email
   (`--email`, or `ZENDESK_EMAIL` in the environment):

   ```shell
   codespyglass integrate zendesk acme --email analyst@example.com \
     --since 2026-10-01 --until 2026-12-31 --output hosted/zendesk.json
   ```

   `--hosted-max-requests N` and `--hosted-max-seconds N` bound the read; once spent, the result
   is partial, keeps what was read and its coverage record says how much of the window it covers.
   Rate limits (HTTP 429 with `Retry-After`) are waited out for at most 60 seconds a wait.

Revoke the token in the same Admin Center page when you are done. Details, endpoints and limits:
[Zendesk Support adapter](docs/INTEGRATIONS.md#zendesk-support-adapter).

## Assess a public website

For direct website-only CLI runs (outside the guided combined flow), no source
code or website login is needed. Install Node.js 22.19 or newer, then prepare
the optional tools once (run it again after upgrading CodeSpyglass, because the tools cache changes with the runner):

```bash
bash codespyglass.sh web tools prepare
bash codespyglass.sh web --interactive --open
bash codespyglass.sh web https://example.com --device desktop --output website-report
```

On Windows use `CodeSpyglass.cmd web` with the same arguments. Installed Python packages also provide `codespyglass-web` directly. Local Lighthouse and axe-core run by default. Each selected check has its own findings, coverage, versions and limits in a portable HTML/JSON report, plus a Markdown copy (`report.md`). See [Website assessment](docs/WEBSITE_ASSESSMENT.md) for unattended runs, API keys, installation prerequisites and license details.

| Option | What it does |
|---|---|
| `--lighthouse`, `--axe` | Run only the named local check (both run by default). |
| `--pagespeed`, `--all` | Also run Google PageSpeed Insights, which **sends the public URL to Google**. `--all` is the local checks plus PageSpeed. |
| `--device mobile\|desktop` | Device profile for the lab run; the "good" thresholds shown with each metric follow the device. |
| `--finding-detail` | Opt in to page-specific evidence for each local finding (see below). Off by default. |
| `--browser PATH` | Use an alternate Chromium executable; its actual version and comparison limits are recorded. |
| `--interactive`, `--open` | Prompt for the URL, optional hosted check and contact; open the report when done. |
| `--contact-name`, `--contact-email`, `--contact-phone`, `--use-saved-contact` | The run contact shown in the report header, as for repository scans. |

**Why each fix was flagged.** Every fix in the report, in the opening "Fix in this order" list and in the full findings, carries a **Why this was flagged for this site** block. For Lighthouse and PageSpeed it shows the measured value and any potential savings, and for the five lab metrics (first contentful paint, largest contentful paint, Speed Index, total blocking time, cumulative layout shift) the device's "good" threshold. For axe it lists the failing checks for each of the first affected elements with a short explanation of each check. This default detail uses only numbers and fixed wording: no page text, URLs or attribute values are stored.

**Opt-in finding detail.** `--finding-detail` (or answering yes in the interactive flow) adds bounded, cleaned page evidence: element selectors, short HTML excerpts, resource URLs with query strings and credentials removed, axe failure summaries and the top Lighthouse detail items. It is pattern-cleaned, not guaranteed free of sensitive text, so review a detailed report before emailing or uploading it. The report and `results.json` state whether detail was included, so its absence is never read as "nothing found". The guided `codespyglass start` flow does not offer it yet, and PageSpeed results never include page evidence. See [Privacy](docs/PRIVACY.md#website-reports-and-opt-in-finding-detail).

## Advanced installation and language coverage

Manual installation requires Python 3.11 or newer:

```shell
python -m pip install .
codespyglass start
```

For development, install `python -m pip install -e ".[dev]"`.

Parser-backed callable packs cover Python, JavaScript, Java, C#, TypeScript, PHP, Go, Ruby, C++, C, Kotlin, Bash/POSIX shell, PowerShell, Rust and Scala. The SQL family adds thirteen explicitly selected static dialects, and seven infrastructure packs cover Terraform/HCL, Kubernetes, Helm, Dockerfile, CloudFormation, Bicep and CI. Metrics declare supported, unsupported and not-applicable capabilities; unavailable evidence is never a clean zero. See the [coverage roadmap](docs/ENTERPRISE_PACK_ROADMAP.md), [capability profiles](docs/CAPABILITY_PROFILES.md) and [contributor checklist](CONTRIBUTING.md).

```shell
codespyglass packs list
codespyglass packs validate
codespyglass packs validate sql --format json
codespyglass scan PATH --minimal --sql-dialect postgres --sql-dialect-for 'legacy/**=tsql'
```

`languages list|validate` remains supported. SQL is never assigned a dialect from `.sql` alone. HANA/Sybase and full procedural-body analysis remain explicit gaps; Helm/templates and project commands never execute. Conventional CI configuration in hidden folders (`.github/workflows`, `.gitlab-ci.yml`, `.circleci` and similar) is analysed by default; other hidden files require `--include-hidden`. The [review backlog](docs/PROJECT_REVIEW_2026-11-29.md) retains licensing, platform/release and resource-isolation decisions.

## Command-line usage

```shell
codespyglass --version
codespyglass start
codespyglass scan PATH --output OUTPUT_DIR
# Exceptional minimized profile omits online lookups and developer tracking
codespyglass scan PATH --minimal --output OUTPUT_DIR
# Unattended nested scan: choose system layout and activity presentation
codespyglass scan PATH --report-layout overall --activity-view aggregate --save-project-preferences --output OUTPUT_DIR
# List folders that look like upstream copies, with the evidence (local only; changes nothing)
codespyglass suggest-vendored PATH
# Folders that are vendored copies of upstream projects: not the team's code, still checked for advisories
codespyglass scan PATH --vendored upstream-sdk --vendored 'libs/**/flags-service' --output OUTPUT_DIR
# AI agents deliver the changes under a shared account: grade written knowledge, not commit concentration
codespyglass scan PATH --ai-delivery yes --save-project-preferences --output OUTPUT_DIR
# See which folders feed the code metrics, then decide test, build and vendored folders
codespyglass scan PATH --list-folders
codespyglass scan PATH --include-tests --exclude-build --exclude-vendored --exclude-folder docs/specs --output OUTPUT_DIR
codespyglass integrate github OWNER/REPOSITORY --output hosted/github.json [--hosted-max-requests N] [--hosted-max-seconds N]
```

**Folder selection.** Code metrics use only checked folders. Test folders, build/cache/installed-dependency folders (the issue #119 list: `node_modules`, `.venv`, `dist`, `build`, `target`, `.idea`, `.github` and more) and vendored folders start unchecked, each with a stated reason; their dependency manifests, CI workflows and infrastructure files are still read by those checks, the secret review reads every folder, and Git history is not path-scoped. The guided flow shows the folder tree with checkboxes; unattended scans use `--list-folders`, `--include-tests`/`--include-build`/`--include-vendored` (and `--exclude-*`) and repeatable `--include-folder`/`--exclude-folder` (folder flags beat category flags, which beat remembered choices, which beat defaults). An AI agent running a scan for you must show you the folder listing and confirm whether test, build and vendored files are included before scanning ([agent guide](AGENT_GUIDE.md)). Details: [CLI reference](docs/CLI.md#folder-selection).

**Online lookups and profiles.** Without `--osv-scanner`, a scan uses `osv-scanner` from `PATH`, otherwise the binary from `codespyglass tools prepare osv`. Advanced `codespyglass scan` defaults enable online OSV vulnerability lookup, package-license metadata lookup, and pseudonymous developer activity. It prompts for an encryption seed; names and emails are written only to the separately encrypted identity map. Use `--minimal` to omit all three, or individual `--vulnerability-scan disabled`, `--no-license-scan` and `--no-developer-tracking` flags to tailor a scan. `--lookup-timeout SECONDS` (default 600) sets the time limit for the OSV-Scanner run and each deps.dev license request. Reports label the profile (`full`, `custom` or `minimal`) and expose analyzer status so omitted or unavailable evidence is not mistaken for a clean result. Online lookups send dependency metadata to OSV.dev and deps.dev; see [privacy guidance](docs/PRIVACY.md) and [OSV-Scanner integration](docs/OSV_SCANNER.md).

`--exclude GLOB` removes matching paths from every file-based analyzer, including the dependency inventory and advisory results, the secret and cryptography review and the Git-history secret scan (lines added under an excluded path are not read or reported). Excludes are the only way to leave code out of those reviews: otherwise vendored and generated code is scanned, and every secret, cryptography and advisory finding is labelled with its file, starting line and origin (team, vendored, generated or unknown). When a folder is a vendored copy of an upstream project (for example `upstream-sdk/`, `flags-service/` or `upstream-proxy/` checked into the repository), use `--vendored GLOB` instead (repeatable, same glob syntax as `--exclude`; a folder pattern covers its subtree). Matching files are classified as third-party, so they leave code-quality, parse-coverage, source security, data-layer and standards findings (and their examples and totals), code-quality and risky-pattern priorities, developer activity, Git insights (hotspots, knowledge concentration, work mix) and project language metrics, as conventional `third_party/` folders do. Their dependency manifests and lockfiles stay in the dependency inventory and advisory lookup, as do lockfiles in conventional third-party and generated folders; every dependency and vulnerability record carries `origin` (`first_party` or `vendored`) and `code_origin`, and vendored advisories count in the totals and grades and are listed after the team's, labelled "in vendored code", in the HTML, Markdown and JSON reports. Lockfiles in test-fixture or archived folders (`tests/fixtures/`, `testdata/`, `archived/` and similar folder names, a path heuristic) carry `origin: "fixture"` or `"archived"`: their advisories are listed last and labelled, but do not count toward the Dependencies grade (see [dependencies](docs/DEPENDENCIES.md)). Secrets and weak cryptography in vendored code are reported and labelled too (see [secrets and cryptography](docs/SECURITY_ANALYSIS.md#secrets-and-cryptography-review)). Files under a `testdata/`, `test_data/` or `test-data/` folder are test fixture data and leave the same team-code judgements. Raw per-file measurements for vendored, generated and fixture files remain in `results.json`; where a finding left such items out, one informational line such as "2 more function(s) in generated, vendored or test-fixture code (not graded)" says how many, without changing severity or grades. A nested project at or inside a vendored folder is vendored in full in its own report.

**Optional tools.** Guided setup offers reviewed optional checks matched to the folder: Gitleaks and scc for general code, Ruff and Bandit for Python, Hadolint for Dockerfiles and managed OSV dependency checks. Tools are explicitly prepared with pinned hashes. Static extras run on bounded owned copies, while OSV uses the existing advisory adapter; project packages, builds, tests and plugins are not executed. Upstream findings remain attributed separately from CodeSpyglass ratings. See [native tool profiles](docs/NATIVE_TOOLS.md).

**SonarQube (opt-in).** `codespyglass tools prepare sonarqube` downloads the pinned SonarQube Community Build and SonarScanner (about 0.9 GB, checked against SonarSource's published SHA-256). `--extra-tool sonarqube` then runs a throw-away SonarQube server on 127.0.0.1 with telemetry and update checks off, analyses a copy of the selected files without building the project, reads the results, stops the server and deletes its data. Reports gain a separate SonarQube section (quality gate, A to E ratings, reliability, security, maintainability, duplication, size and complexity, top issues by rule and location, never source text) whose grades are never merged with CodeSpyglass's. It needs Java 21 (bundled for most platforms), about 4 GB of free memory and several minutes per scan. Community Build has no branch or taint analysis and skips C#/VB.NET (they need a build) and languages it does not include; the section says so. See [SonarQube details](docs/NATIVE_TOOLS.md#sonarqube-community-build-opt-in).

**Run contact.** Interactive runs ask for a run contact before analysis: name and email are required; phone is optional. The assessment and evidence pages share the same project/date/contact header, including a mailto link and relative links to each other. Unattended scans can supply `--contact-name`, `--contact-email` and optional `--contact-phone`, or select the saved contact with `--use-saved-contact`. Contact configuration stays outside the scanned project and is excluded from benchmark previews.

**Output.** An overall scan writes `report.html`, the separate complete browser `evidence.html`, the summary `report.md`, `findings.md` (every finding with its complete evidence list), `files.csv` and normalized `results.json`. Keep the bundle together when sharing. Critical advisory matches also produce a linked `remediation.html` action plan, grouped by app/project with explicit review status; see [review and sharing standards](docs/REMEDIATION.md). Nested scans offer `overall`, `subprojects` or `both` layouts and separate or aggregate repository activity. Interactive choices are remembered outside the target checkout; unattended scans use explicit flags or saved preferences, and otherwise fall back to an overall report with aggregate activity. Separate layouts add a collection index and independent child report bundles. See [nested projects and saved preferences](docs/NESTED_PROJECTS.md). Review the [artifact-by-artifact privacy and sharing guidance](docs/PRIVACY.md) before emailing or uploading reports.

## Reading the report

The HTML report follows **1. Composition → 2. Analysis → 3. What is missing**. Language composition and LOC percentages appear first, including per-project breakdowns. LOC means nonblank physical lines; NUL-containing binary files have zero LOC and are marked in inventory. Language is inferred from file extension.

Metric priorities then use **1 red Must fix; 2 orange Strongly recommend fixing; 3 yellow Fix opportunistically; 4 light green Improve for best practice; 5 dark green Best practice**. Open a metric for evidence, a next action and its conditional improvement target. Supported source metrics are graded independently by language and project; global dependency, testing and documentation evidence is not assigned to languages by guesswork. Child Git histories are reviewed even when the parent folder has no repository. Aggregate activity keeps per-repository drilldowns and never sums author identities. Unknown, context and N/A evidence stays ungraded, and no combined score is produced. Source-quality priorities focus on project-origin files, while raw metrics retain generated and vendor evidence and dependency exposure remains included. See the [metric priority rubric](docs/PRIORITY_RUBRIC.md) and [scoring policy](docs/REPORT_SCORING.md).

**Composition.** Composition separates source code, configuration/data, dependency metadata, documentation, generated/build output, third-party files, assets/binary and genuinely unknown formats. All-file and classified source-code LOC remain separate, with per-project breakdowns and category links to the complete file inventory, largest first. Recognized formats do not imply analyzer coverage. Format tables show languages with CodeSpyglass rules and formats representing at least 1% of system LOC; an expandable Other row holds the rest, and complete detail stays in the JSON.

**Dependencies and advisories.** Dependency and license inventory covers supported lockfiles, including v5/v6/v9 `pnpm-lock.yaml`; merged package coordinates retain all source manifests. See [dependency coverage and limits](docs/DEPENDENCIES.md). `evidence.html` opens with **Known dependency advisories by severity**: every advisory match, with no cap, in collapsed Critical, High, Medium, Low and Unrated sections. Each row gives the package and version, ecosystem, advisory and CVE links, fixed versions (or "no fixed version recorded"), every lockfile or manifest it was found in, a one-line summary and the advisory's modified date. It also says which project files import the package ("Used by"), whether the dependency is direct or transitive (naming the direct dependency that brings it in, and whether it is development-only), and the section opens with the direct dependencies responsible. The action plan names the direct dependency to upgrade and the files to retest. An import shows use, not that vulnerable code is called; see [which files use each vulnerable package](docs/DEPENDENCIES.md#which-files-use-each-vulnerable-package-used-by). A skipped, failed, partial or not-run lookup is stated explicitly and is never shown as "No advisories matched". The report counts distinct package-version/advisory pairs, while the listing has one row per match record, so a match found in several lockfiles has a row for each.

**Secrets and cryptography.** With the security section selected, a local scanner checks file contents and the lines added in the most recent 500 commits (`--secret-history-commits N`; `0` skips history) for credentials, and reviews cryptographic choices. Secrets are split into confirmed formats (private keys, cloud and service tokens, URL and connection-string passwords) and heuristics, with test, example and placeholder values marked; the matched value is never stored, only its location and a per-scan fingerprint. Cryptography findings separate weak or deprecated use (MD5, SHA-1, DES, RC4, ECB, short RSA/DH keys, old TLS, disabled verification, hard-coded keys) from quantum-vulnerable public-key use that needs a migration plan. The report states each rule catalogue's version and the Git history state. See [secrets and cryptography review](docs/SECURITY_ANALYSIS.md#secrets-and-cryptography-review).

**Evidence browser.** The linked `evidence.html` embeds complete JSON behind searchable, filterable views and record details; readers can also load a local result file without uploading it. Displayed line counts use rounded thousands (k); raw data and scoring thresholds stay exact. Review HTML as carefully as full JSON before sharing.

**Code map.** Composition also includes an [offline D3 code map](docs/COMPOSITION_GRAPH.md). Source files and modules use continuous LOC-proportional diameters, and a deterministic force-directed overview groups modules by application with zoom. A toggle switches to a Mekko chart of application and file LOC shares. Darker, thicker links show more resolved static call sites. Filter or select a module for its inferred role, LOC and incoming/outgoing calls. A collapsible project file tree uses matching colors and opens the same module details; the complete file table is also available. Unresolved calls and coverage limits are shown explicitly. The graph is descriptive, not runtime traffic or a risk score.

## More capabilities

**Developer activity.** The [developer dashboard](docs/DEVELOPER_ACTIVITY.md) adds contributor rosters, product and developer filters, monthly commits, commits per repository, changed-area summaries and a sortable language/year additions and removals table across nested repositories. Use `--developer-pseudonyms` for seed-free report-local labels and `--developer-decoder PRIVATE.csv` for an explicit separate identity decoder. Seeded mode uses a seed-scoped encrypted identity map; see [developer identity workflow](docs/DEVELOPER_IDENTITIES.md). GitHub handles require a verified commit association or an exact private Git identity mapping; no handles are guessed.

**Declared AI authorship.** A [Declared AI authorship](docs/AI_ATTRIBUTION.md) section reports, as a lower/upper range with its denominator, the share of commits, surviving source lines and lines added that declare AI assistance (co-author trailers, "Generated with" footers, AI-agent accounts), and of pull requests with `--hosted`. It measures declared authorship, not true AI involvement; no commit messages or identities are stored, and it feeds no grade.

**Hosted integrations.** GitHub, GitLab, Bitbucket Cloud, Azure DevOps Git and TFVC, Azure Boards, Jira Cloud, YouTrack and [Zendesk Support](#zendesk-support-tickets) (aggregate ticket flow only) are separately invoked, explicitly scoped, and write their own JSON artifacts; reviewer and author pseudonymization is available with `--encrypt-developer-identities`. See the [hosted integration capability matrix](docs/INTEGRATIONS.md).

**Delivery work mix.** The separate `codespyglass delivery` commands keep **Innovation**, **KTLO**, **Maintenance** and **Unknown** labels for a reviewed quarterly work-purpose mix in a private append-only overlay, without changing Git history. Unknown stays in the denominator and weak commit-message signals are not auto-classified. See [quarterly delivery-work classification](docs/DELIVERY_WORK_CLASSIFICATION.md) for commands, the static stacked chart, privacy handling and current scope. To validate a normalized tracker evidence contribution before submitting it, run `codespyglass delivery validate /path/to/evidence.json`; the validator is local only. The schema and [minimal valid example](examples/delivery-tracker/minimal-snapshot.json) are available for contributors.

**Benchmarks.** The [public benchmark proposal](docs/PUBLIC_BENCHMARKS_PROPOSAL.md) describes opt-in aggregate comparisons of size, languages, quality, coverage and scan duration. CodeSpyglass does not publish benchmark contributions. Use `codespyglass benchmarks preview REPORT_DIR/results.json --output PRIVATE_DIR/benchmark-preview.json` to review the exact proposed fields in JSON and a readable HTML page, entirely locally. Public library, version and CVE records require a separate explicit selection and reviewed catalog; no upload occurs. See [benchmark preview instructions](docs/BENCHMARK_PREVIEW.md).

**Agent bundles.** The `agent-bundle` command creates a selective, redacted, size-bounded JSON bundle (brief, priorities, findings with their worst examples, vulnerabilities, dependency and licence summary, scope and analyzer status) without sending it anywhere; `agent-commentary` validates references and stores an attributed assistant response separately. See [agent bundle documentation](docs/AGENT_BUNDLE.md) and [commentary artifact and privacy](docs/AGENT_COMMENTARY.md).

## Documentation

| Topic | Where |
|---|---|
| First use, troubleshooting | [Getting started](docs/GETTING_STARTED.md) |
| Every command and flag | [CLI reference](docs/CLI.md) |
| What is sent where, sharing reports | [Privacy](docs/PRIVACY.md) |
| Executive brief, insights, hosted flow, AI review | [Executive brief](docs/EXECUTIVE_BRIEF.md) |
| Result file format | [Output schema](docs/OUTPUT_SCHEMA.md) |
| Grading and scoring | [Grading criteria](docs/GRADING_CRITERIA.md), [priority rubric](docs/PRIORITY_RUBRIC.md), [scoring](docs/REPORT_SCORING.md) |
| Language and infrastructure coverage | [Enterprise pack roadmap](docs/ENTERPRISE_PACK_ROADMAP.md), [capability profiles](docs/CAPABILITY_PROFILES.md) |
| Running an assessment with an AI agent | [AGENT_GUIDE.md](AGENT_GUIDE.md) |
| Development and testing | [Development](docs/DEVELOPMENT.md), [testing](docs/TESTING.md) |

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the language-pack path, [AGENTS.md](AGENTS.md) and [CLAUDE.md](CLAUDE.md) describe the repository conventions and progress tracking, and the [phase ledger](docs/plans/PHASES_SUMMARY.md) lists open work. Report bugs and ideas as [GitHub issues](https://github.com/keithmackay/codespyglass/issues). Please do not post scanned source text, credentials or raw developer identities in an issue.

## License

CodeSpyglass is released under the [MIT License](LICENSE). Bundled third-party website-analysis tools keep their own licenses, which ship with them under `src/codespyglass/data/web_tools/licenses/`.
