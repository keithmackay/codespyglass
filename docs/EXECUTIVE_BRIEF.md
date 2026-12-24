# Executive brief, working-practice insights and optional AI review

Status: merged to main on 2026-12-17; the owner's review and acceptance of the scores and
thresholds is pending. Recorded as the interstitial Drop-in phase P37 in
[`docs/plans/PHASES_SUMMARY.md`](plans/PHASES_SUMMARY.md) and
[`docs/plans/IMPLEMENTATION_PLAN.md`](plans/IMPLEMENTATION_PLAN.md); requirements are in
[`docs/specs/EXECUTIVE_BRIEF_SPEC.md`](specs/EXECUTIVE_BRIEF_SPEC.md). Thresholds are open for review.

## What a reader sees first

`report.html` now opens with a one-screen brief. Everything the report showed before is still
there, collapsed under **Show the full assessment**.

`report.md` starts with the same brief, right after its header, built from the same data: the
overall grade and verdict, the unmeasured-areas caveat, the scorecard as a table, What is good,
Biggest risks, Fix in this order (why, how, at most five start-here examples and a link to the
evidence, which is the metric's own section of `report.md` when it has one and `report.html`
otherwise), each area's **Best practices** steps with Now and Best practices lines, and what the scan did not
measure, including the hosted evidence not collected and why. The interactive parts (team tiles,
module map, hotspots) stay in `report.html`. When no brief could be built, `report.md` says so.

1. **Overall grade and one-line verdict**, A (healthy) to F (critical). The scale is A, B, C, D, F; there is no E. Results written before 2026-12-18 used E for the lowest grade, and a report re-rendered from such a `results.json` shows it as F.
2. **Scorecard** for eight areas: security, testing, code health, architecture, delivery process,
   team and knowledge, dependencies, documentation. An area with no evidence shows `?` and is left
   out of the overall grade; it is never assumed healthy. **Code health** and **Dependencies** show
   their measured content without a letter grade (in `report.md` the grade column shows a dash)
   and are listed last; their findings still count toward the overall grade, and the tile says so.
   Each tile below A carries the small text **Click for details**; opening it (the tile is a
   keyboard-focusable disclosure, announced as expanded or collapsed) shows **Best practices**
   (see [Path to A](#path-to-a)). A tile tagged **partial** rests on an analysis that did not cover
   everything; the tag links to its row in the next table.
   **What was examined** follows: one row per analysis with examined / total, what was skipped and
   why, and the option that would widen it. A total that is not known (a shallow clone) or that a
   host only estimated below what was read is never shown as a total. A shallow or partial clone is
   named above the grade, and on standard error when the scan starts, with the sections it limits.
3. **What is good** and **Biggest risks**.
4. **Fix in this order**: a numbered list ordered by severity, then area. Each item opens to show
   why it matters, how to fix it, where to start and a link to the evidence. Findings that ask for
   the same fix become one item: a missing review requirement, missing required checks on the
   default branch and merged pull requests without passing checks are one "Require passing checks
   and an approving review before merge" item that lists each finding's numbers, takes the worst
   level and asks only for the parts that are missing. Grades, risks' underlying signals and
   **Best practices** steps keep each finding separate; **Biggest risks** shows the combined line once.
   When lockfile edges allow it, the known-vulnerable-dependencies item (and its risk line) adds
   "N advisory matches trace to M direct dependencies; K are imported by production code", its
   **Start here** examples become the direct dependencies responsible for the most critical and
   high matches (with counts and importing-file numbers), and it links to the responsible-dependency
   table in `evidence.html`. This does not change the grade; see
   [DEPENDENCIES.md](DEPENDENCIES.md#which-files-use-each-vulnerable-package-used-by).
5. **How the team works**: tiles inferred from Git history and, when selected, pull requests and
   issues. Then **Work mix**, an estimate of what kind of work the history holds (see
   [Work mix](#work-mix-estimated-from-git-history)): one headline line, the rest collapsed.
6. **How the modules connect**: a module dependency map.
7. **Where change and risk meet**: complex files that change often, single-author modules, and
   files that change together without an import link.

The security tile includes the local secret and cryptography review: `security.exposed_secrets`
(a live-looking private key or cloud credential is Must fix, the worst level, and the tile takes
its worst signal, raised at most one step by the roll-up credit below)
and `security.cryptography` (quantum-vulnerable public-key use alone stays at "Improve for best
practice"). Their fix items read "Rotate exposed credentials and purge them from Git history" (or, without a
confirmed high or critical pattern, "Check the possible secrets and move any real one to a secret store", at a lower priority and
without advice to rewrite history) and
"Replace weak cryptography and plan the post-quantum migration". The brief, like the rest of the
report, shows file and line locations only, never a credential value. What is read and stored is
listed in [PRIVACY.md](PRIVACY.md#secrets-and-cryptography-review); the rules and states are in
[SECURITY_ANALYSIS.md](SECURITY_ANALYSIS.md#secrets-and-cryptography-review).

The report ends, after the full assessment, with **Thresholds used in this report**.

The website report (`codespyglass-web`) opens the same way: upstream scores as tiles, what is good,
biggest risks, and findings in fix order. It still shows no combined score.

Every statement is labelled by basis. Unlabelled statements are measured counts. **Inferred**
marks a heuristic. **AI-written** marks model output.

When the AI review ran, its box includes **Recent work, classified**: a donut
chart and key of the model's own sort of recent commit subjects into feature, fix, refactor, test, docs,
chore and other, followed by **Recent themes**. It is the model's reading of subjects, so it can differ
from the keyword-based **Fixes versus new work** tile. If the model's counts do not add up to the number
sent, the section says so and the chart uses the classified total.

It covers the last 90 days, and the heading says how many commits that is, for example "last 90 days:
1,000 of 9,400 commits sampled". Up to 1,000 subjects are sent, in requests of at most 250. A longer list
is sampled evenly across the period, so a busy day supplies only its proportional share. A note gives the
dates covered, and says so when the Git history that was read (a shallow clone, the 20,000-commit limit, a
stopped read, `--since` or `--until`) does not cover the full 90 days,
or when the history itself starts inside them. With fewer than 10 commits in the period,
the newest commits (up to 200) are used and the heading reads "most recent N commits". When some requests
fail, the task is `partial` and the counts cover the subjects that were classified.

When this AI chart exists, the
rule-based commit-type chart in **Work mix** is not shown, so the report never shows two type
charts; the rule-based purpose chart stays.

## Commands

```shell
# Local only: brief, Git working-practice insights and module map
codespyglass scan PATH --output OUT

# Add pull-request and issue flow from GitHub (opt-in, network)
codespyglass scan PATH --output OUT --hosted github

# Add pull-request and work-item flow from Azure DevOps Services (opt-in, network)
ADO_TOKEN=... codespyglass scan PATH --output OUT --hosted azure-devops

# Both providers: repeat the flag or use a comma list. Only selected providers are contacted.
codespyglass scan PATH --output OUT --hosted github,azure-devops

# Azure DevOps: read the threads of at most N newest merged pull requests per repository for
# time to first review and the self-merge share (one request each; default 50; 0 skips both)
codespyglass scan PATH --output OUT --hosted azure-devops --hosted-review-threads 0

# Choose the delivery-evidence groups (default all; once per Azure DevOps project or GitHub
# repository; each needs its own read permission, and one the token lacks is reported as not
# collected). pr-checks, reviews, projects and governance are GitHub only.
codespyglass scan PATH --output OUT --hosted azure-devops --hosted-signals branch-policies,pipelines
codespyglass scan PATH --output OUT --hosted github --hosted-signals pr-checks,advanced-security
codespyglass scan PATH --output OUT --hosted azure-devops --hosted-signals none

# Add AI interpretation through the signed-in Claude Code CLI (opt-in; sends file paths,
# measured values and commit subjects, but no source text)
codespyglass scan PATH --output OUT --llm claude-cli [--llm-model sonnet]

# Or call the Anthropic Messages API directly with ANTHROPIC_API_KEY (api.anthropic.com);
# --llm-model needs a full model id here (default claude-sonnet-5-5)
codespyglass scan PATH --output OUT --llm anthropic-api [--llm-model claude-sonnet-5-5]

# Also let the model see bounded, credential-masked source excerpts (separate opt-in,
# requires --llm; enables security triage and code-aware summaries)
codespyglass scan PATH --output OUT --llm claude-cli --llm-excerpts   # or --llm anthropic-api

# Leave file types out of the estimated work mix's default view (report checkboxes can add
# them back); tool-generated selects the report's preset
codespyglass scan /path/to/project --work-mix-exclude HTML,CSS --work-mix-exclude tool-generated

# Say whether AI agents deliver the changes under a shared account (default: infer it)
codespyglass scan PATH --output OUT --ai-delivery yes   # or no; add --save-project-preferences

# Leave out the Git working-practice insights
codespyglass scan PATH --output OUT --no-insights

# Change the thresholds behind grades and signals
codespyglass scan PATH --output OUT --thresholds my-thresholds.json
```

`--minimal` also omits the Git working-practice insights. The brief and module map are still
produced because they read only files already in scope.

## What is collected and what leaves the machine

| Feature | Default | Reads | Sent off the machine | Stored in results |
|---|---|---|---|---|
| Brief and grades | on | existing scan results | nothing | grades, ordered actions |
| Git working-practice insights | on (off with `--minimal` or `--no-insights`) | local `git log`, refs and tags | nothing | counts, shares and durations only |
| Module map | on | import statements in source files | nothing | module names, relative paths, counts |
| Pull requests and issues | off (`--hosted github`) | GitHub GraphQL API | owner/repository name and a read token (`GITHUB_TOKEN`, `GH_TOKEN` or the `gh` login) to `api.github.com` | counts and durations only |
| GitHub delivery evidence | with `--hosted github` (narrow with `--hosted-signals`) | GitHub REST and GraphQL: repository settings, rulesets and branch protection, workflows and runs, checks on merged pull requests and default-branch commits, environments, deployments, releases, security alert lists, community profile, projects and milestones | the same token plus the owner/repository name, the default branch name, workflow ids and fixed read queries to `api.github.com` | counts, shares, durations, dates, enabled flags and GitHub's own enumerations only |
| Pull requests and work items | off (`--hosted azure-devops`) | Azure DevOps REST API 7.1: pull-request list, pull-request threads (capped), WIQL query and work-items batch | organization, project and repository names, pull-request ids, a work-item query naming the project and excluded types, and a credential (`ADO_TOKEN` personal access token as Basic auth, or an `az account get-access-token` Microsoft Entra token as Bearer) to `dev.azure.com` | counts and durations only |
| Pipeline and policy evidence | with `--hosted azure-devops` (narrow with `--hosted-signals`) | Azure DevOps branch policies, pipeline definitions and runs, Analytics OData, test runs, approvals and run timelines (sampled), Advanced Security enablement and alerts | the credential plus repository, pipeline and run ids and fixed queries to `dev.azure.com`; OData queries naming Microsoft pipeline, task and test fields, Microsoft deploy task names and a start date to `analytics.dev.azure.com`; repository ids to `advsec.dev.azure.com` | counts, shares, durations, dates and Microsoft task names only |
| AI review | off (`--llm claude-cli` or `--llm anthropic-api`) | file names, measured values and commit subjects; no source text | relative file paths, module names, sizes, dependency edges, measured values and up to 1,000 commit subjects from the last 90 days (or the newest 200 if that period has fewer than 10), to the model provider: Anthropic through the signed-in `claude` CLI, or `api.anthropic.com` with `ANTHROPIC_API_KEY` (never reported; stored only if you save it in CodeSpyglass's owner-only `.env`) | model text, labelled AI-written; `files_excerpted` is 0 |
| AI review with excerpts | off (`--llm claude-cli --llm-excerpts` or `--llm anthropic-api --llm-excerpts`) | the above plus bounded source excerpts | the above plus excerpts from a few dozen files, with likely credentials masked | model text, labelled AI-written |

Author e-mail addresses are used in memory to count accounts and concentration. No name, e-mail,
login, branch name, tag name, commit subject, pull-request title or issue title is written to any
report artifact. GitHub and Azure DevOps Services are collected for pull requests and issues,
each only when selected. A repository on a provider that was not selected is reported as
unavailable with the reason "Not requested"; repositories on other hosts (GitLab, Bitbucket,
on-premises Azure DevOps Server) are reported as unavailable with the reason. The stored `hosted`
block lists the selected `providers`, a `provider`, `status` and `reason` per repository, and a
`data_transfer` sentence naming each host actually contacted. When two or more repositories on
one provider return data, a `combined` block pools their records (Azure DevOps work items counted
once per project) and the brief reads that instead of the single busiest repository.

The GitHub pull-request list also asks for each pull request's branch name (`headRefName`) and up
to ten label names; Azure DevOps returns `sourceRefName` and labels in the same list. They are read
in memory only, to count pull requests with explicit AI attribution (an AI-agent author account, an
agent branch-name convention such as `copilot/`, or a label such as `ai-generated`), and are never
stored: each `pull_requests` summary gains an `ai_attribution` object of counts, which the
[Declared AI authorship](AI_ATTRIBUTION.md) section turns into the pull-request ratio. It feeds no
brief grade or tile.

Azure DevOps account ids from `createdBy`, reviewers and thread comments are compared
in memory to tell the author from reviewers and are then discarded. The API returns display
names, e-mail addresses and pull-request titles in the same responses; none of them is stored.
The personal access token needs Code (Read) and Work Items (Read). Without `ADO_TOKEN`, CodeSpyglass
asks the signed-in Azure CLI for a token (`az account get-access-token --resource
499b84ac-1321-427f-aa17-267ca6975798`, the resource id from Microsoft's "Use Microsoft Entra
tokens" page). Tokens are only placed in the request header and are never logged or written to a
report. CodeSpyglass stores a token only when you save it, in its owner-only credentials file outside
the scanned project (see [Saving the token or key](../README.md#saving-the-token-or-key-in-the-env-file)).

Without `--llm-excerpts` no source text is sent. Commit subjects are not source code but are still
sent, and can contain names or ticket text. The stored `llm` block records `excerpts_sent`, a
`data_transfer` sentence for the mode used and a `task_status` per task (`completed`, `partial`,
`failed`, `no_input` for "nothing to analyse", `skipped_needs_excerpts`), so a skipped step is
never mistaken for "no issues found".

Before an excerpt is sent to a model, values that look like credentials and long opaque literals
are masked. This is pattern-based and cannot guarantee that nothing sensitive is included, so
do not use `--llm-excerpts` on code you may not share with the provider. The `claude` CLI runs with tools
disabled, without user or project settings, from an empty directory. Model replies are parsed as
JSON, reduced to expected fields, length-limited and HTML-escaped. Replies are cached under
`~/.cache/codespyglass/llm` (or `XDG_CACHE_HOME`) by prompt hash, so an unchanged scan makes no new
request. In a nested scan the model runs once, on the overall report.

## Azure DevOps setup guide

Short steps are in the README section
[Azure DevOps (ADO) repositories](../README.md#azure-devops-ado-repositories). This section has the
details. Sources: Microsoft Learn,
[Use personal access tokens](https://learn.microsoft.com/en-us/azure/devops/organizations/accounts/use-personal-access-tokens-to-authenticate?view=azure-devops),
[Use Microsoft Entra tokens with the Azure CLI](https://learn.microsoft.com/en-us/azure/devops/cli/entra-tokens),
[Azure CLI sign-in](https://learn.microsoft.com/en-us/cli/azure/authenticate-azure-cli-interactively)
and the install guides for
[macOS](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli-macos),
[Windows](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli-windows) and
[Linux](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli-linux).

### Endpoints called and scopes needed

All calls use REST API 7.1 against `https://dev.azure.com/{organization}`. Each is read-only; the
WIQL query is a `POST` that does not change work items.

| Call | Purpose | Scope named on Microsoft's reference page |
|---|---|---|
| `GET {project}/_apis/git/repositories/{repo}/pullrequests` ([reference](https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-requests?view=azure-devops-rest-7.1)) | pull-request list over the whole history, newest first, in created-date slices (`searchCriteria.minTime`, `searchCriteria.maxTime`, `searchCriteria.queryTimeRangeType=created`, `$top`/`$skip`) | `vso.code` |
| `GET .../pullRequests/{id}/threads` ([reference](https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-request-threads/list?view=azure-devops-rest-7.1)) | time to first review and who completed the pull request | `vso.code` (the page also lists `vso.threads_full`, which includes write access and is not needed) |
| `POST {project}/_apis/wit/wiql` ([reference](https://learn.microsoft.com/en-us/rest/api/azure/devops/wit/wiql/query-by-wiql?view=azure-devops-rest-7.1)) | work-item ids by `[System.CreatedDate]` range (`timePrecision=true`, at most 20,000 a query; a fuller range is halved) | `vso.work` |
| `POST {project}/_apis/wit/workitemsbatch` ([reference](https://learn.microsoft.com/en-us/rest/api/azure/devops/wit/work-items/get-work-items-batch?view=azure-devops-rest-7.1)) | work-item fields in batches | `vso.work` |

In the PAT scope list choose **Custom defined** and tick the required scopes below. The optional
scopes are your choice. Build, Analytics, Test Management and Advanced Security feed the
[pipeline and policy evidence](#pipeline-and-policy-evidence-optional-scopes); a scope you leave
out is reported as not collected and nothing is graded from it. The other optional scopes change
nothing in today's reports. The guided flow prints the required scopes and the three recommended
optional ones, and points to the README for the rest.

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

### Token hygiene

- Prefer a PAT limited to one organization with the shortest practical expiry. Microsoft states
  that global PATs (valid for all accessible organizations) are being retired; its page gives two
  dates (1 December 2026 and 27 January 2027), so create an organization-scoped one.
- Microsoft recommends Microsoft Entra tokens over PATs where a tool supports them. That is the
  Azure CLI path in the README.
- A PAT is sent as an HTTP Basic header with an empty user name. CodeSpyglass never logs it and never
  accepts it as a command-line argument. It is stored only if you save it, in the CodeSpyglass config
  directory's `.env` (owner-only; `codespyglass credentials remove ADO_TOKEN` removes it), never in the
  scanned project, reports, run journals or support packages.
- Revoke: user settings > **Personal access tokens** > select the token > **Revoke**.
- Tenant administrators can restrict global and full-scoped PATs, set a maximum PAT lifetime and
  control automatic revocation of leaked PATs (Organization settings > Microsoft Entra), and
  organization owners can restrict PAT creation (Organization settings > Policies). Microsoft's
  page names these areas but the exact policy names were not verified here.

### Azure CLI path

`az login` signs in. Add `--use-device-code` when no browser can open, or `--tenant` with a tenant
id or `.onmicrosoft.com` domain to pick a tenant. CodeSpyglass then runs, with a 20-second timeout:

```shell
az account get-access-token --resource 499b84ac-1321-427f-aa17-267ca6975798 --query accessToken -o tsv
```

and sends the result as `Authorization: Bearer`. Microsoft describes this as using the Azure
DevOps application id, not a resource URI. The `azure-devops` CLI extension (`az devops`) is not
used, and Microsoft's page for this command does not call for it. Entra tokens last about an
hour. The Azure DevOps organization must be connected to the Microsoft Entra tenant, and the
signed-in account must have access to the project. **Precedence:** a non-empty `ADO_TOKEN` is used
first (Basic), taken from the environment, else CodeSpyglass's saved credentials file, else a `.env` in
the launch folder (never one inside the scanned project); only when none is set does CodeSpyglass look
for `az` on `PATH` (Bearer).

### Guided flow

Select the **hosted-flow** section in `codespyglass start` (or a launcher). CodeSpyglass adds Repository
activity if needed, looks at the `origin` remotes and offers only the providers it finds. For Azure
DevOps without a token and without an Azure CLI sign-in it prints the PAT steps (organization
`ORG` only, Custom defined scopes **Code (Read)** and **Work Items (Read)**, shortest expiry, the
Microsoft guide link and the `az login` alternative), then asks:

```text
Paste the Azure DevOps token (input hidden), or press Enter to skip:
```

The token is checked with one `GET {project}/_apis/git/repositories/{repo}` (Code (Read)). HTTP 401,
403, 404 or a sign-in page count as rejected and the prompt repeats; a network error, 429 or 5xx
is "could not check" and the token is kept. An accepted or unchecked token is saved to the `.env`
file. A saved token that is rejected, before or during the scan, is reported as invalid or expired
and a new one is offered; the old value is replaced only when a new one is accepted.

### What is collected and what is not

| Item | Result |
|---|---|
| Pull-request count, cycle time, open age, independent review | measured |
| Self-merged without review | measured on the pull requests whose threads were read (at most `--hosted-review-threads` newest merged per repository) |
| Time to first review | heuristic, the first non-zero vote or comment by someone other than the author, from the same threads |
| Pull-request size | not available (the API has no line counts); shown as "N/A - ADO does not report lines changed per PR." |
| Work items | stand in for issues: type, dates, comment count only; no titles, bodies or names stored |

Sent to `dev.azure.com`: organization, project and repository names, pull-request ids, a
work-item query naming the project, and the credential. No source code is sent. The pipeline and
policy evidence below sends more, to two more hosts.

**Request and time budgets.** Azure DevOps has its own request budget, separate from GitHub's:
`--hosted-max-requests N` (default 2,000, at most 50,000) covers every Azure DevOps HTTP call of
the scan (pull-request pages, review threads, the work-item query and batches, and the pipeline and
policy groups), a retried call included. `--hosted-max-seconds N` (default 900, at most 86,400)
stops Azure DevOps requests once that many seconds have passed since the hosted stage began (the
same clock GitHub uses). The response that uses up the request budget is still used. When either
runs out: pull requests and work items already read are kept and the repository is `partial` with
a window-coverage sentence as the reason ("Read 1,000 pull requests over 120 days (2026-08-22 to
2026-12-19); the provider did not report a total; stopped by the request budget (2,000 requests,
--hosted-max-requests).", "Read 200 of 300 work items ...; stopped by ..."); a repository whose
first request was refused is `unavailable` with "No pull requests or work items were read; stopped
by the request budget (...)." (or the time budget); in the pipeline and policy groups, a list cut short keeps its pages and its group is
`partial` with "Stopped by the request budget (...)." appended, a group refused after it had
started is `unavailable` with "Not collected: stopped by ... before this group was read.", and
groups (and whole projects) not started are `skipped` with "Not collected: stopped by ... before
this group was started.". `azure_devops.request_budget` records `max_requests`, `used` (flow and
groups), `stopped_by` (`budget`, `time`, `rate_limited` or `null`) and `max_seconds`, in the same
shape as `github.request_budget`; `max_runs`, `rate_limit_reserve` and
`lowest_rate_limit_remaining` are GitHub's and are `null` here. A progress line naming the project
and group goes to standard error at most every 30 seconds. `--hosted-max-runs` (workflow runs) is
GitHub-only. The budgets are the working limit; the old 1,000 pull-request and work-item caps, the
5-page pipeline list cap and the 50 repository lookups are gone (see "Large projects" below for the
safety bounds that remain).

**Large projects.** Pull requests and work items are read over their whole history up to the scan
(from 2000-01-01), newest first, through the shared date-slice reader
(`codespyglass.hosted_slicing`), and every list goes through the shared pager
(`codespyglass.hosted_paging`):

- Pull requests: the window is asked for with `searchCriteria.minTime`/`searchCriteria.maxTime`
  and `searchCriteria.queryTimeRangeType=created` (Microsoft's [Get Pull
  Requests](https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-requests?view=azure-devops-rest-7.1)
  reference: the bounds filter "pull requests that created/closed after/before this date based on
  the queryTimeRangeType specified", which "defaults to Created if unset"). The reference does not
  say whether the bounds are inclusive, so each slice asks one second wider and keeps only rows
  created inside it; rows are de-duplicated by id. Azure DevOps reports no total, so a slice whose
  pages reach 1,000 rows, or whose one-row probe at `$skip=1000` returns a row, is halved, newer
  half first, down to one hour. An hour still above 1,000 keeps 1,000 and is reported as
  "stopped by the result cap of 1,000 pull requests" (never hidden).
- Work items: WIQL `[System.CreatedDate] >= 'start' AND [System.CreatedDate] < 'end'` with
  `timePrecision=true` and `$top=20000` ([Query By
  Wiql](https://learn.microsoft.com/en-us/rest/api/azure/devops/wit/wiql/query-by-wiql?view=azure-devops-rest-7.1);
  Microsoft's [object limits](https://learn.microsoft.com/en-us/azure/devops/organizations/settings/work/object-limits)
  cap query results at 20,000 work items). A range that returns 20,000 ids is halved down to one
  day; below that the id list is the range's total, so `matched` is the project's real total.
  Fields are read in `workitemsbatch` batches of 200.
- Timeouts: a page that gets HTTP 502/503/504, no response within the request timeout, or a
  dropped connection is asked again at half the size (`$top` 100, 50, 25, 12, 6, 5; batches 200
  down to 5); at 5 rows the list stops as `timeout`.
- Throttling: Microsoft asks clients to honour `Retry-After` ([Rate and usage
  limits](https://learn.microsoft.com/en-us/azure/devops/integrate/concepts/rate-limits?view=azure-devops)).
  HTTP 429 is retried after its `Retry-After` (or 1, 2 and 4 seconds without one) at most three
  times; a `Retry-After` on a successful response is waited out before the next request. No wait
  is longer than 60 seconds or runs past `--hosted-max-seconds`; when Azure DevOps keeps refusing,
  the list stops as `rate_limited` and keeps what it read. Every retry is a request on the budget.
- Safety bounds (only to stop a runaway; the budgets normally end first): 200,000 pull requests
  per repository and 200,000 work items per project, 200 pages per pipeline list, 1,000
  pipeline-to-repository lookups per project.

The coverage record of each list carries `read`, `matched` (work items; `null` for pull requests,
which have no total), the span read (`covered_from`/`covered_to`, from the oldest row read to the
newest) and the stop. This has been tested with fake services only; no live organization with
more than 1,000 pull requests or work items, and no live throttling, has been checked yet.

### Pipeline and policy evidence (optional scopes)

Git history and pull requests cannot show whether merges are gated, whether CI really runs, or
whether failing tests fail anything. With `--hosted azure-devops`, CodeSpyglass also collects six
signal groups, once per Azure DevOps project (`codespyglass.insights.ado_pipelines`). Repositories in
different projects are collected separately and never pooled; project-wide numbers are labelled
"project 1", "project 2" and so on, never by name. `--hosted-signals` picks the groups (`all`, the
default; `none`; or a comma list), so a token with extra scopes does not force extra calls.

| Group (`--hosted-signals`) | Scope | Calls (all `GET`) | Stored | In the brief |
|---|---|---|---|---|
| `branch-policies` | Code (Read), already required | `git/repositories` (shared), `policy/configurations` (`x-ms-continuationtoken` pages) | per scanned repository: does an enabled, blocking Build policy or Minimum number of reviewers policy cover the default branch, and the approver count; project counts | Delivery signal on merge gates; Merge gates tile |
| `pipelines` | Build (Read); Analytics (Read) adds history | `build/definitions?includeLatestBuilds=true`, one `build/definitions?repositoryId=` per repository with content, Analytics `PipelineRuns` (a `groupby` of each pipeline's last run plus one year of rows with the run's branch) and `Pipelines` (YAML or classic) | definitions, enabled and disabled, last-run buckets (30/90/365 days, never), default-branch runs, failed and canceled shares, failure-to-next-success time, runs per month, pull-request runs, runs over 24 hours | Delivery signals on CI coverage, silent pipelines, default-branch health and recovery; CI pipelines and Default branch health tiles; a note on the static "Build and test automation" finding |
| `tests` | Test Management (Read), else Analytics (Read) | `test/runs?includeRunDetails=true` (paged); without Test Management, Analytics `TestResultsDaily` totals | per pipeline (unnamed): results, not passed, results in successful runs; totals, pass share, last publish date, monthly shares | Testing signal "Failing tests do not fail the pipeline"; Published test results tile |
| `approvals` | Build (Read) | `pipelines/approvals?state=pending` (7.1-preview.1), `build/builds` (one page, shared), `build/builds/{id}/timeline` for the latest run of up to 10 pipelines | pending count and ages; `Checkpoint.Approval` waits in the sample | Delivery signal on approval waits; Deployment approvals tile |
| `deploys` | Analytics (Read) | Analytics `PipelineRunActivityResults` filtered to succeeded Microsoft deploy tasks (for example `AzureWebApp`, `AzureFunctionApp`, `HelmDeploy`) | runs and distinct days with a deploy in 30/90/365 days; task-name counts | Deploy cadence (estimate) tile only |
| `advanced-security` | Advanced Security (Read) | `advsec.dev.azure.com/.../management/enablement`, then `alert/repositories/{id}/alerts` only where enabled | enabled or not enabled per scanned repository; open alerts by severity, state and type | Security signal only when enabled; Advanced Security tile |

Endpoints, field names and quirks come from a read-only probe of a live organization on
2026-12-17. On the probed project (19 repositories, 10 scanned) the groups made about 40 requests
in about 10 seconds: 1 repository list, 1 policy page, 23 for pipelines (19 of them per-repository
definition lookups), 2 for tests, 11 for approvals, 1 for deploys and 1 for Advanced Security. The
pull-request and work-item flow made 181 more. The report records the requests per group, the hosts
contacted and the time taken under `hosted.azure_devops`.

**Reduced in memory, never stored:** pipeline, definition, branch, repository (other than the
scanned paths), test-run and test names, people and approvers, policy display names, path filters,
variable names and values, timeline step names, alert titles and file paths, and repository or
pipeline ids. Logs, test results by name, file contents and coverage files are never requested.

**Scopes and degradation.** A 401 or 403 with an empty body looks the same for a missing scope and
for a bad token. A refusal is therefore reported as a missing optional scope only after a Code
(Read) call has succeeded with the same credential in this run; the report then names the scope
("Grant Analytics (Read) to collect it") and the other groups continue. If nothing has succeeded,
the reason says the scope and an invalid token cannot be told apart. A group that was not collected
is stored as `unavailable` with its reason, listed under "What this scan did not measure", and
never graded or shown as zero.

- Without Analytics (Read), pipeline runs come from the Build API, which keeps runs for its
  retention period (10 days by default, 30 at most) and a few per branch for longer. Failures go
  too: on the probed project 4 of 6 failed runs were gone. The report labels this "recent runs
  only", gives no pass rate, and grades no default-branch health. Last-run dates still use the
  newest run the Build API keeps per pipeline (`includeLatestBuilds`), because Analytics history
  itself may be shorter than a pipeline's life (it began in June 2026 on the probed project).
- Without Test Management (Read), test totals come from Analytics; whether failing tests ran in
  green runs is then not judged.
- Advanced Security "not enabled" (HTTP 400 `AdvSecNotEnabledException`, or `advSecEnabled:
  false`) is its own state, never "0 alerts"; no security grade is given for it.
- HTTP 429 and `Retry-After` are waited out as for pull requests (at most three retries, 60
  seconds a wait, never past the time budget); only when Azure DevOps keeps refusing does
  collection stop, the list in progress keeping its pages and the remaining groups reported as
  stopped. A list page that times out or gets HTTP 502/503/504 is asked again at half its `$top`
  (Analytics pages, whose size the service sets, are asked once more instead); single requests
  retry one transient failure; per-repository and per-run lookups skip a failed item and stop
  after two failures. Lists stop after 200 pages and pipelines are mapped for at most 1,000
  repositories (safety bounds; the budgets are the working limit).

**How it is graded.** Share-of-repositories signals use the scanned Azure DevOps repositories in
which the local scan found source files, and show that denominator ("1 of 10 scanned Azure DevOps
repositories with code"). Project-wide counts use repositories with a default branch and at least
`merge_gates.min_repository_kb` (50 KB) in Azure DevOps, so empty or near-empty repositories do
not dilute them. Thresholds are review prompts, listed in the report and in
[GRADING_CRITERIA.md](GRADING_CRITERIA.md): `merge_gates.*`, `ci_runs.*`, `published_tests.*`,
`deploy_approvals.*`, `pr_checks.*`, `review_concerns.*` and `security_alerts.*` in `src/codespyglass/data/insight-thresholds-v1.json`.

**Limits.** Merge gates are configuration, not proof that a check ran on each merge. Silent
pipelines are a heuristic: some are retired on purpose. Run durations include approval waits (51
of 151 probed runs took over 24 hours), so CodeSpyglass reports gate waits, not build speed. Deploy
cadence is an estimate from Microsoft task names: script deploys are invisible and the target
environment is unknown. A pipeline's own repository decides which branch is its default branch.
Not built: joining pull-request validation runs to pull requests (the probed organization had
none), coverage trend, flaky tests, classic release pipelines, feeds, wikis and agent pools.
GitHub repositories get the same categories from GitHub's own APIs; see
[GitHub delivery evidence](#github-delivery-evidence).

Accepted remotes: `https://[user@]dev.azure.com/ORG/PROJECT/_git/REPO`,
`https://ORG.visualstudio.com/[DefaultCollection/]PROJECT/_git/REPO` and
`git@ssh.dev.azure.com:v3/ORG/PROJECT/REPO`.

### Troubleshooting

| Message in the report | Meaning and fix |
|---|---|
| `No Azure DevOps credential: set ADO_TOKEN ... or sign in with the Azure CLI.` | Neither `ADO_TOKEN` nor a working `az` login was found. Export the token in the same shell, save it with `codespyglass credentials set ADO_TOKEN`, or run `az login` and the `az account get-access-token` check above. |
| `Azure DevOps denied access; check the credential's Code (Read) and Work Items (Read) scopes.` | HTTP 401 or 403: wrong or expired token, a scope missing, the PAT is for a different organization, or the account cannot see the project. |
| `Azure DevOps project or repository was not found or is not accessible.` | HTTP 404: the remote names a project or repository the credential cannot see; check the `origin` URL spelling. |
| `Azure DevOps returned a non-JSON response; the credential may be invalid or expired.` | Azure DevOps answered with its sign-in page. Create a new PAT or run `az login` again. |
| `stopped by the API rate limit` / `Azure DevOps rate limit was reached` | Azure DevOps kept answering HTTP 429 after three waits, asked for a `Retry-After` longer than 60 seconds, or the wait would have run past `--hosted-max-seconds`. The result is `partial` and its sentence says how many records were read over which days. Re-run later, raise `--hosted-max-seconds`, or lower `--hosted-review-threads`. |
| `stopped by timeouts at the smallest page size` | Pages kept timing out (or HTTP 502/503/504) even at 5 rows. Re-run later. |
| `stopped by the result cap of 1,000 pull requests` / `... of 20,000 work items` | One hour held more than 1,000 pull requests, or one day more than 20,000 work items; the newest of them were kept. |
| `stopped by the request budget` / `No pull requests or work items were read; stopped by ...` / `stopped by the time budget` | Azure DevOps's own request or time budget ran out; what was read is kept. Re-run with a larger `--hosted-max-requests` or `--hosted-max-seconds`, or lower `--hosted-review-threads`. |
| `Not requested; add --hosted azure-devops to collect it.` | The remote is Azure DevOps but the flag was not given. |
| `The azure-devops remote address is not in a supported form.` | Use one of the accepted remote forms above. Azure DevOps Server is not accepted. |
| `Not collected: the credential does not grant Analytics (Read) ...` (or Build, Test Management, Advanced Security) | Code (Read) worked but that optional scope is missing. Add it to the token, or leave it out and accept the gap; `--hosted-signals` stops CodeSpyglass from asking. |
| `... cannot be told apart from an invalid or expired token.` | Nothing had succeeded with the credential yet; fix the token first. |
| `Analytics (Read) was not granted; pipeline runs come from the Build API only (recent runs).` | No long-window pass rate; grant Analytics (Read) and the View Analytics permission. |

### Older standalone commands

`codespyglass integrate azure-devops-git ORGANIZATION PROJECT REPOSITORY`,
`codespyglass integrate azure-boards ORGANIZATION PROJECT` and
`codespyglass integrate azure-devops-tfvc ORGANIZATION PROJECT [--host URL]` (each with `--output FILE`
and optional `--since`/`--until`, `--hosted-max-requests` and `--hosted-max-seconds`) read the same
`ADO_TOKEN`. They need **Code (Read)** for the Git
and TFVC commands and **Work Items (Read)** for Azure Boards. They do not use the Azure CLI
fallback. See [INTEGRATIONS.md](INTEGRATIONS.md).

### Verification status

Run against a live Azure DevOps Services organization on 2026-12-17 (Agile process; ten nested
repositories in one project, about 250 pull requests and 250 work items), with every number below
cross-checked by separate scripts against the raw API responses:

- Pull-request list: three repositories returned everything in one page; a `$top=10` / `$skip`
  probe confirmed paging; rows came newest first by descending id. The list has no `closedBy` (only
  a single-pull-request read has it) and no group reviewers appeared, so the group-vote rule is
  still unexercised.
- Threads: every vote is a system `VoteUpdate` thread with a timestamp and the voter as comment
  author, and completion is a `StatusUpdate` thread whose author matched `closedBy` on every pull
  request compared. No pull request in the sampled repositories had a text comment; reviewer, ref
  and auto-complete updates came from a service identity (`s2s.` descriptor).
- Work items: WIQL plus `workitemsbatch` matched an independent count; `ClosedDate` was set exactly
  in the `Closed` state, and Resolved bugs and stories carried no `ClosedDate`.
- Errors: a wrong token was redirected (302) to a sign-in page answered with 203 and HTML; a token
  used on another organization got 401; a missing repository or project got 404 JSON. The
  credential check returned `accepted` for the real token and `rejected` for a dummy one.
- Load: one scan made 181 requests (11 pull-request lists, 1 WIQL, 2 batches, 167 thread reads);
  the hosted collection took about 28 seconds of a 63 to 70 second scan. Only `X-RateLimit-Cost` appeared; there was no 429 and no
  `Retry-After`. One run hit a single transient 503 on a thread read.

Not exercised live: more than 100 pull requests in one repository, group reviewers, text review
comments, bot comments, a repository the token can see in the list but cannot read, the Azure CLI
token path, Scrum, Basic and CMMI process templates, and throttling.

Pipeline and policy evidence, verified live on 2026-12-17 against the same project (aggregates
compared with the earlier read-only probe): 17 definitions on 8 repositories, all YAML, 16 enabled;
of those, 9 ran in the last 90 days, 6 did not and 1 never ran. Analytics held 151 runs, 113 on
default branches (2 failed, 3 canceled; each failure was followed by a success within an hour).
6 pipelines published 6,831 test results (17% not passed) and one of them ran green while 60% of
its 1,934 results did not pass. A build policy gated 1 of 19 default branches, a repository under
50 KB, so 0 of the 16 repositories with content and 1 of the 10 scanned repositories with code
required a build; none required a reviewer. Advanced Security was off for all 19 repositories. Four
approvals were pending (the probe had seen five earlier that day). A transport override that
refused Analytics, Test Management and Advanced Security gave the documented fallbacks and named
each scope. Not exercised live: pull-request validation runs, classic pipelines, Advanced Security
alerts, a project-level default-branch policy, more than one project, and throttling.

## GitHub delivery evidence

With `--hosted github`, CodeSpyglass also collects up to ten signal groups once per GitHub repository
(`codespyglass.insights.github_signals`), after the pull-request and issue flow. Group names match the
Azure DevOps groups where the concept matches, and both providers fill the same per-repository
facts (`merge_gates`, `pipelines`, `advanced_security`), so the brief grades them with one set of
signals and thresholds; only the wording differs where the facts differ. Repositories are labelled
"repository 1", "repository 2" and never pooled. `--hosted-signals` picks the groups.

**Windows and the request budget.** Each group reads its whole stated window: a list is paged until
its rows fall outside the window or the pages end, never to a fixed page count. All GitHub requests
of one scan (pull requests, issues and every delivery-evidence group, quiet-workflow lookups
included) draw from one budget, `--hosted-max-requests N` (default 2,000, at most 50,000; Azure
DevOps has its own budget of the same size, see the Azure DevOps setup guide), and
collection also stops when GitHub reports fewer requests or GraphQL points left than a reserve of
10% of its hourly limit (at least 100; 500 for a standard 5,000-per-hour token), so the token keeps
room for other tools. A safety bound of 200 pages per list stops a pathological list; it is counted in rows at the
list's first page size (200 pages of 100 = 20,000 rows), so a list read at a page size reduced
after a timeout (below) still reaches as far, and a reason naming it gives the rows and pages read. A group is
`partial` only when one of these limits actually stopped it, and the reason names the limit and
what was covered, for example "Merged pull requests created from 2026-10-02 to 2026-12-18 of the
90-day window were read; stopped by the request budget (2,000 requests, --hosted-max-requests)."
A group the stop reached before its first request is `unavailable` with the same wording. The
`github.request_budget` block records `max_requests`, `used` (flow and groups), `stopped_by`
(`budget`, `time`, `reserve`, `rate_limited` or `null`), `max_seconds`, `max_runs`,
`rate_limit_reserve` and `lowest_rate_limit_remaining`; `github.requests` keeps the per-group
counts. When a group is partial because of the budget, rerun with a larger `--hosted-max-requests`;
when the reserve stopped it, rerun after GitHub's hourly window resets.

**Time budget and progress.** `--hosted-max-seconds N` (default 900, at most 86,400) bounds the
hosted stage by wall-clock time, counted from the start of the stage (pull requests and issues
included) and applied to every provider. Each GitHub group gets an even share of the time left
when it starts, and time it does not use passes to the groups after it, so a slow group cannot
starve the later ones. A group that reaches its share keeps what it read and is `partial`, naming
"this group's share of the time budget" with the seconds it used, its share and the time used
overall; the next groups still run and `stopped_by` stays `null`.
When the whole budget runs out, no further GitHub request is made: groups already read keep their
results, the group in progress keeps what it read and is `partial` with a reason naming "the time
budget (900 seconds, --hosted-max-seconds)", and groups not yet started (or a group whose first
request the budget stopped) are `skipped` with "Not collected: stopped by the time budget (...)
before this group was started."; a repository reached after the budget ran out is `skipped` with
all its groups. During a long read CodeSpyglass prints a line to standard error at most every 30
seconds with the repository label, the group and the requests and seconds used.

**GitHub's 1,000-result limit.** `GET /actions/runs` (and `/actions/workflows/{id}/runs`) returns at
most 1,000 runs when the query is filtered by `actor`, `branch`, `check_suite_id`, `created`,
`event`, `head_sha` or `status`; paging ends there without an error, while `total_count` still
gives the number that matched. A real scan of a busy repository once read exactly 1,000 runs, one
day of a 365-day window, and reported it as the year. The pipelines group therefore reads the run
window in `created=A..B` slices: the whole window first (one request for most repositories), and
any slice whose `total_count` is above 1,000 is halved after its first page, the newer half first,
by whole days (`created=2026-12-01..2026-12-15`), then a busy day by whole hours and an hour by
minutes, down to one minute. Parts of a day use UTC timestamps,
`created=2026-12-15T13:00:00Z..2026-12-15T13:59:59Z`: GitHub's
[search date syntax](https://docs.github.com/en/search-github/getting-started-with-searching-on-github/understanding-the-search-syntax#query-for-dates)
accepts `THH:MM:SS` times with `Z` and both ends of a range are inclusive, so each range ends on
its slice's last second; run times have one-second resolution, so neighbouring slices share no run
and leave none out. Runs are deduplicated by id. A minute that alone has more than 1,000 runs keeps
its newest 1,000 and is listed in `window.truncated_days` (`day`, `from`, `to`, `runs_read`,
`runs_total`); the group is `partial` with a reason naming those minutes, and the default branch's
own runs (`branch=<default>`, sliced the same way) are read for the covered span so default-branch
health counts the runs the busy minute hid. A list without a `total_count` that ends at exactly
1,000 rows is treated as cut there, and so is a slice whose `total_count` is below the rows it
returned (GitHub's count is then not trusted). Every slice draws from the request budget. When the
budget, the reserve, a timeout or the safety bound stops the reading, the minutes after the oldest
run of the interrupted slice were read in full (the list is newest first); statistics use whole
days, so the span starts at the next midnight, and every statistic (default-branch health, events,
queue and run seconds, reruns) is computed on that newest contiguous span only, and the reason says
so, for example "Workflow runs created from 2026-11-17 to 2026-12-17 were read in full (31 of the
365-day window; 296 runs of the 2,500 GitHub reported for the window); stopped by the request
budget (9 requests, --hosted-max-requests). Run statistics and default-branch health cover
2026-11-17 to 2026-12-17 only." The `window` block records `from` (the start of the span read in
full; the oldest run when the whole window was read), `to`, `requested_days`, `covered_days`,
`complete` (false when a stop, a truncated minute or a `total_count` above the runs read left runs
out), `runs_total` (the sum of GitHub's `total_count` over the slices read, never below
`runs_read`; a slice a stop left unread counts through its parent's `total_count`; `null` when
unknown, with `runs_total_reason`), `runs_read` (the runs the statistics use), `truncated_days`
and `long_window`, which is true only when `covered_days` is at least 90.

**Run cap.** `--hosted-max-runs N` (default 5,000, at most 1,000,000) caps the workflow runs read
for pipeline statistics. Slices and pages are read newest first, so once N runs are kept no older
slice is asked for and the slice in progress stops paging; the span ends at the oldest whole day
read, like any other stop. The `window` block then has `run_cap_reached: true`, `complete: false`
and `incomplete_reason`, for example "Run statistics and default-branch health cover the newest
461 workflow runs over 13 days (2026-12-05 to 2026-12-17) of the 12,000 GitHub reported for the
365-day window; stopped by the run cap (500 runs, --hosted-max-runs).", and the brief adds
"Partial: these figures cover the newest N runs over D days (A to B; run cap N, --hosted-max-runs)."
`window.run_cap` records the cap and `window.incomplete_reason` is `null` for a complete window.
The brief grades default-branch health only on a long window: a partial window of 90 days or more
is graded with "Partial: these figures cover A to B (N of the 365 requested days read in full)"
added to the signal and tile, and a shorter one is shown as "Not graded (short span)" with the
dates and counts, because a few days of runs are not the year's pass rate and naming the span
would still invite reading it as one. The approvals group's `status=waiting` list has the same
limit; it has no date to slice by, so `pending` is GitHub's `total_count` and the group is partial
with a reason saying how many waiting runs were read for the ages. The other GitHub lists CodeSpyglass
reads (workflows, deployments, releases, environments, rulesets, artifacts and the alert lists)
are not filtered queries under this rule, and CodeSpyglass uses no search API.

**GitHub timeouts.** GitHub ends a query that runs past its time limit with HTTP 502, 503 or 504,
or with a GraphQL error reporting a timeout ("Something went wrong while executing your query"); a
gateway in front of it may instead return a body that is not valid JSON (an HTML page or a
truncated body, even with status 200), which is handled the same way.
A heavy page (merged pull requests with their checks, reviews and threads; default-branch commits
with their checks) can hit that limit on a busy repository. CodeSpyglass then asks for the same page
(same cursor, or the same first row of a REST list) at half the size, down to 5 per page, and keeps
the smaller size for the rest of that list. Nested counts (checks, reviews and threads per pull
request) are not reduced, because they decide what each row shows. Every retry is a request
against the budget. A group that read a list this way carries `page_size_reductions`, one entry per
list (`listing`, `initial_page_size`, `final_page_size`, `page_size_reductions`, `timeouts`,
`floor_reached`, `last_cause`), and the brief's notes name the list and the sizes. A list that still times out
at 5 per page keeps the pages already read and makes its group `partial`, for example "Merged pull
requests created from 2026-11-20 to 2026-12-17 of the 90-day window were read; stopped by GitHub
timing out (HTTP 504) even at 5 per page (reduced from 50; GitHub ends queries that run past its
time limit)."

A request that gets no HTTP response is handled the same way when the connection fails once made
(a handshake failure, a reset or an early close, as an intermediary in front of GitHub does when
it ends a long request; `last_cause` "a connection failure") or no response comes within the
request timeout (`last_cause` "no response within the request timeout"). A list whose connection
still fails at 5 per page keeps the pages already read and makes its group `partial`, for example
"... stopped by connection failures: the connection to GitHub failed (a handshake failure, a reset
or an early close) even at 5 per page (reduced from 50; an intermediary may end long requests that
way)." A host name that does not resolve, a refused connection or a refused certificate is not
retried, since a smaller page cannot help. Other errors (any 4xx, and 500) are not retried.

| Group (`--hosted-signals`) | Permission (fine-grained) | Calls | Stored | In the brief |
|---|---|---|---|---|
| `branch-policies` | Metadata (Read); Administration (Read) adds classic details | `GET /branches/{default}`, `GET /rules/branches/{default}`, `GET /branches/{default}/protection` only when the branch is protected | required status checks, required approving reviews and count, code-owner review, conversation resolution, signed commits, linear history, force pushes, admin enforcement (classic only), active rule count; `classic_not_permitted` when the branch is protected but its classic details need admin, so it is left out of the merge-gate share (unknown, not ungated) and its Merge gates tile says the settings are not readable | Merge-gate signal (shared); Merge gates tile |
| `pipelines` | Actions (Read) | `GET /actions/workflows`, `GET /actions/runs?created=A..B` in slices (the whole 365-day window, then halves of any slice over GitHub's 1,000-result limit by days, then hours, then minutes with UTC timestamp ranges, down to one minute; Link pages within each slice), the default-branch runs by `branch=` (sliced the same way) only when a minute was over the limit, `GET /actions/workflows/{id}/runs?per_page=1` for every quiet workflow, log retention (admin, optional) | workflows active, disabled, GitHub-managed; last-run buckets; runs by event; default-branch runs, failed and canceled shares, failure-to-next-success time; queue and run time median and p90 | CI coverage, silent pipelines, default-branch health and recovery (shared); CI workflows and Default branch health tiles |
| `pr-checks` | Pull requests, Checks and Commit statuses (Read) | one GraphQL query of merged pull requests (50 per page, newest first, paged back to the start of the `pr_checks.window_days` window) with `commits(last:1){statusCheckRollup}`, reviews and review threads | per merged pull request into the default branch: passed, failing, no checks or not finished at merge; fork count; check-app slugs that are product names; `change_path`: the share of the default branch's first-parent commits in the window that a merged pull request put there (from local `git log` in the scanned checkout, with no extra request; `unavailable` with a reason when the checkout is shallow, does not match GitHub, or not every pull request was read) | "Pull requests merge without passing checks"; Checks at merge tile |
| `reviews` | Pull requests (Read) | the same query | changes requested at merge, unresolved threads, approval-to-merge time, first-time contributor share | "Pull requests merge with open review concerns" |
| `tests` | Checks (Read), Actions (Read) | GraphQL default-branch history of the window (all commits, 100 per page) with check rollups; `GET /actions/artifacts` (newest 100) | test-like checks from non-pull-request runs and their failures; merged pull requests that passed a test-like check before merge; coverage apps; report-like artifact count | Test evidence tile only (heuristic) |
| `approvals` | Actions (Read) | `GET /environments`, `GET /actions/runs?status=waiting` (all pages, at most 1,000 rows; `total_count` gives the count beyond) | environments by protection rule type; runs waiting for approval and their age | "Deployment approvals hold releases for days" (shared); Deployment approvals tile when environments exist |
| `deploys` | Deployments (Read), Contents (Read) | `GET /deployments` and `GET /releases`, newest first, paged back to the start of the 365-day window | deployment records and days in 30/90/365 days, environment count, production-like share; published releases | Deploy and release cadence tile only |
| `advanced-security` | Dependabot, Code scanning and Secret scanning alerts (Read) | `GET /dependabot/alerts?state=open`, `GET /code-scanning/alerts?state=open`, `GET /secret-scanning/alerts?state=open` (all pages); one page of `GET /code-scanning/alerts?state=closed` (newest 100, optional: skipped when the budget or reserve stops collection) for each rule's dismissal history; push protection and security updates from the repository object (admin only); for the configuration behind the alerts (see below) `GET /code-scanning/default-setup` (only when code scanning has analyses), `GET /automated-security-fixes` and one page of `GET /pulls?state=open` (only when Dependabot is on and has open alerts), with the default branch, its ruleset rules and its protection shared with `branch-policies`; `.github/dependabot.yml` read from the scanned checkout | each scanner's state (enabled, not enabled, not set up, not permitted); open alerts by severity per source (`alerts.open_by_source`: Dependabot, code scanning per tool name such as CodeQL, secret scanning), never merged into one count in a sentence; `alerts.open_by_severity` is the labelled combined Dependabot and code-scanning total; oldest open high or secret alert; per alert triage by location (see below): `alerts.graded_by_severity`, `alerts.oldest_graded_high_days`, `alerts.not_graded` (open, critical and high, and counts `by_reason`: test, script_tooling, generated, vendored, development_dependency), per source `graded`, `not_graded` and, for code scanning, `by_rule` (open, critical and high, in application code, and from the dismissal history `prior_closed`, `prior_dismissed_share`, `low_confidence`), `alerts.prior_dismissals` and `alerts.examples`; secret-scanning alerts from custom patterns (no provider) are counted apart in `custom_pattern` (open, and by pattern name) and never graded as credentials; `alert_context` (code-scanning enforcement, Dependabot automation and coverage, open-alert age; see below) | Security-alert signal (shared, only where enabled; graded on application-code alerts only; its action and advice name the sources the critical, high and secret alerts come from; its action lists up to four application-code critical and high alerts; its detail says whether code-scanning results are required to merge, whether Dependabot security updates are on and how many open Dependabot alerts no update configuration covers, and the open-alert age); "Free GitHub security features are on/off"; GitHub security features tile (open alerts by source) |
| `projects` | Issues (Read); `read:project` for boards | GraphQL: milestones and the newest 100 issues' (and newest 100 open issues') project membership; up to 10 linked projects, all of their items (paged by cursor), with Status value, item type, dates and content state | issues and open issues in a project, issues with a milestone; milestones open, overdue and closed on time; board items by status group (to do, in progress, done, other, none) and type, share without a status, oldest not-done item, done in the last 90 days, stale not-done items | Projects and milestones tile only |
| `governance` | Metadata (Read) | `GET /community/profile`, `GET /codeowners/errors`, GraphQL `isSecurityPolicyEnabled` | merge methods, auto-merge, branch deletion, discussions, community files present, CODEOWNERS present, security policy | Repository governance tile only |

**Probe and verification (2026-12-17).** A read-only probe of one public, user-owned Rust
repository with the owner's classic `gh` token (`repo`, `read:org`, `gist`, `delete_repo`; no
`read:project`; the scope was added later the same day, see the project-board paragraph below) established the endpoints and quirks above, then a full scan matched every
aggregate: 2 workflow files and 1 GitHub-managed workflow, 91 runs since the repository was created
(48 for pull requests); 35 default-branch runs, 1 failed (3%) and recovered in about 2 hours; 66
pull requests merged into the default branch in 90 days, 30 with passing checks at merge, 35 with
none (they predate the CI workflow's pull-request trigger) and 1 merged before its checks finished;
no rulesets or branch protection; Dependabot alerts and secret scanning off and code scanning not
set up; no environments or deployment records; 2 releases; all 92 issues in a project, no
milestones. The groups made 23 requests in about 14 seconds (plus 4 for the flow), and the lowest
remaining REST budget seen was above 3,000. Grep of the outputs for the repository's logins, pull
request titles, branch, workflow and label names found none introduced by this evidence.

**Security-alert triage.** Each open Dependabot and code-scanning alert is classified by where its
file lives (code scanning: `most_recent_instance.location.path`; Dependabot:
`dependency.manifest_path`) with the scan's own path rules: generated and third-party conventions
from the file classification (paths the scan treats as vendored included), the test-path rule of
the Git insights, and the build and tooling rules of the work-mix estimate plus `scripts/`,
`tools/`, `tooling/`, `hack/` and CI folders. Locations are `application`, `test`,
`script_tooling`, `generated`, `vendored` and `unknown` (no path; counted as application so
nothing is hidden). Dependabot alerts with `dependency.scope` `development` are not graded either.
The grade, the headline counts and the action use only the graded alerts; the rest are reported on
a separate line ("N more in tests, scripts, generated, vendored code and development
dependencies"). Secret-scanning alerts are always graded. Code-scanning alerts are labelled
unverified static-analysis candidates, with the ten rules with the most open alerts per tool; a
rule this repository dismissed as false positive, won't fix or used in tests in at least half of
at least 3 closed alerts (in the newest 100 closed) is marked low confidence. Up to ten
application-code critical and high alerts per repository are kept in `alerts.examples` (source,
tool, rule, package, ecosystem, scope, severity, age in days, alert number, path, line,
repository label); alert URLs are not kept because they name the owner and repository, which the
report labels "repository 1". Alert paths are relative to the repository root, so a scan of a
subfolder classifies them by the repository's layout.

**The configuration behind open alerts (`alert_context`).** Each block is either read
(`status: completed`) or `unavailable` with a `reason` (a refusal names the HTTP status and the
permission, a budget or reserve stop says what stopped it); nothing is guessed.

- `code_scanning_enforcement`: `required` (true when a branch rule makes analysis results a merge
  requirement, false when both the status checks and the rulesets were read and neither does,
  null otherwise); `required_status_check` (classic protection, or the branch object's summary
  without Administration: `required`, `analysis_checks`, `required_checks`; a check counts as an
  analysis when its name reads as one, such as CodeQL, code scanning, Analyze, SAST or Semgrep;
  names are not stored); `ruleset` (active rules for the default branch: `code_scanning_rule`,
  `tools` with each tool's `security_alerts_threshold` and `alerts_threshold`, `analysis_checks`
  among ruleset required checks, `required`); `admin_bypass` (classic protection's
  `admins_enforced` and `admins_can_bypass`; `not_applicable` without classic protection;
  ruleset bypass lists are not read); `setup` (`type` default, advanced or none, and for default
  setup its `query_suite`, `schedule` and `languages`).
- `dependabot_automation`: `security_updates` (`enabled`, `paused`, `source` api or settings);
  `version_updates` (`configured`, `entries`, `directories` up to 20 with `directories_total`,
  `ecosystems`), from `.github/dependabot.yml` or `.yaml` in the scanned checkout, parsed as YAML
  data and never executed; `coverage` (`open`, `covered`, `uncovered`, `uncovered_by_directory`
  for up to 10 manifest directories, `uncovered_directories_total`): an alert is covered when an
  update entry of a matching ecosystem names its manifest's directory (globs allowed; entries do
  not recurse); `open_pull_requests` (`open` Dependabot pull requests on the newest page of open
  pull requests, `alerts_with_pull_request` matched by package name, `sampled` when more pages
  exist). Pull-request titles and branch names are read in memory only.
- `alert_age`: per source (Dependabot, code scanning per tool, secret scanning) and severity, the
  `open` count, `oldest_days` and `median_days` of the open alerts read.

The brief connects them in generic wording, for example "Code scanning runs on every push and pull
request to the default branch, but no branch rule requires its results" or "Dependabot security
updates are disabled; most open Dependabot alerts (12 of 15) are in manifests no update
configuration covers".

**Quirks that shaped the design.**

- The runs' `pull_requests` array was empty for 47 of 48 pull-request runs (merged pull requests,
  deleted branches), so the checks-at-merge join uses GraphQL `statusCheckRollup` on each pull
  request's last commit instead, judged at the merge time. The combined-status REST endpoint said
  `pending` with zero contexts for a commit with no checks, so it is not used.
- A run's `updated_at` moves months later on old runs (every April run read 2026-11-28), so runs
  are dated by creation and durations over GitHub's 35-day run limit are dropped.
- Dependabot answers 403 "alerts are disabled", secret scanning 404 "disabled" and code scanning
  404 "no analysis found": these are feature states, kept apart from 403/404 refusals (not
  permitted). GraphQL `vulnerabilityAlerts{totalCount}` returned 0 while Dependabot alerts were
  disabled, so it is not used.
- With `read:project` (verified live 2026-12-17): `repository.projectsV2` returns only projects linked
  to the repository; the owner's other user-owned projects are not returned (3 user-level boards, 1
  linked). Items carry `type` (issue, pull request or draft), `isArchived`, dates and `content`
  state. The single-select `Status` field is read with `fieldValueByName`; its option names are
  user-authored, so CodeSpyglass maps them to to do, in progress, done, other or none in memory and
  stores counts only. Cost: 1 GraphQL point per query; 2 requests for the group. Items page by
  cursor (100 per page) to the end of each board, within the request budget; a board the budget
  stopped reports the shortfall.
- Without `read:project`, GraphQL answers HTTP 200 with an `INSUFFICIENT_SCOPES` error naming the
  scope; issue `projectItems{totalCount}` is still readable. Classic projects are sunset.
- The community profile and GraphQL `issueTemplates` count Markdown issue templates only; the
  probed repository's YAML issue forms were reported as no template.
- GitHub has no test-result API. Check and job names (user-authored) are matched for test wording
  in memory; history commits that arrived through merged branches carry pull-request checks, so
  only non-pull-request runs count for the default branch.

**Permissions and degradation.** The repository read comes first; if it fails, every group is
`unavailable` with that reason and no missing permission is claimed. After it succeeds, a 401, 403
or 404 on a group's endpoint (other than the feature-state messages above) marks that group
`unavailable` and names its permission ("Grant Actions (Read) to collect it"); the other groups
continue. Classic protection details without admin are a `partial` note, not a failure: rulesets
and the branch's required checks still count. Collection stops when the request budget is used,
when GitHub reports fewer requests or GraphQL points left than the reserve (10% of the hourly
limit, at least 100), or on a 403/429 rate limit; the group it interrupted is `partial` and the
groups after it are `unavailable`, each naming the limit (see "Windows and the request budget").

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

Never needed: any write permission, `workflow`, `admin:org`, `delete_repo` or `write:discussion`. CodeSpyglass sends GET requests and read-only GraphQL queries only.

**Not exercised or not built.** Organization-owned and private repositories, non-admin and
fine-grained tokens, GitHub Enterprise Server, repositories with environments, deployments, open
alerts or rulesets, and organization-owned project boards were not seen
live (user-owned project boards were, 2026-12-17); their handling is unit-tested on synthetic responses. Ruleset bypass lists, deployment
status outcomes, past approval waits, flaky tests and coverage values are not collected.

## Working-practice signals from Git

| Signal | How it is measured | What it suggests |
|---|---|---|
| How changes land | share of mainline commits that are merges or reference a pull request | branch-and-merge, squash, or direct-to-main workflow |
| Feature branch lifetime | first branch commit to mainline merge, per merge commit | short: continuous integration in small steps; long tail: big-batch integration |
| Unmerged and stale branches | refs not merged into `HEAD`, by age | abandoned work, weak branch hygiene |
| Working rhythm | active weeks, longest gap, weekend and after-hours share (author-local time) | sustained team, side project, or crunch |
| Commit size | median and 90th-percentile changed lines | reviewability of changes |
| Fixes versus new work | commit-subject convention, then keywords | rework load; revert rate points to failures found after merge |
| Tests change with code | share of source commits that also touch a test file (a test-path source-code file; docs and images in test or `doc/specs` folders do not count) | whether testing is part of normal work |
| AI-assisted commits | allowlisted AI `Co-authored-by` trailers | how much review discipline matters |
| Who does the work | accounts needed for half of commits, recent activity, share of lines from inactive accounts | single-person dependency, inherited code |
| Release cadence | spacing of tags | whether releases are marked and regular |
| Change hotspots | commits in the last year times the worst function decision score in the file | where the next defect is most likely |
| Single-author modules | one account made 80% or more of a module's line changes | knowledge concentration by area |
| Hidden coupling | files in different modules that change together with no import link | duplicated logic or an implicit contract |

**Dates behind these figures.** Contributor and change counts look back from the latest commit that was
read, not from today, so the report gives the dates next to each period, for example "in the last year
(2025-12-21 to 2026-12-21)". When the history is shorter than the period, the dates are marked
**partial** with the reason: older history was not read (commit limit, stopped read, shallow clone or
`--since`), or the history starts at least a day later. With several repositories, contributor figures
look back from the latest commit of all of them, and a newer repository beside one that spans the period
is not partial. Change counts look back from each repository's own latest commit: the module map gives
each module's dates, and hotspots list the dates per file when they differ. `results.json` holds the
dates in `insights.delivery.activity_periods`, each hotspot's `period` and each module's
`change_periods`.

With `--hosted github`: pull-request cycle time, time to first review, share with an independent
review, share self-merged without review, size, linked issues, open age; issue resolution time,
backlog age, stale share, bug/feature mix from labels, the share of issues ever reopened, and time
to first response (the first of an issue's first five comments made by another account; accounts
are compared in memory only). Azure DevOps work items leave the last two empty.

With `--hosted azure-devops` the same reducers run on normalized Azure DevOps records:

| Metric | Azure DevOps | Source and caveat |
|---|---|---|
| Opened, merged, abandoned, open age, cycle time | measured | pull-request list: `completed` counts as merged, `abandoned` as closed without merge, `closedDate - creationDate` as cycle time |
| Independent review share | measured | a non-zero final vote (approve, approve with suggestions, wait for author, reject) from an individual reviewer other than the author, from the pull-request list. Group reviewers are skipped because member votes roll up into them. A vote later reset to zero is not counted |
| Self-merged without review | measured on a sample | the list has no `closedBy`, so the completer is read from the `StatusUpdate` (`Completed`) thread of each pull request whose threads were read; self-merged means that account is the author and no independent vote exists. The share's denominator is `self_merged_measured`. With `--hosted-review-threads 0` it is unavailable, never 0% |
| Time to first review | partial, heuristic | earliest event before completion by someone other than the author: a non-zero vote (`VoteUpdate` system thread) or a `text` comment from a non-service identity, from the threads of at most `--hosted-review-threads` newest merged pull requests. When more merged pull requests exist than the limit, the repository is `partial`. One failed thread read is skipped; three stop the reads |
| Pull-request size and the large pull-request signal | unavailable | the API has no line counts. Stored as `null` with a reason under `pull_requests.unavailable`, never as zero; the size tile reads "N/A - ADO does not report lines changed per PR." and the large pull-request signal cannot fire |
| Linked issues, bot-authored count | unavailable | not collected; stored as `null` with a reason |
| Work-item resolution, backlog age, stale share, reply share | measured | WIQL ids by creation-date range over the whole history, newest first (excluding the `Removed` state and test-management and review-request types) then `workitemsbatch` with only type, created, changed, closed date and comment count. Closed means `Microsoft.VSTS.Common.ClosedDate` is set, which happens in the `Closed` state; a `Resolved` item not yet closed counts as open |
| Bug/feature mix | measured | from the work-item type name, not labels: Bug is a bug; User Story, Product Backlog Item, Requirement, Feature and Epic are features; other types (in the Agile process, Task and Issue) are other. Work items are project-wide, so repositories in one project share them |

Azure DevOps collection reads pull requests and work items over their whole history in
created-date slices, bounded by the request and time budgets (see "Large projects" above). HTTP
429 and `Retry-After` are waited out (bounded) before it stops and reports `partial`. Accepted remotes are `https://[user@]dev.azure.com/ORG/PROJECT/_git/REPO`,
`https://ORG.visualstudio.com/[DefaultCollection/]PROJECT/_git/REPO` and
`git@ssh.dev.azure.com:v3/ORG/PROJECT/REPO`. The legacy `vs-ssh.visualstudio.com` SSH form, the
`/ORG/_git/REPO` short form and Azure DevOps Server are not accepted.

Squash-merged and rebased branches leave no lifetime in Git, so hosted pull-request data is the
only source for that signal in those workflows.

### AI-assisted delivery

Commit concentration is a staffing risk when people write the code. When agents write, test and
land changes under one account, it is the design. The **AI-assisted delivery** tile says whether
that pattern is **likely**, **possible** or **not seen**, always labelled Inferred, and lists the
signals found:

| Signal | Counts when (default) |
|---|---|
| One account at machine rate | one account wrote at least 90% of the last year's commits, with a median of at least 50 on each day it was active, over at least 3 days |
| AI commit markers | at least 30% of commits have an allowlisted AI author or co-author address |
| Agent instructions | `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.cursor/rules`, `.github/copilot-instructions.md` or `.github/instructions` exists at a repository root, or at the root of the checkout around a scanned subfolder (names only; contents are not read) |
| Automated integration | at least 20% of main-branch commits name a merge queue, a merge train, or an issue-numbered or agent branch |
| Automation pull requests (`--hosted github`) | at least 20% of pull requests come from bot accounts other than Dependabot and Renovate |

**Likely** needs the machine-rate signal and at least one other. A very active account with no other
signal is **possible** and keeps the standard reading, "One person carries most of the work".
`--ai-delivery yes` or `no` forces a reading, `--save-project-preferences` remembers it, and the
report records that the user set it.

Under the AI reading, **Team & knowledge** states commit concentration and single-author modules as
facts without grading them, and grades these instead (exact limits are in
[GRADING_CRITERIA.md](GRADING_CRITERIA.md#team--knowledge)):

- which kinds of knowledge document exist: entry points, architecture, decision records, runbooks;
- how often documentation changes in the same commit as source code;
- whether every scanned repository (vendored ones aside) has written agent rules, and how old the least recently updated are;
- the share of commits that trace to an issue or pull request, directly or through their merge;
- how many accounts not marked as bots approved or merged the pull requests read (at most the last
  year's; the signal says how far back it reached). One operator is named as its own risk. Without
  hosted data, or when too few merges name who merged them, this is listed as not measured.

Review signals then say that the same account opened and merged the changes, and which automated
gate applied (required checks, merge queue, checks passed at merge). They keep their grade: a gate
is not a review. The working-rhythm tile no longer reads off-hours commits as people working late.

Limits: a service account that is not marked as a bot counts as an operator; release and
administrator rights are not read; commit bodies are not read, so an issue number there is missed.

## Work mix (estimated from Git history)

The **Work mix** section, tagged **Inferred**, estimates what kind of work the analysed history
holds. It uses fixed rules, no model and no network. It is separate from the reviewed quarterly
mix that `codespyglass delivery` produces (see
[DELIVERY_WORK_CLASSIFICATION.md](DELIVERY_WORK_CLASSIFICATION.md)), which never infers anything.

It reads the same single, bounded `git log` call as the other Git signals (newest 20,000 commits
per repository, 120 seconds, streamed so output size never limits it, at most 10,000 changed-file
entries kept per commit), now with `--summary` so the call also reports
which files a commit created. Merge commits and commits that change no file are left out and
counted.

**Commit type** (feature, fix, revert, refactor, test, docs, chore, unclassified), in order:

1. A subject starting with "Revert" is a revert.
2. A conventional prefix (`feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `chore:`, `ci:`,
   `build:`, `perf:`, `style:`) decides it. A stated prefix is never overridden by the files.
3. The files changed decide it when they are all of one kind: only test files → test; only
   documentation (including anything under `docs/` and documents under `specs/`) → docs; only
   dependency manifests, lock files, CI/build/tool configuration or vendored/generated files →
   chore.
4. Subject words: a leading verb (fix, correct, restore → fix; remove, move, rename, split, clean
   up, migrate, replace → refactor; add, implement, create, enable, allow, support → feature; bump,
   upgrade, release → chore), after ticket references and a bare `scope:` are skipped; then fix,
   dependency, test, docs, refactor, chore and feature keywords anywhere; then a leading verb that
   changes existing behaviour (update, change, improve, adjust, tweak, make, use…) → feature.
5. A commit that only created files, including product code → feature.
6. Anything left is unclassified.

The section says how many commits each basis decided (convention, files changed, subject
keywords, unclassified) so the reader can judge how much rests on wording. The **Fixes versus new
work** tile still uses subject wording only, and grading still uses its fix and revert shares.

**Purpose** is decided per changed file and measured mainly in **changed lines** (added plus
deleted, from `--numstat`); file changes and commits are given beside it. The categories reuse the
reviewed taxonomy's names where the meaning is the same:

| Purpose | Rule |
|---|---|
| Innovation | product files in feature commits, except replacement (below); files an unclassified commit created |
| KTLO | product files in fix and revert commits |
| Maintenance | product files in refactor commits; in a feature or unclassified commit, an existing file where deletions are at least half of the changed lines (replacement or removal) |
| Tests | test files in any commit; product files in a `test:` commit |
| Docs | documentation in any commit; product files in a `docs:` commit |
| Chores & tooling | dependency manifests, lock files, CI/build/tool configuration, vendored or generated files in any commit; product files in chore commits |
| Unclassified | product files in unclassified commits that neither created the file nor mostly deleted from it |

KTLO and Maintenance together are what people often call maintenance. A commit's own purpose,
used for commit counts, is the purpose with the most changed lines among its product files. When
the private `codespyglass delivery` overlay holds a reviewed label (Innovation, KTLO or Maintenance)
for a commit, that label replaces the inferred purpose of the commit and its product files, and
the section counts how many commits used one. Only the category per commit id is read from the
overlay; reviewer names and rationales are never read into the report. Issue kinds (bug versus
feature request) are not used: hosted collection records how many pull requests link an issue,
not which commits they merged or the issue kind.

The key shows the whole history and the most recent 200 commits side by side, and collapsed tables
show the last eight quarters and, for nested scans, each repository (overall figures count a commit
id once when repositories share history). `results.json` holds everything under
`insights.delivery.work_mix_estimate`: rules version, categories, a matrix of changed lines and file
changes by purpose and file type for both windows, commit groups (type, purpose, basis and the file
types a group of commits touched, with a count), the quarter series, reviewed-label and issue-link
status, rules and limitations. No subject, path, branch or identity is stored.

**File-type filters.** Under **Include file types** every file type the history changed has a
checkbox (formats as CodeSpyglass names them, lock files as "Dependency lock file", vendored or
generated files of any format as "Vendored or generated files", the rarest folded into "Other
types"), all checked by default. Unchecking recomputes both charts, the key, the totals and the
headline in the browser from the embedded matrix. Lines and file changes are summed over the
checked types; a commit counts when it changed at least one checked type, and its type and
purpose still come from all of its files. **Select all**, **Clear** and **Hide vendored files and
formats often generated by tools** (vendored/generated, lock files, HTML, CSS, SCSS, Sass, Less,
XML, JSON variants, SVG and source maps) are shortcuts; nothing is hidden by default. A live
status line reads out the totals; clearing every box shows an explicit empty state. Choices are
not remembered between page loads. Without JavaScript, or when printed, the page shows the
server-rendered view, which the script reproduces exactly (a test checks both against each
other). `--work-mix-exclude TYPES` sets types to leave unchecked in that default view and in
`report.md`; the choice is recorded in `results.json`.

Limits: the estimate does not measure effort, value or quality. Changed lines favour large
mechanical changes, so one vendored import or rewrite can dominate (the section says so when
vendored or generated files are at least half of all lines). Renames count as a deletion plus a
new file. Subject-word rules are English-only.

## Module map

Source files are grouped into directory modules. The largest module is split into its child
folders repeatedly until about 40 modules exist, so detail goes where the code is. Modules are
connected when a file in one imports a file in another. Files kept with the repository root
still take their top-level folder's name (a file under `scripts/` is in module `scripts`);
`(root)` holds only files directly at the root. Imports are resolved for Rust (`use`,
`crate::`, `super::`, workspace crates), Python, JavaScript/TypeScript (relative, `@/`, workspace
packages), C#, Java/Kotlin/Scala, PHP, Go and C/C++. A C/C++ `#include "name.h"` is looked up
next to the including file first. Both quoted and `<dir/name.h>` includes are then looked up under
the repository root, under every folder named `include` and under its `uapi` folder. A folder
`X/include/` serves files under `X/` first (`arch/x86/include/` serves `arch/x86/...`), while the
root and a top-level `include/` serve every file. The most specific folder wins, then the
shallowest (`include/` before `include/uapi/`). Only when none of those holds the header may one
top-level folder's include root serve the rest of the tree (`src/include/` for `contrib/...`);
vendored and tooling folders (`vendor/`, `third_party/`, `deps/`, `tools/`, `scripts/` and
similar) never do, and neither does any folder for a header that a deeper root such as
`arch/x86/include/` also holds. An include that would have to choose between different headers,
or that names the including file itself, is left unresolved rather than guessed, and headers not
in the project, such as `<stdio.h>`, count as external. Resolved call sites from the existing code
map are added where available.

The map is layered: modules nothing depends on are at the top and shared foundations at the
bottom. Modules in a dependency cycle have a red outline. Red arrows are the lightest set of
dependencies that run against the main direction; removing them would break the cycles. This is a
greedy suggestion, not a proven minimum. Select a module to see what it uses and what uses it.

Cycles, and the architecture grade they drive, are computed over production code only. Each
import is classified by its importing file: test (test folders and `*.test.*`/`*.spec.*` names),
build configuration (`vite.config.*`, `vitest.config.*`, `webpack.config.*`, `rollup.config.*`,
`jest.config.*`, `eslint.config.*`, `next.config.*` and similar), tooling (any file under a
`scripts/` or `tools/` folder, at any depth) or production. An edge closes a cycle only when at
least one production file carries it. Edges carried only by tests, build configuration and
tooling stay on the map and in `module_graph.edges` (each with a `roles` count and examples
marked by `role`), are counted under `module_graph.non_production_edges`, and add one line to
the finding: "N further edges from tests, build configuration and tooling scripts join these
modules; not graded." Production code that imports a file in a `scripts/` or `tools/` folder is
listed under `module_graph.layering_notes` with examples, as a layering note that is not graded
and does not form a cycle by itself. The role is judged from the path alone, so a production
package that happens to live in a folder named `tools/` is treated as tooling.

Dynamic imports, dependency injection, reflection and network calls are not visible, so a missing
edge does not prove independence.

## Where an LLM adds to the deterministic result

The model always supplements deterministic output; it never replaces a measured value.

| Step | Deterministic today | Added with `--llm` | Without `--llm-excerpts` | Status |
|---|---|---|---|---|
| Module map | directory name, size, imports | one-sentence purpose, architectural role and main concern per module | runs from module id, file names, sizes and dependency edges; purposes are inferred from names and marked lower confidence | implemented |
| Complex functions | decision score, length, nesting | what the function does, why it is risky, a first refactoring step and effort | runs from path, line, score, length and nesting only; advice is generic to the measurements and does not say what the function does | implemented |
| Security candidates | pattern match and line | triage: likely real, likely benign, needs review, with a reason | skipped and recorded as `skipped_needs_excerpts`; the report says how to enable it | implemented |
| Commit history | subject keywords | work-type classification and themes of recent work | runs as normal (commit subjects are sent) | implemented |
| Executive brief | templated verdict | headline, summary, questions to ask, 30/90-day plan | runs as normal, from measured facts only | implemented |
| Module boundaries | directories | propose boundaries by responsibility, and name the service or domain | needs excerpts | idea |
| Hidden coupling | co-change counts | explain what the two files share (duplicated logic, schema, flag) | needs excerpts | idea |
| Dependency cycles | cut-candidate edges | propose which type or function to move, and where | needs excerpts | idea |
| Tests | test-path clues | judge whether tests assert behaviour or only execute code | needs excerpts | idea |
| Documentation | entry-point presence | check that setup and architecture documents match the code | needs excerpts | idea |
| Issues and pull requests | counts and durations | cluster issue themes, summarize review quality (needs titles and bodies sent) | needs excerpts | idea |
| Data layer | field-name clues | identify personal or regulated data and where it flows | needs excerpts | idea |

## Path to A

Every area graded below A, and the overall grade when it is below A, says what would have to
change to reach A. Open an area tile in the scorecard to see each signal below best practice, its
current state and the best-practice target.

- Signals from rated metrics use the metric's level-5 criterion as the target, the same text
  shown in the metric's criteria in the full assessment.
- Signals inferred from Git history, pull requests or the module map use a target written from
  the configured thresholds, for example "At least 90% of merged pull requests have a review from
  someone other than the author".
- An area with no evidence says what must be measured before it can be graded.
- The overall target restates the roll-up rule and lists the areas to raise, marking those that
  hold the overall grade down on their own.

The same data is in `results.json` under `insights.brief.areas[].to_reach_a` (`status`,
`measure`, and `steps` with `title`, `current`, `grade`, `basis` and `target`) and
`insights.brief.overall.to_reach_a`. It is `null` for an area already at A.

## Thresholds

Every number that turns a measurement into a grade, signal or tile colour is listed in
`src/codespyglass/data/insight-thresholds-v1.json`, with an id, default, unit, plain-language
description and the grade, signal or tile it drives. The grade roll-up parameters are included.
Collection limits (commit caps, time-outs, response sizes) are not thresholds and are not
configurable here.

[GRADING_CRITERIA.md](GRADING_CRITERIA.md) states what a grade from A to F means for every metric and
language and for each derived signal. It is generated from the code and thresholds catalog.

To see the values used for a report, open **Thresholds used in this report** at the end of
`report.html`, or read `insights.thresholds` in `results.json`. Each entry has `id`, `value`,
`default`, `modified`, `unit`, `description` and `drives`; `overrides_applied` says whether any
value was changed.

To change values, write a JSON object of ids and values and pass it with `--thresholds`:

```json
{
  "review.independent_share_best": 0.8,
  "branches.long_tail_p90_days": 14,
  "history.recent_days": 180
}
```

Shares are fractions (0.8 means 80%). Unknown ids, wrong types, whole-number thresholds given a
fraction, non-finite numbers, out-of-range values and out-of-order tiers (for example a "low"
review share above the "best" one) are rejected before the scan starts, and nothing is written.
Error messages name the threshold but never repeat the file's contents. Changed values are
flagged in the report with their defaults. Text that quotes a threshold, such as "no commit for
more than 90 days", uses the configured value. A few `results.json` field names still carry the
default number (`over_1000_lines_share`, `unmerged_over_90_days`, `over_500_lines_share`,
`active_last_90_days`) for compatibility; their values follow the configured threshold.

## Limits

- Grades are a heuristic roll-up for orientation. Each area takes its worst graded signal, raised
  one step (up to A) when it has at least `grade.credit_min_signals` graded signals (3 by default)
  and at least `grade.credit_healthy_share` of them (60% by default) are B or better. An area
  graded this way says so next to its headline, naming its worst signal's grade, and
  `insights.json` records it under the area's `credit`. The
  overall grade is the average of graded areas, held to within two steps of the weakest (by
  default; see [Thresholds](#thresholds)).
- Thresholds (for example, 20% independent review, 21-day branch tail) are review prompts chosen
  for readability, not industry benchmarks. Change them with `--thresholds`.
- Git signals describe history reachable from `HEAD` in this clone. Deleted branches, force-pushed
  history and work that never reached the clone are invisible. Author aliases are not merged.
- Work-type, weekend and after-hours shares come from subjects and timestamps. They do not measure
  effort, hours or quality, and they are not a view of any individual.
- Model output can be wrong and sees only short excerpts. Treat it as a prompt for review.
- Azure DevOps collection was checked against one live organization on 2026-12-17 (see
  [Verification status](#verification-status)); group reviewers, text and bot review comments,
  more than 100 pull requests per repository, non-Agile processes and throttling were not
  exercised. The pull-request list was observed newest first; the API reference does not state an
  order.
- Azure DevOps pipeline and policy evidence was checked against one project with no
  pull-request validation runs, no classic pipelines and Advanced Security off; its thresholds
  (`ado_*`) are review prompts that have not been validated against a benchmark of other
  organizations. See [Pipeline and policy evidence](#pipeline-and-policy-evidence-optional-scopes).
