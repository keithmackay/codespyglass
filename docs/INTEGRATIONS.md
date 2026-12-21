# Hosted integration capability matrix

Hosted collection is a separate, opt-in command. The local `codespyglass scan` path never contacts repository hosts, issue trackers, or uploads local artifacts. Current integration output is written to a separate JSON file so API failures cannot suppress the local report.

## Shared adapter contract

Adapters receive an explicit target and optional UTC collection window. Credentials come from a named environment variable or a future OS credential-store provider; they are never CLI arguments. Each result includes provider, target, status (`completed`, `partial`, `skipped`, or `failed`), declared capabilities, normalized evidence, and a sanitized message. Adapters are read-only and do not enumerate organizations or projects. Pagination, timeouts, page limits, and response-size limits must be bounded. Tokens, response bodies, and request headers must not enter logs, fixtures, or artifacts.

Every HTTPS request (adapters, hosted insights, the LLM commentary call, developer-identity lookups and native-tool downloads) verifies the server against the operating system's trust store through `codespyglass.network_tls`, not OpenSSL's bundled CA list, so a root certificate an enterprise TLS-inspection proxy installed in the system store is honoured. Certificate and hostname verification stay required. A certificate the system store does not trust is reported as a TLS certificate verification failure, separately from a timeout. A TLS handshake failure or connection reset on a read-only request (GET, or a GraphQL/WIQL query POST) is retried up to four attempts in all, with exponential backoff and jitter (about 1 s, 2 s, then 4 s, each capped) that never runs past the request's time limit; when every attempt fails, the reason says how many were made (for example "the TLS handshake with the server did not complete after 4 attempts"). Certificate failures, HTTP errors, timeouts and non-read-only POSTs are not retried. `tests/unit/test_outbound_tls.py` fails on any `urlopen` without `context=`, or opener without `https_handler()`.

Some providers return reviewer or author names. By default, those names appear in the separate integration JSON. To pseudonymize them, add `--encrypt-developer-identities` to any `codespyglass integrate` provider command. CodeSpyglass prompts for a seed, replaces hosted reviewer/author names with seed-scoped `DEV-...` IDs, and writes an adjacent `<output-stem>.identities.enc.json` file for authorized decryption with `codespyglass decrypt-identities`. Treat that encrypted map as sensitive and store it separately from the seed. A provider's login/display name is the identity source, so identities are not automatically merged across providers or with local Git identities.

## Shared paging contract

`codespyglass.hosted_paging` holds the provider-neutral paging, page shrinking, throttling and stop-reason logic. GitHub delivery evidence (`insights/github_signals.py`), the GitHub pull-request and issue flow and the whole Azure DevOps path (the `--hosted azure-devops` pull-request and work-item flow in `insights/hosted.py`, the pipeline and policy groups in `insights/ado_pipelines.py`, and the `integrate` adapters `azure_devops_git`, `azure_devops_tfvc` and `azure_boards` through `integrations/azure_paging.py`) use it today; Jira, GitLab, Bitbucket and YouTrack still have their own fixed page loops and will move to it one provider at a time. Request and time budgets are shared too; see the shared budget contract below.

An adapter plugs in by passing a fetch callable to `read_pages`:

- `fetch(token, page_size) -> Page(rows, next_token, retry_after)`. The adapter builds the request (URL, authentication, query), parses the response and returns the page's rows and the token for the next page (a cursor, URL or offset; `None` ends the list). The first call gets `start`. `page_size` is the current size when the list has a `PageSize`, else `None`.
- A `PageCap` (the safety bound: `max_pages` pages at the initial size; a page read at a smaller size counts in proportion, so shrinking never shortens the list).
- Optionally a `PageSize(label, initial, minimum=5)` and a `classify(error)` that names a timeout (`timeout_cause(status=..., network=..., malformed=...)` covers HTTP 502/503/504, a connection that failed once made, no response within the request timeout, and a body that is not valid JSON). A timeout reported inside a successful body is raised by the adapter as `PageTimeout(cause)`.
- Optionally hooks: `before_request()` (a request or time budget; returns a stop reason to refuse the request), `after_page(page)` (the adapter's own end condition, such as reaching the start of its date window), `reserve(page)` (True when the provider's rate-limit reserve is reached), `stop_reason()` (a stop the adapter's own session recorded), a `Backoff` for throttled requests, and `errors`, the exception types that end the read as `error` instead of propagating.

The pager guarantees:

- Rows already read are kept whatever ends the list, and `PageResult` says how it ended: `rows`, `complete`, `stop`, `pages_read`, `page_size_used`, `retries`, `refused` (the stop prevented a request rather than following a page that was used) and `detail` (a sanitised message for `error`).
- A page that times out is asked for again at half the size, down to the floor, then kept at that size for the rest of the list; at the floor the read stops as `timeout`. Errors a smaller page cannot help propagate unchanged on the first attempt.
- A request the adapter raises as `Throttled(retry_after)` is retried only with a `Backoff`: it waits the provider's `Retry-After` (or 1 s, 2 s, 4 s, ... capped at `max_wait_seconds`), never longer than the cap, never past its `deadline`, and at most `max_retries` times, with no jitter. Without a `Backoff`, or once it gives up, the read stops as `rate_limited`, which is GitHub's behaviour today. A `retry_after` on a successful page is honoured the same way. The clock and sleeper are injectable, so tests never sleep.
- It opens no connections and keeps no response bodies; the adapter keeps every provider-specific rule (authentication, URLs, response parsing, GitHub's 10% rate-limit reserve arithmetic and its partial-reason wording).

Stop reasons (`StopReason`) are the strings written to `results.json` (for example `request_budget.stopped_by`): `complete`, `budget` (`--hosted-max-requests`), `time` (`--hosted-max-seconds`), `rate_limited`, `reserve`, `page_cap`, `timeout` and `error`. A session that has not stopped records `null`. An adapter may also return its own value from `after_page` (GitHub uses one for its workflow-run cap) and must turn every stop into a reason a reader can act on.

## Date-slice reading

Some hosted searches return at most a fixed number of results for one query and then end paging without an error (GitHub's filtered workflow-run list stops at 1,000). `codespyglass.hosted_slicing.read_slices` reads a whole date window past such a ceiling. GitHub's workflow runs (`_read_runs` in `insights/github_signals.py`) use it with a one-minute minimum slice (issue #35): whole days are asked for as `created=YYYY-MM-DD..YYYY-MM-DD` as before, and parts of a day as inclusive UTC timestamp ranges, `created=2026-12-15T13:00:00Z..2026-12-15T13:59:59Z` (`part.start` to `part.last_instant()`, one second before the slice's end; GitHub's [search date syntax](https://docs.github.com/en/search-github/getting-started-with-searching-on-github/understanding-the-search-syntax#query-for-dates), which the REST workflow-run `created` parameter refers to, accepts `THH:MM:SS` with `Z` and includes both ends). GitHub's `window.runs_total` adds up the slices' counts. Azure DevOps, Jira, GitLab, Bitbucket and YouTrack will adopt it with their provider work.

Azure DevOps, as an example of both kinds of provider:

- **Work items (a counted list with a ceiling).** WIQL `[System.CreatedDate] >= 'start' AND [System.CreatedDate] < 'end'` with `timePrecision=true` and `$top=20000` ([Query By Wiql](https://learn.microsoft.com/en-us/rest/api/azure/devops/wit/wiql/query-by-wiql?view=azure-devops-rest-7.1)); Azure DevOps returns at most 20,000 work items for a query ([object limits](https://learn.microsoft.com/en-us/azure/devops/organizations/settings/work/object-limits)). The id list's length is the slice's count; a slice that returns 20,000 ids is halved without reading its fields, down to one day. Field reads go through the pager in `workitemsbatch` batches of 200 (halved on a timeout).
- **Pull requests (no total, no documented ceiling).** `searchCriteria.minTime`/`searchCriteria.maxTime` with `searchCriteria.queryTimeRangeType=created` ([Get Pull Requests](https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-requests?view=azure-devops-rest-7.1): "If specified, filters pull requests that created/closed after/before this date based on the queryTimeRangeType specified"; the type "Defaults to Created if unset"). Inclusiveness is not documented, so each slice asks one second wider and keeps only rows created inside it. The slice bound is 1,000 rows (it keeps `$skip` shallow): the whole window is read first and halved if its pages reach 1,000; each later slice is first probed with `$top=1&$skip=1000` (counted-reader semantics: the probe answers "above the bound" without a total) and halved without being read when a row comes back. The minimum slice is one hour.
- Because every slice is read newest first and newer slices before older ones, the de-duplicated rows read (`seen`) always run without a gap from the oldest one read to the end of the window, so a stop keeps all of them; the coverage span is the oldest to the newest row read.

The algorithm is shared and deterministic: the whole window is asked for first; a slice whose match count is above the ceiling is halved, the newer half read first, by whole days while it is longer than a day, then by whole hours while it is longer than an hour (when the minimum slice divides an hour), then by the minimum slice. The minimum slice is one day by default; a provider whose filter accepts timestamps may pass one hour or one minute (`HOUR`, `MINUTE`, or any divisor of a day), so a day above the ceiling is split into hours, and with `MINUTE` an hour above it into minutes. A minimum slice still above the ceiling keeps the rows the provider returned and is listed in `truncated` with its count and rows read; it is never hidden.

An adapter supplies:

- `read(part, split_over, remaining) -> SliceRead(rows, count, stop)`: one slice's rows (newest first), the provider's match count for it (`None` when the provider cannot count; a slice that returns the ceiling or more rows is then treated as over it), and `stop`, `None` when the slice was read to its end, else what stopped it (a `StopReason` value or the adapter's own, passed through unchanged). `part` is a half-open UTC `Slice`; the adapter writes it in its own filter syntax, for example GitHub's inclusive `created=YYYY-MM-DD..YYYY-MM-DD` from `part.first_day` and `part.last_day`, or `part.start` and `part.last_instant()` for timestamp ranges. With `split_over` set the adapter may stop after the page that carries the count, since that slice will be halved; `remaining` is what `max_rows` still allows. A provider whose list has no total builds `read` with `counted_reader(count, fetch)`, and rows read with the shared pager convert with `from_pages(page_result, count)`.
- The ceiling, `identity(row)` (the de-duplication key; `None` drops the row) and `stamp(row)` (the row's creation time; a naive time is taken as UTC).
- Optionally `min_slice`, `max_rows` with `row_limit_stop` (GitHub's `--hosted-max-runs`), `before_slice()` (a budget check: a reason stops the read before the slice's request, for example `Budget.exhausted`) and `stop_reason()` (the reason for a `Stopped` the adapter raises without one).

Guarantees:

- Slices are half-open (`start <= t < stop`) in UTC, so neighbouring slices share no instant and leave no gap, whatever time zone the window or rows were given in; a day is always 24 hours.
- Rows are de-duplicated by identity. `rows` holds the newest contiguous span read in full, from `covered_from` to the window's end; `seen` every identified row read, including the first page of a slice that was then halved.
- Rows already read are kept whatever stops the reading. A slice the adapter stops part-way keeps its rows on whole minimum slices after its oldest row (the list is newest first, so those were read in full) and the reading ends; a `Stopped` raised by `read` keeps nothing of that slice. `unread` lists the slices, or parts of a slice, left unread, newest first.
- `SliceResult` also gives `outcomes` (every slice asked for, in request order, with its status: `read`, `split`, `truncated`, `interrupted` or `refused`), `stop` (`complete` or what ended the reading), `detail` (fixed text for a malformed answer, which ends the reading as `error`), `matched` (the sum of the counts of the slices not split, or `null` when any was unknown or part of the window is unread), `first_count` (the whole window's count) and `span`.
- Nothing here opens a connection, reads credentials or writes messages from response text; exceptions other than `Stopped` propagate so the adapter's own error handling is unchanged.

## Shared budget contract

`codespyglass.hosted_budget.Budget` is the provider-neutral request and time budget behind `--hosted-max-requests` and `--hosted-max-seconds`. It holds `max_requests`, `max_seconds`, an injectable `clock`, `started` (the clock reading when the hosted stage began), `used` and `stop` (the first `StopReason` recorded). Bounds are 1 to 50,000 requests and 1 to 86,400 seconds; the scan defaults are 2,000 and 900.

- **Per provider.** In `codespyglass scan --hosted`, GitHub and Azure DevOps each get their own request budget of `--hosted-max-requests`, reported separately as `github.request_budget` and `azure_devops.request_budget`; the time budget counts from the start of the hosted stage on one clock, so it bounds the stage as a whole. Within a provider, the pull-request/issue (or work-item) flow and the delivery-evidence groups share the budget. `--hosted-max-runs` stays GitHub-only: it caps the workflow runs read for statistics across GitHub's date slices. Azure DevOps pipeline runs are read as Analytics OData pages (or Build API pages) through the shared pager, bounded by the budgets and a 200-page safety bound per list, so there is no separate run cap. Azure DevOps throttling waits (`Retry-After`) use `Backoff` with the budget's clock and a deadline at the end of the time budget, so a wait never runs past `--hosted-max-seconds`; every retried request is taken from the request budget.
- **Before each HTTP request** the adapter calls `take(where)`: it returns `None` and spends one request, or returns the stop (`time` once the seconds have passed, else `budget` once every request is used) without making the request. A retried request is a request. After a response, `crossed()` records `budget` once the last request is spent, so that response is still used and the next request is refused (GitHub's behaviour). `halt(reason)` records a stop the adapter observed itself, such as a rate limit.
- **What a stop does.** Rows already read are kept. The list or group in progress is `partial` with a reason naming the budget ("Stopped by the request budget (2,000 requests, --hosted-max-requests)"); work never started is `skipped` (groups, projects) or, for a repository's flow, "Not read: the request budget (...) was used up before ... were read." (GitHub's wording) or "No pull requests or work items were read; stopped by the request budget (...)." (Azure DevOps, a window-coverage sentence; see below). `request_budget` records `max_requests`, `used`, `stopped_by` and `max_seconds`, plus GitHub's `max_runs`, `rate_limit_reserve` and `lowest_rate_limit_remaining`, which are `null` for other providers.
- **Progress.** `report_progress(where)` passes one line ("Azure DevOps: project 1, pipelines; 120 of 2,000 requests used, 31 of 900 seconds.") to the provider's progress callable at most every 30 seconds; the CLI prints it to standard error.
- GitHub keeps its own counters in `insights/github_signals.py` (they also track the rate-limit reserve and the flow's requests) and uses this module's wording and 30-second interval, so its output is unchanged.

The `integrate` adapters (GitLab, Bitbucket Cloud, Azure DevOps Git and TFVC, Azure Boards, Jira Cloud and YouTrack) accept an optional budget through `IntegrationConfig.budget` and the `--hosted-max-requests N` / `--hosted-max-seconds N` options of each `codespyglass integrate` subcommand (the GitHub `integrate` command does not take them yet). Without either option there is no budget and behaviour is unchanged: the 20-page cap (for the Azure DevOps Git, TFVC and Azure Boards adapters, a 1,000-page safety bound and, for Boards, 200,000 work items) and 15-second request timeout bound the read. With one, each request of the adapter's page loops is taken from the budget first; once it is spent the result is `partial`, keeps the evidence already read (GitLab, as before, keeps no merge requests when its first list is cut short) and its `message` is the coverage sentence, for example "Read 100 Jira issues over 12 of 31 days (2026-01-20 to 2026-01-31); the provider did not report a total; stopped by the request budget (N requests, --hosted-max-requests)." (or the time budget). An option given alone leaves the other at its ceiling.

## Window coverage

`codespyglass.hosted_coverage` reports how much of its window a hosted list read, in one shape for every provider, so a partial result is never mistaken for a complete one. Each list read gets one record; a result carries them as its `coverage` array (schema: [`schemas/hosted-coverage-v1.schema.json`](../schemas/hosted-coverage-v1.schema.json)).

| Field | Meaning |
|---|---|
| `noun` | what the list holds, plural ("pull requests", "workflow runs", "Jira issues") |
| `state` | `complete`, `partial`, `not_read` (a stop or refusal before any row was read) or `unavailable` (the provider could not be read at all: no credential, an invalid target, a refused or failed request) |
| `window` | `{from, to, days}`: the dates asked for, or `null` when the list has no date window (the pull-request and issue flow reads the newest records) |
| `matched` | the provider's total for the window, or `null` when it did not report one |
| `read` | the rows read (kept for the window) |
| `covered_from`, `covered_to`, `covered_days` | the span actually read, or `null` when it is not known |
| `stop` | what ended the read early: a `StopReason` value (`budget`, `time`, `rate_limited`, `reserve`, `page_cap`, `timeout`, `error`) or `row_limit` (a result cap such as `--hosted-max-runs` or a WIQL `$top`); `null` when nothing stopped it |
| `limit` | the stop's number (pages, requests, seconds or rows) when known |
| `sentence` | the record in one sentence, built by `describe(record, noun)` |

States stay distinct and none of them is a zero: `complete` means no stop and every matched row read; `partial` means rows were read and either a stop ended the list or fewer rows than `matched` came back (for example a minute above GitHub's per-query limit); `not_read` and `unavailable` have no measurement, so a report must not grade them as an empty window.

Wording rules (`describe`, deterministic, numbers with thousands separators, singular for one):

- partial: "Read 1,200 of 3,400 pull requests over 90 of 365 days (2026-09-21 to 2026-12-19); stopped by the request budget (2,000 requests, --hosted-max-requests)." Without a total: "Read 2,000 Jira issues ...; the provider did not report a total; stopped by the configured 20-page limit." Without a known span the window is named instead ("in the 365-day window (...)"); without a stop but short of the total: "...; the provider returned fewer than it reported."
- not read: "No pull requests were read for the 365-day window (...); stopped by the time budget (900 seconds, --hosted-max-seconds)."
- complete: "Read 3,400 pull requests in the 365-day window (...); the read was complete." (or "No issues were found ...").
- unavailable: "GitLab merge requests and issues were unavailable; nothing was read."
- Stops read: "the request budget (N requests, --hosted-max-requests)", "the time budget (N seconds, --hosted-max-seconds)", "the API rate limit", "the rate-limit reserve", "the configured N-page limit", "timeouts at the smallest page size", "the result cap of N <noun>", "an error". The sentence holds only numbers, dates, the noun and these phrases; no response text.

How an adapter fills it: build the record with `coverage(read, window=..., matched=..., covered_from=..., covered_to=..., stop=..., limit=...)` (the state follows from the counts and stop), or from the shared pieces: `from_pages(page_result, ...)` for a list read with `read_pages`, `from_slices(slice_result)` for a window read with `read_slices` (its `matched`, `span` and stop; truncated slices leave it partial), and `from_budget(budget, read, ...)` for a budget stop. `Window.times(since, until)` turns an adapter's collection window into dates; `span_of(stamps, window, stopped=..., newest_first=...)` derives the span from the rows' dates (a stopped newest-first list covers its oldest row to the window's end; a list in no known order covers no known span). The `integrate` adapters use `integrations.base.finish(...)`, which records the list's coverage and, for a stopped list, makes the sentence the result's `message` (an error keeps its own sanitised message). `record.record(noun)` gives the JSON entry.

Where it appears: on each `insights.hosted.repositories[]` entry (pull requests and issues or work items), on the pipelines group of each `insights.hosted.github.repositories[]` and `insights.hosted.azure_devops.projects[]` entry (workflow or pipeline runs), and on every `codespyglass integrate` result (a skipped or failed result has one `unavailable` record). GitHub's existing fields and wording are unchanged; Azure DevOps and the `integrate` adapters use the sentence as their partial reason or message in place of the old page-cap, rate-limit and budget texts. The executive brief in `report.html` and `report.md` lists every record that is partial, not read or unavailable as "<Noun> (<provider>, <repository or project>) <state>: <sentence>". Results written before `coverage` render as before.

## Product matrix

| Product | Repository management / source control | Issues / planning | Initial evidence | Status |
|---|---|---|---|---|
| GitHub | GitHub repositories and pull requests | GitHub Issues | PRs, review events/reviewer logins, issues | Implemented; explicit `owner/repository`, `GITHUB_TOKEN`, read-only API calls |
| GitLab | GitLab projects and merge requests | GitLab Issues | MRs, approvals/reviews, issues | Implemented; explicit project path, `GITLAB_TOKEN` with `read_api` scope, configurable HTTPS origin |
| Bitbucket Cloud | Bitbucket repositories and pull requests | Native issue tracker removed | PRs, reviewer states | Implemented for PRs; explicit workspace/repository and `BITBUCKET_TOKEN` |
| Azure DevOps Git | Azure Repos Git repositories and pull requests | Azure Boards work items | PRs/reviews | Implemented; explicit organization/project/repository, `ADO_TOKEN` with Code (read) scope |
| Azure DevOps TFVC / legacy TFS | TFVC source control and collection/project services | Azure Boards or legacy work items | Changeset IDs and timestamps | Implemented for Azure DevOps Services and Server API 7.1 (Server 2022.1+); older TFS REST API versions are not supported |
| Jira Cloud | Not a source-control host | Jira projects/issues | Issue type, state, created/updated timestamps | Implemented; explicit site/project key, `JIRA_EMAIL` and `JIRA_API_TOKEN` |
| GitHub Issues | GitHub project issue service | Issues | Issues, labels, state/activity | Covered by GitHub adapter |
| Azure Boards | Azure DevOps Boards | Work items | Work-item type, state, created/changed dates | Implemented as a distinct adapter using `ADO_TOKEN` with Work Items (read) scope |
| YouTrack | Not a source-control host | YouTrack projects/issues | Issue key, state, created/updated timestamps | Implemented; explicit site/project, `YOUTRACK_TOKEN` |
| Jira Data Center / Server | Not a source-control host | Jira projects/issues | Issues and activity | Not implemented; API/auth differs from Cloud |
| Jira Service Management | Not a source-control host | Service projects/requests | Request lifecycle when specifically selected | Deferred; separate from Jira Software issue capability |

This matrix treats the requested product options as overlapping products, not interchangeable repositories. GitHub Issues and Azure Boards may share an organization with source control, but their permissions and data surfaces remain distinct. Product-level coverage is not claimed until its adapter and tests are implemented. Bitbucket Cloud's native issue tracker API was removed in August 2026, so this provider now covers pull requests only.

## GitHub initial adapter

Example:

```shell
export GITHUB_TOKEN=... # use a fine-grained token scoped to the selected repository, read-only for Pull requests and Issues
codespyglass integrate github owner/repository --since 2026-01-01 --until 2026-12-31 --output hosted/github.json
```

The command requires one explicit repository and the environment token. It reads pull requests, their review events, and issues through GitHub's REST API. Pagination follows the API's `Link` header, capped at 20 pages with 100 records per page; each HTTP request times out after 15 seconds and response bodies are capped at 5 MiB. Records are filtered to the selected date window. Review logins, submitted states, and the latest review timestamp are retained; review comments and bodies are not fetched. No write or mutation endpoints are called. HTTP errors, inaccessible/deleted resources, rate limits, invalid responses, and truncated scans produce a partial result with a generic message; collected local analysis remains separate and usable.

Use a fine-grained token limited to the selected repository with read access to Pull requests and Issues. These are the permissions documented for the relevant read endpoints; do not grant write access. See GitHub's [fine-grained token permission matrix](https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens), [pull request review endpoint](https://docs.github.com/en/rest/pulls/reviews), and [pagination guidance](https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api).

GitHub user logins returned by the host are present in this integration artifact to support reviewer distribution. Store and share it with the same care as the encrypted developer mapping or other personnel-level evidence. Token values and API error bodies are never written to it.

## GitLab initial adapter

```shell
export GITLAB_TOKEN=... # use a project access token with read_api scope, scoped to the selected project
codespyglass integrate gitlab group/subgroup/project --since 2026-01-01 --until 2026-12-31 --output hosted/gitlab.json
```

For GitLab Self-Managed or Dedicated, pass an HTTPS origin with `--host`. The adapter requests merge requests, merge request approval records, and project issues. It reads no source code and invokes only `GET` endpoints. Pagination follows same-origin `Link` URLs and is capped at 20 pages; request timeout and response-size limits match the GitHub adapter. Results include merge request and issue state/dates and approver usernames/timestamps. `read_api` grants API read access; it is broader than a per-endpoint fine-grained permission, so prefer a project access token scoped to only the selected project. Do not use GitLab's `api` scope, which grants read/write API access.

Consult GitLab's [REST API pagination documentation](https://docs.gitlab.com/api/rest/), [merge requests API](https://docs.gitlab.com/api/merge_requests/), [issues API](https://docs.gitlab.com/api/issues/), [merge request approvals API](https://docs.gitlab.com/api/merge_request_approvals/), and [token scope documentation](https://docs.gitlab.com/security/tokens/access_token_scopes/) when granting access.

## Azure DevOps Git initial adapter

```shell
export ADO_TOKEN=... # use a PAT scoped to Code (read) for the selected repository
codespyglass integrate azure-devops-git ORGANIZATION PROJECT REPOSITORY --since 2026-01-01 --until 2026-12-31 --output hosted/azure-devops-git.json
```

The adapter reads pull requests and reviewer votes from Azure Repos Git using REST API 7.1. It requires the organization, project, and repository separately and does not enumerate repositories. The PAT is sent only in an HTTP Authorization header; never pass it as a CLI argument. Microsoft's current guidance prefers Microsoft Entra tokens for supported tools; this initial adapter accepts an organization-scoped PAT as a one-time local integration credential, with the minimum Code (read) scope and shortest practical lifetime. Microsoft states global PATs stop working on December 1, 2026, so use organization-scoped tokens. Only read endpoints are called. Collection uses `$skip`/`$top` pages of 100 through the shared pager, a 15-second request timeout and a 5 MiB response cap; with `--since`/`--until` the window is also sent as `searchCriteria.minTime`/`maxTime` with `searchCriteria.queryTimeRangeType=created` (one second wider, then applied again locally). A page that times out or gets HTTP 502/503/504 is asked again at half the size, HTTP 429 is retried after its `Retry-After` (or 1, 2 and 4 seconds) at most three times before the result is `partial`, and the old 20-page maximum is replaced by the budget options and a 1,000-page safety bound. Azure DevOps Git has no issue collection capability in this adapter; Azure Boards remains a separate provider. TFVC and legacy TFS are also separate and are not covered by Azure DevOps Git support.

The token is read from `ADO_TOKEN`. Setup steps for a PAT or the Azure CLI are in the [Azure DevOps setup guide](EXECUTIVE_BRIEF.md#azure-devops-setup-guide).

Use a least-privilege token with Code (read) permission for the selected repository. See Microsoft's [Get Pull Requests API](https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-requests?view=azure-devops-rest-7.1), [Pull Request Reviewers API](https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-request-reviewers/list?view=azure-devops-rest-7.1), and [PAT authentication guidance](https://learn.microsoft.com/en-us/azure/devops/organizations/accounts/use-personal-access-tokens-to-authenticate?view=vsts).

## Azure DevOps TFVC initial adapter

```shell
export ADO_TOKEN=... # use a token with Code (read) permission
codespyglass integrate azure-devops-tfvc ORGANIZATION PROJECT --since 2026-01-01 --until 2026-12-31 --output hosted/tfvc.json
# For Azure DevOps Server, pass its collection URL; use '-' for ORGANIZATION.
codespyglass integrate azure-devops-tfvc - PROJECT --host https://tfs.example.com/tfs/DefaultCollection --output hosted/tfvc.json
```

The adapter queries only TFVC changesets in the explicit project and retains their changeset IDs and timestamps. The API response can contain author identities and check-in comments; CodeSpyglass discards these fields and does not serialize them. It does not request changeset file lists or source file contents. UTC date bounds are sent to the API and applied again locally. Pages of 100 records go through the shared pager (smaller pages after a timeout or HTTP 502/503/504, HTTP 429 retried after `Retry-After` at most three times), bounded by the budget options and a 1,000-page safety bound, with the same 15-second timeout and 5 MiB response cap used by the other adapters. No source files are downloaded.

This adapter uses REST API 7.1. It supports Azure DevOps Services and Azure DevOps Server 2022.1 or later; older Azure DevOps Server/TFS releases require earlier REST API versions and are not covered. For Server, `--host` is the HTTPS collection URL (for example, `/tfs/DefaultCollection`). Use a Code (read) credential, keep it in `ADO_TOKEN`, and do not grant write scopes. See Microsoft's [TFVC Changesets API](https://learn.microsoft.com/en-us/rest/api/azure/devops/tfvc/changesets/get-changesets?view=azure-devops-rest-7.1), [TFVC API permission scope](https://learn.microsoft.com/en-us/rest/api/azure/devops/tfvc/items/list?view=azure-devops-rest-7.1), and [REST API/server version mapping](https://learn.microsoft.com/en-us/rest/api/azure/devops/?view=azure-devops-rest-7.2).

## Azure Boards initial adapter

```shell
export ADO_TOKEN=... # use an organization-scoped token with Work Items (read) permission
codespyglass integrate azure-boards ORGANIZATION PROJECT --since 2026-01-01 --until 2026-12-31 --output hosted/azure-boards.json
```

Azure Boards is a separate Work Item Tracking adapter, not an extension of Azure Repos Git. It runs a fixed, read-only WIQL query scoped to the selected project and optional created-date window, then requests only work item ID, type, state, created date, and changed date. Titles, descriptions, comments, and assignee identities are omitted. WIQL is a `POST` query operation but does not modify work items; details are fetched only through `GET`. The window (the `--since`/`--until` window, else all history up to now) is read in `[System.CreatedDate]` slices with `timePrecision=true`: a slice whose query returns 20,000 ids (Azure DevOps's per-query limit) is halved, newer half first, down to one day, so a window above any one query's limit is read in full and its `matched` total is known. Details are fetched in batches of 200, matching the API's batch limit (halved after a timeout). HTTP 429 is retried after `Retry-After` at most three times. Timeout and response-size limits match other adapters. A day still above 20,000 work items (the result cap), the 200,000-work-item safety bound, a budget stop or a partial batch response yields a partial result.

Grant the minimum Work Items (read) scope; do not use write scopes. See Microsoft's [Query By WIQL API](https://learn.microsoft.com/en-us/rest/api/azure/devops/wit/wiql/query-by-wiql?view=azure-devops-rest-7.1), [Work Items List API](https://learn.microsoft.com/en-us/rest/api/azure/devops/wit/work-items/list?view=azure-devops-rest-7.1), and [PAT authentication guidance](https://learn.microsoft.com/en-us/azure/devops/organizations/accounts/use-personal-access-tokens-to-authenticate?view=vsts).

## Jira Cloud initial adapter

```shell
export JIRA_EMAIL=analyst@example.com
export JIRA_API_TOKEN=...
codespyglass integrate jira https://example.atlassian.net PROJECT --since 2026-01-01 --until 2026-12-31 --output hosted/jira.json
```

The adapter targets Jira Cloud only. It requires an explicit HTTPS site origin and project key, uses the enhanced JQL issue search endpoint with continuation-token pagination, and reads only issue key, type, status, created date, and updated date. Titles, descriptions, comments, and user identities are not requested. The whole window is read in date slices (see "Jira Cloud high-volume reading" below); each response is limited to 5 MiB, with a 15-second timeout. Jira Data Center/Server and Jira Service Management-specific request workflows are not included.

Jira Cloud search requires Browse Projects and permission to view each issue under issue-level security. For OAuth integrations, Atlassian documents `read:jira-work` as the recommended classic read scope. This local adapter uses Atlassian account email plus API token via HTTP Basic authentication; keep both in environment variables and do not pass them as arguments. See Atlassian's [enhanced JQL issue search](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/), [Basic auth guidance](https://developer.atlassian.com/cloud/jira/service-desk/basic-auth-for-rest-apis/), and [security guidance](https://developer.atlassian.com/cloud/jira/platform/security-overview/). For production or broadly distributed integrations, prefer a registered OAuth 2.0 app over collecting individual users' API tokens.

### Jira Cloud high-volume reading

Issue #107 moved `integrations/jira.py` onto the shared pager, budgets, date slices and coverage records (it reuses the provider-neutral pieces of `integrations/azure_paging.py`). The former fixed cap of 20 pages of 100 issues (2,000 issues), which silently reported larger windows from their newest 2,000 issues, is gone.

- **Slices.** The window (`--since`/`--until`, else all history from 2000-01-01 up to now) is read newest first as `project = "KEY" AND created >= <ms> AND created < <ms> ORDER BY created DESC`. The bounds are epoch milliseconds: JQL reads an unquoted number as "milliseconds after epoch", while quoted dates (`"yyyy-MM-dd HH:mm"`) are minute-precision and "relative to your configured time zone", which would shift slice edges by the API user's offset ([JQL fields: Created](https://support.atlassian.com/jira-software-cloud/docs/jql-fields/)). Slices are half-open, so neighbouring slices share no instant; issues are also de-duplicated by key and kept only when created inside their slice and the window.
- **Counts.** Before a slice that can still be halved, the adapter asks `POST /rest/api/3/search/approximate-count` with `{"jql": ...}`, which Atlassian describes as "an estimated count of the issues that match the JQL" and answers as `{"count": N}` ([Count issues using JQL](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/#api-rest-api-3-search-approximate-count-post)). A slice counted above 2,000 issues is halved (by days, then hours, then minutes, newer half first) without being read. Without a count (the request failed for a reason other than a stop), a slice is read until it passes 2,000 issues and then halved. A one-minute slice is read in full whatever its size. The count is a `POST` query; it changes nothing.
- **Pages inside a slice** use `GET /rest/api/3/search/jql` with `fields=created,updated,status,issuetype`, `maxResults=100` and Jira's `nextPageToken` ([enhanced JQL search](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/#api-rest-api-3-search-jql-get): the token "is not included in the response for the last page"; `maxResults` returns at most 5,000 and the API "may return fewer items per page"; the response carries `isLast` and no total). A missing or empty token, or `isLast: true`, ends the slice. A token that is not text, is longer than 8,192 characters, is not printable ASCII, or repeats the token just sent (which would read the same page again) ends the read as `error` with "Jira returned an unusable page token; the issues read so far are kept." The token is never written to output.
- **Throttling and timeouts.** Jira Cloud answers rate limits with HTTP 429 and a `Retry-After` in seconds ([rate limiting](https://developer.atlassian.com/cloud/jira/platform/rate-limiting/)). The adapter waits `Retry-After` (else 1 s, 2 s, 4 s), at most three times, never more than 60 s a wait and never past `--hosted-max-seconds`, then stops as `rate_limited`. A timeout, a connection that failed once made, HTTP 502/503/504 or an invalid JSON body asks the page again at half `maxResults`, down to 5; at 5 the read stops as `timeout`.
- **Budgets.** Every request, the count and each retry included, is taken from `--hosted-max-requests` / `--hosted-max-seconds` first. A small window therefore uses one more request than before (its count).
- **Safety bounds** (without a budget these and the request timeout are the only limits): 1,000 pages a slice (`page_cap`, "the configured 1,000-page limit") and 200,000 issues in all (`row_limit`, "the result cap of 200,000 Jira issues").
- **Coverage.** One record per read: `window`; `matched` (a complete read: the exact sum of the slices read; a stopped read: Jira's approximate count for the whole window, when it gave one not below the issues read, else `null`); `read`; the span read (oldest issue kept to the window's end); and `stop`. A stopped read keeps every issue already read, and its `message` is the coverage sentence ("Read 200 of 300 Jira issues over ...; stopped by the request budget (3 requests, --hosted-max-requests).") except for an `error`, which keeps the adapter's sanitised message.

No live Jira Cloud site was used to check this behaviour; the tests (`tests/unit/test_jira_high_volume.py`) use a fake transport that honours the JQL bounds, `maxResults` and `nextPageToken`.

## Bitbucket Cloud initial adapter

```shell
export BITBUCKET_TOKEN=... # use a repository access token with read:pullrequest:bitbucket
codespyglass integrate bitbucket-cloud WORKSPACE REPOSITORY --since 2026-01-01 --until 2026-12-31 --output hosted/bitbucket.json
```

The adapter reads pull requests, reviewer nicknames, and approval state from one explicit Bitbucket Cloud workspace/repository pair. It uses the current Bearer API-token authentication, follows the API's `next` continuation URLs only on `api.bitbucket.org`, and applies 20-page, 100-item, 5 MiB response, and 15-second request limits. It requests a partial response containing only fields needed for the normalized evidence. The endpoint is read-only; no PR comments, approvals, merges, or issue mutations are performed. Data Center is not supported by this Cloud adapter.

Grant `read:pullrequest:bitbucket`; Atlassian documents that this scope allows viewing PRs and does not imply repository read access. This permission may also allow commenting, so the credential is not technically GET-only even though CodeSpyglass invokes only GET endpoints. Prefer a repository-scoped token, restrict its creation and storage to this integration, and do not reuse it for other tools. Atlassian removed Bitbucket Cloud's native issue-tracker endpoints on August 20, 2026; use the separate Jira Cloud adapter for issues. See the [pull request REST API](https://developer.atlassian.com/cloud/bitbucket/rest/api-group-pullrequests/), [API-token permissions](https://support.atlassian.com/bitbucket-cloud/docs/api-token-permissions/), [pagination guidance](https://developer.atlassian.com/cloud/bitbucket/rest/), and [Cloud REST API changelog](https://developer.atlassian.com/cloud/bitbucket/changelog/).

## YouTrack initial adapter

```shell
export YOUTRACK_TOKEN=... # use a permanent token with issue read access for the selected project
codespyglass integrate youtrack https://youtrack.example.com/youtrack PROJECT --since 2026-01-01 --until 2026-12-31 --output hosted/youtrack.json
```

Pass the YouTrack base URL, including a deployment path if present, and one explicit project short name. The adapter uses the REST `/api/issues` endpoint with Bearer authentication. It requests only issue key, created/updated timestamps, and the State custom field; summaries, descriptions, comments, and user identities are omitted. Created timestamps are Unix milliseconds and are filtered locally against the UTC window. Request timeout (15 seconds) and response-size cap (5 MiB) match the other adapters. The collector makes GET requests only and writes a separate JSON artifact.

### YouTrack paging, throttling, date slices and coverage

YouTrack uses the shared pager, budgets, date-slice reader and coverage record (issue #110):

- **Date slices.** The window (`--since`/`--until`, else all history from 2000-01-01 up to now) is read in creation-date slices with the query `project: {KEY} created: <from> .. <to> sort by: created desc`, newest slice first, each slice paged with `$skip`/`$top` (100 per page). YouTrack's search syntax takes `YYYY-MM-DDTHH:MM:SS` values and its `..` ranges include both bounds; the time zone of an explicit query date is not documented (relative dates use the user's profile time zone), so each slice query is widened by 14 hours either side and issues are kept for the slice by their UTC `created` milliseconds. Because the list is sorted by `created desc`, a slice's pages end at the first issue created before it, and the issues read always run without a gap from the oldest one to the window's end.
- **Slice bound and safety bounds.** A slice holding 1,000 issues is halved, newer half first, by days, then hours (minimum one hour); an hour that still holds 1,000 keeps them and is reported as a result cap ("the result cap of 1,000 YouTrack issues"). The old 20-page maximum (2,000 issues) is replaced by the budget options plus two safety bounds: 100 pages per slice (the newer issues a widened query returns first included) and 200,000 issues per read. Without `--hosted-max-requests`/`--hosted-max-seconds`, behaviour is otherwise unchanged.
- **Timeouts and throttling.** A page that times out, whose connection fails once made, that gets HTTP 502/503/504, or whose body is not valid JSON is asked again at half the `$top`, down to 5 (then the read stops as `timeout`); the smaller size is kept for the rest of the read. HTTP 429 is retried after its `Retry-After` (or 1, 2 and 4 seconds when absent) at most three times, never waiting more than 60 seconds or past the time budget, before the read stops as `rate_limited`. Every request, a retry included, is taken from the request budget. JetBrains does not document a REST rate limit or `Retry-After` for YouTrack, so this follows the shared contract.
- **Totals and coverage.** `/api/issues` returns no total. The count endpoint `/api/issuesGetter/count` is a `POST` that may answer `-1` while YouTrack is still counting, so it is not used (the adapter stays GET-only) and the coverage record's `matched` is `null`: a stopped read says "the provider did not report a total". The span read is the oldest issue read to the window's end; the `message` of a stopped read is the shared coverage sentence.

Sources: [issues API](https://www.jetbrains.com/help/youtrack/devportal/resource-api-issues.html) (`query`, `$top`, `$skip`, `customFields`; default order `sort by: updated desc` when the query has none), [pagination](https://www.jetbrains.com/help/youtrack/devportal/api-concept-pagination.html) (`$skip`/`$top`; 42 by default), [search query reference](https://www.jetbrains.com/help/youtrack/server/search-and-command-attributes.html) (`created:`, date and time formats, inclusive `..` ranges, `sort by:`), [issue count](https://www.jetbrains.com/help/youtrack/devportal/resource-api-issuesGetter-count.html) (`POST`, `-1` while counting) and [REST API troubleshooting](https://www.jetbrains.com/help/youtrack/devportal/api-troubleshooting.html) (no rate-limit guidance).

JetBrains recommends permanent tokens for REST API authorization; grant only the issue read permission necessary for the chosen project and keep the token in the environment rather than command arguments. See the [issues API](https://www.jetbrains.com/help/youtrack/devportal/resource-api-issues.html), [pagination guidance](https://www.jetbrains.com/help/youtrack/devportal/api-concept-pagination.html), [permanent token authentication](https://www.jetbrains.com/help/youtrack/devportal/authentication-with-permanent-token.html), and [API URL guidance](https://www.jetbrains.com/help/youtrack/devportal/api-url-and-endpoints.html).

## Future providers

Each added provider must document endpoint and permission scope, pagination/rate-limit behavior, normalized fields, identity handling, unavailable/deleted data behavior, and fixture provenance. Tests use synthetic responses with tokens and private project data removed. No provider uses live credentials in CI.
