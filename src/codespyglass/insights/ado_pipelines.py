"""Opt-in Azure DevOps delivery evidence that Git history and pull requests cannot show.

Six signal groups, each run once per Azure DevOps project and only with
`--hosted azure-devops`:

- branch-policies (Code Read): whether each default branch requires a build or a reviewer.
- pipelines (Build Read, Analytics Read): which pipelines run, and default-branch health.
- tests (Test Management Read, else Analytics Read): published test results per pipeline.
- approvals (Build Read): pending approvals and approval-gate waits in a small sample.
- deploys (Analytics Read): runs with a succeeded deploy-type task (an estimate).
- advanced-security (Advanced Security Read): enablement, then alert counts if enabled.

Responses are reduced in memory to counts, shares, durations and dates. Pipeline, branch,
repository, test and person names, variable values and file paths are never stored.
Endpoints, field names and quirks follow a read-only probe of a live organization on
2026-12-17 (see docs/EXECUTIVE_BRIEF.md).
"""

from __future__ import annotations

import time
import urllib.parse
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from statistics import median
from typing import Any

from codespyglass.hosted_budget import Budget
from codespyglass.hosted_coverage import Coverage, Window, coverage, describe, span_of
from codespyglass.hosted_paging import Page, PageCap, PageSize, Stopped, StopReason, read_pages
from codespyglass.insights.hosted import (
    AZURE_API,
    AZURE_CONTINUATION,
    AzureThrottle,
    AzureTransport,
    HostedError,
    HostedHttpError,
    HostedRateLimited,
    _azure_time,
    _time,
    azure_throttle,
    azure_timeout,
)
from codespyglass.insights.thresholds import Thresholds, default_thresholds

CONTRACT_VERSION = "1.0"
ANALYTICS_API = "https://analytics.dev.azure.com"
ADVSEC_API = "https://advsec.dev.azure.com"
ODATA_VERSION = "v4.0-preview"  # pipeline and test entity sets need v3.0-preview or later
API = "7.1"
PREVIEW_API = "7.1-preview.1"
ADVSEC_API_VERSION = "7.2-preview.1"
# Safety bounds only: the request and time budgets (--hosted-max-requests,
# --hosted-max-seconds) are the working limit. A list stops after MAX_PAGES pages (at its
# first page size) and pipelines are mapped for at most MAX_REPOSITORY_LOOKUPS repositories.
MAX_PAGES = 200
MAX_REPOSITORY_LOOKUPS = 1000
APPROVAL_SAMPLE = 10
MAX_ITEM_FAILURES = 2
WINDOW_DAYS = 365
RUNS_NOUN = "pipeline runs"

GROUPS = ("branch-policies", "pipelines", "tests", "approvals", "deploys", "advanced-security")
CODE = "Code (Read)"
BUILD = "Build (Read)"
ANALYTICS = "Analytics (Read)"
TEST = "Test Management (Read)"
ADVSEC = "Advanced Security (Read)"


@dataclass(frozen=True)
class GroupSpec:
    title: str
    scopes: tuple[str, ...]  # the first is needed; later ones add or replace data


GROUP_SPECS: dict[str, GroupSpec] = {
    "branch-policies": GroupSpec("Default-branch merge gates", (CODE,)),
    "pipelines": GroupSpec("Pipeline liveness and default-branch health", (BUILD, ANALYTICS)),
    "tests": GroupSpec("Published test results", (TEST, ANALYTICS)),
    "approvals": GroupSpec("Approval gate waits", (BUILD,)),
    "deploys": GroupSpec("Deploy cadence estimate", (ANALYTICS,)),
    "advanced-security": GroupSpec("Advanced Security enablement and alerts", (ADVSEC,)),
}

# Microsoft-catalogue policy type ids (identical in every organization).
_BUILD_POLICY = "0609b952-1397-4640-95ec-e00a01b2c241"
_REVIEWER_POLICY = "fa4e907d-c16b-4a4c-9dfa-4906e5d171dd"
# Microsoft-catalogue tasks that publish an application or infrastructure. A task name
# says nothing about the target environment, so deploy counts are an estimate.
DEPLOY_TASKS = (
    "AzureWebApp",
    "AzureRmWebAppDeployment",
    "AzureWebAppContainer",
    "AzureFunctionApp",
    "AzureFunctionAppContainer",
    "AzureStaticWebApp",
    "AzureContainerApps",
    "AzureSpringCloud",
    "AzureResourceManagerTemplateDeployment",
    "SqlAzureDacpacDeployment",
    "KubernetesManifest",
    "Kubernetes",
    "HelmDeploy",
    "ServiceFabricDeploy",
    "IISWebAppDeploymentOnMachineGroup",
    "FtpUpload",
)
_OUTCOMES = {"succeed": "succeeded", "succeeded": "succeeded", "failed": "failed",
             "canceled": "canceled", "cancelled": "canceled",
             "partiallysucceeded": "partially_succeeded"}  # fmt: skip


_STOPPED = (
    "Stopped: Azure DevOps rate-limited CodeSpyglass (HTTP 429 or Retry-After), so this group was "
    "not completed."
)


class _Stop(Exception):
    """Collection for this run stops (rate limit); earlier groups keep their data."""


@dataclass
class _Repo:
    identifier: str
    name: str  # casefolded, compared in memory only
    default_branch: str | None
    size: int | None
    disabled: bool
    floor: int = 0  # bytes below which a repository counts as empty or near empty

    @property
    def has_content(self) -> bool:
        return not self.disabled and bool(self.default_branch) and (self.size or 0) >= self.floor

    @property
    def may_hold_pipelines(self) -> bool:
        return not self.disabled and (self.size or 0) > 0


@dataclass
class _Session:
    """One credential's requests in this run: counts per group, hosts and throttling.

    With a `budget` (Azure DevOps's request and time budget, shared with the pull-request
    and work-item flow) every HTTP call, a retry included, takes one request from it; a
    refused call raises _Stop and records `cuts`. The response that uses up the request
    budget is still used. HTTP 429 and Retry-After are waited out by `throttle` (bounded, and
    never past the time budget); `throttled` is set only once it gives up.
    """

    authorization: str
    transport: AzureTransport
    verified: bool = False  # a required-scope call has succeeded with this credential
    counts: Counter[str] = field(default_factory=Counter)
    hosts: set[str] = field(default_factory=set)
    throttled: bool = False
    budget: Budget | None = None
    cuts: int = 0  # requests a budget stop refused
    label: str = ""  # the project being read, for progress lines
    throttle: AzureThrottle = field(default_factory=lambda: azure_throttle(None))

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    @property
    def budget_stop(self) -> str | None:
        """ "budget" or "time" once that budget stopped collection, else None."""
        return self.budget.budget_stop if self.budget is not None else None

    def out_of_budget(self) -> bool:
        """True when the request or time budget would refuse the next request."""
        if self.budget is None:
            return False
        reason = self.budget.exhausted()
        if reason is not None:
            self.budget.halt(reason)
        return self.budget_stop is not None

    def stop_phrase(self) -> str:
        return self.budget.phrase() if self.budget is not None else "the request budget"

    def give_up(self) -> _Stop:
        """Azure DevOps kept throttling after the waits: collection for this run stops."""
        self.throttled = True
        if self.budget is not None:
            self.budget.halt(StopReason.RATE_LIMITED)
        return _Stop()

    def get(self, group: str, url: str, *, retry: bool = True) -> Mapping[str, Any]:
        """One GET. `retry` asks one transient failure (5xx or no response) again; a paged
        list passes False and lets the shared pager ask a smaller page instead."""
        if self.throttled:
            raise _Stop
        if not self.throttle.settle():
            raise self.give_up()
        attempt = 0
        while True:
            if self.budget is not None and self.budget.take(f"{self.label}, {group}") is not None:
                self.cuts += 1
                raise _Stop
            self.hosts.add(urllib.parse.urlsplit(url).hostname or "")
            self.counts[group] += 1
            try:
                payload = self.transport("GET", url, None, self.authorization)
            except HostedRateLimited as error:
                attempt += 1
                if self.throttle.retry(attempt, error):
                    continue
                raise self.give_up() from None
            except HostedHttpError as error:
                if not (retry and error.transient):
                    raise
                # One transient failure (a 503 was seen live on the pull-request path) is retried.
                retry = False
                continue
            if self.budget is not None:
                self.budget.crossed()  # use this response, then stop
            self.throttle.note(payload)  # a Retry-After is waited out before the next request
            return payload

    def list_ends(self) -> bool:
        """A list ends after the page just read: throttled, or out of budget (which counts
        as a cut, because the rest of the list is not read)."""
        if self.throttled:
            return True
        if self.budget_stop is None:
            return False
        self.cuts += 1
        return True


def _q(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def _expression(text: str) -> str:
    """An OData $apply or $filter value, encoded as in the verified probe requests."""
    return urllib.parse.quote(text)


def _ref(name: object) -> str | None:
    """Branch names compare as refs/heads/<name>, case-insensitively."""
    if not isinstance(name, str) or not name.strip():
        return None
    text = name.strip()
    return (text if text.startswith("refs/") else f"refs/heads/{text}").casefold()


def _date_sk(value: object) -> date | None:
    if isinstance(value, int) and 19000101 <= value <= 29991231:
        try:
            return date(value // 10000, value // 100 % 100, value % 100)
        except ValueError:
            return None
    return None


def _sk(day: date) -> int:
    return day.year * 10000 + day.month * 100 + day.day


def _rows(payload: Mapping[str, Any], what: str) -> list[Mapping[str, Any]]:
    value = payload.get("value")
    if not isinstance(value, list):
        raise HostedError(f"Azure DevOps returned an unexpected {what} response.")
    return [row for row in value if isinstance(row, dict)]


_ListRead = tuple[list[Mapping[str, Any]], bool, str | None]


def _page_get(session: _Session, group: str, url: str, *, retry: bool) -> Mapping[str, Any]:
    """One page of a list. A budget refusal, or a rate limit the waits did not clear, becomes
    the shared pager's stop, so the rows already read stay."""
    try:
        return session.get(group, url, retry=retry)
    except _Stop:
        if session.throttled:
            raise Stopped(StopReason.RATE_LIMITED) from None
        if session.budget_stop is not None:
            raise Stopped(session.budget_stop) from None
        raise


def _read_list(
    session: _Session,
    group: str,
    what: str,
    fetch: Callable[[Any, int | None], Page],
    first: Any,
    page_size: PageSize | None,
) -> _ListRead:
    """A list read through the shared pager: its rows, whether it was read to its end and the
    stop that ended it otherwise. A budget stop before any row was read raises _Stop, as does
    a rate limit; timeouts at the smallest page size before any row raise HostedHttpError."""

    def ends(_page: Page) -> str | None:
        return session.budget_stop if session.list_ends() else None

    result = read_pages(
        fetch, start=first, page_size=page_size,
        cap=PageCap(MAX_PAGES, page_size.initial if page_size else None),
        classify=azure_timeout, after_page=ends,
    )  # fmt: skip
    if result.refused and not result.rows:
        raise _Stop
    if result.stop == StopReason.TIMEOUT and not result.rows:
        raise HostedHttpError(f"Azure DevOps timed out on the {what} list at its smallest page.")
    if result.stop == StopReason.TIMEOUT:
        session.cuts += 1  # the rest of the list was not read
    return result.rows, result.complete, None if result.complete else result.stop


def _paged(
    session: _Session, group: str, url: str, what: str, *, top: int, top_name: str = "$top"
) -> _ListRead:
    """REST pages linked by the x-ms-continuationtoken header (absent on the last page);
    `top` rows a page, halved after a timeout or 5xx."""

    def fetch(token: Any, size: int | None) -> Page:
        page = f"{url}&{top_name}={size or top}" + (
            f"&continuationToken={_q(token)}" if token else ""
        )
        payload = _page_get(session, group, page, retry=False)
        raw = payload.get(AZURE_CONTINUATION)
        return Page(_rows(payload, what), raw if isinstance(raw, str) and raw else None)

    return _read_list(session, group, what, fetch, None, PageSize(what, top))


def _odata(session: _Session, group: str, url: str, what: str) -> _ListRead:
    """Analytics pages linked by @odata.nextLink, which must stay on the Analytics host. The
    service sets the page size, so a page that fails is asked once more, not smaller."""

    def fetch(link: Any, _size: int | None) -> Page:
        payload = _page_get(session, group, str(link), retry=True)
        nxt = payload.get("@odata.nextLink")
        valid = isinstance(nxt, str) and nxt.startswith(ANALYTICS_API + "/")
        return Page(_rows(payload, what), nxt if valid else None)

    return _read_list(session, group, what, fetch, url, None)


def _days_between(start: datetime | None, end: datetime | None) -> float | None:
    if start is None or end is None or end < start:
        return None
    return (end - start).total_seconds() / 86400


def _stats(values: Sequence[float], digits: int = 1) -> dict[str, float | int | None]:
    ordered = sorted(values)
    return {
        "count": len(ordered),
        "median": round(median(ordered), digits) if ordered else None,
        "max": round(ordered[-1], digits) if ordered else None,
    }


def _share(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def _outcome(value: object) -> str:
    return _OUTCOMES.get(str(value).replace(" ", "").casefold(), "other")


@dataclass
class _Project:
    """Shared, per-project state; never mixed with another project's data."""

    organization: str
    project: str
    label: str
    session: _Session
    now: datetime
    thresholds: Thresholds
    repositories: list[_Repo] = field(default_factory=list)
    definitions: dict[int, bool] = field(default_factory=dict)  # id -> enabled
    latest_run: dict[int, date] = field(default_factory=dict)  # id -> newest run the API keeps
    definition_repo: dict[int, str] = field(default_factory=dict)  # id -> repository id
    run_outcomes: dict[int, tuple[int, str]] = field(
        default_factory=dict
    )  # run -> (pipeline, outcome)
    analytics_denied: bool = False
    _build_runs: list[Mapping[str, Any]] | None = None
    build_runs_complete: bool = True
    build_runs_stop: str | None = None

    @property
    def base(self) -> str:
        return f"{AZURE_API}/{_q(self.organization)}/{_q(self.project)}/_apis"

    @property
    def analytics(self) -> str:
        return f"{ANALYTICS_API}/{_q(self.organization)}/{_q(self.project)}/_odata/{ODATA_VERSION}"

    @property
    def advsec(self) -> str:
        return f"{ADVSEC_API}/{_q(self.organization)}/{_q(self.project)}/_apis"

    def build_runs(self, group: str) -> list[Mapping[str, Any]]:
        """Runs the Build API still retains, newest queued first; fetched once."""
        if self._build_runs is None:
            url = f"{self.base}/build/builds?api-version={API}&queryOrder=queueTimeDescending"
            rows, complete, stop = _paged(self.session, group, url, "pipeline run", top=200)
            self._build_runs, self.build_runs_complete = rows, complete
            self.build_runs_stop = stop
        return self._build_runs


def _repositories(state: _Project) -> None:
    payload = state.session.get("repositories", f"{state.base}/git/repositories?api-version={API}")
    state.session.verified = True
    floor = state.thresholds.integer("merge_gates.min_repository_kb") * 1024
    for row in _rows(payload, "repository"):
        identifier, name = row.get("id"), row.get("name")
        if not isinstance(identifier, str) or not isinstance(name, str):
            continue
        size = row.get("size")
        state.repositories.append(
            _Repo(
                identifier.casefold(),
                name.casefold(),
                _ref(row.get("defaultBranch")),
                size if isinstance(size, int) else None,
                row.get("isDisabled") is True,
                floor,
            )
        )


# --- branch policies ---------------------------------------------------------------------


def policy_scope_covers(
    scope: Mapping[str, Any], repository: str, default_branch: str | None
) -> bool:
    """Whether one policy scope entry applies to a repository's default branch.

    A scope without repositoryId is project-wide; without refName it covers every branch.
    matchKind Exact compares whole refs, Prefix compares the start, and DefaultBranch
    targets each repository's default branch. Branch names may lack refs/heads/.
    """
    scoped = scope.get("repositoryId")
    if isinstance(scoped, str) and scoped and scoped.casefold() != repository:
        return False
    kind = str(scope.get("matchKind") or "").casefold()
    if kind == "defaultbranch":
        return default_branch is not None
    ref = _ref(scope.get("refName"))
    if ref is None:
        return default_branch is not None
    if default_branch is None:
        return False
    if kind == "prefix":
        return default_branch.startswith(ref)
    return default_branch == ref


def _policy_kind(row: Mapping[str, Any]) -> str | None:
    kind = row.get("type")
    identifier = str(kind.get("id") or "").casefold() if isinstance(kind, dict) else ""
    name = str(kind.get("displayName") or "").casefold() if isinstance(kind, dict) else ""
    if identifier == _BUILD_POLICY or name == "build":
        return "build"
    if identifier == _REVIEWER_POLICY or name == "minimum number of reviewers":
        return "reviewers"
    return None


def summarize_policies(
    configurations: Iterable[Mapping[str, Any]], repositories: Sequence[_Repo]
) -> dict[str, dict[str, Any]]:
    """Per repository id: does an enabled, blocking policy gate its default branch?"""
    result: dict[str, dict[str, Any]] = {
        repo.identifier: {"build": False, "reviewers": False, "minimum_approvers": None}
        for repo in repositories
    }
    for row in configurations:
        kind = _policy_kind(row)
        if kind is None or row.get("isEnabled") is not True or row.get("isDeleted") is True:
            continue
        if row.get("isBlocking") is not True:
            continue
        settings = row.get("settings")
        values: Mapping[str, Any] = settings if isinstance(settings, dict) else {}
        scopes = [s for s in values.get("scope") or [] if isinstance(s, dict)]
        approvers = values.get("minimumApproverCount")
        for repo in repositories:
            if not any(
                policy_scope_covers(s, repo.identifier, repo.default_branch) for s in scopes
            ):
                continue
            entry = result[repo.identifier]
            entry[kind] = True
            if kind == "reviewers" and isinstance(approvers, int):
                entry["minimum_approvers"] = max(approvers, entry["minimum_approvers"] or 0)
    return result


def _branch_policies(state: _Project) -> tuple[dict[str, Any], str | None]:
    url = f"{state.base}/policy/configurations?api-version={API}"
    rows, complete, _ = _paged(state.session, "branch-policies", url, "policy", top=100)
    per_repo = summarize_policies(rows, state.repositories)
    content = [repo for repo in state.repositories if repo.has_content]
    branched = [repo for repo in state.repositories if repo.default_branch and not repo.disabled]
    data = {
        "repositories": len(state.repositories),
        "repositories_with_content": len(content),
        "build_required": sum(per_repo[r.identifier]["build"] for r in content),
        "reviewers_required": sum(per_repo[r.identifier]["reviewers"] for r in content),
        "repositories_with_default_branch": len(branched),
        "build_required_any_size": sum(per_repo[r.identifier]["build"] for r in branched),
        "reviewers_required_any_size": sum(per_repo[r.identifier]["reviewers"] for r in branched),
        "configurations": len(rows),
        "per_repository": per_repo,
        "basis": "Configuration, not behaviour: an enabled, blocking Build policy or Minimum "
        "number of reviewers policy whose scope covers the repository's default branch. "
        "Policies on other branches do not count. Project-wide counts include only "
        "repositories with content: a default branch and at least "
        f"{state.thresholds.integer('merge_gates.min_repository_kb')} KB in Azure DevOps.",
    }
    return data, None if complete else "Only the first pages of policy configurations were read."


# --- pipelines -----------------------------------------------------------------------------


def _definitions(state: _Project) -> list[str]:
    # includeLatestBuilds keeps each definition's newest run even after retention removed the
    # rest (seen live: 15 of 16 enabled pipelines, some last run 600 days ago).
    url = f"{state.base}/build/definitions?api-version={API}&includeLatestBuilds=true"
    rows, complete, _ = _paged(state.session, "pipelines", url, "pipeline definition", top=200)
    for row in rows:
        if isinstance(row.get("id"), int):
            state.definitions[row["id"]] = str(row.get("queueStatus") or "enabled") == "enabled"
            latest = row.get("latestBuild")
            stamp = (
                _time(_azure_time(latest.get("finishTime") or latest.get("queueTime")))
                if isinstance(latest, dict)
                else None
            )
            if stamp is not None:
                state.latest_run[row["id"]] = stamp.date()
    notes = [] if complete else ["Only the first pages of pipeline definitions were read."]
    failures = 0
    candidates = [repo for repo in state.repositories if repo.may_hold_pipelines]
    lookups = candidates[:MAX_REPOSITORY_LOOKUPS]
    mapped_repositories = 0
    for repo in lookups:
        mapped = (
            f"{state.base}/build/definitions?api-version={API}&$top=200"
            f"&repositoryId={_q(repo.identifier)}&repositoryType=TfsGit"
        )
        try:
            payload = state.session.get("pipelines", mapped)
        except _Stop:
            if not mapped_repositories or state.session.throttled:
                raise
            if state.session.budget_stop is None:
                raise
            # The budget ended the lookups; the repositories already mapped stay.
            notes.append(
                f"Pipelines were mapped for {mapped_repositories:,} of {len(candidates):,} "
                "repositories."
            )
            return notes
        except HostedHttpError as error:
            if error.denied:
                raise
            failures += 1
            if failures >= MAX_ITEM_FAILURES:
                notes.append("Pipeline-to-repository lookups stopped after repeated failures.")
                break
            continue
        mapped_repositories += 1
        for row in _rows(payload, "pipeline definition"):
            if isinstance(row.get("id"), int):
                state.definition_repo[row["id"]] = repo.identifier
    if len(lookups) < len(candidates):
        notes.append(
            f"Pipelines were mapped for the first {MAX_REPOSITORY_LOOKUPS:,} repositories "
            "(the safety bound)."
        )
    if failures and failures < MAX_ITEM_FAILURES:
        notes.append(f"{failures} pipeline-to-repository lookup(s) failed and were skipped.")
    return notes


def _analytics_runs(
    state: _Project,
) -> tuple[list[dict[str, Any]], dict[int, date], bool, str | None]:
    """Default-window runs plus each pipeline's last completed day over all of Analytics;
    whether both lists were read to their end, and the stop that ended one otherwise."""
    start = (state.now - timedelta(days=WINDOW_DAYS)).date()
    last_url = (
        state.analytics
        + "/PipelineRuns?$apply="
        + _expression("groupby((PipelineId),aggregate(CompletedDateSK with max as LastSK))")
    )
    last_rows, last_complete, last_stop = _odata(
        state.session, "pipelines", last_url, "pipeline run"
    )
    last = {
        row["PipelineId"]: day
        for row in last_rows
        if isinstance(row.get("PipelineId"), int) and (day := _date_sk(row.get("LastSK")))
    }
    url = (
        f"{state.analytics}/PipelineRuns?$select=PipelineRunId,PipelineId,RunReason,RunOutcome,"
        "CompletedDate,CompletedDateSK,TotalDurationSeconds&$expand=Branch($select=BranchName)"
        f"&$filter={_expression(f'CompletedDateSK ge {_sk(start)}')}"
    )
    rows, complete, stop = _odata(state.session, "pipelines", url, "pipeline run")
    runs = []
    for row in rows:
        pipeline, run = row.get("PipelineId"), row.get("PipelineRunId")
        day = _date_sk(row.get("CompletedDateSK"))
        if not isinstance(pipeline, int) or not isinstance(run, int) or day is None:
            continue
        branch = row.get("Branch")
        outcome = _outcome(row.get("RunOutcome"))
        state.run_outcomes[run] = (pipeline, outcome)
        duration = row.get("TotalDurationSeconds")
        runs.append(
            {
                "pipeline": pipeline,
                "run": run,
                "outcome": outcome,
                "reason": str(row.get("RunReason") or "unknown"),
                "day": day,
                "completed": _time(row.get("CompletedDate"))
                or datetime(day.year, day.month, day.day, tzinfo=UTC),
                "branch": _ref(branch.get("BranchName")) if isinstance(branch, dict) else None,
                "seconds": duration if isinstance(duration, (int, float)) else None,
            }
        )
    return runs, last, complete and last_complete, stop or last_stop


def _build_api_runs(state: _Project) -> list[dict[str, Any]]:
    """Fallback rows from the retained Build API runs; each run names its own repository."""
    runs = []
    for row in state.build_runs("pipelines"):
        definition, repository = row.get("definition"), row.get("repository")
        pipeline = definition.get("id") if isinstance(definition, dict) else None
        finished = _time(_azure_time(row.get("finishTime")))
        if not isinstance(pipeline, int) or finished is None or not isinstance(row.get("id"), int):
            continue
        repo_id = repository.get("id") if isinstance(repository, dict) else None
        if isinstance(repo_id, str):
            state.definition_repo.setdefault(pipeline, repo_id.casefold())
        outcome = _outcome(row.get("result"))
        state.run_outcomes[row["id"]] = (pipeline, outcome)
        started = _time(_azure_time(row.get("startTime")))
        runs.append(
            {
                "pipeline": pipeline,
                "run": row["id"],
                "outcome": outcome,
                "reason": str(row.get("reason") or "unknown"),
                "day": finished.date(),
                "completed": finished,
                "branch": _ref(row.get("sourceBranch")),
                "seconds": (finished - started).total_seconds() if started else None,
            }
        )
    return runs


def summarize_default_branch(
    runs: Sequence[Mapping[str, Any]], default_branches: Mapping[int, str | None]
) -> dict[str, Any]:
    """Outcomes of runs on each pipeline's repository default branch, and recovery times."""
    on_default = [
        run
        for run in runs
        if run["branch"] is not None and default_branches.get(run["pipeline"]) == run["branch"]
    ]
    outcomes = Counter(run["outcome"] for run in on_default)
    months = Counter(run["day"].strftime("%Y-%m") for run in on_default)
    by_pipeline: dict[int, list[Mapping[str, Any]]] = {}
    for run in sorted(on_default, key=lambda r: (r["completed"], r["run"])):
        by_pipeline.setdefault(run["pipeline"], []).append(run)
    recovery: list[float] = []
    unrecovered: list[datetime] = []
    for sequence in by_pipeline.values():
        failed_at: datetime | None = None
        for run in sequence:
            if run["outcome"] == "failed" and failed_at is None:
                failed_at = run["completed"]
            elif run["outcome"] == "succeeded" and failed_at is not None:
                days = _days_between(failed_at, run["completed"])
                recovery.append(days if days is not None else 0.0)
                failed_at = None
        if failed_at is not None:
            unrecovered.append(failed_at)
    total = len(on_default)
    return {
        "runs": total,
        "pipelines": len(by_pipeline),
        "succeeded": outcomes["succeeded"],
        "failed": outcomes["failed"],
        "canceled": outcomes["canceled"],
        "partially_succeeded": outcomes["partially_succeeded"],
        "failed_share": _share(outcomes["failed"], total),
        "canceled_share": _share(outcomes["canceled"], total),
        "recovery_days": _stats(recovery, 2),
        "unrecovered_failures": len(unrecovered),
        "oldest_unrecovered": min(unrecovered).date().isoformat() if unrecovered else None,
        "months": [{"month": m, "runs": months[m]} for m in sorted(months)],
    }


def summarize_liveness(
    definitions: Mapping[int, bool],
    last_run: Mapping[int, date],
    today: date,
    silent_days: int,
    unchecked: int = 0,
) -> dict[str, Any]:
    """How recently each enabled pipeline last ran; never = no run in the source's history.

    `unchecked` pipelines have no known run because the lookup was cut short: they are
    unknown, so they are neither silent nor never run.
    """
    enabled = [pipeline for pipeline, on in definitions.items() if on]
    ages = {p: (today - last_run[p]).days for p in enabled if p in last_run}
    unknown = min(unchecked, len(enabled) - len(ages))
    never_ran = len(enabled) - len(ages) - unknown
    return {
        "definitions": len(definitions),
        "enabled": len(enabled),
        "disabled": len(definitions) - len(enabled),
        "ran_within_30_days": sum(age <= 30 for age in ages.values()),
        "ran_within_90_days": sum(age <= 90 for age in ages.values()),
        "ran_within_365_days": sum(age <= 365 for age in ages.values()),
        "never_ran": never_ran,
        "silent_days": silent_days,
        "silent": sum(age > silent_days for age in ages.values()) + never_ran,
        **({"unchecked": unknown} if unknown else {}),
    }


def _process_types(state: _Project) -> dict[str, int] | None:
    url = state.analytics + "/Pipelines?$select=PipelineId,PipelineProcessType"
    try:
        rows, _, _ = _odata(state.session, "pipelines", url, "pipeline")
    except HostedHttpError:
        return None
    kinds: Counter[str] = Counter()
    for row in rows:
        if row.get("PipelineId") in state.definitions:
            kind = str(row.get("PipelineProcessType") or "").casefold()
            kinds["yaml" if "yaml" in kind else "classic" if kind else "unknown"] += 1
    return dict(sorted(kinds.items()))


def _pipelines(state: _Project) -> tuple[dict[str, Any], str | None]:
    t = state.thresholds
    silent_days = t.integer("ci_runs.silent_days")
    notes = _definitions(state)
    source, window_note = "analytics", None
    try:
        runs, last, complete, stop = _analytics_runs(state)
        process = _process_types(state)
    except _Stop:
        if state.session.throttled or state.session.budget_stop is None:
            raise
        # The budget ran out after the definitions were read: keep them, no runs were read.
        runs, last, complete, stop = [], {}, False, state.session.budget_stop
        process = None
    except HostedHttpError as error:
        if not error.denied and error.status not in {400, 404}:
            raise
        state.analytics_denied = error.denied
        window_note = (
            "Analytics (Read) was not granted"
            if error.denied and state.session.verified
            else "Analytics did not answer"
        )
        source, process = "build-api", None
        runs = _build_api_runs(state)
        complete, stop = state.build_runs_complete, state.build_runs_stop
        last = {}
        for run in runs:
            last[run["pipeline"]] = max(last.get(run["pipeline"], run["day"]), run["day"])
    for pipeline, day in state.latest_run.items():
        last[pipeline] = max(last.get(pipeline, day), day)
    today = state.now.date()
    oldest = min((run["day"] for run in runs), default=None)
    defaults = {
        pipeline: next((r.default_branch for r in state.repositories if r.identifier == repo), None)
        for pipeline, repo in state.definition_repo.items()
    }
    liveness = summarize_liveness(state.definitions, last, today, silent_days)
    health = summarize_default_branch(runs, defaults)
    reasons = Counter(run["reason"].casefold() for run in runs)
    data: dict[str, Any] = {
        "source": source,
        "window": {
            "from": oldest.isoformat() if oldest else None,
            "to": today.isoformat(),
            "requested_days": WINDOW_DAYS if source == "analytics" else None,
            "long_window": source == "analytics",
        },
        "liveness": liveness,
        "process_types": process,
        "repositories_with_pipelines": len(set(state.definition_repo.values())),
        "runs": len(runs),
        "pull_request_runs": reasons.get("pullrequest", 0),
        "runs_over_24_hours": sum((run["seconds"] or 0) > 86400 for run in runs),
        "default_branch": health,
        "unmapped_pipelines_with_runs": len(
            {run["pipeline"] for run in runs} - set(state.definition_repo)
        ),
        "per_repository": _pipelines_per_repository(state, last, today, silent_days),
        "basis": (
            "Analytics PipelineRuns, which keep runs after the Build API has deleted them: "
            f"outcomes over the last {WINDOW_DAYS} days (or since Analytics history starts). "
            "A pipeline's last run is the newer of Analytics' last run and the newest run the "
            "Build API still keeps for it; never means neither has one."
            if source == "analytics"
            else "Recent runs only: the Build API keeps runs for its retention period (10 days by "
            "default, 30 at most), so older failures are gone and no long-window pass rate is "
            "given. A pipeline's last run also uses the newest run the Build API keeps for it."
        )
        + " Default-branch runs are runs on the default branch of the pipeline's own "
        "repository. Run durations include approval waits and are not build speed.",
    }
    record = _run_coverage(state, runs, None if complete else stop, source == "analytics")
    data["coverage"] = [record.record(RUNS_NOUN)]
    if window_note:
        notes.append(f"{window_note}; pipeline runs come from the Build API only (recent runs).")
    if not complete:
        notes.append(describe(record, RUNS_NOUN))
    return data, " ".join(notes) or None


def _list_stop(session: _Session, stop: str | None) -> tuple[str, int | None]:
    """What ended a list that was not read to its end and that stop's number: a budget, the
    rate limit, the page cap (the safety bound) or timeouts at the smallest page size."""
    budget, reason = session.budget, session.budget_stop
    if budget is not None and reason is not None:
        return reason, budget.max_requests if reason == StopReason.BUDGET else budget.max_seconds
    if session.throttled:
        return StopReason.RATE_LIMITED, None
    if stop is not None and stop != StopReason.PAGE_CAP:
        return stop, None
    return StopReason.PAGE_CAP, MAX_PAGES


def _run_coverage(
    state: _Project, runs: Sequence[Mapping[str, Any]], stopped: str | None, analytics: bool
) -> Coverage:
    """The pipeline runs' coverage; `stopped` is the stop that cut the list short, or None.
    Analytics runs are filtered to the WINDOW_DAYS window but come in no requested order, so a
    cut-short read covers no known span; Build API runs (no window, the retained runs) come
    newest first."""
    today = state.now.date()
    window = Window(today - timedelta(days=WINDOW_DAYS), today, WINDOW_DAYS) if analytics else None
    stop, limit = (None, None) if stopped is None else _list_stop(state.session, stopped)
    covered_from, covered_to = span_of(
        [run["day"] for run in runs], window, stopped=stop is not None,
        newest_first=None if analytics else True,
    )  # fmt: skip
    return coverage(
        len(runs), window=window, covered_from=covered_from, covered_to=covered_to,
        stop=stop, limit=limit,
    )  # fmt: skip


def _pipelines_per_repository(
    state: _Project, last: Mapping[int, date], today: date, silent_days: int
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for repo in state.repositories:
        mine = [p for p, r in state.definition_repo.items() if r == repo.identifier]
        enabled = [p for p in mine if state.definitions.get(p)]
        recent = [p for p in enabled if p in last and (today - last[p]).days <= silent_days]
        result[repo.identifier] = {
            "definitions": len(mine),
            "enabled": len(enabled),
            "ran_recently": len(recent),
            "never_ran": sum(p not in last for p in enabled),
        }
    return result


# --- tests ---------------------------------------------------------------------------------


def _build_id(run: Mapping[str, Any]) -> int | None:
    build = run.get("build")
    raw = build.get("id") if isinstance(build, dict) else None
    try:
        return int(raw) if raw is not None else None  # sent as a string
    except (TypeError, ValueError):
        return None


def _pipeline_of(state: _Project, run: Mapping[str, Any]) -> tuple[int | None, str]:
    build_id = _build_id(run)
    known = state.run_outcomes.get(build_id) if build_id is not None else None
    configuration = run.get("buildConfiguration")
    definition = configuration.get("buildDefinitionId") if isinstance(configuration, dict) else None
    pipeline = definition if isinstance(definition, int) and definition > 0 else None
    return pipeline or (known[0] if known else None), known[1] if known else "unknown"


def summarize_test_runs(
    runs: Iterable[Mapping[str, Any]],
    locate: Callable[[Mapping[str, Any]], tuple[int | None, str]],
    since: datetime,
    min_results: int,
) -> dict[str, Any]:
    """Per-pipeline totals of pipeline-published test runs; names are never read."""
    per: dict[int | None, Counter[str]] = {}
    last: datetime | None = None
    months: dict[str, Counter[str]] = {}
    for run in runs:
        stamp = _time(_azure_time(run.get("completedDate") or run.get("startedDate")))
        total, passed = run.get("totalTests"), run.get("passedTests")
        if stamp is None or stamp < since or not isinstance(total, int) or total <= 0:
            continue
        if not isinstance(passed, int) or not isinstance(run.get("build"), dict):
            continue
        skipped = run.get("notApplicableTests")
        not_passed = max(0, total - passed - (skipped if isinstance(skipped, int) else 0))
        pipeline, outcome = locate(run)
        counts = per.setdefault(pipeline, Counter())
        counts["results"] += total
        counts["not_passed"] += not_passed
        if outcome == "succeeded":
            counts["green_results"] += total
            counts["green_not_passed"] += not_passed
        elif outcome == "unknown":
            counts["unknown_outcome_results"] += total
        month = months.setdefault(stamp.strftime("%Y-%m"), Counter())
        month["results"] += total
        month["not_passed"] += not_passed
        last = max(last, stamp) if last else stamp
    results = sum(c["results"] for c in per.values())
    not_passed = sum(c["not_passed"] for c in per.values())
    green = sorted(
        (
            {
                "results": c["green_results"],
                "not_passed_share": _share(c["green_not_passed"], c["green_results"]),
            }
            for c in per.values()
            if c["green_results"] >= min_results
        ),
        key=lambda row: -(row["not_passed_share"] or 0),
    )
    return {
        "pipelines_publishing": len([key for key in per if key is not None]),
        "results_with_unknown_pipeline": per[None]["results"] if None in per else 0,
        "results": results,
        "not_passed": not_passed,
        "pass_share": _share(results - not_passed, results),
        "last_publish": last.date().isoformat() if last else None,
        "green_run_pipelines": green[:20],
        "results_with_unknown_run_outcome": sum(c["unknown_outcome_results"] for c in per.values()),
        "months": [
            {
                "month": m,
                "results": months[m]["results"],
                "not_passed_share": _share(months[m]["not_passed"], months[m]["results"]),
            }
            for m in sorted(months)
        ],
    }


def _tests(state: _Project) -> tuple[dict[str, Any], str | None]:
    t = state.thresholds
    since = state.now - timedelta(days=WINDOW_DAYS)
    url = f"{state.base}/test/runs?api-version={API}&includeRunDetails=true"
    try:
        rows, complete, _ = _paged(state.session, "tests", url, "test run", top=200)
    except HostedHttpError as error:
        if not error.denied or state.analytics_denied:
            raise
        return _tests_from_analytics(state, since)
    builds = {_build_id(row) for row in rows} - {None}
    if builds - set(state.run_outcomes):
        # Runs Analytics lacks (or all, without Analytics) come from the Build API's
        # retained runs, which approvals reads too.
        for row in state.build_runs("tests"):
            definition = row.get("definition")
            if isinstance(row.get("id"), int) and isinstance(definition, dict):
                pipeline = definition.get("id")
                if isinstance(pipeline, int):
                    state.run_outcomes.setdefault(
                        row["id"], (pipeline, _outcome(row.get("result")))
                    )
    data = summarize_test_runs(
        rows, lambda run: _pipeline_of(state, run), since, t.integer("published_tests.min_results")
    )
    data.update(
        source="test-runs",
        basis="Pipeline-published test runs from the Test Management API over the last "
        f"{WINDOW_DAYS} days: counts only, never test names. Not passed is total minus passed "
        "and not-applicable results. A green run is one whose pipeline run succeeded; its "
        "outcome comes from Analytics, or from the Build API for runs it still retains.",
    )
    return data, None if complete else "Only the newest pages of test runs were read."


def _tests_from_analytics(state: _Project, since: datetime) -> tuple[dict[str, Any], str | None]:
    url = (
        state.analytics
        + "/TestResultsDaily?$apply="
        + _expression(
            f"filter(DateSK ge {_sk(since.date())})/groupby((Pipeline/PipelineId),"
            "aggregate(ResultCount with sum as R,ResultPassCount with sum as P,"
            "DateSK with max as LastSK))"
        )
    )
    try:
        rows, complete, _ = _odata(state.session, "tests", url, "test result")
    except HostedHttpError as error:
        state.analytics_denied = error.denied
        raise
    results = sum(int(r.get("R") or 0) for r in rows)
    passed = sum(int(r.get("P") or 0) for r in rows)
    days = [d for r in rows if (d := _date_sk(r.get("LastSK")))]
    data = {
        "source": "analytics",
        "pipelines_publishing": sum(int(r.get("R") or 0) > 0 for r in rows),
        "results": results,
        "not_passed": results - passed,
        "pass_share": _share(passed, results),
        "last_publish": max(days).isoformat() if days else None,
        "green_run_pipelines": None,
        "basis": "Analytics TestResultsDaily totals per pipeline. Whether failing tests ran in "
        "green pipeline runs needs Test Management (Read).",
    }
    note = "Test Management (Read) was not granted; totals come from Analytics."
    return data, note if complete else f"{note} Only the first pages were read."


# --- approvals -----------------------------------------------------------------------------


def _approvals(state: _Project) -> tuple[dict[str, Any], str | None]:
    url = f"{state.base}/pipelines/approvals?api-version={PREVIEW_API}&state=pending"
    pending = _rows(state.session.get("approvals", url), "approval")
    ages = [
        age
        for row in pending
        if (age := _days_between(_time(_azure_time(row.get("createdOn"))), state.now)) is not None
    ]
    latest: dict[int, Mapping[str, Any]] = {}
    for row in state.build_runs("approvals"):
        definition = row.get("definition")
        pipeline = definition.get("id") if isinstance(definition, dict) else None
        if row.get("status") == "completed" and isinstance(pipeline, int):
            latest.setdefault(pipeline, row)
    sample = [row for row in latest.values() if isinstance(row.get("id"), int)][:APPROVAL_SAMPLE]
    waits: list[float] = []
    gated = failures = unread = 0
    for index, row in enumerate(sample):
        timeline = f"{state.base}/build/builds/{row['id']}/timeline?api-version={API}"
        try:
            records = state.session.get("approvals", timeline).get("records")
        except _Stop:
            if state.session.budget_stop is None:
                raise
            unread = len(sample) - index  # the budget ended the sample; keep what was read
            break
        except HostedHttpError as error:
            if error.denied:
                raise
            failures += 1
            if failures >= MAX_ITEM_FAILURES:
                break
            continue
        found = [
            r
            for r in records or []
            if isinstance(r, dict) and r.get("type") == "Checkpoint.Approval"
        ]
        gated += bool(found)
        for record in found:
            wait = _days_between(
                _time(_azure_time(record.get("startTime"))),
                _time(_azure_time(record.get("finishTime"))),
            )
            if wait is not None:
                waits.append(wait * 24)
    data = {
        "pending": len(pending),
        "pending_age_days": _stats(ages),
        "sampled_runs": len(sample) - failures - unread,
        "runs_with_approval": gated,
        "gate_wait_hours": _stats(waits),
        "basis": "Pending approvals now, and Checkpoint.Approval records in the timelines of the "
        f"latest completed run of up to {APPROVAL_SAMPLE} pipelines still retained by the Build "
        "API. Approver identities are not read. A run's total duration includes these waits, "
        "so it is not reported as build speed.",
    }
    notes = [f"{failures} timeline read(s) failed."] if failures else []
    if unread:
        notes.append(f"{unread} sampled timeline(s) were not read.")
    return data, " ".join(notes) or None


# --- deploys -------------------------------------------------------------------------------


def _deploys(state: _Project) -> tuple[dict[str, Any], str | None]:
    start = (state.now - timedelta(days=WINDOW_DAYS)).date()
    names = " or ".join(f"PipelineTask/TaskDefinitionName eq '{name}'" for name in DEPLOY_TASKS)
    url = (
        state.analytics
        + "/PipelineRunActivityResults?$apply="
        + _expression(
            f"filter(TaskOutcome eq 'Succeeded' and PipelineRunCompletedDateSK ge {_sk(start)} "
            f"and ({names}))/groupby((PipelineRunId,PipelineRunCompletedDateSK,"
            "PipelineTask/TaskDefinitionName))"
        )
    )
    rows, complete, _ = _odata(state.session, "deploys", url, "pipeline task")
    runs: dict[int, date] = {}
    tasks: Counter[str] = Counter()
    for row in rows:
        task = row.get("PipelineTask")
        name = task.get("TaskDefinitionName") if isinstance(task, dict) else None
        day = _date_sk(row.get("PipelineRunCompletedDateSK"))
        if isinstance(row.get("PipelineRunId"), int) and day and name in DEPLOY_TASKS:
            runs[row["PipelineRunId"]] = day
            tasks[str(name)] += 1
    today = state.now.date()
    windows = {}
    for days in (30, 90, 365):
        recent = [d for d in runs.values() if (today - d).days <= days]
        windows[f"last_{days}_days"] = {"runs": len(recent), "days": len(set(recent))}
    data = {
        "windows": windows,
        "deploy_days_per_week_90_days": round(windows["last_90_days"]["days"] / (90 / 7), 1),
        "tasks": dict(sorted(tasks.items())),
        "basis": "Estimate: pipeline runs with at least one succeeded Microsoft-catalogue deploy "
        "task (for example AzureWebApp or HelmDeploy). Script steps are invisible, and a task "
        "name does not say whether the target is production.",
    }
    return data, None if complete else "Only the first pages of deploy tasks were read."


# --- Advanced Security ----------------------------------------------------------------------


def _advanced_security(
    state: _Project, scanned: Collection[str]
) -> tuple[dict[str, Any], str | None]:
    url = f"{state.advsec}/management/enablement?api-version={ADVSEC_API_VERSION}"
    payload = state.session.get("advanced-security", url)
    statuses = payload.get("reposEnablementStatus")
    enabled: dict[str, bool] = {}
    for row in statuses if isinstance(statuses, list) else []:
        identifier = row.get("repositoryId") if isinstance(row, dict) else None
        if isinstance(identifier, str) and isinstance(row.get("advSecEnabled"), bool):
            enabled[identifier.casefold()] = row["advSecEnabled"]
    for repo in state.repositories:
        if repo.identifier in scanned and repo.identifier not in enabled:
            single = (
                f"{state.advsec}/management/repositories/{_q(repo.identifier)}/enablement"
                f"?api-version={ADVSEC_API_VERSION}"
            )
            flag = state.session.get("advanced-security", single).get("advSecEnabled")
            if isinstance(flag, bool):
                enabled[repo.identifier] = flag
    alerts: dict[str, dict[str, Any]] = {}
    for identifier in sorted(i for i in scanned if enabled.get(i)):
        alerts[identifier] = _alerts(state, identifier)
    content = {r.identifier for r in state.repositories if r.has_content}
    data = {
        "repositories_known": len(enabled),
        "enabled": sum(enabled.values()),
        "enabled_with_content": sum(on for i, on in enabled.items() if i in content),
        "repositories_with_content": len(content),
        "enable_on_create": payload.get("enableOnCreate")
        if isinstance(payload.get("enableOnCreate"), bool)
        else None,
        "per_repository": {
            i: {"state": "enabled" if enabled[i] else "not_enabled", "alerts": alerts.get(i)}
            for i in enabled
        },
        "basis": "Enablement is read first; alerts are counted only for enabled repositories. "
        "Not enabled is its own state, never zero alerts. Alert titles, rules and file paths "
        "are not stored.",
    }
    return data, None


def _alerts(state: _Project, identifier: str) -> dict[str, Any]:
    url = (
        f"{state.advsec}/alert/repositories/{_q(identifier)}/alerts"
        f"?api-version={ADVSEC_API_VERSION}"
    )
    try:
        rows, complete, _ = _paged(
            state.session, "advanced-security", url, "alert", top=500, top_name="top"
        )
    except HostedHttpError as error:
        if error.type_key == "AdvSecNotEnabledException":
            return {"status": "not_enabled"}
        raise
    severities: Counter[str] = Counter()
    states: Counter[str] = Counter()
    kinds: Counter[str] = Counter()
    for row in rows:
        state_name = str(row.get("state") or "unknown").casefold()
        states[state_name] += 1
        if state_name == "active":
            severities[str(row.get("severity") or "unknown").casefold()] += 1
            kinds[str(row.get("alertType") or "unknown").casefold()] += 1
    return {
        "status": "completed" if complete else "partial",
        "by_state": dict(sorted(states.items())),
        "open_by_severity": dict(sorted(severities.items())),
        "open_by_type": dict(sorted(kinds.items())),
    }


# --- orchestration -------------------------------------------------------------------------

_HOST_TRANSFER = {
    "dev.azure.com": "the project's repository ids, pipeline and run ids and fixed policy, "
    "pipeline, test-run and approval list queries to dev.azure.com",
    "analytics.dev.azure.com": "OData queries naming Microsoft pipeline, run, task and test "
    "fields, Microsoft-catalogue deploy task names and a start date to analytics.dev.azure.com",
    "advsec.dev.azure.com": "the project's repository ids to advsec.dev.azure.com",
}


def data_transfer(hosts: Iterable[str]) -> str:
    """What the pipeline and policy groups sent, by host; the credential goes to each."""
    parts = [_HOST_TRANSFER[host] for host in sorted(hosts) if host in _HOST_TRANSFER]
    if not parts:
        return ""
    return (
        "For Azure DevOps pipeline and policy evidence it also sent, with the same credential, "
        + "; ".join(parts)
        + ". Responses were reduced in memory to counts, shares, durations and dates."
    )


def limitations() -> list[str]:
    return [
        (
            "Azure DevOps pipeline and policy evidence is project-wide where noted and per "
            "scanned repository otherwise; each project is collected once and never pooled with "
            "another project."
        ),
        (
            "Merge gates are policy configuration, not proof that a check ran on each merge. "
            "Only enabled, blocking policies whose scope covers the default branch count."
        ),
        (
            "Pipeline outcomes come from Analytics, which keeps runs the Build API has deleted. "
            "Without Analytics (Read), only the Build API's retained recent runs (10 days by "
            "default, 30 at most) are used and no long-window pass rate is given."
        ),
        (
            "Run durations include approval waits and are not reported as build speed. Approval "
            f"waits are sampled from the latest run of at most {APPROVAL_SAMPLE} pipelines."
        ),
        (
            "Deploy cadence is an estimate from Microsoft-catalogue deploy task names; script "
            "steps are invisible and the target environment is unknown."
        ),
        (
            "Advanced Security alerts are counted only where it is enabled; not enabled is "
            "reported as such, never as zero alerts."
        ),
        (
            "Pull-request validation runs are not joined to pull requests, and coverage trend, "
            "flaky tests and classic releases are not collected."
        ),
    ]


def _denied_reason(scope: str, verified: bool) -> tuple[str, str | None]:
    """A refusal names the missing scope only once the credential is known to work."""
    if verified:
        reason = (
            f"Not collected: the credential does not grant {scope} (Azure DevOps answered "
            "401/403 after a Code (Read) call had succeeded with the same credential)."
        )
        return reason, scope
    reason = (
        "Azure DevOps refused the request before any required call had succeeded with this "
        f"credential, so a missing {scope} scope cannot be told apart from an invalid or "
        "expired token."
    )
    return reason, None


_Collector = Callable[["_Project", Collection[str]], tuple[dict[str, Any], str | None]]
_COLLECTORS: dict[str, _Collector] = {
    "branch-policies": lambda state, _: _branch_policies(state),
    "pipelines": lambda state, _: _pipelines(state),
    "tests": lambda state, _: _tests(state),
    "approvals": lambda state, _: _approvals(state),
    "deploys": lambda state, _: _deploys(state),
    "advanced-security": _advanced_security,
}


def _skipped_reason(session: _Session, what: str = "group") -> str:
    return f"Not collected: stopped by {session.stop_phrase()} before this {what} was started."


def _group_stub(group: str, status: str, reason: str) -> dict[str, Any]:
    spec = GROUP_SPECS[group]
    return {"title": spec.title, "scopes": list(spec.scopes), "status": status, "reason": reason}


def _run_group(state: _Project, group: str, scanned: Collection[str]) -> dict[str, Any]:
    """One group's result. Once the request or time budget is spent, a group not yet started
    is skipped; the group in progress keeps what it read (partial) when it can, else says it
    was stopped before it was read."""
    spec = GROUP_SPECS[group]
    entry: dict[str, Any] = {"title": spec.title, "scopes": list(spec.scopes)}
    session = state.session
    if not session.throttled and session.out_of_budget():
        return _group_stub(group, "skipped", _skipped_reason(session))
    made, cuts = session.total, session.cuts
    try:
        data, note = _COLLECTORS[group](state, scanned)
    except _Stop:
        if session.throttled or session.budget_stop is None:
            return {**entry, "status": "unavailable", "reason": _STOPPED}
        if session.total == made:
            return {**entry, "status": "skipped", "reason": _skipped_reason(session)}
        reason = f"Not collected: stopped by {session.stop_phrase()} before this group was read."
        return {**entry, "status": "unavailable", "reason": reason}
    except HostedHttpError as error:
        if error.denied:
            scope = _scope_for(group, state)
            reason, missing = _denied_reason(scope, state.session.verified)
            return {**entry, "status": "unavailable", "reason": reason, "missing_scope": missing}
        return {**entry, "status": "unavailable", "reason": str(error)}
    except HostedError as error:
        return {**entry, "status": "unavailable", "reason": str(error)}
    if session.cuts > cuts:
        # The budget refused a request of this group or cut one of its lists short.
        note = " ".join(filter(None, [note, f"Stopped by {session.stop_phrase()}."]))
    status = "partial" if note or state.session.throttled else "completed"
    if state.session.throttled and not note:
        note = "Azure DevOps asked CodeSpyglass to slow down; later requests were not made."
    return {**entry, "status": status, "reason": note, **data}


def _scope_for(group: str, state: _Project) -> str:
    if group == "tests" and state.analytics_denied:
        return f"{TEST} or {ANALYTICS}"
    return GROUP_SPECS[group].scopes[0]


@dataclass(frozen=True)
class ProjectTarget:
    organization: str
    project: str
    repositories: dict[str, str]  # scanned path -> repository name


def collect_azure_pipelines(
    projects: Sequence[ProjectTarget],
    authorization: str,
    transport: AzureTransport,
    *,
    groups: Collection[str] = GROUPS,
    verified: bool = False,
    now: datetime | None = None,
    thresholds: Thresholds | None = None,
    budget: Budget | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Run the selected groups once per project.

    Returns the report section and per scanned path facts. `verified` says whether a
    required-scope call (pull requests) has already succeeded with this credential. With a
    `budget`, every request takes one from it; once its requests or seconds are spent the
    group in progress keeps what it read (partial) and groups and projects not started are
    skipped, each with the reason. Without one, only the safety bounds (MAX_PAGES pages a
    list, MAX_REPOSITORY_LOOKUPS repositories) bound the read. Throttling (HTTP 429,
    Retry-After) is waited out with `sleep`, never past the time budget.
    """
    selected = [group for group in GROUPS if group in set(groups)]
    session = _Session(
        authorization, transport, verified=verified, budget=budget,
        throttle=azure_throttle(budget, sleep),
    )  # fmt: skip
    moment = now or datetime.now(UTC)
    t = thresholds or default_thresholds()
    started = time.monotonic()
    section: dict[str, Any] = {
        "version": CONTRACT_VERSION,
        "groups_requested": selected,
        "projects": [],
    }
    per_path: dict[str, dict[str, Any]] = {}
    for index, target in enumerate(projects if selected else (), 1):
        state = _Project(
            target.organization, target.project, f"project {index}", session, moment, t
        )
        entry: dict[str, Any] = {"label": state.label, "repositories": sorted(target.repositories)}
        session.label = state.label
        try:
            _repositories(state)
        except (_Stop, HostedError) as error:
            # The repository list needs Code (Read), a required scope: a refusal here is a
            # credential problem, never reported as a missing optional scope. Its one request
            # refused by the budget means the project never started.
            status, reason, group_reason = "unavailable", str(error), str(error)
            if isinstance(error, _Stop):
                status, reason, group_reason = "unavailable", _STOPPED, _STOPPED
                if not session.throttled and session.budget_stop is not None:
                    status = "skipped"
                    reason = _skipped_reason(session, "project")
                    group_reason = _skipped_reason(session)
            entry.update(status=status, reason=reason, groups={
                group: _group_stub(group, status, group_reason) for group in selected
            })  # fmt: skip
            section["projects"].append(entry)
            continue
        by_name = {repo.name: repo for repo in state.repositories}
        scanned = {path: by_name.get(name.casefold()) for path, name in target.repositories.items()}
        scanned_ids = {repo.identifier for repo in scanned.values() if repo}
        results = {group: _run_group(state, group, scanned_ids) for group in selected}
        for path, repo in scanned.items():
            per_path[path] = _repository_facts(state.label, repo, results)
        for result in results.values():
            result.pop("per_repository", None)
        statuses = {result["status"] for result in results.values()}
        entry["status"] = (
            "completed"
            if statuses <= {"completed"}
            else "unavailable"
            if statuses == {"unavailable"}
            else "partial"
        )
        entry["groups"] = results
        section["projects"].append(entry)
    section["requests"] = {**dict(sorted(session.counts.items())), "total": session.total}
    section["hosts"] = sorted(host for host in session.hosts if host)
    section["elapsed_seconds"] = round(time.monotonic() - started, 1)
    states = {project["status"] for project in section["projects"]}
    section["status"] = (
        "not_requested"
        if not selected
        else "completed"
        if states == {"completed"}
        else "unavailable"
        if states <= {"unavailable"}
        else "partial"
    )
    return section, per_path


def _repository_facts(
    label: str, repo: _Repo | None, results: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    """What the scanned repository's own Azure DevOps settings and pipelines show."""
    if repo is None:
        return {"project": label, "status": "unavailable",
                "reason": "The repository was not found in its Azure DevOps project."}  # fmt: skip
    facts: dict[str, Any] = {
        "project": label,
        "status": "completed",
        "has_content": repo.has_content,
        "default_branch_set": repo.default_branch is not None,
    }
    for group, key in (
        ("branch-policies", "merge_gates"),
        ("pipelines", "pipelines"),
        ("advanced-security", "advanced_security"),
    ):
        result = results.get(group) or {}
        rows = result.get("per_repository")
        facts[key] = rows.get(repo.identifier) if isinstance(rows, dict) else None
        if group == "advanced-security" and isinstance(rows, dict) and facts[key] is None:
            facts[key] = {"state": "unknown", "alerts": None}
    return facts
