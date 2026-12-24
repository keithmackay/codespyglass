"""Opt-in GitHub delivery evidence that Git history and the pull-request list cannot show.

Ten signal groups, each run once per GitHub repository and only with `--hosted github`.
Group names match the Azure DevOps groups where the concept matches
(`codespyglass.insights.ado_pipelines`), and the per-repository facts use the same shape
(`merge_gates`, `pipelines`, `advanced_security`), so the brief reads both providers alike.

- branch-policies (Metadata; Administration adds classic-protection details): rulesets and
  branch protection on the default branch.
- pipelines (Actions): which workflows run, and default-branch health.
- pr-checks (Pull requests, Checks, Commit statuses): whether checks passed before each merge.
- reviews (Pull requests): changes requested and unresolved threads at merge.
- tests (Checks, Actions): test-like checks and report artifacts; GitHub has no test-result API.
- approvals (Actions): environment protection rules and runs waiting for approval.
- deploys (Deployments, Contents): deployments and releases as a cadence estimate.
- advanced-security (Dependabot alerts, Code scanning alerts, Secret scanning alerts):
  whether each feature is enabled, then open alert counts by severity and age.
- projects (Issues; read:project for project boards): projects, milestones and their use.
- governance (Metadata): merge settings, CODEOWNERS and the community profile.

Responses are reduced in memory to counts, shares, durations, dates, enabled flags and
GitHub's own enumerations. Logins, titles, bodies, branch names other than the default,
workflow, job, check, environment, project, milestone and label names, file paths and alert
details are never stored. Endpoints, field names and quirks follow a read-only probe of a
public repository on 2026-12-17 (see docs/EXECUTIVE_BRIEF.md).
"""

from __future__ import annotations

import re
import time
import urllib.parse
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from codespyglass.coverage_wording import reported_total, share_phrase
from codespyglass.hosted_budget import PROGRESS_SECONDS, request_phrase, time_phrase
from codespyglass.hosted_coverage import PARTIAL, Window, coverage
from codespyglass.hosted_paging import (
    CONNECTION,
    MALFORMED,
    NETWORK_CAUSES,
    Page,
    PageCap,
    PageResult,
    PageSize,
    PageSizeExhausted,
    Stopped,
    StopReason,
    read_pages,
    retry_shrinking,
    timeout_cause,
)
from codespyglass.hosted_slicing import (
    DAY,
    MINUTE,
    ROW_LIMIT,
    SPLIT,
    Slice,
    SliceRead,
    SliceResult,
    floor_to,
    read_slices,
)
from codespyglass.insights import alert_context
from codespyglass.insights.ado_pipelines import GROUPS as AZURE_GROUPS
from codespyglass.insights.ado_pipelines import (
    _days_between,
    _share,
    _stats,
    summarize_default_branch,
    summarize_liveness,
)
from codespyglass.insights.change_path import measure_change_path
from codespyglass.insights.hosted import (
    DEFAULT_MAX_REQUESTS,
    DEFAULT_MAX_RUNS,
    DEFAULT_MAX_SECONDS,
    GITHUB_API,
    GITHUB_LIMIT,
    GITHUB_NEXT,
    GITHUB_REMAINING,
    GRAPHQL_URL,
    AzureTransport,
    HostedError,
    HostedHttpError,
    HostedMalformedResponse,
    HostedRateLimited,
    _time,
)
from codespyglass.insights.security_alerts import (
    EXAMPLE_CAP,
    NOT_GRADED_WORDS,
    alert_record,
    apply_prior,
    custom_pattern_summary,
    is_custom_pattern,
    prior_dismissals,
    source_entries,
    tool_name,
    top_examples,
    triage,
)
from codespyglass.insights.security_alerts import examples as alert_examples
from codespyglass.insights.thresholds import Thresholds, default_thresholds

CONTRACT_VERSION = "1.0"
WINDOW_DAYS = 365
# Each list is read to the end of its stated window; the run's request budget
# (--hosted-max-requests) and the rate-limit reserve are the working limits. This bound only
# stops a pathological list from paging forever.
MAX_LISTING_PAGES = 200
MAX_RUN_SECONDS = 35 * 86400  # GitHub's workflow run time limit
# GitHub returns at most 1,000 workflow runs for a query filtered by actor, branch,
# check_suite_id, created, event, head_sha or status; paging just ends there. The response's
# total_count still says how many matched, so a window is read in `created` date slices.
RESULT_CAP = 1000
# GitHub's workflow-run list reports a total above 2,500 as 2,500 (seen live on
# rust-lang/rust and godotengine/godot, issue #206): a total_count of exactly TOTAL_COUNT_CAP
# says only "at least this many", so a window total that rests on one is a lower bound.
TOTAL_COUNT_CAP = 2500
# `created` also takes full timestamps (`created=2026-12-15T13:00:00Z..2026-12-15T13:59:59Z`,
# both ends inclusive; GitHub Docs, "Understanding the search syntax", Query for dates, which the
# REST "List workflow runs for a repository" `created` parameter refers to:
# https://docs.github.com/en/search-github/getting-started-with-searching-on-github/understanding-the-search-syntax#query-for-dates
# and https://docs.github.com/en/rest/actions/workflow-runs). A day above the
# limit is therefore split into hours and an hour into minutes, down to RUN_SLICE_FLOOR.
RUN_SLICE_FLOOR = MINUTE
RUN_TIME_RESOLUTION = timedelta(seconds=1)  # GitHub writes run times to the second
# A long hosted read prints a progress line at most every PROGRESS_SECONDS (hosted_budget).
# A covered span this long or longer is a long window for default-branch health; a shorter one
# (a partial read) is reported but not graded as the year's picture.
LONG_WINDOW_DAYS = 90
PULL_PAGE = 50
COMMIT_PAGE = 100
ITEM_PAGE = 100
# GitHub ends a query that runs past its time limit with HTTP 502/503/504, or with a GraphQL
# error that reports a timeout; a gateway in front of it may instead return a body that is not
# valid JSON (HTML or truncated, with any status). The page is asked for again at half the size, down to MIN_PAGE;
# the smaller size is kept for the rest of that list. Nested counts (checks, reviews and threads
# per pull request) stay as they are: they decide what each row shows, not how the list pages.
# The statuses (TIMEOUT_STATUSES) and cause wording (MALFORMED, CONNECTION, NO_RESPONSE) live in
# codespyglass.hosted_paging, shared by every provider. A request that got no HTTP response is
# asked for again at a smaller size too when the connection failed once made (a handshake
# failure, a reset or an early close, as an intermediary does when it ends a long request) or
# no response came within the request timeout. A name that did not resolve, a refused
# connection or a refused certificate is not: a smaller page cannot help.
MIN_PAGE = 5
_NETWORK_CAUSES = NETWORK_CAUSES
_GRAPHQL_TIMEOUT = re.compile(
    r"timeout|timed out|something went wrong while executing your query", re.IGNORECASE
)
# Stop when GitHub reports fewer requests or GraphQL points left than the reserve: 10% of the
# hourly limit, and never fewer than RATE_FLOOR, so other tools sharing the token keep room.
RATE_FLOOR = 100
RATE_RESERVE_SHARE = 10  # percent of the hourly limit

GROUPS = (
    "branch-policies",
    "pipelines",
    "pr-checks",
    "reviews",
    "tests",
    "approvals",
    "deploys",
    "advanced-security",
    "projects",
    "governance",
)
# Every group name `--hosted-signals` accepts; each provider runs the ones it has.
ALL_GROUPS = (*AZURE_GROUPS, *(group for group in GROUPS if group not in AZURE_GROUPS))

METADATA = "Metadata (Read)"
CONTENTS = "Contents (Read)"
ADMINISTRATION = "Administration (Read)"
ACTIONS = "Actions (Read)"
PULLS = "Pull requests (Read)"
CHECKS = "Checks (Read) and Commit statuses (Read)"
ISSUES = "Issues (Read)"
DEPLOYMENTS = "Deployments (Read)"
DEPENDABOT = "Dependabot alerts (Read)"
CODE_SCANNING = "Code scanning alerts (Read)"
SECRET_SCANNING = "Secret scanning alerts (Read)"
SECRET_LOCATION_CAP = 200  # open secret alerts whose path and line are kept
PROJECTS = "read:project scope (classic token) or Projects (Read)"


@dataclass(frozen=True)
class GroupSpec:
    title: str
    permissions: tuple[str, ...]  # the first is needed; later ones add data


GROUP_SPECS: dict[str, GroupSpec] = {
    "branch-policies": GroupSpec("Default-branch merge gates", (METADATA, ADMINISTRATION)),
    "pipelines": GroupSpec("Workflow liveness and default-branch health", (ACTIONS,)),
    "pr-checks": GroupSpec("Checks on merged pull requests", (PULLS, CHECKS)),
    "reviews": GroupSpec("Review concerns at merge", (PULLS,)),
    "tests": GroupSpec("Test evidence in checks", (CHECKS, ACTIONS)),
    "approvals": GroupSpec("Environment protection and pending approvals", (ACTIONS,)),
    "deploys": GroupSpec("Deployment and release cadence", (DEPLOYMENTS, CONTENTS)),
    "advanced-security": GroupSpec(
        "Security features and alerts", (DEPENDABOT, CODE_SCANNING, SECRET_SCANNING, ADMINISTRATION)
    ),
    "projects": GroupSpec("Projects and milestones", (ISSUES, PROJECTS)),
    "governance": GroupSpec("Repository governance", (METADATA,)),
}

_CONCLUSIONS = {"success": "succeeded", "failure": "failed", "timed_out": "failed",
                "startup_failure": "failed", "cancelled": "canceled"}  # fmt: skip
_CHECK_FAIL = {"FAILURE", "TIMED_OUT", "STARTUP_FAILURE", "ACTION_REQUIRED", "CANCELLED", "ERROR"}
_TEST_NAME = re.compile(
    r"test|spec\b|pytest|jest|vitest|mocha|junit|nextest|e2e|integration|coverage", re.IGNORECASE
)
_REPORT_ARTIFACT = re.compile(r"test|junit|coverage|lcov|cobertura|jacoco|report", re.IGNORECASE)
_PRODUCTION = re.compile(r"prod|live", re.IGNORECASE)
# First-party and Marketplace check apps whose slug is a product name, kept as-is.
KNOWN_APPS = frozenset({
    "github-actions", "dependabot", "github-code-scanning", "codecov", "coveralls",
    "sonarqubecloud", "sonarcloud", "codeclimate", "snyk-io", "renovate", "netlify", "vercel",
    "azure-pipelines", "circleci-checks", "travis-ci", "buildkite", "copilot-pull-request-reviewer",
})  # fmt: skip
_COVERAGE_APPS = frozenset({"codecov", "coveralls", "sonarqubecloud", "sonarcloud", "codeclimate"})
_STATUS_KINDS = (
    (
        "done",
        re.compile(r"\b(done|complete[d]?|closed|shipped|released|resolved)\b", re.IGNORECASE),
    ),
    (
        "in_progress",
        re.compile(
            r"\b(in progress|progress|doing|in review|review|active|started|testing)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "to_do",
        re.compile(
            r"\b(to ?do|backlog|ready|new|to triage|triage|planned|icebox)\b", re.IGNORECASE
        ),
    ),
)
_SEVERITIES = ("critical", "high", "medium", "low")


def _safety_bound() -> str:
    return f"the safety bound of {MAX_LISTING_PAGES} pages per list"


class _Bound(PageCap):
    """The per-list safety bound, in rows at the list's initial page size.

    The bound is MAX_LISTING_PAGES pages of `initial` rows (read when the list starts); a page
    read at a size reduced after a timeout counts in proportion, so a smaller page size never
    shortens the list. A list with no page size (`initial` None) counts pages.
    """

    def __init__(self, initial: int | None):
        super().__init__(MAX_LISTING_PAGES, initial)

    def phrase(self) -> str:
        """What stopped the list, for a reason: "stopped by <this>"."""
        if self.initial is None:
            return _safety_bound()
        return (
            f"the safety bound of {MAX_LISTING_PAGES * self.initial:,} rows per list "
            f"({MAX_LISTING_PAGES} pages of {self.initial}; {self.rows:,} rows read in "
            f"{self.pages:,} pages)"
        )


_LIMIT = "limit"  # a list's own row limit ended it (`_Session.pages`'s `limit`)


def rate_reserve(limit: object) -> int:
    """Requests (or GraphQL points) CodeSpyglass leaves unused out of an hourly `limit`."""
    if isinstance(limit, int) and limit > 0:
        return max(RATE_FLOOR, limit * RATE_RESERVE_SHARE // 100)
    return RATE_FLOOR


class _Stop(Stopped):
    """Collection stops (request budget, rate-limit reserve or rate limit); earlier data stays.

    The reason is the session's `stop`, so the shared pager reads it from there.
    """


class _MissingScope(HostedError):
    """GraphQL answered INSUFFICIENT_SCOPES; `scope` names what GitHub asked for."""

    def __init__(self, scope: str):
        super().__init__(f"GitHub requires the {scope} scope for this data.")
        self.scope = scope


class _GitHubTimeout(HostedError):
    """GitHub ran out of time on one request; `cause` names how it said so."""

    def __init__(self, cause: str):
        super().__init__(f"GitHub timed out ({cause}).")
        self.cause = cause


class _PageSize(PageSize):
    """One list's page size: halved on each GitHub timeout or connection failure down to a
    floor (MIN_PAGE), then kept. The shared PageSize does the halving; this adds GitHub's
    wording."""

    @property
    def floor(self) -> int:
        return min(MIN_PAGE, self.initial)

    def phrase(self) -> str:
        """What stopped the list, for a reason: "stopped by <this>"."""
        if self.cause == MALFORMED:
            return (
                f"malformed responses: GitHub returned a malformed response (not valid JSON) "
                f"even at {self.size} per page (reduced from {self.initial}; a gateway answers "
                "that way when a query runs past GitHub's time limit)"
            )
        if self.cause == CONNECTION:
            return (
                f"connection failures: the connection to GitHub failed (a handshake failure, a "
                f"reset or an early close) even at {self.size} per page (reduced from "
                f"{self.initial}; an intermediary may end long requests that way)"
            )
        return (
            f"GitHub timing out ({self.cause}) even at {self.size} per page (reduced from "
            f"{self.initial}; GitHub ends queries that run past its time limit)"
        )


class _ListTimedOut(HostedError):
    """A list timed out (or its connection kept failing) at its smallest page size; pages read
    before it are kept."""

    def __init__(self, pages: _PageSize):
        super().__init__(f"Not collected: stopped by {pages.phrase()}.")
        self.pages = pages


def _timeout_cause(error: Exception) -> str | None:
    """How GitHub reported running out of time, or None for any other failure."""
    if isinstance(error, _GitHubTimeout):
        return error.cause
    if isinstance(error, HostedMalformedResponse):
        return timeout_cause(malformed=True)
    if isinstance(error, HostedHttpError):
        return timeout_cause(status=error.status, network=error.network)
    return None


def _resize(url: str, size: int) -> tuple[str, int]:
    """`url` with `per_page=size`, starting at the same row; returns it and the rows to skip.

    A numbered page is renumbered for the new size; a row offset that the new size does not
    divide starts one page earlier and skips the rows already read.
    """
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    values = dict(query)  # keeps the order of the first appearance of each key
    old = int(values.get("per_page") or size)
    skip = 0
    if "page" in values and values["page"].isdigit():
        offset = (int(values["page"]) - 1) * old
        page = offset // size + 1
        skip = offset - (page - 1) * size
        values["page"] = str(page)
    values["per_page"] = str(size)
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(values))), skip


def _per_page(path: str) -> int | None:
    value = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(path).query)).get("per_page")
    return int(value) if value and value.isdigit() else None


def _rest_label(path: str) -> str:
    """The list's path below the repository, e.g. "actions/runs"."""
    parts = urllib.parse.urlsplit(path).path.split("/")
    return "/".join(parts[4:]) if len(parts) > 4 and parts[1] == "repos" else parts[-1]


GitHubTransport = AzureTransport  # (method, url, JSON body or None, token) -> JSON object


@dataclass
class _Session:
    """One hosted run's GitHub requests, drawn from GitHub's own budget (Azure DevOps has its
    own `hosted_budget.Budget`; GitHub keeps these counters because it also tracks the
    rate-limit reserve and the flow's `prior` requests, and uses the shared wording).

    `stop` names what ended collection: "budget" (--hosted-max-requests), "time"
    (--hosted-max-seconds passed on `clock` since `started`), "reserve" (GitHub
    reported fewer requests left than the reserve) or "rate_limited" (GitHub refused). The
    response that crosses the budget or the reserve is still used. `cuts` counts the times a
    stop actually prevented a request, so a group is partial only when it lost something.
    """

    token: str
    transport: GitHubTransport
    max_requests: int = DEFAULT_MAX_REQUESTS
    prior: int = 0  # requests the run made before (the pull-request and issue flow)
    counts: Counter[str] = field(default_factory=Counter)
    hosts: set[str] = field(default_factory=set)
    stop: StopReason | None = None
    cuts: int = 0
    lowest_remaining: int | None = None
    reserve: int | None = None
    listings: dict[str, _PageSize] = field(default_factory=dict)  # this repository's lists
    touched: set[str] = field(default_factory=set)  # the lists the current group read
    max_runs: int = DEFAULT_MAX_RUNS  # newest workflow runs read for pipeline statistics
    max_seconds: int = DEFAULT_MAX_SECONDS
    clock: Callable[[], float] = time.monotonic
    started: float | None = None  # clock reading when the hosted stage began
    group_limit: float | None = None  # seconds since `started` at which this group stops
    group_began: float = 0.0  # seconds since `started` at which this group began
    progress: Callable[[str], None] | None = None
    label: str = ""  # the repository being read, for progress lines
    last_progress: float = 0.0

    def __post_init__(self) -> None:
        if self.started is None:
            self.started = self.clock()
        self.last_progress = self.started

    def elapsed(self, now: float | None = None) -> float:
        return (self.clock() if now is None else now) - (self.started or 0.0)

    def time_up(self) -> bool:
        """True once the time budget stopped collection (and record that stop)."""
        if self.stop is None and self.elapsed() >= self.limit_seconds:
            self.stop = StopReason.TIME
        return self.stop == "time"

    @property
    def limit_seconds(self) -> float:
        """Seconds since `started` at which collection stops: the group's share, or the budget."""
        whole = float(self.max_seconds)
        return whole if self.group_limit is None else min(self.group_limit, whole)

    def share_spent(self) -> bool:
        """True when this group used up its share while the whole budget still has time left."""
        return (
            self.group_limit is not None
            and self.stop == "time"
            and self.elapsed() < self.max_seconds
        )

    def begin_group(self, groups_left: int) -> None:
        """Give this group an even share of the time left; unused time passes to later groups."""
        elapsed = self.group_began = self.elapsed()
        self.group_limit = elapsed + max(self.max_seconds - elapsed, 0.0) / max(groups_left, 1)

    def end_group(self) -> None:
        """Let the next group start when only this group's share, not the budget, ran out."""
        if self.share_spent():
            self.stop = None
        self.group_limit = None

    def _report_progress(self, group: str, now: float) -> None:
        """A console line naming the group and the requests used, at most every 30 s."""
        if self.progress is None or now - self.last_progress < PROGRESS_SECONDS:
            return
        self.last_progress = now
        where = f"{self.label}, " if self.label else ""
        self.progress(
            f"GitHub delivery evidence: {where}{group}; {self.used:,} of {self.max_requests:,} "
            f"requests used, {round(self.elapsed(now))} of {self.max_seconds:,} seconds."
        )

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    @property
    def used(self) -> int:
        return self.prior + self.total

    @property
    def stopped(self) -> bool:
        return self.stop is not None

    def stop_phrase(self) -> str:
        """What stopped collection, for a reason: "stopped by <this>"."""
        if self.stop == "budget":
            return request_phrase(self.max_requests)
        if self.share_spent():
            elapsed, limit = self.elapsed(), self.group_limit or 0.0
            return share_phrase(
                elapsed - self.group_began, limit - self.group_began, elapsed, self.max_seconds
            )
        if self.stop == "time":
            return time_phrase(self.max_seconds)
        if self.stop == "reserve":
            return (
                f"the rate-limit reserve (GitHub reported {self.lowest_remaining or 0:,} left in "
                f"the hour; CodeSpyglass leaves {self.reserve or RATE_FLOOR:,} unused)"
            )
        return "GitHub's rate limit (GitHub refused further requests)"

    def cut(self) -> str:
        """Record that a stop prevented a request and return what stopped it."""
        self.cuts += 1
        return self.stop_phrase()

    def _call(self, group: str, method: str, url: str, body: Mapping[str, Any] | None) -> Any:
        now = self.clock()
        self._report_progress(group, now)
        if self.stop is None and self.elapsed(now) >= self.limit_seconds:
            self.stop = StopReason.TIME
        if self.stop is None and self.used >= self.max_requests:
            self.stop = StopReason.BUDGET
        if self.stop is not None:
            self.cuts += 1
            raise _Stop
        self.hosts.add(urllib.parse.urlsplit(url).hostname or "")
        self.counts[group] += 1
        try:
            payload = self.transport(method, url, body, self.token)
        except HostedRateLimited:
            self.stop = StopReason.RATE_LIMITED
            self.cuts += 1
            raise _Stop from None
        self._observe(payload.get(GITHUB_REMAINING), payload.get(GITHUB_LIMIT))
        if self.stop is None and self.used >= self.max_requests:
            self.stop = StopReason.BUDGET  # use this response, then stop
        self.time_up()  # likewise: lists keep the pages read when the time runs out
        return payload

    def _observe(self, remaining: object, limit: object) -> None:
        if not isinstance(remaining, int):
            return
        low = self.lowest_remaining
        self.lowest_remaining = remaining if low is None else min(low, remaining)
        reserve = rate_reserve(limit)
        self.reserve = reserve if self.reserve is None else max(self.reserve, reserve)
        if remaining < reserve and self.stop is None:
            self.reserve = reserve
            self.stop = StopReason.RESERVE  # use this response, then stop

    def optional_get(self, group: str, path: str) -> Mapping[str, Any] | None:
        """A request whose group can do without it: None (and a cut) once collection stopped."""
        if self.stopped:
            self.cut()
            return None
        return self.get(group, path)

    def get(self, group: str, path: str) -> Mapping[str, Any]:
        url = path if path.startswith(GITHUB_API + "/") else GITHUB_API + path
        payload: Mapping[str, Any] = self._call(group, "GET", url, None)
        return payload

    def graphql(self, group: str, query: str, variables: Mapping[str, Any]) -> Mapping[str, Any]:
        payload = self._call(group, "POST", GRAPHQL_URL, {"query": query, "variables": variables})
        errors = payload.get("errors")
        for error in errors if isinstance(errors, list) else []:
            if isinstance(error, dict) and error.get("type") == "INSUFFICIENT_SCOPES":
                found = re.search(r"\['([a-z:_]{1,40})'", str(error.get("message") or ""))
                raise _MissingScope(found.group(1) if found else "a further")
            if isinstance(error, dict) and error.get("type") == "RATE_LIMITED":
                self.stop = StopReason.RATE_LIMITED
                self.cuts += 1
                raise _Stop
        for error in errors if isinstance(errors, list) else []:
            if isinstance(error, dict) and _GRAPHQL_TIMEOUT.search(str(error.get("message"))):
                raise _GitHubTimeout("a GraphQL timeout error")
        data = payload.get("data")
        if not isinstance(data, dict):
            raise HostedError("GitHub returned an unexpected GraphQL response.")
        limit = data.get("rateLimit")
        if isinstance(limit, dict):
            self._observe(limit.get("remaining"), limit.get("limit"))
        return data

    def page_size(self, key: str, label: str, initial: int) -> _PageSize:
        """The page size of one of this repository's lists, which the current group reads."""
        self.touched.add(key)
        return self.listings.setdefault(key, _PageSize(label, initial))

    def touch(self, key: str) -> None:
        self.touched.add(key)

    def reduced_pages(self) -> list[dict[str, Any]]:
        """The lists the current group read with a smaller page size after a timeout."""
        found = [self.listings[key] for key in sorted(self.touched) if key in self.listings]
        return [pages.record() for pages in found if pages.timeouts]

    def _retrying(self, pages: _PageSize, attempt: Callable[[int], Any]) -> Any:
        """`attempt(size)`, asked again at half the size while GitHub times out or the
        connection fails.

        Every attempt is a request against the budget. Raises _ListTimedOut at the floor, and
        _Stop when the budget or the reserve ends the retries.
        """
        try:
            return retry_shrinking(pages, attempt, _timeout_cause)
        except PageSizeExhausted:
            raise _ListTimedOut(pages) from None

    def read_list(
        self,
        fetch: Callable[[Any, int | None], Page],
        sizes: _PageSize | None,
        bound: _Bound,
        *,
        start: Any = None,
        after_page: Callable[[Page], str | None] | None = None,
    ) -> PageResult:
        """One list through the shared pager: smaller pages on a timeout, this session's stop."""
        return read_pages(
            fetch,
            start=start,
            page_size=sizes,
            cap=bound,
            classify=_timeout_cause,
            after_page=after_page,
            stop_reason=lambda: self.stop,
        )

    def list_cut(
        self, result: PageResult, sizes: _PageSize | None, bound: _Bound, limit: str | None = None
    ) -> str | None:
        """What stopped a list read by `read_list` ("stopped by <this>"), None when complete.

        A stop that refused a request ends the whole group (raises _Stop) unless this list
        had timed out, in which case the rows read so far are kept.
        """
        if result.stop == StopReason.TIMEOUT and sizes is not None:
            return sizes.phrase()
        if result.refused:
            if sizes is None or not sizes.timeouts:
                raise _Stop
            return self.stop_phrase()
        if result.stop == StopReason.PAGE_CAP:
            return bound.phrase()
        if result.stop == _LIMIT:
            return limit
        if result.complete:
            return None
        return self.cut()

    def graphql_page(
        self, group: str, pages: _PageSize, query: str, variables: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        """One page of a GraphQL list; `__PAGE__` in `query` is the current page size."""
        result: Mapping[str, Any] = self._retrying(
            pages, lambda size: self.graphql(group, query.replace("__PAGE__", str(size)), variables)
        )
        return result

    def pages(
        self,
        group: str,
        path: str,
        key: str | None = None,
        *,
        since: tuple[str, datetime] | None = None,
        listing: str | None = None,
        meta: dict[str, Any] | None = None,
        split_over: int | None = None,
        limit: tuple[int, str] | None = None,
    ) -> tuple[list[Mapping[str, Any]], str | None]:
        """REST pages linked by the Link header's rel="next", read to the end of the list.

        `since` (field, start) ends a newest-first list once a page reaches back before the
        start of its window. Returns the rows and None when the list (or its window) was read
        completely, else what stopped it ("stopped by <this>"). A page GitHub times out on is
        asked for again with half the `per_page`, from the same row; `listing` keys that page
        size when one list is read as several queries (default: `path`).

        `meta` receives the first page's `total_count`. With `split_over`, the list ends after
        its first page when that `total_count` is above `split_over` (GitHub would stop
        returning rows there): the caller reads it in smaller parts. With `limit` (rows,
        phrase), the list ends once that many rows were read and more remain, and the phrase
        is returned as what stopped it.
        """
        initial = _per_page(path)
        sizes = self.page_size(listing or path, _rest_label(path), initial) if initial else None
        bound = _Bound(initial)
        split = False  # the first page's total_count is above split_over

        def fetch(url: str, size: int | None) -> Page:
            nonlocal split
            payload, skip = self._rest_page(group, url, size)
            block = payload.get(key) if key else payload.get("value")
            if not isinstance(block, list):
                raise HostedError("GitHub returned an unexpected list response.")
            page = [row for row in block if isinstance(row, dict)][skip:]
            total = payload.get("total_count")
            if meta is not None and bound.pages == 0 and isinstance(total, int):
                meta["total_count"] = total
                split = split_over is not None and total > split_over
            next_url = payload.get(GITHUB_NEXT)
            return Page(page, next_url if isinstance(next_url, str) else None)

        def after_page(page: Page) -> str | None:
            if split or (since is not None and _reaches_before(page.rows, *since)):
                return StopReason.COMPLETE
            if limit is not None and bound.rows >= limit[0]:
                return _LIMIT
            return None

        result = self.read_list(fetch, sizes, bound, start=path, after_page=after_page)
        return result.rows, self.list_cut(result, sizes, bound, limit[1] if limit else None)

    def _rest_page(self, group: str, url: str, size: int | None) -> tuple[Mapping[str, Any], int]:
        """One REST page at `size` per page (None: as the URL asks) and the rows at its start
        that an earlier, larger page already held."""
        if size is None or _per_page(url) == size:
            return self.get(group, url), 0
        target, skip = _resize(url, size)
        return self.get(group, target), skip


@dataclass
class _Repository:
    """One repository's shared state for this run."""

    owner: str
    name: str
    label: str
    session: _Session
    now: datetime
    thresholds: Thresholds
    info: Mapping[str, Any] = field(default_factory=dict)
    _pulls: list[Mapping[str, Any]] | None = None
    pulls_cut: str | None = None  # what stopped the merged pull-request list, if anything
    pulls_oldest: date | None = None
    pulls_group: str = ""
    checkout: Path | None = None  # the scanned checkout, for files read as data only
    memo: dict[str, tuple[bool, Any]] = field(default_factory=dict)

    def once(self, key: str, fetch: Callable[[], Any]) -> Any:
        """A response (or HTTP refusal) shared by the groups that need it; read once."""
        if key not in self.memo:
            try:
                self.memo[key] = (True, fetch())
            except HostedHttpError as error:
                self.memo[key] = (False, error)
        ok, value = self.memo[key]
        if not ok:
            raise value
        return value

    @property
    def base(self) -> str:
        return f"/repos/{_q(self.owner)}/{_q(self.name)}"

    @property
    def default_branch(self) -> str:
        return str(self.info.get("default_branch") or "")

    @property
    def private(self) -> bool:
        return self.info.get("private") is True

    def merged_pulls(self, group: str) -> list[Mapping[str, Any]]:
        """Merged pull requests in the window, newest created first; fetched once."""
        self.session.touch(PULLS_LISTING)
        if self._pulls is None:
            self._pulls, self.pulls_cut, self.pulls_oldest = _fetch_merged_pulls(self, group)
            if self.pulls_cut and self.session.share_spent():  # later groups reuse this list
                self.pulls_cut = self.pulls_cut.replace("this group's", f"the {group} group's")
            self.pulls_group = group
        return self._pulls

    def change_path(self) -> dict[str, Any]:
        """The share of default-branch commits that merged pull requests put there."""
        days = self.thresholds.integer("pr_checks.window_days")
        measured: dict[str, Any] = self.once(
            "change-path",
            lambda: measure_change_path(
                self.checkout, self.default_branch, self._pulls or [],
                self.now - timedelta(days=days), self._pulls is None or self.pulls_cut is not None,
            ),
        )  # fmt: skip
        return {**measured, "window_days": days}

    def pulls_note(self) -> str | None:
        """The partial reason for groups built on the merged pull requests, or None."""
        if self.pulls_cut is None:
            return None
        days = self.thresholds.integer("pr_checks.window_days")
        return _covered(
            "Merged pull requests created", self.pulls_oldest, self.now.date(), days,
            self.pulls_cut,
        )  # fmt: skip


def _q(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def _iso(day: date) -> str:
    return day.isoformat()


def _github_time(value: object) -> datetime | None:
    return _time(value.replace("Z", "+00:00")) if isinstance(value, str) else None


def _reaches_before(page: Sequence[Mapping[str, Any]], key: str, start: datetime) -> bool:
    """True when a newest-first page holds a row dated before `start`: later pages are older."""
    stamps = [stamp for row in page if (stamp := _github_time(row.get(key)))]
    return bool(stamps) and min(stamps) < start


def _covered(what: str, oldest: date | None, today: date, days: int, cut: str) -> str:
    """A partial reason naming what was read of a window and what stopped the reading."""
    span = f"from {oldest.isoformat()} to {today.isoformat()}" if oldest else "(none)"
    return f"{what} {span} of the {days}-day window were read; stopped by {cut}."


# --- branch-policies -----------------------------------------------------------------------


def summarize_rules(rules: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Active ruleset rules on a branch, reduced to what they enforce."""
    out: dict[str, Any] = {"rules": 0, "build": False, "reviewers": False,
                           "minimum_approvers": None, "code_owner_review": False,
                           "conversation_resolution": False, "signed_commits": False,
                           "linear_history": False, "force_push_blocked": False,
                           "merge_queue": False}  # fmt: skip
    for rule in rules:
        kind = rule.get("type")
        raw = rule.get("parameters")
        parameters: Mapping[str, Any] = raw if isinstance(raw, dict) else {}
        out["rules"] += 1
        if kind == "required_status_checks":
            checks = parameters.get("required_status_checks")
            out["build"] = out["build"] or (isinstance(checks, list) and len(checks) > 0)
        elif kind == "pull_request":
            count = parameters.get("required_approving_review_count")
            if isinstance(count, int) and count > 0:
                out["reviewers"] = True
                out["minimum_approvers"] = max(count, out["minimum_approvers"] or 0)
            out["code_owner_review"] |= parameters.get("require_code_owner_review") is True
            out["conversation_resolution"] |= (
                parameters.get("required_review_thread_resolution") is True
            )
        elif kind == "merge_queue":
            out["merge_queue"] = True
        elif kind == "required_signatures":
            out["signed_commits"] = True
        elif kind == "required_linear_history":
            out["linear_history"] = True
        elif kind == "non_fast_forward":
            out["force_push_blocked"] = True
    return out


def summarize_protection(protection: Mapping[str, Any]) -> dict[str, Any]:
    """Classic branch protection (admin read), reduced like `summarize_rules`."""

    def enabled(key: str) -> bool:
        block = protection.get(key)
        return isinstance(block, dict) and block.get("enabled") is True

    checks = protection.get("required_status_checks")
    contexts = checks.get("contexts") if isinstance(checks, dict) else None
    listed = checks.get("checks") if isinstance(checks, dict) else None
    reviews = protection.get("required_pull_request_reviews")
    count = reviews.get("required_approving_review_count") if isinstance(reviews, dict) else None
    approvers = count if isinstance(count, int) and count > 0 else None
    return {
        "build": bool(contexts) or bool(listed),
        "reviewers": approvers is not None,
        "minimum_approvers": approvers,
        "code_owner_review": isinstance(reviews, dict)
        and reviews.get("require_code_owner_reviews") is True,
        "conversation_resolution": enabled("required_conversation_resolution"),
        "signed_commits": enabled("required_signatures"),
        "linear_history": enabled("required_linear_history"),
        "force_push_blocked": not enabled("allow_force_pushes"),
        "admins_enforced": enabled("enforce_admins"),
    }


def _merge(rules: Mapping[str, Any], classic: Mapping[str, Any] | None) -> dict[str, Any]:
    gates = {key: rules[key] for key in rules if key != "rules"}
    if classic:
        for key in ("build", "reviewers", "code_owner_review", "conversation_resolution",
                    "signed_commits", "linear_history", "force_push_blocked"):  # fmt: skip
            gates[key] = bool(gates.get(key)) or bool(classic.get(key))
        counts = [
            c for c in (rules.get("minimum_approvers"), classic.get("minimum_approvers")) if c
        ]
        gates["minimum_approvers"] = max(counts) if counts else None
    return gates


def _branch(state: _Repository, group: str) -> Mapping[str, Any]:
    path = f"{state.base}/branches/{_q(state.default_branch)}"
    payload: Mapping[str, Any] = state.once(path, lambda: state.session.get(group, path))
    return payload


def _branch_rules(state: _Repository, group: str) -> tuple[list[Mapping[str, Any]], str | None]:
    path = f"{state.base}/rules/branches/{_q(state.default_branch)}?per_page=100"
    found: tuple[list[Mapping[str, Any]], str | None] = state.once(
        path, lambda: state.session.pages(group, path)
    )
    return found


def _protection(state: _Repository, group: str) -> Mapping[str, Any]:
    path = f"{state.base}/branches/{_q(state.default_branch)}/protection"
    payload: Mapping[str, Any] = state.once(path, lambda: state.session.get(group, path))
    return payload


def _branch_policies(state: _Repository) -> tuple[dict[str, Any], str | None]:
    info = _branch(state, "branch-policies")
    protected = info.get("protected") is True
    rule_rows, rules_cut = _branch_rules(state, "branch-policies")
    rules = summarize_rules(rule_rows)
    classic: dict[str, Any] | None = None
    classic_state = "not_protected"
    note = (
        None if rules_cut is None else f"Not every ruleset rule was read; stopped by {rules_cut}."
    )
    if protected:
        try:
            raw = _protection(state, "branch-policies")
            classic, classic_state = summarize_protection(raw), "protected"
        except HostedHttpError as error:
            if error.type_key == "not_protected":
                classic_state = "not_protected"
            elif error.status in {403, 404}:
                classic_state = "not_permitted"
                note = (
                    "Classic branch-protection details need Administration (Read) (repository "
                    "admin); only rulesets and the required status checks were read, so the "
                    "default branch is left out of the merge-gate grade."
                )
            else:
                raise
        if classic is None and classic_state == "not_permitted":
            # The branch object still says which status checks classic protection requires.
            summary = info.get("protection")
            checks = summary.get("required_status_checks") if isinstance(summary, dict) else None
            if isinstance(checks, dict) and (checks.get("contexts") or checks.get("checks")):
                rules["build"] = True
    gates = _merge(rules, classic)
    # A protected branch whose classic settings cannot be read is unknown, not ungated.
    gates["classic_not_permitted"] = classic_state == "not_permitted"
    gates.setdefault("admins_enforced", None)
    if classic is not None:
        gates["admins_enforced"] = classic["admins_enforced"]
    data = {
        "protected": protected,
        "ruleset_rules": rules["rules"],
        "classic_protection": classic_state,
        "merge_gates": gates,
        "basis": "Configuration, not behaviour: active ruleset rules for the default branch "
        "(GET /rules/branches, which omits rules in evaluate or disabled rulesets) and classic "
        "branch protection. A required build is at least one required status check; a "
        "required reviewer is a required approving review count of at least one. Ruleset "
        "bypass lists are not read.",
    }
    return data, note


# --- pipelines -----------------------------------------------------------------------------


def _outcome(run: Mapping[str, Any]) -> str:
    return _CONCLUSIONS.get(str(run.get("conclusion") or ""), "other")


def _is_default_run(
    run: Mapping[str, Any], default: str, full_name: str, workflows: Collection[int]
) -> bool:
    """A run of a workflow file on this repository's default branch, not for a pull request."""
    if run.get("workflow_id") not in workflows:
        return False  # GitHub-managed dynamic workflows are not the repository's CI
    head = run.get("head_repository")
    same_repository = not isinstance(head, dict) or head.get("full_name") in {None, full_name}
    return (
        run.get("head_branch") == default
        and not str(run.get("event") or "").startswith("pull_request")
        and same_repository
    )


def _run_rows(runs: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Completed runs dated by creation: GitHub later bumps `updated_at` on old runs."""
    rows = []
    for run in runs:
        finished = _github_time(run.get("created_at"))
        workflow = run.get("workflow_id")
        if run.get("status") != "completed" or finished is None or not isinstance(workflow, int):
            continue
        if not isinstance(run.get("id"), int):
            continue
        rows.append(
            {
                "pipeline": workflow,
                "run": run["id"],
                "outcome": _outcome(run),
                "day": finished.date(),
                "completed": finished,
                "branch": "default",
            }
        )
    return rows


@dataclass
class _RunWindow:
    """Workflow runs of one filtered query, read in `created` slices, newest first.

    `runs` holds the runs of the newest contiguous span of whole days read in full
    (`covered_from` to the window's end), deduplicated by id; `seen` every run read, for
    last-run dates. `total` is the sum of GitHub's `total_count` over the slices that cover the
    window (None when unknown; `total_reason` then says why, unless GitHub gave no count for
    a window read in one slice). `truncated` lists the one-minute slices that alone held more
    runs than GitHub returns for one query. `unread` lists the slices left unread, newest
    first. `cut` is what stopped the reading, if anything; `capped` is True when that was the
    run cap (--hosted-max-runs). `total_capped` is True when the total rests on a count GitHub
    capped at TOTAL_COUNT_CAP: `total` is then None and `total_at_least` a lower bound.
    """

    runs: list[Mapping[str, Any]]
    seen: list[Mapping[str, Any]]
    covered_from: date | None
    total: int | None
    truncated: list[dict[str, Any]]
    cut: str | None
    capped: bool = False
    total_reason: str | None = None
    unread: list[Slice] = field(default_factory=list)
    total_capped: bool = False
    total_at_least: int | None = None


def _cap_phrase(cap: int) -> str:
    return f"the run cap ({cap:,} runs, --hosted-max-runs)"


def _run_time(run: Mapping[str, Any]) -> datetime | None:
    """The run's creation time as GitHub wrote it (the slicer's stamp)."""
    return _github_time(run.get("created_at"))


def _utc_stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _created(part: Slice) -> str:
    """GitHub's inclusive `created` range for a half-open UTC slice.

    Whole days keep the date form (`2026-12-01..2026-12-15`); a part of a day is written as
    UTC timestamps from its first to its last second (`2026-12-15T13:00:00Z..
    2026-12-15T13:59:59Z`). Run times have one-second resolution and slices start on whole
    minutes, so neighbouring ranges share no second and leave none out.
    """
    if part.whole_days:
        return f"{_iso(part.first_day)}..{_iso(part.last_day)}"
    return f"{_utc_stamp(part.start)}..{_utc_stamp(part.last_instant(RUN_TIME_RESOLUTION))}"


def _run_id(run: Mapping[str, Any]) -> int | None:
    key = run.get("id")
    return key if isinstance(key, int) else None


TOTAL_UNDERCOUNTED = (
    "GitHub's total_count for a slice was below the runs it returned, so the window's total "
    "is not known."
)
TOTAL_MISSING = "GitHub gave no total_count for a slice read, so the window's total is not known."
TOTAL_BELOW_READ = (
    "GitHub's total_count for the slices read was below the runs read, so the window's total "
    "is not known."
)
TOTAL_CAPPED = (
    f"GitHub reports a workflow-run total above {TOTAL_COUNT_CAP:,} as {TOTAL_COUNT_CAP:,}, and "
    "the window's total rests on such a count for a slice left unread, so the window's total "
    "is not known."
)


@dataclass(frozen=True)
class _WindowTotal:
    """The window's run total, or None with `reason`; `at_least` is a lower bound for it when
    the total rests on a count GitHub capped (`capped`)."""

    total: int | None
    reason: str | None = None
    capped: bool = False
    at_least: int | None = None


def _slice_total(result: SliceResult) -> tuple[int | None, bool]:
    """The window's run total from the slices' total_count values, and whether it rests on a
    count of TOTAL_COUNT_CAP (GitHub's capped total, so only a lower bound).

    A slice that was halved counts as the sum of its halves when both are known; otherwise
    (a half left unread) as its own total_count, or the known halves when they are more.
    """
    asked = {outcome.part: outcome for outcome in result.outcomes}

    def total(part: Slice) -> tuple[int | None, bool]:
        outcome = asked.get(part)
        if outcome is None:
            return None, False
        own_capped = outcome.count == TOTAL_COUNT_CAP
        if outcome.status != SPLIT:
            return outcome.count, own_capped
        halves = [total(half) for half in part.halves(RUN_SLICE_FLOOR)]
        known = sum(count for count, _ in halves if count is not None)
        capped = any(flag for _, flag in halves)
        if all(count is not None for count, _ in halves):
            return known, capped
        if outcome.count is None:
            return None, capped
        return max(outcome.count, known), capped or own_capped

    return total(result.window)


def _window_total(result: SliceResult, runs_read: int, undercounted: bool) -> _WindowTotal:
    """The window's total and, when it is unknown, why (no reason for a window read in one
    slice that simply had no total_count, as before). A total that rests on GitHub's capped
    count is unknown too; `at_least` then keeps the most that is known."""
    total, capped = _slice_total(result)
    if total is None:
        if undercounted:
            return _WindowTotal(None, TOTAL_UNDERCOUNTED)
        return _WindowTotal(None, TOTAL_MISSING if len(result.outcomes) > 1 else None)
    if capped:
        return _WindowTotal(None, TOTAL_CAPPED, True, max(total, runs_read))
    if total < runs_read:
        return _WindowTotal(None, TOTAL_BELOW_READ)
    return _WindowTotal(total)


def _whole_days_from(moment: datetime) -> datetime:
    """The first midnight (UTC) at or after `moment`."""
    midnight = floor_to(moment, DAY)
    return midnight if midnight == moment else midnight + DAY


def _read_runs(state: _Repository, query: str, since: date, today: date) -> _RunWindow:
    """The runs created from `since` to `today` (both whole days) that match `query`.

    At most the newest `max_runs` of the session (--hosted-max-runs) are read: once that many
    are kept, no further slice or page is asked for, and the span ends like a stopped read.

    Read through the shared date-slice reader (`hosted_slicing.read_slices`): the whole window
    is asked for first; a slice whose total_count is above RESULT_CAP is halved, the newer
    half read first, by whole days, then a busy day by hours and an hour by minutes, down to
    RUN_SLICE_FLOOR (one minute). A minute still above it keeps the newest RESULT_CAP runs and
    is recorded as truncated. A total_count below the runs a slice returned is not trusted
    (the slice then counts as over the limit when it returned RESULT_CAP runs). When the
    request budget, the rate-limit reserve, a timeout or the safety bound stops a slice, the
    minutes after the oldest run it returned were read in full (the list is newest first);
    statistics use whole days only, so the span starts at the next midnight and the reading
    ends there. One request per page: the first page of a slice carries its total_count, so
    counting costs no extra request.
    """
    listing = f"{state.base}/actions/runs{query}"
    cap = state.session.max_runs
    cap_cut = _cap_phrase(cap)
    undercounted = False

    def read(part: Slice, split_over: int | None, remaining: int | None) -> SliceRead:
        nonlocal undercounted
        meta: dict[str, Any] = {}
        url = f"{state.base}/actions/runs?per_page=100{query}&created={_created(part)}"
        rows, cut = state.session.pages(
            "pipelines", url, "workflow_runs", listing=listing, meta=meta,
            split_over=split_over, limit=(cap if remaining is None else remaining, cap_cut),
        )  # fmt: skip
        count = meta.get("total_count")
        if isinstance(count, int) and len(rows) > count:
            undercounted, count = True, None
        return SliceRead(rows, count, cut)

    result = read_slices(
        read, window=Slice.days(since, today), ceiling=RESULT_CAP, identity=_run_id,
        stamp=_run_time, min_slice=RUN_SLICE_FLOOR, max_rows=cap, row_limit_stop=cap_cut,
        stop_reason=state.session.stop_phrase,
    )  # fmt: skip
    truncated = [
        {
            "day": _iso(row.part.first_day),
            "from": _utc_stamp(row.part.start),
            "to": _utc_stamp(row.part.last_instant(RUN_TIME_RESOLUTION)),
            "runs_read": row.rows_read,
            "runs_total": row.count,
        }
        for row in result.truncated
    ]
    cut = result.stop if result.stopped else None
    runs = result.rows
    covered: date | None = None
    if result.covered_from is not None:
        begun = _whole_days_from(result.covered_from)
        if begun != result.covered_from:  # a stop ended part-way through a day: drop that day
            runs = [run for run in runs if (when := _run_time(run)) is None or when >= begun]
        covered = begun.date() if begun < result.window.stop else None
    known = _window_total(result, len(runs), undercounted)
    return _RunWindow(
        runs, result.seen, covered, known.total, truncated, cut, cut == cap_cut, known.reason,
        result.unread, known.capped, known.at_least,
    )  # fmt: skip


def _truncated_note(what: str, slices: Sequence[Mapping[str, Any]]) -> str:
    """Names the one-minute slices in which GitHub's per-query limit hid runs."""
    shown = [
        f"{str(row['from'])[:16].replace('T', ' ')} UTC ({row['runs_read']:,} of "
        + (f"{row['runs_total']:,}" if isinstance(row["runs_total"], int) else "more")
        + ")"
        for row in slices[:5]
    ]
    more = f" and {len(slices) - 5} more" if len(slices) > 5 else ""
    return (
        f"GitHub returns at most {RESULT_CAP:,} {what} for one filtered query, and "
        f"{len(slices)} minute(s) still had more after busy days were split into hours and "
        f"minutes, so only the newest {RESULT_CAP:,} of each were read: "
        f"{', '.join(shown)}{more}."
    )


CAPPED_TOTAL_NOTE = (
    f"GitHub reports a workflow-run total above {TOTAL_COUNT_CAP:,} as {TOTAL_COUNT_CAP:,}, so "
    "the window's full total is not known"
)


def _span_note(read: _RunWindow, today: date, covered_days: int) -> str:
    """The partial reason when a stop ended the reading of the workflow-run window.

    When the window's total rests on GitHub's capped count (`total_capped`), no "of the N
    GitHub reported" is written: the clause gives the lower bound and says the total is not
    known, so the runs read are never set against a smaller or capped denominator.
    """
    count = len(read.seen) if read.covered_from is None else len(read.runs)
    total = reported_total(count, read.total, "GitHub")
    at_least = max(count, read.total_at_least or 0)
    if read.covered_from is None:
        if read.total_capped:
            total = f" of at least {at_least:,} in the window; {CAPPED_TOTAL_NOTE}"
        return (
            f"No part of the {WINDOW_DAYS}-day window of workflow runs was read in full "
            f"({len(read.seen):,} runs read{total}); stopped by {read.cut}. Run statistics and "
            "default-branch health are not given."
        )
    span = f"{read.covered_from.isoformat()} to {today.isoformat()}"
    if read.capped:
        window = f"{total} for the {WINDOW_DAYS}-day window"
        if read.total_capped:
            window = (
                f" of the {WINDOW_DAYS}-day window, which holds at least {at_least:,} runs "
                f"({CAPPED_TOTAL_NOTE})"
            )
        return (
            f"Run statistics and default-branch health cover the newest {len(read.runs):,} "
            f"workflow runs over {covered_days} days ({span}){window}; stopped by {read.cut}."
        )
    runs = f"{len(read.runs):,} runs{total} for the window"
    if read.total_capped:
        runs = f"{len(read.runs):,} runs of at least {at_least:,} in the window"
    capped_note = f" {CAPPED_TOTAL_NOTE}." if read.total_capped else ""
    return (
        f"Workflow runs created from {span} were read in full ({covered_days} of the "
        f"{WINDOW_DAYS}-day window; {runs}); stopped by {read.cut}.{capped_note} Run statistics "
        f"and default-branch health cover {span} only."
    )


def _run_stop(state: _Repository, read: _RunWindow) -> tuple[str | None, int | None]:
    """The shared stop behind a run window's `cut` phrase, and that stop's number."""
    session = state.session
    if read.cut is None:
        return None, None
    if read.capped:
        return ROW_LIMIT, session.max_runs
    if read.cut.startswith("the safety bound"):
        return StopReason.PAGE_CAP, MAX_LISTING_PAGES
    if session.stop is not None and read.cut == session.stop_phrase():
        if session.stop == StopReason.BUDGET:
            return session.stop, session.max_requests
        if session.stop == StopReason.TIME:
            return session.stop, session.max_seconds
        return session.stop, None
    return StopReason.TIMEOUT, None  # timed out (or the connection failed) at the floor


def _run_coverage(
    state: _Repository, read: _RunWindow, since: date, today: date, covered_days: int
) -> dict[str, Any]:
    """The workflow-run window's coverage record (additive; `window` keeps GitHub's fields).

    `matched` is `window.runs_total`, the sum of GitHub's total_count over the slices read;
    minutes above its per-query limit leave `read` below it, so such a window is partial even
    when nothing stopped the reading. The covered span is the window's, as `window` gives it.
    """
    stop, limit = _run_stop(state, read)
    covered_from = (since if read.cut is None else read.covered_from) if covered_days else None
    record = coverage(
        len(read.runs),
        window=Window(since, today, WINDOW_DAYS),
        matched=read.total,
        covered_from=covered_from,
        covered_to=today if covered_from is not None else None,
        stop=stop,
        limit=limit,
        # A capped total is never "every matched row read", even when nothing stopped
        # the reading (a truncated busy minute), so the record cannot be complete.
        state=PARTIAL if read.total_capped else None,
    )
    entry = record.record("workflow runs")
    if read.total_capped:  # GitHub gave a count, but a capped one: say so, not "no total"
        capped = (
            f"the window holds at least {read.total_at_least or 0:,} (GitHub reports a total "
            f"above {TOTAL_COUNT_CAP:,} as {TOTAL_COUNT_CAP:,}, so the full total is not known)"
        )
        sentence = entry["sentence"]
        if _NO_TOTAL in sentence:
            entry["sentence"] = sentence.replace(_NO_TOTAL, capped)
        else:  # the shared wording changed: still state the cap rather than drop it
            entry["sentence"] = sentence.rstrip(".") + f"; {capped}."
    return entry


_NO_TOTAL = "the provider did not report a total"


def _pipelines(state: _Repository) -> tuple[dict[str, Any], str | None]:
    t = state.thresholds
    silent_days = t.integer("ci_runs.silent_days")
    today = state.now.date()
    since = today - timedelta(days=WINDOW_DAYS)
    workflows, workflows_cut = state.session.pages(
        "pipelines", f"{state.base}/actions/workflows?per_page=100", "workflows"
    )
    files = {
        row["id"]: str(row.get("state") or "") == "active"
        for row in workflows
        if isinstance(row.get("id"), int) and str(row.get("path") or "").startswith(".github/")
    }
    managed = [
        row for row in workflows if isinstance(row.get("id"), int) and row["id"] not in files
    ]
    read = _read_runs(state, "", since, today)
    runs = read.runs  # statistics use the span read in full only
    full_name = f"{state.owner}/{state.name}"
    default = state.default_branch
    default_runs = [run for run in runs if _is_default_run(run, default, full_name, files)]
    notes = []
    seen = list(read.seen)
    if read.truncated and read.covered_from is not None and not state.session.stopped:
        # Days above GitHub's per-query limit lost runs: read the default branch's own runs
        # for the covered span, which are fewer, so its health is complete where possible.
        branch = _read_runs(state, f"&branch={_q(default)}", read.covered_from, today)
        seen.extend(branch.seen)
        merged = {run["id"]: run for run in [*default_runs, *branch.runs]}
        default_runs = [
            run for run in merged.values() if _is_default_run(run, default, full_name, files)
        ]
        if branch.cut is not None:
            begun = branch.covered_from.isoformat() if branch.covered_from else "(none)"
            notes.append(
                f"Default-branch runs were also read separately from {begun} to "
                f"{today.isoformat()}; stopped by {branch.cut}."
            )
        if branch.truncated:
            notes.append(_truncated_note("default-branch workflow runs", branch.truncated))
    last: dict[int, date] = {}
    for run in seen:
        stamp = _github_time(run.get("created_at"))
        workflow = run.get("workflow_id")
        if stamp is not None and isinstance(workflow, int):
            last[workflow] = max(last.get(workflow, stamp.date()), stamp.date())
    missing = [w for w, active in files.items() if active and w not in last]
    unchecked: set[int] = set()  # last run never looked up: unknown, not silent
    for looked, workflow in enumerate(missing):
        payload = state.session.optional_get(
            "pipelines", f"{state.base}/actions/workflows/{workflow}/runs?per_page=1"
        )
        if payload is None:
            unchecked.update(missing[looked:])
            notes.append(
                f"Lookup incomplete: the last run was looked up for {looked} of {len(missing)} "
                "workflows with no run among those read; "
                f"stopped by {state.session.stop_phrase()}."
            )
            break
        newest = payload.get("workflow_runs")
        stamp = (
            _github_time(newest[0].get("created_at"))
            if isinstance(newest, list) and newest and isinstance(newest[0], dict)
            else None
        )
        if stamp is not None:
            last[workflow] = stamp.date()
    retention = _retention(state)
    events = Counter(str(run.get("event") or "unknown") for run in runs)
    queue = [
        seconds
        for run in runs
        if (seconds := _seconds(run.get("created_at"), run.get("run_started_at"))) is not None
    ]
    # updated_at is the run's last change, which GitHub moves months later on old runs (seen
    # live), so durations beyond the 35-day run limit are not durations and are dropped.
    duration = [
        seconds
        for run in runs
        if run.get("status") == "completed"
        and (seconds := _seconds(run.get("run_started_at"), run.get("updated_at"))) is not None
        and seconds <= MAX_RUN_SECONDS
    ]
    health = summarize_default_branch(
        _run_rows(default_runs), {row["pipeline"]: "default" for row in _run_rows(default_runs)}
    )
    oldest = min((d for run in runs if (d := _github_time(run.get("created_at")))), default=None)
    span_start = since if read.cut is None else read.covered_from
    covered_days = min(WINDOW_DAYS, (today - span_start).days + 1) if span_start else 0
    if read.cut is None:
        window_from = oldest.date().isoformat() if oldest else None
    else:
        window_from = read.covered_from.isoformat() if read.covered_from else None
    complete = (
        read.cut is None and not read.truncated and (read.total is None or len(runs) >= read.total)
    )
    liveness = summarize_liveness(files, last, today, silent_days, len(unchecked))
    data: dict[str, Any] = {
        "source": "actions",
        "window": {
            "from": window_from,
            "to": today.isoformat(),
            "requested_days": WINDOW_DAYS,
            "covered_days": covered_days,
            "long_window": covered_days >= LONG_WINDOW_DAYS,
            "complete": complete,
            "runs_total": read.total,
            "runs_read": len(runs),
            "truncated_days": read.truncated,
            "run_cap": state.session.max_runs,
            "run_cap_reached": read.capped,
            "incomplete_reason": None,
        },
        "liveness": liveness,
        "process_types": None,
        "github_managed_workflows": len(managed),
        "repositories_with_pipelines": 1 if files else 0,
        "runs": len(runs),
        "events": dict(sorted(events.items())),
        "pull_request_runs": sum(n for e, n in events.items() if e.startswith("pull_request")),
        "reruns": sum(isinstance(r.get("run_attempt"), int) and r["run_attempt"] > 1 for r in runs),
        "runs_over_24_hours": sum(seconds > 86400 for seconds in duration),
        "queue_seconds": _percentiles(queue),
        "run_seconds": _percentiles(duration),
        "log_retention_days": retention,
        "default_branch": health,
        "per_repository": {
            "definitions": len(files),
            "enabled": sum(files.values()),
            "ran_recently": sum(
                1
                for w, on in files.items()
                if on and w in last and (today - last[w]).days <= silent_days
            ),
            "never_ran": sum(
                1 for w, on in files.items() if on and w not in last and w not in unchecked
            ),
            **({"unchecked": len(unchecked)} if unchecked else {}),
        },
        "basis": f"GitHub Actions workflow runs created in the last {WINDOW_DAYS} days, read "
        f"in created-date slices because GitHub returns at most {RESULT_CAP:,} runs for one "
        "filtered query; window.from is the start of the span read in full and every run "
        "statistic covers that span only. A "
        "workflow is a file under .github/workflows; GitHub-managed dynamic workflows (for "
        "example Copilot code review or Dependabot updates) are counted separately and not "
        "judged for liveness. A workflow's last run is its newest run in the window, else its "
        "newest run ever; liveness.unchecked counts the workflows whose newest run could not be "
        "looked up before collection stopped, which are neither silent nor never run. "
        "Default-branch runs are completed non-pull-request runs on the "
        "default branch of this repository, dated by creation. Queue time is run start minus "
        "creation; run duration is approximate (last update minus start, which includes "
        "environment approval waits; values over GitHub's 35-day run limit are dropped "
        "because GitHub updates old runs later). Log retention limits logs and artifacts, not "
        "the run records counted here.",
    }
    if read.total_reason is not None:
        data["window"]["runs_total_reason"] = read.total_reason
    if read.total_capped:
        data["window"]["runs_total_capped"] = True
        data["window"]["runs_total_at_least"] = read.total_at_least
    if workflows_cut is not None:
        notes.insert(0, f"Not every workflow was read; stopped by {workflows_cut}.")
    if read.truncated:
        notes.insert(0, _truncated_note("workflow runs", read.truncated))
    if read.cut is not None:
        notes.insert(0, _span_note(read, today, covered_days))
    elif not read.truncated and not complete and isinstance(read.total, int):
        notes.insert(
            0,
            f"GitHub reported {read.total:,} workflow runs for the {WINDOW_DAYS}-day window "
            f"but returned {len(runs):,}.",
        )
    if not complete:
        data["window"]["incomplete_reason"] = notes[0] if notes else None
    data["coverage"] = [_run_coverage(state, read, since, today, covered_days)]
    return data, " ".join(notes) or None


def _percentiles(values: Sequence[float]) -> dict[str, float | int | None]:
    ordered = sorted(values)

    def pick(quantile: float) -> int:
        return round(ordered[min(len(ordered) - 1, round(quantile * (len(ordered) - 1)))])

    return {
        "count": len(ordered),
        "median": pick(0.5) if ordered else None,
        "p90": pick(0.9) if ordered else None,
    }


def _seconds(start: object, end: object) -> float | None:
    days = _days_between(_github_time(start), _github_time(end))
    return days * 86400 if days is not None else None


def _retention(state: _Repository) -> int | None:
    try:
        payload = state.session.optional_get(
            "pipelines", f"{state.base}/actions/permissions/artifact-and-log-retention"
        )
    except HostedHttpError as error:
        if error.status in {403, 404}:
            return None  # needs Administration (Read); optional context only
        raise
    days = payload.get("days") if payload is not None else None
    return days if isinstance(days, int) else None


# --- merged pull requests: pr-checks and reviews ----------------------------------------------

_PULLS_QUERY = """
query($owner:String!,$name:String!,$cursor:String){ rateLimit{cost remaining limit}
repository(owner:$owner,name:$name){ pullRequests(first:__PAGE__,after:$cursor,states:[MERGED],
orderBy:{field:CREATED_AT,direction:DESC}){ pageInfo{hasNextPage endCursor}
nodes{ createdAt mergedAt isCrossRepository baseRefName authorAssociation mergeCommit{oid}
author{__typename login}
commits(last:1){totalCount nodes{commit{statusCheckRollup{contexts(first:50){nodes{__typename
... on CheckRun{name status conclusion completedAt checkSuite{app{slug} workflowRun{event}}}
... on StatusContext{context state createdAt}}}}}}}
reviews(first:50){nodes{state submittedAt author{login}}}
reviewThreads(first:50){totalCount nodes{isResolved}} }}}}
"""
PULLS_LISTING = "merged pull requests"


def _fetch_merged_pulls(
    state: _Repository, group: str
) -> tuple[list[Mapping[str, Any]], str | None, date | None]:
    """Merged pull requests of the window, the stop (None when read to the window's start)
    and the oldest creation date read."""
    start = state.now - timedelta(days=state.thresholds.integer("pr_checks.window_days"))
    oldest: datetime | None = None

    def fetch(cursor: str | None, size: int | None) -> Page:
        nonlocal oldest
        data = state.session.graphql(
            group, _PULLS_QUERY.replace("__PAGE__", str(size)),
            {"owner": state.owner, "name": state.name, "cursor": cursor},
        )  # fmt: skip
        repository = data.get("repository")
        block = repository.get("pullRequests") if isinstance(repository, dict) else None
        if not isinstance(block, dict) or not isinstance(block.get("nodes"), list):
            raise HostedError("GitHub returned an unexpected pull-request response.")
        page = [node for node in block["nodes"] if isinstance(node, dict)]
        info = block.get("pageInfo")
        created = [stamp for node in page if (stamp := _github_time(node.get("createdAt")))]
        if created:
            oldest = min(created) if oldest is None else min(oldest, *created)
        if not isinstance(info, dict) or not info.get("hasNextPage"):
            return Page(page)
        if created and max(created) < start:
            return Page(page)  # every later page was created earlier
        after = info.get("endCursor")
        return Page(page, after if isinstance(after, str) else None)

    pages = state.session.page_size(PULLS_LISTING, PULLS_LISTING, PULL_PAGE)
    bound = _Bound(pages.initial)
    result = state.session.read_list(fetch, pages, bound)
    cut = state.session.list_cut(result, pages, bound)
    return _in_window(result.rows, start), cut, oldest.date() if oldest else None


def _in_window(nodes: Sequence[Mapping[str, Any]], start: datetime) -> list[Mapping[str, Any]]:
    return [
        node for node in nodes if (merged := _github_time(node.get("mergedAt"))) and merged >= start
    ]


def _contexts(node: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    commits = node.get("commits")
    rows = commits.get("nodes") if isinstance(commits, dict) else None
    commit = (
        rows[0].get("commit")
        if isinstance(rows, list) and rows and isinstance(rows[0], dict)
        else None
    )
    rollup = commit.get("statusCheckRollup") if isinstance(commit, dict) else None
    contexts = rollup.get("contexts") if isinstance(rollup, dict) else None
    found = contexts.get("nodes") if isinstance(contexts, dict) else None
    return [row for row in found if isinstance(row, dict)] if isinstance(found, list) else []


def _context_state(context: Mapping[str, Any]) -> tuple[str | None, datetime | None]:
    if context.get("__typename") == "StatusContext":
        return str(context.get("state") or ""), _github_time(context.get("createdAt"))
    if context.get("status") != "COMPLETED":
        return None, None
    return str(context.get("conclusion") or ""), _github_time(context.get("completedAt"))


def classify_pull_checks(node: Mapping[str, Any]) -> str:
    """passed, failing, no_checks or not_completed_at_merge, judged at the merge time.

    The head commit is the pull request's last commit, also for squash and rebase merges
    (the merge commit on the default branch is a different commit and is not judged here).
    A status context counts at its creation time; a pending one never passes.
    """
    contexts = _contexts(node)
    if not contexts:
        return "no_checks"
    merged = _github_time(node.get("mergedAt"))
    before: list[str] = []
    for context in contexts:
        conclusion, stamp = _context_state(context)
        if conclusion and stamp is not None and merged is not None and stamp <= merged:
            before.append(conclusion)
    if any(conclusion in _CHECK_FAIL for conclusion in before):
        return "failing"
    if not before or "PENDING" in before:
        return "not_completed_at_merge"
    # Only skipped or neutral checks: nothing actually ran against the change.
    return "passed" if "SUCCESS" in before else "no_checks"


def _is_bot(node: Mapping[str, Any]) -> bool:
    author = node.get("author")
    return isinstance(author, dict) and author.get("__typename") == "Bot"


def _app(context: Mapping[str, Any]) -> str | None:
    suite = context.get("checkSuite")
    app = suite.get("app") if isinstance(suite, dict) else None
    slug = app.get("slug") if isinstance(app, dict) else None
    return str(slug) if isinstance(slug, str) else None


def summarize_pull_checks(
    nodes: Sequence[Mapping[str, Any]], default_branch: str
) -> dict[str, Any]:
    """Checks on merged pull requests into the default branch; names are classified, not kept."""
    into = [node for node in nodes if node.get("baseRefName") == default_branch]
    outcomes: Counter[str] = Counter()
    apps: Counter[str] = Counter()
    events: Counter[str] = Counter()
    forks = fork_unchecked = with_test = 0
    for node in into:
        outcome = classify_pull_checks(node)
        outcomes[outcome] += 1
        if node.get("isCrossRepository") is True:
            forks += 1
            fork_unchecked += outcome != "passed"
        seen: set[str] = set()
        tested = False
        for context in _contexts(node):
            slug = _app(context)
            if slug:
                seen.add(slug if slug in KNOWN_APPS else "other")
            suite = context.get("checkSuite")
            run = suite.get("workflowRun") if isinstance(suite, dict) else None
            if isinstance(run, dict) and isinstance(run.get("event"), str):
                events[run["event"]] += 1
            name = context.get("name") or context.get("context")
            state, stamp = _context_state(context)
            merged = _github_time(node.get("mergedAt"))
            in_time = stamp is not None and merged is not None and stamp <= merged
            tested |= bool(
                isinstance(name, str) and _TEST_NAME.search(name) and state == "SUCCESS" and in_time
            )
        apps.update(seen)
        with_test += tested
    total = len(into)
    unchecked = total - outcomes["passed"]
    return {
        "merged": len(nodes),
        "into_default": total,
        "passed": outcomes["passed"],
        "failing": outcomes["failing"],
        "no_checks": outcomes["no_checks"],
        "not_completed_at_merge": outcomes["not_completed_at_merge"],
        "unchecked_share": _share(unchecked, total),
        "fork_merged": forks,
        "fork_without_passing_checks": fork_unchecked,
        "with_passing_test_check": with_test,
        "check_apps": dict(sorted(apps.items())),
        "check_run_events": dict(sorted(events.items())),
    }


def _pr_checks(state: _Repository) -> tuple[dict[str, Any], str | None]:
    nodes = state.merged_pulls("pr-checks")
    data = summarize_pull_checks(nodes, state.default_branch)
    data["change_path"] = state.change_path()
    days = state.thresholds.integer("pr_checks.window_days")
    data.update(
        window_days=days,
        basis=f"Pull requests merged into the default branch in the last {days} days. Each is "
        "judged on its last commit's check runs and commit statuses that finished at or before "
        "the merge: passed (at least one success and none failed or pending), failing, no "
        "checks, or checks not completed at merge. A failed check that was re-run and passed "
        "counts as its latest attempt. Check and job names are matched for test wording in "
        "memory and never stored. change_path: the share of the branch's first-parent commits "
        "in the window, read from the scanned checkout, that a merged pull request put there; "
        "commit ids are compared in memory only.",
    )
    return data, state.pulls_note()


def summarize_review_concerns(nodes: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Changes requested, unresolved threads and approval waits at merge; logins stay in memory."""
    human = [node for node in nodes if not _is_bot(node)]
    reviewed = changes = standing = open_concern = unresolved = first_time = 0
    approval_wait: list[float] = []
    threads: list[float] = []
    for node in human:
        merged = _github_time(node.get("mergedAt"))
        author = node.get("author")
        login = author.get("login") if isinstance(author, dict) else None
        reviews = node.get("reviews")
        rows = reviews.get("nodes") if isinstance(reviews, dict) else None
        latest: dict[str, tuple[datetime, str]] = {}  # reviewer -> last decisive review
        approvals: list[datetime] = []
        kinds: set[str] = set()
        for review in rows if isinstance(rows, list) else []:
            if not isinstance(review, dict):
                continue
            reviewer = review.get("author")
            name = reviewer.get("login") if isinstance(reviewer, dict) else None
            stamp = _github_time(review.get("submittedAt"))
            kind = str(review.get("state") or "")
            if name is None or name == login or stamp is None or (merged and stamp > merged):
                continue
            kinds.add(kind)
            if kind in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"} and (
                name not in latest or latest[name][0] <= stamp
            ):
                latest[name] = (stamp, kind)
            if kind == "APPROVED":
                approvals.append(stamp)
        reviewed += bool(kinds)
        changes += "CHANGES_REQUESTED" in kinds
        requested = any(kind == "CHANGES_REQUESTED" for _, kind in latest.values())
        standing += requested
        block = node.get("reviewThreads")
        thread_rows = block.get("nodes") if isinstance(block, dict) else None
        total_threads = block.get("totalCount") if isinstance(block, dict) else None
        if isinstance(total_threads, int):
            threads.append(float(total_threads))
        open_threads = any(
            isinstance(r, dict) and r.get("isResolved") is False
            for r in (thread_rows if isinstance(thread_rows, list) else [])
        )
        unresolved += open_threads
        open_concern += open_threads or requested
        if approvals and merged:
            wait = _days_between(max(approvals), merged)
            if wait is not None:
                approval_wait.append(wait * 24)
        first_time += node.get("authorAssociation") in {"FIRST_TIME_CONTRIBUTOR", "FIRST_TIMER"}
    total = len(human)
    return {
        "merged": total,
        "bot_authored": len(nodes) - total,
        "reviewed_share": _share(reviewed, total),
        "changes_requested_share": _share(changes, total),
        "merged_with_changes_requested": standing,
        "unresolved_threads_share": _share(unresolved, total),
        "open_concern_share": _share(open_concern, total),
        "open_concern": open_concern,
        "review_threads_per_pull_request": _stats(threads, 1),
        "approval_to_merge_hours": _stats(approval_wait, 1),
        "first_time_contributor_share": _share(first_time, total),
    }


def _reviews(state: _Repository) -> tuple[dict[str, Any], str | None]:
    nodes = [
        node
        for node in state.merged_pulls("reviews")
        if node.get("baseRefName") == state.default_branch
    ]
    data = summarize_review_concerns(nodes)
    data["change_path"] = state.change_path()
    days = state.thresholds.integer("pr_checks.window_days")
    data.update(
        window_days=days,
        basis=f"Pull requests merged into the default branch in the last {days} days, bots "
        "excluded. Reviews by the author or after the merge are ignored. Changes requested at "
        "merge means a reviewer's last approving, dismissing or change-requesting review "
        "before the merge requested changes. Unresolved threads are read from the first 50 "
        "threads. Accounts are compared in memory only.",
    )
    return data, state.pulls_note()


# --- tests ---------------------------------------------------------------------------------

_DEFAULT_COMMITS_QUERY = """
query($owner:String!,$name:String!,$ref:String!,$since:GitTimestamp,$cursor:String){
rateLimit{cost remaining limit}
repository(owner:$owner,name:$name){ ref(qualifiedName:$ref){ target{ ... on Commit{
history(first:__PAGE__,since:$since,after:$cursor){ totalCount pageInfo{hasNextPage endCursor}
nodes{ committedDate statusCheckRollup{ contexts(first:50){
nodes{ __typename ... on CheckRun{name status conclusion checkSuite{app{slug} workflowRun{event}}}
... on StatusContext{context state} }}}}}}}}}}
"""
COMMITS_LISTING = "default-branch commits"


def summarize_test_checks(commits: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Test-like checks from default-branch runs; names are matched, never kept.

    The history includes commits that arrived through merged branches, whose checks ran for
    pull requests; only checks from non-pull-request runs (and commit statuses) count.
    """
    read = with_checks = with_tests = tests = failed = 0
    apps: set[str] = set()
    for commit in commits:
        read += 1
        rollup = commit.get("statusCheckRollup")
        contexts = rollup.get("contexts") if isinstance(rollup, dict) else None
        rows = contexts.get("nodes") if isinstance(contexts, dict) else None
        rows = [
            row
            for row in (rows if isinstance(rows, list) else [])
            if isinstance(row, dict) and not _pull_request_run(row)
        ]
        with_checks += bool(rows)
        found = False
        for row in rows:
            slug = _app(row)
            if slug in _COVERAGE_APPS:
                apps.add(slug)
            name = row.get("name") or row.get("context")
            conclusion, _ = (
                _context_state(row)
                if row.get("__typename") == "CheckRun"
                else (str(row.get("state") or ""), None)
            )
            if not isinstance(name, str) or not _TEST_NAME.search(name) or not conclusion:
                continue
            found = True
            tests += 1
            failed += conclusion in _CHECK_FAIL
        with_tests += found
    return {
        "default_branch_commits": read,
        "commits_with_checks": with_checks,
        "commits_with_test_check": with_tests,
        "test_checks": tests,
        "test_checks_failed": failed,
        "test_check_failed_share": _share(failed, tests),
        "coverage_apps": sorted(apps),
    }


def _pull_request_run(context: Mapping[str, Any]) -> bool:
    suite = context.get("checkSuite")
    run = suite.get("workflowRun") if isinstance(suite, dict) else None
    event = run.get("event") if isinstance(run, dict) else None
    return isinstance(event, str) and event.startswith("pull_request")


def _default_commits(state: _Repository, since: str) -> tuple[list[Mapping[str, Any]], str | None]:
    """Default-branch commits since `since` (GitHub filters the window); None when all read."""

    def fetch(cursor: str | None, size: int | None) -> Page:
        data = state.session.graphql(
            "tests", _DEFAULT_COMMITS_QUERY.replace("__PAGE__", str(size)),
            {"owner": state.owner, "name": state.name, "cursor": cursor,
             "ref": f"refs/heads/{state.default_branch}", "since": since},
        )  # fmt: skip
        repository = data.get("repository")
        ref = repository.get("ref") if isinstance(repository, dict) else None
        target = ref.get("target") if isinstance(ref, dict) else None
        history = target.get("history") if isinstance(target, dict) else None
        if not isinstance(history, dict):
            raise HostedError("GitHub returned an unexpected commit-history response.")
        nodes = history.get("nodes")
        rows = [n for n in nodes if isinstance(n, dict)] if isinstance(nodes, list) else []
        info = history.get("pageInfo")
        after = (
            info.get("endCursor") if isinstance(info, dict) and info.get("hasNextPage") else None
        )
        return Page(rows, after if isinstance(after, str) else None)

    pages = state.session.page_size(COMMITS_LISTING, COMMITS_LISTING, COMMIT_PAGE)
    bound = _Bound(pages.initial)
    result = state.session.read_list(fetch, pages, bound)
    return result.rows, state.session.list_cut(result, pages, bound)


def _tests(state: _Repository) -> tuple[dict[str, Any], str | None]:
    days = state.thresholds.integer("pr_checks.window_days")
    since = (state.now - timedelta(days=days)).isoformat()
    commits, commits_cut = _default_commits(state, since)
    summary = summarize_test_checks(commits)
    pulls = summarize_pull_checks(state.merged_pulls("tests"), state.default_branch)
    artifacts = state.session.optional_get("tests", f"{state.base}/actions/artifacts?per_page=100")
    rows = artifacts.get("artifacts") if artifacts is not None else None
    names = (
        [row.get("name") for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []
    )
    summary.update(
        source="check-names",
        window_days=days,
        merged_pull_requests=pulls["into_default"],
        merged_with_passing_test_check=pulls["with_passing_test_check"],
        coverage_apps=sorted(
            set(summary["coverage_apps"]) | (set(pulls["check_apps"]) & _COVERAGE_APPS)
        ),
        artifacts_read=len(names) if artifacts is not None else None,
        report_artifacts=sum(
            isinstance(n, str) and bool(_REPORT_ARTIFACT.search(n)) for n in names
        ),
        results=None,
        pass_share=None,
        pipelines_publishing=None,
        green_run_pipelines=None,
        basis="GitHub has no test-result API, so no pass count or pass rate is given. Evidence "
        "is indirect: check runs whose names contain test wording (test, spec, pytest, jest, "
        f"e2e, coverage and similar) from non-pull-request runs on default-branch commits of "
        f"the last {days} days and, before the merge, on merged pull requests; coverage check "
        "apps; and the newest 100 artifacts whose names suggest test or coverage reports. "
        "Names are matched in memory and never stored.",
    )
    notes = []
    if commits_cut is not None:
        dated = [stamp for c in commits if (stamp := _github_time(c.get("committedDate")))]
        notes.append(
            _covered(
                "Default-branch commits", min(dated).date() if dated else None,
                state.now.date(), days, commits_cut,
            )
        )  # fmt: skip
    if state.pulls_note():
        notes.append(str(state.pulls_note()))
    if artifacts is None:
        notes.append(f"Artifacts were not read; stopped by {state.session.stop_phrase()}.")
    return summary, " ".join(notes) or None


# --- approvals -------------------------------------------------------------------------------


def _approvals(state: _Repository) -> tuple[dict[str, Any], str | None]:
    payload = state.session.get("approvals", f"{state.base}/environments?per_page=100")
    rows = payload.get("environments")
    environments = [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []
    rules: Counter[str] = Counter()
    production = 0
    for row in environments:
        kinds = {
            str(rule.get("type"))
            for rule in row.get("protection_rules") or []
            if isinstance(rule, dict)
        }
        rules.update(kinds)
        production += bool(_PRODUCTION.search(str(row.get("name") or "")))
    counted: dict[str, Any] = {}
    waiting, waiting_cut = state.session.pages(
        "approvals", f"{state.base}/actions/runs?status=waiting&per_page=100", "workflow_runs",
        meta=counted,
    )  # fmt: skip
    ages = [
        age
        for run in waiting
        if (age := _days_between(_github_time(run.get("created_at")), state.now)) is not None
    ]
    data = {
        "applicable": bool(environments),
        "environments": len(environments),
        "production_like_environments": production,
        "environments_with_required_reviewers": rules["required_reviewers"],
        "environments_with_wait_timer": rules["wait_timer"],
        "environments_with_branch_policy": rules["branch_policy"],
        "pending": len(waiting),
        "pending_age_days": _stats(ages),
        "sampled_runs": None,
        "runs_with_approval": None,
        "gate_wait_hours": {"count": 0, "median": None, "max": None},
        "basis": "Environments and their protection rule types (required reviewers, wait timer, "
        "branch policy), and workflow runs waiting now, which is how GitHub shows a pending "
        "deployment approval. Environment and reviewer names are not stored. Past approval "
        "waits are not read.",
    }
    note = f"Not every waiting run was read; stopped by {waiting_cut}." if waiting_cut else None
    total = counted.get("total_count")
    if note is None and isinstance(total, int) and total > len(waiting):
        # The status filter caps the list at RESULT_CAP; waiting runs have no date to slice by
        # that would be cheaper than the count GitHub already gives.
        data["pending"] = total
        note = (
            f"{len(waiting):,} of the {total:,} runs waiting now were read: GitHub returns at "
            f"most {RESULT_CAP:,} runs for a status-filtered query. The pending count is "
            "GitHub's total; the pending ages cover the newest runs read."
        )
    return data, note


# --- deploys ---------------------------------------------------------------------------------


def _windows(days: Sequence[date], today: date) -> dict[str, dict[str, int]]:
    return {
        f"last_{span}_days": {
            "runs": sum((today - day).days <= span for day in days),
            "days": len({day for day in days if (today - day).days <= span}),
        }
        for span in (30, 90, 365)
    }


def _deploys(state: _Repository) -> tuple[dict[str, Any], str | None]:
    today = state.now.date()
    start = state.now - timedelta(days=WINDOW_DAYS)
    # Both lists are newest first; reading stops once a page reaches before the window.
    rows, deployments_cut = state.session.pages(
        "deploys", f"{state.base}/deployments?per_page=100", since=("created_at", start)
    )
    days = [stamp.date() for row in rows if (stamp := _github_time(row.get("created_at")))]
    names = {str(row.get("environment") or "") for row in rows}
    production = sum(bool(_PRODUCTION.search(str(row.get("environment") or ""))) for row in rows)
    releases: list[Mapping[str, Any]] = []
    releases_cut: str | None = None
    if state.session.stopped:
        releases_cut = state.session.cut()
    else:
        releases, releases_cut = state.session.pages(
            "deploys", f"{state.base}/releases?per_page=100", since=("created_at", start)
        )
    published = sorted(
        stamp.date()
        for row in releases
        if row.get("draft") is not True and (stamp := _github_time(row.get("published_at")))
    )
    windows = _windows(days, today)
    release_windows = {key: value["runs"] for key, value in _windows(published, today).items()}
    data = {
        "applicable": bool(rows),
        "deployments": len(rows),
        "windows": windows,
        "deploy_days_per_week_90_days": round(windows["last_90_days"]["days"] / (90 / 7), 1),
        "environments": len(names - {""}),
        "production_like_share": _share(production, len(rows)),
        "releases": {
            **release_windows,
            "total": len(published),
            "latest": published[-1].isoformat() if published else None,
            "prereleases": sum(row.get("prerelease") is True for row in releases),
        },
        "tasks": None,
        "basis": "Estimate: GitHub deployment records (created by Actions environments or a "
        "deployment tool) and published releases. A deployment record says a deployment was "
        "requested, not that it succeeded; production means an environment name containing "
        "prod or live, matched in memory. Deploys that create no deployment record are "
        "invisible.",
    }
    notes = []
    if deployments_cut is not None:
        notes.append(
            _covered(
                "Deployments created", min(days) if days else None, today, WINDOW_DAYS,
                deployments_cut,
            )
        )  # fmt: skip
    if releases_cut is not None:
        notes.append(
            f"Releases of the {WINDOW_DAYS}-day window were not all read; stopped by "
            f"{releases_cut}."
        )
    return data, " ".join(notes) or None


# --- advanced-security -----------------------------------------------------------------------


def _alert_severity(tool: str, row: Mapping[str, Any]) -> str:
    if tool == "dependabot":
        advisory = row.get("security_advisory")
        vulnerability = row.get("security_vulnerability")
        value = (advisory.get("severity") if isinstance(advisory, dict) else None) or (
            vulnerability.get("severity") if isinstance(vulnerability, dict) else None
        )
    else:
        rule = row.get("rule")
        value = rule.get("security_severity_level") if isinstance(rule, dict) else None
    text = str(value or "").casefold()
    return "medium" if text == "moderate" else text if text in _SEVERITIES else "unknown"


def _alert_tool(
    state: _Repository, tool: str, path: str, permission: str
) -> tuple[dict[str, Any], str | None]:
    """One scanner: its state and, when readable, open alert counts by severity and age."""
    try:
        rows, cut = state.session.pages(
            "advanced-security", f"{state.base}/{path}?state=open&per_page=100"
        )
    except HostedHttpError as error:
        if error.type_key in {"disabled", "advanced_security_required"}:
            return {"status": "not_enabled"}, None
        if error.type_key == "no_analysis":
            return {"status": "not_configured"}, None
        if error.status in {403, 404}:
            return {"status": "not_permitted"}, permission
        raise
    custom: list[Mapping[str, Any]] = []
    if tool == "secret_scanning":  # custom patterns match any text, not credentials (issue #77)
        custom = [row for row in rows if is_custom_pattern(row)]
        rows = [row for row in rows if not is_custom_pattern(row)]
    summary = _alert_counts(state, tool, rows)
    if custom:
        summary["custom_pattern"] = custom_pattern_summary(custom)
    if tool == "code_scanning":  # one summary per code-scanning tool (CodeQL or another)
        by_tool: dict[str, list[Mapping[str, Any]]] = {}
        for row in rows:
            by_tool.setdefault(tool_name(row) or "", []).append(row)
        summary["by_tool"] = {
            name: _without_records(_alert_counts(state, tool, group))
            for name, group in by_tool.items()
            if name
        }
    return {"status": "enabled", "complete": cut is None, "cut": cut, **summary}, None


def _alert_counts(
    state: _Repository, tool: str, rows: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    severity: Counter[str] = Counter()
    ages: list[float] = []
    for row in rows:
        label = "secret" if tool == "secret_scanning" else _alert_severity(tool, row)
        severity[label] += 1
        age = _days_between(_github_time(row.get("created_at")), state.now)
        if age is not None and label in {"critical", "high", "secret"}:
            ages.append(age)
    summary: dict[str, Any] = {
        "open": len(rows),
        "open_by_severity": dict(sorted(severity.items())),
        "oldest_open_high_days": round(max(ages), 1) if ages else None,
    }
    if tool != "secret_scanning":  # classify each alert by where it lives (issue #17)
        records = [
            alert_record(tool, row, _alert_severity(tool, row),
                         _days_between(_github_time(row.get("created_at")), state.now))
            for row in rows
        ]  # fmt: skip
        summary.update(triage(records))
        summary["examples"] = alert_examples(records, state.label)
    else:
        records = [
            {"source": tool, "severity": "secret",
             "age_days": _days_between(_github_time(row.get("created_at")), state.now)}
            for row in rows
        ]  # fmt: skip
        summary["locations"] = _secret_locations(rows)
    summary["records"] = records  # in memory only: popped before the facts are written
    return summary


def _secret_locations(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Path and line of each alert's first location, where GitHub's list includes it."""
    found = []
    for row in rows:
        place = row.get("first_location_detected")
        path = place.get("path") if isinstance(place, dict) else None
        line = place.get("start_line") if isinstance(place, dict) else None
        if isinstance(path, str) and 0 < len(path) <= 500 and type(line) is int and line > 0:
            found.append({"path": path, "line": line})
    return found[:SECRET_LOCATION_CAP]


def _without_records(summary: dict[str, Any]) -> dict[str, Any]:
    summary.pop("records", None)
    return summary


def _prior_dismissals(state: _Repository) -> tuple[dict[str, dict[str, int]], dict[str, Any]]:
    """One page of closed code-scanning alerts: how often each rule was dismissed as noise.

    A single optional request; a budget stop, a refusal or an odd response skips it.
    """
    path = f"{state.base}/code-scanning/alerts?state=closed&per_page=100"
    try:
        payload = state.session.optional_get("advanced-security", path)
    except (_Stop, HostedError):
        payload = None
    rows = payload.get("value") if payload is not None else None
    if not isinstance(rows, list):
        return {}, {"status": "not_read"}
    closed = [row for row in rows if isinstance(row, dict)]
    more = isinstance(payload.get(GITHUB_NEXT), str) if payload is not None else False
    return prior_dismissals(closed), {
        "status": "sampled" if more else "completed",
        "closed_read": len(closed),
    }


def _feature(settings: Mapping[str, Any] | None, key: str) -> str:
    block = settings.get(key) if settings else None
    status = block.get("status") if isinstance(block, dict) else None
    return (
        "enabled" if status == "enabled" else "not_enabled" if status == "disabled" else "unknown"
    )


def _advanced_security(state: _Repository) -> tuple[dict[str, Any], str | None]:
    raw = state.info.get("security_and_analysis")
    settings: Mapping[str, Any] | None = raw if isinstance(raw, dict) else None
    if state.session.stopped:  # nothing read yet: the group is not collected at all
        state.session.cut()
        raise _Stop
    tools: dict[str, dict[str, Any]] = {}
    missing: list[str] = []
    for tool, path, permission in (
        ("dependabot", "dependabot/alerts", DEPENDABOT),
        ("code_scanning", "code-scanning/alerts", CODE_SCANNING),
        ("secret_scanning", "secret-scanning/alerts", SECRET_SCANNING),
    ):
        if state.session.stopped:
            tools[tool] = {"status": "not_read", "complete": False,
                           "cut": state.session.cut()}  # fmt: skip
            continue
        tools[tool], lacking = _alert_tool(state, tool, path, permission)
        if lacking:
            missing.append(lacking)
    statuses = {entry["status"] for entry in tools.values()}
    severity: Counter[str] = Counter()
    oldest = [
        entry["oldest_open_high_days"]
        for entry in tools.values()
        if entry.get("oldest_open_high_days") is not None
    ]
    for tool, entry in tools.items():
        if tool != "secret_scanning":
            severity.update(entry.get("open_by_severity") or {})
    records = {tool: entry.pop("records", None) for tool, entry in tools.items()}
    context = _alert_context(state, tools, records, settings)
    sources = source_entries(tools, tools["code_scanning"].pop("by_tool", None) or {})
    graded: Counter[str] = Counter()
    not_graded = {"open": 0, "critical_high": 0}
    reasons: Counter[str] = Counter()
    graded_ages: list[float] = []
    found_examples: list[dict[str, Any]] = []
    for tool in ("dependabot", "code_scanning"):
        entry = tools[tool]
        found_examples.extend(entry.pop("examples", None) or [])
        if "graded" not in entry:
            continue
        graded.update(entry["graded"]["open_by_severity"])
        if entry["graded"]["oldest_open_high_days"] is not None:
            graded_ages.append(entry["graded"]["oldest_open_high_days"])
        not_graded["open"] += entry["not_graded"]["open"]
        not_graded["critical_high"] += entry["not_graded"]["critical_high"]
        reasons.update(entry["not_graded"]["by_reason"])
    if tools["secret_scanning"].get("oldest_open_high_days") is not None:
        graded_ages.append(tools["secret_scanning"]["oldest_open_high_days"])
    prior: dict[str, Any] = {"status": "not_requested"}
    if tools["code_scanning"].get("open"):
        prior_rules, prior = _prior_dismissals(state)
        apply_prior(sources, prior_rules)
    enabled = "enabled" in statuses
    facts = {
        "state": "enabled"
        if enabled
        else "not_enabled"
        if statuses <= {"not_enabled", "not_configured"}
        else "unknown",
        "visibility": "private" if state.private else "public",
        "features": {
            "dependabot_alerts": tools["dependabot"]["status"],
            "code_scanning": tools["code_scanning"]["status"],
            "secret_scanning": tools["secret_scanning"]["status"],
            "push_protection": _feature(settings, "secret_scanning_push_protection"),
            "dependabot_security_updates": _feature(settings, "dependabot_security_updates"),
        },
        "alerts": {
            "status": "completed"
            if all(entry.get("complete", True) for entry in tools.values())
            else "partial",
            # Labelled total of Dependabot and code scanning; each source is in open_by_source.
            "open_by_severity": dict(sorted(severity.items())),
            "open_by_source": sources,
            # Graded: Dependabot and code-scanning alerts in application code (Dependabot:
            # runtime or unknown scope); secret-scanning alerts always count.
            "graded_by_severity": {
                name: graded[name] for name in (*_SEVERITIES, "unknown") if graded.get(name)
            },
            "oldest_graded_high_days": max(graded_ages) if graded_ages else None,
            "not_graded": {
                **not_graded,
                "by_reason": {
                    name: reasons[name] for name in NOT_GRADED_WORDS if reasons.get(name)
                },
            },
            "examples": top_examples(found_examples),
            "prior_dismissals": prior,
            "open_secrets": tools["secret_scanning"].get("open"),
            # Where the alerts are (no value), to compare with the local secret scan.
            "secret_locations": tools["secret_scanning"].get("locations") or [],
            "secrets_complete": tools["secret_scanning"].get("complete", True),
            "open_by_tool": {tool: entry.get("open") for tool, entry in tools.items()},
            "oldest_open_high_days": max(oldest) if oldest else None,
        }
        if enabled
        else None,
        "alert_context": context,
    }
    data = {
        **facts,
        "settings_visible": settings is not None,
        "basis": "Each scanner's state comes from its own alert list: GitHub answers 'disabled' "
        "(Dependabot, secret scanning), 'no analysis found' (code scanning not configured) or "
        "refuses the request (not permitted). Not enabled and not permitted are their own "
        "states, never zero alerts. Open alerts are counted by severity and age per source "
        "(Dependabot; code scanning per tool, such as CodeQL; secret scanning), never as one "
        "merged count: open_by_severity is the combined Dependabot and code-scanning total, and "
        "open_by_source has each source's own counts. Secret-scanning alerts have no severity "
        "and are counted on their own; alerts from custom patterns, which match text an "
        "organisation defined, are counted apart (custom_pattern) and never graded as "
        "credentials. Each Dependabot and code-scanning alert is classified "
        "by where its file (or manifest) lives, with the scan's own path rules: application, "
        "test, script or tooling, generated, or vendored and third-party; only application "
        "code (and, for Dependabot, runtime or unknown scope) is graded, and the rest is "
        "counted separately. Code-scanning alerts are unverified static-analysis candidates, "
        "counted per rule; one page of closed alerts shows how often this repository "
        "dismissed each rule as a false positive, won't fix or used in tests. The rule id, "
        "file path, line, package, scope and age of up to "
        f"{EXAMPLE_CAP} application-code critical and high alerts are kept as examples. Push protection and Dependabot security "
        "updates come from the repository's security settings, which only admins can see. "
        "The path and line of open secret-scanning alerts are kept, where the list gives them, "
        "to compare with the local secret scan. "
        "Advisory text, alert messages, code, secret values and alert URLs are not stored. "
        + ALERT_CONTEXT_BASIS,
    }
    notes = ["Not readable with this token: " + ", ".join(missing) + "."] if missing else []
    for tool, entry in tools.items():
        cut = entry.pop("cut", None)
        if cut:
            notes.append(
                f"Open {tool.replace('_', ' ')} alerts were not all read; stopped by {cut}."
            )
    note = " ".join(notes) or None
    if missing:
        data["missing_scope"] = ", ".join(missing)
    return data, note


ALERT_CONTEXT_BASIS = (
    "alert_context explains why alerts stay open. code_scanning_enforcement: whether a "
    "required status check whose name reads as a code-scanning analysis (classic protection "
    "or a ruleset) or a ruleset code_scanning rule (its tools and thresholds) makes analysis "
    "results a merge requirement, whether administrators are held to classic protection "
    "(ruleset bypass lists are not read), and the default setup's state, query suite and "
    "schedule (GET /code-scanning/default-setup; advanced setup when code scanning has "
    "analyses but default setup is not configured). dependabot_automation: whether "
    "security updates are on (GET /automated-security-fixes, else the security settings), "
    "the checkout's .github/dependabot.yml read as YAML data (never executed) with its update "
    "directories, the open Dependabot alerts in manifests no update entry of a matching "
    "ecosystem covers (by directory), and the open Dependabot pull requests on one page of "
    "open pull requests with the alerts whose package one of them bumps (matched by package "
    "name). alert_age: oldest and median open-alert age per source and severity. A block the "
    "token cannot read is unavailable with the reason, never guessed."
)


def _optional_read(
    state: _Repository, fetch: Callable[[], Any], permission: str
) -> tuple[Any, str | None]:
    """(response, None), or (None, why it could not be read): a refusal, a stop, an error."""
    try:
        return fetch(), None
    except _Stop:
        return None, f"Not read; stopped by {state.session.stop_phrase()}."
    except HostedHttpError as error:
        if error.status in {401, 403, 404}:
            return None, (
                f"Not readable with this token: GitHub answered HTTP {error.status} "
                f"(needs {permission})."
            )
        return None, str(error)
    except HostedError as error:
        return None, str(error)


def _optional_get(
    state: _Repository, path: str, permission: str
) -> tuple[Mapping[str, Any] | None, str | None]:
    """One request the group can do without; a stop or refusal is a reason, not an error."""
    payload, reason = _optional_read(
        state,
        lambda: state.session.optional_get("advanced-security", f"{state.base}/{path}"),
        permission,
    )
    if payload is None and reason is None:
        reason = f"Not read; stopped by {state.session.stop_phrase()}."
    return payload, reason


def _enforcement(state: _Repository, code_scanning: str) -> dict[str, Any]:
    group = "advanced-security"
    branch, branch_reason = _optional_read(state, lambda: _branch(state, group), METADATA)
    rules, rules_reason = _optional_read(state, lambda: _branch_rules(state, group), METADATA)
    rows = None if rules is None or rules[1] else rules[0]
    if rules is not None and rules[1]:
        rules_reason = f"Not every ruleset rule was read; stopped by {rules[1]}."
    protected = branch.get("protected") is True if branch is not None else None
    protection, protection_reason = None, branch_reason
    if protected:
        protection, protection_reason = _optional_read(
            state, lambda: _protection(state, group), ADMINISTRATION
        )
    status_check = alert_context.required_check_block(branch, protection, branch_reason)
    if code_scanning in {"not_enabled", "not_configured"}:
        setup: dict[str, Any] = {"status": "completed", "type": "none", "query_suite": None,
                                 "schedule": None, "languages": []}  # fmt: skip
    else:
        payload, setup_reason = _optional_read(
            state, lambda: state.session.get(group, f"{state.base}/code-scanning/default-setup"),
            f"{ADMINISTRATION} or {CODE_SCANNING}",
        )  # fmt: skip
        setup = alert_context.setup_block(payload, setup_reason, code_scanning)
    return alert_context.enforcement(
        status_check,
        alert_context.ruleset_block(rows, rules_reason),
        alert_context.admin_block(protected, protection, protection_reason),
        setup,
    )


def _automation(
    state: _Repository, status: str, records: Sequence[Mapping[str, Any]] | None,
    settings: Mapping[str, Any] | None,
) -> dict[str, Any]:  # fmt: skip
    setting = _feature(settings, "dependabot_security_updates")
    config = alert_context.read_config(state.checkout)
    if status != "enabled":
        off = f"Dependabot alerts are {status.replace('_', ' ')}."
        updates = alert_context.security_updates_block(None, off, setting)
        return {"security_updates": updates, "version_updates": _public_config(config),
                "coverage": alert_context.unavailable(off),
                "open_pull_requests": alert_context.unavailable(off)}  # fmt: skip
    payload, reason = _optional_get(state, "automated-security-fixes", ADMINISTRATION)
    pulls_block = alert_context.unavailable("No open Dependabot alerts.")
    if records:
        pulls, pulls_reason = _optional_get(state, "pulls?state=open&per_page=100", PULLS)
        rows = pulls.get("value") if pulls is not None else None
        more = pulls is not None and isinstance(pulls.get(GITHUB_NEXT), str)
        pulls_block = alert_context.pull_request_block(
            [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else None,
            more, pulls_reason, records,
        )  # fmt: skip
    return {
        "security_updates": alert_context.security_updates_block(payload, reason, setting),
        "version_updates": _public_config(config),
        "coverage": alert_context.coverage_block(config, records),
        "open_pull_requests": pulls_block,
    }


def _public_config(config: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in config.items() if key != "updates"}


def _alert_context(
    state: _Repository, tools: Mapping[str, Mapping[str, Any]],
    records: Mapping[str, list[Mapping[str, Any]] | None], settings: Mapping[str, Any] | None,
) -> dict[str, Any]:  # fmt: skip
    every = [record for rows in records.values() for record in rows or []]
    complete = all(entry.get("complete", True) for entry in tools.values())
    return {
        "code_scanning_enforcement": _enforcement(state, tools["code_scanning"]["status"]),
        "dependabot_automation": _automation(
            state, tools["dependabot"]["status"], records.get("dependabot"), settings
        ),
        "alert_age": alert_context.age_block(every, complete),
    }


# --- projects --------------------------------------------------------------------------------

_PLANNING_QUERY = """
query($owner:String!,$name:String!){ rateLimit{cost remaining limit}
repository(owner:$owner,name:$name){ hasProjectsEnabled
milestones(first:100,states:[OPEN,CLOSED]){totalCount nodes{state dueOn closedAt}}
issues(first:100,orderBy:{field:CREATED_AT,direction:DESC}){totalCount
nodes{ projectItems{totalCount} milestone{state} }}
openIssues:issues(first:100,states:OPEN,orderBy:{field:CREATED_AT,direction:DESC}){totalCount
nodes{ projectItems{totalCount} }}}}
"""
_ITEM_FIELDS = """isArchived type createdAt updatedAt
fieldValueByName(name:"Status"){ __typename ... on ProjectV2ItemFieldSingleSelectValue{name} }
content{ __typename ... on Issue{state closedAt} ... on PullRequest{state closedAt} }"""
_BOARDS_QUERY = (
    """
query($owner:String!,$name:String!){ rateLimit{cost remaining limit}
repository(owner:$owner,name:$name){ projectsV2(first:10){ totalCount nodes{ id closed
items(first:__PAGE__){ totalCount pageInfo{hasNextPage endCursor} nodes{ """
    + _ITEM_FIELDS
    + """ }}}}}}
"""
)
_ITEMS_PAGE_QUERY = (
    """
query($board:ID!,$after:String){ rateLimit{cost remaining limit}
node(id:$board){ ... on ProjectV2{ items(first:__PAGE__,after:$after){
pageInfo{hasNextPage endCursor} nodes{ """
    + _ITEM_FIELDS
    + """ }}}}}
"""
)
ITEMS_LISTING = "project board items"
_ITEM_TYPES = {"ISSUE": "issue", "PULL_REQUEST": "pull_request", "DRAFT_ISSUE": "draft"}


def _status_kind(value: object) -> str:
    name = value.get("name") if isinstance(value, dict) else None
    if not isinstance(name, str) or not name.strip():
        return "no_status"
    return next((kind for kind, pattern in _STATUS_KINDS if pattern.search(name)), "other")


def summarize_milestones(rows: Iterable[Mapping[str, Any]], now: datetime) -> dict[str, Any]:
    total = opened = due_closed = on_time = overdue = 0
    for row in rows:
        total += 1
        due = _github_time(row.get("dueOn"))
        if row.get("state") == "OPEN":
            opened += 1
            overdue += due is not None and due < now
        elif due is not None:
            due_closed += 1
            closed = _github_time(row.get("closedAt"))
            on_time += closed is not None and closed <= due + timedelta(days=1)
    return {
        "total": total,
        "open": opened,
        "closed": total - opened,
        "closed_with_due_date": due_closed,
        "closed_on_time_share": _share(on_time, due_closed),
        "open_overdue": overdue,
    }


def summarize_boards(
    projects: Iterable[Mapping[str, Any]], now: datetime, stale_days: int
) -> dict[str, Any]:
    linked = opened = items = stale = archived = total = closed_not_done = done_90 = 0
    kinds: Counter[str] = Counter()
    types: Counter[str] = Counter()
    oldest_open: float | None = None
    for project in projects:
        linked += 1
        opened += project.get("closed") is not True
        block = project.get("items")
        count = block.get("totalCount") if isinstance(block, dict) else None
        total += count if isinstance(count, int) else 0
        rows = block.get("nodes") if isinstance(block, dict) else None
        for item in rows if isinstance(rows, list) else []:
            if not isinstance(item, dict):
                continue
            if item.get("isArchived") is True:
                archived += 1
                continue
            items += 1
            kind = _status_kind(item.get("fieldValueByName"))
            kinds[kind] += 1
            types[_ITEM_TYPES.get(str(item.get("type")), "other")] += 1
            content = item.get("content")
            content = content if isinstance(content, dict) else {}
            finished = _github_time(content.get("closedAt"))
            if kind == "done":
                done_90 += finished is not None and (now - finished).days <= 90
                continue
            closed_not_done += content.get("state") in ("CLOSED", "MERGED")
            created = _github_time(item.get("createdAt"))
            if created is not None:
                age = (now - created).total_seconds() / 86400
                oldest_open = age if oldest_open is None else max(oldest_open, age)
            updated = _github_time(item.get("updatedAt"))
            if updated is not None and (now - updated).days > stale_days:
                stale += 1
    return {
        "status": "completed",
        "linked": linked,
        "open": opened,
        "items_total": total,
        "items_read": items,
        "items_archived": archived,
        "by_status": dict(sorted(kinds.items())),
        "by_type": dict(sorted(types.items())),
        "no_status_share": _share(kinds["no_status"], items),
        "not_done_items": items - kinds["done"],
        "closed_but_not_done": closed_not_done,
        "stale_open_items": stale,
        "oldest_not_done_days": None if oldest_open is None else round(oldest_open, 1),
        "done_last_90_days": done_90,
        "done_per_month_90d": round(done_90 / 3, 1),
    }


def _more_items(
    state: _Repository, variables: Mapping[str, Any], projects: list[dict[str, Any]]
) -> str | None:
    """Page each board's items beyond the first 100, merging in place.

    Returns what stopped a board's items short of the end (the first stop), else None.
    """
    cut: str | None = None
    sizes = state.session.page_size(ITEMS_LISTING, ITEMS_LISTING, ITEM_PAGE)
    for project in projects:
        block = project.get("items")
        info = block.get("pageInfo") if isinstance(block, dict) else None
        bound = _Bound(sizes.initial)
        first = block.get("nodes") if isinstance(block, dict) else None
        bound.add(sizes.size, len(first) if isinstance(first, list) else 0)
        while (
            isinstance(block, dict)
            and isinstance(info, dict)
            and info.get("hasNextPage") is True
            and isinstance(info.get("endCursor"), str)
            and isinstance(project.get("id"), str)
        ):
            if bound.reached:
                cut = cut or bound.phrase()
                break
            if state.session.stopped:
                cut = cut or state.session.cut()
                break
            try:
                raw = state.session.graphql_page(
                    "projects", sizes, _ITEMS_PAGE_QUERY,
                    {"board": project["id"], "after": info["endCursor"]},
                )  # fmt: skip
            except _ListTimedOut:
                return cut or sizes.phrase()
            except _Stop:
                return cut or state.session.stop_phrase()
            node = raw.get("node")
            more = node.get("items") if isinstance(node, dict) else None
            rows = more.get("nodes") if isinstance(more, dict) else None
            if not isinstance(rows, list):
                break
            block["nodes"] = [*(block.get("nodes") or []), *rows]
            info = more.get("pageInfo") if isinstance(more, dict) else None
            block["pageInfo"] = info
            bound.add(sizes.size, len(rows))
    return cut


def _projects(state: _Repository) -> tuple[dict[str, Any], str | None]:
    variables = {"owner": state.owner, "name": state.name}
    data = state.session.graphql("projects", _PLANNING_QUERY, variables)
    repository = data.get("repository")
    if not isinstance(repository, dict):
        raise HostedError("GitHub returned an unexpected planning response.")
    milestones = repository.get("milestones")
    issues = repository.get("issues")
    issue_rows = issues.get("nodes") if isinstance(issues, dict) else None
    sampled = (
        [row for row in issue_rows if isinstance(row, dict)] if isinstance(issue_rows, list) else []
    )

    def on_board(rows: list[dict[str, Any]]) -> int:
        return sum(
            isinstance(row.get("projectItems"), dict)
            and (row["projectItems"].get("totalCount") or 0) > 0
            for row in rows
        )

    in_project = on_board(sampled)
    open_block = repository.get("openIssues")
    open_rows = open_block.get("nodes") if isinstance(open_block, dict) else None
    open_sampled = (
        [row for row in open_rows if isinstance(row, dict)] if isinstance(open_rows, list) else []
    )
    stale_days = state.thresholds.integer("issues.stale_days")
    note = None
    boards: dict[str, Any]
    if repository.get("hasProjectsEnabled") is False:
        boards = {"status": "not_enabled"}
    else:
        try:
            raw = state.session.graphql_page(
                "projects",
                state.session.page_size(ITEMS_LISTING, ITEMS_LISTING, ITEM_PAGE),
                _BOARDS_QUERY,
                variables,
            )
            block = (raw.get("repository") or {}).get("projectsV2")
            nodes = block.get("nodes") if isinstance(block, dict) else None
            projects = [n for n in nodes if isinstance(n, dict)] if isinstance(nodes, list) else []
            items_cut = _more_items(state, variables, projects)
            boards = summarize_boards(projects, state.now, stale_days)
            if items_cut is not None:
                boards["status"] = "partial"
                note = f"Not every project board item was read; stopped by {items_cut}."
            if isinstance(block, dict) and isinstance(block.get("totalCount"), int):
                boards["linked_total"] = block["totalCount"]
        except _ListTimedOut as timed_out:
            boards = {"status": "unavailable"}
            note = (
                f"Project boards were not read; stopped by {timed_out.pages.phrase()}. Issue "
                "membership in projects and milestones were still read."
            )
        except _MissingScope as missing:
            boards = {"status": "unavailable", "missing_scope": PROJECTS}
            note = (
                f"Project boards were not read: GitHub requires the {missing.scope} scope. Issue "
                "membership in projects and milestones were still read."
            )
    result = {
        "issues_sampled": len(sampled),
        "issues_total": issues.get("totalCount") if isinstance(issues, dict) else None,
        "issues_in_project_share": _share(in_project, len(sampled)),
        "open_issues_total": open_block.get("totalCount") if isinstance(open_block, dict) else None,
        "open_issues_in_project_share": _share(on_board(open_sampled), len(open_sampled)),
        "issues_with_milestone_share": _share(
            sum(isinstance(row.get("milestone"), dict) for row in sampled), len(sampled)
        ),
        "milestones": summarize_milestones(
            [m for m in (milestones or {}).get("nodes") or [] if isinstance(m, dict)], state.now
        ),
        "project_boards": boards,
        "basis": "The newest 100 issues: whether each is in any project and has a milestone; "
        "milestone states and due-date adherence (closed within a day of the due date); and, "
        "with read:project, the repository's linked projects (up to 10; user-owned projects not "
        "linked to the repository are not read) with all of their "
        "items: Status values grouped as to do, in progress, "
        "done, other or none, item types, the oldest item not done, done items closed in the "
        f"last 90 days, and not-done items untouched for {stale_days} days. Project, milestone "
        "and status names are not stored.",
    }
    if boards.get("missing_scope"):
        result["missing_scope"] = PROJECTS
    return result, note


# --- governance ------------------------------------------------------------------------------

_SECURITY_POLICY_QUERY = """
query($owner:String!,$name:String!){ rateLimit{cost remaining limit}
repository(owner:$owner,name:$name){ isSecurityPolicyEnabled }}
"""


def _governance(state: _Repository) -> tuple[dict[str, Any], str | None]:
    info = state.info
    profile = state.session.get("governance", f"{state.base}/community/profile")
    files = profile.get("files")
    present = {
        key: isinstance(files, dict) and files.get(key) is not None
        for key in ("readme", "license", "contributing", "code_of_conduct", "issue_template",
                    "pull_request_template")
    }  # fmt: skip
    try:
        owners = state.session.get("governance", f"{state.base}/codeowners/errors")
        errors = owners.get("errors")
        codeowners = "present_with_errors" if isinstance(errors, list) and errors else "present"
    except HostedHttpError as error:
        if error.status != 404:
            raise
        codeowners = "absent"
    policy = state.session.graphql(
        "governance", _SECURITY_POLICY_QUERY, {"owner": state.owner, "name": state.name}
    )
    repository = policy.get("repository")
    health = profile.get("health_percentage")
    data = {
        "visibility": "private" if state.private else "public",
        "fork": info.get("fork") is True,
        "archived": info.get("archived") is True,
        "default_branch": state.default_branch,
        "merge_methods": {
            "merge_commit": info.get("allow_merge_commit") is True,
            "squash": info.get("allow_squash_merge") is True,
            "rebase": info.get("allow_rebase_merge") is True,
        },
        "auto_merge": info.get("allow_auto_merge") is True,
        "delete_branch_on_merge": info.get("delete_branch_on_merge") is True,
        "discussions": info.get("has_discussions") is True,
        "community_health_percentage": health if isinstance(health, int) else None,
        "community_files": present,
        "codeowners": codeowners,
        "security_policy": repository.get("isSecurityPolicyEnabled") is True
        if isinstance(repository, dict)
        else None,
        "basis": "Repository settings, GitHub's community profile and the CODEOWNERS error "
        "check. The community profile counts Markdown issue templates only: YAML issue forms "
        "(seen live) are reported as no issue template, so the local scan's files are the "
        "better evidence for templates.",
    }
    return data, None


# --- orchestration -------------------------------------------------------------------------

_Collector = Callable[[_Repository], tuple[dict[str, Any], str | None]]
_COLLECTORS: dict[str, _Collector] = {
    "branch-policies": _branch_policies,
    "pipelines": _pipelines,
    "pr-checks": _pr_checks,
    "reviews": _reviews,
    "tests": _tests,
    "approvals": _approvals,
    "deploys": _deploys,
    "advanced-security": _advanced_security,
    "projects": _projects,
    "governance": _governance,
}


def _run_group(state: _Repository, group: str) -> dict[str, Any]:
    """One group's result; lists read with a smaller page size after a timeout are named."""
    state.session.touched = set()
    result = _collect_group(state, group)
    reduced = state.session.reduced_pages()
    if reduced:
        result["page_size_reductions"] = reduced
    return result


def _collect_group(state: _Repository, group: str) -> dict[str, Any]:
    spec = GROUP_SPECS[group]
    entry: dict[str, Any] = {"title": spec.title, "permissions": list(spec.permissions)}
    cuts, made = state.session.cuts, state.session.total
    try:
        data, note = _COLLECTORS[group](state)
    except _Stop:
        if state.session.stop == "time" and state.session.total == made:
            # The time ran out before this group's first request: it never started.
            return {**entry, "status": "skipped", "reason": _skipped_reason(state.session)}
        return {**entry, "status": "unavailable", "reason": _stopped_reason(state.session)}
    except _MissingScope as missing:
        return {**entry, "status": "unavailable", "missing_scope": missing.scope,
                "reason": f"Not collected: GitHub requires the {missing.scope} scope."}  # fmt: skip
    except HostedHttpError as error:
        if error.status in {401, 403, 404}:
            permission = spec.permissions[0]
            return {
                **entry,
                "status": "unavailable",
                "missing_scope": permission,
                "reason": f"Not collected: GitHub answered HTTP {error.status} after the "
                "repository itself was read with the same token, so the token lacks "
                f"{permission} (or the feature is not available for this repository).",
            }
        return {**entry, "status": "unavailable", "reason": str(error)}
    except HostedError as error:
        return {**entry, "status": "unavailable", "reason": str(error)}
    if state.session.cuts > cuts and not note:
        note = f"Some requests were not made; stopped by {state.session.stop_phrase()}."
    return {**entry, "status": "partial" if note else "completed", "reason": note, **data}


def _stopped_reason(session: _Session) -> str:
    return f"Not collected: stopped by {session.stop_phrase()} before this group was read."


def _skipped_reason(session: _Session) -> str:
    return f"Not collected: stopped by {session.stop_phrase()} before this group was started."


def _group_stub(group: str, status: str, reason: str) -> dict[str, Any]:
    spec = GROUP_SPECS[group]
    return {"title": spec.title, "permissions": list(spec.permissions), "status": status,
            "reason": reason}  # fmt: skip


def _run_groups(state: _Repository, selected: Sequence[str]) -> dict[str, dict[str, Any]]:
    """Each selected group in turn, each with an even share of the time left.

    A group that reaches its share keeps what it read and says so (partial), and the groups
    after it still run. Once the whole time budget is spent the rest are skipped.
    """
    session = state.session
    results: dict[str, dict[str, Any]] = {}
    for position, group in enumerate(selected):
        if session.time_up():
            results[group] = _group_stub(group, "skipped", _skipped_reason(session))
            continue
        session.begin_group(len(selected) - position)
        try:
            results[group] = _run_group(state, group)
        finally:
            session.end_group()
    return results


def _unread_repository(
    state: _Repository, selected: Sequence[str], status: str, reason: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The report entry and facts of a repository whose groups were not read."""
    entry = {"label": state.label, "status": status, "reason": reason,
             "groups": {group: _group_stub(group, status, reason) for group in selected}}  # fmt: skip
    return entry, {"project": state.label, "status": status, "reason": reason}


def _read_repository(
    state: _Repository, selected: Sequence[str]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """One repository's report entry and facts."""
    session = state.session
    session.label = state.label
    if session.time_up():
        return _unread_repository(state, selected, "skipped", _skipped_reason(session))
    try:
        _repository_info(state)
    except (_Stop, HostedError) as error:
        reason = _stopped_reason(session) if isinstance(error, _Stop) else str(error)
        return _unread_repository(state, selected, "unavailable", reason)
    results = _run_groups(state, selected)
    facts = _repository_facts(state.label, state.info, results)
    for result in results.values():
        result.pop("per_repository", None)
    statuses = {result["status"] for result in results.values()}
    status = (
        "completed"
        if statuses <= {"completed"}
        else "unavailable"
        if statuses == {"unavailable"}
        else "partial"
    )
    return {"label": state.label, "status": status, "groups": results}, facts


_FACT_KEYS = {"pr_checks": ("into_default", "passed", "failing", "no_checks",
                            "not_completed_at_merge", "unchecked_share", "window_days",
                            "change_path"),
              "reviews": ("merged", "open_concern", "open_concern_share",
                          "merged_with_changes_requested", "unresolved_threads_share",
                          "window_days", "change_path")}  # fmt: skip


def _repository_facts(
    label: str, info: Mapping[str, Any], results: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    """The scanned repository's own GitHub settings and runs, in the Azure DevOps fact shape."""

    def usable(group: str) -> Mapping[str, Any] | None:
        result = results.get(group)
        ok = isinstance(result, dict) and result.get("status") in {"completed", "partial"}
        return result if ok else None

    size = info.get("size")
    facts: dict[str, Any] = {
        "project": label,
        "status": "completed",
        "has_content": isinstance(size, int) and size > 0,
        "default_branch_set": bool(info.get("default_branch")),
    }
    gates = usable("branch-policies")
    facts["merge_gates"] = gates.get("merge_gates") if gates else None
    pipelines = usable("pipelines")
    facts["pipelines"] = pipelines.get("per_repository") if pipelines else None
    security = usable("advanced-security")
    facts["advanced_security"] = (
        {
            key: security.get(key)
            for key in ("state", "visibility", "features", "alerts", "alert_context")
        }
        if security
        else None
    )
    for group, key in (("pr-checks", "pr_checks"), ("reviews", "reviews")):
        result = usable(group)
        facts[key] = {name: result.get(name) for name in _FACT_KEYS[key]} if result else None
    return facts


def _repository_info(state: _Repository) -> None:
    info = state.session.get("repository", f"{state.base}")
    if not isinstance(info.get("default_branch"), str):
        raise HostedError("GitHub returned an unexpected repository response.")
    state.info = info


def collect_github_signals(
    targets: Mapping[str, tuple[str, str]],
    token: str,
    transport: GitHubTransport,
    *,
    groups: Collection[str] = GROUPS,
    now: datetime | None = None,
    thresholds: Thresholds | None = None,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    prior_requests: int = 0,
    max_runs: int = DEFAULT_MAX_RUNS,
    max_seconds: int = DEFAULT_MAX_SECONDS,
    clock: Callable[[], float] = time.monotonic,
    started: float | None = None,
    progress: Callable[[str], None] | None = None,
    checkouts: Mapping[str, Path] | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Run the selected groups once per GitHub repository (scanned path -> owner, name).

    Returns the report section and per scanned path facts. Repositories are labelled
    "repository 1", "repository 2" in scan order and never pooled. All requests draw from
    one budget of `max_requests`, of which `prior_requests` were already used by the run.
    Pipeline statistics read at most the newest `max_runs` workflow runs. Requests stop once
    `max_seconds` passed on `clock` since `started` (default: now); the group in progress is
    then partial and the groups not started are skipped. `progress` receives a line naming
    the group and the requests used at most every 30 seconds.
    `checkouts` (scanned path -> local directory) lets files such as the Dependabot
    configuration be read as data from the scanned checkout.
    """
    selected = [group for group in GROUPS if group in set(groups)]
    session = _Session(
        token, transport, max_requests=max_requests, prior=prior_requests, max_runs=max_runs,
        max_seconds=max_seconds, clock=clock, started=started, progress=progress,
    )  # fmt: skip
    moment = now or datetime.now(UTC)
    t = thresholds or default_thresholds()
    started = time.monotonic()
    section: dict[str, Any] = {
        "version": CONTRACT_VERSION,
        "groups_requested": selected,
        "repositories": [],
    }
    per_path: dict[str, dict[str, Any]] = {}
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    for path, (owner, name) in targets.items() if selected else ():
        key = (owner.casefold(), name.casefold())
        if key in seen:
            per_path[path] = seen[key]  # one repository scanned at two paths is read once
            continue
        state = _Repository(owner, name, f"repository {len(seen) + 1}", session, moment, t,
                            checkout=(checkouts or {}).get(path))  # fmt: skip
        session.listings = {}
        entry, facts = _read_repository(state, selected)
        section["repositories"].append(entry)
        seen[key] = per_path[path] = facts
    section["requests"] = {**dict(sorted(session.counts.items())), "total": session.total}
    section["hosts"] = sorted(host for host in session.hosts if host)
    section["lowest_rate_limit_remaining"] = session.lowest_remaining
    section["request_budget"] = {
        "max_requests": max_requests,
        "used": session.used,
        "stopped_by": session.stop,
        "max_seconds": max_seconds,
        "max_runs": max_runs,
        "rate_limit_reserve": session.reserve,
        "lowest_rate_limit_remaining": session.lowest_remaining,
    }
    section["elapsed_seconds"] = round(time.monotonic() - started, 1)
    states = {repository["status"] for repository in section["repositories"]}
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


def data_transfer(hosts: Iterable[str]) -> str:
    """What the GitHub delivery-evidence groups sent; the token goes with each request."""
    if "api.github.com" not in set(hosts):
        return ""
    return (
        "For GitHub delivery evidence it also sent, with the same token, the owner/repository "
        "name, the default branch name, workflow ids and fixed REST and GraphQL read queries "
        "to api.github.com. Responses were reduced in memory to counts, shares, durations, "
        "dates and enabled flags, plus the rule, file path, line, package and age of up to "
        f"{EXAMPLE_CAP} application-code critical and high security alerts per repository."
    )


def limitations() -> list[str]:
    return [
        (
            "GitHub delivery evidence is per repository; merge gates are ruleset and "
            "branch-protection configuration, not proof that every merge was checked. Ruleset "
            "bypass lists are not read, and classic-protection details need repository admin."
        ),
        (
            "Checks on merged pull requests are judged on each pull request's last commit at "
            "the merge time; the merge commit's own runs are not counted, and a re-run counts "
            "as its latest attempt."
        ),
        (
            "GitHub has no test-result API: test evidence is limited to check names with test "
            "wording, coverage apps and report artifact names, and no pass rate is given."
        ),
        (
            "Deploy cadence counts GitHub deployment records and releases; a deployment record "
            "is a request, not a confirmed success."
        ),
        (
            "Security scanners that are not enabled or not readable with the token are "
            "reported as such, never as zero alerts. Only application-code alerts (and, for "
            "Dependabot, runtime dependencies) are graded; alerts in tests, scripts, generated "
            "and vendored code are listed separately. Code-scanning alerts are unverified "
            "static-analysis candidates. Secret values, advisory text and alert URLs are not "
            "stored; up to ten application-code critical and high alerts keep their rule, file "
            "path, line, package and age."
        ),
        (
            "Project boards were read live only for a public user-owned repository with one "
            "linked board; organization-owned boards, private repositories, fine-grained tokens "
            "and GitHub Enterprise Server were not verified live."
        ),
        (
            "GitHub lists are read to the end of each group's window, within one budget of "
            "API requests per run (--hosted-max-requests, pull requests and issues included) "
            f"and a rate-limit reserve (10% of GitHub's hourly limit, at least {RATE_FLOOR}). "
            "A group that the budget, the reserve or the safety bound of "
            f"{MAX_LISTING_PAGES} pages per list (counted in rows at the list's first page "
            "size) stopped is partial and says what it covered. A time budget for the hosted "
            "stage (--hosted-max-seconds) ends the reading the same way; groups not yet "
            "started are skipped."
        ),
        (
            f"GitHub returns at most {RESULT_CAP:,} workflow runs for a filtered query; the "
            "run window is read in created-date slices, halved down to one day, within the "
            "request budget and the run cap (--hosted-max-runs, newest runs first). A day "
            "with more runs keeps its newest "
            f"{RESULT_CAP:,} and is listed as truncated; when the budget or the cap stops the "
            "reading, "
            "run statistics cover only the newest span read in full, and default-branch health "
            f"from a span shorter than {LONG_WINDOW_DAYS} days is not graded."
        ),
        (
            "When GitHub times out on a page (HTTP 502, 503 or 504, a GraphQL timeout error, "
            f"or a body that is not valid JSON), the page is asked for again at half the size, down to {MIN_PAGE} per "
            "page, and the smaller size is kept for the rest of that list; each retry counts "
            "against the request budget. A group read that way lists it under "
            "page_size_reductions; a list that still timed out at the smallest size keeps the "
            "pages already read and makes its group partial. A connection that fails once made "
            "(a handshake failure, a reset or an early close) or a request that gets no "
            "response within its timeout is handled the same way."
        ),
    ]
