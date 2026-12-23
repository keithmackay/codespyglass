"""GitHub REST API adapter for explicitly selected repositories (`codespyglass integrate github`).

Pull requests, their reviews and issues are read through the shared hosted helpers, with the
GitHub-specific rules the scan flow (`insights/hosted.py`, `insights/github_signals.py`) uses:

- Pull requests come from "List pull requests" (`GET /repos/{owner}/{repo}/pulls`), which has no
  date filter and no result ceiling but sorts by creation (`sort=created&direction=desc`), so
  `hosted_slicing.read_slices` reads the window as one newest-first slice and the list ends at
  the first page that reaches back before the window. Rows met twice (a pull request opened
  while the list is read pushes the others one place down) are de-duplicated by number.
- Issues come from "Search issues and pull requests" (`GET /search/issues`) with
  `repo:OWNER/REPO is:issue created:FROM..TO`: the search reports `total_count` and returns at
  most 1,000 results a query, so a slice above 1,000 is halved (newer half first) by days,
  hours and then minutes; a minute still above it keeps its 1,000 issues and is reported as a
  result cap. The `created` range is the scan flow's own (`github_signals._created`):
  inclusive, written to the second, so neighbouring slices share no second and leave none out.
  (The issue list endpoint's `since` filters on the update time and it returns pull requests
  too, so it cannot be cut by creation date.)
- Each list (and each pull request's reviews) is paged by `hosted_paging.read_pages` following
  GitHub's `Link: rel="next"`. A timeout, a connection that failed once made, HTTP 502/503/504,
  an invalid JSON body or an `incomplete_results` search asks the page again at half the
  `per_page` from the same row (`github_signals._resize`), down to 5.
- HTTP 429, or 403 with `X-RateLimit-Remaining: 0` or a rate-limit message (a secondary
  limit), is waited out as GitHub's documentation asks: `Retry-After`, else until
  `X-RateLimit-Reset` when nothing remains, else one minute; at most 60 s a wait, three retries,
  and never past the time budget, after which the read stops as rate-limited.
- A response reporting fewer core requests left than the scan flow's reserve
  (`github_signals.rate_reserve`: 10% of the hourly limit, at least 100) waits for the reset
  when it is within 60 s, else the collection stops at the reserve; the search allowance
  (30 a minute) is waited out the same way once it reaches zero.
- The optional budget (`IntegrationConfig.budget`) is taken before every request, a retry
  included. The safety bounds are 2,000 pages a list or slice and 200,000 rows a list.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from codespyglass.env_file import credential
from codespyglass.hosted_budget import Budget
from codespyglass.hosted_coverage import NOT_READ, Coverage, Window
from codespyglass.hosted_paging import (
    MALFORMED,
    Page,
    PageCap,
    PageResult,
    PageSize,
    StopReason,
    Throttled,
    parse_retry_after,
    read_pages,
    timeout_cause,
)
from codespyglass.hosted_slicing import (
    MINUTE,
    ROW_LIMIT,
    Slice,
    SliceRead,
    SliceResult,
    floor_to,
    read_slices,
)
from codespyglass.insights.github_signals import _created as created_range
from codespyglass.insights.github_signals import _resize, rate_reserve
from codespyglass.insights.hosted import _GITHUB_LINK_NEXT, GITHUB_API, _github_error_key
from codespyglass.integrations.azure_paging import (
    HISTORY_START,
    MAX_RECORDS,
    backoff_for,
    network_cause,
    window_total,
)
from codespyglass.integrations.base import (
    HostedEvidence,
    IntegrationCapabilities,
    IntegrationConfig,
    IntegrationResult,
    list_coverage,
)
from codespyglass.integrations.gitlab import _header, _int_header
from codespyglass.network_tls import tls_failure_message, urlopen_verified

API_ROOT = GITHUB_API
PAGE_SIZE = 100
# The safety bound of one list or slice, in pages of PAGE_SIZE (the old fixed cap was 20 pages
# a list); --hosted-max-requests/--hosted-max-seconds are the working limit when given.
MAX_PAGES = 2000
# GitHub's search returns at most 1,000 results for one query.
SEARCH_CEILING = 1000
MIN_SLICE = MINUTE
SECOND = timedelta(seconds=1)
# The pull-request list has no ceiling: its one slice is never halved.
NO_CEILING = MAX_RECORDS + 1
# GitHub: a secondary rate limit with neither Retry-After nor X-RateLimit-Remaining 0 is
# waited out for at least one minute.
SECONDARY_WAIT = 60.0
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
REPO_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
RATE_LIMITED_MESSAGE = "GitHub API rate limit was reached."
SHAPE_MESSAGE = "GitHub returned an unexpected response shape."
INCOMPLETE = "an incomplete search result"
DETAILS_MISSING = "Some issue or review details were unavailable."
PULL_REQUESTS = "GitHub pull requests"
ISSUES = "GitHub issues"
# Stops after which no later list or review is asked for.
SESSION_STOPS = frozenset(
    {StopReason.BUDGET, StopReason.TIME, StopReason.RATE_LIMITED, StopReason.RESERVE}
)


def _string_field(record: dict[str, object], key: str) -> str | None:
    value = record.get(key)
    return value if isinstance(value, str) else None


def _created_at(row: Any) -> datetime | None:
    value = row.get("created_at") if isinstance(row, dict) else None
    try:
        stamp = datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None
    if stamp is None:
        return None
    return stamp.astimezone(UTC) if stamp.tzinfo else stamp.replace(tzinfo=UTC)


def _number(row: Any) -> int | None:
    number = row.get("number") if isinstance(row, dict) else None
    return number if isinstance(number, int) and not isinstance(number, bool) else None


def _list_rows(payload: object) -> list[dict[str, Any]]:
    if not isinstance(payload, list) or any(not isinstance(row, dict) for row in payload):
        raise _ApiFailure(SHAPE_MESSAGE)
    return payload


def _classify(error: Exception) -> str | None:
    return error.cause if isinstance(error, _ApiFailure) else None


def _page_end(url: str) -> int:
    """The row after the last one a numbered page asks for (`page * per_page`)."""
    values = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
    page, size = values.get("page", "1"), values.get("per_page", str(PAGE_SIZE))
    return int(page) * int(size) if page.isdigit() and size.isdigit() else 0


def _url(path: str, params: dict[str, str | int]) -> str:
    return f"{API_ROOT}{path}?{urllib.parse.urlencode(params)}"


class _ListRead:
    """One list read in slices: the slicer's result, the sanitised error and the stop."""

    def __init__(self, result: SliceResult | None, failure: str | None, stop: str | None):
        self.result = result
        self.failure = failure
        self.stop = stop  # what ended the list early, or None


class GitHubAdapter:
    capabilities = IntegrationCapabilities(
        provider="github",
        product="GitHub repository (pull requests, reviews, issues)",
        pull_requests=True,
        reviews=True,
        issues=True,
        ci_metadata=False,
        credential_env="GITHUB_TOKEN",
    )

    def __init__(
        self,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
    ) -> None:
        self._sleep, self._clock, self._wall = sleep, clock, wall
        self.budget: Budget | None = None  # the current collection's budget (IntegrationConfig)
        self._backoff = backoff_for(None, sleep, clock)
        self._low: float | None = None  # seconds to the quota reset once below the reserve
        self._halted: str | None = None  # a stop that ends the whole collection

    def collect(self, config: IntegrationConfig, token: str | None) -> IntegrationResult:
        if not REPO_PATTERN.fullmatch(config.target):
            return IntegrationResult(
                "github",
                config.target,
                "failed",
                self.capabilities,
                message="Target must be an explicit owner/repository pair.",
            )
        if config.since and config.until and config.since > config.until:
            return IntegrationResult(
                "github",
                config.target,
                "failed",
                self.capabilities,
                message="Collection start must be on or before collection end.",
            )
        if not token:
            return IntegrationResult(
                "github",
                config.target,
                "skipped",
                self.capabilities,
                message="Set GITHUB_TOKEN to enable the opt-in read-only GitHub collection.",
            )

        self.budget = config.budget
        self._backoff = backoff_for(config.budget, self._sleep, self._clock)
        self._low, self._halted = None, None
        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        window = self._window(since, until)

        pulls = self._read_pulls(config.target, window, token)
        pull_rows = self._kept(pulls, since, until)
        evidence: list[HostedEvidence] = []
        details_missing = False
        for item in pull_rows:
            reviews, complete = self._reviews(config.target, item["number"], token)
            details_missing = details_missing or not complete
            evidence.append(self._pull_request(item, reviews))
        pull_record = self._record(config, pulls, pull_rows, PULL_REQUESTS, search=False)

        if pulls.stop == StopReason.ERROR:
            # As before, a pull-request list that failed ends the collection: issues not read.
            issues = _ListRead(None, None, None)
            unread = Coverage(NOT_READ, 0, Window.times(config.since, config.until))
            issue_record = unread.record(ISSUES)
        else:
            if self._halted is None:
                issues = self._read_issues(config.target, window, token)
            else:
                issues = _ListRead(None, None, self._halted)
            issue_rows = self._kept(issues, since, until)
            evidence.extend(
                HostedEvidence(
                    kind="issue",
                    identifier=str(item["number"]),
                    state=_string_field(item, "state"),
                    created_at=_string_field(item, "created_at"),
                    updated_at=_string_field(item, "updated_at"),
                )
                for item in issue_rows
                if "pull_request" not in item
            )
            issue_record = self._record(config, issues, issue_rows, ISSUES, search=True)

        # A failed issue list or review keeps its reason out of the message, as before; a
        # failed pull-request list names it; a stopped or short list says how much was read.
        details_missing = details_missing or issues.stop == StopReason.ERROR
        parts = [DETAILS_MISSING if details_missing else None]
        if pulls.stop == StopReason.ERROR:
            parts.append(pulls.failure or pull_record["sentence"])
        elif pull_record["state"] != "complete":
            parts.append(pull_record["sentence"])
        if issues.stop not in {None, StopReason.ERROR} or (
            issues.result is not None
            and issues.stop is None
            and issue_record["state"] != "complete"
        ):
            parts.append(issue_record["sentence"])
        partial = (
            details_missing
            or pulls.stop == StopReason.ERROR
            or any(r["state"] != "complete" for r in (pull_record, issue_record))
        )
        return IntegrationResult(
            "github",
            config.target,
            "partial" if partial else "completed",
            self.capabilities,
            sorted(evidence, key=lambda item: (item.kind, item.identifier)),
            " ".join(filter(None, parts)) or None,
            [pull_record, issue_record],
        )

    # --- the lists ------------------------------------------------------------------------

    def _window(self, since: datetime | None, until: datetime | None) -> Slice:
        """The window read in slices, on whole seconds: the collection window (its last second
        included), else all history up to now."""
        start = floor_to(since, SECOND) if since else floor_to(_history_start(), SECOND)
        if until is not None:
            stop = floor_to(until, SECOND) + SECOND
        else:
            stop = floor_to(datetime.fromtimestamp(self._wall(), UTC), SECOND) + MINUTE
        return Slice(start, max(stop, start + SECOND))

    def _pages(
        self,
        url: str,
        token: str,
        where: str,
        rows_of: Callable[[object], list[dict[str, Any]]],
        *,
        after_page: Callable[[Page], str | None] | None = None,
        stop_at: int | None = None,
    ) -> PageResult:
        """A REST list from `url`, following GitHub's Link header; a smaller page after a
        timeout starts from the same row. With `stop_at`, no page past that row is asked."""

        def fetch(link: Any, size: int | None) -> Page:
            target, skip = _resize(str(link), size or PAGE_SIZE)
            payload, link_header = self._checked(target, token)
            rows = rows_of(payload)[skip:]
            match = _GITHUB_LINK_NEXT.search(link_header)
            following = match.group(1) if match else None
            if stop_at is not None and _page_end(target) >= stop_at:
                following = None
            return Page(rows, following if rows else None)

        return read_pages(
            fetch, start=url, page_size=PageSize(where, PAGE_SIZE),
            cap=PageCap(MAX_PAGES, PAGE_SIZE), classify=_classify, backoff=self._backoff,
            before_request=self._before(where), after_page=after_page, errors=(_ApiFailure,),
        )  # fmt: skip

    @staticmethod
    def _finished(
        part: Slice, result: PageResult, count: int | None, failures: list[str]
    ) -> SliceRead:
        if result.stop == StopReason.ERROR:
            failures.append(result.detail or SHAPE_MESSAGE)
        rows = [row for row in result.rows if (when := _created_at(row)) and part.contains(when)]
        return SliceRead(rows, count, None if result.complete else result.stop)

    def _read_pulls(self, target: str, window: Slice, token: str) -> _ListRead:
        failures: list[str] = []

        def read(part: Slice, _split_over: int | None, _remaining: int | None) -> SliceRead:
            def reaches_before(page: Page) -> str | None:
                older = any((when := _created_at(row)) and when < part.start for row in page.rows)
                return StopReason.COMPLETE if older else None

            url = _url(
                f"/repos/{target}/pulls",
                {"state": "all", "sort": "created", "direction": "desc",
                 "per_page": PAGE_SIZE, "page": 1},
            )  # fmt: skip
            result = self._pages(url, token, PULL_REQUESTS, _list_rows, after_page=reaches_before)
            return self._finished(part, result, None, failures)

        return self._sliced(read, window, NO_CEILING, failures)

    def _read_issues(self, target: str, window: Slice, token: str) -> _ListRead:
        failures: list[str] = []

        def read(part: Slice, split_over: int | None, _remaining: int | None) -> SliceRead:
            meta: dict[str, int | None] = {"total": None}

            def rows_of(payload: object) -> list[dict[str, Any]]:
                items = payload.get("items") if isinstance(payload, dict) else None
                if not isinstance(payload, dict):
                    raise _ApiFailure(SHAPE_MESSAGE)
                rows = _list_rows(items)
                if payload.get("incomplete_results") is True:
                    raise _ApiFailure("GitHub search timed out.", cause=INCOMPLETE)
                total = payload.get("total_count")
                if meta["total"] is None and isinstance(total, int):
                    meta["total"] = total
                return rows

            def above(_page: Page) -> str | None:
                total = meta["total"]
                over = split_over is not None and total is not None and total > split_over
                return StopReason.COMPLETE if over else None

            query = f"repo:{target} is:issue created:{created_range(part)}"
            url = _url(
                "/search/issues",
                {"q": query, "sort": "created", "order": "desc", "per_page": PAGE_SIZE,
                 "page": 1},
            )  # fmt: skip
            result = self._pages(
                url, token, ISSUES, rows_of, after_page=above, stop_at=SEARCH_CEILING
            )
            total = meta["total"]
            if result.complete and above(Page([])) is not None:
                return SliceRead([], total)  # about to be halved; its rows are not kept
            return self._finished(part, result, total, failures)

        return self._sliced(read, window, SEARCH_CEILING, failures)

    def _sliced(
        self,
        read: Callable[[Slice, int | None, int | None], SliceRead],
        window: Slice,
        ceiling: int,
        failures: list[str],
    ) -> _ListRead:
        result = read_slices(
            read, window=window, ceiling=ceiling, identity=_number, stamp=_created_at,
            min_slice=MIN_SLICE, max_rows=MAX_RECORDS,
        )  # fmt: skip
        stop = str(result.stop) if result.stopped else None
        if stop in SESSION_STOPS and self._halted is None:
            self._halted = stop
        return _ListRead(result, failures[-1] if failures else None, stop)

    def _kept(
        self, listing: _ListRead, since: datetime | None, until: datetime | None
    ) -> list[dict[str, Any]]:
        """Rows read in full slices (and the whole minutes of a slice a stop interrupted)
        inside the window."""
        if listing.result is None:
            return []
        return [
            row
            for row in listing.result.rows
            if (created := _string_field(row, "created_at")) is not None
            and self._in_window(created, since, until)
        ]

    def _record(
        self,
        config: IntegrationConfig,
        listing: _ListRead,
        rows: list[dict[str, Any]],
        noun: str,
        *,
        search: bool,
    ) -> dict[str, Any]:
        result = listing.result
        stop = listing.stop
        limit = {StopReason.PAGE_CAP: MAX_PAGES, ROW_LIMIT: MAX_RECORDS}.get(stop or "")
        if stop is None and result is not None and result.truncated:
            stop, limit = ROW_LIMIT, SEARCH_CEILING  # a minute above the search ceiling
        matched = window_total(result, SEARCH_CEILING) if search and result is not None else None
        if search:
            rows = [row for row in rows if "pull_request" not in row]
        return list_coverage(
            config, [_string_field(row, "created_at") for row in rows], stop,
            matched=matched, limit=limit,
        ).record(noun)  # fmt: skip

    def _reviews(self, target: str, number: int, token: str) -> tuple[list[dict[str, Any]], bool]:
        """A pull request's reviews and whether they were read in full; none are asked for
        once the collection stopped."""
        if self._halted is not None:
            return [], False
        url = _url(f"/repos/{target}/pulls/{number}/reviews", {"per_page": PAGE_SIZE, "page": 1})
        result = self._pages(url, token, "GitHub reviews", _list_rows)
        if result.stop in SESSION_STOPS and self._halted is None:
            self._halted = result.stop
        return list(result.rows), result.complete

    @staticmethod
    def _pull_request(item: dict[str, Any], reviews: list[dict[str, Any]]) -> HostedEvidence:
        reviewers: set[str] = set()
        review_states: dict[str, str] = {}
        review_timestamps: list[str] = []
        for review in reviews:
            user = review.get("user")
            login = user.get("login") if isinstance(user, dict) else None
            if isinstance(login, str):
                reviewers.add(login)
                state = _string_field(review, "state")
                if state:
                    review_states[login] = state
            submitted = _string_field(review, "submitted_at")
            if submitted:
                review_timestamps.append(submitted)
        user = item.get("user")
        author = user.get("login") if isinstance(user, dict) else None
        return HostedEvidence(
            kind="pull_request",
            identifier=str(item["number"]),
            state=_string_field(item, "state"),
            created_at=_string_field(item, "created_at"),
            updated_at=_string_field(item, "updated_at"),
            reviewers=tuple(sorted(reviewers, key=str.casefold)),
            review_states=tuple(
                f"{login}:{review_states[login]}"
                for login in sorted(review_states, key=str.casefold)
            ),
            last_reviewed_at=max(review_timestamps) if review_timestamps else None,
            detail=f"author={author}; draft={bool(item.get('draft', False))}",
        )

    @staticmethod
    def _in_window(created: str, since: datetime | None, until: datetime | None) -> bool:
        try:
            timestamp = datetime.fromisoformat(created).astimezone(UTC)
        except ValueError:
            return False
        return not ((since and timestamp < since) or (until and timestamp > until))

    # --- throttling, the reserve and the budget -------------------------------------------

    def _before(self, where: str) -> Callable[[], str | None]:
        """The pager's `before_request`: wait for the quota reset when the last response was
        below the reserve (or stop there), then take one request from the budget, if any."""

        def before() -> str | None:
            if self._low is not None:
                if self._low < 0 or not self._backoff.wait(1, self._low):
                    return StopReason.RESERVE
                self._low = None
            return self.budget.take(where) if self.budget is not None else None

        return before

    def _note_quota(self, headers: Any) -> None:
        """Record whether a response left fewer requests than the reserve (the scan flow's
        `rate_reserve` for the core allowance; none left for another, such as search) and
        how long until X-RateLimit-Reset (-1 when GitHub did not say)."""
        remaining = _int_header(headers, "X-RateLimit-Remaining")
        if remaining is None:
            self._low = None
            return
        resource = (_header(headers, "X-RateLimit-Resource") or "core").strip().casefold()
        reserve = (
            rate_reserve(_int_header(headers, "X-RateLimit-Limit")) if resource == "core" else 1
        )
        if remaining >= reserve:
            self._low = None
            return
        reset = _int_header(headers, "X-RateLimit-Reset")
        self._low = max(0.0, reset - self._wall()) if reset is not None else -1.0

    def _throttle_wait(self, headers: Any) -> float:
        """Seconds to wait after a rate-limit response, in GitHub's documented order:
        Retry-After, else X-RateLimit-Reset when nothing remains, else one minute."""
        wait = parse_retry_after(_header(headers, "Retry-After"))
        if wait is not None:
            return wait
        reset = _int_header(headers, "X-RateLimit-Reset")
        if _header(headers, "X-RateLimit-Remaining") == "0" and reset is not None:
            return max(0.0, reset - self._wall())
        return SECONDARY_WAIT

    # --- requests -------------------------------------------------------------------------

    def _checked(self, url: str, token: str) -> tuple[object, str]:
        """One request: its payload and Link header. Raises Throttled on a rate limit and
        _ApiFailure (with a timeout cause when a smaller page may help) otherwise."""
        try:
            payload, headers = self._request(url, token)
        except _ApiFailure as exc:
            if exc.throttled:
                raise Throttled(exc.retry_after) from None
            raise
        self._note_quota(headers)
        return payload, _header(headers, "Link") or ""

    def _collect_endpoint(
        self, target: str, endpoint: str, token: str
    ) -> tuple[list[dict[str, object]], str, str | None]:
        """One request for a repository list, with no retry: its rows, status and sanitised
        message."""
        try:
            payload, _ = self._request(f"{API_ROOT}/repos/{target}/{endpoint}", token)
            return list(_list_rows(payload)), "completed", None
        except _ApiFailure as exc:
            return [], "partial", str(exc)

    def _request(self, url: str, token: str) -> tuple[object, Any]:
        """One read-only GET: the payload and the response headers."""
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "CodeSpyglass",
            },
        )
        try:
            with urlopen_verified(request, timeout=TIMEOUT_SECONDS) as response:
                headers = getattr(response, "headers", None) or {}
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise _ApiFailure("GitHub response exceeded the configured size limit.")
            return json.loads(raw), headers
        except urllib.error.HTTPError as exc:
            headers = exc.headers or {}
            if exc.code in {403, 429}:
                exhausted = _header(headers, "X-RateLimit-Remaining") == "0"
                key = _github_error_key(exc) if exc.code == 403 and not exhausted else None
                if exc.code == 429 or exhausted or key == "rate_limited":
                    raise _ApiFailure(
                        RATE_LIMITED_MESSAGE,
                        throttled=True,
                        retry_after=self._throttle_wait(headers),
                    ) from None
            if exc.code == 404:
                raise _ApiFailure("GitHub resource was not found or is not accessible.") from None
            if exc.code in {401, 403}:
                raise _ApiFailure(
                    "GitHub denied access; check the token's read-only permissions."
                ) from None
            raise _ApiFailure(
                f"GitHub API request failed with HTTP {exc.code}.",
                cause=timeout_cause(status=exc.code),
            ) from None
        except (OSError, TimeoutError) as exc:
            tls = tls_failure_message("GitHub API", exc)
            raise _ApiFailure(
                tls or "GitHub API request failed or timed out.",
                cause=None if tls else network_cause(exc),
            ) from None
        except (json.JSONDecodeError, UnicodeDecodeError):
            # A gateway's HTML page after a long request: ask a smaller page.
            raise _ApiFailure("GitHub returned invalid JSON.", cause=MALFORMED) from None


class _ApiFailure(Exception):
    """A failed request with a fixed, sanitised message. `throttled` marks a rate limit (with
    its wait in seconds) and `cause` a timeout a smaller page may help."""

    def __init__(
        self,
        message: str,
        *,
        throttled: bool = False,
        retry_after: float | None = None,
        cause: str | None = None,
    ):
        super().__init__(message)
        self.throttled = throttled
        self.retry_after = retry_after
        self.cause = cause


def _history_start() -> datetime:
    return datetime.combine(HISTORY_START, datetime.min.time(), UTC)


def collect_github(
    target: str,
    since: datetime | None = None,
    until: datetime | None = None,
    token: str | None = None,
    budget: Budget | None = None,
) -> IntegrationResult:
    """Run an explicit GitHub collection; default credential comes from environment.

    `budget` (optional) bounds the requests and seconds; see IntegrationConfig.
    """
    return GitHubAdapter().collect(
        IntegrationConfig(target=target, since=since, until=until, budget=budget),
        token or credential("GITHUB_TOKEN"),
    )
