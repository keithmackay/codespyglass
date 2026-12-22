"""GitLab REST API adapter for explicitly selected projects.

Merge requests and issues are read through the shared hosted helpers:

- `hosted_slicing.read_slices` reads the whole window newest first in created-date slices
  (`created_after` / `created_before`, both inclusive in GitLab's API, so a half-open slice
  asks up to one microsecond before its end). GitLab leaves out `X-Total` above 10,000 records,
  so a slice whose total is above that (or left out while `X-Per-Page` is present) is halved,
  down to one minute; a minute that is still above it is read to its end with its total
  recorded as unknown.
- `hosted_paging.read_pages` reads each slice's pages: merge requests by offset (`page`), issues
  by keyset (`pagination=keyset`, GitLab 18.3 and later) after a one-row request for the total.
  A timeout, a failed connection, HTTP 502/503/504 or an invalid JSON body asks the page again
  at half the size, down to 5 rows. HTTP 429 is waited out (`Retry-After`, else
  `RateLimit-ResetTime`, else `RateLimit-Reset`; at most 60 s a wait and never past the time
  budget) before the read stops as rate-limited.
- A response reporting `RateLimit-Remaining` at or below the reserve (10% of `RateLimit-Limit`,
  at least 5) waits for `RateLimit-Reset` within the same bounds, else the read stops at the
  reserve.
- The optional budget (`IntegrationConfig.budget`) is taken before every request, a retry
  included. The safety bounds are 1,000 pages a slice and 200,000 rows a list.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from codespyglass.hosted_budget import Budget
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
    read_slices,
)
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
from codespyglass.network_tls import tls_failure_message, urlopen_verified

# The safety bound of one slice's list, in pages of PAGE_SIZE (the old fixed cap was 20 pages
# a list); --hosted-max-requests/--hosted-max-seconds are the working limit when given.
MAX_PAGES = 1000
PAGE_SIZE = 100
# GitLab leaves out X-Total and X-Total-Pages when a list holds more than 10,000 records.
TOTAL_CEILING = 10_000
MIN_SLICE = MINUTE
# Stop (or wait for the reset) once RateLimit-Remaining is at or below this share of
# RateLimit-Limit, and never below RATE_FLOOR requests.
RATE_RESERVE_SHARE = 10  # percent
RATE_FLOOR = 5
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
PROJECT_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
RATE_LIMITED_MESSAGE = "GitLab API rate limit was reached."
FOREIGN_HOST_MESSAGE = "GitLab pagination returned an unexpected host."
SHAPE_MESSAGE = "GitLab returned an unexpected response shape."
DETAILS_MISSING = "Some approval or issue details were unavailable."
MERGE_REQUESTS = "GitLab merge requests"
ISSUES = "GitLab issues"
# Stops after which no later list or approval is asked for.
SESSION_STOPS = frozenset(
    {StopReason.BUDGET, StopReason.TIME, StopReason.RATE_LIMITED, StopReason.RESERVE}
)

Headers = Mapping[str, str] | Any


def _string_field(record: dict[str, object], key: str) -> str | None:
    value = record.get(key)
    return value if isinstance(value, str) else None


def _header(headers: Headers, name: str) -> str | None:
    """A response header, case-insensitively; None when absent."""
    if not headers:
        return None
    value = headers.get(name)
    if value is None and hasattr(headers, "items"):
        wanted = name.casefold()
        value = next((v for k, v in headers.items() if str(k).casefold() == wanted), None)
    return str(value) if value is not None else None


def _int_header(headers: Headers, name: str) -> int | None:
    text = (_header(headers, name) or "").strip()
    return int(text) if text.isdigit() else None


def _gitlab_time(moment: datetime) -> str:
    """A UTC time as GitLab's created_after / created_before accept it (ISO 8601)."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _created(row: Any) -> datetime | None:
    value = row.get("created_at") if isinstance(row, dict) else None
    try:
        stamp = datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None
    if stamp is None:
        return None
    return stamp.astimezone(UTC) if stamp.tzinfo else stamp.replace(tzinfo=UTC)


def _identity(row: Any) -> int | None:
    iid = row.get("iid") if isinstance(row, dict) else None
    return iid if isinstance(iid, int) and not isinstance(iid, bool) else None


def _dict_rows(payload: object) -> list[dict[str, object]]:
    if not isinstance(payload, list) or any(not isinstance(row, dict) for row in payload):
        raise _ApiFailure(SHAPE_MESSAGE)
    return payload


def _classify(error: Exception) -> str | None:
    return error.cause if isinstance(error, _ApiFailure) else None


def _with_per_page(url: str, size: int) -> str:
    """A keyset `next` link asked at another page size (the cursor is kept)."""
    parts = urllib.parse.urlsplit(url)
    query = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query) if k != "per_page"]
    query.append(("per_page", str(size)))
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))


class _ListRead:
    """One list read in slices: the slicer's result and the sanitised error, if any."""

    def __init__(self, result: SliceResult | None, failures: list[str], stop: str | None):
        self.result = result
        self.failures = failures
        self.stop = stop  # what ended the list early, or None


class GitLabAdapter:
    capabilities = IntegrationCapabilities(
        provider="gitlab",
        product="GitLab project (merge requests, approvals, issues)",
        pull_requests=True,
        reviews=True,
        issues=True,
        ci_metadata=False,
        credential_env="GITLAB_TOKEN",
    )

    def __init__(
        self,
        host: str = "https://gitlab.com",
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
    ) -> None:
        parsed = urllib.parse.urlsplit(host)
        if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
            raise ValueError("GitLab host must be an HTTPS origin without credentials or a path")
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise ValueError("GitLab host must be an HTTPS origin without credentials or a path")
        self.origin = f"https://{parsed.netloc.lower()}"
        self._sleep, self._clock, self._wall = sleep, clock, wall
        self.budget: Budget | None = None  # the current collection's budget (IntegrationConfig)
        self._backoff = backoff_for(None, sleep, clock)
        self._headers: Headers = {}  # the last response's headers
        self._low: float | None = None  # seconds to the quota reset once at the reserve
        self._halted: str | None = None  # a stop that ends the whole collection

    def collect(
        self,
        config: IntegrationConfig,
        token: str | None,
        project: str | None = None,
    ) -> IntegrationResult:
        project_path = project or config.target
        if not PROJECT_PATTERN.fullmatch(project_path):
            return IntegrationResult(
                "gitlab",
                project_path,
                "failed",
                self.capabilities,
                message="Target must be an explicit GitLab project path.",
            )
        if config.since and config.until and config.since > config.until:
            return IntegrationResult(
                "gitlab",
                project_path,
                "failed",
                self.capabilities,
                message="Collection start must be on or before collection end.",
            )
        if not token:
            return IntegrationResult(
                "gitlab",
                project_path,
                "skipped",
                self.capabilities,
                message="Set GITLAB_TOKEN with read_api scope to enable GitLab collection.",
            )

        project_id = urllib.parse.quote(project_path, safe="")
        self.budget = config.budget
        self._backoff = backoff_for(config.budget, self._sleep, self._clock)
        self._low, self._halted = None, None
        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        window = self._window(since, until)

        merge_list = self._read_list(
            f"/api/v4/projects/{project_id}/merge_requests", "merge requests",
            MERGE_REQUESTS, window, token, keyset=False,
        )  # fmt: skip
        merge_rows = self._kept(merge_list, since, until)
        evidence: list[HostedEvidence] = []
        details_missing = False
        for item in merge_rows:
            iid = item["iid"]
            if self._halted is not None:
                details_missing = True
                approvals: dict[str, object] = {}
            else:
                approvals, approval_status, _ = self._collect_object(
                    f"/api/v4/projects/{project_id}/merge_requests/{iid}/approvals", token
                )
                details_missing = details_missing or approval_status != "completed"
            evidence.append(self._merge_request(item, approvals))

        if self._halted is None:
            issue_list = self._read_list(
                f"/api/v4/projects/{project_id}/issues", "issues", ISSUES, window, token,
                keyset=True,
            )  # fmt: skip
        else:
            issue_list = _ListRead(None, [], self._halted)
        issue_rows = self._kept(issue_list, since, until)
        evidence.extend(
            HostedEvidence(
                kind="issue",
                identifier=str(item["iid"]),
                state=_string_field(item, "state"),
                created_at=_string_field(item, "created_at"),
                updated_at=_string_field(item, "updated_at"),
            )
            for item in issue_rows
        )
        details_missing = details_missing or issue_list.stop is not None

        merged = self._record(config, merge_list, merge_rows, MERGE_REQUESTS)
        issues = self._record(config, issue_list, issue_rows, ISSUES)
        # A failed issue list keeps its sanitised reason out of the message, as before; a
        # failed merge-request list names it; a stopped list says how much was read.
        parts = [DETAILS_MISSING if details_missing else None]
        if merge_list.stop == StopReason.ERROR:
            parts.append(merge_list.failures[-1] if merge_list.failures else merged["sentence"])
        elif merged["state"] != "complete":
            parts.append(merged["sentence"])
        if issue_list.stop not in {None, StopReason.ERROR} or (
            issue_list.stop is None and issues["state"] != "complete"
        ):
            parts.append(issues["sentence"])
        partial = details_missing or any(r["state"] != "complete" for r in (merged, issues))
        return IntegrationResult(
            "gitlab",
            project_path,
            "partial" if partial else "completed",
            self.capabilities,
            sorted(evidence, key=lambda record: (record.kind, record.identifier)),
            " ".join(filter(None, parts)) or None,
            [merged, issues],
        )

    # --- the lists ------------------------------------------------------------------------

    def _window(self, since: datetime | None, until: datetime | None) -> Slice:
        """The window read in slices: the collection window, else all history up to now. The
        end is one second past `until` (included) so a slice never drops its last second."""
        start = since or datetime.combine(HISTORY_START, datetime.min.time(), UTC)
        if until is not None:
            return Slice(start, until + timedelta(seconds=1))
        now = datetime.fromtimestamp(self._wall(), UTC)
        return Slice(start, max(now, start) + MINUTE)

    def _list_url(self, path: str, part: Slice, extra: dict[str, str | int]) -> str:
        params: dict[str, str | int] = {
            "state": "all",
            "scope": "all",
            "order_by": "created_at",
            "sort": "desc",
            "created_after": _gitlab_time(part.start),
            "created_before": _gitlab_time(part.stop - timedelta(microseconds=1)),
            **extra,
        }
        return f"{self.origin}{path}?{urllib.parse.urlencode(params)}"

    def _pages(
        self, fetch: Callable[[Any, int | None], Page], start: Any, label: str, where: str
    ) -> PageResult:
        return read_pages(
            fetch, start=start, page_size=PageSize(label, PAGE_SIZE),
            cap=PageCap(MAX_PAGES, PAGE_SIZE), classify=_classify, backoff=self._backoff,
            before_request=self._before(where), errors=(_ApiFailure,),
        )  # fmt: skip

    def _once(self, url: str, token: str, where: str) -> PageResult:
        def fetch(_token: Any, _size: int | None) -> Page:
            return Page([self._checked(url, token)[0]])

        return read_pages(
            fetch, cap=PageCap(1, None), classify=_classify, backoff=self._backoff,
            before_request=self._before(where), errors=(_ApiFailure,),
        )  # fmt: skip

    def _read_list(
        self, path: str, label: str, where: str, window: Slice, token: str, *, keyset: bool
    ) -> _ListRead:
        failures: list[str] = []

        def finished(part: Slice, result: PageResult, total: int | None) -> SliceRead:
            if result.stop == StopReason.ERROR:
                failures.append(result.detail or SHAPE_MESSAGE)
            rows = [row for row in result.rows if (when := _created(row)) and part.contains(when)]
            return SliceRead(rows, total, None if result.complete else result.stop)

        def split(total: int | None, above: bool, split_over: int | None) -> bool:
            over = above or (total is not None and split_over is not None and total > split_over)
            return split_over is not None and over

        def read_offset(part: Slice, split_over: int | None, _remaining: int | None) -> SliceRead:
            first: dict[str, Any] = {"total": None, "split": False}

            def fetch(offset: Any, size: int | None) -> Page:
                step, start = size or PAGE_SIZE, int(offset or 0)
                number = start // step + 1  # the page holding `start`; its earlier rows skipped
                url = self._list_url(path, part, {"per_page": step, "page": number})
                payload, link = self._checked(url, token)
                rows = _dict_rows(payload)
                following = self._next_link(link)
                if start == 0:
                    total, above = self._total()
                    first["total"] = total
                    if split(total, above, split_over):
                        first["split"] = True
                        return Page([], None)
                # The next position is the end of this page whatever it returned (GitLab may
                # leave out rows the token cannot see); rows met twice are de-duplicated.
                rows = rows[start - (number - 1) * step :]
                return Page(rows, number * step if following else None)

            result = self._pages(fetch, 0, label, where)
            if first["split"]:
                return SliceRead([], first["total"] or TOTAL_CEILING + 1)
            return finished(part, result, first["total"])

        def read_keyset(part: Slice, split_over: int | None, _remaining: int | None) -> SliceRead:
            probe = self._once(self._list_url(path, part, {"per_page": 1}), token, where)
            if not probe.complete:
                if probe.stop == StopReason.ERROR:
                    failures.append(probe.detail or SHAPE_MESSAGE)
                return SliceRead([], None, probe.stop)
            total, above = self._total()
            if split(total, above, split_over):
                return SliceRead([], total or TOTAL_CEILING + 1)
            if total == 0:
                return SliceRead([], 0)

            def fetch(link: Any, size: int | None) -> Page:
                step = size or PAGE_SIZE
                url = (
                    _with_per_page(link, step)
                    if link
                    else self._list_url(path, part, {"per_page": step, "pagination": "keyset"})
                )
                payload, header = self._checked(url, token)
                rows = _dict_rows(payload)
                following = self._next_link(header)
                return Page(rows, following if rows else None)

            return finished(part, self._pages(fetch, None, label, where), total)

        result = read_slices(
            read_keyset if keyset else read_offset, window=window, ceiling=TOTAL_CEILING,
            identity=_identity, stamp=_created, min_slice=MIN_SLICE, max_rows=MAX_RECORDS,
        )  # fmt: skip
        stop = str(result.stop) if result.stopped else None
        if stop in SESSION_STOPS and self._halted is None:
            self._halted = stop
        return _ListRead(result, failures, stop)

    def _kept(
        self, listing: _ListRead, since: datetime | None, until: datetime | None
    ) -> list[dict[str, Any]]:
        """Rows read (in full slices and the slice a stop interrupted) inside the window."""
        if listing.result is None:
            return []
        rows = []
        for row in listing.result.seen:
            created = _string_field(row, "created_at")
            if created is not None and self._in_window(created, since, until):
                rows.append(row)
        return rows

    def _record(
        self,
        config: IntegrationConfig,
        listing: _ListRead,
        rows: list[dict[str, Any]],
        noun: str,
    ) -> dict[str, Any]:
        result = listing.result
        limit = {StopReason.PAGE_CAP: MAX_PAGES, ROW_LIMIT: MAX_RECORDS}.get(listing.stop or "")
        matched = window_total(result, TOTAL_CEILING) if result is not None else None
        return list_coverage(
            config, [_string_field(row, "created_at") for row in rows], listing.stop,
            matched=matched, limit=limit,
        ).record(noun)  # fmt: skip

    def _merge_request(self, item: dict[str, Any], approvals: dict[str, object]) -> HostedEvidence:
        approvers: set[str] = set()
        approved_times: list[str] = []
        approved_by = approvals.get("approved_by", [])
        if isinstance(approved_by, list):
            for approval in approved_by:
                if not isinstance(approval, dict):
                    continue
                user = approval.get("user")
                username = user.get("username") if isinstance(user, dict) else None
                if isinstance(username, str):
                    approvers.add(username)
                approved_at = approval.get("approved_at")
                if isinstance(approved_at, str):
                    approved_times.append(approved_at)
        names = tuple(sorted(approvers, key=str.casefold))
        return HostedEvidence(
            kind="merge_request",
            identifier=str(item["iid"]),
            state=_string_field(item, "state"),
            created_at=_string_field(item, "created_at"),
            updated_at=_string_field(item, "updated_at"),
            reviewers=names,
            review_states=tuple("approved" for _ in names),
            last_reviewed_at=max(approved_times) if approved_times else None,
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
        at the reserve (or stop there), then take one request from the budget, if any."""

        def before() -> str | None:
            if self._low is not None:
                if self._low < 0 or not self._backoff.wait(1, self._low):
                    return StopReason.RESERVE
                self._low = None
            return self.budget.take(where) if self.budget is not None else None

        return before

    def _note_quota(self, headers: Headers) -> None:
        """Record whether a response left RateLimit-Remaining at or below the reserve, and
        how long until RateLimit-Reset (-1 when GitLab did not say)."""
        remaining = _int_header(headers, "RateLimit-Remaining")
        if remaining is None:
            self._low = None
            return
        limit = _int_header(headers, "RateLimit-Limit") or 0
        if remaining > max(RATE_FLOOR, limit * RATE_RESERVE_SHARE // 100):
            self._low = None
            return
        reset = _int_header(headers, "RateLimit-Reset")
        self._low = max(0.0, reset - self._wall()) if reset is not None else -1.0

    def _throttle_wait(self, headers: Headers) -> float | None:
        """Seconds to wait after HTTP 429: Retry-After, else RateLimit-ResetTime (a date),
        else RateLimit-Reset (Unix time); None when GitLab gave none."""
        wait = parse_retry_after(_header(headers, "Retry-After"))
        if wait is None:
            now = datetime.fromtimestamp(self._wall(), UTC)
            wait = parse_retry_after(_header(headers, "RateLimit-ResetTime"), now)
        if wait is None:
            reset = _int_header(headers, "RateLimit-Reset")
            wait = max(0.0, reset - self._wall()) if reset is not None else None
        return wait

    def _total(self) -> tuple[int | None, bool]:
        """The last response's X-Total, and whether GitLab left it out above 10,000 records
        (paging headers present, total absent)."""
        total = _int_header(self._headers, "X-Total")
        above = total is None and _header(self._headers, "X-Per-Page") is not None
        return total, above

    # --- requests -------------------------------------------------------------------------

    def _checked(self, url: str, token: str) -> tuple[object, str]:
        """One request: its payload and Link header. Raises Throttled on HTTP 429 and
        _ApiFailure (with a timeout cause when a smaller page may help) otherwise."""
        self._headers = {}
        try:
            payload, link = self._request_json_with_link(url, token)
        except _ApiFailure as exc:
            if exc.throttled:
                raise Throttled(exc.retry_after) from None
            raise
        self._note_quota(self._headers)
        return payload, link

    def _collect_object(self, path: str, token: str) -> tuple[dict[str, object], str, str | None]:
        result = self._once(f"{self.origin}{path}", token, "GitLab approvals")
        if not result.complete:
            if result.stop in SESSION_STOPS and self._halted is None:
                self._halted = result.stop
            return {}, "partial", result.detail
        payload = result.rows[0]
        if not isinstance(payload, dict):
            return {}, "partial", SHAPE_MESSAGE
        return payload, "completed", None

    def _get_json(self, url: str, token: str) -> tuple[object, str, str | None]:
        """One request, with no retry: its payload, status and sanitised message."""
        try:
            payload, _ = self._request_json_with_link(url, token)
        except _ApiFailure as exc:
            return {}, "partial", str(exc)
        return payload, "completed", None

    def _request_json(self, url: str, token: str) -> object:
        payload, _ = self._request_json_with_link(url, token)
        return payload

    def _request_json_with_link(self, url: str, token: str) -> tuple[object, str]:
        """One GET: the payload and Link header; the headers are kept in `_headers`."""
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "PRIVATE-TOKEN": token,
                "User-Agent": "CodeSpyglass",
            },
        )
        try:
            with urlopen_verified(request, timeout=TIMEOUT_SECONDS) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                headers = getattr(response, "headers", None) or {}
            self._headers = headers
            link = _header(headers, "Link") or ""
            if len(raw) > MAX_RESPONSE_BYTES:
                raise _ApiFailure("GitLab response exceeded the configured size limit.")
            return json.loads(raw), link
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                wait = self._throttle_wait(exc.headers)
                raise _ApiFailure(RATE_LIMITED_MESSAGE, throttled=True, retry_after=wait) from None
            if exc.code in {401, 403}:
                raise _ApiFailure(
                    "GitLab denied access; check the token's read_api scope."
                ) from None
            if exc.code == 404:
                raise _ApiFailure(
                    "GitLab project or resource was not found or is not accessible."
                ) from None
            raise _ApiFailure(
                f"GitLab API request failed with HTTP {exc.code}.",
                cause=timeout_cause(status=exc.code),
            ) from None
        except (OSError, TimeoutError) as exc:
            tls = tls_failure_message("GitLab API", exc)
            raise _ApiFailure(
                tls or "GitLab API request failed or timed out.",
                cause=None if tls else network_cause(exc),
            ) from None
        except (json.JSONDecodeError, UnicodeDecodeError):
            # A gateway's HTML page after a long request: ask a smaller page.
            raise _ApiFailure("GitLab returned invalid JSON.", cause=MALFORMED) from None

    def _same_origin(self, url: str) -> bool:
        parsed = urllib.parse.urlsplit(url)
        return (
            parsed.scheme == "https"
            and parsed.netloc.lower() == urllib.parse.urlsplit(self.origin).netloc
        )

    def _next_link(self, header: str) -> str | None:
        """The same-origin `rel="next"` URL of a Link header, or None; another host is an
        error."""
        for part in header.split(","):
            match = re.match(r'\s*<([^>]+)>\s*;\s*rel="next"\s*$', part)
            if match:
                target = str(urllib.parse.urljoin(self.origin, match.group(1)))
                if not self._same_origin(target):
                    raise _ApiFailure(FOREIGN_HOST_MESSAGE)
                return target
        return None


class _ApiFailure(Exception):
    """A failed request with a fixed, sanitised message. `throttled` marks HTTP 429 (with
    its wait in seconds, if GitLab gave one) and `cause` a timeout a smaller page may help."""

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


def collect_gitlab(
    project: str,
    since: datetime | None = None,
    until: datetime | None = None,
    host: str = "https://gitlab.com",
    token: str | None = None,
    budget: Budget | None = None,
) -> IntegrationResult:
    """Run explicit GitLab collection using `GITLAB_TOKEN` by default.

    `budget` (optional) bounds the requests and seconds; see IntegrationConfig.
    """
    return GitLabAdapter(host).collect(
        IntegrationConfig(target=project, since=since, until=until, budget=budget),
        token or os.environ.get("GITLAB_TOKEN"),
    )
