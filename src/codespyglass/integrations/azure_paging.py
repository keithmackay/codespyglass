"""Shared paging for the Azure DevOps `integrate` adapters (Git, TFVC and Azure Boards).

Each adapter keeps its own request function, `request(url) -> (payload, status, message)`,
which never raises and returns a fixed, sanitised message on failure. This module drives it
through the shared pager (`hosted_paging.read_pages`):

- the optional budget (`IntegrationConfig.budget`) is taken before every request, a retry
  included; without one nothing is counted or refused;
- HTTP 429 is waited out with `Backoff` (Retry-After, else 1 s, 2 s, 4 s; at most 60 s a wait,
  never past the time budget) before the read stops as rate-limited;
- a timeout, a connection that failed once made, HTTP 502/503/504 or an invalid JSON body asks
  the page again at half the size, down to 5 rows;
- other failures end the read as an error with the adapter's message.

Nothing here opens a connection or keeps response bodies; every message is fixed text.
"""

from __future__ import annotations

import re
import socket
import ssl
import time
import urllib.error
from collections.abc import Callable, Sequence
from datetime import UTC, date, datetime
from typing import Any

from codespyglass.hosted_budget import Budget
from codespyglass.hosted_paging import (
    Backoff,
    Page,
    PageCap,
    PageResult,
    PageSize,
    Throttled,
    parse_retry_after,
    read_pages,
    timeout_cause,
)
from codespyglass.hosted_slicing import SPLIT, SliceResult

# The safety bound of an adapter list: pages of its first page size. The budget options are
# the working limit; this only stops a runaway list.
SAFETY_PAGES = 1000
# The safety bound of a list read in date slices (rows kept), and where an open window starts.
MAX_RECORDS = 200_000
HISTORY_START = date(2000, 1, 1)
_HTTP_STATUS = re.compile(r"HTTP (\d{3})\.$")

Request = Callable[[str], tuple[dict[str, object], str, str | None]]


class RequestFailed(Exception):
    """A request the adapter reported as failed; `message` is its sanitised text and
    `cause` how it ran out of time, if it did (see `hosted_paging.timeout_cause`)."""

    def __init__(self, message: str | None, cause: str | None = None):
        super().__init__(message or "Azure DevOps request failed.")
        self.message = message
        self.cause = cause


def network_cause(error: BaseException) -> str | None:
    """How a request with no HTTP response failed, as a timeout cause: no response within the
    request timeout, or a connection that failed once made. A name that did not resolve, a
    refused connection or a refused certificate is not one (a smaller page cannot help)."""
    reason = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(reason, (socket.gaierror, ssl.SSLCertVerificationError, ConnectionRefusedError)):
        return None
    network = "timeout" if isinstance(reason, TimeoutError) else "connection"
    return timeout_cause(network=network)


def http_cause(message: str | None) -> str | None:
    """A timeout cause from an adapter's fixed "... failed with HTTP 503." message."""
    match = _HTTP_STATUS.search(message or "")
    return timeout_cause(status=int(match.group(1))) if match else None


def classify(error: Exception) -> str | None:
    return error.cause if isinstance(error, RequestFailed) else None


def retry_after_of(error: urllib.error.HTTPError) -> float | None:
    """The Retry-After of an HTTP error in seconds, or None."""
    return parse_retry_after(error.headers.get("Retry-After")) if error.headers else None


def utc_stamp(moment: datetime) -> str:
    """A time as Azure DevOps query parameters and WIQL accept it (UTC, whole seconds)."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def window_total(result: SliceResult, ceiling: int) -> int | None:
    """The window's total from WIQL slice counts: their sum, or the whole window's count when
    a stop left later slices unread; None when a day stayed above `ceiling` (truncated)."""
    if result.truncated:
        return None
    if result.matched is not None:
        return result.matched
    first = result.outcomes[0] if result.outcomes else None
    if first is None or first.status == SPLIT or first.count is None or first.count > ceiling:
        return None
    return first.count


def dict_rows(payload: dict[str, object]) -> list[dict[str, object]] | None:
    """The `value` rows of a list page, or None when it is not a list of objects."""
    rows = payload.get("value")
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        return None
    return rows


def backoff_for(
    budget: Budget | None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> Backoff:
    """Waits for throttled requests that end before the budget's time budget, if any."""
    if budget is None:
        return Backoff(clock=clock, sleep=sleep)
    deadline = (budget.started or 0.0) + budget.max_seconds
    return Backoff(deadline=deadline, clock=budget.clock, sleep=sleep)


def budget_hook(budget: Budget | None, where: str) -> Callable[[], str | None] | None:
    """The pager's `before_request`: take one request from the budget, or say why not."""
    if budget is None:
        return None
    return lambda: budget.take(where)


class AdapterPaging:
    """One adapter's request function with its throttling and failure details.

    `request(url)` is the adapter's own call; `rate_limited` its HTTP 429 message;
    `retry_after()` and `cause()` read what the last call recorded (the adapter's Retry-After
    in seconds, and a timeout cause), each None when it recorded nothing.
    """

    def __init__(
        self,
        rate_limited: str,
        backoff: Backoff,
        budget: Budget | None,
        where: str,
        retry_after: Callable[[], float | None],
        cause: Callable[[], str | None],
    ):
        self.rate_limited = rate_limited
        self.backoff = backoff
        self.before = budget_hook(budget, where)
        self.retry_after = retry_after
        self.cause = cause

    def checked(self, request: Request, url: str) -> dict[str, object]:
        """One request's payload; raises Throttled on HTTP 429 and RequestFailed otherwise."""
        payload, status, message = request(url)
        if status == "completed":
            return payload
        if message == self.rate_limited:
            raise Throttled(self.retry_after())
        raise RequestFailed(message, self.cause() or http_cause(message))

    def skip_pages(
        self,
        request: Request,
        url_for: Callable[[int, int], str],
        rows_of: Callable[[dict[str, object]], Sequence[Any] | None],
        *,
        label: str,
        page_size: int,
        max_pages: int,
        shape_error: str,
    ) -> PageResult:
        """A `$skip`/`$top` list: pages of `page_size` rows (smaller after a timeout) until a
        short page, a stop, or `max_pages` pages (the safety bound)."""

        def fetch(token: Any, size: int | None) -> Page:
            skip, top = int(token or 0), size or page_size
            rows = rows_of(self.checked(request, url_for(skip, top)))
            if rows is None:
                raise RequestFailed(shape_error)
            return Page(list(rows), skip + len(rows) if len(rows) >= top else None)

        return read_pages(
            fetch, start=0, page_size=PageSize(label, page_size),
            cap=PageCap(max_pages, page_size), classify=classify, backoff=self.backoff,
            before_request=self.before, errors=(RequestFailed,),
        )  # fmt: skip

    def once(self, request: Request, url: str) -> PageResult:
        """A single request through the same budget, backoff and stops; its payload is the
        result's only row when it succeeded."""

        def fetch(_token: Any, _size: int | None) -> Page:
            return Page([self.checked(request, url)])

        return read_pages(
            fetch, cap=PageCap(1, None), backoff=self.backoff, before_request=self.before,
            errors=(RequestFailed,),
        )  # fmt: skip
