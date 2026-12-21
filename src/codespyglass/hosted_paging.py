"""Provider-neutral paging, page shrinking, throttling and stop reasons for hosted reads.

A hosted provider (GitHub today; Azure DevOps, Jira, GitLab, Bitbucket and YouTrack later)
supplies only what is its own: the request, its authentication, the response parsing and
any provider rule such as GitHub's rate-limit reserve. This module drives the list:

- `read_pages` calls the provider's `fetch(token, page_size)` once per page, follows the
  returned next token, and stops on the first of: the end of the list, the provider's own end
  condition, a stop the provider reports (request or time budget, reserve, rate limit), the
  page cap, or a timeout that persists at the smallest page size.
- `PageSize` halves a list's page size on each timeout or connection failure down to a
  floor and records the reductions; `retry_shrinking` asks a page again at the smaller size.
- `timeout_cause` classifies HTTP 502/503/504, a request with no response and a malformed
  (gateway) body; a provider reports a timeout written in a 200 body by raising
  `PageTimeout`.
- `Backoff` waits out a throttled request for a bounded, deterministic time, honouring the
  provider's Retry-After; its clock and sleeper are injectable so tests never sleep.

Nothing here opens a connection, reads credentials or keeps response bodies. Messages this
module writes are fixed text; a provider is responsible for sanitising its own exceptions.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from enum import StrEnum
from typing import Any, TypeVar

T = TypeVar("T")


class StopReason(StrEnum):
    """Why a hosted read ended. The values are the strings written to results.json.

    A session that has not stopped records None (JSON null), not a member.
    """

    COMPLETE = "complete"  # the list, or its window, was read to the end
    BUDGET = "budget"  # the request budget (--hosted-max-requests)
    TIME = "time"  # the time budget (--hosted-max-seconds)
    RATE_LIMITED = "rate_limited"  # the service refused further requests
    RESERVE = "reserve"  # the provider's rate-limit reserve was reached
    PAGE_CAP = "page_cap"  # the per-list safety bound
    TIMEOUT = "timeout"  # timed out (or the connection failed) at the smallest page size
    ERROR = "error"  # a malformed page or a provider error the adapter chose to end on


# Gateways answer a request that ran past the service's time limit with these statuses.
TIMEOUT_STATUSES = frozenset({502, 503, 504})
DEFAULT_MIN_PAGE = 5
MALFORMED = "a malformed response"
# A request with no HTTP response is retried smaller only when the connection failed once
# made, or no response came within the request timeout; a name that did not resolve, a refused
# connection or a refused certificate is not, because a smaller page cannot help.
CONNECTION = "a connection failure"
NO_RESPONSE = "no response within the request timeout"
NETWORK_CAUSES = {"connection": CONNECTION, "timeout": NO_RESPONSE}
MALFORMED_PAGE = "The service returned a page CodeSpyglass could not read."


def timeout_cause(
    *, status: int | None = None, network: str | None = None, malformed: bool = False
) -> str | None:
    """How a failed request ran out of time, or None when a smaller page cannot help.

    `status` is the HTTP status (None when no response came), `network` how a request with
    no response failed ("connection", "timeout", "refused", ...), and `malformed` whether the
    body was not valid JSON, as a gateway's HTML page is.
    """
    if malformed:
        return MALFORMED
    if status in TIMEOUT_STATUSES:
        return f"HTTP {status}"
    if status is None:
        return NETWORK_CAUSES.get(network or "")
    return None


class PageTimeout(Exception):
    """The service reported a timeout in a successful (200) body; `cause` names how."""

    def __init__(self, cause: str):
        super().__init__(f"The service timed out ({cause}).")
        self.cause = cause


class Throttled(Exception):
    """The service throttled the request (HTTP 429 or a secondary limit).

    `retry_after` is the provider's Retry-After in seconds, or None when it gave none.
    """

    def __init__(self, retry_after: float | None = None):
        super().__init__("The service throttled the request.")
        self.retry_after = retry_after


class Stopped(Exception):
    """A stop prevented the request; `reason` is a StopReason value, or None when the
    provider keeps it elsewhere (see `read_pages`'s `stop_reason`)."""

    def __init__(self, reason: str | None = None):
        super().__init__(f"Stopped ({reason or 'unspecified'}).")
        self.reason = reason


@dataclass
class PageSize:
    """One list's page size: halved on each timeout or connection failure down to a floor,
    then kept for the rest of the list."""

    label: str
    initial: int
    size: int = 0
    timeouts: int = 0
    reductions: int = 0
    cause: str | None = None
    floor_reached: bool = False
    minimum: int = DEFAULT_MIN_PAGE

    def __post_init__(self) -> None:
        self.size = self.size or self.initial

    @property
    def floor(self) -> int:
        return min(self.minimum, self.initial)

    def shrink(self, cause: str) -> bool:
        """Record a timeout or connection failure; halve the size and return True, or False
        at the floor."""
        self.timeouts += 1
        self.cause = cause
        if self.size <= self.floor:
            self.floor_reached = True
            return False
        self.size = max(self.floor, self.size // 2)
        self.reductions += 1
        return True

    def record(self) -> dict[str, Any]:
        return {
            "listing": self.label,
            "initial_page_size": self.initial,
            "final_page_size": self.size,
            "page_size_reductions": self.reductions,
            "timeouts": self.timeouts,
            "floor_reached": self.floor_reached,
            "last_cause": self.cause,
        }


class PageSizeExhausted(Exception):
    """A page still timed out (or its connection failed) at the smallest page size."""

    def __init__(self, pages: PageSize):
        super().__init__("The list timed out at its smallest page size.")
        self.pages = pages


@dataclass
class PageCap:
    """The per-list safety bound: `max_pages` pages of `initial` rows.

    A page read at a size reduced after a timeout counts in proportion, so a smaller page
    size never shortens the list. A list with no page size (`initial` None) counts pages.
    """

    max_pages: int
    initial: int | None
    asked: int = 0  # rows asked for (pages, without a page size)
    pages: int = 0
    rows: int = 0

    def add(self, size: int | None, rows: int) -> None:
        self.asked += size if self.initial is not None and size else 1
        self.pages += 1
        self.rows += rows

    @property
    def reached(self) -> bool:
        return self.asked >= self.max_pages * (self.initial or 1)


Classify = Callable[[Exception], str | None]


def classify_reported(error: Exception) -> str | None:
    """The default classifier: only a timeout the provider raised as PageTimeout."""
    return error.cause if isinstance(error, PageTimeout) else None


def retry_shrinking(
    pages: PageSize, attempt: Callable[[int], T], classify: Classify = classify_reported
) -> T:
    """`attempt(size)`, asked again at half the size while `classify` names a timeout.

    Stopped and Throttled pass through; any error `classify` does not recognise is raised
    unchanged. Raises PageSizeExhausted once the floor still times out.
    """
    while True:
        try:
            return attempt(pages.size)
        except (Stopped, Throttled):
            raise
        except Exception as error:
            cause = classify(error)
            if cause is None:
                raise
        if not pages.shrink(cause):
            raise PageSizeExhausted(pages)


def parse_retry_after(value: str | None, now: datetime | None = None) -> float | None:
    """Seconds to wait from a Retry-After header (delta-seconds or an HTTP date), or None."""
    text = (value or "").strip()
    if not text:
        return None
    if text.isdigit():
        return float(text)
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - (now or datetime.now(UTC))).total_seconds())


@dataclass
class Backoff:
    """Bounded, deterministic waits after a throttled request (no jitter).

    Retry `n` waits the provider's Retry-After when it gave one, else `base_seconds * 2**(n-1)`
    capped at `max_wait_seconds`. It gives up (returns False, so the read stops as
    rate_limited) after `max_retries`, when Retry-After asks for longer than
    `max_wait_seconds`, or when the wait would pass `deadline` on `clock`.
    """

    max_retries: int = 3
    base_seconds: float = 1.0
    max_wait_seconds: float = 60.0
    deadline: float | None = None
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    waited: float = 0.0

    def delay(self, retry: int, retry_after: float | None) -> float | None:
        """Seconds before retry `retry` (1-based), or None when it should not be made."""
        if retry > self.max_retries:
            return None
        if retry_after is not None:
            wanted = max(0.0, retry_after)
            return wanted if wanted <= self.max_wait_seconds else None
        return min(self.base_seconds * 2.0 ** (retry - 1), self.max_wait_seconds)

    def wait(self, retry: int, retry_after: float | None = None) -> bool:
        """Sleep before retry `retry` and return True, or return False to give up."""
        seconds = self.delay(retry, retry_after)
        if seconds is None:
            return False
        if self.deadline is not None and self.clock() + seconds >= self.deadline:
            return False
        self.sleep(seconds)
        self.waited += seconds
        return True


@dataclass
class Page:
    """One page from a provider's fetch callable.

    `next_token` is what `fetch` needs for the next page (a cursor, URL or offset); None ends
    the list. `retry_after` is a throttle hint on a successful response (seconds).
    """

    rows: Sequence[Any]
    next_token: Any = None
    retry_after: float | None = None


@dataclass
class PageResult:
    """What `read_pages` read. Rows already read are kept whatever stopped the list.

    `stop` is a StopReason value or a provider's own end value; `refused` is True when the
    stop prevented a request (rather than following a page that was used); `detail` is a
    sanitised message for an ERROR stop.
    """

    rows: list[Any] = field(default_factory=list)
    complete: bool = False
    stop: str = StopReason.COMPLETE
    pages_read: int = 0
    page_size_used: int | None = None
    retries: int = 0
    refused: bool = False
    detail: str | None = None


Fetch = Callable[[Any, int | None], Page]


def _valid(page: object) -> bool:
    return isinstance(page, Page) and isinstance(page.rows, (list, tuple))


def _throttled_fetch(
    fetch: Fetch,
    token: Any,
    size: int | None,
    backoff: Backoff | None,
    before_request: Callable[[], str | None] | None,
    counts: list[int],
) -> Page:
    """One fetch, waited out and asked again while the service throttles it."""
    throttled = 0
    while True:
        reason = before_request() if before_request is not None else None
        if reason is not None:
            raise Stopped(reason)
        try:
            return fetch(token, size)
        except Throttled as error:
            throttled += 1
            if backoff is None or not backoff.wait(throttled, error.retry_after):
                raise Stopped(StopReason.RATE_LIMITED) from None
            counts[0] += 1


def read_pages(
    fetch: Fetch,
    *,
    start: Any = None,
    page_size: PageSize | None = None,
    cap: PageCap,
    classify: Classify = classify_reported,
    backoff: Backoff | None = None,
    before_request: Callable[[], str | None] | None = None,
    after_page: Callable[[Page], str | None] | None = None,
    reserve: Callable[[Page], bool] | None = None,
    stop_reason: Callable[[], str | None] | None = None,
    errors: tuple[type[Exception], ...] = (),
) -> PageResult:
    """Read a list page by page with `fetch(token, page_size)` until something ends it.

    Before each request: `cap` (stop PAGE_CAP) and `before_request` (a budget check; its
    reason stops the read without a request). A page that times out (as `classify` names it)
    is asked for again at half the size from `page_size`; at the floor the read stops as
    TIMEOUT. A Throttled request is retried after `backoff`, or stops as RATE_LIMITED without
    one. A Stopped raised by `fetch` ends the read with its reason (or `stop_reason()`).

    After each page, in order: no next token (COMPLETE); `after_page(page)`, the provider's own
    end condition, returning COMPLETE or its own value; `reserve(page)` True (RESERVE); a
    reason from `stop_reason()` (the provider's session already stopped); a page-level
    `retry_after` with no `backoff` (RATE_LIMITED). Errors of the `errors` types end the read
    as ERROR with their (provider-sanitised) message; anything else propagates.
    """
    result = PageResult()
    counts = [0]
    reductions = page_size.reductions if page_size is not None else 0
    token = start

    def finish(stop: str, *, refused: bool = False, detail: str | None = None) -> PageResult:
        result.stop, result.refused, result.detail = stop, refused, detail
        result.complete = stop == StopReason.COMPLETE
        if page_size is not None:
            result.page_size_used = page_size.size
            counts[0] += page_size.reductions - reductions
        result.retries = counts[0]
        return result

    while not cap.reached:

        def one(size: int | None, token: Any = token) -> Page:
            return _throttled_fetch(fetch, token, size, backoff, before_request, counts)

        try:
            page = retry_shrinking(page_size, one, classify) if page_size is not None else one(None)
        except PageSizeExhausted:
            return finish(StopReason.TIMEOUT)
        except Stopped as stopped:
            reason = stopped.reason or (stop_reason() if stop_reason else None)
            return finish(reason or StopReason.ERROR, refused=True)
        except errors as error:
            return finish(StopReason.ERROR, detail=str(error))
        if not _valid(page):
            return finish(StopReason.ERROR, detail=MALFORMED_PAGE)
        result.rows.extend(page.rows)
        result.pages_read += 1
        cap.add(page_size.size if page_size is not None else None, len(page.rows))
        if page.next_token is None:
            return finish(StopReason.COMPLETE)
        ended = after_page(page) if after_page is not None else None
        if ended is not None:
            return finish(ended)
        if reserve is not None and reserve(page):
            return finish(StopReason.RESERVE)
        reason = stop_reason() if stop_reason is not None else None
        if reason is not None:
            return finish(reason)
        if page.retry_after is not None and (
            backoff is None or not backoff.wait(1, page.retry_after)
        ):
            return finish(StopReason.RATE_LIMITED)
        token = page.next_token
    return finish(StopReason.PAGE_CAP)
