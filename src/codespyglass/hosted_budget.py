"""Provider-neutral request and time budgets for hosted reads.

`--hosted-max-requests` and `--hosted-max-seconds` bound every hosted provider. Each provider
gets its own `Budget` (GitHub's requests never use up Azure DevOps's, and the reverse); the
time budget is measured on one injectable clock from when the hosted stage began, so the stage
as a whole ends once it has passed.

A provider asks `take()` before each HTTP request: it returns None and spends one request, or
returns the stop reason ("budget" or "time") and makes no request. A retried request is a
request and is taken again. `crossed()` after a response records the request budget as the
stop once it is used up, so that response is still used and the next request is refused (the
GitHub behaviour). `report_progress` writes a line naming what is being read at most every 30
seconds through the provider's progress callable (standard error in the CLI).

GitHub's delivery evidence keeps its own counters in `insights/github_signals.py` (they also
track the rate-limit reserve) and uses this module's wording and progress interval, so its
output is unchanged.

Nothing here opens a connection or keeps response data; every message is fixed text.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from codespyglass.hosted_paging import StopReason

# One budget of API requests per provider and hosted run (--hosted-max-requests).
DEFAULT_MAX_REQUESTS = 2000
MAX_REQUESTS_CEILING = 50000
# Wall-clock budget of the hosted stage, in seconds (--hosted-max-seconds).
DEFAULT_MAX_SECONDS = 900
MAX_SECONDS_CEILING = 86400
# A long hosted read prints a progress line at most this often (seconds).
PROGRESS_SECONDS = 30

BUDGET_STOPS = frozenset({StopReason.BUDGET, StopReason.TIME})


def check_bound(what: str, value: int, ceiling: int) -> None:
    """Raise ValueError when a hosted limit is outside 1..ceiling."""
    if not 1 <= value <= ceiling:
        raise ValueError(f"The hosted {what} must be between 1 and {ceiling:,}; got {value}.")


def request_phrase(max_requests: int) -> str:
    return f"the request budget ({max_requests:,} requests, --hosted-max-requests)"


def time_phrase(max_seconds: int) -> str:
    return f"the time budget ({max_seconds:,} seconds, --hosted-max-seconds)"


def not_read(reason: str, phrase: str, what: str) -> str:
    """ "Not read: <phrase> was used up / ran out before <what> were read." """
    verb = "was used up" if reason == StopReason.BUDGET else "ran out"
    return f"Not read: {phrase} {verb} before {what} were read."


@dataclass
class Budget:
    """One provider's request and time budget for one hosted run.

    `started` is the `clock` reading when the hosted stage began (default: when the budget is
    made). `used` counts the requests taken, `stop` the first stop recorded (a StopReason, or
    None). `label` names the provider in progress lines.
    """

    max_requests: int = DEFAULT_MAX_REQUESTS
    max_seconds: int = DEFAULT_MAX_SECONDS
    clock: Callable[[], float] = time.monotonic
    started: float | None = None
    progress: Callable[[str], None] | None = None
    label: str = "Hosted read"
    used: int = 0
    stop: StopReason | None = None
    last_progress: float = 0.0

    def __post_init__(self) -> None:
        check_bound("request budget", self.max_requests, MAX_REQUESTS_CEILING)
        check_bound("time budget (seconds)", self.max_seconds, MAX_SECONDS_CEILING)
        if self.started is None:
            self.started = self.clock()
        self.last_progress = self.started

    def elapsed(self, now: float | None = None) -> float:
        return (self.clock() if now is None else now) - (self.started or 0.0)

    @property
    def remaining_requests(self) -> int:
        return max(0, self.max_requests - self.used)

    def remaining_seconds(self, now: float | None = None) -> float:
        return max(0.0, self.max_seconds - self.elapsed(now))

    def exhausted(self, now: float | None = None) -> StopReason | None:
        """ "time" once the time budget has passed, "budget" once every request is used, else
        None. Only reads the budget; `take` records the stop."""
        if self.elapsed(now) >= self.max_seconds:
            return StopReason.TIME
        if self.used >= self.max_requests:
            return StopReason.BUDGET
        return None

    def halt(self, reason: StopReason) -> None:
        """Record a stop the provider observed (for example a rate limit); the first one wins."""
        if self.stop is None:
            self.stop = reason

    def take(self, where: str = "") -> StopReason | None:
        """Before one request: None (one request spent), or the stop that refuses it."""
        now = self.clock()
        self.report_progress(where, now)
        reason = self.exhausted(now)
        if reason is not None:
            self.halt(reason)
            return reason
        if self.stop in BUDGET_STOPS:
            return self.stop
        self.used += 1
        return None

    def crossed(self) -> bool:
        """After a response: record the request budget as the stop once it is used up."""
        if self.used >= self.max_requests:
            self.halt(StopReason.BUDGET)
        return self.stop == StopReason.BUDGET

    @property
    def budget_stop(self) -> StopReason | None:
        """The request or time stop recorded, if any."""
        return self.stop if self.stop in BUDGET_STOPS else None

    def phrase(self, reason: str | None = None) -> str:
        """What stopped the read, for "stopped by <this>"."""
        reason = reason or self.stop
        if reason == StopReason.TIME:
            return time_phrase(self.max_seconds)
        if reason == StopReason.RATE_LIMITED:
            return f"{self.label}'s rate limit"
        return request_phrase(self.max_requests)

    def stopped_note(self) -> str:
        return f"Stopped by {self.phrase()}; later requests were not made."

    def not_read(self, what: str) -> str:
        return not_read(self.stop or StopReason.BUDGET, self.phrase(), what)

    def report_progress(self, where: str, now: float | None = None) -> None:
        """A console line naming what is read and the budget used, at most every 30 s."""
        now = self.clock() if now is None else now
        if self.progress is None or now - self.last_progress < PROGRESS_SECONDS:
            return
        self.last_progress = now
        place = f"{where}; " if where else ""
        self.progress(
            f"{self.label}: {place}{self.used:,} of {self.max_requests:,} requests used, "
            f"{round(self.elapsed(now))} of {self.max_seconds:,} seconds."
        )

    def record(self) -> dict[str, Any]:
        """The `request_budget` block of a results.json section, in GitHub's shape.

        The workflow-run cap and rate-limit reserve keys are GitHub's; they are null here.
        """
        return {
            "max_requests": self.max_requests,
            "used": self.used,
            "stopped_by": self.stop,
            "max_seconds": self.max_seconds,
            "max_runs": None,
            "rate_limit_reserve": None,
            "lowest_rate_limit_remaining": None,
        }


def take_or_note(budget: Budget | None, where: str = "") -> str | None:
    """Before one adapter request: None to go ahead, else the stop note for its result.

    Without a budget nothing is counted and nothing is refused.
    """
    if budget is None or budget.take(where) is None:
        return None
    return budget.stopped_note()


def budget_note(budget: Budget | None) -> str | None:
    """The stop note when a budget stopped a read, else None."""
    return budget.stopped_note() if budget is not None and budget.budget_stop else None
