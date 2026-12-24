"""Provider-neutral window coverage: how much of its window a hosted read covered.

Every hosted list (GitHub, Azure DevOps and the `integrate` adapters) reports what it read
in one shape, `Coverage`, and one sentence built from it by `describe`:

- `window`: the dates asked for (`from`, `to`, `days`), or None when the read had no window.
- `matched`: the provider's total for the window, or None when it did not report one.
- `matched_at_least`: True when `matched` is only a lower bound (the provider's count was
  capped); the field is written only then.
- `read`: the rows read (kept for the window).
- `covered_from` / `covered_to`: the span actually read, or None when it is not known.
- `stop`: the shared `StopReason` value that ended the read early (or `row_limit`, a row cap
  such as GitHub's --hosted-max-runs), or None; `limit` is that stop's number (pages,
  requests, seconds or rows) when the provider knows it.
- `state`: `complete`, `partial`, `not_read` (a stop or a refusal before any row was read) or
  `unavailable` (the provider could not be read at all). The four stay distinct; none of them
  is a zero, so a reader never grades an unread window as an empty one.

`describe(record, noun)` gives one deterministic sentence, for example "Read 1,200 of 3,400
pull requests over 90 of 365 days (2026-09-21 to 2026-12-19); stopped by the request budget
(2,000 requests, --hosted-max-requests)." Nothing here opens a connection or reads response
text: the sentence holds only numbers, dates, the caller's fixed noun and fixed phrases.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

from codespyglass.hosted_budget import Budget, request_phrase, time_phrase
from codespyglass.hosted_paging import PageResult, StopReason
from codespyglass.hosted_slicing import ROW_LIMIT, Slice, SliceResult

COMPLETE = "complete"
PARTIAL = "partial"
NOT_READ = "not_read"
UNAVAILABLE = "unavailable"
STATES = (COMPLETE, PARTIAL, NOT_READ, UNAVAILABLE)
INCOMPLETE_STATES = frozenset({PARTIAL, NOT_READ, UNAVAILABLE})  # the states a report shows
# The stops a record may carry: the shared StopReason values (COMPLETE is written as None) and
# the slicer's row limit.
STOPS = frozenset({str(reason) for reason in StopReason} - {StopReason.COMPLETE} | {ROW_LIMIT})
STATE_LABELS = {
    COMPLETE: "complete",
    PARTIAL: "partial",
    NOT_READ: "not read",
    UNAVAILABLE: "unavailable",
}


def _day(value: date | datetime | None) -> date | None:
    """The UTC date of a time (naive times are taken as UTC), or the date itself."""
    if value is None:
        return None
    if isinstance(value, datetime):
        moment = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
        return moment.astimezone(UTC).date()
    return value


@dataclass(frozen=True)
class Window:
    """The dates a read asked for: `start` and `end` both included, `days` its length."""

    start: date | None = None
    end: date | None = None
    days: int | None = None

    def __post_init__(self) -> None:
        if self.start and self.end and self.end < self.start:
            raise ValueError("A coverage window must end on or after it starts.")
        if self.days is not None and self.days < 1:
            raise ValueError("A coverage window is at least one day long.")

    @classmethod
    def dates(cls, first: date, last: date, days: int | None = None) -> Window:
        """Whole days `first` to `last`; `days` defaults to the days they span."""
        return cls(first, last, days if days is not None else (last - first).days + 1)

    @classmethod
    def times(cls, since: datetime | None, until: datetime | None) -> Window | None:
        """An adapter's `since`/`until` (either may be open), or None when both are."""
        if since is None and until is None:
            return None
        days = None
        if since is not None and until is not None:
            seconds = (until - since).total_seconds()
            days = max(1, math.ceil(seconds / 86400))
        return cls(_day(since), _day(until), days)

    @classmethod
    def of_slice(cls, part: Slice) -> Window:
        """A half-open UTC slice as the dates it holds."""
        return cls(
            part.first_day, part.last_day, max(1, math.ceil(part.length / timedelta(days=1)))
        )

    def record(self) -> dict[str, Any]:
        return {
            "from": self.start.isoformat() if self.start else None,
            "to": self.end.isoformat() if self.end else None,
            "days": self.days,
        }


@dataclass(frozen=True)
class Coverage:
    """How much of its window one hosted list read (see the module docstring)."""

    state: str
    read: int = 0
    window: Window | None = None
    matched: int | None = None
    covered_from: date | None = None
    covered_to: date | None = None
    stop: str | None = None
    limit: int | None = None
    matched_at_least: bool = False

    def __post_init__(self) -> None:
        if self.state not in STATES:
            raise ValueError(f"Unknown coverage state: {self.state!r}.")
        if self.read < 0 or (self.matched is not None and self.matched < 0):
            raise ValueError("Coverage counts cannot be negative.")
        if self.stop == StopReason.COMPLETE:
            object.__setattr__(self, "stop", None)
        if self.stop is not None and self.stop not in STOPS:
            raise ValueError(f"Unknown coverage stop: {self.stop!r}.")
        if self.limit is not None and self.limit < 1:
            raise ValueError("A stop's limit is at least 1.")
        if self.covered_from and self.covered_to and self.covered_to < self.covered_from:
            raise ValueError("A covered span must end on or after it starts.")

    @property
    def covered_days(self) -> int | None:
        """Days of the span read, at most the window's length; None when not known."""
        if self.covered_from is None or self.covered_to is None:
            return None
        days = (self.covered_to - self.covered_from).days + 1
        if self.window is not None and self.window.days is not None:
            days = min(days, self.window.days)
        return days

    def record(self, noun: str, singular: str | None = None) -> dict[str, Any]:
        """The `coverage` entry written to results.json and integration output."""
        return {
            "noun": noun,
            "state": self.state,
            "window": self.window.record() if self.window is not None else None,
            "matched": self.matched,
            "read": self.read,
            "covered_from": self.covered_from.isoformat() if self.covered_from else None,
            "covered_to": self.covered_to.isoformat() if self.covered_to else None,
            "covered_days": self.covered_days,
            "stop": self.stop,
            "limit": self.limit,
            "sentence": describe(self, noun, singular),
        } | ({"matched_at_least": True} if self.matched_at_least else {})


def state_for(read: int, matched: int | None, stop: str | None) -> str:
    """complete (no stop, and every matched row read), not_read (stopped before any row was
    read) or partial."""
    stopped = stop is not None and stop != StopReason.COMPLETE
    if stopped and read == 0:
        return NOT_READ
    if not stopped and (matched is None or read >= matched):
        return COMPLETE
    return PARTIAL


def coverage(
    read: int,
    *,
    window: Window | None = None,
    matched: int | None = None,
    covered_from: date | datetime | None = None,
    covered_to: date | datetime | None = None,
    stop: str | None = None,
    limit: int | None = None,
    state: str | None = None,
    matched_at_least: bool = False,
) -> Coverage:
    """A record whose state follows from its counts and stop unless `state` is given."""
    stop = None if stop == StopReason.COMPLETE else stop
    return Coverage(
        state or state_for(read, matched, stop),
        read,
        window,
        matched,
        _day(covered_from),
        _day(covered_to),
        stop,
        limit,
        matched_at_least and matched is not None,
    )


def unavailable(window: Window | None = None) -> Coverage:
    """The provider could not be read at all (not configured, refused, or not found)."""
    return Coverage(UNAVAILABLE, 0, window)


def span_of(
    stamps: Iterable[date | datetime | None],
    window: Window | None,
    *,
    stopped: bool,
    newest_first: bool | None = True,
) -> tuple[date | None, date | None]:
    """The span a list of rows read covers.

    A complete read covers its window (or, without one, its oldest to newest row). A stopped
    newest-first list covers its oldest row to the window's end (or its newest row); a stopped
    oldest-first list covers the window's start (or its oldest row) to its newest row. A stopped
    list in no known order (`newest_first` None), or without a dated row, covers no known span.
    """
    days = sorted(day for stamp in stamps if (day := _day(stamp)) is not None)
    start = window.start if window is not None else None
    end = window.end if window is not None else None
    if not stopped:
        return start or (days[0] if days else None), end or (days[-1] if days else None)
    if not days or newest_first is None:
        return None, None
    if newest_first:
        return days[0], max(end, days[-1]) if end else days[-1]
    return min(start, days[0]) if start else days[0], days[-1]


def from_pages(
    result: PageResult,
    *,
    window: Window | None = None,
    matched: int | None = None,
    read: int | None = None,
    covered_from: date | datetime | None = None,
    covered_to: date | datetime | None = None,
    limit: int | None = None,
) -> Coverage:
    """A list read with `hosted_paging.read_pages`: its rows (or `read`) and its stop."""
    return coverage(
        len(result.rows) if read is None else read,
        window=window,
        matched=matched,
        covered_from=covered_from,
        covered_to=covered_to,
        stop=None if result.complete else _known(result.stop),
        limit=limit,
    )


def from_slices(
    result: SliceResult, *, read: int | None = None, limit: int | None = None
) -> Coverage:
    """A window read with `hosted_slicing.read_slices`: its matched total, span and stop.

    A day above the provider's ceiling (`truncated`) leaves `read` below `matched`, so the
    record is partial even when nothing stopped the reading.
    """
    span = result.span
    return coverage(
        len(result.rows) if read is None else read,
        window=Window.of_slice(result.window),
        matched=result.matched,
        covered_from=span.first_day if span else None,
        covered_to=span.last_day if span else None,
        stop=_known(result.stop) if result.stopped else None,
        limit=limit,
    )


def from_budget(
    budget: Budget,
    read: int,
    *,
    window: Window | None = None,
    matched: int | None = None,
    covered_from: date | datetime | None = None,
    covered_to: date | datetime | None = None,
) -> Coverage:
    """A list a budget stopped (or not): the budget's stop and its number."""
    stop = budget.stop
    limit = (
        budget.max_requests
        if stop == StopReason.BUDGET
        else budget.max_seconds
        if stop == StopReason.TIME
        else None
    )
    return coverage(
        read,
        window=window,
        matched=matched,
        covered_from=covered_from,
        covered_to=covered_to,
        stop=stop,
        limit=limit,
    )


def _known(stop: str) -> str:
    """A pager's stop as a record stop: a provider's own end value is recorded as an error."""
    return stop if stop in STOPS else StopReason.ERROR


def stop_phrase(stop: str, limit: int | None, noun: str) -> str:
    """What ended a read, for "stopped by <this>"."""
    if stop == StopReason.BUDGET:
        return request_phrase(limit) if limit else "the request budget (--hosted-max-requests)"
    if stop == StopReason.TIME:
        return time_phrase(limit) if limit else "the time budget (--hosted-max-seconds)"
    if stop == StopReason.RATE_LIMITED:
        return "the API rate limit"
    if stop == StopReason.RESERVE:
        return "the rate-limit reserve"
    if stop == StopReason.PAGE_CAP:
        return f"the configured {limit:,}-page limit" if limit else "the configured page limit"
    if stop == StopReason.TIMEOUT:
        return "timeouts at the smallest page size"
    if stop == ROW_LIMIT:
        return f"the result cap of {limit:,} {noun}" if limit else "a result cap"
    return "an error"


def _singular(noun: str) -> str:
    head, _, last = noun.rpartition(" ")
    if last.endswith("s") and not last.endswith("ss"):
        last = last[:-1]
    return f"{head} {last}" if head else last


def _count(number: int, noun: str, singular: str) -> str:
    return f"{number:,} {singular if number == 1 else noun}"


def _window_phrase(window: Window | None) -> str | None:
    if window is None:
        return None
    if window.start and window.end:
        span = f"{window.start.isoformat()} to {window.end.isoformat()}"
        return f"the {window.days:,}-day window ({span})" if window.days else f"the window {span}"
    if window.start:
        return f"the window from {window.start.isoformat()}"
    if window.end:
        return f"the window up to {window.end.isoformat()}"
    return None


def _bound(record: Coverage) -> str:
    return "at least " if record.matched_at_least else ""


def describe(record: Coverage, noun: str, singular: str | None = None) -> str:
    """One sentence saying how much of its window `record` read; `noun` is plural."""
    one = singular or _singular(noun)
    window = _window_phrase(record.window)
    stop = stop_phrase(record.stop, record.limit, noun) if record.stop else None
    if record.state == UNAVAILABLE:
        where = f" for {window}" if window else ""
        return f"{noun[:1].upper()}{noun[1:]} were unavailable{where}; nothing was read."
    if record.state == NOT_READ:
        parts = [f"No {noun} were read" + (f" for {window}" if window else "")]
        if record.matched is not None:
            parts.append(f"the provider reported {_bound(record)}{record.matched:,}")
        if stop:
            parts.append(f"stopped by {stop}")
        return "; ".join(parts) + "."
    if record.state == COMPLETE:
        where = f" in {window}" if window else ""
        if record.read == 0:
            return f"No {noun} were found{where}; the read was complete."
        return f"Read {_count(record.read, noun, one)}{where}; the read was complete."
    if record.matched is not None:
        head = f"Read {record.read:,} of {_bound(record)}{_count(record.matched, noun, one)}"
    else:
        head = f"Read {_count(record.read, noun, one)}"
    days = record.covered_days
    if days is not None and record.covered_from and record.covered_to:
        span = f"({record.covered_from.isoformat()} to {record.covered_to.isoformat()})"
        if record.window is not None and record.window.days:
            head += f" over {days:,} of {record.window.days:,} days {span}"
        else:
            head += f" over {_count(days, 'days', 'day')} {span}"
    elif window:
        head += f" in {window}"
    parts = [head]
    if record.matched is None:
        parts.append("the provider did not report a total")
    if stop:
        parts.append(f"stopped by {stop}")
    elif record.matched is not None and record.read < record.matched:
        parts.append("the provider returned fewer than it reported")
    return "; ".join(parts) + "."


def records(entries: object) -> list[Mapping[str, Any]]:
    """The coverage entries of a results.json `coverage` value; [] for a legacy result."""
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, Mapping)]


def sentence_of(entry: Mapping[str, Any]) -> str | None:
    """The sentence of one results.json coverage entry, rebuilt from its fields when it has
    none; None when the entry is not a coverage record."""
    sentence = entry.get("sentence")
    if isinstance(sentence, str) and sentence.strip():
        return sentence
    try:
        record = _parse(entry)
    except (TypeError, ValueError):
        return None
    noun = entry.get("noun")
    return describe(record, noun if isinstance(noun, str) and noun else "records")


def _date(value: object) -> date | None:
    return date.fromisoformat(value) if isinstance(value, str) else None


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _parse(entry: Mapping[str, Any]) -> Coverage:
    raw = entry.get("window")
    window = (
        Window(_date(raw.get("from")), _date(raw.get("to")), _int(raw.get("days")))
        if isinstance(raw, Mapping)
        else None
    )
    stop = entry.get("stop")
    return Coverage(
        str(entry.get("state")),
        _int(entry.get("read")) or 0,
        window,
        _int(entry.get("matched")),
        _date(entry.get("covered_from")),
        _date(entry.get("covered_to")),
        stop if isinstance(stop, str) else None,
        _int(entry.get("limit")),
        entry.get("matched_at_least") is True,
    )
