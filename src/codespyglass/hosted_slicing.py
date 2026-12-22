"""Provider-neutral date-slice reading for hosted lists with a result ceiling.

Some hosted searches return at most a fixed number of results for one query (GitHub's
filtered workflow-run list stops at 1,000) and end paging there without an error. A provider
that can filter by creation date can still read a whole window: `read_slices` asks for the
whole window first and halves any slice whose match count is above the ceiling, the newer
half read first, down to a minimum slice (one day by default; a divisor of a day, such as one
hour or one minute, where the provider accepts timestamps). A slice longer than a day is halved
by whole days, one longer than an hour by whole hours (when the minimum divides an hour), and
anything shorter by the minimum, so a busy day is split into hours before minutes. A minimum slice still above the ceiling keeps
the rows the provider returns and is reported as truncated, never hidden.

The provider supplies only what is its own:

- `read(part, split_over, remaining) -> SliceRead`: one slice's rows, its match count (None
  when the provider cannot count) and what stopped it early, if anything. The adapter turns
  the half-open UTC `Slice` into its own filter syntax (for example GitHub's inclusive
  `created=YYYY-MM-DD..YYYY-MM-DD` from `first_day` and `last_day`). With `split_over` set,
  the adapter may end the slice after its count shows it is above `split_over`, since that
  slice is about to be halved. `counted_reader` builds `read` from a separate count and fetch.
- `identity(row)`: the row's key for de-duplication (None drops the row).
- `stamp(row)`: the row's creation time (naive times are taken as UTC), used to keep only the
  whole units (minimum slices) of a slice that a stop interrupted.

Slices are half-open (`start <= t < stop`) in UTC, so neighbouring slices share no instant
and leave no gap. Nothing here opens a connection, reads credentials or keeps anything but
the rows the adapter returns; every message this module writes is fixed text.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from codespyglass.hosted_paging import PageResult, Stopped, StopReason

DAY = timedelta(days=1)
HOUR = timedelta(hours=1)
MINUTE = timedelta(minutes=1)
ROW_LIMIT = "row_limit"  # the default stop value when `max_rows` ends the read
MALFORMED_SLICE = "The service returned a slice CodeSpyglass could not read."

# Outcome statuses of one slice.
READ = "read"  # read to its end and kept
SPLIT = "split"  # above the ceiling: halved, its rows not kept
TRUNCATED = "truncated"  # a minimum slice above the ceiling: the rows returned are kept
INTERRUPTED = "interrupted"  # a stop ended it part-way: whole units after the oldest row kept
REFUSED = "refused"  # a stop prevented it (or the adapter's answer was malformed)


def utc(moment: datetime) -> datetime:
    """`moment` in UTC; a naive time is taken as UTC already."""
    if moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def _midnight(day: date) -> datetime:
    return datetime.combine(day, time(), UTC)


def floor_to(moment: datetime, unit: timedelta) -> datetime:
    """The start of the `unit` (a divisor of a day) holding `moment`, in UTC."""
    moment = utc(moment)
    midnight = _midnight(moment.date())
    return moment - (moment - midnight) % unit


def _split_unit(length: timedelta, minimum: timedelta) -> timedelta:
    """The unit a slice of `length` is halved by: a day, then an hour, then `minimum`."""
    if length > DAY:
        return DAY
    if length > HOUR and minimum < HOUR and not HOUR % minimum:
        return HOUR
    return minimum


def _check_unit(unit: timedelta) -> None:
    if unit <= timedelta(0) or unit > DAY or DAY % unit:
        raise ValueError("The minimum slice must divide a day (for example one day or hour).")


@dataclass(frozen=True)
class Slice:
    """A half-open UTC time range: `start <= t < stop`."""

    start: datetime
    stop: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "start", utc(self.start))
        object.__setattr__(self, "stop", utc(self.stop))
        if self.stop <= self.start:
            raise ValueError("A slice must end after it starts.")

    @classmethod
    def days(cls, first: date, last: date) -> Slice:
        """Whole days `first` to `last`, both included."""
        return cls(_midnight(first), _midnight(last) + DAY)

    @classmethod
    def window(cls, start: date | datetime, end: date | datetime) -> Slice:
        """A window from a date (its midnight) or time, to a date (included) or time
        (excluded)."""
        begin = utc(start) if isinstance(start, datetime) else _midnight(start)
        finish = utc(end) if isinstance(end, datetime) else _midnight(end) + DAY
        return cls(begin, finish)

    @property
    def length(self) -> timedelta:
        return self.stop - self.start

    @property
    def whole_days(self) -> bool:
        return self.start == floor_to(self.start, DAY) and self.stop == floor_to(self.stop, DAY)

    @property
    def first_day(self) -> date:
        return self.start.date()

    @property
    def last_day(self) -> date:
        """The UTC date of the slice's last instant (for inclusive day-range filters)."""
        return self.last_instant(timedelta(microseconds=1)).date()

    def last_instant(self, resolution: timedelta = timedelta(seconds=1)) -> datetime:
        """The last instant inside the slice at `resolution`, for inclusive range filters."""
        return self.stop - resolution

    def contains(self, moment: datetime) -> bool:
        return self.start <= utc(moment) < self.stop

    def splittable(self, minimum: timedelta = DAY) -> bool:
        return self.length > minimum

    def halves(self, minimum: timedelta = DAY) -> tuple[Slice, Slice]:
        """The older and newer half: split by whole days while longer than a day, then by whole
        hours while longer than an hour (when `minimum` divides an hour), else by `minimum`;
        the older half takes the middle unit of an odd count."""
        unit = _split_unit(self.length, minimum)
        count = -(-self.length // unit)  # units, a partial last one included
        middle = self.start + ((count - 1) // 2 + 1) * unit
        return Slice(self.start, middle), Slice(middle, self.stop)


@dataclass
class SliceRead:
    """What the adapter read for one slice.

    `rows` in the provider's newest-first order; `count` the provider's match count for the
    slice (None when unknown); `stop` None when the slice was read to its end (or ended at
    `split_over`), else what stopped it (a StopReason value or the adapter's own, passed
    through unchanged).
    """

    rows: Sequence[Any]
    count: int | None = None
    stop: str | None = None


@dataclass
class SliceOutcome:
    """One slice asked for: its count, the rows the adapter returned and what became of it."""

    part: Slice
    status: str
    count: int | None = None
    rows_read: int = 0
    stop: str | None = None


@dataclass
class SliceResult:
    """What `read_slices` read. Rows already read are kept whatever stopped the reading.

    `rows`: rows of the newest contiguous span read in full (`covered_from` to the window's
    end), de-duplicated by identity, in first-read order. `seen`: every identified row read,
    including split and interrupted slices (for "last seen" facts). `outcomes`: every slice
    asked for, in request order. `truncated`: minimum slices above the ceiling, newest first.
    `unread`: slices (or their parts) not read in full, newest first. `stop`: COMPLETE, or
    what ended the reading; `detail` a fixed message for a malformed answer.
    """

    window: Slice
    rows: list[Any] = field(default_factory=list)
    seen: list[Any] = field(default_factory=list)
    outcomes: list[SliceOutcome] = field(default_factory=list)
    truncated: list[SliceOutcome] = field(default_factory=list)
    unread: list[Slice] = field(default_factory=list)
    covered_from: datetime | None = None
    stop: str = StopReason.COMPLETE
    detail: str | None = None

    @property
    def stopped(self) -> bool:
        return self.stop != StopReason.COMPLETE

    @property
    def first_count(self) -> int | None:
        """The count of the first slice asked for (the whole window), if it was given."""
        return self.outcomes[0].count if self.outcomes else None

    @property
    def matched(self) -> int | None:
        """The sum of the counts of the slices not split, or None when any is unknown or
        part of the window was not read."""
        if self.unread:
            return None
        counts = [o.count for o in self.outcomes if o.status != SPLIT]
        if any(count is None for count in counts):
            return None
        return sum(count for count in counts if count is not None)

    @property
    def span(self) -> Slice | None:
        """The part of the window read in full, or None."""
        if self.covered_from is None or self.covered_from >= self.window.stop:
            return None
        return Slice(self.covered_from, self.window.stop)


ReadSlice = Callable[[Slice, int | None, int | None], SliceRead]
Identity = Callable[[Any], Hashable | None]
Stamp = Callable[[Any], datetime | None]


def _identified(rows: Sequence[Any], identity: Identity) -> dict[Hashable, Any]:
    found: dict[Hashable, Any] = {}
    for row in rows:
        key = identity(row)
        if key is not None:
            found[key] = row
    return found


def _whole_units(
    identified: dict[Hashable, Any], part: Slice, stamp: Stamp, unit: timedelta
) -> tuple[dict[Hashable, Any], datetime | None]:
    """The rows of an interrupted newest-first slice on units read in full, and their start.

    Every unit after the oldest row's was read in full; none is when that oldest row is in the
    slice's last unit.
    """
    units = {key: floor_to(when, unit) for key, row in identified.items() if (when := stamp(row))}
    oldest = min(units.values(), default=None)
    if oldest is None or oldest >= floor_to(part.last_instant(timedelta(microseconds=1)), unit):
        return {}, None
    whole = {key: row for key, row in identified.items() if key in units and units[key] > oldest}
    return whole, oldest + unit


def _valid(answer: object) -> bool:
    return isinstance(answer, SliceRead) and isinstance(answer.rows, (list, tuple))


def read_slices(
    read: ReadSlice,
    *,
    window: Slice,
    ceiling: int,
    identity: Identity,
    stamp: Stamp,
    min_slice: timedelta = DAY,
    max_rows: int | None = None,
    row_limit_stop: str = ROW_LIMIT,
    before_slice: Callable[[], str | None] | None = None,
    stop_reason: Callable[[], str | None] | None = None,
) -> SliceResult:
    """Read `window` in slices so that no slice is above the provider's `ceiling`.

    The whole window is asked for first. A slice whose count is above `ceiling` (without a
    count: one that returned `ceiling` rows or more) is halved and the newer half read first,
    down to `min_slice`; a minimum slice still above it keeps the rows returned and is listed
    in `truncated`. Before each slice: `max_rows` (rows kept; stops with `row_limit_stop`) and
    `before_slice()` (a budget check; its reason stops without a request). A slice the
    adapter stops part-way keeps the rows on whole `min_slice` units after its oldest row and
    ends the reading; a `Stopped` raised by `read` ends it with its reason (or
    `stop_reason()`) and keeps nothing of that slice. Any other exception propagates.
    """
    _check_unit(min_slice)
    result = SliceResult(window=window)
    kept: dict[Hashable, Any] = {}
    seen: dict[Hashable, Any] = {}
    stack = [window]

    def finish(stop: str, unread: list[Slice], detail: str | None = None) -> SliceResult:
        result.stop, result.detail = stop, detail
        result.unread = [*unread, *reversed(stack)]
        return result

    while stack:
        if max_rows is not None and len(kept) >= max_rows:
            return _done(finish(row_limit_stop, []), kept, seen)
        reason = before_slice() if before_slice is not None else None
        if reason is not None:
            return _done(finish(reason, []), kept, seen)
        part = stack.pop()
        splittable = part.splittable(min_slice)
        remaining = None if max_rows is None else max_rows - len(kept)
        try:
            answer = read(part, ceiling if splittable else None, remaining)
        except Stopped as stopped:
            reason = stopped.reason or (stop_reason() if stop_reason is not None else None)
            result.outcomes.append(SliceOutcome(part, REFUSED))
            return _done(finish(reason or StopReason.ERROR, [part]), kept, seen)
        if not _valid(answer):
            result.outcomes.append(SliceOutcome(part, REFUSED))
            return _done(finish(StopReason.ERROR, [part], MALFORMED_SLICE), kept, seen)
        count = answer.count if isinstance(answer.count, int) else None
        identified = _identified(answer.rows, identity)
        seen.update(identified)
        outcome = SliceOutcome(part, READ, count, len(answer.rows), answer.stop)
        result.outcomes.append(outcome)
        if answer.stop is not None:
            outcome.status = INTERRUPTED
            whole, begun = _whole_units(identified, part, stamp, min_slice)
            kept.update(whole)
            result.covered_from = begun or result.covered_from
            rest = Slice(part.start, begun) if begun and begun > part.start else None
            unread = [part] if begun is None else [rest] if rest else []
            return _done(finish(answer.stop, unread), kept, seen)
        over = count > ceiling if count is not None else len(answer.rows) >= ceiling
        if over and splittable:
            outcome.status = SPLIT
            stack.extend(part.halves(min_slice))
            continue
        if over:
            outcome.status = TRUNCATED
            result.truncated.append(outcome)
        kept.update(identified)
        result.covered_from = part.start
    return _done(finish(StopReason.COMPLETE, []), kept, seen)


def _done(result: SliceResult, kept: dict[Hashable, Any], seen: dict[Hashable, Any]) -> SliceResult:
    result.rows, result.seen = list(kept.values()), list(seen.values())
    result.truncated.sort(key=lambda outcome: outcome.part.start, reverse=True)
    return result


def counted_reader(
    count: Callable[[Slice], int | None],
    fetch: Callable[[Slice, int | None], SliceRead],
) -> ReadSlice:
    """A `read` from a separate count and fetch, for providers whose list has no total.

    The count is asked first; a slice above `split_over` is not fetched (it will be halved).
    `fetch(part, remaining)` returns the slice's rows and its stop; its count is replaced.
    """

    def read(part: Slice, split_over: int | None, remaining: int | None) -> SliceRead:
        matches = count(part)
        if split_over is not None and matches is not None and matches > split_over:
            return SliceRead([], matches)
        fetched = fetch(part, remaining)
        if not _valid(fetched):
            return fetched
        return SliceRead(fetched.rows, matches, fetched.stop)

    return read


def from_pages(result: PageResult, count: int | None = None) -> SliceRead:
    """A slice read with `hosted_paging.read_pages`: its rows, and its stop unless complete."""
    stop = None if result.complete else result.stop
    return SliceRead(result.rows, count, stop)
