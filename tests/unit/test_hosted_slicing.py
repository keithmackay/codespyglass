"""The shared date-slice reader: ceilings, splitting, truncation, stops and slice edges (#104).

Every test uses a fake provider over an in-memory list of rows and, where time matters, a
fake clock: nothing sleeps and nothing touches the network.
"""

from __future__ import annotations

import itertools
import random
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta, timezone

import pytest

from codespyglass.hosted_budget import Budget
from codespyglass.hosted_paging import Page, PageCap, Stopped, StopReason, read_pages
from codespyglass.hosted_slicing import (
    DAY,
    HOUR,
    INTERRUPTED,
    MALFORMED_SLICE,
    MINUTE,
    READ,
    REFUSED,
    ROW_LIMIT,
    SPLIT,
    TRUNCATED,
    Slice,
    SliceRead,
    counted_reader,
    floor_to,
    from_pages,
    read_slices,
)

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def _row(key: int, when: datetime) -> dict[str, object]:
    return {"id": key, "created": when}


def _identity(row: dict[str, object]) -> object:
    key = row.get("id")
    return key if isinstance(key, int) else None


def _stamp(row: dict[str, object]) -> datetime | None:
    when = row.get("created")
    return when if isinstance(when, datetime) else None


def _spread(count: int, start: datetime, step: timedelta) -> list[dict[str, object]]:
    return [_row(k, start + k * step) for k in range(count)]


@dataclass
class FakeProvider:
    """A search over `rows` that counts matches but returns at most `ceiling` of them, newest
    first, like GitHub's filtered lists. `requests` logs each slice asked for."""

    rows: list[dict[str, object]]
    ceiling: int
    counts: bool = True
    requests: list[Slice] = field(default_factory=list)

    def matches(self, part: Slice) -> list[dict[str, object]]:
        found = [row for row in self.rows if part.contains(_stamp(row) or T0)]
        return sorted(found, key=lambda row: _stamp(row) or T0, reverse=True)

    def __call__(self, part: Slice, split_over: int | None, remaining: int | None) -> SliceRead:
        self.requests.append(part)
        found = self.matches(part)
        count = len(found) if self.counts else None
        if split_over is not None and count is not None and count > split_over:
            return SliceRead(found[:10], count)  # one page, then the slice is halved
        return SliceRead(found[: self.ceiling], count)


def _read(provider: FakeProvider, window: Slice, **options: object) -> object:
    return read_slices(
        provider, window=window, ceiling=provider.ceiling, identity=_identity, stamp=_stamp,
        **options,  # type: ignore[arg-type]
    )  # fmt: skip


def _ids(rows: list[dict[str, object]]) -> set[object]:
    return {row["id"] for row in rows}


def test_exactly_the_ceiling_is_one_request_and_no_split():
    window = Slice.days(date(2026, 1, 1), date(2026, 1, 10))
    provider = FakeProvider(_spread(100, T0, timedelta(hours=2)), ceiling=100)
    result = _read(provider, window)
    assert provider.requests == [window]
    assert len(result.rows) == 100 and not result.truncated and not result.stopped
    assert result.matched == 100 and result.covered_from == window.start
    assert result.span == window


def test_one_over_the_ceiling_is_halved_newer_half_first_and_read_whole():
    window = Slice.days(date(2026, 1, 1), date(2026, 1, 10))
    provider = FakeProvider(_spread(101, T0, timedelta(hours=2)), ceiling=100)
    result = _read(provider, window)
    older, newer = window.halves()
    assert provider.requests == [window, newer, older]
    assert (older.first_day, older.last_day) == (date(2026, 1, 1), date(2026, 1, 5))
    assert (newer.first_day, newer.last_day) == (date(2026, 1, 6), date(2026, 1, 10))
    assert len(result.rows) == 101 and result.matched == 101
    assert [o.status for o in result.outcomes] == [SPLIT, READ, READ]
    # The split slice's first page is seen (for "last seen" facts) but not kept as such.
    assert len(result.seen) == 101 and result.first_count == 101


def test_a_day_above_the_ceiling_is_reported_truncated_with_its_newest_rows():
    busy = _spread(130, T0 + 4 * DAY, timedelta(minutes=5))  # 130 runs on 2026-01-05
    quiet = [_row(1000 + k, T0 + day * DAY) for k, day in enumerate((0, 1, 2, 5, 6))]
    provider = FakeProvider([*busy, *quiet], ceiling=100)
    window = Slice.days(date(2026, 1, 1), date(2026, 1, 8))
    result = _read(provider, window)
    assert [(o.part.first_day, o.rows_read, o.count) for o in result.truncated] == [
        (date(2026, 1, 5), 100, 130)
    ]
    assert result.truncated[0].status == TRUNCATED
    assert len(result.rows) == 105 and result.matched == 135  # rows kept, the loss is visible
    assert _ids(result.rows) >= {row["id"] for row in busy[-100:]}  # the newest 100 of that day
    assert result.covered_from == window.start and not result.stopped


def test_a_busy_day_is_split_into_hours_where_the_provider_accepts_them():
    day = Slice.days(date(2026, 3, 8), date(2026, 3, 8))
    rows = _spread(250, day.start, timedelta(minutes=5, seconds=30))  # all within the day
    provider = FakeProvider(rows, ceiling=100)
    result = _read(provider, day, min_slice=HOUR)
    assert len(result.rows) == 250 and not result.truncated and result.matched == 250
    leaves = [o.part for o in result.outcomes if o.status == READ]
    assert all(part.length <= 12 * HOUR for part in leaves)
    assert all(part.start == floor_to(part.start, HOUR) for part in leaves)
    # With the default one-day minimum the same day is truncated instead.
    assert [o.part for o in _read(FakeProvider(rows, ceiling=100), day).truncated] == [day]


def test_an_hour_above_the_ceiling_is_truncated_at_the_hourly_floor():
    hour = T0 + 5 * HOUR
    rows = _spread(150, hour, timedelta(seconds=20))  # 150 rows in 50 minutes
    result = _read(
        FakeProvider(rows, ceiling=100), Slice.days(T0.date(), T0.date()), min_slice=HOUR
    )
    assert [(o.part.start, o.part.length, o.count) for o in result.truncated] == [(hour, HOUR, 150)]
    assert len(result.rows) == 100


def _paged(rows: list[dict[str, object]], budget: Budget, page: int = 10):
    """A provider read through the shared pager, one budgeted request per page."""

    def read(part: Slice, split_over: int | None, remaining: int | None) -> SliceRead:
        found = FakeProvider(rows, 10**6).matches(part)

        def fetch(offset: int, size: int | None) -> Page:
            chunk = found[offset : offset + page]
            more = offset + page < len(found) and not (split_over and len(found) > split_over)
            return Page(chunk, offset + page if more else None)

        result = read_pages(
            fetch, start=0, cap=PageCap(10**4, None), before_request=budget.take,
            stop_reason=lambda: budget.stop if budget.crossed() else None,
        )  # fmt: skip
        if result.refused:
            raise Stopped(result.stop)
        return from_pages(result, len(found))

    return read


def test_a_budget_stop_mid_slice_keeps_whole_days_and_lists_what_is_unread():
    rows = _spread(300, T0, timedelta(hours=2))  # twelve a day over 25 days
    window = Slice.days(date(2026, 1, 1), date(2026, 1, 25))
    budget = Budget(max_requests=4, clock=lambda: 0.0)
    result = read_slices(
        _paged(rows, budget), window=window, ceiling=100, identity=_identity, stamp=_stamp
    )
    assert result.stop == StopReason.BUDGET
    # The window and its newer half were over the ceiling (one page each); the third and
    # fourth requests read two pages (20 rows) of the newest slice, then the budget ended it.
    assert [o.status for o in result.outcomes] == [SPLIT, SPLIT, INTERRUPTED]
    interrupted = result.outcomes[-1]
    newest = max(_stamp(row) for row in rows)
    assert interrupted.rows_read == 20 and interrupted.stop == StopReason.BUDGET
    # The oldest of those twenty rows' day is incomplete; only the later days are kept.
    oldest_day = floor_to(newest - 19 * timedelta(hours=2), DAY)
    assert result.covered_from == oldest_day + DAY
    assert all(_stamp(row) >= result.covered_from for row in result.rows)
    assert len(result.rows) == 12  # one whole day of twelve rows
    assert len(result.seen) == 20  # the split slices' first pages repeat the newest ten
    assert result.unread[0] == Slice(interrupted.part.start, result.covered_from)
    assert result.unread[-1].start == window.start  # oldest remaining slice last
    assert result.matched is None


def test_a_time_budget_before_a_slice_stops_without_a_request():
    now = [0.0]
    budget = Budget(max_seconds=10, clock=lambda: now[0])
    provider = FakeProvider(_spread(250, T0, timedelta(hours=1)), ceiling=100)

    def before() -> str | None:
        now[0] += 4.0  # each slice takes four seconds
        return budget.exhausted()

    result = _read(provider, Slice.days(date(2026, 1, 1), date(2026, 1, 11)), before_slice=before)
    assert result.stop == StopReason.TIME and len(provider.requests) == 2
    assert result.rows == [] and result.unread  # the two requests were both over the ceiling


def test_empty_windows_and_slices_complete_with_nothing():
    window = Slice.days(date(2026, 1, 1), date(2026, 12, 31))
    result = _read(FakeProvider([], ceiling=100), window)
    assert result.rows == [] and result.matched == 0 and not result.stopped
    assert result.covered_from == window.start and not result.unread
    # An empty newer half next to a full older half is read and kept as covered.
    rows = _spread(150, T0, timedelta(hours=1))  # 2026-01-01 to 2026-01-07
    result = _read(FakeProvider(rows, ceiling=100), Slice.days(date(2026, 1, 1), date(2026, 1, 20)))
    assert len(result.rows) == 150 and any(o.count == 0 for o in result.outcomes)


def test_unknown_counts_split_on_a_full_list_and_leave_the_total_unknown():
    rows = _spread(150, T0, timedelta(hours=1))
    provider = FakeProvider(rows, ceiling=100, counts=False)
    result = _read(provider, Slice.days(date(2026, 1, 1), date(2026, 1, 10)))
    assert len(result.rows) == 150 and result.matched is None and result.first_count is None
    assert result.outcomes[0].status == SPLIT and result.outcomes[0].rows_read == 100


@pytest.mark.parametrize(
    "zone", [UTC, timezone(timedelta(hours=-5)), timezone(timedelta(hours=5, minutes=30))]
)
def test_rows_at_midnight_edges_fall_in_exactly_one_slice_in_any_time_zone(zone):
    last = datetime(2026, 3, 7, 23, 59, 59, tzinfo=UTC)
    first = datetime(2026, 3, 8, 0, 0, 0, tzinfo=UTC)
    rows = [_row(1, last.astimezone(zone)), _row(2, first.astimezone(zone))]
    rows += [_row(10 + k, datetime(2026, 3, 1, tzinfo=UTC) + k * HOUR) for k in range(200)]  # fmt: skip
    window = Slice.window(datetime(2026, 3, 1, tzinfo=UTC).astimezone(zone), date(2026, 3, 14))
    provider = FakeProvider(rows, ceiling=50)
    result = _read(provider, window)
    assert len(result.rows) == 202 and not result.truncated
    holders = {
        key: [o.part for o in result.outcomes if o.status == READ and o.part.contains(_stamp(r))]
        for key, r in ((1, rows[0]), (2, rows[1]))
    }
    assert all(len(parts) == 1 for parts in holders.values())
    assert holders[1][0].stop <= first or holders[1][0] == holders[2][0]
    assert Slice.days(date(2026, 3, 7), date(2026, 3, 7)).contains(last)
    assert not Slice.days(date(2026, 3, 7), date(2026, 3, 7)).contains(first)


def test_slices_are_utc_and_dst_independent():
    new_york_dst = timezone(timedelta(hours=-4))
    part = Slice(datetime(2026, 3, 8, 1, 30, tzinfo=new_york_dst), datetime(2026, 3, 9, 1, 30))
    assert part.start == datetime(2026, 3, 8, 5, 30, tzinfo=UTC)
    assert part.stop.tzinfo is UTC  # a naive time is taken as UTC
    assert Slice.days(date(2026, 3, 8), date(2026, 3, 8)).length == DAY  # always 24 hours


@pytest.mark.parametrize("seed", range(12))
def test_no_duplicates_and_no_gaps_across_slice_edges(seed):
    rng = random.Random(seed)
    days = rng.choice([1, 2, 7, 31, 100, 365])
    first = date(2026, 1, 1) + timedelta(days=rng.randrange(60))
    window = Slice.days(first, first + timedelta(days=days - 1))
    shape = rng.choice(["uniform", "bursty", "edges"])
    rows = []
    for key in range(rng.randrange(0, 700)):
        if shape == "uniform":
            offset = timedelta(seconds=rng.randrange(int(window.length.total_seconds())))
        elif shape == "bursty":
            offset = rng.randrange(days) * DAY + timedelta(seconds=rng.randrange(600))
        else:
            offset = rng.randrange(days + 1) * DAY - timedelta(seconds=rng.choice([0, 1]))
        when = window.start + offset
        if window.contains(when):
            rows.append(_row(key, when))
    min_slice = rng.choice([DAY, HOUR])
    provider = FakeProvider(rows, ceiling=rng.choice([40, 100]))
    result = _read(provider, window, min_slice=min_slice)
    leaves = sorted(
        (o.part for o in result.outcomes if o.status in {READ, TRUNCATED}), key=lambda p: p.start
    )
    assert leaves[0].start == window.start and leaves[-1].stop == window.stop
    assert all(a.stop == b.start for a, b in itertools.pairwise(leaves))  # no gap
    read_ids = [row["id"] for o in result.outcomes if o.status != SPLIT
                for row in provider.matches(o.part)]  # fmt: skip
    assert len(read_ids) == len(set(read_ids)) == len(rows)  # each row in exactly one leaf
    lost = sum(o.count - o.rows_read for o in result.truncated)
    assert len(result.rows) == len(rows) - lost and result.matched == len(rows)
    # Newest first: each leaf read starts no later than the one before it ended.
    order = [o.part for o in result.outcomes if o.status != SPLIT]
    assert all(b.stop <= a.start for a, b in itertools.pairwise(order))
    # Deterministic: the same inputs ask for the same slices in the same order.
    again = FakeProvider(rows, ceiling=provider.ceiling)
    _read(again, window, min_slice=min_slice)
    assert again.requests == provider.requests


def test_a_stop_raised_by_the_provider_keeps_earlier_slices():
    rows = _spread(250, T0, timedelta(hours=1))
    provider = FakeProvider(rows, ceiling=100)
    calls = [0]

    def read(part: Slice, split_over: int | None, remaining: int | None) -> SliceRead:
        calls[0] += 1
        if calls[0] == 5:
            raise Stopped()
        return provider(part, split_over, remaining)

    result = read_slices(
        read, window=Slice.days(date(2026, 1, 1), date(2026, 1, 12)), ceiling=100,
        identity=_identity, stamp=_stamp, stop_reason=lambda: "the request budget",
    )  # fmt: skip
    assert result.stop == "the request budget" and result.outcomes[-1].status == REFUSED
    kept = [o for o in result.outcomes if o.status == READ]
    assert kept and len(result.rows) == sum(o.rows_read for o in kept)
    assert result.unread[0] == result.outcomes[-1].part
    assert result.span is not None and result.span.stop == result.window.stop


@pytest.mark.parametrize("answer", [{"rows": []}, SliceRead("not a list"), None])  # type: ignore[arg-type]
def test_a_malformed_slice_answer_ends_as_an_error_and_keeps_what_was_read(answer):
    rows = _spread(150, T0, timedelta(hours=1))
    provider = FakeProvider(rows, ceiling=100)

    def read(part: Slice, split_over: int | None, remaining: int | None) -> SliceRead:
        if len(provider.requests) == 2:
            return answer  # type: ignore[return-value]
        return provider(part, split_over, remaining)

    result = read_slices(
        read, window=Slice.days(date(2026, 1, 1), date(2026, 1, 10)), ceiling=100,
        identity=_identity, stamp=_stamp,
    )  # fmt: skip
    assert result.stop == StopReason.ERROR and result.detail == MALFORMED_SLICE
    assert len(result.rows) == len(provider.matches(result.outcomes[1].part))
    assert "not a list" not in str(result.detail)


def test_the_row_limit_stops_before_the_next_slice_and_passes_what_remains():
    rows = _spread(300, T0, timedelta(hours=1))
    seen_remaining = []
    provider = FakeProvider(rows, ceiling=100)

    def read(part: Slice, split_over: int | None, remaining: int | None) -> SliceRead:
        seen_remaining.append(remaining)
        return provider(part, split_over, remaining)

    result = read_slices(
        read, window=Slice.days(date(2026, 1, 1), date(2026, 1, 15)), ceiling=100,
        identity=_identity, stamp=_stamp, max_rows=80, row_limit_stop="the run cap",
    )  # fmt: skip
    assert result.stop == "the run cap" and len(result.rows) >= 80
    assert seen_remaining[0] == 80 and min(seen_remaining) < 80
    assert ROW_LIMIT == "row_limit"


def test_rows_without_identity_or_time_are_dropped_from_kept_and_interrupted_spans():
    rows = [_row(1, T0 + 3 * DAY), {"id": "x", "created": T0}, {"id": 2}, _row(3, T0 + DAY)]

    def read(part: Slice, split_over: int | None, remaining: int | None) -> SliceRead:
        return SliceRead(rows, 4, "stopped")

    result = read_slices(
        read, window=Slice.days(date(2026, 1, 1), date(2026, 1, 5)), ceiling=100,
        identity=_identity, stamp=_stamp,
    )  # fmt: skip
    assert [row["id"] for row in result.seen] == [1, 2, 3]
    assert [row["id"] for row in result.rows] == [1]  # day 2026-01-04 is after the oldest day
    assert result.covered_from == T0 + 2 * DAY


def test_an_interruption_on_the_last_day_keeps_nothing_of_the_slice():
    def read(part: Slice, split_over: int | None, remaining: int | None) -> SliceRead:
        return SliceRead([_row(1, part.stop - timedelta(seconds=1))], 1, "stopped")

    result = read_slices(
        read, window=Slice.days(date(2026, 1, 1), date(2026, 1, 3)), ceiling=10,
        identity=_identity, stamp=_stamp,
    )  # fmt: skip
    assert result.rows == [] and result.covered_from is None and result.span is None
    assert result.unread == [result.window] and len(result.seen) == 1


def test_counted_reader_counts_first_and_skips_the_fetch_of_a_slice_to_be_halved():
    rows = _spread(150, T0, timedelta(hours=1))
    provider = FakeProvider(rows, ceiling=100)
    fetched: list[Slice] = []

    def fetch(part: Slice, remaining: int | None) -> SliceRead:
        fetched.append(part)
        return SliceRead(provider.matches(part)[:100])

    read = counted_reader(lambda part: len(provider.matches(part)), fetch)
    result = read_slices(
        read, window=Slice.days(date(2026, 1, 1), date(2026, 1, 10)), ceiling=100,
        identity=_identity, stamp=_stamp,
    )  # fmt: skip
    assert len(result.rows) == 150 and result.matched == 150
    split = [o.part for o in result.outcomes if o.status == SPLIT]
    assert split and not set(split) & set(fetched) and len(fetched) == 3


def test_slice_halves_and_bounds():
    odd = Slice.days(date(2026, 1, 1), date(2026, 1, 3))
    assert [(p.first_day, p.last_day) for p in odd.halves()] == [
        (date(2026, 1, 1), date(2026, 1, 2)),
        (date(2026, 1, 3), date(2026, 1, 3)),
    ]
    day = Slice.days(date(2026, 1, 1), date(2026, 1, 1))
    assert not day.splittable() and day.splittable(HOUR) and day.whole_days
    assert [p.length for p in day.halves(HOUR)] == [12 * HOUR, 12 * HOUR]
    partial = Slice(T0, T0 + DAY + 6 * HOUR)
    older, newer = partial.halves()
    assert older.stop == newer.start and older.length == DAY and not partial.whole_days
    assert day.last_instant() == T0 + DAY - timedelta(seconds=1)
    with pytest.raises(ValueError):
        Slice(T0, T0)
    with pytest.raises(ValueError):
        read_slices(
            FakeProvider([], 10), window=day, ceiling=10, identity=_identity, stamp=_stamp,
            min_slice=timedelta(hours=7),
        )  # fmt: skip


def test_a_minute_floor_halves_a_day_by_hours_before_minutes():
    day = Slice.days(date(2026, 1, 1), date(2026, 1, 1))
    assert [p.length for p in day.halves(MINUTE)] == [12 * HOUR, 12 * HOUR]
    three = Slice(T0, T0 + 3 * HOUR)
    assert [p.length for p in three.halves(MINUTE)] == [2 * HOUR, HOUR]  # whole hours
    hour = Slice(T0, T0 + HOUR)
    assert [p.length for p in hour.halves(MINUTE)] == [30 * MINUTE, 30 * MINUTE]
    odd = Slice(T0, T0 + 3 * MINUTE)
    assert [p.length for p in odd.halves(MINUTE)] == [2 * MINUTE, MINUTE]
    assert not Slice(T0, T0 + MINUTE).splittable(MINUTE)
    # A floor that does not divide an hour skips the hour step.
    assert [p.length for p in three.halves(timedelta(minutes=40))] == [
        timedelta(minutes=120), timedelta(minutes=60),
    ]  # fmt: skip


def test_a_busy_minute_is_truncated_only_at_a_one_minute_floor():
    busy = [_row(1000 + k, T0 + 10 * HOUR + k * timedelta(seconds=0.25)) for k in range(150)]
    quiet = _spread(150, T0, timedelta(minutes=3))  # 150 rows over 7.5 hours
    provider = FakeProvider([*busy, *quiet], ceiling=100)
    result = _read(provider, Slice.days(T0.date(), T0.date()), min_slice=MINUTE)
    assert [(o.part.start, o.part.length) for o in result.truncated] == [(T0 + 10 * HOUR, MINUTE)]
    assert len(result.rows) == 250 and result.matched == 300
    assert all(part.length >= MINUTE for part in provider.requests)
