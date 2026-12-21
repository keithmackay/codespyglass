"""The shared hosted pager: page shrinking, throttling, stop reasons and kept rows (#102).

Every test uses a fake fetch callable, a fake clock and a recording sleeper: nothing sleeps
and nothing touches the network.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from codespyglass.hosted_paging import (
    MALFORMED_PAGE,
    Backoff,
    Page,
    PageCap,
    PageSize,
    PageSizeExhausted,
    PageTimeout,
    Stopped,
    StopReason,
    Throttled,
    parse_retry_after,
    read_pages,
    retry_shrinking,
    timeout_cause,
)


class HttpFailure(Exception):
    def __init__(self, status: int | None, network: str | None = None):
        super().__init__(f"HTTP {status}")
        self.status, self.network = status, network


def classify(error: Exception) -> str | None:
    if isinstance(error, PageTimeout):
        return error.cause
    if isinstance(error, HttpFailure):
        return timeout_cause(status=error.status, network=error.network)
    return None


class FakeList:
    """`total` rows served at any page size from an offset token; scripted failures."""

    def __init__(self, total: int, *, fail=None, retry_after=None):
        self.total, self.fail, self.retry_after = total, fail, retry_after
        self.calls: list[tuple[object, int | None]] = []

    def __call__(self, token, size):
        self.calls.append((token, size))
        if self.fail is not None:
            error = self.fail(len(self.calls), token, size)
            if error is not None:
                raise error
        offset, size = token or 0, size or 10
        rows = list(range(offset, min(offset + size, self.total)))
        more = offset + size < self.total
        return Page(rows, offset + size if more else None, self.retry_after)


class Clock:
    def __init__(self, now: float = 0.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


class Sleeper:
    def __init__(self, clock: Clock):
        self.clock, self.waits = clock, []

    def __call__(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.clock.now += seconds


def cap(pages: int = 100, initial: int | None = None) -> PageCap:
    return PageCap(pages, initial)


# --- stop reasons -------------------------------------------------------------------------


def test_stop_reason_values_match_the_strings_already_in_results_json():
    assert [reason.value for reason in StopReason] == [
        "complete", "budget", "time", "rate_limited", "reserve", "page_cap", "timeout", "error",
    ]  # fmt: skip
    assert json.dumps({"stopped_by": StopReason.BUDGET}) == '{"stopped_by": "budget"}'
    assert StopReason.RESERVE == "reserve" and f"{StopReason.TIME}" == "time"


def test_a_whole_list_is_complete_with_every_row_once():
    fake = FakeList(25)
    result = read_pages(fake, cap=cap())
    assert result.complete and result.stop == StopReason.COMPLETE
    assert result.rows == list(range(25))
    assert (result.pages_read, result.retries, result.refused) == (3, 0, False)


def test_an_empty_list_is_complete():
    result = read_pages(lambda token, size: Page([]), cap=cap())
    assert result.complete and result.rows == [] and result.pages_read == 1


def test_page_cap_stops_and_keeps_the_rows_read():
    fake = FakeList(100)
    result = read_pages(fake, cap=cap(3))
    assert result.stop == StopReason.PAGE_CAP and not result.complete
    assert result.rows == list(range(30)) and len(fake.calls) == 3


def test_page_cap_counts_reduced_pages_in_proportion():
    # A cap of 2 pages of 8 rows: after shrinking to 4 per page, four pages fit.
    sizes = PageSize("items", 8, minimum=2)
    fake = FakeList(100, fail=lambda n, token, size: HttpFailure(504) if n == 1 else None)
    result = read_pages(fake, page_size=sizes, cap=cap(2, 8), classify=classify)
    assert result.stop == StopReason.PAGE_CAP
    assert result.rows == list(range(16)) and result.pages_read == 4


def test_budget_from_before_request_stops_without_a_request_and_keeps_rows():
    fake = FakeList(100)
    result = read_pages(
        fake, cap=cap(), before_request=lambda: StopReason.BUDGET if len(fake.calls) >= 2 else None
    )
    assert (result.stop, result.refused) == (StopReason.BUDGET, True)
    assert result.rows == list(range(20)) and len(fake.calls) == 2


def test_time_budget_on_an_injected_clock_stops_the_read():
    clock = Clock()

    def fetch(token, size):
        clock.now += 40
        return FakeList(1000)(token, size)

    result = read_pages(
        fetch, cap=cap(), before_request=lambda: StopReason.TIME if clock() >= 100 else None
    )
    assert result.stop == StopReason.TIME and result.pages_read == 3


def test_session_stop_after_a_page_keeps_that_page():
    state = {"stop": None}
    fake = FakeList(100)

    def fetch(token, size):
        page = fake(token, size)
        state["stop"] = StopReason.BUDGET  # the response that crosses the budget is used
        return page

    result = read_pages(fetch, cap=cap(), stop_reason=lambda: state["stop"])
    assert (result.stop, result.refused, result.rows) == (StopReason.BUDGET, False, list(range(10)))


def test_reserve_hook_stops_after_the_page_that_crossed_it():
    remaining = iter([500, 120, 90, 60])
    result = read_pages(FakeList(100), cap=cap(), reserve=lambda page: next(remaining) < 100)
    assert result.stop == StopReason.RESERVE and result.rows == list(range(30))


def test_reserve_is_not_reported_when_the_list_ended_on_that_page():
    result = read_pages(FakeList(10), cap=cap(), reserve=lambda page: True)
    assert result.complete


def test_stopped_raised_by_fetch_takes_the_provider_reason():
    def fetch(token, size):
        raise Stopped()

    result = read_pages(fetch, cap=cap(), stop_reason=lambda: StopReason.RESERVE)
    assert (result.stop, result.refused, result.rows) == (StopReason.RESERVE, True, [])


def test_after_page_hook_ends_the_list_with_the_provider_value():
    result = read_pages(
        FakeList(100), cap=cap(), after_page=lambda page: "window" if page.rows[0] >= 20 else None
    )
    assert result.stop == "window" and not result.complete and result.rows == list(range(30))


# --- page shrinking -----------------------------------------------------------------------


def test_page_size_halves_down_to_the_floor_and_records_it():
    sizes = PageSize("pull requests", 50)
    assert [sizes.shrink("HTTP 504") and sizes.size for _ in range(5)] == [25, 12, 6, 5, False]
    assert sizes.record() == {
        "listing": "pull requests", "initial_page_size": 50, "final_page_size": 5,
        "page_size_reductions": 4, "timeouts": 5, "floor_reached": True,
        "last_cause": "HTTP 504",
    }  # fmt: skip
    assert PageSize("small", 3).floor == 3  # never above the initial size


@pytest.mark.parametrize(
    ("kwargs", "cause"),
    [({"status": 502}, "HTTP 502"), ({"status": 503}, "HTTP 503"), ({"status": 504}, "HTTP 504"),
     ({"status": None, "network": "connection"}, "a connection failure"),
     ({"status": None, "network": "timeout"}, "no response within the request timeout"),
     ({"malformed": True}, "a malformed response"),
     ({"status": 500}, None), ({"status": 404}, None), ({"status": None}, None),
     ({"status": None, "network": "refused"}, None),
     ({"status": None, "network": "name resolution"}, None)],
)  # fmt: skip
def test_timeout_classification(kwargs, cause):
    assert timeout_cause(**kwargs) == cause


def test_timeouts_shrink_the_page_and_resume_from_the_same_row():
    sizes = PageSize("items", 20)
    fake = FakeList(
        50, fail=lambda n, token, size: HttpFailure(504) if size > 5 and token else None
    )
    result = read_pages(fake, page_size=sizes, cap=cap(100, 20), classify=classify)
    assert result.complete and result.rows == list(range(50))
    assert [size for _, size in fake.calls] == [20, 20, 10, 5, 5, 5, 5, 5, 5]
    assert (result.page_size_used, result.retries) == (5, 2)


def test_timeout_reported_in_a_200_body_shrinks_the_page():
    def fail(n, token, size):
        return PageTimeout("a timeout error in the body") if size == 10 else None

    sizes = PageSize("items", 10, minimum=2)
    result = read_pages(FakeList(12, fail=fail), page_size=sizes, cap=cap(100, 10))
    assert result.complete and result.rows == list(range(12))
    assert sizes.cause == "a timeout error in the body" and sizes.size == 5


def test_timeouts_at_the_floor_stop_as_timeout_and_keep_earlier_pages():
    sizes = PageSize("items", 10)
    fake = FakeList(100, fail=lambda n, token, size: HttpFailure(503) if token else None)
    result = read_pages(fake, page_size=sizes, cap=cap(100, 10), classify=classify)
    assert result.stop == StopReason.TIMEOUT and result.rows == list(range(10))
    assert sizes.floor_reached and [size for _, size in fake.calls] == [10, 10, 5]


def test_failures_a_smaller_page_cannot_help_propagate_unchanged():
    fake = FakeList(100, fail=lambda n, token, size: HttpFailure(404))
    with pytest.raises(HttpFailure):
        read_pages(fake, page_size=PageSize("items", 10), cap=cap(), classify=classify)
    assert len(fake.calls) == 1


def test_errors_the_adapter_names_end_the_read_as_error_with_rows_kept():
    fake = FakeList(100, fail=lambda n, token, size: HttpFailure(500) if n == 3 else None)
    result = read_pages(fake, cap=cap(), errors=(HttpFailure,))
    assert (result.stop, result.detail) == (StopReason.ERROR, "HTTP 500")
    assert result.rows == list(range(20))


def test_without_a_page_size_timeouts_are_not_retried():
    fake = FakeList(100, fail=lambda n, token, size: HttpFailure(504))
    with pytest.raises(HttpFailure):
        read_pages(fake, cap=cap(), classify=classify)
    assert len(fake.calls) == 1


def test_retry_shrinking_raises_at_the_floor():
    sizes = PageSize("items", 8, minimum=2)
    asked = []

    def attempt(size):
        asked.append(size)
        raise PageTimeout("slow")

    with pytest.raises(PageSizeExhausted) as raised:
        retry_shrinking(sizes, attempt)
    assert asked == [8, 4, 2] and raised.value.pages is sizes


def test_malformed_page_from_the_fetch_callable_is_an_error_with_rows_kept():
    def fetch(token, size):
        return Page([1, 2], 1) if token is None else {"rows": [3]}

    result = read_pages(fetch, cap=cap())
    assert (result.stop, result.detail, result.rows) == (StopReason.ERROR, MALFORMED_PAGE, [1, 2])
    rows_not_a_list = read_pages(lambda token, size: Page(rows="abc"), cap=cap())  # type: ignore[arg-type]
    assert rows_not_a_list.stop == StopReason.ERROR and rows_not_a_list.rows == []


# --- throttling ---------------------------------------------------------------------------


def test_throttled_without_backoff_stops_as_rate_limited():
    fake = FakeList(100, fail=lambda n, token, size: Throttled(1) if n == 2 else None)
    result = read_pages(fake, cap=cap())
    assert (result.stop, result.refused, result.rows) == (
        StopReason.RATE_LIMITED,
        True,
        list(range(10)),
    )


def test_retry_after_is_honoured_with_an_injected_sleeper():
    clock = Clock()
    sleeper = Sleeper(clock)
    fake = FakeList(30, fail=lambda n, token, size: Throttled(7) if n in (2, 3) else None)
    backoff = Backoff(clock=clock, sleep=sleeper)
    result = read_pages(fake, cap=cap(), backoff=backoff)
    assert result.complete and result.rows == list(range(30))
    assert sleeper.waits == [7, 7] and result.retries == 2 and clock() == 14


def test_backoff_without_retry_after_doubles_and_is_capped():
    backoff = Backoff(max_retries=6, base_seconds=1, max_wait_seconds=10)
    assert [backoff.delay(n, None) for n in range(1, 8)] == [1, 2, 4, 8, 10, 10, None]


def test_retry_after_longer_than_the_cap_is_not_waited():
    sleeper = Sleeper(Clock())
    fake = FakeList(100, fail=lambda n, token, size: Throttled(3600))
    result = read_pages(fake, cap=cap(), backoff=Backoff(max_wait_seconds=60, sleep=sleeper))
    assert result.stop == StopReason.RATE_LIMITED and sleeper.waits == []


def test_backoff_attempts_exhausted_stops_as_rate_limited():
    sleeper = Sleeper(Clock())
    fake = FakeList(100, fail=lambda n, token, size: Throttled(None))
    result = read_pages(fake, cap=cap(), backoff=Backoff(max_retries=3, sleep=sleeper))
    assert result.stop == StopReason.RATE_LIMITED
    assert sleeper.waits == [1, 2, 4] and len(fake.calls) == 4 and result.retries == 3


def test_backoff_never_waits_past_the_deadline():
    clock = Clock(95)
    sleeper = Sleeper(clock)
    backoff = Backoff(deadline=100, clock=clock, sleep=sleeper)
    assert backoff.wait(1, 2) is True and backoff.wait(2, 4) is False
    assert sleeper.waits == [2] and backoff.waited == 2


def test_retry_after_on_a_successful_page():
    slow = FakeList(30, retry_after=2)
    assert read_pages(slow, cap=cap()).stop == StopReason.RATE_LIMITED  # no backoff: stop
    sleeper = Sleeper(Clock())
    waited = read_pages(FakeList(30, retry_after=2), cap=cap(), backoff=Backoff(sleep=sleeper))
    assert waited.complete and sleeper.waits == [2, 2]


@pytest.mark.parametrize(
    ("value", "seconds"),
    [("120", 120.0), (" 5 ", 5.0), ("", None), (None, None), ("soon", None),
     ("Wed, 21 Oct 2026 07:28:30 GMT", 30.0), ("Wed, 21 Oct 2026 07:27:00 GMT", 0.0)],
)  # fmt: skip
def test_parse_retry_after(value, seconds):
    now = datetime(2026, 10, 21, 7, 28, tzinfo=UTC)
    assert parse_retry_after(value, now) == seconds


def test_the_pager_is_deterministic():
    def run():
        sizes = PageSize("items", 16, minimum=2)
        clock = Clock()
        sleeper = Sleeper(clock)

        def fail(n, token, size):
            if n % 5 == 0:
                return Throttled(3)
            return HttpFailure(504) if size > 4 and (token or 0) >= 16 else None

        fake = FakeList(64, fail=fail)
        result = read_pages(
            fake, page_size=sizes, cap=cap(50, 16), classify=classify,
            backoff=Backoff(clock=clock, sleep=sleeper),
        )  # fmt: skip
        return result, fake.calls, sleeper.waits, sizes.record()

    first, second = run(), run()
    assert first == second and first[0].complete and first[0].rows == list(range(64))
