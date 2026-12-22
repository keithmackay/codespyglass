"""Jira Cloud on the shared high-volume helpers (#107): backoff, smaller pages, date slices,
budgets, page-token safety and coverage.

The transport is a fake `urlopen` that honours what the adapter sends: the JQL `created`
bounds (epoch milliseconds), `maxResults` and `nextPageToken` on `/rest/api/3/search/jql`, and
the JQL body of `/rest/api/3/search/approximate-count`. A fake clock and a recording sleeper
mean no network and no real waiting.
"""

from __future__ import annotations

import itertools
import json
import re
import urllib.error
import urllib.parse
from datetime import UTC, datetime, timedelta

import pytest

from codespyglass.hosted_budget import Budget
from codespyglass.integrations import jira
from codespyglass.integrations.base import IntegrationConfig
from codespyglass.integrations.jira import JiraCloudAdapter

SITE = "https://example.atlassian.net"
NOW = datetime(2026, 6, 1, tzinfo=UTC)
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
BOUNDS = re.compile(r"created >= (\d+) AND created < (\d+)")


class Clock:
    def __init__(self, now: float = 0.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


class Sleeper:
    """Records each wait and moves the clock on by it."""

    def __init__(self, clock: Clock | None = None):
        self.waits: list[float] = []
        self.clock = clock

    def __call__(self, seconds: float) -> None:
        self.waits.append(seconds)
        if self.clock is not None:
            self.clock.now += seconds


class Response:
    def __init__(self, payload: object):
        self.raw = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self, _limit: int) -> bytes:
        return self.raw


def _millis(moment: datetime) -> int:
    return (moment - EPOCH) // timedelta(milliseconds=1)


def _http(code: int, retry_after: str | None = None) -> urllib.error.HTTPError:
    headers = {"Retry-After": retry_after} if retry_after is not None else {}
    return urllib.error.HTTPError(f"{SITE}/private", code, "secret body", headers, None)  # type: ignore[arg-type]


class FakeJira:
    """`issues` issues created every `step` before NOW (PROJ-1 newest), newest first.

    `fail` maps "search" or "count" to errors raised by successive such requests before they
    succeed (None lets one through). `count_error` answers every count with that HTTP status;
    `token` replaces the next-page token (a callable of the offset).
    """

    def __init__(self, issues=0, step=timedelta(minutes=15), fail=None, count_error=None,
                 token=None, clock=None, tick=0.0):  # fmt: skip
        self.issues = [(n, NOW - n * step) for n in range(1, issues + 1)]
        self.fail = {kind: list(errors) for kind, errors in (fail or {}).items()}
        self.count_error = count_error
        self.token = token
        self.clock, self.tick = clock, tick
        self.searches: list[dict[str, str]] = []
        self.counts: list[str] = []

    def __call__(self, request, timeout, context):
        if self.clock is not None:
            self.clock.now += self.tick
        url = urllib.parse.urlsplit(request.full_url)
        kind = "count" if url.path.endswith("/approximate-count") else "search"
        assert request.get_method() == ("POST" if kind == "count" else "GET")
        errors = self.fail.get(kind)
        if errors:
            error = errors.pop(0)
            if error is not None:
                raise error
        if kind == "count":
            jql = json.loads(request.data)["jql"]
            self.counts.append(jql)
            if self.count_error is not None:
                raise _http(self.count_error)
            return Response({"count": len(self._matching(jql))})
        query = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        self.searches.append(query)
        rows = self._matching(query["jql"])
        offset = int(query.get("nextPageToken", "t0")[1:])
        size = int(query["maxResults"])
        page = rows[offset : offset + size]
        payload: dict[str, object] = {"issues": [self._issue(n, when) for n, when in page]}
        if offset + size < len(rows):
            following = offset + size
            payload["nextPageToken"] = self.token(following) if self.token else f"t{following}"
        else:
            payload["isLast"] = True
        return Response(payload)

    def _matching(self, jql: str) -> list[tuple[int, datetime]]:
        match = BOUNDS.search(jql)
        assert match and 'project = "PROJ"' in jql
        low, high = int(match.group(1)), int(match.group(2))
        return [(n, when) for n, when in self.issues if low <= _millis(when) < high]

    @staticmethod
    def _issue(n: int, when: datetime) -> dict[str, object]:
        return {
            "key": f"PROJ-{n}",
            "fields": {
                "created": when.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
                "status": {"name": "Open"},
                "issuetype": {"name": "Task"},
                "summary": "never serialized",
            },
        }


def _run(monkeypatch, fake, *, days=30, budget=None, sleep=None, clock=None):
    monkeypatch.setattr("codespyglass.integrations.jira.urllib.request.urlopen", fake)
    adapter = JiraCloudAdapter(SITE, sleep=sleep or Sleeper(), clock=clock or Clock())
    config = IntegrationConfig(
        "PROJ", NOW - timedelta(days=days), NOW - timedelta(seconds=1), budget=budget
    )
    return adapter.collect("PROJ", "me@example.com", "secret-token", config)


def _keys(result) -> list[str]:
    return [record.identifier for record in result.evidence]


# --- date slices -----------------------------------------------------------------------------


def test_a_window_above_2000_issues_is_read_in_slices_without_duplicates_or_gaps(monkeypatch):
    fake = FakeJira(issues=2500)  # 2,500 issues over 26 days, every 15 minutes
    result = _run(monkeypatch, fake)
    assert result.status == "completed" and result.message is None
    keys = _keys(result)
    assert len(keys) == len(set(keys)) == 2500
    assert set(keys) == {f"PROJ-{n}" for n in range(1, 2501)}
    record = result.coverage[0]
    assert (record["state"], record["matched"], record["read"], record["stop"]) == (
        "complete", 2500, 2500, None,
    )  # fmt: skip
    # The whole window was counted (above 2,000), then halved and read newest half first.
    assert len(fake.counts) >= 3
    first = BOUNDS.search(fake.counts[0])
    end = _millis(NOW - timedelta(seconds=1)) + 1  # until (included) + 1 ms
    assert first and int(first.group(2)) == end
    windows = [tuple(map(int, BOUNDS.search(q["jql"]).groups())) for q in fake.searches]
    assert all(q["jql"].endswith(" ORDER BY created DESC") for q in fake.searches)
    read_slices = sorted(set(windows))
    assert read_slices[0][0] == _millis(NOW - timedelta(days=30))
    assert read_slices[-1][1] == end
    assert all(a[1] == b[0] for a, b in itertools.pairwise(read_slices))
    assert windows[0][1] == end  # newest slice first
    assert "secret-token" not in json.dumps(result.to_dict())
    assert "never serialized" not in json.dumps(result.to_dict())


def test_without_a_count_slices_are_halved_by_rows_and_still_read_in_full(monkeypatch):
    fake = FakeJira(issues=2500, count_error=404)
    result = _run(monkeypatch, fake)
    assert result.status == "completed"
    assert sorted(_keys(result)) == sorted(f"PROJ-{n}" for n in range(1, 2501))
    assert result.coverage[0]["matched"] == 2500  # every slice read to its end


def test_a_minute_above_the_ceiling_is_read_in_full(monkeypatch):
    monkeypatch.setattr(jira, "SLICE_CEILING", 3)
    fake = FakeJira(issues=7, step=timedelta(seconds=1))  # 7 issues in one minute
    result = _run(monkeypatch, fake, days=1)
    assert result.status == "completed"
    assert len(set(_keys(result))) == 7


def test_the_row_safety_bound_stops_the_read_and_keeps_the_rows(monkeypatch):
    monkeypatch.setattr(jira, "MAX_RECORDS", 150)
    result = _run(monkeypatch, FakeJira(issues=2500))
    record = result.coverage[0]
    assert result.status == "partial"
    assert (record["stop"], record["limit"]) == ("row_limit", 150)
    assert len(result.evidence) >= 150
    assert result.message == record["sentence"]
    assert "stopped by the result cap of 150 Jira issues." in result.message


# --- throttling --------------------------------------------------------------------------------


def test_429_with_retry_after_waits_and_retries(monkeypatch):
    fake = FakeJira(issues=30, fail={"search": [_http(429, "7")]})
    sleeper = Sleeper()
    result = _run(monkeypatch, fake, sleep=sleeper)
    assert sleeper.waits == [7.0]
    assert result.status == "completed" and len(result.evidence) == 30


def test_429_without_retry_after_backs_off_then_stops_keeping_rows(monkeypatch):
    errors = [None] + [_http(429)] * 4  # page 1 succeeds, then four 429s
    fake = FakeJira(issues=300, fail={"search": errors})
    sleeper = Sleeper()
    result = _run(monkeypatch, fake, sleep=sleeper)
    assert sleeper.waits == [1.0, 2.0, 4.0]
    record = result.coverage[0]
    assert (result.status, record["stop"], record["read"]) == ("partial", "rate_limited", 100)
    assert record["matched"] == 300  # Jira's approximate count for the window
    assert result.message == record["sentence"]
    assert result.message.startswith("Read 100 of 300 Jira issues over ")
    assert result.message.endswith("stopped by the API rate limit.")
    assert "secret" not in json.dumps(result.to_dict())


def test_429_asking_for_more_than_60_seconds_stops_without_waiting(monkeypatch):
    sleeper = Sleeper()
    result = _run(monkeypatch, FakeJira(issues=5, fail={"count": [_http(429, "120")]}),
                  sleep=sleeper)  # fmt: skip
    assert sleeper.waits == []
    assert result.coverage[0]["stop"] == "rate_limited"
    assert result.coverage[0]["state"] == "not_read"


def test_429_wait_never_runs_past_the_time_budget(monkeypatch):
    clock = Clock()
    sleeper = Sleeper(clock)
    budget = Budget(100, 30, clock=clock)
    result = _run(monkeypatch, FakeJira(issues=5, fail={"count": [_http(429, "45")]}),
                  budget=budget, sleep=sleeper, clock=clock)  # fmt: skip
    assert sleeper.waits == []  # 45 s would pass the 30-second budget
    assert result.coverage[0]["stop"] == "rate_limited"


def test_every_request_and_retry_is_charged_to_the_budget(monkeypatch):
    fake = FakeJira(issues=5, fail={"search": [_http(429, "1")]})
    budget = Budget(100, 900, clock=Clock())
    result = _run(monkeypatch, fake, budget=budget)
    assert result.status == "completed"
    # One count, one throttled search and its retry.
    assert len(fake.counts) == 1 and len(fake.searches) == 1
    assert budget.used == 3


# --- timeouts and smaller pages ------------------------------------------------------------------


def test_5xx_and_timeouts_shrink_max_results(monkeypatch):
    timeout = urllib.error.URLError(TimeoutError("timed out"))
    fake = FakeJira(issues=60, fail={"search": [_http(503), timeout, _http(504)]})
    result = _run(monkeypatch, fake)
    assert result.status == "completed" and len(result.evidence) == 60
    assert [q["maxResults"] for q in fake.searches] == ["12", "12", "12", "12", "12"]
    assert len(set(_keys(result))) == 60


def test_timeouts_at_the_smallest_page_stop_the_read(monkeypatch):
    fake = FakeJira(issues=5, fail={"search": [_http(502)] * 10})
    result = _run(monkeypatch, fake)
    record = result.coverage[0]
    assert (result.status, record["stop"], record["state"]) == ("partial", "timeout", "not_read")
    assert result.message.endswith("stopped by timeouts at the smallest page size.")


def test_an_error_keeps_the_sanitised_message(monkeypatch):
    result = _run(monkeypatch, FakeJira(issues=5, fail={"search": [_http(401)]}))
    assert result.status == "partial"
    assert result.message == "Jira denied access; check Browse Projects and read issue permissions."
    assert result.coverage[0]["stop"] == "error"


# --- budgets --------------------------------------------------------------------------------------


def test_a_request_budget_stop_keeps_the_rows_read(monkeypatch):
    budget = Budget(3, 900, clock=Clock())  # one count and two pages
    result = _run(monkeypatch, FakeJira(issues=300), budget=budget)
    record = result.coverage[0]
    assert (result.status, record["stop"], record["limit"], record["read"]) == (
        "partial", "budget", 3, 200,
    )  # fmt: skip
    assert len(set(_keys(result))) == 200
    assert result.message == record["sentence"]
    assert result.message.startswith("Read 200 of 300 Jira issues over ")
    assert result.message.endswith(
        "stopped by the request budget (3 requests, --hosted-max-requests)."
    )


def test_a_time_budget_stop_keeps_the_rows_read(monkeypatch):
    clock = Clock()
    budget = Budget(100, 60, clock=clock)
    fake = FakeJira(issues=300, clock=clock, tick=25.0)
    result = _run(monkeypatch, fake, budget=budget, clock=clock)
    record = result.coverage[0]
    assert (record["stop"], record["read"]) == ("time", 200)  # count, 2 pages, then 75 s
    assert result.message.endswith("stopped by the time budget (60 seconds, --hosted-max-seconds).")


# --- page tokens -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "token",
    [lambda _n: 12345, lambda _n: "x" * 9000, lambda _n: "bad token\n", lambda _n: {"o": 1}],
    ids=("not-text", "too-long", "not-printable", "object"),
)
def test_a_malformed_next_page_token_stops_safely_and_keeps_the_rows(monkeypatch, token):
    fake = FakeJira(issues=150, token=token)
    result = _run(monkeypatch, fake)
    record = result.coverage[0]
    assert (result.status, record["stop"], record["read"]) == ("partial", "error", 100)
    assert result.message == jira.TOKEN_MESSAGE
    assert len(fake.searches) == 1  # the token was never sent
    assert "x" * 100 not in json.dumps(result.to_dict())


def test_a_repeated_next_page_token_does_not_loop(monkeypatch):
    fake = FakeJira(issues=300, token=lambda _n: "t100")  # always the second page's token
    result = _run(monkeypatch, fake)
    assert result.coverage[0]["stop"] == "error"
    assert result.message == jira.TOKEN_MESSAGE
    assert len(fake.searches) == 2
    assert len(set(_keys(result))) == 200


def test_an_empty_token_or_is_last_ends_the_list(monkeypatch):
    fake = FakeJira(issues=150, token=lambda _n: "")
    result = _run(monkeypatch, fake)
    assert result.status == "completed"
    assert len(result.evidence) == 100 and len(fake.searches) == 1


# --- coverage ---------------------------------------------------------------------------------------


def test_coverage_record_of_a_complete_window(monkeypatch):
    result = _run(monkeypatch, FakeJira(issues=40, step=timedelta(hours=6)), days=31)
    record = result.coverage[0]
    assert record["window"] == {"from": "2026-05-01", "to": "2026-05-31", "days": 31}
    assert (record["state"], record["matched"], record["read"], record["stop"]) == (
        "complete", 40, 40, None,
    )  # fmt: skip
    assert (record["covered_from"], record["covered_to"]) == ("2026-05-01", "2026-05-31")
    assert record["sentence"] == (
        "Read 40 Jira issues in the 31-day window (2026-05-01 to 2026-05-31); the read was "
        "complete."
    )
    assert _keys(result)[0] == "PROJ-40"  # oldest first, as before


def test_without_a_budget_only_the_safety_bounds_apply(monkeypatch):
    assert (jira.MAX_PAGES, jira.PAGE_SIZE, jira.MAX_RECORDS) == (1000, 100, 200_000)
    result = _run(monkeypatch, FakeJira(issues=2100, step=timedelta(minutes=1)), days=2)
    assert result.status == "completed" and len(result.evidence) == 2100
