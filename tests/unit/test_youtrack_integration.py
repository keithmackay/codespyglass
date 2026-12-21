import json
import urllib.error
import urllib.parse
from datetime import UTC, datetime, timedelta

from codespyglass.hosted_budget import Budget
from codespyglass.integrations.base import IntegrationConfig
from codespyglass.integrations.youtrack import YouTrackAdapter, collect_youtrack

MODULE = "codespyglass.integrations.youtrack"


def test_youtrack_is_opt_in_and_requires_safe_explicit_target():
    missing = collect_youtrack("https://youtrack.example.com", "PROJECT")
    assert missing.status == "skipped"
    assert "YOUTRACK_TOKEN" in missing.message

    invalid_project = collect_youtrack(
        "https://youtrack.example.com", "PROJECT or: other", token="secret"
    )
    assert invalid_project.status == "failed"
    assert "explicit YouTrack project key" in invalid_project.message


def test_youtrack_accepts_deployment_path_and_rejects_unsafe_urls():
    adapter = YouTrackAdapter("https://youtrack.example.com/youtrack/")
    assert adapter.base_url == "https://youtrack.example.com/youtrack/api"
    for value in (
        "http://youtrack.example.com",
        "https://user:password@youtrack.example.com",
        "https://youtrack.example.com?next=elsewhere",
        "https://youtrack.example.com/#fragment",
    ):
        try:
            YouTrackAdapter(value)
        except ValueError:
            pass
        else:
            raise AssertionError(f"unsafe site URL accepted: {value}")


def test_youtrack_queries_explicit_project_and_pages_bounded_fields(monkeypatch):
    adapter = YouTrackAdapter("https://youtrack.example.com/youtrack")
    urls = []

    def get_issues(url, _token):
        urls.append(url)
        if len(urls) == 1:
            return (
                [{"idReadable": f"PROJECT-{n}", "created": 1767225600000} for n in range(100)],
                "completed",
                None,
            )
        return [{"idReadable": "PROJECT-101", "created": 1767225600000}], "completed", None

    monkeypatch.setattr(adapter, "_get_issues", get_issues)
    result = adapter.collect("PROJECT", "secret-token", IntegrationConfig("PROJECT"))

    assert result.status == "completed"
    assert len(result.evidence) == 101
    first = urllib.parse.parse_qs(urllib.parse.urlsplit(urls[0]).query)
    second = urllib.parse.parse_qs(urllib.parse.urlsplit(urls[1]).query)
    # The explicit project, a created-date range (the whole history here) and newest first.
    assert len(first["query"]) == 1
    assert first["query"][0].startswith("project: {PROJECT} created: 1999-12-31T10:00:00 .. ")
    assert first["query"][0].endswith(" sort by: created desc")
    assert second["query"] == first["query"]
    assert first["$top"] == ["100"]
    assert first["$skip"] == ["0"]
    assert second["$skip"] == ["100"]
    assert first["customFields"] == ["State"]
    assert "description" not in first["fields"][0]


def test_youtrack_filters_dates_extracts_state_and_omits_sensitive_issue_fields(monkeypatch):
    adapter = YouTrackAdapter("https://youtrack.example.com")
    created = int(datetime(2026, 1, 1, 12, tzinfo=UTC).timestamp() * 1000)
    rows = [
        {
            "idReadable": "PROJECT-1",
            "created": created,
            "updated": created + 1000,
            "customFields": [
                {"name": "Assignee", "value": {"name": "Private Person"}},
                {"name": "State", "value": {"name": "In Progress"}},
            ],
            "summary": "private summary",
        },
        {"idReadable": "PROJECT-2", "created": created - 1},
    ]
    monkeypatch.setattr(adapter, "_get_issues", lambda *_: (rows, "completed", None))
    result = adapter.collect(
        "PROJECT",
        "private-token",
        IntegrationConfig(
            "PROJECT",
            datetime(2026, 1, 1, 12, tzinfo=UTC),
            datetime(2026, 1, 1, 12, tzinfo=UTC),
        ),
    )
    serialized = json.dumps(result.to_dict())
    assert result.status == "completed"
    assert [item.identifier for item in result.evidence] == ["PROJECT-1"]
    assert result.evidence[0].state == "In Progress"
    assert result.evidence[0].created_at == "2026-01-01T12:00:00Z"
    assert "Private Person" not in serialized
    assert "private summary" not in serialized
    assert "private-token" not in serialized


def test_youtrack_http_errors_and_oversized_responses_are_sanitized(monkeypatch):
    def denied(*_args, **_kwargs):
        raise urllib.error.HTTPError("https://example", 403, "private body", {}, None)

    monkeypatch.setattr("codespyglass.integrations.youtrack.urllib.request.urlopen", denied)
    _, status, message = YouTrackAdapter("https://youtrack.example.com")._get_issues(
        "https://youtrack.example.com/api/issues", "super-secret"
    )
    assert status == "partial"
    assert "denied access" in message
    assert "private body" not in message
    assert "super-secret" not in message

    class LargeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, limit):
            return b"x" * limit

    monkeypatch.setattr(
        "codespyglass.integrations.youtrack.urllib.request.urlopen",
        lambda *_args, **_kwargs: LargeResponse(),
    )
    _, status, message = YouTrackAdapter("https://youtrack.example.com")._get_issues(
        "https://youtrack.example.com/api/issues", "secret"
    )
    assert status == "partial"
    assert "size limit" in message


def test_youtrack_authentication_uses_bearer_header_and_page_limit(monkeypatch):
    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _limit):
            return b"[]"

    def success(request, timeout, context):
        captured["authorization"] = request.get_header("Authorization")
        captured["url"] = request.full_url
        captured["timeout"] = timeout
        return Response()

    monkeypatch.setattr("codespyglass.integrations.youtrack.urllib.request.urlopen", success)
    _, status, _ = YouTrackAdapter("https://youtrack.example.com")._get_issues(
        "https://youtrack.example.com/api/issues", "private-token"
    )
    assert status == "completed"
    assert captured["authorization"] == "Bearer private-token"
    assert "private-token" not in captured["url"]
    assert captured["timeout"] == 15

    adapter = YouTrackAdapter("https://youtrack.example.com")
    monkeypatch.setattr("codespyglass.integrations.youtrack.SLICE_PAGES", 1)
    monkeypatch.setattr(
        adapter,
        "_get_issues",
        lambda *_: (
            [{"idReadable": f"PROJECT-{n}", "created": 1767225600000} for n in range(100)],
            "completed",
            None,
        ),
    )
    result = adapter.collect("PROJECT", "secret", IntegrationConfig("PROJECT"))
    assert result.status == "partial"
    # The message names the safety bound in force (patched to one page here), not a fixed
    # number; issues are read newest first, so the span read is known.
    assert result.message == (
        "Read 100 YouTrack issues over 1 day (2026-01-01 to 2026-01-01); the provider did not "
        "report a total; stopped by the configured 1-page limit."
    )


# --- the shared pager, budgets, date slices and coverage (issue #110) -----------------------
#
# A fake YouTrack: it answers `/api/issues` from a list of synthetic issues by applying the
# query's inclusive `created: A .. B` range (read as UTC here), `sort by: created desc` and
# `$skip`/`$top`, or raises a scripted failure. A fake clock and sleeper mean nothing sleeps.

JANUARY = IntegrationConfig(
    "PROJECT", datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 31, 23, 59, 59, tzinfo=UTC)
)


def _ms(moment):
    return int(moment.timestamp() * 1000)


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class Sleeper:
    def __init__(self, clock=None):
        self.waits = []
        self.clock = clock

    def __call__(self, seconds):
        self.waits.append(seconds)
        if self.clock is not None:
            self.clock.now += seconds


class Response:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self, limit):
        return self.body[:limit]


class FakeYouTrack:
    def __init__(self, issues, failures=()):
        self.issues = sorted(issues, key=lambda issue: issue["created"], reverse=True)
        self.failures = list(failures)
        self.requests = []

    def __call__(self, request, timeout, context):
        assert request.get_method() == "GET"
        assert request.get_header("Authorization") == "Bearer secret-token"
        params = urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query)
        top, skip = int(params["$top"][0]), int(params["$skip"][0])
        query = params["query"][0]
        self.requests.append({"top": top, "skip": skip, "query": query})
        if self.failures:
            failure = self.failures.pop(0)
            if failure is not None:
                raise failure
        assert query.startswith("project: {PROJECT} created: ")
        assert query.endswith(" sort by: created desc")
        dates = query.removeprefix("project: {PROJECT} created: ").split(" sort by")[0]
        low, high = dates.split(" .. ")
        start = _ms(datetime.fromisoformat(low).replace(tzinfo=UTC))
        end = _ms(datetime.fromisoformat(high).replace(tzinfo=UTC))
        matched = [issue for issue in self.issues if start <= issue["created"] <= end]
        return Response(json.dumps(matched[skip : skip + top]).encode())


def _issues(count, first, step):
    return [
        {"idReadable": f"PROJECT-{n}", "created": _ms(first + n * step), "summary": "private"}
        for n in range(count)
    ]


def _throttled(retry_after=None):
    headers = {"Retry-After": retry_after} if retry_after is not None else {}
    return urllib.error.HTTPError("https://yt.example/x", 429, "secret body", headers, None)


def _server_error(code):
    return urllib.error.HTTPError("https://yt.example/x", code, "secret body", {}, None)


def _collect(server, monkeypatch, config=JANUARY, sleeper=None, clock=None):
    monkeypatch.setattr(f"{MODULE}.urllib.request.urlopen", server)
    adapter = YouTrackAdapter(
        "https://yt.example.com", sleep=sleeper or Sleeper(), clock=clock or Clock()
    )
    return adapter.collect("PROJECT", "secret-token", config)


def test_youtrack_rate_limit_waits_out_retry_after_then_reads_on(monkeypatch):
    sleeper = Sleeper()
    issues = _issues(3, datetime(2026, 1, 10, tzinfo=UTC), timedelta(days=1))
    server = FakeYouTrack(issues, [_throttled("7")])
    result = _collect(server, monkeypatch, sleeper=sleeper)
    assert sleeper.waits == [7.0]
    assert result.status == "completed"
    assert sorted(item.identifier for item in result.evidence) == [
        "PROJECT-0", "PROJECT-1", "PROJECT-2",
    ]  # fmt: skip
    assert server.requests[0] == server.requests[1]  # the same page asked again


def test_youtrack_rate_limit_without_retry_after_uses_the_shared_schedule_then_stops(
    monkeypatch,
):
    sleeper = Sleeper()
    server = FakeYouTrack([], [_throttled()] * 4)
    result = _collect(server, monkeypatch, sleeper=sleeper)
    assert sleeper.waits == [1.0, 2.0, 4.0]
    assert len(server.requests) == 4
    record = result.coverage[0]
    assert (result.status, record["state"], record["stop"]) == (
        "partial", "not_read", "rate_limited",
    )  # fmt: skip
    assert result.message == record["sentence"]
    assert "stopped by the API rate limit" in result.message
    assert "secret" not in json.dumps(result.to_dict())


def test_youtrack_rate_limit_never_waits_past_60_seconds_or_the_time_budget(monkeypatch):
    sleeper = Sleeper()
    result = _collect(FakeYouTrack([], [_throttled("120")]), monkeypatch, sleeper=sleeper)
    assert sleeper.waits == [] and result.coverage[0]["stop"] == "rate_limited"

    clock = Clock()
    budget = Budget(100, 10, clock=clock)
    config = IntegrationConfig("PROJECT", JANUARY.since, JANUARY.until, budget=budget)
    sleeper = Sleeper(clock)
    result = _collect(FakeYouTrack([], [_throttled("30")]), monkeypatch, config, sleeper, clock)
    assert sleeper.waits == [] and result.coverage[0]["stop"] == "rate_limited"


def test_youtrack_retries_count_against_the_request_budget(monkeypatch):
    clock = Clock()
    budget = Budget(2, 900, clock=clock)
    config = IntegrationConfig("PROJECT", JANUARY.since, JANUARY.until, budget=budget)
    server = FakeYouTrack([], [_throttled("1"), _throttled("1")])
    result = _collect(server, monkeypatch, config, Sleeper(clock), clock)
    assert len(server.requests) == 2 and budget.used == 2
    assert result.coverage[0]["stop"] == "budget" and result.coverage[0]["limit"] == 2


def test_youtrack_gateway_errors_and_timeouts_shrink_top(monkeypatch):
    issues = _issues(120, datetime(2026, 1, 5, tzinfo=UTC), timedelta(hours=1))
    server = FakeYouTrack(issues, [_server_error(503), None, _server_error(504)])
    result = _collect(server, monkeypatch)
    assert [request["top"] for request in server.requests][:4] == [100, 50, 50, 25]
    assert [request["skip"] for request in server.requests][:4] == [0, 0, 50, 50]
    assert result.status == "completed"
    assert len({item.identifier for item in result.evidence}) == len(result.evidence) == 120

    server = FakeYouTrack(issues, [TimeoutError("timed out")] * 10)
    result = _collect(server, monkeypatch)
    assert [request["top"] for request in server.requests] == [100, 50, 25, 12, 6, 5]
    record = result.coverage[0]
    assert (record["state"], record["stop"]) == ("not_read", "timeout")
    assert "timeouts at the smallest page size" in result.message


def test_youtrack_other_http_errors_end_the_read_with_a_sanitized_message(monkeypatch):
    result = _collect(FakeYouTrack([], [_server_error(403)]), monkeypatch)
    assert result.status == "partial" and result.coverage[0]["stop"] == "error"
    assert result.message == "YouTrack denied access; check token and issue read permissions."
    assert "secret" not in json.dumps(result.to_dict())


def test_youtrack_reads_a_window_above_the_old_cap_in_slices_without_gaps(monkeypatch):
    # 2,500 issues in January: more than the old 20 pages of 100 and more than one slice.
    issues = _issues(2500, datetime(2026, 1, 1, tzinfo=UTC), timedelta(minutes=17))
    assert _ms(datetime(2026, 1, 31, 23, 59, 59, tzinfo=UTC)) > issues[-1]["created"]
    issues += [  # outside the window, returned by the widened queries, never kept
        {"idReadable": "PROJECT-9001", "created": _ms(datetime(2025, 12, 31, 23, tzinfo=UTC))},
        {"idReadable": "PROJECT-9002", "created": _ms(datetime(2026, 2, 1, 1, tzinfo=UTC))},
    ]
    server = FakeYouTrack(issues)
    result = _collect(server, monkeypatch)
    identifiers = [item.identifier for item in result.evidence]
    assert len(identifiers) == len(set(identifiers)) == 2500
    assert set(identifiers) == {f"PROJECT-{n}" for n in range(2500)}
    assert result.status == "completed" and result.message is None
    assert len({request["query"] for request in server.requests}) > 1  # sliced
    assert max(request["skip"] for request in server.requests) < 1100  # $skip kept shallow
    record = result.coverage[0]
    assert record["state"] == "complete" and record["matched"] is None
    assert record["read"] == 2500 and record["stop"] is None
    assert record["sentence"] == (
        "Read 2,500 YouTrack issues in the 31-day window (2026-01-01 to 2026-01-31); "
        "the read was complete."
    )
    assert "private" not in json.dumps(result.to_dict())


def test_youtrack_slice_queries_are_widened_for_the_undocumented_time_zone(monkeypatch):
    server = FakeYouTrack([])
    _collect(server, monkeypatch)
    assert server.requests[0]["query"] == (
        "project: {PROJECT} created: 2025-12-31T10:00:00 .. 2026-02-01T13:59:59 "
        "sort by: created desc"
    )


def test_youtrack_budget_stop_keeps_the_newest_issues_read(monkeypatch):
    issues = _issues(2500, datetime(2026, 1, 1, tzinfo=UTC), timedelta(minutes=17))
    clock = Clock()
    budget = Budget(12, 900, clock=clock)
    config = IntegrationConfig("PROJECT", JANUARY.since, JANUARY.until, budget=budget)
    result = _collect(FakeYouTrack(issues), monkeypatch, config, Sleeper(clock), clock)
    identifiers = [item.identifier for item in result.evidence]
    assert identifiers and len(identifiers) == len(set(identifiers)) < 2500
    record = result.coverage[0]
    assert (result.status, record["state"], record["stop"], record["limit"]) == (
        "partial", "partial", "budget", 12,
    )  # fmt: skip
    assert record["matched"] is None and record["read"] == len(identifiers)
    assert record["covered_to"] == "2026-01-31"
    # Newest first: every issue from the oldest one read to the window's end was read.
    oldest = min(datetime.fromisoformat(item.created_at) for item in result.evidence)
    expected = {i["idReadable"] for i in issues if i["created"] >= _ms(oldest)}
    assert set(identifiers) == expected
    assert result.message == record["sentence"]
    assert "the provider did not report a total" in result.message
    assert "stopped by the request budget (12 requests, --hosted-max-requests)." in result.message


def test_youtrack_hour_above_the_slice_bound_is_a_result_cap(monkeypatch):
    monkeypatch.setattr(f"{MODULE}.SLICE_ISSUES", 5)
    issues = _issues(8, datetime(2026, 1, 10, 9, tzinfo=UTC), timedelta(minutes=1))
    result = _collect(FakeYouTrack(issues), monkeypatch)
    record = result.coverage[0]
    assert (result.status, record["stop"], record["limit"]) == ("partial", "row_limit", 5)
    assert "stopped by the result cap of 5 YouTrack issues." in result.message
    assert len({item.identifier for item in result.evidence}) == len(result.evidence) >= 5


def test_youtrack_without_a_budget_reads_past_the_old_page_cap(monkeypatch):
    issues = _issues(2100, datetime(2026, 1, 1, tzinfo=UTC), timedelta(minutes=20))
    server = FakeYouTrack(issues)
    result = _collect(server, monkeypatch)
    assert len(result.evidence) == 2100 and result.status == "completed"
    assert len(server.requests) > 20
