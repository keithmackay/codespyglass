import json
import re
import urllib.error
import urllib.parse
from datetime import UTC, datetime, timedelta

import pytest

from codespyglass.hosted_budget import Budget
from codespyglass.integrations import bitbucket
from codespyglass.integrations.base import IntegrationConfig
from codespyglass.integrations.bitbucket import BitbucketCloudAdapter, collect_bitbucket_cloud


def test_bitbucket_cloud_is_opt_in_and_requires_explicit_target():
    missing = collect_bitbucket_cloud("workspace", "repo")
    assert missing.status == "skipped"
    assert "BITBUCKET_TOKEN" in missing.message
    assert "read:pullrequest:bitbucket" in missing.message

    invalid = BitbucketCloudAdapter().collect(
        "workspace/path", "repo", IntegrationConfig("target"), "secret"
    )
    assert invalid.status == "failed"
    assert "explicit Bitbucket Cloud" in invalid.message


def test_bitbucket_collects_pr_reviewer_states_and_follows_next_link(monkeypatch):
    adapter = BitbucketCloudAdapter()
    requests = []

    def get_json(url, token):
        requests.append(url)
        if len(requests) == 1:
            return (
                {
                    "values": [
                        {
                            "id": 1,
                            "state": "MERGED",
                            "created_on": "2025-12-31T23:59:00Z",
                            "reviewers": [{"nickname": "outside-window", "approved": True}],
                        },
                        {
                            "id": 2,
                            "state": "OPEN",
                            "created_on": "2026-01-01T12:00:00Z",
                            "updated_on": "2026-01-02T12:00:00Z",
                            "reviewers": [
                                {"nickname": "reviewer-a", "approved": True},
                                {
                                    "nickname": "reviewer-b",
                                    "approved": False,
                                    "state": "changes_requested",
                                },
                            ],
                            "title": "must not be serialized",
                            "description": "must not be serialized",
                        },
                    ],
                    "next": "https://api.bitbucket.org/2.0/next?page=2",
                },
                "completed",
                None,
            )
        return (
            {
                "values": [
                    {
                        "id": 3,
                        "state": "DECLINED",
                        "created_on": "2026-01-01T18:00:00Z",
                        "reviewers": [],
                    }
                ]
            },
            "completed",
            None,
        )

    monkeypatch.setattr(adapter, "_get_json", get_json)
    result = adapter.collect(
        "workspace",
        "repository",
        IntegrationConfig(
            "workspace/repository",
            datetime(2026, 1, 1, tzinfo=UTC),
            datetime(2026, 1, 1, 23, 59, 59, tzinfo=UTC),
        ),
        "token-never-output",
    )
    assert result.status == "completed"
    assert [item.identifier for item in result.evidence] == ["2", "3"]
    assert result.evidence[0].reviewers == ("reviewer-a", "reviewer-b")
    assert result.evidence[0].review_states == (
        "reviewer-a:approved",
        "reviewer-b:changes_requested",
    )
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(requests[0]).query)
    assert query["pagelen"] == ["100"]
    assert "values.title" not in query["fields"][0]
    assert requests[1] == "https://api.bitbucket.org/2.0/next?page=2"
    assert "token-never-output" not in json.dumps(result.to_dict())


def test_bitbucket_rejects_external_pagination_and_reports_page_limit(monkeypatch):
    adapter = BitbucketCloudAdapter()
    monkeypatch.setattr(
        adapter,
        "_get_json",
        lambda *_args: (
            {"values": [], "next": "https://attacker.example/steal"},
            "completed",
            None,
        ),
    )
    external = adapter.collect("workspace", "repo", IntegrationConfig("target"), "secret")
    assert external.status == "partial"
    assert "unexpected host" in external.message

    monkeypatch.setattr("codespyglass.integrations.bitbucket.MAX_PAGES", 1)
    monkeypatch.setattr(
        adapter,
        "_get_json",
        lambda *_args: (
            {
                "values": [{"id": 1, "created_on": "2026-01-01T00:00:00Z"}],
                "next": "https://api.bitbucket.org/next",
            },
            "completed",
            None,
        ),
    )
    limited = adapter.collect("workspace", "repo", IntegrationConfig("target"), "secret")
    assert limited.status == "partial"
    # The message names the cap in force (patched to one page here), not a fixed "20". The
    # list is now read newest first (sort=-created_on), so the span read is known.
    assert limited.message == (
        "Read 1 Bitbucket pull request over 1 day (2026-01-01 to 2026-01-01); the provider "
        "did not report a total; stopped by the configured 1-page limit."
    )


def test_bitbucket_http_errors_are_sanitized_and_token_uses_bearer(monkeypatch):
    def urlopen(*_args, **_kwargs):
        raise urllib.error.HTTPError("https://api.bitbucket.org", 403, "private response", {}, None)

    monkeypatch.setattr("codespyglass.integrations.bitbucket.urllib.request.urlopen", urlopen)
    _, status, message = BitbucketCloudAdapter()._get_json(
        "https://api.bitbucket.org/2.0/repositories/workspace/repo/pullrequests", "secret-token"
    )
    assert status == "partial"
    assert "denied access" in message
    assert "private" not in message

    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _limit):
            return b'{"values": []}'

    def success(request, timeout, context):
        captured["authorization"] = request.get_header("Authorization")
        captured["url"] = request.full_url
        captured["timeout"] = timeout
        return Response()

    monkeypatch.setattr("codespyglass.integrations.bitbucket.urllib.request.urlopen", success)
    _, status, _ = BitbucketCloudAdapter()._get_json(
        "https://api.bitbucket.org/2.0/repositories/workspace/repo/pullrequests", "private-token"
    )
    assert status == "completed"
    assert captured["authorization"] == "Bearer private-token"
    assert "private-token" not in captured["url"]
    assert captured["timeout"] == 15


# --- Shared paging, budgets, date slicing and coverage (issue #109) -----------------------
# A fake Bitbucket transport: it answers the adapter's real requests from a list of pull
# requests, honouring `q` (created_on bounds), `sort=-created_on`, `pagelen` and `page` the
# way Bitbucket's page-numbered list does. No network, no real sleeping.

_BOUNDS = re.compile(r"created_on >= (\S+) AND created_on < (\S+)")


class _Response:
    def __init__(self, body):
        self._raw = json.dumps(body).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self, _limit):
        return self._raw


class FakeBitbucket:
    """Answers pull-request list requests; `failures` maps a request number (0-based) to the
    exception raised instead of answering it."""

    def __init__(self, created, *, report_size=True, failures=None):
        self.created = created  # {id: datetime}
        self.report_size = report_size
        self.failures = dict(failures or {})
        self.urls = []

    def __call__(self, request, *, timeout, read_only=False):
        url = request.full_url
        number = len(self.urls)
        self.urls.append(url)
        assert request.get_method() == "GET"
        assert timeout == bitbucket.TIMEOUT_SECONDS
        if number in self.failures:
            raise self.failures[number]
        parts = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qsl(parts.query)
        params = dict(query)
        assert params["sort"] == "-created_on"
        assert {value for key, value in query if key == "state"} == {"OPEN", "MERGED", "DECLINED"}
        assert "size" in params["fields"].split(",")
        start, stop = (
            datetime.fromisoformat(stamp).replace(tzinfo=UTC)
            for stamp in _BOUNDS.fullmatch(params["q"]).groups()
        )
        pagelen, page = int(params["pagelen"]), int(params.get("page", "1"))
        assert 10 <= pagelen <= 100
        rows = sorted(
            ((key, when) for key, when in self.created.items() if start <= when < stop),
            key=lambda row: (row[1], row[0]),
            reverse=True,
        )
        chunk = rows[(page - 1) * pagelen : page * pagelen]
        body = {
            "pagelen": pagelen,
            "values": [
                {"id": key, "state": "MERGED", "created_on": when.isoformat()}
                for key, when in chunk
            ],
        }
        if self.report_size:
            body["size"] = len(rows)
        if page * pagelen < len(rows):
            following = [(k, v) for k, v in query if k != "page"] + [("page", str(page + 1))]
            body["next"] = urllib.parse.urlunsplit(
                parts._replace(query=urllib.parse.urlencode(following))
            )
        return _Response(body)


def _http_error(code, retry_after=None):
    headers = {"Retry-After": retry_after} if retry_after is not None else {}
    return urllib.error.HTTPError("https://api.bitbucket.org", code, "body", headers, None)


def _spread(count, start, days):
    """`count` pull requests spread evenly over `days` days from `start`."""
    step = timedelta(days=days) / count
    return {index + 1: start + step * index for index in range(count)}


START = datetime(2026, 1, 1, tzinfo=UTC)


def _config(days=10, budget=None):
    until = START + timedelta(days=days) - timedelta(seconds=1)
    return IntegrationConfig("workspace/repo", START, until, budget=budget)


def _no_sleep(seconds):
    raise AssertionError(f"unexpected sleep of {seconds} s")


def _collect(monkeypatch, fake, config, *, sleeps=None):
    monkeypatch.setattr(bitbucket, "urlopen_verified", fake)
    adapter = BitbucketCloudAdapter(
        sleep=sleeps.append if sleeps is not None else _no_sleep, clock=lambda: 0.0
    )
    return adapter.collect("workspace", "repo", config, "token-never-output")


def _params(url):
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))


def _page_numbers(urls):
    return [(int(_params(url)["pagelen"]), int(_params(url).get("page", "1"))) for url in urls]


def test_bitbucket_sends_created_on_filter_newest_first_in_utc(monkeypatch):
    fake = FakeBitbucket({1: START + timedelta(hours=1)})
    result = _collect(monkeypatch, fake, _config(days=1))
    assert result.status == "completed"
    params = _params(fake.urls[0])
    # Unquoted ISO 8601 datetimes, read by Bitbucket as UTC; a half-open window.
    assert params["q"] == ("created_on >= 2026-01-01T00:00:00 AND created_on < 2026-01-02T00:00:00")
    assert params["sort"] == "-created_on"
    assert params["pagelen"] == "100"
    record = result.coverage[0]
    assert record["state"] == "complete"
    assert record["matched"] == 1
    assert record["read"] == 1


def test_bitbucket_window_above_the_old_cap_is_read_in_slices_without_gaps(monkeypatch):
    # 2,500 pull requests: above the old 20 pages x 100 cap and above one slice's 1,000 rows.
    created = _spread(2500, START, 10)
    fake = FakeBitbucket(created)
    result = _collect(monkeypatch, fake, _config(days=10))
    identifiers = [item.identifier for item in result.evidence]
    assert len(identifiers) == len(set(identifiers)) == 2500
    assert set(identifiers) == {str(key) for key in created}
    assert result.status == "completed"
    assert result.message is None
    record = result.coverage[0]
    assert record["state"] == "complete"
    assert record["matched"] == 2500
    assert record["read"] == 2500
    assert record["stop"] is None
    assert record["sentence"] == (
        "Read 2,500 Bitbucket pull requests in the 10-day window (2026-01-01 to 2026-01-10); "
        "the read was complete."
    )
    # The whole window was asked first, then halved: more than one distinct `q`.
    assert len({_params(url)["q"] for url in fake.urls}) > 1
    # No slice paged deeper than its 1,000-row bound.
    assert max(page for _, page in _page_numbers(fake.urls)) <= 10


def test_bitbucket_without_size_splits_on_rows_and_reports_no_total(monkeypatch):
    created = _spread(2500, START, 10)
    fake = FakeBitbucket(created, report_size=False)
    result = _collect(monkeypatch, fake, _config(days=10))
    identifiers = [item.identifier for item in result.evidence]
    assert len(identifiers) == len(set(identifiers)) == 2500
    assert result.status == "completed"
    record = result.coverage[0]
    assert record["matched"] is None
    assert record["state"] == "complete"
    assert record["read"] == 2500
    assert max(page for _, page in _page_numbers(fake.urls)) <= 10


def test_bitbucket_size_that_disagrees_with_rows_is_called_approximate(monkeypatch):
    class Overcounting(FakeBitbucket):
        def __call__(self, request, **kwargs):
            body = json.loads(super().__call__(request, **kwargs)._raw)
            body["size"] += 1
            return _Response(body)

    fake = Overcounting({1: START + timedelta(hours=1)})
    result = _collect(monkeypatch, fake, _config(days=1))
    assert result.coverage[0]["matched"] == 2
    assert result.coverage[0]["read"] == 1
    assert bitbucket.SIZE_NOTE in result.message


def test_bitbucket_429_waits_retry_after_then_continues(monkeypatch):
    created = _spread(150, START, 1)
    sleeps = []
    fake = FakeBitbucket(created, failures={1: _http_error(429, "7")})
    result = _collect(monkeypatch, fake, _config(days=1), sleeps=sleeps)
    assert sleeps == [7.0]
    assert result.status == "completed"
    assert len(result.evidence) == 150
    assert fake.urls[1] == fake.urls[2]  # the throttled page was asked again unchanged


def test_bitbucket_429_without_retry_after_backs_off_then_stops_keeping_rows(monkeypatch):
    created = _spread(150, START, 1)
    sleeps = []
    failures = {number: _http_error(429) for number in range(1, 10)}
    fake = FakeBitbucket(created, failures=failures)
    result = _collect(monkeypatch, fake, _config(days=1), sleeps=sleeps)
    assert sleeps == [1.0, 2.0, 4.0]
    assert len(fake.urls) == 5  # the first page, then the second page four times
    assert result.status == "partial"
    assert len(result.evidence) == 100  # the first page is kept
    record = result.coverage[0]
    assert record["stop"] == "rate_limited"
    assert record["matched"] == 150
    assert record["read"] == 100
    assert result.message == record["sentence"]
    assert "stopped by the API rate limit" in result.message


def test_bitbucket_429_retry_after_above_cap_or_past_time_budget_stops(monkeypatch):
    fake = FakeBitbucket({1: START}, failures={0: _http_error(429, "61")})
    result = _collect(monkeypatch, fake, _config(days=1), sleeps=[])
    assert len(fake.urls) == 1
    assert result.coverage[0]["stop"] == "rate_limited"
    assert result.coverage[0]["state"] == "not_read"

    budget = Budget(max_requests=100, max_seconds=10, clock=lambda: 0.0)
    fake = FakeBitbucket({1: START}, failures={0: _http_error(429, "30")})
    sleeps = []
    result = _collect(monkeypatch, fake, _config(days=1, budget=budget), sleeps=sleeps)
    assert sleeps == []  # a 30 s wait would pass the 10 s time budget
    assert result.coverage[0]["stop"] == "rate_limited"


def test_bitbucket_timeouts_and_5xx_shrink_pagelen_without_gaps(monkeypatch):
    created = _spread(250, START, 1)
    fake = FakeBitbucket(
        created,
        failures={1: _http_error(503), 2: TimeoutError("timed out"), 3: _http_error(504)},
    )
    result = _collect(monkeypatch, fake, _config(days=1))
    assert result.status == "completed"
    identifiers = [item.identifier for item in result.evidence]
    assert len(identifiers) == len(set(identifiers)) == 250
    pages = _page_numbers(fake.urls)
    # Page 2 of 100 failed; it was asked at 50 (page 3: row 101 on), 25 (page 5), then 12
    # (page 9 starts at row 97, re-reading four rows, which are de-duplicated).
    assert pages[:5] == [(100, 1), (100, 2), (50, 3), (25, 5), (12, 9)]
    assert all(size == 12 for size, _ in pages[4:])


def test_bitbucket_timeouts_at_the_smallest_pagelen_stop_as_timeout(monkeypatch):
    created = _spread(150, START, 1)
    failures = {number: TimeoutError("timed out") for number in range(1, 20)}
    fake = FakeBitbucket(created, failures=failures)
    result = _collect(monkeypatch, fake, _config(days=1))
    assert [size for size, _ in _page_numbers(fake.urls)] == [100, 100, 50, 25, 12, 10]
    assert result.status == "partial"
    assert len(result.evidence) == 100
    assert result.coverage[0]["stop"] == "timeout"
    assert "timeouts at the smallest page size" in result.message


def test_bitbucket_request_budget_stop_keeps_rows_and_charges_retries(monkeypatch):
    created = _spread(450, START, 1)
    budget = Budget(max_requests=3, max_seconds=900, clock=lambda: 0.0)
    sleeps = []
    fake = FakeBitbucket(created, failures={1: _http_error(429, "1")})
    result = _collect(monkeypatch, fake, _config(days=1, budget=budget), sleeps=sleeps)
    assert len(fake.urls) == 3  # page 1, page 2 throttled, page 2 again; then refused
    assert budget.used == 3
    assert sleeps == [1.0]
    assert result.status == "partial"
    assert len(result.evidence) == 200
    record = result.coverage[0]
    assert record["stop"] == "budget"
    assert record["limit"] == 3
    assert record["matched"] == 450
    assert record["read"] == 200
    assert record["covered_from"] == "2026-01-01"
    assert record["covered_to"] == "2026-01-01"
    assert result.message == (
        "Read 200 of 450 Bitbucket pull requests over 1 of 1 days (2026-01-01 to 2026-01-01); "
        "stopped by the request budget (3 requests, --hosted-max-requests)."
    )


def test_bitbucket_time_budget_refusing_the_first_request_reads_nothing(monkeypatch):
    budget = Budget(max_requests=1, max_seconds=1, clock=lambda: 5.0, started=0.0)
    fake = FakeBitbucket({1: START})
    result = _collect(monkeypatch, fake, _config(days=1, budget=budget))
    assert fake.urls == []
    assert result.status == "partial"
    assert result.evidence == []
    assert result.coverage[0]["state"] == "not_read"
    assert result.coverage[0]["stop"] == "time"


def test_bitbucket_row_safety_bound_replaces_the_page_cap(monkeypatch):
    monkeypatch.setattr(bitbucket, "MAX_RECORDS", 30)
    monkeypatch.setattr(bitbucket, "SLICE_ROWS", 20)
    fake = FakeBitbucket(_spread(100, START, 10))
    result = _collect(monkeypatch, fake, _config(days=10))
    record = result.coverage[0]
    assert result.status == "partial"
    assert record["stop"] == "row_limit"
    assert record["limit"] == 30
    assert "the result cap of 30 Bitbucket pull requests" in result.message


def test_bitbucket_non_retryable_errors_keep_their_sanitised_message(monkeypatch):
    fake = FakeBitbucket({1: START}, failures={0: _http_error(403)})
    result = _collect(monkeypatch, fake, _config(days=1))
    assert len(fake.urls) == 1  # not retried, no smaller page
    assert result.status == "partial"
    assert result.message == "Bitbucket denied access; check read pull request permission."
    assert result.coverage[0]["stop"] == "error"
    assert "token-never-output" not in json.dumps(result.to_dict())


@pytest.mark.parametrize(
    ("url", "size", "expected"),
    [
        ("https://api.bitbucket.org/x?pagelen=100&page=3", 50, {"pagelen": "50", "page": "5"}),
        ("https://api.bitbucket.org/x?pagelen=25&page=2", 12, {"pagelen": "12", "page": "3"}),
        ("https://api.bitbucket.org/x?pagelen=50&page=4", 50, {"pagelen": "50", "page": "4"}),
    ],
)
def test_bitbucket_resized_next_link_starts_at_or_before_the_same_row(url, size, expected):
    params = _params(bitbucket._resized(url, size))
    assert params == expected
    old = _params(url)
    first_row = (int(old["page"]) - 1) * int(old["pagelen"])
    assert (int(params["page"]) - 1) * size <= first_row


def test_bitbucket_opaque_next_link_is_not_rewritten():
    url = "https://api.bitbucket.org/x?pagelen=100&cursor=abc"
    assert bitbucket._resized(url, 50) == url
