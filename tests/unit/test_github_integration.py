import io
import json
import urllib.error
import urllib.parse
from datetime import UTC, date, datetime, timedelta
from typing import ClassVar

import pytest

from codespyglass.cli import main
from codespyglass.hosted_budget import Budget
from codespyglass.integrations.base import IntegrationConfig, IntegrationResult
from codespyglass.integrations.github import GitHubAdapter, collect_github

URLOPEN = "codespyglass.integrations.github.urllib.request.urlopen"
WALL = 1_800_000_000.0


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _created(row):
    return datetime.fromisoformat(row["created_at"])


def _range(text: str) -> tuple[datetime, datetime]:
    """A search `created:A..B` range as inclusive UTC bounds."""
    first, last = text.split("..")
    if "T" in first:
        return datetime.fromisoformat(first), datetime.fromisoformat(last)
    start = datetime.combine(date.fromisoformat(first), datetime.min.time(), UTC)
    end = datetime.combine(date.fromisoformat(last), datetime.min.time(), UTC)
    return start, end + timedelta(days=1) - timedelta(seconds=1)


class Response:
    def __init__(self, body, headers):
        self._raw = json.dumps(body).encode()
        self.headers = headers

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self, _limit):
        return self._raw


def http_error(status, headers=None, body=b""):
    return urllib.error.HTTPError(
        "https://api.github.com/x", status, "secret reason", headers or {}, io.BytesIO(body)
    )


class FakeGitHub:
    """GitHub's pull-request list, reviews and issue search, served from memory."""

    def __init__(self, pulls=(), issues=(), reviews=None):
        self.pulls = sorted(pulls, key=_created, reverse=True)
        self.issues = sorted(issues, key=_created, reverse=True)
        self.reviews = reviews or {}
        self.urls: list[str] = []
        self.failures: list = []  # (predicate(url), exception or (headers, body)) used once
        self.headers: dict[str, str] = {}
        self.search_headers: dict[str, str] = {}

    def fail(self, predicate, outcome, times=1):
        self.failures.extend([(predicate, outcome)] * times)

    def __call__(self, request, timeout, context):
        url = request.full_url
        self.urls.append(url)
        assert request.get_method() == "GET"
        for index, (predicate, outcome) in enumerate(self.failures):
            if predicate(url):
                del self.failures[index]
                if isinstance(outcome, Exception):
                    raise outcome
                return Response(*outcome)
        parts = urllib.parse.urlsplit(url)
        query = dict(urllib.parse.parse_qsl(parts.query))
        page, size = int(query.get("page", 1)), int(query.get("per_page", 30))
        start = (page - 1) * size
        if parts.path == "/search/issues":
            created = query["q"].split("created:")[1]
            low, high = _range(created)
            assert "is:issue" in query["q"] and "repo:o/r" in query["q"]
            found = [row for row in self.issues if low <= _created(row) <= high]
            if start + size > 1000:
                raise http_error(422)
            rows = found[start : start + size]
            more = start + size < min(len(found), 1000)
            body = {"total_count": len(found), "incomplete_results": False, "items": rows}
            return Response(body, self._link(parts, query, page, more, self.search_headers))
        if parts.path.endswith("/reviews"):
            number = int(parts.path.split("/")[-2])
            return Response(self.reviews.get(number, []), dict(self.headers))
        assert parts.path == "/repos/o/r/pulls"
        assert (query["sort"], query["direction"], query["state"]) == ("created", "desc", "all")
        rows = self.pulls[start : start + size]
        more = start + size < len(self.pulls)
        return Response(rows, self._link(parts, query, page, more, self.headers))

    @staticmethod
    def _link(parts, query, page, more, extra):
        headers = dict(extra)
        if more:
            following = urllib.parse.urlencode({**query, "page": page + 1})
            headers["Link"] = f'<https://api.github.com{parts.path}?{following}>; rel="next"'
        return headers

    def paths(self, kind: str) -> list[str]:
        return [url for url in self.urls if kind in url]


class Clock:
    def __init__(self):
        self.now = 0.0
        self.sleeps: list[float] = []

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def clock(self):
        return self.now

    def wall(self):
        return WALL + self.now


def _adapter(monkeypatch, fake, clock=None):
    clock = clock or Clock()
    monkeypatch.setattr(URLOPEN, fake)
    return GitHubAdapter(sleep=clock.sleep, clock=clock.clock, wall=clock.wall), clock


def _pull(number, moment, **extra):
    return {"number": number, "state": "open", "created_at": _stamp(moment),
            "user": {"login": "author"}, **extra}  # fmt: skip


def _issue(number, moment):
    return {"number": number, "state": "open", "created_at": _stamp(moment)}


JAN = IntegrationConfig(
    "o/r", datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 31, 23, 59, 59, tzinfo=UTC)
)


def test_github_adapter_is_opt_in_and_requires_explicit_repository():
    result = collect_github("org/repo", token=None)
    assert result.status == "skipped"
    assert result.capabilities.read_only is True
    assert "GITHUB_TOKEN" in result.message

    invalid = collect_github("org", token="secret")
    assert invalid.status == "failed"
    assert "explicit owner/repository" in invalid.message


def test_github_pagination_reviews_issues_and_window_are_normalized(monkeypatch):
    fake = FakeGitHub(
        pulls=[
            _pull(1, datetime(2025, 12, 31, 23, tzinfo=UTC), state="closed"),
            _pull(2, datetime(2026, 1, 1, 12, tzinfo=UTC)),
        ],
        issues=[
            _issue(3, datetime(2026, 1, 1, 18, tzinfo=UTC)),
            _issue(4, datetime(2025, 12, 31, 18, tzinfo=UTC)),
        ],
        reviews={
            2: [{"user": {"login": "reviewer"}, "state": "APPROVED",
                 "submitted_at": "2026-01-01T18:30:00Z", "body": "secret review body"}]
        },
    )  # fmt: skip
    adapter, _ = _adapter(monkeypatch, fake)
    result = adapter.collect(
        IntegrationConfig(
            "o/r", datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 1, 23, 59, tzinfo=UTC)
        ),
        "token-never-output",
    )

    assert result.status == "completed"
    assert result.message is None
    assert [(item.kind, item.identifier) for item in result.evidence] == [
        ("issue", "3"),
        ("pull_request", "2"),
    ]
    pull_request = next(item for item in result.evidence if item.kind == "pull_request")
    assert pull_request.reviewers == ("reviewer",)
    assert pull_request.review_states == ("reviewer:APPROVED",)
    assert pull_request.last_reviewed_at == "2026-01-01T18:30:00Z"
    assert pull_request.detail == "author=author; draft=False"
    dumped = json.dumps(result.to_dict())
    assert "token-never-output" not in dumped and "secret review body" not in dumped
    assert [urllib.parse.urlsplit(url).path for url in fake.urls] == [
        "/repos/o/r/pulls",
        "/repos/o/r/pulls/2/reviews",
        "/search/issues",
    ]
    search = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(fake.urls[-1]).query))
    assert search["q"] == "repo:o/r is:issue created:2026-01-01T00:00:00Z..2026-01-01T23:59:00Z"
    assert (search["sort"], search["order"], search["per_page"]) == ("created", "desc", "100")


def test_github_partial_review_and_issue_responses_remain_partial(monkeypatch):
    fake = FakeGitHub(pulls=[_pull(1, datetime(2026, 1, 1, tzinfo=UTC))])
    fake.fail(lambda url: "/reviews" in url, http_error(500))
    fake.fail(lambda url: "/search/" in url, http_error(500))
    adapter, _ = _adapter(monkeypatch, fake)
    result = adapter.collect(IntegrationConfig("o/r"), "secret")

    assert result.status == "partial"
    assert result.message == "Some issue or review details were unavailable."
    assert "secret" not in json.dumps(result.to_dict())
    assert [r["stop"] for r in result.coverage] == [None, "error"]


def test_github_rate_limit_permission_deleted_and_failed_requests_are_sanitized(monkeypatch):
    adapter = GitHubAdapter()
    cases = [
        (403, {"X-RateLimit-Remaining": "0"}, b"", "rate limit"),
        (403, {}, b'{"message": "You have exceeded a secondary rate limit."}', "rate limit"),
        (403, {}, b'{"message": "Resource not accessible"}', "denied access"),
        (404, {}, b"", "not found or is not accessible"),
        (500, {}, b"", "HTTP 500"),
    ]
    for status, headers, body, expected in cases:

        def urlopen(*_args, _status=status, _headers=headers, _body=body, **_kwargs):
            raise http_error(_status, _headers, _body)

        monkeypatch.setattr(URLOPEN, urlopen)
        _, result_status, message = adapter._collect_endpoint("o/r", "pulls?state=all", "secret")
        assert result_status == "partial"
        assert expected in message
        assert "secret" not in message


def test_github_reads_a_window_above_the_old_cap_in_full(monkeypatch):
    start = datetime(2026, 1, 1, tzinfo=UTC)
    pulls = [_pull(n, start + timedelta(minutes=17 * n)) for n in range(1, 2501)]
    busy = datetime(2026, 1, 10, tzinfo=UTC)
    issues = [_issue(n, busy + timedelta(seconds=34 * n)) for n in range(1, 2501)]
    fake = FakeGitHub(pulls=pulls, issues=issues)
    adapter, _ = _adapter(monkeypatch, fake)
    result = adapter.collect(JAN, "secret")

    assert result.status == "completed", result.message
    kinds = [item.kind for item in result.evidence]
    assert kinds.count("pull_request") == 2500 and kinds.count("issue") == 2500
    assert len({(item.kind, item.identifier) for item in result.evidence}) == 5000
    assert len(fake.paths("/pulls?")) == 25  # 2,500 newest-first rows, no 20-page stop
    pulls_record, issues_record = result.coverage
    assert (pulls_record["state"], pulls_record["read"], pulls_record["stop"]) == (
        "complete", 2500, None,
    )  # fmt: skip
    assert (issues_record["state"], issues_record["matched"], issues_record["read"]) == (
        "complete", 2500, 2500,
    )  # fmt: skip
    # The search window was halved below GitHub's 1,000-result ceiling; no query went past it.
    queries = [dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(u).query)) for u in fake.urls]
    assert all(int(q["page"]) * int(q["per_page"]) <= 1000 for q in queries if "q" in q)
    assert len({q["q"] for q in queries if "q" in q}) > 3


def test_github_newest_first_list_ends_at_the_window_and_drops_duplicates(monkeypatch):
    start = datetime(2026, 1, 1, tzinfo=UTC)
    older = [_pull(n, start - timedelta(days=n)) for n in range(1, 400)]
    inside = [_pull(1000 + n, start + timedelta(hours=n)) for n in range(150)]
    fake = FakeGitHub(pulls=older + inside)
    # A pull request opened while the list is read pushes every row one place down.
    newest = _pull(5000, datetime(2026, 1, 31, 12, tzinfo=UTC))
    original = fake.__call__

    def shifting(request, timeout, context):
        if "page=2" in request.full_url and newest not in fake.pulls:
            fake.pulls.insert(0, newest)
        return original(request, timeout, context)

    monkeypatch.setattr(URLOPEN, shifting)
    clock = Clock()
    adapter = GitHubAdapter(sleep=clock.sleep, clock=clock.clock, wall=clock.wall)
    result = adapter.collect(JAN, "secret")
    numbers = [int(item.identifier) for item in result.evidence if item.kind == "pull_request"]
    # Row 1100 is met on both pages (once pushed down); it is kept once. The new pull request
    # was opened after the first page was read, so this read does not hold it.
    assert len(numbers) == len(set(numbers)) == 150
    assert len(fake.paths("/pulls?")) == 2  # ends at the first page reaching before the window


def test_github_minute_above_the_search_ceiling_is_kept_and_reported(monkeypatch):
    moment = datetime(2026, 1, 5, 10, 30, tzinfo=UTC)
    fake = FakeGitHub(issues=[_issue(n, moment) for n in range(1, 1201)])
    adapter, _ = _adapter(monkeypatch, fake)
    result = adapter.collect(JAN, "secret")
    issues = result.coverage[1]
    assert result.status == "partial"
    assert (issues["read"], issues["stop"], issues["limit"]) == (1000, "row_limit", 1000)
    assert "the result cap of 1,000 GitHub issues" in result.message


def test_github_429_with_retry_after_is_waited_out(monkeypatch):
    fake = FakeGitHub(pulls=[_pull(1, datetime(2026, 1, 2, tzinfo=UTC))])
    fake.fail(lambda url: "/pulls?" in url, http_error(429, {"Retry-After": "7"}))
    adapter, clock = _adapter(monkeypatch, fake)
    result = adapter.collect(JAN, "secret")
    assert result.status == "completed"
    assert clock.sleeps == [7.0]
    assert len(fake.paths("/pulls?")) == 2


def test_github_429_without_retry_after_waits_for_the_reset_or_a_minute(monkeypatch):
    fake = FakeGitHub(pulls=[_pull(1, datetime(2026, 1, 2, tzinfo=UTC))])
    fake.fail(lambda url: "/pulls?" in url, http_error(429))
    fake.fail(
        lambda url: "/search/" in url,
        http_error(429, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(int(WALL) + 90)}),
    )
    adapter, clock = _adapter(monkeypatch, fake)
    result = adapter.collect(JAN, "secret")
    assert result.status == "completed"
    # GitHub: wait at least a minute with neither header; until X-RateLimit-Reset otherwise.
    assert clock.sleeps == [60.0, 30.0]


def test_github_secondary_rate_limit_is_waited_out(monkeypatch):
    fake = FakeGitHub(issues=[_issue(1, datetime(2026, 1, 2, tzinfo=UTC))])
    body = b'{"message": "You have exceeded a secondary rate limit. Please wait."}'
    fake.fail(lambda url: "/search/" in url, http_error(403, {"Retry-After": "12"}, body))
    fake.fail(lambda url: "/search/" in url, http_error(403, {}, body))
    adapter, clock = _adapter(monkeypatch, fake)
    result = adapter.collect(JAN, "secret")
    assert result.status == "completed"
    assert clock.sleeps == [12.0, 60.0]
    assert [item.identifier for item in result.evidence] == ["1"]


def test_github_persistent_rate_limit_stops_and_keeps_what_was_read(monkeypatch):
    start = datetime(2026, 1, 1, tzinfo=UTC)
    fake = FakeGitHub(pulls=[_pull(n, start + timedelta(hours=n)) for n in range(1, 251)])
    fake.fail(lambda url: "page=3" in url, http_error(429, {"Retry-After": "5"}), times=4)
    adapter, clock = _adapter(monkeypatch, fake)
    result = adapter.collect(JAN, "secret")
    assert clock.sleeps == [5.0, 5.0, 5.0]  # three retries, then the stop
    pulls, issues = result.coverage
    assert result.status == "partial"
    assert (pulls["stop"], pulls["state"]) == ("rate_limited", "partial")
    assert 0 < pulls["read"] <= 200
    assert (issues["state"], issues["stop"]) == ("not_read", "rate_limited")
    assert not fake.paths("/reviews") and not fake.paths("/search/")
    assert "stopped by the API rate limit" in result.message


def test_github_rate_limit_reset_beyond_a_minute_is_not_waited(monkeypatch):
    fake = FakeGitHub(pulls=[_pull(1, datetime(2026, 1, 2, tzinfo=UTC))])
    reset = {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(int(WALL) + 3000)}
    fake.fail(lambda url: "/pulls?" in url, http_error(403, reset))
    adapter, clock = _adapter(monkeypatch, fake)
    result = adapter.collect(JAN, "secret")
    assert clock.sleeps == []
    assert result.coverage[0]["stop"] == "rate_limited"


def test_github_timeouts_shrink_per_page_from_the_same_row(monkeypatch):
    start = datetime(2026, 1, 1, tzinfo=UTC)
    fake = FakeGitHub(pulls=[_pull(n, start + timedelta(hours=n)) for n in range(1, 251)])
    fake.fail(lambda url: "page=2" in url and "per_page=100" in url, http_error(502))
    fake.fail(lambda url: "page=3" in url and "per_page=50" in url, TimeoutError("secret"))
    adapter, clock = _adapter(monkeypatch, fake)
    result = adapter.collect(JAN, "secret")
    sizes = [dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(u).query)) for u in fake.urls]
    pages = [(int(q["per_page"]), int(q["page"])) for q in sizes if "direction" in q]
    assert pages[:4] == [(100, 1), (100, 2), (50, 3), (25, 5)]
    numbers = [item.identifier for item in result.evidence]
    assert len(numbers) == len(set(numbers)) == 250
    assert result.status == "completed" and clock.sleeps == []


def test_github_timeouts_at_the_smallest_page_stop_as_timeout(monkeypatch):
    fake = FakeGitHub(pulls=[_pull(1, datetime(2026, 1, 2, tzinfo=UTC))])
    fake.fail(lambda url: "/pulls?" in url, http_error(504), times=10)
    adapter, _ = _adapter(monkeypatch, fake)
    result = adapter.collect(JAN, "secret")
    sizes = [int(dict(urllib.parse.parse_qsl(u.split("?")[1]))["per_page"]) for u in fake.urls]
    assert sizes[:6] == [100, 50, 25, 12, 6, 5]
    assert result.coverage[0]["stop"] == "timeout"
    assert result.status == "partial"


def test_github_budget_stop_keeps_rows_and_charges_retries(monkeypatch):
    start = datetime(2026, 1, 1, tzinfo=UTC)
    fake = FakeGitHub(pulls=[_pull(n, start + timedelta(minutes=10 * n)) for n in range(1, 351)])
    fake.fail(lambda url: "page=1" in url, http_error(429, {"Retry-After": "1"}))
    clock = Clock()
    budget = Budget(3, 3600, clock=clock.clock)
    adapter, _ = _adapter(monkeypatch, fake, clock)
    result = adapter.collect(
        IntegrationConfig(JAN.target, JAN.since, JAN.until, budget=budget), "secret"
    )
    assert budget.used == 3 and len(fake.urls) == 3  # the retried request was charged
    pulls, issues = result.coverage
    assert result.status == "partial"
    assert (pulls["stop"], pulls["limit"]) == ("budget", 3)
    assert 100 < pulls["read"] <= 200  # rows of the two pages read, on whole minutes
    assert len(result.evidence) == pulls["read"]
    assert (issues["state"], issues["stop"]) == ("not_read", "budget")
    assert result.message.startswith("Some issue or review details were unavailable. Read ")
    assert "stopped by the request budget (3 requests, --hosted-max-requests)" in result.message


def test_github_time_budget_bounds_the_waits(monkeypatch):
    fake = FakeGitHub(pulls=[_pull(1, datetime(2026, 1, 2, tzinfo=UTC))])
    fake.fail(lambda url: "/pulls?" in url, http_error(429, {"Retry-After": "50"}))
    clock = Clock()
    budget = Budget(100, 30, clock=clock.clock)
    adapter, _ = _adapter(monkeypatch, fake, clock)
    result = adapter.collect(IntegrationConfig("o/r", budget=budget), "secret")
    assert clock.sleeps == []  # a wait past the time budget is not made
    assert result.coverage[0]["stop"] == "rate_limited"


def test_github_rate_limit_reserve_stops_before_the_hourly_allowance(monkeypatch):
    start = datetime(2026, 1, 1, tzinfo=UTC)
    fake = FakeGitHub(pulls=[_pull(n, start + timedelta(hours=n)) for n in range(1, 251)])
    fake.headers = {"X-RateLimit-Limit": "5000", "X-RateLimit-Remaining": "499",
                    "X-RateLimit-Reset": str(int(WALL) + 1800), "X-RateLimit-Resource": "core"}  # fmt: skip
    adapter, clock = _adapter(monkeypatch, fake)
    result = adapter.collect(JAN, "secret")
    pulls, issues = result.coverage
    assert len(fake.urls) == 1 and clock.sleeps == []  # 499 < 10% of 5,000: stop
    assert (pulls["stop"], issues["stop"]) == ("reserve", "reserve")
    assert pulls["read"] > 0 and len(result.evidence) == pulls["read"]
    assert "stopped by the rate-limit reserve" in result.message


def test_github_reserve_and_search_allowance_wait_for_a_near_reset(monkeypatch):
    pull = _pull(1, datetime(2026, 1, 2, tzinfo=UTC))
    start = datetime(2026, 1, 2, tzinfo=UTC)
    fake = FakeGitHub(
        pulls=[pull], issues=[_issue(n, start + timedelta(hours=n)) for n in range(150)]
    )
    low = {"X-RateLimit-Limit": "5000", "X-RateLimit-Remaining": "100",
           "X-RateLimit-Reset": str(int(WALL) + 20)}  # fmt: skip
    fake.fail(lambda url: "/pulls?" in url, ([pull], low))
    fake.search_headers = {"X-RateLimit-Limit": "30", "X-RateLimit-Remaining": "0",
                           "X-RateLimit-Reset": str(int(WALL) + 45),
                           "X-RateLimit-Resource": "search"}  # fmt: skip
    adapter, clock = _adapter(monkeypatch, fake)
    result = adapter.collect(JAN, "secret")
    assert result.status == "completed"
    assert len(fake.paths("/search/")) == 2
    assert clock.sleeps == [20.0, 25.0]  # core below the reserve, then search at zero


def test_github_coverage_records_window_matched_and_read(monkeypatch):
    fake = FakeGitHub(
        pulls=[_pull(n, datetime(2026, 1, 1 + n, tzinfo=UTC)) for n in range(3)],
        issues=[_issue(n, datetime(2026, 1, 2 + n, tzinfo=UTC)) for n in range(4)],
    )
    adapter, _ = _adapter(monkeypatch, fake)
    pulls, issues = adapter.collect(JAN, "secret").coverage
    assert pulls["window"] == {"from": "2026-01-01", "to": "2026-01-31", "days": 31}
    assert (pulls["matched"], pulls["read"], pulls["state"]) == (None, 3, "complete")
    assert (issues["matched"], issues["read"], issues["state"]) == (4, 4, "complete")
    assert pulls["sentence"].startswith("Read 3 GitHub pull requests")


def test_github_request_does_not_log_token_and_output_errors_are_sanitized(monkeypatch):
    captured = {}

    class Empty:
        headers: ClassVar[dict[str, str]] = {}

        def __init__(self, body):
            self.body = body

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _limit):
            return self.body

    def urlopen(request, timeout, context):
        captured["authorization"] = request.get_header("Authorization")
        captured["timeout"] = timeout
        search = "/search/" in request.full_url
        return Empty(b'{"total_count": 0, "items": []}' if search else b"[]")

    monkeypatch.setenv("GITHUB_TOKEN", "private-token-value")
    monkeypatch.setattr(URLOPEN, urlopen)
    result = collect_github("org/repo")
    assert result.status == "completed"
    assert captured == {"authorization": "Bearer private-token-value", "timeout": 15}
    assert "private-token-value" not in json.dumps(result.to_dict())


@pytest.mark.parametrize(
    ("flags", "expected"),
    [([], None), (["--hosted-max-requests", "40"], (40, 86400)),
     (["--hosted-max-seconds", "90"], (50_000, 90))],
)  # fmt: skip
def test_integrate_github_takes_the_budget_flags(monkeypatch, tmp_path, flags, expected):
    seen = {}

    def collect(repository, since=None, until=None, budget=None):
        seen["budget"] = budget
        from codespyglass.integrations.github import GitHubAdapter as Adapter

        return IntegrationResult(repository, repository, "completed", Adapter.capabilities)

    monkeypatch.setattr("codespyglass.cli.collect_github", collect)
    output = tmp_path / "github.json"
    assert main(["integrate", "github", "o/r", "--output", str(output), *flags]) == 0
    budget = seen["budget"]
    if expected is None:
        assert budget is None
    else:
        assert (budget.max_requests, budget.max_seconds) == expected
