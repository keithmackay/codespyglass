import email.message
import json
import urllib.error
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import ClassVar

import pytest

from codespyglass.hosted_budget import Budget
from codespyglass.integrations.base import IntegrationConfig
from codespyglass.integrations.gitlab import GitLabAdapter, _ApiFailure, collect_gitlab


def test_gitlab_adapter_is_opt_in_and_validates_target_and_host():
    result = collect_gitlab("group/project", token=None)
    assert result.status == "skipped"
    assert "GITLAB_TOKEN" in result.message
    assert "read_api" in result.message

    invalid = collect_gitlab("https://gitlab.com/group/project", token="secret")
    assert invalid.status == "failed"
    assert "explicit GitLab project path" in invalid.message

    for host in (
        "http://gitlab.example.com",
        "https://user:secret@gitlab.example.com",
        "https://gitlab.example.com/api",
    ):
        with pytest.raises(ValueError, match="HTTPS origin"):
            GitLabAdapter(host)


def test_gitlab_normalizes_merge_requests_approvals_and_issues(monkeypatch):
    adapter = GitLabAdapter()
    calls = []

    def request_json(url, token):
        calls.append(url)
        if "/approvals" in url:
            assert url.endswith("/merge_requests/2/approvals")
            return (
                {
                    "approved_by": [
                        {"user": {"username": "reviewer"}, "approved_at": "2026-01-01T18:30:00Z"}
                    ]
                },
                "",
            )
        if "/merge_requests?" in url:
            return (
                [
                    {"iid": 1, "state": "merged", "created_at": "2025-12-31T23:00:00Z"},
                    {
                        "iid": 2,
                        "state": "opened",
                        "created_at": "2026-01-01T12:00:00Z",
                        "updated_at": "2026-01-02T00:00:00Z",
                    },
                ],
                "",
            )
        if "/issues?" in url:
            return [{"iid": 7, "state": "opened", "created_at": "2026-01-01T16:00:00Z"}], ""
        raise AssertionError(url)

    monkeypatch.setattr(adapter, "_request_json_with_link", request_json)
    result = adapter.collect(
        IntegrationConfig(
            "group/subgroup/project",
            datetime(2026, 1, 1, tzinfo=UTC),
            datetime(2026, 1, 1, 23, 59, tzinfo=UTC),
        ),
        "token-never-output",
    )

    assert result.status == "completed"
    assert [(record.kind, record.identifier) for record in result.evidence] == [
        ("issue", "7"),
        ("merge_request", "2"),
    ]
    merge_request = next(record for record in result.evidence if record.kind == "merge_request")
    assert merge_request.reviewers == ("reviewer",)
    assert merge_request.review_states == ("approved",)
    assert merge_request.last_reviewed_at == "2026-01-01T18:30:00Z"
    assert all("group%2Fsubgroup%2Fproject" in path for path in calls)
    assert "token-never-output" not in json.dumps(result.to_dict())


def test_gitlab_partial_approvals_or_issue_failures_are_visible(monkeypatch):
    adapter = GitLabAdapter()

    def request_json(url, _token):
        if "/approvals" in url:
            raise _ApiFailure("approval secret")
        if "/merge_requests?" in url:
            return [{"iid": 2, "state": "opened", "created_at": "2026-01-01T12:00:00Z"}], ""
        raise _ApiFailure("issue failure with secret")

    monkeypatch.setattr(adapter, "_request_json_with_link", request_json)
    result = adapter.collect(IntegrationConfig("group/project"), "secret")
    assert result.status == "partial"
    assert result.message == "Some approval or issue details were unavailable."
    assert "secret" not in json.dumps(result.to_dict())


def test_gitlab_link_pagination_is_bounded_and_rejects_other_origins(monkeypatch):
    adapter = GitLabAdapter("https://gitlab.example.com")
    seen = []

    def request_json(url, token):
        if "/approvals" in url:
            return {}, ""
        if "/merge_requests?" not in url:
            return [], ""
        seen.append(url)
        if len(seen) == 1:
            row = {"iid": 1, "created_at": "2026-01-02T00:00:00Z"}
            return [row], '<https://gitlab.example.com/api/v4/next?page=2>; rel="next"'
        return [{"iid": 2, "created_at": "2026-01-01T00:00:00Z"}], ""

    monkeypatch.setattr(adapter, "_request_json_with_link", request_json)
    result = adapter.collect(IntegrationConfig("group/project"), "secret")
    assert result.status == "completed"
    assert [r.identifier for r in result.evidence if r.kind == "merge_request"] == ["1", "2"]
    assert len(seen) == 2
    assert all(url.startswith("https://gitlab.example.com/") for url in seen)

    # The bound: a list that never ends stops at the page cap.
    monkeypatch.setattr("codespyglass.integrations.gitlab.MAX_PAGES", 3)
    endless = '<https://gitlab.example.com/api/v4/next>; rel="next"'
    monkeypatch.setattr(
        adapter, "_request_json_with_link",
        lambda url, _t: ([{"iid": len(url), "created_at": "2026-01-01T00:00:00Z"}], endless),
    )  # fmt: skip
    capped = adapter.collect(IntegrationConfig("group/project"), "secret")
    assert (capped.coverage[0]["stop"], capped.coverage[0]["limit"]) == ("page_cap", 3)

    monkeypatch.setattr(
        adapter,
        "_request_json_with_link",
        lambda *_args: ([{"page": 1}], '<https://attacker.example/steal>; rel="next"'),
    )
    result = adapter.collect(IntegrationConfig("group/project"), "secret")
    assert result.status == "partial"
    assert "unexpected host" in result.message


def test_gitlab_http_errors_are_sanitized(monkeypatch):
    adapter = GitLabAdapter()
    for status_code, message_part in (
        (429, "rate limit"),
        (401, "denied access"),
        (404, "not found"),
        (503, "HTTP 503"),
    ):

        def urlopen(*_args, _status=status_code, **_kwargs):
            raise urllib.error.HTTPError(
                "https://gitlab.com", _status, "secret response body", {}, None
            )

        monkeypatch.setattr("codespyglass.integrations.gitlab.urllib.request.urlopen", urlopen)
        _, status, message = adapter._get_json(
            "https://gitlab.com/api/v4/projects/1/issues", "super-secret"
        )
        assert status == "partial"
        assert message_part in message
        assert "secret" not in message


def test_gitlab_token_is_sent_only_in_private_token_header(monkeypatch):
    captured = {}

    class Response:
        headers: ClassVar[dict[str, str]] = {}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _limit):
            return b"[]"

    def success(request, timeout, context):
        captured["token_header"] = request.get_header("Private-token")
        captured["url"] = request.full_url
        captured["timeout"] = timeout
        return Response()

    monkeypatch.setattr("codespyglass.integrations.gitlab.urllib.request.urlopen", success)
    payload, _ = GitLabAdapter()._request_json_with_link(
        "https://gitlab.com/api/v4/projects/1/issues", "private-token"
    )
    assert payload == []
    assert captured["token_header"] == "private-token"
    assert "private-token" not in captured["url"]
    assert captured["timeout"] == 15


# --- the shared pager, budgets, date slices and coverage (issue #108) ----------------------
# A fake GitLab transport (urlopen), a fake clock and a fake sleeper: nothing touches the
# network and nothing sleeps.

WALL = 1_800_000_000.0
JANUARY = IntegrationConfig(
    "group/project",
    datetime(2026, 1, 1, tzinfo=UTC),
    datetime(2026, 1, 31, 23, 59, 59, tzinfo=UTC),
)


def _stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _spread(count, first=datetime(2026, 1, 1, tzinfo=UTC), span=timedelta(days=31)):
    """`count` rows evenly over `span` from `first`, iid 1 the oldest."""
    step = span / count
    return [{"iid": n + 1, "state": "opened", "created_at": _stamp(first + n * step)}
            for n in range(count)]  # fmt: skip


def _headers(values):
    message = email.message.Message()
    for key, value in values.items():
        message[key] = str(value)
    return message


class _Response:
    def __init__(self, body, headers):
        self.body, self.headers = json.dumps(body).encode(), _headers(headers)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self, _limit):
        return self.body


class FakeGitLab:
    """Serves /merge_requests (offset pages) and /issues (offset and keyset pages) filtered by
    the inclusive created_after / created_before, newest first, leaving out X-Total above
    `ceiling` as GitLab does above 10,000. `failures` are (url fragment, exception) pairs
    raised once each, in order, before serving a matching request."""

    def __init__(self, merge_requests=(), issues=(), ceiling=10_000, quota=None):
        self.lists = {"merge_requests": list(merge_requests), "issues": list(issues)}
        self.ceiling = ceiling
        self.quota = quota or {}
        self.failures = []
        self.urls = []

    def __call__(self, request, timeout, context):
        url = request.full_url
        self.urls.append(url)
        for index, (fragment, error) in enumerate(self.failures):
            if fragment in url:
                del self.failures[index]
                raise error
        parts = urllib.parse.urlsplit(url)
        if parts.path.endswith("/approvals"):
            return _Response({"approved_by": []}, self.quota)
        params = dict(urllib.parse.parse_qsl(parts.query))
        kind = parts.path.rsplit("/", 1)[-1]
        after = datetime.fromisoformat(params["created_after"])
        before = datetime.fromisoformat(params["created_before"])
        assert (params["order_by"], params["sort"]) == ("created_at", "desc")
        rows = sorted(
            (r for r in self.lists[kind]
             if after <= datetime.fromisoformat(r["created_at"]) <= before),
            key=lambda r: r["created_at"], reverse=True,
        )  # fmt: skip
        size = int(params["per_page"])
        headers = {"X-Per-Page": size, **self.quota}
        if params.get("pagination") == "keyset":
            start = int(params.get("cursor", 0))
            following = {**params, "cursor": start + size}
        else:
            page = int(params.get("page", 1))
            start = (page - 1) * size
            following = {**params, "page": page + 1}
            headers["X-Page"] = page
            if len(rows) <= self.ceiling:
                headers["X-Total"] = len(rows)
                headers["X-Total-Pages"] = -(-len(rows) // size)
        if start + size < len(rows):
            target = parts._replace(query=urllib.parse.urlencode(following)).geturl()
            headers["Link"] = f'<{target}>; rel="next"'
        return _Response(rows[start : start + size], headers)

    def lists_asked(self, kind):
        return [u for u in self.urls if f"/{kind}?" in u]


def _http_error(code, headers=None):
    return urllib.error.HTTPError(
        "https://gitlab.com/x", code, "secret", _headers(headers or {}), None
    )


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def _adapter(server, monkeypatch, *, sleeps=None, clock=None):
    monkeypatch.setattr("codespyglass.integrations.gitlab.urllib.request.urlopen", server)
    sleeps = [] if sleeps is None else sleeps
    clock = clock or _Clock()

    def sleep(seconds):
        sleeps.append(seconds)
        clock.now += seconds

    return GitLabAdapter(sleep=sleep, clock=clock, wall=lambda: WALL + clock.now)


def _ids(result, kind):
    return sorted(int(r.identifier) for r in result.evidence if r.kind == kind)


def _with_budget(budget):
    return IntegrationConfig(JANUARY.target, JANUARY.since, JANUARY.until, budget=budget)


def test_a_429_waits_for_retry_after_then_reads(monkeypatch):
    server = FakeGitLab(_spread(3), _spread(2))
    server.failures = [("/merge_requests?", _http_error(429, {"Retry-After": "7"}))]
    sleeps = []
    result = _adapter(server, monkeypatch, sleeps=sleeps).collect(JANUARY, "secret")
    assert sleeps == [7.0]
    assert result.status == "completed" and result.message is None
    assert _ids(result, "merge_request") == [1, 2, 3] and _ids(result, "issue") == [1, 2]


def test_a_429_without_retry_after_waits_for_ratelimit_reset(monkeypatch):
    server = FakeGitLab(_spread(1))
    reset = {"RateLimit-Reset": str(int(WALL) + 30)}
    server.failures = [("/issues?", _http_error(429, reset))]
    sleeps = []
    result = _adapter(server, monkeypatch, sleeps=sleeps).collect(JANUARY, "secret")
    assert sleeps == [30.0]
    assert result.status == "completed"


def test_a_429_with_no_wait_given_backs_off_then_stops_as_rate_limited(monkeypatch):
    server = FakeGitLab(_spread(3), _spread(2))
    server.failures = [("/merge_requests?", _http_error(429)) for _ in range(4)]
    sleeps = []
    result = _adapter(server, monkeypatch, sleeps=sleeps).collect(JANUARY, "secret")
    assert sleeps == [1.0, 2.0, 4.0]
    merged, issues = result.coverage
    assert (merged["state"], merged["stop"], merged["read"]) == ("not_read", "rate_limited", 0)
    assert (issues["state"], issues["stop"]) == ("not_read", "rate_limited")
    assert server.lists_asked("issues") == []  # nothing more is asked once rate-limited
    assert result.status == "partial" and "stopped by the API rate limit" in result.message
    assert "secret" not in json.dumps(result.to_dict())


def test_a_429_asking_past_60_seconds_or_the_time_budget_is_not_waited(monkeypatch):
    clock = _Clock()
    for headers, budget in (
        ({"Retry-After": "120"}, None),
        ({"Retry-After": "30"}, Budget(100, 20, clock=clock)),
    ):
        server = FakeGitLab(_spread(3))
        server.failures = [("/merge_requests?", _http_error(429, headers))]
        sleeps = []
        adapter = _adapter(server, monkeypatch, sleeps=sleeps, clock=clock)
        result = adapter.collect(_with_budget(budget), "secret")
        assert sleeps == []
        assert result.coverage[0]["stop"] == "rate_limited"


def test_timeouts_and_5xx_shrink_the_page_without_duplicates_or_gaps(monkeypatch):
    server = FakeGitLab(_spread(250))
    # Page 2 at 100 rows: HTTP 503; no response at 50; a gateway timeout at 25.
    server.failures = [
        ("per_page=100&page=2", _http_error(503)),
        ("per_page=50&page=3", TimeoutError("secret")),
        ("per_page=25&page=5", _http_error(504)),
    ]
    result = _adapter(server, monkeypatch).collect(JANUARY, "secret")
    assert _ids(result, "merge_request") == list(range(1, 251))
    asked = [dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(u).query))
             for u in server.lists_asked("merge_requests")]  # fmt: skip
    sizes = [(int(q["per_page"]), int(q["page"])) for q in asked]
    # 12-row pages from row 100 on: page 9 starts at row 96 and its first 4 rows are skipped.
    assert sizes[:5] == [(100, 1), (100, 2), (50, 3), (25, 5), (12, 9)]
    assert {size for size, _ in sizes[4:]} == {12}
    assert result.status == "completed"


def test_issue_keyset_pages_shrink_and_keep_their_cursor(monkeypatch):
    server = FakeGitLab((), _spread(130))
    server.failures = [("cursor=", _http_error(502))]
    result = _adapter(server, monkeypatch).collect(JANUARY, "secret")
    assert _ids(result, "issue") == list(range(1, 131))
    asked = server.lists_asked("issues")
    probe, keyset = asked[0], asked[1:]
    assert probe.endswith("&per_page=1") and "pagination" not in probe
    # The inclusive bounds of the half-open slice [since, until + 1 s).
    assert "created_after=2026-01-01T00%3A00%3A00.000000Z" in probe
    assert "created_before=2026-01-31T23%3A59%3A59.999999Z" in probe
    assert all("pagination=keyset" in url for url in keyset)
    assert "cursor=100" in keyset[-1] and "per_page=50" in keyset[-1]


def test_a_window_above_the_old_cap_is_read_in_slices_without_duplicates_or_gaps(monkeypatch):
    # 2,500 merge requests and 2,200 issues: more than the old 20 pages of 100. The fake
    # leaves out X-Total above 1,000 (as GitLab does above 10,000) and the ceiling follows.
    monkeypatch.setattr("codespyglass.integrations.gitlab.TOTAL_CEILING", 1000)
    server = FakeGitLab(_spread(2500), _spread(2200), ceiling=1000)
    result = _adapter(server, monkeypatch).collect(JANUARY, "secret")
    assert _ids(result, "merge_request") == list(range(1, 2501))
    assert _ids(result, "issue") == list(range(1, 2201))
    merged, issues = result.coverage
    assert (merged["state"], merged["matched"], merged["read"]) == ("complete", 2500, 2500)
    assert (issues["state"], issues["matched"], issues["read"]) == ("complete", 2200, 2200)
    assert merged["sentence"] == (
        "Read 2,500 GitLab merge requests in the 31-day window (2026-01-01 to 2026-01-31); "
        "the read was complete."
    )
    assert result.status == "completed" and result.message is None


def test_an_unknown_total_is_reported_as_unknown(monkeypatch):
    # 120 merge requests within one minute, above a ceiling of 50: the minute cannot be split
    # further, so it is read to its end and its total stays unknown.
    monkeypatch.setattr("codespyglass.integrations.gitlab.TOTAL_CEILING", 50)
    minute = datetime(2026, 1, 10, 12, 0, tzinfo=UTC)
    rows = _spread(120, minute, timedelta(seconds=59))
    server = FakeGitLab(rows, ceiling=50)
    result = _adapter(server, monkeypatch).collect(JANUARY, "secret")
    merged = result.coverage[0]
    assert _ids(result, "merge_request") == list(range(1, 121))
    assert (merged["matched"], merged["read"], merged["stop"]) == (None, 120, None)
    second = [n for n, url in enumerate(server.urls) if url.endswith("&page=2")]
    assert len(second) == 1  # the busy minute's second page; every other slice had one page

    # Stopped before the minute's second page, the sentence says no total was reported.
    server = FakeGitLab(rows, ceiling=50)
    clock = _Clock()
    budget = Budget(second[0], 900, clock=clock)
    stopped = _adapter(server, monkeypatch, clock=clock).collect(_with_budget(budget), "secret")
    record = stopped.coverage[0]
    assert (record["state"], record["matched"], record["stop"]) == ("partial", None, "budget")
    assert "the provider did not report a total" in record["sentence"]


def test_a_budget_stop_keeps_the_rows_read(monkeypatch):
    server = FakeGitLab(_spread(500), _spread(10))
    clock = _Clock()
    budget = Budget(3, 900, clock=clock)
    result = _adapter(server, monkeypatch, clock=clock).collect(_with_budget(budget), "secret")
    merged, issues = result.coverage
    assert _ids(result, "merge_request") == list(range(201, 501))  # the newest 300
    assert (merged["state"], merged["matched"], merged["read"]) == ("partial", 500, 300)
    assert (merged["stop"], merged["limit"]) == ("budget", 3)
    assert (issues["state"], issues["stop"], issues["limit"]) == ("not_read", "budget", 3)
    assert len(server.urls) == 3 and server.lists_asked("issues") == []
    assert result.status == "partial"
    assert result.message == " ".join(
        ["Some approval or issue details were unavailable.", merged["sentence"],
         issues["sentence"]]
    )  # fmt: skip
    assert merged["sentence"].startswith("Read 300 of 500 GitLab merge requests over ")
    assert merged["sentence"].endswith(
        "stopped by the request budget (3 requests, --hosted-max-requests)."
    )


def test_the_rate_limit_reserve_waits_for_the_reset_or_stops(monkeypatch):
    low = {"RateLimit-Limit": 100, "RateLimit-Remaining": 4,
           "RateLimit-Reset": int(WALL) + 20}  # fmt: skip
    server = FakeGitLab(_spread(2), quota=low)
    sleeps = []
    result = _adapter(server, monkeypatch, sleeps=sleeps).collect(JANUARY, "secret")
    assert sleeps[0] == 20.0  # the first wait reaches the reset; later ones are shorter
    assert result.status == "completed"

    no_reset = {"RateLimit-Limit": 2000, "RateLimit-Remaining": 150}
    server = FakeGitLab(_spread(2), _spread(2), quota=no_reset)
    stopped = _adapter(server, monkeypatch).collect(JANUARY, "secret")
    merged, issues = stopped.coverage
    assert merged["state"] == "complete"  # the response at the reserve is still used
    assert (issues["state"], issues["stop"]) == ("not_read", "reserve")
    assert "stopped by the rate-limit reserve" in stopped.message
    assert len(server.urls) == 1
