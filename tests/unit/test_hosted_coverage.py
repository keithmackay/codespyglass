"""Provider-neutral window coverage (#105): the record, its sentence, its constructors, every
integrate adapter's coverage on a page-cap and a rate-limit stop, rendering and the schema."""

from __future__ import annotations

import json
import re
import urllib.error
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from codespyglass import hosted_coverage as hc
from codespyglass.hosted_budget import Budget
from codespyglass.hosted_paging import Page, PageCap, PageResult, StopReason, read_pages
from codespyglass.hosted_slicing import ROW_LIMIT, Slice, SliceRead, read_slices
from codespyglass.insights import hosted
from codespyglass.integrations.azure_boards import AzureBoardsAdapter
from codespyglass.integrations.azure_devops_git import AzureDevOpsGitAdapter
from codespyglass.integrations.azure_devops_tfvc import AzureDevOpsTfvcAdapter
from codespyglass.integrations.base import IntegrationConfig, IntegrationResult
from codespyglass.integrations.bitbucket import BitbucketCloudAdapter
from codespyglass.integrations.github import GitHubAdapter
from codespyglass.integrations.gitlab import GitLabAdapter, _ApiFailure
from codespyglass.integrations.jira import JiraCloudAdapter
from codespyglass.integrations.privacy import protect_integration_identities
from codespyglass.integrations.youtrack import YouTrackAdapter
from codespyglass.renderers.brief import brief_limitations, hosted_coverage_notes, render_brief
from codespyglass.renderers.markdown_brief import render_markdown_brief

SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "hosted-coverage-v1.schema.json"
YEAR = hc.Window(date(2025, 12, 20), date(2026, 12, 19), 365)
SPAN = {"covered_from": date(2026, 9, 21), "covered_to": date(2026, 12, 19)}


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


# --- the record and its sentence ------------------------------------------------------------


def test_the_issue_example_sentence():
    record = hc.coverage(
        1200, window=YEAR, matched=3400, stop=StopReason.BUDGET, limit=2000, **SPAN
    )
    assert record.state == hc.PARTIAL
    assert hc.describe(record, "pull requests") == (
        "Read 1,200 of 3,400 pull requests over 90 of 365 days (2026-09-21 to 2026-12-19); "
        "stopped by the request budget (2,000 requests, --hosted-max-requests)."
    )


@pytest.mark.parametrize(
    ("stop", "limit", "ending"),
    [
        (StopReason.BUDGET, None, "stopped by the request budget (--hosted-max-requests)."),
        (StopReason.TIME, 900, "stopped by the time budget (900 seconds, --hosted-max-seconds)."),
        (StopReason.TIME, None, "stopped by the time budget (--hosted-max-seconds)."),
        (StopReason.RATE_LIMITED, None, "stopped by the API rate limit."),
        (StopReason.RESERVE, None, "stopped by the rate-limit reserve."),
        (StopReason.PAGE_CAP, 20, "stopped by the configured 20-page limit."),
        (StopReason.PAGE_CAP, None, "stopped by the configured page limit."),
        (StopReason.TIMEOUT, None, "stopped by timeouts at the smallest page size."),
        (StopReason.ERROR, None, "stopped by an error."),
        (ROW_LIMIT, 5000, "stopped by the result cap of 5,000 pull requests."),
        (ROW_LIMIT, None, "stopped by a result cap."),
    ],
)
def test_partial_names_each_stop(stop, limit, ending):
    record = hc.coverage(10, window=YEAR, matched=40, stop=stop, limit=limit, **SPAN)
    sentence = hc.describe(record, "pull requests")
    assert record.state == hc.PARTIAL
    assert sentence == (
        f"Read 10 of 40 pull requests over 90 of 365 days (2026-09-21 to 2026-12-19); {ending}"
    )


def test_unknown_matched_says_the_provider_gave_no_total():
    record = hc.coverage(2000, window=YEAR, stop=StopReason.PAGE_CAP, limit=20, **SPAN)
    assert hc.describe(record, "Jira issues") == (
        "Read 2,000 Jira issues over 90 of 365 days (2026-09-21 to 2026-12-19); the provider "
        "did not report a total; stopped by the configured 20-page limit."
    )
    assert record.record("Jira issues")["matched"] is None


def test_partial_without_a_span_or_a_window():
    in_window = hc.coverage(5, window=YEAR, stop=StopReason.RATE_LIMITED)
    assert hc.describe(in_window, "issues") == (
        "Read 5 issues in the 365-day window (2025-12-20 to 2026-12-19); the provider did not "
        "report a total; stopped by the API rate limit."
    )
    bare = hc.coverage(1, stop=StopReason.RATE_LIMITED)
    assert hc.describe(bare, "issues") == (
        "Read 1 issue; the provider did not report a total; stopped by the API rate limit."
    )
    no_window_span = hc.coverage(3, stop=StopReason.PAGE_CAP, **SPAN)
    assert "over 90 days (2026-09-21 to 2026-12-19)" in hc.describe(no_window_span, "issues")
    one_day = hc.coverage(
        3, stop=StopReason.PAGE_CAP, covered_from=date(2026, 1, 1), covered_to=date(2026, 1, 1)
    )
    assert "over 1 day (2026-01-01 to 2026-01-01)" in hc.describe(one_day, "issues")


def test_fewer_than_reported_without_a_stop_is_partial():
    record = hc.coverage(990, window=YEAR, matched=1000, **SPAN)
    assert record.state == hc.PARTIAL
    assert hc.describe(record, "workflow runs").endswith(
        "; the provider returned fewer than it reported."
    )


def test_complete_reads():
    record = hc.coverage(3400, window=YEAR, matched=3400, covered_from=YEAR.start,
                         covered_to=YEAR.end)  # fmt: skip
    assert record.state == hc.COMPLETE and record.covered_days == 365
    assert hc.describe(record, "pull requests") == (
        "Read 3,400 pull requests in the 365-day window (2025-12-20 to 2026-12-19); the read "
        "was complete."
    )
    assert hc.describe(hc.coverage(1), "pull requests") == (
        "Read 1 pull request; the read was complete."
    )
    assert hc.describe(hc.coverage(0, window=YEAR, matched=0), "issues") == (
        "No issues were found in the 365-day window (2025-12-20 to 2026-12-19); the read was "
        "complete."
    )


def test_zero_read_by_a_stop_is_not_read_never_a_zero():
    record = hc.coverage(0, window=YEAR, matched=3400, stop=StopReason.TIME, limit=60)
    assert record.state == hc.NOT_READ
    assert hc.describe(record, "pull requests") == (
        "No pull requests were read for the 365-day window (2025-12-20 to 2026-12-19); the "
        "provider reported 3,400; stopped by the time budget (60 seconds, --hosted-max-seconds)."
    )
    assert hc.describe(hc.Coverage(hc.NOT_READ), "issues") == "No issues were read."


def test_unavailable_is_its_own_state():
    assert hc.describe(hc.unavailable(), "GitLab merge requests and issues") == (
        "GitLab merge requests and issues were unavailable; nothing was read."
    )
    assert hc.describe(hc.unavailable(YEAR), "issues") == (
        "Issues were unavailable for the 365-day window (2025-12-20 to 2026-12-19); nothing "
        "was read."
    )
    assert {hc.unavailable().state, hc.Coverage(hc.NOT_READ).state} == {
        hc.UNAVAILABLE,
        hc.NOT_READ,
    }


def test_singular_and_plural_and_large_numbers():
    assert hc.describe(hc.coverage(1, matched=1_234_567, stop="page_cap"), "work items") == (
        "Read 1 of 1,234,567 work items; stopped by the configured page limit."
    )
    assert hc.describe(hc.coverage(1, matched=1, stop="page_cap"), "work items").startswith(
        "Read 1 of 1 work item;"
    )
    assert hc.describe(hc.coverage(1, stop="error"), "changes", "change").startswith(
        "Read 1 change;"
    )
    assert hc.describe(hc.coverage(1, stop="error"), "class", None).startswith("Read 1 class;")


def test_sentences_are_deterministic_and_rebuildable():
    record = hc.coverage(7, window=YEAR, matched=9, stop="reserve", **SPAN)
    first = record.record("issues")
    assert record.record("issues") == first
    assert hc.sentence_of({**first, "sentence": None}) == first["sentence"]
    assert hc.describe(hc._parse(first), "issues") == first["sentence"]


def test_window_constructors():
    assert hc.Window.dates(date(2026, 1, 1), date(2026, 1, 31)).days == 31
    since = datetime(2026, 9, 21, tzinfo=UTC)
    assert hc.Window.times(since, since + timedelta(days=90)) == hc.Window(
        date(2026, 9, 21), date(2026, 12, 20), 90
    )
    assert hc.Window.times(since, None) == hc.Window(date(2026, 9, 21), None, None)
    assert hc.Window.times(None, None) is None
    part = Slice.days(date(2026, 1, 1), date(2026, 1, 10))
    assert hc.Window.of_slice(part) == hc.Window(date(2026, 1, 1), date(2026, 1, 10), 10)
    assert hc._window_phrase(hc.Window(date(2026, 1, 1))) == "the window from 2026-01-01"
    assert hc._window_phrase(hc.Window(None, date(2026, 1, 1))) == "the window up to 2026-01-01"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"state": "done"},
        {"state": "partial", "read": -1},
        {"state": "partial", "stop": "sideways"},
        {"state": "partial", "limit": 0},
        {"state": "partial", "covered_from": date(2026, 2, 1), "covered_to": date(2026, 1, 1)},
    ],
)
def test_invalid_records_are_refused(kwargs):
    with pytest.raises(ValueError):
        hc.Coverage(**kwargs)


def test_complete_stop_is_written_as_null():
    assert hc.Coverage(hc.COMPLETE, 1, stop=StopReason.COMPLETE).stop is None
    assert hc.state_for(0, None, StopReason.COMPLETE) == hc.COMPLETE


def test_span_of_follows_the_list_order():
    stamps = [datetime(2026, 3, 5, tzinfo=UTC), datetime(2026, 3, 1, 23, tzinfo=UTC), None]
    window = hc.Window(date(2026, 1, 1), date(2026, 3, 31), 90)
    assert hc.span_of(stamps, window, stopped=False) == (window.start, window.end)
    assert hc.span_of(stamps, None, stopped=False) == (date(2026, 3, 1), date(2026, 3, 5))
    assert hc.span_of(stamps, window, stopped=True) == (date(2026, 3, 1), date(2026, 3, 31))
    assert hc.span_of(stamps, window, stopped=True, newest_first=False) == (
        date(2026, 1, 1),
        date(2026, 3, 5),
    )
    assert hc.span_of(stamps, window, stopped=True, newest_first=None) == (None, None)
    assert hc.span_of([], window, stopped=True) == (None, None)


# --- constructors from the shared pieces ----------------------------------------------------


def _pages(count: int, max_pages: int) -> PageResult:
    def fetch(token, _size):
        index = token or 0
        return Page([{"n": index}], index + 1 if index + 1 < count else None)

    return read_pages(fetch, cap=PageCap(max_pages, None))


def test_from_pages_complete_capped_and_provider_stop():
    done = hc.from_pages(_pages(3, 10), window=YEAR, matched=3)
    assert (done.state, done.read, done.stop) == (hc.COMPLETE, 3, None)
    capped = hc.from_pages(_pages(30, 2), limit=2)
    assert (capped.state, capped.read, capped.stop, capped.limit) == (
        hc.PARTIAL, 2, StopReason.PAGE_CAP, 2,
    )  # fmt: skip
    own = hc.from_pages(PageResult(rows=[1], stop="workflow_run_cap"))
    assert own.stop == StopReason.ERROR  # a provider's own end value is not a shared stop
    refused = hc.from_pages(PageResult(rows=[], stop=StopReason.BUDGET, refused=True))
    assert refused.state == hc.NOT_READ


def _slices(per_day: dict[date, int], ceiling: int, stop_after: int | None = None):
    calls = []

    def read(part, split_over, remaining):
        calls.append(part)
        if stop_after is not None and len(calls) > stop_after:
            return SliceRead([], None, StopReason.BUDGET)
        days = [d for d in per_day if part.contains(datetime(d.year, d.month, d.day, tzinfo=UTC))]
        rows = [(d, n) for d in sorted(days, reverse=True) for n in range(per_day[d])]
        count = len(rows)
        return SliceRead(rows[:ceiling], count)

    return read_slices(
        read, window=Slice.days(date(2026, 1, 1), date(2026, 1, 4)), ceiling=ceiling,
        identity=lambda row: row,
        stamp=lambda row: datetime(row[0].year, row[0].month, row[0].day, tzinfo=UTC),
    )  # fmt: skip


def test_from_slices_complete_truncated_and_stopped():
    whole = hc.from_slices(_slices({date(2026, 1, 2): 3, date(2026, 1, 4): 2}, 10))
    assert whole.state == hc.COMPLETE and (whole.matched, whole.read) == (5, 5)
    assert whole.window == hc.Window(date(2026, 1, 1), date(2026, 1, 4), 4)
    assert (whole.covered_from, whole.covered_to) == (date(2026, 1, 1), date(2026, 1, 4))
    truncated = hc.from_slices(_slices({date(2026, 1, 3): 4}, 2))
    assert truncated.state == hc.PARTIAL and truncated.stop is None
    assert truncated.read < (truncated.matched or 0)
    stopped = hc.from_slices(_slices({date(2026, 1, 4): 1, date(2026, 1, 1): 1}, 1, 2))
    assert stopped.stop == StopReason.BUDGET and stopped.state == hc.PARTIAL
    assert stopped.matched is None  # part of the window is unread
    assert stopped.covered_to == date(2026, 1, 4)


def test_from_budget_takes_the_stop_and_its_number():
    clock = Clock()
    budget = Budget(2, 60, clock=clock)
    assert hc.from_budget(budget, 4).state == hc.COMPLETE
    budget.take(), budget.take()
    assert budget.take() == StopReason.BUDGET
    record = hc.from_budget(budget, 4, window=YEAR)
    assert (record.stop, record.limit, record.state) == (StopReason.BUDGET, 2, hc.PARTIAL)
    timed = Budget(100, 60, clock=clock)
    clock.now = 61
    timed.take()
    assert (hc.from_budget(timed, 0).stop, hc.from_budget(timed, 0).limit) == ("time", 60)
    assert hc.from_budget(timed, 0).state == hc.NOT_READ


# --- integrate adapters: page-cap and rate-limit stops (fake transports) -----------------------


def _rate_limited(module: str, monkeypatch) -> None:
    def fail(*_args, **_kwargs):
        raise urllib.error.HTTPError("https://provider.example/x", 429, "secret", {}, None)

    monkeypatch.setattr(f"codespyglass.integrations.{module}.urllib.request.urlopen", fail)


WINDOW = IntegrationConfig(
    "t", datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 31, 23, 59, tzinfo=UTC)
)
STAMP = "2026-01-20T10:00:00+00:00"


def NO_SLEEP(_seconds: float) -> None:
    """The Azure DevOps adapters wait out HTTP 429 before stopping; tests never sleep."""


def _check(result: IntegrationResult, *, state: str, stop: str, read: int, limit=None):
    record = result.coverage[0]
    assert (record["state"], record["stop"], record["read"]) == (state, stop, read)
    assert record["window"] == {"from": "2026-01-01", "to": "2026-01-31", "days": 31}
    assert record["limit"] == limit
    assert result.status == "partial"
    assert "secret" not in json.dumps(result.to_dict())
    _validate_schema(result.coverage)
    return record


def test_jira_page_cap_and_rate_limit(monkeypatch):
    adapter = JiraCloudAdapter("https://example.atlassian.net")
    monkeypatch.setattr("codespyglass.integrations.jira.MAX_PAGES", 2)
    pages = iter(range(1, 10))

    def page(*_a):  # a new issue and a new token on every page (repeats are de-duplicated)
        n = next(pages)
        return {"issues": [{"key": f"A-{n}", "fields": {"created": STAMP}}],
                "nextPageToken": f"n{n}"}, "completed", None  # fmt: skip

    monkeypatch.setattr(adapter, "_get_json", page)
    capped = adapter.collect("A", "me", "secret", WINDOW)
    record = _check(capped, state="partial", stop="page_cap", read=2, limit=2)
    assert (
        capped.message
        == record["sentence"]
        == (
            "Read 2 Jira issues over 12 of 31 days (2026-01-20 to 2026-01-31); the provider did "
            "not report a total; stopped by the configured 2-page limit."
        )
    )
    monkeypatch.undo()
    _rate_limited("jira", monkeypatch)
    limited = JiraCloudAdapter("https://example.atlassian.net", sleep=NO_SLEEP).collect(
        "A", "me", "x", WINDOW
    )
    _check(limited, state="not_read", stop="rate_limited", read=0)
    assert limited.message == (
        "No Jira issues were read for the 31-day window (2026-01-01 to 2026-01-31); stopped by "
        "the API rate limit."
    )


def test_youtrack_page_cap_and_rate_limit(monkeypatch):
    adapter = YouTrackAdapter("https://yt.example.com")
    monkeypatch.setattr("codespyglass.integrations.youtrack.SLICE_PAGES", 1)
    monkeypatch.setattr("codespyglass.integrations.youtrack.PAGE_SIZE", 2)
    rows = [{"idReadable": f"P-{n}", "created": 1_768_903_200_000} for n in range(2)]
    monkeypatch.setattr(adapter, "_get_issues", lambda *_a: (rows, "completed", None))
    record = _check(adapter.collect("P", "secret", WINDOW), state="partial", stop="page_cap",
                    read=2, limit=1)  # fmt: skip
    # Read newest first (`sort by: created desc`): the oldest issue read to the window's end.
    assert (record["covered_from"], record["covered_to"]) == ("2026-01-20", "2026-01-31")
    monkeypatch.undo()
    _rate_limited("youtrack", monkeypatch)
    result = YouTrackAdapter("https://yt.example.com", sleep=NO_SLEEP).collect("P", "x", WINDOW)
    assert (
        "stopped by the API rate limit"
        in _check(result, state="not_read", stop="rate_limited", read=0)["sentence"]
    )


def test_bitbucket_page_cap_and_rate_limit(monkeypatch):
    adapter = BitbucketCloudAdapter()
    monkeypatch.setattr("codespyglass.integrations.bitbucket.MAX_PAGES", 1)
    page = {"values": [{"id": 1, "created_on": STAMP}], "next": "https://api.bitbucket.org/n"}
    monkeypatch.setattr(adapter, "_get_json", lambda *_a: (page, "completed", None))
    _check(adapter.collect("w", "r", WINDOW, "secret"), state="partial", stop="page_cap",
           read=1, limit=1)  # fmt: skip
    monkeypatch.undo()
    _rate_limited("bitbucket", monkeypatch)
    _check(BitbucketCloudAdapter().collect("w", "r", WINDOW, "x"), state="not_read",
           stop="rate_limited", read=0)  # fmt: skip


def test_azure_devops_git_page_cap_and_rate_limit(monkeypatch):
    adapter = AzureDevOpsGitAdapter()
    module = "codespyglass.integrations.azure_devops_" + "git"
    monkeypatch.setattr(f"{module}.MAX_PAGES", 1)
    monkeypatch.setattr(f"{module}.PAGE_SIZE", 1)
    page = {"value": [{"pullRequestId": 1, "creationDate": STAMP}]}
    monkeypatch.setattr(adapter, "_get_json", lambda *_a: (page, "completed", None))
    record = _check(adapter.collect("o", "p", "r", WINDOW, "secret"), state="partial",
                    stop="page_cap", read=1, limit=1)  # fmt: skip
    assert (record["covered_from"], record["covered_to"]) == ("2026-01-20", "2026-01-31")
    monkeypatch.undo()
    _rate_limited("azure_devops_" + "git", monkeypatch)
    _check(AzureDevOpsGitAdapter(sleep=NO_SLEEP).collect("o", "p", "r", WINDOW, "x"), state="not_read",
           stop="rate_limited", read=0)  # fmt: skip


def test_tfvc_page_cap_and_rate_limit(monkeypatch):
    adapter = AzureDevOpsTfvcAdapter()
    monkeypatch.setattr("codespyglass.integrations.azure_devops_tfvc.MAX_PAGES", 1)
    monkeypatch.setattr("codespyglass.integrations.azure_devops_tfvc.PAGE_SIZE", 1)
    page = {"value": [{"changesetId": 4, "createdDate": STAMP}]}
    monkeypatch.setattr(adapter, "_get_json", lambda *_a: (page, "completed", None))
    _check(adapter.collect("o", "p", WINDOW, "secret"), state="partial", stop="page_cap",
           read=1, limit=1)  # fmt: skip
    monkeypatch.undo()
    _rate_limited("azure_devops_tfvc", monkeypatch)
    _check(AzureDevOpsTfvcAdapter(sleep=NO_SLEEP).collect("o", "p", WINDOW, "x"), state="not_read",
           stop="rate_limited", read=0)  # fmt: skip


def test_azure_boards_result_cap_and_rate_limit(monkeypatch):
    adapter = AzureBoardsAdapter()
    monkeypatch.setattr("codespyglass.integrations.azure_boards.MAX_WORK_ITEMS", 2)

    def request_json(url, _token, method="GET", body=None):
        if method == "POST":
            return {"workItems": [{"id": 1}, {"id": 2}]}, "completed", None
        return {"value": [{"id": n, "fields": {"System.CreatedDate": STAMP}}
                          for n in (1, 2)]}, "completed", None  # fmt: skip

    monkeypatch.setattr(adapter, "_request_json", request_json)
    result = adapter.collect("o", "p", WINDOW, "secret")
    record = _check(result, state="partial", stop="row_limit", read=2, limit=2)
    assert "stopped by the result cap of 2 Azure Boards work items." in result.message
    assert record["matched"] is None
    monkeypatch.undo()
    _rate_limited("azure_boards", monkeypatch)
    _check(AzureBoardsAdapter(sleep=NO_SLEEP).collect("o", "p", WINDOW, "x"), state="not_read",
           stop="rate_limited", read=0)  # fmt: skip


def test_gitlab_page_cap_and_rate_limit(monkeypatch):
    adapter = GitLabAdapter()
    monkeypatch.setattr("codespyglass.integrations.gitlab.MAX_PAGES", 1)
    link = '<https://gitlab.com/api/v4/next>; rel="next"'
    rows = [{"iid": 3, "created_at": STAMP}]

    def request(url, _token):
        return ({}, "") if "/approvals" in url else (rows, link)

    monkeypatch.setattr(adapter, "_request_json_with_link", request)
    result = adapter.collect(WINDOW, "secret")
    merged, issues = result.coverage
    # The page cap is now a per-list safety bound: the rows read are kept and the issue list
    # is still read (it stops at the same bound).
    assert (merged["state"], merged["stop"], merged["limit"], merged["read"]) == (
        "partial", "page_cap", 1, 1,
    )  # fmt: skip
    assert (issues["state"], issues["stop"], issues["limit"]) == ("partial", "page_cap", 1)
    assert result.message == " ".join(
        ["Some approval or issue details were unavailable.", merged["sentence"],
         issues["sentence"]]
    )  # fmt: skip
    _validate_schema(result.coverage)
    monkeypatch.undo()
    _rate_limited("gitlab", monkeypatch)
    limited = GitLabAdapter(sleep=NO_SLEEP).collect(WINDOW, "x")
    assert limited.coverage[0]["stop"] == "rate_limited"
    assert "stopped by the API rate limit" in limited.message


def test_gitlab_issue_list_stop_is_named_after_the_merge_requests(monkeypatch):
    adapter = GitLabAdapter(sleep=NO_SLEEP)

    def request(url, _token):
        if "/issues?" in url:
            raise _ApiFailure("GitLab API rate limit was reached.", throttled=True)
        return [{"iid": 3, "created_at": STAMP}], ""

    monkeypatch.setattr(adapter, "_request_json_with_link", request)
    monkeypatch.setattr(adapter, "_collect_object", lambda *_a: ({}, "completed", None))
    result = adapter.collect(WINDOW, "secret")
    merged, issues = result.coverage
    assert merged["state"] == "complete" and merged["read"] == 1
    assert (issues["state"], issues["stop"]) == ("not_read", "rate_limited")
    assert result.message == (
        "Some approval or issue details were unavailable. No GitLab issues were read for the "
        "31-day window (2026-01-01 to 2026-01-31); stopped by the API rate limit."
    )


def test_github_integrate_uses_the_shared_coverage_wording(monkeypatch):
    # Issue #176: the GitHub adapter's "20-page limit" message gave way to the shared coverage
    # sentence; a page-cap stop keeps the issues read and names the safety bound in pages.
    monkeypatch.setattr("codespyglass.integrations.github.MAX_PAGES", 1)
    issues = [{"number": n, "created_at": f"2026-01-05T10:{n % 60:02d}:00Z"} for n in range(150)]

    class Response:
        def __init__(self, body, headers):
            self.body, self.headers = json.dumps(body).encode(), headers

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _limit):
            return self.body

    def urlopen(request, timeout, context):
        if "/search/" not in request.full_url:
            return Response([], {})
        link = {"Link": '<https://api.github.com/search/issues?page=2>; rel="next"'}
        return Response({"total_count": 150, "items": issues[:100]}, link)

    monkeypatch.setattr("codespyglass.integrations.github.urllib.request.urlopen", urlopen)
    result = GitHubAdapter().collect(IntegrationConfig("o/r", WINDOW.since, WINDOW.until), "s")
    pulls, issue_record = result.coverage
    assert pulls["state"] == "complete"
    assert (issue_record["state"], issue_record["stop"], issue_record["limit"]) == (
        "partial", "page_cap", 1,
    )  # fmt: skip
    assert result.message == issue_record["sentence"]
    assert "20-page" not in result.message and "1-page limit" in result.message
    _validate_schema(result.coverage)


def test_skipped_and_failed_results_are_unavailable_not_zero():
    skipped = GitLabAdapter().collect(IntegrationConfig("group/project"), None)
    assert skipped.status == "skipped"
    assert skipped.coverage[0]["state"] == "unavailable"
    assert skipped.coverage[0]["sentence"] == (
        "GitLab merge requests and issues were unavailable; nothing was read."
    )
    failed = JiraCloudAdapter("https://example.atlassian.net").collect(
        "not a key", "me", "x", IntegrationConfig("x")
    )
    assert failed.coverage[0]["state"] == "unavailable"
    _validate_schema(skipped.coverage + failed.coverage)


def test_pseudonymised_results_keep_their_coverage(monkeypatch):
    adapter = BitbucketCloudAdapter()
    monkeypatch.setattr("codespyglass.integrations.bitbucket.MAX_PAGES", 1)
    page = {"values": [{"id": 1, "created_on": STAMP, "reviewers": [{"nickname": "ann"}]}],
            "next": "https://api.bitbucket.org/n"}  # fmt: skip
    monkeypatch.setattr(adapter, "_get_json", lambda *_a: (page, "completed", None))
    result = adapter.collect("w", "r", WINDOW, "secret")
    protected, _ = protect_integration_identities(result, "seed")
    assert protected.coverage == result.coverage


# --- results.json: the GitHub and Azure DevOps flow ------------------------------------------


def _graphql(pages: int):
    def transport(query, variables, _token):
        connection = "pullRequests" if "pullRequests(" in query else "issues"
        index = int(variables.get("cursor") or 0)
        nodes = [{"createdAt": f"2026-0{1 + index % 9}-15T00:00:00Z", "state": "OPEN"}]
        info = {"hasNextPage": True, "endCursor": str(index + 1)} if index + 1 < pages else {}
        return {"data": {"repository": {connection: {"nodes": nodes, "pageInfo": info}}}}

    return transport


def test_github_flow_adds_coverage_and_keeps_its_fields():
    now = datetime(2026, 12, 19, tzinfo=UTC)
    entry = hosted._collect_github(("o", "r"), "t", _graphql(25), now, None)
    assert entry["status"] == "partial"
    assert entry["reason"] == "Only the newest records were collected."  # GitHub's wording
    pulls, issues = entry["coverage"]
    assert (pulls["noun"], pulls["state"], pulls["read"], pulls["stop"], pulls["limit"]) == (
        "pull requests", "partial", hosted.MAX_PAGES, "page_cap", hosted.MAX_PAGES,
    )  # fmt: skip
    assert issues["noun"] == "issues"
    _validate_schema(entry["coverage"])
    whole = hosted._collect_github(("o", "r"), "t", _graphql(2), now, None)
    assert [row["state"] for row in whole["coverage"]] == ["complete", "complete"]


def test_github_flow_budget_stop_is_not_read_with_github_wording():
    def refused(*_args):
        raise hosted._GitHubBudgetStop(
            "budget", "the request budget (5 requests, --hosted-max-requests)", 5
        )

    entry = hosted._collect_github(("o", "r"), "t", refused, datetime.now(UTC), None)
    assert entry["reason"] == (
        "Not read: the request budget (5 requests, --hosted-max-requests) was used up before "
        "this repository's pull requests and issues were read."
    )
    assert [(row["state"], row["stop"], row["limit"]) for row in entry["coverage"]] == [
        ("not_read", "budget", 5), ("not_read", "budget", 5),
    ]  # fmt: skip


# --- rendering -------------------------------------------------------------------------------


def _hosted(**overrides: Any) -> dict[str, Any]:
    partial = hc.coverage(1000, stop=StopReason.PAGE_CAP, limit=20, **SPAN)
    unread = hc.coverage(0, stop=StopReason.TIME, limit=900)
    runs = hc.coverage(10, window=YEAR, matched=40, stop=StopReason.BUDGET, limit=5, **SPAN)
    return {
        "status": "partial",
        "repositories": [
            {"path": ".", "provider": "github", "status": "partial",
             "reason": "Only the newest records were collected.",
             "coverage": [partial.record("pull requests"), hc.coverage(3).record("issues")]},
            {"path": "svc", "provider": "azure-devops", "status": "unavailable",
             "reason": "x", "coverage": [unread.record("pull requests")]},
        ],
        "github": {"repositories": [{"label": "o/r", "groups": {
            "pipelines": {"status": "partial", "coverage": [runs.record("workflow runs")]}}}]},
        **overrides,
    }  # fmt: skip


def test_coverage_notes_name_the_list_place_state_and_sentence():
    notes = hosted_coverage_notes(_hosted())
    assert notes == [
        (
            "Pull requests (GitHub, .) partial: Read 1,000 pull requests over 90 days (2026-09-21 "
            "to 2026-12-19); the provider did not report a total; stopped by the configured "
            "20-page limit."
        ),
        (
            "Pull requests (Azure DevOps, svc) not read: No pull requests were read; stopped by "
            "the time budget (900 seconds, --hosted-max-seconds)."
        ),
        (
            "Workflow runs (GitHub, o/r) partial: Read 10 of 40 workflow runs over 90 of 365 days "
            "(2026-09-21 to 2026-12-19); stopped by the request budget (5 requests, "
            "--hosted-max-requests)."
        ),
    ]  # complete lists are not listed


def _brief() -> dict[str, Any]:
    return {"overall": {"grade": "C", "label": "Needs work", "areas_graded": 1,
                        "areas_total": 8}, "areas": [], "actions": [], "unmeasured": []}  # fmt: skip


def test_html_markdown_and_brief_show_the_same_coverage():
    insights = {"brief": _brief(), "hosted": _hosted()}
    notes = brief_limitations(insights)
    assert any(note.startswith("Workflow runs (GitHub, o/r) partial: ") for note in notes)
    html = render_brief(insights)
    markdown = "\n".join(render_markdown_brief(insights, {}))
    assert "Workflow runs (GitHub, o/r) partial: Read 10 of 40 workflow runs" in html
    assert "Workflow runs \\(GitHub, o/r\\) partial: Read 10 of 40 workflow runs" in markdown
    assert "Pull requests (Azure DevOps, svc) not read: No pull requests were read" in html


def test_legacy_results_without_coverage_still_render():
    hosted_legacy = _hosted()
    for row in hosted_legacy["repositories"]:
        row.pop("coverage")
    hosted_legacy["github"]["repositories"][0]["groups"]["pipelines"].pop("coverage")
    insights = {"brief": _brief(), "hosted": hosted_legacy}
    assert hosted_coverage_notes(hosted_legacy) == []
    assert "Pull requests and issues, 1 repository: x" in render_brief(insights)
    assert render_markdown_brief(insights, {})
    # Malformed coverage values are ignored rather than breaking the report.
    hosted_legacy["repositories"][0]["coverage"] = "not a list"
    hosted_legacy["repositories"][1]["coverage"] = [{"state": "partial", "read": "many"}, 3]
    assert hosted_coverage_notes(hosted_legacy) == [
        "Records (Azure DevOps, svc) partial: Read 0 records; the provider did not report a total."
    ]
    hosted_legacy["repositories"][1]["coverage"] = [{"state": "sideways"}]
    assert hosted_coverage_notes(hosted_legacy) == []


def test_hostile_strings_are_escaped():
    evil = "<script>alert(1)</script>"
    record = hc.coverage(1, stop=StopReason.ERROR).record(evil)
    record["sentence"] = f"{evil} [x](javascript:alert(1))"
    hosted_evil = {"repositories": [{"path": evil, "provider": evil, "coverage": [record]}]}
    insights = {"brief": _brief(), "hosted": hosted_evil}
    html = render_brief(insights)
    assert "<script>" not in html and "&lt;script&gt;" in html
    markdown = "\n".join(render_markdown_brief(insights, {}))
    assert "<script>" not in markdown and "\\[x\\]\\(javascript:alert\\(1\\)\\)" in markdown


# --- schema contract -------------------------------------------------------------------------


def _resolve(schema: dict[str, Any], node: dict[str, Any]) -> dict[str, Any]:
    while "$ref" in node:
        node = schema["$defs"][node["$ref"].rsplit("/", 1)[1]]
    return node


def _type_ok(value: object, expected: str) -> bool:
    return {
        "object": isinstance(value, dict),
        "array": isinstance(value, list),
        "string": isinstance(value, str),
        "null": value is None,
        "integer": isinstance(value, int) and not isinstance(value, bool),
    }[expected]


def _validate(schema: dict[str, Any], node: dict[str, Any], value: object, path: str) -> None:
    """Small 2020-12 subset validator (standard library only) for this schema's keywords."""
    node = _resolve(schema, node)
    if "enum" in node:
        assert value in node["enum"], f"{path}: {value!r}"
    if "type" in node:
        kinds = node["type"] if isinstance(node["type"], list) else [node["type"]]
        assert any(_type_ok(value, kind) for kind in kinds), f"{path}: {value!r} not {kinds}"
    if isinstance(value, str):
        assert len(value) <= node.get("maxLength", len(value)), path
        if "pattern" in node:
            assert re.search(node["pattern"], value), f"{path}: {value!r}"
    if isinstance(value, int) and not isinstance(value, bool):
        assert value >= node.get("minimum", value), path
    if isinstance(value, list) and "items" in node:
        for index, item in enumerate(value):
            _validate(schema, node["items"], item, f"{path}[{index}]")
    if isinstance(value, dict):
        for key in node.get("required", []):
            assert key in value, f"{path}: missing {key}"
        properties = node.get("properties", {})
        for key, item in value.items():
            if key in properties:
                _validate(schema, properties[key], item, f"{path}.{key}")
            elif node.get("additionalProperties", True) is False:
                raise AssertionError(f"{path}: unexpected {key}")


def _validate_schema(records: object) -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    _validate(schema, schema, records, "$")


def test_every_state_and_stop_matches_the_schema():
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert schema["$schema"].endswith("2020-12/schema")
    stops = schema["$defs"]["record"]["properties"]["stop"]["enum"]
    assert set(stops) - {None} == set(hc.STOPS)
    assert schema["$defs"]["record"]["properties"]["state"]["enum"] == list(hc.STATES)
    records = [
        hc.coverage(5, window=YEAR, matched=5, covered_from=YEAR.start, covered_to=YEAR.end),
        *(hc.coverage(1, window=YEAR, stop=stop, limit=3, **SPAN) for stop in sorted(hc.STOPS)),
        hc.Coverage(hc.NOT_READ),
        hc.unavailable(YEAR),
    ]
    _validate_schema([record.record("pull requests") for record in records])


def test_schema_rejects_unknown_fields_states_and_text_dates():
    record = hc.coverage(1, stop="error").record("issues")
    for broken in (
        {**record, "body": "raw response"},
        {**record, "state": "zero"},
        {**record, "covered_from": "yesterday"},
        {**record, "read": -1},
    ):
        with pytest.raises(AssertionError):
            _validate_schema([broken])
