"""Azure DevOps on the shared high-volume helpers (#106): backoff, smaller pages, date slices,
budgets and coverage for the scan flow, the pipeline groups and the integrate adapters.

Every transport is a fake that honours the query parameters the readers send
(`searchCriteria.minTime`/`maxTime`, `$top`/`$skip`, WIQL `[System.CreatedDate]` bounds), with
a fake clock and a recording sleeper: no network and no real waiting.
"""

from __future__ import annotations

import re
import subprocess
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import ClassVar

import pytest

from codespyglass.hosted_budget import Budget
from codespyglass.insights import hosted
from codespyglass.insights.hosted import (
    HostedHttpError,
    HostedRateLimited,
    collect_hosted_activity,
)
from codespyglass.integrations.azure_boards import AzureBoardsAdapter
from codespyglass.integrations.azure_devops_git import AzureDevOpsGitAdapter
from codespyglass.integrations.azure_devops_tfvc import AzureDevOpsTfvcAdapter
from codespyglass.integrations.base import IntegrationConfig

NOW = datetime(2026, 6, 1, tzinfo=UTC)
TOKEN = "pat-secret-123"
REMOTE = "https://dev.azure.com/fabrikam/Fiber%20Project/_git/web-app"


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(text: str) -> datetime:
    return datetime.fromisoformat(text)


def _query(url: str) -> dict[str, str]:
    return {
        key: values[0]
        for key, values in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()
    }


class Clock:
    def __init__(self, now: float = 0.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


class FakeProject:
    """Pull requests and work items created every `step` before NOW, newest first.

    Pull requests honour minTime/maxTime (inclusive), $top and $skip; WIQL honours the created
    bounds and $top; batches return the ids asked. `fail` maps a URL marker to a list of
    errors raised by successive matching requests before they succeed.
    """

    def __init__(self, pulls=0, items=0, step=timedelta(hours=3), fail=None, clock=None, tick=0.0):
        self.pulls = [(n + 1, NOW - (n + 1) * step) for n in range(pulls)]
        self.items = [(n + 1, NOW - (n + 1) * step) for n in range(items)]
        self.fail = {marker: list(errors) for marker, errors in (fail or {}).items()}
        self.calls: list[str] = []
        self.clock, self.tick = clock, tick

    def __call__(self, method, url, body, authorization):
        self.calls.append(url)
        if self.clock is not None:
            self.clock.now += self.tick
        for marker, errors in self.fail.items():
            if marker in url and errors:
                raise errors.pop(0)
        if "/pullrequests?" in url:
            query = _query(url)
            low, high = (
                _parse(query["searchCriteria.minTime"]),
                _parse(query["searchCriteria.maxTime"]),
            )
            assert query["searchCriteria.queryTimeRangeType"] == "created"
            rows = [(n, t) for n, t in self.pulls if low <= t <= high]
            skip, top = int(query["$skip"]), int(query["$top"])
            return {"value": [{"pullRequestId": n, "status": "active", "creationDate": _stamp(t),
                               "createdBy": {"id": "a"}, "reviewers": []}
                              for n, t in rows[skip : skip + top]]}  # fmt: skip
        if "/threads?" in url:
            return {"value": []}
        if "/wit/wiql?" in url:
            text = body["query"]
            low = _parse(re.search(r"\[System.CreatedDate\] >= '([^']+)'", text).group(1))
            high = _parse(re.search(r"\[System.CreatedDate\] < '([^']+)'", text).group(1))
            top = int(_query(url)["$top"])
            ids = [n for n, t in self.items if low <= t < high][:top]
            return {"workItems": [{"id": n} for n in ids]}
        if "/wit/workitemsbatch?" in url:
            created = dict(self.items)
            return {"value": [{"id": n, "fields": {"System.CreatedDate": _stamp(created[n]),
                                                    "System.WorkItemType": "Bug"}}
                              for n in body["ids"]]}  # fmt: skip
        raise AssertionError(url)

    def hits(self, marker: str) -> list[str]:
        return [url for url in self.calls if marker in url]


def _flow(tmp_path, fake, **kwargs):
    path = tmp_path / "web-app"
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "remote", "add", "origin", REMOTE], check=True)
    kwargs.setdefault("review_thread_limit", 0)
    kwargs.setdefault("sleep", lambda _seconds: pytest.fail("no wait expected"))
    report = collect_hosted_activity(
        tmp_path, ["web-app"], providers=["azure-devops"], azure_token=TOKEN,
        azure_transport=fake, now=NOW, **kwargs,
    )  # fmt: skip
    return report, report["repositories"][0]


# --- the scan flow: date slices --------------------------------------------------------------


def test_more_than_1000_pull_requests_are_read_in_full_through_date_slices(tmp_path):
    fake = FakeProject(pulls=2500)
    report, entry = _flow(tmp_path, fake)
    pulls, _ = entry["coverage"]
    assert entry["status"] == "completed" and entry["reason"] is None
    assert entry["pull_requests"]["total"] == 2500  # no duplicates, no gaps
    assert (pulls["state"], pulls["read"], pulls["stop"]) == ("complete", 2500, None)
    assert pulls["covered_from"] == _stamp(NOW - 2500 * timedelta(hours=3))[:10]
    # The whole window's first 1,000 showed it was above the slice bound; later slices were
    # probed with one row at $skip=1000 before being read.
    probes = [url for url in fake.hits("/pullrequests?") if "%24top=1&" in url]
    assert probes and all("%24skip=1000" in url for url in probes)
    assert report["azure_devops"]["request_budget"]["stopped_by"] is None


def test_a_small_project_needs_no_slices_and_no_probe(tmp_path):
    fake = FakeProject(pulls=250, items=30)
    _, entry = _flow(tmp_path, fake)
    assert len(fake.hits("/pullrequests?")) == 3  # three pages of the whole window
    assert len(fake.hits("/wit/wiql?")) == 1
    pulls, items = entry["coverage"]
    assert (pulls["read"], items["read"], items["matched"]) == (250, 30, 30)


def test_more_than_1000_work_items_are_read_in_full_through_wiql_slices(tmp_path, monkeypatch):
    # The real ceiling is 20,000 ids a query; 1,000 keeps the fake small.
    monkeypatch.setattr(hosted, "AZURE_WIQL_CEILING", 1000)
    fake = FakeProject(pulls=5, items=2500, step=timedelta(hours=2))
    _, entry = _flow(tmp_path, fake)
    _, items = entry["coverage"]
    assert entry["issues"]["total"] == 2500
    assert (items["state"], items["read"], items["matched"]) == ("complete", 2500, 2500)
    assert len(fake.hits("/wit/wiql?")) > 1
    # Every WIQL slice is a half-open created-date range with time precision.
    assert all("timePrecision=true" in url for url in fake.hits("/wit/wiql?"))


def test_a_window_with_more_than_1000_work_items_fits_one_wiql_query(tmp_path):
    fake = FakeProject(items=2500, step=timedelta(hours=2))
    _, entry = _flow(tmp_path, fake)
    assert len(fake.hits("/wit/wiql?")) == 1
    assert len(fake.hits("/wit/workitemsbatch?")) == 13  # batches of 200
    assert entry["coverage"][1]["matched"] == 2500 and entry["issues"]["total"] == 2500


def test_an_hour_above_the_slice_bound_is_truncated_and_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(hosted, "AZURE_PULL_SLICE", 10)
    monkeypatch.setattr(hosted, "AZURE_PAGE_SIZE", 5)
    fake = FakeProject(pulls=25, step=timedelta(seconds=10))  # all in one hour
    _, entry = _flow(tmp_path, fake)
    pulls, _ = entry["coverage"]
    assert (pulls["state"], pulls["stop"], pulls["limit"]) == ("partial", "row_limit", 10)
    assert pulls["read"] == 10 and entry["status"] == "partial"
    assert "stopped by the result cap of 10 pull requests" in entry["reason"]


# --- the scan flow: budgets keep the rows read ---------------------------------------------


def test_request_budget_stop_in_the_slices_keeps_the_newest_rows_without_a_gap(tmp_path):
    fake = FakeProject(pulls=2500)
    report, entry = _flow(tmp_path, fake, max_requests=15)
    pulls, items = entry["coverage"]
    assert (pulls["state"], pulls["stop"], pulls["limit"]) == ("partial", "budget", 15)
    read = pulls["read"]
    assert 0 < read < 2500 and entry["pull_requests"]["total"] == read
    # The rows read are the newest ones, from the oldest read to the scan, with no gap.
    assert pulls["covered_from"] == _stamp(NOW - read * timedelta(hours=3))[:10]
    assert items["state"] == "not_read"
    assert report["azure_devops"]["request_budget"]["used"] == 15


def test_time_budget_stop_keeps_rows_and_names_the_time_budget(tmp_path):
    clock = Clock()
    fake = FakeProject(pulls=2500, clock=clock, tick=10.0)  # each request takes 10 s
    _, entry = _flow(tmp_path, fake, max_seconds=100, clock=clock)
    pulls, _ = entry["coverage"]
    assert (pulls["stop"], pulls["limit"]) == ("time", 100)
    assert 0 < pulls["read"] < 2500
    assert "stopped by the time budget (100 seconds, --hosted-max-seconds)" in entry["reason"]


# --- the scan flow: throttling and smaller pages -------------------------------------------


def test_429_with_retry_after_waits_that_long_then_reads_on(tmp_path):
    limited = HostedRateLimited("Azure DevOps rate limit was reached.", 7.0)
    fake = FakeProject(pulls=150, fail={"/pullrequests?": [limited, limited]})
    waits = []
    _, entry = _flow(tmp_path, fake, sleep=waits.append)
    assert waits == [7.0, 7.0]
    assert entry["status"] == "completed" and entry["pull_requests"]["total"] == 150


def test_429_never_waits_past_the_time_budget(tmp_path):
    clock = Clock()
    limited = HostedRateLimited("Azure DevOps rate limit was reached.", 30.0)
    fake = FakeProject(pulls=150, fail={"/pullrequests?": [limited] * 9}, clock=clock, tick=1.0)
    waits = []
    _, entry = _flow(tmp_path, fake, sleep=waits.append, max_seconds=20, clock=clock)
    # 1 s spent + 30 s asked would pass the 20-second budget: no wait, the read stops.
    assert waits == [] and len(fake.hits("/pullrequests?")) == 1
    assert entry["status"] == "unavailable"
    assert entry["coverage"][0]["stop"] == "rate_limited"


def test_a_timeout_halves_top_and_the_list_is_still_read(tmp_path):
    busy = HostedHttpError("Azure DevOps API request failed with HTTP 503.", 503)
    fake = FakeProject(pulls=120, fail={"/pullrequests?": [busy]})
    _, entry = _flow(tmp_path, fake)
    tops = [_query(url)["$top"] for url in fake.hits("/pullrequests?")]
    assert tops[:2] == ["100", "50"]  # the failed page was asked again at half the size
    assert entry["status"] == "completed" and entry["pull_requests"]["total"] == 120


def test_no_response_within_the_timeout_shrinks_and_gives_up_at_the_floor(tmp_path):
    slow = HostedHttpError("Azure DevOps API request failed or timed out.", network="timeout")
    fake = FakeProject(pulls=120, fail={"/pullrequests?": [slow] * 20})
    _, entry = _flow(tmp_path, fake)
    tops = [_query(url)["$top"] for url in fake.hits("/pullrequests?")]
    assert tops == ["100", "50", "25", "12", "6", "5"]
    assert entry["status"] == "unavailable"


def test_the_transport_reads_retry_after_on_429_and_on_success(monkeypatch):
    import io
    import urllib.error

    def throttled(*_args, **_kwargs):
        headers = {"Retry-After": "12"}
        raise urllib.error.HTTPError(
            "https://dev.azure.com/x", 429, "secret", headers, io.BytesIO(b"secret")
        )

    monkeypatch.setattr("codespyglass.insights.hosted.urllib.request.urlopen", throttled)
    with pytest.raises(HostedRateLimited) as raised:
        hosted._azure_request("GET", "https://dev.azure.com/o/p/_apis/x", None, "Basic x")
    assert raised.value.retry_after == 12.0 and "secret" not in str(raised.value)

    class Response(io.BytesIO):
        headers: ClassVar[dict[str, str]] = {"Retry-After": "3"}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(
        "codespyglass.insights.hosted.urllib.request.urlopen", lambda *_a, **_k: Response(b"{}")
    )
    payload = hosted._azure_request("GET", "https://dev.azure.com/o/p/_apis/x", None, "Basic x")
    assert payload["_codespyglass_retry_after"] is True
    assert payload[hosted.AZURE_RETRY_AFTER] == 3.0


# --- pipelines -------------------------------------------------------------------------------


ORG = "fabrikam"
PROJECT_URL = "https://dev.azure.com/fabrikam/Fiber%20Project/_apis"


class FakePipelines:
    """A project with `repos` repositories and `pages` pages of policy configurations."""

    def __init__(self, repos=60, pages=12, fail=None):
        self.repos, self.pages = repos, pages
        self.fail = {marker: list(errors) for marker, errors in (fail or {}).items()}
        self.calls: list[str] = []

    def __call__(self, method, url, body, authorization):
        self.calls.append(url)
        for marker, errors in self.fail.items():
            if marker in url and errors:
                raise errors.pop(0)
        if "/pullrequests?" in url:
            return {"value": []}
        if "/wit/wiql?" in url:
            return {"workItems": []}
        if "/git/repositories?" in url:
            return {"value": [{"id": f"r{n}", "name": "web-app" if n == 0 else f"repo-{n}",
                               "defaultBranch": "refs/heads/main", "size": 500_000}
                              for n in range(self.repos)]}  # fmt: skip
        if "/policy/configurations?" in url:
            token = _query(url).get("continuationToken")
            page = int(token) if token else 0
            payload = {"value": [{"isEnabled": True, "id": page}]}
            if page + 1 < self.pages:
                payload["_codespyglass_continuation"] = str(page + 1)
            return payload
        if "/build/definitions?" in url:
            if "repositoryId=" in url:
                repo = _query(url)["repositoryId"]
                return {"value": [{"id": int(repo[1:]) + 1}]}
            return {"value": [{"id": n + 1} for n in range(self.repos)]}
        if "analytics.dev.azure.com" in url:  # Analytics is not set up: the Build API is used
            raise HostedHttpError("Azure DevOps API request failed with HTTP 404.", 404)
        if "/build/builds?" in url:
            return {"value": []}
        raise AssertionError(url)

    def hits(self, marker):
        return [url for url in self.calls if marker in url]


def _pipelines(tmp_path, fake, groups=("branch-policies", "pipelines"), **kwargs):
    report, _ = _flow(tmp_path, fake, azure_signals=list(groups), **kwargs)
    return report["azure_devops"]["projects"][0]["groups"]


def test_lists_beyond_the_old_five_page_cap_are_read_in_full(tmp_path):
    fake = FakePipelines(pages=12)
    gates = _pipelines(tmp_path, fake, groups=("branch-policies",))["branch-policies"]
    assert gates["status"] == "completed" and gates["configurations"] == 12
    assert len(fake.hits("/policy/configurations?")) == 12


def test_more_than_fifty_repositories_are_mapped_to_pipelines(tmp_path):
    fake = FakePipelines(repos=60)
    pipes = _pipelines(tmp_path, fake, groups=("pipelines",))["pipelines"]
    assert len(fake.hits("repositoryId=")) == 60
    assert pipes["repositories_with_pipelines"] == 60
    assert "first" not in (pipes["reason"] or "")


def test_a_budget_stop_in_the_repository_lookups_keeps_the_repositories_mapped(tmp_path):
    fake = FakePipelines(repos=60)
    pipes = _pipelines(tmp_path, fake, groups=("pipelines",), max_requests=30)["pipelines"]
    mapped = len(fake.hits("repositoryId="))
    assert 0 < mapped < 60 and pipes["status"] == "partial"
    assert f"Pipelines were mapped for {mapped} of 60 repositories." in pipes["reason"]
    assert "Stopped by the request budget (30 requests, --hosted-max-requests)." in pipes["reason"]


def test_a_5xx_on_a_pipeline_list_asks_a_smaller_page(tmp_path):
    busy = HostedHttpError("Azure DevOps API request failed with HTTP 504.", 504)
    fake = FakePipelines(pages=2, fail={"/policy/configurations?": [busy]})
    gates = _pipelines(tmp_path, fake, groups=("branch-policies",))["branch-policies"]
    tops = [_query(url)["$top"] for url in fake.hits("/policy/configurations?")]
    assert tops == ["100", "50", "50"]
    assert gates["status"] == "completed" and gates["configurations"] == 2


def test_a_pipeline_429_with_retry_after_waits_then_reads_on(tmp_path):
    limited = HostedRateLimited("Azure DevOps rate limit was reached.", 2.0)
    fake = FakePipelines(pages=3, fail={"/policy/configurations?": [limited]})
    waits = []
    gates = _pipelines(tmp_path, fake, groups=("branch-policies",), sleep=waits.append)
    assert waits == [2.0] and gates["branch-policies"]["status"] == "completed"
    assert gates["branch-policies"]["configurations"] == 3


# --- integrate adapters ----------------------------------------------------------------------


WINDOW = IntegrationConfig(
    "t", datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 31, 23, 59, tzinfo=UTC)
)
STAMP = "2026-01-20T10:00:00Z"
LIMITED = "Azure DevOps API rate limit was reached."


def _scripted(adapter, outcomes, retry_after=None):
    """Replace `_get_json` with scripted outcomes: a list of rows, or "429", or a message."""
    asked = []

    def get_json(url, _token):
        asked.append(url)
        outcome = outcomes.pop(0) if outcomes else []
        adapter._retry_after = adapter._cause = None
        if outcome == "429":
            adapter._retry_after = retry_after
            return {}, "partial", LIMITED
        if isinstance(outcome, str):
            return {}, "partial", outcome
        return {"value": outcome}, "completed", None

    adapter._get_json = get_json
    return asked


def _pulls(first, count):
    return [{"pullRequestId": n, "creationDate": STAMP} for n in range(first, first + count)]


def test_git_adapter_429_backs_off_with_retry_after_then_reads_on():
    waits = []
    adapter = AzureDevOpsGitAdapter(sleep=waits.append)
    asked = _scripted(adapter, ["429", _pulls(1, 100), _pulls(101, 3)], retry_after=5.0)
    result = adapter.collect("o", "p", "r", WINDOW, "secret")
    assert waits == [5.0] and len(asked) == 3
    assert result.status == "completed" and len(result.evidence) == 103
    record = result.coverage[0]
    assert (record["state"], record["read"], record["stop"]) == ("complete", 103, None)
    # Created-date bounds go to the service (one second wider), and the window again locally.
    query = _query(asked[0])
    assert query["searchCriteria.queryTimeRangeType"] == "created"
    assert query["searchCriteria.minTime"] == "2025-12-31T23:59:59Z"
    assert query["searchCriteria.maxTime"] == "2026-01-31T23:59:01Z"


def test_git_adapter_429_without_retry_after_gives_up_after_three_waits():
    waits = []
    adapter = AzureDevOpsGitAdapter(sleep=waits.append)
    asked = _scripted(adapter, ["429"] * 4)
    result = adapter.collect("o", "p", "r", WINDOW, "secret")
    assert waits == [1.0, 2.0, 4.0] and len(asked) == 4
    record = result.coverage[0]
    assert (result.status, record["state"], record["stop"]) == (
        "partial",
        "not_read",
        "rate_limited",
    )


def test_adapter_backoff_never_waits_past_the_time_budget():
    clock = Clock(5.0)
    budget = Budget(100, 20, clock=clock, started=0.0)
    waits = []
    adapter = AzureDevOpsTfvcAdapter(sleep=waits.append)
    _scripted(adapter, ["429"], retry_after=30.0)  # 5 s + 30 s would pass 20 s
    config = IntegrationConfig("o/p", WINDOW.since, WINDOW.until, budget=budget)
    result = adapter.collect("o", "p", config, "secret")
    assert waits == [] and result.coverage[0]["stop"] == "rate_limited"
    assert budget.used == 1


def test_adapter_retries_are_charged_to_the_request_budget():
    budget = Budget(2, 900, clock=Clock())
    adapter = AzureDevOpsGitAdapter(sleep=lambda _s: None)
    asked = _scripted(adapter, ["429", "429", "429"])
    config = IntegrationConfig("r", WINDOW.since, WINDOW.until, budget=budget)
    result = adapter.collect("o", "p", "r", config, "secret")
    assert len(asked) == 2 and budget.used == 2
    assert result.coverage[0]["stop"] == "budget"


def test_tfvc_timeout_halves_top_then_reads_on():
    adapter = AzureDevOpsTfvcAdapter(sleep=lambda _s: None)
    rows = [{"changesetId": n, "createdDate": STAMP} for n in range(1, 31)]
    asked = _scripted(adapter, ["Azure DevOps API request failed with HTTP 503.", rows])
    result = adapter.collect("o", "p", WINDOW, "secret")
    assert [_query(url)["$top"] for url in asked] == ["100", "50"]
    assert result.status == "completed" and len(result.evidence) == 30


def test_adapters_without_a_budget_keep_reading_past_the_old_twenty_page_cap():
    adapter = AzureDevOpsGitAdapter(sleep=lambda _s: None)
    pages = [_pulls(100 * n + 1, 100) for n in range(25)] + [_pulls(9001, 7)]
    asked = _scripted(adapter, pages)
    result = adapter.collect("o", "p", "r", WINDOW, "secret")
    assert len(asked) == 26 and len(result.evidence) == 2507
    assert result.status == "completed" and result.coverage[0]["stop"] is None


class FakeBoards:
    """Work items every `step` before `end`; WIQL honours the created bounds and $top."""

    def __init__(self, count, end, step, fail=None):
        self.items = [(n + 1, end - (n + 1) * step) for n in range(count)]
        self.fail = list(fail or [])
        self.posts: list[str] = []
        self.gets = 0

    def __call__(self, url, _token, method="GET", body=None):
        if self.fail:
            return self.fail.pop(0)
        if method == "POST":
            self.posts.append(body["query"])
            low = _parse(re.search(r">= '([^']+)'", body["query"]).group(1))
            high = _parse(re.search(r"< '([^']+)'", body["query"]).group(1))
            top = int(_query(url)["$top"])
            ids = [n for n, t in self.items if low <= t < high][:top]
            return {"workItems": [{"id": n} for n in ids]}, "completed", None
        self.gets += 1
        created = dict(self.items)
        ids = [int(n) for n in _query(url)["ids"].split(",")]
        return {"value": [{"id": n, "fields": {"System.CreatedDate": _stamp(created[n])}}
                          for n in ids]}, "completed", None  # fmt: skip


def test_boards_reads_a_window_above_the_wiql_ceiling_in_full(monkeypatch):
    monkeypatch.setattr("codespyglass.integrations.azure_boards.MAX_WORK_ITEMS", 100)
    end = datetime(2026, 2, 1, tzinfo=UTC)
    fake = FakeBoards(250, end, timedelta(hours=2))
    adapter = AzureBoardsAdapter(sleep=lambda _s: None)
    monkeypatch.setattr(adapter, "_request_json", fake)
    result = adapter.collect("o", "p", WINDOW, "secret")
    ids = [int(record.identifier) for record in result.evidence]
    assert sorted(ids) == list(range(1, 251)) and len(ids) == len(set(ids))
    record = result.coverage[0]
    assert (record["state"], record["read"], record["matched"]) == ("complete", 250, 250)
    assert len(fake.posts) > 1 and result.status == "completed"


def test_boards_wiql_429_waits_then_reads():
    end = datetime(2026, 2, 1, tzinfo=UTC)
    waits = []
    adapter = AzureBoardsAdapter(sleep=waits.append)
    fake = FakeBoards(
        5,
        end,
        timedelta(days=1),
        fail=[({}, "partial", "Azure Boards API rate limit was reached.")],
    )
    adapter._request_json = fake
    result = adapter.collect("o", "p", WINDOW, "secret")
    assert waits == [1.0] and result.status == "completed" and len(result.evidence) == 5
