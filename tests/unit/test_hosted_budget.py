"""Provider-neutral request and time budgets (issue #103).

Fake clocks and fake transports only: nothing sleeps and nothing touches the network.
"""

import subprocess
from datetime import UTC, datetime

import pytest

from codespyglass.cli import build_parser, main
from codespyglass.hosted_budget import (
    DEFAULT_MAX_REQUESTS,
    DEFAULT_MAX_SECONDS,
    MAX_REQUESTS_CEILING,
    MAX_SECONDS_CEILING,
    Budget,
    budget_note,
    take_or_note,
)
from codespyglass.hosted_paging import StopReason
from codespyglass.insights.ado_pipelines import ProjectTarget, collect_azure_pipelines
from codespyglass.insights.hosted import AZURE_CONTINUATION, collect_hosted_activity
from codespyglass.integrations.azure_boards import AzureBoardsAdapter
from codespyglass.integrations.azure_devops_git import AzureDevOpsGitAdapter
from codespyglass.integrations.azure_devops_tfvc import AzureDevOpsTfvcAdapter
from codespyglass.integrations.base import IntegrationConfig, IntegrationResult
from codespyglass.integrations.bitbucket import BitbucketCloudAdapter
from codespyglass.integrations.gitlab import GitLabAdapter
from codespyglass.integrations.jira import JIRA_CAPABILITIES, JiraCloudAdapter
from codespyglass.integrations.youtrack import YouTrackAdapter

NOW = datetime(2026, 12, 17, 12, tzinfo=UTC)
TOKEN = "pat-secret-123"
BUDGET_KEYS = {"max_requests", "used", "stopped_by", "max_seconds", "max_runs",
               "rate_limit_reserve", "lowest_rate_limit_remaining"}  # fmt: skip


class Clock:
    """A settable clock: tests move `now` forward instead of sleeping."""

    def __init__(self, now=0.0):
        self.now = now

    def __call__(self):
        return self.now


# --- Budget --------------------------------------------------------------------------------


def test_take_spends_one_request_each_and_refuses_once_used_up():
    budget = Budget(3, 60, clock=Clock())
    assert [budget.take() for _ in range(3)] == [None, None, None]
    assert budget.used == 3 and budget.remaining_requests == 0
    assert budget.take() == StopReason.BUDGET  # refused: nothing spent
    assert budget.used == 3 and budget.stop == "budget"


def test_the_response_that_uses_up_the_budget_is_still_used_then_the_next_is_refused():
    budget = Budget(2, 60, clock=Clock())
    assert budget.take() is None and not budget.crossed()
    assert budget.take() is None
    assert budget.crossed() and budget.stop == "budget"  # this response is kept
    assert budget.take() == "budget" and budget.used == 2


def test_time_runs_out_on_the_clock_since_the_stage_began():
    clock = Clock(100.0)
    budget = Budget(10, 30, clock=clock, started=90.0)
    assert budget.elapsed() == 10.0 and budget.remaining_seconds() == 20.0
    assert budget.take() is None
    clock.now = 120.0
    assert budget.exhausted() == StopReason.TIME and budget.stop is None  # only reads
    assert budget.take() == StopReason.TIME and budget.stop == "time"
    assert budget.used == 1 and budget.remaining_seconds() == 0.0


def test_time_is_checked_before_requests_and_the_first_stop_wins():
    clock = Clock()
    budget = Budget(1, 5, clock=clock)
    budget.take()
    clock.now = 10.0
    assert budget.exhausted() == "time"
    budget.halt(StopReason.RATE_LIMITED)
    assert budget.take() == "time" and budget.stop == "rate_limited"  # first recorded stays
    assert budget.budget_stop is None


def test_progress_lines_are_throttled_to_every_30_seconds():
    clock, lines = Clock(), []
    budget = Budget(5, 900, clock=clock, progress=lines.append, label="Azure DevOps")
    for moment in (0.0, 10.0, 31.0, 40.0, 61.0):
        clock.now = moment
        budget.take("project 1, pipelines")
    assert lines == [
        "Azure DevOps: project 1, pipelines; 2 of 5 requests used, 31 of 900 seconds.",
        "Azure DevOps: project 1, pipelines; 4 of 5 requests used, 61 of 900 seconds.",
    ]


@pytest.mark.parametrize(
    ("requests", "seconds", "message"),
    [
        (0, 10, "request budget must be between 1 and 50,000; got 0"),
        (MAX_REQUESTS_CEILING + 1, 10, "request budget must be between 1 and 50,000"),
        (10, 0, "time budget (seconds) must be between 1 and 86,400; got 0"),
        (10, MAX_SECONDS_CEILING + 1, "time budget (seconds) must be between 1 and 86,400"),
    ],
)
def test_bounds_are_validated(requests, seconds, message):
    with pytest.raises(ValueError, match=message.replace("(", r"\(").replace(")", r"\)")):
        Budget(requests, seconds, clock=Clock())


def test_defaults_phrases_and_record_shape():
    budget = Budget(clock=Clock())
    assert (budget.max_requests, budget.max_seconds) == (DEFAULT_MAX_REQUESTS, DEFAULT_MAX_SECONDS)
    assert budget.phrase("budget") == "the request budget (2,000 requests, --hosted-max-requests)"
    assert budget.phrase("time") == "the time budget (900 seconds, --hosted-max-seconds)"
    assert set(budget.record()) == BUDGET_KEYS
    assert budget.record()["stopped_by"] is None and budget.record()["max_runs"] is None
    budget.halt(StopReason.TIME)
    assert budget.not_read("the project's work items") == (
        "Not read: the time budget (900 seconds, --hosted-max-seconds) ran out before the "
        "project's work items were read."
    )


def test_adapter_helpers_do_nothing_without_a_budget():
    assert take_or_note(None) is None and budget_note(None) is None
    budget = Budget(1, 60, clock=Clock())
    assert take_or_note(budget) is None and budget_note(budget) is None
    assert take_or_note(budget) == (
        "Stopped by the request budget (1 requests, --hosted-max-requests); later requests "
        "were not made."
    )
    assert budget_note(budget) == take_or_note(budget)


# --- Azure DevOps pull-request and work-item flow -----------------------------------------


def _git(path, remote):
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "remote", "add", "origin", remote], check=True)


def _pull(number, status="active"):
    row = {"pullRequestId": number, "status": status, "creationDate": "2026-05-01T00:00:00Z",
           "createdBy": {"id": "author"}, "reviewers": []}  # fmt: skip
    if status == "completed":
        row["closedDate"] = "2026-05-02T00:00:00Z"
    return row


class FakeFlow:
    """Pull requests in pages of 100, review threads, a WIQL id list and work-item batches."""

    def __init__(self, pulls=250, items=300, status="active", clock=None, advance=None):
        self.pulls, self.items, self.status = pulls, items, status
        self.clock, self.advance = clock, advance or {}
        self.calls = []

    def __call__(self, method, url, body, authorization):
        self.calls.append(url)
        for marker, moment in self.advance.items():
            if marker in url and self.clock is not None:
                self.clock.now = moment
        if "/pullrequests?" in url:
            skip = int(url.split("%24skip=")[1].split("&")[0])
            count = max(0, min(100, self.pulls - skip))
            return {"value": [_pull(skip + n + 1, self.status) for n in range(count)]}
        if "/threads?" in url:
            return {"value": []}
        if "/wit/wiql?" in url:
            return {"workItems": [{"id": n} for n in range(1, self.items + 1)]}
        if "/wit/workitemsbatch?" in url:
            return {"value": [{"id": n, "fields": {"System.CreatedDate": "2026-05-01T00:00:00Z",
                                                    "System.WorkItemType": "Bug"}}
                              for n in body["ids"]]}  # fmt: skip
        if "/git/repositories?" in url:
            return {"value": [{"id": "r1", "name": "web-app", "defaultBranch": "refs/heads/main",
                               "size": 500_000}]}  # fmt: skip
        if "/policy/configurations?" in url:
            return {"value": [{"isEnabled": True}]}
        raise AssertionError(url)

    def hits(self, marker):
        return [url for url in self.calls if marker in url]


def _flow(tmp_path, fake, **kwargs):
    _git(tmp_path / "web-app", "https://dev.azure.com/fabrikam/Fiber%20Project/_git/web-app")
    kwargs.setdefault("review_thread_limit", 0)
    kwargs.setdefault("providers", ["azure-devops"])
    return collect_hosted_activity(
        tmp_path, ["web-app"], azure_token=TOKEN, azure_transport=fake, now=NOW, **kwargs
    )


def test_request_budget_in_the_middle_of_pull_requests_keeps_the_pages_read(tmp_path):
    fake = FakeFlow()
    report = _flow(tmp_path, fake, max_requests=2)
    entry = report["repositories"][0]
    assert len(fake.hits("/pullrequests?")) == 2 and not fake.hits("/wit/")
    assert entry["status"] == "partial"
    assert entry["pull_requests"]["total"] == 200  # both pages kept
    assert entry["reason"] == (
        "Read 200 pull requests over 1 day (2026-05-01 to 2026-05-01); the provider did not "
        "report a total; stopped by the request budget (2 requests, --hosted-max-requests). "
        "Work items: No work items were read; stopped by the request budget (2 requests, "
        "--hosted-max-requests)."
    )
    pulls, items = entry["coverage"]
    assert (pulls["state"], pulls["read"], pulls["stop"], pulls["limit"]) == (
        "partial",
        200,
        "budget",
        2,
    )
    assert (items["state"], items["read"], items["stop"]) == ("not_read", 0, "budget")
    assert "issues" not in entry
    section = report["azure_devops"]
    assert section["status"] == "not_requested"
    assert section["request_budget"] == {
        "max_requests": 2, "used": 2, "stopped_by": "budget", "max_seconds": 900,
        "max_runs": None, "rate_limit_reserve": None, "lowest_rate_limit_remaining": None,
    }  # fmt: skip
    assert section["requests"]["pull_requests_and_work_items"] == 2


def test_request_budget_in_the_middle_of_work_items_keeps_the_batches_read(tmp_path):
    fake = FakeFlow(pulls=50, items=300)
    report = _flow(tmp_path, fake, max_requests=3)
    entry = report["repositories"][0]
    assert len(fake.hits("/wit/workitemsbatch?")) == 1  # the second batch was refused
    assert entry["issues"]["total"] == 200 and entry["pull_requests"]["total"] == 50
    assert entry["status"] == "partial"
    # The WIQL id list (300) is the work items' total.
    assert entry["reason"] == (
        "Read 200 of 300 work items over 1 day (2026-05-01 to 2026-05-01); stopped by the "
        "request budget (3 requests, --hosted-max-requests)."
    )
    assert entry["coverage"][1]["matched"] == 300


def test_request_budget_ends_the_review_thread_sample(tmp_path):
    fake = FakeFlow(pulls=3, items=0, status="completed")
    report = _flow(tmp_path, fake, max_requests=2, review_thread_limit=5)
    entry = report["repositories"][0]
    assert len(fake.hits("/threads?")) == 1
    assert entry["pull_requests"]["total"] == 3
    assert "Stopped by the request budget (2 requests, --hosted-max-requests). Time to first " \
        "review and self-merge cover fewer pull requests" in entry["reason"]  # fmt: skip


def test_time_budget_before_the_flow_starts_reads_nothing(tmp_path):
    ticks = iter([0.0])

    def timed():
        return next(ticks, 1000.0)  # the stage starts at 0; the first request comes at 1000

    fake = FakeFlow()
    report = _flow(tmp_path, fake, max_seconds=900, clock=timed)
    entry = report["repositories"][0]
    assert not fake.calls
    assert entry["status"] == "unavailable"
    assert entry["reason"] == (
        "No pull requests or work items were read; stopped by the time budget (900 seconds, "
        "--hosted-max-seconds)."
    )
    assert [row["state"] for row in entry["coverage"]] == ["not_read", "not_read"]
    assert entry["coverage"][0]["limit"] == 900
    assert report["azure_devops"]["request_budget"]["stopped_by"] == "time"
    assert report["azure_devops"]["request_budget"]["used"] == 0


def test_github_and_azure_devops_budgets_are_separate(tmp_path):
    fake = FakeFlow(pulls=50, items=10)
    report = _flow(tmp_path, fake, max_requests=3, providers=["azure-devops", "github"])
    assert report["azure_devops"]["request_budget"]["used"] == 3
    assert report["github"]["request_budget"]["used"] == 0  # no GitHub repository was read
    assert report["github"]["request_budget"]["stopped_by"] is None


# --- Azure DevOps pipeline and policy groups -----------------------------------------------


class FakePipelines:
    """Repositories, two policy pages and pipeline definitions for one or more projects."""

    def __init__(self, clock=None, advance=None):
        self.clock, self.advance = clock, advance or {}
        self.calls = []

    def __call__(self, method, url, body, authorization):
        self.calls.append(url)
        for marker, moment in self.advance.items():
            if marker in url and self.clock is not None:
                self.clock.now = moment
        if "/git/repositories?" in url:
            return {"value": [{"id": "r1", "name": "web-app", "defaultBranch": "refs/heads/main",
                               "size": 500_000}]}  # fmt: skip
        if "/policy/configurations?" in url:
            if "continuationToken=" in url:
                return {"value": [{"isEnabled": True}]}
            return {"value": [{"isEnabled": True}, {"isEnabled": False}],
                    AZURE_CONTINUATION: "page-2"}  # fmt: skip
        if "/build/definitions?" in url:
            return {"value": [{"id": 1, "queueStatus": "enabled"}]}
        raise AssertionError(url)

    def hits(self, marker):
        return [url for url in self.calls if marker in url]


def _pipelines(fake, budget, projects=1, groups=("branch-policies", "pipelines")):
    targets = [ProjectTarget("fabrikam", f"Project {n}", {f"repo{n}": "web-app"})
               for n in range(1, projects + 1)]  # fmt: skip
    return collect_azure_pipelines(
        targets, "Basic x", fake, groups=groups, verified=True, now=NOW, budget=budget
    )


def test_request_budget_in_the_middle_of_a_group_keeps_its_rows_and_skips_the_rest():
    fake = FakePipelines()
    budget = Budget(2, 900, clock=Clock())
    section, _ = _pipelines(fake, budget)
    groups = section["projects"][0]["groups"]
    gates = groups["branch-policies"]
    assert gates["status"] == "partial" and gates["configurations"] == 2  # page 1 kept
    assert gates["reason"] == (
        "Only the first pages of policy configurations were read. Stopped by the request "
        "budget (2 requests, --hosted-max-requests)."
    )
    assert groups["pipelines"] == {
        "title": "Pipeline liveness and default-branch health",
        "scopes": ["Build (Read)", "Analytics (Read)"],
        "status": "skipped",
        "reason": "Not collected: stopped by the request budget (2 requests, "
        "--hosted-max-requests) before this group was started.",
    }
    assert not fake.hits("continuationToken=") and not fake.hits("/build/")
    assert section["requests"]["total"] == 2 and budget.stop == "budget"
    assert section["status"] == "partial"


def test_time_running_out_mid_list_keeps_the_page_read():
    clock = Clock()
    fake = FakePipelines(clock, advance={"/policy/configurations?": 50.0})
    budget = Budget(100, 10, clock=clock)
    section, _ = _pipelines(fake, budget)
    groups = section["projects"][0]["groups"]
    assert groups["branch-policies"]["status"] == "partial"
    assert groups["branch-policies"]["configurations"] == 2
    assert groups["branch-policies"]["reason"].endswith(
        "Stopped by the time budget (10 seconds, --hosted-max-seconds)."
    )
    assert groups["pipelines"]["status"] == "skipped"
    assert "time budget (10 seconds" in groups["pipelines"]["reason"]
    assert budget.stop == "time" and budget.used == 2


def test_time_budget_before_a_group_starts_skips_it():
    clock = Clock()
    fake = FakePipelines(clock, advance={"continuationToken=": 50.0})
    section, _ = _pipelines(fake, Budget(100, 10, clock=clock))
    groups = section["projects"][0]["groups"]
    assert groups["branch-policies"]["status"] == "completed"  # its last page came in time
    assert groups["pipelines"]["status"] == "skipped"
    assert not fake.hits("/build/")


def test_a_group_stopped_after_its_first_request_says_it_was_not_read():
    fake = FakePipelines()
    # repositories (1), definitions (2), then the first repository lookup is refused.
    section, _ = _pipelines(fake, Budget(2, 900, clock=Clock()), groups=("pipelines",))
    pipes = section["projects"][0]["groups"]["pipelines"]
    assert pipes["status"] == "unavailable"
    assert pipes["reason"] == (
        "Not collected: stopped by the request budget (2 requests, --hosted-max-requests) "
        "before this group was read."
    )


def test_projects_not_started_are_skipped_with_every_group():
    fake = FakePipelines()
    section, facts = _pipelines(fake, Budget(3, 900, clock=Clock()), projects=2,
                                groups=("branch-policies",))  # fmt: skip
    first, second = section["projects"]
    assert first["groups"]["branch-policies"]["status"] == "completed"
    assert second["status"] == "skipped"
    assert second["reason"] == (
        "Not collected: stopped by the request budget (3 requests, --hosted-max-requests) "
        "before this project was started."
    )
    assert second["groups"]["branch-policies"]["status"] == "skipped"
    assert len(fake.hits("/git/repositories?")) == 1
    assert "repo2" not in facts


def test_pipeline_progress_names_the_project_and_group():
    clock, lines = Clock(), []
    fake = FakePipelines(clock, advance={"/policy/configurations?": 40.0})
    budget = Budget(100, 900, clock=clock, progress=lines.append, label="Azure DevOps")
    _pipelines(fake, budget, groups=("branch-policies",))
    assert lines and lines[0].startswith("Azure DevOps: project 1, ")
    assert "of 100 requests used, 40 of 900 seconds." in lines[0]


def test_hosted_run_reports_flow_and_pipeline_requests_in_one_azure_budget(tmp_path):
    fake = FakeFlow(pulls=10, items=0)
    report = _flow(tmp_path, fake, max_requests=4, azure_signals=["branch-policies"])
    section = report["azure_devops"]
    # Flow: pull requests (1) and the WIQL query (2); pipelines: repositories and policies.
    assert section["requests"]["pull_requests_and_work_items"] == 2
    assert section["requests"]["total"] == 2
    assert section["request_budget"]["used"] == 4
    assert section["request_budget"]["stopped_by"] == "budget"
    assert section["projects"][0]["groups"]["branch-policies"]["status"] == "completed"


def test_without_a_budget_the_pipeline_groups_read_as_before():
    fake = FakePipelines()
    section, _ = _pipelines(fake, None, groups=("branch-policies",))
    assert section["projects"][0]["groups"]["branch-policies"]["configurations"] == 3
    assert "request_budget" not in section


# --- integrate adapters ----------------------------------------------------------------------


def _stopped(n):
    """The end of an adapter's coverage sentence when the request budget stopped it."""
    return f"stopped by the request budget ({n} requests, --hosted-max-requests)."


def test_jira_budget_stop_keeps_the_issues_read(monkeypatch):
    adapter = JiraCloudAdapter("https://example.atlassian.net")
    pages = iter(
        [
            {"issues": [{"key": "ABC-1", "fields": {"created": "2026-01-01T00:00:00+00:00"}}],
             "nextPageToken": "next"},
            {"issues": [{"key": "ABC-2", "fields": {"created": "2026-01-02T00:00:00+00:00"}}],
             "nextPageToken": "again"},
        ]
    )  # fmt: skip

    def get_json(*args):
        # The approximate count (a POST with a body) gives no count here.
        return ({} if len(args) > 3 else next(pages)), "completed", None

    monkeypatch.setattr(adapter, "_get_json", get_json)
    # One request for the window's approximate count and one for the first page.
    budget = Budget(2, 900, clock=Clock())
    result = adapter.collect(
        "ABC", "me@example.com", "secret", IntegrationConfig("ABC", budget=budget)
    )
    assert result.status == "partial"
    assert result.message == (
        "Read 1 Jira issue over 1 day (2026-01-01 to 2026-01-01); the provider did not report "
        "a total; " + _stopped(2)
    )
    assert [record.identifier for record in result.evidence] == ["ABC-1"]


def test_jira_time_budget_stops_between_pages(monkeypatch):
    clock = Clock()
    adapter = JiraCloudAdapter("https://example.atlassian.net")

    def page(*_args):
        clock.now = 120.0
        return {"issues": [], "nextPageToken": "next"}, "completed", None

    monkeypatch.setattr(adapter, "_get_json", page)
    budget = Budget(100, 60, clock=clock)
    result = adapter.collect(
        "ABC", "me@example.com", "secret", IntegrationConfig("ABC", budget=budget)
    )
    assert result.status == "partial"
    assert result.message == (
        "No Jira issues were read; stopped by the time budget (60 seconds, --hosted-max-seconds)."
    )
    assert result.coverage[0]["state"] == "not_read" and result.coverage[0]["stop"] == "time"
    assert budget.used == 1


def test_gitlab_budget_stop_is_recorded_in_the_message(monkeypatch):
    adapter = GitLabAdapter()
    responses = iter([([{"iid": 1, "created_at": "2026-01-01T00:00:00+00:00"}], "")])
    monkeypatch.setattr(adapter, "_request_json_with_link", lambda *_args: next(responses))
    result = adapter.collect(
        IntegrationConfig("group/project", budget=Budget(1, 900, clock=Clock())), "secret"
    )
    assert result.status == "partial"
    assert [record.identifier for record in result.evidence] == ["1"]
    assert result.message == (
        "Some approval or issue details were unavailable. No GitLab issues were read; "
        + _stopped(1)
    )


def test_bitbucket_budget_stop_keeps_the_pull_requests_read(monkeypatch):
    adapter = BitbucketCloudAdapter()
    page = {"values": [{"id": 7, "created_on": "2026-01-01T00:00:00+00:00"}],
            "next": "https://api.bitbucket.org/2.0/repositories/w/r/pullrequests?page=2"}  # fmt: skip
    monkeypatch.setattr(adapter, "_get_json", lambda *_args: (page, "completed", None))
    result = adapter.collect("w", "r", IntegrationConfig("w/r", budget=Budget(1, 900, clock=Clock())), "secret")  # fmt: skip
    assert result.status == "partial" and result.message == (
        # Read newest first (sort=-created_on), so the span read is known.
        "Read 1 Bitbucket pull request over 1 day (2026-01-01 to 2026-01-01); the provider "
        "did not report a total; " + _stopped(1)
    )
    assert [record.identifier for record in result.evidence] == ["7"]


def test_youtrack_budget_stop_keeps_the_issues_read(monkeypatch):
    adapter = YouTrackAdapter("https://example.youtrack.cloud")
    rows = [{"idReadable": f"ABC-{n}", "created": 1_767_225_600_000} for n in range(100)]
    monkeypatch.setattr(adapter, "_get_issues", lambda *_args: (rows, "completed", None))
    result = adapter.collect("ABC", "secret", IntegrationConfig("ABC", budget=Budget(1, 900, clock=Clock())))  # fmt: skip
    assert result.status == "partial" and result.message == (
        # Issues are read newest first (`sort by: created desc`), so the span is known.
        "Read 100 YouTrack issues over 1 day (2026-01-01 to 2026-01-01); the provider did not "
        "report a total; " + _stopped(1)
    )
    assert len(result.evidence) == 100


def test_azure_devops_git_budget_stop_keeps_the_pull_requests_read(monkeypatch):
    adapter = AzureDevOpsGitAdapter()
    rows = [{"pullRequestId": n, "creationDate": "2026-01-01T00:00:00+00:00"} for n in range(100)]
    monkeypatch.setattr(adapter, "_get_json", lambda *_args: ({"value": rows}, "completed", None))
    result = adapter.collect("org", "proj", "repo", IntegrationConfig("repo", budget=Budget(1, 900, clock=Clock())), "secret")  # fmt: skip
    assert result.status == "partial" and result.message == (
        "Read 100 Azure DevOps pull requests over 1 day (2026-01-01 to 2026-01-01); the "
        "provider did not report a total; " + _stopped(1)
    )
    assert len(result.evidence) == 100


def test_azure_devops_tfvc_budget_stop_keeps_the_changesets_read(monkeypatch):
    adapter = AzureDevOpsTfvcAdapter()
    rows = [{"changesetId": n, "createdDate": "2026-01-01T00:00:00+00:00"} for n in range(100)]
    monkeypatch.setattr(adapter, "_get_json", lambda *_args: ({"value": rows}, "completed", None))
    result = adapter.collect("org", "proj", IntegrationConfig("org/proj", budget=Budget(1, 900, clock=Clock())), "secret")  # fmt: skip
    assert result.status == "partial" and result.message == (
        "Read 100 TFVC changesets over 1 day (2026-01-01 to 2026-01-01); the provider did not "
        "report a total; " + _stopped(1)
    )
    assert len(result.evidence) == 100


def test_azure_boards_budget_stop_keeps_the_batches_read(monkeypatch):
    adapter = AzureBoardsAdapter()

    def request_json(url, _token, method="GET", body=None):
        if method == "POST":
            return {"workItems": [{"id": n} for n in range(1, 301)]}, "completed", None
        ids = [int(n) for n in url.split("ids=")[1].split("&")[0].split("%2C")]
        return {"value": [{"id": n, "fields": {"System.CreatedDate": "2026-01-01T00:00:00Z"}}
                          for n in ids]}, "completed", None  # fmt: skip

    monkeypatch.setattr(adapter, "_request_json", request_json)
    budget = Budget(2, 900, clock=Clock())
    result = adapter.collect("org", "proj", IntegrationConfig("proj", budget=budget), "secret")
    # The WIQL query listed all 300 matching work items, so the total is known.
    assert result.status == "partial" and result.message == (
        "Read 200 of 300 Azure Boards work items over 1 day (2026-01-01 to 2026-01-01); "
        + _stopped(2)
    )
    assert len(result.evidence) == 200


def test_azure_boards_budget_spent_before_the_query_reads_nothing(monkeypatch):
    adapter = AzureBoardsAdapter()
    monkeypatch.setattr(adapter, "_request_json", lambda *_a, **_k: pytest.fail("no request"))
    budget = Budget(1, 900, clock=Clock())
    budget.take()
    result = adapter.collect("org", "proj", IntegrationConfig("proj", budget=budget), "secret")
    assert result.status == "partial" and not result.evidence
    assert result.message == "No Azure Boards work items were read; " + _stopped(1)


def test_integration_config_without_a_budget_is_unchanged():
    config = IntegrationConfig("ABC")
    assert config.budget is None
    assert config == IntegrationConfig("ABC", budget=Budget(1, 1, clock=Clock()))


# --- CLI -----------------------------------------------------------------------------------


def _help(command):
    parser = build_parser()
    actions = {}
    for action in parser._subparsers._group_actions[0].choices[command]._actions:
        for flag in action.option_strings:
            actions[flag] = action.help
    return actions


def test_scan_help_describes_the_budgets_per_provider():
    actions = _help("scan")
    for flag in ("--hosted-max-requests", "--hosted-max-seconds"):
        text = actions[flag]
        assert "with --hosted github" not in text
        assert "github and azure-devops" in text
    assert "with --hosted github" in actions["--hosted-max-runs"]


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        ([], None),
        (["--hosted-max-requests", "5"], (5, MAX_SECONDS_CEILING)),
        (["--hosted-max-seconds", "30"], (MAX_REQUESTS_CEILING, 30)),
    ],
)
def test_integrate_passes_the_budget_to_the_adapter(monkeypatch, tmp_path, argv, expected):
    seen = {}

    def fake_jira(site, project, since=None, until=None, budget=None):
        seen["budget"] = budget
        return IntegrationResult("jira_cloud", project, "completed", JIRA_CAPABILITIES)

    monkeypatch.setattr("codespyglass.cli.collect_jira_cloud", fake_jira)
    output = tmp_path / "jira.json"
    code = main(["integrate", "jira", "https://example.atlassian.net", "ABC",
                 "--output", str(output), *argv])  # fmt: skip
    assert code == 0 and output.exists()
    budget = seen["budget"]
    if expected is None:
        assert budget is None
    else:
        assert (budget.max_requests, budget.max_seconds) == expected


def test_integrate_rejects_a_budget_outside_its_bounds(capsys):
    with pytest.raises(SystemExit):
        build_parser().parse_args(["integrate", "jira", "https://example.atlassian.net", "ABC",
                                   "--output", "x.json", "--hosted-max-requests", "0"])  # fmt: skip
    assert "must be between 1 and 50000" in capsys.readouterr().err
