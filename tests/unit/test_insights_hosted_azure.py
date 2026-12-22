import base64
import io
import json
import subprocess
import urllib.error
from datetime import UTC, datetime

import pytest

from codespyglass.cli import build_parser
from codespyglass.insights.brief import build_brief, delivery_signals, shop_profile
from codespyglass.insights.hosted import (
    HostedError,
    HostedRateLimited,
    _azure_request,
    azure_devops_target,
    azure_thread_events,
    collect_hosted_activity,
    normalize_azure_pull_request,
    summarize_pull_requests,
)
from codespyglass.renderers.brief import render_brief

NOW = datetime(2026, 6, 1, tzinfo=UTC)
REMOTE = "https://fabrikam@dev.azure.com/fabrikam/Fiber%20Project/_git/web-app"
TOKEN = "pat-secret-123"
PLANTED = ("Secret Person", "secret.person@example.com", "Secret title", "secret-branch",
           "aad.c2VjcmV0", "Secret work item", "Secret Group")  # fmt: skip


def _repo(path, remote):
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    if remote:
        subprocess.run(["git", "-C", str(path), "remote", "add", "origin", remote], check=True)
    return path


def _identity(identifier):
    return {"id": identifier, "displayName": PLANTED[0], "uniqueName": PLANTED[1],
            "descriptor": PLANTED[4]}  # fmt: skip


def _service():
    # Reviewer, ref and auto-complete updates are authored by a service identity.
    return {"id": "SERVICE-0", "displayName": PLANTED[0], "descriptor": "s2s.c2VjcmV0"}


def _pr(number, status, created, closed=None, *, author="AUTHOR-1", votes=(), closed_by=None):
    # Shape of the list endpoint as seen live on 2026-12-17: no closedBy. Only a
    # single-pull-request read carries closedBy (pass closed_by to mimic that).
    row = {
        "pullRequestId": number, "status": status, "creationDate": created,
        "title": PLANTED[2], "sourceRefName": f"refs/heads/{PLANTED[3]}",
        "createdBy": _identity(author), "isDraft": False,
        "reviewers": [{**_identity(rid), "vote": vote, **extra} for rid, vote, extra in votes],
    }  # fmt: skip
    if closed:
        row["closedDate"] = closed
    if closed_by:
        row["closedBy"] = _identity(closed_by)
    return row


def _system(kind, actor, published, **properties):
    """A system thread in the live shape: typed properties, an identities map, one comment."""
    props = {"CodeReviewThreadType": kind, **properties}
    return {
        "id": abs(hash((kind, published))) % 1000, "publishedDate": published,
        "lastUpdatedDate": published, "isDeleted": False, "threadContext": None,
        "properties": {name: {"$type": "System.String", "$value": str(value)}
                       for name, value in props.items()},
        "identities": {"1": actor},
        "comments": [{"id": 1, "parentCommentId": 0, "author": actor, "content": PLANTED[2],
                      "publishedDate": published, "commentType": "system", "usersLiked": []}],
    }  # fmt: skip


def _vote(voter, vote, published):
    return _system("VoteUpdate", _identity(voter), published, CodeReviewVoteResult=vote,
                   CodeReviewVotedByIdentity=1, CodeReviewVotedByInitiatorIdentity=1)  # fmt: skip


def _completed(closer, published):
    return _system("StatusUpdate", _identity(closer), published, CodeReviewStatus="Completed",
                   CodeReviewStatusUpdatedByIdentity=1, BypassPolicy="False")  # fmt: skip


def _text(author, published, **extra):
    return {"id": 99, "publishedDate": published, "isDeleted": False, "properties": {},
            "comments": [{"id": 1, "author": author, "content": PLANTED[2],
                          "publishedDate": published, "commentType": "text", **extra}]}  # fmt: skip


PULLS = [
    # Completed with an approval from someone else; seven fractional digits as ADO sends.
    _pr(11, "completed", "2026-05-01T00:00:00.1234567Z", "2026-05-01T04:00:00Z",
        votes=[("reviewer-2", 10, {}), ("AUTHOR-1", 10, {})]),
    # Completed by its author; only the author and a group voted.
    _pr(12, "completed", "2026-05-02T00:00:00Z", "2026-05-02T02:00:00Z",
        votes=[("author-1", 10, {}), ("GROUP-9", 10, {"isContainer": True,
                                                       "displayName": PLANTED[6]})]),
    _pr(13, "abandoned", "2026-05-03T00:00:00Z", "2026-05-03T01:00:00Z"),
    _pr(14, "active", "2026-04-01T00:00:00Z", votes=[("reviewer-2", -5, {})]),
]  # fmt: skip


THREADS = {
    # Seven-digit fractions as ADO sends them. Ignored: the service's reviewer update and
    # comment, the author's own vote and comment; counted: the reviewer's vote at 01:00.
    11: [
        _system("ReviewersUpdate", _service(), "2026-05-01T00:05:00.1234567Z",
                CodeReviewReviewersUpdatedNumAdded=1),
        _vote("AUTHOR-1", 10, "2026-05-01T00:10:00Z"),
        _text(_service(), "2026-05-01T00:20:00Z"),
        _text(_identity("AUTHOR-1"), "2026-05-01T00:30:00Z"),
        _vote("REVIEWER-2", 10, "2026-05-01T01:00:00.9999999Z"),
        _text(_identity("REVIEWER-2"), "2026-05-02T00:00:00Z"),
        _completed("REVIEWER-2", "2026-05-01T04:00:00Z"),
        _system("RefUpdate", _service(), "2026-05-01T03:00:00Z"),
    ],
    # The author completed it after voting on it.
    12: [_vote("AUTHOR-1", 10, "2026-05-02T00:30:00Z"),
         _completed("AUTHOR-1", "2026-05-02T02:00:00Z")],
}  # fmt: skip


def _threads(pr_id):
    return {"value": THREADS.get(pr_id, [])}


def _work_item(identifier, kind, created, closed=None, comments=0):
    fields = {"System.Title": PLANTED[5], "System.AssignedTo": _identity("X"),
              "System.CreatedDate": created, "System.ChangedDate": created,
              "System.CommentCount": comments}  # fmt: skip
    if kind:
        fields["System.WorkItemType"] = kind
    if closed:
        fields["Microsoft.VSTS.Common.ClosedDate"] = closed
    return {"id": identifier, "fields": fields}


WORK_ITEMS = [
    _work_item(1, "Bug", "2026-05-01T00:00:00Z", "2026-05-03T00:00:00Z"),
    _work_item(2, "User Story", "2026-01-01T00:00:00Z"),
    _work_item(3, "Task", "2026-05-20T00:00:00Z", comments=2),
    _work_item(4, None, "2026-05-21T00:00:00Z"),
]


class FakeAzure:
    def __init__(self, pulls=PULLS, items=WORK_ITEMS, fail=None):
        self.pulls, self.items, self.fail = list(pulls), items, fail or {}
        self.calls = []

    def __call__(self, method, url, body, authorization):
        self.calls.append((method, url, body, authorization))
        for marker, error in self.fail.items():
            if marker in url:
                raise error
        if "/pullrequests?" in url:
            skip = int(url.split("%24skip=")[1].split("&")[0])
            return {"value": self.pulls[skip : skip + 100]}
        if "/threads?" in url:
            return _threads(int(url.split("/pullRequests/")[1].split("/")[0]))
        if "/wit/wiql?" in url:
            return {"workItems": [{"id": row["id"]} for row in self.items]}
        if "/wit/workitemsbatch?" in url:
            return {"value": [row for row in self.items if row["id"] in body["ids"]]}
        raise AssertionError(url)

    def urls(self, marker):
        return [url for _, url, _, _ in self.calls if marker in url]


def _collect(tmp_path, transport, **kwargs):
    root = _repo(tmp_path / "repo", kwargs.pop("remote", REMOTE))
    options = {"providers": ["azure-devops"], "azure_token": TOKEN, "now": NOW}
    return collect_hosted_activity(root, ["."], azure_transport=transport, **{**options, **kwargs})


@pytest.mark.parametrize(
    ("remote", "expected"),
    [
        ("https://dev.azure.com/org/project/_git/repo", ("org", "project", "repo")),
        ("https://org@dev.azure.com/org/My%20Project/_git/My%20Repo/",
         ("org", "My Project", "My Repo")),
        ("https://org.visualstudio.com/project/_git/repo", ("org", "project", "repo")),
        ("https://user@org.visualstudio.com/DefaultCollection/project/_git/repo",
         ("org", "project", "repo")),
        ("git@ssh.dev.azure.com:v3/org/project/repo", ("org", "project", "repo")),
        ("https://dev.azure.com.evil.example/org/project/_git/repo", None),
        ("https://evil-dev.azure.com/org/project/_git/repo", None),
        ("https://org.visualstudio.com.evil.example/project/_git/repo", None),
        ("http://dev.azure.com/org/project/_git/repo", None),
        ("https://tfs.contoso.com/tfs/DefaultCollection/project/_git/repo", None),
        ("https://dev.azure.com/org/project/_git/repo/extra", None),
        ("https://dev.azure.com/org/_git/repo", None),
        ("https://dev.azure.com/org/project/_git/a%2Fb", None),
        ("org@vs-ssh.visualstudio.com:v3/org/project/repo", None),
        ("git@github.com:owner/repo.git", None),
    ],
)  # fmt: skip
def test_azure_devops_target_accepts_only_azure_devops_services_remotes(remote, expected):
    assert azure_devops_target(remote) == expected


def test_end_to_end_aggregates_without_identities_titles_or_token(tmp_path):
    fake = FakeAzure()
    report = _collect(tmp_path, fake)

    entry = report["repositories"][0]
    pulls, issues = entry["pull_requests"], entry["issues"]
    assert report["status"] == "completed" and entry["provider"] == "azure-devops"
    assert report["providers"] == ["azure-devops"]
    assert pulls["merged"] == 2 and pulls["closed_unmerged"] == 1 and pulls["open"] == 1
    assert pulls["cycle_time_hours"] == {"count": 2, "median": 3.0, "p90": 4.0}
    # The author's own vote and the group's rolled-up vote are not independent review.
    assert pulls["independent_review_share"] == 0.5
    assert pulls["self_merged_without_review_share"] == 0.5
    assert pulls["self_merged_measured"] == 2
    # Service and author events are ignored, and so is the post-merge comment.
    assert pulls["time_to_first_review_hours"] == {"count": 1, "median": 1.0, "p90": 1.0}
    assert "Heuristic" in pulls["time_to_first_review_basis"]
    assert issues["total"] == 4 and issues["open"] == 3
    assert issues["by_kind"] == {"bug": 1, "feature": 1, "other": 1, "unlabeled": 1}
    assert issues["resolution_days"]["median"] == 2.0
    assert issues["open_without_reply_share"] == round(2 / 3, 4)
    assert "work-item type" in issues["basis"] and issues["kind_source"] == "work_item_type"

    expected_auth = "Basic " + base64.b64encode(f":{TOKEN}".encode()).decode()
    assert {auth for *_, auth in fake.calls} == {expected_auth}
    assert all(url.startswith("https://dev.azure.com/fabrikam/Fiber%20Project/_apis/")
               for _, url, _, _ in fake.calls)  # fmt: skip
    assert all("api-version=7.1" in url for _, url, _, _ in fake.calls)
    wiql = fake.calls[[url for _, url, _, _ in fake.calls].index(fake.urls("/wit/wiql?")[0])]
    assert "[System.TeamProject] = 'Fiber Project'" in wiql[2]["query"]
    assert "System.Title" not in json.dumps([body for _, _, body, _ in fake.calls])
    assert "dev.azure.com" in report["data_transfer"]
    assert "api.github.com" not in report["data_transfer"]

    text = json.dumps(report)
    for secret in (*PLANTED, TOKEN, "author-1", "reviewer-2", expected_auth):
        assert secret.casefold() not in text.casefold()


def test_self_merge_and_independent_review_compare_identity_ids():
    # Single-pull-request reads carry closedBy; ids compare case-insensitively.
    nodes = [
        normalize_azure_pull_request(row)
        for row in [
            _pr(1, "completed", "2026-05-01T00:00:00Z", "2026-05-01T01:00:00Z",
                closed_by="other", votes=[("Author-1", 10, {})]),
            _pr(2, "completed", "2026-05-01T00:00:00Z", "2026-05-01T01:00:00Z",
                closed_by="author-1", votes=[("reviewer", -10, {}), ("reviewer", 0, {})]),
            _pr(3, "completed", "2026-05-01T00:00:00Z", "2026-05-01T01:00:00Z",
                closed_by="AUTHOR-1", votes=[("reviewer", 0, {})]),
        ]
    ]  # fmt: skip
    summary = summarize_pull_requests(nodes, NOW)

    # 1: completed by someone else without review. 2: rejected vote counts as independent
    # review. 3: a zero vote is not a review, and the author completed it.
    assert summary["independent_review_share"] == round(1 / 3, 4)
    assert summary["self_merged_without_review_share"] == round(1 / 3, 4)


def test_unavailable_pull_request_size_is_not_zero_and_raises_no_large_pr_signal(tmp_path):
    many = [
        _pr(n, "completed", "2026-05-01T00:00:00Z", "2026-05-01T05:00:00Z") for n in range(1, 21)
    ]
    report = _collect(tmp_path, FakeAzure(pulls=many), review_thread_limit=0)
    pulls = report["repositories"][0]["pull_requests"]

    assert pulls["merged_size_lines"] is None and pulls["over_1000_lines_share"] is None
    assert pulls["linked_issue_share"] is None and pulls["bot_authored"] is None
    assert pulls["unavailable"]["merged_size_lines"] == (
        "N/A - ADO does not report lines changed per PR."
    )
    # The list does not say who completed a pull request: unknown, never 0%.
    assert pulls["self_merged_without_review_share"] is None
    assert "Skipped" in pulls["unavailable"]["self_merged_without_review_share"]
    signals = delivery_signals(None, report)
    titles = [signal.title for signal in signals]
    assert "Changes merge without independent review" in titles
    review = next(s for s in signals if s.title == "Changes merge without independent review")
    assert "who merged each pull request was not measured" in review.detail
    assert "0% were merged" not in review.detail
    assert "Pull requests are often very large" not in titles
    tile = next(row for row in shop_profile(None, report) if row["id"] == "pr-size")
    assert tile["value"] == "N/A - ADO does not report lines changed per PR."
    assert "0 lines" not in tile["detail"]

    rendered = render_brief({"brief": build_brief([], hosted=report), "hosted": report})
    assert "Pull-request size (azure-devops)" in rendered
    assert "Time to first review (azure-devops): Skipped" in rendered
    assert "Self-merged pull requests (azure-devops): Skipped" in rendered
    assert "Work-item flow" in rendered and "Bugs by work-item type" in rendered


def test_list_rows_without_closed_by_take_the_merger_from_the_completion_thread(tmp_path):
    """Regression: live list rows omit closedBy, which made every self-merge share 0%."""
    pulls = [
        _pr(1, "completed", "2026-05-01T00:00:00Z", "2026-05-01T02:00:00Z"),
        _pr(2, "completed", "2026-05-01T00:00:00Z", "2026-05-01T03:00:00Z",
            votes=[("REVIEWER-2", 10, {})]),
    ]  # fmt: skip
    threads_by_id = {
        1: [_completed("AUTHOR-1", "2026-05-01T02:00:00Z")],
        2: [_vote("REVIEWER-2", 10, "2026-05-01T00:45:00Z"),
            _completed("AUTHOR-1", "2026-05-01T03:00:00Z")],
    }  # fmt: skip

    class Fake(FakeAzure):
        def __call__(self, method, url, body, authorization):
            if "/threads?" in url:
                self.calls.append((method, url, body, authorization))
                return {"value": threads_by_id[int(url.split("/pullRequests/")[1].split("/")[0])]}
            return super().__call__(method, url, body, authorization)

    assert all("closedBy" not in row for row in pulls)
    pulls_summary = _collect(tmp_path, Fake(pulls=pulls))["repositories"][0]["pull_requests"]

    # 1 was completed by its author with no other vote; 2 had an approval first.
    assert pulls_summary["self_merged_without_review_share"] == 0.5
    assert pulls_summary["self_merged_measured"] == 2
    # A vote with no comment is a review event: votes carry a timestamp in VoteUpdate threads.
    assert pulls_summary["time_to_first_review_hours"] == {"count": 1, "median": 0.8, "p90": 0.8}


def test_thread_events_ignore_service_author_zero_and_deleted_events():
    threads = [
        _vote("REVIEWER-2", 0, "2026-05-01T00:05:00Z"),  # reset to no vote
        _vote("author-1", 10, "2026-05-01T00:06:00Z"),  # the author's own vote
        {**_vote("REVIEWER-3", 10, "2026-05-01T00:07:00Z"), "isDeleted": True},
        _text(_service(), "2026-05-01T00:08:00Z"),
        _text({**_identity("BUILD-1"), "descriptor": "svc.c2VjcmV0"}, "2026-05-01T00:09:00Z"),
        _text(_identity("REVIEWER-4"), "2026-05-01T00:10:00Z", isDeleted=True),
        _system("AutoCompleteUpdate", _service(), "2026-05-01T00:11:00Z",
                CodeReviewAutoCompleteNowSet="True"),
        _text(_identity("REVIEWER-5"), "2026-05-01T00:30:00Z"),
        _completed("REVIEWER-2", "2026-05-01T01:00:00Z"),
        _completed("AUTHOR-1", "2026-05-01T02:00:00Z"),  # reactivated and completed again
        "not a thread",
        {"properties": "malformed", "comments": "malformed"},
    ]  # fmt: skip

    first, closer = azure_thread_events(threads, "author-1")

    assert first == datetime(2026, 5, 1, 0, 30, tzinfo=UTC)
    assert closer == "author-1"
    assert azure_thread_events(None, "author-1") == (None, None)


def test_repositories_are_pooled_into_one_combined_summary(tmp_path):
    root = tmp_path / "root"
    _repo(root / "a", REMOTE)
    _repo(root / "b", REMOTE.replace("web-app", "api"))
    fake = FakeAzure(
        pulls=[_pr(n, "completed", "2026-05-01T00:00:00Z", f"2026-05-01T0{n}:00:00Z")
               for n in (1, 2, 9)]
    )  # fmt: skip
    report = collect_hosted_activity(
        root, ["a", "b"], providers=["azure-devops"], azure_token=TOKEN,
        azure_transport=fake, now=NOW, review_thread_limit=0,
    )  # fmt: skip

    combined = report["combined"]
    assert combined["repositories"] == 2 and combined["provider"] == "azure-devops"
    # Six pooled records, a true median; project work items are counted once.
    assert combined["pull_requests"]["cycle_time_hours"]["count"] == 6
    assert combined["pull_requests"]["cycle_time_hours"]["median"] == 2.0
    assert combined["issues"]["total"] == len(WORK_ITEMS)
    assert combined["pull_requests"]["merged_size_lines"] is None
    assert "2 repositories" in combined["basis"]
    tile = next(row for row in shop_profile(None, report) if row["id"] == "pr-cycle")
    assert "6 merged pull requests" in tile["detail"]
    for secret in (*PLANTED, TOKEN, "author-1"):
        assert secret.casefold() not in json.dumps(combined).casefold()


def test_single_repository_has_no_combined_summary(tmp_path):
    assert "combined" not in _collect(tmp_path, FakeAzure())


def test_thread_calls_are_capped_newest_merged_first_and_mark_partial(tmp_path):
    pulls = [
        _pr(n, "completed", "2026-05-01T00:00:00Z", f"2026-05-0{n + 1}T00:00:00Z")
        for n in range(1, 6)
    ]
    fake = FakeAzure(pulls=pulls)
    report = _collect(tmp_path, fake, review_thread_limit=2)
    entry = report["repositories"][0]

    assert [url.split("/pullRequests/")[1].split("/")[0] for url in fake.urls("/threads?")] == [
        "5",
        "4",
    ]
    assert entry["status"] == "partial" and report["status"] == "partial"
    assert "measured on the newest 2 of 5 merged pull requests" in entry["reason"]


def test_one_failed_thread_read_is_skipped_and_repeated_failures_stop(tmp_path):
    pulls = [
        _pr(n, "completed", "2026-05-01T00:00:00Z", f"2026-05-0{n + 1}T00:00:00Z")
        for n in range(1, 8)
    ]
    once = FakeAzure(pulls=pulls, fail={"/pullRequests/7/": HostedError("HTTP 503.")})
    entry = _collect(tmp_path / "once", once)["repositories"][0]

    assert len(once.urls("/threads?")) == 7
    assert entry["status"] == "partial"
    assert "Review threads of 1 pull request(s) could not be read" in entry["reason"]

    always = FakeAzure(pulls=pulls, fail={"/threads?": HostedError("HTTP 503.")})
    entry = _collect(tmp_path / "always", always)["repositories"][0]

    assert len(always.urls("/threads?")) == 3
    assert "Review threads could not be read" in entry["reason"]
    assert entry["pull_requests"]["merged"] == 7


def test_thread_lookups_can_be_skipped(tmp_path):
    fake = FakeAzure()
    report = _collect(tmp_path, fake, review_thread_limit=0)
    pulls = report["repositories"][0]["pull_requests"]

    assert fake.urls("/threads?") == []
    assert pulls["time_to_first_review_hours"] is None
    assert "Skipped" in pulls["unavailable"]["time_to_first_review_hours"]
    assert report["repositories"][0]["status"] == "completed"


def test_missing_credential_is_unavailable_without_requests(tmp_path, monkeypatch):
    monkeypatch.setattr("codespyglass.insights.hosted.resolve_azure_authorization", lambda: None)
    fake = FakeAzure()
    report = _collect(tmp_path, fake, azure_token=None)

    assert fake.calls == []
    assert "No Azure DevOps credential" in report["repositories"][0]["reason"]
    assert "ADO_TOKEN" in report["repositories"][0]["reason"]
    assert "no hosting service was contacted" in report["data_transfer"]


def test_unselected_provider_makes_zero_requests(tmp_path, monkeypatch):
    def forbidden(*_args):
        raise AssertionError("an unselected provider must not be contacted")

    monkeypatch.setattr("codespyglass.insights.hosted.resolve_azure_authorization", forbidden)
    monkeypatch.setattr("codespyglass.insights.hosted.resolve_github_token", forbidden)
    azure = _repo(tmp_path / "azure", REMOTE)
    github = _repo(tmp_path / "github", "git@github.com:owner/repo.git")

    only_github = collect_hosted_activity(
        azure, ["."], providers=["github"], azure_transport=forbidden, transport=forbidden
    )
    only_azure = collect_hosted_activity(
        github, ["."], providers=["azure-devops"], azure_transport=forbidden, transport=forbidden
    )

    for report, provider in ((only_github, "azure-devops"), (only_azure, "github")):
        entry = report["repositories"][0]
        assert entry["provider"] == provider and entry["status"] == "unavailable"
        assert entry["reason"].startswith("Not requested")


def test_repositories_in_one_project_share_one_work_item_query(tmp_path):
    root = tmp_path / "root"
    _repo(root / "a", REMOTE)
    _repo(root / "b", REMOTE.replace("web-app", "api"))
    fake = FakeAzure()
    report = collect_hosted_activity(
        root, ["a", "b"], providers=["azure-devops"], azure_token=TOKEN,
        azure_transport=fake, now=NOW, review_thread_limit=0,
    )  # fmt: skip

    assert report["status"] == "completed"
    assert len(fake.urls("/wit/wiql?")) == 1
    assert report["repositories"][1]["issues"]["scope"] == "project"


@pytest.mark.parametrize(
    ("fail_at", "status", "reason"),
    [
        ("/pullrequests?", "unavailable", "rate limit"),
        ("/threads?", "partial", "rate limit"),
        (
            "/wit/wiql?",
            "partial",
            "Work items: No work items were read; stopped by the API rate limit.",
        ),
    ],
)
def test_rate_limit_stops_collection_and_reports_partial(tmp_path, fail_at, status, reason):
    fake = FakeAzure(fail={fail_at: HostedRateLimited("Azure DevOps rate limit was reached.")})
    waits = []
    entry = _collect(tmp_path, fake, sleep=waits.append)["repositories"][0]

    assert entry["status"] == status and reason in entry["reason"]
    # HTTP 429 without Retry-After is waited out (1, 2, 4 s) and asked again three times.
    assert len(fake.urls(fail_at)) == 4
    assert waits == [1.0, 2.0, 4.0]


class _RetryAfterOnSuccess(FakeAzure):
    """Every pull-request page carries Retry-After (`seconds`, or a header with no number)."""

    def __init__(self, seconds=None, **kwargs):
        super().__init__(**kwargs)
        self.seconds = seconds

    def __call__(self, method, url, body, authorization):
        payload = super().__call__(method, url, body, authorization)
        if "/pullrequests?" not in url:
            return payload
        extra = {"_codespyglass_retry_after": True}
        if self.seconds is not None:
            extra["_codespyglass_retry_after_seconds"] = self.seconds
        return {**payload, **extra}


def test_retry_after_on_success_is_waited_out_and_paging_continues(tmp_path):
    pulls = [_pr(n, "active", "2026-05-01T00:00:00Z") for n in range(1, 251)]
    fake = _RetryAfterOnSuccess(pulls=pulls)
    waits = []
    entry = _collect(tmp_path, fake, sleep=waits.append)["repositories"][0]

    # Microsoft asks clients to wait the Retry-After time before the next request; without a
    # number the first backoff step (1 s) is used. Every page is still read.
    assert len(fake.urls("/pullrequests?")) == 3
    assert waits == [1.0, 1.0, 1.0]  # before pages 2 and 3, and before the next request
    assert entry["status"] == "completed" and entry["pull_requests"]["open"] == 250
    assert entry["coverage"][0]["stop"] is None


def test_retry_after_on_success_longer_than_the_cap_stops_paging(tmp_path):
    pulls = [_pr(n, "active", "2026-05-01T00:00:00Z") for n in range(1, 251)]
    fake = _RetryAfterOnSuccess(seconds=120.0, pulls=pulls)  # above the 60-second cap
    waits = []
    entry = _collect(tmp_path, fake, sleep=waits.append)["repositories"][0]

    assert len(fake.urls("/pullrequests?")) == 1 and waits == []
    # Retry-After longer than CodeSpyglass waits is Azure DevOps rate-limiting it.
    assert entry["status"] == "partial" and entry["reason"].startswith(
        "Read 100 pull requests over 1 day (2026-05-01 to 2026-05-01); the provider did not "
        "report a total; stopped by the API rate limit."
    )
    assert entry["coverage"][0]["stop"] == "rate_limited"
    assert entry["pull_requests"]["open"] == 100


def test_work_item_failure_keeps_pull_requests(tmp_path):
    fake = FakeAzure(fail={"/wit/": HostedError("Azure DevOps denied access; check scopes.")})
    entry = _collect(tmp_path, fake)["repositories"][0]

    assert entry["status"] == "partial" and "issues" not in entry
    assert entry["pull_requests"]["merged"] == 2
    assert entry["reason"].startswith("Work items: Azure DevOps denied access")


class _Response(io.BytesIO):
    def __init__(self, raw, headers=None):
        super().__init__(raw)
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


@pytest.mark.parametrize(
    ("code", "error", "expected"),
    [
        (401, HostedError, "denied access"),
        (403, HostedError, "denied access"),
        (404, HostedError, "not found"),
        (429, HostedRateLimited, "rate limit"),
        (500, HostedError, "HTTP 500"),
    ],
)
def test_http_errors_are_sanitized(monkeypatch, code, error, expected):
    def fail(*_args, **_kwargs):
        raise urllib.error.HTTPError(
            "https://dev.azure.com/secret", code, "secret reason", {}, io.BytesIO(b"secret body")
        )

    monkeypatch.setattr("codespyglass.insights.hosted.urllib.request.urlopen", fail)
    with pytest.raises(error) as raised:
        _azure_request("GET", "https://dev.azure.com/o/p/_apis/x", None, f"Basic {TOKEN}")

    assert expected in str(raised.value)
    assert "secret" not in str(raised.value).casefold()


def test_malformed_and_throttled_responses(monkeypatch):
    # Seen live on 2026-12-17: a wrong token is redirected (302) to a sign-in page that
    # answers 203 with HTML, so the non-JSON body is what marks the credential as refused.
    responses = iter([
        _Response(b"<html>secret sign-in</html>"),
        _Response(b"[1, 2]"),
        _Response(b'{"value": []}', {"Retry-After": "30"}),
    ])  # fmt: skip
    monkeypatch.setattr(
        "codespyglass.insights.hosted.urllib.request.urlopen", lambda *_a, **_k: next(responses)
    )
    url = "https://dev.azure.com/o/p/_apis/x"

    with pytest.raises(HostedError, match="non-JSON") as raised:
        _azure_request("GET", url, None, "Basic x")
    assert "secret" not in str(raised.value)
    with pytest.raises(HostedError, match="unexpected response shape"):
        _azure_request("GET", url, None, "Basic x")
    assert _azure_request("GET", url, None, "Basic x")["_codespyglass_retry_after"] is True


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        ([], ()),
        (["--hosted", "github"], ("github",)),
        (["--hosted", "github,azure-devops"], ("github", "azure-devops")),
        (["--hosted", "azure-devops", "--hosted", "github", "--hosted", "azure-devops"],
         ("azure-devops", "github")),
    ],
)  # fmt: skip
def test_cli_hosted_flag_accepts_repeats_and_comma_lists(argv, expected):
    args = build_parser().parse_args(["scan", ".", *argv])
    selected = tuple(dict.fromkeys(name for group in args.hosted or () for name in group))

    assert selected == expected
    assert args.hosted_review_threads == 50


@pytest.mark.parametrize("value", ["gitlab", "", ",", "github,bitbucket"])
def test_cli_hosted_flag_rejects_unknown_providers(value, capsys):
    with pytest.raises(SystemExit):
        build_parser().parse_args(["scan", ".", "--hosted", value])
    assert "choose from github, azure-devops" in capsys.readouterr().err
