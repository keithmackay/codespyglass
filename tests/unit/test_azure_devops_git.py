import base64
import json
import urllib.error
from datetime import UTC, datetime

from codespyglass.integrations.azure_devops_git import (
    AzureDevOpsGitAdapter,
    collect_azure_devops_git,
)
from codespyglass.integrations.base import IntegrationConfig


def test_azure_devops_git_is_opt_in_and_requires_explicit_target(monkeypatch):
    monkeypatch.delenv("ADO_TOKEN", raising=False)
    result = collect_azure_devops_git("org", "project", "repo", token=None)
    assert result.status == "skipped"
    assert "ADO_TOKEN" in result.message
    assert "Code (read)" in result.message

    invalid = AzureDevOpsGitAdapter().collect(
        "org", "path/project", "repo", IntegrationConfig("repo"), "secret"
    )
    assert invalid.status == "failed"


def test_azure_devops_git_collects_pr_review_votes_and_date_window(monkeypatch):
    adapter = AzureDevOpsGitAdapter()
    requested = []

    def get_json(url, token):
        requested.append(url)
        return (
            {
                "value": [
                    {
                        "pullRequestId": 1,
                        "status": "completed",
                        "creationDate": "2025-12-31T23:59:00Z",
                    },
                    {
                        "pullRequestId": 2,
                        "status": "active",
                        "creationDate": "2026-01-01T12:00:00Z",
                        "reviewers": [
                            {"displayName": "Reviewer One", "vote": 10},
                            {"displayName": "Reviewer Two", "vote": -10},
                            {"displayName": "Reviewer Three", "vote": 5},
                        ],
                        "createdBy": {"displayName": "Author"},
                    },
                ]
            },
            "completed",
            None,
        )

    monkeypatch.setattr(adapter, "_get_json", get_json)
    result = adapter.collect(
        "org",
        "project",
        "repo",
        IntegrationConfig(
            "repo", datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 1, 23, 59, tzinfo=UTC)
        ),
        "token-never-output",
    )
    assert result.status == "completed"
    assert len(result.evidence) == 1
    evidence = result.evidence[0]
    assert evidence.identifier == "2"
    assert evidence.reviewers == ("Reviewer One", "Reviewer Three", "Reviewer Two")
    assert evidence.review_states == (
        "Reviewer One:approved",
        "Reviewer Three:approved_with_suggestions",
        "Reviewer Two:rejected",
    )
    assert "token-never-output" not in json.dumps(result.to_dict())
    assert "/org/project/_apis/git/repositories/repo/pullrequests?" in requested[0]
    assert "searchCriteria.status=all" in requested[0]


def test_azure_devops_git_handles_pagination_limit_and_api_failures(monkeypatch):
    adapter = AzureDevOpsGitAdapter()
    monkeypatch.setattr("codespyglass.integrations.azure_devops_git.MAX_PAGES", 1)
    monkeypatch.setattr("codespyglass.integrations.azure_devops_git.PAGE_SIZE", 1)
    monkeypatch.setattr(
        adapter,
        "_get_json",
        lambda *_args: (
            {"value": [{"pullRequestId": 1, "creationDate": "2026-01-01T00:00:00Z"}]},
            "completed",
            None,
        ),
    )
    result = adapter.collect("org", "project", "repo", IntegrationConfig("repo"), "secret")
    assert result.status == "partial"
    # The message names the cap in force (patched to one page here), not a fixed "20".
    assert result.message == (
        "Read 1 Azure DevOps pull request over 1 day (2026-01-01 to 2026-01-01); the provider "
        "did not report a total; stopped by the configured 1-page limit."
    )

    def urlopen(*_args, **_kwargs):
        raise urllib.error.HTTPError("https://dev.azure.com", 401, "secret error", {}, None)

    monkeypatch.setattr(
        "codespyglass.integrations.azure_devops_git.urllib.request.urlopen", urlopen
    )
    _, status, message = AzureDevOpsGitAdapter()._get_json(
        "https://dev.azure.com/org/project", "token"
    )
    assert status == "partial"
    assert "denied access" in message
    assert "secret" not in message


def test_azure_devops_git_advances_skip_pages(monkeypatch):
    adapter = AzureDevOpsGitAdapter()
    monkeypatch.setattr("codespyglass.integrations.azure_devops_git.PAGE_SIZE", 2)
    requested = []

    def get_json(url, _token):
        requested.append(url)
        rows = (
            [{"pullRequestId": index, "creationDate": "2026-01-01T00:00:00Z"} for index in range(2)]
            if len(requested) == 1
            else []
        )
        return {"value": rows}, "completed", None

    monkeypatch.setattr(adapter, "_get_json", get_json)
    result = adapter.collect("org", "project", "repo", IntegrationConfig("repo"), "token")
    assert result.status == "completed"
    assert len(result.evidence) == 2
    assert "%24skip=0" in requested[0]
    assert "%24skip=2" in requested[1]


def test_azure_devops_token_is_sent_only_in_authorization_header(monkeypatch):
    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _limit):
            return b'{"value": []}'

    def urlopen(request, timeout, context):
        captured["auth"] = request.get_header("Authorization")
        captured["url"] = request.full_url
        captured["timeout"] = timeout
        return Response()

    monkeypatch.setattr(
        "codespyglass.integrations.azure_devops_git.urllib.request.urlopen", urlopen
    )
    adapter = AzureDevOpsGitAdapter()
    _, status, _ = adapter._get_json("https://dev.azure.com/org/project", "private-token")
    assert status == "completed"
    assert captured["auth"] == "Basic " + base64.b64encode(b":private-token").decode()
    assert "private-token" not in captured["url"]
    assert captured["timeout"] == 15
