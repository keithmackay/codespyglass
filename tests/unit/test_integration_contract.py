"""Shared safety contract checks for hosted-service HTTP error handling."""

import ssl
import urllib.error

import pytest

from codespyglass import network_tls
from codespyglass.integrations.azure_boards import AzureBoardsAdapter
from codespyglass.integrations.azure_devops_git import AzureDevOpsGitAdapter
from codespyglass.integrations.azure_devops_tfvc import AzureDevOpsTfvcAdapter
from codespyglass.integrations.bitbucket import BitbucketCloudAdapter
from codespyglass.integrations.github import GitHubAdapter
from codespyglass.integrations.gitlab import GitLabAdapter
from codespyglass.integrations.jira import JiraCloudAdapter
from codespyglass.integrations.youtrack import YouTrackAdapter

PROVIDERS = [
    (
        "codespyglass.integrations.github",
        lambda: GitHubAdapter()._collect_endpoint("owner/repo", "pulls", "secret-token"),
    ),
    (
        "codespyglass.integrations.gitlab",
        lambda: GitLabAdapter()._get_json(
            "https://gitlab.com/api/v4/projects/1/issues", "secret-token"
        ),
    ),
    (
        "codespyglass.integrations.jira",
        lambda: JiraCloudAdapter("https://example.atlassian.net")._get_json(
            "https://example.atlassian.net/rest/api/3/search/jql",
            "user@example.com",
            "secret-token",
        ),
    ),
    (
        "codespyglass.integrations.bitbucket",
        lambda: BitbucketCloudAdapter()._get_json(
            "https://api.bitbucket.org/2.0/repositories/workspace/repo/pullrequests",
            "secret-token",
        ),
    ),
    (
        "codespyglass.integrations.azure_devops_git",
        lambda: AzureDevOpsGitAdapter()._get_json(
            "https://dev.azure.com/org/project", "secret-token"
        ),
    ),
    (
        "codespyglass.integrations.azure_boards",
        lambda: AzureBoardsAdapter()._request_json(
            "https://dev.azure.com/org/project", "secret-token"
        ),
    ),
    (
        "codespyglass.integrations.azure_devops_tfvc",
        lambda: AzureDevOpsTfvcAdapter()._get_json(
            "https://dev.azure.com/org/project", "secret-token"
        ),
    ),
    (
        "codespyglass.integrations.youtrack",
        lambda: YouTrackAdapter("https://youtrack.example.com")._get_issues(
            "https://youtrack.example.com/api/issues", "secret-token"
        ),
    ),
]
PROVIDER_IDS = (
    "github",
    "gitlab",
    "jira",
    "bitbucket",
    "azure-git",
    "azure-boards",
    "tfvc",
    "youtrack",
)


@pytest.mark.parametrize(("module", "invoke"), PROVIDERS, ids=PROVIDER_IDS)
@pytest.mark.parametrize(
    ("status_code", "expected"),
    [(429, "rate limit"), (404, "not found")],
    ids=("rate-limited", "inaccessible-resource"),
)
def test_provider_http_failures_are_partial_sanitized_and_token_free(
    module, invoke, status_code, expected, monkeypatch
):
    def fail(*_args, **_kwargs):
        raise urllib.error.HTTPError(
            "https://provider.example/private", status_code, "secret response body", {}, None
        )

    monkeypatch.setattr(f"{module}.urllib.request.urlopen", fail)
    result = invoke()
    _, status, message = result
    assert status == "partial"
    assert expected in message.casefold()
    assert "secret" not in message.casefold()


@pytest.mark.parametrize(("module", "invoke"), PROVIDERS, ids=PROVIDER_IDS)
def test_provider_requests_use_system_roots_and_name_certificate_failures(
    module, invoke, monkeypatch
):
    seen = {}

    def fail(request, timeout, context):
        seen["context"] = context
        raise urllib.error.URLError(
            ssl.SSLCertVerificationError(1, "certificate verify failed: secret.example")
        )

    monkeypatch.setattr(f"{module}.urllib.request.urlopen", fail)
    _, status, message = invoke()
    assert isinstance(seen["context"], ssl.SSLContext)
    assert status == "partial"
    assert "tls certificate could not be verified" in message.casefold()
    assert "timed out" not in message
    assert "secret" not in message.casefold()


@pytest.mark.parametrize(("module", "invoke"), PROVIDERS, ids=PROVIDER_IDS)
def test_provider_timeouts_stay_timeouts(module, invoke, monkeypatch):
    def fail(*_args, **_kwargs):
        raise TimeoutError("secret")

    monkeypatch.setattr(f"{module}.urllib.request.urlopen", fail)
    _, status, message = invoke()
    assert status == "partial"
    assert "failed or timed out" in message


@pytest.mark.parametrize(("module", "invoke"), PROVIDERS, ids=PROVIDER_IDS)
def test_provider_handshake_failure_is_retried_to_the_cap_then_named(module, invoke, monkeypatch):
    calls = []

    def fail(request, timeout, context):
        calls.append(request.get_method())
        raise urllib.error.URLError(ssl.SSLError(1, "secret handshake failure"))

    sleeps = []
    monkeypatch.setattr(f"{module}.urllib.request.urlopen", fail)
    monkeypatch.setattr("codespyglass.network_tls._sleep", sleeps.append)
    _, status, message = invoke()
    attempts = network_tls.MAX_ATTEMPTS
    assert len(calls) == attempts and len(sleeps) == attempts - 1
    assert status == "partial"
    assert "tls handshake" in message.casefold()
    assert f"after {attempts} attempts" in message
    assert "secret" not in message.casefold()
