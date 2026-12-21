import json
import urllib.error
import urllib.parse
from datetime import UTC, datetime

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
    # The message names the cap in force (patched to one page here), not a fixed "20".
    assert limited.message == (
        "Read 1 Bitbucket pull request; the provider did not report a total; stopped by the "
        "configured 1-page limit."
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
