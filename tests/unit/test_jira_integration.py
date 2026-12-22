import base64
import json
import urllib.error
from datetime import UTC, datetime

from codespyglass.integrations.base import IntegrationConfig
from codespyglass.integrations.jira import JiraCloudAdapter, collect_jira_cloud


def test_jira_is_opt_in_and_requires_explicit_cloud_site_and_project():
    missing = collect_jira_cloud("https://example.atlassian.net", "PROJ")
    assert missing.status == "skipped"
    assert "JIRA_EMAIL" in missing.message
    assert "JIRA_API_TOKEN" in missing.message

    invalid_project = JiraCloudAdapter("https://example.atlassian.net").collect(
        "PROJ OR project is not EMPTY", "person@example.com", "secret", IntegrationConfig("x")
    )
    assert invalid_project.status == "failed"
    assert "explicit Jira project key" in invalid_project.message

    invalid_site = collect_jira_cloud(
        "http://example.atlassian.net/path", "PROJ", "", "", "email", "token"
    )
    assert invalid_site.status == "failed"
    assert "HTTPS origin" in invalid_site.message


def test_jira_collects_selected_issue_fields_and_follows_continuation(monkeypatch):
    adapter = JiraCloudAdapter("https://example.atlassian.net")
    requests = []
    counts = []

    def get_json(url, email, token, body=None):
        if body is not None:  # the approximate count asked before the slice is read
            counts.append(body["jql"])
            return {"count": 2}, "completed", None
        requests.append(url)
        if len(requests) == 1:
            return (
                {
                    "issues": [
                        {
                            "key": "PROJ-1",
                            "fields": {
                                "created": "2025-12-31T23:59:59.000+0000",
                                "updated": "2026-01-01T12:00:00.000+0000",
                                "status": {"name": "Done"},
                                "issuetype": {"name": "Bug"},
                            },
                        },
                        {
                            "key": "PROJ-2",
                            "fields": {
                                "created": "2026-01-01T12:00:00.000+0000",
                                "updated": "2026-01-02T12:00:00.000+0000",
                                "status": {"name": "In Progress"},
                                "issuetype": {"name": "Task"},
                                "summary": "must not be serialized",
                            },
                        },
                    ],
                    "nextPageToken": "page-token-2",
                },
                "completed",
                None,
            )
        return (
            {
                "issues": [
                    {
                        "key": "PROJ-3",
                        "fields": {
                            "created": "2026-01-01T16:00:00.000+0000",
                            "status": {"name": "Open"},
                            "issuetype": {"name": "Story"},
                        },
                    }
                ]
            },
            "completed",
            None,
        )

    monkeypatch.setattr(adapter, "_get_json", get_json)
    result = adapter.collect(
        "PROJ",
        "analyst@example.com",
        "never-output-this-token",
        IntegrationConfig(
            "PROJ", datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 1, 23, 59, 59, tzinfo=UTC)
        ),
    )
    assert result.status == "completed"
    assert [record.identifier for record in result.evidence] == ["PROJ-2", "PROJ-3"]
    assert result.evidence[0].state == "In Progress"
    assert result.evidence[0].detail == "type=Task"
    assert len(requests) == 2
    first_query = requests[0].split("?", 1)[1]
    query = __import__("urllib.parse", fromlist=["parse_qs"]).parse_qs(first_query)
    assert 'project = "PROJ"' in query["jql"][0]
    # The window's bounds as epoch milliseconds (exact and time-zone free): 2026-01-01
    # 00:00:00 UTC up to and including 23:59:59 UTC (to 23:59:59.001, excluded).
    assert "created >= 1767225600000" in query["jql"][0]
    assert "created < 1767311999001" in query["jql"][0]
    assert query["jql"][0].endswith(" ORDER BY created DESC")
    assert counts == [query["jql"][0].removesuffix(" ORDER BY created DESC")]
    assert query["fields"] == ["created,updated,status,issuetype"]
    assert "page-token-2" in requests[1]
    assert "never-output-this-token" not in json.dumps(result.to_dict())


def test_jira_marks_api_failures_and_page_limit_partial(monkeypatch):
    adapter = JiraCloudAdapter("https://example.atlassian.net")
    monkeypatch.setattr("codespyglass.integrations.jira.MAX_PAGES", 1)
    monkeypatch.setattr(
        adapter,
        "_get_json",
        lambda *_args: ({"issues": [], "nextPageToken": "more"}, "completed", None),
    )
    result = adapter.collect("PROJ", "email", "secret", IntegrationConfig("PROJ"))
    assert result.status == "partial"
    # The message names the cap in force (patched to one page here), not a fixed "20".
    assert result.message == "No Jira issues were read; stopped by the configured 1-page limit."
    assert result.coverage[0]["stop"] == "page_cap" and result.coverage[0]["limit"] == 1

    def urlopen(*_args, **_kwargs):
        raise urllib.error.HTTPError(
            "https://example.atlassian.net", 403, "secret response", {}, None
        )

    monkeypatch.setattr("codespyglass.integrations.jira.urllib.request.urlopen", urlopen)
    _, status, message = JiraCloudAdapter("https://example.atlassian.net")._get_json(
        "https://example.atlassian.net/rest/api/3/search/jql", "email", "private-token"
    )
    assert status == "partial"
    assert "denied access" in message
    assert "secret" not in message


def test_jira_credentials_are_only_in_authorization_header(monkeypatch):
    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _limit):
            return b'{"issues": []}'

    def urlopen(request, timeout, context):
        captured["authorization"] = request.get_header("Authorization")
        captured["url"] = request.full_url
        captured["timeout"] = timeout
        return Response()

    monkeypatch.setattr("codespyglass.integrations.jira.urllib.request.urlopen", urlopen)
    _, status, _ = JiraCloudAdapter("https://example.atlassian.net")._get_json(
        "https://example.atlassian.net/rest/api/3/search/jql", "person@example.com", "private-token"
    )
    assert status == "completed"
    assert (
        captured["authorization"]
        == "Basic " + base64.b64encode(b"person@example.com:private-token").decode()
    )
    assert "private-token" not in captured["url"]
    assert captured["timeout"] == 15
