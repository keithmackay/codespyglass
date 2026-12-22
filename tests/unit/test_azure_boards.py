import base64
import json
import urllib.error
import urllib.parse
from datetime import UTC, datetime

from codespyglass.integrations.azure_boards import AzureBoardsAdapter, collect_azure_boards
from codespyglass.integrations.base import IntegrationConfig


def test_azure_boards_is_opt_in_and_validates_scope(monkeypatch):
    monkeypatch.delenv("ADO_TOKEN", raising=False)
    result = collect_azure_boards("org", "project", token=None)
    assert result.status == "skipped"
    assert "ADO_TOKEN" in result.message
    assert "Work Items (read)" in result.message

    invalid = AzureBoardsAdapter().collect(
        "org/path", "project", IntegrationConfig("project"), "secret"
    )
    assert invalid.status == "failed"


def test_azure_boards_runs_project_and_date_scoped_wiql_then_redacted_field_gets(monkeypatch):
    adapter = AzureBoardsAdapter()
    calls = []

    def request_json(url, token, method="GET", body=None):
        calls.append((url, method, body))
        if method == "POST":
            return {"workItems": [{"id": 11}, {"id": 12}]}, "completed", None
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        ids = [int(value) for value in query["ids"][0].split(",")]
        return (
            {
                "value": [
                    {
                        "id": identifier,
                        "fields": {
                            "System.WorkItemType": "Bug",
                            "System.State": "Active",
                            "System.CreatedDate": "2026-02-01T10:00:00Z",
                            "System.ChangedDate": "2026-02-02T12:00:00Z",
                            "System.Title": "must never be selected",
                        },
                    }
                    for identifier in ids
                ]
            },
            "completed",
            None,
        )

    monkeypatch.setattr(adapter, "_request_json", request_json)
    result = adapter.collect(
        "org",
        "project",
        IntegrationConfig(
            "project", datetime(2026, 2, 1, tzinfo=UTC), datetime(2026, 2, 2, 23, 59, tzinfo=UTC)
        ),
        "token-never-output",
    )
    assert result.status == "completed"
    assert [(item.kind, item.identifier, item.state, item.detail) for item in result.evidence] == [
        ("work_item", "11", "Active", "type=Bug"),
        ("work_item", "12", "Active", "type=Bug"),
    ]
    assert calls[0][1] == "POST"
    assert "[System.TeamProject] = 'project'" in calls[0][2]["query"]
    assert "System.CreatedDate" in calls[0][2]["query"]
    assert (
        "System.Title"
        not in urllib.parse.parse_qs(urllib.parse.urlsplit(calls[1][0]).query)["fields"][0]
    )
    assert "token-never-output" not in json.dumps(result.to_dict())


def test_azure_boards_batches_work_items_and_marks_cap_partial(monkeypatch):
    adapter = AzureBoardsAdapter()
    monkeypatch.setattr("codespyglass.integrations.azure_boards.MAX_WORK_ITEMS", 201)
    batch_sizes = []

    def request_json(_url, _token, method="GET", body=None):
        if method == "POST":
            return {"workItems": [{"id": index} for index in range(1, 202)]}, "completed", None
        ids_text = urllib.parse.parse_qs(urllib.parse.urlsplit(_url).query)["ids"][0]
        ids = [int(value) for value in ids_text.split(",")]
        batch_sizes.append(len(ids))
        return {"value": []}, "completed", None

    monkeypatch.setattr(adapter, "_request_json", request_json)
    # The cap now applies per WIQL date slice, halved down to one day; a one-day window is a
    # single smallest slice, so it stays above the cap and is read once, in two batches.
    day = IntegrationConfig(
        "project", datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 1, 23, 59, tzinfo=UTC)
    )
    result = adapter.collect("org", "project", day, "secret")
    assert result.status == "partial"
    assert batch_sizes == [200, 1]
    assert "result cap" in result.message


def test_azure_boards_marks_missing_batched_items_partial(monkeypatch):
    adapter = AzureBoardsAdapter()

    def request_json(_url, _token, method="GET", body=None):
        if method == "POST":
            return {"workItems": [{"id": 11}, {"id": 12}]}, "completed", None
        return (
            {
                "value": [
                    {
                        "id": 11,
                        "fields": {
                            "System.CreatedDate": "2026-01-01T00:00:00Z",
                            "System.State": "New",
                        },
                    }
                ]
            },
            "completed",
            None,
        )

    monkeypatch.setattr(adapter, "_request_json", request_json)
    result = adapter.collect("org", "project", IntegrationConfig("project"), "secret")
    assert result.status == "partial"
    assert len(result.evidence) == 1


def test_azure_boards_http_error_and_token_transport_are_sanitized(monkeypatch):
    def urlopen(*_args, **_kwargs):
        raise urllib.error.HTTPError("https://dev.azure.com", 403, "private error body", {}, None)

    monkeypatch.setattr("codespyglass.integrations.azure_boards.urllib.request.urlopen", urlopen)
    _, status, message = AzureBoardsAdapter()._request_json(
        "https://dev.azure.com/org/project", "private-token"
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
            return b'{"workItems": []}'

    def successful_request(request, timeout, context):
        captured["authorization"] = request.get_header("Authorization")
        captured["url"] = request.full_url
        captured["method"] = request.get_method()
        captured["body"] = request.data
        captured["timeout"] = timeout
        return Response()

    monkeypatch.setattr(
        "codespyglass.integrations.azure_boards.urllib.request.urlopen", successful_request
    )
    _, status, _ = AzureBoardsAdapter()._request_json(
        "https://dev.azure.com/org/project",
        "private-token",
        method="POST",
        body={"query": "SELECT"},
    )
    assert status == "completed"
    assert captured["authorization"] == "Basic " + base64.b64encode(b":private-token").decode()
    assert "private-token" not in captured["url"]
    assert captured["method"] == "POST"
    assert captured["timeout"] == 15
