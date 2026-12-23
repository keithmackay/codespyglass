import json
import urllib.error
import urllib.parse
from datetime import UTC, datetime

from codespyglass.integrations.azure_devops_tfvc import (
    AzureDevOpsTfvcAdapter,
    collect_azure_devops_tfvc,
)
from codespyglass.integrations.base import IntegrationConfig


def test_tfvc_is_opt_in_and_validates_explicit_scope_and_host(monkeypatch):
    monkeypatch.delenv("ADO_TOKEN", raising=False)
    missing = collect_azure_devops_tfvc("org", "project")
    assert missing.status == "skipped"
    assert "ADO_TOKEN" in missing.message

    invalid = collect_azure_devops_tfvc("org/path", "project", token="secret")
    assert invalid.status == "failed"
    assert "separate values" in invalid.message

    for host in (
        "http://server.example/tfs/DefaultCollection",
        "https://user:secret@server.example/collection",
        "https://server.example/collection?api-version=7.1",
        "https://server.example/collection#fragment",
    ):
        result = collect_azure_devops_tfvc("", "project", token="secret", host=host)
        assert result.status == "failed"
        assert "HTTPS" in result.message


def test_tfvc_collects_changeset_ids_with_project_scope_and_date_window(monkeypatch):
    adapter = AzureDevOpsTfvcAdapter()
    requests = []

    def get_json(url, _token):
        requests.append(url)
        if len(requests) == 1:
            rows = [
                {"changesetId": 1, "createdDate": "2025-12-31T23:59:59Z"},
                {
                    "changesetId": 2,
                    "createdDate": "2026-01-01T00:00:00Z",
                    "author": {"uniqueName": "private@example.com"},
                    "comment": "private check-in comment",
                },
                *[{"changesetId": n, "createdDate": "2026-01-01T12:00:00Z"} for n in range(3, 101)],
            ]
            return (
                {"value": rows},
                "completed",
                None,
            )
        return (
            {"value": [{"changesetId": 101, "createdDate": "2026-01-01T23:59:59Z"}]},
            "completed",
            None,
        )

    monkeypatch.setattr(adapter, "_get_json", get_json)
    result = adapter.collect(
        "org",
        "My Project",
        IntegrationConfig(
            "org/My Project",
            datetime(2026, 1, 1, tzinfo=UTC),
            datetime(2026, 1, 1, 23, 59, 59, tzinfo=UTC),
        ),
        "top-secret",
    )

    assert result.status == "completed"
    assert len(result.evidence) == 100
    assert result.evidence[0].identifier == "2"
    assert result.evidence[-1].identifier == "101"
    serialized = json.dumps(result.to_dict())
    assert "private@example.com" not in serialized
    assert "private check-in comment" not in serialized
    assert "top-secret" not in serialized
    first = urllib.parse.parse_qs(urllib.parse.urlsplit(requests[0]).query)
    second = urllib.parse.parse_qs(urllib.parse.urlsplit(requests[1]).query)
    assert "/org/My%20Project/_apis/tfvc/changesets" in requests[0]
    assert first["$top"] == ["100"]
    assert first["$skip"] == ["0"]
    assert first["searchCriteria.fromDate"] == ["2026-01-01T00:00:00Z"]
    assert second["$skip"] == ["100"]


def test_tfvc_supports_server_collection_base_url(monkeypatch):
    adapter = AzureDevOpsTfvcAdapter()
    requested = []
    monkeypatch.setattr(
        adapter,
        "_get_json",
        lambda url, _token: (requested.append(url) or {"value": []}, "completed", None),
    )
    result = adapter.collect(
        "",
        "project",
        IntegrationConfig("project"),
        "secret",
        host="https://tfs.example.com/tfs/DefaultCollection/",
    )
    assert result.status == "completed"
    assert requested[0].startswith(
        "https://tfs.example.com/tfs/DefaultCollection/project/_apis/tfvc/changesets?"
    )


def test_tfvc_http_errors_and_authorization_are_sanitized(monkeypatch):
    def denied(*_args, **_kwargs):
        raise urllib.error.HTTPError("https://example", 403, "private response", {}, None)

    monkeypatch.setattr(
        "codespyglass.integrations.azure_devops_tfvc.urllib.request.urlopen", denied
    )
    _, status, message = AzureDevOpsTfvcAdapter()._get_json(
        "https://dev.azure.com/org/project/_apis/tfvc/changesets", "private-token"
    )
    assert status == "partial"
    assert "Code (read)" in message
    assert "private response" not in message
    assert "private-token" not in message

    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _limit):
            return b'{"value": []}'

    def success(request, timeout, context):
        captured["authorization"] = request.get_header("Authorization")
        captured["url"] = request.full_url
        captured["timeout"] = timeout
        return Response()

    monkeypatch.setattr(
        "codespyglass.integrations.azure_devops_tfvc.urllib.request.urlopen", success
    )
    _, status, _ = AzureDevOpsTfvcAdapter()._get_json(
        "https://dev.azure.com/org/project/_apis/tfvc/changesets", "pat-value"
    )
    assert status == "completed"
    assert captured["authorization"].startswith("Basic ")
    assert "pat-value" not in captured["url"]
    assert captured["timeout"] == 15


def test_tfvc_reports_pagination_limit(monkeypatch):
    adapter = AzureDevOpsTfvcAdapter()
    monkeypatch.setattr("codespyglass.integrations.azure_devops_tfvc.MAX_PAGES", 1)
    monkeypatch.setattr(
        adapter,
        "_get_json",
        lambda *_: (
            {
                "value": [
                    {"changesetId": n, "createdDate": "2026-01-01T00:00:00Z"} for n in range(100)
                ]
            },
            "completed",
            None,
        ),
    )
    result = adapter.collect("org", "project", IntegrationConfig("project"), "secret")
    assert result.status == "partial"
    # The message names the cap in force (patched to one page here), not a fixed "20".
    assert result.message == (
        "Read 100 TFVC changesets over 1 day (2026-01-01 to 2026-01-01); the provider did not "
        "report a total; stopped by the configured 1-page limit."
    )
