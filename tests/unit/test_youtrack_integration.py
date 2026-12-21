import json
import urllib.error
import urllib.parse
from datetime import UTC, datetime

from codespyglass.integrations.base import IntegrationConfig
from codespyglass.integrations.youtrack import YouTrackAdapter, collect_youtrack


def test_youtrack_is_opt_in_and_requires_safe_explicit_target():
    missing = collect_youtrack("https://youtrack.example.com", "PROJECT")
    assert missing.status == "skipped"
    assert "YOUTRACK_TOKEN" in missing.message

    invalid_project = collect_youtrack(
        "https://youtrack.example.com", "PROJECT or: other", token="secret"
    )
    assert invalid_project.status == "failed"
    assert "explicit YouTrack project key" in invalid_project.message


def test_youtrack_accepts_deployment_path_and_rejects_unsafe_urls():
    adapter = YouTrackAdapter("https://youtrack.example.com/youtrack/")
    assert adapter.base_url == "https://youtrack.example.com/youtrack/api"
    for value in (
        "http://youtrack.example.com",
        "https://user:password@youtrack.example.com",
        "https://youtrack.example.com?next=elsewhere",
        "https://youtrack.example.com/#fragment",
    ):
        try:
            YouTrackAdapter(value)
        except ValueError:
            pass
        else:
            raise AssertionError(f"unsafe site URL accepted: {value}")


def test_youtrack_queries_explicit_project_and_pages_bounded_fields(monkeypatch):
    adapter = YouTrackAdapter("https://youtrack.example.com/youtrack")
    urls = []

    def get_issues(url, _token):
        urls.append(url)
        if len(urls) == 1:
            return (
                [{"idReadable": f"PROJECT-{n}", "created": 1767225600000} for n in range(100)],
                "completed",
                None,
            )
        return [{"idReadable": "PROJECT-101", "created": 1767225600000}], "completed", None

    monkeypatch.setattr(adapter, "_get_issues", get_issues)
    result = adapter.collect("PROJECT", "secret-token", IntegrationConfig("PROJECT"))

    assert result.status == "completed"
    assert len(result.evidence) == 101
    first = urllib.parse.parse_qs(urllib.parse.urlsplit(urls[0]).query)
    second = urllib.parse.parse_qs(urllib.parse.urlsplit(urls[1]).query)
    assert first["query"] == ["project: {PROJECT}"]
    assert first["$top"] == ["100"]
    assert first["$skip"] == ["0"]
    assert second["$skip"] == ["100"]
    assert first["customFields"] == ["State"]
    assert "description" not in first["fields"][0]


def test_youtrack_filters_dates_extracts_state_and_omits_sensitive_issue_fields(monkeypatch):
    adapter = YouTrackAdapter("https://youtrack.example.com")
    created = int(datetime(2026, 1, 1, 12, tzinfo=UTC).timestamp() * 1000)
    rows = [
        {
            "idReadable": "PROJECT-1",
            "created": created,
            "updated": created + 1000,
            "customFields": [
                {"name": "Assignee", "value": {"name": "Private Person"}},
                {"name": "State", "value": {"name": "In Progress"}},
            ],
            "summary": "private summary",
        },
        {"idReadable": "PROJECT-2", "created": created - 1},
    ]
    monkeypatch.setattr(adapter, "_get_issues", lambda *_: (rows, "completed", None))
    result = adapter.collect(
        "PROJECT",
        "private-token",
        IntegrationConfig(
            "PROJECT",
            datetime(2026, 1, 1, 12, tzinfo=UTC),
            datetime(2026, 1, 1, 12, tzinfo=UTC),
        ),
    )
    serialized = json.dumps(result.to_dict())
    assert result.status == "completed"
    assert [item.identifier for item in result.evidence] == ["PROJECT-1"]
    assert result.evidence[0].state == "In Progress"
    assert result.evidence[0].created_at == "2026-01-01T12:00:00Z"
    assert "Private Person" not in serialized
    assert "private summary" not in serialized
    assert "private-token" not in serialized


def test_youtrack_http_errors_and_oversized_responses_are_sanitized(monkeypatch):
    def denied(*_args, **_kwargs):
        raise urllib.error.HTTPError("https://example", 403, "private body", {}, None)

    monkeypatch.setattr("codespyglass.integrations.youtrack.urllib.request.urlopen", denied)
    _, status, message = YouTrackAdapter("https://youtrack.example.com")._get_issues(
        "https://youtrack.example.com/api/issues", "super-secret"
    )
    assert status == "partial"
    assert "denied access" in message
    assert "private body" not in message
    assert "super-secret" not in message

    class LargeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, limit):
            return b"x" * limit

    monkeypatch.setattr(
        "codespyglass.integrations.youtrack.urllib.request.urlopen",
        lambda *_args, **_kwargs: LargeResponse(),
    )
    _, status, message = YouTrackAdapter("https://youtrack.example.com")._get_issues(
        "https://youtrack.example.com/api/issues", "secret"
    )
    assert status == "partial"
    assert "size limit" in message


def test_youtrack_authentication_uses_bearer_header_and_page_limit(monkeypatch):
    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _limit):
            return b"[]"

    def success(request, timeout, context):
        captured["authorization"] = request.get_header("Authorization")
        captured["url"] = request.full_url
        captured["timeout"] = timeout
        return Response()

    monkeypatch.setattr("codespyglass.integrations.youtrack.urllib.request.urlopen", success)
    _, status, _ = YouTrackAdapter("https://youtrack.example.com")._get_issues(
        "https://youtrack.example.com/api/issues", "private-token"
    )
    assert status == "completed"
    assert captured["authorization"] == "Bearer private-token"
    assert "private-token" not in captured["url"]
    assert captured["timeout"] == 15

    adapter = YouTrackAdapter("https://youtrack.example.com")
    monkeypatch.setattr("codespyglass.integrations.youtrack.MAX_PAGES", 1)
    monkeypatch.setattr(
        adapter,
        "_get_issues",
        lambda *_: (
            [{"idReadable": f"PROJECT-{n}", "created": 1767225600000} for n in range(100)],
            "completed",
            None,
        ),
    )
    result = adapter.collect("PROJECT", "secret", IntegrationConfig("PROJECT"))
    assert result.status == "partial"
    # The message names the cap in force (patched to one page here), not a fixed "20".
    assert result.message == (
        "Read 100 YouTrack issues; the provider did not report a total; stopped by the "
        "configured 1-page limit."
    )
