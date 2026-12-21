"""Zendesk Support adapter: routes, throttling, budgets, coverage, CLI and privacy.

Every test uses a fake transport, clock and sleeper: no network and no real sleeping.
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import secrets
import ssl
import urllib.error
import urllib.parse
from datetime import UTC, datetime, timedelta
from email.message import Message
from typing import Self

import pytest

from codespyglass import cli
from codespyglass.credential_prompts import run_credentials_command
from codespyglass.env_file import ALLOWED_KEYS, env_file_path, parse_env_text, save_credential
from codespyglass.hosted_budget import Budget
from codespyglass.integrations import zendesk
from codespyglass.integrations.base import IntegrationConfig
from codespyglass.integrations.zendesk import ZendeskAdapter, collect_zendesk, zendesk_host

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
SINCE = datetime(2026, 12, 1, tzinfo=UTC)
UNTIL = datetime(2026, 12, 10, 23, 59, 59, 999999, tzinfo=UTC)
EMAIL = "agent@example.test"


def _secret(prefix: str) -> str:
    """A secret-looking value built at test time, so no literal lives in the source."""
    return prefix + secrets.token_hex(12)


class FakeResponse:
    def __init__(self, body: bytes, headers: dict[str, str] | None = None):
        self._body = body
        self.headers = Message()
        for name, value in (headers or {}).items():
            self.headers[name] = value

    def read(self, limit: int = -1) -> bytes:
        return self._body if limit < 0 else self._body[:limit]

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


def _http_error(url: str, code: int, headers: dict[str, str] | None = None):
    message = Message()
    for name, value in (headers or {}).items():
        message[name] = value
    return urllib.error.HTTPError(url, code, "planted body text", message, io.BytesIO(b"x"))


class FakeZendesk:
    """A small in-memory Zendesk: search count, search, show_many and the cursor export."""

    def __init__(self, tickets, metrics=None, *, pii: dict[str, str] | None = None):
        self.tickets = tickets
        self.metrics = metrics or {}
        self.pii = pii or {}
        self.calls: list[str] = []
        self.headers: list[dict[str, str]] = []
        self.failures: dict[str, list[object]] = {}
        self.success_headers: dict[str, list[dict[str, str]]] = {}

    # -- request routing ------------------------------------------------------------------
    def __call__(self, request, *, timeout, read_only=False):
        url = request.full_url
        self.calls.append(url)
        self.headers.append(dict(request.header_items()))
        assert request.get_method() == "GET"
        parsed = urllib.parse.urlsplit(url)
        assert parsed.scheme == "https" and parsed.hostname.endswith(".zendesk.com")
        query = dict(urllib.parse.parse_qsl(parsed.query))
        path = parsed.path
        queued = self.failures.get(path)
        if queued:
            failure = queued.pop(0)
            if isinstance(failure, BaseException):
                raise failure
            if isinstance(failure, bytes):
                return FakeResponse(failure)
            return FakeResponse(json.dumps(failure).encode())
        extra = self.success_headers.get(path)
        headers = extra.pop(0) if extra else {}
        if path == "/api/v2/search/count":
            return self._json({"count": len(self._matching(query["query"]))}, headers)
        if path == "/api/v2/search":
            return self._search(query, headers)
        if path == "/api/v2/tickets/show_many":
            wanted = [int(value) for value in query["ids"].split(",")]
            rows = [t for t in self.tickets if isinstance(t, dict) and t.get("id") in wanted]
            return self._json(self._with_metrics(rows, query.get("include")), headers)
        if path == "/api/v2/incremental/tickets/cursor":
            return self._export(query, headers)
        raise AssertionError(f"unexpected path {path}")

    def _json(self, payload, headers=None):
        return FakeResponse(json.dumps(payload).encode(), headers)

    def _matching(self, text):
        start = stop = None
        for term in text.split():
            if term.startswith("created>="):
                start = datetime.fromisoformat(term.removeprefix("created>="))
            elif term.startswith("created<"):
                stop = datetime.fromisoformat(term.removeprefix("created<"))
        assert text.startswith("type:ticket ")
        rows = []
        for ticket in self.tickets:
            try:
                created = datetime.fromisoformat(ticket["created_at"])
            except (TypeError, KeyError, ValueError):
                continue
            if (start is None or created >= start) and (stop is None or created < stop):
                rows.append(ticket)
        return sorted(rows, key=lambda row: row["created_at"], reverse=True)

    def _search(self, query, headers):
        rows = self._matching(query["query"])
        size, page = int(query["per_page"]), int(query["page"])
        assert size <= 100 and page * size <= 1000, "Search refuses results past 1,000"
        assert query["sort_by"] == "created_at" and query["sort_order"] == "desc"
        chunk = rows[(page - 1) * size : page * size]
        more = page * size < len(rows)
        results = [
            {"id": row["id"], "result_type": "ticket", "subject": row.get("subject")}
            for row in chunk
        ]
        payload = {
            "count": len(rows),
            "results": results,
            "next_page": "https://x" if more else None,
        }
        return self._json(payload, headers)

    def _with_metrics(self, rows, include):
        payload = {"tickets": rows}
        if include == "metric_sets":
            payload["metric_sets"] = [
                {**self.metrics[row["id"]], "ticket_id": row["id"]}
                for row in rows
                if isinstance(row, dict)
                and isinstance(row.get("id"), int)
                and row["id"] in self.metrics
            ]
        payload["users"] = [{"name": value, "email": value} for value in self.pii.values()]
        return payload

    def _export(self, query, headers):
        size = int(query["per_page"])
        if "cursor" in query:
            index = int(query["cursor"].removeprefix("cur-"))
        else:
            start = datetime.fromtimestamp(int(query["start_time"]), UTC)
            assert query["exclude_deleted"] == "true"
            index = 0
            self.export_start = start
        ordered = sorted(
            self.tickets,
            key=lambda row: (
                str(row.get("updated_at", row.get("created_at"))) if isinstance(row, dict) else ""
            ),
        )
        chunk = ordered[index : index + size]
        following = index + size
        payload = self._with_metrics(chunk, query.get("include"))
        payload["after_cursor"] = f"cur-{following}"
        payload["end_of_stream"] = following >= len(ordered)
        return self._json(payload, headers)


def _ticket(identifier, created, status="open", **extra):
    return {
        "id": identifier,
        "created_at": created.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "updated_at": (created + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": status,
        **extra,
    }


def _metric(reply=None, first=None, full=None, reopens=0, solved_at=None):
    return {
        "reply_time_in_minutes": {"calendar": reply, "business": 1},
        "first_resolution_time_in_minutes": {"calendar": first, "business": 1},
        "full_resolution_time_in_minutes": {"calendar": full, "business": 1},
        "reopens": reopens,
        "replies": 3,
        "solved_at": solved_at,
    }


def _adapter(fake, monkeypatch, *, route="auto", sleeps=None, clock=None):
    monkeypatch.setattr(zendesk, "urlopen_verified", fake)
    return ZendeskAdapter(
        sleep=(sleeps.append if sleeps is not None else lambda _s: None),
        clock=clock or (lambda: 0.0),
        now=lambda: NOW,
        route=route,
    )


def _details(result):
    return {
        item.identifier: dict(part.split("=", 1) for part in item.detail.split("; "))
        for item in result.evidence
    }


def _config(**extra):
    return IntegrationConfig("acme", since=SINCE, until=UNTIL, **extra)


def _small_account():
    day = SINCE
    tickets = [
        _ticket(101, day + timedelta(days=1), "solved"),
        _ticket(102, day + timedelta(days=2), "closed"),
        _ticket(103, day + timedelta(days=3), "open"),
        _ticket(104, day + timedelta(days=4), "pending"),
        _ticket(105, day + timedelta(days=5), "new"),
        _ticket(99, day - timedelta(days=3), "open"),  # before the window
        _ticket(106, UNTIL + timedelta(hours=2), "open"),  # after the window
    ]
    metrics = {
        101: _metric(10, 60, 120, 0, "2026-12-02T03:00:00Z"),
        102: _metric(30, 90, 600, 2, "2026-12-03T10:00:00Z"),
        103: _metric(50, None, None, 0),
        104: _metric(None, None, None, 1),
    }
    return tickets, metrics


# --------------------------------------------------------------------------------------
# Validation before any request
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "subdomain",
    [
        "",
        "acme.evil.example",
        "https://acme.zendesk.com",
        "acme/../x",
        "-acme",
        "acme-",
        "ac me",
        "acme@evil",
        "a" * 64,
        "acme.zendesk.com",
        "ácme",
    ],
)
def test_bad_subdomain_is_rejected_before_any_request(subdomain, monkeypatch):
    fake = FakeZendesk([])
    adapter = _adapter(fake, monkeypatch)
    result = adapter.collect(subdomain, EMAIL, _secret("tok"), _config())
    assert result.status == "failed"
    assert "subdomain" in result.message
    assert fake.calls == []
    assert result.coverage[0]["state"] == "unavailable"


def test_subdomain_is_one_lowercased_host_label():
    assert zendesk_host("Acme") == "acme.zendesk.com"
    assert zendesk_host("acme-support2") == "acme-support2.zendesk.com"
    assert zendesk_host("acme.") is None


def test_missing_credentials_skip_without_requests_and_invalid_email_fails(monkeypatch):
    fake = FakeZendesk([])
    adapter = _adapter(fake, monkeypatch)
    skipped = adapter.collect("acme", None, _secret("tok"), _config())
    assert skipped.status == "skipped"
    assert "ZENDESK_API_TOKEN" in skipped.message and "--email" in skipped.message
    assert adapter.collect("acme", EMAIL, None, _config()).status == "skipped"
    planted = "not an email " + _secret("x")
    invalid = adapter.collect("acme", planted, _secret("tok"), _config())
    assert invalid.status == "failed" and planted not in invalid.message
    reversed_window = IntegrationConfig("acme", since=UNTIL, until=SINCE)
    assert adapter.collect("acme", EMAIL, _secret("t"), reversed_window).status == "failed"
    assert fake.calls == []


def test_collect_zendesk_reads_token_and_email_from_credentials(monkeypatch):
    token = _secret("zdtok")
    monkeypatch.setenv("ZENDESK_API_TOKEN", token)
    monkeypatch.setenv("ZENDESK_EMAIL", EMAIL)
    tickets, metrics = _small_account()
    fake = FakeZendesk(tickets, metrics)
    monkeypatch.setattr(zendesk, "urlopen_verified", fake)
    result = collect_zendesk("acme", since=SINCE, until=UNTIL)
    assert result.status == "completed"
    expected = base64.b64encode(f"{EMAIL}/token:{token}".encode()).decode()
    assert all(headers["Authorization"] == f"Basic {expected}" for headers in fake.headers)
    assert all(token not in url and EMAIL not in url for url in fake.calls)
    assert token not in json.dumps(result.to_dict())


# --------------------------------------------------------------------------------------
# Routes and aggregates
# --------------------------------------------------------------------------------------


def test_small_window_reads_search_and_reports_only_aggregates(monkeypatch):
    tickets, metrics = _small_account()
    fake = FakeZendesk(tickets, metrics)
    result = _adapter(fake, monkeypatch).collect("acme", EMAIL, _secret("t"), _config())
    assert result.status == "completed", result.message
    assert result.target == "acme"
    paths = [urllib.parse.urlsplit(url).path for url in fake.calls]
    assert paths == ["/api/v2/search/count", "/api/v2/search", "/api/v2/tickets/show_many"]
    assert all(url.startswith("https://acme.zendesk.com/") for url in fake.calls)
    details = _details(result)
    assert details["tickets"] == {
        "created": "5",
        "created_per_week": "3.5",
        "solved": "2",
        "solved_share_pct": "40.0",
        "solved_in_window": "2",
        "solved_per_week": "1.4",
        "reopened": "2",
        "reopened_share_pct": "50.0",
        "with_metrics": "4",
    }
    assert details["status_groups"] == {
        "new": "1",
        "open": "1",
        "pending": "1",
        "hold": "0",
        "solved": "1",
        "closed": "1",
        "unknown": "0",
        "unsolved": "3",
        "solved_or_closed": "2",
    }
    assert details["first_reply_minutes"] == {"count": "3", "median": "30", "p90": "50"}
    assert details["first_resolution_minutes"] == {"count": "2", "median": "60", "p90": "90"}
    assert details["full_resolution_minutes"] == {"count": "2", "median": "120", "p90": "600"}
    # Unsolved tickets created 2026-12-03..05 are 15 to 17 days old at NOW.
    assert details["unsolved_age_days"] == {
        "unsolved": "3",
        "0-1d": "0",
        "2-7d": "0",
        "8-30d": "3",
        "31-90d": "0",
        "91-365d": "0",
        "over-365d": "0",
        "median": "16",
    }
    record = result.coverage[0]
    assert record["state"] == "complete"
    assert record["matched"] == 5 and record["read"] == 5
    assert record["window"] == {"from": "2026-12-01", "to": "2026-12-10", "days": 10}
    assert record["noun"] == "Zendesk tickets"
    assert all(item.created_at is None and item.reviewers == () for item in result.evidence)


def test_export_follows_several_cursor_pages_until_end_of_stream(monkeypatch):
    tickets = [
        _ticket(200 + n, SINCE + timedelta(hours=6 * n), "solved" if n % 2 else "open")
        for n in range(8)
    ]
    tickets.append(_ticket(300, SINCE - timedelta(days=40), "open"))  # updated, not in window
    metrics = {200 + n: _metric(n + 1, 10, 20) for n in range(8)}
    fake = FakeZendesk(tickets, metrics)
    monkeypatch.setattr(zendesk, "EXPORT_PAGE", 3)
    result = _adapter(fake, monkeypatch, route="export").collect(
        "acme", EMAIL, _secret("t"), _config()
    )
    assert result.status == "completed", result.message
    export = [url for url in fake.calls if "/incremental/" in url]
    assert len(export) == 3
    first = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(export[0]).query))
    assert first["start_time"] == str(int(SINCE.timestamp()))
    assert first["include"] == "metric_sets" and "cursor" not in first
    assert dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(export[1]).query))["cursor"] == "cur-3"
    assert dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(export[2]).query))["cursor"] == "cur-6"
    assert _details(result)["tickets"]["created"] == "8"
    record = result.coverage[0]
    assert record["state"] == "complete" and record["read"] == 8 and record["matched"] == 8
    assert record["covered_from"] == "2026-12-01" and record["covered_to"] == "2026-12-10"


def test_window_above_the_search_ceiling_is_read_through_the_export(monkeypatch):
    tickets = [_ticket(1000 + n, SINCE + timedelta(minutes=7 * n), "open") for n in range(1500)]
    fake = FakeZendesk(tickets)
    result = _adapter(fake, monkeypatch).collect("acme", EMAIL, _secret("t"), _config())
    paths = [urllib.parse.urlsplit(url).path for url in fake.calls]
    assert paths[0] == "/api/v2/search/count"
    assert "/api/v2/search" not in paths
    assert paths[1:] == ["/api/v2/incremental/tickets/cursor"] * 2
    assert result.status == "completed"
    assert result.coverage[0]["matched"] == 1500 and result.coverage[0]["read"] == 1500
    assert _details(result)["first_reply_minutes"]["median"] == "unavailable"


def test_search_route_slices_a_window_above_the_ceiling(monkeypatch):
    tickets = [_ticket(5000 + n, SINCE + timedelta(minutes=10 * n), "new") for n in range(1300)]
    fake = FakeZendesk(tickets)
    result = _adapter(fake, monkeypatch, route="search").collect(
        "acme", EMAIL, _secret("t"), _config()
    )
    assert result.status == "completed", result.message
    record = result.coverage[0]
    assert record["read"] == 1300 and record["matched"] == 1300
    assert record["covered_from"] == "2026-12-01" and record["covered_to"] == "2026-12-10"
    assert not any("/incremental/" in url for url in fake.calls)


def test_refused_export_falls_back_to_sliced_search(monkeypatch):
    tickets = [_ticket(7000 + n, SINCE + timedelta(minutes=9 * n), "open") for n in range(1100)]
    fake = FakeZendesk(tickets)
    path = "/api/v2/incremental/tickets/cursor"
    fake.failures[path] = [_http_error("https://acme.zendesk.com" + path, 403)]
    result = _adapter(fake, monkeypatch).collect("acme", EMAIL, _secret("t"), _config())
    assert result.status == "completed"
    assert zendesk.EXPORT_FALLBACK in result.message
    assert result.coverage[0]["read"] == 1100

    forced = FakeZendesk(tickets)
    forced.failures[path] = [_http_error("https://acme.zendesk.com" + path, 403)]
    only_export = _adapter(forced, monkeypatch, route="export").collect(
        "acme", EMAIL, _secret("t"), _config()
    )
    assert only_export.status == "partial"
    assert only_export.message == zendesk.EXPORT_DENIED_MESSAGE
    assert only_export.coverage[0]["state"] == "not_read"
    assert only_export.evidence == []


# --------------------------------------------------------------------------------------
# Throttling, budgets and coverage
# --------------------------------------------------------------------------------------


def test_429_with_retry_after_waits_that_long_and_retries(monkeypatch):
    tickets, metrics = _small_account()
    fake = FakeZendesk(tickets, metrics)
    url = "https://acme.zendesk.com/api/v2/search"
    fake.failures["/api/v2/search"] = [_http_error(url, 429, {"Retry-After": "7"})]
    sleeps: list[float] = []
    budget = Budget(10, 900, clock=lambda: 0.0)
    result = _adapter(fake, monkeypatch, sleeps=sleeps).collect(
        "acme", EMAIL, _secret("t"), _config(budget=budget)
    )
    assert sleeps == [7.0]
    assert result.status == "completed"
    assert budget.used == 4  # count, throttled search, retried search, show_many


def test_429_without_retry_after_backs_off_and_then_stops_keeping_rows(monkeypatch):
    tickets = [_ticket(400 + n, SINCE + timedelta(hours=n), "open") for n in range(6)]
    fake = FakeZendesk(tickets)
    monkeypatch.setattr(zendesk, "EXPORT_PAGE", 2)
    path = "/api/v2/incremental/tickets/cursor"
    url = "https://acme.zendesk.com" + path
    sleeps: list[float] = []
    adapter = _adapter(fake, monkeypatch, route="export", sleeps=sleeps)
    original = fake._export
    pages = [0]

    def export(query, headers):
        pages[0] += 1
        if pages[0] >= 2:
            raise _http_error(url, 429)
        return original(query, headers)

    fake._export = export
    result = adapter.collect("acme", EMAIL, _secret("t"), _config())
    assert sleeps == [1.0, 2.0, 4.0]
    assert result.status == "partial"
    record = result.coverage[0]
    assert record["stop"] == "rate_limited" and record["read"] == 2
    assert "the API rate limit" in result.message
    assert _details(result)["tickets"]["created"] == "2"


def test_retry_after_above_the_cap_stops_without_waiting(monkeypatch):
    tickets, metrics = _small_account()
    fake = FakeZendesk(tickets, metrics)
    url = "https://acme.zendesk.com/api/v2/search/count"
    fake.failures["/api/v2/search/count"] = [_http_error(url, 429, {"Retry-After": "600"})]
    sleeps: list[float] = []
    result = _adapter(fake, monkeypatch, sleeps=sleeps).collect(
        "acme", EMAIL, _secret("t"), _config()
    )
    assert sleeps == []
    assert result.status == "partial"
    assert result.coverage[0]["state"] == "not_read"
    assert result.coverage[0]["stop"] == "rate_limited"


def test_rate_limit_headers_pause_until_reset(monkeypatch):
    tickets = [_ticket(450 + n, SINCE + timedelta(hours=n), "open") for n in range(4)]
    fake = FakeZendesk(tickets)
    monkeypatch.setattr(zendesk, "EXPORT_PAGE", 2)
    fake.success_headers["/api/v2/incremental/tickets/cursor"] = [
        {"Zendesk-RateLimit-incremental-exports-cursor": "total=10; remaining=0; resets=12"}
    ]
    sleeps: list[float] = []
    result = _adapter(fake, monkeypatch, route="export", sleeps=sleeps).collect(
        "acme", EMAIL, _secret("t"), _config()
    )
    assert sleeps == [12.0]
    assert result.status == "completed"


def test_budget_stop_keeps_rows_and_names_the_budget(monkeypatch):
    tickets = [_ticket(500 + n, SINCE + timedelta(hours=n), "open") for n in range(9)]
    fake = FakeZendesk(tickets)
    monkeypatch.setattr(zendesk, "EXPORT_PAGE", 3)
    budget = Budget(3, 900, clock=lambda: 0.0)
    result = _adapter(fake, monkeypatch, route="export").collect(
        "acme", EMAIL, _secret("t"), _config(budget=budget)
    )
    assert result.status == "partial"
    record = result.coverage[0]
    assert record["stop"] == "budget" and record["limit"] == 3
    assert record["read"] == 6 and record["matched"] == 9
    assert record["covered_from"] is None  # the export runs in update order
    assert "Read 6 of 9 Zendesk tickets" in result.message
    assert "--hosted-max-requests" in result.message
    assert _details(result)["tickets"]["created"] == "6"
    assert len(fake.calls) == 3


def test_time_budget_stop_before_any_request(monkeypatch):
    fake = FakeZendesk([])
    ticks = iter([0.0, 1000.0, 1000.0, 1000.0])
    budget = Budget(10, 5, clock=lambda: next(ticks))
    result = _adapter(fake, monkeypatch).collect(
        "acme", EMAIL, _secret("t"), _config(budget=budget)
    )
    assert fake.calls == []
    assert result.coverage[0]["state"] == "not_read"
    assert result.coverage[0]["stop"] == "time" and result.coverage[0]["limit"] == 5
    assert result.evidence == []


def test_old_window_through_search_notes_archived_tickets(monkeypatch):
    fake = FakeZendesk([])
    config = IntegrationConfig(
        "acme", since=NOW - timedelta(days=400), until=NOW - timedelta(days=300)
    )
    result = _adapter(fake, monkeypatch).collect("acme", EMAIL, _secret("t"), config)
    assert result.status == "completed"
    assert zendesk.ARCHIVE_NOTE in result.message
    assert result.coverage[0]["sentence"].startswith("No Zendesk tickets were found")


# --------------------------------------------------------------------------------------
# Malformed and failing responses
# --------------------------------------------------------------------------------------


def test_malformed_ticket_fields_are_skipped_and_noted(monkeypatch):
    tickets = [
        _ticket(600, SINCE + timedelta(days=1), "solved"),
        {"id": "601", "created_at": "2026-12-02T00:00:00Z", "status": "open"},
        {"id": 602, "created_at": "not a date", "status": "open"},
        {"id": 603, "status": "open"},
        _ticket(604, SINCE + timedelta(days=2), "mystery-status"),
        "not an object",
    ]
    metrics = {
        600: {
            "reply_time_in_minutes": {"calendar": "ten"},
            "first_resolution_time_in_minutes": {"calendar": -5},
            "full_resolution_time_in_minutes": {"calendar": float("1e12")},
            "reopens": True,
            "solved_at": 17,
        }
    }
    fake = FakeZendesk(tickets, metrics)
    monkeypatch.setattr(zendesk, "EXPORT_PAGE", 10)
    result = _adapter(fake, monkeypatch, route="export").collect(
        "acme", EMAIL, _secret("t"), _config()
    )
    assert result.status == "partial"
    assert zendesk.TICKETS_SKIPPED in result.message
    details = _details(result)
    assert details["tickets"]["created"] == "2"
    assert details["status_groups"]["unknown"] == "1"
    assert details["first_reply_minutes"]["count"] == "0"
    assert details["full_resolution_minutes"]["median"] == "unavailable"
    assert details["tickets"]["reopened"] == "0"


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"<html>gateway</html>", "Zendesk returned invalid JSON."),
        ({"tickets": "nope", "end_of_stream": True}, zendesk.SHAPE_MESSAGE),
        ({"tickets": [], "end_of_stream": False}, zendesk.SHAPE_MESSAGE),
        ([1, 2], zendesk.SHAPE_MESSAGE),
    ],
)
def test_malformed_pages_end_with_a_fixed_message(body, message, monkeypatch):
    fake = FakeZendesk([])
    path = "/api/v2/incremental/tickets/cursor"
    # An invalid JSON body is retried smaller down to the floor; every attempt fails.
    fake.failures[path] = [body] * 20
    result = _adapter(fake, monkeypatch, route="export").collect(
        "acme", EMAIL, _secret("t"), _config()
    )
    assert result.status == "partial"
    stop = result.coverage[0]["stop"]
    if message == "Zendesk returned invalid JSON.":
        assert stop == "timeout"
    else:
        assert result.message == message and stop == "error"
    assert result.evidence == []


def test_search_count_with_unexpected_shape_uses_the_export(monkeypatch):
    tickets, metrics = _small_account()
    fake = FakeZendesk(tickets, metrics)
    fake.failures["/api/v2/search/count"] = [{"count": "many"}]
    result = _adapter(fake, monkeypatch).collect("acme", EMAIL, _secret("t"), _config())
    assert any("/incremental/" in url for url in fake.calls)
    assert result.status == "completed" and result.coverage[0]["matched"] is None


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        (429, "rate limit"),
        (404, "not found"),
        (401, "denied access"),
        (500, "http 500"),
    ],
)
def test_http_failures_are_sanitized_and_token_free(failure, expected, monkeypatch):
    token = _secret("tok")

    def fail(request, *, timeout, read_only=False):
        raise _http_error(request.full_url + "?secret=" + token, failure)

    monkeypatch.setattr(zendesk, "urlopen_verified", fail)
    adapter = ZendeskAdapter(sleep=lambda _s: None, now=lambda: NOW)
    payload, status, message = adapter._get_json(
        "https://acme.zendesk.com/api/v2/search/count", EMAIL, token
    )
    assert payload == {} and status == "partial"
    assert expected in message.casefold()
    assert token not in message and "planted" not in message and EMAIL not in message


def test_tls_and_timeout_failures_are_named_without_detail(monkeypatch):
    def tls(request, *, timeout, read_only=False):
        raise urllib.error.URLError(
            ssl.SSLCertVerificationError(1, "verify failed: planted.example")
        )

    monkeypatch.setattr(zendesk, "urlopen_verified", tls)
    adapter = ZendeskAdapter(now=lambda: NOW)
    _, status, message = adapter._get_json("https://acme.zendesk.com/api/v2/search", EMAIL, "t")
    assert status == "partial" and "tls certificate" in message.casefold()
    assert "planted" not in message

    def slow(request, *, timeout, read_only=False):
        raise TimeoutError("planted")

    monkeypatch.setattr(zendesk, "urlopen_verified", slow)
    _, status, message = adapter._get_json("https://acme.zendesk.com/api/v2/search", EMAIL, "t")
    assert message == "Zendesk API request failed or timed out."


def test_transport_refuses_any_other_host(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("no request to another host")

    monkeypatch.setattr(zendesk, "urlopen_verified", forbidden)
    adapter = ZendeskAdapter(now=lambda: NOW)
    for url in ("http://acme.zendesk.com/api", "https://evil.example/api"):
        assert adapter._get_json(url, EMAIL, "t")[1] == "partial"


def test_real_transport_uses_verified_tls(monkeypatch):
    seen = {}

    def opened(request, timeout, context):
        seen["context"] = context
        return FakeResponse(b'{"count": 0}')

    monkeypatch.setattr("codespyglass.network_tls.urllib.request.urlopen", opened)
    payload, status, _ = ZendeskAdapter(now=lambda: NOW)._get_json(
        "https://acme.zendesk.com/api/v2/search/count", EMAIL, "t"
    )
    assert status == "completed" and payload == {"count": 0}
    assert isinstance(seen["context"], ssl.SSLContext)


# --------------------------------------------------------------------------------------
# Privacy
# --------------------------------------------------------------------------------------


def _planted():
    marker = secrets.token_hex(6)
    return {
        "subject": f"Refund for order {marker}-subject",
        "description": f"My card {marker}-description was charged twice",
        "requester": f"Jane Requester {marker}",
        "requester_email": f"jane.{marker}@customer.example",
        "assignee": f"Agent Smith {marker}",
        "organization": f"Acme Holdings {marker}",
        "tag": f"vip-{marker}",
        "custom": f"custom-value-{marker}",
        "comment": f"comment body {marker}",
    }


def _pii_tickets(pii):
    tickets = []
    for n in range(4):
        identifier = 918273645 + n
        tickets.append(
            _ticket(
                identifier,
                SINCE + timedelta(days=n + 1),
                "solved" if n % 2 else "open",
                subject=pii["subject"],
                description=pii["description"],
                raw_subject=pii["subject"],
                requester={"name": pii["requester"], "email": pii["requester_email"]},
                submitter_id=identifier * 7,
                assignee_id=identifier * 11,
                organization_id=identifier * 13,
                organization_name=pii["organization"],
                tags=[pii["tag"]],
                custom_fields=[{"id": 1, "value": pii["custom"]}],
                fields=[{"id": 2, "value": pii["custom"]}],
                via={"source": {"from": {"address": pii["requester_email"]}}},
                comment={"body": pii["comment"]},
                url=f"https://acme.zendesk.com/api/v2/tickets/{identifier}.json",
                external_id=pii["custom"],
            )
        )
    metrics = {t["id"]: _metric(5, 50, 70, 1, "2026-12-05T00:00:00Z") for t in tickets}
    return tickets, metrics


@pytest.mark.parametrize("route", ["search", "export"])
def test_no_ticket_text_ids_or_identities_reach_any_output(route, monkeypatch, tmp_path, capsys):
    pii = _planted()
    tickets, metrics = _pii_tickets(pii)
    fake = FakeZendesk(tickets, metrics, pii=pii)
    token = _secret("zd")
    monkeypatch.setenv("ZENDESK_API_TOKEN", token)
    monkeypatch.setattr(zendesk, "urlopen_verified", fake)
    output = tmp_path / "zendesk.json"
    code = cli.main(
        [
            "integrate", "zendesk", "acme", "--email", EMAIL, "--route", route,
            "--since", "2026-12-01", "--until", "2026-12-10", "--output", str(output),
        ]
    )  # fmt: skip
    assert code == 0
    captured = capsys.readouterr()
    assert "GET requests to acme.zendesk.com only" in captured.err
    written = output.read_text()
    assert json.loads(written)["status"] == "completed"
    forbidden = [*pii.values(), token, EMAIL]
    forbidden += [str(ticket["id"]) for ticket in tickets]
    forbidden += [str(ticket["id"] * k) for ticket in tickets for k in (7, 11, 13)]
    for text in (written, captured.out, captured.err):
        for value in forbidden:
            assert value not in text, value
    data = json.loads(written)
    for item in data["evidence"]:
        assert item["kind"].startswith("ticket_")
        assert item["identifier"] in {
            "tickets",
            "status_groups",
            "first_reply_minutes",
            "first_resolution_minutes",
            "full_resolution_minutes",
            "unsolved_age_days",
        }


def test_failure_messages_never_carry_response_text(monkeypatch):
    pii = _planted()
    tickets, metrics = _pii_tickets(pii)
    fake = FakeZendesk(tickets, metrics, pii=pii)
    url = "https://acme.zendesk.com/api/v2/tickets/show_many"
    fake.failures["/api/v2/tickets/show_many"] = [
        urllib.error.HTTPError(
            url, 422, pii["subject"], Message(), io.BytesIO(pii["comment"].encode())
        )
    ]
    result = _adapter(fake, monkeypatch).collect("acme", EMAIL, _secret("t"), _config())
    text = json.dumps(result.to_dict())
    assert result.status == "partial"
    assert "HTTP 422" in result.message
    for value in pii.values():
        assert value not in text


# --------------------------------------------------------------------------------------
# Credentials and CLI
# --------------------------------------------------------------------------------------


def test_zendesk_token_is_a_hidden_entry_credential(capsys):
    assert "ZENDESK_API_TOKEN" in ALLOWED_KEYS
    token = _secret("zdhidden")
    prompts = []

    def secret(prompt):
        prompts.append(prompt)
        return token

    args = argparse.Namespace(credentials_command="set", name="ZENDESK_API_TOKEN")
    assert run_credentials_command(args, secret=secret, interactive=lambda: True) == 0
    assert prompts == ["ZENDESK_API_TOKEN (input hidden): "]
    assert parse_env_text(env_file_path().read_text())[0]["ZENDESK_API_TOKEN"] == token
    assert token not in capsys.readouterr().out
    # A value is never accepted as an argument (argparse refuses the extra argument).
    assert cli.main(["credentials", "set", "ZENDESK_API_TOKEN", "value-on-command-line"]) == 2


def test_saved_token_is_used_by_the_cli(monkeypatch, tmp_path):
    token = _secret("zdsaved")
    save_credential("ZENDESK_API_TOKEN", token)
    seen = {}

    def fake_collect(subdomain, **kwargs):
        from codespyglass.env_file import credential

        seen.update(kwargs, subdomain=subdomain, token=credential("ZENDESK_API_TOKEN"))
        return zendesk.IntegrationResult(
            "zendesk", subdomain, "skipped", zendesk.ZENDESK_CAPABILITIES
        )

    monkeypatch.setattr(cli, "collect_zendesk", fake_collect)
    output = tmp_path / "out.json"
    assert (
        cli.main(
            [
                "integrate",
                "zendesk",
                "acme",
                "--email",
                EMAIL,
                "--since",
                "2026-12-01",
                "--until",
                "2026-12-10",
                "--output",
                str(output),
                "--hosted-max-requests",
                "40",
                "--hosted-max-seconds",
                "120",
                "--route",
                "export",
            ]
        )
        == 0
    )
    assert seen["token"] == token
    assert seen["subdomain"] == "acme" and seen["email"] == EMAIL and seen["route"] == "export"
    assert seen["since"] == SINCE and seen["until"] == UNTIL
    assert seen["budget"].max_requests == 40 and seen["budget"].max_seconds == 120
    assert token not in output.read_text()


def test_cli_rejects_bad_arguments(tmp_path, capsys):
    output = str(tmp_path / "o.json")
    assert cli.main(["integrate", "zendesk", "acme", "--output", output, "--route", "all"]) == 2
    # There is no option that takes the token.
    assert cli.main(["integrate", "zendesk", "acme", "--output", output, "--api-token", "x"]) == 2
    assert (
        cli.main(
            [
                "integrate",
                "zendesk",
                "acme",
                "--output",
                output,
                "--since",
                "2026-12-10",
                "--until",
                "2026-12-01",
            ]
        )
        == 2
    )
    assert (
        cli.main(["integrate", "zendesk", "evil.example", "--email", EMAIL, "--output", output])
        == 1
    )
    assert json.loads((tmp_path / "o.json").read_text())["status"] == "failed"


def test_data_transfer_sentence_names_the_host():
    sentence = zendesk.data_transfer("acme")
    assert "acme.zendesk.com" in sentence and "GET" in sentence
