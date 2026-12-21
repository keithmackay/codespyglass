"""Read-only YouTrack issue collection using the REST API."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime

from codespyglass.hosted_budget import Budget, take_or_note
from codespyglass.integrations.base import (
    HostedEvidence,
    IntegrationCapabilities,
    IntegrationConfig,
    IntegrationResult,
)
from codespyglass.network_tls import tls_failure_message, urlopen_verified

MAX_PAGES = 20
PAGE_SIZE = 100
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
PROJECT_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
ISSUE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+-[0-9]+$")


class YouTrackAdapter:
    capabilities = IntegrationCapabilities(
        provider="youtrack",
        product="YouTrack project issues",
        pull_requests=False,
        reviews=False,
        issues=True,
        ci_metadata=False,
        credential_env="YOUTRACK_TOKEN",
    )

    def __init__(self, host: str) -> None:
        parsed = urllib.parse.urlsplit(host)
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "YouTrack site must be an HTTPS URL without credentials, query, or fragment"
            )
        self.base_url = f"https://{parsed.netloc.lower()}{parsed.path.rstrip('/')}/api"

    def collect(
        self,
        project: str,
        token: str | None,
        config: IntegrationConfig,
    ) -> IntegrationResult:
        if not PROJECT_PATTERN.fullmatch(project):
            return IntegrationResult(
                "youtrack",
                project,
                "failed",
                self.capabilities,
                message="Target must be an explicit YouTrack project key.",
            )
        if config.since and config.until and config.since > config.until:
            return IntegrationResult(
                "youtrack",
                project,
                "failed",
                self.capabilities,
                message="Collection start must be on or before collection end.",
            )
        if not token:
            return IntegrationResult(
                "youtrack",
                project,
                "skipped",
                self.capabilities,
                message="Set YOUTRACK_TOKEN to enable YouTrack issue collection.",
            )

        params = [
            ("query", f"project: {{{project}}}"),
            ("fields", "idReadable,created,updated,customFields(name,value(name))"),
            ("customFields", "State"),
            ("$top", str(PAGE_SIZE)),
        ]
        evidence: list[HostedEvidence] = []
        for page in range(MAX_PAGES):
            page_params = [*params, ("$skip", str(page * PAGE_SIZE))]
            url = f"{self.base_url}/issues?{urllib.parse.urlencode(page_params)}"
            stopped = take_or_note(config.budget, "YouTrack issues")
            if stopped is not None:
                return IntegrationResult(
                    "youtrack",
                    project,
                    "partial",
                    self.capabilities,
                    sorted(
                        evidence, key=lambda record: (record.created_at or "", record.identifier)
                    ),
                    stopped,
                )
            rows, status, message = self._get_issues(url, token)
            if status != "completed":
                return IntegrationResult(
                    "youtrack",
                    project,
                    "partial",
                    self.capabilities,
                    evidence=evidence,
                    message=message,
                )
            if any(not isinstance(row, dict) for row in rows):
                return IntegrationResult(
                    "youtrack",
                    project,
                    "partial",
                    self.capabilities,
                    evidence=evidence,
                    message="YouTrack returned an unexpected issue response shape.",
                )
            for item in rows:
                identifier = item.get("idReadable")
                created_ms = item.get("created")
                updated_ms = item.get("updated")
                if (
                    not isinstance(identifier, str)
                    or not ISSUE_ID_PATTERN.fullmatch(identifier)
                    or not isinstance(created_ms, int)
                ):
                    continue
                try:
                    created = self._timestamp(created_ms)
                    created_time = datetime.fromtimestamp(created_ms / 1000, UTC)
                except (OverflowError, OSError, ValueError):
                    continue
                if not self._in_window(created_time, config):
                    continue
                try:
                    updated = self._timestamp(updated_ms) if isinstance(updated_ms, int) else None
                except (OverflowError, OSError, ValueError):
                    updated = None
                evidence.append(
                    HostedEvidence(
                        kind="issue",
                        identifier=identifier,
                        state=self._state(item.get("customFields")),
                        created_at=created,
                        updated_at=updated,
                    )
                )
            if len(rows) < PAGE_SIZE:
                return IntegrationResult(
                    "youtrack",
                    project,
                    "completed",
                    self.capabilities,
                    sorted(
                        evidence, key=lambda record: (record.created_at or "", record.identifier)
                    ),
                )
        return IntegrationResult(
            "youtrack",
            project,
            "partial",
            self.capabilities,
            sorted(evidence, key=lambda record: (record.created_at or "", record.identifier)),
            "YouTrack pagination reached the configured 20-page limit.",
        )

    @staticmethod
    def _timestamp(milliseconds: int) -> str:
        return datetime.fromtimestamp(milliseconds / 1000, UTC).isoformat().replace("+00:00", "Z")

    @staticmethod
    def _in_window(created: datetime, config: IntegrationConfig) -> bool:
        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        return not ((since and created < since) or (until and created > until))

    @staticmethod
    def _state(custom_fields: object) -> str | None:
        if not isinstance(custom_fields, list):
            return None
        for custom_field in custom_fields:
            if not isinstance(custom_field, dict) or custom_field.get("name") != "State":
                continue
            value = custom_field.get("value")
            if isinstance(value, dict):
                name = value.get("name")
                if isinstance(name, str):
                    return name
        return None

    def _get_issues(self, url: str, token: str) -> tuple[list[dict[str, object]], str, str | None]:
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {token}",
                "Cache-Control": "no-cache",
                "User-Agent": "CodeSpyglass",
            },
        )
        try:
            with urlopen_verified(request, timeout=TIMEOUT_SECONDS) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return [], "partial", "YouTrack response exceeded the configured size limit."
            payload = json.loads(raw)
            if not isinstance(payload, list) or any(not isinstance(row, dict) for row in payload):
                return [], "partial", "YouTrack returned an unexpected response shape."
            return payload, "completed", None
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return [], "partial", "YouTrack API rate limit was reached."
            if exc.code in {401, 403}:
                return (
                    [],
                    "partial",
                    "YouTrack denied access; check token and issue read permissions.",
                )
            if exc.code == 404:
                return [], "partial", "YouTrack site or project was not found or is inaccessible."
            return [], "partial", f"YouTrack API request failed with HTTP {exc.code}."
        except (OSError, TimeoutError) as exc:
            return (
                [],
                "partial",
                (
                    tls_failure_message("YouTrack API", exc)
                    or "YouTrack API request failed or timed out."
                ),
            )
        except (json.JSONDecodeError, UnicodeDecodeError):
            return [], "partial", "YouTrack returned invalid JSON."


def collect_youtrack(
    host: str,
    project: str,
    since: datetime | None = None,
    until: datetime | None = None,
    token: str | None = None,
    budget: Budget | None = None,
) -> IntegrationResult:
    """Collect explicitly scoped YouTrack issues using a permanent token by default.

    `budget` (optional) bounds the requests and seconds; see IntegrationConfig.
    """
    try:
        adapter = YouTrackAdapter(host)
    except ValueError as exc:
        return IntegrationResult(
            "youtrack", project, "failed", YouTrackAdapter.capabilities, message=str(exc)
        )
    return adapter.collect(
        project,
        token or os.environ.get("YOUTRACK_TOKEN"),
        IntegrationConfig(target=project, since=since, until=until, budget=budget),
    )
