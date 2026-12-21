"""Read-only Jira Cloud issue collection using enhanced JQL search."""

from __future__ import annotations

import base64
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
PROJECT_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
ISSUE_KEY_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[0-9]+$")
JIRA_CAPABILITIES = IntegrationCapabilities(
    provider="jira_cloud",
    product="Jira Cloud issues",
    pull_requests=False,
    reviews=False,
    issues=True,
    ci_metadata=False,
    credential_env="JIRA_EMAIL and JIRA_API_TOKEN",
)


class JiraCloudAdapter:
    capabilities = JIRA_CAPABILITIES

    def __init__(self, site: str) -> None:
        parsed = urllib.parse.urlsplit(site)
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.username
            or parsed.password
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Jira site must be an HTTPS origin without credentials or a path")
        self.origin = f"https://{parsed.netloc.lower()}"

    def collect(
        self,
        project: str,
        email: str | None,
        api_token: str | None,
        config: IntegrationConfig,
    ) -> IntegrationResult:
        if not PROJECT_PATTERN.fullmatch(project):
            return IntegrationResult(
                "jira_cloud",
                project,
                "failed",
                self.capabilities,
                message="Target must be an explicit Jira project key.",
            )
        if config.since and config.until and config.since > config.until:
            return IntegrationResult(
                "jira_cloud",
                project,
                "failed",
                self.capabilities,
                message="Collection start must be on or before collection end.",
            )
        if not email or not api_token:
            return IntegrationResult(
                "jira_cloud",
                project,
                "skipped",
                self.capabilities,
                message="Set JIRA_EMAIL and JIRA_API_TOKEN to enable Jira Cloud collection.",
            )

        jql_parts = [f'project = "{project}"']
        if config.since:
            jql_parts.append(
                f'created >= "{config.since.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")}"'
            )
        if config.until:
            jql_parts.append(
                f'created <= "{config.until.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")}"'
            )
        jql = " AND ".join(jql_parts) + " ORDER BY created DESC"
        next_page_token: str | None = None
        evidence: list[HostedEvidence] = []
        for _page in range(MAX_PAGES):
            params: dict[str, str | int] = {
                "jql": jql,
                "maxResults": PAGE_SIZE,
                "fields": "created,updated,status,issuetype",
            }
            if next_page_token:
                params["nextPageToken"] = next_page_token
            url = f"{self.origin}/rest/api/3/search/jql?{urllib.parse.urlencode(params)}"
            stopped = take_or_note(config.budget, "Jira issues")
            if stopped is not None:
                return IntegrationResult(
                    "jira_cloud",
                    project,
                    "partial",
                    self.capabilities,
                    sorted(
                        evidence, key=lambda record: (record.created_at or "", record.identifier)
                    ),
                    stopped,
                )
            payload, status, message = self._get_json(url, email, api_token)
            if status != "completed":
                return IntegrationResult(
                    "jira_cloud",
                    project,
                    "partial",
                    self.capabilities,
                    evidence=evidence,
                    message=message,
                )
            rows = payload.get("issues")
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                return IntegrationResult(
                    "jira_cloud",
                    project,
                    "partial",
                    self.capabilities,
                    evidence=evidence,
                    message="Jira returned an unexpected issue search response shape.",
                )
            for item in rows:
                key = item.get("key")
                fields = item.get("fields")
                if (
                    not isinstance(key, str)
                    or not ISSUE_KEY_PATTERN.fullmatch(key)
                    or not isinstance(fields, dict)
                ):
                    continue
                created = fields.get("created")
                if not isinstance(created, str) or not self._in_window(created, config):
                    continue
                status_obj = fields.get("status")
                issue_type = fields.get("issuetype")
                state = status_obj.get("name") if isinstance(status_obj, dict) else None
                issue_type_name = issue_type.get("name") if isinstance(issue_type, dict) else None
                evidence.append(
                    HostedEvidence(
                        kind="issue",
                        identifier=key,
                        state=state if isinstance(state, str) else None,
                        created_at=created,
                        updated_at=fields.get("updated")
                        if isinstance(fields.get("updated"), str)
                        else None,
                        detail=f"type={issue_type_name}"
                        if isinstance(issue_type_name, str)
                        else "type=unknown",
                    )
                )
            candidate = payload.get("nextPageToken")
            if not isinstance(candidate, str) or not candidate:
                return IntegrationResult(
                    "jira_cloud",
                    project,
                    "completed",
                    self.capabilities,
                    sorted(
                        evidence, key=lambda record: (record.created_at or "", record.identifier)
                    ),
                )
            next_page_token = candidate
        return IntegrationResult(
            "jira_cloud",
            project,
            "partial",
            self.capabilities,
            sorted(evidence, key=lambda record: (record.created_at or "", record.identifier)),
            "Jira pagination reached the configured 20-page limit.",
        )

    def _get_json(
        self, url: str, email: str, api_token: str
    ) -> tuple[dict[str, object], str, str | None]:
        encoded = base64.b64encode(f"{email}:{api_token}".encode()).decode("ascii")
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "Authorization": f"Basic {encoded}",
                "User-Agent": "CodeSpyglass",
            },
        )
        try:
            with urlopen_verified(request, timeout=TIMEOUT_SECONDS) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return {}, "partial", "Jira response exceeded the configured size limit."
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                return {}, "partial", "Jira returned an unexpected response shape."
            return payload, "completed", None
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return {}, "partial", "Jira API rate limit was reached."
            if exc.code in {401, 403}:
                return (
                    {},
                    "partial",
                    "Jira denied access; check Browse Projects and read issue permissions.",
                )
            if exc.code == 404:
                return {}, "partial", "Jira site or project was not found or is inaccessible."
            return {}, "partial", f"Jira API request failed with HTTP {exc.code}."
        except (OSError, TimeoutError) as exc:
            return (
                {},
                "partial",
                (tls_failure_message("Jira API", exc) or "Jira API request failed or timed out."),
            )
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}, "partial", "Jira returned invalid JSON."

    @staticmethod
    def _in_window(created: str, config: IntegrationConfig) -> bool:
        try:
            timestamp = datetime.fromisoformat(created).astimezone(UTC)
        except ValueError:
            return False
        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        return not ((since and timestamp < since) or (until and timestamp > until))


def collect_jira_cloud(
    site: str,
    project: str,
    since: datetime | None = None,
    until: datetime | None = None,
    email: str | None = None,
    api_token: str | None = None,
    budget: Budget | None = None,
) -> IntegrationResult:
    """Collect explicitly scoped Jira Cloud issues using environment credentials by default.

    `budget` (optional) bounds the requests and seconds; see IntegrationConfig.
    """
    try:
        adapter = JiraCloudAdapter(site)
    except ValueError as exc:
        return IntegrationResult(
            "jira_cloud",
            project,
            "failed",
            JIRA_CAPABILITIES,
            message=str(exc),
        )
    return adapter.collect(
        project,
        email or os.environ.get("JIRA_EMAIL"),
        api_token or os.environ.get("JIRA_API_TOKEN"),
        IntegrationConfig(target=project, since=since, until=until, budget=budget),
    )
