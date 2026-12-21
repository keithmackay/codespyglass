"""Read-only Azure DevOps Git pull request collection."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime

from codespyglass.hosted_budget import Budget, take_or_note
from codespyglass.integrations.azure_token import azure_devops_token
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
API_VERSION = "7.1"


class AzureDevOpsGitAdapter:
    capabilities = IntegrationCapabilities(
        provider="azure_devops_git",
        product="Azure DevOps Git repository pull requests",
        pull_requests=True,
        reviews=True,
        issues=False,
        ci_metadata=False,
        credential_env="ADO_TOKEN",
    )

    def collect(
        self,
        organization: str,
        project: str,
        repository: str,
        config: IntegrationConfig,
        token: str | None,
    ) -> IntegrationResult:
        target = f"{organization}/{project}/{repository}"
        if not all((organization.strip(), project.strip(), repository.strip())):
            return IntegrationResult(
                "azure_devops_git",
                target,
                "failed",
                self.capabilities,
                message="Provide an explicit organization, project, and Git repository.",
            )
        if any("/" in part for part in (organization, project, repository)):
            return IntegrationResult(
                "azure_devops_git",
                target,
                "failed",
                self.capabilities,
                message="Organization, project, and repository must be separate values.",
            )
        if config.since and config.until and config.since > config.until:
            return IntegrationResult(
                "azure_devops_git",
                target,
                "failed",
                self.capabilities,
                message="Collection start must be on or before collection end.",
            )
        if not token:
            return IntegrationResult(
                "azure_devops_git",
                target,
                "skipped",
                self.capabilities,
                message="Set ADO_TOKEN with Code (read) permission to enable Azure DevOps Git collection.",
            )

        organization_path = urllib.parse.quote(organization, safe="")
        project_path = urllib.parse.quote(project, safe="")
        repository_path = urllib.parse.quote(repository, safe="")
        base_url = (
            f"https://dev.azure.com/{organization_path}/{project_path}/_apis/git/"
            f"repositories/{repository_path}/pullrequests"
        )
        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        evidence: list[HostedEvidence] = []
        partial = False
        for page in range(MAX_PAGES):
            query = urllib.parse.urlencode(
                {
                    "searchCriteria.status": "all",
                    "$top": PAGE_SIZE,
                    "$skip": page * PAGE_SIZE,
                    "api-version": API_VERSION,
                }
            )
            stopped = take_or_note(config.budget, "Azure DevOps Git pull requests")
            if stopped is not None:
                return IntegrationResult(
                    "azure_devops_git",
                    target,
                    "partial",
                    self.capabilities,
                    evidence=evidence,
                    message=stopped,
                )
            payload, status, message = self._get_json(f"{base_url}?{query}", token)
            if status != "completed":
                return IntegrationResult(
                    "azure_devops_git",
                    target,
                    "partial",
                    self.capabilities,
                    evidence=evidence,
                    message=message,
                )
            rows = payload.get("value")
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                return IntegrationResult(
                    "azure_devops_git",
                    target,
                    "partial",
                    self.capabilities,
                    evidence=evidence,
                    message="Azure DevOps returned an unexpected response shape.",
                )
            for item in rows:
                created = item.get("creationDate")
                identifier = item.get("pullRequestId")
                if not isinstance(created, str) or not self._in_window(created, since, until):
                    continue
                if not isinstance(identifier, int):
                    continue
                reviewer_records = item.get("reviewers", [])
                reviewers: list[tuple[str, str]] = []
                if isinstance(reviewer_records, list):
                    for reviewer in reviewer_records:
                        if not isinstance(reviewer, dict):
                            continue
                        name = reviewer.get("displayName") or reviewer.get("uniqueName")
                        vote = reviewer.get("vote")
                        if isinstance(name, str):
                            reviewers.append((name, self._vote_state(vote)))
                evidence.append(
                    HostedEvidence(
                        kind="pull_request",
                        identifier=str(identifier),
                        state=self._string(item, "status"),
                        created_at=created,
                        updated_at=self._string(item, "closedDate"),
                        reviewers=tuple(sorted((name for name, _ in reviewers), key=str.casefold)),
                        review_states=tuple(
                            f"{name}:{vote}"
                            for name, vote in sorted(reviewers, key=lambda row: row[0].casefold())
                        ),
                        detail=f"repository={repository}; source={self._nested_string(item, 'createdBy', 'displayName')}",
                    )
                )
            if len(rows) < PAGE_SIZE:
                break
        else:
            partial = True
        return IntegrationResult(
            "azure_devops_git",
            target,
            "partial" if partial else "completed",
            self.capabilities,
            sorted(evidence, key=lambda item: item.identifier),
            "Azure DevOps pagination reached the configured 20-page limit." if partial else None,
        )

    @staticmethod
    def _in_window(created: str, since: datetime | None, until: datetime | None) -> bool:
        try:
            timestamp = datetime.fromisoformat(created).astimezone(UTC)
        except ValueError:
            return False
        return not ((since and timestamp < since) or (until and timestamp > until))

    @staticmethod
    def _string(record: dict[str, object], key: str) -> str | None:
        value = record.get(key)
        return value if isinstance(value, str) else None

    @staticmethod
    def _nested_string(record: dict[str, object], key: str, field: str) -> str:
        value = record.get(key)
        nested = value.get(field) if isinstance(value, dict) else None
        return nested if isinstance(nested, str) else "unknown"

    @staticmethod
    def _vote_state(vote: object) -> str:
        states = {
            10: "approved",
            5: "approved_with_suggestions",
            0: "no_vote",
            -5: "waiting_for_author",
            -10: "rejected",
        }
        return states.get(vote, "unknown") if isinstance(vote, int) else "unknown"

    def _get_json(self, url: str, token: str) -> tuple[dict[str, object], str, str | None]:
        encoded = base64.b64encode(f":{token}".encode()).decode("ascii")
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
                return {}, "partial", "Azure DevOps response exceeded the configured size limit."
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                return {}, "partial", "Azure DevOps returned an unexpected response shape."
            return payload, "completed", None
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return {}, "partial", "Azure DevOps API rate limit was reached."
            if exc.code in {401, 403}:
                return {}, "partial", "Azure DevOps denied access; check Code (read) permission."
            if exc.code == 404:
                return (
                    {},
                    "partial",
                    "Azure DevOps project or repository was not found or is inaccessible.",
                )
            return {}, "partial", f"Azure DevOps API request failed with HTTP {exc.code}."
        except (OSError, TimeoutError) as exc:
            return (
                {},
                "partial",
                (
                    tls_failure_message("Azure DevOps API", exc)
                    or "Azure DevOps API request failed or timed out."
                ),
            )
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}, "partial", "Azure DevOps returned invalid JSON."


def collect_azure_devops_git(
    organization: str,
    project: str,
    repository: str,
    since: datetime | None = None,
    until: datetime | None = None,
    token: str | None = None,
    budget: Budget | None = None,
) -> IntegrationResult:
    """Run explicit Azure DevOps Git collection using `ADO_TOKEN` by default.

    `budget` (optional) bounds the requests and seconds; see IntegrationConfig.
    """
    return AzureDevOpsGitAdapter().collect(
        organization,
        project,
        repository,
        IntegrationConfig(target=repository, since=since, until=until, budget=budget),
        token or azure_devops_token(),
    )
