"""Read-only Azure Boards work-item collection via WIQL and batched GETs."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime

from codespyglass.hosted_budget import Budget, budget_note, take_or_note
from codespyglass.integrations.azure_token import azure_devops_token
from codespyglass.integrations.base import (
    HostedEvidence,
    IntegrationCapabilities,
    IntegrationConfig,
    IntegrationResult,
)
from codespyglass.network_tls import tls_failure_message, urlopen_verified

API_VERSION = "7.1"
MAX_WORK_ITEMS = 1000
BATCH_SIZE = 200
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 5 * 1024 * 1024


class AzureBoardsAdapter:
    capabilities = IntegrationCapabilities(
        provider="azure_boards",
        product="Azure Boards work items",
        pull_requests=False,
        reviews=False,
        issues=True,
        ci_metadata=False,
        credential_env="ADO_TOKEN",
    )

    def collect(
        self,
        organization: str,
        project: str,
        config: IntegrationConfig,
        token: str | None,
    ) -> IntegrationResult:
        target = f"{organization}/{project}"
        if not organization.strip() or not project.strip() or "/" in organization or "/" in project:
            return IntegrationResult(
                "azure_boards",
                target,
                "failed",
                self.capabilities,
                message="Provide an explicit organization and project.",
            )
        if config.since and config.until and config.since > config.until:
            return IntegrationResult(
                "azure_boards",
                target,
                "failed",
                self.capabilities,
                message="Collection start must be on or before collection end.",
            )
        if not token:
            return IntegrationResult(
                "azure_boards",
                target,
                "skipped",
                self.capabilities,
                message="Set ADO_TOKEN with Work Items (read) permission to enable Azure Boards collection.",
            )

        organization_path = urllib.parse.quote(organization, safe="")
        project_path = urllib.parse.quote(project, safe="")
        quoted_project = project.replace("'", "''")
        query_parts = [f"[System.TeamProject] = '{quoted_project}'"]
        if config.since:
            since = config.since.astimezone(UTC).isoformat().replace("+00:00", "Z")
            query_parts.append(f"[System.CreatedDate] >= '{since}'")
        if config.until:
            until = config.until.astimezone(UTC).isoformat().replace("+00:00", "Z")
            query_parts.append(f"[System.CreatedDate] <= '{until}'")
        wiql = (
            "SELECT [System.Id] FROM WorkItems WHERE "
            + " AND ".join(query_parts)
            + " ORDER BY [System.CreatedDate] DESC"
        )
        query_url = (
            f"https://dev.azure.com/{organization_path}/{project_path}/_apis/wit/wiql?"
            + urllib.parse.urlencode({"$top": MAX_WORK_ITEMS, "api-version": API_VERSION})
        )
        stopped = take_or_note(config.budget, "Azure Boards work items")
        if stopped is not None:
            return IntegrationResult(
                "azure_boards", target, "partial", self.capabilities, message=stopped
            )
        query_result, status, message = self._request_json(
            query_url, token, method="POST", body={"query": wiql}
        )
        if status != "completed":
            return IntegrationResult(
                "azure_boards", target, "partial", self.capabilities, message=message
            )
        refs = query_result.get("workItems")
        if not isinstance(refs, list) or any(not isinstance(ref, dict) for ref in refs):
            return IntegrationResult(
                "azure_boards",
                target,
                "partial",
                self.capabilities,
                message="Azure Boards returned an unexpected WIQL response shape.",
            )
        ids = [ref.get("id") for ref in refs if isinstance(ref.get("id"), int)]
        partial = len(ids) >= MAX_WORK_ITEMS
        if len(ids) != len(refs):
            partial = True
        evidence: list[HostedEvidence] = []
        fields = "System.Id,System.WorkItemType,System.State,System.CreatedDate,System.ChangedDate"
        base_url = f"https://dev.azure.com/{organization_path}/{project_path}/_apis/wit/workitems"
        for start in range(0, len(ids), BATCH_SIZE):
            id_values = ids[start : start + BATCH_SIZE]
            details_url = f"{base_url}?" + urllib.parse.urlencode(
                {
                    "ids": ",".join(str(identifier) for identifier in id_values),
                    "fields": fields,
                    "api-version": API_VERSION,
                }
            )
            if take_or_note(config.budget, "Azure Boards work items") is not None:
                partial = True
                break
            details, details_status, _details_message = self._request_json(details_url, token)
            if details_status != "completed":
                partial = True
                continue
            rows = details.get("value")
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                partial = True
                continue
            returned_ids = {row.get("id") for row in rows if isinstance(row.get("id"), int)}
            if returned_ids != set(id_values):
                partial = True
            for row in rows:
                identifier = row.get("id")
                values = row.get("fields")
                if not isinstance(identifier, int) or not isinstance(values, dict):
                    partial = True
                    continue
                created = values.get("System.CreatedDate")
                if not isinstance(created, str):
                    partial = True
                    continue
                evidence.append(
                    HostedEvidence(
                        kind="work_item",
                        identifier=str(identifier),
                        state=self._optional_string(values.get("System.State")),
                        created_at=created,
                        updated_at=self._optional_string(values.get("System.ChangedDate")),
                        detail=f"type={self._optional_string(values.get('System.WorkItemType')) or 'unknown'}",
                    )
                )
        return IntegrationResult(
            "azure_boards",
            target,
            "partial" if partial else "completed",
            self.capabilities,
            sorted(evidence, key=lambda record: record.identifier),
            budget_note(config.budget)
            or (
                "The result cap was reached or some work-item details were unavailable."
                if partial
                else None
            ),
        )

    @staticmethod
    def _optional_string(value: object) -> str | None:
        return value if isinstance(value, str) else None

    def _request_json(
        self,
        url: str,
        token: str,
        method: str = "GET",
        body: dict[str, str] | None = None,
    ) -> tuple[dict[str, object], str, str | None]:
        encoded = base64.b64encode(f":{token}".encode()).decode("ascii")
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8") if body is not None else None,
            method=method,
            headers={
                "Accept": "application/json",
                "Authorization": f"Basic {encoded}",
                "Content-Type": "application/json",
                "User-Agent": "CodeSpyglass",
            },
        )
        try:
            with urlopen_verified(request, timeout=TIMEOUT_SECONDS, read_only=True) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return {}, "partial", "Azure Boards response exceeded the configured size limit."
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                return {}, "partial", "Azure Boards returned an unexpected response shape."
            return payload, "completed", None
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return {}, "partial", "Azure Boards API rate limit was reached."
            if exc.code in {401, 403}:
                return (
                    {},
                    "partial",
                    "Azure Boards denied access; check Work Items (read) permission.",
                )
            if exc.code == 404:
                return (
                    {},
                    "partial",
                    "Azure Boards project or work item was not found or is inaccessible.",
                )
            return {}, "partial", f"Azure Boards API request failed with HTTP {exc.code}."
        except (OSError, TimeoutError) as exc:
            return (
                {},
                "partial",
                (
                    tls_failure_message("Azure Boards API", exc)
                    or "Azure Boards API request failed or timed out."
                ),
            )
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}, "partial", "Azure Boards returned invalid JSON."


def collect_azure_boards(
    organization: str,
    project: str,
    since: datetime | None = None,
    until: datetime | None = None,
    token: str | None = None,
    budget: Budget | None = None,
) -> IntegrationResult:
    """Run explicit Azure Boards collection using the existing `ADO_TOKEN`.

    `budget` (optional) bounds the requests and seconds; see IntegrationConfig.
    """
    return AzureBoardsAdapter().collect(
        organization,
        project,
        IntegrationConfig(target=project, since=since, until=until, budget=budget),
        token or azure_devops_token(),
    )
