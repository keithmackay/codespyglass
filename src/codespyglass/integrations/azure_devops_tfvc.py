"""Read-only Azure DevOps TFVC changeset collection."""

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


class AzureDevOpsTfvcAdapter:
    capabilities = IntegrationCapabilities(
        provider="azure_devops_tfvc",
        product="Azure DevOps TFVC changesets",
        credential_env="ADO_TOKEN",
    )

    def collect(
        self,
        organization: str,
        project: str,
        config: IntegrationConfig,
        token: str | None,
        host: str | None = None,
    ) -> IntegrationResult:
        target = f"{organization}/{project}" if organization else project
        if not project.strip() or (not organization.strip() and not host):
            return IntegrationResult(
                "azure_devops_tfvc",
                target,
                "failed",
                self.capabilities,
                message="Provide an explicit project and an organization or collection URL.",
            )
        if "/" in project or (organization and "/" in organization):
            return IntegrationResult(
                "azure_devops_tfvc",
                target,
                "failed",
                self.capabilities,
                message="Organization and project must be separate values.",
            )
        if config.since and config.until and config.since > config.until:
            return IntegrationResult(
                "azure_devops_tfvc",
                target,
                "failed",
                self.capabilities,
                message="Collection start must be on or before collection end.",
            )
        try:
            base_url = self._base_url(organization, host)
        except ValueError as exc:
            return IntegrationResult(
                "azure_devops_tfvc", target, "failed", self.capabilities, message=str(exc)
            )
        if not token:
            return IntegrationResult(
                "azure_devops_tfvc",
                target,
                "skipped",
                self.capabilities,
                message="Set ADO_TOKEN with Code (read) permission to enable TFVC collection.",
            )

        endpoint = f"{base_url}/{urllib.parse.quote(project, safe='')}/_apis/tfvc/changesets"
        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        evidence: list[HostedEvidence] = []
        for page in range(MAX_PAGES):
            params: dict[str, str | int] = {
                "$top": PAGE_SIZE,
                "$skip": page * PAGE_SIZE,
                "api-version": API_VERSION,
            }
            if since:
                params["searchCriteria.fromDate"] = since.isoformat().replace("+00:00", "Z")
            if until:
                params["searchCriteria.toDate"] = until.isoformat().replace("+00:00", "Z")
            query = urllib.parse.urlencode(params)
            stopped = take_or_note(config.budget, "TFVC changesets")
            if stopped is not None:
                return IntegrationResult(
                    "azure_devops_tfvc",
                    target,
                    "partial",
                    self.capabilities,
                    evidence=evidence,
                    message=stopped,
                )
            payload, status, message = self._get_json(f"{endpoint}?{query}", token)
            if status != "completed":
                return IntegrationResult(
                    "azure_devops_tfvc",
                    target,
                    "partial",
                    self.capabilities,
                    evidence=evidence,
                    message=message,
                )
            rows = payload.get("value")
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                return IntegrationResult(
                    "azure_devops_tfvc",
                    target,
                    "partial",
                    self.capabilities,
                    evidence=evidence,
                    message="Azure DevOps returned an unexpected TFVC response shape.",
                )
            for item in rows:
                identifier = item.get("changesetId")
                created = item.get("createdDate")
                if not isinstance(identifier, int) or not isinstance(created, str):
                    continue
                if self._in_window(created, since, until):
                    evidence.append(
                        HostedEvidence(
                            kind="changeset", identifier=str(identifier), created_at=created
                        )
                    )
            if len(rows) < PAGE_SIZE:
                return IntegrationResult(
                    "azure_devops_tfvc",
                    target,
                    "completed",
                    self.capabilities,
                    sorted(evidence, key=lambda item: (item.created_at or "", item.identifier)),
                )
        return IntegrationResult(
            "azure_devops_tfvc",
            target,
            "partial",
            self.capabilities,
            sorted(evidence, key=lambda item: (item.created_at or "", item.identifier)),
            "TFVC pagination reached the configured 20-page limit.",
        )

    @staticmethod
    def _base_url(organization: str, host: str | None) -> str:
        if host is None:
            if not organization.strip():
                raise ValueError("Provide an Azure DevOps organization or collection URL.")
            return f"https://dev.azure.com/{urllib.parse.quote(organization, safe='')}"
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
                "Azure DevOps host must be an HTTPS base URL without credentials, query, or fragment."
            )
        return f"https://{parsed.netloc.lower()}{parsed.path.rstrip('/')}"

    @staticmethod
    def _in_window(created: str, since: datetime | None, until: datetime | None) -> bool:
        try:
            timestamp = datetime.fromisoformat(created).astimezone(UTC)
        except ValueError:
            return False
        return not ((since and timestamp < since) or (until and timestamp > until))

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
                    "Azure DevOps project or collection was not found or is inaccessible.",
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


def collect_azure_devops_tfvc(
    organization: str,
    project: str,
    since: datetime | None = None,
    until: datetime | None = None,
    token: str | None = None,
    host: str | None = None,
    budget: Budget | None = None,
) -> IntegrationResult:
    """Collect TFVC changeset metadata for one explicitly selected project.

    `budget` (optional) bounds the requests and seconds; see IntegrationConfig.
    """
    return AzureDevOpsTfvcAdapter().collect(
        organization,
        project,
        IntegrationConfig(
            target=f"{organization}/{project}", since=since, until=until, budget=budget
        ),
        token or azure_devops_token(),
        host,
    )
