"""Read-only Azure DevOps TFVC changeset collection."""

from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime

from codespyglass.hosted_budget import Budget
from codespyglass.hosted_paging import MALFORMED, StopReason
from codespyglass.integrations.azure_paging import (
    SAFETY_PAGES,
    AdapterPaging,
    backoff_for,
    dict_rows,
    network_cause,
    retry_after_of,
)
from codespyglass.integrations.azure_token import azure_devops_token
from codespyglass.integrations.base import (
    HostedEvidence,
    IntegrationCapabilities,
    IntegrationConfig,
    IntegrationResult,
    finish,
)
from codespyglass.network_tls import tls_failure_message, urlopen_verified

# The safety bound (pages of PAGE_SIZE); --hosted-max-requests/--hosted-max-seconds are the
# working limit when given.
MAX_PAGES = SAFETY_PAGES
PAGE_SIZE = 100
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
API_VERSION = "7.1"
RATE_LIMITED_MESSAGE = "Azure DevOps API rate limit was reached."


class AzureDevOpsTfvcAdapter:
    capabilities = IntegrationCapabilities(
        provider="azure_devops_tfvc",
        product="Azure DevOps TFVC changesets",
        credential_env="ADO_TOKEN",
    )

    def __init__(
        self,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._sleep, self._clock = sleep, clock
        self._retry_after: float | None = None
        self._cause: str | None = None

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

        def done(
            stop: str | None, message: str | None = None, *, ordered: bool = True
        ) -> IntegrationResult:
            # Changesets are listed newest first.
            rows = (
                sorted(evidence, key=lambda item: (item.created_at or "", item.identifier))
                if ordered
                else evidence
            )
            return finish(
                "azure_devops_tfvc", target, self.capabilities, config, rows, stop,
                message=message, limit=MAX_PAGES if stop == StopReason.PAGE_CAP else None,
            )  # fmt: skip

        def url_for(skip: int, top: int) -> str:
            params: dict[str, str | int] = {"$top": top, "$skip": skip, "api-version": API_VERSION}
            if since:
                params["searchCriteria.fromDate"] = since.isoformat().replace("+00:00", "Z")
            if until:
                params["searchCriteria.toDate"] = until.isoformat().replace("+00:00", "Z")
            return f"{endpoint}?{urllib.parse.urlencode(params)}"

        paging = AdapterPaging(
            RATE_LIMITED_MESSAGE, backoff_for(config.budget, self._sleep, self._clock),
            config.budget, "TFVC changesets", lambda: self._retry_after, lambda: self._cause,
        )  # fmt: skip
        result = paging.skip_pages(
            lambda url: self._get_json(url, token), url_for, dict_rows,
            label="changesets", page_size=PAGE_SIZE, max_pages=MAX_PAGES,
            shape_error="Azure DevOps returned an unexpected TFVC response shape.",
        )  # fmt: skip
        for item in result.rows:
            identifier = item.get("changesetId")
            created = item.get("createdDate")
            if not isinstance(identifier, int) or not isinstance(created, str):
                continue
            if self._in_window(created, since, until):
                evidence.append(
                    HostedEvidence(kind="changeset", identifier=str(identifier), created_at=created)
                )
        if result.complete:
            return done(None)
        if result.stop == StopReason.PAGE_CAP:
            return done(StopReason.PAGE_CAP)
        return done(result.stop, result.detail, ordered=False)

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
        """One GET. On failure it records the Retry-After of an HTTP 429 and how a timeout
        happened (for smaller pages) in `_retry_after` and `_cause`."""
        self._retry_after = self._cause = None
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
                self._retry_after = retry_after_of(exc)
                return {}, "partial", RATE_LIMITED_MESSAGE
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
            tls = tls_failure_message("Azure DevOps API", exc)
            self._cause = None if tls else network_cause(exc)
            return {}, "partial", tls or "Azure DevOps API request failed or timed out."
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._cause = MALFORMED  # a gateway's HTML page after a long request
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
