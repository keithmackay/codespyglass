"""Read-only Azure DevOps Git pull request collection."""

from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from codespyglass.hosted_budget import Budget
from codespyglass.hosted_paging import MALFORMED, StopReason
from codespyglass.integrations.azure_paging import (
    SAFETY_PAGES,
    AdapterPaging,
    backoff_for,
    dict_rows,
    network_cause,
    retry_after_of,
    utc_stamp,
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
RATE_LIMITED_MESSAGE = "Azure DevOps API rate limit was reached."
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

        def done(
            stop: str | None, message: str | None = None, *, ordered: bool = True
        ) -> IntegrationResult:
            # Azure DevOps lists pull requests newest first.
            rows = sorted(evidence, key=lambda item: item.identifier) if ordered else evidence
            return finish(
                "azure_devops_git", target, self.capabilities, config, rows, stop,
                message=message, limit=MAX_PAGES if stop == StopReason.PAGE_CAP else None,
            )  # fmt: skip

        def url_for(skip: int, top: int) -> str:
            params: dict[str, str | int] = {"searchCriteria.status": "all"}
            if since or until:
                # Created-date bounds (documented for Get Pull Requests), one second wider
                # either side because their inclusiveness is not stated; rows are filtered
                # to the window again below.
                params["searchCriteria.queryTimeRangeType"] = "created"
            if since:
                params["searchCriteria.minTime"] = utc_stamp(since - timedelta(seconds=1))
            if until:
                params["searchCriteria.maxTime"] = utc_stamp(until + timedelta(seconds=1))
            params.update({"$top": top, "$skip": skip, "api-version": API_VERSION})
            return f"{base_url}?{urllib.parse.urlencode(params)}"

        paging = AdapterPaging(
            RATE_LIMITED_MESSAGE, backoff_for(config.budget, self._sleep, self._clock),
            config.budget, "Azure DevOps Git pull requests",
            lambda: self._retry_after, lambda: self._cause,
        )  # fmt: skip
        result = paging.skip_pages(
            lambda url: self._get_json(url, token), url_for, dict_rows,
            label="pull requests", page_size=PAGE_SIZE, max_pages=MAX_PAGES,
            shape_error="Azure DevOps returned an unexpected response shape.",
        )  # fmt: skip
        for item in result.rows:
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
        if result.complete:
            return done(None)
        if result.stop == StopReason.PAGE_CAP:
            return done(StopReason.PAGE_CAP)
        return done(result.stop, result.detail, ordered=False)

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
                    "Azure DevOps project or repository was not found or is inaccessible.",
                )
            return {}, "partial", f"Azure DevOps API request failed with HTTP {exc.code}."
        except (OSError, TimeoutError) as exc:
            tls = tls_failure_message("Azure DevOps API", exc)
            self._cause = None if tls else network_cause(exc)
            return {}, "partial", tls or "Azure DevOps API request failed or timed out."
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._cause = MALFORMED  # a gateway's HTML page after a long request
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
