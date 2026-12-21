"""Read-only Bitbucket Cloud pull request collection."""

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
SLUG_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+$")
API_ORIGIN = "https://api.bitbucket.org"


class BitbucketCloudAdapter:
    capabilities = IntegrationCapabilities(
        provider="bitbucket_cloud",
        product="Bitbucket Cloud repository pull requests",
        pull_requests=True,
        reviews=True,
        issues=False,
        ci_metadata=False,
        credential_env="BITBUCKET_TOKEN",
    )

    def collect(
        self,
        workspace: str,
        repository: str,
        config: IntegrationConfig,
        token: str | None,
    ) -> IntegrationResult:
        target = f"{workspace}/{repository}"
        if not SLUG_PATTERN.fullmatch(workspace) or not SLUG_PATTERN.fullmatch(repository):
            return IntegrationResult(
                "bitbucket_cloud",
                target,
                "failed",
                self.capabilities,
                message="Provide an explicit Bitbucket Cloud workspace and repository slug.",
            )
        if config.since and config.until and config.since > config.until:
            return IntegrationResult(
                "bitbucket_cloud",
                target,
                "failed",
                self.capabilities,
                message="Collection start must be on or before collection end.",
            )
        if not token:
            return IntegrationResult(
                "bitbucket_cloud",
                target,
                "skipped",
                self.capabilities,
                message="Set BITBUCKET_TOKEN with read:pullrequest:bitbucket permission to enable collection.",
            )

        base_url = (
            f"{API_ORIGIN}/2.0/repositories/{urllib.parse.quote(workspace, safe='')}/"
            f"{urllib.parse.quote(repository, safe='')}/pullrequests"
        )
        params = urllib.parse.urlencode(
            [
                ("pagelen", PAGE_SIZE),
                ("state", "OPEN"),
                ("state", "MERGED"),
                ("state", "DECLINED"),
                (
                    "fields",
                    "next,values.id,values.state,values.created_on,values.updated_on,values.reviewers.nickname,values.reviewers.approved,values.reviewers.state",
                ),
            ]
        )
        next_url: str | None = f"{base_url}?{params}"
        evidence: list[HostedEvidence] = []
        for _page in range(MAX_PAGES):
            if next_url is None:
                break
            if not self._is_api_url(next_url):
                return IntegrationResult(
                    "bitbucket_cloud",
                    target,
                    "partial",
                    self.capabilities,
                    evidence=evidence,
                    message="Bitbucket pagination returned an unexpected host.",
                )
            stopped = take_or_note(config.budget, "Bitbucket pull requests")
            if stopped is not None:
                return IntegrationResult(
                    "bitbucket_cloud",
                    target,
                    "partial",
                    self.capabilities,
                    evidence=sorted(evidence, key=lambda record: record.identifier),
                    message=stopped,
                )
            payload, status, message = self._get_json(next_url, token)
            if status != "completed":
                return IntegrationResult(
                    "bitbucket_cloud",
                    target,
                    "partial",
                    self.capabilities,
                    evidence=evidence,
                    message=message,
                )
            values = payload.get("values")
            if not isinstance(values, list) or any(not isinstance(value, dict) for value in values):
                return IntegrationResult(
                    "bitbucket_cloud",
                    target,
                    "partial",
                    self.capabilities,
                    evidence=evidence,
                    message="Bitbucket returned an unexpected response shape.",
                )
            for item in values:
                identifier = item.get("id")
                created = item.get("created_on")
                if not isinstance(identifier, int) or not isinstance(created, str):
                    continue
                if not self._in_window(created, config):
                    continue
                reviewers: list[tuple[str, str]] = []
                reviewer_rows = item.get("reviewers", [])
                if isinstance(reviewer_rows, list):
                    for reviewer in reviewer_rows:
                        if not isinstance(reviewer, dict):
                            continue
                        nickname = reviewer.get("nickname")
                        if not isinstance(nickname, str):
                            continue
                        state = reviewer.get("state")
                        approved = reviewer.get("approved")
                        if approved is True:
                            vote = "approved"
                        elif isinstance(state, str):
                            vote = state.casefold()
                        else:
                            vote = "no_vote"
                        reviewers.append((nickname, vote))
                evidence.append(
                    HostedEvidence(
                        kind="pull_request",
                        identifier=str(identifier),
                        state=self._string(item, "state"),
                        created_at=created,
                        updated_at=self._string(item, "updated_on"),
                        reviewers=tuple(sorted({name for name, _ in reviewers}, key=str.casefold)),
                        review_states=tuple(
                            f"{name}:{vote}"
                            for name, vote in sorted(
                                reviewers, key=lambda record: record[0].casefold()
                            )
                        ),
                    )
                )
            next_value = payload.get("next")
            next_url = next_value if isinstance(next_value, str) and next_value else None
        else:
            return IntegrationResult(
                "bitbucket_cloud",
                target,
                "partial",
                self.capabilities,
                evidence=sorted(evidence, key=lambda record: record.identifier),
                message="Bitbucket pagination reached the configured 20-page limit.",
            )
        return IntegrationResult(
            "bitbucket_cloud",
            target,
            "completed",
            self.capabilities,
            sorted(evidence, key=lambda record: record.identifier),
        )

    @staticmethod
    def _is_api_url(url: str) -> bool:
        parsed = urllib.parse.urlsplit(url)
        return parsed.scheme == "https" and parsed.netloc.lower() == "api.bitbucket.org"

    @staticmethod
    def _in_window(created: str, config: IntegrationConfig) -> bool:
        try:
            timestamp = datetime.fromisoformat(created).astimezone(UTC)
        except ValueError:
            return False
        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        return not ((since and timestamp < since) or (until and timestamp > until))

    @staticmethod
    def _string(record: dict[str, object], key: str) -> str | None:
        value = record.get(key)
        return value if isinstance(value, str) else None

    def _get_json(self, url: str, token: str) -> tuple[dict[str, object], str, str | None]:
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {token}",
                "User-Agent": "CodeSpyglass",
            },
        )
        try:
            with urlopen_verified(request, timeout=TIMEOUT_SECONDS) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return {}, "partial", "Bitbucket response exceeded the configured size limit."
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                return {}, "partial", "Bitbucket returned an unexpected response shape."
            return payload, "completed", None
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return {}, "partial", "Bitbucket API rate limit was reached."
            if exc.code in {401, 403}:
                return {}, "partial", "Bitbucket denied access; check read pull request permission."
            if exc.code == 404:
                return (
                    {},
                    "partial",
                    "Bitbucket workspace or repository was not found or is inaccessible.",
                )
            return {}, "partial", f"Bitbucket API request failed with HTTP {exc.code}."
        except (OSError, TimeoutError) as exc:
            return (
                {},
                "partial",
                (
                    tls_failure_message("Bitbucket API", exc)
                    or "Bitbucket API request failed or timed out."
                ),
            )
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}, "partial", "Bitbucket returned invalid JSON."


def collect_bitbucket_cloud(
    workspace: str,
    repository: str,
    since: datetime | None = None,
    until: datetime | None = None,
    token: str | None = None,
    budget: Budget | None = None,
) -> IntegrationResult:
    """Collect Bitbucket Cloud PR evidence using `BITBUCKET_TOKEN` by default.

    `budget` (optional) bounds the requests and seconds; see IntegrationConfig.
    """
    return BitbucketCloudAdapter().collect(
        workspace,
        repository,
        IntegrationConfig(
            target=f"{workspace}/{repository}", since=since, until=until, budget=budget
        ),
        token or os.environ.get("BITBUCKET_TOKEN"),
    )
