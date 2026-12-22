"""GitHub REST API adapter for explicitly selected repositories."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from typing import Any

from codespyglass.env_file import credential
from codespyglass.hosted_coverage import NOT_READ, Coverage, Window
from codespyglass.hosted_paging import StopReason
from codespyglass.integrations.base import (
    HostedEvidence,
    IntegrationCapabilities,
    IntegrationConfig,
    IntegrationResult,
    list_coverage,
)
from codespyglass.network_tls import tls_failure_message, urlopen_verified

API_ROOT = "https://api.github.com"
MAX_PAGES = 20
PAGE_SIZE = 100
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
REPO_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
RATE_LIMITED_MESSAGE = "GitHub API rate limit was reached."
PAGE_CAP_MESSAGE = "GitHub pagination reached the configured 20-page limit."
PULL_REQUESTS = "GitHub pull requests"
ISSUES = "GitHub issues"


def _string_field(record: dict[str, object], key: str) -> str | None:
    value = record.get(key)
    return value if isinstance(value, str) else None


class GitHubAdapter:
    capabilities = IntegrationCapabilities(
        provider="github",
        product="GitHub repository (pull requests, reviews, issues)",
        pull_requests=True,
        reviews=True,
        issues=True,
        ci_metadata=False,
        credential_env="GITHUB_TOKEN",
    )

    def collect(self, config: IntegrationConfig, token: str | None) -> IntegrationResult:
        if not REPO_PATTERN.fullmatch(config.target):
            return IntegrationResult(
                "github",
                config.target,
                "failed",
                self.capabilities,
                message="Target must be an explicit owner/repository pair.",
            )
        if config.since and config.until and config.since > config.until:
            return IntegrationResult(
                "github",
                config.target,
                "failed",
                self.capabilities,
                message="Collection start must be on or before collection end.",
            )
        if not token:
            return IntegrationResult(
                "github",
                config.target,
                "skipped",
                self.capabilities,
                message="Set GITHUB_TOKEN to enable the opt-in read-only GitHub collection.",
            )

        since = (
            config.since.astimezone(UTC).isoformat().replace("+00:00", "Z")
            if config.since
            else None
        )
        until = (
            config.until.astimezone(UTC).isoformat().replace("+00:00", "Z")
            if config.until
            else None
        )
        evidence: list[HostedEvidence] = []
        partial = False
        for endpoint, kind in (("pulls?state=all&sort=created&direction=asc", "pull_request"),):
            records, status, message = self._collect_endpoint(config.target, endpoint, token)
            if status != "completed":
                stop = _stop_of(message)
                unread = Coverage(NOT_READ, 0, Window.times(config.since, config.until))
                return IntegrationResult(
                    "github", config.target, "partial", self.capabilities, evidence, message,
                    [_list_record(config, evidence, stop, PULL_REQUESTS),
                     unread.record(ISSUES)],
                )  # fmt: skip
            for item in records:
                created = item.get("created_at")
                if not isinstance(created, str) or not self._in_window(created, since, until):
                    continue
                number = item.get("number")
                if not isinstance(number, int):
                    continue
                reviewers: set[str] = set()
                review_states: dict[str, str] = {}
                review_timestamps: list[str] = []
                review_records, review_status, _ = self._collect_endpoint(
                    config.target, f"pulls/{number}/reviews", token
                )
                if review_status != "completed":
                    partial = True
                for review in review_records:
                    user = review.get("user")
                    login = user.get("login") if isinstance(user, dict) else None
                    if isinstance(login, str):
                        reviewers.add(login)
                        state = _string_field(review, "state")
                        if state:
                            review_states[login] = state
                    submitted = _string_field(review, "submitted_at")
                    if submitted:
                        review_timestamps.append(submitted)
                user = item.get("user")
                author = user.get("login") if isinstance(user, dict) else None
                evidence.append(
                    HostedEvidence(
                        kind=kind,
                        identifier=str(number),
                        state=_string_field(item, "state"),
                        created_at=created,
                        updated_at=_string_field(item, "updated_at"),
                        reviewers=tuple(sorted(reviewers, key=str.casefold)),
                        review_states=tuple(
                            f"{login}:{review_states[login]}"
                            for login in sorted(review_states, key=str.casefold)
                        ),
                        last_reviewed_at=max(review_timestamps) if review_timestamps else None,
                        detail=f"author={author}; draft={bool(item.get('draft', False))}",
                    )
                )
        issue_stop = None
        for endpoint, kind in (("issues?state=all&sort=created&direction=asc", "issue"),):
            records, status, message = self._collect_endpoint(config.target, endpoint, token)
            if status != "completed":
                partial = True
                issue_stop = _stop_of(message)
                continue
            for item in records:
                if "pull_request" in item:
                    continue
                created = item.get("created_at")
                number = item.get("number")
                if not isinstance(created, str) or not self._in_window(created, since, until):
                    continue
                if not isinstance(number, int):
                    continue
                evidence.append(
                    HostedEvidence(
                        kind=kind,
                        identifier=str(number),
                        state=_string_field(item, "state"),
                        created_at=created,
                        updated_at=_string_field(item, "updated_at"),
                    )
                )
        return IntegrationResult(
            "github",
            config.target,
            "partial" if partial else "completed",
            self.capabilities,
            sorted(evidence, key=lambda item: (item.kind, item.identifier)),
            "Some issue or review details were unavailable." if partial else None,
            [
                _list_record(config, evidence, None, PULL_REQUESTS),
                _list_record(config, evidence, issue_stop, ISSUES),
            ],
        )

    @staticmethod
    def _in_window(created: str, since: str | None, until: str | None) -> bool:
        try:
            timestamp = datetime.fromisoformat(created).astimezone(UTC)
        except ValueError:
            return False
        lower = datetime.fromisoformat(since) if since else None
        upper = datetime.fromisoformat(until) if until else None
        return not ((lower and timestamp < lower) or (upper and timestamp > upper))

    def _collect_endpoint(
        self, target: str, endpoint: str, token: str
    ) -> tuple[list[dict[str, object]], str, str | None]:
        collected: list[dict[str, object]] = []
        for page in range(1, MAX_PAGES + 1):
            query = urllib.parse.urlencode({"per_page": PAGE_SIZE, "page": page})
            url = (
                f"{API_ROOT}/repos/{target}/{endpoint}&{query}"
                if "?" in endpoint
                else f"{API_ROOT}/repos/{target}/{endpoint}?{query}"
            )
            request = urllib.request.Request(
                url,
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {token}",
                    "X-GitHub-Api-Version": "2022-11-28",
                    "User-Agent": "CodeSpyglass",
                },
            )
            try:
                with urlopen_verified(request, timeout=TIMEOUT_SECONDS) as response:
                    response_headers = getattr(response, "headers", {})
                    link_header = response_headers.get("Link", "")
                    raw = response.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    return (
                        collected,
                        "partial",
                        "GitHub response exceeded the configured size limit.",
                    )
                payload = json.loads(raw)
                if not isinstance(payload, list) or any(
                    not isinstance(item, dict) for item in payload
                ):
                    return collected, "partial", "GitHub returned an unexpected response shape."
                collected.extend(payload)
                if 'rel="next"' not in link_header:
                    return collected, "completed", None
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    return (
                        collected,
                        "partial",
                        "GitHub resource was not found or is not accessible.",
                    )
                if exc.code == 429:
                    return collected, "partial", RATE_LIMITED_MESSAGE
                if exc.code == 403 and exc.headers.get("X-RateLimit-Remaining") == "0":
                    return collected, "partial", RATE_LIMITED_MESSAGE
                if exc.code in {401, 403}:
                    return (
                        collected,
                        "partial",
                        "GitHub denied access; check the token's read-only permissions.",
                    )
                return collected, "partial", f"GitHub API request failed with HTTP {exc.code}."
            except (OSError, TimeoutError) as exc:
                return (
                    collected,
                    "partial",
                    (
                        tls_failure_message("GitHub API", exc)
                        or "GitHub API request failed or timed out."
                    ),
                )
            except (json.JSONDecodeError, UnicodeDecodeError):
                return collected, "partial", "GitHub returned invalid JSON."
        return collected, "partial", PAGE_CAP_MESSAGE


def collect_github(
    target: str,
    since: datetime | None = None,
    until: datetime | None = None,
    token: str | None = None,
) -> IntegrationResult:
    """Run an explicit GitHub collection; default credential comes from environment."""
    return GitHubAdapter().collect(
        IntegrationConfig(target=target, since=since, until=until),
        token or credential("GITHUB_TOKEN"),
    )


def _stop_of(message: str | None) -> str:
    """The stop behind a list's message: the rate limit, the page cap, or an error."""
    if message == RATE_LIMITED_MESSAGE:
        return StopReason.RATE_LIMITED
    if message == PAGE_CAP_MESSAGE:
        return StopReason.PAGE_CAP
    return StopReason.ERROR


def _list_record(
    config: IntegrationConfig, evidence: list[HostedEvidence], stop: str | None, noun: str
) -> dict[str, Any]:
    """One list's coverage record; the lists are read oldest first. The message wording is
    GitHub's own and unchanged; the record is additive."""
    kind = "pull_request" if noun == PULL_REQUESTS else "issue"
    created = [item.created_at for item in evidence if item.kind == kind]
    if stop is not None and kind == "issue":
        created = []  # a list cut short keeps no issues, as before
    limit = MAX_PAGES if stop == StopReason.PAGE_CAP else None
    return list_coverage(config, created, stop, newest_first=False, limit=limit).record(noun)
