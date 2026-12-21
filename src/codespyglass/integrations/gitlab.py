"""GitLab REST API adapter for explicitly selected projects."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime

from codespyglass.hosted_budget import Budget, take_or_note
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

MAX_PAGES = 20
PAGE_SIZE = 100
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
PROJECT_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
RATE_LIMITED_MESSAGE = "GitLab API rate limit was reached."
# An internal marker: the result's message is the coverage sentence instead.
PAGE_CAP_MESSAGE = "GitLab pagination reached the configured 20-page limit."
DETAILS_MISSING = "Some approval or issue details were unavailable."
MERGE_REQUESTS = "GitLab merge requests"
ISSUES = "GitLab issues"


def _string_field(record: dict[str, object], key: str) -> str | None:
    value = record.get(key)
    return value if isinstance(value, str) else None


class GitLabAdapter:
    capabilities = IntegrationCapabilities(
        provider="gitlab",
        product="GitLab project (merge requests, approvals, issues)",
        pull_requests=True,
        reviews=True,
        issues=True,
        ci_metadata=False,
        credential_env="GITLAB_TOKEN",
    )

    def __init__(self, host: str = "https://gitlab.com") -> None:
        parsed = urllib.parse.urlsplit(host)
        if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
            raise ValueError("GitLab host must be an HTTPS origin without credentials or a path")
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise ValueError("GitLab host must be an HTTPS origin without credentials or a path")
        self.origin = f"https://{parsed.netloc.lower()}"
        self.budget: Budget | None = None  # the current collection's budget (IntegrationConfig)

    def collect(
        self,
        config: IntegrationConfig,
        token: str | None,
        project: str | None = None,
    ) -> IntegrationResult:
        project_path = project or config.target
        if not PROJECT_PATTERN.fullmatch(project_path):
            return IntegrationResult(
                "gitlab",
                project_path,
                "failed",
                self.capabilities,
                message="Target must be an explicit GitLab project path.",
            )
        if config.since and config.until and config.since > config.until:
            return IntegrationResult(
                "gitlab",
                project_path,
                "failed",
                self.capabilities,
                message="Collection start must be on or before collection end.",
            )
        if not token:
            return IntegrationResult(
                "gitlab",
                project_path,
                "skipped",
                self.capabilities,
                message="Set GITLAB_TOKEN with read_api scope to enable GitLab collection.",
            )

        project_id = urllib.parse.quote(project_path, safe="")
        query = urllib.parse.urlencode({"state": "all", "scope": "all", "per_page": PAGE_SIZE})
        evidence: list[HostedEvidence] = []
        partial = False
        self.budget = config.budget
        merge_requests, status, message = self._collect_endpoint(
            f"/api/v4/projects/{project_id}/merge_requests?{query}", token
        )
        if status != "completed":
            # As before, no merge request is kept when the first list is cut short.
            stop = self._stop_of(message)
            merged = list_coverage(config, [], stop, limit=self._limit(stop)).record(MERGE_REQUESTS)
            unread = Coverage(NOT_READ, 0, Window.times(config.since, config.until))
            return IntegrationResult(
                "gitlab", project_path, "partial", self.capabilities,
                message=message if stop == StopReason.ERROR else merged["sentence"],
                coverage=[merged, unread.record(ISSUES)],
            )  # fmt: skip
        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        for item in merge_requests:
            created = _string_field(item, "created_at")
            iid = item.get("iid")
            if not isinstance(created, str) or not self._in_window(created, since, until):
                continue
            if not isinstance(iid, int):
                continue
            approvals, approval_status, _ = self._collect_object(
                f"/api/v4/projects/{project_id}/merge_requests/{iid}/approvals", token
            )
            if approval_status != "completed":
                partial = True
            approvers: set[str] = set()
            approved_times: list[str] = []
            approved_by = approvals.get("approved_by", [])
            if isinstance(approved_by, list):
                for approval in approved_by:
                    if not isinstance(approval, dict):
                        continue
                    user = approval.get("user")
                    username = user.get("username") if isinstance(user, dict) else None
                    if isinstance(username, str):
                        approvers.add(username)
                    approved_at = approval.get("approved_at")
                    if isinstance(approved_at, str):
                        approved_times.append(approved_at)
            evidence.append(
                HostedEvidence(
                    kind="merge_request",
                    identifier=str(iid),
                    state=_string_field(item, "state"),
                    created_at=created,
                    updated_at=_string_field(item, "updated_at"),
                    reviewers=tuple(sorted(approvers, key=str.casefold)),
                    review_states=tuple("approved" for _ in sorted(approvers, key=str.casefold)),
                    last_reviewed_at=max(approved_times) if approved_times else None,
                )
            )

        issues, issue_status, _issue_message = self._collect_endpoint(
            f"/api/v4/projects/{project_id}/issues?{query}", token
        )
        issue_stop = None
        if issue_status != "completed":
            partial = True
            issue_stop = self._stop_of(_issue_message)
        else:
            for item in issues:
                created = _string_field(item, "created_at")
                iid = item.get("iid")
                if not isinstance(created, str) or not self._in_window(created, since, until):
                    continue
                if isinstance(iid, int):
                    evidence.append(
                        HostedEvidence(
                            kind="issue",
                            identifier=str(iid),
                            state=_string_field(item, "state"),
                            created_at=created,
                            updated_at=_string_field(item, "updated_at"),
                        )
                    )
        merged = list_coverage(
            config, [item.created_at for item in evidence if item.kind == "merge_request"], None
        ).record(MERGE_REQUESTS)
        issues_record = list_coverage(
            config, [item.created_at for item in evidence if item.kind == "issue"], issue_stop,
            limit=self._limit(issue_stop),
        ).record(ISSUES)  # fmt: skip
        # A failed issue list keeps its sanitised reason out of the message, as before; a
        # stopped one says how much of the window was read.
        stopped = issue_stop not in {None, StopReason.ERROR}
        return IntegrationResult(
            "gitlab",
            project_path,
            "partial" if partial else "completed",
            self.capabilities,
            sorted(evidence, key=lambda record: (record.kind, record.identifier)),
            " ".join(
                filter(
                    None,
                    [
                        DETAILS_MISSING if partial else None,
                        issues_record["sentence"] if stopped else None,
                    ],
                )
            )
            or None,
            [merged, issues_record],
        )

    def _stop_of(self, message: str | None) -> str:
        """The stop behind a list's message: the rate limit, the page cap, the budget, or an
        error."""
        if message == RATE_LIMITED_MESSAGE:
            return StopReason.RATE_LIMITED
        if message == PAGE_CAP_MESSAGE:
            return StopReason.PAGE_CAP
        if (
            self.budget is not None
            and self.budget.budget_stop
            and message == (self.budget.stopped_note())
        ):
            return self.budget.budget_stop
        return StopReason.ERROR

    @staticmethod
    def _limit(stop: str | None) -> int | None:
        return MAX_PAGES if stop == StopReason.PAGE_CAP else None

    @staticmethod
    def _in_window(created: str, since: datetime | None, until: datetime | None) -> bool:
        try:
            timestamp = datetime.fromisoformat(created).astimezone(UTC)
        except ValueError:
            return False
        return not ((since and timestamp < since) or (until and timestamp > until))

    def _collect_object(self, path: str, token: str) -> tuple[dict[str, object], str, str | None]:
        stopped = take_or_note(self.budget, "GitLab approvals")
        if stopped is not None:
            return {}, "partial", stopped
        try:
            payload = self._request_json(f"{self.origin}{path}", token)
        except _ApiFailure as exc:
            return {}, "partial", str(exc)
        if not isinstance(payload, dict):
            return {}, "partial", "GitLab returned an unexpected response shape."
        return payload, "completed", None

    def _collect_endpoint(
        self, path: str, token: str
    ) -> tuple[list[dict[str, object]], str, str | None]:
        next_url: str | None = f"{self.origin}{path}"
        collected: list[dict[str, object]] = []
        for _page in range(MAX_PAGES):
            if next_url is None:
                return collected, "completed", None
            if not self._same_origin(next_url):
                return collected, "partial", "GitLab pagination returned an unexpected host."
            stopped = take_or_note(self.budget, "GitLab lists")
            if stopped is not None:
                return collected, "partial", stopped
            try:
                payload, link = self._request_json_with_link(next_url, token)
            except _ApiFailure as exc:
                return collected, "partial", str(exc)
            if not isinstance(payload, list) or any(not isinstance(row, dict) for row in payload):
                return collected, "partial", "GitLab returned an unexpected response shape."
            collected.extend(payload)
            next_url = self._next_link(link)
            if next_url is None:
                return collected, "completed", None
        return collected, "partial", PAGE_CAP_MESSAGE

    def _request_json(self, url: str, token: str) -> object:
        payload, _ = self._request_json_with_link(url, token)
        return payload

    def _request_json_with_link(self, url: str, token: str) -> tuple[object, str]:
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "PRIVATE-TOKEN": token,
                "User-Agent": "CodeSpyglass",
            },
        )
        try:
            with urlopen_verified(request, timeout=TIMEOUT_SECONDS) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                link = getattr(response, "headers", {}).get("Link", "")
            if len(raw) > MAX_RESPONSE_BYTES:
                raise _ApiFailure("GitLab response exceeded the configured size limit.")
            return json.loads(raw), link
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                raise _ApiFailure(RATE_LIMITED_MESSAGE) from None
            if exc.code in {401, 403}:
                raise _ApiFailure(
                    "GitLab denied access; check the token's read_api scope."
                ) from None
            if exc.code == 404:
                raise _ApiFailure(
                    "GitLab project or resource was not found or is not accessible."
                ) from None
            raise _ApiFailure(f"GitLab API request failed with HTTP {exc.code}.") from None
        except (OSError, TimeoutError) as exc:
            raise _ApiFailure(
                tls_failure_message("GitLab API", exc) or "GitLab API request failed or timed out."
            ) from None
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise _ApiFailure("GitLab returned invalid JSON.") from None

    def _same_origin(self, url: str) -> bool:
        parsed = urllib.parse.urlsplit(url)
        return (
            parsed.scheme == "https"
            and parsed.netloc.lower() == urllib.parse.urlsplit(self.origin).netloc
        )

    def _next_link(self, header: str) -> str | None:
        for part in header.split(","):
            match = re.match(r'\s*<([^>]+)>\s*;\s*rel="next"\s*$', part)
            if match:
                target = match.group(1)
                if isinstance(target, str):
                    return str(urllib.parse.urljoin(self.origin, target))
        return None


class _ApiFailure(Exception):
    pass


def collect_gitlab(
    project: str,
    since: datetime | None = None,
    until: datetime | None = None,
    host: str = "https://gitlab.com",
    token: str | None = None,
    budget: Budget | None = None,
) -> IntegrationResult:
    """Run explicit GitLab collection using `GITLAB_TOKEN` by default.

    `budget` (optional) bounds the requests and seconds; see IntegrationConfig.
    """
    return GitLabAdapter(host).collect(
        IntegrationConfig(target=project, since=since, until=until, budget=budget),
        token or os.environ.get("GITLAB_TOKEN"),
    )
