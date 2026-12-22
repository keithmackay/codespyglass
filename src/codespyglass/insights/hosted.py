"""Opt-in pull-request and issue flow metrics from the repository's hosting service.

GitHub and Azure DevOps Services are collected, each only when the user selects
it. GitHub receives the owner/repository name and a read token at
api.github.com; Azure DevOps receives the organization, project and repository
names, pull-request ids, a work-item query and a credential at dev.azure.com.
Titles, bodies, branch names and account names are not requested where
avoidable and are never written to output: account ids are compared in memory
to detect independent review, then discarded.
"""

from __future__ import annotations

import base64
import json
import re
import shutil
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from statistics import median
from typing import Any

from codespyglass import hosted_budget as _hosted_budget
from codespyglass.ai_attribution import summarize_pull_request_attribution
from codespyglass.env_file import credential
from codespyglass.hosted_budget import (
    Budget,
    check_bound,
    request_phrase,
    time_phrase,
)
from codespyglass.hosted_budget import not_read as _not_read
from codespyglass.hosted_coverage import NOT_READ, Coverage, coverage, describe, span_of
from codespyglass.hosted_coverage import unavailable as unavailable_coverage
from codespyglass.hosted_paging import (
    Backoff,
    Page,
    PageCap,
    PageResult,
    PageSize,
    Stopped,
    StopReason,
    parse_retry_after,
    read_pages,
    timeout_cause,
)
from codespyglass.hosted_slicing import (
    HOUR,
    ROW_LIMIT,
    Slice,
    SliceRead,
    SliceResult,
    from_pages,
    read_slices,
)
from codespyglass.insights.thresholds import Thresholds, default_thresholds
from codespyglass.integrations.azure_devops_git import API_VERSION as AZURE_API_VERSION
from codespyglass.integrations.azure_paging import (
    HISTORY_START,
    MAX_RECORDS,
    utc_stamp,
    window_total,
)
from codespyglass.integrations.azure_token import azure_devops_token
from codespyglass.network_tls import tls_failure_message, urlopen_verified
from codespyglass.repository_activity import _git

CONTRACT_VERSION = "1.0"
GRAPHQL_URL = "https://api.github.com/graphql"
TIMEOUT_SECONDS = 30
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_PAGES = 20
PAGE_SIZE = 50
PROVIDERS = ("github", "azure-devops")

AZURE_API = "https://dev.azure.com"
# Azure CLI resource id for Azure DevOps, documented in "Use Microsoft Entra tokens".
AZURE_DEVOPS_RESOURCE = "499b84ac-1321-427f-aa17-267ca6975798"
AZURE_PAGE_SIZE = 100
AZURE_BATCH_SIZE = 200
# The Azure DevOps flow reads each list over its whole history up to the scan, newest first, in
# creation-date slices. A pull-request slice holds at most AZURE_PULL_SLICE rows (Azure DevOps
# reports no total and documents no ceiling; the bound keeps $skip shallow); a work-item slice
# at most AZURE_WIQL_CEILING ids (Azure DevOps refuses a query returning more than 20,000 work
# items). A busier slice is halved, newer half first, down to one hour or one day.
AZURE_HISTORY_START = HISTORY_START
AZURE_PULL_SLICE = 1000
AZURE_WIQL_CEILING = 20000
# The safety bound of one flow list: rows kept per repository (pull requests) or project (work
# items). The request and time budgets are the working limit; this only stops a runaway.
AZURE_MAX_RECORDS = MAX_RECORDS
DEFAULT_REVIEW_THREAD_LIMIT = 50
# The request and time budgets (--hosted-max-requests, --hosted-max-seconds) and their
# defaults and ceilings come from codespyglass.hosted_budget; each provider gets its own
# request budget. They are re-exported here for existing importers.
DEFAULT_MAX_REQUESTS = _hosted_budget.DEFAULT_MAX_REQUESTS
MAX_REQUESTS_CEILING = _hosted_budget.MAX_REQUESTS_CEILING
DEFAULT_MAX_SECONDS = _hosted_budget.DEFAULT_MAX_SECONDS
MAX_SECONDS_CEILING = _hosted_budget.MAX_SECONDS_CEILING
# The newest GitHub workflow runs read for pipeline statistics (--hosted-max-runs).
DEFAULT_MAX_RUNS = 5000
MAX_RUNS_CEILING = 1_000_000
AZURE_MAX_THREAD_FAILURES = 3
# What each flow list reads, for coverage records and sentences.
FLOW_NOUN = "pull requests or work items"
PULLS_NOUN = "pull requests"
ISSUES_NOUN = "issues"
WORK_ITEMS_NOUN = "work items"

_REMOTE = re.compile(
    r"^(?:https://(?:[^@/]+@)?github\.com/|git@github\.com:|ssh://git@github\.com/)"
    r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
_AZURE_SEGMENT = r"[^/?#\s@:]+"
_AZURE_REMOTES = (
    re.compile(
        rf"^https://(?:[^@/\s]+@)?dev\.azure\.com/(?P<org>{_AZURE_SEGMENT})/"
        rf"(?P<project>{_AZURE_SEGMENT})/_git/(?P<repo>{_AZURE_SEGMENT})/?$"
    ),
    re.compile(
        r"^https://(?:[^@/\s]+@)?(?P<org>[A-Za-z0-9][A-Za-z0-9-]*)\.visualstudio\.com/"
        rf"(?:DefaultCollection/)?(?P<project>{_AZURE_SEGMENT})/_git/"
        rf"(?P<repo>{_AZURE_SEGMENT})/?$"
    ),
    re.compile(
        rf"^git@ssh\.dev\.azure\.com:v3/(?P<org>{_AZURE_SEGMENT})/"
        rf"(?P<project>{_AZURE_SEGMENT})/(?P<repo>{_AZURE_SEGMENT})/?$"
    ),
)
_AZURE_FRACTION = re.compile(r"(\.\d{6})\d+")
_AZURE_THROTTLED = "_codespyglass_retry_after"
# The seconds a Retry-After on a successful response asked for, when it gave a number or date.
AZURE_RETRY_AFTER = "_codespyglass_retry_after_seconds"
AZURE_CONTINUATION = "_codespyglass_continuation"
_TYPE_KEY = re.compile(r'"typeKey"\s*:\s*"([A-Za-z]{1,80})"')
_AZURE_PULL_STATES = {"active": "OPEN", "completed": "MERGED", "abandoned": "CLOSED"}
_AZURE_BUG_TYPES = frozenset({"bug"})
_AZURE_FEATURE_TYPES = frozenset(
    {"user story", "product backlog item", "requirement", "feature", "epic"}
)
# Test-management and review-request types are not backlog work; names that a
# project does not use simply match nothing.
_AZURE_EXCLUDED_TYPES = (
    "Test Plan",
    "Test Suite",
    "Test Case",
    "Shared Steps",
    "Shared Parameter",
    "Code Review Request",
    "Code Review Response",
    "Feedback Request",
    "Feedback Response",
)
_AZURE_WORK_ITEM_FIELDS = (
    "System.Id",
    "System.WorkItemType",
    "System.CreatedDate",
    "System.ChangedDate",
    "Microsoft.VSTS.Common.ClosedDate",
    "System.CommentCount",
)
_DEPENDENCY_BOT = re.compile(r"dependabot|renovate", re.IGNORECASE)
_BUG_LABEL = re.compile(r"bug|defect|regression|incident|crash", re.IGNORECASE)
_FEATURE_LABEL = re.compile(r"feature|enhancement|story|improvement", re.IGNORECASE)

_PULLS_QUERY = """
query($owner:String!,$name:String!,$cursor:String){repository(owner:$owner,name:$name){
pullRequests(first:__PAGE__,after:$cursor,orderBy:{field:CREATED_AT,direction:DESC}){
pageInfo{hasNextPage endCursor}
nodes{createdAt mergedAt closedAt state isDraft additions deletions changedFiles
author{__typename login} mergedBy{__typename login} headRefName labels(first:10){nodes{name}}
closingIssuesReferences{totalCount}
reviews(first:30){nodes{submittedAt state author{__typename login}}}}}}}
""".replace("__PAGE__", str(PAGE_SIZE))
_ISSUES_QUERY = """
query($owner:String!,$name:String!,$cursor:String){repository(owner:$owner,name:$name){
issues(first:__PAGE__,after:$cursor,orderBy:{field:CREATED_AT,direction:DESC}){
pageInfo{hasNextPage endCursor}
nodes{createdAt closedAt updatedAt state author{login}
comments(first:5){totalCount nodes{createdAt author{login}}}
reopened:timelineItems(itemTypes:[REOPENED_EVENT]){totalCount}
labels(first:10){nodes{name}}}}}}
""".replace("__PAGE__", str(PAGE_SIZE))

Transport = Callable[[str, Mapping[str, Any], str], Mapping[str, Any]]
# (method, url, JSON body or None, Authorization header value) -> decoded JSON object.
AzureTransport = Callable[[str, str, Mapping[str, Any] | None, str], Mapping[str, Any]]


# Reason prefixes that mean Azure DevOps refused the credential itself.
AZURE_CREDENTIAL_REJECTED = (
    "Azure DevOps denied access",
    "Azure DevOps returned a non-JSON response",
)


class HostedError(Exception):
    """A sanitized, user-presentable collection failure."""


class HostedMalformedResponse(HostedError):
    """The body was not valid JSON, as when a gateway answers a query that ran too long."""


class HostedRateLimited(HostedError):
    """The service throttled the request (HTTP 429). `retry_after` is its Retry-After in
    seconds, or None when it gave none; the caller decides whether to wait and retry."""

    def __init__(self, message: str, retry_after: float | None = None):
        super().__init__(message)
        self.retry_after = retry_after


class HostedBudgetStop(HostedError):
    """The provider's request or time budget refused a request; none was made.

    `reason` is "budget" or "time", `phrase` names the budget ("the request budget
    (2,000 requests, --hosted-max-requests)") and `limit` is its number (requests or
    seconds). The message is the repository-level reason, a coverage sentence.
    """

    def __init__(self, reason: str, phrase: str, limit: int | None = None):
        self.reason = reason
        self.phrase = phrase
        self.limit = limit
        super().__init__(describe(self.coverage(), FLOW_NOUN))

    def coverage(self) -> Coverage:
        """Nothing read: the record of a list this stop refused."""
        return Coverage(NOT_READ, 0, stop=self.reason, limit=self.limit)


class HostedNotRead(HostedError):
    """A list a stop ended before any row was read; `record` is its coverage and the message
    its sentence."""

    def __init__(self, record: Coverage, noun: str):
        self.record = record
        super().__init__(describe(record, noun))


class _GitHubBudgetStop(HostedError):
    """GitHub's flow budget refused a request: GitHub's own "Not read: ..." message, with the
    stop and its number kept for the coverage record."""

    def __init__(self, reason: str, phrase: str, limit: int):
        self.reason = reason
        self.limit = limit
        super().__init__(_not_read(reason, phrase, "this repository's pull requests and issues"))


class HostedHttpError(HostedError):
    """An HTTP failure with its status (None for a timeout or network error).

    `type_key` carries the Azure DevOps error type from a small 400 body (for example
    AdvSecNotEnabledException); the message itself stays sanitized. `network` says how a
    request with no HTTP response failed, where the transport classified it (see
    `network_failure`).
    """

    def __init__(
        self,
        message: str,
        status: int | None = None,
        type_key: str | None = None,
        *,
        network: str | None = None,
    ):
        super().__init__(message)
        self.status = status
        self.type_key = type_key
        self.network = network

    @property
    def denied(self) -> bool:
        return self.status in {401, 403}

    @property
    def transient(self) -> bool:
        return self.status is None or self.status >= 500


def network_failure(error: BaseException) -> str:
    """How a request that got no HTTP response failed.

    "name resolution" (the host name did not resolve), "certificate" (the peer's certificate
    was refused), "refused" (nothing accepted the connection), "timeout" (no response within
    the request timeout) or "connection" (the connection failed once made: a handshake
    failure, a reset, or the peer closing early).
    """
    reason = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(reason, socket.gaierror):
        return "name resolution"
    if isinstance(reason, ssl.SSLCertVerificationError):
        return "certificate"
    if isinstance(reason, ConnectionRefusedError):
        return "refused"
    if isinstance(reason, TimeoutError):
        return "timeout"
    return "connection"


def github_slug(remote_url: str) -> tuple[str, str] | None:
    """Return (owner, repository) only for an explicit github.com remote."""
    match = _REMOTE.match(remote_url.strip())
    return (match.group(1), match.group(2)) if match else None


def azure_devops_target(remote_url: str) -> tuple[str, str, str] | None:
    """Return (organization, project, repository) for an Azure DevOps Services remote.

    Accepts https://[user@]dev.azure.com/ORG/PROJECT/_git/REPO, the legacy
    https://ORG.visualstudio.com/[DefaultCollection/]PROJECT/_git/REPO and
    git@ssh.dev.azure.com:v3/ORG/PROJECT/REPO. On-premises servers are rejected.
    """
    text = remote_url.strip()
    for pattern in _AZURE_REMOTES:
        match = pattern.match(text)
        if match is None:
            continue
        parts = tuple(
            urllib.parse.unquote(match.group(name)) for name in ("org", "project", "repo")
        )
        if all(part.strip() and part.isprintable() and "/" not in part for part in parts):
            return parts[0], parts[1], parts[2]
    return None


def discover_remote(root: Path, path: str) -> str | None:
    result = _git(
        root if path == "." else root / path,
        "config",
        "--get",
        "remote.origin.url",
        timeout=10.0,
        max_output_bytes=4096,
    )
    return result.stdout.strip() or None if result.returncode == 0 else None


def provider_name(remote_url: str | None) -> str:
    if not remote_url:
        return "none"
    for marker, name in (
        ("github.com", "github"),
        ("dev.azure.com", "azure-devops"),
        ("visualstudio.com", "azure-devops"),
        ("gitlab", "gitlab"),
        ("bitbucket", "bitbucket"),
    ):
        if marker in remote_url:
            return name
    return "other"


def resolve_github_token() -> str | None:
    """Prefer an explicit environment token, then the signed-in GitHub CLI."""
    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        value = credential(name)
        if value:
            return value
    executable = shutil.which("gh")
    if not executable:
        return None
    try:
        completed = subprocess.run(
            [executable, "auth", "token", "--hostname", "github.com"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return completed.stdout.strip() or None if completed.returncode == 0 else None


def azure_basic_authorization(token: str) -> str:
    """Personal access tokens go in Basic auth with an empty user name."""
    return "Basic " + base64.b64encode(f":{token}".encode()).decode("ascii")


def resolve_azure_authorization() -> str | None:
    """Prefer ADO_TOKEN (a personal access token), then the signed-in Azure CLI."""
    token = azure_devops_token()
    if token:
        return azure_basic_authorization(token)
    return azure_cli_authorization()


def azure_cli_authorization() -> str | None:
    """A bearer token from the signed-in Azure CLI, or None."""
    executable = shutil.which("az")
    if not executable:
        return None
    try:
        completed = subprocess.run(
            [executable, "account", "get-access-token", "--resource", AZURE_DEVOPS_RESOURCE,
             "--query", "accessToken", "-o", "tsv"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None
    token = completed.stdout.strip() if completed.returncode == 0 else ""
    return f"Bearer {token}" if token else None


def _azure_request(
    method: str, url: str, body: Mapping[str, Any] | None, authorization: str
) -> Mapping[str, Any]:
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
        headers={
            "Accept": "application/json",
            "Authorization": authorization,
            "Content-Type": "application/json",
            "User-Agent": "CodeSpyglass",
        },
    )
    try:
        with urlopen_verified(
            # Every Azure DevOps POST here is a WIQL query or a work-item batch read.
            request,
            timeout=TIMEOUT_SECONDS,
            read_only=True,
        ) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            retry_after = response.headers.get("Retry-After")
            continuation = response.headers.get("x-ms-continuationtoken")
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            wait = parse_retry_after(exc.headers.get("Retry-After")) if exc.headers else None
            raise HostedRateLimited("Azure DevOps rate limit was reached.", wait) from None
        if exc.code in {401, 403}:
            raise HostedHttpError(
                "Azure DevOps denied access; check the credential's Code (Read) and "
                "Work Items (Read) scopes.",
                exc.code,
            ) from None
        if exc.code == 404:
            raise HostedHttpError(
                "Azure DevOps project or repository was not found or is not accessible.", 404
            ) from None
        raise HostedHttpError(
            f"Azure DevOps API request failed with HTTP {exc.code}.",
            exc.code,
            _error_type(exc) if exc.code == 400 else None,
        ) from None
    except (OSError, TimeoutError) as exc:
        raise HostedHttpError(
            tls_failure_message("Azure DevOps API", exc)
            or "Azure DevOps API request failed or timed out.",
            network=network_failure(exc),
        ) from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise HostedError("Azure DevOps response exceeded the configured size limit.")
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        # An expired or invalid token commonly yields an HTML sign-in page.
        raise HostedError(
            "Azure DevOps returned a non-JSON response; the credential may be invalid or expired."
        ) from None
    if not isinstance(payload, dict):
        raise HostedError("Azure DevOps returned an unexpected response shape.")
    if isinstance(continuation, str) and continuation.strip():
        payload = {**payload, AZURE_CONTINUATION: continuation.strip()}
    # Retry-After on a successful response asks the client to wait before its next request.
    if retry_after is None:
        return payload
    seconds = parse_retry_after(retry_after)
    extra = {_AZURE_THROTTLED: True} | ({AZURE_RETRY_AFTER: seconds} if seconds is not None else {})
    return {**payload, **extra}


@dataclass
class AzureThrottle:
    """Waits out Azure DevOps throttling for one credential (one per hosted run and caller).

    HTTP 429 is retried after its Retry-After (or 1 s, 2 s, 4 s) at most `backoff.max_retries`
    times; a Retry-After on a successful response is waited out before the next request, as
    Microsoft asks ("Rate and usage limits"). `backoff` never waits longer than its cap or past
    its deadline (the end of the time budget); when it gives up the read stops as rate-limited.
    """

    backoff: Backoff
    owed: bool = False
    owed_seconds: float | None = None

    def settle(self) -> bool:
        """Before a request: wait what the last success's Retry-After asked; False gives up."""
        if not self.owed:
            return True
        self.owed = False
        return self.backoff.wait(1, self.owed_seconds)

    def note(self, payload: Mapping[str, Any]) -> None:
        """After a success: remember a Retry-After it carried."""
        if payload.get(_AZURE_THROTTLED):
            seconds = payload.get(AZURE_RETRY_AFTER)
            self.owed = True
            self.owed_seconds = float(seconds) if isinstance(seconds, (int, float)) else None

    def retry(self, attempt: int, error: HostedRateLimited) -> bool:
        """After HTTP 429 number `attempt` of one request: wait and return True to retry."""
        return self.backoff.wait(attempt, error.retry_after)


def azure_throttle(
    budget: Budget | None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] | None = None,
) -> AzureThrottle:
    """A throttle whose waits end before the budget's time budget does (when there is one)."""
    if budget is None:
        return AzureThrottle(Backoff(clock=clock or time.monotonic, sleep=sleep))
    deadline = (budget.started or 0.0) + budget.max_seconds
    return AzureThrottle(Backoff(deadline=deadline, clock=budget.clock, sleep=sleep))


def azure_timeout(error: Exception) -> str | None:
    """The shared pager's classifier for Azure DevOps: HTTP 502/503/504, a connection that
    failed once made, or no response within the request timeout ask a smaller page."""
    if isinstance(error, HostedHttpError):
        return timeout_cause(status=error.status, network=error.network)
    return None


def _error_type(error: urllib.error.HTTPError) -> str | None:
    """The `typeKey` of a small JSON error body; the body itself is never kept."""
    try:
        raw = error.read(16 * 1024)
    except (OSError, ValueError):
        return None
    match = _TYPE_KEY.search(raw.decode("utf-8", "replace")) if isinstance(raw, bytes) else None
    return match.group(1) if match else None


def _post(query: str, variables: Mapping[str, Any], token: str) -> Mapping[str, Any]:
    request = urllib.request.Request(
        GRAPHQL_URL,
        data=json.dumps({"query": query, "variables": variables}).encode(),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "CodeSpyglass",
        },
    )
    try:
        with urlopen_verified(request, timeout=TIMEOUT_SECONDS, read_only=True) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code in {401, 403}:
            raise HostedError("GitHub denied access; check the token's read permissions.") from None
        raise HostedError(f"GitHub API request failed with HTTP {exc.code}.") from None
    except (OSError, TimeoutError) as exc:
        raise HostedError(
            tls_failure_message("GitHub API", exc) or "GitHub API request failed or timed out."
        ) from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise HostedError("GitHub response exceeded the configured size limit.")
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HostedMalformedResponse("GitHub returned invalid JSON.") from None
    if not isinstance(payload, dict):
        raise HostedError("GitHub returned an unexpected response shape.")
    return payload


GITHUB_API = "https://api.github.com"
GITHUB_NEXT = "_codespyglass_next"
GITHUB_REMAINING = "_codespyglass_rate_remaining"
GITHUB_LIMIT = "_codespyglass_rate_limit"
GITHUB_STATUS = "_codespyglass_status"
# GitHub's own short error messages, reduced to a key; the body itself is never kept.
_GITHUB_ERROR_KEYS = tuple(
    (re.compile(pattern, re.IGNORECASE), key)
    for pattern, key in (
        (r"branch not protected", "not_protected"),
        (r"no analysis found", "no_analysis"),
        (r"(advanced|code) security must be enabled", "advanced_security_required"),
        (r"\bare disabled\b|\bis disabled\b", "disabled"),
        (r"not accessible by|must have admin|admin rights|requires admin", "not_permitted"),
        (r"rate limit", "rate_limited"),
    )
)
_GITHUB_MESSAGE = re.compile(r'"message"\s*:\s*"([^"]{1,200})"')
_GITHUB_LINK_NEXT = re.compile(r'<(https://api\.github\.com/[^>\s]+)>;\s*rel="next"')


def _github_error_key(error: urllib.error.HTTPError) -> str | None:
    try:
        raw = error.read(16 * 1024)
    except (OSError, ValueError):
        return None
    match = (
        _GITHUB_MESSAGE.search(raw.decode("utf-8", "replace")) if isinstance(raw, bytes) else None
    )
    message = match.group(1) if match else ""
    return next((key for pattern, key in _GITHUB_ERROR_KEYS if pattern.search(message)), None)


def _github_request(
    method: str, url: str, body: Mapping[str, Any] | None, token: str
) -> Mapping[str, Any]:
    """One GitHub REST or GraphQL call.

    A JSON array comes back as {"value": [...]}. The next-page link (kept only when it stays
    on api.github.com), the remaining and hourly rate limit and the status of an empty 204 reply
    are added under reserved keys. Errors keep their status and a key for GitHub's message
    (for example `disabled` for "Dependabot alerts are disabled for this repository.").
    """
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "CodeSpyglass",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urlopen_verified(
            request, timeout=TIMEOUT_SECONDS, read_only=url == GRAPHQL_URL
        ) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            status = response.status
            link = response.headers.get("Link") or ""
            remaining = response.headers.get("X-RateLimit-Remaining")
            hourly = response.headers.get("X-RateLimit-Limit")
    except urllib.error.HTTPError as exc:
        exhausted = exc.headers.get("X-RateLimit-Remaining") == "0" if exc.headers else False
        key = _github_error_key(exc) if exc.code in {403, 404, 422} else None
        if exc.code == 429 or (exc.code == 403 and (exhausted or key == "rate_limited")):
            raise HostedRateLimited("GitHub rate limit was reached.") from None
        if exc.code == 401:
            raise HostedHttpError(
                "GitHub denied access; the token is invalid or expired.", 401
            ) from None
        if exc.code in {403, 404}:
            raise HostedHttpError(
                "GitHub refused the request or did not find the resource.", exc.code, key
            ) from None
        raise HostedHttpError(
            f"GitHub API request failed with HTTP {exc.code}.", exc.code, key
        ) from None
    except (OSError, TimeoutError) as exc:
        raise HostedHttpError(
            tls_failure_message("GitHub API", exc) or "GitHub API request failed or timed out.",
            network=network_failure(exc),
        ) from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise HostedError("GitHub response exceeded the configured size limit.")
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HostedMalformedResponse("GitHub returned invalid JSON.") from None
    if isinstance(payload, list):
        payload = {"value": payload}
    if not isinstance(payload, dict):
        raise HostedError("GitHub returned an unexpected response shape.")
    extra: dict[str, Any] = {GITHUB_STATUS: status}
    match = _GITHUB_LINK_NEXT.search(link)
    if match:
        extra[GITHUB_NEXT] = match.group(1)
    if remaining is not None and remaining.isdigit():
        extra[GITHUB_REMAINING] = int(remaining)
    if hourly is not None and hourly.isdigit():
        extra[GITHUB_LIMIT] = int(hourly)
    return {**payload, **extra}


def _paged(
    query: str, connection: str, owner: str, name: str, token: str, transport: Transport
) -> PageResult:
    """The newest MAX_PAGES pages of one connection (`complete` when read to its end)."""

    def fetch(cursor: str | None, _size: int | None) -> Page:
        payload = transport(query, {"owner": owner, "name": name, "cursor": cursor}, token)
        data = payload.get("data")
        repository = data.get("repository") if isinstance(data, dict) else None
        block = repository.get(connection) if isinstance(repository, dict) else None
        if not isinstance(block, dict) or not isinstance(block.get("nodes"), list):
            raise HostedError("GitHub repository was not found or is not accessible.")
        nodes = [node for node in block["nodes"] if isinstance(node, dict)]
        page = block.get("pageInfo")
        if not isinstance(page, dict) or not page.get("hasNextPage"):
            return Page(nodes)
        after = page.get("endCursor")
        return Page(nodes, after if isinstance(after, str) else None)

    return read_pages(fetch, cap=PageCap(MAX_PAGES, None))


def _flow_coverage(
    stamps: Sequence[datetime | None],
    stop: str | None,
    *,
    limit: int | None = None,
    matched: int | None = None,
) -> Coverage:
    """The coverage of one flow list read newest first, with no date window: the rows read,
    the span from the oldest to the newest row, and what stopped it."""
    covered_from, covered_to = span_of(stamps, None, stopped=stop is not None)
    return coverage(
        len(stamps), matched=matched, covered_from=covered_from, covered_to=covered_to,
        stop=stop, limit=limit,
    )  # fmt: skip


def _list_coverage(result: PageResult, field: str) -> Coverage:
    """A GitHub flow list read with the shared pager (`field` holds each row's creation)."""
    stop = None if result.complete else result.stop
    stamps = [_time(row.get(field)) for row in result.rows if isinstance(row, Mapping)]
    return _flow_coverage(stamps, stop, limit=MAX_PAGES if stop == StopReason.PAGE_CAP else None)


def _stopped_coverage(error: HostedError) -> Coverage:
    """The record of a flow no row of which was read: not read when a budget or the rate
    limit stopped it, else unavailable."""
    if isinstance(error, HostedBudgetStop):
        return error.coverage()
    if isinstance(error, _GitHubBudgetStop):
        return Coverage(NOT_READ, 0, stop=error.reason, limit=error.limit)
    if isinstance(error, HostedNotRead):
        return error.record
    if isinstance(error, HostedRateLimited):
        return Coverage(NOT_READ, 0, stop=StopReason.RATE_LIMITED)
    return unavailable_coverage()


def _time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _login(value: object) -> str | None:
    login = value.get("login") if isinstance(value, dict) else None
    return login.casefold() if isinstance(login, str) else None


def _hours(start: datetime | None, end: datetime | None) -> float | None:
    if start is None or end is None or end < start:
        return None
    return (end - start).total_seconds() / 3600


def _stats(values: Sequence[float], digits: int = 1) -> dict[str, float | int | None]:
    ordered = sorted(values)
    return {
        "count": len(ordered),
        "median": round(median(ordered), digits) if ordered else None,
        "p90": round(ordered[min(len(ordered) - 1, round(0.9 * (len(ordered) - 1)))], digits)
        if ordered
        else None,
    }


def _share(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def _is_bot(value: object) -> bool:
    return isinstance(value, dict) and value.get("__typename") == "Bot"


def _operators(nodes: Sequence[Mapping[str, Any]], since: datetime) -> dict[str, Any]:
    """Distinct accounts not marked as bots that approved or merged; logins stay in memory.

    The counts describe only the merged pull requests read, so what was covered is kept too.
    """
    approving: set[str] = set()
    merging: set[str] = set()
    merged: list[datetime] = []
    known = 0
    for node in nodes:
        merged_at = _time(node.get("mergedAt"))
        if merged_at is None or merged_at < since:
            continue
        merged.append(merged_at)
        author, merger = _login(node.get("author")), node.get("mergedBy")
        block = node.get("reviews")
        for review in block.get("nodes") or [] if isinstance(block, dict) else []:
            reviewer = review.get("author") if isinstance(review, dict) else None
            login = _login(reviewer)
            if login in {None, author} or review.get("state") != "APPROVED":
                continue
            if login and not _is_bot(reviewer):
                approving.add(login)
        login = _login(merger)
        if login is not None:
            known += 1
            if not _is_bot(merger):
                merging.add(login)
    measured = bool(known or approving)
    return {
        "operator_accounts": len(approving | merging) if measured else None,
        "approving_accounts": len(approving) if measured else None,
        "merging_accounts": len(merging) if known else None,
        "operator_pull_requests": len(merged),
        "operator_mergers_known": known,
        "operator_since": min(merged).date().isoformat() if merged else None,
    }


def summarize_pull_requests(
    nodes: Sequence[Mapping[str, Any]], now: datetime, thresholds: Thresholds | None = None
) -> dict[str, Any]:
    """Reduce pull-request records to aggregate flow and review metrics."""
    limits = thresholds or default_thresholds()
    large_lines = limits.integer("pull_requests.large_lines")
    operator_days = limits.integer("history.recent_days")
    cycle: list[float] = []
    first_review: list[float] = []
    sizes: list[float] = []
    open_ages: list[float] = []
    months: dict[str, Counter[str]] = {}
    merged = closed_unmerged = open_count = bots = automation = 0
    reviewed = self_merged = merger_known = linked = large = 0
    for node in nodes:
        created = _time(node.get("createdAt"))
        if created is None:
            continue
        author = _login(node.get("author"))
        author_block = node.get("author")
        is_bot = _is_bot(author_block)
        bots += is_bot
        automation += is_bot and not _DEPENDENCY_BOT.search(author or "")
        months.setdefault(created.strftime("%Y-%m"), Counter())["opened"] += 1
        merged_at = _time(node.get("mergedAt"))
        state = node.get("state")
        review_block = node.get("reviews")
        reviews = review_block.get("nodes", []) if isinstance(review_block, dict) else []
        independent = [
            review
            for review in reviews
            if isinstance(review, dict)
            and _login(review.get("author")) not in {None, author}
            and review.get("state") in {"APPROVED", "CHANGES_REQUESTED", "COMMENTED"}
        ]
        if merged_at is not None:
            merged += 1
            months.setdefault(merged_at.strftime("%Y-%m"), Counter())["merged"] += 1
            if is_bot:
                continue
            hours = _hours(created, merged_at)
            if hours is not None:
                cycle.append(hours)
            lines = node.get("additions", 0), node.get("deletions", 0)
            if all(isinstance(value, int) for value in lines):
                size = float(lines[0] + lines[1])
                sizes.append(size)
                large += size > large_lines
            reviewed += bool(independent)
            # Self-merge is measured only where the service reported who merged.
            merger = _login(node.get("mergedBy"))
            if merger is not None:
                merger_known += 1
                self_merged += not independent and merger == author
            # A provider may supply the first review time it derived from its own events.
            stamps = (
                [_time(node["firstReviewAt"])]
                if "firstReviewAt" in node
                else [_time(review.get("submittedAt")) for review in independent]
            )
            waits = [_hours(created, stamp) for stamp in stamps if stamp is not None]
            if any(wait is not None for wait in waits):
                first_review.append(min(wait for wait in waits if wait is not None))
            closing = node.get("closingIssuesReferences")
            linked += isinstance(closing, dict) and bool(closing.get("totalCount"))
        elif state == "OPEN":
            open_count += 1
            open_ages.append((now - created).total_seconds() / 86400)
        else:
            closed_unmerged += 1
    human_merged = len(cycle)
    return {
        "total": merged + closed_unmerged + open_count,
        "merged": merged,
        "closed_unmerged": closed_unmerged,
        "open": open_count,
        "bot_authored": bots,
        "automation_authored": automation,
        **_operators(nodes, now - timedelta(days=operator_days)),
        "cycle_time_hours": _stats(cycle),
        "time_to_first_review_hours": _stats(first_review),
        "merged_size_lines": _stats(sizes, 0),
        # Key name keeps its default-derived wording; the configured line count applies.
        "over_1000_lines_share": _share(large, len(sizes)),
        "large_lines": large_lines,
        "independent_review_share": _share(reviewed, human_merged),
        "self_merged_without_review_share": _share(self_merged, merger_known),
        "self_merged_measured": merger_known,
        "linked_issue_share": _share(linked, human_merged),
        "open_age_days": _stats(open_ages),
        "open_over_30_days": sum(age > 30 for age in open_ages),
        "months": [
            {"month": month, "opened": months[month]["opened"], "merged": months[month]["merged"]}
            for month in sorted(months)
        ],
        "basis": "Bot-authored pull requests are counted but excluded from cycle-time, size "
        "and review shares. Independent review means a review by an account other than the "
        "author. Self-merged shares count only pull requests whose merging account is known.",
        # Counts only (#166): branch names, labels and accounts are not stored.
        "ai_attribution": summarize_pull_request_attribution(nodes),
    }


def _first_reply(node: Mapping[str, Any]) -> tuple[bool, datetime | None]:
    """(known, time of the first comment by an account other than the issue's author).

    Not known when the node carries no comment details (Azure DevOps work items); the time
    is None when nobody else commented among the first comments read. Logins stay in memory.
    """
    comments = node.get("comments")
    rows = comments.get("nodes") if isinstance(comments, dict) else None
    if not isinstance(rows, list):
        return False, None
    author = _login(node.get("author"))
    stamps = [
        stamp
        for row in rows
        if isinstance(row, dict)
        and _login(row.get("author")) not in {None, author}
        and (stamp := _time(row.get("createdAt"))) is not None
    ]
    return True, (min(stamps) if stamps else None)


def summarize_issues(
    nodes: Sequence[Mapping[str, Any]], now: datetime, thresholds: Thresholds | None = None
) -> dict[str, Any]:
    """Reduce issue records to aggregate backlog and resolution metrics."""
    stale_days = (thresholds or default_thresholds()).integer("issues.stale_days")
    resolution: list[float] = []
    open_ages: list[float] = []
    months: dict[str, Counter[str]] = {}
    kinds: Counter[str] = Counter()
    open_kinds: Counter[str] = Counter()
    stale = unanswered = reopened = 0
    reopen_known = response_known = False
    first_response: list[float] = []
    for node in nodes:
        created = _time(node.get("createdAt"))
        if created is None:
            continue
        closed = _time(node.get("closedAt"))
        block = node.get("reopened")
        if isinstance(block, dict) and isinstance(block.get("totalCount"), int):
            reopen_known = True
            reopened += block["totalCount"] > 0
        known, reply = _first_reply(node)
        response_known |= known
        wait = _hours(created, reply)
        if wait is not None:
            first_response.append(wait)
        label_block = node.get("labels")
        labels = [
            str(label.get("name", ""))
            for label in (label_block.get("nodes", []) if isinstance(label_block, dict) else [])
            if isinstance(label, dict)
        ]
        kind = (
            "bug"
            if any(_BUG_LABEL.search(label) for label in labels)
            else "feature"
            if any(_FEATURE_LABEL.search(label) for label in labels)
            else "other"
            if labels
            else "unlabeled"
        )
        kinds[kind] += 1
        months.setdefault(created.strftime("%Y-%m"), Counter())["opened"] += 1
        if closed is not None:
            months.setdefault(closed.strftime("%Y-%m"), Counter())["closed"] += 1
            days = _hours(created, closed)
            if days is not None:
                resolution.append(days / 24)
            continue
        open_kinds[kind] += 1
        open_ages.append((now - created).total_seconds() / 86400)
        updated = _time(node.get("updatedAt")) or created
        stale += (now - updated).total_seconds() / 86400 > stale_days
        comments = node.get("comments")
        unanswered += isinstance(comments, dict) and comments.get("totalCount") == 0
    total = sum(kinds.values())
    return {
        "total": total,
        "open": len(open_ages),
        "closed": total - len(open_ages),
        "resolution_days": _stats(resolution),
        "open_age_days": _stats(open_ages),
        "open_stale_share": _share(stale, len(open_ages)),
        "open_without_reply_share": _share(unanswered, len(open_ages)),
        "by_kind": dict(sorted(kinds.items())),
        "open_by_kind": dict(sorted(open_kinds.items())),
        "labeled_share": _share(total - kinds["unlabeled"], total),
        "reopened_share": _share(reopened, total) if reopen_known else None,
        "first_response_hours": _stats(first_response) if response_known else None,
        "months": [
            {"month": month, "opened": months[month]["opened"], "closed": months[month]["closed"]}
            for month in sorted(months)
        ],
        "basis": f"Stale means open with no update for more than {stale_days} days. Kinds come "
        "from label names matching common bug and feature wording. First response is the first "
        "of the first five comments made by someone other than the issue's author; reopened "
        "means GitHub recorded at least one reopen event.",
    }


def _azure_time(value: object) -> str | None:
    """Azure DevOps sends up to seven fractional digits; keep the six datetime accepts."""
    return _AZURE_FRACTION.sub(r"\1", value) if isinstance(value, str) else None


def _azure_id(value: object) -> str | None:
    identifier = value.get("id") if isinstance(value, dict) else None
    return identifier.casefold() if isinstance(identifier, str) and identifier else None


def normalize_azure_pull_request(row: Mapping[str, Any]) -> dict[str, Any]:
    """Map an Azure DevOps pull request onto the node shape `summarize_pull_requests` reads.

    Line counts and linked issues are left out, so those metrics stay empty rather than
    zero. Reviews come from individual reviewers' final non-zero votes; group reviewers are
    skipped because a member's vote is rolled up into the group's vote. The list endpoint
    omits `closedBy` (seen live on 2026-12-17; only a single-pull-request read returns it),
    so the merger usually comes later from the completion event in the threads.
    """
    status = row.get("status")
    closed = _azure_time(row.get("closedDate"))
    reviewers = row.get("reviewers")
    reviews = [
        {
            "state": "APPROVED" if reviewer["vote"] > 0 else "CHANGES_REQUESTED",
            "author": {"login": _azure_id(reviewer)},
        }
        for reviewer in (reviewers if isinstance(reviewers, list) else [])
        if isinstance(reviewer, dict)
        and not reviewer.get("isContainer")
        and isinstance(reviewer.get("vote"), int)
        and reviewer["vote"] != 0
    ]
    branch, labels = row.get("sourceRefName"), row.get("labels")
    return {
        "createdAt": _azure_time(row.get("creationDate")),
        "mergedAt": closed if status == "completed" else None,
        "closedAt": closed if status in {"completed", "abandoned"} else None,
        "state": _AZURE_PULL_STATES.get(str(status), "UNKNOWN"),
        "isDraft": row.get("isDraft") is True,
        "author": {"login": _azure_id(row.get("createdBy"))},
        # Read only to classify AI attribution (#166); never stored.
        "headRefName": branch if isinstance(branch, str) else None,
        "labels": {
            "nodes": [
                {"name": label["name"]}
                for label in (labels if isinstance(labels, list) else [])
                if isinstance(label, dict) and isinstance(label.get("name"), str)
            ]
        },
        "mergedBy": {"login": _azure_id(row.get("closedBy"))}
        if status == "completed" and isinstance(row.get("closedBy"), dict)
        else None,
        "reviews": {"nodes": reviews},
    }


def normalize_azure_work_item(row: Mapping[str, Any]) -> dict[str, Any]:
    """Map a work item onto the issue node shape; its type becomes a synthetic kind label."""
    fields = row.get("fields")
    values: Mapping[str, Any] = fields if isinstance(fields, dict) else {}
    type_name = values.get("System.WorkItemType")
    labels: list[dict[str, str]] = []
    if isinstance(type_name, str) and type_name.strip():
        folded = type_name.strip().casefold()
        kind = (
            "bug"
            if folded in _AZURE_BUG_TYPES
            else "feature"
            if folded in _AZURE_FEATURE_TYPES
            else "other"
        )
        labels.append({"name": kind})
    comments = values.get("System.CommentCount")
    return {
        "createdAt": _azure_time(values.get("System.CreatedDate")),
        "closedAt": _azure_time(values.get("Microsoft.VSTS.Common.ClosedDate")),
        "updatedAt": _azure_time(values.get("System.ChangedDate")),
        "comments": {"totalCount": comments} if isinstance(comments, int) else None,
        "labels": {"nodes": labels},
    }


_WorkItems = tuple[list[dict[str, Any]], str | None, Coverage]


def _azure_repository_url(base: str, repository: str) -> str:
    return f"{base}/git/repositories/{urllib.parse.quote(repository, safe='')}"


_azure_stamp = utc_stamp


def _flow_window(now: datetime) -> Slice:
    """The flow's window: every record created from AZURE_HISTORY_START up to the scan."""
    return Slice.window(AZURE_HISTORY_START, now)


def _budget_limit(budget: Budget | None, stop: str | None) -> int | None:
    """The number of a request or time budget stop, when there is a budget."""
    if budget is None or stop not in {StopReason.BUDGET, StopReason.TIME}:
        return None
    return budget.max_requests if stop == StopReason.BUDGET else budget.max_seconds


def _flow_stop(
    result: SliceResult, budget: Budget | None, ceiling: int
) -> tuple[str | None, int | None]:
    """What ended a flow list early and that stop's number: a budget, the rate limit, the
    safety bound (row_limit), timeouts or an error; else a slice still above its ceiling at the
    smallest slice (a result cap of `ceiling` rows); else nothing."""
    if result.stopped:
        if result.stop == ROW_LIMIT:
            return ROW_LIMIT, AZURE_MAX_RECORDS
        return result.stop, _budget_limit(budget, result.stop)
    if result.truncated:
        return ROW_LIMIT, ceiling
    return None, None


def _raise_unread(result: SliceResult, budget: Budget | None) -> None:
    """A list a budget or the rate limit stopped before any row was read raises, as before."""
    if result.stop in {StopReason.BUDGET, StopReason.TIME}:
        phrase = budget.phrase(result.stop) if budget is not None else "the hosted budget"
        raise HostedBudgetStop(result.stop, phrase, _budget_limit(budget, result.stop))
    if result.stop == StopReason.RATE_LIMITED:
        raise HostedRateLimited("Azure DevOps rate limit was reached.")
    if result.stop == StopReason.TIMEOUT:
        raise HostedHttpError(
            "Azure DevOps timed out on the pull-request list at its smallest page."
        )


def _page_or_stop(
    transport: AzureTransport,
    method: str,
    url: str,
    body: Mapping[str, Any] | None,
    authorization: str,
) -> Mapping[str, Any]:
    """One request of a paged list: a budget or rate-limit refusal becomes the shared stop."""
    try:
        return transport(method, url, body, authorization)
    except HostedBudgetStop as stop:
        raise Stopped(stop.reason) from None
    except HostedRateLimited:
        raise Stopped(StopReason.RATE_LIMITED) from None


def _pull_rows(payload: Mapping[str, Any]) -> list[Any]:
    value = payload.get("value")
    if not isinstance(value, list):
        raise HostedError("Azure DevOps returned an unexpected pull-request response.")
    return value


def _azure_pull_requests(
    base: str,
    repository: str,
    authorization: str,
    transport: AzureTransport,
    now: datetime | None = None,
    budget: Budget | None = None,
) -> tuple[list[Mapping[str, Any]], str | None, Coverage]:
    """Pull requests of every status created before the scan, newest first; returns the rows,
    a partial note (the coverage sentence when something ended the list early) and coverage.

    The list is read by creation-date slices (`searchCriteria.minTime`/`maxTime` with
    `searchCriteria.queryTimeRangeType=created`) through the shared date-slice reader, each
    slice paged with `$top`/`$skip` through the shared pager (smaller pages after a timeout or
    5xx). Azure DevOps reports no total, so a slice is known to be above AZURE_PULL_SLICE rows
    when its pages reach that many (the whole window) or a one-row probe at
    `$skip=AZURE_PULL_SLICE` returns a row (a later slice); such a slice is halved, newer half
    first, down to an hour. A stop before any row was read raises, as before.
    """
    url = f"{_azure_repository_url(base, repository)}/pullrequests"
    pages = PageSize(PULLS_NOUN, AZURE_PAGE_SIZE)
    fetched: list[Slice] = []

    def query(part: Slice, top: int, skip: int) -> str:
        # One second of overlap either side: Azure DevOps does not say whether the bounds are
        # inclusive; rows outside the slice are dropped here, so none is counted twice.
        params = {
            "searchCriteria.status": "all",
            "searchCriteria.queryTimeRangeType": "created",
            "searchCriteria.minTime": _azure_stamp(part.start - timedelta(seconds=1)),
            "searchCriteria.maxTime": _azure_stamp(part.stop + timedelta(seconds=1)),
            "$top": top,
            "$skip": skip,
            "api-version": AZURE_API_VERSION,
        }
        return f"{url}?{urllib.parse.urlencode(params)}"

    def read(part: Slice, split_over: int | None, _remaining: int | None) -> SliceRead:
        if split_over is not None and fetched:
            try:
                payload = _page_or_stop(
                    transport, "GET", query(part, 1, split_over), None, authorization
                )
            except Stopped as stopped:
                return SliceRead([], None, stopped.reason)
            if _pull_rows(payload):
                return SliceRead([], split_over + 1)  # above the bound: halve it unread
        fetched.append(part)

        def fetch(skip: Any, size: int | None) -> Page:
            top, offset = size or AZURE_PAGE_SIZE, int(skip or 0)
            payload = _page_or_stop(transport, "GET", query(part, top, offset), None, authorization)
            value = _pull_rows(payload)
            kept = [
                row
                for row in value
                if isinstance(row, dict) and _in_slice(_pull_created(row), part)
            ]
            return Page(kept, offset + len(value) if len(value) >= top else None)

        cap = PageCap(AZURE_PULL_SLICE // AZURE_PAGE_SIZE, AZURE_PAGE_SIZE)
        result = read_pages(fetch, start=0, page_size=pages, cap=cap, classify=azure_timeout)
        if result.stop == StopReason.PAGE_CAP:
            return SliceRead(result.rows, AZURE_PULL_SLICE + 1)  # above the slice bound
        return from_pages(result)

    result = read_slices(
        read, window=_flow_window(now or datetime.now(UTC)), ceiling=AZURE_PULL_SLICE,
        identity=_pull_id, stamp=_pull_created, min_slice=HOUR, max_rows=AZURE_MAX_RECORDS,
    )  # fmt: skip
    # Every slice is read newest first and newer slices before older ones, so the rows read
    # (`seen`, de-duplicated) run without a gap from the oldest one to the scan.
    rows = [row for row in result.seen if isinstance(row, Mapping)]
    stop, limit = _flow_stop(result, budget, AZURE_PULL_SLICE)
    if not rows and stop is not None:
        _raise_unread(result, budget)
    record = _flow_coverage([_pull_created(row) for row in rows], stop, limit=limit)
    return rows, describe(record, PULLS_NOUN) if stop else None, record


def _pull_id(row: Any) -> int | None:
    identifier = row.get("pullRequestId") if isinstance(row, Mapping) else None
    return identifier if isinstance(identifier, int) else None


def _created(value: object) -> datetime | None:
    """A creation time in UTC (naive taken as UTC), or None."""
    stamp = _time(_azure_time(value))
    if stamp is None:
        return None
    return stamp.astimezone(UTC) if stamp.tzinfo is not None else stamp.replace(tzinfo=UTC)


def _pull_created(row: Any) -> datetime | None:
    return _created(row.get("creationDate")) if isinstance(row, Mapping) else None


def _in_slice(stamp: datetime | None, part: Slice) -> bool:
    """Whether a creation time is in the slice; a row without one is kept."""
    return stamp is None or part.contains(stamp)


def _azure_property(properties: Mapping[str, Any], name: str) -> str | None:
    """Thread properties arrive as {"$type": ..., "$value": "..."}."""
    entry = properties.get(name)
    value = entry.get("$value") if isinstance(entry, dict) else None
    return value if isinstance(value, str) else None


def azure_thread_events(threads: object, author: str | None) -> tuple[datetime | None, str | None]:
    """Earliest independent review event and the completing account from one pull request.

    Observed live on 2026-12-17: every vote is recorded as a system thread of type
    VoteUpdate (CodeReviewVoteResult, author = the voter), and completion as a StatusUpdate
    thread (CodeReviewStatus "Completed", author = the account that completed it, matching
    the single-pull-request `closedBy`). Reviewer, ref and auto-complete updates are system
    threads authored by a service identity and are ignored. A review event is a non-zero
    vote or a text comment by someone other than the author; comments from service
    identities (descriptor svc. or s2s.) are skipped, but none were observed live.
    """
    stamps: list[datetime] = []
    completions: list[tuple[datetime, str]] = []
    floor = datetime.min.replace(tzinfo=UTC)
    for thread in threads if isinstance(threads, list) else []:
        if not isinstance(thread, dict) or thread.get("isDeleted") is True:
            continue
        raw_properties = thread.get("properties")
        properties: Mapping[str, Any] = raw_properties if isinstance(raw_properties, dict) else {}
        kind = _azure_property(properties, "CodeReviewThreadType")
        raw_comments = thread.get("comments")
        comments = (
            [c for c in raw_comments if isinstance(c, dict)]
            if isinstance(raw_comments, list)
            else []
        )
        first = comments[0] if comments else {}
        stamp = _time(_azure_time(thread.get("publishedDate") or first.get("publishedDate")))
        actor = _azure_id(first.get("author"))
        if kind == "VoteUpdate":
            vote = _azure_property(properties, "CodeReviewVoteResult")
            if vote not in {None, "0"} and actor not in {None, author} and stamp is not None:
                stamps.append(stamp)
            continue
        if kind == "StatusUpdate":
            if _azure_property(properties, "CodeReviewStatus") == "Completed" and actor:
                completions.append((stamp or floor, actor))
            continue
        for comment in comments:
            account = comment.get("author")
            descriptor = account.get("descriptor") if isinstance(account, dict) else None
            commenter = _azure_id(account)
            when = _time(_azure_time(comment.get("publishedDate")))
            if (
                comment.get("commentType") == "text"
                and comment.get("isDeleted") is not True
                and commenter not in {None, author}
                and not (isinstance(descriptor, str) and descriptor.startswith(("svc.", "s2s.")))
                and when is not None
            ):
                stamps.append(when)
    closer = max(completions)[1] if completions else None
    return (min(stamps) if stamps else None), closer


def _azure_threads(
    base: str,
    repository: str,
    pulls: Sequence[tuple[int, dict[str, Any]]],
    authorization: str,
    transport: AzureTransport,
    limit: int,
) -> tuple[int, str | None]:
    """Read threads of the newest `limit` merged pulls and enrich their nodes in place.

    Each read node gains `firstReviewAt` (the earliest independent review event before
    completion, or None) and `mergedBy` (the completing account). Returns how many pull
    requests had their threads read and a partial note. One failed read (a transient HTTP
    503 was seen live) skips that pull request; repeated failures stop the reads.
    """
    floor = datetime.min.replace(tzinfo=UTC)
    merged = sorted(
        (pair for pair in pulls if pair[1].get("mergedAt")),
        key=lambda pair: _time(pair[1]["mergedAt"]) or floor,
        reverse=True,
    )
    url = f"{_azure_repository_url(base, repository)}/pullRequests"
    query = urllib.parse.urlencode({"api-version": AZURE_API_VERSION})
    fewer = "Time to first review and self-merge cover fewer pull requests than the thread limit."
    sampled = 0
    failures: list[str] = []
    for identifier, node in merged[:limit]:
        try:
            payload = transport("GET", f"{url}/{identifier}/threads?{query}", None, authorization)
        except HostedBudgetStop as stop:
            return sampled, f"Stopped by {stop.phrase}. {fewer}"
        except HostedRateLimited:
            # The transport waited and retried (Retry-After); Azure DevOps kept refusing.
            return sampled, f"Azure DevOps rate limit was reached. {fewer}"
        except HostedError as error:
            failures.append(str(error))
            if len(failures) >= AZURE_MAX_THREAD_FAILURES:
                return sampled, f"Review threads could not be read: {error} {fewer}"
            continue
        sampled += 1
        first, closer = azure_thread_events(payload.get("value"), _login(node.get("author")))
        merged_at = _time(node.get("mergedAt"))
        before = first is not None and merged_at is not None and first <= merged_at
        node["firstReviewAt"] = first.isoformat() if first is not None and before else None
        if closer is not None:
            node["mergedBy"] = {"login": closer}
    notes = (
        [f"Review threads of {len(failures)} pull request(s) could not be read: {failures[-1]}"]
        if failures
        else []
    )
    if len(merged) > limit:
        notes.append(
            f"Time to first review and self-merge were measured on the newest {limit} of "
            f"{len(merged)} merged pull requests."
        )
    return sampled, " ".join(notes) or None


def _azure_work_items(
    base: str,
    project: str,
    authorization: str,
    transport: AzureTransport,
    now: datetime | None = None,
    budget: Budget | None = None,
) -> tuple[list[dict[str, Any]], str | None, Coverage]:
    """Work items of the project created before the scan, newest first: WIQL ids by
    `[System.CreatedDate]` slices, then batched field reads through the shared pager.

    A slice whose WIQL answer reaches AZURE_WIQL_CEILING ids is halved, newer half first, down
    to a day; below it the id list holds every matching work item, so the counts add up to the
    total. Returns the items, a partial note (the coverage sentence) and the coverage. A stop
    before any item was read raises HostedNotRead.
    """
    excluded = ", ".join("'" + name.replace("'", "''") + "'" for name in _AZURE_EXCLUDED_TYPES)
    scope = (
        "SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = '"
        + project.replace("'", "''")
        + "' AND [System.State] <> 'Removed' AND [System.WorkItemType] NOT IN ("
        + excluded
        + ")"
    )
    query = urllib.parse.urlencode(
        {"$top": AZURE_WIQL_CEILING, "timePrecision": "true", "api-version": AZURE_API_VERSION}
    )
    batch_url = f"{base}/wit/workitemsbatch?" + urllib.parse.urlencode(
        {"api-version": AZURE_API_VERSION}
    )
    batches = PageSize(WORK_ITEMS_NOUN, AZURE_BATCH_SIZE)

    def read(part: Slice, split_over: int | None, _remaining: int | None) -> SliceRead:
        wiql = (
            f"{scope} AND [System.CreatedDate] >= '{_azure_stamp(part.start)}' AND "
            f"[System.CreatedDate] < '{_azure_stamp(part.stop)}' "
            "ORDER BY [System.CreatedDate] DESC"
        )
        try:
            payload = _page_or_stop(
                transport, "POST", f"{base}/wit/wiql?{query}", {"query": wiql}, authorization
            )
        except Stopped as stopped:
            return SliceRead([], None, stopped.reason)
        refs = payload.get("workItems")
        if not isinstance(refs, list):
            raise HostedError("Azure DevOps returned an unexpected work-item query response.")
        ids = [
            ref["id"] for ref in refs if isinstance(ref, dict) and isinstance(ref.get("id"), int)
        ]
        over = len(refs) >= AZURE_WIQL_CEILING
        count = AZURE_WIQL_CEILING + 1 if over else len(ids)
        if (over and split_over is not None) or not ids:
            return SliceRead([], count)

        def fetch(offset: Any, size: int | None) -> Page:
            start, step = int(offset or 0), size or AZURE_BATCH_SIZE
            body = {
                "ids": ids[start : start + step],
                "fields": list(_AZURE_WORK_ITEM_FIELDS),
                "errorPolicy": "omit",
            }
            batch = _page_or_stop(transport, "POST", batch_url, body, authorization)
            value = batch.get("value")
            if not isinstance(value, list):
                raise HostedError("Azure DevOps returned an unexpected work-item response.")
            pairs = [(row.get("id"), normalize_azure_work_item(row)) for row in value
                     if isinstance(row, dict)]  # fmt: skip
            kept = [pair for pair in pairs if _in_slice(_item_created(pair), part)]
            return Page(kept, start + step if start + step < len(ids) else None)

        cap = PageCap(-(-AZURE_WIQL_CEILING // AZURE_BATCH_SIZE) + 1, AZURE_BATCH_SIZE)
        result = read_pages(fetch, start=0, page_size=batches, cap=cap, classify=azure_timeout)
        return from_pages(result, count)

    result = read_slices(
        read, window=_flow_window(now or datetime.now(UTC)), ceiling=AZURE_WIQL_CEILING,
        identity=_item_id, stamp=_item_created, max_rows=AZURE_MAX_RECORDS,
    )  # fmt: skip
    nodes = [pair[1] for pair in result.seen]
    stop, limit = _flow_stop(result, budget, AZURE_WIQL_CEILING)
    record = _flow_coverage(
        [_time(node.get("createdAt")) for node in nodes], stop, limit=limit,
        matched=window_total(result, AZURE_WIQL_CEILING),
    )  # fmt: skip
    if stop is not None and not nodes:
        raise HostedNotRead(record, WORK_ITEMS_NOUN)
    partial = record.state != "complete"  # also when the batches omitted listed items
    return nodes, describe(record, WORK_ITEMS_NOUN) if partial else None, record


def _item_id(pair: Any) -> int | None:
    identifier = pair[0] if isinstance(pair, tuple) else None
    return identifier if isinstance(identifier, int) else None


def _item_created(pair: Any) -> datetime | None:
    return _created(pair[1].get("createdAt")) if isinstance(pair, tuple) else None


_AZURE_SIZE_UNAVAILABLE = "N/A - ADO does not report lines changed per PR."
_AZURE_PULL_BASIS = (
    "Completed pull requests count as merged and abandoned ones as closed without merge. "
    "Independent review means a non-zero final vote from an individual reviewer other than "
    "the author; group votes are excluded because they roll up member votes. Self-merged "
    "means the account recorded as completing the pull request in its threads is its author "
    "and no independent vote exists; it is measured only on pull requests whose threads were "
    "read. Bot authorship is not detected."
)
_AZURE_ISSUE_BASIS = (
    "Work items stand in for issues and cover the whole Azure DevOps project. Kinds come from "
    "the work-item type: Bug is a bug; User Story, Product Backlog Item, Requirement, Feature "
    "and Epic are features; other types (for example Task and Issue) are other. "
    "Test-management and review-request types are excluded. Closed means the Closed Date "
    "field is set, which happens in the Closed (Completed) state; a Resolved item that is not "
    "yet Closed counts as open. Stale means open with no change for more than {stale_days} "
    "days."
)


@dataclass
class _Pool:
    """Per-provider records kept in memory to compute one combined summary."""

    repositories: int = 0
    pull_nodes: list[Mapping[str, Any]] = field(default_factory=list)
    issue_sets: dict[object, list[dict[str, Any]]] = field(default_factory=dict)
    threads_read: int = 0
    review_limit: int = 0


def _azure_pull_summary(
    nodes: Sequence[Mapping[str, Any]],
    now: datetime,
    thresholds: Thresholds | None,
    review_limit: int,
    threads_read: int,
) -> dict[str, Any]:
    pulls = summarize_pull_requests(nodes, now, thresholds)
    unavailable = {
        "merged_size_lines": _AZURE_SIZE_UNAVAILABLE,
        "over_1000_lines_share": _AZURE_SIZE_UNAVAILABLE,
        "linked_issue_share": "Linked work items per pull request are not collected.",
        "bot_authored": "Azure DevOps does not mark bot accounts.",
    }
    pulls.update(
        merged_size_lines=None, over_1000_lines_share=None, linked_issue_share=None,
        bot_authored=None, automation_authored=None, basis=_AZURE_PULL_BASIS,
    )  # fmt: skip
    if review_limit > 0:
        pulls["time_to_first_review_basis"] = (
            "Heuristic and partial: the earliest non-zero vote or text comment by someone other "
            "than the author before completion, read from the threads of "
            f"{threads_read} newest merged pull requests (limit {review_limit} per repository). "
            "A review that left neither a vote nor a comment is not seen."
        )
    else:
        skipped = "Skipped: review-thread lookups were set to 0."
        pulls["time_to_first_review_hours"] = None
        unavailable["time_to_first_review_hours"] = skipped
        unavailable["self_merged_without_review_share"] = (
            f"{skipped} The pull-request list does not say who completed a pull request."
        )
    pulls["unavailable"] = unavailable
    return pulls


def _azure_issue_summary(
    nodes: Sequence[Mapping[str, Any]], now: datetime, thresholds: Thresholds | None
) -> dict[str, Any]:
    issues = summarize_issues(nodes, now, thresholds)
    if not any(isinstance(node.get("comments"), dict) for node in nodes):
        issues["open_without_reply_share"] = None
    stale_days = (thresholds or default_thresholds()).integer("issues.stale_days")
    issues.update(
        basis=_AZURE_ISSUE_BASIS.format(stale_days=stale_days),
        kind_source="work_item_type",
        scope="project",
    )
    return issues


def _collect_azure(
    target: tuple[str, str, str],
    authorization: str,
    transport: AzureTransport,
    now: datetime,
    thresholds: Thresholds | None,
    review_limit: int,
    work_item_cache: dict[tuple[str, str], _WorkItems | HostedError],
    pool: _Pool | None = None,
    budget: Budget | None = None,
) -> dict[str, Any]:
    """One Azure DevOps repository; raises HostedError when no pull requests could be read.

    `coverage` holds the pull-request and work-item records (window coverage); `budget` (the
    run's Azure DevOps budget, which `transport` already charges) gives a budget stop its
    number.
    """
    organization, project, repository = target
    base = (
        f"{AZURE_API}/{urllib.parse.quote(organization, safe='')}/"
        f"{urllib.parse.quote(project, safe='')}/_apis"
    )
    rows, pull_note, pull_coverage = _azure_pull_requests(
        base, repository, authorization, transport, now, budget
    )
    notes = [pull_note] if pull_note else []
    pairs = [
        (row["pullRequestId"], normalize_azure_pull_request(row))
        for row in rows
        if isinstance(row.get("pullRequestId"), int)
    ]
    sampled = 0
    if review_limit > 0:
        sampled, review_note = _azure_threads(
            base, repository, pairs, authorization, transport, review_limit
        )
        notes.extend([review_note] if review_note else [])
    nodes = [node for _, node in pairs]
    entry: dict[str, Any] = {
        "pull_requests": _azure_pull_summary(nodes, now, thresholds, review_limit, sampled)
    }
    key = (organization.casefold(), project.casefold())
    if key not in work_item_cache:
        try:
            work_item_cache[key] = _azure_work_items(
                base, project, authorization, transport, now, budget
            )
        except HostedError as error:
            work_item_cache[key] = error
    cached = work_item_cache[key]
    if isinstance(cached, HostedError):
        notes.append(f"Work items: {cached}")
        item_coverage = _stopped_coverage(cached)
    else:
        items, items_note, item_coverage = cached
        entry["issues"] = _azure_issue_summary(items, now, thresholds)
        notes.extend([items_note] if items_note else [])
        if pool is not None:
            pool.issue_sets[key] = items
    if pool is not None:
        pool.repositories += 1
        pool.pull_nodes.extend(nodes)
        pool.threads_read += sampled
        pool.review_limit = review_limit
    entry.update(status="partial" if notes else "completed", reason=" ".join(notes) or None)
    entry["coverage"] = [
        pull_coverage.record(PULLS_NOUN),
        item_coverage.record(WORK_ITEMS_NOUN),
    ]
    return entry


def _collect_github(
    slug: tuple[str, str],
    token: str,
    transport: Transport,
    now: datetime,
    thresholds: Thresholds | None,
    pool: _Pool | None = None,
) -> dict[str, Any]:
    """One GitHub repository's flow. GitHub's fields and wording are unchanged; `coverage`
    (the pull-request and issue records) is additive."""
    try:
        pull_result = _paged(_PULLS_QUERY, "pullRequests", slug[0], slug[1], token, transport)
        issue_result = _paged(_ISSUES_QUERY, "issues", slug[0], slug[1], token, transport)
    except HostedError as error:
        record = _stopped_coverage(error)
        return {
            "status": "unavailable",
            "reason": str(error),
            "coverage": [record.record(PULLS_NOUN), record.record(ISSUES_NOUN)],
        }
    pulls, issues = pull_result.rows, issue_result.rows
    complete = pull_result.complete and issue_result.complete
    if pool is not None:
        pool.repositories += 1
        pool.pull_nodes.extend(pulls)
        pool.issue_sets[slug] = [dict(node) for node in issues]
    return {
        "status": "completed" if complete else "partial",
        "reason": None if complete else "Only the newest records were collected.",
        "pull_requests": summarize_pull_requests(pulls, now, thresholds),
        "issues": summarize_issues(issues, now, thresholds),
        "coverage": [
            _list_coverage(pull_result, "createdAt").record(PULLS_NOUN),
            _list_coverage(issue_result, "createdAt").record(ISSUES_NOUN),
        ],
    }


def _combined(
    pools: Mapping[str, _Pool], now: datetime, thresholds: Thresholds | None
) -> dict[str, Any] | None:
    """One summary over every repository, when two or more on a single provider returned data.

    Records are pooled before reducing, so medians are true medians rather than averages of
    per-repository medians. Azure DevOps work items are counted once per project.
    """
    if len(pools) != 1:
        return None
    provider, pool = next(iter(pools.items()))
    if pool.repositories < 2:
        return None
    issues = [node for nodes in pool.issue_sets.values() for node in nodes]
    if provider == "azure-devops":
        pulls = _azure_pull_summary(
            pool.pull_nodes, now, thresholds, pool.review_limit, pool.threads_read
        )
        issue_summary = _azure_issue_summary(issues, now, thresholds) if pool.issue_sets else None
    else:
        pulls = summarize_pull_requests(pool.pull_nodes, now, thresholds)
        issue_summary = summarize_issues(issues, now, thresholds)
    combined: dict[str, Any] = {
        "provider": provider,
        "repositories": pool.repositories,
        "pull_requests": pulls,
        "basis": f"Pull requests pooled from {pool.repositories} repositories"
        + (
            f"; work items from {len(pool.issue_sets)} project(s), each counted once."
            if provider == "azure-devops"
            else "; issues pooled from the same repositories."
        ),
    }
    if issue_summary is not None:
        combined["issues"] = issue_summary
    return combined


_TRANSFER = {
    "github": "Sent the owner/repository name and a read token to api.github.com for each "
    "GitHub-hosted repository.",
    "azure-devops": "Sent the organization, project and repository names, pull-request ids, a "
    "work-item query naming the project, and the Azure DevOps credential (ADO_TOKEN or an "
    "Azure CLI access token) to dev.azure.com for each Azure DevOps-hosted repository.",
}


def _azure_limitations(review_limit: int) -> list[str]:
    return [
        (
            "Azure DevOps has no pull-request line counts, so pull-request size and the large "
            "pull-request signal are unavailable rather than zero."
        ),
        (
            "Azure DevOps independent review uses each individual reviewer's final vote; a vote "
            "later reset to zero is not counted and group reviewers are skipped."
        ),
        (
            "Azure DevOps time to first review and the self-merge share are read from the "
            f"threads of at most {review_limit} newest merged pull requests per repository "
            "(--hosted-review-threads), because the pull-request list does not say who "
            "completed a pull request. Time to first review is the first non-zero vote or "
            "comment by someone other than the author."
        ),
        (
            "Azure DevOps work items stand in for issues; they are project-wide, so repositories "
            "in one project share them, kinds come from the work-item type name, and a Resolved "
            "item that is not yet Closed counts as open."
        ),
        (
            "Azure DevOps pull requests and work items are read over their whole history up to "
            "the scan, newest first, in creation-date slices (at most "
            f"{AZURE_PULL_SLICE:,} pull requests or {AZURE_WIQL_CEILING:,} work-item ids each; "
            "a busier slice is halved). The request and time budgets bound the read; a safety "
            f"bound of {AZURE_MAX_RECORDS:,} records per list stops a runaway. The pull-request "
            "list was observed newest first (by descending id); the API reference does not "
            "state an order."
        ),
        (
            "On HTTP 429, Azure DevOps collection waits the Retry-After time (or 1, 2 and 4 "
            "seconds) and retries up to 3 times, and it waits out a Retry-After on a successful "
            "response before the next request; no wait is longer than 60 seconds or runs past "
            "the time budget. When Azure DevOps keeps refusing, it stops and reports partial "
            "results."
        ),
        (
            "Azure DevOps requests (pull requests, review threads, work items and pipeline and "
            "policy evidence together) draw from their own request budget "
            "(--hosted-max-requests), separate from GitHub's, and stop once the hosted stage's "
            "time budget (--hosted-max-seconds) has passed; records already read are kept and "
            "whatever was not read says why."
        ),
        (
            "Azure DevOps Server (on-premises) and legacy vs-ssh.visualstudio.com remotes are not "
            "supported."
        ),
    ]


@dataclass(frozen=True)
class HostedLimits:
    """The limits of one hosted run: requests (one budget per provider), GitHub workflow runs
    read and seconds (counted from when the hosted stage began, for every provider).

    `started` is the clock reading when the hosted stage began (default: when the groups
    start); `progress` receives a console line at most every 30 seconds of a long read.
    """

    max_requests: int = DEFAULT_MAX_REQUESTS
    max_runs: int = DEFAULT_MAX_RUNS
    max_seconds: int = DEFAULT_MAX_SECONDS
    clock: Callable[[], float] = time.monotonic
    started: float | None = None
    progress: Callable[[str], None] | None = None


def _check_limits(max_requests: int, max_runs: int, max_seconds: int) -> None:
    """Raise ValueError when a hosted limit is outside its accepted range."""
    check_bound("request budget", max_requests, MAX_REQUESTS_CEILING)
    check_bound("run cap", max_runs, MAX_RUNS_CEILING)
    check_bound("time budget (seconds)", max_seconds, MAX_SECONDS_CEILING)


_SIGNALS_NOT_REQUESTED = (
    "Delivery evidence groups were not requested (--hosted-signals none); this is not a gap "
    "in the repository's setup."
)


def _github_pipeline_evidence(
    report: dict[str, Any],
    targets: Mapping[str, tuple[str, str]],
    token: str | None,
    transport: AzureTransport,
    groups: Collection[str],
    now: datetime,
    thresholds: Thresholds | None,
    flow_requests: int,
    limits: HostedLimits | None = None,
    root: Path | None = None,
) -> dict[str, Any]:
    """Run the GitHub delivery-evidence groups once per repository and attach the facts.

    The groups draw from what is left of the run's request budget after the pull-request
    and issue flow (`flow_requests`), and from what is left of its time budget.
    """
    limits = limits or HostedLimits()
    max_requests = limits.max_requests
    from codespyglass.insights.github_signals import (
        GROUPS as GITHUB_GROUPS,
    )
    from codespyglass.insights.github_signals import (
        collect_github_signals,
        data_transfer,
        limitations,
    )

    selected = [group for group in GITHUB_GROUPS if group in set(groups)]
    if not selected or not targets or token is None:
        section: dict[str, Any] = {"status": "not_requested", "groups_requested": selected,
                                   "repositories": [], "requests": {"total": 0}, "hosts": []}  # fmt: skip
        if selected and not targets:
            section.update(status="unavailable", reason="No GitHub repository was contacted.")
        section["request_budget"] = {
            "max_requests": max_requests,
            "used": flow_requests,
            "stopped_by": "budget" if flow_requests >= max_requests else None,
            "max_seconds": limits.max_seconds,
            "max_runs": limits.max_runs,
            "rate_limit_reserve": None,
            "lowest_rate_limit_remaining": None,
        }
        facts: dict[str, dict[str, Any]] = {}
    else:
        section, facts = collect_github_signals(
            targets, token, transport, groups=selected, now=now, thresholds=thresholds,
            max_requests=max_requests, prior_requests=flow_requests, max_runs=limits.max_runs,
            max_seconds=limits.max_seconds, clock=limits.clock, started=limits.started,
            progress=limits.progress,
            checkouts={path: root if path == "." else root / path for path in targets}
            if root is not None
            else None,
        )  # fmt: skip
        report["data_transfer"] += " " + data_transfer(section["hosts"])
        report["limitations"].extend(limitations())
    section["requests"]["pull_requests_and_issues"] = flow_requests
    section["requests"]["all_github"] = section["requests"]["total"] + flow_requests
    for row in report["repositories"]:
        if row.get("provider") != "github":
            continue
        if row.get("path") in facts:
            row["pipeline_evidence"] = facts[row["path"]]
        elif not selected:
            row["pipeline_evidence"] = {"status": "not_requested", "reason": _SIGNALS_NOT_REQUESTED}
    return section


def _azure_pipeline_evidence(
    report: dict[str, Any],
    targets: Mapping[str, tuple[str, str, str]],
    authorization: str | None,
    transport: AzureTransport,
    groups: Collection[str],
    now: datetime,
    thresholds: Thresholds | None,
    flow_requests: int,
    budget: Budget | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Run the pipeline and policy groups once per project and attach per-repository facts.

    The groups draw from what is left of Azure DevOps's own request budget after the
    pull-request and work-item flow (`flow_requests`), and from what is left of the time
    budget; `budget.record()` becomes the section's `request_budget`.
    """
    from codespyglass.insights.ado_pipelines import (
        ProjectTarget,
        collect_azure_pipelines,
        data_transfer,
        limitations,
    )

    projects: dict[tuple[str, str], ProjectTarget] = {}
    for path, (organization, project, repository) in targets.items():
        key = (organization.casefold(), project.casefold())
        projects.setdefault(key, ProjectTarget(organization, project, {}))
        projects[key].repositories[path] = repository
    entries = report["repositories"]
    verified = any(
        row.get("provider") == "azure-devops" and row.get("status") in {"completed", "partial"}
        for row in entries
    )
    if not groups or not projects or authorization is None:
        section: dict[str, Any] = {"status": "not_requested", "groups_requested": list(groups),
                                   "projects": [], "requests": {"total": 0}, "hosts": []}  # fmt: skip
        if groups and not projects:
            section.update(status="unavailable", reason="No Azure DevOps repository was contacted.")
        facts: dict[str, dict[str, Any]] = {}
    else:
        section, facts = collect_azure_pipelines(
            list(projects.values()), authorization, transport, groups=groups,
            verified=verified, now=now, thresholds=thresholds, budget=budget, sleep=sleep,
        )  # fmt: skip
        report["data_transfer"] += " " + data_transfer(section["hosts"])
        report["limitations"].extend(limitations())
    if budget is not None:
        section["request_budget"] = budget.record()
    section["requests"]["pull_requests_and_work_items"] = flow_requests
    section["requests"]["all_azure_devops"] = section["requests"]["total"] + flow_requests
    for row in entries:
        if row.get("path") in facts:
            row["pipeline_evidence"] = facts[row["path"]]
    return section


def collect_hosted_activity(
    root: Path,
    repository_paths: Sequence[str],
    *,
    enabled: bool = False,
    providers: Collection[str] | None = None,
    token: str | None = None,
    azure_token: str | None = None,
    transport: Transport = _post,
    azure_transport: AzureTransport = _azure_request,
    now: datetime | None = None,
    thresholds: Thresholds | None = None,
    review_thread_limit: int = DEFAULT_REVIEW_THREAD_LIMIT,
    azure_signals: Collection[str] = (),
    github_signals: Collection[str] = (),
    github_transport: AzureTransport = _github_request,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    max_runs: int = DEFAULT_MAX_RUNS,
    max_seconds: int = DEFAULT_MAX_SECONDS,
    clock: Callable[[], float] = time.monotonic,
    progress: Callable[[str], None] | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Collect pull-request and issue flow for each repository on a selected provider.

    `providers` names the services the user opted into. Without it, `enabled=True` keeps
    the original GitHub-only selection. Repositories on other providers are not contacted.
    `azure_signals` names the Azure DevOps pipeline and policy groups to collect as well
    (see `codespyglass.insights.ado_pipelines.GROUPS`); they run once per project.
    `github_signals` does the same for GitHub (`codespyglass.insights.github_signals.GROUPS`),
    once per repository, through `github_transport` (REST and GraphQL). Every request of a
    provider in the run, flow and delivery evidence alike, draws from that provider's own
    budget of `max_requests` (`--hosted-max-requests`): GitHub and Azure DevOps each get one,
    reported as their section's `request_budget`. Pipeline statistics read at most the newest
    `max_runs` GitHub workflow runs (`--hosted-max-runs`), and every provider's requests stop
    once `max_seconds` (`--hosted-max-seconds`) have passed on `clock` since this stage
    began; `progress` receives a console line at most every 30 seconds of a long read.
    Azure DevOps throttling (HTTP 429, Retry-After) is waited out with `sleep` (bounded, and
    never past the time budget) before a read stops as rate-limited.
    """
    _check_limits(max_requests, max_runs, max_seconds)
    limits = HostedLimits(max_requests, max_runs, max_seconds, clock, clock(), progress)
    selected = set(providers) if providers is not None else ({"github"} if enabled else set())
    unknown = selected - set(PROVIDERS)
    if unknown:
        raise ValueError(f"Unknown hosted provider: {', '.join(sorted(unknown))}.")
    moment = now or datetime.now(UTC)
    started = time.monotonic()
    report: dict[str, Any] = {
        "version": CONTRACT_VERSION,
        "status": "not_requested",
        "providers": [name for name in PROVIDERS if name in selected],
        "repositories": [],
        "data_transfer": "Not requested; no hosting service was contacted.",
        "limitations": [
            (
                "Pull requests and issues are reduced to counts and durations. Titles, bodies, "
                "branch names and account names are not stored."
            ),
            (
                "Review metrics see the hosting service's reviews only; discussion elsewhere is "
                "invisible."
            ),
            f"Collection stops after {MAX_PAGES * PAGE_SIZE} newest records per type.",
        ],
    }
    if not selected:
        return report
    if "azure-devops" in selected:
        report["limitations"].extend(_azure_limitations(review_thread_limit))
    calls: Counter[str] = Counter()
    azure_budget = Budget(
        max_requests, max_seconds, clock, limits.started, progress, label="Azure DevOps"
    )

    throttle = azure_throttle(azure_budget, sleep)

    def counted(
        method: str, url: str, body: Mapping[str, Any] | None, authorization: str
    ) -> Mapping[str, Any]:
        """One flow request: the budget first (a retry is a request), then throttling waits."""
        if not throttle.settle():
            azure_budget.halt(StopReason.RATE_LIMITED)
            raise HostedRateLimited("Azure DevOps rate limit was reached.")
        attempt = 0
        while True:
            reason = azure_budget.take("pull requests and work items")
            if reason is not None:
                limit = max_requests if reason == StopReason.BUDGET else max_seconds
                raise HostedBudgetStop(reason, azure_budget.phrase(reason), limit)
            calls["requests"] += 1
            try:
                payload = azure_transport(method, url, body, authorization)
            except HostedRateLimited as error:
                attempt += 1
                if throttle.retry(attempt, error):
                    continue
                azure_budget.halt(StopReason.RATE_LIMITED)
                raise
            azure_budget.crossed()
            throttle.note(payload)
            return payload

    def github_counted(
        query: str, variables: Mapping[str, Any], github_token: str
    ) -> Mapping[str, Any]:
        # GitHub keeps its own count (the delivery evidence continues from it as `prior`).
        if calls["github"] >= max_requests:
            raise _GitHubBudgetStop(StopReason.BUDGET, request_phrase(max_requests), max_requests)
        if clock() - (limits.started or 0.0) >= max_seconds:
            raise _GitHubBudgetStop(StopReason.TIME, time_phrase(max_seconds), max_seconds)
        calls["github"] += 1
        return transport(query, variables, github_token)

    credentials: dict[str, str | None] = {}
    if token:
        credentials["github"] = token
    if azure_token:
        credentials["azure-devops"] = azure_basic_authorization(azure_token)
    contacted: list[str] = []
    work_item_cache: dict[tuple[str, str], _WorkItems | HostedError] = {}
    pools: dict[str, _Pool] = {}
    states: list[str] = []
    azure_targets: dict[str, tuple[str, str, str]] = {}
    github_targets: dict[str, tuple[str, str]] = {}
    for path in repository_paths:
        remote = discover_remote(root, path)
        provider = provider_name(remote)
        entry: dict[str, Any] = {"path": path, "provider": provider}
        slug = github_slug(remote) if remote and provider == "github" else None
        target = azure_devops_target(remote) if remote and provider == "azure-devops" else None
        if provider == "none":
            entry.update(status="unavailable", reason="No remote is configured.")
        elif provider not in PROVIDERS:
            entry.update(
                status="unavailable",
                reason=f"Pull-request and issue collection is not implemented for {provider}.",
            )
        elif provider not in selected:
            entry.update(
                status="unavailable",
                reason=f"Not requested; add --hosted {provider} to collect it.",
            )
        elif slug is None and target is None:
            entry.update(
                status="unavailable",
                reason=f"The {provider} remote address is not in a supported form.",
            )
        elif slug is not None:
            if "github" not in credentials:
                credentials["github"] = resolve_github_token()
            github_token = credentials["github"]
            if not github_token:
                entry.update(
                    status="unavailable",
                    reason="No GitHub token: set GITHUB_TOKEN, save one with codespyglass "
                    "credentials set GITHUB_TOKEN, or sign in with the GitHub CLI.",
                )
            else:
                contacted.append("github")
                github_targets[path] = slug
                entry.update(
                    _collect_github(
                        slug, github_token, github_counted, moment, thresholds,
                        pools.setdefault("github", _Pool()),
                    )
                )  # fmt: skip
        elif target is not None:
            if "azure-devops" not in credentials:
                credentials["azure-devops"] = resolve_azure_authorization()
            authorization = credentials["azure-devops"]
            if not authorization:
                entry.update(
                    status="unavailable",
                    reason="No Azure DevOps credential: set ADO_TOKEN to a personal access "
                    "token with Code (Read) and Work Items (Read), save one with "
                    "codespyglass credentials set ADO_TOKEN, or sign in with the Azure CLI.",
                )
            else:
                contacted.append("azure-devops")
                azure_targets[path] = target
                try:
                    entry.update(
                        _collect_azure(
                            target, authorization, counted, moment, thresholds,
                            review_thread_limit, work_item_cache,
                            pools.setdefault("azure-devops", _Pool()), azure_budget,
                        )
                    )  # fmt: skip
                except HostedError as error:
                    # A budget or rate-limit stop before any row says how much was read (a
                    # coverage sentence); another failure keeps its own sanitised reason.
                    record = _stopped_coverage(error)
                    reason = describe(record, FLOW_NOUN) if record.state == NOT_READ else str(error)
                    entry.update(
                        status="unavailable", reason=reason,
                        coverage=[record.record(PULLS_NOUN), record.record(WORK_ITEMS_NOUN)],
                    )  # fmt: skip
        states.append(entry["status"])
        report["repositories"].append(entry)
    report["data_transfer"] = (
        " ".join(_TRANSFER[name] for name in PROVIDERS if name in contacted)
        + " No source code was sent."
        if contacted
        else "Requested, but no hosting service was contacted; see each repository's reason."
    )
    if "azure-devops" in selected:
        report["azure_devops"] = _azure_pipeline_evidence(
            report, azure_targets, credentials.get("azure-devops"), azure_transport,
            azure_signals, moment, thresholds, calls["requests"], azure_budget, sleep,
        )  # fmt: skip
    if "github" in selected:
        report["github"] = _github_pipeline_evidence(
            report, github_targets, credentials.get("github"), github_transport,
            github_signals, moment, thresholds, calls["github"], limits, root,
        )  # fmt: skip
    report["elapsed_seconds"] = round(time.monotonic() - started, 1)
    combined = _combined(pools, moment, thresholds)
    if combined is not None:
        report["combined"] = combined
    if not states or all(state == "unavailable" for state in states):
        report["status"] = "unavailable"
    elif all(state == "completed" for state in states):
        report["status"] = "completed"
    else:
        report["status"] = "partial"
    return report
