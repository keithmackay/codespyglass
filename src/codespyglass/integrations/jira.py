"""Read-only Jira Cloud issue collection using enhanced JQL search.

The window is read in date slices (`hosted_slicing.read_slices`), newest first. Each slice is
the JQL `project = "KEY" AND created >= <ms> AND created < <ms>`, with the bounds written as
epoch milliseconds: JQL reads an unquoted number as milliseconds after the epoch, which is
exact and independent of the Jira user's time zone (quoted dates are read in that time zone,
to the minute). Inside a slice the pages follow Jira's own `nextPageToken`.

- Before a slice that may still be halved, Jira's approximate count
  (`POST /rest/api/3/search/approximate-count`) says whether it is above SLICE_CEILING; such a
  slice is halved (by days, then hours, then minutes) without being read. Without a count, a
  slice is read until it passes the ceiling and then halved.
- Every request, a retry included, is taken from the optional budget first.
- HTTP 429 is waited out (Retry-After, else 1 s, 2 s, 4 s; at most 60 s a wait and never past
  the time budget) before the read stops as rate-limited; a timeout, a failed connection,
  HTTP 502/503/504 or an invalid JSON body asks the page again at half `maxResults`, down to 5.
- MAX_PAGES pages a slice and MAX_RECORDS issues in all are safety bounds only.
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from codespyglass.hosted_budget import Budget
from codespyglass.hosted_paging import (
    MALFORMED,
    Page,
    PageCap,
    PageSize,
    Stopped,
    StopReason,
    read_pages,
)
from codespyglass.hosted_slicing import MINUTE, ROW_LIMIT, Slice, SliceRead, read_slices
from codespyglass.integrations.azure_paging import (
    HISTORY_START,
    MAX_RECORDS,
    AdapterPaging,
    RequestFailed,
    backoff_for,
    classify,
    network_cause,
    retry_after_of,
)
from codespyglass.integrations.base import (
    HostedEvidence,
    IntegrationCapabilities,
    IntegrationConfig,
    IntegrationResult,
    finish,
)
from codespyglass.network_tls import tls_failure_message, urlopen_verified

# The safety bound of one slice's pages (of PAGE_SIZE issues); the budget options are the
# working limit. It replaces the former fixed 20-page cap on the whole read.
MAX_PAGES = 1000
PAGE_SIZE = 100
# A slice whose (approximate) count is above this is halved before it is read.
SLICE_CEILING = 2000
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_TOKEN_LENGTH = 8192
RATE_LIMITED_MESSAGE = "Jira API rate limit was reached."
SHAPE_MESSAGE = "Jira returned an unexpected issue search response shape."
TOKEN_MESSAGE = "Jira returned an unusable page token; the issues read so far are kept."
FIELDS = "created,updated,status,issuetype"
PROJECT_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
ISSUE_KEY_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[0-9]+$")
_TOKEN_PATTERN = re.compile(r"^[\x21-\x7e]+$")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_OVER = "over_ceiling"  # a slice read past SLICE_CEILING without a count: halve it
_BAD_TOKEN = object()
_BUDGET_STOPS = frozenset({StopReason.BUDGET, StopReason.TIME, StopReason.RATE_LIMITED})
JIRA_CAPABILITIES = IntegrationCapabilities(
    provider="jira_cloud",
    product="Jira Cloud issues",
    pull_requests=False,
    reviews=False,
    issues=True,
    ci_metadata=False,
    credential_env="JIRA_EMAIL and JIRA_API_TOKEN",
)


def _millis(moment: datetime) -> int:
    """A UTC time as epoch milliseconds (rounded down), as unquoted JQL dates take it."""
    return (moment - _EPOCH) // timedelta(milliseconds=1)


class JiraCloudAdapter:
    capabilities = JIRA_CAPABILITIES

    def __init__(
        self,
        site: str,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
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
        self._sleep, self._clock = sleep, clock
        self._retry_after: float | None = None
        self._cause: str | None = None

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

        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        # The window read in slices: the collection window, else all history up to now. The
        # end is one millisecond past `until` (included), Jira's created-time resolution.
        start = since or datetime.combine(HISTORY_START, datetime.min.time(), UTC)
        end = (until + timedelta(milliseconds=1)) if until else datetime.now(UTC)
        window = Slice(start, max(end, start + MINUTE))
        paging = AdapterPaging(
            RATE_LIMITED_MESSAGE, backoff_for(config.budget, self._sleep, self._clock),
            config.budget, "Jira issues", lambda: self._retry_after, lambda: self._cause,
        )  # fmt: skip
        failures: list[str] = []

        def jql_for(part: Slice) -> str:
            return (
                f'project = "{project}" AND created >= {_millis(part.start)}'
                f" AND created < {_millis(part.stop)}"
            )

        def read(part: Slice, split_over: int | None, _remaining: int | None) -> SliceRead:
            # A minimum slice is read in full whatever its size, so it needs no count.
            estimate = (
                None if split_over is None else self._count(paging, jql_for(part), email, api_token)
            )
            if split_over is not None and estimate is not None and estimate > split_over:
                return SliceRead([], estimate)
            return self._slice(paging, part, jql_for(part), split_over, estimate, email,
                               api_token, failures)  # fmt: skip

        result = read_slices(
            read, window=window, ceiling=SLICE_CEILING, identity=_identity, stamp=_created,
            min_slice=MINUTE, max_rows=MAX_RECORDS,
        )  # fmt: skip
        evidence = [
            row
            for row in result.seen
            if isinstance(row, HostedEvidence)
            and isinstance(row.created_at, str)
            and self._in_window(row.created_at, config)
        ]
        stop = result.stop if result.stopped else None
        if stop is None:
            # Every slice was read to its end: their counts are exact.
            matched = result.matched
        else:
            # Jira's approximate count for the whole window, when it gave one and it is not
            # below what was read (it is an estimate).
            first = result.first_count
            matched = first if first is not None and first >= len(evidence) else None
        if stop == StopReason.ERROR:
            message = failures[-1] if failures else result.detail
            return self._done(project, config, evidence, stop, message, None, ordered=False)
        limit = (
            MAX_RECORDS if stop == ROW_LIMIT else MAX_PAGES if stop == StopReason.PAGE_CAP else None
        )
        return self._done(project, config, evidence, stop, None, matched, limit=limit)

    def _done(
        self,
        project: str,
        config: IntegrationConfig,
        evidence: list[HostedEvidence],
        stop: str | None,
        message: str | None,
        matched: int | None,
        *,
        ordered: bool = True,
        limit: int | None = None,
    ) -> IntegrationResult:
        rows = (
            sorted(evidence, key=lambda record: (record.created_at or "", record.identifier))
            if ordered
            else evidence
        )
        return finish(
            "jira_cloud", project, self.capabilities, config, rows, stop,
            message=message, limit=limit, matched=matched,
        )  # fmt: skip

    def _count(self, paging: AdapterPaging, jql: str, email: str, api_token: str) -> int | None:
        """Jira's approximate count of a slice, or None when it gave none. A budget, time or
        rate-limit stop ends the whole read (raised as Stopped); another failure only leaves
        the slice uncounted."""
        url = f"{self.origin}/rest/api/3/search/approximate-count"
        asked = paging.once(
            lambda target: self._get_json(target, email, api_token, {"jql": jql}), url
        )
        if not asked.complete:
            if asked.stop in _BUDGET_STOPS:
                raise Stopped(asked.stop)
            return None
        value = asked.rows[0].get("count") if asked.rows else None
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
        return value

    def _slice(
        self,
        paging: AdapterPaging,
        part: Slice,
        jql: str,
        split_over: int | None,
        estimate: int | None,
        email: str,
        api_token: str,
        failures: list[str],
    ) -> SliceRead:
        """One slice's issues, page by page with `nextPageToken`. With `split_over` set, the
        read ends once more than that many issues were read (the slice is about to be
        halved)."""
        query = jql + " ORDER BY created DESC"
        read_so_far = [0]

        def fetch(token: Any, size: int | None) -> Page:
            params: dict[str, str | int] = {
                "jql": query,
                "maxResults": size or PAGE_SIZE,
                "fields": FIELDS,
            }
            if token:
                params["nextPageToken"] = token
            url = f"{self.origin}/rest/api/3/search/jql?{urllib.parse.urlencode(params)}"
            payload = paging.checked(lambda target: self._get_json(target, email, api_token), url)
            items = payload.get("issues")
            if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
                raise RequestFailed(SHAPE_MESSAGE)
            rows = [record for item in items if (record := self._evidence(item, part))]
            read_so_far[0] += len(rows)
            return Page(rows, self._next_token(payload, token))

        def after_page(page: Page) -> str | None:
            if page.next_token is _BAD_TOKEN:
                failures.append(TOKEN_MESSAGE)
                return StopReason.ERROR
            if split_over is not None and read_so_far[0] > split_over:
                return _OVER
            return None

        pages = read_pages(
            fetch, page_size=PageSize("Jira issues", PAGE_SIZE), cap=PageCap(MAX_PAGES, PAGE_SIZE),
            classify=classify, backoff=paging.backoff, before_request=paging.before,
            after_page=after_page, errors=(RequestFailed,),
        )  # fmt: skip
        if pages.complete:
            return SliceRead(pages.rows, len(pages.rows))
        if pages.stop == _OVER:
            return SliceRead(pages.rows, None)
        if pages.stop == StopReason.ERROR and pages.detail:
            failures.append(pages.detail)
        return SliceRead(pages.rows, estimate, pages.stop)

    @staticmethod
    def _next_token(payload: dict[str, object], sent: Any) -> object:
        """The next page's token: None at the end of the list (no token, an empty one, or
        `isLast`), `_BAD_TOKEN` when it is unusable (not text, too long, not printable ASCII,
        or the token just sent, which would read the same page again)."""
        candidate = payload.get("nextPageToken")
        if payload.get("isLast") is True or candidate is None or candidate == "":
            return None
        if (
            not isinstance(candidate, str)
            or len(candidate) > MAX_TOKEN_LENGTH
            or not _TOKEN_PATTERN.fullmatch(candidate)
            or candidate == sent
        ):
            return _BAD_TOKEN
        return candidate

    @staticmethod
    def _evidence(item: dict[str, Any], part: Slice) -> HostedEvidence | None:
        """An issue's evidence, or None when it is malformed or created outside `part`."""
        key = item.get("key")
        fields = item.get("fields")
        if (
            not isinstance(key, str)
            or not ISSUE_KEY_PATTERN.fullmatch(key)
            or not isinstance(fields, dict)
        ):
            return None
        created = fields.get("created")
        stamp = _parse(created)
        if not isinstance(created, str) or stamp is None or not part.contains(stamp):
            return None
        status_obj = fields.get("status")
        issue_type = fields.get("issuetype")
        state = status_obj.get("name") if isinstance(status_obj, dict) else None
        issue_type_name = issue_type.get("name") if isinstance(issue_type, dict) else None
        updated = fields.get("updated")
        return HostedEvidence(
            kind="issue",
            identifier=key,
            state=state if isinstance(state, str) else None,
            created_at=created,
            updated_at=updated if isinstance(updated, str) else None,
            detail=f"type={issue_type_name}"
            if isinstance(issue_type_name, str)
            else "type=unknown",
        )

    def _get_json(
        self, url: str, email: str, api_token: str, body: dict[str, str] | None = None
    ) -> tuple[dict[str, object], str, str | None]:
        """One GET (or, with `body`, a read-only POST query). On failure it records the
        Retry-After of an HTTP 429 and how a timeout happened in `_retry_after` and `_cause`."""
        self._retry_after = self._cause = None
        encoded = base64.b64encode(f"{email}:{api_token}".encode()).decode("ascii")
        headers = {
            "Accept": "application/json",
            "Authorization": f"Basic {encoded}",
            "User-Agent": "CodeSpyglass",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8") if body is not None else None,
            method="POST" if body is not None else "GET",
            headers=headers,
        )
        try:
            with urlopen_verified(request, timeout=TIMEOUT_SECONDS, read_only=True) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return {}, "partial", "Jira response exceeded the configured size limit."
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                return {}, "partial", "Jira returned an unexpected response shape."
            return payload, "completed", None
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                self._retry_after = retry_after_of(exc)
                return {}, "partial", RATE_LIMITED_MESSAGE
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
            tls = tls_failure_message("Jira API", exc)
            self._cause = None if tls else network_cause(exc)
            return {}, "partial", tls or "Jira API request failed or timed out."
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._cause = MALFORMED  # a gateway's HTML page after a long request
            return {}, "partial", "Jira returned invalid JSON."

    @staticmethod
    def _in_window(created: str, config: IntegrationConfig) -> bool:
        timestamp = _parse(created)
        if timestamp is None:
            return False
        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        return not ((since and timestamp < since) or (until and timestamp > until))


def _parse(value: object) -> datetime | None:
    """A Jira timestamp in UTC (a naive one is taken as UTC), or None."""
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    return stamp.astimezone(UTC) if stamp.tzinfo else stamp.replace(tzinfo=UTC)


def _identity(row: Any) -> str | None:
    return row.identifier if isinstance(row, HostedEvidence) else None


def _created(row: Any) -> datetime | None:
    return _parse(row.created_at) if isinstance(row, HostedEvidence) else None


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
