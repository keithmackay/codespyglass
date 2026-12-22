"""Read-only YouTrack issue collection using the REST API.

The window (the collection window, else all history up to now) is read in creation-date
slices through the shared date-slice reader (`hosted_slicing.read_slices`), each slice paged
with `$skip`/`$top` through the shared pager (`hosted_paging.read_pages`):

- every slice query is `project: {KEY} created: <from> .. <to> sort by: created desc`, widened
  by ZONE_MARGIN either side because YouTrack does not document the time zone of query dates;
  rows are kept for the slice by their UTC `created` milliseconds, and a slice's pages end at
  the first issue created before it (the list is newest first);
- a slice holding SLICE_ISSUES issues is halved, newer half first, down to an hour; an hour
  still above it keeps the issues read and is reported as a result cap;
- a timeout, a connection that failed once made, HTTP 502/503/504 or an invalid JSON body asks
  the page again at half the size, down to 5 rows;
- HTTP 429 is waited out with `Backoff` (Retry-After, else 1 s, 2 s, 4 s; at most 60 s a wait,
  never past the time budget) before the read stops as rate-limited;
- the optional budget (`IntegrationConfig.budget`) is taken before every request, a retry
  included.

YouTrack's issue list reports no total, so the coverage record's `matched` is null.
"""

from __future__ import annotations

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
    StopReason,
    Throttled,
    read_pages,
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
from codespyglass.integrations.azure_paging import (
    HISTORY_START,
    MAX_RECORDS,
    RequestFailed,
    backoff_for,
    budget_hook,
    classify,
    http_cause,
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

PAGE_SIZE = 100
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
RATE_LIMITED_MESSAGE = "YouTrack API rate limit was reached."
SHAPE_ERROR = "YouTrack returned an unexpected issue response shape."
PROJECT_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
ISSUE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+-[0-9]+$")
# The slice bound: issues created inside one date slice before it is halved (newer half
# first, down to an hour). It keeps `$skip` shallow; YouTrack reports no total to split on.
SLICE_ISSUES = 1000
# The safety bound of one slice: pages of PAGE_SIZE, the newer issues its widened query returns
# before the slice included. The whole read is bounded by MAX_RECORDS issues. The budget
# options are the working limit; these only stop a runaway list.
SLICE_PAGES = 100
# YouTrack does not document the time zone of dates in a search query (relative dates use the
# user's), so every slice query is widened by the largest UTC offset either side and issues
# are kept by their UTC `created` milliseconds.
ZONE_MARGIN = timedelta(hours=14)


class YouTrackAdapter:
    capabilities = IntegrationCapabilities(
        provider="youtrack",
        product="YouTrack project issues",
        pull_requests=False,
        reviews=False,
        issues=True,
        ci_metadata=False,
        credential_env="YOUTRACK_TOKEN",
    )

    def __init__(
        self,
        host: str,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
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
                "YouTrack site must be an HTTPS URL without credentials, query, or fragment"
            )
        self.base_url = f"https://{parsed.netloc.lower()}{parsed.path.rstrip('/')}/api"
        self._sleep, self._clock = sleep, clock
        self._retry_after: float | None = None
        self._cause: str | None = None

    def collect(
        self,
        project: str,
        token: str | None,
        config: IntegrationConfig,
    ) -> IntegrationResult:
        if not PROJECT_PATTERN.fullmatch(project):
            return IntegrationResult(
                "youtrack",
                project,
                "failed",
                self.capabilities,
                message="Target must be an explicit YouTrack project key.",
            )
        if config.since and config.until and config.since > config.until:
            return IntegrationResult(
                "youtrack",
                project,
                "failed",
                self.capabilities,
                message="Collection start must be on or before collection end.",
            )
        if not token:
            return IntegrationResult(
                "youtrack",
                project,
                "skipped",
                self.capabilities,
                message="Set YOUTRACK_TOKEN to enable YouTrack issue collection.",
            )

        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        # The window read in slices: the collection window, else all history up to now. The
        # end is one millisecond (YouTrack's resolution) past `until`, so `until` is included.
        start = since or datetime.combine(HISTORY_START, datetime.min.time(), UTC)
        end = (until + timedelta(milliseconds=1)) if until else datetime.now(UTC)
        window = Slice(start, max(end, start + timedelta(milliseconds=1)))
        backoff = backoff_for(config.budget, self._sleep, self._clock)
        before = budget_hook(config.budget, "YouTrack issues")
        # One page size for the whole read: once a timeout halves it, it stays smaller.
        pages = PageSize("YouTrack issues", PAGE_SIZE)
        failures: list[str | None] = []

        def url_for(part: Slice, skip: int, top: int) -> str:
            query = (
                f"project: {{{project}}} created: {_query_time(part.start - ZONE_MARGIN)} .. "
                f"{_query_time(part.stop + ZONE_MARGIN)} sort by: created desc"
            )
            params = [
                ("query", query),
                ("fields", "idReadable,created,updated,customFields(name,value(name))"),
                ("customFields", "State"),
                ("$top", str(top)),
                ("$skip", str(skip)),
            ]
            return f"{self.base_url}/issues?{urllib.parse.urlencode(params)}"

        def read(part: Slice, _split_over: int | None, _remaining: int | None) -> SliceRead:
            inside = [0]

            def fetch(offset: Any, size: int | None) -> Page:
                skip, top = int(offset or 0), size or PAGE_SIZE
                rows = self._checked(url_for(part, skip, top), token)
                kept, passed = self._slice_rows(rows, part)
                inside[0] += len(kept)
                more = len(rows) >= top and not passed and inside[0] < SLICE_ISSUES
                return Page(kept, skip + len(rows) if more else None)

            result = read_pages(
                fetch, start=0, page_size=pages, cap=PageCap(SLICE_PAGES, PAGE_SIZE),
                classify=classify, backoff=backoff, before_request=before,
                errors=(RequestFailed,),
            )  # fmt: skip
            if not result.complete:
                failures.append(result.detail)
                return from_pages(result)
            # A slice that reached SLICE_ISSUES is over the bound (halved, or a result cap at an
            # hour); otherwise its count stays unknown, as YouTrack reports no total.
            over = inside[0] >= SLICE_ISSUES
            return SliceRead(result.rows, SLICE_ISSUES + 1 if over else None)

        result = read_slices(
            read, window=window, ceiling=SLICE_ISSUES, identity=_identity, stamp=_created,
            min_slice=HOUR, max_rows=MAX_RECORDS,
        )  # fmt: skip
        # Slices are read newest first and newer slices before older ones, so the issues read
        # (`seen`, de-duplicated) run without a gap from the oldest one to the window's end.
        evidence = sorted(
            (
                row
                for row in result.seen
                if isinstance(row, HostedEvidence)
                and (stamp := _created(row)) is not None
                and self._in_window(stamp, config)
            ),
            key=lambda record: (record.created_at or "", record.identifier),
        )
        if result.stop == StopReason.ERROR:
            message = next((text for text in reversed(failures) if text), result.detail)
            return self._done(project, config, evidence, StopReason.ERROR, message)
        stop, limit = _stop_of(result)
        return self._done(project, config, evidence, stop, None, limit)

    def _done(
        self,
        project: str,
        config: IntegrationConfig,
        evidence: list[HostedEvidence],
        stop: str | None,
        message: str | None,
        limit: int | None = None,
    ) -> IntegrationResult:
        # Issues are read newest first (`sort by: created desc`), so a stopped read covers its
        # oldest issue to the window's end. YouTrack reports no total: `matched` stays null.
        return finish(
            "youtrack", project, self.capabilities, config, evidence, stop,
            message=message, limit=limit,
        )  # fmt: skip

    def _checked(self, url: str, token: str) -> list[dict[str, object]]:
        """One page's rows; raises Throttled on HTTP 429 and RequestFailed otherwise."""
        rows, status, message = self._get_issues(url, token)
        if status == "completed":
            return rows
        if message == RATE_LIMITED_MESSAGE:
            raise Throttled(self._retry_after)
        raise RequestFailed(message, self._cause or http_cause(message))

    def _slice_rows(
        self, rows: list[dict[str, object]], part: Slice
    ) -> tuple[list[HostedEvidence], bool]:
        """The issues of a page created inside `part`, and whether the page reached an issue
        created before it (the list is newest first, so the slice is then read to its start)."""
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise RequestFailed(SHAPE_ERROR)
        kept: list[HostedEvidence] = []
        passed = False
        for item in rows:
            created_ms = item.get("created")
            if not isinstance(created_ms, int) or isinstance(created_ms, bool):
                continue
            try:
                created = self._timestamp(created_ms)
                created_time = datetime.fromtimestamp(created_ms / 1000, UTC)
            except (OverflowError, OSError, ValueError):
                continue
            if created_time < part.start:
                passed = True
                continue
            identifier = item.get("idReadable")
            if (
                created_time >= part.stop
                or not isinstance(identifier, str)
                or not ISSUE_ID_PATTERN.fullmatch(identifier)
            ):
                continue
            updated_ms = item.get("updated")
            try:
                updated = self._timestamp(updated_ms) if isinstance(updated_ms, int) else None
            except (OverflowError, OSError, ValueError):
                updated = None
            kept.append(
                HostedEvidence(
                    kind="issue",
                    identifier=identifier,
                    state=self._state(item.get("customFields")),
                    created_at=created,
                    updated_at=updated,
                )
            )
        return kept, passed

    @staticmethod
    def _timestamp(milliseconds: int) -> str:
        return datetime.fromtimestamp(milliseconds / 1000, UTC).isoformat().replace("+00:00", "Z")

    @staticmethod
    def _in_window(created: datetime, config: IntegrationConfig) -> bool:
        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        return not ((since and created < since) or (until and created > until))

    @staticmethod
    def _state(custom_fields: object) -> str | None:
        if not isinstance(custom_fields, list):
            return None
        for custom_field in custom_fields:
            if not isinstance(custom_field, dict) or custom_field.get("name") != "State":
                continue
            value = custom_field.get("value")
            if isinstance(value, dict):
                name = value.get("name")
                if isinstance(name, str):
                    return name
        return None

    def _get_issues(self, url: str, token: str) -> tuple[list[dict[str, object]], str, str | None]:
        """One GET. On failure it records the Retry-After of an HTTP 429 and how a timeout
        happened (for smaller pages) in `_retry_after` and `_cause`."""
        self._retry_after = self._cause = None
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {token}",
                "Cache-Control": "no-cache",
                "User-Agent": "CodeSpyglass",
            },
        )
        try:
            with urlopen_verified(request, timeout=TIMEOUT_SECONDS) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return [], "partial", "YouTrack response exceeded the configured size limit."
            payload = json.loads(raw)
            if not isinstance(payload, list) or any(not isinstance(row, dict) for row in payload):
                return [], "partial", "YouTrack returned an unexpected response shape."
            return payload, "completed", None
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                self._retry_after = retry_after_of(exc)
                return [], "partial", RATE_LIMITED_MESSAGE
            if exc.code in {401, 403}:
                return (
                    [],
                    "partial",
                    "YouTrack denied access; check token and issue read permissions.",
                )
            if exc.code == 404:
                return [], "partial", "YouTrack site or project was not found or is inaccessible."
            return [], "partial", f"YouTrack API request failed with HTTP {exc.code}."
        except (OSError, TimeoutError) as exc:
            tls = tls_failure_message("YouTrack API", exc)
            self._cause = None if tls else network_cause(exc)
            return [], "partial", tls or "YouTrack API request failed or timed out."
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._cause = MALFORMED  # a gateway's HTML page after a long request
            return [], "partial", "YouTrack returned invalid JSON."


def _query_time(moment: datetime) -> str:
    """A UTC time in YouTrack's search syntax (`YYYY-MM-DDTHH:MM:SS`)."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S")


def _identity(row: Any) -> str | None:
    return row.identifier if isinstance(row, HostedEvidence) else None


def _created(row: Any) -> datetime | None:
    value = row.created_at if isinstance(row, HostedEvidence) else None
    try:
        stamp = datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None
    if stamp is None:
        return None
    return stamp.astimezone(UTC) if stamp.tzinfo else stamp.replace(tzinfo=UTC)


def _stop_of(result: SliceResult) -> tuple[str | None, int | None]:
    """What ended the read early and its number: a stop (a slice's safety bound is a page cap
    of SLICE_PAGES, the read's a row limit of MAX_RECORDS), else an hour still holding
    SLICE_ISSUES issues (a result cap), else nothing. A budget stop's number is filled in from
    the config's budget."""
    if result.stopped:
        if result.stop == ROW_LIMIT:
            return result.stop, MAX_RECORDS
        return result.stop, SLICE_PAGES if result.stop == StopReason.PAGE_CAP else None
    if result.truncated:
        return ROW_LIMIT, SLICE_ISSUES
    return None, None


def collect_youtrack(
    host: str,
    project: str,
    since: datetime | None = None,
    until: datetime | None = None,
    token: str | None = None,
    budget: Budget | None = None,
) -> IntegrationResult:
    """Collect explicitly scoped YouTrack issues using a permanent token by default.

    `budget` (optional) bounds the requests and seconds; see IntegrationConfig.
    """
    try:
        adapter = YouTrackAdapter(host)
    except ValueError as exc:
        return IntegrationResult(
            "youtrack", project, "failed", YouTrackAdapter.capabilities, message=str(exc)
        )
    return adapter.collect(
        project,
        token or os.environ.get("YOUTRACK_TOKEN"),
        IntegrationConfig(target=project, since=since, until=until, budget=budget),
    )
