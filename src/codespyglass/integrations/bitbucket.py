"""Read-only Bitbucket Cloud pull request collection.

The pull-request list is read through the shared helpers (see docs/INTEGRATIONS.md,
"Bitbucket Cloud initial adapter"):

- the window (`--since`/`--until`, else all history up to now) is read in `created_on` date
  slices with Bitbucket's `q` filter, newest first (`sort=-created_on`); a slice whose page
  `size` (or, without one, whose rows) reaches SLICE_ROWS is halved, newer half first, down to
  one hour, so a busy window is read in full with no duplicates or gaps;
- each slice follows the `next` links Bitbucket returns through `hosted_paging.read_pages`:
  `pagelen` is halved after a timeout, a failed connection, HTTP 502/503/504 or an invalid
  JSON body (down to Bitbucket's minimum of 10), and HTTP 429 is waited out (Retry-After, else
  1 s, 2 s, 4 s; at most 60 s a wait and never past the time budget) before the read stops as
  rate-limited;
- every request, a retry included, is taken from the optional budget
  (`IntegrationConfig.budget`); MAX_PAGES pages per slice and MAX_RECORDS rows replace the old
  20-page cap as safety bounds.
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
    read_pages,
)
from codespyglass.hosted_slicing import (
    HOUR,
    ROW_LIMIT,
    SPLIT,
    Slice,
    SliceRead,
    SliceResult,
    read_slices,
)
from codespyglass.integrations.azure_paging import (
    HISTORY_START,
    MAX_RECORDS,
    SAFETY_PAGES,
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

# The safety bound of one date slice (pages of PAGE_SIZE) and, across the window, MAX_RECORDS
# pull requests; --hosted-max-requests/--hosted-max-seconds are the working limit when given.
MAX_PAGES = SAFETY_PAGES
PAGE_SIZE = 100  # Bitbucket's maximum `pagelen`
MIN_PAGE_SIZE = 10  # Bitbucket's minimum `pagelen`
# A slice whose `size` (or rows read, without one) is above this is halved, keeping page
# numbers shallow on a list that may change while it is read.
SLICE_ROWS = 1000
MIN_SLICE = HOUR
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
RATE_LIMITED_MESSAGE = "Bitbucket API rate limit was reached."
UNEXPECTED_HOST = "Bitbucket pagination returned an unexpected host."
SHAPE_ERROR = "Bitbucket returned an unexpected response shape."
SIZE_NOTE = "Bitbucket's page size total is optional and may be approximate."
SLUG_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+$")
API_ORIGIN = "https://api.bitbucket.org"
FIELDS = (
    "next,size,values.id,values.state,values.created_on,values.updated_on,"
    "values.reviewers.nickname,values.reviewers.approved,values.reviewers.state"
)
_OVER = "over_slice"  # a slice's own end: its total is above SLICE_ROWS, so it is halved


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

    def __init__(
        self,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ):
        self._sleep, self._clock, self._now = sleep, clock, now
        self._retry_after: float | None = None
        self._cause: str | None = None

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

        secret: str = token
        base_url = (
            f"{API_ORIGIN}/2.0/repositories/{urllib.parse.quote(workspace, safe='')}/"
            f"{urllib.parse.quote(repository, safe='')}/pullrequests"
        )
        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        # The window read in slices: the collection window, else all history up to now. The
        # end is one second past `until` (included) so a slice never drops its last second.
        window = Slice(
            since or datetime.combine(HISTORY_START, datetime.min.time(), UTC),
            (until + timedelta(seconds=1)) if until else self._now(),
        )
        paging = AdapterPaging(
            RATE_LIMITED_MESSAGE, backoff_for(config.budget, self._sleep, self._clock),
            config.budget, "Bitbucket pull requests", lambda: self._retry_after,
            lambda: self._cause,
        )  # fmt: skip
        # One page size for the whole read: once halved after a timeout it stays smaller.
        page_size = PageSize("pull requests", PAGE_SIZE, minimum=MIN_PAGE_SIZE)
        failures: list[str | None] = []

        def first_url(part: Slice, size: int) -> str:
            query = f"created_on >= {_stamp(part.start)} AND created_on < {_stamp(part.stop)}"
            params = urllib.parse.urlencode(
                [
                    ("pagelen", size),
                    ("state", "OPEN"),
                    ("state", "MERGED"),
                    ("state", "DECLINED"),
                    ("q", query),
                    ("sort", "-created_on"),
                    ("fields", FIELDS),
                ]
            )
            return f"{base_url}?{params}"

        def read(part: Slice, split_over: int | None, _remaining: int | None) -> SliceRead:
            count: list[int | None] = [None]
            rows_read = [0]

            def fetch(next_url: Any, size: int | None) -> Page:
                size = size or PAGE_SIZE
                url = first_url(part, size) if next_url is None else _resized(next_url, size)
                if not _is_api_url(url):
                    raise RequestFailed(UNEXPECTED_HOST)
                payload = paging.checked(lambda link: self._get_json(link, secret), url)
                values = payload.get("values")
                if not isinstance(values, list) or any(not isinstance(v, dict) for v in values):
                    raise RequestFailed(SHAPE_ERROR)
                total = payload.get("size")
                if count[0] is None and isinstance(total, int) and not isinstance(total, bool):
                    count[0] = total if total >= 0 else None
                following = payload.get("next")
                link = following if isinstance(following, str) and following else None
                if link is not None and not _is_api_url(link):
                    raise RequestFailed(UNEXPECTED_HOST)
                rows_read[0] += len(values)
                rows = [
                    record
                    for item in values
                    if (record := self._record(item)) is not None
                    and (stamp := _created(record)) is not None
                    and part.contains(stamp)
                ]
                return Page(rows, link)

            def over(_page: Page) -> str | None:
                # A slice about to be halved need not be read to its end.
                if split_over is None:
                    return None
                total = count[0]
                above = total > split_over if total is not None else rows_read[0] >= split_over
                return _OVER if above else None

            pages = read_pages(
                fetch, page_size=page_size, cap=PageCap(MAX_PAGES, PAGE_SIZE),
                classify=classify, backoff=paging.backoff, before_request=paging.before,
                after_page=over, errors=(RequestFailed,),
            )  # fmt: skip
            if pages.complete or pages.stop == _OVER:
                return SliceRead(pages.rows, count[0])
            failures.append(pages.detail)
            return SliceRead(pages.rows, count[0], pages.stop)

        result = read_slices(
            read, window=window, ceiling=SLICE_ROWS, identity=_identity, stamp=_created,
            min_slice=MIN_SLICE, max_rows=MAX_RECORDS,
        )  # fmt: skip
        # Rows of full slices and of the slice a stop interrupted (newest first, so they run
        # without a gap from the oldest one), kept for the window as before.
        evidence = sorted(
            (
                row
                for row in result.seen
                if isinstance(row, HostedEvidence)
                and row.created_at is not None
                and self._in_window(row.created_at, config)
            ),
            key=lambda record: record.identifier,
        )
        if result.stop == StopReason.ERROR:
            message = failures[-1] if failures else None
            return self._done(target, config, evidence, StopReason.ERROR, message)
        stop = result.stop if result.stopped else None
        limit = MAX_PAGES if stop == StopReason.PAGE_CAP else None
        limit = MAX_RECORDS if stop == ROW_LIMIT else limit
        matched = _matched(result)
        # A read that nothing stopped but whose rows differ from `size` says the total is an
        # estimate rather than implying rows were lost.
        mismatch = stop is None and matched is not None and matched != len(evidence)
        note = SIZE_NOTE if mismatch else None
        return self._done(target, config, evidence, stop, None, matched, limit, note)

    def _done(
        self,
        target: str,
        config: IntegrationConfig,
        evidence: list[HostedEvidence],
        stop: str | None,
        message: str | None,
        matched: int | None = None,
        limit: int | None = None,
        note: str | None = None,
    ) -> IntegrationResult:
        return finish(
            "bitbucket_cloud", target, self.capabilities, config, evidence, stop,
            message=message, matched=matched, limit=limit, note=note,
        )  # fmt: skip

    @staticmethod
    def _record(item: dict[str, object]) -> HostedEvidence | None:
        identifier = item.get("id")
        created = item.get("created_on")
        if not isinstance(identifier, int) or not isinstance(created, str):
            return None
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
        updated = item.get("updated_on")
        state_value = item.get("state")
        return HostedEvidence(
            kind="pull_request",
            identifier=str(identifier),
            state=state_value if isinstance(state_value, str) else None,
            created_at=created,
            updated_at=updated if isinstance(updated, str) else None,
            reviewers=tuple(sorted({name for name, _ in reviewers}, key=str.casefold)),
            review_states=tuple(
                f"{name}:{vote}"
                for name, vote in sorted(reviewers, key=lambda record: record[0].casefold())
            ),
        )

    @staticmethod
    def _is_api_url(url: str) -> bool:
        return _is_api_url(url)

    @staticmethod
    def _in_window(created: str, config: IntegrationConfig) -> bool:
        try:
            timestamp = datetime.fromisoformat(created).astimezone(UTC)
        except ValueError:
            return False
        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        return not ((since and timestamp < since) or (until and timestamp > until))

    def _get_json(self, url: str, token: str) -> tuple[dict[str, object], str, str | None]:
        """One GET. On failure it records the Retry-After of an HTTP 429 and how a timeout
        happened (for smaller pages) in `_retry_after` and `_cause`."""
        self._retry_after = self._cause = None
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
                return {}, "partial", SHAPE_ERROR
            return payload, "completed", None
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                self._retry_after = retry_after_of(exc)
                return {}, "partial", RATE_LIMITED_MESSAGE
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
            tls = tls_failure_message("Bitbucket API", exc)
            self._cause = None if tls else network_cause(exc)
            return {}, "partial", tls or "Bitbucket API request failed or timed out."
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._cause = MALFORMED  # a gateway's HTML page after a long request
            return {}, "partial", "Bitbucket returned invalid JSON."


def _is_api_url(url: str) -> bool:
    parsed = urllib.parse.urlsplit(url)
    return parsed.scheme == "https" and parsed.netloc.lower() == "api.bitbucket.org"


def _stamp(moment: datetime) -> str:
    """A time as Bitbucket's `q` datetime literal: unquoted ISO 8601, read as UTC."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S")


def _resized(url: str, size: int) -> str:
    """A `next` link asked at `size` rows a page, starting at or before the same row.

    Bitbucket's pull-request list is page-numbered (`page`, `pagelen`). After a timeout the
    page is asked again smaller: the new page number starts at or before the first row the
    link pointed to, so nothing is skipped (any overlap is de-duplicated by id). A link
    without both numbers is returned unchanged.
    """
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    found = dict(query)
    length, number = found.get("pagelen", ""), found.get("page", "")
    if not (length.isdigit() and number.isdigit()) or int(length) == size or int(length) < 1:
        return url
    offset = (max(1, int(number)) - 1) * int(length)
    replaced = {"pagelen": str(size), "page": str(offset // size + 1)}
    query = [(key, replaced.get(key, value)) for key, value in query]
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))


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


def _matched(result: SliceResult) -> int | None:
    """The window's total from the slices' `size` values: their sum when every slice was
    read and reported one, else the whole window's `size` when a stop ended the read before
    it was split; None otherwise."""
    if result.matched is not None:
        return result.matched
    first = result.outcomes[0] if result.outcomes else None
    if result.stopped and first is not None and first.status != SPLIT:
        return first.count
    return None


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
