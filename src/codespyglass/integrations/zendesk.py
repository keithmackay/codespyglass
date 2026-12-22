"""Read-only Zendesk Support ticket flow: counts, status groups, dates and durations only.

One explicit account (`<subdomain>.zendesk.com`) and one created-date window are read with
HTTPS GET requests through the shared pager (`hosted_paging.read_pages`), budget
(`IntegrationConfig.budget`), date-slice reader (`hosted_slicing.read_slices`) and coverage
record (`hosted_coverage`):

- the window's ticket count comes from the Search count endpoint (agents may use it);
- a window of at most 1,000 tickets (Search's result ceiling) is read through Search, sliced
  by `created` so that no slice is above the ceiling, with each page's ticket metrics read by
  Show Multiple Tickets with the `metric_sets` sideload;
- a larger window is read through the cursor-based Incremental Ticket Export with the
  `metric_sets` sideload (Zendesk's supported route for volume; admins only), following
  `after_cursor` until `end_of_stream`. When the export is refused (not an admin) the window
  is read through sliced Search instead.

HTTP 429 is waited out with the shared Backoff (Retry-After, capped at 60 s, never past the
time budget); a response whose rate-limit headers show nothing left waits until their reset
before the next request. A timeout, a 502/503/504, an invalid JSON body or a body above the
size limit asks the page again at half the size.

Privacy: ticket ids are used only to join a ticket to its metrics and to fetch metrics, and
are kept in memory as a per-run salted hash for de-duplication. Subjects, descriptions,
comments, tags, custom fields, requester, assignee, agent and organisation names or emails are
never kept: the result holds counts, rates, status groups, duration statistics and backlog
age buckets only. Every message is fixed text; no response text reaches a result or log.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

from codespyglass.env_file import credential
from codespyglass.hosted_budget import BUDGET_STOPS, Budget
from codespyglass.hosted_coverage import Window, coverage
from codespyglass.hosted_paging import (
    MALFORMED,
    Page,
    PageCap,
    PageResult,
    PageSize,
    StopReason,
    parse_retry_after,
    read_pages,
)
from codespyglass.hosted_slicing import (
    MINUTE,
    ROW_LIMIT,
    Slice,
    SliceRead,
    SliceResult,
    read_slices,
)
from codespyglass.integrations.azure_paging import (
    AdapterPaging,
    RequestFailed,
    backoff_for,
    classify,
    network_cause,
    retry_after_of,
)
from codespyglass.integrations.base import (
    NOUNS,
    HostedEvidence,
    IntegrationCapabilities,
    IntegrationConfig,
    IntegrationResult,
    IntegrationState,
)
from codespyglass.network_tls import tls_failure_message, urlopen_verified

PROVIDER = "zendesk"
TOKEN_ENV = "ZENDESK_API_TOKEN"
EMAIL_ENV = "ZENDESK_EMAIL"
# One DNS label: what goes before `.zendesk.com`. Nothing else can name the host contacted.
SUBDOMAIN_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
EMAIL_PATTERN = re.compile(r"[^@\s/:\\\x00-\x1f\x7f]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}")
# Zendesk Search returns at most 1,000 results for one query (pages of at most 100).
SEARCH_LIMIT = 1000
SEARCH_PAGE = 100
SEARCH_MIN_PAGE = 25  # 100, 50, 25: each size divides the offsets read before it
SHOW_MANY_BATCH = 100
EXPORT_PAGE = 1000
# Safety bounds: export pages of EXPORT_PAGE tickets, and tickets kept for the window.
MAX_EXPORT_PAGES = 500
MAX_TICKETS = 200_000
HISTORY_START = date(2000, 1, 1)
# Zendesk archives tickets closed more than 120 days ago; Search does not return them.
ARCHIVE_DAYS = 120
TIMEOUT_SECONDS = 30
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
# A duration above ten years is not a plausible ticket metric and is ignored.
MAX_MINUTES = 10 * 366 * 24 * 60

STATUSES = ("new", "open", "pending", "hold", "solved", "closed")
UNSOLVED = frozenset({"new", "open", "pending", "hold"})
SOLVED = frozenset({"solved", "closed"})
AGE_BUCKETS: tuple[tuple[str, int | None], ...] = (
    ("0-1d", 1),
    ("2-7d", 7),
    ("8-30d", 30),
    ("31-90d", 90),
    ("91-365d", 365),
    ("over-365d", None),
)

RATE_LIMITED_MESSAGE = "Zendesk API rate limit was reached."
DENIED_MESSAGE = "Zendesk denied access; check the account email, API token and agent role."
EXPORT_DENIED_MESSAGE = (
    "Zendesk refused the incremental export; it needs an admin. Use --route search or an "
    "admin's token."
)
NOT_FOUND_MESSAGE = "Zendesk account or endpoint was not found or is inaccessible."
SHAPE_MESSAGE = "Zendesk returned an unexpected response shape."
TICKETS_SKIPPED = "Some Zendesk tickets had missing or malformed fields and were not counted."
EXPORT_FALLBACK = "The incremental export was refused, so the window was read through Search."
ARCHIVE_NOTE = (
    "Zendesk Search omits archived tickets (closed more than 120 days ago), so older tickets "
    "may be missing; an admin token reads them with --route export."
)
DATA_TRANSFER = (
    "Sends read-only HTTPS GET requests to {host} only, carrying the account email and API "
    "token (HTTP Basic), the created-date window and fixed query parameters; nothing from the "
    "scanned project is sent. Only counts, dates, durations and status groups are kept."
)

Route = Literal["auto", "export", "search"]
ROUTES: tuple[str, ...] = ("auto", "export", "search")

NOUN = NOUNS[PROVIDER]

ZENDESK_CAPABILITIES = IntegrationCapabilities(
    provider=PROVIDER,
    product="Zendesk Support tickets",
    pull_requests=False,
    reviews=False,
    issues=True,
    ci_metadata=False,
    credential_env=f"{TOKEN_ENV} (with the account email: --email or {EMAIL_ENV})",
)


def zendesk_host(subdomain: str) -> str | None:
    """`<subdomain>.zendesk.com` for one valid host label, else None."""
    label = subdomain.strip().lower() if isinstance(subdomain, str) else ""
    return f"{label}.zendesk.com" if SUBDOMAIN_PATTERN.fullmatch(label) else None


def data_transfer(subdomain: str) -> str:
    """The data-transfer sentence naming the host contacted."""
    return DATA_TRANSFER.format(host=zendesk_host(subdomain) or "<subdomain>.zendesk.com")


@dataclass(frozen=True)
class _Ticket:
    """One ticket as kept in memory: a salted hash, never its id, and no text or identity."""

    key: bytes
    created: datetime
    status: str
    solved_at: datetime | None = None
    first_reply: float | None = None
    first_resolution: float | None = None
    full_resolution: float | None = None
    reopens: int | None = None
    metrics: bool = False


@dataclass
class _Read:
    """What one route read: tickets for the window, its stop and anything to say about it."""

    tickets: list[_Ticket] = field(default_factory=list)
    stop: str | None = None
    limit: int | None = None
    matched: int | None = None
    covered: tuple[date | None, date | None] = (None, None)
    message: str | None = None
    denied: bool = False


def _utc(value: datetime) -> datetime:
    return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)


def _time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return _utc(datetime.fromisoformat(value))
    except ValueError:
        return None


def _minutes(value: object) -> float | None:
    """A metric's calendar minutes (`{"calendar": N, "business": M}` or a bare number)."""
    if isinstance(value, Mapping):
        value = value.get("calendar")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or not 0 <= value <= MAX_MINUTES:
        return None
    return float(value)


def _stamp(moment: datetime) -> str:
    return _utc(moment).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rate_limit_pause(headers: Any) -> float | None:
    """Seconds until the rate limit resets when a response shows no requests left, else None.

    Reads `ratelimit-remaining`/`ratelimit-reset` and Zendesk's per-endpoint
    `Zendesk-RateLimit-*` headers (`total=10; remaining=0; resets=37`).
    """
    if headers is None:
        return None
    try:
        items = [(str(name).lower(), str(value)) for name, value in headers.items()]
    except (AttributeError, TypeError):
        return None
    values = dict(items)
    remaining = values.get("ratelimit-remaining", values.get("x-rate-limit-remaining"))
    if remaining is not None and remaining.strip() == "0":
        return parse_retry_after(values.get("ratelimit-reset")) or parse_retry_after(
            values.get("retry-after")
        )
    for name, value in items:
        if not name.startswith("zendesk-ratelimit"):
            continue
        parts = {
            key.strip(): raw.strip()
            for key, _, raw in (piece.partition("=") for piece in value.split(";"))
        }
        if parts.get("remaining") == "0":
            return parse_retry_after(parts.get("resets"))
    return None


class ZendeskAdapter:
    capabilities = ZENDESK_CAPABILITIES

    def __init__(
        self,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        route: Route = "auto",
    ):
        if route not in ROUTES:
            raise ValueError("Zendesk route must be auto, export or search.")
        self._sleep, self._clock, self._now = sleep, clock, now
        self.route: Route = route
        self._retry_after: float | None = None
        self._cause: str | None = None
        self._pause: float | None = None
        self._salt = b""

    # ----------------------------------------------------------------------------------
    # Entry point
    # ----------------------------------------------------------------------------------

    def collect(
        self,
        subdomain: str,
        email: str | None,
        api_token: str | None,
        config: IntegrationConfig,
    ) -> IntegrationResult:
        host = zendesk_host(subdomain)
        if host is None:
            return self._failed(
                "zendesk",
                "Target must be a Zendesk subdomain only, such as acme for acme.zendesk.com.",
            )
        target = host.removesuffix(".zendesk.com")
        if config.since and config.until and config.since > config.until:
            return self._failed(target, "Collection start must be on or before collection end.")
        if not api_token or not email:
            return IntegrationResult(
                PROVIDER,
                target,
                "skipped",
                self.capabilities,
                message=(
                    f"Set {TOKEN_ENV} (codespyglass credentials set {TOKEN_ENV}) and the account "
                    f"email (--email or {EMAIL_ENV}) to enable Zendesk collection."
                ),
            )
        if not EMAIL_PATTERN.fullmatch(email.strip()):
            return self._failed(target, "The Zendesk account email is not a valid address.")

        self._salt = secrets.token_bytes(16)
        now = _utc(self._now())
        since = _utc(config.since) if config.since else None
        until = _utc(config.until) if config.until else None
        start = since or datetime.combine(HISTORY_START, datetime.min.time(), UTC)
        end = min(until + timedelta(seconds=1), now) if until else now
        if end <= start:
            end = start + timedelta(seconds=1)
        base = f"https://{host}"
        user = email.strip()

        def get(url: str) -> tuple[dict[str, object], str, str | None]:
            return self._get_json(url, user, api_token)

        paging = AdapterPaging(
            RATE_LIMITED_MESSAGE, backoff_for(config.budget, self._sleep, self._clock),
            config.budget, "Zendesk tickets", lambda: self._retry_after, lambda: self._cause,
        )  # fmt: skip

        def in_window(ticket: _Ticket) -> bool:
            return (since is None or ticket.created >= since) and (
                until is None or ticket.created <= until
            )

        # The window's total, from Search's count (Search and its count are open to agents).
        counted = paging.once(get, f"{base}/api/v2/search/count?" + self._query(start, end))
        if not counted.complete:
            message = counted.detail if counted.stop == StopReason.ERROR else None
            return self._result(target, config, _Read(stop=counted.stop, message=message), now)
        total = counted.rows[0].get("count") if counted.rows else None
        matched = total if isinstance(total, int) and not isinstance(total, bool) else None
        if matched is not None and matched < 0:
            matched = None

        route = self.route
        if route == "auto":
            route = "search" if matched is not None and matched <= SEARCH_LIMIT else "export"
        notes: list[str] = []
        gaps = [0]
        if route == "export":
            read = self._export(base, get, paging, config.budget, start, in_window, gaps)
            if not (self.route == "auto" and read.denied and not read.tickets):
                read.matched = matched
                if read.stop is None:
                    read.covered = (
                        since.date() if since else None,
                        until.date() if until else None,
                    )
                return self._result(target, config, read, now, gaps[0], notes)
            notes.append(EXPORT_FALLBACK)
            gaps[0] = 0
        read = self._search(base, get, paging, config.budget, Slice(start, end), in_window, gaps)
        if since is None or since < now - timedelta(days=ARCHIVE_DAYS):
            notes.append(ARCHIVE_NOTE)
        if read.covered[1] is not None and until is not None:
            read.covered = (read.covered[0], min(read.covered[1], until.date()))
        return self._result(target, config, read, now, gaps[0], notes)

    # ----------------------------------------------------------------------------------
    # Routes
    # ----------------------------------------------------------------------------------

    def _export(
        self,
        base: str,
        get: Callable[[str], tuple[dict[str, object], str, str | None]],
        paging: AdapterPaging,
        budget: Budget | None,
        start: datetime,
        in_window: Callable[[_Ticket], bool],
        gaps: list[int],
    ) -> _Read:
        """The cursor-based Incremental Ticket Export from the window's start to the end of the
        stream (tickets updated since the start), keeping tickets created in the window."""
        # Zendesk refuses a start_time less than a minute in the past.
        latest = _utc(self._now()) - timedelta(minutes=1)
        start_time = int(min(start, latest).timestamp())
        kept: dict[bytes, _Ticket] = {}

        def fetch(cursor: Any, size: int | None) -> Page:
            params: dict[str, str | int] = {
                "per_page": size or EXPORT_PAGE,
                "include": "metric_sets",
                "exclude_deleted": "true",
            }
            if cursor:
                params["cursor"] = str(cursor)
            else:
                params["start_time"] = start_time
            url = f"{base}/api/v2/incremental/tickets/cursor?" + urllib.parse.urlencode(params)
            payload = paging.checked(get, url)
            tickets = [ticket for ticket in self._tickets(payload, gaps) if in_window(ticket)]
            kept.update((ticket.key, ticket) for ticket in tickets)
            ended = payload.get("end_of_stream")
            after = payload.get("after_cursor")
            if ended is True:
                return Page(tickets, None)
            if not isinstance(after, str) or not after:
                raise RequestFailed(SHAPE_MESSAGE)
            return Page(tickets, after, retry_after=self._pause)

        result = read_pages(
            fetch, page_size=PageSize("Zendesk ticket export", EXPORT_PAGE),
            cap=PageCap(MAX_EXPORT_PAGES, EXPORT_PAGE), classify=classify,
            backoff=paging.backoff, before_request=paging.before, errors=(RequestFailed,),
            after_page=lambda _page: ROW_LIMIT if len(kept) >= MAX_TICKETS else None,
        )  # fmt: skip
        read = _Read(list(kept.values()))
        if not result.complete:
            read.stop = _known_stop(result.stop)
            read.limit = _limit_of(read.stop, budget)
            if read.stop == StopReason.ERROR:
                read.message = result.detail or SHAPE_MESSAGE
                read.denied = result.detail == EXPORT_DENIED_MESSAGE
        return read

    def _search(
        self,
        base: str,
        get: Callable[[str], tuple[dict[str, object], str, str | None]],
        paging: AdapterPaging,
        budget: Budget | None,
        window: Slice,
        in_window: Callable[[_Ticket], bool],
        gaps: list[int],
    ) -> _Read:
        """The window read through Search in `created` slices of at most 1,000 tickets
        (halved, newer half first, down to a minute), with metrics from Show Multiple Tickets."""
        failures: list[str | None] = []

        def read(part: Slice, split_over: int | None, _remaining: int | None) -> SliceRead:
            found, count, stop = self._search_ids(base, get, paging, part, split_over)
            if stop is not None:
                failures.append(found.detail)
                return SliceRead([], count, stop)
            if split_over is not None and count is not None and count > split_over:
                return SliceRead([], count)
            details = self._show_many(base, get, paging, list(dict.fromkeys(found.rows)), gaps)
            if not details.complete:
                failures.append(details.detail)
                return SliceRead(details.rows, count, _known_stop(details.stop))
            return SliceRead(details.rows, count)

        result = read_slices(
            read, window=window, ceiling=SEARCH_LIMIT, identity=_identity, stamp=_created,
            min_slice=MINUTE, max_rows=MAX_TICKETS, before_slice=None,
        )  # fmt: skip
        tickets = [row for row in result.seen if isinstance(row, _Ticket) and in_window(row)]
        out = _Read(tickets)
        stop, limit = _slice_stop(result)
        out.stop = stop
        out.limit = limit if stop not in BUDGET_STOPS else _limit_of(stop, budget)
        out.matched = _slice_total(result)
        span = result.span
        out.covered = (span.first_day, span.last_day) if span else (None, None)
        if stop == StopReason.ERROR:
            out.message = next((text for text in reversed(failures) if text), SHAPE_MESSAGE)
        return out

    def _search_ids(
        self,
        base: str,
        get: Callable[[str], tuple[dict[str, object], str, str | None]],
        paging: AdapterPaging,
        part: Slice,
        split_over: int | None,
    ) -> tuple[PageResult, int | None, str | None]:
        """One slice's ticket ids, newest first, its Search count and what stopped it."""
        counted: list[int | None] = [None]
        query = self._query(part.start, part.stop)

        def fetch(token: Any, size: int | None) -> Page:
            offset, step = int(token or 0), size or SEARCH_PAGE
            url = (
                f"{base}/api/v2/search?"
                + query
                + "&"
                + urllib.parse.urlencode(
                    {
                        "per_page": step,
                        "page": offset // step + 1,
                        "sort_by": "created_at",
                        "sort_order": "desc",
                    }
                )
            )
            payload = paging.checked(get, url)
            results = payload.get("results")
            count = payload.get("count")
            if not isinstance(results, list):
                raise RequestFailed(SHAPE_MESSAGE)
            if counted[0] is None and isinstance(count, int) and not isinstance(count, bool):
                counted[0] = max(0, count)
            ids = [
                row["id"]
                for row in results
                if isinstance(row, dict)
                and isinstance(row.get("id"), int)
                and not isinstance(row.get("id"), bool)
            ]
            following = offset + len(results)
            more = (
                len(results) >= step
                and following < SEARCH_LIMIT
                and (counted[0] is None or following < counted[0])
                and bool(payload.get("next_page"))
                and not (split_over is not None and (counted[0] or 0) > split_over)
            )
            return Page(ids, following if more else None, retry_after=self._pause)

        result = read_pages(
            fetch, start=0,
            page_size=PageSize("Zendesk search", SEARCH_PAGE, minimum=SEARCH_MIN_PAGE),
            cap=PageCap(SEARCH_LIMIT // SEARCH_PAGE + 1, SEARCH_PAGE), classify=classify,
            backoff=paging.backoff, before_request=paging.before, errors=(RequestFailed,),
        )  # fmt: skip
        stop = None if result.complete else _known_stop(result.stop)
        return result, counted[0], stop

    def _show_many(
        self,
        base: str,
        get: Callable[[str], tuple[dict[str, object], str, str | None]],
        paging: AdapterPaging,
        ids: list[int],
        gaps: list[int],
    ) -> PageResult:
        """Tickets and their metric sets for `ids`, in batches of 100 (smaller after a timeout)."""
        if not ids:
            return PageResult(complete=True)

        def fetch(offset: Any, size: int | None) -> Page:
            start, step = int(offset or 0), size or SHOW_MANY_BATCH
            batch = ids[start : start + step]
            following = start + step if start + step < len(ids) else None
            url = f"{base}/api/v2/tickets/show_many?" + urllib.parse.urlencode(
                {"ids": ",".join(str(value) for value in batch), "include": "metric_sets"}
            )
            payload = paging.checked(get, url)
            return Page(self._tickets(payload, gaps), following, retry_after=self._pause)

        return read_pages(
            fetch, start=0, page_size=PageSize("Zendesk ticket metrics", SHOW_MANY_BATCH),
            cap=PageCap(-(-len(ids) // SHOW_MANY_BATCH) + 1, SHOW_MANY_BATCH),
            classify=classify, backoff=paging.backoff, before_request=paging.before,
            errors=(RequestFailed,),
        )  # fmt: skip

    @staticmethod
    def _query(start: datetime, stop: datetime) -> str:
        """The Search query for tickets created in `[start, stop)`, URL-encoded."""
        text = f"type:ticket created>={_stamp(start)} created<{_stamp(stop)}"
        return urllib.parse.urlencode({"query": text})

    # ----------------------------------------------------------------------------------
    # Parsing: counts, dates, durations and status groups only
    # ----------------------------------------------------------------------------------

    def _tickets(self, payload: Mapping[str, object], gaps: list[int]) -> list[_Ticket]:
        rows = payload.get("tickets")
        if not isinstance(rows, list):
            raise RequestFailed(SHAPE_MESSAGE)
        metric_sets: dict[int, Mapping[str, object]] = {}
        sideload = payload.get("metric_sets")
        if isinstance(sideload, list):
            for entry in sideload:
                if isinstance(entry, Mapping):
                    owner = entry.get("ticket_id")
                    if isinstance(owner, int) and not isinstance(owner, bool):
                        metric_sets[owner] = entry
        tickets = []
        for row in rows:
            ticket = self._ticket(row, metric_sets)
            if ticket is None:
                gaps[0] += 1
            elif ticket.status != "deleted":
                tickets.append(ticket)
        return tickets

    def _ticket(
        self, row: object, metric_sets: Mapping[int, Mapping[str, object]]
    ) -> _Ticket | None:
        if not isinstance(row, Mapping):
            return None
        identifier = row.get("id")
        if not isinstance(identifier, int) or isinstance(identifier, bool):
            return None
        created = _time(row.get("created_at"))
        if created is None:
            return None
        status = row.get("status")
        group = status if status in STATUSES or status == "deleted" else "unknown"
        metric = metric_sets.get(identifier)
        embedded = row.get("metric_set")
        if metric is None and isinstance(embedded, Mapping):
            metric = embedded
        key = hashlib.blake2b(
            str(identifier).encode("ascii"), key=self._salt, digest_size=16
        ).digest()
        if metric is None:
            return _Ticket(key, created, str(group))
        reopens = metric.get("reopens")
        return _Ticket(
            key,
            created,
            str(group),
            solved_at=_time(metric.get("solved_at")),
            first_reply=_minutes(metric.get("reply_time_in_minutes")),
            first_resolution=_minutes(metric.get("first_resolution_time_in_minutes")),
            full_resolution=_minutes(metric.get("full_resolution_time_in_minutes")),
            reopens=reopens
            if isinstance(reopens, int) and not isinstance(reopens, bool) and reopens >= 0
            else None,
            metrics=True,
        )

    # ----------------------------------------------------------------------------------
    # Results
    # ----------------------------------------------------------------------------------

    def _failed(self, target: str, message: str) -> IntegrationResult:
        return IntegrationResult(PROVIDER, target, "failed", self.capabilities, message=message)

    def _result(
        self,
        target: str,
        config: IntegrationConfig,
        read: _Read,
        now: datetime,
        gaps: int = 0,
        notes: Sequence[str] = (),
    ) -> IntegrationResult:
        window = Window.times(config.since, config.until)
        stop = None if read.stop in {None, StopReason.COMPLETE} else read.stop
        limit = read.limit if read.limit is not None else _limit_of(stop, config.budget)
        covered_from, covered_to = read.covered
        record = coverage(
            len(read.tickets),
            window=window,
            matched=read.matched,
            covered_from=covered_from,
            covered_to=covered_to,
            stop=stop,
            limit=limit,
        ).record(NOUN)
        partial = record["state"] != "complete" or gaps > 0
        texts = [read.message] if read.message else [record["sentence"]] if partial else []
        if gaps:
            texts.append(TICKETS_SKIPPED)
        texts.extend(notes)
        message = " ".join(texts) or None
        evidence = (
            summarise(read.tickets, window, now, config) if record["state"] != "not_read" else []
        )
        state: IntegrationState = "partial" if partial else "completed"
        return IntegrationResult(
            PROVIDER, target, state, self.capabilities, evidence, message, [record]
        )

    # ----------------------------------------------------------------------------------
    # Transport
    # ----------------------------------------------------------------------------------

    def _get_json(
        self, url: str, email: str, api_token: str
    ) -> tuple[dict[str, object], str, str | None]:
        """One GET. Records the Retry-After of an HTTP 429, a timeout cause (for a smaller
        page) and a rate-limit pause from the headers in `_retry_after`, `_cause`, `_pause`."""
        self._retry_after = self._cause = self._pause = None
        if not url.startswith("https://") or not url.split("/", 3)[2].endswith(".zendesk.com"):
            return {}, "partial", SHAPE_MESSAGE
        encoded = base64.b64encode(f"{email}/token:{api_token}".encode()).decode("ascii")
        request = urllib.request.Request(
            url,
            method="GET",
            headers={
                "Accept": "application/json",
                "Authorization": f"Basic {encoded}",
                "User-Agent": "CodeSpyglass",
            },
        )
        try:
            with urlopen_verified(request, timeout=TIMEOUT_SECONDS) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                self._pause = _rate_limit_pause(getattr(response, "headers", None))
            if len(raw) > MAX_RESPONSE_BYTES:
                self._cause = MALFORMED  # a smaller page may fit
                return {}, "partial", "Zendesk response exceeded the configured size limit."
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                return {}, "partial", SHAPE_MESSAGE
            return payload, "completed", None
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                self._retry_after = retry_after_of(exc)
                return {}, "partial", RATE_LIMITED_MESSAGE
            if exc.code == 403 and "/incremental/" in url:
                return {}, "partial", EXPORT_DENIED_MESSAGE
            if exc.code in {401, 403}:
                return {}, "partial", DENIED_MESSAGE
            if exc.code == 404:
                return {}, "partial", NOT_FOUND_MESSAGE
            return {}, "partial", f"Zendesk API request failed with HTTP {exc.code}."
        except (OSError, TimeoutError) as exc:
            tls = tls_failure_message("Zendesk API", exc)
            self._cause = None if tls else network_cause(exc)
            return {}, "partial", tls or "Zendesk API request failed or timed out."
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._cause = MALFORMED  # a gateway's HTML page after a long request
            return {}, "partial", "Zendesk returned invalid JSON."


# --------------------------------------------------------------------------------------
# Aggregates
# --------------------------------------------------------------------------------------


def _nearest_rank(values: Sequence[float], share: float) -> int:
    ordered = sorted(values)
    return round(ordered[max(0, math.ceil(share * len(ordered)) - 1)])


def _duration(name: str, values: Sequence[float | None]) -> HostedEvidence:
    known = [value for value in values if value is not None]
    if known:
        detail = (
            f"count={len(known)}; median={_nearest_rank(known, 0.5)}; "
            f"p90={_nearest_rank(known, 0.9)}"
        )
    else:
        detail = "count=0; median=unavailable; p90=unavailable"
    return HostedEvidence(kind="ticket_duration", identifier=name, detail=detail)


def _rate(count: int, weeks: float | None) -> str:
    return f"{count / weeks:.1f}" if weeks else "unavailable"


def _share(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}" if whole else "unavailable"


def summarise(
    tickets: Sequence[_Ticket], window: Window | None, now: datetime, config: IntegrationConfig
) -> list[HostedEvidence]:
    """The aggregate evidence rows: flow counts and rates, status groups, first-reply and
    resolution durations (median and 90th percentile, calendar minutes) and the age of
    tickets still unsolved, in days at the read. Nothing identifies a ticket or a person."""
    total = len(tickets)
    statuses = {status: 0 for status in (*STATUSES, "unknown")}
    for ticket in tickets:
        statuses[ticket.status if ticket.status in statuses else "unknown"] += 1
    since = _utc(config.since) if config.since else None
    until = _utc(config.until) if config.until else now
    days = window.days if window is not None and window.days else None
    if days is None and tickets:
        oldest = min(ticket.created for ticket in tickets)
        days = max(1, math.ceil((until - oldest) / timedelta(days=1)))
    weeks = days / 7 if days else None
    solved = sum(1 for ticket in tickets if ticket.status in SOLVED)
    solved_in_window = sum(
        1
        for ticket in tickets
        if ticket.solved_at is not None
        and (since is None or ticket.solved_at >= since)
        and ticket.solved_at <= until
    )
    measured = [ticket for ticket in tickets if ticket.metrics]
    reopened = sum(1 for ticket in measured if ticket.reopens)
    flow = HostedEvidence(
        kind="ticket_flow",
        identifier="tickets",
        detail=(
            f"created={total}; created_per_week={_rate(total, weeks)}; "
            f"solved={solved}; solved_share_pct={_share(solved, total)}; "
            f"solved_in_window={solved_in_window}; "
            f"solved_per_week={_rate(solved_in_window, weeks)}; "
            f"reopened={reopened}; reopened_share_pct={_share(reopened, len(measured))}; "
            f"with_metrics={len(measured)}"
        ),
    )
    groups = HostedEvidence(
        kind="ticket_status",
        identifier="status_groups",
        detail="; ".join(f"{name}={count}" for name, count in statuses.items())
        + f"; unsolved={sum(statuses[name] for name in UNSOLVED)}"
        + f"; solved_or_closed={solved}",
    )
    ages = [
        max(0.0, (now - ticket.created) / timedelta(days=1))
        for ticket in tickets
        if ticket.status in UNSOLVED
    ]
    buckets = {label: 0 for label, _ in AGE_BUCKETS}
    for age in ages:
        for label, upper in AGE_BUCKETS:
            if upper is None or age <= upper:
                buckets[label] += 1
                break
    backlog = HostedEvidence(
        kind="ticket_backlog",
        identifier="unsolved_age_days",
        detail=f"unsolved={len(ages)}; "
        + "; ".join(f"{label}={count}" for label, count in buckets.items())
        + (f"; median={_nearest_rank(ages, 0.5)}" if ages else "; median=unavailable"),
    )
    return [
        flow,
        groups,
        _duration("first_reply_minutes", [ticket.first_reply for ticket in measured]),
        _duration("first_resolution_minutes", [ticket.first_resolution for ticket in measured]),
        _duration("full_resolution_minutes", [ticket.full_resolution for ticket in measured]),
        backlog,
    ]


def _identity(row: Any) -> bytes | None:
    return row.key if isinstance(row, _Ticket) else None


def _created(row: Any) -> datetime | None:
    return row.created if isinstance(row, _Ticket) else None


def _known_stop(stop: str) -> str:
    known = {str(reason) for reason in StopReason} | {ROW_LIMIT}
    return stop if stop in known else StopReason.ERROR


def _limit_of(stop: str | None, budget: Budget | None) -> int | None:
    if stop == StopReason.PAGE_CAP:
        return MAX_EXPORT_PAGES
    if stop == ROW_LIMIT:
        return MAX_TICKETS
    if budget is None:
        return None
    if stop == StopReason.BUDGET:
        return budget.max_requests
    if stop == StopReason.TIME:
        return budget.max_seconds
    return None


def _slice_stop(result: SliceResult) -> tuple[str | None, int | None]:
    """What ended a sliced Search read early and its number: a stop, else a minute still above
    1,000 tickets (a result cap), else nothing."""
    if result.stopped:
        stop = _known_stop(result.stop)
        return stop, MAX_TICKETS if stop == ROW_LIMIT else None
    if result.truncated:
        return ROW_LIMIT, SEARCH_LIMIT
    return None, None


def _slice_total(result: SliceResult) -> int | None:
    """The window's total from the slice counts, or None when a minute stayed above the
    ceiling or part of the window was not read."""
    if result.truncated:
        return None
    return result.matched


def collect_zendesk(
    subdomain: str,
    since: datetime | None = None,
    until: datetime | None = None,
    email: str | None = None,
    api_token: str | None = None,
    budget: Budget | None = None,
    route: Route = "auto",
) -> IntegrationResult:
    """Collect Zendesk Support ticket flow for one explicit subdomain.

    The API token comes from `ZENDESK_API_TOKEN` (environment or the saved credentials file,
    `codespyglass credentials set ZENDESK_API_TOKEN`); the account email from `email` or
    `ZENDESK_EMAIL`. `budget` (optional) bounds the requests and seconds; see IntegrationConfig.
    """
    adapter = ZendeskAdapter(route=route)
    return adapter.collect(
        subdomain,
        email or credential(EMAIL_ENV),
        api_token or credential(TOKEN_ENV),
        IntegrationConfig(target=subdomain, since=since, until=until, budget=budget),
    )
