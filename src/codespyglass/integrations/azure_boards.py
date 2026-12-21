"""Read-only Azure Boards work-item collection via WIQL and batched GETs."""

from __future__ import annotations

import base64
import json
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
    PageResult,
    PageSize,
    StopReason,
    read_pages,
)
from codespyglass.hosted_slicing import (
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
    AdapterPaging,
    RequestFailed,
    backoff_for,
    classify,
    network_cause,
    retry_after_of,
    utc_stamp,
    window_total,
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

API_VERSION = "7.1"
# The most work-item ids one WIQL slice may return before it is halved (newer half first,
# down to a day). Azure DevOps refuses a query that returns more than 20,000 work items.
MAX_WORK_ITEMS = 20000
BATCH_SIZE = 200
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
RATE_LIMITED_MESSAGE = "Azure Boards API rate limit was reached."
DETAILS_MISSING = "Some work-item details were unavailable."


class AzureBoardsAdapter:
    capabilities = IntegrationCapabilities(
        provider="azure_boards",
        product="Azure Boards work items",
        pull_requests=False,
        reviews=False,
        issues=True,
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
        config: IntegrationConfig,
        token: str | None,
    ) -> IntegrationResult:
        target = f"{organization}/{project}"
        if not organization.strip() or not project.strip() or "/" in organization or "/" in project:
            return IntegrationResult(
                "azure_boards",
                target,
                "failed",
                self.capabilities,
                message="Provide an explicit organization and project.",
            )
        if config.since and config.until and config.since > config.until:
            return IntegrationResult(
                "azure_boards",
                target,
                "failed",
                self.capabilities,
                message="Collection start must be on or before collection end.",
            )
        if not token:
            return IntegrationResult(
                "azure_boards",
                target,
                "skipped",
                self.capabilities,
                message="Set ADO_TOKEN with Work Items (read) permission to enable Azure Boards collection.",
            )

        organization_path = urllib.parse.quote(organization, safe="")
        project_path = urllib.parse.quote(project, safe="")
        quoted_project = project.replace("'", "''")
        query_url = (
            f"https://dev.azure.com/{organization_path}/{project_path}/_apis/wit/wiql?"
            + urllib.parse.urlencode(
                {"$top": MAX_WORK_ITEMS, "timePrecision": "true", "api-version": API_VERSION}
            )
        )
        base_url = f"https://dev.azure.com/{organization_path}/{project_path}/_apis/wit/workitems"
        since = config.since.astimezone(UTC) if config.since else None
        until = config.until.astimezone(UTC) if config.until else None
        # The window read in slices: the collection window, else all history up to now. The
        # end is one second past `until` (included) so a slice never drops its last second.
        window = Slice(
            since or datetime.combine(HISTORY_START, datetime.min.time(), UTC),
            (until + timedelta(seconds=1)) if until else datetime.now(UTC),
        )
        paging = AdapterPaging(
            RATE_LIMITED_MESSAGE, backoff_for(config.budget, self._sleep, self._clock),
            config.budget, "Azure Boards work items", lambda: self._retry_after,
            lambda: self._cause,
        )  # fmt: skip
        gaps = [False]
        failures: list[str | None] = []

        def wiql_for(part: Slice) -> str:
            # Rows are kept for the window again below, so the bounds need not be exact.
            return (
                f"SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = '{quoted_project}'"
                f" AND [System.CreatedDate] >= '{utc_stamp(part.start)}'"
                f" AND [System.CreatedDate] < '{utc_stamp(part.stop)}'"
                " ORDER BY [System.CreatedDate] DESC"
            )

        def read(part: Slice, split_over: int | None, _remaining: int | None) -> SliceRead:
            body = {"query": wiql_for(part)}
            asked = paging.once(
                lambda url: self._request_json(url, token, method="POST", body=body), query_url
            )
            if not asked.complete:
                failures.append(asked.detail)
                return SliceRead([], None, asked.stop)
            refs = asked.rows[0].get("workItems")
            if not isinstance(refs, list) or any(not isinstance(ref, dict) for ref in refs):
                failures.append("Azure Boards returned an unexpected WIQL response shape.")
                return SliceRead([], None, StopReason.ERROR)
            ids = [ref.get("id") for ref in refs if isinstance(ref.get("id"), int)]
            gaps[0] = gaps[0] or len(ids) != len(refs)
            over = len(ids) >= MAX_WORK_ITEMS
            # Below the ceiling the WIQL answer lists every matching work item: its length is
            # the slice's total. Above it, only that the slice holds more is known.
            count = MAX_WORK_ITEMS + 1 if over else len(refs)
            if (over and split_over is not None) or not ids:
                return SliceRead([], count)
            details = self._details(paging, base_url, token, ids, part, gaps)
            if not details.complete:
                failures.append(details.detail)
            return from_pages(details, count)

        result = read_slices(
            read, window=window, ceiling=MAX_WORK_ITEMS, identity=_identity,
            stamp=_created, max_rows=MAX_RECORDS,
        )  # fmt: skip
        # Rows read in full slices and in the slice a stop interrupted (newest first, so
        # they run without a gap from the oldest one), kept for the window as before.
        evidence = sorted(
            (
                row
                for row in result.seen
                if isinstance(row, HostedEvidence) and _not_after(row, until)
            ),
            key=lambda record: record.identifier,
        )
        if result.stop == StopReason.ERROR:
            message = failures[-1] if failures else None
            return self._done(target, config, evidence, StopReason.ERROR, message, None, gaps[0])
        stop, limit = _stop_of(result)
        matched = window_total(result, MAX_WORK_ITEMS)
        return self._done(target, config, evidence, stop, None, matched, gaps[0], limit)

    def _details(
        self,
        paging: AdapterPaging,
        base_url: str,
        token: str,
        ids: list[int],
        part: Slice,
        gaps: list[bool],
    ) -> PageResult:
        """Field reads of `ids` in batches (smaller after a timeout); a batch that fails for
        another reason is skipped and marked as a gap, as before."""
        fields = "System.Id,System.WorkItemType,System.State,System.CreatedDate,System.ChangedDate"

        def fetch(offset: Any, size: int | None) -> Page:
            start, step = int(offset or 0), size or BATCH_SIZE
            id_values = ids[start : start + step]
            following = start + step if start + step < len(ids) else None
            details_url = f"{base_url}?" + urllib.parse.urlencode(
                {
                    "ids": ",".join(str(identifier) for identifier in id_values),
                    "fields": fields,
                    "api-version": API_VERSION,
                }
            )
            try:
                details = paging.checked(lambda url: self._request_json(url, token), details_url)
            except RequestFailed as error:
                if error.cause is not None:
                    raise  # a timeout: the pager asks a smaller batch
                gaps[0] = True
                return Page([], following)
            return Page(self._evidence(details, id_values, part, gaps), following)

        return read_pages(
            fetch, start=0, page_size=PageSize("work items", BATCH_SIZE),
            cap=PageCap(-(-len(ids) // BATCH_SIZE) + 1, BATCH_SIZE), classify=classify,
            backoff=paging.backoff, before_request=paging.before,
        )  # fmt: skip

    def _evidence(
        self, details: dict[str, object], id_values: list[int], part: Slice, gaps: list[bool]
    ) -> list[HostedEvidence]:
        rows = details.get("value")
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            gaps[0] = True
            return []
        returned_ids = {row.get("id") for row in rows if isinstance(row.get("id"), int)}
        if returned_ids != set(id_values):
            gaps[0] = True
        evidence = []
        for row in rows:
            identifier = row.get("id")
            values = row.get("fields")
            if not isinstance(identifier, int) or not isinstance(values, dict):
                gaps[0] = True
                continue
            created = values.get("System.CreatedDate")
            if not isinstance(created, str):
                gaps[0] = True
                continue
            record = HostedEvidence(
                kind="work_item",
                identifier=str(identifier),
                state=self._optional_string(values.get("System.State")),
                created_at=created,
                updated_at=self._optional_string(values.get("System.ChangedDate")),
                detail=f"type={self._optional_string(values.get('System.WorkItemType')) or 'unknown'}",
            )
            stamp = _created(record)
            if stamp is None or part.contains(stamp):
                evidence.append(record)
        return evidence

    def _done(
        self,
        target: str,
        config: IntegrationConfig,
        evidence: list[HostedEvidence],
        stop: str | None,
        message: str | None,
        matched: int | None,
        gaps: bool,
        limit: int | None = None,
    ) -> IntegrationResult:
        return finish(
            "azure_boards", target, self.capabilities, config, evidence, stop,
            message=message, matched=matched, limit=limit,
            note=DETAILS_MISSING if gaps else None,
            status="partial" if gaps or stop is not None else None,
        )  # fmt: skip

    @staticmethod
    def _optional_string(value: object) -> str | None:
        return value if isinstance(value, str) else None

    def _request_json(
        self,
        url: str,
        token: str,
        method: str = "GET",
        body: dict[str, str] | None = None,
    ) -> tuple[dict[str, object], str, str | None]:
        """One request. On failure it records the Retry-After of an HTTP 429 and how a timeout
        happened (for smaller batches) in `_retry_after` and `_cause`."""
        self._retry_after = self._cause = None
        encoded = base64.b64encode(f":{token}".encode()).decode("ascii")
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8") if body is not None else None,
            method=method,
            headers={
                "Accept": "application/json",
                "Authorization": f"Basic {encoded}",
                "Content-Type": "application/json",
                "User-Agent": "CodeSpyglass",
            },
        )
        try:
            with urlopen_verified(request, timeout=TIMEOUT_SECONDS, read_only=True) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return {}, "partial", "Azure Boards response exceeded the configured size limit."
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                return {}, "partial", "Azure Boards returned an unexpected response shape."
            return payload, "completed", None
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                self._retry_after = retry_after_of(exc)
                return {}, "partial", RATE_LIMITED_MESSAGE
            if exc.code in {401, 403}:
                return (
                    {},
                    "partial",
                    "Azure Boards denied access; check Work Items (read) permission.",
                )
            if exc.code == 404:
                return (
                    {},
                    "partial",
                    "Azure Boards project or work item was not found or is inaccessible.",
                )
            return {}, "partial", f"Azure Boards API request failed with HTTP {exc.code}."
        except (OSError, TimeoutError) as exc:
            tls = tls_failure_message("Azure Boards API", exc)
            self._cause = None if tls else network_cause(exc)
            return {}, "partial", tls or "Azure Boards API request failed or timed out."
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._cause = MALFORMED  # a gateway's HTML page after a long request
            return {}, "partial", "Azure Boards returned invalid JSON."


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


def _not_after(row: HostedEvidence, until: datetime | None) -> bool:
    """Whether a work item was created on or before the window's end (always, without one)."""
    stamp = _created(row)
    return until is None or stamp is None or stamp <= until


def _stop_of(result: SliceResult) -> tuple[str | None, int | None]:
    """What ended the read early and its number: a stop (the safety bound's is a row limit of
    MAX_RECORDS), else a day still above MAX_WORK_ITEMS (a result cap), else nothing. A budget
    stop's number is filled in from the config's budget."""
    if result.stopped:
        return result.stop, MAX_RECORDS if result.stop == ROW_LIMIT else None
    if result.truncated:
        return ROW_LIMIT, MAX_WORK_ITEMS
    return None, None


def collect_azure_boards(
    organization: str,
    project: str,
    since: datetime | None = None,
    until: datetime | None = None,
    token: str | None = None,
    budget: Budget | None = None,
) -> IntegrationResult:
    """Run explicit Azure Boards collection using the existing `ADO_TOKEN`.

    `budget` (optional) bounds the requests and seconds; see IntegrationConfig.
    """
    return AzureBoardsAdapter().collect(
        organization,
        project,
        IntegrationConfig(target=project, since=since, until=until, budget=budget),
        token or azure_devops_token(),
    )
