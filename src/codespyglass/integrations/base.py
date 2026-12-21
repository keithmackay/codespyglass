"""Shared contracts and normalized records for hosted integrations."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Literal, Protocol

from codespyglass.hosted_budget import BUDGET_STOPS, Budget
from codespyglass.hosted_coverage import Coverage, Window, coverage, span_of, unavailable
from codespyglass.hosted_paging import StopReason

IntegrationState = Literal["completed", "partial", "skipped", "failed"]


@dataclass(frozen=True)
class IntegrationConfig:
    """Explicit target and time window; credentials are resolved separately.

    `budget` (optional) is the request and time budget (`--hosted-max-requests`,
    `--hosted-max-seconds` on `codespyglass integrate`):
    each request of the adapter's page loops takes one from it, and once it is spent the
    read stops as partial with the reason in the result's message. Without one, only the
    adapter's page cap and request timeout bound the read.
    """

    target: str
    since: datetime | None = None
    until: datetime | None = None
    budget: Budget | None = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class IntegrationCapabilities:
    provider: str
    product: str
    pull_requests: bool = False
    reviews: bool = False
    issues: bool = False
    ci_metadata: bool = False
    read_only: bool = True
    credential_env: str | None = None


@dataclass(frozen=True)
class HostedEvidence:
    kind: str
    identifier: str
    state: str | None = None
    created_at: str | None = None
    updated_at: str | None = None
    reviewers: tuple[str, ...] = ()
    review_states: tuple[str, ...] = ()
    last_reviewed_at: str | None = None
    detail: str | None = None


# What each adapter reads, for coverage sentences ("No Jira issues were read ...").
NOUNS = {
    "github": "GitHub pull requests and issues",
    "gitlab": "GitLab merge requests and issues",
    "azure_devops_git": "Azure DevOps pull requests",
    "azure_devops_tfvc": "TFVC changesets",
    "azure_boards": "Azure Boards work items",
    "jira_cloud": "Jira issues",
    "bitbucket_cloud": "Bitbucket pull requests",
    "youtrack": "YouTrack issues",
    "zendesk": "Zendesk tickets",
}


@dataclass(frozen=True)
class IntegrationResult:
    """One adapter's result. `coverage` lists one `hosted_coverage` record per list read
    (window, matched, read, span, stop, state and sentence); a skipped or failed result,
    which read nothing, gets one `unavailable` record."""

    provider: str
    target: str
    status: IntegrationState
    capabilities: IntegrationCapabilities
    evidence: list[HostedEvidence] = field(default_factory=list)
    message: str | None = None
    coverage: list[dict[str, Any]] | None = None

    def __post_init__(self) -> None:
        if self.coverage is None and self.status in {"skipped", "failed"}:
            noun = NOUNS.get(self.provider, "records")
            object.__setattr__(self, "coverage", [unavailable().record(noun)])

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def list_coverage(
    config: IntegrationConfig,
    created: Sequence[str | None],
    stop: str | None,
    *,
    newest_first: bool | None = True,
    matched: int | None = None,
    limit: int | None = None,
) -> Coverage:
    """The coverage of one adapter list: the rows kept for the window (their creation times),
    what stopped the list (None when it was read to its end) and that stop's number.

    The span read comes from the rows' dates (`hosted_coverage.span_of`); a budget stop takes
    its number from the config's budget.
    """
    window = Window.times(config.since, config.until)
    stamps = [_stamp(value) for value in created]
    covered_from, covered_to = span_of(
        stamps, window, stopped=stop is not None, newest_first=newest_first
    )
    budget = config.budget
    if budget is not None and stop in BUDGET_STOPS and limit is None:
        limit = budget.max_requests if stop == StopReason.BUDGET else budget.max_seconds
    return coverage(
        len(created),
        window=window,
        matched=matched,
        covered_from=covered_from,
        covered_to=covered_to,
        stop=stop,
        limit=limit,
    )


def finish(
    provider: str,
    target: str,
    capabilities: IntegrationCapabilities,
    config: IntegrationConfig,
    evidence: list[HostedEvidence],
    stop: str | None,
    *,
    message: str | None = None,
    newest_first: bool | None = True,
    limit: int | None = None,
    matched: int | None = None,
    note: str | None = None,
    status: IntegrationState | None = None,
) -> IntegrationResult:
    """An adapter result for one list, with its coverage record.

    `stop` is what ended the list (a StopReason value, None when it was read to its end).
    Without a `message`, a stopped list's message is the coverage sentence, which names the
    window, the rows read and the stop (for example "the configured 20-page limit"); an
    adapter passes its own sanitised message for an error. `matched` is the provider's total
    when it reported one, and `note` is appended to the sentence.
    """
    noun = NOUNS.get(provider, "records")
    record = list_coverage(
        config, [item.created_at for item in evidence], stop,
        newest_first=newest_first, limit=limit, matched=matched,
    ).record(noun)  # fmt: skip
    partial = record["state"] != "complete"
    if message is None and (partial or note):
        message = " ".join(filter(None, [record["sentence"], note]))
    state: IntegrationState = status or ("partial" if partial else "completed")
    return IntegrationResult(provider, target, state, capabilities, evidence, message, [record])


def error_stop(message: str | None, rate_limited: str) -> str:
    """The stop of a failed request: rate_limited when its message is the adapter's
    rate-limit message, else error."""
    return StopReason.RATE_LIMITED if message == rate_limited else StopReason.ERROR


def budget_stop(config: IntegrationConfig) -> str | None:
    """The request or time stop the config's budget recorded, if any."""
    return config.budget.budget_stop if config.budget is not None else None


def _stamp(value: str | None) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


class HostedAdapter(Protocol):
    """Minimal read-only adapter contract."""

    capabilities: IntegrationCapabilities

    def collect(self, config: IntegrationConfig, token: str | None) -> IntegrationResult: ...
