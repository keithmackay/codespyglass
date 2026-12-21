"""The dates that activity figures such as "in the last year" actually cover.

Contributor and change-frequency figures count back from the latest commit that was read.
These helpers record the resulting dates and mark a period partial when the history behind
it is shorter than the period named in the text.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from codespyglass.insights.thresholds import Thresholds

DAY = 86400


@dataclass(frozen=True)
class HistorySpan:
    """First and last commit read for one repository (epochs); both None when none were."""

    first: int | None
    last: int | None
    # Older commits may exist that were not read.
    cut: bool


def history_span(stamps: Sequence[int], cut: bool) -> HistorySpan:
    return HistorySpan(min(stamps, default=None), max(stamps, default=None), cut)


def _day(stamp: int) -> str:
    return datetime.fromtimestamp(stamp, UTC).date().isoformat()


def measure_period(
    spans: Sequence[HistorySpan], days: int, *, since: int | None = None
) -> dict[str, Any] | None:
    """Dates covered by a period of `days` ending at the latest commit of all repositories.

    `since` is the requested start of the history read.
    """
    read = [(s.first, s.last, s.cut) for s in spans if s.first is not None and s.last is not None]
    if not read:
        return None
    end = max(last for _, last, _ in read)
    start = end - days * DAY
    covered = max(min(first for first, _, _ in read), start)
    missing = sum(span.cut for span in spans if span.first is None)
    unread = missing + sum(
        first > start and (cut or (since is not None and since > start)) for first, _, cut in read
    )
    # A newer repository beside one that spans the period leaves nothing out.
    reason = "not_read" if unread else "history_starts" if covered - start >= DAY else None
    return {
        "stated_days": days,
        "from": _day(covered),
        "to": _day(end),
        "status": "partial" if reason else "completed",
        "reason": reason,
        "repositories": len(read) + missing,
        "repositories_unread": unread,
    }


def activity_periods(
    spans: Sequence[HistorySpan], thresholds: Thresholds, since: int | None = None
) -> dict[str, Any]:
    """Dates behind the contributor figures of all repositories together.

    Change counts look back from each repository's own latest commit, so their dates are
    kept per file and module instead.
    """
    firsts = [span.first for span in spans if span.first is not None]
    lasts = [span.last for span in spans if span.last is not None]
    return {
        "contributors": measure_period(
            spans, thresholds.integer("history.recent_days"), since=since
        ),
        "active_accounts": measure_period(
            spans, thresholds.integer("team.active_days"), since=since
        ),
        "inactive_accounts": measure_period(
            spans, thresholds.integer("team.inactive_days"), since=since
        ),
        "history": {"from": _day(min(firsts)), "to": _day(max(lasts))}
        if firsts and lasts
        else None,
    }


def period_dates(period: object) -> str:
    """``"2025-12-21 to 2026-12-21"``, or the partial dates and why; '' when not recorded."""
    if not isinstance(period, Mapping) or not (period.get("from") and period.get("to")):
        return ""
    dates = f"{period['from']} to {period['to']}"
    if period.get("status") != "partial":
        return dates
    total, unread = period.get("repositories") or 1, period.get("repositories_unread") or 0
    scope = f" in {unread} of {total} repositories" if total > 1 else ""
    why = (
        f"older history was not read{scope}"
        if period.get("reason") == "not_read"
        else "the history starts later than the period"
    )
    return f"partial: {dates}; {why}"


def bracketed(period: object) -> str:
    """The dates as a trailing ``" (...)"`` for a sentence, or ''."""
    dates = period_dates(period)
    return f" ({dates})" if dates else ""
