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
    spans: Sequence[HistorySpan], days: int, *, since: int | None = None, shared_end: bool = True
) -> dict[str, Any] | None:
    """Dates covered by a period of `days` ending at the latest commit.

    With `shared_end` every repository is counted back from the latest commit of all of them;
    otherwise each one from its own. `since` is the requested start of the history read.
    """
    read = [(s.first, s.last, s.cut) for s in spans if s.first is not None and s.last is not None]
    if not read:
        return None
    end = max(last for _, last, _ in read)
    starts, covered = [], []
    unread = sum(span.cut for span in spans if span.first is None)
    late = 0
    for first, last, cut in read:
        start = (end if shared_end else last) - days * DAY
        starts.append(start)
        covered.append(max(first, start))
        if first > start and (cut or (since is not None and since > start)):
            unread += 1
        elif first - start >= DAY:
            late += 1
    # With one shared period, a newer repository beside one that spans it hides nothing.
    begins_late = min(covered) - min(starts) >= DAY if shared_end else late > 0
    reason = "not_read" if unread else "history_starts" if begins_late else None
    return {
        "stated_days": days,
        "from": _day(min(covered)),
        "to": _day(end),
        "status": "partial" if reason else "completed",
        "reason": reason,
        "repositories": len(read) + sum(span.cut for span in spans if span.first is None),
        "repositories_short": unread or (late if reason else 0),
    }


def activity_periods(
    spans: Sequence[HistorySpan], thresholds: Thresholds, since: int | None = None
) -> dict[str, Any]:
    """Dates behind the contributor and change-frequency figures of all repositories."""
    recent_days = thresholds.integer("history.recent_days")
    firsts = [span.first for span in spans if span.first is not None]
    lasts = [span.last for span in spans if span.last is not None]
    return {
        "contributors": measure_period(spans, recent_days, since=since),
        "active_accounts": measure_period(
            spans, thresholds.integer("team.active_days"), since=since
        ),
        "inactive_accounts": measure_period(
            spans, thresholds.integer("team.inactive_days"), since=since
        ),
        "change_frequency": measure_period(spans, recent_days, since=since, shared_end=False),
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
    total, short = period.get("repositories") or 1, period.get("repositories_short") or 0
    scope = f" in {short} of {total} repositories" if total > 1 else ""
    why = (
        f"older history was not read{scope}"
        if period.get("reason") == "not_read"
        else f"the history starts later than the period{scope}"
    )
    return f"partial: {dates}; {why}"


def bracketed(period: object) -> str:
    """The dates as a trailing ``" (...)"`` for a sentence, or ''."""
    dates = period_dates(period)
    return f" ({dates})" if dates else ""
