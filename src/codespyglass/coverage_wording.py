"""Wording for statements about how much of something was read. Fixed text and counts only."""

from __future__ import annotations


def share_phrase(used: float, share: float, elapsed: float, budget: int) -> str:
    """What stopped a hosted group at its share: the real time used against that share."""
    return (
        f"this group's share of the time budget (used {used:,.0f} of its {share:,.0f} seconds; "
        f"{elapsed:,.0f} of {budget:,} seconds used overall, --hosted-max-seconds)"
    )


def reported_total(read: int, reported: object, host: str) -> str:
    """The clause that puts `read` items beside the host's own total.

    A host's total can be an estimate that is lower than the number it then returns. "4,978 of
    the 2,500 reported" is never written: the clause says which number is the estimate.
    """
    if not isinstance(reported, int) or isinstance(reported, bool):
        return ""
    if read > reported:
        return (
            f" ({host}'s own total of {reported:,} is an estimate, lower than the {read:,} "
            "actually read)"
        )
    return f" of the {reported:,} {host} reported"


def unchecked_text(unchecked: int) -> str:
    """Says a last-run lookup was incomplete, which is not the same as "no runs"."""
    return f", {unchecked} not looked up (unknown, not counted as quiet)" if unchecked else ""
