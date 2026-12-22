"""Line rework tables for the contributor activity section (HTML and Markdown)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from codespyglass.renderers.markdown_text import escape_markdown as _prose

CAUTION = (
    "These describe working patterns, not individual performance. Rework also reflects "
    "review feedback, refactoring, pairing, changing requirements and normal iteration, "
    "and it feeds no grade or priority."
)
_STATE_LABELS = {
    "completed": "Complete",
    "shallow": "Shallow clone (partial)",
    "limit_reached": "Limit reached (partial)",
    "timed_out": "Timed out (partial)",
    "partial_clone": "Partial clone: not measured",
    "history_unavailable": "History unavailable",
    "skipped": "Not read",
}


def _count(value: Any) -> str:
    return f"{value:,}" if type(value) is int else "Not measured"


def _share(row: Mapping[str, Any], share: str, count: str) -> str:
    if row.get("sample") == "not_measured":
        return "Not measured"
    if row.get("sample") != "measured" or not isinstance(row.get(share), (int, float)):
        return "Not enough history"
    return f"{row[share]:.0%} ({_count(row.get(count))} of {_count(row.get('classified_lines'))})"


def _median(row: Mapping[str, Any]) -> str:
    if row.get("sample") == "not_measured":
        return "Not measured"
    if row.get("sample") != "measured":
        return "Not enough history"
    median = row.get("median_survival_days")
    if isinstance(median, (int, float)):
        return f"{median:g} days"
    bound = row.get("median_survival_lower_bound_days")
    return f"over {bound:g} days" if isinstance(bound, (int, float)) else "Not measured"


def _rows(value: Any) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _columns(window: Any) -> list[tuple[str, Callable[[Mapping[str, Any]], str]]]:
    return [
        ("Lines authored", lambda row: _count(row.get("authored_lines"))),
        (
            f"Self-rework (≤{window} days)",
            lambda row: _share(row, "self_rework_share", "self_reworked_lines"),
        ),
        (
            f"Reworked by others (≤{window} days)",
            lambda row: _share(row, "others_rework_share", "others_reworked_lines"),
        ),
        ("Long-lived", lambda row: _share(row, "long_lived_share", "long_lived_lines")),
        ("Median line survival", _median),
        (
            "Pending / untracked",
            lambda row: (
                f"{_count(row.get('pending_lines'))} / {_count(row.get('untracked_lines'))}"
            ),
        ),
    ]


def _definitions(window: Any) -> str:
    return (
        f"Self-rework: the developer rewrote or removed their own line within {window} days. "
        f"Reworked by others: a different author did (bots included and counted separately). "
        f"Long-lived: the line survived {window} days. Shares use classified lines (self + "
        "others + long-lived) as the denominator, shown after each share. Pending lines are "
        f"younger than {window} days at the end of the observed history; untracked lines lost "
        "their ownership trail. Median survival is a Kaplan-Meier estimate. Whitespace-only and "
        "formatting-only edits, renames, moves, merge commits, bot authors, blank lines and "
        "generated, vendored or non-source files are excluded; reverts count as rework and are "
        "tagged."
    )


def render_rework_html(block: Mapping[str, Any] | None, *, escape: Callable[[object], str]) -> str:
    """A compact rework table with its definitions; empty when rework was not collected."""
    if not isinstance(block, Mapping):
        return ""
    window = block.get("window_days", "?")
    out = [
        '<section id="developer-rework" aria-labelledby="dev-rework-heading"><h4 id="dev-rework-heading">Line rework</h4>',
        f'<p class="dev-help dev-context">{escape(CAUTION)}</p>',
        f'<details><summary>What the rework figures mean</summary><p class="dev-help">{escape(_definitions(window))}</p></details>',
        f'<p class="dev-help">Rework collection status: {escape(block.get("status", "not supplied"))}.'
        + (f" {escape(block['reason'])}" if block.get("reason") else "")
        + "</p>",
    ]
    columns = _columns(window)
    developers = _rows(block.get("developers"))
    totals = block.get("totals") if isinstance(block.get("totals"), dict) else {}
    out.append(
        '<div class="dev-table-wrap" tabindex="0" role="group" aria-label="Line rework by contributor">'
        '<table class="dev-table"><caption>Line rework by contributor</caption><thead><tr><th scope="col">Contributor</th>'
    )
    out.extend(f'<th scope="col">{escape(label)}</th>' for label, _ in columns)
    out.append("</tr></thead><tbody>")
    for row in [*developers, {**(totals or {}), "label": "All contributors"}]:
        out.append(f"<tr><td>{escape(row.get('label') or row.get('developer_id') or '')}</td>")
        out.extend(f"<td>{escape(render(row))}</td>" for _, render in columns)
        out.append("</tr>")
    out.append("</tbody></table></div>")
    for caption, key, name in (
        ("Line rework by repository", "repositories", "path"),
        ("Line rework by language", "languages", "language"),
    ):
        rows = _rows(block.get(key))
        out.append(f"<details><summary>{escape(caption)} ({len(rows):,})</summary>")
        out.append(
            f'<div class="dev-table-wrap" tabindex="0" role="group" aria-label="{escape(caption)}">'
            f'<table class="dev-table"><caption>{escape(caption)}</caption><thead><tr><th scope="col">{escape(name.title())}</th>'
        )
        if key == "repositories":
            out.append('<th scope="col">Coverage</th>')
        out.extend(f'<th scope="col">{escape(label)}</th>' for label, _ in columns)
        out.append("</tr></thead><tbody>")
        for row in rows:
            out.append(f"<tr><td>{escape(row.get(name) or '')}</td>")
            if key == "repositories":
                state = _STATE_LABELS.get(str(row.get("state")), str(row.get("state")))
                reason = row.get("reason")
                out.append(
                    f"<td>{escape(state)}" + (f": {escape(reason)}" if reason else "") + "</td>"
                )
            out.extend(f"<td>{escape(render(row))}</td>" for _, render in columns)
            out.append("</tr>")
        out.append("</tbody></table></div></details>")
    limitations = block.get("limitations")
    if isinstance(limitations, list) and limitations:
        out.append("<details><summary>Rework method and limits</summary><ul>")
        out.extend(f"<li>{escape(value)}</li>" for value in limitations)
        out.append("</ul></details>")
    out.append("</section>")
    return "\n".join(out)


def render_rework_markdown(block: Mapping[str, Any] | None) -> list[str]:
    """Markdown lines for the rework table; no lines when rework was not collected."""
    if not isinstance(block, Mapping):
        return []
    window = block.get("window_days", "?")
    columns = _columns(window)
    lines = [
        "#### Line rework",
        "",
        _prose(CAUTION),
        "",
        _prose(_definitions(window)),
        "",
        f"Rework collection status: {_prose(str(block.get('status', 'not supplied')))}."
        + (f" {_prose(str(block['reason']))}" if block.get("reason") else ""),
        "",
        "| Developer | " + " | ".join(label for label, _ in columns) + " |",
        "|---|" + "---:|" * len(columns),
    ]
    totals = block.get("totals") if isinstance(block.get("totals"), dict) else {}
    for row in [*_rows(block.get("developers")), {**(totals or {}), "label": "All contributors"}]:
        cells = [_prose(str(row.get("label") or row.get("developer_id") or ""))]
        cells.extend(_prose(render(row)) for _, render in columns)
        lines.append("| " + " | ".join(cells) + " |")
    partial = [row for row in _rows(block.get("repositories")) if row.get("state") != "completed"]
    if partial:
        lines.append("")
        lines.extend(
            f"- Repository {_prose(str(row.get('path')))}: "
            f"{_prose(_STATE_LABELS.get(str(row.get('state')), str(row.get('state'))))}"
            + (f". {_prose(str(row['reason']))}" if row.get("reason") else "")
            for row in partial
        )
    lines.extend(
        [
            "",
            "Repository and language breakdowns are in report.html and in results.json under developer_activity.rework.",
            "",
        ]
    )
    return lines
