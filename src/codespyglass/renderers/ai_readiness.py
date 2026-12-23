"""Render the AI readiness section for the Markdown and HTML reports."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

INTRO = (
    "How easy this repository is for AI coding agents to work in, from local, deterministic "
    "signals. It is graded separately from the code-quality grades and does not move them."
)
STATUS_LABELS = {
    "met": "Met",
    "partial": "Partly met",
    "not_met": "Not met",
    "not_assessed": "Not assessed",
}
IMPROVEMENT_LIMIT = 10


def _rows(section: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    value = section.get(key)
    return [row for row in value if isinstance(row, Mapping)] if isinstance(value, list) else []


def _strings(section: Mapping[str, Any], key: str) -> list[str]:
    value = section.get(key)
    return [str(item) for item in value] if isinstance(value, list) else []


def _headline(section: Mapping[str, Any]) -> str:
    if section.get("score") is None:
        return "AI readiness could not be graded: no signal had enough evidence."
    return f"AI readiness grade {section.get('grade')} ({section.get('score')}/100)."


def _points(signal: Mapping[str, Any]) -> str:
    points = signal.get("points")
    return "—" if points is None else f"{points:g} / {signal.get('weight')}"


def history_link(insights: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    """The Team & knowledge cross-reference, present only under the AI-assisted reading."""
    link = ((insights or {}).get("ai_delivery") or {}).get("readiness_link")
    return link if isinstance(link, Mapping) and link.get("summary") else None


def _history_text(link: Mapping[str, Any]) -> str:
    return (
        f"Commit history: {link.get('summary')} Team & knowledge grades this as "
        f"\u201c{link.get('title')}\u201d."
    )


def _usable(section: Mapping[str, Any] | None) -> bool:
    return isinstance(section, Mapping) and isinstance(section.get("signals"), list)


def render_ai_readiness_markdown(
    section: Mapping[str, Any] | None,
    *,
    cell: Callable[[str], str],
    history: Mapping[str, Any] | None = None,
) -> list[str]:
    if not _usable(section):
        return []
    assert section is not None
    lines = ["", "## AI readiness", "", cell(INTRO), "", f"**{cell(_headline(section))}**", ""]
    if history is not None:
        lines.extend([cell(_history_text(history)), ""])
    lines.extend(
        [
            "| Signal | Status | Points | Measurement | Judged against |",
            "|---|---|---|---|---|",
        ]
    )
    for signal in _rows(section, "signals"):
        lines.append(
            f"| {cell(str(signal.get('label', '')))} "
            f"| {STATUS_LABELS.get(str(signal.get('status')), str(signal.get('status')))} "
            f"| {_points(signal)} | {cell(str(signal.get('measurement', '')))} "
            f"| {cell(str(signal.get('threshold', '')))} |"
        )
    improvements = _rows(section, "improvements")
    lines.extend(["", "### What would raise the grade", ""])
    if improvements:
        lines.extend(
            f"{index}. {cell(str(row.get('action', '')))} "
            f"({cell(str(row.get('label', '')))}: up to {row.get('points_available')} points)"
            for index, row in enumerate(improvements[:IMPROVEMENT_LIMIT], start=1)
        )
    else:
        lines.append("Every assessed signal is fully met.")
    lines.extend(["", cell(str(section.get("grade_scale", "")))])
    _tail(lines, section, cell)
    return lines


def _tail(lines: list[str], section: Mapping[str, Any], cell: Callable[[str], str]) -> None:
    not_measured = _strings(section, "not_measured")
    if not_measured:
        lines.extend(["", "Not measured in this version: " + cell("; ".join(not_measured)) + "."])
    lines.extend(f"- {cell(item)}" for item in _strings(section, "limitations"))


def render_ai_readiness_html(
    section: Mapping[str, Any] | None,
    *,
    escape: Callable[[object], str],
    history: Mapping[str, Any] | None = None,
) -> str:
    if not _usable(section):
        return ""
    assert section is not None
    out = [
        '<section class="section" id="ai-readiness" aria-labelledby="ai-readiness-heading">',
        '<h2 id="ai-readiness-heading">AI readiness</h2>',
        f'<p class="section-intro">{escape(INTRO)}</p>',
        f"<p><strong>{escape(_headline(section))}</strong></p>",
        f"<p>{escape(_history_text(history))}</p>" if history is not None else "",
        (
            "<table><thead><tr><th>Signal</th><th>Status</th><th>Points</th>"
            "<th>Measurement</th><th>Judged against</th></tr></thead><tbody>"
        ),
    ]
    for signal in _rows(section, "signals"):
        status = str(signal.get("status"))
        out.append(
            f"<tr><td>{escape(signal.get('label', ''))}</td>"
            f"<td>{escape(STATUS_LABELS.get(status, status))}</td>"
            f"<td>{escape(_points(signal))}</td>"
            f"<td>{escape(signal.get('measurement', ''))}</td>"
            f"<td>{escape(signal.get('threshold', ''))}</td></tr>"
        )
    out.append("</tbody></table><h3>What would raise the grade</h3>")
    improvements: Sequence[Mapping[str, Any]] = _rows(section, "improvements")
    if improvements:
        out.append("<ol>")
        out.extend(
            f'<li>{escape(row.get("action", ""))} <span class="muted">'
            f"({escape(row.get('label', ''))}: up to {escape(row.get('points_available'))} "
            "points)</span></li>"
            for row in improvements[:IMPROVEMENT_LIMIT]
        )
        out.append("</ol>")
    else:
        out.append("<p>Every assessed signal is fully met.</p>")
    out.append(f'<p class="muted">{escape(section.get("grade_scale", ""))}</p>')
    not_measured = _strings(section, "not_measured")
    if not_measured:
        out.append(
            f'<p class="muted">Not measured in this version: {escape("; ".join(not_measured))}.</p>'
        )
    limitations = _strings(section, "limitations")
    if limitations:
        out.append("<ul>" + "".join(f"<li>{escape(item)}</li>" for item in limitations) + "</ul>")
    out.append("</section>")
    return "".join(out)
