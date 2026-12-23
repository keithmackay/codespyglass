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
ASPECTS = ("clarity", "currency", "completeness")
REVIEW_LABEL = "Agent guidance: LLM commentary"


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


def _usable(section: Mapping[str, Any] | None) -> bool:
    return isinstance(section, Mapping) and isinstance(section.get("signals"), list)


def _review(section: Mapping[str, Any]) -> Mapping[str, Any] | None:
    review = section.get("guide_review")
    return review if isinstance(review, Mapping) else None


def _graded(section: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Improvements that carry points; the model's unscored suggestions are shown apart."""
    return [row for row in _rows(section, "improvements") if row.get("source") != "llm"]


def _review_summary(review: Mapping[str, Any]) -> str:
    ratings = review.get("ratings")
    if review.get("status") == "completed" and isinstance(ratings, Mapping):
        return "; ".join(f"{aspect.capitalize()} {ratings.get(aspect)}" for aspect in ASPECTS) + "."
    return f"Not available: {review.get('reason') or 'the model gave no assessment.'}"


def _review_notes(review: Mapping[str, Any]) -> list[tuple[str, list[str]]]:
    return [
        (title, _strings(review, key))
        for title, key in (("Findings", "findings"), ("Suggestions (not scored)", "suggestions"))
        if _strings(review, key)
    ]


def render_ai_readiness_markdown(
    section: Mapping[str, Any] | None, *, cell: Callable[[str], str]
) -> list[str]:
    if not _usable(section):
        return []
    assert section is not None
    lines = ["", "## AI readiness", "", cell(INTRO), "", f"**{cell(_headline(section))}**", ""]
    lines.extend(
        [
            "| Signal | Status | Points | Measurement | Judged against |",
            "|---|---|---|---|---|",
        ]
    )
    review = _review(section)
    for signal in _rows(section, "signals"):
        lines.append(
            f"| {cell(str(signal.get('label', '')))} "
            f"| {STATUS_LABELS.get(str(signal.get('status')), str(signal.get('status')))} "
            f"| {_points(signal)} | {cell(str(signal.get('measurement', '')))} "
            f"| {cell(str(signal.get('threshold', '')))} |"
        )
        if signal.get("id") == "agent_guidance" and review is not None:
            lines.append(
                f"| {cell(REVIEW_LABEL)} | Not scored | — | {cell(_review_summary(review))} "
                f"| {cell(str(review.get('attribution', '')))} |"
            )
    if review is not None:
        _review_markdown(lines, review, cell)
    improvements = _graded(section)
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


def _review_markdown(
    lines: list[str], review: Mapping[str, Any], cell: Callable[[str], str]
) -> None:
    lines.extend(["", "### LLM commentary on the agent guide", ""])
    lines.append(f"*{cell(str(review.get('attribution', '')))}.* {cell(_review_summary(review))}")
    for title, notes in _review_notes(review):
        lines.extend(["", f"{title}:", ""])
        lines.extend(f"- {cell(note)}" for note in notes)
    lines.extend(["", cell(str(review.get("data_transfer", "")))])
    lines.extend(f"- {cell(item)}" for item in _strings(review, "limitations"))


def _tail(lines: list[str], section: Mapping[str, Any], cell: Callable[[str], str]) -> None:
    not_measured = _strings(section, "not_measured")
    if not_measured:
        lines.extend(["", "Not measured in this version: " + cell("; ".join(not_measured)) + "."])
    lines.extend(f"- {cell(item)}" for item in _strings(section, "limitations"))


def render_ai_readiness_html(
    section: Mapping[str, Any] | None, *, escape: Callable[[object], str]
) -> str:
    if not _usable(section):
        return ""
    assert section is not None
    out = [
        '<section class="section" id="ai-readiness" aria-labelledby="ai-readiness-heading">',
        '<h2 id="ai-readiness-heading">AI readiness</h2>',
        f'<p class="section-intro">{escape(INTRO)}</p>',
        f"<p><strong>{escape(_headline(section))}</strong></p>",
        (
            "<table><thead><tr><th>Signal</th><th>Status</th><th>Points</th>"
            "<th>Measurement</th><th>Judged against</th></tr></thead><tbody>"
        ),
    ]
    review = _review(section)
    for signal in _rows(section, "signals"):
        status = str(signal.get("status"))
        out.append(
            f"<tr><td>{escape(signal.get('label', ''))}</td>"
            f"<td>{escape(STATUS_LABELS.get(status, status))}</td>"
            f"<td>{escape(_points(signal))}</td>"
            f"<td>{escape(signal.get('measurement', ''))}</td>"
            f"<td>{escape(signal.get('threshold', ''))}</td></tr>"
        )
        if signal.get("id") == "agent_guidance" and review is not None:
            out.append(
                f'<tr class="llm-commentary"><td>{escape(REVIEW_LABEL)}</td><td>Not scored</td>'
                f"<td>—</td><td>{escape(_review_summary(review))}</td>"
                f"<td>{escape(review.get('attribution', ''))}</td></tr>"
            )
    out.append("</tbody></table>")
    if review is not None:
        out.append(_review_html(review, escape))
    out.append("<h3>What would raise the grade</h3>")
    improvements: Sequence[Mapping[str, Any]] = _graded(section)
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


def _review_html(review: Mapping[str, Any], escape: Callable[[object], str]) -> str:
    out = [
        '<div class="llm-commentary"><h3>LLM commentary on the agent guide</h3>',
        (
            f"<p><em>{escape(review.get('attribution', ''))}.</em> "
            f"{escape(_review_summary(review))}</p>"
        ),
    ]
    for title, notes in _review_notes(review):
        out.append(
            f"<p>{escape(title)}:</p><ul>"
            + "".join(f"<li>{escape(note)}</li>" for note in notes)
            + "</ul>"
        )
    out.append(f'<p class="muted">{escape(review.get("data_transfer", ""))}</p>')
    limitations = _strings(review, "limitations")
    if limitations:
        out.append(
            '<ul class="muted">'
            + "".join(f"<li>{escape(item)}</li>" for item in limitations)
            + "</ul>"
        )
    out.append("</div>")
    return "".join(out)
