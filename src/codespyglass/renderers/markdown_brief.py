"""Executive brief at the top of report.md, from the same data as report.html's brief."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

from codespyglass.insights.brief import GRADE_SCALE_NOTE, canonical_grade
from codespyglass.renderers.brief import action_labels, brief_lede, brief_limitations
from codespyglass.renderers.examined import (
    markdown_clone_notices,
    markdown_examined,
    markdown_partial,
)
from codespyglass.renderers.markdown_text import escape_markdown, inline_code

MAX_EXAMPLES = 5
BRIEF_ANCHOR = '<a id="executive-brief"></a>'
_BASIS_NOTES = {"heuristic": " (Inferred)", "model": " (AI-written)"}


def _text(value: object) -> str:
    return escape_markdown("" if value is None else str(value))


def _basis(value: object) -> str:
    return _BASIS_NOTES.get(str(value), "")


def _unavailable(insights: Mapping[str, Any] | None) -> list[str]:
    reason = (insights or {}).get("reason") or (
        "Insights were not generated for this report."
        if insights is None
        else "The insight step produced no brief."
    )
    return [
        BRIEF_ANCHOR,
        "",
        "## Executive brief",
        "",
        (
            f"The executive brief is unavailable for this scan: {_text(reason)} There is no overall "
            "grade, scorecard or fix order; the sections below still hold the measured evidence."
        ),
        "",
    ]


def _evidence_link(action: Mapping[str, Any], local_anchors: Mapping[str, str]) -> list[str]:
    links = []
    anchor = action.get("anchor")
    if isinstance(anchor, str) and anchor:
        target = (
            f"#{quote(local_anchors[anchor])}"
            if anchor in local_anchors
            else f"report.html#{quote(anchor)}"
        )
        links.append(f"[See the evidence]({target})")
    url = str(action.get("evidence_url") or "")
    if url.startswith("evidence.html#"):
        links.append(
            f"[See which direct dependencies bring these advisories in]({quote(url, safe='#./-_')})"
        )
    return links


def _action(action: Mapping[str, Any], local_anchors: Mapping[str, str]) -> list[str]:
    area, level, effort = action_labels(action)
    tags = " · ".join(_text(word) for word in (area, level, effort) if word)
    marker = f"{_text(action.get('rank'))}. "
    pad = " " * len(marker)
    lines = [
        f"{marker}**{_text(action.get('title'))}**" + (f" ({tags})" if tags else ""),
        f"{pad}- Why: {_text(action.get('why'))}{_basis(action.get('basis'))}",
        f"{pad}- How: {_text(action.get('how'))}",
    ]
    examples = [row for row in action.get("examples") or [] if isinstance(row, Mapping)]
    if examples:
        lines.append(f"{pad}- Where to start:")
        for example in examples[:MAX_EXAMPLES]:
            location = str(example.get("path") or "Package-level evidence") + (
                f":{example['line']}" if example.get("line") else ""
            )
            detail = f" — {_text(example['detail'])}" if example.get("detail") else ""
            lines.append(f"{pad}  - {inline_code(location)}{detail}")
        if len(examples) > MAX_EXAMPLES:
            lines.append(f"{pad}  - and {len(examples) - MAX_EXAMPLES} more in report.html")
    links = _evidence_link(action, local_anchors)
    if links:
        lines.append(f"{pad}- Evidence: {' · '.join(links)}")
    return lines


def _path_to_a(area: Mapping[str, Any], path: Mapping[str, Any]) -> list[str]:
    grade = canonical_grade(area.get("grade"))
    show = area.get("show_grade", True) is not False
    suffix = f" (now {_text(grade or 'not graded')})" if show else ""
    lines = [f"#### {_text(area.get('title'))}{suffix}", ""]
    if not show and area.get("grade_note"):
        lines.extend([_text(area["grade_note"]), ""])
    if _credit_note(area):
        lines.extend([_credit_note(area), ""])
    if path.get("measure"):
        lines.extend([f"Measure first: {_text(path['measure'])}", ""])
    steps = path.get("steps") or []
    for step in steps:
        now = f"now {canonical_grade(step['grade'])}" if step.get("grade") else "not measured"
        tag = "" if step.get("grade") and not show else f" ({_text(now)})"
        lines.extend(
            [
                f"- **{_text(step.get('title'))}**{tag}{_basis(step.get('basis'))}",
                f"  - Now: {_text(step.get('current'))}",
                f"  - Best practices: {_text(step.get('target'))}",
            ]
        )
    return [*lines, ""] if steps else lines


def _credit_note(area: Mapping[str, Any]) -> str:
    """The roll-up credit that put a shown grade above the area's worst signal, if any."""
    if area.get("show_grade", True) is False or not area.get("credit_note"):
        return ""
    return _text(area["credit_note"])


def _table_grade(area: Mapping[str, Any]) -> str:
    if area.get("show_grade", True) is False:
        return "—"
    if area.get("not_applicable_reason") and not area.get("grade"):
        return "N/A"
    return _text(canonical_grade(area.get("grade")) or "?")


def _overall_path(overall: Mapping[str, Any]) -> list[str]:
    path = overall.get("to_reach_a")
    if not isinstance(path, Mapping):
        return []
    lines = ["**To reach A overall:** " + _text(path.get("summary")), ""]
    for row in path.get("raise") or []:
        blocking = " (holds the overall grade down)" if row.get("blocking") else ""
        lines.append(
            f"- {_text(row.get('title'))}: now {_text(canonical_grade(row.get('grade')))}{blocking}"
        )
    missing = path.get("unmeasured_areas") or []
    if missing:
        lines.append(
            f"- Not measured: {_text(', '.join(str(item) for item in missing))}. "
            f"{_text(path.get('note') or '')}".rstrip()
        )
    not_applicable = path.get("not_applicable_areas") or []
    if not_applicable:
        lines.append(
            "- Not applicable to this project, so left out of the grade: "
            f"{_text(', '.join(str(item) for item in not_applicable))}."
        )
    return [*lines, ""]


def _bullets(title: str, rows: list[Any], empty: str) -> list[str]:
    lines = [f"### {title}", ""]
    for row in rows:
        lines.append(
            f"- **{_text(row.get('title'))}**{_basis(row.get('basis'))}: {_text(row.get('detail'))}"
        )
    if not rows:
        lines.append(empty)
    return [*lines, ""]


def render_markdown_brief(
    insights: Mapping[str, Any] | None, local_anchors: Mapping[str, str] | None = None
) -> list[str]:
    """The brief as Markdown lines; says so plainly when no brief exists."""
    brief = (insights or {}).get("brief")
    if insights is None or not isinstance(brief, Mapping):
        return _unavailable(insights)
    anchors = local_anchors or {}
    overall: Mapping[str, Any] = brief.get("overall") or {}
    grade = canonical_grade(overall.get("grade"))
    narrative = (insights.get("llm") or {}).get("narrative") or {}
    if narrative.get("summary"):
        headline = _text(narrative.get("headline") or overall.get("label"))
        lede = f"{_text(narrative['summary'])} (AI-written)"
    else:
        headline = _text(overall.get("label"))
        lede = _text(brief_lede(brief))
    areas = [area for area in brief.get("areas") or [] if isinstance(area, Mapping)]
    ungraded = [
        str(area.get("title"))
        for area in areas
        if not canonical_grade(area.get("grade")) and not area.get("not_applicable_reason")
    ]
    lines = [
        BRIEF_ANCHOR,
        "",
        "## Executive brief",
        "",
        *markdown_clone_notices(insights),
        f"**Overall grade: {_text(grade or 'not graded')}** — {headline}",
        "",
        lede,
        "",
        (
            f"{_text(GRADE_SCALE_NOTE)} {_text(overall.get('areas_graded'))} of "
            f"{_text(overall.get('areas_total'))} areas had enough evidence to grade. "
            f"(Inferred) {_text(overall.get('basis'))}"
        ),
        "",
    ]
    if ungraded:
        lines.extend(
            [
                (
                    f"**Not graded (not enough evidence):** {_text(', '.join(ungraded))}. These areas "
                    "are left out of the overall grade, not assumed healthy."
                ),
                "",
            ]
        )
    lines.extend(["| Area | Grade | Headline |", "|---|---|---|"])
    for area in areas:
        lines.append(
            f"| {_text(area.get('title'))} | {_table_grade(area)}{markdown_partial(area)} | "
            f"{_text(area.get('headline'))}"
            + (f" — {_credit_note(area)}" if _credit_note(area) else "")
            + " |"
        )
    lines.append("")
    lines.extend(markdown_examined(insights))
    lines.extend(_overall_path(overall))
    lines.extend(
        _bullets(
            "What is good",
            list(brief.get("strengths") or []),
            "No strength reached the evidence bar in this scan.",
        )
    )
    lines.extend(
        _bullets(
            "Biggest risks", list(brief.get("risks") or []), "No high-severity risk was measured."
        )
    )
    lines.extend(["### Fix in this order", ""])
    actions = [row for row in brief.get("actions") or [] if isinstance(row, Mapping)]
    if actions:
        lines.extend(["Ordered by severity, then by area.", ""])
        for action in actions:
            lines.extend(_action(action, anchors))
    else:
        lines.append("No graded finding currently calls for action.")
    lines.append("")
    below_a = [area for area in areas if isinstance(area.get("to_reach_a"), Mapping)]
    if below_a:
        lines.extend(["### Best practices", ""])
        for area in below_a:
            lines.extend(_path_to_a(area, area["to_reach_a"]))
    missing = [*(brief.get("unmeasured") or []), *brief_limitations(insights)]
    if missing:
        lines.extend(["### What this scan did not measure", ""])
        lines.extend(f"- {_text(item)}" for item in missing)
        lines.append("")
    return lines
