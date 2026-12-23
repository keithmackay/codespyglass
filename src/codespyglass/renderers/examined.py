"""The "What was examined" table, partial-grade tags and clone notices (HTML and Markdown)."""

from __future__ import annotations

from collections.abc import Mapping
from html import escape
from typing import Any

from codespyglass.renderers.markdown_text import escape_markdown

EXAMINED_STYLE = """
.brief .clone-notice{margin:0 0 .8rem;padding:.7rem 1rem;background:var(--amberwash);border:1px solid var(--line);border-left:4px solid var(--amber);border-radius:8px}
.score-text a.tag-partial{color:var(--amber);font-weight:600;font-size:.78rem;text-decoration:underline}
.examined td.count{white-space:nowrap;font-variant-numeric:tabular-nums}.examined tr:target td,.examined tr:target th{background:var(--amberwash)}
"""
_NOTE = (
    "One row per analysis. A grade marked partial rests on an analysis below that did not cover "
    "everything."
)


def _e(value: object) -> str:
    return escape("" if value is None else str(value), quote=True)


def _amount(row: Mapping[str, Any]) -> str:
    examined, total = row.get("examined"), row.get("total")
    left = f"{examined:,}" if isinstance(examined, int) else "Not counted"
    if not isinstance(total, int):
        return f"{left} {row.get('unit')} (total not known)"
    return f"{left} / {total:,} {row.get('unit')}"


def _skipped(row: Mapping[str, Any]) -> str:
    return str(
        row.get("skipped") or ("Nothing" if row.get("status") == "complete" else "Not given")
    )


def _widen(row: Mapping[str, Any]) -> str:
    return str(row.get("widen") or ("–" if row.get("status") == "complete" else "No option"))


def partial_tag(area: Mapping[str, Any]) -> str:
    """The visible "partial" tag of a grade, linking to the first row that explains it."""
    rows = area.get("partial_rows") or []
    if not rows:
        return ""
    return (
        f'<a class="tag-partial" href="#examined-{_e(rows[0])}" '
        f'aria-label="{_e(area.get("title"))}: partial, see what was examined">partial</a>'
    )


def render_clone_notices(insights: Mapping[str, Any]) -> str:
    notices = (insights.get("examined") or {}).get("clone_notices") or []
    return "".join(f'<p class="clone-notice" role="note">{_e(notice)}</p>' for notice in notices)


def render_examined(insights: Mapping[str, Any]) -> str:
    rows = (insights.get("examined") or {}).get("rows") or []
    if not rows:
        return ""
    body = "".join(
        f'<tr id="examined-{_e(row["id"])}"><th scope="row">{_e(row["analysis"])}</th>'
        f'<td class="count">{_e(_amount(row))}</td><td>{_e(_skipped(row))}</td>'
        f"<td>{_e(_widen(row))}</td></tr>"
        for row in rows
    )
    return (
        '<section class="examined" id="examined" aria-labelledby="examined-heading">'
        f'<h3 id="examined-heading">What was examined</h3><p class="brief-note">{_e(_NOTE)}</p>'
        '<div class="table-wrap" tabindex="0" role="region" aria-labelledby="examined-heading">'
        '<table><thead><tr><th scope="col">Analysis</th><th scope="col">Examined / total</th>'
        '<th scope="col">Skipped, and why</th><th scope="col">To widen it</th></tr></thead>'
        f"<tbody>{body}</tbody></table></div></section>"
    )


def markdown_clone_notices(insights: Mapping[str, Any]) -> list[str]:
    notices = (insights.get("examined") or {}).get("clone_notices") or []
    return [line for notice in notices for line in (f"> {escape_markdown(notice)}", "")]


def markdown_partial(area: Mapping[str, Any]) -> str:
    return " ([partial](#what-was-examined))" if area.get("partial_rows") else ""


def markdown_examined(insights: Mapping[str, Any]) -> list[str]:
    rows = (insights.get("examined") or {}).get("rows") or []
    if not rows:
        return []
    lines = ['<a id="what-was-examined"></a>', "", "### What was examined", "", _NOTE, ""]
    lines += [
        "| Analysis | Examined / total | Skipped, and why | To widen it |",
        "|---|---|---|---|",
    ]
    lines += [
        "| " + " | ".join(
            escape_markdown(text)
            for text in (str(row["analysis"]), _amount(row), _skipped(row), _widen(row))
        ) + " |"
        for row in rows
    ]  # fmt: skip
    return [*lines, ""]
