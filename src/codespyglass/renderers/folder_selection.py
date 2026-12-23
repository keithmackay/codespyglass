"""The report's folder-selection scope (issue #161): what was analysed, left out and why.

Only folder paths, counts and fixed reasons are shown; no file contents. The full
tree, with every folder's checked state, lives in ``results.json`` and in the
evidence page's "Folder selection tree" section.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from html import escape
from typing import Any

from codespyglass.renderers.markdown_text import escape_markdown

EVIDENCE_ROUTE = "evidence.html#section=folders"
MAX_ROWS = 40
_CATEGORY_LABELS = {
    "tests": "Test folder",
    "build": "Build, cache, dependency or tool metadata",
    "vendored": "Vendored or third-party",
    "hidden": "Hidden folder",
}


def _rows(data: Mapping[str, Any]) -> list[dict[str, str]]:
    """Top-most unchecked folders (their contents follow them) as display rows.

    Repeated cache and build-output folders (``__pycache__`` in every package) are
    grouped into one row with their combined file count.
    """
    entries = [row for row in data.get("entries") or [] if isinstance(row, Mapping)]
    folders = {row.get("path"): row for row in entries if row.get("type") == "folder"}
    unchecked = [
        row
        for row in folders.values()
        if row.get("checked") is False
        and folders.get(row.get("parent"), {}).get("checked", True) is not False
    ]
    groups: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for row in unchecked:
        path = str(row.get("path"))
        reason = _reason(row)
        grouped = row.get("contents_listed") is False and not row.get("user_changed")
        key = (path.rsplit("/", 1)[-1] if grouped else path, reason)
        groups.setdefault(key, []).append(row)
    display: list[dict[str, str]] = []
    for (name, reason), members in groups.items():
        files = sum(int(member.get("file_count") or 0) for member in members)
        label = (
            f"{members[0].get('path')}/"
            if len(members) == 1
            else f"{name}/ ({len(members):,} folders, e.g. {members[0].get('path')}/)"
        )
        display.append(
            {
                "path": label,
                "reason": reason,
                "files": f"{files:,}",
                "lines": _lines(members[0]) if len(members) == 1 else "not counted",
            }
        )
    return display


def _checked_by_user(data: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [
        row
        for row in data.get("entries") or []
        if isinstance(row, Mapping)
        and row.get("type") == "folder"
        and row.get("checked") is True
        and row.get("default_checked") is False
        and row.get("decision") not in {"inherited", None}
    ]


def _reason(row: Mapping[str, Any]) -> str:
    if row.get("user_changed"):
        decision = str(row.get("decision") or "choice").replace("_", " ")
        return f"Changed by {decision}"
    return str(row.get("reason") or _CATEGORY_LABELS.get(str(row.get("category")), "Unchecked"))


def _lines(row: Mapping[str, Any]) -> str:
    if row.get("contents_listed") is False:
        return "not counted"
    value = row.get("line_count")
    if not isinstance(value, int):
        return "unknown"
    return f"{value:,}{'' if row.get('line_count_complete', True) else '+'}"


def _summary_sentence(data: Mapping[str, Any]) -> str:
    summary = data.get("summary") or {}
    removed = summary.get("removed") or {}
    return (
        f"{summary.get('folders_checked', 0):,} of {summary.get('folders_total', 0):,} folders "
        "were checked and analysed for code metrics (composition, complexity, quality, security "
        "rules, tests/docs metrics and dependency usage). "
        f"{removed.get('folders', 0):,} unchecked folder(s) left {removed.get('files', 0):,} "
        f"file(s) and {removed.get('lines', 0):,} counted nonblank line(s) out of those metrics."
    )


def markdown_lines(data: Mapping[str, Any] | None) -> list[str]:
    """``## Folder selection`` for report.md; empty when the scan has no selection."""
    if not isinstance(data, Mapping):
        return []
    lines = [
        "## Folder selection",
        "",
        _summary_sentence(data),
        (
            f"The full folder tree with each folder's checked state and reason is in "
            f"[the evidence page]({EVIDENCE_ROUTE}) and in `results.json` (`folder_selection`)."
        ),
        "",
    ]
    rows = _rows(data)
    if rows:
        lines += [
            "| Left out of code metrics | Why | Files | Nonblank lines |",
            "|---|---|---:|---:|",
        ]
        for row in rows[:MAX_ROWS]:
            lines.append(
                f"| {escape_markdown(row['path'])} | {escape_markdown(row['reason'])} "
                f"| {row['files']} | {row['lines']} |"
            )
        if len(rows) > MAX_ROWS:
            lines.append(f"| … {len(rows) - MAX_ROWS:,} more | see the evidence page | | |")
        lines.append("")
    included = _checked_by_user(data)
    if included:
        lines.append(
            "Checked although unchecked by default: "
            + ", ".join(escape_markdown(str(row.get("path"))) + "/" for row in included[:MAX_ROWS])
            + "."
        )
        lines.append("")
    kept = [row for row in data.get("kept_inputs") or [] if isinstance(row, Mapping)]
    if kept:
        lines.append("Unchecked folders still read for purpose-built checks:")
        for kept_row in kept[:MAX_ROWS]:
            lines.append(
                f"- {escape_markdown(str(kept_row.get('path')))}/: {escape_markdown(str(kept_row.get('reason')))}"
            )
        lines.append("")
    notes = data.get("notes") or {}
    for key in ("secret_review", "git_history"):
        if notes.get(key):
            lines.append(f"- {escape_markdown(str(notes[key]))}")
    listing = data.get("listing") or {}
    for note in listing.get("notes") or []:
        lines.append(f"- {escape_markdown(str(note))}")
    unmatched = (data.get("choices") or {}).get("unmatched") or []
    if unmatched:
        lines.append(
            "- Folder choices that matched no folder: "
            + ", ".join(escape_markdown(str(value)) for value in unmatched)
        )
    lines.append("")
    return lines


def _html_cells(values: Sequence[str]) -> str:
    return "".join(f"<td>{escape(value)}</td>" for value in values)


def html_section(data: Mapping[str, Any] | None) -> str:
    """The folder-selection scope block for report.html; empty without a selection."""
    if not isinstance(data, Mapping):
        return ""
    parts = [
        '<section class="folder-selection" id="folder-selection" aria-labelledby="folder-selection-title">',
        '<h3 id="folder-selection-title">Folder selection</h3>',
        (
            f"<p>{escape(_summary_sentence(data))} "
            f'<a href="{EVIDENCE_ROUTE}" data-explorer-section="folders">Open the full folder tree</a>.</p>'
        ),
    ]
    rows = _rows(data)
    if rows:
        parts.append(
            '<table class="folder-selection-table"><thead><tr><th scope="col">Left out of code '
            'metrics</th><th scope="col">Why</th><th scope="col">Files</th><th scope="col">'
            "Nonblank lines</th></tr></thead><tbody>"
        )
        for row in rows[:MAX_ROWS]:
            parts.append(
                "<tr>"
                + _html_cells((row["path"], row["reason"], row["files"], row["lines"]))
                + "</tr>"
            )
        parts.append("</tbody></table>")
        if len(rows) > MAX_ROWS:
            parts.append(
                f"<p>{len(rows) - MAX_ROWS:,} more unchecked folder(s) are listed on the "
                "evidence page.</p>"
            )
    included = _checked_by_user(data)
    if included:
        parts.append(
            "<p>Checked although unchecked by default: "
            + escape(", ".join(f"{row.get('path')}/" for row in included[:MAX_ROWS]))
            + ".</p>"
        )
    kept = [row for row in data.get("kept_inputs") or [] if isinstance(row, Mapping)]
    if kept:
        parts.append("<p>Unchecked folders still read for purpose-built checks:</p><ul>")
        parts.extend(
            f"<li>{escape(str(row.get('path')))}/: {escape(str(row.get('reason')))}</li>"
            for row in kept[:MAX_ROWS]
        )
        parts.append("</ul>")
    notes = data.get("notes") or {}
    listing = data.get("listing") or {}
    extra = [
        *(str(notes[key]) for key in ("secret_review", "git_history") if notes.get(key)),
        *(str(note) for note in listing.get("notes") or []),
    ]
    if extra:
        parts.append("<ul>" + "".join(f"<li>{escape(note)}</li>" for note in extra) + "</ul>")
    parts.append("</section>")
    return "".join(parts)
