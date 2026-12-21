"""Tables of accepted, unapplied and stale advisory exceptions for every report.

The section may come from a saved ``results.json``, so malformed parts are skipped.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from html import escape
from typing import Any

from codespyglass.advisories import advisory_url
from codespyglass.advisory_exceptions import exception_name, exceptions_note
from codespyglass.renderers.markdown_text import escape_markdown

__all__ = ["accepted_count", "exceptions_markdown", "exceptions_note", "render_exceptions"]

ACCEPTED_ID = "accepted-advisories"
_LIMIT = 500


def _rows(section: object, key: str) -> list[Mapping[str, Any]]:
    value = section.get(key) if isinstance(section, Mapping) else None
    return [row for row in value if isinstance(row, Mapping)] if isinstance(value, list) else []


def accepted_count(section: object) -> int:
    return len(_rows(section, "accepted"))


def _match(row: Mapping[str, Any]) -> str:
    return f"{row.get('package')} {row.get('version')} ({row.get('ecosystem')})"


def _tables(section: object) -> list[tuple[str, str, list[str], list[list[str]]]]:
    """(title, introduction, headings, rows); an advisory ID leads each accepted row."""
    tables = []
    accepted = []
    for row in _rows(section, "accepted"):
        record = row.get("exception")
        record = record if isinstance(record, Mapping) else {}
        accepted.append(
            [
                str(row.get("advisory_id")),
                _match(row),
                str(row.get("severity") or "unclassified"),
                str(record.get("reason") or ""),
                str(record.get("recheck_on") or "None recorded"),
                str(record.get("source") or ""),
            ]
        )
    if accepted:
        tables.append(
            (
                "Accepted (recorded)",
                (
                    "The repository records these advisories as accepted. They are not counted as "
                    "open and do not affect the dependency grade. CodeSpyglass has not checked the "
                    "reasons."
                ),
                ["Advisory", "Package", "Severity", "Reason", "Re-check date", "Recorded in"],
                accepted,
            )
        )
    refused = []
    for row in _rows(section, "not_applied"):
        matches = _rows(row, "matches")
        open_matches = [match for match in matches if not match.get("accepted_by_another")]
        if open_matches:
            effect = "Open: " + "; ".join(
                f"{match.get('advisory_id')} in {_match(match)}" for match in open_matches[:5]
            )
            if len(open_matches) > 5:
                effect += f"; and {len(open_matches) - 5} more"
        else:
            effect = "Accepted by another record" if matches else "Matched no advisory"
        refused.append(
            [exception_name(row), str(row.get("detail") or ""), effect, str(row.get("source"))]
        )
    if refused:
        tables.append(
            (
                "Exceptions not applied",
                (
                    "These recorded exceptions could not be applied, so the advisories they name "
                    "count as open unless another record accepts them."
                ),
                ["Exception", "Why", "Effect", "Recorded in"],
                refused,
            )
        )
    for key, title, text in (
        (
            "stale",
            "Stale exceptions",
            (
                "These match no advisory in this scan. The package may have been updated; check "
                "whether the record can be removed."
            ),
        ),
        (
            "not_checked",
            "Exceptions not checked",
            "The advisory lookup was incomplete, so these could not be compared with it.",
        ),
    ):
        rows = [
            [
                exception_name(row),
                str(row.get("reason") or "None recorded"),
                str(row.get("recheck_on") or "None recorded"),
                str(row.get("source")),
            ]
            for row in _rows(section, key)
        ]
        if rows:
            headings = ["Exception", "Reason", "Re-check date", "Recorded in"]
            tables.append((title, text, headings, rows))
    unread = [
        [str(row.get("path")), str(row["error"])]
        for row in _rows(section, "files")
        if row.get("error")
    ]
    if unread:
        tables.append(
            (
                "Exception files not read",
                "No exception in these files was applied.",
                ["File", "Why"],
                unread,
            )
        )
    return tables


def _notes(section: object) -> Sequence[str]:
    value = section.get("notes") if isinstance(section, Mapping) else None
    return [str(note) for note in value] if isinstance(value, list) else []


def render_exceptions(section: object) -> str:
    """HTML for ``report.html`` and ``evidence.html``; empty without a record."""
    out = []
    for title, text, headings, rows in _tables(section):
        accepted = title == "Accepted (recorded)"
        anchor = f' id="{ACCEPTED_ID}"' if accepted else ""
        out.append(
            f"<details{anchor} open>"
            f"<summary>{escape(title)} ({len(rows):,})</summary><p>{escape(text)}</p>"
            f'<div class="table-wrap" role="group" aria-label="{escape(title)}" tabindex="0">'
            "<table><thead><tr>"
            + "".join(f'<th scope="col">{escape(value)}</th>' for value in headings)
            + "</tr></thead><tbody>"
        )
        for row in rows[:_LIMIT]:
            first = escape(row[0])
            if accepted and (url := advisory_url(row[0])):
                first = (
                    f'<a href="{escape(url)}" target="_blank" rel="noopener noreferrer">{first}</a>'
                )
            cells = "".join(f"<td>{escape(value)}</td>" for value in row[1:])
            out.append(f'<tr><th scope="row">{first}</th>{cells}</tr>')
        out.append("</tbody></table></div>")
        if len(rows) > _LIMIT:
            out.append(f"<p>{len(rows) - _LIMIT:,} more are in results.json.</p>")
        out.append("</details>")
    out.extend(f"<p>{escape(note)}</p>" for note in _notes(section))
    return "\n".join(out)


def exceptions_markdown(section: object) -> list[str]:
    """Lines for ``report.md``; empty without a record."""
    lines: list[str] = []
    for title, text, headings, rows in _tables(section):
        lines += ["", f"### {title}", "", text, ""]
        lines += [f"| {' | '.join(headings)} |", "|" + "---|" * len(headings)]
        for row in rows[:_LIMIT]:
            cells = [escape_markdown(value) for value in row]
            if title == "Accepted (recorded)" and (url := advisory_url(row[0])):
                cells[0] = f"[{cells[0]}]({url})"
            lines.append(f"| {' | '.join(cells)} |")
        if len(rows) > _LIMIT:
            lines += ["", f"{len(rows) - _LIMIT:,} more are in results.json."]
    for note in _notes(section):
        lines += ["", note]
    return lines
