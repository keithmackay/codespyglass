"""Fix availability wording and the Ready to apply table for every report.

Values may come from a saved ``results.json``, so missing and malformed parts are allowed.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from html import escape

from codespyglass.renderers.markdown_text import escape_markdown

READY_ID = "ready-to-apply"
_LIMIT = 200
_HEADINGS = ["Package", "Installed", "Update to", "Bump", "Closes", "Imported (inferred)"]
_INTRO = (
    "A patch or minor update of a direct dependency closes these advisories. The target is the "
    "lowest version outside every affected range matched here; it has not been tested with this "
    "project or checked for advisories that do not affect the installed version. Below 1.0 only "
    "patch updates are listed, and below 0.1 none, because such steps may break. Scan again afterwards: another package may still "
    "bring in the old version."
)
_IMPORT_USE = {
    "production": "Yes, by production code",
    "test_or_tooling": "Only by test or tooling code",
    "not_found": "No importing file found",
}


def import_text(value: object) -> str:
    return _IMPORT_USE.get(str(value), "Not determined")


def fix_text(status: object, version: object, bump: object, published: Sequence[str] = ()) -> str:
    """One plain statement: the fixed release and its size, none, or not identified."""
    if status == "fixed" and version:
        return f"{version} ({bump} bump)" if bump else str(version)
    if status == "none":
        return "no fixed release"
    if published:
        return (
            f"{', '.join(published)} (published; which one applies to this version is not "
            "identified)"
        )
    return "no fixed version recorded"


def relation_text(direct: object) -> str:
    if direct is None:
        return "direct or transitive not determined"
    return "direct dependency" if direct else "transitive dependency"


def _ready(usage: object) -> tuple[list[tuple[str, list[list[str]]]], str]:
    """Rows grouped by manifest, and a sentence on small fixes left out."""
    ready = usage.get("ready_to_apply") if isinstance(usage, Mapping) else None
    if not isinstance(ready, Mapping):
        return [], ""
    groups: dict[str, list[list[str]]] = {}
    updates = ready.get("updates")
    for row in updates if isinstance(updates, list) else []:
        if not isinstance(row, Mapping):
            continue
        closes = row.get("closes")
        text = ", ".join(str(item) for item in closes) if isinstance(closes, list) else ""
        if left := row.get("still_open"):
            text += f"; {left} other advisory match(es) on this version stay open"
        manifest = str(row.get("manifest"))
        if row.get("lockfile") != row.get("manifest"):
            manifest += f" (locked in {row.get('lockfile')})"
        groups.setdefault(manifest, []).append(
            [
                f"{row.get('package')} ({row.get('ecosystem')})",
                str(row.get("installed_version")),
                str(row.get("target_version")),
                str(row.get("bump_kind")),
                text,
                import_text(row.get("first_party_import")),
            ]
        )
    others = ready.get("small_fixes_not_listed")
    others = others if isinstance(others, Mapping) else {}
    parts = [
        f"{others[key]} {label}"
        for key, label in (
            ("transitive", "in transitive dependencies"),
            ("unknown", "where the lockfile does not show whether the package is direct"),
        )
        if others.get(key)
    ]
    note = (
        "Patch or minor fixes also exist for advisory matches not listed here: "
        + " and ".join(parts)
        + "."
        if parts
        else ""
    )
    return list(groups.items()), note


def render_ready(usage: object) -> str:
    """HTML for ``report.html`` and ``evidence.html``; empty when nothing is known."""
    groups, note = _ready(usage)
    if not groups:
        return f"<p>{escape(note)}</p>" if note else ""
    total = sum(len(rows) for _manifest, rows in groups)
    out = [
        f'<details id="{READY_ID}" open><summary>Ready to apply ({total:,})</summary>',
        f"<p>{escape(_INTRO)}</p>",
        '<div class="table-wrap" role="group" aria-label="Ready to apply" tabindex="0"><table>',
        "<thead><tr>" + "".join(f'<th scope="col">{item}</th>' for item in _HEADINGS),
        "</tr></thead>",
    ]
    left = _LIMIT
    for manifest, rows in groups:
        if left <= 0:
            break
        out.append(
            f'<tbody><tr><th scope="rowgroup" colspan="{len(_HEADINGS)}">'
            f'<span class="path">{escape(manifest)}</span></th></tr>'
        )
        for row in rows[:left]:
            cells = "".join(f"<td>{escape(value)}</td>" for value in row[1:])
            out.append(f'<tr><th scope="row">{escape(row[0])}</th>{cells}</tr>')
        left -= len(rows)
        out.append("</tbody>")
    out.append("</table></div>")
    if total > _LIMIT:
        out.append(f"<p>{total - _LIMIT:,} more are in results.json.</p>")
    if note:
        out.append(f"<p>{escape(note)}</p>")
    out.append("</details>")
    return "\n".join(out)


def ready_markdown(usage: object) -> list[str]:
    """Lines for ``report.md``; empty when nothing is known."""
    groups, note = _ready(usage)
    lines: list[str] = []
    if groups:
        lines += ["### Ready to apply", "", _INTRO, ""]
        lines += [f"| Manifest | {' | '.join(_HEADINGS)} |", "|" + "---|" * (len(_HEADINGS) + 1)]
        rows = [[manifest, *row] for manifest, group in groups for row in group]
        lines += [
            f"| {' | '.join(escape_markdown(value) for value in row)} |" for row in rows[:_LIMIT]
        ]
        lines.append("")
        if len(rows) > _LIMIT:
            lines += [f"{len(rows) - _LIMIT:,} more are in results.json.", ""]
    if note:
        lines += [note, ""]
    return lines
