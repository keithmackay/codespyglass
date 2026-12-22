"""Per-vendored-tree table and detail lists for the HTML and Markdown reports."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from codespyglass.advisories import advisory_url

_HEADINGS = (
    "Vendored tree",
    "Files",
    "Lines",
    "Advisory matches",
    "Licence",
    "Upstream and pin",
    "Secret candidates",
    "Cryptography",
    "Other findings",
)
_SOURCES = {
    "marker_file": "marker file",
    "submodule": "submodule entry",
    "manifest": "manifest",
}
_LEFT_OUT = {"left_out", "partly_left_out"}
INTRO = (
    "One row for each folder declared with --vendored or found in a conventional third-party "
    "folder. The rows split the vendored figures used elsewhere in this report; they do not add "
    "to them."
)


def _name(tree: Mapping[str, Any]) -> str:
    return "Whole scanned folder" if tree["path"] == "." else str(tree["path"])


def _number(value: object) -> str:
    return f"{value:,}" if isinstance(value, int) else "Not checked"


def _recorded(value: object) -> str:
    return _number(value) if value else "None recorded"


def _files(tree: Mapping[str, Any], key: str) -> str:
    return _number(tree[key]) if tree["files"] else "Not inventoried"


def _advisories(counts: Mapping[str, int] | None, shared: int | None = 0) -> str:
    if counts is None:
        return "Not checked"
    total = sum(counts.values())
    text = f"{total:,}"
    if total:
        text += (
            " (" + ", ".join(f"{count:,} {name}" for name, count in counts.items() if count) + ")"
        )
    return text + (f"; {shared:,} more shared with another lockfile" if shared else "")


def _licence(tree: Mapping[str, Any]) -> str:
    licence = tree["licence"]
    if licence is None:
        return "Not read"
    parts = [
        item["identifier"] or f"Unrecognized text in {item['path']}" for item in licence["files"]
    ]
    parts += [f"{value} (declared in manifest)" for value in licence["declared"] or ()]
    if not parts and licence["declared"] is None:
        return "No licence file found; manifests not checked"
    return "; ".join(dict.fromkeys(parts)) or "None found"


def _upstream(tree: Mapping[str, Any]) -> str:
    upstream = tree["upstream"]
    if upstream is None:
        return "Not recorded" if tree["files"] else "Not read"
    project = (
        f"{upstream['project']} ({_SOURCES[upstream['project_source']]})"
        if upstream["project"]
        else "Upstream not recorded"
    )
    pin = (
        f"pin {upstream['pin']} ({_SOURCES[upstream['pin_source']]})"
        if upstream["pin"]
        else "no pin recorded"
    )
    return f"{project}; {pin}"


def _other_findings(tree: Mapping[str, Any]) -> str:
    # Code quality checks do not read unchecked folders: say so rather than "None recorded".
    if tree["other_findings"] is None and tree.get("code_metrics") in _LEFT_OUT:
        return "Not reviewed: folder unchecked"
    return _recorded(tree["other_findings"])


def _cells(tree: Mapping[str, Any]) -> list[str]:
    return [
        _files(tree, "files"),
        _files(tree, "lines"),
        _advisories(tree["advisories"], tree["advisories_shared"]),
        _licence(tree),
        _upstream(tree),
        _number(tree["secrets"]),
        _number(tree["cryptography"]),
        _other_findings(tree),
    ]


def _total_cells(combined: Mapping[str, Any]) -> list[str]:
    return [
        _number(combined["files"]),
        _number(combined["lines"]),
        _advisories(combined["advisories"]),
        "",
        "",
        _number(combined["secrets"]),
        _number(combined["cryptography"]),
        _recorded(combined["other_findings"]),
    ]


def _notes(data: Mapping[str, Any]) -> list[str]:
    missing = data["not_attributed"]
    notes = []
    # .get: results written before the folder selection (#161) have no such field.
    left_out = [tree for tree in data["trees"] if tree.get("code_metrics") in _LEFT_OUT]
    if left_out:
        notes.append(
            f"{len(left_out):,} of {len(data['trees']):,} vendored tree(s) are unchecked, wholly "
            "or partly, in the folder selection. Their files are counted here, but they feed no "
            "code metric and code quality checks did not read them; advisories, licences, "
            "secrets and cryptography still cover them."
        )
    if data["partial_checks"]:
        notes.append(
            f"These checks did not finish, so their counts may be too low: "
            f"{', '.join(data['partial_checks'])}."
        )
    if missing["secrets"] or missing["cryptography"]:
        notes.append(
            f"{missing['secrets']:,} secret candidate(s) and {missing['cryptography']:,} "
            "cryptography match(es) are in the total but not in a row, because the report keeps "
            "a limited number of finding rows."
        )
    if any(tree["advisories_shared"] for tree in data["trees"]):
        notes.append(
            "A shared advisory match is counted once, under the lockfile it is recorded for, and "
            "listed for each other tree that has the same package version."
        )
    return notes


def _where(row: Mapping[str, Any]) -> str:
    line = f":{row['line']}" if row.get("line") else ""
    history = " (Git history)" if row.get("source") == "history" else ""
    return f"{row['path']}{line}{history}"


def _detail_lines(tree: Mapping[str, Any]) -> list[tuple[str, str, str | None]]:
    """``(label, text, link)`` for every listed item of one tree."""
    details = tree["details"]
    lines: list[tuple[str, str, str | None]] = []
    for row in details["advisories"]:
        fixed = ", ".join(row["fixed_versions"][:3])
        lines.append(
            (
                row["advisory_id"],
                f"{row['severity']}: {row['package']} {row['version']} in {row['path']}; "
                + (f"fixed in {fixed}" if fixed else "no fixed version supplied")
                + ("; shared with another lockfile" if row["shared"] else ""),
                advisory_url(row["advisory_id"]),
            )
        )
    for kind, label in (("secrets", "Secret candidate"), ("cryptography", "Cryptography")):
        lines += [(label, f"{row['rule_id']} at {_where(row)}", None) for row in details[kind]]
    lines += [
        ("Finding", f"{row['title']} ({row['finding_id']}) in {row['path']}", None)
        for row in details["other_findings"]
    ]
    return lines


def _omitted(tree: Mapping[str, Any]) -> int:
    counted: int = (
        sum((tree["advisories"] or {}).values())
        + sum(tree[key] or 0 for key in ("advisories_shared", "secrets", "cryptography"))
        + (tree["other_findings"] or 0)
    )
    return max(counted - sum(len(rows) for rows in tree["details"].values()), 0)


def render_vendored_trees_html(
    data: Mapping[str, Any] | None, *, escape: Callable[[object], str]
) -> str:
    """The section, or an empty string when the scan has no vendored tree."""
    if not data or not data["trees"]:
        return ""
    e = escape
    out = [
        '<section class="section" id="vendored-trees" aria-labelledby="vendored-trees-heading">',
        '<h2 id="vendored-trees-heading">Vendored code by tree</h2>',
        f"<p>{e(INTRO)}</p>",
        *(f"<p>{e(note)}</p>" for note in _notes(data)),
        '<div class="table-wrap" role="group" aria-label="Vendored trees table" tabindex="0">',
        "<table><thead><tr>",
        *(f'<th scope="col">{e(heading)}</th>' for heading in _HEADINGS),
        "</tr></thead><tbody>",
    ]
    for tree in data["trees"]:
        out.append(
            f'<tr><th scope="row"><a href="#{e(tree["id"])}">{e(_name(tree))}</a></th>'
            + "".join(f"<td>{e(cell)}</td>" for cell in _cells(tree))
            + "</tr>"
        )
    out.append(
        '</tbody><tfoot><tr><th scope="row">All vendored code</th>'
        + "".join(f"<td>{e(cell)}</td>" for cell in _total_cells(data["combined"]))
        + "</tr></tfoot></table></div>"
    )
    for tree in data["trees"]:
        rule = (
            f"Declared with --vendored {tree['rule']}."
            if tree["detection"] == "declared"
            else f"Found in the conventional third-party folder {tree['rule']}."
        )
        out.append(
            f'<details id="{e(tree["id"])}"><summary>Details: {e(_name(tree))}</summary>'
            f"<p>{e(rule)}</p>"
        )
        lines = _detail_lines(tree)
        if lines:
            out.append("<ul>")
            for label, text, url in lines:
                name = (
                    f'<a href="{e(url)}" target="_blank" rel="noopener noreferrer">{e(label)}</a>'
                    if url
                    else f"<strong>{e(label)}</strong>"
                )
                out.append(f"<li>{name}: {e(text)}</li>")
            out.append("</ul>")
        else:
            out.append("<p>No advisory match or finding is recorded for this tree.</p>")
        if omitted := _omitted(tree):
            out.append(f"<p>{omitted:,} more item(s) are counted but not listed here.</p>")
        out.append("</details>")
    out.append(
        "<details><summary>How this table is built</summary><ul>"
        + "".join(f"<li>{e(value)}</li>" for value in data["limitations"])
        + "</ul></details></section>"
    )
    return "\n".join(out)


def render_vendored_trees_markdown(
    data: Mapping[str, Any] | None, *, cell: Callable[[str], str]
) -> list[str]:
    """The same section for ``report.md``; no lines when there is no vendored tree."""
    if not data or not data["trees"]:
        return []
    lines = ["", "## Vendored code by tree", "", cell(INTRO), ""]
    for note in _notes(data):
        lines += [cell(note), ""]
    lines += [
        "| " + " | ".join(_HEADINGS) + " |",
        "|---|---:|---:|---|---|---|---:|---:|---:|",
    ]
    for tree in data["trees"]:
        name = f"[{cell(_name(tree))}](#{tree['id']})"
        lines.append(f"| {name} | " + " | ".join(cell(value) for value in _cells(tree)) + " |")
    lines.append(
        "| All vendored code | "
        + " | ".join(cell(value) for value in _total_cells(data["combined"]))
        + " |"
    )
    for tree in data["trees"]:
        lines += ["", f'<a id="{tree["id"]}"></a>', "", f"### {cell(_name(tree))}", ""]
        items = _detail_lines(tree)
        for label, text, url in items:
            lines.append(f"- {f'[{cell(label)}]({url})' if url else cell(label)}: {cell(text)}")
        if not items:
            lines.append("No advisory match or finding is recorded for this tree.")
        if omitted := _omitted(tree):
            lines += ["", f"{omitted:,} more item(s) are counted but not listed here."]
    return lines
