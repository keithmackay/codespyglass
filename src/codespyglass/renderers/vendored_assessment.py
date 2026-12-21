"""HTML and Markdown for the separate assessment of vendored trees."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from html import escape
from typing import Any

from codespyglass.renderers.markdown_text import escape_markdown

TITLE = "Vendored code, assessed separately"
Table = tuple[str, list[str], list[list[str]]]


def _count(listing: Mapping[str, Any]) -> str:
    return f"{'at least ' if listing.get('at_least') else ''}{int(listing.get('total') or 0):,}"


def _place(row: Mapping[str, Any]) -> str:
    line = row.get("line")
    return f"{row.get('path')}:{line}" if line else str(row.get("path"))


def _checked(listing: Mapping[str, Any], noun: str) -> str:
    """A zero is only stated for a check that ran to completion."""
    status = listing.get("status")
    if status in {"skipped", "not_run", "unavailable", "failed"} and not listing.get("total"):
        return f"{noun}: not checked in this scan."
    note = "" if status == "completed" else " The check was incomplete, so there may be more."
    return f"{noun}: {_count(listing)}.{note}"


def _facts(tree: Mapping[str, Any]) -> list[str]:
    size, complexity = tree["size"], tree["complexity"]
    formats = ", ".join(
        f"{row['name']} {row['nonblank_lines']:,}" for row in size["formats"][:5]
    )
    facts = [
        f"Size: {size['files']:,} files, {size['nonblank_lines']:,} nonblank lines"
        + (f" ({formats})." if formats else ".")
    ]
    if tree["generated_files_left_out"]:
        facts.append(
            f"{tree['generated_files_left_out']:,} generated or build-output file(s) in this "
            "tree are left out."
        )
    if complexity["functions"]:
        facts.append(
            f"Complexity: {complexity['functions']:,} functions measured in "
            f"{complexity['files_measured']:,} of {complexity['files_with_functions']:,} files."
        )
    else:
        facts.append("Complexity: no function could be measured in this tree.")
    hotspots = tree["hotspots"]
    if hotspots["status"] != "completed":
        facts.append("Change hotspots: not checked, because Git history was not read.")
    elif not hotspots["rows"]:
        facts.append(
            "Change hotspots: no file is both complex and often changed in this repository's "
            "history. Changes made upstream are not visible here."
        )
    facts.append(f"Duplicate code: not measured. {tree['duplication']['reason']}")
    checked, total = tree["source_files_checked"], tree["source_files"]
    facts.append(
        f"Risky code patterns to review: {_count(tree['source_patterns'])} "
        f"({checked:,} of {total:,} source files checked)."
        if checked
        else "Risky code patterns: not checked; no source file in this tree has a rule set."
    )
    facts.append(_checked(tree["dependencies"], "Declared dependencies"))
    facts.append(_checked(tree["advisories"], "Known advisories"))
    facts.append(_checked(tree["secrets"], "Possible secrets"))
    facts.append(_checked(tree["cryptography"], "Cryptography findings"))
    return facts


def _tables(tree: Mapping[str, Any]) -> list[Table]:
    tables: list[Table] = []
    checks = [row for row in tree["complexity"]["checks"] if row["worst"] is not None]
    if checks:
        tables.append(
            (
                "Function checks",
                ["Check", "Rating (1-5, 5 is best)", "Worst", "Over the review limit"],
                [
                    [
                        row["title"],
                        "not rated" if row["level"] is None else str(row["level"]),
                        f"{row['worst']:,} {row['unit']}",
                        f"{row['over_limit']:,} (limit {row['review_limit']:,})",
                    ]
                    for row in checks
                ],
            )
        )
        examples = [
            [row["title"], _place(example), f"{example['value']:,} {row['unit']}"]
            for row in checks
            for example in row["examples"]
        ]
        if examples:
            tables.append(("Functions to look at first", ["Check", "Where", "Value"], examples))
    if tree["hotspots"]["rows"]:
        tables.append(
            (
                "Change hotspots",
                ["File", "Changes", "Worst decision score", "Authors"],
                [
                    [
                        str(row["path"]),
                        str(row["recent_commits"]),
                        str(row["max_decision_score"]),
                        str(row["author_accounts"]),
                    ]
                    for row in tree["hotspots"]["rows"]
                ],
            )
        )
    for key, title, columns in (
        ("source_patterns", "Risky code patterns to review", ("rule_id",)),
        ("advisories", "Known advisories", ("advisory_id", "package", "version", "severity")),
        ("secrets", "Possible secrets", ("title", "severity", "source")),
        ("cryptography", "Cryptography findings", ("title", "severity")),
    ):
        listing = tree[key]
        if not listing["rows"]:
            continue
        shown = len(listing["rows"])
        heading = title if shown == listing["total"] else f"{title} (first {shown})"
        tables.append(
            (
                heading,
                ["Where", *(name.replace("_", " ").capitalize() for name in columns)],
                [
                    [
                        str(row["source_path"]) if key == "advisories" else _place(row),
                        *(str(row.get(name) or "unknown") for name in columns),
                    ]
                    for row in listing["rows"]
                ],
            )
        )
    return tables


def _trees(insights: Mapping[str, Any]) -> tuple[str, Sequence[Mapping[str, Any]]]:
    section = insights.get("vendored_assessment")
    if not isinstance(section, Mapping):
        return "", []
    return str(section.get("basis") or ""), section.get("trees") or []


def _name(tree: Mapping[str, Any]) -> str:
    # A nested project report inside a vendored folder is assessed whole.
    return "Everything in this report" if tree["pattern"] == "**" else str(tree["pattern"])


def render_vendored_assessment(insights: Mapping[str, Any]) -> str:
    """The section, or an empty string when no tree was selected for assessment."""
    basis, trees = _trees(insights)
    if not trees:
        return ""
    out = [
        '<section id="vendored-assessment" aria-labelledby="vendored-assessment-heading">'
        f'<h3 id="vendored-assessment-heading">{escape(TITLE)}</h3>'
        f'<p class="brief-note">{escape(basis)}</p>'
    ]
    for tree in trees:
        out.append(
            "<details class=brief-more open><summary>Vendored: "
            f"<code>{escape(_name(tree))}</code></summary>"
        )
        if tree["reason"]:
            out.append(f"<p>{escape(tree['reason'])}</p>")
        out.append(
            "<ul>" + "".join(f"<li>{escape(fact)}</li>" for fact in _facts(tree)) + "</ul>"
        )
        for title, header, rows in _tables(tree):
            head = "".join(f'<th scope="col">{escape(name)}</th>' for name in header)
            body = "".join(
                "<tr>" + "".join(f"<td>{escape(cell)}</td>" for cell in row) + "</tr>"
                for row in rows
            )
            out.append(
                f"<table><caption>{escape(title)}</caption><thead><tr>{head}</tr></thead>"
                f"<tbody>{body}</tbody></table>"
            )
        out.append("</details>")
    out.append("</section>")
    return "".join(out)


def render_vendored_assessment_markdown(insights: Mapping[str, Any]) -> list[str]:
    basis, trees = _trees(insights)
    if not trees:
        return []
    lines = [f"### {TITLE}", "", escape_markdown(basis), ""]
    for tree in trees:
        lines.extend([f"#### Vendored: {escape_markdown(_name(tree))}", ""])
        if tree["reason"]:
            lines.extend([escape_markdown(tree["reason"]), ""])
        lines.extend(f"- {escape_markdown(fact)}" for fact in _facts(tree))
        lines.append("")
        for title, header, rows in _tables(tree):
            lines.extend(
                [
                    f"**{escape_markdown(title)}**",
                    "",
                    f"| {' | '.join(header)} |",
                    "|" + "---|" * len(header),
                ]
            )
            lines.extend(
                f"| {' | '.join(escape_markdown(cell) for cell in row)} |" for row in rows
            )
            lines.append("")
    return lines
