"""HTML and Markdown for vendored trees assessed in their own right."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

TITLE = "Vendored trees, assessed separately"
INTRO = (
    "These trees are vendored code. Nothing here counts toward the grades, totals or hotspots of "
    "the team's own code. Function ratings use the same 1-5 scale as first-party code, where 5 is "
    "best."
)
Table = tuple[str, list[str], list[list[str]]]


def _name(tree: Mapping[str, Any]) -> str:
    return "Whole scanned folder" if tree["path"] == "." else str(tree["path"])


def _place(row: Mapping[str, Any]) -> str:
    return f"{row['path']}:{row['line']}" if row.get("line") else str(row["path"])


def _recorded(row: Mapping[str, Any], incomplete: set[str]) -> list[str]:
    """Counts the per-tree breakdown already holds; a check that did not run is never 0."""
    advisories = row["advisories"]
    counts = (
        ("Advisory matches", "advisories", sum(advisories.values()) if advisories else advisories),
        ("Secret candidates", "secrets", row["secrets"]),
        ("Cryptography matches", "cryptography", row["cryptography"]),
    )
    facts = [
        f"Size: {row['files']:,} files, {row['lines']:,} lines ({row['loc']:,} not blank).",
        *(
            f"{label}: not checked."
            if count is None
            else f"{label}: {count:,}."
            + (" There may be more; see the notes on the table above." if key in incomplete else "")
            for label, key, count in counts
        ),
    ]
    if row["advisories_shared"]:
        facts.append(
            f"Advisory matches counted under another lockfile: {row['advisories_shared']:,}."
        )
    return facts


def _facts(tree: Mapping[str, Any]) -> list[str]:
    complexity, patterns, hotspots = tree["complexity"], tree["code_patterns"], tree["hotspots"]
    if not tree["source_files"] or not complexity["requested"]:
        facts = ["Complexity: not checked. This scan measured no function in this tree."]
    elif not complexity["functions"]:
        facts = ["Complexity: no function could be measured in this tree."]
    else:
        measured = complexity["files_measured"], complexity["files_with_functions"]
        functions = f"Functions measured: {complexity['functions']:,}."
        facts = [f"{functions} Fully measured files: {measured[0]:,} of {measured[1]:,}."]
    if hotspots["reason"]:
        facts.append(f"Change hotspots: not checked. {hotspots['reason']}")
    else:
        found = "listed below" if hotspots["rows"] else "none"
        facts.append(
            f"Change hotspots: {found}. {hotspots['files_with_history']:,} of "
            f"{hotspots['files_measured']:,} measured files have changes in the Git history read. "
            "Changes made in the upstream project are not visible here."
        )
    facts.append(
        f"Risky code patterns to review: {patterns['total']:,} "
        f"({patterns['files_checked']:,} of {tree['source_files']:,} source files checked)."
        if patterns["files_checked"]
        else "Risky code patterns: not checked; no source file in this tree could be checked."
    )
    dependencies = tree["dependencies"]
    facts.append(
        "Declared dependencies: not checked."
        if dependencies is None
        else f"Declared dependencies: {dependencies['total']:,}."
        + (
            " Some manifests in this scan could not be read, so there may be more."
            if dependencies["incomplete"]
            else ""
        )
    )
    facts.append(f"Duplicate code: not measured. {tree['duplication']['reason']}")
    return facts


def _tables(tree: Mapping[str, Any]) -> list[Table]:
    checks = tree["complexity"]["checks"]
    listed = tree["code_patterns"], tree["dependencies"] or {"rows": [], "total": 0}

    def heading(title: str, listing: Mapping[str, Any]) -> str:
        shown = len(listing["rows"])
        return title if shown == listing["total"] else f"{title} (first {shown})"

    tables: list[Table] = [
        (
            "Function checks",
            ["Check", "Rating", "Worst", "Over the review limit"],
            [
                [
                    check["title"],
                    "Not rated" if check["level"] is None else f"{check['level']} of 5",
                    f"{check['worst']:,} {check['unit']}",
                    f"{check['over_limit']:,} (limit {check['review_limit']:,})",
                ]
                for check in checks
            ],
        ),
        (
            "Functions to look at first",
            ["Check", "Where", "Value"],
            [
                [check["title"], _place(example), f"{example['value']:,} {check['unit']}"]
                for check in checks
                for example in check["examples"]
            ],
        ),
        (
            "Change hotspots (12 at most)",
            ["File", "Changes", "Worst decision score", "Authors"],
            [
                [
                    str(row[key])
                    for key in ("path", "recent_commits", "max_decision_score", "author_accounts")
                ]
                for row in tree["hotspots"]["rows"]
            ],
        ),
        (
            heading("Risky code patterns to review", listed[0]),
            ["Rule", "Where"],
            [[str(row["rule_id"]), _place(row)] for row in listed[0]["rows"]],
        ),
        (
            heading("Declared dependencies", listed[1]),
            ["Package", "Version", "Ecosystem"],
            [
                [str(row[key] or "Not stated") for key in ("name", "version", "ecosystem")]
                for row in listed[1]["rows"]
            ],
        ),
    ]
    return [table for table in tables if table[2]]


def _unmatched(data: Mapping[str, Any]) -> list[str]:
    return [
        f"No inventoried vendored file in this report matched --assess-vendored {pattern}. "
        "Folders such as vendor/ and node_modules/ are not inventoried."
        for pattern in data["unmatched_patterns"]
    ]


def _parts(
    insights: Mapping[str, Any] | None, breakdown: Mapping[str, Any] | None
) -> tuple[Mapping[str, Any], dict[str, Mapping[str, Any]], set[str]] | None:
    data = (insights or {}).get("vendored_assessment")
    if not isinstance(data, Mapping):
        return None
    known = breakdown or {}
    rows = {row["id"]: row for row in known.get("trees", ())}
    # Checks that did not finish, or whose capped finding rows are not all in a tree.
    left_out = {key for key, count in known.get("not_attributed", {}).items() if count}
    return data, rows, left_out | set(known.get("partial_checks", ()))


def render_vendored_assessment_html(
    insights: Mapping[str, Any] | None,
    breakdown: Mapping[str, Any] | None,
    *,
    escape: Callable[[object], str],
) -> str:
    """The section, or an empty string when no tree was selected for assessment."""
    parts = _parts(insights, breakdown)
    if parts is None:
        return ""
    data, rows, incomplete = parts
    e = escape
    out = [
        (
            '<section class="section" id="vendored-assessment" '
            'aria-labelledby="vendored-assessment-heading">'
        ),
        f'<h2 id="vendored-assessment-heading">{e(TITLE)}</h2>',
        f"<p>{e(INTRO)}</p>",
        *(f"<p>{e(note)}</p>" for note in _unmatched(data)),
    ]
    for tree in data["trees"]:
        row = rows.get(tree["tree_id"])
        facts = [*(_recorded(row, incomplete) if row else ()), *_facts(tree)]
        out.append(f"<h3>Vendored: {e(_name(tree))}</h3><ul>")
        out.extend(f"<li>{e(fact)}</li>" for fact in facts)
        out.append("</ul>")
        if row:
            out.append(
                f'<p><a href="#{e(row["id"])}">Advisories, secrets and cryptography matches in '
                f"{e(_name(tree))}</a></p>"
            )
        for title, header, body in _tables(tree):
            out.append(
                f'<h4>{e(title)}</h4><div class="table-wrap" role="group" aria-label="{e(title)}" tabindex="0">'
                f"<table><thead><tr>"
                + "".join(f'<th scope="col">{e(name)}</th>' for name in header)
                + "</tr></thead><tbody>"
                + "".join(
                    "<tr>" + "".join(f"<td>{e(cell)}</td>" for cell in cells) + "</tr>"
                    for cells in body
                )
                + "</tbody></table></div>"
            )
    out.append("</section>")
    return "\n".join(out)


def render_vendored_assessment_markdown(
    insights: Mapping[str, Any] | None,
    breakdown: Mapping[str, Any] | None,
    *,
    cell: Callable[[str], str],
) -> list[str]:
    """The same section for ``report.md``."""
    parts = _parts(insights, breakdown)
    if parts is None:
        return []
    data, rows, incomplete = parts
    lines = ["", f"## {TITLE}", "", cell(INTRO)]
    for note in _unmatched(data):
        lines += ["", cell(note)]
    for tree in data["trees"]:
        row = rows.get(tree["tree_id"])
        facts = [*(_recorded(row, incomplete) if row else ()), *_facts(tree)]
        lines += ["", f"### Vendored: {cell(_name(tree))}", "", *(f"- {cell(f)}" for f in facts)]
        if row:
            lines += [
                "",
                f"[Advisories, secrets and cryptography matches in this tree](#{row['id']})",
            ]
        for title, header, body in _tables(tree):
            lines += ["", f"**{cell(title)}**", "", f"| {' | '.join(header)} |"]
            lines.append("|" + "---|" * len(header))
            lines += [f"| {' | '.join(cell(value) for value in cells)} |" for cells in body]
    return lines
