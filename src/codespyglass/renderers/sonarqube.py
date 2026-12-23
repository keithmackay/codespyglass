"""SonarQube Community Build section: SonarQube's own metrics, kept apart from ours.

The section shows SonarQube's measures and A to E ratings labelled with the
SonarQube version and rule set. Nothing here becomes a CodeSpyglass grade, and the
records carry rule keys, paths and line numbers only (no source text or messages).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from codespyglass.sonarqube import COVERAGE_LABELS, TOOL_ID, empty_block
from codespyglass.sonarqube_own_checks import LABELS as OWN_CHECK_LABELS
from codespyglass.sonarqube_own_checks import STATES as OWN_CHECK_STATES

_STATUS = {
    "completed": "Completed",
    "partial": "Partial: some files, languages or reads were not covered",
    "skipped": "Not run",
    "failed": "Could not complete",
}
_GATE = {
    "OK": "Passed",
    "WARN": "Warning",
    "ERROR": "Failed",
    "NONE": "No quality gate result",
    "not_available": "Not available",
}
_RATING_LABELS = (
    ("reliability", "Reliability"),
    ("security", "Security"),
    ("maintainability", "Maintainability"),
    ("security_review", "Security review"),
)
# (area, label, metric keys in preference order, unit)
_METRIC_ROWS: tuple[tuple[str, str, tuple[str, ...], str], ...] = (
    ("Reliability", "Bugs", ("bugs",), "count"),
    ("Reliability", "Reliability issues", ("software_quality_reliability_issues",), "count"),
    ("Security", "Vulnerabilities", ("vulnerabilities",), "count"),
    ("Security", "Security issues", ("software_quality_security_issues",), "count"),
    ("Security", "Security hotspots", ("security_hotspots",), "count"),
    ("Security", "Hotspots reviewed", ("security_hotspots_reviewed",), "percent"),
    ("Maintainability", "Code smells", ("code_smells",), "count"),
    (
        "Maintainability",
        "Maintainability issues",
        ("software_quality_maintainability_issues",),
        "count",
    ),
    (
        "Maintainability",
        "Technical debt",
        ("software_quality_maintainability_remediation_effort", "sqale_index"),
        "minutes",
    ),
    (
        "Maintainability",
        "Debt ratio",
        ("software_quality_maintainability_debt_ratio", "sqale_debt_ratio"),
        "percent",
    ),
    ("Duplications", "Duplicated lines", ("duplicated_lines_density",), "percent"),
    ("Duplications", "Duplicated blocks", ("duplicated_blocks",), "count"),
    ("Size", "Lines of code (ncloc)", ("ncloc",), "count"),
    ("Size", "Files", ("files",), "count"),
    ("Size", "Functions", ("functions",), "count"),
    ("Complexity", "Cyclomatic complexity", ("complexity",), "count"),
    ("Complexity", "Cognitive complexity", ("cognitive_complexity",), "count"),
    ("Size", "Comment lines", ("comment_lines_density",), "percent"),
)


def sonarqube_block(runs: Sequence[Mapping[str, Any]] | None) -> dict[str, Any] | None:
    """The SonarQube section record carried by its external-tool run, if requested."""
    for run in runs or ():
        if isinstance(run, Mapping) and run.get("tool_id") == TOOL_ID:
            block = run.get("sonarqube")
            if isinstance(block, dict):
                return block
            status = str(run.get("status") or "failed")
            return empty_block(
                status if status in _STATUS else "failed",
                str(run.get("reason") or "The SonarQube run did not report a result."),
            )
    return None


def without_sonarqube_blocks(runs: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Run records without the embedded section (it is written once at the top level)."""
    return [
        {key: value for key, value in run.items() if key != "sonarqube"}
        if isinstance(run, dict) and "sonarqube" in run
        else run
        for run in runs
    ]


def _number(value: object, unit: str) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "Not available"
    if unit == "percent":
        return f"{float(value):.1f}%"
    if unit == "minutes":
        minutes = int(value)
        return f"{minutes / 60:,.1f} hours ({minutes:,} minutes)"
    return f"{value:,}" if isinstance(value, int) else f"{value:,.1f}"


def _metric_rows(block: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    metrics = block.get("metrics") if isinstance(block.get("metrics"), Mapping) else {}
    assert isinstance(metrics, Mapping)
    rows = []
    for area, label, keys, unit in _METRIC_ROWS:
        value = next((metrics[key] for key in keys if key in metrics), None)
        if value is not None:
            rows.append((area, label, _number(value, unit)))
    coverage = block.get("coverage") if isinstance(block.get("coverage"), Mapping) else {}
    assert isinstance(coverage, Mapping)
    rows.insert(
        0,
        (
            "Coverage",
            "Test coverage",
            _number(coverage.get("percent"), "percent")
            if coverage.get("status") == "measured"
            else "Not available (no coverage report was found)",
        ),
    )
    return rows


def _version(block: Mapping[str, Any]) -> str:
    tool = block.get("tool") if isinstance(block.get("tool"), Mapping) else {}
    assert isinstance(tool, Mapping)
    version = tool.get("reported_version") or tool.get("version") or "version unknown"
    scanner = tool.get("scanner_version") or "version unknown"
    return f"SonarQube Community Build {version} with SonarScanner CLI {scanner}"


def _rule_set(block: Mapping[str, Any]) -> str:
    rule_set = block.get("rule_set") if isinstance(block.get("rule_set"), Mapping) else {}
    assert isinstance(rule_set, Mapping)
    profiles = [
        f"{item.get('name') or 'unnamed'} ({item.get('language') or 'language unknown'})"
        for item in rule_set.get("quality_profiles") or []
        if isinstance(item, Mapping)
    ]
    gate = rule_set.get("quality_gate")
    text = "Quality profiles: " + (", ".join(profiles[:12]) if profiles else "not reported")
    if len(profiles) > 12:
        text += f" and {len(profiles) - 12} more"
    return text + f". Quality gate: {gate or 'not reported'}."


def _location(row: Mapping[str, Any]) -> str:
    path = row.get("path")
    line = row.get("line")
    if not isinstance(path, str):
        return "Location not available"
    return path + (f":{line}" if type(line) is int else "")


def _issue_total(block: Mapping[str, Any]) -> tuple[int | None, list[Mapping[str, Any]]]:
    issues = block.get("issues") if isinstance(block.get("issues"), Mapping) else {}
    assert isinstance(issues, Mapping)
    total = issues.get("total")
    rows = [row for row in issues.get("rows") or [] if isinstance(row, Mapping)]
    return (total if type(total) is int else None), rows


def render_sonarqube_html(
    block: Mapping[str, Any] | None, *, escape: Callable[[object], str]
) -> str:
    if not isinstance(block, Mapping):
        return ""
    status = str(block.get("status") or "failed")
    out = [
        '<section class="ext-tools" id="sonarqube" aria-labelledby="sonarqube-heading">',
        '<h3 id="sonarqube-heading">SonarQube Community Build metrics</h3>',
        "<p>"
        + escape(
            f"These are SonarQube's own measurements and A to E ratings from {_version(block)}. "
            "They are kept separate from CodeSpyglass's five-point ratings and are never "
            "combined into one score."
        )
        + "</p>",
        '<p class="ext-status'
        + ("" if status == "completed" else " ext-status-incomplete")
        + '">'
        + escape(_STATUS.get(status, "Status not supplied"))
        + "</p>",
    ]
    if block.get("reason"):
        out.append('<p class="ext-note">' + escape(str(block["reason"])) + "</p>")
    if status in {"completed", "partial"}:
        out.append("<p>" + escape(_rule_set(block)) + "</p>")
        gate = block.get("quality_gate") if isinstance(block.get("quality_gate"), Mapping) else {}
        assert isinstance(gate, Mapping)
        ratings = block.get("ratings") if isinstance(block.get("ratings"), Mapping) else {}
        assert isinstance(ratings, Mapping)
        out.append("<dl>")
        out.append(
            "<dt>Quality gate (SonarQube)</dt><dd>"
            + escape(_GATE.get(str(gate.get("status")), "Not available"))
            + "</dd>"
        )
        for key, label in _RATING_LABELS:
            out.append(
                f"<dt>{escape(label)} rating (SonarQube A to E)</dt><dd>"
                + escape(ratings.get(key) or "Not available")
                + "</dd>"
            )
        out.append("</dl>")
        out.append(
            '<div class="ext-table-wrap" tabindex="0" role="group" aria-label="SonarQube '
            'measures"><table><caption>SonarQube measures</caption><thead><tr>'
            '<th scope="col">Area</th><th scope="col">Measure</th><th scope="col">Value</th>'
            "</tr></thead><tbody>"
        )
        for area, label, value in _metric_rows(block):
            out.append(
                f"<tr><td>{escape(area)}</td><th scope='row'>{escape(label)}</th>"
                f"<td>{escape(value)}</td></tr>"
            )
        out.append("</tbody></table></div>")
        _html_languages(block, out, escape)
        _html_own_checks(block, out, escape)
        _html_issues(block, out, escape)
        conditions = [item for item in gate.get("conditions") or [] if isinstance(item, Mapping)]
        if conditions:
            out.append(
                f"<details><summary>Quality gate conditions ({len(conditions):,})</summary>"
                '<div class="ext-table-wrap" tabindex="0" role="group" aria-label="Quality gate '
                'conditions"><table><caption>SonarQube quality gate conditions</caption><thead>'
                '<tr><th scope="col">Metric</th><th scope="col">Result</th>'
                '<th scope="col">Threshold</th><th scope="col">Actual</th></tr></thead><tbody>'
            )
            for item in conditions:
                out.append(
                    "<tr>"
                    + "".join(
                        "<td>" + escape("" if value is None else str(value)) + "</td>"
                        for value in (
                            item.get("metric"),
                            _GATE.get(str(item.get("status")), "Not available"),
                            item.get("threshold"),
                            item.get("actual"),
                        )
                    )
                    + "</tr>"
                )
            out.append("</tbody></table></div></details>")
    for title, key in (
        ("Where CodeSpyglass and SonarQube overlap", "comparison_notes"),
        ("What Community Build does not cover", "edition_limits"),
        ("How SonarQube ran and what was kept", "data_handling"),
        ("SonarQube analysis warnings", "analysis_warnings"),
        ("Other limits of this run", "limitations"),
    ):
        values = [str(item) for item in block.get(key) or [] if isinstance(item, str)]
        if values:
            out.append(f"<details><summary>{escape(title)}</summary><ul>")
            out.extend("<li>" + escape(value) + "</li>" for value in values[:30])
            out.append("</ul></details>")
    out.append(
        '<p>The complete record is in <a href="results.json">results.json</a> under '
        "<code>sonarqube</code>.</p></section>"
    )
    return "\n".join(out)


def _html_languages(
    block: Mapping[str, Any], out: list[str], escape: Callable[[object], str]
) -> None:
    languages = [row for row in block.get("languages") or [] if isinstance(row, Mapping)]
    if not languages:
        return
    out.append(
        '<div class="ext-table-wrap" tabindex="0" role="group" aria-label="SonarQube language '
        'coverage"><table><caption>Language coverage</caption><thead><tr>'
        '<th scope="col">Language</th><th scope="col">Selected files</th>'
        '<th scope="col">SonarQube coverage</th><th scope="col">Lines of code (SonarQube)</th>'
        "</tr></thead><tbody>"
    )
    for row in languages[:60]:
        files = row.get("files")
        ncloc = row.get("ncloc")
        out.append(
            "<tr><th scope='row'>"
            + escape(str(row.get("language") or "Unknown"))
            + "</th><td>"
            + escape(f"{files:,}" if type(files) is int else "Not counted")
            + "</td><td>"
            + escape(COVERAGE_LABELS.get(str(row.get("coverage")), "Unknown"))
            + "</td><td>"
            + escape(f"{ncloc:,}" if type(ncloc) is int else "Not measured")
            + "</td></tr>"
        )
    out.append("</tbody></table></div>")


def _own_check_rows(block: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Per-language own-check counts for the files SonarQube skipped (#300)."""
    own = block.get("own_checks")
    if not isinstance(own, Mapping) or own.get("status") != "compared":
        return []
    return [row for row in own.get("languages") or [] if isinstance(row, Mapping)]


_OWN_CHECK_NOTE = (
    "CodeSpyglass's own checks (complexity metrics and a few security checks) are much "
    "lighter than SonarQube's rules. The paths are listed in results.json under "
    "sonarqube.own_checks."
)


def _count(value: object) -> str:
    return f"{value:,}" if type(value) is int else "Not counted"


def _html_own_checks(
    block: Mapping[str, Any], out: list[str], escape: Callable[[object], str]
) -> None:
    rows = _own_check_rows(block)
    if not rows:
        return
    out.append(
        '<div class="ext-table-wrap" tabindex="0" role="group" aria-label="Files SonarQube '
        "did not analyse\"><table><caption>Files SonarQube did not analyse: what CodeSpyglass's "
        'own checks examined</caption><thead><tr><th scope="col">Language</th>'
        '<th scope="col">Files SonarQube skipped</th>'
        + "".join(
            f'<th scope="col">{escape(OWN_CHECK_LABELS[state])} (CodeSpyglass)</th>'
            for state in OWN_CHECK_STATES
        )
        + "</tr></thead><tbody>"
    )
    for row in rows[:60]:
        out.append(
            "<tr><th scope='row'>"
            + escape(str(row.get("language") or "Unknown"))
            + "</th><td>"
            + escape(_count(row.get("files")))
            + "</td>"
            + "".join(f"<td>{escape(_count(row.get(state)))}</td>" for state in OWN_CHECK_STATES)
            + "</tr>"
        )
    out.append(f"</tbody></table></div><p>{escape(_OWN_CHECK_NOTE)}</p>")


def _markdown_own_checks(block: Mapping[str, Any]) -> list[str]:
    rows = _own_check_rows(block)
    if not rows:
        return []
    header = " | ".join(f"{OWN_CHECK_LABELS[state]} (CodeSpyglass)" for state in OWN_CHECK_STATES)
    lines = [
        "",
        "Files SonarQube did not analyse, and what CodeSpyglass's own checks examined:",
        "",
        f"| Language | Files SonarQube skipped | {header} |",
        "|---|---:|" + "---:|" * len(OWN_CHECK_STATES),
    ]
    for row in rows[:60]:
        lines.append(
            f"| {_cell(str(row.get('language') or 'Unknown'))} | {_count(row.get('files'))} | "
            + " | ".join(_count(row.get(state)) for state in OWN_CHECK_STATES)
            + " |"
        )
    lines.extend(["", _OWN_CHECK_NOTE])
    return lines


def _html_issues(block: Mapping[str, Any], out: list[str], escape: Callable[[object], str]) -> None:
    issues = block.get("issues") if isinstance(block.get("issues"), Mapping) else {}
    assert isinstance(issues, Mapping)
    total, rows = _issue_total(block)
    by_severity = issues.get("by_severity") or {}
    summary = ", ".join(
        f"{key.title()} {count:,}" for key, count in by_severity.items() if type(count) is int
    )
    out.append(
        "<p>"
        + escape(
            f"SonarQube issues: {total:,} in total"
            if total is not None
            else "SonarQube issues: total not available"
        )
        + escape(f" ({summary})." if summary else ".")
        + "</p>"
    )
    top = [item for item in issues.get("top_rules") or [] if isinstance(item, Mapping)]
    if top:
        out.append(
            f"<details><summary>Most frequent SonarQube rules ({len(top):,})</summary>"
            '<div class="ext-table-wrap" tabindex="0" role="group" aria-label="Frequent rules">'
            "<table><caption>Most frequent rules</caption><thead><tr>"
            '<th scope="col">Rule key</th><th scope="col">Rule</th><th scope="col">Issues</th>'
            "</tr></thead><tbody>"
        )
        for item in top:
            count = item.get("count")
            out.append(
                "<tr><td>"
                + escape(str(item.get("rule")))
                + "</td><td>"
                + escape(str(item.get("name") or "Name not available"))
                + "</td><td>"
                + escape(f"{count:,}" if type(count) is int else "")
                + "</td></tr>"
            )
        out.append("</tbody></table></div></details>")
    if rows:
        out.append(
            f"<details><summary>Top issues by severity ({len(rows):,}"
            + (f" of {total:,}" if total is not None else "")
            + ")</summary>"
            '<div class="ext-table-wrap" tabindex="0" role="group" aria-label="SonarQube issues">'
            "<table><caption>SonarQube issues, most severe first (rule and location only)"
            "</caption><thead><tr><th scope='col'>Severity</th><th scope='col'>Rule key</th>"
            "<th scope='col'>Rule</th><th scope='col'>Software quality</th>"
            "<th scope='col'>Location</th></tr></thead><tbody>"
        )
        for row in rows:
            qualities = (
                ", ".join(
                    str(item.get("software_quality", "")).title()
                    for item in row.get("software_qualities") or []
                    if isinstance(item, Mapping)
                )
                or str(row.get("type") or "").replace("_", " ").title()
            )
            out.append(
                "<tr>"
                + "".join(
                    "<td>" + escape(value) + "</td>"
                    for value in (
                        str(row.get("severity") or "Not reported").title(),
                        str(row.get("rule")),
                        str(row.get("rule_name") or "Name not available"),
                        qualities or "Not reported",
                        _location(row),
                    )
                )
                + "</tr>"
            )
        out.append("</tbody></table></div>")
        if total is not None and len(rows) < total:
            out.append(
                "<p>"
                + escape(
                    f"Showing the {len(rows):,} most severe of {total:,} issues; the totals "
                    "above count every issue."
                )
                + "</p>"
            )
        out.append("</details>")


def render_sonarqube_markdown(block: Mapping[str, Any] | None) -> list[str]:
    if not isinstance(block, Mapping):
        return []
    status = str(block.get("status") or "failed")
    lines = [
        "### SonarQube Community Build metrics",
        "",
        (
            f"SonarQube's own measurements and A to E ratings from {_version(block)}. They are kept "
            "separate from CodeSpyglass's five-point ratings and are never combined into one score."
        ),
        "",
        f"Status: **{_STATUS.get(status, 'Status not supplied')}**."
        + (f" {_cell(str(block['reason']))}" if block.get("reason") else ""),
        "",
    ]
    if status in {"completed", "partial"}:
        gate = block.get("quality_gate") if isinstance(block.get("quality_gate"), Mapping) else {}
        ratings = block.get("ratings") if isinstance(block.get("ratings"), Mapping) else {}
        assert isinstance(gate, Mapping) and isinstance(ratings, Mapping)
        lines.extend(
            [
                _rule_set(block),
                "",
                f"Quality gate (SonarQube): {_GATE.get(str(gate.get('status')), 'Not available')}. "
                + "SonarQube ratings: "
                + ", ".join(
                    f"{label} {ratings.get(key) or 'not available'}"
                    for key, label in _RATING_LABELS
                )
                + ".",
                "",
                "| Area | Measure | Value |",
                "|---|---|---|",
            ]
        )
        lines.extend(
            f"| {area} | {label} | {_cell(value)} |" for area, label, value in _metric_rows(block)
        )
        languages = [row for row in block.get("languages") or [] if isinstance(row, Mapping)]
        if languages:
            lines.extend(
                [
                    "",
                    "| Language | Selected files | SonarQube coverage | Lines of code (SonarQube) |",
                    "|---|---:|---|---:|",
                ]
            )
            for row in languages[:60]:
                files, ncloc = row.get("files"), row.get("ncloc")
                lines.append(
                    f"| {_cell(str(row.get('language') or 'Unknown'))} | "
                    f"{files if type(files) is int else 'Not counted'} | "
                    f"{COVERAGE_LABELS.get(str(row.get('coverage')), 'Unknown')} | "
                    f"{ncloc if type(ncloc) is int else 'Not measured'} |"
                )
        lines.extend(_markdown_own_checks(block))
        total, rows = _issue_total(block)
        lines.extend(
            [
                "",
                f"SonarQube issues: {total:,} in total."
                if total is not None
                else "SonarQube issues: total not available.",
            ]
        )
        if rows:
            lines.extend(
                [
                    "",
                    "| Severity | Rule key | Location |",
                    "|---|---|---|",
                ]
            )
            lines.extend(
                f"| {str(row.get('severity') or 'Not reported').title()} | "
                f"{_cell(str(row.get('rule')))} | {_cell(_location(row))} |"
                for row in rows[:25]
            )
            if total is not None and total > min(len(rows), 25):
                lines.append("")
                lines.append(
                    f"Showing {min(len(rows), 25):,} of {total:,} issues here; report.html shows "
                    f"up to {len(rows):,} and results.json keeps the complete totals."
                )
    notes = [str(item) for item in block.get("edition_limits") or [] if isinstance(item, str)]
    if notes:
        lines.extend(["", "Community Build does not cover:", ""])
        lines.extend(f"- {_cell(note)}" for note in notes)
    comparison = [
        str(item) for item in block.get("comparison_notes") or [] if isinstance(item, str)
    ]
    if comparison:
        lines.extend(["", "Where CodeSpyglass and SonarQube overlap:", ""])
        lines.extend(f"- {_cell(note)}" for note in comparison)
    lines.extend(["", "The complete record is in results.json under `sonarqube`.", ""])
    return lines


def _cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")
