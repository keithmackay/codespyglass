"""Markdown report renderer."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from hashlib import sha256
from typing import Any

from codespyglass.advisories import vulnerability_sort_key
from codespyglass.analyzers.application_layers import (
    LayerClassification,
    application_layer_summary,
)
from codespyglass.analyzers.dependencies import Dependency
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.osv_scanner import PackageLicense, Vulnerability
from codespyglass.analyzers.package_licenses import DeclaredPackageLicense
from codespyglass.discovery import has_language_pack
from codespyglass.insights.dependency_usage import EVIDENCE_ANCHOR, usage_statement
from codespyglass.languages.profiles import summary_value
from codespyglass.languages.runner import LIMITATIONS, SourceAnalysis, summaries
from codespyglass.models import AnalyzerStatus, Finding, ScanScope
from codespyglass.priorities import (
    PRIORITY_COLORS,
    PRIORITY_LABELS,
    PriorityAssessment,
    build_priority_assessments,
)
from codespyglass.renderers.advisory_exceptions import accepted_count, exceptions_markdown
from codespyglass.renderers.advisory_fixes import fix_text, ready_markdown, relation_text
from codespyglass.renderers.ai_attribution import render_ai_attribution_markdown
from codespyglass.renderers.ai_readiness import render_ai_readiness_markdown
from codespyglass.renderers.composition_formats import (
    FORMAT_GROUPING_DESCRIPTION,
    group_composition_formats,
)
from codespyglass.renderers.developer_rework import render_rework_markdown
from codespyglass.renderers.folder_selection import markdown_lines as folder_selection_markdown
from codespyglass.renderers.line_units import LINE_UNITS_NOTE, format_kloc, format_line_prose
from codespyglass.renderers.markdown_brief import render_markdown_brief
from codespyglass.renderers.markdown_text import escape_markdown, inline_code
from codespyglass.renderers.origin_labels import origin_text
from codespyglass.renderers.origin_trees import render_vendored_trees_markdown
from codespyglass.renderers.priority_dashboard import priority_anchor
from codespyglass.renderers.secrets_crypto import render_secrets_crypto_markdown
from codespyglass.renderers.sonarqube import render_sonarqube_markdown, sonarqube_block
from codespyglass.renderers.vendored_candidates import render_vendored_candidates_markdown
from codespyglass.renderers.work_estimate import work_estimate_markdown
from codespyglass.run_contact import RunContact, mailto_href
from codespyglass.sql_dialect_inference import scope_dialect_text
from codespyglass.subprojects import build_project_composition


def _pack_analysis(
    language: str, items: Sequence[FileInventory], c_header_language: str | None = None
) -> str:
    """Whether a reviewed extension-detected pack parses this inventory language's files."""
    if language == "unknown":
        return "not applicable (unrecognized)"
    covered = sum(has_language_pack(item.path, c_header_language) for item in items)
    if covered == len(items):
        return "language pack"
    if covered == 0:
        return "not analyzed (no language pack)"
    return f"{covered} of {len(items)} files in a language pack"


def _table_cell(value: str) -> str:
    return _escape_markdown(value)


def _prose(value: str) -> str:
    return _escape_markdown(value)


_escape_markdown = escape_markdown
_inline_code = inline_code


def _priority_anchor(metric_id: str) -> str:
    return "priority-" + sha256(metric_id.encode("utf-8")).hexdigest()[:16]


def _priority_label(level: int | None) -> str:
    if level is None:
        return "Needs evidence"
    color = PRIORITY_COLORS[level].replace("-", " ").capitalize()
    return f"{color} — {PRIORITY_LABELS[level]}"


def _assessment_label(assessment: PriorityAssessment) -> str:
    return (
        "Context — Descriptive"
        if assessment.kind == "context"
        else _priority_label(assessment.level)
    )


def _priority_sections(assessments: Sequence[PriorityAssessment]) -> list[str]:
    lines = [
        "## What to fix first",
        "",
        (
            "Each metric uses the same five action levels. Lower levels need earlier attention. "
            "These per-metric priority levels are not blended into a score; they are separate "
            "from the area grades and overall grade in the [Executive brief](#executive-brief), "
            "which is a heuristic roll-up of them. A rating reflects the available evidence and "
            "its coverage, rather than a guarantee about the whole product."
        ),
        "",
        (
            "**1 Red:** must fix · **2 Orange:** strongly recommend fixing · "
            "**3 Yellow:** fix if time / opportunistically · "
            "**4 Light green:** improve for best practice · **5 Dark green:** best practice."
        ),
        "",
        (
            "**Needs evidence** means the scan cannot support a rating. Close the stated evidence "
            "gap before treating the metric as healthy. Next targets describe what a later scan "
            "would need to observe; improvement is conditional on those changes and adequate coverage."
        ),
        "",
        (
            "Code-quality and syntax-security priorities use project source only. Raw language "
            "totals below also include generated and third-party files. A project label means "
            "no reviewed artifact path rule matched; it does not verify authorship."
        ),
        "",
        "| Metric | Priority | What the evidence means | First action |",
        "|---|---|---|---|",
    ]
    ordered = sorted(
        assessments, key=lambda item: (item.level is None, item.level or 0, item.metric_id)
    )
    for item in ordered:
        lines.append(
            f"| [{_table_cell(item.title)}](#{_priority_anchor(item.metric_id)}) | "
            f"{_table_cell(_assessment_label(item))} | {_table_cell(format_line_prose(item.summary))} | "
            f"{_table_cell(item.action)} |"
        )
    if not ordered:
        lines.append(
            "| No metric assessments | Needs evidence | No priority evidence was supplied. | Run a scan with the relevant analyzers enabled. |"
        )
    lines.extend(["", "## Metric actions and five-level criteria", ""])
    for item in ordered:
        lines.extend(
            [
                f'<a id="{_priority_anchor(item.metric_id)}"></a>',
                "",
                f"### {_prose(item.title)}",
                "",
                f"**Priority: {_prose(_assessment_label(item))}.** {_prose(format_line_prose(item.summary))}",
                "",
                f"**Fix first:** {_prose(item.action)}",
                "",
                f"**Coverage:** {_prose(format_line_prose(item.coverage))}",
                "",
                f"**Confidence:** {_prose(item.confidence)}",
                "",
            ]
        )
        if item.next_target:
            target_label = (
                f"Toward {_priority_label(item.target_level)}"
                if item.target_level is not None
                else "Next evidence target"
            )
            lines.extend([f"**{_prose(target_label)}:** {_prose(item.next_target)}", ""])
        lines.extend(
            [
                (
                    f"Assessment type: {_prose(item.kind)}. "
                    f"Metric: {_inline_code(item.metric_id)}. Rubric: {_prose(item.rubric_version)}."
                ),
                "",
            ]
        )
        if item.criteria:
            lines.extend(["| Level | Criteria for this metric |", "|---|---|"])
            for criterion in sorted(item.criteria, key=lambda value: value.level):
                lines.append(
                    f"| {_table_cell(_priority_label(criterion.level))} | "
                    f"{_table_cell(criterion.criterion)} |"
                )
        else:
            lines.append("This is descriptive context; a five-level risk rating does not apply.")
        if item.examples:
            lines.extend(["", "**Where to start:**", ""])
            for example in item.examples[:MAX_MARKDOWN_EXAMPLES]:
                location = (example.path or "Package-level evidence") + (
                    f":{example.line}" if example.line else ""
                )
                reference = f" ({_inline_code(example.ref)})" if example.ref else ""
                lines.append(
                    f"- {_inline_code(location)} — {_prose(format_line_prose(example.detail))}{reference}"
                )
            if len(item.examples) > MAX_MARKDOWN_EXAMPLES:
                lines.append(
                    f"- {len(item.examples) - MAX_MARKDOWN_EXAMPLES:,} more example(s) in "
                    "[results.json](results.json) under priority\\_assessments."
                )
        lines.extend(["", "**Evidence references:** "])
        lines.append(
            ", ".join(_inline_code(ref) for ref in item.evidence_refs)
            or "No direct evidence reference; follow the evidence target above."
        )
        lines.extend(["", "Full underlying records: [results.json](results.json).", ""])
    return lines


# report.md lists at most this many subprojects per table (#174), as report.html does.
# A large monorepo has hundreds; every project stays in results.json and evidence.html.
MAX_REPORT_PROJECTS = 30


def _largest_projects(structure: dict[str, Any]) -> list[dict[str, Any]]:
    """The projects with the most nonblank lines, in their original order."""
    projects = list(structure.get("projects", []))
    if len(projects) <= MAX_REPORT_PROJECTS:
        return projects
    ranked = sorted(
        range(len(projects)), key=lambda index: (-int(projects[index].get("loc") or 0), index)
    )
    keep = set(ranked[:MAX_REPORT_PROJECTS])
    return [project for index, project in enumerate(projects) if index in keep]


def _has_priorities(project: dict[str, Any]) -> bool:
    return any(row.get("priority_assessments") for row in project.get("language_metrics", []))


def _prioritized_projects(projects: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Projects with language priorities; past the cap, the most urgent ones (#174).

    Up to the cap every such project is kept in its original order. Past it, projects
    rank by how many red, then orange, yellow and light-green ratings they have (more
    first); best-practice and "Needs evidence" ratings do not raise a project's rank.
    """
    candidates = [index for index, project in enumerate(projects) if _has_priorities(project)]
    if len(candidates) <= MAX_REPORT_PROJECTS:
        return [projects[index] for index in candidates]

    def rank(index: int) -> tuple[int, ...]:
        levels = Counter(
            assessment.get("level")
            for row in projects[index].get("language_metrics", [])
            for assessment in row.get("priority_assessments", [])
        )
        return (*(-levels[level] for level in (1, 2, 3, 4)), index)

    keep = sorted(candidates, key=rank)[:MAX_REPORT_PROJECTS]
    return [projects[index] for index in keep]


def _project_overflow(shown: int, total: int, ranking: str) -> list[str]:
    if total <= shown:
        return []
    return [
        "",
        (
            f"Showing {shown} of {total} subprojects, {ranking}. Every subproject is in "
            "evidence.html (Project / application composition) and in results.json under "
            "project_structure.projects; --report-layout subprojects or both writes one report "
            "per subproject."
        ),
    ]


def _composition_sections(structure: dict[str, Any]) -> list[str]:
    lines = [
        "## 1. Composition",
        "",
        _prose(str(structure.get("basis", "Nonblank physical line counts in the selected scope."))),
        "",
        f"- All-file nonblank lines: {_prose(format_kloc(structure.get('loc')))}",
        f"- Classified source-code lines: {_prose(format_kloc(structure.get('source_loc')))}",
        "",
        "Source-code LOC excludes configuration/data, localization catalogs, dependency metadata, documentation, generated or third-party files, assets and unknowns. File purpose / format classification does not establish analyzer support or a quality grade.",
        "",
        "### File purposes / origins",
        "",
        "| File purpose / origin | Files | Nonblank lines | % of system lines |",
        "|---|---:|---:|---:|",
    ]
    categories = structure.get("categories")
    if categories is None:
        lines.append("| Classification not supplied; rerun CodeSpyglass | — | — | — |")
    else:
        for row in categories:
            lines.append(
                f"| {_table_cell(str(row['label']))} | {row['files']} | {_table_cell(format_kloc(row['loc']))} | {row['percentage_of_system']:.2f}% |"
            )
    lines.extend(
        [
            "",
            "### Languages / file formats",
            "",
            FORMAT_GROUPING_DESCRIPTION,
            "",
            "| Language / file format | Files | Nonblank lines | % of system lines |",
            "|---|---:|---:|---:|",
        ]
    )
    grouped = group_composition_formats(
        structure.get("languages", []), system_loc=structure.get("loc", 0)
    )
    visible = [*grouped.primary, *([grouped.aggregate] if grouped.aggregate else [])]
    for row in visible:
        lines.append(
            f"| {_table_cell(str(row['language']))} | {row['files']} | {_table_cell(format_kloc(row['loc']))} | {row['percentage_of_system']:.2f}% |"
        )
    if grouped.other:
        lines.extend(
            [
                "",
                "<details>",
                f"<summary>Show Other breakdown ({len(grouped.other)} formats)</summary>",
                "",
                "| Language / file format | Files | Nonblank lines | % of system lines |",
                "|---|---:|---:|---:|",
            ]
        )
        for row in grouped.other:
            lines.append(
                f"| {_table_cell(str(row['language']))} | {row['files']} | {_table_cell(format_kloc(row['loc']))} | {row['percentage_of_system']:.2f}% |"
            )
        lines.extend(["", "</details>"])
    lines.extend(
        [
            "",
            "### Composition by subproject",
            "",
            _prose(str(structure.get("boundaries", ""))),
            "",
            "| Subproject / application scope | Language / file format | Files | Nonblank lines | % of application lines | % of system lines |",
            "|---|---|---:|---:|---:|---:|",
        ]
    )
    all_projects = structure.get("projects", [])
    shown_projects = _largest_projects(structure)
    for project in shown_projects:
        grouped = group_composition_formats(
            project.get("languages", []),
            system_loc=structure.get("loc", 0),
            scope_loc=project.get("loc", 0),
            system_rows=structure.get("languages", []),
        )
        visible = [*grouped.primary, *([grouped.aggregate] if grouped.aggregate else [])]
        for language in visible:
            lines.append(
                f"| {_table_cell(str(project['name']))} ({_inline_code(str(project['path']))}) | {_table_cell(str(language['language']))} | {language['files']} | {_table_cell(format_kloc(language['loc']))} | {language['percentage']:.2f}% | {language['percentage_of_system']:.2f}% |"
            )
    for project in shown_projects:
        grouped = group_composition_formats(
            project.get("languages", []),
            system_loc=structure.get("loc", 0),
            scope_loc=project.get("loc", 0),
            system_rows=structure.get("languages", []),
        )
        if not grouped.other:
            continue
        lines.extend(
            [
                "",
                "<details>",
                f"<summary>Other formats in {_table_cell(str(project['name']))} ({len(grouped.other)} formats)</summary>",
                "",
                "| Language / file format | Files | Nonblank lines | % of application lines | % of system lines |",
                "|---|---:|---:|---:|---:|",
            ]
        )
        for row in grouped.other:
            lines.append(
                f"| {_table_cell(str(row['language']))} | {row['files']} | {_table_cell(format_kloc(row['loc']))} | {row['percentage']:.2f}% | {row['percentage_of_system']:.2f}% |"
            )
        lines.extend(["", "</details>"])
    lines.extend(_project_overflow(len(shown_projects), len(all_projects), "largest first"))
    lines.extend(
        [
            "",
            "### File purposes by application",
            "",
            "| Application / scope | File purpose / origin | Files | Nonblank lines | % of scope lines |",
            "|---|---|---:|---:|---:|",
        ]
    )
    for project in shown_projects:
        for row in project.get("categories", []):
            lines.append(
                f"| {_table_cell(str(project['name']))} | {_table_cell(str(row['label']))} | {row['files']} | {_table_cell(format_kloc(row['loc']))} | {row['percentage']:.2f}% |"
            )
    lines.extend(_project_overflow(len(shown_projects), len(all_projects), "largest first"))
    return lines + [""]


def _metric_text(row: dict[str, Any], key: str) -> str:
    return (
        "—"
        if row.get(key) is None
        else _table_cell(format_kloc(row[key]))
        if key == "function_length_max"
        else str(row[key])
    )


def _language_metric_sections(structure: dict[str, Any]) -> list[str]:
    lines = [
        "",
        "### Metrics by language",
        "",
        "Raw profile measurements include all origins. Project-quality measurements below exclude recognized generated/vendor/unknown source origins; SQL and infrastructure callable metrics can be not applicable.",
        "",
        "| Scope | Language | Project files completed / selected | Project functions | Max decision score | Max function lines | Max nesting | Source candidates |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    all_projects = structure.get("projects", [])
    shown_projects = _largest_projects(structure)
    overall = ("Overall", structure.get("language_metrics", []))
    metric_scopes = [
        overall,
        *[(project["name"], project.get("language_metrics", [])) for project in shown_projects],
    ]
    for title, rows in metric_scopes:
        for row in rows:
            lines.append(
                f"| {_table_cell(str(title))} | {_table_cell(str(row['name']))} | {row['project_files_completed']}/{row['project_files_total']} | {_metric_text(row, 'project_functions')} | {_metric_text(row, 'branching_max')} | {_metric_text(row, 'function_length_max')} | {_metric_text(row, 'nesting_max')} | {_metric_text(row, 'project_security_candidates')} |"
            )
    lines.extend(_project_overflow(len(shown_projects), len(all_projects), "largest first"))
    prioritized = _prioritized_projects(all_projects)
    for title, rows in [
        overall,
        *[(project["name"], project.get("language_metrics", [])) for project in prioritized],
    ]:
        assessed = [
            (row, assessment) for row in rows for assessment in row.get("priority_assessments", [])
        ]
        if not assessed:
            continue
        lines.extend(
            [
                "",
                f"#### {_prose(str(title))}: language-specific priorities",
                "",
                "| Language | Metric | Priority | Evidence / action |",
                "|---|---|---|---|",
            ]
        )
        for language, assessment in assessed:
            lines.append(
                f"| {_table_cell(str(language['name']))} | {_table_cell(str(assessment['title']))} | {_table_cell(_priority_label(assessment.get('level')))} | {_table_cell(format_line_prose(str(assessment['summary'])))} {_table_cell(str(assessment['action']))} |"
            )
    with_priorities = sum(1 for project in all_projects if _has_priorities(project))
    lines.extend(
        _project_overflow(
            len(prioritized),
            with_priorities,
            "with language-specific priorities, most urgent first",
        )
    )
    return lines + [""]


def _missing_sections(
    assessments: Sequence[PriorityAssessment],
    analyzers: Sequence[AnalyzerStatus],
    activity: dict[str, Any] | None,
) -> list[str]:
    lines = [
        "## 3. What is missing",
        "",
        "These are coverage and information gaps. They are separate from observed problems and do not create a clean result.",
        "",
    ]
    missing = [item for item in assessments if item.level is None and item.kind != "context"]
    for item in missing:
        lines.append(
            f"- **{_prose(item.title)}:** {_prose(format_line_prose(item.summary))} {_prose(item.action)}"
        )
    gaps = [item for item in analyzers if item.status in {"partial", "failed"}]
    for analyzer in gaps:
        lines.append(
            f"- **{_prose(analyzer.name)} ({analyzer.status}):** {_prose(analyzer.message or 'Review the check scope and complete the missing evidence.')} "
        )
    if activity:
        for repository in activity.get("repositories", []):
            if repository.get("status") != "completed":
                lines.append(
                    f"- **Repository {_inline_code(str(repository.get('path', '.')))}:** {_prose(str(repository.get('reason') or 'History coverage is incomplete or unavailable.'))}"
                )
        for limitation in activity.get("limitations", []):
            lines.append(f"- {_prose(str(limitation))}")
    if not missing and not gaps and not activity:
        lines.append(
            "No additional ungraded product check or incomplete analyzer result was supplied. Scope and unsupported capabilities remain in the technical details."
        )
    return lines + [""]


def _activity_sections(activity: dict[str, Any] | None) -> list[str]:
    if not activity:
        return []
    lines = [
        "",
        "### Repository activity",
        "",
        f"Display preference: {_prose(str(activity.get('display_mode', 'separate')))}. UTC window: {_prose(str(activity.get('since') or 'unbounded'))} to {_prose(str(activity.get('until') or 'unbounded'))}.",
        "",
    ]
    aggregate = activity.get("aggregate")
    if activity.get("display_mode") == "aggregate" and aggregate:
        count = aggregate.get("commit_records")
        lines.extend(
            [
                f"- Combined observed repository-commit records: {count if count is not None else 'unknown'}",
                f"- Repositories measured: {aggregate.get('repositories_measured', 0)}/{aggregate.get('repositories_total', 0)}",
                _prose(str(aggregate.get("basis", ""))),
                "",
            ]
        )
    lines.extend(
        [
            "| Repository | Result | Observed commits | Author accounts | Latest commit | Coverage |",
            "|---|---|---:|---:|---|---|",
        ]
    )
    for repository in activity.get("repositories", []):
        count = repository.get("commits")
        authors = repository.get("author_accounts")
        reason = repository.get("reason") or (
            "Shallow history." if repository.get("shallow") else "Selected history window."
        )
        lines.append(
            f"| {_inline_code(str(repository.get('path', '.')))} | {_table_cell(str(repository.get('status', 'unknown')))} | {count if count is not None else 'unknown'} | {authors if authors is not None else 'unknown'} | {_table_cell(str(repository.get('last_commit_at') or 'Not supplied'))} | {_table_cell(str(reason))} |"
        )
    return lines + [""]


def _responsible_lines(usage: Mapping[str, Any] | None) -> list[str]:
    """The direct dependencies behind the advisory matches, when lockfile edges allow it."""
    statement = usage_statement(usage)
    rows = [row for row in (usage or {}).get("responsible") or [] if isinstance(row, Mapping)]
    if statement is None or not rows:
        return []
    lines = [
        "### Direct dependencies responsible for these advisories",
        "",
        _prose(statement)
        + " Importing files and introduction paths are in [the evidence page](evidence.html#"
        + EVIDENCE_ANCHOR
        + "). An import shows use, not that the vulnerable code is called.",
        "",
        "| Direct dependency | Project | Kind | Critical | High | Medium | Low | Unrated | Matches | Imported by (production / test / tooling) |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for row in rows[:MAX_MARKDOWN_RESPONSIBLE]:
        matches, imports = row.get("matches") or {}, row.get("imports") or {}
        lines.append(
            f"| {_table_cell(str(row.get('ecosystem')) + ':' + str(row.get('name')))} | "
            f"{_table_cell(str(row.get('project')))} | {_table_cell(', '.join(row.get('kinds') or []) or 'not recorded')} | "
            + " | ".join(
                str(int(matches.get(name) or 0))
                for name in ("critical", "high", "medium", "low", "unknown")
            )
            + f" | {int(matches.get('total') or 0)} | {int(imports.get('production') or 0)} / {int(imports.get('test') or 0)} / {int(imports.get('tooling') or 0)} |"
        )
    hidden = int((usage or {}).get("responsible_total") or len(rows)) - min(
        len(rows), MAX_MARKDOWN_RESPONSIBLE
    )
    if hidden > 0:
        lines.append(f"\n{hidden} more direct dependencies are listed in results.json.")
    basis = (usage or {}).get("totals_basis")
    return [*lines, "", *([_prose(str(basis)), ""] if basis else [])]


MAX_MARKDOWN_RESPONSIBLE = 20
# report.md stays a readable summary; findings.md, evidence.html and results.json hold the rest.
MAX_MARKDOWN_EXAMPLES = 20
MAX_MARKDOWN_TABLE_ROWS = 200


def _finding_anchor(finding_id: str) -> str:
    return "finding-" + sha256(finding_id.encode("utf-8")).hexdigest()[:16]


def _more_rows(total: int, label: str, json_key: str) -> list[str]:
    if total <= MAX_MARKDOWN_TABLE_ROWS:
        return []
    return [
        (
            f"The first {MAX_MARKDOWN_TABLE_ROWS} of {total:,} {label} are listed; "
            f"[evidence.html](evidence.html) and [results.json](results.json) ({json_key}) hold "
            "every record."
        ),
        "",
    ]


def _finding_lines(findings: Sequence[Finding], limit: int | None) -> list[str]:
    """Findings grouped by category, with at most ``limit`` evidence records each."""
    lines: list[str] = []
    findings_by_category: dict[str, list[Finding]] = {}
    for finding in findings:
        findings_by_category.setdefault(finding.category, []).append(finding)
    for category, category_findings in findings_by_category.items():
        lines.extend([f"### {_prose(category)}", ""])
        for finding in category_findings:
            lines.extend(
                [
                    f'<a id="{_finding_anchor(finding.id)}"></a>',
                    "",
                    f"#### {_prose(finding.title)} ({_inline_code(finding.id)})",
                    "",
                    _prose(format_line_prose(finding.summary)),
                    "",
                ]
            )
            shown = finding.evidence if limit is None else finding.evidence[:limit]
            for evidence in shown:
                location = _inline_code(evidence.path) if evidence.path else _prose(evidence.kind)
                detail = (
                    f" — {_prose(format_line_prose(evidence.detail))}" if evidence.detail else ""
                )
                lines.append(f"- Evidence: {location}{detail}")
            omitted = len(finding.evidence) - len(shown)
            if omitted:
                lines.append(
                    f"- {omitted:,} more evidence record(s) of {len(finding.evidence):,}: "
                    f"[complete list in findings.md](findings.md#{_finding_anchor(finding.id)})"
                )
            for limitation in finding.limitations:
                lines.append(f"- Limitation: {_prose(limitation)}")
            lines.append("")
    return lines


def render_findings_report(
    root_label: str,
    findings: Sequence[Finding] = (),
    analyzers: Sequence[AnalyzerStatus] = (),
) -> str:
    """Every finding with its complete evidence list, kept apart from report.md."""
    lines = [
        "# CodeSpyglass findings: complete evidence",
        "",
        f"- Project: {_inline_code(root_label)}",
        f"- Findings: {len(findings):,}",
        f"- Evidence records: {sum(len(finding.evidence) for finding in findings):,}",
        "",
        (
            "[Back to the summary report](report.md). [results.json](results.json) holds the same "
            "evidence as structured data."
        ),
        "",
    ]
    if findings:
        lines.extend(_finding_lines(findings, None))
    else:
        lines.append("No findings were produced by the enabled analyzers.")
    unfinished = [analyzer for analyzer in analyzers if analyzer.status in {"partial", "failed"}]
    if unfinished:
        # A finding an analyzer could not produce is named here, not silently left out.
        lines.extend(["", "## Analyzers with incomplete results", ""])
        lines.extend(
            f"- {_inline_code(analyzer.name)} ({analyzer.status}): "
            + _prose(
                analyzer.message or "Review the check scope and complete the missing evidence."
            )
            for analyzer in unfinished
        )
    return "\n".join(lines) + "\n"


def render_report(
    root_label: str,
    items: Sequence[FileInventory],
    limitations: Sequence[str] = (),
    findings: Sequence[Finding] = (),
    dependencies: Sequence[Dependency] = (),
    vulnerabilities: Sequence[Vulnerability] = (),
    advisory_exceptions: Mapping[str, Any] | None = None,
    analyzers: Sequence[AnalyzerStatus] = (),
    package_licenses: Sequence[PackageLicense] = (),
    declared_package_licenses: Sequence[DeclaredPackageLicense] = (),
    scope: ScanScope | None = None,
    application_layers: Sequence[LayerClassification] | None = None,
    language_analysis: Sequence[SourceAnalysis] = (),
    priority_assessments: Sequence[PriorityAssessment] | None = None,
    project_structure: dict[str, Any] | None = None,
    repository_activity: dict[str, Any] | None = None,
    composition_graph: dict[str, Any] | None = None,
    developer_activity: dict[str, Any] | None = None,
    external_tool_runs: Sequence[dict[str, Any]] = (),
    run_contact: RunContact | None = None,
    dependency_usage: Mapping[str, Any] | None = None,
    work_mix_estimate: Mapping[str, Any] | None = None,
    insights: Mapping[str, Any] | None = None,
    secrets_crypto: Mapping[str, Any] | None = None,
    vendored_candidates: Sequence[Mapping[str, Any]] = (),
    ai_readiness: Mapping[str, Any] | None = None,
    folder_selection: Mapping[str, Any] | None = None,
    ai_attribution: Mapping[str, Any] | None = None,
) -> str:
    if project_structure is None:
        project_structure = build_project_composition(
            items, language_analysis=language_analysis, root_label=root_label
        )
    scan_scope = scope or ScanScope()
    if priority_assessments is None:
        priority_assessments = build_priority_assessments(
            items=items,
            findings=findings,
            analyzers=analyzers,
            dependencies=dependencies,
            vulnerabilities=vulnerabilities,
            package_licenses=package_licenses,
            declared_package_licenses=declared_package_licenses,
            language_analysis=language_analysis,
            secrets_crypto=secrets_crypto,
        )
    language_counts = Counter(item.language for item in items)
    loc_total = sum(item.loc for item in items)
    binary_count = sum(item.is_binary for item in items)
    contact_lines = (
        [
            f"- Run contact: {_prose(run_contact.name)}",
            f"- Contact email: [{_prose(run_contact.email)}]({mailto_href(run_contact.email)})",
            *([f"- Contact phone: {_prose(run_contact.phone)}"] if run_contact.phone else []),
        ]
        if run_contact is not None
        else []
    )
    lines = [
        "# CodeSpyglass report",
        "",
        f"- Project: {_inline_code(root_label)}",
        *contact_lines,
        f"- Files inventoried: {len(items)}",
        f"- Nonblank physical lines (LOC): {_table_cell(format_kloc(loc_total))}",
        f"- Binary files excluded from line counts: {binary_count}",
        "",
        "[Browse complete evidence, filter records, or load saved scan JSON](evidence.html).",
        "[Every finding with its complete evidence list](findings.md).",
        _prose(LINE_UNITS_NOTE),
        "",
    ]
    # The brief opens report.md as it opens report.html (#30); its priority anchors use the
    # HTML scheme, so map them to this file's metric anchors.
    local_anchors = {
        priority_anchor(item.metric_id): _priority_anchor(item.metric_id)
        for item in priority_assessments
    }
    lines.extend(render_markdown_brief(insights, local_anchors))
    lines.extend(_composition_sections(project_structure))
    # Same rule as build_remediation_plan: fixture and archived criticals get no plan page.
    if any(
        str(row.severity).upper() == "CRITICAL" and not row.non_production
        for row in vulnerabilities
    ):
        lines.extend(
            [
                "",
                "## Action plan",
                "",
                "[Open the app-by-app action plan](remediation.html). Review exposure and possible false matches before treating every critical match as a production incident.",
                "",
            ]
        )
    if external_tool_runs:
        lines.extend(
            [
                "### Optional open-source checks",
                "",
                "Upstream evidence is separate from CodeSpyglass ratings. Original tool rules/severities are preserved; skipped or incomplete runs are not clean results.",
                "",
                "| Tool | Version | Status | Findings |",
                "|---|---|---|---:|",
            ]
        )
        for run in external_tool_runs:
            lines.append(
                f"| {_table_cell(str(run.get('label') or run.get('tool_id', 'Tool')))} | {_table_cell(str(run.get('version') or 'Not measured'))} | {_table_cell(str(run.get('status', 'unavailable')))} | {len(run.get('findings', []))} |"
            )
        limited = [
            str(run["coverage_limitation"])
            for run in external_tool_runs
            if isinstance(run.get("coverage_limitation"), str)
        ]
        if limited:
            lines.append("")
            lines.extend(f"> **Limitation:** {_table_cell(text)}" for text in limited)
        lines.extend(
            [
                "",
                "Open report.html for safe finding previews, tool coverage and next steps. Complete normalized records are in results.json under external_tool_runs.",
                "",
            ]
        )
        lines.extend(render_sonarqube_markdown(sonarqube_block(external_tool_runs)))
    if developer_activity is not None:
        lines.extend(
            [
                "### Developer contribution evidence",
                "",
                "Generic labels are consistent across products within this report. Commit and changed-area activity can help identify familiarity; it does not measure time spent, productivity, verified expertise or ownership. Git author attribution uses UTC committer dates. Decoder identities are exported separately, never embedded here.",
                "",
                f"Collection status: {_prose(str(developer_activity.get('status', 'unavailable')))}.",
                "",
                "| Developer | Commits | Repositories | File-change entries | First observed | Last observed |",
                "|---|---:|---:|---:|---|---|",
            ]
        )
        for developer in developer_activity.get("developers", []):
            lines.append(
                f"| {_table_cell(str(developer.get('label', developer.get('id', 'Unknown'))))} | {developer.get('commits', 0)} | {developer.get('repository_count', 0)} | {developer.get('file_change_entries', 0)} | {_table_cell(str(developer.get('first_commit_at') or 'Not supplied'))} | {_table_cell(str(developer.get('last_commit_at') or 'Not supplied'))} |"
            )
        lines.extend(
            [
                "",
                "Open report.html for product/developer filters, monthly commit charts, repository bars and complete changed-area tables. Full structured evidence is retained in results.json under developer_activity. Area commit counts overlap when a commit touches several areas; repeated file changes are not unique files.",
                "",
            ]
        )
        lines.extend(
            f"- {_prose(str(value))}" for value in developer_activity.get("limitations", [])
        )
        lines.append("")
        lines.extend(render_rework_markdown(developer_activity.get("rework")))
    lines.extend(render_ai_attribution_markdown(ai_attribution))
    if composition_graph is not None:
        graph_coverage = composition_graph.get("coverage", {})
        lines.extend(
            [
                "### Functional code map",
                "",
                (
                    "Open report.html for the interactive D3 map and accessible node table. "
                    "Each node is a source file/module; diameter follows nonblank LOC with a "
                    "32-pixel base diameter floor. A force-directed application overview fits "
                    "the graph into the window; zoom in or select from the file tree for detail. "
                    "Switch to the Mekko chart for application and file shares of mapped LOC. "
                    "Select a module for its inferred role, LOC "
                    "and incoming/outgoing calls. "
                    "Thicker links mean more resolved static call sites, not runtime traffic."
                ),
                f"- Map status: {_table_cell(str(composition_graph.get('status', 'unavailable')))}",
                f"- Source-file nodes: {len(composition_graph.get('nodes', []))}",
                f"- Directed call links: {len(composition_graph.get('links', []))}",
                f"- Resolved / observed call sites: {graph_coverage.get('resolved_call_sites', 0)} / {graph_coverage.get('observed_call_sites', 0)}",
                "- Complete nodes, links, coverage and limitations: composition_graph in results.json.",
                "",
            ]
        )
    lines.extend(["## 2. Analysis", ""])
    priority_lines = _priority_sections(priority_assessments)
    divider = priority_lines.index("## Metric actions and five-level criteria")
    lines.extend(priority_lines[:divider])
    lines.extend(_language_metric_sections(project_structure))
    lines.extend(_activity_sections(repository_activity))
    lines.extend(work_estimate_markdown(work_mix_estimate))
    lines.extend(_missing_sections(priority_assessments, analyzers, repository_activity))
    lines.extend(["## Supporting metric definitions and evidence", ""])
    lines.extend(priority_lines[divider:])
    lines.extend(
        [
            "## Scan scope",
            "",
            f"- Analysis profile: {scan_scope.analysis_profile}",
            f"- Include hidden files: {'yes' if scan_scope.include_hidden else 'no'}",
            *(
                [
                    "- Hidden CI configuration admitted by convention: "
                    f"{scan_scope.conventional_ci_files_admitted} file(s)"
                    + (
                        f", {scan_scope.conventional_ci_files_excluded} more excluded by user patterns"
                        if scan_scope.conventional_ci_files_excluded
                        else ""
                    )
                    + "; paths: "
                    + ", ".join(_inline_code(path) for path in scan_scope.conventional_ci_paths)
                ]
                if scan_scope.conventional_ci_paths
                else []
            ),
            f"- Follow symlinks: {'yes' if scan_scope.follow_symlinks else 'no'}",
            f"- Git history window: since={scan_scope.history_since or 'unbounded'}, until={scan_scope.history_until or 'unbounded'}",
            "- SQL dialect: "
            + scope_dialect_text(
                scan_scope.sql_dialect,
                scan_scope.sql_dialect_basis,
                scan_scope.sql_dialect_evidence,
                scan_scope.sql_dialect_candidates,
            )
            + "; per-path overrides: "
            + (
                ", ".join(
                    _inline_code(pattern + "=" + dialect)
                    for pattern, dialect in scan_scope.sql_dialect_overrides
                )
                or "none"
            ),
            f"- Ambiguous C/C++ .h header selection: {scan_scope.c_header_language or 'unselected'}",
            "- User exclude patterns: "
            + (
                ", ".join(_inline_code(pattern) for pattern in scan_scope.exclude_patterns)
                if scan_scope.exclude_patterns
                else "none"
            ),
            "- Declared vendored folders (third-party for code metrics, still checked for advisories): "
            + (
                ", ".join(_inline_code(pattern) for pattern in scan_scope.vendored_patterns)
                if scan_scope.vendored_patterns
                else "none"
            ),
            "- CodeSpyglass output excluded from scan inputs: "
            + (
                ", ".join(_inline_code(path) for path in scan_scope.excluded_output_paths)
                if scan_scope.excluded_output_paths
                else "no output paths overlap the project root"
            ),
            "- In-root developer mapping path excluded from scan inputs: "
            + (
                "yes (path omitted)"
                if scan_scope.identity_mapping_file_excluded
                else "not applicable (no in-root mapping path)"
            ),
            "- Default ignored directories: "
            + (
                ", ".join(_inline_code(name) for name in scan_scope.default_ignored_directories)
                if scan_scope.default_ignored_directories
                else "none"
            ),
            "",
            *folder_selection_markdown(folder_selection),
            "## Language inventory",
            "",
            (
                "Language pack analysis counts extension-detected packs; infrastructure packs "
                "detected by path or content are reported under Language pack metrics."
            ),
            "",
            "| Language | Files | LOC | Language pack analysis |",
            "|---|---:|---:|---|",
        ]
    )
    for language, count in sorted(language_counts.items(), key=lambda pair: pair[0].casefold()):
        language_items = [item for item in items if item.language == language]
        language_loc = sum(item.loc for item in language_items)
        lines.append(
            f"| {_table_cell(language)} | {count} | {_table_cell(format_kloc(language_loc))} "
            f"| {_pack_analysis(language, language_items, scan_scope.c_header_language)} |"
        )
    if language_analysis:
        lines.extend(
            [
                "",
                "## Language pack metrics",
                "",
                LIMITATIONS,
                "",
                "Parsed/total counts refer to in-scope source files. Unavailable values are unknown.",
                "These raw totals include generated and third-party files; project-code priorities above exclude those artifacts.",
                "",
                "| Language | Status | Parsed/total | Functions | Hotspots | Security candidates |",
                "|---|---|---:|---:|---:|---:|",
            ]
        )
        for row in summaries(language_analysis):
            lines.append(
                f"| {row['name']} | {row['status']} | {row['files_analyzed']}/{row['files_total']} | "
                f"{summary_value(row, 'functions')} | "
                f"{summary_value(row, 'hotspots')} | "
                f"{summary_value(row, 'security_candidates')} |"
            )
        lines.extend(
            ["", "Per-file/function values, parser versions and rule IDs are in results.json."]
        )
        lines.extend(
            [
                "",
                "## Capability profile measurements",
                "",
                "Counts sum measured values; callable complexity/length/nesting use maxima. Partial values cover measured subsets only.",
                "",
                "| Pack | Profile | Metric | State | Value | Aggregation | Measured/applicable files |",
                "|---|---|---|---|---:|---|---:|",
            ]
        )
        for row in summaries(language_analysis):
            if not row["files_total"]:
                continue
            for metric in row["metrics"]:
                lines.append(
                    f"| {row['name']} | {row['metric_profile']} | {metric['metric_id']} | "
                    f"{metric['status']} | {_table_cell(format_kloc(metric['value'])) if metric['unit'] == 'lines' else metric['value'] if metric['value'] is not None else 'unavailable'} | "
                    f"{metric['aggregation']} | {metric['files_measured']}/{metric['files_applicable']} |"
                )
    if application_layers is not None:
        lines.extend(["", "## Application layer context", ""])
        layer_summary = application_layer_summary(list(items), list(application_layers))
        classified_count = sum(
            value["files"] for layer, value in layer_summary.items() if layer != "unknown"
        )
        lines.append(
            f"Classified **{classified_count}/{len(items)}** inventoried files; "
            "the denominator includes files of all types. Path and extension rules are heuristics."
        )
        lines.extend(["", "| Layer | Files | LOC |", "|---|---:|---:|"])
        for layer, values in layer_summary.items():
            lines.append(
                f"| {_table_cell(layer)} | {values['files']} | {_table_cell(format_kloc(values['loc']))} |"
            )
    lines.extend(
        render_vendored_candidates_markdown(
            vendored_candidates, scan_scope.folder_decisions, cell=_table_cell
        )
    )
    lines.extend(
        render_secrets_crypto_markdown(secrets_crypto, cell=_table_cell, code=_inline_code)
    )
    lines.extend(render_ai_readiness_markdown(ai_readiness, cell=_table_cell))
    lines.extend(["", "## Findings", ""])
    if findings:
        lines.extend(
            [
                (
                    f"Each finding lists at most its first {MAX_MARKDOWN_EXAMPLES} evidence records, "
                    "in the order the HTML report shows them. "
                    "[findings.md](findings.md) lists every evidence record; "
                    "[results.json](results.json) holds the structured data."
                ),
                "",
            ]
        )
        lines.extend(_finding_lines(findings, MAX_MARKDOWN_EXAMPLES))
    else:
        lines.append("No findings were produced by the enabled analyzers.")
    lines.extend(
        render_vendored_trees_markdown(
            (project_structure or {}).get("vendored_trees"), cell=_table_cell
        )
    )
    from codespyglass.renderers.vendored_assessment import render_vendored_assessment_markdown

    lines.extend(
        render_vendored_assessment_markdown(
            insights, (project_structure or {}).get("vendored_trees"), cell=_table_cell
        )
    )
    lines.extend(["", "## Dependency inventory", ""])
    if dependencies:
        lines.extend(["| Ecosystem | Packages |", "|---|---:|"])
        ecosystem_counts = Counter(dependency.ecosystem for dependency in dependencies)
        lines.extend(
            f"| {_table_cell(ecosystem)} | {count} |"
            for ecosystem, count in sorted(ecosystem_counts.items())
        )
        lines.append("")
        lines.append(
            "CodeSpyglass extracted these dependency records locally from supported manifests."
        )
    else:
        lines.append("No dependencies were extracted from supported manifests.")
    lines.extend(["", "## Known vulnerability results", ""])
    vendored_count = sum(item.vendored for item in vulnerabilities)
    if vendored_count:
        lines.extend(
            [
                (
                    f"{len(vulnerabilities) - vendored_count:,} first-party match(es) and "
                    f"{vendored_count:,} match(es) in vendored code (lockfiles in folders declared "
                    "with `--vendored` or conventional third-party folders), all included in the "
                    'totals. Vendored matches are listed last and marked "in vendored code"; '
                    "update or replace the upstream copy rather than editing it."
                ),
                "",
            ]
        )
    non_production_count = sum(item.non_production for item in vulnerabilities)
    if non_production_count:
        lines.extend(
            [
                (
                    f"{non_production_count:,} match(es) come from lockfiles in test-fixture or "
                    "archived folders (`fixtures/`, `testdata/`, `archived/` and similar names; a "
                    "folder-name heuristic). They are listed last and marked, but do not count "
                    "toward the Dependencies grade."
                ),
                "",
            ]
        )
    if vulnerabilities:
        lines.extend(
            [
                "| Advisory | CVE overview | Package | Version | What is wrong | Affected range(s) | Severity | Fixed release | Advisory updated | Source |",
                "|---|---|---|---|---|---|---|---|---|---|",
            ]
        )
        # Vendored-copy advisories follow the team's own, as in report.html.
        ordered_vulnerabilities = sorted(
            vulnerabilities,
            key=lambda value: (
                value.non_production,
                value.vendored,
                vulnerability_sort_key(value),
            ),
        )
        for item in ordered_vulnerabilities[:MAX_MARKDOWN_TABLE_ROWS]:
            advisory = (
                f"[{_table_cell(item.advisory_id)}]({item.advisory_url})"
                if item.advisory_url
                else _table_cell(item.advisory_id)
            )
            cves = (
                "; ".join(f"[{overview.id}]({overview.url})" for overview in item.cve_overviews)
                or "No CVE ID supplied; review the advisory."
            )
            fixed = _table_cell(
                fix_text(item.fix_status, item.fixed_version, item.bump_kind, item.fixed_versions)
                + f"; {relation_text(item.direct)}"
            )
            affected = _table_cell("; ".join(item.affected_ranges) or "Not provided")
            source = _table_cell(
                (item.source_path or "Not provided")
                + (" (in vendored code)" if item.vendored else "")
                + (f" ({item.origin}, not graded)" if item.non_production else "")
                + (
                    f"; origin: {origin_text(item.code_origin, item.code_origin_reason)}"
                    if item.source_path and item.code_origin != "team"
                    else ""
                )
            )
            lines.append(
                f"| {advisory} | {cves} | {_table_cell(item.ecosystem + ':' + item.package)} | "
                f"{_table_cell(item.version)} | {_table_cell(item.summary or 'No description supplied; open the advisory overview.')} | "
                f"{affected} | {_table_cell(item.severity or 'Not provided')} | "
                f"{fixed} | {_table_cell(item.modified or 'Not provided')} | {source} |"
            )
        lines.append("")
        if len(ordered_vulnerabilities) > MAX_MARKDOWN_TABLE_ROWS:
            lines.extend(
                [
                    (
                        f"The {MAX_MARKDOWN_TABLE_ROWS} most severe of "
                        f"{len(ordered_vulnerabilities):,} advisory matches are listed; "
                        "[evidence.html](evidence.html) and [results.json](results.json) "
                        "(vulnerabilities) hold every match."
                    ),
                    "",
                ]
            )
        lines.extend(ready_markdown(dependency_usage))
        lines.extend(_responsible_lines(dependency_usage))
    else:
        lines.append(
            "No vulnerability results are available; see analyzer status for whether scanning was disabled or incomplete."
            if not accepted_count(advisory_exceptions)
            else "No open advisory matches; every match is accepted (recorded)."
        )
    lines.extend(exceptions_markdown(advisory_exceptions))
    lines.extend(["", "## Analyzer status", "", "| Analyzer | Status | Details |", "|---|---|---|"])
    for analyzer in analyzers:
        detail = _table_cell(analyzer.message or "")
        lines.append(
            f"| {_table_cell(analyzer.name)} | {_table_cell(analyzer.status)} | {detail} |"
        )
    lines.extend(["", "## Dependency license evidence", ""])
    if declared_package_licenses:
        lines.extend(
            [
                "### Manifest declarations",
                "",
                "| Ecosystem | Package | Version | Declared license | Source | Confidence |",
                "|---|---|---|---|---|---|",
            ]
        )
        for declaration in declared_package_licenses[:MAX_MARKDOWN_TABLE_ROWS]:
            lines.append(
                f"| {_table_cell(declaration.ecosystem)} | {_table_cell(declaration.package)} | "
                f"{_table_cell(declaration.version or 'Not specified')} | "
                f"{_table_cell(declaration.license)} | {_table_cell(declaration.source_path)} | "
                f"{_table_cell(declaration.confidence)} |"
            )
        lines.append("")
        lines.extend(
            _more_rows(
                len(declared_package_licenses),
                "manifest declarations",
                "declared\\_package\\_licenses",
            )
        )
        lines.append(
            "Manifest declarations are reported as supplied; they are not independently verified or treated as legal conclusions."
        )
    if package_licenses:
        lines.extend(
            [
                "### Online registry metadata",
                "",
                "| Package | Version | License(s) | Source path | Provenance | Confidence |",
                "|---|---|---|---|---|---|",
            ]
        )
        for package_license in package_licenses[:MAX_MARKDOWN_TABLE_ROWS]:
            source_path = _table_cell(package_license.source_path or "Not provided")
            licenses = _table_cell(", ".join(package_license.licenses) or "Unknown")
            lines.append(
                f"| {_table_cell(package_license.ecosystem + ':' + package_license.package)} | "
                f"{_table_cell(package_license.version)} | {licenses} | {source_path} | "
                f"{_table_cell(package_license.source)} | {_table_cell(package_license.confidence)} |"
            )
            if package_license.violations:
                lines.append(
                    f"| **Reported allowlist violation(s)** |  | "
                    f"{_table_cell(', '.join(package_license.violations))} |  | "
                    f"OSV-Scanner | {package_license.confidence} |"
                )
        lines.append("")
        lines.extend(
            _more_rows(len(package_licenses), "registry license records", "package\\_licenses")
        )
        lines.append(
            "License identifiers are evidence for human/legal review, not a legal risk determination."
        )
    else:
        license_status = next(
            (item.status for item in analyzers if item.name == "package_license_lookup"),
            "not recorded",
        )
        lines.append(
            "No package license lookup records are available; "
            f"lookup status: {license_status}. See analyzer status to distinguish a completed lookup "
            "with no records from a skipped or incomplete lookup."
        )
    lines.extend(["", "## Project license files", ""])
    project_license_findings = [finding for finding in findings if finding.category == "licensing"]
    if project_license_findings:
        for finding in project_license_findings:
            lines.append(
                f"- **{_prose(finding.title)}:** {_prose(format_line_prose(finding.summary))}"
            )
            if finding.evidence:
                more = len(finding.evidence) - MAX_MARKDOWN_EXAMPLES
                lines.append(
                    "  - Files: "
                    + ", ".join(
                        _table_cell(evidence.path or evidence.detail or "Unknown")
                        for evidence in finding.evidence[:MAX_MARKDOWN_EXAMPLES]
                    )
                    + (f" and {more:,} more (see [findings.md](findings.md))" if more > 0 else "")
                )
    else:
        lines.append("No project license file assessment was produced.")
    lines.append(
        "Presence only; CodeSpyglass does not interpret the terms or make a legal conclusion."
    )
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {_prose(limitation)}" for limitation in limitations)
    if not limitations:
        lines.append(
            "- Findings are heuristic indicators and should be reviewed with project context."
        )
    return "\n".join(lines) + "\n"
