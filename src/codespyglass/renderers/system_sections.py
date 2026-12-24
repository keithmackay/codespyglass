"""Plain-language system composition, language metrics and missing evidence."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence
from typing import Any

from codespyglass.file_classification import counts_as_team_code
from codespyglass.languages.runner import SourceAnalysis
from codespyglass.models import AnalyzerStatus
from codespyglass.priorities import PRIORITY_LABELS, PriorityAssessment
from codespyglass.renderers.composition_formats import (
    FORMAT_GROUPING_DESCRIPTION,
    group_composition_formats,
)
from codespyglass.renderers.composition_graph import render_composition_graph
from codespyglass.renderers.line_units import LINE_UNITS_NOTE, format_kloc

MAX_SECTION_ROWS = 30

SYSTEM_STYLE = """
.sys-section{margin:1rem 0 1.4rem}.sys-section h2{margin:.35rem 0;font-size:1.55rem}
.sys-section h3{font-size:1.05rem;margin:.5rem 0}.sys-section p{margin:.45rem 0}
.sys-kpis{display:flex;flex-wrap:wrap;gap:.55rem;margin:.7rem 0}.sys-kpi{background:#fff;border:1px solid var(--line);border-radius:7px;padding:.45rem .7rem;font-size:.83rem;color:#34485b}.sys-kpi strong{font-size:1.1rem;color:#10283f}
.sys-grid{display:grid;grid-template-columns:minmax(0,.85fr) minmax(0,1.4fr);gap:.8rem}
.sys-panel{padding:.75rem;background:#fff;border:1px solid var(--line);border-radius:8px;min-width:0}
.sys-table{min-width:0;width:100%;table-layout:fixed;font-size:.82rem}.sys-table th,.sys-table td{padding:.4rem .45rem;overflow-wrap:anywhere}
.sys-table caption{text-align:left;font-weight:750;font-size:.95rem;padding:.4rem;color:#10283f}
.sys-scroll{overflow:auto;max-width:100%;border:1px solid var(--line);border-radius:7px;background:#fff}.sys-scroll:focus-visible{outline:3px solid #f1a82b;outline-offset:3px}
.sys-language{font-weight:650}.sys-small{font-size:.8rem;color:#526579}.sys-number{font-variant-numeric:tabular-nums}
.sys-section details{margin:.55rem 0!important;padding-top:.45rem!important}.sys-section summary{font-size:.9rem}
.sys-language-table{min-width:800px}.sys-language-table th:first-child{width:125px}
.sys-metric-value{display:block;margin-bottom:.2rem;font-weight:650}.sys-metric-badge{display:inline-block;font-size:.72rem;font-weight:750;line-height:1.25;padding:.2rem .35rem;border-radius:4px}
.sys-gap{padding:.65rem .8rem;border:1px solid #cbd5e1;border-left:4px solid #94a3b8;border-radius:6px;background:#fff;margin:.5rem 0}.sys-gap h3{margin:.1rem 0 .3rem}.sys-gap p{font-size:.9rem}
.sys-gap-list{padding-left:1.2rem}.sys-gap-list li{margin:.4rem 0;overflow-wrap:anywhere}.sys-context{border-left:3px solid #075985;padding:.5rem .75rem;background:#eff6ff;font-size:.9rem}
@media(max-width:850px){.sys-grid{grid-template-columns:1fr}.sys-language-table{min-width:740px}.sys-section h2{font-size:1.35rem}.sys-panel{padding:.55rem}.sys-table{font-size:.78rem}}
"""


def _number(value: Any) -> str:
    return f"{value:,}" if isinstance(value, int | float) and not isinstance(value, bool) else "—"


def _percentage(value: Any) -> str:
    return f"{value:.1f}%" if isinstance(value, int | float) else "—"


def _language(value: Any) -> str:
    return "Unrecognized file format" if value == "unknown" else str(value)


def _table_start(
    label: str,
    headings: Sequence[str],
    e: Callable[[object], str],
    *,
    wide: bool = False,
    sort_types: Sequence[str] = (),
    default_sort: int = 0,
) -> str:
    sortable = bool(sort_types)
    attributes = f' data-sortable data-default-sort="{default_sort}"' if sortable else ""
    header_cells = []
    for index, heading in enumerate(headings):
        if not sortable:
            header_cells.append(f'<th scope="col">{e(heading)}</th>')
            continue
        current = index == default_sort
        state = "descending" if current else "none"
        indicator = "▼" if current else "↕"
        header_cells.append(
            f'<th scope="col" data-sort-type="{e(sort_types[index])}" aria-sort="{state}">'
            f'<button type="button" class="sys-sort-button" disabled aria-label="{e(heading)}, sort ascending">'
            f'{e(heading)} <span class="sys-sort-indicator" aria-hidden="true">{indicator}</span></button></th>'
        )
    return (
        f'<div class="sys-scroll" role="group" aria-label="{e(label)}" tabindex="0">'
        f'<table class="sys-table{" sys-language-table" if wide else ""}"{attributes}><caption>{e(label)}</caption>'
        "<thead><tr>" + "".join(header_cells) + "</tr></thead><tbody>"
    )


def _numeric_cell(
    value: Any, e: Callable[[object], str], *, percentage: bool = False, lines: bool = False
) -> str:
    raw = value if isinstance(value, int | float) and not isinstance(value, bool) else ""
    shown = _percentage(value) if percentage else format_kloc(value) if lines else _number(value)
    return f'<td data-sort-value="{e(raw)}">{e(shown)}</td>'


def _loc_descending(rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        rows,
        key=lambda row: (
            not isinstance(row.get("loc"), int | float),
            -row["loc"] if isinstance(row.get("loc"), int | float) else 0,
        ),
    )


def _browser(label: str, e: Callable[[object], str], section: str = "other", **filters: str) -> str:
    attributes = "".join(f' data-explorer-{key}="{e(value)}"' for key, value in filters.items())
    return f'<a href="#evidence-explorer" data-explorer-section="{e(section)}"{attributes}>{e(label)}</a>'


def _category_table(
    scope: dict[str, Any], e: Callable[[object], str], *, project: str | None = None
) -> str:
    categories = scope.get("categories")
    if not isinstance(categories, list):
        return '<p class="sys-small">File-purpose classification was not supplied in this saved composition. Rerun CodeSpyglass to separate source code, metadata, documentation and unknown files.</p>'
    out = [
        _table_start(
            "File purposes / origins" if project is None else "File purposes in this scope",
            ("File purpose / origin", "Files", "Nonblank lines", "% of scope"),
            e,
            sort_types=("text", "number", "number", "number"),
            default_sort=2,
        )
    ]
    for row in _loc_descending(categories)[:MAX_SECTION_ROWS]:
        filters = {"category": str(row.get("category", ""))}
        if project is not None:
            filters["project"] = project
        label = _browser(
            str(row.get("label", row.get("category", "Category"))), e, "inventory", **filters
        )
        out.append(
            f'<tr><th scope="row">{label}</th>'
            + _numeric_cell(row.get("files"), e)
            + _numeric_cell(row.get("loc"), e, lines=True)
            + _numeric_cell(row.get("percentage"), e, percentage=True)
            + "</tr>"
        )
    if not categories:
        out.append('<tr><td colspan="4">No inventoried files in this scope.</td></tr>')
    out.append("</tbody></table></div>")
    filters = {"project": project} if project is not None else {}
    out.append(
        '<p class="sys-small">'
        + _browser("Inspect all files, largest first", e, "inventory", **filters)
        + ". Categories describe file purpose or origin, not analyzer support or a quality grade.</p>"
    )
    return "\n".join(out)


def _format_table(
    scope: dict[str, Any],
    e: Callable[[object], str],
    *,
    system_loc: int,
    project: bool = False,
    system_rows: Sequence[dict[str, Any]] | None = None,
) -> str:
    grouped = group_composition_formats(
        scope.get("languages", []),
        system_loc=system_loc,
        scope_loc=scope.get("loc", 0),
        system_rows=system_rows,
    )
    label = "Languages / file formats" + (
        " in " + str(scope.get("name", "scope")) if project else ""
    )
    headings = (
        ("Language / format", "Files", "Lines", "% of scope", "% of system")
        if project
        else ("Language / file format", "Nonblank lines", "% of system")
    )

    def table(rows: Sequence[dict[str, Any]], caption: str) -> str:
        out = [
            _table_start(
                caption,
                headings,
                e,
                sort_types=("text", "number", "number", "number", "number")
                if project
                else ("text", "number", "number"),
                default_sort=2 if project else 1,
            )
        ]
        for row in _loc_descending(rows):
            cells = [f'<th scope="row">{e(_language(row.get("language")))}</th>']
            if project:
                cells.append(_numeric_cell(row.get("files"), e))
            cells.append(_numeric_cell(row.get("loc"), e, lines=True))
            if project:
                cells.append(_numeric_cell(row.get("percentage"), e, percentage=True))
            cells.append(_numeric_cell(row.get("percentage_of_system"), e, percentage=True))
            out.append("<tr>" + "".join(cells) + "</tr>")
        if not rows:
            out.append(
                f'<tr><td colspan="{len(headings)}">No inventoried language rows were supplied.</td></tr>'
            )
        return "\n".join([*out, "</tbody></table></div>"])

    visible = [*grouped.primary, *([grouped.aggregate] if grouped.aggregate else [])]
    out = [table(visible, label)]
    if grouped.other:
        count = len(grouped.other)
        out.extend(
            [
                '<details class="sys-other-formats">',
                f"<summary>Show Other breakdown ({count} {'format' if count == 1 else 'formats'})</summary>",
                table(
                    grouped.other,
                    "Other formats" + (" in " + str(scope.get("name", "scope")) if project else ""),
                ),
                "</details>",
            ]
        )
    return "\n".join(out)


def render_system_overview(
    project_structure: dict[str, Any],
    repository_activity: dict[str, Any] | None,
    *,
    escape: Callable[[object], str],
    composition_graph: dict[str, Any] | None = None,
) -> str:
    """Describe size and composition before ratings, without grading code volume."""
    e = escape
    projects = project_structure.get("projects", [])
    applications = [project for project in projects if project.get("path") != "."]
    languages = project_structure.get("languages", [])
    format_groups = group_composition_formats(languages, system_loc=project_structure.get("loc", 0))
    ordered_projects = _loc_descending(projects)[:MAX_SECTION_ROWS]
    repositories = (repository_activity or {}).get("repositories", [])
    out = [
        '<section class="sys-section" id="what-it-is" aria-labelledby="what-it-is-heading">',
        '<h2 id="what-it-is-heading">1. Composition</h2>',
        f'<p class="sys-small">{e(LINE_UNITS_NOTE)}</p>',
        '<div class="sys-kpis">',
        f'<span class="sys-kpi"><strong>{_number(project_structure.get("files"))}</strong> files</span>',
        f'<span class="sys-kpi"><strong>{e(format_kloc(project_structure.get("loc")))}</strong> nonblank lines</span>',
        f'<span class="sys-kpi"><strong>{e(format_kloc(project_structure.get("source_loc")))}</strong> classified source-code lines</span>',
        f'<span class="sys-kpi"><strong>{len(applications) if applications else 1}</strong> application / project scopes</span>',
        f'<span class="sys-kpi"><strong>{len(format_groups.primary)}</strong> primary languages / file formats, <strong>{len(format_groups.other)}</strong> other</span>',
        f'<span class="sys-kpi"><strong>{len(repositories)}</strong> repositories reviewed</span>',
        '</div><div class="sys-panel">',
        _category_table(project_structure, e),
        '<p class="sys-small">All-file LOC reconciles with inventory. Classified source-code LOC excludes configuration/data, dependency metadata, documentation, generated or third-party files, assets and unknowns. File classification does not establish parsed coverage; inspect language checks in Analysis.</p>',
        '</div><div class="sys-grid"><div class="sys-panel">',
        f'<p class="sys-small">{e(FORMAT_GROUPING_DESCRIPTION)}</p>',
        _format_table(project_structure, e, system_loc=project_structure.get("loc", 0)),
    ]
    out.extend(
        [
            '<p class="sys-small">Percentages use all inventoried nonblank text lines, including configuration, documentation and generated files. Binary files and recognized ML tokenizer tables add no lines.</p>',
            '</div><div class="sys-panel">',
            _table_start(
                "Composition by application / project",
                ("Scope", "Lines / % of system", "Languages / formats: lines (% of scope)"),
                e,
                sort_types=("text", "number", "text"),
                default_sort=1,
            ),
        ]
    )
    for project in ordered_projects:
        grouped = group_composition_formats(
            project.get("languages", []),
            system_loc=project_structure.get("loc", 0),
            scope_loc=project.get("loc", 0),
            system_rows=languages,
        )
        visible = [*grouped.primary, *([grouped.aggregate] if grouped.aggregate else [])]
        language_parts = [
            f"{_language(row.get('language'))}: {format_kloc(row.get('loc'))} ({_percentage(row.get('percentage'))})"
            for row in visible[:3]
        ]
        remaining = len(visible) - len(language_parts)
        if remaining:
            language_parts.append(f"+{remaining} more; expand below")
        out.append(
            f'<tr><th scope="row">{e(project.get("name", project.get("path", "Scope")))}</th><td data-sort-value="{e(project.get("loc") if isinstance(project.get("loc"), int | float) else "")}">{e(format_kloc(project.get("loc")))}<br>{_percentage(project.get("percentage_of_system"))}</td><td>{e(" · ".join(language_parts) or "No inventoried lines")}</td></tr>'
        )
    out.extend(
        [
            "</tbody></table></div>",
            "<details><summary>Application formats, file purposes and boundary details</summary>",
        ]
    )
    for project in ordered_projects:
        anchor = hashlib.sha256(
            str(project.get("id", "root")).encode("utf-8", errors="replace")
        ).hexdigest()[:12]
        out.extend(
            [
                f'<details id="system-project-{anchor}"><summary>{e(project.get("name", "Scope"))} · {_number(project.get("files"))} files</summary>',
                f'<p class="sys-small">Path: <code>{e(project.get("path", "."))}</code>. Boundary: {e(project.get("detection", "scan_root"))}.</p>',
                f'<p class="sys-small">All files: {e(format_kloc(project.get("loc")))} nonblank lines. Classified source code: {e(format_kloc(project.get("source_loc")))} lines.</p>',
                _category_table(project, e, project=str(project.get("id", "root"))),
                _format_table(
                    project,
                    e,
                    system_loc=project_structure.get("loc", 0),
                    project=True,
                    system_rows=languages,
                ),
            ]
        )
        out.extend(
            [
                _browser(
                    "Browse this scope’s files",
                    e,
                    "inventory",
                    project=str(project.get("id", "root")),
                ),
                "</details>",
            ]
        )
    if len(projects) > MAX_SECTION_ROWS:
        out.append(
            f'<p class="sys-small">Previews show up to {MAX_SECTION_ROWS} scopes. {_browser("Browse the complete composition", e, "other", search="project_structure")}</p>'
        )
    reports = project_structure.get("subproject_reports", [])
    if reports:
        out.append("<details><summary>Open separate project reports</summary><ul>")
        for report in reports[:MAX_SECTION_ROWS]:
            path = report.get("report_path", "")
            safe = (
                isinstance(path, str)
                and re.fullmatch(r"subprojects/[A-Za-z0-9_-]+/report\.html", path) is not None
            )
            label = e(report.get("name", report.get("id", "Project")))
            if safe and report.get("status") == "completed":
                out.append(f'<li><a href="{e(path)}">{label}</a></li>')
            else:
                out.append(
                    f"<li>{label}: {e(report.get('message') or report.get('status', 'Unavailable'))}</li>"
                )
        out.append("</ul></details>")
    out.extend(
        [
            "</details></div></div>",
            f'<p class="sys-small">{e(project_structure.get("boundaries", "Detected scopes describe checkout/package structure, not verified deployed applications."))}</p>',
            '<p class="sys-small">Counts reconcile across the system and its non-overlapping scopes. Percentages are rounded independently; a size count is descriptive.</p>',
            render_composition_graph(composition_graph, escape=e),
            "</section>",
        ]
    )
    return "\n".join(out)


def render_repository_activity(
    payload: dict[str, Any] | None, *, escape: Callable[[object], str]
) -> str:
    """Respect the selected activity display while retaining per-repository data."""
    if payload is None:
        return ""
    e = escape
    repositories = payload.get("repositories", [])
    aggregate = payload.get("aggregate")
    combined = payload.get("display_mode") == "aggregate"
    out = [
        '<section class="sys-section" id="repository-activity" aria-labelledby="repository-activity-heading">',
        '<h3 id="repository-activity-heading">Repository activity</h3>',
        f'<p class="sys-small">Read-only local history · UTC window {e(payload.get("since") or "unbounded")} to {e(payload.get("until") or "unbounded")}.</p>',
    ]
    if combined and isinstance(aggregate, dict):
        out.extend(
            [
                f'<p class="sys-context"><strong>{_number(aggregate.get("commit_records"))} observed repository-commit records</strong> across {_number(aggregate.get("repositories_measured"))}/{_number(aggregate.get("repositories_total"))} measured repositories.</p>',
                f'<p class="sys-small">{e(aggregate.get("basis", "Shared history may be counted more than once; author accounts are not added across repositories."))}</p>',
                "<details><summary>See each repository separately</summary>",
            ]
        )
    out.append(
        _table_start(
            "Activity by repository",
            ("Repository", "Observed commits", "Author accounts", "Latest commit", "Coverage"),
            e,
        )
    )
    for repository in repositories[:MAX_SECTION_ROWS]:
        reason = repository.get("reason") or (
            "Shallow history" if repository.get("shallow") else "Selected history window"
        )
        if repository.get("commit_limit_reached"):
            reason = str(reason) + "; commit cap reached"
        out.append(
            f'<tr><th scope="row">{e(repository.get("path", "."))}</th><td>{_number(repository.get("commits"))}</td><td>{_number(repository.get("author_accounts"))}</td><td>{e(repository.get("last_commit_at") or "Not supplied")}</td><td>{e(repository.get("status", "unknown"))}: {e(reason)}</td></tr>'
        )
    if not repositories:
        out.append(
            '<tr><td colspan="5">No applicable repository history was available in the selected scope.</td></tr>'
        )
    out.append("</tbody></table></div>")
    if combined and isinstance(aggregate, dict):
        out.append("</details>")
    if len(repositories) > MAX_SECTION_ROWS:
        out.append(
            f"<p>{_browser('Browse all repository activity records', e, 'other', search='repository_activity')}</p>"
        )
    out.append(
        '<p class="sys-small">Author accounts are not employees. These observations do not measure productivity or effective review.</p></section>'
    )
    return "\n".join(out)


def _score_cell(
    row: dict[str, Any], metric_id: str, key: str, e: Callable[[object], str], project: str | None
) -> str:
    assessment = next(
        (
            item
            for item in row.get("priority_assessments", [])
            if item.get("metric_id") == metric_id
        ),
        None,
    )
    value = format_kloc(row.get(key)) if key == "function_length_max" else _number(row.get(key))
    if row.get(key) is None:
        metric_key = {
            "branching_max": "complexity.cyclomatic.syntax",
            "function_length_max": "complexity.function.physical_lines",
            "nesting_max": "complexity.nesting.syntax",
            "project_security_candidates": "security.code.candidates",
        }.get(key)
        metric = next(
            (
                item
                for item in row.get("project_metrics", [])
                if item.get("metric_id") == metric_key
            ),
            None,
        )
        value = (
            "No project-source scope"
            if not row.get("project_files_total")
            else "Not applicable"
            if metric and metric.get("status") == "not_applicable"
            else "Unsupported"
            if metric and metric.get("status") == "unsupported"
            else "Needs evidence"
        )
    badge = ""
    if assessment and assessment.get("level") in PRIORITY_LABELS:
        level = assessment["level"]
        badge = f'<span class="sys-metric-badge priority-{level}">{level} · {e(PRIORITY_LABELS[level])}</span>'
    elif assessment and row.get(key) is not None:
        badge = '<span class="sys-metric-badge priority-unknown">Needs evidence</span>'
    filters = {"language": str(row.get("language", ""))}
    if project:
        filters["project"] = project
    if metric_id.startswith("maintainability."):
        section = "functions"
        filters["metric"] = metric_id
    else:
        section = "security"
        filters["infrastructure"] = (
            "true" if row.get("metric_profile") == "infrastructure-static-v1" else "false"
        )
    link = _browser(value, e, section, **filters) if row.get(key) is not None else e(value)
    return f'<td><span class="sys-metric-value">{link}</span>{badge}</td>'


def _language_table(
    rows: list[dict[str, Any]], e: Callable[[object], str], project: str | None = None
) -> str:
    out = [
        _table_start(
            "Project-source metrics by language",
            (
                "Language",
                "Functions",
                "Branching max / priority",
                "Function lines max / priority",
                "Nesting max / priority",
                "Source candidates / priority",
                "File coverage",
            ),
            e,
            wide=True,
        )
    ]
    for row in rows[:MAX_SECTION_ROWS]:
        out.append(
            f'<tr><th scope="row">{e(row.get("name", row.get("language", "Language")))}</th><td>{_number(row.get("project_functions"))}</td>'
        )
        for metric_id, field in (
            ("maintainability.branching", "branching_max"),
            ("maintainability.function_length", "function_length_max"),
            ("maintainability.nesting", "nesting_max"),
            ("security.source_patterns", "project_security_candidates"),
        ):
            if (
                field == "project_security_candidates"
                and row.get("metric_profile") == "infrastructure-static-v1"
            ):
                metric_id = "infrastructure.configuration"
            out.append(_score_cell(row, metric_id, field, e, project))
        out.append(
            f"<td>{_number(row.get('project_files_completed'))}/{_number(row.get('project_files_total'))} completed</td></tr>"
        )
    if not rows:
        out.append(
            '<tr><td colspan="7">No language-pack measurements are available for this scope.</td></tr>'
        )
    out.append("</tbody></table></div>")
    if len(rows) > MAX_SECTION_ROWS:
        out.append(
            f'<p class="sys-small">Showing {MAX_SECTION_ROWS} of {len(rows)} language rows. {_browser("Browse all language measurements", e, "source")}</p>'
        )
    return "".join(out)


def render_language_scorecards(
    project_structure: dict[str, Any], *, escape: Callable[[object], str]
) -> str:
    e = escape
    rows = project_structure.get("language_metrics", [])
    out = [
        '<section class="sys-section" id="language-scorecards" aria-labelledby="language-scorecards-heading">',
        '<h3 id="language-scorecards-heading">How the metrics differ by language</h3>',
        '<p class="sys-small">Each colored label grades its named metric. There is no combined language grade. Measurements below use project-origin source; raw inventory retains generated/vendor code.</p>',
        _language_table(rows, e),
    ]
    out.append("<details><summary>Language metrics within each application / project</summary>")
    for project in project_structure.get("projects", [])[:MAX_SECTION_ROWS]:
        out.extend(
            [
                f"<details><summary>{e(project.get('name', 'Scope'))}</summary>",
                _language_table(
                    project.get("language_metrics", []), e, str(project.get("id", "root"))
                ),
                "</details>",
            ]
        )
    out.extend(
        [
            "</details><details><summary>SQL, infrastructure and complete measurement profiles</summary>",
            '<p class="sys-small">SQL uses statements, joins, schema and routine-envelope measures. Infrastructure uses documents, resources, commands and dependencies. Inapplicable callable metrics stay ungraded.</p>',
        ]
    )
    for row in rows[:MAX_SECTION_ROWS]:
        out.extend(
            [
                f"<details><summary>{e(row.get('name', 'Language'))} · {e(row.get('metric_profile', 'unknown profile'))}</summary>",
                _table_start(
                    "Measurement profile: " + str(row.get("name", "Language")),
                    ("Metric", "Project value", "Unit / aggregation", "Result / file coverage"),
                    e,
                ),
            ]
        )
        for metric in row.get("project_metrics", [])[:MAX_SECTION_ROWS]:
            value = (
                _number(metric.get("value"))
                if metric.get("value") is not None
                else str(metric.get("status", "unknown")).replace("_", " ")
            )
            out.append(
                f'<tr><th scope="row">{e(metric.get("metric_id", "Metric"))}</th><td>{e(value)}</td><td>{e(metric.get("unit", "count"))} / {e(metric.get("aggregation", "unknown"))}</td><td>{e(metric.get("status", "unknown"))} · {_number(metric.get("files_measured"))}/{_number(metric.get("files_applicable"))} applicable files</td></tr>'
            )
        out.extend(
            [
                "</tbody></table></div>",
                _browser(
                    "Browse every source measurement",
                    e,
                    "source",
                    language=str(row.get("language", "")),
                ),
                "</details>",
            ]
        )
    out.append("</details></section>")
    return "\n".join(out)


def render_missing_evidence(
    priorities: Sequence[PriorityAssessment],
    analyzers: Sequence[AnalyzerStatus],
    language_analysis: Sequence[SourceAnalysis],
    repository_activity: dict[str, Any] | None,
    *,
    escape: Callable[[object], str],
    collection_reports: Sequence[dict[str, Any]] = (),
) -> str:
    e = escape
    out = [
        '<section class="sys-section" id="what-is-missing" aria-labelledby="what-is-missing-heading">',
        '<h2 id="what-is-missing-heading">3. What is missing</h2>',
        '<p class="sys-small">Information gaps and incomplete checks limit what the ratings can establish. They are separate from observed problems and optional checks you chose to omit.</p>',
    ]
    callable_sources = [
        source
        for source in language_analysis
        if source.source_origin == "project"
        and counts_as_team_code(source.path, source.source_origin)
        and source.metric_profile == "syntax-decisions-v1"
    ]
    callable_scope = any(source.functions for source in callable_sources) or any(
        source.status != "completed" for source in callable_sources
    )

    def is_information_gap(item: PriorityAssessment) -> bool:
        if item.kind == "context":
            return False
        if item.level is None:
            return not item.metric_id.startswith("maintainability.") or callable_scope
        if item.metric_id == "dependencies.license_visibility":
            return item.level < 5
        if item.metric_id == "testing.coverage_evidence":
            return item.coverage.lstrip().startswith("0/") or "no usable" in item.summary.casefold()
        return item.metric_id == "delivery.ci_evidence" and item.level == 4

    gaps = [item for item in priorities if is_information_gap(item)]
    for item in gaps[:MAX_SECTION_ROWS]:
        out.append(
            f'<article class="sys-gap"><h3>{e(item.title)}</h3><p>{e(item.summary)}</p><p><strong>Next step:</strong> {e(item.action)}</p></article>'
        )
    incomplete = [
        item
        for item in analyzers
        if item.status in {"partial", "failed"} and not item.name.startswith("language.")
    ]
    if incomplete:
        out.append(
            '<details><summary>Checks with incomplete results</summary><ul class="sys-gap-list">'
        )
        for analyzer in incomplete[:MAX_SECTION_ROWS]:
            out.append(
                f"<li><strong>{e(analyzer.name)} ({e(analyzer.status)}):</strong> {e(analyzer.message or 'Review the selected scope and complete the missing check.')} {_browser('Review this check', e, 'analyzers', search=analyzer.name)}</li>"
            )
        out.append("</ul></details>")
    source_gaps = [source for source in language_analysis if source.status != "completed"]
    for label, origins in [
        ("Project-source checks to complete", {"project"}),
        ("Generated/vendor artifact checks kept separate", {"generated", "vendor"}),
        ("Source-origin classification needs review", {"unknown"}),
    ]:
        selected = [source for source in source_gaps if source.source_origin in origins]
        if not selected:
            continue
        out.append(
            f'<details><summary>{label} ({len(selected):,})</summary><ul class="sys-gap-list">'
        )
        for source in selected[:MAX_SECTION_ROWS]:
            out.append(
                f"<li><code>{e(source.path)}</code>: {e(source.reason or 'One or more selected checks could not complete.')}</li>"
            )
        out.append(
            f"</ul><p>{_browser('Browse source results and parser reasons', e, 'source')}</p></details>"
        )
    repositories = [
        repository
        for repository in (repository_activity or {}).get("repositories", [])
        if repository.get("status") != "completed"
    ]
    if repositories:
        out.append(
            '<details><summary>Repository history to complete</summary><ul class="sys-gap-list">'
        )
        for repository in repositories[:MAX_SECTION_ROWS]:
            out.append(
                f"<li><code>{e(repository.get('path', '.'))}</code>: {e(repository.get('reason') or 'History is unavailable or incomplete.')} Use an appropriate complete checkout and rerun the chosen history window.</li>"
            )
        out.append("</ul></details>")
    failed_reports = [
        report for report in collection_reports if report.get("status") != "completed"
    ]
    if failed_reports:
        out.append('<article class="sys-gap"><h3>Separate project reports to complete</h3><ul>')
        for report in failed_reports[:MAX_SECTION_ROWS]:
            out.append(
                f"<li>{e(report.get('name', report.get('id', 'Project')))}: {e(report.get('message') or 'The separate report could not complete.')}</li>"
            )
        out.append(
            "</ul><p><strong>Next step:</strong> Rerun these project reports and inspect the reported output or access errors.</p></article>"
        )
    optional = [
        item for item in analyzers if item.name == "developer_activity" and item.status == "skipped"
    ]
    if optional:
        out.append(
            '<details><summary>Optional identity-based analysis not selected</summary><p class="sys-small">Pseudonymous developer identity tracking was omitted. Repository-level activity above does not require collecting or publishing developer identities. This choice is not a failed product metric.</p></details>'
        )
    if not gaps and not incomplete and not source_gaps and not repositories and not failed_reports:
        out.append(
            '<p class="sys-context">The supplied selected checks have no recorded incomplete results. Unsupported capabilities and unmeasured runtime behavior remain outside that conclusion.</p>'
        )
    out.append("</section>")
    return "\n".join(out)
