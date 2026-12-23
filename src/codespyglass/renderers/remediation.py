"""A self-contained, readable action plan beside the main assessment."""

from __future__ import annotations

import html
import json
from collections.abc import Mapping, Sequence
from typing import Any

from codespyglass.reachability_tools import RelevantTool
from codespyglass.remediation import DISPOSITIONS, PRIORITIES, _safe_url
from codespyglass.renderers.line_units import format_line_prose
from codespyglass.renderers.nearby_details import NEARBY_STYLE, render_nearby_details_script
from codespyglass.renderers.reachability_tools import (
    REACHABILITY_STYLE,
    render_reachability_section,
)
from codespyglass.renderers.report_header import TAGLINE_MARKUP

STYLE = """
body{font:16px/1.55 system-ui,sans-serif;color:#172b3a;background:#f3f6f8;margin:0}main,header{max-width:1160px;margin:auto;padding:24px}header{background:#fff}h1{margin:.2em 0}h1,h2,h3,h4,summary,nav a{overflow-wrap:anywhere}h2{margin-top:1.6em}a{color:#075985}nav{display:flex;gap:20px;flex-wrap:wrap}.intro,.note{color:#43596a}.report-header-tagline{margin:0;color:#43596a;font-size:.85rem;font-style:italic}.cards{display:flex;gap:16px;flex-wrap:wrap}.card,article,.app{background:#fff;border:1px solid #cbd5df;border-radius:10px;padding:20px;margin:16px 0;min-width:0}.card strong{display:block;font-size:1.8rem}.tag{display:inline-block;padding:3px 9px;border:1px solid #64748b;border-radius:16px;font-size:.85rem;margin-right:8px}.now{background:#fee2e2;color:#991b1b;border-color:#b91c1c}.next{background:#ffedd5;color:#9a3412;border-color:#c2410c}.scheduled{background:#fef9c3;color:#713f12}.none{background:#dcfce7;color:#14532d}li,p,td,th,dd{overflow-wrap:anywhere}dt{font-weight:700}dd{margin:0 0 12px}summary h3{display:inline;font-size:1.05rem}summary{cursor:pointer;font-weight:650;padding:8px 0}a:focus-visible,summary:focus-visible{outline:3px solid #d97706;outline-offset:3px}.evidence{font-size:.9rem}.app nav{margin:8px 0}table{border-collapse:collapse;width:100%}td,th{padding:12px;border-bottom:1px solid #d6e0e7;text-align:left;vertical-align:top}.table{overflow:auto}caption{text-align:left;font-weight:700;padding:8px}footer{margin-top:24px}@media(max-width:600px){main,header{padding:16px}.card,article,.app{padding:14px}.cards{display:block}.table{font-size:.9rem}}
"""


def _m(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _e(value: object) -> str:
    return html.escape(str(value if value is not None else "Not supplied"), quote=True)


def _list(values: object) -> str:
    if not isinstance(values, list) or not values:
        return "<p>Not yet supplied.</p>"
    return (
        "<ul>"
        + "".join("<li>" + _e(format_line_prose(str(value))) + "</li>" for value in values)
        + "</ul>"
    )


_RELATIONS = {
    "direct": "Direct dependency",
    "transitive": "Transitive dependency",
    "unknown": "Direct or transitive: unknown",
}


def _usage(row: Mapping[str, Any]) -> str:
    """Which direct dependency to upgrade and which files to retest (advisory items only)."""
    usage = row.get("dependency_usage")
    if not isinstance(usage, Mapping):
        return ""
    kinds = ", ".join(str(kind) for kind in usage.get("kinds") or []) or "kind not recorded"
    out = [
        f"<p><strong>{_e(_RELATIONS.get(str(usage.get('relation')), 'Direct or transitive: unknown'))}"
        f"</strong> ({_e(kinds)})"
        + (
            " · reachable only through development dependencies"
            if usage.get("development_only")
            else ""
        )
        + "</p>"
    ]
    routes = [item for item in usage.get("upgrade") or [] if isinstance(item, Mapping)]
    if routes:
        out.append(
            "<p><strong>Direct dependency to upgrade:</strong></p><ul>"
            + "".join(
                f"<li><code>{_e(item.get('name'))}</code> {_e(item.get('version'))}"
                + (
                    " — path: " + _e(" → ".join(str(step) for step in item.get("path") or []))
                    if len(item.get("path") or []) > 1
                    else ""
                )
                + f" ({_e(item.get('lockfile'))})</li>"
                for item in routes
            )
            + "</ul>"
        )
        total = usage.get("upgrade_total")
        if isinstance(total, int) and total > len(routes):
            out.append(f"<p>{_e(total - len(routes))} more direct dependencies also lead here.</p>")
    files = _m(usage.get("importing_files"))
    listed = [item for item in files.get("files") or [] if isinstance(item, Mapping)]
    if listed:
        out.append(
            f"<p><strong>Files to retest</strong> ({_e(files.get('production'))} production, "
            f"{_e(files.get('test'))} test, {_e(files.get('tooling') or 0)} build or test tooling; an import shows use, not that the vulnerable code runs):</p><ul>"
            + "".join(
                f"<li><code>{_e(item.get('path'))}"
                + (f":{_e(item.get('line'))}" if item.get("line") else "")
                + "</code>"
                + (
                    " (test)"
                    if item.get("test")
                    else (" (build or test tooling)" if item.get("tooling") else "")
                )
                + (
                    " (likely, namespace prefix)"
                    if item.get("confidence") == "namespace-prefix"
                    else ""
                )
                + "</li>"
                for item in listed
            )
            + "</ul>"
        )
        if int(files.get("total") or 0) > len(listed):
            out.append(
                f"<p>{_e(int(files.get('total') or 0) - len(listed))} more importing file(s) are in the evidence page.</p>"
            )
    else:
        out.append(
            "<p>No importing file was found. That is not proof the package is unused: dynamic "
            "imports, dependency injection, reflection, configuration-driven loading and "
            "build-only tools are not visible to static import reading.</p>"
        )
    for name, introducer_files in (usage.get("introducer_files") or {}).items():
        entries = [item for item in introducer_files or [] if isinstance(item, Mapping)]
        if entries:
            out.append(
                f"<p><strong>Files importing <code>{_e(name)}</code></strong> (the direct dependency): "
                + ", ".join(f"<code>{_e(item.get('path'))}</code>" for item in entries)
                + "</p>"
            )
    return "".join(out)


def _credential_card(summary: Mapping[str, Any]) -> str:
    """Credential candidates as the assessment rates them; never a bare 0 for an unrun scan."""
    total = summary.get("credential_candidates", 0)
    if "credential_live_looking" not in summary:  # plans written before the built-in split
        return f'<div class="card"><strong>{_e(total)}</strong>credential-pattern matches</div>'
    state = summary.get("credential_scan")
    if state == "not_run":
        unrated = summary.get("credential_unrated", 0)
        if not unrated:
            return (
                '<div class="card"><strong>Not scanned</strong>credential candidates: the '
                "built-in secret scan did not run</div>"
            )
        return (
            f'<div class="card"><strong>{_e(unrated)}</strong>credential candidates from '
            "gitleaks, not rated; the built-in secret scan did not run</div>"
        )
    parts = [
        f"{summary.get('credential_live_looking', 0)} live-looking",
        f"{summary.get('credential_test_example_or_placeholder', 0)} test, example or placeholder",
    ]
    if summary.get("credential_unrated"):
        parts.append(f"{summary['credential_unrated']} from gitleaks, not rated")
    incomplete = "; the secret scan did not cover everything" if state == "partial" else ""
    return (
        f'<div class="card"><strong>{_e(total)}</strong>credential candidates: '
        f"{_e(', '.join(parts) + incomplete)}</div>"
    )


def render_remediation_report(
    plan: Mapping[str, Any], reachability_tools: Sequence[RelevantTool] = ()
) -> str:
    """Render reviewed conclusions separately from unchanged scanner severity."""
    summary = plan["summary"]
    findings = list(plan["findings"])
    ranked = {key: index for index, key in enumerate(PRIORITIES)}
    findings.sort(key=lambda row: (ranked.get(row["priority"], 9), row["title"], row["id"]))
    reviewed = plan.get("review_status") == "reviewed"
    out = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<link rel="icon" href="data:,">',
        f"<title>Action plan — {_e(plan['root_label'])}</title><style>{STYLE}{NEARBY_STYLE}{REACHABILITY_STYLE}</style></head><body>",
        "<header><p>CodeSpyglass assessment</p>",
        TAGLINE_MARKUP,
        f"<h1>{_e(plan['root_label'])} — action plan</h1>",
        f"<p>{_e(str(plan.get('reviewed_at') or plan.get('created_at'))[:10])}</p>",
        '<nav aria-label="Report pages"><a href="report.html">Assessment</a><a href="results.json" download>Download complete data</a></nav></header>',
        '<main id="main"><h2>What to do first</h2>',
        (
            "<p>This page reviews critical advisory matches and possible exposed credentials. Other findings remain in the assessment; secret candidates are listed in the "
            '<a href="report.html#secrets-crypto">secrets section of the assessment</a>.</p>'
        ),
        '<div class="cards">',
        f'<div class="card"><strong>{_e(summary["critical_advisory_matches"])}</strong>critical advisory matches</div>',
        _credential_card(summary),
        f'<div class="card"><strong>{"Evidence reviewed" if reviewed else "Review needed"}</strong>repository and advisory context</div></div>',
    ]
    if plan.get("review_summary"):
        out.append("<p>" + _e(format_line_prose(str(plan["review_summary"]))) + "</p>")
    out.extend(
        [
            "<details><summary>Review method and limits</summary>",
            f'<p class="intro">{_e(format_line_prose(str(plan.get("review_method"))))}</p>',
            '<p class="note">“Critical” is the publisher’s rating, not proof of a production incident. Action order also considers how the code is used. A test-only dependency can still be vulnerable. Repeated copies are not separate incidents. Credential validity and live deployments have not been tested.</p></details>',
        ]
    )
    actions = plan.get("project_actions", [])
    if actions:
        out.append('<h2 id="by-project">Plan by app / project</h2>')
        for action in actions:
            priority = action.get("priority", "next")
            out.extend(
                [
                    '<section class="app">',
                    f"<h3>{_e(action.get('project'))}</h3>",
                    f'<p><span class="tag {_e(priority)}">{_e(PRIORITIES.get(priority, priority))}</span>{_e(format_line_prose(str(action.get("summary"))))}</p>',
                    "<h4>Actions</h4>" + _list(action.get("actions")),
                    "<h4>Done when</h4>" + _list(action.get("validation")),
                ]
            )
            links = [
                identity
                for identity in action.get("finding_ids", [])
                if any(row["id"] == identity for row in findings)
            ]
            if links:
                out.append(
                    f'<nav aria-label="{_e(action.get("project"))} supporting findings">'
                    + "".join(
                        f'<a href="#{_e(identity)}" data-nearby>Finding {index + 1}</a>'
                        for index, identity in enumerate(links)
                    )
                    + "</nav>"
                )
            out.append("</section>")
    else:
        out.append('<h2 id="by-project">Plan by app / project</h2>')
        grouped: dict[str, list[dict[str, Any]]] = {}
        for finding in findings:
            for project in finding["projects"]:
                grouped.setdefault(project["name"], []).append(finding)
        for name, rows in sorted(grouped.items()):
            out.append('<section class="app"><h3>' + _e(name) + "</h3><ul>")
            out.extend(
                f'<li><a href="#{_e(row["id"])}" data-nearby>{_e(row["title"])}</a> — confirm exposure, choose the right patch, and test the change.</li>'
                for row in rows
            )
            out.append("</ul></section>")
    out.append('<h2 id="findings">Findings and review evidence</h2>')
    for row in findings:
        priority = row["priority"]
        out.extend(
            [
                f'<article id="{_e(row["id"])}"><details><summary><h3><span class="tag {_e(priority)}">{_e(PRIORITIES[priority])}</span>{_e(row["title"])}</h3></summary>',
                f'<p><span class="tag {_e(priority)}">{_e(PRIORITIES[priority])}</span>{_e(DISPOSITIONS[row["disposition"]])} · confidence: {_e(row["confidence"])}</p>',
                "<p><strong>App / project:</strong> "
                + _e(", ".join(project["name"] for project in row["projects"]))
                + "</p>",
                "<p>" + _e(format_line_prose(str(row["rationale"]))) + "</p>",
                "<p><strong>Scanner evidence:</strong> "
                + _e(", ".join(row["cve_ids"]) or row["evidence"].get("rule_id"))
                + f" · {_e(row['match_count'])} match(es)"
                + "</p>",
                _usage(row),
                "<h4>Action</h4>" + _list(row["actions"]),
                "<h4>Verify the fix</h4>" + _list(row["validation"]),
                '<details><summary>Evidence, versions and source links</summary><div class="evidence">',
            ]
        )
        original = row["evidence"]
        if row["kind"] == "advisory":
            out.append(
                "<p><strong>Original match:</strong> "
                + _e(str(original.get("package")) + " " + str(original.get("version")))
                + " · "
                + _e(original.get("advisory_id"))
                + " · publisher/scanner rating: "
                + _e(row["original_severity"])
                + "</p>"
            )
            out.append(
                "<p><strong>Dependency file:</strong> " + _e(original.get("source_path")) + "</p>"
            )
        elif not original.get("path"):
            out.append(
                "<p><strong>Original match:</strong> "
                + _e(original.get("rule_id"))
                + f" · {_e(row['match_count'])} candidate(s); locations below</p>"
            )
        else:
            out.append(
                "<p><strong>Original match:</strong> "
                + _e(original.get("rule_id"))
                + " · "
                + _e(original.get("path"))
                + ":"
                + _e(original.get("line"))
                + "</p>"
            )
        if row.get("verified_fix"):
            out.append(
                "<p><strong>Reviewed upgrade guidance:</strong> "
                + _e(format_line_prose(str(row["verified_fix"])))
                + "</p>"
            )
        if row["reported_fixed_versions"]:
            out.append(
                "<p><strong>Versions reported by the scanner:</strong> "
                + _e(", ".join(row["reported_fixed_versions"]))
                + ". Verify package and branch; this list is not an upgrade command.</p>"
            )
        for evidence in row["source_evidence"]:
            location = str(evidence.get("path", "")) + (
                ":" + str(evidence["line"]) if evidence.get("line") else ""
            )
            out.append(
                "<p><strong>"
                + _e(location)
                + "</strong> — "
                + _e(evidence.get("description"))
                + "</p>"
            )
        for reference in row["references"]:
            if url := _safe_url(reference.get("url")):
                out.append(
                    '<p><a rel="noopener noreferrer" target="_blank" href="'
                    + _e(url)
                    + '">'
                    + _e(reference["title"])
                    + "</a></p>"
                )
        out.append("</div></details></details></article>")
    out.append("<h2>What this review cannot establish</h2>" + _list(plan["limitations"]))
    out.append(render_reachability_section(reachability_tools))
    data = (
        json.dumps(plan, ensure_ascii=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    out.append(
        '<script type="application/json" id="codespyglass-remediation-data">' + data + "</script>"
    )
    out.extend(
        [
            '<footer><a href="report.html">Back to assessment</a></footer></main>',
            render_nearby_details_script(),
            "</body></html>",
        ]
    )
    return "\n".join(out)
