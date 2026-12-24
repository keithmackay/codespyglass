"""Self-contained, offline HTML report renderer."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from html import escape
from typing import Any

from codespyglass.advisories import vulnerability_sort_key
from codespyglass.advisory_severity import display_bucket
from codespyglass.analyzers.application_layers import (
    LayerClassification,
    application_layer_summary,
)
from codespyglass.analyzers.dependencies import Dependency
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.osv_scanner import PackageLicense, Vulnerability
from codespyglass.analyzers.package_licenses import DeclaredPackageLicense
from codespyglass.discovery import has_language_pack
from codespyglass.insights.brief import GRADE_LEVEL_MAP
from codespyglass.insights.dependency_usage import EVIDENCE_ANCHOR, usage_statement
from codespyglass.languages.profiles import summary_value
from codespyglass.languages.runner import LIMITATIONS, SourceAnalysis, summaries
from codespyglass.models import AnalyzerStatus, Finding, MetricAssessment, MetricCoverage, ScanScope
from codespyglass.priorities import PriorityAssessment, build_priority_assessments
from codespyglass.renderers.advisory_details import advisory_anchor, render_advisory_preview
from codespyglass.renderers.advisory_exceptions import exceptions_note, render_exceptions
from codespyglass.renderers.advisory_fixes import render_ready
from codespyglass.renderers.ai_attribution import render_ai_attribution_html
from codespyglass.renderers.ai_readiness import render_ai_readiness_html
from codespyglass.renderers.brief import (
    BRIEF_SCRIPT,
    BRIEF_STYLE,
    FULL_DETAIL_CLOSE,
    FULL_DETAIL_OPEN,
    render_brief,
    render_thresholds,
)
from codespyglass.renderers.composition_graph import GRAPH_STYLE
from codespyglass.renderers.developer_activity import DEVELOPER_STYLE, render_developer_activity
from codespyglass.renderers.evidence_explorer import (
    EXPLORER_STYLE,
    link_separate_evidence,
    render_evidence_explorer,
)
from codespyglass.renderers.external_tools import EXTERNAL_TOOLS_STYLE, render_external_tool_results
from codespyglass.renderers.folder_selection import html_section as folder_selection_html
from codespyglass.renderers.json import render_results
from codespyglass.renderers.line_units import format_kloc, format_line_prose
from codespyglass.renderers.nearby_details import NEARBY_STYLE, render_nearby_details_script
from codespyglass.renderers.origin_trees import render_vendored_trees_html
from codespyglass.renderers.priority_dashboard import (
    PRIORITY_STYLE,
    priority_legend,
    render_priority_dashboard,
)
from codespyglass.renderers.report_header import (
    REPORT_HEADER_STYLE,
    render_report_header,
    source_scan_date_label,
)
from codespyglass.renderers.secrets_crypto import (
    SECRETS_CRYPTO_STYLE,
    render_secrets_crypto_html,
)
from codespyglass.renderers.section_navigation import NAVIGATION_STYLE, render_report_navigation
from codespyglass.renderers.sonarqube import render_sonarqube_html
from codespyglass.renderers.sortable_tables import (
    SORTABLE_TABLE_STYLE,
    render_sortable_tables_script,
)
from codespyglass.renderers.system_sections import (
    SYSTEM_STYLE,
    render_language_scorecards,
    render_missing_evidence,
    render_repository_activity,
    render_system_overview,
)
from codespyglass.renderers.vendored_candidates import render_vendored_candidates_html
from codespyglass.report_context import build_report_context
from codespyglass.report_links import SiblingReportLink
from codespyglass.run_contact import RunContact, RunContactError, parse_run_contact
from codespyglass.sql_dialect_inference import scope_dialect_text
from codespyglass.subprojects import SubprojectDiscovery

MAX_HTML_EVIDENCE_PER_FINDING = 100
USAGE_EVIDENCE_URL = "evidence.html#" + EVIDENCE_ANCHOR
MAX_HTML_TEXT_CHARS = 2_000


@dataclass(frozen=True)
class _MetricGroup:
    id: str
    title: str
    question: str
    categories: tuple[str, ...]
    analyzers: tuple[str, ...]
    submetrics: tuple[str, ...]


@dataclass(frozen=True)
class _MetricDefinition:
    title: str
    purpose: str
    method: str
    scope: str


_METRIC_DEFINITIONS = {
    "code.complexity.python": _MetricDefinition(
        "Python function complexity review candidates",
        "Identify supported Python functions whose control flow or physical length may deserve a closer maintainability review.",
        "Parse Python files with the standard-library AST. Emit a candidate when cyclomatic complexity is greater than 10, physical function length is greater than 50 lines, or nested control depth is greater than 4. Cyclomatic complexity starts at 1 and increments for branches, loops, exception handlers, match cases, conditional expressions, and boolean operators.",
        "Python only. Files over 10 MiB and unreadable or invalid Python files are skipped and make analyzer coverage partial. Function length includes the definition line and blank/comment lines. Thresholds are review prompts, not quality grades.",
    ),
    "code.security.python": _MetricDefinition(
        "Selected Python security code patterns",
        "Highlight API calls that need security review, without assuming they can be exploited.",
        "Parse Python AST and identify selected calls to eval/exec, pickle deserialization, subprocess shell=True, os.system/os.popen, unsafe or unspecified PyYAML loaders, tempfile.mktemp, direct Requests/urllib3 TLS verification disablement, and MD5/SHA-1 constructors.",
        "Python syntax only. The analyzer does not execute code, trace data flow or reachability, evaluate input trust, or establish vulnerability or impact. Computed TLS settings, other HTTP clients, and several runtime behaviors are outside scope; parse failures make coverage partial.",
    ),
    "accessibility.static_html_candidates": _MetricDefinition(
        "Static HTML accessibility naming candidates",
        "Flag selected source-level HTML naming patterns that merit human accessibility review.",
        "Inspect static .html/.htm files for img elements without recognized text alternatives, native form controls without a recognized programmatic name, and image-only links without a recognized name. Separate findings report accessibility tools, tests, CI settings and usability research filenames.",
        "Static source only. No JSX/templates, rendered DOM, ARIA reference resolution, text quality, keyboard behavior, contrast, assistive technology behavior, or WCAG conformance is determined. No candidate is not evidence of accessibility.",
    ),
    "dependencies.advisories": _MetricDefinition(
        "Dependency advisory records",
        "Present known advisory records returned for the dependency scan scope.",
        "Use the optional OSV-Scanner integration and preserve advisory IDs, affected package/version, fixed versions, and source manifest where available. Inspect analyzer status and scan mode before interpreting an empty result.",
        "Coverage depends on explicit scan mode, supported manifests/ecosystems, dependency resolution, scanner availability, and advisory database contents/freshness. A record is not an exploitability or runtime exposure determination; no records do not prove absence of risk.",
    ),
}


_GROUPS = (
    _MetricGroup(
        "functional-suitability",
        "Functional suitability & domain behavior",
        "Does observed behavior meet intended user and business needs?",
        (),
        (),
        ("Requirements and behavioral fit are not established from repository evidence.",),
    ),
    _MetricGroup(
        "reliability-resilience",
        "Reliability & resilience",
        "How does the system handle faults, invalid conditions, and recovery?",
        (),
        (),
        (
            "Runtime reliability, fault tolerance, and recovery are not measured by this local scan.",
        ),
    ),
    _MetricGroup(
        "security-privacy",
        "Security & privacy",
        "What evidence exists about secure implementation and data protection?",
        ("security", "secrets", "cryptography"),
        (
            "source_security",
            "vulnerability_lookup",
            "secret_scan",
            "secret_history",
            "crypto_review",
        ),
        (
            "Python source-rule candidates",
            "Dependency vulnerability results",
            "Secret and cryptography review",
        ),
    ),
    _MetricGroup(
        "performance-capacity",
        "Performance efficiency",
        "What evidence exists about response time, resource use, throughput, and capacity?",
        (),
        (),
        ("Runtime performance efficiency is not measured by this repository scan.",),
    ),
    _MetricGroup(
        "flexibility-scalability",
        "Flexibility, scalability & adaptability",
        "Can the product adapt to growth, changed environments, or replacement needs?",
        (),
        (),
        (
            "Scalability and adaptability require workload and environment evidence not available in this repository scan.",
        ),
    ),
    _MetricGroup(
        "maintainability-changeability",
        "Maintainability & changeability",
        "How understandable and safely modifiable is the code?",
        ("code_quality", "repository_hygiene", "repository_structure", "documentation"),
        ("complexity", "repository_hygiene", "tests_docs_discovery"),
        (
            "Supported Python complexity",
            "Repository structure and hygiene",
            "Documentation evidence",
        ),
    ),
    _MetricGroup(
        "verification-testability",
        "Verification & testability",
        "What evidence exists that behavior is checked and defects can be found?",
        ("testing",),
        ("tests_docs_discovery",),
        ("Test discovery", "Supported test-coverage files"),
    ),
    _MetricGroup(
        "accessibility-usability",
        "Interaction capability, accessibility & usability",
        "Can users with differing needs perceive and operate the interface?",
        ("frontend_accessibility", "frontend_usability"),
        ("frontend_accessibility",),
        (
            "Static HTML accessibility candidates",
            "Accessibility tool/test evidence",
            "Usability research files",
        ),
    ),
    _MetricGroup(
        "data-integrity-architecture",
        "Data integrity & architecture fit",
        "What evidence exists about data types, tenancy, storage, and access patterns?",
        ("data_layer",),
        ("data_layer",),
        ("Database and tenancy clues", "Data-type review candidates"),
    ),
    _MetricGroup(
        "operability-observability",
        "Operability & observability",
        "Can operators understand and respond to system behavior?",
        ("observability", "standards_evidence"),
        ("observability_standards", "process_artifacts"),
        ("Logging, tracing, audit, and usage evidence", "Build and delivery files (CI/CD)"),
    ),
    _MetricGroup(
        "compatibility-interoperability",
        "Compatibility & interoperability",
        "Are interfaces, protocols, and integration expectations visible?",
        ("standards_evidence",),
        ("observability_standards",),
        ("API, schema, and protocol evidence",),
    ),
    _MetricGroup(
        "dependency-sustainability",
        "Dependency sustainability & licensing",
        "What evidence exists about dependency risk and license obligations?",
        ("licensing",),
        (
            "dependency_inventory",
            "project_license_files",
            "declared_package_licenses",
            "package_license_lookup",
        ),
        ("Dependency inventory", "Known advisory results", "License declarations and metadata"),
    ),
    _MetricGroup(
        "delivery-governance",
        "Delivery governance & collaboration",
        "What evidence exists for controlled change and repeatable delivery?",
        ("process_evidence", "history_coverage"),
        ("git_history", "process_artifacts"),
        ("Git history and pull-request process clues", "CI/CD and policy files"),
    ),
    _MetricGroup(
        "team-continuity",
        "Team continuity & ownership concentration",
        "Does evidence suggest concentrated ownership or continuity exposure?",
        ("contributor_concentration", "developer_activity"),
        ("git_history", "developer_activity"),
        ("Contributor concentration", "Optional developer activity with generic names"),
    ),
    _MetricGroup(
        "safety-assurance",
        "Safety & regulatory assurance",
        "Are hazards and domain-specific obligations addressed?",
        (),
        (),
        ("Not assessed by the current repository analyzers.",),
    ),
)

_CATEGORY_TO_GROUP = {category: group for group in _GROUPS for category in group.categories}
_CATEGORY_TO_GROUP["repository_configuration"] = next(
    group for group in _GROUPS if group.id == "maintainability-changeability"
)

_GROUP_METHODS = {
    "functional-suitability": "The scan does not compare software behavior with product requirements, user goals, or business rules. Tests and API files are only clues; they cannot establish whether the product meets those needs.",
    "reliability-resilience": "The local scan does not measure uptime, failure rates, recovery time, fault tolerance, or production incidents. Test, CI, and configuration files provide context only.",
    "security-privacy": "Selected Python syntax checks identify a small set of code patterns. A local secret and cryptography review matches versioned rules against file contents and recent Git history without recording any value. Optional OSV-Scanner advisory checks depend on the scan mode and the dependencies it can identify. Neither confirms that vulnerable code can run in this application, be exploited, expose data, or breach privacy requirements.",
    "performance-capacity": "The repository scan does not run representative workloads or measure latency, throughput, resource use, or capacity. Public-site lab/field measurements belong to the separate URL assessment tool.",
    "flexibility-scalability": "No validated local metric measures scalability, adaptation to changed requirements, or component replacement. Path, dependency, and deployment clues are descriptive only.",
    "maintainability-changeability": "Python functions are parsed for cyclomatic complexity, physical length, and nesting thresholds. Repository organization, TODO markers, documentation, and tests use file/path conventions. These are review signals; there is no cross-language maintainability grade.",
    "verification-testability": "Likely tests are identified from file and directory names. Supported LCOV, Cobertura, and JaCoCo coverage reports may supply their own line totals. The scan does not run tests or verify that coverage reports match all source files in this scan.",
    "accessibility-usability": "Selected static HTML image, form-control, and image-link naming patterns are reviewed. Tool/test/CI settings and usability research filenames are separate clues; none establishes the accessibility of the running interface, successful use, or WCAG conformance.",
    "data-integrity-architecture": "Selected database dependencies, imports, configuration/migration names, Python ORM fields, and SQL line patterns identify storage, tenancy, field-shape, and monetary-type review candidates. They do not establish deployed database use, tenant isolation, correctness, or workload fit.",
    "operability-observability": "Selected Python logging/tracing/usage calls, dependency and configuration names, audit-event names, standards-related files, and CI/CD files are reported. Their presence does not confirm that production monitoring, alerts, audit records, or incident response work well.",
    "compatibility-interoperability": "OpenAPI/AsyncAPI files, schemas, and protocol-related filenames/dependencies are detected. The scan does not validate specifications, protocol behavior, compatibility, or integrations with other systems.",
    "dependency-sustainability": "Supported manifests are parsed into dependency records. Project declarations and optional registry metadata provide license clues; optional OSV results provide advisory records. Resolution, source authority, freshness, and legal interpretation remain bounded.",
    "delivery-governance": "Local Git history and common CI, ownership, branch-policy, and contribution filenames are summarized. Hosted pull-request/review evidence needs a separate optional integration; the presence of files does not prove policies are enforced or effective.",
    "team-continuity": "Local commit authors and changed-file summaries describe recorded activity, with optional generic developer names. Incomplete history, scan limits, and separate names for the same person can distort the distribution. Counts do not measure productivity or establish dependence on a key person.",
    "safety-assurance": "The scan does not perform general hazard analysis or check regulatory conformance. Relevant requirements and evidence must be defined for the product's field; files alone cannot establish safety or compliance.",
}

_STYLE = """
:root{color-scheme:light;--ink:#182536;--muted:#536477;--line:#d7e0e8;--paper:#fff;--wash:#f3f6f8;--blue:#155e75;--bluewash:#e7f3f6;--amber:#8a4b08;--amberwash:#fff4dc;--red:#8e2b24;--green:#176b52;--shadow:0 3px 16px #15283a12}
.skip-link{position:absolute;left:-9999px;top:auto;padding:.8rem;background:#fff;color:#10283f;z-index:10}.skip-link:focus{left:1rem;top:1rem}
.investor-table{min-width:0}
@media(max-width:600px){.investor-table,.investor-table tbody{display:block;width:100%;min-width:0}.investor-table thead{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}.investor-table tr{display:block;padding:.55rem .7rem;border-bottom:1px solid var(--line)}.investor-table th,.investor-table td{display:block;width:100%;padding:.3rem 0;border:0}.investor-table th[scope=row]{background:transparent;font-size:1rem}.investor-table td::before{content:attr(data-label);display:block;color:var(--muted);font-size:.75rem;font-weight:700}}
.state--attention{background:var(--amberwash);color:var(--amber)}.state--positive{background:var(--bluewash);color:#124d61}.state--unknown{background:#e9edf1;color:#34485b}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:1rem}body{margin:0;background:var(--wash);color:var(--ink);font:16px/1.55 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}a{color:#075985;text-underline-offset:.18em}a:hover{text-decoration-thickness:2px}a:focus-visible,summary:focus-visible,.table-wrap:focus-visible{outline:3px solid #f1a82b;outline-offset:3px}header{background:#10283f;color:#fff;padding:2.5rem max(1rem,calc((100vw - 1160px)/2))}header p{max-width:72ch;color:#dce8f0}header h1{margin:.25rem 0;font-size:clamp(2rem,4vw,3.4rem);line-height:1.1}.eyebrow{text-transform:uppercase;letter-spacing:.12em;font-size:.78rem;font-weight:700;color:#afc9d7}main{max-width:1160px;margin:auto;padding:1.25rem 1rem 4rem}.toolbar{display:flex;flex-wrap:wrap;gap:.75rem;margin:1.2rem 0}.toolbar a,.pill{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:.4rem .8rem;background:var(--paper);font-size:.9rem}.section{margin:2rem 0;scroll-margin-top:1rem}.section h2{font-size:1.65rem;line-height:1.2}.section-intro{max-width:80ch;color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,235px),1fr));gap:1rem}.card,.panel{background:var(--paper);border:1px solid var(--line);border-radius:12px;box-shadow:var(--shadow);padding:1rem}.card h3{font-size:1.05rem;margin:.2rem 0 .55rem}.card p{margin:.4rem 0;color:var(--muted)}.metric-count{font-size:.95rem;color:var(--ink)!important;font-weight:650}.state{display:inline-flex;align-items:center;gap:.4rem;border-radius:999px;background:#e9edf1;color:#34485b;padding:.22rem .65rem;font-size:.82rem;font-weight:700}.state::before{content:"○"}.state--evidence{background:var(--bluewash);color:#124d61}.state--evidence::before{content:"i";font-weight:900}.state--partial{background:var(--amberwash);color:var(--amber)}.state--partial::before{content:"!"}.score-legend{display:flex;flex-wrap:wrap;gap:.45rem;margin:.75rem 0}.score-legend span{font-size:.82rem;border:1px solid var(--line);background:#fff;border-radius:6px;padding:.35rem .55rem}.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:.75rem}.kpi{background:var(--paper);border:1px solid var(--line);border-radius:10px;padding:.9rem}.kpi strong{display:block;font-size:1.55rem;line-height:1.2}.kpi span{color:var(--muted);font-size:.9rem}.table-wrap{overflow-x:auto;background:var(--paper);border:1px solid var(--line);border-radius:10px}table{border-collapse:collapse;width:100%;min-width:520px}th,td{text-align:left;padding:.65rem .75rem;border-bottom:1px solid var(--line);vertical-align:top}th{background:#edf2f5}tr:last-child td{border-bottom:0}.finding{background:var(--paper);border:1px solid var(--line);border-radius:10px;padding:1rem;margin:.8rem 0;scroll-margin-top:1rem}.finding h3{margin:.15rem 0 .5rem;font-size:1.08rem}.finding-id{font: .82rem ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);overflow-wrap:anywhere}.finding p{margin:.55rem 0}.finding>summary{overflow-wrap:anywhere}.finding-content{padding-top:.35rem}.evidence-list{padding-left:1.25rem}.evidence-list li{margin:.45rem 0;overflow-wrap:anywhere}.path{font: .9em ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}details:not(.finding){margin:.8rem 0;border-top:1px solid var(--line);padding-top:.65rem}summary{font-weight:650;cursor:pointer}.callout{border-left:4px solid #0e7490;padding:.85rem 1rem;background:var(--bluewash);border-radius:0 8px 8px 0}.notice{border:1px solid #e8c986;background:#fff9e9;padding:1rem;border-radius:10px}footer{border-top:1px solid var(--line);padding:1.5rem;color:var(--muted);font-size:.9rem}code{font: .92em ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}.muted{color:var(--muted)}.top-link{display:inline-block;margin-top:.6rem;font-size:.9rem}@media(max-width:600px){header{padding:1.5rem 1rem}main{padding-inline:.75rem}.card,.panel{padding:.85rem}.section h2{font-size:1.4rem}}@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
"""


def _e(value: object) -> str:
    raw = _clean_html_text(value)
    if len(raw) > MAX_HTML_TEXT_CHARS:
        # Python slices on Unicode code points, so clipping cannot split UTF-8 bytes.
        raw = raw[:MAX_HTML_TEXT_CHARS] + " … [truncated; browse full evidence below]"
    return escape(raw, quote=True)


def _attr(value: object) -> str:
    """Escape attribute values without truncating stable internal identifiers."""
    return escape(_clean_html_text(value), quote=True)


def _clean_html_text(value: object) -> str:
    """Normalize invalid Unicode and HTML-forbidden controls before escaping."""
    raw = str(value).encode("utf-8", errors="replace").decode("utf-8")
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]", "\ufffd", raw)


def _anchor_id(value: str) -> str:
    value = _clean_html_text(value)
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", value).strip("-").lower()
    if not slug:
        slug = "item"
    if slug != value or len(slug) > 80:
        suffix = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
        slug = f"{slug[:80]}-{suffix}"
    return slug


def _scope_list(values: Sequence[str]) -> str:
    if not values:
        return "None"
    return ", ".join(f"<code>{_e(value)}</code>" for value in values)


def _assessment_status_guide() -> str:
    assessment_states = (
        (
            "positive_evidence",
            "Evidence supports a limited positive statement under the named rule; it is not a score.",
        ),
        (
            "mixed_evidence",
            "Evidence points in more than one direction or varies materially within the stated scope.",
        ),
        (
            "attention_candidate",
            "A traceable condition merits human review; it is not automatically a confirmed defect or impact.",
        ),
        (
            "insufficient_evidence",
            "The metric was attempted, but available evidence or coverage cannot support a useful conclusion.",
        ),
        (
            "not_assessed",
            "No supported rule assessed this metric in the current scan.",
        ),
        (
            "not_applicable",
            "The metric is outside the declared scope, with the reason recorded.",
        ),
    )
    coverage_states = (
        ("complete", "The stated scope was fully covered by the reported measure."),
        ("partial", "Only part of the stated scope was covered."),
        ("unknown", "Coverage could not be established from available inputs."),
        ("not_applicable", "Coverage does not apply to the declared scope."),
    )
    out = [
        "<details><summary>How to read assessment statuses</summary>",
        "<h3>Evidence status</h3><dl>",
    ]
    for status, meaning in assessment_states:
        out.extend([f"<dt><code>{_e(status)}</code></dt>", f"<dd>{_e(meaning)}</dd>"])
    out.append("</dl><h3>Coverage</h3><dl>")
    for status, meaning in coverage_states:
        out.extend([f"<dt><code>{_e(status)}</code></dt>", f"<dd>{_e(meaning)}</dd>"])
    out.append(
        '</dl><p class="muted">Confidence describes confidence in the evidence interpretation. '
        "None of these labels is a numeric quality grade.</p></details>"
    )
    return "".join(out)


def _assessment_state_class(status: str) -> str:
    return {
        "attention_candidate": "state--attention",
        "positive_evidence": "state--positive",
        "insufficient_evidence": "state--unknown",
        "not_assessed": "state--unknown",
        "not_applicable": "state--unknown",
        "mixed_evidence": "state--attention",
    }.get(status, "state--unknown")


def _coverage_description(coverage: MetricCoverage) -> str:
    parts = [f"Coverage: {_e(coverage.status)}."]
    if coverage.numerator is not None and coverage.denominator is not None:
        unit = f" {_e(coverage.unit)}" if coverage.unit else ""
        parts.append(f"Measured {coverage.numerator:,} of {coverage.denominator:,}{unit}.")
    elif coverage.numerator is not None or coverage.denominator is not None:
        numerator = f"{coverage.numerator:,}" if coverage.numerator is not None else "unknown"
        denominator = f"{coverage.denominator:,}" if coverage.denominator is not None else "unknown"
        unit = f" {_e(coverage.unit)}" if coverage.unit else ""
        parts.append(f"Coverage count: {numerator} of {denominator}{unit}.")
    if coverage.scope:
        parts.append(f"Scope: {_e(coverage.scope)}.")
    if coverage.reason:
        parts.append(_e(coverage.reason))
    return " ".join(parts)


def render_html_report(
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
    started_at: datetime | None = None,
    finished_at: datetime | None = None,
    metric_assessments: Sequence[MetricAssessment] = (),
    language_analysis: Sequence[SourceAnalysis] = (),
    priority_assessments: Sequence[PriorityAssessment] | None = None,
    results_json: str | None = None,
    project_structure: dict[str, Any] | None = None,
    repository_activity: dict[str, Any] | None = None,
    composition_graph: dict[str, Any] | None = None,
    developer_activity: dict[str, Any] | None = None,
    external_tool_runs: Sequence[dict[str, Any]] | None = None,
    separate_evidence_page: bool = False,
    run_contact: RunContact | None = None,
    insights: Mapping[str, Any] | None = None,
    sibling_links: Sequence[SiblingReportLink] = (),
    dependency_usage: Mapping[str, Any] | None = None,
    vendored_candidates: Sequence[Mapping[str, Any]] = (),
) -> str:
    """Render summary, descriptive inventory, grouped evidence, and limitations."""
    from codespyglass.renderers.vendored_assessment import render_vendored_assessment_html

    brief_markup = render_brief(insights) if insights else ""
    saved_results_supplied = results_json is not None
    priorities = (
        list(priority_assessments)
        if priority_assessments is not None
        else build_priority_assessments(
            items=items,
            findings=findings,
            analyzers=analyzers,
            dependencies=dependencies,
            vulnerabilities=vulnerabilities,
            package_licenses=package_licenses,
            declared_package_licenses=declared_package_licenses,
            language_analysis=language_analysis,
        )
    )
    if project_structure is None:
        project_structure = build_report_context(
            items,
            language_analysis,
            findings,
            analyzers,
            discovery=SubprojectDiscovery([], "completed", [], False, 0),
            root_label=root_label,
            repository_activity=repository_activity,
        )
    if results_json is not None and (
        composition_graph is None or developer_activity is None or external_tool_runs is None
    ):
        saved = json.loads(results_json)
        if (
            composition_graph is None
            and isinstance(saved, dict)
            and isinstance(saved.get("composition_graph"), dict)
        ):
            composition_graph = saved["composition_graph"]
        if (
            developer_activity is None
            and isinstance(saved, dict)
            and isinstance(saved.get("developer_activity"), dict)
        ):
            developer_activity = saved["developer_activity"]
        if (
            external_tool_runs is None
            and isinstance(saved, dict)
            and isinstance(saved.get("external_tool_runs"), list)
        ):
            external_tool_runs = saved["external_tool_runs"]
    if results_json is None:
        results_json = render_results(
            root_label,
            items,
            "standalone-report",
            findings=findings,
            analyzers=analyzers,
            dependencies=dependencies,
            vulnerabilities=vulnerabilities,
            package_licenses=package_licenses,
            declared_package_licenses=declared_package_licenses,
            scope=scope,
            started_at=started_at,
            finished_at=finished_at,
            application_layers=application_layers or (),
            metric_assessments=metric_assessments,
            language_analysis=language_analysis,
            priority_assessments=priorities,
            project_structure=project_structure,
            repository_activity=repository_activity,
            composition_graph=composition_graph,
            developer_activity=developer_activity,
            external_tool_runs=external_tool_runs or (),
            run_contact=run_contact,
        )
    scan_scope = scope or ScanScope()
    composition_rows = project_structure.get("languages", [])
    language_counts = Counter({row["language"]: row["files"] for row in composition_rows})
    language_locs = {row["language"]: row["loc"] for row in composition_rows}
    loc_total = sum(item.loc for item in items)
    binary_count = sum(item.is_binary for item in items)
    finding_by_id = {finding.id: finding for finding in findings}
    finding_groups: dict[str, list[Finding]] = {group.id: [] for group in _GROUPS}
    other_findings: list[Finding] = []
    for finding in findings:
        group = _CATEGORY_TO_GROUP.get(finding.category)
        if group:
            finding_groups[group.id].append(finding)
        else:
            other_findings.append(finding)
    analyzer_by_name = {item.name: item for item in analyzers}
    metric_group_ids = {
        "code.complexity.python": "maintainability-changeability",
        "code.security.python": "security-privacy",
        "accessibility.static_html_candidates": "accessibility-usability",
        "dependencies.advisories": "security-privacy",
    }
    assessment_groups: dict[str, list[MetricAssessment]] = {group.id: [] for group in _GROUPS}
    for assessment in metric_assessments:
        group_id = metric_group_ids.get(assessment.metric_id)
        if group_id is not None:
            assessment_groups[group_id].append(assessment)
    dependency_facts = len(dependencies)
    vulnerability_facts = len(vulnerabilities)
    license_facts = len(package_licenses) + len(declared_package_licenses)
    vulnerability_severity = Counter(
        display_bucket(vulnerability.severity) for vulnerability in vulnerabilities
    )
    critical_high_vulnerabilities = (
        vulnerability_severity["critical"] + vulnerability_severity["high"]
    )
    unrated_vulnerabilities = vulnerability_severity["unknown"]
    unrated_note = f", {unrated_vulnerabilities:,} unrated" if unrated_vulnerabilities else ""
    continuity_candidates = sum(
        finding.category
        in {
            "contributor_concentration",
            "developer_activity",
            "process_evidence",
            "history_coverage",
            "testing",
        }
        for finding in findings
    )
    architecture_candidates = sum(
        finding.category in {"data_layer", "observability", "standards_evidence"}
        for finding in findings
    )
    coverage_gaps = [
        analyzer for analyzer in analyzers if analyzer.status in {"partial", "failed", "skipped"}
    ]
    vulnerability_analyzer = analyzer_by_name.get("vulnerability_lookup")
    vulnerability_lookup_state = (
        vulnerability_analyzer.status
        if vulnerability_analyzer is not None
        else "not run / not recorded"
    )
    package_license_analyzer = analyzer_by_name.get("package_license_lookup")
    package_license_lookup_state = (
        package_license_analyzer.status
        if package_license_analyzer is not None
        else "not run / not recorded"
    )
    package_license_summary = (
        f"{len(package_licenses):,} registry package-license record(s) returned; "
        f"{len(declared_package_licenses):,} manifest declaration(s)."
        if package_license_lookup_state == "completed"
        else f"Registry package-license lookup {package_license_lookup_state}; "
        f"{len(declared_package_licenses):,} manifest declaration(s) reported."
    )
    source_security_analyzer = analyzer_by_name.get("source_security")
    source_security_state = (
        source_security_analyzer.status if source_security_analyzer is not None else "not recorded"
    )
    complexity_analyzer = analyzer_by_name.get("complexity")
    complexity_state = (
        complexity_analyzer.status if complexity_analyzer is not None else "not recorded"
    )
    secret_file_candidate_count = sum(finding.id == "REPO-SECRETFILE-001" for finding in findings)
    secret_file_candidates = (
        f'<a href="#finding-{_anchor_id("REPO-SECRETFILE-001")}">'
        f"{secret_file_candidate_count:,} potential local-secrets filename candidate(s)</a> "
        "(filename clue only; values are not inspected)."
        if secret_file_candidate_count
        else "No potential local-secrets filename candidate was recorded; this is not proof that secrets are absent."
    )
    vendored_vulnerabilities = [item for item in vulnerabilities if item.vendored]
    vendored_severity = Counter(display_bucket(item.severity) for item in vendored_vulnerabilities)
    vendored_unrated = (
        f", {vendored_severity['unknown']:,} unrated" if vendored_severity["unknown"] else ""
    )
    vendored_note = (
        f" Of these, {len(vendored_vulnerabilities):,} are in vendored code "
        f"({vendored_severity['critical'] + vendored_severity['high']:,} critical/high{vendored_unrated}), "
        "from lockfiles in vendored folders (--vendored or conventional third-party folders); "
        "they are included in the totals."
        if vendored_vulnerabilities
        else ""
    )
    non_production_vulnerabilities = [item for item in vulnerabilities if item.non_production]
    if non_production_vulnerabilities:
        vendored_note += (
            f" {len(non_production_vulnerabilities):,} come from test-fixture or archived "
            "lockfiles (a folder-name heuristic); they are listed but do not count toward the "
            "Dependencies grade."
        )
    if accepted_note := exceptions_note(advisory_exceptions):
        vendored_note += f" {accepted_note}"
    if vulnerability_lookup_state == "completed":
        vulnerability_summary = (
            f"{len(vulnerabilities):,} known advisory match(es) "
            f"({vulnerability_severity['critical']:,} critical, "
            f"{vulnerability_severity['high']:,} high{unrated_note}); Lookup status: completed."
            f"{vendored_note}"
        )
    elif vulnerability_lookup_state in {"partial", "failed"}:
        vulnerability_summary = (
            f"Known advisory lookup {vulnerability_lookup_state}; "
            f"{len(vulnerabilities):,} match record(s) available{unrated_note}, with incomplete coverage."
            f"{vendored_note}"
        )
    else:
        vulnerability_summary = (
            f"Known advisory lookup {vulnerability_lookup_state}; "
            "advisory exposure was not assessed by this data source."
        )
    if vulnerability_lookup_state == "completed":
        vulnerability_kpi_value = f"{critical_high_vulnerabilities:,}"
        vulnerability_kpi_label = f"Critical/high advisory matches{unrated_note}"
    elif vulnerability_lookup_state in {"partial", "failed"}:
        vulnerability_kpi_value = f"{critical_high_vulnerabilities:,}" if vulnerabilities else "—"
        vulnerability_kpi_label = (
            f"Critical/high results{unrated_note} · lookup {vulnerability_lookup_state}"
        )
    else:
        vulnerability_kpi_value = "—"
        vulnerability_kpi_label = f"Critical/high advisory lookup · {vulnerability_lookup_state}"
    evidence_extras = {
        "security-privacy": vulnerability_facts,
        "dependency-sustainability": dependency_facts + license_facts,
    }
    saved_header = json.loads(results_json)
    report_date = source_scan_date_label(
        finished_at
        if finished_at is not None
        else saved_header.get("finished_at")
        if saved_results_supplied
        else None,
        started_at
        if started_at is not None
        else saved_header.get("started_at")
        if saved_results_supplied
        else None,
    )
    if run_contact is None:
        try:
            run_contact = parse_run_contact(saved_header.get("run_contact"))
        except (RunContactError, TypeError):
            run_contact = None

    def resolve_priority_ref(reference: str) -> str | None:
        if reference.startswith("finding:"):
            value = reference.removeprefix("finding:")
            if value in finding_by_id:
                return "#finding-" + _anchor_id(value)
        if reference.startswith("analyzer:"):
            value = reference.removeprefix("analyzer:")
            if value in analyzer_by_name:
                return "#analyzer-" + _anchor_id(value)
        if reference.startswith(("vulnerability:", "advisory:")) and vulnerabilities:
            value = reference.split(":", 1)[1]
            matched = next(
                (
                    item
                    for item in vulnerabilities
                    if item.advisory_id == value or value in item.aliases
                ),
                None,
            )
            if (
                matched
                and matched
                in sorted(vulnerabilities, key=vulnerability_sort_key)[
                    :MAX_HTML_EVIDENCE_PER_FINDING
                ]
            ):
                return "#" + advisory_anchor(matched)
            return "#evidence-explorer"
        return "#evidence-explorer"

    out = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<link rel="icon" href="data:,">',
        f"<title>CodeSpyglass report — {_e(root_label)}</title>",
        f"<style>{_STYLE}{REPORT_HEADER_STYLE}{PRIORITY_STYLE}{NAVIGATION_STYLE}{NEARBY_STYLE if separate_evidence_page else EXPLORER_STYLE}{SYSTEM_STYLE}{GRAPH_STYLE}{SORTABLE_TABLE_STYLE}{DEVELOPER_STYLE}{EXTERNAL_TOOLS_STYLE}{SECRETS_CRYPTO_STYLE}{BRIEF_STYLE if brief_markup else ''}</style>",
        "</head>",
        "<body>",
        '<a class="skip-link" href="#main">Skip to report content</a>',
        render_report_header(
            root_label,
            report_date,
            "CodeSpyglass assessment",
            run_contact,
            "report",
            sibling_links,
        ),
        '<main id="main">',
        brief_markup + (FULL_DETAIL_OPEN if brief_markup else ""),
        render_report_navigation(
            priorities,
            has_action_plan=bool(json.loads(results_json).get("remediation_plan")),
            has_external_tools=bool(external_tool_runs),
        ).replace(
            'href="evidence.html"',
            'href="evidence.html"' if separate_evidence_page else 'href="#evidence-explorer"',
        ),
        render_system_overview(
            project_structure, repository_activity, composition_graph=composition_graph, escape=_e
        ),
        render_vendored_candidates_html(
            vendored_candidates, scan_scope.folder_decisions, escape=_e
        ),
        render_repository_activity(repository_activity, escape=_e),
        render_developer_activity(developer_activity, escape=_e),
        render_ai_attribution_html(saved_header.get("ai_attribution"), escape=_e),
        render_priority_dashboard(
            priorities,
            escape=_e,
            resolve_ref=resolve_priority_ref,
            include_ungraded=False,
            has_brief=bool(brief_markup),
        ),
        render_secrets_crypto_html(
            saved_header.get("secrets_crypto_review"),
            escape=_e,
            finding_href=lambda rule_id: (
                resolve_priority_ref(f"finding:{rule_id}") or "#evidence-explorer"
            ),
        ),
        render_vendored_trees_html(project_structure.get("vendored_trees"), escape=_e),
        render_ai_readiness_html(saved_header.get("ai_readiness"), escape=_e),
        render_vendored_assessment_html(
            insights, project_structure.get("vendored_trees"), escape=_e
        ),
        render_language_scorecards(project_structure, escape=_e),
        render_external_tool_results(external_tool_runs or (), escape=_e),
        render_sonarqube_html(saved_header.get("sonarqube"), escape=_e),
        render_missing_evidence(
            priorities,
            analyzers,
            language_analysis,
            repository_activity,
            escape=_e,
            collection_reports=project_structure.get("subproject_reports", ()),
        ),
        "" if separate_evidence_page else render_evidence_explorer(results_json),
        '<details class="technical-evidence" id="technical-evidence"><summary>Technical evidence and raw measurements</summary>',
        '<section class="section" id="technical-summary" aria-labelledby="technical-summary-heading">',
        '<h2 id="technical-summary-heading">Scan facts and diligence context</h2>',
        '<p class="section-intro">Supporting observations for technical reviewers. The action priorities and improvement targets are above.</p>',
        '<div class="kpis">',
        f'<div class="kpi"><strong>{len(items):,}</strong><span>Files inventoried</span></div>',
        f'<div class="kpi"><strong>{_e(format_kloc(loc_total))}</strong><span>Nonblank lines — all files</span></div>',
        f'<div class="kpi"><strong>{len(language_counts)}</strong><span>Languages / file formats</span></div>',
        f'<div class="kpi"><strong>{_e(vulnerability_kpi_value)}</strong><span>{_e(vulnerability_kpi_label)}</span></div>',
        f'<div class="kpi"><strong>{len(dependencies):,}</strong><span>Dependency records</span></div>',
        f'<div class="kpi"><strong>{len(coverage_gaps):,}</strong><span>Partial, failed, or skipped checks</span></div>',
        "</div>",
        '<p class="muted">Keep each metric separate: counts describe scan scope; advisory severity comes from its publisher. Metric priorities use their own documented criteria.</p>',
        "<h3>Diligence context for technical reviewers</h3>",
        '<div class="table-wrap" role="group" aria-label="Investor diligence risk summary" tabindex="0"><table class="investor-table"><thead><tr><th scope="col">Area</th><th scope="col">Evidence and investor relevance</th><th scope="col">What to confirm</th></tr></thead><tbody>',
        f'<tr><th scope="row"><a href="#group-security-privacy">Security</a></th><td data-label="Evidence and investor relevance">{_e(vulnerability_summary)} {sum(f.category == "security" for f in findings):,} code-pattern review candidate(s); code check {_e(source_security_state)}. {secret_file_candidates} If affected components are deployed, investigate their exposure and plan fixes. Code and filename patterns are leads for review, not confirmed vulnerabilities or disclosed secrets.</td><td data-label="What to confirm">Check what was analyzed and investigate flagged filenames. Confirm which versions are deployed, whether affected code can run, what is exposed, what protections exist, and who will fix it.</td></tr>',
        f'<tr><th scope="row"><a href="#group-dependency-sustainability">Dependencies &amp; IP</a></th><td data-label="Evidence and investor relevance">{len(dependencies):,} dependency record(s); {_e(package_license_summary)} Dependency and license obligations may affect distribution rights, supportability, and upgrade work.</td><td data-label="What to confirm">Confirm shipped components, license obligations, and exceptions with engineering and counsel; inventory alone does not establish infringement or exposure.</td></tr>',
        f'<tr><th scope="row"><a href="#group-maintainability-changeability">Maintainability &amp; change</a></th><td data-label="Evidence and investor relevance">{sum(f.category == "code_quality" for f in findings):,} complexity/quality review candidate(s); complexity check {_e(complexity_state)}. Concentrated complexity in important workflows can make roadmap changes slower or riskier.</td><td data-label="What to confirm">Check whether complexity coverage supports a conclusion, then assess overlap with roadmap-critical workflows and likely remediation/regression effort with engineering.</td></tr>',
        f'<tr><th scope="row"><a href="#group-data-integrity-architecture">Architecture, data &amp; scale</a></th><td data-label="Evidence and investor relevance">{architecture_candidates:,} data-layer, observability, or standards evidence record(s). Architecture constraints or weak operational visibility may create growth and incident-response questions.</td><td data-label="What to confirm">Confirm runtime topology, tenancy, workload, resilience, and production configuration. Repository clues do not prove deployed behavior or growth capacity.</td></tr>',
        f'<tr><th scope="row"><a href="#group-team-continuity">Team &amp; delivery</a></th><td data-label="Evidence and investor relevance">{continuity_candidates:,} contributor, test, process, or delivery evidence record(s). Concentrated authorship or thin delivery evidence can prompt knowledge-transfer and execution-continuity questions.</td><td data-label="What to confirm">Validate current ownership, team structure, review practices, and delivery metrics. Commit history is not employee identity, productivity, retention likelihood, or proof of key-person dependency.</td></tr>',
        f'<tr><th scope="row"><a href="#analyzers">Evidence coverage</a></th><td data-label="Evidence and investor relevance">{len(coverage_gaps):,} analyzer(s) were partial, failed, or skipped. Gaps limit confidence in areas that otherwise appear quiet.</td><td data-label="What to confirm">Review the scope and reason before interpreting an empty result as a clean area; rerun missing checks where material.</td></tr>',
        "</tbody></table></div>",
        '<p class="muted">No financial loss, remediation cost, deal-price impact, or payback estimate is inferred from code volume or finding counts. Analysts may add separately sourced scenarios.</p>',
        (
            '<p class="muted"><strong>Current metric evidence states:</strong> '
            + _e(
                "; ".join(
                    f"{sum(assessment.status == status for assessment in metric_assessments)} "
                    f"{status.replace('_', ' ')}"
                    for status in (
                        "positive_evidence",
                        "mixed_evidence",
                        "attention_candidate",
                        "insufficient_evidence",
                        "not_assessed",
                        "not_applicable",
                    )
                    if any(assessment.status == status for assessment in metric_assessments)
                )
                or "none available"
            )
            + ". These are evidence states, not scores.</p>"
        ),
        _assessment_status_guide(),
        "</section>",
        '<section class="section" id="metric-groups" aria-labelledby="groups-heading">',
        '<h2 id="groups-heading">Technical detail index</h2>',
        '<p class="section-intro">Browse all review areas. Only metrics with defined priority criteria receive a rating in the overview.</p>',
        f"<details><summary>Browse all {len(_GROUPS)} assessment dimensions</summary>",
        '<div class="grid">',
    ]
    for group in _GROUPS:
        signal_count = len(finding_groups[group.id]) + evidence_extras.get(group.id, 0)
        group_assessments = assessment_groups[group.id]
        analyzer_states = [
            analyzer_by_name[name].status for name in group.analyzers if name in analyzer_by_name
        ]
        if signal_count and any(state in {"partial", "failed"} for state in analyzer_states):
            state_class = "state--partial"
            state_text = "Linked observations · incomplete coverage"
        elif signal_count:
            state_class = "state--evidence"
            state_text = "Linked observations"
        elif any(state in {"partial", "failed"} for state in analyzer_states):
            state_class = "state--partial"
            state_text = "Coverage needs completion"
        elif analyzer_states and all(state == "skipped" for state in analyzer_states):
            state_class = "state--unknown"
            state_text = "Check skipped · see reason"
        elif "skipped" in analyzer_states:
            state_class = "state--partial"
            state_text = "Some checks skipped · see reasons"
        elif analyzer_states:
            state_class = "state--unknown"
            state_text = "No matching observations in this scope"
        else:
            state_class = "state--unknown"
            state_text = "Requires additional assessment"
        out.extend(
            [
                f'<article class="card"><h3><a href="#group-{_attr(group.id)}">{_e(group.title)}</a></h3>',
                f"<p>{_e(group.question)}</p>",
                f'<p><span class="state {state_class}">{_e(state_text)}</span></p>',
                f'<p class="metric-count">{signal_count:,} linked scan record(s)</p>',
                '<p class="muted">Counts include finding, dependency, advisory, and license records.</p>',
            ]
        )
        if (
            not signal_count
            and analyzer_states
            and not any(state in {"partial", "failed", "skipped"} for state in analyzer_states)
        ):
            out.append(
                '<p class="muted">A zero linked-record count is not a conclusion that issues or risks are absent.</p>'
            )
        elif not analyzer_states:
            out.append('<p class="muted">No current analyzer evaluates this dimension.</p>')
        for assessment in group_assessments:
            status_label = assessment.status.replace("_", " ").capitalize()
            metric_anchor = "metric-" + _anchor_id(assessment.metric_id)
            definition = _METRIC_DEFINITIONS.get(assessment.metric_id)
            metric_title = definition.title if definition else assessment.metric_id
            out.append(
                f'<p><a href="#{_attr(metric_anchor)}">{_e(metric_title)} '
                f'<span class="state {_assessment_state_class(assessment.status)}">{_e(status_label)}</span></a></p>'
            )
            out.append(
                f'<p class="muted">{_e(assessment.interpretation or "No interpretation supplied.")}</p>'
            )
            if assessment.recommendation:
                out.append(
                    f'<p class="muted"><strong>Recommendation:</strong> '
                    f"{_e(assessment.recommendation)}</p>"
                )
        out.extend(
            [
                "</article>",
            ]
        )
    out.extend(["</div>", "</details>", "</section>"])

    out.extend(
        [
            '<section class="section" id="project-description" aria-labelledby="description-heading">',
            '<h2 id="description-heading">Project description</h2>',
            '<p class="section-intro">Facts recorded by the scan. File counts, nonblank lines, dependencies and detected files do not establish how well the product works.</p>',
            '<div class="grid">',
            '<div class="panel"><h3>Languages / file formats</h3>',
            '<div class="table-wrap" role="group" aria-label="Language and file format inventory" tabindex="0"><table><thead><tr><th scope="col">Language / file format</th><th scope="col">Files</th><th scope="col">Nonblank lines</th></tr></thead><tbody>',
        ]
    )
    for language in sorted(language_counts, key=str.casefold):
        out.append(
            f"<tr><td>{_e(language)}</td><td>{language_counts[language]:,}</td><td>{_e(format_kloc(language_locs[language]))}</td></tr>"
        )
    out.append("</tbody></table></div>")
    unanalyzed = sorted(
        {
            item.language
            for item in items
            if item.language != "unknown"
            and not has_language_pack(item.path, scan_scope.c_header_language)
        },
        key=str.casefold,
    )
    if unanalyzed:
        out.append(
            '<p class="muted">Recognized with no language pack: '
            + _e(", ".join(unanalyzed))
            + ". Their files and nonblank lines are counted, and no language-pack complexity or "
            "source-security rules run on them. Secret, crypto and front-end checks still read "
            "the files they cover.</p>"
        )
    out.append("</div>")
    if language_analysis:
        out.extend(
            [
                '<div class="panel"><h3>Language pack metrics</h3><p>Raw counts include files classified as generated or third-party. Project-code priorities exclude those files.</p>',
                f'<p class="muted">{_e(LIMITATIONS)}</p>',
                '<div class="table-wrap" role="group" aria-label="Language pack metrics table" tabindex="0"><table><thead><tr>',
                '<th scope="col">Language</th><th scope="col">Status</th><th scope="col">Parsed/total files</th>',
                '<th scope="col">Functions</th><th scope="col">Hotspots</th><th scope="col">Security candidates</th>',
                "</tr></thead><tbody>",
            ]
        )
        for row in summaries(language_analysis):
            table_cells = [
                row["name"],
                row["status"],
                f"{row['files_analyzed']}/{row['files_total']}",
                summary_value(row, "functions"),
                summary_value(row, "hotspots"),
                summary_value(row, "security_candidates"),
            ]
            out.append(
                "<tr>"
                + "".join(
                    f"<td>{_e(str(value) if value is not None else 'unknown')}</td>"
                    for value in table_cells
                )
                + "</tr>"
            )
        out.extend(
            [
                "</tbody></table></div>",
                '<p class="muted">Counts use source files included in this scan; unavailable values are unknown. Individual file measurements and parser details are in <a href="#evidence-explorer" data-explorer-section="source">the full evidence browser</a>.</p></div>',
            ]
        )
        out.extend(
            [
                '<div class="panel"><h3>Capability profile measurements</h3>',
                "<p>Counts sum measured values; callable metrics use maxima. Partial values cover measured subsets only.</p>",
                '<div class="table-wrap" role="group" aria-label="Capability profile metrics table" tabindex="0"><table>',
                '<thead><tr><th scope="col">Pack</th><th scope="col">Profile</th><th scope="col">Metric</th>',
                '<th scope="col">State</th><th scope="col">Value</th><th scope="col">Aggregation</th>',
                '<th scope="col">Measured/applicable files</th></tr></thead><tbody>',
            ]
        )
        for row in summaries(language_analysis):
            if not row["files_total"]:
                continue
            for metric in row["metrics"]:
                cells = [
                    row["name"],
                    row["metric_profile"],
                    metric["metric_id"],
                    metric["status"],
                    metric["value"] if metric["value"] is not None else "unavailable",
                    metric["aggregation"],
                    f"{metric['files_measured']}/{metric['files_applicable']}",
                ]
                out.append(
                    "<tr>" + "".join(f"<td>{_e(str(cell))}</td>" for cell in cells) + "</tr>"
                )
        out.extend(["</tbody></table></div></div>"])
    ecosystems = Counter(dependency.ecosystem for dependency in dependencies)
    out.extend(['<div class="panel"><h3>Dependency inventory</h3>'])
    if ecosystems:
        out.append("<ul>")
        for ecosystem, count in sorted(ecosystems.items(), key=lambda pair: pair[0].casefold()):
            out.append(
                f'<li><a href="#group-dependency-sustainability">{_e(ecosystem)}</a>: '
                f"{count:,} package record(s)</li>"
            )
        out.append("</ul>")
    else:
        out.append("<p>No dependencies were extracted from supported manifests.</p>")
    out.extend(
        [
            (
                "<p>"
                f'<a href="#group-security-privacy">Known advisory lookup: {_e(vulnerability_lookup_state)}</a>; '
                f'<a href="#group-dependency-sustainability">{_e(package_license_summary)}</a>'
                "</p>"
            ),
            f"<p>{binary_count:,} binary file(s) have no lines counted in the file inventory.</p>",
            "</div>",
            "</div>",
        ]
    )
    test_finding = finding_by_id.get("TESTS-DISCOVERED-001") or finding_by_id.get(
        "TESTS-NOTDETECTED-001"
    )
    docs_finding = finding_by_id.get("DOCS-DISCOVERED-001") or finding_by_id.get(
        "DOCS-NOTDETECTED-001"
    )
    coverage_finding = finding_by_id.get("COVERAGE-ARTIFACT-001")
    test_file_count = len(test_finding.evidence) if test_finding else 0
    docs_file_count = len(docs_finding.evidence) if docs_finding else 0
    out.append('<div class="grid">')
    out.extend(
        [
            '<div class="panel"><h3>Tests, documentation &amp; coverage</h3>',
            f"<p>{test_file_count:,} conventional test-path candidate(s); {docs_file_count:,} documentation-path candidate(s).</p>",
        ]
    )
    if test_finding:
        test_anchor = "finding-" + _anchor_id(test_finding.id)
        out.append(f'<p><a href="#{_attr(test_anchor)}">Test discovery details</a></p>')
    if docs_finding:
        docs_anchor = "finding-" + _anchor_id(docs_finding.id)
        out.append(f'<p><a href="#{_attr(docs_anchor)}">Documentation discovery details</a></p>')
    if coverage_finding:
        coverage_anchor = "finding-" + _anchor_id(coverage_finding.id)
        out.append(
            f'<p><a href="#{_attr(coverage_anchor)}">{len(coverage_finding.evidence):,} test-coverage file record(s)</a></p>'
        )
        out.append("<ul>")
        for coverage_evidence in coverage_finding.evidence[:MAX_HTML_EVIDENCE_PER_FINDING]:
            path = (
                f'<code class="path">{_e(coverage_evidence.path)}</code>'
                if coverage_evidence.path
                else "Test-coverage file"
            )
            detail = (
                f" — {_e(format_line_prose(coverage_evidence.detail))}"
                if coverage_evidence.detail
                else ""
            )
            out.append(f"<li>{path}{detail}</li>")
        if len(coverage_finding.evidence) > MAX_HTML_EVIDENCE_PER_FINDING:
            out.append(
                f'<li>{len(coverage_finding.evidence) - MAX_HTML_EVIDENCE_PER_FINDING:,} additional record(s) in <a href="#evidence-explorer" data-explorer-section="findings" data-explorer-search="COVERAGE-ARTIFACT-001">the full evidence browser</a>.</li>'
            )
        out.append("</ul>")
        out.append(
            '<p class="muted">Line totals and percentages come from each supplied coverage report. The scan does not combine them or verify that they cover the same files, so no overall test-coverage percentage is calculated.</p>'
        )
    else:
        out.append(
            "<p>No supported test-coverage file was found. This does not mean tests lack coverage.</p>"
        )
    out.append(
        '<p class="muted">Test and documentation counts use conventional path/name clues; they do not measure completeness, execution, or effectiveness.</p></div>'
    )
    repository_findings = [
        finding
        for finding in findings
        if finding.category
        in {"repository_hygiene", "repository_structure", "repository_configuration"}
    ]
    out.extend(['<div class="panel"><h3>Repository organization evidence</h3>'])
    if repository_findings:
        out.append("<ul>")
        for finding in repository_findings:
            anchor = "finding-" + _anchor_id(finding.id)
            out.append(
                f'<li><a href="#{_attr(anchor)}">{_e(finding.title)}</a>: '
                f"{len(finding.evidence):,} evidence record(s)</li>"
            )
        out.append("</ul>")
    else:
        out.append("<p>No repository organization candidates were reported.</p>")
    out.append(
        '<p class="muted">These findings are rule-based repository clues, not an organization or maintainability grade.</p></div>'
    )
    out.append("</div>")
    if application_layers is not None:
        layer_summary = application_layer_summary(list(items), list(application_layers))
        classified = sum(
            values["files"] for layer, values in layer_summary.items() if layer != "unknown"
        )
        out.extend(
            [
                '<div class="panel"><h3>Application layer clues</h3>',
                f"<p>{classified:,} of {len(items):,} inventoried files received an unambiguous path/extension classification.</p>",
                "<ul>",
            ]
        )
        for layer, values in layer_summary.items():
            out.append(
                f"<li>{_e(layer)}: {values['files']:,} files, {_e(format_kloc(values['loc']))} nonblank lines</li>"
            )
        out.extend(
            [
                (
                    '</ul><p class="muted">Classification rules are path and extension heuristics. '
                    '<a href="#evidence-explorer" data-explorer-section="layers">Browse per-file classifications</a>.</p></div>'
                )
            ]
        )
    out.extend(
        [
            "</section>",
            '<section class="section" id="metric-details" aria-labelledby="details-heading">',
            '<h2 id="details-heading">Metric explanations and evidence</h2>',
            '<p class="section-intro">Assessment confidence describes confidence in the evidence interpretation, not a judgment of overall product quality.</p>',
        ]
    )
    for group in _GROUPS:
        group_findings = finding_groups[group.id]
        group_assessments = assessment_groups[group.id]
        out.extend(
            [
                f'<section class="section" id="group-{_attr(group.id)}" aria-labelledby="heading-{_attr(group.id)}">',
                f'<h3 id="heading-{_attr(group.id)}">{_e(group.title)}</h3>',
                f"<p>{_e(group.question)}</p>",
                '<p class="muted">Supporting evidence by technical area. See the priority overview for rated metrics, actions, and improvement targets.</p>',
            ]
        )
        if group_assessments:
            out.append('<div class="grid" role="group" aria-label="Metric evidence assessments">')
            for assessment in group_assessments:
                state_label = assessment.status.replace("_", " ").capitalize()
                state_class = _assessment_state_class(assessment.status)
                metric_anchor = "metric-" + _anchor_id(assessment.metric_id)
                out.extend(
                    [
                        f'<article class="card" id="{_attr(metric_anchor)}">',
                        f"<h4><code>{_e(assessment.metric_id)}</code></h4>",
                        f'<p><span class="state {state_class}">{_e(state_label)}</span> · confidence {_e(assessment.confidence)}</p>',
                        f"<p>{_e(assessment.interpretation or 'No interpretation supplied.')}</p>",
                        f'<p class="muted">{_coverage_description(assessment.coverage)}</p>',
                    ]
                )
                if assessment.recommendation:
                    out.append(
                        f"<p><strong>Analyst recommendation:</strong> "
                        f"{_e(assessment.recommendation)}</p>"
                    )
                if assessment.evidence_refs:
                    out.append("<details><summary>Evidence references</summary><ul>")
                    for reference in assessment.evidence_refs:
                        if reference.startswith("finding:"):
                            finding_id = reference.removeprefix("finding:")
                            target = "finding-" + _anchor_id(finding_id)
                            out.append(
                                f'<li><a href="#{_attr(target)}">Finding {_e(finding_id)}</a></li>'
                            )
                        elif reference.startswith("analyzer:"):
                            analyzer_name = reference.removeprefix("analyzer:")
                            if analyzer_name in analyzer_by_name:
                                target = "analyzer-" + _anchor_id(analyzer_name)
                                out.append(
                                    f'<li><a href="#{_attr(target)}">Analyzer status: '
                                    f"{_e(analyzer_name)}</a></li>"
                                )
                            else:
                                out.append(
                                    f"<li>Analyzer status unavailable: {_e(analyzer_name)}</li>"
                                )
                        elif reference.startswith("vulnerability:"):
                            advisory_id = reference.removeprefix("vulnerability:")
                            out.append(
                                f'<li><a href="#known-vulnerability-results">Advisory {_e(advisory_id)} in vulnerability results</a></li>'
                            )
                        else:
                            out.append(f"<li>{_e(reference)}</li>")
                    out.append("</ul></details>")
                if assessment.limitations:
                    out.append("<details><summary>Assessment limits</summary><ul>")
                    out.extend(f"<li>{_e(item)}</li>" for item in assessment.limitations)
                    out.append("</ul></details>")
                definition = _METRIC_DEFINITIONS.get(assessment.metric_id)
                if definition:
                    out.extend(
                        [
                            "<details><summary>Metric definition and method</summary>",
                            f"<p><strong>Why it is measured:</strong> {_e(definition.purpose)}</p>",
                            f"<p><strong>Method:</strong> {_e(definition.method)}</p>",
                            f"<p><strong>Scope and limits:</strong> {_e(definition.scope)}</p>",
                            "</details>",
                        ]
                    )
                out.append("</article>")
            out.append("</div>")
        relevant_analyzers = [
            analyzer_by_name[name] for name in group.analyzers if name in analyzer_by_name
        ]
        if relevant_analyzers:
            out.append("<details><summary>Relevant analyzer coverage</summary><ul>")
            for analyzer in relevant_analyzers:
                detail = f" — {analyzer.message}" if analyzer.message else ""
                out.append(f"<li>{_e(analyzer.name)}: {_e(analyzer.status)}{_e(detail)}</li>")
            out.append("</ul></details>")
        elif not group.analyzers:
            out.append(
                '<p class="muted">This scan has no direct check for this review area. It remains visible to show what has not been assessed.</p>'
            )
        else:
            out.append(
                '<p class="muted">No analyzer status was emitted for the configured analyzer(s) in this group; coverage is unknown.</p>'
            )
        if relevant_analyzers or group_findings or group_assessments:
            out.append("<p><strong>Metrics in scope:</strong></p><ul>")
            for submetric in group.submetrics:
                out.append(f"<li>{_e(submetric)}</li>")
            out.append("</ul>")
        group_method = _GROUP_METHODS.get(group.id)
        if group_method:
            out.extend(
                [
                    "<details><summary>Current measurement approach and limits</summary>",
                    f"<p>{_e(group_method)}</p>",
                    "</details>",
                ]
            )
        usage_note = usage_statement(dependency_usage)
        if usage_note and group.id in {"security-privacy", "dependency-sustainability"}:
            out.append(
                f"<p><strong>Where to act:</strong> {_e(usage_note)} "
                f'<a href="{_e(USAGE_EVIDENCE_URL)}">See the responsible direct dependencies and '
                "the files that import each vulnerable package</a>.</p>"
            )
        if group.id == "security-privacy" and vulnerabilities:
            out.append(render_ready(dependency_usage))
            out.append(render_advisory_preview(vulnerabilities, escape=_e))
        if group.id == "security-privacy" and advisory_exceptions:
            out.append(render_exceptions(advisory_exceptions))
        if group.id == "dependency-sustainability":
            if dependencies:
                out.append(
                    f"<details><summary>Dependency records ({len(dependencies):,})</summary>"
                    '<div class="table-wrap" role="group" aria-label="Dependency records table" tabindex="0"><table><thead><tr><th scope="col">Ecosystem</th><th scope="col">Package</th><th scope="col">Version</th><th scope="col">Source</th></tr></thead><tbody>'
                )
                for dependency in dependencies[:MAX_HTML_EVIDENCE_PER_FINDING]:
                    out.append(
                        "<tr>"
                        f"<td>{_e(dependency.ecosystem)}</td>"
                        f"<td>{_e(dependency.name)}</td>"
                        f"<td>{_e(dependency.version)} ({_e(dependency.version_kind)})</td>"
                        f"<td>{_e(dependency.source_path)}</td>"
                        "</tr>"
                    )
                if len(dependencies) > MAX_HTML_EVIDENCE_PER_FINDING:
                    out.append(
                        f'<tr><td colspan="4">{len(dependencies) - MAX_HTML_EVIDENCE_PER_FINDING:,} additional record(s) are in <a href="#evidence-explorer" data-explorer-section="dependencies">the full evidence browser</a>.</td></tr>'
                    )
                out.append("</tbody></table></div></details>")
            if declared_package_licenses or package_licenses:
                out.append("<details><summary>License evidence</summary><ul>")
                for declaration in declared_package_licenses[:MAX_HTML_EVIDENCE_PER_FINDING]:
                    out.append(
                        f"<li>Declared: {_e(declaration.package)} — {_e(declaration.license)}; "
                        f"source {_e(declaration.source_path)}; confidence {_e(declaration.confidence)}.</li>"
                    )
                for package_license in package_licenses[:MAX_HTML_EVIDENCE_PER_FINDING]:
                    licenses = ", ".join(package_license.licenses) or "No identifier supplied"
                    violations = (
                        ", ".join(package_license.violations) or "No allowlist violation reported"
                    )
                    out.append(
                        f"<li>Registry metadata: {_e(package_license.package)}@{_e(package_license.version)} — "
                        f"{_e(licenses)}; {_e(violations)}; source {_e(package_license.source_path or 'not supplied')}.</li>"
                    )
                if len(declared_package_licenses) > MAX_HTML_EVIDENCE_PER_FINDING:
                    out.append(
                        f'<li>{len(declared_package_licenses) - MAX_HTML_EVIDENCE_PER_FINDING:,} additional manifest license record(s) are in <a href="#evidence-explorer" data-explorer-section="declarations">the full evidence browser</a>.</li>'
                    )
                if len(package_licenses) > MAX_HTML_EVIDENCE_PER_FINDING:
                    out.append(
                        f'<li>{len(package_licenses) - MAX_HTML_EVIDENCE_PER_FINDING:,} additional registry license record(s) are in <a href="#evidence-explorer" data-explorer-section="licenses">the full evidence browser</a>.</li>'
                    )
                out.append(
                    "<li>These records are evidence for review, not a legal conclusion.</li></ul></details>"
                )
        if not group_findings and (relevant_analyzers or group_assessments):
            out.append(
                '<p class="muted">No finding records are linked to this group in this scan. This does not establish that no issues exist.</p>'
            )
        for finding in group_findings:
            finding_anchor = "finding-" + _anchor_id(finding.id)
            out.extend(
                [
                    f'<details class="finding" id="{_attr(finding_anchor)}">',
                    f'<summary><span class="finding-id">{_e(finding.id)} · {_e(finding.category)}</span> — {_e(finding.title)}</summary>',
                    '<div class="finding-content">',
                    f"<p>{_e(format_line_prose(finding.summary))}</p>",
                ]
            )
            if finding.severity or finding.confidence:
                out.append('<p class="muted">')
                if finding.severity:
                    out.append(f"Severity: {_e(finding.severity)}. ")
                if finding.confidence:
                    out.append(f"Confidence: {_e(finding.confidence)}.")
                out.append("</p>")
            evidence = finding.evidence[:MAX_HTML_EVIDENCE_PER_FINDING]
            if evidence:
                out.append(
                    f'<details><summary>Evidence ({len(finding.evidence):,} record(s))</summary><ul class="evidence-list">'
                )
                for item in evidence:
                    path = (
                        f'<code class="path">{_e(item.path)}</code>' if item.path else _e(item.kind)
                    )
                    detail = f" — {_e(format_line_prose(item.detail))}" if item.detail else ""
                    out.append(f"<li>{path}{detail}</li>")
                if len(finding.evidence) > len(evidence):
                    out.append(
                        f'<li>{len(finding.evidence) - len(evidence):,} additional evidence record(s) are available in <a href="#evidence-explorer" data-explorer-section="findings" data-explorer-search="{_attr(finding.id)}">the full evidence browser</a>.</li>'
                    )
                out.append("</ul></details>")
            if finding.limitations:
                out.append("<details><summary>Limitations</summary><ul>")
                out.extend(f"<li>{_e(limitation)}</li>" for limitation in finding.limitations)
                out.append("</ul></details>")
            out.append(
                f'<a class="top-link" href="#group-{_attr(group.id)}">Back to {_e(group.title)}</a> · '
                '<a class="top-link" href="#summary">Back to summary</a></div></details>'
            )
        out.append(
            '<p><a class="top-link" href="#metric-groups">Back to assessment dimensions</a></p>'
        )
        out.append("</section>")
    if other_findings:
        out.extend(
            [
                '<section class="section" id="other-evidence" aria-labelledby="other-heading">',
                '<h3 id="other-heading">Other scan evidence</h3>',
            ]
        )
        for finding in other_findings:
            finding_anchor = "finding-" + _anchor_id(finding.id)
            out.extend(
                [
                    f'<details class="finding" id="{_attr(finding_anchor)}">',
                    f'<summary><span class="finding-id">{_e(finding.id)} · {_e(finding.category)}</span> — {_e(finding.title)}</summary>',
                    '<div class="finding-content">',
                    f"<p>{_e(format_line_prose(finding.summary))}</p>",
                ]
            )
            if finding.evidence:
                out.append(
                    f"<details><summary>Evidence ({len(finding.evidence):,} record(s))</summary><ul>"
                )
                for item in finding.evidence[:MAX_HTML_EVIDENCE_PER_FINDING]:
                    path = (
                        f'<code class="path">{_e(item.path)}</code>' if item.path else _e(item.kind)
                    )
                    detail = f" — {_e(format_line_prose(item.detail))}" if item.detail else ""
                    out.append(f"<li>{path}{detail}</li>")
                if len(finding.evidence) > MAX_HTML_EVIDENCE_PER_FINDING:
                    out.append(
                        f'<li>{len(finding.evidence) - MAX_HTML_EVIDENCE_PER_FINDING:,} additional evidence record(s) are available in <a href="#evidence-explorer" data-explorer-section="findings" data-explorer-search="{_attr(finding.id)}">the full evidence browser</a>.</li>'
                    )
                out.append("</ul></details>")
            out.append(
                '<a class="top-link" href="#other-evidence">Back to other scan evidence</a> · '
                '<a class="top-link" href="#summary">Back to summary</a></div></details>'
            )
        out.append("</section>")
    out.extend(["</section>"])

    out.extend(
        [
            '<section class="section" id="analyzers" aria-labelledby="analyzer-heading">',
            '<h2 id="analyzer-heading">Check status</h2>',
            '<div class="table-wrap" role="group" aria-label="Check status table" tabindex="0"><table><thead><tr><th scope="col">Check</th><th scope="col">Status</th><th scope="col">Details</th></tr></thead><tbody>',
        ]
    )
    for analyzer in analyzers:
        analyzer_anchor = "analyzer-" + _anchor_id(analyzer.name)
        out.append(
            f'<tr id="{_attr(analyzer_anchor)}"><td>{_e(analyzer.name)}</td>'
            f"<td>{_e(analyzer.status)}</td><td>{_e(analyzer.message or '')}</td></tr>"
        )
    if not analyzers:
        out.append("<tr><td>Inventory</td><td>completed</td><td>File inventory produced.</td></tr>")
    out.extend(["</tbody></table></div>"])
    if limitations:
        out.extend(["<h3>Scan limitations</h3><ul>"])
        out.extend(f"<li>{_e(limitation)}</li>" for limitation in limitations)
        out.append("</ul>")
    out.extend(
        [
            "</section>",
            '<section class="section" id="scope" aria-labelledby="scope-heading">',
            '<h2 id="scope-heading">Scan scope</h2>',
            '<div class="table-wrap" role="group" aria-label="Scan scope table" tabindex="0"><table><tbody>',
            f'<tr><th scope="row">Scan profile</th><td>{_e(scan_scope.analysis_profile)}</td></tr>',
            f'<tr><th scope="row">Hidden files included</th><td>{"Yes" if scan_scope.include_hidden else "No"}</td></tr>',
            *(
                [
                    '<tr><th scope="row">Hidden CI configuration admitted by convention</th><td>'
                    f"{scan_scope.conventional_ci_files_admitted} file(s)"
                    + (
                        f", {scan_scope.conventional_ci_files_excluded} more excluded by user patterns"
                        if scan_scope.conventional_ci_files_excluded
                        else ""
                    )
                    + f"; paths: {_scope_list(scan_scope.conventional_ci_paths)}</td></tr>"
                ]
                if scan_scope.conventional_ci_paths
                else []
            ),
            f'<tr><th scope="row">Symbolic links followed</th><td>{"Yes" if scan_scope.follow_symlinks else "No"}</td></tr>',
            '<tr><th scope="row">SQL dialect</th><td>'
            + _e(
                scope_dialect_text(
                    scan_scope.sql_dialect,
                    scan_scope.sql_dialect_basis,
                    scan_scope.sql_dialect_evidence,
                    scan_scope.sql_dialect_candidates,
                )
            )
            + "</td></tr>",
            f'<tr><th scope="row">Git history dates</th><td>Start: {_e(scan_scope.history_since or "no date limit")}; end: {_e(scan_scope.history_until or "no date limit")}</td></tr>',
            f'<tr><th scope="row">Files/folders excluded by user</th><td>{_scope_list(scan_scope.exclude_patterns)}</td></tr>',
            f'<tr><th scope="row">Declared vendored folders (third-party for code metrics, still checked for advisories)</th><td>{_scope_list(scan_scope.vendored_patterns)}</td></tr>',
            f'<tr><th scope="row">Folders skipped by default</th><td>{_scope_list(scan_scope.default_ignored_directories)}</td></tr>',
            f'<tr><th scope="row">Report files/folders excluded from scan</th><td>{_scope_list(scan_scope.excluded_output_paths)}</td></tr>',
            f'<tr><th scope="row">Supplied developer identity file inside this folder excluded from inventory</th><td>{"Yes (path omitted)" if scan_scope.identity_mapping_file_excluded else "Not applicable (no identity file supplied inside this folder)"}</td></tr>',
            "</tbody></table></div>",
            folder_selection_html(saved_header.get("folder_selection")),
            "</section>",
            "</details>",
            '<section class="section" id="scoring" aria-labelledby="scoring-heading">',
            '<h2 id="scoring-heading">Rating guide</h2>',
            "<p>Each rated metric uses a five-point action scale. Open a metric to see its exact criteria and the evidence behind its rating.</p>",
            priority_legend(),
            (
                '<p class="muted">More information needed and context are kept separate from the scale. A best-practice rating applies only to that measured check. Improvement targets are conditional on meeting the stated criterion; no overall score or cost estimate is calculated.</p>'
                if not brief_markup
                else f'<p class="muted">More information needed and context are kept separate from the scale. A best-practice rating applies only to that measured check. The overall grade and area grades in the opening brief are a heuristic roll-up of these metric ratings: each area takes its worst graded signal, raised one step when enough of its graded signals are healthy (the brief states the rule, and each area that earned the step says so), and the overall grade averages the graded areas, held within a configured number of steps of the weakest area (two by default; see the thresholds listed at the end of this report). Five-point levels map to letters: {GRADE_LEVEL_MAP}. There is no E. Unmeasured areas are excluded rather than assumed healthy. Improvement targets are conditional on meeting the stated criterion; no cost estimate is calculated.</p>'
            ),
            "</section>",
            '<footer>CodeSpyglass is a decision-support tool. Review evidence, scope, and limitations before drawing conclusions. <a href="#top">Return to top</a></footer>',
            (FULL_DETAIL_CLOSE + render_thresholds(insights or {}) if brief_markup else "")
            + "</main>",
            render_sortable_tables_script() + (BRIEF_SCRIPT if brief_markup else ""),
            "</body>",
            "</html>",
            "",
        ]
    )
    markup = "\n".join(out)
    if separate_evidence_page:
        markup = markup.replace("</body>", render_nearby_details_script() + "\n</body>")
        markup = link_separate_evidence(markup)
    return markup
