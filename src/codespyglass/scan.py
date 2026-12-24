"""Local scan orchestration and artifact writing."""

from __future__ import annotations

import inspect
import json
import os
import platform
import sys
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, replace
from datetime import UTC, datetime
from functools import wraps
from pathlib import Path
from time import perf_counter
from typing import Any, ParamSpec, TypeVar, cast

from codespyglass import ai_attribution as ai_attribution_module
from codespyglass.advisory_exceptions import (
    ExceptionFile,
    ExceptionOutcome,
    annotate_assessments,
    apply_exceptions,
    detect_exception_files,
    exceptions_note,
    load_exception_file,
)
from codespyglass.advisory_fixes import ready_to_apply, with_usage
from codespyglass.analyzer_reasons import record_reasons
from codespyglass.analyzers.ai_readiness import analyze_ai_readiness
from codespyglass.analyzers.application_layers import (
    LayerClassification,
    classify_application_layers,
)
from codespyglass.analyzers.complexity import analyze_python_complexity
from codespyglass.analyzers.data_layer import analyze_data_layer
from codespyglass.analyzers.dependencies import (
    Dependency,
    discover_dependencies,
    is_supported_manifest,
    unread_split,
)
from codespyglass.analyzers.frontend_accessibility import analyze_frontend_accessibility
from codespyglass.analyzers.git_history import analyze_git_history_detail
from codespyglass.analyzers.inventory import FileInventory, inventory_file
from codespyglass.analyzers.license_files import analyze_license_files
from codespyglass.analyzers.notebook import notebook_inventory_note
from codespyglass.analyzers.observability import analyze_observability_standards
from codespyglass.analyzers.osv_scanner import (
    DEFAULT_LOOKUP_TIMEOUT_SECONDS,
    Mode,
    OsvScanResult,
    run_osv_scanner,
)
from codespyglass.analyzers.package_licenses import (
    DeclaredPackageLicense,
    discover_declared_package_licenses,
)
from codespyglass.analyzers.process_artifacts import analyze_process_artifacts
from codespyglass.analyzers.repository import analyze_repository
from codespyglass.analyzers.secret_corroboration import corroborate, gitleaks_source, host_source
from codespyglass.analyzers.secret_scan import DEFAULT_HISTORY_COMMITS
from codespyglass.analyzers.secrets_crypto import (
    ANALYZER_NAMES as SECRETS_CRYPTO_ANALYZERS,
)
from codespyglass.analyzers.secrets_crypto import (
    review_secrets_and_crypto,
    unavailable_review,
)
from codespyglass.analyzers.security import analyze_python_security
from codespyglass.analyzers.tests_docs import analyze_tests_docs, tests_docs_message
from codespyglass.assessments import build_metric_assessments
from codespyglass.clone_state import CloneState, clone_notices, detect_clone_states
from codespyglass.composition_graph import (
    MAX_GRAPH_FILES,
    build_composition_graph,
    build_inventory_tree_files,
    composition_status_message,
    validate_graph_max_bytes,
    validate_graph_max_call_sites,
    validate_graph_max_nodes,
)
from codespyglass.developer_report import DeveloperCollection, collect_developer_report
from codespyglass.developer_rework import DEFAULT_WINDOW_DAYS as DEFAULT_REWORK_WINDOW_DAYS
from codespyglass.discovery import (
    CONVENTIONAL_CI_PATTERNS,
    IGNORED_DIRECTORIES,
    admitted_by_convention,
    count_excluded_conventional_ci_files,
    discover_files,
    folder_filter,
    relative_exclusions,
)
from codespyglass.file_classification import without_lockfile_loc
from codespyglass.folder_selection import (
    CONTRACT_VERSION as FOLDER_SELECTION_CONTRACT_VERSION,
)
from codespyglass.folder_selection import (
    FolderChoices,
    FolderSelection,
    build_folder_selection,
    purpose_kinds,
)
from codespyglass.git_history_bounds import analyzer_window
from codespyglass.identity_crypto import encrypt_identity_map
from codespyglass.identity_mapping import IdentityMapping
from codespyglass.insights.enrich import InsightOptions, build_insights
from codespyglass.insights.vendored_assessment import assessed_tree_paths
from codespyglass.languages.runner import (
    SourceAnalysis,
    analyze_language_bundle,
    analyzer_statuses,
)
from codespyglass.languages.source_origin import (
    declared_vendored_paths,
    generated_bundle_paths,
    generated_bundles_scope,
    record_generated_bundles,
)
from codespyglass.models import (
    AnalyzerState,
    AnalyzerStatus,
    Evidence,
    Finding,
    MetricCoverage,
    ScanScope,
)
from codespyglass.optional_tools import (
    DEFAULT_TOOL_MAX_BYTES,
    DEFAULT_TOOL_MAX_FILES,
    validate_tool_limits,
)
from codespyglass.orm_snapshots import without_schema_snapshot_loc
from codespyglass.priorities import build_priority_assessments, refresh_exposed_secrets
from codespyglass.reachability_tools import relevant_reachability_tools
from codespyglass.remediation import build_remediation_plan
from codespyglass.renderers.csv import render_inventory_csv
from codespyglass.renderers.evidence_explorer import render_evidence_report
from codespyglass.renderers.html import render_html_report
from codespyglass.renderers.json import render_results
from codespyglass.renderers.markdown import render_findings_report, render_report
from codespyglass.renderers.remediation import render_remediation_report
from codespyglass.report_context import build_report_context
from codespyglass.report_links import SiblingReportLink
from codespyglass.repository_activity import (
    HISTORY_COMMIT_LIMIT,
    ActivityMode,
    RepositoryActivityReport,
    activity_status_message,
    collect_repository_activity,
)
from codespyglass.run_contact import RunContact
from codespyglass.scope import in_scope_paths
from codespyglass.sql_dialect_inference import (
    SqlDialectSelection,
    select_sql_dialect,
    selection_findings,
)
from codespyglass.subprojects import SubprojectDiscovery, discover_subprojects
from codespyglass.vendored_candidates import (
    VendoredSuggestions,
    find_vendored_candidates,
    folder_decisions,
)

OUTPUT_FILES = (
    "report.html",
    "evidence.html",
    "report.md",
    "findings.md",
    "files.csv",
    "results.json",
    "remediation.html",
    "developer-identities.enc.json",
)
T = TypeVar("T")
P = ParamSpec("P")


def _with_declared_vendored(scan: Callable[P, None]) -> Callable[P, None]:
    """Run one scan with its ``vendored`` globs as the scan-scoped vendored declaration.

    Every classifier call during the scan (inventory categories, source origin,
    dependency scope, insights) reads the declaration, so analyzers need no extra
    parameter; nested child scans declare their own re-rooted patterns. A tree to
    assess on its own (``assess_vendored``) is vendored too.
    """
    signature = inspect.signature(scan)

    @wraps(scan)
    def run(*args: P.args, **kwargs: P.kwargs) -> None:
        bound = signature.bind(*args, **kwargs)
        assessed = tuple(bound.arguments.get("assess_vendored", ()))
        patterns = tuple(dict.fromkeys((*bound.arguments.get("vendored", ()), *assessed)))
        bound.arguments["vendored"] = patterns
        with declared_vendored_paths(patterns), generated_bundles_scope():
            scan(*bound.args, **bound.kwargs)

    return run


_EXTERNAL_ATTRIBUTION = (
    "Optional upstream evidence is attributed separately from CodeSpyglass metric ratings."
)


def _warn_incomplete_lookups(result: OsvScanResult, include_licenses: bool) -> None:
    """Print a stderr warning when a dependency lookup ended partial (#195).

    The report records the same partial state; the warning makes a timed-out or
    failed lookup visible in the console and in any captured scan log as well.
    The messages are composed by the OSV adapter and contain no scanner output.
    """
    if result.status == "partial":
        print(
            "codespyglass: warning: vulnerability lookup is incomplete: "
            + (result.message or "OSV-Scanner did not complete."),
            file=sys.stderr,
        )
    if include_licenses and result.license_status == "partial":
        print(
            "codespyglass: warning: package-license lookup is incomplete: "
            + (result.license_message or "license metadata is partial."),
            file=sys.stderr,
        )


def _external_status_message(run: Mapping[str, Any]) -> str:
    """The run's specific reason (limits and counts, coverage, omissions), then attribution."""
    reason = run.get("reason")
    if isinstance(reason, str) and reason.strip():
        return f"{reason.strip()} {_EXTERNAL_ATTRIBUTION}"
    return _EXTERNAL_ATTRIBUTION


def _developer_reasons(report: Mapping[str, Any]) -> str:
    """Counts, and why developer activity is partial, per repository record."""
    totals = report.get("totals") or {}
    counts = (
        f" {totals.get('commits') or 0:,} commit(s) by {totals.get('developers') or 0:,} "
        f"developer(s) from {len(report.get('repositories') or [])} repository record(s)."
    )
    detail = record_reasons(
        (
            (str(row.get("path")), str(row.get("status")), row.get("reason"))
            for row in report.get("repositories") or []
            if isinstance(row, Mapping)
        ),
        noun="repository",
    )
    return counts + (f" {detail}" if detail else "")


def _run_isolated(
    name: str, analyzer: Callable[[], T], fallback: T
) -> tuple[T, AnalyzerStatus | None, Finding | None]:
    try:
        return analyzer(), None, None
    except Exception as exc:  # noqa: BLE001 - isolate unexpected analyzer failures by design
        message = f"Analyzer failed ({type(exc).__name__}); remaining analyzers continued."
        safe_name = "".join(character if character.isalnum() else "_" for character in name.upper())
        status = AnalyzerStatus(name=name, status="failed", message=message)
        finding = Finding(
            id=f"ANALYZER-FAILED-{safe_name}",
            category="analyzer_status",
            title=f"{name.replace('_', ' ').title()} analyzer failed",
            summary=message,
            evidence=[Evidence(kind="analyzer_error", detail=type(exc).__name__)],
            limitations=["Other analyzer results may still be available in this scan."],
        )
        return fallback, status, finding


def _ai_readiness_message(section: dict[str, Any] | None) -> str:
    if not section or section.get("score") is None:
        return "No AI readiness signal had enough evidence to grade."
    return (
        f"AI readiness grade {section.get('grade')} ({section.get('score')}/100); "
        "graded separately from code quality."
    )


def _build_insights(
    root: Path,
    serialized_results: str,
    repository_paths: list[str],
    options: InsightOptions,
    since: str | None,
    until: str | None,
    clones: Sequence[CloneState] = (),
) -> dict[str, Any] | None:
    """Derived insights never fail a scan; a failure is recorded and the report degrades."""
    try:
        return build_insights(
            root,
            json.loads(serialized_results),
            repository_paths,
            options,
            since=since,
            until=until,
            clones=clones,
        )
    except Exception as exc:  # noqa: BLE001 - isolate optional enrichment from the scan
        return {
            "version": "1.0",
            "status": "failed",
            "reason": f"Insight generation failed ({type(exc).__name__}).",
        }


def _stage_text(destination: Path, content: str, sensitive: bool = False) -> Path:
    mode = 0o600 if sensitive else 0o666
    temporary = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.tmp")
    descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
    open_descriptor: int | None = descriptor
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            open_descriptor = None
            stream.write(content)
        return temporary
    except BaseException:
        if open_descriptor is not None:
            os.close(open_descriptor)
        temporary.unlink(missing_ok=True)
        raise


def _atomic_write_artifacts(artifacts: dict[Path, tuple[str, bool]]) -> None:
    staged: list[tuple[Path, Path]] = []
    try:
        for destination, (content, sensitive) in artifacts.items():
            staged.append((destination, _stage_text(destination, content, sensitive)))
        for destination, temporary in staged:
            os.replace(temporary, destination)
    finally:
        for _, temporary in staged:
            temporary.unlink(missing_ok=True)


def osv_scope_paths(
    root: Path,
    excludes: tuple[str, ...] = (),
    include_hidden: bool = False,
    exclude_paths: tuple[Path, ...] = (),
) -> frozenset[str]:
    """Compatibility name for the shared scope set (see codespyglass.scope.in_scope_paths)."""
    return in_scope_paths(
        root, excludes=excludes, include_hidden=include_hidden, exclude_paths=exclude_paths
    )


def _activity_window(report: RepositoryActivityReport) -> str:
    """The history window repository activity covered, comparable with git_history's."""
    measured = [record for record in report.repositories if record.commits is not None]
    root = next((record for record in measured if record.path == "."), None)
    if root is not None:
        return " " + analyzer_window(
            root.commits,
            root.first_commit_at,
            root.last_commit_at,
            commit_limit=root.commit_limit,
            limit_reached=root.commit_limit_reached,
            complete=root.status == "completed",
            subject="Root repository history read",
        )
    if not measured:
        return ""
    firsts = [record.first_commit_at for record in measured if record.first_commit_at]
    lasts = [record.last_commit_at for record in measured if record.last_commit_at]
    return " " + analyzer_window(
        sum(record.commits or 0 for record in measured),
        min(firsts) if firsts else None,
        max(lasts) if lasts else None,
        commit_limit=measured[0].commit_limit,
        limit_reached=any(record.commit_limit_reached for record in measured),
        complete=all(record.status == "completed" for record in measured),
        subject=f"History read across {len(measured)} repositories (commit records summed)",
    )


def _developer_window(report: Mapping[str, Any]) -> str:
    """The history window developer activity covered, comparable with git_history's."""
    repositories = [
        record
        for record in report.get("repositories") or []
        if isinstance(record, Mapping) and record.get("commits") is not None
    ]
    root = next((record for record in repositories if record.get("path") == "."), None)
    if root is not None:
        return " " + analyzer_window(
            root.get("commits"),
            root.get("first_commit_at"),
            root.get("last_commit_at"),
            commit_limit=HISTORY_COMMIT_LIMIT,
            limit_reached=bool(root.get("commit_limit_reached")),
            complete=root.get("status") == "completed",
            subject="Root repository history read",
        )
    totals = report.get("totals") or {}
    if not repositories or totals.get("commits") is None:
        return ""
    return " " + analyzer_window(
        totals.get("commits"),
        report.get("first_commit_at"),
        report.get("last_commit_at"),
        commit_limit=HISTORY_COMMIT_LIMIT,
        limit_reached=any(record.get("commit_limit_reached") for record in repositories),
        complete=report.get("status") == "completed",
        subject=f"History read across {len(repositories)} repositories",
    )


def _dependency_inventory_message(
    in_scope: int,
    skipped_hidden: int,
    skipped_other: int,
    parse_errors: int,
    unpinned: int = 0,
    includes_not_followed: int = 0,
    unread: Sequence[str] = (),
) -> str | None:
    """Scope statement for the dependency inventory status; `unread` names lockfiles in a
    format that is deliberately not read (their packages are missing from the inventory)."""
    parts: list[str] = []
    if parse_errors - len(unread):
        parts.append(f"{parse_errors - len(unread)} manifest parse error(s).")
    if unread:
        shown = ", ".join(unread[:3]) + (f" and {len(unread) - 3} more" if len(unread) > 3 else "")
        parts.append(
            f"{len(unread)} dependency file(s) not read ({shown}); their packages are not "
            "inventoried."
        )
    if includes_not_followed:
        parts.append(
            f"{includes_not_followed} requirements include(s) not followed (remote, missing "
            "or outside the scan scope); their packages are not inventoried."
        )
    if in_scope:
        parts.append(f"{in_scope} manifest(s) in scope.")
    elif not (skipped_hidden or skipped_other):
        parts.append("No supported dependency manifest detected.")
    else:
        parts.append("No supported dependency manifest detected in scope.")
    skipped = skipped_hidden + skipped_other
    if skipped:
        detail = f"{skipped} manifest(s) skipped as out of scope"
        if skipped_hidden:
            detail += (
                f" ({skipped_hidden} inside hidden folders, which are skipped by default; "
                "use --include-hidden to include them)"
            )
        parts.append(detail + ".")
    if unpinned:
        parts.append(
            f"{unpinned} declared requirement(s) name no version (unpinned); they are "
            "inventoried with an empty version, and advisory and license lookups cannot "
            "match them to an exact release."
        )
    return " ".join(parts)


def _folder_scoped(
    selection: FolderSelection | None,
    mode: Any,
    analyzer: Callable[[], T],
) -> T:
    """Run one analyzer with the folder selection applied to its file discovery."""
    with folder_filter(selection.filter(mode) if selection is not None else None):
        return analyzer()


def _select_folders(
    root: Path,
    choices: FolderChoices | None,
    *,
    excludes: tuple[str, ...],
    include_hidden: bool,
    exclude_paths: tuple[Path, ...],
    vendored: tuple[str, ...],
) -> tuple[FolderSelection | None, AnalyzerStatus]:
    """Resolve the folder tree once; a failure leaves every folder in scope, visibly."""
    try:
        selection = build_folder_selection(
            root,
            choices,
            excludes=excludes,
            include_hidden=include_hidden,
            exclude_paths=exclude_paths,
            vendored=vendored,
        )
    except (OSError, ValueError, RecursionError) as exc:
        return None, AnalyzerStatus(
            "folder_selection",
            "failed",
            f"Folder selection failed ({type(exc).__name__}); every folder was analysed.",
        )
    state: AnalyzerState = "partial" if selection.tree.truncated else "completed"
    return selection, AnalyzerStatus("folder_selection", state, selection.status_message())


def collect_inventory(
    root: Path,
    excludes: tuple[str, ...] = (),
    include_hidden: bool = False,
    exclude_paths: tuple[Path, ...] = (),
) -> tuple[list[FileInventory], list[str]]:
    files = discover_files(
        root,
        excludes=excludes,
        include_hidden=include_hidden,
        exclude_paths=exclude_paths,
    )
    inventory: list[FileInventory] = []
    unreadable: list[str] = []
    resolved_root = root.resolve()
    for discovered in files:
        try:
            # Lockfiles keep their row but add no LOC (#194).
            inventory.append(without_lockfile_loc(inventory_file(discovered.path, resolved_root)))
        except OSError:
            unreadable.append(discovered.relative_path)
    # Generated ORM schema snapshots keep their row but add no LOC (#205).
    return [without_schema_snapshot_loc(item) for item in inventory], unreadable


@_with_declared_vendored
def write_scan(
    root: Path,
    output: Path,
    excludes: tuple[str, ...] = (),
    include_hidden: bool = False,
    force: bool = False,
    identity_seed: str | None = None,
    vulnerability_mode: Mode | None = "online",
    osv_scanner: str | None = None,
    include_package_licenses: bool = True,
    git_since: str | None = None,
    git_until: str | None = None,
    identity_mapping: IdentityMapping | None = None,
    identity_mapping_path: Path | None = None,
    analysis_profile: str = "full",
    sql_dialect: str | None = None,
    sql_dialect_overrides: tuple[tuple[str, str], ...] = (),
    c_header_language: str | None = None,
    graph_max_nodes: int = MAX_GRAPH_FILES,
    graph_max_bytes: int | None = None,
    graph_max_call_sites: int | None = None,
    report_layout: str = "overall",
    activity_view: str = "separate",
    subproject_discovery: SubprojectDiscovery | None = None,
    _report_label: str | None = None,
    _collection_dispatch: bool = True,
    _collection_exclude_paths: tuple[Path, ...] = (),
    _subproject_reports: tuple[dict[str, Any], ...] = (),
    developer_pseudonyms: bool = False,
    developer_decoder_path: Path | None = None,
    developer_handle_mapping_path: Path | None = None,
    resolve_github_handles: bool = False,
    external_tools: tuple[str, ...] = (),
    external_tool_preparations: tuple[dict[str, Any], ...] = (),
    run_contact: RunContact | None = None,
    report_sections: tuple[str, ...] | None = None,
    assess_vendored: tuple[str, ...] = (),
    insight_options: InsightOptions | None = None,
    sibling_links: Sequence[SiblingReportLink] = (),
    vendored: tuple[str, ...] = (),
    folder_notes: Mapping[str, str] | None = None,
    tool_max_files: int = DEFAULT_TOOL_MAX_FILES,
    tool_max_bytes: int = DEFAULT_TOOL_MAX_BYTES,
    lookup_timeout: int = DEFAULT_LOOKUP_TIMEOUT_SECONDS,
    secret_history_commits: int = DEFAULT_HISTORY_COMMITS,
    advisory_exceptions: Path | None = None,
    _inherited_exceptions: tuple[ExceptionFile, ...] = (),
    rework_window_days: int = DEFAULT_REWORK_WINDOW_DAYS,
    folder_choices: FolderChoices | None = None,
    ai_attribution: bool = True,
) -> None:
    from codespyglass.sections import normalize_sections

    # Reject an unusable exceptions file before any analysis or report artifact.
    named_exceptions = (
        [load_exception_file(advisory_exceptions, root)] if advisory_exceptions is not None else []
    )

    validate_tool_limits(tool_max_files, tool_max_bytes)

    validate_graph_max_nodes(graph_max_nodes)
    if graph_max_bytes is not None:
        validate_graph_max_bytes(graph_max_bytes)
    if graph_max_call_sites is not None:
        validate_graph_max_call_sites(graph_max_call_sites)
    selected_sections = None if report_sections is None else normalize_sections(report_sections)

    def wanted(*section_ids: str) -> bool:
        return selected_sections is None or any(
            section in selected_sections for section in section_ids
        )

    def metric_wanted(metric_id: str) -> bool:
        if metric_id.startswith(("maintainability.", "code.complexity.")):
            return wanted("quality")
        if metric_id in {"security.exposed_secrets", "security.cryptography"}:
            return wanted("security")
        if metric_id.startswith(("security.source_", "code.security.", "infrastructure.")):
            return wanted("security")
        if metric_id == "dependencies.license_visibility":
            return wanted("licenses")
        if metric_id.startswith("dependencies."):
            return wanted("dependencies")
        if metric_id.startswith("testing."):
            return wanted("tests")
        if metric_id.startswith("documentation."):
            return wanted("documentation")
        if metric_id.startswith(("data.", "frontend.", "accessibility.")):
            return wanted("architecture")
        if metric_id in {"delivery.ci_evidence", "security.secret_files", "context.activity"}:
            return wanted("repository")
        if metric_id == "context.inventory":
            return wanted("composition")
        if metric_id == "analysis.source_coverage":
            return wanted("quality", "security", "architecture")
        return True

    analyzer_sections = {
        "language_packs": ("composition", "quality", "security", "architecture"),
        "application_layer_context": ("architecture",),
        "repository_hygiene": ("repository",),
        "complexity": ("quality",),
        "source_security": ("security",),
        "secrets_crypto": ("security",),
        "project_license_files": ("licenses",),
        "tests_docs_discovery": ("tests", "documentation"),
        "ai_readiness": ("ai-readiness",),
        "git_history": ("repository",),
        "process_artifacts": ("repository",),
        "dependency_inventory": ("dependencies", "licenses", "architecture"),
        "declared_package_licenses": ("licenses",),
        "observability_standards": ("architecture",),
        "data_layer": ("architecture",),
        "frontend_accessibility": ("architecture",),
        "developer_activity": ("developers",),
        "vulnerability_lookup": ("dependencies", "licenses"),
        "composition_graph": ("composition", "architecture"),
        "external_tools": ("extras",),
        "vendored_candidates": ("composition", "quality", "repository"),
    }
    not_requested: set[str] = set()

    def run_selected(
        name: str, analyzer: Callable[[], T], fallback: T
    ) -> tuple[T, AnalyzerStatus | None, Finding | None]:
        if name in analyzer_sections and not wanted(*analyzer_sections[name]):
            not_requested.add(name)
            return fallback, AnalyzerStatus(name, "skipped", "Not requested for this scan."), None
        return _run_isolated(name, analyzer, fallback)

    if not wanted("developers"):
        identity_seed = identity_mapping = identity_mapping_path = None
        developer_pseudonyms = False
        developer_decoder_path = developer_handle_mapping_path = None
        resolve_github_handles = False
        not_requested.add("developer_activity")
    if not wanted("extras"):
        external_tools = ()
        external_tool_preparations = ()
        not_requested.add("external_tools")
    if not wanted("licenses"):
        include_package_licenses = False
        not_requested.add("package_license_lookup")
    if not wanted("dependencies"):
        not_requested.add("vulnerability_lookup")
        if not (wanted("licenses") and include_package_licenses):
            vulnerability_mode = None
    language_options = (
        {}
        if selected_sections is None
        else {
            "include_quality": wanted("quality"),
            "include_security": wanted("security"),
            "include_structure": wanted("architecture"),
        }
    )
    if run_contact is not None and not isinstance(run_contact, RunContact):
        raise ValueError("run_contact must be a validated RunContact")
    root = root.resolve(strict=True)
    if report_layout not in {"overall", "subprojects", "both"}:
        raise ValueError("report_layout must be overall, subprojects, or both")
    if activity_view not in {"separate", "aggregate"}:
        raise ValueError("activity_view must be separate or aggregate")
    if developer_decoder_path is not None:
        decoder = developer_decoder_path.resolve()
        if decoder.is_relative_to(root) or decoder.is_relative_to(output.resolve()):
            raise ValueError(
                "private developer decoder must be outside the scanned root and report output"
            )
        if decoder.exists() and not force:
            raise FileExistsError("private developer decoder already exists; use --force")
        if report_layout == "subprojects":
            raise ValueError("a single developer decoder requires --report-layout overall or both")
        if any(
            path is not None and decoder == path.resolve()
            for path in (identity_mapping_path, developer_handle_mapping_path)
        ):
            raise ValueError(
                "private decoder output must be different from identity mapping inputs"
            )
    if developer_handle_mapping_path is not None:
        mapping = developer_handle_mapping_path.resolve()
        if mapping.is_relative_to(root) or mapping.is_relative_to(output.resolve()):
            raise ValueError(
                "private developer handle mapping must be outside the scanned root and report output"
            )
    if (
        resolve_github_handles or developer_handle_mapping_path is not None
    ) and developer_decoder_path is None:
        raise ValueError("GitHub handle resolution requires --developer-decoder")
    if developer_handle_mapping_path is not None:
        from codespyglass.developer_decoder import load_identity_handle_mapping

        # Reject malformed private input before creating any report artifacts.
        load_identity_handle_mapping(developer_handle_mapping_path, [])
    if report_layout != "overall" and _collection_dispatch:
        from codespyglass.scan_collection import write_scan_collection

        discovery = subproject_discovery or discover_subprojects(
            root,
            excludes=excludes,
            include_hidden=include_hidden,
            exclude_paths=(output.resolve(), *_collection_exclude_paths),
        )
        write_scan_collection(
            root,
            output,
            discovery=discovery,
            report_layout=report_layout,
            activity_view=activity_view,
            scan=write_scan,
            sibling_links=sibling_links,
            scan_kwargs={
                "excludes": excludes,
                "vendored": vendored,
                "folder_notes": folder_notes,
                "include_hidden": include_hidden,
                "force": force,
                "identity_seed": identity_seed,
                "vulnerability_mode": vulnerability_mode,
                "osv_scanner": osv_scanner,
                "lookup_timeout": lookup_timeout,
                "advisory_exceptions": advisory_exceptions,
                "include_package_licenses": include_package_licenses,
                "git_since": git_since,
                "git_until": git_until,
                "identity_mapping": identity_mapping,
                "identity_mapping_path": identity_mapping_path,
                "analysis_profile": analysis_profile,
                "sql_dialect": sql_dialect,
                "sql_dialect_overrides": sql_dialect_overrides,
                "c_header_language": c_header_language,
                "graph_max_nodes": graph_max_nodes,
                "graph_max_bytes": graph_max_bytes,
                "graph_max_call_sites": graph_max_call_sites,
                "assess_vendored": assess_vendored,
                "developer_pseudonyms": developer_pseudonyms,
                "developer_decoder_path": developer_decoder_path,
                "developer_handle_mapping_path": developer_handle_mapping_path,
                "resolve_github_handles": resolve_github_handles,
                "external_tools": external_tools,
                "external_tool_preparations": external_tool_preparations,
                "tool_max_files": tool_max_files,
                "tool_max_bytes": tool_max_bytes,
                "run_contact": run_contact,
                "insight_options": insight_options,
                "secret_history_commits": secret_history_commits,
                "rework_window_days": rework_window_days,
                "folder_choices": folder_choices,
                "ai_attribution": ai_attribution,
                **({"report_sections": selected_sections} if selected_sections is not None else {}),
            },
        )
        return
    started_at = datetime.now(UTC)
    collection_started = perf_counter()
    output.mkdir(parents=True, exist_ok=True)
    output = output.resolve(strict=True)
    existing = [name for name in OUTPUT_FILES if (output / name).exists()]
    if existing and not force:
        raise FileExistsError(
            f"output already contains CodeSpyglass artifacts: {', '.join(existing)} (use --force)"
        )
    excluded_output_paths: tuple[Path, ...] = ()
    output_scope_paths: tuple[str, ...] = ()
    identity_mapping_file_excluded = False
    try:
        output.relative_to(root)
    except ValueError:
        pass
    else:
        excluded_output_paths = (
            tuple(output / name for name in OUTPUT_FILES) if output == root else (output,)
        )
        output_scope_paths = (
            OUTPUT_FILES if output == root else (output.relative_to(root).as_posix(),)
        )
    excluded_scan_paths = [*excluded_output_paths, *_collection_exclude_paths]
    mapping_scan_paths: tuple[Path, ...] = ()
    if identity_mapping_path is not None:
        resolved_mapping_path = identity_mapping_path.resolve(strict=True)
        try:
            resolved_mapping_path.relative_to(root)
        except ValueError:
            pass
        else:
            excluded_scan_paths.append(resolved_mapping_path)
            mapping_scan_paths = (resolved_mapping_path,)
            identity_mapping_file_excluded = True
    analyzer_excluded_paths = tuple(excluded_scan_paths)
    # Which folders feed code metrics (issue #161); purpose-built checks keep their inputs.
    folder_selection, folder_selection_status = _select_folders(
        root,
        folder_choices,
        excludes=excludes,
        include_hidden=include_hidden,
        exclude_paths=analyzer_excluded_paths,
        vendored=tuple(vendored),
    )
    discovered_projects = subproject_discovery or discover_subprojects(
        root,
        excludes=excludes,
        include_hidden=include_hidden,
        exclude_paths=analyzer_excluded_paths,
    )
    repo_paths = [
        project.path for project in discovered_projects.projects if project.is_git_repository
    ]
    if discovered_projects.root_is_git:
        repo_paths.insert(0, ".")
    clones = detect_clone_states(root, repo_paths) if wanted("repository", "security") else []
    for notice in clone_notices(clones):
        print(f"codespyglass: {notice}", file=sys.stderr, flush=True)
    nested_activity = (
        collect_repository_activity(
            root,
            repo_paths,
            since=git_since,
            until=git_until,
            mode=cast(ActivityMode, activity_view),
        )
        if wanted("repository")
        else RepositoryActivityReport(
            cast(ActivityMode, activity_view),
            "skipped",
            [],
            None,
            since=git_since,
            until=git_until,
            limitations=["Not requested for this scan."],
        )
    )
    if not wanted("repository"):
        not_requested.add("repository_activity")
    repository_activity = asdict(nested_activity)
    inventory_result, inventory_error, inventory_failure = run_selected(
        "inventory",
        lambda: _folder_scoped(
            folder_selection,
            "admit",
            lambda: collect_inventory(
                root,
                excludes=excludes,
                include_hidden=include_hidden,
                exclude_paths=analyzer_excluded_paths,
            ),
        ),
        cast(tuple[list[FileInventory], list[str]], ([], [])),
    )
    # ``all_items`` is every file in scope (the secret review reads them all); ``items``
    # holds checked folders only and feeds the code metrics. CI and infrastructure
    # files from unchecked folders still reach their purpose-built language checks.
    all_items, all_unreadable_files = inventory_result
    # Compiled and minified bundles (a sibling source map, or minified line lengths)
    # count as generated from here on, like path-named build output.
    record_generated_bundles(
        generated_bundle_paths((item.path, item.bytes, item.total_lines) for item in all_items)
    )
    retained_items: list[FileInventory] = []
    if folder_selection is None:
        items, unreadable_files = all_items, all_unreadable_files
    else:
        items = [item for item in all_items if folder_selection.metric_file(item.path)]
        unreadable_files = [
            path for path in all_unreadable_files if folder_selection.metric_file(path)
        ]
        retained_items = [
            item
            for item in all_items
            if not folder_selection.metric_file(item.path)
            and purpose_kinds(item.path) & {"ci", "infrastructure"}
        ]

    def vendored_suggestions() -> VendoredSuggestions:
        # Every file is read, so a folder declared vendored (and so unchecked) keeps its
        # evidence in the report. An undeclared folder that is already unchecked (by
        # default, a flag or a remembered choice) feeds no code metric and is not listed.
        found = find_vendored_candidates(
            root, all_items, repositories=repo_paths, vendored=vendored
        )
        if folder_selection is None:
            return found
        return replace(
            found,
            rows=[
                row
                for row in found.rows
                if row["decision"] != "undecided"
                or folder_selection.state_for(str(row["path"])).checked
            ],
        )

    suggestions, suggestions_error, suggestions_failure = run_selected(
        "vendored_candidates", vendored_suggestions, VendoredSuggestions()
    )
    # Trees to assess on their own stay unchecked and out of every first-party total, yet
    # their files are read for that section alone (#127, decision B): ``assessed_items``
    # never joins ``items`` or ``language_results``, so it feeds no language metric.
    assessed_items: list[FileInventory] = []
    assessed_retained: list[str] = []
    assess_patterns = tuple(dict.fromkeys(filter(None, assess_vendored)))
    if folder_selection is not None and assess_patterns:
        retained_paths = {item.path for item in retained_items}
        left_out = [
            item
            for item in all_items
            if item.path not in retained_paths and folder_selection.vendored_by_default(item.path)
        ]
        # Retained CI files are already analysed; they only help find the trees here.
        in_trees = assessed_tree_paths(
            [item.path for item in (*left_out, *retained_items)], assess_patterns
        )
        assessed_items = [item for item in left_out if item.path in in_trees]
        assessed_retained = [item.path for item in retained_items if item.path in in_trees]
    sql_parsed = selected_sections is None or wanted("security", "architecture")

    def language_packs() -> tuple[list[SourceAnalysis], list[Finding], SqlDialectSelection]:
        selection = (
            select_sql_dialect(root, items, explicit=sql_dialect, overrides=sql_dialect_overrides)
            if sql_parsed
            else SqlDialectSelection(sql_dialect, "explicit" if sql_dialect else "not_applicable")
        )
        results, findings = analyze_language_bundle(
            root,
            [*items, *retained_items],
            sql_dialect=selection.dialect,
            sql_dialect_overrides=sql_dialect_overrides,
            c_header_language=c_header_language,
            **language_options,
            sql_dialect_inferred=selection.basis == "inferred",
            sql_unselected_reason=selection.describe() if selection.unselected_files else None,
        )
        return results, [*findings, *selection_findings(selection)], selection

    language_bundle, language_error, language_failure = run_selected(
        "language_packs",
        language_packs,
        cast(
            tuple[list[SourceAnalysis], list[Finding], SqlDialectSelection],
            (
                [],
                [],
                SqlDialectSelection(sql_dialect, "explicit" if sql_dialect else "not_applicable"),
            ),
        ),
    )
    language_results, language_findings, sql_selection = language_bundle
    ai_readiness, ai_readiness_error, ai_readiness_failure = run_selected(
        "ai_readiness",
        # Same folder selection as the other code metrics: CI and infrastructure files
        # kept from unchecked folders for their language checks do not count here.
        lambda: analyze_ai_readiness(
            root,
            items,
            [
                analysis
                for analysis in language_results
                if folder_selection is None or folder_selection.metric_file(analysis.path)
            ],
        ),
        cast(dict[str, Any] | None, None),
    )
    assessed_sources: list[SourceAnalysis] = []
    assessed_error: AnalyzerStatus | None = None
    if assessed_items and language_error is None:
        # Findings are dropped: these files are vendored and graded nowhere. A failure only
        # leaves the section without function checks, as if the tree had none measured.
        assessed_sources, assessed_error, _ = _run_isolated(
            "vendored_assessment_sources",
            lambda: analyze_language_bundle(
                root,
                assessed_items,
                sql_dialect=sql_selection.dialect,
                sql_dialect_overrides=sql_dialect_overrides,
                c_header_language=c_header_language,
                **language_options,
                sql_dialect_inferred=sql_selection.basis == "inferred",
                sql_unselected_reason=None,
            )[0],
            cast(list[SourceAnalysis], []),
        )
    application_layers, layer_error, layer_failure = run_selected(
        "application_layer_context",
        lambda: classify_application_layers(items),
        cast(
            tuple[list[LayerClassification], AnalyzerState, str],
            ([], "failed", "Analyzer failed."),
        ),
    )
    layer_classifications, layer_status, layer_message = application_layers
    inventory_findings: list[Finding] = []
    if unreadable_files:
        inventory_findings.append(
            Finding(
                id="INVENTORY-UNREADABLE-001",
                category="inventory",
                title="Some discovered files could not be inventoried",
                summary=f"{len(unreadable_files)} file(s) could not be read and are omitted from the inventory.",
                evidence=[
                    Evidence(kind="unreadable_file", path=path, detail="file bytes unavailable")
                    for path in unreadable_files
                ],
                limitations=["File totals and LOC exclude the unreadable paths listed above."],
            )
        )
    root_label = _report_label or root.name or root.anchor
    repository_findings, repository_error, repository_failure = run_selected(
        "repository_hygiene",
        lambda: analyze_repository(root, excludes=excludes, exclude_paths=analyzer_excluded_paths),
        cast(list[Finding], []),
    )
    complexity_result, complexity_error, complexity_failure = run_selected(
        "complexity",
        lambda: _folder_scoped(
            folder_selection,
            "strict",
            lambda: analyze_python_complexity(
                root,
                excludes=excludes,
                exclude_paths=analyzer_excluded_paths,
                include_hidden=include_hidden,
            ),
        ),
        cast(tuple[list[Finding], AnalyzerState, str], ([], "failed", "Analyzer failed.")),
    )
    complexity_findings, complexity_status, complexity_message = complexity_result
    security_result, security_error, security_failure = run_selected(
        "source_security",
        lambda: _folder_scoped(
            folder_selection,
            "strict",
            lambda: analyze_python_security(
                root,
                excludes=excludes,
                exclude_paths=analyzer_excluded_paths,
                include_hidden=include_hidden,
            ),
        ),
        cast(tuple[list[Finding], AnalyzerState, str], ([], "failed", "Analyzer failed.")),
    )
    security_findings, security_status, security_message = security_result
    secrets_crypto, secrets_crypto_error, secrets_crypto_failure = run_selected(
        "secrets_crypto",
        lambda: review_secrets_and_crypto(
            root,
            all_items,
            existing_findings=[*language_findings, *security_findings],
            scan_git_history=discovered_projects.root_is_git,
            history_commits=secret_history_commits,
            excludes=excludes,
            include_hidden=include_hidden,
            excluded_relative=relative_exclusions(root, analyzer_excluded_paths),
            history_excluded_relative=(
                *output_scope_paths,
                *relative_exclusions(root, mapping_scan_paths),
            ),
            root_is_git=discovered_projects.root_is_git,
        ),
        unavailable_review(
            "failed", "The secret and cryptography review failed; other checks continued."
        ),
    )
    if secrets_crypto_error is not None and secrets_crypto_error.status == "skipped":
        secrets_crypto = unavailable_review("skipped", "Not requested for this scan.")
        not_requested.discard("secrets_crypto")
        not_requested.update(SECRETS_CRYPTO_ANALYZERS)
    license_findings, license_error, license_failure = run_selected(
        "project_license_files",
        lambda: analyze_license_files(
            root, excludes=excludes, exclude_paths=analyzer_excluded_paths
        ),
        cast(list[Finding], []),
    )
    tests_docs_result, tests_docs_error, tests_docs_failure = run_selected(
        "tests_docs_discovery",
        lambda: _folder_scoped(
            folder_selection,
            "test_presence",
            lambda: analyze_tests_docs(
                root,
                excludes=excludes,
                exclude_paths=analyzer_excluded_paths,
                **(
                    {}
                    if selected_sections is None
                    else {
                        "include_tests": wanted("tests"),
                        "include_documentation": wanted("documentation"),
                    }
                ),
            ),
        ),
        cast(tuple[list[Finding], AnalyzerState], ([], "failed")),
    )
    tests_docs_findings, tests_docs_status = tests_docs_result
    if selected_sections is not None:
        tests_docs_findings = [
            finding
            for finding in tests_docs_findings
            if wanted("tests" if finding.category == "testing" else "documentation")
        ]
    git_result, git_error, git_failure = run_selected(
        "git_history",
        lambda: (
            analyze_git_history_detail(root, since=git_since, until=git_until)
            if discovered_projects.root_is_git
            else (
                [],
                "skipped",
                "The scan root is not a Git repository; "
                + (
                    f"{len(repo_paths)} nested repository/repositories are reported in "
                    "repository_activity."
                    if repo_paths
                    else "no root history to read."
                ),
            )
        ),
        cast(tuple[list[Finding], AnalyzerState, str | None], ([], "partial", None)),
    )
    git_findings, git_status, git_message = git_result
    process_findings, process_error, process_failure = run_selected(
        "process_artifacts",
        lambda: analyze_process_artifacts(
            root, excludes=excludes, exclude_paths=analyzer_excluded_paths
        ),
        cast(list[Finding], []),
    )
    try:
        dependency_scope: frozenset[str] | None = in_scope_paths(
            root,
            excludes=excludes,
            include_hidden=include_hidden,
            exclude_paths=analyzer_excluded_paths,
        )
    except (OSError, ValueError):
        dependency_scope = None  # each reader then reports the failure in its own status

    def count_dependency_manifests() -> tuple[int, int, int]:
        """In-scope manifests, skipped inside hidden folders, skipped as other out-of-scope."""
        in_scope = skipped_hidden = skipped_other = 0
        for entry in discover_files(
            root,
            excludes=excludes,
            include_hidden=True,
            exclude_paths=analyzer_excluded_paths,
        ):
            if not is_supported_manifest(entry.path):
                continue
            if dependency_scope is not None and entry.relative_path in dependency_scope:
                in_scope += 1
            elif not include_hidden and any(
                part.startswith(".") for part in entry.relative_path.split("/")
            ):
                skipped_hidden += 1
            else:
                skipped_other += 1
        return in_scope, skipped_hidden, skipped_other

    dependency_notes: list[str] = []
    dependency_result, dependency_failure_status, dependency_failure = run_selected(
        "dependency_inventory",
        lambda: (
            cast(
                tuple[list[Dependency], list[str]],
                discover_dependencies(
                    root,
                    include_errors=True,
                    excludes=excludes,
                    exclude_paths=analyzer_excluded_paths,
                    include_hidden=include_hidden,
                    scope_paths=dependency_scope,
                    notes=dependency_notes,
                ),
            ),
            count_dependency_manifests(),
        ),
        cast(
            tuple[tuple[list[Dependency], list[str]], tuple[int, int, int]],
            (([], []), (0, 0, 0)),
        ),
    )
    (
        (dependencies, dependency_errors),
        (
            manifest_count,
            manifests_skipped_hidden,
            manifests_skipped_other,
        ),
    ) = dependency_result
    if dependency_errors:
        # A recognised dependency file that is deliberately not read (a binary bun.lockb, a
        # Gradle build script, a Package.swift alone) says why, so its packages are never
        # presented as covered (#185, #191).
        unread = [error for error in dependency_errors if unread_split(error) is not None]
        unparsed = len(dependency_errors) - len(unread)
        summary_parts = []
        if unparsed:
            summary_parts.append(f"{unparsed} supported manifest(s) could not be parsed")
        if unread:
            summary_parts.append(
                f"{len(unread)} dependency file(s) in a form that is not read, so their packages "
                "are not inventoried"
            )
        process_findings.append(
            Finding(
                id="DEPENDENCY-PARSE-001",
                category="dependencies",
                title="Some dependency manifests could not be parsed",
                summary="; ".join(summary_parts) + "; review the analyzer status.",
                evidence=[
                    Evidence(
                        kind="manifest_not_read" if error in unread else "manifest_parse_error",
                        detail=(
                            split[0] if (split := unread_split(error)) else error.split(":", 1)[0]
                        ),
                    )
                    for error in dependency_errors
                ],
                limitations=[
                    "No package manager was run; only static manifest parsing is performed.",
                    *sorted({split[1] for error in unread if (split := unread_split(error))}),
                ],
            )
        )
    declared_license_result, declared_license_error, declared_license_failure = run_selected(
        "declared_package_licenses",
        lambda: discover_declared_package_licenses(
            root,
            excludes=excludes,
            exclude_paths=analyzer_excluded_paths,
            include_hidden=include_hidden,
            scope_paths=dependency_scope,
        ),
        cast(tuple[list[DeclaredPackageLicense], list[str]], ([], [])),
    )
    declared_package_licenses, declared_license_errors = declared_license_result
    if declared_license_errors:
        process_findings.append(
            Finding(
                id="PACKAGE-LICENSE-PARSE-001",
                category="licensing",
                title="Some package license declarations could not be parsed",
                summary=f"{len(declared_license_errors)} supported manifest(s) could not be parsed for license declarations.",
                evidence=[
                    Evidence(kind="manifest_license_parse_error", path=error.split(":", 1)[0])
                    for error in declared_license_errors
                ],
                limitations=[
                    "Dependency and license parsing are independent; package inventory may still contain usable records."
                ],
            )
        )
    observability_result, observability_error, observability_failure = run_selected(
        "observability_standards",
        lambda: _folder_scoped(
            folder_selection,
            "purpose_built",
            lambda: analyze_observability_standards(
                root,
                dependencies,
                excludes=excludes,
                exclude_paths=analyzer_excluded_paths,
            ),
        ),
        cast(tuple[list[Finding], AnalyzerState, str], ([], "failed", "Analyzer failed.")),
    )
    observability_findings, observability_status, observability_message = observability_result
    data_layer_result, data_layer_error, data_layer_failure = run_selected(
        "data_layer",
        lambda: _folder_scoped(
            folder_selection,
            "purpose_built",
            lambda: analyze_data_layer(
                root,
                dependencies,
                excludes=excludes,
                exclude_paths=analyzer_excluded_paths,
            ),
        ),
        cast(tuple[list[Finding], AnalyzerState, str], ([], "failed", "Analyzer failed.")),
    )
    data_layer_findings, data_layer_status, data_layer_message = data_layer_result
    accessibility_result, accessibility_error, accessibility_failure = run_selected(
        "frontend_accessibility",
        lambda: _folder_scoped(
            folder_selection,
            "purpose_built",
            lambda: analyze_frontend_accessibility(
                root,
                dependencies,
                excludes=excludes,
                exclude_paths=analyzer_excluded_paths,
            ),
        ),
        cast(tuple[list[Finding], AnalyzerState, str], ([], "failed", "Analyzer failed.")),
    )
    accessibility_findings, accessibility_status, accessibility_message = accessibility_result
    developer_findings: list[Finding] = []
    identity_map: dict[str, dict[str, str | int]] = {}
    developer_data: dict[str, Any] | None = None
    developer_collection: DeveloperCollection | None = None
    if identity_seed is not None or developer_pseudonyms or developer_decoder_path is not None:
        developer_result, developer_error, developer_failure = run_selected(
            "developer_activity",
            lambda: collect_developer_report(
                root,
                repo_paths,
                seed=identity_seed,
                since=git_since,
                until=git_until,
                identity_mapping=identity_mapping,
                project_paths=tuple(project.path for project in discovered_projects.projects),
                excludes=excludes,
                exclude_paths=analyzer_excluded_paths,
                rework_window_days=rework_window_days,
            ),
            DeveloperCollection(
                {
                    "version": "1.0",
                    "status": "partial",
                    "identity_mode": "seeded" if identity_seed is not None else "scan_local",
                    "since": git_since,
                    "until": git_until,
                    "totals": {
                        "commits": None,
                        "developers": None,
                        "repositories": None,
                        "file_change_entries": None,
                        "additions": None,
                        "deletions": None,
                        "binary_file_entries": None,
                    },
                    "developers": [],
                    "repositories": [],
                    "timeline": [],
                    "repository_developers": [],
                    "areas": [],
                    "limitations": [
                        "Developer collection failed; no activity totals are available."
                    ],
                }
            ),
        )
        developer_collection = developer_result
        developer_data = developer_result.report
        developer_findings = developer_result.findings
        identity_map = developer_result.identity_map
        developer_status = cast(AnalyzerState, developer_data["status"])
    else:
        developer_status = "skipped"
        developer_error = developer_failure = None
    # Declared AI authorship (#166): repository-level local Git; per developer only with tracking.
    ai_attribution_data: dict[str, Any] | None = None
    if ai_attribution and wanted("repository"):
        ai_attribution_data = _run_isolated(
            "ai_attribution",
            lambda: ai_attribution_module.collect_for_scan(
                root,
                repo_paths,
                classify=ai_attribution_module.source_classifier(
                    excludes,
                    relative_exclusions(root, analyzer_excluded_paths),
                    folder_selection.metric_file if folder_selection is not None else None,
                ),
                identify=ai_attribution_module.roster_identify(developer_collection.decoder_records)
                if developer_collection is not None
                else None,
                since=git_since,
                until=git_until,
                folder_selection=folder_selection is not None,
            ),
            ai_attribution_module.failed_ai_attribution(
                git_since, git_until, "AI-attribution collection failed; no figures are available."
            ),
        )[0]
    lookup_started = perf_counter()
    vulnerability_run = (
        run_selected(
            "vulnerability_lookup",
            lambda: run_osv_scanner(
                root,
                executable=osv_scanner,
                timeout_seconds=lookup_timeout,
                scope_paths=dependency_scope
                if dependency_scope is not None
                else in_scope_paths(
                    root,
                    excludes=excludes,
                    include_hidden=include_hidden,
                    exclude_paths=analyzer_excluded_paths,
                ),
                mode=vulnerability_mode,
                include_licenses=include_package_licenses,
                dependencies=dependencies,
                **(
                    cast(dict[str, Any], {"include_vulnerabilities": wanted("dependencies")})
                    if selected_sections is not None
                    else {}
                ),
            ),
            OsvScanResult("partial", vulnerability_mode, message="OSV analyzer failed."),
        )
        if vulnerability_mode is not None
        else (
            OsvScanResult("skipped", "offline", message="Vulnerability scanning was not enabled."),
            None,
            None,
        )
    )
    vulnerability_result, vulnerability_error, vulnerability_failure = vulnerability_run
    _warn_incomplete_lookups(vulnerability_result, include_package_licenses)
    exceptions = ExceptionOutcome(vulnerability_result.vulnerabilities)
    exceptions_error: AnalyzerStatus | None = None
    exceptions_failure: Finding | None = None
    if vulnerability_mode is not None and wanted("dependencies"):
        manifests = {path for item in dependencies for path in item.source_paths}
        manifests.update(item.source_path for item in dependencies)
        manifests.update(
            path for path in dependency_scope or () if path.rpartition("/")[2] == "osv-scanner.toml"
        )
        exceptions, exceptions_error, exceptions_failure = _run_isolated(
            "advisory_exceptions",
            lambda: apply_exceptions(
                root,
                vulnerability_result,
                [
                    *named_exceptions,
                    *_inherited_exceptions,
                    *detect_exception_files(root, manifests, excludes),
                ],
                today=started_at.date(),
                rescan=lambda config: run_osv_scanner(
                    root,
                    executable=osv_scanner,
                    timeout_seconds=lookup_timeout,
                    scope_paths=dependency_scope,
                    mode=vulnerability_mode,
                    dependencies=dependencies,
                    config=config,
                ),
            ),
            # A crash may have lost advisories OSV-Scanner left out, so nothing is "clean".
            replace(exceptions, incomplete=True),
        )
        vulnerability_result = replace(vulnerability_result, vulnerabilities=exceptions.open)
    exceptions_section = exceptions.section
    lookup_seconds = perf_counter() - lookup_started if vulnerability_mode is not None else 0.0
    analyzer_failures = [
        failure
        for failure in (
            inventory_failure,
            suggestions_failure,
            language_failure,
            repository_failure,
            complexity_failure,
            license_failure,
            tests_docs_failure,
            ai_readiness_failure,
            git_failure,
            process_failure,
            developer_failure,
            dependency_failure,
            declared_license_failure,
            vulnerability_failure,
            exceptions_failure,
            security_failure,
            secrets_crypto_failure,
            layer_failure,
            observability_failure,
            data_layer_failure,
            accessibility_failure,
        )
        if failure is not None
    ]
    findings = [
        *analyzer_failures,
        *inventory_findings,
        *language_findings,
        *repository_findings,
        *complexity_findings,
        *security_findings,
        *secrets_crypto.findings,
        *observability_findings,
        *data_layer_findings,
        *accessibility_findings,
        *license_findings,
        *tests_docs_findings,
        *git_findings,
        *process_findings,
        *developer_findings,
    ]
    if vulnerability_mode is None:
        vulnerability_message = "Vulnerability scanning was not enabled."
    elif vulnerability_result.message and vulnerability_result.status != "completed":
        vulnerability_message = vulnerability_result.message
    else:
        freshness_detail = (
            "cached database age is not exposed by OSV-Scanner; advisory freshness is unknown."
            if vulnerability_result.mode == "offline"
            else "advisory modified timestamps are included when supplied."
        )
        vulnerability_message = (
            f"OSV-Scanner {vulnerability_result.scanner_version or 'unknown'}; "
            f"mode={vulnerability_result.mode}; "
            f"{len(vulnerability_result.vulnerabilities)} vulnerability finding(s); "
            f"{freshness_detail}"
            + (
                f" Executable source: {vulnerability_result.executable_source}."
                if vulnerability_result.executable_source
                else ""
            )
            + (f" {vulnerability_result.message}" if vulnerability_result.message else "")
        )
    if exceptions_section is not None:
        exception_notes = [exceptions_note(exceptions_section), *exceptions_section["notes"]]
        vulnerability_message = " ".join(
            note for note in (vulnerability_message, *exception_notes) if note
        )
    analyzers = [
        inventory_error
        or AnalyzerStatus(
            name="inventory",
            status="partial" if unreadable_files else "completed",
            message=(
                f"{len(unreadable_files)} of {len(items) + len(unreadable_files)} discovered "
                "file(s) could not be read and are omitted from the inventory."
                if unreadable_files
                else f"{len(items)} file(s) inventoried."
            )
            + notebook_inventory_note((item.path, item.loc_basis) for item in items),
        ),
        suggestions_error
        or AnalyzerStatus(
            name="vendored_candidates",
            status="partial" if suggestions.notes else "completed",
            message=suggestions.message(),
        ),
        repository_error or AnalyzerStatus(name="repository_hygiene", status="completed"),
        license_error or AnalyzerStatus(name="project_license_files", status="completed"),
        tests_docs_error
        or AnalyzerStatus(
            name="tests_docs_discovery",
            status=tests_docs_status,
            message=tests_docs_message(tests_docs_findings),
        ),
        ai_readiness_error
        or AnalyzerStatus(
            name="ai_readiness",
            status="completed",
            message=_ai_readiness_message(ai_readiness),
        ),
        git_error
        or AnalyzerStatus(
            name="git_history",
            status=git_status,
            message=git_message,
        ),
        process_error or AnalyzerStatus(name="process_artifacts", status="completed"),
        (
            AnalyzerStatus(
                name="developer_activity",
                status=developer_status,
                message=(
                    "Pseudonymous author evidence across selected local Git roots; decoder identities are separate."
                    + _developer_window(developer_data)
                    + _developer_reasons(developer_data)
                    if developer_data is not None
                    else "Developer tracking was omitted. Use --developer-pseudonyms for scan-local generic labels."
                ),
            )
            if developer_error is None
            else developer_error
        ),
        complexity_error
        or AnalyzerStatus(
            name="complexity",
            status=complexity_status,
            message=complexity_message,
        ),
        layer_error
        or AnalyzerStatus(
            name="application_layer_context",
            status=layer_status,
            message=layer_message,
        ),
        security_error
        or AnalyzerStatus(
            name="source_security",
            status=security_status,
            message=security_message,
        ),
        *secrets_crypto.analyzers,
        observability_error
        or AnalyzerStatus(
            name="observability_standards",
            status=observability_status,
            message=observability_message,
        ),
        data_layer_error
        or AnalyzerStatus(
            name="data_layer",
            status=data_layer_status,
            message=data_layer_message,
        ),
        accessibility_error
        or AnalyzerStatus(
            name="frontend_accessibility",
            status=accessibility_status,
            message=accessibility_message,
        ),
        declared_license_error
        or AnalyzerStatus(
            name="declared_package_licenses",
            status="partial" if declared_license_errors else "completed",
            message=(
                f"{len(declared_package_licenses)} declaration(s); "
                f"{len(declared_license_errors)} parse error(s)."
                if declared_license_errors
                else f"{len(declared_package_licenses)} declaration(s) from supported manifests."
            ),
        ),
        dependency_failure_status
        or AnalyzerStatus(
            name="dependency_inventory",
            status=(
                "partial"
                if dependency_errors or dependency_notes
                else ("completed" if manifest_count else "skipped")
            ),
            message=_dependency_inventory_message(
                manifest_count,
                manifests_skipped_hidden,
                manifests_skipped_other,
                len(dependency_errors),
                sum(item.version_kind == "unpinned" for item in dependencies),
                len(dependency_notes),
                [split[0] for error in dependency_errors if (split := unread_split(error))],
            ),
        ),
        vulnerability_error
        or AnalyzerStatus(
            name="vulnerability_lookup",
            status=(
                "partial"
                if vulnerability_result.status == "completed"
                and (vulnerability_mode == "offline" or exceptions.incomplete)
                else vulnerability_result.status
            ),
            message=vulnerability_message,
        ),
        AnalyzerStatus(
            name="package_license_lookup",
            status=(
                vulnerability_result.license_status
                or (
                    "partial"
                    if vulnerability_result.license_message
                    else vulnerability_result.status
                )
            )
            if include_package_licenses
            else "skipped",
            message=(
                vulnerability_result.license_message
                # The license lookup has its own status since #195; inherit the advisory
                # message only from results that carry no license state of their own.
                or (
                    vulnerability_result.message
                    if vulnerability_result.license_status is None
                    else None
                )
                or f"{len(vulnerability_result.licenses)} record(s) from deps.dev via OSV-Scanner."
                if include_package_licenses
                else "Package-license lookup was omitted by the selected scan profile or flag."
            ),
        ),
    ]
    if assessed_error is not None:
        # A failed read is shown, so the section's empty checks do not read as clean.
        analyzers.append(assessed_error)
    analyzers.extend(
        [
            folder_selection_status,
            AnalyzerStatus(
                "subproject_discovery",
                discovered_projects.status,
                f"{len(discovered_projects.projects)} nested project boundary/boundaries; "
                + "; ".join(discovered_projects.limitations),
            ),
            AnalyzerStatus(
                "repository_activity",
                nested_activity.status,
                activity_status_message(nested_activity) + _activity_window(nested_activity),
            ),
        ]
    )
    excluded_ci_files = 0
    try:
        if inventory_error is None:
            excluded_ci_files = count_excluded_conventional_ci_files(
                root,
                excludes,
                {item.path for item in all_items} | set(all_unreadable_files),
                exclude_paths=analyzer_excluded_paths,
            )
    except OSError:
        excluded_ci_files = 0
    scan_scope = ScanScope(
        analysis_profile=analysis_profile,
        include_hidden=include_hidden,
        exclude_patterns=excludes,
        vendored_patterns=tuple(vendored),
        default_ignored_directories=tuple(sorted(IGNORED_DIRECTORIES)),
        follow_symlinks=False,
        history_since=git_since,
        history_until=git_until,
        excluded_output_paths=output_scope_paths,
        identity_mapping_file_excluded=identity_mapping_file_excluded,
        sql_dialect=sql_selection.dialect,
        sql_dialect_overrides=sql_dialect_overrides,
        sql_dialect_basis=sql_selection.basis,
        sql_dialect_evidence=sql_selection.evidence,
        sql_dialect_candidates=sql_selection.candidates,
        c_header_language=c_header_language,
        report_layout=report_layout,
        activity_view=activity_view,
        subproject_boundaries=tuple(project.path for project in discovered_projects.projects),
        conventional_ci_paths=() if include_hidden else CONVENTIONAL_CI_PATTERNS,
        conventional_ci_files_admitted=0
        if include_hidden
        else sum(admitted_by_convention(item.path) for item in all_items),
        conventional_ci_files_excluded=excluded_ci_files,
        folder_decisions=folder_decisions(vendored, excludes, suggestions.rows, folder_notes or {}),
    )
    analyzers.extend(
        analyzer_statuses(
            language_results,
            excluded_ci_files=excluded_ci_files,
            sql_note=sql_selection.describe(),
        )
    )
    if "language_packs" in not_requested:
        not_requested.update(
            analyzer.name for analyzer in analyzers if analyzer.name.startswith("language.")
        )
    if language_error is not None:
        analyzers.append(language_error)
    if exceptions_error is not None:
        analyzers.append(exceptions_error)
    present_statuses = {analyzer.name for analyzer in analyzers}
    analyzers = [
        AnalyzerStatus(analyzer.name, "skipped", "Not requested for this scan.")
        if analyzer.name in not_requested
        else analyzer
        for analyzer in analyzers
    ]
    analyzers.extend(
        AnalyzerStatus(name, "skipped", "Not requested for this scan.")
        for name in sorted(not_requested - present_statuses)
    )
    metric_assessments = build_metric_assessments(
        findings,
        analyzers,
        [item.advisory_id for item in vulnerability_result.vulnerabilities],
    )
    priority_assessments = build_priority_assessments(
        items=items,
        findings=findings,
        analyzers=analyzers,
        dependencies=dependencies,
        vulnerabilities=vulnerability_result.vulnerabilities,
        package_licenses=vulnerability_result.licenses,
        declared_package_licenses=declared_package_licenses,
        language_analysis=language_results,
        secrets_crypto=secrets_crypto.section,
    )
    if exceptions_section is not None:
        priority_assessments = annotate_assessments(priority_assessments, exceptions_section)
    if selected_sections is not None:
        metric_assessments = [
            assessment
            if metric_wanted(assessment.metric_id)
            else replace(
                assessment,
                status="not_assessed",
                confidence="unknown",
                coverage=MetricCoverage("unknown", reason="Not requested for this scan."),
                evidence_refs=[],
                interpretation="Not requested for this scan.",
                recommendation=None,
            )
            for assessment in metric_assessments
        ]
        priority_assessments = [
            assessment
            if metric_wanted(assessment.metric_id)
            else replace(
                assessment,
                level=None,
                summary="Not requested for this scan.",
                action="Select this report section to collect its evidence.",
                next_target="No assessment was requested.",
                target_level=None,
                evidence_refs=[],
                coverage="Not requested for this scan.",
                confidence="unknown",
                examples=[],
            )
            for assessment in priority_assessments
        ]
    project_structure = build_report_context(
        items,
        language_results,
        findings,
        analyzers,
        discovery=discovered_projects,
        root_label=root_label,
        repository_activity=repository_activity,
    )
    project_structure["report_layout"] = report_layout
    project_structure["subproject_reports"] = list(_subproject_reports)
    if selected_sections is not None:
        language_rows = [
            *project_structure.get("language_metrics", []),
            *(
                row
                for project in project_structure.get("projects", [])
                for row in project.get("language_metrics", [])
            ),
        ]
        for row in language_rows:
            for assessment in row.get("priority_assessments", []):
                if not metric_wanted(assessment.get("metric_id", "")):
                    assessment.update(
                        level=None,
                        summary="Not requested for this scan.",
                        action="Select this report section to collect its evidence.",
                        next_target="No assessment was requested.",
                        target_level=None,
                        evidence_refs=[],
                        coverage="Not requested for this scan.",
                        confidence="unknown",
                        examples=[],
                    )
    from codespyglass.vendored_trees import build_vendored_trees

    vendored_trees, trees_error, trees_failure = run_selected(
        "vendored_trees",
        lambda: build_vendored_trees(
            root,
            # Every inventoried file: a tree left unchecked by the folder selection is still
            # counted, and says so, rather than reading as an empty tree (issues #126, #161).
            all_items,
            vulnerabilities=vulnerability_result.vulnerabilities,
            findings=findings,
            analyzers=analyzers,
            declared_licences=declared_package_licenses,
            secrets_crypto=secrets_crypto.section,
            advisory_status=vulnerability_result.status,
            in_code_metrics=folder_selection.metric_file if folder_selection is not None else None,
        ),
        None,
    )
    project_structure["vendored_trees"] = vendored_trees
    if trees_error is not None:
        analyzers.append(trees_error)
    if trees_failure is not None:
        findings.append(trees_failure)
    composition_graph, graph_error, graph_failure = run_selected(
        "composition_graph",
        lambda: build_composition_graph(
            root,
            items,
            language_results,
            project_structure,
            max_nodes=graph_max_nodes,
            max_total_bytes=graph_max_bytes,
            max_call_sites=graph_max_call_sites,
        ),
        cast(
            dict[str, Any],
            {
                "version": "1.1",
                "status": "unavailable",
                "node_unit": "file",
                "sizing": {
                    "method": "linear_diameter",
                    "minimum_diameter": 32,
                    "reference_maximum_diameter": 160,
                    "loc_to_diameter": 0,
                    "unit": "css_px_at_base_zoom",
                },
                "nodes": [],
                "links": [],
                "coverage": {},
                "limitations": ["Code-map analysis failed; other scan results are available."],
            },
        ),
    )
    if graph_error is not None:
        if graph_error.status == "skipped":
            composition_graph["limitations"] = ["Not requested for this scan."]
        else:
            composition_graph["inventory_files"] = build_inventory_tree_files(
                items, project_structure
            )
        analyzers.append(graph_error)
    else:
        graph_status: AnalyzerState = (
            "completed" if composition_graph["status"] == "completed" else "partial"
        )
        analyzers.append(
            AnalyzerStatus(
                "composition_graph",
                graph_status,
                composition_status_message(composition_graph),
            )
        )
    if graph_failure is not None:
        findings.append(graph_failure)
    external_runs: list[dict[str, Any]] = []
    optional_started = perf_counter()
    if external_tools:
        from codespyglass.optional_tools import run_optional_tools

        external_runs, external_error, external_failure = run_selected(
            "external_tools",
            lambda: _folder_scoped(
                folder_selection,
                "purpose_built",
                lambda: run_optional_tools(
                    root,
                    external_tools,
                    excludes=excludes,
                    exclude_paths=analyzer_excluded_paths,
                    include_hidden=include_hidden,
                    max_files=tool_max_files,
                    max_bytes=tool_max_bytes,
                ),
            ),
            [
                {
                    "tool_id": tool,
                    "status": "failed",
                    "reason": "The optional-tool runner failed; built-in analysis continued.",
                    "findings": [],
                    "metrics": [],
                }
                for tool in dict.fromkeys(external_tools)
            ],
        )
        if external_error:
            analyzers.append(external_error)
        if external_failure:
            findings.append(external_failure)
    optional_seconds = perf_counter() - optional_started if external_tools else 0.0
    gitleaks = gitleaks_source(external_runs)
    if gitleaks is not None:
        corroborate(secrets_crypto.section, [gitleaks])
        priority_assessments = refresh_exposed_secrets(priority_assessments, secrets_crypto.section)
    prepared_by_id = {
        str(item.get("id")): item
        for item in external_tool_preparations
        if isinstance(item.get("id"), str)
    }
    if "osv" in external_tools or "osv" in prepared_by_id:
        external_runs = [run for run in external_runs if run.get("tool_id") != "osv"]
        external_runs.append(
            {
                "tool_id": "osv",
                "label": "OSV-Scanner",
                "version": vulnerability_result.scanner_version,
                "license": "Apache-2.0",
                "homepage": "https://github.com/google/osv-scanner",
                "status": vulnerability_result.status,
                "reason": "Advisory results are in the existing dependency advisory section."
                if vulnerability_mode is not None
                else "OSV-Scanner was not available or was declined; advisory and license checks were not run.",
                "matched_files": manifest_count,
                "scanned_files": None,
                "omitted_files": None,
                "adapter_version": "1.0",
                "execution_mode": "managed_native",
                "findings": [],
                "metrics": [],
            }
        )
    for run in external_runs:
        if preparation := prepared_by_id.get(str(run.get("tool_id"))):
            state = preparation.get("status")
            run["preparation"] = {
                "status": state
                if state
                in {"ready", "prepared", "completed", "skipped", "failed", "partial", "unavailable"}
                else "unavailable",
                "message": "Tool preparation completed."
                if state in {"ready", "prepared", "completed"}
                else "Tool preparation did not complete. Run setup again to retry the selected download and verification.",
            }
        state = run.get("status")
        analyzers.append(
            AnalyzerStatus(
                "external." + str(run.get("tool_id", "unknown")),
                cast(
                    AnalyzerState,
                    state if state in {"completed", "partial", "skipped", "failed"} else "partial",
                ),
                _external_status_message(run),
            )
        )
    finished_at = datetime.now(UTC)
    collection_seconds = perf_counter() - collection_started
    scan_timing = {
        "version": "1.0",
        "clock": "monotonic_wall_time",
        "collection_seconds": round(collection_seconds, 6),
        "local_analysis_seconds": round(
            max(0.0, collection_seconds - lookup_seconds - optional_seconds), 6
        ),
        "advisory_license_seconds": round(lookup_seconds, 6),
        "optional_static_tools_seconds": round(optional_seconds, 6),
        "local_analysis_includes": "inventory, built-in analyzers, local Git history, ratings and code map",
        "excluded_from_collection": "setup, tool installation, pre-scan scope selection, report rendering and writing",
        "project_discovery": "reused pre-scan discovery"
        if subproject_discovery is not None
        else "collected within timed analysis",
        "environment": {
            "os": platform.system(),
            "architecture": platform.machine(),
            "logical_cpu_count": os.cpu_count(),
        },
        "comparability": "Observed elapsed time, not a controlled performance benchmark; hardware, caches, scope and contention affect results.",
    }
    serialized_results = render_results(
        root_label,
        items,
        str(uuid.uuid4()),
        findings=findings,
        analyzers=analyzers,
        dependencies=dependencies,
        vulnerabilities=vulnerability_result.vulnerabilities,
        advisory_exceptions=exceptions_section,
        package_licenses=vulnerability_result.licenses,
        package_license_missing=vulnerability_result.license_missing,
        declared_package_licenses=declared_package_licenses,
        scope=scan_scope,
        started_at=started_at,
        finished_at=finished_at,
        application_layers=layer_classifications,
        metric_assessments=metric_assessments,
        language_analysis=language_results,
        priority_assessments=priority_assessments,
        project_structure=project_structure,
        repository_activity=repository_activity,
        composition_graph=composition_graph,
        developer_activity=developer_data,
        external_tool_runs=external_runs,
        scan_timing=scan_timing,
        run_contact=run_contact,
        secrets_crypto=secrets_crypto.section,
        vendored_candidates=suggestions.rows,
        ai_readiness=ai_readiness,
    )
    folder_selection_data: dict[str, Any] | None = None
    if folder_selection is not None:
        folder_selection_data = folder_selection.to_results()
        with_folders = json.loads(serialized_results)
        with_folders["folder_selection_contract_version"] = FOLDER_SELECTION_CONTRACT_VERSION
        with_folders["folder_selection"] = folder_selection_data
        serialized_results = (
            json.dumps(with_folders, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        )
    insights = _build_insights(
        root,
        serialized_results,
        repo_paths if wanted("repository") else [],
        replace(
            insight_options or InsightOptions(delivery=analysis_profile != "minimal"),
            assess_vendored=assess_patterns,
            assessed_paths=(*(item.path for item in assessed_items), *assessed_retained),
            assessed_sources=tuple(
                json.loads(json.dumps(asdict(source))) for source in assessed_sources
            ),
        ),
        git_since,
        git_until,
        clones,
    )
    dependency_usage: dict[str, Any] | None = None
    if insights is not None:
        enriched = json.loads(serialized_results)
        dependency_usage = insights.pop("dependency_usage", None)
        enriched["insights"] = insights
        host = host_source(insights.get("hosted"))
        if host is not None:  # the same comparison the brief was built from
            corroborate(secrets_crypto.section, [host])
            priority_assessments = refresh_exposed_secrets(
                priority_assessments, secrets_crypto.section
            )
            enriched["secrets_crypto_review"] = secrets_crypto.section
            enriched["priority_assessments"] = [asdict(item) for item in priority_assessments]
        if dependency_usage is not None:
            vulnerability_result = replace(
                vulnerability_result,
                vulnerabilities=with_usage(vulnerability_result.vulnerabilities, dependency_usage),
            )
            enriched["vulnerabilities"] = [
                item.to_dict() for item in vulnerability_result.vulnerabilities
            ]
            ready = ready_to_apply(
                vulnerability_result.vulnerabilities,
                dependency_usage,
                (item.path for item in items),
            )
            if ready is not None:
                dependency_usage["ready_to_apply"] = ready
            enriched["dependency_usage_contract_version"] = dependency_usage.get("version")
            enriched["dependency_usage"] = dependency_usage
            if enriched.get("remediation_plan") is not None:
                # Rebuilt so each critical item names its direct dependency and importing files.
                enriched["remediation_plan"] = build_remediation_plan(enriched)
        serialized_results = (
            json.dumps(enriched, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        )
    if ai_attribution_data is not None:
        ai_attribution_module.with_pull_requests(
            ai_attribution_data, (insights or {}).get("hosted")
        )
        with_ai = json.loads(serialized_results)
        with_ai["ai_attribution_contract_version"] = ai_attribution_module.CONTRACT_VERSION
        with_ai["ai_attribution"] = ai_attribution_data
        serialized_results = (
            json.dumps(with_ai, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        )
    artifacts: dict[Path, tuple[str, bool]] = {
        output / "report.html": (
            render_html_report(
                root_label,
                items,
                findings=findings,
                dependencies=dependencies,
                vulnerabilities=vulnerability_result.vulnerabilities,
                advisory_exceptions=exceptions_section,
                analyzers=analyzers,
                package_licenses=vulnerability_result.licenses,
                declared_package_licenses=declared_package_licenses,
                scope=scan_scope,
                application_layers=layer_classifications,
                started_at=started_at,
                finished_at=finished_at,
                metric_assessments=metric_assessments,
                language_analysis=language_results,
                priority_assessments=priority_assessments,
                results_json=serialized_results,
                project_structure=project_structure,
                repository_activity=repository_activity,
                composition_graph=composition_graph,
                developer_activity=developer_data,
                external_tool_runs=external_runs,
                separate_evidence_page=True,
                run_contact=run_contact,
                insights=insights,
                sibling_links=sibling_links,
                dependency_usage=dependency_usage,
                vendored_candidates=suggestions.rows,
            ),
            False,
        ),
        output / "evidence.html": (
            render_evidence_report(serialized_results, sibling_links),
            False,
        ),
        output / "report.md": (
            render_report(
                root_label,
                items,
                findings=findings,
                dependencies=dependencies,
                vulnerabilities=vulnerability_result.vulnerabilities,
                advisory_exceptions=exceptions_section,
                analyzers=analyzers,
                package_licenses=vulnerability_result.licenses,
                declared_package_licenses=declared_package_licenses,
                scope=scan_scope,
                application_layers=layer_classifications,
                language_analysis=language_results,
                priority_assessments=priority_assessments,
                project_structure=project_structure,
                repository_activity=repository_activity,
                composition_graph=composition_graph,
                developer_activity=developer_data,
                external_tool_runs=external_runs,
                run_contact=run_contact,
                dependency_usage=dependency_usage,
                work_mix_estimate=((insights or {}).get("delivery") or {}).get("work_mix_estimate"),
                insights=insights,
                secrets_crypto=secrets_crypto.section,
                vendored_candidates=suggestions.rows,
                ai_readiness=ai_readiness,
                folder_selection=folder_selection_data,
                ai_attribution=ai_attribution_data,
            ),
            False,
        ),
        output / "findings.md": (render_findings_report(root_label, findings, analyzers), False),
        output / "files.csv": (render_inventory_csv(items), False),
        output / "results.json": (serialized_results, False),
    }
    decoded_results = json.loads(serialized_results)
    remediation = decoded_results.get("remediation_plan")
    remediation_path = output / "remediation.html"
    if remediation is not None:
        artifacts[remediation_path] = (
            render_remediation_report(remediation, relevant_reachability_tools(decoded_results)),
            False,
        )
    identity_path = output / "developer-identities.enc.json"
    if identity_seed is not None and identity_map:
        artifacts[identity_path] = (
            encrypt_identity_map(identity_map, identity_seed),
            True,
        )
    _atomic_write_artifacts(artifacts)
    if remediation is None and force and remediation_path.exists():
        remediation_path.unlink()
    if (identity_seed is None or not identity_map) and force and identity_path.exists():
        identity_path.unlink()
    if developer_decoder_path is not None and developer_collection is not None:
        from codespyglass.developer_decoder import (
            GitHubCommitResolver,
            discover_github_repositories,
            load_identity_handle_mapping,
            write_developer_decoder,
        )

        records = developer_collection.decoder_records
        handles = (
            load_identity_handle_mapping(developer_handle_mapping_path, records)
            if developer_handle_mapping_path is not None
            else None
        )
        repositories = (
            discover_github_repositories(root, records) if resolve_github_handles else None
        )
        write_developer_decoder(
            developer_decoder_path,
            records,
            force=force,
            github_handles=handles,
            resolver=GitHubCommitResolver() if resolve_github_handles else None,
            repository_slugs=repositories,
        )
