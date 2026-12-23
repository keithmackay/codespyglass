"""JSON renderer for normalized scan output."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any

from codespyglass import __version__
from codespyglass.analyzers.application_layers import (
    CLASSIFIER_ID,
    CLASSIFIER_VERSION,
    LayerClassification,
    application_layer_records,
)
from codespyglass.analyzers.dependencies import Dependency
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.osv_scanner import MissingLicenseResponse, PackageLicense, Vulnerability
from codespyglass.analyzers.package_licenses import DeclaredPackageLicense
from codespyglass.file_classification import (
    CODE_ORIGINS,
    category_classifier_metadata,
    classification_fields,
)
from codespyglass.languages.profiles import PROFILE_METRICS
from codespyglass.languages.registry import PACK_IDS, manifest
from codespyglass.languages.runner import (
    LIMITATIONS,
    SourceAnalysis,
    source_analysis_record,
    summaries,
)
from codespyglass.models import AnalyzerStatus, Finding, MetricAssessment, ScanScope
from codespyglass.priorities import (
    PRIORITY_CONTRACT_VERSION,
    PriorityAssessment,
    build_priority_assessments,
)
from codespyglass.remediation import build_remediation_plan
from codespyglass.renderers.sonarqube import sonarqube_block, without_sonarqube_blocks
from codespyglass.run_contact import RunContact, run_contact_to_dict
from codespyglass.subprojects import build_project_composition


def render_results(
    root_label: str,
    items: Sequence[FileInventory],
    scan_id: str,
    findings: Sequence[Finding] = (),
    analyzers: Sequence[AnalyzerStatus] = (),
    dependencies: Sequence[Dependency] = (),
    vulnerabilities: Sequence[Vulnerability] = (),
    advisory_exceptions: dict[str, Any] | None = None,
    package_licenses: Sequence[PackageLicense] = (),
    scope: ScanScope | None = None,
    started_at: datetime | None = None,
    finished_at: datetime | None = None,
    declared_package_licenses: Sequence[DeclaredPackageLicense] = (),
    application_layers: Sequence[LayerClassification] = (),
    metric_assessments: Sequence[MetricAssessment] = (),
    language_analysis: Sequence[SourceAnalysis] = (),
    priority_assessments: Sequence[PriorityAssessment] | None = None,
    project_structure: dict[str, Any] | None = None,
    repository_activity: dict[str, Any] | None = None,
    composition_graph: dict[str, Any] | None = None,
    developer_activity: dict[str, Any] | None = None,
    external_tool_runs: Sequence[dict[str, Any]] = (),
    scan_timing: dict[str, Any] | None = None,
    run_contact: RunContact | None = None,
    package_license_missing: Sequence[MissingLicenseResponse] = (),
    secrets_crypto: dict[str, Any] | None = None,
    vendored_candidates: Sequence[dict[str, Any]] = (),
    ai_readiness: dict[str, Any] | None = None,
) -> str:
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
    if project_structure is None:
        project_structure = build_project_composition(
            items, language_analysis=language_analysis, root_label=root_label
        )
    start_time = (started_at or datetime.now(UTC)).astimezone(UTC)
    end_time = (finished_at or datetime.now(UTC)).astimezone(UTC)
    payload = {
        "schema_version": "1.0",
        "scan_id": scan_id,
        "codespyglass_version": __version__,
        "started_at": start_time.isoformat().replace("+00:00", "Z"),
        "finished_at": end_time.isoformat().replace("+00:00", "Z"),
        "root_label": root_label,
        "category_classifier": category_classifier_metadata(),
        "project_structure_contract_version": "1.0",
        "project_structure": project_structure,
        "repository_activity": repository_activity,
        "developer_activity_contract_version": "1.0",
        "developer_activity": developer_activity,
        "external_tool_contract_version": "1.0",
        "external_tool_runs": without_sonarqube_blocks(list(external_tool_runs)),
        "composition_graph_contract_version": (composition_graph or {}).get("version", "1.1"),
        "composition_graph": composition_graph,
        "scope": asdict(scope or ScanScope()),
        "vendored_candidates": list(vendored_candidates),
        "analyzers": [asdict(item) for item in analyzers]
        or [{"name": "inventory", "status": "completed"}],
        "findings": [asdict(item) for item in findings],
        "dependencies": [item.to_dict() for item in dependencies],
        "vulnerabilities": [item.to_dict() for item in vulnerabilities],
        "vulnerability_origin_counts": {
            "first_party": sum(item.origin == "first_party" for item in vulnerabilities),
            "vendored": sum(item.vendored for item in vulnerabilities),
        },
        # Fixture and archived lockfiles (a folder-name heuristic) are listed, not graded.
        "vulnerability_grading_counts": {
            "graded": sum(not item.non_production for item in vulnerabilities),
            "fixture": sum(item.origin == "fixture" for item in vulnerabilities),
            "archived": sum(item.origin == "archived" for item in vulnerabilities),
        },
        # Every match counts; this splits the same total by the lockfile's origin label.
        "vulnerability_code_origin_counts": {
            origin: sum(item.code_origin == origin for item in vulnerabilities)
            for origin in CODE_ORIGINS
        },
        "package_licenses": [item.to_dict() for item in package_licenses],
        "package_license_missing": [item.to_dict() for item in package_license_missing],
        "declared_package_licenses": [item.to_dict() for item in declared_package_licenses],
        "application_layers": application_layer_records(list(application_layers)),
        "application_layer_classifier": {
            "id": CLASSIFIER_ID,
            "version": CLASSIFIER_VERSION,
        },
        "metric_assessment_contract_version": "1.0",
        "metric_assessments": [asdict(item) for item in metric_assessments],
        "priority_assessment_contract_version": PRIORITY_CONTRACT_VERSION,
        "priority_assessments": [asdict(item) for item in priority_assessments],
        "language_analysis": {
            "contract_version": "2.1",
            "metric_profile": "per-pack-capabilities-v2",
            "metric_profiles": PROFILE_METRICS,
            "metric_ids": sorted(
                {metric for metrics in PROFILE_METRICS.values() for metric in metrics}
            ),
            "limitations": LIMITATIONS,
            "raw_metrics_include_generated_vendor": True,
            "file_metrics_per_callable": (
                "Each file record keeps one entry per per-callable metric: the largest value, "
                "the line of that callable and the callable count. Every callable's own values "
                "are in that file's functions list."
            ),
            "priority_source_origins": ["project"],
            "source_origin_project_meaning": (
                "No generated or third-party path rule matched; authorship is not verified."
            ),
            "packs": [manifest(key) for key in PACK_IDS],
            "summary": summaries(language_analysis),
            "files": [source_analysis_record(item) for item in language_analysis],
        },
        "files": [
            {
                "path": item.path,
                "language": item.language,
                "loc": item.loc,
                "blank_lines": item.blank_lines,
                "total_lines": item.total_lines,
                "bytes": item.bytes,
                "is_binary": item.is_binary,
                **({"loc_basis": item.loc_basis} if item.loc_basis else {}),
                **classification_fields(item),
            }
            for item in items
        ],
    }
    if (sonarqube := sonarqube_block(external_tool_runs)) is not None:
        payload["sonarqube_contract_version"] = sonarqube.get("contract_version", "1.0")
        payload["sonarqube"] = sonarqube
    if run_contact is not None:
        payload["run_contact"] = run_contact_to_dict(run_contact)
    if advisory_exceptions is not None:
        payload["advisory_exceptions"] = advisory_exceptions
    if scan_timing is not None:
        payload["scan_timing"] = scan_timing
    if secrets_crypto is not None:
        payload["secrets_crypto_review_contract_version"] = secrets_crypto.get(
            "contract_version", "1.0"
        )
        payload["secrets_crypto_review"] = secrets_crypto
    if ai_readiness is not None:
        payload["ai_readiness_contract_version"] = ai_readiness.get("contract_version", "1.0")
        payload["ai_readiness"] = ai_readiness
    if remediation := build_remediation_plan(payload):
        payload["remediation_plan_contract_version"] = "1.0"
        payload["remediation_plan"] = remediation
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
