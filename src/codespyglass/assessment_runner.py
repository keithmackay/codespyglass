"""Sequential composed assessments with private, typed stage checkpoints.

This first coordinator retries publication only. It never silently reuses an
analysis against changed source, reruns a failed tool, or installs native tools.
Input-aware analyzer resume and cross-session performance leases remain separate
G6 gates. API keys, repository option values and exception text are never journaled.
Interrupted publication is rebuilt only from reverified terminal components;
the current pointer is never trusted as proof of a successful stage.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from codespyglass.assessment_inputs import (
    AssessmentInputError,
    AssessmentInputSnapshot,
    create_input_snapshot,
)
from codespyglass.assessment_models import AssessmentPlan, object_fields, parse_document
from codespyglass.assessment_report import (
    MAX_ARTIFACT_BYTES,
    ArtifactReference,
    CollectionReference,
    UnavailablePart,
    _analyzer_bucket,
    _read,
    _root_directory,
    _write,
    publish_assessment_report,
)
from codespyglass.assessment_sessions import (
    AssessmentSession,
    AssessmentSessionError,
    StageEvent,
    create_session,
    load_session,
    record_stage,
)
from codespyglass.contact_config import (
    ContactConfigError,
    _close_windows_handles,
    _posix_parent,
    _windows_directory_handles,
    _windows_paths,
)
from codespyglass.folder_selection import FolderChoices
from codespyglass.insights.enrich import InsightOptions
from codespyglass.release_loader import installation_lock
from codespyglass.report_links import SiblingReportLink
from codespyglass.run_contact import run_contact_to_dict
from codespyglass.scan import write_scan
from codespyglass.scan_collection import COLLECTION_ARTIFACT_TYPES
from codespyglass.sections import REPOSITORY_SECTIONS, needs_repository_scan
from codespyglass.subprojects import SubprojectDiscovery
from codespyglass.web_assessment import assess_website, write_website_report
from codespyglass.web_runtime import prepare_runtime, runtime_status


def _text(value: object) -> bool:
    return isinstance(value, str)


def _optional(check: Callable[[object], bool]) -> Callable[[object], bool]:
    return lambda value: value is None or check(value)


def _flag(value: object) -> bool:
    return type(value) is bool


def _path(value: object) -> bool:
    return isinstance(value, Path)


def _text_pairs(value: object) -> bool:
    return isinstance(value, tuple) and all(
        isinstance(row, tuple) and len(row) == 2 and all(isinstance(item, str) for item in row)
        for row in value
    )


def _texts(value: object) -> bool:
    return isinstance(value, tuple) and all(isinstance(item, str) for item in value)


def _text_map(value: object) -> bool:
    return isinstance(value, dict) and all(
        isinstance(item, str) for pair in value.items() for item in pair
    )


def _records(value: object) -> bool:
    return isinstance(value, tuple) and all(isinstance(row, dict) for row in value)


# Caller-owned repository options and their value checks; the single source of
# truth for what the composed runner forwards to write_scan. Plan-owned settings
# (layout, activity view, sections, tools, online lookups, SQL dialect, contact,
# scope) come only from the frozen plan and are rejected here.
_OPTION_CHECKS: dict[str, Callable[[object], bool]] = {
    "vendored": _texts,
    "folder_notes": _optional(_text_map),
    "identity_seed": _optional(_text),
    "osv_scanner": _optional(_text),
    "git_since": _optional(_text),
    "git_until": _optional(_text),
    "identity_mapping": _optional(lambda value: isinstance(value, dict)),
    "identity_mapping_path": _optional(_path),
    "analysis_profile": _text,
    "sql_dialect_overrides": _text_pairs,
    "c_header_language": _optional(_text),
    "subproject_discovery": _optional(lambda value: isinstance(value, SubprojectDiscovery)),
    "developer_pseudonyms": _flag,
    "developer_decoder_path": _optional(_path),
    "developer_handle_mapping_path": _optional(_path),
    "resolve_github_handles": _flag,
    "external_tool_preparations": _records,
    "insight_options": _optional(lambda value: isinstance(value, InsightOptions)),
    "folder_choices": _optional(lambda value: isinstance(value, FolderChoices)),
}
_OPTIONS = frozenset(_OPTION_CHECKS)
_MESSAGES = {
    "invalid_input": "The composed assessment requires a valid frozen plan and supported options.",
    "unsafe_output": "Choose a private, unlinked assessment output outside the project.",
    "output_exists": "This output belongs to an existing assessment; choose a new output for new analysis.",
    "journal_failed": "The private assessment journal could not be updated safely.",
    "recovery_unavailable": "This assessment needs review before analysis can resume; completed artifacts are retained.",
    "publication_failed": "Assessment results were saved, but publication failed. Retry the same plan to publish verified results.",
    "cancelled": "The assessment was cancelled; completed artifacts and private progress were retained.",
    "run_failed": "The assessment could not continue; saved artifacts and private progress were retained.",
}
_RECEIPTS = "assessment-stage-artifacts"


@dataclass(frozen=True)
class _BothRepositoryReferences:
    repository: ArtifactReference
    collection: CollectionReference


RepositoryReference = ArtifactReference | CollectionReference | _BothRepositoryReferences


class AssessmentRunnerError(ValueError):
    """Static errors never include a target, option value, API key or child message."""

    def __init__(self, code: str) -> None:
        self.code = code if code in _MESSAGES else "run_failed"
        super().__init__(_MESSAGES[self.code])


def _private_directory(path: Path) -> None:
    try:
        if sys.platform == "win32":
            _windows_paths(path / "owned-marker", create=True)
        else:
            descriptor = _posix_parent(path / "owned-marker", create=True)
            os.close(descriptor)
    except (ContactConfigError, OSError):
        raise AssessmentRunnerError("unsafe_output") from None


def _put(plan: AssessmentPlan, relative: str, payload: dict[str, Any]) -> tuple[str, str]:
    path = plan.output / relative
    content = (
        json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    ).encode()
    descriptor = None
    handles: list[int] = []
    try:
        if sys.platform == "win32":
            _windows_paths(path, create=True)
            handles = _windows_directory_handles(path)
        else:
            descriptor = _posix_parent(path, create=True)
        _write(path, content, descriptor)
        if descriptor is not None:
            os.fsync(descriptor)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        _close_windows_handles(handles)
    return relative, hashlib.sha256(content).hexdigest()


def _begin(plan: AssessmentPlan, stage: str, *, input_sha256: str | None = None) -> None:
    record_stage(plan.run_id, stage, "pending", input_sha256=input_sha256)
    record_stage(plan.run_id, stage, "running", input_sha256=input_sha256)


def _finish(
    plan: AssessmentPlan,
    stage: str,
    state: str,
    *,
    error_code: str | None = None,
    artifact: tuple[str, str] | None = None,
    input_sha256: str | None = None,
) -> None:
    record_stage(
        plan.run_id,
        stage,
        state,
        error_code=error_code,
        artifact=artifact[0] if artifact else None,
        artifact_sha256=artifact[1] if artifact else None,
        input_sha256=input_sha256,
    )


def _child(plan: AssessmentPlan, relative: str) -> tuple[ArtifactReference, dict[str, Any]]:
    with _root_directory(plan.output) as descriptor:
        raw = _read(plan.output, descriptor, relative + "/results.json")
        report = _read(plan.output, descriptor, relative + "/report.html")
    value = parse_document(raw, limit=MAX_ARTIFACT_BYTES)
    reference = ArtifactReference(
        relative + "/results.json",
        relative + "/report.html",
        hashlib.sha256(raw).hexdigest(),
        hashlib.sha256(report).hexdigest(),
    )
    return reference, value


def _receipt(
    plan: AssessmentPlan, stage: str, reference: RepositoryReference, status: str
) -> tuple[str, str]:
    value = {
        "schema_version": "1.0",
        "reference": asdict(
            reference.repository if isinstance(reference, _BothRepositoryReferences) else reference
        ),
        "child_status": status,
    }
    if isinstance(reference, _BothRepositoryReferences):
        value["collection_reference"] = asdict(reference.collection)
    return _put(plan, f"{_RECEIPTS}/{stage}.json", value)


def _collection_child(plan: AssessmentPlan) -> tuple[CollectionReference, dict[str, Any]]:
    with _root_directory(plan.output) as descriptor:
        raw = _read(plan.output, descriptor, "code/collection.json")
        report = _read(plan.output, descriptor, "code/report.html")
    value = parse_document(raw, limit=MAX_ARTIFACT_BYTES)
    if (
        value.get("artifact_type") not in COLLECTION_ARTIFACT_TYPES
        or value.get("collection_contract_version") != "1.0"
        or value.get("status") not in {"completed", "partial"}
        or value.get("analysis_coverage") not in {"completed", "partial"}
    ):
        raise ValueError
    return CollectionReference(
        "code/collection.json",
        "code/report.html",
        hashlib.sha256(raw).hexdigest(),
        hashlib.sha256(report).hexdigest(),
    ), value


def _website_labels(plan: AssessmentPlan) -> dict[tuple[str, str], str]:
    """Visible link labels naming each site by host; ids only disambiguate shared hosts."""
    hosts = {
        target.id: urlsplit(target.url).hostname or target.id for target in plan.profile.websites
    }
    shared = {host for host in hosts.values() if list(hosts.values()).count(host) > 1}
    return {
        (target.id, device): "Website report: "
        + (target.id + " / " if hosts[target.id] in shared else "")
        + hosts[target.id]
        + f" ({device})"
        for target in plan.profile.websites
        for device in target.devices
    }


def _links_to_websites(plan: AssessmentPlan) -> tuple[SiblingReportLink, ...]:
    """Links for pages under ``code/``, derived from the frozen plan (websites run later)."""
    if "website" not in plan.profile.sections:
        return ()
    labels = _website_labels(plan)
    return tuple(
        SiblingReportLink(
            "website", labels[(target.id, device)], f"../websites/{target.id}/{device}/report.html"
        )
        for target in plan.profile.websites
        for device in target.devices
    )


def _links_to_repository(
    plan: AssessmentPlan, repository: RepositoryReference | None, status: str
) -> tuple[SiblingReportLink, ...]:
    """Links for pages under ``websites/<id>/<device>/`` to a repository stage that published."""
    if repository is None:
        return ()
    state: Literal["partial"] | None = "partial" if status == "partial" else None
    prefix = "../../../code/"
    if plan.profile.report_layout == "subprojects":
        return (
            SiblingReportLink("collection", "Project collection", prefix + "report.html", state),
        )
    return (
        SiblingReportLink("repository", "Repository assessment", prefix + "report.html", state),
        SiblingReportLink("evidence", "Repository evidence", prefix + "evidence.html", state),
    )


def _unavailable_website_payload(plan: AssessmentPlan, url: str, device: str) -> dict[str, Any]:
    now = datetime.now(UTC).isoformat()
    return {
        "schema_version": "1.0",
        "target": {"url": url},
        "started_at": now,
        "finished_at": now,
        "run_contact": run_contact_to_dict(plan.contact),
        "status": "unavailable",
        "device": device,
        "runs": [],
        "limitations": [
            "No results were produced for this target. The guided assessment records the stage as failed; this page only keeps links from the repository report valid."
        ],
    }


def _repository_status(value: dict[str, Any]) -> str:
    analyzers = value.get("analyzers")
    if value.get("schema_version") != "1.0" or not isinstance(analyzers, list):
        raise ValueError
    for row in analyzers:
        if not isinstance(row, dict) or row.get("status") not in {
            "completed",
            "partial",
            "failed",
            "skipped",
        }:
            raise ValueError
    if not analyzers or any(
        _analyzer_bucket(row) in {"partial", "failed", "skipped"} for row in analyzers
    ):
        return "partial"
    return "completed"


def _website_status(value: dict[str, Any]) -> str:
    runs = value.get("runs")
    status = value.get("status")
    if (
        value.get("schema_version") != "1.0"
        or not isinstance(runs, list)
        or status not in {"completed", "partial", "unavailable"}
    ):
        raise ValueError
    if any(
        not isinstance(row, dict)
        or row.get("status") not in {"completed", "partial", "unavailable", "failed", "skipped"}
        for row in runs
    ):
        raise ValueError
    if status == "completed" and (not runs or any(row["status"] != "completed" for row in runs)):
        return (
            "partial"
            if any(row["status"] in {"completed", "partial"} for row in runs)
            else "unavailable"
        )
    result: str = value["status"]
    return result


def _repository_options(plan: AssessmentPlan, options: Mapping[str, object]) -> dict[str, Any]:
    if any(not isinstance(key, str) or key not in _OPTIONS for key in options) or not all(
        _OPTION_CHECKS[key](value) for key, value in options.items()
    ):
        raise AssessmentRunnerError("invalid_input")
    result = dict(options)
    if "extras" not in plan.profile.sections:
        result.pop("external_tool_preparations", None)
    result.update(
        excludes=plan.excludes,
        include_hidden=plan.include_hidden,
        force=False,
        sql_dialect=plan.sql_dialect,
        report_layout=plan.profile.report_layout,
        activity_view=plan.profile.activity_view,
        run_contact=plan.contact,
        report_sections=tuple(
            section for section in plan.profile.sections if section in REPOSITORY_SECTIONS
        ),
        external_tools=plan.profile.selected_tools if "extras" in plan.profile.sections else (),
        vulnerability_mode="online"
        if plan.profile.online_metadata
        and any(section in plan.profile.sections for section in ("dependencies", "licenses"))
        else None,
        include_package_licenses=plan.profile.online_metadata
        and "licenses" in plan.profile.sections,
    )
    result.setdefault("developer_pseudonyms", True)
    return result


def _stage_specs(plan: AssessmentPlan) -> list[tuple[str, str, str]]:
    specs = (
        [("repository", "repository", "code")]
        if needs_repository_scan(plan.profile.sections)
        else []
    )
    if "website" in plan.profile.sections:
        specs.extend(
            (f"website-{index:03d}-{device}", "website", f"websites/{target.id}/{device}")
            for index, target in enumerate(plan.profile.websites, 1)
            for device in target.devices
        )
    return specs


def _latest(session: AssessmentSession) -> dict[str, StageEvent]:
    return {event.stage_id: event for event in session.events}


def _snapshot_hash(plan: AssessmentPlan) -> str | None:
    """Return only a typed bounded digest; unavailable capture never invents identity."""
    if plan.root is None:
        return None
    try:
        snapshot = create_input_snapshot(
            plan.root, excludes=plan.excludes, include_hidden=plan.include_hidden
        )
    except AssessmentInputError:
        return None
    if not isinstance(snapshot, AssessmentInputSnapshot):
        return None
    try:
        validated = AssessmentInputSnapshot(
            snapshot.file_count, snapshot.total_bytes, snapshot.sha256, snapshot.schema_version
        )
    except (ValueError, TypeError, AttributeError):
        return None
    return validated.sha256


def _with_input_provenance(reference: RepositoryReference, provenance: str) -> RepositoryReference:
    if isinstance(reference, _BothRepositoryReferences):
        return _BothRepositoryReferences(
            replace(reference.repository, provenance=provenance),
            replace(reference.collection, provenance=provenance),
        )
    return replace(reference, provenance=provenance)


def _verify_repository_input(
    plan: AssessmentPlan, event: StageEvent, reference: RepositoryReference
) -> None:
    if isinstance(reference, _BothRepositoryReferences):
        if reference.repository.provenance != reference.collection.provenance:
            raise AssessmentRunnerError("recovery_unavailable")
        provenance = reference.repository.provenance
    else:
        provenance = reference.provenance
    current = _snapshot_hash(plan)
    if provenance not in {"input_changed", "input_unverified"} and (
        event.input_sha256 is None or current is None or current != event.input_sha256
    ):
        raise AssessmentRunnerError("recovery_unavailable")


def _recover_references(
    plan: AssessmentPlan, session: AssessmentSession, options: Mapping[str, object]
) -> tuple[RepositoryReference | None, list[ArtifactReference], list[UnavailablePart]]:
    events = _latest(session)
    publication = events.get("publication")
    if (
        options
        or session.plan.to_dict() != plan.to_dict()
        or publication is None
        or not (
            publication.state in {"pending", "running"}
            or publication.state == "failed"
            and publication.error_code in {"report_failed", "interrupted"}
        )
    ):
        raise AssessmentRunnerError("recovery_unavailable")
    repository: RepositoryReference | None = None
    websites = []
    unavailable = []
    with _root_directory(plan.output) as descriptor:
        for stage, kind, relative in _stage_specs(plan):
            event = events.get(stage)
            if event is not None and event.state == "skipped":
                # Skipped lacks a verified completed observation; it needs a
                # new reviewed plan, not a disguised unavailable/success row.
                raise AssessmentRunnerError("recovery_unavailable")
            if event is None or event.state not in {
                "succeeded",
                "partial",
                "failed",
                "blocked",
                "cancelled",
            }:
                raise AssessmentRunnerError("recovery_unavailable")
            if event.artifact is None:
                unavailable.append(
                    UnavailablePart(
                        kind,
                        event.error_code or "stage_failed",
                        "cancelled" if event.state == "cancelled" else "unavailable",
                    )
                )
                continue
            if event.artifact != f"{_RECEIPTS}/{stage}.json":
                raise AssessmentRunnerError("recovery_unavailable")
            content = _read(plan.output, descriptor, event.artifact, 16 * 1024)
            if hashlib.sha256(content).hexdigest() != event.artifact_sha256:
                raise AssessmentRunnerError("recovery_unavailable")
            receipt = object_fields(
                parse_document(content, limit=16 * 1024),
                {"schema_version", "reference", "child_status"},
                {"collection_reference"},
            )
            collection_only = kind == "repository" and plan.profile.report_layout == "subprojects"
            reference: ArtifactReference | CollectionReference
            if collection_only:
                row = object_fields(
                    receipt["reference"],
                    {
                        "collection_json",
                        "report_html",
                        "collection_sha256",
                        "report_sha256",
                        "provenance",
                    },
                )
                reference = CollectionReference(**row)
                source_json, source_digest = reference.collection_json, reference.collection_sha256
            else:
                row = object_fields(
                    receipt["reference"],
                    {
                        "results_json",
                        "report_html",
                        "results_sha256",
                        "report_sha256",
                        "provenance",
                    },
                )
                reference = ArtifactReference(**row)
                source_json, source_digest = reference.results_json, reference.results_sha256
            if (
                receipt["schema_version"] != "1.0"
                or receipt["child_status"] not in {"completed", "partial", "unavailable"}
                or source_json
                != relative + ("/collection.json" if collection_only else "/results.json")
                or reference.report_html != relative + "/report.html"
            ):
                raise AssessmentRunnerError("recovery_unavailable")
            for path, expected in (
                (source_json, source_digest),
                (reference.report_html, reference.report_sha256),
            ):
                if hashlib.sha256(_read(plan.output, descriptor, path)).hexdigest() != expected:
                    raise AssessmentRunnerError("recovery_unavailable")
            if kind == "repository":
                if plan.profile.report_layout == "both":
                    collection_row = object_fields(
                        receipt.get("collection_reference"),
                        {
                            "collection_json",
                            "report_html",
                            "collection_sha256",
                            "report_sha256",
                            "provenance",
                        },
                    )
                    collection = CollectionReference(**collection_row)
                    if (
                        not isinstance(reference, ArtifactReference)
                        or collection.collection_json != "code/collection.json"
                        or collection.report_html != "code/report.html"
                    ):
                        raise AssessmentRunnerError("recovery_unavailable")
                    for path, expected in (
                        (collection.collection_json, collection.collection_sha256),
                        (collection.report_html, collection.report_sha256),
                    ):
                        if (
                            hashlib.sha256(_read(plan.output, descriptor, path)).hexdigest()
                            != expected
                        ):
                            raise AssessmentRunnerError("recovery_unavailable")
                    repository = _BothRepositoryReferences(reference, collection)
                elif "collection_reference" in receipt:
                    raise AssessmentRunnerError("recovery_unavailable")
                else:
                    repository = reference
                _verify_repository_input(plan, event, repository)
            elif isinstance(reference, ArtifactReference):
                if "collection_reference" in receipt:
                    raise AssessmentRunnerError("recovery_unavailable")
                websites.append(reference)
            else:
                raise AssessmentRunnerError("recovery_unavailable")
    return repository, websites, unavailable


def _publish(
    plan: AssessmentPlan,
    repository: RepositoryReference | None,
    websites: list[ArtifactReference],
    unavailable: list[UnavailablePart],
    *,
    overwrite: bool = False,
) -> Path:
    _begin(plan, "publication")
    try:
        report = publish_assessment_report(
            plan.output,
            repository=repository.repository
            if isinstance(repository, _BothRepositoryReferences)
            else repository
            if isinstance(repository, ArtifactReference)
            else None,
            collection=repository.collection
            if isinstance(repository, _BothRepositoryReferences)
            else repository
            if isinstance(repository, CollectionReference)
            else None,
            websites=websites,
            unavailable=unavailable,
            contact=plan.contact,
            overwrite=overwrite,
        )
        with _root_directory(plan.output) as descriptor:
            manifest = _read(plan.output, descriptor, "assessment.json", 4 * 1024 * 1024)
        _finish(
            plan,
            "publication",
            "succeeded",
            artifact=("assessment.json", hashlib.sha256(manifest).hexdigest()),
        )
        return report
    except AssessmentSessionError:
        raise
    except Exception:  # noqa: BLE001 -- provider/publication errors must never leak raw text.
        _finish(plan, "publication", "failed", error_code="report_failed")
        raise AssessmentRunnerError("publication_failed") from None


def run_composed_assessment(
    plan: AssessmentPlan,
    *,
    repository_options: Mapping[str, object] | None = None,
    prepare_website_tools: bool = False,
    pagespeed_key: str | None = None,
) -> Path:
    """Run only currently selected sections; retain independent results on failure.

    Reentering a failed/interrupted publication with the same frozen plan and no
    repository options rebuilds publication only after complete receipt/digest
    validation. Other automatic analysis resume is deliberately refused.
    """
    try:
        if not isinstance(plan, AssessmentPlan) or type(prepare_website_tools) is not bool:
            raise AssessmentRunnerError("invalid_input")
        plan = AssessmentPlan.from_dict(plan.to_dict())
        if repository_options is not None and not isinstance(repository_options, Mapping):
            raise AssessmentRunnerError("invalid_input")
        options = dict(repository_options or {})
        scan_options = _repository_options(plan, options)
        pagespeed_requested = "website" in plan.profile.sections and any(
            "pagespeed" in target.tools for target in plan.profile.websites
        )
        if not pagespeed_requested:
            pagespeed_key = None
        if pagespeed_key is not None and (
            not isinstance(pagespeed_key, str)
            or not pagespeed_key
            or len(pagespeed_key) > 4096
            or not pagespeed_key.isprintable()
        ):
            raise AssessmentRunnerError("invalid_input")
        if pagespeed_key is not None:
            frozen = json.dumps(plan.to_dict(), ensure_ascii=False, allow_nan=False)
            if (
                pagespeed_key in frozen
                or json.dumps(pagespeed_key, ensure_ascii=False)[1:-1] in frozen
            ):
                raise AssessmentRunnerError("invalid_input")
        if not _stage_specs(plan):
            raise AssessmentRunnerError("invalid_input")
        _private_directory(plan.output)
        with installation_lock(plan.output, timeout=0):
            try:
                session = load_session(plan.run_id)
            except AssessmentSessionError as error:
                if error.code != "not_found":
                    raise
                session = None
            if session is not None:
                with _root_directory(plan.output) as descriptor:
                    owner = object_fields(
                        parse_document(
                            _read(plan.output, descriptor, "assessment-owner.json", 4096)
                        ),
                        {"schema_version", "run_id"},
                    )
                if owner != {"schema_version": "1.0", "run_id": plan.run_id}:
                    raise AssessmentRunnerError("recovery_unavailable")
                repository, websites, unavailable = _recover_references(plan, session, options)
                if _latest(session)["publication"].state in {"pending", "running"}:
                    _finish(plan, "publication", "failed", error_code="interrupted")
                return _publish(plan, repository, websites, unavailable, overwrite=True)
            if any(path.name != ".install.lock" for path in plan.output.iterdir()):
                raise AssessmentRunnerError("output_exists")
            create_session(plan)
            _put(plan, "assessment-owner.json", {"schema_version": "1.0", "run_id": plan.run_id})
            websites_requested = "website" in plan.profile.sections
            local = websites_requested and any(
                tool != "pagespeed" for site in plan.profile.websites for tool in site.tools
            )
            if local:
                _begin(plan, "prepare-website")
                try:
                    ready = runtime_status().get("prepared") is True
                    if not ready and prepare_website_tools and plan.allow_downloads:
                        ready = prepare_runtime().get("prepared") is True
                    if ready:
                        artifact = _put(
                            plan,
                            f"{_RECEIPTS}/prepare-website.json",
                            {
                                "schema_version": "1.0",
                                "component": "website_runtime",
                                "ready": True,
                            },
                        )
                        _finish(plan, "prepare-website", "succeeded", artifact=artifact)
                    else:
                        _finish(
                            plan, "prepare-website", "blocked", error_code="component_unavailable"
                        )
                except AssessmentSessionError:
                    raise
                except Exception:  # noqa: BLE001 -- isolate the optional preparation boundary.
                    _finish(plan, "prepare-website", "failed", error_code="preparation_failed")
            repository = None
            websites = []
            unavailable = []
            if needs_repository_scan(plan.profile.sections):
                input_before = _snapshot_hash(plan)
                _begin(plan, "repository", input_sha256=input_before)
                try:
                    _private_directory(plan.output / "code")
                    if plan.root is None:
                        raise AssessmentRunnerError("invalid_input")
                    links = _links_to_websites(plan)
                    write_scan(
                        plan.root,
                        plan.output / "code",
                        **scan_options,
                        sibling_links=links,
                    )
                    input_after = _snapshot_hash(plan)
                    repository_reference: RepositoryReference
                    if plan.profile.report_layout == "subprojects":
                        repository_reference, value = _collection_child(plan)
                        status = (
                            "partial"
                            if value.get("analysis_coverage") == "partial"
                            else value["status"]
                        )
                    else:
                        repository_reference, value = _child(plan, "code")
                        status = _repository_status(value)
                        if plan.profile.report_layout == "both":
                            collection, collection_value = _collection_child(plan)
                            repository_reference = _BothRepositoryReferences(
                                repository_reference, collection
                            )
                            if (
                                collection_value["status"] == "partial"
                                or collection_value.get("analysis_coverage") == "partial"
                            ):
                                status = "partial"
                    provenance = (
                        "input_unverified"
                        if input_before is None or input_after is None
                        else "input_changed"
                        if input_before != input_after
                        else "recorded_child"
                    )
                    repository_reference = _with_input_provenance(repository_reference, provenance)
                    if provenance != "recorded_child":
                        status = "partial"
                    artifact = _receipt(plan, "repository", repository_reference, status)
                    _finish(
                        plan,
                        "repository",
                        "succeeded" if status == "completed" else "partial",
                        artifact=artifact,
                        input_sha256=input_before,
                    )
                    repository = repository_reference
                except AssessmentSessionError:
                    raise
                except Exception:  # noqa: BLE001 -- one failed engine cannot suppress independent stages.
                    _finish(
                        plan,
                        "repository",
                        "failed",
                        error_code="stage_failed",
                        input_sha256=input_before,
                    )
                    unavailable.append(UnavailablePart("repository", "stage_failed"))
            repository_status = "partial"
            if repository is not None:
                repository_status = "partial" if provenance != "recorded_child" else status
            repository_links = _links_to_repository(plan, repository, repository_status)
            if websites_requested:
                for index, target in enumerate(plan.profile.websites, 1):
                    for device in target.devices:
                        stage = f"website-{index:03d}-{device}"
                        relative = f"websites/{target.id}/{device}"
                        _begin(plan, stage)
                        try:
                            payload = assess_website(
                                target.url,
                                list(target.tools),
                                device=device,
                                contact=plan.contact,
                                pagespeed_key=pagespeed_key
                                if "pagespeed" in target.tools
                                else None,
                            )
                            status = _website_status(payload)
                            if pagespeed_key is not None:
                                encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False)
                                if (
                                    pagespeed_key in encoded
                                    or json.dumps(pagespeed_key, ensure_ascii=False)[1:-1]
                                    in encoded
                                ):
                                    raise ValueError
                            _private_directory(plan.output / relative)
                            write_website_report(
                                payload,
                                plan.output / relative,
                                *((repository_links,) if repository_links else ()),
                            )
                            reference, _ = _child(plan, relative)
                            artifact = _receipt(plan, stage, reference, status)
                            _finish(
                                plan,
                                stage,
                                "succeeded"
                                if status == "completed"
                                else "partial"
                                if status == "partial"
                                else "failed",
                                error_code="component_unavailable"
                                if status == "unavailable"
                                else None,
                                artifact=artifact,
                            )
                            websites.append(reference)
                        except AssessmentSessionError:
                            raise
                        except Exception:  # noqa: BLE001 -- normalize all provider failures to static codes.
                            _finish(plan, stage, "failed", error_code="stage_failed")
                            unavailable.append(UnavailablePart("website", "stage_failed"))
                            if repository is not None and _links_to_websites(plan):
                                # The repository report already links here; keep that link valid.
                                with suppress(Exception):
                                    _private_directory(plan.output / relative)
                                    write_website_report(
                                        _unavailable_website_payload(plan, target.url, device),
                                        plan.output / relative,
                                        *((repository_links,) if repository_links else ()),
                                    )
            return _publish(plan, repository, websites, unavailable)
    except AssessmentRunnerError:
        raise
    except AssessmentSessionError:
        raise AssessmentRunnerError("journal_failed") from None
    except KeyboardInterrupt:
        with suppress(AssessmentSessionError, OSError, ValueError, TypeError, AttributeError):
            session = load_session(plan.run_id)
            for stage, event in _latest(session).items():
                if event.state in {"pending", "running"}:
                    _finish(
                        plan,
                        stage,
                        "cancelled",
                        error_code="cancelled",
                        input_sha256=event.input_sha256,
                    )
        raise AssessmentRunnerError("cancelled") from None
    except Exception:  # noqa: BLE001 -- public boundary exposes static errors only.
        raise AssessmentRunnerError("run_failed") from None
