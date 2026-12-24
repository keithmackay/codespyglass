"""Publish a digest-verified assessment index without rewriting child reports.

Generations are immutable. Only the root assessment.json pointer/index is
replaced atomically, after its generation and all referenced inputs are ready.
This module never runs analysis, opens a browser, fetches a URL, or copies
source/findings/contact from child payloads into the public summary.
"""

from __future__ import annotations

import hashlib
import html
import os
import re
import stat
import sys
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote

from codespyglass.assessment_models import (
    ERROR_CODES,
    WEB_TOOL_IDS,
    now_utc,
    parse_document,
    validate_time,
)
from codespyglass.contact_config import (
    _close_windows_handles,
    _windows_directory_handles,
    _windows_paths,
)
from codespyglass.priorities import PRIORITY_LABELS, RUBRICS
from codespyglass.renderers.report_header import (
    REPORT_HEADER_STYLE,
    render_report_header,
    source_scan_date_label,
)
from codespyglass.run_contact import RunContact, run_contact_to_dict
from codespyglass.scan_collection import COLLECTION_ARTIFACT_TYPES
from codespyglass.windows_files import read_windows_regular_file

MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
MAX_WEBSITES = 100
MAX_RECORDS = 1_000_000
_GENERATIONS = "assessment-generations"
_STATES = ("completed", "partial", "unavailable", "failed", "skipped")
_CATEGORIES = ("performance", "accessibility", "best-practices", "seo")
_MODES = ("local_lab", "hosted_lab", "manual_visible_ui", "unknown")
REPOSITORY_PROVENANCE = ("recorded_child", "input_changed", "input_unverified")
_INPUT_NOTICES = {
    "input_changed": "Repository inputs changed during the scan. Results may reflect different file states and are retained as a partial observation. Start a new assessment for a consistent source observation.",
    "input_unverified": "Repository input identity could not be verified. The bounded snapshot is limited to 100,000 files / 4 GiB; unreadable or unsafe input can also prevent verification. Narrow the scan scope or review input permissions, then run a new assessment. Source stability is unknown; results are retained as a partial observation.",
}
_MESSAGES = {
    "invalid_input": "Assessment publication received invalid or unsupported input.",
    "unsafe_path": "Assessment artifacts require owned regular files and safe relative links.",
    "artifact_invalid": "A selected assessment artifact is missing, malformed or exceeds its limit.",
    "digest_mismatch": "A selected assessment artifact changed or failed digest verification.",
    "output_exists": "An assessment is already published; explicitly choose overwrite to update its pointer.",
    "busy": "Another assessment publication owns the local publication lock.",
    "publication_failed": "The assessment generation could not be published; earlier results remain available.",
}


class AssessmentReportError(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code if code in _MESSAGES else "invalid_input"
        super().__init__(_MESSAGES[self.code])


def _relative(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 1000
        or not value.isprintable()
        or "\\" in value
        or ":" in value
    ):
        raise AssessmentReportError("unsafe_path")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or len(path.parts) < 2
        or ".." in path.parts
        or path.as_posix() != value
        or path.parts[0] == _GENERATIONS
    ):
        raise AssessmentReportError("unsafe_path")
    return value


@dataclass(frozen=True)
class ArtifactReference:
    results_json: str
    report_html: str
    results_sha256: str
    report_sha256: str
    provenance: str = "recorded_child"

    def __post_init__(self) -> None:
        for name, suffix in (("results_json", ".json"), ("report_html", ".html")):
            value = _relative(getattr(self, name))
            if not value.endswith(suffix):
                raise AssessmentReportError("unsafe_path")
        if PurePosixPath(self.results_json).parent != PurePosixPath(self.report_html).parent:
            raise AssessmentReportError("unsafe_path")
        for digest in (self.results_sha256, self.report_sha256):
            if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
                raise AssessmentReportError("invalid_input")
        if not isinstance(self.provenance, str) or self.provenance not in {
            "recorded_child",
            "manual_visible_ui",
            "input_changed",
            "input_unverified",
        }:
            raise AssessmentReportError("invalid_input")


@dataclass(frozen=True)
class CollectionReference:
    """Verified nested-project index without implying repository-wide scores."""

    collection_json: str
    report_html: str
    collection_sha256: str
    report_sha256: str
    provenance: str = "recorded_child"

    def __post_init__(self) -> None:
        for name, suffix in (("collection_json", ".json"), ("report_html", ".html")):
            value = _relative(getattr(self, name))
            if not value.endswith(suffix):
                raise AssessmentReportError("unsafe_path")
        if PurePosixPath(self.collection_json).parent != PurePosixPath(self.report_html).parent:
            raise AssessmentReportError("unsafe_path")
        for digest in (self.collection_sha256, self.report_sha256):
            if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
                raise AssessmentReportError("invalid_input")
        if not isinstance(self.provenance, str) or self.provenance not in REPOSITORY_PROVENANCE:
            raise AssessmentReportError("invalid_input")


@dataclass(frozen=True)
class UnavailablePart:
    kind: str
    error_code: str
    state: str = "unavailable"

    def __post_init__(self) -> None:
        if (
            any(not isinstance(value, str) for value in (self.kind, self.error_code, self.state))
            or self.kind not in {"repository", "website"}
            or self.error_code not in ERROR_CODES
            or self.state not in {"unavailable", "failed", "blocked", "cancelled"}
        ):
            raise AssessmentReportError("invalid_input")


def _metadata(metadata: os.stat_result, *, directory: bool = False) -> None:
    if not (stat.S_ISDIR(metadata.st_mode) if directory else stat.S_ISREG(metadata.st_mode)):
        raise AssessmentReportError("unsafe_path")
    if not directory and metadata.st_nlink != 1:
        raise AssessmentReportError("unsafe_path")
    if int(getattr(metadata, "st_file_attributes", 0)) & 0x400:
        raise AssessmentReportError("unsafe_path")
    if sys.platform != "win32" and (
        metadata.st_uid != os.geteuid() or directory and stat.S_IMODE(metadata.st_mode) & 0o022
    ):
        raise AssessmentReportError("unsafe_path")


def _posix_directory(path: Path) -> int:
    if sys.platform == "win32":
        raise AssessmentReportError("unsafe_path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    current = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=current)
            os.close(current)
            current = child
        _metadata(os.fstat(current), directory=True)
        return current
    except BaseException:
        os.close(current)
        raise


@contextmanager
def _root_directory(root: Path) -> Iterator[int | None]:
    if not isinstance(root, Path) or not root.is_absolute() or ".." in root.parts:
        raise AssessmentReportError("unsafe_path")
    descriptor = None
    handles: list[int] = []
    try:
        if sys.platform == "win32":
            _windows_paths(root / "assessment.json", create=False)
            handles = _windows_directory_handles(root / "assessment.json")
            _metadata(root.lstat(), directory=True)
        else:
            descriptor = _posix_directory(root)
        yield descriptor
    finally:
        if descriptor is not None:
            os.close(descriptor)
        _close_windows_handles(handles)


def _read(
    root: Path, descriptor: int | None, relative: str, limit: int = MAX_ARTIFACT_BYTES
) -> bytes:
    if sys.platform == "win32":
        _metadata((root / relative).lstat())
        content = read_windows_regular_file(root, relative, limit)
    else:
        if descriptor is None:
            raise AssessmentReportError("unsafe_path")
        current = os.dup(descriptor)
        try:
            parts = PurePosixPath(relative).parts
            for part in parts[:-1]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
                os.close(current)
                current = child
            source = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current)
            with os.fdopen(source, "rb") as stream:
                metadata = os.fstat(stream.fileno())
                _metadata(metadata)
                if metadata.st_size > limit:
                    raise AssessmentReportError("artifact_invalid")
                content = stream.read(limit + 1)
        finally:
            os.close(current)
    if len(content) > limit:
        raise AssessmentReportError("artifact_invalid")
    return content


def _verified_bytes(root: Path, descriptor: int | None, reference: ArtifactReference) -> bytes:
    source = b""
    for relative, digest in (
        (reference.results_json, reference.results_sha256),
        (reference.report_html, reference.report_sha256),
    ):
        content = _read(root, descriptor, relative)
        if hashlib.sha256(content).hexdigest() != digest:
            raise AssessmentReportError("digest_mismatch")
        if relative == reference.results_json:
            source = content
    return source


def _verified(root: Path, descriptor: int | None, reference: ArtifactReference) -> dict[str, Any]:
    value = parse_document(_verified_bytes(root, descriptor, reference), limit=MAX_ARTIFACT_BYTES)
    if value.get("schema_version") != "1.0":
        raise AssessmentReportError("artifact_invalid")
    return value


def _verified_collection(
    root: Path, descriptor: int | None, reference: CollectionReference
) -> dict[str, Any]:
    for relative, digest in (
        (reference.collection_json, reference.collection_sha256),
        (reference.report_html, reference.report_sha256),
    ):
        content = _read(root, descriptor, relative)
        if hashlib.sha256(content).hexdigest() != digest:
            raise AssessmentReportError("digest_mismatch")
    value = parse_document(
        _read(root, descriptor, reference.collection_json), limit=MAX_ARTIFACT_BYTES
    )
    if (
        value.get("artifact_type") not in COLLECTION_ARTIFACT_TYPES
        or value.get("collection_contract_version") != "1.0"
        or value.get("status") not in {"completed", "partial"}
        or value.get("analysis_coverage") not in {"completed", "partial"}
        or not isinstance(value.get("composition"), dict)
        or not isinstance(value.get("reports"), list)
        or len(value["reports"]) > 10_000
    ):
        raise AssessmentReportError("artifact_invalid")
    composition = value["composition"]
    if (
        type(composition.get("files")) is not int
        or type(composition.get("loc")) is not int
        or composition["files"] < 0
        or composition["loc"] < 0
    ):
        raise AssessmentReportError("artifact_invalid")
    return {
        "label": _project_label(value.get("root_label")),
        "status": "partial"
        if value["status"] == "partial"
        or value["analysis_coverage"] == "partial"
        or reference.provenance != "recorded_child"
        else "completed",
        **_source_times(value),
        "projects": len(value["reports"]),
        "composition": {"files": composition["files"], "loc": composition["loc"]},
        "artifacts": asdict(reference),
        "input_notice": _INPUT_NOTICES.get(reference.provenance),
    }


def _rows(value: object, limit: int = MAX_RECORDS) -> list[dict[str, Any]]:
    if (
        not isinstance(value, list)
        or len(value) > limit
        or any(not isinstance(row, dict) for row in value)
    ):
        raise AssessmentReportError("artifact_invalid")
    return value


def _analyzer_bucket(row: dict[str, Any]) -> str:
    state = row.get("status")
    if state != "skipped":
        return str(state)
    message = row.get("message")
    if not isinstance(message, str):
        return "skipped"
    normalized = message.casefold().strip()
    if normalized == "not requested for this scan.":
        return "not_requested"
    name = row.get("name")
    if (
        isinstance(name, str)
        and name.startswith("language.")
        and (
            normalized.startswith("parsed 0/0 file")
            or (
                normalized.startswith("no files for the")
                and normalized.endswith("nothing to parse.")
            )
        )
    ):
        return "not_applicable"
    if name in {"complexity", "source_security"} and (
        normalized == "no python files."
        or normalized.startswith("no python source files detected for the legacy python")
    ):
        return "not_applicable"
    return "skipped"


def _source_times(value: dict[str, Any]) -> dict[str, str | None]:
    result = {
        name: validate_time(value[name]) if value.get(name) is not None else None
        for name in ("started_at", "finished_at")
    }
    if (
        result["started_at"]
        and result["finished_at"]
        and result["started_at"] > result["finished_at"]
    ):
        raise AssessmentReportError("artifact_invalid")
    return result


def _project_label(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 120
        or not value.isprintable()
        or value in {".", ".."}
        or any(character in value for character in ("/", "\\", ":"))
    ):
        return "Assessment"
    return value.strip()


def _repository(value: dict[str, Any], reference: ArtifactReference) -> dict[str, Any]:
    files = _rows(value.get("files"))
    lines = 0
    languages = set()
    binaries = 0
    for item in files:
        if type(item.get("loc")) is not int or not 0 <= item["loc"] <= 10**12:
            raise AssessmentReportError("artifact_invalid")
        if (
            not isinstance(item.get("language"), str)
            or type(item.get("is_binary", False)) is not bool
        ):
            raise AssessmentReportError("artifact_invalid")
        lines += item["loc"]
        languages.add(item["language"])
        binaries += item.get("is_binary", False)
    counts = dict.fromkeys(
        ("completed", "partial", "failed", "skipped", "not_requested", "not_applicable"), 0
    )
    for analyzer in _rows(value.get("analyzers"), 10_000):
        if analyzer.get("status") not in counts:
            raise AssessmentReportError("artifact_invalid")
        state = _analyzer_bucket(analyzer)
        if state not in counts:
            state = "skipped"
        counts[state] += 1
    priorities = []
    omitted = 0
    for item in _rows(value.get("priority_assessments", []), 1000):
        metric = item.get("metric_id")
        level = item.get("level")
        if not isinstance(metric, str) or metric not in RUBRICS:
            omitted += 1
            continue
        if level is not None and (type(level) is not int or not 1 <= level <= 5):
            raise AssessmentReportError("artifact_invalid")
        priorities.append(
            {
                "metric_id": metric,
                "level": level,
                "not_requested": item.get("summary") == "Not requested for this scan.",
                "not_applicable": bool(item.get("not_applicable_reason")),
            }
        )
    return {
        "label": "Repository",
        "project_label": _project_label(value.get("root_label")),
        "status": "partial"
        if any(counts[key] for key in ("partial", "failed", "skipped"))
        or not counts["completed"]
        or reference.provenance != "recorded_child"
        else "completed",
        **_source_times(value),
        "composition": {
            "files": len(files),
            "loc": lines,
            "languages": len(languages),
            "binary_files": binaries,
        },
        "analyzer_counts": counts,
        "priorities": priorities,
        "unrecognized_priority_records": omitted,
        "artifacts": asdict(reference),
        "input_notice": _INPUT_NOTICES.get(reference.provenance),
    }


def _website(value: dict[str, Any], reference: ArtifactReference, number: int) -> dict[str, Any]:
    if reference.provenance not in {"recorded_child", "manual_visible_ui"}:
        raise AssessmentReportError("invalid_input")
    if value.get("device") not in {"mobile", "desktop"} or value.get("status") not in _STATES:
        raise AssessmentReportError("artifact_invalid")
    runs = []
    for item in _rows(value.get("runs"), 20):
        if item.get("tool_id") not in WEB_TOOL_IDS or item.get("status") not in _STATES:
            raise AssessmentReportError("artifact_invalid")
        raw = item.get("scores", {})
        if not isinstance(raw, dict):
            raise AssessmentReportError("artifact_invalid")
        scores = {}
        for category in _CATEGORIES:
            if category not in raw:
                continue
            score = raw[category]
            if score is not None and (type(score) not in {int, float} or not 0 <= score <= 100):
                raise AssessmentReportError("artifact_invalid")
            scores[category] = score
        mode = item.get("mode", "unknown")
        mode = (
            "manual_visible_ui"
            if reference.provenance == "manual_visible_ui"
            else mode
            if mode in _MODES
            else "unknown"
        )
        runs.append(
            {
                "tool_id": item["tool_id"],
                "status": item["status"],
                "mode": mode,
                "scores": scores,
                "finding_records": len(_rows(item.get("findings", []), 100_000)),
            }
        )
    status = value["status"]
    if status == "completed" and (not runs or any(run["status"] != "completed" for run in runs)):
        status = (
            "partial"
            if any(run["status"] in {"completed", "partial"} for run in runs)
            else "unavailable"
        )
    return {
        "label": f"Website {number}",
        "device": value["device"],
        "status": status,
        "source_status": value["status"],
        **_source_times(value),
        "runs": runs,
        "artifacts": asdict(reference),
    }


def _json_bytes(payload: dict[str, Any]) -> bytes:
    import json

    return (
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
    ).encode()


_STYLE = """
body{font:16px/1.5 system-ui;margin:auto;max-width:75rem;padding:1rem;color:#173047;background:#f5f8fa}
*{box-sizing:border-box}h1,h2,h3,p,li,td,th{overflow-wrap:anywhere}
section,article{background:white;padding:1rem;margin:1rem 0;border:1px solid #b8c7d1;border-radius:.4rem}
a{color:#075985;display:inline-block;min-height:32px;padding:.2rem}a:focus-visible{outline:3px solid #925600;outline-offset:2px}
table{border-collapse:collapse;width:100%;table-layout:fixed}th,td{border:1px solid #b8c7d1;padding:.45rem;text-align:left;vertical-align:top}
.priority-1{background:#b91c1c;color:white}.priority-2{background:#fed7aa}.priority-3{background:#fef08a}
.priority-4{background:#dcfce7}.priority-5{background:#166534;color:white}.unknown{background:#e5e7eb}
nav{display:flex;flex-wrap:wrap;gap:.7rem}address{font-style:normal}
@media(max-width:500px){body{padding:.6rem}section,article{padding:.7rem}table{font-size:.9rem}}
"""


def _page_start(payload: dict[str, Any], *, evidence: bool = False) -> str:
    components = (
        ([payload["repository"]] if payload["repository"] is not None else [])
        + ([payload["collection"]] if payload.get("collection") is not None else [])
        + payload["websites"]
    )
    dates = [
        item["finished_at"] or item["started_at"]
        for item in components
        if item["finished_at"] or item["started_at"]
    ]
    date = source_scan_date_label(max(dates) if dates else None)
    header = render_report_header(
        payload["project_label"],
        "Source observations through " + date,
        "Guided assessment",
        payload.get("run_contact"),
        active_page="evidence" if evidence else "report",
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>CodeSpyglass assessment"
        + (" evidence" if evidence else "")
        + "</title><style>"
        + REPORT_HEADER_STYLE
        + _STYLE
        + "</style></head><body>"
        + header
        + "<main>"
    )


def _render(payload: dict[str, Any]) -> bytes:
    escape = html.escape

    def links(item: dict[str, Any]) -> str:
        artifacts = item["artifacts"]
        return (
            '<a href="../../'
            + quote(artifacts["report_html"], safe="/")
            + '">Open full report</a> · <a href="../../'
            + quote(artifacts["results_json"], safe="/")
            + '">Child JSON</a>'
        )

    coverage = payload["coverage"]
    out = [
        _page_start(payload)
        + "<p>Published "
        + escape(payload["published_at"])
        + "</p><p>"
        + str(coverage["selected"])
        + " selected components · "
        + str(coverage["completed"])
        + " completed · "
        + str(coverage["with_gaps"])
        + ' with gaps</p><nav aria-label="Assessment sections"><a href="#composition">Composition</a><a href="#analysis">Analysis / priorities</a><a href="#websites">Website observations</a><a href="#missing">What is missing</a><a href="assessment.json">Assessment JSON</a></nav>'
    ]
    repository = payload["repository"]
    collection = payload.get("collection")
    out.append('<section id="composition"><h2>Composition</h2>')
    if repository is None:
        out.append(
            "<p>Repository evidence is unavailable or was not requested; see coverage below.</p>"
        )
    else:
        composition = repository["composition"]
        out.append(
            "<p>"
            + str(composition["files"])
            + " files · "
            + str(composition["loc"])
            + " LOC · "
            + str(composition["languages"])
            + " language labels · "
            + str(composition["binary_files"])
            + " binary files</p><p>"
            + links(repository)
            + "</p>"
        )
    if collection is not None:
        artifacts = collection["artifacts"]
        out.append(
            "<p>Nested project composition: "
            + str(collection["projects"])
            + " projects · "
            + str(collection["composition"]["files"])
            + " files · "
            + str(collection["composition"]["loc"])
            + " LOC. Priority ratings remain in each project report.</p><p><a href='../../"
            + quote(artifacts["report_html"], safe="/")
            + "'>Open project collection</a> · <a href='../../"
            + quote(artifacts["collection_json"], safe="/")
            + "'>Collection JSON</a></p>"
        )
    out.append(
        '</section><section id="analysis"><h2>Analysis / repository priorities</h2><p>Existing repository priorities retain their 1–5 scale. No overall or blended score is calculated.</p>'
    )
    input_notices = list(
        dict.fromkeys(
            item["input_notice"]
            for item in (repository, collection)
            if item is not None and item.get("input_notice")
        )
    )
    out.extend("<p>" + escape(notice) + "</p>" for notice in input_notices)
    if repository is not None:
        out.append(
            "<p>Source observation: "
            + escape(repository["started_at"] or "Date not recorded")
            + " to "
            + escape(repository["finished_at"] or "Date not recorded")
            + '</p><table><caption>Recorded repository priorities</caption><thead><tr><th scope="col">Metric</th><th scope="col">Priority</th></tr></thead><tbody>'
        )
        for item in repository["priorities"]:
            level = item["level"]
            label = (
                "Not requested"
                if item["not_requested"]
                else "Not applicable"
                if item.get("not_applicable")
                else "Needs evidence"
                if level is None
                else str(level) + " — " + PRIORITY_LABELS[level]
            )
            out.append(
                '<tr><th scope="row">'
                + escape(item["metric_id"])
                + '</th><td class="'
                + ("unknown" if level is None else f"priority-{level}")
                + '">'
                + escape(label)
                + "</td></tr>"
            )
        out.append("</tbody></table>")
    else:
        out.append("<p>No repository priority observation is available.</p>")
        if collection is not None:
            out.append(
                "<p>Nested project ratings and evidence are available in the project collection; no combined repository rating is calculated.</p>"
            )
    out.append(
        '</section><section id="websites"><h2>Website observations</h2><p>Upstream website scores retain their 0–100 scale. Local, hosted and manual observations stay separate; findings are records, not deduplicated problems. Automated checks do not establish accessibility conformance.</p>'
    )
    for site in payload["websites"]:
        out.append(
            "<article><h3>"
            + escape(site["label"])
            + " · "
            + site["device"]
            + "</h3><p>"
            + site["status"]
            + " · Source observation: "
            + escape(site["started_at"] or "Date not recorded")
            + " to "
            + escape(site["finished_at"] or "Date not recorded")
            + "</p><p>"
            + links(site)
            + "</p><ul>"
        )
        for run in site["runs"]:
            scores = "; ".join(
                category + ": " + ("unavailable" if score is None else str(score) + "/100")
                for category, score in run["scores"].items()
            )
            out.append(
                "<li>"
                + escape(run["tool_id"] + " · " + run["mode"] + " · " + run["status"])
                + " · "
                + escape(scores or "No numeric score supplied")
                + " · "
                + str(run["finding_records"])
                + " finding records</li>"
            )
        out.append("</ul></article>")
    if not payload["websites"]:
        out.append("<p>No website observation is available; see coverage below.</p>")
    out.append('</section><section id="missing"><h2>What is missing</h2><ul>')
    out.extend("<li>" + escape(notice) + "</li>" for notice in input_notices)
    if repository is not None:
        counts = repository["analyzer_counts"]
        out.append(
            "<li>Repository analyzers: "
            + "; ".join(str(count) + " " + key.replace("_", " ") for key, count in counts.items())
            + ".</li>"
        )
        missing = sum(
            item["level"] is None and not item["not_requested"] for item in repository["priorities"]
        )
        out.append(
            "<li>"
            + str(missing)
            + " repository priorities need evidence; "
            + str(repository["unrecognized_priority_records"])
            + " unrecognized priority records remain in the child report.</li>"
        )
    for row in payload["unavailable"]:
        out.append(
            "<li>"
            + escape(row["kind"] + " · " + row["state"] + " · " + row["error_code"])
            + ": return to the trusted launcher to review or retry this component.</li>"
        )
    for site in payload["websites"]:
        for run in site["runs"]:
            if run["status"] != "completed":
                out.append(
                    "<li>"
                    + escape(
                        site["label"]
                        + " / "
                        + site["device"]
                        + " / "
                        + run["tool_id"]
                        + ": "
                        + run["status"]
                    )
                    + ". Open its child report for the reason, usable evidence and next action.</li>"
                )
    if repository is None and not any(
        row["kind"] == "repository" for row in payload["unavailable"]
    ):
        out.append("<li>Repository: not requested.</li>")
    if not payload["websites"] and not any(
        row["kind"] == "website" for row in payload["unavailable"]
    ):
        out.append("<li>Websites: not requested.</li>")
    out.append(
        "</ul><p>Child artifacts retain their original evidence, coverage limits and dates. This landing page does not reproduce source, findings or private target identities. It cannot execute retries or send diagnostics.</p></section></main></body></html>\n"
    )
    return "".join(out).encode()


def _render_evidence(payload: dict[str, Any]) -> bytes:
    out = [
        _page_start(payload, evidence=True),
        '<section><h2>Assessment artifact index</h2><p>Verified child reports retain their original source observations and independent scoring scales.</p><p><a href="assessment.json">Assessment JSON</a></p><ul>',
    ]
    components = ([payload["repository"]] if payload["repository"] is not None else []) + payload[
        "websites"
    ]
    if payload.get("collection") is not None:
        components.insert(1 if payload["repository"] is not None else 0, payload["collection"])
    for item in components:
        artifacts = item["artifacts"]
        label = item["label"] + (" / " + item["device"] if "device" in item else "")
        is_collection = "collection_json" in artifacts
        json_path = artifacts["collection_json"] if is_collection else artifacts["results_json"]
        json_label = "Collection JSON" if is_collection else "Child JSON"
        out.append(
            "<li>"
            + html.escape(label)
            + ': <a href="../../'
            + quote(artifacts["report_html"], safe="/")
            + '">Full report</a> · <a href="../../'
            + quote(json_path, safe="/")
            + '">'
            + json_label
            + "</a><p>Source date: "
            + html.escape(source_scan_date_label(item["finished_at"], item["started_at"]))
            + " · "
            + html.escape(item["status"])
            + "</p></li>"
        )
    out.append(
        "</ul><p>Missing components and recovery instructions are listed in the assessment. These pages do not execute actions or send data.</p></section></main></body></html>\n"
    )
    return "".join(out).encode()


def _write(path: Path, content: bytes, directory: int | None = None) -> None:
    descriptor = os.open(
        path.name if directory is not None else path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
        dir_fd=directory,
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        # Exclusive creation succeeded; only this newly owned file may be removed.
        try:
            if directory is None:
                path.unlink(missing_ok=True)
            else:
                os.unlink(path.name, dir_fd=directory)
        except OSError:
            pass
        raise


@contextmanager
def _publication_lock(root: Path, root_descriptor: int | None) -> Iterator[None]:
    path = root / ".assessment-publication.lock"
    if path.is_symlink():
        raise AssessmentReportError("unsafe_path")
    flags = os.O_RDWR | os.O_CREAT
    if sys.platform != "win32":
        flags |= os.O_NOFOLLOW
    descriptor = os.open(
        path.name if root_descriptor is not None else path,
        flags,
        0o600,
        dir_fd=root_descriptor,
    )
    try:
        _metadata(os.fstat(descriptor))
        if sys.platform == "win32":
            import msvcrt

            if os.fstat(descriptor).st_size == 0:
                os.write(descriptor, b"0")
            os.lseek(descriptor, 0, os.SEEK_SET)
            try:
                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            except OSError:
                raise AssessmentReportError("busy") from None
        else:
            import fcntl

            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise AssessmentReportError("busy") from None
        yield
    finally:
        os.close(descriptor)


def _pointer(
    root: Path, overwrite: bool, descriptor: int | None
) -> tuple[int, int, int, int] | None:
    try:
        metadata = (
            os.stat("assessment.json", dir_fd=descriptor, follow_symlinks=False)
            if descriptor is not None
            else (root / "assessment.json").lstat()
        )
    except FileNotFoundError:
        return None
    _metadata(metadata)
    if not overwrite:
        raise AssessmentReportError("output_exists")
    return metadata.st_ino, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns


@contextmanager
def _generation_directory(root: Path, descriptor: int | None) -> Iterator[int | None]:
    opened = None
    handles: list[int] = []
    try:
        if sys.platform == "win32":
            directory = root / _GENERATIONS
            directory.mkdir(mode=0o700, exist_ok=True)
            _windows_paths(directory / "generation", create=False)
            handles = _windows_directory_handles(directory / "generation")
            _metadata(directory.lstat(), directory=True)
        else:
            if descriptor is None:
                raise AssessmentReportError("unsafe_path")
            try:
                os.mkdir(_GENERATIONS, mode=0o700, dir_fd=descriptor)
            except FileExistsError:
                pass
            opened = os.open(
                _GENERATIONS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor
            )
            _metadata(os.fstat(opened), directory=True)
        yield opened
    finally:
        if opened is not None:
            os.close(opened)
        _close_windows_handles(handles)


def _publish_files(
    root: Path,
    descriptor: int | None,
    payload: dict[str, Any],
    references: Sequence[ArtifactReference],
    collection_reference: CollectionReference | None,
    previous: tuple[int, int, int, int] | None,
) -> Path:
    generation: str = payload["generation_id"]
    document = _render(payload)
    evidence = _render_evidence(payload)
    prefix = f"{_GENERATIONS}/{generation}"
    payload["publication"] = {
        "report_html": prefix + "/report.html",
        "report_sha256": hashlib.sha256(document).hexdigest(),
        "evidence_html": prefix + "/evidence.html",
        "evidence_sha256": hashlib.sha256(evidence).hexdigest(),
        "assessment_json": prefix + "/assessment.json",
    }
    manifest = _json_bytes(payload)
    with _generation_directory(root, descriptor) as generations_descriptor:
        staging = root / _GENERATIONS / (".staging-" + generation)
        temporary = root / (".assessment-index-" + generation)
        staged = False
        stage_descriptor = None
        stage_handles: list[int] = []
        temporary_created = False
        try:
            # Mark ownership immediately after mkdir, including a later failed open.
            if sys.platform == "win32":
                staging.mkdir(mode=0o700)
            else:
                os.mkdir(staging.name, mode=0o700, dir_fd=generations_descriptor)
            staged = True
            if sys.platform == "win32":
                _windows_paths(staging / "report.html", create=False)
                stage_handles = _windows_directory_handles(staging / "report.html")
            else:
                stage_descriptor = os.open(
                    staging.name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=generations_descriptor,
                )
            _write(staging / "assessment.json", manifest, stage_descriptor)
            _write(staging / "report.html", document, stage_descriptor)
            _write(staging / "evidence.html", evidence, stage_descriptor)
            if stage_descriptor is not None:
                os.fsync(stage_descriptor)
            destination = root / _GENERATIONS / generation
            if generations_descriptor is None:
                if destination.exists() or destination.is_symlink():
                    raise AssessmentReportError("publication_failed")
                _close_windows_handles(stage_handles)
                stage_handles = []
                os.rename(staging, destination)
                staged = False
            else:
                try:
                    os.stat(generation, dir_fd=generations_descriptor, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise AssessmentReportError("publication_failed")
                os.rename(
                    staging.name,
                    generation,
                    src_dir_fd=generations_descriptor,
                    dst_dir_fd=generations_descriptor,
                )
                staged = False
                os.fsync(generations_descriptor)
                if descriptor is not None:
                    os.fsync(descriptor)
            staged = False
            _write(temporary, manifest, descriptor)
            temporary_created = True
            # Recheck immediately before the authoritative commit. A second
            # digest check needs no second JSON parsing pass.
            for reference in references:
                _verified_bytes(root, descriptor, reference)
            if collection_reference is not None:
                _verified_collection(root, descriptor, collection_reference)
            if _pointer(root, True, descriptor) != previous:
                raise AssessmentReportError("publication_failed")
            os.replace(
                temporary.name if descriptor is not None else temporary,
                "assessment.json" if descriptor is not None else root / "assessment.json",
                src_dir_fd=descriptor,
                dst_dir_fd=descriptor,
            )
            temporary_created = False
            if descriptor is not None:
                os.fsync(descriptor)
            return destination / "report.html"
        finally:
            if temporary_created:
                try:
                    if descriptor is None:
                        temporary.unlink(missing_ok=True)
                    else:
                        os.unlink(temporary.name, dir_fd=descriptor)
                except OSError:
                    pass
            if staged:
                # Without an opened stage directory no files were written; do
                # not walk a path which may have failed its no-follow check.
                if stage_descriptor is not None or stage_handles:
                    for name in ("assessment.json", "report.html", "evidence.html"):
                        try:
                            if stage_descriptor is None:
                                (staging / name).unlink(missing_ok=True)
                            else:
                                os.unlink(name, dir_fd=stage_descriptor)
                        except OSError:
                            pass
                _close_windows_handles(stage_handles)
                stage_handles = []
                try:
                    if generations_descriptor is None:
                        staging.rmdir()
                    else:
                        os.rmdir(staging.name, dir_fd=generations_descriptor)
                except OSError:
                    pass
            if stage_descriptor is not None:
                os.close(stage_descriptor)
            _close_windows_handles(stage_handles)


def publish_assessment_report(
    output: Path,
    *,
    repository: ArtifactReference | None = None,
    collection: CollectionReference | None = None,
    websites: Sequence[ArtifactReference] = (),
    unavailable: Sequence[UnavailablePart] = (),
    contact: RunContact | None = None,
    overwrite: bool = False,
) -> Path:
    """Verify selected artifacts, publish an immutable generation, update its index.

    Returns the generation report; there is deliberately no root report.html
    alias. The top assessment.json is the sole authoritative latest pointer.
    Explicit overwrite updates that pointer without deleting prior generations.
    """
    try:
        if (
            type(overwrite) is not bool
            or repository is not None
            and not isinstance(repository, ArtifactReference)
            or collection is not None
            and not isinstance(collection, CollectionReference)
            or not isinstance(websites, (tuple, list))
            or len(websites) > MAX_WEBSITES
            or any(not isinstance(item, ArtifactReference) for item in websites)
            or not isinstance(unavailable, (tuple, list))
            or len(unavailable) > MAX_WEBSITES + 1
            or any(not isinstance(item, UnavailablePart) for item in unavailable)
            or contact is not None
            and not isinstance(contact, RunContact)
            or repository is not None
            and repository.provenance not in REPOSITORY_PROVENANCE
        ):
            raise AssessmentReportError("invalid_input")
        references = ([repository] if repository is not None else []) + list(websites)
        json_paths = [item.results_json for item in references]
        report_paths = [item.report_html for item in references]
        if collection is not None:
            json_paths.append(collection.collection_json)
            report_paths.append(collection.report_html)
        if (
            len(json_paths) != len(set(json_paths))
            or set(json_paths) & set(report_paths)
            or not references
            and collection is None
            and not unavailable
        ):
            raise AssessmentReportError("invalid_input")
        if len(report_paths) != len(set(report_paths)) and not (
            repository is not None
            and collection is not None
            and repository.report_html == collection.report_html
            and repository.report_sha256 == collection.report_sha256
            and len(report_paths) == 2 + len(websites)
            and len(set(report_paths)) == len(report_paths) - 1
            and report_paths.count(repository.report_html) == 2
        ):
            raise AssessmentReportError("invalid_input")
        if sum(item.kind == "repository" for item in unavailable) and (
            repository is not None or collection is not None
        ):
            raise AssessmentReportError("invalid_input")
        with _root_directory(output) as descriptor, _publication_lock(output, descriptor):
            previous = _pointer(output, overwrite, descriptor)
            collection_summary = (
                _verified_collection(output, descriptor, collection)
                if collection is not None
                else None
            )
            repository_summary = (
                _repository(_verified(output, descriptor, repository), repository)
                if repository is not None
                else None
            )
            website_summaries = [
                _website(_verified(output, descriptor, item), item, index + 1)
                for index, item in enumerate(websites)
            ]
            completed = sum(item["status"] == "completed" for item in website_summaries)
            if repository_summary is not None or collection_summary is not None:
                repository_complete = (
                    repository_summary is None or repository_summary["status"] == "completed"
                ) and (collection_summary is None or collection_summary["status"] == "completed")
                completed += repository_complete
            selected = len(website_summaries) + len(unavailable)
            if repository_summary is not None or collection_summary is not None:
                selected += 1
            generation = str(uuid.uuid4())
            payload = {
                "schema_version": "1.0",
                "collection_kind": "guided-assessment",
                "generation_id": generation,
                "published_at": now_utc(),
                "project_label": repository_summary["project_label"]
                if repository_summary is not None
                else collection_summary["label"]
                if collection_summary is not None
                else "Assessment",
                "repository": repository_summary,
                "collection": collection_summary,
                "websites": website_summaries,
                "unavailable": [asdict(item) for item in unavailable],
                "coverage": {
                    "selected": selected,
                    "completed": completed,
                    "with_gaps": selected - completed,
                },
            }
            if contact is not None:
                payload["run_contact"] = run_contact_to_dict(contact)
            return _publish_files(output, descriptor, payload, references, collection, previous)
    except AssessmentReportError:
        raise
    except (OSError, ValueError, TypeError, RuntimeError, OverflowError, RecursionError):
        raise AssessmentReportError("publication_failed") from None
