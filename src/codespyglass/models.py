"""Versioned, serializable scan result models."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Literal

AnalyzerState = Literal["completed", "partial", "skipped", "failed"]
AssessmentState = Literal[
    "positive_evidence",
    "mixed_evidence",
    "attention_candidate",
    "insufficient_evidence",
    "not_assessed",
    "not_applicable",
]
CoverageState = Literal["complete", "partial", "unknown", "not_applicable"]
ConfidenceState = Literal["high", "medium", "low", "unknown"]


@dataclass(frozen=True)
class Evidence:
    kind: str
    path: str | None = None
    detail: str | None = None


@dataclass(frozen=True)
class AnalyzerStatus:
    name: str
    status: AnalyzerState
    message: str | None = None

    def __post_init__(self) -> None:
        if self.status not in {"completed", "partial", "skipped", "failed"}:
            raise ValueError(f"unsupported analyzer status: {self.status}")


@dataclass(frozen=True)
class Finding:
    id: str
    category: str
    title: str
    summary: str
    severity: str | None = None
    confidence: str | None = None
    limitations: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)


@dataclass(frozen=True)
class MetricCoverage:
    status: CoverageState
    numerator: int | None = None
    denominator: int | None = None
    unit: str | None = None
    scope: str | None = None
    reason: str | None = None

    def __post_init__(self) -> None:
        if self.status not in {"complete", "partial", "unknown", "not_applicable"}:
            raise ValueError(f"unsupported coverage status: {self.status}")
        if self.numerator is not None and self.numerator < 0:
            raise ValueError("coverage numerator cannot be negative")
        if self.denominator is not None and self.denominator < 0:
            raise ValueError("coverage denominator cannot be negative")
        if (
            self.numerator is not None
            and self.denominator is not None
            and self.numerator > self.denominator
        ):
            raise ValueError("coverage numerator cannot exceed denominator")


@dataclass(frozen=True)
class MetricAssessment:
    metric_id: str
    status: AssessmentState
    confidence: ConfidenceState
    coverage: MetricCoverage
    evidence_refs: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    interpretation: str | None = None
    recommendation: str | None = None
    contract_version: str = "1.0"

    def __post_init__(self) -> None:
        if self.contract_version != "1.0":
            raise ValueError(f"unsupported metric assessment contract: {self.contract_version}")
        if self.status not in {
            "positive_evidence",
            "mixed_evidence",
            "attention_candidate",
            "insufficient_evidence",
            "not_assessed",
            "not_applicable",
        }:
            raise ValueError(f"unsupported metric assessment status: {self.status}")
        if self.confidence not in {"high", "medium", "low", "unknown"}:
            raise ValueError(f"unsupported metric assessment confidence: {self.confidence}")
        if self.status == "not_assessed" and self.coverage.status not in {
            "unknown",
            "not_applicable",
        }:
            raise ValueError("not_assessed metrics require unknown or not_applicable coverage")
        if self.status == "not_applicable" and self.coverage.status != "not_applicable":
            raise ValueError("not_applicable metrics require not_applicable coverage")


@dataclass(frozen=True)
class FolderDecision:
    """A folder the person declared vendored or excluded, and why."""

    pattern: str
    decision: Literal["vendored", "excluded"]
    reason: str


@dataclass(frozen=True)
class ScanScope:
    analysis_profile: str = "full"
    include_hidden: bool = False
    exclude_patterns: tuple[str, ...] = ()
    default_ignored_directories: tuple[str, ...] = ()
    follow_symlinks: bool = False
    history_since: str | None = None
    history_until: str | None = None
    excluded_output_paths: tuple[str, ...] = ()
    identity_mapping_file_excluded: bool = False
    sql_dialect: str | None = None
    sql_dialect_overrides: tuple[tuple[str, str], ...] = ()
    c_header_language: str | None = None
    report_layout: str = "overall"
    activity_view: str = "separate"
    subproject_boundaries: tuple[str, ...] = ()
    # Relative globs declared with --vendored: third-party for code metrics, still
    # in dependency and advisory scope.
    vendored_patterns: tuple[str, ...] = ()
    # Hidden CI configuration admitted by convention without include_hidden
    # (codespyglass.discovery.CONVENTIONAL_CI_PATTERNS); empty when hidden files are included.
    conventional_ci_paths: tuple[str, ...] = ()
    conventional_ci_files_admitted: int = 0
    conventional_ci_files_excluded: int = 0
    # How ``sql_dialect`` was chosen: explicit, inferred, ambiguous, unselected or
    # not_applicable (no SQL files). Inferred dialects carry the signals they rest on.
    sql_dialect_basis: str = "not_applicable"
    sql_dialect_evidence: tuple[str, ...] = ()
    sql_dialect_candidates: tuple[tuple[str, int], ...] = ()
    folder_decisions: tuple[FolderDecision, ...] = ()


@dataclass(frozen=True)
class ScanResult:
    scan_id: str
    codespyglass_version: str
    started_at: datetime
    root_label: str
    analyzers: list[AnalyzerStatus] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    metric_assessments: list[MetricAssessment] = field(default_factory=list)
    finished_at: datetime | None = None
    scope: ScanScope = field(default_factory=ScanScope)
    schema_version: str = "1.0"
    metric_assessment_contract_version: str = "1.0"

    def __post_init__(self) -> None:
        if self.schema_version != "1.0":
            raise ValueError(f"unsupported schema version: {self.schema_version}")
        if self.metric_assessment_contract_version != "1.0":
            raise ValueError(
                "unsupported metric assessment contract version: "
                f"{self.metric_assessment_contract_version}"
            )
        if self.started_at.tzinfo is None or self.started_at.utcoffset() is None:
            raise ValueError("started_at must be timezone-aware")
        if self.finished_at is not None:
            if self.finished_at.tzinfo is None or self.finished_at.utcoffset() is None:
                raise ValueError("finished_at must be timezone-aware")
            if self.finished_at < self.started_at:
                raise ValueError("finished_at must be on or after started_at")


def serialize_result(result: ScanResult) -> str:
    """Serialize a result to stable, human-readable JSON."""

    payload = asdict(result)
    for key in ("started_at", "finished_at"):
        value = getattr(result, key)
        if value is not None:
            payload[key] = value.astimezone(UTC).isoformat().replace("+00:00", "Z")
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
