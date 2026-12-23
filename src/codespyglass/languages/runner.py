"""Parse each in-scope file once and isolate pack failures with explicit coverage."""

from __future__ import annotations

import os
import stat
import sys
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field, replace
from importlib import import_module, metadata
from pathlib import Path
from typing import Literal, TypedDict, cast

from codespyglass.analyzer_reasons import grouped_reasons
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.discovery import is_excluded_path
from codespyglass.file_classification import (
    counts_as_team_code,
    is_dockerfile_name,
    not_graded_line,
)
from codespyglass.languages.base import (
    FunctionMetric,
    MetricValue,
    SecurityRule,
    SecuritySignal,
    SourceNotMeasured,
)
from codespyglass.languages.profiles import (
    CALLABLE_METRICS,
    MetricSummary,
    normalize_metrics,
    summarize_metrics,
    supported,
    unavailable_metrics,
)
from codespyglass.languages.registry import (
    INFRASTRUCTURE_PACK_IDS,
    PACK_IDS,
    language_for_suffix,
    manifest,
)
from codespyglass.languages.source_origin import SourceOrigin, classify_source_origin
from codespyglass.languages.treesitter import (
    CLEAN,
    ParseDeadlineExceeded,
    ParseRecovery,
    SourceSyntaxUnavailable,
    parse_source_tolerant,
)
from codespyglass.models import AnalyzerState, AnalyzerStatus, Evidence, Finding
from codespyglass.python_ast import parse_python

MAX_SOURCE_BYTES = 2 * 1024 * 1024
MALFORMED_REASON = "Source is malformed, unsupported, binary, or exceeded parser limits."
# How the parser treated a file: "clean" (no syntax errors), "recovered" (measured;
# small grammar-gap regions excluded), "not_measured" (valid source the pack does
# not measure, such as an unrendered template), "deadline" (the parser deadline
# expired) or "unparsed" (malformed, unsupported or binary). None when not parsed.
ParseStatus = Literal["clean", "recovered", "not_measured", "deadline", "unparsed"]
SQL_DIALECT_UNSELECTED = (
    "SQL dialect has not been selected; use --sql-dialect or --sql-dialect-for."
)
LIMITATIONS = (
    "Capability profiles declare metric applicability independently. SQL and infrastructure "
    "use statement/schema/resource metrics; callable metrics can be not applicable. "
    "Syntax-decision profile v1 counts branches, loops, handlers, conditional expressions, "
    "nondefault cases and short-circuit AND/OR; it is not a control-flow-graph metric. "
    "Nested callables are measured separately; comprehensions, guards, pattern alternatives, "
    "null coalescing and implicit/generated control flow are excluded. "
    "Security rule sets differ by language and candidate totals are not comparable risk scores."
)


@dataclass(frozen=True)
class SourceAnalysis:
    path: str
    language: str
    status: AnalyzerState
    parser: str
    parser_version: str
    functions: list[FunctionMetric] | None
    security: list[SecuritySignal] | None
    reason: str | None = None
    metrics: list[MetricValue] = field(default_factory=list)
    metric_profile: str = "syntax-decisions-v1"
    dialect: str | None = None
    parsed: bool = False
    source_origin: SourceOrigin = "project"
    source_origin_reason: str | None = None
    parse_status: ParseStatus | None = None
    unparsed_regions: int = 0
    first_unparsed_line: int | None = None
    # SQL only: "explicit" (--sql-dialect or a --sql-dialect-for match) or "inferred".
    dialect_basis: str | None = None


PER_CALLABLE_METRICS = CALLABLE_METRICS[1:]


def source_analysis_record(item: SourceAnalysis) -> dict[str, object]:
    """Serialize one file, keeping each per-callable metric once (#174).

    In memory a file carries one metric record per callable for every per-callable
    metric, repeating `functions[]` exactly. The saved record keeps one record per
    metric: the largest value, the line of that callable and the callable count, so
    the file-level reading stays visible and every per-callable value stays in
    `functions[]`. A metric whose records are not all completed per-callable values
    (unavailable, not applicable, no line) is written unchanged.
    """
    record = asdict(item)
    if item.functions is None:
        return record
    metrics: list[dict[str, object]] = []
    collapsed: set[str] = set()
    for value in item.metrics:
        metric_id = value.metric_id
        if metric_id in collapsed:
            continue
        if metric_id in PER_CALLABLE_METRICS:
            group = [entry for entry in item.metrics if entry.metric_id == metric_id]
            if len(group) == len(item.functions) and all(
                entry.status == "completed" and entry.value is not None and entry.line is not None
                for entry in group
            ):
                worst = max(group, key=lambda entry: (entry.value or 0, -(entry.line or 0)))
                collapsed.add(metric_id)
                metrics.append(
                    {
                        **asdict(worst),
                        "aggregation": "max",
                        "callables": len(group),
                    }
                )
                continue
        metrics.append(asdict(value))
    record["metrics"] = metrics
    if collapsed:
        record["per_callable_values"] = "functions"
    return record


def recovery_note(regions: int, first_line: int | None) -> str:
    return (
        f"The grammar could not parse {regions} region(s), first at line {first_line}; "
        "functions containing them are excluded from measurement."
    )


class PackSummary(TypedDict):
    language: str
    name: str
    status: AnalyzerState
    files_total: int
    files_analyzed: int
    files_completed: int
    files_recovered: int
    files_not_measured: int
    metric_profile: str
    capabilities: dict[str, str]
    metrics: list[MetricSummary]
    functions: int | None
    hotspots: int | None
    security_candidates: int | None


def rules(language_id: str) -> tuple[SecurityRule, ...]:
    module = import_module(f"codespyglass.languages.{language_id}.security")
    return cast(tuple[SecurityRule, ...], module.RULES)


def analyze_source(
    language_id: str,
    source: bytes,
    suffix: str = "",
    path: str = "",
    *,
    dialect: str | None = None,
    include_quality: bool = True,
    include_security: bool = True,
    include_structure: bool = True,
) -> SourceAnalysis:
    config = manifest(language_id)
    parser_name = config["parser"]["name"]
    parser_version = "unavailable"
    profile = config["metric_profile"]
    source_origin, source_origin_reason = classify_source_origin(path)

    def unavailable(reason: str) -> SourceAnalysis:
        return SourceAnalysis(
            path,
            language_id,
            "partial",
            parser_name,
            parser_version,
            None,
            None,
            reason,
            unavailable_metrics(config, "partial", reason),
            profile,
            dialect,
            source_origin=source_origin,
            source_origin_reason=source_origin_reason,
        )

    try:
        parser_version = (
            sys.version.split()[0]
            if language_id == "python"
            else metadata.version(config["parser"]["distribution"])
        )
        dialect_info = config.get("dialects", {}).get(dialect)
        if (
            profile == "sql-static-v1"
            and isinstance(dialect_info, dict)
            and dialect_info.get("status") == "unsupported"
        ):
            reason = str(dialect_info["reason"])
            return SourceAnalysis(
                path,
                language_id,
                "partial",
                parser_name,
                parser_version,
                None,
                None,
                reason,
                unavailable_metrics(config, "unsupported", reason),
                profile,
                dialect,
                source_origin=source_origin,
                source_origin_reason=source_origin_reason,
            )
        try:
            if len(source) > MAX_SOURCE_BYTES:
                artifact_note = (
                    " This file matches a generated or third-party artifact rule."
                    if source_origin in {"generated", "vendor"}
                    else ""
                )
                return unavailable(
                    f"Source exceeds the {MAX_SOURCE_BYTES // (1024 * 1024)} MiB analysis limit; "
                    f"parsing was not attempted.{artifact_note}"
                )
            source.decode("utf-8-sig")  # Never silently replace invalid bytes in syntax metrics.
            if b"\x00" in source:
                raise ValueError("binary source is unsupported")
            recovery: ParseRecovery = CLEAN
            if profile == "sql-static-v1":
                parser_module = import_module(f"codespyglass.languages.{language_id}.parser")
                tree = parser_module.parse(source, dialect=dialect)
            elif profile == "infrastructure-static-v1":
                parser_module = import_module(f"codespyglass.languages.{language_id}.parser")
                tree = parser_module.parse(source, suffix=suffix, path=path)
                recovery = getattr(tree, "recovery", CLEAN)
            elif language_id == "python":
                tree = parse_python(source.decode("utf-8-sig"), str(path))
            else:
                tree, recovery = parse_source_tolerant(language_id, source, suffix)
        except (SyntaxError, ValueError, UnicodeError, RecursionError) as exc:
            parse_status: ParseStatus = "unparsed"
            reason = MALFORMED_REASON
            rejected = exc.recovery if isinstance(exc, SourceSyntaxUnavailable) else None
            metric_reason = "Source syntax or required dialect/context is unavailable."
            if profile == "sql-static-v1" and dialect is None:
                reason = SQL_DIALECT_UNSELECTED
            elif isinstance(exc, SourceNotMeasured):
                parse_status, reason, metric_reason = "not_measured", str(exc), str(exc)
            elif isinstance(exc, ParseDeadlineExceeded):
                parse_status = "deadline"
                reason = (
                    f"The parser deadline of {exc.seconds} s expired before parsing finished; "
                    "the source was not judged malformed."
                )
                metric_reason = "The parser deadline expired before the source was parsed."
            elif rejected is not None:
                reason = (
                    f"The grammar could not parse {len(rejected.regions)} region(s), first at "
                    f"line {rejected.first_line}, which is more than CodeSpyglass measures around; "
                    "the source is malformed or uses syntax the grammar does not support."
                )
            return SourceAnalysis(
                path,
                language_id,
                "partial",
                parser_name,
                parser_version,
                None,
                None,
                reason,
                unavailable_metrics(config, "partial", metric_reason),
                profile,
                dialect,
                source_origin=source_origin,
                source_origin_reason=source_origin_reason,
                parse_status=parse_status,
                unparsed_regions=len(rejected.regions) if rejected else 0,
                first_unparsed_line=rejected.first_line if rejected else None,
            )
        functions: list[FunctionMetric] | None = None
        signals: list[SecuritySignal] | None = None
        measured: list[MetricValue] = []
        if (
            include_quality
            and profile == "syntax-decisions-v1"
            and any(
                supported(config, key)
                for key in (
                    "complexity.functions.count",
                    "complexity.cyclomatic.syntax",
                    "complexity.function.physical_lines",
                    "complexity.nesting.syntax",
                )
            )
        ):
            complexity = import_module(f"codespyglass.languages.{language_id}.complexity")
            functions = cast(list[FunctionMetric], complexity.measure_functions(tree, source))
            if recovery.recovered:
                # Only callables that contain no unparsed region are measured.
                functions = [
                    item for item in functions if not recovery.overlaps(item.line, item.end_line)
                ]
        if include_structure and profile != "syntax-decisions-v1":
            measurements = import_module(f"codespyglass.languages.{language_id}.metrics")
            measured = cast(list[MetricValue], measurements.measure(tree, source))
        if include_security and supported(config, "security.code.candidates"):
            security = import_module(f"codespyglass.languages.{language_id}.security")
            signals = cast(list[SecuritySignal], security.find_signals(tree, source))
            signals = sorted(signals, key=lambda item: (item.line, item.rule_id))
        values = normalize_metrics(config, measured, functions, signals)

        def requested(metric_id: str) -> bool:
            if metric_id == "security.code.candidates":
                return include_security
            if metric_id.startswith("complexity."):
                return include_quality
            return include_structure

        values = [
            value
            if requested(value.metric_id) or not supported(config, value.metric_id)
            else MetricValue(
                value.metric_id, "partial", None, reason="Not requested for this scan."
            )
            for value in values
        ]
        if not all(
            supported(config, metric_id)
            for metric_id in (
                "complexity.functions.count",
                "complexity.cyclomatic.syntax",
                "complexity.function.physical_lines",
                "complexity.nesting.syntax",
            )
        ):
            functions = None  # Legacy callable records cannot encode per-field unavailability.
        partial = any(
            value.status in {"partial", "failed"} and requested(value.metric_id) for value in values
        )
        security_value = next(
            (value for value in values if value.metric_id == "security.code.candidates"), None
        )
        if security_value is not None and security_value.value is None:
            signals = None
        notes = (
            [
                _incomplete_metrics_reason(
                    [
                        value
                        for value in values
                        if value.status in {"partial", "failed"} and requested(value.metric_id)
                    ]
                )
            ]
            if partial
            else []
        )
        if recovery.recovered:
            notes.append(recovery_note(len(recovery.regions), recovery.first_line))
        return SourceAnalysis(
            path,
            language_id,
            "partial" if partial else "completed",
            parser_name,
            parser_version,
            functions,
            signals,
            " ".join(notes) or None,
            values,
            profile,
            getattr(tree, "dialect", dialect),
            True,
            source_origin,
            source_origin_reason,
            "recovered" if recovery.recovered else "clean",
            len(recovery.regions),
            recovery.first_line,
        )
    except Exception as exc:  # noqa: BLE001 - isolate reviewed pack failures without leaking source
        return SourceAnalysis(
            path,
            language_id,
            "failed",
            parser_name,
            parser_version,
            None,
            None,
            f"Language pack failed ({type(exc).__name__}).",
            unavailable_metrics(
                config, "failed", "Language pack implementation or dependency failed."
            ),
            profile,
            dialect,
            source_origin=source_origin,
            source_origin_reason=source_origin_reason,
        )


def _incomplete_metrics_reason(values: Sequence[MetricValue]) -> str:
    """Name the incomplete metrics and the first recorded cause, not just that some were."""
    names = ", ".join(value.metric_id for value in values[:4])
    more = f" and {len(values) - 4} more" if len(values) > 4 else ""
    cause = next((value.reason for value in values if value.reason), None)
    return (
        f"{len(values)} declared metric(s) incomplete ({names}{more})"
        + (f": {cause.rstrip('.')}" if cause else "")
        + "."
    )


def _read_source(root: Path, relative_path: str) -> bytes:
    relative = Path(relative_path)
    if relative.is_absolute() or ".." in relative.parts:
        raise OSError("source outside scan scope")
    base = root.resolve(strict=True)
    source_path = base / relative
    if not source_path.resolve(strict=True).is_relative_to(base):
        raise OSError("source outside scan scope")
    current = base
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise OSError("symlink source is excluded")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(source_path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("source is not a regular file")
        return stream.read(MAX_SOURCE_BYTES + 1)


def analyze_languages(
    root: Path,
    items: Sequence[FileInventory],
    *,
    sql_dialect: str | None = None,
    sql_dialect_overrides: tuple[tuple[str, str], ...] = (),
    c_header_language: str | None = None,
    include_quality: bool = True,
    include_security: bool = True,
    include_structure: bool = True,
    sql_dialect_inferred: bool = False,
    sql_unselected_reason: str | None = None,
) -> list[SourceAnalysis]:
    """``sql_dialect_inferred`` labels the default dialect as inferred, not chosen.

    ``sql_unselected_reason`` replaces the generic message on SQL files left without a
    dialect, so the report can name the flag and the candidates that were seen.
    """
    results = []
    chart_roots = [Path(item.path).parent for item in items if Path(item.path).name == "Chart.yaml"]
    for item in items:
        suffix = Path(item.path).suffix
        language_id = language_for_suffix(suffix)
        if suffix.lower() == ".h" and c_header_language in {"c", "cpp"}:
            language_id = c_header_language
        helm_context = False
        for chart_root in chart_roots:
            try:
                within_chart = Path(item.path).relative_to(chart_root)
            except ValueError:
                continue
            if (
                within_chart.name in {"Chart.yaml", "Chart.lock"}
                or within_chart.name.startswith("values")
                and within_chart.suffix.lower() in {".yaml", ".yml", ".json"}
                or within_chart.parts[0] == "templates"
            ):
                helm_context = True
                break
        artifact_candidate = any(key in PACK_IDS for key in INFRASTRUCTURE_PACK_IDS) and (
            helm_context
            or suffix.lower()
            in {
                ".yaml",
                ".yml",
                ".json",
                ".tf",
                ".bicep",
                ".tpl",
                ".hcl",
                ".template",
                ".dockerfile",
            }
            or is_dockerfile_name(Path(item.path).name)
            or Path(item.path).name.startswith("Jenkinsfile")
            or Path(item.path).name == "Chart.lock"
        )
        if language_id is None and not artifact_candidate:
            continue
        if (
            not include_security
            and not include_structure
            and (
                language_id == "sql"
                or language_id in INFRASTRUCTURE_PACK_IDS
                or language_id is None
                and artifact_candidate
            )
        ):
            # Composition's call map and callable quality use imperative sources.
            # SQL/IaC parsers are not prerequisites for those selected pieces.
            continue
        selected_dialect = sql_dialect
        dialect_basis = "inferred" if sql_dialect_inferred and sql_dialect else "explicit"
        if language_id == "sql":
            for pattern, override in sql_dialect_overrides:
                if is_excluded_path(item.path, (pattern,)):
                    selected_dialect = override
                    dialect_basis = "explicit"
        try:
            source = _read_source(root, item.path)
        except OSError:
            if language_id is None:
                continue
            config = manifest(language_id)
            source_origin, source_origin_reason = classify_source_origin(item.path)
            results.append(
                SourceAnalysis(
                    item.path,
                    language_id,
                    "partial",
                    config["parser"]["name"],
                    "unavailable",
                    None,
                    None,
                    "Source could not be read.",
                    unavailable_metrics(config, "partial", "Source could not be read."),
                    config["metric_profile"],
                    selected_dialect if language_id == "sql" else None,
                    source_origin=source_origin,
                    source_origin_reason=source_origin_reason,
                )
            )
            continue
        if artifact_candidate:
            detector = import_module("codespyglass.languages.infrastructure.detection")
            detected = cast(str | None, detector.detect_pack(item.path, source))
            if detected in PACK_IDS:
                language_id = detected
            if helm_context and "helm" in PACK_IDS:
                language_id = "helm"
        if language_id is None:
            continue
        analysis = analyze_source(
            language_id,
            source,
            suffix.lower(),
            item.path,
            dialect=selected_dialect if language_id == "sql" else None,
            **(
                {}
                if include_quality and include_security and include_structure
                else {
                    "include_quality": include_quality,
                    "include_security": include_security,
                    "include_structure": include_structure,
                }
            ),
        )
        if language_id == "sql":
            analysis = _label_sql_dialect(
                analysis, dialect_basis if selected_dialect else None, sql_unselected_reason
            )
        results.append(analysis)
    return results


def _label_sql_dialect(
    analysis: SourceAnalysis, basis: str | None, unselected_reason: str | None
) -> SourceAnalysis:
    if analysis.dialect is None and analysis.reason == SQL_DIALECT_UNSELECTED and unselected_reason:
        return replace(analysis, reason=unselected_reason)
    return replace(analysis, dialect_basis=basis) if basis else analysis


def analyze_language_bundle(
    root: Path,
    items: Sequence[FileInventory],
    *,
    sql_dialect: str | None = None,
    sql_dialect_overrides: tuple[tuple[str, str], ...] = (),
    c_header_language: str | None = None,
    include_quality: bool = True,
    include_security: bool = True,
    include_structure: bool = True,
    sql_dialect_inferred: bool = False,
    sql_unselected_reason: str | None = None,
) -> tuple[list[SourceAnalysis], list[Finding]]:
    results = analyze_languages(
        root,
        items,
        sql_dialect=sql_dialect,
        sql_dialect_overrides=sql_dialect_overrides,
        c_header_language=c_header_language,
        sql_dialect_inferred=sql_dialect_inferred,
        sql_unselected_reason=sql_unselected_reason,
        **(
            {}
            if include_quality and include_security and include_structure
            else {
                "include_quality": include_quality,
                "include_security": include_security,
                "include_structure": include_structure,
            }
        ),
    )
    findings = pack_findings(results, **({} if include_security else {"include_security": False}))
    if not include_quality:
        findings = [finding for finding in findings if finding.category != "code_quality"]
    return results, findings


def summaries(results: Sequence[SourceAnalysis]) -> list[PackSummary]:
    rows: list[PackSummary] = []
    for language_id in PACK_IDS:
        files = [item for item in results if item.language == language_id]
        config = manifest(language_id)
        complete = [item for item in files if item.status == "completed"]
        parsed = [item for item in files if item.parsed or item.status == "completed"]
        recovered = [item for item in files if item.parse_status == "recovered"]
        not_measured = [item for item in files if item.parse_status == "not_measured"]
        function_files = [item for item in files if item.functions is not None]
        values = [value for item in function_files for value in (item.functions or [])]
        metric_rows = summarize_metrics(
            config,
            [
                item.metrics or normalize_metrics(config, [], item.functions, item.security)
                for item in files
            ],
        )
        counts = {metric["metric_id"]: metric["value"] for metric in metric_rows}
        status: AnalyzerState = (
            "skipped"
            if not files
            else "failed"
            if all(item.status == "failed" for item in files)
            else "partial"
            if len(complete) != len(files)
            else "completed"
        )
        rows.append(
            {
                "language": language_id,
                "name": manifest(language_id)["name"],
                "status": status,
                "files_total": len(files),
                "files_analyzed": len(parsed),
                "files_completed": len(complete),
                "files_recovered": len(recovered),
                "files_not_measured": len(not_measured),
                "metric_profile": config["metric_profile"],
                "capabilities": {item["id"]: item["status"] for item in config["metrics"]},
                "metrics": metric_rows,
                "functions": counts.get("complexity.functions.count"),
                "hotspots": sum(
                    v.cyclomatic > 10 or v.physical_lines > 50 or v.nesting > 4 for v in values
                )
                if function_files
                else None,
                "security_candidates": counts.get("security.code.candidates"),
            }
        )
    return rows


def _parsed_message(row: PackSummary) -> str:
    message = f"Parsed {row['files_analyzed']}/{row['files_total']} file(s)"
    if row["files_recovered"]:
        message += (
            f"; {row['files_recovered']} recovered "
            "(measured; regions the grammar could not parse excluded)"
        )
    if row["files_not_measured"]:
        message += f"; {row['files_not_measured']} not measured (unrendered templates)"
    return message


def _status_message(
    row: PackSummary,
    files: Sequence[SourceAnalysis],
    excluded_ci_files: int,
    sql_note: str | None,
) -> str:
    if not row["files_total"]:
        if row["language"] == "ci" and excluded_ci_files:
            return (
                f"No files for the {row['name']} pack were analysed: {excluded_ci_files} "
                "conventional CI configuration file(s) exist but were excluded by --exclude "
                "pattern(s); remove the matching pattern to analyse them."
            )
        return (
            f"No files for the {row['name']} pack were found in the scan scope; nothing to parse."
        )
    message = (
        f"{_parsed_message(row)}; "
        f"{row['metric_profile']}; per-metric applicability and coverage are reported separately."
    )
    if sql_note and row["language"] == "sql":
        message += f" {sql_note}"
    incomplete = [item for item in files if item.status != "completed"]
    if incomplete:
        message += (
            f" {len(incomplete)} of {row['files_total']} file(s) not fully measured: "
            + grouped_reasons(item.reason for item in incomplete)
            + "."
        )
    return message


def analyzer_statuses(
    results: Sequence[SourceAnalysis],
    *,
    excluded_ci_files: int = 0,
    sql_note: str | None = None,
) -> list[AnalyzerStatus]:
    """Per-pack statuses.

    ``excluded_ci_files`` explains an empty CI pack; ``sql_note`` (how the SQL dialect
    was chosen) is appended to the SQL pack's message.
    """
    return [
        AnalyzerStatus(
            f"language.{row['language']}",
            row["status"],
            _status_message(
                row,
                [item for item in results if item.language == row["language"]],
                excluded_ci_files,
                sql_note,
            ),
        )
        for row in summaries(results)
    ]


def _is_hotspot(value: FunctionMetric) -> bool:
    return value.cyclomatic > 10 or value.physical_lines > 50 or value.nesting > 4


def _incomplete_finding(
    language_id: str, files: Sequence[SourceAnalysis], skipped_elsewhere: int = 0
) -> Finding | None:
    """Real failures are listed apart from grammar-gap recoveries and unmeasured templates.

    ``skipped_elsewhere`` counts incomplete generated, vendored or test-fixture files, which are noted
    but never listed or graded.
    """
    not_measured = [item for item in files if item.parse_status == "not_measured"]
    failed = [
        item for item in files if item.status != "completed" and item.parse_status != "not_measured"
    ]
    recovered = [item for item in files if item.parse_status == "recovered"]
    if not (failed or recovered or not_measured):
        return None
    parts = []
    if failed:
        parts.append(
            f"Some source metrics were unavailable for {len(failed)}/{len(files)} file(s)."
        )
    if recovered:
        parts.append(
            f"{len(recovered)}/{len(files)} file(s) were measured with small regions the grammar "
            "could not parse excluded; this is a parser limit, not a broken file."
        )
    if not_measured:
        parts.append(
            f"{len(not_measured)}/{len(files)} template file(s) are valid but not measured."
        )
    evidence = [Evidence("unparsed_source_file", item.path, item.reason) for item in failed]
    evidence += [
        Evidence(
            "recovered_source_file",
            item.path,
            f"Grammar could not parse line {item.first_unparsed_line} "
            f"({item.unparsed_regions} region(s)); measured without them.",
        )
        for item in recovered
    ]
    evidence += [
        Evidence("not_measured_source_file", item.path, item.reason) for item in not_measured
    ]
    return Finding(
        f"LANG-{language_id.upper()}-INCOMPLETE-001",
        "code_quality",
        f"{manifest(language_id)['name']} pack coverage is incomplete",
        " ".join(parts),
        evidence=evidence,
        limitations=[
            LIMITATIONS,
            *([not_graded_line(skipped_elsewhere, "file(s)")] if skipped_elsewhere else []),
        ],
    )


def pack_findings(
    results: Sequence[SourceAnalysis], *, include_security: bool = True
) -> list[Finding]:
    """Findings judge the team's code only; generated and vendored files are not graded.

    Each finding may carry one informational limitation counting what was left out,
    which never changes its severity. Raw per-file records stay in the results.
    """
    findings = []
    for language_id in PACK_IDS:
        files: list[SourceAnalysis] = []
        others: list[SourceAnalysis] = []
        for item in results:
            if item.language == language_id:
                team = counts_as_team_code(item.path, item.source_origin)
                (files if team else others).append(item)
        skipped_elsewhere = sum(item.status != "completed" for item in others)
        incomplete = _incomplete_finding(language_id, files, skipped_elsewhere)
        if incomplete is not None:
            findings.append(incomplete)
        # Preserve legacy Python finding IDs; structured shared metrics still include Python.
        if language_id == "python" or not any(
            item.functions is not None or item.security is not None for item in files
        ):
            continue
        hotspots = [
            Evidence(
                "function_syntax_metrics",
                item.path,
                f"line {value.line}: cyclomatic={value.cyclomatic}, "
                f"lines={value.physical_lines}, nesting={value.nesting}",
            )
            for item in files
            for value in (item.functions or [])
            if _is_hotspot(value)
        ]
        hotspots_elsewhere = sum(
            _is_hotspot(value) for item in others for value in (item.functions or [])
        )
        if hotspots:
            findings.append(
                Finding(
                    f"COMPLEXITY-{language_id.upper()}-HOTSPOT-001",
                    "code_quality",
                    f"{manifest(language_id)['name']} function review thresholds exceeded",
                    f"{len(hotspots)} function(s) exceed cyclomatic >10, lines >50 or nesting >4.",
                    evidence=hotspots,
                    limitations=[
                        LIMITATIONS,
                        *(
                            [not_graded_line(hotspots_elsewhere, "function(s)")]
                            if hotspots_elsewhere
                            else []
                        ),
                    ],
                )
            )
        if not include_security:
            continue
        by_rule: dict[str, list[Evidence]] = defaultdict(list)
        for item in files:
            for signal in item.security or []:
                by_rule[signal.rule_id].append(
                    Evidence(
                        "source_security_rule",
                        item.path,
                        f"line {signal.line}; rule {signal.rule_id}",
                    )
                )
        elsewhere: dict[str, int] = defaultdict(int)
        for item in others:
            for signal in item.security or []:
                elsewhere[signal.rule_id] += 1
        for rule in rules(language_id):
            if by_rule[rule.id]:
                findings.append(
                    Finding(
                        rule.id,
                        "security",
                        rule.title,
                        f"{rule.summary} {len(by_rule[rule.id])} candidate(s).",
                        severity=rule.severity,
                        confidence=rule.confidence,
                        evidence=by_rule[rule.id],
                        limitations=[
                            rule.limitation,
                            "Syntax-only review prompt, not proof of vulnerability or exploitability.",
                            f"Rule reference: {rule.reference}",
                            LIMITATIONS,
                            *(
                                [not_graded_line(elsewhere[rule.id], "candidate(s)")]
                                if elsewhere[rule.id]
                                else []
                            ),
                        ],
                    )
                )
    return findings
