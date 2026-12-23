"""Create a selective, redacted, size-bounded bundle for optional agent interpretation."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

from codespyglass.legacy_names import LEGACY_RESULTS_VERSION_KEY, results_version
from codespyglass.priorities import PRIORITY_LABELS

BUNDLE_VERSION = "2.0"
# Bundles written by earlier releases remain readable by agent-commentary.
SUPPORTED_BUNDLE_VERSIONS = frozenset({"1.0", BUNDLE_VERSION})
SECTIONS = (
    "brief",
    "priorities",
    "findings",
    "vulnerabilities",
    "dependencies",
    "scope",
    "analyzers",
)
DEFAULT_SECTIONS = SECTIONS
DEFAULT_MAX_BYTES = 400_000
DEFAULT_MAX_EXAMPLES = 20
MIN_MAX_BYTES = 1_000
# Upper bound on vulnerability package groups before any budget reduction.
DEFAULT_MAX_VULNERABILITY_GROUPS = 200
_EXAMPLE_STEPS = (200, 100, 50, 20, 10, 5, 3, 1, 0)
_GROUP_STEPS = (200, 100, 50, 20, 10, 5, 0)
_LICENSE_TOP = 25
FULL_DATA = {
    "brief": ["insights.brief"],
    "priorities": ["priority_assessments", "priority_assessments[].criteria"],
    "findings": ["findings", "findings[] | select(.id == ID) | .evidence"],
    "vulnerabilities": ["vulnerabilities", "dependency_usage"],
    "dependencies": ["dependencies", "declared_package_licenses", "package_licenses"],
    "scope": ["scope", "analyzers", "insights.brief.unmeasured"],
    "analyzers": ["analyzers"],
}
_SEVERITY_RANK = {"critical": 0, "high": 1, "moderate": 2, "medium": 2, "low": 3}
_EMAIL = re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
_DEV_ID = re.compile(r"\bDEV-[A-Fa-f0-9]{16}\b")
_WINDOWS_PATH = re.compile(r"(?i)\b[A-Z]:[\\/][^\s,;]+")
_POSIX_PATH = re.compile(r"(?<![\w:])/(?!/)[^\s,;]+")


class AgentBundleError(ValueError):
    """Raised when a source result file cannot satisfy the bundle contract."""


def redact_agent_text(value: str, include_developer_ids: bool = False) -> str:
    value = _EMAIL.sub("[email redacted]", value)
    value = _WINDOWS_PATH.sub("[absolute path redacted]", value)
    value = _POSIX_PATH.sub("[absolute path redacted]", value)
    if not include_developer_ids:
        value = _DEV_ID.sub("[developer ID redacted]", value)
    return value


def _is_absolute(value: str) -> bool:
    return PurePosixPath(value).is_absolute() or PureWindowsPath(value).is_absolute()


def _redact(value: Any, include_developer_ids: bool, key: str | None = None) -> Any:
    if isinstance(value, str):
        if key in {"path", "root_label"} and _is_absolute(value):
            return "[absolute path redacted]"
        return redact_agent_text(value, include_developer_ids)
    if isinstance(value, list):
        return [_redact(item, include_developer_ids) for item in value]
    if isinstance(value, dict):
        return {
            name: _redact(item, include_developer_ids, name)
            for name, item in value.items()
            if not (name == "path" and isinstance(item, str) and _is_absolute(item))
        }
    return value


def _list(result: Mapping[str, Any], key: str) -> list[Any]:
    value = result.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise AgentBundleError(f"{key} section must be a list")
    return value


def _dicts(values: Iterable[Any]) -> list[dict[str, Any]]:
    return [value for value in values if isinstance(value, dict)]


def _severity_rank(value: Any) -> int:
    return _SEVERITY_RANK.get(str(value or "").strip().casefold(), 4)


def _limited(values: Sequence[Any], limit: int) -> tuple[list[Any], int]:
    kept = list(values[:limit])
    return kept, len(values) - len(kept)


def _finding_entry(finding: Mapping[str, Any], examples: int) -> dict[str, Any]:
    evidence = finding.get("evidence")
    records = evidence if isinstance(evidence, list) else []
    # Report order: report.md, report.html and findings.md list evidence in stored order.
    kept, omitted = _limited(records, examples)
    entry = {key: value for key, value in finding.items() if key != "evidence"}
    entry.update(evidence=kept, evidence_total=len(records), evidence_omitted=omitted)
    return entry


def _priority_order(item: Mapping[str, Any]) -> tuple[bool, int, str]:
    level = item.get("level")
    return (
        not isinstance(level, int),
        level if isinstance(level, int) else 0,
        str(item.get("metric_id", "")),
    )


def _priority_entry(item: Mapping[str, Any], examples: int) -> dict[str, Any]:
    level = item.get("level")
    examples_value = item.get("examples")
    records = examples_value if isinstance(examples_value, list) else []
    kept, omitted = _limited(records, examples)
    entry = {
        key: item[key]
        for key in (
            "metric_id",
            "title",
            "kind",
            "level",
            "target_level",
            "summary",
            "action",
            "next_target",
            "coverage",
            "confidence",
            "evidence_refs",
            "rubric_version",
            "not_applicable_reason",
        )
        if key in item
    }
    entry["level_label"] = (
        "Context — Descriptive"
        if item.get("kind") == "context"
        else "Not applicable"
        if item.get("not_applicable_reason")
        else PRIORITY_LABELS.get(level, "Needs evidence")
        if isinstance(level, int)
        else "Needs evidence"
    )
    entry.update(examples=kept, examples_total=len(records), examples_omitted=omitted)
    return entry


def _vulnerability_groups(
    vulnerabilities: Sequence[Mapping[str, Any]], advisories_per_group: int
) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str, str], list[Mapping[str, Any]]] = {}
    for item in vulnerabilities:
        key = (
            str(item.get("ecosystem", "")),
            str(item.get("package", "")),
            str(item.get("version", "")),
        )
        grouped.setdefault(key, []).append(item)
    groups = []
    for (ecosystem, package, version), rows in grouped.items():
        rows = sorted(
            rows,
            key=lambda row: (_severity_rank(row.get("severity")), str(row.get("advisory_id", ""))),
        )
        severity_counts = Counter(str(row.get("severity") or "unknown").upper() for row in rows)
        fixed = sorted(
            {str(v) for row in rows for v in (row.get("fixed_versions") or []) if v is not None}
        )
        sources = sorted(
            {
                str(path)
                for row in rows
                for path in [row.get("source_path"), *(row.get("source_paths") or [])]
                if path
            }
        )
        origins = sorted({str(row["origin"]) for row in rows if row.get("origin") is not None})
        advisories = [
            {
                key: row[key]
                for key in (
                    "advisory_id",
                    "severity",
                    "cve_ids",
                    "fixed_versions",
                    "fix_status",
                    "fixed_version",
                    "bump_kind",
                    "direct",
                    "summary",
                )
                if key in row
            }
            for row in rows
        ]
        kept, omitted = _limited(advisories, advisories_per_group)
        group: dict[str, Any] = {
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
            "highest_severity": str(rows[0].get("severity") or "unknown"),
            "severity_counts": dict(sorted(severity_counts.items())),
            "advisory_count": len(rows),
            "fixed_versions": fixed,
            "source_paths": sources,
            "advisories": kept,
            "advisories_omitted": omitted,
        }
        if origins:
            group["origin"] = origins[0] if len(origins) == 1 else origins
        groups.append(group)
    groups.sort(
        key=lambda group: (
            _severity_rank(group["highest_severity"]),
            -group["advisory_count"],
            group["package"].casefold(),
            group["version"],
            group["ecosystem"],
        )
    )
    return groups


def _ready_updates(result: Mapping[str, Any], limit: int) -> dict[str, Any]:
    usage = result.get("dependency_usage")
    ready = usage.get("ready_to_apply") if isinstance(usage, dict) else None
    if not isinstance(ready, dict):
        return {}
    kept, omitted = _limited(_dicts(_list(ready, "updates")), limit)
    return {"ready_to_apply": kept, "ready_to_apply_omitted": omitted}


def _vulnerabilities_section(
    result: Mapping[str, Any], examples: int, group_limit: int
) -> dict[str, Any]:
    rows = _dicts(_list(result, "vulnerabilities"))
    groups = _vulnerability_groups(rows, examples)
    kept, omitted = _limited(groups, group_limit)
    return {
        "advisory_matches": len(rows),
        **(
            {"accepted_advisories": exceptions.get("accepted_count")}
            if isinstance(exceptions := result.get("advisory_exceptions"), dict)
            else {}
        ),
        **_ready_updates(result, group_limit),
        "packages_affected": len(groups),
        "by_severity": dict(
            sorted(Counter(str(row.get("severity") or "unknown").upper() for row in rows).items())
        ),
        "origin_recorded": any("origin" in row for row in rows),
        "groups": kept,
        "groups_omitted": omitted,
        "ranking": "highest severity, then advisory count, then package name",
    }


def _dependencies_section(result: Mapping[str, Any]) -> dict[str, Any]:
    dependencies = _dicts(_list(result, "dependencies"))
    declared = _dicts(_list(result, "declared_package_licenses"))
    online = _dicts(_list(result, "package_licenses"))

    def identity(row: Mapping[str, Any], name_key: str) -> tuple[str, str]:
        return (str(row.get("ecosystem", "")).casefold(), str(row.get(name_key, "")).casefold())

    packages = {identity(row, "name") for row in dependencies}
    licensed = {identity(row, "package") for row in declared if row.get("license")} | {
        identity(row, "package") for row in online if row.get("licenses")
    }
    license_counts: Counter[str] = Counter(
        str(row["license"]) for row in declared if row.get("license")
    )
    for row in online:
        license_counts.update(str(value) for value in row.get("licenses") or [])
    lookup = next(
        (
            item.get("status")
            for item in _dicts(_list(result, "analyzers"))
            if item.get("name") == "package_license_lookup"
        ),
        None,
    )
    covered = len(packages & licensed)
    return {
        "records": len(dependencies),
        "distinct_packages": len(packages),
        "by_ecosystem": dict(
            sorted(Counter(str(row.get("ecosystem", "unknown")) for row in dependencies).items())
        ),
        "by_version_kind": dict(
            sorted(Counter(str(row.get("version_kind", "unknown")) for row in dependencies).items())
        ),
        "licenses": {
            "declared_records": len(declared),
            "online_records": len(online),
            "online_lookup_status": lookup,
            "packages_with_license_evidence": covered,
            "packages_without_license_evidence": len(packages) - covered,
            "coverage_share": round(covered / len(packages), 4) if packages else None,
            "allowlist_violations": sum(len(row.get("violations") or []) for row in online),
            "top_licenses": [
                {"license": name, "records": count}
                for name, count in sorted(license_counts.items(), key=lambda kv: (-kv[1], kv[0]))[
                    :_LICENSE_TOP
                ]
            ],
            "distinct_licenses": len(license_counts),
            "note": "License identifiers are evidence for human or legal review, not a legal conclusion.",
        },
    }


def _scope_section(result: Mapping[str, Any]) -> dict[str, Any]:
    analyzers = _dicts(_list(result, "analyzers"))
    scope = result.get("scope")
    return {
        "scope": scope if isinstance(scope, dict) else None,
        "analyzer_status_counts": dict(
            sorted(Counter(str(item.get("status", "unknown")) for item in analyzers).items())
        ),
        "coverage_gaps": [
            {key: item[key] for key in ("name", "status", "message") if key in item}
            for item in analyzers
            if item.get("status") != "completed"
        ],
        "files_inventoried": len(result["files"])
        if isinstance(result.get("files"), list)
        else None,
    }


def _brief_section(result: Mapping[str, Any], examples: int) -> dict[str, Any]:
    insights = result.get("insights")
    brief = insights.get("brief") if isinstance(insights, dict) else None
    if not isinstance(brief, dict):
        return {
            "available": False,
            "reason": "results.json has no insights.brief; the executive brief was not produced.",
        }
    section: dict[str, Any] = {"available": True, **brief}
    actions = brief.get("actions")
    if isinstance(actions, list):
        bounded = []
        for action in actions:
            if isinstance(action, dict) and isinstance(action.get("examples"), list):
                kept, omitted = _limited(action["examples"], examples)
                action = {**action, "examples": kept, "examples_omitted": omitted}
            bounded.append(action)
        section["actions"] = bounded
    return section


def _build(
    result: Mapping[str, Any],
    sections: Sequence[str],
    selected_findings: Sequence[Mapping[str, Any]],
    include_developer_ids: bool,
    examples: int,
    group_limit: int,
) -> dict[str, Any]:
    body: dict[str, Any] = {}
    for section in sections:
        if section == "findings":
            body["findings"] = [_finding_entry(item, examples) for item in selected_findings]
        elif section == "analyzers":
            body["analyzers"] = _list(result, "analyzers")
        elif section == "priorities":
            items = sorted(_dicts(_list(result, "priority_assessments")), key=_priority_order)
            body["priorities"] = [_priority_entry(item, examples) for item in items]
        elif section == "vulnerabilities":
            body["vulnerabilities"] = _vulnerabilities_section(result, examples, group_limit)
        elif section == "dependencies":
            body["dependencies"] = _dependencies_section(result)
        elif section == "scope":
            body["scope"] = _scope_section(result)
        elif section == "brief":
            body["brief"] = _brief_section(result, examples)
    redacted = _redact(body, include_developer_ids)
    assert isinstance(redacted, dict)
    return redacted


def _steps(requested: int, steps: Sequence[int]) -> list[int]:
    return [requested, *(step for step in steps if step < requested)]


def create_agent_bundle(
    source: str,
    finding_ids: Iterable[str] = (),
    sections: Iterable[str] = DEFAULT_SECTIONS,
    include_developer_ids: bool = False,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_examples: int = DEFAULT_MAX_EXAMPLES,
) -> str:
    """Return a versioned, redacted bundle that fits ``max_bytes`` where possible.

    Each finding, priority and vulnerability group keeps its first ``max_examples``
    examples in report order and records how many were omitted. When the bundle is
    still too large, the example limit and then the vulnerability group limit are
    reduced in fixed steps, and every reduction is recorded under ``budget``.
    """
    try:
        result = json.loads(source)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise AgentBundleError("input is not valid UTF-8 JSON") from exc
    if not isinstance(result, dict) or not isinstance(result.get("findings"), list):
        raise AgentBundleError("input must be a CodeSpyglass results.json object")
    selected_sections = tuple(dict.fromkeys(sections))
    if not selected_sections or any(section not in SECTIONS for section in selected_sections):
        raise AgentBundleError("select one or more supported sections: " + ", ".join(SECTIONS))
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < MIN_MAX_BYTES:
        raise AgentBundleError(f"max bytes must be an integer of at least {MIN_MAX_BYTES}")
    if isinstance(max_examples, bool) or not isinstance(max_examples, int) or max_examples < 0:
        raise AgentBundleError("max examples must be a non-negative integer")

    findings_by_id: dict[str, dict[str, Any]] = {}
    for finding in result["findings"]:
        if isinstance(finding, dict) and isinstance(finding.get("id"), str):
            findings_by_id[finding["id"]] = finding
    requested_ids = tuple(dict.fromkeys(finding_ids))
    if requested_ids and "findings" not in selected_sections:
        raise AgentBundleError("finding IDs require the findings section")
    missing_ids = [identifier for identifier in requested_ids if identifier not in findings_by_id]
    if missing_ids:
        raise AgentBundleError(f"unknown finding ID: {missing_ids[0]}")
    selected_findings = (
        [findings_by_id[identifier] for identifier in requested_ids]
        if requested_ids
        else list(findings_by_id.values())
    )

    header: dict[str, Any] = {
        "bundle_version": BUNDLE_VERSION,
        "source": {
            key: result[key]
            for key in ("scan_id", "schema_version", "started_at", "finished_at")
            if key in result
        },
        "included_sections": list(selected_sections),
    }
    # Results saved before the rename carry the same value as ``codescan_version``.
    if "codespyglass_version" in result or LEGACY_RESULTS_VERSION_KEY in result:
        header["source"]["codespyglass_version"] = results_version(result)
    header |= {
        "redactions": {
            "absolute_paths": True,
            "emails": True,
            "developer_ids": not include_developer_ids,
        },
        "full_data": {
            "file": "results.json",
            "note": (
                "This bundle is a bounded summary. Query results.json at these JSON paths for "
                "complete records instead of loading the whole file."
            ),
            "paths": {section: FULL_DATA[section] for section in selected_sections},
        },
    }
    reductions: list[str] = []
    examples = max_examples
    group_limit = DEFAULT_MAX_VULNERABILITY_GROUPS
    candidates = [(n, group_limit) for n in _steps(max_examples, _EXAMPLE_STEPS)]
    candidates += [(candidates[-1][0], g) for g in _GROUP_STEPS if g < group_limit]
    text = ""
    within = False
    previous: tuple[int, int] | None = None
    for examples, group_limit in candidates:
        if previous is not None:
            if examples != previous[0]:
                reductions.append(
                    f"examples per item reduced from {previous[0]} to {examples} to fit the budget"
                )
            if group_limit != previous[1]:
                reductions.append(
                    f"vulnerability package groups reduced from {previous[1]} to {group_limit} "
                    "to fit the budget"
                )
        previous = (examples, group_limit)
        bundle = {
            **header,
            "budget": {
                "max_bytes": max_bytes,
                "max_examples_requested": max_examples,
                "examples_per_item": examples,
                "vulnerability_groups_limit": group_limit,
                "reductions": list(reductions),
                "within_budget": True,
            },
            **_build(
                result,
                selected_sections,
                selected_findings,
                include_developer_ids,
                examples,
                group_limit,
            ),
        }
        text = json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        if len(text.encode("utf-8")) <= max_bytes:
            within = True
            break
    if not within:
        bundle["budget"]["within_budget"] = False
        bundle["budget"]["reductions"].append(
            "the bundle is still larger than max_bytes after every reduction; narrow it with "
            "--section or --finding-id, or raise --max-bytes"
        )
        text = json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    return text
