"""Evidence-linked action plans; exposure is unknown until explicitly reviewed."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit

CONTRACT_VERSION = "1.0"
PRIORITIES = {
    "now": "Act now",
    "next": "Fix next",
    "scheduled": "Schedule",
    "none": "No fix indicated",
}
DISPOSITIONS = {
    "needs_review": "Needs review",
    "likely_exposed": "Likely exposure",
    "conditional_exposure": "Exposure depends on use",
    "likely_false_positive": "Likely false match",
    "duplicate": "Repeated copy",
}


def _identity(kind: str, evidence: Mapping[str, Any]) -> str:
    value = json.dumps([kind, evidence], sort_keys=True, ensure_ascii=True)
    return kind + "-" + hashlib.sha256(value.encode()).hexdigest()[:16]


def _project(path: str, projects: list[dict[str, Any]]) -> dict[str, str]:
    matches = [
        item
        for item in projects
        if isinstance(item.get("path"), str)
        and item["path"] != "."
        and (path == item["path"] or path.startswith(item["path"] + "/"))
    ]
    item = max(matches, key=lambda item: len(item["path"]), default={})
    return {
        "id": str(item.get("id", "root")),
        "name": str(item.get("name", "Shared / root files")),
        "path": str(item.get("path", ".")),
    }


def _safe_url(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 2000 or any(ord(c) < 33 for c in value):
        return None
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme == "https"
            and parsed.hostname
            and not parsed.username
            and not parsed.password
            and not parsed.query
            and not parsed.fragment
            and parsed.port in (None, 443)
        ):
            return value
    except ValueError:
        pass
    return None


_INVALID_REVIEW = "Review contains an invalid public field"


def _review_text(value: object, *, nonempty: bool = False) -> str:
    if not isinstance(value, str) or (nonempty and not value.strip()):
        raise ValueError(_INVALID_REVIEW)
    return value


def _review_path(value: object) -> str:
    path = _review_text(value, nonempty=True)
    if (
        "\\" in path
        or ":" in path
        or any(ord(char) < 32 or 127 <= ord(char) < 160 for char in path)
        or PurePosixPath(path).is_absolute()
        or any(part in {"", ".."} for part in path.split("/"))
    ):
        raise ValueError(_INVALID_REVIEW)
    return path


def _review_objects(value: object) -> list[Mapping[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(item, Mapping) for item in value):
        raise ValueError(_INVALID_REVIEW)
    return value


def _review_strings(value: object, *, ids: set[str] | None = None) -> list[str]:
    if not isinstance(value, list):
        raise ValueError(_INVALID_REVIEW)  # noqa: TRY004 - public review schema error
    values = [_review_text(item) for item in value]
    if ids is not None and (len(set(values)) != len(values) or any(v not in ids for v in values)):
        raise ValueError(_INVALID_REVIEW)
    return values


def _review_choice(value: object, choices: Mapping[str, str]) -> str:
    result = _review_text(value)
    if result not in choices:
        raise ValueError(_INVALID_REVIEW)
    return result


def _review_references(value: object) -> list[dict[str, str]]:
    result = []
    for item in _review_objects(value):
        title = _review_text(item.get("title", "Reference"))
        url = _review_text(item.get("url"))
        if safe := _safe_url(url):
            result.append({"title": title, "url": safe})
    return result


def _review_evidence(value: object) -> list[dict[str, Any]]:
    result = []
    for item in _review_objects(value):
        evidence: dict[str, Any] = {
            "path": _review_path(item.get("path")),
            "description": _review_text(item.get("description", "Evidence location.")),
        }
        if "line" in item:
            line = item["line"]
            if line is not None and (type(line) is not int or line < 1):
                raise ValueError(_INVALID_REVIEW)
            evidence["line"] = line
        result.append(evidence)
    return result


def _review_projects(value: object) -> list[dict[str, str]]:
    return [
        {
            "id": _review_text(item.get("id"), nonempty=True),
            "name": _review_text(item.get("name"), nonempty=True),
            "path": _review_path(item.get("path")),
        }
        for item in _review_objects(value)
    ]


def _review_timestamp(value: object) -> str | None:
    if value is None:
        return None
    result = _review_text(value, nonempty=True)
    try:
        parsed = datetime.fromisoformat(result)
    except ValueError:
        raise ValueError(_INVALID_REVIEW) from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(_INVALID_REVIEW)
    return result


def _review_update(item: Mapping[str, Any], ids: set[str]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in ("title", "confidence", "rationale", "review_group"):
        if key in item:
            result[key] = _review_text(item[key])
    for key in ("actions", "validation"):
        if key in item:
            result[key] = _review_strings(item[key])
    if "verified_fix" in item:
        result["verified_fix"] = (
            None if item["verified_fix"] is None else _review_text(item["verified_fix"])
        )
    if "priority" in item:
        result["priority"] = _review_choice(item["priority"], PRIORITIES)
    if "disposition" in item:
        result["disposition"] = _review_choice(item["disposition"], DISPOSITIONS)
    if "source_evidence" in item:
        result["source_evidence"] = _review_evidence(item["source_evidence"])
    if "projects" in item:
        result["projects"] = _review_projects(item["projects"])
    if "related_ids" in item:
        result["related_ids"] = _review_strings(item["related_ids"], ids=ids)
    if "references" in item:
        result["references"] = _review_references(item["references"])
    return result


def _review_project_actions(value: object, ids: set[str]) -> list[dict[str, Any]]:
    return [
        {
            "project": _review_text(item.get("project"), nonempty=True),
            "priority": _review_choice(item.get("priority", "next"), PRIORITIES),
            "summary": _review_text(item.get("summary", "")),
            "actions": _review_strings(item.get("actions", [])),
            "validation": _review_strings(item.get("validation", [])),
            "finding_ids": _review_strings(item.get("finding_ids", []), ids=ids),
        }
        for item in _review_objects(value)
    ]


MAX_RETEST_FILES = 10


def _usage_entries(payload: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    usage = payload.get("dependency_usage")
    if not isinstance(usage, Mapping) or usage.get("status") != "completed":
        return {}, {}
    entries = {
        str(entry.get("key")): entry
        for entry in usage.get("packages") or []
        if isinstance(entry, Mapping)
    }
    imports = usage.get("imports")
    return entries, dict(imports) if isinstance(imports, Mapping) else {}


def _retest_files(imports: Mapping[str, Any], key: str, limit: int) -> list[dict[str, Any]]:
    row = imports.get(key)
    files = row.get("files") if isinstance(row, Mapping) else None
    return [
        {
            name: item.get(name)
            for name in ("path", "line", "test", "tooling", "confidence")
            if item.get(name) is not None
        }
        for item in (files or [])[:limit]
        if isinstance(item, Mapping) and isinstance(item.get("path"), str)
    ]


def _usage_guidance(
    row: Mapping[str, Any], entries: Mapping[str, Any], imports: Mapping[str, Any]
) -> dict[str, Any] | None:
    """Direct dependency to upgrade and files to retest for one advisory row."""
    from codespyglass.insights.dependency_usage import package_key, usage_key

    entry = entries.get(
        usage_key(str(row.get("ecosystem")), str(row.get("package")), str(row.get("version")))
    )
    if not isinstance(entry, Mapping):
        return None
    ecosystem = str(entry.get("ecosystem"))
    routes: dict[tuple[str, ...], Mapping[str, Any]] = {}
    for item in entry.get("introducers") or []:
        if isinstance(item, Mapping):
            key = (str(item.get("name")), *(str(step) for step in item.get("path") or []))
            routes.setdefault(key, item)  # copies of one lockfile give the same route
    introducers = list(routes.values())
    own_imports = entry.get("imports") or {}
    return {
        "relation": entry.get("relation"),
        "kinds": list(entry.get("kinds") or []),
        "development_only": bool(entry.get("development_only")),
        "upgrade": [
            {key: item.get(key) for key in ("name", "version", "kinds", "lockfile", "path")}
            for item in introducers
        ],
        "upgrade_total": entry.get("introducers_total", len(introducers)),
        "importing_files": {
            "total": int(own_imports.get("total") or 0),
            "production": int(own_imports.get("production") or 0),
            "test": int(own_imports.get("test") or 0),
            "tooling": int(own_imports.get("tooling") or 0),
            "files": _retest_files(
                imports, package_key(ecosystem, str(entry.get("name"))), MAX_RETEST_FILES
            ),
        },
        "introducer_files": {
            str(item.get("name")): _retest_files(
                imports, package_key(ecosystem, str(item.get("name"))), 5
            )
            for item in introducers
            if len(item.get("path") or []) > 1
        },
    }


def _usage_actions(guidance: Mapping[str, Any], package: str) -> list[str]:
    upgrade = guidance["upgrade"]
    actions = []
    if guidance["relation"] == "direct":
        actions.append(
            f"{package} is a direct dependency; update it in its manifest and regenerate the lockfile."
        )
    elif upgrade:
        names = ", ".join(dict.fromkeys(str(item["name"]) for item in upgrade))
        actions.append(
            f"{package} arrives transitively through {names}; upgrade that direct dependency to a "
            f"release that no longer pins the affected version, or add an override, then regenerate the lockfile."
        )
    if guidance["development_only"]:
        actions.append(
            "Every recorded route is a development dependency, so production exposure is less "
            "likely; confirm it is not bundled or shipped."
        )
    files = guidance["importing_files"]
    if files["total"]:
        actions.append(
            f"Retest the {files['total']} file(s) that import {package} "
            f"({files['production']} production, {files['test']} test, "
            f"{files.get('tooling', 0)} build or test tooling)."
        )
    return actions


_LIVE_ACTIONS = [
    "Privately check whether this is a working credential or a harmless example.",
    (
        "If genuine, revoke or rotate it before removing it from source and generated files. "
        "Check access logs and use managed secret storage."
    ),
]
_CREDENTIAL_VALIDATION = [
    (
        "Confirm old credentials are revoked without recording their values in the report, then "
        "rescan source and generated copies."
    )
]
_MARKED_LOCATIONS = 25


@dataclass
class _Credentials:
    findings: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)


def _line(value: object) -> int | None:
    return value if type(value) is int and value > 0 else None


def _builtin_secrets(payload: Mapping[str, Any]) -> Mapping[str, Any] | None:
    review = payload.get("secrets_crypto_review")
    part = review.get("secrets") if isinstance(review, Mapping) else None
    return part if isinstance(part, Mapping) else None


def _count(counts: Mapping[str, Any], key: str, fallback: int) -> int:
    value = counts.get(key)
    return value if type(value) is int and value >= 0 else fallback


def _credential_location(row: Mapping[str, Any]) -> dict[str, Any]:
    history = row.get("source") == "history"
    commit = row.get("commit") if isinstance(row.get("commit"), str) else None
    return {
        "path": str(row.get("path") or ""),
        "line": _line(row.get("line")),
        "description": (
            f"Git history{' (commit ' + commit[:12] + ')' if commit else ''}"
            if history
            else "Working tree"
        )
        + "; no credential value is included.",
    }


def _builtin_finding(row: Mapping[str, Any], projects: list[dict[str, Any]]) -> dict[str, Any]:
    evidence = {
        "rule_id": row.get("rule_id"),
        "path": row.get("path"),
        "line": _line(row.get("line")),
        "source": row.get("source"),
        "commit": row.get("commit"),
    }
    confidence = str(row.get("confidence") or "unrated").replace("_", " ")
    return {
        "id": _identity("credential", evidence),
        "kind": "credential",
        "scanner": "built-in secret scan",
        "live_looking": True,
        "evidence": evidence,
        "match_count": 1,
        "projects": [_project(str(row.get("path") or ""), projects)],
        "title": f"Review a live-looking credential ({row.get('title') or row.get('rule_id')})",
        "priority": "now",
        "disposition": "needs_review",
        "confidence": "unreviewed",
        "original_severity": row.get("severity", "not_supplied"),
        "cve_ids": [],
        "rationale": f"The built-in secret scan rated this {confidence} match live-looking: it is "
        "not in a test or example file and does not look like a placeholder. The value is "
        "deliberately absent from this report; validity and copies need private review.",
        "source_evidence": [_credential_location(row)],
        "reported_fixed_versions": [],
        "verified_fix": None,
        "references": [],
        "actions": list(_LIVE_ACTIONS),
        "validation": list(_CREDENTIAL_VALIDATION),
    }


def _marked_finding(
    rows: list[Mapping[str, Any]], total: int, projects: list[dict[str, Any]]
) -> dict[str, Any]:
    locations = sorted({(str(row.get("path") or ""), _line(row.get("line")) or 0) for row in rows})
    evidence = {"rule_id": "built-in secret scan", "marked_test_example_or_placeholder": total}
    shown = rows[:_MARKED_LOCATIONS]
    listed = f"The first {len(shown)} locations are listed. " if len(rows) > len(shown) else ""
    return {
        "id": _identity("credential", {"marked": locations}),
        "kind": "credential",
        "scanner": "built-in secret scan",
        "live_looking": False,
        "evidence": evidence,
        "match_count": total,
        "projects": list(
            {
                item["id"]: item
                for item in (_project(path, projects) for path, _ in locations or [("", 0)])
            }.values()
        ),
        "title": f"Confirm {total} credential candidate(s) marked test, example or placeholder",
        "priority": "scheduled",
        "disposition": "needs_review",
        "confidence": "unreviewed",
        "original_severity": "not_supplied",
        "cve_ids": [],
        "rationale": "The built-in secret scan matched credential patterns in test or example "
        "files, or values that look like placeholders. These are less likely to be real, but the "
        f"rating is a heuristic. {listed}Values are deliberately absent from this report.",
        "source_evidence": [_credential_location(row) for row in shown],
        "reported_fixed_versions": [],
        "verified_fix": None,
        "references": [],
        "actions": [
            (
                "Privately confirm each value is a test, example or placeholder and not a copy of a "
                "real credential."
            ),
            "Rotate any that turn out to be real, as for a live-looking credential.",
        ],
        "validation": list(_CREDENTIAL_VALIDATION),
    }


def _gitleaks_finding(row: Mapping[str, Any], projects: list[dict[str, Any]]) -> dict[str, Any]:
    evidence = {key: row.get(key) for key in ("rule_id", "path", "line")}
    path = str(row.get("path") or "")
    return {
        "id": _identity("credential", evidence),
        "kind": "credential",
        "scanner": "gitleaks",
        "evidence": evidence,
        "match_count": 1,
        "projects": [_project(path, projects)],
        "title": "Review a possible exposed credential",
        "priority": "now",
        "disposition": "needs_review",
        "confidence": "unreviewed",
        "original_severity": row.get("severity", "not_supplied"),
        "cve_ids": [],
        "rationale": "A secret pattern matched. The value is deliberately absent from this report; validity, copies and placeholders need private review.",
        "source_evidence": [
            {
                "path": path,
                "line": row.get("line"),
                "description": "Scanner location; no credential value is included.",
            }
        ],
        "reported_fixed_versions": [],
        "verified_fix": None,
        "references": [],
        "actions": list(_LIVE_ACTIONS),
        "validation": list(_CREDENTIAL_VALIDATION),
    }


def _credential_findings(
    payload: Mapping[str, Any], projects: list[dict[str, Any]]
) -> _Credentials:
    """Built-in secret scan rows, rated as the report rates them, plus gitleaks rows.

    A gitleaks match at a location the built-in scan already lists is counted on that
    finding instead of being added again.
    """
    result = _Credentials()
    part = _builtin_secrets(payload)
    rows = part.get("findings") if part is not None else None
    rows = [row for row in rows if isinstance(row, Mapping)] if isinstance(rows, list) else []
    counts = part.get("counts") if part is not None else None
    counts = counts if isinstance(counts, Mapping) else {}
    live_rows = [row for row in rows if row.get("live_looking") is True]
    marked_rows = [row for row in rows if row.get("live_looking") is not True]
    live = _count(counts, "live_looking", len(live_rows))
    marked = _count(counts, "placeholder_or_test", len(marked_rows))
    # The analyzer already merged repeats by fingerprint, so two rows at one location
    # are different values (for example a key rotated in place): keep each one.
    by_location: dict[tuple[str, int | None], dict[str, Any]] = {}
    for row in live_rows:
        item = _builtin_finding(row, projects)
        by_location.setdefault(
            (item["source_evidence"][0]["path"], item["source_evidence"][0]["line"]), item
        )
        result.findings.append(item)
    marked_finding = _marked_finding(marked_rows, marked, projects) if marked else None
    marked_locations = {(str(row.get("path") or ""), _line(row.get("line"))) for row in marked_rows}
    gitleaks: dict[str, dict[str, Any]] = {}
    unrated = 0
    for run in payload.get("external_tool_runs", []):
        if run.get("tool_id") != "gitleaks":
            continue
        for row in run.get("findings", []):
            location = (str(row.get("path") or ""), _line(row.get("line")))
            if location in by_location:
                by_location[location]["match_count"] += 1
                continue
            if marked_finding is not None and location in marked_locations:
                marked_finding["match_count"] += 1
                continue
            unrated += 1
            item = _gitleaks_finding(row, projects)
            if item["id"] in gitleaks:
                gitleaks[item["id"]]["match_count"] += 1
                continue
            gitleaks[item["id"]] = item
            result.findings.append(item)
    if marked_finding is not None:
        result.findings.append(marked_finding)
    working = part.get("working_tree") if part is not None else None
    history = part.get("history") if part is not None else None
    if part is None or not isinstance(part.get("findings"), list):
        scan_state = "not_run"
    elif (
        isinstance(working, Mapping)
        and working.get("status") == "completed"
        and isinstance(history, Mapping)
        and history.get("state") in {"completed", "no_commits"}
    ):
        scan_state = "completed"
    else:
        scan_state = "partial"
    result.summary = {
        "credential_candidates": live + marked + unrated,
        "credential_live_looking": live,
        "credential_test_example_or_placeholder": marked,
        "credential_unrated": unrated,
        "credential_scan": scan_state,
    }
    hidden = live - len(live_rows)
    if hidden > 0:
        result.limitations.append(
            f"{hidden} live-looking credential candidate(s) are counted but not listed here "
            "because the secret scan keeps a capped list of rows; see the secrets section of "
            "the assessment and results.json."
        )
    hidden_marked = marked - len(marked_rows)
    if hidden_marked > 0:
        result.limitations.append(
            f"{hidden_marked} credential candidate(s) marked test, example or placeholder are "
            "counted but not listed here because the secret scan keeps a capped list of rows."
        )
    if scan_state == "partial":
        result.limitations.append(
            "The built-in secret scan did not cover everything: the working tree was not "
            "fully scanned, or Git history was skipped or only partly read. A low credential "
            "count here does not show that no credentials are exposed."
        )
    if scan_state == "not_run":
        result.limitations.append(
            "The built-in secret scan did not run in this scan, so credential counts here are "
            "not a finding that no credentials are exposed."
        )
    return result


def build_remediation_plan(payload: Mapping[str, Any]) -> dict[str, Any] | None:
    """Create a conservative default plan only when critical advisory matches exist."""
    critical = [
        row
        for row in payload.get("vulnerabilities", [])
        if str(row.get("severity", "")).upper() == "CRITICAL"
        # Test-fixture and archived lockfiles are listed in the report, not planned for.
        and row.get("origin") not in {"fixture", "archived"}
    ]
    if not critical:
        return None
    projects = (payload.get("project_structure") or {}).get("projects", [])
    usage_entries, usage_imports = _usage_entries(payload)
    findings: list[dict[str, Any]] = []
    for row in critical:
        evidence = {
            key: row.get(key) for key in ("advisory_id", "package", "version", "source_path")
        }
        path = str(row.get("source_path") or "")
        references = [
            {"title": value.get("id", "CVE overview"), "url": value["url"]}
            for value in row.get("cve_overviews", [])
            if _safe_url(value.get("url"))
        ]
        if url := _safe_url(row.get("advisory_url")):
            references.append({"title": row["advisory_id"], "url": url})
        findings.append(
            {
                "id": _identity("advisory", evidence),
                "kind": "advisory",
                "evidence": evidence,
                "match_count": 1,
                "projects": [_project(path, projects)],
                "title": f"Review {row.get('package')} {row.get('version')}",
                "priority": "next",
                "disposition": "needs_review",
                "confidence": "unreviewed",
                "original_severity": "CRITICAL",
                "cve_ids": row.get("cve_ids", []),
                "rationale": "The scanner matched a critical advisory. Whether the affected feature is used or deployed has not been checked.",
                "source_evidence": [
                    {"path": path, "description": "Dependency file reported by the scanner."}
                ],
                "reported_fixed_versions": row.get("fixed_versions", []),
                "verified_fix": None,
                "references": references,
                "actions": [
                    "Confirm which app uses this dependency and whether it is used in production, development or tests.",
                    "Check the publisher's affected-version and exposure conditions. Choose a supported patched version of the correct package; a newer major release may require migration.",
                    "Update the owning dependency and regenerate the relevant lockfile together.",
                ],
                "validation": [
                    "Run the affected app's checks in an approved development environment and rescan the updated lockfile."
                ],
            }
        )
        guidance = _usage_guidance(row, usage_entries, usage_imports)
        if guidance is not None:
            finding = findings[-1]
            finding["dependency_usage"] = guidance
            finding["actions"] = [
                *_usage_actions(guidance, str(row.get("package"))),
                *finding["actions"],
            ]
            finding["source_evidence"].extend(
                {
                    "path": item["path"],
                    "line": item.get("line"),
                    "description": "Imports this package (use, not proof the vulnerable code is "
                    "called); retest after the upgrade.",
                }
                for item in guidance["importing_files"]["files"]
            )
    credentials = _credential_findings(payload, projects)
    findings.extend(credentials.findings)
    return {
        "contract_version": CONTRACT_VERSION,
        "scan_id": payload.get("scan_id"),
        "root_label": payload.get("root_label"),
        "created_at": payload.get("finished_at"),
        "review_status": "needs_review",
        "reviewed_at": None,
        "review_method": "Automatic evidence grouping; exposure and false matches require review.",
        "summary": {
            "critical_advisory_matches": len(critical),
            **credentials.summary,
        },
        "findings": sorted(findings, key=lambda item: (item["kind"], item["id"])),
        "project_actions": [],
        "limitations": [
            "A critical severity is the publisher/scanner rating, not proof of production exposure.",
            "Development-only and repeated matches are not automatically false positives.",
            "Reported patch versions can cover multiple packages or branches; verify the publisher's guidance before upgrading.",
            "Credential validity and deployed configuration are not tested by CodeSpyglass.",
            *credentials.limitations,
            *(
                [
                    (
                        "Importing files show that code uses a package, not that it calls the "
                        "vulnerable function; a package with no importing file found may still "
                        "be loaded dynamically."
                    )
                ]
                if any("dependency_usage" in item for item in findings)
                else []
            ),
        ],
    }


def apply_remediation_review(plan: Mapping[str, Any], review: Mapping[str, Any]) -> dict[str, Any]:
    """Attach explicit analyst conclusions without changing or hiding scan evidence.

    Free text must already be reviewed for publication; this is not secret detection.
    Typed public fields and nested allowlists prevent accidental structured data
    such as identity maps, raw output or source snippets from being copied.
    """
    if not isinstance(review, Mapping):
        raise ValueError(_INVALID_REVIEW)  # noqa: TRY004 - public review schema error
    if not isinstance(review.get("scan_id"), str) or review.get("scan_id") != plan.get("scan_id"):
        raise ValueError("Review must identify the same scan")
    ids = {item["id"] for item in plan["findings"]}
    updates: dict[str, dict[str, Any]] = {}
    reviewed: set[str] = set()
    for item in _review_objects(review.get("findings", [])):
        identity = item.get("id")
        if not isinstance(identity, str) or identity not in ids or identity in reviewed:
            raise ValueError("Review contains an unknown or repeated evidence ID")
        updates[identity] = _review_update(item, ids)
        reviewed.add(identity)
    reviewed_at = _review_timestamp(review.get("reviewed_at"))
    review_summary = _review_text(review.get("review_summary", ""))
    review_method = _review_text(review.get("review_method", "Review method not recorded."))
    project_actions = _review_project_actions(review.get("project_actions", []), ids)

    # Validate the complete overlay before applying any of it. Original scanner
    # evidence, IDs, severity and record counts are not review-editable fields.
    result = deepcopy(dict(plan))
    for item in result["findings"]:
        item.update(updates.get(item["id"], {}))
    result["reviewed_at"] = reviewed_at
    result["review_summary"] = review_summary
    result["review_method"] = review_method
    conclusions = {
        item["id"]
        for item in result["findings"]
        if item["id"] in reviewed
        and reviewed_at is not None
        and item["disposition"] != "needs_review"
        and item["confidence"] not in {"", "unreviewed"}
    }
    result["review_status"] = (
        "reviewed" if conclusions == ids else "partly_reviewed" if conclusions else "needs_review"
    )
    result["summary"]["reviewed_findings"] = len(conclusions)
    result["project_actions"] = project_actions
    return result
