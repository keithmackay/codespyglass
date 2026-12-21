"""Assessment of vendored trees in their own right (``--assess-vendored``).

Trees named here are vendored: they stay out of every first-party grade, total and
hotspot. This module only regroups rows the scan already records for vendored files,
plus change counts collected apart from the team's, so it cannot affect a grade.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from codespyglass.path_globs import matches_glob_subtree
from codespyglass.priorities import FUNCTION_CHECKS, function_level

CONTRACT_VERSION = "1.0"
MAX_ROWS = 25
MAX_EXAMPLES = 5
BASIS = (
    "Vendored code. Nothing here counts toward the grades, totals or hotspots of the team's own "
    "code. Function ratings use the same published 1-5 scale as first-party code."
)
DUPLICATION_REASON = "CodeSpyglass has no duplicate-code check, for first-party or vendored code."
NO_FILES_REASON = (
    "No inventoried vendored file matched this pattern. Check the pattern; folders such as "
    "vendor/ and node_modules/ are ignored by default and are not inventoried."
)

Row = Mapping[str, Any]


def _rows(value: object) -> list[Row]:
    return [row for row in value if isinstance(row, Mapping)] if isinstance(value, list) else []


def assign_trees(paths: Iterable[str], patterns: Sequence[str]) -> dict[str, str]:
    """Map each path to the first pattern covering it, so no file is counted twice."""
    assigned: dict[str, str] = {}
    for path in paths:
        for pattern in patterns:
            if matches_glob_subtree(path, (pattern,)):
                assigned[path] = pattern
                break
    return assigned


def assessed_source_paths(payload: Mapping[str, Any], patterns: Sequence[str]) -> list[str]:
    """Vendored files with a language measurement, for the separate change count."""
    if not patterns:
        return []
    third_party = _third_party_paths(payload)
    return sorted(
        path
        for path in assign_trees(
            (str(row.get("path")) for row in _language_rows(payload)), patterns
        )
        if path in third_party
    )


def _language_rows(payload: Mapping[str, Any]) -> list[Row]:
    return _rows((payload.get("language_analysis") or {}).get("files"))


def _third_party_paths(payload: Mapping[str, Any]) -> set[str]:
    return {
        str(row.get("path"))
        for row in _rows(payload.get("files"))
        if row.get("file_category") == "third_party"
    }


def _size(files: Sequence[Row]) -> dict[str, Any]:
    lines: Counter[str] = Counter()
    counts: Counter[str] = Counter()
    for row in files:
        language = str(row.get("file_format") or "Unknown")
        counts[language] += 1
        lines[language] += int(row.get("loc") or 0)
    ranked = sorted(counts, key=lambda name: (-lines[name], -counts[name], name))
    return {
        "files": len(files),
        "nonblank_lines": sum(lines.values()),
        "formats": [
            {"name": name, "files": counts[name], "nonblank_lines": lines[name]}
            for name in ranked[:MAX_ROWS]
        ],
        "formats_total": len(ranked),
    }


def _function_values(row: Row, attribute: str) -> list[tuple[int, int]]:
    values = []
    for function in _rows(row.get("functions")):
        line = int(function.get("line") or 0)
        value = (
            int(function.get("end_line") or line) - line + 1
            if attribute == "physical_lines"
            else int(function.get(attribute) or 0)
        )
        values.append((value, line))
    return values


def _complexity(sources: Sequence[Row]) -> dict[str, Any]:
    applicable = [
        row
        for row in sources
        if row.get("metric_profile") == "syntax-decisions-v1"
        and not (row.get("functions") == [] and row.get("status") == "completed")
    ]
    measured = sum(row.get("status") == "completed" for row in applicable)
    complete = bool(applicable) and measured == len(applicable)
    functions = 0
    checks = []
    for metric_id, title, _, attribute, thresholds, review_limit, unit in FUNCTION_CHECKS:
        values = sorted(
            (
                (value, str(row.get("path")), line)
                for row in applicable
                for value, line in _function_values(row, attribute)
            ),
            key=lambda item: (-item[0], item[1], item[2]),
        )
        functions = len(values)
        checks.append(
            {
                "metric_id": metric_id,
                "title": title,
                "level": function_level(values[0][0], thresholds, complete) if values else None,
                "worst": values[0][0] if values else None,
                "review_limit": review_limit,
                "over_limit": sum(value > review_limit for value, _, _ in values),
                "unit": unit,
                "examples": [
                    {"path": path, "line": line, "value": value}
                    for value, path, line in values[:MAX_EXAMPLES]
                    if value > review_limit
                ],
            }
        )
    return {
        "files_with_functions": len(applicable),
        "files_measured": measured,
        "functions": functions,
        "checks": checks,
    }


def _listing(rows: Sequence[dict[str, Any]], *, omitted: int = 0) -> dict[str, Any]:
    """A bounded list with its full count; ``at_least`` when the source list was itself cut."""
    return {"total": len(rows), "at_least": omitted > 0, "rows": list(rows[:MAX_ROWS])}


def _analyzer_status(payload: Mapping[str, Any], name: str) -> str:
    return next(
        (
            str(row.get("status"))
            for row in _rows(payload.get("analyzers"))
            if row.get("name") == name
        ),
        "not_run",
    )


def _review(section: object, keep: Callable[[str], bool], keys: Sequence[str]) -> dict[str, Any]:
    if not isinstance(section, Mapping):
        return {"status": "not_run", **_listing([])}
    working = section.get("working_tree")
    status = working.get("status") if isinstance(working, Mapping) else section.get("status")
    rows = [
        {key: row.get(key) for key in keys}
        for row in _rows(section.get("findings") or section.get("inventory"))
        if keep(str(row.get("path")))
    ]
    omitted = int(section.get("findings_truncated") or 0)
    return {"status": str(status or "unknown"), **_listing(rows, omitted=omitted)}


def build_vendored_assessment(
    payload: Mapping[str, Any],
    patterns: Sequence[str],
    *,
    hotspots: Callable[[Mapping[str, int]], list[dict[str, Any]]] | None,
) -> dict[str, Any]:
    """One entry per ``--assess-vendored`` pattern.

    ``hotspots`` ranks a file-to-decision-score map with the first-party rule, using
    the change counts of the assessed files; ``None`` means Git history was not read.
    """
    third_party = _third_party_paths(payload)
    files = _rows(payload.get("files"))
    inventory = assign_trees((str(row.get("path")) for row in files), patterns)
    language_rows = _language_rows(payload)
    review: Mapping[str, Any] = payload.get("secrets_crypto_review") or {}
    trees = []
    for index, pattern in enumerate(patterns):

        def in_tree(path: str, position: int = index) -> bool:
            # Reviews also cover committed files outside the inventory, so match the path itself.
            return next(
                (
                    number == position
                    for number, candidate in enumerate(patterns)
                    if matches_glob_subtree(path, (candidate,))
                ),
                False,
            )

        matched = [row for row in files if inventory.get(str(row.get("path"))) == pattern]
        assessed = [row for row in matched if str(row.get("path")) in third_party]
        paths = {str(row.get("path")) for row in assessed}
        sources = [row for row in language_rows if str(row.get("path")) in paths]
        scores = {
            str(row.get("path")): max(value for value, _ in values)
            for row in sources
            if (values := _function_values(row, "cyclomatic"))
        }
        ranked = hotspots(scores) if hotspots is not None else []
        signals = [
            {
                "path": row.get("path"),
                "line": signal.get("line"),
                "rule_id": signal.get("rule_id"),
            }
            for row in sources
            for signal in _rows(row.get("security"))
        ]
        dependencies = [
            {key: row.get(key) for key in ("ecosystem", "name", "version")}
            for row in _rows(payload.get("dependencies"))
            if any(
                in_tree(str(path)) for path in row.get("source_paths") or [row.get("source_path")]
            )
        ]
        advisories = [
            {
                key: row.get(key)
                for key in ("advisory_id", "package", "version", "severity", "source_path")
            }
            for row in _rows(payload.get("vulnerabilities"))
            if row.get("source_path") and in_tree(str(row["source_path"]))
        ]
        trees.append(
            {
                "pattern": pattern,
                "status": "completed" if assessed else "no_files",
                "reason": None if assessed else NO_FILES_REASON,
                "size": _size(assessed),
                "generated_files_left_out": len(matched) - len(assessed),
                "complexity": _complexity(sources),
                "hotspots": {
                    "status": "completed" if hotspots is not None else "not_run",
                    "rows": ranked,
                },
                "duplication": {"status": "not_measured", "reason": DUPLICATION_REASON},
                "source_patterns": _listing(signals),
                "source_files_checked": sum(row.get("security") is not None for row in sources),
                "source_files": len(sources),
                "dependencies": {
                    "status": _analyzer_status(payload, "dependency_inventory"),
                    **_listing(dependencies),
                },
                "advisories": {
                    "status": _analyzer_status(payload, "vulnerability_lookup"),
                    **_listing(advisories),
                },
                "secrets": _review(
                    review.get("secrets"),
                    in_tree,
                    ("title", "severity", "confidence", "path", "line", "source", "live_looking"),
                ),
                "cryptography": _review(
                    review.get("cryptography"),
                    in_tree,
                    ("title", "severity", "category", "path", "line"),
                ),
            }
        )
    return {"version": CONTRACT_VERSION, "basis": BASIS, "trees": trees}
