"""Read-only nested-project boundaries and reconciled system composition.

Boundaries describe checkout/package structure, not deployed applications. Git
markers are stronger than manifest clues; no project configuration is executed.
"""

from __future__ import annotations

import hashlib
import os
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.discovery import IGNORED_DIRECTORIES, is_excluded_path
from codespyglass.file_classification import (
    TEST_PARTS,
    aggregate_file_categories,
    category_classifier_metadata,
    classify_file,
    counts_as_team_code,
    is_test_path,
)
from codespyglass.languages.profiles import MetricSummary
from codespyglass.languages.runner import SourceAnalysis, summaries

_MANIFESTS = {
    "package.json",
    "pyproject.toml",
    "pom.xml",
    "go.mod",
    "cargo.toml",
    "gemfile",
    "composer.json",
    "build.gradle",
    "build.gradle.kts",
    "mix.exs",
}
_WORKSPACE_FOLDERS = {"apps", "applications", "packages", "services", "projects"}
_APP_FOLDERS = {"frontend", "backend", "server", "client", "api", "web", "ui", "worker"}
# A manifest under one of these folders belongs to tests, samples or tooling,
# not to a separately reportable project. Nested Git repositories still count.
_SUPPORT_FOLDERS = TEST_PARTS | {
    "e2e",
    "testing",
    "testdata",
    "fixtures",
    "example",
    "examples",
    "sample",
    "samples",
    "scripts",
}


def _support_path(path: str) -> bool:
    """Whether a folder is test, sample or tooling content (``packages/testing`` is not)."""
    parts = [part.casefold() for part in PurePosixPath(path).parts]
    return any(
        part in _SUPPORT_FOLDERS and not (index and parts[index - 1] in _WORKSPACE_FOLDERS)
        for index, part in enumerate(parts)
    )


@dataclass(frozen=True)
class Subproject:
    id: str
    path: str
    name: str
    detection: str
    is_git_repository: bool


@dataclass(frozen=True)
class SubprojectDiscovery:
    projects: list[Subproject]
    status: Literal["completed", "partial"]
    limitations: list[str]
    root_is_git: bool
    visited_directories: int


def _project(path: str, detection: str, git: bool) -> Subproject:
    identifier = "project-" + hashlib.sha256(path.encode("utf-8")).hexdigest()[:12]
    return Subproject(identifier, path, path, detection, git)


def _inside(path: str, parent: str) -> bool:
    return parent == "." or path == parent or path.startswith(parent + "/")


def _git_marker(directory: Path) -> bool:
    marker = directory / ".git"
    return not marker.is_symlink() and (marker.is_dir() or marker.is_file())


def discover_subprojects(
    root: Path,
    *,
    excludes: tuple[str, ...] = (),
    include_hidden: bool = False,
    exclude_paths: tuple[Path, ...] = (),
    max_depth: int = 12,
    max_directories: int = 20_000,
) -> SubprojectDiscovery:
    """Detect nested checkout/package roots within the ordinary discovery scope."""
    if max_depth < 1 or max_directories < 1:
        raise ValueError("subproject discovery limits must be positive")
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("subproject discovery requires a directory")
    excluded = []
    for excluded_path in exclude_paths:
        try:
            excluded.append(excluded_path.resolve(strict=False).relative_to(root).as_posix())
        except ValueError:
            continue
    limitations: list[str] = []

    def limited(message: str) -> None:
        if message not in limitations:
            limitations.append(message)

    def walk_error(_: OSError) -> None:
        limited("One or more directories could not be read during subproject discovery.")

    root_git = _git_marker(root)
    root_manifest = False
    git_paths: set[str] = set()
    manifest_paths: set[str] = set()
    visited = 0
    for current, directories, filenames in os.walk(
        root, topdown=True, followlinks=False, onerror=walk_error
    ):
        if visited >= max_directories:
            limited(f"Subproject discovery reached its {max_directories:,}-directory limit.")
            break
        visited += 1
        directory = Path(current)
        relative = directory.relative_to(root).as_posix()
        if relative != "." and _git_marker(directory):
            git_paths.add(relative)
        names = {name.casefold() for name in filenames if not (directory / name).is_symlink()}
        has_manifest = bool(names & _MANIFESTS) or any(
            name.endswith((".sln", ".slnx")) for name in names
        )
        if relative == ".":
            root_manifest = has_manifest
        elif has_manifest:
            manifest_paths.add(relative)
        kept = []
        for name in sorted(directories):
            child = name if relative == "." else relative + "/" + name
            if (
                name in IGNORED_DIRECTORIES
                or name.endswith(".egg-info")
                or (not include_hidden and name.startswith("."))
                or (directory / name).is_symlink()
                or is_excluded_path(child, excludes)
                or any(_inside(child, path) for path in excluded)
            ):
                continue
            kept.append(name)
        depth = 0 if relative == "." else len(PurePosixPath(relative).parts)
        if depth >= max_depth and kept:
            limited(f"Subproject discovery reached its maximum depth of {max_depth}.")
            kept = []
        directories[:] = kept
    # A repository already scopes its nested manifests. At the scan root,
    # sibling package roots and conventional workspace folders can still expose
    # credible monorepo boundaries without interpreting package configuration.
    candidates = sorted(
        (
            path
            for path in manifest_paths
            if not _support_path(path) and not any(_inside(path, repo) for repo in git_paths)
        ),
        key=lambda path: (len(PurePosixPath(path).parts), path.casefold(), path),
    )
    topmost: list[str] = []
    for path in candidates:
        if not any(_inside(path, parent) for parent in topmost):
            topmost.append(path)
    if root_git or root_manifest:
        credible = len(topmost) + len(git_paths) >= 2
        topmost = [
            path
            for path in topmost
            if credible
            or PurePosixPath(path).parts[0].casefold() in _WORKSPACE_FOLDERS
            or (len(PurePosixPath(path).parts) == 1 and path.casefold() in _APP_FOLDERS)
        ]
    projects = [_project(path, "git_marker", True) for path in git_paths]
    projects.extend(_project(path, "manifest_directory", False) for path in topmost)
    projects.sort(key=lambda item: (item.path.casefold(), item.path))
    return SubprojectDiscovery(
        projects, "partial" if limitations else "completed", limitations, root_git, visited
    )


def project_for_path(path: str, projects: Sequence[Subproject]) -> str:
    """Assign each inventoried relative file once, to its deepest boundary."""
    normalized = path.replace("\\", "/")
    parsed = PurePosixPath(normalized)
    if parsed.is_absolute() or ".." in parsed.parts:
        return "root"
    matched = [project for project in projects if _inside(normalized, project.path)]
    return (
        max(matched, key=lambda item: len(PurePosixPath(item.path).parts)).id if matched else "root"
    )


def _languages(items: Sequence[FileInventory], system_loc: int) -> list[dict[str, Any]]:
    formats = [(item, classify_file(item).file_format) for item in items]
    counts = Counter(file_format for _, file_format in formats)
    locs: dict[str, int] = defaultdict(int)
    for item, file_format in formats:
        locs[file_format] += item.loc
    total = sum(locs.values())
    return [
        {
            "language": language,
            "file_format": language,
            "files": counts[language],
            "loc": locs[language],
            "percentage": round(locs[language] / total * 100, 2) if total else 0.0,
            "percentage_of_system": round(locs[language] / system_loc * 100, 2)
            if system_loc
            else 0.0,
        }
        for language in sorted(counts, key=lambda name: (-locs[name], name.casefold(), name))
    ]


def _language_metrics(sources: Sequence[SourceAnalysis]) -> list[dict[str, Any]]:
    raw = [row for row in summaries(sources) if row["files_total"]]
    authored = [
        item
        for item in sources
        if item.source_origin == "project" and counts_as_team_code(item.path, item.source_origin)
    ]
    project_rows = {row["language"]: row for row in summaries(authored)}
    # The maxima and over-limit counts sit beside the Code health grade, which leaves test
    # files out; they use the same scope so a test suite's 292 never sits beside an A.
    graded = [item for item in authored if not is_test_path(item.path)]
    graded_rows = {row["language"]: row for row in summaries(graded)}
    output = []
    for row in raw:
        project = project_rows[row["language"]]
        selected = [item for item in graded if item.language == row["language"]]
        graded_row = graded_rows.get(row["language"])
        metrics = {item["metric_id"]: item for item in graded_row["metrics"]} if graded_row else {}

        def over(
            metric: str, field: str, limit: int, sources: Sequence[SourceAnalysis] = selected
        ) -> int | None:
            values: list[int] = []
            for source in sources:
                if source.metric_profile != "syntax-decisions-v1":
                    continue
                measurements = [value for value in source.metrics if value.metric_id == metric]
                if measurements:
                    values.extend(value.value for value in measurements if value.value is not None)
                elif source.functions is not None:
                    values.extend(int(getattr(fn, field)) for fn in source.functions)
            return sum(value > limit for value in values) if values else None

        def maximum(metric: str, source_metrics: dict[str, MetricSummary] = metrics) -> int | None:
            value = source_metrics.get(metric)
            return value["value"] if value else None

        output.append(
            {
                "language": row["language"],
                "name": row["name"],
                "metric_profile": row["metric_profile"],
                "status": row["status"],
                "files_total": row["files_total"],
                "files_completed": row["files_completed"],
                "raw_metrics": row["metrics"],
                "capabilities": row["capabilities"],
                "project_files_total": project["files_total"],
                "project_files_completed": project["files_completed"],
                "project_status": project["status"],
                "project_metrics": project["metrics"],
                "generated_vendor_unknown_files_excluded": row["files_total"]
                - project["files_total"],
                "project_functions": project["functions"],
                "test_files_not_graded": len(
                    [item for item in authored if item.language == row["language"]]
                )
                - len(selected),
                "branching_max": maximum("complexity.cyclomatic.syntax"),
                "function_length_max": maximum("complexity.function.physical_lines"),
                "nesting_max": maximum("complexity.nesting.syntax"),
                "functions_above_branching_limit": over(
                    "complexity.cyclomatic.syntax", "cyclomatic", 10
                ),
                "functions_above_length_limit": over(
                    "complexity.function.physical_lines", "physical_lines", 50
                ),
                "functions_above_nesting_limit": over("complexity.nesting.syntax", "nesting", 3),
                "project_security_candidates": project["security_candidates"],
            }
        )
    return output


def build_project_composition(
    items: Sequence[FileInventory],
    *,
    projects: Sequence[Subproject] = (),
    language_analysis: Sequence[SourceAnalysis] = (),
    root_label: str = "Shared / root files",
    root_is_git: bool = False,
) -> dict[str, Any]:
    """Build JSON-ready totals, language shares and per-language measurements."""
    total_loc = sum(item.loc for item in items)
    grouped: dict[str, list[FileInventory]] = defaultdict(list)
    source_groups: dict[str, list[SourceAnalysis]] = defaultdict(list)
    for item in items:
        grouped[project_for_path(item.path, projects)].append(item)
    for source in language_analysis:
        source_groups[project_for_path(source.path, projects)].append(source)
    scopes = list(projects)
    if grouped.get("root") or not scopes:
        scopes.insert(
            0,
            Subproject(
                "root",
                ".",
                "Shared / root files" if projects else root_label,
                "scan_root",
                root_is_git,
            ),
        )
    rows = []
    for project in scopes:
        files = grouped[project.id]
        loc = sum(item.loc for item in files)
        categories = aggregate_file_categories(files, total_loc)
        source_category = next((row for row in categories if row["category"] == "source_code"), {})
        rows.append(
            asdict(project)
            | {
                "files": len(files),
                "loc": loc,
                "categories": categories,
                "source_loc": source_category.get("loc", 0),
                "source_files": source_category.get("files", 0),
                "category_classifier": category_classifier_metadata(),
                "percentage_of_system": round(loc / total_loc * 100, 2) if total_loc else 0.0,
                "languages": _languages(files, total_loc),
                "language_metrics": _language_metrics(source_groups[project.id]),
            }
        )
    categories = aggregate_file_categories(items, total_loc)
    source_category = next((row for row in categories if row["category"] == "source_code"), {})
    return {
        "contract_version": "1.0",
        "basis": "Nonblank physical lines across all inventoried text files; binary files contribute zero lines. Formats and exclusive purpose categories use filename/path/inventory-flag heuristics, independent of parser support. Source-code LOC is descriptive and is not a metric-coverage denominator. Percentages are rounded independently.",
        "categories": categories,
        "source_loc": source_category.get("loc", 0),
        "source_files": source_category.get("files", 0),
        "category_classifier": category_classifier_metadata(),
        "boundaries": "Detected Git markers and conservative package-manifest directories describe repository/package scopes, not verified deployed applications. Files belong to their deepest boundary; shared root files are separate.",
        "files": len(items),
        "loc": total_loc,
        "languages": _languages(items, total_loc),
        "projects": rows,
        "language_metrics": _language_metrics(language_analysis),
    }
