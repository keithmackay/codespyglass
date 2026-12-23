"""Dependency lockfiles stay listed as dependency metadata but add no LOC (#194)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from codespyglass.analyzers.dependencies import discover_dependencies
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.file_classification import (
    DEPENDENCY_LOCKFILE_NAMES,
    LOCKFILE_BASIS,
    classify_file,
    is_dependency_lockfile,
    without_lockfile_loc,
)
from codespyglass.folder_selection import build_folder_selection
from codespyglass.insights.work_estimate import LOCKFILE_TYPE, _file_info
from codespyglass.scan import collect_inventory, write_scan
from codespyglass.subprojects import build_project_composition

ISSUE_LOCKFILES = (
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "uv.lock",
    "poetry.lock",
    "Pipfile.lock",
    "Cargo.lock",
    "Gemfile.lock",
    "composer.lock",
    "go.sum",
    "packages.lock.json",
    "Podfile.lock",
    "pubspec.lock",
    "mix.lock",
)

PACKAGE_LOCK = {
    "name": "sample",
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "sample"},
        "node_modules/left-pad": {"version": "1.3.0"},
    },
}


def _item(path: str, loc: int = 40) -> FileInventory:
    return FileInventory(path, "unknown", loc, 5, loc + 5, 900)


@pytest.mark.parametrize("name", ISSUE_LOCKFILES)
def test_every_listed_lockfile_is_dependency_metadata_with_the_lockfile_basis(name):
    assert name.casefold() in DEPENDENCY_LOCKFILE_NAMES
    for path in (name, f"apps/web/{name}"):
        assert is_dependency_lockfile(path)
        selected = classify_file(_item(path))
        assert selected.category == "dependency_metadata"
        assert selected.basis == LOCKFILE_BASIS


def test_branch_pnpm_lockfile_and_windows_paths_match_by_filename():
    assert is_dependency_lockfile("pnpm-lock.feature-x.yaml")
    assert is_dependency_lockfile("apps\\web\\package-lock.json")


@pytest.mark.parametrize(
    "path",
    (
        "package.json",
        "pyproject.toml",
        "my-package-lock.json",
        "uv.lock.bak",
        "lock.json",
        "x.lock",
    ),
)
def test_manifests_and_lookalike_names_are_not_lockfiles(path):
    assert not is_dependency_lockfile(path)
    item = _item(path)
    assert without_lockfile_loc(item) is item
    assert classify_file(item).basis != LOCKFILE_BASIS


def test_manifests_keep_the_general_dependency_basis():
    selected = classify_file(_item("package.json"))
    assert selected.category == "dependency_metadata"
    assert selected.basis != LOCKFILE_BASIS


def test_lockfile_loc_is_zero_and_measured_line_counts_are_kept():
    adjusted = without_lockfile_loc(_item("libs/core/uv.lock", loc=7038))
    assert adjusted.loc == 0
    assert (adjusted.blank_lines, adjusted.total_lines, adjusted.bytes) == (5, 7043, 900)
    assert adjusted.path == "libs/core/uv.lock"


def test_generated_and_vendored_rules_still_win_for_the_category():
    vendored = _item("node_modules/pkg/package-lock.json")
    assert classify_file(vendored).category == "third_party"
    assert without_lockfile_loc(vendored).loc == 0


def _project(root: Path, lock_lines: int = 50) -> None:
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("a = 1\n\nb = 2\n", encoding="utf-8")
    (root / "package.json").write_text('{\n  "name": "sample"\n}\n', encoding="utf-8")
    (root / "package-lock.json").write_text(json.dumps(PACKAGE_LOCK, indent=2), encoding="utf-8")
    (root / "web").mkdir()
    (root / "web" / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n" * lock_lines, encoding="utf-8"
    )


def test_headline_category_and_language_totals_leave_lockfiles_out(tmp_path):
    _project(tmp_path)
    items, unreadable = collect_inventory(tmp_path)
    assert not unreadable
    by_path = {item.path: item for item in items}
    assert by_path["package-lock.json"].loc == 0
    assert by_path["package-lock.json"].total_lines > 0
    assert by_path["web/pnpm-lock.yaml"].loc == 0
    composition = build_project_composition(items)
    assert composition["files"] == 4
    assert composition["loc"] == 2 + 3
    dependency = next(
        r for r in composition["categories"] if r["category"] == "dependency_metadata"
    )
    assert (dependency["files"], dependency["loc"]) == (3, 3)
    assert sum(row["loc"] for row in composition["languages"]) == composition["loc"]


def test_dependency_readers_still_parse_lockfiles(tmp_path):
    _project(tmp_path)
    names = {(item.name, item.version) for item in discover_dependencies(tmp_path)}
    assert ("left-pad", "1.3.0") in names


def test_scan_artifacts_list_lockfiles_with_zero_loc_and_the_reason(tmp_path):
    root = tmp_path / "p"
    root.mkdir()
    _project(root, lock_lines=2_000)
    output = tmp_path / "out"
    write_scan(root, output, vulnerability_mode=None, include_package_licenses=False)
    with (output / "files.csv").open(encoding="utf-8", newline="") as handle:
        rows = {row["path"]: row for row in csv.DictReader(handle)}
    lock = rows["package-lock.json"]
    assert lock["loc"] == "0"
    assert lock["file_category"] == "dependency_metadata"
    assert lock["classification_basis"] == LOCKFILE_BASIS
    results = json.loads((output / "results.json").read_text(encoding="utf-8"))
    assert results["project_structure"]["loc"] == 5
    assert any(item["name"] == "left-pad" for item in results["dependencies"])
    report = (output / "report.md").read_text(encoding="utf-8")
    # 2,000 lockfile lines would make this "2k" if they counted.
    assert "Nonblank physical lines (LOC): &lt;1k" in report


def test_folder_tree_lines_leave_lockfiles_out(tmp_path):
    _project(tmp_path)
    selection = build_folder_selection(tmp_path)
    records = {record.path: record for record in selection.tree.files}
    assert records["package-lock.json"].lines == 0
    assert records["web/pnpm-lock.yaml"].lines == 0
    assert records["src/app.py"].lines == 2


def test_lockfile_churn_stays_dependency_work_in_the_estimate():
    assert _file_info("apps/web/package-lock.json", {}) == ("dependency", LOCKFILE_TYPE)
    assert _file_info("ios/Podfile.lock", {}) == ("dependency", LOCKFILE_TYPE)
