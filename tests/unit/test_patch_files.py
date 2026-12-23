"""Unified diff / patch files are recognized data, not Unrecognized or source (#202)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.file_classification import (
    PATCH_BASIS,
    PATCH_FORMAT,
    classify_file,
    counts_as_team_code,
)
from codespyglass.insights.work_estimate import _file_info
from codespyglass.scan import collect_inventory, write_scan
from codespyglass.subprojects import build_project_composition

PATCH_LINES = 1_500


def _item(path: str, language: str = "unknown", binary: bool = False) -> FileInventory:
    return FileInventory(path, language, 40, 5, 45, 900, binary)


def _patch_text(lines: int = PATCH_LINES) -> str:
    header = (
        "From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001\n"
        "Subject: [PATCH] refactor: expose a blocklist\n"
        "\n"
        "diff --git a/chrome/browser/file.cc b/chrome/browser/file.cc\n"
        "--- a/chrome/browser/file.cc\n"
        "+++ b/chrome/browser/file.cc\n"
        "@@ -1,3 +1,3 @@\n"
    )
    body = "".join(f"+  int value_{index} = {index};\n" for index in range(lines - 6))
    return header + body


def _project(root: Path) -> None:
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("a = 1\n\nb = 2\n", encoding="utf-8")
    (root / "patches" / "chromium").mkdir(parents=True)
    (root / "patches" / "chromium" / "expose_blocklist.patch").write_text(
        _patch_text(), encoding="utf-8"
    )
    (root / "fix.diff").write_text("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n", encoding="utf-8")
    (root / "odd.opaque").write_text("still unrecognized\n", encoding="utf-8")


@pytest.mark.parametrize(
    "path",
    (
        "fix.patch",
        "fix.diff",
        "debian/pkg_1.0-2.debdiff",
        "patches/chromium/refactor_expose_file_system_access_blocklist.patch",
        "patches/left-pad+1.3.0.patch",
        "Patches/UPPER.PATCH",
        "patches\\windows\\path.diff",
    ),
)
def test_diff_and_patch_files_are_configuration_data_with_the_patch_format(path):
    selected = classify_file(_item(path))
    assert selected.file_format == PATCH_FORMAT
    assert selected.category == "configuration_data"
    assert selected.basis == PATCH_BASIS


@pytest.mark.parametrize(
    "path, expected",
    (
        ("src/app.py.orig", "unknown"),
        ("src/app.py.rej", "unknown"),
        ("src/patch.py", "source_code"),
        ("src/diff.ts", "source_code"),
        ("docs/patch.md", "documentation"),
        ("patches/README.md", "documentation"),
        ("patches/series", "unknown"),
        ("config/diff.json", "configuration_data"),
    ),
)
def test_lookalike_names_keep_their_previous_category(path, expected):
    selected = classify_file(_item(path))
    assert selected.category == expected
    assert selected.file_format != PATCH_FORMAT
    assert selected.basis != PATCH_BASIS


def test_generated_vendored_fixture_and_binary_rules_still_win():
    assert classify_file(_item("node_modules/pkg/patches/a.patch")).category == "third_party"
    assert classify_file(_item("out/a.generated.patch")).category == "generated_build"
    assert classify_file(_item("testdata/a.patch")).category == "test_fixture"
    assert classify_file(_item("a.patch", binary=True)).category == "assets_binary"


def test_patch_files_stay_team_files_and_count_as_product_churn():
    # Maintaining a patch queue is the team's work; only the label changes from Unrecognized.
    assert counts_as_team_code("patches/chromium/a.patch")
    assert _file_info("patches/chromium/a.patch", {}) == ("product", PATCH_FORMAT)


def test_composition_moves_patch_lines_out_of_unrecognized_and_source(tmp_path):
    _project(tmp_path)
    items, unreadable = collect_inventory(tmp_path)
    assert not unreadable
    by_path = {item.path: item for item in items}
    assert by_path["patches/chromium/expose_blocklist.patch"].loc == PATCH_LINES
    composition = build_project_composition(items)
    formats = {row["file_format"]: row for row in composition["languages"]}
    assert formats[PATCH_FORMAT]["files"] == 2
    assert formats[PATCH_FORMAT]["loc"] == PATCH_LINES + 5
    assert formats["Unrecognized"]["files"] == 1
    assert formats["Unrecognized"]["loc"] == 1
    categories = {row["category"]: row for row in composition["categories"]}
    assert categories["unknown"]["loc"] == 1
    assert categories["configuration_data"]["files"] == 2
    assert composition["source_loc"] == 2
    assert composition["source_files"] == 1
    # All-file LOC still counts the maintained diff text, like documentation and config.
    assert composition["loc"] == 2 + PATCH_LINES + 5 + 1


def test_scan_lists_patch_files_outside_unrecognized_and_source_loc(tmp_path):
    root = tmp_path / "p"
    root.mkdir()
    _project(root)
    output = tmp_path / "out"
    write_scan(root, output, vulnerability_mode=None, include_package_licenses=False)
    with (output / "files.csv").open(encoding="utf-8", newline="") as handle:
        rows = {row["path"]: row for row in csv.DictReader(handle)}
    patch = rows["patches/chromium/expose_blocklist.patch"]
    assert patch["loc"] == str(PATCH_LINES)
    assert patch["file_format"] == PATCH_FORMAT
    assert patch["file_category"] == "configuration_data"
    assert patch["classification_basis"] == PATCH_BASIS
    assert rows["fix.diff"]["file_format"] == PATCH_FORMAT
    assert rows["odd.opaque"]["file_format"] == "Unrecognized"
    assert rows["src/app.py"]["file_category"] == "source_code"

    results = json.loads((output / "results.json").read_text(encoding="utf-8"))
    structure = results["project_structure"]
    assert structure["source_loc"] == 2
    unrecognized = [row for row in structure["languages"] if row["file_format"] == "Unrecognized"]
    assert [(row["files"], row["loc"]) for row in unrecognized] == [(1, 1)]
    listed = {row["path"]: row for row in results["files"]}
    assert listed["patches/chromium/expose_blocklist.patch"]["file_format"] == PATCH_FORMAT
    report = (output / "report.md").read_text(encoding="utf-8")
    # Diff text is maintained text, so the all-file line count keeps it (only source LOC drops it).
    assert "Nonblank physical lines (LOC): 2k" in report
