"""AI readiness import-structure signal: cycles and fan-in/fan-out outliers on fixtures."""

from __future__ import annotations

import json
import random
from pathlib import Path

from codespyglass.analyzers.ai_readiness import analyze_ai_readiness
from codespyglass.analyzers.inventory import FileInventory, inventory_file
from codespyglass.discovery import discover_files
from codespyglass.scan import write_scan


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _items(root: Path) -> list[FileInventory]:
    return [inventory_file(entry.path, root) for entry in discover_files(root)]


def _signal(root: Path, items: list[FileInventory] | None = None) -> dict:
    section = analyze_ai_readiness(root, _items(root) if items is None else items)
    return next(row for row in section["signals"] if row["id"] == "import_structure")


def test_simple_cycle_is_counted_with_a_cut_suggestion(tmp_path):
    _write(tmp_path, "a.py", "import b\n")
    _write(tmp_path, "b.py", "import a\n")
    _write(tmp_path, "c.py", "import a\n")
    signal = _signal(tmp_path)
    evidence = signal["evidence"]
    assert evidence["import_edges"] == 3
    assert evidence["cycle_count"] == 1 and evidence["files_in_cycles"] == 2
    assert evidence["cycles"][0]["files"] == ["a.py", "b.py"]
    assert len(evidence["cycles"][0]["cut"]) == 1
    assert signal["status"] == "partial" and signal["points"] == 4.0
    assert signal["actions"][0].startswith("Break the import cycle among 2 files (a.py, b.py).")
    assert "1 import cycle(s) covering 2 file(s)" in signal["measurement"]


def test_self_imports_are_not_cycles(tmp_path):
    _write(tmp_path, "a.py", "import a\n")
    _write(tmp_path, "web/self.js", "import me from './self.js';\n")
    signal = _signal(tmp_path)
    assert signal["evidence"]["import_edges"] == 0
    assert signal["evidence"]["cycle_count"] == 0
    assert signal["status"] == "met"


def test_three_file_component_is_one_cycle(tmp_path):
    _write(tmp_path, "pkg/a.py", "from pkg import b\n")
    _write(tmp_path, "pkg/b.py", "from pkg import c\n")
    _write(tmp_path, "pkg/c.py", "from pkg import a\n")
    _write(tmp_path, "pkg/d.py", "from pkg import a\n")
    evidence = _signal(tmp_path)["evidence"]
    assert evidence["cycle_count"] == 1
    assert evidence["cycles"][0] == {
        "size": 3,
        "files": ["pkg/a.py", "pkg/b.py", "pkg/c.py"],
        "cut": evidence["cycles"][0]["cut"],
    }
    assert len(evidence["cycles"][0]["cut"]) == 1


def test_fan_in_hub_is_an_outlier_above_the_floor(tmp_path):
    _write(tmp_path, "hub.py", "VALUE = 1\n")
    for index in range(25):
        _write(tmp_path, f"user_{index:02}.py", "import hub\n")
    signal = _signal(tmp_path)
    evidence = signal["evidence"]
    assert evidence["fan_in_outliers"] == [{"path": "hub.py", "fan_in": 25}]
    assert evidence["fan_in_limit"] == 20 and evidence["fan_out_outliers"] == []
    assert evidence["cycle_count"] == 0
    # One outlier in 26 files is over 3%: the outlier share of the weight is lost.
    assert signal["status"] == "partial" and signal["points"] == 6.0
    assert "Split or narrow the most-imported files (fan-in): hub.py (25)." in signal["actions"]


def test_hub_below_the_floor_is_not_an_outlier(tmp_path):
    _write(tmp_path, "hub.py", "VALUE = 1\n")
    for index in range(10):
        _write(tmp_path, f"user_{index}.py", "import hub\n")
    signal = _signal(tmp_path)
    assert signal["evidence"]["fan_in_outliers"] == []
    assert signal["status"] == "met"


def test_files_without_imports_are_measured_clean(tmp_path):
    _write(tmp_path, "a.py", "x = 1\n")
    _write(tmp_path, "b.go", "package main\n")
    signal = _signal(tmp_path)
    assert signal["status"] == "met" and signal["points"] == 10
    assert signal["evidence"]["files"] == 2 and signal["evidence"]["import_edges"] == 0
    assert signal["actions"] == []


def test_languages_without_import_extraction_are_not_assessed(tmp_path):
    _write(tmp_path, "lib/app.rb", "require_relative 'other'\n")
    _write(tmp_path, "lib/other.rb", "require_relative 'app'\n")
    section = analyze_ai_readiness(tmp_path, _items(tmp_path))
    signal = next(row for row in section["signals"] if row["id"] == "import_structure")
    assert signal["status"] == "not_assessed" and signal["points"] is None
    measurement = signal["measurement"]
    assert "No first-party production source in a language with import extraction" in measurement
    assert "Ruby (2)" in measurement
    assert not any(row["signal"] == "import_structure" for row in section["improvements"])
    # Mixed repositories name the languages left out.
    _write(tmp_path, "main.py", "x = 1\n")
    mixed = _signal(tmp_path)
    assert mixed["status"] == "met"
    assert mixed["evidence"]["languages"] == ["Python"]
    assert mixed["evidence"]["languages_not_assessed"] == {"Ruby": 2}


def test_tests_and_vendored_files_do_not_close_cycles(tmp_path):
    _write(tmp_path, "app.py", "import tests.test_app\n")
    _write(tmp_path, "tests/test_app.py", "import app\n")
    _write(tmp_path, "tests/__init__.py", "")
    signal = _signal(tmp_path)
    assert signal["evidence"]["files"] == 1
    assert signal["evidence"]["cycle_count"] == 0


def test_large_cycle_is_found_iteratively_with_bounded_evidence(tmp_path):
    size = 3000  # deep enough to overflow a recursive Tarjan search
    for index in range(size):
        _write(tmp_path, f"chain/m{index:04}.py", f"from chain import m{(index + 1) % size:04}\n")
    for index in range(15):
        _write(tmp_path, f"pairs/p{index:02}a.py", f"from pairs import p{index:02}b\n")
        _write(tmp_path, f"pairs/p{index:02}b.py", f"from pairs import p{index:02}a\n")
    signal = _signal(tmp_path)
    evidence = signal["evidence"]
    assert evidence["cycle_count"] == 16
    assert evidence["files_in_cycles"] == size + 30
    assert len(evidence["cycles"]) == 10
    largest = evidence["cycles"][0]
    assert largest["size"] == size and len(largest["files"]) == 10
    assert largest["cut"] == []  # too large for the quadratic cut ordering
    cycle_actions = [action for action in signal["actions"] if action.startswith("Break")]
    assert len(cycle_actions) == 5
    assert ", …)." in cycle_actions[0]
    # Every file is in a cycle, but no file is a fan-in or fan-out outlier.
    assert signal["status"] == "partial" and signal["points"] == 4.0


def test_file_cap_is_reported(tmp_path, monkeypatch):
    from codespyglass.analyzers import ai_readiness

    monkeypatch.setattr(ai_readiness, "MAX_FILES", 5)
    for index in range(8):
        _write(tmp_path, f"m{index}.py", "x = 1\n")
    signal = _signal(tmp_path)
    assert signal["evidence"]["files"] == 5
    assert signal["evidence"]["files_truncated"] == 3
    assert "Only the first 5 files by path were read." in signal["measurement"]


def test_result_is_deterministic_across_input_order(tmp_path):
    _write(tmp_path, "a.py", "import b\nimport c\n")
    _write(tmp_path, "b.py", "import c\n")
    _write(tmp_path, "c.py", "import a\n")
    _write(tmp_path, "d.py", "import a\n")
    items = _items(tmp_path)
    first = _signal(tmp_path, items)
    shuffled = list(items)
    random.Random(7).shuffle(shuffled)
    assert _signal(tmp_path, shuffled) == first
    assert _signal(tmp_path, items) == first


def test_scan_reports_the_signal_without_source_text(tmp_path):
    root = tmp_path / "source"
    _write(root, "a.py", "import b  # SECRET_MARKER\n")
    _write(root, "b.py", "import a\n")
    output = tmp_path / "report"
    write_scan(root, output, report_sections=("ai-readiness",), vulnerability_mode=None)
    text = (output / "results.json").read_text()
    data = json.loads(text)
    signal = next(row for row in data["ai_readiness"]["signals"] if row["id"] == "import_structure")
    assert signal["evidence"]["cycle_count"] == 1
    assert not any("fan-out outliers" in item for item in data["ai_readiness"]["not_measured"])
    assert "SECRET_MARKER" not in text
    assert "Import cycles and hub files" in (output / "report.md").read_text()
