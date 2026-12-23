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
    # Go imports name packages, not files: listed, not measured at file level.
    assert signal["evidence"]["files"] == 1 and signal["evidence"]["import_edges"] == 0
    assert signal["evidence"]["languages_not_measured_at_file_level"] == {"Go": 1}
    assert signal["actions"] == []


def test_languages_without_import_extraction_are_not_assessed(tmp_path):
    _write(tmp_path, "lib/app.rb", "require_relative 'other'\n")
    _write(tmp_path, "lib/other.rb", "require_relative 'app'\n")
    section = analyze_ai_readiness(tmp_path, _items(tmp_path))
    signal = next(row for row in section["signals"] if row["id"] == "import_structure")
    assert signal["status"] == "not_assessed" and signal["points"] is None
    measurement = signal["measurement"]
    assert "No first-party production source in a language whose imports resolve" in measurement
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


# Review findings on 720a1257: false edges, deferred imports and package-level imports.


def test_stdlib_name_does_not_resolve_to_a_sibling_file(tmp_path):
    _write(tmp_path, "pyproject.toml", "[project]\nname = 'pkg'\n")
    _write(tmp_path, "src/pkg/__init__.py", "")
    _write(tmp_path, "src/pkg/renderers/__init__.py", "")
    _write(tmp_path, "src/pkg/renderers/html.py", "from pkg.renderers import report\n")
    _write(tmp_path, "src/pkg/renderers/report.py", "from html import escape\nimport json\n")
    _write(tmp_path, "src/pkg/renderers/json.py", "from pkg.renderers import report\n")
    evidence = _signal(tmp_path)["evidence"]
    assert evidence["import_edges"] == 2
    assert evidence["cycle_count"] == 0


def test_absolute_import_does_not_resolve_from_the_importing_folder(tmp_path):
    _write(tmp_path, "app/__init__.py", "")
    _write(tmp_path, "app/util.py", "import app.main\n")
    _write(tmp_path, "app/main.py", "import util\n")  # Python 3: not app/util.py
    evidence = _signal(tmp_path)["evidence"]
    assert evidence["import_edges"] == 1
    assert evidence["cycle_count"] == 0


def test_docstring_text_is_not_an_import(tmp_path):
    _write(tmp_path, "a.py", '"""Read the imports.\n\nimport b\nfrom b import c\n"""\nX = 1\n')
    _write(tmp_path, "b.py", "import a\n")
    evidence = _signal(tmp_path)["evidence"]
    assert evidence["import_edges"] == 1
    assert evidence["cycle_count"] == 0


def test_type_checking_import_does_not_close_a_cycle(tmp_path):
    _write(tmp_path, "a.py", "import b\n")
    _write(
        tmp_path,
        "b.py",
        "from typing import TYPE_CHECKING\nimport typing\n"
        "if TYPE_CHECKING:\n    import a\nif typing.TYPE_CHECKING:\n    from a import X\n",
    )
    signal = _signal(tmp_path)
    assert signal["evidence"]["import_edges"] == 1
    assert signal["evidence"]["cycle_count"] == 0
    assert signal["status"] == "met"


def test_function_level_import_does_not_close_a_cycle(tmp_path):
    _write(tmp_path, "a.py", "import b\n")
    _write(
        tmp_path,
        "b.py",
        "def late():\n    import a\n    return a\n\nclass K:\n    from a import X\n",
    )
    evidence = _signal(tmp_path)["evidence"]
    assert evidence["import_edges"] == 1
    assert evidence["cycle_count"] == 0


def test_real_module_level_python_cycle_has_an_existing_cut(tmp_path):
    _write(tmp_path, "pkg/__init__.py", "")
    _write(tmp_path, "pkg/a.py", "from . import b\n")
    _write(tmp_path, "pkg/b.py", "try:\n    from .c import thing\nexcept ImportError:\n    pass\n")
    _write(tmp_path, "pkg/c.py", "from pkg.a import name\n")
    signal = _signal(tmp_path)
    evidence = signal["evidence"]
    assert evidence["cycle_count"] == 1
    assert evidence["cycles"][0]["files"] == ["pkg/a.py", "pkg/b.py", "pkg/c.py"]
    real = {("pkg/a.py", "pkg/b.py"), ("pkg/b.py", "pkg/c.py"), ("pkg/c.py", "pkg/a.py")}
    cuts = evidence["cycles"][0]["cut"]
    assert len(cuts) == 1 and (cuts[0]["from"], cuts[0]["to"]) in real
    assert "deferred imports" in signal["measurement"]
    assert "heuristic" in signal["measurement"].lower()


def test_unparsable_python_file_is_counted_not_guessed(tmp_path):
    _write(tmp_path, "a.py", "import b\n")
    _write(tmp_path, "b.py", "import a\ndef broken(:\n")
    signal = _signal(tmp_path)
    assert signal["evidence"]["files_unparsed"] == 1
    assert signal["evidence"]["cycle_count"] == 0
    assert "could not be parsed" in signal["measurement"]


def test_js_type_only_imports_do_not_close_a_cycle(tmp_path):
    _write(tmp_path, "web/a.ts", "import { b } from './b';\nexport const a = b;\n")
    _write(
        tmp_path,
        "web/b.ts",
        "import type { A } from './a';\nimport { type A2 } from './a';\n"
        "export type { A3 } from './a';\nexport const b = () => import('./a');\n",
    )
    evidence = _signal(tmp_path)["evidence"]
    assert evidence["import_edges"] == 1
    assert evidence["cycle_count"] == 0


def test_real_js_cycle_is_detected(tmp_path):
    _write(tmp_path, "web/a.js", "import { b } from './b.js';\n")
    _write(tmp_path, "web/b.js", "const { a } = require('./a');\n")
    evidence = _signal(tmp_path)["evidence"]
    assert evidence["cycle_count"] == 1
    assert evidence["cycles"][0]["files"] == ["web/a.js", "web/b.js"]


def test_go_package_imports_make_no_false_hub(tmp_path):
    _write(tmp_path, "go.mod", "module ex.com/m\n")
    _write(tmp_path, "util/doc.go", "package util\n// Package util docs\n")
    _write(tmp_path, "util/helper.go", "package util\nfunc Helper(){}\n")
    for index in range(25):
        _write(
            tmp_path,
            f"c{index:02}.go",
            f'package main\nimport "ex.com/m/util"\nfunc f{index:02}(){{util.Helper()}}\n',
        )
    signal = _signal(tmp_path)
    assert signal["status"] == "not_assessed" and signal["points"] is None
    assert "doc.go" not in json.dumps(signal)
    assert "Not measured at file level" in signal["measurement"]
    assert "Go (27)" in signal["measurement"]


def test_csharp_namespace_usings_make_no_false_cycle(tmp_path):
    _write(tmp_path, "A/A1.cs", "namespace A;\nusing B;\nclass A1{B2 x;}\n")
    _write(tmp_path, "A/A2.cs", "namespace A;\nclass A2{}\n")
    _write(tmp_path, "B/B1.cs", "namespace B;\nusing A;\nclass B1{A2 y;}\n")
    _write(tmp_path, "B/B2.cs", "namespace B;\nclass B2{}\n")
    _write(tmp_path, "main.py", "x = 1\n")
    signal = _signal(tmp_path)
    evidence = signal["evidence"]
    assert evidence["cycle_count"] == 0 and evidence["import_edges"] == 0
    assert evidence["languages_not_measured_at_file_level"] == {"C#": 4}
    assert signal["actions"] == []


def test_java_single_type_imports_resolve_and_wildcards_do_not(tmp_path):
    _write(tmp_path, "src/a/Foo.java", "package a;\nimport b.*;\nclass Foo {}\n")
    _write(tmp_path, "src/a/Other.java", "package a;\nclass Other {}\n")
    _write(tmp_path, "src/b/Bar.java", "package b;\nimport a.Foo;\nclass Bar {}\n")
    evidence = _signal(tmp_path)["evidence"]
    assert evidence["import_edges"] == 1
    assert evidence["package_level_imports"] == 1
    assert evidence["cycle_count"] == 0


def test_a_namespace_folder_under_a_marker_is_not_a_source_root(tmp_path):
    # Second review of #144: src/p/plugins has no __init__.py but holds a regular
    # subpackage; rooting it made `import logging` hit the sibling logging.py.
    _write(tmp_path, "pyproject.toml", "[project]\nname = 'p'\n")
    _write(tmp_path, "src/p/__init__.py", "")
    _write(tmp_path, "src/p/plugins/contrib/__init__.py", "")
    _write(tmp_path, "src/p/plugins/x.py", "import logging\n")
    _write(tmp_path, "src/p/plugins/logging.py", "import p.plugins.x\n")
    evidence = _signal(tmp_path)["evidence"]
    assert evidence["cycle_count"] == 0
    assert evidence["import_edges"] == 1  # logging.py -> x.py is real


def test_a_lazy_require_inside_a_function_is_not_a_cycle(tmp_path):
    _write(tmp_path, "a.js", "const b = require('./b');\n")
    _write(tmp_path, "b.js", "function g() {\n  const a = require('./a');\n  return a;\n}\n")
    evidence = _signal(tmp_path)["evidence"]
    assert evidence["cycle_count"] == 0 and evidence["import_edges"] == 1


def test_top_level_require_cycle_is_still_found(tmp_path):
    _write(tmp_path, "a.js", "const b = require('./b');\n")
    _write(tmp_path, "b.js", "const a = require('./a');\n")
    assert _signal(tmp_path)["evidence"]["cycle_count"] == 1


def test_js_imports_in_comments_make_no_edge(tmp_path):
    _write(
        tmp_path,
        "a.js",
        "/*\nimport b from './b';\n*/\n// const c = require('./b');\nexport const a = 1;\n",
    )
    _write(tmp_path, "b.js", "import { a } from './a';\n")
    evidence = _signal(tmp_path)["evidence"]
    assert evidence["import_edges"] == 1 and evidence["cycle_count"] == 0


def test_scala_underscore_wildcard_is_package_level(tmp_path):
    _write(tmp_path, "src/a/A.scala", "package a\nimport b._\nclass A\n")
    _write(tmp_path, "src/b/B.scala", "package b\nclass B\n")
    evidence = _signal(tmp_path)["evidence"]
    assert evidence["package_level_imports"] == 1 and evidence["import_edges"] == 0
