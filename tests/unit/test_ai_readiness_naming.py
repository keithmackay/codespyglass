"""AI readiness naming signal: duplicate basenames and mixed file-naming conventions."""

from __future__ import annotations

import json

from codespyglass.analyzers.ai_readiness import analyze_ai_readiness
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.naming_consistency import convention, is_conventional, summarize

SECRET = "TOPSECRET_LITERAL_9f2"


def _item(path: str, language: str = "Python") -> FileInventory:
    return FileInventory(
        path=path, language=language, loc=1, blank_lines=0, total_lines=1, bytes=40
    )


def _naming(tmp_path, items):
    section = analyze_ai_readiness(tmp_path, items)
    return next(signal for signal in section["signals"] if signal["id"] == "naming"), section


def test_distinct_names_in_one_convention_meet_the_target(tmp_path):
    items = [_item(f"src/app/part_{index}_view.py") for index in range(20)]
    signal, section = _naming(tmp_path, items)
    assert signal["status"] == "met"
    assert signal["points"] == signal["weight"] == 5
    assert "0 of 20" in signal["measurement"]
    assert signal["actions"] == []
    assert not any("Naming" in entry for entry in section["not_measured"])


def test_heavy_duplication_is_ranked_and_named(tmp_path):
    items = [_item(f"src/mod{index}/utils.py") for index in range(6)]
    items += [_item(f"src/mod{index}/helpers.py") for index in range(4)]
    items += [_item(f"src/mod{index}/schemas.py") for index in range(2)]  # two is not many
    items += [_item(f"src/app/unique_{index}.py") for index in range(10)]
    signal, section = _naming(tmp_path, items)
    assert signal["status"] == "partial"  # duplication fails; one convention throughout
    assert "10 of 22" in signal["measurement"]
    assert "utils.py (6), helpers.py (4)" in signal["measurement"]
    assert "schemas.py" not in signal["measurement"]
    action = next(row for row in section["improvements"] if row["signal"] == "naming")
    assert "utils.py, helpers.py" in action["action"]


def test_conventional_names_are_exempt(tmp_path):
    items = [_item(f"src/pkg{index}/__init__.py") for index in range(10)]
    items += [_item(f"web/c{index}/index.ts", "TypeScript") for index in range(10)]
    items += [_item(f"crates/c{index}/src/mod.rs", "Rust") for index in range(5)]
    items += [_item(f"src/pkg{index}/core_logic.py") for index in range(2)]
    signal, _ = _naming(tmp_path, items)
    assert "0 of 2" in signal["measurement"]
    assert "25 conventionally named file(s) exempt" in signal["measurement"]
    assert signal["status"] == "met"


def test_mixed_conventions_within_a_language_are_flagged(tmp_path):
    items = [_item(f"src/app/snake_name_{index}.py") for index in range(6)]
    items += [_item(f"src/app/kebab-name-{index}.py") for index in range(3)]
    items += [_item(f"src/app/camelName{index}.py") for index in range(3)]
    signal, section = _naming(tmp_path, items)
    assert signal["status"] == "partial"
    assert "50.0% of 12 file name(s)" in signal["measurement"]
    assert "Python: 6 of 12 not snake_case" in signal["measurement"]
    assert any("Python (snake_case)" in row["action"] for row in section["improvements"])


def test_each_language_is_judged_against_its_own_convention(tmp_path):
    items = [_item(f"src/app/snake_name_{index}.py") for index in range(12)]
    items += [
        _item(f"web/src/{name}{index}.tsx", "TypeScript")
        for index in range(6)
        for name in ("UserCard", "useThing")
    ]
    signal, _ = _naming(tmp_path, items)
    assert signal["status"] == "met"
    assert "0.0% of 24 file name(s)" in signal["measurement"]


def test_small_languages_skip_the_convention_check(tmp_path):
    items = [_item("src/a_b.py"), _item("src/c-d.py"), _item("src/eF.py")]
    signal, _ = _naming(tmp_path, items)
    assert signal["status"] == "met"
    assert "convention mix was not judged" in signal["measurement"]


def test_generated_and_vendored_files_do_not_count(tmp_path):
    items = [_item(f"vendor/lib{index}/utils.py") for index in range(5)]
    items += [_item(f"node_modules/p{index}/utils.js", "JavaScript") for index in range(5)]
    items += [_item("src/app/core_logic.py")]
    signal, _ = _naming(tmp_path, items)
    assert "0 of 1" in signal["measurement"]


def test_no_source_is_not_assessed(tmp_path):
    signal, _ = _naming(tmp_path, [])
    assert signal["status"] == "not_assessed"
    assert signal["points"] is None


def test_no_file_contents_reach_the_result(tmp_path):
    for index in range(4):
        path = tmp_path / f"src/m{index}/utils.py"
        path.parent.mkdir(parents=True)
        path.write_text(f"VALUE = '{SECRET}'\n")
    items = [_item(f"src/m{index}/utils.py") for index in range(4)]
    _, section = _naming(tmp_path, items)
    assert SECRET not in json.dumps(section)


def test_helpers():
    assert convention("test_snake_case") == "snake_case"
    assert convention("user_test") is None  # one word once the test suffix is dropped
    assert convention("kebab-case") == "kebab-case"
    assert convention("UserCard") == convention("useThing") == "camelCase/PascalCase"
    assert convention("plain") is None
    assert is_conventional("pkg/__init__.py") and is_conventional("web/Index.tsx")
    assert not is_conventional("pkg/utils.py")
    summary = summarize([("a/x.py", "Python")] * 3)
    assert summary.duplicates == [("x.py", 3)]


def test_django_apps_are_not_flagged_for_required_module_names(tmp_path):
    items = []
    for app in ("billing", "accounts", "orders", "shipping", "catalog", "reports"):
        for name in ("models", "views", "urls", "apps", "admin", "tests", "__init__"):
            items.append(_item(f"{app}/{name}.py"))
        items.append(_item(f"{app}/migrations/0001_initial.py"))
        items.append(_item(f"{app}/{app}_rules.py"))
    signal, section = _naming(tmp_path, items)
    assert signal["status"] == "met"
    assert "0 of 6" in signal["measurement"]
    assert not any(row["signal"] == "naming" for row in section["improvements"])


def test_next_routes_are_not_flagged_for_required_file_names(tmp_path):
    items = []
    for route in range(10):
        for name in ("page", "layout", "loading", "error", "not-found"):
            items.append(_item(f"app/r{route}/{name}.tsx", "TypeScript"))
        items.append(_item(f"components/r{route}/RouteCard{route}.tsx", "TypeScript"))
    signal, _ = _naming(tmp_path, items)
    assert signal["status"] == "met"
    assert "0.0% of 10 file name(s)" in signal["measurement"]


def test_only_exempt_files_explain_why_the_row_is_not_assessed(tmp_path):
    signal, _ = _naming(tmp_path, [_item(f"pkg{index}/__init__.py") for index in range(3)])
    assert signal["status"] == "not_assessed"
    assert "Only conventionally named source files" in signal["measurement"]
