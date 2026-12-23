"""AI readiness test run time, read from JUnit XML reports in fixture repositories."""

from __future__ import annotations

import json
from pathlib import Path

from codespyglass.analyzers.ai_readiness import analyze_ai_readiness
from codespyglass.analyzers.inventory import FileInventory, inventory_file
from codespyglass.analyzers.test_run_time import format_duration, read_run_times
from codespyglass.discovery import discover_files
from codespyglass.scan import write_scan

SECRET_TEST_NAME = "test_rotates_token_hunter2"


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _items(root: Path) -> list[FileInventory]:
    return [
        inventory_file(entry.path, root)
        for entry in discover_files(root, include_hidden=True)
        if ".git" not in Path(entry.relative_path).parts
    ]


def _signal(root: Path) -> dict:
    result = analyze_ai_readiness(root, _items(root))
    return next(signal for signal in result["signals"] if signal["id"] == "test_run_time")


def _suite(seconds: float, name: str = SECRET_TEST_NAME) -> str:
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        f'<testsuites><testsuite name="pytest" tests="1" time="{seconds}">'
        f'<testcase classname="tests.test_app" name="{name}" time="{seconds}"/>'
        "</testsuite></testsuites>\n"
    )


def _repo(root: Path) -> None:
    _write(root, "src/app.py", "def run():\n    return 1\n")


def test_fast_junit_report_is_met_with_duration_and_source(tmp_path):
    _repo(tmp_path)
    _write(tmp_path, "reports/junit.xml", _suite(42.5))
    signal = _signal(tmp_path)
    assert signal["status"] == "met"
    assert signal["points"] == 5
    assert "42.5 s" in signal["measurement"]
    assert "reports/junit.xml" in signal["measurement"]
    assert "under 2 minutes is met" in signal["threshold"]
    assert signal["actions"] == []


def test_per_class_reports_in_one_folder_are_summed_and_slow_run_is_not_met(tmp_path):
    _repo(tmp_path)
    for index in range(4):
        _write(
            tmp_path,
            f"ci/test-reports/TEST-com.example.Case{index}.xml",
            f'<testsuite name="Case{index}" tests="1" time="200">'
            f'<testcase name="{SECRET_TEST_NAME}" time="200"/></testsuite>',
        )
    _write(tmp_path, "junit.xml", _suite(3))
    signal = _signal(tmp_path)
    assert signal["status"] == "not_met"
    assert signal["points"] == 0
    assert "13 min 20 s from 4 report(s) in ci/test-reports" in signal["measurement"]
    assert "and 1 more" in signal["measurement"]
    assert "1 other report folder(s) are faster" in signal["measurement"]
    assert any("Cut the test run in ci/test-reports" in a for a in signal["actions"])


def test_build_output_reports_are_not_in_the_inventory(tmp_path):
    _repo(tmp_path)
    _write(tmp_path, "build/test-results/test/TEST-a.xml", _suite(900))
    _write(tmp_path, "target/surefire-reports/TEST-b.xml", _suite(900))
    assert _signal(tmp_path)["status"] == "not_assessed"


def test_slow_run_in_report_folder_is_partial_with_action(tmp_path):
    _repo(tmp_path)
    _write(
        tmp_path, "test-results/a.xml", '<testsuite time="150"><testcase time="150"/></testsuite>'
    )
    _write(
        tmp_path,
        "test-results/b.xml",
        '<testsuite><testcase time="60"/><testcase time="30"/></testsuite>',
    )
    signal = _signal(tmp_path)
    assert signal["status"] == "partial"
    assert signal["points"] == 2.5
    assert "4 min 0 s" in signal["measurement"]
    assert "2 report(s) in test-results" in signal["measurement"]
    result = analyze_ai_readiness(tmp_path, _items(tmp_path))
    improvement = next(row for row in result["improvements"] if row["signal"] == "test_run_time")
    assert improvement["points_available"] == 2.5


def test_malformed_report_is_not_assessed_and_named(tmp_path):
    _repo(tmp_path)
    _write(tmp_path, "test-results/junit.xml", "<testsuites><testsuite time='1'>")
    signal = _signal(tmp_path)
    assert signal["status"] == "not_assessed"
    assert signal["points"] is None
    assert "1 report(s) could not be read" in signal["measurement"]
    assert "test-results/junit.xml" in signal["measurement"]


def test_entity_declarations_are_refused_without_expansion(tmp_path):
    _repo(tmp_path)
    _write(
        tmp_path,
        "junit.xml",
        '<?xml version="1.0"?><!DOCTYPE t [<!ENTITY a "aaaaaaaaaa">'
        '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>'
        '<testsuite time="1"><testcase name="&b;"/></testsuite>',
    )
    signal = _signal(tmp_path)
    assert signal["status"] == "not_assessed"
    assert "could not be read" in signal["measurement"]


def test_bad_time_values_and_other_xml_are_ignored(tmp_path):
    _repo(tmp_path)
    _write(tmp_path, "pom.xml", "<project/>")
    _write(
        tmp_path, "test-results/nan.xml", '<testsuite time="nan"><testcase time="-3"/></testsuite>'
    )
    _write(tmp_path, "junit-settings.xml", "<settings/>")
    signal = _signal(tmp_path)
    assert signal["status"] == "not_assessed"
    # A report folder file without times is unreadable; unrelated XML is not mentioned.
    assert "test-results/nan.xml" in signal["measurement"]
    assert "pom.xml" not in signal["measurement"]
    assert "1 report(s)" in signal["measurement"]


def test_no_report_is_not_assessed_and_not_estimated_from_test_counts(tmp_path):
    _repo(tmp_path)
    for index in range(5):
        _write(tmp_path, f"tests/test_{index}.py", "def test_run():\n    assert True\n")
    result = analyze_ai_readiness(tmp_path, _items(tmp_path))
    signal = next(signal for signal in result["signals"] if signal["id"] == "test_run_time")
    assert signal["status"] == "not_assessed"
    assert signal["measurement"] == "No readable JUnit XML test report was found in the repository."
    assert not any("run time" in entry.casefold() for entry in result["not_measured"])
    assert all(row["signal"] != "test_run_time" for row in result["improvements"])


def test_fixture_and_generated_reports_are_not_the_projects_run(tmp_path):
    _repo(tmp_path)
    _write(tmp_path, "tests/fixtures/junit.xml", _suite(900))
    _write(tmp_path, "vendor/lib/test-results/junit.xml", _suite(900))
    assert _signal(tmp_path)["status"] == "not_assessed"


def test_oversized_report_is_unreadable(tmp_path, monkeypatch):
    import codespyglass.analyzers.test_run_time as module

    monkeypatch.setattr(module, "MAX_REPORT_BYTES", 64)
    _repo(tmp_path)
    _write(tmp_path, "junit.xml", _suite(1))
    times = read_run_times(tmp_path, _items(tmp_path))
    assert times.unreadable == ["junit.xml"]
    assert not times.folders


def test_format_duration():
    assert format_duration(7.25) == "7.2 s"
    assert format_duration(125) == "2 min 5 s"
    assert format_duration(3725) == "1 h 2 min"


def test_scan_output_names_no_test_case(tmp_path):
    repo = tmp_path / "repo"
    _repo(repo)
    _write(repo, "reports/junit.xml", _suite(12))
    output = tmp_path / "out"
    write_scan(repo, output, report_sections=("ai-readiness",), vulnerability_mode=None)
    data = json.loads((output / "results.json").read_text())
    signal = next(s for s in data["ai_readiness"]["signals"] if s["id"] == "test_run_time")
    assert signal["status"] == "met"
    for path in output.rglob("*"):
        if path.is_file():
            assert SECRET_TEST_NAME not in path.read_text(errors="replace")


def test_test_configs_that_fail_to_parse_are_not_called_reports(tmp_path):
    _repo(tmp_path)
    _write(
        tmp_path,
        "src/test/resources/test-context.xml",
        '<?xml version="1.0"?><!DOCTYPE beans SYSTEM "spring-beans.dtd"><beans/>',
    )
    _write(tmp_path, "src/main/resources/pytest-config.xml", "<config>")
    _write(tmp_path, "surefire-reports/testng-results.xml", "<testng-results/>")
    times = read_run_times(tmp_path, _items(tmp_path))
    assert times.unreadable == []
    signal = _signal(tmp_path)
    assert signal["measurement"] == "No readable JUnit XML test report was found in the repository."


def test_namespaced_cases_are_timed_and_decimal_commas_are_not_guessed(tmp_path):
    _repo(tmp_path)
    _write(
        tmp_path,
        "test-results/ns.xml",
        '<testsuite xmlns="urn:x"><testcase time="4"/><testcase time="5"/></testsuite>',
    )
    _write(tmp_path, "junit.xml", '<testsuite time="1,5"><testcase time="1,5"/></testsuite>')
    times = read_run_times(tmp_path, _items(tmp_path))
    assert times.folders == {"test-results": 9.0}
    assert times.unreadable == ["junit.xml"]


def test_utf16_report_is_refused_before_parsing(tmp_path):
    from codespyglass.analyzers.test_run_time import report_seconds

    path = tmp_path / "junit.xml"
    path.write_bytes(
        '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE t [<!ENTITY a "x">]>'
        '<testsuite time="7"><testcase name="&a;"/></testsuite>'.encode("utf-16")
    )
    try:
        report_seconds(path)
    except ValueError as error:
        assert "UTF-8" in str(error)
    else:
        raise AssertionError("UTF-16 report was parsed")
