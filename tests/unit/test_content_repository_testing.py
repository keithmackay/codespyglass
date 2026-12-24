"""#160: content repositories are not graded D on Testing for having no test suite."""

import json

import pytest

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.insights.brief import build_brief
from codespyglass.models import AnalyzerStatus, Evidence, Finding
from codespyglass.priorities import build_priority_assessments
from codespyglass.scan import write_scan

DISCOVERY = [AnalyzerStatus("tests_docs_discovery", "completed")]


def _file(path, loc):
    return FileInventory(path, "", loc, 0, loc, loc * 10)


def _testing(items, findings=()):
    rows = build_priority_assessments(items=items, findings=findings, analyzers=DISCOVERY)
    return next(row for row in rows if row.metric_id == "testing.coverage_evidence")


def _write_lines(path, count, line):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(line.format(index) + "\n" for index in range(count)), "utf-8")


def _scan(tmp_path, *, source_lines):
    project = tmp_path / "project"
    _write_lines(project / "README.md", 200, "Roadmap step {}.")
    for chapter in range(10):
        _write_lines(project / "docs" / f"chapter-{chapter}.md", 1000, "- Learn topic {}")
    _write_lines(project / "scripts" / "build.js", source_lines, "const value{0} = {0};")
    output = tmp_path / "output"
    write_scan(project, output, vulnerability_mode=None, include_package_licenses=False,
               analysis_profile="minimal")  # fmt: skip
    results = json.loads((output / "results.json").read_text("utf-8"))
    return results, output


def _area(results, area_id):
    return next(area for area in results["insights"]["brief"]["areas"] if area["id"] == area_id)


def test_documentation_repository_scan_marks_testing_not_applicable_with_its_reason(tmp_path):
    results, output = _scan(tmp_path, source_lines=40)
    row = next(
        row
        for row in results["priority_assessments"]
        if row["metric_id"] == "testing.coverage_evidence"
    )
    assert row["level"] is None and row["target_level"] is None
    assert row["not_applicable_reason"].startswith("Content repository: documentation is 99.")
    assert "40 lines" in row["not_applicable_reason"]
    testing = _area(results, "testing")
    assert testing["grade"] is None and testing["to_reach_a"] is None
    assert testing["headline"] == row["not_applicable_reason"]
    brief = results["insights"]["brief"]
    assert all(action["area"] != "testing" for action in brief["actions"])
    assert not any("Test coverage evidence" in item for item in brief["unmeasured"])
    assert "Areas that do not apply" in brief["overall"]["basis"]
    path = brief["overall"]["to_reach_a"]
    if path is not None:
        assert "Testing" not in path["unmeasured_areas"]
        assert path["not_applicable_areas"] == ["Testing"]
    report = (output / "report.md").read_text("utf-8")
    assert "| Testing | N/A | Content repository:" in report
    # Review of #160: the other report.md sections agree with the scorecard.
    assert ") | Not applicable | Content repository:" in report
    assert "**Priority: Not applicable.** Content repository:" in report
    missing = report[report.index("## 3. What is missing") :]
    missing = missing[: missing.index("\n## ", 1)]
    assert "Test coverage evidence" not in missing
    html = (output / "report.html").read_text("utf-8")
    assert 'aria-label="Testing: not applicable">N/A</span>' in html


def test_code_repository_without_tests_is_still_graded_d_despite_heavy_docs(tmp_path):
    results, _ = _scan(tmp_path, source_lines=1500)
    row = next(
        row
        for row in results["priority_assessments"]
        if row["metric_id"] == "testing.coverage_evidence"
    )
    assert row["level"] == 2 and row["not_applicable_reason"] is None
    assert _area(results, "testing")["grade"] == "D"


@pytest.mark.parametrize(
    ("docs", "source", "other", "applicable"),
    [
        (9000, 999, 0, False),  # 90.0% documentation, just under the source bound
        (9000, 1000, 0, True),  # at the source bound: graded
        (8990, 500, 510, True),  # 89.9% documentation: graded
        (9000, 500, 500, False),  # exactly 90% documentation
    ],
)
def test_content_boundary_needs_both_measured_bounds(docs, source, other, applicable):
    items = [_file("docs/guide.md", docs), _file("src/app.py", source)]
    if other:
        items.append(_file("data/table.csv", other))
    row = _testing(items)
    assert (row.level == 2) is applicable
    assert (row.not_applicable_reason is None) is applicable


def test_any_test_or_coverage_evidence_keeps_a_content_repository_graded():
    items = [_file("docs/guide.md", 9000), _file("src/app.py", 50)]
    tests = Finding("TESTS-DISCOVERED-001", "testing", "Tests detected", "s",
                    evidence=[Evidence("test_path", "tests/test_app.py", None)])  # fmt: skip
    assert _testing(items, [tests]).level == 3
    coverage = Finding("COVERAGE-ARTIFACT-001", "testing", "Coverage", "s",
                       evidence=[Evidence("coverage", "coverage.xml", "unreadable")])  # fmt: skip
    row = _testing(items, [coverage])
    assert row.not_applicable_reason is None


def _priority(metric_id, level, **extra):
    return {"metric_id": metric_id, "level": level, "kind": "product", "title": metric_id,
            "summary": "s", "action": "a", **extra}  # fmt: skip


TEST_SHARE = {"aggregate": {"test_discipline": {"source_commits": 1646, "share": 0.01}}}


def test_overall_grade_leaves_a_not_applicable_testing_area_out():
    graded = [_priority("documentation.entry_points", 4), _priority("delivery.ci_evidence", 4)]
    na = _priority("testing.coverage_evidence", None, not_applicable_reason="Content repository.")
    with_na = build_brief([*graded, na], delivery=TEST_SHARE)
    without = build_brief(graded)
    assert with_na["overall"]["grade"] == without["overall"]["grade"] == "B"
    assert with_na["overall"]["areas_graded"] == without["overall"]["areas_graded"]
    titles = [risk["title"] for risk in with_na["risks"]]
    assert "Code changes rarely come with tests" not in titles
    testing = next(area for area in with_na["areas"] if area["id"] == "testing")
    assert testing["not_applicable_reason"] == "Content repository."
    # The same commit-share heuristic still grades Testing when the metric applies.
    applicable = build_brief(
        [*graded, _priority("testing.coverage_evidence", 2)], delivery=TEST_SHARE
    )
    assert next(a for a in applicable["areas"] if a["id"] == "testing")["grade"] == "D"
    assert applicable["overall"]["grade"] == "C"


@pytest.mark.parametrize("status", ["partial", "failed", "skipped"])
def test_incomplete_test_discovery_never_makes_testing_not_applicable(status):
    items = [_file("README.md", 50_000), _file("tool.py", 10)]
    rows = build_priority_assessments(
        items=items, findings=(), analyzers=[AnalyzerStatus("tests_docs_discovery", status)]
    )
    row = next(row for row in rows if row.metric_id == "testing.coverage_evidence")
    assert row.not_applicable_reason is None


def test_agent_bundle_labels_not_applicable():
    from codespyglass.agent_bundle import _priority_entry

    item = {
        "metric_id": "testing.coverage_evidence",
        "title": "Test coverage evidence",
        "kind": "measured",
        "level": None,
        "summary": "Content repository: documentation is 99% of lines.",
        "not_applicable_reason": "Content repository: documentation is 99% of lines.",
    }
    entry = _priority_entry(item, 3)
    assert entry["level_label"] == "Not applicable"
    assert entry["not_applicable_reason"].startswith("Content repository")
    del item["not_applicable_reason"]
    assert _priority_entry(item, 3)["level_label"] == "Needs evidence"
