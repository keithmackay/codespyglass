"""Large-monorepo report size (#174): no duplicated per-callable metrics, capped tables."""

import json

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.languages.runner import analyze_source, summaries
from codespyglass.renderers.json import render_results
from codespyglass.renderers.markdown import MAX_REPORT_PROJECTS, render_report
from codespyglass.subprojects import Subproject, build_project_composition

PER_CALLABLE = (
    "complexity.cyclomatic.syntax",
    "complexity.function.physical_lines",
    "complexity.nesting.syntax",
)
SOURCE = (
    b"def small():\n    return 1\n\n\n"
    b"def branchy(a, b):\n    if a:\n        for x in b:\n            if x:\n"
    b"                return x\n    return None\n\n\n"
    b"def medium(a):\n    if a:\n        return 1\n    return 2\n"
)


def _saved(sources):
    items = [FileInventory(item.path, "Python", 10, 0, 10, 100) for item in sources]
    return json.loads(render_results("system", items, "scan", language_analysis=sources))


def test_saved_file_keeps_one_max_record_per_callable_metric():
    source = analyze_source("python", SOURCE, path="pkg/mod.py")
    assert source.functions is not None and len(source.functions) == 3
    in_memory = [value for value in source.metrics if value.metric_id in PER_CALLABLE]
    assert len(in_memory) == 9  # one per callable per metric, unchanged in memory

    payload = _saved([source])
    analysis = payload["language_analysis"]
    assert analysis["contract_version"] == "2.1"
    assert "functions list" in analysis["file_metrics_per_callable"]
    record = analysis["files"][0]
    assert record["per_callable_values"] == "functions"
    assert len(record["functions"]) == 3
    by_id: dict[str, list[dict]] = {}
    for metric in record["metrics"]:
        by_id.setdefault(metric["metric_id"], []).append(metric)
    worst = max(source.functions, key=lambda item: item.cyclomatic)
    expected = {
        "complexity.cyclomatic.syntax": worst.cyclomatic,
        "complexity.function.physical_lines": max(f.physical_lines for f in source.functions),
        "complexity.nesting.syntax": max(f.nesting for f in source.functions),
    }
    for metric_id, value in expected.items():
        assert len(by_id[metric_id]) == 1
        (metric,) = by_id[metric_id]
        assert metric["value"] == value
        assert metric["status"] == "completed"
        assert metric["aggregation"] == "max"
        assert metric["callables"] == 3
    assert by_id["complexity.cyclomatic.syntax"][0]["line"] == worst.line
    assert by_id["complexity.functions.count"] == [
        {
            "metric_id": "complexity.functions.count",
            "status": "completed",
            "value": 3,
            "unit": "count",
            "reason": None,
            "line": None,
        }
    ]
    # The pack summary is computed from the in-memory records and is unchanged.
    assert analysis["summary"] == json.loads(json.dumps(summaries([source])))


def test_tie_on_the_largest_value_names_the_first_callable():
    source = analyze_source(
        "python", b"def a():\n    return 1\n\n\ndef b():\n    return 2\n", path="t.py"
    )
    (metric,) = [
        item
        for item in _saved([source])["language_analysis"]["files"][0]["metrics"]
        if item["metric_id"] == "complexity.cyclomatic.syntax"
    ]
    assert metric["value"] == 1 and metric["line"] == 1 and metric["callables"] == 2


def test_file_without_callables_and_unparsed_file_are_written_unchanged():
    empty = analyze_source("python", b"X = 1\n", path="empty.py")
    broken = analyze_source("python", b"def broken(:\n", path="broken.py")
    assert broken.functions is None
    records = {row["path"]: row for row in _saved([empty, broken])["language_analysis"]["files"]}
    for source in (empty, broken):
        record = records[source.path]
        assert "aggregation" not in json.dumps(record["metrics"])
        assert len(record["metrics"]) == len(source.metrics)
    assert "per_callable_values" not in records["broken.py"]
    assert "per_callable_values" not in records["empty.py"]
    na = [m for m in records["empty.py"]["metrics"] if m["metric_id"] in PER_CALLABLE]
    assert {m["status"] for m in na} == {"not_applicable"}


def _monorepo(count):
    projects = [
        Subproject(f"p{index:02d}", f"pkg/p{index:02d}", f"Package {index:02d}", "manifest", False)
        for index in range(count)
    ]
    # Package 00 is the smallest, so it falls outside the largest-first composition cap.
    items = [
        FileInventory(f"pkg/p{index:02d}/main.py", "Python", 10 + index, 0, 10 + index, 100)
        for index in range(count)
    ]
    sources = [
        analyze_source("python", b"def f():\n    return 1\n", path=item.path) for item in items
    ]
    composition = build_project_composition(items, projects=projects, language_analysis=sources)
    for index, project in enumerate(composition["projects"]):
        level = 1 if project["path"] == "pkg/p00" else 4
        project["language_metrics"][0]["priority_assessments"] = [
            {
                "title": "Function branching",
                "level": level,
                "summary": f"Measured in package {index:02d}.",
                "action": "Review.",
            }
        ]
    return items, sources, composition


def test_markdown_caps_subproject_tables_and_keeps_the_most_urgent_project():
    count = MAX_REPORT_PROJECTS + 15
    items, sources, composition = _monorepo(count)
    report = render_report(
        "system", items, language_analysis=sources, project_structure=composition
    )
    headings = [
        line for line in report.splitlines() if line.endswith("language-specific priorities")
    ]
    assert len(headings) == MAX_REPORT_PROJECTS  # projects only; no overall assessments here
    # The only red-rated project is the smallest one, yet it leads the priorities.
    assert headings[0] == "#### Package 00: language-specific priorities"
    assert f"Showing {MAX_REPORT_PROJECTS} of {count} subprojects, largest first." in report
    assert (
        f"Showing {MAX_REPORT_PROJECTS} of {count} subprojects, with language-specific "
        "priorities, most urgent first." in report
    )
    assert "--report-layout subprojects" in report
    # Composition keeps the largest projects, so the smallest is left out there.
    assert "| Package 00 (`pkg/p00`) |" not in report
    assert f"| Package {count - 1:02d} (`pkg/p{count - 1:02d}`) |" in report
    # Every project stays in the saved data.
    payload = json.loads(
        render_results(
            "system", items, "scan", language_analysis=sources, project_structure=composition
        )
    )
    assert len(payload["project_structure"]["projects"]) == count


def test_markdown_lists_every_subproject_up_to_the_cap():
    items, sources, composition = _monorepo(MAX_REPORT_PROJECTS)
    report = render_report(
        "system", items, language_analysis=sources, project_structure=composition
    )
    assert "subprojects, largest first" not in report
    assert "most urgent first" not in report
    headings = [
        line for line in report.splitlines() if line.endswith("language-specific priorities")
    ]
    assert len(headings) == MAX_REPORT_PROJECTS
    assert "| Package 00 (`pkg/p00`) |" in report
