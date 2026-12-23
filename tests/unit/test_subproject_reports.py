import json

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.languages.runner import analyze_source
from codespyglass.renderers.json import render_results
from codespyglass.renderers.markdown import render_report
from codespyglass.subprojects import Subproject, build_project_composition


def _fixture():
    items = [
        FileInventory("api/main.py", "Python", 20, 0, 20, 100),
        FileInventory("web/main.ts", "TypeScript", 80, 0, 80, 200),
    ]
    source = analyze_source("python", b"def f():\n    return 1\n", path="api/main.py")
    projects = [
        Subproject("api", "api", "API", "git_marker", True),
        Subproject("web", "web", "Web", "manifest_directory", False),
    ]
    composition = build_project_composition(items, projects=projects, language_analysis=[source])
    composition["language_metrics"][0]["priority_assessments"] = [
        {
            "title": "Function branching",
            "level": 5,
            "summary": "All decision scores are below the rule limit.",
            "action": "Keep checks running.",
        }
    ]
    activity = {
        "display_mode": "aggregate",
        "status": "partial",
        "since": None,
        "until": None,
        "aggregate": {
            "commit_records": 3,
            "repositories_measured": 1,
            "repositories_total": 2,
            "basis": "Shared histories may be counted more than once.",
        },
        "repositories": [
            {
                "path": "api",
                "status": "completed",
                "commits": 3,
                "author_accounts": 2,
                "last_commit_at": "2026-11-30T00:00:00Z",
            },
            {
                "path": "web",
                "status": "skipped",
                "commits": None,
                "reason": "No local Git history.",
            },
        ],
        "limitations": ["Read-only Git observations."],
    }
    return items, source, composition, activity


def test_json_carries_complete_project_and_language_breakdowns_with_activity():
    items, source, composition, activity = _fixture()
    payload = json.loads(
        render_results(
            "system",
            items,
            "scan",
            language_analysis=[source],
            project_structure=composition,
            repository_activity=activity,
        )
    )
    assert payload["project_structure_contract_version"] == "1.0"
    assert payload["project_structure"] == composition
    assert payload["repository_activity"] == activity
    assert payload["project_structure"]["projects"][0]["languages"][0]["percentage"] == 100.0
    assert (
        payload["project_structure"]["projects"][0]["languages"][0]["percentage_of_system"] == 20.0
    )
    assert sum(row["loc"] for row in payload["project_structure"]["projects"]) == 100
    assert payload["language_analysis"]["files"][0]["path"] == "api/main.py"
    assert "priority_assessments" in payload


def test_markdown_follows_three_part_story_and_explains_percentage_and_activity_scope():
    items, source, composition, activity = _fixture()
    report = render_report(
        "system",
        items,
        language_analysis=[source],
        project_structure=composition,
        repository_activity=activity,
    )
    assert (
        report.index("## 1. Composition")
        < report.index("## 2. Analysis")
        < report.index("## 3. What is missing")
    )
    assert report.index("## 3. What is missing") < report.index(
        "## Supporting metric definitions and evidence"
    )
    assert "| Web (`web`) | TypeScript | 1 | &lt;1k | 100.00% | 80.00% |" in report
    assert "| API (`api`) | Python | 1 | &lt;1k | 100.00% | 20.00% |" in report
    assert "| API | Python | 1/1 | 1 | 1 | 2 | 0 | 0 |" in report
    assert "Overall: language-specific priorities" in report
    assert "Dark green — Best practice" in report
    assert "Combined observed repository-commit records: 3" in report
    assert "Shared histories may be counted more than once." in report
    assert "No local Git history." in report
    assert "Nonblank physical lines across all inventoried text files" in report


def test_direct_renderers_build_composition_and_escape_supplied_project_labels():
    items = [FileInventory("one/main.py", "Python", 12, 0, 12, 100)]
    payload = json.loads(render_results("system", items, "scan"))
    assert payload["project_structure"]["loc"] == 12
    assert payload["repository_activity"] is None
    assert payload["project_structure"]["languages"][0]["percentage_of_system"] == 100.0
    structure = build_project_composition(
        items, projects=[Subproject("one", "one", "<script>|app", "manifest_directory", False)]
    )
    report = render_report("system", items, project_structure=structure, priority_assessments=[])
    assert "<script>" not in report
    assert "&lt;script&gt;\\|app" in report
    assert "## 3. What is missing" in report
