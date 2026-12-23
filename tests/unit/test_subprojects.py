from dataclasses import asdict

import pytest

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.languages.runner import analyze_source
from codespyglass.subprojects import (
    Subproject,
    build_project_composition,
    discover_subprojects,
    project_for_path,
)


def _file(path, language="Python", loc=10, binary=False):
    return FileInventory(path, language, loc, 0, loc, 100, binary)


def _write(root, path, content=""):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    return target


def test_nested_git_detection_includes_markers_but_not_ignored_or_excluded_folders(tmp_path):
    (tmp_path / "a/.git").mkdir(parents=True)
    _write(tmp_path, "b/.git", "gitdir: /outside/worktree/metadata")
    (tmp_path / "node_modules/tool/.git").mkdir(parents=True)
    (tmp_path / "excluded/.git").mkdir(parents=True)
    (tmp_path / ".hidden/.git").mkdir(parents=True)
    outside = tmp_path.parent / (tmp_path.name + "-outside")
    (outside / ".git").mkdir(parents=True)
    (tmp_path / "linked").symlink_to(outside, target_is_directory=True)
    _write(tmp_path, "a/src/package.json", "{}")

    result = discover_subprojects(tmp_path, excludes=("excluded",))

    assert result.status == "completed"
    assert not result.root_is_git
    assert [item.path for item in result.projects] == ["a", "b"]
    assert all(item.is_git_repository for item in result.projects)
    assert all(item.detection == "git_marker" for item in result.projects)
    assert "/outside/" not in str(asdict(result))
    assert [
        item.path
        for item in discover_subprojects(
            tmp_path, include_hidden=True, excludes=("excluded",)
        ).projects
    ] == [".hidden", "a", "b"]


def test_manifest_boundaries_are_topmost_and_do_not_split_each_csproj(tmp_path):
    _write(tmp_path, "billing/Billing.sln")
    _write(tmp_path, "billing/src/Core/Core.csproj")
    _write(tmp_path, "billing/src/Api/Api.csproj")
    _write(tmp_path, "web/package.json", "{}")
    _write(tmp_path, "web/examples/demo/package.json", "{}")

    result = discover_subprojects(tmp_path)

    assert [item.path for item in result.projects] == ["billing", "web"]
    assert all(not item.is_git_repository for item in result.projects)
    assert all(item.detection == "manifest_directory" for item in result.projects)


def test_monorepo_manifest_scopes_and_nested_git_assign_to_deepest_boundary(tmp_path):
    (tmp_path / ".git").mkdir()
    _write(tmp_path, "package.json", "{}")
    _write(tmp_path, "apps/api/pyproject.toml")
    _write(tmp_path, "apps/web/package.json", "{}")
    (tmp_path / "plugins/.git").mkdir(parents=True)
    (tmp_path / "plugins/external/.git").mkdir(parents=True)

    result = discover_subprojects(tmp_path)
    by_path = {project.path: project for project in result.projects}
    assert result.root_is_git
    assert set(by_path) == {"apps/api", "apps/web", "plugins", "plugins/external"}
    assert (
        project_for_path("plugins/external/index.py", result.projects)
        == by_path["plugins/external"].id
    )
    assert project_for_path("plugins/local.py", result.projects) == by_path["plugins"].id
    assert project_for_path("plugins-other.py", result.projects) == "root"
    assert project_for_path("../plugins/local.py", result.projects) == "root"
    assert project_for_path("/plugins/local.py", result.projects) == "root"


def test_manifest_example_in_a_single_root_project_is_not_an_application(tmp_path):
    (tmp_path / ".git").mkdir()
    _write(tmp_path, "pyproject.toml")
    _write(tmp_path, "examples/demo/package.json", "{}")
    assert discover_subprojects(tmp_path).projects == []


def test_test_example_and_script_manifests_are_not_nested_projects(tmp_path):
    (tmp_path / ".git").mkdir()
    _write(tmp_path, "package.json", "{}")
    _write(tmp_path, "tests/fixtures/app/package.json", "{}")
    _write(tmp_path, "website/public/examples/demo/package.json", "{}")
    _write(tmp_path, "scripts/release/package.json", "{}")
    _write(tmp_path, "tools/scripts/lint/package.json", "{}")
    _write(tmp_path, "e2e/package.json", "{}")
    assert discover_subprojects(tmp_path).projects == []

    _write(tmp_path, "apps/web/package.json", "{}")
    _write(tmp_path, "packages/testing/package.json", "{}")
    _write(tmp_path, "packages/testing/tests/helper/package.json", "{}")
    (tmp_path / "examples/vendored-repo/.git").mkdir(parents=True)
    result = discover_subprojects(tmp_path)
    assert [item.path for item in result.projects] == [
        "apps/web",
        "examples/vendored-repo",
        "packages/testing",
    ]


def test_discovery_limits_are_explicit_and_output_exclusion_does_not_hide_ancestors(tmp_path):
    _write(tmp_path, "company/app/package.json", "{}")
    (tmp_path / "company/output/.git").mkdir(parents=True)
    result = discover_subprojects(tmp_path, exclude_paths=(tmp_path / "company/output",))
    assert [item.path for item in result.projects] == ["company/app"]

    bounded = discover_subprojects(tmp_path, max_depth=1)
    assert bounded.status == "partial"
    assert "maximum depth" in bounded.limitations[0]
    assert discover_subprojects(tmp_path, max_directories=1).status == "partial"


@pytest.mark.parametrize("limits", [{"max_depth": 0}, {"max_directories": 0}])
def test_discovery_rejects_invalid_bounds(tmp_path, limits):
    with pytest.raises(ValueError, match="positive"):
        discover_subprojects(tmp_path, **limits)


def test_language_and_project_totals_reconcile_without_double_counting():
    projects = [
        Subproject("a", "a", "App A", "git_marker", True),
        Subproject("b", "a/b", "App B", "git_marker", True),
    ]
    items = [
        _file("README.md", "unknown", 10),
        _file("a/app.py", loc=30),
        _file("a/b/app.ts", "TypeScript", 50),
        _file("a/b/logo.png", "unknown", 0, True),
        _file("a/b/schema.sql", "SQL", 10),
    ]
    report = build_project_composition(items, projects=projects)
    assert report["files"] == 5
    assert report["loc"] == 100
    assert sum(project["files"] for project in report["projects"]) == 5
    assert sum(project["loc"] for project in report["projects"]) == 100
    assert sum(row["loc"] for row in report["languages"]) == 100
    by_project = {row["id"]: row for row in report["projects"]}
    assert by_project["root"]["percentage_of_system"] == 10.0
    assert by_project["a"]["percentage_of_system"] == 30.0
    assert by_project["b"]["percentage_of_system"] == 60.0
    typescript = next(
        row for row in by_project["b"]["languages"] if row["language"] == "TypeScript"
    )
    assert typescript["percentage"] == 83.33
    assert typescript["percentage_of_system"] == 50.0
    assert by_project["root"]["name"] == "Shared / root files"


def test_root_row_is_only_included_if_needed_and_empty_totals_are_zero():
    project = Subproject("app", "app", "App", "git_marker", True)
    report = build_project_composition([_file("app/index.py", loc=0)], projects=[project])
    assert [row["id"] for row in report["projects"]] == ["app"]
    assert report["languages"][0]["percentage"] == 0.0
    assert report["projects"][0]["percentage_of_system"] == 0.0
    empty = build_project_composition([])
    assert empty["files"] == empty["loc"] == 0
    assert empty["projects"][0]["id"] == "root"
    assert empty["language_metrics"] == []


def test_language_metrics_keep_generated_raw_counts_separate_and_preserve_na():
    project = analyze_source(
        "python", b"def f(a):\n    if a:\n        return 1\n    return 0\n", ".py", "src/a.py"
    )
    generated = analyze_source("python", b"def g():\n    return 1\n", ".py", "generated/g_pb2.py")
    sql = analyze_source("sql", b"SELECT 1;", ".sql", "db/schema.sql", dialect="tsql")
    items = [_file(project.path), _file(generated.path), _file(sql.path, "SQL")]
    report = build_project_composition(items, language_analysis=[project, generated, sql])
    metrics = {row["language"]: row for row in report["language_metrics"]}
    assert metrics["python"]["files_total"] == 2
    assert metrics["python"]["project_files_total"] == 1
    assert metrics["python"]["generated_vendor_unknown_files_excluded"] == 1
    assert metrics["python"]["project_functions"] == 1
    assert metrics["python"]["branching_max"] == 2
    assert metrics["python"]["functions_above_branching_limit"] == 0
    assert metrics["python"]["function_length_max"] == 4
    assert metrics["python"]["project_security_candidates"] == 0
    sql_metrics = {row["metric_id"]: row for row in metrics["sql"]["project_metrics"]}
    assert sql_metrics["complexity.cyclomatic.syntax"]["status"] == "not_applicable"
    assert sql_metrics["complexity.cyclomatic.syntax"]["value"] is None
    assert metrics["sql"]["branching_max"] is None
    assert metrics["sql"]["functions_above_length_limit"] is None
    assert sql_metrics["sql.statements.count"]["value"] == 1


def test_partial_measurement_does_not_become_zero_or_green():
    from codespyglass.languages.runner import SourceAnalysis

    partial = SourceAnalysis("bad.ts", "typescript", "partial", "Tree-sitter", "1", None, None)
    result = build_project_composition([_file("bad.ts", "TypeScript")], language_analysis=[partial])
    language = result["language_metrics"][0]
    assert language["project_files_total"] == 1
    assert language["project_files_completed"] == 0
    assert language["project_status"] == "partial"
    assert language["branching_max"] is None
    assert language["functions_above_branching_limit"] is None
    assert language["project_security_candidates"] is None


def test_purpose_categories_and_format_rows_partition_every_nested_scope():
    items = [
        _file("README.md", "unknown", 10),
        _file("api/main.py", "Python", 20),
        _file("api/settings.json", "unknown", 30),
        _file("api/package-lock.json", "unknown", 40),
        _file("api/obj/project.assets.json", "unknown", 50),
        _file("api/web/index.html", "unknown", 60),
        _file("api/web/style.css", "unknown", 70),
        _file("api/web/logo.png", "unknown", 0, True),
        _file("api/web/custom.opaque", "unknown", 5),
    ]
    projects = [
        Subproject("api", "api", "API", "git_marker", True),
        Subproject("web", "api/web", "Web", "git_marker", True),
    ]
    composition = build_project_composition(items, projects=projects)
    assert composition["source_loc"] == 150
    assert composition["source_files"] == 3
    assert composition["category_classifier"]["version"] == "1.2"
    assert {row["language"] for row in composition["languages"]} == {
        "Python",
        "JSON",
        "Markdown",
        "HTML",
        "CSS",
        "PNG image",
        "Unrecognized",
    }
    assert sum(row["loc"] for row in composition["categories"]) == composition["loc"]
    assert sum(row["source_loc"] for row in composition["projects"]) == composition["source_loc"]
    for scope in composition["projects"]:
        assert sum(row["files"] for row in scope["categories"]) == scope["files"]
        assert sum(row["loc"] for row in scope["categories"]) == scope["loc"]
        assert sum(row["loc"] for row in scope["languages"]) == scope["loc"]
    unknown = next(row for row in composition["categories"] if row["category"] == "unknown")
    assert unknown["files"] == 1 and unknown["loc"] == 5


def test_language_metric_maxima_leave_test_files_out_like_the_grade():
    """#153: the per-language max sits beside the Code health badge, so it uses its scope."""
    branchy = (
        b"def t(a):\n"
        + b"".join(f"    if a == {i}:\n        return {i}\n".encode() for i in range(30))
        + b"    return 0\n"
    )
    production = analyze_source(
        "python", b"def f(a):\n    if a:\n        return 1\n    return 0\n", ".py", "src/a.py"
    )
    suite = analyze_source("python", branchy, ".py", "tests/test_a.py")
    report = build_project_composition(
        [_file(production.path), _file(suite.path)], language_analysis=[production, suite]
    )
    (python,) = report["language_metrics"]
    assert python["project_files_total"] == 2
    assert python["branching_max"] == 2 and python["functions_above_branching_limit"] == 0
    assert python["test_files_not_graded"] == 1
