"""Artifact origin rules stay conservative and do not hide unavailable metrics."""

import pytest

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.file_classification import classify_file, code_origin, counts_as_team_code
from codespyglass.languages.runner import MAX_SOURCE_BYTES, analyze_languages, analyze_source
from codespyglass.languages.source_origin import (
    MINIFIED_BUNDLE_REASON,
    ROOT_DEPS_REASON,
    SOURCE_MAP_SIBLING_REASON,
    classify_source_origin,
    generated_bundle_paths,
    generated_bundles_scope,
    record_generated_bundles,
)


@pytest.mark.parametrize(
    "path,expected",
    [
        ("finance/distreference/assets/index-D6kqnVAK.js", "generated"),
        ("frontend/dist/assets/index-A1b2C3d4.js", "generated"),
        ("frontend/build/static/js/main.12345678.js", "generated"),
        ("frontend/.next/server/app/page.js", "generated"),
        ("public/jquery.min.js", "generated"),
        ("src/Api.g.cs", "generated"),
        ("src/model_pb2.py", "generated"),
        ("frontend/node_modules/module/index.js", "vendor"),
        ("Api/wwwroot/lib/jquery/jquery.js", "vendor"),
        ("public/lib/charts.js", "vendor"),
        ("third_party/parser/main.c", "vendor"),
        (r"App\wwwroot\lib\jquery\jquery.min.js", "vendor"),
        ("Api/obj/Debug/net8.0/Api.AssemblyInfo.cs", "generated"),
        ("Api/bin/Release/net8.0/Api.xml", "generated"),
        ("Api/obj/project.assets.json", "generated"),
        ("Api/obj/Api.csproj.nuget.g.props", "generated"),
    ],
)
def test_explicit_generated_and_vendor_paths_have_explainable_labels(path, expected):
    origin, reason = classify_source_origin(path)
    assert origin == expected
    assert reason


@pytest.mark.parametrize(
    "path",
    [
        "src/assets/chart.js",
        "assets/index.js",
        "src/build/index.js",
        "src/dist/index.js",
        "src/distreference/index.js",
        "lib/helpers.js",
        "src/vendor.js",
        "src/min.js",
        "src/distillery/index.js",
        "build/task.js",
        "bin/scripts/deploy.py",
        "src/obj/models.cs",
        "src/bin/Debug/helpers.cs",
        "src/assets/index-A1b2C3d4.js",
        "",
    ],
)
def test_ambiguous_application_paths_remain_project_code(path):
    assert classify_source_origin(path) == ("project", None)


@pytest.mark.parametrize(
    "path",
    [
        "/outside/main.js",
        "../main.js",
        r"C:\outside\main.js",
        ".",
        "a/" * 130 + "main.js",
        "a" * 4097,
    ],
)
def test_invalid_or_unbounded_paths_do_not_claim_project_authorship(path):
    origin, reason = classify_source_origin(path)
    assert origin == "unknown"
    assert reason


def test_generated_analysis_keeps_raw_measurements():
    result = analyze_source("javascript", b"function f() { return 1; }", path="dist/app.js")
    assert result.source_origin == "generated"
    assert result.source_origin_reason
    assert result.status == "completed"
    assert result.functions is not None and len(result.functions) == 1


def test_generated_oversize_is_explicit_unavailable_and_not_a_syntax_error(monkeypatch):
    monkeypatch.setattr(
        "codespyglass.languages.runner.parse_source_tolerant",
        lambda *_: pytest.fail("Oversized generated source must not reach the parser"),
    )
    result = analyze_source(
        "javascript", b" " * (MAX_SOURCE_BYTES + 1), path="finance/distreference/assets/app.js"
    )
    assert result.source_origin == "generated"
    assert result.status == "partial"
    assert result.parsed is False
    assert result.functions is None and result.security is None
    assert "2 MiB" in result.reason
    assert "parsing was not attempted" in result.reason
    assert "artifact rule" in result.reason
    assert all(value.value is None for value in result.metrics)


def test_unreadable_source_preserves_origin_metadata(tmp_path):
    result = analyze_languages(tmp_path, [FileInventory("dist/app.js", "JavaScript", 1, 0, 1, 10)])[
        0
    ]
    assert result.source_origin == "generated"
    assert result.source_origin_reason
    assert result.status == "partial"
    assert result.functions is None and result.security is None


def test_malformed_generated_source_preserves_origin_metadata():
    result = analyze_source("javascript", b"function broken(", path="dist/app.js")
    assert result.status == "partial"
    assert result.source_origin == "generated"
    assert result.source_origin_reason


@pytest.mark.parametrize(
    "path",
    [
        "deps/openssl/openssl/crypto/aes/aes_core.c",
        "deps/v8/src/api/api.cc",
        "deps/llhttp/src/llhttp.c",
        "DEPS/Sqlite/sqlite3.c",
        r"deps\uv\src\unix\core.c",
        "deps/npm/lib/cli.js",
    ],
)
def test_subfolders_of_a_top_level_deps_folder_are_vendor_by_heuristic(path):
    origin, reason = classify_source_origin(path)
    assert origin == "vendor"
    assert reason == ROOT_DEPS_REASON
    assert "heuristic" in reason


@pytest.mark.parametrize(
    "path",
    [
        "deps.py",
        "deps/build.py",
        "deps/common.gypi",
        "src/deps/resolver.py",
        "lib/deps/graph/walk.ts",
        "tools/deps/openssl/update.sh",
        "app/deps.py",
        "depsx/openssl/a.c",
        "my-deps/openssl/a.c",
        "dependencies/openssl/a.c",
    ],
)
def test_deps_elsewhere_or_without_a_subfolder_stays_project(path):
    assert classify_source_origin(path) == ("project", None)


def test_conventional_vendor_reason_wins_inside_deps():
    origin, reason = classify_source_origin("deps/cjs-module-lexer/node_modules/x/index.js")
    assert origin == "vendor"
    assert reason == "Conventional third-party dependency directory."


def test_bundles_with_a_source_map_or_minified_lines_are_generated() -> None:
    found = generated_bundle_paths(
        [
            ("plugin/scripts/worker.cjs", 3_262_608, 656),
            ("plugin/scripts/worker.cjs.map", 9_000_000, 1),
            ("types/index.d.ts", 900, 30),
            ("types/index.d.ts.map", 400, 1),
            ("ui/assets/index-DG1bWAaL.js", 669_822, 49),
            ("ui/assets/chunk-Ab12Cd34.js", 7_200, 1),
            ("ui/Site.CSS", 50_000, 2),
            ("src/app.js", 40_000, 900),
            ("src/tiny.js", 4_000, 1),
            ("src/long.py", 90_000, 3),
            ("docs/app.js.md", 90_000, 1),
            ("lib/App.js", 900, 30),
            ("lib/app.js.map", 400, 1),
            ("edge/at.js", 4_096, 16),
            ("edge/below-size.js", 4_095, 1),
            ("edge/below-ratio.js", 4_980, 20),
        ]
    )
    assert found == {
        "plugin/scripts/worker.cjs": SOURCE_MAP_SIBLING_REASON,
        "types/index.d.ts": SOURCE_MAP_SIBLING_REASON,
        "ui/assets/index-DG1bWAaL.js": MINIFIED_BUNDLE_REASON,
        "ui/assets/chunk-Ab12Cd34.js": MINIFIED_BUNDLE_REASON,
        "ui/Site.CSS": MINIFIED_BUNDLE_REASON,
        "edge/at.js": MINIFIED_BUNDLE_REASON,
    }


def test_recorded_bundles_are_generated_only_within_their_scan() -> None:
    path = "plugin/scripts/worker.cjs"
    assert classify_source_origin(path) == ("project", None)
    assert counts_as_team_code(path)
    with generated_bundles_scope():
        record_generated_bundles({path: SOURCE_MAP_SIBLING_REASON})
        assert classify_source_origin(path) == ("generated", SOURCE_MAP_SIBLING_REASON)
        assert classify_file(FileInventory(path, "JavaScript", 1, 0, 1, 10)).category == (
            "generated_build"
        )
        assert not counts_as_team_code(path)
        assert code_origin(path) == ("generated", SOURCE_MAP_SIBLING_REASON)
        assert counts_as_team_code("src/app.js")
    # The scan's set is gone afterwards, and cached answers do not leak across scans.
    assert classify_source_origin(path) == ("project", None)
    assert counts_as_team_code(path)
    assert code_origin(path)[0] == "team"


def test_scan_grades_no_finding_from_compiled_or_minified_bundles(tmp_path) -> None:
    import csv
    import json

    from codespyglass.scan import write_scan

    root = tmp_path / "project"
    (root / "plugin" / "scripts").mkdir(parents=True)
    (root / "plugin" / "ui" / "assets").mkdir(parents=True)
    (root / "src").mkdir()
    body = ";".join(
        f"function f{i}(a,b){{if(a>b){{for(var j=0;j<a;j++){{if(j%2){{b+=j}}"
        f"else if(j%3){{b-=j}}else{{while(b>0){{b--}}}}}}}}return a&&b||a}}"
        for i in range(80)
    )
    halves = f"{body[: len(body) // 2]}\n{body[len(body) // 2 :]}"
    (root / "plugin/scripts/worker.cjs").write_text("\n".join([halves] * 20) + "\n")
    (root / "plugin/scripts/worker.cjs.map").write_text('{"version":3,"mappings":""}')
    (root / "plugin/ui/assets/index-DG1bWAaL.js").write_text(body + "\n")
    (root / "src/app.js").write_text(
        "\n".join(f"function g{i}(a, b) {{\n  return a > b ? a : b;\n}}" for i in range(30)) + "\n"
    )
    output = tmp_path / "out"
    write_scan(root, output, vulnerability_mode=None, include_package_licenses=False)

    with (output / "files.csv").open(newline="") as handle:
        rows = {row["path"]: row for row in csv.DictReader(handle)}
    assert rows["plugin/scripts/worker.cjs"]["file_category"] == "generated_build"
    assert rows["plugin/scripts/worker.cjs"]["classification_basis"] == SOURCE_MAP_SIBLING_REASON
    assert rows["plugin/ui/assets/index-DG1bWAaL.js"]["file_category"] == "generated_build"
    assert rows["src/app.js"]["file_category"] == "source_code"
    results = json.loads((output / "results.json").read_text())
    findings = json.dumps(results["findings"])
    assert "worker.cjs" not in findings
    assert "index-DG1bWAaL" not in findings


def test_collection_files_list_bundles_as_generated(tmp_path) -> None:
    import csv
    import subprocess

    from codespyglass.scan import write_scan

    root = tmp_path / "proj"
    for sub in ("a", "b"):
        project = root / sub
        project.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(project)], check=True, timeout=30)
        (project / "pyproject.toml").write_text("[project]\nname='x'\n")
        (project / "w.cjs").write_text("x=1;" * 2000 + "\n")
        (project / "w.cjs.map").write_text("{}")
    output = tmp_path / "out"
    write_scan(
        root,
        output,
        vulnerability_mode=None,
        include_package_licenses=False,
        report_layout="subprojects",
    )
    listed = list(output.rglob("files.csv"))
    assert len(listed) >= 3  # the collection's own list and one per project
    categories = {}
    for path in listed:
        with path.open(newline="") as handle:
            for row in csv.DictReader(handle):
                if row["path"].endswith("w.cjs"):
                    categories[(str(path.relative_to(output)), row["path"])] = row["file_category"]
    assert len(categories) == 4
    assert set(categories.values()) == {"generated_build"}
    # Outside a scan nothing stays recorded.
    assert classify_source_origin("a/w.cjs") == ("project", None)
