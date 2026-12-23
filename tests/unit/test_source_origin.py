"""Artifact origin rules stay conservative and do not hide unavailable metrics."""

import pytest

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.languages.runner import MAX_SOURCE_BYTES, analyze_languages, analyze_source
from codespyglass.languages.source_origin import ROOT_DEPS_REASON, classify_source_origin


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
        ("archify/renderers/shared/generated-validators.mjs", "generated"),
        ("app/Generated_Config.ts", "generated"),
        ("frontend/node_modules/module/index.js", "vendor"),
        ("Api/wwwroot/lib/jquery/jquery.js", "vendor"),
        ("public/lib/charts.js", "vendor"),
        ("third_party/parser/main.c", "vendor"),
        ("thirdparty/freetype/src/base/md5.c", "vendor"),
        ("modules/ThirdParty/zstd/zstd.c", "vendor"),
        (r"App\wwwroot\lib\jquery\jquery.min.js", "vendor"),
        ("Api/obj/Debug/net8.0/Api.AssemblyInfo.cs", "generated"),
        ("Api/bin/Release/net8.0/Api.xml", "generated"),
        ("Api/obj/project.assets.json", "generated"),
        ("Api/obj/Api.csproj.nuget.g.props", "generated"),
        ("packages/effect-acp/src/_generated/schema-v1.gen.ts", "generated"),
        ("packages/effect-codex-app-server/src/_generated/namespaces.ts", "generated"),
        ("web/src/__generated__/AppQuery.graphql.ts", "generated"),
        ("apps/web/src/routeTree.gen.ts", "generated"),
        ("api/client.gen.go", "generated"),
        ("types/schema.gen.d.ts", "generated"),
        ("app/RouteTree.GEN.TSX", "generated"),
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
        "src/generated/helpers.ts",
        "src/gen/routes.ts",
        "src/gen.ts",
        "src/.gen.ts",
        "src/codegen.ts",
        "src/schema.generator.ts",
        "src/schema.gen",
        "src/my_generated_helpers.ts",
        "src/_generated.ts",
        "src/client.gen.test.ts",
        "src/my.gen.config.ts",
        "src/generate_report.py",
        "src/regenerated-cache.ts",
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
