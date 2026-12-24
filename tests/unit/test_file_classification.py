"""Purpose/format distinctions, precedence and reconciliation for inventory."""

from dataclasses import asdict

import pytest

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.file_classification import (
    CATEGORY_LABELS,
    aggregate_file_categories,
    category_classifier_metadata,
    classification_fields,
    classify_file,
    code_origin,
    counts_as_team_code,
)


def file(path, language="unknown", loc=10, binary=False):
    return FileInventory(path, language, loc, 0, loc, 100, binary)


@pytest.mark.parametrize(
    ("path", "category", "file_format"),
    [
        ("settings.json", "configuration_data", "JSON"),
        ("workflow.yaml", "configuration_data", "YAML"),
        ("workflow.yml", "configuration_data", "YAML"),
        ("settings.toml", "configuration_data", "TOML"),
        ("schema.xml", "configuration_data", "XML"),
        ("users.csv", "configuration_data", "CSV"),
        (".env", "configuration_data", "Environment configuration"),
        (".env.example", "configuration_data", "Environment configuration"),
        (".gitignore", "configuration_data", "Configuration file"),
        ("Dockerfile", "configuration_data", "Dockerfile"),
        ("deploy/Dockerfile.production", "configuration_data", "Dockerfile"),
        ("infra/main.tf", "configuration_data", "Terraform"),
        ("infra/main.bicep", "configuration_data", "Bicep"),
        ("README.md", "documentation", "Markdown"),
        ("guides/overview.rtf", "documentation", "RTF"),
        ("guides/index.rst", "documentation", "reStructuredText"),
        ("LICENSE", "documentation", "Plain text"),
        ("notes.txt", "documentation", "Plain text"),
        ("package.json", "dependency_metadata", "JSON"),
        ("package-lock.json", "dependency_metadata", "JSON"),
        ("pnpm-lock.yaml", "dependency_metadata", "YAML"),
        ("requirements-dev.txt", "dependency_metadata", "Plain text"),
        ("pyproject.toml", "dependency_metadata", "TOML"),
        ("project/Api.csproj", "dependency_metadata", "MSBuild project"),
        ("project/Api.sln", "dependency_metadata", "Visual Studio solution"),
        ("project/Directory.Build.props", "dependency_metadata", "MSBuild properties"),
        ("index.html", "source_code", "HTML"),
        ("styles/site.css", "source_code", "CSS"),
        ("ui/App.vue", "source_code", "Vue"),
        ("ui/Index.cshtml", "source_code", "Razor"),
        ("src/main.swift", "source_code", "Swift"),
        ("db/schema.sql", "source_code", "SQL"),
        ("src/index.py", "source_code", "Python"),
        ("assets/logo.svg", "assets_binary", "SVG image"),
        ("assets/logo.png", "assets_binary", "PNG image"),
        ("manual.pdf", "assets_binary", "PDF"),
        ("app/obj/project.assets.json", "generated_build", "JSON"),
        ("app/obj/Debug/net8.0/App.AssemblyInfo.cs", "generated_build", "C#"),
        ("app/bin/Release/net8.0/App.deps.json", "generated_build", "JSON"),
        ("src/site.generated.ts", "generated_build", "TypeScript"),
        ("static/site.min.css", "generated_build", "CSS"),
        ("static/site.js.map", "generated_build", "JavaScript/TypeScript source map"),
        ("data/custom.opaque", "unknown", "Unrecognized"),
    ],
)
def test_formats_and_exclusive_purposes_are_independent_of_parser_support(
    path, category, file_format
):
    classified = classify_file(file(path))
    assert classified.file_format == file_format
    assert classified.category == category
    assert classified.category_label == CATEGORY_LABELS[category]
    assert classified.basis


@pytest.mark.parametrize(
    "path",
    ["bin/scripts/tool.py", "src/obj/models.cs", "src/bin/Debug/helpers.cs", "build/helper.js"],
)
def test_generic_source_directories_do_not_establish_generated_output(path):
    assert classify_file(file(path)).category == "source_code"


def test_precedence_keeps_vendor_and_generated_artifacts_out_of_application_source():
    assert classify_file(file("vendor/lib/site.min.js", "JavaScript")).category == "third_party"
    assert classify_file(file("wwwroot/lib/config.json")).category == "third_party"
    assert classify_file(file("app/obj/project.assets.json")).category == "generated_build"
    assert classify_file(file("coverage/report.html")).category == "generated_build"
    assert classify_file(file("package-lock.json")).category == "dependency_metadata"
    assert classify_file(file("notes.txt")).category == "documentation"


def test_binary_flag_is_separate_from_extension_and_does_not_mutate_inventory():
    item = file("blob.opaque", loc=0, binary=True)
    before = asdict(item)
    selected = classify_file(item)
    assert selected.category == "assets_binary"
    assert selected.file_format == "Binary file"
    assert asdict(item) == before
    assert classification_fields(item) == {
        "file_format": "Binary file",
        "file_category": "assets_binary",
        "file_category_label": CATEGORY_LABELS["assets_binary"],
        "classification_basis": selected.basis,
    }


@pytest.mark.parametrize(
    ("path", "file_format"),
    [
        ("examples/models/ifc/rac_advanced_sample_project.ifc", "IFC building model"),
        ("examples/models/gltf/Horse.gltf", "glTF 3D model"),
        ("examples/models/gltf/Horse.glb", "glTF binary 3D model"),
        ("examples/models/collada/elf.dae", "COLLADA 3D model"),
        ("examples/models/stl/ascii/slotted_disk.stl", "STL 3D model"),
        ("examples/models/ply/ascii/dolphins.ply", "PLY 3D model"),
        ("examples/models/fbx/Samba Dancing.fbx", "FBX 3D model"),
        ("examples/models/vrml/house.wrl", "VRML 3D model"),
        ("examples/models/ldraw/car.mpd", "LDraw model or DASH manifest"),
        ("examples/models/obj/male02/male02.mtl", "Wavefront material"),
        ("examples/models/gcode/benchy.gcode", "G-code toolpath"),
        ("examples/luts/Bourbon 64.CUBE", "Color lookup table"),
        ("examples/luts/Presetpro-Cinematic.3dl", "Color lookup table"),
        ("examples/luts/Cubicle 99.csp", "Color lookup table"),
    ],
)
def test_text_3d_model_cad_and_lut_files_are_assets_not_unrecognized(path, file_format):
    # Text meshes and LUTs carry huge line counts but are scene data, not code (#209).
    selected = classify_file(file(path, loc=50_000))
    assert (selected.category, selected.file_format) == ("assets_binary", file_format)


def test_text_obj_is_a_wavefront_mesh_and_binary_obj_stays_an_object_file():
    mesh = classify_file(file("examples/models/obj/cerberus/Cerberus.obj", loc=70_271))
    assert (mesh.category, mesh.file_format) == ("assets_binary", "Wavefront OBJ mesh")
    compiled = classify_file(file("native/lib/helper.obj", loc=0, binary=True))
    assert (compiled.category, compiled.file_format) == ("assets_binary", "Object file")
    # Path-only callers (setup wizard, history) know no binary flag or line count.
    path_only = classify_file(file("Release/helper.obj", loc=0))
    assert path_only.file_format == "Object file"


def test_asset_extension_wins_over_an_inventory_language_label():
    # An inventory that tags COLLADA as XML must not turn the mesh into configuration.
    selected = classify_file(file("models/elf.dae", "XML"))
    assert (selected.category, selected.file_format) == ("assets_binary", "COLLADA 3D model")


def test_known_inventory_language_stays_raw_while_unknown_formats_gain_descriptions():
    item = file("src/main.c", "C/C++")
    assert classify_file(item).file_format == "C/C++"
    assert item.language == "C/C++"
    json_item = file("settings.json")
    assert classify_file(json_item).file_format == "JSON"
    assert json_item.language == "unknown"


@pytest.mark.parametrize(
    "path",
    [
        "../source.py",
        "/private/source.py",
        "C:\\private\\source.py",
        "a/" * 129 + "source.py",
        "a" * 4097,
    ],
)
def test_unbounded_or_outside_paths_are_kept_unrecognized_without_io(path):
    selected = classify_file(file(path))
    assert selected.category == "unknown"
    assert selected.file_format == "Unrecognized"
    assert "bounded relative-path" in selected.basis


def test_categories_partition_all_files_and_reconcile_loc_bytes_and_denominators():
    items = [
        file("src/main.py", "Python", 20),
        file("settings.json", loc=10),
        file("package-lock.json", loc=30),
        file("README.md", loc=5),
        file("obj/project.assets.json", loc=15),
        file("third_party/lib.js", "JavaScript", 8),
        file("assets/logo.png", loc=0, binary=True),
        file("custom.opaque", loc=12),
        file("pkg/testdata/case.go", "Go", 0),
    ]
    rows = aggregate_file_categories(items, system_loc=200)
    assert {row["category"] for row in rows} == set(CATEGORY_LABELS)
    assert sum(row["files"] for row in rows) == len(items)
    assert sum(row["loc"] for row in rows) == sum(item.loc for item in items) == 100
    assert sum(row["bytes"] for row in rows) == sum(item.bytes for item in items)
    assert sum(row["percentage"] for row in rows) == 100
    source = next(row for row in rows if row["category"] == "source_code")
    assert source["percentage"] == 20
    assert source["percentage_of_system"] == 10
    assert aggregate_file_categories([]) == []
    zero = aggregate_file_categories([file("assets/a.png", loc=0, binary=True)])[0]
    assert zero["loc"] == zero["percentage"] == zero["percentage_of_system"] == 0


def test_metadata_states_descriptive_method_and_coverage_limitations():
    metadata = category_classifier_metadata()
    assert metadata["id"] == "codespyglass.file-classification"
    assert metadata["version"] == "1.1"
    assert "no target file contents" in metadata["method"]
    assert any("not an analyzer coverage denominator" in value for value in metadata["limitations"])


@pytest.mark.parametrize(
    ("path", "category", "file_format"),
    [
        ("frontend/frontend.esproj", "dependency_metadata", "Visual Studio JavaScript project"),
        (
            "containers/docker-compose.dcproj",
            "dependency_metadata",
            "Visual Studio Docker Compose project",
        ),
        (
            "Api/Properties/PublishProfiles/Folder.pubxml",
            "configuration_data",
            "MSBuild publish profile",
        ),
        ("frontend/frontend.esproj.user", "configuration_data", "Visual Studio user settings"),
        ("Api/Api.csproj.user", "configuration_data", "Visual Studio user settings"),
        ("Api/Folder.pubxml.user", "configuration_data", "Publish profile user settings"),
        (".editorconfig", "configuration_data", "EditorConfig"),
        ("Api/obj/Debug/net8.0/Api.AssemblyReference.cache", "generated_build", ".NET build cache"),
        (
            "Api/obj/Debug/net8.0/Api.GeneratedMSBuildEditorConfig.editorconfig",
            "generated_build",
            "EditorConfig",
        ),
        (
            "frontend/obj/Debug/net8.0/frontend.esproj.Up2Date",
            "generated_build",
            "MSBuild up-to-date tracking",
        ),
        ("data/custom.user", "unknown", "Unrecognized"),
        ("data/custom.cache", "unknown", "Unrecognized"),
        ("bin/scripts/custom.cache", "unknown", "Unrecognized"),
        ("data/custom.Up2Date", "unknown", "Unrecognized"),
        ("data/custom.GeneratedMSBuildEditorConfig.editorconfig", "unknown", "Unrecognized"),
    ],
)
def test_reviewed_visual_studio_formats_and_context_bound_build_metadata(
    path, category, file_format
):
    selected = classify_file(file(path))
    assert selected.category == category
    assert selected.file_format == file_format


@pytest.mark.parametrize(
    "path",
    ["pnpm-lock.feature-foo.yaml", "pnpm-lock.feature!1.yaml", "web/PNPM-LOCK.FEATURE-FOO.YAML"],
)
def test_pnpm_branch_lockfiles_keep_yaml_format_and_dependency_purpose(path):
    selected = classify_file(file(path))
    assert selected.category == "dependency_metadata"
    assert selected.file_format == "YAML"


@pytest.mark.parametrize(
    "path", ["pnpm-lock..yaml", "pnpm-lock.feature-foo.yml", "pnpm-lock.yaml.backup"]
)
def test_nearby_pnpm_names_do_not_expand_the_reviewed_lockfile_pattern(path):
    assert classify_file(file(path)).category != "dependency_metadata"


# Issue #214: docs/images under ``doc/specs`` were test files; ``ut_*``/``*Tests.cpp`` were not.
@pytest.mark.parametrize(
    "path",
    [
        "src/host/ut_host/ScreenBufferTests.cpp",
        "src/terminal/adapter/ut_adapter/adapterTest.cpp",
        "src/buffer/out/ut_textbuffer/ReflowTests.cpp",
        "src/cascadia/ut_app/FzfTests.cpp",
        "src/UT_Host/helpers.h",
        "src/parser/ut_parser.cpp",
        "lib/ParserTests.h",
        "lib/ParserTest.cs",
        "lib/parser_test.cc",
        "lib/parser-unittest.cpp",
        "lib/Tests.cs",
        "lib\\ut_win\\Win32Tests.cpp",
        "tests/test_core.py",
        "spec/models/user_spec.rb",
        "app/specs/widget.ts",
    ],
)
def test_c_family_unit_tests_and_existing_conventions_are_test_source_files(path):
    from codespyglass.file_classification import TEST_PATH, is_test_path, is_test_source_path

    assert is_test_path(path) and is_test_source_path(path), path
    assert TEST_PATH.search(path.replace("\\", "/")), path


@pytest.mark.parametrize(
    "path",
    [
        # Design specs, diagrams and drawings under a documentation folder.
        "doc/specs/#1043 - Set the initial position/spec.md",
        "doc/specs/#11000 - Marks/ftcs-diagram.png",
        "doc/specs/#1235 - connector/images/azProf.png",
        "Docs/Specs/drawing.vsdx",
        "docs/api/spec/example_test.py",
        "documentation/spec/ParserTests.cpp",
        # Names that only resemble the conventions.
        "src/utils.cpp",
        "src/output.c",
        "src/output_dir/main.cpp",
        "src/shortcut_keys.cpp",
        "src/layout_ut_helper.cpp",
        "src/Latest.cpp",
        "src/Contest.cs",
        "src/LATEST.H",
        "src/protest.java",
    ],
)
def test_docs_spec_folders_and_lookalike_names_are_not_test_paths(path):
    from codespyglass.file_classification import TEST_PATH, is_test_path, is_test_source_path

    assert not is_test_path(path), path
    assert not is_test_source_path(path), path
    assert not TEST_PATH.search(path), path


@pytest.mark.parametrize(
    "path",
    [
        "tsc/testdata/tests/cases/compiler/enumLiteralsSubtypeReduction.ts",
        "tsc/testdata/fixtures/compiler/debug.ts",
        "tsc/testdata/baselines/reference/compiler/functionType.types",
        "internal/parser/testdata/go.mod",
        "pkg/TestData/image.png",
        "src/test_data/sample.py",
        "lib/test-data/input.json",
        "testdata/root.go",
    ],
)
def test_test_data_folders_are_fixtures_not_team_code(path):
    language = "TypeScript" if path.endswith(".ts") else ""
    selected = classify_file(file(path, language, 10))
    assert selected.category == "test_fixture"
    assert selected.category_label == "Test fixture data"
    assert "test-data folder" in selected.basis
    assert counts_as_team_code(path) is False
    assert code_origin(path) == ("team", selected.basis)


@pytest.mark.parametrize(
    "path",
    [
        "tests/fixtures/data.json",
        "spec/diagram.png",
        "src/host/ut_host/README.md",
        "src/host/ut_host/testdata.gif",
        "__tests__/snapshot.snap",
    ],
)
def test_non_code_files_in_test_folders_are_path_clues_but_not_test_source_files(path):
    from codespyglass.file_classification import is_test_path, is_test_source_path

    assert is_test_path(path)
    assert not is_test_source_path(path)


@pytest.mark.parametrize(
    "path",
    ["src/testdatabase.py", "src/test_data_loader.py", "internal/testdata.go", "src/main.go"],
)
def test_test_data_names_outside_a_folder_segment_stay_team_code(path):
    assert classify_file(file(path, "Go", 10)).category != "test_fixture"
    assert counts_as_team_code(path) is True


def test_vendored_and_generated_rules_still_win_inside_test_data():
    assert classify_file(file("vendor/x/testdata/a.go", "Go", 3)).category == "third_party"
    assert classify_file(file("testdata/dist/out.min.css", loc=3)).category == "generated_build"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("src/Latest.java", False),
        ("src/Contest.cs", False),
        ("src/Attest.kt", False),
        ("src/Fastest.java", False),
        ("src/FooTest.java", True),
        ("src/FooTests.cs", True),
        ("src/Test.kt", True),
        ("src/foo_Test.java", True),
    ],
)
def test_test_class_suffix_needs_a_capital_test_word(path, expected):
    """#153: production Latest.java must not be graded as a test file."""
    from codespyglass.file_classification import is_test_path

    assert is_test_path(path) is expected
