"""Pre-flight folder selection: which folders feed code metrics (issue #161, #119)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from codespyglass import setup_wizard as wizard
from codespyglass.candidate_exclusions import CANDIDATE_FOLDERS, candidate_families
from codespyglass.cli import main
from codespyglass.discovery import discover_files, folder_filter
from codespyglass.folder_prompt import FolderSelectionCancelled, choose_folders
from codespyglass.folder_selection import (
    FolderChoices,
    FolderSelection,
    FolderSelectionError,
    build_folder_selection,
    folder_preferences_path,
    is_test_folder_name,
    list_folders_text,
    load_folder_preferences,
    save_folder_preferences,
    walk_folders,
)
from codespyglass.scan import write_scan

SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "folder-selection-v1.schema.json"
COMPLEX_PY = (
    "def tangled(value):\n"
    + "".join(f"    if value == {index}:\n        value += {index}\n" for index in range(12))
    + "    return value\n"
)


def _write(root: Path, relative: str, text: str = "x = 1\n") -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _project(root: Path) -> Path:
    _write(root, "src/app.py", COMPLEX_PY)
    _write(root, "src/util/helpers.py")
    _write(root, "tests/test_app.py", COMPLEX_PY)
    _write(root, "tests/fixtures/data.json", "{}\n")
    _write(root, "tests/docker/Dockerfile", "FROM python:3.12\nUSER app\n")
    _write(root, "third_party/lib/lib.py", COMPLEX_PY)
    _write(root, "third_party/lib/requirements.txt", "requests==2.31.0\n")
    _write(root, "node_modules/pkg/index.js", "module.exports = 1;\n")
    _write(root, "dist/bundle.js", "var a = 1;\n")
    _write(
        root,
        ".github/workflows/ci.yml",
        "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
    )
    _write(root, ".github/scripts/release.py")
    _write(root, "docs/index.md", "# Docs\n")
    return root


def _states(selection: FolderSelection) -> dict[str, tuple[bool, str | None]]:
    return {
        path: (state.checked, state.category)
        for path, state in selection.states.items()
        if path != "."
    }


def _scan(root: Path, output: Path, **kwargs) -> dict:
    write_scan(root, output, vulnerability_mode=None, include_package_licenses=False, **kwargs)
    return json.loads((output / "results.json").read_text(encoding="utf-8"))


# -- #119 candidate data -----------------------------------------------------------------


def test_candidate_table_holds_every_issue_119_family():
    families = candidate_families()
    assert set(families) == {
        "Version control",
        "Node.js / npm",
        "Python",
        "Java / JVM",
        "JavaScript / frontend builds",
        "IDE / editors",
        "Operating system",
        "Cloud / DevOps",
        "CI / code hosting",
        "Cache / misc",
        "Dependency / packaging",
    }
    names = {item.name for item in CANDIDATE_FOLDERS}
    for name in (
        ".git", "node_modules", "_cacache", ".venv", "__pycache__", ".pytest_cache", ".tox",
        ".mvn", ".gradle", "target", ".npm", ".yarn", ".pnpm-store", ".parcel-cache", ".next",
        ".nuxt", ".angular", "dist", "build", ".idea", ".vscode", ".metadata", ".history",
        ".DS_Store", "_MACOSX", ".Trash", ".serverless", ".terraform", ".docker", ".kube",
        ".circleci", ".azure", ".aws", ".github", ".cache", "vendor", "out",
    ):  # fmt: skip
        assert name in names, name
    # Analyzer-aware exceptions: CI folders keep their workflow files.
    kept = {item.name: item.kept_inputs for item in CANDIDATE_FOLDERS}
    assert kept[".github"] and kept[".circleci"]


# -- default classification -------------------------------------------------------------


def test_each_category_is_unchecked_by_default_with_a_reason(tmp_path):
    root = tmp_path / "p"
    for relative in (
        "src/main.py",
        "node_modules/a/index.js",
        ".venv/lib/x.py",
        "out/app.js",
        "pkg/__pycache__/m.pyc",
        "tests/test_a.py",
        "web/__tests__/a.test.js",
        "spec/a_spec.rb",
        "e2e/flow.ts",
        "java/src/test/java/AppTest.java",
        "dotnet/MyApp.Tests/UnitTest1.cs",
        "go/testdata/input.txt",
        "vendor/lib/a.go",
        "third_party/lib/a.c",
        "external/sdk/a.py",
        "site/wwwroot/lib/jquery.js",
        "copied/UPSTREAM",
        "copied/code.py",
    ):
        _write(root, relative)
    selection = build_folder_selection(root)
    states = _states(selection)
    assert states["src"] == (True, None)
    for path in ("node_modules", ".venv", "out", "pkg/__pycache__"):
        assert states[path] == (False, "build"), path
    for path in ("tests", "web/__tests__", "spec", "e2e", "java/src/test", "dotnet/MyApp.Tests"):
        assert states[path] == (False, "tests"), path
    assert states["go/testdata"] == (False, "tests")
    for path in ("vendor", "third_party", "external", "site/wwwroot/lib", "copied"):
        assert states[path] == (False, "vendored"), path
    assert "UPSTREAM" in (selection.states["copied"].reason or "")
    for path in ("tests", "vendor", "node_modules"):
        assert selection.states[path].reason
        assert selection.states[path].decision == "default"


def test_nested_and_mixed_folders_inherit_or_keep_their_own_rule(tmp_path):
    root = tmp_path / "p"
    for relative in (
        "pkg/tests/fixtures/data.json",
        "pkg/tests/node_modules/x/index.js",
        "third_party/lib/tests/test_x.py",
        "third_party/lib/src/x.py",
        "src/tests_helpers/x.py",
        "src/latest/x.py",
        "src/contest/x.py",
    ):
        _write(root, relative)
    selection = build_folder_selection(root)
    states = _states(selection)
    # A plain child of an unchecked folder follows it, with a reason that names the parent.
    assert states["pkg/tests/fixtures"] == (False, "tests")
    assert selection.states["pkg/tests/fixtures"].decision == "inherited"
    assert "pkg/tests/" in (selection.states["pkg/tests/fixtures"].reason or "")
    # A child with its own rule keeps it.
    assert states["pkg/tests/node_modules"] == (False, "build")
    assert states["third_party/lib/src"] == (False, "vendored")
    assert states["third_party/lib/tests"] == (False, "tests")
    # Names that only contain "test" are ordinary source folders.
    for path in ("src/tests_helpers", "src/latest", "src/contest"):
        assert states[path] == (True, None), path
    assert not is_test_folder_name("latest")
    assert is_test_folder_name("Tests") and is_test_folder_name("integration-tests")


def test_declared_vendored_globs_are_unchecked_as_vendored(tmp_path):
    root = tmp_path / "p"
    _write(root, "libs/upstream-sdk/a.py")
    _write(root, "libs/own/a.py")
    selection = build_folder_selection(root, vendored=("libs/upstream-sdk",))
    assert _states(selection)["libs/upstream-sdk"] == (False, "vendored")
    assert _states(selection)["libs/own"] == (True, None)


def test_vendors_folder_is_vendored_only_with_third_party_markers(tmp_path):
    # Issue #197: bundled libraries under ``vendors/`` (plural) are third-party code, but
    # ``vendors/`` also names hardware vendor headers such as ggml-cuda/vendors/cuda.h.
    root = tmp_path / "p"
    _write(root, "ui/lib/vendors/big-integer/BigInteger.js")
    _write(root, "ui/lib/vendors/big-integer/LICENSE")
    _write(root, "web/Vendors/decimal.js/package.json")
    _write(root, "web/Vendors/decimal.js/decimal.js")
    _write(root, "libs/vendors/LICENCE.md")
    _write(root, "libs/vendors/lib.js")
    _write(root, "ggml/src/ggml-cuda/vendors/cuda.h")
    _write(root, "ggml/src/ggml-cuda/vendors/hip.h")
    _write(root, "ggml/src/ggml-cuda/vendors/musa/license.h")
    _write(root, "php/vendors/pkg/COPYING.txt")
    _write(root, "php/vendors/pkg/LICENSE-MIT.md")
    _write(root, "deep/vendors/a/b/LICENSE")
    _write(root, "deep/vendors/a/code.js")
    selection = build_folder_selection(root)
    states = _states(selection)
    assert states["ui/lib/vendors"] == (False, "vendored")
    assert "big-integer/LICENSE" in selection.states["ui/lib/vendors"].reason
    assert states["web/Vendors"] == (False, "vendored")
    assert states["libs/vendors"] == (False, "vendored")
    assert states["php/vendors"] == (False, "vendored")
    assert "Folder named Vendors" in selection.states["web/Vendors"].reason
    # No licence or manifest (a license.h header is source), or one two folders down.
    assert states["ggml/src/ggml-cuda/vendors"] == (True, None)
    assert states["deep/vendors"] == (True, None)
    # The singular name needs no marker.
    _write(root, "app/vendor/x.js")
    assert _states(build_folder_selection(root))["app/vendor"] == (False, "vendored")


def test_hidden_folders_follow_include_hidden(tmp_path):
    root = tmp_path / "p"
    _write(root, ".config/tool.py")
    _write(root, "src/a.py")
    selection = build_folder_selection(root)
    state = selection.states[".config"]
    assert (state.checked, state.category, state.base_rules) == (False, "hidden", True)
    assert build_folder_selection(root, include_hidden=True).states[".config"].checked


# -- user overrides and precedence ------------------------------------------------------


def test_user_can_check_and_uncheck_folders_both_ways(tmp_path):
    root = _project(tmp_path / "p")
    choices = FolderChoices(include_folders=("tests",), exclude_folders=("src/util",))
    selection = build_folder_selection(root, choices)
    states = _states(selection)
    assert states["tests"][0] is True and selection.states["tests"].user_changed
    assert states["tests/fixtures"][0] is True  # follows its newly checked parent
    assert states["src/util"][0] is False and selection.states["src/util"].decision == "folder_flag"
    assert states["src"][0] is True
    assert selection.changed_choices() == {"tests": True, "src/util": False}


def test_precedence_folder_flags_then_category_flags_then_saved_then_defaults(tmp_path):
    root = _project(tmp_path / "p")
    # A category flag checks every folder of that kind...
    selection = build_folder_selection(root, FolderChoices(include_categories=("tests",)))
    assert selection.states["tests"].checked
    assert selection.states["tests"].decision == "category_flag"
    # ...but an explicit folder flag beats it.
    selection = build_folder_selection(
        root, FolderChoices(include_categories=("tests",), exclude_folders=("tests",))
    )
    assert not selection.states["tests"].checked
    assert selection.states["tests"].decision == "folder_flag"
    # A category flag beats a remembered choice, which beats the default.
    saved = (("tests", True), ("docs", False))
    selection = build_folder_selection(
        root, FolderChoices(exclude_categories=("tests",), saved=saved)
    )
    assert not selection.states["tests"].checked
    assert selection.states["tests"].decision == "category_flag"
    assert not selection.states["docs"].checked
    assert selection.states["docs"].decision == "saved"
    selection = build_folder_selection(root, FolderChoices(saved=saved))
    assert selection.states["tests"].checked and selection.states["tests"].decision == "saved"


def test_a_category_include_does_not_reach_inside_an_unchecked_folder(tmp_path):
    root = tmp_path / "p"
    _write(root, "third_party/lib/tests/test_x.py")
    _write(root, "tests/test_y.py")
    selection = build_folder_selection(root, FolderChoices(include_categories=("tests",)))
    assert selection.states["tests"].checked
    assert not selection.states["third_party/lib/tests"].checked


def test_conflicting_or_unsafe_choices_are_rejected(tmp_path):
    with pytest.raises(FolderSelectionError):
        FolderChoices(include_categories=("tests",), exclude_categories=("tests",))
    with pytest.raises(FolderSelectionError):
        FolderChoices(include_folders=("../outside",))
    with pytest.raises(FolderSelectionError):
        FolderChoices(include_folders=("C:\\code\\tests",))
    with pytest.raises(FolderSelectionError):
        FolderChoices(exclude_folders=("/etc",))
    with pytest.raises(FolderSelectionError):
        FolderChoices(include_categories=("docs",))


def test_windows_style_folder_flags_are_normalized(tmp_path):
    root = tmp_path / "p"
    _write(root, "pkg/tests/test_a.py")
    _write(root, "other/tests/test_b.py")
    choices = FolderChoices(include_folders=(".\\pkg\\tests\\",))
    assert choices.include_folders == ("pkg/tests",)
    selection = build_folder_selection(root, choices)
    assert selection.states["pkg/tests"].checked
    assert not selection.states["other/tests"].checked


def test_unmatched_folder_choices_are_reported(tmp_path):
    root = _project(tmp_path / "p")
    selection = build_folder_selection(root, FolderChoices(include_folders=("nope",)))
    assert selection.unmatched_flags == ["nope"]
    assert "nope" in selection.to_results()["choices"]["unmatched"]


def test_choices_are_rerooted_for_nested_project_reports():
    choices = FolderChoices(
        include_folders=("tests", "api/legacy", "web/x"),
        exclude_folders=("**/fixtures",),
        saved=(("api/docs", False), ("web/docs", True)),
    )
    child = choices.rerooted("api")
    assert child.include_folders == ("tests", "legacy")
    assert child.exclude_folders == ("**/fixtures",)
    assert child.saved == (("docs", False),)
    assert choices.rerooted(".") is choices


# -- remembered selection ---------------------------------------------------------------


def test_selection_is_remembered_per_scan_root_outside_the_project(tmp_path):
    root = _project(tmp_path / "p")
    other = _project(tmp_path / "q")
    path = save_folder_preferences(root, {"tests": True, "src/util": False})
    assert root not in path.parents
    assert path == folder_preferences_path(root)
    assert dict(load_folder_preferences(root)) == {"tests": True, "src/util": False}
    assert load_folder_preferences(other) == ()
    selection = build_folder_selection(root, FolderChoices(saved=load_folder_preferences(root)))
    assert selection.states["tests"].checked and not selection.states["src/util"].checked


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        json.dumps({"schema_version": "2.0", "folders": {}}),
        json.dumps({"schema_version": "1.0", "folders": {"tests": "yes"}}),
        json.dumps({"schema_version": "1.0", "folders": {}, "extra": 1}),
    ],
)
def test_malformed_saved_selection_is_rejected(tmp_path, content):
    root = _project(tmp_path / "p")
    path = folder_preferences_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    with pytest.raises(FolderSelectionError):
        load_folder_preferences(root)


def test_saved_selection_drops_unsafe_paths(tmp_path):
    root = _project(tmp_path / "p")
    path = folder_preferences_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"schema_version": "1.0", "folders": {"../x": True, "tests": True}}),
        encoding="utf-8",
    )
    assert load_folder_preferences(root) == (("tests", True),)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unavailable")
def test_linked_saved_selection_is_refused(tmp_path):
    root = _project(tmp_path / "p")
    path = folder_preferences_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps({"schema_version": "1.0", "folders": {}}), encoding="utf-8")
    path.symlink_to(target)
    with pytest.raises(FolderSelectionError):
        load_folder_preferences(root)


# -- the scan: only checked folders feed code metrics ------------------------------------


def test_code_metrics_use_only_checked_folders_and_purpose_built_checks_keep_inputs(tmp_path):
    root = _project(tmp_path / "p")
    results = _scan(root, tmp_path / "out")
    files = {row["path"] for row in results["files"]}
    assert "src/app.py" in files and "src/util/helpers.py" in files
    assert not any(path.startswith(("tests/", "third_party/")) for path in files)
    # Conventional CI configuration stays in the inventory, as before.
    assert ".github/workflows/ci.yml" in files
    # Complexity and source checks see only checked folders.
    language_paths = {row["path"] for row in results["language_analysis"]["files"]}
    assert "src/app.py" in language_paths
    assert "tests/test_app.py" not in language_paths
    assert "third_party/lib/lib.py" not in language_paths
    # Infrastructure files in unchecked folders still reach the infrastructure checks.
    assert "tests/docker/Dockerfile" in language_paths
    # Dependency manifests in unchecked folders are still inventoried.
    sources = {row["source_path"] for row in results["dependencies"]}
    assert "third_party/lib/requirements.txt" in sources
    # Testing evidence still sees that tests exist.
    finding_ids = {finding["id"] for finding in results["findings"]}
    assert "TESTS-DISCOVERED-001" in finding_ids
    selection = results["folder_selection"]
    kept = {row["path"]: row["files_by_kind"] for row in selection["kept_inputs"]}
    assert kept["tests"]["infrastructure"] == 1 and kept["tests"]["test_presence"] == 3
    assert kept["third_party"]["dependency_manifest"] == 1
    status = next(row for row in results["analyzers"] if row["name"] == "folder_selection")
    assert status["status"] == "completed"
    assert "not path-scoped" in status["message"]
    assert results["folder_selection_contract_version"] == "1.0"


def test_category_flag_brings_test_code_back_into_the_metrics(tmp_path):
    root = _project(tmp_path / "p")
    results = _scan(
        root, tmp_path / "out", folder_choices=FolderChoices(include_categories=("tests",))
    )
    files = {row["path"] for row in results["files"]}
    assert {"tests/test_app.py", "tests/fixtures/data.json"} <= files
    assert not any(path.startswith("third_party/") for path in files)


def test_checking_a_default_ignored_folder_includes_it(tmp_path):
    root = _project(tmp_path / "p")
    results = _scan(
        root, tmp_path / "out", folder_choices=FolderChoices(include_folders=("node_modules",))
    )
    files = {row["path"] for row in results["files"]}
    assert "node_modules/pkg/index.js" in files
    assert "dist/bundle.js" not in files


def test_discovery_filter_modes(tmp_path):
    root = _project(tmp_path / "p")
    selection = build_folder_selection(root, FolderChoices(include_folders=("node_modules",)))

    def paths(mode: str | None) -> set[str]:
        with folder_filter(selection.filter(mode) if mode else None):  # type: ignore[arg-type]
            return {entry.relative_path for entry in discover_files(root, include_hidden=True)}

    plain = paths(None)
    assert "node_modules/pkg/index.js" not in plain and "tests/test_app.py" in plain
    strict = paths("strict")
    assert "node_modules/pkg/index.js" in strict
    assert not any(path.startswith(("tests/", "third_party/")) for path in strict)
    purpose = paths("purpose_built")
    assert "tests/docker/Dockerfile" in purpose and "third_party/lib/requirements.txt" in purpose
    assert "tests/test_app.py" not in purpose and "third_party/lib/lib.py" not in purpose
    presence = paths("test_presence")
    assert "tests/test_app.py" in presence and "third_party/lib/lib.py" not in presence
    admit = paths("admit")
    assert plain | {"node_modules/pkg/index.js"} == admit


def test_secret_review_still_reads_unchecked_folders(tmp_path):
    root = _project(tmp_path / "p")
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    _write(root, "tests/settings.py", f'TOKEN = "{token}"\n')
    results = _scan(root, tmp_path / "out")
    review = results["secrets_crypto_review"]["secrets"]
    assert any(row["path"] == "tests/settings.py" for row in review["findings"])
    assert token not in (tmp_path / "out" / "results.json").read_text(encoding="utf-8")


# -- results.json: the tree can be rebuilt -----------------------------------------------


def _keys(schema: dict, name: str) -> tuple[set[str], set[str]]:
    definition = schema["$defs"][name] if name else schema
    return set(definition["required"]), set(definition["properties"])


def test_results_block_matches_the_published_schema(tmp_path):
    root = _project(tmp_path / "p")
    block = _scan(root, tmp_path / "out")["folder_selection"]
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert schema["$schema"].endswith("2020-12/schema")
    folder = next(row for row in block["entries"] if row["type"] == "folder")
    file_row = next(row for row in block["entries"] if row["type"] == "file")
    for name, value in (
        ("", block),
        ("FolderEntry", folder),
        ("FileEntry", file_row),
        ("KeptInput", block["kept_inputs"][0]),
        ("Removed", block["summary"]["removed"]),
    ):
        required, properties = _keys(schema, name)
        assert set(value) == required == properties, name
    properties = schema["properties"]
    for key in ("summary", "listing", "choices", "notes", "categories"):
        assert (
            set(block[key])
            == set(properties[key]["required"])
            == set(properties[key]["properties"])
        ), key


def test_tree_can_be_reconstructed_from_results(tmp_path):
    root = _project(tmp_path / "p")
    choices = FolderChoices(include_folders=("tests/fixtures",), exclude_folders=("docs",))
    results = _scan(root, tmp_path / "out", folder_choices=choices)
    entries = results["folder_selection"]["entries"]
    folders = {row["path"]: row for row in entries if row["type"] == "folder"}
    assert folders["."]["parent"] is None
    children: dict[str, list[str]] = {}
    for row in entries:
        if row["path"] != ".":
            assert row["parent"] in folders, row["path"]
            children.setdefault(row["parent"], []).append(row["path"])
    # The rebuilt tree has the same checked states as the selection the scan used.
    expected = build_folder_selection(root, choices, exclude_paths=((tmp_path / "out").resolve(),))
    for path, state in expected.states.items():
        assert folders[path]["checked"] is state.checked, path
        assert folders[path]["default_checked"] is state.default_checked, path
    assert folders["tests"]["checked"] is False and folders["tests/fixtures"]["checked"] is True
    assert folders["tests/fixtures"]["user_changed"] is True
    assert folders["docs"]["user_changed"] is True and folders["docs"]["checked"] is False
    assert "tests/fixtures/data.json" in children["tests/fixtures"]
    file_rows = {row["path"]: row for row in entries if row["type"] == "file"}
    assert file_rows["tests/fixtures/data.json"]["checked"] is True
    assert file_rows["tests/test_app.py"]["checked"] is False
    # Folder counts add up from the listed files and subfolders.
    assert folders["tests"]["file_count"] == 3
    assert folders["src"]["line_count"] == sum(
        row["line_count"] for row in file_rows.values() if row["path"].startswith("src/")
    )
    # Collapsed dependency folders are counted but not listed.
    assert folders["node_modules"]["contents_listed"] is False
    assert folders["node_modules"]["file_count"] == 1
    assert not any(path.startswith("node_modules/") for path in file_rows)
    assert results["folder_selection"]["listing"]["complete"] is True


def test_very_large_trees_are_bounded_and_flagged(tmp_path):
    root = tmp_path / "p"
    for index in range(30):
        _write(root, f"pkg{index:02}/sub/a.py")
        _write(root, f"pkg{index:02}/sub/b.py")
    _write(root, "pkg00/sub/tests/test_a.py")
    selection = build_folder_selection(root)
    compact = selection.to_results(max_entries=50)
    assert compact["listing"]["compacted"] is True
    assert compact["listing"]["files_listed"] == 0
    assert not any(row["type"] == "file" for row in compact["entries"])
    assert any("File rows were left out" in note for note in compact["listing"]["notes"])
    bounded = selection.to_results(max_entries=50, max_folders=10)
    listed = {row["path"] for row in bounded["entries"]}
    assert bounded["listing"]["folders_listed"] < bounded["listing"]["folders_total"]
    # Unchecked folders and their parents are always kept, so the tree stays connected.
    assert {"pkg00/sub/tests", "pkg00/sub", "pkg00", "."} <= listed
    assert all(row["parent"] in listed for row in bounded["entries"] if row["path"] != ".")
    assert any("Only" in note for note in bounded["listing"]["notes"])
    truncated = FolderSelection(walk_folders(root, max_folders=5), FolderChoices())
    result = truncated.to_results()
    assert result["status"] == "partial" and result["listing"]["complete"] is False
    assert any("stopped" in note for note in result["listing"]["notes"])


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unavailable")
def test_walk_never_follows_links_or_loops(tmp_path):
    root = tmp_path / "p"
    _write(root, "src/a.py")
    outside = tmp_path / "outside"
    _write(outside, "secret/b.py")
    try:
        (root / "loop").symlink_to(root, target_is_directory=True)
        (root / "src" / "away").symlink_to(outside, target_is_directory=True)
        (root / "src" / "link.py").symlink_to(outside / "secret" / "b.py")
    except OSError:
        pytest.skip("symlinks not permitted")
    tree = walk_folders(root)
    assert set(tree.folders) == {".", "src"}
    assert tree.symlinks_skipped == 3
    assert [record.path for record in tree.files] == ["src/a.py"]


# -- --list-folders and unattended flags -------------------------------------------------


def test_list_folders_prints_the_tree_and_scans_nothing(tmp_path, capsys):
    root = _project(tmp_path / "p")
    output = tmp_path / "out"
    assert main(["scan", str(root), "--output", str(output), "--list-folders"]) == 0
    text = capsys.readouterr().out
    assert not output.exists()
    assert "[x] src/" in text.replace("  ", " ") or "[x] src/" in text
    assert "[ ] tests/" in text and "Test folder" in text
    assert "[ ] third_party/" in text and "[ ] node_modules/" in text
    assert "Unchecked:" in text and "file(s)" in text
    assert "--include-tests" in text and "Precedence" in text
    assert "not path-scoped" in text


def test_list_folders_applies_flags_and_reports_precedence(tmp_path, capsys):
    root = _project(tmp_path / "p")
    code = main(
        [
            "scan",
            str(root),
            "--list-folders",
            "--include-tests",
            "--exclude-folder",
            "tests/fixtures",
            "--include-folder",
            "third_party",
        ]
    )
    assert code == 0
    text = capsys.readouterr().out
    assert "[x] tests/" in text
    assert "[ ]   fixtures/" in text
    assert "[x] third_party/" in text


def test_conflicting_category_flags_are_refused(tmp_path, capsys):
    root = _project(tmp_path / "p")
    assert main(["scan", str(root), "--list-folders", "--include-tests", "--exclude-tests"]) == 2
    assert "both included and excluded" in capsys.readouterr().err
    assert main(["scan", str(root), "--list-folders", "--include-folder", "../x"]) == 2
    assert "must not contain" in capsys.readouterr().err


def test_unattended_scan_passes_flags_and_saved_choices(tmp_path, monkeypatch):
    root = _project(tmp_path / "p")
    captured: dict = {}
    monkeypatch.setattr(
        "codespyglass.cli.write_scan", lambda *args, **kwargs: captured.update(kwargs)
    )
    base = [
        "scan",
        str(root),
        "--output",
        str(tmp_path / "out"),
        "--minimal",
        "--contact-name",
        "Owner",
        "--contact-email",
        "owner@example.com",
    ]
    assert (
        main(
            [*base, "--include-vendored", "--exclude-folder", "docs", "--save-project-preferences"]
        )
        == 0
    )
    choices = captured["folder_choices"]
    assert choices.include_categories == ("vendored",)
    assert choices.exclude_folders == ("docs",)
    assert dict(load_folder_preferences(root)) == {"docs": False, "third_party": True}
    # A later run without flags applies the remembered choices.
    captured.clear()
    assert main(base) == 0
    assert dict(captured["folder_choices"].saved) == {"docs": False, "third_party": True}


# -- reports ----------------------------------------------------------------------------


def test_reports_show_scope_and_link_to_the_tree(tmp_path):
    root = _project(tmp_path / "p")
    output = tmp_path / "out"
    _scan(root, output)
    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert "## Folder selection" in markdown
    assert "evidence.html#section=folders" in markdown
    assert "| tests/ | Test folder" in markdown
    assert "not path-scoped" in markdown
    html = (output / "report.html").read_text(encoding="utf-8")
    assert 'id="folder-selection"' in html and "section=folders" in html
    evidence = (output / "evidence.html").read_text(encoding="utf-8")
    assert "'folders','Folder selection tree'" in evidence
    # No file contents reach the reports.
    assert "requests==2.31.0" not in markdown and "value += 11" not in markdown


# -- the guided tree -------------------------------------------------------------------


def _drive(root: Path, answers: list[str]):
    told: list[str] = []
    iterator = iter(answers)
    choices, selection = choose_folders(root, lambda prompt: next(iterator), told.append)
    return choices, selection, "\n".join(told)


def test_guided_tree_toggles_expands_and_offers_quick_actions(tmp_path):
    root = _project(tmp_path / "p")
    _, selection, text = _drive(root, [""])
    assert "[ ] tests/" in text and "Test folder" in text
    assert "Unchecked:" in text
    assert not selection.states["tests"].checked
    # Toggle by path, then by number.
    choices, selection, _ = _drive(root, ["tests", ""])
    assert selection.states["tests"].checked and ("tests", True) in choices.interactive
    rows = text.splitlines()
    number = next(int(line.split(".")[0]) for line in rows if "[x] src/" in line)
    _, selection, _ = _drive(root, [str(number), ""])
    assert not selection.states["src"].checked
    # Open a folder to see inside, then check everything, then restore defaults.
    tests_number = next(int(line.split(".")[0]) for line in rows if "[ ] tests/" in line)
    _, selection, text = _drive(root, [f"+{tests_number}", "all", ""])
    assert "fixtures/" in text
    assert all(state.checked for state in selection.states.values())
    _, selection, _ = _drive(root, ["all", "defaults", ""])
    assert not selection.states["tests"].checked and selection.states["src"].checked
    # Only source folders: docs/ holds no source code, so it is unchecked.
    _, selection, _ = _drive(root, ["source", ""])
    assert not selection.states["docs"].checked and selection.states["src"].checked
    assert not selection.states["tests"].checked


def test_guided_tree_rejects_unknown_input_and_can_be_cancelled(tmp_path):
    root = _project(tmp_path / "p")
    _, _, text = _drive(root, ["999", "nonsense/path", "+999", ""])
    assert "not a listed number or folder" in text
    with pytest.raises(FolderSelectionCancelled):
        _drive(root, ["q"])


def test_guided_flow_offers_the_tree_and_remembers_the_choice(
    tmp_path, monkeypatch, real_folder_prompt
):
    root = _project(tmp_path / "project")
    monkeypatch.setenv("CODESPYGLASS_CONFIG_DIR", str(tmp_path / "settings"))
    monkeypatch.delenv("CODESPYGLASS_REPORTS_DIR", raising=False)
    calls: list[dict] = []

    def scan(**kwargs):
        calls.append(kwargs)
        kwargs["output"].mkdir(parents=True, exist_ok=True)
        (kwargs["output"] / "report.html").write_text("report")

    monkeypatch.setattr(wizard, "write_scan", scan)
    monkeypatch.setattr(wizard, "_recommend", lambda root: [])
    monkeypatch.setattr(wizard, "_prepare", lambda ids, root: [])
    prompts: list[str] = []
    answers = iter(
        [
            "composition,quality,tests",
            str(root),
            "Report Contact",
            "contact@example.com",
            "",
            "tests",
            "",
        ]
    )

    def ask(prompt: str) -> str:
        prompts.append(prompt)
        return next(answers)

    status = wizard.run_setup_wizard(
        input_fn=ask, output_fn=lambda line: None, open_fn=lambda uri: True
    )
    assert status == 0
    assert any(prompt.startswith("Folders") for prompt in prompts)
    choices = calls[0]["folder_choices"]
    assert ("tests", True) in choices.interactive
    assert dict(load_folder_preferences(root)) == {"tests": True}


def test_list_text_is_plain_ascii_for_any_terminal(tmp_path):
    root = _project(tmp_path / "p")
    text = list_folders_text(build_folder_selection(root), "p")
    assert text.isascii()


def test_nested_ci_files_under_checked_folders_stay_in_the_inventory(tmp_path):
    root = tmp_path / "p"
    _write(root, "api/main.py")
    _write(root, "api/.gitlab-ci.yml", "stages: [test]\n")
    _write(root, "api/.env", "TOKEN=x\n")
    files = {row["path"] for row in _scan(root, tmp_path / "out")["files"]}
    assert "api/.gitlab-ci.yml" in files
    assert "api/.env" not in files


def test_checking_a_hidden_folder_admits_its_files_but_not_hidden_files(tmp_path):
    root = tmp_path / "p"
    _write(root, "src/a.py")
    _write(root, ".config/tool.py")
    _write(root, ".config/.secret", "x\n")
    default = {row["path"] for row in _scan(root, tmp_path / "one")["files"]}
    assert ".config/tool.py" not in default
    checked = {
        row["path"]
        for row in _scan(
            root, tmp_path / "two", folder_choices=FolderChoices(include_folders=(".config",))
        )["files"]
    }
    assert ".config/tool.py" in checked and ".config/.secret" not in checked


def test_ut_folders_are_test_folders_and_docs_spec_folders_are_not(tmp_path):
    # Issue #214: C/C++ ``ut_*`` folders hold unit tests; ``doc/specs`` holds design documents.
    root = tmp_path / "p"
    for relative in (
        "src/host/ut_host/ScreenBufferTests.cpp",
        "src/output_dir/main.cpp",
        "doc/specs/feature/spec.md",
        "docs/api/specs/x.md",
        "spec/models/user_spec.rb",
    ):
        _write(root, relative)
    states = _states(build_folder_selection(root))
    assert states["src/host/ut_host"] == (False, "tests")
    assert states["spec"] == (False, "tests")
    for path in ("src/output_dir", "doc/specs", "docs/api/specs"):
        assert states[path] == (True, None), path
    assert is_test_folder_name("ut_host") and not is_test_folder_name("output")


def test_only_subfolders_of_a_top_level_deps_folder_are_vendored(tmp_path):
    # nodejs/node layout (issue #208); deps/ itself and deeper deps/ folders stay checked.
    root = tmp_path / "p"
    for relative in (
        "deps/common.gypi",
        "deps/openssl/crypto/aes.c",
        "deps/v8/src/api.cc",
        "src/deps/resolver/walk.py",
        "src/deps.py",
    ):
        _write(root, relative)
    selection = build_folder_selection(root)
    states = _states(selection)
    assert states["deps"] == (True, None)
    for path in ("deps/openssl", "deps/v8"):
        assert states[path] == (False, "vendored"), path
        assert "heuristic" in (selection.states[path].reason or "")
    assert states["deps/openssl/crypto"][0] is False
    assert states["src/deps"] == (True, None)
    assert states["src/deps/resolver"] == (True, None)


def test_a_capitalised_top_level_deps_folder_is_vendored_too(tmp_path):
    # Its own root: "Deps" and "deps" are one folder on case-insensitive filesystems (the default
    # on macOS and Windows), so they must not share a tree.
    root = tmp_path / "p"
    _write(root, "Deps/Sqlite/sqlite3.c")
    selection = build_folder_selection(root)
    states = _states(selection)
    assert states["Deps/Sqlite"] == (False, "vendored")
    assert "heuristic" in (selection.states["Deps/Sqlite"].reason or "")
