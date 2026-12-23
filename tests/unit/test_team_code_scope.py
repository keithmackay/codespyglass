"""Generated and vendored code is classified, measured and kept, but never graded (#19).

Findings, examples, totals and grades that judge the team's code use only files for
which ``counts_as_team_code`` is true. The tests drive the real scan path so the
scan-scoped ``--vendored`` declaration is exercised wherever analyzers actually run.
"""

import json
import subprocess
from pathlib import Path

import pytest

from codespyglass.analyzers.dependencies import Dependency, team_dependencies
from codespyglass.file_classification import (
    NOT_GRADED_NOTE,
    counts_as_team_code,
    team_code_entries,
)
from codespyglass.folder_selection import FolderChoices
from codespyglass.languages.runner import SourceAnalysis, pack_findings, rules
from codespyglass.languages.source_origin import declared_vendored_paths
from codespyglass.scan import write_scan

# A Python function with twelve branches: over the cyclomatic review limit of 10.
COMPLEX_PY = (
    "import hashlib\n\n\ndef tangled(value):\n"
    + "".join(f"    if value == {index}:\n        value += {index}\n" for index in range(12))
    + "    return hashlib.md5(str(value).encode()).hexdigest()\n"
)
COMPLEX_RS = (
    "pub fn tangled(mut value: i32) -> i32 {\n"
    + "".join(f"    if value == {index} {{ value += {index}; }}\n" for index in range(12))
    + "    unsafe { value += 1; }\n    value\n}\n"
)
COMPLEX_GO = (
    "package demo\n\nfunc Tangled(value int) int {\n"
    + "".join(f"\tif value == {index} {{\n\t\tvalue += {index}\n\t}}\n" for index in range(12))
    + "\treturn value\n}\n"
)
BROKEN_GO = "package demo\n\nfunc broken( {{{ this is not go\n"
SCHEMA_SQL = "CREATE TABLE documents (\n  id INTEGER,\n  body JSONB\n);\n"
PROTO = 'syntax = "proto3";\nmessage Ping { string id = 1; }\n'

# Three kinds of code that is not the team's: a declared vendored folder, a
# conventional third-party folder, and conventional generated filenames.
NOT_TEAM_PREFIXES = ("upstream/", "third_party/")
GENERATED_FILES = ("app/gen/model_pb2.py", "app/gen/api.pb.go")


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _source_set(root: Path, prefix: str) -> None:
    _write(root, f"{prefix}main.py", COMPLEX_PY)
    _write(root, f"{prefix}lib.rs", COMPLEX_RS)
    _write(root, f"{prefix}service.go", COMPLEX_GO)
    _write(root, f"{prefix}broken.go", BROKEN_GO)
    _write(root, f"{prefix}schema.sql", SCHEMA_SQL)
    _write(root, f"{prefix}api.proto", PROTO)
    _write(root, f"{prefix}database.yml", "adapter: postgresql\n")


def _fixture(root: Path) -> Path:
    _source_set(root, "app/")
    _source_set(root, "upstream/")
    _source_set(root, "third_party/lib/")
    _write(root, GENERATED_FILES[0], COMPLEX_PY)
    _write(root, GENERATED_FILES[1], COMPLEX_GO)
    return root


def _not_team(path: str | None) -> bool:
    return bool(path) and (path.startswith(NOT_TEAM_PREFIXES) or path in GENERATED_FILES)


@pytest.fixture(scope="module")
def scanned(tmp_path_factory) -> dict:
    base = tmp_path_factory.mktemp("team-code")
    root = _fixture(base / "project")
    output = base / "out"
    write_scan(
        root,
        output,
        vulnerability_mode=None,
        include_package_licenses=False,
        vendored=("upstream",),
        # Vendored folders are unchecked by default (#161); this suite measures how
        # included vendored code is labelled and left ungraded, so it checks them in.
        folder_choices=FolderChoices(include_categories=("vendored",)),
    )
    return json.loads((output / "results.json").read_text(encoding="utf-8"))


def test_raw_measurements_keep_every_file_with_its_origin(scanned):
    origins = {row["path"]: row["source_origin"] for row in scanned["language_analysis"]["files"]}
    assert origins["app/lib.rs"] == "project"
    assert origins["upstream/lib.rs"] == "vendor"
    assert origins["third_party/lib/lib.rs"] == "vendor"
    assert origins["app/gen/model_pb2.py"] == "generated"
    assert origins["app/gen/api.pb.go"] == "generated"
    # The vendored function is still measured; it is only not graded.
    vendored = next(
        row for row in scanned["language_analysis"]["files"] if row["path"] == "upstream/lib.rs"
    )
    assert vendored["functions"]


@pytest.mark.parametrize(
    ("finding_id", "team_path"),
    [
        ("COMPLEXITY-HOTSPOT-001", "app/main.py"),
        ("COMPLEXITY-RUST-HOTSPOT-001", "app/lib.rs"),
        ("COMPLEXITY-GO-HOTSPOT-001", "app/service.go"),
        ("LANG-GO-INCOMPLETE-001", "app/broken.go"),
        ("LANG-SQL-INCOMPLETE-001", "app/schema.sql"),
        ("SEC-RUST-UNSAFE-001", "app/lib.rs"),
        ("SEC-PY-HASH-WEAK-001", "app/main.py"),
        ("DATA-STORAGE-SHAPE-EVIDENCE-001", "app/schema.sql"),
        ("DATA-DATABASE-EVIDENCE-001", "app/database.yml"),
        ("STANDARDS-EVIDENCE-001", "app/api.proto"),
    ],
)
def test_findings_cite_team_code_only(scanned, finding_id, team_path):
    finding = next(row for row in scanned["findings"] if row["id"] == finding_id)
    paths = {evidence.get("path") for evidence in finding["evidence"]}
    assert team_path in paths
    assert not [path for path in paths if _not_team(path)]


def test_pack_findings_count_left_out_items_in_an_informational_line(scanned):
    findings = {row["id"]: row for row in scanned["findings"]}
    rust = findings["COMPLEXITY-RUST-HOTSPOT-001"]
    assert rust["summary"].startswith("1 function(s)")
    assert f"2 more function(s) {NOT_GRADED_NOTE}." in rust["limitations"]
    unsafe = findings["SEC-RUST-UNSAFE-001"]
    assert "1 candidate(s)" in unsafe["summary"]
    assert f"2 more candidate(s) {NOT_GRADED_NOTE}." in unsafe["limitations"]
    # The informational line never changes the rule's own severity.
    rule = next(item for item in rules("rust") if item.id == "SEC-RUST-UNSAFE-001")
    assert unsafe["severity"] == rule.severity
    go = findings["LANG-GO-INCOMPLETE-001"]
    assert "1/2 file(s)" in go["summary"]
    assert f"2 more file(s) {NOT_GRADED_NOTE}." in go["limitations"]


def test_totals_grades_and_examples_leave_out_generated_and_vendored_code(scanned):
    priorities = {row["metric_id"]: row for row in scanned["priority_assessments"]}
    for metric_id in (
        "maintainability.branching",
        "maintainability.function_length",
        "maintainability.nesting",
        "security.source_patterns",
    ):
        row = priorities[metric_id]
        cited = [example.get("path") for example in row.get("examples", [])]
        assert not [path for path in cited if _not_team(path)], metric_id
        assert not any(prefix in json.dumps(row) for prefix in NOT_TEAM_PREFIXES), metric_id
    # One complex function per team language (Python, Rust, Go): 3 measured functions.
    assert priorities["maintainability.branching"]["summary"].startswith("3 of 3 functions")
    assessments = {row["metric_id"]: row for row in scanned["metric_assessments"]}
    refs = json.dumps(assessments["code.security.python"])
    assert "upstream" not in refs and "third_party" not in refs


def test_analyzer_messages_count_what_was_not_graded(scanned):
    analyzers = {row["name"]: row for row in scanned["analyzers"]}
    assert (
        "more Python file(s) in generated, vendored, test-fixture or type-declaration code"
        in analyzers["complexity"]["message"]
    )
    assert (
        "more file(s) in generated, vendored, test-fixture or type-declaration code"
        in analyzers["data_layer"]["message"]
    )


def test_subproject_inside_a_vendored_folder_is_vendored_in_full(tmp_path):
    root = tmp_path / "system"
    _write(root, "app/main.py", COMPLEX_PY)
    _write(root, "libs/upstream/lib.rs", COMPLEX_RS)
    _write(root, "libs/upstream/main.py", COMPLEX_PY)
    for repository in ("app", "libs/upstream"):
        subprocess.run(["git", "init", "-q", str(root / repository)], check=True)
    output = tmp_path / "report"
    write_scan(
        root,
        output,
        vulnerability_mode=None,
        include_package_licenses=False,
        report_layout="subprojects",
        activity_view="separate",
        vendored=("libs/upstream",),
    )
    collection = json.loads((output / "collection.json").read_text(encoding="utf-8"))
    reports = {
        row["path"]: json.loads((output / row["results_path"]).read_text(encoding="utf-8"))
        for row in collection["reports"]
    }
    upstream = reports["libs/upstream"]
    assert upstream["scope"]["vendored_patterns"] == ["**"]
    assert {row["source_origin"] for row in upstream["language_analysis"]["files"]} == {"vendor"}
    graded = {
        row["id"]
        for row in upstream["findings"]
        if row["id"].startswith(("COMPLEXITY-", "SEC-RUST", "SEC-PY"))
    }
    assert graded == set()
    app_findings = {row["id"] for row in reports["app"]["findings"]}
    assert {"COMPLEXITY-HOTSPOT-001", "SEC-PY-HASH-WEAK-001"} <= app_findings


@pytest.mark.parametrize(
    ("path", "origin", "expected"),
    [
        ("app/main.py", None, True),
        ("app/main.py", "project", True),
        ("app/main.py", "unknown", True),
        ("app/main.py", "vendor", False),
        ("app/main.py", "generated", False),
        ("third_party/x/main.py", None, False),
        ("coverage/report.js", None, False),
        ("app/model_pb2.py", None, False),
        ("upstream/main.py", None, False),
        (None, None, True),
    ],
)
def test_counts_as_team_code(path, origin, expected):
    with declared_vendored_paths(("upstream",)):
        assert counts_as_team_code(path, origin) is expected


def test_declaration_is_read_per_scan_not_cached_across_scans():
    with declared_vendored_paths(("upstream",)):
        assert not counts_as_team_code("upstream/main.py")
    assert counts_as_team_code("upstream/main.py")


def test_team_code_entries_and_dependencies_split_and_count():
    class Entry:
        def __init__(self, relative_path: str) -> None:
            self.relative_path = relative_path

    with declared_vendored_paths(("upstream",)):
        kept, left_out = team_code_entries([Entry("app/a.py"), Entry("upstream/b.py")])
        assert [entry.relative_path for entry in kept] == ["app/a.py"]
        assert left_out == 1
        team, dropped = team_dependencies(
            [
                Dependency("pypi", "only-upstream", "1", "upstream/requirements.txt"),
                Dependency(
                    "pypi",
                    "both",
                    "1",
                    "upstream/requirements.txt",
                    source_paths=("upstream/requirements.txt", "requirements.txt"),
                ),
            ]
        )
    assert dropped == 1
    assert [(row.name, row.source_path) for row in team] == [("both", "requirements.txt")]


def test_pack_findings_with_only_vendored_files_raise_nothing():
    vendored = SourceAnalysis(
        "upstream/broken.go",
        "go",
        "partial",
        "tree-sitter",
        "1",
        None,
        None,
        "Source is malformed.",
        source_origin="vendor",
    )
    assert pack_findings([vendored]) == []
