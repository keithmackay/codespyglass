"""--assess-vendored gives a vendored tree its own section and leaves the team's results alone."""

import json
import os
import subprocess
from pathlib import Path

import pytest

from codespyglass.cli import main
from codespyglass.folder_selection import FolderChoices, build_folder_selection
from codespyglass.insights.vendored_assessment import AssessedTrees, build_vendored_assessment
from codespyglass.languages.source_origin import declared_vendored_paths
from codespyglass.priorities import function_level
from codespyglass.renderers.vendored_assessment import (
    TITLE,
    render_vendored_assessment_html,
    render_vendored_assessment_markdown,
)
from codespyglass.scan import write_scan

GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "Dev",
    "GIT_AUTHOR_EMAIL": "dev@example.invalid",
    "GIT_COMMITTER_NAME": "Dev",
    "GIT_COMMITTER_EMAIL": "dev@example.invalid",
}


def _branchy(count: int) -> str:
    body = "".join(f"    if x == {i}:\n        return {i}\n" for i in range(count))
    return f"def pick(x):\n{body}    return eval(x)\n"


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=root, env=GIT_ENV, check=True, capture_output=True)


@pytest.fixture(scope="module")
def repo(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("repo")
    (root / "app").mkdir()
    (root / "upstream" / "lib").mkdir(parents=True)
    (root / "app" / "main.py").write_text(_branchy(28))
    (root / "upstream" / "lib" / "big.py").write_text(_branchy(30))
    (root / "upstream" / "requirements.txt").write_text("flask==1.0\n")
    _git(root, "init", "-q")
    for change in range(12):
        for path in ("app/main.py", "upstream/lib/big.py"):
            with (root / path).open("a") as handle:
                handle.write(f"# change {change}\n")
        _git(root, "add", ".")
        _git(root, "commit", "-qm", f"change {change}")
    return root


def _scan(repo: Path, output: Path, **options) -> dict:
    write_scan(repo, output, vulnerability_mode=None, include_package_licenses=False, **options)
    return json.loads((output / "results.json").read_text())


@pytest.fixture(scope="module")
def scans(repo: Path, tmp_path_factory: pytest.TempPathFactory) -> tuple[dict, dict, Path]:
    out = tmp_path_factory.mktemp("out")
    plain = _scan(repo, out / "plain", vendored=("upstream",))
    assessed = _scan(repo, out / "assessed", assess_vendored=("upstream",))
    return plain, assessed, out


def test_first_party_results_are_identical_with_and_without_the_option(scans) -> None:
    plain, assessed, _ = scans
    assert plain["priority_assessments"] == assessed["priority_assessments"]
    assert plain["findings"] == assessed["findings"]
    assert plain["scope"] == assessed["scope"]
    assert plain["project_structure"] == assessed["project_structure"]
    section = assessed["insights"].pop("vendored_assessment")
    assert section["trees"]
    assert "vendored_assessment" not in plain["insights"]
    assert plain["insights"].keys() == assessed["insights"].keys()
    for key in ("brief", "hotspots", "hidden_coupling", "knowledge", "module_graph"):
        assert plain["insights"][key] == assessed["insights"][key], key
    assert [row["path"] for row in plain["insights"]["hotspots"]] == ["app/main.py"]


def test_assessed_trees_stay_unchecked_and_feed_no_language_metric(scans) -> None:
    # Decision B on #127: the tree stays out of the folder selection and every total; its
    # files are read for the separate section alone.
    plain, _, out = scans
    assessed = json.loads((out / "assessed" / "results.json").read_text())
    assert plain["project_structure"] == assessed["project_structure"]
    assert plain["language_analysis"] == assessed["language_analysis"]
    assert plain["files"] == assessed["files"]
    assert plain["metric_assessments"] == assessed["metric_assessments"]
    assert plain["folder_selection"] == assessed["folder_selection"]
    for data in (plain, assessed):
        assert not any(
            row["path"].startswith("upstream/") for row in data["language_analysis"]["files"]
        )
        assert not any(row["path"].startswith("upstream/") for row in data["files"])
    (tree,) = assessed["insights"]["vendored_assessment"]["trees"]
    assert tree["source_files"] == 1 and tree["complexity"]["functions"] == 1


def test_the_vendored_tree_has_complexity_and_hotspots_of_its_own(scans) -> None:
    out = scans[2]
    data = json.loads((out / "assessed" / "results.json").read_text())
    (tree,) = data["insights"]["vendored_assessment"]["trees"]
    (row,) = data["project_structure"]["vendored_trees"]["trees"]
    assert (tree["path"], tree["tree_id"]) == ("upstream", row["id"])
    branching = tree["complexity"]["checks"][0]
    # Thirty ifs and the function itself.
    assert (branching["worst"], branching["level"], branching["over_limit"]) == (31, 2, 1)
    assert branching["examples"] == [{"path": "upstream/lib/big.py", "line": 1, "value": 31}]
    (hotspot,) = tree["hotspots"]["rows"]
    assert (hotspot["path"], hotspot["recent_commits"]) == ("upstream/lib/big.py", 12)
    assert [item["name"] for item in tree["dependencies"]["rows"]] == ["flask"]
    assert tree["code_patterns"]["total"] == 1
    assert tree["duplication"]["status"] == "not_measured"


def test_both_reports_show_the_labelled_section(scans) -> None:
    out = scans[2]
    html = (out / "assessed" / "report.html").read_text()
    text = (out / "assessed" / "report.md").read_text()
    assert 'id="vendored-assessment"' in html and "<h3>Vendored: upstream</h3>" in html
    assert f"## {TITLE}" in text and "### Vendored: upstream" in text
    assert "| upstream/lib/big.py | 12 | 31 | 1 |" in text
    assert "Advisory matches: not checked." in text
    for name in ("report.html", "report.md"):
        assert TITLE not in (out / "plain" / name).read_text()


def test_cli_passes_the_option(repo: Path, tmp_path: Path) -> None:
    arguments = ["scan", str(repo), "--minimal", "--output", str(tmp_path / "out")]
    assert main([*arguments, "--assess-vendored", "upstream", "--assess-vendored", "nope"]) == 0
    data = json.loads((tmp_path / "out" / "results.json").read_text())
    section = data["insights"]["vendored_assessment"]
    assert data["scope"]["vendored_patterns"] == ["upstream", "nope"]
    assert section["unmatched_patterns"] == ["nope"]
    # Git history is not read in a minimal scan: unknown, not an empty result.
    assert section["trees"][0]["hotspots"]["status"] == "not_checked"
    text = (tmp_path / "out" / "report.md").read_text()
    assert "Change hotspots: not checked" in text
    assert "in this report matched --assess-vendored nope" in text


def test_nested_reports_assess_the_part_they_cover(repo: Path, tmp_path: Path) -> None:
    root = tmp_path / "root"
    for name in ("team", "copy"):
        (root / name).mkdir(parents=True)
        (root / name / "pyproject.toml").write_text(f'[project]\nname = "{name}"\nversion = "1"\n')
        (root / name / "code.py").write_text(_branchy(12))
    write_scan(
        root,
        tmp_path / "out",
        vulnerability_mode=None,
        include_package_licenses=False,
        report_layout="subprojects",
        assess_vendored=("copy",),
    )
    found = {}
    for path in (tmp_path / "out").rglob("results.json"):
        data = json.loads(path.read_text())
        found[data["root_label"]] = data["insights"]["vendored_assessment"]["trees"]
    assert sorted(len(trees) for trees in found.values()) == [0, 1]
    assert [tree["path"] for trees in found.values() for tree in trees] == ["."]


def _payload(rows: list[dict], **extra) -> dict:
    return {
        "files": [{"path": row["path"]} for row in rows],
        "language_analysis": {"files": rows},
        **extra,
    }


def _source(path: str, *, status: str = "completed", score: int = 2) -> dict:
    return {
        "path": path,
        "status": status,
        "metric_profile": "syntax-decisions-v1",
        "functions": [{"line": 1, "end_line": 3, "cyclomatic": score, "nesting": 1}],
        "security": None,
    }


def _assess(payload: dict, *patterns: str, changed: tuple[str, ...] = ()) -> dict:
    with declared_vendored_paths(patterns):
        return build_vendored_assessment(
            payload,
            AssessedTrees(payload, patterns),
            changed=changed,
            rank_hotspots=lambda scores: [],
        )


def _markdown(data: dict, breakdown: dict | None = None) -> str:
    return "\n".join(
        render_vendored_assessment_markdown({"vendored_assessment": data}, breakdown, cell=str)
    )


def test_only_selected_vendored_code_is_assessed() -> None:
    payload = _payload([_source("a/x.py"), _source("a/x_pb2.py"), _source("b/y.py")])
    (tree,) = _assess(payload, "a")["trees"]
    # Generated code in the tree and code outside it are left out.
    assert (tree["path"], tree["source_files"]) == ("a", 1)


def test_two_trees_stay_apart() -> None:
    payload = _payload([_source("libs/a/x.py", score=12), _source("libs/b/y.py")])
    trees = _assess(payload, "libs/*")["trees"]
    assert [tree["path"] for tree in trees] == ["libs/a", "libs/b"]
    assert [tree["complexity"]["checks"][0]["worst"] for tree in trees] == [12, 2]


def test_unmeasured_files_cannot_earn_a_green_rating() -> None:
    payload = _payload([_source("a/x.py"), _source("a/y.py", status="partial")])
    (tree,) = _assess(payload, "a")["trees"]
    assert tree["complexity"]["checks"][0]["level"] is None
    assert tree["dependencies"] is None
    text = "\n".join(
        render_vendored_assessment_markdown(
            {"vendored_assessment": _assess(payload, "a")}, None, cell=str
        )
    )
    assert "| Not rated |" in text
    assert "Risky code patterns: not checked" in text
    assert "Declared dependencies: not checked." in text


@pytest.mark.parametrize(
    ("worst", "complete", "level"),
    [(60, True, 1), (6, True, 4), (5, True, 5), (6, False, None), (11, False, 3)],
)
def test_function_level(worst: int, complete: bool, level: int | None) -> None:
    assert function_level(worst, (50, 21, 11, 6), complete) == level


def test_repository_text_is_escaped() -> None:
    from html import escape

    payload = _payload([_source("a/<img>.py", score=40)])
    html = render_vendored_assessment_html(
        {"vendored_assessment": _assess(payload, "a")}, None, escape=lambda v: escape(str(v))
    )
    assert "<img>" not in html and "&lt;img&gt;" in html


def test_counts_that_may_be_too_low_say_so() -> None:
    payload = _payload([_source("a/x.py")])
    data = _assess(payload, "a")
    row = {
        "id": data["trees"][0]["tree_id"],
        "files": 1,
        "lines": 3,
        "loc": 3,
        "advisories": {"high": 1},
        "advisories_shared": 0,
        "secrets": 5,
        "cryptography": 0,
    }
    breakdown = {
        "trees": [row],
        "partial_checks": ["advisories"],
        "not_attributed": {"secrets": 2, "cryptography": 0},
    }
    text = "\n".join(
        render_vendored_assessment_markdown({"vendored_assessment": data}, breakdown, cell=str)
    )
    assert "- Advisory matches: 1. There may be more" in text
    assert "- Secret candidates: 5. There may be more" in text
    assert "- Cryptography matches: 0.\n" in text


def test_hotspots_are_only_ruled_out_with_scores_and_history() -> None:
    measured = _payload([_source("a/x.py"), _source("a/y.py")])
    unknown = _markdown(_assess(measured, "a", changed=("b/z.py",)))
    assert "Change hotspots: not checked. The Git history" in unknown
    ruled_out = _markdown(_assess(measured, "a", changed=("a/x.py",)))
    assert "Change hotspots: none. 1 of 2 measured files have changes" in ruled_out
    unmeasured = {"files": [{"path": "a/x.pl"}]}
    text = _markdown(_assess(unmeasured, "a", changed=("a/x.pl",)))
    assert "Complexity: not checked. This scan measured no function in this tree." in text
    assert "Change hotspots: not checked. No function in this tree was measured." in text


def test_an_unread_manifest_is_not_a_clean_dependency_count() -> None:
    def text(status: str) -> str:
        analyzers = [{"name": "dependency_inventory", "status": status}]
        return _markdown(_assess(_payload([_source("a/x.py")], analyzers=analyzers), "a"))

    assert "Declared dependencies: 0. Some manifests in this scan could not be read" in text(
        "partial"
    )
    assert "- Declared dependencies: 0.\n" in text("completed")
    assert "Declared dependencies: not checked." in text("skipped")


def test_complexity_left_out_of_the_scan_is_not_checked() -> None:
    row = {**_source("a/x.py"), "functions": None, "status": "skipped"}
    text = _markdown(_assess(_payload([row]), "a"))
    assert "Complexity: not checked. This scan measured no function in this tree." in text


def test_only_files_unchecked_for_being_vendored_are_read_for_the_section(tmp_path: Path) -> None:
    for path in ("app/main.py", "vendor/lib/x.py", "vendor/tests/test_x.py"):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text("x = 1\n")
    selection = build_folder_selection(tmp_path)
    assert selection.vendored_by_default("vendor/lib/x.py")
    # A test folder inside the tree stays out, as first-party tests do; checked code is not "left out".
    assert not selection.vendored_by_default("vendor/tests/test_x.py")
    assert not selection.vendored_by_default("app/main.py")
    # An explicit uncheck wins, and so does a recheck (the file is then in the metrics).
    excluded = build_folder_selection(tmp_path, FolderChoices(exclude_folders=("vendor",)))
    assert not excluded.vendored_by_default("vendor/lib/x.py")
    included = build_folder_selection(tmp_path, FolderChoices(include_folders=("vendor",)))
    assert not included.vendored_by_default("vendor/lib/x.py")
    (tmp_path / "examples" / "vendor").mkdir(parents=True)
    (tmp_path / "examples" / "vendor" / "y.py").write_text("y = 1\n")
    assert build_folder_selection(tmp_path).vendored_by_default("examples/vendor/y.py")
    above = build_folder_selection(tmp_path, FolderChoices(exclude_folders=("examples",)))
    assert not above.vendored_by_default("examples/vendor/y.py")
