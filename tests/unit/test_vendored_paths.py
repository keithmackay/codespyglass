"""Vendored folders are upstream code: out of the team's metrics, in advisory scope and labelled."""

import json
import os
import subprocess
from inspect import signature
from pathlib import Path

import pytest

from codespyglass.analyzers.dependencies import Dependency, discover_dependencies
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.osv_scanner import (
    OsvScanResult,
    Vulnerability,
    _restrict_to_scope,
    normalize_osv_results,
    run_osv_scanner,
)
from codespyglass.cli import main
from codespyglass.developer_report import collect_developer_report
from codespyglass.file_classification import classify_file
from codespyglass.folder_selection import FolderChoices
from codespyglass.insights import work_estimate
from codespyglass.languages.source_origin import (
    DECLARED_VENDORED_REASON,
    classify_source_origin,
    declared_vendored_paths,
    declared_vendored_patterns,
    is_declared_vendored,
)
from codespyglass.models import AnalyzerStatus
from codespyglass.path_globs import matches_glob_subtree
from codespyglass.priorities import build_priority_assessments
from codespyglass.renderers.advisory_details import render_advisory_preview
from codespyglass.scan import write_scan
from codespyglass.scope import in_scope_paths

LOCK = "demo-package==1.2.3\n"


def _classify(path: str):
    return classify_file(FileInventory(path, "", 0, 0, 0, 0))


def _vulnerability(advisory: str, source: str, *, origin: str = "first_party", severity="HIGH"):
    return Vulnerability(
        advisory_id=advisory,
        aliases=[],
        package="demo-package",
        ecosystem="PyPI",
        version="1.2.3",
        fixed_versions=["1.2.4"],
        affected_ranges=[],
        source_path=source,
        summary=None,
        severity=severity,
        origin=origin,
    )


def _osv_result(root: Path, relative: str, package: str, advisory: str) -> dict:
    return {
        "source": {"path": str(root / relative), "type": "lockfile"},
        "packages": [
            {
                "package": {"name": package, "version": "1.0.0", "ecosystem": "npm"},
                "vulnerabilities": [{"id": advisory, "database_specific": {"severity": "HIGH"}}],
            }
        ],
    }


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("upstream-sdk", "upstream-sdk/service/main.go", True),
        ("upstream-sdk", "libs/upstream-sdk/main.go", True),
        ("libs/upstream-sdk", "libs/upstream-sdk/deep/main.go", True),
        ("libs/upstream-sdk", "upstream-sdk/main.go", False),
        ("**/flags-service", "a/b/flags-service/api/x.py", True),
        ("upstream-agent/**", "upstream-agent/x.py", True),
        ("libs\\upstream-proxy", "libs/upstream-proxy/go.mod", True),
        ("./libs/upstream-sdk/", "libs/upstream-sdk/main.go", True),
        ("upstream-sdk", "src/upstream-sdk_client.py", False),
    ],
)
def test_vendored_globs_use_exclude_semantics_with_folder_subtrees(pattern, path, expected):
    assert matches_glob_subtree(path, (pattern,)) is expected


def test_declaration_is_scan_scoped_and_restored():
    assert declared_vendored_patterns() == ()
    with declared_vendored_paths(("upstream-sdk", "", "upstream-sdk")) as selected:
        assert selected == ("upstream-sdk",)
        with declared_vendored_paths(("**",)):
            assert is_declared_vendored("app/main.py")
        assert not is_declared_vendored("app/main.py")
        assert is_declared_vendored("upstream-sdk\\server\\main.go")
    assert not is_declared_vendored("upstream-sdk/server/main.go")


def test_declared_folder_is_third_party_with_its_own_basis():
    assert _classify("upstream-sdk/server/main.go").category == "source_code"
    assert classify_source_origin("upstream-sdk/server/main.go") == ("project", None)
    with declared_vendored_paths(("upstream-sdk",)):
        selected = _classify("upstream-sdk/server/main.go")
        assert selected.category == "third_party"
        assert selected.basis == DECLARED_VENDORED_REASON
        assert selected.declared_vendored
        assert classify_source_origin("upstream-sdk/server/main.go") == (
            "vendor",
            DECLARED_VENDORED_REASON,
        )
        # Conventional rules keep precedence and their own explanations.
        conventional = _classify("upstream-sdk/third_party/lib.c")
        assert conventional.category == "third_party" and not conventional.declared_vendored
        assert _classify("upstream-sdk/coverage/lcov.info").category == "generated_build"
        assert _classify("upstream-sdk/web/app.min.js").category == "generated_build"
        assert _classify("app/main.go").category == "source_code"


def test_dependency_scope_keeps_manifests_of_every_origin(tmp_path):
    for relative in (
        "app/requirements.txt",
        "upstream-sdk/requirements.txt",
        "upstream-sdk/third_party/requirements.txt",
        "upstream-sdk/bin/Release/net8.0/requirements.txt",
        "third_party/requirements.txt",
    ):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(LOCK, encoding="utf-8")
    every = {
        "app/requirements.txt",
        "upstream-sdk/requirements.txt",
        "upstream-sdk/third_party/requirements.txt",
        "upstream-sdk/bin/Release/net8.0/requirements.txt",
        "third_party/requirements.txt",
    }
    without = {p for p in in_scope_paths(tmp_path) if p.endswith("requirements.txt")}
    # Origin is a label, never a scope rule: vendored and generated manifests stay in.
    assert without == every
    with declared_vendored_paths(("upstream-sdk",)):
        scope = in_scope_paths(tmp_path)
        assert {p for p in scope if p.endswith("requirements.txt")} == without
        dependencies = discover_dependencies(tmp_path, scope_paths=scope)
    assert [(set(dep.source_paths), dep.origin) for dep in dependencies] == [(every, "first_party")]
    (tmp_path / "app/requirements.txt").write_text("other==2.0\n", encoding="utf-8")
    with declared_vendored_paths(("upstream-sdk",)):
        origins = {dep.name: dep.origin for dep in discover_dependencies(tmp_path)}
    assert origins == {"demo-package": "vendored", "other": "first_party"}


def test_osv_results_from_vendored_lockfiles_are_kept_and_labelled(tmp_path, monkeypatch):
    payload = {
        "results": [
            _osv_result(tmp_path, "app/package-lock.json", "first", "GHSA-first"),
            _osv_result(tmp_path, "upstream-sdk/web/package-lock.json", "upstream", "GHSA-vend"),
            _osv_result(tmp_path, "third_party/x/package-lock.json", "conv", "GHSA-conv"),
            # The same match in a vendored and a first-party lockfile stays first-party.
            _osv_result(tmp_path, "app/package-lock.json", "shared", "GHSA-shared"),
            _osv_result(tmp_path, "upstream-sdk/web/package-lock.json", "shared", "GHSA-shared"),
        ]
    }
    for relative in (
        "app/package-lock.json",
        "upstream-sdk/web/package-lock.json",
        "third_party/x/package-lock.json",
    ):
        (tmp_path / relative).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / relative).write_text("{}", encoding="utf-8")

    def fake_run(command, **_kwargs):
        if "--version" in command:
            return subprocess.CompletedProcess(command, 0, "osv-scanner 2.7.1", "")
        return subprocess.CompletedProcess(command, 1, json.dumps(payload), "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with declared_vendored_paths(("upstream-sdk",)):
        scope = in_scope_paths(tmp_path)
        # The conventional third_party/ lockfile is a vendored copy too: kept and labelled.
        assert _restrict_to_scope(payload, tmp_path, scope)["results"] == payload["results"]
        result = run_osv_scanner(
            tmp_path, executable="osv-scanner", mode="online", scope_paths=scope
        )
    origins = {
        item.advisory_id: (item.origin, item.code_origin, item.source_path)
        for item in result.vulnerabilities
    }
    assert origins == {
        "GHSA-first": ("first_party", "team", "app/package-lock.json"),
        "GHSA-vend": ("vendored", "vendored", "upstream-sdk/web/package-lock.json"),
        "GHSA-conv": ("vendored", "vendored", "third_party/x/package-lock.json"),
        "GHSA-shared": ("first_party", "team", "app/package-lock.json"),
    }
    reasons = {item.advisory_id: item.code_origin_reason for item in result.vulnerabilities}
    assert reasons["GHSA-vend"] == DECLARED_VENDORED_REASON
    assert reasons["GHSA-conv"] == "Conventional third-party dependency directory."
    assert result.out_of_scope_vulnerabilities == 0
    assert "2 advisory finding(s) come from lockfiles in vendored folders" in (result.message or "")
    assert result.vulnerabilities[0].to_dict()["origin"] in {"first_party", "vendored"}
    # Outside a vendored declaration only the conventional third_party/ copy is vendored.
    assert {item.advisory_id: item.origin for item in normalize_osv_results(payload, tmp_path)} == {
        "GHSA-first": "first_party",
        "GHSA-vend": "first_party",
        "GHSA-conv": "vendored",
        "GHSA-shared": "first_party",
    }


def test_priority_and_advisory_preview_show_the_vendored_split():
    vulnerabilities = [
        _vulnerability("GHSA-aaaa-aaaa-aaaa", "app/requirements.txt", severity="LOW"),
        _vulnerability("GHSA-bbbb-bbbb-bbbb", "upstream-sdk/req.txt", origin="vendored"),
    ]
    analyzers = [
        AnalyzerStatus("vulnerability_lookup", "completed"),
        AnalyzerStatus("dependency_inventory", "completed"),
    ]
    priority = next(
        item
        for item in build_priority_assessments(
            analyzers=analyzers,
            dependencies=[Dependency("pypi", "demo-package", "1.2.3", "app/requirements.txt")],
            vulnerabilities=vulnerabilities,
        )
        if item.metric_id == "dependencies.known_advisories"
    )
    assert "By origin: 1 (0 critical, 0 high) in first-party dependencies" in priority.summary
    assert "1 (0 critical, 1 high) only in vendored code" in priority.summary
    assert "update the vendored copy" in priority.action
    # First-party examples first; the vendored one is labelled.
    assert "In vendored code" not in priority.examples[0].detail
    assert "In vendored code." in priority.examples[1].detail
    html = render_advisory_preview(vulnerabilities, escape=str)
    assert "Known vulnerability results (1 first-party, 1 in vendored code)" in html
    assert html.index("GHSA-aaaa") < html.index("GHSA-bbbb")
    assert html.count("<strong>In vendored code</strong>") == 2  # explanation + one row label
    plain = render_advisory_preview(vulnerabilities[:1], escape=str)
    assert "Known vulnerability results (1)" in plain and "vendored" not in plain


def _git(repo: Path, *args: str) -> None:
    environment = os.environ | {
        "GIT_AUTHOR_NAME": "Synthetic Author",
        "GIT_AUTHOR_EMAIL": "author@example.invalid",
        "GIT_COMMITTER_NAME": "Synthetic Author",
        "GIT_COMMITTER_EMAIL": "author@example.invalid",
        "GIT_AUTHOR_DATE": "2025-01-02T12:00:00+00:00",
        "GIT_COMMITTER_DATE": "2025-01-02T12:00:00+00:00",
    }
    subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, env=environment
    )


def test_developer_activity_leaves_out_vendored_file_changes(tmp_path):
    _git(tmp_path, "init", "-q")
    for relative in ("app/main.py", "upstream-sdk/server.go"):
        (tmp_path / relative).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / relative).write_text("x = 1\ny = 2\n", encoding="utf-8")
        _git(tmp_path, "add", "--", relative)
        _git(tmp_path, "commit", "-qm", "synthetic")
    with declared_vendored_paths(("upstream-sdk",)):
        report = collect_developer_report(tmp_path, ["."]).report
    assert report["totals"]["commits"] == 2
    assert report["totals"]["file_change_entries"] == 1
    assert report["totals"]["additions"] == 2
    assert "upstream-sdk" not in json.dumps(report["areas"])


def test_work_estimate_counts_vendored_changes_as_vendored_in_nested_repositories():
    cache: dict[str, tuple[str, str]] = {}
    with declared_vendored_paths(("libs/upstream-sdk",)):
        assert work_estimate._file_info("server/main.go", cache, "libs/upstream-sdk")[0] == (
            "generated"
        )
        assert work_estimate._file_info("server/main.go", cache, "services/api")[0] == "product"
        assert work_estimate._file_info("libs/upstream-sdk/x.go", cache)[0] == "generated"


def _vendored_project(root: Path) -> Path:
    files = {
        "app/main.py": "def handler(value):\n    return value + 1\n",
        "app/requirements.txt": "first==1.0\n",
        "upstream-sdk/server.py": "import pickle\n\n\ndef load(data):\n    return pickle.loads(data)\n",
        "upstream-sdk/requirements.txt": LOCK,
    }
    for relative, text in files.items():
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text(text, encoding="utf-8")
    return root


def test_scan_reports_vendored_code_apart_in_every_artifact(tmp_path, monkeypatch):
    root = _vendored_project(tmp_path / "project")
    payload = {
        "results": [
            {
                "source": {"path": str(root / "upstream-sdk/requirements.txt")},
                "packages": [
                    {
                        "package": {
                            "name": "demo-package",
                            "version": "1.2.3",
                            "ecosystem": "PyPI",
                        },
                        "vulnerabilities": [
                            {"id": "GHSA-vvvv-vvvv-vvvv", "database_specific": {"severity": "HIGH"}}
                        ],
                    }
                ],
            }
        ]
    }

    def fake_osv(scan_root, *, scope_paths, mode, **_kwargs):
        scoped = _restrict_to_scope(payload, scan_root, scope_paths)
        return OsvScanResult("completed", mode, "2.7.1", normalize_osv_results(scoped, scan_root))

    monkeypatch.setattr("codespyglass.scan.run_osv_scanner", fake_osv)
    output = tmp_path / "out"
    write_scan(
        root,
        output,
        vulnerability_mode="online",
        include_package_licenses=False,
        vendored=("upstream-sdk",),
        # Vendored folders are unchecked by default (#161); include them to test #6.
        folder_choices=FolderChoices(include_categories=("vendored",)),
    )
    results = json.loads((output / "results.json").read_text(encoding="utf-8"))
    assert results["scope"]["vendored_patterns"] == ["upstream-sdk"]
    categories = {row["path"]: row["file_category"] for row in results["files"]}
    assert categories["upstream-sdk/server.py"] == "third_party"
    assert categories["app/main.py"] == "source_code"
    origins = {row["path"]: row["source_origin"] for row in results["language_analysis"]["files"]}
    assert origins == {"app/main.py": "project", "upstream-sdk/server.py": "vendor"}
    assert {row["name"]: row["origin"] for row in results["dependencies"]} == {
        "first": "first_party",
        "demo-package": "vendored",
    }
    assert [row["origin"] for row in results["vulnerabilities"]] == ["vendored"]
    assert results["vulnerability_origin_counts"] == {"first_party": 0, "vendored": 1}
    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert "0 first-party match(es) and 1 match(es) in vendored code" in markdown
    assert r"upstream-sdk/requirements.txt \(in vendored code\)" in markdown
    assert "Declared vendored folders" in markdown and "`upstream-sdk`" in markdown
    html = (output / "report.html").read_text(encoding="utf-8")
    assert "Of these, 1 are in vendored code (1 critical/high)" in html
    assert "Known vulnerability results (0 first-party, 1 in vendored code)" in html
    priority = next(
        row
        for row in results["priority_assessments"]
        if row["metric_id"] == "dependencies.known_advisories"
    )
    assert "only in vendored code" in priority["summary"]
    # The vendored pickle call is not one of the team's risky source patterns.
    patterns = next(
        row
        for row in results["priority_assessments"]
        if row["metric_id"] == "security.source_patterns"
    )
    assert "upstream-sdk/server.py" not in json.dumps(patterns)


def test_cli_passes_repeatable_vendored_globs_to_the_scan(tmp_path, monkeypatch):
    project = tmp_path / "repo"
    project.mkdir()
    captured: dict = {}

    def capture_scan(*args, **kwargs):
        captured.update(signature(write_scan).bind(*args, **kwargs).arguments)

    monkeypatch.setattr("codespyglass.cli.write_scan", capture_scan)
    assert (
        main(
            [
                "scan",
                str(project),
                "--minimal",
                "--vendored",
                "upstream-sdk",
                "--vendored",
                "libs/**/flags-service",
            ]
        )
        == 0
    )
    assert captured["vendored"] == ("upstream-sdk", "libs/**/flags-service")


def test_scan_help_documents_vendored(capsys):
    assert main(["scan", "--help"]) == 0
    assert "--vendored GLOB" in capsys.readouterr().out


def test_subproject_reports_receive_vendored_globs_rerooted(tmp_path):
    root = tmp_path / "system"
    root.mkdir()
    for repository in ("api", "web"):
        (root / repository).mkdir()
        subprocess.run(["git", "init", "-q", str(root / repository)], check=True)
    (root / "api/main.py").write_text("value = 1\n", encoding="utf-8")
    (root / "api/upstream/lib.py").parent.mkdir(parents=True)
    (root / "api/upstream/lib.py").write_text("value = 2\n", encoding="utf-8")
    (root / "web/main.ts").write_text("export const value = 1;\n", encoding="utf-8")
    output = tmp_path / "report"
    write_scan(
        root,
        output,
        vulnerability_mode=None,
        include_package_licenses=False,
        report_layout="subprojects",
        activity_view="separate",
        vendored=("api/upstream",),
        # Vendored folders are unchecked by default (#161); include them to test #6.
        folder_choices=FolderChoices(include_categories=("vendored",)),
    )
    collection = json.loads((output / "collection.json").read_text(encoding="utf-8"))
    assert collection["scope"]["vendored_patterns"] == ["api/upstream"]
    reports = {
        row["path"]: json.loads((output / row["results_path"]).read_text(encoding="utf-8"))
        for row in collection["reports"]
    }
    assert reports["api"]["scope"]["vendored_patterns"] == ["upstream/**"]
    categories = {row["path"]: row["file_category"] for row in reports["api"]["files"]}
    assert categories == {"main.py": "source_code", "upstream/lib.py": "third_party"}
    assert reports["web"]["scope"]["vendored_patterns"] == []


def test_top_level_deps_subfolders_are_third_party_without_a_declaration():
    # nodejs/node layout (issue #208): vendored upstream projects under deps/NAME/.
    vendored = _classify("deps/openssl/openssl/crypto/aes/aes_core.c")
    assert vendored.category == "third_party"
    assert not vendored.declared_vendored
    assert "heuristic" in vendored.basis
    for path in ("deps.py", "deps/build.py", "src/deps/resolver.py", "app/deps/x/y.go"):
        assert _classify(path).category == "source_code", path
