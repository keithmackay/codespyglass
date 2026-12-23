"""Vendored figures are split per upstream tree and still add up to the combined total."""

import json
import subprocess
import time
from pathlib import Path

import pytest

from codespyglass.analyzers.inventory import inventory_file
from codespyglass.analyzers.osv_scanner import (
    OsvScanResult,
    _restrict_to_scope,
    normalize_osv_results,
)
from codespyglass.languages.source_origin import declared_vendored_paths
from codespyglass.models import AnalyzerStatus, Evidence, Finding
from codespyglass.renderers.origin_trees import (
    render_vendored_trees_html,
    render_vendored_trees_markdown,
)
from codespyglass.scan import write_scan
from codespyglass.vendored_trees import (
    TreeIndex,
    _marker_upstream,
    build_vendored_trees,
    licence_expression,
    recognize_licence,
    upstream_identity,
)

MIT = "MIT License\n\nCopyright (c) Private Holder\n\nPermission is hereby granted, free of charge, to any person\n"


def _write(root: Path, files: dict[str, str]) -> Path:
    for relative, text in files.items():
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text(text, encoding="utf-8")
    return root


def _items(root: Path):
    return [inventory_file(path, root) for path in sorted(root.rglob("*")) if path.is_file()]


def _source(root: Path, relative: str, *advisories: tuple[str, str, str]) -> dict:
    return {
        "source": {"path": str(root / relative), "type": "lockfile"},
        "packages": [
            {
                "package": {"name": name, "version": "1.0.0", "ecosystem": "PyPI"},
                "vulnerabilities": [{"id": advisory, "database_specific": {"severity": severity}}],
            }
            for name, advisory, severity in advisories
        ],
    }


@pytest.fixture
def project(tmp_path):
    root = _write(
        tmp_path / "project",
        {
            "app/main.py": "value = 1\n",
            "app/requirements.txt": "team==1.0.0\n",
            "libs/alpha/requirements.txt": "one==1.0.0\nboth==1.0.0\n",
            "libs/alpha/LICENSE": MIT,
            "libs/alpha/UPSTREAM.md": (
                "Copied from https://user:hunter2@example.org/acme/alpha.git?token=abc\n"
                "Commit: 0123456789abcdef0123456789abcdef01234567\n"
            ),
            "third_party/beta/requirements.txt": "two==1.0.0\nboth==1.0.0\n",
            "third_party/beta/package.json": json.dumps(
                {"version": "2.3.4", "license": "ISC", "repository": "github:acme/beta"}
            ),
        },
    )
    payload = {
        "results": [
            _source(root, "app/requirements.txt", ("team", "GHSA-team", "HIGH")),
            _source(
                root,
                "libs/alpha/requirements.txt",
                ("one", "GHSA-one", "CRITICAL"),
                ("both", "GHSA-both", "LOW"),
            ),
            _source(
                root,
                "third_party/beta/requirements.txt",
                ("two", "GHSA-two", "HIGH"),
                ("both", "GHSA-both", "LOW"),
            ),
        ]
    }
    return root, payload


def _scan(project, output: Path, monkeypatch, **options) -> dict:
    root, payload = project

    def fake_osv(scan_root, *, scope_paths, mode, **_kwargs):
        scoped = _restrict_to_scope(payload, scan_root, scope_paths)
        return OsvScanResult("completed", mode, "2.7.1", normalize_osv_results(scoped, scan_root))

    monkeypatch.setattr("codespyglass.scan.run_osv_scanner", fake_osv)
    write_scan(root, output, **{"vulnerability_mode": "online", **options})
    return json.loads((output / "results.json").read_text(encoding="utf-8"))


def test_scan_gives_each_vendored_tree_a_row_that_adds_up(project, tmp_path, monkeypatch):
    output = tmp_path / "out"
    results = _scan(
        project, output, monkeypatch, vendored=("libs/alpha",), include_package_licenses=False
    )
    data = results["project_structure"]["vendored_trees"]
    alpha, beta = data["trees"]
    assert [alpha["path"], beta["path"]] == ["libs/alpha", "third_party/beta"]
    assert (alpha["detection"], beta["detection"]) == ("declared", "conventional")
    assert alpha["advisories"] == {"critical": 1, "high": 0, "medium": 0, "low": 1, "unknown": 0}
    assert beta["advisories"] == {"critical": 0, "high": 1, "medium": 0, "low": 0, "unknown": 0}
    # The advisory both trees carry is counted once and still shown for the second tree.
    assert (alpha["advisories_shared"], beta["advisories_shared"]) == (0, 1)
    combined = data["combined"]
    assert sum(combined["advisories"].values()) == 3
    assert results["vulnerability_origin_counts"] == {"first_party": 1, "vendored": 3}
    for severity, count in combined["advisories"].items():
        assert count == alpha["advisories"][severity] + beta["advisories"][severity]
    for key in ("files", "loc", "lines", "secrets", "cryptography", "other_findings"):
        assert (combined[key] or 0) == (alpha[key] or 0) + (beta[key] or 0)
    # Source checks skip vendored code, so nothing recorded is never shown as zero.
    assert alpha["other_findings"] != 0 and beta["other_findings"] != 0
    assert combined["other_findings"] != 0
    assert alpha["files"] == 3
    # Vendored folders are unchecked by default (#161): they leave the `files` inventory,
    # but each tree is still counted and says that the folder selection left it out.
    assert not [row for row in results["files"] if row["file_category"] == "third_party"]
    assert (alpha["code_metrics"], beta["code_metrics"]) == ("left_out", "left_out")
    assert combined["files"] == combined["files_left_out"] == 5

    assert alpha["licence"]["files"] == [{"path": "libs/alpha/LICENSE", "identifier": "MIT"}]
    assert beta["licence"]["declared"] == ["ISC"]
    assert alpha["upstream"]["project"] == "example.org/acme/alpha"
    assert alpha["upstream"]["pin"] == "0123456789abcdef0123456789abcdef01234567"
    assert (beta["upstream"]["project"], beta["upstream"]["pin"]) == (
        "github.com/acme/beta",
        "2.3.4",
    )
    assert "hunter2" not in json.dumps(data) and "Private Holder" not in json.dumps(data)

    html = (output / "report.html").read_text(encoding="utf-8")
    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert "are unchecked, wholly or partly, in the folder selection" in markdown
    assert "Not reviewed: folder unchecked" in html
    for tree in (alpha, beta):
        assert f'href="#{tree["id"]}"' in html and f'<details id="{tree["id"]}">' in html
        assert f"(#{tree['id']})" in markdown and f'<a id="{tree["id"]}">' in markdown
    assert "3 (1 critical, 1 high, 1 low)" in html
    assert "1 (1 high); 1 more shared with another lockfile" in html


def test_reports_have_no_vendored_section_without_vendored_code(tmp_path):
    root = _write(tmp_path / "project", {"app/main.py": "value = 1\n"})
    output = tmp_path / "out"
    write_scan(root, output, vulnerability_mode=None, include_package_licenses=False)
    results = json.loads((output / "results.json").read_text(encoding="utf-8"))
    assert results["project_structure"]["vendored_trees"]["trees"] == []
    assert 'id="vendored-trees"' not in (output / "report.html").read_text(encoding="utf-8")
    assert "Vendored code by tree" not in (output / "report.md").read_text(encoding="utf-8")


def test_checked_vendored_trees_feed_code_metrics_and_match_the_inventory(
    project, tmp_path, monkeypatch
):
    from codespyglass.folder_selection import FolderChoices

    results = _scan(
        project,
        tmp_path / "out",
        monkeypatch,
        vendored=("libs/alpha",),
        include_package_licenses=False,
        folder_choices=FolderChoices(include_categories=("vendored",)),
    )
    data = results["project_structure"]["vendored_trees"]
    assert [tree["code_metrics"] for tree in data["trees"]] == ["included", "included"]
    third_party = [row for row in results["files"] if row["file_category"] == "third_party"]
    assert data["combined"]["files"] == len(third_party) == 5
    assert data["combined"]["files_left_out"] == 0


def test_tree_partly_left_out_by_the_folder_selection(tmp_path):
    root = _write(
        tmp_path / "project",
        {"third_party/x/a.py": "a = 1\n", "third_party/x/sub/b.py": "b = 1\n"},
    )
    names = ("third_party/x/a.py", "third_party/x/sub/b.py")
    items = [inventory_file(root / name, root) for name in names]
    data = build_vendored_trees(root, items, in_code_metrics=lambda path: "/sub/" not in path)
    (tree,) = data["trees"]
    assert (tree["files"], tree["code_metrics"]) == (2, "partly_left_out")
    assert data["combined"]["files_left_out"] == 1
    markdown = "\n".join(render_vendored_trees_markdown(data, cell=str))
    assert "1 of 1 vendored tree(s)" in markdown and "Not reviewed: folder unchecked" in markdown
    # Without a folder selection nothing is claimed either way.
    plain = build_vendored_trees(root, items)
    assert plain["trees"][0]["code_metrics"] is None and plain["combined"]["files_left_out"] is None


def test_checks_that_did_not_run_are_not_shown_as_zero(project, tmp_path, monkeypatch):
    output = tmp_path / "out"
    results = _scan(
        project,
        output,
        monkeypatch,
        vulnerability_mode=None,
        include_package_licenses=False,
        report_sections=("composition",),
    )
    (beta,) = results["project_structure"]["vendored_trees"]["trees"]
    for key in ("advisories", "secrets", "cryptography", "other_findings"):
        assert beta[key] is None
    assert beta["licence"]["declared"] is None
    assert "Not checked" in (output / "report.md").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("patterns", "path", "expected"),
    [
        (("libs/sdk",), "libs/sdk/a/b.py", "libs/sdk"),
        (("libs/*",), "libs/one/a.py", "libs/one"),
        (("libs/sdk/**",), "libs/sdk/a/b.py", "libs/sdk"),
        (("sdk",), "deep/sdk/x/sdk/y.py", "deep/sdk"),
        (("libs", "libs/sdk"), "libs/sdk/a.py", "libs/sdk"),
        (("libs", "libs/sdk"), "libs/other/a.py", "libs"),
        (("third_party/foo/sub",), "third_party/foo/sub/a.c", "third_party/foo/sub"),
        (("copied/*.c",), "copied/one.c", "copied"),
        (("libs/sdk", "*.c"), "libs/sdk/src/a.c", "libs/sdk"),
        (("**",), "src/deep/a.py", "."),
        (("**/*.thing.js",), "third_party/z/js/a.thing.js", "third_party/z"),
        (("one.c",), "one.c", "."),
        ((), "third_party/foo/a.c", "third_party/foo"),
        ((), "thirdparty/freetype/src/md5.c", "thirdparty/freetype"),
        ((), "app/third_party/a.c", "app/third_party"),
        ((), "vendor/github.com/acme/x/a.go", "vendor"),
        ((), "vendor/acme/a.php", "vendor/acme"),
        ((), "web/node_modules/@scope/pkg/a.js", "web/node_modules"),
        ((), "wwwroot/lib/jquery/jquery.js", "wwwroot/lib/jquery"),
        ((), "app/main.py", None),
        (("libs/sdk",), "libs/sdk/api.pb.go", None),
        ((), None, None),
    ],
)
def test_tree_index_finds_the_owning_tree(patterns, path, expected):
    with declared_vendored_paths(patterns):
        found = TreeIndex().tree_for(path)
    assert (found.path if found else None) == expected


def test_submodule_supplies_upstream_and_pin(tmp_path):
    root = _write(tmp_path, {"third_party/sdk/a.py": "x = 1\n"})
    (root / ".gitmodules").write_text(
        '[submodule "sdk"]\n\tpath = third_party/sdk\n\turl = git@example.org:acme/sdk.git\n',
        encoding="utf-8",
    )
    commit = "a" * 40
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(
        ["git", "-C", str(root), "update-index", "--add", "--cacheinfo"]
        + [f"160000,{commit},third_party/sdk"],
        check=True,
    )
    items = [inventory_file(root / "third_party/sdk/a.py", root)]
    (tree,) = build_vendored_trees(root, items)["trees"]
    assert tree["upstream"] == {
        "project": "example.org/acme/sdk",
        "project_source": "submodule",
        "project_source_path": ".gitmodules",
        "pin": commit,
        "pin_source": "submodule",
        "pin_source_path": ".gitmodules",
    }


def test_malformed_metadata_leaves_upstream_and_licence_unrecorded(tmp_path):
    root = _write(
        tmp_path,
        {
            "third_party/x/package.json": "{not json",
            "third_party/x/pyproject.toml": 'project = "text"\n',
            "third_party/x/Cargo.toml": "[[package]]\n",
            "third_party/x/LICENSE": "All rights reserved, see our lawyers.\n",
        },
    )
    data = build_vendored_trees(root, _items(root))
    (tree,) = data["trees"]
    assert tree["upstream"] is None
    assert tree["licence"]["files"][0]["identifier"] is None
    markdown = "\n".join(render_vendored_trees_markdown(data, cell=str))
    assert "Unrecognized text in third_party/x/LICENSE" in markdown
    assert "lawyers" not in markdown


def test_capped_rows_are_reported_and_other_findings_are_counted(tmp_path):
    root = _write(tmp_path, {"third_party/x/a.py": "x = 1\n"})
    row = {"rule_id": "SECRET-1", "severity": "high", "path": "third_party/x/a.py", "line": 3}
    review = {
        "secrets": {"findings": [row], "counts": {"by_origin": {"vendored": 4}}},
        "cryptography": {"findings": [{**row, "category": "post_quantum"}], "counts": {}},
    }
    finding = Finding(
        "OTHER-1",
        "repository",
        "<b>Title</b>",
        "Summary",
        evidence=[Evidence(kind="file", path="third_party/x/a.py"), Evidence(kind="file")],
    )
    data = build_vendored_trees(
        root,
        _items(root),
        findings=[finding],
        analyzers=[
            AnalyzerStatus("secret_scan", "partial"),
            AnalyzerStatus("crypto_review", "completed"),
        ],
        secrets_crypto=review,
    )
    (tree,) = data["trees"]
    assert (tree["secrets"], tree["cryptography"], tree["other_findings"]) == (1, 0, 1)
    assert data["combined"]["secrets"] == 4
    assert data["not_attributed"] == {"secrets": 3, "cryptography": 0}
    html = render_vendored_trees_html(data, escape=lambda value: str(value).replace("<", "&lt;"))
    assert "3 secret candidate(s)" in html and "SECRET-1 at third_party/x/a.py:3" in html
    assert "<b>Title" not in html


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://user:pw@Example.org:8443/acme/sdk.git?x=1#y", "example.org/acme/sdk"),
        ("git+ssh://git@example.org/acme/sdk", "example.org/acme/sdk"),
        ("see https://example.org/acme/sdk.", "example.org/acme/sdk"),
        ("../relative/sdk.git", None),
        (None, None),
    ],
)
def test_upstream_identity_keeps_only_host_owner_and_name(value, expected):
    assert upstream_identity(value) == expected


def test_licence_recognition():
    assert recognize_licence(MIT) == "MIT"
    assert recognize_licence("SPDX-License-Identifier: BSD-3-Clause\n") == "BSD-3-Clause"
    assert recognize_licence("GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1") == "LGPL-2.1"
    assert recognize_licence("nothing known") is None
    assert recognize_licence("SPDX-License-Identifier: MIT OR Apache-2.0\n") == "MIT OR Apache-2.0"


@pytest.mark.parametrize(
    "value", ["MIT", "(MIT OR Apache-2.0)", "MIT License", "BSD 3-Clause", "MIT/Apache-2.0"]
)
def test_declared_licence_names_are_kept(value):
    assert licence_expression(value) == value


@pytest.mark.parametrize("value", ["Johnson and Johnson", "AcmeCorp", "Jean-Luc", "MIT Jane Doe"])
def test_names_are_not_taken_for_licences(value):
    assert licence_expression(value) is None


def test_every_submodule_in_a_long_file_is_read(tmp_path):
    root = _write(tmp_path, {"third_party/m899/a.py": "x = 1\n"})
    (root / ".gitmodules").write_text(
        "".join(
            f'[submodule "m{n}"]\n\tpath = third_party/m{n}\n\turl = https://example.org/a/m{n}\n'
            for n in range(900)
        ),
        encoding="utf-8",
    )
    items = [inventory_file(root / "third_party/m899/a.py", root)]
    (tree,) = build_vendored_trees(root, items)["trees"]
    assert tree["upstream"]["project"] == "example.org/a/m899"


def test_declared_licence_text_is_never_copied(tmp_path):
    root = _write(
        tmp_path / "project",
        {
            "third_party/x/pyproject.toml": (
                '[project]\nname = "x"\nversion = "1"\nlicense = {text = """' + MIT + '"""}\n'
            ),
            "third_party/y/package.json": json.dumps(
                {"name": "y", "version": "1.0.0", "license": "Copyright (c) Private Holder"}
            ),
        },
    )
    output = tmp_path / "out"
    write_scan(root, output, vulnerability_mode=None, include_package_licenses=False)
    results = json.loads((output / "results.json").read_text(encoding="utf-8"))
    data = results["project_structure"]["vendored_trees"]
    assert [tree["licence"]["declared"] for tree in data["trees"]] == [
        ["MIT"],
        ["Unrecognized licence text"],
    ]
    assert "Private Holder" not in json.dumps(data)


@pytest.mark.parametrize(
    "text",
    ["\n" * 250_000, "a." * 125_000, "a-" * 125_000, " " * 250_000, "commit" + " " * 250_000]
    + [("a." * 240 + "\n") * 500, ("x@" * 240 + "\n") * 500],
)
def test_hostile_metadata_does_not_stall_the_scan(tmp_path, text):
    root = _write(
        tmp_path,
        {
            "third_party/x/UPSTREAM": text,
            "third_party/x/go.mod": text,
            "third_party/x/LICENSE": text,
        },
    )
    (root / ".gitmodules").write_text('[submodule "x"]\n\tpath =' + text, encoding="utf-8")
    started = time.perf_counter()
    build_vendored_trees(root, _items(root))
    assert time.perf_counter() - started < 5


def test_marker_ignores_licence_links_and_values_that_are_not_pins():
    text = (
        "License: https://opensource.org/licenses/MIT\nversion: ghp_abcdef1234567890\n"
        "Source: https://example.org/acme/sdk\n- **Tag**: release-1.2.3\n"
    )
    assert _marker_upstream(text) == ("example.org/acme/sdk", "release-1.2.3")


@pytest.mark.parametrize("status", ["partial", "failed", "skipped"])
def test_a_lookup_that_did_not_finish_is_not_a_clean_result(project, tmp_path, monkeypatch, status):
    root, payload = project
    found = normalize_osv_results(payload, root)
    unfinished = build_vendored_trees(root, _items(root), advisory_status=status)
    assert {tree["advisories"] is None for tree in unfinished["trees"]} == {True}
    assert unfinished["combined"]["advisories"] is None
    some = build_vendored_trees(
        root, _items(root), vulnerabilities=found, advisory_status="partial"
    )
    assert some["partial_checks"] == ["advisories"]
    assert "did not finish" in render_vendored_trees_html(some, escape=str)
    clean = build_vendored_trees(root, _items(root), advisory_status="completed")
    assert sum(clean["combined"]["advisories"].values()) == 0


def test_tree_outside_the_inventory_says_its_metadata_was_not_read(tmp_path):
    root = _write(tmp_path, {"vendor/foo/LICENSE": MIT})
    row = {"rule_id": "SECRET-1", "severity": "high", "path": "vendor/foo/a.py", "line": 3}
    data = build_vendored_trees(
        root,
        [],
        analyzers=[AnalyzerStatus("secret_scan", "completed")],
        secrets_crypto={"secrets": {"findings": [row], "counts": {"by_origin": {"vendored": 1}}}},
    )
    (tree,) = data["trees"]
    assert tree["licence"] is None
    markdown = "\n".join(render_vendored_trees_markdown(data, cell=str))
    assert "Not inventoried" in markdown and "| Not read | Not read |" in markdown
