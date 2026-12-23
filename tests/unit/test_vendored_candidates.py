import json
import subprocess
import time
from html import escape

import pytest

from codespyglass import vendored_candidates as module
from codespyglass.cli import main
from codespyglass.discovery import discover_files
from codespyglass.path_globs import matches_glob_subtree
from codespyglass.project_preferences import (
    ProjectPreferences,
    ProjectPreferencesError,
    load_project_preferences,
    save_project_preferences,
)
from codespyglass.renderers.markdown import escape_markdown
from codespyglass.renderers.vendored_candidates import (
    render_vendored_candidates_html,
    render_vendored_candidates_markdown,
)
from codespyglass.scan import write_scan
from codespyglass.subprojects import discover_subprojects
from codespyglass.vendored_candidates import (
    copyright_holders,
    folder_decisions,
    normalize_identity,
    suggest_for_folder,
    suggested_pattern,
)

CODE = "".join(f"value_{index} = {index}\n" for index in range(300))
MIT = "MIT License\n\nCopyright (c) {}\n\nPermission is hereby granted\n"


def _git(root, *args):
    subprocess.run(
        ["git", "-c", "user.name=Dev", "-c", "user.email=dev@example.com", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


def _commit(root, message):
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", message)


def _write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("CODESPYGLASS_CONFIG_DIR", str(tmp_path / "settings"))
    root = tmp_path / "mono"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "remote", "add", "origin", "https://user:s3cret@github.com/acme/mono.git")
    _write(root, {"app/main.py": CODE, "LICENSE": MIT.format("2020 Acme Inc.")})
    _commit(root, "start")
    return root


def _suggest(root, **options):
    return suggest_for_folder(root, discover_files(root), discover_subprojects(root), **options)


def _rows(root, **options):
    return {row["path"]: row for row in _suggest(root, **options).rows}


def _ids(row):
    return {signal["id"] for signal in row["signals"]}


def test_upstream_copy_is_listed_with_its_evidence(project):
    _write(
        project,
        {
            "libs/flags/LICENSE": MIT.format("2019 Jane Upstream <jane@example.org>"),
            "libs/flags/go.mod": "module github.com/upstream/flags/v2\n",
            "libs/flags/code.py": CODE,
        },
    )
    _commit(project, "import flags")
    row = _rows(project)["libs/flags"]
    assert row["confidence"] == "high"
    assert row["decision"] == "undecided"
    assert row["pattern"] == "libs/flags"
    assert row["files"] == 3
    assert 0.4 < row["share_of_lines"] < 0.6
    assert _ids(row) == {"nested_licence", "upstream_identity", "import_history"}
    text = json.dumps(row)
    assert "github.com/upstream/flags" in text
    # Copyright holders can be people, and the origin URL can carry a credential.
    assert "Jane" not in text and "jane" not in text and "s3cret" not in text


def test_first_party_packages_are_not_suggested(project):
    _write(
        project,
        {
            "services/api/LICENSE": MIT.format("2024 Acme Inc."),
            "services/api/go.mod": "module github.com/acme/mono/services/api\n",
            "services/api/code.py": CODE,
            "packages/ui/package.json": '{"name": "@product/ui"}',
            "packages/ui/code.py": CODE,
            "packages/core/package.json": '{"name": "@product/core", "repository": "acme/core"}',
        },
    )
    _commit(project, "packages")
    assert _rows(project) == {}


def test_one_large_commit_alone_is_not_a_suggestion(project):
    _write(project, {"feature/code.py": CODE})
    _commit(project, "new feature")
    assert _rows(project) == {}


def test_ongoing_work_clears_the_import_signal(project):
    _write(project, {"sdk/go.mod": "module github.com/up/sdk\n", "sdk/code.py": CODE})
    _commit(project, "import")
    assert "import_history" in _ids(_rows(project)["sdk"])
    for index in range(6):
        _write(project, {f"sdk/new{index}.py": CODE})
        _commit(project, f"work {index}")
    assert "import_history" not in _ids(_rows(project)["sdk"])


def test_top_level_pattern_does_not_match_the_same_name_deeper(project):
    _write(project, {"sdk/.vendored-from": "x", "sdk/a.py": CODE, "app/sdk/a.py": CODE})
    pattern = _rows(project)["sdk"]["pattern"]
    assert matches_glob_subtree("sdk/a.py", (pattern,))
    assert not matches_glob_subtree("app/sdk/a.py", (pattern,))
    literal = suggested_pattern("libs/a[1]*")
    assert matches_glob_subtree("libs/a[1]*/x.py", (literal,))
    assert not matches_glob_subtree("libs/a1b/x.py", (literal,))


@pytest.mark.parametrize(
    ("name", "text", "listed"),
    [
        ("tool-vendor.json", '{"source": "https://github.com/up/tool"}', True),
        ("UPSTREAM", "commit " + "a" * 40, True),
        ("VERSION", "1.2.3 https://tok:en@github.com/up/tool?key=1", True),
        ("VERSION", "1.2.3\n", False),
        ("UPSTREAM", "unrelated words", False),
        ("package.json", "{not json", False),
        ("Cargo.toml", "[package]\nrepository.workspace = true\n", False),
        ("Cargo.toml", '[package]\nrepository = "https://github.com/up/tool"\n', True),
        ("pyproject.toml", '[project.urls]\nSource = "https://github.com/up/tool"\n', True),
        ("pyproject.toml", "[project\n", False),
    ],
)
def test_metadata_and_manifest_forms(project, name, text, listed):
    _write(project, {f"libs/tool/{name}": text})
    rows = _rows(project)
    assert ("libs/tool" in rows) is listed
    assert "tok" not in json.dumps(
        [s["detail"] for row in rows.values() for s in row["signals"]]
    ).replace("github.com/up/tool", "")


def test_subtree_trailer_is_evidence(project):
    _write(project, {"libs/tree/a.py": CODE})
    commit = "b" * 40
    _commit(project, f"Add tree\n\ngit-subtree-dir: libs/tree\ngit-subtree-split: {commit}\n")
    signal = _rows(project)["libs/tree"]["signals"][0]
    assert signal["id"] == "vendoring_metadata"
    assert commit[:12] in signal["detail"]


def test_nested_clone_with_foreign_remote(project):
    nested = project / "forks/tool"
    nested.mkdir(parents=True)
    _write(nested, {"a.py": CODE})
    _git(nested, "init", "-q")
    _git(nested, "remote", "add", "origin", "git@github.com:up/tool.git")
    row = _rows(project)["forks/tool"]
    assert {"nested_git", "upstream_identity"} <= _ids(row)


def test_repositories_in_a_plain_workspace_are_projects_not_copies(tmp_path):
    for name in ("one", "two"):
        nested = tmp_path / name
        nested.mkdir()
        _git(nested, "init", "-q")
        _write(nested, {"LICENSE": MIT.format("2020 Other"), "a.py": CODE})
    assert _rows(tmp_path) == {}


def test_nested_rows_collapse_unless_their_evidence_is_stronger(project):
    _write(
        project,
        {
            "up/go.mod": "module github.com/up/mono\n",
            "up/pkg/go.mod": "module github.com/up/mono/pkg\n",
            "up/strong/go.mod": "module github.com/other/strong\n",
            "up/strong/LICENSE": MIT.format("2001 Other"),
        },
    )
    assert set(_rows(project)) == {"up", "up/strong"}


def test_history_failure_is_reported_not_hidden(project, monkeypatch):
    _write(project, {"sdk/go.mod": "module github.com/up/sdk\n", "sdk/code.py": CODE})
    _commit(project, "import")
    monkeypatch.setattr(module, "GIT_BUDGET_SECONDS", 0.0)
    found = _suggest(project)
    assert [row["path"] for row in found.rows] == ["sdk"]
    assert any("Import history could not be measured" in note for note in found.notes)


def test_suggestion_cap_is_stated(project, monkeypatch):
    monkeypatch.setattr(module, "MAX_CANDIDATES", 1)
    for name in ("a", "b"):
        _write(project, {f"{name}/go.mod": f"module github.com/up/{name}\n"})
    found = _suggest(project)
    assert len(found.rows) == 1
    assert "1 smaller folder(s) are not listed." in found.notes


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("git+https://user:pw@GitHub.com/Up/Tool.git#main", ("github.com", "up", "tool")),
        ("git@github.com:up/tool.git", ("github.com", "up", "tool")),
        ("ssh://git@git.corp.example:2222/team/x", ("git.corp.example", "team", "x")),
        ("git@ssh.dev.azure.com:v3/org/proj/repo", ("dev.azure.com", "org", "proj", "repo")),
        ("https://org.visualstudio.com/proj/_git/r", ("dev.azure.com", "org", "proj", "_git")),
        ("localmodule", None),
        ("https://github.com/<script>", None),
        (7, None),
    ],
)
def test_identity_normalization(value, expected):
    assert normalize_identity(value) == expected


def test_licence_boilerplate_is_not_a_holder():
    assert copyright_holders("Copyright [yyyy] [name of copyright owner]") == set()
    assert copyright_holders("Copyright (C) 2007 Free Software Foundation, Inc.") == set()
    assert copyright_holders("The copyright holder grants") == set()
    assert copyright_holders("Copyright (c) 2019-2021 Foo, Inc. All rights reserved.") == {
        "foo inc"
    }


def _scan(root, output, **options):
    write_scan(root, output, vulnerability_mode=None, include_package_licenses=False, **options)
    return json.loads((output / "results.json").read_text(encoding="utf-8"))


def test_reports_list_suggestions_and_decisions_without_reclassifying(project, tmp_path):
    _write(
        project,
        {
            "libs/flags/go.mod": "module github.com/up/flags\n",
            "libs/flags/code.py": CODE,
            "old/code.py": CODE,
        },
    )
    _commit(project, "import")
    first = _scan(project, tmp_path / "first")
    assert [row["decision"] for row in first["vendored_candidates"]] == ["undecided"]
    category = {row["path"]: row["file_category"] for row in first["files"]}
    assert category["libs/flags/code.py"] == category["app/main.py"]
    for name in ("report.html", "report.md"):
        text = (tmp_path / "first" / name).read_text(encoding="utf-8")
        assert "Possible vendored or upstream code" in text
        assert "Identity points elsewhere" in text

    second = _scan(
        project,
        tmp_path / "second",
        vendored=("libs/flags",),
        excludes=("old/**",),
        folder_notes={"old/**": "Chosen in guided setup."},
    )
    assert [row["decision"] for row in second["vendored_candidates"]] == ["declared_vendored"]
    decisions = {row["pattern"]: row for row in second["scope"]["folder_decisions"]}
    assert decisions["libs/flags"]["decision"] == "vendored"
    assert "Evidence found: identity points elsewhere" in decisions["libs/flags"]["reason"]
    assert decisions["old/**"] == {
        "pattern": "old/**",
        "decision": "excluded",
        "reason": "Chosen in guided setup.",
    }
    for name in ("report.html", "report.md"):
        text = (tmp_path / "second" / name).read_text(encoding="utf-8")
        assert "Folders declared vendored or excluded" in text
        assert "Chosen in guided setup" in text


def test_hostile_folder_name_is_escaped(project):
    # Rendered directly: Windows cannot create a folder with this name.
    _write(project, {"libs/x/go.mod": "module github.com/up/x\n"})
    row = {**_rows(project)["libs/x"], "path": "libs/<b>x|y"}
    html = render_vendored_candidates_html([row], (), escape=escape)
    assert "<b>x" not in html and "&lt;b&gt;x" in html
    markdown = render_vendored_candidates_markdown([row], (), cell=escape_markdown)
    assert "x|y" not in "\n".join(markdown).replace("\\|", "")


def test_declaration_without_evidence_says_so():
    (decision,) = folder_decisions(("libs/x",), (), [], {})
    assert "No supporting evidence was found" in decision.reason


def test_child_reports_keep_the_reason_for_each_folder(project, tmp_path):
    _write(
        project,
        {
            "services/api/package.json": "{}",
            "services/api/legacy/a.py": CODE,
            "services/web/package.json": "{}",
        },
    )
    _commit(project, "services")
    write_scan(
        project,
        tmp_path / "out",
        vulnerability_mode=None,
        include_package_licenses=False,
        report_layout="subprojects",
        excludes=("services/api/legacy",),
        folder_notes={"services/api/legacy": "Because it is retired."},
    )
    reasons = [
        row["reason"]
        for path in (tmp_path / "out").rglob("results.json")
        for row in json.loads(path.read_text(encoding="utf-8"))["scope"]["folder_decisions"]
    ]
    assert "Because it is retired." in reasons
    # Boundaries between child reports are not anyone's decision.
    assert set(reasons) == {"Because it is retired."}


def test_command_prints_candidates_and_writes_nothing(project, capsys):
    _write(project, {"sdk/go.mod": "module github.com/up/sdk\n"})
    before = sorted(project.rglob("*"))
    assert main(["suggest-vendored", str(project), "--format", "json"]) == 0
    value = json.loads(capsys.readouterr().out)
    assert [row["pattern"] for row in value["vendored_candidates"]] == ["sdk/**"]
    assert main(["suggest-vendored", str(project)]) == 0
    assert "pattern: 'sdk/**'" in capsys.readouterr().out
    assert main(["suggest-vendored", str(project), "--exclude", "sdk"]) == 0
    assert "No folder shows enough signs" in capsys.readouterr().out
    assert main(["suggest-vendored", str(project / "missing")]) == 2
    assert sorted(project.rglob("*")) == before


def _cli_scope(project, output, *flags):
    arguments = ["scan", str(project), "--output", str(output), "--minimal"]
    contact = ["--contact-name", "A", "--contact-email", "a@example.com"]
    assert main([*arguments, *contact, *flags]) == 0
    return json.loads((output / "results.json").read_text(encoding="utf-8"))["scope"]


def test_saved_folders_are_reused_replaced_and_forgotten(project, tmp_path, capsys):
    _write(project, {"sdk/a.py": CODE, "old/a.py": CODE})
    save = "--save-project-preferences"
    _cli_scope(project, tmp_path / "1", "--vendored", "sdk/**", "--exclude", "old/**", save)
    assert load_project_preferences(project) == ProjectPreferences(
        "overall", "separate", ("sdk/**",), ("old/**",)
    )
    capsys.readouterr()
    reused = _cli_scope(project, tmp_path / "2")
    assert reused["vendored_patterns"] == ["sdk/**"]
    assert reused["exclude_patterns"] == ["old/**"]
    assert all(
        "Reused from the choices saved" in row["reason"] for row in reused["folder_decisions"]
    )
    assert 'reused: "sdk/**"' in capsys.readouterr().err
    replaced = _cli_scope(project, tmp_path / "3", "--exclude", "app")
    assert replaced["exclude_patterns"] == ["app"]
    assert "replaced by this command's" in capsys.readouterr().err
    assert _cli_scope(project, tmp_path / "4", "--no-saved-folders")["vendored_patterns"] == []
    assert load_project_preferences(project).vendored == ("sdk/**",)
    _cli_scope(project, tmp_path / "5", "--no-saved-folders", save)
    assert load_project_preferences(project) == ProjectPreferences("overall", "separate")


@pytest.mark.parametrize("patterns", [("",), ("a\nb",), ("x",) * 101, ("x" * 1001,)])
def test_unusable_patterns_are_not_saved(project, patterns):
    with pytest.raises(ProjectPreferencesError):
        save_project_preferences(
            project, ProjectPreferences("overall", "separate", vendored=patterns)
        )
    assert load_project_preferences(project) is None


def test_hostile_evidence_files_do_not_stall_the_check(project, tmp_path):
    size = 200_000
    _write(
        project,
        {
            "a/LICENSE": "Copyright 2020 " + "a" * size + "\nCopyright 2020 " + "<" * size,
            "b/go.mod": "\n" * size + "module github.com/up/b\n",
        },
    )
    # From a file: the message is longer than a Windows command line allows.
    message = tmp_path / "message.txt"
    message.write_text("x\n\ngit-subtree-dir: a" + " " * 100_000 + "b\n", encoding="utf-8")
    _git(project, "add", "-A")
    _git(project, "commit", "-q", "-F", str(message))
    started = time.monotonic()
    assert "b" in _rows(project)
    assert time.monotonic() - started < 10


def test_path_token_on_an_unknown_host_is_not_reported(project):
    _write(project, {"up/UPSTREAM": "https://dl.example.io/SECRETtoken/acme/x.tgz"})
    text = json.dumps(_rows(project)["up"]).casefold()
    assert "dl.example.io" in text and "secrettoken" not in text


def test_ssh_host_alias_is_the_same_host(project):
    _git(project, "remote", "set-url", "origin", "git@github.com-work:acme/mono.git")
    _write(project, {"pkg/go.mod": "module github.com/acme/mono/pkg\n"})
    assert _rows(project) == {}


def test_unmeasured_folders_and_shallow_history_are_stated(project, tmp_path, monkeypatch):
    for name in ("a", "b"):
        _write(project, {f"{name}/go.mod": f"module github.com/up/{name}\n", f"{name}/x.py": CODE})
    _commit(project, "import")
    clone = tmp_path / "shallow"
    _git(tmp_path, "clone", "-q", "--depth", "1", project.as_uri(), str(clone))
    assert any("shallow" in note for note in _suggest(clone).notes)
    assert _suggest(project).notes == []
    monkeypatch.setattr(module, "MAX_REPOSITORIES", 0)
    assert any("not measured for 2 smaller" in note for note in _suggest(project).notes)


def test_empty_exclude_does_not_block_saving(project, tmp_path):
    _cli_scope(project, tmp_path / "o", "--exclude", "", "--save-project-preferences")
    assert load_project_preferences(project) == ProjectPreferences("overall", "separate")


def test_a_mirror_host_is_not_mistaken_for_an_alias():
    assert normalize_identity("https://github.com-mirror.corp.example/token/x")[0] == (
        "github.com-mirror.corp.example"
    )


def test_vendored_child_project_keeps_its_reason_in_the_root_report(project, tmp_path):
    _write(project, {"svc/package.json": "{}", "svc/a.py": CODE})
    out = tmp_path / "out"
    write_scan(
        project,
        out,
        vulnerability_mode=None,
        include_package_licenses=False,
        report_layout="subprojects",
        vendored=("svc/**",),
    )
    rows = [
        row
        for path in out.rglob("results.json")
        for row in json.loads(path.read_text(encoding="utf-8"))["scope"]["folder_decisions"]
    ]
    assert rows
    assert all(row["decision"] == "vendored" for row in rows)
    assert all(row["reason"].startswith("Named with --vendored") for row in rows)


def test_folders_already_unchecked_are_not_suggested_but_declared_ones_keep_evidence(
    project, tmp_path
):
    """With #181's folder tree, only folders that still feed code metrics need a prompt."""
    from codespyglass.folder_selection import FolderChoices

    _write(
        project,
        {
            "libs/flags/go.mod": "module github.com/up/flags\n",
            "libs/flags/code.py": CODE,
        },
    )
    _commit(project, "import")
    unchecked = _scan(
        project,
        tmp_path / "unchecked",
        folder_choices=FolderChoices(exclude_folders=("libs/flags",)),
    )
    assert unchecked["vendored_candidates"] == []
    declared = _scan(project, tmp_path / "declared", vendored=("libs/flags",))
    assert [row["decision"] for row in declared["vendored_candidates"]] == ["declared_vendored"]
    assert declared["folder_selection"]["summary"]["removed"]["folders"] >= 1


def test_setup_suggestions_count_no_lockfile_lines(project):
    # Issue #194: setup and suggest-vendored use the scan's lockfile rule, so a folder's
    # lines and share do not change when a large lockfile is added to it.
    _write(
        project,
        {
            "libs/flags/LICENSE": MIT.format("2019 Upstream Maintainers"),
            "libs/flags/go.mod": "module github.com/upstream/flags/v2\n",
            "libs/flags/code.py": CODE,
        },
    )
    _commit(project, "import flags")
    before = _rows(project)["libs/flags"]
    _write(project, {"libs/flags/package-lock.json": '{\n  "a": 1\n}\n' * 5000})
    _commit(project, "lockfile")
    after = _rows(project)["libs/flags"]
    assert after["loc"] == before["loc"]
    assert after["share_of_lines"] == before["share_of_lines"]
