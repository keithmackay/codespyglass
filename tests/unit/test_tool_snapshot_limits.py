"""Optional-tool snapshots copy first-party files first and explain every omission."""

from __future__ import annotations

from inspect import signature
from pathlib import Path

import pytest

import codespyglass.optional_tools as tools
from codespyglass.cli import main
from codespyglass.insights.brief import build_brief
from codespyglass.languages.source_origin import declared_vendored_paths
from codespyglass.renderers.brief import render_brief
from codespyglass.renderers.external_tools import render_external_tool_results
from codespyglass.scan import write_scan


def _tree(root: Path, files: dict[str, str]) -> None:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _snapshot(tmp_path: Path, files: dict[str, str], vendored=(), **limits):
    root, work = tmp_path / "target", tmp_path / "work"
    root.mkdir()
    work.mkdir()
    _tree(root, files)
    with declared_vendored_paths(vendored):
        return tools._snapshot(root, "gitleaks", work, tools._files(root, (), ()), **limits)


# Discovery order puts these folders before the team's code alphabetically.
MIXED = {
    "a_upstream/lib.py": "x = 1\n",
    "api/client.generated.ts": "x = 2\n",
    "docs/guide.md": "guide\n",
    "public/lib/index.js": "x = 3\n",
    "src/app.py": "x = 4\n",
    "src/config.yaml": "a: 1\n",
    "tests/test_app.py": "x = 5\n",
}


def test_tiers_follow_the_shared_classifier():
    with declared_vendored_paths(("a_upstream",)):
        tiers = {path: tools._snapshot_tier(path) for path in MIXED}
    assert tiers == {
        "a_upstream/lib.py": 3,
        "api/client.generated.ts": 2,
        "docs/guide.md": 1,
        "public/lib/index.js": 3,
        "src/app.py": 0,
        "src/config.yaml": 0,
        "tests/test_app.py": 1,
    }


def test_vendored_and_third_party_files_are_dropped_first_over_the_file_cap(tmp_path):
    snapshot = _snapshot(tmp_path, MIXED, vendored=("a_upstream",), max_files=4)
    assert snapshot.files == {"src/app.py", "src/config.yaml", "tests/test_app.py", "docs/guide.md"}
    assert snapshot.omitted_by_limit == {"files": 3, "file_bytes": 0, "snapshot_bytes": 0}
    assert snapshot.first_party_omitted_by_limit == 0
    assert snapshot.first_party_coverage_percent == 100.0
    assert snapshot.tiers["third_party"] == {"matched": 2, "scanned": 0}
    assert snapshot.tiers["generated"] == {"matched": 1, "scanned": 0}


def test_snapshot_byte_cap_keeps_first_party_code_and_counts_each_cause(tmp_path, monkeypatch):
    monkeypatch.setattr(tools, "MAX_FILE_BYTES", 40)
    files = {
        "third_party/big.py": "v" * 30,
        "third_party/huge.py": "h" * 41,
        "src/one.py": "a" * 30,
        "src/two.py": "b" * 30,
    }
    snapshot = _snapshot(tmp_path, files, max_bytes=65)
    assert snapshot.files == {"src/one.py", "src/two.py"}
    assert snapshot.omitted_by_limit == {"files": 0, "file_bytes": 1, "snapshot_bytes": 1}
    assert snapshot.first_party_omitted_by_limit == 0
    assert snapshot.copied_bytes == 60


def test_reason_names_each_limit_with_counts_and_first_party_coverage(tmp_path):
    files = {f"src/m{index}.py": "x\n" for index in range(5)} | {"third_party/v.py": "y\n"}
    snapshot = _snapshot(tmp_path, files, max_files=3)
    assert snapshot.first_party_omitted_by_limit == 2
    assert snapshot.first_party_coverage_percent == 60.0
    reason = tools._omission_reason(snapshot, analyzer_omitted=False)
    assert reason == (
        "Snapshot limits omitted 3 of 6 eligible files: 3 over the 3-file snapshot limit "
        "(--tool-max-files). 2 of the omitted files are first-party; first-party coverage 60.0%."
    )
    limitation = tools._secret_scan_limitation("gitleaks", snapshot)
    assert limitation is not None
    assert limitation.startswith(
        "Secret scanning covered 3 of 6 files; first-party coverage 60.0% "
        "(2 first-party files omitted by snapshot limits)."
    )
    assert tools._secret_scan_limitation("ruff", snapshot) is None


def test_policy_omissions_are_named_but_not_counted_against_coverage(tmp_path):
    snapshot = _snapshot(tmp_path, {"src/app.py": "x\n", "id_rsa": "KEY\n"})
    assert snapshot.omitted == snapshot.omitted_by_policy == 1
    assert snapshot.limited == 0
    assert snapshot.first_party_coverage_percent == 100.0
    assert tools._secret_scan_limitation("gitleaks", snapshot) is None
    reason = tools._omission_reason(snapshot, analyzer_omitted=False)
    assert (
        reason is not None
        and "1 files were left out by CodeSpyglass's fixed input policy" in reason
    )


def test_no_limit_hit_leaves_no_reason(tmp_path):
    snapshot = _snapshot(tmp_path, {"src/app.py": "x\n"})
    assert tools._omission_reason(snapshot, analyzer_omitted=False) is None
    assert (
        tools._omission_reason(snapshot, analyzer_omitted=True)
        == "Some analyzer records were omitted or unavailable."
    )


@pytest.mark.parametrize(
    ("max_files", "max_bytes"),
    [(0, tools.DEFAULT_TOOL_MAX_BYTES), (1_000_001, tools.DEFAULT_TOOL_MAX_BYTES)]
    + [(10, 1024), (10, 17 * 1024**3), (True, tools.DEFAULT_TOOL_MAX_BYTES)],
)
def test_limits_outside_the_reviewed_bounds_are_rejected(max_files, max_bytes, tmp_path):
    with pytest.raises(ValueError, match="tool max"):
        tools.validate_tool_limits(max_files, max_bytes)
    with pytest.raises(ValueError, match="tool max"):
        tools.run_optional_tools(tmp_path, ["gitleaks"], max_files=max_files, max_bytes=max_bytes)


def test_defaults_fit_a_large_monorepo():
    assert tools.DEFAULT_TOOL_MAX_FILES == 50_000
    assert tools.DEFAULT_TOOL_MAX_BYTES == 512 * 1024 * 1024
    tools.validate_tool_limits(tools.DEFAULT_TOOL_MAX_FILES, tools.DEFAULT_TOOL_MAX_BYTES)


@pytest.mark.parametrize(
    ("arguments", "files", "size"),
    [
        ([], 50_000, 512 * 1024**2),
        (["--tool-max-files", "120,000", "--tool-max-bytes", "2GiB"], 120_000, 2 * 1024**3),
        (["--tool-max-bytes", "768m"], 50_000, 768 * 1024**2),
        (["--tool-max-bytes", "33554432"], 50_000, 32 * 1024**2),
    ],
)
def test_cli_threads_tool_limits_to_the_scan(tmp_path, monkeypatch, arguments, files, size):
    project = tmp_path / "repo"
    project.mkdir()
    captured: dict = {}

    def capture_scan(*args, **kwargs):
        captured.update(signature(write_scan).bind(*args, **kwargs).arguments)

    monkeypatch.setattr("codespyglass.cli.write_scan", capture_scan)
    assert main(["scan", str(project), "--minimal", *arguments]) == 0
    assert captured.get("tool_max_files", 50_000) == files
    assert captured.get("tool_max_bytes", 512 * 1024**2) == size


@pytest.mark.parametrize(
    "arguments",
    [
        ["--tool-max-files", "0"],
        ["--tool-max-files", "many"],
        ["--tool-max-files", "2000000"],
        ["--tool-max-bytes", "100"],
        ["--tool-max-bytes", "64TiB"],
        ["--tool-max-bytes", "lots"],
    ],
)
def test_cli_rejects_unsafe_tool_limits(tmp_path, capsys, arguments):
    project = tmp_path / "repo"
    project.mkdir()
    assert main(["scan", str(project), *arguments]) == 2
    assert "--tool-max-" in capsys.readouterr().err


def test_scan_help_documents_tool_limits(capsys):
    assert main(["scan", "--help"]) == 0
    out = capsys.readouterr().out
    assert "--tool-max-files N" in out and "--tool-max-bytes SIZE" in out


def test_write_scan_passes_limits_to_the_runner(tmp_path, monkeypatch):
    project = tmp_path / "repo"
    project.mkdir()
    (project / "app.py").write_text("x = 1\n")
    seen: dict = {}

    def fake_runner(root, tool_ids, **kwargs):
        seen.update(kwargs)
        return []

    monkeypatch.setattr(tools, "run_optional_tools", fake_runner)
    write_scan(
        project,
        tmp_path / "out",
        vulnerability_mode=None,
        include_package_licenses=False,
        analysis_profile="minimal",
        external_tools=("gitleaks",),
        tool_max_files=7,
        tool_max_bytes=3 * 1024**2,
    )
    assert seen["max_files"] == 7 and seen["max_bytes"] == 3 * 1024**2
    with pytest.raises(ValueError, match="tool max files"):
        write_scan(project, tmp_path / "out2", tool_max_files=0)


LIMITED_RUN = {
    "tool_id": "gitleaks",
    "label": "Gitleaks",
    "status": "partial",
    "matched_files": 33_717,
    "scanned_files": 6_084,
    "omitted_files": 27_633,
    "omitted_by_limit": {"files": 27_633, "file_bytes": 0, "snapshot_bytes": 0},
    "first_party_coverage_percent": 21.4,
    "coverage_limitation": "Secret scanning covered 6,084 of 33,717 files; first-party "
    "coverage 21.4% (22,000 first-party files omitted by snapshot limits).",
    "reason": "Snapshot limits omitted 27,633 of 33,717 eligible files.",
    "findings": [],
    "metrics": [],
    "limitations": [],
}


def test_secret_scan_limitation_reaches_the_security_area_of_the_brief():
    brief = build_brief([], external_tool_runs=[LIMITED_RUN])
    security = next(area for area in brief["areas"] if area["id"] == "security")
    assert security["limitations"] == [LIMITED_RUN["coverage_limitation"]]
    assert any("Secret scanning covered 6,084 of 33,717" in note for note in brief["unmeasured"])
    steps = security["to_reach_a"]["steps"]
    assert any("Partial secret scan" in step["title"] for step in steps)
    step = next(step for step in steps if "Partial secret scan" in step["title"])
    assert "--tool-max-file-bytes" in step["target"]
    others = [area for area in brief["areas"] if area["id"] != "security"]
    assert all(area["limitations"] == [] for area in others)
    page = render_brief({"brief": brief})
    assert 'class="score-limit">Secret scanning covered 6,084 of 33,717 files' in page


def test_brief_without_limited_runs_has_no_limitations():
    brief = build_brief([], external_tool_runs=[LIMITED_RUN | {"coverage_limitation": None}])
    assert all(area["limitations"] == [] for area in brief["areas"])


def test_tool_section_shows_limit_counts_and_prominent_limitation():
    page = render_external_tool_results([LIMITED_RUN], escape=lambda value: str(value))
    assert "27,633 over the file-count limit; first-party coverage 21.4%" in page
    assert 'role="note">Secret scanning covered 6,084 of 33,717 files' in page


def test_runner_records_omissions_and_secret_scan_limitation(tmp_path, monkeypatch):
    root = tmp_path / "target"
    root.mkdir()
    _tree(root, {f"src/m{index}.py": "x\n" for index in range(4)} | {"public/lib/a.js": "y\n"})
    executable = tmp_path / "cache" / "gitleaks"
    monkeypatch.setattr(tools, "_prepared_executable", lambda cache, tool: executable)
    monkeypatch.setattr(tools, "_provenance", lambda tool, cache, executable=None: {})
    monkeypatch.setattr(tools, "_process", lambda arguments, workspace, **kwargs: (0, "[]", None))
    run = tools.run_optional_tools(root, ["gitleaks"], cache_dir=tmp_path / "cache", max_files=2)[0]
    assert run["status"] == "partial"
    assert run["scanned_files"] == 2 and run["omitted_files"] == 3
    assert run["omitted_by_limit"] == {"files": 3, "file_bytes": 0, "snapshot_bytes": 0}
    assert run["first_party_omitted_by_limit"] == 2
    assert run["first_party_coverage_percent"] == 50.0
    assert run["snapshot_limits"]["max_files"] == 2
    assert run["reason"].startswith("Snapshot limits omitted 3 of 5 eligible files")
    assert run["coverage_limitation"].startswith("Secret scanning covered 2 of 5 files")
    assert run["limitations"][0] == run["coverage_limitation"]


def test_external_analyzer_status_carries_the_specific_reason(tmp_path, monkeypatch):
    import json

    project = tmp_path / "repo"
    project.mkdir()
    (project / "app.py").write_text("x = 1\n")
    reason = (
        "Snapshot limits omitted 3 of 5 eligible files: 3 over the 2-file snapshot limit "
        "(--tool-max-files). 2 of the omitted files are first-party; first-party coverage 50.0%. "
        "1 files could not be read safely and were omitted."
    )

    def fake_runner(root, tool_ids, **kwargs):
        return [
            {"tool_id": "gitleaks", "status": "partial", "reason": reason, "findings": []},
            {"tool_id": "scc", "status": "completed", "reason": None, "findings": []},
        ]

    monkeypatch.setattr(tools, "run_optional_tools", fake_runner)
    output = tmp_path / "out"
    write_scan(
        project,
        output,
        vulnerability_mode=None,
        include_package_licenses=False,
        analysis_profile="minimal",
        external_tools=("gitleaks", "scc"),
    )
    analyzers = {
        row["name"]: row for row in json.loads((output / "results.json").read_text())["analyzers"]
    }
    gitleaks = analyzers["external.gitleaks"]
    assert gitleaks["status"] == "partial"
    assert gitleaks["message"].startswith(reason)
    assert gitleaks["message"].endswith("separately from CodeSpyglass metric ratings.")
    assert analyzers["external.scc"]["message"] == (
        "Optional upstream evidence is attributed separately from CodeSpyglass metric ratings."
    )


# --tool-max-file-bytes: the per-file cap of the tool snapshot (issue #299).

MIB = 1024**2


def test_per_file_cap_defaults_to_two_mib():
    assert tools.MAX_FILE_BYTES == 2 * MIB
    assert tools.TOOL_MAX_FILE_BYTES_RANGE == (64 * 1024, 256 * MIB)
    assert signature(write_scan).parameters["tool_max_file_bytes"].default is None
    assert signature(tools.run_optional_tools).parameters["max_file_bytes"].default is None


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        ([], None),
        (["--tool-max-file-bytes", "20MiB"], 20 * MIB),
        (["--tool-max-file-bytes", "64k"], 64 * 1024),
        (["--tool-max-file-bytes", "8,388,608"], 8 * MIB),
        (["--tool-max-file-bytes", "256MB"], 256 * MIB),
        (["--tool-max-bytes", "1GiB", "--tool-max-file-bytes", "100m"], 100 * MIB),
    ],
)
def test_cli_threads_the_per_file_cap_to_the_scan(tmp_path, monkeypatch, arguments, expected):
    project = tmp_path / "repo"
    project.mkdir()
    captured: dict = {}

    def capture_scan(*args, **kwargs):
        captured.update(signature(write_scan).bind(*args, **kwargs).arguments)

    monkeypatch.setattr("codespyglass.cli.write_scan", capture_scan)
    assert main(["scan", str(project), "--minimal", *arguments]) == 0
    assert captured.get("tool_max_file_bytes") == expected


@pytest.mark.parametrize(
    "arguments",
    [
        ["--tool-max-file-bytes", "0"],
        ["--tool-max-file-bytes", "1000"],
        ["--tool-max-file-bytes", "257MiB"],
        ["--tool-max-file-bytes", "1GiB"],
        ["--tool-max-file-bytes", "big"],
        ["--tool-max-file-bytes", "-5"],
    ],
)
def test_cli_rejects_per_file_caps_outside_the_bounds(tmp_path, capsys, arguments):
    project = tmp_path / "repo"
    project.mkdir()
    assert main(["scan", str(project), *arguments]) == 2
    assert "--tool-max-file-bytes" in capsys.readouterr().err


def test_cli_rejects_a_per_file_cap_larger_than_the_total(tmp_path, capsys, monkeypatch):
    project = tmp_path / "repo"
    project.mkdir()
    monkeypatch.setattr("codespyglass.cli.write_scan", lambda *a, **k: pytest.fail("scan ran"))
    arguments = ["--tool-max-bytes", "4MiB", "--tool-max-file-bytes", "8MiB"]
    assert main(["scan", str(project), "--minimal", *arguments]) == 2
    err = capsys.readouterr().err
    assert "--tool-max-file-bytes (8 MiB) must not exceed" in err and "4 MiB" in err


def test_default_per_file_cap_still_allows_a_small_total(tmp_path, monkeypatch):
    project = tmp_path / "repo"
    project.mkdir()
    monkeypatch.setattr("codespyglass.cli.write_scan", lambda *a, **k: None)
    assert main(["scan", str(project), "--minimal", "--tool-max-bytes", "1MiB"]) == 0
    tools.validate_tool_limits(10, 1 * MIB)


@pytest.mark.parametrize(
    ("max_bytes", "max_file_bytes"),
    [
        (tools.DEFAULT_TOOL_MAX_BYTES, 1024),
        (tools.DEFAULT_TOOL_MAX_BYTES, 512 * MIB),
        (tools.DEFAULT_TOOL_MAX_BYTES, True),
        (tools.DEFAULT_TOOL_MAX_BYTES, 1.5 * MIB),
        (4 * MIB, 8 * MIB),
    ],
)
def test_per_file_caps_outside_the_reviewed_bounds_are_rejected(
    max_bytes, max_file_bytes, tmp_path
):
    with pytest.raises(ValueError, match="tool max file bytes"):
        tools.validate_tool_limits(10, max_bytes, max_file_bytes=max_file_bytes)
    with pytest.raises(ValueError, match="tool max file bytes"):
        tools.run_optional_tools(
            tmp_path, ["gitleaks"], max_bytes=max_bytes, max_file_bytes=max_file_bytes
        )
    with pytest.raises(ValueError, match="tool max file bytes"):
        write_scan(
            tmp_path, tmp_path / "out", tool_max_bytes=max_bytes, tool_max_file_bytes=max_file_bytes
        )


def test_scan_help_documents_the_per_file_cap(capsys):
    assert main(["scan", "--help"]) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "--tool-max-file-bytes SIZE" in out
    assert "default 2 MiB; 64 KiB to 256 MiB" in out


LARGE = {"src/app.py": "x = 1\n", "src/big.json": "a" * (3 * MIB)}


def test_a_file_over_two_mib_is_omitted_at_the_default_cap(tmp_path):
    snapshot = _snapshot(tmp_path, LARGE)
    assert snapshot.files == {"src/app.py"}
    assert snapshot.max_file_bytes == 2 * MIB
    assert snapshot.omitted_by_limit == {"files": 0, "file_bytes": 1, "snapshot_bytes": 0}
    reason = tools._omission_reason(snapshot, analyzer_omitted=False)
    assert reason is not None
    assert "1 larger than the 2 MiB per-file limit (--tool-max-file-bytes)" in reason


def test_a_raised_per_file_cap_keeps_the_file(tmp_path):
    snapshot = _snapshot(tmp_path, LARGE, max_file_bytes=4 * MIB)
    assert snapshot.files == {"src/app.py", "src/big.json"}
    assert snapshot.omitted_by_limit == {"files": 0, "file_bytes": 0, "snapshot_bytes": 0}
    copied = tmp_path / "work" / "source" / "src" / "big.json"
    assert copied.stat().st_size == 3 * MIB


def test_omission_reason_names_the_cap_actually_used(tmp_path):
    files = {"src/app.py": "x = 1\n", "src/data.txt": "b" * (100 * 1024)}
    snapshot = _snapshot(tmp_path, files, max_file_bytes=64 * 1024)
    assert snapshot.files == {"src/app.py"}
    reason = tools._omission_reason(snapshot, analyzer_omitted=False)
    assert reason is not None
    assert "1 larger than the 64 KiB per-file limit (--tool-max-file-bytes)" in reason
    assert "2 MiB" not in reason


@pytest.mark.parametrize(("cap", "kept", "recorded"), [(None, 1, 2 * MIB), (4 * MIB, 2, 4 * MIB)])
def test_runner_records_the_per_file_cap_used(tmp_path, monkeypatch, cap, kept, recorded):
    root = tmp_path / "target"
    root.mkdir()
    _tree(root, LARGE)
    executable = tmp_path / "cache" / "gitleaks"
    monkeypatch.setattr(tools, "_prepared_executable", lambda cache, tool: executable)
    monkeypatch.setattr(tools, "_provenance", lambda tool, cache, executable=None: {})
    monkeypatch.setattr(tools, "_process", lambda arguments, workspace, **kwargs: (0, "[]", None))
    run = tools.run_optional_tools(
        root, ["gitleaks"], cache_dir=tmp_path / "cache", max_file_bytes=cap
    )[0]
    assert run["snapshot_limits"]["max_file_bytes"] == recorded
    assert run["scanned_files"] == kept
    assert run["omitted_by_limit"]["file_bytes"] == 2 - kept


def test_write_scan_passes_and_records_the_per_file_cap(tmp_path, monkeypatch):
    project = tmp_path / "repo"
    project.mkdir()
    (project / "app.py").write_text("x = 1\n")
    seen: dict = {}

    def fake_runner(root, tool_ids, **kwargs):
        seen.update(kwargs)
        return []

    monkeypatch.setattr(tools, "run_optional_tools", fake_runner)
    write_scan(
        project,
        tmp_path / "out",
        vulnerability_mode=None,
        include_package_licenses=False,
        analysis_profile="minimal",
        external_tools=("gitleaks",),
        tool_max_file_bytes=16 * MIB,
    )
    assert seen["max_file_bytes"] == 16 * MIB


@pytest.mark.parametrize(("cap", "kept"), [(2 * MIB, 1), (4 * MIB, 2)])
def test_sonarqube_snapshot_uses_and_records_the_per_file_cap(tmp_path, cap, kept):
    from codespyglass import sonarqube

    assert signature(sonarqube.run).parameters["max_file_bytes"].default == 2 * MIB
    root, work = tmp_path / "target", tmp_path / "work"
    root.mkdir()
    work.mkdir()
    _tree(root, LARGE)
    files = tools._files(root, (), ())
    session = sonarqube._Session(
        root,
        files,
        tmp_path / "cache",
        tools.DEFAULT_TOOL_MAX_FILES,
        tools.DEFAULT_TOOL_MAX_BYTES,
        sonarqube.default_hooks(),
        {},
        {"snapshot": {"skipped_needs_build_files": 0, "omitted_by_policy": 0}},
        {},
        max_file_bytes=cap,
    )
    session.workspace = work
    snapshot = session._snapshot(list(files))
    assert len(snapshot.files) == kept
    assert session.record["snapshot_limits"]["max_file_bytes"] == cap
    if kept == 1:
        assert any("2 MiB per-file limit" in note for note in session.partial)
    else:
        assert session.partial == []


def test_examined_row_suggests_the_per_file_cap_when_files_were_too_large():
    from codespyglass.insights.examined import _tools

    run = {**LIMITED_RUN, "omitted_by_limit": {"files": 0, "file_bytes": 3, "snapshot_bytes": 0}}
    (row,) = _tools({"external_tool_runs": [run]})
    assert row["widen"] == "Raise --tool-max-file-bytes."
    run = {**LIMITED_RUN, "omitted_by_limit": {"files": 2, "file_bytes": 0, "snapshot_bytes": 0}}
    (row,) = _tools({"external_tool_runs": [run]})
    assert "--tool-max-file-bytes" not in (row["widen"] or "")


@pytest.mark.parametrize(
    ("cap", "limit"),
    [(2 * MIB, 20), (20 * MIB, 21), (64 * MIB, 68), (256 * MIB, 269)],
)
def test_sonarqube_file_size_limit_admits_every_copied_file(cap, limit):
    from codespyglass import sonarqube

    assert sonarqube._sonar_filesize_limit_mb(cap) == limit
    # Whether SonarQube reads the setting as decimal or binary megabytes, a file at the
    # cap is within the limit.
    assert limit * 1_000_000 >= cap and limit * MIB >= cap


def test_sonarqube_default_cap_matches_the_snapshot_default():
    from codespyglass import sonarqube

    assert sonarqube.DEFAULT_SNAPSHOT_FILE_BYTES == tools.MAX_FILE_BYTES
