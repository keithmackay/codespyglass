"""AI readiness change coupling and hotspots, on Git fixture repositories built in tmp."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from codespyglass.analyzers.ai_readiness import analyze_ai_readiness
from codespyglass.analyzers.change_coupling import module_of
from codespyglass.analyzers.inventory import FileInventory, inventory_file
from codespyglass.discovery import discover_files
from codespyglass.scan import write_scan

SECRET_SUBJECT = "rotate-token-hunter2"
AUTHOR = "Fixture Person"


def _git(repo: Path, *args: str, date: str = "2020-06-01T12:00:00Z") -> None:
    env = os.environ | {
        "GIT_AUTHOR_NAME": AUTHOR,
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": AUTHOR,
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": date,
        "GIT_COMMITTER_DATE": date,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    completed = subprocess.run(
        ["git", "-C", str(repo), *args], check=False, capture_output=True, text=True, env=env
    )
    assert completed.returncode == 0, completed.stderr


def _touch(repo: Path, relative: str, stamp: int) -> None:
    path = repo / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"def run():\n    return {stamp}\n")


def _commit(repo: Path, paths: list[str], stamp: int, subject: str = "change") -> None:
    for relative in paths:
        _touch(repo, relative, stamp)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", subject, date=f"2020-06-{1 + stamp % 28:02d}T12:00:00Z")


def _new_repo(root: Path, files: list[str]) -> Path:
    root.mkdir(parents=True)
    _git(root, "init", "-q", "-b", "main")
    _commit(root, files, 0, SECRET_SUBJECT)
    return root


def _items(root: Path) -> list[FileInventory]:
    return [
        inventory_file(entry.path, root)
        for entry in discover_files(root, include_hidden=True)
        if ".git" not in Path(entry.relative_path).parts
    ]


def _signal(root: Path, **kwargs: object) -> dict:
    section = analyze_ai_readiness(root, _items(root), git_history=True, **kwargs)  # type: ignore[arg-type]
    return {signal["id"]: signal for signal in section["signals"]}["change_coupling"]


ALPHA = [f"src/alpha/a{index}.py" for index in range(10)]
BETA = [f"src/beta/b{index}.py" for index in range(10)]


def _coupled_repo(root: Path) -> Path:
    repo = _new_repo(root, ALPHA + BETA)
    for stamp in range(1, 13):
        paths = ["src/alpha/a0.py", BETA[stamp % 10]]
        if stamp <= 6:
            paths += ["src/alpha/a1.py", "src/beta/b1.py"]
        _commit(repo, paths, stamp)
    return repo


def _calm_repo(root: Path) -> Path:
    repo = _new_repo(root, ALPHA + BETA)
    for stamp, path in enumerate(ALPHA + BETA, start=1):
        _commit(repo, [path], stamp)
    return repo


def test_module_is_the_top_directory_or_the_one_under_a_container():
    assert module_of("src/alpha/a.py") == "src/alpha"
    assert module_of("web/views/a.py") == "web"
    assert module_of("setup.py") == "(root)"


def test_hotspot_and_cross_module_coupling_are_named(tmp_path):
    signal = _signal(_coupled_repo(tmp_path / "repo"))
    # Hotspot share fails outright; two coupled pairs earn half the coupling credit.
    assert signal["status"] == "partial" and signal["points"] == 2.5
    assert "2 cross-module co-change pair(s)" in signal["measurement"]
    assert "13 commit(s) changed 20 current first-party non-test source" in signal["measurement"]
    assert "100% of them touch the top 1 file(s) (src/alpha/a0.py)" in signal["measurement"]
    assert "support of 5" in signal["threshold"] and "top 1%" in signal["threshold"]
    hotspots, coupling = signal["actions"]
    assert "src/alpha/a0.py (13 commits)" in hotspots
    assert "src/alpha/a1.py + src/beta/b1.py (7)" in coupling


def test_repository_with_neither_meets_the_signal(tmp_path):
    signal = _signal(_calm_repo(tmp_path / "repo"))
    assert signal["status"] == "met"
    assert signal["points"] == 10
    assert signal["actions"] == []
    assert "0 cross-module co-change pair(s)" in signal["measurement"]


def test_improvements_list_the_coupling_actions(tmp_path):
    repo = _coupled_repo(tmp_path / "repo")
    section = analyze_ai_readiness(repo, _items(repo), git_history=True)
    actions = [row for row in section["improvements"] if row["signal"] == "change_coupling"]
    assert len(actions) == 2 and actions[0]["points_available"] == 7.5
    assert not any("coupling" in item.casefold() for item in section["not_measured"])


def test_source_and_its_test_changing_together_is_not_coupling(tmp_path):
    tests = [f"tests/test_a{index}.py" for index in range(10)]
    repo = _new_repo(tmp_path / "repo", ALPHA + BETA + tests)
    # Each source file changes with its test in 6 commits, above the coupling support.
    for stamp in range(1, 61):
        index = stamp % 10
        _commit(repo, [ALPHA[index], tests[index]] if index < 5 else [BETA[index]], stamp)
    signal = _signal(repo)
    assert signal["status"] == "met"
    assert "0 cross-module co-change pair(s)" in signal["measurement"]
    assert "tests/" not in signal["measurement"]


def test_mass_commits_are_ignored_and_reported(tmp_path):
    sweep = [f"lib/m{index}.py" for index in range(35)]
    repo = _new_repo(tmp_path / "repo", sweep)
    for stamp, path in enumerate(sweep[:12], start=1):
        _commit(repo, [path], stamp)
    signal = _signal(repo)
    assert signal["status"] == "met"
    assert "1 commit(s) changing more than 30 source files were ignored" in signal["measurement"]


def test_non_git_root_is_not_assessed(tmp_path):
    root = tmp_path / "plain"
    for path in ALPHA + BETA:
        _touch(root, path, 0)
    signal = _signal(root)
    assert signal["status"] == "not_assessed" and signal["points"] is None
    assert "not a Git work tree" in signal["measurement"]
    section = analyze_ai_readiness(root, _items(root))
    off = {row["id"]: row for row in section["signals"]}["change_coupling"]
    assert off["status"] == "not_assessed"


def test_shallow_clone_is_never_scored_zero(tmp_path):
    source = _coupled_repo(tmp_path / "source")
    clone = tmp_path / "clone"
    _git(tmp_path, "clone", "-q", "--depth", "1", source.as_uri(), str(clone))
    signal = _signal(clone)
    assert signal["status"] == "not_assessed" and signal["points"] is None
    assert "the clone is shallow" in signal["measurement"]


def test_history_window_bounds_the_commits_read(tmp_path):
    repo = _coupled_repo(tmp_path / "repo")
    signal = _signal(repo, since="2021-01-01")
    assert signal["status"] == "not_assessed"
    assert "Too little history" in signal["measurement"]


def test_scan_reports_paths_and_counts_only(tmp_path):
    repo = _coupled_repo(tmp_path / "repo")
    output = tmp_path / "report"
    write_scan(repo, output, report_sections=("ai-readiness",), vulnerability_mode=None)
    data = json.loads((output / "results.json").read_text())
    signal = {row["id"]: row for row in data["ai_readiness"]["signals"]}["change_coupling"]
    assert signal["status"] == "partial"
    text = json.dumps(data["ai_readiness"]) + (output / "report.md").read_text()
    assert SECRET_SUBJECT not in text and AUTHOR not in text
    assert "Change coupling and hotspots" in (output / "report.md").read_text()
