import json
import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from codespyglass.insights.delivery import collect_delivery_insights, commit_type

NOW = datetime(2026, 6, 1, tzinfo=UTC)


def _git(repo: Path, *args: str, date: str | None = None, email: str = "ann@example.com") -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Private Person",
        "GIT_AUTHOR_EMAIL": email,
        "GIT_COMMITTER_NAME": "Private Person",
        "GIT_COMMITTER_EMAIL": email,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
    }
    if date:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)


def _commit(repo: Path, name: str, message: str, date: str, **kwargs: str) -> None:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(path.read_text() + "x = 1\n" if path.exists() else "x = 0\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", message, date=date, **kwargs)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    _git(root, "init", "-b", "main")
    _commit(root, "app/core.py", "feat: start", "2026-05-01T10:00:00+00:00")
    _git(root, "checkout", "-b", "feature/secret-branch-name")
    _commit(root, "app/core.py", "fix: adjust core", "2026-05-02T10:00:00+00:00")
    _commit(
        root,
        "tests/test_core.py",
        "test: cover core\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2026-05-04T10:00:00+00:00",
        email="bob@example.com",
    )
    _git(root, "checkout", "main")
    _git(root, "merge", "--no-ff", "feature/secret-branch-name", "-m", "Merge branch",
         date="2026-05-06T10:00:00+00:00")  # fmt: skip
    _git(root, "checkout", "-b", "stale/abandoned")
    _commit(root, "app/old.py", "wip sensitive subject", "2026-01-01T10:00:00+00:00")
    _git(root, "checkout", "main")
    _git(root, "tag", "v1")
    return root


def test_branch_lifetime_merge_style_and_stale_branches_are_measured(repo):
    collection = collect_delivery_insights(repo, ["."], ["app/core.py"], now=NOW)
    summary = collection.report["aggregate"]

    assert collection.report["status"] == "completed"
    assert summary["integration"]["merge_commits"] == 1
    assert summary["branch_lifetime"]["measured_branches"] == 1
    assert summary["branch_lifetime"]["median_days"] == 4.0
    assert summary["branch_lifetime"]["median_commits"] == 2
    assert summary["open_branches"]["unmerged"] == 1
    assert summary["open_branches"]["unmerged_over_90_days"] == 1
    assert summary["releases"]["tags"] == 1
    assert summary["ai_assistance"]["ai_coauthored_commits"] == 1
    assert summary["people"]["all_time"]["author_accounts"] == 2
    assert collection.file_stats["app/core.py"].commits == 2


def test_report_contains_no_identities_branch_names_or_subjects(repo):
    collection = collect_delivery_insights(repo, ["."], ["app/core.py"], now=NOW)
    text = json.dumps(collection.report)

    for private in ("example.com", "Private Person", "secret-branch-name", "abandoned",
                    "sensitive subject", "adjust core"):  # fmt: skip
        assert private not in text
    # Subjects stay available in memory for the opt-in model classifier only.
    assert "fix: adjust core" in collection.recent_subjects


def test_missing_or_non_git_directory_is_unavailable_not_an_error(tmp_path):
    (tmp_path / "plain").mkdir()
    collection = collect_delivery_insights(tmp_path, ["plain", "does-not-exist"], now=NOW)

    assert collection.report["status"] == "unavailable"
    assert collection.report["aggregate"] is None
    assert [row["status"] for row in collection.report["repositories"]] == ["unavailable"] * 2
    assert str(tmp_path) not in json.dumps(collection.report)


@pytest.mark.parametrize(
    ("subject", "expected"),
    [
        ("feat(api): add export", "feature"),
        ("fix!: crash on empty input", "fix"),
        ('Revert "feat: add export"', "revert"),
        ("Fixed the login bug", "fix"),
        ("Bump lodash to 4.17.21", "chore"),
        ("Update things", "other"),
        ("", "other"),
    ],
)
def test_commit_type_prefers_explicit_convention_then_keywords(subject, expected):
    assert commit_type(subject) == expected


def test_tests_change_with_code_counts_unit_test_sources_not_spec_docs(tmp_path):
    # Issue #214: a ``doc/specs`` document is not a test change; a ``ut_*`` C++ test is.
    root = tmp_path / "project"
    root.mkdir()
    _git(root, "init", "-b", "main")
    plan = [
        ("src/app.cpp", "doc/specs/x/spec.md"),
        ("src/host/lib.cpp", "src/host/ut_host/ScreenBufferTests.cpp"),
        ("src/other.cpp", "tests/fixtures/data.json"),
    ]
    for day, (source, other) in enumerate(plan, start=1):
        for name in (source, other):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{day}\n")
        _git(root, "add", "-A")
        _git(root, "commit", "-m", f"change {day}", date=f"2026-05-0{day}T10:00:00+00:00")
    collection = collect_delivery_insights(root, ["."], [], now=NOW)
    discipline = collection.report["aggregate"]["test_discipline"]
    assert discipline["source_commits"] == 3
    assert discipline["source_commits_touching_tests"] == 1


def test_a_marker_only_test_file_is_not_also_counted_as_a_source_change(tmp_path):
    # Review of #214: ``foo_spec.js`` and ``foo_test.ts`` are test files by the marker
    # fallback, so a commit touching only them is not a source commit that "touches tests".
    root = tmp_path / "project"
    root.mkdir()
    _git(root, "init", "-b", "main")
    for day, names in enumerate(
        (("src/app.js",), ("src/foo_spec.js",), ("src/foo_test.ts", "lib/test_util.js")),
        start=1,
    ):
        for name in names:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{day}\n")
        _git(root, "add", "-A")
        _git(root, "commit", "-m", f"change {day}", date=f"2026-05-0{day}T10:00:00+00:00")
    collection = collect_delivery_insights(root, ["."], [], now=NOW)
    discipline = collection.report["aggregate"]["test_discipline"]
    assert discipline["source_commits"] == 1
    assert discipline["source_commits_touching_tests"] == 0
