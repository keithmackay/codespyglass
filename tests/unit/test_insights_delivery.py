import json
import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from codespyglass.insights import delivery
from codespyglass.insights.delivery import (
    collect_delivery_insights,
    commit_type,
    sample_subjects,
)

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


def test_recently_active_accounts_leave_out_bots_like_the_author_total(repo):
    _commit(repo, "lock.txt", "chore: bump", "2026-05-07T10:00:00+00:00",
            email="1+helper[bot]@users.noreply.example.com")  # fmt: skip
    people = collect_delivery_insights(repo, ["."], now=NOW).report["aggregate"]["people"]

    assert people["all_time"]["author_accounts"] == 2
    assert people["active_last_90_days"] == 2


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


def test_subject_sample_is_even_across_ninety_days():
    now = int(NOW.timestamp())
    commits = [
        (now - day * 86400 - 3600 - i, f"day {day}") for day in range(120) for i in range(100)
    ]
    commits += [(now - 60 - i % 3000, "day 0") for i in range(5000)]
    subjects, info = sample_subjects(commits, now)

    per_day = {day: subjects.count(f"day {day}") for day in range(120)}
    assert len(subjects) == info["commits_sampled"] == 1000
    assert info["window_days"] == 90 and info["commits_in_window"] == 14_000
    assert info["history_covers_window"] is True
    assert all(per_day[day] == 0 for day in range(90, 120))
    assert all(6 <= per_day[day] <= 8 for day in range(1, 90))
    # 5,100 of the 14,000 commits landed on the newest day: its proportional share, no more.
    assert 360 <= per_day[0] <= 368
    assert (info["from"], info["to"]) == ("2026-03-03", "2026-05-31")


def test_quiet_history_falls_back_to_the_newest_commits():
    now = int(NOW.timestamp())
    subjects, info = sample_subjects(
        [(now - (200 + i) * 86400, f"commit {i}") for i in range(300)], now
    )

    assert subjects == [f"commit {i}" for i in range(200)]
    assert info["window_days"] is None and info["commits_in_window"] == 200
    assert "history_covers_window" not in info
    assert sample_subjects([], now) == (
        [],
        {"window_days": None, "commits_in_window": 0, "commits_sampled": 0},
    )


def _history(root: Path, name: str, dates: list[str]) -> Path:
    repo = root / name
    repo.mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    for index, date in enumerate(dates):
        _git(repo, "commit", "--allow-empty", "-m", f"fix: {name} {index}", date=date)
    return repo


def _window(root: Path, *paths: str, **kwargs: str) -> dict:
    return collect_delivery_insights(root, list(paths), now=NOW, **kwargs).subject_window


def test_history_cut_inside_the_window_is_reported_per_repository(tmp_path, monkeypatch):
    busy = [f"2026-05-{day:02d}T10:00:00+00:00" for day in range(1, 21)]
    _history(tmp_path, "busy", busy)
    _history(tmp_path, "old", ["2024-01-01T10:00:00+00:00", *busy[:3]])

    complete = _window(tmp_path, "busy", "old")
    assert complete["history_covers_window"] is True and complete["commits_in_window"] == 23
    for bounds, covered in (
        ({"since": "2026-05-05"}, False),
        ({"until": "2026-05-15"}, False),
        ({"since": "2020-01-01", "until": "2026-06-01"}, True),
    ):
        assert _window(tmp_path, "busy", **bounds)["history_covers_window"] is covered

    monkeypatch.setattr(delivery, "COMMIT_LIMIT", 15)
    # The old repository reaches past the window, but the busy one was still cut short.
    assert _window(tmp_path, "busy", "old")["history_covers_window"] is False


def test_shallow_clone_does_not_claim_to_cover_the_window(tmp_path):
    source = _history(
        tmp_path, "source", [f"2026-05-{day:02d}T10:00:00+00:00" for day in range(1, 21)]
    )
    _git(tmp_path, "clone", "--depth", "12", source.as_uri(), str(tmp_path / "shallow"))

    info = _window(tmp_path, "shallow")
    assert info["commits_in_window"] == 12 and info["history_covers_window"] is False
    assert info["from"] == "2026-05-09"


def test_activity_figures_record_the_dates_they_cover(tmp_path, monkeypatch):
    recent = [f"2026-05-{day:02d}T10:00:00+00:00" for day in range(1, 21)]
    _history(tmp_path, "busy", ["2024-01-01T10:00:00+00:00", *recent])

    def periods(**kwargs):
        report = collect_delivery_insights(tmp_path, ["busy"], now=NOW, **kwargs).report
        return report["activity_periods"]

    full = periods()
    assert set(full) == {
        "contributors",
        "active_accounts",
        "inactive_accounts",
        "history",
    }
    assert full["contributors"]["status"] == "completed"
    assert (full["contributors"]["from"], full["contributors"]["to"]) == (
        "2025-05-20",
        "2026-05-20",
    )
    assert full["history"] == {"from": "2024-01-01", "to": "2026-05-20"}
    assert periods(since="2026-05-10")["active_accounts"]["reason"] == "not_read"

    monkeypatch.setattr(delivery, "COMMIT_LIMIT", 15)
    cut = periods()["contributors"]
    assert cut["status"] == "partial" and cut["reason"] == "not_read"
    assert cut["from"] == "2026-05-06"


def test_file_change_counts_carry_their_own_repository_period(tmp_path):
    for name, date in (("a", "2024-03-01"), ("b", "2026-05-01")):
        root = _history(tmp_path, name, [])
        _commit(root, "core.py", "feat: start", f"{date}T10:00:00+00:00")
    stats = collect_delivery_insights(
        tmp_path, ["a", "b"], ["a/core.py", "b/core.py"], now=NOW
    ).file_stats

    assert stats["a/core.py"].period["to"] == "2024-03-01"
    assert stats["b/core.py"].period["to"] == "2026-05-01"


def test_work_mix_window_says_when_the_history_starts_inside_it(tmp_path):
    recent = [f"2026-05-{day:02d}T10:00:00+00:00" for day in range(1, 21)]
    _history(tmp_path, "young", recent)
    _history(tmp_path, "old", ["2024-01-01T10:00:00+00:00", *recent])

    assert _window(tmp_path, "young")["history_starts_in_window"] is True
    assert _window(tmp_path, "old")["history_starts_in_window"] is False


def test_unreadable_repository_marks_the_period_partial_but_an_empty_one_does_not(tmp_path):
    dates = ["2024-01-01T10:00:00+00:00"]
    dates += [f"2026-05-{day:02d}T10:00:00+00:00" for day in range(1, 21)]
    _history(tmp_path, "good", dates)
    _history(tmp_path, "empty", [])
    broken = _history(tmp_path, "broken", dates)
    head = subprocess.run(
        ["git", "-C", str(broken), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    stored = broken / ".git/objects" / head[:2] / head[2:]
    stored.chmod(0o644)  # Git writes objects read-only, and Windows will not delete those.
    stored.unlink()
    bad_ref = _history(tmp_path, "bad-ref", dates)
    (bad_ref / ".git/refs/heads/main").write_text("garbage\n")
    refused = _history(tmp_path, "refused", dates)
    (refused / ".git/config").write_text("[core\n")

    def result(*paths):
        collection = collect_delivery_insights(tmp_path, list(paths), now=NOW)
        period = collection.report["activity_periods"]["contributors"]
        return period["status"], collection.subject_window["history_covers_window"]

    assert result("good", "empty") == ("completed", True)
    for unreadable in ("broken", "bad-ref", "refused"):
        assert result("good", unreadable) == ("partial", False), unreadable


@pytest.mark.parametrize(
    ("dates", "share"),
    [
        # One day apart, but on either side of a week boundary: two active weeks of two.
        (["2026-05-27T10:00:00+00:00", "2026-05-28T10:00:00+00:00"], 1.0),
        # A commit every day for 20 days touches every week its span covers.
        ([f"2026-05-{day:02d}T10:00:00+00:00" for day in range(1, 21)], 1.0),
        # The first and last weeks are active, the two between them are not.
        (["2026-04-30T10:00:00+00:00", "2026-05-27T10:00:00+00:00"], 0.5),
    ],
)
def test_active_week_share_never_exceeds_one(tmp_path, dates, share):
    # A real scan reported 1.0526 (#172): active weeks were counted on
    # a fixed week grid, but the span was measured from the first commit.
    _history(tmp_path, "weeks", dates)
    report = collect_delivery_insights(tmp_path, ["weeks"], now=NOW).report
    assert report["aggregate"]["cadence"]["active_week_share"] == share
