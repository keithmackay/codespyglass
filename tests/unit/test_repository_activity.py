import json
import os
import subprocess
from dataclasses import asdict
from pathlib import Path

import pytest

from codespyglass.repository_activity import _git, _GitResult, collect_repository_activity


def _repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Private Example"], check=True)
    subprocess.run(
        ["git", "-C", str(path), "config", "user.email", "private@example.invalid"], check=True
    )


def _commit(path: Path, number: int, date: str = "2025-06-01T12:00:00+00:00") -> None:
    (path / f"file-{number}.py").write_text(f"x = {number}\n")
    subprocess.run(["git", "-C", str(path), "add", f"file-{number}.py"], check=True)
    environment = os.environ | {"GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
    subprocess.run(
        ["git", "-C", str(path), "commit", "-qm", "fixture change"], check=True, env=environment
    )


def test_two_nested_repositories_report_separately_without_identities(tmp_path):
    first, second = tmp_path / "app-a", tmp_path / "nested" / "app-b"
    for repo in (first, second):
        _repo(repo)
    _commit(first, 1)
    _commit(first, 2, "2026-01-01T12:00:00+00:00")
    _commit(second, 1)

    report = collect_repository_activity(tmp_path, ["app-a", "nested/app-b"])

    assert report.display_mode == "separate"
    assert report.status == "completed"
    assert report.aggregate is None
    assert [record.path for record in report.repositories] == ["app-a", "nested/app-b"]
    assert [record.commits for record in report.repositories] == [2, 1]
    assert [record.file_change_entries for record in report.repositories] == [2, 1]
    assert report.repositories[0].author_accounts == 1
    assert report.repositories[0].top_author_share == 1
    assert [row.year for row in report.repositories[0].years] == [2025, 2026]
    rendered = json.dumps(asdict(report))
    assert "Private Example" not in rendered
    assert "private@example.invalid" not in rendered
    assert str(tmp_path) not in rendered
    assert "author_key" not in rendered


def test_aggregate_keeps_repository_details_but_never_sums_author_accounts(tmp_path):
    for name in ("first", "second"):
        _repo(tmp_path / name)
        _commit(tmp_path / name, 1)
    report = collect_repository_activity(tmp_path, ["second", "first"], mode="aggregate")

    aggregate = report.aggregate
    assert aggregate is not None
    assert aggregate.status == "completed"
    assert aggregate.repositories_total == aggregate.repositories_measured == 2
    assert aggregate.commit_records == 2
    assert aggregate.file_change_entries == 2
    assert aggregate.unique_author_accounts is None
    assert aggregate.years[0].commit_records == 2
    assert aggregate.years[0].repositories_with_commits == 2
    assert aggregate.years[0].unique_author_accounts is None
    assert "not a globally distinct commit count" in aggregate.basis
    assert len(report.repositories) == 2


def test_cloned_history_is_explicitly_counted_as_repository_commit_records(tmp_path):
    origin = tmp_path / "original"
    _repo(origin)
    _commit(origin, 1)
    subprocess.run(["git", "clone", "-q", str(origin), str(tmp_path / "copy")], check=True)
    report = collect_repository_activity(tmp_path, ["original", "copy"], mode="aggregate")
    assert report.aggregate is not None
    assert report.aggregate.commit_records == 2
    assert "Shared commits" in report.aggregate.basis


def test_root_is_collected_once_and_nonrepo_subfolder_cannot_inherit_parent_history(tmp_path):
    _repo(tmp_path)
    _commit(tmp_path, 1)
    (tmp_path / "subfolder").mkdir()
    report = collect_repository_activity(tmp_path, [".", tmp_path, "subfolder"])
    assert len(report.repositories) == 2
    root, child = report.repositories
    assert root.path == "." and root.commits == 1
    assert child.status == "skipped" and child.commits is None
    assert "exact folder" in child.reason


def test_no_repositories_is_unknown_not_a_zero_activity_result(tmp_path):
    report = collect_repository_activity(tmp_path, [], mode="aggregate")
    assert report.status == "skipped"
    assert report.repositories == []
    assert report.aggregate is not None
    assert report.aggregate.commit_records is None
    assert report.aggregate.file_change_entries is None


def test_empty_repository_and_empty_date_window_are_measured_zeroes(tmp_path):
    _repo(tmp_path)
    empty = collect_repository_activity(tmp_path, ["."]).repositories[0]
    assert empty.status == "completed"
    assert empty.commits == empty.author_accounts == empty.file_change_entries == 0
    assert empty.first_commit_at is None
    _commit(tmp_path, 1)
    window = collect_repository_activity(tmp_path, ["."], since="2026-01-01").repositories[0]
    assert window.status == "completed" and window.commits == 0


def test_utc_inclusive_date_window_and_years(tmp_path):
    _repo(tmp_path)
    _commit(tmp_path, 1, "2023-01-01T00:30:00+01:00")
    _commit(tmp_path, 2, "2023-12-31T23:59:59+00:00")
    _commit(tmp_path, 3, "2024-01-01T00:00:00+00:00")
    report = collect_repository_activity(tmp_path, ["."], since="2023-01-01", until="2023-12-31")
    record = report.repositories[0]
    assert record.commits == 1
    assert record.years[0].year == 2023
    assert record.first_commit_at == record.last_commit_at == "2023-12-31T23:59:59Z"
    assert report.since == "2023-01-01" and report.until == "2023-12-31"


def test_shallow_history_and_commit_cap_remain_partial(tmp_path):
    origin = tmp_path / "original"
    _repo(origin)
    for i in range(3):
        _commit(origin, i)
    subprocess.run(
        ["git", "clone", "-q", "--depth=1", origin.as_uri(), str(tmp_path / "shallow")], check=True
    )
    report = collect_repository_activity(
        tmp_path, ["original", "shallow"], commit_limit=2, mode="aggregate"
    )
    assert report.status == "partial"
    original, shallow = report.repositories
    assert original.commits == 2 and original.commit_limit_reached
    assert "observed sample" in original.reason
    assert shallow.commits == 1 and shallow.shallow
    assert "shallow" in shallow.reason
    assert report.aggregate is not None and report.aggregate.commit_records == 3


def test_one_failed_repository_does_not_erase_others_or_fabricate_zeroes(tmp_path, monkeypatch):
    from codespyglass import repository_activity as module

    first, second = tmp_path / "a", tmp_path / "b"
    for repo in (first, second):
        _repo(repo)
        _commit(repo, 1)
    original = module._git

    def fail_one(root, *args, **kwargs):
        if root.name == "b":
            return _GitResult(None, reason="Git history collection timed out.")
        return original(root, *args, **kwargs)

    monkeypatch.setattr(module, "_git", fail_one)
    report = collect_repository_activity(tmp_path, ["a", "b"], mode="aggregate")
    assert report.status == "partial"
    assert report.repositories[1].commits is None
    assert "timed out" in report.repositories[1].reason
    assert report.aggregate is not None
    assert report.aggregate.repositories_measured == 1
    assert report.aggregate.commit_records == 1


def test_repository_limit_keeps_unreviewed_repositories_visible(tmp_path):
    for name in ("one", "two"):
        _repo(tmp_path / name)
        _commit(tmp_path / name, 1)
    report = collect_repository_activity(tmp_path, ["one", "two"], max_repositories=1)
    assert report.status == "partial"
    assert report.repositories[0].commits == 1
    assert report.repositories[1].commits is None
    assert "limit" in report.repositories[1].reason
    assert any("not reviewed" in reason for reason in report.limitations)
    assert not any("only in part" in reason for reason in report.limitations)


def test_commit_limit_says_the_repository_was_reviewed_in_part(tmp_path):
    _repo(tmp_path / "one")
    for i in range(3):
        _commit(tmp_path / "one", i)
    report = collect_repository_activity(tmp_path, ["one"], commit_limit=2)
    assert report.repositories[0].commits == 2
    assert any("reviewed only in part" in reason for reason in report.limitations)
    assert not any("not reviewed" in reason for reason in report.limitations)


def test_paths_cannot_escape_or_follow_symlinks(tmp_path):
    root, external = tmp_path / "scan", tmp_path / "external"
    root.mkdir()
    _repo(external)
    _commit(external, 1)
    (root / "linked").symlink_to(external, target_is_directory=True)
    report = collect_repository_activity(root, ["../external", external, "linked"])
    assert all(record.commits is None for record in report.repositories)
    assert all(record.status == "skipped" for record in report.repositories)
    assert str(external) not in json.dumps(asdict(report))


def test_worktree_git_file_is_supported(tmp_path):
    origin = tmp_path / "original"
    _repo(origin)
    _commit(origin, 1)
    subprocess.run(
        [
            "git",
            "-C",
            str(origin),
            "worktree",
            "add",
            "-q",
            "-b",
            "fixture-worktree",
            str(tmp_path / "worktree"),
        ],
        check=True,
    )
    assert (tmp_path / "worktree" / ".git").is_file()
    report = collect_repository_activity(tmp_path, ["worktree"])
    assert report.status == "completed"
    assert report.repositories[0].commits == 1


def test_shell_git_repository_overrides_cannot_redirect_activity(tmp_path, monkeypatch):
    selected, unrelated = tmp_path / "selected", tmp_path / "unrelated"
    for path in (selected, unrelated):
        _repo(path)
        _commit(path, 1)
    _commit(unrelated, 2)
    monkeypatch.setenv("GIT_DIR", str(unrelated / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(unrelated))
    report = collect_repository_activity(tmp_path, ["selected"])
    assert report.status == "completed"
    assert report.repositories[0].commits == 1


def test_git_output_limit_and_time_budget_are_explicit(tmp_path, monkeypatch):
    from codespyglass import repository_activity as module

    _repo(tmp_path)
    _commit(tmp_path, 1)
    output = _git(tmp_path, "log", "--format=%H", timeout=20, max_output_bytes=4)
    assert output.returncode is None and "output exceeded" in output.reason
    ticks = iter([100.0, 101.0])
    with monkeypatch.context() as clock:
        clock.setattr(module.time, "monotonic", lambda: next(ticks))
        report = collect_repository_activity(tmp_path, ["."], max_total_seconds=1.0)
    assert report.status == "partial"
    assert report.repositories[0].status == "skipped"
    assert report.repositories[0].commits is None
    assert "limit" in report.repositories[0].reason


@pytest.mark.parametrize(
    "kwargs",
    [
        {"mode": "other"},
        {"commit_limit": 0},
        {"max_repositories": -1},
        {"max_output_bytes": True},
        {"max_total_seconds": 0},
        {"since": "2025-99-01"},
        {"since": "2025-01-02", "until": "2025-01-01"},
    ],
)
def test_invalid_collection_options_are_rejected(tmp_path, kwargs):
    with pytest.raises(ValueError):
        collect_repository_activity(tmp_path, [], **kwargs)
