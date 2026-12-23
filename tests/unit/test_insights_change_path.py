"""Share of default-branch changes that arrive through a merged pull request."""

import subprocess
from datetime import UTC, datetime, timedelta

import pytest

from codespyglass.insights.brief_pipelines import change_path_text
from codespyglass.insights.change_path import (
    MainlineCommit,
    measure_change_path,
    summarize_change_path,
)
from codespyglass.insights.thresholds import default_thresholds

NOW = datetime(2026, 12, 17, 12, tzinfo=UTC)
SINCE = NOW - timedelta(days=90)


def _git(root, *args, at=None):
    stamp = (at or NOW).isoformat()
    result = subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=A", "-c", "user.email=a@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        check=True, capture_output=True, text=True,
        env={"PATH": __import__("os").environ["PATH"], "HOME": str(root),
             "GIT_AUTHOR_DATE": stamp, "GIT_COMMITTER_DATE": stamp},
    )  # fmt: skip
    return result.stdout.strip()


def _commit(root, days_ago):
    _git(root, "commit", "-q", "--allow-empty", "-m", "c", at=NOW - timedelta(days=days_ago))
    return _git(root, "rev-parse", "HEAD")


def _pull(oid, days_ago, commits=1, base="main"):
    merged = (NOW - timedelta(days=days_ago)).isoformat().replace("+00:00", "Z")
    return {"mergeCommit": {"oid": oid}, "mergedAt": merged, "baseRefName": base,
            "commits": {"totalCount": commits}}  # fmt: skip


@pytest.fixture
def repo(tmp_path):
    _git(tmp_path, "init", "-q", "-b", "main")
    _commit(tmp_path, 200)  # outside the window
    return tmp_path


def test_direct_pushes_squashes_and_merge_commits(repo):
    for day in range(50, 42, -1):
        _commit(repo, day)
    squash = _commit(repo, 40)
    _git(repo, "switch", "-q", "-c", "side")
    for _ in range(3):  # side-branch commits are not first-parent commits
        _commit(repo, 30)
    _git(repo, "switch", "-q", "main")
    _git(repo, "merge", "-q", "--no-ff", "side", "-m", "m", at=NOW - timedelta(days=20))
    merge = _git(repo, "rev-parse", "HEAD")
    pulls = [_pull(squash, 40, 5), _pull(merge, 20, 3), _pull("f" * 40, 10, base="develop"),
             _pull("e" * 40, 1)]  # fmt: skip  # merged after the checkout was last updated
    assert measure_change_path(repo, "main", pulls, SINCE, False) == {
        "status": "measured", "mainline_commits": 10, "through_pull_requests": 2, "share": 0.2,
    }  # fmt: skip


def test_the_newest_merge_counts_though_github_dates_it_after_its_commit(repo):
    sha = _commit(repo, 5)
    found = measure_change_path(repo, "main", [_pull(sha, 4.99)], SINCE, False)
    assert (found["through_pull_requests"], found["mainline_commits"]) == (1, 1)


def test_rebase_merges_count_all_their_commits_and_stop_at_direct_pushes():
    day = 86400
    commits = [
        MainlineCommit("r3", 1, 10 * day + 2),
        MainlineCommit("r2", 1, 10 * day + 1),
        MainlineCommit("r1", 1, 10 * day),
        MainlineCommit("direct", 1, 9 * day),
        MainlineCommit("squash", 1, 8 * day),
        MainlineCommit("direct2", 1, 7 * day),
    ]
    found = summarize_change_path(commits, [_pull("r3", 1, 3), _pull("squash", 2, 4)])
    assert (found["through_pull_requests"], found["mainline_commits"]) == (4, 6)


def test_an_understated_share_is_unavailable_never_low(repo, tmp_path_factory):
    sha = _commit(repo, 5)
    assert measure_change_path(None, "main", [], SINCE, False)["status"] == "unavailable"
    assert measure_change_path(repo, "main", [], SINCE, True)["status"] == "unavailable"
    assert measure_change_path(repo, "trunk", [], SINCE, False)["status"] == "unavailable"
    foreign = measure_change_path(repo, "main", [_pull("f" * 40, 6)], SINCE, False)
    assert foreign["status"] == "unavailable" and "too few" in foreign["reason"]
    clone = tmp_path_factory.mktemp("shallow") / "c"
    subprocess.run(["git", "clone", "-q", "--depth=1", repo.as_uri(), str(clone)], check=True)
    shallow = measure_change_path(clone, "main", [_pull(sha, 5)], SINCE, False)
    assert shallow["status"] == "unavailable" and "shallow" in shallow["reason"]
    assert sha not in str(measure_change_path(repo, "main", [_pull(sha, 5)], SINCE, False))


def _hosted(through, total, gates):
    path = {"status": "measured", "mainline_commits": total, "through_pull_requests": through,
            "share": through / total, "window_days": 90}  # fmt: skip
    return {"repositories": [{
        "provider": "github", "path": ".", "local": {"source_files": 5},
        "pipeline_evidence": {"status": "completed", "has_content": True,
                              "pr_checks": {"change_path": path}, "merge_gates": gates},
    }]}  # fmt: skip


def test_signal_text_calls_a_low_share_a_minority_path_with_the_protection_facts():
    t = default_thresholds()
    gates = {"build": True, "reviewers": False, "admins_enforced": False}
    text = change_path_text(_hosted(36, 4210, gates), t)
    assert "36 of 4,210 first-parent commits" in text and "minority path" in text
    assert "requires checks in 1 and reviewers in 0 of 1 repositories" in text
    assert "administrators can bypass it in 1 of the 1" in text
    common = change_path_text(_hosted(90, 100, gates), t)
    assert "90 of 100" in common and "minority" not in common
    assert change_path_text(None, t) == ""
