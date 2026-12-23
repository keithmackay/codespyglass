"""What share of default-branch changes arrived through a merged pull request.

Figures about merged pull requests say nothing about changes pushed straight to the default
branch. The first-parent commits come from the scanned checkout (local `git log`, no network);
the merge commits come from the pull requests already read. Commit ids are compared in memory
and never stored.
"""

from __future__ import annotations

import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from codespyglass.git_stream import git_command, git_environment

_TIMEOUT_SECONDS = 30
# GitHub writes all commits of one rebase merge together, up to and including the merge commit.
_REBASE_SECONDS = 30
# Below this share of merged pull requests found on the branch, the checkout and GitHub do not
# describe the same history, and a low share would be an artefact.
_MIN_LOCATED = 0.9


@dataclass(frozen=True)
class MainlineCommit:
    sha: str
    parents: int
    committed: int


def _git(root: Path, *args: str) -> str | None:
    try:
        done = subprocess.run(
            git_command(root, args),
            capture_output=True,
            env=git_environment(),
            timeout=_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout.decode("utf-8", errors="replace") if done.returncode == 0 else None


def read_mainline(root: Path, branch: str, since: datetime) -> list[MainlineCommit] | str:
    """The branch's first-parent commits since `since`, newest first, or why they are unknown."""
    for ref in (f"refs/remotes/origin/{branch}", f"refs/heads/{branch}"):
        if _git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}") is not None:
            break
    else:
        return "the default branch is not in the scanned checkout"
    output = _git(
        root,
        "log",
        "--first-parent",
        f"--since={int(since.timestamp())}",
        "--format=%H %ct %P",
        ref,
    )
    if output is None:
        return "the default branch's history could not be read"
    commits = []
    for line in output.splitlines():
        sha, committed, *parents = line.split()
        commits.append(MainlineCommit(sha, len(parents), int(committed)))
    shallow = (_git(root, "rev-parse", "--is-shallow-repository") or "").strip() != "false"
    if shallow and (not commits or not commits[-1].parents):
        return "the checkout is shallow and does not reach the start of the window"
    if not commits:
        return "the checkout has no default-branch commit in the window"
    return commits


def _rebased(commits: Sequence[MainlineCommit], start: int, count: int, merges: set[str]) -> int:
    """How many commits before `commits[start]` a rebase merge of `count` commits wrote."""
    found = 0
    for commit in commits[start + 1 : start + count]:
        close = abs(commits[start].committed - commit.committed) <= _REBASE_SECONDS
        if commit.parents != 1 or commit.sha in merges or not close:
            break
        found += 1
    return found


def summarize_change_path(
    commits: Sequence[MainlineCommit], pulls: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    """Mainline commits that a merged pull request put there.

    `pulls` are those merged into the branch that the local history should hold. A merge
    commit or squash is one commit; a rebase merge is the run of commits written with it.
    """
    position = {commit.sha: index for index, commit in enumerate(commits)}
    merged: dict[int, int] = {}
    for pull in pulls:
        merge = pull.get("mergeCommit")
        index = position.get(str(merge.get("oid"))) if isinstance(merge, Mapping) else None
        if index is not None:
            block = pull.get("commits")
            total = block.get("totalCount") if isinstance(block, Mapping) else None
            merged[index] = total if isinstance(total, int) else 1
    if pulls and len(merged) < _MIN_LOCATED * len(pulls):
        return _unavailable("too few merged pull requests were found in the checkout's history")
    merges = {commits[index].sha for index in merged}
    through = len(merged) + sum(
        _rebased(commits, index, count, merges)
        for index, count in merged.items()
        if commits[index].parents == 1
    )
    return {
        "status": "measured",
        "mainline_commits": len(commits),
        "through_pull_requests": through,
        "share": round(through / len(commits), 4),
    }


def _unavailable(reason: str) -> dict[str, Any]:
    return {"status": "unavailable", "reason": reason}


def measure_change_path(
    checkout: Path | None,
    branch: str,
    pulls: Sequence[Mapping[str, Any]],
    since: datetime,
    cut: bool,
) -> dict[str, Any]:
    """The share for one repository; unavailable whenever it could be understated."""
    if checkout is None:
        return _unavailable("no checkout was scanned")
    if cut:
        return _unavailable("not every merged pull request in the window was read")
    commits = read_mainline(checkout, branch, since)
    if isinstance(commits, str):
        return _unavailable(commits)
    newest = max(commit.committed for commit in commits)
    known = {commit.sha for commit in commits}
    landed = [
        pull
        for pull in pulls
        if pull.get("baseRefName") == branch
        and isinstance(pull.get("mergedAt"), str)
        # GitHub's merge time is a moment after the commit's, so the newest one is found by id.
        and (
            (pull.get("mergeCommit") or {}).get("oid") in known
            or datetime.fromisoformat(pull["mergedAt"]).timestamp() <= newest
        )
    ]
    return summarize_change_path(commits, landed)
