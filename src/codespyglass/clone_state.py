"""Shallow and partial clones, detected before a scan starts.

A shallow clone lacks the older commits and a partial clone lacks some file contents. Both are
read from local Git state only: nothing here fetches, and the messages carry no commit, author
or remote data, only repository paths relative to the scan root.
"""

from __future__ import annotations

import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from codespyglass.git_partial_clone import is_partial_clone
from codespyglass.git_stream import git_environment

GIT_TIMEOUT_SECONDS = 10
TOTAL_SECONDS = 30  # for all repositories; the history readers still report each one's state
MAX_NAMED = 3
SHALLOW_FIX = "Run git fetch --unshallow, then scan again."
PARTIAL_FIX = "Run git fetch --refetch or use a full clone, then scan again."


@dataclass(frozen=True)
class CloneState:
    path: str
    shallow: bool = False
    partial: bool = False


def _state(root: Path, path: str) -> CloneState:
    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(root / path), *args],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=GIT_TIMEOUT_SECONDS,
            env=git_environment(),
        )

    try:
        shallow = run("rev-parse", "--is-shallow-repository")
        return CloneState(
            path,
            shallow.returncode == 0 and shallow.stdout.strip() == "true",
            is_partial_clone(run),
        )
    except (OSError, subprocess.SubprocessError):
        return CloneState(path)  # the history readers report an unreadable repository


def detect_clone_states(root: Path, paths: Sequence[str]) -> list[CloneState]:
    """The repositories among `paths` that are shallow or partial clones."""
    deadline = time.monotonic() + TOTAL_SECONDS
    found = []
    for path in paths:
        if time.monotonic() >= deadline:
            break
        state = _state(root, path)
        if state.shallow or state.partial:
            found.append(state)
    return found


def _subject(states: Sequence[CloneState], kind: str) -> str:
    if [state.path for state in states] == ["."]:
        return f"This repository is a {kind} clone"
    named = ", ".join(state.path for state in states[:MAX_NAMED])
    more = f" and {len(states) - MAX_NAMED} more" if len(states) > MAX_NAMED else ""
    if len(states) == 1:
        return f"1 repository is a {kind} clone ({named})"
    return f"{len(states)} repositories are {kind} clones ({named}{more})"


def clone_notices(states: Sequence[CloneState]) -> list[str]:
    """What the reader must know up front: the clone kind and the sections it limits."""
    notices = []
    if shallow := [state for state in states if state.shallow]:
        notices.append(
            f"{_subject(shallow, 'shallow')}: older commits are missing. Contributors, working "
            "rhythm, commit size, change hotspots, recent work and the secret-history check "
            f"cover only the commits present. {SHALLOW_FIX}"
        )
    if partial := [state for state in states if state.partial]:
        notices.append(
            f"{_subject(partial, 'partial')}: file contents of older commits may be missing, and "
            "CodeSpyglass never fetches them. Lines changed, commit size and the secret-history "
            f"check are unavailable where they are missing. {PARTIAL_FIX}"
        )
    return notices
