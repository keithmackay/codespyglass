"""Change coupling and commit hotspots from bounded local Git history.

Reads only which paths each commit changed (``git log --raw``, which compares tree
entries and so also works in a blob-free partial clone), under the same commit cap,
timeout and ``--since``/``--until`` window as the git-history analyzer. No commit
message, author or file content is read or kept: the result is paths and counts.
"""

from __future__ import annotations

import subprocess
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import combinations
from pathlib import Path, PurePosixPath

from codespyglass.analyzers.git_history import (
    HISTORY_COMMIT_LIMIT,
    HISTORY_TIMEOUT_SECONDS,
    _git,
)
from codespyglass.git_partial_clone import RAW_CHANGE_ARGS, parse_raw_line

# A commit that changes more tracked source files than this is a sweep (mass rename,
# formatting, licence header) and says nothing about which files belong together.
MASS_COMMIT_FILES = 30
# A cross-module pair counts as coupled when the two files changed together in at least
# this many commits, and in at least half the commits of the less-changed file.
COUPLING_SUPPORT = 5
COUPLING_CONFIDENCE = 0.5
# Fewer commits or changed files than this is too little history to judge.
MIN_COMMITS = 10
MIN_FILES = 10
HOTSPOT_FILE_SHARE = 0.01
# Directories that hold modules rather than being one: src/<module>/..., packages/<module>/...
CONTAINER_DIRECTORIES = frozenset(
    {"src", "lib", "libs", "app", "apps", "packages", "pkg", "internal", "cmd", "crates",
     "services", "modules", "components", "projects"}
)  # fmt: skip
_COMMIT_MARK = "\x1e"


@dataclass
class ChangeHistory:
    """Per-commit sets of changed source paths, or the reason none could be read."""

    commits: list[frozenset[str]] = field(default_factory=list)
    reason: str | None = None
    shallow: bool = False
    capped: bool = False
    mass_commits: int = 0


def module_of(path: str) -> str:
    parts = PurePosixPath(path).parts[:-1]
    if not parts:
        return "(root)"
    if parts[0].casefold() in CONTAINER_DIRECTORIES and len(parts) > 1:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def read_change_history(
    root: Path, tracked: Iterable[str], since: str | None = None, until: str | None = None
) -> ChangeHistory:
    """Read which of ``tracked`` each commit in the window changed."""
    wanted = set(tracked)
    window = [f"--since={since}T00:00:00Z"] if since else []
    if until:
        window.append(f"--until={until}T23:59:59Z")
    try:
        check = _git(root, "rev-parse", "--is-inside-work-tree")
        if check.returncode or check.stdout.strip() != "true":
            return ChangeHistory(reason="The scan root is not a Git work tree; no history.")
        history = _git(
            root,
            "-c",
            "core.quotePath=false",
            "log",
            *window,
            f"--max-count={HISTORY_COMMIT_LIMIT}",
            "--no-merges",
            "--relative",
            "--format=%x1e",
            *RAW_CHANGE_ARGS,
            timeout=HISTORY_TIMEOUT_SECONDS,
        )
        shallow = _git(root, "rev-parse", "--is-shallow-repository")
    except OSError:
        return ChangeHistory(reason="Git could not be started, so local history was not read.")
    except subprocess.TimeoutExpired:
        return ChangeHistory(
            reason=f"Reading Git history timed out after {int(HISTORY_TIMEOUT_SECONDS)} s."
        )
    if history.returncode:
        return ChangeHistory(
            reason=f"git log exited with status {history.returncode}; history was not read."
        )
    result = ChangeHistory(shallow=shallow.returncode == 0 and shallow.stdout.strip() == "true")
    read = 0
    current: set[str] | None = None

    def close() -> None:
        if current is None:
            return
        if len(current) > MASS_COMMIT_FILES:
            result.mass_commits += 1
        elif current:
            result.commits.append(frozenset(current))

    # Not splitlines(): it also splits on the \x1e commit mark.
    for line in history.stdout.split("\n"):
        if line == _COMMIT_MARK:
            close()
            current = set()
            read += 1
            continue
        if current is not None:
            parsed = parse_raw_line(line)
            if parsed is not None and parsed[1] in wanted:
                current.add(parsed[1])
    close()
    result.capped = read >= HISTORY_COMMIT_LIMIT
    return result


@dataclass
class CouplingSummary:
    commits: int
    files: int
    hotspots: list[tuple[str, int]]
    hotspot_share: float
    pairs: list[tuple[str, str, int]]


def summarize(history: ChangeHistory) -> CouplingSummary:
    changes: Counter[str] = Counter()
    together: Counter[tuple[str, str]] = Counter()
    for commit in history.commits:
        changes.update(commit)
        for left, right in combinations(sorted(commit), 2):
            if module_of(left) != module_of(right):
                together[(left, right)] += 1
    ranked = sorted(changes.items(), key=lambda pair: (-pair[1], pair[0]))
    top = max(1, round(len(ranked) * HOTSPOT_FILE_SHARE))
    hotspots = ranked[:top]
    hot = {path for path, _ in hotspots}
    touching = sum(1 for commit in history.commits if commit & hot)
    pairs = sorted(
        (
            (left, right, count)
            for (left, right), count in together.items()
            if count >= COUPLING_SUPPORT
            and count >= COUPLING_CONFIDENCE * min(changes[left], changes[right])
        ),
        key=lambda row: (-row[2], row[0], row[1]),
    )
    commits = len(history.commits)
    return CouplingSummary(
        commits=commits,
        files=len(ranked),
        hotspots=hotspots,
        hotspot_share=touching / commits if commits else 0.0,
        pairs=pairs,
    )
