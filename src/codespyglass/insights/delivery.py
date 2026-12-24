"""Working-practice signals inferred from read-only local Git history.

Everything here is aggregate: author identities are used only in memory to
count distinct accounts and concentration, and are never written to output.
Branch names, tag names and commit subjects are not retained either.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import combinations, pairwise
from pathlib import Path
from statistics import median
from typing import Any

from codespyglass.developer_report import _AI_COAUTHOR_EMAILS
from codespyglass.file_classification import TEST_PATH, is_test_path, is_test_source_path
from codespyglass.git_history_bounds import commit_limit_reason, stopped_reason
from codespyglass.git_partial_clone import (
    PARTIAL_CLONE_REASON,
    is_partial_clone,
    parse_raw_line,
    raw_fallback_args,
    unreadable_reason,
)
from codespyglass.git_stream import GitLogStream, StreamOutcome, stream_notes
from codespyglass.insights.ai_delivery import is_agent_rule_path
from codespyglass.insights.thresholds import Thresholds, default_thresholds
from codespyglass.repository_activity import _git, _GitResult

CONTRACT_VERSION = "1.0"
COMMIT_LIMIT = 20_000
GIT_TIMEOUT_SECONDS = 120.0
# History is streamed and bounded by COMMIT_LIMIT and time, never by output size. Each
# kept commit holds at most this many changed-file entries, which bounds memory.
MAX_FILE_ENTRIES_PER_COMMIT = 10_000
MAX_REF_BYTES = 4 * 1024 * 1024
MAX_COUPLING_FILES_PER_COMMIT = 25
MAX_COUPLING_PAIRS = 400_000
# Subjects offered to the opt-in model classifier: an even sample of this many days.
WORK_SAMPLE_DAYS = 90
WORK_SAMPLE_SIZE = 1000
# With fewer commits than the minimum in that period, the newest ones are used instead.
WORK_SAMPLE_FALLBACK = 200
WORK_SAMPLE_MINIMUM = 10

_LOG_FORMAT = (
    "%x1e%H%x1f%P%x1f%aI%x1f%ct%x1f%ae%x1f%s%x1f"
    "%(trailers:key=Co-authored-by,valueonly=true,separator=%x1d)"
)
_CONVENTIONAL = re.compile(
    r"^(feat|feature|fix|bugfix|hotfix|chore|docs?|tests?|refactor|perf|ci|build|style|revert)"
    r"(\([^)]{0,60}\))?!?:",
    re.IGNORECASE,
)
_PR_REFERENCE = re.compile(r"\(#\d+\)\s*$|^Merged PR \d+|^Merge pull request #\d+", re.IGNORECASE)
_ISSUE_REFERENCE = re.compile(r"#\d+|\b[A-Z][A-Z0-9]{1,9}-\d+\b|\bAB#\d+")
# A merge of a branch named after an issue number (a leading year is a date, not an issue).
_ISSUE_BRANCH = re.compile(
    r"^Merge\b.*[/' ](?:issue[-_/]?\d+"
    r"|(?:fix|feat|feature|bug|bugfix|hotfix|chore|docs|refactor|enhancement|task)"
    r"/(?:issue[-_/]?)?(?!20\d\d[-_/])\d+(?:[-_/']|\s|$))",
    re.IGNORECASE,
)
# Main-branch subjects written by a merge queue or train, or merging an agent's branch.
_AGENT_MERGE = re.compile(
    r"^merge[- ](?:queue|train)\b|gh-readonly-queue/"
    r"|^Merge\b.*[/' ](?:agent|claude|codex|copilot|cursor|devin)/",
    re.IGNORECASE,
)
# `_ISSUE_REFERENCE` without standards and algorithms that share the tracker-key shape.
_TRACE_REFERENCE = re.compile(
    r"#\d+|\b(?!(?:UTF|SHA|ISO|RFC|CVE|CWE|MD|AES|RSA|HTTP|TLS|ES|GPT|PEP|EC)-)"
    r"[A-Z][A-Z0-9]{1,9}-\d+\b"
)
_DEPENDENCY_BOT = re.compile(r"dependabot|renovate", re.IGNORECASE)
_DOCUMENT_PATH = re.compile(r"(^|/)docs?/|\.(md|mdx|rst|adoc)$", re.IGNORECASE)
_TEST_PATH = TEST_PATH
_CODE_SUFFIXES = frozenset(
    {
        ".py",
        ".rs",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".java",
        ".kt",
        ".cs",
        ".go",
        ".rb",
        ".php",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".hpp",
        ".scala",
        ".swift",
        ".sh",
        ".ps1",
        ".sql",
        ".vue",
        ".svelte",
    }
)
_KEYWORD_TYPES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("revert", re.compile(r"^revert\b", re.IGNORECASE)),
    ("fix", re.compile(r"\b(fix(es|ed)?|bug|hotfix|patch|regression|crash)\b", re.IGNORECASE)),
    ("test", re.compile(r"\btests?\b|\bcoverage\b", re.IGNORECASE)),
    ("docs", re.compile(r"\b(docs?|readme|documentation|changelog)\b", re.IGNORECASE)),
    ("refactor", re.compile(r"\b(refactor|cleanup|clean up|rename|simplify)\b", re.IGNORECASE)),
    ("chore", re.compile(r"\b(bump|upgrade|deps|dependenc|merge|release|ci|lint)", re.IGNORECASE)),
    ("feature", re.compile(r"\b(add(s|ed)?|implement|feature|support|introduce)", re.IGNORECASE)),
)
_TYPE_ALIASES = {
    "feat": "feature",
    "bugfix": "fix",
    "hotfix": "fix",
    "doc": "docs",
    "tests": "test",
    "perf": "refactor",
    "ci": "chore",
    "build": "chore",
    "style": "chore",
}


@dataclass
class _Commit:
    sha: str
    parents: tuple[str, ...]
    authored: datetime
    committed: int
    author: str
    subject: str
    ai_coauthored: bool
    files: list[tuple[str, int]] = field(default_factory=list)
    # Added and deleted lines per file (None for binary) and the paths this commit created,
    # for the work-mix estimate.
    numstat: list[tuple[str, int | None, int | None]] = field(default_factory=list)
    created: set[str] = field(default_factory=set)
    # False when the changed paths came from a partial clone without file contents:
    # the per-file line counts above are then placeholders, never measurements.
    lines_measured: bool = True


@dataclass
class FileStat:
    """In-memory change statistics for one current source file."""

    commits: int = 0
    recent_commits: int = 0
    lines: int = 0
    last_change: int = 0
    author_lines: Counter[str] = field(default_factory=Counter)
    # Dates recent_commits covers in this file's repository.
    period: dict[str, Any] | None = None


@dataclass
class DeliveryCollection:
    report: dict[str, Any]
    file_stats: dict[str, FileStat] = field(default_factory=dict, repr=False)
    # Kept in memory for the opt-in model classifier only; never written to reports.
    recent_subjects: list[str] = field(default_factory=list, repr=False)
    # Dates and counts describing how recent_subjects was chosen; holds no subject text.
    subject_window: dict[str, Any] = field(default_factory=dict)


@dataclass
class _Repo:
    path: str
    status: str
    reason: str | None = None
    commits: list[_Commit] = field(default_factory=list)
    truncated: bool = False
    # Older history may exist that was not read: commit limit, stopped read or shallow clone.
    history_cut: bool = False
    mainline: list[_Commit] = field(default_factory=list)
    branch_lifetimes: list[float] = field(default_factory=list)
    branch_commit_counts: list[int] = field(default_factory=list)
    unmerged_branch_ages: list[float] = field(default_factory=list)
    branches_total: int | None = None
    tag_times: list[int] = field(default_factory=list)
    reviewed: dict[str, str] = field(default_factory=dict)
    reviewed_status: str = "not_checked"
    # Side-branch commits whose merge names an issue or pull request.
    traced: set[str] = field(default_factory=set)


def _percentile(values: Sequence[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(fraction * (len(ordered) - 1)))]


def _round(value: float | None, digits: int = 1) -> float | None:
    return None if value is None else round(value, digits)


def _share(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def is_automated_integration(subject: str) -> bool:
    return bool(_ISSUE_BRANCH.search(subject) or _AGENT_MERGE.search(subject))


def commit_type(subject: str) -> str:
    """Classify a commit subject from explicit conventions, then weak keywords."""
    match = _CONVENTIONAL.match(subject)
    if match:
        kind = match.group(1).lower()
        return _TYPE_ALIASES.get(kind, kind)
    for kind, pattern in _KEYWORD_TYPES:
        if pattern.search(subject):
            return kind
    return "other"


def _parse_record(lines: Sequence[str]) -> _Commit | None:
    """Parse one commit record: a ``\\x1e`` header line, then numstat/summary/raw lines."""
    if not lines or not lines[0].startswith("\x1e"):
        return None
    fields = lines[0][1:].split("\x1f")
    if len(fields) < 7:
        return None
    sha, parents, authored_text, committed_text, author, subject, trailers = fields[:7]
    try:
        authored = datetime.fromisoformat(authored_text)
        committed = int(committed_text)
    except ValueError:
        return None
    if authored.tzinfo is None:
        authored = authored.replace(tzinfo=UTC)
    ai = any(
        value.rpartition("<")[2].rstrip("> \n").casefold() in _AI_COAUTHOR_EMAILS
        for value in trailers.split("\x1d")
        if "<" in value
    )
    commit = _Commit(
        sha, tuple(parents.split()), authored, committed, author.casefold(), subject, ai
    )
    for line in lines[1:]:
        if line.startswith(" create mode "):
            commit.created.add(line[1:].split(" ", 3)[-1])
            continue
        if line.startswith(":"):
            raw = parse_raw_line(line)
            if raw is None:
                continue
            status, path = raw
            commit.lines_measured = False
            commit.files.append((path, 0))
            commit.numstat.append((path, None, None))
            if status == "A":
                commit.created.add(path)
            continue
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        added, removed, path = parts
        changed = (int(added) if added.isdigit() else 0) + (
            int(removed) if removed.isdigit() else 0
        )
        commit.files.append((path, changed))
        commit.numstat.append(
            (
                path,
                int(added) if added.isdigit() else None,
                int(removed) if removed.isdigit() else None,
            )
        )
    return commit


def _parse_log(text: str) -> list[_Commit]:
    """Parse captured log output (the streamed reader parses record by record)."""
    commits = []
    for chunk in text.split("\x1e")[1:]:
        commit = _parse_record(("\x1e" + chunk).split("\n"))
        if commit is not None:
            commits.append(commit)
    return commits


def _analyze_branches(repo: _Repo) -> None:
    """Attribute side-branch commits to the mainline merge that integrated them."""
    by_sha = {commit.sha: commit for commit in repo.commits}
    if not repo.commits:
        return
    cursor: _Commit | None = repo.commits[0]
    mainline_ids: set[str] = set()
    while cursor is not None and cursor.sha not in mainline_ids:
        mainline_ids.add(cursor.sha)
        repo.mainline.append(cursor)
        cursor = by_sha.get(cursor.parents[0]) if cursor.parents else None
    attributed: set[str] = set()
    # Oldest merges first so nested branches are attributed to their own merge.
    for merge in reversed(repo.mainline):
        if len(merge.parents) < 2:
            continue
        stack = list(merge.parents[1:])
        branch: list[_Commit] = []
        while stack:
            sha = stack.pop()
            if sha in mainline_ids or sha in attributed:
                continue
            attributed.add(sha)
            commit = by_sha.get(sha)
            if commit is None:
                continue
            branch.append(commit)
            stack.extend(commit.parents)
        if not branch:
            continue
        if _TRACE_REFERENCE.search(merge.subject) or _ISSUE_BRANCH.search(merge.subject):
            repo.traced.update(commit.sha for commit in branch)
        first = min(commit.authored.timestamp() for commit in branch)
        repo.branch_lifetimes.append(max(0.0, (merge.committed - first) / 86400))
        repo.branch_commit_counts.append(len(branch))


def _record_header(_previous: str | None, line: str) -> bool:
    return line.startswith("\x1e")


def _stream_log(directory: Path, args: Sequence[str]) -> tuple[list[_Commit], StreamOutcome]:
    """Parse each whole commit as Git writes it; keep no raw output."""
    commits = []
    with GitLogStream(
        directory,
        args,
        timeout=GIT_TIMEOUT_SECONDS,
        is_header=_record_header,
        # A header line, a summary line per created file and a numstat line per file.
        max_record_tokens=2 * MAX_FILE_ENTRIES_PER_COMMIT + 1,
    ) as stream:
        for record in stream:
            commit = _parse_record(record.tokens)
            if commit is not None:
                commits.append(commit)
    return commits, stream.outcome


def _iso(stamp: int) -> str:
    return datetime.fromtimestamp(stamp, UTC).isoformat().replace("+00:00", "Z")


def _collect_repo(root: Path, path: str, since: str | None, until: str | None, now: int) -> _Repo:
    directory = root if path == "." else root / path
    args = [
        "log",
        "--no-renames",
        "--numstat",
        "--summary",
        f"--format={_LOG_FORMAT}",
        "-n",
        str(COMMIT_LIMIT + 1),
    ]
    if since:
        args.append(f"--since={since}")
    if until:
        args.append(f"--until={until}")

    def run(*command: str) -> _GitResult:
        return _git(
            directory, *command, timeout=GIT_TIMEOUT_SECONDS, max_output_bytes=MAX_REF_BYTES
        )

    commits, outcome = _stream_log(directory, [*args, "HEAD", "--"])
    partial_clone = False
    # A stopped stream (deadline) has no exit status; retrying would not help.
    if outcome.returncode not in (0, None) and is_partial_clone(run):
        commits, outcome = _stream_log(directory, [*raw_fallback_args(args), "HEAD", "--"])
        partial_clone = True
    stamps = [commit.committed for commit in commits[:COMMIT_LIMIT]]
    first, last = (_iso(min(stamps)), _iso(max(stamps))) if stamps else (None, None)
    stop = stopped_reason(
        outcome,
        len(stamps),
        first,
        last,
        commit_limit=COMMIT_LIMIT,
        deadline=f"the {GIT_TIMEOUT_SECONDS:g}-second Git command time limit",
        since=since,
        until=until,
    )
    if stop and not commits:
        if outcome.timed_out:
            return _Repo(path, "unavailable", stop, history_cut=True)
        # Only a repository that Git can open and that stores no commit is known to be empty;
        # any other failure (refused ownership, damaged refs) left history unread.
        stored = run("cat-file", "--batch-all-objects", "--batch-check=%(objecttype)")
        empty = stored.returncode == 0 and "commit" not in stored.stdout.split()
        return _Repo(
            path,
            "unavailable",
            outcome.reason or unreadable_reason(outcome.category),
            history_cut=not empty,
        )
    repo = _Repo(path, "completed", commits=commits)
    reasons = [stop] if stop else []
    if partial_clone:
        reasons.append(PARTIAL_CLONE_REASON)
    if len(repo.commits) > COMMIT_LIMIT:
        repo.commits = repo.commits[:COMMIT_LIMIT]
        repo.truncated = True
        reasons.append(
            commit_limit_reason(
                COMMIT_LIMIT, first, last, commit_limit=COMMIT_LIMIT, since=since, until=until
            )
        )
    reasons.extend(stream_notes(outcome))
    if reasons:
        repo.status = "partial"
        repo.reason = " ".join(reasons)
    shallow = run("rev-parse", "--is-shallow-repository")
    repo.history_cut = bool(
        repo.truncated or stop or (shallow.returncode == 0 and shallow.stdout.strip() == "true")
    )
    _analyze_branches(repo)
    refs = _git(
        directory,
        "for-each-ref",
        "--format=%(refname)%09%(committerdate:unix)",
        "refs/heads",
        "refs/remotes",
        timeout=30.0,
        max_output_bytes=MAX_REF_BYTES,
    )
    unmerged = _git(
        directory,
        "for-each-ref",
        "--no-merged=HEAD",
        "--format=%(refname)%09%(committerdate:unix)",
        "refs/heads",
        "refs/remotes",
        timeout=30.0,
        max_output_bytes=MAX_REF_BYTES,
    )
    if refs.returncode == 0 and unmerged.returncode == 0:
        repo.branches_total = len(_branch_tips(refs.stdout))
        repo.unmerged_branch_ages = [
            max(0.0, (now - stamp) / 86400) for stamp in _branch_tips(unmerged.stdout).values()
        ]
    tags = _git(
        directory,
        "for-each-ref",
        "--format=%(creatordate:unix)",
        "refs/tags",
        timeout=30.0,
        max_output_bytes=MAX_REF_BYTES,
    )
    if tags.returncode == 0:
        repo.tag_times = sorted(int(line) for line in tags.stdout.split() if line.isdigit())
    return repo


def _branch_tips(text: str) -> dict[str, int]:
    """Collapse local and remote-tracking refs of the same branch name."""
    tips: dict[str, int] = {}
    for line in text.splitlines():
        name, _, stamp = line.partition("\t")
        if not stamp.isdigit() or name.endswith("/HEAD"):
            continue
        short = re.sub(r"^refs/(heads|remotes/[^/]+)/", "", name)
        tips[short] = max(tips.get(short, 0), int(stamp))
    return tips


def _integration_style(merge: int, squash: int, total: int, direct_share: float) -> tuple[str, str]:
    if not total:
        return "unknown", "No mainline commits were available."
    merge_share, squash_share = merge / total, squash / total
    if merge_share + squash_share < direct_share:
        return (
            "direct",
            (
                "Most mainline commits carry no merge or pull-request marker, which suggests "
                "direct commits to the main branch rather than a visible review flow."
            ),
        )
    if squash_share >= 2 * merge_share:
        return (
            "squash",
            "Most integrated work arrives as squash-style commits that reference a pull request.",
        )
    if merge_share >= 2 * squash_share:
        return "merge", "Most integrated work arrives through merge commits from side branches."
    return "mixed", "Merge commits, squash-style commits and direct commits are all in use."


def _automation(repos: Sequence[_Repo], cutoff: int, last: int) -> dict[str, Any]:
    """Aggregate facts that tell automated delivery from people's work; no identity is kept."""
    recent = [
        (repo, commit)
        for repo in repos
        for commit in repo.commits
        if len(commit.parents) < 2 and commit.committed >= cutoff
    ]
    # Agent bots count here, unlike in `people`; dependency updaters say nothing about delivery.
    authors = Counter(
        commit.author
        for _, commit in recent
        if commit.author and not _DEPENDENCY_BOT.search(commit.author)
    )
    top, top_count = authors.most_common(1)[0] if authors else ("", 0)
    mine = [commit.authored for _, commit in recent if top and commit.author == top]
    days = Counter(stamp.date() for stamp in mine)
    mainline = [c for repo in repos for c in repo.mainline if c.committed >= cutoff]
    source = with_docs = 0
    for _, commit in recent:
        paths = [path for path, _ in commit.files]
        if any(
            Path(path).suffix.lower() in _CODE_SUFFIXES and not _TEST_PATH.search(path)
            for path in paths
        ):
            source += 1
            with_docs += any(_DOCUMENT_PATH.search(path) for path in paths)
    rules = [
        commit.committed
        for repo in repos
        for commit in repo.commits
        if any(is_agent_rule_path(path) for path, _ in commit.files)
    ]
    marked = sum(c.ai_coauthored or c.author in _AI_COAUTHOR_EMAILS for _, c in recent)
    traced = sum(
        bool(_TRACE_REFERENCE.search(commit.subject)) or commit.sha in repo.traced
        for repo, commit in recent
    )
    automated = sum(is_automated_integration(c.subject) for c in mainline)
    return {
        "recent_commits": len(recent),
        "top_account_share": _share(top_count, sum(authors.values())),
        "active_days": len(days),
        "median_commits_per_active_day": _round(median(days.values()) if days else None),
        "hours_of_day_covered": len({stamp.hour for stamp in mine}),
        "weekend_share": _share(sum(stamp.weekday() >= 5 for stamp in mine), len(mine)),
        "ai_marker_share": _share(marked, len(recent)),
        "automation_subject_share": _share(automated, len(mainline)),
        "traceable_share": _share(traced, len(recent)),
        "source_commits": source,
        "documentation_with_code_share": _share(with_docs, source),
        "agent_rules_age_days": _round((last - max(rules)) / 86400) if rules else None,
        "history_days": _round((last - min(c.committed for r in repos for c in r.commits)) / 86400),
        "basis": "Counts over the recent history window. The top account is the busiest one, "
        "agent bots included and dependency updaters left out; it is not identified.",
    }


def _summarize(repos: Sequence[_Repo], now: int, thresholds: Thresholds) -> dict[str, Any]:
    recent_days = thresholds.integer("history.recent_days")
    start_hour = thresholds.integer("cadence.workday_start_hour")
    end_hour = thresholds.integer("cadence.workday_end_hour")
    large_lines = thresholds.integer("commits.large_lines")
    active_days = thresholds.integer("team.active_days")
    inactive_days = thresholds.integer("team.inactive_days")
    commits = [commit for repo in repos for commit in repo.commits]
    changes = [commit for commit in commits if len(commit.parents) < 2]
    mainline = [commit for repo in repos for commit in repo.mainline]
    if not commits:
        return {"status": "unavailable", "commits": 0}
    first = min(commit.committed for commit in commits)
    last = max(commit.committed for commit in commits)
    recent_cutoff = last - recent_days * 86400

    merge_commits = sum(len(commit.parents) > 1 for commit in mainline)
    squash_commits = sum(
        len(commit.parents) < 2 and bool(_PR_REFERENCE.search(commit.subject))
        for commit in mainline
    )
    style, style_detail = _integration_style(
        merge_commits,
        squash_commits,
        len(mainline),
        thresholds.number("integration.direct_marker_share"),
    )
    lifetimes = [value for repo in repos for value in repo.branch_lifetimes]
    branch_sizes = [value for repo in repos for value in repo.branch_commit_counts]

    # Count active weeks and the span on the same week grid, so the share stays <= 1.0 (#172).
    weeks = {commit.committed // (7 * 86400) for commit in commits}
    span_weeks = last // (7 * 86400) - first // (7 * 86400) + 1
    ordered = sorted(commit.committed for commit in commits)
    longest_gap = max((later - earlier for earlier, later in pairwise(ordered)), default=0)
    months: Counter[str] = Counter(
        datetime.fromtimestamp(commit.committed, UTC).strftime("%Y-%m") for commit in commits
    )
    weekend = sum(commit.authored.weekday() >= 5 for commit in changes)
    after_hours = sum(
        commit.authored.weekday() < 5
        and (commit.authored.hour < start_hour or commit.authored.hour >= end_hour)
        for commit in changes
    )

    sizes_files = [len(commit.files) for commit in changes if commit.files]
    # Partial-clone commits have no line counts; they are left out, never counted as zero.
    sizes_lines = [
        sum(lines for _, lines in commit.files)
        for commit in changes
        if commit.files and commit.lines_measured
    ]
    unmeasured_line_commits = sum(
        bool(commit.files) and not commit.lines_measured for commit in changes
    )
    large = sum(lines > large_lines for lines in sizes_lines)

    types = Counter(commit_type(commit.subject) for commit in changes)
    conventional = sum(bool(_CONVENTIONAL.match(commit.subject)) for commit in changes)
    referenced = sum(bool(_ISSUE_REFERENCE.search(commit.subject)) for commit in changes)

    source_commits = with_tests = rust_source_commits = 0
    for commit in changes:
        paths = [path for path, _ in commit.files]
        # A commit "changes a test" only through a test-path source file, not a doc or image.
        tests = any(is_test_source_path(path) for path in paths)
        suffixes = {
            Path(path).suffix.lower() for path in paths if not is_test_path(path)
        } & _CODE_SUFFIXES
        if suffixes:
            source_commits += 1
            with_tests += tests
            # Rust keeps unit tests inline in the source file (#225): a file list cannot see them.
            rust_source_commits += suffixes == {".rs"}

    def concentration(pool: Iterable[_Commit]) -> dict[str, Any]:
        counts = Counter(
            commit.author for commit in pool if "[bot]" not in commit.author and commit.author
        )
        total = sum(counts.values())
        covered = bus_factor = 0
        for _, count in counts.most_common():
            covered += count
            bus_factor += 1
            if covered * 2 >= total:
                break
        return {
            "author_accounts": len(counts),
            "top_author_share": _share(counts.most_common(1)[0][1], total) if counts else None,
            "bus_factor": bus_factor if counts else None,
        }

    recent = [commit for commit in changes if commit.committed >= recent_cutoff]
    last_seen: dict[str, int] = {}
    for commit in changes:
        last_seen[commit.author] = max(last_seen.get(commit.author, 0), commit.committed)
    lines_by_author: Counter[str] = Counter()
    for commit in changes:
        if commit.lines_measured:
            lines_by_author[commit.author] += min(sum(lines for _, lines in commit.files), 5000)
    inactive_cutoff = last - inactive_days * 86400
    all_lines = sum(lines_by_author.values())
    inactive_lines = sum(
        lines for author, lines in lines_by_author.items() if last_seen[author] < inactive_cutoff
    )

    unmerged = [age for repo in repos for age in repo.unmerged_branch_ages]
    branches_known = [repo.branches_total for repo in repos if repo.branches_total is not None]
    tags = sorted(stamp for repo in repos for stamp in repo.tag_times)
    tag_gaps = [(later - earlier) / 86400 for earlier, later in pairwise(tags)]

    return {
        "status": "partial" if any(repo.status != "completed" for repo in repos) else "completed",
        "commits": len(commits),
        "first_commit_at": datetime.fromtimestamp(first, UTC).isoformat().replace("+00:00", "Z"),
        "last_commit_at": datetime.fromtimestamp(last, UTC).isoformat().replace("+00:00", "Z"),
        "days_since_last_commit": _round((now - last) / 86400),
        "integration": {
            "style": style,
            "detail": style_detail,
            "mainline_commits": len(mainline),
            "merge_commits": merge_commits,
            "pull_request_referenced_commits": squash_commits,
            "merge_share": _share(merge_commits, len(mainline)),
            "pull_request_reference_share": _share(squash_commits, len(mainline)),
        },
        "branch_lifetime": {
            "measured_branches": len(lifetimes),
            "median_days": _round(median(lifetimes) if lifetimes else None, 2),
            "p90_days": _round(_percentile(lifetimes, 0.9), 2),
            "longest_days": _round(max(lifetimes) if lifetimes else None, 1),
            "over_7_days_share": _share(sum(value > 7 for value in lifetimes), len(lifetimes)),
            "median_commits": _round(median(branch_sizes) if branch_sizes else None),
            "basis": "First branch commit to mainline merge, for merge commits only. "
            "Squash-merged and rebased branches leave no measurable lifetime in Git.",
        },
        "open_branches": {
            "total_branches": sum(branches_known) if branches_known else None,
            "unmerged": len(unmerged),
            "unmerged_over_30_days": sum(age > 30 for age in unmerged),
            # Key names keep their default-derived wording; the configured value applies.
            "unmerged_over_90_days": sum(
                age > thresholds.integer("branches.stale_days") for age in unmerged
            ),
            "oldest_unmerged_days": _round(max(unmerged) if unmerged else None, 0),
        },
        "cadence": {
            "active_week_share": _share(len(weeks), span_weeks),
            "commits_per_active_week": _round(len(commits) / len(weeks)),
            "longest_gap_days": _round(longest_gap / 86400, 0),
            "weekend_share": _share(weekend, len(changes)),
            "after_hours_share": _share(after_hours, len(changes)),
            "months": [{"month": month, "commits": months[month]} for month in sorted(months)],
        },
        "commit_size": {
            "median_files": _round(median(sizes_files) if sizes_files else None),
            "median_lines": _round(median(sizes_lines) if sizes_lines else None, 0),
            "p90_lines": _round(_percentile(sizes_lines, 0.9), 0),
            "over_500_lines_share": _share(large, len(sizes_lines)),
            **(
                {
                    "line_counts": "partial" if sizes_lines else "unavailable",
                    "commits_without_line_counts": unmeasured_line_commits,
                }
                if unmeasured_line_commits
                else {}
            ),
        },
        "work_mix": {
            "types": dict(sorted(types.items())),
            "fix_share": _share(types["fix"], len(changes)),
            "revert_share": _share(types["revert"], len(changes)),
            "conventional_subject_share": _share(conventional, len(changes)),
            "issue_reference_share": _share(referenced, len(changes)),
            "basis": "Explicit conventional-commit prefixes first, then weak subject keywords.",
        },
        "test_discipline": {
            "source_commits": source_commits,
            "source_commits_touching_tests": with_tests,
            "share": _share(with_tests, source_commits),
            "rust_source_commits": rust_source_commits,
        },
        "ai_assistance": {
            "ai_coauthored_commits": sum(commit.ai_coauthored for commit in changes),
            "share": _share(sum(commit.ai_coauthored for commit in changes), len(changes)),
            "basis": "Commits whose Co-authored-by trailer names an allowlisted AI identity.",
        },
        "people": {
            "all_time": concentration(changes),
            "recent": concentration(recent),
            "recent_window_days": recent_days,
            "active_window_days": active_days,
            "active_last_90_days": len(
                {
                    commit.author
                    for commit in changes
                    if commit.committed >= last - active_days * 86400
                    and commit.author
                    and "[bot]" not in commit.author  # the same accounts as concentration()
                }
            ),
            "inactive_author_line_share": _share(inactive_lines, all_lines),
            "basis": "Author e-mail accounts, counted in memory only; aliases are not merged. "
            f"Inactive means no commit in the {inactive_days} days before the latest commit.",
        },
        "automation": _automation(repos, recent_cutoff, last),
        "releases": {
            "tags": len(tags),
            "median_days_between_tags": _round(median(tag_gaps) if tag_gaps else None),
            "days_since_last_tag": _round((now - tags[-1]) / 86400, 0) if tags else None,
        },
    }


def _file_stats(
    repos: Sequence[_Repo],
    source_paths: frozenset[str],
    thresholds: Thresholds,
    since: int | None = None,
) -> tuple[dict[str, FileStat], list[dict[str, Any]]]:
    from codespyglass.insights.activity_period import history_span, measure_period

    recent_days = thresholds.integer("history.recent_days")
    min_together = thresholds.integer("coupling.min_commits_together")
    min_strength = thresholds.number("coupling.min_strength")
    stats: dict[str, FileStat] = defaultdict(FileStat)
    pairs: Counter[tuple[str, str]] = Counter()
    for repo in repos:
        if not repo.commits:
            continue
        prefix = "" if repo.path == "." else repo.path.rstrip("/") + "/"
        cutoff = max(commit.committed for commit in repo.commits) - recent_days * 86400
        period = measure_period(
            [history_span(_committed(repo), repo.history_cut)], recent_days, since=since
        )
        for commit in repo.commits:
            if len(commit.parents) > 1:
                continue
            touched: list[str] = []
            for path, lines in commit.files:
                full = prefix + path
                if full not in source_paths:
                    continue
                touched.append(full)
                stat = stats[full]
                stat.commits += 1
                stat.period = period
                stat.recent_commits += commit.committed >= cutoff
                stat.lines += lines
                stat.last_change = max(stat.last_change, commit.committed)
                if "[bot]" not in commit.author:
                    stat.author_lines[commit.author] += max(1, min(lines, 2000))
            if 2 <= len(touched) <= MAX_COUPLING_FILES_PER_COMMIT and (
                len(pairs) < MAX_COUPLING_PAIRS
            ):
                pairs.update(combinations(sorted(touched), 2))
    couplings: list[dict[str, Any]] = []
    for (left, right), together in pairs.items():
        if together < min_together:
            continue
        strength = together / min(stats[left].commits, stats[right].commits)
        if strength >= min_strength:
            couplings.append(
                {
                    "left": left,
                    "right": right,
                    "commits_together": together,
                    "strength": round(strength, 2),
                }
            )
    couplings.sort(key=lambda item: (-item["commits_together"], item["left"], item["right"]))
    return dict(stats), couplings


def _committed(repo: _Repo) -> list[int]:
    return [commit.committed for commit in repo.commits]


def _requested_epoch(value: str, *, end: bool) -> int | None:
    """The requested bound as an epoch; a bare end date includes that whole day."""
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return int(moment.timestamp()) + (86400 if end and len(value) == 10 else 0)


def _period_cut(
    repos: Sequence[_Repo], start: int, now: int, since: str | None, until: str | None
) -> bool:
    """True when commits between `start` and `now` may exist that were not read.

    Judged per repository: older commits elsewhere cannot make up for a read cut short here.
    """
    if since:
        first = _requested_epoch(since, end=False)
        if first is None or first > start:
            return True
    if until:
        last = _requested_epoch(until, end=True)
        if last is None or last < now:
            return True
    return any(
        repo.history_cut
        and (not repo.commits or min(commit.committed for commit in repo.commits) > start)
        for repo in repos
    )


def sample_subjects(
    commits: Iterable[tuple[int, str]],
    now: int,
    *,
    days: int = WORK_SAMPLE_DAYS,
    size: int = WORK_SAMPLE_SIZE,
    truncated: bool = False,
) -> tuple[list[str], dict[str, Any]]:
    """Subjects spread evenly over the last `days`, newest first, and what they cover.

    `commits` are (committed epoch, subject) of non-merge commits. Picking at equal steps
    through the ordered commits gives every day its proportional share. `truncated` says
    that part of the period was not read.
    """
    newest = sorted(commits, key=lambda commit: -commit[0])
    start = now - days * 86400
    window = [commit for commit in newest if commit[0] >= start]
    info: dict[str, Any]
    if len(window) < WORK_SAMPLE_MINIMUM:
        chosen = newest[:WORK_SAMPLE_FALLBACK]
        info = {"window_days": None, "commits_in_window": len(chosen)}
    else:
        total = len(window)
        chosen = window if total <= size else [window[i * total // size] for i in range(size)]
        info = {
            "window_days": days,
            "commits_in_window": total,
            "history_covers_window": not truncated,
        }
    if chosen:
        info["from"] = _iso(min(stamp for stamp, _ in chosen))[:10]
        info["to"] = _iso(max(stamp for stamp, _ in chosen))[:10]
    info["commits_sampled"] = len(chosen)
    return [subject for _, subject in chosen], info


def collect_delivery_insights(
    root: Path,
    repository_paths: Sequence[str],
    source_paths: Iterable[str] = (),
    *,
    since: str | None = None,
    until: str | None = None,
    now: datetime | None = None,
    thresholds: Thresholds | None = None,
    work_mix_exclude: Sequence[str] = (),
    separate_paths: Iterable[str] = (),
    separate_stats: dict[str, FileStat] | None = None,
) -> DeliveryCollection:
    """Collect aggregate working-practice signals for each repository and overall."""
    from codespyglass.insights.activity_period import activity_periods, history_span
    from codespyglass.insights.work_estimate import build_work_estimate, reviewed_labels

    limits = thresholds or default_thresholds()
    stamp = int((now or datetime.now(UTC)).timestamp())
    repos = [_collect_repo(root, path, since, until, stamp) for path in repository_paths]
    usable = [repo for repo in repos if repo.commits]
    if separate_stats is not None and (separate := frozenset(separate_paths)):
        # Filled in place, never mixed into the team's statistics.
        separate_stats.update(_file_stats(usable, separate, limits)[0])
    for repo in usable:
        repo.reviewed, repo.reviewed_status = reviewed_labels(
            root if repo.path == "." else root / repo.path
        )
    since_epoch = _requested_epoch(since, end=False) if since else None
    stats, couplings = _file_stats(usable, frozenset(source_paths), limits, since_epoch)
    report: dict[str, Any] = {
        "version": CONTRACT_VERSION,
        "status": "unavailable"
        if not usable
        else ("completed" if all(repo.status == "completed" for repo in repos) else "partial"),
        "since": since,
        "until": until,
        "aggregate": _summarize(usable, stamp, limits) if usable else None,
        "repositories": [
            {
                "path": repo.path,
                "status": repo.status,
                "reason": repo.reason,
                "summary": _summarize([repo], stamp, limits) if repo.commits else None,
            }
            for repo in repos
        ],
        "activity_periods": activity_periods(
            [history_span(_committed(repo), repo.history_cut) for repo in repos],
            limits,
            since_epoch,
        ),
        "co_change": couplings[:200],
        "work_mix_estimate": build_work_estimate(usable, work_mix_exclude),
        "limitations": [
            (
                "Read-only local history reachable from HEAD; work that never reached this clone, "
                "force-pushed history and deleted branches are invisible."
            ),
            (
                "Branch lifetime is measurable only for merge commits. Squash and rebase workflows "
                "need hosted pull-request data for the same signal."
            ),
            (
                "Open and stale branches reflect refs present in this clone, which may be out of "
                "date with the hosting service."
            ),
            (
                "Work-type, weekend and after-hours shares are heuristics from commit subjects and "
                "author-local timestamps; they do not measure effort, hours or quality."
            ),
            (
                "Author accounts are e-mail addresses counted in memory. No identity, branch name, "
                "tag name or commit subject is written to this report."
            ),
        ],
    }
    subjects, subject_window = sample_subjects(
        (
            (commit.committed, commit.subject)
            for repo in usable
            for commit in repo.commits
            if len(commit.parents) < 2
        ),
        stamp,
        truncated=_period_cut(repos, stamp - WORK_SAMPLE_DAYS * 86400, stamp, since, until),
    )
    firsts = [commit.committed for repo in usable for commit in repo.commits]
    if subject_window.get("history_covers_window") and firsts:
        subject_window["history_starts_in_window"] = (
            min(firsts) - (stamp - WORK_SAMPLE_DAYS * 86400) >= 86400
        )
    return DeliveryCollection(report, stats, subjects, subject_window)
