"""Bounded, identity-free activity evidence for nested local Git worktrees.

Repository counts are separate observations. Aggregate commit records are summed
across repositories; shared history in clones or worktrees is not deduplicated.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
import time
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Literal

from codespyglass.analyzer_reasons import record_reasons
from codespyglass.git_history_bounds import (
    commit_limit_reason,
    deadline_label,
    stopped_reason,
)
from codespyglass.git_partial_clone import (
    PARTIAL_CLONE_REASON,
    RAW_CHANGE_ARGS,
    failure_category,
    is_partial_clone,
    parse_raw_line,
    unreadable_reason,
)
from codespyglass.git_stream import (
    GitLogStream,
    StreamOutcome,
    git_command,
    git_environment,
    stream_notes,
)

ActivityState = Literal["completed", "partial", "skipped"]
ActivityMode = Literal["separate", "aggregate"]
HISTORY_COMMIT_LIMIT = 10_000
MAX_REPOSITORIES = 100
# Short Git queries (rev-parse, config, for-each-ref) capture at most this much output.
# History reads stream instead, so this never limits how much history is measured.
MAX_GIT_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_GIT_ERROR_BYTES = 64 * 1024
GIT_TIMEOUT_SECONDS = 20.0
# A streamed history read may run this long, within the total collection budget.
HISTORY_TIMEOUT_SECONDS = 60.0
TOTAL_TIMEOUT_SECONDS = 120.0


@dataclass(frozen=True)
class RepositoryYearActivity:
    year: int
    commits: int
    file_change_entries: int
    author_accounts: int
    top_author_share: float | None


@dataclass(frozen=True)
class RepositoryActivity:
    path: str
    name: str
    status: ActivityState
    commits: int | None = None
    file_change_entries: int | None = None
    author_accounts: int | None = None
    top_author_share: float | None = None
    first_commit_at: str | None = None
    last_commit_at: str | None = None
    shallow: bool | None = None
    commit_limit: int = HISTORY_COMMIT_LIMIT
    commit_limit_reached: bool = False
    years: list[RepositoryYearActivity] = field(default_factory=list)
    reason: str | None = None


@dataclass(frozen=True)
class AggregateYearActivity:
    year: int
    commit_records: int
    file_change_entries: int
    repositories_with_commits: int
    unique_author_accounts: None = None


@dataclass(frozen=True)
class AggregateRepositoryActivity:
    status: ActivityState
    repositories_total: int
    repositories_measured: int
    commit_records: int | None
    file_change_entries: int | None
    first_commit_at: str | None
    last_commit_at: str | None
    years: list[AggregateYearActivity] = field(default_factory=list)
    unique_author_accounts: None = None
    basis: str = (
        "Sum of observed repository-commit records. Shared commits in clones or worktrees "
        "can be counted more than once; this is not a globally distinct commit count. "
        "Author accounts are not summed across repositories."
    )


@dataclass(frozen=True)
class RepositoryActivityReport:
    display_mode: ActivityMode
    status: ActivityState
    repositories: list[RepositoryActivity]
    aggregate: AggregateRepositoryActivity | None
    since: str | None = None
    until: str | None = None
    contract_version: str = "1.0"
    limitations: list[str] = field(
        default_factory=lambda: [
            (
                "Read-only local Git evidence for the selected worktree HEAD and UTC date window; "
                "remote branches and hosted review/deployment events are not queried."
            ),
            (
                "Activity and concentration describe author accounts, not employee identity, "
                "productivity, code quality or current ownership. Author aliases are not merged."
            ),
            (
                "Numstat file-change entries are not unique files or lines changed. Merge commits "
                "can omit file-change records under Git's default merge-diff behavior."
            ),
            (
                "Developer identity tracking is separate; this report emits no author identities "
                "or stable author pseudonyms."
            ),
        ]
    )


@dataclass(frozen=True)
class _GitResult:
    returncode: int | None
    stdout: str = ""
    reason: str | None = None
    # A fixed, sanitized description of why Git failed; never raw stderr text.
    category: str | None = None


def _git(root: Path, *args: str, timeout: float, max_output_bytes: int) -> _GitResult:
    """Run a short Git query, bounding wall time and captured output.

    History reads do not use this: they stream through :class:`GitLogStream`, so their
    output size never limits how much history is measured."""
    started = time.monotonic()
    try:
        with (
            tempfile.TemporaryFile() as output,
            tempfile.TemporaryFile() as errors,
            subprocess.Popen(
                git_command(root, args), stdout=output, stderr=errors, env=git_environment()
            ) as process,
        ):
            while process.poll() is None:
                if (
                    os.fstat(output.fileno()).st_size > max_output_bytes
                    or os.fstat(errors.fileno()).st_size > max_output_bytes
                ):
                    process.kill()
                    process.wait()
                    return _GitResult(None, reason="Git output exceeded the collection limit.")
                if time.monotonic() - started >= timeout:
                    process.kill()
                    process.wait()
                    return _GitResult(None, reason="Git history collection timed out.")
                time.sleep(0.01)
            if os.fstat(output.fileno()).st_size > max_output_bytes:
                return _GitResult(None, reason="Git output exceeded the collection limit.")
            errors.seek(0)
            category = failure_category(
                errors.read(MAX_GIT_ERROR_BYTES).decode("utf-8", "replace"), process.returncode
            )
            output.seek(0)
            return _GitResult(
                process.returncode,
                output.read(max_output_bytes).decode("utf-8"),
                category=category,
            )
    except UnicodeDecodeError:
        return _GitResult(None, reason="Git output used unsupported or invalid UTF-8 text.")
    except OSError:
        return _GitResult(None, reason="Git could not be started or its output could not be read.")


def _requested_date(value: str | None) -> date | None:
    if value is None:
        return None
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError("history dates must use YYYY-MM-DD")
    return date.fromisoformat(value)


def _repository_path(root: Path, value: str | Path, index: int) -> tuple[Path | None, str]:
    requested = Path(value)
    if ".." in requested.parts:
        return None, f"unavailable-{index}"
    candidate = requested if requested.is_absolute() else root / requested
    try:
        relative = candidate.relative_to(root)
        cursor = root
        for part in relative.parts:
            cursor = cursor / part
            if cursor.is_symlink():
                return None, relative.as_posix() or "."
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
        if not resolved.is_dir():
            return None, relative.as_posix() or "."
    except (OSError, ValueError, RuntimeError):
        return None, f"unavailable-{index}"
    return resolved, relative.as_posix() or "."


def _history_header(_previous: str | None, line: str) -> bool:
    # Each record starts with a NUL at the beginning of a line (see the log format below).
    return line.startswith("\0")


class _HistoryTally:
    """Aggregate numstat, or blob-free raw, commit records as they stream."""

    def __init__(self, *, line_counts: bool = True) -> None:
        self.line_counts = line_counts
        self.accounts: Counter[str] = Counter()
        self.years: Counter[int] = Counter()
        self.files_by_year: Counter[int] = Counter()
        self.accounts_by_year: dict[int, Counter[str]] = {}
        self.first: str | None = None
        self.last: str | None = None
        self.file_entries = 0
        self.malformed = 0

    @property
    def commits(self) -> int:
        return sum(self.accounts.values())

    def add(self, lines: Iterable[str]) -> None:
        current_year: int | None = None
        current_commit = False
        # Git quotes newlines/control bytes in paths. NUL marks our explicit commit
        # headers; it cannot occur in Git author identities or file names.
        for line in lines:
            if line.startswith("\0"):
                parts = line[1:].split("\x1f")
                current_commit = len(parts) == 4 and bool(
                    re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", parts[0])
                )
                current_year = None
                if not current_commit:
                    self.malformed += 1
                    continue
                account = hashlib.sha256(
                    (parts[1].strip().casefold() + "\0" + parts[2].strip().casefold()).encode()
                ).hexdigest()
                self.accounts[account] += 1
                try:
                    timestamp = datetime.fromisoformat(parts[3])
                    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                        raise ValueError("missing timezone")
                    timestamp = timestamp.astimezone(UTC)
                except (ValueError, OverflowError):
                    self.malformed += 1
                    continue
                current_year = timestamp.year
                observed = timestamp.isoformat().replace("+00:00", "Z")
                self.first = observed if self.first is None else min(self.first, observed)
                self.last = observed if self.last is None else max(self.last, observed)
                self.years[current_year] += 1
                self.accounts_by_year.setdefault(current_year, Counter())[account] += 1
            elif line.startswith(":") and not self.line_counts:
                if current_commit and parse_raw_line(line) is not None:
                    self.file_entries += 1
                    if current_year is not None:
                        self.files_by_year[current_year] += 1
                else:
                    self.malformed += 1
            elif line:
                parts = line.split("\t", 2)
                if (
                    self.line_counts
                    and current_commit
                    and len(parts) == 3
                    and parts[2]
                    and all(
                        value == "-" or value.isascii() and value.isdigit() for value in parts[:2]
                    )
                ):
                    self.file_entries += 1
                    if current_year is not None:
                        self.files_by_year[current_year] += 1
                else:
                    self.malformed += 1

    def result(
        self,
        path: str,
        name: str,
        *,
        shallow: bool | None,
        commit_limit: int,
        leading_reasons: Sequence[str] = (),
        trailing_reasons: Sequence[str] = (),
        since: str | None = None,
        until: str | None = None,
    ) -> RepositoryActivity:
        commits = self.commits
        limited = commits >= commit_limit
        reasons = list(leading_reasons)
        if not self.line_counts:
            reasons.append(PARTIAL_CLONE_REASON)
        if shallow:
            reasons.append("The local clone is shallow; earlier history is unavailable.")
        if shallow is None:
            reasons.append("The repository's shallow-history state could not be established.")
        if limited:
            reasons.append(
                commit_limit_reason(
                    commits,
                    self.first,
                    self.last,
                    commit_limit=commit_limit,
                    since=since,
                    until=until,
                )
            )
        if self.malformed:
            reasons.append(
                "Some history metadata could not be interpreted; date/year coverage may be incomplete."
            )
        reasons.extend(trailing_reasons)
        return RepositoryActivity(
            path,
            name,
            "partial" if reasons else "completed",
            commits,
            self.file_entries,
            len(self.accounts),
            max(self.accounts.values()) / commits if commits else None,
            self.first,
            self.last,
            shallow,
            commit_limit,
            limited,
            [
                RepositoryYearActivity(
                    year,
                    self.years[year],
                    self.files_by_year[year],
                    len(self.accounts_by_year[year]),
                    max(self.accounts_by_year[year].values()) / self.years[year],
                )
                for year in sorted(self.years)
            ],
            " ".join(reasons) or None,
        )


def _parse_history(
    output: str,
    path: str,
    name: str,
    *,
    shallow: bool | None,
    commit_limit: int,
    line_counts: bool = True,
) -> RepositoryActivity:
    """Parse captured numstat records, or blob-free raw records when not ``line_counts``."""
    tally = _HistoryTally(line_counts=line_counts)
    tally.add(output.split("\n"))
    return tally.result(path, name, shallow=shallow, commit_limit=commit_limit)


def _stream_history(
    root: Path, args: Sequence[str], *, line_counts: bool, timeout: float
) -> tuple[_HistoryTally, StreamOutcome]:
    """Aggregate each whole commit as Git writes it; keep no raw output."""
    tally = _HistoryTally(line_counts=line_counts)
    with GitLogStream(root, args, timeout=timeout, is_header=_history_header) as stream:
        for record in stream:
            tally.add(record.tokens)
    return tally, stream.outcome


def _collect_one(
    root: Path,
    relative: str,
    *,
    since: str | None,
    until: str | None,
    commit_limit: int,
    deadline: float,
    max_total_seconds: float = TOTAL_TIMEOUT_SECONDS,
    max_output_bytes: int = MAX_GIT_OUTPUT_BYTES,
) -> RepositoryActivity:
    name = root.name
    budget_exhausted = "The total repository-activity time budget was exhausted."

    def run(*args: str) -> _GitResult:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return _GitResult(None, reason=budget_exhausted)
        return _git(
            root,
            *args,
            timeout=min(GIT_TIMEOUT_SECONDS, remaining),
            max_output_bytes=max_output_bytes,
        )

    def unavailable(reason: str, state: ActivityState = "partial") -> RepositoryActivity:
        return RepositoryActivity(relative, name, state, commit_limit=commit_limit, reason=reason)

    marker = root / ".git"
    if marker.is_symlink() or not (marker.is_dir() or marker.is_file()):
        return unavailable("No Git worktree marker exists at this exact folder.", "skipped")
    check = run("rev-parse", "--show-toplevel")
    if check.reason:
        return unavailable(check.reason)
    try:
        exact_root = check.returncode == 0 and Path(check.stdout.strip()).resolve() == root
    except (OSError, ValueError, RuntimeError):
        exact_root = False
    if not exact_root:
        return unavailable(
            "This folder is not an independently readable Git worktree root.", "skipped"
        )
    shallow_result = run("rev-parse", "--is-shallow-repository")
    shallow = (
        shallow_result.stdout.strip() == "true"
        if shallow_result.returncode == 0 and shallow_result.stdout.strip() in {"true", "false"}
        else None
    )
    head = run("rev-parse", "--verify", "HEAD")
    if head.reason:
        return unavailable(head.reason)
    if head.returncode:
        refs = run("for-each-ref", "--count=1", "--format=%(refname)")
        if refs.returncode == 0 and not refs.stdout.strip():
            return _parse_history("", relative, name, shallow=shallow, commit_limit=commit_limit)
        return unavailable(refs.reason or "The selected worktree HEAD could not be read.")
    window = [f"--since={since}T00:00:00Z"] if since else []
    if until:
        window.append(f"--until={until}T23:59:59Z")
    log_args = [
        "log",
        *window,
        f"--max-count={commit_limit}",
        "--format=%x00%H%x1f%an%x1f%ae%x1f%cI",
    ]

    def read(*extra: str, line_counts: bool) -> tuple[_HistoryTally, StreamOutcome, float] | None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        timeout = min(HISTORY_TIMEOUT_SECONDS, remaining)
        tally, outcome = _stream_history(
            root, [*log_args, *extra], line_counts=line_counts, timeout=timeout
        )
        return tally, outcome, timeout

    history = read("--numstat", "--no-ext-diff", "--no-textconv", line_counts=True)
    # A stopped stream (deadline) has no exit status; retrying would not help.
    if history is not None and history[1].returncode not in (0, None) and is_partial_clone(run):
        history = read(*RAW_CHANGE_ARGS, "--no-ext-diff", "--no-textconv", line_counts=False)
    if history is None:
        return unavailable(budget_exhausted)
    tally, outcome, timeout = history
    stop = stopped_reason(
        outcome,
        tally.commits,
        tally.first,
        tally.last,
        commit_limit=commit_limit,
        deadline=deadline_label(timeout, HISTORY_TIMEOUT_SECONDS, max_total_seconds),
        since=since,
        until=until,
    )
    if stop and not tally.commits:
        if outcome.timed_out:
            return unavailable(stop)
        return unavailable(outcome.reason or unreadable_reason(outcome.category))
    return tally.result(
        relative,
        name,
        shallow=shallow,
        commit_limit=commit_limit,
        leading_reasons=[stop] if stop else [],
        trailing_reasons=stream_notes(outcome),
        since=since,
        until=until,
    )


def _aggregate(
    records: Sequence[RepositoryActivity], state: ActivityState
) -> AggregateRepositoryActivity:
    measured = [record for record in records if record.commits is not None]
    years = sorted({row.year for record in measured for row in record.years})
    dates = [
        value
        for record in measured
        for value in (record.first_commit_at, record.last_commit_at)
        if value
    ]
    return AggregateRepositoryActivity(
        state,
        len(records),
        len(measured),
        sum(record.commits or 0 for record in measured) if measured else None,
        sum(record.file_change_entries or 0 for record in measured) if measured else None,
        min(dates) if dates else None,
        max(dates) if dates else None,
        [
            AggregateYearActivity(
                year,
                sum(row.commits for record in measured for row in record.years if row.year == year),
                sum(
                    row.file_change_entries
                    for record in measured
                    for row in record.years
                    if row.year == year
                ),
                sum(
                    any(row.year == year and row.commits for row in record.years)
                    for record in measured
                ),
            )
            for year in years
        ],
    )


def collect_repository_activity(
    root: Path,
    repositories: Sequence[str | Path],
    *,
    since: str | None = None,
    until: str | None = None,
    mode: ActivityMode = "separate",
    commit_limit: int = HISTORY_COMMIT_LIMIT,
    max_repositories: int = MAX_REPOSITORIES,
    max_total_seconds: float = TOTAL_TIMEOUT_SECONDS,
    max_output_bytes: int = MAX_GIT_OUTPUT_BYTES,
) -> RepositoryActivityReport:
    """Collect each exact worktree independently; preserve incomplete coverage explicitly.

    History is streamed and bounded by ``commit_limit``, the date window and the time
    budget; ``max_output_bytes`` bounds only the short Git queries around it."""
    lower, upper = _requested_date(since), _requested_date(until)
    if lower is not None and upper is not None and lower > upper:
        raise ValueError("history since must not follow until")
    if mode not in {"separate", "aggregate"}:
        raise ValueError("unsupported repository activity display mode")
    if any(
        type(value) is not int or value < 1
        for value in (commit_limit, max_repositories, max_output_bytes)
    ):
        raise ValueError("history collection limits must be positive integers")
    if isinstance(max_total_seconds, bool) or not 0 < max_total_seconds <= TOTAL_TIMEOUT_SECONDS:
        raise ValueError("history total time budget must be positive and at most 120 seconds")
    root = root.resolve()
    deadline = time.monotonic() + max_total_seconds
    records = []
    seen: set[tuple[int, int]] = set()
    attempted = 0
    for index, requested in enumerate(repositories, 1):
        directory, relative = _repository_path(root, requested, index)
        if directory is None:
            records.append(
                RepositoryActivity(
                    relative,
                    Path(relative).name,
                    "skipped",
                    commit_limit=commit_limit,
                    reason="The requested repository path is unavailable or outside the scan boundary.",
                )
            )
            continue
        try:
            stat = directory.stat()
        except OSError:
            records.append(
                RepositoryActivity(
                    relative,
                    directory.name,
                    "partial",
                    commit_limit=commit_limit,
                    reason="The requested repository folder could not be inspected.",
                )
            )
            continue
        key = (stat.st_dev, stat.st_ino)
        if key in seen:
            continue
        seen.add(key)
        if attempted >= max_repositories or time.monotonic() >= deadline:
            records.append(
                RepositoryActivity(
                    relative,
                    directory.name,
                    "skipped",
                    commit_limit=commit_limit,
                    reason="The repository-count or total-time collection limit was reached.",
                )
            )
            continue
        attempted += 1
        records.append(
            _collect_one(
                directory,
                relative,
                since=since,
                until=until,
                commit_limit=commit_limit,
                deadline=deadline,
                max_total_seconds=max_total_seconds,
                max_output_bytes=max_output_bytes,
            )
        )
    records.sort(key=lambda record: (record.path != ".", record.path.casefold(), record.path))
    status: ActivityState = (
        "skipped"
        if not records
        else "completed"
        if all(record.status == "completed" for record in records)
        else "partial"
    )
    report = RepositoryActivityReport(
        mode,
        status,
        records,
        _aggregate(records, status) if mode == "aggregate" else None,
        since,
        until,
    )
    limited = [record for record in records if "limit was reached" in (record.reason or "")]
    if any(record.commits is None for record in limited):
        report.limitations.append(
            "Some discovered repositories were not reviewed because collection limits were reached."
        )
    if any(record.commits is not None for record in limited):
        report.limitations.append(
            "Some repositories were reviewed only in part because a collection limit was reached; "
            "the records name what was read and what was not."
        )
    return report


def activity_status_message(report: RepositoryActivityReport) -> str:
    """The analyzer message: record count, presentation, and why any record is incomplete."""
    base = f"{len(report.repositories)} repository record(s); presentation={report.display_mode}."
    if not report.repositories:
        return f"{base} No Git repository was found in the scan scope."
    detail = record_reasons(
        ((record.path, record.status, record.reason) for record in report.repositories),
        noun="repository",
    )
    return f"{base} {detail}" if detail else base
