"""Read-only local Git activity and contributor-concentration signals."""

from __future__ import annotations

import os
import re
import subprocess
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from codespyglass.git_history_bounds import analyzer_window
from codespyglass.git_partial_clone import (
    PARTIAL_CLONE_REASON,
    is_partial_clone,
    parse_raw_line,
    raw_fallback_args,
)
from codespyglass.models import Evidence, Finding

HISTORY_COMMIT_LIMIT = 10_000
_SUMMARY = re.compile(r"(\d+) commits; observed date range (\S+) to (\S+);")
GIT_TIMEOUT_SECONDS = 20
# The history read itself gets the same per-read budget as repository and developer
# activity, so a large repository is not "unread" here while those sections read it.
HISTORY_TIMEOUT_SECONDS = 60.0
HistoryState = Literal["completed", "partial", "skipped"]


def _git(
    root: Path, *args: str, timeout: float = GIT_TIMEOUT_SECONDS
) -> subprocess.CompletedProcess[str]:
    # Local-only: never let a partial clone fetch missing objects or prompt for credentials.
    environment = os.environ | {"GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=environment,
    )


def history_window_message(findings: list[Finding]) -> str | None:
    """The window the git-history analyzer read, from its own summary evidence."""
    for finding in findings:
        if finding.id != "GIT-CONCENTRATION-001":
            continue
        for evidence in finding.evidence:
            if evidence.kind != "git_commit_summary" or evidence.detail is None:
                continue
            match = _SUMMARY.match(evidence.detail)
            if match:
                commits = int(match.group(1))
                return analyzer_window(
                    commits,
                    match.group(2),
                    match.group(3),
                    commit_limit=HISTORY_COMMIT_LIMIT,
                    limit_reached=commits >= HISTORY_COMMIT_LIMIT,
                )
    return None


def analyze_git_history(
    root: Path, since: str | None = None, until: str | None = None
) -> tuple[list[Finding], HistoryState]:
    findings, status, _ = analyze_git_history_detail(root, since, until)
    return findings, status


def analyze_git_history_detail(
    root: Path, since: str | None = None, until: str | None = None
) -> tuple[list[Finding], HistoryState, str | None]:
    """Findings, status, and the specific reason for a partial or skipped status."""
    try:
        check = _git(root, "rev-parse", "--is-inside-work-tree")
        if check.returncode or check.stdout.strip() != "true":
            return [], "skipped", "The scan root is not inside a Git work tree; no history to read."
        window_args = [f"--since={since}T00:00:00Z"] if since else []
        if until:
            # Date-only CLI bounds include the whole final UTC day.
            window_args.append(f"--until={until}T23:59:59Z")
        log_args = (
            "log",
            *window_args,
            f"--max-count={HISTORY_COMMIT_LIMIT}",
            "--format=%an%x1f%ae%x1f%cI",
            "--numstat",
        )
        history = _git(root, *log_args, timeout=HISTORY_TIMEOUT_SECONDS)
        partial_clone = bool(history.returncode) and is_partial_clone(
            lambda *args: _git(root, *args)
        )
        if partial_clone:
            history = _git(root, *raw_fallback_args(log_args), timeout=HISTORY_TIMEOUT_SECONDS)
        shallow = _git(root, "rev-parse", "--is-shallow-repository")
    except OSError:
        return [], "partial", "Git could not be started, so local history was not read."
    except subprocess.TimeoutExpired as error:
        seconds = int(error.timeout) if error.timeout else HISTORY_TIMEOUT_SECONDS
        return (
            [],
            "partial",
            (
                f"git_history timed out after {seconds} s, so contributor concentration and "
                "yearly activity were not computed; other history sections read Git "
                "separately and report their own coverage."
            ),
        )

    if history.returncode:
        return (
            [],
            "partial",
            f"git log exited with status {history.returncode}"
            + (" even in partial-clone raw mode" if partial_clone else "")
            + "; history was not read.",
        )
    commits_by_author: Counter[str] = Counter()
    commits_by_year: Counter[str] = Counter()
    files_by_year: Counter[str] = Counter()
    authors_by_year: dict[str, Counter[str]] = {}
    commit_dates: list[str] = []
    current_year: str | None = None
    for line in history.stdout.splitlines():
        if "\x1f" in line:
            author_name, author_email, authored_at = line.split("\x1f", 2)
            author_key = f"{author_name.strip().casefold()}<{author_email.strip().casefold()}>"
            commits_by_author[author_key] += 1
            try:
                parsed_date = datetime.fromisoformat(authored_at)
            except ValueError:
                current_year = None
            else:
                if parsed_date.tzinfo is None or parsed_date.utcoffset() is None:
                    current_year = None
                else:
                    normalized_date = parsed_date.astimezone(UTC)
                    current_year = str(normalized_date.year)
                    commit_dates.append(normalized_date.isoformat().replace("+00:00", "Z"))
            if current_year is not None:
                commits_by_year[current_year] += 1
                authors_by_year.setdefault(current_year, Counter())[author_key] += 1
        elif current_year is not None and partial_clone and line.startswith(":"):
            if parse_raw_line(line) is not None:
                files_by_year[current_year] += 1
        elif current_year is not None and "\t" in line:
            fields = line.split("\t", 2)
            if len(fields) == 3 and fields[2]:
                files_by_year[current_year] += 1
    if not commits_by_author:
        return [], "completed", "No commits in the requested history window."
    if not commit_dates:
        return (
            [],
            "partial",
            (
                f"{sum(commits_by_author.values()):,} commit(s) read, but none had a parseable author "
                "date; date-based activity is unavailable."
            ),
        )

    total = sum(commits_by_author.values())
    top_share = max(commits_by_author.values()) / total
    history_limited = sum(commits_by_author.values()) >= HISTORY_COMMIT_LIMIT
    shallow_history = shallow.returncode == 0 and shallow.stdout.strip() == "true"
    status: Literal["completed", "partial"] = (
        "partial" if shallow_history or history_limited or partial_clone else "completed"
    )
    period_evidence = []
    for year in sorted(commits_by_year):
        year_commits = commits_by_year[year]
        year_authors = authors_by_year[year]
        top_share_by_year = max(year_authors.values()) / year_commits
        period_evidence.append(
            Evidence(
                kind="git_activity_by_year",
                detail=(
                    f"{year}: {year_commits} commit(s), {files_by_year[year]} "
                    f"{'raw' if partial_clone else 'numstat'} file-change "
                    f"entry/entries, {len(year_authors)} author account(s), "
                    f"top account share {top_share_by_year:.0%}"
                ),
            )
        )
    findings = [
        Finding(
            id="GIT-CONCENTRATION-001",
            category="contributor_concentration",
            title="Contributor activity concentration",
            summary=(
                f"The most active author accounts for {top_share:.0%} of "
                f"{'at least ' if history_limited else ''}{total} locally available commit(s) "
                f"across {len(commits_by_author)} author account(s). Author identities are omitted by default."
            ),
            evidence=[
                Evidence(
                    kind="git_commit_summary",
                    detail=(
                        f"{total} commits; observed date range {min(commit_dates)} to {max(commit_dates)}; "
                        f"requested window since={since or 'unbounded'}, until={until or 'unbounded'}"
                    ),
                ),
                *period_evidence,
            ],
            limitations=[
                "Commit counts do not measure productivity, code quality, or individual contribution value.",
                "Author aliases are not merged; shallow clones omit history.",
                "Yearly changed-file records use Git numstat; merge commits can omit file records under Git's default merge-diff behavior.",
            ]
            + (
                [
                    f"History analysis is capped at {HISTORY_COMMIT_LIMIT:,} commits; concentration and yearly measures use the observed sample."
                ]
                if history_limited
                else []
            )
            + ([PARTIAL_CLONE_REASON] if partial_clone else []),
        )
    ]
    if history_limited:
        findings.append(
            Finding(
                id="GIT-HISTORY-LIMIT-001",
                category="history_coverage",
                title="Git history analysis reached its commit limit",
                summary=f"Analysis stopped after {HISTORY_COMMIT_LIMIT:,} commits; reported contribution measures cover only the observed sample.",
                evidence=[
                    Evidence(kind="git_history_limit", detail=f"{HISTORY_COMMIT_LIMIT} commits")
                ],
            )
        )
    if shallow_history:
        findings.append(
            Finding(
                id="GIT-SHALLOW-001",
                category="history_coverage",
                title="Git history is shallow",
                summary="The local repository contains incomplete history; contributor measures may understate activity.",
                evidence=[
                    Evidence(kind="git_repository_state", detail="is-shallow-repository=true")
                ],
            )
        )
    # The same window wording as repository and developer activity, so they compare directly.
    reasons = [
        analyzer_window(
            total,
            min(commit_dates)[:10],
            max(commit_dates)[:10],
            commit_limit=HISTORY_COMMIT_LIMIT,
            limit_reached=history_limited,
        )
    ]
    if shallow_history:
        reasons.append("The clone is shallow; earlier history is not available locally.")
    if partial_clone:
        reasons.append(PARTIAL_CLONE_REASON)
    return findings, status, " ".join(reasons)
