"""Bounded, pseudonymous author activity across exact local Git worktrees.

The public report never contains author names, email addresses, or commit IDs.
Decoder records are returned separately for an explicitly requested private export.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import secrets
import time
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.notebook import is_notebook_path
from codespyglass.developer_rework import (
    DEFAULT_WINDOW_DAYS,
    RepositoryTarget,
    collect_rework,
    failed_rework,
)
from codespyglass.discovery import detect_language, is_excluded_path
from codespyglass.file_classification import classify_file, counts_as_team_code
from codespyglass.git_history_bounds import (
    commit_limit_reason,
    deadline_label,
    stopped_reason,
)
from codespyglass.git_partial_clone import (
    PARTIAL_CLONE_REASON,
    is_partial_clone,
    raw_change_status,
    raw_fallback_args,
    unreadable_reason,
)
from codespyglass.git_stream import GitLogStream, StreamOutcome, stream_notes
from codespyglass.identity_crypto import developer_id
from codespyglass.identity_mapping import AuthorPair, IdentityMapping
from codespyglass.languages.source_origin import is_declared_vendored
from codespyglass.models import Evidence, Finding
from codespyglass.repository_activity import (
    GIT_TIMEOUT_SECONDS,
    HISTORY_COMMIT_LIMIT,
    HISTORY_TIMEOUT_SECONDS,
    MAX_GIT_OUTPUT_BYTES,
    MAX_REPOSITORIES,
    TOTAL_TIMEOUT_SECONDS,
    _git,
    _GitResult,
    _repository_path,
    _requested_date,
)

MAX_DEVELOPERS = 10_000
MAX_AREA_RECORDS = 100_000
MAX_TIMELINE_RECORDS = 100_000
MAX_REPOSITORY_DEVELOPER_RECORDS = 100_000
MAX_LANGUAGE_ACTIVITY_RECORDS = 100_000
MAX_IDENTITY_FIELD_LENGTH = 1_024
MAX_AUTHOR_ALIASES = 20_000
MAX_PATH_LENGTH = 4_096
MAX_COAUTHOR_METADATA_LENGTH = 16_384
MAX_COAUTHOR_TRAILERS = 64
_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
# File changes from a partial clone, whose line counts could not be read. Rows with any
# such entry publish additions/deletions as None (unavailable), never as zero.
_LINE_UNMEASURED = "line_unmeasured_file_entries"
_COUNTERS = (
    "commits",
    "file_change_entries",
    "additions",
    "deletions",
    "binary_file_entries",
    _LINE_UNMEASURED,
)
_CHANGE_COUNTERS = tuple(metric for metric in _COUNTERS if metric != "commits")
_CONTRIBUTION_KINDS = ("no_ai_coauthor_recorded", "ai_coauthored", "unknown")
# Exact identity addresses, not display-name or prose matching. The references
# in _coauthor_classifier describe these published conventions; none is proof
# that a self-reported trailer is authentic or that every changed line used AI.
_AI_COAUTHOR_EMAILS = frozenset(
    {
        "noreply@anthropic.com",
        "noreply@openai.com",
        "copilot@github.com",
        "223556219+copilot@users.noreply.github.com",
    }
)
_COAUTHOR_FORMAT = "%(trailers:key=Co-authored-by,separator=%x1f,key_value_separator=%x1e,unfold)"


@dataclass(frozen=True)
class DeveloperCollection:
    report: dict[str, Any]
    decoder_records: list[dict[str, Any]] = field(default_factory=list, repr=False)
    identity_map: dict[str, dict[str, str | int]] = field(default_factory=dict, repr=False)
    findings: list[Finding] = field(default_factory=list)


def _counts() -> dict[str, int]:
    return dict.fromkeys(_COUNTERS, 0)


def _public_counts(row: Mapping[str, Any], prefix: str = "") -> dict[str, Any]:
    """Drop the internal unmeasured counter unless used; then lines are unavailable."""
    unmeasured = row.get(prefix + _LINE_UNMEASURED, 0)
    published = {key: value for key, value in row.items() if key != prefix + _LINE_UNMEASURED}
    if unmeasured:
        published[prefix + "additions"] = published[prefix + "deletions"] = None
        published[prefix + _LINE_UNMEASURED] = unmeasured
    return published


def _contribution_kind(trailers: str) -> str:
    """Classify only Git's final coauthor trailers, retaining no identities."""
    if not trailers:
        return "no_ai_coauthor_recorded"
    if len(trailers) > MAX_COAUTHOR_METADATA_LENGTH:
        return "unknown"
    values = trailers.split("\x1f")
    if len(values) > MAX_COAUTHOR_TRAILERS:
        return "unknown"
    for value in values:
        key, separator, identity = value.partition("\x1e")
        if (
            not separator
            or key.casefold() != "co-authored-by"
            or any(unicodedata.category(char).startswith("C") for char in identity)
        ):
            continue
        identity = identity.strip()
        if not identity.endswith(">") or identity.count("<") != 1 or identity.count(">") != 1:
            continue
        name, email = identity[:-1].split("<", 1)
        if name.strip() and email.isascii() and email.casefold() in _AI_COAUTHOR_EMAILS:
            return "ai_coauthored"
    return "unknown"


def _coauthor_classifier() -> dict[str, Any]:
    return {
        "id": "codespyglass.git-ai-coauthor",
        "version": "1.0",
        "basis": "Final Git Co-authored-by trailers only; exact case-insensitive email match against a versioned allowlist. Display names, commit prose, code and primary author identities are not inference signals.",
        "allowlisted_identity_count": len(_AI_COAUTHOR_EMAILS),
        "maximum_trailers_per_commit": MAX_COAUTHOR_TRAILERS,
        "maximum_metadata_characters_per_commit": MAX_COAUTHOR_METADATA_LENGTH,
        "references": [
            "https://git-scm.com/docs/pretty-formats",
            "https://code.claude.com/docs/en/settings-reference",
            "https://raw.githubusercontent.com/openai/codex/e4a3612/codex-rs/core/src/commit_attribution.rs",
            "https://github.com/microsoft/vscode/issues/314311",
            "https://github.com/github-samples/copilot-workshops/blob/main/.github/copilot-instructions.md",
        ],
        "limitations": [
            "No recorded AI coauthor means only that the final trailer field was empty; it does not establish that AI was absent.",
            "An allowlisted AI identity marks the authored commit as AI-coauthored; it does not identify which lines used AI or verify the trailer's authenticity.",
            "Unlisted, malformed, oversized or unsupported nonempty coauthor metadata is unknown. A recognized AI identity takes precedence when mixed with other coauthors.",
            "Non-final text, other attribution trailers, custom identities and AI use without a coauthor trailer are not detected. Raw trailers, coauthor identities and commit bodies are not retained.",
        ],
    }


@lru_cache(maxsize=4_096)
def _historical_language(path: str | None) -> str:
    """Reuse inventory name rules without reading a historical or current file."""
    if path is None:
        return "unknown"
    # Binary numstat entries still have usable filename hints. Their unmeasured
    # line counts are recorded separately, never inferred from this label.
    item = FileInventory(path, detect_language(path), 0, 0, 0, 0)
    file_format = classify_file(item).file_format
    return "unknown" if file_format == "Unrecognized" else file_format


def _safe_path(value: str, *, allow_root: bool = False) -> str | None:
    """Keep only portable relative paths; never publish control-bearing Git paths."""
    if value == "." and allow_root:
        return value
    if (
        not value
        or len(value) > MAX_PATH_LENGTH
        or "\\" in value
        or any(unicodedata.category(character).startswith("C") for character in value)
    ):
        return None
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in value.split("/")):
        return None
    if re.match(r"^[A-Za-z]:", value):
        return None
    return path.as_posix()


def _within(path: str, parent: str) -> bool:
    return parent == "." or path == parent or path.startswith(parent + "/")


def _normal_pair(name: str, email: str) -> AuthorPair:
    return name.strip().casefold(), email.strip().casefold()


def _area(path: str, repository: str, projects: Sequence[str]) -> str:
    owners = [repository, *(project for project in projects if _within(path, project))]
    base = (
        max(owners, key=lambda value: (len(PurePosixPath(value).parts), value))
        if owners
        else repository
    )
    remainder = path if base == "." else path[len(base) + 1 :]
    directories = PurePosixPath(remainder).parts[:-1][:2]
    suffix = "/".join(directories) if directories else "(root files)"
    return suffix if base == "." else base + "/" + suffix


def _is_commit_header(previous: str | None, token: str) -> bool:
    """A commit record starts with an object id after an empty token or at the start.

    Our format writes NUL before the object id, after the previous record's NUL
    terminator, so the id follows an empty token. No path or numstat/raw token does."""
    return not previous and _SHA.fullmatch(token) is not None


@dataclass
class _RepositoryParse:
    """Per-repository tallies while commit records stream in."""

    counts: dict[str, int] = field(default_factory=_counts)
    reasons: set[str] = field(default_factory=set)
    headers: int = 0
    first: str | None = None
    last: str | None = None


class _Accumulator:
    def __init__(
        self,
        key: bytes,
        mapping: IdentityMapping,
        projects: Sequence[str],
        excludes: tuple[str, ...],
        excluded_paths: Sequence[str],
    ) -> None:
        self.key = key
        self.mapping = mapping
        self.projects = projects
        self.excludes = excludes
        self.excluded_paths = excluded_paths
        self.developers: dict[str, dict[str, Any]] = {}
        self.timeline: dict[tuple[str, str, str], int] = {}
        self.repository_developers: dict[tuple[str, str], dict[str, int]] = {}
        self.repository_developer_dates: dict[tuple[str, str], tuple[str, str]] = {}
        self.areas: dict[tuple[str, str, str], dict[str, int]] = {}
        self.language_activity: dict[tuple[str, str, str, int, str], dict[str, Any]] = {}
        self.language_activity_omitted = dict.fromkeys(_CHANGE_COUNTERS, 0)
        self.language_classified_entries = 0
        self.language_unclassified_entries = 0
        self.language_activity_limit_reached = False
        self.contribution_kind_counts = dict.fromkeys(_CONTRIBUTION_KINDS, 0)
        self.totals = _counts()
        self.alias_count = 0
        self.alias_limit_reached = False

    _FIXED = frozenset({"key", "mapping", "projects", "excludes", "excluded_paths"})

    def snapshot(self) -> dict[str, Any]:
        """A copy of every running tally, to roll back an abandoned history read."""
        return copy.deepcopy({k: v for k, v in vars(self).items() if k not in self._FIXED})

    def restore(self, snapshot: dict[str, Any]) -> None:
        vars(self).update(snapshot)

    def excluded(self, path: str) -> bool:
        # Declared vendored copies (--vendored) are upstream code, not the team's work.
        return (
            is_excluded_path(path, self.excludes)
            or any(_within(path, excluded) for excluded in self.excluded_paths)
            or is_declared_vendored(path)
        )

    def token(self, name: str, email: str) -> str:
        """The keyed pseudonymous token for an author after explicit alias mapping."""
        original = (name.strip(), email.strip())
        canonical = self.mapping.get(_normal_pair(*original), original)
        return hmac.new(
            self.key, "\0".join(_normal_pair(*canonical)).encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def author(
        self, name: str, email: str, repository: str, sha: str, timestamp: str
    ) -> str | None:
        original = (name.strip(), email.strip())
        canonical = self.mapping.get(_normal_pair(*original), original)
        token = self.token(name, email)
        if token not in self.developers:
            if len(self.developers) >= MAX_DEVELOPERS:
                return None
            self.developers[token] = {
                **_counts(),
                "name": canonical[0],
                "email": canonical[1],
                "aliases": set(),
                "repositories": set(),
                "sample_commits": [],
                "activity_by_year": {},
                "first_commit_at": timestamp,
                "last_commit_at": timestamp,
            }
        developer = self.developers[token]
        if original not in developer["aliases"]:
            if self.alias_count < MAX_AUTHOR_ALIASES:
                developer["aliases"].add(original)
                self.alias_count += 1
            else:
                self.alias_limit_reached = True
        developer["repositories"].add(repository)
        developer["first_commit_at"] = min(developer["first_commit_at"], timestamp)
        developer["last_commit_at"] = max(developer["last_commit_at"], timestamp)
        if len(developer["sample_commits"]) < 3:
            developer["sample_commits"].append(
                {
                    "repository": repository,
                    "sha": sha,
                    "author_name": original[0],
                    "author_email": original[1],
                }
            )
        return token

    def parse(
        self,
        output: str,
        repository: str,
        since: str | None,
        until: str | None,
        *,
        line_counts: bool = True,
    ) -> tuple[dict[str, int], list[str], int]:
        """Parse captured ``--numstat -z`` output, or blob-free ``--raw -z`` output."""
        state = _RepositoryParse()
        record: list[str] | None = None
        previous: str | None = None
        for token in output.split("\0"):
            if _is_commit_header(previous, token):
                if record is not None:
                    self.add_record(
                        record, state, repository, since, until, line_counts=line_counts
                    )
                record = []
            previous = token
            if record is not None:
                record.append(token)
        if record is not None:
            self.add_record(record, state, repository, since, until, line_counts=line_counts)
        return state.counts, sorted(state.reasons), state.headers

    def add_record(
        self,
        tokens: Sequence[str],
        state: _RepositoryParse,
        repository: str,
        since: str | None,
        until: str | None,
        *,
        line_counts: bool = True,
    ) -> None:
        """Aggregate one whole commit record; ``tokens[0]`` is its object id."""
        counts = state.counts
        reasons = state.reasons
        index = 0
        current: str | None = None
        touched: set[str] = set()
        current_year: str | None = None
        current_kind = "unknown"
        normalized = ""
        while index < len(tokens):
            token = tokens[index]
            index += 1
            if not token:
                continue
            # Only the record's first token is a commit header; a later object-id-shaped
            # token is a file path.
            if index == 1 and _SHA.fullmatch(token):
                current = None
                current_year = None
                current_kind = "unknown"
                touched = set()
                state.headers += 1
                if index + 4 > len(tokens):
                    reasons.add("Some commit metadata was malformed or incomplete.")
                    break
                name, email, raw_date, coauthors = tokens[index : index + 4]
                index += 4
                try:
                    stamp = datetime.fromisoformat(raw_date)
                    if stamp.tzinfo is None or stamp.utcoffset() is None:
                        raise ValueError("missing timezone")
                    stamp = stamp.astimezone(UTC)
                    normalized = stamp.isoformat().replace("+00:00", "Z")
                except (ValueError, OverflowError):
                    reasons.add(
                        "Some commit timestamps were malformed; those commits were omitted."
                    )
                    continue
                if (since and stamp.date().isoformat() < since) or (
                    until and stamp.date().isoformat() > until
                ):
                    continue
                if max(len(name), len(email)) > MAX_IDENTITY_FIELD_LENGTH:
                    reasons.add(
                        "Some author metadata exceeded the identity-field size limit; those commits were omitted."
                    )
                    continue
                current = self.author(name, email, repository, token, normalized)
                if current is None:
                    reasons.add(
                        "The developer-account collection limit was reached; later accounts were omitted."
                    )
                    continue
                if self.alias_limit_reached:
                    reasons.add(
                        "The private author-alias detail limit was reached; some alias details were omitted."
                    )
                counts["commits"] += 1
                state.first = normalized if state.first is None else min(state.first, normalized)
                state.last = normalized if state.last is None else max(state.last, normalized)
                self.totals["commits"] += 1
                self.developers[current]["commits"] += 1
                current_kind = _contribution_kind(coauthors)
                self.contribution_kind_counts[current_kind] += 1
                current_year = normalized[:4]
                yearly = self.developers[current]["activity_by_year"].setdefault(
                    current_year, {"commits": 0, "files_changed": 0}
                )
                yearly["commits"] += 1
                repo_key = (repository, current)
                if (
                    repo_key in self.repository_developers
                    or len(self.repository_developers) < MAX_REPOSITORY_DEVELOPER_RECORDS
                ):
                    self.repository_developers.setdefault(repo_key, _counts())["commits"] += 1
                    first, last = self.repository_developer_dates.get(
                        repo_key, (normalized, normalized)
                    )
                    self.repository_developer_dates[repo_key] = (
                        min(first, normalized),
                        max(last, normalized),
                    )
                else:
                    reasons.add(
                        "The repository/developer detail limit was reached; some breakdowns were omitted."
                    )
                month_key = (repository, current, normalized[:7])
                if month_key in self.timeline or len(self.timeline) < MAX_TIMELINE_RECORDS:
                    self.timeline[month_key] = self.timeline.get(month_key, 0) + 1
                else:
                    reasons.add(
                        "The monthly timeline limit was reached; some breakdowns were omitted."
                    )
                continue
            # Git adds one formatting newline before the first numstat entry.
            entry = token.removeprefix("\n")
            raw_status = None if line_counts else raw_change_status(entry)
            if raw_status is not None:
                # With -z a raw record is: meta<NUL>path<NUL>.
                if index >= len(tokens):
                    reasons.add("Some file-change metadata was malformed or incomplete.")
                    break
                fields = ["-", "-", tokens[index]]
                index += 1
            else:
                fields = entry.split("\t", 2)
            if raw_status is None and (
                len(fields) != 3
                or not all(
                    value == "-" or len(value) <= 20 and value.isascii() and value.isdigit()
                    for value in fields[:2]
                )
                or ((fields[0] == "-") != (fields[1] == "-"))
            ):
                reasons.add("Some file-change metadata was malformed or incomplete.")
                # An invalid header must never inherit the preceding author.
                current = None
                current_year = None
                continue
            raw_path = fields[2]
            if raw_status is not None and not raw_path:
                reasons.add("Some file-change metadata was malformed or incomplete.")
                current = None
                current_year = None
                continue
            if not raw_path:
                # With -z a rename is: counts<TAB><NUL>old<NUL>new<NUL>.
                if index + 2 > len(tokens):
                    reasons.add("Some renamed file paths were incomplete.")
                    break
                raw_path = tokens[index + 1]
                index += 2
            if current is None:
                continue
            safe = _safe_path(raw_path)
            full_path = safe if repository == "." else repository + "/" + safe if safe else None
            if full_path is not None and self.excluded(full_path):
                continue
            if full_path is None:
                reasons.add(
                    "Some unsafe or control-bearing file paths were omitted from area breakdowns."
                )
            unmeasured = raw_status is not None
            binary = not unmeasured and (fields[0] == "-" or fields[1] == "-")
            if current_year is not None:
                self.developers[current]["activity_by_year"][current_year]["files_changed"] += 1
            delta = {
                "file_change_entries": 1,
                "additions": 0 if binary or unmeasured else int(fields[0]),
                "deletions": 0 if binary or unmeasured else int(fields[1]),
                "binary_file_entries": int(binary),
                _LINE_UNMEASURED: int(unmeasured),
            }
            for target in (
                counts,
                self.totals,
                self.developers[current],
                self.repository_developers.get((repository, current)),
            ):
                if target is not None:
                    for metric, value in delta.items():
                        target[metric] += value
            if current_year is not None:
                language = _historical_language(full_path)
                if language == "unknown":
                    self.language_unclassified_entries += 1
                else:
                    self.language_classified_entries += 1
                language_key = (repository, current, language, int(current_year), current_kind)
                if (
                    language_key in self.language_activity
                    or len(self.language_activity) < MAX_LANGUAGE_ACTIVITY_RECORDS
                ):
                    language_row = self.language_activity.setdefault(
                        language_key,
                        {
                            **dict.fromkeys(_CHANGE_COUNTERS, 0),
                            "first_commit_at": normalized,
                            "last_commit_at": normalized,
                            "monthly_changes": {},
                        },
                    )
                    language_row["first_commit_at"] = min(
                        language_row["first_commit_at"], normalized
                    )
                    language_row["last_commit_at"] = max(language_row["last_commit_at"], normalized)
                    month = language_row["monthly_changes"].setdefault(
                        normalized[:7], dict.fromkeys(_CHANGE_COUNTERS, 0)
                    )
                    for metric, value in delta.items():
                        language_row[metric] += value
                        month[metric] += value
                else:
                    self.language_activity_limit_reached = True
                    for metric, value in delta.items():
                        self.language_activity_omitted[metric] += value
                    reasons.add(
                        "The language/year activity detail limit was reached; some breakdowns were omitted."
                    )
            if full_path is None:
                continue
            area = _area(full_path, repository, self.projects)
            area_key = (repository, current, area)
            if area_key not in self.areas and len(self.areas) >= MAX_AREA_RECORDS:
                reasons.add(
                    "The area-breakdown collection limit was reached; some area rows were omitted."
                )
                continue
            area_row = self.areas.setdefault(area_key, _counts())
            if area not in touched:
                area_row["commits"] += 1
                touched.add(area)
            for metric, value in delta.items():
                area_row[metric] += value


def _stream_developer_history(
    accumulator: _Accumulator,
    directory: Path,
    args: Sequence[str],
    repository: str,
    since: str | None,
    until: str | None,
    *,
    timeout: float,
    line_counts: bool = True,
) -> tuple[_RepositoryParse, StreamOutcome] | None:
    """Aggregate each whole commit record as Git writes it; keep no raw output."""
    if timeout <= 0:
        return None
    state = _RepositoryParse()
    with GitLogStream(
        directory, args, timeout=timeout, is_header=_is_commit_header, separator=b"\0"
    ) as stream:
        for commit in stream:
            accumulator.add_record(
                commit.tokens, state, repository, since, until, line_counts=line_counts
            )
    return state, stream.outcome


def collect_developer_report(
    root: Path,
    repositories: Sequence[str],
    *,
    since: str | None = None,
    until: str | None = None,
    seed: str | None = None,
    identity_mapping: IdentityMapping | None = None,
    project_paths: Sequence[str] = (),
    excludes: Sequence[str] = (),
    exclude_paths: Sequence[Path] = (),
    rework: bool = True,
    rework_window_days: int = DEFAULT_WINDOW_DAYS,
) -> DeveloperCollection:
    """Collect local author activity without persisting the private identity namespace.

    ``rework`` adds the per-developer line rework block (developer tracking only)."""
    lower, upper = _requested_date(since), _requested_date(until)
    if lower is not None and upper is not None and lower > upper:
        raise ValueError("history since must not follow until")
    if seed == "":
        raise ValueError("developer identity seed must not be empty")
    root = root.resolve()
    # Frozen bytes from the former product name: existing pseudonyms depend on them.
    key = (
        hmac.new(seed.encode("utf-8"), b"codescan-developer-report-v1", hashlib.sha256).digest()
        if seed is not None
        else secrets.token_bytes(32)
    )
    projects = sorted(
        {safe for value in project_paths if (safe := _safe_path(value, allow_root=True))}
    )
    excluded_paths = []
    for value in exclude_paths:
        try:
            relative = value.resolve(strict=False).relative_to(root).as_posix()
        except (OSError, ValueError, RuntimeError):
            continue
        if safe := _safe_path(relative, allow_root=True):
            excluded_paths.append(safe)
    accumulator = _Accumulator(
        key, identity_mapping or {}, projects, tuple(excludes), excluded_paths
    )
    deadline = time.monotonic() + TOTAL_TIMEOUT_SECONDS
    records: list[dict[str, Any]] = []
    directories: dict[str, Path] = {}
    seen: set[tuple[int, int]] = set()
    attempted = 0
    for index, requested in enumerate(sorted(set(repositories)), 1):
        directory, relative = _repository_path(root, requested, index)
        safe_relative = _safe_path(relative, allow_root=True)
        if safe_relative is None:
            directory, relative = None, f"unavailable-{index}"
        record: dict[str, Any] = {
            "path": relative,
            "name": PurePosixPath(relative).name if relative != "." else "Root repository",
            "status": "skipped",
            "reason": None,
            "commits": None,
            "shallow": None,
            "commit_limit_reached": False,
            "first_commit_at": None,
            "last_commit_at": None,
        }
        if directory is None:
            record["reason"] = (
                "The requested repository is unavailable or outside the scan boundary."
            )
            records.append(record)
            continue
        try:
            stat = directory.stat()
        except OSError:
            record.update(status="partial", reason="The repository folder could not be inspected.")
            records.append(record)
            continue
        inode = (stat.st_dev, stat.st_ino)
        if inode in seen:
            continue
        seen.add(inode)
        records.append(record)
        if accumulator.excluded(relative):
            record["reason"] = (
                "The repository is in a folder declared vendored (--vendored)."
                if is_declared_vendored(relative)
                else "The repository was excluded from this scan."
            )
            continue
        if attempted >= MAX_REPOSITORIES or time.monotonic() >= deadline:
            record["status"] = "partial"
            record["reason"] = "The repository-count or total-time collection limit was reached."
            continue
        attempted += 1
        directories[relative] = directory

        def run(*args: str, _directory: Path = directory) -> _GitResult:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return _GitResult(
                    None, reason="The total developer-activity time budget was exhausted."
                )
            return _git(
                _directory,
                *args,
                timeout=min(GIT_TIMEOUT_SECONDS, remaining),
                max_output_bytes=MAX_GIT_OUTPUT_BYTES,
            )

        marker = directory / ".git"
        if marker.is_symlink() or not (marker.is_dir() or marker.is_file()):
            record["reason"] = "No Git worktree marker exists at this exact folder."
            continue
        check = run("rev-parse", "--show-toplevel")
        try:
            exact = check.returncode == 0 and Path(check.stdout.strip()).resolve() == directory
        except (OSError, ValueError, RuntimeError):
            exact = False
        if not exact:
            record.update(
                status="partial" if check.reason else "skipped",
                reason=check.reason or "This is not an independently readable Git worktree root.",
            )
            continue
        shallow_result = run("rev-parse", "--is-shallow-repository")
        shallow = shallow_result.stdout.strip()
        record["shallow"] = (
            shallow == "true"
            if shallow_result.returncode == 0 and shallow in {"true", "false"}
            else None
        )
        head = run("rev-parse", "--verify", "HEAD")
        if head.reason:
            record.update(status="partial", reason=head.reason)
            continue
        state = _RepositoryParse()
        line_counts = True
        outcome: StreamOutcome | None = None
        stop: str | None = None
        if head.returncode:
            refs = run("for-each-ref", "--count=1", "--format=%(refname)")
            if refs.returncode != 0 or refs.stdout.strip():
                record.update(
                    status="partial",
                    reason=refs.reason or "The selected worktree HEAD could not be read.",
                )
                continue
        else:
            # Unlike --since, this keeps traversing through backdated ancestors.
            window = [f"--since-as-filter={since}T00:00:00Z"] if since else []
            if until:
                window.append(f"--until={until}T23:59:59Z")
            log_args = (
                "-c",
                "log.mailmap=false",
                "-c",
                "trailer.separators=:",
                "log",
                *window,
                f"--max-count={HISTORY_COMMIT_LIMIT}",
                "--format=%x00%H%x00%an%x00%ae%x00%cI%x00" + _COAUTHOR_FORMAT + "%x00",
                "--numstat",
                "-z",
                "--find-renames",
                "-l1000",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--no-decorate",
                "--no-notes",
                "--diff-merges=off",
            )
            # Records aggregate into the shared accumulator as they stream, so a numstat
            # read a partial clone may abandon needs a snapshot to roll back to.
            partial_clone = is_partial_clone(run)
            snapshot = accumulator.snapshot() if partial_clone else None
            timeout = min(HISTORY_TIMEOUT_SECONDS, deadline - time.monotonic())
            read = _stream_developer_history(
                accumulator, directory, log_args, relative, since, until, timeout=timeout
            )
            if read is not None and read[1].returncode not in (0, None) and snapshot is not None:
                accumulator.restore(snapshot)
                timeout = min(HISTORY_TIMEOUT_SECONDS, deadline - time.monotonic())
                line_counts = False
                read = _stream_developer_history(
                    accumulator,
                    directory,
                    raw_fallback_args(log_args),
                    relative,
                    since,
                    until,
                    timeout=timeout,
                    line_counts=False,
                )
            if read is None:
                record.update(
                    status="partial",
                    reason="The total developer-activity time budget was exhausted.",
                )
                continue
            state, outcome = read
            stop = stopped_reason(
                outcome,
                state.counts["commits"],
                state.first,
                state.last,
                commit_limit=HISTORY_COMMIT_LIMIT,
                deadline=deadline_label(timeout, HISTORY_TIMEOUT_SECONDS, TOTAL_TIMEOUT_SECONDS),
                since=since,
                until=until,
            )
            if stop and not state.headers:
                record.update(
                    status="partial",
                    reason=(
                        stop
                        if outcome.timed_out
                        else outcome.reason or unreadable_reason(outcome.category)
                    ),
                )
                continue
        counts = state.counts
        reasons = sorted(state.reasons)
        if not line_counts:
            reasons.insert(0, PARTIAL_CLONE_REASON)
        if stop:
            reasons.insert(0, stop)
        record.update(_public_counts(counts))
        record["first_commit_at"] = state.first
        record["last_commit_at"] = state.last
        record["commit_limit_reached"] = state.headers >= HISTORY_COMMIT_LIMIT
        if record["commit_limit_reached"]:
            reasons.append(
                commit_limit_reason(
                    counts["commits"],
                    state.first,
                    state.last,
                    commit_limit=HISTORY_COMMIT_LIMIT,
                    since=since,
                    until=until,
                )
            )
        if record["shallow"] is True:
            reasons.append("The local clone is shallow; earlier history is unavailable.")
        elif record["shallow"] is None:
            reasons.append("The shallow-history state could not be established.")
        if outcome is not None:
            reasons.extend(stream_notes(outcome))
        record.update(
            status="partial" if reasons else "completed", reason=" ".join(reasons) or None
        )

    aliases = {
        token: f"dev{index:02d}" for index, token in enumerate(sorted(accumulator.developers), 1)
    }
    developers = []
    decoder_records = []
    identity_map: dict[str, dict[str, str | int]] = {}
    evidence: list[Evidence] = []
    for token in sorted(accumulator.developers):
        private = accumulator.developers[token]
        identifier = aliases[token]
        label = "dev " + identifier[3:]
        developers.append(
            {
                "id": identifier,
                "label": label,
                **_public_counts({metric: private[metric] for metric in _COUNTERS}),
                "first_commit_at": private["first_commit_at"],
                "last_commit_at": private["last_commit_at"],
                "repository_count": len(private["repositories"]),
            }
        )
        decoder_records.append(
            {
                "id": identifier,
                "label": label,
                "name": private["name"],
                "email": private["email"],
                "aliases": [
                    {"name": name, "email": email} for name, email in sorted(private["aliases"])
                ],
                "repositories": sorted(private["repositories"]),
                "sample_commits": private["sample_commits"],
            }
        )
        if seed is not None:
            stable_identifier = developer_id(private["name"], private["email"], seed)
            yearly = private["activity_by_year"]
            lines_measured = not private[_LINE_UNMEASURED]
            # Unavailable line counts are omitted from the private map, never zero.
            line_fields: dict[str, str | int] = (
                {"additions": private["additions"], "deletions": private["deletions"]}
                if lines_measured
                else {}
            )
            identity_map[stable_identifier] = {
                "name": private["name"],
                "email": private["email"],
                "commits": private["commits"],
                "files_changed": private["file_change_entries"],
                **line_fields,
                "activity_by_year": json.dumps(yearly, sort_keys=True, separators=(",", ":")),
                "aliases": json.dumps(
                    sorted(private["aliases"]), ensure_ascii=False, separators=(",", ":")
                ),
                "display_label": label,
                "report_developer_id": identifier,
            }
            yearly_summary = "; ".join(
                f"{year}: {values['commits']} commit(s), {values['files_changed']} file change(s)"
                for year, values in sorted(yearly.items())
            )
            evidence.append(
                Evidence(
                    kind="developer_activity",
                    detail=(
                        f"{stable_identifier} ({label}): {private['commits']} commit(s), "
                        f"{private['file_change_entries']} file change(s), "
                        + (
                            f"+{private['additions']}/-{private['deletions']} lines"
                            if lines_measured
                            else "line counts unavailable"
                        )
                        + f"; by year {yearly_summary}"
                    ),
                )
            )
    measured = sum(record["commits"] is not None for record in records)
    rework_block = (
        _collect_rework(
            accumulator,
            records,
            directories,
            {token: (aliases[token], "dev " + aliases[token][3:]) for token in aliases},
            since=since,
            until=until,
            window_days=rework_window_days,
        )
        if rework
        else None
    )
    status = (
        "skipped"
        if not measured and all(record["status"] == "skipped" for record in records)
        else "completed"
        if records and all(record["status"] == "completed" for record in records)
        else "partial"
    )
    observed_dates = [
        value
        for developer in developers
        for value in (developer["first_commit_at"], developer["last_commit_at"])
    ]
    report: dict[str, Any] = {
        "version": "1.0",
        "collected_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "status": status,
        "identity_mode": "seeded" if seed is not None else "scan_local",
        "since": since,
        "until": until,
        "time_basis": "UTC committer timestamp; attributed to commit author",
        "first_commit_at": min(observed_dates) if observed_dates else None,
        "last_commit_at": max(observed_dates) if observed_dates else None,
        "totals": {
            **_public_counts(accumulator.totals),
            "commits": accumulator.totals["commits"] if measured else None,
            "developers": len(developers),
            "repositories": measured,
        },
        "developers": developers,
        "repositories": records,
        "timeline": [
            {
                "repository": repository,
                "developer_id": aliases[token],
                "month": month,
                "commits": commits,
            }
            for (repository, token, month), commits in sorted(
                accumulator.timeline.items(),
                key=lambda item: (item[0][2], item[0][0], aliases[item[0][1]]),
            )
        ],
        "repository_developers": [
            {
                "repository": repository,
                "developer_id": aliases[token],
                **_public_counts(counts),
                "first_commit_at": accumulator.repository_developer_dates[(repository, token)][0],
                "last_commit_at": accumulator.repository_developer_dates[(repository, token)][1],
            }
            for (repository, token), counts in sorted(
                accumulator.repository_developers.items(),
                key=lambda item: (item[0][0], aliases[item[0][1]]),
            )
        ],
        "areas": [
            {
                "repository": repository,
                "developer_id": aliases[token],
                "area": area,
                **_public_counts(counts),
            }
            for (repository, token, area), counts in sorted(
                accumulator.areas.items(),
                key=lambda item: (item[0][0], item[0][2], aliases[item[0][1]]),
            )
        ],
        "language_activity": [
            {
                "repository": repository,
                "developer_id": aliases[token],
                "language": language,
                "year": year,
                "contribution_kind": contribution_kind,
                **_public_counts(
                    {key: value for key, value in counts.items() if key != "monthly_changes"}
                ),
                "monthly_changes": [
                    {"month": month, **_public_counts(changes)}
                    for month, changes in sorted(counts["monthly_changes"].items())
                ],
            }
            for (repository, token, language, year, contribution_kind), counts in sorted(
                accumulator.language_activity.items(),
                key=lambda item: (
                    item[0][3],
                    item[0][0],
                    aliases[item[0][1]],
                    item[0][2],
                    item[0][4],
                ),
            )
        ],
        "language_activity_coverage": {
            "status": (
                "partial"
                if status == "partial"
                or accumulator.language_unclassified_entries
                or accumulator.language_activity_limit_reached
                or accumulator.contribution_kind_counts["unknown"]
                else status
            ),
            "basis": "Observed Git numstat file changes, grouped by UTC committer year and attributed to the commit author; additions and deletions measure text lines.",
            "classification": "Deterministic inventory extension mapping and file-format name/path rules applied to the recorded Git path; no historical source or current working-tree files are read.",
            "file_change_entries": accumulator.totals["file_change_entries"],
            "binary_file_entries": accumulator.totals["binary_file_entries"],
            **(
                {_LINE_UNMEASURED: accumulator.totals[_LINE_UNMEASURED]}
                if accumulator.totals[_LINE_UNMEASURED]
                else {}
            ),
            "classified_file_change_entries": accumulator.language_classified_entries,
            "unclassified_file_change_entries": accumulator.language_unclassified_entries,
            "reported_file_change_entries": (
                accumulator.totals["file_change_entries"]
                - accumulator.language_activity_omitted["file_change_entries"]
            ),
            **_public_counts(
                {
                    "omitted_" + metric: value
                    for metric, value in accumulator.language_activity_omitted.items()
                },
                prefix="omitted_",
            ),
            "row_limit": MAX_LANGUAGE_ACTIVITY_RECORDS,
            "row_limit_reached": accumulator.language_activity_limit_reached,
            "maximum_months_per_row": 12,
            "coauthor_classifier": _coauthor_classifier(),
            "contribution_kind_counts": accumulator.contribution_kind_counts,
            "limitations": [
                "Language and file-format labels are filename/path hints, not parsed language verification. Unsafe or unrecognized paths use unknown without publishing the path.",
                "Renames are attributed once to the destination filename, including changes between extensions; deletions use the recorded deleted filename, even when it no longer exists.",
                "Binary file-change entries have no measured additions or deletions. Their zero text-line counts do not mean the binary content was unchanged.",
                "Merge file diffs are omitted. Requested path exclusions, declared vendored folders and the same bounded history sample apply; tracked documentation, generated files and other formats can contribute.",
                "Added and removed lines count changes across commits, not unique current lines, source authorship, productivity or code quality.",
                "Contribution kinds describe recorded AI coauthor metadata, not human-only work or the share of lines generated by AI. Coauthor classification counts include empty and merge commits that may have no line-change row.",
                "Each annual row retains at most 12 monthly buckets whose counts sum to the row totals. Row dates cover commits contributing file changes to that row; repository/developer dates include every observed commit.",
                f"At most {MAX_LANGUAGE_ACTIVITY_RECORDS:,} developer/repository/language/year/contribution-kind rows and 12 months per retained row are kept. Existing rows continue accumulating after the limit; omitted counters preserve reconciliation to observed totals.",
            ],
        },
        "limitations": [
            "Read-only local HEAD history only; remote branches, reviews, deployments and uncommitted changes are not queried.",
            "Developer aliases represent exact normalized author name/email pairs, with only explicitly supplied aliases merged. They are not verified people or employee headcounts.",
            "Aliases are fixed within this report. Generic dev numbers can change on later scans, including seeded scans when the observed roster changes.",
            "Scan-local identity keys and raw identity mappings are not stored in the public report. Commit patterns can still be identifying; this is pseudonymization, not anonymity.",
            "Commit totals sum repository-commit records; shared history in clones or worktrees can count more than once.",
            "Activity describes recorded contributions, not productivity, quality, expertise, current ownership or employment status.",
            "Areas are directory-path proxies: up to two directory segments below the deepest known project, anchored within each repository. They are not verified business functions.",
            "One commit can touch several areas; area commit counts overlap and must not be summed as distinct commits. Renames are attributed once to their destination area.",
            "File counts are numstat change entries, not unique files. Binary changes have no measured line additions/deletions. Merge commits count, but merge file diffs are omitted.",
            "File/line and area counts exclude requested paths and declared vendored folders (--vendored); commit totals still include commits touching only those paths. Tracked documentation, generated files and other file types can contribute.",
            f"Collection is bounded to {MAX_REPOSITORIES} repositories, {HISTORY_COMMIT_LIMIT:,} commits per repository (streamed, so output size does not limit history), {HISTORY_TIMEOUT_SECONDS:g} seconds per history read and {TOTAL_TIMEOUT_SECONDS:g} seconds overall; incomplete coverage is marked partial with the commits and dates read.",
        ],
    }
    if rework_block is not None:
        report["rework"] = rework_block
    findings = (
        [
            Finding(
                id="GIT-DEVELOPER-ACTIVITY-001",
                category="developer_activity",
                title="Developer activity by pseudonymous ID",
                summary="Bounded local Git activity is grouped by seed-scoped pseudonymous IDs.",
                evidence=evidence,
                limitations=report["limitations"],
            )
        ]
        if evidence
        else []
    )
    return DeveloperCollection(report, decoder_records, identity_map, findings)


def _collect_rework(
    accumulator: _Accumulator,
    records: Sequence[Mapping[str, Any]],
    directories: Mapping[str, Path],
    aliases: Mapping[str, tuple[str, str]],
    *,
    since: str | None,
    until: str | None,
    window_days: int,
) -> dict[str, Any]:
    """Line rework for the repositories this collection read, under the same aliases."""
    targets = []
    for record in records:
        path = str(record["path"])
        directory = directories.get(path)
        if directory is None or not record.get("commits"):
            targets.append(
                RepositoryTarget(
                    path,
                    None,
                    record.get("reason")
                    or "No commits were observed for this repository in the requested window.",
                )
            )
        else:
            targets.append(RepositoryTarget(path, directory))
    languages: dict[str, str | None] = {}

    def classify(path: str) -> str | None:
        if path not in languages:
            if len(languages) >= 65_536:
                languages.clear()
            safe = _safe_path(path)
            language = None
            if safe is not None and not accumulator.excluded(safe) and counts_as_team_code(safe):
                selected = classify_file(FileInventory(safe, detect_language(safe), 0, 0, 0, 0))
                if selected.category == "source_code" and not is_notebook_path(safe):
                    language = selected.file_format
            languages[path] = language
        return languages[path]

    def identify(name: str, email: str) -> str | None:
        if max(len(name), len(email)) > MAX_IDENTITY_FIELD_LENGTH:
            return None
        token = accumulator.token(name, email)
        return token if token in aliases else None

    def run_for(directory: Path, deadline: float) -> Any:
        def run(*args: str) -> _GitResult:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return _GitResult(None, reason="The total rework time budget was exhausted.")
            return _git(
                directory,
                *args,
                timeout=min(GIT_TIMEOUT_SECONDS, remaining),
                max_output_bytes=MAX_GIT_OUTPUT_BYTES,
            )

        return run

    try:
        return collect_rework(
            targets,
            identify=identify,
            classify=classify,
            aliases=aliases,
            run_for=run_for,
            since=since,
            until=until,
            window_days=window_days,
        )
    except ValueError:
        raise
    except Exception:  # noqa: BLE001 - a rework failure must not discard developer activity
        return failed_rework(
            window_days,
            since,
            until,
            "Rework collection failed; no rework figures are available.",
        )
