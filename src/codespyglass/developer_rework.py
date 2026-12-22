"""How long each developer's lines survive, and who rewrites or removes them (#165).

One streamed ``git log --reverse --topo-order -p -U0 -w --find-renames`` pass per
repository replays every commit's hunks, oldest first, over a line-ownership map.
Each map entry is a shared line record: who added the line (pseudonymous token),
when, and a whitespace-free content key. When a later commit removes or rewrites
the line, the record ends with that commit's author and time:

- **self-rework**: the same developer, within the window (default 21 days);
- **rework by others**: a different author within the window (bots are a tagged subset);
- **long-lived**: the line survived the window (it may have changed later).

Lines added less than a window before the observation end are **pending**; lines
whose ownership could not be followed (merge conflicts, inconsistent history,
limits) are **untracked**. Neither is in a share's denominator.

Noise rules. ``-w`` hides whitespace-only edits. A hunk whose removed and added
text are identical once all whitespace is removed is a formatting change and keeps
its owners. A non-trivial line removed and re-added in the same commit (a move,
within or across files) keeps its record. Renames keep their records. Merge
commits never author or rework lines: their first-parent diff only carries the
merged branch's records forward. Revert commits rework the lines they remove
(tagged ``revert``) and author nothing. Bot authors (:mod:`codespyglass.author_kinds`)
author no counted lines; their removals are rework by others, tagged ``bot``.
Paths are filtered by the caller (generated, vendored, excluded and non-source
files are skipped). Blank lines are tracked for positions but never counted.

Every map version is keyed by blob id, so commits on parallel branches apply to the
right parent version. When no version is known (history before the window, an
evicted or inconsistent version), the file's earlier lines are of unknown
ownership and are never counted. Removed text is checked against each record's
content key, and a mismatch drops ownership for that file instead of guessing.

Bounds: commits, line records, tracked lines, lines per file, cached versions, lines
per commit, time per repository and overall. Every stop is an explicit state; a
repository whose history was not read reports null figures, never zero. Git runs
read-only with an argument array, a deadline and no lazy fetch; errors are mapped
to fixed categories. No names, emails, commit ids, paths or source text leave this
module: callers pass a pseudonymous ``identify`` function and receive aggregates.
"""

from __future__ import annotations

import re
import time
from collections import Counter, OrderedDict, deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from codespyglass.author_kinds import AuthorPredicate, bot_classifier, is_bot_author
from codespyglass.git_history_bounds import covered_window
from codespyglass.git_partial_clone import is_partial_clone, unreadable_reason
from codespyglass.git_stream import GitLogStream, stream_notes

REWORK_CONTRACT_VERSION = "1.0"
DEFAULT_WINDOW_DAYS = 21
MAX_WINDOW_DAYS = 365
MIN_CLASSIFIED_LINES = 50
MIN_AUTHORING_COMMITS = 3
COMMIT_LIMIT = 5_000
LINE_RECORD_LIMIT = 2_000_000
TRACKED_LINE_LIMIT = 4_000_000
FILE_LINE_LIMIT = 100_000
VERSION_CACHE_LINES = 2_000_000
RECENT_VERSIONS_PER_PATH = 8
MAX_COMMIT_LINES = 200_000
MAX_COMMIT_BYTES = 32 * 1024 * 1024
READ_TIMEOUT_SECONDS = 60.0
TOTAL_TIMEOUT_SECONDS = 90.0
MAX_SHALLOW_FILE_BYTES = 16 * 1024 * 1024
# Lines shorter than this once whitespace is removed ("}", "end") are not move-matched.
_MIN_MOVE_KEY = 4
_BOT = "\0bot"
_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_HUNK = re.compile(r"@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@")
_INDEX = re.compile(r"index ([0-9a-f]+)\.\.([0-9a-f]+)")
_REVERT = re.compile(r'revert(?:s|ed)?\b|reapply "', re.IGNORECASE)
_STATES = (
    "completed",
    "shallow",
    "limit_reached",
    "timed_out",
    "partial_clone",
    "history_unavailable",
    "skipped",
)

# path -> language label when the path is in scope for rework, else None.
PathClassifier = Callable[[str], str | None]
# (name, email) -> pseudonymous token, or None when the author is not on the roster.
Identify = Callable[[str, str], str | None]


class _Line:
    """One added line: shared by every map version that still contains it."""

    __slots__ = (
        "actor",
        "at",
        "counted",
        "ended_at",
        "key",
        "language",
        "lost_at",
        "owner",
        "repository",
        "revert",
    )

    def __init__(self, key: str) -> None:
        self.key = key
        self.owner: str | None = None
        self.at = 0.0
        self.counted = False
        self.language = ""
        self.repository = ""
        self.ended_at: float | None = None
        self.actor: str | None = None
        self.revert = False
        self.lost_at: float | None = None

    @property
    def live(self) -> bool:
        return self.ended_at is None and self.lost_at is None


_Slot = _Line | None
_Version = tuple[list[_Slot], bool]  # (lines, open tail: unknown lines may follow)


class _Desync(Exception):
    """A diff does not fit the known version of its file."""


class _Stop(Exception):
    """A tracking bound was reached; stop reading this repository."""


@dataclass
class _Hunk:
    old_start: int
    old_count: int
    new_count: int
    removed: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)


@dataclass
class _FileDiff:
    old_path: str | None = None
    new_path: str | None = None
    old_blob: str | None = None
    new_blob: str | None = None
    binary: bool = False
    renamed: bool = False
    hunks: list[_Hunk] = field(default_factory=list)


def _key(text: str) -> str:
    return "".join(text.split())


def _zero(blob: str | None) -> bool:
    return blob is None or not blob.strip("0")


def _unquote(value: str) -> str:
    """Undo Git's C-style quoting of unusual paths (core.quotePath)."""
    value = value.rstrip("\t")
    if len(value) < 2 or value[0] != '"' or value[-1] != '"':
        return value
    body, out, index = value[1:-1], bytearray(), 0
    escapes = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11, "\\": 92, '"': 34}
    while index < len(body):
        char = body[index]
        if char == "\\" and index + 1 < len(body):
            following = body[index + 1]
            octal = body[index + 1 : index + 4]
            if len(octal) == 3 and all(digit in "01234567" for digit in octal):
                out.append(int(octal, 8) & 0xFF)
                index += 4
                continue
            if following in escapes:
                out.append(escapes[following])
                index += 2
                continue
        out.extend(char.encode("utf-8"))
        index += 1
    return out.decode("utf-8", "replace")


def _diff_path(value: str, prefix: str) -> str | None:
    value = _unquote(value)
    if value == "/dev/null":
        return None
    return value.removeprefix(prefix)


def _git_header_paths(rest: str) -> tuple[str | None, str | None]:
    """Paths from ``diff --git a/X b/Y`` when no other line names them (mode-only changes)."""
    if rest.startswith('"'):
        end = rest.find('" ', 1)
        if end > 0:
            return _diff_path(rest[: end + 1], "a/"), _diff_path(rest[end + 2 :], "b/")
        return None, None
    # "a/X b/X": both halves name the same path X, so its length is fixed.
    if rest.startswith("a/") and (len(rest) - 5) % 2 == 0 and len(rest) > 5:
        half = (len(rest) - 5) // 2 + 2
        left, right = rest[:half], rest[half + 1 :]
        if rest[half] == " " and right.startswith("b/") and left[2:] == right[2:]:
            return left[2:], right[2:]
    return None, None


def parse_commit_diff(lines: Iterable[str]) -> list[_FileDiff]:
    """Parse the ``-p -U0 --full-index`` body of one commit into file diffs."""
    files: list[_FileDiff] = []
    current: _FileDiff | None = None
    hunk: _Hunk | None = None
    for line in lines:
        if line.startswith("diff --git "):
            current = _FileDiff()
            current.old_path, current.new_path = _git_header_paths(line[11:])
            files.append(current)
            hunk = None
            continue
        if current is None:
            continue
        if hunk is not None:
            if line.startswith("+"):
                hunk.added.append(line[1:])
                continue
            if line.startswith("-"):
                hunk.removed.append(line[1:])
                continue
            if line.startswith("\\"):
                continue
        if line.startswith("@@ "):
            match = _HUNK.match(line)
            if match is None:
                raise _Desync
            hunk = _Hunk(
                int(match.group(1)), int(match.group(2) or "1"), int(match.group(4) or "1")
            )
            current.hunks.append(hunk)
        elif line.startswith("index "):
            index = _INDEX.match(line)
            if index:
                current.old_blob, current.new_blob = index.group(1), index.group(2)
        elif line.startswith("--- "):
            current.old_path = _diff_path(line[4:], "a/")
        elif line.startswith("+++ "):
            current.new_path = _diff_path(line[4:], "b/")
        elif line.startswith("rename from "):
            current.old_path, current.renamed = _unquote(line[12:]), True
        elif line.startswith("rename to "):
            current.new_path, current.renamed = _unquote(line[10:]), True
        elif line.startswith("new file mode"):
            current.old_path = None
        elif line.startswith("deleted file mode"):
            current.new_path = None
        elif line.startswith("Binary files ") or line == "GIT binary patch":
            current.binary = True
    return files


@dataclass
class _Commit:
    sha: str
    parents: list[str]
    name: str
    email: str
    at: float
    subject: str


def _parse_header(token: str) -> _Commit | None:
    parts = token[1:].split("\x1f", 5)
    if len(parts) != 6 or not _SHA.fullmatch(parts[0]):
        return None
    try:
        stamp = datetime.fromisoformat(parts[4])
        if stamp.tzinfo is None or stamp.utcoffset() is None:
            return None
    except (ValueError, OverflowError):
        return None
    parents = [value for value in parts[1].split() if _SHA.fullmatch(value)]
    return _Commit(parts[0], parents, parts[2], parts[3], stamp.timestamp(), parts[5])


def _iso(value: float | None) -> str | None:
    if value is None:
        return None
    return datetime.fromtimestamp(value, UTC).isoformat().replace("+00:00", "Z")


@dataclass
class _RepositoryResult:
    path: str
    state: str = "completed"
    reasons: list[str] = field(default_factory=list)
    commits_read: int | None = None
    first: float | None = None
    last: float | None = None
    observation_end: float | None = None
    shallow: bool | None = None
    partial_clone: bool = False
    commit_limit_reached: bool = False
    line_limit_reached: bool = False
    timed_out: bool = False
    counters: Counter[str] = field(default_factory=Counter)

    @property
    def measured(self) -> bool:
        return self.commits_read is not None


class _Walk:
    """Replay one repository's history over a line-ownership map."""

    def __init__(
        self,
        collector: _Collector,
        repository: str,
        result: _RepositoryResult,
        shallow_boundary: frozenset[str],
    ) -> None:
        self.collector = collector
        self.repository = repository
        self.result = result
        self.shallow_boundary = shallow_boundary
        self.versions: OrderedDict[str, _Version] = OrderedDict()
        self.cache_lines = 0
        self.current: dict[str, tuple[str | None, list[_Slot], bool]] = {}
        self.current_lines = 0
        self.recent: dict[str, deque[str]] = {}
        self.oversized_paths: set[str] = set()
        self.counters = result.counters

    # --- map maintenance -------------------------------------------------------------

    def _cache(self, blob: str | None, version: _Version) -> None:
        if _zero(blob) or blob is None:
            return
        previous = self.versions.pop(blob, None)
        if previous is not None:
            self.cache_lines -= len(previous[0])
        self.versions[blob] = version
        self.cache_lines += len(version[0])
        while self.cache_lines > VERSION_CACHE_LINES and len(self.versions) > 1:
            _, evicted = self.versions.popitem(last=False)
            self.cache_lines -= len(evicted[0])

    def _set_current(self, path: str, blob: str | None, version: _Version) -> None:
        self._forget(path, None)
        lines, open_tail = version
        if len(lines) > FILE_LINE_LIMIT:
            self.oversized_paths.add(path)
            self.counters["oversized_file_versions"] += 1
            return
        self.current[path] = (blob, lines, open_tail)
        self.current_lines += len(lines)
        if blob is not None and not _zero(blob):
            self.recent.setdefault(path, deque(maxlen=RECENT_VERSIONS_PER_PATH)).append(blob)
        if self.current_lines > TRACKED_LINE_LIMIT:
            self.result.line_limit_reached = True
            raise _Stop

    def _forget(self, path: str | None, lost_at: float | None) -> None:
        """Drop a path's current version; live records in it become untracked at ``lost_at``."""
        if path is None or path not in self.current:
            return
        _, lines, _ = self.current.pop(path)
        self.current_lines -= len(lines)
        if lost_at is not None:
            for record in lines:
                if record is not None and record.live:
                    record.lost_at = lost_at

    def _base(self, diff: _FileDiff, source_known: bool) -> tuple[list[_Slot], bool]:
        """(lines copy, open tail) for the diff's parent version.

        An added file starts empty; an unknown parent has unknown lines (open tail)."""
        if not source_known:
            return [], True
        if diff.old_path is None:
            return [], False
        if diff.old_blob is not None and diff.old_blob in self.versions:
            self.versions.move_to_end(diff.old_blob)
            lines, open_tail = self.versions[diff.old_blob]
            return list(lines), open_tail
        known = self.current.get(diff.old_path)
        if known is not None:
            return list(known[1]), known[2]
        return [], True

    # --- applying one file diff ------------------------------------------------------

    @staticmethod
    def _apply(
        base: list[_Slot], open_tail: bool, hunks: Sequence[_Hunk]
    ) -> tuple[list[_Slot], list[_Line], list[tuple[list[_Slot], int, _Line]], int, list[_Line]]:
        """Return (new lines, removed records, placeholders, formatting lines, dropped).

        Placeholders are new records for added lines, with their position so a move can
        later swap in the removed record. Raises :class:`_Desync` on inconsistency."""
        new: list[_Slot] = []
        removed: list[_Line] = []
        placeholders: list[tuple[list[_Slot], int, _Line]] = []
        formatting = 0
        dropped: list[_Line] = []
        cursor = 0
        for hunk in hunks:
            count = hunk.old_count
            if count != len(hunk.removed) or hunk.new_count != len(hunk.added):
                raise _Desync
            start = hunk.old_start - 1 if count else hunk.old_start
            if start < cursor or start < 0:
                raise _Desync
            if start + count > len(base):
                if not open_tail:
                    raise _Desync
                base.extend([None] * (start + count - len(base)))
            new.extend(base[cursor:start])
            old_slice = base[start : start + count]
            removed_keys = [_key(text) for text in hunk.removed]
            for record, key in zip(old_slice, removed_keys, strict=True):
                if record is not None and record.key != key:
                    raise _Desync
            added_keys = [_key(text) for text in hunk.added]
            if count and added_keys and "".join(removed_keys) == "".join(added_keys):
                # Formatting only: the same text reflowed keeps its owners.
                formatting += max(count, len(added_keys))
                for index, key in enumerate(added_keys):
                    carried = old_slice[index] if index < count else None
                    if carried is not None:
                        carried.key = key
                    new.append(carried)
                dropped.extend(
                    record for record in old_slice[len(added_keys) :] if record is not None
                )
            else:
                removed.extend(record for record in old_slice if record is not None)
                for key in added_keys:
                    record = _Line(key)
                    placeholders.append((new, len(new), record))
                    new.append(record)
            cursor = start + count
        new.extend(base[cursor:])
        return new, removed, placeholders, formatting, dropped

    def _diff_once(
        self, diff: _FileDiff, at: float, source_known: bool
    ) -> tuple[list[_Slot], bool, list[_Line], list[tuple[list[_Slot], int, _Line]]]:
        base, open_tail = self._base(diff, source_known)
        try:
            new, removed, placeholders, formatting, dropped = self._apply(
                list(base), open_tail, diff.hunks
            )
        except _Desync:
            if open_tail and not base:
                raise
            # The known version did not fit: ownership for this file restarts unknown.
            self.counters["desynchronised_file_changes"] += 1
            self._forget(diff.old_path, at)
            open_tail = True
            new, removed, placeholders, formatting, dropped = self._apply([], True, diff.hunks)
        self.counters["formatting_only_lines"] += formatting
        for record in dropped:
            if record.live:
                record.lost_at = at
        return new, open_tail, removed, placeholders

    # --- commits ---------------------------------------------------------------------

    def commit(self, header: _Commit, body: Sequence[str]) -> None:
        collector = self.collector
        try:
            diffs = parse_commit_diff(body)
        except _Desync:
            self.counters["malformed_commits"] += 1
            self._reset(header.at)
            return
        merge = len(header.parents) > 1
        boundary = header.sha in self.shallow_boundary
        revert = not merge and bool(_REVERT.match(header.subject.strip()))
        if merge:
            self.counters["merge_commits"] += 1
        if revert:
            self.counters["revert_commits"] += 1
        author = collector.author(header.name, header.email)
        removed_all: list[_Line] = []
        placeholders_all: list[tuple[list[_Slot], int, _Line, str | None]] = []
        for diff in diffs:
            try:
                self._file(diff, header, merge, removed_all, placeholders_all)
            except _Desync:
                self.counters["malformed_file_changes"] += 1
                self._forget(diff.old_path, header.at)
                self._forget(diff.new_path, header.at)
        if merge:
            return
        self._settle(header, author, revert, boundary, removed_all, placeholders_all)

    def _file(
        self,
        diff: _FileDiff,
        header: _Commit,
        merge: bool,
        removed_all: list[_Line],
        placeholders_all: list[tuple[list[_Slot], int, _Line, str | None]],
    ) -> None:
        collector = self.collector
        target = diff.new_path
        language = None if target is None else collector.classify(self._full(target))
        source_known = diff.old_path is None or (
            collector.classify(self._full(diff.old_path)) is not None
            and diff.old_path not in self.oversized_paths
        )
        if diff.binary or (target is not None and target in self.oversized_paths):
            self._forget(diff.old_path, header.at)
            self._forget(target, header.at)
            return
        if target is None:
            if not source_known:
                return
            # A deletion: every removed line is reworked by this commit's author.
        elif language is None:
            self.counters["skipped_file_changes"] += 1
            self._forget(diff.old_path, header.at)
            return
        if not diff.hunks:
            self._carry(diff)
            return
        if merge and diff.new_blob is not None and diff.new_blob in self.versions:
            assert target is not None
            version = self.versions[diff.new_blob]
            self._set_current(target, diff.new_blob, (list(version[0]), version[1]))
            return
        new, open_tail, removed, placeholders = self._diff_once(diff, header.at, source_known)
        if diff.old_path is not None and diff.old_path != target:
            self._forget(diff.old_path, None)
        if target is not None:
            version = (new, open_tail)
            self._cache(diff.new_blob, version)
            self._set_current(target, diff.new_blob, version)
        if merge:
            self._merge_lines(target, new, removed, placeholders, header.at)
            return
        removed_all.extend(removed)
        placeholders_all.extend(
            (lines, index, record, language) for lines, index, record in placeholders
        )

    def _full(self, path: str) -> str:
        return path if self.repository == "." else self.repository + "/" + path

    def _carry(self, diff: _FileDiff) -> None:
        """No hunks: a pure rename or a mode-only change keeps the version and its owners."""
        target = diff.new_path
        if target is None:
            self._forget(diff.old_path, None)
            return
        version: _Version | None = None
        blob = diff.new_blob
        if diff.old_blob is not None and diff.old_blob in self.versions:
            version = self.versions[diff.old_blob]
        elif diff.old_path is not None and diff.old_path in self.current:
            known_blob, lines, open_tail = self.current[diff.old_path]
            version = (lines, open_tail)
            blob = blob or known_blob
        if diff.old_path is not None and diff.old_path != target:
            self._forget(diff.old_path, None)
        if version is None:
            return
        self._cache(blob, version)
        self._set_current(target, blob, version)

    def _merge_lines(
        self,
        target: str | None,
        new: list[_Slot],
        removed: list[_Line],
        placeholders: list[tuple[list[_Slot], int, _Line]],
        at: float,
    ) -> None:
        """Carry the merged branch's records into the merge result; author nothing."""
        present = {id(record) for record in new if record is not None}
        candidates: dict[str, list[_Line]] = {}
        for blob in self.recent.get(target or "", ()):
            version = self.versions.get(blob)
            for record in version[0] if version is not None else ():
                if record is not None and record.live and id(record) not in present:
                    candidates.setdefault(record.key, []).append(record)
        for lines, index, placeholder in placeholders:
            options = candidates.get(placeholder.key)
            while options:
                record = options.pop()
                if record.live and id(record) not in present:
                    lines[index] = record
                    present.add(id(record))
                    break
            else:
                self.counters["unattributed_lines"] += bool(placeholder.key)
        for record in removed:
            if record.live and id(record) not in present:
                record.lost_at = at

    def _settle(
        self,
        header: _Commit,
        author: str | None,
        revert: bool,
        boundary: bool,
        removed: list[_Line],
        placeholders: list[tuple[list[_Slot], int, _Line, str | None]],
    ) -> None:
        """Match moves, end removed records and give added records an owner."""
        collector = self.collector
        by_key: dict[str, list[_Line]] = {}
        for record in removed:
            if record.live and len(record.key) >= _MIN_MOVE_KEY:
                by_key.setdefault(record.key, []).append(record)
        moved: set[int] = set()
        unmatched: list[tuple[_Line, str | None]] = []
        for lines, index, placeholder, language in placeholders:
            options = by_key.get(placeholder.key)
            if options:
                record = options.pop(0)
                lines[index] = record
                moved.add(id(record))
                self.counters["moved_lines"] += 1
            else:
                unmatched.append((placeholder, language))
        for record in removed:
            if id(record) not in moved and record.live:
                record.ended_at = header.at
                record.actor = author
                record.revert = revert
        if boundary:
            self.counters["shallow_boundary_lines"] += sum(bool(p.key) for p, _ in unmatched)
            return
        languages: set[str] = set()
        counted_any = False
        for placeholder, language in unmatched:
            placeholder.owner = author
            placeholder.at = header.at
            placeholder.repository = self.repository
            placeholder.language = language or "unknown"
            if not placeholder.key:
                continue
            if author == _BOT:
                self.counters["bot_authored_lines"] += 1
            elif revert:
                self.counters["revert_restored_lines"] += 1
            elif author is None:
                self.counters["unattributed_lines"] += 1
            else:
                if len(collector.records) >= LINE_RECORD_LIMIT:
                    self.result.line_limit_reached = True
                    raise _Stop
                placeholder.counted = True
                collector.records.append(placeholder)
                counted_any = True
                languages.add(placeholder.language)
        if counted_any and author is not None:
            collector.commits[("developer", author)] += 1
            collector.commits[("repository", self.repository)] += 1
            collector.commits[("total", "")] += 1
            for language in languages:
                collector.commits[("language", language)] += 1

    def _reset(self, at: float) -> None:
        """An incomplete commit record: nothing already mapped can be trusted."""
        for path in list(self.current):
            self._forget(path, at)
        self.versions.clear()
        self.cache_lines = 0
        self.recent.clear()


class _Collector:
    def __init__(
        self, identify: Identify, classify: PathClassifier, is_bot: AuthorPredicate
    ) -> None:
        self.identify = identify
        self.classify = classify
        self.is_bot = is_bot
        self.records: list[_Line] = []
        self.commits: Counter[tuple[str, str]] = Counter()
        self._authors: dict[tuple[str, str], str | None] = {}

    def author(self, name: str, email: str) -> str | None:
        """The bot marker, a pseudonymous token, or None for an author off the roster."""
        pair = (name, email)
        if pair not in self._authors:
            if len(self._authors) >= 20_000:
                self._authors.clear()
            self._authors[pair] = _BOT if self.is_bot(name, email) else self.identify(name, email)
        return self._authors[pair]


# --- Git access -------------------------------------------------------------------------


def _window_args(since: str | None, until: str | None) -> list[str]:
    window = [f"--since-as-filter={since}T00:00:00Z"] if since else []
    if until:
        window.append(f"--until={until}T23:59:59Z")
    return window


def log_arguments(since: str | None, until: str | None, commit_limit: int) -> list[str]:
    return [
        "-c",
        "log.mailmap=false",
        "-c",
        "log.showRoot=true",
        "-c",
        "diff.noprefix=false",
        "log",
        "--reverse",
        "--topo-order",
        *_window_args(since, until),
        f"--max-count={commit_limit}",
        "--format=%x00%H%x1f%P%x1f%an%x1f%ae%x1f%cI%x1f%s",
        "-p",
        "-U0",
        "-w",
        "--find-renames",
        "-l1000",
        "--full-index",
        "--diff-merges=first-parent",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--no-relative",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-notes",
    ]


def _header(_previous: str | None, token: str) -> bool:
    return token.startswith("\0")


def _shallow_boundary(directory: Path, run: Callable[..., Any]) -> frozenset[str]:
    """Commit ids Git grafted as parentless roots in a shallow clone."""
    found = run("rev-parse", "--git-path", "shallow")
    if getattr(found, "returncode", None) != 0:
        return frozenset()
    candidate = Path(str(found.stdout).strip())
    if not candidate.is_absolute():
        candidate = directory / candidate
    try:
        if candidate.is_symlink() or not candidate.is_file():
            return frozenset()
        with candidate.open("rb") as handle:
            text = handle.read(MAX_SHALLOW_FILE_BYTES).decode("ascii", "replace")
    except OSError:
        return frozenset()
    return frozenset(line.strip() for line in text.splitlines() if _SHA.fullmatch(line.strip()))


def _read_repository(
    collector: _Collector,
    directory: Path,
    relative: str,
    *,
    since: str | None,
    until: str | None,
    commit_limit: int,
    deadline: float,
    observation_end: float,
    run: Callable[..., Any],
) -> _RepositoryResult:
    result = _RepositoryResult(relative)
    shallow = run("rev-parse", "--is-shallow-repository")
    value = str(getattr(shallow, "stdout", "")).strip()
    result.shallow = (
        value == "true" if shallow.returncode == 0 and value in {"true", "false"} else None
    )
    if is_partial_clone(run):
        result.state = "partial_clone"
        result.partial_clone = True
        result.reasons.append(
            "Partial clone without local file contents: line rework needs file contents and "
            "was not measured. CodeSpyglass never fetches them; use a full clone or "
            "`git fetch --refetch` to measure rework."
        )
        return result
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        result.state = "timed_out"
        result.timed_out = True
        result.reasons.append("The total rework time budget was exhausted before this repository.")
        return result
    boundary = _shallow_boundary(directory, run) if result.shallow else frozenset()
    walk = _Walk(collector, relative, result, boundary)
    timeout = min(READ_TIMEOUT_SECONDS, remaining)
    commits = 0
    stopped = False
    malformed = 0
    started_records = len(collector.records)
    with GitLogStream(
        directory,
        log_arguments(since, until, commit_limit),
        timeout=timeout,
        is_header=_header,
        max_record_tokens=MAX_COMMIT_LINES,
        max_record_bytes=MAX_COMMIT_BYTES,
    ) as stream:
        for record in stream:
            header = _parse_header(record.tokens[0]) if record.tokens else None
            if header is None:
                malformed += 1
                continue
            commits += 1
            result.first = header.at if result.first is None else min(result.first, header.at)
            result.last = header.at if result.last is None else max(result.last, header.at)
            if record.dropped_tokens:
                result.counters["oversized_commits"] += 1
                walk._reset(header.at)
                continue
            try:
                walk.commit(header, record.tokens[1:])
            except _Stop:
                stopped = True
                break
    outcome = stream.outcome
    if not commits and not outcome.complete and not stopped:
        result.state = "timed_out" if outcome.timed_out else "history_unavailable"
        result.timed_out = outcome.timed_out
        result.reasons.append(
            "The rework time limit was reached before any commit was read."
            if outcome.timed_out
            else outcome.reason or unreadable_reason(outcome.category)
        )
        del collector.records[started_records:]
        return result
    result.commits_read = commits
    result.commit_limit_reached = commits >= commit_limit
    covered = covered_window(commits, _iso(result.first), _iso(result.last))
    if stopped:
        result.state = "limit_reached"
        result.reasons.append(
            f"A line-tracking limit ({LINE_RECORD_LIMIT:,} counted lines or "
            f"{TRACKED_LINE_LIMIT:,} tracked lines) was reached after the oldest {covered} "
            "of the requested window; later commits were not read and lines are observed "
            "only up to the last commit read."
        )
        result.observation_end = result.last
    elif outcome.timed_out or not outcome.complete:
        result.state = "timed_out" if outcome.timed_out else "history_unavailable"
        result.timed_out = outcome.timed_out
        why = (
            f"the {timeout:g}-second rework read limit was reached"
            if outcome.timed_out
            else f"Git stopped with an error ({outcome.category or 'unreadable history'})"
        )
        result.reasons.append(
            f"Only the oldest {covered} of the requested window were replayed before {why}; "
            "lines are observed only up to the last commit read."
        )
        result.observation_end = result.last
    else:
        result.observation_end = observation_end
        if result.commit_limit_reached:
            result.state = "limit_reached"
            result.reasons.append(
                f"The {commit_limit:,}-commit rework limit was reached: the newest {covered} "
                "were replayed; lines from older history have unknown ownership and are not "
                "counted."
            )
        elif result.shallow:
            result.state = "shallow"
    if result.shallow:
        result.reasons.append(
            "The local clone is shallow: lines from the shallow boundary commit have unknown "
            "ownership and earlier history is unavailable."
        )
    elif result.shallow is None:
        result.reasons.append("The shallow-history state could not be established.")
    if malformed:
        result.reasons.append(
            "Some commit metadata could not be interpreted; those commits were skipped."
        )
    result.reasons.extend(stream_notes(outcome))
    if result.counters["oversized_commits"]:
        result.reasons.append(
            "Very large commits exceeded the per-commit line limit; ownership restarted unknown "
            "after them."
        )
    return result


# --- aggregation ------------------------------------------------------------------------


class _Tally:
    __slots__ = (
        "authored",
        "bot",
        "classified",
        "long_lived",
        "others",
        "pending",
        "revert",
        "reworked_peers",
        "self_rework",
        "survival",
        "untracked",
    )

    def __init__(self) -> None:
        self.authored = 0
        self.classified = 0
        self.pending = 0
        self.untracked = 0
        self.self_rework = 0
        self.others = 0
        self.bot = 0
        self.revert = 0
        self.long_lived = 0
        self.reworked_peers = 0
        # (whole hours, ended?) -> lines, for a Kaplan-Meier median.
        self.survival: Counter[tuple[int, bool]] = Counter()


def _median_survival(survival: Counter[tuple[int, bool]]) -> tuple[float | None, float | None]:
    """Kaplan-Meier median in days, or (None, lower bound) when more than half survive."""
    at_risk = sum(survival.values())
    if not at_risk:
        return None, None
    probability = 1.0
    longest = 0
    for hours in sorted({hours for hours, _ in survival}):
        events = survival[(hours, True)]
        censored = survival[(hours, False)]
        longest = hours
        if events and at_risk:
            probability *= 1 - events / at_risk
            if probability <= 0.5:
                return round(hours / 24, 1), None
        at_risk -= events + censored
    return None, round(longest / 24, 1)


def _metrics(tally: _Tally | None, commits: int | None) -> dict[str, Any]:
    if tally is None:
        return {
            "authored_lines": None,
            "authoring_commits": None,
            "classified_lines": None,
            "pending_lines": None,
            "untracked_lines": None,
            "self_reworked_lines": None,
            "others_reworked_lines": None,
            "bot_reworked_lines": None,
            "revert_reworked_lines": None,
            "long_lived_lines": None,
            "self_rework_share": None,
            "others_rework_share": None,
            "long_lived_share": None,
            "median_survival_days": None,
            "median_survival_lower_bound_days": None,
            "sample": "not_measured",
        }
    enough = tally.classified >= MIN_CLASSIFIED_LINES and (commits or 0) >= MIN_AUTHORING_COMMITS
    median, lower = _median_survival(tally.survival) if enough else (None, None)

    def share(count: int) -> float | None:
        return round(count / tally.classified, 4) if enough and tally.classified else None

    return {
        "authored_lines": tally.authored,
        "authoring_commits": commits or 0,
        "classified_lines": tally.classified,
        "pending_lines": tally.pending,
        "untracked_lines": tally.untracked,
        "self_reworked_lines": tally.self_rework,
        "others_reworked_lines": tally.others,
        "bot_reworked_lines": tally.bot,
        "revert_reworked_lines": tally.revert,
        "long_lived_lines": tally.long_lived,
        "self_rework_share": share(tally.self_rework),
        "others_rework_share": share(tally.others),
        "long_lived_share": share(tally.long_lived),
        "median_survival_days": median,
        "median_survival_lower_bound_days": lower,
        "sample": "measured" if enough else "not_enough_history",
    }


def _classify(record: _Line, window: float, observation_end: float) -> tuple[str, int, bool]:
    """(category, survival hours, ended?) for one counted record.

    Only lines observed for a full window are classified, so a recent line that was
    already reworked cannot inflate a share while its surviving peers are still pending."""
    ended = record.ended_at is not None
    if record.ended_at is not None:
        stop = record.ended_at
    elif record.lost_at is not None:
        stop = record.lost_at
    else:
        stop = observation_end
    hours = int(max(0.0, stop - record.at) // 3600)
    if observation_end - record.at < window:
        return "pending", hours, ended
    if record.ended_at is not None and record.ended_at - record.at <= window:
        if record.actor == record.owner:
            return "self", hours, True
        return ("bot" if record.actor == _BOT else "others"), hours, True
    if not ended and record.lost_at is not None and record.lost_at - record.at < window:
        return "untracked", hours, False
    return "long_lived", hours, ended


@dataclass(frozen=True)
class RepositoryTarget:
    """One repository the developer collection read, or why it did not."""

    path: str
    directory: Path | None
    reason: str | None = None


def collect_rework(
    targets: Sequence[RepositoryTarget],
    *,
    identify: Identify,
    classify: PathClassifier,
    aliases: Mapping[str, tuple[str, str]],
    run_for: Callable[[Path, float], Callable[..., Any]],
    since: str | None = None,
    until: str | None = None,
    window_days: int = DEFAULT_WINDOW_DAYS,
    is_bot: AuthorPredicate = is_bot_author,
    commit_limit: int = COMMIT_LIMIT,
    total_seconds: float = TOTAL_TIMEOUT_SECONDS,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Measure line survival and rework; return the public ``rework`` block.

    ``aliases`` maps a pseudonymous token to its report ``(id, label)``. Tokens without
    an alias are not reported. ``run_for(directory, deadline)`` returns a short Git
    query runner for that repository."""
    if type(window_days) is not int or not 1 <= window_days <= MAX_WINDOW_DAYS:
        raise ValueError(f"rework window must be 1 to {MAX_WINDOW_DAYS} days")
    if type(commit_limit) is not int or commit_limit < 1:
        raise ValueError("rework commit limit must be a positive integer")
    collected = (now or datetime.now(UTC)).astimezone(UTC)
    if until:
        until_end = datetime.fromisoformat(until).replace(tzinfo=UTC) + timedelta(days=1)
        observation_end = min(collected, until_end).timestamp()
    else:
        observation_end = collected.timestamp()
    collector = _Collector(identify, classify, is_bot)
    deadline = time.monotonic() + total_seconds
    results: list[_RepositoryResult] = []
    for target in targets:
        if target.directory is None:
            results.append(
                _RepositoryResult(
                    target.path,
                    state="skipped",
                    reasons=[
                        target.reason or "Developer history for this repository was not read."
                    ],
                )
            )
            continue
        results.append(
            _read_repository(
                collector,
                target.directory,
                target.path,
                since=since,
                until=until,
                commit_limit=commit_limit,
                deadline=deadline,
                observation_end=observation_end,
                run=run_for(target.directory, deadline),
            )
        )
    return _block(collector, results, aliases, window_days, since, until, commit_limit)


def _block(
    collector: _Collector,
    results: Sequence[_RepositoryResult],
    aliases: Mapping[str, tuple[str, str]],
    window_days: int,
    since: str | None,
    until: str | None,
    commit_limit: int,
) -> dict[str, Any]:
    window = window_days * 86_400.0
    ends = {result.path: result.observation_end for result in results}
    tallies: dict[tuple[str, str], _Tally] = {}

    def tally(kind: str, key: str) -> _Tally:
        found = tallies.get((kind, key))
        if found is None:
            found = tallies[(kind, key)] = _Tally()
        return found

    unlisted = 0
    for record in collector.records:
        owner = record.owner or ""
        if owner not in aliases:
            unlisted += 1
            continue
        end = ends.get(record.repository) or record.at
        category, hours, ended = _classify(record, window, end)
        groups = [
            tally("developer", owner),
            tally("repository", record.repository),
            tally("language", record.language),
            tally("total", ""),
        ]
        for group in groups:
            group.authored += 1
            if category == "pending":
                group.pending += 1
            elif category == "untracked":
                group.untracked += 1
            else:
                group.classified += 1
                if category == "self":
                    group.self_rework += 1
                elif category in {"others", "bot"}:
                    group.others += 1
                    group.bot += category == "bot"
                else:
                    group.long_lived += 1
                group.revert += category in {"self", "others", "bot"} and record.revert
            group.survival[(hours, ended)] += 1
        if category == "others" and record.actor in aliases:
            tally("developer", record.actor or "").reworked_peers += 1

    developers = []
    for token, (identifier, label) in sorted(aliases.items(), key=lambda item: item[1][0]):
        found = tallies.get(("developer", token))
        if found is None:
            continue
        developers.append(
            {
                "developer_id": identifier,
                "label": label,
                **_metrics(found, collector.commits[("developer", token)]),
                "reworked_peer_lines": found.reworked_peers,
            }
        )
    repositories = []
    totals_counters: Counter[str] = Counter()
    for result in sorted(results, key=lambda item: (item.path != ".", item.path)):
        totals_counters.update(result.counters)
        measured = result.measured
        repositories.append(
            {
                "path": result.path,
                "state": result.state,
                "status": (result.state if result.state in {"completed", "skipped"} else "partial"),
                "reason": " ".join(result.reasons) or None,
                "commits_read": result.commits_read,
                "first_commit_at": _iso(result.first),
                "last_commit_at": _iso(result.last),
                "observed_until": _iso(result.observation_end),
                "shallow": result.shallow,
                "partial_clone": result.partial_clone,
                "commit_limit_reached": result.commit_limit_reached,
                "line_limit_reached": result.line_limit_reached,
                "timed_out": result.timed_out,
                **_metrics(
                    tallies.get(("repository", result.path), _Tally()) if measured else None,
                    collector.commits[("repository", result.path)] if measured else None,
                ),
            }
        )
    languages = [
        {"language": key, **_metrics(found, collector.commits[("language", key)])}
        for (kind, key), found in sorted(tallies.items())
        if kind == "language"
    ]
    measured_any = any(result.measured for result in results)
    status = (
        "skipped"
        if not measured_any
        else "completed"
        if all(result.state == "completed" for result in results)
        else "partial"
    )
    return {
        "contract_version": REWORK_CONTRACT_VERSION,
        "status": status,
        "reason": None,
        "window_days": window_days,
        "since": since,
        "until": until,
        "time_basis": "UTC committer timestamps; lines attributed to the commit author.",
        "definitions": {
            "authored_lines": "Non-blank lines added to in-scope source files by the developer's non-merge, non-revert commits in the window.",
            "self_reworked_lines": f"Authored lines the same developer rewrote or removed within {window_days} days.",
            "others_reworked_lines": f"Authored lines a different author (including bots) rewrote or removed within {window_days} days.",
            "bot_reworked_lines": "The part of others_reworked_lines done by bot or AI-agent authors.",
            "revert_reworked_lines": "Reworked lines removed by a revert commit (included in self or others).",
            "long_lived_lines": f"Authored lines that survived at least {window_days} days.",
            "classified_lines": "self + others + long-lived: the denominator of every share.",
            "pending_lines": f"Lines added less than {window_days} days before the end of the observed history, reworked or not; not yet classifiable, so not in any share.",
            "untracked_lines": "Lines whose ownership could no longer be followed before the window ended.",
            "median_survival_days": "Kaplan-Meier median days until a line was rewritten or removed; surviving lines are censored. Null with a lower bound when more than half survived.",
            "reworked_peer_lines": f"Lines by other developers that this developer rewrote or removed within {window_days} days.",
        },
        "thresholds": {
            "minimum_classified_lines": MIN_CLASSIFIED_LINES,
            "minimum_authoring_commits": MIN_AUTHORING_COMMITS,
        },
        "limits": {
            "commits_per_repository": commit_limit,
            "counted_lines": LINE_RECORD_LIMIT,
            "tracked_lines_per_repository": TRACKED_LINE_LIMIT,
            "lines_per_file": FILE_LINE_LIMIT,
            "lines_per_commit": MAX_COMMIT_LINES,
            "seconds_per_repository": READ_TIMEOUT_SECONDS,
            "seconds_total": TOTAL_TIMEOUT_SECONDS,
        },
        "bot_classifier": bot_classifier(),
        "totals": _metrics(
            tallies.get(("total", ""), _Tally()) if measured_any else None,
            collector.commits[("total", "")] if measured_any else None,
        ),
        "developers": developers,
        "repositories": repositories,
        "languages": languages,
        "noise": {
            key: totals_counters[key]
            for key in (
                "merge_commits",
                "revert_commits",
                "formatting_only_lines",
                "moved_lines",
                "bot_authored_lines",
                "revert_restored_lines",
                "unattributed_lines",
                "shallow_boundary_lines",
                "skipped_file_changes",
                "desynchronised_file_changes",
                "oversized_commits",
                "oversized_file_versions",
                "malformed_commits",
                "malformed_file_changes",
            )
        }
        | {"unlisted_author_lines": unlisted},
        "limitations": [
            "Rework is a working-pattern signal, not individual performance: it also reflects review feedback, refactoring, pairing, changing requirements and normal iteration. It feeds no grade or priority.",
            f"Lines are classified from the local history reachable from HEAD only. A line counts as reworked when a later commit, including one on a merged branch, rewrote or removed it within {window_days} days.",
            "Whitespace-only edits, formatting-only hunks (same text once whitespace is removed), renames and moves of non-trivial lines inside one commit are not rework. Other reformatting, such as changed quotes or punctuation, is.",
            "Merge commits neither author nor rework lines; lines a merge introduced that no branch commit explains, such as conflict resolutions, are unattributed. Revert commits rework what they remove and author nothing.",
            "Only source-code files count. Generated, vendored, excluded, documentation, configuration and dependency files are skipped. Blank lines never count.",
            "Lines that existed before the window or before the commit limit have unknown ownership and are not counted. Shallow and partial clones, limits and timeouts are explicit repository states.",
            f"Shares need at least {MIN_CLASSIFIED_LINES} classified lines and {MIN_AUTHORING_COMMITS} authoring commits; smaller samples show not enough history.",
            "Bot and AI-agent authors are recognized only by recorded name/email; unlisted automation counts as a person.",
        ],
    }


def failed_rework(
    window_days: int, since: str | None, until: str | None, reason: str
) -> dict[str, Any]:
    """The rework block when collection itself failed: every figure is unavailable."""
    block = _block(
        _Collector(lambda _name, _email: None, lambda _path: None, is_bot_author),
        [],
        {},
        window_days,
        since,
        until,
        COMMIT_LIMIT,
    )
    block["status"] = "failed"
    block["reason"] = reason
    return block
