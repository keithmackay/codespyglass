"""Native, local secret detection for the working tree and bounded Git history.

Matched values are used only in memory to compute a keyed fingerprint and to judge
whether a value looks like a placeholder. No value, fragment or source line is returned.
"""

from __future__ import annotations

import codecs
import re
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path, PurePosixPath
from typing import Literal

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.review_rules import (
    MAX_FILE_BYTES,
    MAX_LINE_CHARS,
    Catalogue,
    CatalogueError,
    LineIndex,
    bounded_lines,
    compile_pattern,
    fingerprint,
    is_reference_value,
    is_test_or_example_path,
    load_catalogue,
    looks_like_placeholder,
    read_text_file,
    shannon_entropy,
)
from codespyglass.git_stream import git_command, git_environment

SECRET_CATALOGUE = "secret-rules-v1.json"
DEFAULT_HISTORY_COMMITS = 500
HISTORY_TIMEOUT_SECONDS = 90.0
HISTORY_MAX_BYTES = 256 * 1024 * 1024
WORKING_TREE_TIMEOUT_SECONDS = 180.0
MAX_MATCHES_COLLECTED = 5_000
_HISTORY_CHUNK_LINES = 5_000
_UUID = re.compile(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_HUNK = re.compile(r"^@@ -\S+ \+(\d+)")
_FILE_NAME_VALUE = re.compile(
    r"(?i)^[\w.-]+\.(?:json|ya?ml|toml|txt|md|py|js|ts|pem|key|crt|cfg|ini|xml|html?|csv|lock|env|sh)$"
)

HistoryState = Literal[
    "completed",
    "no_commits",
    "limit_reached",
    "shallow",
    "partial_clone",
    "not_repository",
    "disabled",
    "not_requested",
    "timed_out",
    "output_limit",
    "failed",
]
HISTORY_STATE_STATUS: dict[str, Literal["completed", "partial", "skipped", "failed"]] = {
    "completed": "completed",
    "no_commits": "completed",
    "limit_reached": "partial",
    "shallow": "partial",
    "timed_out": "partial",
    "output_limit": "partial",
    "partial_clone": "skipped",
    "not_repository": "skipped",
    "disabled": "skipped",
    "not_requested": "skipped",
    "failed": "failed",
}


@dataclass(frozen=True)
class SecretRule:
    id: str
    title: str
    category: str
    confidence: str
    severity: str
    source: str
    regex: re.Pattern[str]
    keywords: tuple[str, ...]
    following_lines: int = 0
    placeholder_scope: str = "value"
    min_entropy: float | None = None
    path_regex: re.Pattern[str] | None = None


@dataclass(frozen=True)
class SecretRules:
    catalogue: Catalogue
    rules: tuple[SecretRule, ...]
    placeholder_markers: tuple[str, ...]
    common_values: frozenset[str]
    excluded_name_suffixes: tuple[str, ...]
    key_container_extensions: frozenset[str]
    key_container_rule: dict[str, str]


@dataclass(frozen=True)
class SecretMatch:
    rule_id: str
    title: str
    category: str
    confidence: str
    severity: str
    path: str
    line: int | None
    source: Literal["working_tree", "history"]
    fingerprint: str | None
    likely_placeholder: bool
    test_or_example: bool
    commit: str | None = None

    @property
    def live_looking(self) -> bool:
        return not (self.likely_placeholder or self.test_or_example)


@dataclass
class WorkingTreeResult:
    matches: list[SecretMatch] = field(default_factory=list)
    files_scanned: int = 0
    skipped_binary: int = 0
    skipped_size: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)
    lines_truncated: int = 0
    files_not_reached: int = 0
    matches_dropped: int = 0
    # Committed files in default-ignored folders could not be listed (timeout or Git error).
    listing_incomplete: bool = False

    @property
    def status(self) -> Literal["completed", "partial"]:
        return (
            "partial"
            if self.skipped_size
            or self.unreadable
            or self.files_not_reached
            or self.listing_incomplete
            else "completed"
        )


@dataclass
class HistoryResult:
    state: HistoryState
    commit_limit: int
    commits_scanned: int = 0
    commits_available: int | None = None
    matches: list[SecretMatch] = field(default_factory=list)
    lines_truncated: int = 0
    matches_dropped: int = 0

    @property
    def status(self) -> Literal["completed", "partial", "skipped", "failed"]:
        if self.state == "failed" and self.commits_scanned > 0:
            return "partial"  # Git stopped part-way; what was read before that is kept
        return HISTORY_STATE_STATUS[self.state]


def _rule(record: dict[str, object]) -> SecretRule:
    rule_id = str(record["id"])
    if record["confidence"] not in {"confirmed_pattern", "heuristic"}:
        raise CatalogueError(f"rule {rule_id} has an unknown confidence")
    pattern = record.get("pattern")
    if not isinstance(pattern, str):
        raise CatalogueError(f"rule {rule_id} needs a pattern")
    keywords = record.get("keywords", [])
    if not isinstance(keywords, list) or not all(isinstance(item, str) for item in keywords):
        raise CatalogueError(f"rule {rule_id} keywords must be strings")
    entropy = record.get("min_entropy")
    following = record.get("fingerprint_following_lines", 0)
    path_pattern = record.get("path_pattern")
    return SecretRule(
        id=rule_id,
        title=str(record["title"]),
        category=str(record["category"]),
        confidence=str(record["confidence"]),
        severity=str(record["severity"]),
        source=str(record["source"]),
        regex=compile_pattern(pattern, rule_id),
        keywords=tuple(item.casefold() for item in keywords),
        following_lines=following if isinstance(following, int) else 0,
        placeholder_scope=str(record.get("placeholder_scope", "value")),
        min_entropy=float(entropy) if isinstance(entropy, (int, float)) else None,
        path_regex=compile_pattern(path_pattern, rule_id)
        if isinstance(path_pattern, str)
        else None,
    )


def build_secret_rules(catalogue: Catalogue) -> SecretRules:
    data = catalogue.data
    rules = [_rule(record) for record in data["rules"]]
    # Confirmed formats run first so heuristics never double count the same line.
    ordered = tuple(
        rule
        for _, rule in sorted(
            enumerate(rules),
            key=lambda pair: (pair[1].confidence != "confirmed_pattern", pair[0]),
        )
    )
    container = data.get("key_container_rule")
    if not isinstance(container, dict):
        raise CatalogueError("secret catalogue requires key_container_rule")
    return SecretRules(
        catalogue=catalogue,
        rules=ordered,
        placeholder_markers=tuple(str(item).casefold() for item in data["placeholder_markers"]),
        common_values=frozenset(str(item).casefold() for item in data["common_values"]),
        excluded_name_suffixes=tuple(
            str(item).casefold() for item in data["excluded_name_suffixes"]
        ),
        key_container_extensions=frozenset(
            str(item).casefold() for item in data["key_container_extensions"]
        ),
        key_container_rule={key: str(value) for key, value in container.items()},
    )


@cache
def secret_rules() -> SecretRules:
    return build_secret_rules(load_catalogue(SECRET_CATALOGUE))


def _normalized_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.casefold())


_WORD_SEPARATORS = re.compile(r"[-_.]+")
_CAMEL_PARTS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+|[^A-Za-z0-9]+")
_VOWEL = re.compile(r"(?i)[aeiouy]")
_CONSONANT_RUN = re.compile(r"(?i)[bcdfghjklmnpqrstvwxz]{5,}|[^aeiouy]{4}$|^[^aeiouy]{4}")
# The value names a secret held elsewhere, as deployment values do (app-admin-password).
_SECRET_OBJECT_NAME = re.compile(
    r"(?i)^[a-z0-9]+(?:[-_.][a-z0-9]+)*[-_.](?:password|secret|key|token)$"
)
_LOCK_FILE = re.compile(
    r"(?i)(?:(?:^|[-_.])lock(?:\.(?:json|ya?ml|toml))?|^npm-shrinkwrap\.json|^go\.sum)$"
)
_PASSWORD_WORDS = ("pass", "pwd", "cred")
_SECRET_WORDS = ("secret", "token", "private", "auth")
_STYLE_WORDS = frozenset({"style", "design", "theme", "color", "colour", "css", "font", "spacing"})


def _parts(value: str) -> list[str]:
    """``orderMatchKey`` and ``order-match-key`` as their words and numbers."""
    return [part for piece in _WORD_SEPARATORS.split(value) if piece
            for part in _CAMEL_PARTS.findall(piece)]  # fmt: skip


def is_word_structured(value: str) -> bool:
    """Words joined by ``-``, ``_``, ``.`` or camelCase, perhaps with short numbers.

    Such a value is an identifier (``disk-usage-warning``), not random key material. Random
    text breaks into very short parts, long numbers or unpronounceable runs.
    """
    words = []
    for part in _parts(value):
        if part.isdigit():
            if len(part) > 6:
                return False
        elif part.isascii() and part.isalpha():
            words.append(part)
        else:
            return False
    numbers = len(_parts(value)) - len(words)
    short = sum(len(word) < 3 for word in words)
    return (
        bool(words)
        and numbers <= max(1, len(words) // 3)
        and short <= len(words) // 4
        and sum(map(len, words)) >= 4 * len(words)
        and all(
            len(word) <= 15 and _VOWEL.search(word) and not _CONSONANT_RUN.search(word)
            for word in words
        )
    )


def _is_style_token(name: str) -> bool:
    """``styleToken`` and ``color_token`` are design tokens, not credentials."""
    parts = [part.casefold() for part in _parts(name)]
    return len(parts) > 1 and parts[-1] == "token" and parts[-2] in _STYLE_WORDS


def _names_not_holds_a_secret(rule: SecretRule, name: str, value: str) -> bool:
    """Heuristic rows that are kept but not rated live-looking."""
    if rule.confidence != "heuristic":
        return False
    if _SECRET_OBJECT_NAME.match(value) and is_word_structured(value):
        return True
    if any(word in name for word in _PASSWORD_WORDS):
        return False  # people do choose words as passwords
    return is_word_structured(value)


def _accept_value(rule: SecretRule, match: re.Match[str], value: str, rules: SecretRules) -> bool:
    if is_reference_value(value):
        return False
    if "name" in rule.regex.groupindex:
        name = (match.group("name") or "").casefold()
        if name.endswith(rules.excluded_name_suffixes):
            return False
        if _normalized_name(value) == _normalized_name(name):
            return False
        if (
            rule.confidence == "heuristic"
            and rule.min_entropy is None
            and _is_style_token(match.group("name") or "")
        ):
            return False
        if (
            rule.min_entropy is not None
            and not any(word in name for word in (*_PASSWORD_WORDS, *_SECRET_WORDS))
            and is_word_structured(value)
        ):
            return False  # "key": "disk-usage-warning" is a dictionary key or registry id
    if rule.confidence == "heuristic" and (
        value.casefold() in rules.common_values
        or _FILE_NAME_VALUE.match(value)
        or ("{" in value and "}" in value)
    ):
        return False
    if rule.min_entropy is not None:
        if _UUID.match(value) or value.startswith(("http:", "https:")):
            return False
        if shannon_entropy(value) < rule.min_entropy:
            return False
    return True


def scan_secret_lines(
    lines: Sequence[str],
    path: str,
    *,
    rules: SecretRules,
    salt: bytes,
    source: Literal["working_tree", "history"] = "working_tree",
    commit: str | None = None,
    line_numbers: Sequence[int] | None = None,
) -> list[SecretMatch]:
    """Return privacy-safe matches for already bounded lines of one file or diff hunk."""
    text = "\n".join(lines)
    folded = text.casefold()
    index = LineIndex(list(lines))
    test_path = is_test_or_example_path(path)
    confirmed_positions: set[int] = set()
    heuristic_positions: set[int] = set()
    found: dict[tuple[int, str], SecretMatch] = {}
    for rule in rules.rules:
        if rule.keywords and not any(keyword in folded for keyword in rule.keywords):
            continue
        if rule.path_regex is not None and not rule.path_regex.search(path):
            continue
        heuristic = rule.confidence == "heuristic"
        if rule.min_entropy is not None and _LOCK_FILE.search(PurePosixPath(path).name):
            continue  # lock files are full of checksums
        for match in rule.regex.finditer(text):
            position = index.position(match.start())
            if heuristic and (position in confirmed_positions or position in heuristic_positions):
                continue
            if (position, rule.id) in found:
                continue
            value = match.group("value") if "value" in rule.regex.groupindex else match.group(0)
            if value is None or not _accept_value(rule, match, value, rules):
                continue
            following = list(lines[position + 1 : position + 1 + rule.following_lines])
            if rule.following_lines:
                body = "".join(part.strip() for part in following)
                placeholder = not body or looks_like_placeholder(body, rules.placeholder_markers)
                fingerprint_value = body or match.group(0)
            else:
                judged = match.group(0) if rule.placeholder_scope == "match" else value
                name = match.group("name") if "name" in rule.regex.groupindex else ""
                placeholder = looks_like_placeholder(
                    judged, rules.placeholder_markers
                ) or _names_not_holds_a_secret(rule, (name or "").casefold(), value)
                fingerprint_value = value
            found[(position, rule.id)] = SecretMatch(
                rule_id=rule.id,
                title=rule.title,
                category=rule.category,
                confidence=rule.confidence,
                severity=rule.severity,
                path=path,
                line=line_numbers[position] if line_numbers is not None else position + 1,
                source=source,
                fingerprint=fingerprint(salt, rule.category, fingerprint_value),
                likely_placeholder=placeholder,
                test_or_example=test_path,
                commit=commit,
            )
            (heuristic_positions if heuristic else confirmed_positions).add(position)
    return sorted(found.values(), key=lambda item: (item.line or 0, item.rule_id))


def _key_container_match(item: FileInventory, rules: SecretRules) -> SecretMatch | None:
    if PurePosixPath(item.path).suffix.casefold() not in rules.key_container_extensions:
        return None
    rule = rules.key_container_rule
    return SecretMatch(
        rule_id=rule["id"],
        title=rule["title"],
        category=rule["category"],
        confidence=rule["confidence"],
        severity=rule["severity"],
        path=item.path,
        line=None,
        source="working_tree",
        fingerprint=None,
        likely_placeholder=False,
        test_or_example=is_test_or_example_path(item.path),
    )


def scan_working_tree(
    root: Path,
    items: Sequence[FileInventory],
    *,
    rules: SecretRules,
    salt: bytes,
    timeout: float = WORKING_TREE_TIMEOUT_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> WorkingTreeResult:
    """Scan inventoried text files; binary, oversized and unreadable files are counted."""
    result = WorkingTreeResult()
    started = clock()
    ordered = sorted(items, key=lambda item: item.path)
    for position, item in enumerate(ordered):
        if clock() - started > timeout:
            result.files_not_reached = len(ordered) - position
            break
        file_matches: list[SecretMatch] = []
        if item.is_binary:
            result.skipped_binary += 1
        elif item.bytes > MAX_FILE_BYTES:
            result.skipped_size.append(item.path)
        else:
            try:
                text = read_text_file(root / item.path)
            except OSError:
                result.unreadable.append(item.path)
            else:
                if text is None:
                    result.skipped_binary += 1
                else:
                    lines, truncated = bounded_lines(text)
                    result.lines_truncated += truncated
                    result.files_scanned += 1
                    file_matches = scan_secret_lines(lines, item.path, rules=rules, salt=salt)
        container = _key_container_match(item, rules)
        if container is not None and not any(
            match.category == "private_key" for match in file_matches
        ):
            file_matches.append(container)
        room = MAX_MATCHES_COLLECTED - len(result.matches)
        result.matches.extend(file_matches[: max(room, 0)])
        result.matches_dropped += max(len(file_matches) - max(room, 0), 0)
    return result


class _GitStream:
    """Stream Git stdout line by line with wall-time and byte limits."""

    def __init__(self, root: Path, args: Sequence[str], timeout: float, max_bytes: int) -> None:
        self.root = root
        self.args = list(args)
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.reason: Literal["timed_out", "output_limit", "failed"] | None = None

    def lines(self) -> Iterator[str]:
        try:
            process = subprocess.Popen(
                git_command(self.root, self.args),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=git_environment(),
            )
        except OSError:
            self.reason = "failed"
            return
        timed_out = threading.Event()

        def expire() -> None:
            timed_out.set()
            process.kill()

        timer = threading.Timer(self.timeout, expire)
        timer.daemon = True
        timer.start()
        consumed = 0
        try:
            assert process.stdout is not None
            for raw in process.stdout:
                consumed += len(raw)
                if consumed > self.max_bytes:
                    self.reason = "output_limit"
                    process.kill()
                    break
                yield raw.decode("utf-8", errors="replace").rstrip("\n").rstrip("\r")
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            if process.stdout is not None:
                process.stdout.close()
            if timed_out.is_set() and self.reason is None:
                self.reason = "timed_out"
            elif self.reason is None and process.returncode not in (0, None):
                self.reason = "failed"


def _git_value(root: Path, *args: str) -> tuple[int, str]:
    try:
        completed = subprocess.run(
            git_command(root, args),
            capture_output=True,
            env=git_environment(),
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""
    return completed.returncode, completed.stdout.decode("utf-8", errors="replace").strip()


def _diff_path(target: str) -> str | None:
    if target == "/dev/null":
        return None
    if target.startswith('"') and target.endswith('"') and len(target) >= 2:
        try:
            decoded = codecs.escape_decode(target[1:-1].encode("utf-8"))[0]
        except ValueError:
            return None
        target = decoded.decode("utf-8", errors="replace")
    return target.removeprefix("b/")


def scan_history(
    root: Path,
    *,
    rules: SecretRules,
    salt: bytes,
    commit_limit: int = DEFAULT_HISTORY_COMMITS,
    path_allowed: Callable[[str], bool] = lambda _path: True,
    timeout: float = HISTORY_TIMEOUT_SECONDS,
    max_bytes: int = HISTORY_MAX_BYTES,
) -> HistoryResult:
    """Scan lines added by the most recent non-merge commits reachable from HEAD."""
    if commit_limit <= 0:
        return HistoryResult("disabled", commit_limit)
    code, inside = _git_value(root, "rev-parse", "--is-inside-work-tree")
    if code != 0 or inside != "true":
        return HistoryResult("not_repository", commit_limit)
    code, _ = _git_value(root, "rev-parse", "--verify", "--quiet", "HEAD")
    if code != 0:
        return HistoryResult("no_commits", commit_limit)
    code, partial = _git_value(root, "config", "--get", "extensions.partialclone")
    if code == 0 and partial:
        return HistoryResult("partial_clone", commit_limit)
    _, shallow = _git_value(root, "rev-parse", "--is-shallow-repository")
    code, count = _git_value(root, "rev-list", "--count", "--no-merges", "HEAD")
    available = int(count) if code == 0 and count.isdigit() else None
    stream = _GitStream(
        root,
        [
            "log",
            "--no-merges",
            f"--max-count={commit_limit}",
            "--format=%x1eCOMMIT %H",
            "-p",
            "--unified=0",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--diff-filter=AM",
            "HEAD",
            "--",
        ],
        timeout,
        max_bytes,
    )
    result = HistoryResult("completed", commit_limit, commits_available=available)
    commit: str | None = None
    path: str | None = None
    previous = ""
    next_line = 0
    chunk_numbers: list[int] = []
    chunk_lines: list[str] = []

    def flush() -> None:
        if chunk_lines and path is not None and commit is not None and path_allowed(path):
            found = scan_secret_lines(
                chunk_lines,
                path,
                rules=rules,
                salt=salt,
                source="history",
                commit=commit,
                line_numbers=chunk_numbers,
            )
            room = max(MAX_MATCHES_COLLECTED - len(result.matches), 0)
            result.matches.extend(found[:room])
            result.matches_dropped += max(len(found) - room, 0)
        chunk_lines.clear()
        chunk_numbers.clear()

    for line in stream.lines():
        if line.startswith("\x1eCOMMIT "):
            flush()
            commit = line[len("\x1eCOMMIT ") :][:12]
            result.commits_scanned += 1
            path = None
        elif line.startswith("diff --git "):
            flush()
            path = None
        elif line.startswith("+++ ") and previous.startswith("--- "):
            flush()
            path = _diff_path(line[4:])
        elif line.startswith("@@"):
            flush()
            hunk = _HUNK.match(line)
            next_line = int(hunk.group(1)) if hunk else 0
        elif line.startswith("+") and path is not None and next_line > 0:
            content = line[1:]
            if len(content) > MAX_LINE_CHARS:
                content = ""
                result.lines_truncated += 1
            chunk_lines.append(content)
            chunk_numbers.append(next_line)
            next_line += 1
            if len(chunk_lines) >= _HISTORY_CHUNK_LINES:
                flush()
        previous = line
    flush()
    if stream.reason is not None:
        result.state = stream.reason
    elif shallow == "true":
        result.state = "shallow"
    elif (
        result.commits_scanned >= commit_limit
        and available is not None
        and available > result.commits_scanned
    ):
        result.state = "limit_reached"
    return result
