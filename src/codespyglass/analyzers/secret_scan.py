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
from codespyglass.analyzers.rust_tests import rust_test_lines
from codespyglass.analyzers.secret_values import (
    cannot_be_secret,
    host_exposure,
    is_comment_line,
    is_default_connection,
    is_development_default,
    is_file_checksum,
    is_identifier,
    is_lock_file,
    is_pattern_or_grammar,
    is_placeholder_url,
    is_random_value,
    is_secret_like_name,
    names_a_secret,
    value_parts,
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
_URL_CREDENTIALS_RULE = "SECRET-URL-CREDENTIALS-001"
_HUNK = re.compile(r"^@@ -\S+ \+(\d+)")
# Runs of the base64 alphabet inside a line. They are searched for, not matched whole, so
# a key in a comment ("#MIIE..."), a continuation ("MIIE...\\") or a string literal still
# shows its payload. Each run is checked in Python rather than with lookaheads, which
# would rescan long runs at every position.
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}")
# A run counts as key material when it mixes upper case, lower case and a digit, "+" or
# "/", and is not an identifier: not after "." and not before "(" or ".".
_KEY_PAYLOAD_MIN_CHARS = 64
# Armor headers (RFC 1421 Proc-Type and DEK-Info, OpenPGP Version and Comment, PuTTY's
# key-file fields) and blank lines can come before the payload; they do not count
# against the lookahead.
_ARMOR_HEADER = re.compile(
    r"^[\s#*/|>;-]*(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID|Encryption"
    r"|Public-Lines|Private-Lines|Private-MAC|Key-Derivation|Argon2-\w+):\s"
)
_KEY_FOOTER = re.compile(r"-----END [A-Z0-9 ]+-----")
# Lines after a key header, not counting armor headers and blank lines, that may hold its
# payload before the header is taken as a reference to the format.
KEY_BODY_LOOKAHEAD_LINES = 8
_KEY_BODY_MAX_LINES = 64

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


# Positive evidence that a value is a credential. The name of a setting is never enough.
BASIS_FORMAT = "provider_format"
BASIS_KEY_BLOCK = "key_block"
BASIS_CONNECTION = "connection_password"
BASIS_RANDOM = "random_value"
BASIS_NAME = "name_only"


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
    require_key_body: bool = False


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
    secret_name: bool = False  # the value names a secret kept elsewhere, or is an identifier
    basis: str = BASIS_NAME  # what the row rests on: positive evidence, or the name alone
    development_default: bool = False  # a stock, local or test value that protects nothing
    exposure: str | None = None  # connection passwords: local, internal or public host

    @property
    def assessment(self) -> str:
        """The one class a row is counted in. Only ``credential`` is live-looking."""
        if self.test_or_example:
            return "test_or_example"
        if self.likely_placeholder:
            return "placeholder"
        if self.development_default:
            return "development_default"
        return "named_like_secret" if self.basis == BASIS_NAME else "credential"

    @property
    def live_looking(self) -> bool:
        return self.assessment == "credential"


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
        require_key_body=record.get("require_key_body") is True,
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


_PASSWORD_WORDS = ("pass", "pwd", "cred")
_SECRET_WORDS = ("secret", "token", "private", "auth")
_STYLE_WORDS = frozenset({"style", "design", "theme", "color", "colour", "css", "font", "spacing"})


def _is_style_token(name: str) -> bool:
    """``styleToken`` and ``color_token`` are design tokens, not credentials."""
    parts = [part.casefold() for part in value_parts(name)]
    return len(parts) > 1 and parts[-1] == "token" and parts[-2] in _STYLE_WORDS


def _names_not_holds_a_secret(rule: SecretRule, name: str, value: str) -> bool:
    """Heuristic rows whose value is a name: kept, but not rated live-looking."""
    if rule.confidence != "heuristic":
        return False
    if names_a_secret(value):
        return True
    if any(word in name for word in _PASSWORD_WORDS):
        return False  # people do choose words as passwords
    return is_identifier(value)


def _accept_value(
    rule: SecretRule, match: re.Match[str], value: str, rules: SecretRules, path: str
) -> bool:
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
            and is_identifier(value)
        ):
            return False  # "key": "disk-usage-warning" is a dictionary key or registry id
        before = match.string[max(match.start() - 1, 0) : match.start()]
        if rule.confidence == "heuristic" and is_file_checksum(name, before, value):
            return False
    if rule.confidence == "heuristic" and (
        value.casefold() in rules.common_values
        or cannot_be_secret(value, path)
        or ("{" in value and "}" in value)
    ):
        return False
    if rule.min_entropy is not None:
        if _UUID.match(value):
            return False
        if shannon_entropy(value) < rule.min_entropy:
            return False
    return True


def _payload_chars(line: str) -> int:
    total = 0
    for run in _BASE64_RUN.finditer(line):
        value = run.group(0)
        before = line[run.start() - 1 : run.start()]
        after = line[run.end() : run.end() + 1]
        if before == "." or after in {"(", "."}:
            continue
        if (
            any(char.isupper() for char in value)
            and any(char.islower() for char in value)
            and any(char.isdigit() or char in "+/" for char in value)
        ):
            total += len(value)
    return total


def has_key_payload(following: Sequence[str]) -> bool:
    """Whether a key header is followed by base64 key material, not only referenced by name.

    Code that parses or writes key files names the header in a string literal
    (``line.startsWith("-----BEGIN RSA PRIVATE KEY-----")``) with no key after it, and
    at most a few identifiers such as ``X509EncodedKeySpec`` nearby. The smallest real
    key body is well over 64 base64 characters.
    """
    counted = 0
    total = 0
    for line in following[:_KEY_BODY_MAX_LINES]:
        total += _payload_chars(_KEY_FOOTER.split(line, maxsplit=1)[0])
        if total >= _KEY_PAYLOAD_MIN_CHARS:
            return True
        if _KEY_FOOTER.search(line):
            return False
        if not line.strip() or _ARMOR_HEADER.match(line):
            continue
        counted += 1
        if counted >= KEY_BODY_LOOKAHEAD_LINES:
            return False
    return False


def _bare_footers(lines: Sequence[str]) -> bool:
    """Whether every non-blank line is only a key footer, as in a diff hunk that changed
    the header and footer of a key whose body is unchanged context."""
    stripped = [line.strip() for line in lines if line.strip()]
    return bool(stripped) and all(_KEY_FOOTER.fullmatch(line) for line in stripped)


_CONNECTION_USER = re.compile(r"(?i)\b(?:user id|userid|uid|username|user)\s{0,3}=\s{0,3}([^;]+)")


@dataclass(frozen=True)
class _Evidence:
    basis: str
    development_default: bool = False
    exposure: str | None = None


def _evidence(rule: SecretRule, match: re.Match[str], value: str, path: str) -> _Evidence | None:
    """What makes this match a credential, or None when it describes one (a pattern)."""
    groups = match.groupdict()
    if rule.category == "private_key":
        return _Evidence(BASIS_KEY_BLOCK)
    if rule.category == "connection_string":
        user = groups.get("user") or ""
        if not user:
            named = _CONNECTION_USER.search(match.group(0))
            user = named.group(1).strip() if named else ""
        if is_pattern_or_grammar(value, user):
            return None
        exposure = host_exposure(groups.get("host") or "", path)
        return _Evidence(
            BASIS_CONNECTION, is_default_connection(user, value, exposure, path), exposure
        )
    if rule.confidence == "confirmed_pattern":
        return _Evidence(BASIS_FORMAT)
    name = groups.get("name") or ""
    default = is_development_default(name, value, path)
    random = is_random_value(value) and is_secret_like_name(name) and not names_a_secret(value)
    return _Evidence(BASIS_RANDOM if random else BASIS_NAME, default)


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
    # Inline Rust tests (#225) are found only in a whole file, where the attribute and
    # the braces around it are all present; a history hunk is a fragment.
    inline_tests = (
        rust_test_lines(lines)
        if not test_path and line_numbers is None and path.casefold().endswith(".rs")
        else frozenset()
    )
    confirmed_positions: set[int] = set()
    heuristic_positions: set[int] = set()
    found: dict[tuple[int, str], SecretMatch] = {}
    for rule in rules.rules:
        if rule.keywords and not any(keyword in folded for keyword in rule.keywords):
            continue
        if rule.path_regex is not None and not rule.path_regex.search(path):
            continue
        heuristic = rule.confidence == "heuristic"
        if heuristic and is_lock_file(path):
            continue  # package names, versions and checksums
        for match in rule.regex.finditer(text):
            position = index.position(match.start())
            if heuristic and (position in confirmed_positions or position in heuristic_positions):
                continue
            if (position, rule.id) in found:
                continue
            value = match.group("value") if "value" in rule.regex.groupindex else match.group(0)
            if value is None or not _accept_value(rule, match, value, rules, path):
                continue
            evidence = _evidence(rule, match, value, path)
            if evidence is None:
                continue
            if evidence.basis == BASIS_NAME and is_comment_line(lines[position]):
                continue
            following = list(lines[position + 1 : position + 1 + rule.following_lines])
            if rule.require_key_body:
                line_end = text.find("\n", match.end())
                rest = text[match.end() : len(text) if line_end < 0 else line_end]
                rest = _KEY_FOOTER.split(rest, maxsplit=1)[0]
                if has_key_payload([rest]):
                    # The whole block is on one line, as in a string literal with "\n".
                    following = [rest]
                elif not has_key_payload(lines[position + 1 : position + 1 + _KEY_BODY_MAX_LINES]):
                    # A header with nothing after it, or with a placeholder body, stays a
                    # placeholder finding; a header followed only by code is a reference
                    # to the format, not a key, and is not reported.
                    body = "".join(part.strip() for part in following)
                    if _bare_footers(following):
                        following = []
                    elif body and not looks_like_placeholder(body, rules.placeholder_markers):
                        continue
            reference = False
            if rule.following_lines:
                body = "".join(part.strip() for part in following)
                placeholder = not body or looks_like_placeholder(body, rules.placeholder_markers)
                fingerprint_value = body or match.group(0)
            else:
                judged = match.group(0) if rule.placeholder_scope == "match" else value
                name = match.group("name") if "name" in rule.regex.groupindex else ""
                placeholder = looks_like_placeholder(judged, rules.placeholder_markers)
                if not placeholder and rule.id == _URL_CREDENTIALS_RULE:
                    placeholder = is_placeholder_url(
                        match.group("user") or "", value, match.group("host") or "", lines[position]
                    )
                reference = not placeholder and _names_not_holds_a_secret(
                    rule, (name or "").casefold(), value
                )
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
                test_or_example=test_path or position in inline_tests,
                commit=commit,
                secret_name=reference,
                basis=evidence.basis,
                development_default=evidence.development_default,
                exposure=evidence.exposure,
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
