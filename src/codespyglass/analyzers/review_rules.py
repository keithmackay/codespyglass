"""Shared, privacy-safe helpers for the secret and cryptography reviews.

Nothing here returns matched text. Callers receive rule metadata, line numbers and, for
secrets, a short keyed fingerprint whose per-scan key is never stored.
"""

from __future__ import annotations

import bisect
import hashlib
import hmac
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from pathlib import PurePosixPath
from typing import Any

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_LINE_CHARS = 10_000
FINGERPRINT_HEX_CHARS = 12

_TEST_DIRECTORIES = {
    "test",
    "tests",
    "__tests__",
    "__test__",
    "spec",
    "specs",
    "fixture",
    "fixtures",
    "testdata",
    "test_data",
    "test-data",
    "example",
    "examples",
    "sample",
    "samples",
    "mock",
    "mocks",
    "__mocks__",
    "demo",
    "demos",
    "docs",
    "doc",
}
_TEST_FILE = re.compile(
    r"(?i)(?:^test_.*|.*_test\.[a-z0-9]+|.*\.(?:test|spec)\.[a-z0-9]+|.*Tests?\.(?:java|kt|cs|scala)"
    r"|.*\.(?:example|sample|template|dist|tmpl)(?:\.[a-z0-9]+)?|readme(?:\.[a-z0-9]+)?|.*\.md)$"
)
# "test data" as a whole word in a filename (keys_test_data.go); latest_data.py is not one.
_TEST_DATA_FILE = re.compile(r"(?i)(?:^|[_.-])test[_-]?data(?:[_.-]|$)")
_REFERENCE_VALUE = re.compile(
    r"^(?:\$\{.*\}|\{\{.*\}\}|\$\(.*\)|%\(.*\)s?|#\{.*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%"
    r"|<[^<>]{1,80}>|\[[^\[\]]{1,80}\])$"
)


class CatalogueError(ValueError):
    """A packaged rule catalogue is missing, malformed or contains an invalid rule."""


@dataclass(frozen=True)
class Catalogue:
    """Validated catalogue metadata plus the raw rule records."""

    catalogue_id: str
    version: str
    reviewed: str
    data: dict[str, Any]

    def summary(self, applicable_rules: int | None = None) -> dict[str, Any]:
        rules = self.data.get("rules", [])
        summary: dict[str, Any] = {
            "id": self.catalogue_id,
            "version": self.version,
            "reviewed": self.reviewed,
            "rule_count": len(rules),
        }
        if applicable_rules is not None:
            summary["applicable_rule_count"] = applicable_rules
        return summary


def parse_catalogue(raw: str) -> Catalogue:
    """Validate the shared catalogue envelope; rule-specific checks belong to each scanner."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CatalogueError("rule catalogue is not valid JSON") from exc
    if not isinstance(data, dict):
        raise CatalogueError("rule catalogue must be a JSON object")
    for key in ("catalogue_id", "version", "reviewed"):
        if not isinstance(data.get(key), str) or not data[key]:
            raise CatalogueError(f"rule catalogue requires {key}")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", data["reviewed"]):
        raise CatalogueError("rule catalogue reviewed date must use YYYY-MM-DD")
    rules = data.get("rules")
    if not isinstance(rules, list) or not rules:
        raise CatalogueError("rule catalogue requires a non-empty rules list")
    seen: set[str] = set()
    for rule in rules:
        if not isinstance(rule, dict):
            raise CatalogueError("each rule must be an object")
        for key in ("id", "title", "category", "severity", "confidence", "source"):
            if not isinstance(rule.get(key), str) or not rule[key]:
                raise CatalogueError(f"rule is missing {key}")
        if rule["id"] in seen:
            raise CatalogueError(f"duplicate rule id {rule['id']}")
        if not rule["source"].startswith("https://"):
            raise CatalogueError(f"rule {rule['id']} needs an https source reference")
        seen.add(rule["id"])
    return Catalogue(data["catalogue_id"], data["version"], data["reviewed"], data)


@cache
def load_catalogue(name: str) -> Catalogue:
    resource = files("codespyglass").joinpath(f"data/{name}")
    try:
        raw = resource.read_text(encoding="utf-8")
    except OSError as exc:
        raise CatalogueError(f"rule catalogue {name} is unavailable") from exc
    return parse_catalogue(raw)


def compile_pattern(pattern: str, rule_id: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise CatalogueError(f"rule {rule_id} has an invalid pattern") from exc


def is_test_or_example_path(path: str) -> bool:
    """Path-convention guess that a file is a test, fixture, example or documentation."""
    parts = PurePosixPath(path.replace("\\", "/")).parts
    if any(part.casefold() in _TEST_DIRECTORIES for part in parts[:-1]):
        return True
    return bool(parts) and bool(_TEST_FILE.match(parts[-1]) or _TEST_DATA_FILE.search(parts[-1]))


def is_reference_value(value: str) -> bool:
    """Template or environment references are not literal secrets."""
    return bool(_REFERENCE_VALUE.match(value.strip()))


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def looks_like_placeholder(value: str, markers: tuple[str, ...]) -> bool:
    """Conservative guess that a literal is a documented placeholder rather than a credential."""
    folded = value.casefold()
    if any(marker in folded for marker in markers):
        return True
    stripped = folded.strip("'\"` ")
    if len(set(stripped)) <= 2:
        return True
    return bool(re.fullmatch(r"[x*.#_-]+|0+|1234567890?|abcdefg?h?", stripped))


def fingerprint(salt: bytes, rule_group: str, value: str) -> str:
    """Short keyed digest so duplicates group within one scan; the salt is never stored."""
    digest = hmac.new(salt, f"{rule_group}\x00{value}".encode(), hashlib.sha256).hexdigest()
    return digest[:FINGERPRINT_HEX_CHARS]


def bounded_lines(text: str) -> tuple[list[str], int]:
    """Split text into lines, blanking overlong ones so line numbers stay correct.

    Only ``\\n`` (with an optional ``\\r`` before it) ends a line, as in Git,
    so a reported line number matches the file and the Git-history scan. ``str.splitlines``
    would also break on form feeds, vertical tabs and Unicode separators and shift every
    later line number.
    """
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    lines = [line.removesuffix("\r") for line in lines]
    truncated = 0
    for index, line in enumerate(lines):
        if len(line) > MAX_LINE_CHARS:
            lines[index] = ""
            truncated += 1
    return lines, truncated


class LineIndex:
    """Map character offsets in a newline-joined text back to line positions."""

    def __init__(self, lines: list[str]) -> None:
        self.starts: list[int] = []
        offset = 0
        for line in lines:
            self.starts.append(offset)
            offset += len(line) + 1

    def position(self, offset: int) -> int:
        """Zero-based index into the line list."""
        return max(0, bisect.bisect_right(self.starts, offset) - 1)


def file_type_for(path: str, file_types: dict[str, Any]) -> str | None:
    """Catalogue file-type key for a relative path, or None when no rule applies."""
    name = PurePosixPath(path).name
    suffix = PurePosixPath(path).suffix.casefold()
    for key, spec in file_types.items():
        if name in spec.get("filenames", ()):
            return key
        if any(name.startswith(prefix) for prefix in spec.get("filename_prefixes", ())):
            return key
    for key, spec in file_types.items():
        if suffix and suffix in spec.get("extensions", ()):
            return key
    return None


def read_text_file(path: Any) -> str | None:
    """Read a bounded text file; None for binary or undecodable content."""
    data: bytes = path.read_bytes()
    if b"\x00" in data:
        return None
    return data.decode("utf-8", errors="replace")
