"""Local cryptography inventory and risk rules for source and configuration files.

Rules come from a versioned, dated catalogue. Weak/deprecated use and quantum-vulnerable
public-key use are separate categories; the second is a migration-planning signal.
Matched text is never returned; hard-coded key values are only checked for references.
"""

from __future__ import annotations

import re
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from codespyglass.analyzers.comment_mask import mask_comments
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.review_rules import (
    MAX_FILE_BYTES,
    Catalogue,
    CatalogueError,
    LineIndex,
    bounded_lines,
    compile_pattern,
    file_type_for,
    is_reference_value,
    is_test_or_example_path,
    load_catalogue,
    looks_like_placeholder,
    read_text_file,
)

CRYPTO_CATALOGUE = "crypto-rules-v1.json"
CRYPTO_TIMEOUT_SECONDS = 180.0
MAX_CRYPTO_MATCHES_COLLECTED = 10_000
CATEGORIES = ("weak", "quantum_vulnerable", "post_quantum", "inventory")
_PLACEHOLDER_MARKERS = ("example", "changeme", "placeholder", "dummy", "xxxx", "your_", "<")


@dataclass(frozen=True)
class CryptoRule:
    id: str
    title: str
    category: str
    algorithm: str
    severity: str
    confidence: str
    replacement: str
    source: str
    file_types: frozenset[str]
    patterns: dict[str, tuple[re.Pattern[str], ...]]
    context: re.Pattern[str] | None = None
    min_bits: int | None = None
    file_requires: dict[str, re.Pattern[str]] = field(default_factory=dict)
    covered_by: dict[str, tuple[str, ...]] = field(default_factory=dict)
    sensitive_value: bool = False
    # Match only code: comment text is blanked first (prose naming a protocol, #219).
    ignore_comments: bool = False

    def patterns_for(self, file_type: str) -> tuple[re.Pattern[str], ...]:
        return (*self.patterns.get(file_type, ()), *self.patterns.get("*", ()))


@dataclass(frozen=True)
class CryptoRules:
    catalogue: Catalogue
    rules: tuple[CryptoRule, ...]
    file_types: dict[str, Any]
    excluded_filenames: frozenset[str]
    key_material_extensions: dict[str, str]
    post_quantum_options: dict[str, dict[str, str]]

    def applicable(self, present: set[str]) -> list[CryptoRule]:
        return [rule for rule in self.rules if rule.file_types & present]

    def label(self, file_type: str) -> str:
        return str(self.file_types.get(file_type, {}).get("label", file_type))


@dataclass(frozen=True)
class CryptoMatch:
    rule_id: str
    title: str
    category: str
    algorithm: str
    severity: str
    confidence: str
    path: str
    line: int
    file_type: str
    test_or_example: bool
    replacement: str
    source: str
    key_bits: int | None = None
    likely_placeholder: bool = False


@dataclass
class CryptoResult:
    matches: list[CryptoMatch] = field(default_factory=list)
    inventory: dict[tuple[str, str], dict[str, int]] = field(default_factory=dict)
    key_material: list[tuple[str, str]] = field(default_factory=list)
    files_scanned: int = 0
    files_by_type: Counter[str] = field(default_factory=Counter)
    skipped_size: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)
    lines_truncated: int = 0
    files_not_reached: int = 0
    matches_dropped: int = 0
    # Committed files in default-ignored folders could not be listed (timeout or Git error).
    listing_incomplete: bool = False

    @property
    def status(self) -> Literal["completed", "partial", "skipped"]:
        if (
            self.skipped_size
            or self.unreadable
            or self.files_not_reached
            or self.listing_incomplete
        ):
            return "partial"
        return "completed" if self.files_scanned or self.key_material else "skipped"


def _string_list(value: object, rule_id: str, key: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise CatalogueError(f"rule {rule_id} {key} must be a list of strings")
    return value


def _crypto_rule(record: dict[str, Any], known_types: set[str]) -> CryptoRule:
    rule_id = str(record["id"])
    if record["category"] not in CATEGORIES:
        raise CatalogueError(f"rule {rule_id} has an unknown category")
    for key in ("algorithm", "replacement"):
        if not isinstance(record.get(key), str) or not record[key]:
            raise CatalogueError(f"rule {rule_id} is missing {key}")
    raw_patterns = record.get("patterns")
    if not isinstance(raw_patterns, dict) or not raw_patterns:
        raise CatalogueError(f"rule {rule_id} needs patterns")
    patterns: dict[str, tuple[re.Pattern[str], ...]] = {}
    for file_type, items in raw_patterns.items():
        if file_type != "*" and file_type not in known_types:
            raise CatalogueError(f"rule {rule_id} names unknown file type {file_type}")
        patterns[file_type] = tuple(
            compile_pattern(item, rule_id) for item in _string_list(items, rule_id, "patterns")
        )
    file_types = frozenset(_string_list(record.get("file_types"), rule_id, "file_types"))
    if not file_types <= known_types:
        raise CatalogueError(f"rule {rule_id} names an unknown file type")
    context = record.get("context")
    min_bits = record.get("min_bits")
    requires = record.get("file_requires", {})
    covered = record.get("covered_by", {})
    if not isinstance(requires, dict) or not isinstance(covered, dict):
        raise CatalogueError(f"rule {rule_id} has malformed file_requires or covered_by")
    return CryptoRule(
        id=rule_id,
        title=str(record["title"]),
        category=str(record["category"]),
        algorithm=str(record["algorithm"]),
        severity=str(record["severity"]),
        confidence=str(record["confidence"]),
        replacement=str(record["replacement"]),
        source=str(record["source"]),
        file_types=file_types,
        patterns=patterns,
        context=compile_pattern(context, rule_id) if isinstance(context, str) else None,
        min_bits=min_bits if isinstance(min_bits, int) else None,
        file_requires={
            str(key): compile_pattern(str(value), rule_id) for key, value in requires.items()
        },
        covered_by={
            str(key): tuple(_string_list(value, rule_id, "covered_by"))
            for key, value in covered.items()
        },
        sensitive_value=record.get("sensitive_value") is True,
        ignore_comments=record.get("ignore_comments") is True,
    )


def build_crypto_rules(catalogue: Catalogue) -> CryptoRules:
    data = catalogue.data
    file_types = data.get("file_types")
    if not isinstance(file_types, dict) or not file_types:
        raise CatalogueError("crypto catalogue requires file_types")
    known = set(file_types)
    return CryptoRules(
        catalogue=catalogue,
        rules=tuple(_crypto_rule(record, known) for record in data["rules"]),
        file_types=file_types,
        excluded_filenames=frozenset(data.get("excluded_filenames", [])),
        key_material_extensions={
            str(key).casefold(): str(value)
            for key, value in data.get("key_material_extensions", {}).items()
        },
        post_quantum_options={
            str(key): {"text": str(value["text"]), "source": str(value["source"])}
            for key, value in data.get("post_quantum_options", {}).items()
        },
    )


@cache
def crypto_rules() -> CryptoRules:
    return build_crypto_rules(load_catalogue(CRYPTO_CATALOGUE))


# Batch files share the shell file type, but '#' is not a comment there (it uses REM
# and '::'), so their text is never masked.
_UNMASKED_SUFFIXES = frozenset({".bat", ".cmd"})


def _no_comment_mask(path: str) -> bool:
    return PurePosixPath(path).suffix.casefold() in _UNMASKED_SUFFIXES


def crypto_file_type(path: str, rules: CryptoRules) -> str | None:
    if PurePosixPath(path).name in rules.excluded_filenames:
        return None
    return file_type_for(path, rules.file_types)


def scan_crypto_lines(
    lines: Sequence[str], path: str, file_type: str, rules: CryptoRules
) -> tuple[list[CryptoMatch], Counter[tuple[str, str]]]:
    """Rule matches (weak, quantum-vulnerable, post-quantum) and inventory occurrence counts."""
    text = "\n".join(lines)
    index = LineIndex(list(lines))
    test_path = is_test_or_example_path(path)
    found: dict[tuple[int, str], CryptoMatch] = {}
    occurrences: Counter[tuple[str, str]] = Counter()
    code: tuple[str, list[str]] | None = None
    for rule in rules.rules:
        if file_type not in rule.file_types:
            continue
        required = rule.file_requires.get(file_type)
        if required is not None and not required.search(text):
            continue
        search_text, search_lines = text, lines
        if (
            rule.ignore_comments
            and not _no_comment_mask(path)
            and any(p.search(text) for p in rule.patterns_for(file_type))
        ):
            # Lex only files the rule matches at all; blanking keeps offsets and lines.
            if code is None:
                code_lines = mask_comments(lines, file_type)
                code = ("\n".join(code_lines), code_lines)
            search_text, search_lines = code
        for pattern in rule.patterns_for(file_type):
            for match in pattern.finditer(search_text):
                position = index.position(match.start())
                if (position, rule.id) in found:
                    continue
                bits: int | None = None
                if "bits" in pattern.groupindex and match.group("bits"):
                    bits = int(match.group("bits"))
                    if rule.min_bits is not None and bits >= rule.min_bits:
                        continue
                if rule.context is not None and not rule.context.search(search_lines[position]):
                    continue
                placeholder = False
                if "value" in pattern.groupindex and match.group("value") is not None:
                    value = match.group("value")
                    if is_reference_value(value):
                        continue
                    placeholder = looks_like_placeholder(value, _PLACEHOLDER_MARKERS)
                occurrences[(rule.algorithm, rule.category)] += 1
                if rule.category == "inventory":
                    found[(position, rule.id)] = CryptoMatch(
                        rule.id,
                        "",
                        "inventory",
                        "",
                        "",
                        "",
                        path,
                        position + 1,
                        file_type,
                        test_path,
                        "",
                        "",
                    )
                    continue
                found[(position, rule.id)] = CryptoMatch(
                    rule_id=rule.id,
                    title=rule.title,
                    category=rule.category,
                    algorithm=rule.algorithm,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    path=path,
                    line=position + 1,
                    file_type=file_type,
                    test_or_example=test_path,
                    replacement=rule.replacement,
                    source=rule.source,
                    key_bits=bits,
                    likely_placeholder=placeholder,
                )
    weak_lines = {line for (line, _), item in found.items() if item.category == "weak"}
    matches = [
        item
        for (line, _), item in found.items()
        if item.category != "inventory"
        and not (item.category == "quantum_vulnerable" and line in weak_lines)
    ]
    return sorted(matches, key=lambda item: (item.line, item.rule_id)), occurrences


def scan_crypto(
    root: Path,
    items: Sequence[FileInventory],
    *,
    rules: CryptoRules,
    timeout: float = CRYPTO_TIMEOUT_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> CryptoResult:
    result = CryptoResult()
    inventory_files: dict[tuple[str, str], set[str]] = defaultdict(set)
    inventory_counts: Counter[tuple[str, str]] = Counter()
    started = clock()
    ordered = sorted(items, key=lambda item: item.path)
    for position, item in enumerate(ordered):
        if clock() - started > timeout:
            result.files_not_reached = len(ordered) - position
            break
        suffix = PurePosixPath(item.path).suffix.casefold()
        if suffix in rules.key_material_extensions:
            result.key_material.append((item.path, rules.key_material_extensions[suffix]))
        file_type = crypto_file_type(item.path, rules)
        if file_type is None or item.is_binary:
            continue
        if item.bytes > MAX_FILE_BYTES:
            result.skipped_size.append(item.path)
            continue
        try:
            text = read_text_file(root / item.path)
        except OSError:
            result.unreadable.append(item.path)
            continue
        if text is None:
            continue
        lines, truncated = bounded_lines(text)
        result.lines_truncated += truncated
        result.files_scanned += 1
        result.files_by_type[file_type] += 1
        matches, occurrences = scan_crypto_lines(lines, item.path, file_type, rules)
        for key, count in occurrences.items():
            inventory_counts[key] += count
            inventory_files[key].add(item.path)
        room = max(MAX_CRYPTO_MATCHES_COLLECTED - len(result.matches), 0)
        result.matches.extend(matches[:room])
        result.matches_dropped += max(len(matches) - room, 0)
    result.inventory = {
        key: {"files": len(inventory_files[key]), "occurrences": count}
        for key, count in inventory_counts.items()
    }
    return result
