"""Shared syntax traversal. Grammars are installed with CodeSpyglass, never a target."""

from __future__ import annotations

import sys
import warnings
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from importlib import import_module
from time import monotonic

from tree_sitter import Language, Node, Parser

from codespyglass.languages.base import FunctionMetric
from codespyglass.languages.chunking import (
    blank_spans,
    comment_only,
    statement_starts,
    top_level_chunks,
)

_SAFE_PROGRESS_CALLBACK = sys.version_info >= (3, 14)
_PARSE_TIMEOUT_SECONDS = 2
# Timeouts are generous: a deadline guards against pathological input, never a
# performance target. Large files get more time, and a loaded machine still
# finishes valid source well inside the cap.
_PARSE_TIMEOUT_SECONDS_PER_CHUNK = 1
_PARSE_TIMEOUT_CHUNK_BYTES = 256 * 1024
_PARSE_TIMEOUT_MAX_SECONDS = 30

# Error-recovered trees are accepted only while the unparsed part is small and
# local. A region is one outermost ERROR or MISSING node. Each region weighs at
# least TOLERATED_REGION_MIN_BYTES, so zero-width MISSING nodes still count and a
# short file with any gap is rejected rather than measured.
TOLERATED_UNPARSED_FRACTION = 0.02
TOLERATED_UNPARSED_REGIONS = 5
TOLERATED_REGION_MIN_BYTES = 16

# When one unsupported construct makes error recovery swallow most of a file,
# the failure is localised (see chunking.py): top-level chunks that fail alone
# are blanked and the file re-parsed; chunks that only fail alone are restored;
# each remaining chunk is then narrowed to the smallest run of statement lines
# whose blanking still leaves a re-parse no worse than the chunk's. The blanked
# spans are accepted as recovered regions only while they are few and small.
# Ten per cent is five times the general tolerance because each blanked span is
# a validated statement boundary, not an unbounded error-recovery guess; its
# weight is its bytes without surrounding whitespace. LOCALISE_MAX_PARSES bounds
# every parse localisation makes (chunks, re-parses, narrowing), of which chunks
# take at most LOCALISE_MAX_CHUNK_PARSES (more chunks are merged into coarser
# ones). All of it runs inside the file's single parse deadline; when the budget
# or the deadline runs out during restoring or narrowing, the best validated
# state so far is judged.
LOCALISED_MAX_FRACTION = 0.10
LOCALISED_MAX_CHUNKS = 5
LOCALISE_MAX_PARSES = 400
LOCALISE_MAX_CHUNK_PARSES = 200

_UTF8_BOM = b"\xef\xbb\xbf"

GRAMMARS = {
    "javascript": ("tree_sitter_javascript", "language"),
    "typescript": ("tree_sitter_typescript", "language_typescript"),
    "tsx": ("tree_sitter_typescript", "language_tsx"),
    "java": ("tree_sitter_java", "language"),
    "csharp": ("tree_sitter_c_sharp", "language"),
    "php": ("tree_sitter_php", "language_php"),
    "go": ("tree_sitter_go", "language"),
    "ruby": ("tree_sitter_ruby", "language"),
    "cpp": ("tree_sitter_cpp", "language"),
    "c": ("tree_sitter_c", "language"),
    "kotlin": ("tree_sitter_kotlin", "language"),
    "bash": ("tree_sitter_bash", "language"),
    "powershell": ("tree_sitter_powershell", "language"),
    "rust": ("tree_sitter_rust", "language"),
    "scala": ("tree_sitter_scala", "language"),
    "terraform": ("tree_sitter_hcl", "language"),
    "dockerfile": ("codespyglass.languages.dockerfile.grammar", "language"),
    "bicep": ("tree_sitter_bicep", "language"),
}


@cache
def _language(language_id: str) -> Language:
    module_name, factory_name = GRAMMARS[language_id]
    language = getattr(import_module(module_name), factory_name)()
    return language if isinstance(language, Language) else Language(language)


class ParseDeadlineExceeded(ValueError):
    """The parser deadline expired; the source was not judged malformed."""

    def __init__(self, seconds: int) -> None:
        super().__init__(f"parser deadline of {seconds} s expired")
        self.seconds = seconds


class SourceSyntaxUnavailable(ValueError):
    """The grammar could not parse enough of the source to measure it."""

    def __init__(self, recovery: ParseRecovery | None = None) -> None:
        super().__init__("source syntax unavailable")
        self.recovery = recovery


@dataclass(frozen=True)
class ParseRecovery:
    """Where an accepted error-recovered tree could not be parsed (lines are 1-based)."""

    regions: tuple[tuple[int, int], ...] = ()
    unparsed_bytes: int = 0  # Weighted: each region counts at least TOLERATED_REGION_MIN_BYTES.

    @property
    def recovered(self) -> bool:
        return bool(self.regions)

    @property
    def first_line(self) -> int | None:
        return self.regions[0][0] if self.regions else None

    def overlaps(self, start_line: int, end_line: int) -> bool:
        return any(start <= end_line and start_line <= end for start, end in self.regions)


CLEAN = ParseRecovery()


def parse_deadline_seconds(size: int) -> int:
    """Base deadline plus one second per whole 256 KiB, capped."""
    chunks = max(size, 0) // _PARSE_TIMEOUT_CHUNK_BYTES
    return min(
        _PARSE_TIMEOUT_SECONDS + chunks * _PARSE_TIMEOUT_SECONDS_PER_CHUNK,
        _PARSE_TIMEOUT_MAX_SECONDS,
    )


def _mask_bom(source: bytes) -> bytes:
    """Some grammars reject a UTF-8 BOM; spaces of the same length keep every offset."""
    return b"   " + source[3:] if source.startswith(_UTF8_BOM) else source


def _parse(language_id: str, source: bytes, suffix: str, deadline: float | None = None) -> Node:
    grammar = "tsx" if language_id == "typescript" and suffix == ".tsx" else language_id
    language = _language(grammar)
    source = _mask_bom(source)
    seconds = parse_deadline_seconds(len(source))
    stop_at = monotonic() + seconds
    if deadline is not None:
        stop_at = min(stop_at, deadline)
    if _SAFE_PROGRESS_CALLBACK:
        parser = Parser(language)

        def read_chunk(offset: int, point: object) -> bytes:
            return source[offset : offset + 8192]

        def should_stop(offset: int, has_error: bool) -> bool:
            return monotonic() > stop_at

        tree = parser.parse(read_chunk, progress_callback=should_stop)
    else:
        # v0.25.2 builds callback arguments with C format "p", added in Python
        # 3.14, then dereferences NULL on older versions. Keep the native deadline
        # through its supported legacy API instead of entering that callback.
        # Upstream: tree-sitter/py-tree-sitter v0.25.2, binding/parser.c.
        micros = seconds * 1_000_000
        if deadline is not None:
            micros = min(micros, max(int((deadline - monotonic()) * 1_000_000), 1))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            parser = Parser(language, timeout_micros=micros)
        tree = parser.parse(source)
    if tree is None:  # Only cancellation by the deadline returns no tree.
        raise ParseDeadlineExceeded(seconds)
    return tree.root_node


def error_recovery(root: Node) -> ParseRecovery:
    """Locate outermost ERROR/MISSING nodes, descending only into erroneous subtrees."""
    if not root.has_error:
        return CLEAN
    nodes: list[Node] = []
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type == "ERROR" or node.is_missing:
            nodes.append(node)
        elif node.has_error:
            pending.extend(reversed(node.children))
    nodes.sort(key=lambda item: item.start_byte)
    regions = tuple((node.start_point.row + 1, node.end_point.row + 1) for node in nodes)
    weight = sum(max(node.end_byte - node.start_byte, TOLERATED_REGION_MIN_BYTES) for node in nodes)
    return ParseRecovery(regions, weight)


def tolerable(recovery: ParseRecovery, size: int) -> bool:
    return (
        len(recovery.regions) <= TOLERATED_UNPARSED_REGIONS
        and recovery.unparsed_bytes < TOLERATED_UNPARSED_FRACTION * size
    )


def parse_source_tolerant(
    language_id: str, source: bytes, suffix: str = ""
) -> tuple[Node, ParseRecovery]:
    """Accept an error-recovered tree only when its unparsed regions are small and few.

    A tree over the budget gets one more chance: the failure is localised to the
    smallest spans of lines the grammar cannot parse (``_localise``). Otherwise
    the original rejection stands.
    """
    # One deadline covers the first parse and any localisation after it.
    deadline = monotonic() + parse_deadline_seconds(len(source))
    root = _parse(language_id, source, suffix)
    recovery = error_recovery(root)
    if root.has_error and not (recovery.recovered and tolerable(recovery, len(source))):
        try:
            localised = _localise(language_id, source, suffix, deadline)
        except ParseDeadlineExceeded:
            localised = None  # Localisation is best effort; the first verdict stands.
        if localised is None:
            raise SourceSyntaxUnavailable(recovery if recovery.recovered else None)
        return localised
    return root, recovery


def _coarsen(chunks: list[tuple[int, int]], limit: int) -> list[tuple[int, int]]:
    """Merge neighbouring chunks so at most ``limit`` remain."""
    if len(chunks) <= limit:
        return chunks
    size = -(-len(chunks) // limit)
    return [
        (chunks[index][0], chunks[min(index + size, len(chunks)) - 1][1])
        for index in range(0, len(chunks), size)
    ]


def _region(source: bytes, start: int, end: int) -> tuple[int, int]:
    """1-based first and last non-blank lines of a span."""
    body = source[start:end]
    leading = len(body) - len(body.lstrip())
    trailing = len(body.rstrip())
    first = source.count(b"\n", 0, start + leading) + 1
    last = source.count(b"\n", 0, start + max(trailing - 1, leading)) + 1
    return first, last


def _weight(source: bytes, span: tuple[int, int]) -> int:
    """A blanked span weighs its bytes without surrounding whitespace, at least the minimum."""
    return max(len(source[span[0] : span[1]].strip()), TOLERATED_REGION_MIN_BYTES)


def _no_worse(recovery: ParseRecovery, baseline: ParseRecovery) -> bool:
    return (
        len(recovery.regions) <= len(baseline.regions)
        and recovery.unparsed_bytes <= baseline.unparsed_bytes
    )


class _BudgetExhausted(Exception):
    """The localisation parse budget is spent."""


_STOP = (_BudgetExhausted, ParseDeadlineExceeded)
Span = tuple[int, int]
Attempt = tuple[Node, ParseRecovery]


class _Localiser:
    """Blame the smallest spans the grammar cannot parse, within one parse budget."""

    def __init__(self, language_id: str, source: bytes, suffix: str, deadline: float) -> None:
        self.language_id = language_id
        self.source = _mask_bom(source)
        self.suffix = suffix
        self.deadline = deadline
        self.parses_left = LOCALISE_MAX_PARSES
        self.stopped = False

    def parse(self, data: bytes) -> Node:
        if self.parses_left <= 0:
            raise _BudgetExhausted
        self.parses_left -= 1
        return _parse(self.language_id, data, self.suffix, self.deadline)

    def attempt(self, blamed: list[Span]) -> Attempt | None:
        """Re-parse with the spans blanked; None unless the residual is tolerable."""
        root = self.parse(blank_spans(self.source, blamed))
        residual = error_recovery(root)
        if residual.recovered and not tolerable(residual, len(self.source)):
            return None
        if root.has_error and not residual.recovered:
            return None
        return root, residual

    def run(self) -> Attempt | None:
        chunks = _coarsen(top_level_chunks(self.source), LOCALISE_MAX_CHUNK_PARSES)
        if len(chunks) < 2:
            return None
        try:
            candidates = [
                (start, end)
                for start, end in chunks
                if not comment_only(self.source[start:end])
                and self.parse(self.source[start:end]).has_error
            ]
            result = self.attempt(candidates) if candidates else None
        except _STOP:
            return None
        if result is None:
            return None
        blamed, result = self.restore(candidates, result)
        if len(blamed) > LOCALISED_MAX_CHUNKS:
            return None
        for nested in (False, True):
            cuts = statement_starts(self.source, nested=nested)
            for span in sorted(blamed, key=lambda item: item[1] - item[0], reverse=True):
                if self.stopped:
                    break
                blamed, result = self.narrow(blamed, span, result, cuts)
        weight = sum(_weight(self.source, span) for span in blamed)
        if weight > LOCALISED_MAX_FRACTION * len(self.source):
            return None
        root, residual = result
        regions = sorted([*(_region(self.source, *span) for span in blamed), *residual.regions])
        return root, ParseRecovery(tuple(regions), weight + residual.unparsed_bytes)

    def restore(self, candidates: list[Span], result: Attempt) -> tuple[list[Span], Attempt]:
        """Un-blame chunks that only fail alone (a PowerShell param block, a lone `else`)."""
        blamed = list(candidates)
        for chunk in candidates:
            trial = [item for item in blamed if item != chunk]
            if not trial:
                break
            try:
                retried = self.attempt(trial)
            except _STOP:
                self.stopped = True
                break
            if retried is not None:
                blamed, result = trial, retried
        return blamed, result

    def narrow(
        self, blamed: list[Span], span: Span, result: Attempt, cuts: list[int]
    ) -> tuple[list[Span], Attempt]:
        """Shrink one blamed span to the smallest run of cut-point lines still accepted.

        Binary search moves the start forward, then the end back. Every
        accepted step is smaller and validated by a re-parse no worse than the
        span's, so running out of budget keeps the last accepted span.
        """
        start, end = span
        inner = [cut for cut in cuts if start < cut < end]
        if not inner:
            return blamed, result
        others = [item for item in blamed if item != span]
        baseline = result[1]
        best, best_result = span, result

        def accepted(candidate: Span) -> Attempt | None:
            trial = self.attempt([*others, candidate])
            return trial if trial is not None and _no_worse(trial[1], baseline) else None

        try:
            starts = [start, *inner]
            low, high = 0, len(starts) - 1
            while low < high:
                middle = (low + high + 1) // 2
                trial = accepted((starts[middle], end))
                if trial is None:
                    high = middle - 1
                else:
                    low, best, best_result = middle, (starts[middle], end), trial
            ends = [cut for cut in inner if cut > best[0]] + [end]
            low, high = 0, len(ends) - 1
            while low < high:
                middle = (low + high) // 2
                trial = accepted((best[0], ends[middle]))
                if trial is None:
                    low = middle + 1
                else:
                    high, best, best_result = middle, (best[0], ends[middle]), trial
        except _STOP:
            self.stopped = True
        return [*others, best], best_result


def _localise(
    language_id: str, source: bytes, suffix: str, deadline: float
) -> tuple[Node, ParseRecovery] | None:
    """Blame the smallest spans the grammar cannot parse, or return None."""
    return _Localiser(language_id, source, suffix, deadline).run()


def parse_source(language_id: str, source: bytes, suffix: str = "") -> Node:
    """Reject error-recovered trees instead of treating malformed files as measured."""
    root = _parse(language_id, source, suffix)
    if root.has_error:
        raise SourceSyntaxUnavailable()
    return root


def walk(root: Node) -> Iterator[Node]:
    """Iterative traversal avoids Python recursion failures on deeply nested syntax."""
    pending = [root]
    while pending:
        node = pending.pop()
        yield node
        pending.extend(reversed(node.named_children))


def text(node: Node, source: bytes) -> str:
    """Internal matching only; returned source must never enter report evidence."""
    return source[node.start_byte : node.end_byte].decode("utf-8")


_SUITE_CALLEES = frozenset({"describe", "context", "suite"})
_SUITE_MODIFIERS = frozenset({"only", "skip", "todo", "concurrent", "sequential", "each"})


def is_suite_callback(function: Node, source: bytes) -> bool:
    """A JavaScript/TypeScript callback of `describe(...)` and similar: a container of tests.

    Covers `describe.only(...)`, `describe.each(rows)(...)` and the like. `it` and `test`
    callbacks are units of logic and are not matched.
    """
    if function.type not in {"arrow_function", "function_expression"}:
        return False
    arguments = function.parent
    call = arguments.parent if arguments is not None else None
    if arguments is None or arguments.type != "arguments":
        return False
    if call is None or call.type != "call_expression":
        return False
    callee = call.child_by_field_name("function")
    while callee is not None and callee.type == "call_expression":  # describe.each(rows)(...)
        callee = callee.child_by_field_name("function")
    while callee is not None and callee.type == "member_expression":
        name = callee.child_by_field_name("property")
        if name is None or text(name, source) not in _SUITE_MODIFIERS:
            return False
        callee = callee.child_by_field_name("object")
    return (
        callee is not None
        and callee.type == "identifier"
        and text(callee, source) in _SUITE_CALLEES
    )


def measure(
    root: Node,
    source: bytes,
    *,
    function_types: frozenset[str],
    decision_types: frozenset[str],
    nesting_types: frozenset[str],
    boolean_types: frozenset[str],
    case_types: frozenset[str] = frozenset(),
) -> list[FunctionMetric]:
    """Measure the shared syntax profile with isolated nested callable scopes."""
    values: list[FunctionMetric] = []
    class_types = {
        "class_declaration",
        "class",
        "class_definition",
        "interface_declaration",
        "record_declaration",
        "enum_declaration",
        "annotation_type_declaration",
        "struct_declaration",
        "class_body",
        "class_specifier",
        "struct_specifier",
        "union_specifier",
        "impl_item",
        "trait_item",
        "struct_item",
        "enum_item",
    }
    for function in walk(root):
        if function.type not in function_types:
            continue
        if function.has_error:  # Error-recovered syntax inside: measured nowhere.
            continue
        body = function.child_by_field_name("body")
        if body is None:  # Abstract signatures and declarations have no executable body.
            continue
        if is_suite_callback(function, source):  # Tests inside it are measured on their own.
            continue
        decisions, nesting = 1, 0
        pending = [(body, 0)]
        while pending:
            node, depth = pending.pop()
            if node.type in {"when_clause", "guard"}:
                continue
            if node.type in function_types or node.type in class_types:
                continue
            if node.type in decision_types:
                decisions += 1
            if node.type in boolean_types:
                operator = node.child_by_field_name("operator")
                operators = (
                    [text(operator, source)]
                    if operator is not None
                    else [text(child, source) for child in node.children if not child.is_named]
                )
                decisions += sum(op in {"&&", "||", "and", "or"} for op in operators)
            # An explicit default label contributes no decision.
            if node.type in case_types and not any(
                child.type == "default"
                or (
                    child.type == "discard"
                    and not any(c.type == "when_clause" for c in node.children)
                )
                for child in node.children
            ):
                decisions += 1
            if node.type in nesting_types:
                parent = node.parent
                # Else-if chains have the same control nesting as their initial if.
                is_else_if = (
                    node.type == "if_statement"
                    and parent is not None
                    and (
                        parent.type in {"else_clause", "else"}
                        or (
                            parent.type == "if_statement"
                            and parent.child_by_field_name("alternative") == node
                        )
                    )
                )
                if not is_else_if:
                    depth += 1
                nesting = max(nesting, depth)
            pending.extend((child, depth) for child in reversed(node.named_children))
        values.append(
            FunctionMetric(
                function.start_point.row + 1, function.end_point.row + 1, decisions, nesting
            )
        )
    return sorted(values, key=lambda item: (item.line, item.end_line))
