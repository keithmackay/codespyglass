"""Find the lines of a Rust source file that belong to inline test code.

Idiomatic Rust unit tests live inside production files, in an item marked
``#[cfg(test)]`` (usually ``mod tests { ... }``) or in functions marked ``#[test]``.
Path conventions cannot see them, so the secret scanner asks this module which
lines are test code. The scan is a single linear pass over the text that skips
comments, string literals (raw strings included) and character literals while
matching braces. It is a heuristic, not a parser: an attribute it cannot pair
with a braced item marks nothing.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

# `#[cfg(test)]`, `#[cfg(all(test, ...))]`, `#[cfg(any(test, ...))]`, and test-function
# attributes such as `#[test]`, `#[tokio::test]` or `#[rstest]`. `not(test)` is excluded.
_TEST_ATTRIBUTE = re.compile(
    r"#\[\s*(?:cfg\s*\(\s*(?:(?:all|any)\s*\([^\]]*?)?\btest\b[^\]]*\)"
    r"|(?:[A-Za-z_][A-Za-z0-9_]*::)*(?:test|rstest|test_case)\b[^\]]*)\]"
)
_NOT_TEST = re.compile(r"\bnot\s*\(\s*test\b")
_RAW_STRING = re.compile(r'b?r(#*)"')
_CHAR_LITERAL = re.compile(r"'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]{1,6}\}|.)|[^\\'\n])'")


def _code_mask(text: str) -> list[bool]:
    """True for each character that is code, False inside comments and literals."""
    mask = [True] * len(text)
    index, length = 0, len(text)
    while index < length:
        char = text[index]
        if text.startswith("//", index):
            end = text.find("\n", index)
            end = length if end < 0 else end
        elif text.startswith("/*", index):
            depth, end = 1, index + 2
            while end < length and depth:
                if text.startswith("/*", end):
                    depth, end = depth + 1, end + 2
                elif text.startswith("*/", end):
                    depth, end = depth - 1, end + 2
                else:
                    end += 1
        elif char in "rb" and (raw := _RAW_STRING.match(text, index)) and not _ident(text, index):
            closing = '"' + raw.group(1)
            found = text.find(closing, raw.end())
            end = length if found < 0 else found + len(closing)
        elif char == '"':
            end = index + 1
            while end < length and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            end = min(end + 1, length)
        elif char == "'" and (literal := _CHAR_LITERAL.match(text, index)):
            end = literal.end()
        else:
            index += 1
            continue
        for position in range(index, end):
            mask[position] = False
        index = end
    return mask


def _ident(text: str, index: int) -> bool:
    """True when the character before ``index`` continues an identifier."""
    return index > 0 and (text[index - 1].isalnum() or text[index - 1] == "_")


def rust_test_lines(lines: Sequence[str]) -> frozenset[int]:
    """Zero-based indexes of the lines inside ``#[cfg(test)]`` items and ``#[test]`` functions."""
    text = "\n".join(lines)
    if "test" not in text:
        return frozenset()
    mask = _code_mask(text)
    starts = [0]
    for position, char in enumerate(text):
        if char == "\n":
            starts.append(position + 1)

    def line_of(position: int) -> int:
        low, high = 0, len(starts) - 1
        while low < high:
            middle = (low + high + 1) // 2
            if starts[middle] <= position:
                low = middle
            else:
                high = middle - 1
        return low

    marked: set[int] = set()
    covered_until = -1
    for attribute in _TEST_ATTRIBUTE.finditer(text):
        start = attribute.start()
        if start < covered_until or not mask[start] or _NOT_TEST.search(attribute.group(0)):
            continue
        # The item runs to its first `;` (no body) or its first `{` and the matching `}`.
        depth, position, end = 0, attribute.end(), -1
        while position < len(text):
            if mask[position]:
                char = text[position]
                if char == "{":
                    depth += 1
                elif char == "}":
                    depth -= 1
                    if depth <= 0:
                        end = position
                        break
                elif char == ";" and depth == 0:
                    end = position
                    break
            position += 1
        if end < 0:
            end = len(text) - 1 if depth > 0 else -1
        if end < 0:
            continue
        marked.update(range(line_of(start), line_of(end) + 1))
        covered_until = end
    return frozenset(marked)
