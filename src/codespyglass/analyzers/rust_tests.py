"""Find the lines of a Rust source file that belong to inline test code.

Idiomatic Rust unit tests live inside production files, in an item marked
``#[cfg(test)]`` (usually ``mod tests { ... }``) or in functions marked ``#[test]``.
Path conventions cannot see them, so the secret scanner asks this module which
lines are test code. Comments, string literals (raw strings included) and character
literals are blanked first, then braces are matched in one pass, so the whole scan is
linear. It is a heuristic, not a parser: an attribute that is not followed by an item
keyword (a field, match arm or parameter), or whose braces do not balance, marks nothing.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

# `#[cfg(test)]`, `#[cfg(all(test, ...))]`, `#[cfg(any(test, ...))]`, and test-function
# attributes such as `#[test]`, `#[tokio::test]` or `#[rstest]`. `not(test)` is excluded.
# Attribute bodies are bounded so a malformed one cannot make the match slow.
_TEST_ATTRIBUTE = re.compile(
    r"#\[\s*(?:cfg\s*\(\s*(?:(?:all|any)\s*\([^\]]{0,200}?)?\btest\b[^\]]{0,200}\)"
    r"|(?:[A-Za-z_][A-Za-z0-9_]*::){0,4}(?:test|rstest|test_case)\b[^\]]{0,200})\]"
)
_NOT_TEST = re.compile(r"\bnot\s*\(\s*test\b")
# What may sit between the attribute and the item keyword: blanks and other attributes.
_ITEM_START = re.compile(
    # Every repeat is possessive, so a long blank run (a blanked literal) cannot backtrack.
    r"(?:\s*+#\[[^\]]{0,200}\]){0,32}+\s*+"
    r"(?:pub\s*+(?:\([^)]{0,40}\)\s*+)?+)?+"
    r"(?:(?:async|unsafe|default|extern(?:\s*+\"[^\"]{0,20}\")?+)\s++){0,8}+"
    r"(?:union\s++(?=[A-Za-z_])"
    r"|(?:mod|fn|impl|use|const|static|struct|enum|type|trait|crate|macro_rules!)(?![A-Za-z0-9_]))"
)
# A file-level `#![cfg(test)]` before any item makes the whole file test code.
_FILE_TEST = re.compile(r"(?:\s*+#!\[[^\]]{0,200}\]){0,32}?\s*+#!\[\s*cfg\s*\(\s*test\s*\)\s*\]")
_RAW_STRING = re.compile(r'[bc]?r(#*)"')
_CHAR_LITERAL = re.compile(r"'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]{1,6}\}|.)|[^\\'\n])'")


def _code_only(text: str) -> str:
    """The text with comments and literals blanked to spaces; newlines and offsets are kept."""
    out = list(text)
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
        elif (
            char in "rbc"
            and (raw := _RAW_STRING.match(text, index))
            and not (index and (text[index - 1].isalnum() or text[index - 1] == "_"))
        ):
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
            if out[position] != "\n":
                out[position] = " "
        index = end
    return "".join(out)


def rust_test_lines(lines: Sequence[str]) -> frozenset[int]:
    """Zero-based indexes of the lines inside ``#[cfg(test)]`` items and ``#[test]`` functions."""
    text = "\n".join(lines)
    if "test" not in text:
        return frozenset()
    code = _code_only(text)
    if _FILE_TEST.match(code):
        return frozenset(range(len(lines)))
    # One pass: the matching `}` of every `{`, and the next `{` or `;` after each offset.
    closes: dict[int, int] = {}
    stack: list[int] = []
    for position, char in enumerate(code):
        if char == "{":
            stack.append(position)
        elif char == "}" and stack:
            closes[stack.pop()] = position
    next_stop = [-1] * (len(code) + 1)
    for position in range(len(code) - 1, -1, -1):
        next_stop[position] = position if code[position] in "{;" else next_stop[position + 1]
    starts = [0]
    starts.extend(position + 1 for position, char in enumerate(code) if char == "\n")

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
    for attribute in _TEST_ATTRIBUTE.finditer(code):
        start = attribute.start()
        if start < covered_until or _NOT_TEST.search(attribute.group(0)):
            continue
        item = _ITEM_START.match(code, attribute.end())
        if item is None:
            continue
        stop = next_stop[item.end()]
        if stop < 0:
            continue
        end = stop if code[stop] == ";" else closes.get(stop, -1)
        if end < 0:
            continue
        marked.update(range(line_of(start), line_of(end) + 1))
        covered_until = end
    return frozenset(marked)
