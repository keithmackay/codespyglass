"""Blank out source comments so a rule can ignore prose such as ``// 0x16 is SSLv3/TLS``.

A small, bounded lexer per catalogue file type. It keeps string literals intact, so
``"// not a comment"`` and ``"https://host"`` stay code, carries block comments and
multi-line strings across lines, and replaces comment characters with spaces so that
offsets and line numbers do not move. When it cannot tell code from a comment it keeps
the text: an unrecognized string or regular expression can leave a comment in (a false
positive survives) but should not hide code. A block comment still open at the end of
the file was most likely a misread ``/*`` (say inside a regular expression or an
unrecognized string), so its text is restored. Docstrings and PowerShell ``<# #>``
comments are kept as text; heredoc bodies are lexed as shell code.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class CommentSyntax:
    # A line comment anywhere outside a string.
    line: tuple[str, ...] = ()
    # A line comment only at the start of a line or after whitespace (shell, YAML).
    word: tuple[str, ...] = ()
    # A line comment only as the first non-blank text (INI ';', HCL '//').
    leading: tuple[str, ...] = ()
    block: tuple[tuple[str, str], ...] = ()
    # Single-line string delimiters; a string left open ends with its line.
    quotes: str = "\"'"
    # Delimiters of strings that may span lines, longest first.
    long_quotes: tuple[str, ...] = ()
    # Delimiters whose strings have no backslash escapes.
    raw: tuple[str, ...] = ()
    # A line marker followed by one of these characters is code (PHP 8 '#[Attribute]').
    not_before: str = ""


COMMENT_SYNTAX: dict[str, CommentSyntax] = {
    "python": CommentSyntax(line=("#",), long_quotes=('"""', "'''")),
    "javascript": CommentSyntax(line=("//",), block=(("/*", "*/"),), long_quotes=("`",)),
    "jvm": CommentSyntax(line=("//",), block=(("/*", "*/"),), long_quotes=('"""',)),
    "csharp": CommentSyntax(line=("//",), block=(("/*", "*/"),), long_quotes=('"""',)),
    "go": CommentSyntax(line=("//",), block=(("/*", "*/"),), long_quotes=("`",), raw=("`",)),
    "ruby": CommentSyntax(line=("#",)),
    "php": CommentSyntax(line=("//", "#"), block=(("/*", "*/"),), not_before="["),
    # A Rust ' is usually a lifetime, not a string.
    "rust": CommentSyntax(line=("//",), block=(("/*", "*/"),), quotes='"'),
    "c": CommentSyntax(line=("//",), block=(("/*", "*/"),)),
    "shell": CommentSyntax(word=("#",), raw=("'",)),
    "config": CommentSyntax(word=("#",), leading=(";", "//"), block=(("<!--", "-->"),)),
}


def _string_end(line: str, start: int, delimiter: str, syntax: CommentSyntax) -> int:
    """Index just past the closing delimiter, or -1 when the string runs past the line."""
    escapes = delimiter not in syntax.raw
    index = start
    while index < len(line):
        if escapes and line[index] == "\\":
            index += 2
        elif line.startswith(delimiter, index):
            return index + len(delimiter)
        else:
            index += 1
    return -1


def _line_comment(line: str, index: int, syntax: CommentSyntax) -> bool:
    def opens(marker: str) -> bool:
        if not line.startswith(marker, index):
            return False
        after = index + len(marker)
        return not (after < len(line) and line[after] in syntax.not_before)

    if any(opens(marker) for marker in syntax.line):
        return True
    if any(opens(marker) for marker in syntax.word) and (index == 0 or line[index - 1].isspace()):
        return True
    return any(opens(marker) for marker in syntax.leading) and not line[:index].strip()


def mask_comments(lines: Sequence[str], file_type: str) -> list[str]:
    """``lines`` with comment text replaced by spaces; unknown file types are unchanged."""
    syntax = COMMENT_SYNTAX.get(file_type)
    if syntax is None:
        return list(lines)
    masked: list[str] = []
    block_end: str | None = None
    # Where the open block comment began: (line, column) of its opener.
    block_start: tuple[int, int] = (0, 0)
    long_quote: str | None = None
    for number, line in enumerate(lines):
        chars = list(line)
        index = 0
        while index < len(line):
            if block_end is not None:
                end = line.find(block_end, index)
                stop = len(line) if end < 0 else end + len(block_end)
                chars[index:stop] = " " * (stop - index)
                index = stop
                if end >= 0:
                    block_end = None
                continue
            if long_quote is not None:
                end = _string_end(line, index, long_quote, syntax)
                if end < 0:
                    break
                index, long_quote = end, None
                continue
            if line[index] == "\\":
                # Outside strings a backslash escapes the next character, as in a JS
                # regular expression such as /https?:\/\//.
                index += 2
                continue
            opener = next((q for q in syntax.long_quotes if line.startswith(q, index)), None)
            if opener is not None:
                long_quote = opener
                index += len(opener)
                continue
            if line[index] in syntax.quotes:
                end = _string_end(line, index + 1, line[index], syntax)
                index = len(line) if end < 0 else end
                continue
            pair = next((p for p in syntax.block if line.startswith(p[0], index)), None)
            if pair is not None:
                chars[index : index + len(pair[0])] = " " * len(pair[0])
                block_start = (number, index)
                index += len(pair[0])
                block_end = pair[1]
                continue
            if _line_comment(line, index, syntax):
                chars[index:] = " " * (len(line) - index)
                break
            index += 1
        masked.append("".join(chars))
    if block_end is not None:
        # Never closed: restore everything from the opener on rather than hide the rest
        # of the file. Comments after it stay in, which can only keep a finding.
        line_number, column = block_start
        opened = lines[line_number]
        masked[line_number] = masked[line_number][:column] + opened[column:]
        masked[line_number + 1 :] = lines[line_number + 1 :]
    return masked
