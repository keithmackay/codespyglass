"""Per-file inventory metrics."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

from codespyglass.analyzers.notebook import count_notebook, is_notebook
from codespyglass.discovery import detect_language

# Conventional ML tokenizer table filenames (Hugging Face, GPT-2/CLIP BPE, BERT WordPiece).
TOKENIZER_TABLE_NAME = re.compile(
    r"(?:[^/]*[-_.])?(?:merges|vocab)\.(?:txt|json)|tokenizer\.json|bpe_simple_vocab[^/]*\.txt",
    re.IGNORECASE,
)
TOKENIZER_TABLE_MIN_LINES = 1_000
"""A named tokenizer file needs at least this many nonblank lines to be treated as a table."""
TOKENIZER_TABLE_SAMPLE_LINES = 10_000
"""At most this many evenly spaced nonblank lines are checked for the table line shape."""
TOKENIZER_TABLE_MIN_SHARE = 0.9
"""Share of sampled lines that must be token, token-pair or token-to-id entries."""
_JSON_STRING = r'"(?:[^"\\]|\\.)*"'
_JSON_NUMBER = r"-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?"
# A token-to-id entry (`"tok": 12,`), a quoted token or merge pair (`"a b",`), a number
# (Unigram scores) or a bare bracket. Prose and configuration keys with text values fail.
_JSON_TABLE_LINE = re.compile(
    rf"(?:{_JSON_STRING}\s*:\s*{_JSON_NUMBER}|{_JSON_STRING}|{_JSON_NUMBER}|[\[\]{{}}]),?"
)
_MAX_TOKEN_LENGTH = 200


@dataclass(frozen=True)
class FileInventory:
    path: str
    language: str
    loc: int
    blank_lines: int
    total_lines: int
    bytes: int
    is_binary: bool = False
    is_tokenizer_table: bool = False
    # How ``loc`` was measured when it is not every nonblank physical line (notebooks).
    loc_basis: str | None = None


def _table_line(line: str, json_format: bool) -> bool:
    if json_format:
        return _JSON_TABLE_LINE.fullmatch(line) is not None
    # One token per line (WordPiece vocab) or a merge pair; a `#version` header passes too.
    fields = line.split()
    return len(fields) <= 2 and all(len(field) <= _MAX_TOKEN_LENGTH for field in fields)


def is_tokenizer_table(filename: str, nonblank_lines: list[str]) -> bool:
    """Known tokenizer filename whose decoded text has the shape of a token table.

    Both clues are required: the name alone (a ``docs/vocab.txt`` glossary, a hand-written
    ``tokenizer.json``) never qualifies. The content clue needs at least
    ``TOKENIZER_TABLE_MIN_LINES`` nonblank lines, and ``TOKENIZER_TABLE_MIN_SHARE`` of up
    to ``TOKENIZER_TABLE_SAMPLE_LINES`` evenly spaced lines must be token entries.
    A ``tokenizer.json`` must also contain ``"model"`` and ``"vocab"`` keys.
    """
    if TOKENIZER_TABLE_NAME.fullmatch(filename) is None:
        return False
    count = len(nonblank_lines)
    if count < TOKENIZER_TABLE_MIN_LINES:
        return False
    json_format = filename.casefold().endswith(".json")
    if filename.casefold() == "tokenizer.json" and not all(
        any(key in line for line in nonblank_lines) for key in ('"model"', '"vocab"')
    ):
        return False
    step = max(1, count // TOKENIZER_TABLE_SAMPLE_LINES)
    sample = nonblank_lines[::step][:TOKENIZER_TABLE_SAMPLE_LINES]
    matched = sum(_table_line(line, json_format) for line in sample)
    return matched >= TOKENIZER_TABLE_MIN_SHARE * len(sample)


def inventory_file(path: Path, root: Path) -> FileInventory:
    data = path.read_bytes()
    is_binary = b"\x00" in data
    if is_binary:
        return FileInventory(
            path=path.relative_to(root).as_posix(),
            language=detect_language(path.name),
            loc=0,
            blank_lines=0,
            total_lines=0,
            bytes=len(data),
            is_binary=True,
        )
    if is_notebook(path.name):
        counted = count_notebook(data)
        return FileInventory(
            path=path.relative_to(root).as_posix(),
            language=counted.language,
            loc=counted.loc,
            blank_lines=counted.blank_lines,
            total_lines=counted.total_lines,
            bytes=len(data),
            loc_basis=counted.basis,
        )
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    # Tokenizer tables are machine data: like binaries they add no LOC, while the
    # measured physical and blank line counts stay in the inventory row. The stripped
    # lines are kept only for files with a tokenizer name, so other files hold no copy.
    tokenizer_table = False
    if TOKENIZER_TABLE_NAME.fullmatch(path.name) is not None:
        nonblank = [stripped for line in lines if (stripped := line.strip())]
        loc = len(nonblank)
        tokenizer_table = is_tokenizer_table(path.name, nonblank)
    else:
        loc = sum(1 for line in lines if line.strip())
    blank_lines = len(lines) - loc
    return FileInventory(
        path=path.relative_to(root).as_posix(),
        language=detect_language(path.name),
        loc=0 if tokenizer_table else loc,
        blank_lines=blank_lines,
        total_lines=len(lines),
        bytes=len(data),
        is_tokenizer_table=tokenizer_table,
    )


def inventory_dict(item: FileInventory) -> dict[str, object]:
    return asdict(item)
