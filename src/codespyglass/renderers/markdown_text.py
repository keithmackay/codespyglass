"""Markdown escaping shared by the report.md renderers."""

from __future__ import annotations

import re
from html import escape


def escape_markdown(value: str) -> str:
    """Escape project-controlled text so it renders literally in Markdown."""
    normalized = escape(value.replace("\r", " ").replace("\n", " "), quote=False)
    escaped = re.sub(r"([\\`*_{}\[\]()!|])", r"\\\1", normalized)
    escaped = re.sub(r"^([ \t]{0,3})(#{1,6}|>|[-+*])(?=\s)", r"\1\\\2", escaped)
    return re.sub(r"^([ \t]{0,3}\d+)([.)])(?=\s)", r"\1\\\2", escaped)


def inline_code(value: str) -> str:
    """Wrap text in a backtick run longer than any run it contains."""
    normalized = value.replace("\r", " ").replace("\n", " ")
    longest_run = max((len(run) for run in re.findall(r"`+", normalized)), default=0)
    delimiter = "`" * (longest_run + 1)
    return f"{delimiter}{normalized}{delimiter}"


def table_code(value: str) -> str:
    """Inline code for a table cell: GFM splits cells on ``|`` even inside code spans."""
    return inline_code(value).replace("|", r"\|")
