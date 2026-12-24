"""Every Markdown table in report.md keeps one cell count across its rows (#151)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from codespyglass import scan as scan_module
from codespyglass.cli import main
from codespyglass.renderers.markdown_text import table_code


def _cell_count(row: str) -> int:
    """Count GFM table cells in a row with leading and trailing pipes.

    GFM's table step splits at every ``|`` except one right after a backslash, however many
    backslashes come before it, and it does so even inside code spans.
    """
    body = row.strip()
    pipes = sum(1 for i, char in enumerate(body) if char == "|" and (i == 0 or body[i - 1] != "\\"))
    return pipes - 1


def test_cell_counter_follows_the_gfm_pipe_rule():
    assert _cell_count("| a | b |") == 2
    assert _cell_count("| `we\\|b` | b |") == 2
    assert _cell_count("| `a\\\\|b` | b |") == 2
    assert _cell_count("| `we|b` | b |") == 3


def _tables(text: str) -> list[tuple[str, list[str]]]:
    """Return (heading, rows) for each table; rows start with the header row."""
    lines = text.splitlines()
    tables: list[tuple[str, list[str]]] = []
    heading = ""
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.startswith("#"):
            heading = line
        if line.startswith("|") and index + 1 < len(lines) and lines[index + 1].startswith("|---"):
            end = index
            while end < len(lines) and lines[end].startswith("|"):
                end += 1
            tables.append((heading, lines[index:end]))
            index = end
            continue
        index += 1
    return tables


def _assert_tables_rectangular(text: str) -> list[str]:
    tables = _tables(text)
    assert tables
    for heading, rows in tables:
        header = _cell_count(rows[0])
        for row in rows[1:]:
            assert _cell_count(row) == header, (heading, rows[0], row)
    return [heading for heading, _rows in tables]


def test_report_tables_keep_header_and_row_cell_counts_equal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    # A pipe in a subproject path lands in a code span in a table cell. Windows does not
    # allow "|" in a folder name, so the folder is "web" and the pipe is put into the
    # scan's subproject data before the report is rendered.
    web = project / "web"
    build_report_context = scan_module.build_report_context

    def with_piped_path(*args: Any, **kwargs: Any) -> dict[str, Any]:
        context = build_report_context(*args, **kwargs)
        for subproject in context.get("projects", []):
            if subproject.get("path") == "web":
                subproject["path"] = "we|b"
        return context

    monkeypatch.setattr(scan_module, "build_report_context", with_piped_path)
    app = project / "app"
    web.mkdir(parents=True)
    app.mkdir()
    (web / "package.json").write_text('{"name": "web"}\n', encoding="utf-8")
    (web / "index.js").write_text("function g(a) { if (a) { return 1 } return 0 }\n")
    (app / "pyproject.toml").write_text('[project]\nname = "app"\n', encoding="utf-8")
    (app / "main.py").write_text("def f(x):\n    if x:\n        return 1\n    return 2\n")
    output = tmp_path / "out"

    assert (
        main(
            [
                "scan",
                str(project),
                "--minimal",
                "--report-layout",
                "overall",
                "--output",
                str(output),
            ]
        )
        == 0
    )

    report = (output / "report.md").read_text(encoding="utf-8")
    headings = _assert_tables_rectangular(report)
    assert "## Language pack metrics" in headings
    assert "### Metrics by language" in headings
    assert "### Composition by subproject" in headings
    assert "(`we\\|b`)" in report


def test_table_code_escapes_pipes_inside_code_spans() -> None:
    assert table_code("a|b") == "`a\\|b`"
    assert _cell_count(f"| {table_code('a|b')} | x |") == 2
