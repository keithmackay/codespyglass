"""Jupyter notebooks: code-cell LOC, metadata language, bounded parsing, no outputs counted."""

import json

import pytest

from codespyglass.analyzers import notebook as notebook_module
from codespyglass.analyzers.inventory import FileInventory, inventory_file
from codespyglass.analyzers.notebook import count_notebook, notebook_inventory_note
from codespyglass.file_classification import classify_file
from codespyglass.scan import write_scan

OUTPUT_MARKER = "OUTPUT-MARKER-should-never-be-counted-or-copied"


def notebook(cells, metadata=None, nbformat=4):
    return json.dumps(
        {"nbformat": nbformat, "nbformat_minor": 5, "metadata": metadata or {}, "cells": cells},
        indent=1,
    ).encode()


def code(source, outputs=()):
    return {"cell_type": "code", "source": source, "metadata": {}, "outputs": list(outputs)}


PYTHON = {"kernelspec": {"name": "python3", "language": "python", "display_name": "Python 3"}}
BIG_OUTPUT = {
    "output_type": "display_data",
    "data": {"image/png": "iVBORw0KGgo" * 5000, "text/plain": [OUTPUT_MARKER + "\n"] * 200},
}


def test_counts_code_cells_only_and_ignores_outputs_markdown_and_raw():
    data = notebook(
        [
            {"cell_type": "markdown", "source": ["# Title\n", "prose\n"], "metadata": {}},
            code(["import os\n", "\n", "%matplotlib inline\n", "!pip install x\n"], [BIG_OUTPUT]),
            code("x = 1\ny = 2"),
            {"cell_type": "raw", "source": "raw text\nmore", "metadata": {}},
        ],
        PYTHON,
    )
    counted = count_notebook(data)
    assert counted.language == "Python"
    assert (counted.loc, counted.blank_lines, counted.total_lines) == (5, 1, 6)
    assert "2 code cell(s)" in counted.basis
    assert "metadata.kernelspec.language" in counted.basis
    assert "not analyzed" in counted.basis
    assert OUTPUT_MARKER not in counted.basis


@pytest.mark.parametrize(
    ("metadata", "language"),
    [
        ({"kernelspec": {"language": "R"}}, "R"),
        ({"kernelspec": {"language": "julia"}}, "Julia"),
        ({"language_info": {"name": "python"}}, "Python"),
        ({"language": "python"}, "Python"),
        ({"kernelspec": {"language": "<script>alert(1)</script>"}}, "unknown"),
        ({"kernelspec": "not-a-dict"}, "unknown"),
        ({}, "unknown"),
    ],
)
def test_language_comes_from_reviewed_metadata_names_only(metadata, language):
    counted = count_notebook(notebook([code("a = 1\n")], metadata))
    assert counted.language == language
    assert counted.loc == 1
    assert "<script>" not in counted.basis


def test_nbformat3_worksheets_and_input_field():
    data = json.dumps(
        {
            "nbformat": 3,
            "metadata": {"language": "python"},
            "worksheets": [
                {"cells": [{"cell_type": "code", "input": ["a = 1\n", "b = 2\n"], "outputs": []}]},
                {"cells": [{"cell_type": "heading", "source": "Heading"}]},
                "junk",
            ],
        }
    ).encode()
    counted = count_notebook(data)
    assert (counted.language, counted.loc) == ("Python", 2)


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"{not json", "not valid notebook JSON"),
        (b"\xff\xfe\x00garbage", "not valid notebook JSON"),
        (b"[1, 2]", "not a notebook JSON object"),
        (b'{"metadata": {}}', "no cell list"),
        # Unterminated deep nesting is invalid JSON on every Python: older parsers raise
        # RecursionError and Python 3.15's raises ValueError at end of input.
        (b"[" * 100_000, "not valid notebook JSON"),
    ],
)
def test_malformed_notebooks_record_unavailable_loc(data, reason):
    counted = count_notebook(data)
    assert (counted.language, counted.loc, counted.total_lines) == ("unknown", 0, 0)
    assert reason in counted.basis
    assert "LOC unavailable" in counted.basis


def test_deeply_nested_valid_json_is_not_counted_and_does_not_crash():
    # Before Python 3.15 this exceeds the recursion limit; from 3.15 it parses as a list.
    counted = count_notebook(b"[" * 100_000 + b"]" * 100_000)
    assert (counted.language, counted.loc, counted.total_lines) == ("unknown", 0, 0)
    assert any(
        reason in counted.basis
        for reason in ("not valid notebook JSON", "not a notebook JSON object")
    )
    assert "LOC unavailable" in counted.basis


def test_malformed_cells_are_skipped_and_counted_in_basis():
    data = notebook(
        [
            "not a cell",
            {"cell_type": "code", "source": 42},
            {"cell_type": "code", "source": ["ok\n", 7]},
            {"cell_type": "code"},
            code(["fine = True\n"]),
        ],
        PYTHON,
    )
    counted = count_notebook(data)
    assert counted.loc == 1
    assert "3 with unreadable source skipped" in counted.basis


def test_size_and_cell_limits_are_enforced(monkeypatch):
    monkeypatch.setattr(notebook_module, "MAX_NOTEBOOK_BYTES", 100)
    over = count_notebook(notebook([code("a = 1\n" * 50)], PYTHON))
    assert over.loc == 0 and "parse limit" in over.basis
    monkeypatch.setattr(notebook_module, "MAX_NOTEBOOK_BYTES", 10**9)
    monkeypatch.setattr(notebook_module, "MAX_NOTEBOOK_CELLS", 2)
    many = count_notebook(notebook([code("a\n")] * 3, PYTHON))
    assert many.loc == 0 and "cells" in many.basis


def test_inventory_and_classification_treat_notebook_as_source(tmp_path):
    path = tmp_path / "analysis.ipynb"
    path.write_bytes(notebook([code("a = 1\n", [BIG_OUTPUT])], PYTHON))
    item = inventory_file(path, tmp_path)
    assert (item.language, item.loc, item.is_binary) == ("Python", 1, False)
    assert item.bytes == path.stat().st_size
    assert item.loc_basis and "code cell" in item.loc_basis
    selected = classify_file(item)
    assert (selected.category, selected.file_format) == ("source_code", "Jupyter notebook")
    # Path-only probes (no measured language) classify the same way.
    probe = classify_file(FileInventory("Nb.IPYNB", "unknown", 0, 0, 0, 0))
    assert probe.category == "source_code"
    # Ordinary files keep the old physical-line count and no basis.
    plain = tmp_path / "plain.py"
    plain.write_text("a = 1\n")
    assert inventory_file(plain, tmp_path).loc_basis is None


def test_inventory_note_counts_notebooks_and_uncounted():
    assert notebook_inventory_note([("a.py", None)]) == ""
    note = notebook_inventory_note(
        [
            ("a.ipynb", "Jupyter notebook: LOC counts 1 code cell(s)"),
            ("b.ipynb", "Jupyter notebook not counted: x"),
        ]
    )
    assert "2 Jupyter notebook(s)" in note and "1 could not be counted" in note


def test_scan_reports_code_cell_loc_without_copying_outputs(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "lesson.ipynb").write_bytes(
        notebook(
            [
                code(["import subprocess\n", "!ls -la\n", "%timeit sum(range(3))\n"], [BIG_OUTPUT]),
                code("def f(x):\n    return eval(x)\n"),
            ],
            PYTHON,
        )
    )
    (root / "broken.ipynb").write_bytes(b'{"cells": [')
    (root / "main.py").write_text("print('hi')\n")
    output = tmp_path / "output"
    write_scan(root, output, vulnerability_mode=None, include_package_licenses=False)
    text = (output / "results.json").read_text()
    assert OUTPUT_MARKER not in text
    assert "iVBORw0KGgo" not in text
    data = json.loads(text)
    rows = {row["path"]: row for row in data["files"]}
    lesson = rows["lesson.ipynb"]
    assert (lesson["language"], lesson["loc"], lesson["file_category"]) == (
        "Python",
        5,
        "source_code",
    )
    assert "code cell" in lesson["loc_basis"]
    assert (rows["broken.ipynb"]["loc"], rows["broken.ipynb"]["language"]) == (0, "unknown")
    assert "loc_basis" not in rows["main.py"]
    inventory = next(item for item in data["analyzers"] if item["name"] == "inventory")
    assert "2 Jupyter notebook(s)" in inventory["message"]
    assert "1 could not be counted" in inventory["message"]
    analyzed = {row["path"] for row in data["language_analysis"]["files"]}
    assert "main.py" in analyzed
    assert not any(path.endswith(".ipynb") for path in analyzed)


def test_llm_excerpts_never_read_notebooks(tmp_path):
    # Issue #189: a notebook's raw lines can carry cell outputs, which are not source.
    from codespyglass.insights.llm import _Session

    (tmp_path / "a.ipynb").write_text('{"cells": [{"outputs": ["private-output"]}]}\n')
    (tmp_path / "a.py").write_text("print('x')\n")
    session = _Session(provider=None, root=tmp_path, cache_dir=None, excerpts=True)  # type: ignore[arg-type]
    assert session.excerpt("a.ipynb", 1, 45) == ""
    assert "a.ipynb" not in session.excerpted
    assert "print" in session.excerpt("a.py", 1, 45)
