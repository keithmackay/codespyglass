"""Bounded Jupyter notebook (``.ipynb``) line counting from the notebook JSON only.

A notebook is never executed and no kernel is started. Only ``code`` cells are
counted: markdown and raw cells, outputs (often large base64 images, HTML tables or
printed data), execution counts and metadata are ignored and never copied anywhere.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

NOTEBOOK_SUFFIX = ".ipynb"
FILE_FORMAT = "Jupyter notebook"
# Notebooks above this size are not parsed: outputs can make them very large and a
# JSON parse needs several times the file size in memory.
MAX_NOTEBOOK_BYTES = 16 * 1024 * 1024
MAX_NOTEBOOK_CELLS = 100_000
# Reviewed kernel language names; anything else is recorded as ``unknown``, so
# free-form notebook metadata never becomes a report label.
_LANGUAGES = {
    "python": "Python",
    "python2": "Python",
    "python3": "Python",
    "ipython": "Python",
    "r": "R",
    "julia": "Julia",
    "scala": "Scala",
    "javascript": "JavaScript",
    "typescript": "TypeScript",
    "java": "Java",
    "c++": "C++",
    "cpp": "C++",
    "c#": "C#",
    "csharp": "C#",
    "f#": "F#",
    "fsharp": "F#",
    "go": "Go",
    "rust": "Rust",
    "ruby": "Ruby",
    "bash": "Bash",
    "sql": "SQL",
    "kotlin": "Kotlin",
    "powershell": "PowerShell",
    "matlab": "MATLAB",
    "octave": "Octave",
}
NOT_ANALYZED = (
    "notebook code cells are not parsed by language packs "
    "(complexity, functions and risky patterns not analyzed)"
)


@dataclass(frozen=True)
class NotebookLines:
    language: str
    loc: int
    blank_lines: int
    total_lines: int
    basis: str


def is_notebook(name: str) -> bool:
    return name.casefold().endswith(NOTEBOOK_SUFFIX)


def _unparsed(reason: str) -> NotebookLines:
    return NotebookLines(
        "unknown",
        0,
        0,
        0,
        f"Jupyter notebook not counted: {reason}; LOC unavailable (0 recorded); {NOT_ANALYZED}.",
    )


def _language(metadata: Any) -> tuple[str, str]:
    if not isinstance(metadata, dict):
        return "unknown", "no notebook metadata"
    candidates = (
        ("metadata.kernelspec.language", (metadata.get("kernelspec") or {}), "language"),
        ("metadata.language_info.name", (metadata.get("language_info") or {}), "name"),
        ("metadata.language", metadata, "language"),
    )
    for basis, holder, key in candidates:
        value = holder.get(key) if isinstance(holder, dict) else None
        if isinstance(value, str) and value.strip():
            name = _LANGUAGES.get(value.strip().casefold()[:32])
            if name is not None:
                return name, f"language from {basis}"
            return "unknown", f"unrecognized language in {basis}"
    return "unknown", "no kernel language in notebook metadata"


def _cells(notebook: dict[str, Any]) -> list[Any] | None:
    cells = notebook.get("cells")
    if isinstance(cells, list):
        return cells
    worksheets = notebook.get("worksheets")  # nbformat 3
    if isinstance(worksheets, list):
        found: list[Any] = []
        for sheet in worksheets:
            if isinstance(sheet, dict) and isinstance(sheet.get("cells"), list):
                found.extend(sheet["cells"])
        return found
    return None


def _source_text(cell: dict[str, Any]) -> str | None:
    source = cell.get("source", cell.get("input"))  # nbformat 3 code cells use "input"
    if isinstance(source, str):
        return source
    if isinstance(source, list) and all(isinstance(part, str) for part in source):
        return "".join(source)
    return None


def count_notebook(data: bytes) -> NotebookLines:
    """Count nonblank lines in a notebook's code cells, or say why it was not counted."""
    if len(data) > MAX_NOTEBOOK_BYTES:
        return _unparsed(f"larger than the {MAX_NOTEBOOK_BYTES // (1024 * 1024)} MiB parse limit")
    try:
        notebook = json.loads(data.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):
        return _unparsed("not valid notebook JSON")
    if not isinstance(notebook, dict):
        return _unparsed("not a notebook JSON object")
    cells = _cells(notebook)
    if cells is None:
        return _unparsed("no cell list")
    if len(cells) > MAX_NOTEBOOK_CELLS:
        return _unparsed(f"more than {MAX_NOTEBOOK_CELLS:,} cells")
    language, language_basis = _language(notebook.get("metadata"))
    loc = blank = code_cells = skipped = 0
    for cell in cells:
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        text = _source_text(cell)
        if text is None:
            skipped += 1
            continue
        code_cells += 1
        lines = text.splitlines()
        cell_blank = sum(not line.strip() for line in lines)
        loc += len(lines) - cell_blank
        blank += cell_blank
    skipped_note = f", {skipped} with unreadable source skipped" if skipped else ""
    basis = (
        f"Jupyter notebook: LOC counts {code_cells} code cell(s){skipped_note}; "
        "markdown/raw cells, outputs and metadata excluded; "
        f"{language_basis}; {NOT_ANALYZED}."
    )
    return NotebookLines(language, loc, blank, loc + blank, basis)


def notebook_inventory_note(items: Iterable[tuple[str, str | None]]) -> str:
    """Inventory status sentence for ``(path, loc_basis)`` pairs, ``""`` without notebooks."""
    bases = [basis for path, basis in items if is_notebook(path)]
    if not bases:
        return ""
    uncounted = sum(1 for basis in bases if basis and basis.startswith("Jupyter notebook not"))
    uncounted_note = f" {uncounted} could not be counted (LOC unavailable)." if uncounted else ""
    return (
        f" {len(bases)} Jupyter notebook(s): LOC counts code cells only;"
        f" {NOT_ANALYZED}.{uncounted_note}"
    )


def is_notebook_path(path: str) -> bool:
    """Whether a path names a Jupyter notebook.

    Git history counts lines of the raw notebook JSON, and re-running a notebook rewrites
    its outputs, so notebook diffs are not counted as code churn (#189).
    """
    return path.lower().endswith(NOTEBOOK_SUFFIX)
