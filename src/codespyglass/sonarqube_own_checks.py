"""Whether CodeSpyglass's own language checks examined the files SonarQube skipped (#300).

SonarQube Community Build skips some languages, and skips C# and VB.NET without a
build. For those files the SonarQube section says how CodeSpyglass's own language
checks treated each one, so a reader can see which skipped files still got the
lighter built-in checks. Only paths and counts are recorded, never file contents.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

PATH_LIMIT = 100
# How CodeSpyglass's own checks treated a file, best first.
STATES = ("parsed", "partly_parsed", "not_parsed", "not_examined")
LABELS = {
    "parsed": "Parsed",
    "partly_parsed": "Partly parsed",
    "not_parsed": "Read but not parsed",
    "not_examined": "Not examined",
}
BASIS = (
    "How CodeSpyglass's own language checks treated the files SonarQube did not analyse. "
    "Those checks (complexity metrics and a few security checks) are much lighter than "
    "SonarQube's rules. Partly parsed files had small regions the parser could not read. "
    "Files read but not parsed were malformed or unsupported, valid source the checks do "
    "not measure (such as an unrendered template), too large or too slow to parse, or SQL "
    "without a selected dialect. When only some report sections were selected, files "
    "those sections do not check are counted as not examined."
)


def empty() -> dict[str, Any]:
    """The block before any comparison: nothing compared yet."""
    return {"status": "not_compared", "basis": BASIS, "path_limit": PATH_LIMIT, "languages": []}


def states_from_analyses(analyses: Iterable[Any]) -> dict[str, str]:
    """Map each analysed path to its best state across language and infrastructure packs."""
    states: dict[str, str] = {}
    for analysis in analyses:
        path = getattr(analysis, "path", None)
        if not isinstance(path, str):
            continue
        status = getattr(analysis, "parse_status", None)
        if status == "recovered":
            state = "partly_parsed"
        elif getattr(analysis, "parsed", False) and status in (None, "clean"):
            state = "parsed"
        else:
            state = "not_parsed"
        previous = states.get(path)
        if previous is None or STATES.index(state) < STATES.index(previous):
            states[path] = state
    return states


def compare(
    skipped: Mapping[str, Sequence[str]],
    languages: Sequence[Mapping[str, Any]],
    states: Mapping[str, str] | None,
) -> dict[str, Any]:
    """Build the block for the skipped paths of each language row.

    ``skipped`` maps a language label to the relative paths SonarQube did not analyse;
    ``states`` maps a relative path to its own-check state, or is None when the
    caller has no CodeSpyglass language results to compare with.
    """
    block = empty()
    if states is None:
        return block
    block["status"] = "compared"
    by_label = {str(row.get("language")): row for row in languages}
    for label, paths in skipped.items():
        row = by_label.get(label, {})
        grouped: dict[str, list[str]] = {state: [] for state in STATES}
        for path in sorted(paths):
            grouped[states.get(path, "not_examined")].append(path)
        entry: dict[str, Any] = {
            "language": label,
            "coverage": row.get("coverage"),
            "files": len(paths),
        }
        entry.update({state: len(grouped[state]) for state in STATES})
        entry["paths"] = {state: grouped[state][:PATH_LIMIT] for state in STATES}
        entry["paths_complete"] = all(len(grouped[state]) <= PATH_LIMIT for state in STATES)
        block["languages"].append(entry)
    block["languages"].sort(key=lambda entry: (-entry["files"], entry["language"]))
    return block


def summary(block: Mapping[str, Any]) -> str | None:
    """One sentence for the section's partial reason, or None when nothing was compared."""
    if block.get("status") != "compared":
        return None
    rows = [row for row in block.get("languages") or [] if isinstance(row, Mapping)]
    total = sum(int(row.get("files") or 0) for row in rows)
    if not total:
        return None
    parsed = sum(int(row.get("parsed") or 0) for row in rows)
    partly = sum(int(row.get("partly_parsed") or 0) for row in rows)
    unparsed = sum(int(row.get("not_parsed") or 0) for row in rows)
    unexamined = sum(int(row.get("not_examined") or 0) for row in rows)
    return (
        f"Of the {total:,} files SonarQube did not analyse, CodeSpyglass's own checks "
        f"parsed {parsed:,}, partly parsed {partly:,}, read but did not parse {unparsed:,} "
        f"and did not examine {unexamined:,}."
    )
