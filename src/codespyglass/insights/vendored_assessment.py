"""Assessment of selected vendored trees in their own right (``--assess-vendored``).

Adds what the per-tree breakdown (``project_structure.vendored_trees``) leaves out:
function checks, change hotspots, code patterns and declared dependencies. Trees are the
same ones, found with the same ``TreeIndex``. The trees stay vendored, so this only reads
rows no first-party grade uses and cannot change one.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from typing import Any

from codespyglass.path_globs import matches_glob_subtree
from codespyglass.priorities import FUNCTION_CHECKS, function_level
from codespyglass.vendored_trees import TreeIndex, TreeRoot

CONTRACT_VERSION = "1.0"
MAX_ROWS = 25
MAX_EXAMPLES = 5
DUPLICATION_REASON = "CodeSpyglass has no duplicate-code check, for first-party or vendored code."

Row = Mapping[str, Any]


def _rows(value: object) -> list[Row]:
    return [row for row in value if isinstance(row, Mapping)] if isinstance(value, list) else []


def _select(
    index: TreeIndex, paths: Iterable[str], patterns: Sequence[str]
) -> tuple[dict[str, TreeRoot], list[str]]:
    vendored = [(path, tree) for path in paths if (tree := index.tree_for(path))]
    selected: dict[str, TreeRoot] = {}
    unmatched: list[str] = []
    for pattern in patterns:
        found = {
            tree.path: tree for path, tree in vendored if matches_glob_subtree(path, (pattern,))
        }
        selected.update(found)
        if not found:
            unmatched.append(pattern)
    return selected, unmatched


def assessed_tree_paths(paths: Sequence[str], patterns: Sequence[str]) -> set[str]:
    """The paths that lie in a vendored tree a pattern selects (decision B of issue #127).

    The scan uses it to read these files apart from the folder selection, for this section only.
    """
    if not patterns:
        return set()
    index = TreeIndex()
    selected, _ = _select(index, paths, patterns)
    return {path for path in paths if (tree := index.tree_for(path)) and tree.path in selected}


class AssessedTrees:
    """The vendored trees holding a file that matches a selected pattern.

    ``extra_paths`` and ``extra_sources`` are the tree files the folder selection leaves
    out (vendored folders are unchecked by default, #181) and their language rows. They are
    read for this section only, never stored in ``files`` or ``language_analysis``, so they
    feed no first-party total or language metric.
    """

    def __init__(
        self,
        payload: Mapping[str, Any],
        patterns: Sequence[str],
        *,
        extra_paths: Sequence[str] = (),
        extra_sources: Sequence[Row] = (),
    ) -> None:
        self._index = TreeIndex()
        paths = (
            [str(row.get("path")) for row in _rows(payload.get("files"))] + list(extra_paths)
            if patterns
            else []
        )
        self.selected, self.unmatched = _select(self._index, paths, patterns)
        self.sources: dict[str, list[Row]] = defaultdict(list)
        listed = _rows((payload.get("language_analysis") or {}).get("files"))
        seen: set[str] = set()
        for row in [*listed, *extra_sources]:
            path = str(row.get("path"))
            if path in seen:
                continue
            seen.add(path)
            if owner := self.owner(path):
                self.sources[owner].append(row)

    def owner(self, path: object) -> str | None:
        """The selected tree's folder that owns the path, if any."""
        tree = self._index.tree_for(str(path)) if path else None
        return tree.path if tree is not None and tree.path in self.selected else None

    def source_paths(self) -> list[str]:
        return [str(row.get("path")) for rows in self.sources.values() for row in rows]


def _function_values(row: Row, attribute: str) -> list[tuple[int, int]]:
    values = []
    for function in _rows(row.get("functions")):
        line = int(function.get("line") or 0)
        value = (
            int(function.get("end_line") or line) - line + 1
            if attribute == "physical_lines"
            else int(function.get(attribute) or 0)
        )
        values.append((value, line))
    return values


def _complexity(sources: Sequence[Row]) -> dict[str, Any]:
    applicable = [
        row
        for row in sources
        if row.get("metric_profile") == "syntax-decisions-v1"
        and not (row.get("functions") == [] and row.get("status") == "completed")
    ]
    measured = sum(row.get("status") == "completed" for row in applicable)
    checks = []
    functions = 0
    for metric_id, title, _, attribute, thresholds, review_limit, unit in FUNCTION_CHECKS:
        values = sorted(
            (
                (value, str(row.get("path")), line)
                for row in applicable
                for value, line in _function_values(row, attribute)
            ),
            key=lambda item: (-item[0], item[1], item[2]),
        )
        functions = len(values)
        if not values:
            continue
        checks.append(
            {
                "metric_id": metric_id,
                "title": title,
                "level": function_level(values[0][0], thresholds, measured == len(applicable)),
                "worst": values[0][0],
                "review_limit": review_limit,
                "over_limit": sum(value > review_limit for value, _, _ in values),
                "unit": unit,
                "examples": [
                    {"path": path, "line": line, "value": value}
                    for value, path, line in values[:MAX_EXAMPLES]
                    if value > review_limit
                ],
            }
        )
    return {
        # False when the scan measured no function at all, for example a security-only run.
        "requested": any(row.get("functions") is not None for row in sources),
        "files_with_functions": len(applicable),
        "files_measured": measured,
        "functions": functions,
        "checks": checks,
    }


def _hotspots(
    scores: Mapping[str, int],
    changed: Collection[str],
    rank: Callable[[Mapping[str, int]], list[dict[str, Any]]],
) -> dict[str, Any]:
    """Hotspots need both a score and history; without either, an empty list proves nothing."""
    covered = sum(path in changed for path in scores)
    reason = None
    if not scores:
        reason = "No function in this tree was measured."
    elif not covered:
        reason = "The Git history read by this scan has no change to this tree's measured files."
    return {
        "status": "not_checked" if reason else "completed",
        "reason": reason,
        "files_measured": len(scores),
        "files_with_history": covered,
        "rows": [] if reason else rank(scores),
    }


def build_vendored_assessment(
    payload: Mapping[str, Any],
    trees: AssessedTrees,
    *,
    changed: Collection[str],
    rank_hotspots: Callable[[Mapping[str, int]], list[dict[str, Any]]],
) -> dict[str, Any]:
    """One entry per selected tree, keyed by the breakdown's tree ``id``.

    ``rank_hotspots`` applies the first-party rule to a file-to-decision-score map, using
    change counts collected apart from the team's; ``changed`` holds the files with such counts.
    """
    inventory = next(
        (
            row.get("status")
            for row in _rows(payload.get("analyzers"))
            if row.get("name") == "dependency_inventory"
        ),
        None,
    )
    dependencies: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in _rows(payload.get("dependencies")):
        paths = row.get("source_paths") or [row.get("source_path")]
        for owner in sorted({found for path in paths if (found := trees.owner(path))}):
            dependencies[owner].append(
                {key: row.get(key) for key in ("ecosystem", "name", "version")}
            )
    result = []
    for path, root in sorted(trees.selected.items()):
        sources = trees.sources.get(path, [])
        scores = {
            str(row.get("path")): max(value for value, _ in values)
            for row in sources
            if (values := _function_values(row, "cyclomatic"))
        }
        checked = [row for row in sources if row.get("security") is not None]
        patterns = [
            {"rule_id": signal.get("rule_id"), "path": row.get("path"), "line": signal.get("line")}
            for row in checked
            for signal in _rows(row.get("security"))
        ]
        result.append(
            {
                "tree_id": root.id,
                "path": path,
                "source_files": len(sources),
                "complexity": _complexity(sources),
                "hotspots": _hotspots(scores, changed, rank_hotspots),
                "code_patterns": {
                    "files_checked": len(checked),
                    "total": len(patterns),
                    "rows": patterns[:MAX_ROWS],
                },
                "dependencies": {
                    "total": len(dependencies[path]),
                    # Some manifest in the scan could not be read; it may be one of this tree's.
                    "incomplete": inventory == "partial",
                    "rows": dependencies[path][:MAX_ROWS],
                }
                if inventory in {"completed", "partial"}
                else None,
                "duplication": {"status": "not_measured", "reason": DUPLICATION_REASON},
            }
        )
    return {
        "contract_version": CONTRACT_VERSION,
        "trees": result,
        "unmatched_patterns": trees.unmatched,
    }
