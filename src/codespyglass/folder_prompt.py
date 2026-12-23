"""The guided flow's folder checkbox tree (issue #161).

A numbered, expandable list that works in any terminal (macOS, Windows, Linux) with
plain line input: type a number (or a folder path) to check or uncheck it, ``+N`` and
``-N`` to open or close a folder, ``all``, ``defaults`` or ``source`` for the quick
actions, and press Enter to continue. No extra dependency or raw-key handling.

Folders that look like copies of upstream projects (issue #7) are marked in the same
tree with their evidence. Their checkbox is left alone; ``suggested`` unchecks them all.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from codespyglass.folder_selection import (
    FolderChoices,
    FolderSelection,
    FolderSelectionError,
    _ancestors,
    build_folder_selection,
    load_folder_preferences,
    save_folder_preferences,
    summary_lines,
    tree_rows,
)

Input = Callable[[str], str]
Output = Callable[[str], None]
MAX_ROWS = 200
HELP = (
    "Type a number or folder path to check/uncheck it, +N to open a folder, -N to close it, "
    "'all' to check everything, 'defaults' to restore the defaults, 'source' for only "
    "source folders, or press Enter to continue (q cancels)."
)
SUGGESTED_HELP = "Type 'suggested' to uncheck every folder marked as a possible upstream copy."


class FolderSelectionCancelled(Exception):
    """The person cancelled the guided folder selection."""


def _initial_expanded(selection: FolderSelection, suggested: Sequence[str] = ()) -> set[str]:
    """Open just enough of the tree that every unchecked and suggested folder is visible."""
    expanded: set[str] = set()
    for path in suggested:
        expanded.update(parent for parent in _ancestors(path) if parent not in {".", path})
    for state in selection.unchecked_roots():
        node = selection.tree.folders[state.path]
        if node.collapsed and node.depth > 1:
            continue
        expanded.update(path for path in _ancestors(state.path) if path != ".")
    return expanded


def _source_only(selection: FolderSelection) -> dict[str, bool]:
    """Checked: default-checked folders whose subtree holds source code; others unchecked."""
    choices: dict[str, bool] = {}
    for path, state in selection.states.items():
        if path == ".":
            continue
        node = selection.tree.folders[path]
        choices[path] = state.default_checked and node.total_source_files > 0
    return choices


def choose_folders(
    root: Path,
    ask: Input,
    tell: Output,
    *,
    saved: tuple[tuple[str, bool], ...] = (),
    excludes: tuple[str, ...] = (),
    include_hidden: bool = False,
    exclude_paths: tuple[Path, ...] = (),
    vendored: tuple[str, ...] = (),
    suggestions: Mapping[str, str] | None = None,
) -> tuple[FolderChoices, FolderSelection]:
    """Show the folder tree, let the person adjust it, and return their choices.

    ``suggestions`` maps a folder to a short note on why it may be an upstream copy; the
    note is shown beside it and its checkbox is not changed until the person says so.
    """
    selection = build_folder_selection(
        root,
        FolderChoices(saved=saved),
        excludes=excludes,
        include_hidden=include_hidden,
        exclude_paths=exclude_paths,
        vendored=vendored,
    )
    tree = selection.tree
    use_saved = saved
    interactive: dict[str, bool] = {}
    notes = {
        path: f"possible upstream copy: {note}"
        for path, note in (suggestions or {}).items()
        # A folder that starts unchecked (a test or build folder, or one already declared
        # vendored) needs no suggestion.
        if path in selection.states and path != "." and selection.states[path].default_checked
    }
    expanded = _initial_expanded(selection, tuple(notes))

    def rebuild() -> FolderSelection:
        choices = FolderChoices(interactive=tuple(interactive.items()), saved=use_saved)
        return FolderSelection(tree, choices, include_hidden=include_hidden)

    tell(
        "Choose the folders to analyse for code metrics. Test, build/cache/dependency and "
        "vendored folders start unchecked; their dependency manifests, CI and infrastructure "
        "files are still read by those checks."
    )
    while True:
        rows, not_shown = tree_rows(selection, expanded, max_rows=MAX_ROWS, notes=notes)
        tell("Folders ([x] analysed, [ ] left out):")
        for number, (_, text) in enumerate(rows, 1):
            tell(f"  {number:>3}. {text}")
        if not_shown:
            tell(f"  ... {not_shown:,} folder(s) not shown; open a folder with +N to see inside.")
        for line in summary_lines(selection):
            tell(line)
        tell(HELP)
        if notes:
            tell(SUGGESTED_HELP)
        answer = ask("Folders [continue]: ").strip()
        lowered = answer.casefold()
        if lowered in {"", "done", "continue", "y", "yes"}:
            return selection.choices, selection
        if lowered in {"q", "quit", "cancel"}:
            raise FolderSelectionCancelled
        if lowered in {"all", "check all"}:
            interactive = {path: True for path, state in selection.states.items() if path != "."}
        elif lowered in {"defaults", "default", "reset", "uncheck defaults"}:
            interactive = {}
            use_saved = ()
        elif lowered in {"source", "only source", "only source folders"}:
            interactive = _source_only(selection)
        elif notes and lowered in {"suggested", "uncheck suggested"}:
            interactive.update(dict.fromkeys(notes, False))
        elif lowered[:1] in {"+", "-"} and lowered[1:].isdigit():
            index = int(lowered[1:])
            if not 1 <= index <= len(rows):
                tell(f"Choose a number from 1 to {len(rows)}.")
                continue
            path = rows[index - 1][0]
            if lowered[0] == "+":
                expanded.add(path)
            else:
                expanded.discard(path)
            continue
        else:
            path = None
            if lowered.isdigit():
                index = int(lowered)
                if 1 <= index <= len(rows):
                    path = rows[index - 1][0]
            else:
                candidate = answer.replace("\\", "/").strip().strip("/")
                if candidate in selection.states and candidate != ".":
                    path = candidate
            if path is None:
                tell("That is not a listed number or folder. " + HELP)
                continue
            interactive[path] = not selection.states[path].checked
        selection = rebuild()


def guided_folder_choices(
    root: Path,
    ask: Input,
    tell: Output,
    *,
    excludes: tuple[str, ...] = (),
    vendored: tuple[str, ...] = (),
    suggestions: Mapping[str, str] | None = None,
) -> tuple[FolderChoices, FolderSelection]:
    """The guided flow's folder step: remembered choices first, then the tree."""
    try:
        saved = load_folder_preferences(root)
    except (FolderSelectionError, OSError):
        tell("Saved folder choices could not be read; starting from the defaults.")
        saved = ()
    if saved:
        tell("Folder choices remembered for this project are applied; change them below.")
    return choose_folders(
        root,
        ask,
        tell,
        saved=saved,
        excludes=excludes,
        vendored=vendored,
        suggestions=suggestions,
    )


def remember_guided_folders(root: Path, selection: FolderSelection, tell: Output) -> None:
    """Remember the folders the person changed from the defaults, for the next run."""
    try:
        save_folder_preferences(root, selection.changed_choices())
    except (FolderSelectionError, OSError):
        tell("Folder choices could not be saved. This scan can still continue.")
