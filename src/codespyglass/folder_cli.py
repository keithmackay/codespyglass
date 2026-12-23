"""Command-line flags for the folder selection (issue #161), kept apart from ``cli``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from codespyglass.folder_selection import (
    CATEGORIES,
    FolderChoices,
    FolderSelectionError,
    build_folder_selection,
    list_folders_text,
    load_folder_preferences,
    save_folder_preferences,
)

_CATEGORY_HELP = {
    "tests": "test folders (test, tests, __tests__, spec, e2e and language conventions)",
    "build": "build output, caches, installed dependencies and editor/OS/CI metadata "
    "(node_modules, .venv, dist, build, target, .idea, .github and similar)",
    "vendored": "vendored and third-party folders (vendor, third_party, external, "
    "subfolders of a top-level deps, bundled libraries, --vendored folders)",
}
_CATEGORY_NOUN = {
    "tests": "test folders",
    "build": "build, cache and installed-dependency folders",
    "vendored": "vendored and third-party folders",
}


def add_folder_arguments(scan: argparse.ArgumentParser) -> None:
    """Add the folder-selection flags to the ``scan`` command."""
    group = scan.add_argument_group(
        "folder selection",
        "Code metrics use only checked folders. Test, build/cache/dependency and "
        "vendored folders are unchecked by default; dependency manifests, CI workflows and "
        "infrastructure files in them are still read by their own checks. Precedence: "
        "--include-folder/--exclude-folder, then the category flags, then choices remembered "
        "for this scan root, then the defaults. Use --list-folders to see the tree first.",
    )
    group.add_argument(
        "--list-folders",
        action="store_true",
        help="print the folder tree with default checks and reasons, then exit without scanning",
    )
    group.add_argument(
        "--include-folder",
        action="append",
        default=[],
        metavar="PATH",
        help="analyse this folder for code metrics even if unchecked by default; a name "
        "without / matches that folder name at any depth, a path with / is relative to the "
        "scan root (same syntax as --exclude; repeatable)",
    )
    group.add_argument(
        "--exclude-folder",
        action="append",
        default=[],
        metavar="PATH",
        help="leave this folder out of code metrics (same syntax as --include-folder; "
        "repeatable). Unlike --exclude, its dependency manifests, CI and infrastructure files "
        "are still read by their purpose-built checks",
    )
    # Including and excluding the same category is refused when the choices are built.
    for category in CATEGORIES:
        group.add_argument(
            f"--include-{category}",
            action="store_true",
            help=f"analyse {_CATEGORY_HELP[category]} for code metrics",
        )
        group.add_argument(
            f"--exclude-{category}",
            action="store_true",
            help=f"leave {_CATEGORY_NOUN[category]} out of code metrics, even if a remembered "
            "choice checked them",
        )


def folder_choices_from_args(args: argparse.Namespace, root: Path) -> FolderChoices:
    """The user's folder choices: flags plus choices remembered for this scan root."""
    try:
        saved = load_folder_preferences(root)
    except (FolderSelectionError, ValueError, OSError) as exc:
        print(f"codespyglass: ignoring saved folder selection: {exc}", file=sys.stderr)
        saved = ()
    if saved:
        print(
            f"Applying {len(saved)} remembered folder choice(s) for this project; flags override "
            "them.",
            file=sys.stderr,
        )
    return FolderChoices(
        include_folders=tuple(args.include_folder),
        exclude_folders=tuple(args.exclude_folder),
        include_categories=tuple(
            category for category in CATEGORIES if getattr(args, f"include_{category}")
        ),
        exclude_categories=tuple(
            category for category in CATEGORIES if getattr(args, f"exclude_{category}")
        ),
        saved=saved,
    )


def list_folders(args: argparse.Namespace, root: Path, output: Path, choices: FolderChoices) -> int:
    """``--list-folders``: print the tree and summary; nothing is scanned or written."""
    selection = build_folder_selection(
        root,
        choices,
        excludes=tuple(args.exclude),
        include_hidden=args.include_hidden,
        exclude_paths=(output.resolve(),),
        vendored=tuple(args.vendored),
    )
    sys.stdout.write(list_folders_text(selection, str(root.resolve())))
    return 0


def remember_folder_choices(
    args: argparse.Namespace, root: Path, output: Path, choices: FolderChoices
) -> None:
    """With --save-project-preferences, remember the folders that differ from defaults."""
    selection = build_folder_selection(
        root,
        choices,
        excludes=tuple(args.exclude),
        include_hidden=args.include_hidden,
        exclude_paths=(output.resolve(),),
        vendored=tuple(args.vendored),
    )
    save_folder_preferences(root, selection.changed_choices())
    print("Saved folder selection locally for this project.", file=sys.stderr)
