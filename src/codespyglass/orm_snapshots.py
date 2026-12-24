"""Machine-generated ORM migration schema snapshots, recognized by path only (#205).

Migration tools such as Drizzle Kit and Drift write a full copy of the database
schema as JSON for every migration, so a handful of these files can add hundreds
of thousands of lines. Each rule needs both the tool's folder layout and its
generated filename; a JSON file that matches only one of them is left alone.
Hand-written migration SQL and code are never matched. No file contents are read.
"""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import PurePosixPath

from codespyglass.analyzers.inventory import FileInventory

ORM_SCHEMA_SNAPSHOT_BASIS = (
    "Generated ORM migration schema snapshot (path convention): Drizzle Kit "
    "`<drizzle|migrations>/meta/<number>_snapshot.json` or `_journal.json`, or Drift "
    "`drift_schemas/**/drift_schema_v<number>.json`. Its nonblank lines are not counted "
    "as LOC; physical and blank line counts and bytes stay in the inventory."
)
# Drizzle Kit writes `<out>/meta/NNNN_snapshot.json` and `<out>/meta/_journal.json`;
# `<out>` is `drizzle` by default and commonly a `migrations` folder.
_DRIZZLE_OUT_FOLDERS = frozenset({"drizzle", "migrations"})
_DRIZZLE_META_FILE = re.compile(r"\d+_snapshot\.json|_journal\.json")
# Drift (Dart) `drift_dev schema dump` writes `drift_schema_vN.json` files, by
# convention under a `drift_schemas/` folder (optionally one subfolder per database).
_DRIFT_FOLDER = "drift_schemas"
_DRIFT_SCHEMA_FILE = re.compile(r"drift_schema_v\d+\.json")


def is_orm_schema_snapshot(path: str) -> bool:
    """A Drizzle Kit or Drift generated schema snapshot, by folder and filename together."""
    parts = tuple(part.casefold() for part in PurePosixPath(path.replace("\\", "/")).parts)
    if not parts:
        return False
    name, folders = parts[-1], parts[:-1]
    if (
        len(folders) >= 2
        and folders[-1] == "meta"
        and folders[-2] in _DRIZZLE_OUT_FOLDERS
        and _DRIZZLE_META_FILE.fullmatch(name)
    ):
        return True
    return _DRIFT_FOLDER in folders and _DRIFT_SCHEMA_FILE.fullmatch(name) is not None


def without_schema_snapshot_loc(item: FileInventory) -> FileInventory:
    """The inventory row with LOC 0 for a generated ORM schema snapshot, else unchanged.

    Snapshots are tool output, so like binaries they add no LOC to headline, category,
    language or project totals. The measured ``total_lines``, ``blank_lines`` and
    ``bytes`` are kept.
    """
    if item.loc and is_orm_schema_snapshot(item.path):
        return replace(item, loc=0)
    return item
