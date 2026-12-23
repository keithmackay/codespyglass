"""Generated ORM migration schema snapshots are generated output and add no LOC (#205)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from codespyglass import vendored_candidates
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.discovery import discover_files
from codespyglass.file_classification import (
    category_classifier_metadata,
    classify_file,
    code_origin,
    counts_as_team_code,
)
from codespyglass.folder_selection import build_folder_selection
from codespyglass.insights.work_estimate import _file_info
from codespyglass.orm_snapshots import (
    ORM_SCHEMA_SNAPSHOT_BASIS,
    is_orm_schema_snapshot,
    without_schema_snapshot_loc,
)
from codespyglass.scan import collect_inventory, write_scan
from codespyglass.subprojects import build_project_composition, discover_subprojects

SNAPSHOTS = (
    # Drizzle Kit, as observed in the issue and with the default `drizzle/` out folder.
    "packages/db/src/migrations/meta/0568_snapshot.json",
    "packages/db/src/migrations/meta/_journal.json",
    "drizzle/meta/0000_snapshot.json",
    "apps/api/drizzle/meta/_journal.json",
    "server/Migrations/Meta/0001_Snapshot.JSON",
    # Drift (Dart), flat and one folder per database.
    "mobile/drift_schemas/main/drift_schema_v12.json",
    "drift_schemas/drift_schema_v1.json",
    "apps\\mobile\\drift_schemas\\drift_schema_v3.json",
)

NOT_SNAPSHOTS = (
    # Hand-written migrations stay as they are.
    "packages/db/src/migrations/0568_add_users.sql",
    "drizzle/0000_init.sql",
    "migrations/0001_initial.py",
    # Right filename, wrong folder layout.
    "meta/0001_snapshot.json",
    "src/meta/0001_snapshot.json",
    "migrations/0001_snapshot.json",
    "migrations/meta/nested/0001_snapshot.json",
    "config/meta/_journal.json",
    "drift_schema_v1.json",
    "schemas/drift_schema_v1.json",
    # Right folder, wrong filename.
    "migrations/meta/snapshot.json",
    "migrations/meta/latest_snapshot.json",
    "migrations/meta/0001_snapshot.json.bak",
    "migrations/meta/journal.json",
    "migrations/meta/settings.json",
    "drift_schemas/schema.json",
    "drift_schemas/drift_schema_vX.json",
    "drift_schemas/README.md",
)


def _item(path: str, loc: int = 40) -> FileInventory:
    return FileInventory(path, "unknown", loc, 5, loc + 5, 900)


@pytest.mark.parametrize("path", SNAPSHOTS)
def test_snapshots_are_generated_build_with_the_snapshot_basis(path):
    assert is_orm_schema_snapshot(path)
    selected = classify_file(_item(path))
    assert selected.category == "generated_build"
    assert selected.basis == ORM_SCHEMA_SNAPSHOT_BASIS
    assert not counts_as_team_code(path)
    assert code_origin(path) == ("generated", ORM_SCHEMA_SNAPSHOT_BASIS)
    assert without_schema_snapshot_loc(_item(path)).loc == 0


@pytest.mark.parametrize("path", NOT_SNAPSHOTS)
def test_lookalike_paths_keep_their_ordinary_classification(path):
    assert not is_orm_schema_snapshot(path)
    item = _item(path)
    assert without_schema_snapshot_loc(item) is item
    assert classify_file(item).basis != ORM_SCHEMA_SNAPSHOT_BASIS


def test_hand_written_migrations_and_ordinary_json_keep_their_categories():
    assert classify_file(_item("migrations/0001_init.sql")).category == "source_code"
    assert classify_file(_item("migrations/meta/settings.json")).category == "configuration_data"


def test_loc_is_zero_and_measured_line_counts_are_kept():
    adjusted = without_schema_snapshot_loc(_item("drizzle/meta/0001_snapshot.json", loc=82_000))
    assert adjusted.loc == 0
    assert (adjusted.blank_lines, adjusted.total_lines, adjusted.bytes) == (5, 82_005, 900)


def test_vendored_folders_still_win_for_the_category():
    path = "node_modules/pkg/drizzle/meta/0001_snapshot.json"
    assert classify_file(_item(path)).category == "third_party"


def test_classifier_metadata_names_the_rule():
    assert any(
        "ORM migration schema" in line for line in category_classifier_metadata()["limitations"]
    )


def test_snapshot_churn_is_generated_work_in_the_estimate():
    assert _file_info("packages/db/src/migrations/meta/0568_snapshot.json", {})[0] == "generated"
    assert _file_info("packages/db/src/migrations/0568_add.sql", {})[0] != "generated"


SNAPSHOT = {"id": "a", "prevId": "b", "dialect": "postgresql", "tables": {}}


def _project(root: Path, snapshot_lines: int = 50) -> None:
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("a = 1\n\nb = 2\n", encoding="utf-8")
    meta = root / "db" / "migrations" / "meta"
    meta.mkdir(parents=True)
    body = json.dumps(SNAPSHOT, indent=2) + "\n" + '{"k": 1}\n' * snapshot_lines
    (meta / "0001_snapshot.json").write_text(body, encoding="utf-8")
    (meta / "_journal.json").write_text('{\n  "entries": []\n}\n', encoding="utf-8")
    (root / "db" / "migrations" / "0001_init.sql").write_text(
        "CREATE TABLE t (id int);\n", encoding="utf-8"
    )
    schemas = root / "mobile" / "drift_schemas" / "main"
    schemas.mkdir(parents=True)
    (schemas / "drift_schema_v1.json").write_text('{"_meta": {}}\n' * 30, encoding="utf-8")
    (root / "settings.json").write_text('{\n  "a": 1\n}\n', encoding="utf-8")


def test_headline_category_and_language_totals_leave_snapshots_out(tmp_path):
    _project(tmp_path)
    items, unreadable = collect_inventory(tmp_path)
    assert not unreadable
    by_path = {item.path: item for item in items}
    snapshot = by_path["db/migrations/meta/0001_snapshot.json"]
    assert snapshot.loc == 0 and snapshot.total_lines > 50
    assert by_path["db/migrations/meta/_journal.json"].loc == 0
    assert by_path["mobile/drift_schemas/main/drift_schema_v1.json"].loc == 0
    assert by_path["db/migrations/0001_init.sql"].loc == 1
    assert by_path["settings.json"].loc == 3
    composition = build_project_composition(items)
    assert composition["files"] == 6
    assert composition["loc"] == 2 + 1 + 3
    generated = next(r for r in composition["categories"] if r["category"] == "generated_build")
    assert (generated["files"], generated["loc"]) == (3, 0)
    configuration = next(
        r for r in composition["categories"] if r["category"] == "configuration_data"
    )
    assert (configuration["files"], configuration["loc"]) == (1, 3)
    assert sum(row["loc"] for row in composition["languages"]) == composition["loc"]


def test_scan_artifacts_list_snapshots_with_zero_loc_and_the_reason(tmp_path):
    root = tmp_path / "p"
    root.mkdir()
    _project(root, snapshot_lines=2_000)
    output = tmp_path / "out"
    write_scan(root, output, vulnerability_mode=None, include_package_licenses=False)
    with (output / "files.csv").open(encoding="utf-8", newline="") as handle:
        rows = {row["path"]: row for row in csv.DictReader(handle)}
    snapshot = rows["db/migrations/meta/0001_snapshot.json"]
    assert snapshot["loc"] == "0"
    assert snapshot["file_category"] == "generated_build"
    assert snapshot["classification_basis"] == ORM_SCHEMA_SNAPSHOT_BASIS
    results = json.loads((output / "results.json").read_text(encoding="utf-8"))
    assert results["project_structure"]["loc"] == 6
    report = (output / "report.md").read_text(encoding="utf-8")
    # 2,000 snapshot lines would make this "2k" if they counted.
    assert "Nonblank physical lines (LOC): &lt;1k" in report


def test_folder_tree_lines_leave_snapshots_out(tmp_path):
    _project(tmp_path)
    selection = build_folder_selection(tmp_path)
    records = {record.path: record for record in selection.tree.files}
    assert records["db/migrations/meta/0001_snapshot.json"].lines == 0
    assert records["mobile/drift_schemas/main/drift_schema_v1.json"].lines == 0
    assert records["db/migrations/0001_init.sql"].lines == 1
    assert records["src/app.py"].lines == 2


def test_setup_suggestions_count_snapshots_as_zero_loc(tmp_path, monkeypatch):
    _project(tmp_path)
    seen: dict[str, int] = {}
    original = vendored_candidates.find_vendored_candidates

    def capture(root, items, **options):
        seen.update({item.path: item.loc for item in items})
        return original(root, items, **options)

    monkeypatch.setattr(vendored_candidates, "find_vendored_candidates", capture)
    vendored_candidates.suggest_for_folder(
        tmp_path, discover_files(tmp_path), discover_subprojects(tmp_path)
    )
    assert seen["db/migrations/meta/0001_snapshot.json"] == 0
    assert seen["src/app.py"] == 2
