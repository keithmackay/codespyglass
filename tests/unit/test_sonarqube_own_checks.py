"""How CodeSpyglass's own checks treated the files SonarQube skipped (#300)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from codespyglass import sonarqube_own_checks as own

SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "sonarqube-section-v1.schema.json"


@dataclass
class _Analysis:
    path: str
    parsed: bool
    parse_status: str | None


def test_states_take_the_best_reading_of_each_path():
    states = own.states_from_analyses(
        [
            _Analysis("a.sh", True, "clean"),
            _Analysis("b.rs", True, "recovered"),
            _Analysis("c.sql", False, None),
            _Analysis("d.ps1", False, "deadline"),
            _Analysis("e.c", False, "unparsed"),
            # A second pack (for example infrastructure) read the same file better.
            _Analysis("e.c", True, "clean"),
            _Analysis("f.rs", True, "recovered"),
            _Analysis("f.rs", False, "unparsed"),
        ]
    )
    assert states == {
        "a.sh": "parsed",
        "b.rs": "partly_parsed",
        "c.sql": "not_parsed",
        "d.ps1": "not_parsed",
        "e.c": "parsed",
        "f.rs": "partly_parsed",
    }


def test_compare_groups_paths_and_defaults_unread_files_to_not_examined():
    languages = [
        {"language": "Rust", "coverage": "not_in_community_build"},
        {"language": "Shell", "coverage": "not_in_community_build"},
    ]
    block = own.compare(
        {"Shell": ["b.sh", "a.sh"], "Rust": ["x.rs", "y.rs", "z.rs"]},
        languages,
        {"a.sh": "parsed", "x.rs": "partly_parsed"},
    )
    assert block["status"] == "compared"
    assert [row["language"] for row in block["languages"]] == ["Rust", "Shell"]
    shell = block["languages"][1]
    assert shell["files"] == 2 and shell["parsed"] == 1 and shell["not_examined"] == 1
    assert shell["paths"] == {
        "parsed": ["a.sh"],
        "partly_parsed": [],
        "not_parsed": [],
        "not_examined": ["b.sh"],
    }
    assert block["languages"][0]["coverage"] == "not_in_community_build"


def test_path_lists_are_capped_and_say_when_incomplete():
    paths = [f"src/f{index:03}.rs" for index in range(own.PATH_LIMIT + 5)]
    block = own.compare({"Rust": paths}, [{"language": "Rust"}], {})
    row = block["languages"][0]
    assert row["not_examined"] == own.PATH_LIMIT + 5
    assert len(row["paths"]["not_examined"]) == own.PATH_LIMIT
    assert row["paths_complete"] is False


def test_no_own_results_means_not_compared_and_no_summary():
    block = own.compare({"Rust": ["a.rs"]}, [{"language": "Rust"}], None)
    assert block == own.empty()
    assert own.summary(block) is None
    assert own.summary(own.compare({}, [], {})) is None


def test_summary_counts_every_skipped_file():
    block = own.compare(
        {"Shell": ["a.sh", "b.sh"], "C/C++": ["x.h"]},
        [],
        {"a.sh": "parsed", "b.sh": "partly_parsed"},
    )
    assert own.summary(block) == (
        "Of the 3 files SonarQube did not analyse, CodeSpyglass's own checks parsed 1, "
        "partly parsed 1, read but did not parse 0 and did not examine 1."
    )


def test_language_rows_match_the_schema():
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    node = schema["$defs"]["OwnCheckLanguage"]
    block = own.compare(
        {"Rust": ["a.rs"]}, [{"language": "Rust", "coverage": "not_in_community_build"}], {}
    )
    row = block["languages"][0]
    assert set(row) == set(node["required"]) == set(node["properties"])
    assert set(row["paths"]) == set(node["properties"]["paths"]["required"])
    assert list(node["properties"]["paths"]["required"]) == list(own.STATES)
    top = schema["$defs"]["OwnChecks"]
    assert set(own.empty()) == set(top["required"]) == set(top["properties"])
