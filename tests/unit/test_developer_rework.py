"""Per-developer line rework (#165) on real, synthetic local Git repositories.

Every repository is built here with fixed author/committer names and dates, LF line
endings and no network. Clones use ``file://`` URLs of a local origin.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from codespyglass import developer_rework as rework
from codespyglass.author_kinds import is_bot_author
from codespyglass.cli import main
from codespyglass.developer_report import collect_developer_report
from codespyglass.developer_rework import (
    RepositoryTarget,
    _git_header_paths,
    _median_survival,
    _unquote,
    collect_rework,
    failed_rework,
    parse_commit_diff,
)
from codespyglass.renderers.developer_rework import render_rework_html, render_rework_markdown
from codespyglass.repository_activity import _git
from codespyglass.scan import write_scan

SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "developer-rework-v1.schema.json"
SEED = "rework-test-seed"


def _git_ok(repo: Path, *args: str, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args], check=False, capture_output=True, text=True, env=env
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def _identity(author: str, date: str) -> dict[str, str]:
    email = (
        "49699333+dependabot[bot]@users.noreply.github.com"
        if author.endswith("[bot]")
        else f"{author.lower()}@example.invalid"
    )
    return os.environ | {
        "GIT_AUTHOR_NAME": author,
        "GIT_AUTHOR_EMAIL": email,
        "GIT_COMMITTER_NAME": author,
        "GIT_COMMITTER_EMAIL": email,
        "GIT_AUTHOR_DATE": date,
        "GIT_COMMITTER_DATE": date,
    }


def _init(repo: Path) -> Path:
    repo.mkdir(parents=True)
    _git_ok(repo, "init", "-q", "-b", "main")
    _git_ok(repo, "config", "core.autocrlf", "false")
    _git_ok(repo, "config", "commit.gpgsign", "false")
    return repo


def _commit(
    repo: Path,
    files: dict[str, list[str] | None],
    *,
    author: str,
    date: str,
    message: str = "change",
) -> None:
    for path, lines in files.items():
        if lines is None:
            _git_ok(repo, "rm", "-q", "--", path)
            continue
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
        _git_ok(repo, "add", "--", path)
    _git_ok(repo, "commit", "-qm", message, env=_identity(author, date))


def _lines(prefix: str, count: int) -> list[str]:
    return [f"{prefix}_{index} = compute_{prefix}({index})" for index in range(count)]


def _day(day: int) -> str:
    return f"2025-01-{day:02d}T12:00:00Z" if day <= 31 else f"2025-02-{day - 31:02d}T12:00:00Z"


def _by_name(collection: Any) -> dict[str, dict[str, Any]]:
    names = {record["id"]: record["name"] for record in collection.decoder_records}
    return {names[row["developer_id"]]: row for row in collection.report["rework"]["developers"]}


@pytest.fixture(autouse=True)
def _small_samples(monkeypatch: pytest.MonkeyPatch) -> None:
    # Most scenarios are tiny; the small-sample threshold has its own test below.
    monkeypatch.setattr(rework, "MIN_CLASSIFIED_LINES", 1)
    monkeypatch.setattr(rework, "MIN_AUTHORING_COMMITS", 1)


def _collect(repo: Path, **options: Any) -> Any:
    return collect_developer_report(repo, ["."], seed=SEED, **options)


# --- definitions --------------------------------------------------------------------------


def test_self_rewrite_within_the_window_is_self_rework(tmp_path):
    repo = _init(tmp_path / "repo")
    original = _lines("alpha", 10)
    _commit(repo, {"src/app.py": original}, author="Alice", date=_day(1))
    changed = original[:]
    changed[2:6] = _lines("beta", 4)
    _commit(repo, {"src/app.py": changed}, author="Alice", date=_day(6))
    alice = _by_name(_collect(repo))["Alice"]
    assert alice["authored_lines"] == 14
    assert alice["self_reworked_lines"] == 4
    assert alice["others_reworked_lines"] == 0
    assert alice["long_lived_lines"] == 10
    assert alice["classified_lines"] == 14
    assert alice["self_rework_share"] == round(4 / 14, 4)
    assert alice["others_rework_share"] == 0
    assert alice["median_survival_days"] is None
    assert alice["median_survival_lower_bound_days"] > 21


def test_self_rewrite_beyond_the_window_is_long_lived(tmp_path):
    repo = _init(tmp_path / "repo")
    original = _lines("alpha", 10)
    _commit(repo, {"src/app.py": original}, author="Alice", date=_day(1))
    changed = original[:]
    changed[2:6] = _lines("beta", 4)
    _commit(repo, {"src/app.py": changed}, author="Alice", date=_day(40))
    alice = _by_name(_collect(repo))["Alice"]
    assert alice["self_reworked_lines"] == 0
    assert alice["long_lived_lines"] == 14
    # A longer configured window reclassifies the 39-day rewrite as self-rework.
    assert _by_name(_collect(repo, rework_window_days=60))["Alice"]["self_reworked_lines"] == 4


def test_peer_rewrite_is_rework_by_others_and_credited_to_the_peer(tmp_path):
    repo = _init(tmp_path / "repo")
    original = _lines("alpha", 10)
    _commit(repo, {"src/app.py": original}, author="Alice", date=_day(1))
    changed = original[:]
    changed[0:3] = _lines("bob", 2)
    del changed[8]
    _commit(repo, {"src/app.py": changed}, author="Bob", date=_day(4))
    rows = _by_name(_collect(repo))
    assert rows["Alice"]["others_reworked_lines"] == 4
    assert rows["Alice"]["self_reworked_lines"] == 0
    assert rows["Alice"]["long_lived_lines"] == 6
    assert rows["Alice"]["median_survival_days"] is None
    assert rows["Bob"]["authored_lines"] == 2
    assert rows["Bob"]["reworked_peer_lines"] == 4


def test_whitespace_and_formatting_only_changes_are_not_rework(tmp_path):
    repo = _init(tmp_path / "repo")
    original = ["def run(alpha, beta):", "    return combine(alpha, beta)", *_lines("x", 6)]
    _commit(repo, {"src/app.py": original}, author="Alice", date=_day(1))
    indented = ["def run(alpha, beta):", "        return combine(alpha, beta)", *original[2:]]
    _commit(repo, {"src/app.py": indented}, author="Bob", date=_day(2))
    reflowed = ["def run(", "    alpha, beta", "):", *indented[1:]]
    _commit(repo, {"src/app.py": reflowed}, author="Bob", date=_day(3))
    collection = _collect(repo)
    rows = _by_name(collection)
    assert rows["Alice"]["others_reworked_lines"] == 0
    assert rows["Alice"]["long_lived_lines"] == 8
    assert "Bob" not in rows
    assert collection.report["rework"]["noise"]["formatting_only_lines"] == 3


def test_renames_and_moves_keep_ownership(tmp_path):
    repo = _init(tmp_path / "repo")
    original = _lines("alpha", 10)
    _commit(repo, {"src/app.py": original}, author="Alice", date=_day(1))
    _git_ok(repo, "mv", "src/app.py", "src/core.py")
    _commit(repo, {}, author="Bob", date=_day(2), message="rename")
    _commit(
        repo,
        {"src/core.py": original[:6], "src/util.py": original[6:]},
        author="Bob",
        date=_day(3),
        message="move helpers",
    )
    moved = original[6:]
    moved[0] = "carol_line = rewritten(0)"
    _commit(repo, {"src/util.py": moved}, author="Carol", date=_day(5))
    collection = _collect(repo)
    rows = _by_name(collection)
    assert rows["Alice"]["others_reworked_lines"] == 1
    assert rows["Alice"]["long_lived_lines"] == 9
    assert "Bob" not in rows
    assert rows["Carol"]["reworked_peer_lines"] == 1
    assert collection.report["rework"]["noise"]["moved_lines"] == 4


def test_a_revert_reworks_the_reverted_lines_with_a_separate_tag(tmp_path):
    repo = _init(tmp_path / "repo")
    original = _lines("alpha", 10)
    _commit(repo, {"src/app.py": original}, author="Alice", date=_day(1))
    changed = original[:5] + _lines("bob", 5)
    _commit(repo, {"src/app.py": changed}, author="Bob", date=_day(2), message="refactor")
    _git_ok(repo, "revert", "--no-edit", "HEAD", env=_identity("Alice", _day(3)))
    collection = _collect(repo)
    rows = _by_name(collection)
    assert rows["Bob"]["authored_lines"] == 5
    assert rows["Bob"]["others_reworked_lines"] == 5
    assert rows["Bob"]["revert_reworked_lines"] == 5
    # Restored lines are not new authorship; Alice's originals were reworked by Bob.
    assert rows["Alice"]["authored_lines"] == 10
    assert rows["Alice"]["others_reworked_lines"] == 5
    assert rows["Alice"]["revert_reworked_lines"] == 0
    noise = collection.report["rework"]["noise"]
    assert noise["revert_commits"] == 1
    assert noise["revert_restored_lines"] == 5


def test_merge_commits_neither_author_nor_rework_and_branch_ownership_survives(tmp_path):
    repo = _init(tmp_path / "repo")
    base = _lines("alpha", 10)
    _commit(repo, {"src/app.py": base}, author="Alice", date=_day(1))
    _git_ok(repo, "checkout", "-q", "-b", "feature")
    branch = [*base, *_lines("bob", 3)]
    _commit(repo, {"src/app.py": branch}, author="Bob", date=_day(2))
    _git_ok(repo, "checkout", "-q", "main")
    main_side = ["# header", *base]
    _commit(repo, {"src/app.py": main_side}, author="Alice", date=_day(3))
    _git_ok(repo, "merge", "-q", "--no-ff", "--no-edit", "feature", env=_identity("Carol", _day(4)))
    merged = (repo / "src/app.py").read_text().splitlines()
    assert merged[-3:] == _lines("bob", 3)
    merged[-1] = "alice_fix = corrected(2)"
    _commit(repo, {"src/app.py": merged}, author="Alice", date=_day(6))
    collection = _collect(repo)
    rows = _by_name(collection)
    assert "Carol" not in rows
    assert rows["Bob"]["authored_lines"] == 3
    assert rows["Bob"]["others_reworked_lines"] == 1
    assert rows["Alice"]["reworked_peer_lines"] == 1
    assert collection.report["rework"]["noise"]["merge_commits"] == 1


def test_bot_authors_are_a_tagged_category_not_a_developer(tmp_path):
    repo = _init(tmp_path / "repo")
    original = _lines("alpha", 10)
    _commit(repo, {"src/app.py": original}, author="Alice", date=_day(1))
    changed = original[:]
    changed[0:3] = _lines("bump", 3)
    _commit(repo, {"src/app.py": changed}, author="dependabot[bot]", date=_day(2))
    collection = _collect(repo)
    rows = _by_name(collection)
    assert set(rows) == {"Alice"}
    assert rows["Alice"]["others_reworked_lines"] == 3
    assert rows["Alice"]["bot_reworked_lines"] == 3
    assert collection.report["rework"]["noise"]["bot_authored_lines"] == 3


def test_the_bot_predicate_is_pluggable_and_conservative(tmp_path):
    assert is_bot_author("renovate[bot]", "x@example.invalid")
    assert is_bot_author("Someone", "1+github-actions[bot]@users.noreply.github.com")
    assert is_bot_author("Claude", "noreply@anthropic.com")
    assert not is_bot_author("Claude Monet", "claude@example.invalid")
    repo = _init(tmp_path / "repo")
    _commit(repo, {"src/app.py": _lines("alpha", 4)}, author="Alice", date=_day(1))
    _commit(repo, {"src/app.py": _lines("beta", 4)}, author="Bob", date=_day(2))
    # Swap in a predicate that treats Bob as automation.
    block = _rework_direct(repo, is_bot=lambda name, _email: name == "Bob")
    assert block["noise"]["bot_authored_lines"] == 4
    assert block["totals"]["bot_reworked_lines"] == 4


def _rework_direct(repo: Path, **options: Any) -> dict[str, Any]:
    def run_for(directory: Path, deadline: float) -> Any:
        return lambda *args: _git(directory, *args, timeout=20, max_output_bytes=1 << 20)

    def classify(path: str) -> str | None:
        return "Python" if path.endswith(".py") else None

    return collect_rework(
        [RepositoryTarget(".", repo.resolve())],
        identify=lambda name, email: name,
        classify=classify,
        aliases={"Alice": ("dev01", "dev 01"), "Bob": ("dev02", "dev 02")},
        run_for=run_for,
        **options,
    )


def test_lines_younger_than_the_window_are_pending_even_when_already_reworked(tmp_path):
    from datetime import UTC, datetime

    repo = _init(tmp_path / "repo")
    original = _lines("alpha", 10)
    _commit(repo, {"src/app.py": original}, author="Alice", date=_day(1))
    changed = original[:]
    changed[0:4] = _lines("bob", 4)
    _commit(repo, {"src/app.py": changed}, author="Bob", date=_day(3))
    early = _rework_direct(repo, now=datetime(2025, 1, 10, tzinfo=UTC))["totals"]
    # Nine days observed: no line had a full window, so nothing enters a share yet.
    assert early["authored_lines"] == 14
    assert early["pending_lines"] == 14
    assert early["classified_lines"] == 0
    assert early["others_reworked_lines"] == 0
    later = _rework_direct(repo, now=datetime(2025, 3, 1, tzinfo=UTC))["totals"]
    assert later["classified_lines"] == 14
    assert later["others_reworked_lines"] == 4


def test_generated_vendored_and_non_source_paths_are_skipped(tmp_path):
    repo = _init(tmp_path / "repo")
    _commit(
        repo,
        {
            "src/app.py": _lines("alpha", 5),
            "vendor/lib.py": _lines("vendored", 5),
            "dist/bundle.min.js": _lines("built", 5),
            "docs/guide.md": _lines("prose", 5),
        },
        author="Alice",
        date=_day(1),
    )
    collection = _collect(repo)
    rows = _by_name(collection)
    assert rows["Alice"]["authored_lines"] == 5
    block = collection.report["rework"]
    assert [row["language"] for row in block["languages"]] == ["Python"]
    assert block["noise"]["skipped_file_changes"] >= 2


# --- clone states and limits --------------------------------------------------------------


@pytest.fixture(scope="module")
def origin(tmp_path_factory) -> Path:
    repo = _init(tmp_path_factory.mktemp("origin") / "repo")
    _git_ok(repo, "config", "uploadpack.allowFilter", "true")
    lines = _lines("alpha", 10)
    _commit(repo, {"src/app.py": lines}, author="Alice", date=_day(1))
    for day, author in ((3, "Bob"), (5, "Alice"), (7, "Bob")):
        lines = lines[:]
        lines[day] = f"rewrite_{day} = changed({day})"
        _commit(repo, {"src/app.py": lines}, author=author, date=_day(day))
    return repo


def _clone(origin: Path, target: Path, *options: str) -> Path:
    result = subprocess.run(
        ["git", "clone", "-q", "--no-local", *options, origin.resolve().as_uri(), str(target)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    return target


def test_a_shallow_clone_is_explicit_and_boundary_lines_are_not_attributed(origin, tmp_path):
    shallow = _clone(origin, tmp_path / "shallow", "--depth", "2")
    collection = _collect(shallow)
    block = collection.report["rework"]
    repository = block["repositories"][0]
    assert repository["state"] == "shallow"
    assert repository["status"] == "partial"
    assert repository["shallow"] is True
    assert "shallow" in repository["reason"]
    assert block["status"] == "partial"
    assert block["noise"]["shallow_boundary_lines"] == 10
    rows = _by_name(collection)
    # Only the newest commit authored attributable lines.
    assert sum(row["authored_lines"] for row in rows.values()) == 1


def test_a_partial_clone_reports_an_explicit_state_and_no_figures(origin, tmp_path):
    partial = _clone(origin, tmp_path / "partial", "--filter=blob:none")
    block = _collect(partial).report["rework"]
    repository = block["repositories"][0]
    assert repository["state"] == "partial_clone"
    assert repository["partial_clone"] is True
    assert repository["authored_lines"] is None
    assert repository["sample"] == "not_measured"
    assert "Partial clone" in repository["reason"]
    assert block["status"] == "skipped"
    assert block["totals"]["authored_lines"] is None


def test_commit_line_and_time_limits_are_explicit_states(origin, monkeypatch):
    limited = _rework_direct(origin, commit_limit=2)
    repository = limited["repositories"][0]
    assert repository["state"] == "limit_reached"
    assert repository["commit_limit_reached"] is True
    assert repository["commits_read"] == 2
    assert "2-commit rework limit" in repository["reason"]
    # Lines before the newest two commits have unknown ownership: only two are counted.
    assert limited["totals"]["authored_lines"] == 2

    monkeypatch.setattr(rework, "LINE_RECORD_LIMIT", 5)
    lines_capped = _rework_direct(origin)["repositories"][0]
    assert lines_capped["state"] == "limit_reached"
    assert lines_capped["line_limit_reached"] is True
    assert "line-tracking limit" in lines_capped["reason"]
    assert lines_capped["observed_until"] == lines_capped["last_commit_at"]

    monkeypatch.setattr(rework, "READ_TIMEOUT_SECONDS", 0.0)
    timed = _rework_direct(origin)["repositories"][0]
    assert timed["state"] == "timed_out"
    assert timed["timed_out"] is True
    assert timed["authored_lines"] is None


def test_unreadable_history_is_unavailable_not_zero(tmp_path):
    repo = _init(tmp_path / "repo")
    _commit(repo, {"src/app.py": _lines("alpha", 3)}, author="Alice", date=_day(1))
    objects = repo / ".git" / "objects"
    for folder in objects.iterdir():
        if len(folder.name) == 2:
            for item in folder.iterdir():
                item.chmod(0o600)
                item.unlink()
    block = _rework_direct(repo)
    repository = block["repositories"][0]
    assert repository["state"] == "history_unavailable"
    assert repository["authored_lines"] is None
    assert block["status"] == "skipped"


# --- thresholds, statistics and parsing ---------------------------------------------------


def test_small_samples_show_not_enough_history(tmp_path, monkeypatch):
    monkeypatch.setattr(rework, "MIN_CLASSIFIED_LINES", 50)
    monkeypatch.setattr(rework, "MIN_AUTHORING_COMMITS", 3)
    repo = _init(tmp_path / "repo")
    _commit(repo, {"src/app.py": _lines("alpha", 10)}, author="Alice", date=_day(1))
    alice = _by_name(_collect(repo))["Alice"]
    assert alice["sample"] == "not_enough_history"
    assert alice["authored_lines"] == 10
    assert alice["self_rework_share"] is None
    assert alice["others_rework_share"] is None
    assert alice["long_lived_share"] is None
    assert alice["median_survival_days"] is None


def test_kaplan_meier_median_handles_censoring():
    from collections import Counter

    assert _median_survival(Counter()) == (None, None)
    # Two of four lines rewritten after 48 hours: S drops to 0.5 at two days.
    assert _median_survival(Counter({(48, True): 2, (24 * 30, False): 2})) == (2.0, None)
    # Mostly survivors: no median, only a lower bound.
    assert _median_survival(Counter({(10, True): 1, (24 * 40, False): 9})) == (None, 40.0)


def test_path_parsing_handles_quoting_spaces_and_renames():
    assert _unquote('"caf\\303\\251 \\"x\\".py"') == 'café "x".py'
    assert _unquote("plain name.py\t") == "plain name.py"
    assert _git_header_paths("a/my file.py b/my file.py") == ("my file.py", "my file.py")
    assert _git_header_paths('"a/\\303\\251.py" "b/\\303\\251.py"') == ("é.py", "é.py")
    diffs = parse_commit_diff(
        [
            "",
            "diff --git a/old name.py b/new name.py",
            "similarity index 90%",
            "rename from old name.py",
            "rename to new name.py",
            "index " + "1" * 40 + ".." + "2" * 40 + " 100644",
            "--- a/old name.py\t",
            "+++ b/new name.py\t",
            "@@ -3,0 +4 @@ context",
            "+added",
            "@@ -7 +8,0 @@",
            "--- removed comment",
        ]
    )
    assert len(diffs) == 1
    assert (diffs[0].old_path, diffs[0].new_path) == ("old name.py", "new name.py")
    assert [(hunk.old_start, hunk.old_count, hunk.new_count) for hunk in diffs[0].hunks] == [
        (3, 0, 1),
        (7, 1, 0),
    ]
    assert diffs[0].hunks[1].removed == ["-- removed comment"]


def test_window_validation():
    with pytest.raises(ValueError):
        collect_rework(
            [],
            identify=lambda *_: None,
            classify=lambda _: None,
            aliases={},
            run_for=lambda *_: None,
            window_days=0,
        )


# --- output, privacy and options ----------------------------------------------------------


def _resolve(schema: dict[str, Any], node: dict[str, Any]) -> dict[str, Any]:
    while "$ref" in node:
        node = schema["$defs"][node["$ref"].rsplit("/", 1)[1]]
    return node


def _validate(schema: dict[str, Any], node: dict[str, Any], value: object, path: str) -> None:
    node = _resolve(schema, node)
    if "enum" in node:
        assert value in node["enum"], f"{path}: {value!r}"
    if "type" in node:
        kinds = node["type"] if isinstance(node["type"], list) else [node["type"]]
        checks = {
            "object": lambda item: isinstance(item, dict),
            "array": lambda item: isinstance(item, list),
            "string": lambda item: isinstance(item, str),
            "integer": lambda item: type(item) is int,
            "number": lambda item: type(item) in {int, float},
            "boolean": lambda item: isinstance(item, bool),
            "null": lambda item: item is None,
        }
        assert any(checks[kind](value) for kind in kinds), f"{path}: {value!r} not {kinds}"
    if isinstance(value, str) and "pattern" in node:
        assert re.search(node["pattern"], value), f"{path}: {value!r}"
    if type(value) in {int, float}:
        assert value >= node.get("minimum", value), path
        assert value <= node.get("maximum", value), path
    if isinstance(value, list) and "items" in node:
        for index, item in enumerate(value):
            _validate(schema, node["items"], item, f"{path}[{index}]")
    if isinstance(value, dict):
        for key in node.get("required", []):
            assert key in value, f"{path}: missing {key}"
        properties = node.get("properties", {})
        for key, item in value.items():
            if key in properties:
                _validate(schema, properties[key], item, f"{path}.{key}")
            elif node.get("additionalProperties", True) is False:
                raise AssertionError(f"{path}: unexpected {key}")
            elif isinstance(node.get("additionalProperties"), dict):
                _validate(schema, node["additionalProperties"], item, f"{path}.{key}")


def _validate_block(block: object) -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    _validate(schema, schema, block, "$")


def test_blocks_match_the_schema_and_the_schema_rejects_drift(origin, tmp_path):
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert schema["$schema"].endswith("2020-12/schema")
    assert schema["properties"]["contract_version"]["const"] == rework.REWORK_CONTRACT_VERSION
    assert schema["$defs"]["repository"]["properties"]["state"]["enum"] == list(rework._STATES)
    measured = _collect(origin).report["rework"]
    _validate_block(measured)
    _validate_block(_collect(_clone(origin, tmp_path / "p", "--filter=blob:none")).report["rework"])
    _validate_block(failed_rework(21, None, None, "Rework collection failed."))
    for broken in (
        {**measured, "author_email": "private@example.invalid"},
        {**measured, "status": "zero"},
        {**measured, "developers": [{**measured["developers"][0], "name": "Alice"}]},
    ):
        with pytest.raises(AssertionError):
            _validate_block(broken)


def test_output_is_deterministic(origin):
    def stable() -> str:
        block = _collect(origin).report["rework"]
        for repository in block["repositories"]:
            repository.pop("observed_until")
        return json.dumps(block, sort_keys=True)

    assert stable() == stable()


def test_scan_artifacts_carry_pseudonymous_rework_without_raw_identity(origin, tmp_path):
    output = tmp_path / "report"
    write_scan(
        origin,
        output,
        vulnerability_mode=None,
        include_package_licenses=False,
        developer_pseudonyms=True,
        rework_window_days=10,
    )
    result = json.loads((output / "results.json").read_text(encoding="utf-8"))
    block = result["developer_activity"]["rework"]
    assert block["window_days"] == 10
    assert {row["developer_id"] for row in block["developers"]} <= {
        row["id"] for row in result["developer_activity"]["developers"]
    }
    html = (output / "report.html").read_text(encoding="utf-8")
    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert 'id="developer-rework"' in html
    assert "Line rework" in markdown
    assert "working patterns, not individual performance" in markdown
    for artifact in output.rglob("*"):
        if artifact.is_file():
            text = artifact.read_text(encoding="utf-8", errors="replace")
            for private in ("Alice", "alice@example.invalid", "bob@example.invalid"):
                assert private not in text, (artifact.name, private)


def test_no_developer_tracking_and_minimal_omit_rework(origin, tmp_path):
    for flags in (["--no-developer-tracking"], ["--minimal"]):
        output = tmp_path / flags[0].strip("-")
        assert (
            main(
                [
                    "scan",
                    str(origin),
                    "--output",
                    str(output),
                    "--vulnerability-scan",
                    "disabled",
                    "--no-license-scan",
                    *flags,
                ]
            )
            == 0
        )
        result = json.loads((output / "results.json").read_text(encoding="utf-8"))
        assert result["developer_activity"] is None
        assert 'id="developer-rework"' not in (output / "report.html").read_text(encoding="utf-8")
    assert main(["scan", str(origin), "--rework-window-days", "0"]) == 2


def test_renderers_escape_and_explain(origin):
    block = _collect(origin).report["rework"]
    block["developers"][0]["label"] = "<script>alert(1)</script>"
    block["repositories"][0]["reason"] = "a | b <i>"
    html = render_rework_html(block, escape=lambda value: _html_escape(str(value)))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "working patterns, not individual performance" in html
    assert "not enough history" in html or "Not enough history" in html or "%" in html
    markdown = "\n".join(render_rework_markdown(block))
    assert "<script>" not in markdown
    assert "| Developer |" in markdown
    assert render_rework_html(None, escape=str) == ""
    assert render_rework_markdown(None) == []


def _html_escape(value: str) -> str:
    from html import escape

    return escape(value, quote=True)
