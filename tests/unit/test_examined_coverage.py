"""The "What was examined" table, partial-grade tags, clone notices and coverage wording."""

import copy
import json
import subprocess
from datetime import date

import pytest

from codespyglass.analyzers.secrets_crypto import unavailable_review
from codespyglass.clone_state import CloneState, clone_notices, detect_clone_states
from codespyglass.coverage_wording import reported_total, share_phrase, unchecked_text
from codespyglass.insights.brief import build_brief
from codespyglass.insights.brief_pipelines import pipeline_signals
from codespyglass.insights.examined import build_examined, tag_partial_grades
from codespyglass.insights.github_signals import _RunWindow, _span_note
from codespyglass.renderers.brief import render_brief
from codespyglass.renderers.markdown_brief import render_markdown_brief
from codespyglass.scan import write_scan


def _git(root, *args):
    subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=A", "-c", "user.email=a@example.invalid", *args],
        check=True, capture_output=True,
    )  # fmt: skip


@pytest.fixture
def repository(tmp_path):
    root = tmp_path / "origin"
    root.mkdir()
    _git(root, "init", "-q")
    for number in range(3):
        (root / f"m{number}.py").write_text(f"def f{number}():\n    return {number}\n")
        _git(root, "add", ".")
        _git(root, "commit", "-qm", f"change {number}")
    return root


def _scan(root, output, **options):
    write_scan(
        root, output, vulnerability_mode=None, include_package_licenses=False,
        analysis_profile="minimal", **options,
    )  # fmt: skip
    return json.loads((output / "results.json").read_text(encoding="utf-8"))["insights"]


def _by_id(insights):
    return {row["id"]: row for row in insights["examined"]["rows"]}


# --- the three wordings -----------------------------------------------------------------------


def test_share_wording_gives_the_real_time_used_against_the_share():
    assert share_phrase(91.2, 90, 130, 900) == (
        "this group's share of the time budget (used 91 of its 90 seconds; 130 of 900 seconds "
        "used overall, --hosted-max-seconds)"
    )


def test_more_runs_read_than_reported_names_the_estimate_and_the_cap():
    runs = [{"id": number} for number in range(4978)]
    read = _RunWindow(
        runs, runs, date(2026, 11, 27), 2500, [], "the run cap (5,000 runs, --hosted-max-runs)", True
    )  # fmt: skip
    note = _span_note(read, date(2026, 12, 17), 21)
    assert "4,978 of the 2,500" not in note and "of the 2,500 GitHub reported" not in note
    assert "GitHub's own total of 2,500 is an estimate, lower than the 4,978 actually read" in note
    assert "stopped by the run cap (5,000 runs, --hosted-max-runs)" in note
    assert reported_total(296, 500, "GitHub") == " of the 500 GitHub reported"
    assert reported_total(296, None, "GitHub") == ""


def test_incomplete_lookup_is_not_no_runs():
    assert unchecked_text(0) == ""
    assert "not counted as quiet" in unchecked_text(3)

    def row(path, ran, unchecked):
        facts = {"definitions": 2, "enabled": 2, "ran_recently": ran, "never_ran": 0,
                 "unchecked": unchecked}  # fmt: skip
        return {
            "path": path, "provider": "github", "local": {"source_files": 1},
            "pipeline_evidence": {"status": "completed", "pipelines": facts},
        }  # fmt: skip

    unknown = row("unknown", 0, 2)
    # Unknown alone, or beside a repository that runs, supports no claim about every repository.
    for rows in ([unknown], [row("runs", 1, 0), unknown]):
        titles = [s.title for s in pipeline_signals({"github": {}, "repositories": rows})]
        assert not any("every repository with code" in title for title in titles)
    # Beside a really quiet repository, only the quiet one is judged and named.
    signals = pipeline_signals({"github": {}, "repositories": [row("quiet", 0, 0), unknown]})
    signal = next(s for s in signals if "do not run for every repository" in s.title)
    assert [example["path"] for example in signal.examples] == ["quiet"]
    assert "0 of 1 scanned" in signal.detail and "last-run lookup was incomplete" in signal.detail


# --- rows and tags ----------------------------------------------------------------------------

LIMITED = {
    "tool_id": "gitleaks", "label": "Gitleaks", "status": "partial", "matched_files": 10,
    "scanned_files": 4, "excluded_binary_files": 0, "omitted_files": 6,
    "omitted_by_limit": {"files": 6, "file_bytes": 0, "snapshot_bytes": 0},
    "reason": "Snapshot limits omitted 6 of 10 eligible files.", "findings": [], "metrics": [],
    "limitations": [],
}  # fmt: skip


def test_file_limit_shows_a_row_and_tags_the_affected_grade(repository, tmp_path, monkeypatch):
    from codespyglass import optional_tools

    monkeypatch.setattr(
        optional_tools, "run_optional_tools", lambda *_a, **_k: [copy.deepcopy(LIMITED)]
    )
    output = tmp_path / "out"
    insights = _scan(repository, output, external_tools=("gitleaks",), tool_max_files=4)
    row = _by_id(insights)["tool-gitleaks"]
    assert (row["examined"], row["total"], row["status"]) == (4, 10, "partial")
    assert row["widen"] == "Raise --tool-max-files."
    areas = {area["id"]: area for area in insights["brief"]["areas"]}
    assert areas["security"]["grade"] is not None
    assert "tool-gitleaks" in areas["security"]["partial_rows"]
    assert "tool-gitleaks" not in areas["code"]["partial_rows"]
    page = (output / "report.html").read_text(encoding="utf-8")
    first = areas["security"]["partial_rows"][0]
    assert f'class="tag-partial" href="#examined-{first}"' in page
    assert f'<tr id="examined-{first}">' in page and '<tr id="examined-tool-gitleaks">' in page
    assert "4 / 10 files" in page
    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert "### What was examined" in markdown and "([partial](#what-was-examined))" in markdown


def test_low_graph_cap_names_the_option_that_widens_it(repository, tmp_path):
    row = _by_id(_scan(repository, tmp_path / "out", graph_max_nodes=1))["code-map"]
    assert row["examined"] < row["total"] and "2 past the file cap" in row["skipped"]
    assert row["widen"] == "Raise --graph-max-nodes."


def test_examined_is_never_above_the_total_and_ungraded_areas_are_not_tagged():
    window = {"runs_read": 4978, "runs_total": 2500}
    reason = "Stopped by the run cap (5,000 runs, --hosted-max-runs)."
    group = {"status": "partial", "title": "Workflow liveness", "reason": reason, "window": window}
    hosted = {"github": {"repositories": [{"groups": {"pipelines": group}}]}}
    examined = build_examined({}, {"hosted": hosted})
    row = examined["rows"][0]
    assert row["examined"] == 4978 and row["total"] is None
    assert "2,500 is an estimate" in row["skipped"]
    assert row["widen"] == "Raise --hosted-max-runs."
    brief = build_brief([])
    tag_partial_grades(brief, examined)
    assert all(area["grade"] or not area["partial_rows"] for area in brief["areas"])


def test_untrusted_text_is_escaped():
    run = LIMITED | {"label": "<b>x|y</b>"}
    examined = build_examined({"external_tool_runs": [run]}, {})
    insights = {"brief": build_brief([]), "examined": examined}
    assert "<b>x|y" not in render_brief(insights)
    assert "<b>x|y" not in "\n".join(render_markdown_brief(insights))


# --- clones -----------------------------------------------------------------------------------


def test_shallow_clone_prints_the_notice_up_front(repository, tmp_path, capsys):
    clone = tmp_path / "shallow"
    _git(tmp_path, "clone", "-q", "--depth", "1", repository.as_uri(), str(clone))
    assert detect_clone_states(clone, ["."]) == [CloneState(".", shallow=True)]
    output = tmp_path / "out"
    insights = _scan(clone, output)
    notice = insights["examined"]["clone_notices"][0]
    assert notice.startswith("This repository is a shallow clone: older commits are missing.")
    assert f"codespyglass: {notice}" in capsys.readouterr().err
    page = (output / "report.html").read_text(encoding="utf-8")
    assert page.index('class="clone-notice"') < page.index('class="brief-hero"')
    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert markdown.index("shallow clone") < markdown.index("Overall grade")
    row = _by_id(insights)["history"]
    assert row["status"] == "partial" and row["total"] is None
    assert "--unshallow" in row["widen"]
    assert '<td class="count">1 commits (total not known)</td>' in page


def test_advisory_lookup_that_was_not_enabled_names_the_option():
    status = {"name": "vulnerability_lookup", "status": "skipped",
              "message": "Vulnerability scanning was not enabled."}  # fmt: skip
    row = build_examined({"dependencies": [{}, {}], "analyzers": [status]}, {})["rows"][0]
    assert (row["examined"], row["total"], row["status"]) == (0, 2, "partial")
    assert row["widen"] == "Scan with --vulnerability-scan online."


def test_full_clone_has_no_notice_and_partial_clone_is_named(repository, tmp_path):
    assert detect_clone_states(repository, ["."]) == []
    assert detect_clone_states(tmp_path, ["missing"]) == []
    _git(repository, "config", "remote.origin.promisor", "true")
    states = detect_clone_states(repository, ["."])
    assert states == [CloneState(".", partial=True)]
    assert "Lines changed, commit size" in clone_notices(states)[0]
    many = clone_notices([CloneState(f"r{n}", shallow=True) for n in range(5)])
    assert many[0].startswith("5 repositories are shallow clones (r0, r1, r2 and 2 more)")


# --- rows never claim more, or less, than was read ---------------------------------------------


def _only(payload, insights=None):
    (row,) = build_examined(payload, insights or {})["rows"]
    return row


def test_call_cap_inside_the_last_file_is_partial(tmp_path):
    root = tmp_path / "one"
    root.mkdir()
    (root / "a.py").write_text("def f():\n" + "    print(1)\n" * 50)
    row = _by_id(_scan(root, tmp_path / "out", graph_max_call_sites=5))["code-map"]
    assert row["status"] == "partial" and "1 read, but some calls left out" in row["skipped"]
    assert row["widen"] == "Raise --graph-max-call-sites."


def test_tool_with_nothing_to_check_is_not_partial():
    run = {"tool_id": "ruff", "label": "Ruff", "status": "skipped", "matched_files": 0}
    row = _only({"external_tool_runs": [run]})
    assert (row["examined"], row["total"], row["status"]) == (0, 0, "complete")
    binary = run | {"matched_files": 1, "excluded_binary_files": 1}
    assert _only({"external_tool_runs": [binary]})["status"] == "complete"
    missing = _only({"external_tool_runs": [run | {"matched_files": None}]})
    assert (missing["total"], missing["status"]) == (None, "partial")


def test_commits_without_changed_files_are_explained():
    history = {"state": "completed", "commits_scanned": 2, "commits_available": 3}
    row = _only({"secrets_crypto_review": {"secrets": {"history": history}}})
    assert (row["examined"], row["total"], row["status"]) == (2, 3, "complete")
    assert row["skipped"] == "1 without added or changed files, so nothing to check"


def test_unread_history_and_run_windows_are_unknown_not_zero():
    unread = {"status": "partial", "commits": None, "reason": "Git timed out."}
    row = _only({"repository_activity": {"repositories": [unread]}})
    assert row["examined"] is None and row["skipped"] == "Git timed out."
    group = {"status": "partial", "reason": "Stopped.", "window": {"runs_read": 0}}
    hosted = {"github": {"repositories": [{"groups": {"pipelines": group}}]}}
    assert _only({}, {"hosted": hosted})["examined"] is None


def test_failed_secret_review_keeps_a_partial_security_row():
    section = unavailable_review("partial", "Analyzer failed.").section
    row = _only({"secrets_crypto_review": section})
    assert row["status"] == "partial" and row["areas"] == ["security"]
    assert row["skipped"] == "Analyzer failed."
    skipped = unavailable_review("skipped", "Not requested for this scan.").section
    assert build_examined({"secrets_crypto_review": skipped}, {})["rows"] == []


def test_completed_lookup_does_not_claim_unpinned_packages():
    status = {"name": "vulnerability_lookup", "status": "completed"}
    pinned = {"version_kind": "resolved"}
    ranged = {"version_kind": "declared", "ecosystem": "PyPI", "version": ">=1"}
    exact = ranged | {"version": "==2.31.0"}
    nuget = exact | {"ecosystem": "NuGet", "version": "13.0.3"}
    whole = _only({"dependencies": [pinned, exact, nuget], "analyzers": [status]})
    assert (whole["examined"], whole["total"], whole["skipped"]) == (3, 3, None)
    assert _only({"dependencies": [pinned], "analyzers": [status]})["examined"] == 1
    row = _only({"dependencies": [pinned, ranged], "analyzers": [status]})
    assert row["examined"] is None and "1 without one exact version" in row["skipped"]


def test_clone_detection_ignores_an_inherited_git_directory(repository, tmp_path, monkeypatch):
    clone = tmp_path / "shallow"
    _git(tmp_path, "clone", "-q", "--depth", "1", repository.as_uri(), str(clone))
    monkeypatch.setenv("GIT_DIR", str(repository / ".git"))
    assert detect_clone_states(clone, ["."]) == [CloneState(".", shallow=True)]
