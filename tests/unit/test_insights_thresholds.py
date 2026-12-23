import json
import re
from datetime import UTC, datetime
from html.parser import HTMLParser

import pytest

from codespyglass.cli import main
from codespyglass.insights.brief import build_brief
from codespyglass.insights.enrich import InsightOptions, build_insights
from codespyglass.insights.hosted import summarize_issues, summarize_pull_requests
from codespyglass.insights.thresholds import (
    ThresholdsError,
    catalog,
    default_thresholds,
    load_thresholds,
    merge_overrides,
)
from codespyglass.renderers.brief import render_brief, render_thresholds
from codespyglass.renderers.markdown_brief import render_markdown_brief

SECRET = "sk-live-DO-NOT-ECHO"


def _criteria(best="Every check passed."):
    return [{"level": level, "criterion": f"Level {level}"} for level in range(1, 5)] + [
        {"level": 5, "criterion": best}
    ]


def _priority(metric_id, level, title, best="Every check passed."):
    return {"metric_id": metric_id, "level": level, "kind": "product", "title": title,
            "summary": f"{title} summary", "action": "Fix it", "examples": [],
            "criteria": _criteria(best)}  # fmt: skip


PRIORITIES = [
    _priority("documentation.entry_points", 5, "Docs"),
    _priority("maintainability.branching", 1, "Complicated functions", "Scores are 5 or lower."),
    _priority("dependencies.known_advisories", None, "Known vulnerabilities", "No advisories."),
]
HOSTED = {
    "repositories": [
        {
            "pull_requests": {
                "total": 20,
                "cycle_time_hours": {"count": 20, "median": 3.0, "p90": 30.0},
                "independent_review_share": 0.05,
                "self_merged_without_review_share": 0.9,
                "over_1000_lines_share": 0.4,
                "merged_size_lines": {"median": 800},
            },
            "issues": {"total": 0},
        }
    ]
}


def _write(tmp_path, content, name="thresholds.json"):
    path = tmp_path / name
    path.write_text(content if isinstance(content, str) else json.dumps(content), "utf-8")
    return path


def test_defaults_match_the_previous_hard_coded_values_and_are_unmodified():
    t = load_thresholds(None)
    expected = {
        "review.independent_share_low": 0.2,
        "review.independent_share_consistent": 0.6,
        "review.independent_share_best": 0.9,
        "pull_requests.large_lines": 1000,
        "issues.stale_days": 90,
        "branches.long_tail_p90_days": 21,
        "branches.stale_days": 90,
        "commits.large_lines": 500,
        "history.recent_days": 365,
        "team.inactive_days": 180,
        "hotspots.min_recent_commits": 4,
        "hotspots.min_decision_score": 15,
        "knowledge.single_author_share": 0.8,
        "grade.overall_max_above_weakest": 2,
        "cadence.workday_start_hour": 7,
        "cadence.workday_end_hour": 20,
    }
    assert {key: t.number(key) for key in expected} == expected
    report = t.report()
    assert report["overrides_applied"] is False
    assert len(report["thresholds"]) == len(catalog()) >= 50
    assert not any(row["modified"] for row in report["thresholds"])
    assert all(row["unit"] and row["description"] and row["drives"] for row in report["thresholds"])
    assert len({row["id"] for row in report["thresholds"]}) == len(report["thresholds"])
    assert build_brief(PRIORITIES, hosted=HOSTED) == build_brief(
        PRIORITIES, hosted=HOSTED, thresholds=default_thresholds()
    )


def test_an_override_changes_signals_and_quoted_values_and_is_flagged(tmp_path):
    t = load_thresholds(
        _write(tmp_path, {"review.independent_share_low": 0.01, "pull_requests.large_lines": 2000})
    )
    default = build_brief(PRIORITIES, hosted=HOSTED)
    changed = build_brief(PRIORITIES, hosted=HOSTED, thresholds=t)

    default_risks = [risk["title"] for risk in default["risks"]]
    changed_titles = [action["title"] for action in changed["actions"]]
    assert "Changes merge without independent review" in default_risks
    assert "Make review the default for every change" in changed_titles
    assert "Require an approving review before merge" not in changed_titles
    assert "more than 2,000 lines" in json.dumps(changed)
    assert "more than 1,000 lines" not in json.dumps(changed)
    tiles = {tile["id"]: tile for tile in changed["shop_profile"]}
    assert tiles["pr-review"]["tone"] == "warn"

    report = t.report()
    rows = {row["id"]: row for row in report["thresholds"]}
    assert report["overrides_applied"] is True
    assert rows["review.independent_share_low"] == {
        **rows["review.independent_share_low"],
        "value": 0.01,
        "default": 0.2,
        "modified": True,
    }
    assert rows["pull_requests.large_lines"]["value"] == 2000
    assert rows["pull_requests.large_lines"]["default"] == 1000
    assert rows["tests.share_best"]["modified"] is False


def test_overrides_reach_git_and_hosted_collection():
    now = datetime(2026, 1, 1, tzinfo=UTC)
    nodes = [
        {"createdAt": "2025-12-01T00:00:00+00:00", "mergedAt": "2025-12-02T00:00:00+00:00",
         "additions": 1200, "deletions": 0, "author": {"login": "a"}},
    ]  # fmt: skip
    assert summarize_pull_requests(nodes, now)["over_1000_lines_share"] == 1.0
    raised = merge_overrides({"pull_requests.large_lines": 5000})
    assert summarize_pull_requests(nodes, now, raised)["over_1000_lines_share"] == 0.0

    issues = [{"createdAt": "2025-11-01T00:00:00+00:00", "updatedAt": "2025-11-20T00:00:00+00:00"}]
    assert summarize_issues(issues, now)["open_stale_share"] == 0.0
    shorter = merge_overrides({"issues.stale_days": 30})
    summary = summarize_issues(issues, now, shorter)
    assert summary["open_stale_share"] == 1.0
    assert "more than 30 days" in summary["basis"]


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (f"not json {SECRET}", "not valid UTF-8 JSON"),
        (json.dumps([SECRET]), "JSON object"),
        (json.dumps({SECRET: 1}), "unknown threshold id (an entry)"),
        (json.dumps({"review.no_such_value": 1}), "unknown threshold id ('review.no_such_value')"),
        (json.dumps({"review.independent_share_best": SECRET}), "must be a number"),
        (json.dumps({"review.independent_share_best": True}), "must be a number"),
        (json.dumps({"pull_requests.large_lines": 1000.5}), "whole number"),
        ('{"review.independent_share_best": NaN}', "not valid UTF-8 JSON"),
        ('{"review.independent_share_best": 1e999}', "finite"),
        (json.dumps({"review.independent_share_best": 1.5}), "between 0 and 1"),
        (json.dumps({"pull_requests.large_lines": 10**400}), "between 1 and"),
        (json.dumps({"review.independent_share_low": 0.95}), "at or below"),
        (json.dumps({"cadence.workday_start_hour": 20}), "must be below"),
        ("{" + " " * (70 * 1024) + "}", "larger than 64 KiB"),
    ],
)
def test_malformed_override_files_are_rejected_without_echoing_contents(tmp_path, content, message):
    with pytest.raises(ThresholdsError) as error:
        load_thresholds(_write(tmp_path, content))
    assert message in str(error.value)
    assert SECRET not in str(error.value)


def test_unreadable_override_file_is_rejected(tmp_path):
    with pytest.raises(ThresholdsError, match="could not be read"):
        load_thresholds(tmp_path / "missing.json")


def test_cli_rejects_a_bad_thresholds_file_before_writing_artifacts(tmp_path, capsys):
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("value = 1\n", encoding="utf-8")
    output = tmp_path / "output"
    bad = _write(tmp_path, {"no.such": SECRET})

    code = main(["scan", str(project), "--output", str(output), "--minimal",
                 "--thresholds", str(bad)])  # fmt: skip

    error = capsys.readouterr().err
    assert code == 2
    assert "--thresholds" in error and "unknown threshold id" in error
    assert SECRET not in error
    assert not output.exists()


def test_path_to_a_is_listed_for_sub_a_areas_and_absent_for_a_areas():
    brief = build_brief(PRIORITIES, hosted=HOSTED)
    areas = {area["id"]: area for area in brief["areas"]}

    assert areas["docs"]["grade"] == "A" and areas["docs"]["to_reach_a"] is None
    code = areas["code"]["to_reach_a"]
    assert code["status"] == "graded" and code["measure"] is None
    assert code["steps"][0]["target"] == "Scores are 5 or lower."
    assert code["steps"][0]["grade"] == "F"
    delivery = areas["delivery"]["to_reach_a"]
    assert {step["target"] for step in delivery["steps"]} >= {
        "At least 90% of merged pull requests have a review from someone other than the author.",
        "No more than 25% of merged pull requests change more than 1,000 lines.",
    }
    dependencies = areas["dependencies"]["to_reach_a"]
    assert areas["dependencies"]["grade"] is None
    assert dependencies["status"] == "not_measured" and dependencies["measure"]
    assert dependencies["steps"] == [
        {"title": "Known vulnerabilities", "current": "Known vulnerabilities summary",
         "level": None, "grade": None, "basis": "unavailable", "target": "No advisories.",
         "anchor": None}
    ]  # fmt: skip
    assert areas["security"]["to_reach_a"]["status"] == "not_measured"

    overall = brief["overall"]["to_reach_a"]
    assert brief["overall"]["grade"] != "A"
    assert "no graded area below C" in overall["summary"]
    assert [row["id"] for row in overall["raise"]][:1] == ["code"]
    assert overall["raise"][0]["blocking"] is True
    assert "Dependencies" in overall["unmeasured_areas"]

    all_good = build_brief([_priority("documentation.entry_points", 5, "Docs")])
    assert all_good["overall"]["grade"] == "A"
    assert all_good["overall"]["to_reach_a"] is None


def test_path_to_a_targets_follow_configured_thresholds():
    t = merge_overrides({"review.independent_share_best": 0.8})
    brief = build_brief(PRIORITIES, hosted=HOSTED, thresholds=t)
    delivery = next(area for area in brief["areas"] if area["id"] == "delivery")
    assert any(
        step["target"].startswith("At least 80% of merged pull requests")
        for step in delivery["to_reach_a"]["steps"]
    )


def test_scorecard_and_thresholds_render_collapsed_and_escaped(tmp_path):
    hostile = "<script>alert(1)</script>"
    brief = build_brief(
        [_priority("security.secret_files", 2, hostile, best=f"{hostile} best")], hosted=HOSTED
    )
    t = merge_overrides({"review.independent_share_best": 0.8})
    report = t.report()
    report["thresholds"][0]["description"] = hostile
    insights = {"brief": brief, "thresholds": report}

    rendered = render_brief(insights)
    closing = render_thresholds(insights)

    assert "<script>alert" not in rendered + closing
    assert "&lt;script&gt;alert(1)&lt;/script&gt; best" in rendered
    assert '<span class="lbl-closed">Click for details</span>' in rendered
    assert "To reach A</span>" not in rendered
    assert "<details open" not in rendered
    assert "To reach A overall" in rendered
    assert "Measure first:" in rendered
    assert "<code>review.independent_share_best</code>: 80% (default 90%)" in closing
    assert "class=modified" in closing and "not industry benchmarks" in closing
    assert "--thresholds FILE" in closing
    HTMLParser().feed(rendered + closing)
    assert render_thresholds({}) == ""


def test_scorecard_tiles_center_grade_and_swap_toggle_label():
    from codespyglass.renderers.brief import BRIEF_STYLE

    brief = build_brief(PRIORITIES, hosted=HOSTED)
    rendered = render_brief({"brief": brief})
    for area in brief["areas"]:
        title = area["title"].replace("&", "&amp;")
        if area["id"] in ("code", "dependencies"):
            assert f'aria-label="{title}:' not in rendered
            continue
        assert re.search(
            rf'<span class="score-letter [^"]*" role="img" aria-label="{re.escape(title)}: '
            r'(grade [A-F]|not graded)">',
            rendered,
        )
    # the toggle label sits in a summary of its own, below the row, not inside the text column
    assert re.search(
        r'<details><summary><span class="score-row"><span class="score-letter.*?</span>'
        r'<span class="score-text">.*?</span></span><span class="score-more">'
        r'<span><span class="lbl-closed">Click for details</span>'
        r'<span class="lbl-open">Collapse section</span></span></span></summary>'
        r'<div class="to-reach-a">',
        rendered,
        re.DOTALL,
    )
    if '<details class="to-a-overall">' in rendered:
        assert (
            '<span class="lbl-closed">To reach A overall</span>'
            '<span class="lbl-open">Collapse section</span>'
        ) in rendered
    assert ".brief details[open]>summary .lbl-closed{display:none}" in BRIEF_STYLE
    assert ".brief summary .lbl-open" in BRIEF_STYLE
    assert ".scorecard summary{display:flex;flex-direction:column" in BRIEF_STYLE
    assert "font-size:.7rem" in BRIEF_STYLE.split(".scorecard .score-more")[1].split("}")[0]
    assert ".scorecard summary:focus-visible" in BRIEF_STYLE
    HTMLParser().feed(rendered)


def _tiles(scorecard):
    return re.split(
        r'<li(?: class="tile-nograde")?>(?=<details>|<div class="score-row-wrap">)', scorecard
    )[1:]


ALL_AREAS = [
    _priority("security.secret_files", 2, "Secrets"),
    _priority("testing.coverage", 2, "Tests"),
    _priority("maintainability.branching", 2, "Complicated functions"),
    _priority("dependencies.known_advisories", 2, "Known vulnerabilities"),
    _priority("documentation.entry_points", 2, "Docs"),
]


def test_code_health_and_dependencies_tiles_list_last_without_grades():
    brief = build_brief(ALL_AREAS, hosted=HOSTED)
    ids = [area["id"] for area in brief["areas"]]
    assert ids[-2:] == ["code", "dependencies"]
    assert len(ids) == 8
    by_id = {area["id"]: area for area in brief["areas"]}
    for key in ("code", "dependencies"):
        assert by_id[key]["show_grade"] is False and by_id[key]["grade"]  # still graded
        assert "overall grade" in by_id[key]["grade_note"]
    assert all(by_id[key]["show_grade"] for key in ids[:-2])

    rendered = render_brief({"brief": brief})
    scorecard = rendered.split('class="scorecard"')[1].split("</ol>")[0]
    tiles = _tiles(scorecard)
    assert len(tiles) == 8
    titles = [re.search(r"<strong>(.*?)</strong>", tile).group(1) for tile in tiles]
    assert titles[-2:] == ["Code health", "Dependencies"]
    for tile in tiles[-2:]:
        assert "score-letter" not in tile and 'role="img"' not in tile
        assert "still count toward the overall grade" in tile
    for tile in tiles[:-2]:
        assert "score-letter" in tile


def test_every_expandable_tile_says_click_for_details_and_expands_as_best_practices():
    brief = build_brief(ALL_AREAS, hosted=HOSTED)
    rendered = render_brief({"brief": brief})
    scorecard = rendered.split('class="scorecard"')[1].split("</ol>")[0]
    tiles = _tiles(scorecard)
    expandable = [tile for tile in tiles if "<details>" in tile]
    assert len(expandable) == len([a for a in brief["areas"] if a["to_reach_a"]]) >= 6
    for tile in expandable:
        # real text inside the focusable, native summary toggle
        assert re.search(r"<summary>.*Click for details.*</summary>", tile, re.DOTALL)
        assert "To reach A" not in tile and "A-level" not in tile
        assert "<p><strong>Best practices</strong></p>" in tile
        assert "Best practices: " in tile or "<li>" not in tile
    # no grade tag on the steps of the ungraded tiles
    for tile in tiles[-2:]:
        assert "Now " not in tile.split("<details>")[1].replace("Now: ", "")


def test_insights_and_report_carry_effective_thresholds(tmp_path):
    from codespyglass.scan import write_scan

    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("value = 1\n", encoding="utf-8")
    output = tmp_path / "output"
    options = InsightOptions(
        delivery=False, thresholds=merge_overrides({"hotspots.min_decision_score": 30})
    )
    write_scan(project, output, vulnerability_mode=None, include_package_licenses=False,
               analysis_profile="minimal", insight_options=options)  # fmt: skip

    results = json.loads((output / "results.json").read_text(encoding="utf-8"))
    report = (output / "report.html").read_text(encoding="utf-8")
    block = results["insights"]["thresholds"]
    rows = {row["id"]: row for row in block["thresholds"]}
    assert block["overrides_applied"] is True and block["version"] == "1"
    assert rows["hotspots.min_decision_score"]["modified"] is True
    assert set(rows["hotspots.min_decision_score"]) == {
        "id", "value", "default", "modified", "unit", "description", "drives"
    }  # fmt: skip
    assert "Thresholds used in this report" in report
    assert "hotspots.min_decision_score</code>: 30 decision score (default 15" in report

    defaults = build_insights(project, {"files": []}, [], InsightOptions(delivery=False))
    assert defaults["thresholds"]["overrides_applied"] is False


CREDITED_SECURITY = [
    _priority("security.exposed_secrets", 3, "Secrets in code and history"),
    _priority("security.cryptography", 4, "Cryptography at risk"),
    _priority("security.source_patterns", 4, "Risky source patterns"),
    _priority("security.secret_files", 5, "Secret-like files"),
]


def test_credited_area_says_it_is_above_its_worst_signal_everywhere_it_is_shown():
    brief = build_brief(CREDITED_SECURITY, hosted=HOSTED)
    security = next(area for area in brief["areas"] if area["id"] == "security")
    assert security["grade"] == "B" and security["headline"] == "Secrets in code and history"
    assert security["credit"] == {"worst_grade": "C", "healthy_signals": 3, "graded_signals": 4}
    note = "One step above its worst signal (C): 3 of 4 graded signals are B or better."
    assert security["credit_note"] == note
    basis = brief["overall"]["basis"]
    assert "raised one step (up to A) when it has at least 3 graded signals" in basis
    assert "at least 60% of them are B or better" in basis

    markdown = "\n".join(render_markdown_brief({"brief": brief}, {}))
    md_note = note.replace("(C)", "\\(C\\)")
    assert f"| Security | B | Secrets in code and history — {md_note} |" in markdown
    assert f"#### Security (now B)\n\n{md_note}" in markdown
    assert "raised one step \\(up to A\\)" in markdown
    assert f'<span class="score-limit">{note}</span>' in render_brief({"brief": brief})


def test_uncredited_area_has_no_credit_note_and_basis_follows_thresholds(tmp_path):
    signals = [*CREDITED_SECURITY[:1], _priority("security.cryptography", 2, "Cryptography")]
    security = next(
        a for a in build_brief(signals, hosted=HOSTED)["areas"] if a["id"] == "security"
    )
    assert security["grade"] == "D" and "credit" not in security and "credit_note" not in security
    markdown = "\n".join(render_markdown_brief({"brief": build_brief(signals, hosted=HOSTED)}, {}))
    assert "One step above" not in markdown

    path = _write(
        tmp_path, json.dumps({"grade.credit_min_signals": 1, "grade.credit_healthy_share": 0.475})
    )
    brief = build_brief(CREDITED_SECURITY[:2], hosted=HOSTED, thresholds=load_thresholds(path))
    assert "at least 1 graded signal and at least 47.5% of them" in brief["overall"]["basis"]
    security = next(a for a in brief["areas"] if a["id"] == "security")
    assert security["grade"] == "B" and security["credit"]["healthy_signals"] == 1


def test_credit_note_is_absent_for_a_grade_areas_and_hidden_grade_tiles():
    healthy = [_priority(f"security.{key}", 5, key) for key in ("a", "b", "c")]
    security = next(
        a for a in build_brief(healthy, hosted=HOSTED)["areas"] if a["id"] == "security"
    )
    assert security["grade"] == "A" and "credit_note" not in security

    brief = build_brief(CREDITED_SECURITY, hosted=HOSTED)
    for area in brief["areas"]:
        if area["id"] == "security":
            area["show_grade"] = False  # as for the ungraded-tile areas
    assert next(a for a in brief["areas"] if a["id"] == "security")["credit_note"]
    assert "One step above" not in "\n".join(render_markdown_brief({"brief": brief}, {}))
    assert "One step above" not in render_brief({"brief": brief})
