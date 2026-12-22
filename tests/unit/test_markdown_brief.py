"""report.md opens with the executive brief, from the same data as report.html (#30)."""

from test_insights_brief import HOSTED, PRIORITIES

from codespyglass.insights.brief import build_brief
from codespyglass.priorities import PriorityAssessment, PriorityCriterion
from codespyglass.renderers.markdown import render_report
from codespyglass.renderers.markdown_brief import MAX_EXAMPLES, render_markdown_brief
from codespyglass.renderers.priority_dashboard import priority_anchor


def _insights(brief, **extra):
    return {"brief": brief, "hosted": {"status": "not_requested"}, **extra}


def test_report_md_starts_with_every_area_and_action_of_the_brief():
    brief = build_brief(PRIORITIES, hosted=HOSTED)
    report = render_report("sample", [], insights=_insights(brief))

    header_end = report.index("## Executive brief")
    assert report.index("evidence.html") < header_end < report.index("## 1. Composition")
    overall = brief["overall"]
    assert f"**Overall grade: {overall['grade']}** — {overall['label']}" in report
    assert "| Area | Grade | Headline |" in report
    for area in brief["areas"]:
        assert f"| {area['title'].replace('&', '&amp;')} |" in report
    for action in brief["actions"]:
        assert f"**{action['title']}**" in report
    assert "### What is good" in report and "### Biggest risks" in report
    assert "### Fix in this order" in report and "### Best practices" in report
    for area in brief["areas"]:
        if area["to_reach_a"]:
            for step in area["to_reach_a"]["steps"]:
                assert step["title"].split()[0] in report
    assert "  - Now: " in report and "  - Best practices: " in report
    assert "A-level" not in report and "### To reach A\n" not in report
    # Unmeasured areas are called out, and hosted evidence that was not collected is listed.
    assert "**Not graded (not enough evidence):**" in report
    assert "Pull requests and issues were not requested" in report
    assert "Known vulnerabilities: Known vulnerabilities summary" in report


def test_action_evidence_links_point_at_report_md_anchors_or_report_html():
    brief = {
        "overall": {"grade": "C", "label": "Needs work", "areas_graded": 1, "areas_total": 8},
        "areas": [],
        "actions": [
            {"rank": 1, "title": "Local", "why": "w", "how": "h", "level": 1, "area": "code",
             "anchor": priority_anchor("maintainability.branching"),
             "examples": [{"path": f"f{i}.py", "line": i, "detail": "d"} for i in range(1, 9)]},
            {"rank": 2, "title": "Hosted", "why": "w", "how": "h", "level": 2, "area": "delivery",
             "anchor": "shop-profile", "evidence_url": "evidence.html#responsible"},
        ],
    }  # fmt: skip
    lines = render_markdown_brief(
        _insights(brief), {priority_anchor("maintainability.branching"): "priority-abc"}
    )
    text = "\n".join(lines)

    assert "[See the evidence](#priority-abc)" in text
    assert "[See the evidence](report.html#shop-profile)" in text
    assert "(evidence.html#responsible)" in text
    assert text.count(".py:") == MAX_EXAMPLES
    assert f"and {8 - MAX_EXAMPLES} more in report.html" in text


def test_report_md_brief_links_resolve_to_its_own_metric_sections():
    assessment = PriorityAssessment(
        metric_id="maintainability.branching",
        title="Complicated functions",
        level=1,
        summary="s",
        action="Split functions",
        coverage="c",
        confidence="high",
        next_target="",
        target_level=None,
        evidence_refs=[],
        criteria=[PriorityCriterion(level, f"criterion {level}") for level in range(1, 6)],
    )
    brief = build_brief(
        [{"metric_id": "maintainability.branching", "level": 1, "kind": "product",
          "title": "Complicated functions", "summary": "s", "action": "Split functions"}]
    )  # fmt: skip
    report = render_report(
        "sample", [], priority_assessments=[assessment], insights=_insights(brief)
    )

    target = report.split("[See the evidence](#", 1)[1].split(")", 1)[0]
    assert f'<a id="{target}"></a>' in report


def test_project_strings_in_the_brief_are_markdown_escaped():
    brief = build_brief(
        [
            {"metric_id": "security.secret_files", "level": 2, "kind": "product",
             "title": "a|b *bold* <script>x</script>", "summary": "s|t",
             "action": "Rotate", "examples": [{"path": "p`|.py", "line": 1, "detail": "<b>"}]},
        ]
    )  # fmt: skip
    text = "\n".join(render_markdown_brief(_insights(brief)))

    assert "<script>" not in text and "<b>" not in text
    assert "a\\|b \\*bold\\* &lt;script&gt;x&lt;/script&gt;" in text
    assert "s\\|t" in text
    assert "``p`|.py:1``" in text
    for row in text.splitlines():
        if row.startswith("| Security |"):
            assert row.count(" | ") == 2  # an escaped pipe never splits a cell


def test_report_md_says_when_the_brief_is_unavailable():
    failed = render_report(
        "sample", [], insights={"status": "failed", "reason": "Insight generation failed (X)."}
    )
    missing = render_report("sample", [])

    for report in (failed, missing):
        section = report.split("## Executive brief", 1)[1].split("## 1. Composition", 1)[0]
        assert "The executive brief is unavailable for this scan" in section
    assert "Insight generation failed \\(X\\)." in failed
    assert "Insights were not generated for this report." in missing


def test_ai_narrative_is_labelled_in_report_md():
    brief = build_brief(PRIORITIES)
    text = "\n".join(
        render_markdown_brief(
            _insights(brief, llm={"status": "completed",
                                  "narrative": {"headline": "Head", "summary": "Sum"}})
        )
    )  # fmt: skip

    assert "— Head" in text and "Sum (AI-written)" in text
    assert "AI review was not requested" not in text


def test_scanned_report_md_carries_the_same_brief_as_results_json(tmp_path):
    import json

    from codespyglass.scan import write_scan

    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("value = 1\n", encoding="utf-8")
    output = tmp_path / "output"
    write_scan(project, output, vulnerability_mode=None, include_package_licenses=False,
               analysis_profile="minimal")  # fmt: skip
    report = (output / "report.md").read_text(encoding="utf-8")
    brief = json.loads((output / "results.json").read_text(encoding="utf-8"))["insights"]["brief"]

    assert report.index("## Executive brief") < report.index("## 1. Composition")
    for area in brief["areas"]:
        assert area["title"].replace("&", "&amp;") in report
    for action in brief["actions"]:
        assert action["title"] in report


def test_report_md_shows_no_grade_for_code_health_and_dependencies_and_lists_them_last():
    brief = build_brief(PRIORITIES, hosted=HOSTED)
    report = render_report("sample", [], insights=_insights(brief))
    rows = [line for line in report.splitlines() if line.startswith("| ") and line.endswith(" |")]
    by_title = {row.split("|")[1].strip(): row.split("|")[2].strip() for row in rows[1:9]}
    assert list(by_title)[-2:] == ["Code health", "Dependencies"]
    assert by_title["Code health"] == "—" and by_title["Dependencies"] == "—"
    assert "now F" not in report.split("#### Code health")[1].split("####")[0]
