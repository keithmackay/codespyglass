from html.parser import HTMLParser

from codespyglass.insights.brief import build_brief
from codespyglass.insights.enrich import InsightOptions, build_insights
from codespyglass.renderers.brief import render_brief
from codespyglass.renderers.website import render_website_report
from codespyglass.renderers.website_brief import build_website_brief


def _priority(metric_id, level, title="Title", action="Do the fix"):
    return {"metric_id": metric_id, "level": level, "kind": "product", "title": title,
            "summary": f"{title} summary", "action": action,
            "examples": [{"path": "a.py", "line": 3, "detail": "why", "ref": None}]}  # fmt: skip


PRIORITIES = [
    _priority("documentation.entry_points", 5, "Docs"),
    _priority("maintainability.branching", 1, "Complicated functions", "Split functions"),
    _priority("maintainability.function_length", 2, "Long functions", "Split functions"),
    _priority("security.secret_files", 3, "Secret-like files", "Rotate"),
    _priority("dependencies.known_advisories", None, "Known vulnerabilities"),
    {"metric_id": "context.inventory", "level": None, "kind": "context", "title": "Size"},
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


def test_actions_are_ordered_by_severity_and_duplicate_fixes_are_merged():
    brief = build_brief(PRIORITIES, hosted=HOSTED)

    titles = [action["title"] for action in brief["actions"]]
    assert titles[0] == "Simplify the most complex and longest functions"
    assert titles.count("Simplify the most complex and longest functions") == 1
    assert [action["level"] for action in brief["actions"]] == sorted(
        action["level"] for action in brief["actions"]
    )
    assert [action["rank"] for action in brief["actions"]] == list(range(1, len(titles) + 1))
    assert "Require an approving review before merge" in titles
    assert brief["risks"][0]["title"] == "Functions are too complex, too long or too deeply nested"
    assert [strength["title"] for strength in brief["strengths"]] == ["Docs"]


def test_unmeasured_areas_are_excluded_from_grades_not_treated_as_healthy():
    brief = build_brief(PRIORITIES)
    areas = {area["id"]: area for area in brief["areas"]}

    assert areas["dependencies"]["grade"] is None
    assert areas["code"]["grade"] == "F" and areas["docs"]["grade"] == "A"
    assert brief["overall"]["areas_graded"] == 3
    assert brief["unmeasured"] == ["Known vulnerabilities: Known vulnerabilities summary"]
    assert "context" not in str(brief["actions"])

    empty = build_brief([])
    assert empty["overall"]["grade"] is None and empty["actions"] == []
    assert all(area["grade"] is None for area in empty["areas"])


def test_inferred_statements_are_labelled_and_untrusted_text_is_escaped():
    brief = build_brief(
        [_priority("security.secret_files", 2, "<script>alert(1)</script>", "Rotate")],
        delivery={
            "aggregate": {
                "commits": 100,
                "integration": {"style": "direct", "detail": "d", "merge_share": 0.0},
                "test_discipline": {"source_commits": 50, "share": 0.02},
            }
        },
    )
    insights = {
        "brief": brief,
        "module_graph": {
            "modules": [
                {"id": '"><img src=x onerror=1>', "project_path": ".", "files": 1, "loc": 5,
                 "languages": [], "fan_in": 0, "fan_out": 1, "is_test": False,
                 "model_summary": {"purpose": "</script><script>alert(2)</script>"}},
                {"id": "b", "project_path": ".", "files": 1, "loc": 9, "languages": [],
                 "fan_in": 1, "fan_out": 0, "is_test": False},
            ],
            "edges": [{"source": '"><img src=x onerror=1>', "target": "b", "imports": 1,
                       "calls": 0, "in_cycle": False, "feedback": False, "examples": []}],
            "cycles": [],
            "coverage": {},
        },
        "llm": {"status": "completed", "provider": "p", "model": "m",
                "narrative": {"headline": "<h1>x</h1>", "summary": "<b>bold</b>"}},
    }  # fmt: skip
    rendered = render_brief(insights)

    assert "<script>alert" not in rendered and "<img src=x" not in rendered
    assert "<h1>x</h1>" not in rendered and "<b>bold</b>" not in rendered
    assert "</script><script>" not in rendered
    assert 'class="tag tag-heuristic">Inferred' in rendered
    assert 'class="tag tag-model">AI-written' in rendered
    HTMLParser().feed(rendered)
    assert render_brief({"status": "failed"}) == ""


def test_insights_run_locally_by_default_and_never_contact_services(tmp_path, monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("network or model access without an explicit opt-in")

    monkeypatch.setattr("codespyglass.insights.hosted._post", forbidden)
    monkeypatch.setattr("codespyglass.insights.hosted.resolve_github_token", forbidden)
    monkeypatch.setattr("codespyglass.insights.llm.create_provider", forbidden)
    (tmp_path / "a").mkdir()
    (tmp_path / "a/x.py").write_text("import os\n", encoding="utf-8")
    payload = {
        "files": [{"path": "a/x.py", "loc": 1, "file_category": "source_code", "is_binary": False}],
        "project_structure": {"projects": [{"id": "root", "path": "."}]},
        "priority_assessments": PRIORITIES,
    }
    insights = build_insights(tmp_path, payload, [], InsightOptions())

    assert insights["hosted"]["status"] == "not_requested"
    assert insights["llm"]["status"] == "not_requested"
    assert insights["delivery"]["status"] == "not_requested"
    assert insights["brief"]["actions"]


def test_website_brief_orders_fixes_by_severity_without_a_combined_score():
    payload = {
        "target": {"url": "https://example.com/"},
        "status": "partial",
        "runs": [
            {"tool_id": "lighthouse", "label": "Lighthouse", "status": "partial", "reason": "Blocked.",
             "scores": {"performance": 42, "accessibility": 95, "seo": None, "best-practices": "n/a"},
             "findings": [{"id": "cls", "title": "Fix layout movement", "severity": "moderate"}]},
            {"tool_id": "axe", "label": "axe", "status": "completed", "scores": {},
             "findings": [{"id": "b", "title": "<i>Name</i> the button", "severity": "critical",
                           "affected_elements": 2, "help_url": "javascript:alert(1)"}]},
        ],
    }  # fmt: skip
    brief = build_website_brief(payload)
    rendered = render_website_report(payload)

    assert [fix["title"] for fix in brief["fixes"]] == [
        "<i>Name</i> the button",
        "Fix layout movement",
    ]
    assert brief["strengths"] == ["Accessibility scores 95"]
    assert brief["risks"] == ["Performance scores 42"]
    assert brief["incomplete"] == ["Lighthouse: Blocked."]
    assert "there is no combined score" in rendered
    opening = rendered[: rendered.index('id="full-detail"')]
    assert "&lt;i&gt;Name&lt;/i&gt; the button" in opening
    assert "<i>Name</i>" not in opening and "javascript:alert" not in opening
    assert rendered.index('id="brief"') < rendered.index('id="full-detail"')
    assert rendered.index('id="full-detail"') < rendered.index("What was tested")


def test_scan_report_opens_with_the_brief_and_keeps_full_detail_collapsed(tmp_path):
    import json

    from codespyglass.scan import write_scan

    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("value = 1\n", encoding="utf-8")
    output = tmp_path / "output"
    write_scan(project, output, vulnerability_mode=None, include_package_licenses=False,
               analysis_profile="minimal")  # fmt: skip
    report = (output / "report.html").read_text(encoding="utf-8")
    results = json.loads((output / "results.json").read_text(encoding="utf-8"))

    assert report.index('id="brief"') < report.index('id="full-detail"')
    assert report.index('id="full-detail"') < report.index('id="what-it-is"')
    # The thresholds section closes the report, outside the collapsed full detail.
    assert report.count("</details></section></main>") == 1
    assert report.index('id="full-detail"') < report.index('id="thresholds"')
    assert report.index("</details>" + '<section class="section thresholds"') > 0
    assert results["insights"]["hosted"]["status"] == "not_requested"
    assert results["insights"]["llm"]["status"] == "not_requested"
    assert results["insights"]["delivery"]["status"] == "not_requested"  # minimal profile


def test_team_tiles_are_always_open_with_no_toggle():
    tiles = [
        {"id": "a", "title": "Review flow", "value": "2 days", "detail": "Median.", "tone": "good"},
        {
            "id": "b",
            "title": "Hotspots",
            "value": "3 files",
            "detail": "Most changed.",
            "tone": "warn",
        },
    ]
    rendered = render_brief({"brief": {"status": "ok", "shop_profile": tiles}})
    start = rendered.index('id="shop-profile"')
    section = rendered[start : rendered.index("</section>", start)]
    assert "<details" not in section and "<summary" not in section
    assert section.count('class="shop-tile') == 2
    for text in ("Review flow", "2 days", "Median.", "Hotspots", "3 files", "Most changed."):
        assert text in section
    assert "Open a tile" not in section


def test_often_edited_test_suites_are_not_churn_hotspots():
    """#153: tests/hooks/hooks.test.js (149 changes, score 273) is not a production hotspot."""
    from codespyglass.insights.delivery import FileStat
    from codespyglass.insights.enrich import _hotspots
    from codespyglass.insights.thresholds import default_thresholds

    stats = {
        "tests/hooks/hooks.test.js": FileStat(commits=149, recent_commits=149),
        "src/hooks/run.js": FileStat(commits=40, recent_commits=40),
    }
    metrics = {"tests/hooks/hooks.test.js": 273, "src/hooks/run.js": 60}
    rows = _hotspots(metrics, stats, default_thresholds())
    assert [row["path"] for row in rows] == ["src/hooks/run.js"]


def test_branch_lifetime_keeps_precision_where_rounding_would_meet_the_target():
    from codespyglass.insights.brief import _days_against, delivery_signals, shop_profile

    delivery = {
        "aggregate": {
            "branch_lifetime": {
                "measured_branches": 123,
                "median_days": 2.61,
                "p90_days": 21.1,
                "longest_days": 123.6,
            }
        }
    }
    signal = next(
        s for s in delivery_signals(delivery, None) if s.title.startswith("Some branches live")
    )
    assert "90% merge within 21.1 days." in signal.detail
    assert "median lifetime is 2.6 days" in signal.detail
    assert signal.target.startswith("90% of branches merge within 21 days")
    tile = next(t for t in shop_profile(delivery, None) if t["id"] == "branch-lifetime")
    assert "90% merge within 21.1 days;" in tile["detail"]

    assert _days_against(21.1, 21) == "21.1 days"
    assert _days_against(21.04, 21) == "21.04 days"
    assert _days_against(21.0, 21) == "21 days"
    assert _days_against(20.6, 21) == "21 days"
    assert _days_against(45.3, 21) == "45 days"
    assert _days_against(3.04, 3) == "3.04 days"
    assert _days_against(None, 3) == "unknown"
