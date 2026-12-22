"""Priority records stay consistent across orchestration, JSON and Markdown."""

import json
import re
from dataclasses import asdict
from html.parser import HTMLParser

import pytest

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.osv_scanner import OsvScanResult, Vulnerability
from codespyglass.languages.runner import analyze_source
from codespyglass.models import AnalyzerStatus
from codespyglass.priorities import PriorityAssessment, PriorityCriterion, PriorityExample
from codespyglass.renderers.json import render_results
from codespyglass.renderers.markdown import render_report


def _assessment(*, level=2, metric_id="quality.example"):
    return PriorityAssessment(
        metric_id=metric_id,
        title="Function maintainability",
        level=level,
        summary="Three large functions make changes harder to review.",
        action="Split the largest function into smaller responsibilities.",
        next_target="A later scan must find fewer large functions with complete source coverage.",
        target_level=3 if level is not None else None,
        evidence_refs=["finding:QUALITY-001"],
        coverage="10/10 applicable project files measured.",
        confidence="medium",
        criteria=[
            PriorityCriterion(value, f"Synthetic criterion {value}.") for value in range(1, 6)
        ],
        examples=[
            PriorityExample("src/main.py", 12, "A function spans 125 lines.", "finding:QUALITY-001")
        ],
    )


def test_json_priority_contract_retains_legacy_contract_and_source_scope():
    assessment = _assessment()
    generated = analyze_source("javascript", b"function f() { return 1; }", path="dist/app.js")

    payload = json.loads(
        render_results(
            "sample",
            [],
            "scan-id",
            priority_assessments=[assessment],
            language_analysis=[generated],
        )
    )

    assert payload["schema_version"] == "1.0"
    assert payload["priority_assessment_contract_version"] == "1.0"
    assert payload["priority_assessments"] == [asdict(assessment)]
    assert payload["metric_assessment_contract_version"] == "1.0"
    assert payload["metric_assessments"] == []
    assert payload["language_analysis"]["raw_metrics_include_generated_vendor"] is True
    assert payload["language_analysis"]["priority_source_origins"] == ["project"]
    assert (
        "authorship is not verified"
        in payload["language_analysis"]["source_origin_project_meaning"]
    )
    assert payload["language_analysis"]["files"][0]["source_origin"] == "generated"
    assert len(payload["language_analysis"]["files"][0]["functions"]) == 1


def test_markdown_leads_with_linked_actions_and_metric_specific_five_level_criteria():
    assessment = _assessment()
    report = render_report("sample", [], priority_assessments=[assessment])

    assert report.index("## What to fix first") < report.index("## Scan scope")
    assert report.index("## Metric actions and five-level criteria") < report.index("## Scan scope")
    assert "Orange — Strongly recommend fixing" in report
    assert assessment.action in report
    assert assessment.next_target in report
    assert "Toward Yellow" in report
    assert "improvement is conditional" in report
    # The levels are separate from the brief's grades, not a claim that no grade exists (#30).
    assert "no overall project grade" not in report
    assert "not blended into a score" in report
    assert "[Executive brief](#executive-brief)" in report
    assert '<a id="executive-brief"></a>' in report
    assert "project source only" in report
    assert "totals below also include generated and third-party files" in report
    for value in range(1, 6):
        assert f"Synthetic criterion {value}." in report
    assert "`src/main.py:12`" in report
    assert "`finding:QUALITY-001`" in report
    links = re.findall(r"\]\(#(priority-[a-f0-9]+)\)", report)
    assert len(links) == 1
    assert all(f'<a id="{target}"></a>' in report for target in links)


def test_unknown_priority_has_explicit_evidence_action_and_never_a_green_rating():
    report = render_report("sample", [], priority_assessments=[_assessment(level=None)])
    table = report.split("| Metric | Priority |", 1)[1].split("## Metric actions", 1)[0]
    assert "Needs evidence" in table
    assert "Dark green" not in table
    assert "Next evidence target" in report


def test_descriptive_context_does_not_imply_missing_risk_evidence():
    fields = asdict(_assessment(level=None))
    fields.update(kind="context", criteria=[], examples=[])
    report = render_report("sample", [], priority_assessments=[PriorityAssessment(**fields)])
    table = report.split("| Metric | Priority |", 1)[1].split("## Metric actions", 1)[0]
    assert "Context — Descriptive" in table
    assert "Needs evidence" not in table
    assert "a five-level risk rating does not apply" in report
    assert "| Criteria for this metric |" not in report


def test_priority_markdown_escapes_untrusted_text_and_uses_safe_anchors():
    assessment = _assessment(metric_id='hostile" onmouseover="alert(1)')
    dangerous = "<script>alert(1)</script>\n## Forged heading [click](javascript:evil)|"
    fields = asdict(assessment)
    for field in ("title", "summary", "action", "next_target", "coverage"):
        fields[field] = dangerous
    fields["criteria"] = [PriorityCriterion(value, dangerous) for value in range(1, 6)]
    fields["examples"] = [PriorityExample("folder/`name|file.py", 2, dangerous, "finding:SAFE")]
    hostile = PriorityAssessment(**fields)

    report = render_report("sample", [], priority_assessments=[hostile])

    assert "<script>" not in report
    assert "\n## Forged heading" not in report
    assert "javascript:evil)" not in report
    assert "&lt;script&gt;" in report
    assert "``folder/`name|file.py:2``" in report
    anchors = re.findall(r'<a id="([^"]+)"', report)
    # The fixed brief anchor opens report.md (#30); every metric anchor is a digest.
    assert anchors[0] == "executive-brief"
    metric_anchors = anchors[1:]
    assert metric_anchors and all(
        re.fullmatch(r"priority-[a-f0-9]{16}", anchor) for anchor in metric_anchors
    )


@pytest.mark.parametrize("renderer", ["json", "markdown"])
def test_direct_renderers_compute_priorities_from_their_inputs(monkeypatch, renderer):
    calls = []
    expected = _assessment()

    def build(**kwargs):
        calls.append(kwargs)
        return [expected]

    monkeypatch.setattr(f"codespyglass.renderers.{renderer}.build_priority_assessments", build)
    items = [FileInventory("main.py", "Python", 1, 0, 1, 1)]
    analyzers = [AnalyzerStatus("inventory", "completed")]
    kwargs = {"items": items, "analyzers": analyzers}
    result = (
        render_results("sample", scan_id="scan", **kwargs)
        if renderer == "json"
        else render_report("sample", **kwargs)
    )

    assert len(calls) == 1
    assert calls[0]["items"] is items
    assert calls[0]["analyzers"] is analyzers
    assert set(calls[0]) == {
        "items",
        "findings",
        "analyzers",
        "dependencies",
        "vulnerabilities",
        "package_licenses",
        "declared_package_licenses",
        "language_analysis",
        "secrets_crypto",
    }
    assert calls[0]["secrets_crypto"] is None
    if renderer == "json":
        assert json.loads(result)["priority_assessments"] == [asdict(expected)]
    else:
        assert expected.summary in result


@pytest.mark.parametrize("renderer", ["json", "markdown"])
def test_explicit_empty_priorities_do_not_recompute(monkeypatch, renderer):
    def unexpected(**_kwargs):
        pytest.fail("Supplied priority records must not be recomputed")

    monkeypatch.setattr(f"codespyglass.renderers.{renderer}.build_priority_assessments", unexpected)
    if renderer == "json":
        assert (
            json.loads(render_results("sample", [], "scan", priority_assessments=[]))[
                "priority_assessments"
            ]
            == []
        )
    else:
        assert "No priority evidence was supplied" in render_report(
            "sample", [], priority_assessments=[]
        )


def test_scan_builds_priorities_once_and_supplies_same_records_to_all_renderers(
    tmp_path, monkeypatch
):
    from codespyglass import scan

    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("value = 1\n", encoding="utf-8")
    assessments = [_assessment()]
    builder_calls = []
    received = []
    serialized = []
    html_inputs = []

    def build(**kwargs):
        builder_calls.append(kwargs)
        return assessments

    def render_html(*_args, **kwargs):
        received.append(kwargs["priority_assessments"])
        html_inputs.append(kwargs["results_json"])
        return "<!doctype html><title>Test</title>"

    def wrap(renderer):
        def render(*args, **kwargs):
            received.append(kwargs["priority_assessments"])
            result = renderer(*args, **kwargs)
            if renderer is render_results:
                serialized.append(result)
            return result

        return render

    monkeypatch.setattr(scan, "build_priority_assessments", build)
    monkeypatch.setattr(scan, "render_html_report", render_html)
    monkeypatch.setattr(scan, "render_report", wrap(render_report))
    monkeypatch.setattr(scan, "render_results", wrap(render_results))
    output = tmp_path / "output"
    scan.write_scan(
        project,
        output,
        vulnerability_mode=None,
        include_package_licenses=False,
        analysis_profile="minimal",
    )

    assert len(builder_calls) == 1
    assert len(received) == 3
    assert all(records is assessments for records in received)
    assert len(serialized) == 1
    written = (output / "results.json").read_text(encoding="utf-8")
    assert html_inputs == [written]
    payload = json.loads(written)
    # The written results add only the derived insight, dependency-usage,
    # folder-selection and AI-attribution blocks.
    assert payload.pop("folder_selection")["version"] == "1.0"
    assert payload.pop("folder_selection_contract_version") == "1.0"
    assert payload.pop("insights")["status"] == "completed"
    assert payload.pop("dependency_usage")["status"] == "no_advisory_matches"
    assert payload.pop("dependency_usage_contract_version") == "1.0"
    assert payload.pop("ai_attribution")["contract_version"] == "1.0"
    assert payload.pop("ai_attribution_contract_version") == "1.0"
    assert payload == json.loads(serialized[0])
    assert payload["priority_assessments"] == [asdict(assessments[0])]
    assert assessments[0].summary in (output / "report.md").read_text(encoding="utf-8")


class _EmbeddedResults(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.payloads = []
        self._parts = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if (
            tag == "script"
            and attrs.get("type") == "application/json"
            and attrs.get("id") == "codespyglass-evidence-data"
        ):
            self._parts = []

    def handle_data(self, data):
        if self._parts is not None:
            self._parts.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._parts is not None:
            self.payloads.append(json.loads("".join(self._parts)))
            self._parts = None


def test_scan_embeds_complete_same_json_and_all_advisories_beyond_static_preview(
    tmp_path, monkeypatch
):
    from codespyglass import scan

    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("value = 1\n", encoding="utf-8")
    lockfile = {
        "lockfileVersion": 3,
        "packages": {f"node_modules/package-{index}": {"version": "1.0.0"} for index in range(105)},
    }
    (project / "package-lock.json").write_text(json.dumps(lockfile), encoding="utf-8")
    hostile_summary = "</script><script>window.untrustedScriptRan=true</script> & \u2028\u2029"
    vulnerabilities = [
        Vulnerability(
            advisory_id=f"GHSA-aaaa-bbbb-{index:04}",
            aliases=[f"CVE-2026-{index + 1000}"],
            package=f"package-{index}",
            ecosystem="npm",
            version="1.0.0",
            fixed_versions=["1.0.1"],
            affected_ranges=["introduced=0, fixed=1.0.1"],
            source_path="package-lock.json",
            summary=hostile_summary if index == 104 else f"Synthetic issue {index}.",
            severity="critical" if index == 104 else "high",
        )
        for index in range(105)
    ]
    monkeypatch.setattr(
        scan,
        "run_osv_scanner",
        lambda *_args, **_kwargs: OsvScanResult(
            "completed", "online", vulnerabilities=vulnerabilities
        ),
    )
    output = tmp_path / "output"
    scan.write_scan(project, output, vulnerability_mode="online", include_package_licenses=False)

    saved = json.loads((output / "results.json").read_text(encoding="utf-8"))
    report = (output / "report.html").read_text(encoding="utf-8")
    embedded = _EmbeddedResults()
    embedded.feed((output / "evidence.html").read_text(encoding="utf-8"))
    assert len(embedded.payloads) == 1
    assert embedded.payloads[0] == saved
    assert len(embedded.payloads[0]["vulnerabilities"]) == 105
    assert embedded.payloads[0]["vulnerabilities"][-1]["summary"] == hostile_summary
    assert embedded.payloads[0]["vulnerabilities"][-1]["cve_ids"] == ["CVE-2026-1104"]
    assert "window.untrustedScriptRan=true</script>" not in report
    assert embedded.payloads[0]["scan_id"] == saved["scan_id"]
    assert embedded.payloads[0]["started_at"] == saved["started_at"]
