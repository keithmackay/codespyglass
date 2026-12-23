"""Issue #152: fixture and archived lockfiles are listed but not graded as production."""

from __future__ import annotations

from pathlib import Path

import pytest

from codespyglass.analyzers.dependencies import (
    Dependency,
    discover_dependencies,
    manifest_origin,
    origin_for_paths,
)
from codespyglass.analyzers.osv_scanner import Vulnerability, normalize_osv_results
from codespyglass.languages.source_origin import declared_vendored_paths
from codespyglass.models import AnalyzerStatus
from codespyglass.priorities import build_priority_assessments
from codespyglass.remediation import build_remediation_plan
from codespyglass.renderers.advisory_details import render_advisory_preview

COMPLETE = [
    AnalyzerStatus("vulnerability_lookup", "completed"),
    AnalyzerStatus("dependency_inventory", "completed"),
]


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("tests/fixtures/rails-security/Gemfile.lock", "fixture"),
        ("Tests/Fixtures/app/package.json", "fixture"),
        ("tests\\fixtures\\app\\requirements.txt", "fixture"),
        ("pkg/testdata/go.mod", "fixture"),
        ("spec/__fixtures__/package-lock.json", "fixture"),
        ("src/test-data/Cargo.lock", "fixture"),
        ("archived/licenses[WIP]/tools/Cargo.lock", "archived"),
        ("ARCHIVED/old/package.json", "archived"),
        ("docs/archive/v1/requirements.txt", "archived"),
        # False-positive guards: real production manifests stay production.
        ("requirements.txt", "first_party"),
        ("package.json", "first_party"),
        ("src/archive_utils/pyproject.toml", "first_party"),
        ("archive.py", "first_party"),
        ("packages/fixtures-lib/package.json", "first_party"),
        ("packages/my_fixtures/package.json", "first_party"),
        ("archives-service/go.mod", "first_party"),
        ("fixtures.json", "first_party"),
        ("tests/requirements.txt", "first_party"),
        ("third_party/lib/package-lock.json", "vendored"),
        ("third_party/lib/tests/fixtures/package-lock.json", "fixture"),
        (None, "first_party"),
    ],
)
def test_manifest_origin_path_rule(path, expected):
    assert manifest_origin(path) == expected


def test_dependency_is_production_when_any_manifest_is_production():
    assert origin_for_paths(["tests/fixtures/a/package.json", "package.json"]) == "first_party"
    assert origin_for_paths(["tests/fixtures/a/package.json", "archived/package.json"]) == (
        "fixture"
    )
    assert origin_for_paths(["archived/package.json"]) == "archived"
    assert origin_for_paths(["archived/package.json", "third_party/x/package.json"]) == "vendored"


def test_discovered_dependencies_carry_the_non_production_origin(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    fixture = tmp_path / "tests" / "fixtures" / "demo"
    fixture.mkdir(parents=True)
    (fixture / "requirements.txt").write_text("django==1.0\nflask==3.0.0\n", encoding="utf-8")
    origins = {item.name: item.origin for item in discover_dependencies(tmp_path)}
    assert origins == {"django": "fixture", "flask": "first_party"}


def _osv(root: Path, relative: str, package: str, advisory: str, severity: str) -> dict:
    return {
        "source": {"path": str(root / relative), "type": "lockfile"},
        "packages": [
            {
                "package": {"name": package, "version": "1.0.0", "ecosystem": "npm"},
                "vulnerabilities": [{"id": advisory, "database_specific": {"severity": severity}}],
            }
        ],
    }


def test_osv_records_are_labelled_and_a_production_duplicate_wins(tmp_path: Path):
    payload = {
        "results": [
            _osv(tmp_path, "tests/fixtures/app/package-lock.json", "shared", "GHSA-s", "HIGH"),
            _osv(tmp_path, "package-lock.json", "shared", "GHSA-s", "HIGH"),
            _osv(tmp_path, "tests/fixtures/app/package-lock.json", "fx", "GHSA-f", "CRITICAL"),
            _osv(tmp_path, "archived/tools/package-lock.json", "old", "GHSA-a", "CRITICAL"),
        ]
    }
    with declared_vendored_paths(()):
        records = {item.advisory_id: item for item in normalize_osv_results(payload, tmp_path)}
    assert records["GHSA-s"].origin == "first_party"
    assert records["GHSA-s"].source_path == "package-lock.json"
    assert records["GHSA-f"].origin == "fixture" and records["GHSA-f"].non_production
    assert records["GHSA-a"].origin == "archived"
    row = records["GHSA-a"].to_dict()
    assert row["counts_in_grade"] is False
    assert "heuristic" in row["origin_reason"]
    assert records["GHSA-s"].to_dict()["counts_in_grade"] is True


def _vulnerability(advisory: str, source: str, origin: str, severity: str) -> Vulnerability:
    return Vulnerability(
        advisory_id=advisory,
        aliases=[],
        package="demo-" + advisory.lower(),
        ecosystem="npm",
        version="1.0.0",
        fixed_versions=[],
        affected_ranges=[],
        source_path=source,
        summary=None,
        severity=severity,
        origin=origin,
    )


def _priority(vulnerabilities, analyzers=COMPLETE):
    return next(
        item
        for item in build_priority_assessments(
            analyzers=analyzers,
            dependencies=[Dependency("npm", "demo", "1.0.0", "package-lock.json")],
            vulnerabilities=vulnerabilities,
        )
        if item.metric_id == "dependencies.known_advisories"
    )


def test_fixture_and_archived_matches_do_not_set_the_level_but_stay_listed():
    vulnerabilities = [
        _vulnerability("GHSA-prod", "package-lock.json", "first_party", "LOW"),
        _vulnerability("GHSA-fixt", "tests/fixtures/x/package-lock.json", "fixture", "CRITICAL"),
        _vulnerability("GHSA-arch", "archived/package-lock.json", "archived", "HIGH"),
    ]
    priority = _priority(vulnerabilities)
    assert priority.level == 4  # only the low production match grades
    assert "1 distinct package-version/advisory matches" in priority.summary
    assert "A further 2 match(es) (1 critical, 1 high)" in priority.summary
    assert "advisory:GHSA-fixt" in priority.evidence_refs
    details = [example.detail for example in priority.examples]
    assert "not graded" not in details[0]
    assert any("test-fixture lockfile" in detail for detail in details[1:])
    assert any("archived lockfile" in detail for detail in details[1:])
    html = render_advisory_preview(vulnerabilities, escape=str)
    assert "(1 first-party, 2 in test-fixture or archived lockfiles)" in html
    assert html.index("GHSA-prod") < html.index("GHSA-fixt")
    assert "Test fixture (not graded)" in html and "Archived (not graded)" in html


def test_only_fixture_matches_leave_a_clean_complete_lookup_clean():
    vulnerabilities = [
        _vulnerability("GHSA-fixt", "tests/fixtures/x/package-lock.json", "fixture", "CRITICAL"),
    ]
    priority = _priority(vulnerabilities)
    assert priority.level == 5
    assert "outside test-fixture and archived lockfiles" in priority.summary
    assert "A further 1 match(es) (1 critical, 0 high)" in priority.summary
    incomplete = _priority(vulnerabilities, [AnalyzerStatus("vulnerability_lookup", "partial")])
    assert incomplete.level is None
    assert "A further 1 match(es)" in incomplete.summary


def test_vendored_matches_still_grade():
    vulnerabilities = [
        _vulnerability("GHSA-vend", "third_party/x/package-lock.json", "vendored", "CRITICAL"),
    ]
    assert _priority(vulnerabilities).level == 1


def test_remediation_plan_leaves_out_fixture_criticals():
    fixture = _vulnerability("GHSA-fixt", "tests/fixtures/package-lock.json", "fixture", "CRITICAL")
    assert build_remediation_plan({"vulnerabilities": [fixture.to_dict()]}) is None


def test_markdown_links_an_action_plan_only_when_a_production_critical_has_one():
    from codespyglass.renderers.markdown import render_report

    fixture = _vulnerability("GHSA-FIX", "tests/fixtures/package-lock.json", "fixture", "CRITICAL")
    production = _vulnerability("GHSA-PROD", "package-lock.json", "first_party", "CRITICAL")
    only_fixture = render_report("demo", [], vulnerabilities=[fixture])
    assert "## Action plan" not in only_fixture and "remediation.html" not in only_fixture
    assert build_remediation_plan({"vulnerabilities": [fixture.to_dict()]}) is None
    mixed = render_report("demo", [], vulnerabilities=[fixture, production])
    assert "## Action plan" in mixed
