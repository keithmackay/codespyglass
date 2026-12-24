"""Boundary and evidence-scope tests for the reviewed priority rules."""

from dataclasses import asdict, replace

import pytest

from codespyglass.analyzers.dependencies import Dependency
from codespyglass.analyzers.osv_scanner import PackageLicense, Vulnerability
from codespyglass.languages.base import FunctionMetric, MetricValue, SecuritySignal
from codespyglass.languages.runner import SourceAnalysis
from codespyglass.models import AnalyzerStatus, Evidence, Finding
from codespyglass.priorities import (
    PRIORITY_LABELS,
    RUBRICS,
    PriorityAssessment,
    PriorityCriterion,
    build_priority_assessments,
)


def _row(metric_id, **kwargs):
    return next(row for row in build_priority_assessments(**kwargs) if row.metric_id == metric_id)


def _source(*, score=1, lines=10, nesting=0, **kwargs):
    fields = {
        "path": "src/main.ts",
        "language": "typescript",
        "status": "completed",
        "parser": "test",
        "parser_version": "1",
        "functions": [FunctionMetric(2, lines + 1, score, nesting)],
        "security": [],
    }
    return SourceAnalysis(**(fields | kwargs))


def _finding(
    identifier,
    paths=("src/main.ts",),
    *,
    severity=None,
    confidence=None,
    kind="source_security_rule",
    detail="line 7: confidentialSymbol",
):
    return Finding(
        identifier,
        "security",
        "Title",
        "Summary",
        severity,
        confidence,
        evidence=[Evidence(kind, path, detail) for path in paths],
    )


def _vulnerability(
    identifier="GHSA-ONE",
    *,
    aliases=(),
    severity="HIGH",
    package="example",
    version="1.0",
    path="package-lock.json",
):
    return Vulnerability(
        identifier, list(aliases), package, "npm", version, ["2.0"], [], path, None, severity
    )


def _complete_dependencies():
    return [
        AnalyzerStatus("dependency_inventory", "completed"),
        AnalyzerStatus("vulnerability_lookup", "completed"),
        AnalyzerStatus("package_license_lookup", "completed"),
    ]


def test_missing_checks_are_neutral_and_all_risk_metrics_have_five_criteria():
    rows = build_priority_assessments()
    assert all(row.level is None for row in rows)
    assert all(row.target_level is None for row in rows)
    assert all(row.label == "Needs evidence" for row in rows)
    assert {row.metric_id for row in rows if row.kind != "context"} == set(RUBRICS)
    for row in rows:
        assert [item.level for item in row.criteria] == (
            [] if row.kind == "context" else [1, 2, 3, 4, 5]
        )


@pytest.mark.parametrize(
    "severity,level",
    [("CRITICAL", 1), ("high", 2), ("MODERATE", 3), ("medium", 3), (None, 2), ("LOW", 4)],
)
def test_published_advisory_severity_sets_priority_without_claiming_reachability(severity, level):
    row = _row(
        "dependencies.known_advisories",
        vulnerabilities=[_vulnerability(severity=severity)],
        analyzers=[AnalyzerStatus("vulnerability_lookup", "partial")],
    )
    assert row.level == level
    assert "positive matches still count" in row.coverage
    assert "reachability is unverified" in row.coverage
    assert "Published fixed version(s): 2.0" in row.examples[0].detail
    assert row.target_level == min(level + 1, 5)


def test_advisories_deduplicate_aliases_paths_and_package_versions_deterministically():
    matches = [
        _vulnerability(
            "GHSA-ONE", aliases=["CVE-2026-1"], severity="MODERATE", path="a/package-lock.json"
        ),
        _vulnerability(
            "CVE-2026-1", aliases=["GHSA-ONE"], severity="HIGH", path="b/package-lock.json"
        ),
        _vulnerability("GHSA-TWO", severity="LOW"),
        _vulnerability("GHSA-ONE", aliases=["CVE-2026-1"], version="1.1", severity="MODERATE"),
    ]
    first = _row("dependencies.known_advisories", vulnerabilities=matches)
    second = _row("dependencies.known_advisories", vulnerabilities=matches[::-1])
    assert first == second
    assert first.level == 2
    assert "3 distinct package-version/advisory matches" in first.summary
    assert "0 critical, 1 high, 1 medium, 1 low, 0 unrated" in first.summary


def test_clean_advisory_grade_requires_inventory_and_lookup_completion():
    assert _row("dependencies.known_advisories", analyzers=_complete_dependencies()).level == 5
    assert (
        _row(
            "dependencies.known_advisories",
            analyzers=[AnalyzerStatus("vulnerability_lookup", "completed")],
        ).level
        is None
    )
    assert (
        _row(
            "dependencies.known_advisories",
            analyzers=[
                AnalyzerStatus("dependency_inventory", "partial"),
                AnalyzerStatus("vulnerability_lookup", "completed"),
            ],
        ).level
        is None
    )


@pytest.mark.parametrize(
    "metric,arg,boundaries",
    [
        (
            "maintainability.branching",
            "score",
            [(5, 5), (6, 4), (10, 4), (11, 3), (20, 3), (21, 2), (49, 2), (50, 1)],
        ),
        (
            "maintainability.function_length",
            "lines",
            [(50, 5), (51, 4), (100, 4), (101, 3), (250, 3), (251, 2), (1000, 2), (1001, 1)],
        ),
        (
            "maintainability.nesting",
            "nesting",
            [(3, 5), (4, 4), (5, 3), (6, 3), (7, 2), (9, 2), (10, 1)],
        ),
    ],
)
def test_shared_non_python_function_thresholds(metric, arg, boundaries):
    for value, expected in boundaries:
        row = _row(metric, language_analysis=[_source(**{arg: value})])
        assert row.level == expected, (arg, value)
        assert row.examples[0].line == 2
        assert "1/1 applicable" in row.coverage


def test_partial_function_coverage_preserves_hotspots_but_never_becomes_green():
    unavailable = _source(
        path="src/partial.java", language="java", status="partial", functions=None, security=None
    )
    assert (
        _row("maintainability.branching", language_analysis=[_source(score=6), unavailable]).level
        is None
    )
    assert (
        _row("maintainability.branching", language_analysis=[_source(score=21), unavailable]).level
        == 2
    )


def test_normalized_function_metrics_take_precedence_and_not_applicable_is_excluded():
    source = _source(
        score=99, metrics=[MetricValue("complexity.cyclomatic.syntax", "completed", 4, line=20)]
    )
    sql = _source(
        path="schema.sql",
        language="sql",
        functions=None,
        metrics=[
            MetricValue(
                "complexity.cyclomatic.syntax",
                "not_applicable",
                None,
                reason="No executable callable",
            )
        ],
    )
    row = _row("maintainability.branching", language_analysis=[source, sql])
    assert row.level == 5
    assert "1 function measurements" in row.coverage
    assert row.examples[0].line == 20


def test_generated_vendor_unknown_origins_do_not_distort_project_function_or_source_priorities():
    records = [_source()]
    for origin in ("generated", "vendor", "unknown"):
        records.append(
            _source(
                path=f"{origin}/bundle.js",
                language="javascript",
                source_origin=origin,
                score=9999,
                lines=9999,
                nesting=99,
                status="partial",
                security=[SecuritySignal("SEC-JS-EVAL-001", 1)],
            )
        )
    findings = [_finding("SEC-JS-EVAL-001", paths=tuple(record.path for record in records[1:]))]
    assert _row("maintainability.branching", language_analysis=records).level == 5
    assert _row("security.source_patterns", language_analysis=records, findings=findings).level == 5
    assert _row("analysis.source_coverage", language_analysis=records).level == 5
    assert not _row(
        "security.source_patterns", language_analysis=records, findings=findings
    ).examples


def test_source_api_syntax_presence_is_a_review_prompt_even_with_high_rule_confidence():
    finding = _finding("SEC-TS-SHELL-001", severity="critical", confidence="high")
    row = _row(
        "security.source_patterns",
        language_analysis=[_source(security=[SecuritySignal(finding.id, 7)])],
        findings=[finding],
    )
    assert row.level == 3
    assert "not a confirmed vulnerability" in row.summary
    assert "confidentialSymbol" not in str(asdict(row))
    assert row.examples[0].line == 7
    assert (
        _row(
            "security.source_patterns",
            language_analysis=[_source(security=[SecuritySignal(finding.id, 7)])],
        ).level
        == 3
    )


@pytest.mark.parametrize(
    "kind,expected",
    [("source_security_rule", 3), ("reviewed_security_issue", 2), ("validated_security_issue", 1)],
)
def test_stronger_security_grades_require_explicit_reviewed_evidence(kind, expected):
    finding = _finding("SEC-CONFIRMED-001", severity="critical", confidence="high", kind=kind)
    assert _row("security.source_patterns", findings=[finding]).level == expected


def test_zero_applicable_legacy_security_and_partial_security_do_not_earn_green():
    assert (
        _row(
            "security.source_patterns", analyzers=[AnalyzerStatus("source_security", "completed")]
        ).level
        is None
    )
    assert (
        _row(
            "security.source_patterns", language_analysis=[_source(security=None, status="partial")]
        ).level
        is None
    )
    assert _row("security.source_patterns", language_analysis=[_source()]).level == 5


def test_license_visibility_uses_canonical_names_and_keeps_real_empty_records_visible():
    deps = [
        Dependency("NuGet", "My.Package", "1.0", "packages.lock.json"),
        Dependency("pypi", "Other_Package", "1.0", "requirements.lock"),
        Dependency("npm", "missing", "1.0", "package-lock.json"),
    ]
    licenses = [
        PackageLicense("my.package", "NuGet", "1.0", ["MIT"], [], None),
        PackageLicense("other-package", "PyPI", "1.0", ["Apache-2.0"], [], None),
        PackageLicense("missing", "npm", "1.0", [], [], None),
    ]
    row = _row(
        "dependencies.license_visibility",
        dependencies=deps,
        package_licenses=licenses,
        analyzers=_complete_dependencies(),
    )
    assert row.level == 2
    assert "2 of 3" in row.summary
    assert len(row.examples) == 1
    assert "missing 1.0" in row.examples[0].detail
    assert "does not establish infringement" in row.action
    complete = licenses[:-1] + [replace(licenses[-1], licenses=["MIT"])]
    assert (
        _row(
            "dependencies.license_visibility",
            dependencies=deps,
            package_licenses=complete,
            analyzers=_complete_dependencies(),
        ).level
        == 5
    )
    assert (
        _row(
            "dependencies.license_visibility",
            dependencies=deps,
            package_licenses=complete,
            analyzers=[AnalyzerStatus("package_license_lookup", "completed")],
        ).level
        is None
    )


@pytest.mark.parametrize(
    "identified,total,expected",
    [
        (0, 100, 1),
        (24, 100, 1),
        (25, 100, 2),
        (74, 100, 2),
        (75, 100, 3),
        (99, 100, 3),
        (100, 100, 5),
    ],
)
def test_license_visibility_thresholds(identified, total, expected):
    deps = [Dependency("npm", f"pkg-{index}", "1", "package-lock.json") for index in range(total)]
    licenses = [
        PackageLicense(
            dep.name,
            dep.ecosystem,
            dep.version,
            ["MIT"] if index < identified else [],
            [],
            dep.source_path,
        )
        for index, dep in enumerate(deps)
    ]
    assert (
        _row(
            "dependencies.license_visibility",
            dependencies=deps,
            package_licenses=licenses,
            analyzers=_complete_dependencies(),
        ).level
        == expected
    )


def test_license_visibility_matches_go_versions_across_v_prefix_and_ecosystem_case():
    # go.mod records "v0.33.4" under "go"; OSV-Scanner reports "0.33.4" under "Go" (#137).
    deps = [
        Dependency("go", "cel.dev/cel-go", "v0.33.4", "go.mod"),
        Dependency("go", "example.com/pseudo", "v0.0.0-20230101000000-abcdef123456", "go.mod"),
        Dependency("go", "example.com/compat", "v2.0.0+incompatible", "go.mod"),
    ]
    licenses = [
        PackageLicense("cel.dev/cel-go", "Go", "0.33.4", ["Apache-2.0"], [], "go.mod"),
        PackageLicense(
            "example.com/pseudo", "Go", "0.0.0-20230101000000-abcdef123456", ["MIT"], [], "go.mod"
        ),
        PackageLicense(
            "example.com/compat", "Go", "2.0.0+incompatible", ["BSD-3-Clause"], [], None
        ),
    ]
    row = _row(
        "dependencies.license_visibility",
        dependencies=deps,
        package_licenses=licenses,
        analyzers=_complete_dependencies(),
    )
    assert "3 of 3" in row.summary
    assert row.level == 5


def test_license_visibility_strips_v_prefix_only_for_go():
    # npm "v1.0.0" and "1.0.0" are distinct strings; only Go modules carry a "v" by convention.
    deps = [Dependency("npm", "pkg", "v1.0.0", "package-lock.json")]
    licenses = [PackageLicense("pkg", "npm", "1.0.0", ["MIT"], [], None)]
    row = _row(
        "dependencies.license_visibility",
        dependencies=deps,
        package_licenses=licenses,
        analyzers=_complete_dependencies(),
    )
    assert "0 of 1" in row.summary


@pytest.mark.parametrize(
    "percentage,level",
    [(0, 1), (19, 1), (20, 2), (49, 2), (50, 3), (79, 3), (80, 4), (89, 4), (90, 5), (100, 5)],
)
def test_coverage_artifact_thresholds_do_not_claim_whole_project_coverage(percentage, level):
    coverage = _finding(
        "COVERAGE-ARTIFACT-001",
        paths=("coverage.xml",),
        detail=f"{percentage}/100 lines ({percentage}.0%)",
    )
    row = _row("testing.coverage_evidence", findings=[coverage])
    assert row.level == level
    assert "not combined into a whole-project percentage" in row.summary


def test_multiple_coverage_artifacts_use_lowest_not_sum_and_invalid_artifacts_prevent_green():
    finding = _finding("COVERAGE-ARTIFACT-001", paths=())
    finding = replace(
        finding,
        evidence=[
            Evidence("coverage", "a.xml", "95/100 lines (95%)"),
            Evidence("coverage", "b.xml", "1/10 lines (10%)"),
        ],
    )
    assert _row("testing.coverage_evidence", findings=[finding]).level == 1
    invalid = replace(
        finding,
        evidence=[
            finding.evidence[0],
            Evidence("coverage", "b.xml", "line percentage unavailable"),
        ],
    )
    assert _row("testing.coverage_evidence", findings=[invalid]).level is None


def test_test_file_presence_cannot_earn_best_practice_and_partial_absence_is_unknown():
    tests = _finding("TESTS-DISCOVERED-001", paths=("tests/test_main.py",))
    assert _row("testing.coverage_evidence", findings=[tests]).level == 3
    assert (
        _row(
            "testing.coverage_evidence",
            analyzers=[AnalyzerStatus("tests_docs_discovery", "completed")],
        ).level
        == 2
    )
    assert (
        _row(
            "testing.coverage_evidence",
            analyzers=[AnalyzerStatus("tests_docs_discovery", "partial")],
        ).level
        is None
    )


def test_ci_configuration_needs_run_and_required_check_evidence_for_best_practice():
    source = _source(
        path=".github/workflows/ci.yml",
        language="ci",
        functions=None,
        metric_profile="infrastructure-static-v1",
    )
    assert _row("delivery.ci_evidence", language_analysis=[source]).level == 4
    assert (
        _row("delivery.ci_evidence", language_analysis=[replace(source, status="partial")]).level
        == 3
    )
    assert (
        _row(
            "delivery.ci_evidence", analyzers=[AnalyzerStatus("process_artifacts", "completed")]
        ).level
        == 2
    )
    proof = Finding(
        "CI-PROOF",
        "process_evidence",
        "CI proof",
        "Verified",
        evidence=[Evidence("ci_required_checks_verified"), Evidence("ci_successful_test_run")],
    )
    assert _row("delivery.ci_evidence", language_analysis=[source], findings=[proof]).level == 5


def test_non_ci_process_artifact_does_not_count_as_a_workflow():
    finding = _finding("PROCESS-ARTIFACTS-001", paths=("Makefile", "pom.xml", "CODEOWNERS"))
    assert (
        _row(
            "delivery.ci_evidence",
            findings=[finding],
            analyzers=[AnalyzerStatus("process_artifacts", "completed")],
        ).level
        == 2
    )


def test_documentation_grade_is_discoverability_only():
    finding = _finding("DOCS-DISCOVERED-001", paths=("README.md",))
    assert _row("documentation.entry_points", findings=[finding]).level == 3
    finding = replace(
        finding,
        evidence=[
            Evidence("documentation", path)
            for path in ("README.md", "docs/architecture.md", "CONTRIBUTING.md", "docs/runbook.md")
        ],
    )
    row = _row("documentation.entry_points", findings=[finding])
    assert row.level == 5
    assert "content quality and freshness are not graded" in row.coverage
    assert (
        _row(
            "documentation.entry_points",
            analyzers=[AnalyzerStatus("tests_docs_discovery", "partial")],
        ).level
        is None
    )


def test_secret_filename_candidates_do_not_assert_a_leak_or_copy_secret_values():
    finding = _finding("REPO-SECRETFILE-001", paths=(".env",), detail="DO_NOT_COPY_SECRET_CONTENT")
    row = _row("security.secret_files", findings=[finding])
    assert row.level == 3
    assert "not proof" in row.summary
    assert "DO_NOT_COPY_SECRET_CONTENT" not in str(asdict(row))


def test_data_and_accessibility_absence_are_unknown_rather_than_security_clearance():
    assert _row("data.type_review").level is None
    assert _row("frontend.accessibility").level is None
    data = _finding("DATA-TYPE-REVIEW-001")
    assert _row("data.type_review", findings=[data]).level == 3


def test_infrastructure_results_are_separate_and_partial_checks_never_green():
    source = _source(
        path="Dockerfile",
        language="dockerfile",
        functions=None,
        metric_profile="infrastructure-static-v1",
        security=[SecuritySignal("SEC-DOCKER-ROOT-001", 1)],
    )
    assert _row("infrastructure.configuration", language_analysis=[source]).level == 3
    assert _row("security.source_patterns", language_analysis=[source]).level is None
    assert (
        _row(
            "infrastructure.configuration",
            language_analysis=[replace(source, security=[], status="partial")],
        ).level
        is None
    )


def test_examples_are_bounded_do_not_copy_source_details_and_hide_unsafe_absolute_paths():
    finding = _finding(
        "SEC-TS-EVAL-001",
        paths=tuple(f"src/{index}.ts" for index in range(20)),
        detail="line 7: SENSITIVE_SOURCE_CONTENT",
    )
    row = _row("security.source_patterns", findings=[finding])
    assert len(row.examples) == 10
    assert "SENSITIVE_SOURCE_CONTENT" not in str(asdict(row))
    bad = _finding(
        "SEC-TS-EVAL-001", paths=("/Users/person/private.ts", "../escape.ts", "C:\\private.ts")
    )
    assert all(
        item.path is None for item in _row("security.source_patterns", findings=[bad]).examples
    )


def test_priorities_sort_worst_first_with_context_after_product_and_are_not_averaged():
    rows = build_priority_assessments(
        vulnerabilities=[_vulnerability(severity="CRITICAL")], language_analysis=[_source(score=21)]
    )
    assert rows[0].metric_id == "dependencies.known_advisories"
    assert rows[-1].kind == "context"
    assert not any("overall" in row.metric_id for row in rows)
    assert PRIORITY_LABELS == {
        1: "Must fix",
        2: "Strongly recommend fixing",
        3: "Fix opportunistically",
        4: "Improve for best practice",
        5: "Best practice",
    }


def test_priority_model_rejects_invalid_levels_missing_criteria_and_invalid_confidence():
    row = _row("maintainability.branching")
    with pytest.raises(ValueError):
        replace(row, level=True)
    with pytest.raises(ValueError):
        replace(row, criteria=[PriorityCriterion(1, "Only one")])
    with pytest.raises(ValueError):
        replace(row, confidence="not a confidence enum")
    with pytest.raises(ValueError):
        replace(row, level=None, target_level=5)
    with pytest.raises(ValueError):
        replace(row, kind="context", level=5, target_level=None, criteria=[])
    assert isinstance(row, PriorityAssessment)


def test_function_summaries_explain_the_specific_problem_with_readable_numbers():
    source = _source(score=49, lines=2508, nesting=6)
    assert _row("maintainability.function_length", language_analysis=[source]).summary == (
        "The longest function spans 2,508 lines; 1 of 1 measured functions exceed 50."
    )
    assert _row("maintainability.branching", language_analysis=[source]).summary == (
        "1 of 1 functions exceed the branching review limit of 10; worst decision score 49."
    )
    assert _row("maintainability.nesting", language_analysis=[source]).summary == (
        "1 of 1 functions go more than 3 levels deep; deepest 6 levels."
    )


def _license_row(deps, licenses):
    return _row(
        "dependencies.license_visibility",
        dependencies=deps,
        package_licenses=licenses,
        analyzers=_complete_dependencies(),
    )


def test_license_visibility_matches_requirements_pins_to_normalized_license_records(tmp_path):
    # Issue #159 case 1: "==" pins, backslash continuations and PEP 440 padding.
    from codespyglass.analyzers.dependencies import discover_dependencies

    (tmp_path / "requirements.txt").write_text(
        "attrs ==26.1.0 \\\n    --hash=sha256:00\nhtml5lib==1.1\nCairoSVG ==2.9.1\n",
        encoding="utf-8",
    )
    deps = discover_dependencies(tmp_path)
    assert isinstance(deps, list) and len(deps) == 3
    licenses = [
        PackageLicense("attrs", "PyPI", "26.1.0", ["MIT"], [], None),
        PackageLicense("html5lib", "PyPI", "1.1.0", ["MIT"], [], None),
        PackageLicense("cairosvg", "PyPI", "2.9.1", ["LGPL-3.0-or-later"], [], None),
    ]
    row = _license_row(deps, licenses)
    assert row.level == 5
    assert "3 of 3" in row.summary


@pytest.mark.parametrize(
    "declared",
    [">=1.0", "==1.0.*", "~=1.0", "===1.0", "==1.0,<2", "!=1.0", "<=1.0", "==1.1"],
)
def test_license_visibility_never_matches_ranges_or_other_versions_to_an_exact_record(declared):
    deps = [Dependency("pypi", "pkg", declared, "requirements.txt", "declared")]
    licenses = [PackageLicense("pkg", "PyPI", "1.0.0", ["MIT"], [], None)]
    row = _license_row(deps, licenses)
    assert "0 of 1" in row.summary
    assert row.level == 1


def test_license_visibility_matches_rubygems_platform_versions_to_their_base_record(tmp_path):
    # Issue #159 case 2: Bundler platform gems share the base version's registry record.
    from codespyglass.analyzers.dependencies import discover_dependencies

    (tmp_path / "Gemfile.lock").write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n"
        "    nokogiri (1.19.4-arm64-darwin)\n    nokogiri (1.19.4-x86_64-linux-gnu)\n"
        "    sqlite3 (2.8.0-x86_64-linux-gnu)\n    rack (3.1.0)\n\nPLATFORMS\n  ruby\n",
        encoding="utf-8",
    )
    deps = discover_dependencies(tmp_path)
    assert isinstance(deps, list) and len(deps) == 4
    licenses = [
        PackageLicense("nokogiri", "RubyGems", "1.19.4", ["MIT"], [], None),
        PackageLicense("sqlite3", "RubyGems", "2.8.0", ["BSD-3-Clause"], [], None),
        PackageLicense("rack", "RubyGems", "3.1.0", ["MIT"], [], None),
    ]
    row = _license_row(deps, licenses)
    assert row.level == 5
    assert "4 of 4" in row.summary


def test_license_visibility_uses_rubygems_base_record_only_when_the_registry_reported_it():
    deps = [Dependency("rubygems", "nokogiri", "1.2.3-x86_64-linux", "Gemfile.lock")]
    for version in ("1.2.4", "1.2.3-java", "1.2"):
        licenses = [PackageLicense("nokogiri", "RubyGems", version, ["MIT"], [], None)]
        assert "0 of 1" in _license_row(deps, licenses).summary, version
    empty = [PackageLicense("nokogiri", "RubyGems", "1.2.3", [], [], None)]
    assert "0 of 1" in _license_row(deps, empty).summary
    exact = [PackageLicense("nokogiri", "RubyGems", "1.2.3-x86_64-linux", ["MIT"], [], None)]
    assert "1 of 1" in _license_row(deps, exact).summary
    # A platform record never identifies the plain version.
    plain = [Dependency("rubygems", "nokogiri", "1.2.3", "Gemfile.lock")]
    assert "0 of 1" in _license_row(plain, exact).summary


def test_license_visibility_counts_workspace_links_apart_from_missing_licenses():
    # Issue #159 case 3: pnpm workspace "link:" packages are first-party, not missing.
    deps = [
        Dependency("npm", "@scope/shared", "link:non-registry", "pnpm-lock.yaml", "non_registry"),
        Dependency("npm", "curriculum", "link:non-registry", "pnpm-lock.yaml", "non_registry"),
        Dependency("npm", "left-pad", "1.3.0", "pnpm-lock.yaml"),
    ]
    licenses = [PackageLicense("left-pad", "npm", "1.3.0", ["WTFPL"], [], None)]
    row = _license_row(deps, licenses)
    assert row.level == 5
    assert "1 of 1" in row.summary
    assert "2 first-party or non-registry package(s)" in row.summary
    assert not row.examples
    only_local = _license_row(deps[:2], [])
    assert only_local.level is None
    assert "no usable license identifier" not in " ".join(e.detail for e in only_local.examples)


def test_package_key_drops_go_v_prefix_consistently():
    from codespyglass.priorities import _package_key

    assert _package_key("Go", "example.com/m", "v1.2.3") == ("go", "example.com/m", "1.2.3")
    assert _package_key("Go", "example.com/m", "1.2.3") == ("go", "example.com/m", "1.2.3")
    assert _package_key("npm", "m", "v1.2.3") == ("npm", "m", "v1.2.3")


def test_gem_prerelease_suffixes_are_not_platforms():
    from codespyglass.priorities import _rubygems_base_key

    assert _rubygems_base_key(("rubygems", "n", "1.19.4-x86_64-linux-gnu")) == (
        "rubygems",
        "n",
        "1.19.4",
    )
    for version in ("1.0.0-beta", "2.0.0-rc1", "1.0.0-pre", "1.2.3-1"):
        assert _rubygems_base_key(("rubygems", "n", version)) is None


def test_clean_advisory_grade_is_capped_when_inventory_has_records_osv_scanner_cannot_check():
    checked = Dependency("nuget", "Serilog", "2.10.0", "src/App/App.csproj", "declared")
    central = Dependency(
        "nuget",
        "Moq",
        "4.20.70",
        "Directory.Packages.props",
        "declared",
        ("Directory.Packages.props", "src/App/App.csproj"),
    )
    port = Dependency("vcpkg", "fmt", "unpinned", "vcpkg.json", "declared")
    unresolved = Dependency("nuget", "Not.Central", "unresolved", "src/App/App.csproj", "declared")

    clean = _row(
        "dependencies.known_advisories",
        dependencies=[checked],
        analyzers=_complete_dependencies(),
    )
    capped = _row(
        "dependencies.known_advisories",
        dependencies=[checked, central, port, unresolved],
        analyzers=_complete_dependencies(),
    )

    assert clean.level == 5
    assert capped.level == 3
    assert "3 inventoried package versions were not checked" in capped.summary
    assert {example.path for example in capped.examples} == {
        "Directory.Packages.props",
        "vcpkg.json",
        "src/App/App.csproj",
    }


def test_advisory_scan_gap_is_cleared_by_a_lockfile_record_and_ignores_vendored_records():
    central = Dependency(
        "nuget",
        "Moq",
        "4.20.70",
        "Directory.Packages.props",
        "declared",
        ("Directory.Packages.props", "src/App/App.csproj"),
    )
    locked = Dependency("nuget", "moq", "4.20.70", "src/App/packages.lock.json")
    vendored = Dependency(
        "vcpkg", "fmt", "unpinned", "third_party/x/vcpkg.json", "declared", origin="vendored"
    )

    row = _row(
        "dependencies.known_advisories",
        dependencies=[central, locked, vendored],
        analyzers=_complete_dependencies(),
    )

    assert row.level == 5


@pytest.mark.parametrize(
    "path",
    ["tests/hooks/hooks.test.js", "src/__tests__/app.ts", "pkg/server_test.go", "spec/a.spec.ts"],
)
def test_test_suites_do_not_grade_production_code_health(path):
    """#153: a large, branchy test suite must not set the Code health headlines."""
    production = _source(score=3, lines=12, nesting=1)
    suite = _source(path=path, score=292, lines=900, nesting=9)
    for metric_id in (
        "maintainability.branching",
        "maintainability.function_length",
        "maintainability.nesting",
    ):
        row = _row(metric_id, language_analysis=[production, suite])
        assert row.level == 5, metric_id
        assert all(example.path != path for example in row.examples)
        assert "1 test file(s) are not graded here" in row.coverage
    only_tests = _row("maintainability.branching", language_analysis=[suite])
    assert only_tests.level is None


def test_production_complexity_still_grades_low_beside_tests():
    row = _row(
        "maintainability.branching",
        language_analysis=[_source(score=292), _source(path="tests/a.test.js", score=1)],
    )
    assert row.level == 1 and row.examples[0].path == "src/main.ts"


def test_test_only_scope_says_so():
    row = _row(
        "maintainability.branching",
        language_analysis=[_source(path="tests/a.test.js", score=50)],
    )
    assert row.level is None and "Only test files (1)" in row.summary
