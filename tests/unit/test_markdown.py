from codespyglass.models import AnalyzerStatus, Evidence, Finding
from codespyglass.renderers.markdown import render_report


def test_report_escapes_untrusted_markdown_without_changing_identity_tokens():
    finding = Finding(
        id="TEST-001",
        category="test",
        title="Input <script>alert(1)</script>\n## Forged heading",
        summary="Developer DEV-123 contributed; see [unsafe](javascript:alert(1)).",
        evidence=[Evidence(kind="file", path="folder/`name|file.py", detail="line 2\n# injected")],
        limitations=["Review <carefully> before sharing."],
    )

    report = render_report("sample`project", [], findings=[finding])

    assert "<script>" not in report
    assert "\n## Forged heading" not in report
    assert "### test" in report
    assert (
        "#### Input &lt;script&gt;alert\\(1\\)&lt;/script&gt; ## Forged heading (`TEST-001`)"
        in report
    )
    assert "Developer DEV-123 contributed; see \\[unsafe\\]" in report
    assert "- Evidence: ``folder/`name|file.py`` — line 2 # injected" in report
    assert "- Limitation: Review &lt;carefully&gt; before sharing." in report
    assert "DEV-123" in report
    assert "javascript:alert(1)" not in report
    assert "``folder/`name|file.py``" in report


def test_report_compacts_line_counts_without_changing_coordinates_or_file_names():
    from codespyglass.analyzers.inventory import FileInventory

    item = FileInventory("src/release 123 lines.py", "Python", 12_345, 1, 12_346, 30_000)
    finding = Finding(
        id="TEST-LOC",
        category="test",
        title="Recorded line count",
        summary="Observed 12,345 nonblank lines.",
        evidence=[Evidence(kind="file", path=item.path, detail="12,345 lines at line 42")],
    )
    report = render_report("sample", [item], findings=[finding])
    assert "Nonblank physical lines (LOC): 12k" in report
    assert "Observed 12k nonblank lines." in report
    assert "12k lines at line 42" in report
    assert "src/release 123 lines.py" in report
    assert item.loc == 12_345


REPORT_BUDGET_BYTES = 1_000_000


def test_large_result_keeps_report_md_under_budget_and_findings_md_complete():
    from codespyglass.renderers.markdown import (
        MAX_MARKDOWN_EXAMPLES,
        render_findings_report,
    )

    findings = [
        Finding(
            id=f"QUALITY-{index:03d}",
            category=f"category-{index % 5}",
            title=f"Finding {index}",
            summary="Many files are affected.",
            evidence=[
                Evidence(
                    kind="file",
                    path=f"src/module_{index}/deep/directory/file_{row:05d}.py",
                    detail=f"value {row}",
                )
                for row in range(4_000)
            ],
            limitations=["Heuristic."],
        )
        for index in range(1, 50)
    ]
    report = render_report("sample", [], findings=findings)
    complete = render_findings_report("sample", findings)

    assert len(report.encode("utf-8")) < REPORT_BUDGET_BYTES
    assert report.count("- Evidence: ") == 49 * MAX_MARKDOWN_EXAMPLES
    assert report.count("more evidence record(s) of 4,000") == 49
    assert "(findings.md#finding-" in report
    assert "[Every finding with its complete evidence list](findings.md)" in report
    assert complete.count("- Evidence: ") == 49 * 4_000
    for finding in findings:
        assert f"(`{finding.id}`)" in complete
        for evidence in (finding.evidence[0], finding.evidence[-1]):
            assert f"`{evidence.path}`" in complete
    assert "- Evidence records: 196,000" in complete


def test_report_lists_every_record_when_under_the_example_limit():
    finding = Finding(
        id="TEST-002",
        category="test",
        title="Small",
        summary="Two files.",
        evidence=[Evidence(kind="file", path="a.py"), Evidence(kind="file", path="b.py")],
    )
    report = render_report("sample", [], findings=[finding])
    assert report.count("- Evidence: ") == 2
    assert "more evidence record(s)" not in report


def test_report_caps_advisory_and_license_tables_and_points_to_full_records():
    from codespyglass.analyzers.osv_scanner import Vulnerability
    from codespyglass.analyzers.package_licenses import DeclaredPackageLicense
    from codespyglass.renderers.markdown import MAX_MARKDOWN_TABLE_ROWS

    vulnerabilities = [
        Vulnerability(
            advisory_id=f"PYSEC-2026-{index}",
            aliases=[],
            package=f"pkg{index:04d}",
            ecosystem="PyPI",
            version="1.0",
            fixed_versions=["1.1"],
            affected_ranges=[],
            source_path="requirements.txt",
            summary="Issue",
            severity="CRITICAL" if index == 299 else "LOW",
        )
        for index in range(300)
    ]
    declared = [
        DeclaredPackageLicense("npm", f"lib{index:04d}", "1.0", "MIT", "package.json", "high")
        for index in range(250)
    ]
    report = render_report(
        "sample", [], vulnerabilities=vulnerabilities, declared_package_licenses=declared
    )
    assert report.count("| PyPI:pkg") == MAX_MARKDOWN_TABLE_ROWS
    assert "PyPI:pkg0299" in report  # the critical match sorts first and is kept
    assert f"The {MAX_MARKDOWN_TABLE_ROWS} most severe of 300 advisory matches" in report
    assert report.count("| npm | lib") == MAX_MARKDOWN_TABLE_ROWS
    assert f"The first {MAX_MARKDOWN_TABLE_ROWS} of 250 manifest declarations" in report


def test_findings_report_names_analyzers_whose_findings_were_not_produced():
    from codespyglass.renderers.markdown import render_findings_report

    complete = render_findings_report(
        "sample",
        [],
        [
            AnalyzerStatus("git_history", "partial", "git_history timed out after 60 s."),
            AnalyzerStatus("inventory", "completed", "read 3 files"),
            AnalyzerStatus("tests_docs", "failed", None),
        ],
    )

    assert "## Analyzers with incomplete results" in complete
    assert "- `git_history` (partial): git\\_history timed out after 60 s." in complete
    assert "inventory" not in complete
    assert (
        "- `tests_docs` (failed): Review the check scope and complete the missing evidence."
        in complete
    )
    assert "## Analyzers with incomplete results" not in render_findings_report("sample", [])
