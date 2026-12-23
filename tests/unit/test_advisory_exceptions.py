"""Recorded advisory exceptions: formats, matching, and their effect on every report."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import date
from pathlib import Path
from time import perf_counter

import pytest

from codespyglass.advisory_exceptions import (
    AdvisoryException,
    ExceptionFileError,
    apply_exceptions,
    detect_exception_files,
    load_exception_file,
    parse_recheck_date,
)
from codespyglass.analyzers.osv_scanner import (
    OsvScanResult,
    Vulnerability,
    _osv_command,
    _restrict_to_scope,
    normalize_osv_results,
    vulnerability_key,
    vulnerability_paths,
)
from codespyglass.cli import main
from codespyglass.scan import write_scan

TODAY = date(2026, 12, 21)
CRITICAL = "GHSA-aaaa-aaaa-aaaa"
LOW = "GHSA-bbbb-bbbb-bbbb"
FUTURE, PAST = "2999-01-31", "2020-01-31"


def _vulnerability(advisory: str = CRITICAL, **changes) -> Vulnerability:
    base = Vulnerability(
        advisory_id=advisory,
        aliases=[],
        package="demo-package",
        ecosystem="npm",
        version="1.2.3",
        fixed_versions=[],
        affected_ranges=[],
        source_path="package-lock.json",
        summary=None,
        severity="high",
    )
    return replace(base, **changes)


def _no_rescan(_config: Path) -> OsvScanResult:
    raise AssertionError("no second lookup is needed")


def _apply(root: Path, vulnerabilities, *, paths=None, status="completed", rescan=_no_rescan):
    result = OsvScanResult(
        status, "online", vulnerabilities=list(vulnerabilities), vulnerability_paths=paths or {}
    )
    sources = [item.source_path for item in vulnerabilities if item.source_path]
    files = detect_exception_files(root, sources)
    return apply_exceptions(root, result, files, today=TODAY, rescan=rescan)


def _entries(tmp_path: Path, name: str, text: str) -> tuple[AdvisoryException, ...]:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return load_exception_file(path, tmp_path).entries


# --- formats ----------------------------------------------------------------------------


def test_osv_scanner_toml_reads_ignored_vulns(tmp_path):
    entries = _entries(
        tmp_path,
        "osv-scanner.toml",
        '[[IgnoredVulns]]\nid = "GO-2022-0968"\nignoreUntil = 2027-02-03\nreason = "No SSH"\n'
        '[[IgnoredVulns]]\nid = "CVE-2024-1111"\neffectiveUntil = 2027-02-03T00:00:00Z\n'
        '[[PackageOverrides]]\nname = "lib"\nignore = true\n',
    )
    assert [(item.ids, item.reason, item.recheck_on) for item in entries] == [
        (("GO-2022-0968",), "No SSH", date(2027, 2, 3)),
        (("CVE-2024-1111",), None, date(2027, 2, 3)),
    ]


def test_trivyignore_takes_the_comment_block_above_as_the_reason(tmp_path):
    entries = _entries(
        tmp_path,
        ".trivyignore",
        "# File header\n\n# Not reachable\n# from the API\nCVE-2024-1111 exp:2027-01-01\n"
        "CVE-2024-2222\n# Build only\nCVE-2024-3333\n\nCVE-2024-4444\nCVE-2024-5555 # Dev tool\n"
        "AVD-DS-0002\naws-account-id\n",
    )
    assert [(item.ids[0], item.reason) for item in entries] == [
        ("CVE-2024-1111", "Not reachable from the API"),
        ("CVE-2024-2222", "Not reachable from the API"),
        ("CVE-2024-3333", "Build only"),
        ("CVE-2024-4444", None),
        ("CVE-2024-5555", "Dev tool"),
    ]
    assert entries[0].recheck_on == date(2027, 1, 1)


def test_nsprc_reads_notes_expiry_and_inactive_entries(tmp_path):
    entries = _entries(
        tmp_path,
        ".nsprc",
        json.dumps(
            {
                CRITICAL: {"notes": "Server only", "expiry": 1893456000},
                "https://github.com/advisories/GHSA-cccc-cccc-cccc": "Accepted",
                LOW: {"active": False, "notes": "Off"},
                "1337": {"notes": "Old npm ID"},
            }
        ),
    )
    assert [(item.ids, item.reason) for item in entries] == [
        ((CRITICAL,), "Server only"),
        (("GHSA-cccc-cccc-cccc",), "Accepted"),
        ((), "Old npm ID"),
    ]
    assert entries[0].recheck_on == date(2030, 1, 1)
    assert "numeric npm advisory ID" in (entries[2].problem or "")


def test_audit_ci_reads_json5_packages_and_paths(tmp_path):
    entries = _entries(
        tmp_path,
        "audit-ci.json5",
        "{\n  // reviewed\n  $schema: 'https://example.com/x,}',\n  allowlist: [\n"
        "    'GHSA-aaaa-aaaa-aaaa', /* bare */\n"
        "    { axios: { active: true, notes: 'Internal, only', expiry: '20 November 2027 11:00' } },\n"
        '    { "GHSA-bbbb-bbbb-bbbb|vite>esbuild": { notes: "Dev" }, },\n  ],\n}\n',
    )
    assert [(item.ids, item.package, item.reason) for item in entries] == [
        ((CRITICAL,), None, None),
        ((), "axios", "Internal, only"),
        ((LOW,), None, "Dev"),
    ]
    assert entries[1].recheck_on == date(2027, 11, 20)
    assert "one dependency path" in (entries[2].problem or "")


def test_markdown_table_ignores_fences_comments_and_other_tables(tmp_path):
    entries = _entries(
        tmp_path,
        "ledger.md",
        "| Term | Meaning |\n|---|---|\n| CVE-2024-9999 | x |\n\n"
        "```\n| ID | Reason |\n|---|---|\n| CVE-2024-8888 | sample |\n```\n"
        "<!--\n| ID | Reason |\n|---|---|\n| CVE-2024-7777 | old |\n-->\n"
        "| Advisory ID | Package | Reason | Approved by | Re-check date |\n"
        "|:---|---|---|---|---:|\n"
        f"| [{CRITICAL}](https://github.com/advisories/{CRITICAL}), CVE-2024-1111 | `demo` "
        f"| a \\| b | Jane Roe | {FUTURE} |\n"
        "| GHSA-short | demo | typo | Jane Roe | |\n",
    )
    assert [(item.ids, item.package, item.reason) for item in entries] == [
        ((CRITICAL, "CVE-2024-1111"), "demo", "a | b"),
        (("GHSA-short",), "demo", "typo"),
    ]
    assert entries[1].problem == "its advisory ID was not recognised"
    assert "Jane" not in repr(entries)


def test_csv_table_accepts_semicolons_and_byte_order_mark(tmp_path):
    entries = _entries(
        tmp_path, "ledger.csv", f"\ufeffAdvisory;Reason;Expires\n{CRITICAL};Test, only;{FUTURE}\n"
    )
    assert entries[0].reason == "Test, only"
    assert entries[0].recheck_on == date(2999, 1, 31)


@pytest.mark.parametrize(
    ("value", "month_first", "expected"),
    [
        ("2027-01-31", False, date(2027, 1, 31)),
        ("2027/1/31", False, date(2027, 1, 31)),
        ("2027-01-31T13:51:50.417-07:00", False, date(2027, 1, 31)),
        ("31 January 2027", False, date(2027, 1, 31)),
        ("Jan 31, 2027", False, date(2027, 1, 31)),
        ("Sun, 31 Jan 2027 03:03:13 GMT", False, date(2027, 1, 31)),
        ("01/31/2027, 11:03:58", True, date(2027, 1, 31)),
        ("01/02/2027", False, None),  # day or month first is not known here
        ("2027-02-30", False, None),
        ("next quarter", False, None),
        (float("nan"), False, None),
        (True, False, None),
    ],
)
def test_recheck_dates_are_read_only_when_certain(value, month_first, expected):
    assert parse_recheck_date(value, month_first=month_first) == expected


def test_reason_masks_addresses_and_credentials_and_is_bounded(tmp_path):
    text = f"Agreed with jane.roe@example.com password=hunter2hunter2 {'long words ' * 60}"
    reason = _entries(tmp_path, "x.csv", f"advisory,reason\n{CRITICAL},{text}\n")[0].reason or ""
    assert "jane.roe" not in reason and "hunter2" not in reason
    assert len(reason) <= 300


@pytest.mark.parametrize(
    ("name", "content", "message"),
    [
        ("osv-scanner.toml", b"[[IgnoredVulns]\n", "not valid TOML"),
        (".nsprc", b"GHSA: [", "not valid JSON"),
        (".nsprc", b"[" * 100_000, "not valid JSON"),
        ("audit-ci.json", b'{"allowlist": 3}', "allowlist is not a list"),
        ("ledger.md", b"# Nothing here\n", "no table"),
        ("ledger.csv", b"\xff\xfe\x00", "not UTF-8"),
        ("ledger.csv", b"a" * (1024 * 1024 + 1), "larger than 1 MiB"),
        ("ledger.yaml", b"", "unsupported file"),
    ],
)
def test_a_named_file_that_cannot_be_used_is_an_error(tmp_path, name, content, message):
    (tmp_path / name).write_bytes(content)
    with pytest.raises(ExceptionFileError, match=message) as error:
        load_exception_file(tmp_path / name, tmp_path)
    assert str(tmp_path) not in str(error.value)


# --- finding files ----------------------------------------------------------------------


def test_detection_covers_manifest_folders_and_skips_links_and_excludes(tmp_path):
    root, outside = tmp_path / "repo", tmp_path / "outside"
    for folder in (root / "docs", root / "web", root / "old", root / "other", outside):
        folder.mkdir(parents=True)
    line = f"# Reviewed\n{CRITICAL}\n"
    for path in ("web/.trivyignore", "old/.trivyignore", "other/.trivyignore"):
        (root / path).write_text(line)
    (outside / ".trivyignore").write_text(line)
    (root / ".trivyignore").symlink_to(outside / ".trivyignore")
    (root / "docs/SECURITY-EXCEPTIONS.md").write_text(
        f"| ID | Reason |\n|---|---|\n| {LOW} | Reviewed |\n"
    )
    (root / "security-exceptions.md").write_text("# How we handle security exceptions\n")
    (root / ".nsprc").write_text("not: [json")
    found = detect_exception_files(
        root, ["web/package-lock.json", "old/package-lock.json"], excludes=("old",)
    )
    assert [(item.label, item.folder, item.error is None) for item in found] == [
        (".nsprc", "", False),
        ("docs/SECURITY-EXCEPTIONS.md", "", True),
        ("web/.trivyignore", "web", True),
    ]


# --- matching ---------------------------------------------------------------------------


def test_an_alias_accepts_every_record_of_the_same_vulnerability(tmp_path):
    (tmp_path / ".trivyignore").write_text("# Not used\nCVE-2024-1111\n")
    twins = [
        _vulnerability(CRITICAL, aliases=["CVE-2024-1111"]),
        _vulnerability("PYSEC-2024-1", aliases=["CVE-2024-1111"]),
    ]
    outcome = _apply(tmp_path, [*twins, _vulnerability(LOW)])
    assert [item.advisory_id for item in outcome.open] == [LOW]
    assert (outcome.section["open_count"], outcome.section["accepted_count"]) == (1, 1)


def test_package_column_limits_the_exception(tmp_path):
    (tmp_path / "advisory-exceptions.csv").write_text(
        f"advisory,package,reason\n{CRITICAL},demo-package@1.2.3,Reviewed\n{LOW},other,Reviewed\n"
    )
    outcome = _apply(
        tmp_path,
        [_vulnerability(), _vulnerability(version="2.0.0"), _vulnerability(LOW)],
    )
    assert [(item.advisory_id, item.version) for item in outcome.open] == [
        (CRITICAL, "2.0.0"),
        (LOW, "1.2.3"),
    ]
    assert [row["package"] for row in outcome.section["stale"]] == ["other"]


def test_npm_records_do_not_accept_other_ecosystems(tmp_path):
    (tmp_path / "audit-ci.json").write_text(
        json.dumps({"allowlist": [{"demo-package": {"notes": "Reviewed"}}]})
    )
    outcome = _apply(tmp_path, [_vulnerability(), _vulnerability(ecosystem="PyPI")])
    assert [item.ecosystem for item in outcome.open] == ["PyPI"]


@pytest.mark.parametrize(
    ("line", "status"),
    [
        (f"{CRITICAL},,2999-01-01", "no_reason"),
        (f"{CRITICAL},n/a,2999-01-01", "no_reason"),
        (f"{CRITICAL},Reviewed,2026-12-20", "lapsed"),
        (f"{CRITICAL},Reviewed,soon", "unusable"),
        (f"{CRITICAL},Reviewed,2026-12-21", None),
        (f"{CRITICAL},Reviewed,", None),
    ],
)
def test_only_a_reasoned_current_exception_is_applied(tmp_path, line, status):
    (tmp_path / "advisory-exceptions.csv").write_text(f"advisory,reason,re-check date\n{line}\n")
    outcome = _apply(tmp_path, [_vulnerability()])
    assert [row["status"] for row in outcome.section["not_applied"]] == ([status] if status else [])
    assert len(outcome.open) == (1 if status else 0)


def test_a_folder_record_does_not_accept_a_package_locked_elsewhere(tmp_path):
    (tmp_path / "web").mkdir()
    (tmp_path / "web/.trivyignore").write_text(f"# Reviewed\n{CRITICAL}\n")
    item = _vulnerability(source_path="web/package-lock.json")
    assert _apply(tmp_path, [item]).open == []
    paths = {vulnerability_key(item): ("api/package-lock.json", "web/package-lock.json")}
    outcome = _apply(tmp_path, [item], paths=paths)
    assert outcome.open == [item]
    assert outcome.section["not_applied"][0]["status"] == "outside_folder"


def test_an_incomplete_lookup_never_calls_an_exception_stale(tmp_path):
    (tmp_path / ".trivyignore").write_text(f"# Reviewed\n{CRITICAL}\n")
    section = _apply(tmp_path, [], status="partial").section
    assert section["stale"] == [] and len(section["not_checked"]) == 1


def test_advisories_hidden_by_osv_scanner_toml_are_listed(tmp_path):
    (tmp_path / "osv-scanner.toml").write_text(
        f'[[IgnoredVulns]]\nid = "{CRITICAL}"\nreason = "Reviewed"\n'
        f'[[IgnoredVulns]]\nid = "{LOW}"\n'
    )
    configs = []

    def rescan(config: Path) -> OsvScanResult:
        configs.append(config.read_text())
        found = [_vulnerability(), _vulnerability(LOW), _vulnerability("GHSA-cccc-cccc-cccc")]
        return OsvScanResult("completed", "online", vulnerabilities=found)

    outcome = _apply(tmp_path, [], rescan=rescan)
    assert configs == [""]
    assert [item.advisory_id for item in outcome.open] == [LOW]
    assert outcome.section["accepted_count"] == 1
    assert "1 further advisory match(es)" in outcome.section["notes"][0]

    failed = _apply(tmp_path, [], rescan=lambda _config: OsvScanResult("partial", "online"))
    assert failed.incomplete and not outcome.incomplete
    assert "did not complete" in failed.section["notes"][0]
    assert len(failed.section["not_checked"]) == 2 and not failed.section["stale"]


def test_config_replaces_the_scanned_trees_own_configuration():
    for major in (1, 2):
        command = _osv_command("osv", Path("/r"), "online", False, major, config=Path("/t/c.toml"))
        assert command[command.index("--config") + 1] == str(Path("/t/c.toml"))


# --- the whole scan ---------------------------------------------------------------------


def _project(root: Path) -> Path:
    root.mkdir()
    (root / "requirements.txt").write_text("demo-package==1.2.3\n")
    return root


def _fake_lookup(monkeypatch) -> None:
    def lookup(scan_root, *, mode, scope_paths=None, **_kwargs):
        payload = {
            "results": [
                {
                    "source": {"path": str(path)},
                    "packages": [
                        {
                            "package": {
                                "name": "demo-package",
                                "version": "1.2.3",
                                "ecosystem": "PyPI",
                            },
                            "vulnerabilities": [
                                {"id": advisory, "database_specific": {"severity": severity}}
                                for advisory, severity in ((CRITICAL, "CRITICAL"), (LOW, "LOW"))
                            ],
                        }
                    ],
                }
                for path in sorted(scan_root.rglob("requirements.txt"))
            ]
        }
        if scope_paths is not None:
            payload = _restrict_to_scope(payload, scan_root, scope_paths)
        return OsvScanResult(
            "completed",
            mode,
            "2.7.1",
            normalize_osv_results(payload, scan_root),
            vulnerability_paths=vulnerability_paths(payload, scan_root),
        )

    monkeypatch.setattr("codespyglass.scan.run_osv_scanner", lookup)


def _scan(root: Path, output: Path, **options) -> dict:
    write_scan(root, output, include_package_licenses=False, **options)
    return json.loads((output / "results.json").read_text(encoding="utf-8"))


def _grade(results: dict) -> dict:
    return next(
        row
        for row in results["priority_assessments"]
        if row["metric_id"] == "dependencies.known_advisories"
    )


def _ledger(recheck: str, *advisories: str) -> str:
    rows = "".join(f"| {item} | Not <b>reachable</b> | {recheck} |\n" for item in advisories)
    return f"| Advisory | Reason | Re-check date |\n|---|---|---|\n{rows}"


def _text(output: Path, name: str) -> str:
    return (output / name).read_text(encoding="utf-8")


def test_a_current_exception_is_accepted_and_the_grade_uses_the_rest(tmp_path, monkeypatch):
    _fake_lookup(monkeypatch)
    root = _project(tmp_path / "repo")
    (root / "advisory-exceptions.md").write_text(_ledger(FUTURE, CRITICAL, "CVE-2020-0001"))
    output = tmp_path / "out"
    results = _scan(root, output)
    section = results["advisory_exceptions"]
    assert (section["open_count"], section["accepted_count"]) == (1, 1)
    assert [row["advisory_id"] for row in results["vulnerabilities"]] == [LOW]
    grade = _grade(results)
    assert grade["level"] == 4
    assert "0 critical" in grade["summary"] and "1 more advisory match(es) are" in grade["summary"]
    assert "remediation_plan" not in results
    for name in ("report.html", "evidence.html", "report.md"):
        text = _text(output, name)
        assert "Accepted (recorded)" in text and FUTURE in text
        assert "Stale exceptions" in text and "CVE-2020-0001" in text
    for name in ("report.html", "evidence.html", "report.md"):
        assert "Not &lt;b&gt;reachable&lt;/b&gt;" in _text(output, name)


def test_a_lapsed_exception_counts_as_open_and_is_named(tmp_path, monkeypatch):
    _fake_lookup(monkeypatch)
    root = _project(tmp_path / "repo")
    (root / "advisory-exceptions.md").write_text(_ledger(PAST, CRITICAL))
    output = tmp_path / "out"
    results = _scan(root, output)
    section = results["advisory_exceptions"]
    assert (section["open_count"], section["accepted_count"]) == (2, 0)
    assert len(results["vulnerabilities"]) == 2
    assert _grade(results)["level"] == 1
    assert f"{CRITICAL}: its re-check date, {PAST}, has passed" in _grade(results)["summary"]
    for name in ("report.html", "evidence.html", "report.md"):
        assert "Exceptions not applied" in _text(output, name)


def test_every_match_accepted_is_not_reported_as_no_matches(tmp_path, monkeypatch):
    _fake_lookup(monkeypatch)
    root = _project(tmp_path / "repo")
    record = tmp_path / "record.md"
    record.write_text(_ledger(FUTURE, CRITICAL, LOW))
    output = tmp_path / "out"
    results = _scan(root, output, advisory_exceptions=record)
    assert _grade(results)["level"] == 5
    assert "found no open matches. 2 more advisory" in _grade(results)["summary"]
    assert "No advisories matched" not in _text(output, "evidence.html")
    assert "every match is accepted" in _text(output, "report.md")
    for name in ("report.html", "report.md", "results.json"):
        assert "returned no matches for the inventoried scope" not in _text(output, name)
    assert results["advisory_exceptions"]["files"][0]["path"] == "record.md"
    assert str(tmp_path) not in json.dumps(results["advisory_exceptions"])


def test_without_a_record_the_reports_do_not_change(tmp_path, monkeypatch):
    _fake_lookup(monkeypatch)
    root = _project(tmp_path / "repo")
    output = tmp_path / "out"
    results = _scan(root, output)
    assert "advisory_exceptions" not in results
    assert len(results["vulnerabilities"]) == 2
    assert "accepted" not in _grade(results)["summary"]
    for name in ("report.html", "evidence.html", "report.md"):
        assert "Accepted (recorded)" not in _text(output, name)


def test_a_repository_record_also_applies_in_child_project_reports(tmp_path, monkeypatch):
    _fake_lookup(monkeypatch)
    root = tmp_path / "repo"
    for name in ("one", "two"):
        (root / name).mkdir(parents=True)
        (root / name / "requirements.txt").write_text("demo-package==1.2.3\n")
        (root / name / "pyproject.toml").write_text(f'[project]\nname = "{name}"\n')
    (root / ".trivyignore").write_text(f"# Reviewed\n{CRITICAL}\n\n# Old\nCVE-2020-0001\n")
    output = tmp_path / "out"
    write_scan(root, output, include_package_licenses=False, report_layout="both")
    overall = json.loads(_text(output, "results.json"))["advisory_exceptions"]
    assert overall["accepted_count"] == 1 and len(overall["stale"]) == 1
    children = [
        json.loads(path.read_text(encoding="utf-8"))
        for path in sorted((output / "subprojects").glob("*/results.json"))
    ]
    with_matches = [child for child in children if child["vulnerabilities"]]
    assert len(with_matches) == 2
    for child in with_matches:
        assert [row["advisory_id"] for row in child["vulnerabilities"]] == [LOW]
        assert child["advisory_exceptions"]["stale"] == []


def test_cli_rejects_an_unusable_record_before_scanning(tmp_path, monkeypatch, capsys):
    root = _project(tmp_path / "repo")
    monkeypatch.setattr(
        "codespyglass.scan.collect_inventory", lambda *_a, **_k: pytest.fail("no analysis expected")
    )
    common = ["scan", str(root), "--output", str(tmp_path / "out"), "--no-developer-tracking"]
    common += ["--contact-name", "A", "--contact-email", "a@example.com"]
    assert main([*common, "--advisory-exceptions", str(tmp_path / "missing.csv")]) == 2
    assert "missing.csv: it is not a file" in capsys.readouterr().err
    sections = ["--section", "quality", "--advisory-exceptions", "x.csv"]
    assert main([*common, *sections]) == 2
    assert "needs --section dependencies" in capsys.readouterr().err
    assert main([*common, "--minimal", "--advisory-exceptions", "x.csv"]) == 2
    assert "needs the advisory lookup" in capsys.readouterr().err


# --- untrusted and ambiguous records ----------------------------------------------------


@pytest.mark.parametrize(
    "heading",
    [
        "Re-check date (YYYY-MM-DD)",
        "Expires on",
        "Review due",
        "Recheck-by date",
        "Accepted until",
        "Next review date",
        "Expiry (UTC)",
        "Valid through",
        "Approved expiry",
        "Accepted risk expires",
        "Accepted (expires)",
        "To be reviewed by",
        "Reason valid until",
        "Fix by",
        "Date",  # not known to be a re-check date, so not trusted either way
        "Planned",
    ],
)
def test_a_past_date_under_any_heading_keeps_the_advisory_open(tmp_path, heading):
    (tmp_path / "advisory-exceptions.csv").write_text(
        f"advisory,reason,{heading}\n{CRITICAL},Reviewed,{PAST}\n"
    )
    assert len(_apply(tmp_path, [_vulnerability()]).open) == 1


def test_the_date_an_exception_was_accepted_is_not_a_recheck_date(tmp_path):
    (tmp_path / "advisory-exceptions.csv").write_text(
        f"advisory,why accepted,date accepted,review by\n{CRITICAL},Reviewed,{PAST},{FUTURE}\n"
    )
    outcome = _apply(tmp_path, [_vulnerability()])
    assert outcome.open == []
    assert outcome.section["accepted"][0]["exception"]["recheck_on"] == FUTURE


@pytest.mark.parametrize(
    ("name", "text"),
    [
        (".trivyignore", f"# Reviewed\n{CRITICAL} exp: {PAST}\n"),
        ("advisory-exceptions.csv", f"advisory,reason,expires\n{CRITICAL},Reviewed,TODO\n"),
        (
            "advisory-exceptions.md",
            f"| CVE | Status | Reason |\n|---|---|---|\n| {CRITICAL} | OPEN - must fix | Bad |\n",
        ),
        *(
            ("advisory-exceptions.csv", f"advisory,reason,{heads}\n{CRITICAL},Reviewed,{cells}\n")
            for heads, cells in (
                ("accepted", "No"),
                ("approved?", "Rejected"),
                ("approval", "Rejected"),
                ("outcome", "Rejected"),
                ("revoked", "yes"),
                ("status,decision", "Accepted,Rejected"),
                ("re-check date,fix by", ",2020-01-01"),
                ("fix by", "Q1 2020"),
                ("期限", "2020-01-01"),
                ("", "Rejected"),
                ("reviewed", "No"),
                ("approved by", "rejected"),
                ("approved", "2026-01-05 revoked 2026-03-01"),
                ("expires", "2999-01-01 revoked"),
                ("version", "1.2.3"),
                ("expires", "31.01.2999"),
                ("owner", "Team A,and an extra cell"),
            )
        ),
        (
            "advisory-exceptions.csv",
            f"advisory,expires,review by,reason\n{CRITICAL},{FUTURE},{PAST},Reviewed\n",
        ),
    ],
)
def test_a_doubtful_record_keeps_the_advisory_open(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    outcome = _apply(tmp_path, [_vulnerability()])
    assert len(outcome.open) == 1 and outcome.section["not_applied"]


@pytest.mark.parametrize(("version", "accepted"), [("1.2.3", 1), ("9.9.9", 0), ("", 1)])
def test_a_version_column_limits_the_exception(tmp_path, version, accepted):
    (tmp_path / "advisory-exceptions.csv").write_text(
        f"#,advisory,ecosystem,package,version,reason\n1,{CRITICAL},npm,demo-package,{version},ok,\n"
    )
    outcome = _apply(tmp_path, [_vulnerability()])
    assert outcome.section["accepted_count"] == accepted


def test_familiar_extra_columns_do_not_block_an_exception(tmp_path):
    (tmp_path / "advisory-exceptions.csv").write_text(
        "advisory,severity,reason,owner,accepted,status,notes\n"
        f"{CRITICAL},High,Reviewed,Team A,{PAST},Accepted,see ticket\n"
    )
    assert _apply(tmp_path, [_vulnerability()]).open == []


def test_a_long_reason_without_spaces_is_kept(tmp_path):
    entries = _entries(tmp_path, ".trivyignore", f"# {'x.' * 1000}\nCVE-2024-1111\n")
    assert (entries[0].reason or "").startswith("x.x.")


def test_loose_json_does_not_join_separate_values(tmp_path):
    with pytest.raises(ExceptionFileError, match="not valid JSON"):
        _entries(tmp_path, ".nsprc", f'{{{LOW!r}: {{notes: "x", expiry: 1 2}}}}')


def test_osv_scanner_keys_are_read_without_regard_to_case(tmp_path):
    entries = _entries(
        tmp_path, "osv-scanner.toml", f'[[ignoredvulns]]\nID = "{LOW}"\nignoreuntil = {PAST}\n'
    )
    assert entries[0].recheck_on == date(2020, 1, 31)


def test_a_list_of_open_vulnerabilities_is_not_a_record_of_accepted_ones(tmp_path):
    (tmp_path / "docs").mkdir()
    text = f"| CVE | Status | Notes |\n|---|---|---|\n| {CRITICAL} | OPEN | Exploitable |\n"
    for name in ("security-ledger.md", "vulnerability-ledger.md", "security-exceptions.md"):
        (tmp_path / "docs" / name).write_text(text)
    outcome = _apply(tmp_path, [_vulnerability()])
    assert len(outcome.open) == 1 and outcome.section is None


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("osv-scanner.toml", f'[[IgnoredVulns]]\nid = "{LOW}"\nignoreUntil = {"9" * 5000}\n'),
        ("osv-scanner.toml", "a=" + "[" * 20_000),
        (".nsprc", f'{{"{LOW}": {{"notes": "x", "expiry": {"9" * 5000}}}}}'),
        (
            "osv-scanner.toml",
            (
                f'[[IgnoredVulns]]\nid = "{LOW}"\nreason = "x"\n'
                "ignoreUntil = 0001-01-01T00:00:00+14:00\n"
            ),
        ),
        (".nsprc", f'{{"{LOW}|\\ud800": {{"notes": "bad \\ud800 text"}}}}'),
    ],
)
def test_a_malformed_record_never_stops_a_scan(tmp_path, monkeypatch, name, text):
    _fake_lookup(monkeypatch)
    root = _project(tmp_path / "repo")
    (root / name).write_text(text)
    results = _scan(root, tmp_path / "out")
    assert len(results["vulnerabilities"]) == 2
    section = results["advisory_exceptions"]
    assert (
        section["not_applied"]
        or section["files"][0]["error"] == "it is malformed"
        or ("not valid" in section["files"][0]["error"])
    )


@pytest.mark.parametrize(
    ("name", "text"),
    [
        (".nsprc", "a" * 900_000),
        (".nsprc", "/* " * 300_000),
        (".nsprc", '"' + '\\"' * 400_000),
        (
            ".nsprc",
            "{" + ",".join(f'"GHSA-aaaa-aaaa-{i:04d}":"{"a" * 6000}"' for i in range(150)) + "}",
        ),
        ("advisory-exceptions.csv", "id,reason" + ",x" * 300_000 + "\nCVE-2024-1111,a" * 20_000),
        (".trivyignore", "# " + "a" * 6000 + "\n" + "CVE-2024-1111\n" * 4000),
        (
            "advisory-exceptions.md",
            "| ID | Package | Reason |\n|---|---|---|\n| x | " + "[" * 900_000,
        ),
    ],
)
def test_large_hostile_records_are_read_in_reasonable_time(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    started = perf_counter()
    detect_exception_files(tmp_path)
    assert perf_counter() - started < 20  # each took minutes to hours before


def test_identifying_text_outside_the_reason_is_masked_too(tmp_path, monkeypatch):
    _fake_lookup(monkeypatch)
    root = _project(tmp_path / "repo")
    (root / "audit-ci.json").write_text(
        json.dumps({"allowlist": [{f"{LOW}|a> bob@corp.example /home/alice/x": {"notes": "n"}}]})
    )
    (root / "advisory-exceptions.csv").write_text(
        f"advisory,reason\n{CRITICAL},see /home/alice/work and https://example.com/t/1\n"
        "owner carol@corp.example token=abcd1234efgh5678,x\n"
    )
    output = tmp_path / "out"
    results = _scan(root, output)
    reason = results["advisory_exceptions"]["accepted"][0]["exception"]["reason"]
    assert reason == "see [path] and https://example.com/t/1"
    for name in ("results.json", "report.html", "report.md", "evidence.html"):
        text = _text(output, name)
        for value in ("bob@", "carol@", "home/alice", "abcd1234efgh5678"):
            assert value not in text


def test_a_failed_second_lookup_is_not_a_clean_grade(tmp_path, monkeypatch):
    root = _project(tmp_path / "repo")
    (root / "osv-scanner.toml").write_text(
        f'[[IgnoredVulns]]\nid = "{CRITICAL}"\nignoreUntil = {PAST}\n'
    )

    def lookup(_root, *, mode, config=None, **_kwargs):
        if config is not None:
            raise OSError("scanner disappeared")
        return OsvScanResult("completed", mode, "2.7.1")

    monkeypatch.setattr("codespyglass.scan.run_osv_scanner", lookup)
    output = tmp_path / "out"
    results = _scan(root, output)
    assert _grade(results)["level"] is None
    status = {row["name"]: row["status"] for row in results["analyzers"]}
    assert status["vulnerability_lookup"] == "partial"
    assert "No advisories matched" not in _text(output, "evidence.html")

    # The same holds for a crash, and in a collection's report for the root folder.
    def broken(**_kwargs):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr("codespyglass.advisory_exceptions._advisory_groups", broken)
        assert _grade(_scan(root, tmp_path / "crash"))["level"] is None
    (root / "nested").mkdir()
    (root / "nested" / "pyproject.toml").write_text('[project]\nname = "nested"\n')
    both = tmp_path / "both"
    write_scan(root, both, include_package_licenses=False, report_layout="both")
    child = json.loads(_text(both, "subprojects/root/results.json"))
    assert _grade(child)["level"] is None
    assert "did not complete" in child["advisory_exceptions"]["notes"][0]


def test_a_subprojects_only_index_lists_exceptions_no_project_matched(tmp_path, monkeypatch):
    _fake_lookup(monkeypatch)
    root = tmp_path / "repo"
    for name in ("one", "two"):
        (root / name).mkdir(parents=True)
        (root / name / "requirements.txt").write_text("demo-package==1.2.3\n")
        (root / name / "pyproject.toml").write_text(f'[project]\nname = "{name}"\n')
    (root / ".trivyignore").write_text(f"# Reviewed\n{CRITICAL}\nCVE-2020-0001\n")
    (root / ".nsprc").write_text(json.dumps({"1337": "Old", LOW: "npm only"}))
    (root / "advisory-exceptions.csv").write_text(f"advisory,reason\n{CRITICAL},Again\n")
    output = tmp_path / "out"
    write_scan(root, output, include_package_licenses=False, report_layout="subprojects")
    section = json.loads(_text(output, "collection.json"))["advisory_exceptions"]
    assert [row["advisory_ids"] for row in section["stale"]] == [[LOW], ["CVE-2020-0001"]]
    assert [row["package"] for row in section["not_applied"]] == ["1337"]
    assert "Stale exceptions" in _text(output, "report.html")
