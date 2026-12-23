"""Offline CLI scans reconcile language packs, scope, privacy, and report coverage."""

import json
import shutil
from html.parser import HTMLParser
from pathlib import Path

from codespyglass.cli import main

FIXTURES = Path(__file__).parents[1] / "fixtures" / "languages"
PACK_NAMES = {
    "python": "Python",
    "javascript": "JavaScript",
    "java": "Java",
    "csharp": "C#",
    "typescript": "TypeScript",
    "php": "PHP",
}


class _LanguageTable(HTMLParser):
    def __init__(self):
        super().__init__()
        self.active = False
        self.cell = None
        self.row = []
        self.rows = []

    def handle_starttag(self, tag, attrs):
        if tag == "div" and dict(attrs).get("aria-label") == "Language pack metrics table":
            self.active = True
        if self.active and tag == "tr":
            self.row = []
        if self.active and tag == "td":
            self.cell = ""

    def handle_data(self, data):
        if self.cell is not None:
            self.cell += data

    def handle_endtag(self, tag):
        if self.active and tag == "td":
            self.row.append(self.cell)
            self.cell = None
        if self.active and tag == "tr" and self.row:
            self.rows.append(self.row)
        if self.active and tag == "table":
            self.active = False


def _scan(project, output, *extra):
    assert main(["scan", str(project), "--minimal", "--output", str(output), *extra]) == 0
    return json.loads((output / "results.json").read_text(encoding="utf-8"))


def _portable(language, destination):
    cases = json.loads((FIXTURES / language / "conformance.json").read_text(encoding="utf-8"))
    portable = next(case for case in cases["cases"] if case["kind"] == "portable")
    source = FIXTURES / language / portable["path"]
    shutil.copyfile(source, destination)


def _assert_report_table(output, summaries):
    def displayed(row, field):
        if row[field] is not None:
            return str(row[field])
        key = (
            "security.code.candidates"
            if field == "security_candidates"
            else "complexity.functions.count"
        )
        return "not applicable" if row["capabilities"][key] == "not_applicable" else "unknown"

    expected = [
        [
            row["name"],
            row["status"],
            f"{row['files_analyzed']}/{row['files_total']}",
            displayed(row, "functions"),
            displayed(row, "hotspots"),
            displayed(row, "security_candidates"),
        ]
        for row in summaries
    ]
    html_table = _LanguageTable()
    html_table.feed((output / "report.html").read_text(encoding="utf-8"))
    assert html_table.rows == expected
    markdown = (output / "report.md").read_text(encoding="utf-8")
    section = markdown.split("## Language pack metrics", 1)[1].split("\n## ", 1)[0]
    markdown_rows = [
        [cell.strip() for cell in line.strip("|").split("|")]
        for line in section.splitlines()
        if line.startswith("| ") and not line.startswith("| Language |")
    ]
    assert markdown_rows == expected


def test_six_language_cli_scan_reconciles_portable_metrics_and_reports(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    suffixes = {
        "python": ".py",
        "javascript": ".js",
        "java": ".java",
        "csharp": ".cs",
        "typescript": ".ts",
        "php": ".php",
    }
    for language, suffix in suffixes.items():
        path = project / f"sample{suffix}"
        _portable(language, path)
        comment = "#" if language == "python" else "//"
        with path.open("a", encoding="utf-8") as stream:
            stream.write(f"\n{comment} codespyglass-private-source-marker\n")
    (project / "other.h").write_text("int ambiguous_header;\n", encoding="utf-8")
    output = tmp_path / "output"
    payload = _scan(project, output)
    analysis = payload["language_analysis"]
    assert analysis["contract_version"] == "2.1"
    assert analysis["metric_profile"] == "per-pack-capabilities-v2"
    assert set(analysis["metric_profiles"]) == {
        "syntax-decisions-v1",
        "sql-static-v1",
        "infrastructure-static-v1",
    }
    assert set(analysis["metric_ids"]) >= {
        "complexity.functions.count",
        "complexity.cyclomatic.syntax",
        "complexity.function.physical_lines",
        "complexity.nesting.syntax",
        "security.code.candidates",
    }
    assert {
        row["language"]: row["name"] for row in analysis["summary"] if row["language"] in PACK_NAMES
    } == PACK_NAMES
    manifests = {pack["id"]: pack for pack in analysis["packs"]}
    for row in analysis["summary"]:
        if row["language"] not in PACK_NAMES:
            assert row["status"] == "skipped"
            assert row["files_total"] == 0
            continue
        assert row["status"] == "completed"
        assert row["files_analyzed"] == row["files_total"] == row["functions"] == 1
        assert row["hotspots"] == row["security_candidates"] == 0
    assert len(analysis["files"]) == 6
    for file in analysis["files"]:
        assert file["status"] == "completed"
        assert file["parser"] == manifests[file["language"]]["parser"]["name"]
        assert file["parser_version"] not in {"", "unavailable"}
        assert len(file["functions"]) == 1
        assert file["functions"][0]["cyclomatic"] == 5
        assert file["functions"][0]["nesting"] == 3
        assert file["security"] == []
    assert (
        next(file for file in payload["files"] if file["path"] == "other.h")["language"] == "C/C++"
    )
    assert "other.h" not in {file["path"] for file in analysis["files"]}
    assert "codespyglass-private-source-marker" not in json.dumps(payload)
    assert "not a control-flow-graph metric" in analysis["limitations"]
    assert payload["scope"]["analysis_profile"] == "minimal"
    _assert_report_table(output, analysis["summary"])


def test_malformed_and_binary_files_keep_unknowns_and_other_pack_results(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    _portable("python", project / "valid.py")
    (project / "broken.ts").write_text(
        "function broken( { const value = 'codespyglass-private-marker';", encoding="utf-8"
    )
    (project / "binary.ts").write_bytes(b"\x00codespyglass-private-binary-marker")
    output = tmp_path / "output"
    payload = _scan(project, output)
    analysis = payload["language_analysis"]
    rows = {row["language"]: row for row in analysis["summary"]}
    assert rows["python"]["status"] == "completed"
    assert rows["python"]["functions"] == 1
    assert rows["typescript"]["status"] == "partial"
    assert rows["typescript"]["files_total"] == 2
    assert rows["typescript"]["files_analyzed"] == 0
    assert rows["typescript"]["functions"] is None
    assert rows["typescript"]["security_candidates"] is None
    for file in analysis["files"]:
        if file["language"] == "typescript":
            assert file["status"] == "partial"
            assert file["functions"] is None and file["security"] is None
            assert file["reason"]
    inventory = {file["path"]: file for file in payload["files"]}
    assert inventory["binary.ts"]["is_binary"] is True
    assert "codespyglass-private" not in json.dumps(payload)
    statuses = {item["name"]: item["status"] for item in payload["analyzers"]}
    assert statuses["language.python"] == "completed"
    assert statuses["language.typescript"] == "partial"
    _assert_report_table(output, analysis["summary"])


def test_scope_flags_reconcile_shared_and_legacy_python_analyzers(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    _portable("python", project / "visible.py")
    hidden = project / ".hidden"
    hidden.mkdir()
    (hidden / "candidate.py").write_text("eval('1 + 1')\n", encoding="utf-8")
    _portable("javascript", hidden / "hidden.js")
    ignored = project / "ignored"
    ignored.mkdir()
    (ignored / "candidate.py").write_text("eval('1 + 1')\n", encoding="utf-8")
    output = project / "reports"
    payload = _scan(project, output, "--exclude", "ignored/**")
    assert {file["path"] for file in payload["language_analysis"]["files"]} == {"visible.py"}
    assert all(finding["id"] != "SEC-PY-DYNAMIC-EXEC-001" for finding in payload["findings"])
    payload = _scan(project, output, "--exclude", "ignored/**", "--include-hidden", "--force")
    assert {file["path"] for file in payload["language_analysis"]["files"]} == {
        "visible.py",
        ".hidden/candidate.py",
        ".hidden/hidden.js",
    }
    legacy = next(
        finding for finding in payload["findings"] if finding["id"] == "SEC-PY-DYNAMIC-EXEC-001"
    )
    assert {evidence["path"] for evidence in legacy["evidence"]} == {".hidden/candidate.py"}
    shared = next(
        file
        for file in payload["language_analysis"]["files"]
        if file["path"] == ".hidden/candidate.py"
    )
    assert shared["security"] == [{"rule_id": "SEC-PY-DYNAMIC-EXEC-001", "line": 1}]
    assert not any(file["path"].startswith("reports/") for file in payload["files"])
    assert not any(file["path"].startswith("ignored/") for file in payload["files"])


def test_output_at_scan_root_does_not_change_language_scope_on_repeat(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    _portable("python", project / "module.py")
    _portable("javascript", project / "module.js")
    first = _scan(project, project)
    repeated = _scan(project, project, "--force")
    assert first["language_analysis"] == repeated["language_analysis"]
    assert {file["path"] for file in repeated["files"]} == {"module.py", "module.js"}
    assert {"results.json", "report.html", "report.md", "files.csv"} <= set(
        repeated["scope"]["excluded_output_paths"]
    )
    assert all(file["status"] == "completed" for file in repeated["language_analysis"]["files"])
