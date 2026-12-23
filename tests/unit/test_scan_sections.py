"""Selected report pieces authorize only their required collectors and lookups."""

import json
import subprocess
from pathlib import Path

import pytest

from codespyglass.analyzers.dependencies import Dependency
from codespyglass.analyzers.osv_scanner import OsvScanResult, run_osv_scanner
from codespyglass.languages.runner import analyze_source
from codespyglass.scan import write_scan


def _project(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "main.py").write_text("def run(value):\n    return eval(value)\n")
    (root / "README.md").write_text("Project documentation\n")
    (root / "requirements.txt").write_text("demo-package==1.2.3\n")
    return root


@pytest.mark.parametrize(
    "selected",
    [
        "composition",
        "quality",
        "security",
        "dependencies",
        "licenses",
        "tests",
        "documentation",
        "architecture",
        "ai-readiness",
        "repository",
        "developers",
        "extras",
    ],
)
def test_unselected_independent_collectors_are_never_invoked(tmp_path, monkeypatch, selected):
    root = _project(tmp_path)
    called = []
    required = {
        "analyze_language_bundle": {"composition", "quality", "security", "architecture"},
        "analyze_ai_readiness": {"ai-readiness"},
        "classify_application_layers": {"architecture"},
        "analyze_repository": {"repository"},
        "analyze_python_complexity": {"quality"},
        "analyze_python_security": {"security"},
        "review_secrets_and_crypto": {"security"},
        "analyze_license_files": {"licenses"},
        "analyze_tests_docs": {"tests", "documentation"},
        "analyze_git_history_detail": {"repository"},
        "collect_repository_activity": {"repository"},
        "analyze_process_artifacts": {"repository"},
        "discover_dependencies": {"dependencies", "licenses", "architecture"},
        "discover_declared_package_licenses": {"licenses"},
        "analyze_observability_standards": {"architecture"},
        "analyze_data_layer": {"architecture"},
        "analyze_frontend_accessibility": {"architecture"},
        "collect_developer_report": {"developers"},
        "build_composition_graph": {"composition", "architecture"},
    }

    def forbidden(name):
        def fail(*args, **kwargs):
            called.append(name)
            raise AssertionError("An unselected collector ran")

        return fail

    for name, sections in required.items():
        if selected not in sections:
            monkeypatch.setattr("codespyglass.scan." + name, forbidden(name))
    monkeypatch.setattr("codespyglass.scan.run_osv_scanner", forbidden("online_lookup"))
    monkeypatch.setattr(
        "codespyglass.optional_tools.run_optional_tools", forbidden("external_tools")
    )
    output = tmp_path / "report"
    write_scan(
        root,
        output,
        report_sections=(selected,),
        vulnerability_mode=None,
        developer_pseudonyms=True,
        external_tools=() if selected == "extras" else ("ruff",),
    )
    assert called == []
    data = json.loads((output / "results.json").read_text())
    assert data["files"]
    statuses = {row["name"]: row for row in data["analyzers"]}
    if selected != "developers":
        assert data["developer_activity"] is None
        assert statuses["developer_activity"]["status"] == "skipped"
        assert "Not requested" in statuses["developer_activity"]["message"]
    if selected != "repository":
        assert statuses["repository_activity"]["status"] == "skipped"
        assert data["repository_activity"]["repositories"] == []
    if selected != "dependencies":
        assert statuses["vulnerability_lookup"]["status"] == "skipped"
        assert "Not requested" in statuses["vulnerability_lookup"]["message"]


def test_omitted_developers_do_not_validate_private_inputs_or_create_decoder(tmp_path):
    root = _project(tmp_path)
    output = tmp_path / "report"
    decoder = root / "private.csv"  # Invalid for an enabled decoder; ignored when omitted.
    write_scan(
        root,
        output,
        report_sections=("documentation",),
        identity_seed="unused synthetic seed",
        identity_mapping_path=tmp_path / "missing-map.json",
        developer_decoder_path=decoder,
        developer_handle_mapping_path=tmp_path / "missing-handles.json",
        resolve_github_handles=True,
    )
    assert not decoder.exists()
    assert not (output / "developer-identities.enc.json").exists()
    data = json.loads((output / "results.json").read_text())
    priorities = {row["metric_id"]: row for row in data["priority_assessments"]}
    assert priorities["testing.coverage_evidence"]["level"] is None
    assert priorities["testing.coverage_evidence"]["summary"] == "Not requested for this scan."
    assert priorities["documentation.entry_points"]["summary"] != "Not requested for this scan."
    assert not any(row["category"] == "testing" for row in data["findings"])


@pytest.mark.parametrize("quality,security", [(False, False), (True, False), (False, True)])
def test_shared_parser_does_not_run_unselected_metric_families(monkeypatch, quality, security):
    calls = []

    def forbidden(*args):
        calls.append(True)
        raise AssertionError("Unselected metric family ran")

    if not quality:
        monkeypatch.setattr("codespyglass.languages.python.complexity.measure_functions", forbidden)
    if not security:
        monkeypatch.setattr("codespyglass.languages.python.security.find_signals", forbidden)
    result = analyze_source(
        "python",
        b"def run(value):\n    return eval(value)\n",
        path="main.py",
        include_quality=quality,
        include_security=security,
        include_structure=False,
    )
    assert calls == [] and result.parsed and result.status == "completed"
    assert (result.functions is not None) == quality
    assert (result.security is not None) == security
    if not quality:
        assert all(
            value.value is None and "Not requested" in value.reason
            for value in result.metrics
            if value.metric_id.startswith("complexity.")
        )
    if not security:
        metric = next(
            value for value in result.metrics if value.metric_id == "security.code.candidates"
        )
        assert metric.value is None and "Not requested" in metric.reason


def test_security_only_never_runs_online_lookup_even_with_default_network_flags(
    tmp_path, monkeypatch
):
    calls = []
    monkeypatch.setattr(
        "codespyglass.scan.run_osv_scanner", lambda *args, **kwargs: calls.append(kwargs)
    )
    write_scan(_project(tmp_path), tmp_path / "report", report_sections=("security",))
    assert calls == []


def test_licenses_only_uses_metadata_without_invoking_advisory_scanner(tmp_path, monkeypatch):
    root = _project(tmp_path)
    metadata_requests = []

    def metadata(dependencies, **kwargs):
        metadata_requests.extend(dependencies)
        return [], "completed", "Selected dependency license metadata collected.", []

    def no_process(*args, **kwargs):
        raise AssertionError("Advisory scanner process must not run")

    monkeypatch.setattr(
        "codespyglass.analyzers.osv_scanner._deps_dev_http_batch_fallback", metadata
    )
    # The real metadata route is replaced above, so any remaining process is OSV or Git.
    monkeypatch.setattr("codespyglass.analyzers.osv_scanner.subprocess.run", no_process)
    write_scan(root, tmp_path / "report", report_sections=("licenses",))
    assert [dependency.name for dependency in metadata_requests] == ["demo-package"]
    data = json.loads((tmp_path / "report" / "results.json").read_text())
    assert data["vulnerabilities"] == []
    statuses = {row["name"]: row for row in data["analyzers"]}
    assert statuses["vulnerability_lookup"]["status"] == "skipped"
    assert statuses["package_license_lookup"]["status"] == "completed"


def test_dependency_only_online_lookup_explicitly_omits_license_metadata(tmp_path, monkeypatch):
    calls = []

    def lookup(*args, **kwargs):
        calls.append(kwargs)
        return OsvScanResult("completed", "online")

    monkeypatch.setattr("codespyglass.scan.run_osv_scanner", lookup)
    write_scan(_project(tmp_path), tmp_path / "report", report_sections=("dependencies",))
    assert len(calls) == 1
    assert calls[0]["include_vulnerabilities"] is True
    assert calls[0]["include_licenses"] is False


def test_direct_license_metadata_route_preserves_records_without_advisory_activity(
    tmp_path, monkeypatch
):
    dependency = Dependency("npm", "demo", "1.2.3", "package-lock.json")
    requests = []
    key = {"system": "NPM", "name": "demo", "version": "1.2.3"}

    def metadata_request(command, **kwargs):
        requests.append(command)
        assert command[0] == "managed-curl"
        assert command[-1] == "https://api.deps.dev/v3alpha/versionbatch"
        assert json.loads(kwargs["input"])["requests"] == [{"versionKey": key}]
        response = {
            "responses": [
                {
                    "request": {"versionKey": key},
                    "version": {"versionKey": key, "licenses": ["MIT"]},
                }
            ]
        }
        return subprocess.CompletedProcess(command, 0, json.dumps(response) + "\n200", "")

    monkeypatch.setattr("codespyglass.analyzers.osv_scanner.shutil.which", lambda _: "managed-curl")
    monkeypatch.setattr("codespyglass.analyzers.osv_scanner.subprocess.run", metadata_request)
    result = run_osv_scanner(
        Path(tmp_path),
        mode="online",
        include_licenses=True,
        include_vulnerabilities=False,
        dependencies=[dependency],
    )
    assert result.vulnerabilities == []
    assert len(requests) == len(result.licenses) == 1
    assert result.licenses[0].package == "demo"
    assert result.licenses[0].licenses == ["MIT"]
    assert result.license_status == "completed"


def test_documentation_only_does_not_read_or_parse_test_coverage(tmp_path, monkeypatch):
    root = _project(tmp_path)
    (root / "coverage.xml").write_text("not a coverage document")
    calls = []

    def forbidden(*args, **kwargs):
        calls.append(True)
        raise AssertionError("Unselected coverage parser ran")

    monkeypatch.setattr("codespyglass.analyzers.tests_docs._coverage_totals", forbidden)
    write_scan(root, tmp_path / "report", report_sections=("documentation",))
    assert calls == []
    data = json.loads((tmp_path / "report" / "results.json").read_text())
    assert not any(finding["category"] == "testing" for finding in data["findings"])
    status = next(row for row in data["analyzers"] if row["name"] == "tests_docs_discovery")
    assert status["status"] == "completed"


def test_collection_passes_section_selection_to_every_child(tmp_path):
    root = tmp_path / "system"
    for name in ("api", "web"):
        (root / name).mkdir(parents=True)
        (root / name / "package.json").write_text('{"name":"' + name + '","version":"1.0.0"}')
        (root / name / "main.py").write_text("print('must not run')\n")
    output = tmp_path / "reports"
    write_scan(root, output, report_sections=("documentation",), report_layout="both")
    reports = list(output.glob("subprojects/*/results.json"))
    assert len(reports) == 2
    for path in [output / "results.json", *reports]:
        data = json.loads(path.read_text())
        statuses = {row["name"]: row for row in data["analyzers"]}
        assert statuses["complexity"]["status"] == "skipped"
        assert statuses["vulnerability_lookup"]["status"] == "skipped"
        assert data["language_analysis"]["files"] == []


@pytest.mark.parametrize("sections", [(), ("unknown",), "quality"])
def test_invalid_section_selection_fails_before_creating_artifacts(tmp_path, sections):
    root = _project(tmp_path)
    output = tmp_path / "report"
    with pytest.raises((TypeError, ValueError)):
        write_scan(root, output, report_sections=sections)
    assert not output.exists()


@pytest.mark.parametrize("section", ["composition", "quality"])
def test_callable_only_sections_do_not_invoke_sql_or_infrastructure_parsers(
    tmp_path, monkeypatch, section
):
    root = _project(tmp_path)
    (root / "schema.sql").write_text("SELECT * FROM customers;\n")
    (root / "Dockerfile").write_text("FROM alpine\n")
    calls = []

    def forbidden(*args, **kwargs):
        calls.append(True)
        raise AssertionError("An unrelated parser ran")

    monkeypatch.setattr("codespyglass.languages.sql.parser.parse", forbidden)
    monkeypatch.setattr("codespyglass.languages.dockerfile.parser.parse", forbidden)
    monkeypatch.setattr("codespyglass.languages.runner.rules", forbidden)
    output = tmp_path / "report"
    write_scan(root, output, report_sections=(section,))
    assert calls == []
    data = json.loads((output / "results.json").read_text())
    assert [record["path"] for record in data["language_analysis"]["files"]] == ["main.py"]
