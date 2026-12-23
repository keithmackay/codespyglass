"""Advisory and license lookups run as separate OSV-Scanner calls (#195).

A slow ``--licenses --all-packages`` run used to share one subprocess and one time
limit with vulnerability scanning, so a license timeout discarded the advisories
too, and nothing in the console said so.
"""

import json
import subprocess
from pathlib import Path

from codespyglass.analyzers.osv_scanner import OsvScanResult, run_osv_scanner

_FALLBACK = "codespyglass.analyzers.osv_scanner._deps_dev_http_batch_fallback"


def _payload(root: Path) -> str:
    return json.dumps(
        {
            "results": [
                {
                    "source": {"path": str(root / "package-lock.json"), "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "demo", "ecosystem": "npm", "version": "1.0.0"},
                            "vulnerabilities": [{"id": "GHSA-demo", "summary": "demo"}],
                            "licenses": ["MIT"],
                        }
                    ],
                }
            ]
        }
    )


def _scanner(monkeypatch, root: Path, *, advisory_timeout=False, license_timeout=False):
    calls: list[tuple[list[str], dict]] = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        if "--version" in command:
            return subprocess.CompletedProcess(command, 0, "osv-scanner 2.7.1", "")
        licenses = "--licenses" in command
        if (licenses and license_timeout) or (not licenses and advisory_timeout):
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        return subprocess.CompletedProcess(command, 1, _payload(root), "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


def test_advisory_run_has_no_license_flags_and_license_run_has_its_own_limit(tmp_path, monkeypatch):
    calls = _scanner(monkeypatch, tmp_path)
    result = run_osv_scanner(
        tmp_path,
        executable="osv-scanner",
        mode="online",
        include_licenses=True,
        timeout_seconds=321,
    )
    scans = [(command, kwargs) for command, kwargs in calls if "--version" not in command]
    assert len(scans) == 2
    advisory, license_run = scans
    assert "--licenses" not in advisory[0] and "--all-packages" not in advisory[0]
    assert "--licenses" in license_run[0] and "--all-packages" in license_run[0]
    assert advisory[1]["timeout"] == license_run[1]["timeout"] == 321
    assert result.status == "completed"
    assert [item.advisory_id for item in result.vulnerabilities] == ["GHSA-demo"]
    assert [item.package for item in result.licenses] == ["demo"]
    assert result.license_status == "completed"


def test_license_timeout_keeps_advisories_and_reports_partial_licenses(tmp_path, monkeypatch):
    _scanner(monkeypatch, tmp_path, license_timeout=True)
    fallback_calls: list[dict] = []

    def fallback(dependencies, **kwargs):
        fallback_calls.append(kwargs)
        return [], "partial", "fallback could not finish.", []

    monkeypatch.setattr(_FALLBACK, fallback)
    result = run_osv_scanner(
        tmp_path,
        executable="osv-scanner",
        mode="online",
        include_licenses=True,
        timeout_seconds=600,
    )
    assert result.status == "completed"
    assert [item.advisory_id for item in result.vulnerabilities] == ["GHSA-demo"]
    assert result.license_status == "partial"
    assert result.license_message is not None
    assert result.license_message.startswith(
        "OSV-Scanner's license lookup did not finish within 600 seconds "
        "(set --lookup-timeout to allow longer)."
    )
    assert fallback_calls == [{"timeout_seconds": 600}]


def test_license_timeout_is_partial_even_when_the_fallback_answers_everything(
    tmp_path, monkeypatch
):
    """The HTTP fallback sees only inventoried dependencies, never the transitive set."""
    _scanner(monkeypatch, tmp_path, license_timeout=True)
    monkeypatch.setattr(_FALLBACK, lambda deps, **kw: ([], "completed", "Used deps.dev.", []))
    result = run_osv_scanner(
        tmp_path,
        executable="osv-scanner",
        mode="online",
        include_licenses=True,
        timeout_seconds=600,
    )
    assert result.license_status == "partial"
    assert result.license_message is not None
    assert "did not finish within 600 seconds" in result.license_message
    assert "transitive packages are not covered" in result.license_message


def test_advisory_timeout_is_partial_and_licenses_are_still_measured(tmp_path, monkeypatch):
    _scanner(monkeypatch, tmp_path, advisory_timeout=True)
    result = run_osv_scanner(
        tmp_path, executable="osv-scanner", mode="online", include_licenses=True
    )
    assert result.status == "partial"
    assert result.vulnerabilities == []
    assert result.message == (
        "OSV-Scanner did not finish within 600 seconds (set --lookup-timeout to allow longer)."
    )
    assert result.license_status == "completed"
    assert [item.package for item in result.licenses] == ["demo"]


def test_both_timeouts_are_partial_never_clean(tmp_path, monkeypatch):
    _scanner(monkeypatch, tmp_path, advisory_timeout=True, license_timeout=True)
    monkeypatch.setattr("codespyglass.analyzers.osv_scanner.shutil.which", lambda _name: None)
    result = run_osv_scanner(
        tmp_path, executable="osv-scanner", mode="online", include_licenses=True
    )
    assert result.status == "partial"
    assert result.license_status == "partial"
    assert "did not finish" in (result.license_message or "")


def test_unusable_license_output_falls_back_without_touching_advisories(tmp_path, monkeypatch):
    def fake_run(command, **kwargs):
        if "--version" in command:
            return subprocess.CompletedProcess(command, 0, "osv-scanner 2.7.1", "")
        if "--licenses" in command:
            return subprocess.CompletedProcess(command, 2, "not json", "")
        return subprocess.CompletedProcess(command, 1, _payload(tmp_path), "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(_FALLBACK, lambda deps, **kw: ([], "partial", "fallback ran.", []))
    result = run_osv_scanner(
        tmp_path, executable="osv-scanner", mode="online", include_licenses=True
    )
    assert result.status == "completed"
    assert len(result.vulnerabilities) == 1
    assert result.license_status == "partial"
    assert result.license_message == (
        "OSV-Scanner's license lookup returned unusable output (exit 2). fallback ran."
    )


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.txt").write_text("demo-package==1.2.3\n")
    return root


def test_partial_lookups_warn_on_stderr_and_keep_separate_analyzer_states(
    tmp_path, monkeypatch, capsys
):
    from codespyglass.scan import write_scan

    timeout = (
        "OSV-Scanner did not finish within 600 seconds (set --lookup-timeout to allow longer)."
    )
    monkeypatch.setattr(
        "codespyglass.scan.run_osv_scanner",
        lambda *_a, **_k: OsvScanResult(
            "partial", "online", "2.7.1", message=timeout, license_status="completed"
        ),
    )
    output = tmp_path / "report"
    write_scan(
        _project(tmp_path), output, vulnerability_mode="online", include_package_licenses=True
    )
    err = capsys.readouterr().err
    assert f"warning: vulnerability lookup is incomplete: {timeout}" in err
    assert "package-license lookup is incomplete" not in err
    analyzers = {
        item["name"]: item
        for item in json.loads((output / "results.json").read_text(encoding="utf-8"))["analyzers"]
    }
    assert analyzers["vulnerability_lookup"]["status"] == "partial"
    assert analyzers["vulnerability_lookup"]["message"] == timeout
    assert analyzers["package_license_lookup"]["status"] == "completed"
    assert "did not finish" not in analyzers["package_license_lookup"]["message"]


def test_partial_license_lookup_warns_on_stderr(tmp_path, monkeypatch, capsys):
    from codespyglass.scan import write_scan

    message = "OSV-Scanner's license lookup did not finish within 600 seconds. fallback."
    monkeypatch.setattr(
        "codespyglass.scan.run_osv_scanner",
        lambda *_a, **_k: OsvScanResult(
            "completed", "online", "2.7.1", license_status="partial", license_message=message
        ),
    )
    write_scan(
        _project(tmp_path),
        tmp_path / "report",
        vulnerability_mode="online",
        include_package_licenses=True,
    )
    err = capsys.readouterr().err
    assert f"warning: package-license lookup is incomplete: {message}" in err
    assert "vulnerability lookup is incomplete" not in err
