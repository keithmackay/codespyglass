"""Advisories without their own severity are rated from alias records, or stay unrated."""

import http.client
import io
import json
import subprocess
import urllib.error

import pytest

from codespyglass import advisory_aliases
from codespyglass.analyzers.osv_scanner import Vulnerability, run_osv_scanner
from codespyglass.models import AnalyzerStatus
from codespyglass.priorities import build_priority_assessments
from codespyglass.renderers.html import render_html_report

CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _payload(*advisories):
    return {
        "results": [
            {
                "source": {"path": "poetry.lock"},
                "packages": [
                    {
                        "package": {"name": "examplepkg", "version": "2.4.0", "ecosystem": "PyPI"},
                        "vulnerabilities": list(advisories),
                    }
                ],
            }
        ]
    }


def _pysec(*aliases, number=1):
    return {"id": f"PYSEC-0000-{number}", "aliases": list(aliases)}


def _run(tmp_path, monkeypatch, *advisories, mode="online"):
    def fake(command, **kwargs):
        version = "--version" in command
        output = "osv-scanner version: 2.0.0" if version else json.dumps(_payload(*advisories))
        return subprocess.CompletedProcess(command, 0 if version else 1, output, "")

    monkeypatch.setattr("codespyglass.analyzers.osv_scanner.subprocess.run", fake)
    return run_osv_scanner(tmp_path, executable="osv-scanner", mode=mode)


def _records(monkeypatch, records):
    calls = []

    def fetch(identifier):
        calls.append(identifier)
        value = records.get(identifier)
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(advisory_aliases, "fetch_osv_record", fetch)
    return calls


def _priority(vulnerabilities):
    rows = build_priority_assessments(
        vulnerabilities=vulnerabilities,
        analyzers=[AnalyzerStatus("vulnerability_lookup", "completed")],
    )
    return next(row for row in rows if row.metric_id == "dependencies.known_advisories")


def test_alias_record_rated_critical_counts_the_match_critical(tmp_path, monkeypatch):
    record = {"id": "CVE-0000-0001", "severity": [{"type": "CVSS_V3", "score": CRITICAL}]}
    calls = _records(monkeypatch, {"CVE-0000-0001": record})
    result = _run(tmp_path, monkeypatch, _pysec("CVE-0000-0001"))

    (match,) = result.vulnerabilities
    assert calls == ["CVE-0000-0001"]
    assert (match.severity, match.cvss_score, match.cvss_vector) == ("critical", 9.8, CRITICAL)
    assert (match.severity_source, match.severity_advisory_id) == ("cvss_v3", "CVE-0000-0001")
    assert "1 took the rating" in result.message and "0 remain unrated" in result.message
    row = _priority(result.vulnerabilities)
    assert row.level == 1
    assert "1 critical, 0 high, 0 medium, 0 low, 0 unrated" in row.summary


def test_no_alias_record_leaves_the_match_unrated_and_holds_the_high_level(tmp_path, monkeypatch):
    _records(monkeypatch, {})
    result = _run(tmp_path, monkeypatch, _pysec("CVE-0000-0001"))

    assert result.vulnerabilities[0].severity is None
    assert "1 remain unrated" in result.message and "did not complete" not in result.message
    row = _priority(result.vulnerabilities)
    assert row.level == 2
    assert "0 critical, 0 high, 0 medium, 0 low, 1 unrated" in row.summary
    assert "could be critical" in row.summary
    assert "examplepkg 2.4.0: unrated advisory match" in row.examples[0].detail


def test_offline_uses_another_match_in_the_scan_and_never_requests(tmp_path, monkeypatch):
    calls = _records(monkeypatch, {})
    ghsa = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "aliases": ["CVE-0000-0001"],
        "database_specific": {"severity": "HIGH"},
    }
    result = _run(
        tmp_path,
        monkeypatch,
        _pysec("CVE-0000-0001"),
        _pysec("CVE-0000-0002", number=2),
        ghsa,
        mode="offline",
    )
    matches = {item.advisory_id: item for item in result.vulnerabilities}
    assert calls == []
    assert matches["PYSEC-0000-1"].severity == "high"
    assert matches["PYSEC-0000-1"].severity_advisory_id == "GHSA-aaaa-bbbb-cccc"
    assert matches["PYSEC-0000-2"].severity is None
    assert "Offline mode does not look up" in result.message


def test_highest_alias_wins_and_rated_advisories_are_not_looked_up(tmp_path, monkeypatch):
    calls = _records(
        monkeypatch,
        {
            "CVE-0000-0001": {"database_specific": {"severity": "LOW"}},
            "GHSA-aaaa-bbbb-cccc": {"database_specific": {"severity": "HIGH"}},
            "CVE-0000-0003": {"withdrawn": "2026-01-01T00:00:00Z", "severity": [{"score": "9.8"}]},
        },
    )
    rated = {
        "id": "PYSEC-0000-9",
        "aliases": ["CVE-0000-0009"],
        "severity": [{"type": "CVSS_V3", "score": "5.0"}],
    }
    result = _run(
        tmp_path,
        monkeypatch,
        _pysec("cve-0000-0001", "GHSA-AAAA-BBBB-CCCC", "OTHER-1", "CVE-1/../x"),
        _pysec("CVE-0000-0003", number=2),
        rated,
    )
    assert calls == ["CVE-0000-0001", "CVE-0000-0003", "GHSA-aaaa-bbbb-cccc"]
    assert [item.severity for item in result.vulnerabilities] == ["high", None, "medium"]
    assert result.vulnerabilities[2].severity_advisory_id is None


@pytest.mark.parametrize(
    "error", [urllib.error.URLError("down"), http.client.IncompleteRead(b""), ValueError("bad")]
)
def test_failed_lookups_stop_early_and_are_reported(tmp_path, monkeypatch, error):
    aliases = [f"CVE-0000-000{number}" for number in range(1, 7)]
    calls = _records(monkeypatch, dict.fromkeys(aliases, error))
    result = _run(tmp_path, monkeypatch, _pysec(*aliases))
    assert len(calls) == advisory_aliases.MAX_CONSECUTIVE_FAILURES
    assert result.status == "completed"
    assert "6 alias lookup(s) at OSV.dev did not complete" in result.message


def test_lookups_are_bounded_by_count_and_time(monkeypatch):
    identifiers = [f"CVE-0000-{number:04d}" for number in range(300)]
    calls = _records(monkeypatch, {})
    assert advisory_aliases._lookup_ratings(identifiers) == ({}, 100)
    assert len(calls) == advisory_aliases.MAX_LOOKUPS
    calls.clear()
    ticks = iter([0.0, 1.0, 61.0])
    monkeypatch.setattr(advisory_aliases, "_clock", lambda: next(ticks))
    assert advisory_aliases._lookup_ratings(identifiers) == ({}, 299)
    assert len(calls) == 1


# The autouse fixture in conftest.py replaces the module attribute, so keep the original.
_REAL_FETCH = advisory_aliases.fetch_osv_record


def test_fetch_sends_only_the_public_identifier_and_checks_the_record(monkeypatch):
    requests = []
    body = [b'{"id": "CVE-0000-0001"}']

    def urlopen(request, *, timeout):
        requests.append(request)
        if isinstance(body[0], Exception):
            raise body[0]
        return io.BytesIO(body[0])

    monkeypatch.setattr(advisory_aliases, "urlopen_verified", urlopen)
    assert _REAL_FETCH("CVE-0000-0001") == {"id": "CVE-0000-0001"}
    assert requests[0].full_url == "https://api.osv.dev/v1/vulns/CVE-0000-0001"
    assert requests[0].data is None and requests[0].get_method() == "GET"

    for bad in (b'{"id": "CVE-0000-0002"}', b"[]", b"not json"):
        body[0] = bad
        with pytest.raises(ValueError):
            _REAL_FETCH("CVE-0000-0001")
    body[0] = urllib.error.HTTPError("u", 404, "missing", {}, None)
    assert _REAL_FETCH("CVE-0000-0001") is None
    body[0] = urllib.error.HTTPError("u", 503, "down", {}, None)
    with pytest.raises(urllib.error.HTTPError):
        _REAL_FETCH("CVE-0000-0001")
    count = len(requests)
    with pytest.raises(ValueError):
        _REAL_FETCH("CVE-0000-0001/../../x")
    assert len(requests) == count


def test_any_rating_of_one_vulnerability_replaces_a_missing_one():
    def match(identifier, alias, severity):
        return Vulnerability(
            identifier, [alias], "examplepkg", "PyPI", "2.4.0", [], [], None, None, severity
        )

    row = _priority(
        [
            match("PYSEC-0000-1", "CVE-0000-0001", None),
            match("CVE-0000-0001", "PYSEC-0000-1", "low"),
        ]
    )
    assert row.level == 4
    assert "0 medium, 1 low, 0 unrated" in row.summary
    assert "low advisory match" in row.examples[0].detail


def test_a_malformed_alias_record_never_discards_the_matches(tmp_path, monkeypatch):
    _records(
        monkeypatch,
        {
            "CVE-0000-0001": {"aliases": 5},
            "CVE-0000-0002": RecursionError(),
            "CVE-0000-0003": {"database_specific": {"severity": "HIGH"}},
        },
    )
    result = _run(tmp_path, monkeypatch, _pysec("CVE-0000-0001", "CVE-0000-0002", "CVE-0000-0003"))
    assert [item.severity for item in result.vulnerabilities] == ["high"]
    assert "2 alias lookup(s) at OSV.dev did not complete" in result.message


def test_an_in_scan_rating_does_not_hide_a_worse_alias(tmp_path, monkeypatch):
    calls = _records(
        monkeypatch, {"CVE-0000-0002": {"database_specific": {"severity": "CRITICAL"}}}
    )
    ghsa = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "aliases": ["CVE-0000-0001"],
        "database_specific": {"severity": "LOW"},
    }
    result = _run(tmp_path, monkeypatch, _pysec("CVE-0000-0001", "CVE-0000-0002"), ghsa)
    assert calls == ["CVE-0000-0002"]
    matches = {item.advisory_id: item.severity for item in result.vulnerabilities}
    assert matches == {"PYSEC-0000-1": "critical", "GHSA-aaaa-bbbb-cccc": "low"}


@pytest.mark.parametrize("status", ["completed", "partial"])
def test_html_headline_names_unrated_matches(status):
    match = Vulnerability(
        "PYSEC-0000-1", [], "examplepkg", "PyPI", "2.4.0", [], [], None, None, None
    )
    html = render_html_report(
        "demo",
        [],
        vulnerabilities=[match],
        analyzers=[AnalyzerStatus("vulnerability_lookup", status)],
    )
    label = "Critical/high advisory matches" if status == "completed" else "Critical/high results"
    assert f"{label}, 1 unrated" in html
