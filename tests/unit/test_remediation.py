"""Critical-match deliverables preserve evidence and distinguish review from a scan."""

import json

import pytest

from codespyglass.analyzers.osv_scanner import OsvScanResult, Vulnerability
from codespyglass.remediation import apply_remediation_review, build_remediation_plan
from codespyglass.renderers.remediation import render_remediation_report
from codespyglass.scan import write_scan


def _payload():
    return {
        "scan_id": "scan-1",
        "root_label": "Example",
        "finished_at": "2026-12-03T20:00:00Z",
        "project_structure": {"projects": [{"id": "web", "name": "Web", "path": "apps/web"}]},
        "vulnerabilities": [
            {
                "advisory_id": "GHSA-example",
                "package": "example",
                "version": "1.0",
                "source_path": "apps/web/package-lock.json",
                "severity": "CRITICAL",
                "cve_ids": ["CVE-2026-1000"],
                "cve_overviews": [
                    {"id": "CVE-2026-1000", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1000"}
                ],
                "fixed_versions": ["1.1"],
            }
        ],
        "external_tool_runs": [
            {
                "tool_id": "gitleaks",
                "findings": [
                    {
                        "path": "apps/web/config.json",
                        "line": 4,
                        "rule_id": "secret",
                        "Secret": "DO_NOT_COPY",
                    }
                ]
                * 2,
            }
        ],
    }


def test_default_plan_is_conservative_deduplicates_locations_and_preserves_counts():
    payload = _payload()
    plan = build_remediation_plan(payload)
    assert plan is not None
    assert plan["review_status"] == "needs_review"
    assert plan["summary"] == {
        "critical_advisory_matches": 1,
        "credential_candidates": 1,
        "credential_live_looking": 0,
        "credential_test_or_placeholder": 0,
        "credential_not_rated": 1,
        "credential_not_listed": 0,
    }
    assert len(plan["findings"]) == 2
    assert sum(row["match_count"] for row in plan["findings"]) == 3
    assert all(row["projects"][0]["name"] == "Web" for row in plan["findings"])
    assert "DO_NOT_COPY" not in json.dumps(plan)
    assert all(row["disposition"] == "needs_review" for row in plan["findings"])
    assert build_remediation_plan(payload) == plan
    payload["vulnerabilities"][0]["severity"] = "HIGH"
    assert build_remediation_plan(payload) is None


def test_builtin_secret_candidates_are_counted_without_gitleaks():
    payload = _payload()
    payload["external_tool_runs"] = []
    payload["secrets_crypto_review"] = {
        "contract_version": "1.0",
        "secrets": {
            "findings_truncated": 0,
            "findings": [
                {
                    "rule_id": "generic-token",
                    "title": "Generic token",
                    "path": "apps/web/src/config.py",
                    "line": 3,
                    "source": "working_tree",
                    "commit": None,
                    "severity": "high",
                    "fingerprint": "FINGERPRINT_DO_NOT_COPY",
                    "live_looking": True,
                    "test_or_example": False,
                    "likely_placeholder": False,
                },
                {
                    "rule_id": "generic-token",
                    "title": "Generic token",
                    "path": "apps/web/src/history.py",
                    "line": 9,
                    "source": "history",
                    "commit": "abc1234",
                    "severity": "high",
                    "fingerprint": "FINGERPRINT_DO_NOT_COPY",
                    "live_looking": True,
                    "test_or_example": False,
                    "likely_placeholder": False,
                },
                {
                    "rule_id": "generic-token",
                    "title": "Generic token",
                    "path": "apps/web/tests/test_config.py",
                    "line": 2,
                    "source": "working_tree",
                    "commit": None,
                    "severity": "low",
                    "fingerprint": "FINGERPRINT_DO_NOT_COPY",
                    "live_looking": False,
                    "test_or_example": True,
                    "likely_placeholder": True,
                },
            ],
        },
    }
    plan = build_remediation_plan(payload)
    assert plan is not None
    summary = plan["summary"]
    assert summary["credential_candidates"] == 3
    assert summary["credential_live_looking"] == 2
    assert summary["credential_test_or_placeholder"] == 1
    assert summary["credential_not_rated"] == 0
    assert "FINGERPRINT_DO_NOT_COPY" not in json.dumps(plan)
    rendered = render_remediation_report(plan)
    assert (
        "<strong>2</strong>live-looking credential candidates (1 test, example or placeholder)"
        in rendered
    )

    # A gitleaks row at a location the built-in scan already found merges into that candidate.
    payload["external_tool_runs"] = [
        {
            "tool_id": "gitleaks",
            "findings": [
                {
                    "path": "apps/web/src/config.py",
                    "line": 3,
                    "rule_id": "generic-token",
                    "Secret": "GITLEAKS_SECRET_DO_NOT_COPY",
                }
            ],
        }
    ]
    merged = build_remediation_plan(payload)
    assert merged is not None
    assert merged["summary"]["credential_candidates"] == 3
    (row,) = [
        item
        for item in merged["findings"]
        if item["kind"] == "credential" and item["evidence"]["path"] == "apps/web/src/config.py"
    ]
    assert row["match_count"] == 2
    assert "GITLEAKS_SECRET_DO_NOT_COPY" not in json.dumps(merged)


def test_explicit_review_is_bound_to_scan_and_cannot_rewrite_original_evidence():
    plan = build_remediation_plan(_payload())
    assert plan is not None
    row = plan["findings"][0]
    review = {
        "scan_id": "scan-1",
        "reviewed_at": "2026-12-03T22:00:00Z",
        "findings": [
            {
                "id": row["id"],
                "disposition": "conditional_exposure",
                "confidence": "medium",
                "priority": "scheduled",
                "rationale": "Used by tests; actual deployment unknown.",
                "original_severity": "LOW",
                "Secret": "DO_NOT_COPY",
                "references": [{"title": "Bad", "url": "javascript:alert(1)"}],
            }
        ],
    }
    result = apply_remediation_review(plan, review)
    assert result["review_status"] == "partly_reviewed"
    assert result["findings"][0]["evidence"] == row["evidence"]
    assert result["findings"][0]["original_severity"] == row["original_severity"]
    assert "DO_NOT_COPY" not in json.dumps(result)
    assert result["findings"][0]["references"] == []
    assert plan["findings"][0]["disposition"] == "needs_review"
    with pytest.raises(ValueError, match="same scan"):
        apply_remediation_review(plan, review | {"scan_id": "different"})
    with pytest.raises(ValueError, match="unknown"):
        apply_remediation_review(plan, review | {"findings": [{"id": "foreign"}]})


def test_action_page_is_offline_escapes_text_and_retains_original_severity():
    payload = _payload()
    payload["root_label"] = '</script><img src=x onerror="alert(1)">'
    plan = build_remediation_plan(payload)
    assert plan is not None
    rendered = render_remediation_report(plan)
    assert "<img src=x" not in rendered
    assert "\\u003c/script\\u003e" in rendered
    assert 'href="report.html"' in rendered
    assert 'href="results.json"' in rendered
    assert "Review needed" in rendered and "Needs review" in rendered
    assert 'src="https://' not in rendered


def test_id_only_or_undated_overlay_does_not_claim_a_completed_review():
    plan = build_remediation_plan(_payload())
    assert plan is not None
    review = {
        "scan_id": "scan-1",
        "reviewed_at": "2026-12-03T22:00:00Z",
        "findings": [{"id": row["id"]} for row in plan["findings"]],
    }
    result = apply_remediation_review(plan, review)
    assert result["review_status"] == "needs_review"
    assert result["review_method"] == "Review method not recorded."


def test_scan_automatically_writes_and_links_plan_then_removes_stale_page(tmp_path, monkeypatch):
    root = tmp_path / "target"
    root.mkdir()
    (root / "package-lock.json").write_text('{"lockfileVersion":3,"packages":{}}')
    vulnerability = Vulnerability(
        "GHSA-example",
        [],
        "example",
        "npm",
        "1.0",
        ["1.1"],
        [],
        "package-lock.json",
        "Example",
        "CRITICAL",
    )
    current = [vulnerability]
    monkeypatch.setattr(
        "codespyglass.scan.run_osv_scanner",
        lambda *a, **k: OsvScanResult("completed", "online", vulnerabilities=list(current)),
    )
    output = tmp_path / "report"
    write_scan(root, output, vulnerability_mode="online", include_package_licenses=False)
    payload = json.loads((output / "results.json").read_text())
    assert payload["remediation_plan_contract_version"] == "1.0"
    assert payload["remediation_plan"]["scan_id"] == payload["scan_id"]
    assert (output / "remediation.html").is_file()
    assert 'href="remediation.html"' in (output / "report.html").read_text()
    current.clear()
    write_scan(
        root, output, force=True, vulnerability_mode="online", include_package_licenses=False
    )
    assert not (output / "remediation.html").exists()
    assert 'href="remediation.html"' not in (output / "report.html").read_text()
