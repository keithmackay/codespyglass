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
        "credential_candidates": 2,
        "credential_live_looking": 0,
        "credential_test_example_or_placeholder": 0,
        "credential_unrated": 2,
        "credential_scan": "not_run",
    }
    assert len(plan["findings"]) == 2
    assert sum(row["match_count"] for row in plan["findings"]) == 3
    assert all(row["projects"][0]["name"] == "Web" for row in plan["findings"])
    assert "DO_NOT_COPY" not in json.dumps(plan)
    assert all(row["disposition"] == "needs_review" for row in plan["findings"])
    assert build_remediation_plan(payload) == plan
    payload["vulnerabilities"][0]["severity"] = "HIGH"
    assert build_remediation_plan(payload) is None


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


def _secret_row(path, line, *, live, rule="SECRET-AWS-ACCESS-KEY-001", source="working_tree"):
    return {
        "rule_id": rule,
        "title": "AWS access key",
        "confidence": "confirmed_pattern",
        "severity": "critical",
        "path": path,
        "line": line,
        "source": source,
        "commit": "abcdef1234567890" if source == "history" else None,
        "fingerprint": "f" * 12,
        "live_looking": live,
    }


def _with_builtin_secrets(payload, rows, **counts):
    live = sum(row["live_looking"] for row in rows)
    payload["secrets_crypto_review"] = {
        "secrets": {
            "working_tree": {"status": counts.get("working_status", "completed")},
            "history": {"state": counts.get("history_state", "completed")},
            "findings": rows,
            "counts": {
                "total": counts.get("total", len(rows)),
                "live_looking": counts.get("live_looking", live),
                "placeholder_or_test": counts.get("placeholder_or_test", len(rows) - live),
            },
        }
    }
    return payload


def test_builtin_live_looking_secrets_are_counted_without_gitleaks():
    payload = _payload()
    payload["external_tool_runs"] = []
    _with_builtin_secrets(
        payload,
        [
            _secret_row("apps/web/settings.py", 3, live=True),
            _secret_row("apps/web/old.py", 9, live=True, source="history"),
            _secret_row("tests/fixtures/keys.py", 1, live=False),
            _secret_row("docs/example.md", 2, live=False),
        ],
    )
    plan = build_remediation_plan(payload)
    assert plan is not None
    summary = plan["summary"]
    assert summary["credential_candidates"] == 4
    assert summary["credential_live_looking"] == 2
    assert summary["credential_test_example_or_placeholder"] == 2
    assert summary["credential_unrated"] == 0
    assert summary["credential_scan"] == "completed"
    credentials = [row for row in plan["findings"] if row["kind"] == "credential"]
    live = [row for row in credentials if row["live_looking"]]
    marked = [row for row in credentials if not row["live_looking"]]
    assert len(live) == 2 and {row["priority"] for row in live} == {"now"}
    assert len(marked) == 1 and marked[0]["priority"] == "scheduled"
    assert marked[0]["match_count"] == 2
    assert len(marked[0]["source_evidence"]) == 2
    assert "f" * 12 not in json.dumps(plan)
    assert build_remediation_plan(payload) == plan
    html = render_remediation_report(plan)
    assert "credential candidates: 2 live-looking, 2 test, example or placeholder" in html
    assert "0 credential-pattern matches" not in html
    assert 'href="report.html#secrets-crypto"' in html


def test_gitleaks_match_at_a_builtin_location_is_not_counted_twice():
    payload = _with_builtin_secrets(_payload(), [_secret_row("apps/web/config.json", 4, live=True)])
    plan = build_remediation_plan(payload)
    assert plan is not None
    assert plan["summary"]["credential_candidates"] == 1
    assert plan["summary"]["credential_unrated"] == 0
    (row,) = [row for row in plan["findings"] if row["kind"] == "credential"]
    assert row["match_count"] == 3
    assert "DO_NOT_COPY" not in json.dumps(plan)


def test_capped_secret_rows_still_report_complete_counts():
    payload = _payload()
    payload["external_tool_runs"] = []
    _with_builtin_secrets(
        payload,
        [_secret_row("a.py", 1, live=True)],
        total=150,
        live_looking=97,
        placeholder_or_test=53,
    )
    plan = build_remediation_plan(payload)
    assert plan is not None
    assert plan["summary"]["credential_candidates"] == 150
    assert plan["summary"]["credential_live_looking"] == 97
    assert any("96 live-looking" in line for line in plan["limitations"])
    marked = [row for row in plan["findings"] if row.get("live_looking") is False]
    assert marked and marked[0]["match_count"] == 53


def test_unrun_secret_scan_is_not_shown_as_zero_credentials():
    payload = _payload()
    payload["external_tool_runs"] = []
    plan = build_remediation_plan(payload)
    assert plan is not None
    assert plan["summary"]["credential_scan"] == "not_run"
    html = render_remediation_report(plan)
    assert "Not scanned" in html
    assert "0</strong>credential" not in html


def test_distinct_live_secrets_at_one_location_stay_separate():
    payload = _payload()
    payload["external_tool_runs"] = []
    _with_builtin_secrets(
        payload,
        [
            _secret_row("cfg.py", 3, live=True),
            _secret_row("cfg.py", 3, live=True, source="history"),
        ],
    )
    plan = build_remediation_plan(payload)
    assert plan is not None
    live = [row for row in plan["findings"] if row.get("live_looking") is True]
    assert len(live) == 2
    descriptions = [row["source_evidence"][0]["description"] for row in live]
    assert any("abcdef123456" in text for text in descriptions)


def test_partial_secret_scan_is_not_reported_as_complete():
    payload = _payload()
    payload["external_tool_runs"] = []
    _with_builtin_secrets(payload, [], working_status="partial", history_state="failed")
    plan = build_remediation_plan(payload)
    assert plan is not None
    assert plan["summary"]["credential_scan"] == "partial"
    assert any("did not cover everything" in line for line in plan["limitations"])
    assert "the secret scan did not cover everything" in render_remediation_report(plan)


def test_gitleaks_only_matches_are_not_shown_with_measured_zeros():
    plan = build_remediation_plan(_payload())
    assert plan is not None
    html = render_remediation_report(plan)
    assert "credential candidates from gitleaks, not rated" in html
    assert "0 live-looking" not in html
