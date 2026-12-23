"""End-to-end: the secret and cryptography review in a real scan, and its privacy guarantee."""

from __future__ import annotations

import json
import logging
import subprocess
from inspect import signature
from pathlib import Path

from secret_fixtures import fragments, synthetic_secrets

from codespyglass.agent_bundle import create_agent_bundle
from codespyglass.cli import main
from codespyglass.insights import enrich
from codespyglass.scan import InsightOptions, write_scan

SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "secrets-crypto-review-v1.schema.json"


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _project(tmp_path: Path) -> tuple[Path, list[str]]:
    secrets = synthetic_secrets("privacy")
    removed = synthetic_secrets("removed").stripe_key
    root = tmp_path / "project"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    _git(root, "config", "user.name", "Fixture Author")
    _git(root, "config", "user.email", "fixture@example.invalid")
    _git(root, "config", "commit.gpgsign", "false")
    _git(root, "config", "core.autocrlf", "false")
    (root / "src").mkdir()
    (root / "src" / "billing.py").write_text(f"STRIPE = '{removed}'\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "initial")
    (root / "src" / "billing.py").write_text("STRIPE = load_from_vault()\n", encoding="utf-8")
    (root / "src" / "config.py").write_text(
        "\n".join(
            [
                f'AWS_ID = "{secrets.aws_key_id}"',
                f'GITHUB = "{secrets.github_token}"',
                f'SLACK = "{secrets.slack_token}"',
                f'admin_password = "{secrets.password}"',
                f'DB = "postgres://app:{secrets.db_password}@db.internal/app"',
                "import hashlib",
                "hashlib.md5(b'data')",
                "",
            ]
        ),
        encoding="utf-8",
    )
    (root / "deploy").mkdir()
    (root / "deploy" / "server.pem").write_text(secrets.pem_block() + "\n", encoding="utf-8")
    (root / "src" / "client.js").write_text(
        "const agent = new https.Agent({ rejectUnauthorized: false });\n"
        "const h = require('crypto').createHash('md5');\n",
        encoding="utf-8",
    )
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "rotate")
    return root, [*secrets.values(), removed]


def _all_output_text(output: Path) -> dict[str, str]:
    return {
        path.relative_to(output).as_posix(): path.read_text(encoding="utf-8", errors="replace")
        for path in output.rglob("*")
        if path.is_file()
    }


def test_secret_values_never_reach_any_artifact_log_or_bundle(tmp_path, capsys, caplog):
    root, values = _project(tmp_path)
    output = tmp_path / "report"
    caplog.set_level(logging.DEBUG)
    write_scan(root, output, vulnerability_mode=None, include_package_licenses=False)
    captured = capsys.readouterr()
    artifacts = _all_output_text(output)
    assert {"report.html", "report.md", "evidence.html", "results.json", "files.csv"} <= set(
        artifacts
    )
    artifacts["agent-bundle"] = create_agent_bundle(
        artifacts["results.json"], sections=("findings", "analyzers")
    )
    artifacts["stdout"] = captured.out
    artifacts["stderr"] = captured.err
    artifacts["logs"] = caplog.text
    for name, text in artifacts.items():
        for value in values:
            for fragment in fragments(value):
                assert fragment not in text, f"{name} leaks part of a synthetic secret"

    results = json.loads(artifacts["results.json"])
    review = results["secrets_crypto_review"]
    assert results["secrets_crypto_review_contract_version"] == "1.4"
    rows = review["secrets"]["findings"]
    rules = {row["rule_id"] for row in rows}
    assert {
        "SECRET-AWS-ACCESS-KEY-ID-001",
        "SECRET-GITHUB-TOKEN-001",
        "SECRET-PRIVATE-KEY-001",
        "SECRET-URL-CREDENTIALS-001",
        "SECRET-ASSIGNMENT-001",
    } <= rules
    history_rows = [row for row in rows if row["source"] == "history"]
    assert [(row["rule_id"], row["path"]) for row in history_rows] == [
        ("SECRET-STRIPE-KEY-001", "src/billing.py")
    ]
    assert review["secrets"]["history"]["state"] == "completed"
    crypto_rules = {row["rule_id"] for row in review["cryptography"]["findings"]}
    assert {"CRYPTO-WEAK-TLS-VERIFY-001", "CRYPTO-WEAK-HASH-MD5-001"} <= crypto_rules
    assert [row["finding_id"] for row in review["cryptography"]["related_existing_findings"]] == [
        "SEC-PY-HASH-WEAK-001"
    ]
    priorities = {row["metric_id"]: row for row in results["priority_assessments"]}
    assert priorities["security.exposed_secrets"]["level"] == 1
    assert priorities["security.cryptography"]["level"] == 2
    statuses = {row["name"]: row["status"] for row in results["analyzers"]}
    assert statuses["secret_scan"] == "completed"
    assert statuses["secret_history"] == "completed"
    assert statuses["crypto_review"] == "completed"
    finding_ids = {row["id"] for row in results["findings"]}
    assert {"SECRET-GITHUB-TOKEN-001", "CRYPTO-WEAK-TLS-VERIFY-001"} <= finding_ids
    assert 'id="secrets-crypto"' in artifacts["report.html"]
    assert "Must fix" in artifacts["report.html"]
    assert "## Secrets and cryptography" in artifacts["report.md"]
    assert "crypto-rules" in artifacts["report.md"]
    assert "SECRET-GITHUB-TOKEN-001" in artifacts["evidence.html"]


def test_unselected_security_section_skips_the_review_explicitly(tmp_path):
    root, _ = _project(tmp_path)
    output = tmp_path / "report"
    write_scan(root, output, vulnerability_mode=None, report_sections=("documentation",))
    results = json.loads((output / "results.json").read_text(encoding="utf-8"))
    review = results["secrets_crypto_review"]
    assert review["status"] == "skipped"
    assert review["secrets"] is None and review["cryptography"] is None
    statuses = {row["name"]: row for row in results["analyzers"]}
    for name in ("secret_scan", "secret_history", "crypto_review"):
        assert statuses[name]["status"] == "skipped"
        assert "Not requested" in statuses[name]["message"]
    assert "secrets_crypto" not in statuses
    priorities = {row["metric_id"]: row for row in results["priority_assessments"]}
    assert priorities["security.exposed_secrets"]["level"] is None
    assert 'id="secrets-crypto"' not in (output / "report.html").read_text(encoding="utf-8")


def test_review_failure_is_isolated_and_sanitized(tmp_path, monkeypatch):
    root, values = _project(tmp_path)
    output = tmp_path / "report"

    def explode(*_args, **_kwargs):
        raise RuntimeError("cannot parse " + values[1])

    monkeypatch.setattr("codespyglass.scan.review_secrets_and_crypto", explode)
    write_scan(root, output, vulnerability_mode=None, include_package_licenses=False)
    artifacts = _all_output_text(output)
    for text in artifacts.values():
        assert values[1] not in text
    results = json.loads(artifacts["results.json"])
    assert results["secrets_crypto_review"]["status"] == "failed"
    statuses = {row["name"]: row["status"] for row in results["analyzers"]}
    assert statuses["secret_scan"] == statuses["crypto_review"] == "failed"
    assert "ANALYZER-FAILED-SECRETS_CRYPTO" in {row["id"] for row in results["findings"]}
    priorities = {row["metric_id"]: row for row in results["priority_assessments"]}
    assert priorities["security.exposed_secrets"]["level"] is None


def test_history_can_be_disabled_and_the_state_is_reported(tmp_path):
    root, _ = _project(tmp_path)
    output = tmp_path / "report"
    write_scan(
        root,
        output,
        vulnerability_mode=None,
        include_package_licenses=False,
        secret_history_commits=0,
    )
    results = json.loads((output / "results.json").read_text(encoding="utf-8"))
    history = results["secrets_crypto_review"]["secrets"]["history"]
    assert history["state"] == "disabled"
    assert "--secret-history-commits 0" in history["message"]
    assert all(
        row["source"] == "working_tree"
        for row in results["secrets_crypto_review"]["secrets"]["findings"]
    )


def _keys(schema: dict, name: str) -> tuple[set[str], set[str]]:
    definition = schema["$defs"][name] if name else schema
    return set(definition["required"]), set(definition["properties"])


def test_results_block_matches_the_published_schema(tmp_path):
    root, _ = _project(tmp_path)
    output = tmp_path / "report"
    write_scan(root, output, vulnerability_mode=None, include_package_licenses=False)
    review = json.loads((output / "results.json").read_text(encoding="utf-8"))[
        "secrets_crypto_review"
    ]
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert schema["$schema"].endswith("2020-12/schema")
    secrets, crypto = review["secrets"], review["cryptography"]
    for name, value in (
        ("", review),
        ("Secrets", secrets),
        ("Catalogue", secrets["catalogue"]),
        ("SecretRow", secrets["findings"][0]),
        ("Cryptography", crypto),
        ("CryptoRow", crypto["findings"][0]),
    ):
        required, properties = _keys(schema, name)
        assert set(value) == required == properties, name
    nested = schema["$defs"]["Secrets"]["properties"]
    for key in ("working_tree", "history"):
        assert set(secrets[key]) == set(nested[key]["required"]) == set(nested[key]["properties"])


def test_cli_passes_the_history_depth_and_rejects_negative_values(tmp_path, monkeypatch, capsys):
    project = tmp_path / "repo"
    project.mkdir()
    captured: dict = {}

    def capture_scan(*args, **kwargs):
        captured.update(signature(write_scan).bind(*args, **kwargs).arguments)

    monkeypatch.setattr("codespyglass.cli.write_scan", capture_scan)
    assert main(["scan", str(project), "--minimal", "--secret-history-commits", "25"]) == 0
    assert captured["secret_history_commits"] == 25
    assert main(["scan", str(project), "--minimal", "--secret-history-commits", "-1"]) == 2
    assert "zero or more" in capsys.readouterr().err


def test_other_scanners_reach_every_report_and_the_brief(tmp_path, monkeypatch):
    root, _ = _project(tmp_path)
    alerts = {"open_secrets": 1, "secret_locations": [{"path": "src/config.py", "line": 2}]}
    security = {
        "features": {"secret_scanning": "enabled", "push_protection": "enabled"},
        "alerts": alerts,
    }
    hosted = {"repositories": [{"path": ".", "pipeline_evidence": {"advanced_security": security}}]}
    monkeypatch.setattr(enrich, "collect_hosted_activity", lambda *a, **k: hosted)
    run = {
        "tool_id": "gitleaks", "status": "completed", "label": "Gitleaks", "version": "8",
        "findings": [{"rule_id": "x", "path": "src/config.py", "line": 3}], "metrics": [],
    }  # fmt: skip
    monkeypatch.setattr("codespyglass.optional_tools.run_optional_tools", lambda *a, **k: [run])
    output = tmp_path / "report"
    write_scan(
        root,
        output,
        vulnerability_mode=None,
        include_package_licenses=False,
        external_tools=("gitleaks",),
        insight_options=InsightOptions(delivery=False, hosted=("github",)),
    )
    results = json.loads((output / "results.json").read_text(encoding="utf-8"))
    rows = results["secrets_crypto_review"]["secrets"]["findings"]
    marks = {row["line"]: row["corroborated_by"] for row in rows if row["path"] == "src/config.py"}
    assert (marks[1], marks[2], marks[3]) == ([], ["github_secret_scanning"], ["gitleaks"])
    summary = next(
        row["summary"]
        for row in results["priority_assessments"]
        if row["metric_id"] == "security.exposed_secrets"
    )
    expected = "(2 corroborated by another scanner)"
    assert expected in summary
    assert any(expected in risk["detail"] for risk in results["insights"]["brief"]["risks"])
    for name in ("report.html", "report.md"):
        assert expected.strip("()") in (output / name).read_text(encoding="utf-8")
