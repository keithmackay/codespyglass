"""Issue #66: secrets, cryptography and advisories cover every origin; excludes still apply.

Origin (team, vendored, generated, unknown) is a label on each finding, never a reason to
skip a file. User excludes are the only way to leave code out, and they apply to the
working tree, the Git-history secret scan and advisory lockfiles alike. Every synthetic
secret is assembled at test time (see ``secret_fixtures``).
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest
from secret_fixtures import fragments, synthetic_secrets

from codespyglass.agent_bundle import create_agent_bundle
from codespyglass.analyzers import secrets_crypto
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.osv_scanner import (
    OsvScanResult,
    _restrict_to_scope,
    normalize_osv_results,
)
from codespyglass.analyzers.review_rules import bounded_lines
from codespyglass.analyzers.secret_scan import scan_history, secret_rules
from codespyglass.analyzers.secrets_crypto import (
    _path_filter,
    balanced_rows,
    review_secrets_and_crypto,
)
from codespyglass.discovery import discover_files, path_admitted
from codespyglass.file_classification import code_origin
from codespyglass.languages.source_origin import (
    DECLARED_VENDORED_REASON,
    declared_vendored_paths,
)
from codespyglass.priorities import build_priority_assessments
from codespyglass.renderers.evidence_explorer import evidence_url
from codespyglass.renderers.secrets_crypto import (
    render_secrets_crypto_html,
    render_secrets_crypto_markdown,
)
from codespyglass.scan import write_scan

SALT = b"origin-test-salt"
SECRETS = synthetic_secrets("origins")
LEGACY = synthetic_secrets("legacy")
HISTORY = synthetic_secrets("history-only")
TEAM_REASON = "No generated, build-output or vendored path rule matched."
CONVENTIONAL = "Conventional third-party dependency directory."
MD5_JS = "const digest = require('crypto').createHash('md5');"


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _commit(root: Path, message: str) -> None:
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", message)


def _project(tmp_path: Path) -> Path:
    """Secrets and weak crypto in team, vendored, generated and excluded code."""
    root = tmp_path / "project"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    for key, value in (
        ("user.name", "Fixture Author"),
        ("user.email", "fixture@example.invalid"),
        ("commit.gpgsign", "false"),
        ("core.autocrlf", "false"),
    ):
        _git(root, "config", key, value)
    # Lines are fixed so the tests can check each starting line.
    _write(root, "src/app.py", f'import os\n\nAWS_ID = "{SECRETS.aws_key_id}"\n')
    _write(root, "src/client.js", f"// client\n{MD5_JS}\n")
    _write(root, "third_party/lib/token.py", f'\nGITHUB = "{SECRETS.github_token}"\n')
    _write(root, "third_party/lib/hash.js", f"{MD5_JS}\n")
    _write(root, "third_party/lib/requirements.txt", "demo-package==1.2.3\n")
    _write(root, "upstream-sdk/settings.py", f'SLACK = "{SECRETS.slack_token}"\n')
    _write(root, "gen/api_pb2.py", f'\n\n\nSTRIPE = "{SECRETS.stripe_key}"\n')
    _write(root, "web/app.min.js", f"{MD5_JS}\n")
    # Default-ignored folders: committed code there is still reviewed.
    _write(root, "vendor/pkg/server.pem", "# upstream test key\n\n" + SECRETS.pem_block() + "\n")
    _write(root, "dist/bundle.js", f"\n{MD5_JS}\n")
    # The folder the user excludes with an anchored folder pattern.
    _write(root, "src/legacy/keys.py", f'\nSTRIPE = "{LEGACY.stripe_key}"\n')
    _write(root, "src/legacy/hash.js", f"{MD5_JS}\n")
    _write(root, "src/legacy/requirements.txt", "demo-package==1.2.3\n")
    _write(root, "requirements.txt", "other-package==2.0.0\n")
    # History only: added, then removed in the next commit.
    _write(root, "vendor/old/creds.py", f'TOKEN = "{HISTORY.github_token}"\n')
    _write(root, "src/legacy/old.py", f'\n\nAWS_ID = "{HISTORY.aws_key_id}"\n')
    _commit(root, "initial")
    (root / "vendor/old/creds.py").unlink()
    (root / "src/legacy/old.py").unlink()
    _commit(root, "remove old credentials")
    return root


def _values() -> list[str]:
    return [*SECRETS.values(), *LEGACY.values(), *HISTORY.values()]


def _osv_payload(root: Path) -> dict:
    def result(relative: str, advisory: str) -> dict:
        return {
            "source": {"path": str(root / relative), "type": "lockfile"},
            "packages": [
                {
                    "package": {"name": "demo-package", "version": "1.2.3", "ecosystem": "PyPI"},
                    "vulnerabilities": [
                        {"id": advisory, "database_specific": {"severity": "HIGH"}}
                    ],
                }
            ],
        }

    return {
        "results": [
            result("third_party/lib/requirements.txt", "GHSA-vend-vend-vend"),
            result("src/legacy/requirements.txt", "GHSA-lega-lega-lega"),
        ]
    }


def _scan(tmp_path: Path, monkeypatch, name: str, excludes: tuple[str, ...] = ()) -> Path:
    root = tmp_path / "project"
    payload = _osv_payload(root)

    def fake_osv(scan_root, *, scope_paths, mode, **_kwargs):
        scoped = _restrict_to_scope(payload, scan_root, scope_paths)
        return OsvScanResult("completed", mode, "2.7.1", normalize_osv_results(scoped, scan_root))

    monkeypatch.setattr("codespyglass.scan.run_osv_scanner", fake_osv)
    output = tmp_path / name
    write_scan(
        root,
        output,
        excludes=excludes,
        vendored=("upstream-sdk",),
        vulnerability_mode="online",
        include_package_licenses=False,
    )
    return output


def _rows(results: dict, part: str) -> list[dict]:
    return results["secrets_crypto_review"][part]["findings"]


@pytest.fixture
def scanned(tmp_path, monkeypatch):
    _project(tmp_path)
    excluded = _scan(tmp_path, monkeypatch, "excluded", excludes=("src/legacy",))
    included = _scan(tmp_path, monkeypatch, "included")
    return excluded, included


def _load(output: Path) -> dict:
    return json.loads((output / "results.json").read_text(encoding="utf-8"))


# Labels -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "origin", "reason"),
    [
        ("src/app.py", "team", TEAM_REASON),
        ("third_party/lib/x.py", "vendored", CONVENTIONAL),
        ("vendor/pkg/server.pem", "vendored", CONVENTIONAL),
        ("node_modules/pkg/index.js", "vendored", CONVENTIONAL),
        ("gen/api_pb2.py", "generated", "Conventional generated-code filename."),
        ("web/app.min.js", "generated", "Explicit minified JavaScript filename."),
        (
            "../outside.py",
            "unknown",
            "Path is outside the bounded relative-path classification rules.",
        ),
        (
            "C:/abs/secret.py",
            "unknown",
            "Path is outside the bounded relative-path classification rules.",
        ),
        (None, "unknown", "No file path is available to classify."),
    ],
)
def test_one_classifier_labels_every_origin_with_its_reason(path, origin, reason):
    assert code_origin(path) == (origin, reason)


def test_declared_vendored_folder_uses_the_vendored_declaration():
    assert code_origin("upstream-sdk/settings.py")[0] == "team"
    with declared_vendored_paths(("upstream-sdk",)):
        assert code_origin("upstream-sdk/settings.py") == ("vendored", DECLARED_VENDORED_REASON)
    assert code_origin("upstream-sdk/settings.py")[0] == "team"


# Every origin is scanned and labelled ------------------------------------------------------


def test_every_origin_is_scanned_with_path_starting_line_and_origin(scanned):
    results = _load(scanned[1])
    secrets = {(row["path"], row["source"]): row for row in _rows(results, "secrets")}
    expected = {
        ("src/app.py", "working_tree"): (3, "team", TEAM_REASON),
        ("third_party/lib/token.py", "working_tree"): (2, "vendored", CONVENTIONAL),
        ("upstream-sdk/settings.py", "working_tree"): (1, "vendored", DECLARED_VENDORED_REASON),
        ("gen/api_pb2.py", "working_tree"): (
            4,
            "generated",
            "Conventional generated-code filename.",
        ),
        # A PEM block reports the line its BEGIN marker is on, not a body line.
        ("vendor/pkg/server.pem", "working_tree"): (3, "vendored", CONVENTIONAL),
        ("vendor/old/creds.py", "history"): (1, "vendored", CONVENTIONAL),
        ("src/legacy/keys.py", "working_tree"): (2, "team", TEAM_REASON),
        ("src/legacy/old.py", "history"): (3, "team", TEAM_REASON),
    }
    for key, (line, origin, reason) in expected.items():
        assert key in secrets, key
        row = secrets[key]
        assert (row["line"], row["origin"], row["origin_reason"]) == (line, origin, reason), key
    pem = secrets[("vendor/pkg/server.pem", "working_tree")]
    assert pem["rule_id"] == "SECRET-PRIVATE-KEY-001"

    crypto = {
        row["path"]: row
        for row in _rows(results, "cryptography")
        if row["rule_id"] == "CRYPTO-WEAK-HASH-MD5-001"
    }
    assert {path: (row["line"], row["origin"]) for path, row in crypto.items()} == {
        "src/client.js": (2, "team"),
        "third_party/lib/hash.js": (1, "vendored"),
        "web/app.min.js": (1, "generated"),
        "dist/bundle.js": (2, "generated"),
        "src/legacy/hash.js": (1, "team"),
    }
    key_files = {
        row["path"]: row["origin"]
        for row in results["secrets_crypto_review"]["cryptography"]["key_material_files"]
    }
    assert key_files["vendor/pkg/server.pem"] == "vendored"

    advisories = {row["advisory_id"]: row for row in results["vulnerabilities"]}
    assert set(advisories) == {"GHSA-vend-vend-vend", "GHSA-lega-lega-lega"}
    vendored = advisories["GHSA-vend-vend-vend"]
    assert (vendored["source_path"], vendored["code_origin"], vendored["origin"]) == (
        "third_party/lib/requirements.txt",
        "vendored",
        "vendored",
    )
    assert vendored["code_origin_reason"] == CONVENTIONAL
    assert advisories["GHSA-lega-lega-lega"]["code_origin"] == "team"


def test_totals_include_every_origin(scanned):
    results = _load(scanned[1])
    review = results["secrets_crypto_review"]
    secret_counts = review["secrets"]["counts"]
    assert secret_counts["total"] == len(_rows(results, "secrets"))
    assert secret_counts["by_origin"] == {"team": 3, "vendored": 4, "generated": 1, "unknown": 0}
    assert sum(secret_counts["by_origin"].values()) == secret_counts["total"]
    crypto_counts = review["cryptography"]["counts"]
    assert crypto_counts["weak"] == sum(
        row["category"] == "weak" for row in _rows(results, "cryptography")
    )
    assert crypto_counts["by_origin"]["generated"] == 2
    assert crypto_counts["by_origin"]["vendored"] == 1
    assert results["vulnerability_code_origin_counts"] == {
        "team": 1,
        "vendored": 1,
        "generated": 0,
        "unknown": 0,
    }
    ignored = review["secrets"]["working_tree"]["ignored_folders"]
    assert ignored["state"] == "completed" and ignored["files"] == 2
    priorities = {row["metric_id"]: row for row in results["priority_assessments"]}
    assert priorities["security.exposed_secrets"]["level"] == 1
    assert "vendored" in priorities["security.exposed_secrets"]["summary"]
    advisory = priorities["dependencies.known_advisories"]
    assert advisory["level"] == 2  # the vendored HIGH match counts like a team one
    assert "2 distinct package-version/advisory matches" in advisory["summary"]


# Excludes ----------------------------------------------------------------------------------


def test_excluded_folder_yields_nothing_in_working_tree_history_or_advisories(scanned):
    results = _load(scanned[0])
    secret_paths = {row["path"] for row in _rows(results, "secrets")}
    crypto_paths = {row["path"] for row in _rows(results, "cryptography")}
    assert not any(path.startswith("src/legacy/") for path in secret_paths | crypto_paths)
    # Default-ignored and vendored folders are still scanned when not excluded.
    assert {
        "vendor/pkg/server.pem",
        "vendor/old/creds.py",
        "third_party/lib/token.py",
    } <= secret_paths
    assert [row["advisory_id"] for row in results["vulnerabilities"]] == ["GHSA-vend-vend-vend"]
    assert not any(
        "src/legacy" in path for row in results["dependencies"] for path in row["source_paths"]
    )
    assert results["secrets_crypto_review"]["secrets"]["history"]["state"] == "completed"
    artifacts = _artifacts(scanned[0])
    for name, text in artifacts.items():
        for value in LEGACY.values() + [HISTORY.aws_key_id]:
            assert value not in text, name
        assert "src/legacy/keys.py" not in text, name
        assert "src/legacy/old.py" not in text, name


def test_history_filter_applies_anchored_folder_excludes_like_discovery(tmp_path):
    root = _project(tmp_path)
    found = scan_history(
        root,
        rules=secret_rules(),
        salt=SALT,
        path_allowed=_path_filter(("src/legacy",), False, ()),
    )
    paths = {match.path for match in found.matches}
    assert "vendor/old/creds.py" in paths
    assert not any(path.startswith("src/legacy/") for path in paths)
    unfiltered = scan_history(root, rules=secret_rules(), salt=SALT)
    assert "src/legacy/old.py" in {match.path for match in unfiltered.matches}


@pytest.mark.parametrize("include_hidden", [False, True])
@pytest.mark.parametrize(
    "excludes", [(), ("src/legacy",), ("legacy",), ("*.js",), ("src/**/keys.py",)]
)
def test_path_admitted_agrees_with_file_discovery(tmp_path, excludes, include_hidden):
    root = _project(tmp_path)
    _write(root, ".github/workflows/ci.yml", "on: push\n")
    _write(root, ".env", "X=1\n")
    _write(root, "report/out.txt", "own output\n")
    discovered = {
        entry.relative_path
        for entry in discover_files(
            root, excludes=excludes, include_hidden=include_hidden, exclude_paths=(root / "report",)
        )
    }
    every = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() and ".git" not in path.relative_to(root).parts
    }
    admitted = {
        path
        for path in every
        if path_admitted(
            path, excludes=excludes, include_hidden=include_hidden, excluded_relative=("report",)
        )
    }
    assert admitted == discovered


# Grading rule ------------------------------------------------------------------------------


def _review(secret_rows: list[dict], crypto_rows: list[dict]) -> dict:
    return {
        "status": "completed",
        "secrets": {
            "findings": secret_rows,
            "counts": {},
            "working_tree": {"status": "completed", "files_scanned": 3},
            "history": {"state": "completed", "message": "History scanned."},
        },
        "cryptography": {
            "findings": crypto_rows,
            "counts": {},
            "status": "completed",
            "files_scanned": 3,
            "catalogue": {},
        },
    }


def _secret(origin: str) -> dict:
    return {
        "rule_id": "SECRET-AWS-ACCESS-KEY-ID-001",
        "title": "AWS access key ID",
        "confidence": "confirmed_pattern",
        "severity": "critical",
        "path": "x/key.py",
        "line": 1,
        "source": "working_tree",
        "live_looking": True,
        "origin": origin,
    }


def _weak(origin: str, severity: str = "high") -> dict:
    return {
        "rule_id": "CRYPTO-WEAK-TLS-VERIFY-001",
        "category": "weak",
        "algorithm": "TLS verification disabled",
        "severity": severity,
        "path": "x/client.js",
        "line": 4,
        "test_or_example": False,
        "origin": origin,
    }


def _levels(review: dict) -> dict:
    return {
        item.metric_id: item
        for item in build_priority_assessments(secrets_crypto=review)
        if item.metric_id in {"security.exposed_secrets", "security.cryptography"}
    }


@pytest.mark.parametrize("origin", ["team", "vendored", "generated", "unknown"])
def test_a_confirmed_secret_is_must_fix_in_any_origin(origin):
    assert _levels(_review([_secret(origin)], []))["security.exposed_secrets"].level == 1


@pytest.mark.parametrize(
    ("origin", "severity", "level"),
    [
        ("team", "high", 2),
        ("team", "medium", 3),
        ("unknown", "high", 2),
        ("unknown", "medium", 3),
        ("vendored", "high", 4),
        ("vendored", "medium", 4),
        ("generated", "high", 4),
    ],
)
def test_weak_crypto_grading_depends_on_origin(origin, severity, level):
    crypto = _levels(_review([], [_weak(origin, severity)]))["security.cryptography"]
    assert crypto.level == level
    upstream = origin in {"vendored", "generated"}
    assert ("upstream copy" in crypto.action) is upstream
    assert ("regenerate" in crypto.action) is upstream


def test_team_weak_crypto_still_wins_over_vendored_rows():
    crypto = _levels(_review([], [_weak("vendored"), _weak("team", "medium")]))
    assert crypto["security.cryptography"].level == 3
    assert (
        "1 weak use(s) are in vendored or generated code" in crypto["security.cryptography"].summary
    )


def test_crypto_findings_rate_upstream_only_rules_low(tmp_path):
    item = tmp_path / "third_party/lib/hash.js"
    item.parent.mkdir(parents=True)
    item.write_text(MD5_JS + "\n", encoding="utf-8")
    review = review_secrets_and_crypto(
        tmp_path,
        [FileInventory("third_party/lib/hash.js", "", 1, 0, 1, item.stat().st_size)],
        scan_git_history=False,
        salt=SALT,
    )
    finding = next(f for f in review.findings if f.id == "CRYPTO-WEAK-HASH-MD5-001")
    assert finding.severity == "low"
    assert "1 vendored" in finding.summary and "upstream copy" in finding.summary
    assert "Vendored (Conventional third-party dependency directory.)" in finding.evidence[0].detail


# Reports, caps and filters -----------------------------------------------------------------


def _artifacts(output: Path) -> dict[str, str]:
    found = {
        path.relative_to(output).as_posix(): path.read_text(encoding="utf-8", errors="replace")
        for path in output.rglob("*")
        if path.is_file()
    }
    found["agent-bundle"] = create_agent_bundle(
        found["results.json"], sections=("findings", "analyzers")
    )
    return found


def test_no_secret_value_reaches_any_artifact_in_any_origin(scanned):
    for output in scanned:
        for name, text in _artifacts(output).items():
            for value in _values():
                for fragment in fragments(value):
                    assert fragment not in text, f"{output.name}/{name} leaks a secret fragment"


def test_reports_show_origin_badges_reasons_and_starting_lines(scanned):
    artifacts = _artifacts(scanned[1])
    html, markdown, evidence = (
        artifacts["report.html"],
        artifacts["report.md"].replace("\\", ""),  # drop Markdown escapes
        artifacts["evidence.html"],
    )
    assert 'class="origin-badge origin-badge--vendored"' in html
    assert 'class="origin-badge origin-badge--generated"' in html
    assert DECLARED_VENDORED_REASON in html
    assert "vendor/pkg/server.pem:3" in html
    assert "Location (starting line)" in html
    assert "By origin (all origins are scanned and counted)" in html
    assert "Vendored (Conventional third-party dependency directory.)" in markdown
    assert "Generated (Conventional generated-code filename.)" in markdown
    assert "vendor/pkg/server.pem:3" in markdown
    assert "update or replace the upstream copy" in markdown
    assert "['secrets','Secrets in code and history']" in evidence
    assert "['crypto','Cryptography at risk']" in evidence
    assert "origin: Vendored (Conventional third-party dependency directory.)" in markdown


def test_origin_filter_changes_the_view_not_the_data(scanned):
    output = scanned[1]
    results = _load(output)
    evidence = (output / "evidence.html").read_text(encoding="utf-8")
    # The evidence page embeds the complete result: every origin's rows are present and the
    # origin control is applied only when rows are listed.
    rows = _rows(results, "secrets")
    assert {row["origin"] for row in rows} == {"team", "vendored", "generated"}
    for row in rows:
        if row["source"] == "working_tree":
            assert row["fingerprint"] in evidence
    assert "controls.origin.value && origin(record) !== controls.origin.value" in evidence
    assert evidence_url("secrets", origin="vendor") == "evidence.html#section=secrets&origin=vendor"
    # Re-rendering from the saved result with a filter-free renderer keeps the same totals.
    html = render_secrets_crypto_html(
        results["secrets_crypto_review"], escape=str, finding_href=lambda rule: rule
    )
    assert (
        f"{results['secrets_crypto_review']['secrets']['counts']['total']} value(s), each counted once"
        in html
    )


def test_capped_rows_keep_every_origin_and_say_so():
    rows = [{"origin": "team", "n": index} for index in range(120)] + [
        {"origin": "vendored", "n": 200},
        {"origin": "generated", "n": 201},
    ]
    kept = balanced_rows(rows, 50, lambda row: row["origin"])
    assert len(kept) == 50
    assert {row["origin"] for row in kept} == {"team", "vendored", "generated"}
    assert [row["n"] for row in kept] == sorted(row["n"] for row in kept)
    assert balanced_rows(rows[:10], 50, lambda row: row["origin"]) == rows[:10]

    secret_rows = [
        {**_secret("team"), "line": index + 1, "fingerprint": None} for index in range(60)
    ] + [{**_secret("vendored"), "path": "vendor/k.py", "fingerprint": None}]
    review = {
        "status": "completed",
        "secrets": {
            "findings": secret_rows,
            "counts": {
                "total": 61,
                "by_origin": {"team": 60, "vendored": 1, "generated": 0, "unknown": 0},
            },
            "working_tree": {"status": "completed"},
            "history": {"message": "ok"},
            "catalogue": {},
            "findings_truncated": 0,
        },
        "cryptography": {"file_types_present": []},
    }
    html = render_secrets_crypto_html(review, escape=str, finding_href=lambda rule: rule)
    assert "vendor/k.py" in html
    assert "This table shows 50 of 61 row(s), keeping rows from every origin" in html
    assert "1 of 1 vendored" in html
    markdown = "\n".join(
        render_secrets_crypto_markdown(review, cell=lambda text: text, code=lambda text: text)
    )
    assert "vendor/k.py" in markdown and "1 of 1 vendored" in markdown


# Line numbers ------------------------------------------------------------------------------


def test_line_numbers_follow_newlines_only():
    text = "a\fb\r\nc\x0bd\n\u2028e\nlast"
    lines, _ = bounded_lines(text)
    assert lines == ["a\fb", "c\x0bd", "\u2028e", "last"]
    assert bounded_lines("one\ntwo\n")[0] == ["one", "two"]


def test_form_feed_does_not_shift_the_reported_line(tmp_path):
    item = tmp_path / "src/legacy.py"
    item.parent.mkdir(parents=True)
    item.write_text(f'# page\f break\nX = 1\nAWS_ID = "{SECRETS.aws_key_id}"\n', encoding="utf-8")
    review = review_secrets_and_crypto(
        tmp_path,
        [FileInventory("src/legacy.py", "", 3, 0, 3, item.stat().st_size)],
        scan_git_history=False,
        salt=SALT,
    )
    row = review.section["secrets"]["findings"][0]
    assert (row["path"], row["line"], row["origin"]) == ("src/legacy.py", 3, "team")


# Partial and failed states -----------------------------------------------------------------


def test_listing_committed_files_that_times_out_is_partial_not_clean(tmp_path, monkeypatch):
    root = _project(tmp_path)

    def slow(*_args, **kwargs):
        raise subprocess.TimeoutExpired("git", kwargs.get("timeout", 1))

    monkeypatch.setattr(secrets_crypto.subprocess, "run", slow)
    review = review_secrets_and_crypto(
        root, [], scan_git_history=False, root_is_git=True, salt=SALT
    )
    working = review.section["secrets"]["working_tree"]
    assert working["status"] == "partial"
    assert working["ignored_folders"]["state"] == "timed_out"
    assert review.section["cryptography"]["status"] == "partial"
    statuses = {item.name: item for item in review.analyzers}
    assert statuses["secret_scan"].status == "partial"
    assert "timed out" in statuses["secret_scan"].message


def test_non_repository_reviews_the_inventory_and_says_ignored_folders_were_not_read(tmp_path):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "k.py").write_text(f'K = "{SECRETS.aws_key_id}"\n', encoding="utf-8")
    review = review_secrets_and_crypto(tmp_path, [], scan_git_history=False, salt=SALT)
    working = review.section["secrets"]["working_tree"]
    assert working["status"] == "completed"
    assert working["ignored_folders"]["state"] == "not_repository"
    assert re.search(r"not listed or reviewed", working["ignored_folders"]["message"])
