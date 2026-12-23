import json
from collections import Counter

import pytest

from codespyglass.analyzers.osv_scanner import Vulnerability
from codespyglass.insights import dependency_usage as usage_module
from codespyglass.insights import module_graph
from codespyglass.insights.dependency_usage import (
    build_dependency_usage,
    responsible_examples,
    usage_key,
    usage_statement,
)
from codespyglass.insights.enrich import InsightOptions, build_insights
from codespyglass.insights.module_graph import build_module_graph, collect_imports
from codespyglass.priorities import build_priority_assessments
from codespyglass.remediation import apply_remediation_review, build_remediation_plan
from codespyglass.renderers.brief import _action
from codespyglass.renderers.markdown import _responsible_lines
from codespyglass.renderers.remediation import render_remediation_report
from codespyglass.renderers.vulnerability_evidence import render_vulnerability_evidence

PNPM = """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      next:
        specifier: ^14.0.0
        version: 14.0.0(react@18.2.0)
    devDependencies:
      vitest:
        specifier: ^1
        version: 1.0.0
packages:
  next@14.0.0:
    resolution: {integrity: sha512-a}
  react@18.2.0:
    resolution: {integrity: sha512-b}
  postcss@8.4.0:
    resolution: {integrity: sha512-c}
  nanoid@3.3.0:
    resolution: {integrity: sha512-d}
  vitest@1.0.0:
    resolution: {integrity: sha512-e}
  tinyspy@2.0.0:
    resolution: {integrity: sha512-f}
snapshots:
  next@14.0.0(react@18.2.0):
    dependencies:
      postcss: 8.4.0
      react: 18.2.0
  react@18.2.0: {}
  postcss@8.4.0:
    dependencies:
      nanoid: 3.3.0
  nanoid@3.3.0:
    dependencies:
      postcss: 8.4.0
  vitest@1.0.0:
    dependencies:
      nanoid: 3.3.0
      tinyspy: 2.0.0
  tinyspy@2.0.0: {}
"""
TOOLS_LOCK = {
    "lockfileVersion": 3,
    "packages": {
        "": {"dependencies": {"lodash": "^4"}},
        "node_modules/lodash": {"version": "4.17.20"},
    },
}
SOURCES = {
    "src/app.ts": "import next from 'next'\nimport type { Plugin } from 'postcss'\n"
    "const SECRET_SOURCE_TEXT = 1\n",
    "src/app.test.ts": "import { describe } from 'vitest'\n",
    "tools/run.js": "const _ = require('lodash')\nconst id = await import('nanoid')\n",
    "tools/other.js": "import next from 'next'\n",
}


def _vuln(package, version, advisory, severity, source):
    return {
        "advisory_id": advisory,
        "aliases": [],
        "package": package,
        "ecosystem": "npm",
        "version": version,
        "fixed_versions": ["9.9.9"],
        "affected_ranges": [],
        "source_path": source,
        "summary": "Advisory summary",
        "severity": severity,
    }


def _payload(tmp_path):
    files = {
        "pnpm-lock.yaml": PNPM,
        "tools/package-lock.json": json.dumps(TOOLS_LOCK),
        **SOURCES,
    }
    rows = []
    for path, text in files.items():
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        rows.append(
            {
                "path": path,
                "loc": text.count("\n"),
                "language": "TypeScript",
                "is_binary": False,
                "file_category": "source_code"
                if path.endswith((".ts", ".js"))
                else "dependency_metadata",
            }
        )
    dependencies = [
        {"ecosystem": "npm", "name": name, "version": version, "source_path": "pnpm-lock.yaml"}
        for name, version in (
            ("next", "14.0.0"),
            ("react", "18.2.0"),
            ("postcss", "8.4.0"),
            ("nanoid", "3.3.0"),
            ("vitest", "1.0.0"),
            ("tinyspy", "2.0.0"),
        )
    ] + [
        {
            "ecosystem": "npm",
            "name": "lodash",
            "version": "4.17.20",
            "source_path": "tools/package-lock.json",
        }
    ]
    vulnerabilities = [
        _vuln("next", "14.0.0", "GHSA-next", "CRITICAL", "pnpm-lock.yaml"),
        _vuln("nanoid", "3.3.0", "GHSA-nano", "HIGH", "pnpm-lock.yaml"),
        _vuln("postcss", "8.4.0", "GHSA-post-1", "MODERATE", "pnpm-lock.yaml"),
        _vuln("postcss", "8.4.0", "GHSA-post-2", "MODERATE", "pnpm-lock.yaml"),
        _vuln("tinyspy", "2.0.0", "GHSA-tiny", "CRITICAL", "pnpm-lock.yaml"),
        _vuln("lodash", "4.17.20", "GHSA-lodash", "HIGH", "tools/package-lock.json"),
    ]
    return {
        "scan_id": "scan-1",
        "root_label": "demo",
        "files": rows,
        "project_structure": {
            "projects": [{"id": "root", "path": "."}, {"id": "tools", "path": "tools"}]
        },
        "dependencies": dependencies,
        "vulnerabilities": vulnerabilities,
        "analyzers": [{"name": "vulnerability_lookup", "status": "completed"}],
    }


def _usage(tmp_path):
    payload = _payload(tmp_path)
    scan = collect_imports(tmp_path, payload["files"], payload["project_structure"])
    return payload, build_dependency_usage(tmp_path, payload, scan)


def _entry(usage, name, version):
    return next(row for row in usage["packages"] if row["key"] == usage_key("npm", name, version))


def test_level_one_and_two_join_with_totals_counted_once(tmp_path):
    _, usage = _usage(tmp_path)
    summary = usage["summary"]

    assert usage["status"] == "completed"
    assert summary["advisory_matches"] == 6 == summary["traced_to_direct"]
    assert (summary["direct"], summary["transitive"], summary["unknown"]) == (2, 4, 0)
    assert summary["development_only"] == 1  # tinyspy arrives only through vitest
    assert summary["without_import"] == 1 and summary["with_production_import"] == 5

    nanoid = _entry(usage, "nanoid", "3.3.0")
    assert nanoid["relation"] == "transitive"
    assert [(row["name"], row["path"]) for row in nanoid["introducers"]] == [
        ("vitest", ["vitest@1.0.0", "nanoid@3.3.0"]),
        ("next", ["next@14.0.0", "postcss@8.4.0", "nanoid@3.3.0"]),
    ]
    assert nanoid["kinds"] == ["development", "production"] and not nanoid["development_only"]
    tinyspy = _entry(usage, "tinyspy", "2.0.0")
    assert tinyspy["development_only"] and tinyspy["imports"]["total"] == 0

    responsible = {row["name"]: row for row in usage["responsible"]}
    # next: its own critical, nanoid's high and postcss's two medium; one count per match.
    assert responsible["next"]["matches"]["total"] == 4
    assert responsible["next"]["matches"]["critical"] == 1
    assert responsible["vitest"]["matches"] == {
        "critical": 1,
        "high": 1,
        "medium": 2,
        "low": 0,
        "unknown": 0,
        "total": 4,
    }
    assert responsible["lodash"]["project"] == "tools"
    assert summary["responsible_direct_dependencies"] == 3
    assert usage_statement(usage).startswith("6 advisory matches trace to 3 direct dependencies")


def test_import_files_scope_test_split_and_type_only(tmp_path):
    _, usage = _usage(tmp_path)
    imports = usage["imports"]

    next_files = {row["path"]: row for row in imports["npm:next"]["files"]}
    assert set(next_files) == {"src/app.ts", "tools/other.js"}
    # tools/other.js sits under tools/package-lock.json, not the root lockfile pinning next.
    assert next_files["tools/other.js"]["scope"] == "tools"
    assert next_files["src/app.ts"]["scope"] == "." and next_files["src/app.ts"]["line"] == 1
    entry = _entry(usage, "next", "14.0.0")
    assert entry["imports"]["same_scope"] == 1 and entry["imports"]["other_scope"] == 1

    assert imports["npm:vitest"]["test"] == 1 and imports["npm:vitest"]["production"] == 0
    assert imports["npm:postcss"]["files"][0]["type_only"]
    assert imports["npm:nanoid"]["files"][0]["path"] == "tools/run.js"  # dynamic import()


def test_files_listed_per_package_are_capped_with_a_total(tmp_path, monkeypatch):
    monkeypatch.setattr(usage_module, "MAX_FILES_PER_PACKAGE", 1)
    _, usage = _usage(tmp_path)
    assert imports_total(usage, "npm:next") == (2, 1)


def imports_total(usage, key):
    row = usage["imports"][key]
    return row["total"], len(row["files"])


def test_no_source_text_is_stored(tmp_path):
    _, usage = _usage(tmp_path)
    text = json.dumps(usage)
    assert "SECRET_SOURCE_TEXT" not in text and "require(" not in text and "describe" not in text


def test_missing_edges_give_unknown_and_a_reason(tmp_path):
    payload = _payload(tmp_path)
    (tmp_path / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\npackages: [", encoding="utf-8"
    )
    scan = collect_imports(tmp_path, payload["files"], payload["project_structure"])
    usage = build_dependency_usage(tmp_path, payload, scan)
    entry = _entry(usage, "nanoid", "3.3.0")
    assert entry["relation"] == "unknown" and entry["introducers"] == []
    assert "unable to read dependency edges" in entry["notes"][0]
    assert usage["summary"]["unknown"] == 5
    lockfiles = {row["path"]: row for row in usage["coverage"]["lockfiles"]}
    assert not lockfiles["pnpm-lock.yaml"]["edges"]


def test_one_read_per_source_file_and_module_map_unchanged(tmp_path, monkeypatch):
    payload = _payload(tmp_path)
    calls: Counter[str] = Counter()
    original = module_graph._read_source

    def counting(root, relative, *args):
        calls[relative] += 1
        return original(root, relative, *args)

    reference = build_module_graph(tmp_path, payload["files"], payload["project_structure"])
    monkeypatch.setattr(module_graph, "_read_source", counting)
    scan = collect_imports(tmp_path, payload["files"], payload["project_structure"])
    shared = build_module_graph(
        tmp_path, payload["files"], payload["project_structure"], imports=scan
    )
    build_dependency_usage(tmp_path, payload, scan)

    assert shared == reference
    assert {path: calls[path] for path in SOURCES} == dict.fromkeys(SOURCES, 1)


def test_build_insights_annotates_the_advisory_action_without_changing_grades(tmp_path):
    payload = _payload(tmp_path)
    payload["priority_assessments"] = [
        {
            "metric_id": "dependencies.known_advisories",
            "kind": "product",
            "level": 1,
            "title": "Known dependency vulnerabilities",
            "summary": "6 matches.",
            "action": "Update the affected packages.",
            "examples": [],
            "criteria": [],
        }
    ]
    insights = build_insights(tmp_path, payload, [], InsightOptions(delivery=False))
    action = next(row for row in insights["brief"]["actions"] if row.get("evidence_url"))
    assert "trace to 3 direct dependencies" in action["why"]
    assert [example["path"] for example in action["examples"]][:2] == ["next", "vitest"]
    assert action["level"] == 1
    assert insights["dependency_usage"]["status"] == "completed"
    assert 'href="evidence.html#dependency-responsible"' in _action(action)


def test_insights_survive_a_usage_failure(tmp_path, monkeypatch):
    payload = _payload(tmp_path)

    def boom(*_args):
        raise RuntimeError("secret detail")

    monkeypatch.setattr("codespyglass.insights.enrich.build_dependency_usage", boom)
    insights = build_insights(tmp_path, payload, [], InsightOptions(delivery=False))
    assert insights["dependency_usage"]["status"] == "failed"
    assert "secret" not in insights["dependency_usage"]["reason"]


def test_evidence_rows_show_usage_and_escape_hostile_names(tmp_path):
    payload, usage = _usage(tmp_path)
    payload["dependency_usage"] = usage
    usage["responsible"][0]["name"] = "<script>alert(1)</script>"
    usage["imports"]["npm:next"]["files"][0]["path"] = 'src/"><img src=x>.ts'
    html = render_vulnerability_evidence(payload)

    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    assert '"><img' not in html
    assert 'id="dependency-responsible"' in html
    assert "6 advisory matches trace to 3 direct dependencies" in html
    assert "No importing file found. This is not proof the package is unused" in html
    assert html.count('class="vuln-row"') == 6
    assert "<strong>transitive</strong>, brought in by" in html
    assert "development only" in html and "type-only import" in html
    assert "outside this lockfile&#x27;s folder" in html


def test_evidence_without_usage_block_renders_as_before(tmp_path):
    payload, _ = _usage(tmp_path)
    html = render_vulnerability_evidence(payload)
    assert "Used by" not in html and "dependency-responsible" not in html


def test_remediation_items_name_the_direct_dependency_and_retest_files(tmp_path):
    payload, usage = _usage(tmp_path)
    before = build_remediation_plan(payload)
    payload["dependency_usage"] = usage
    plan = build_remediation_plan(payload)

    assert plan["contract_version"] == before["contract_version"] == "1.0"
    assert [row["id"] for row in plan["findings"]] == [row["id"] for row in before["findings"]]
    tiny = next(row for row in plan["findings"] if row["evidence"]["package"] == "tinyspy")
    assert tiny["dependency_usage"]["relation"] == "transitive"
    assert tiny["dependency_usage"]["upgrade"][0]["name"] == "vitest"
    assert any("arrives transitively through vitest" in action for action in tiny["actions"])
    assert any("development dependency" in action for action in tiny["actions"])
    nxt = next(row for row in plan["findings"] if row["evidence"]["package"] == "next")
    assert {item["path"] for item in nxt["source_evidence"]} >= {"src/app.ts", "pnpm-lock.yaml"}

    reviewed = apply_remediation_review(
        plan, {"scan_id": "scan-1", "findings": [{"id": tiny["id"], "priority": "now"}]}
    )
    assert reviewed["findings"][0]["dependency_usage"]
    page = render_remediation_report(plan)
    assert "Direct dependency to upgrade" in page and "Files to retest" in page
    assert "No importing file was found. That is not proof" in page
    assert "Files to retest" not in render_remediation_report(before)


def test_markdown_and_statement_helpers(tmp_path):
    _, usage = _usage(tmp_path)
    lines = _responsible_lines(usage)
    assert lines[0] == "### Direct dependencies responsible for these advisories"
    assert any(line.startswith("| npm:next | . | production | 1 | 1 | 2 |") for line in lines)
    assert _responsible_lines({"summary": {}}) == []
    assert usage_statement(None) is None
    assert responsible_examples(usage)[0]["path"] == "next"


@pytest.mark.parametrize("status", ["failed", "no_advisory_matches"])
def test_remediation_ignores_unusable_usage_blocks(tmp_path, status):
    payload, _ = _usage(tmp_path)
    payload["dependency_usage"] = {"status": status}
    assert all("dependency_usage" not in row for row in build_remediation_plan(payload)["findings"])


def test_import_lines_skip_blank_lines_and_rust_comments_are_not_imports(tmp_path):
    sources = {
        "web/next.config.ts": "// config\n\n\n\nimport type { NextConfig } from 'next'\n",
        "src/lib.rs": "//! | `serde_json::Value` | TEXT |\n/// see serde_json::to_string\n"
        "fn f() { let v = serde_json::json!({}); }\n",
    }
    rows = []
    for path, text in sources.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text, encoding="utf-8")
        rows.append({"path": path, "loc": 3, "is_binary": False, "file_category": "source_code"})
    scan = collect_imports(tmp_path, rows, {"projects": [{"id": "root", "path": "."}]})
    lines = {(item.path, item.spec): item.line for item in scan.externals}
    assert lines[("web/next.config.ts", "next")] == 5
    assert lines[("src/lib.rs", "serde_json")] == 3  # the code line, not the doc comments


def test_tooling_config_importers_are_counted_apart_from_production(tmp_path):
    payload = _payload(tmp_path)
    payload["files"] = [row for row in payload["files"] if row["path"] != "tools/run.js"]
    config = "import _ from 'lodash'\n"
    (tmp_path / "tools/vitest.config.ts").write_text(config, encoding="utf-8")
    payload["files"].append(
        {
            "path": "tools/vitest.config.ts",
            "loc": 1,
            "language": "TypeScript",
            "is_binary": False,
            "file_category": "source_code",
        }
    )
    scan = collect_imports(tmp_path, payload["files"], payload["project_structure"])
    usage = build_dependency_usage(tmp_path, payload, scan)

    lodash = _entry(usage, "lodash", "4.17.20")
    assert lodash["imports"]["production"] == 0
    assert lodash["imports"]["test"] == 0
    assert lodash["imports"]["tooling"] == 1
    assert usage["imports"]["npm:lodash"]["files"][0]["tooling"] is True
    summary = usage["summary"]
    assert summary["with_tooling_only_import"] == 1
    assert (
        summary["with_production_import"] == 3
    )  # next and postcss; lodash is tooling only, nanoid lost its importer
    html = render_vulnerability_evidence({**payload, "dependency_usage": usage})
    assert "build or test tooling" in html


def test_aliased_advisory_records_count_once_like_the_headline(tmp_path):
    # OSV returns a GHSA and a PYSEC record of one CVE for one package version (#175).
    payload = _payload(tmp_path)
    first = _vuln("next", "14.0.0", "GHSA-next", "CRITICAL", "pnpm-lock.yaml")
    second = _vuln("next", "14.0.0", "PYSEC-next", "CRITICAL", "pnpm-lock.yaml")
    first["aliases"], second["aliases"] = ["CVE-2026-0175"], ["CVE-2026-0175", "GHSA-next"]
    payload["vulnerabilities"] = [first, second, *payload["vulnerabilities"][1:]]
    # An unrelated package that shares the CVE is still its own match.
    payload["vulnerabilities"].append(
        _vuln("lodash", "4.17.20", "GHSA-lodash-2", "LOW", "tools/package-lock.json")
        | {"aliases": ["CVE-2026-0175"]}
    )
    scan = collect_imports(tmp_path, payload["files"], payload["project_structure"])
    usage = build_dependency_usage(tmp_path, payload, scan)
    summary = usage["summary"]

    assert len(payload["vulnerabilities"]) == 8
    assert summary["advisory_matches"] == 7 == summary["traced_to_direct"]
    assert _entry(usage, "next", "14.0.0")["advisory_matches"] == 1
    assert _entry(usage, "lodash", "4.17.20")["advisory_matches"] == 2
    responsible = {row["name"]: row for row in usage["responsible"]}
    assert responsible["next"]["matches"]["critical"] == 1
    assert responsible["next"]["matches"]["total"] == 4
    assert usage_statement(usage).startswith("7 advisory matches trace to")

    headline = next(
        item
        for item in build_priority_assessments(
            vulnerabilities=[Vulnerability(**row) for row in payload["vulnerabilities"]]
        )
        if item.metric_id == "dependencies.known_advisories"
    )
    assert headline.summary.startswith("7 distinct package-version/advisory matches")
    assert "2 critical," in headline.summary
