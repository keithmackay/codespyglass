"""Fixed release per match, bump size, the Ready to apply list and its effect on the grade."""

import json
from dataclasses import replace

import pytest

from codespyglass.advisory_fixes import (
    affected_intervals,
    bump_kind,
    fixed_release,
    lacks_fix,
    ready_to_apply,
    version_key,
)
from codespyglass.analyzers.osv_scanner import OsvScanResult, normalize_osv_results
from codespyglass.models import AnalyzerStatus
from codespyglass.priorities import build_priority_assessments
from codespyglass.renderers.advisory_fixes import ready_markdown, render_ready
from codespyglass.scan import write_scan


def _advisory(identifier, name, *lines, severity="HIGH", ecosystem="npm", kind="SEMVER"):
    """An OSV record; each line is (introduced, event name, version) or (introduced,)."""
    ranges = [
        {
            "type": kind,
            "events": [
                {"introduced": line[0]},
                *([{line[1]: line[2]}] if len(line) > 1 else []),
            ],
        }
        for line in lines
    ]
    return {
        "id": identifier,
        "summary": f"Problem in {name}",
        "affected": [{"package": {"name": name, "ecosystem": ecosystem}, "ranges": ranges}],
        "database_specific": {"severity": severity},
    }


def _result(path, *packages, ecosystem="npm"):
    return {
        "source": {"path": path},
        "packages": [
            {
                "package": {"name": name, "version": version, "ecosystem": ecosystem},
                "vulnerabilities": list(advisories),
            }
            for name, version, advisories in packages
        ],
    }


def _records(tmp_path, *results):
    return normalize_osv_results({"results": list(results)}, tmp_path)


def _lock(root, direct, transitive=()):
    root.mkdir(parents=True, exist_ok=True)
    first = next(iter(direct))
    packages = {"": {"dependencies": dict(direct)}}
    for name, version in direct.items():
        packages[f"node_modules/{name}"] = {"version": version}
    packages[f"node_modules/{first}"]["dependencies"] = dict(transitive)
    for name, version in dict(transitive).items():
        packages[f"node_modules/{name}"] = {"version": version}
    (root / "package.json").write_text(json.dumps({"dependencies": dict(direct)}))
    (root / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": packages})
    )


def _scan(tmp_path, monkeypatch, records, **options):
    monkeypatch.setattr(
        "codespyglass.scan.run_osv_scanner",
        lambda _root, *, mode, **_kwargs: OsvScanResult(
            "completed", mode, "2.7.1", vulnerabilities=records
        ),
    )
    output = tmp_path / "out"
    write_scan(tmp_path / "repo", output, include_package_licenses=False, **options)
    return json.loads((output / "results.json").read_text()), output


# --- the issue's acceptance case --------------------------------------------------------


@pytest.fixture
def scanned(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    _lock(root, {"fixable": "1.2.3", "stuck": "2.0.0"}, {"deep": "3.0.0"})
    (root / "app.js").write_text("import thing from 'fixable';\n")
    records = _records(
        root,
        _result(
            "package-lock.json",
            ("fixable", "1.2.3", [_advisory("GHSA-aaaa", "fixable", ("0", "fixed", "1.2.4"))]),
            ("stuck", "2.0.0", [_advisory("GHSA-bbbb", "stuck", ("0",), severity="CRITICAL")]),
            ("deep", "3.0.0", [_advisory("GHSA-cccc", "deep", ("0", "fixed", "3.1.0"))]),
        ),
    )
    return _scan(tmp_path, monkeypatch, records)


def test_a_patch_fix_is_ready_to_apply_and_a_missing_fix_is_named(scanned):
    results, output = scanned
    rows = {row["package"]: row for row in results["vulnerabilities"]}
    fields = ("fixed_version", "bump_kind", "direct", "fix_status", "first_party_import")
    assert [rows["fixable"][key] for key in fields] == [
        "1.2.4",
        "patch",
        True,
        "fixed",
        "production",
    ]
    assert [rows["stuck"][key] for key in fields] == [None, None, True, "none", "not_found"]
    assert [rows["deep"][key] for key in fields[:3]] == ["3.1.0", "minor", False]
    assert "affected_intervals" not in rows["fixable"]

    ready = results["dependency_usage"]["ready_to_apply"]
    assert ready["updates"] == [
        {
            "manifest": "package.json",
            "lockfile": "package-lock.json",
            "ecosystem": "npm",
            "package": "fixable",
            "installed_version": "1.2.3",
            "target_version": "1.2.4",
            "bump_kind": "patch",
            "closes": ["GHSA-aaaa"],
            "still_open": 0,
            "first_party_import": "production",
        }
    ]
    assert ready["small_fixes_not_listed"] == {"transitive": 1, "unknown": 0}
    for name in ("report.html", "report.md", "evidence.html"):
        text = (output / name).read_text().replace("\\", "")
        assert "Ready to apply" in text and "1.2.4 (patch bump)" in text
        assert "no fixed release" in text
        assert "1 in transitive dependencies" in text


def test_without_usage_evidence_direct_use_is_not_determined(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    _lock(root, {"fixable": "1.2.3"})
    records = _records(
        root,
        _result(
            "package-lock.json",
            ("fixable", "1.2.3", [_advisory("GHSA-aaaa", "fixable", ("0", "fixed", "1.2.4"))]),
        ),
    )

    def broken(*_args, **_kwargs):
        raise RuntimeError("usage failed")

    monkeypatch.setattr("codespyglass.insights.enrich.build_dependency_usage", broken)
    results, output = _scan(tmp_path, monkeypatch, records)
    row = results["vulnerabilities"][0]
    assert (row["fixed_version"], row["bump_kind"], row["direct"]) == ("1.2.4", "patch", None)
    assert results["dependency_usage"]["status"] == "failed"
    assert "Ready to apply" not in (output / "report.html").read_text()
    assert "direct or transitive not determined" in (output / "report.html").read_text()


# --- which release fixes the installed version ------------------------------------------


@pytest.mark.parametrize(
    ("version", "lines", "expected"),
    [
        ("2.5.0", [("2.0.0", "fixed", "2.5.3"), ("3.0.0", "fixed", "3.1.2")], ("2.5.3", "fixed")),
        ("3.0.0", [("2.0.0", "fixed", "2.5.3"), ("3.0.0", "fixed", "3.1.2")], ("3.1.2", "fixed")),
        ("1.0.0", [("0",)], (None, "none")),
        ("1.0.0", [("0", "last_affected", "1.4.0")], (None, "unknown")),
        ("1.4.0", [("0", "last_affected", "1.4.0")], (None, "unknown")),
        ("9.0.0", [("0", "fixed", "2.0.0")], (None, "unknown")),
        # The first fix is inside another affected range, so the next one is needed.
        ("1.0.0", [("0", "fixed", "1.1.0"), ("1.1.0", "fixed", "1.1.5")], ("1.1.5", "fixed")),
        # One range is open while another claims a fix: contradictory, so not "none".
        ("1.0.0", [("0", "fixed", "1.1.0"), ("0",)], (None, "unknown")),
        ("not-a-version", [("0",)], (None, "unknown")),
        ("1.0.0", [("0", "fixed", "garbage")], (None, "unknown")),
        ("1.0.0", [], (None, "unknown")),
        ("2.0.0-rc.1", [("0", "fixed", "2.0.0")], ("2.0.0", "fixed")),
        ("1.0.0", [("0", "limit", "2.0.0")], (None, "unknown")),
        # One unreadable range: the readable fix 1.1.0 may lie inside it.
        ("1.0.0", [("0", "fixed", "1.1.0"), ("1.1.0", "fixed", "1.1.x")], (None, "unknown")),
    ],
)
def test_the_fix_is_for_the_installed_release_line(version, lines, expected):
    advisory = _advisory("GHSA-x", "demo", *lines)
    intervals = affected_intervals(advisory, "npm", "demo")
    assert fixed_release("npm", version, intervals) == expected


def test_events_of_one_range_may_hold_several_lines_in_any_order():
    advisory = _advisory("GHSA-x", "demo", ("0",))
    advisory["affected"][0]["ranges"][0]["events"] = [
        {"fixed": "3.1.2"},
        {"introduced": "3.0.0"},
        {"fixed": "2.5.3"},
        {"introduced": "0"},
    ]
    intervals = affected_intervals(advisory, "npm", "demo")
    assert fixed_release("npm", "2.0.0", intervals) == ("2.5.3", "fixed")
    assert fixed_release("npm", "3.0.1", intervals) == ("3.1.2", "fixed")


def test_a_bound_recorded_outside_the_events_is_not_read_as_no_fix():
    advisory = _advisory("GHSA-x", "demo", ("0",))
    advisory["affected"][0]["database_specific"] = {"last_known_affected_version_range": "< 2.0"}
    intervals = affected_intervals(advisory, "npm", "demo")
    assert fixed_release("npm", "1.0.0", intervals) == (None, "unknown")


def test_composer_patch_releases_follow_their_base():
    assert version_key("Packagist", "2.4.3") < version_key("Packagist", "2.4.3-p1")
    assert version_key("Packagist", "2.4.3-p1") < version_key("Packagist", "2.4.4")
    assert version_key("Packagist", "2.4.3-RC1") < version_key("Packagist", "2.4.3")


def test_another_packages_fix_is_never_offered(tmp_path):
    advisory = _advisory("GHSA-x", "lodash-es", ("0", "fixed", "4.17.99"))
    advisory["affected"] += _advisory("GHSA-x", "lodash", ("0",))["affected"]
    record = _records(tmp_path, _result("package-lock.json", ("lodash", "4.17.20", [advisory])))[0]
    assert record.fixed_versions == ["4.17.99"]  # the published list still covers both
    assert (record.fixed_version, record.fix_status) == (None, "none")


@pytest.mark.parametrize(
    "affected",
    [None, "x", [None], [{"package": "x"}], [{"package": {"name": "demo", "ecosystem": "npm"}}]]
    + [
        [{"package": {"name": "demo", "ecosystem": "npm"}, "ranges": ranges}]
        for ranges in (
            None,
            [None],
            [{"type": "GIT", "events": [{"introduced": "0"}]}],
            [{"type": "SEMVER", "events": None}],
            [{"type": "SEMVER", "events": [None, {"introduced": 3}]}],
            [{"type": "SEMVER", "events": [{"introduced": "9" * 5000}]}],
        )
    ],
)
def test_malformed_ranges_give_no_answer(affected):
    intervals = affected_intervals({"affected": affected}, "npm", "demo")
    assert fixed_release("npm", "1.0.0", intervals) == (None, "unknown")


# --- ordering and step size -------------------------------------------------------------


@pytest.mark.parametrize(
    ("ecosystem", "versions"),
    [
        ("npm", ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2"]),
        ("npm", ["1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0"]),
        ("PyPI", ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.0.1"]),
        ("Maven", ["2.0.0-M1", "2.0.0-RC1", "2.0.0.RELEASE", "2.0.1"]),
        ("Go", ["0.0.0-20200101000000-abc", "0.0.0-20210101000000-abc", "v0.1.0"]),
        ("RubyGems", ["7.0.0.rc1", "7.0.0", "7.0.0.1"]),
    ],
)
def test_versions_sort_as_their_ecosystem_defines(ecosystem, versions):
    keys = [version_key(ecosystem, value) for value in versions]
    assert None not in keys and keys == sorted(keys) and len(set(keys)) == len(keys)


@pytest.mark.parametrize(
    ("ecosystem", "version"),
    [("PyPI", "1!2.0"), ("PyPI", "1.0rc1.dev2"), ("Debian:12", "1.0"), ("npm", "latest")],
)
def test_versions_that_are_not_understood_are_not_ordered(ecosystem, version):
    assert version_key(ecosystem, version) is None


@pytest.mark.parametrize(
    ("installed", "target", "expected"),
    [
        ("1.2.3", "1.2.4", "patch"),
        ("1.2.3", "1.3.0", "minor"),
        ("1.2.3", "2.0.0", "major"),
        ("0.4.0", "0.5.0", "minor"),
        ("1.2", "1.2.1", "patch"),
        ("4.1.100.1", "4.1.100.2", "patch"),
        ("2.0.0-rc.1", "2.0.0", "patch"),
        ("1.2.3", "1.2.3", None),
        ("2.0.0", "1.9.9", None),
        ("1.2.3", "", None),
    ],
)
def test_bump_kind_is_the_first_number_that_changes(installed, target, expected):
    assert bump_kind("npm", installed, target) == expected


# --- the ready list ---------------------------------------------------------------------


def _usage(records, *, relation="direct", places=(("package-lock.json", "."),)):
    from codespyglass.insights.dependency_usage import usage_key

    keys = {usage_key(item.ecosystem, item.package, item.version) for item in records}
    return {
        "status": "completed",
        "packages": [
            {
                "key": key,
                "ecosystem": "npm",
                "relation": relation,
                "direct_in": [{"lockfile": path, "folder": folder} for path, folder in places],
            }
            for key in sorted(keys)
        ],
    }


def _demo(tmp_path, *advisories, version="1.2.0"):
    return _records(tmp_path, _result("package-lock.json", ("demo", version, advisories)))


def test_the_target_avoids_every_listed_range_and_counts_what_stays_open(tmp_path):
    records = _demo(
        tmp_path,
        _advisory("GHSA-1", "demo", ("0", "fixed", "1.2.4"), ("1.3.0", "fixed", "1.3.2")),
        _advisory("GHSA-2", "demo", ("0", "fixed", "1.3.1")),
        _advisory("GHSA-3", "demo", ("0", "fixed", "2.0.0")),
        _advisory("GHSA-4", "demo", ("0",)),
    )
    (row,) = ready_to_apply(records, _usage(records), ["package.json"])["updates"]
    assert (row["target_version"], row["bump_kind"]) == ("1.3.2", "minor")
    assert row["closes"] == ["GHSA-1", "GHSA-2"] and row["still_open"] == 2


def test_a_target_that_would_need_a_major_step_drops_that_advisory(tmp_path):
    records = _demo(
        tmp_path,
        _advisory("GHSA-1", "demo", ("0", "fixed", "1.2.4"), ("1.3.0", "fixed", "2.0.0")),
        _advisory("GHSA-2", "demo", ("0", "fixed", "1.3.1")),
    )
    (row,) = ready_to_apply(records, _usage(records), [])["updates"]
    assert (row["target_version"], row["closes"], row["still_open"]) == ("1.2.4", ["GHSA-1"], 1)
    assert row["manifest"] == "package-lock.json"  # no package.json in the inventory


@pytest.mark.parametrize(
    ("installed", "fix", "listed"),
    [("0.2.3", "0.3.0", False), ("0.2.3", "0.2.4", True), ("0.0.3", "0.0.4", False)],
)
def test_below_one_only_safe_steps_are_listed(tmp_path, installed, fix, listed):
    records = _demo(tmp_path, _advisory("GHSA-1", "demo", ("0", "fixed", fix)), version=installed)
    assert bool(ready_to_apply(records, _usage(records), [])["updates"]) is listed


def test_direct_is_claimed_only_for_the_lockfile_that_declares_it(tmp_path):
    from codespyglass.advisory_fixes import with_usage

    records = _demo(tmp_path, _advisory("GHSA-1", "demo", ("0", "fixed", "1.2.1")))
    here = _usage(records)
    there = _usage(records, places=(("other/package-lock.json", "other"),))
    assert with_usage(records, here)[0].direct is True
    assert with_usage(records, there)[0].direct is None
    transitive = _usage(records, relation="transitive", places=())
    assert with_usage(records, transitive)[0].direct is False


def test_major_prerelease_transitive_and_vendored_fixes_are_not_listed(tmp_path):
    major = _demo(tmp_path, _advisory("GHSA-1", "demo", ("0", "fixed", "2.0.0")))
    early = _demo(tmp_path, _advisory("GHSA-1", "demo", ("0", "fixed", "1.2.1-rc.1")))
    small = _demo(tmp_path, _advisory("GHSA-1", "demo", ("0", "fixed", "1.2.1")))
    for records in (major, early):
        assert ready_to_apply(records, _usage(records), [])["updates"] == []
    for relation in ("transitive", "unknown"):
        ready = ready_to_apply(small, _usage(small, relation=relation), [])
        assert ready["updates"] == [] and ready["small_fixes_not_listed"][relation] == 1
    places = [("vendor/x/package-lock.json", "vendor/x"), ("web/package-lock.json", "web")]
    ready = ready_to_apply(small, _usage(small, places=places), ["web/package.json"])
    assert [row["manifest"] for row in ready["updates"]] == ["web/package.json"]
    assert ready["advisories_closed"] == 1
    assert ready_to_apply(small, {"status": "failed"}, []) is None


def test_ready_rows_are_escaped_and_malformed_sections_are_ignored():
    row = {"manifest": "a|b<script>", "package": "<img>", "closes": ["GHSA|1"], "still_open": 2}
    usage = {"ready_to_apply": {"updates": [row, None], "small_fixes_not_listed": None}}
    html, markdown = render_ready(usage), "\n".join(ready_markdown(usage))
    assert "<script>" not in html and "<img>" not in html
    assert "a|b" not in markdown and "<img>" not in markdown
    assert "2 other advisory match(es) on this version stay open" in html
    for value in (None, {}, {"ready_to_apply": []}, {"ready_to_apply": {"updates": 3}}):
        assert render_ready(value) == "" and ready_markdown(value) == []


# --- the grade --------------------------------------------------------------------------


def _grade(records):
    analyzers = [
        AnalyzerStatus("vulnerability_lookup", "completed", ""),
        AnalyzerStatus("dependency_inventory", "completed", ""),
    ]
    rows = build_priority_assessments(
        items=[], findings=[], analyzers=analyzers, dependencies=[], vulnerabilities=records
    )
    return next(row for row in rows if row.metric_id == "dependencies.known_advisories")


@pytest.mark.parametrize(
    ("severity", "fixable", "unfixable"), [("CRITICAL", 1, 2), ("HIGH", 2, 3), ("LOW", 4, 4)]
)
def test_a_match_with_no_fixed_release_weighs_less(tmp_path, severity, fixable, unfixable):
    fixed = _demo(tmp_path, _advisory("GHSA-1", "demo", ("0", "fixed", "2.0.0"), severity=severity))
    stuck = _demo(tmp_path, _advisory("GHSA-1", "demo", ("0",), severity=severity))
    assert _grade(fixed).level == fixable and "no fixed release" not in _grade(fixed).summary
    assert _grade(stuck).level == unfixable
    assert "1 match(es) have no fixed release and are graded one level less" in (
        _grade(stuck).summary
    )
    assert _grade([*fixed, *(replace(item, package="other") for item in stuck)]).level == fixable


def test_malware_unrated_and_unidentified_matches_keep_their_weight(tmp_path):
    malware = _demo(tmp_path, _advisory("MAL-2025-1", "demo", ("0",), severity="CRITICAL"))
    unknown = _demo(
        tmp_path, _advisory("GHSA-1", "demo", ("0", "last_affected", "1.9.0"), severity="CRITICAL")
    )
    assert _grade(malware).level == 1 and _grade(unknown).level == 1
    unrated = _demo(tmp_path, _advisory("GHSA-1", "demo", ("0",), severity=None))
    assert _grade(unrated).level == _grade([replace(unrated[0], fix_status="fixed")]).level
    # Two records of one vulnerability: a fix named by either one counts.
    stuck = _demo(tmp_path, _advisory("GHSA-1", "demo", ("0",), severity="CRITICAL"))[0]
    alias = replace(stuck, advisory_id="CVE-2025-1", aliases=["GHSA-1"], fix_status="fixed")
    assert _grade([stuck, alias]).level == 1
    assert not lacks_fix([])
