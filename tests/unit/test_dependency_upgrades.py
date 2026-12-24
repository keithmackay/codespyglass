"""The Dependency upgrade plan: one action per vulnerable package version."""

import json

import pytest

from codespyglass.analyzers.osv_scanner import OsvScanResult, normalize_osv_results
from codespyglass.dependency_upgrades import upgrade_rows
from codespyglass.models import AnalyzerStatus
from codespyglass.renderers.dependency_upgrades import render_upgrades, upgrades_markdown
from codespyglass.scan import write_scan

_DONE = [AnalyzerStatus("vulnerability_lookup", "completed")]


# Fixture builders, kept local so this module imports without a tests package.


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


def _section(text):
    start = text.index("### Dependency upgrade plan")
    return text[start : text.index("\n## ", start)]


def _one(tmp_path, *advisories, version="1.2.0", ecosystem="npm", name="demo"):
    records = _records(
        tmp_path, _result("package-lock.json", (name, version, advisories), ecosystem=ecosystem)
    )
    (row,) = upgrade_rows(records)
    return row


def test_report_rows_take_the_highest_fix_and_say_replace_when_none_exists(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    _lock(root, {"many": "1.2.0", "stuck": "2.0.0"})
    records = _records(
        root,
        _result(
            "package-lock.json",
            (
                "many",
                "1.2.0",
                [
                    _advisory("GHSA-1", "many", ("0", "fixed", "1.2.5")),
                    _advisory("GHSA-2", "many", ("0", "fixed", "1.10.0"), severity="CRITICAL"),
                    _advisory("GHSA-3", "many", ("0", "fixed", "1.9.0")),
                ],
            ),
            ("stuck", "2.0.0", [_advisory("GHSA-4", "stuck", ("0",))]),
        ),
    )
    _results, output = _scan(tmp_path, monkeypatch, records)
    markdown = _section((output / "report.md").read_text())
    lines = [line.replace("\\", "") for line in markdown.splitlines() if "\\(npm\\) |" in line]
    assert len(lines) == 2 and "many" in lines[0]  # critical first
    assert "| 3: 1 critical, 2 high |" in lines[0]
    assert "Upgrade to 1.10.0 (minor bump)" in lines[0]
    assert "GHSA-1, GHSA-2, GHSA-3" in lines[0]
    assert "Replace or remove: no fixed release" in lines[1]
    html = (output / "report.html").read_text()
    assert 'id="dependency-upgrade-plan"' in html and "Upgrade to 1.10.0 (minor bump)" in html


def test_lookups_off_say_unavailable_not_nothing_to_upgrade(tmp_path, monkeypatch):
    _lock(tmp_path / "repo", {"demo": "1.0.0"})
    _results, output = _scan(tmp_path, monkeypatch, [], vulnerability_mode=None)
    for name in ("report.md", "report.html"):
        text = (output / name).read_text()
        assert "Dependency upgrade plan" in text
        assert "Unavailable: the vulnerability lookup did not run" in text
        assert "no upgrade is needed" not in text


def test_offline_lookup_is_partial_and_an_empty_complete_one_needs_nothing(tmp_path, monkeypatch):
    _lock(tmp_path / "repo", {"demo": "1.0.0"})
    _results, output = _scan(tmp_path, monkeypatch, [], vulnerability_mode="offline")
    assert "lookup was partial" in _section((output / "report.md").read_text())
    lines = upgrades_markdown([], _DONE)
    assert "matched no open advisory to any package version" in "\n".join(lines)
    assert not any(line.startswith("|") for line in lines)
    assert "(0)" in render_upgrades([], _DONE)
    assert "Unavailable" in "\n".join(upgrades_markdown([], []))


def test_cells_are_escaped(tmp_path):
    records = _records(
        tmp_path,
        _result(
            "we|b/<x>/package-lock.json",
            ("a|b<img>", "1.0.0", [_advisory("GHSA-1", "a|b<img>", ("0", "fixed", "1.0.1"))]),
        ),
    )
    markdown = "\n".join(upgrades_markdown(records, _DONE))
    (row,) = [line for line in markdown.splitlines() if "\\(npm\\) |" in line]
    assert "a\\|b" in row and "we\\|b" in row and "<img>" not in row
    assert row.count(" | ") == 6  # seven cells, no extra column from the pipes
    html = render_upgrades(records, _DONE)
    assert "<img>" not in html and "&lt;img&gt;" in html


def test_major_and_prerelease_targets_are_flagged(tmp_path):
    records = _records(
        tmp_path,
        _result(
            "package-lock.json",
            ("demo", "1.2.0", [_advisory("GHSA-1", "demo", ("0", "fixed", "2.0.0"))]),
        ),
    )
    (major,) = upgrade_rows(records)
    assert (major["target_version"], major["bump_kind"]) == ("2.0.0", "major")
    assert "Upgrade to 2.0.0 (major bump, may break)" in upgrades_markdown(records, _DONE)[
        -2
    ].replace("\\", "")
    early = _one(
        tmp_path,
        _advisory("GHSA-1", "demo", ("0", "fixed", "1.3.0-rc.1")),
        _advisory("GHSA-2", "demo", ("0", "fixed", "1.3.0-beta.2")),
    )
    assert (early["target_version"], early["prerelease"]) == ("1.3.0-rc.1", True)


@pytest.mark.parametrize(
    ("ecosystem", "version", "fixes", "expected"),
    [
        ("npm", "1.2.0", ["1.9.0", "1.10.0"], "1.10.0"),
        ("npm", "1.2.0", ["2.0.0-rc.1", "2.0.0"], "2.0.0"),
        ("PyPI", "1.0", ["1.0.1rc1", "1.0.1"], "1.0.1"),
        ("PyPI", "1.0", ["1.0.post1", "1.0.0.1"], "1.0.0.1"),
        ("Maven", "1.0", ["1.1-beta", "1.1"], "1.1"),
    ],
)
def test_the_target_uses_the_ecosystem_order(tmp_path, ecosystem, version, fixes, expected):
    advisories = [
        _advisory(f"GHSA-{i}", "demo", ("0", "fixed", fix), ecosystem=ecosystem, kind="ECOSYSTEM")
        for i, fix in enumerate(fixes)
    ]
    row = _one(tmp_path, *advisories, version=version, ecosystem=ecosystem)
    assert (row["action"], row["target_version"]) == ("upgrade", expected)


def test_unknown_fixes_and_malware_are_not_called_replace(tmp_path):
    unknown = _one(
        tmp_path,
        _advisory("GHSA-1", "demo", ("0", "fixed", "1.3.0")),
        _advisory("GHSA-2", "demo", ("0", "last_affected", "1.2.0")),
    )
    assert unknown["action"] == "unknown" and unknown["basis_advisories"] == ["GHSA-2"]
    assert unknown["published_fixed_versions"] == ["1.3.0"]
    malware = _one(tmp_path, _advisory("MAL-2024-1", "demo", ("0",)))
    assert malware["action"] == "remove"
    rows = [
        upgrades_markdown(_records(tmp_path, _result("l", ("demo", "1.2.0", [a]))), _DONE)
        for a in (
            _advisory("GHSA-2", "demo", ("0", "last_affected", "1.2.0")),
            _advisory("MAL-2024-1", "demo", ("0",)),
        )
    ]
    assert "No fixed version known" in rows[0][-2] and "Replace" not in rows[0][-2]
    assert "Remove: reported as a malicious package" in rows[1][-2]


def test_one_row_per_package_version_across_lockfiles(tmp_path):
    advisory = _advisory("GHSA-1", "demo", ("0", "fixed", "1.2.1"))
    records = _records(
        tmp_path,
        _result("a/package-lock.json", ("demo", "1.2.0", [advisory])),
        _result(
            "b/package-lock.json", ("demo", "1.2.0", [advisory]), ("demo", "1.1.0", [advisory])
        ),
    )
    rows = upgrade_rows(records)
    assert [(row["installed_version"], row["lockfiles"]) for row in rows] == [
        ("1.1.0", ["b/package-lock.json"]),
        ("1.2.0", ["a/package-lock.json", "b/package-lock.json"]),
    ]


def test_long_tables_are_bounded_and_say_how_many_are_left_out(tmp_path):
    packages = [
        (f"p{i:03}", "1.0.0", [_advisory(f"GHSA-{i}", f"p{i:03}", ("0", "fixed", "1.0.1"))])
        for i in range(201)
    ]
    records = _records(tmp_path, _result("package-lock.json", *packages))
    html = render_upgrades(records, _DONE)
    assert "p099" in html and "p100" not in html
    assert "101 more package version(s) are not shown" in html
    markdown = "\n".join(upgrades_markdown(records, _DONE))
    assert "| p199 \\(npm\\) |" in markdown and "| p200 \\(npm\\)" not in markdown
    assert "1 more package version(s) are not shown" in markdown


def test_a_fix_inside_another_matched_range_is_not_the_target(tmp_path):
    # Review of #154: A is fixed at 2.0.0, but B affects 2.0.0 up to 2.5.0.
    row = _one(
        tmp_path,
        _advisory("GHSA-A", "demo", ("0", "fixed", "2.0.0")),
        _advisory("GHSA-B", "demo", ("1.0.0", "fixed", "1.8.0"), ("2.0.0", "fixed", "2.5.0")),
        version="1.5.0",
    )
    assert row["action"] == "upgrade" and row["target_version"] == "2.5.0"


def test_a_reintroduced_open_range_means_replace_and_lists_no_unsafe_version(tmp_path):
    # Each advisory has a fixed release, but B is re-introduced at 2.0.0 and never fixed.
    row = _one(
        tmp_path,
        _advisory("GHSA-A", "demo", ("0", "fixed", "2.0.0")),
        _advisory("GHSA-B", "demo", ("1.0.0", "fixed", "1.8.0"), ("2.0.0",)),
        version="1.5.0",
    )
    assert row["action"] == "replace_or_remove"
    assert row.get("published_fixed_versions") is None


def test_published_fixed_versions_leave_out_older_and_still_affected_ones(tmp_path):
    # A last_affected range gives no target; the list must not offer 1.0.0 (older than the
    # installed version) or 3.0.0 (inside GHSA-B's range).
    row = _one(
        tmp_path,
        _advisory("GHSA-A", "demo", ("0", "last_affected", "1.9.0"), ("0", "fixed", "1.0.0")),
        _advisory("GHSA-B", "demo", ("2.5.0", "fixed", "3.5.0"), ("1.0.0", "fixed", "3.0.0")),
        version="1.5.0",
    )
    assert row["action"] == "unknown"
    assert "1.0.0" not in row["published_fixed_versions"]
    assert "3.0.0" not in row["published_fixed_versions"]


def test_a_minor_step_below_one_may_break(tmp_path):
    row = _one(tmp_path, _advisory("GHSA-1", "demo", ("0", "fixed", "0.4.0")), version="0.3.1")
    lines = "\n".join(
        upgrades_markdown(
            _records(
                tmp_path / "zero",
                _result(
                    "package-lock.json",
                    ("demo", "0.3.1", [_advisory("GHSA-1", "demo", ("0", "fixed", "0.4.0"))]),
                ),
            ),
            _DONE,
        )
    )
    assert row["bump_kind"] == "minor"
    assert "Upgrade to 0.4.0 \\(minor bump, may break\\)" in lines


def test_a_failed_lookup_with_rows_says_it_did_not_finish(tmp_path):
    records = _records(
        tmp_path,
        _result(
            "package-lock.json",
            ("demo", "1.0.0", [_advisory("GHSA-1", "demo", ("0", "fixed", "1.1.0"))]),
        ),
    )
    lines = "\n".join(
        upgrades_markdown(records, [AnalyzerStatus("vulnerability_lookup", "failed")])
    )
    assert "did not finish" in lines and "offline" not in lines
    empty = "\n".join(upgrades_markdown([], _DONE))
    assert "lookup completed and matched no open advisory" in empty
