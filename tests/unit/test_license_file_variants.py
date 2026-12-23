"""Hyphenated and dual-license root files count as project license files (#224)."""

import pytest

from codespyglass.analyzers.license_files import analyze_license_files

TEXT = "Licensed under the Apache License, Version 2.0\n"


@pytest.mark.parametrize(
    "names",
    [
        ["LICENSE-APACHE", "LICENSE-GPL"],
        ["LICENSE-APACHE", "LICENSE-MIT"],
        ["LICENSE-AGPL"],
        ["LICENSE_MIT.txt"],
        ["LICENSE-MIT.md"],
        ["LICENSE.MIT"],
        ["LICENSE.apache"],
        ["COPYING-GPL"],
        ["NOTICE-THIRD-PARTY.txt"],
        ["LICENCE-MIT"],
        ["license.rst"],
    ],
)
def test_root_license_variants_are_detected(tmp_path, names):
    for name in names:
        (tmp_path / name).write_text(TEXT, encoding="utf-8")
    (tmp_path / "main.rs").write_text("fn main() {}\n", encoding="utf-8")

    findings = analyze_license_files(tmp_path)

    assert [finding.id for finding in findings] == ["LICENSE-FILE-001"]
    assert sorted(item.path for item in findings[0].evidence) == sorted(names)
    # Presence only: the license text never enters the finding.
    assert "Apache License" not in repr(findings[0])


@pytest.mark.parametrize(
    "name",
    ["license.rs", "license.py", "license_check.py", "licenses.json", "LICENSEE", "notice.html"],
)
def test_code_and_lookalike_files_are_not_license_files(tmp_path, name):
    (tmp_path / name).write_text("x = 1\n", encoding="utf-8")

    findings = analyze_license_files(tmp_path)

    assert [finding.id for finding in findings] == ["LICENSE-FILE-NOTDETECTED-001"]


def test_nested_hyphenated_license_is_not_a_root_license(tmp_path):
    (tmp_path / "crates").mkdir()
    (tmp_path / "crates" / "LICENSE-MIT").write_text(TEXT, encoding="utf-8")

    findings = analyze_license_files(tmp_path)

    assert [finding.id for finding in findings] == ["LICENSE-FILE-NOTDETECTED-001"]
