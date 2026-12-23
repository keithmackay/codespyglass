"""The British ``LICENCE`` spelling is a project license file wherever ``LICENSE`` is (#198)."""

import pytest

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.license_files import analyze_license_files
from codespyglass.file_classification import classify_file
from codespyglass.vendored_trees import _LICENCE_NAME, recognize_licence

MIT_TEXT = (
    "MIT License\n\nCopyright (c) 2026 Example\n\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
)


def _detected(root):
    findings = analyze_license_files(root)
    assert len(findings) == 1
    return findings[0]


@pytest.mark.parametrize("name", ["LICENCE", "LICENCE.md", "LICENCE.txt", "licence", "Licence.MD"])
def test_root_licence_spelling_is_a_detected_project_license(tmp_path, name):
    (tmp_path / name).write_text(MIT_TEXT, encoding="utf-8")
    (tmp_path / "main.rs").write_text("fn main() {}\n", encoding="utf-8")

    finding = _detected(tmp_path)

    assert finding.id == "LICENSE-FILE-001"
    assert finding.title == "License files detected"
    assert [item.path for item in finding.evidence] == [name]
    # Presence only: the license text never enters the finding.
    assert "Permission" not in repr(finding)


@pytest.mark.parametrize("name", ["LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING", "NOTICE"])
def test_existing_license_names_still_detected(tmp_path, name):
    (tmp_path / name).write_text(MIT_TEXT, encoding="utf-8")
    assert _detected(tmp_path).evidence[0].path == name


def test_both_spellings_are_listed_together(tmp_path):
    (tmp_path / "LICENCE").write_text(MIT_TEXT, encoding="utf-8")
    (tmp_path / "NOTICE").write_text("Notice\n", encoding="utf-8")
    assert [item.path for item in _detected(tmp_path).evidence] == ["LICENCE", "NOTICE"]


@pytest.mark.parametrize(
    "relative",
    [
        "licensed_code.py",
        "licenced_code.py",
        "licences.txt",
        "sublicence",
        "LICENCE.py",
        "licences/LICENCE",
        "docs/LICENCE.md",
    ],
)
def test_names_that_only_contain_the_letters_are_not_project_licenses(tmp_path, relative):
    path = tmp_path / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(MIT_TEXT, encoding="utf-8")

    finding = _detected(tmp_path)

    assert finding.id == "LICENSE-FILE-NOTDETECTED-001"
    assert "LICENCE" in finding.summary


def test_root_licence_directory_is_not_a_license_file(tmp_path):
    (tmp_path / "LICENCE").mkdir()
    (tmp_path / "LICENCE" / "MIT").write_text(MIT_TEXT, encoding="utf-8")
    assert _detected(tmp_path).id == "LICENSE-FILE-NOTDETECTED-001"


@pytest.mark.parametrize("name", ["LICENCE", "LICENCE.md", "LICENCE.txt", "licence"])
def test_licence_spelling_is_classified_as_documentation(name):
    assert classify_file(FileInventory(name, "unknown", 10, 0, 10, 100, False)).category == (
        "documentation"
    )


@pytest.mark.parametrize(
    "name", ["LICENCE", "LICENCE.md", "LICENCE.txt", "LICENCE-MIT", "LICENCE-APACHE", "licence"]
)
def test_vendored_tree_licence_file_names_accept_british_spelling(name):
    assert _LICENCE_NAME.fullmatch(name)
    assert recognize_licence(MIT_TEXT) == "MIT"


@pytest.mark.parametrize("name", ["licensed_code.py", "licences", "sublicence"])
def test_vendored_tree_licence_names_reject_lookalikes(name):
    assert not _LICENCE_NAME.fullmatch(name)
