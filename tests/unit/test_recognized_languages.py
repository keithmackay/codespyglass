"""Recognised-but-unanalysed source languages (#204): named, never claimed as analysed."""

import pytest

from codespyglass.analyzers.inventory import FileInventory, inventory_file
from codespyglass.discovery import (
    RECOGNIZED_UNANALYZED_LANGUAGES,
    detect_language,
    has_language_pack,
)
from codespyglass.file_classification import classify_file, is_test_path
from codespyglass.languages.registry import language_for_suffix
from codespyglass.renderers.html import render_html_report
from codespyglass.renderers.markdown import render_report


@pytest.mark.parametrize(
    "filename,expected",
    [
        ("lib/main.dart", "Dart"),
        ("src/App.svelte", "Svelte"),
        ("ios/AppDelegate.swift", "Swift"),
        ("web/index.html", "HTML"),
        ("web/site.CSS", "CSS"),
        ("api/service.proto", "Protocol Buffers"),
        ("src/App.vue", "Vue"),
        ("analysis.R", "R"),
        ("lib/app.ex", "Elixir"),
        ("src/Main.hs", "Haskell"),
        ("build.zig", "Zig"),
        ("contracts/Token.sol", "Solidity"),
        ("Bridge.mm", "Objective-C++"),
    ],
)
def test_common_source_extensions_are_named(filename, expected):
    assert detect_language(filename) == expected


@pytest.mark.parametrize("filename", ["view.m", "script.pl", "parser.ml", "main.tf", "x.zzz"])
def test_ambiguous_or_infrastructure_extensions_stay_unknown(filename):
    assert detect_language(filename) == "unknown"


def test_recognized_only_languages_have_no_pack_and_existing_packs_win():
    for suffix in RECOGNIZED_UNANALYZED_LANGUAGES:
        assert language_for_suffix(suffix) is None
        assert not has_language_pack(f"file{suffix}")
    assert has_language_pack("app.py")
    assert detect_language("main.kt") == "Kotlin"


def test_inventory_language_matches_source_code_format(tmp_path):
    (tmp_path / "main.dart").write_text("void main() {}\n", encoding="utf-8")
    item = inventory_file(tmp_path / "main.dart", tmp_path)
    assert item.language == "Dart"
    classified = classify_file(item)
    assert (classified.category, classified.file_format) == ("source_code", "Dart")


def test_newly_named_extension_is_source_code():
    classified = classify_file(
        FileInventory("src/main.zig", detect_language("main.zig"), 3, 0, 3, 9)
    )
    assert (classified.category, classified.file_format) == ("source_code", "Zig")


def test_xctest_file_names_are_test_paths():
    assert is_test_path("App/LoginViewTests.swift")
    assert is_test_path("test/widget_test.dart")
    assert not is_test_path("App/LoginView.swift")


def _items():
    return [
        FileInventory("lib/main.dart", "Dart", 10, 0, 10, 100),
        FileInventory("app.py", "Python", 5, 0, 5, 50),
        FileInventory("shared.h", "C/C++", 2, 0, 2, 20),
        FileInventory("notes.zzz", "unknown", 1, 0, 1, 5),
    ]


def test_markdown_inventory_reports_unanalyzed_languages_honestly():
    report = render_report("demo", _items())
    assert "| Language | Files | LOC | Language pack analysis |" in report
    rows = {
        line.split("|")[1].strip(): line for line in report.splitlines() if line.startswith("| ")
    }
    assert "not analyzed (no language pack)" in rows["Dart"]
    assert "not analyzed (no language pack)" in rows["C/C++"]
    assert rows["Python"].rstrip().endswith("| language pack |")
    assert "not applicable (unrecognized)" in rows["unknown"]


def test_html_inventory_names_unanalyzed_languages():
    report = render_html_report("demo", _items())
    assert "Recognized with no language pack: C/C++, Dart." in report


@pytest.mark.parametrize("header", ["c", "cpp"])
def test_selected_header_language_reports_headers_as_analyzed(header):
    # Review of #204: --c-header-language routes .h headers to the C or C++ pack, so
    # the inventory must not call them unanalyzed.
    from codespyglass.models import ScanScope

    scope = ScanScope(c_header_language=header)
    report = render_report("demo", _items(), scope=scope)
    rows = {
        line.split("|")[1].strip(): line for line in report.splitlines() if line.startswith("| ")
    }
    assert rows["C/C++"].rstrip().endswith("| language pack |")
    assert "not analyzed (no language pack)" in rows["Dart"]
    html = render_html_report("demo", _items(), scope=scope)
    assert "Recognized with no language pack: Dart." in html
