from codespyglass.analyzers.inventory import inventory_file
from codespyglass.discovery import detect_language, discover_files
from codespyglass.renderers.csv import render_inventory_csv


def test_language_mapping_covers_initial_languages():
    cases = {
        "app.cs": "C#",
        "Main.java": "Java",
        "app.js": "JavaScript",
        "app.ts": "TypeScript",
        "app.cpp": "C++",
        "core.c": "C",
        "legacy.C": "C++",
        "shared.h": "C/C++",
        "main.go": "Go",
        "main.py": "Python",
        "index.php": "PHP",
        "task.rb": "Ruby",
        "schema.sql": "SQL",
        "unknown.zzz": "unknown",
    }
    for filename, expected in cases.items():
        assert detect_language(filename) == expected


def test_inventory_counts_nonblank_physical_lines(tmp_path):
    source = tmp_path / "sample.py"
    source.write_bytes(b"one\r\n\r\ntwo")
    item = inventory_file(source, tmp_path)
    assert item.language == "Python"
    assert item.loc == 2
    assert item.blank_lines == 1
    assert item.total_lines == 3
    assert item.bytes == 10


def test_inventory_handles_empty_and_invalid_utf8_as_text(tmp_path):
    empty = tmp_path / "empty.py"
    empty.write_bytes(b"")
    invalid = tmp_path / "invalid.py"
    invalid.write_bytes(b"alpha\n\xff\n")

    empty_item = inventory_file(empty, tmp_path)
    assert (empty_item.loc, empty_item.total_lines) == (0, 0)
    invalid_item = inventory_file(invalid, tmp_path)
    assert invalid_item.is_binary is False
    assert (invalid_item.loc, invalid_item.total_lines) == (2, 2)


def test_inventory_counts_a_final_newline_as_a_line_terminator_not_an_extra_line(tmp_path):
    source = tmp_path / "final-newline.py"
    source.write_bytes(b"one\n")

    item = inventory_file(source, tmp_path)

    assert (item.loc, item.blank_lines, item.total_lines) == (1, 0, 1)


def test_inventory_marks_binary_files_and_does_not_count_them_as_source_lines(tmp_path):
    source = tmp_path / "image.png"
    source.write_bytes(b"\x89PNG\r\n\x1a\n\x00data")

    item = inventory_file(source, tmp_path)

    assert item.is_binary is True
    assert (item.loc, item.blank_lines, item.total_lines) == (0, 0, 0)
    assert item.bytes == len(b"\x89PNG\r\n\x1a\n\x00data")


def test_discovery_skips_common_generated_folders_and_git(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "internal.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "src" / ".git").mkdir()
    (tmp_path / "src" / ".git" / "nested.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "vendor.js").write_text("x\n", encoding="utf-8")
    assert [item.relative_path for item in discover_files(tmp_path)] == ["src/main.py"]


def test_inventory_csv_has_stable_columns_order_and_quotes_paths():
    from codespyglass.analyzers.inventory import FileInventory

    items = [
        FileInventory("z.py", "Python", 1, 0, 1, 9),
        FileInventory("a,`b.py", "Python", 2, 1, 3, 20),
    ]

    rendered = render_inventory_csv(items)

    import csv
    import io

    reader = csv.DictReader(io.StringIO(rendered))
    assert reader.fieldnames[:6] == ["path", "language", "loc", "blank_lines", "bytes", "is_binary"]
    assert {"file_format", "file_category", "file_category_label", "classification_basis"} <= set(
        reader.fieldnames
    )
    first, second = list(reader)
    assert (first["path"], first["language"], first["loc"], first["blank_lines"]) == (
        "a,`b.py",
        "Python",
        "2",
        "1",
    )
    assert first["is_binary"] == "false"
    assert first["file_format"] == "Python" and first["file_category"] == "source_code"
    assert second["path"] == "z.py" and second["loc"] == "1"


def test_inventory_treats_a_nul_free_pdf_as_binary(tmp_path):
    # An uncompressed PDF can carry no NUL byte at all; its bytes must not become LOC (#210).
    pdf = tmp_path / "paper.pdf"
    pdf.write_bytes(b"%PDF-1.4\n" + b"1 0 obj << /Type /Catalog >> endobj\n" * 500 + b"%%EOF\n")

    item = inventory_file(pdf, tmp_path)

    assert item.is_binary is True
    assert (item.loc, item.blank_lines, item.total_lines) == (0, 0, 0)
    assert item.bytes == pdf.stat().st_size


def test_inventory_treats_a_binary_signature_as_binary_whatever_the_extension(tmp_path):
    misnamed = tmp_path / "download"
    misnamed.write_bytes(b"%PDF-1.7\nplain ascii body\n%%EOF\n")

    assert inventory_file(misnamed, tmp_path).is_binary is True


def test_inventory_treats_binary_only_extensions_as_binary_without_a_nul(tmp_path):
    for name in ("logo.PNG", "archive.zip", "font.woff2"):
        path = tmp_path / name
        path.write_bytes(b"no nul byte here\nsecond line\n")
        item = inventory_file(path, tmp_path)
        assert item.is_binary is True, name
        assert item.loc == 0, name


def test_inventory_keeps_counting_text_assets_and_text_that_mentions_signatures(tmp_path):
    svg = tmp_path / "icon.svg"
    svg.write_bytes(b'<svg xmlns="http://www.w3.org/2000/svg">\n<rect/>\n</svg>\n')
    model = tmp_path / "mesh.obj"
    model.write_bytes(b"v 0 0 0\nv 1 0 0\nf 1 2 1\n")
    notes = tmp_path / "notes.md"
    notes.write_bytes(b"Files start with %PDF- when they are PDFs.\n")

    svg_item = inventory_file(svg, tmp_path)
    assert (svg_item.is_binary, svg_item.loc) == (False, 3)
    assert inventory_file(model, tmp_path).loc == 3
    assert inventory_file(notes, tmp_path).loc == 1


def test_binary_only_suffixes_are_all_classified_as_assets():
    from codespyglass.analyzers.inventory import BINARY_ONLY_SUFFIXES
    from codespyglass.file_classification import _ASSET_FORMATS

    assert BINARY_ONLY_SUFFIXES <= set(_ASSET_FORMATS)
    assert ".svg" not in BINARY_ONLY_SUFFIXES


def test_inventory_keeps_text_formats_that_share_an_extension_or_a_pdf_header(tmp_path):
    # .lib (KiCad, Liberty, SPICE) and .db (DNS zone files) are often text; text files
    # stay text so line counts and the secret scan still cover them (#210 review).
    cases = {
        "symbols.lib": b"EESchema-LIBRARY Version 2.4\nENDLIB\n",
        "example.com.db": b"$TTL 3600\n@ IN SOA ns1 admin 1 2 3 4 5\n",
        "settings.tex": b"%PDF-1.4 output settings\n\\documentclass{article}\n",
    }
    for name, content in cases.items():
        path = tmp_path / name
        path.write_bytes(content)
        item = inventory_file(path, tmp_path)
        assert (item.is_binary, item.loc) == (False, 2), name


def test_source_languages_without_a_pack_keep_their_composition_name():
    """#191: 614k lines of Swift were folded into `unknown` in the language inventory."""
    assert detect_language("App/ContentView.swift") == "Swift"
    assert detect_language("lib/main.dart") == "Dart"
    assert detect_language("notes.zzz") == "unknown"
