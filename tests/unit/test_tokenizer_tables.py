"""ML tokenizer tables (#192): a known filename plus a measured token-table shape."""

import json

import pytest

from codespyglass.analyzers.inventory import (
    TOKENIZER_TABLE_MIN_LINES,
    FileInventory,
    inventory_file,
    is_tokenizer_table,
)
from codespyglass.file_classification import (
    TOKENIZER_TABLE_BASIS,
    TOKENIZER_TABLE_FORMAT,
    classify_file,
)
from codespyglass.subprojects import build_project_composition

ROWS = 3_000


def _merges() -> str:
    return "#version: 0.2\n" + "".join(f"\u0120 t{i}\n" for i in range(ROWS))


def _wordpiece() -> str:
    return "[PAD]\n[UNK]\n" + "".join(f"##w{i}\n" for i in range(ROWS))


def _vocab_json() -> str:
    return json.dumps({f"\u0120tok{i}": i for i in range(ROWS)}, indent=2)


def _bpe_tokenizer_json() -> str:
    added = [
        {"id": i, "content": f"<|reserved_{i}|>", "single_word": False, "special": True}
        for i in range(20)
    ]
    model = {
        "type": "BPE",
        "vocab": {f"t{i}": i for i in range(ROWS)},
        "merges": [["\u0120", f"b{i}"] for i in range(ROWS)],
    }
    return json.dumps({"version": "1.0", "added_tokens": added, "model": model}, indent=2)


def _unigram_tokenizer_json() -> str:
    vocab = [[f"\u2581t{i}", -0.5 * i] for i in range(ROWS)]
    return json.dumps({"model": {"type": "Unigram", "vocab": vocab}}, indent=2)


@pytest.mark.parametrize(
    ("relative", "content"),
    [
        ("comfy/sd1_tokenizer/merges.txt", _merges()),
        ("clip/bpe_simple_vocab_16e6.txt", _merges()),
        ("models/roberta-base-merges.txt", _merges()),
        ("hydit_clip_tokenizer/vocab.txt", _wordpiece()),
        ("qwen_tokenizer/vocab.json", _vocab_json()),
        ("llama_tokenizer/tokenizer.json", _bpe_tokenizer_json()),
        ("t5_tokenizer/tokenizer.json", _unigram_tokenizer_json()),
    ],
)
def test_tokenizer_tables_are_zero_loc_assets_with_measured_lines_kept(tmp_path, relative, content):
    path = tmp_path / relative
    path.parent.mkdir(parents=True)
    # Bytes, not text mode: text mode writes CRLF on Windows and changes the byte count.
    path.write_bytes(content.encode("utf-8"))

    item = inventory_file(path, tmp_path)
    selected = classify_file(item)

    assert item.is_tokenizer_table is True
    assert item.loc == 0
    assert item.total_lines == len(content.splitlines()) > TOKENIZER_TABLE_MIN_LINES
    assert item.bytes == len(content.encode("utf-8"))
    assert selected.category == "assets_binary"
    assert selected.file_format == TOKENIZER_TABLE_FORMAT
    assert selected.basis == TOKENIZER_TABLE_BASIS


@pytest.mark.parametrize(
    ("relative", "content", "category"),
    [
        # A short glossary named vocab.txt stays documentation.
        ("docs/vocab.txt", "API - application programming interface\nSDK - kit\n", "documentation"),
        # A long prose glossary fails the token-line shape.
        (
            "docs/vocab.txt",
            "".join(f"Term {i} means a thing the team uses every day.\n" for i in range(ROWS)),
            "documentation",
        ),
        # A hand-written tokenizer.json config with text values is configuration.
        (
            "config/tokenizer.json",
            json.dumps({"model": "bpe", "vocab": "vocab.json", "lowercase": True}, indent=2),
            "configuration_data",
        ),
        (
            "config/tokenizer.json",
            json.dumps(
                {"model": "x", "options": {f"k{i}": f"v{i}" for i in range(ROWS)}}, indent=2
            ),
            "configuration_data",
        ),
        # A token-shaped table without the model/vocab keys is not a tokenizer.json.
        (
            "config/tokenizer.json",
            json.dumps({f"k{i}": i for i in range(ROWS)}, indent=2),
            "configuration_data",
        ),
        # Below the line threshold a real-looking table keeps its filename category.
        ("tok/merges.txt", "#version: 0.2\n\u0120 t\na b\n", "documentation"),
        # Token-shaped content under an ordinary name is not a tokenizer table.
        ("data/words.txt", _wordpiece(), "documentation"),
        ("data/ids.json", _vocab_json(), "configuration_data"),
    ],
)
def test_names_or_shapes_alone_keep_their_category_and_loc(tmp_path, relative, content, category):
    path = tmp_path / relative
    path.parent.mkdir(parents=True)
    path.write_bytes(content.encode("utf-8"))

    item = inventory_file(path, tmp_path)

    assert item.is_tokenizer_table is False
    assert item.loc == sum(bool(line.strip()) for line in content.splitlines())
    assert classify_file(item).category == category


def test_mostly_table_with_prose_below_share_is_not_a_table():
    lines = [f"tok{i}" for i in range(1_000)] + [
        f"This line is a sentence number {i}." for i in range(200)
    ]
    assert is_tokenizer_table("vocab.txt", lines) is False
    assert is_tokenizer_table("vocab.txt", lines[:1_100]) is True


def test_path_only_probes_keep_the_filename_rule():
    # Git-history and folder-tree probes carry no content flag.
    assert classify_file(FileInventory("tok/merges.txt", "", 0, 0, 0, 0)).category == (
        "documentation"
    )
    assert classify_file(FileInventory("tok/tokenizer.json", "", 0, 0, 0, 0)).category == (
        "configuration_data"
    )


def test_generated_and_vendored_paths_still_take_precedence():
    flagged = FileInventory("node_modules/pkg/vocab.json", "unknown", 0, 0, 5_000, 9, False, True)
    assert classify_file(flagged).category == "third_party"


def test_composition_headline_and_documentation_loc_exclude_tokenizer_tables(tmp_path):
    (tmp_path / "tok").mkdir()
    (tmp_path / "tok" / "merges.txt").write_bytes(_merges().encode("utf-8"))
    (tmp_path / "tok" / "vocab.json").write_bytes(_vocab_json().encode("utf-8"))
    (tmp_path / "README.md").write_bytes(b"# Title\n\nBody\n")
    (tmp_path / "main.py").write_bytes(b"print(1)\nprint(2)\n")
    items = [inventory_file(path, tmp_path) for path in sorted(tmp_path.rglob("*.*"))]

    composition = build_project_composition(items)
    categories = {row["category"]: row for row in composition["categories"]}

    assert composition["files"] == 4
    assert composition["loc"] == 4
    assert composition["source_loc"] == 2
    assert categories["documentation"]["loc"] == 2
    assert categories["documentation"]["files"] == 1
    assert categories["assets_binary"]["files"] == 2
    assert categories["assets_binary"]["loc"] == 0
    assert sum(row["loc"] for row in categories.values()) == composition["loc"]
    formats = {row["language"]: row for row in composition["languages"]}
    assert formats[TOKENIZER_TABLE_FORMAT]["files"] == 2
    assert formats[TOKENIZER_TABLE_FORMAT]["loc"] == 0
