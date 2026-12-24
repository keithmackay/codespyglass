"""Ambient type declarations (flow-typed/, *.js.flow, *.d.ts) are not production code."""

from __future__ import annotations

from pathlib import Path

import pytest

from codespyglass.analyzers.crypto_review import crypto_rules, scan_crypto
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.secrets_crypto import review_secrets_and_crypto
from codespyglass.file_classification import (
    CATEGORY_LABELS,
    NOT_TEAM_CODE_CATEGORIES,
    TYPE_DECLARATION_REASON,
    category_classifier_metadata,
    classify_file,
    code_origin,
    counts_as_team_code,
    is_type_declaration_path,
)

SALT = b"fixed-test-salt"
# Node's tls module types, as flow-typed/environment/node.js declares them.
FLOW_TLS = (
    'declare module "tls" {\n'
    "  declare type SecureVersion = 'TLSv1' | 'TLSv1.1' | 'TLSv1.2' | 'TLSv1.3';\n"
    "  declare var DEFAULT_MIN_VERSION: 'TLSv1';\n"
    "}\n"
)
RUNTIME_TLS = "const tls = require('tls');\ntls.connect({ minVersion: 'TLSv1', host: 'x' });\n"


def _item(path: str, language: str = "JavaScript", size: int = 10) -> FileInventory:
    return FileInventory(path, language, 10, 0, 0, size)


@pytest.mark.parametrize(
    "path",
    [
        "flow-typed/environment/node.js",
        "flow-typed/npm/jest_v29.x.x.js",
        "packages/app/flow-typed/npm/react.js",
        "Flow-Typed/environment/jest.js",
        "src/lib/index.js.flow",
        "types/global.d.ts",
        "src/env.d.mts",
        "src/env.d.cts",
        "SRC/Types.D.TS",
        "src\\types\\shim.d.ts",
    ],
)
def test_declaration_paths_are_classified_as_type_declarations(path):
    assert is_type_declaration_path(path)
    selected = classify_file(_item(path))
    assert selected.category == "type_declarations"
    assert selected.category_label == CATEGORY_LABELS["type_declarations"] == "Type declarations"
    assert selected.basis == TYPE_DECLARATION_REASON
    assert not counts_as_team_code(path)
    # Written by the team (or copied in): the origin stays team, with the reason given.
    assert code_origin(path) == ("team", TYPE_DECLARATION_REASON)


@pytest.mark.parametrize(
    "path",
    [
        "src/app.js",
        "src/flow-typed-helpers.js",
        "src/types/index.ts",
        "src/d.ts.js",
        "src/types.d.ts.bak",
        "flow-typed/README.md",
        "flow-typed/config.json",
        "src/index.flow",
        "lib/typed/flow.js",
        "src/@types/util.ts",
        "src/@types/api.js",
    ],
)
def test_ordinary_paths_are_not_type_declarations(path):
    assert not is_type_declaration_path(path)
    assert classify_file(_item(path)).category != "type_declarations"


def test_conventional_vendor_and_build_rules_still_win():
    assert classify_file(_item("node_modules/@types/node/tls.d.ts")).category == "third_party"
    assert classify_file(_item("dist/index.d.ts")).category == "generated_build"
    assert classify_file(_item("pkg/testdata/x.d.ts")).category == "test_fixture"


def test_binary_file_with_declaration_name_is_an_asset():
    item = FileInventory("flow-typed/blob.js", "unknown", 0, 0, 0, 10, is_binary=True)
    assert classify_file(item).category == "assets_binary"


def test_category_is_excluded_from_team_code_and_documented():
    assert "type_declarations" in NOT_TEAM_CODE_CATEGORIES
    limitations = " ".join(category_classifier_metadata()["limitations"])
    assert "type declarations" in limitations.casefold()


def _write(root: Path, path: str, text: str) -> FileInventory:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return FileInventory(path, "JavaScript", text.count("\n"), 0, 0, target.stat().st_size)


def test_crypto_scan_skips_declarations_but_keeps_runtime_matches(tmp_path):
    items = [
        _write(tmp_path, "flow-typed/environment/node.js", FLOW_TLS),
        _write(tmp_path, "types/tls.d.ts", "export const v: 'TLSv1' = 'TLSv1';\n"),
        _write(tmp_path, "src/app.js", RUNTIME_TLS),
    ]
    result = scan_crypto(tmp_path, items, rules=crypto_rules())
    assert {match.path for match in result.matches} == {"src/app.js"}
    assert result.type_declarations_skipped == 2
    assert result.files_scanned == 1
    # Skipping a declaration file is a rule, not missing coverage.
    assert result.status == "completed"


def test_review_reports_skipped_declarations_and_no_weak_tls_finding(tmp_path):
    items = [_write(tmp_path, "flow-typed/environment/node.js", FLOW_TLS)]
    review = review_secrets_and_crypto(tmp_path, items, scan_git_history=False, salt=SALT)
    crypto = review.section["cryptography"]
    assert crypto["counts"]["weak"] == 0
    assert any(line.startswith("1 type-declaration file(s)") for line in crypto["limitations"])
    assert not [f for f in review.findings if f.category == "cryptography"]


def test_review_without_declarations_adds_no_limitation(tmp_path):
    items = [_write(tmp_path, "src/app.js", RUNTIME_TLS)]
    review = review_secrets_and_crypto(tmp_path, items, scan_git_history=False, salt=SALT)
    crypto = review.section["cryptography"]
    assert not any("type-declaration file(s)" in line for line in crypto["limitations"])
    assert any(f.category == "cryptography" for f in review.findings)
