"""TypeScript declaration files (*.d.ts): classified as declarations, skipped by crypto rules.

Issue #213: ambient WebCrypto interfaces in ``lib.webworker.d.ts`` were reported as
quantum-vulnerable ECC use in team code. Declarations still count as source and are
still read by the secret scan; real calls in executable TypeScript are still flagged.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from secret_fixtures import synthetic_secrets

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.secrets_crypto import review_secrets_and_crypto
from codespyglass.file_classification import (
    TYPE_DECLARATION_BASIS,
    aggregate_file_categories,
    classify_file,
    is_type_declaration_file,
)

SALT = b"fixed-test-salt"

# Shapes taken from TypeScript's bundled lib.dom.d.ts / lib.webworker.d.ts.
WEBCRYPTO_DECLARATIONS = """\
interface EcKeyGenParams extends Algorithm {
    namedCurve: NamedCurve;
}
type NamedCurve = "P-256" | "P-384" | "P-521";
interface SubtleCrypto {
    generateKey(algorithm: "Ed25519" | { name: "Ed25519" }, extractable: boolean): Promise<CryptoKeyPair>;
    sign(algorithm: "ECDSA" | EcdsaParams, key: CryptoKey, data: BufferSource): Promise<ArrayBuffer>;
}
declare var crypto: Crypto;
"""

REAL_ECDSA_CALL = """\
export async function makeKey() {
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
}
"""


def _write(root: Path, relative: str, content: str) -> FileInventory:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    lines = content.count("\n")
    return FileInventory(relative, "TypeScript", lines, 0, lines, path.stat().st_size, False)


@pytest.mark.parametrize(
    "path",
    [
        "lib.dom.d.ts",
        "tsc/internal/bundled/libs/lib.webworker.d.ts",
        "src/types/api.d.mts",
        "src/types/api.d.cts",
        "src/styles.d.css.ts",
        "SRC/GLOBAL.D.TS",
        "src\\types\\env.d.ts",
    ],
)
def test_declaration_file_names(path):
    assert is_type_declaration_file(path)


@pytest.mark.parametrize(
    "path",
    [
        "src/app.ts",
        "src/app.mts",
        "src/app.cts",
        "src/view.tsx",
        "src/view.d.tsx",
        "dist/index.d.ts.map",
        "dist/index.d.mts.map",
        "src/d.ts",
        "src/aid.ts",
        "src/index.dts",
        "src/types.d.js",
        "src/types.d/index.ts",
    ],
)
def test_executable_typescript_and_maps_are_not_declarations(path):
    assert not is_type_declaration_file(path)


def test_classification_keeps_declarations_as_source_and_states_the_basis():
    declaration = classify_file(FileInventory("src/types/api.d.ts", "TypeScript", 9, 0, 9, 90))
    assert (declaration.category, declaration.file_format) == ("source_code", "TypeScript")
    assert declaration.basis == TYPE_DECLARATION_BASIS
    executable = classify_file(FileInventory("src/app.ts", "TypeScript", 9, 0, 9, 90))
    assert executable.category == "source_code"
    assert executable.basis != TYPE_DECLARATION_BASIS
    # Origin rules still come first: @types packages are third-party, maps are build output.
    vendored = classify_file(
        FileInventory("node_modules/@types/node/crypto.d.ts", "TypeScript", 9, 0, 9, 90)
    )
    assert vendored.category == "third_party"
    source_map = classify_file(FileInventory("dist/index.d.ts.map", "JSON", 1, 0, 1, 90))
    assert source_map.category == "generated_build"


def test_declaration_loc_stays_in_source_code_totals():
    items = [
        FileInventory("src/types/api.d.ts", "TypeScript", 40, 0, 40, 400),
        FileInventory("src/app.ts", "TypeScript", 60, 0, 60, 600),
    ]
    rows = {row["category"]: row for row in aggregate_file_categories(items)}
    assert rows["source_code"]["files"] == 2
    assert rows["source_code"]["loc"] == 100


def test_crypto_review_skips_declarations_but_flags_real_typescript_calls(tmp_path):
    items = [
        _write(tmp_path, "tsc/internal/bundled/libs/lib.webworker.d.ts", WEBCRYPTO_DECLARATIONS),
        _write(tmp_path, "src/types/crypto.d.mts", WEBCRYPTO_DECLARATIONS),
        _write(tmp_path, "src/sign.ts", REAL_ECDSA_CALL),
        _write(tmp_path, "src/sign.mts", REAL_ECDSA_CALL),
    ]
    review = review_secrets_and_crypto(tmp_path, items, scan_git_history=False, salt=SALT)
    crypto = review.section["cryptography"]
    flagged = {(row["path"], row["rule_id"]) for row in crypto["findings"]}
    assert ("src/sign.ts", "CRYPTO-PQ-ECC-001") in flagged
    assert ("src/sign.mts", "CRYPTO-PQ-ECC-001") in flagged
    assert {path for path, _ in flagged} == {"src/sign.ts", "src/sign.mts"}
    # Declarations are read (for key literals only), so all four files were scanned.
    assert crypto["files_scanned"] == 4
    assert crypto["files_skipped_type_declarations"] == 2
    # Skipping a declaration is by design, not a coverage gap.
    assert crypto["status"] == "completed"
    assert any("declaration" in text for text in crypto["limitations"])
    message = {status.name: status for status in review.analyzers}["crypto_review"].message
    assert (
        "2 TypeScript declaration file(s) (*.d.ts) checked for hard-coded key literals only"
        in message
    )
    assert {finding.id for finding in review.findings} >= {"CRYPTO-PQ-ECC-001"}
    assert all(
        "d.ts" not in evidence.path and "d.mts" not in evidence.path
        for finding in review.findings
        for evidence in finding.evidence
        if finding.id.startswith("CRYPTO-")
    )


def test_declaration_only_project_reports_the_skip_not_none_found(tmp_path):
    items = [_write(tmp_path, "lib.dom.d.ts", WEBCRYPTO_DECLARATIONS)]
    review = review_secrets_and_crypto(tmp_path, items, scan_git_history=False, salt=SALT)
    crypto = review.section["cryptography"]
    assert crypto["findings"] == []
    assert crypto["files_skipped_type_declarations"] == 1
    message = {status.name: status for status in review.analyzers}["crypto_review"].message
    assert (
        "1 TypeScript declaration file(s) (*.d.ts) checked for hard-coded key literals only"
        in message
    )
    assert "No source or configuration file types" not in message


def test_secret_scan_still_reads_declaration_files(tmp_path):
    token = synthetic_secrets().github_token
    items = [_write(tmp_path, "src/env.d.ts", f'declare const TOKEN = "{token}";\n')]
    review = review_secrets_and_crypto(tmp_path, items, scan_git_history=False, salt=SALT)
    secrets = review.section["secrets"]
    assert [row["path"] for row in secrets["findings"]] == ["src/env.d.ts"]
    assert review.section["cryptography"]["files_skipped_type_declarations"] == 1


def test_hard_coded_key_literals_in_declarations_are_still_flagged(tmp_path):
    # Review of #213: `tsc` keeps a constant's string value in the declaration it emits
    # (`export declare const ENCRYPTION_KEY = "...";`), so a real key there is still reported,
    # while the algorithm and API names beside it are not.
    text = (
        'export declare const ENCRYPTION_KEY = "q8Zr3mX1vT9pL2wK";\n'
        'export declare const IV = "a1b2c3d4e5f60718";\n' + WEBCRYPTO_DECLARATIONS
    )
    items = [_write(tmp_path, "dist/index.d.ts", text), _write(tmp_path, "src/index.ts", text)]
    review = review_secrets_and_crypto(tmp_path, items, scan_git_history=False, salt=SALT)
    crypto = review.section["cryptography"]
    declared = {row["rule_id"] for row in crypto["findings"] if row["path"] == "dist/index.d.ts"}
    executable = {row["rule_id"] for row in crypto["findings"] if row["path"] == "src/index.ts"}
    assert declared == {"CRYPTO-WEAK-HARDCODED-KEY-001"}
    assert "CRYPTO-WEAK-HARDCODED-KEY-001" in executable
