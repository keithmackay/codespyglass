"""CRYPTO-WEAK-TLS-VERSION-001 ignores protocol names in comments, not in code (#219)."""

from __future__ import annotations

from pathlib import Path

import pytest

from codespyglass.analyzers.comment_mask import mask_comments
from codespyglass.analyzers.crypto_review import crypto_rules, scan_crypto, scan_crypto_lines
from codespyglass.analyzers.inventory import FileInventory

TLS = "CRYPTO-WEAK-TLS-VERSION-001"
KEY = "CRYPTO-WEAK-HARDCODED-KEY-001"


def _rules(text: str, path: str, file_type: str) -> list[tuple[str, int]]:
    matches, _ = scan_crypto_lines(text.splitlines(), path, file_type, crypto_rules())
    return [(match.rule_id, match.line) for match in matches]


def _tls_lines(text: str, path: str, file_type: str) -> list[int]:
    return [line for rule_id, line in _rules(text, path, file_type) if rule_id == TLS]


PLAYWRIGHT_LINE = (
    '// 0x16 is SSLv3/TLS "handshake" content type: '
    "https://en.wikipedia.org/wiki/Transport_Layer_Security#TLS_record"
)


@pytest.mark.parametrize(
    "text, path, file_type",
    [
        (PLAYWRIGHT_LINE, "src/socksInterceptor.ts", "javascript"),
        ("const isHandshake = b === 0x16; " + PLAYWRIGHT_LINE, "a.ts", "javascript"),
        ("/* Old servers spoke SSLv3\n   and TLSv1. */\nconst x = 1;", "a.js", "javascript"),
        ("/** Rejects TLSv1_1 peers. */", "A.java", "jvm"),
        ("// SslProtocols.Tls was removed", "A.cs", "csharp"),
        ("// VersionTLS10 is too old", "main.go", "go"),
        ("x = 1  # SSLv3 is broken (RFC 7568)", "a.py", "python"),
        ("# Ruby used to default to TLSv1", "a.rb", "ruby"),
        ("<?php # ssl3 note: SSLv3 disabled", "a.php", "php"),
        ("/// Refuses TLSv1.0 handshakes.", "lib.rs", "rust"),
        ("int v; /* TLS1_VERSION is rejected */", "a.c", "c"),
        ("openssl s_client -connect h:443 # never -tls1 or SSLv3", "t.sh", "shell"),
        ("# ssl_protocols TLSv1 TLSv1.1;", "nginx.conf", "config"),
        ("<!-- TLSv1 is not accepted -->", "web.config", "config"),
        ("; ssl_version = TLSv1", "app.ini", "config"),
    ],
)
def test_protocol_names_in_comments_are_not_findings(text, path, file_type):
    assert _tls_lines(text, path, file_type) == []


@pytest.mark.parametrize(
    "text, path, file_type",
    [
        # Strings that look like comments, or hold a URL, stay code.
        ("const opts = { note: '// x', secureProtocol: 'TLSv1_method' };", "a.js", "javascript"),
        ('url = "https://h/"; ctx = ssl.PROTOCOL_TLSv1', "a.py", "python"),
        ('const u = "http://x/*"; tls.minVersion = "TLSv1";', "a.ts", "javascript"),
        ("const re = /https?:\\/\\//; const v = 'TLSv1';", "a.js", "javascript"),
        ('s := "# not a comment"; cfg.MinVersion = tls.VersionTLS10', "main.go", "go"),
        ('echo "#" && export MIN_PROTOCOL=TLSv1', "t.sh", "shell"),
        ("$opts = ['crypto_method' => STREAM_CRYPTO_METHOD_SSLv3_CLIENT];", "a.php", "php"),
        ("#[Attr] $v = 'TLSv1';", "a.php", "php"),
        # Code before a trailing comment is still checked.
        ("ctx.minVersion = 'TLSv1'; // legacy peers", "a.ts", "javascript"),
        ("ssl_protocols TLSv1 TLSv1.1;  # legacy", "nginx.conf", "config"),
        ('min_tls_version = "1.0" // legacy', "main.tf", "config"),
        # Settings in config strings, enums and constants.
        ('minimum_tls_version: "TLS1_0"', "values.yaml", "config"),
        ('{"protocols": "TLSv1"}', "settings.json", "config"),
        ("SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);", "a.c", "c"),
        ("handler.SslProtocols = SslProtocols.Tls11;", "A.cs", "csharp"),
        ('SSLContext.getInstance("SSLv3");', "A.java", "jvm"),
        ('ctx.set_min_proto_version(Some(SslVersion::TLS1)); let v = "TLSv1";', "a.rs", "rust"),
        # A closed block comment does not swallow the code after it.
        ("/* legacy */ const v = 'TLSv1';", "a.js", "javascript"),
        ('"""Docstrings stay text."""\nctx = ssl.PROTOCOL_TLSv1', "a.py", "python"),
    ],
)
def test_protocols_in_code_strings_and_constants_are_still_findings(text, path, file_type):
    assert _tls_lines(text, path, file_type) != []


def test_block_comment_state_spans_lines_and_line_numbers_are_kept():
    text = "/*\n * SSLv3\n */\nconst a = 'TLSv1';\n// TLSv1\nconst b = 'SSLv3';"
    assert _tls_lines(text, "a.ts", "javascript") == [4, 6]


def test_multiline_strings_are_not_mistaken_for_comments():
    text = 'doc = """\n# SSLv3 inside a string\n"""\nx = 1'
    assert _tls_lines(text, "a.py", "python") == [2]
    template = "const s = `\n// TLSv1 inside a template\n`;"
    assert _tls_lines(template, "a.ts", "javascript") == [2]


def test_mask_keeps_offsets_and_leaves_unknown_types_alone():
    lines = ["a = 1  # TLSv1", "b = '#'"]
    masked = mask_comments(lines, "python")
    assert [len(line) for line in masked] == [len(line) for line in lines]
    assert masked == ["a = 1         ", "b = '#'"]
    assert mask_comments(lines, "cobol") == lines


def test_other_crypto_rules_keep_their_comment_behaviour():
    # The hard-coded key rule is unchanged; only the TLS rule ignores comments.
    rules = {rule.id: rule for rule in crypto_rules().rules}
    assert rules[TLS].ignore_comments
    assert [rule.id for rule in rules.values() if rule.ignore_comments] == [TLS]
    key = 'const iv = "' + "q8Z2" * 4 + '";  // SSLv3 note'
    assert _rules(key, "a.ts", "javascript") == [(KEY, 1)]


def test_inventory_counts_skip_commented_protocol_names(tmp_path: Path):
    text = PLAYWRIGHT_LINE + "\nconst v = 'TLSv1';\n"
    (tmp_path / "a.ts").write_text(text, encoding="utf-8")
    item = FileInventory("a.ts", "TypeScript", 2, 0, 2, len(text))
    result = scan_crypto(tmp_path, [item], rules=crypto_rules())
    assert [(m.rule_id, m.line) for m in result.matches] == [(TLS, 2)]
    assert result.inventory[("TLS < 1.2", "weak")] == {"files": 1, "occurrences": 1}


@pytest.mark.parametrize(
    ("text", "path", "file_type"),
    [
        # Review of #219: a '/*' the lexer misreads must not hide the rest of the file.
        ('if c == \'"\' { glob("src/*.rs"); }\nlet v = "TLSv1";', "a.rs", "rust"),
        ("const parts = s.split(/[/*]/);\nconst v = 'TLSv1';", "a.js", "javascript"),
        ('auto r = R"(\n/* not a comment\n)";\nint v = TLS1_VERSION;', "a.cpp", "c"),
        ("note: a <!-- b\nssl_protocols: TLSv1", "a.yaml", "config"),
    ],
)
def test_an_unclosed_block_comment_does_not_hide_later_code(text, path, file_type):
    # The real setting is on the last line.
    assert len(text.splitlines()) in _tls_lines(text, path, file_type)


def test_unclosed_block_restores_text_and_closed_blocks_stay_masked():
    lines = ["a = 1; /* TLSv1", "SSLv3", "x"]
    assert mask_comments(lines, "c") == lines
    closed = ["a = 1; /* TLSv1 */ b", "SSLv3"]
    assert mask_comments(closed, "c") == ["a = 1;" + " " * len(" /* TLSv1 */") + " b", "SSLv3"]


def test_batch_files_are_not_masked():
    assert _tls_lines("set OPTS=-x #SSLv3", "run.bat", "shell") == [1]
    assert _tls_lines("set OPTS=-x #SSLv3", "run.CMD", "shell") == [1]
    assert _tls_lines("OPTS=-x # SSLv3", "run.sh", "shell") == []
