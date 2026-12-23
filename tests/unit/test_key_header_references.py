"""A private-key header named in code is a reference to the format, not a key (#217)."""

from __future__ import annotations

import pytest
from secret_fixtures import synthetic_secrets

from codespyglass.analyzers.secret_scan import scan_secret_lines, secret_rules

SALT = b"fixed-test-salt"
PRIVATE = "PRIVATE"
RSA_HEADER = "-----BEGIN RSA " + PRIVATE + " KEY-----"
DSA_HEADER = "-----BEGIN DSA " + PRIVATE + " KEY-----"
PKCS8_HEADER = "-----BEGIN " + PRIVATE + " KEY-----"
PKCS8_FOOTER = "-----END " + PRIVATE + " KEY-----"


def _rules(text: str, path: str = "src/main/java/KeyManager.java") -> list[tuple[str, int, bool]]:
    matches = scan_secret_lines(text.splitlines(), path, rules=secret_rules(), salt=SALT)
    return [(match.rule_id, match.line or 0, match.live_looking) for match in matches]


@pytest.mark.parametrize(
    "text",
    [
        "\n".join(
            [
                "String line = reader.readLine();",
                f'if (!line.startsWith("{RSA_HEADER}") &&',
                f'    !line.startsWith("{DSA_HEADER}")) {{',
                '    throw new IOException("Unsupported key format");',
                "}",
            ]
        ),
        "\n".join(
            [
                f'writer.print("{PKCS8_HEADER}");',
                "writer.println();",
                "writer.print(encoder.encodeToString(key.getEncoded()));",
                f'writer.print("{PKCS8_FOOTER}");',
            ]
        ),
        f'PEM_HEADER = "{PKCS8_HEADER}"\nPEM_FOOTER = "{PKCS8_FOOTER}"\n',
        'if line.startswith("PuTTY-User-Key-File-2:"):\n    version = 2\n    return parse_putty(lines)',
    ],
)
def test_header_named_in_code_is_not_reported(text):
    assert _rules(text) == []


def test_pem_block_is_still_a_live_key():
    secrets = synthetic_secrets()
    assert _rules("# deploy key\n" + secrets.pem_block()) == [("SECRET-PRIVATE-KEY-001", 2, True)]


def test_key_embedded_in_a_string_literal_is_still_reported():
    body = synthetic_secrets().pem_body
    one_line = f'KEY = "{PKCS8_HEADER}\\n{body[0]}\\n{body[1]}\\n{PKCS8_FOOTER}"'
    assert _rules(one_line) == [("SECRET-PRIVATE-KEY-001", 1, True)]
    concatenated = "\n".join(
        [f'String key = "{PKCS8_HEADER}\\n" +', f'    "{body[0]}\\n" +', f'    "{body[1]}\\n";']
    )
    assert _rules(concatenated) == [("SECRET-PRIVATE-KEY-001", 1, True)]


def test_legacy_encrypted_headers_before_the_payload_are_allowed():
    body = synthetic_secrets().pem_body
    text = "\n".join(
        [
            RSA_HEADER,
            "Proc-Type: 4,ENCRYPTED",
            "DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF",
            "",
            *body,
        ]
    )
    assert [rule for rule, _, _ in _rules(text)] == ["SECRET-PRIVATE-KEY-001"]


def test_header_with_a_placeholder_or_no_body_stays_a_placeholder():
    for text in (PKCS8_HEADER, f"{PKCS8_HEADER}\nYOUR_KEY_HERE\n{PKCS8_FOOTER}"):
        assert _rules(text, "docs/setup.txt") == [("SECRET-PRIVATE-KEY-001", 1, False)]
