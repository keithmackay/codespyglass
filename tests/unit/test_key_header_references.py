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


def _match(text: str, path: str = "src/keys.txt"):
    matches = scan_secret_lines(text.splitlines(), path, rules=secret_rules(), salt=SALT)
    return [(match.rule_id, match.line, match.likely_placeholder) for match in matches]


def test_header_with_a_placeholder_or_no_body_stays_a_placeholder():
    for text in (PKCS8_HEADER, f"{PKCS8_HEADER}\nYOUR_KEY_HERE\n{PKCS8_FOOTER}"):
        assert _match(text) == [("SECRET-PRIVATE-KEY-001", 1, True)]


@pytest.mark.parametrize(
    ("prefix", "suffix"),
    [("#", ""), ("--", ""), ("|", ""), ("", "\\"), ("", "&#xA;"), ("    ", "\r")],
)
def test_payload_wrapped_in_comments_or_continuations_is_still_live(prefix, suffix):
    body = synthetic_secrets().pem_body
    text = "\n".join([prefix + RSA_HEADER + suffix, *(prefix + line + suffix for line in body)])
    assert _match(text) == [("SECRET-PRIVATE-KEY-001", 1, False)]


def test_payload_split_into_short_chunks_is_still_live():
    joined = "".join(synthetic_secrets().pem_body)
    chunks = [joined[index : index + 24] for index in range(0, 240, 24)]
    rewrapped = "\n".join([PKCS8_HEADER, *chunks, PKCS8_FOOTER])
    assert _match(rewrapped) == [("SECRET-PRIVATE-KEY-001", 1, False)]
    java = "\n".join([f'String key = "{PKCS8_HEADER}\\n" +', *(f'    "{c}" +' for c in chunks)])
    assert _match(java, "src/Keys.java") == [("SECRET-PRIVATE-KEY-001", 1, False)]


def test_pgp_armor_headers_do_not_count_against_the_lookahead():
    header = "-----BEGIN PGP " + PRIVATE + " KEY BLOCK-----"
    armor = ["Version: GnuPG v2", *(f"Comment: note {index}" for index in range(10)), ""]
    text = "\n".join([header, *armor, *synthetic_secrets().pem_body])
    assert _match(text) == [("SECRET-PRIVATE-KEY-001", 1, False)]


def test_history_hunk_with_only_header_and_footer_stays_a_placeholder():
    assert _match(f"{PKCS8_HEADER}\n{PKCS8_FOOTER}") == [("SECRET-PRIVATE-KEY-001", 1, True)]


@pytest.mark.parametrize(
    ("header_line", "next_line"),
    [
        (
            f'private static final String HDR = "{PKCS8_HEADER}";',
            "X509EncodedKeySpec s = new X509EncodedKeySpec(b);",
        ),
        (
            f'if (bytes.HasPrefix(b, []byte("{RSA_HEADER}"))) {{',
            "k, err := x509.ParsePKCS1PrivateKey(block.Bytes)",
        ),
        (f'HDR = b"{PKCS8_HEADER}"', "def loadRsaKeyFromPem2(data):"),
        (
            f'pem = s.replace("{PKCS8_HEADER}", "")',
            'PKCS8EncodedKeySpec spec = decode(pem.replace("\\n", ""));',
        ),
        (f"// handles {PKCS8_HEADER}", "package com/example/security/Pkcs8Reader"),
    ],
)
def test_key_handling_identifiers_are_not_key_material(header_line, next_line):
    # Never live-looking; a body the placeholder markers recognise ("example") may still be
    # listed as a placeholder, which is not rated.
    assert not any(live for _, _, live in _rules(f"{header_line}\n{next_line}\n}}"))


def test_long_runs_without_key_material_scan_in_linear_time():
    import time

    hex_line = "0123456789abcdef" * 625
    text = "\n".join([f'x = "{PKCS8_HEADER}"', *([hex_line] * 64)] * 20)
    started = time.monotonic()
    _rules(text)
    assert time.monotonic() - started < 5
