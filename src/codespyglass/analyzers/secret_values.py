"""Judge from its shape alone whether a value can be a secret.

A secret-like name says little: most values under `key`, `token` or `secret` are identifiers,
versions, addresses or the names of secrets kept elsewhere. These checks read the value in
memory and return only a yes or no; nothing is stored.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

_WORD_SEPARATORS = re.compile(r"[-_.]+")
_CAMEL_PARTS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+|[^A-Za-z0-9]+")
_VOWEL = re.compile(r"(?i)[aeiouy]")
_CONSONANT_RUN = re.compile(r"(?i)[bcdfghjklmnpqrstvwxz]{5,}|[^aeiouy]{4}$|^[^aeiouy]{4}")
_JOINED = re.compile(r"[a-z0-9]+(?:[-_.][a-z0-9]+)+")
_KEY_GROUPS = re.compile(r"[A-Za-z0-9]{4,8}(?:-[A-Za-z0-9]{4,8}){3,}")
_SHORT_PIECE = re.compile(r"[a-z]{1,4}\d{0,2}|\d{1,4}")

# The value names a secret held elsewhere, as deployment values do (app-admin-password).
_SECRET_OBJECT_NAME = re.compile(
    r"(?i)[a-z0-9]+(?:[-_.][a-z0-9]+)*[-_.](?:password|secret|key|token|credentials?)"
)
_URI = re.compile(r"(?i)(?P<scheme>[a-z][a-z0-9+.-]{1,30})://(?P<rest>\S+)")
_RANDOM_PIECE = re.compile(r"[A-Za-z0-9+=_~-]{16,}")

_PRERELEASE = (
    r"(?:[-+.]?(?:alpha|beta|rc|dev|pre|post|next|canary|snapshot|final|release|build)?\.?\d{0,8})?"
)
_VERSION = r"(?:\^|~>?|[<>=!]=?|={2,3}|v)?\d{1,5}(?:\.(?:\d{1,8}|x|\*)){1,3}" + _PRERELEASE
_VERSION_RANGE = re.compile(rf"(?i){_VERSION}(?:(?:,|\|\|){_VERSION})*")
_DEPENDENCY_SPEC = re.compile(
    r"(?i)(?:workspace|file|link|portal|patch|npm|catalog|github|gitlab|bitbucket|git\+[a-z]+):\S*"
    r"|latest|[\w.-]+/[\w.-]+(?:#[\w./-]+)?"
)
_QUANTITY = re.compile(
    r"(?i)\d{1,7}(?:\.\d{1,3})?(?:/|per|_per_)?"
    r"(?:ms|s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?|weeks?|months?|years?"
    r"|b|kb|mb|gb|kib|mib|gib|bytes?|bits?|tokens?|requests?|rps|rpm|%)"
)
_SHELL_EXPANSION = re.compile(
    r"\$(?:\{[^{}]*\}|\([^()]*\)|[A-Z_][A-Z0-9_]*(?![a-z])|[a-z_][a-z0-9_]*(?![A-Z])|[0-9$?#@*!-])"
)
_BUILD_SECRET = re.compile(
    r"(?i)(?:type=secret,)?id=[\w.-]+(?:,(?:src|source|env|type|target|dst|required|mode|uid|gid)=[^,\s]*)*"
)
_HEX_DIGEST = re.compile(
    r"(?i)(?:(?:md5|sha1|sha256|sha384|sha512)[:-])?(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}"
    r"|[0-9a-f]{96}|[0-9a-f]{128})"
)
_INTEGRITY = re.compile(r"(?i)(?:sha1|sha256|sha384|sha512)-[A-Za-z0-9+/]{27,88}={0,2}")
_FILE_SUFFIX = (
    r"\.(?:json|ya?ml|toml|txt|md|py|js|ts|tsx|jsx|go|rs|rb|java|pem|key|crt|cer|p12|cfg|ini"
    r"|conf|xml|html?|csv|lock|env|sh)"
)
_FILE_NAME = re.compile(rf"(?i)[\w.-]+{_FILE_SUFFIX}")
_FILE_PATH = re.compile(
    rf"(?i)(?:[a-z]:|~|\.{{1,2}})?[\\/]?(?:[\w.@ -]+[\\/])+[\w.@-]+{_FILE_SUFFIX}"
)
_ROOTED_PATH = re.compile(r"(?:~|\.{1,2})?(?:/[\w.@-]+){2,}/?")

_LOCK_FILE = re.compile(
    r"(?i)(?:(?:^|[-_.])lock(?:\.(?:json|ya?ml|toml))?|^npm-shrinkwrap\.json|^go\.sum)$"
)
_MANIFEST = re.compile(
    r"(?i)^(?:package\.json|composer\.json|bower\.json|pipfile|pyproject\.toml|cargo\.toml"
    r"|pubspec\.ya?ml|requirements[\w.-]*\.txt|pnpm-workspace\.ya?ml|deno\.jsonc?)$"
)


def value_parts(value: str) -> list[str]:
    """``orderMatchKey`` and ``order-match-key`` as their words and numbers."""
    return [part for piece in _WORD_SEPARATORS.split(value) if piece
            for part in _CAMEL_PARTS.findall(piece)]  # fmt: skip


def _is_word(part: str) -> bool:
    return bool(len(part) <= 15 and _VOWEL.search(part) and not _CONSONANT_RUN.search(part))


def is_word_structured(value: str) -> bool:
    """Words joined by ``-``, ``_``, ``.`` or camelCase, perhaps with short numbers.

    Such a value is an identifier (``disk-usage-warning``), not random key material. Random
    text breaks into very short parts, long numbers or unpronounceable runs.
    """
    parts = value_parts(value)
    words = []
    for part in parts:
        if part.isdigit():
            if len(part) > 6:
                return False
        elif part.isascii() and part.isalpha():
            words.append(part)
        else:
            return False
    short = sum(len(word) < 3 for word in words)
    return (
        bool(words)
        and len(parts) - len(words) <= max(1, len(words) // 3)
        and short <= len(words) // 4
        and sum(map(len, words)) >= 4 * len(words)
        and all(map(_is_word, words))
    )


def is_identifier(value: str) -> bool:
    """A word-structured value, or lower-case words joined with short codes.

    ``c2-backup-restore-check`` and ``app-jwt-secret`` hold a piece that is not a word. At
    least as many pieces must be real words, so random groups (``xk2f-9qpd-...``) do not pass.
    """
    if _KEY_GROUPS.fullmatch(value) and len({len(p) for p in _WORD_SEPARATORS.split(value)}) == 1:
        return False  # abcd-efgh-ijkl-mnop is how services print generated passwords
    if is_word_structured(value):
        return True
    if not _JOINED.fullmatch(value):
        return False
    pieces = _WORD_SEPARATORS.split(value)
    words = [piece for piece in pieces if len(piece) >= 3 and piece.isalpha() and _is_word(piece)]
    others = [piece for piece in pieces if piece not in words]
    return (
        any(len(word) >= 5 for word in words)
        and len(words) >= len(others)
        and all(_SHORT_PIECE.fullmatch(piece) for piece in others)
    )


def names_a_secret(value: str) -> bool:
    """The value is the name of a secret, or an address in a secret store, not its content."""
    uri = _URI.fullmatch(value)
    if uri:
        return (
            uri["scheme"].casefold() not in {"http", "https"}
            and "@" not in uri["rest"]
            and not _has_random_piece(uri["rest"])
        )
    return bool(_SECRET_OBJECT_NAME.fullmatch(value)) and is_identifier(value)


def _has_random_piece(text: str) -> bool:
    return any(
        not is_identifier(piece.group(0).strip("-_"))
        and any(char.isdigit() for char in piece.group(0))
        for piece in _RANDOM_PIECE.finditer(text)
    )


def is_lock_file(path: str) -> bool:
    """Lock files hold package names, versions and checksums only."""
    return bool(_LOCK_FILE.search(PurePosixPath(path).name))


def cannot_be_secret(value: str, path: str) -> bool:
    """Versions, quantities, addresses, file paths, checksums and shell-only values."""
    if (
        _VERSION_RANGE.fullmatch(value)
        or _QUANTITY.fullmatch(value)
        or _BUILD_SECRET.fullmatch(value)
        or _INTEGRITY.fullmatch(value)
        or _FILE_NAME.fullmatch(value)
        or _FILE_PATH.fullmatch(value)
    ):
        return True
    if _MANIFEST.match(PurePosixPath(path).name) and _DEPENDENCY_SPEC.fullmatch(value):
        return True
    if _ROOTED_PATH.fullmatch(value) and not _has_random_piece(value):
        return True
    uri = _URI.fullmatch(value)
    if uri and uri["scheme"].casefold() in {"http", "https"}:
        return "@" not in uri["rest"].split("/", 1)[0] and not _has_random_piece(uri["rest"])
    if value.startswith("$"):  # "$RANDOM$RANDOM$$" and "$KEY_DIR/private-key.pem"
        rest = _SHELL_EXPANSION.sub("", value)
        return len(rest) < 6 or (rest.startswith("/") and not _has_random_piece(rest))
    return False


def is_file_checksum(name: str, before: str, value: str) -> bool:
    """A file name mapped to a content hash, as provenance and checksum files record it."""
    is_file = before.endswith(("/", "\\")) or bool(_FILE_NAME.fullmatch(name))
    return is_file and bool(_HEX_DIGEST.fullmatch(value))
