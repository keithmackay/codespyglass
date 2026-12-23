"""Judge from its shape alone whether a value can be a secret.

A secret-like name says little: most values under `key`, `token` or `secret` are identifiers,
versions, addresses or the names of secrets kept elsewhere. These checks read the value in
memory and return only a yes or no (or a class); nothing is stored.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from codespyglass.analyzers.review_rules import shannon_entropy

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


# --- positive evidence (issue #101) ----------------------------------------------------------

MIN_RANDOM_CHARS = 16
_HEX = re.compile(r"(?i)[0-9a-f]+")
_SECRET_NAME_WORDS = (
    "password", "passwd", "passphrase", "pwd", "secret", "token", "credential", "private", "auth",
    "apikey", "accesskey", "signature",
)  # fmt: skip
# A "key" is secret-like only next to one of these; sortKey, dataKey and a bare key are not.
_KEY_QUALIFIERS = frozenset(
    {
        "access", "account", "admin", "aes", "api", "app", "client", "consumer", "cookie",
        "decryption", "deploy", "encrypt", "encryption", "hmac", "jwt", "license", "master",
        "rsa", "server", "service", "session", "shared", "sign", "signing", "ssh", "storage",
        "subscription", "webhook",
    }
)  # fmt: skip
_COMMENT_LINE = re.compile(r"^\s*(?:#(?!define\b)|//|/\*|\*(?!\w)|--\s|;|<!--|%\s)")
# Characters a real URL password must percent-encode, but a pattern or grammar contains.
_PATTERN_CHARACTERS = re.compile(r"[\[\]^\\{}|<>]")
_PLACEHOLDER_PASSWORDS = frozenset(
    {"password", "passwd", "pass", "pwd", "secret", "username", "user", "token", "pw", "mypassword"}
)
_PLACEHOLDER_USERS = frozenset(
    {"user", "username", "usr", "uname", "login", "myuser", "youruser", "name", "someone"}
)
# Host names that only ever stand in for a real one; ``my`` alone would match ``mysql``.
_PLACEHOLDER_HOST = re.compile(
    r"(?:(?:my|your)-?(?:proxy|host|server|domain|site|db|database|registry|repo)"
    r"|proxy|proxyhost|proxy-host|host|hostname|server|servername|domain)"
)
_EXAMPLE_WORDING = re.compile(r"(?i)\b(?:for example|for instance|e\.g\.|eg:|such as|example:)")
_DEFAULT_PASSWORDS = frozenset(
    {
        "admin", "airflow", "cassandra", "docker", "elastic", "grafana", "guest", "keycloak",
        "localdev", "mariadb", "minio", "minioadmin", "mongo", "mongodb", "mysql", "neo4j",
        "postgres", "postgresql", "rabbitmq", "redis", "root", "rootpassword", "sa", "temporal",
        "toor",
    }
) | _PLACEHOLDER_PASSWORDS  # fmt: skip
_COMPOSE_FILE = re.compile(r"(?i)^(?:docker-)?compose(?:[._-][\w.-]+)?\.ya?ml$")
_DEVELOPMENT_FOLDERS = frozenset(
    {"dev", "development", "devcontainer", ".devcontainer", "local", "e2e", "e2etest", "e2etests",
     "e2e-test", "e2e-tests", "e2e_tests", "integrationtest", "integrationtests",
     "integration-tests", "integration_tests"}
)  # fmt: skip
_LOCAL_HOST = re.compile(
    r"(?i)(?:localhost|.+\.localhost|127(?:\.\d{1,3}){1,3}|0\.0\.0\.0|\[?::1\]?"
    r"|host\.docker\.internal|host\.containers\.internal)"
)
_PRIVATE_HOST = re.compile(
    r"(?i)(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}"
    r"|.+\.svc(?:\.[\w.-]+)?|.+\.cluster\.local)"
)


def _reads_as_words(value: str) -> bool:
    """Mostly words, as in ``MyCompanyApiKey2024``: few digit groups and long word pieces."""
    parts = value_parts(value)
    if sum(part.isdigit() for part in parts) >= 3 or len(value) / len(parts) < 2.8:
        return False
    words = sum(len(part) for part in parts if len(part) >= 3 and part.isalpha() and _is_word(part))
    return words / len(value) >= 0.5


def is_random_value(value: str) -> bool:
    """A random-looking value of credential length: hex, base62, base64 or a mix with symbols."""
    core = value.rstrip("=")
    if len(core) < MIN_RANDOM_CHARS or is_identifier(core) or core.count(":") >= 3:
        return False
    digits = any(char.isdigit() for char in core)
    if _HEX.fullmatch(core):
        return digits and any(char.isalpha() for char in core) and shannon_entropy(core) >= 2.5
    mixed_case = any(char.islower() for char in core) and any(char.isupper() for char in core)
    return (digits or mixed_case) and shannon_entropy(core) >= 3.0 and not _reads_as_words(core)


def is_secret_like_name(name: str) -> bool:
    """``client_secret`` and ``signingKey`` are; ``key``, ``sortKey`` and ``dataKey`` are not."""
    folded = re.sub(r"[^a-z0-9]", "", name.casefold())
    if any(word in folded for word in _SECRET_NAME_WORDS):
        return True
    parts = [part.casefold() for part in value_parts(name)]
    return any(
        part in {"key", "keys"} and parts[index - 1] in _KEY_QUALIFIERS
        for index, part in enumerate(parts)
        if index
    )


def is_comment_line(line: str) -> bool:
    return bool(_COMMENT_LINE.match(line))


def is_pattern_or_grammar(*texts: str) -> bool:
    """A regular expression or URL grammar that describes credentials instead of holding one."""
    return any(_PATTERN_CHARACTERS.search(text) for text in texts)


def _is_development_path(path: str) -> bool:
    parts = PurePosixPath(path.replace("\\", "/")).parts
    return any(part.casefold() in _DEVELOPMENT_FOLDERS for part in parts[:-1])


def is_development_default(name: str, value: str, path: str) -> bool:
    """A password setting that holds a stock, service-name or test value, not a chosen secret."""
    folded_name, folded = re.sub(r"[^a-z0-9]", "", name.casefold()), value.casefold()
    if re.match(r"(?:test|Test|TEST)(?:[A-Z_.-]|$)", name):
        return True
    if not any(word in folded_name for word in ("pass", "pwd")):
        return False
    plain = re.sub(r"[^a-z0-9]", "", folded)
    return (
        folded in _DEFAULT_PASSWORDS
        or (len(plain) >= 4 and plain in folded_name)
        or _is_development_path(path)
        or bool(_COMPOSE_FILE.match(PurePosixPath(path).name) and re.fullmatch(r"[a-z]+", value))
    )


def _host_name(host: str) -> str:
    """The bare, folded host name of a connection address, without port or path."""
    name = re.sub(r"^(?:tcp|lpc|np):", "", host.strip().casefold())
    name = re.split(r"[/?,#]", name, maxsplit=1)[0]
    if not name.startswith("["):
        name = name.split(":", 1)[0]
    return name


def host_exposure(host: str, path: str) -> str:
    """What a connection address says about reach: ``local``, ``internal`` or ``public``.

    An inference from the name: a host with no dot is resolved only inside a compose project or
    a cluster. In a compose file it is that project's own service, so it counts as local.
    """
    name = _host_name(host)
    if _LOCAL_HOST.fullmatch(name) or name in {"", ".", "(local)", "(localdb)"}:
        return "local"
    if "." not in name:
        return "local" if _COMPOSE_FILE.match(PurePosixPath(path).name) else "internal"
    return "internal" if _PRIVATE_HOST.fullmatch(name) else "public"


def is_default_connection(user: str, password: str, exposure: str, path: str) -> bool:
    """A connection that protects nothing reachable: listed, but a development default.

    A stock password on a public address stays a finding: anyone could guess it.
    """
    folded = password.casefold()
    if folded in _PLACEHOLDER_PASSWORDS or exposure == "local":
        return True
    stock = folded in _DEFAULT_PASSWORDS or (bool(user) and folded == user.casefold())
    return exposure != "public" and (stock or _is_development_path(path))


def is_placeholder_url(user: str, password: str, host: str, line: str) -> bool:
    """A textbook connection address such as ``http://user:pass@myproxy:3128`` (issue #220).

    Help text and comments show the shape of a credential URL with stand-in words. It takes two
    signs: a stand-in user and password, a stand-in password or user on a stand-in host, or
    either of those beside example wording. A real-looking password needs a stand-in host and
    example wording both, so ``e.g. http://alice:Xk3v9@db.corp.net`` stays a finding.
    """
    stand_in_password = password.casefold() in _PLACEHOLDER_PASSWORDS
    stand_in_user = user.casefold() in _PLACEHOLDER_USERS
    stand_in_host = _PLACEHOLDER_HOST.fullmatch(_host_name(host)) is not None
    example = _EXAMPLE_WORDING.search(line) is not None
    if stand_in_password and stand_in_user:
        return True
    if stand_in_host and (stand_in_password or stand_in_user):
        return True
    return example and (stand_in_password or stand_in_host)
