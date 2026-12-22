"""Saved credentials in a dotenv-style file kept outside every scanned project.

Only an allowlist of credential names is read. Loaded values stay in this
process's memory and are never copied into ``os.environ``, so Git, OSV-Scanner,
optional tools and the ``claude`` CLI do not inherit a saved value. Messages
never contain a value or the text of a line.
"""

from __future__ import annotations

import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import Literal

from codespyglass.project_preferences import ProjectPreferencesError, _config_base

ALLOWED_KEYS = ("ADO_TOKEN", "ANTHROPIC_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "ZENDESK_API_TOKEN")
ENV_FILE_NAME = ".env"
MAX_ENV_FILE_BYTES = 64 * 1024
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
# What CodeSpyglass writes and accepts at a prompt: one printable token, no spaces or quotes.
_TOKEN = re.compile(r"[A-Za-z0-9._~+/=:-]{8,4096}\Z")
_HEADER = "# CodeSpyglass saved credentials. Owner-only; never commit or share this file."

Source = Literal["entered", "environment", "saved", "launch"]


class EnvFileError(ValueError):
    """A static message; never includes a value, a line or an underlying error."""


# name -> (value, source, file). Filled by load_saved_credentials.
_loaded: dict[str, tuple[str, Source, Path]] = {}
# Values typed during this run; they win over everything else.
_entered: dict[str, str] = {}


def env_file_path() -> Path:
    """The only file CodeSpyglass writes: ``<CodeSpyglass config directory>/.env``."""
    try:
        return _config_base() / ENV_FILE_NAME
    except ProjectPreferencesError as exc:
        raise EnvFileError(str(exc)) from None


def plausible_token(value: str) -> bool:
    return bool(_TOKEN.fullmatch(value))


def _parse_line(line: str) -> tuple[str, str] | None:
    if line.startswith("export "):
        line = line[7:].lstrip()
    name, separator, rest = line.partition("=")
    name = name.strip()
    if not separator or not _NAME.fullmatch(name):
        return None
    rest = rest.strip()
    if rest[:1] in {"'", '"'}:
        end = rest.find(rest[0], 1)
        trailing = rest[end + 1 :].strip() if end > 0 else "#"
        if end < 0 or (trailing and not trailing.startswith("#")):
            return None
        value = rest[1:end]
    else:
        # As in common dotenv readers, " #" starts a comment after an unquoted value.
        value = re.split(r"\s+#", rest, maxsplit=1)[0].strip()
        if any(character.isspace() for character in value):
            return None
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        return None
    return name, value


def parse_env_text(text: str) -> tuple[dict[str, str], int]:
    """Return allowlisted KEY=VALUE pairs and the number of malformed lines.

    No interpolation, escapes or command substitution; the last assignment wins.
    """
    values: dict[str, str] = {}
    malformed = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parsed = _parse_line(line)
        if parsed is None:
            malformed += 1
        elif parsed[0] in ALLOWED_KEYS:
            if parsed[1]:
                values[parsed[0]] = parsed[1]
            else:
                values.pop(parsed[0], None)
    return values, malformed


def _inside(path: Path, root: Path | None) -> bool:
    if root is None:
        return False
    try:
        return path.resolve().is_relative_to(root.resolve())
    except (OSError, RuntimeError):
        return True


def _read(path: Path) -> str | None:
    """Bounded no-follow read; None when the file does not exist."""
    if path.is_symlink():
        raise EnvFileError(f"Ignored {path}: it is a symbolic link.")
    if sys.platform == "win32":
        from codespyglass.windows_files import read_windows_regular_file

        if not path.exists():
            return None
        try:
            content = read_windows_regular_file(path.parent, path.name, MAX_ENV_FILE_BYTES)
        except (OSError, ValueError):
            raise EnvFileError(f"Ignored {path}: it could not be read safely.") from None
    else:
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        except OSError:
            raise EnvFileError(f"Ignored {path}: it could not be opened.") from None
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise EnvFileError(f"Ignored {path}: it is not a regular file.")
            if metadata.st_uid != os.geteuid():
                raise EnvFileError(f"Ignored {path}: it is owned by another user.")
            content = stream.read(MAX_ENV_FILE_BYTES + 1)
    if len(content) > MAX_ENV_FILE_BYTES:
        raise EnvFileError(f"Ignored {path}: it is larger than {MAX_ENV_FILE_BYTES:,} bytes.")
    try:
        return content.decode("utf-8-sig")
    except UnicodeError:
        raise EnvFileError(f"Ignored {path}: it is not UTF-8 text.") from None


def _launch_directory() -> Path | None:
    try:
        return Path.cwd()
    except OSError:
        return None


def load_saved_credentials(scan_root: Path | None = None) -> list[str]:
    """Load the config-directory file, then the launch folder's ``.env`` beneath it.

    A ``.env`` inside ``scan_root`` is never read. Returns sanitized warnings.
    """
    warnings: list[str] = []
    candidates: list[tuple[Path, Source]] = []
    try:
        saved = env_file_path()
    except EnvFileError as exc:
        warnings.append(f"Saved credentials were not loaded: {exc}")
        saved = None
    if saved is not None and not _inside(saved, scan_root):
        candidates.append((saved, "saved"))
    launch = _launch_directory()
    if launch is not None and not _inside(launch, scan_root):
        local = launch / ENV_FILE_NAME
        if saved is None or not _same_file(local, saved):
            candidates.append((local, "launch"))
    loaded: dict[str, tuple[str, Source, Path]] = {}
    # Lower precedence first, so the config-directory file wins.
    for path, source in reversed(candidates):
        try:
            text = _read(path)
        except EnvFileError as exc:
            warnings.append(str(exc))
            continue
        if text is None:
            continue
        values, malformed = parse_env_text(text)
        if malformed:
            warnings.append(f"Ignored {malformed} malformed line(s) in {path}.")
        if source == "saved" and sys.platform != "win32" and path.stat().st_mode & 0o077:
            warnings.append(f"{path} is readable by other users; run: chmod 600 '{path}'")
        loaded.update({name: (value, source, path) for name, value in values.items()})
    _loaded.clear()
    _loaded.update(loaded)
    return warnings


def _same_file(left: Path, right: Path) -> bool:
    try:
        return left.resolve() == right.resolve()
    except (OSError, RuntimeError):
        return False


def credential(name: str) -> str | None:
    """A value typed this run, else the process environment, else a loaded file."""
    if name in _entered:
        return _entered[name]
    value = os.environ.get(name, "").strip()
    if value:
        return value
    entry = _loaded.get(name)
    return entry[0] if entry else None


def credential_source(name: str) -> tuple[Source, Path | None] | None:
    if name in _entered:
        return "entered", None
    if os.environ.get(name, "").strip():
        return "environment", None
    entry = _loaded.get(name)
    return (entry[1], entry[2]) if entry else None


def describe_source(name: str) -> str:
    found = credential_source(name)
    if found is None:
        return "not set"
    source, path = found
    return {
        "entered": "entered during this run",
        "environment": "environment variable",
        "saved": f"saved file {path}",
        "launch": f"launch-folder file {path}",
    }[source]


def use_for_this_run(name: str, value: str) -> None:
    """Prefer a value the user just typed, without saving it."""
    if name not in ALLOWED_KEYS:
        raise EnvFileError("That credential name is not supported.")
    _entered[name] = value


def forget_loaded() -> None:
    """Drop every in-memory value (tests and a fresh load)."""
    _loaded.clear()
    _entered.clear()


def _write(path: Path, content: bytes) -> None:
    temporary: str | None = None
    handles: list[int] = []
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.parent.is_symlink() or path.is_symlink():
            raise EnvFileError("The saved credentials file must not use a symbolic link.")
        if path.exists() and not stat.S_ISREG(path.stat().st_mode):
            raise EnvFileError("The saved credentials file must be a regular file.")
        if sys.platform == "win32":
            from codespyglass.contact_config import ContactConfigError, _windows_directory_handles

            # Hold each parent without delete-sharing, as the contact writer does;
            # the per-user profile folder's ACL keeps the file private on Windows.
            try:
                handles = _windows_directory_handles(path)
            except ContactConfigError:
                raise EnvFileError("The saved credentials folder is not safe to use.") from None
        descriptor, temporary = tempfile.mkstemp(prefix=".env-", dir=path.parent)
        if sys.platform != "win32":
            os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    except OSError:
        raise EnvFileError("The saved credentials file could not be written.") from None
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)
        if handles:
            from codespyglass.contact_config import _close_windows_handles

            _close_windows_handles(handles)


def _update(name: str, value: str | None, scan_root: Path | None) -> tuple[Path, bool]:
    if name not in ALLOWED_KEYS:
        raise EnvFileError("That credential name is not supported.")
    if value is not None and not plausible_token(value):
        raise EnvFileError("That value does not look like a token.")
    path = env_file_path()
    if _inside(path, scan_root) or _inside(path.parent, scan_root):
        raise EnvFileError("Saved credentials must be stored outside the scanned folder.")
    text = _read(path)
    lines = text.splitlines() if text else []
    kept: list[str] = []
    changed = False
    for raw in lines:
        stripped = raw.strip()
        parsed = _parse_line(stripped) if stripped and not stripped.startswith("#") else None
        if parsed is not None and parsed[0] == name:
            # Replace the first assignment in place and drop any later duplicates.
            if value is not None and not changed:
                kept.append(f"{name}={value}")
            changed = True
            continue
        kept.append(raw)
    if value is not None and not changed:
        kept.extend(([_HEADER] if not lines else []) + [f"{name}={value}"])
        changed = True
    if changed:
        content = ("\n".join(kept) + "\n").encode("utf-8")
        if len(content) > MAX_ENV_FILE_BYTES:
            raise EnvFileError("The saved credentials file would exceed its size limit.")
        _write(path, content)
    return path, changed


def save_credential(name: str, value: str, *, scan_root: Path | None = None) -> Path:
    """Atomically set NAME in the config-directory file, keeping every other line."""
    path, _ = _update(name, value, scan_root)
    _loaded[name] = (value, "saved", path)
    _entered[name] = value
    return path


def remove_credential(name: str, *, scan_root: Path | None = None) -> bool:
    """Remove NAME from the config-directory file; True when a line was removed."""
    _, removed = _update(name, None, scan_root)
    entry = _loaded.get(name)
    if entry is not None and entry[1] == "saved":
        _loaded.pop(name)
    _entered.pop(name, None)
    return removed
