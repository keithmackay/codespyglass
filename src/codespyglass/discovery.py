"""Safe local file discovery and deterministic extension-based language mapping."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Protocol

from codespyglass.languages.registry import PACK_IDS, language_for_suffix, manifest
from codespyglass.legacy_names import LEGACY_OUTPUT_FOLDER
from codespyglass.path_globs import matches_any_glob
from codespyglass.path_globs import matches_glob as _matches_exclude

IGNORED_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "target",
    "codespyglass-output",
    # Default output folder written before the rename; old reports are not source.
    LEGACY_OUTPUT_FOLDER,
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
}


# Conventional CI and automation configuration admitted without --include-hidden.
# Each entry is (path components, whole_tree): whole_tree admits every non-hidden
# file below the components; otherwise the components name exactly one file. A
# convention matches at the scan root or below any non-hidden folder (so a nested
# project's own `.github/workflows` counts). Only the components listed here may
# be hidden: `.github/secret.txt`, `.github/workflows/.env`, `.env` or `.npmrc`
# stay excluded, and user excludes and default ignored folders still win.
CONVENTIONAL_CI_PATHS: tuple[tuple[tuple[str, ...], bool], ...] = (
    ((".github", "workflows"), True),
    ((".github", "actions"), True),
    ((".github", "dependabot.yml"), False),
    ((".github", "dependabot.yaml"), False),
    ((".gitlab-ci.yml",), False),
    ((".gitlab-ci.yaml",), False),
    ((".gitlab", "ci"), True),
    ((".circleci",), True),
    ((".buildkite",), True),
    ((".azure-pipelines",), True),
    ((".drone.yml",), False),
    ((".travis.yml",), False),
    ((".woodpecker.yml",), False),
    ((".woodpecker.yaml",), False),
    ((".woodpecker",), True),
)
CONVENTIONAL_CI_PATTERNS: tuple[str, ...] = tuple(
    "/".join(parts) + ("/**" if whole_tree else "") for parts, whole_tree in CONVENTIONAL_CI_PATHS
)


def _hidden(part: str) -> bool:
    return part.startswith(".")


def _convention_match(parts: tuple[str, ...], *, directory: bool) -> bool:
    for start in range(len(parts)):
        if start and _hidden(parts[start - 1]):
            return False  # a hidden ancestor outside the convention
        rest = parts[start:]
        for prefix, whole_tree in CONVENTIONAL_CI_PATHS:
            if directory and len(rest) < len(prefix) and rest == prefix[: len(rest)]:
                return True  # on the way to a conventional path
            if rest[: len(prefix)] != prefix:
                continue
            tail = rest[len(prefix) :]
            if not whole_tree:
                if not directory and not tail:
                    return True
                continue
            if any(_hidden(part) for part in tail):
                continue
            if directory or tail:
                return True
    return False


def is_conventional_ci_path(relative_path: str) -> bool:
    """Return whether a file path is conventional CI configuration admitted by default."""
    return _convention_match(tuple(relative_path.split("/")), directory=False)


def _hidden_path_admitted(relative_path: str, *, directory: bool) -> bool:
    parts = tuple(relative_path.split("/"))
    if not any(_hidden(part) for part in parts):
        return True
    return _convention_match(parts, directory=directory)


class FolderFilter(Protocol):
    """Folder selection applied to discovery for code-metric analyzers (issue #161).

    ``directory`` returns ``False`` to skip a folder and its subtree, ``True`` to walk it
    even when a default rule (ignored or hidden folder) would skip it, because the
    user checked it, or ``None`` to apply the ordinary rules. ``file`` says whether a
    discovered file is kept. User ``--exclude`` globs, symbolic links, version-control
    metadata and the scan's own output are never re-admitted.
    """

    def directory(self, relative_path: str) -> bool | None: ...

    def file(self, relative_path: str) -> bool: ...


_FOLDER_FILTER: ContextVar[FolderFilter | None] = ContextVar(
    "codespyglass_folder_filter", default=None
)


@contextmanager
def folder_filter(selected: FolderFilter | None) -> Iterator[FolderFilter | None]:
    """Apply a folder selection to every ``discover_files`` call inside the block."""
    token = _FOLDER_FILTER.set(selected)
    try:
        yield selected
    finally:
        _FOLDER_FILTER.reset(token)


def active_folder_filter() -> FolderFilter | None:
    """The folder selection in force for the analyzer that is running, if any."""
    return _FOLDER_FILTER.get()


_NEVER_ADMITTED = frozenset({".git", ".hg", ".svn"})


class DiscoveryLimitExceeded(ValueError):
    """File discovery stopped at a caller-supplied result limit."""


LANGUAGE_EXTENSIONS = {
    ".cs": "C#",
    ".java": "Java",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".c": "C/C++",
    ".h": "C/C++",
    ".cc": "C/C++",
    ".hh": "C/C++",
    ".cpp": "C/C++",
    ".hpp": "C/C++",
    ".cxx": "C/C++",
    ".hxx": "C/C++",
    ".go": "Go",
    ".py": "Python",
    ".php": "PHP",
    ".rb": "Ruby",
    ".sql": "SQL",
}
# Source extensions named in inventory and composition but with no reviewed language
# pack: they are recognised, never parsed or measured (see ``has_language_pack``). Names
# match the file-format names in ``file_classification``. Extensions shared by two common
# languages (``.m`` MATLAB/Objective-C, ``.pl`` Perl/Prolog, ``.ml``, ``.sc``) stay out.
# ``.fs`` (F#; also GLSL fragment shaders), ``.vb`` (Visual Basic; also VBScript) and
# ``.r`` (R) take the name ``file_classification`` already gives them. Extensions an
# infrastructure pack detects by path or content (``.tf``, ``.bicep``) stay out.
RECOGNIZED_UNANALYZED_LANGUAGES = {
    ".dart": "Dart",
    ".svelte": "Svelte",
    ".swift": "Swift",
    ".vue": "Vue",
    ".astro": "Astro",
    ".html": "HTML",
    ".htm": "HTML",
    ".xhtml": "HTML",
    ".css": "CSS",
    ".scss": "SCSS",
    ".sass": "Sass",
    ".less": "Less",
    ".proto": "Protocol Buffers",
    ".lua": "Lua",
    ".r": "R",
    ".jl": "Julia",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".erl": "Erlang",
    ".hrl": "Erlang",
    ".hs": "Haskell",
    ".lhs": "Haskell",
    ".clj": "Clojure",
    ".cljc": "Clojure",
    ".cljs": "ClojureScript",
    ".groovy": "Groovy",
    ".mm": "Objective-C++",
    ".fs": "F#",
    ".fsi": "F#",
    ".fsx": "F#",
    ".vb": "Visual Basic",
    ".zig": "Zig",
    ".nim": "Nim",
    ".sol": "Solidity",
}
LANGUAGE_EXTENSIONS.update(RECOGNIZED_UNANALYZED_LANGUAGES)
# Reviewed pack manifests are the single source of language-pack extension rules.
LANGUAGE_EXTENSIONS.update(
    {
        extension: manifest(key)["name"]
        for key in PACK_IDS
        if manifest(key)["detection"] == "filename_extension"
        for extension in manifest(key)["extensions"]
    }
)


@dataclass(frozen=True)
class DiscoveredFile:
    path: Path
    relative_path: str


# Folders that only ever hold CodeSpyglass's own reports; never scanned in any form.
OWN_OUTPUT_DIRECTORIES = frozenset({"codespyglass-output", LEGACY_OUTPUT_FOLDER})


def relative_exclusions(root: Path, exclude_paths: tuple[Path, ...]) -> tuple[str, ...]:
    """Scan-relative POSIX forms of absolute paths the scan leaves out (its own output)."""
    resolved = root.resolve(strict=False)
    found: list[str] = []
    for excluded_path in exclude_paths:
        try:
            found.append(excluded_path.resolve(strict=False).relative_to(resolved).as_posix())
        except ValueError:
            continue
    return tuple(found)


def path_admitted(
    relative_path: str,
    *,
    excludes: tuple[str, ...] = (),
    include_hidden: bool = False,
    excluded_relative: tuple[str, ...] = (),
    skip_ignored_directories: bool = True,
) -> bool:
    """Whether ``discover_files`` would admit this relative path, without touching disk.

    It applies the same rules in the same way: user ``--exclude`` globs to every
    ancestor folder and to the file, hidden folders unless admitted by the CI
    convention or ``--include-hidden``, and the scan's own excluded paths. With
    ``skip_ignored_directories=False`` the default ignored folders (``vendor``,
    ``node_modules``, ``dist`` and so on) are admitted, so reviews that must cover every
    origin can reach them; the scan's own output folders always stay out. Readers
    that do not walk the file tree (such as the Git-history secret scan) use this so
    user excludes apply to them exactly as to the working tree.
    """
    normalized = relative_path.replace("\\", "/").strip("/")
    if not normalized:
        return False
    parts = normalized.split("/")
    patterns = tuple(pattern for pattern in excludes if pattern)
    for index in range(1, len(parts)):
        name = parts[index - 1]
        directory = "/".join(parts[:index])
        if name in OWN_OUTPUT_DIRECTORIES or name in {".git", ".hg", ".svn"}:
            return False
        if skip_ignored_directories and (name in IGNORED_DIRECTORIES or name.endswith(".egg-info")):
            return False
        if not include_hidden and not _hidden_path_admitted(directory, directory=True):
            return False
        if any(_matches_exclude(directory, pattern) for pattern in patterns):
            return False
        if any(directory == item or directory.startswith(item + "/") for item in excluded_relative):
            return False
    if not include_hidden and not _hidden_path_admitted(normalized, directory=False):
        return False
    if is_excluded_path(normalized, patterns):
        return False
    return not any(
        normalized == item or normalized.startswith(item + "/") for item in excluded_relative
    )


def is_excluded_path(relative_path: str, patterns: tuple[str, ...]) -> bool:
    """Return whether a normalized relative path matches an exclude pattern."""
    return matches_any_glob(relative_path, patterns)


# Extensions shared across unrelated languages stay unknown in detect_language (#204).
_AMBIGUOUS_SOURCE_SUFFIXES = frozenset({".m", ".pl", ".ml", ".sc"})


def detect_language(filename: str | Path) -> str:
    """A language pack's name, else a known source language (the composition section's
    names, so Swift without a pack is Swift in both places, #191), else ``unknown``."""
    selected = language_for_suffix(Path(filename).suffix)
    if selected is not None:
        return str(manifest(selected)["name"])
    suffix = Path(filename).suffix.lower()
    if suffix in LANGUAGE_EXTENSIONS:
        return LANGUAGE_EXTENSIONS[suffix]
    if suffix in _AMBIGUOUS_SOURCE_SUFFIXES:
        return "unknown"
    return _source_languages().get(suffix, "unknown")


@lru_cache(maxsize=1)
def _source_languages() -> dict[str, str]:
    # Imported late: file_classification imports the inventory, which imports this module.
    from codespyglass.file_classification import source_format_languages

    return source_format_languages()


def has_language_pack(filename: str | Path, c_header_language: str | None = None) -> bool:
    """Whether a reviewed extension-detected language pack parses this file name.

    ``.h`` headers are parsed when the scan selected a header language (``c`` or
    ``cpp``), matching the language runner. Infrastructure packs detected by path or
    content are not counted here.
    """
    suffix = Path(filename).suffix
    if suffix.lower() == ".h" and c_header_language in {"c", "cpp"}:
        return True
    return language_for_suffix(suffix) is not None


def discover_files(
    root: Path,
    excludes: tuple[str, ...] = (),
    include_hidden: bool = False,
    exclude_paths: tuple[Path, ...] = (),
    *,
    max_files: int | None = None,
) -> list[DiscoveredFile]:
    root = root.resolve(strict=True)
    if max_files is not None and (type(max_files) is not int or max_files < 1):
        raise ValueError("max_files must be a positive integer")
    excluded_relative_paths: set[str] = set()
    for excluded_path in exclude_paths:
        try:
            excluded_relative_paths.add(
                excluded_path.resolve(strict=False).relative_to(root).as_posix()
            )
        except ValueError:
            continue
    found: list[DiscoveredFile] = []
    normalized_excludes = tuple(pattern for pattern in excludes if pattern)
    selection = _FOLDER_FILTER.get()
    forced: set[str] = set()

    def keep_directory(current_path: Path, current_relative: str, name: str) -> bool:
        relative = name if current_relative == "." else f"{current_relative}/{name}"
        if (current_path / name).is_symlink():
            return False
        if any(_matches_exclude(relative, pattern) for pattern in normalized_excludes):
            return False
        if any(
            excluded == relative or relative.startswith(excluded + "/")
            for excluded in excluded_relative_paths
        ):
            return False
        opinion = selection.directory(relative) if selection is not None else None
        if opinion is False:
            return False
        admitted = (
            name not in IGNORED_DIRECTORIES
            and not name.endswith(".egg-info")
            and (include_hidden or _hidden_path_admitted(relative, directory=True))
        )
        if (
            not admitted
            and opinion is True
            and name not in _NEVER_ADMITTED
            and name not in OWN_OUTPUT_DIRECTORIES
        ):
            # A folder the user checked although a default rule skips it.
            forced.add(relative)
            return True
        return admitted

    for current, directories, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        current_relative = current_path.relative_to(root).as_posix()
        directories[:] = sorted(
            name for name in directories if keep_directory(current_path, current_relative, name)
        )
        for filename in sorted(filenames):
            path = current_path / filename
            relative = path.relative_to(root).as_posix()
            if current_relative in forced:
                # Inside a checked folder a default rule skips: the file's own name is judged.
                if not include_hidden and _hidden(filename):
                    continue
            elif not include_hidden and not _hidden_path_admitted(relative, directory=False):
                continue
            if is_excluded_path(relative, normalized_excludes):
                continue
            if any(
                relative == excluded or relative.startswith(excluded + "/")
                for excluded in excluded_relative_paths
            ):
                continue
            if selection is not None and not selection.file(relative):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            found.append(DiscoveredFile(path=path, relative_path=relative))
            if max_files is not None and len(found) > max_files:
                raise DiscoveryLimitExceeded
    return sorted(found, key=lambda item: item.relative_path.casefold())


def admitted_by_convention(relative_path: str) -> bool:
    """Return whether a discovered hidden path was admitted only by the CI convention."""
    parts = relative_path.split("/")
    return any(_hidden(part) for part in parts) and is_conventional_ci_path(relative_path)


def count_excluded_conventional_ci_files(
    root: Path,
    excludes: tuple[str, ...],
    discovered: frozenset[str] | set[str],
    exclude_paths: tuple[Path, ...] = (),
) -> int:
    """Count conventional CI files that only a user exclude kept out of ``discovered``."""
    if not any(excludes):
        return 0
    return sum(
        1
        for entry in discover_files(root, include_hidden=False, exclude_paths=exclude_paths)
        if is_conventional_ci_path(entry.relative_path) and entry.relative_path not in discovered
    )
