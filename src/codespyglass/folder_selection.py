"""Which folders a scan analyses for code metrics: the pre-flight folder tree (issue #161).

A scan root's folders are walked once (no symbolic links, no version-control
metadata, no user-excluded or output folders) and each is given a default: checked,
or unchecked with a stated reason. Three families are unchecked by default:

* ``build``: the issue #119 candidate list (caches, installed dependencies, build
  output, editor, operating-system and CI metadata; see ``candidate_exclusions``);
* ``vendored``: vendored and third-party folders (``vendor``, ``third_party``,
  ``external``, subfolders of a top-level ``deps``, bundled libraries, ``--vendored``
  declarations and folders that carry vendoring metadata such as an ``UPSTREAM`` file);
* ``tests``: test folders, judged with the shared test-path classification.

Hidden folders that are not on the #119 list follow ``--include-hidden`` as before.

The user's choices then decide the checked state with a fixed precedence: an explicit
folder choice (``--include-folder``/``--exclude-folder`` or the guided tree) beats a
category flag (``--include-tests`` and so on), which beats a remembered choice for
this scan root, which beats the default. A folder with no rule of its own inherits
its parent's state; a folder with its own rule keeps it even inside a checked parent.

Only checked folders feed code metrics. Purpose-built checks keep the inputs they
need: dependency manifests and lockfiles, CI workflows and infrastructure
configuration in unchecked folders are still read, and the secret review reads every
folder by design. Git history is not path-scoped by this selection. Nothing here
reads more than file sizes and line counts; no source text is kept.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from codespyglass.analyzers.dependencies import is_supported_manifest
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.candidate_exclusions import CANDIDATE_FOLDERS, candidate_folder
from codespyglass.discovery import (
    IGNORED_DIRECTORIES,
    OWN_OUTPUT_DIRECTORIES,
    detect_language,
    is_conventional_ci_path,
    path_admitted,
)
from codespyglass.file_classification import (
    TEST_PARTS,
    TEST_PATH,
    classify_file,
    in_docs_spec_folder,
)
from codespyglass.file_classification import is_dockerfile_name as _is_dockerfile_name
from codespyglass.path_globs import matches_glob, matches_glob_subtree

CONTRACT_VERSION = "1.0"
Category = Literal["tests", "build", "vendored", "hidden"]
CATEGORIES: tuple[str, ...] = ("tests", "build", "vendored")
CATEGORY_LABELS: dict[str, str] = {
    "tests": "Test folders",
    "build": "Build output, caches, installed dependencies and tool metadata",
    "vendored": "Vendored and third-party code",
    "hidden": "Hidden folders",
}
PRECEDENCE = ("folder_choice", "category_flag", "saved", "default")
PrecedenceSource = Literal[
    "root", "default", "inherited", "folder_flag", "interactive", "category_flag", "saved"
]
# Purpose-built inputs that keep being read from unchecked folders.
KEPT_KIND_LABELS: dict[str, str] = {
    "dependency_manifest": "dependency manifests and lockfiles (dependency, licence and advisory checks)",
    "ci": "CI workflow configuration (CI and delivery checks)",
    "infrastructure": "infrastructure configuration (infrastructure checks)",
    "test_presence": "test files, only to record that tests exist (testing evidence)",
}
GIT_HISTORY_NOTE = (
    "Git history analysis (repository activity, contributors, delivery and the secret "
    "history scan) is not path-scoped by folder selection; it reads commits for the "
    "whole repository as before."
)
SECRET_REVIEW_NOTE = (
    "The secret and key review reads every folder, checked or not, because a credential "
    "in test or vendored code is still exposed."
)

# Bounds: the walk, the line counting and the results.json listing.
MAX_TREE_FOLDERS = 50_000
MAX_COLLAPSED_FILES = 10_000
MAX_LINE_FILE_BYTES = 8 * 1024 * 1024
MAX_LINE_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_LISTED_ENTRIES = 20_000
MAX_LISTED_FOLDERS = 10_000
MAX_SAVED_BYTES = 1024 * 1024
MAX_SAVED_FOLDERS = 20_000

_VENDORED_NAMES = frozenset(
    {
        "vendor",
        "third_party",
        "third-party",
        "thirdparty",
        "3rdparty",
        "3rd_party",
        "external",
        "externals",
        "extern",
        "bower_components",
        "jspm_packages",
        "pods",
        "carthage",
    }
)
_VENDORED_PAIRS = frozenset({("wwwroot", "lib"), ("public", "lib"), ("public", "libs")})
_VENDORING_MARKERS = frozenset({"upstream", ".vendored-from", "readme.vendor", "vendor.json"})
# ``vendors`` also names hardware or platform vendor abstraction folders (for example
# ``ggml-cuda/vendors/{cuda,hip,musa}.h``), so it counts as vendored only when it or a
# folder directly inside it carries a third-party marker: a licence file or a package
# manifest of its own.
_PLURAL_VENDOR_NAME = "vendors"
_THIRD_PARTY_LICENCE = re.compile(
    r"^(?:licen[cs]e|copying)(?:[-_.](?:txt|md|rst|mit|apache|bsd|[\w-]+\.(?:txt|md)))?$",
    re.IGNORECASE,
)
_THIRD_PARTY_MANIFESTS = frozenset({"package.json", "bower.json", "composer.json"})
MAX_MARKER_SUBFOLDERS = 200
_TEST_FOLDER_EXTRA = re.compile(
    r"^(?:androidtest|testfixtures|integrationtests?|unittests?|testdata|cypress|playwright)$"
    r"|[._-](?:unit|integration|e2e|functional|acceptance)?tests?$",
    re.IGNORECASE,
)
_INFRASTRUCTURE_SUFFIXES = frozenset({".tf", ".tfvars", ".hcl", ".bicep"})
_INFRASTRUCTURE_NAMES = re.compile(
    r"^(?:docker-)?compose(?:\.[\w-]+)?\.ya?ml$|^chart\.(?:yaml|lock)$|^jenkinsfile",
    re.IGNORECASE,
)
_CI_NAMES = frozenset(
    {"azure-pipelines.yml", "azure-pipelines.yaml", "bitbucket-pipelines.yml", "cloudbuild.yaml"}
)


class FolderSelectionError(ValueError):
    """A folder choice or a saved folder selection is not usable."""


@dataclass(frozen=True)
class FolderRule:
    category: Category
    reason: str
    family: str | None = None


def is_test_folder_name(name: str) -> bool:
    """A folder named like a test folder, using the shared test-path classification."""
    return bool(
        TEST_PATH.search(name + "/")
        or name.casefold() in TEST_PARTS
        or _TEST_FOLDER_EXTRA.search(name)
    )


def folder_rule(
    relative_path: str,
    filenames: Iterable[str] = (),
    *,
    vendored_patterns: Sequence[str] = (),
    third_party_marker: str | None = None,
) -> FolderRule | None:
    """The default-uncheck rule a folder carries of its own, or ``None``.

    ``third_party_marker`` is the marker :func:`third_party_marker` found for a
    ``vendors`` folder; without one such a folder has no rule of its own.
    """
    parts = relative_path.split("/")
    name = parts[-1]
    candidate = candidate_folder(name)
    if candidate is not None and candidate.category != "vcs":
        category: Category = "vendored" if candidate.category == "vendored" else "build"
        note = f" {candidate.kept_inputs}" if candidate.kept_inputs else ""
        reason = candidate.reason.rstrip(".")
        return FolderRule(category, f"{reason} ({candidate.family}).{note}", None)
    if name in IGNORED_DIRECTORIES or name.endswith(".egg-info"):
        return FolderRule(
            "build", "Dependency, cache or build-output folder skipped by default.", None
        )
    lowered = name.casefold()
    if lowered in _VENDORED_NAMES:
        return FolderRule("vendored", "Conventional vendored or third-party folder name.")
    if lowered == _PLURAL_VENDOR_NAME and third_party_marker:
        return FolderRule(
            "vendored", f"Folder named {name} holding third-party code ({third_party_marker})."
        )
    if len(parts) == 2 and parts[0].casefold() == "deps":
        # Same heuristic as the file classification (source_origin.ROOT_DEPS_REASON):
        # only the subfolders of a top-level deps/ folder, never deps/ itself.
        return FolderRule(
            "vendored",
            "Subfolder of a top-level deps/ folder, a common vendored-dependency layout "
            "(folder-name heuristic).",
        )
    if len(parts) > 1 and (parts[-2].casefold(), lowered) in _VENDORED_PAIRS:
        return FolderRule("vendored", "Bundled front-end library folder.")
    if vendored_patterns and matches_glob_subtree(relative_path, vendored_patterns):
        return FolderRule("vendored", "Declared vendored with --vendored.")
    markers = sorted(
        filename
        for filename in filenames
        if filename.casefold() in _VENDORING_MARKERS or filename.casefold().endswith("-vendor.json")
    )
    if markers:
        return FolderRule("vendored", f"Carries vendoring metadata ({markers[0]}).")
    # A documentation spec folder (``doc/specs``) holds design documents, not tests.
    if is_test_folder_name(name) and not in_docs_spec_folder(relative_path + "/"):
        return FolderRule("tests", "Test folder (test naming convention).")
    if name.startswith("."):
        return FolderRule("hidden", "Hidden folder; analysed only with --include-hidden.")
    return None


def _is_third_party_marker(name: str) -> bool:
    return bool(_THIRD_PARTY_LICENCE.match(name)) or name.casefold() in _THIRD_PARTY_MANIFESTS


def third_party_marker(path: Path, filenames: Iterable[str] = ()) -> str | None:
    """A licence or package manifest in ``path`` or a folder directly inside it.

    Returns the marker's path relative to ``path`` (names only, never contents), or
    ``None``. At most ``MAX_MARKER_SUBFOLDERS`` subfolders are looked at; links and
    unreadable folders are skipped.
    """
    for name in sorted(filenames):
        if _is_third_party_marker(name):
            return name
    try:
        with os.scandir(path) as entries:
            folders = sorted(entry.name for entry in entries if entry.is_dir(follow_symlinks=False))
    except OSError:
        return None
    for folder in folders[:MAX_MARKER_SUBFOLDERS]:
        try:
            with os.scandir(path / folder) as entries:
                names = sorted(
                    entry.name for entry in entries if entry.is_file(follow_symlinks=False)
                )
        except OSError:
            continue
        for name in names:
            if _is_third_party_marker(name):
                return f"{folder}/{name}"
    return None


def purpose_kinds(relative_path: str) -> frozenset[str]:
    """Purpose-built inputs a file serves even when its folder is unchecked."""
    name = PurePosixPath(relative_path).name
    kinds: set[str] = set()
    if is_supported_manifest(Path(name)):
        kinds.add("dependency_manifest")
    if is_conventional_ci_path(relative_path) or name.casefold() in _CI_NAMES:
        kinds.add("ci")
    if (
        PurePosixPath(name).suffix.casefold() in _INFRASTRUCTURE_SUFFIXES
        or _is_dockerfile_name(name)
        or name.casefold().endswith(".dockerfile")
        or _INFRASTRUCTURE_NAMES.search(name)
    ):
        kinds.add("infrastructure")
    return frozenset(kinds)


def _clean_pattern(value: str, flag: str) -> str:
    text = str(value).replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    text = text.strip("/")
    if not text or text == ".":
        raise FolderSelectionError(f"{flag} needs a folder path relative to the scan root")
    if re.match(r"^[A-Za-z]:", text) or str(value).startswith(("/", "\\")):
        raise FolderSelectionError(f"{flag} must be relative to the scan root: {value}")
    if ".." in text.split("/"):
        raise FolderSelectionError(f"{flag} must not contain '..': {value}")
    return text


def _clean_path(value: str) -> str | None:
    try:
        return _clean_pattern(value, "folder")
    except FolderSelectionError:
        return None


@dataclass(frozen=True)
class FolderChoices:
    """Everything a user said about folders, before it is applied to a tree.

    ``include_folders``/``exclude_folders`` are ``--include-folder``/``--exclude-folder``
    patterns with ``--exclude`` syntax: a name without ``/`` matches that folder name at
    any depth, a path with ``/`` is anchored to the scan root. ``interactive`` holds
    exact folder paths toggled in the guided tree (same precedence as folder flags),
    ``saved`` the remembered exact choices for this scan root.
    """

    include_folders: tuple[str, ...] = ()
    exclude_folders: tuple[str, ...] = ()
    include_categories: tuple[str, ...] = ()
    exclude_categories: tuple[str, ...] = ()
    interactive: tuple[tuple[str, bool], ...] = ()
    saved: tuple[tuple[str, bool], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "include_folders",
            tuple(
                dict.fromkeys(_clean_pattern(p, "--include-folder") for p in self.include_folders)
            ),
        )
        object.__setattr__(
            self,
            "exclude_folders",
            tuple(
                dict.fromkeys(_clean_pattern(p, "--exclude-folder") for p in self.exclude_folders)
            ),
        )
        for name in (*self.include_categories, *self.exclude_categories):
            if name not in CATEGORIES:
                raise FolderSelectionError(f"unknown folder category: {name}")
        both = set(self.include_categories) & set(self.exclude_categories)
        if both:
            raise FolderSelectionError(
                "a folder category cannot be both included and excluded: " + ", ".join(sorted(both))
            )
        for name in ("interactive", "saved"):
            cleaned = {}
            for path, checked in getattr(self, name):
                normalized = _clean_path(path)
                if normalized is not None and isinstance(checked, bool):
                    cleaned[normalized] = checked
            object.__setattr__(self, name, tuple(cleaned.items()))

    @property
    def empty(self) -> bool:
        return not (
            self.include_folders
            or self.exclude_folders
            or self.include_categories
            or self.exclude_categories
            or self.interactive
            or self.saved
        )

    def category_flag(self, category: str) -> bool | None:
        if category in self.include_categories:
            return True
        if category in self.exclude_categories:
            return False
        return None

    def rerooted(self, prefix: str) -> FolderChoices:
        """The same choices for a child scan rooted at ``prefix`` (a nested project)."""
        prefix = prefix.strip("/")
        if prefix in {"", "."}:
            return self

        def patterns(values: tuple[str, ...]) -> tuple[str, ...]:
            kept: list[str] = []
            for pattern in values:
                if "/" not in pattern or pattern.startswith("**/"):
                    kept.append(pattern)
                elif pattern.startswith(prefix + "/"):
                    kept.append(pattern[len(prefix) + 1 :])
            return tuple(kept)

        def exact(values: tuple[tuple[str, bool], ...]) -> tuple[tuple[str, bool], ...]:
            return tuple(
                (path[len(prefix) + 1 :], checked)
                for path, checked in values
                if path.startswith(prefix + "/")
            )

        return replace(
            self,
            include_folders=patterns(self.include_folders),
            exclude_folders=patterns(self.exclude_folders),
            interactive=exact(self.interactive),
            saved=exact(self.saved),
        )


def _pattern_matches_folder(pattern: str, relative_path: str) -> bool:
    if "/" not in pattern:
        return fnmatchcase(relative_path.rsplit("/", 1)[-1], pattern)
    return matches_glob(relative_path, pattern)


@dataclass
class FolderNode:
    path: str
    parent: str | None
    name: str
    depth: int
    rule: FolderRule | None = None
    collapsed: bool = False
    files_capped: bool = False
    files: int = 0
    lines: int = 0
    lines_complete: bool = True
    source_files: int = 0
    kept: Counter[str] = field(default_factory=Counter)
    children: list[str] = field(default_factory=list)
    # Subtree totals, filled after the walk.
    total_files: int = 0
    total_lines: int = 0
    total_lines_complete: bool = True
    total_source_files: int = 0


@dataclass(frozen=True)
class FileRecord:
    path: str
    parent: str
    lines: int | None
    listed: bool
    kinds: frozenset[str]


@dataclass
class FolderTree:
    folders: dict[str, FolderNode]
    files: list[FileRecord]
    truncated: bool = False
    line_budget_exhausted: bool = False
    symlinks_skipped: int = 0
    user_excluded_folders: int = 0


def _is_link(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        junction = getattr(os.path, "isjunction", None)
        return bool(junction and junction(path))
    except OSError:
        return True


def _count_lines(path: Path, size: int) -> int:
    with path.open("rb") as stream:
        data = stream.read(size + 1)
    if b"\x00" in data[:8192]:
        return 0
    return sum(1 for line in data.decode("utf-8", errors="replace").splitlines() if line.strip())


def _count_collapsed(path: Path) -> tuple[int, bool]:
    count = 0
    for _current, directories, filenames in os.walk(path, topdown=True, followlinks=False):
        directories[:] = [name for name in directories if not _is_link(Path(_current) / name)]
        count += len(filenames)
        if count >= MAX_COLLAPSED_FILES:
            return MAX_COLLAPSED_FILES, True
    return count, False


def _expand_candidate(relative_path: str, choices: FolderChoices) -> bool:
    included = (*choices.include_folders,)
    if any(_pattern_matches_folder(pattern, relative_path) for pattern in included):
        return True
    return any(
        checked and (path == relative_path or path.startswith(relative_path + "/"))
        for path, checked in (*choices.interactive, *choices.saved)
    )


def walk_folders(
    root: Path,
    choices: FolderChoices | None = None,
    *,
    excludes: tuple[str, ...] = (),
    include_hidden: bool = False,
    exclude_paths: tuple[Path, ...] = (),
    vendored: Sequence[str] = (),
    max_folders: int = MAX_TREE_FOLDERS,
    line_budget: int = MAX_LINE_TOTAL_BYTES,
) -> FolderTree:
    """Walk the scan root once: folders, their default rules, file and line counts.

    Symbolic links and junctions are never followed and each real folder is visited
    once, so links and loops cannot repeat or escape the tree. Folders on the #119
    list that stay unchecked are not descended for line counts: their files are
    counted up to ``MAX_COLLAPSED_FILES`` and their contents are not listed.
    """
    choices = choices or FolderChoices()
    root = root.resolve(strict=True)
    excluded_relative: list[str] = []
    for excluded in exclude_paths:
        try:
            excluded_relative.append(excluded.resolve(strict=False).relative_to(root).as_posix())
        except ValueError:
            continue
    patterns = tuple(pattern for pattern in excludes if pattern)
    tree = FolderTree(folders={".": FolderNode(".", None, root.name or ".", 0)}, files=[])
    seen: set[tuple[int, int]] = set()
    budget = line_budget

    def outside(relative: str) -> bool:
        return any(
            relative == item or relative.startswith(item + "/") for item in excluded_relative
        )

    for current, directories, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        relative = current_path.relative_to(root).as_posix()
        node = tree.folders.get(relative)
        if node is None:
            directories[:] = []
            continue
        try:
            info = current_path.stat()
        except OSError:
            directories[:] = []
            continue
        identity = (info.st_dev, info.st_ino)
        if identity in seen:
            directories[:] = []
            continue
        seen.add(identity)
        if relative != ".":
            marker = (
                third_party_marker(current_path, filenames)
                if current_path.name.casefold() == _PLURAL_VENDOR_NAME
                else None
            )
            node.rule = folder_rule(
                relative, filenames, vendored_patterns=vendored, third_party_marker=marker
            )
        kept_directories: list[str] = []
        for name in sorted(directories):
            child = name if relative == "." else f"{relative}/{name}"
            if name in {".git", ".hg", ".svn"} or name in OWN_OUTPUT_DIRECTORIES or outside(child):
                continue
            if _is_link(current_path / name):
                tree.symlinks_skipped += 1
                continue
            if any(matches_glob(child, pattern) for pattern in patterns):
                tree.user_excluded_folders += 1
                continue
            if len(tree.folders) >= max_folders:
                tree.truncated = True
                continue
            child_node = FolderNode(child, relative, name, node.depth + 1)
            tree.folders[child] = child_node
            node.children.append(child)
            candidate = candidate_folder(name)
            collapse = (
                (candidate is not None and candidate.kept_inputs is None)
                or name in IGNORED_DIRECTORIES
                or name.endswith(".egg-info")
            ) and not _expand_candidate(child, choices)
            if collapse:
                # Installed dependencies, caches and build output: counted, not read or listed.
                child_node.rule = folder_rule(child, (), vendored_patterns=vendored)
                child_node.collapsed = True
                child_node.files, child_node.files_capped = _count_collapsed(current_path / name)
                continue
            kept_directories.append(name)
        directories[:] = kept_directories
        for filename in sorted(filenames):
            path = current_path / filename
            file_relative = filename if relative == "." else f"{relative}/{filename}"
            if outside(file_relative) or any(
                matches_glob(file_relative, pattern) for pattern in patterns
            ):
                continue
            if _is_link(path):
                tree.symlinks_skipped += 1
                continue
            try:
                metadata = path.stat()
            except OSError:
                continue
            if not stat.S_ISREG(metadata.st_mode):
                continue
            lines: int | None = None
            if metadata.st_size <= MAX_LINE_FILE_BYTES and metadata.st_size <= budget:
                try:
                    lines = _count_lines(path, metadata.st_size)
                    budget -= metadata.st_size
                except OSError:
                    lines = None
            elif metadata.st_size > budget:
                tree.line_budget_exhausted = True
            node.files += 1
            if lines is None:
                node.lines_complete = False
            else:
                node.lines += lines
            kinds = purpose_kinds(file_relative)
            probe = FileInventory(file_relative, detect_language(filename), 0, 0, 0, 0)
            if classify_file(probe).category == "source_code":
                node.source_files += 1
            listed = path_admitted(
                file_relative,
                excludes=patterns,
                include_hidden=include_hidden,
                excluded_relative=tuple(excluded_relative),
                skip_ignored_directories=False,
            )
            if listed:  # only files discovery admits can reach a purpose-built check
                for kind in kinds:
                    node.kept[kind] += 1
            tree.files.append(FileRecord(file_relative, relative, lines, listed, kinds))
    for node in sorted(tree.folders.values(), key=lambda item: -item.depth):
        node.total_files += node.files
        node.total_lines += node.lines
        node.total_source_files += node.source_files
        node.total_lines_complete = node.total_lines_complete and node.lines_complete
        if node.parent is not None:
            parent = tree.folders[node.parent]
            parent.total_files += node.total_files
            parent.total_lines += node.total_lines
            parent.total_source_files += node.total_source_files
            parent.total_lines_complete = parent.total_lines_complete and node.total_lines_complete
    return tree


@dataclass(frozen=True)
class FolderState:
    path: str
    checked: bool
    default_checked: bool
    category: str | None
    reason: str | None
    decision: PrecedenceSource
    unchecked_root: str | None  # the folder whose rule (or choice) unchecked this one
    base_rules: bool  # unchecked only as a hidden folder: discovery's own rules apply
    default_root: str | None = None  # the same, for the default state
    default_base: bool = False

    @property
    def user_changed(self) -> bool:
        return self.checked != self.default_checked


class FolderSelection:
    """A walked tree with its resolved checked states, filters and serialised forms."""

    def __init__(
        self,
        tree: FolderTree,
        choices: FolderChoices,
        *,
        include_hidden: bool = False,
    ) -> None:
        self.tree = tree
        self.choices = choices
        self.include_hidden = include_hidden
        self.states: dict[str, FolderState] = {}
        self.unmatched_flags: list[str] = []
        self._kept: list[dict[str, Any]] | None = None
        self._resolve()

    # -- resolution -----------------------------------------------------------------

    def _explicit(self, node: FolderNode) -> tuple[bool, PrecedenceSource] | None:
        for path, checked in self.choices.interactive:
            if path == node.path:
                return checked, "interactive"
        excluded = any(
            _pattern_matches_folder(pattern, node.path) for pattern in self.choices.exclude_folders
        )
        if excluded:
            return False, "folder_flag"
        if any(
            _pattern_matches_folder(pattern, node.path) for pattern in self.choices.include_folders
        ):
            return True, "folder_flag"
        return None

    def _resolve(self) -> None:
        saved = dict(self.choices.saved)
        for node in self.tree.folders.values():  # parents are inserted before children
            if node.parent is None:
                self.states[node.path] = FolderState(
                    node.path, True, True, None, None, "root", None, False, None, False
                )
                continue
            parent = self.states[node.parent]
            rule = node.rule
            if rule is not None and rule.category == "hidden" and self.include_hidden:
                rule = None
            # Default state: an own rule unchecks; otherwise the parent's default is inherited.
            if rule is not None:
                default_checked = False
                reason: str | None = rule.reason
                default_root: str | None = node.path
                default_base = rule.category == "hidden"
            else:
                default_checked = parent.default_checked
                default_root = None if default_checked else parent.default_root
                reason = (
                    f"Inside {default_root}/, which is unchecked by default."
                    if default_root is not None
                    else None
                )
                default_base = False if default_checked else parent.default_base
            category = (
                rule.category
                if rule is not None
                else (None if parent.checked and parent.default_checked else parent.category)
            )
            # Effective state, by precedence.
            explicit = self._explicit(node)
            flag = self.choices.category_flag(rule.category) if rule is not None else None
            decision: PrecedenceSource
            if explicit is not None:
                checked, decision = explicit
            elif flag is not None and (flag is False or parent.checked):
                checked, decision = flag, "category_flag"
            elif node.path in saved:
                checked, decision = saved[node.path], "saved"
            elif rule is not None:
                checked, decision = False, "default"
            else:
                checked, decision = parent.checked, "inherited"
            if checked:
                unchecked_root, base_rules = None, False
            elif decision == "default":
                unchecked_root, base_rules = node.path, default_base
            elif decision == "inherited":
                unchecked_root, base_rules = parent.unchecked_root, parent.base_rules
            else:
                unchecked_root, base_rules = node.path, False
            self.states[node.path] = FolderState(
                node.path,
                checked,
                default_checked,
                category,
                reason,
                decision,
                unchecked_root,
                base_rules,
                default_root,
                default_base,
            )
        for pattern in (*self.choices.include_folders, *self.choices.exclude_folders):
            if not any(
                _pattern_matches_folder(pattern, path) for path in self.tree.folders if path != "."
            ):
                self.unmatched_flags.append(pattern)
        self.unmatched_flags.extend(
            path for path, _ in self.choices.interactive if path not in self.tree.folders
        )
        self._walk_through = {
            ancestor
            for path, state in self.states.items()
            if state.checked
            for ancestor in _ancestors(path)
            if not self.states[ancestor].checked
        }

    # -- queries --------------------------------------------------------------------

    def state_for(self, relative_folder: str) -> FolderState:
        """The state of a folder, or of its nearest listed ancestor."""
        current = relative_folder.strip("/") or "."
        while current not in self.states:
            current = current.rsplit("/", 1)[0] if "/" in current else "."
        return self.states[current]

    def file_checked(self, relative_file: str) -> bool:
        """Whether a file counts for code metrics (its folder is checked)."""
        parent = relative_file.rsplit("/", 1)[0] if "/" in relative_file else "."
        state = self.state_for(parent)
        return state.checked or state.base_rules

    def metric_file(self, relative_file: str) -> bool:
        """Whether an inventoried file belongs to the code-metric inventory.

        Files in checked folders do; so does conventional CI configuration anywhere,
        which the inventory has always admitted by convention and CI checks need.
        """
        return self.file_checked(relative_file) or is_conventional_ci_path(relative_file)

    def vendored_by_default(self, relative_file: str) -> bool:
        """Whether a file is out of the code metrics only because its tree is vendored.

        True when the folder that unchecks it is a vendored folder left at its default.
        A test or build folder inside the tree, or a folder the user unchecked, is not.
        """
        if self.metric_file(relative_file):
            return False
        parent = relative_file.rsplit("/", 1)[0] if "/" in relative_file else "."
        root = self.states.get(self.state_for(parent).unchecked_root or "")
        if root is None or root.category != "vendored" or root.decision != "default":
            return False
        # A folder above the tree that the user (or a remembered choice) unchecked wins too.
        if any(
            not (state := self.states[ancestor]).checked
            and state.decision not in {"default", "inherited"}
            for ancestor in _ancestors(root.path)
            if ancestor in self.states
        ):
            return False
        # A collapsed tree lists no inner folders, so judge those below the root here.
        parts = parent.split("/")
        for depth in range(len(root.path.split("/")) + 1, len(parts) + 1):
            rule = folder_rule("/".join(parts[:depth]))
            if (
                rule is not None
                and rule.category != "vendored"
                and not (rule.category == "hidden" and self.include_hidden)
            ):
                return False
        return True

    def checked_folders(self) -> list[str]:
        return [path for path, state in self.states.items() if state.checked and path != "."]

    def unchecked_roots(self) -> list[FolderState]:
        """Top-most unchecked folders (their subtrees are unchecked with them)."""
        roots = []
        for path, state in self.states.items():
            if path == "." or state.checked:
                continue
            parent = self.tree.folders[path].parent or "."
            if self.states[parent].checked:
                roots.append(state)
        return roots

    def changed_choices(self) -> dict[str, bool]:
        """Exact folder choices that differ from the defaults, for remembering."""
        return {
            path: state.checked
            for path, state in self.states.items()
            if path != "." and state.user_changed and state.decision != "inherited"
        }

    def filter(
        self, mode: Literal["admit", "strict", "purpose_built", "test_presence"]
    ) -> SelectionFilter:
        return SelectionFilter(self, mode)

    # -- summaries ------------------------------------------------------------------

    def _removed(self, states: Iterable[FolderState]) -> dict[str, Any]:
        folders = files = lines = collapsed = 0
        complete = True
        for state in states:
            node = self.tree.folders[state.path]
            folders += 1
            files += node.total_files
            lines += node.total_lines
            complete = complete and node.total_lines_complete
            collapsed += sum(
                1
                for path in (state.path, *self._subtree(state.path))
                if self.tree.folders[path].collapsed
            )
        return {
            "folders": folders,
            "files": files,
            "lines": lines,
            "lines_complete": complete,
            "folders_not_line_counted": collapsed,
        }

    def _subtree(self, path: str) -> list[str]:
        found: list[str] = []
        pending = list(self.tree.folders[path].children)
        while pending:
            current = pending.pop()
            found.append(current)
            pending.extend(self.tree.folders[current].children)
        return found

    def summary(self) -> dict[str, Any]:
        # Hidden folders count as left out; conventional CI files in them still reach CI checks.
        roots = self.unchecked_roots()
        by_category: dict[str, list[FolderState]] = {}
        for state in roots:
            by_category.setdefault(state.category or "user", []).append(state)
        hidden = [state for state in self.unchecked_roots() if state.base_rules]
        default_roots = [
            state
            for path, state in self.states.items()
            if path != "." and not state.default_checked and state.default_root == path
        ]
        return {
            "folders_total": len(self.states) - 1,
            "folders_checked": sum(1 for p, s in self.states.items() if p != "." and s.checked),
            "folders_unchecked": sum(
                1 for p, s in self.states.items() if p != "." and not s.checked
            ),
            "folders_unchecked_by_default": sum(
                1 for p, s in self.states.items() if p != "." and not s.default_checked
            ),
            "folders_changed_by_user": sum(
                1 for p, s in self.states.items() if p != "." and s.user_changed
            ),
            "removed": self._removed(roots),
            "removed_by_category": {
                category: self._removed(states) for category, states in sorted(by_category.items())
            },
            "removed_by_default": self._removed(default_roots),
            "hidden_folders_left_to_discovery": len(hidden),
        }

    def kept_inputs(self) -> list[dict[str, Any]]:
        """Unchecked folders that purpose-built checks still read, with counts by kind."""
        if self._kept is not None:
            return self._kept
        rows: list[dict[str, Any]] = []
        for state in self.unchecked_roots():
            node = self.tree.folders[state.path]
            kinds: Counter[str] = Counter()
            for path in (state.path, *self._subtree(state.path)):
                kinds.update(self.tree.folders[path].kept)
            if state.category == "tests" and not state.base_rules and node.total_files:
                kinds["test_presence"] = node.total_files
            if kinds:
                rows.append(
                    {
                        "path": state.path,
                        "category": state.category,
                        "files_by_kind": dict(sorted(kinds.items())),
                        "reason": "; ".join(KEPT_KIND_LABELS[kind] for kind in sorted(kinds)),
                    }
                )
        self._kept = rows
        return rows

    def status_message(self) -> str:
        summary = self.summary()
        removed = summary["removed"]
        parts = [
            (
                f"{summary['folders_checked']:,} of {summary['folders_total']:,} folder(s) "
                "checked for code metrics;"
            ),
            (
                f"{removed['folders']:,} unchecked folder(s) remove {removed['files']:,} "
                f"file(s) and {_lines_text(removed)}."
            ),
        ]
        by_category = summary["removed_by_category"]
        if by_category:
            parts.append(
                "By reason: "
                + ", ".join(
                    f"{category} {row['folders']:,} folder(s)/{row['files']:,} file(s)"
                    for category, row in by_category.items()
                )
                + "."
            )
        kept = self.kept_inputs()
        if kept:
            parts.append(
                f"{len(kept):,} unchecked folder(s) still read for purpose-built checks "
                "(dependency manifests, CI, infrastructure or test presence)."
            )
        if self.unmatched_flags:
            parts.append(
                f"{len(self.unmatched_flags):,} folder choice(s) matched no folder: "
                + ", ".join(self.unmatched_flags[:5])
                + "."
            )
        parts.append(GIT_HISTORY_NOTE)
        return " ".join(parts)

    # -- results.json ---------------------------------------------------------------

    def to_results(
        self,
        *,
        max_entries: int = MAX_LISTED_ENTRIES,
        max_folders: int = MAX_LISTED_FOLDERS,
    ) -> dict[str, Any]:
        folders = list(self.states)
        listed_files = [record for record in self.tree.files if record.listed]
        folder_total = len(folders)
        files_dropped = folder_total + len(listed_files) > max_entries
        folders_dropped = folder_total > max_folders
        if folders_dropped:
            # Keep the shallowest folders, every unchecked root and its ancestors.
            essential = {"."}
            for state in self.unchecked_roots():
                essential.update({state.path, *_ancestors(state.path)})
            ordered = sorted(
                folders,
                key=lambda path: (path not in essential, self.tree.folders[path].depth, path),
            )
            keep = set(ordered[:max_folders])
            # A kept folder's ancestors are kept so the tree stays connected.
            for path in list(keep):
                keep.update(_ancestors(path))
            folders = [path for path in folders if path in keep]
        entries: list[dict[str, Any]] = []
        for path in folders:
            node = self.tree.folders[path]
            state = self.states[path]
            entries.append(
                {
                    "path": path,
                    "type": "folder",
                    "parent": node.parent,
                    "checked": state.checked,
                    "default_checked": state.default_checked,
                    "category": state.category
                    if not state.checked or not state.default_checked
                    else None,
                    "reason": state.reason,
                    "user_changed": state.user_changed,
                    "decision": state.decision,
                    "file_count": node.total_files,
                    "line_count": node.total_lines,
                    "line_count_complete": node.total_lines_complete,
                    "direct_file_count": node.files,
                    "contents_listed": not node.collapsed,
                    "file_count_capped": node.files_capped,
                }
            )
        if not files_dropped:
            for record in listed_files:
                state = self.state_for(record.parent)
                entries.append(
                    {
                        "path": record.path,
                        "type": "file",
                        "parent": record.parent,
                        "checked": self.file_checked(record.path),
                        "default_checked": state.default_checked or state.base_rules,
                        "line_count": record.lines,
                    }
                )
        notes = []
        if files_dropped:
            notes.append(
                f"File rows were left out because the tree has more than {max_entries:,} "
                "entries; each folder row still carries its file and line counts."
            )
        if folders_dropped:
            notes.append(
                f"Only {len(folders):,} of {folder_total:,} folders are listed (the shallowest, "
                "every unchecked folder and their parents); deeper checked folders follow their "
                "parent."
            )
        if self.tree.truncated:
            notes.append(
                f"The folder walk stopped after {MAX_TREE_FOLDERS:,} folders; deeper folders "
                "follow their nearest listed parent."
            )
        if self.tree.line_budget_exhausted:
            notes.append("Line counting stopped at its read budget; some line counts are partial.")
        if any(node.collapsed for node in self.tree.folders.values()):
            notes.append(
                "Contents of unchecked dependency, cache and build-output folders are counted "
                "but not listed (contents_listed: false)."
            )
        return {
            "version": CONTRACT_VERSION,
            "status": "partial" if self.tree.truncated else "completed",
            "precedence": list(PRECEDENCE),
            "categories": {key: CATEGORY_LABELS[key] for key in (*CATEGORIES, "hidden")},
            "choices": {
                "include_folders": list(self.choices.include_folders),
                "exclude_folders": list(self.choices.exclude_folders),
                "include_categories": list(self.choices.include_categories),
                "exclude_categories": list(self.choices.exclude_categories),
                "interactive_folders": len(self.choices.interactive),
                "saved_folders": len(self.choices.saved),
                "unmatched": list(self.unmatched_flags),
            },
            "summary": self.summary(),
            "kept_inputs": self.kept_inputs(),
            "notes": {"git_history": GIT_HISTORY_NOTE, "secret_review": SECRET_REVIEW_NOTE},
            "listing": {
                "complete": not (files_dropped or folders_dropped or self.tree.truncated),
                "compacted": files_dropped or folders_dropped,
                "folders_total": folder_total,
                "folders_listed": len(folders),
                "files_total": len(listed_files),
                "files_listed": 0 if files_dropped else len(listed_files),
                "max_entries": max_entries,
                "symlinks_skipped": self.tree.symlinks_skipped,
                "user_excluded_folders": self.tree.user_excluded_folders,
                "notes": notes,
            },
            "entries": entries,
        }


def _ancestors(path: str) -> list[str]:
    if path == ".":
        return []
    parts = path.split("/")
    return [".", *("/".join(parts[:index]) for index in range(1, len(parts)))]


class SelectionFilter:
    """The ``discovery.FolderFilter`` for one analyzer family.

    ``admit``: nothing is dropped; checked folders that a default rule would skip are
    walked (the full inventory, which the secret review reads). ``strict``: only checked
    folders (code metrics). ``purpose_built``: checked folders plus dependency manifests,
    CI and infrastructure files from unchecked ones. ``test_presence``: ``strict`` plus
    unchecked test folders, so the testing evidence still sees that tests exist.
    """

    def __init__(
        self,
        selection: FolderSelection,
        mode: Literal["admit", "strict", "purpose_built", "test_presence"],
    ) -> None:
        self.selection = selection
        self.mode = mode

    def _opened(self, state: FolderState) -> bool:
        return self.mode == "test_presence" and state.category == "tests" and not state.checked

    def directory(self, relative_path: str) -> bool | None:
        states = self.selection.states
        if relative_path in states:
            state = states[relative_path]
            if state.checked or relative_path in self.selection._walk_through:
                return True
            if self.mode in {"admit", "purpose_built"} or state.base_rules or self._opened(state):
                return None
            return False
        state = self.selection.state_for(relative_path)
        if state.checked or state.base_rules or self.mode in {"admit", "purpose_built"}:
            return None
        if self._opened(state):
            return None
        return False

    def file(self, relative_path: str) -> bool:
        if self.mode == "admit" or self.selection.file_checked(relative_path):
            return True
        parent = relative_path.rsplit("/", 1)[0] if "/" in relative_path else "."
        state = self.selection.state_for(parent)
        if self._opened(state):
            return True
        return self.mode == "purpose_built" and bool(purpose_kinds(relative_path))


def build_folder_selection(
    root: Path,
    choices: FolderChoices | None = None,
    *,
    excludes: tuple[str, ...] = (),
    include_hidden: bool = False,
    exclude_paths: tuple[Path, ...] = (),
    vendored: Sequence[str] = (),
) -> FolderSelection:
    choices = choices or FolderChoices()
    tree = walk_folders(
        root,
        choices,
        excludes=excludes,
        include_hidden=include_hidden,
        exclude_paths=exclude_paths,
        vendored=vendored,
    )
    return FolderSelection(tree, choices, include_hidden=include_hidden)


# -- text rendering (--list-folders and the guided tree) -----------------------------


def _count_text(node: FolderNode) -> str:
    files = f"{node.total_files:,}{'+' if node.files_capped else ''} file(s)"
    if node.collapsed:
        return files
    lines = f"{node.total_lines:,}{'' if node.total_lines_complete else '+'} line(s)"
    return f"{files}, {lines}"


def tree_rows(
    selection: FolderSelection,
    expanded: set[str] | None = None,
    *,
    max_rows: int = 400,
    notes: Mapping[str, str] | None = None,
) -> tuple[list[tuple[str, str]], int]:
    """Visible (path, text) rows for a tree; children show only for expanded folders.

    ``expanded=None`` shows every folder except the contents of unchecked folders, which
    follow their parent. ``notes`` adds a remark to a folder's row (the guided flow's
    possible-upstream-copy suggestions). Returns the rows and how many folders were not
    shown.
    """
    rows: list[tuple[str, str]] = []
    hidden = 0

    def visit(path: str) -> None:
        nonlocal hidden
        node = selection.tree.folders[path]
        for child in node.children:
            child_node = selection.tree.folders[child]
            state = selection.states[child]
            show_children = (
                expanded is None and (state.checked or child in selection._walk_through)
            ) or (expanded is not None and child in expanded)
            if len(rows) >= max_rows or (
                expanded is None
                and child_node.collapsed
                and child_node.depth > 1
                and not state.checked
                and not state.user_changed
            ):
                # Nested cache and build-output folders are summarised, not listed.
                hidden += 1 + _descendants(selection, child)
                continue
            mark = "[x]" if state.checked else "[ ]"
            note = ""
            if not state.checked:
                note = (
                    f"  -- unchecked ({_decision_text(state)})"
                    if state.user_changed or state.reason is None
                    else f"  -- {state.reason}"
                )
            elif state.user_changed:
                note = f"  -- checked ({_decision_text(state)})"
            if notes and child in notes:
                note += f"  -- {notes[child]}"
            indent = "  " * (child_node.depth - 1)
            more = "" if show_children or not child_node.children else " (+)"
            rows.append(
                (child, f"{mark} {indent}{child_node.name}/{more}  {_count_text(child_node)}{note}")
            )
            if show_children:
                visit(child)

    visit(".")
    return rows, hidden


def _descendants(selection: FolderSelection, path: str) -> int:
    return sum(
        1 + _descendants(selection, child) for child in selection.tree.folders[path].children
    )


def _decision_text(state: FolderState) -> str:
    return {
        "folder_flag": "folder flag",
        "interactive": "your choice",
        "category_flag": "category flag",
        "saved": "remembered choice",
        "default": "default",
        "inherited": "follows its parent",
        "root": "scan root",
    }[state.decision]


def _lines_text(row: Mapping[str, Any]) -> str:
    text = f"{row['lines']:,}{'' if row['lines_complete'] else '+'} nonblank line(s)"
    if row.get("folders_not_line_counted"):
        text += (
            f" (lines not counted in {row['folders_not_line_counted']:,} dependency, cache or "
            "build-output folder(s))"
        )
    return text


def _grouped_roots(selection: FolderSelection) -> list[str]:
    """Unchecked folders; repeated cache/build names (``__pycache__``) are grouped."""
    groups: dict[tuple[str, str], list[str]] = {}
    for state in selection.unchecked_roots():
        node = selection.tree.folders[state.path]
        reason = (
            f"unchecked ({_decision_text(state)})"
            if state.user_changed or state.reason is None
            else state.reason
        )
        key = (node.name, reason) if node.collapsed else (state.path, reason)
        groups.setdefault(key, []).append(state.path)
    rows = []
    for (name, reason), paths in groups.items():
        if len(paths) == 1:
            rows.append(f"{paths[0]}/ -- {reason}")
        else:
            rows.append(f"{name}/ ({len(paths):,} folders, e.g. {paths[0]}/) -- {reason}")
    return rows


def summary_lines(selection: FolderSelection) -> list[str]:
    """Plain-words summary of what is unchecked, why, and what it removes."""
    summary = selection.summary()
    removed = summary["removed"]
    lines = [
        (
            f"{summary['folders_checked']:,} of {summary['folders_total']:,} folders are checked "
            "and analysed for code metrics (composition, complexity, quality, security rules, "
            "tests/docs metrics, dependency usage)."
        ),
    ]
    if removed["folders"]:
        lines.append(
            f"Unchecked: {removed['folders']:,} folder(s) holding {removed['files']:,} file(s) "
            f"and {_lines_text(removed)} are left out of those metrics:"
        )
        for category, row in summary["removed_by_category"].items():
            label = CATEGORY_LABELS.get(category, "Unchecked by your choice")
            lines.append(
                f"  - {label}: {row['folders']:,} folder(s), {row['files']:,} file(s), "
                f"{_lines_text(row)}"
            )
        for text in _grouped_roots(selection)[:30]:
            lines.append(f"      {text}")
        extra = len(_grouped_roots(selection)) - 30
        if extra > 0:
            lines.append(f"      ... and {extra:,} more unchecked folder group(s)")
    else:
        lines.append("No folders are left out of the code metrics.")
    kept = selection.kept_inputs()
    if kept:
        lines.append("Still read from unchecked folders for purpose-built checks:")
        for row in kept[:20]:
            lines.append(f"  - {row['path']}/: {row['reason']}")
    lines.append(SECRET_REVIEW_NOTE)
    lines.append(GIT_HISTORY_NOTE)
    if selection.unmatched_flags:
        lines.append(
            "Folder choices that matched no folder: " + ", ".join(selection.unmatched_flags)
        )
    return lines


def list_folders_text(selection: FolderSelection, root_label: str) -> str:
    """The ``codespyglass scan PATH --list-folders`` output."""
    rows, hidden = tree_rows(selection)
    lines = [
        f"Folder selection for {root_label} ([x] analysed for code metrics, [ ] left out)",
        f"[x] ./  {_count_text(selection.tree.folders['.'])}",
        *(text for _, text in rows),
    ]
    if hidden:
        lines.append(
            f"... {hidden:,} more folder(s) not shown (nested cache or build-output folders, or "
            "past the row limit); the scan's results.json lists the full tree."
        )
    if selection.tree.truncated:
        lines.append(
            f"The walk stopped after {MAX_TREE_FOLDERS:,} folders; deeper folders follow their parent."
        )
    lines.append("")
    lines.extend(summary_lines(selection))
    lines.append("")
    lines.append(
        "Change with --include-tests, --include-build, --include-vendored (or --exclude-*), "
        "and --include-folder PATH / --exclude-folder PATH (repeatable). Precedence: folder "
        "flags, then category flags, then remembered choices, then these defaults."
    )
    return "\n".join(lines) + "\n"


# -- remembered selection ------------------------------------------------------------


def folder_preferences_path(root: Path) -> Path:
    from codespyglass.project_preferences import project_preferences_path

    path = project_preferences_path(root)
    return path.with_name(path.stem + ".folders.json")


def load_folder_preferences(root: Path) -> tuple[tuple[str, bool], ...]:
    """Remembered exact folder choices for this scan root (empty when none)."""
    path = folder_preferences_path(root)
    if path.is_symlink():
        raise FolderSelectionError("saved folder selection must not be a symbolic link")
    try:
        descriptor = os.open(
            path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
    except FileNotFoundError:
        return ()
    except OSError as exc:
        raise FolderSelectionError("saved folder selection could not be opened") from exc
    try:
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_SAVED_BYTES:
                raise FolderSelectionError("saved folder selection is not a small regular file")
            content = stream.read(MAX_SAVED_BYTES + 1)
        value = json.loads(content.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise FolderSelectionError("saved folder selection contains invalid JSON") from exc
    if (
        not isinstance(value, dict)
        or set(value) != {"schema_version", "folders"}
        or value.get("schema_version") != "1.0"
        or not isinstance(value.get("folders"), dict)
        or len(value["folders"]) > MAX_SAVED_FOLDERS
        or not all(
            isinstance(key, str) and isinstance(item, bool)
            for key, item in value["folders"].items()
        )
    ):
        raise FolderSelectionError("saved folder selection has an unsupported format")
    cleaned = []
    for key, item in value["folders"].items():
        normalized = _clean_path(key)
        if normalized is not None:
            cleaned.append((normalized, item))
    return tuple(cleaned)


def save_folder_preferences(root: Path, choices: Mapping[str, bool]) -> Path:
    """Remember exact folder choices for this scan root, outside the scanned project."""
    path = folder_preferences_path(root)
    if path.is_symlink():
        raise FolderSelectionError("saved folder selection must not be a symbolic link")
    folders = {}
    for key, item in sorted(choices.items()):
        normalized = _clean_path(key)
        if normalized is not None and isinstance(item, bool):
            folders[normalized] = item
    if len(folders) > MAX_SAVED_FOLDERS:
        raise FolderSelectionError("too many folder choices to remember")
    content = json.dumps({"schema_version": "1.0", "folders": folders}, indent=2) + "\n"
    if len(content.encode("utf-8")) > MAX_SAVED_BYTES:
        raise FolderSelectionError("folder selection is too large to remember")
    temporary: str | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.parent.is_symlink():
            raise FolderSelectionError("project preference directories must not be symbolic links")
        descriptor, temporary = tempfile.mkstemp(prefix=".folders-", dir=path.parent)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    except OSError as exc:
        raise FolderSelectionError("folder selection could not be saved") from exc
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)
    return path


def candidate_table() -> list[dict[str, str | None]]:
    """The #119 candidate rows, for documentation and the schema tests."""
    return [
        {
            "name": item.name,
            "kind": item.kind,
            "family": item.family,
            "category": item.category,
            "kept_inputs": item.kept_inputs,
        }
        for item in CANDIDATE_FOLDERS
    ]
