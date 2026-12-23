"""Conservative, auditable path rules for generated and third-party source.

These labels do not assert authorship. ``project`` means no reviewed artifact
rule matched. Raw measurements remain available for every parsed source file.
No source contents, filesystem access or package execution is used here.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Literal

from codespyglass.path_globs import matches_glob_subtree

SourceOrigin = Literal["project", "generated", "vendor", "unknown"]
_SCRIPT_SUFFIXES = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"}
_VENDOR_DIRECTORIES = {"node_modules", "vendor", "third_party", "third-party", "3rdparty"}
# Folders that serve prebuilt files; a ``*-bundle.js`` there is a shipped bundle.
_STATIC_ASSET_DIRECTORIES = {"static", "public", "wwwroot"}
# ``deps/`` is a common name for vendored upstream projects in C/C++ (Node.js,
# Redis), Erlang and Elixir, but also a plausible first-party folder name. It
# therefore counts only at the scan root and only for files inside a
# subdirectory of it (``deps/openssl/...``), the layout of one vendored project
# per folder. ``src/deps/...``, ``deps/build.py`` and ``deps.py`` stay project.
_ROOT_DEPS_DIRECTORY = "deps"
ROOT_DEPS_REASON = (
    "Subfolder of a top-level deps/ folder, a common layout for vendored upstream "
    "projects (path-name heuristic; contents not verified)."
)
_AUTHOR_DIRECTORIES = {"src", "source", "test", "tests", "spec", "specs"}
DECLARED_VENDORED_REASON = "Declared vendored path (--vendored)."
# Relative globs the user declared as vendored upstream copies, for the scan in progress.
_DECLARED_VENDORED: ContextVar[tuple[str, ...]] = ContextVar(
    "codespyglass_declared_vendored", default=()
)


@contextmanager
def declared_vendored_paths(patterns: Iterable[str]) -> Iterator[tuple[str, ...]]:
    """Treat paths matching ``patterns`` as vendored for the duration of one scan.

    Patterns use ``--exclude`` semantics, relative to the scan root, and a folder
    pattern covers its subtree. The previous declaration is restored on exit, so
    nested child scans can declare their own re-rooted patterns.
    """
    selected = tuple(dict.fromkeys(pattern for pattern in patterns if pattern))
    token = _DECLARED_VENDORED.set(selected)
    try:
        yield selected
    finally:
        _DECLARED_VENDORED.reset(token)


# Scan-relative paths of compiled or minified bundles found from the scan's own
# inventory measurements (see ``generated_bundle_paths``), for the scan in progress.
# The path set is the classifier cache key; the reasons say which rule matched.
_GENERATED_BUNDLES: ContextVar[frozenset[str]] = ContextVar(
    "codespyglass_generated_bundles", default=frozenset()
)
_GENERATED_BUNDLE_REASONS: ContextVar[Mapping[str, str]] = ContextVar(
    "codespyglass_generated_bundle_reasons", default=MappingProxyType({})
)
_BUNDLE_SUFFIXES = (".js", ".mjs", ".cjs", ".css")
# A sibling ``<file>.map`` also marks compiled TypeScript declaration output.
_MAPPED_SUFFIXES = (*_BUNDLE_SUFFIXES, ".ts")
MINIFIED_MIN_BYTES = 4096
MINIFIED_MIN_BYTES_PER_LINE = 250
SOURCE_MAP_SIBLING_REASON = (
    "Compiled bundle: a sibling source map (<file>.map) is in the repository."
)
MINIFIED_BUNDLE_REASON = (
    f"Minified bundle: at least {MINIFIED_MIN_BYTES:,} bytes averaging "
    f"{MINIFIED_MIN_BYTES_PER_LINE}+ bytes per line (measured size heuristic)."
)


def generated_bundle_paths(
    files: Iterable[tuple[str, int, int]],
) -> dict[str, str]:
    """Paths of compiled or minified script/style bundles, with the rule that matched.

    ``files`` holds ``(scan-relative path, bytes, total lines)`` from the inventory, so
    no file is re-read. A ``.js``/``.mjs``/``.cjs``/``.css`` (or ``.ts``) file counts
    when its sibling ``<file>.map`` is listed, or when a script/style file is at least
    ``MINIFIED_MIN_BYTES`` and averages ``MINIFIED_MIN_BYTES_PER_LINE`` bytes per line:
    hand-written code does not average lines that long.
    """
    rows = [(path.replace("\\", "/"), size, lines) for path, size, lines in files]
    listed = {path for path, _, _ in rows}
    found: dict[str, str] = {}
    for path, size, lines in rows:
        lowered = path.casefold()
        # The map must be named exactly ``<file>.map``: on a case-sensitive filesystem
        # ``App.js`` is not compiled because ``app.js.map`` exists.
        if lowered.endswith(_MAPPED_SUFFIXES) and f"{path}.map" in listed:
            found[path] = SOURCE_MAP_SIBLING_REASON
        elif (
            lowered.endswith(_BUNDLE_SUFFIXES)
            and size >= MINIFIED_MIN_BYTES
            and size / max(lines, 1) >= MINIFIED_MIN_BYTES_PER_LINE
        ):
            found[path] = MINIFIED_BUNDLE_REASON
    return found


@contextmanager
def generated_bundles_scope() -> Iterator[None]:
    """Start one scan with no detected bundles; restore the previous set on exit."""
    token = _GENERATED_BUNDLES.set(frozenset())
    reasons_token = _GENERATED_BUNDLE_REASONS.set(MappingProxyType({}))
    try:
        yield
    finally:
        _GENERATED_BUNDLE_REASONS.reset(reasons_token)
        _GENERATED_BUNDLES.reset(token)


def record_generated_bundles(bundles: Mapping[str, str]) -> None:
    """Treat ``bundles`` (path to rule reason) as generated for the rest of the scan."""
    reasons = {path.replace("\\", "/"): reason for path, reason in bundles.items()}
    _GENERATED_BUNDLE_REASONS.set(MappingProxyType(reasons))
    _GENERATED_BUNDLES.set(frozenset(reasons))


def generated_bundles() -> frozenset[str]:
    """The bundle paths recorded for the scan in progress (empty outside a scan)."""
    return _GENERATED_BUNDLES.get()


def declared_vendored_patterns() -> tuple[str, ...]:
    """The vendored globs declared for the scan in progress (empty outside a scan)."""
    return _DECLARED_VENDORED.get()


def is_declared_vendored(path: str | None) -> bool:
    """Whether a scan-relative path lies under a folder the user declared vendored."""
    patterns = _DECLARED_VENDORED.get()
    if not patterns or not path:
        return False
    return matches_glob_subtree(path.replace("\\", "/"), patterns)


def _dotnet_build_path(parts: tuple[str, ...]) -> bool:
    """Require build context or a known NuGet/MSBuild output name."""
    directories, filename = parts[:-1], parts[-1]
    for index, directory in enumerate(directories):
        if directory not in {"bin", "obj"}:
            continue
        tail = directories[index + 1 :]
        if any(
            re.fullmatch(r"net(?:standard|coreapp)?\d+(?:\.\d+)*(?:-[a-z0-9.]+)?", p) for p in tail
        ):
            return True
        if (
            tail
            and tail[0] in {"debug", "release"}
            and filename.endswith(
                (
                    ".dll",
                    ".pdb",
                    ".exe",
                    ".deps.json",
                    ".runtimeconfig.json",
                    ".cache",
                    ".assemblyinfo.cs",
                    ".assemblyattributes.cs",
                    ".g.cs",
                    ".filelistabsolute.txt",
                    ".generatedmsbuildeditorconfig.editorconfig",
                )
            )
        ):
            return True
        if directory == "obj" and (
            filename in {"project.assets.json", "project.nuget.cache"}
            or filename.endswith((".nuget.g.props", ".nuget.g.targets", ".nuget.dgspec.json"))
            or (".csproj." in filename and filename.endswith(".cache"))
        ):
            return True
    return False


def classify_source_origin(path: str) -> tuple[SourceOrigin, str | None]:
    """Return a label and fixed rule explanation from the path alone.

    ``assets``, ``lib`` and ``build`` alone are deliberately insufficient: these
    frequently contain maintained application source. Conventional generated and
    third-party rules win, then a bundle the scan recorded from its inventory
    (``record_generated_bundles``: a sibling source map, or minified line lengths);
    a path the user declared with ``--vendored`` is ``vendor`` only when none of
    them matched.
    """
    normalized = path.replace("\\", "/")
    if not normalized:
        return "project", None
    unavailable = "Path is outside the bounded relative-path classification rules."
    if len(normalized) > 4096:
        return "unknown", unavailable
    relative = PurePosixPath(normalized)
    if (
        not relative.parts
        or len(relative.parts) > 128
        or relative.is_absolute()
        or ".." in relative.parts
        or relative.parts[0].endswith(":")
    ):
        return "unknown", unavailable
    parts = tuple(part.lower() for part in relative.parts)
    directories = parts[:-1]
    filename = parts[-1]
    if any(part in _VENDOR_DIRECTORIES for part in directories) or any(
        directories[index : index + 2]
        in {("wwwroot", "lib"), ("public", "lib"), ("public", "libs")}
        for index in range(len(directories) - 1)
    ):
        return "vendor", "Conventional third-party dependency directory."
    if len(directories) >= 2 and directories[0] == _ROOT_DEPS_DIRECTORY:
        return "vendor", ROOT_DEPS_REASON
    if _dotnet_build_path(parts):
        return "generated", "Recognized .NET/NuGet/MSBuild output path or artifact name."
    if filename.endswith((".min.js", ".min.mjs", ".min.cjs")):
        return "generated", "Explicit minified JavaScript filename."
    if re.search(r"\.bundle\.(?:js|mjs|cjs)$", filename) or (
        re.search(r"-bundle\.(?:js|mjs|cjs)$", filename)
        and any(part in _STATIC_ASSET_DIRECTORIES for part in directories)
    ):
        return (
            "generated",
            "Conventional bundled JavaScript filename (*.bundle.js, or *-bundle.js in a static, public or wwwroot folder).",
        )
    if filename.endswith(
        (
            ".g.cs",
            ".g.i.cs",
            ".generated.cs",
            ".designer.cs",
            ".generated.js",
            ".pb.go",
            "_pb2.py",
            "_pb2_grpc.py",
        )
    ):
        return "generated", "Conventional generated-code filename."
    if relative.suffix.lower() in _SCRIPT_SUFFIXES:
        for index, directory in enumerate(directories):
            if directory in {"dist", "distreference", ".next", ".nuxt", ".output"} and not any(
                parent in _AUTHOR_DIRECTORIES for parent in directories[:index]
            ):
                return (
                    "generated",
                    "Script in a conventional compiled or reference-output directory.",
                )
        if any(
            directories[index : index + 3] == ("build", "static", "js")
            for index in range(len(directories) - 2)
        ):
            return "generated", "Script in a conventional web build output directory."
    bundles = _GENERATED_BUNDLES.get()
    if bundles and normalized in bundles:
        return "generated", _GENERATED_BUNDLE_REASONS.get().get(normalized, MINIFIED_BUNDLE_REASON)
    if is_declared_vendored(normalized):
        return "vendor", DECLARED_VENDORED_REASON
    return "project", None
