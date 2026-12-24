"""Conservative, auditable path rules for generated and third-party source.

These labels do not assert authorship. ``project`` means no reviewed artifact
rule matched. Raw measurements remain available for every parsed source file.
No source contents, filesystem access or package execution is used here.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import PurePosixPath
from typing import Literal

from codespyglass.path_globs import matches_glob_subtree

SourceOrigin = Literal["project", "generated", "vendor", "unknown"]
_SCRIPT_SUFFIXES = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"}
_VENDOR_DIRECTORIES = {
    "node_modules",
    "vendor",
    "third_party",
    "third-party",
    "thirdparty",
    "3rdparty",
}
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
# Directory names that codegen tools (Convex, Effect, Relay, GraphQL/OpenAPI clients)
# reserve for their output. A bare ``generated/`` stays project: hand-maintained code
# lives under that name too.
_GENERATED_DIRECTORIES = {"_generated", "__generated__"}
# ``<name>.gen.<ext>`` (TanStack Router's ``routeTree.gen.ts``, ``schema.gen.ts``,
# ``*.gen.go``), or a TypeScript declaration ``<name>.gen.d.ts``. Other double
# extensions (``client.gen.test.ts``) stay project.
_GEN_FILENAME = re.compile(r"[^.].*\.gen\.(?:d\.[cm]?ts|[a-z0-9]+)")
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
    """Return a label and fixed rule explanation, without guessing from code size.

    ``assets``, ``lib`` and ``build`` alone are deliberately insufficient: these
    frequently contain maintained application source. Conventional generated and
    third-party rules win; a path the user declared with ``--vendored`` is
    ``vendor`` only when none of them matched.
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
    if any(part in _GENERATED_DIRECTORIES for part in directories):
        return (
            "generated",
            "Conventional code-generator output directory (_generated/ or __generated__/).",
        )
    if _GEN_FILENAME.fullmatch(filename):
        return "generated", "Conventional generated-code filename (*.gen.<ext>)."
    if filename.startswith(("generated-", "generated_")) and len(filename) > len("generated-"):
        return "generated", "Filename starts with a generated- or generated_ prefix."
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
    if is_declared_vendored(normalized):
        return "vendor", DECLARED_VENDORED_REASON
    return "project", None
