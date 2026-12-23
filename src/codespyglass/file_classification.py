"""Descriptive file formats and exclusive purpose categories from inventory only.

Filename/path clues do not establish authorship, contents, parser support or
runtime use. This module never opens a target file or executes project code; the
only content clues it uses are inventory flags (binary, tokenizer table).
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import PurePosixPath
from typing import Any, Literal, Protocol, TypeVar

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.notebook import FILE_FORMAT as NOTEBOOK_FORMAT
from codespyglass.analyzers.notebook import NOTEBOOK_SUFFIX
from codespyglass.languages.source_origin import (
    DECLARED_VENDORED_REASON,
    classify_source_origin,
    declared_vendored_patterns,
    generated_bundles,
)
from codespyglass.orm_snapshots import ORM_SCHEMA_SNAPSHOT_BASIS, is_orm_schema_snapshot

_CONTAINER_BUILD_NAMES = ("dockerfile", "containerfile")
# A `Dockerfile.<variant>` whose variant (or its last dotted part) is one of these
# is a source, configuration or companion file, not a container build file.
_NOT_CONTAINER_BUILD_VARIANTS = frozenset(
    {
        "dockerignore",
        "containerignore",
        "js",
        "mjs",
        "cjs",
        "jsx",
        "ts",
        "mts",
        "cts",
        "tsx",
        "json",
        "jsonc",
        "json5",
        "yaml",
        "yml",
        "toml",
        "ini",
        "cfg",
        "conf",
        "xml",
        "md",
        "markdown",
        "rst",
        "txt",
        "html",
        "css",
        "py",
        "pyi",
        "sh",
        "bash",
        "ps1",
        "go",
        "rs",
        "java",
        "kt",
        "kts",
        "rb",
        "php",
        "cs",
        "c",
        "h",
        "cpp",
        "sql",
        "tf",
        "tpl",
        "lock",
        "log",
        "bak",
        "orig",
        "swp",
        "tmp",
        "snap",
        "map",
        "patch",
        "diff",
    }
)


def is_dockerfile_name(filename: str) -> bool:
    """Container build file names, matched case-insensitively.

    Matches ``Dockerfile``/``Containerfile``, ``Dockerfile.<variant>`` (``Dockerfile.dev``)
    unless the variant is a known source/config extension or an ignore file, and
    ``<name>.Dockerfile``/``<name>.Containerfile``. ``dockerfile-inputs.mjs`` and
    ``Dockerfile.d.mts`` are not Dockerfiles.
    """
    name = filename.lower()
    for base in _CONTAINER_BUILD_NAMES:
        if name == base or (name.endswith("." + base) and len(name) > len(base) + 1):
            return True
        if name.startswith(base + "."):
            variant = name[len(base) + 1 :]
            return bool(variant) and not (
                variant in _NOT_CONTAINER_BUILD_VARIANTS
                or variant.rsplit(".", 1)[-1] in _NOT_CONTAINER_BUILD_VARIANTS
            )
    return False


CLASSIFIER_ID = "codespyglass.file-classification"
CLASSIFIER_VERSION = "1.2"
CATEGORY_LABELS = {
    "source_code": "Source code",
    "configuration_data": "Configuration and data",
    "localization_data": "Localization catalogs",
    "dependency_metadata": "Dependency and project metadata",
    "documentation": "Documentation",
    "generated_build": "Generated and build artifacts",
    "third_party": "Third-party and vendored files",
    "test_fixture": "Test fixture data",
    "type_declarations": "Type declarations",
    "assets_binary": "Assets and binaries",
    "unknown": "Unrecognized files",
}
_SOURCE_FORMATS = {
    ".py": "Python",
    ".pyi": "Python",
    ".pyw": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".mts": "TypeScript",
    ".cts": "TypeScript",
    ".java": "Java",
    ".cs": "C#",
    ".go": "Go",
    ".php": "PHP",
    ".rb": "Ruby",
    ".c": "C",
    ".h": "C/C++",
    ".cc": "C++",
    ".hh": "C++",
    ".cpp": "C++",
    ".hpp": "C++",
    ".cxx": "C++",
    ".hxx": "C++",
    ".rs": "Rust",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".scala": "Scala",
    ".sc": "Scala",
    ".sh": "Shell script",
    ".bash": "Bash",
    ".zsh": "Zsh",
    ".fish": "Fish shell",
    ".ps1": "PowerShell",
    ".psm1": "PowerShell",
    ".bat": "Windows batch",
    ".cmd": "Windows batch",
    ".sql": "SQL",
    ".swift": "Swift",
    ".vb": "Visual Basic",
    ".fs": "F#",
    ".fsi": "F#",
    ".fsx": "F#",
    ".r": "R",
    ".jl": "Julia",
    ".lua": "Lua",
    ".pl": "Perl",
    ".pm": "Perl",
    ".dart": "Dart",
    ".groovy": "Groovy",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".erl": "Erlang",
    ".hrl": "Erlang",
    ".hs": "Haskell",
    ".lhs": "Haskell",
    ".clj": "Clojure",
    ".cljs": "ClojureScript",
    ".cljc": "Clojure",
    ".m": "MATLAB / Objective-C",
    ".mm": "Objective-C++",
    ".html": "HTML",
    ".htm": "HTML",
    ".xhtml": "HTML",
    ".css": "CSS",
    ".scss": "SCSS",
    ".sass": "Sass",
    ".less": "Less",
    ".vue": "Vue",
    ".svelte": "Svelte",
    ".astro": "Astro",
    ".razor": "Razor",
    ".cshtml": "Razor",
    ".vbhtml": "Razor",
    ".jsp": "JSP",
    ".jspx": "JSP",
    ".asp": "ASP",
    ".aspx": "ASP.NET markup",
    ".ascx": "ASP.NET markup",
    ".hbs": "Handlebars",
    ".handlebars": "Handlebars",
    ".twig": "Twig",
    ".jinja": "Jinja template",
    ".jinja2": "Jinja template",
    ".j2": "Jinja template",
    ".graphql": "GraphQL",
    ".gql": "GraphQL",
    ".proto": "Protocol Buffers",
    ".zig": "Zig",
    ".nim": "Nim",
    ".sol": "Solidity",
}


def source_format_languages() -> dict[str, str]:
    """Extension to language name for recognised source formats (a copy)."""
    return dict(_SOURCE_FORMATS)


_CONFIG_FORMATS = {
    ".json": "JSON",
    ".jsonc": "JSON with comments",
    ".json5": "JSON5",
    ".jsonl": "JSON Lines",
    ".ndjson": "JSON Lines",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".toml": "TOML",
    ".xml": "XML",
    ".csv": "CSV",
    ".tsv": "TSV",
    ".ini": "INI",
    ".cfg": "Configuration file",
    ".config": "Configuration file",
    ".conf": "Configuration file",
    ".properties": "Properties",
    ".resx": ".NET resource XML",
    ".resw": "Windows resource XML",
    ".xaml": "XAML",
    ".xsd": "XML Schema",
    ".wsdl": "WSDL",
    ".avsc": "Avro schema",
    ".tf": "Terraform",
    ".tfvars": "Terraform variables",
    ".hcl": "HCL",
    ".bicep": "Bicep",
    ".bicepparam": "Bicep parameters",
    ".env": "Environment configuration",
    ".lock": "Lock data",
    ".log": "Log text",
    ".pubxml": "MSBuild publish profile",
}
# Translation catalog formats, recognized wherever they sit.
_LOCALIZATION_FORMATS = {
    ".po": "Gettext catalog",
    ".pot": "Gettext template",
    ".xlf": "XLIFF",
    ".xliff": "XLIFF",
    ".arb": "Flutter ARB",
    ".strings": "Apple strings",
}
# Structured-data files in one of these folders are translation catalogs
# (``src/lib/i18n/locales/de-DE/translation.json``, ``config/locales/fr.yml``).
_LOCALIZATION_DIRS = frozenset(
    {"i18n", "l10n", "locale", "locales", "translation", "translations", "lang", "langs"}
)
_LOCALIZATION_DATA_SUFFIXES = frozenset(
    {".json", ".jsonc", ".json5", ".yaml", ".yml", ".toml", ".properties"}
)
_DOCUMENT_FORMATS = {
    ".md": "Markdown",
    ".markdown": "Markdown",
    ".mdx": "MDX",
    ".rst": "reStructuredText",
    ".adoc": "AsciiDoc",
    ".asciidoc": "AsciiDoc",
    ".txt": "Plain text",
    ".text": "Plain text",
    ".rtf": "RTF",
    ".tex": "LaTeX",
    ".org": "Org document",
}
_ASSET_FORMATS = {
    ".png": "PNG image",
    ".jpg": "JPEG image",
    ".jpeg": "JPEG image",
    ".gif": "GIF image",
    ".svg": "SVG image",
    ".webp": "WebP image",
    ".ico": "Icon",
    ".bmp": "Bitmap image",
    ".tif": "TIFF image",
    ".tiff": "TIFF image",
    ".avif": "AVIF image",
    ".woff": "WOFF font",
    ".woff2": "WOFF2 font",
    ".ttf": "TrueType font",
    ".otf": "OpenType font",
    ".eot": "Embedded font",
    ".pdf": "PDF",
    ".doc": "Word document",
    ".docx": "Word document",
    ".odt": "OpenDocument text",
    ".xls": "Excel workbook",
    ".xlsx": "Excel workbook",
    ".ods": "OpenDocument spreadsheet",
    ".ppt": "PowerPoint presentation",
    ".pptx": "PowerPoint presentation",
    ".zip": "ZIP archive",
    ".gz": "Gzip archive",
    ".tgz": "Tar/Gzip archive",
    ".tar": "Tar archive",
    ".7z": "7-Zip archive",
    ".rar": "RAR archive",
    ".jar": "Java archive",
    ".war": "Java web archive",
    ".nupkg": "NuGet package",
    ".snupkg": "NuGet symbol package",
    ".dll": ".NET/native library",
    ".exe": "Executable",
    ".pdb": "Debug symbols",
    ".so": "Shared library",
    ".dylib": "Shared library",
    ".a": "Static library",
    ".lib": "Static library",
    ".o": "Object file",
    ".obj": "Object file",
    ".bin": "Binary data",
    ".wasm": "WebAssembly",
    ".mp3": "MP3 audio",
    ".wav": "WAV audio",
    ".ogg": "Ogg audio",
    ".mp4": "MP4 video",
    ".webm": "WebM video",
    ".mov": "QuickTime video",
    ".sqlite": "SQLite database",
    ".sqlite3": "SQLite database",
    ".db": "Database file",
}
_PROJECT_FORMATS = {
    ".csproj": "MSBuild project",
    ".esproj": "Visual Studio JavaScript project",
    ".dcproj": "Visual Studio Docker Compose project",
    ".vbproj": "MSBuild project",
    ".fsproj": "MSBuild project",
    ".vcxproj": "MSBuild project",
    ".sqlproj": "MSBuild project",
    ".proj": "MSBuild project",
    ".props": "MSBuild properties",
    ".targets": "MSBuild targets",
    ".sln": "Visual Studio solution",
    ".slnx": "Visual Studio solution",
}
_USER_SETTINGS_SUFFIXES = tuple(
    suffix + ".user" for suffix in _PROJECT_FORMATS if suffix.endswith("proj")
) + (".pubxml.user",)
_DEPENDENCY_NAMES = {
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "pyproject.toml",
    "pipfile",
    "pipfile.lock",
    "poetry.lock",
    "uv.lock",
    "pdm.lock",
    "setup.py",
    "setup.cfg",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "gradle.lockfile",
    "libs.versions.toml",
    "composer.json",
    "composer.lock",
    "gemfile",
    "gemfile.lock",
    "cargo.toml",
    "cargo.lock",
    "go.mod",
    "go.sum",
    "packages.config",
    "packages.lock.json",
    "package.swift",
    "package.resolved",
    "pubspec.yaml",
    "pubspec.lock",
    "mix.exs",
    "mix.lock",
    "project.clj",
    "build.sbt",
    "directory.packages.props",
    "nuget.config",
    "vcpkg.json",
    "vcpkg-configuration.json",
    "conanfile.txt",
    "conanfile.py",
    "conan.lock",
}
# Machine-generated dependency lockfiles, matched by exact (case-folded) filename. They
# stay `dependency_metadata` so dependency, licence and advisory readers keep them, but
# they add no LOC: see `without_lockfile_loc`. `pnpm-lock.<name>.yaml` also matches.
DEPENDENCY_LOCKFILE_NAMES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
        "poetry.lock",
        "uv.lock",
        "pdm.lock",
        "pipfile.lock",
        "composer.lock",
        "gemfile.lock",
        "cargo.lock",
        "go.sum",
        "gradle.lockfile",
        "packages.lock.json",
        "package.resolved",
        "podfile.lock",
        "pubspec.lock",
        "mix.lock",
        "conan.lock",
    }
)
_PNPM_BRANCH_LOCK = re.compile(r"pnpm-lock\.[^./][^/]*\.yaml")
LOCKFILE_BASIS = (
    "Conventional dependency lockfile filename (generated by a package manager). Its "
    "nonblank lines are not counted as LOC; physical and blank line counts and bytes stay "
    "in the inventory, and dependency readers still parse it."
)


def is_dependency_lockfile(path: str) -> bool:
    """A machine-generated dependency lockfile, decided by exact filename only."""
    name = PurePosixPath(path.replace("\\", "/")).name.casefold()
    return name in DEPENDENCY_LOCKFILE_NAMES or _PNPM_BRANCH_LOCK.fullmatch(name) is not None


def without_lockfile_loc(item: FileInventory) -> FileInventory:
    """The inventory row with LOC 0 for a dependency lockfile, otherwise unchanged.

    Lockfiles are package-manager output, so like binaries they add no LOC to headline,
    category, language or project totals. The measured ``total_lines``, ``blank_lines``
    and ``bytes`` are kept.
    """
    if item.loc and is_dependency_lockfile(item.path):
        return replace(item, loc=0)
    return item


_NAMED_FORMATS = {
    ".editorconfig": "EditorConfig",
    "dockerfile": "Dockerfile",
    "containerfile": "Containerfile",
    "makefile": "Makefile",
    "gnumakefile": "Makefile",
    "justfile": "Justfile",
    "jenkinsfile": "Jenkins pipeline",
    "vagrantfile": "Vagrant configuration",
    "procfile": "Process configuration",
    "gemfile": "Ruby dependency manifest",
    "gemfile.lock": "Ruby dependency lock",
    "go.mod": "Go module manifest",
    "go.sum": "Go dependency checksums",
    "pipfile": "Python dependency manifest",
    "pipfile.lock": "Python dependency lock",
    "yarn.lock": "Yarn dependency lock",
    "cargo.lock": "Rust dependency lock",
    "composer.lock": "Composer dependency lock",
    "bun.lock": "Bun dependency lock",
    "bun.lockb": "Bun binary dependency lock",
    "package.swift": "Swift package manifest",
    "package.resolved": "Swift dependency lock",
}
_CONFIG_NAMES = {
    ".env",
    ".eslintrc",
    ".prettierrc",
    ".babelrc",
    ".stylelintrc",
    ".browserslistrc",
    ".gitignore",
    ".gitattributes",
    ".gitmodules",
    ".editorconfig",
    ".dockerignore",
    ".npmrc",
    ".npmignore",
    ".yarnrc",
    ".nvmrc",
    ".node-version",
    ".python-version",
    ".ruby-version",
    ".tool-versions",
    "dockerfile",
    "containerfile",
    "makefile",
    "gnumakefile",
    "justfile",
    "jenkinsfile",
    "vagrantfile",
    "procfile",
}
_DOCUMENT_NAMES = {
    "readme",
    "changelog",
    "changes",
    "authors",
    "contributors",
    "license",
    "licence",
    "copying",
    "notice",
    "patents",
    "contributing",
    "codeowners",
    "security",
}
TEST_SNAPSHOT_SUFFIXES = (".snap", ".snap.new", ".snapshot")
TEST_SNAPSHOT_REASON = (
    "Test snapshot: serialized expectations written by the test runner (a __snapshots__ "
    "folder or a .snap, .snap.new or .snapshot file)."
)
_GENERATED_DIRS = {
    "__pycache__",
    ".next",
    ".nuxt",
    ".output",
    ".parcel-cache",
    ".cache",
    "coverage",
    "htmlcov",
}


@dataclass(frozen=True)
class FileClassification:
    file_format: str
    category: str
    category_label: str
    basis: str

    @property
    def declared_vendored(self) -> bool:
        """Third-party only because the user declared the path with ``--vendored``."""
        return self.category == "third_party" and self.basis == DECLARED_VENDORED_REASON


TOKENIZER_TABLE_FORMAT = "Tokenizer vocabulary/merges table"
TOKENIZER_TABLE_BASIS = (
    "Known tokenizer filename (merges, vocab, tokenizer.json or bpe_simple_vocab) whose measured "
    "content is a token table: at least 1,000 nonblank lines, with at least 90% of up to 10,000 "
    "evenly spaced lines being token, token-pair or token-to-id entries. Machine data, so like a "
    "binary it adds no LOC; its physical and blank line counts stay in the inventory."
)

TEST_PARTS = frozenset({"test", "tests", "spec", "specs", "__tests__"})
TEST_FIXTURE_DIRS = frozenset({"testdata", "test_data", "test-data"})
TEST_FIXTURE_REASON = (
    "Under a test-data folder (testdata/, test_data/ or test-data/): fixture input for "
    "tests, not production code."
)
TYPE_DECLARATION_REASON = (
    "Ambient type declarations (*.d.ts, *.js.flow, or a script under flow-typed/): "
    "they describe an API's types and are never executed, so they are not judged as "
    "production code."
)
# Only flow-typed/: Flow library definitions are plain .js files there. Any other
# folder (``src/@types/`` included) may hold runtime code beside its *.d.ts files.
_TYPE_DECLARATION_DIRS = frozenset({"flow-typed"})
_TYPE_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts", ".js.flow")
_DECLARATION_SCRIPT_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts"})


def is_type_declaration_path(relative_path: str) -> bool:
    """Ambient type-declaration file: a path clue only; contents are never read.

    True for TypeScript ``*.d.ts``/``*.d.mts``/``*.d.cts`` and Flow ``*.js.flow``
    files, and for script files under a ``flow-typed/`` folder (Flow library
    definitions). Other folders count only through the declaration suffixes.
    """
    path = PurePosixPath(relative_path.replace("\\", "/"))
    filename = path.name.casefold()
    if filename.endswith(_TYPE_DECLARATION_SUFFIXES):
        return True
    return path.suffix.casefold() in _DECLARATION_SCRIPT_SUFFIXES and bool(
        _TYPE_DECLARATION_DIRS.intersection(part.casefold() for part in path.parts[:-1])
    )


TEST_FILENAME_MARKER = re.compile(r"(?:^|[._-])(?:test|spec)(?:[._-]|$)", re.IGNORECASE)


def _format_name(filename: str, language: str, binary: bool) -> str:
    suffix = PurePosixPath(filename).suffix
    if filename.endswith((".js.map", ".mjs.map", ".cjs.map", ".ts.map")):
        return "JavaScript/TypeScript source map"
    if filename.endswith(".css.map"):
        return "CSS source map"
    if suffix in {".pyc", ".pyo"}:
        return "Python bytecode"
    if suffix == ".class":
        return "Java bytecode"
    if suffix == ".tsbuildinfo":
        return "TypeScript build cache"
    if filename.endswith(".pubxml.user"):
        return "Publish profile user settings"
    if filename.endswith(_USER_SETTINGS_SUFFIXES):
        return "Visual Studio user settings"
    if filename in _NAMED_FORMATS:
        return _NAMED_FORMATS[filename]
    if filename.endswith(".dockerignore"):
        return "Docker ignore file"
    if filename.startswith(("dockerfile.", "containerfile.")) and is_dockerfile_name(filename):
        return "Dockerfile" if filename.startswith("dockerfile.") else "Containerfile"
    if filename == ".env" or filename.startswith(".env."):
        return "Environment configuration"
    if filename.endswith(".gradle.kts"):
        return "Gradle Kotlin DSL"
    if filename.endswith(".gradle"):
        return "Gradle build script"
    if suffix in _PROJECT_FORMATS:
        return _PROJECT_FORMATS[suffix]
    if suffix == NOTEBOOK_SUFFIX:
        return NOTEBOOK_FORMAT
    for formats in (_CONFIG_FORMATS, _LOCALIZATION_FORMATS, _DOCUMENT_FORMATS, _ASSET_FORMATS):
        if suffix in formats:
            return formats[suffix]
    if binary:
        return "Binary file"
    if language and language.casefold() not in {"unknown", "unrecognized"}:
        return language
    if suffix in _SOURCE_FORMATS:
        return _SOURCE_FORMATS[suffix]
    if filename in _CONFIG_NAMES:
        return "Configuration file"
    if filename.split(".")[0] in _DOCUMENT_NAMES:
        return "Plain text"
    return "Unrecognized"


# Design specifications under a documentation folder (``doc/specs/``, ``docs/api/spec/``)
# are prose and diagrams, not tests; nothing inside one is a test-path clue.
_DOCS_SPEC_FOLDER = r"(?:[^/]*/)*?(?:docs?|documentation)/(?:[^/]*/)*?specs?/"
_DOCS_SPEC_PATH = re.compile(_DOCS_SPEC_FOLDER, re.IGNORECASE)
_C_FAMILY = r"c|cc|cpp|cxx|h|hh|hpp|hxx"
_TEST_CLUES = (
    # Test folders, including C/C++ ``ut_*`` unit-test folders such as ``ut_host/``.
    r"(?:^|/)(?:tests?|__tests__|specs?|e2e|testing|ut_[^/]+)/"
    r"|\.(?:test|spec)\.[A-Za-z]+$"
    r"|_test\.(?:go|py|rs|rb)$"
    r"|(?:^|/)test_[^/]*\.py$"
    # ``ut_*`` file prefix: ``ut_parser.cpp``. Only at the start of a file name.
    rf"|(?:^|/)ut_[^/]*\.(?:{_C_FAMILY}|cs)$"
    # Separated suffix or whole name: ``parser_test.cc``, ``parser-unittest.cpp``, ``Tests.cs``.
    rf"|(?:^|/|[._-])(?:unit)?tests?\.(?:{_C_FAMILY}|cs|java|kt|swift)$"
    # CamelCase suffix, case-sensitive so ``Latest.cpp`` or ``Contest.cs`` do not match:
    # ``ScreenBufferTests.cpp``, ``adapterTest.cpp``, ``ParserTests.cs``.
    rf"|[A-Za-z0-9](?-i:Tests?)\.(?:{_C_FAMILY}|cs|java|kt|swift)$"
)
TEST_PATH = re.compile(rf"^(?!{_DOCS_SPEC_FOLDER}).*?(?:{_TEST_CLUES})", re.IGNORECASE | re.DOTALL)
"""Paths that conventionally hold tests: test directories and test-file naming patterns."""


def in_docs_spec_folder(relative_path: str) -> bool:
    """The path lies inside a ``spec``/``specs`` folder nested in a documentation folder."""
    return _DOCS_SPEC_PATH.match(relative_path.replace("\\", "/")) is not None


def is_test_path(relative_path: str) -> bool:
    """Conventional test location or test-file name; a path clue, not proof of contents.

    True when either the ``TEST_PATH`` pattern or a test folder or file-name marker
    (``TEST_PARTS``, ``TEST_FILENAME_MARKER``) matches. Nothing inside a documentation
    ``spec``/``specs`` folder (``doc/specs/``) matches.
    """
    normalized = relative_path.replace("\\", "/")
    if in_docs_spec_folder(normalized):
        return False
    if TEST_PATH.search(normalized) is not None:
        return True
    path = PurePosixPath(normalized)
    return bool(
        TEST_PARTS.intersection(part.casefold() for part in path.parts[:-1])
        or TEST_PARTS.intersection({path.name.casefold()})
        or TEST_FILENAME_MARKER.search(path.stem)
    )


def is_test_source_path(relative_path: str) -> bool:
    """A test-path clue on a source-code file name; what counts as a discovered test file.

    Documents, images and data files in a test folder (``tests/fixtures/data.json``,
    ``spec/diagram.png``) do not count: only recognized source-code extensions do.
    """
    suffix = PurePosixPath(relative_path.replace("\\", "/")).suffix.casefold()
    return suffix in _SOURCE_FORMATS and is_test_path(relative_path)


def classify_file(item: FileInventory) -> FileClassification:
    """Classify a measured inventory item using bounded name/path clues only."""
    path = item.path.replace("\\", "/")
    relative = PurePosixPath(path)
    if (
        len(path) > 4096
        or len(relative.parts) > 128
        or relative.is_absolute()
        or ".." in relative.parts
        or re.match(r"^[A-Za-z]:", path)
    ):
        return FileClassification(
            "Unrecognized",
            "unknown",
            CATEGORY_LABELS["unknown"],
            _UNCLASSIFIABLE_BASIS,
        )
    filename = relative.name.casefold()
    suffix = PurePosixPath(filename).suffix
    directories = {part.casefold() for part in relative.parts[:-1]}
    file_format = _format_name(filename, item.language, item.is_binary)

    def result(category: str, basis: str) -> FileClassification:
        return FileClassification(file_format, category, CATEGORY_LABELS[category], basis)

    origin, reason = classify_source_origin(item.path)
    if (
        origin == "generated"
        and reason == "Recognized .NET/NuGet/MSBuild output path or artifact name."
    ):
        if filename.endswith(".generatedmsbuildeditorconfig.editorconfig"):
            file_format = "EditorConfig"
        elif suffix == ".up2date":
            file_format = "MSBuild up-to-date tracking"
        elif suffix == ".cache":
            file_format = ".NET build cache"
    declared_vendored = origin == "vendor" and reason == DECLARED_VENDORED_REASON
    if origin == "vendor" and not declared_vendored:
        return result("third_party", reason or "Conventional third-party directory path.")
    if origin == "generated":
        return result("generated_build", reason or "Conventional generated artifact filename/path.")
    if is_orm_schema_snapshot(path):
        return result("generated_build", ORM_SCHEMA_SNAPSHOT_BASIS)
    if not item.is_binary and (
        "__snapshots__" in directories or filename.endswith(TEST_SNAPSHOT_SUFFIXES)
    ):
        # Jest/Vitest `__snapshots__/*.snap`, Insta `*.snap` / `*.snap.new`, turbopack
        # `*.snapshot`: expectations the test runner writes, not hand-written code (#199).
        file_format = "Test snapshot"
        return result("generated_build", TEST_SNAPSHOT_REASON)
    if (
        directories & _GENERATED_DIRS
        or filename.endswith(
            (
                ".min.css",
                ".js.map",
                ".mjs.map",
                ".cjs.map",
                ".css.map",
                ".ts.map",
                ".tsbuildinfo",
                ".pyc",
                ".pyo",
                ".class",
            )
        )
        or ".generated." in filename
    ):
        return result(
            "generated_build",
            "Explicit generated/build/cache filename or output-directory convention.",
        )
    if declared_vendored:
        # After the generated/build rules, so build output inside a vendored copy stays
        # generated (and out of dependency scope) like it would anywhere else.
        return result("third_party", DECLARED_VENDORED_REASON)
    if directories & TEST_FIXTURE_DIRS:
        # Go and many other toolchains treat these folders as fixture input, never as
        # the program: compiler torture tests and baselines must not judge the team's code.
        return result("test_fixture", TEST_FIXTURE_REASON)
    if not item.is_binary and is_type_declaration_path(path):
        # Declarations name an API's types (Node's TLS protocol strings, for one) but
        # contain no runtime code, so security patterns and complexity do not apply.
        return result("type_declarations", TYPE_DECLARATION_REASON)
    if item.is_tokenizer_table:
        # A content flag set by inventory; path-only probes (Git churn, folder trees)
        # never set it, so there the filename's documentation/configuration rule applies.
        return FileClassification(
            TOKENIZER_TABLE_FORMAT,
            "assets_binary",
            CATEGORY_LABELS["assets_binary"],
            TOKENIZER_TABLE_BASIS,
        )
    if item.is_binary or suffix in _ASSET_FORMATS:
        return result(
            "assets_binary",
            "Binary inventory flag or recognized asset/archive/binary filename extension.",
        )
    if is_dependency_lockfile(filename):
        return result("dependency_metadata", LOCKFILE_BASIS)
    if (
        filename in _DEPENDENCY_NAMES
        or suffix in _PROJECT_FORMATS
        or re.fullmatch(r"(?:requirements|constraints)(?:[-_.][^.]+)?\.(?:txt|in)", filename)
        or filename.endswith((".gemspec", ".gradle", ".gradle.kts"))
    ):
        return result(
            "dependency_metadata",
            "Conventional dependency lock, package manifest or project/build metadata filename.",
        )
    if suffix in _DOCUMENT_FORMATS or filename.split(".")[0] in _DOCUMENT_NAMES:
        return result(
            "documentation",
            "Recognized documentation/text format or conventional documentation filename.",
        )
    if suffix in _LOCALIZATION_FORMATS or (
        suffix in _LOCALIZATION_DATA_SUFFIXES
        and filename not in _CONFIG_NAMES
        and directories & _LOCALIZATION_DIRS
    ):
        if suffix in _LOCALIZATION_DATA_SUFFIXES:
            # Its own format row, so translation bundles do not read as the JSON/YAML
            # the team writes by hand.
            file_format = f"{file_format} localization catalog"
        return result(
            "localization_data",
            "Translation catalog format, or structured data in a conventional i18n/l10n/locales/translations folder.",
        )
    if suffix == NOTEBOOK_SUFFIX:
        return result("source_code", NOTEBOOK_BASIS)
    if (
        suffix in _CONFIG_FORMATS
        or filename.endswith(_USER_SETTINGS_SUFFIXES)
        or filename in _CONFIG_NAMES
        or filename.startswith(".env.")
        or filename.startswith(("dockerfile.", "containerfile."))
        and is_dockerfile_name(filename)
    ):
        return result(
            "configuration_data",
            "Recognized configuration, structured-data/schema or build/deployment configuration filename.",
        )
    if suffix in _SOURCE_FORMATS or item.language.casefold() not in {"", "unknown", "unrecognized"}:
        return result(
            "source_code",
            "Recognized application source/markup/style extension or existing inventory language label; parser support is separate.",
        )
    return result("unknown", "No reviewed file-format or purpose rule matched this filename/path.")


# Categories whose files are not the team's own code; see ``counts_as_team_code``.
NOT_TEAM_CODE_CATEGORIES = frozenset(
    {"generated_build", "third_party", "test_fixture", "type_declarations"}
)
# Source origins that may be the team's code. ``unknown`` only marks a path outside the
# bounded classification rules; it is kept rather than silently hiding findings.
TEAM_CODE_ORIGINS = frozenset({"project", "unknown"})
NOT_GRADED_NOTE = "in generated, vendored, test-fixture or type-declaration code (not graded)"


@lru_cache(maxsize=65536)
def _team_code_path(path: str, declared: tuple[str, ...], bundles: frozenset[str]) -> bool:
    # ``declared`` and ``bundles`` are part of the cache key: both change between scans.
    probe = FileInventory(path, "", 0, 0, 0, 0)
    return classify_file(probe).category not in NOT_TEAM_CODE_CATEGORIES


def counts_as_team_code(path: str | None, source_origin: str | None = None) -> bool:
    """The one rule for whether a file's code is judged as the team's own code.

    Findings, examples, totals and grades that judge the team's code (complexity,
    parse coverage, source security rules, data-shape and standards evidence) use
    only files for which this is true. A file is excluded when its recorded
    ``source_origin`` is ``generated`` or ``vendor``, when its path falls in the
    generated/build, third-party, test-fixture or type-declaration category (conventional ``vendor/`` and
    ``node_modules/`` folders, build output, minified files and bundles with a sibling source
    map, ``testdata/``), or when it lies under
    a folder declared with ``--vendored``. Raw per-file measurements are unaffected.
    A missing path (repository-level evidence) counts.
    """
    if source_origin is not None and source_origin not in TEAM_CODE_ORIGINS:
        return False
    if not path:
        return True
    return _team_code_path(
        path.replace("\\", "/"), declared_vendored_patterns(), generated_bundles()
    )


CodeOrigin = Literal["team", "vendored", "generated", "unknown"]
CODE_ORIGINS: tuple[CodeOrigin, ...] = ("team", "vendored", "generated", "unknown")
CODE_ORIGIN_LABELS: dict[str, str] = {
    "team": "Team code",
    "vendored": "Vendored",
    "generated": "Generated",
    "unknown": "Unknown origin",
}
TEAM_CODE_REASON = "No generated, build-output or vendored path rule matched."
NOTEBOOK_BASIS = (
    "Jupyter notebook extension; inventory LOC counts code cells only "
    "(outputs, markdown and metadata excluded); code cells are not parsed by language packs."
)
_UNCLASSIFIABLE_BASIS = "Path is outside the bounded relative-path classification rules."
_MISSING_PATH_REASON = "No file path is available to classify."


@lru_cache(maxsize=65536)
def _code_origin(
    path: str, declared: tuple[str, ...], bundles: frozenset[str]
) -> tuple[CodeOrigin, str]:
    # ``declared`` and ``bundles`` are part of the cache key: both change between scans.
    selected = classify_file(FileInventory(path, "", 0, 0, 0, 0))
    if selected.category == "third_party":
        return "vendored", selected.basis
    if selected.category == "generated_build":
        return "generated", selected.basis
    if selected.category in {"test_fixture", "type_declarations"}:
        # Written by the team, but fixture input or type declarations: labelled team,
        # with the reason that matched.
        return "team", selected.basis
    if selected.basis == _UNCLASSIFIABLE_BASIS:
        return "unknown", selected.basis
    return "team", TEAM_CODE_REASON


def code_origin(path: str | None) -> tuple[CodeOrigin, str]:
    """Origin label and the classifier's reason for one scan-relative path.

    The label is metadata for findings (secrets, cryptography, advisories); it never
    decides whether a file is scanned. It uses the same classification as
    ``counts_as_team_code``: third-party (conventional vendor folders or ``--vendored``)
    is ``vendored``, generated/build output is ``generated``, a path outside the
    bounded rules (or no path) is ``unknown`` rather than assumed team code.
    """
    if not path:
        return "unknown", _MISSING_PATH_REASON
    return _code_origin(path.replace("\\", "/"), declared_vendored_patterns(), generated_bundles())


def origin_fields(path: str | None) -> dict[str, str]:
    """``{"origin": ..., "origin_reason": ...}`` for a result row."""
    origin, reason = code_origin(path)
    return {"origin": origin, "origin_reason": reason}


class _HasRelativePath(Protocol):
    @property
    def relative_path(self) -> str: ...


_Entry = TypeVar("_Entry", bound=_HasRelativePath)


def team_code_entries(entries: Iterable[_Entry]) -> tuple[list[_Entry], int]:
    """Split discovered files into the team's code and a count of the files left out."""
    kept: list[_Entry] = []
    left_out = 0
    for entry in entries:
        if counts_as_team_code(entry.relative_path):
            kept.append(entry)
        else:
            left_out += 1
    return kept, left_out


def not_graded_line(count: int, noun: str) -> str:
    """Informational text for excluded items; never used for severity or grades."""
    return f"{count:,} more {noun} {NOT_GRADED_NOTE}."


def not_graded_suffix(*counts: tuple[int, str]) -> str:
    """`` N more <noun> ...`` sentences for nonzero counts, for analyzer status messages."""
    return "".join(" " + not_graded_line(count, noun) for count, noun in counts if count)


def classification_fields(item: FileInventory) -> dict[str, str]:
    """Additive normalized fields; leave the measured raw language unchanged."""
    selected = classify_file(item)
    return {
        "file_format": selected.file_format,
        "file_category": selected.category,
        "file_category_label": selected.category_label,
        "classification_basis": selected.basis,
    }


def category_classifier_metadata() -> dict[str, Any]:
    return {
        "id": CLASSIFIER_ID,
        "version": CLASSIFIER_VERSION,
        "method": "Exclusive filename/path/inventory-measurement purpose categories and file-format labels; the classifier reads no target file contents, only the inventory's binary, tokenizer-table and size measurements.",
        "limitations": [
            "Categories and formats are descriptive heuristics, not verified authorship, runtime use or parser support.",
            "Generated and third-party filename/path conventions take precedence over other purposes. Binary/asset flags precede manifest/documentation/source categories.",
            "A .js/.mjs/.cjs/.css (or .ts) file with a sibling <file>.map, or a .js/.mjs/.cjs/.css file of at least 4,096 bytes averaging 250+ bytes per line, is a generated bundle; the line-length rule is a size heuristic and can label hand-written code with very long lines.",
            "Generated ORM migration schema snapshots (Drizzle Kit meta/ snapshots and journal, Drift drift_schemas/ dumps, matched by folder and filename together) are generated/build output and report LOC 0 in every total.",
            "Paths declared with --vendored are third-party unless a generated/build convention matches first; the declaration is the user's, not a verified provenance.",
            "Tokenizer vocabulary/merges tables (a known tokenizer filename plus a measured token-table line shape) are assets with zero LOC; the same filename without that shape keeps its documentation or configuration category.",
            "Jupyter notebooks are source code whose LOC counts code-cell lines only; their code is not parsed by language packs.",
            "Source-code LOC excludes configuration/data, localization catalogs, dependency/project metadata, documentation, generated/vendor artifacts, test fixtures, type declarations, assets/binaries and unrecognized files; it is not an analyzer coverage denominator.",
            "Type declarations (*.d.ts, *.js.flow, scripts under flow-typed/) are recognized by name only; a misnamed file with runtime code is not detected.",
            "Dependency lockfiles (exact package-manager lockfile names) stay dependency/project metadata but report LOC 0 in every total, since they are machine-generated.",
        ],
    }


def aggregate_file_categories(
    items: Iterable[FileInventory], system_loc: int | None = None
) -> list[dict[str, Any]]:
    """Aggregate each item once per exclusive category without changing LOC."""
    totals: dict[str, dict[str, int]] = defaultdict(lambda: {"files": 0, "loc": 0, "bytes": 0})
    for item in items:
        category = classify_file(item).category
        totals[category]["files"] += 1
        totals[category]["loc"] += item.loc
        totals[category]["bytes"] += item.bytes
    scope_loc = sum(row["loc"] for row in totals.values())
    denominator = scope_loc if system_loc is None else system_loc
    return [
        {
            "category": category,
            "label": label,
            **totals[category],
            "percentage": round(totals[category]["loc"] / scope_loc * 100, 2) if scope_loc else 0.0,
            "percentage_of_system": round(totals[category]["loc"] / denominator * 100, 2)
            if denominator
            else 0.0,
        }
        for category, label in CATEGORY_LABELS.items()
        if category in totals
    ]
