"""File-to-file import edges for the AI readiness import-structure signal.

Stricter than the module map's reader (``insights/module_graph.py``): only imports
that run when a file is loaded and that name one specific file become edges.

- Python is parsed with :mod:`ast` (parsing only, never executed). Only module-level
  imports count: imports inside functions, classes and ``if TYPE_CHECKING:`` blocks are
  deferred and are left out, and docstrings and comments are never read as imports.
  Absolute imports resolve only from source roots (the repository root, project roots
  with ``pyproject.toml``/``setup.py``/``setup.cfg`` and their ``src/``, and the folder
  above each top-level package), never from the importing file's own folder. A
  standard-library name resolves only to a top-level module or package at the importing
  file's own source root.
- JavaScript/TypeScript ``import type``/``export type`` statements, imports whose named
  bindings are all ``type``, and dynamic ``import()`` calls are left out.
- Java, Kotlin, Scala and PHP count single-type imports that name exactly one file
  (``import a.b.Foo`` declared in ``Foo.java`` under package ``a.b``); wildcard and
  namespace imports are package-level and are counted but not turned into edges.
- Rust ``use`` paths resolve through the shared resolver, with comments removed first.
- Go imports and C# ``using`` directives name packages and namespaces, not files, and
  are not measured at file level.

No source text is kept: only paths and counts.
"""

from __future__ import annotations

import ast
import re
import sys
import warnings
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

from codespyglass.insights.module_graph import (
    _JS,
    _JS_IMPORT,
    _JS_TYPE_ONLY,
    _JVM_IMPORT,
    _JVM_PACKAGE,
    _PHP_NAMESPACE,
    _PHP_USE,
    MAX_MODULE_GRAPH_BYTES,
    _Resolver,
)

if TYPE_CHECKING:
    from pathlib import Path

# Suffixes whose imports this reader resolves to specific files.
_NAMESPACE_FAMILY = {".java": "jvm", ".kt": "jvm", ".scala": "jvm", ".php": "php"}
FILE_LEVEL_SUFFIXES = frozenset({".py", ".rs", *_JS, *_NAMESPACE_FAMILY})
# Package- or namespace-level imports: never turned into file edges.
PACKAGE_LEVEL_SUFFIXES = frozenset({".go", ".cs"})
FILE_LEVEL_LANGUAGES = "Python, JavaScript/TypeScript, Rust, Java, Kotlin, Scala and PHP"
PACKAGE_LEVEL_LANGUAGES = "Go and C#"
_PROJECT_MARKERS = frozenset({"pyproject.toml", "setup.py", "setup.cfg"})
_STDLIB = frozenset(sys.stdlib_module_names)
_RUST_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.DOTALL)
_JS_NAMED = re.compile(r"^[;\s]*(?:import|export)\s*\{([^}]*)\}\s*from\b")
_PARSE_ERRORS = (SyntaxError, ValueError, RecursionError, MemoryError)
# Block comments and comment-only lines: an import written there loads nothing.
_JS_COMMENT = re.compile(r"/\*.*?\*/|^[ \t]*//[^\n]*", re.DOTALL | re.MULTILINE)


@dataclass
class FileImportGraph:
    """Distinct in-project file edges and what could not be measured."""

    nodes: list[str] = field(default_factory=list)
    edges: set[tuple[str, str]] = field(default_factory=set)
    unreadable: int = 0
    unparsed: int = 0  # Python files ast could not parse; their imports are not counted
    over_budget: int = 0  # files past the total byte budget
    package_level_imports: int = 0  # wildcard or namespace imports not resolved to a file
    bytes_read: int = 0


def _is_type_checking(test: ast.expr) -> bool:
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    return isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"


def _module_level_imports(body: Iterable[ast.stmt]) -> Iterable[ast.Import | ast.ImportFrom]:
    """Imports executed when the module loads: not in functions, classes or TYPE_CHECKING."""
    pending = list(body)
    while pending:
        node = pending.pop(0)
        if isinstance(node, ast.Import | ast.ImportFrom):
            yield node
        elif isinstance(node, ast.If):
            if not _is_type_checking(node.test):
                pending.extend(node.body)
            pending.extend(node.orelse)
        elif isinstance(node, ast.Try | ast.TryStar):
            pending.extend(node.body)
            pending.extend(node.orelse)
            pending.extend(node.finalbody)
            for handler in node.handlers:
                pending.extend(handler.body)
        elif isinstance(node, ast.With | ast.For | ast.While):
            pending.extend(node.body)
            pending.extend(getattr(node, "orelse", []))


class _PythonRoots:
    """Source roots and module lookup for absolute and relative Python imports."""

    def __init__(self, paths: Sequence[str], all_paths: Iterable[str]) -> None:
        self.files = frozenset(path for path in paths if path.endswith(".py"))
        self.packages = frozenset(
            str(PurePosixPath(path).parent) for path in self.files if path.endswith("/__init__.py")
        )
        roots = {"."}
        marked: set[str] = set()
        for path in all_paths:
            pure = PurePosixPath(path)
            if pure.name in _PROJECT_MARKERS:
                base = str(pure.parent)
                marked.update({base, str(PurePosixPath(base, "src"))})
        roots.update(marked)
        for package in self.packages:
            top = PurePosixPath(package)
            while str(top.parent) in self.packages:
                top = top.parent
            # Under a project marker, a folder without __init__.py is a namespace package,
            # not a source root: rooting it would resolve `import logging` to a sibling
            # logging.py (#144 review). Only unmarked trees take the folder above.
            if not any(root in {str(p) for p in top.parents} for root in marked - {"."}):
                roots.add(str(top.parent))
        self.roots = sorted(roots, key=lambda root: (-len(PurePosixPath(root).parts), root))

    def own_root(self, path: str) -> str:
        parents = {str(parent) for parent in PurePosixPath(path).parents}
        return next((root for root in self.roots if root in parents), ".")

    def lookup(self, base: str, segments: Sequence[str]) -> str | None:
        if not segments:
            return None
        stem = PurePosixPath(base, *segments).as_posix()
        stem = stem.removeprefix("./")
        for candidate in (stem + ".py", stem + "/__init__.py"):
            if candidate in self.files:
                return candidate
        return None

    def absolute(self, path: str, module: Sequence[str], names: Sequence[str]) -> str | None:
        own = self.own_root(path)
        roots = [own] if module[0] in _STDLIB else [own, *(r for r in self.roots if r != own)]
        for root in roots:
            for name in names:
                if found := self.lookup(root, [*module, name]):
                    return found
            if found := self.lookup(root, module):
                return found
        return None

    def relative(
        self, path: str, level: int, module: Sequence[str], names: Sequence[str]
    ) -> str | None:
        base = PurePosixPath(path).parent
        for _ in range(level - 1):
            if str(base) == ".":
                return None
            base = base.parent
        for name in names:
            if found := self.lookup(str(base), [*module, name]):
                return found
        if module:
            return self.lookup(str(base), module)
        init = PurePosixPath(base, "__init__.py").as_posix()
        init = init.removeprefix("./")
        return init if init in self.files else None


def _python_targets(roots: _PythonRoots, path: str, tree: ast.Module) -> list[str]:
    targets: list[str] = []
    for node in _module_level_imports(tree.body):
        if isinstance(node, ast.Import):
            for alias in node.names:
                module = alias.name.split(".")
                if found := roots.absolute(path, module, ()):
                    targets.append(found)
            continue
        module = node.module.split(".") if node.module else []
        if module == ["__future__"]:
            continue
        names = [alias.name for alias in node.names if alias.name != "*"]
        found_names: list[str | None]
        if node.level:
            # Each imported name may be a submodule; otherwise the edge is to the module.
            found_names = [roots.relative(path, node.level, module, [name]) for name in names]
            if not names:
                found_names = [roots.relative(path, node.level, module, [])]
        elif module:
            found_names = [roots.absolute(path, module, [name]) for name in names]
            if not names:
                found_names = [roots.absolute(path, module, [])]
        else:
            continue
        targets.extend(found for found in found_names if found)
    return targets


def _js_type_only(statement: str) -> bool:
    if _JS_TYPE_ONLY.match(statement):
        return True
    named = _JS_NAMED.match(statement)
    if not named:
        return False
    bindings = [part.strip() for part in named.group(1).split(",") if part.strip()]
    return bool(bindings) and all(part.startswith("type ") for part in bindings)


def _indented(text: str, offset: int) -> bool:
    """The line holding ``offset`` starts with whitespace (inside a function or block)."""
    start = text.rfind("\n", 0, offset) + 1
    return text[start : start + 1] in {" ", "\t"}


def _namespace_targets(
    resolver: _Resolver, path: str, text: str, family: str
) -> tuple[list[str], int]:
    pattern = _PHP_USE if family == "php" else _JVM_IMPORT
    targets: list[str] = []
    package_level = 0
    for match in pattern.finditer(text):
        name = match.group(1).replace("\\", ".").rstrip(".")
        if (
            (family, name) in resolver.namespaces
            or match.group(1).endswith((".", "\\"))
            or name.endswith("._")
        ):
            package_level += 1  # `import a.b.*`, `import a.b._` or a namespace alias
            continue
        # `a.b.Foo`, or `a.b.Foo.member` for a static or nested-member import.
        owners: list[str] = []
        prefix = name
        for _ in range(2):
            package, _, leaf = prefix.rpartition(".")
            if not package:
                break
            owners = [
                owner
                for owner in resolver.namespaces.get((family, package), [])
                if PurePosixPath(owner).stem == leaf
            ]
            if owners:
                break
            prefix = package
        if len(owners) == 1 and owners[0] != path:
            targets.append(owners[0])
    return targets, package_level


def file_import_graph(
    root: Path, paths: Sequence[str], all_paths: Sequence[str]
) -> FileImportGraph:
    """Read ``paths`` once, within the module map's total byte budget, and resolve edges."""
    graph = FileImportGraph()
    chosen = [path for path in paths if PurePosixPath(path).suffix.lower() in FILE_LEVEL_SUFFIXES]
    resolver = _Resolver(root, chosen, all_paths)
    roots = _PythonRoots(chosen, all_paths)
    texts: dict[str, str] = {}
    for path in chosen:
        if graph.bytes_read >= MAX_MODULE_GRAPH_BYTES:
            graph.over_budget += 1
            continue
        text = resolver.read(path)
        if text is None:
            graph.unreadable += 1
            continue
        graph.bytes_read += len(text)
        texts[path] = text
        family = _NAMESPACE_FAMILY.get(PurePosixPath(path).suffix.lower())
        if family:
            pattern = _PHP_NAMESPACE if family == "php" else _JVM_PACKAGE
            for match in pattern.finditer(text):
                resolver.namespaces[(family, match.group(1).replace("\\", "."))].append(path)
    graph.nodes = sorted(texts)
    for path, text in texts.items():
        suffix = PurePosixPath(path).suffix.lower()
        targets: list[str] = []
        if suffix == ".py":
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")  # SyntaxWarning noise on stderr
                    tree = ast.parse(text, filename="<source>")
            except _PARSE_ERRORS:
                graph.unparsed += 1
                continue
            targets = _python_targets(roots, path, tree)
        elif suffix == ".rs":
            targets, _ = resolver.rust(path, _RUST_COMMENT.sub(" ", text))
        elif suffix in _NAMESPACE_FAMILY:
            targets, package_level = _namespace_targets(
                resolver, path, text, _NAMESPACE_FAMILY[suffix]
            )
            graph.package_level_imports += package_level
        else:
            directory = str(PurePosixPath(path).parent)
            package = resolver._nearest(path, resolver.packages) or "."
            code = _JS_COMMENT.sub(lambda m: " " * len(m.group(0)), text)
            for match in _JS_IMPORT.finditer(code):
                if match.group(3) is not None and "import" in match.group(0).split("(", 1)[0]:
                    continue  # dynamic import(): loaded later, not when the file loads
                if match.group(3) is not None and _indented(code, match.start(3)):
                    continue  # require() in a block: usually a lazy require, the CommonJS cycle fix
                if match.group(1) is not None and _js_type_only(match.group(0)):
                    continue  # type-only: erased at compile time
                spec = next(group for group in match.groups() if group)
                if found := resolver.javascript_spec(spec, directory, package):
                    targets.append(found)
        graph.edges.update((path, target) for target in targets if target != path)
    return graph
