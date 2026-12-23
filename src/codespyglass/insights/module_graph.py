"""Module-level dependency graph from static import statements.

Files are grouped into directory-based modules and connected when one module's
files import another's. Imports are read with bounded, line-anchored patterns;
nothing is executed and no source text is retained. The result is a structural
view of declared dependencies, not runtime traffic.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from codespyglass.composition_graph import _project, _read_source
from codespyglass.insights.delivery import _TEST_PATH, FileStat
from codespyglass.insights.path_roles import PRODUCTION, ROLES, TOOLING, source_role
from codespyglass.languages.runner import MAX_SOURCE_BYTES

CONTRACT_VERSION = "1.0"
MODULE_BUDGET = 40
MAX_DEPTH = 5
MIN_SPLIT_SHARE = 0.04
MIN_CHILD_SHARE = 0.006
MAX_FILES = 10_000
# Total source bytes the module graph reads; independent of the composition graph caps.
MAX_MODULE_GRAPH_BYTES = 128 * 1024 * 1024
MAX_EXAMPLES = 3
MAX_NAMESPACE_TARGETS = 8
MAX_LAYERING_NOTES = 10
ROOT_MODULE = "(root)"

_JS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte")
_JS_TRY = ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".d.ts")
_JS_INDEX = ("/index.ts", "/index.tsx", "/index.js", "/index.jsx", "/index.mjs")
_NAMESPACE = {".cs": "csharp", ".java": "jvm", ".kt": "jvm", ".scala": "jvm", ".php": "php"}
_C_FAMILY = (".c", ".h", ".cc", ".hh", ".cpp", ".hpp", ".cxx", ".hxx")
SUPPORTED_SUFFIXES = frozenset({".rs", ".py", ".go", *_JS, *_NAMESPACE, *_C_FAMILY})

_RUST_USE = re.compile(r"^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?use[ \t]+([^;]{1,2000});", re.MULTILINE)
_RUST_INLINE = re.compile(r"\b(crate(?:::[A-Za-z_][A-Za-z0-9_]*)+)")
_CARGO_NAME = re.compile(r'^\s*name\s*=\s*"([^"]+)"', re.MULTILINE)
_PY_FROM = re.compile(r"^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+([^\n#]+)", re.MULTILINE)
_PY_IMPORT = re.compile(r"^[ \t]*import[ \t]+([\w. \t,]+)", re.MULTILINE)
_JS_IMPORT = re.compile(
    r"""(?:^|[;\n])\s*(?:import|export)\b[^'"`;]{0,600}?\bfrom\s*['"]([^'"\n]{1,300})['"]"""
    r"""|(?:^|[;\n])\s*import\s*['"]([^'"\n]{1,300})['"]"""
    r"""|\b(?:require|import)\(\s*['"]([^'"\n]{1,300})['"]\s*\)"""
)
_CS_NAMESPACE = re.compile(r"^[ \t]*namespace[ \t]+([\w.]+)", re.MULTILINE)
_CS_USING = re.compile(
    r"^[ \t]*(?:global[ \t]+)?using[ \t]+(?:static[ \t]+)?(?:\w+[ \t]*=[ \t]*)?([\w.]+)[ \t]*;",
    re.MULTILINE,
)
_JVM_PACKAGE = re.compile(r"^[ \t]*package[ \t]+([\w.]+)", re.MULTILINE)
_JVM_IMPORT = re.compile(r"^[ \t]*import[ \t]+(?:static[ \t]+)?([\w.]+)", re.MULTILINE)
_PHP_NAMESPACE = re.compile(r"^[ \t]*namespace[ \t]+([\w\\]+)[ \t]*;", re.MULTILINE)
_PHP_USE = re.compile(r"^[ \t]*use[ \t]+(?:function[ \t]+|const[ \t]+)?([\w\\]+)", re.MULTILINE)
_GO_MODULE = re.compile(r"^module[ \t]+(\S+)", re.MULTILINE)
_GO_STRING = re.compile(r'"([^"\s]{1,300})"')
_JS_TYPE_ONLY = re.compile(r"^[;\s]*(?:import|export)\s+type\b")
# Top-level folders whose include roots never serve the rest of the tree: vendored
# code holds someone else's headers, and tooling keeps its own copies of them.
_NOT_SHARED = frozenset(
    {"vendor", "vendors", "third_party", "thirdparty", "3rdparty", "external", "extern", "deps"}
    | {"tools", "tooling", "scripts"}
)
_C_INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*([<"])([^>"\n]{1,300})[>"]', re.MULTILINE)
_RUST_QUALIFIED = re.compile(r"(?<![\w:])([a-z_][a-z0-9_]{0,63})::[A-Za-z_{]")

# (import specifier, character offset, type-only syntax) for an import not resolved in-project.
_External = tuple[str, int, bool]


@dataclass(frozen=True)
class ExternalImport:
    """One import that did not resolve inside the project; no source text is kept."""

    path: str
    family: str
    spec: str
    line: int
    type_only: bool = False
    inline: bool = False  # Rust qualified path (`serde_json::to_string`) rather than `use`


@dataclass
class ImportScan:
    """One bounded read of the project's source files, shared by every import consumer."""

    source: list[Mapping[str, Any]]
    assigned: dict[str, tuple[str, str, str]]
    targets: dict[str, list[str]] = field(default_factory=dict)
    external_counts: dict[str, int] = field(default_factory=dict)
    externals: list[ExternalImport] = field(default_factory=list)
    unreadable: int = 0
    unsupported: int = 0
    files_read: int = 0
    rust_renames: dict[str, dict[str, str]] = field(default_factory=dict)
    rust_local_modules: frozenset[str] = frozenset()


def _expand_rust(spec: str) -> list[str]:
    """Flatten `a::{b, c::{d}}` use trees into plain paths."""
    spec = re.sub(r"\s+", "", re.sub(r"\s+as\s+\w+", "", spec))
    brace = spec.find("{")
    if brace < 0:
        return [spec]
    depth, close = 0, len(spec)
    for index in range(brace, len(spec)):
        depth += spec[index] == "{"
        depth -= spec[index] == "}"
        if depth == 0:
            close = index
            break
    parts: list[str] = []
    depth = start = 0
    inner = spec[brace + 1 : close]
    for index, char in enumerate(inner):
        depth += char == "{"
        depth -= char == "}"
        if char == "," and depth == 0:
            parts.append(inner[start:index])
            start = index + 1
    parts.append(inner[start:])
    prefix = spec[:brace]
    return [path for part in parts if part for path in _expand_rust(prefix + part)][:64]


def _cargo_renames(text: str) -> dict[str, str]:
    """`alias = { package = "real-name" }` entries from a Cargo.toml dependency table."""
    if "package" not in text:
        return {}
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return {}
    tables: list[Any] = [data.get(key) for key in _CARGO_TABLES]
    tables += [
        target.get(key)
        for target in (data.get("target") or {}).values()
        if isinstance(target, dict)
        for key in _CARGO_TABLES
    ]
    workspace = data.get("workspace")
    if isinstance(workspace, dict):
        tables.append(workspace.get("dependencies"))
    renames: dict[str, str] = {}
    for table in tables:
        for alias, spec in (table or {}).items() if isinstance(table, dict) else ():
            if isinstance(spec, dict) and isinstance(spec.get("package"), str):
                renames[alias.replace("-", "_")] = spec["package"]
    return renames


_CARGO_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


class _Resolver:
    def __init__(self, root: Path, paths: Sequence[str], all_paths: Iterable[str]) -> None:
        self.root = root
        self.files = frozenset(paths)
        self.directories: dict[str, list[str]] = defaultdict(list)
        for path in paths:
            self.directories[str(PurePosixPath(path).parent)].append(path)
        inventory = frozenset(all_paths)
        self.crates: dict[str, str] = {}  # crate directory -> crate name
        self.crate_names: dict[str, str] = {}
        # crate directory -> {name used in code: published crate} for `package = "..."` renames
        self.rust_renames: dict[str, dict[str, str]] = {}
        self.packages: dict[str, str] = {}  # package directory -> npm name
        self.package_names: dict[str, str] = {}
        self.go_modules: dict[str, str] = {}  # go module name -> directory
        for path in sorted(inventory):
            name = PurePosixPath(path).name
            if name not in {"Cargo.toml", "package.json", "go.mod"} or len(self.crates) > 500:
                continue
            directory = str(PurePosixPath(path).parent)
            text = self.read(path)
            if text is None:
                continue
            if name == "Cargo.toml":
                match = _CARGO_NAME.search(text)
                crate = match.group(1).replace("-", "_") if match else ""
                self.crates[directory] = crate
                if crate:
                    self.crate_names[crate] = directory
                if renames := _cargo_renames(text):
                    self.rust_renames[directory] = renames
            elif name == "go.mod":
                match = _GO_MODULE.search(text)
                if match:
                    self.go_modules[match.group(1)] = directory
            else:
                self.packages[directory] = ""
                try:
                    package = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if isinstance(package, dict) and isinstance(package.get("name"), str):
                    self.packages[directory] = package["name"]
                    self.package_names[package["name"]] = directory
        self.namespaces: dict[tuple[str, str], list[str]] = defaultdict(list)
        # Headers by their path under each include root: the repository root, every
        # folder named `include` (`include/`, `src/include/`, `arch/x86/include/`, ...) and
        # its `uapi` folder, where `#include <dir/name.h>` paths usually start.
        self.headers: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for path in paths:
            if PurePosixPath(path).suffix.lower() not in _C_FAMILY:
                continue
            parts = PurePosixPath(path).parts
            self.headers[path].append((".", path))
            for index, part in enumerate(parts[:-1]):
                if part != "include":
                    continue
                self.headers["/".join(parts[index + 1 :])].append(
                    ("/".join(parts[: index + 1]), path)
                )
                if index + 2 < len(parts) and parts[index + 1] == "uapi":
                    self.headers["/".join(parts[index + 2 :])].append(
                        ("/".join(parts[: index + 2]), path)
                    )

    def read(self, path: str) -> str | None:
        try:
            data = _read_source(self.root, path)
        except OSError:
            return None
        if len(data) > MAX_SOURCE_BYTES or b"\x00" in data:
            return None
        return data.decode("utf-8", errors="ignore")

    @staticmethod
    def _join(*parts: str) -> str:
        return str(PurePosixPath(*[part for part in parts if part not in {"", "."}] or ["."]))

    def _nearest(self, path: str, markers: Mapping[str, str]) -> str | None:
        for parent in PurePosixPath(path).parents:
            if str(parent) in markers:
                return str(parent)
        return None

    # Rust -----------------------------------------------------------------
    def _rust_lookup(self, base: str, segments: Sequence[str]) -> str | None:
        for size in range(len(segments), 0, -1):
            stem = self._join(base, *segments[:size])
            for candidate in (stem + ".rs", stem + "/mod.rs"):
                if candidate in self.files:
                    return candidate
        for candidate in (self._join(base, "lib.rs"), self._join(base, "main.rs")):
            if candidate in self.files:
                return candidate
        return None

    def rust(self, path: str, text: str) -> tuple[list[str], list[_External]]:
        crate_dir = self._nearest(path, self.crates)
        own = self.crates.get(crate_dir or "", "")
        specs: list[tuple[str, int]] = []
        for match in _RUST_USE.finditer(text):
            specs.extend((spec, match.start()) for spec in _expand_rust(match.group(1)))
        used = {spec for spec, _ in specs if spec.startswith("crate::")}
        specs.extend(
            (m.group(1), m.start()) for m in _RUST_INLINE.finditer(text) if m.group(1) not in used
        )
        pure = PurePosixPath(path)
        here = list(pure.parent.parts)
        if pure.name not in {"mod.rs", "lib.rs", "main.rs"}:
            here.append(pure.stem)
        targets: list[str] = []
        external: list[_External] = []
        for spec, offset in specs:
            segments = [part for part in spec.replace("*", "").split("::") if part]
            if not segments:
                continue
            head, rest = segments[0], segments[1:]
            found: str | None = None
            if head == "crate" or (own and head == own):
                if crate_dir is not None:
                    found = self._rust_lookup(self._join(crate_dir, "src"), rest)
            elif head in self.crate_names:
                found = self._rust_lookup(self._join(self.crate_names[head], "src"), rest)
            elif head in {"super", "self"}:
                scope = list(here)
                while rest and rest[0] == "super":
                    scope, rest = scope[:-1], rest[1:]
                if head == "super":
                    scope = scope[:-1]
                for size in range(len(rest), 0, -1):
                    stem = self._join(*scope, *rest[:size])
                    found = next(
                        (c for c in (stem + ".rs", stem + "/mod.rs") if c in self.files), None
                    )
                    if found:
                        break
            else:
                external.append((spec, offset, False))
                continue
            if found:
                targets.append(found)
            else:
                external.append((spec, offset, False))
        return targets, external

    # Python ---------------------------------------------------------------
    def _python_lookup(self, base: str, segments: Sequence[str]) -> str | None:
        for size in range(len(segments), 0, -1):
            stem = self._join(base, *segments[:size])
            for candidate in (stem + ".py", stem + "/__init__.py"):
                if candidate in self.files:
                    return candidate
        return None

    def python(self, path: str, text: str) -> tuple[list[str], list[_External]]:
        directory = PurePosixPath(path).parent
        bases = [str(parent) for parent in (directory, *directory.parents)]
        bases += [self._join(base, "src") for base in bases]
        requests: list[tuple[int, list[str], int]] = []
        for match in _PY_FROM.finditer(text):
            module = match.group(1)
            dots = len(module) - len(module.lstrip("."))
            stem = [part for part in module.lstrip(".").split(".") if part]
            names = re.findall(r"[A-Za-z_]\w*", match.group(2).split(" as ")[0])
            requests.extend((dots, [*stem, name], match.start()) for name in names[:20] or [""])
        for match in _PY_IMPORT.finditer(text):
            for name in match.group(1).split(","):
                segments = [part for part in name.split(" as ")[0].strip().split(".") if part]
                if segments:
                    requests.append((0, segments, match.start()))
        targets: list[str] = []
        external: list[_External] = []
        for dots, segments, offset in requests:
            found: str | None = None
            if dots:
                base = directory
                for _ in range(dots - 1):
                    base = base.parent
                found = self._python_lookup(str(base), segments)
                if not found and (base / "__init__.py").as_posix() in self.files:
                    found = (base / "__init__.py").as_posix()
            else:
                for base_text in bases:
                    found = self._python_lookup(base_text, segments)
                    if found:
                        break
            if found and found != path:
                targets.append(found)
            elif not found:
                external.append(
                    ("." * dots + ".".join(part for part in segments if part), offset, False)
                )
        return targets, external

    # JavaScript / TypeScript ----------------------------------------------
    def _js_lookup(self, stem: str) -> str | None:
        stem = str(PurePosixPath(stem))
        if stem.endswith((".js", ".jsx", ".mjs")) and stem not in self.files:
            stem = stem.rsplit(".", 1)[0]
        for suffix in (*_JS_TRY, *_JS_INDEX):
            if stem + suffix in self.files:
                return stem + suffix
        return None

    def javascript(self, path: str, text: str) -> tuple[list[str], list[_External]]:
        directory = str(PurePosixPath(path).parent)
        package = self._nearest(path, self.packages) or "."
        targets: list[str] = []
        external: list[_External] = []
        for match in _JS_IMPORT.finditer(text):
            spec = next(group for group in match.groups() if group)
            found: str | None = None
            if spec.startswith("."):
                parts = [part for part in PurePosixPath(directory, spec).parts if part != "."]
                resolved: list[str] = []
                for part in parts:
                    if part == "..":
                        if not resolved:
                            break
                        resolved.pop()
                    else:
                        resolved.append(part)
                else:
                    found = self._js_lookup("/".join(resolved) or ".")
            elif spec.startswith(("@/", "~/")):
                found = self._js_lookup(self._join(package, "src", spec[2:])) or self._js_lookup(
                    self._join(package, spec[2:])
                )
            else:
                owner = next(
                    (
                        name
                        for name in self.package_names
                        if spec == name or spec.startswith(name + "/")
                    ),
                    None,
                )
                if owner:
                    base, rest = self.package_names[owner], spec[len(owner) :].lstrip("/")
                    found = (
                        self._js_lookup(self._join(base, "src", rest or "index"))
                        or self._js_lookup(self._join(base, rest or "index"))
                        or self._js_lookup(self._join(base, "src", rest))
                    )
                elif "/" in spec and not spec.startswith("@"):
                    # Possible tsconfig baseUrl import such as `components/Button`.
                    found = self._js_lookup(self._join(package, "src", spec))
            if found and found != path:
                targets.append(found)
            elif not found:
                type_only = bool(match.group(1)) and bool(_JS_TYPE_ONLY.match(match.group(0)))
                external.append((spec, match.start(), type_only))
        return targets, external

    # Namespace languages (C#, JVM, PHP) -----------------------------------
    def declare(self, path: str, text: str) -> None:
        family = _NAMESPACE[PurePosixPath(path).suffix.lower()]
        pattern = {"csharp": _CS_NAMESPACE, "jvm": _JVM_PACKAGE, "php": _PHP_NAMESPACE}[family]
        for match in pattern.finditer(text):
            self.namespaces[(family, match.group(1).replace("\\", "."))].append(path)

    def namespace(self, path: str, text: str) -> tuple[list[str], list[_External]]:
        family = _NAMESPACE[PurePosixPath(path).suffix.lower()]
        pattern = {"csharp": _CS_USING, "jvm": _JVM_IMPORT, "php": _PHP_USE}[family]
        targets: list[str] = []
        external: list[_External] = []
        for match in pattern.finditer(text):
            name = match.group(1).replace("\\", ".").rstrip(".")
            owners = self.namespaces.get((family, name))
            if not owners and "." in name:
                package, _, leaf = name.rpartition(".")
                siblings = self.namespaces.get((family, package), [])
                owners = [p for p in siblings if PurePosixPath(p).stem == leaf] or (
                    siblings if family == "csharp" else []
                )
            if not owners:
                external.append((name, match.start(), False))
                continue
            seen: set[str] = set()
            for owner in owners:
                directory = str(PurePosixPath(owner).parent)
                if owner != path and directory not in seen:
                    seen.add(directory)
                    targets.append(owner)
                if len(seen) >= MAX_NAMESPACE_TARGETS:
                    break
        return targets, external

    # C / C++ --------------------------------------------------------------
    @staticmethod
    def _normal(*parts: str) -> str | None:
        resolved: list[str] = []
        for part in PurePosixPath(*parts).parts:
            if part == "..":
                if not resolved:
                    return None
                resolved.pop()
            elif part != ".":
                resolved.append(part)
        return "/".join(resolved) or None

    def _include_lookup(self, path: str, spec: str) -> str | None:
        """The header an include root holds for this file; None when unclear.

        A root under `X/` serves files under `X/` first (`tools/include` for `tools/...`,
        `arch/x86/include` for `arch/x86/...`); the repository root and a top-level
        `include` serve every file. The most specific root wins, then the shallowest
        (`include` before `include/uapi`). Only when no such root holds the header may
        one top-level folder's include root serve the rest of the tree (`src/include`
        for `contrib/...`): never a vendored or tooling one, and never for a header that
        a root which does not serve this file also holds (`asm/barrier.h` under
        `arch/x86/include`, or a vendored copy). A choice between different headers, or a
        match on the including file itself, is left unresolved.
        """
        own = PurePosixPath(path).parts
        ranked: list[tuple[int, int, int, str]] = []
        restricted = False
        for root, candidate in self.headers.get(self._normal(spec) or "", ()):
            parts = () if root == "." else PurePosixPath(root).parts
            owner = parts[: -2 if parts[-1:] == ("uapi",) else -1]
            if own[: len(owner)] == owner:
                ranked.append((0, -len(owner), len(parts), candidate))
            elif len(owner) == 1 and owner[0].casefold() not in _NOT_SHARED:
                ranked.append((1, 0, len(parts), candidate))
            else:
                restricted = True  # e.g. `arch/x86/include`: the header is subtree-specific
        ranked.sort()  # before the fallback check: the best candidate decides, not index order
        if not ranked or (restricted and ranked[0][0] == 1):
            return None
        best = {item[3] for item in ranked if item[:3] == ranked[0][:3]}
        return next(iter(best)) if len(best) == 1 and path not in best else None

    def c_family(self, path: str, text: str) -> tuple[list[str], list[_External]]:
        directory = str(PurePosixPath(path).parent)
        targets: list[str] = []
        external: list[_External] = []
        for match in _C_INCLUDE.finditer(text):
            quoted, spec = match.group(1) == '"', match.group(2).strip()
            found: str | None = None
            if quoted:  # `"name.h"` searches the including file's folder first
                local = self._normal(directory, spec)
                if local in self.files and local != path:
                    found = local
            found = found or self._include_lookup(path, spec)
            if found:
                targets.append(found)
            else:
                external.append((spec, match.start(), False))
        return targets, external

    # Go -------------------------------------------------------------------
    def go(self, path: str, text: str) -> tuple[list[str], list[_External]]:
        targets: list[str] = []
        external: list[_External] = []
        header = text.split("\nfunc ", 1)[0]
        for match in _GO_STRING.finditer(header):
            spec = match.group(1)
            module = next(
                (name for name in self.go_modules if spec == name or spec.startswith(name + "/")),
                None,
            )
            if module is None:
                external.append((spec, match.start(), False))
                continue
            directory = self._join(self.go_modules[module], spec[len(module) :].lstrip("/"))
            files = [p for p in self.directories.get(directory, []) if p.endswith(".go")]
            if files and directory != str(PurePosixPath(path).parent):
                targets.append(files[0])
        return targets, external


def assign_modules(
    files: Sequence[Mapping[str, Any]], structure: Mapping[str, Any]
) -> dict[str, tuple[str, str, str]]:
    """Map each path to (module id, project id, project path) within a module budget."""
    located: dict[str, tuple[str, str, tuple[str, ...]]] = {}
    project_loc: Counter[str] = Counter()
    loc: dict[str, int] = {}
    for row in files:
        path = str(row["path"])
        project_id, project_path = _project(path, dict(structure))
        relative = path if project_path == "." else path[len(project_path) + 1 :]
        located[path] = (project_id, project_path, PurePosixPath(relative).parent.parts)
        loc[path] = int(row.get("loc") or 0)
        project_loc[project_path] += loc[path]

    total_loc = sum(project_loc.values()) or 1
    Key = tuple[str, tuple[str, ...]]
    members: dict[Key, list[str]] = defaultdict(list)
    for path, (_, project_path, _) in located.items():
        members[(project_path, ())].append(path)

    def size(key: Key) -> int:
        return sum(loc[path] for path in members[key])

    # Repeatedly split the largest module into its child directories, so the budget is
    # spent where the code is rather than evenly across every folder.
    settled: set[Key] = set()
    while True:
        candidates = [key for key in members if key not in settled]
        if not candidates:
            break
        key = max(candidates, key=lambda item: (size(item), item))
        project_path, prefix = key
        children: dict[str, list[str]] = defaultdict(list)
        direct: list[str] = []
        for path in members[key]:
            parts = located[path][2]
            if len(parts) > len(prefix):
                children[parts[len(prefix)]].append(path)
            else:
                direct.append(path)
        too_small = size(key) < MIN_SPLIT_SHARE * total_loc and len(members) >= 8
        room = MODULE_BUDGET - (len(members) - 1)
        if not children or len(prefix) >= MAX_DEPTH or too_small or room < 3:
            settled.add(key)
            continue
        ranked = sorted(children, key=lambda name: (-sum(loc[p] for p in children[name]), name))
        # Folders too small to matter stay with their parent instead of using up the budget.
        floor = MIN_CHILD_SHARE * total_loc if len(located) > 40 else 0
        for name in [n for n in ranked if sum(loc[p] for p in children[n]) < floor]:
            ranked.remove(name)
            direct.extend(children.pop(name))
        if not children:
            settled.add(key)
            continue
        if len(ranked) + bool(direct) > room:
            # Not everything fits: promote the largest children and keep the rest together.
            for name in ranked[room - 1 :]:
                direct.extend(children.pop(name))
        del members[key]
        for name, paths in children.items():
            members[(project_path, (*prefix, name))] = paths
        if direct:
            members[key] = direct
            settled.add(key)
    assigned: dict[str, tuple[str, str, str]] = {}
    for (project_path, prefix), paths in members.items():
        base = "" if project_path == "." else project_path
        module = "/".join(part for part in (base, *prefix) if part) or ROOT_MODULE
        for path in paths:
            if module == ROOT_MODULE and located[path][2]:
                # A folder kept with the repository root still names its own module, so a
                # top-level `scripts/` reads as `scripts`; `(root)` is files at the root only.
                assigned[path] = (located[path][2][0], located[path][0], project_path)
            else:
                assigned[path] = (module, located[path][0], project_path)
    return assigned


def _cycles(nodes: Sequence[str], edges: Iterable[tuple[str, str]]) -> list[list[str]]:
    """Iterative Tarjan strongly connected components with more than one member."""
    graph: dict[str, list[str]] = {node: [] for node in nodes}
    for source, target in edges:
        if source in graph and target in graph:
            graph[source].append(target)
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    found: list[list[str]] = []
    counter = 0
    for start in nodes:
        if start in index:
            continue
        work = [(start, iter(graph[start]))]
        index[start] = low[start] = counter
        counter += 1
        stack.append(start)
        on_stack.add(start)
        while work:
            node, neighbours = work[-1]
            advanced = False
            for neighbour in neighbours:
                if neighbour not in index:
                    index[neighbour] = low[neighbour] = counter
                    counter += 1
                    stack.append(neighbour)
                    on_stack.add(neighbour)
                    work.append((neighbour, iter(graph[neighbour])))
                    advanced = True
                    break
                if neighbour in on_stack:
                    low[node] = min(low[node], index[neighbour])
            if advanced:
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[node])
            if low[node] == index[node]:
                component: list[str] = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component.append(member)
                    if member == node:
                        break
                if len(component) > 1:
                    found.append(sorted(component))
    return sorted(found, key=lambda item: (-len(item), item))


def _feedback_edges(
    component: Sequence[str], weights: Mapping[tuple[str, str], int]
) -> set[tuple[str, str]]:
    """Greedy (Eades-Lin-Smyth) ordering; edges pointing backward are cut candidates.

    The result approximates the lightest set of dependencies whose removal
    would make the cycle acyclic. It is a suggestion, not a proven minimum.
    """
    remaining = set(component)
    inside = {
        pair: weight
        for pair, weight in weights.items()
        if pair[0] in remaining and pair[1] in remaining
    }
    head: list[str] = []
    tail: list[str] = []
    while remaining:
        out_weight = dict.fromkeys(remaining, 0)
        in_weight = dict.fromkeys(remaining, 0)
        for (source, target), weight in inside.items():
            if source in remaining and target in remaining:
                out_weight[source] += weight
                in_weight[target] += weight
        sinks = sorted(node for node in remaining if not out_weight[node])
        sources = sorted(node for node in remaining if not in_weight[node] and out_weight[node])
        if sinks:
            tail[:0] = sinks[:1]
            remaining.discard(sinks[0])
        elif sources:
            head.append(sources[0])
            remaining.discard(sources[0])
        else:
            best = max(sorted(remaining), key=lambda node: out_weight[node] - in_weight[node])
            head.append(best)
            remaining.discard(best)
    rank = {node: index for index, node in enumerate(head + tail)}
    return {pair for pair in inside if rank[pair[0]] > rank[pair[1]]}


def _line(text: str, offset: int) -> int:
    """1-based line of the statement at ``offset``; import patterns may start on separators."""
    end = min(len(text), offset + 4096)
    while offset < end and text[offset] in " \t\r\n;":
        offset += 1
    return text.count("\n", 0, offset) + 1


def collect_imports(
    root: Path, files: Sequence[Mapping[str, Any]], structure: Mapping[str, Any]
) -> ImportScan:
    """Read each supported source file once and record its in-project and external imports.

    Files are read through the bounded no-follow reader, within the per-file and total
    byte caps; only paths, import specifiers and line numbers are kept.
    """
    source = [
        row
        for row in files
        if row.get("file_category") == "source_code" and not row.get("is_binary")
    ][:MAX_FILES]
    scan = ImportScan(source=source, assigned={})
    if not source:
        return scan
    scan.assigned = assign_modules(source, structure)
    paths = [str(row["path"]) for row in source]
    resolver = _Resolver(root, paths, (str(row["path"]) for row in files))
    scan.rust_renames = resolver.rust_renames
    texts: dict[str, str] = {}
    total_bytes = 0
    for path in paths:
        suffix = PurePosixPath(path).suffix.lower()
        if suffix not in SUPPORTED_SUFFIXES:
            scan.unsupported += 1
            continue
        text = resolver.read(path) if total_bytes < MAX_MODULE_GRAPH_BYTES else None
        if text is None:
            scan.unreadable += 1
            continue
        total_bytes += len(text)
        texts[path] = text
        if suffix in _NAMESPACE:
            resolver.declare(path, text)
    scan.files_read = len(texts)
    # Qualified paths whose head names a local Rust module are first-party, not crates.
    rust_local = {
        PurePosixPath(path).parent.name if path.endswith("/mod.rs") else PurePosixPath(path).stem
        for path in texts
        if path.endswith(".rs")
    }
    scan.rust_local_modules = frozenset(rust_local)
    for path, text in texts.items():
        suffix = PurePosixPath(path).suffix.lower()
        family = _FAMILIES.get(suffix, "javascript")
        if suffix == ".rs":
            targets, missing = resolver.rust(path, text)
            seen = {spec.split("::", 1)[0] for spec, _, _ in missing}
            for match in _RUST_QUALIFIED.finditer(text):
                head = match.group(1)
                if head in seen or head in _RUST_LOCAL_HEADS or head in rust_local:
                    continue
                line_start = text.rfind("\n", 0, match.start()) + 1
                before = text[line_start : match.start()]
                if "//" in before or before.lstrip().startswith("*"):
                    continue  # a comment or doc comment, not code
                seen.add(head)
                scan.externals.append(
                    ExternalImport(path, family, head, _line(text, match.start()), inline=True)
                )
        elif suffix == ".py":
            targets, missing = resolver.python(path, text)
        elif suffix == ".go":
            targets, missing = resolver.go(path, text)
        elif suffix in _NAMESPACE:
            targets, missing = resolver.namespace(path, text)
            family = _NAMESPACE[suffix]
        elif suffix in _C_FAMILY:
            targets, missing = resolver.c_family(path, text)
            family = "c"
        else:
            targets, missing = resolver.javascript(path, text)
        scan.targets[path] = targets
        scan.external_counts[path] = len(missing)
        scan.externals.extend(
            ExternalImport(path, family, spec, _line(text, offset), type_only)
            for spec, offset, type_only in missing
        )
    return scan


_FAMILIES = {".rs": "rust", ".py": "python", ".go": "go"}
_RUST_LOCAL_HEADS = frozenset({"crate", "self", "super", "std", "core", "alloc", "r", "br"})


class _ModuleLinks:
    """Cross-module imports, counted by the role of the importing file."""

    def __init__(self) -> None:
        self.imports: Counter[tuple[str, str]] = Counter()
        self.roles: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
        self.examples: dict[tuple[str, str], dict[str, list[dict[str, str]]]] = defaultdict(
            lambda: defaultdict(list)
        )
        # Production files importing a `scripts/` or `tools/` file: a layering note.
        self.tooling: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
        self.tooling_counts: Counter[tuple[str, str]] = Counter()

    def add_import(self, pair: tuple[str, str], path: str, target: str, role: str) -> None:
        self.imports[pair] += 1
        self.roles[pair][role] += 1
        kept = self.examples[pair][role]
        if len(kept) < MAX_EXAMPLES:
            kept.append({"from": path, "to": target, "role": role})
        if role == PRODUCTION and source_role(target) == TOOLING:
            self.tooling_counts[pair] += 1
            if len(self.tooling[pair]) < MAX_EXAMPLES:
                self.tooling[pair].append({"from": path, "to": target})

    def role_counts(self, pair: tuple[str, str]) -> dict[str, int]:
        return {role: self.roles[pair][role] for role in ROLES if self.roles[pair][role]}

    def examples_for(self, pair: tuple[str, str]) -> list[dict[str, str]]:
        """Production examples first, so the reason an edge is graded is shown first."""
        by_role = self.examples.get(pair) or {}
        return [example for role in ROLES for example in by_role.get(role, [])][:MAX_EXAMPLES]

    def layering_notes(self) -> list[dict[str, Any]]:
        ranked = sorted(self.tooling_counts, key=lambda pair: (-self.tooling_counts[pair], pair))
        return [
            {
                "source": source_id,
                "target": target_id,
                "imports": self.tooling_counts[(source_id, target_id)],
                "examples": self.tooling[(source_id, target_id)],
            }
            for source_id, target_id in ranked[:MAX_LAYERING_NOTES]
        ]


def build_module_graph(
    root: Path,
    files: Sequence[Mapping[str, Any]],
    structure: Mapping[str, Any],
    *,
    call_links: Sequence[Mapping[str, Any]] = (),
    function_metrics: Mapping[str, int] | None = None,
    file_stats: Mapping[str, FileStat] | None = None,
    imports: ImportScan | None = None,
) -> dict[str, Any]:
    """Group source files into modules and connect them by resolved imports.

    Pass ``imports`` from :func:`collect_imports` to reuse an existing read of the files.
    """
    scan = imports if imports is not None else collect_imports(root, files, structure)
    source = scan.source
    limitations = [
        (
            "Modules are directories chosen to fit a readable budget; they are not verified "
            "architectural components or deployable services."
        ),
        (
            "Edges come from statically resolved import statements (and resolved call sites where "
            "available). Dynamic imports, dependency injection, reflection, HTTP/queue calls and "
            "generated code are not visible, so missing edges do not prove independence."
        ),
        (
            "Import patterns are line-anchored heuristics, not a full parser; imports inside "
            "comments or strings can occasionally be counted."
        ),
        (
            "Cycles are computed over production code only. An import from a test file, a build "
            "configuration (vite.config.*, webpack.config.* and similar) or a script under a "
            "scripts/ or tools/ folder is kept on its edge but never closes a cycle; the role "
            "is judged from the path alone."
        ),
        "No source text is retained; only relative file paths and counts are recorded.",
    ]
    if not source:
        return {
            "version": CONTRACT_VERSION,
            "status": "unavailable",
            "modules": [],
            "edges": [],
            "cycles": [],
            "non_production_edges": {"count": 0, "by_role": {}},
            "layering_notes": [],
            "coverage": {},
            "limitations": limitations,
        }
    assigned = scan.assigned
    unreadable, unsupported = scan.unreadable, scan.unsupported
    links = _ModuleLinks()
    internal: Counter[str] = Counter()
    resolved = unresolved = 0
    for path, targets in scan.targets.items():
        unresolved += scan.external_counts.get(path, 0)
        own = assigned[path][0]
        role = source_role(path)
        for target in dict.fromkeys(targets):
            resolved += 1
            other = assigned[target][0]
            if other == own:
                internal[own] += 1
                continue
            links.add_import((own, other), path, target, role)

    calls: Counter[tuple[str, str]] = Counter()
    production_calls: Counter[tuple[str, str]] = Counter()
    for link in call_links:
        left, right = assigned.get(str(link.get("source"))), assigned.get(str(link.get("target")))
        if left and right and left[0] != right[0]:
            count = int(link.get("calls") or 0)
            calls[(left[0], right[0])] += count
            if source_role(str(link.get("source"))) == PRODUCTION:
                production_calls[(left[0], right[0])] += count
    import_counts = links.imports

    members: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in source:
        members[assigned[str(row["path"])][0]].append(row)
    pairs = sorted(set(import_counts) | set(calls))
    is_test = {module: bool(_TEST_PATH.search(module + "/")) for module in members}
    # Only dependencies carried by production code close a cycle: an edge whose every
    # reference comes from a test, a build configuration or a tooling script is reported
    # separately and never graded.
    production_weights = {
        pair: links.roles[pair][PRODUCTION] + production_calls[pair]
        for pair in pairs
        if links.roles[pair][PRODUCTION] + production_calls[pair]
    }
    cycles = _cycles(
        sorted(module for module in members if not is_test[module]),
        (pair for pair in production_weights if not is_test[pair[0]] and not is_test[pair[1]]),
    )
    in_cycle = {
        (source_id, target_id)
        for component in cycles
        for source_id in component
        for target_id in component
        if (source_id, target_id) in production_weights
    }
    feedback = {
        pair for component in cycles for pair in _feedback_edges(component, production_weights)
    }
    fan_in: Counter[str] = Counter(target for _, target in pairs)
    fan_out: Counter[str] = Counter(source_id for source_id, _ in pairs)
    modules: list[dict[str, Any]] = []
    for module, rows in sorted(members.items()):
        module_paths = [str(row["path"]) for row in rows]
        languages = Counter(str(row.get("language") or "unknown") for row in rows)
        authors: Counter[str] = Counter()
        churn = 0
        periods: list[dict[str, Any]] = []
        for path in module_paths:
            stat = (file_stats or {}).get(path)
            if stat:
                authors.update(stat.author_lines)
                churn += stat.recent_commits
                if stat.period and stat.period not in periods:
                    periods.append(stat.period)
        degree = fan_in[module] + fan_out[module]
        modules.append(
            {
                "id": module,
                "project_id": assigned[module_paths[0]][1],
                "project_path": assigned[module_paths[0]][2],
                "files": len(rows),
                "loc": sum(int(row.get("loc") or 0) for row in rows),
                "languages": [name for name, _ in languages.most_common(2)],
                "is_test": is_test[module],
                "fan_in": fan_in[module],
                "fan_out": fan_out[module],
                "instability": round(fan_out[module] / degree, 2) if degree else None,
                "internal_imports": internal[module],
                "max_decision_score": max(
                    ((function_metrics or {}).get(path, 0) for path in module_paths), default=0
                )
                or None,
                "recent_commits": churn if file_stats is not None else None,
                "change_periods": periods,
                "author_accounts": len(authors) if file_stats is not None else None,
                "top_author_share": round(authors.most_common(1)[0][1] / sum(authors.values()), 2)
                if authors
                else None,
            }
        )
    edges = [
        {
            "source": source_id,
            "target": target_id,
            "imports": import_counts[(source_id, target_id)],
            "calls": calls[(source_id, target_id)],
            "production": (source_id, target_id) in production_weights,
            "roles": links.role_counts((source_id, target_id)),
            "in_cycle": (source_id, target_id) in in_cycle,
            "feedback": (source_id, target_id) in feedback,
            "examples": links.examples_for((source_id, target_id)),
        }
        for source_id, target_id in pairs
    ]
    non_production = [pair for pair in pairs if pair not in production_weights]
    return {
        "version": CONTRACT_VERSION,
        "status": "completed" if not unreadable and not unsupported else "partial",
        "modules": modules,
        "edges": edges,
        "cycles": cycles,
        "non_production_edges": {
            "count": len(non_production),
            "by_role": {
                role: sum(1 for pair in non_production if links.roles[pair][role])
                for role in ROLES
                if role != PRODUCTION
            },
        },
        "layering_notes": links.layering_notes(),
        "coverage": {
            "source_files": len(source),
            "files_read": len(source) - unreadable - unsupported,
            "files_unsupported_language": unsupported,
            "files_unreadable": unreadable,
            "imports_resolved_in_project": resolved,
            "imports_external_or_unresolved": unresolved,
            "cross_module_import_edges": len(import_counts),
        },
        "limitations": limitations,
    }
