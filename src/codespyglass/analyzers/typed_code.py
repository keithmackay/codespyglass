"""Measure the share of typed first-party code for the AI readiness section (#145).

Types let an agent check its own changes. Python is measured per function from the
files the Python pack parsed (re-read here with the standard-library parser, never
executed); JavaScript and TypeScript by the share of `.ts`/`.tsx` files; statically
typed languages count as typed. Strict-mode settings are read from local config
files. Nothing from the source or the config files is copied into the result.
"""

from __future__ import annotations

import ast
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.file_classification import counts_as_team_code, is_test_path
from codespyglass.languages.runner import SourceAnalysis

MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_CONFIG_BYTES = 512 * 1024
STRICT_SHARE = 0.2  # Part of the signal earned by strict type checking.

STATIC_LANGUAGES = frozenset({"C", "C++", "C/C++", "C#", "Go", "Java", "Kotlin", "Rust", "Scala"})
JS_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs"})
TS_SUFFIXES = frozenset({".ts", ".tsx", ".mts", ".cts"})

_TS_STRICT = re.compile(r'"strict"\s*:\s*true\b')
# A ``[name]`` or TOML ``[[name]]`` header; only the single-bracket form names a section.
_INI_SECTION = re.compile(r"^\s*(\[\[?)([^\]]+)\]\]?\s*$", re.MULTILINE)
# Strings first, so a "/*" or "//" inside a value (path aliases like "@/*") is kept.
# An unterminated string or block comment runs to the end of the input, so a hostile
# file is consumed in one linear pass rather than rescanned from every quote.
_JSONC_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"?|/\*.*?(?:\*/|\Z)|//[^\n]*', re.DOTALL)
_INI_STRICT = re.compile(r"^\s*strict\s*=\s*(true|1|yes|on)\b", re.IGNORECASE | re.MULTILINE)
_PYRIGHT_STRICT = re.compile(r"""["']?typeCheckingMode["']?\s*[:=]\s*["']strict["']""")


@dataclass
class LanguageShare:
    """Typed share of one language, weighted by its first-party file count."""

    language: str
    typed: int
    total: int
    unit: str
    files: int
    strict: bool | None = None
    flags: list[str] = field(default_factory=list)

    @property
    def share(self) -> float:
        return self.typed / self.total if self.total else 0.0


def _strip_jsonc_comments(text: str) -> str:
    return _JSONC_TOKEN.sub(lambda match: match[0] if match[0].startswith('"') else "", text)


def _read(root: Path, relative: str, limit: int) -> str | None:
    path = root / relative
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
            return None
        path.resolve().relative_to(root.resolve())
        return path.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None


def _annotated(function: ast.FunctionDef | ast.AsyncFunctionDef, method: bool) -> bool:
    arguments = function.args
    positional = [*arguments.posonlyargs, *arguments.args]
    # The receiver of a method (self, cls) is never annotated in typed code.
    if (
        method
        and positional
        and not any(
            isinstance(decorator, ast.Name) and decorator.id == "staticmethod"
            for decorator in function.decorator_list
        )
    ):
        positional = positional[1:]
    parameters = [*positional, *arguments.kwonlyargs]
    parameters += [extra for extra in (arguments.vararg, arguments.kwarg) if extra is not None]
    annotated = all(parameter.annotation is not None for parameter in parameters)
    # mypy --strict accepts a constructor with annotated parameters and no return type.
    if function.returns is None and method and function.name == "__init__":
        return annotated and bool(parameters)
    return function.returns is not None and annotated


def python_function_counts(text: str) -> tuple[int, int] | None:
    """(fully annotated, total) functions in one Python file, or None if it does not parse."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None
    typed = total = 0
    pending: list[tuple[ast.AST, bool]] = [(tree, False)]
    while pending:
        node, in_class = pending.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                total += 1
                typed += _annotated(child, in_class)
                pending.append((child, False))
            else:
                pending.append((child, isinstance(child, ast.ClassDef)))
    return typed, total


def _section(text: str, name: str) -> str | None:
    """The body of an INI- or TOML-style ``[name]`` section, or None when it is absent."""
    matches = list(_INI_SECTION.finditer(text))
    for index, match in enumerate(matches):
        if match.group(1) == "[" and match.group(2).strip() == name:
            end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
            return text[match.end() : end]
    return None


# (file, section or None for the whole file, checker, pattern that means strict)
_CHECKER_CONFIGS = (
    ("mypy.ini", "mypy", "mypy", _INI_STRICT),
    (".mypy.ini", "mypy", "mypy", _INI_STRICT),
    ("setup.cfg", "mypy", "mypy", _INI_STRICT),
    ("pyproject.toml", "tool.mypy", "mypy", _INI_STRICT),
    ("pyrightconfig.json", None, "pyright", _PYRIGHT_STRICT),
    ("pyproject.toml", "tool.pyright", "pyright", _PYRIGHT_STRICT),
)


def python_checker_flags(root: Path) -> tuple[bool, list[str]]:
    """Whether mypy or pyright runs in strict mode, and the configuration found."""
    flags: list[str] = []
    strict = False
    for name, section, checker, pattern in _CHECKER_CONFIGS:
        text = _read(root, name, MAX_CONFIG_BYTES)
        body = text if text is None or section is None else _section(text, section)
        if body is None:
            continue
        found = bool(pattern.search(body))
        flags.append(f"{checker} {'strict' if found else 'not strict'} ({name})")
        strict = strict or found
    return strict, flags


def _python(
    root: Path, analyses: Sequence[SourceAnalysis]
) -> tuple[LanguageShare | None, list[tuple[str, float]]]:
    per_file: list[tuple[str, int, int]] = []
    for analysis in analyses:
        if (
            analysis.language.casefold() != "python"
            or analysis.functions is None
            or not counts_as_team_code(analysis.path, analysis.source_origin)
            or is_test_path(analysis.path)
        ):
            continue
        text = _read(root, analysis.path, MAX_SOURCE_BYTES)
        counts = python_function_counts(text) if text is not None else None
        if counts is not None and counts[1]:
            per_file.append((analysis.path, *counts))
    if not per_file:
        return None, []
    strict, flags = python_checker_flags(root)
    share = LanguageShare(
        "Python",
        sum(typed for _, typed, _ in per_file),
        sum(total for _, _, total in per_file),
        "function(s) fully annotated",
        len(per_file),
        strict,
        flags or ["no mypy or pyright configuration found"],
    )
    ranked = [(path, typed / total) for path, typed, total in per_file if typed < total]
    return share, ranked


def _typescript(
    root: Path, items: Sequence[FileInventory], source: Sequence[FileInventory]
) -> tuple[LanguageShare | None, list[tuple[str, float]]]:
    scripts = [
        item.path
        for item in source
        if PurePosixPath(item.path).suffix.casefold() in JS_SUFFIXES | TS_SUFFIXES
        and not is_test_path(item.path)
        # Declaration stubs describe code; they are not the code being typed.
        and not item.path.casefold().endswith((".d.ts", ".d.mts", ".d.cts"))
    ]
    if not scripts:
        return None, []
    typed = [path for path in scripts if PurePosixPath(path).suffix.casefold() in TS_SUFFIXES]
    configs = sorted(
        item.path
        for item in items
        if counts_as_team_code(item.path)
        and re.fullmatch(r"tsconfig(\.[\w.-]+)?\.json", PurePosixPath(item.path).name)
    )
    strict_configs = [
        path
        for path in configs
        if _TS_STRICT.search(_strip_jsonc_comments(_read(root, path, MAX_CONFIG_BYTES) or ""))
    ]
    flags = [f"strict: true ({path})" for path in strict_configs]
    flags += [f"not strict ({path})" for path in configs if path not in strict_configs]
    share = LanguageShare(
        "JavaScript/TypeScript",
        len(typed),
        len(scripts),
        "file(s) TypeScript",
        len(scripts),
        bool(strict_configs),
        flags or ["no tsconfig.json found"],
    )
    totals = Counter(str(PurePosixPath(path).parent) for path in scripts)
    typed_dirs = Counter(str(PurePosixPath(path).parent) for path in typed)
    ranked = [
        (f"{directory}/", typed_dirs[directory] / count)
        for directory, count in totals.items()
        if typed_dirs[directory] < count
    ]
    return share, ranked


def measure_typed_code(
    root: Path,
    items: Sequence[FileInventory],
    source: Sequence[FileInventory],
    analyses: Sequence[SourceAnalysis],
) -> tuple[list[LanguageShare], list[tuple[str, float]]]:
    """Per-language typed shares and the modules with the lowest share, lowest first.

    ``items`` is the whole inventory, ``source`` its first-party source files; ``analyses`` the parsed files.
    """
    shares: list[LanguageShare] = []
    ranked: list[tuple[str, float]] = []
    for measured, found in (_python(root, analyses), _typescript(root, items, source)):
        if measured is not None:
            shares.append(measured)
            ranked.extend(found)
    static = Counter(item.language for item in source if item.language in STATIC_LANGUAGES)
    for language, count in sorted(static.items()):
        shares.append(LanguageShare(language, count, count, "file(s), statically typed", count))
    ranked.sort(key=lambda pair: (pair[1], pair[0]))
    return shares, ranked
