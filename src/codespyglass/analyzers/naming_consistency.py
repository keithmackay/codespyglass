"""Duplicate file names and mixed file-naming conventions, from file paths alone.

Agents find code by searching for names. A basename that many directories share makes
"open utils.py" ambiguous, and one language mixing snake_case, kebab-case and camelCase
file names makes the name of a new or wanted file hard to guess. Only paths are read;
no file contents are opened.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import PurePosixPath

# A basename is "duplicated" once this many first-party source files carry it.
DUPLICATE_FILES = 3
# A language's convention mix is judged only once it has this many classifiable names.
CONVENTION_MIN_FILES = 10

# Names a language or framework asks for in every package, app or route folder: they are
# expected to repeat and cannot be renamed, so they are left out of both measures.
CONVENTIONAL_STEMS = frozenset(
    {
        # Languages and build tools
        "__init__", "__main__", "conftest", "index", "mod", "lib", "main", "doc",
        "package-info", "module-info", "readme", "setup", "build",
        # Django apps
        "models", "views", "urls", "apps", "admin", "tests", "serializers", "forms",
        # Next.js, Remix and SvelteKit routes
        "page", "layout", "route", "routes", "loading", "error", "not-found", "template",
        "default", "global-error", "middleware", "_index", "_layout", "+page", "+layout",
        "+server", "+error",
    }
)  # fmt: skip
# Folders whose file names a tool generates in sequence (0001_initial.py in every app).
CONVENTIONAL_FOLDERS = frozenset({"migrations"})

_SNAKE = re.compile(r"^[a-z0-9]+(_[a-z0-9]+)+$")
_KEBAB = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)+$")
_CAMEL = re.compile(r"^[a-z][a-z0-9]*([A-Z][a-z0-9]*)+$")
_PASCAL = re.compile(r"^[A-Z][a-z0-9]+([A-Z][a-z0-9]*)*$")


def stem(path: str) -> str:
    """The name before its first dot: ``Button.test.tsx`` -> ``Button``."""
    name = PurePosixPath(path).name
    return name if name.startswith(".") else name.partition(".")[0]


def is_conventional(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return stem(path).casefold() in CONVENTIONAL_STEMS or any(
        part.casefold() in CONVENTIONAL_FOLDERS for part in parts[:-1]
    )


def convention(name_stem: str) -> str | None:
    """The file-naming convention of a stem; None for one-word or unrecognised names.

    camelCase and PascalCase count as one family: many languages name type files in
    PascalCase and the rest in camelCase, and that pairing is not a mix.
    """
    # Test prefixes and suffixes follow the test runner, not the project's choice.
    core = re.sub(r"^tests?_|_(test|spec)$", "", name_stem)
    if _SNAKE.match(core):
        return "snake_case"
    if _KEBAB.match(core):
        return "kebab-case"
    if _CAMEL.match(core) or _PASCAL.match(core):
        return "camelCase/PascalCase"
    return None


@dataclass(frozen=True)
class LanguageMix:
    language: str
    classified: int
    dominant: str
    counts: dict[str, int]

    @property
    def minority(self) -> int:
        return self.classified - self.counts[self.dominant]


@dataclass(frozen=True)
class NamingSummary:
    files: int
    exempt: int
    duplicated_files: int
    duplicates: list[tuple[str, int]]
    languages: list[LanguageMix] = field(default_factory=list)

    @property
    def duplicate_share(self) -> float:
        return self.duplicated_files / self.files if self.files else 0.0

    @property
    def judged(self) -> int:
        return sum(mix.classified for mix in self.languages)

    @property
    def minority_share(self) -> float:
        judged = self.judged
        return sum(mix.minority for mix in self.languages) / judged if judged else 0.0


def summarize(files: Iterable[tuple[str, str]]) -> NamingSummary:
    """Summarise ``(path, language)`` pairs of first-party source files."""
    counted: list[tuple[str, str]] = []
    exempt = 0
    for path, language in files:
        if is_conventional(path):
            exempt += 1
        else:
            counted.append((path, language))
    basenames = Counter(PurePosixPath(path).name.casefold() for path, _ in counted)
    repeated = {name: count for name, count in basenames.items() if count >= DUPLICATE_FILES}
    duplicates = sorted(repeated.items(), key=lambda pair: (-pair[1], pair[0]))
    by_language: dict[str, Counter[str]] = defaultdict(Counter)
    for path, language in counted:
        label = convention(stem(path))
        if label is not None:
            by_language[language][label] += 1
    languages = []
    for language, counts in sorted(by_language.items()):
        classified = sum(counts.values())
        if classified < CONVENTION_MIN_FILES:
            continue
        dominant = max(sorted(counts), key=lambda label: counts[label])
        languages.append(LanguageMix(language, classified, dominant, dict(counts)))
    return NamingSummary(
        files=len(counted),
        exempt=exempt,
        duplicated_files=sum(repeated.values()),
        duplicates=duplicates,
        languages=languages,
    )
