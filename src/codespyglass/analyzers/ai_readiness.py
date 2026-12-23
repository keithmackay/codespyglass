"""Score how easy a repository is for AI coding agents to work in.

Every signal is measured locally and deterministically from file names, sizes and the
parsed-function data the scan already has. Agent-guide and README files are read, and
first-party source files are read for their import statements only; no text from them is
copied into the result: the section records checks passed, counts, paths and thresholds.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from codespyglass.analyzers.import_edges import (
    FILE_LEVEL_LANGUAGES,
    FILE_LEVEL_SUFFIXES,
    PACKAGE_LEVEL_LANGUAGES,
    PACKAGE_LEVEL_SUFFIXES,
    file_import_graph,
)
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.file_classification import classify_file, counts_as_team_code, is_test_path
from codespyglass.insights.module_graph import (
    MAX_FILES,
    MAX_MODULE_GRAPH_BYTES,
    _cycles,
    _feedback_edges,
)
from codespyglass.insights.path_roles import PRODUCTION, source_role
from codespyglass.languages.runner import SourceAnalysis

CONTRACT_VERSION = "1.1"
# A rough, language-neutral estimate: about four bytes of source per model token.
BYTES_PER_TOKEN = 4
TOKEN_THRESHOLDS = (10_000, 25_000, 50_000)
GUIDE_TOKEN_LIMIT = 8_000
LONG_FUNCTION_LINES = 100
DEEP_NESTING = 4
FLAT_DIRECTORY_FILES = 50
MAX_GUIDE_BYTES = 512 * 1024
LIST_LIMIT = 10
# Import structure: a file is an outlier when its fan-in (or fan-out) is above both the
# 95th percentile of the repository's files and this floor.
FAN_PERCENTILE = 0.95
FAN_FLOOR = 20
# Cut suggestions use a greedy ordering that is quadratic in the cycle's size.
MAX_CUT_CYCLE = 300
CUTS_PER_CYCLE = 3
CYCLE_MEMBERS_SHOWN = 5
IMPORT_CAVEAT = (
    "Heuristic from static resolution of module-level imports that name one file; "
    "deferred imports (Python imports inside functions or classes or under TYPE_CHECKING; "
    "JS/TS type-only imports, dynamic import() and require() on an indented line) are "
    "excluded, and dynamic loading, reflection and dependency injection are not seen."
)

AGENT_GUIDE_NAMES = frozenset(
    {"agents.md", "claude.md", "gemini.md", ".cursorrules", ".windsurfrules"}
)
# Hidden locations are checked directly: a default scan does not inventory hidden files.
HIDDEN_GUIDES = (".cursorrules", ".windsurfrules", ".github/copilot-instructions.md")
LOCKFILES = frozenset(
    {
        "uv.lock", "poetry.lock", "pdm.lock", "pipfile.lock", "package-lock.json", "yarn.lock",
        "pnpm-lock.yaml", "bun.lockb", "bun.lock", "cargo.lock", "go.sum", "gemfile.lock",
        "composer.lock", "packages.lock.json", "gradle.lockfile", "mix.lock", "pubspec.lock",
    }
)  # fmt: skip
VERSION_PINS = (
    ".tool-versions", ".python-version", ".nvmrc", ".node-version", ".ruby-version",
    "rust-toolchain", "rust-toolchain.toml", "global.json", ".mise.toml", "mise.toml",
    ".sdkmanrc", "go.mod",
)  # fmt: skip
CI_PATHS = (
    ".github/workflows", ".gitlab-ci.yml", "azure-pipelines.yml", ".circleci", "Jenkinsfile",
    "bitbucket-pipelines.yml", ".buildkite", ".travis.yml", ".drone.yml",
)  # fmt: skip
HOOK_PATHS = (".pre-commit-config.yaml", ".husky", "lefthook.yml", ".lefthook.yml")
LINT_CONFIG = (
    "ruff.toml", ".ruff.toml", ".flake8", ".pylintrc", "mypy.ini", ".editorconfig",
    ".eslintrc", ".eslintrc.js", ".eslintrc.cjs", ".eslintrc.json", ".eslintrc.yml",
    "eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", ".prettierrc",
    ".prettierrc.json", "prettier.config.js", "biome.json", ".golangci.yml", ".golangci.yaml",
    "rustfmt.toml", ".rustfmt.toml", "clippy.toml", ".rubocop.yml", ".stylelintrc",
    ".swiftlint.yml", "phpcs.xml", "checkstyle.xml", ".clang-format", ".clang-tidy",
)  # fmt: skip
PYPROJECT_LINT = re.compile(r"^\[tool\.(ruff|black|mypy|pylint|isort|flake8)\b", re.MULTILINE)

_FENCE = re.compile(r"```[^\n]*\n(.*?)```", re.DOTALL)
_INLINE = re.compile(r"`([^`\n]{1,200})`")
_TEST_WORDS = re.compile(
    r"\b(test|tests|pytest|jest|vitest|rspec|phpunit|tox|nox|ctest|mocha|unittest)\b", re.IGNORECASE
)
_CHECK_WORDS = re.compile(
    r"\b(lint|ruff|eslint|flake8|mypy|pylint|prettier|black|fmt|format|clippy|tsc|"
    r"build|typecheck|check|vet|golangci-lint)\b",
    re.IGNORECASE,
)
_LAYOUT_HEADING = re.compile(
    r"^#{1,4}\s.*\b(layout|structure|architecture|directories|directory|modules|"
    r"code map|project map|repository map|where things are)\b",
    re.IGNORECASE | re.MULTILINE,
)
_PATH_LIKE = re.compile(r"^[A-Za-z0-9_.@-][A-Za-z0-9_./@-]*$")
_PATH_SUFFIX = re.compile(r"\.[A-Za-z0-9]{1,6}$")
_FILE_SUFFIXES = frozenset(
    [
        "md",
        "mdc",
        "txt",
        "rst",
        "py",
        "pyi",
        "ts",
        "tsx",
        "js",
        "jsx",
        "mjs",
        "cjs",
        "json",
        "toml",
        "yaml",
        "yml",
        "ini",
        "cfg",
        "lock",
        "sh",
        "ps1",
        "go",
        "rs",
        "java",
        "kt",
        "cs",
        "rb",
        "php",
        "swift",
        "c",
        "h",
        "cpp",
        "hpp",
        "html",
        "css",
        "scss",
        "sql",
        "xml",
        "gradle",
    ]
)

WEIGHTS = {
    "agent_guidance": 20,
    "file_size": 15,
    "function_size": 15,
    "directory_layout": 5,
    "module_docs": 10,
    "tests": 15,
    "deterministic_setup": 10,
    "guard_rails": 10,
    "import_structure": 10,
}
LABELS = {
    "agent_guidance": "Agent guidance",
    "file_size": "Files fit in context",
    "function_size": "Function length and nesting",
    "directory_layout": "Directory layout",
    "module_docs": "Module documentation",
    "tests": "Tests an agent can run",
    "deterministic_setup": "Deterministic setup",
    "guard_rails": "Guard rails",
    "import_structure": "Import cycles and hub files",
}
NOT_MEASURED = (
    "Change coupling and commit hotspots from Git history",
    "Share of typed code (annotations, TypeScript strictness)",
    "Naming consistency and duplicate file names",
    "Test run time (project tests are never executed)",
    "Clarity of the agent guide's prose (needs an optional LLM pass)",
)


def grade_for(score: float) -> str:
    for floor, letter in ((85, "A"), (70, "B"), (55, "C"), (40, "D")):
        if score >= floor:
            return letter
    return "F"


def _tokens(size: int) -> int:
    return (size + BYTES_PER_TOKEN - 1) // BYTES_PER_TOKEN


def _signal(
    signal_id: str,
    fraction: float | None,
    measurement: str,
    threshold: str,
    actions: Iterable[str] = (),
    evidence: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    weight = WEIGHTS[signal_id]
    fraction = None if fraction is None else max(0.0, min(1.0, fraction))
    row = {
        "id": signal_id,
        "label": LABELS[signal_id],
        "weight": weight,
        "status": (
            "not_assessed"
            if fraction is None
            else "met"
            if fraction >= 0.999
            else "partial"
            if fraction > 0
            else "not_met"
        ),
        "points": None if fraction is None else round(weight * fraction, 1),
        "measurement": measurement,
        "threshold": threshold,
        "actions": list(actions),
    }
    if evidence is not None:
        row["evidence"] = dict(evidence)
    return row


def _safe_file(root: Path, relative: str) -> Path | None:
    path = root / relative
    try:
        if path.is_symlink() or not path.is_file():
            return None
        path.resolve().relative_to(root.resolve())
    except (OSError, ValueError):
        return None
    return path


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_GUIDE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _exists(root: Path, relative: str) -> bool:
    path = root / relative
    try:
        return not path.is_symlink() and path.exists()
    except OSError:
        return False


def _command_text(text: str) -> str:
    return "\n".join([*_FENCE.findall(text), *_INLINE.findall(text)])


def _broken_references(
    text: str, guide: str, root: Path, basenames: frozenset[str] = frozenset()
) -> list[str]:
    """Backticked relative paths in a guide that resolve to nothing in the repository."""
    base = PurePosixPath(guide).parent
    missing: list[str] = []
    for span in _INLINE.findall(text):
        candidate = span.strip().rstrip("/")
        if not _PATH_LIKE.match(candidate) or candidate.startswith(("-", "@")):
            continue
        parts = PurePosixPath(candidate).parts
        suffix = _PATH_SUFFIX.search(candidate)
        known_file = suffix is not None and suffix.group(0)[1:].casefold() in _FILE_SUFFIXES
        # A slash path counts only when its first folder exists here (not a Git ref or a
        # package name); a bare name only when it carries a known file extension.
        anchored = len(parts) > 1 and (
            _exists(root, parts[0]) or _exists(root, str(base / parts[0]))
        )
        if ".." in parts or not (anchored or (len(parts) == 1 and known_file)):
            continue
        if _exists(root, candidate) or _exists(root, str(base / candidate)):
            continue
        # Guides often name a file without its folder; any file of that name counts.
        if len(parts) == 1 and candidate.casefold() in basenames:
            continue
        if candidate not in missing:
            missing.append(candidate)
    return missing


def _agent_guidance(root: Path, items: Sequence[FileInventory]) -> dict[str, Any]:
    guides = sorted(
        {
            item.path
            for item in items
            if PurePosixPath(item.path).name.casefold() in AGENT_GUIDE_NAMES
            and counts_as_team_code(item.path)
        }
        | {path for path in HIDDEN_GUIDES if _safe_file(root, path)}
    )
    if not guides:
        return _signal(
            "agent_guidance",
            0.0,
            "No agent guide found (AGENTS.md, CLAUDE.md, GEMINI.md, .cursorrules, "
            ".github/copilot-instructions.md).",
            "An agent guide exists and states test and check commands, the layout, "
            f"stays under {GUIDE_TOKEN_LIMIT:,} estimated tokens and names only paths that exist.",
            ["Add an AGENTS.md that states the test, lint and build commands and the layout."],
        )
    basenames = frozenset(PurePosixPath(item.path).name.casefold() for item in items)
    commands: list[str] = []
    headings = False
    oversized: list[str] = []
    broken: list[str] = []
    for guide in guides:
        path = _safe_file(root, guide)
        text = _read_text(path) if path else None
        if text is None:
            # Over the read limit or unreadable: it cannot be a small, usable guide.
            oversized.append(guide)
            continue
        commands.append(_command_text(text))
        headings = headings or bool(_LAYOUT_HEADING.search(text))
        if _tokens(len(text.encode("utf-8"))) > GUIDE_TOKEN_LIMIT:
            oversized.append(guide)
        broken.extend(
            ref for ref in _broken_references(text, guide, root, basenames) if ref not in broken
        )
    joined = "\n".join(commands)
    checks = {
        "states a test command": bool(_TEST_WORDS.search(joined)),
        "states a lint, format or build command": bool(_CHECK_WORDS.search(joined)),
        "describes the layout": headings,
        f"each file under {GUIDE_TOKEN_LIMIT:,} estimated tokens": not oversized,
        "names only paths that exist": not broken,
    }
    passed = [name for name, ok in checks.items() if ok]
    actions: list[str] = []
    if not checks["states a test command"]:
        actions.append(f"State the single test command in {guides[0]}.")
    if not checks["states a lint, format or build command"]:
        actions.append(f"State the lint, format and build commands in {guides[0]}.")
    if not headings:
        actions.append(f"Add a short layout section to {guides[0]} naming the main directories.")
    if oversized:
        actions.append("Trim or split oversized agent guides: " + ", ".join(oversized) + ".")
    if broken:
        shown = ", ".join(broken[:LIST_LIMIT])
        actions.append(f"Fix agent-guide references to paths that do not exist: {shown}.")
    return _signal(
        "agent_guidance",
        (1 + len(passed)) / (1 + len(checks)),
        f"{len(guides)} guide file(s): {', '.join(guides[:LIST_LIMIT])}. "
        f"{len(passed)} of {len(checks)} quality checks pass"
        + (f" ({', '.join(passed)})" if passed else "")
        + "."
        + (f" {len(broken)} referenced path(s) not found." if broken else ""),
        "A guide exists and passes: " + "; ".join(checks) + ".",
        actions,
    )


def _team_source(items: Sequence[FileInventory]) -> list[FileInventory]:
    return [
        item
        for item in items
        if not item.is_binary
        and counts_as_team_code(item.path)
        and classify_file(item).category == "source_code"
    ]


def _file_size(source: Sequence[FileInventory]) -> dict[str, Any]:
    threshold = (
        f"At most 1% of first-party source files over {TOKEN_THRESHOLDS[0]:,} estimated tokens "
        f"and none over {TOKEN_THRESHOLDS[-1]:,} (partial credit up to 5%)."
    )
    if not source:
        return _signal("file_size", None, "No first-party source files were found.", threshold)
    tokens = {item.path: _tokens(item.bytes) for item in source}
    over = {limit: sum(value > limit for value in tokens.values()) for limit in TOKEN_THRESHOLDS}
    share = over[TOKEN_THRESHOLDS[0]] / len(source)
    fraction = 1.0 if share <= 0.01 else 0.5 if share <= 0.03 else 0.25 if share <= 0.05 else 0.0
    if over[TOKEN_THRESHOLDS[-1]]:
        fraction = min(fraction, 0.5)
    largest = sorted(tokens.items(), key=lambda pair: (-pair[1], pair[0]))
    to_split = [path for path, value in largest if value > TOKEN_THRESHOLDS[0]][:LIST_LIMIT]
    return _signal(
        "file_size",
        fraction,
        f"{len(source):,} first-party source file(s); "
        + ", ".join(f"{count} over {limit // 1000}k tokens" for limit, count in over.items())
        + f" ({share:.1%} over {TOKEN_THRESHOLDS[0] // 1000}k). Largest: "
        + ", ".join(f"{path} (~{value:,})" for path, value in largest[:5])
        + ".",
        threshold,
        [f"Split the largest hand-written files: {', '.join(to_split)}."] if to_split else [],
    )


def _function_size(analyses: Sequence[SourceAnalysis]) -> dict[str, Any]:
    threshold = (
        f"At most 2% of first-party functions over {LONG_FUNCTION_LINES} lines or nested "
        f"deeper than {DEEP_NESTING} (partial credit up to 6%)."
    )
    flagged: Counter[str] = Counter()
    total = 0
    for analysis in analyses:
        if not analysis.functions or not counts_as_team_code(analysis.path, analysis.source_origin):
            continue
        for function in analysis.functions:
            total += 1
            if function.physical_lines > LONG_FUNCTION_LINES or function.nesting > DEEP_NESTING:
                flagged[analysis.path] += 1
    if not total:
        return _signal(
            "function_size",
            None,
            "No parsed function data: the code-quality section was not run or no supported "
            "first-party language was parsed.",
            threshold,
        )
    count = sum(flagged.values())
    share = count / total
    fraction = 1.0 if share <= 0.02 else 0.5 if share <= 0.04 else 0.25 if share <= 0.06 else 0.0
    worst = [path for path, _ in sorted(flagged.items(), key=lambda pair: (-pair[1], pair[0]))]
    return _signal(
        "function_size",
        fraction,
        f"{count:,} of {total:,} parsed function(s) ({share:.1%}) are long or deeply nested.",
        threshold,
        [f"Break up long or deeply nested functions in: {', '.join(worst[:LIST_LIMIT])}."]
        if worst
        else [],
    )


def _directory_layout(source: Sequence[FileInventory]) -> dict[str, Any]:
    threshold = (
        f"No directory holds more than {FLAT_DIRECTORY_FILES} first-party source files directly "
        "(partial credit while such directories hold under 25% of the files)."
    )
    if not source:
        return _signal(
            "directory_layout", None, "No first-party source files were found.", threshold
        )
    per_directory = Counter(str(PurePosixPath(item.path).parent) for item in source)
    flat = sorted(
        (directory for directory, count in per_directory.items() if count > FLAT_DIRECTORY_FILES),
        key=lambda directory: (-per_directory[directory], directory),
    )
    share = sum(per_directory[directory] for directory in flat) / len(source)
    fraction = 1.0 if not flat else 0.5 if share < 0.25 else 0.0
    return _signal(
        "directory_layout",
        fraction,
        f"{len(per_directory):,} source directories; {len(flat)} hold more than "
        f"{FLAT_DIRECTORY_FILES} files directly"
        + (f": {', '.join(f'{d} ({per_directory[d]})' for d in flat[:5])}" if flat else "")
        + ".",
        threshold,
        [f"Group files in very large flat directories into modules: {', '.join(flat[:5])}."]
        if flat
        else [],
    )


def _module_docs(
    root: Path, items: Sequence[FileInventory], source: Sequence[FileInventory]
) -> dict[str, Any]:
    readmes = {
        str(PurePosixPath(item.path).parent)
        for item in items
        if PurePosixPath(item.path).stem.casefold() == "readme"
    }
    modules = sorted(
        {
            PurePosixPath(item.path).parts[0]
            for item in source
            if len(PurePosixPath(item.path).parts) > 1 and not is_test_path(item.path)
        }
    )
    # A module may document itself one level down (src/<package>/README.md).
    documented = [
        module
        for module in modules
        if any(directory == module or directory.startswith(f"{module}/") for directory in readmes)
    ]
    undocumented = [module for module in modules if module not in documented]
    architecture = any(
        part.casefold() in {"adr", "adrs", "decisions", "architecture"}
        or PurePosixPath(item.path).stem.casefold() == "architecture"
        for item in items
        for part in PurePosixPath(item.path).parts
    )
    root_readme = "." in readmes
    share = len(documented) / len(modules) if modules else 1.0
    fraction = (0.5 if root_readme else 0.0) + 0.3 * share + (0.2 if architecture else 0.0)
    actions: list[str] = []
    if not root_readme:
        actions.append("Add a root README that says what the project is and how to run it.")
    if undocumented:
        actions.append(
            f"Add a README to the modules without one: {', '.join(undocumented[:LIST_LIMIT])}."
        )
    if not architecture:
        actions.append("Add an architecture note or a decision-record folder (docs/adr).")
    return _signal(
        "module_docs",
        fraction,
        f"Root README {'present' if root_readme else 'missing'}; "
        f"{len(documented)} of {len(modules)} top-level code module(s) have a README; "
        f"architecture or decision records {'present' if architecture else 'not found'}.",
        "A root README, a README in every top-level code module, and an architecture "
        "or decision-record document.",
        actions,
    )


def _documented_test_command(root: Path, items: Sequence[FileInventory]) -> bool:
    names = AGENT_GUIDE_NAMES | {"readme.md", "contributing.md", "development.md"}
    candidates = [
        item.path
        for item in items
        if PurePosixPath(item.path).name.casefold() in names
        and len(PurePosixPath(item.path).parts) <= 2
    ] + [path for path in HIDDEN_GUIDES if _safe_file(root, path)]
    for relative in candidates:
        path = _safe_file(root, relative)
        text = _read_text(path) if path else None
        if text and _TEST_WORDS.search(_command_text(text)):
            return True
    return False


def _tests(
    root: Path, items: Sequence[FileInventory], source: Sequence[FileInventory]
) -> dict[str, Any]:
    tests = [item for item in source if is_test_path(item.path)]
    code = len(source) - len(tests)
    ratio = len(tests) / code if code else 0.0
    documented = _documented_test_command(root, items)
    fraction = (
        (0.4 if tests else 0.0)
        + (0.3 if ratio >= 0.2 else 0.15 if ratio >= 0.05 else 0.0)
        + (0.3 if documented else 0.0)
    )
    actions: list[str] = []
    if not tests:
        actions.append("Add automated tests next to the code they cover.")
    elif ratio < 0.2:
        actions.append(f"Raise the test-to-code file ratio (now {ratio:.2f}, target 0.20).")
    if not documented:
        actions.append("Document one command that runs the tests in the README or agent guide.")
    return _signal(
        "tests",
        fraction,
        f"{len(tests):,} test file(s) for {code:,} source file(s) (ratio {ratio:.2f}); "
        f"test command {'documented' if documented else 'not found'} in the README or agent guide.",
        "Tests exist, a test-to-code file ratio of at least 0.20, and a documented test command. "
        "Run time is not measured.",
        actions,
    )


def _names(items: Sequence[FileInventory], root: Path, wanted: Iterable[str]) -> list[str]:
    present = {item.path.casefold() for item in items} | {
        PurePosixPath(item.path).name.casefold() for item in items if "/" not in item.path
    }
    return [name for name in wanted if name.casefold() in present or _exists(root, name)]


def _deterministic_setup(root: Path, items: Sequence[FileInventory]) -> dict[str, Any]:
    locks = sorted(
        {item.path for item in items if PurePosixPath(item.path).name.casefold() in LOCKFILES}
    )
    pins = _names(items, root, VERSION_PINS)
    bootstrap = _names(
        items, root, ("Makefile", "justfile", "Taskfile.yml", "scripts/bootstrap", "scripts/setup")
    ) + [name for name in (".devcontainer", "devcontainer.json") if _exists(root, name)]
    fraction = (0.5 if locks else 0.0) + (0.25 if pins else 0.0) + (0.25 if bootstrap else 0.0)
    actions: list[str] = []
    if not locks:
        actions.append("Commit a dependency lockfile so installs are reproducible.")
    if not pins:
        actions.append("Pin tool versions (.tool-versions, .python-version, .nvmrc or similar).")
    if not bootstrap:
        actions.append(
            "Add a one-command bootstrap (Makefile target, task runner or dev container)."
        )
    return _signal(
        "deterministic_setup",
        fraction,
        f"Lockfiles: {', '.join(locks[:5]) or 'none'}; version pins: {', '.join(pins) or 'none'}; "
        f"bootstrap: {', '.join(bootstrap) or 'none'}.",
        "A lockfile, pinned tool versions and a one-command bootstrap.",
        actions,
    )


def _guard_rails(root: Path, items: Sequence[FileInventory]) -> dict[str, Any]:
    ci = [path for path in CI_PATHS if _exists(root, path)]
    hooks = [path for path in HOOK_PATHS if _exists(root, path)]
    linters = _names(items, root, LINT_CONFIG)
    pyproject = _safe_file(root, "pyproject.toml")
    text = _read_text(pyproject) if pyproject else None
    if text and PYPROJECT_LINT.search(text):
        linters.append("pyproject.toml [tool.*]")
    if _safe_file(root, "package.json"):
        package = _read_text(root / "package.json") or ""
        if re.search(r'"(eslintConfig|prettier|lint)"\s*:', package):
            linters.append("package.json")
    fraction = (0.4 if ci else 0.0) + (0.3 if hooks else 0.0) + (0.3 if linters else 0.0)
    actions: list[str] = []
    if not ci:
        actions.append("Run the tests and checks in CI on every pull request.")
    if not hooks:
        actions.append("Add a pre-commit or pre-push hook that runs the formatter and linter.")
    if not linters:
        actions.append("Configure a linter and formatter so mistakes are caught mechanically.")
    return _signal(
        "guard_rails",
        fraction,
        f"CI: {', '.join(ci) or 'none'}; hooks: {', '.join(hooks) or 'none'}; "
        f"lint or format config: {', '.join(linters[:5]) or 'none'}.",
        "CI configuration, a pre-commit or pre-push hook, and a configured linter or formatter.",
        actions,
    )


def _percentile(values: Sequence[int], share: float) -> int:
    """Nearest-rank percentile; ``values`` must be non-empty."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(share * len(ordered)) - 1)]


def _outliers(degree: Counter[str], nodes: Sequence[str]) -> tuple[int, list[tuple[str, int]]]:
    limit = max(FAN_FLOOR, _percentile([degree[node] for node in nodes], FAN_PERCENTILE))
    ranked = sorted(
        ((node, degree[node]) for node in nodes if degree[node] > limit),
        key=lambda pair: (-pair[1], pair[0]),
    )
    return limit, ranked


def _import_structure(root: Path, items: Sequence[FileInventory]) -> dict[str, Any]:
    """Import cycles and fan-in/fan-out outliers between first-party production files.

    Edges come from :mod:`codespyglass.analyzers.import_edges`: module-level imports that
    resolve to one specific file. Package-level languages (Go, C#) are not measured at
    file level. Cycles use the module graph's iterative Tarjan search; only paths and
    counts are kept.
    """
    threshold = (
        "No import cycle between first-party production files (half credit while cycles "
        "cover at most 5% of the files), and at most 1% of the files with a fan-in or fan-out "
        f"above both the {FAN_PERCENTILE:.0%} percentile and {FAN_FLOOR} (half credit up to 3%)."
    )
    production = [
        item
        for item in _team_source(items)
        if not is_test_path(item.path) and source_role(item.path) == PRODUCTION
    ]

    def suffix(item: FileInventory) -> str:
        return PurePosixPath(item.path).suffix.lower()

    supported = sorted(
        (item for item in production if suffix(item) in FILE_LEVEL_SUFFIXES),
        key=lambda item: item.path,
    )
    package_level = Counter(
        item.language for item in production if suffix(item) in PACKAGE_LEVEL_SUFFIXES
    )
    skipped = Counter(
        item.language
        for item in production
        if suffix(item) not in FILE_LEVEL_SUFFIXES | PACKAGE_LEVEL_SUFFIXES
    )

    def listed(counts: Counter[str]) -> str:
        return ", ".join(f"{language} ({count})" for language, count in sorted(counts.items()))

    skipped_text = (
        f" Not measured at file level (imports name packages or namespaces, not files): "
        f"{listed(package_level)}."
        if package_level
        else ""
    ) + (f" Not assessed (no import extraction): {listed(skipped)}." if skipped else "")
    if not supported:
        return _signal(
            "import_structure",
            None,
            "No first-party production source in a language whose imports resolve to files "
            f"({FILE_LEVEL_LANGUAGES}).{skipped_text} {IMPORT_CAVEAT}",
            threshold,
        )
    try:
        graph = file_import_graph(
            root, [item.path for item in supported[:MAX_FILES]], [item.path for item in items]
        )
    except Exception as exc:  # noqa: BLE001 - one failed signal must not fail the section
        return _signal(
            "import_structure",
            None,
            f"Import extraction failed ({type(exc).__name__}).{skipped_text}",
            threshold,
        )
    nodes = graph.nodes
    if not nodes:
        return _signal(
            "import_structure", None, f"No source file could be read.{skipped_text}", threshold
        )
    node_set = frozenset(nodes)
    # A file importing itself is not a dependency between files and is ignored.
    edges = sorted(
        (source, target)
        for source, target in graph.edges
        if source != target and source in node_set and target in node_set
    )
    fan_in: Counter[str] = Counter(target for _, target in edges)
    fan_out: Counter[str] = Counter(source for source, _ in edges)
    cycles = _cycles(nodes, edges)
    member = {node: index for index, cycle in enumerate(cycles) for node in cycle}
    inside: dict[int, dict[tuple[str, str], int]] = {}
    for source, target in edges:
        index = member.get(source)
        if index is not None and index < LIST_LIMIT and member.get(target) == index:
            inside.setdefault(index, {})[(source, target)] = 1
    cycle_rows: list[dict[str, Any]] = [
        {
            "size": len(cycle),
            "files": cycle[:LIST_LIMIT],
            "cut": [
                {"from": source, "to": target}
                for source, target in sorted(_feedback_edges(cycle, inside.get(index, {})))[
                    :CUTS_PER_CYCLE
                ]
            ]
            if len(cycle) <= MAX_CUT_CYCLE
            else [],
        }
        for index, cycle in enumerate(cycles[:LIST_LIMIT])
    ]
    in_limit, hubs = _outliers(fan_in, nodes)
    out_limit, spreaders = _outliers(fan_out, nodes)
    in_cycles = len(member)
    cycle_share = in_cycles / len(nodes)
    outlier_share = len({path for path, _ in hubs + spreaders}) / len(nodes)
    cycle_part = 1.0 if not cycles else 0.5 if cycle_share <= 0.05 else 0.0
    outlier_part = 1.0 if outlier_share <= 0.01 else 0.5 if outlier_share <= 0.03 else 0.0
    languages = sorted(
        {item.language for item in supported if item.path in node_set}, key=str.casefold
    )
    actions: list[str] = []
    for row in cycle_rows[:CYCLE_MEMBERS_SHOWN]:
        files = row["files"][:CYCLE_MEMBERS_SHOWN]
        more = ", …" if row["size"] > len(files) else ""
        cut = (
            " Start by removing " + "; ".join(f"{c['from']} → {c['to']}" for c in row["cut"]) + "."
            if row["cut"]
            else ""
        )
        actions.append(
            f"Break the import cycle among {row['size']} files ({', '.join(files)}{more}).{cut}"
        )
    if hubs:
        shown = ", ".join(f"{path} ({count})" for path, count in hubs[:LIST_LIMIT])
        actions.append(f"Split or narrow the most-imported files (fan-in): {shown}.")
    if spreaders:
        shown = ", ".join(f"{path} ({count})" for path, count in spreaders[:LIST_LIMIT])
        actions.append(f"Split files that import many others (fan-out): {shown}.")
    notes = []
    if len(supported) > MAX_FILES:
        notes.append(f" Only the first {MAX_FILES:,} files by path were read.")
    if graph.unreadable:
        notes.append(f" {graph.unreadable} file(s) could not be read.")
    if graph.over_budget:
        notes.append(
            f" {graph.over_budget} file(s) past the {MAX_MODULE_GRAPH_BYTES // 2**20} MiB "
            "read budget were not read."
        )
    if graph.unparsed:
        notes.append(
            f" {graph.unparsed} Python file(s) could not be parsed; their imports are left out."
        )
    if graph.package_level_imports:
        notes.append(
            f" {graph.package_level_imports:,} wildcard or namespace import(s) name a package, "
            "not a file, and are not measured."
        )
    return _signal(
        "import_structure",
        0.6 * cycle_part + 0.4 * outlier_part,
        f"{len(nodes):,} first-party production file(s) ({', '.join(languages)}) with "
        f"{len(edges):,} resolved in-project import(s); {len(cycles)} import cycle(s) covering "
        f"{in_cycles} file(s); {len(hubs)} fan-in outlier(s) (over {in_limit}) and "
        f"{len(spreaders)} fan-out outlier(s) (over {out_limit})."
        + "".join(notes)
        + skipped_text
        + f" {IMPORT_CAVEAT}",
        threshold,
        actions,
        {
            "files": len(nodes),
            "import_edges": len(edges),
            "languages": languages,
            "languages_not_assessed": dict(sorted(skipped.items())),
            "languages_not_measured_at_file_level": dict(sorted(package_level.items())),
            "package_level_imports": graph.package_level_imports,
            "files_truncated": max(0, len(supported) - MAX_FILES),
            "files_unreadable": graph.unreadable,
            "files_over_read_budget": graph.over_budget,
            "files_unparsed": graph.unparsed,
            "cycle_count": len(cycles),
            "files_in_cycles": in_cycles,
            "cycles": cycle_rows,
            "fan_in_limit": in_limit,
            "fan_out_limit": out_limit,
            "fan_in_outliers": [{"path": p, "fan_in": c} for p, c in hubs[:LIST_LIMIT]],
            "fan_out_outliers": [{"path": p, "fan_out": c} for p, c in spreaders[:LIST_LIMIT]],
            "fan_in_outlier_count": len(hubs),
            "fan_out_outlier_count": len(spreaders),
        },
    )


def analyze_ai_readiness(
    root: Path,
    items: Sequence[FileInventory],
    analyses: Sequence[SourceAnalysis] = (),
) -> dict[str, Any]:
    """Build the ``ai_readiness`` results block from data the scan already collected."""
    source = _team_source(items)
    excluded = sum(1 for item in items if not item.is_binary and not counts_as_team_code(item.path))
    signals = [
        _agent_guidance(root, items),
        _file_size(source),
        _function_size(analyses),
        _directory_layout(source),
        _module_docs(root, items, source),
        _tests(root, items, source),
        _deterministic_setup(root, items),
        _guard_rails(root, items),
        _import_structure(root, items),
    ]
    assessed = [signal for signal in signals if signal["points"] is not None]
    possible = sum(signal["weight"] for signal in assessed)
    score = (
        round(sum(signal["points"] for signal in assessed) / possible * 100) if possible else None
    )
    improvements = sorted(
        (
            {
                "signal": signal["id"],
                "label": signal["label"],
                "points_available": round(signal["weight"] - signal["points"], 1),
                "action": action,
            }
            for signal in assessed
            for action in signal["actions"]
        ),
        key=lambda row: (-row["points_available"], row["signal"]),
    )
    return {
        "contract_version": CONTRACT_VERSION,
        "score": score,
        "grade": grade_for(score) if score is not None else None,
        "grade_scale": "A ≥ 85, B ≥ 70, C ≥ 55, D ≥ 40, F below; signals not assessed are "
        "left out of the denominator.",
        "signals": signals,
        "improvements": improvements,
        "not_measured": list(NOT_MEASURED),
        "excluded_files": excluded,
        "limitations": [
            "Token counts are estimated as file bytes / 4, not with a model tokenizer.",
            (
                "Generated, build-output and vendored files are excluded from size, layout and "
                "test signals."
            ),
            (
                "Guide quality checks look for commands and headings, not whether the "
                "instructions are correct."
            ),
            (
                "Import cycles and hub files count module-level imports that resolve to one "
                f"file in {FILE_LEVEL_LANGUAGES} production files. Deferred imports (inside "
                "functions or classes, under TYPE_CHECKING, JS/TS type-only and dynamic "
                f"import()) are excluded; {PACKAGE_LEVEL_LANGUAGES} imports and JVM/PHP "
                "wildcard imports name packages, not files, and are not measured at file "
                "level; dynamic loading, reflection and dependency injection are not seen."
            ),
        ],
    }
