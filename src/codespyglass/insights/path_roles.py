"""What role a source file plays, judged from its path alone.

Shared by the module graph (which edges close a production cycle) and the dependency
usage view (which importing files are test or build tooling). Only the relative path is
read; nothing is opened.
"""

from __future__ import annotations

import re

from codespyglass.insights.delivery import _TEST_PATH

PRODUCTION = "production"
TEST = "test"
BUILD_CONFIG = "build-config"
TOOLING = "tooling"
ROLES = (PRODUCTION, TEST, BUILD_CONFIG, TOOLING)

_TOOLING_CONFIG = re.compile(
    r"(^|/)(?:"
    r"(?:vitest|jest|playwright|cypress|webpack|vite|rollup|eslint|babel|tailwind|postcss|tsup"
    r"|next|nuxt|svelte|astro|remix|esbuild|prettier|stylelint|metro|storybook|turbo)"
    r"\.config(?:\.[^/.]+)+"
    r"|karma\.conf(?:\.[^/.]+)+"
    r"|\.eslintrc(?:\.[^/]+)?"
    r"|conftest\.py|noxfile\.py|setup\.py|build\.rs"
    r"|Gruntfile(?:\.[^/.]+)+|gulpfile(?:\.[^/.]+)+"
    r")$",
    re.IGNORECASE,
)
# Build and maintenance scripts: a `scripts/` or `tools/` folder, at any depth, unless it sits
# inside an application source root. `src/tools/` (agent tools) and `static/js/editor/tools/`
# (editor tools) are first-party runtime code, not repository tooling.
_TOOLING_DIRS = frozenset({"scripts", "tools"})
_SOURCE_ROOTS = frozenset({"src", "app", "lib", "pkg", "static", "frontend", "backend"})


def is_tooling_config(path: str) -> bool:
    """Well-known test/build tool configuration; labels an importing file, nothing else."""
    return bool(_TOOLING_CONFIG.search(path))


def tooling_folder(path: str) -> str | None:
    """The `scripts/` or `tools/` folder a file sits in, e.g. `web/scripts/`, or None.

    A folder of that name below an application source root (`src/`, `app/`, `lib/`, `pkg/`,
    `static/`, `frontend/`, `backend/`) is application code, so it does not count.
    """
    folders = path.replace("\\", "/").split("/")[:-1]
    for index, folder in enumerate(folders):
        name = folder.lower()
        if name in _SOURCE_ROOTS:
            return None
        if name in _TOOLING_DIRS:
            return "/".join(folders[: index + 1]) + "/"
    return None


def is_tooling_path(path: str) -> bool:
    """A file inside a `scripts/` or `tools/` folder outside an application source root."""
    return tooling_folder(path) is not None


def source_role(path: str) -> str:
    """`production`, `test`, `build-config` or `tooling` for one relative path."""
    if _TEST_PATH.search(path):
        return TEST
    if is_tooling_config(path):
        return BUILD_CONFIG
    if is_tooling_path(path):
        return TOOLING
    return PRODUCTION
