"""Candidate folders left out of code metrics by default (issue #119).

The table lists the folder families from issue #119: repository metadata, caches,
installed dependencies, build output and editor, operating-system and CI/cloud tool
state. Each row names its family, the folder-selection category that a user can
include again with one flag, and the analyzer-aware exception that still reads some
of its files for a purpose-built check. The data is shared by the pre-flight folder
tree, ``--list-folders`` and the report scope; it never decides on its own what a
dependency, CI or infrastructure check reads.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

CandidateCategory = Literal["build", "vendored", "vcs"]
CandidateKind = Literal["folder", "file"]


@dataclass(frozen=True)
class CandidateFolder:
    name: str
    family: str
    category: CandidateCategory
    reason: str
    kept_inputs: str | None = None
    kind: CandidateKind = "folder"


_CI_FILES = "Conventional CI workflow files in it are still read by the CI checks."

CANDIDATE_FOLDERS: tuple[CandidateFolder, ...] = (
    # Version control
    CandidateFolder(
        ".git", "Version control", "vcs", "Version-control metadata; never analysed as code."
    ),
    # Node.js / npm
    CandidateFolder(
        "node_modules",
        "Node.js / npm",
        "build",
        "Installed npm packages, not the project's own code.",
    ),
    CandidateFolder("_cacache", "Node.js / npm", "build", "npm download cache."),
    # Python
    CandidateFolder(".venv", "Python", "build", "Python virtual environment (installed packages)."),
    CandidateFolder("__pycache__", "Python", "build", "Python bytecode cache."),
    CandidateFolder(".pytest_cache", "Python", "build", "pytest cache."),
    CandidateFolder(".tox", "Python", "build", "tox test environments."),
    # Java / JVM
    CandidateFolder(".mvn", "Java / JVM", "build", "Maven wrapper and settings."),
    CandidateFolder(".gradle", "Java / JVM", "build", "Gradle cache and wrapper state."),
    CandidateFolder("target", "Java / JVM", "build", "Maven/Cargo build output."),
    # JavaScript / frontend builds
    CandidateFolder(".npm", "JavaScript / frontend builds", "build", "npm cache."),
    CandidateFolder(".yarn", "JavaScript / frontend builds", "build", "Yarn cache and releases."),
    CandidateFolder(".pnpm-store", "JavaScript / frontend builds", "build", "pnpm package store."),
    CandidateFolder(".parcel-cache", "JavaScript / frontend builds", "build", "Parcel cache."),
    CandidateFolder(".next", "JavaScript / frontend builds", "build", "Next.js build output."),
    CandidateFolder(".nuxt", "JavaScript / frontend builds", "build", "Nuxt build output."),
    CandidateFolder(".angular", "JavaScript / frontend builds", "build", "Angular build cache."),
    CandidateFolder("dist", "JavaScript / frontend builds", "build", "Build or package output."),
    CandidateFolder("build", "JavaScript / frontend builds", "build", "Build output."),
    # IDE / editors
    CandidateFolder(".idea", "IDE / editors", "build", "JetBrains IDE settings."),
    CandidateFolder(".vscode", "IDE / editors", "build", "Visual Studio Code settings."),
    CandidateFolder(".metadata", "IDE / editors", "build", "Eclipse workspace metadata."),
    CandidateFolder(".history", "IDE / editors", "build", "Editor local history."),
    # Operating system
    CandidateFolder(
        ".DS_Store", "Operating system", "build", "macOS folder metadata file.", kind="file"
    ),
    CandidateFolder("__MACOSX", "Operating system", "build", "macOS archive metadata."),
    CandidateFolder("_MACOSX", "Operating system", "build", "macOS archive metadata."),
    CandidateFolder(".Trash", "Operating system", "build", "Operating-system trash."),
    CandidateFolder(".Trashes", "Operating system", "build", "Operating-system trash."),
    # Cloud / DevOps / infrastructure
    CandidateFolder(".serverless", "Cloud / DevOps", "build", "Serverless Framework build output."),
    CandidateFolder(
        ".terraform", "Cloud / DevOps", "build", "Terraform provider and module cache."
    ),
    CandidateFolder(".docker", "Cloud / DevOps", "build", "Docker client state."),
    CandidateFolder(".kube", "Cloud / DevOps", "build", "Kubernetes client state."),
    CandidateFolder(
        ".circleci", "Cloud / DevOps", "build", "CircleCI configuration.", kept_inputs=_CI_FILES
    ),
    CandidateFolder(".azure", "Cloud / DevOps", "build", "Azure tool state."),
    CandidateFolder(".aws", "Cloud / DevOps", "build", "AWS tool state."),
    # CI / code hosting
    CandidateFolder(
        ".github",
        "CI / code hosting",
        "build",
        "Code-hosting and CI metadata.",
        kept_inputs=_CI_FILES,
    ),
    # Cache / misc
    CandidateFolder(".cache", "Cache / misc", "build", "Tool cache."),
    # Dependency / packaging
    CandidateFolder(
        "vendor",
        "Dependency / packaging",
        "vendored",
        "Vendored third-party code.",
    ),
    CandidateFolder("out", "Dependency / packaging", "build", "Build or package output."),
)

_BY_NAME = {item.name: item for item in CANDIDATE_FOLDERS if item.kind == "folder"}


def candidate_folder(name: str) -> CandidateFolder | None:
    """The #119 row for a folder name (exact, case-sensitive), or ``None``."""
    return _BY_NAME.get(name)


def candidate_families() -> dict[str, tuple[str, ...]]:
    """Folder and file names grouped by their #119 family, in table order."""
    families: dict[str, list[str]] = {}
    for item in CANDIDATE_FOLDERS:
        families.setdefault(item.family, []).append(item.name)
    return {family: tuple(names) for family, names in families.items()}
