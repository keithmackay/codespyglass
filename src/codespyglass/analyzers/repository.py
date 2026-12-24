"""Simple repository hygiene signals with file-based evidence."""

from __future__ import annotations

from pathlib import Path

from codespyglass.discovery import discover_files, is_excluded_path
from codespyglass.models import Evidence, Finding

SECRET_FILENAMES = {".env", ".env.local", "id_rsa", "id_dsa", "credentials.json", "secrets.yml"}
ROOT_LAYOUT_DIRECTORIES = {"src", "app", "lib", "tests", "docs", "packages", "cmd", "internal"}
GENERATED_DIRECTORIES = {
    "vendor",
    "node_modules",
    "dist",
    "build",
    "target",
    "coverage",
    "bin",
    "obj",
    "__pycache__",
}
ROOT_CONFIG_FILENAMES = {
    "pyproject.toml",
    "package.json",
    "go.mod",
    "pom.xml",
    "composer.json",
    "gemfile",
    "cargo.toml",
    "makefile",
    "dockerfile",
    "tox.ini",
    "pytest.ini",
}


def analyze_repository(
    root: Path,
    large_file_threshold: int = 1_000_000,
    excludes: tuple[str, ...] = (),
    exclude_paths: tuple[Path, ...] = (),
) -> list[Finding]:
    findings: list[Finding] = []
    todo_files: list[tuple[str, int]] = []
    oversized: list[tuple[str, int]] = []
    secret_files: list[str] = []
    root_directories: list[str] = []
    generated_directories: list[str] = []
    root_configs: list[str] = []

    for path in root.iterdir():
        if path.is_symlink():
            continue
        relative_path = path.relative_to(root).as_posix()
        if is_excluded_path(relative_path, excludes):
            continue
        if path in exclude_paths:
            continue
        normalized_name = path.name.casefold()
        if path.is_dir():
            if normalized_name in ROOT_LAYOUT_DIRECTORIES:
                root_directories.append(path.name)
            if normalized_name in GENERATED_DIRECTORIES:
                generated_directories.append(path.name)
        elif path.is_file() and (
            normalized_name in ROOT_CONFIG_FILENAMES or path.suffix.casefold() == ".sln"
        ):
            root_configs.append(path.name)

    for entry in discover_files(
        root, excludes=excludes, include_hidden=True, exclude_paths=exclude_paths
    ):
        name = Path(entry.relative_path).name.lower()
        if name in SECRET_FILENAMES or (name.startswith(".env.") and name != ".env.example"):
            secret_files.append(entry.relative_path)
        try:
            size = entry.path.stat().st_size
            if size > large_file_threshold:
                oversized.append((entry.relative_path, size))
            data = entry.path.read_bytes()
        except OSError:
            continue
        # Binary files (a NUL byte, the inventory's ``is_binary`` rule) hold no TODO
        # comments: their bytes only decode into chance "TODO"/"FIXME" strings.
        if b"\x00" in data:
            continue
        content = data.decode("utf-8", errors="replace")
        marker_count = sum(
            1 for line in content.splitlines() if "TODO" in line.upper() or "FIXME" in line.upper()
        )
        if marker_count:
            todo_files.append((entry.relative_path, marker_count))

    if todo_files:
        count = sum(total for _, total in todo_files)
        findings.append(
            Finding(
                id="REPO-TODO-001",
                category="repository_hygiene",
                title="TODO/FIXME markers detected",
                summary=f"Found {count} TODO/FIXME marker(s) across {len(todo_files)} file(s).",
                evidence=[
                    Evidence(kind="marker_count", path=path, detail=f"{total} marker(s)")
                    for path, total in todo_files
                ],
                limitations=[
                    "Markers may be examples or intentionally deferred work; review context manually."
                ],
            )
        )
    if secret_files:
        findings.append(
            Finding(
                id="REPO-SECRETFILE-001",
                category="repository_hygiene",
                title="Potential secrets file detected",
                summary=f"Found {len(secret_files)} file(s) with names commonly used for local secrets.",
                evidence=[Evidence(kind="filename", path=path) for path in secret_files],
                limitations=[
                    "Filename detection does not inspect values or confirm that secrets are present."
                ],
            )
        )
    if oversized:
        findings.append(
            Finding(
                id="REPO-LARGEFILE-001",
                category="repository_hygiene",
                title="Large files detected",
                summary=f"Found {len(oversized)} file(s) larger than {large_file_threshold} bytes.",
                evidence=[
                    Evidence(kind="file_size", path=path, detail=f"{size} bytes")
                    for path, size in oversized
                ],
                limitations=[
                    "Large files may be generated assets or intentional data; size alone is not a quality defect."
                ],
            )
        )
    if root_directories:
        findings.append(
            Finding(
                id="REPO-ROOT-LAYOUT-001",
                category="repository_structure",
                title="Common root-level organization directories detected",
                summary=f"Detected {len(root_directories)} common organization directory or directories at the project root.",
                evidence=[
                    Evidence(kind="root_directory", path=name)
                    for name in sorted(root_directories, key=str.casefold)
                ],
                limitations=[
                    "Directory names are descriptive signals; they do not establish completeness or quality of project organization."
                ],
            )
        )
    if root_configs:
        findings.append(
            Finding(
                id="REPO-CONFIG-001",
                category="repository_configuration",
                title="Common root-level project configuration detected",
                summary=f"Detected {len(root_configs)} common project or build configuration file(s) at the root.",
                evidence=[
                    Evidence(kind="configuration_file", path=name)
                    for name in sorted(root_configs, key=str.casefold)
                ],
                limitations=[
                    "File presence does not establish whether configuration is complete, current, or used by builds."
                ],
            )
        )
    if generated_directories:
        findings.append(
            Finding(
                id="REPO-GENERATED-DIR-001",
                category="repository_structure",
                title="Common generated or vendored directories detected",
                summary=f"Detected {len(generated_directories)} common generated or vendored directory hint(s) at the project root.",
                evidence=[
                    Evidence(kind="generated_or_vendor_directory", path=name)
                    for name in sorted(generated_directories, key=str.casefold)
                ],
                limitations=[
                    "Directory names are heuristic hints; contents are not classified and these paths are commonly excluded from inventory."
                ],
            )
        )
    return findings
