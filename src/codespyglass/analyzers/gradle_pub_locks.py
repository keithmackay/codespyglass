"""Offline inventory of Gradle dependency lockfiles and Dart/Flutter ``pubspec.lock``.

Gradle's lockfile format: https://docs.gradle.org/current/userguide/dependency_locking.html
Pub's lockfile: https://dart.dev/tools/pub/glossary#lockfile
Neither parser runs Gradle or pub, resolves versions or contacts a registry.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from codespyglass.analyzers.pnpm import _documents, _read_lockfile

if TYPE_CHECKING:
    from codespyglass.analyzers.dependencies import Dependency

MAX_LOCK_RECORDS = 100_000
MAX_COORDINATE_CHARS = 16_384
# Hosts of the public pub.dev registry: current, legacy, and the official China mirror.
_PUB_REGISTRIES = frozenset({"pub.dev", "pub.dartlang.org", "pub.flutter-io.cn"})


def _pub_dev_host(url: Any) -> bool:
    """A missing URL means pub's default registry (older lockfiles omit it)."""
    if url is None:
        return True
    if not isinstance(url, str):
        return False
    host = url.strip().rstrip("/").removeprefix("https://").removeprefix("http://")
    return host.casefold() in _PUB_REGISTRIES


def _record(name: Any, version: Any, relative: str, ecosystem: str, kind: str) -> Dependency | None:
    from codespyglass.analyzers.dependencies import Dependency

    if not isinstance(name, str) or not isinstance(version, str) or not name or not version:
        return None
    if len(name) > MAX_COORDINATE_CHARS or len(version) > MAX_COORDINATE_CHARS:
        raise ValueError("lockfile coordinate exceeds size limit")
    return Dependency(ecosystem, name, version, relative, kind)


def parse_gradle_lockfile(path: Path, relative: str) -> list[Dependency]:
    """``group:artifact:version=configurations`` lines of ``gradle.lockfile``.

    ``buildscript-gradle.lockfile`` has the same format and locks the build's own
    plugins and classpath. Comment and ``empty=`` lines carry no coordinates.
    """
    found: list[Dependency] = []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if len(lines) > MAX_LOCK_RECORDS:
        raise ValueError("Gradle lockfile exceeds the record limit")
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        coordinate, separator, _ = text.partition("=")
        if not separator or coordinate == "empty":
            continue
        parts = coordinate.split(":")
        if len(parts) != 3 or not all(parts):
            continue
        group, artifact, version = parts
        record = _record(f"{group}:{artifact}", version, relative, "maven", "resolved")
        if record is not None:
            found.append(record)
    return found


def parse_pubspec_lock(path: Path, relative: str) -> list[Dependency]:
    """Packages pinned by ``pubspec.lock``.

    Hosted packages from pub.dev are resolved records. Git and other-host packages
    are ``non_registry`` placeholders that are never looked up. SDK packages (the
    Flutter SDK's own) and path packages are first-party and omitted.
    """
    documents = _documents(_read_lockfile(path))
    if len(documents) != 1:
        raise ValueError("pubspec.lock requires one YAML document")
    packages = documents[0].get("packages", {})
    if not isinstance(packages, dict):
        raise TypeError("pubspec.lock packages section must be a mapping")
    if len(packages) > MAX_LOCK_RECORDS:
        raise ValueError("pubspec.lock exceeds the package record limit")
    found: list[Dependency] = []
    for key, details in packages.items():
        if not isinstance(details, dict):
            continue
        source = details.get("source")
        description = details.get("description")
        if source in {"sdk", "path"}:
            continue
        name = key
        url = None
        if isinstance(description, dict):
            described = description.get("name")
            name = described if isinstance(described, str) and described else key
            url = description.get("url")
        version = details.get("version")
        if source == "hosted" and _pub_dev_host(url):
            record = _record(name, version, relative, "pub", "resolved")
        else:
            kind = "git" if source == "git" else "custom"
            record = _record(
                name,
                f"{kind}:non-registry" if isinstance(version, str) and version else None,
                relative,
                "pub",
                "non_registry",
            )
        if record is not None:
            found.append(record)
    return found
