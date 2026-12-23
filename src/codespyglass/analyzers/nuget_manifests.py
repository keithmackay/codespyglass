"""NuGet declarations outside lockfiles: MSBuild projects, Central Package Management
(``Directory.Packages.props``) and legacy ``packages.config``.

With Central Package Management a project lists ``<PackageReference Include="X" />``
without a version, and the version lives in the nearest ``Directory.Packages.props``
above it. A project file alone therefore names its packages but not their versions, so
the inventory joins the two after every file in scope has been read.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

# (package id, version, source path); the inventory turns each into a declared NuGet record.
Declaration = tuple[str, str, str]

PROJECT_SUFFIXES = frozenset({".csproj", ".fsproj", ".vbproj"})
# Files MSBuild imports into every project below them; they may add package references.
PROJECT_IMPORT_NAMES = frozenset({"directory.build.props", "directory.build.targets"})
CENTRAL_VERSIONS_NAME = "directory.packages.props"
PACKAGES_CONFIG_NAME = "packages.config"
# Version recorded for a versionless reference no central version file in scope defines.
UNRESOLVED_VERSION = "unresolved"


def _local(tag: str) -> str:
    return tag.split("}")[-1]


def is_project_file(path: Path) -> bool:
    return path.suffix.lower() in PROJECT_SUFFIXES or path.name.lower() in PROJECT_IMPORT_NAMES


def is_central_versions_file(path: Path) -> bool:
    return path.name.lower() == CENTRAL_VERSIONS_NAME


def _version(element: ET.Element, *attributes: str) -> str | None:
    for attribute in attributes:
        value = element.attrib.get(attribute)
        if value:
            return value.strip()
    child = next((item for item in element if _local(item.tag) in attributes), None)
    text = child.text.strip() if child is not None and child.text else ""
    return text or None


@dataclass(frozen=True)
class CentralVersions:
    """One ``Directory.Packages.props``: the folder it governs and its package versions."""

    directory: PurePosixPath
    source_path: str
    # casefolded package id -> (package id as written, version)
    versions: Mapping[str, tuple[str, str]] = field(default_factory=dict)
    # MSBuild reads only the nearest file unless it imports the one above it.
    imports_parent: bool = False


def read_project(path: Path, relative: str) -> tuple[list[Declaration], list[str]]:
    """Versioned references, and the ids of references that take a central version."""
    found: list[Declaration] = []
    versionless: list[str] = []
    for element in ET.parse(path).getroot().iter():
        if _local(element.tag) != "PackageReference":
            continue
        include = element.attrib.get("Include")
        name = include or element.attrib.get("Update")
        if not name:
            continue
        version = _version(element, "Version", "VersionOverride")
        if version:
            found.append((name, version, relative))
        elif include:
            # ``Update`` only edits an item declared elsewhere, so it adds no reference.
            versionless.append(include)
    return found, versionless


def read_central_versions(path: Path, relative: str) -> tuple[CentralVersions, list[Declaration]]:
    """Central versions, and ``GlobalPackageReference`` items (which apply to every project)."""
    versions: dict[str, tuple[str, str]] = {}
    global_references: list[Declaration] = []
    imports_parent = False
    for element in ET.parse(path).getroot().iter():
        tag = _local(element.tag)
        if tag == "Import":
            imports_parent |= (
                "directory.packages.props" in element.attrib.get("Project", "").lower()
            )
            continue
        if tag not in {"PackageVersion", "GlobalPackageReference"}:
            continue
        name = element.attrib.get("Include") or element.attrib.get("Update")
        version = _version(element, "Version")
        if not name or not version:
            continue
        if tag == "PackageVersion":
            versions[name.casefold()] = (name, version)
        else:
            global_references.append((name, version, relative))
    directory = PurePosixPath(relative).parent
    return CentralVersions(directory, relative, versions, imports_parent), global_references


def read_packages_config(path: Path, relative: str) -> list[Declaration]:
    """``<package id="X" version="1.2.3" />`` entries: exact restored versions."""
    found = []
    for element in ET.parse(path).getroot().iter():
        if _local(element.tag) != "package":
            continue
        name, version = element.attrib.get("id"), element.attrib.get("version")
        if name and version:
            found.append((name, version.strip(), relative))
    return found


def _governing(project: str, centrals: Iterable[CentralVersions]) -> list[CentralVersions]:
    """The central version files MSBuild reads for ``project``, nearest first.

    That is the nearest one above the project, then each further one only while the
    file below it imports its parent.
    """
    folder = PurePosixPath(project).parent
    above = sorted(
        (
            central
            for central in centrals
            if central.directory == folder or central.directory in folder.parents
        ),
        key=lambda central: len(central.directory.parts),
        reverse=True,
    )
    chain: list[CentralVersions] = []
    for central in above:
        chain.append(central)
        if not central.imports_parent:
            break
    return chain


def resolve_central_references(
    references: Mapping[str, list[str]], centrals: Iterable[CentralVersions]
) -> list[Declaration]:
    """Join versionless project references to the nearest central version that defines them.

    A resolved reference is recorded against both the project and the central version
    file, so the inventory cites where it is used and where its version is set. A
    reference no central file in scope defines keeps the version ``unresolved`` rather
    than disappearing from the inventory.
    """
    central_list = list(centrals)
    found: list[Declaration] = []
    for project, names in references.items():
        governing = _governing(project, central_list)
        for name in names:
            match = next(
                (
                    (central, central.versions[name.casefold()])
                    for central in governing
                    if name.casefold() in central.versions
                ),
                None,
            )
            if match is None:
                found.append((name, UNRESOLVED_VERSION, project))
                continue
            central, (_, version) = match
            found.append((name, version, project))
            found.append((name, version, central.source_path))
    return found
