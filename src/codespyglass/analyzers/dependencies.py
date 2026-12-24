"""Offline parsing of common dependency manifests and lockfiles."""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import unquote, urlsplit

from codespyglass.analyzers import nuget_manifests
from codespyglass.analyzers.pnpm import parse_pnpm_lock
from codespyglass.file_classification import code_origin, counts_as_team_code
from codespyglass.scope import scoped_files

MAX_MANIFEST_BYTES = 20 * 1024 * 1024
PYTHON_REQUIREMENT = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*((?:===|==|~=|!=|<=|>=|<|>).+?)\s*$"
)
GO_REQUIRE = re.compile(r"^\s*([^\s]+)\s+(v[^\s]+)")
GO_REPLACE = re.compile(r"^\s*([^\s]+)(?:\s+(v[^\s]+))?\s*=>\s*([^\s]+)(?:\s+(v[^\s]+))?\s*$")
GO_ZERO_PSEUDO_VERSION = "v0.0.0-00010101000000-000000000000"
NPM_PACKAGE_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*\Z", re.IGNORECASE)
GEM_SPEC = re.compile(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$")


@dataclass(frozen=True, order=True)
class Dependency:
    ecosystem: str
    name: str
    version: str
    source_path: str
    version_kind: str = "resolved"
    source_paths: tuple[str, ...] = ()
    # "vendored" when every source manifest is in a vendored folder (--vendored or conventional);
    # "fixture" or "archived" when every one is in a test-fixture or archived folder (a path
    # heuristic, see ``manifest_origin``).
    origin: str = "first_party"
    # Install names this registry package appears under when a lockfile aliases it
    # (npm ``"x-cjs": "npm:x@1.0.0"``). ``name`` is the real registry package.
    aliases: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_PEP508_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
_REQUIREMENT_HEAD = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(?P<rest>.*)$"
)
_SPECIFIER = re.compile(r"^(?:(?:===|==|~=|!=|<=|>=|<|>)\s*[^\s,;<>=!~]+\s*,?\s*)+$")
_INLINE_COMMENT = re.compile(r"(?:^|\s)#.*$")
_REQUIREMENT_OPTION = re.compile(r"\s--[A-Za-z].*$")
_INCLUDE_OPTION = re.compile(r"^(?:-r|--requirement)(?:\s*=\s*|\s+|(?=[^\s-]))(?P<target>\S+)")
_EDITABLE_OPTION = re.compile(r"^(?:-e|--editable)(?:\s*=\s*|\s+)(?P<target>\S+)")
_EGG_FRAGMENT = re.compile(r"[#&]egg=(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)")
_VCS_SCHEMES = ("git+", "hg+", "svn+", "bzr+")
_ARCHIVE_SUFFIXES = (".whl", ".zip", ".tar.gz", ".tgz", ".tar.bz2")
MAX_REQUIREMENT_INCLUDES = 64


def _requirement_lines(text: str) -> list[str]:
    """pip's order: join ``\\`` continuations, then drop comments and blank lines."""
    logical: list[str] = []
    pending = ""
    for raw in text.splitlines():
        if raw.endswith("\\") and not _INLINE_COMMENT.search(raw):
            pending += raw[:-1]
            continue
        logical.append(pending + raw)
        pending = ""
    if pending:
        logical.append(pending)
    lines = []
    for line in logical:
        line = _INLINE_COMMENT.sub("", line).strip()
        if line:
            lines.append(line)
    return lines


def _non_registry_requirement(target: str, relative: str, name: str | None) -> Dependency | None:
    """A URL, VCS or path requirement: never looked up, and the URL is never kept."""
    if name is None:
        egg = _EGG_FRAGMENT.search(target)
        name = egg.group("name") if egg else None
    if name is None or not _PEP508_NAME.fullmatch(name):
        return None
    lowered = target.casefold()
    if lowered.startswith(_VCS_SCHEMES):
        kind = "vcs"
    elif "://" in lowered:
        kind = "url"
    else:
        kind = "path"
    return Dependency("pypi", name, f"{kind}:non-registry", relative, "non_registry")


def _requirement_line(line: str, relative: str) -> Dependency | None:
    """One PEP 508 requirement; unpinned names keep an empty version, never a guess."""
    editable = _EDITABLE_OPTION.match(line)
    if editable:
        target = editable.group("target")
        if "://" not in target and not target.casefold().startswith(_VCS_SCHEMES):
            return None  # A local editable install is the project's own code.
        return _non_registry_requirement(target, relative, None)
    if line.startswith("-"):
        return None  # Index, find-links, constraint and other pip options.
    if "://" in line.split("@", 1)[0] or line.casefold().startswith(_VCS_SCHEMES):
        target = line.split()[0]
        return _non_registry_requirement(target, relative, None) if "://" in target else None
    line = _REQUIREMENT_OPTION.sub("", line)  # --hash, --global-option, ...
    head = _REQUIREMENT_HEAD.match(line)
    if head is None:
        return None
    name, rest = head.group("name"), head.group("rest").strip()
    if name.casefold().endswith(_ARCHIVE_SUFFIXES):
        return None  # A local wheel or sdist path, not a registry name.
    if rest.startswith("@"):
        target = rest[1:].strip().split(";", 1)[0].split()
        return _non_registry_requirement(target[0], relative, name) if target else None
    specifier = rest.split(";", 1)[0].strip()
    if specifier.startswith("(") and specifier.endswith(")"):
        specifier = specifier[1:-1].strip()
    if not specifier:
        return Dependency("pypi", name, "", relative, "unpinned")
    if not _SPECIFIER.fullmatch(specifier):
        return None  # Malformed: no requirement is invented from it.
    return Dependency("pypi", name, "".join(specifier.split()).rstrip(","), relative, "declared")


def _requirements(
    path: Path,
    relative: str,
    *,
    in_scope: frozenset[str] | None = None,
    notes: list[str] | None = None,
    _seen: set[str] | None = None,
) -> list[Dependency]:
    """Read a pip requirements file as text; nothing is installed or resolved.

    ``-r`` includes are followed only to files inside the scan scope (``in_scope``),
    once each and to a bounded depth. Includes not followed are counted in ``notes``
    by reason, without their target. ``-c`` constraint files add no requirements and
    are not read.
    """
    seen = _seen if _seen is not None else {relative}
    found: list[Dependency] = []
    for line in _requirement_lines(path.read_text(encoding="utf-8-sig", errors="replace")):
        include = _INCLUDE_OPTION.match(line)
        if include is None:
            record = _requirement_line(line, relative)
            if record is not None:
                found.append(record)
            continue
        if in_scope is None or notes is None:
            continue
        target = include.group("target")
        joined = posixpath.normpath(posixpath.join(posixpath.dirname(relative), target))
        if "://" in target:
            reason = "remote"
        elif target.startswith(("/", "\\")) or joined == ".." or joined.startswith("../"):
            reason = "outside the scan root"
        elif joined in seen:
            continue  # Already read: a loop or a repeated include.
        elif joined not in in_scope:
            reason = "missing or outside the scan scope"
        elif len(seen) - 1 >= MAX_REQUIREMENT_INCLUDES:
            reason = "include limit reached"
        else:
            root = path.parents[len(PurePosixPath(relative).parts) - 1]
            included = root / joined
            if not included.resolve().is_relative_to(root.resolve()):
                reason = "outside the scan root"
            elif included.stat().st_size > MAX_MANIFEST_BYTES:
                reason = "exceeds size limit"
            else:
                seen.add(joined)
                found.extend(
                    _requirements(included, joined, in_scope=in_scope, notes=notes, _seen=seen)
                )
                continue
        notes.append(f"{relative}: requirements include not followed ({reason})")
    return found


def _json_object(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError("expected a JSON object")
    return data


def _npm_tarball_name(resolved: Any) -> str | None:
    """Package name of a registry tarball URL (``.../<name>/-/<file>.tgz``)."""
    if not isinstance(resolved, str):
        return None
    try:
        url_path = urlsplit(resolved).path
    except ValueError:
        return None
    if "/-/" not in url_path or not url_path.endswith(".tgz"):
        return None
    name = unquote(url_path.split("/-/", 1)[0]).lstrip("/")
    parts = PurePosixPath(name).parts
    name = (
        "/".join(parts[-2:])
        if len(parts) >= 2 and parts[-2].startswith("@")
        else parts[-1]
        if parts
        else ""
    )
    return name if NPM_PACKAGE_NAME.match(name) else None


def _npm_lock_dependency(
    install_name: str, entry: dict[str, Any], relative: str
) -> Dependency | None:
    """Build a record under the real registry name, keeping an alias as evidence.

    An aliased install (``"string-width-cjs": "npm:string-width@4.2.3"``) records
    the real package in ``name`` (modern lockfiles) or in the ``npm:`` version
    spelling (legacy lockfiles); the ``resolved`` tarball names it as well.
    """
    version = entry.get("version")
    if not isinstance(version, str) or not install_name:
        return None
    real_name: str | None = None
    if version.startswith("npm:"):
        spec = version[4:]
        separator = spec.rfind("@")
        if separator > 0:
            real_name, version = spec[:separator], spec[separator + 1 :]
    declared_name = entry.get("name")
    if real_name is None and isinstance(declared_name, str) and declared_name:
        real_name = declared_name
    if real_name is None:
        real_name = _npm_tarball_name(entry.get("resolved"))
    if real_name and real_name != install_name and NPM_PACKAGE_NAME.match(real_name):
        return Dependency("npm", real_name, version, relative, aliases=(install_name,))
    return Dependency("npm", install_name, version, relative)


def _package_lock(path: Path, relative: str) -> list[Dependency]:
    data = _json_object(path)
    packages = data.get("packages", {})
    legacy_dependencies = data.get("dependencies")
    if not isinstance(packages, dict):
        raise TypeError("package-lock packages must be an object")
    if legacy_dependencies is not None and not isinstance(legacy_dependencies, dict):
        raise TypeError("package-lock dependencies must be an object")
    if "packages" not in data and legacy_dependencies is None:
        raise TypeError("package-lock has no supported package section")
    found = []
    for lock_path, entry in packages.items():
        if (
            not lock_path
            or not isinstance(entry, dict)
            or not isinstance(entry.get("version"), str)
        ):
            continue
        marker = "node_modules/"
        if marker not in lock_path:
            continue
        record = _npm_lock_dependency(lock_path.rsplit(marker, 1)[-1], entry, relative)
        if record is not None:
            found.append(record)
    if not found:
        pending = [legacy_dependencies]
        while pending:
            dependencies = pending.pop()
            if not isinstance(dependencies, dict):
                continue
            for name, entry in dependencies.items():
                if not isinstance(entry, dict):
                    continue
                record = (
                    _npm_lock_dependency(name, entry, relative) if isinstance(name, str) else None
                )
                if record is not None:
                    found.append(record)
                pending.append(entry.get("dependencies"))
    return found


def _is_go_local_path(target: str) -> bool:
    """A ``replace`` target that is a directory rather than a module path."""
    return target.startswith(("./", "../", "/")) or target in {".", ".."}


def _go_mod(path: Path, relative: str) -> list[Dependency]:
    """Read ``require`` directives; local replacements are ``non_registry``.

    A requirement satisfied by ``replace ... => ./dir`` (or ``../dir``), or
    carrying the zero pseudo-version Go writes for such modules, names no
    registry version and is never looked up.
    """
    requires: list[tuple[str, str]] = []
    local_all: set[str] = set()
    local_versions: set[tuple[str, str]] = set()
    block: str | None = None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.split("//", 1)[0].strip()
        compact = stripped.replace(" ", "").replace("\t", "")
        if compact in {"require(", "replace("}:
            block = compact[:-1]
            continue
        if block and stripped == ")":
            block = None
            continue
        directive = block
        candidate = stripped
        for keyword in ("require", "replace"):
            if block is None and re.match(rf"{keyword}\s", stripped):
                directive = keyword
                candidate = stripped[len(keyword) :].strip()
        if directive == "require":
            match = GO_REQUIRE.match(candidate)
            if match:
                requires.append((match.group(1), match.group(2)))
        elif directive == "replace":
            replacement = GO_REPLACE.match(candidate)
            if replacement and _is_go_local_path(replacement.group(3)):
                if replacement.group(2):
                    local_versions.add((replacement.group(1), replacement.group(2)))
                else:
                    local_all.add(replacement.group(1))
    found = []
    for module, version in requires:
        local = (
            module in local_all
            or (module, version) in local_versions
            or version == GO_ZERO_PSEUDO_VERSION
        )
        found.append(
            Dependency("go", module, version, relative, "non_registry" if local else "resolved")
        )
    return found


def _toml(path: Path, relative: str) -> list[Dependency]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    found: list[Dependency] = []
    project = data.get("project", {})
    if isinstance(project, dict):
        requirements = project.get("dependencies", [])
        if isinstance(requirements, list):
            for requirement in requirements:
                if not isinstance(requirement, str):
                    continue
                match = PYTHON_REQUIREMENT.match(requirement)
                if match:
                    found.append(
                        Dependency("pypi", match.group(1), match.group(2), relative, "declared")
                    )
    optional = project.get("optional-dependencies", {})
    if isinstance(optional, dict):
        for requirements in optional.values():
            if not isinstance(requirements, list):
                continue
            for requirement in requirements:
                if isinstance(requirement, str):
                    match = PYTHON_REQUIREMENT.match(requirement)
                    if match:
                        found.append(
                            Dependency("pypi", match.group(1), match.group(2), relative, "declared")
                        )
    packages = data.get("package", [])
    if isinstance(packages, list):
        for package in packages:
            if not isinstance(package, dict):
                continue
            name, version = package.get("name"), package.get("version")
            if isinstance(name, str) and isinstance(version, str):
                found.append(Dependency("pypi", name, version, relative))
    return found


def _composer_lock(path: Path, relative: str) -> list[Dependency]:
    data = _json_object(path)
    if "packages" not in data and "packages-dev" not in data:
        raise TypeError("composer lock has no package sections")
    found = []
    for section in ("packages", "packages-dev"):
        packages = data.get(section, [])
        if not isinstance(packages, list):
            raise TypeError(f"composer lock {section} must be an array")
        for package in packages:
            if not isinstance(package, dict):
                continue
            name, version = package.get("name"), package.get("version")
            if isinstance(name, str) and isinstance(version, str):
                found.append(Dependency("composer", name, version, relative))
    return found


def _nuget_packages_lock(path: Path, relative: str) -> list[Dependency]:
    data = _json_object(path)
    found: list[Dependency] = []
    frameworks = data.get("dependencies", {})
    if not isinstance(frameworks, dict):
        raise TypeError("NuGet lock dependencies must be an object")
    for packages in frameworks.values():
        if not isinstance(packages, dict):
            continue
        for name, details in packages.items():
            if not isinstance(details, dict):
                continue
            version = details.get("resolved")
            if isinstance(name, str) and isinstance(version, str):
                found.append(Dependency("nuget", name, version, relative))
    return found


def _nuget(declarations: list[nuget_manifests.Declaration]) -> list[Dependency]:
    return [
        Dependency("nuget", name, version, relative, "declared")
        for name, version, relative in declarations
    ]


def _packages_config(path: Path, relative: str) -> list[Dependency]:
    return _nuget(nuget_manifests.read_packages_config(path, relative))


VCPKG_UNPINNED = "unpinned"
_VCPKG_VERSION_FIELDS = ("version", "version-semver", "version-date", "version-string")


# vcpkg's own output and port trees hold a vcpkg.json per installed or available port.
_VCPKG_OUTPUT_FOLDERS = frozenset({"vcpkg_installed", "buildtrees"})


def _is_vcpkg_port_tree(relative: str) -> bool:
    folders = [part.casefold() for part in PurePosixPath(relative).parts[:-1]]
    # ``ports/<port>/vcpkg.json`` is a registry or vcpkg checkout, not the project's manifest.
    return bool(_VCPKG_OUTPUT_FOLDERS.intersection(folders)) or folders[-2:-1] == ["ports"]


def _vcpkg_manifest(path: Path, relative: str) -> list[Dependency]:
    """Direct ports of a ``vcpkg.json``: an ``overrides`` pin, else ``version>=``, else unpinned."""
    if _is_vcpkg_port_tree(relative):
        return []
    data = _json_object(path)
    dependencies, overrides = data.get("dependencies", []), data.get("overrides", [])
    if not isinstance(dependencies, list) or not isinstance(overrides, list):
        raise TypeError("vcpkg dependencies and overrides must be arrays")
    pinned: dict[str, str] = {}
    for item in overrides:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            continue
        version = next(
            (item[key] for key in _VCPKG_VERSION_FIELDS if isinstance(item.get(key), str)), None
        )
        if version:
            pinned[item["name"]] = version
    found = []
    for item in dependencies:
        name, minimum = (item, None) if isinstance(item, str) else (None, None)
        if isinstance(item, dict):
            name, minimum = item.get("name"), item.get("version>=")
        if not isinstance(name, str) or not name:
            continue
        version = pinned.get(name) or (
            f">={minimum}" if isinstance(minimum, str) and minimum else VCPKG_UNPINNED
        )
        found.append(Dependency("vcpkg", name, version, relative, "declared"))
    return found


def _gemfile_lock(path: Path, relative: str) -> list[Dependency]:
    found = []
    in_specs = False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if line and not line.startswith(" "):
            in_specs = False
        match = GEM_SPEC.match(line) if in_specs else None
        if match:
            found.append(Dependency("rubygems", match.group(1), match.group(2), relative))
    return found


def _xml_dependencies(path: Path, relative: str, ecosystem: str) -> list[Dependency]:
    root = ET.parse(path).getroot()
    found = []
    for element in root.iter():
        if element.tag.split("}")[-1] == "PackageReference":
            name = element.attrib.get("Include") or element.attrib.get("Update")
            version = element.attrib.get("Version")
            if version is None:
                version_element = next(
                    (child for child in element if child.tag.split("}")[-1] == "Version"), None
                )
                version = version_element.text if version_element is not None else None
            if name and version:
                found.append(Dependency(ecosystem, name, version, relative, "declared"))
        elif element.tag.split("}")[-1] == "dependency":
            values = {
                child.tag.split("}")[-1]: child.text
                for child in element
                if child.tag.split("}")[-1] in {"groupId", "artifactId", "version"}
            }
            artifact, version = values.get("artifactId"), values.get("version")
            if artifact and version:
                name = f"{values.get('groupId', '')}:{artifact}".lstrip(":")
                found.append(Dependency(ecosystem, name, version, relative, "declared"))
    return found


MAX_LOCK_RECORDS = 100_000
MAX_COORDINATE_CHARS = 16_384
_CRATES_IO_SOURCES = frozenset(
    {"registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"}
)
_PYPI_REGISTRY = "https://pypi.org/simple"
_YARN_V1_REGISTRIES = (
    "https://registry.yarnpkg.com/",
    "https://registry.npmjs.org/",
)
_YARN_FIELD = re.compile(r"^  ([A-Za-z]+):? (.+?)\s*$")


def _lock_record(
    ecosystem: str, name: Any, version: Any, relative: str, kind: str = "resolved"
) -> Dependency | None:
    """Validate one lockfile coordinate; unusable or oversized values are not guessed."""
    if not isinstance(name, str) or not isinstance(version, str) or not name or not version:
        return None
    if len(name) > MAX_COORDINATE_CHARS or len(version) > MAX_COORDINATE_CHARS:
        raise ValueError("lockfile coordinate exceeds size limit")
    return Dependency(ecosystem, name, version, relative, kind)


def _lock_packages(path: Path, label: str) -> list[dict[str, Any]]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise TypeError(f"{label} package section must be an array")
    if len(packages) > MAX_LOCK_RECORDS:
        raise ValueError(f"{label} exceeds the package record limit")
    return [package for package in packages if isinstance(package, dict)]


def _cargo_lock(path: Path, relative: str) -> list[Dependency]:
    """Registry crates only; path/workspace crates are first-party and omitted."""
    found = []
    for package in _lock_packages(path, "Cargo.lock"):
        source = package.get("source")
        if source is None:
            continue
        if isinstance(source, str) and source in _CRATES_IO_SOURCES:
            record = _lock_record(
                "crates.io", package.get("name"), package.get("version"), relative
            )
        else:
            kind = "git" if isinstance(source, str) and source.startswith("git+") else "custom"
            record = _lock_record(
                "crates.io",
                package.get("name"),
                f"{kind}:non-registry" if package.get("version") else None,
                relative,
                "non_registry",
            )
        if record is not None:
            found.append(record)
    return found


def _uv_lock(path: Path, relative: str) -> list[Dependency]:
    """PyPI registry packages only; editable/virtual/directory entries are first-party."""
    found = []
    for package in _lock_packages(path, "uv.lock"):
        source = package.get("source")
        if not isinstance(source, dict):
            continue
        registry = source.get("registry")
        if isinstance(registry, str) and registry.rstrip("/") == _PYPI_REGISTRY:
            record = _lock_record("pypi", package.get("name"), package.get("version"), relative)
        elif any(key in source for key in ("editable", "virtual", "directory", "path")):
            continue
        else:
            kind = "git" if "git" in source else "custom"
            record = _lock_record(
                "pypi",
                package.get("name"),
                f"{kind}:non-registry" if package.get("version") else None,
                relative,
                "non_registry",
            )
        if record is not None:
            found.append(record)
    return found


def _yarn_split(descriptor: str) -> tuple[str, str] | None:
    """Split ``name@range`` (scoped names keep their leading ``@``)."""
    value = descriptor.strip().strip("\"'")
    index = value.find("@", 1)
    return (value[:index], value[index + 1 :]) if index > 0 else None


def _yarn_kind(spec: str) -> str:
    protocol = spec.split(":", 1)[0].lower() if ":" in spec else ""
    if (
        protocol in {"git", "github", "gitlab", "bitbucket", "ssh"}
        or spec.startswith("git")
        or spec.split("#", 1)[0].endswith(".git")
    ):
        return "git"
    if protocol in {"http", "https"}:
        return "tarball"
    if protocol in {"file", "link", "portal", "exec"}:
        return "file"
    return "custom"


def _yarn_entries(text: str) -> list[tuple[list[str], dict[str, str]]]:
    entries: list[tuple[list[str], dict[str, str]]] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            if line.rstrip().endswith(":"):
                headers = [item for item in line.rstrip()[:-1].split(",") if item.strip()]
                entries.append((headers, {}))
            continue
        field = _YARN_FIELD.match(line)
        if field and entries:
            entries[-1][1].setdefault(field.group(1), field.group(2).strip().strip("\"'"))
    if len(entries) > MAX_LOCK_RECORDS:
        raise ValueError("yarn.lock exceeds the package record limit")
    return entries


def _yarn_lock(path: Path, relative: str) -> list[Dependency]:
    """Classic v1 and Berry (v2+) lockfiles; only npm-registry entries are queried."""
    text = path.read_text(encoding="utf-8", errors="replace")
    berry = any(line.startswith("__metadata:") for line in text.splitlines())
    if not berry and "yarn lockfile v1" not in text[:1024]:
        raise TypeError("unsupported or malformed yarn.lock")
    found = []
    for headers, fields in _yarn_entries(text):
        version = fields.get("version")
        if version is None or not headers or headers[0].strip().strip("\"'") == "__metadata":
            continue
        if berry:
            resolution = _yarn_split(fields.get("resolution", ""))
            if resolution is None:
                continue
            name, spec = resolution
            if spec.startswith(("workspace:", "patch:")):
                continue
            registry = spec.startswith("npm:")
        else:
            descriptor = _yarn_split(headers[0])
            if descriptor is None:
                continue
            name, spec = descriptor
            if spec.startswith("npm:") and (aliased := _yarn_split(spec[4:])):
                name = aliased[0]
            if spec.startswith("workspace:"):
                continue
            registry = fields.get("resolved", "").startswith(_YARN_V1_REGISTRIES)
        if registry:
            record = _lock_record("npm", name, version, relative)
        else:
            record = _lock_record(
                "npm", name, f"{_yarn_kind(spec)}:non-registry", relative, "non_registry"
            )
        if record is not None:
            found.append(record)
    return found


def _jsonc_loads(text: str) -> Any:
    """JSON with comments and trailing commas (Bun's text lockfile); strings are kept intact."""
    out: list[str] = []
    index, length = 0, len(text)
    while index < length:
        char = text[index]
        if char == '"':
            end = index + 1
            while end < length and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            out.append(text[index : end + 1])
            index = end + 1
        elif text.startswith("//", index):
            newline = text.find("\n", index)
            index = length if newline < 0 else newline
        elif text.startswith("/*", index):
            close = text.find("*/", index + 2)
            index = length if close < 0 else close + 2
        elif char == ",":
            ahead = index + 1
            while ahead < length and text[ahead] in " \t\r\n":
                ahead += 1
            if ahead < length and text[ahead] in "]}":
                index += 1  # a trailing comma
            else:
                out.append(char)
                index += 1
        else:
            out.append(char)
            index += 1
    return json.loads("".join(out))


def _bun_install_name(key: str) -> str:
    """The install name of a ``packages`` key: ``parent/@scope/child`` installs ``@scope/child``."""
    parts = key.split("/")
    if len(parts) >= 2 and parts[-2].startswith("@"):
        return "/".join(parts[-2:])
    return parts[-1]


# The public npm registry as Bun records it: "" for the default registry, else its URL.
_BUN_PUBLIC_REGISTRIES = frozenset(
    {"", "https://registry.npmjs.org/", "https://registry.npmjs.org", *_YARN_V1_REGISTRIES}
)


def _bun_lock(path: Path, relative: str) -> list[Dependency]:
    """Bun's text lockfile (``bun.lock``, Bun 1.2+): a ``packages`` map of install key to
    ``["name@version", registry, info, integrity]``. Workspace, link and root entries are the
    project's own packages; git, file, tarball and custom-registry entries are recorded as
    non-registry, so a private package name is never sent to a public lookup."""
    data = _jsonc_loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("lockfileVersion"), int):
        raise TypeError("unsupported or malformed bun.lock")
    packages = data.get("packages", {})
    if not isinstance(packages, dict):
        raise TypeError("bun.lock packages must be an object")
    if len(packages) > MAX_LOCK_RECORDS:
        raise ValueError("bun.lock exceeds the package record limit")
    found = []
    for key, entry in packages.items():
        if not isinstance(key, str) or not isinstance(entry, list) or not entry:
            continue
        ident = entry[0]
        split = _yarn_split(ident) if isinstance(ident, str) else None
        if split is None:
            continue
        name, spec = split
        if spec.startswith(("workspace:", "link:", "root:")):
            continue
        if spec.startswith("npm:") and (aliased := _yarn_split(spec[4:])):
            name, spec = aliased
        source = entry[1] if len(entry) > 1 else None
        registry = isinstance(source, str) and ":" not in spec
        if registry and source not in _BUN_PUBLIC_REGISTRIES:
            spec, registry = "custom-registry", False  # a private or mirror registry
        if registry:
            record = _lock_record("npm", name, spec, relative)
            install = _bun_install_name(key)
            if record is not None and install != name and NPM_PACKAGE_NAME.match(install):
                record = replace(record, aliases=(install,))
        else:
            record = _lock_record(
                "npm", name, f"{_yarn_kind(spec)}:non-registry", relative, "non_registry"
            )
        if record is not None:
            found.append(record)
    return found


def _bun_lockb(path: Path, relative: str) -> list[Dependency]:
    """Bun's binary lockfile (before Bun 1.2) is not read; the gap is reported, not guessed."""
    raise _UnreadLockfile(UNREAD_BUN_LOCKB)


UNREAD_MARKER = "not read: "
UNREAD_BUN_LOCKB = (
    UNREAD_MARKER + "binary Bun lockfile; its packages are not inventoried (Bun 1.2+ writes a "
    "text bun.lock, or run `bun install --save-text-lockfile`)"
)
UNREAD_PACKAGE_SWIFT = (
    UNREAD_MARKER + "Swift package manifest without a Package.resolved beside it; its "
    "dependencies are declared in Swift code, which is not run, so they are not inventoried"
)
UNREAD_GRADLE_SCRIPT = (
    UNREAD_MARKER + "Gradle build script; dependencies declared in it are code, which is not "
    "run, so only those in a version catalog (libs.versions.toml) are inventoried"
)
UNREAD_REASONS = (UNREAD_BUN_LOCKB, UNREAD_PACKAGE_SWIFT, UNREAD_GRADLE_SCRIPT)


def unread_split(error: str) -> tuple[str, str] | None:
    """``(path, reason)`` for an error naming a dependency file that is deliberately not read,
    else None. Matched on the whole known reason, so a path holding ": not read: " never
    counts."""
    for reason in UNREAD_REASONS:
        suffix = f": {reason}"
        if error.endswith(suffix):
            return error[: -len(suffix)], reason[len(UNREAD_MARKER) :]
    return None


def _package_swift(path: Path, relative: str) -> list[Dependency]:
    """A Package.swift is covered by the Package.resolved beside it; alone, it is a gap."""
    if (path.parent / "Package.resolved").is_file():
        return []
    raise _UnreadLockfile(UNREAD_PACKAGE_SWIFT)


def _gradle_script(path: Path, relative: str) -> list[Dependency]:
    raise _UnreadLockfile(UNREAD_GRADLE_SCRIPT)


def _swift_package_name(location: str) -> str | None:
    """``host/owner/repo`` for a SwiftPM pin location (https or scp-style git); credentials,
    the scheme and a ``.git`` suffix are dropped, so no secret reaches the inventory."""
    text = location.strip()
    if not text:
        return None
    if "://" not in text and re.match(r"^[^/@]+@[^/:]+:", text):  # git@host:owner/repo.git
        text = "ssh://" + text.replace(":", "/", 1)
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    route = parts.path.strip("/")
    route = route.removesuffix(".git")
    if not host or not route:
        return None
    return f"{host}/{route}"


def _package_resolved(path: Path, relative: str) -> list[Dependency]:
    """SwiftPM ``Package.resolved`` v1 (``object.pins``) and v2/v3 (``pins``). A pin with a
    version tag is a resolved coordinate named ``host/owner/repo``; a branch or revision pin
    is non-registry; local and file-system pins are the project's own."""
    data = _json_object(path)
    version = data.get("version")
    if version == 1:
        container = data.get("object")
        pins = container.get("pins") if isinstance(container, dict) else None
    elif isinstance(version, int) and version >= 2:
        pins = data.get("pins")
    else:
        raise TypeError("unsupported Package.resolved version")
    if not isinstance(pins, list):
        raise TypeError("Package.resolved pins must be an array")
    if len(pins) > MAX_LOCK_RECORDS:
        raise ValueError("Package.resolved exceeds the package record limit")
    found = []
    for pin in pins:
        if not isinstance(pin, dict):
            continue
        if pin.get("kind") in {"localSourceControl", "fileSystem"}:
            continue
        state = pin.get("state")
        if not isinstance(state, dict):
            continue
        if pin.get("kind") == "registry":
            name: str | None = pin.get("identity") if isinstance(pin.get("identity"), str) else None
        else:
            location = pin.get("location") or pin.get("repositoryURL")
            name = _swift_package_name(location) if isinstance(location, str) else None
        if name is None:
            continue
        tag = state.get("version")
        if isinstance(tag, str) and tag:
            record = _lock_record("swift", name, tag, relative)
        else:
            record = _lock_record("swift", name, "git:non-registry", relative, "non_registry")
        if record is not None:
            found.append(record)
    return found


def _catalog_version(value: Any, versions: dict[str, Any]) -> str | None:
    """A version catalog version: a string, ``{ref = ...}`` or a rich ``{strictly, require,
    prefer}`` table (the first present, in that order)."""
    if isinstance(value, dict) and isinstance(value.get("ref"), str):
        value = versions.get(value["ref"])
    if isinstance(value, dict):
        value = next(
            (
                value[key]
                for key in ("strictly", "require", "prefer")
                if isinstance(value.get(key), str)
            ),
            None,
        )
    return value if isinstance(value, str) and value else None


def _gradle_catalog(path: Path, relative: str) -> list[Dependency]:
    """Gradle version catalog ``[libraries]``: ``"group:artifact:version"`` strings, or tables
    with ``module`` (or ``group`` and ``name``) and ``version`` / ``version.ref``. A library
    whose version a platform or BOM supplies has none here and is not guessed."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    versions = data.get("versions", {})
    libraries = data.get("libraries", {})
    if not isinstance(versions, dict) or not isinstance(libraries, dict):
        raise TypeError("version catalog sections must be tables")
    if len(libraries) > MAX_LOCK_RECORDS:
        raise ValueError("version catalog exceeds the package record limit")
    found = []
    for entry in libraries.values():
        module: Any
        version: str | None
        if isinstance(entry, str):
            pieces = entry.split(":")
            if len(pieces) != 3:
                continue
            module, version = f"{pieces[0]}:{pieces[1]}", pieces[2] or None
        elif isinstance(entry, dict):
            module = entry.get("module")
            if not isinstance(module, str):
                group, artifact = entry.get("group"), entry.get("name")
                module = (
                    f"{group}:{artifact}"
                    if isinstance(group, str) and isinstance(artifact, str)
                    else None
                )
            version = _catalog_version(entry.get("version"), versions)
        else:
            continue
        if not isinstance(module, str) or module.count(":") != 1 or not version:
            continue
        record = _lock_record("maven", module, version, relative, "declared")
        if record is not None:
            found.append(record)
    return found


class _UnreadLockfile(TypeError):
    """A lockfile format that is recognised but deliberately not parsed."""


PARSERS: dict[str, tuple[str, Callable[[Path, str], list[Dependency]]]] = {
    "requirements.txt": ("pypi", _requirements),
    "package-lock.json": ("npm", _package_lock),
    "pnpm-lock.yaml": ("npm", parse_pnpm_lock),
    "yarn.lock": ("npm", _yarn_lock),
    "bun.lock": ("npm", _bun_lock),
    "bun.lockb": ("npm", _bun_lockb),
    "cargo.lock": ("crates.io", _cargo_lock),
    "uv.lock": ("pypi", _uv_lock),
    "packages.lock.json": ("nuget", _nuget_packages_lock),
    "packages.config": ("nuget", _packages_config),
    "vcpkg.json": ("vcpkg", _vcpkg_manifest),
    "go.mod": ("go", _go_mod),
    "pyproject.toml": ("pypi", _toml),
    "poetry.lock": ("pypi", _toml),
    "composer.lock": ("composer", _composer_lock),
    "gemfile.lock": ("rubygems", _gemfile_lock),
    "package.resolved": ("swift", _package_resolved),
    "package.swift": ("swift", _package_swift),
    "libs.versions.toml": ("maven", _gradle_catalog),
    "build.gradle": ("maven", _gradle_script),
    "build.gradle.kts": ("maven", _gradle_script),
    "pom.xml": ("maven", lambda path, relative: _xml_dependencies(path, relative, "maven")),
}


# Folder names whose manifests are test fixtures or retired copies rather than live
# dependencies. Whole path components only (case-insensitive, either separator), so
# ``fixtures-lib/``, ``src/archive_utils/`` and ``archive.py`` stay production.
FIXTURE_DIRS = frozenset(
    {"fixtures", "fixture", "__fixtures__", "testdata", "test-data", "test_data"}
)
ARCHIVED_DIRS = frozenset({"archived", "archive"})
NON_PRODUCTION_ORIGINS = frozenset({"fixture", "archived"})
NON_PRODUCTION_REASONS = {
    "fixture": "Path heuristic: the manifest is inside a test-fixture folder "
    "(fixtures, fixture, __fixtures__, testdata, test-data or test_data).",
    "archived": "Path heuristic: the manifest is inside an archived folder (archived or archive).",
}


def manifest_origin(path: str | None) -> str:
    """``fixture``, ``archived``, ``vendored`` or ``first_party`` for one manifest path.

    Fixture and archived are a folder-name heuristic, not proof the manifest is unused;
    they are checked first, so a fixture inside a vendored copy is still a fixture.
    """
    if not path:
        return "first_party"
    folders = {part.casefold() for part in PurePosixPath(path.replace("\\", "/")).parts[:-1]}
    if folders & FIXTURE_DIRS:
        return "fixture"
    if folders & ARCHIVED_DIRS:
        return "archived"
    return "vendored" if code_origin(path)[0] == "vendored" else "first_party"


def origin_for_paths(paths: tuple[str, ...] | list[str]) -> str:
    """First-party when any source manifest is in team (or unknown-origin) code.

    Vendored means the shared classifier's ``vendored`` origin: a folder declared with
    ``--vendored`` or a conventional third-party folder such as ``third_party/``.
    Fixture or archived only when every source manifest is in such a folder.
    """
    per_path = {manifest_origin(path) for path in paths}
    if per_path and per_path <= NON_PRODUCTION_ORIGINS:
        return "fixture" if "fixture" in per_path else "archived"
    production = [path for path in paths if manifest_origin(path) not in NON_PRODUCTION_ORIGINS]
    origins = {code_origin(path)[0] for path in production}
    # Generated output inside a vendored copy (its build folder) does not make it the team's.
    if "vendored" in origins and origins <= {"vendored", "generated"}:
        return "vendored"
    return "first_party"


def team_dependencies(dependencies: list[Dependency]) -> tuple[list[Dependency], int]:
    """Dependencies the team itself declares, for evidence that describes the team's stack.

    A record declared only in generated or vendored manifests is left out (and
    counted); a record also declared by the team cites the team's manifest. The
    dependency inventory and advisory checks still use every record.
    """
    kept: list[Dependency] = []
    left_out = 0
    for dependency in dependencies:
        paths = [path for path in (dependency.source_path, *dependency.source_paths) if path]
        team_paths = [path for path in paths if counts_as_team_code(path)]
        if paths and not team_paths:
            left_out += 1
        elif dependency.source_path and dependency.source_path not in team_paths:
            kept.append(replace(dependency, source_path=team_paths[0]))
        else:
            kept.append(dependency)
    return kept, left_out


def is_supported_manifest(path: Path) -> bool:
    return (
        path.name.lower() in PARSERS
        or nuget_manifests.is_project_file(path)
        or nuget_manifests.is_central_versions_file(path)
    )


def _canonical_package_name(ecosystem: str, name: str) -> str:
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "nuget":
        return name.casefold()
    return name


def discover_dependencies(
    root: Path,
    include_errors: bool = False,
    excludes: tuple[str, ...] = (),
    exclude_paths: tuple[Path, ...] = (),
    *,
    include_hidden: bool = False,
    scope_paths: frozenset[str] | None = None,
    notes: list[str] | None = None,
) -> list[Dependency] | tuple[list[Dependency], list[str]]:
    """Read supported manifests inside the scan scope (``scope_paths``, else derived).

    ``notes`` collects coverage gaps that are not parse errors, such as a
    requirements ``-r`` include that was not followed.
    """
    dependencies: set[Dependency] = set()
    errors: list[str] = []
    central_versions: list[nuget_manifests.CentralVersions] = []
    central_references: dict[str, list[str]] = {}
    include_notes: list[str] = notes if notes is not None else []
    entries = scoped_files(
        root,
        scope_paths,
        excludes=excludes,
        include_hidden=include_hidden,
        exclude_paths=exclude_paths,
    )
    in_scope = frozenset(entry.relative_path for entry in entries)
    for entry in entries:
        if not is_supported_manifest(entry.path):
            continue
        try:
            if entry.path.stat().st_size > MAX_MANIFEST_BYTES:
                errors.append(f"{entry.relative_path}: manifest exceeds size limit")
                continue
            if nuget_manifests.is_central_versions_file(entry.path):
                central, global_references = nuget_manifests.read_central_versions(
                    entry.path, entry.relative_path
                )
                central_versions.append(central)
                dependencies.update(_nuget(global_references))
            elif nuget_manifests.is_project_file(entry.path):
                versioned, versionless = nuget_manifests.read_project(
                    entry.path, entry.relative_path
                )
                dependencies.update(_nuget(versioned))
                if versionless:
                    central_references[entry.relative_path] = versionless
            elif entry.path.name.lower() == "requirements.txt":
                dependencies.update(
                    _requirements(
                        entry.path,
                        entry.relative_path,
                        in_scope=in_scope,
                        notes=include_notes,
                    )
                )
            else:
                _, parser = PARSERS[Path(entry.relative_path).name.lower()]
                dependencies.update(parser(entry.path, entry.relative_path))
        except (
            OSError,
            ValueError,
            TypeError,
            ET.ParseError,
            tomllib.TOMLDecodeError,
        ) as exc:
            if isinstance(exc, _UnreadLockfile):
                errors.append(f"{entry.relative_path}: {exc}")
                continue
            errors.append(f"{entry.relative_path}: unable to parse manifest ({type(exc).__name__})")
    # Central Package Management: versions join to projects once every file is read.
    dependencies.update(
        _nuget(nuget_manifests.resolve_central_references(central_references, central_versions))
    )
    records_by_coordinate: dict[tuple[str, str, str, str], tuple[set[str], set[str], set[str]]] = {}
    for dependency in dependencies:
        coordinate = (
            dependency.ecosystem,
            _canonical_package_name(dependency.ecosystem, dependency.name),
            dependency.version,
            dependency.version_kind,
        )
        source_paths, display_names, aliases = records_by_coordinate.setdefault(
            coordinate, (set(), set(), set())
        )
        source_paths.add(dependency.source_path)
        display_names.add(dependency.name)
        aliases.update(dependency.aliases)
    result: list[Dependency] = []
    for (ecosystem, _, version, version_kind), (
        source_paths,
        display_names,
        aliases,
    ) in records_by_coordinate.items():
        sources = tuple(sorted(source_paths))
        name = min(display_names, key=lambda value: (value.casefold(), value))
        result.append(
            Dependency(
                ecosystem=ecosystem,
                name=name,
                version=version,
                source_path=sources[0],
                version_kind=version_kind,
                source_paths=sources,
                origin=origin_for_paths(sources),
                aliases=tuple(sorted(aliases)),
            )
        )
    result.sort(
        key=lambda dependency: (
            dependency.ecosystem.casefold(),
            dependency.name.casefold(),
            dependency.version,
            dependency.version_kind,
        )
    )
    if include_errors:
        return result, errors
    return result
