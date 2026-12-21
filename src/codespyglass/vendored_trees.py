"""Break vendored code down by the upstream tree it belongs to.

The shared classifier decides *whether* a path is vendored; this module only decides
*which tree* a vendored path belongs to, so every row adds up to the figures the report
already shows for vendored code. ``TreeIndex`` is that mapping and is independent of the
counts, so another per-tree view can use it without repeating the rules.

Licence and marker files are read to recognize a licence or an upstream project. Their
text is never copied: only a licence identifier, ``host/owner/name`` and a pin are kept.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tomllib
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from codespyglass.advisories import vulnerability_sort_key
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.osv_scanner import Vulnerability
from codespyglass.analyzers.package_licenses import DeclaredPackageLicense
from codespyglass.file_classification import code_origin
from codespyglass.git_stream import git_command, git_environment
from codespyglass.languages.source_origin import declared_vendored_patterns
from codespyglass.models import AnalyzerStatus, Finding
from codespyglass.path_globs import matches_glob

CONTRACT_VERSION = "1.0"
SEVERITIES = ("critical", "high", "medium", "low", "unknown")
MAX_DETAIL_ROWS = 100
MAX_READ_BYTES = 256 * 1024
MAX_LICENCE_FILES = 5
GIT_TIMEOUT_SECONDS = 10.0
_COPY_FOLDERS = {"vendor", "third_party", "third-party", "3rdparty"}
_LIBRARY_PARENTS = {("wwwroot", "lib"), ("public", "lib"), ("public", "libs")}
_LICENCE_NAME = re.compile(
    r"(?:licen[cs]e|copying)(?:[-_.][\w-]+)?(?:\.(?:txt|md|rst))?", re.IGNORECASE
)
_MARKER_NAMES = {
    "upstream",
    "upstream.md",
    "upstream.txt",
    ".vendored-from",
    "vendored-from",
    "vendored.md",
    "metadata",
    "readme.chromium",
}
_MANIFEST_NAMES = ("package.json", "cargo.toml", "pyproject.toml", "go.mod")
_IDENTITY = re.compile(
    r"(?:(?:git\+)?(?:https?|ssh|git)://(?:[^\s/@]*@)?|\b[\w.-]+@)"
    r"(?P<host>[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::\d+)?[/:]"
    r"(?P<owner>[\w.-]+)/(?P<name>[\w.-]+)"
)
_PIN_LINE = re.compile(
    r"^[\s>*#-]*(?:upstream[ _-]+)?(?:commit|revision|rev|sha|tag|release|version|pin(?:ned)?|ref)"
    r"(?:[ _-]+(?:hash|sha|id))?\**\s*[:=]\s*[\"'`]?(?P<pin>[\w.+-]{1,64})[\"'`,]*\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_COMMIT = re.compile(r"\b[0-9a-f]{40}\b")
_PIN_VALUE = re.compile(r"v?\d[\w.+-]{0,63}|[0-9a-f]{7,64}|[\w.-]*\d[\w.+-]*", re.IGNORECASE)
_SPDX_LINE = re.compile(r"SPDX-License-Identifier:\s*([A-Za-z0-9.+-]{2,40})")
# (identifier, phrases that must all appear); the first match wins.
_LICENCE_TEXTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Apache-2.0", ("apache license", "version 2.0")),
    ("AGPL-3.0", ("gnu affero general public license", "version 3")),
    ("LGPL-3.0", ("gnu lesser general public license", "version 3")),
    ("LGPL-2.1", ("gnu lesser general public license", "version 2.1")),
    ("GPL-3.0", ("gnu general public license", "version 3")),
    ("GPL-2.0", ("gnu general public license", "version 2")),
    ("MPL-2.0", ("mozilla public license", "version 2.0")),
    ("MIT", ("permission is hereby granted, free of charge",)),
    ("ISC", ("permission to use, copy, modify, and/or distribute this software",)),
    ("BSD-3-Clause", ("redistribution and use in source and binary forms", "neither the name")),
    ("BSD-2-Clause", ("redistribution and use in source and binary forms",)),
)

LIMITATIONS = [
    "Rows cover paths the classifier labels vendored. Generated or build output inside a vendored tree keeps its generated label and is not counted here.",
    "Files and lines cover the file inventory. Committed files in default-ignored folders such as vendor/ are checked for secrets and weak cryptography but are not inventoried.",
    "An advisory match is recorded once per package version. It counts in the tree of the lockfile it is recorded under; other trees with the same match list it as shared.",
    "Upstream and pin are what the tree states about itself. They are not checked against the upstream project.",
    "A licence is recognized from common wording and is not a legal conclusion.",
]


@dataclass(frozen=True)
class TreeRoot:
    """Where a vendored tree starts and which rule found it."""

    path: str
    detection: str  # "declared" (--vendored) or "conventional"
    rule: str  # the --vendored glob, or the conventional folder

    @property
    def id(self) -> str:
        return "vendored-tree-" + hashlib.sha256(self.path.encode()).hexdigest()[:12]


def _declared_root(parts: Sequence[str], patterns: Iterable[str]) -> TreeRoot | None:
    """The outermost folder each glob matches; the most specific glob owns the path."""
    best: TreeRoot | None = None
    for pattern in patterns:
        for length in range(1, len(parts) + 1):
            if matches_glob("/".join(parts[:length]), pattern):
                # A glob that names a file itself describes the folder the file is in.
                folder = "/".join(parts[: min(length, len(parts) - 1)]) or "."
                if best is None or folder.count("/") > best.path.count("/"):
                    best = TreeRoot(folder, "declared", pattern)
                break
    return best


def _conventional_root(parts: Sequence[str]) -> TreeRoot | None:
    folders = [part.lower() for part in parts[:-1]]
    for index, folder in enumerate(folders):
        library = tuple(folders[index : index + 2]) in _LIBRARY_PARENTS
        end = index + (2 if library else 1)
        container = "/".join(parts[:end])
        if folder == "node_modules":
            # Installed packages: one tree, not one per package.
            return TreeRoot(container, "conventional", container)
        if library or folder in _COPY_FOLDERS:
            child = parts[end] if end < len(folders) else None
            # vendor/github.com/... is a package manager's layout, not a tree called github.com.
            if child is None or (folder == "vendor" and "." in child):
                return TreeRoot(container, "conventional", container)
            return TreeRoot(f"{container}/{child}", "conventional", container)
    return None


class TreeIndex:
    """Maps a scan-relative path to the vendored tree that owns it."""

    def __init__(self, patterns: Iterable[str] | None = None) -> None:
        self._patterns = tuple(declared_vendored_patterns() if patterns is None else patterns)
        self._cache: dict[str, TreeRoot | None] = {}
        self.roots: dict[str, TreeRoot] = {}

    def tree_for(self, path: str | None) -> TreeRoot | None:
        """The owning tree, or None when the path is not vendored code."""
        if not path:
            return None
        normalized = path.replace("\\", "/")
        if normalized not in self._cache:
            self._cache[normalized] = self._find(normalized)
        return self._cache[normalized]

    def _find(self, path: str) -> TreeRoot | None:
        if code_origin(path)[0] != "vendored":
            return None
        parts = path.split("/")
        found = _declared_root(parts, self._patterns) or _conventional_root(parts)
        # Keep the first rule seen for a folder, so one folder is always one tree.
        return self.roots.setdefault(found.path, found) if found is not None else None


@dataclass
class VendoredTree:
    """One row of the breakdown. ``None`` means the check did not run for this scan."""

    id: str
    path: str
    detection: str
    rule: str
    files: int = 0
    loc: int = 0
    lines: int = 0
    advisories: dict[str, int] | None = None
    advisories_shared: int | None = None
    secrets: int | None = None
    cryptography: int | None = None
    other_findings: int = 0
    licence: dict[str, Any] = field(default_factory=dict)
    upstream: dict[str, Any] | None = None
    details: dict[str, list[dict[str, Any]]] = field(default_factory=dict)


def _severity(value: str | None) -> str:
    lowered = (value or "").strip().casefold()
    return lowered if lowered in SEVERITIES else "unknown"


def _read(root: Path, relative: str) -> str:
    """Bounded text of one regular file inside the scan root; empty when unreadable."""
    path = root / relative
    try:
        if path.is_symlink() or not path.is_file():
            return ""
        if not path.resolve().is_relative_to(root.resolve()):
            return ""
        with path.open("rb") as handle:
            return handle.read(MAX_READ_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return ""


def upstream_identity(value: object) -> str | None:
    """``host/owner/name`` from a repository URL, without credentials, query or fragment."""
    if not isinstance(value, str):
        return None
    match = _IDENTITY.search(value)
    if match is None:
        return None
    name = match["name"].rstrip(".").removesuffix(".git")
    return f"{match['host'].lower()}/{match['owner']}/{name}" if name else None


def _pin(value: object) -> str | None:
    text = value.strip() if isinstance(value, str) else ""
    return text if len(text) <= 64 and _PIN_VALUE.fullmatch(text) else None


def _marker_upstream(text: str) -> tuple[str | None, str | None]:
    pin = next((found for m in _PIN_LINE.finditer(text) if (found := _pin(m["pin"]))), None)
    if pin is None and (commit := _COMMIT.search(text)):
        pin = commit[0]
    return upstream_identity(text), pin


def _manifest_upstream(name: str, text: str) -> tuple[str | None, str | None]:
    try:
        if name == "go.mod":
            module = re.search(
                r"^module\s+\"?([\w.-]+\.[\w-]+/[\w.-]+/[\w.-]+)", text, re.MULTILINE
            )
            return (module[1] if module else None), None
        if name == "package.json":
            data = json.loads(text)
            repository = data.get("repository")
            url = repository.get("url") if isinstance(repository, dict) else repository
            if isinstance(url, str) and re.fullmatch(r"(?:github:)?[\w.-]+/[\w.-]+", url):
                url = "https://github.com/" + url.removeprefix("github:")
            return upstream_identity(url), _pin(data.get("version"))
        data = tomllib.loads(text)
        if name == "cargo.toml":
            package = data.get("package", {})
            return upstream_identity(package.get("repository")), _pin(package.get("version"))
        project = data.get("project", {})
        links = {str(k).casefold(): v for k, v in project.get("urls", {}).items()}
        for key in ("repository", "source", "source code", "github", "homepage"):
            if identity := upstream_identity(links.get(key)):
                return identity, _pin(project.get("version"))
        return None, _pin(project.get("version"))
    except (ValueError, AttributeError, TypeError, RecursionError):
        return None, None


def _submodules(root: Path) -> dict[str, str | None]:
    """Submodule path to upstream identity, from the scan root's ``.gitmodules``."""
    found: dict[str, str | None] = {}
    for section in re.split(r"^\s*\[", _read(root, ".gitmodules"), flags=re.MULTILINE)[1:]:
        values = dict(re.findall(r"^\s*(path|url)\s*=\s*(.+?)\s*$", section, re.MULTILINE))
        if values.get("path"):
            found[values["path"].strip('"/')] = upstream_identity(values.get("url"))
    return found


def _submodule_commit(root: Path, path: str) -> str | None:
    try:
        completed = subprocess.run(
            git_command(root, ["ls-files", "--stage", "--", f":(literal){path}"]),
            capture_output=True,
            env=git_environment(),
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.match(rb"160000 ([0-9a-f]{40,64}) ", completed.stdout)
    return match[1].decode() if match and completed.returncode == 0 else None


def _upstream(
    root: Path, tree: TreeRoot, top_files: Mapping[str, str], submodules: Mapping[str, str | None]
) -> dict[str, Any] | None:
    """What the tree records about its origin: marker file, then submodule, then manifest."""
    records: list[tuple[str, str, str | None, str | None]] = []
    for name in sorted(_MARKER_NAMES & top_files.keys()):
        records.append(
            ("marker_file", top_files[name], *_marker_upstream(_read(root, top_files[name])))
        )
    if tree.path in submodules:
        records.append(
            (
                "submodule",
                ".gitmodules",
                submodules[tree.path],
                _submodule_commit(root, tree.path),
            )
        )
    for name in _MANIFEST_NAMES:
        if name in top_files:
            path = top_files[name]
            records.append(("manifest", path, *_manifest_upstream(name, _read(root, path))))
    project = next((record for record in records if record[2]), None)
    pinned = next((record for record in records if record[3]), None)
    if project is None and pinned is None:
        return None
    return {
        "project": project[2] if project else None,
        "project_source": project[0] if project else None,
        "project_source_path": project[1] if project else None,
        "pin": pinned[3] if pinned else None,
        "pin_source": pinned[0] if pinned else None,
        "pin_source_path": pinned[1] if pinned else None,
    }


def recognize_licence(text: str) -> str | None:
    """An SPDX-style identifier for common licence wording, or None."""
    if spdx := _SPDX_LINE.search(text):
        return spdx[1]
    # The start is enough, and avoids licences quoted later in the file.
    normalized = " ".join(text[:4000].casefold().split())
    return next(
        (name for name, phrases in _LICENCE_TEXTS if all(p in normalized for p in phrases)), None
    )


def _nearest(paths: Iterable[str]) -> list[str]:
    """The paths closest to the tree root, in a stable order."""
    ordered = sorted(paths, key=lambda path: (path.count("/"), path))
    return [path for path in ordered if path.count("/") == ordered[0].count("/")]


def _licence(
    root: Path, paths: Sequence[str], declared: Sequence[DeclaredPackageLicense]
) -> dict[str, Any]:
    files = _nearest(p for p in paths if _LICENCE_NAME.fullmatch(p.rsplit("/", 1)[-1]))
    nearest = set(_nearest(item.source_path for item in declared))
    return {
        "files": [
            {"path": path, "identifier": recognize_licence(_read(root, path))}
            for path in files[:MAX_LICENCE_FILES]
        ],
        "files_total": len(files),
        "declared": sorted({item.license for item in declared if item.source_path in nearest}),
    }


def _ran(analyzers: Sequence[AnalyzerStatus], name: str) -> bool:
    status = next((item.status for item in analyzers if item.name == name), None)
    return status in {"completed", "partial"}


def _review_rows(review: Mapping[str, Any] | None, key: str) -> list[dict[str, Any]]:
    rows = ((review or {}).get(key) or {}).get("findings") or []
    # Post-quantum algorithms are inventory, not something to fix.
    return [row for row in rows if row.get("category") != "post_quantum"]


def _review_total(review: Mapping[str, Any] | None, key: str) -> int:
    counts = ((review or {}).get(key) or {}).get("counts") or {}
    return int((counts.get("by_origin") or {}).get("vendored") or 0)


def build_vendored_trees(
    root: Path,
    items: Sequence[FileInventory],
    *,
    vulnerabilities: Sequence[Vulnerability] = (),
    findings: Sequence[Finding] = (),
    analyzers: Sequence[AnalyzerStatus] = (),
    declared_licences: Sequence[DeclaredPackageLicense] = (),
    secrets_crypto: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The per-tree breakdown, the combined vendored totals and what could not be attributed."""
    index = TreeIndex()
    trees: dict[str, VendoredTree] = {}
    paths: dict[str, list[str]] = defaultdict(list)
    licences: dict[str, list[DeclaredPackageLicense]] = defaultdict(list)
    has_advisories = bool(vulnerabilities) or _ran(analyzers, "vulnerability_lookup")
    has_secrets = _ran(analyzers, "secret_scan")
    has_crypto = _ran(analyzers, "crypto_review")

    def tree_of(path: str | None) -> VendoredTree | None:
        found = index.tree_for(path)
        if found is None:
            return None
        if found.path not in trees:
            trees[found.path] = VendoredTree(
                found.id,
                found.path,
                found.detection,
                found.rule,
                advisories=dict.fromkeys(SEVERITIES, 0) if has_advisories else None,
                advisories_shared=0 if has_advisories else None,
                secrets=0 if has_secrets else None,
                cryptography=0 if has_crypto else None,
                details={"advisories": [], "secrets": [], "cryptography": [], "other_findings": []},
            )
        return trees[found.path]

    def add_detail(tree: VendoredTree, kind: str, row: dict[str, Any]) -> None:
        if len(tree.details[kind]) < MAX_DETAIL_ROWS:
            tree.details[kind].append(row)

    for item in items:
        if tree := tree_of(item.path):
            tree.files += 1
            tree.loc += item.loc
            tree.lines += item.total_lines
            paths[tree.path].append(item.path)

    for match in sorted(vulnerabilities, key=vulnerability_sort_key):
        owner = tree_of(match.source_path) if match.vendored else None
        severity = _severity(match.severity)
        row = {
            "advisory_id": match.advisory_id,
            "package": match.package,
            "version": match.version,
            "severity": severity,
            "fixed_versions": list(match.fixed_versions),
        }
        if owner is not None and owner.advisories is not None:
            owner.advisories[severity] += 1
            add_detail(owner, "advisories", {**row, "path": match.source_path, "shared": False})
        seen = {owner.path} if owner is not None else set()
        for other in match.other_source_paths:
            sharer = tree_of(other)
            if sharer is None or sharer.path in seen:
                continue
            seen.add(sharer.path)
            sharer.advisories_shared = (sharer.advisories_shared or 0) + 1
            add_detail(sharer, "advisories", {**row, "path": other, "shared": True})

    for match_row in _review_rows(secrets_crypto, "secrets"):
        if (tree := tree_of(match_row.get("path"))) and tree.secrets is not None:
            tree.secrets += 1
            add_detail(
                tree,
                "secrets",
                {
                    key: match_row.get(key)
                    for key in ("rule_id", "severity", "path", "line", "source")
                },
            )
    for match_row in _review_rows(secrets_crypto, "cryptography"):
        if (tree := tree_of(match_row.get("path"))) and tree.cryptography is not None:
            tree.cryptography += 1
            add_detail(
                tree,
                "cryptography",
                {
                    key: match_row.get(key)
                    for key in ("rule_id", "algorithm", "severity", "path", "line")
                },
            )
    for finding in findings:
        if finding.category in {"secrets", "cryptography"}:
            continue  # Counted from the review rows above.
        for evidence in finding.evidence:
            if tree := tree_of(evidence.path):
                tree.other_findings += 1
                add_detail(
                    tree,
                    "other_findings",
                    {"finding_id": finding.id, "title": finding.title, "path": evidence.path},
                )

    for declared in declared_licences:
        if tree := tree_of(declared.source_path):
            licences[tree.path].append(declared)
    submodules = _submodules(root) if trees else {}
    for path, tree in trees.items():
        top_files = {
            name.rsplit("/", 1)[-1].casefold(): name
            for name in paths[path]
            if (name.rpartition("/")[0] or ".") == path
        }
        tree.licence = _licence(root, paths[path], licences[path])
        tree.upstream = _upstream(root, index.roots[path], top_files, submodules)

    rows = sorted(trees.values(), key=lambda tree: tree.path)
    vendored_matches = [match for match in vulnerabilities if match.vendored]
    combined: dict[str, Any] = {
        "files": sum(tree.files for tree in rows),
        "loc": sum(tree.loc for tree in rows),
        "lines": sum(tree.lines for tree in rows),
        "advisories": {
            severity: sum(_severity(match.severity) == severity for match in vendored_matches)
            for severity in SEVERITIES
        }
        if has_advisories
        else None,
        "secrets": _review_total(secrets_crypto, "secrets") if has_secrets else None,
        "cryptography": _review_total(secrets_crypto, "cryptography") if has_crypto else None,
        "other_findings": sum(tree.other_findings for tree in rows),
    }
    return {
        "contract_version": CONTRACT_VERSION,
        "trees": [asdict(tree) for tree in rows],
        "combined": combined,
        # Report rows for secrets and cryptography are capped; their totals are not.
        "not_attributed": {
            "secrets": max((combined["secrets"] or 0) - sum(tree.secrets or 0 for tree in rows), 0),
            "cryptography": max(
                (combined["cryptography"] or 0) - sum(tree.cryptography or 0 for tree in rows), 0
            ),
        },
        "detail_row_limit": MAX_DETAIL_ROWS,
        "limitations": LIMITATIONS,
    }
