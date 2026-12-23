"""Suggest folders that look like copies of upstream projects, from local evidence only.

A suggestion never changes a classification: the person running the scan decides, with
``--vendored`` or ``--exclude``. Each candidate folder carries the signals it rests on.
Nothing here uses the network, runs project code or copies licence text, copyright
holders or manifest contents into the result; a manifest or remote identity is reduced
to ``host/owner/name`` without any credential, query or fragment.
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import time
import tomllib
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from codespyglass.analyzers.inventory import FileInventory, inventory_file
from codespyglass.discovery import DiscoveredFile, is_conventional_ci_path
from codespyglass.file_classification import without_lockfile_loc
from codespyglass.git_stream import GitLogStream, git_command, git_environment
from codespyglass.languages.source_origin import DECLARED_VENDORED_REASON, classify_source_origin
from codespyglass.models import FolderDecision
from codespyglass.orm_snapshots import without_schema_snapshot_loc
from codespyglass.path_globs import matches_glob_subtree
from codespyglass.subprojects import SubprojectDiscovery

MAX_CANDIDATES = 50
# "\0" cannot occur in a folder pattern, so this key never collides with a real note.
AUTOMATIC_EXCLUDE = "\0automatic:"
MAX_EVIDENCE_BYTES = 1024 * 1024
MAX_REPOSITORIES = 20
GIT_BUDGET_SECONDS = 45.0
HISTORY_COMMIT_LIMIT = 5_000
IMPORT_COMMITS = 3
IMPORT_SHARE = 0.9
MIN_IMPORT_LINES = 200
# Longer lines are never licence or module lines, and would make matching them slow.
MAX_LINE_LENGTH = 1_000

SIGNAL_LABELS = {
    "nested_licence": "Its own licence",
    "upstream_identity": "Identity points elsewhere",
    "vendoring_metadata": "Vendoring metadata",
    "package_scope": "Different package scope",
    "import_history": "Arrived in a few large commits",
    "nested_git": "Nested Git marker",
    "project_layout": "Full project layout",
}
_CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}
_LICENCE_NAME = re.compile(r"(licen[cs]e|copying|notice)([-_.][\w.-]+)?", re.IGNORECASE)
_LICENCE_SUFFIXES = {"", ".txt", ".md", ".rst", ".mit", ".apache", ".bsd"}
_MANIFESTS = {"go.mod", "package.json", "cargo.toml", "pyproject.toml"}
_METADATA_NAMES = {"upstream", "upstream.md", "upstream.txt", ".vendored-from"}
_VERSION_NAMES = {"version", "version.txt", "version.md"}
# Hosts shared by unrelated owners; elsewhere the host itself identifies the organization.
_SHARED_HOSTS = {
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "dev.azure.com",
    "git.sr.ht",
    "gopkg.in",
    "golang.org",
}
_URL = re.compile(r"(?:https?|ssh|git)://[^\s\"'<>()\[\]]+|git@[\w.-]+:[^\s\"'<>()\[\]]+")
_COMMIT = re.compile(r"\b[0-9a-f]{40}\b")
_COPYRIGHT = re.compile(
    r"^\W*(?:portions\s+)?copyright\b\s*(?:\(c\)|©|&copy;)?\s*(.+)$", re.IGNORECASE
)

Identity = tuple[str, ...]


@dataclass(frozen=True)
class _Signal:
    id: str
    strong: bool
    detail: str
    path: str | None = None


@dataclass(frozen=True)
class VendoredSuggestions:
    """Candidate rows (largest first) and the reasons any evidence is missing."""

    rows: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def message(self) -> str:
        undecided = sum(row["decision"] == "undecided" for row in self.rows)
        text = (
            f"{len(self.rows)} folder(s) show signs of being an upstream copy; "
            f"{undecided} not declared. Suggestions only: no classification was changed."
        )
        return " ".join([text, *self.notes])


@dataclass
class _Team:
    """What identifies the team's own code in one repository (or the scan root)."""

    identities: set[Identity] = field(default_factory=set)
    scopes: set[str] = field(default_factory=set)
    has_licence: bool = False
    licence_texts: set[str] = field(default_factory=set)
    holders: set[str] = field(default_factory=set)


def _read(path: Path) -> str:
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_EVIDENCE_BYTES + 1)
    except OSError:
        return ""
    return "" if len(data) > MAX_EVIDENCE_BYTES else data.decode("utf-8", "replace")


def normalize_identity(value: object) -> Identity | None:
    """``host/owner/name`` parts of a URL or module path, or None when it names no host."""
    if not isinstance(value, str) or len(value) > 2000:
        return None
    text = value.strip().removeprefix("git+")
    text = re.sub(r"^github:", "github.com/", text)
    scp = re.fullmatch(r"[\w.-]+@([\w.-]+):(?!/)(.+)", text)
    if scp:
        text = f"{scp[1]}/{scp[2]}"
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text, flags=re.IGNORECASE)
    text = re.split(r"[?#]", text, maxsplit=1)[0]
    host, _, rest = text.partition("/")
    host = host.rpartition("@")[2].split(":")[0].lower().removeprefix("www.")
    parts = [part for part in rest.lower().rstrip("/.,;").removesuffix(".git").split("/") if part]
    # An SSH host alias such as github.com-work is still that host.
    for known in _SHARED_HOSTS:
        if host.startswith(known + "-") and "." not in host.removeprefix(known):
            host = known
    if host == "ssh.dev.azure.com":
        host, parts = "dev.azure.com", parts[1:]
    elif host.endswith(".visualstudio.com"):
        host, parts = "dev.azure.com", [host.split(".")[0], *parts]
    if (
        "." not in host
        or not re.fullmatch(r"[a-z0-9.-]+", host)
        or not parts
        or any(not re.fullmatch(r"[a-z0-9._~%+-]+", part) for part in parts[:3])
    ):
        return None
    return (host, *parts[:3])


def _owner(identity: Identity) -> Identity:
    return identity[:2] if identity[0] in _SHARED_HOSTS else identity[:1]


def _shown(identity: Identity) -> str:
    """The address for a report. Only known hosts keep a path: elsewhere it can hold a token."""
    return "/".join(identity if identity[0] in _SHARED_HOSTS else identity[:1])


def _foreign(identity: Identity, team: _Team) -> bool:
    return bool(team.identities) and _owner(identity) not in {
        _owner(known) for known in team.identities
    }


def copyright_holders(text: str) -> set[str]:
    """Normalized copyright holders, leaving out licence-template and licence-author lines."""
    found = set()
    for line in text.splitlines():
        match = _COPYRIGHT.match(line) if len(line) <= MAX_LINE_LENGTH else None
        if match is None or re.search(r"\[(?:yyyy|year|name)|<year>|\{yyyy\}", line, re.IGNORECASE):
            continue
        # A holder line has a year or an explicit mark; licence prose has neither.
        if not re.search(r"\b(?:19|20)\d\d\b|\(c\)|©", line, re.IGNORECASE):
            continue
        holder = re.sub(r"<[^>]*>|\(c\)|©|https?://\S+|\S+@\S+", " ", match[1], flags=re.IGNORECASE)
        holder = re.sub(
            r"\b(?:19|20)\d\d\b|\bpresent\b|all rights reserved", " ", holder, flags=re.IGNORECASE
        )
        holder = " ".join(re.findall(r"[^\W_]+", holder.casefold())).removeprefix("by ")
        if holder and not holder.startswith("free software foundation"):
            found.add(holder)
    return found


def _same_holder(left: str, right: str) -> bool:
    return left in right or right in left


def _is_licence(name: str) -> bool:
    return bool(_LICENCE_NAME.fullmatch(name)) and (
        PurePosixPath(name).suffix.casefold() in _LICENCE_SUFFIXES
    )


def _manifest_identities(name: str, text: str) -> tuple[list[Identity], str | None]:
    """Declared project identities and npm scope of one manifest; malformed input has none."""
    values: list[object] = []
    scope: str | None = None
    if name == "go.mod":
        for line in text.splitlines():
            words = line[:MAX_LINE_LENGTH].split()
            if len(words) >= 2 and words[0] == "module":
                values = [words[1].strip('"')]
                break
    else:
        try:
            data = json.loads(text) if name == "package.json" else tomllib.loads(text)
        except (ValueError, RecursionError):
            return [], None
        if not isinstance(data, dict):
            return [], None
        if name == "package.json":
            repository = data.get("repository")
            if isinstance(repository, dict):
                repository = repository.get("url")
            if isinstance(repository, str) and re.fullmatch(r"[\w.-]+/[\w.-]+", repository):
                repository = "github.com/" + repository
            values = [repository]
            package = data.get("name")
            if isinstance(package, str) and (
                match := re.fullmatch(r"@([a-z0-9._~-]{1,100})/.+", package, re.IGNORECASE)
            ):
                scope = match[1].casefold()
        else:
            project = data.get("package" if name == "cargo.toml" else "project")
            if isinstance(project, dict):
                values = [project.get("repository")]
                urls = project.get("urls")
                if isinstance(urls, dict):
                    values = [
                        url
                        for key, url in urls.items()
                        if key.casefold().replace("-", " ")
                        in {"repository", "source", "source code", "homepage", "code", "github"}
                    ]
    return [found for value in values if (found := normalize_identity(value))], scope


def _git_output(root: Path, *args: str) -> str:
    try:
        result = subprocess.run(
            git_command(root, args),
            capture_output=True,
            timeout=10,
            check=False,
            env=git_environment(),
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout[:4096].decode("utf-8", "replace").strip() if not result.returncode else ""


def _join(parent: str, child: str) -> str:
    return child if parent == "." else f"{parent}/{child}"


def _ancestors(folder: str) -> list[str]:
    """The folder and its parents below the scan root, deepest first."""
    parts = folder.split("/")
    return ["/".join(parts[:index]) for index in range(len(parts), 0, -1)]


def suggested_pattern(folder: str) -> str:
    """A ``--vendored``/``--exclude`` glob for exactly this folder and its subtree.

    A pattern without ``/`` matches at any depth, so a top-level folder needs ``/**``.
    """
    literal = re.sub(r"[\[\]*?]", lambda match: f"[{match[0]}]", folder)
    return literal if "/" in literal else literal + "/**"


class _Evidence:
    def __init__(
        self, root: Path, items: Sequence[FileInventory], repositories: Iterable[str]
    ) -> None:
        self.root = root
        self.repositories = set(repositories)
        self.with_history = [
            path
            for path in sorted(self.repositories)
            if _git_output(root / path, "rev-parse", "--verify", "--quiet", "HEAD")
        ]
        self.signals: dict[str, dict[str, _Signal]] = defaultdict(dict)
        self.notes: list[str] = []
        self.deadline = time.monotonic() + GIT_BUDGET_SECONDS
        self.teams: dict[str, _Team] = {}
        paths = []
        for item in items:
            origin, reason = classify_source_origin(item.path)
            # Conventional dependency and generated folders are already handled.
            if origin == "project" or reason == DECLARED_VENDORED_REASON:
                paths.append(item.path)
        self.files: dict[str, list[str]] = defaultdict(list)
        self.folders: set[str] = set()
        for path in paths:
            parent, _, name = path.rpartition("/")
            self.files[parent or "."].append(name)
            if parent and parent not in self.folders:
                self.folders.update(_ancestors(parent))
        self.paths = paths

    def owner(self, folder: str) -> str | None:
        """The repository that holds ``folder`` as a subfolder; None for a repository that
        merely sits in a plain workspace folder, which is a project of its own."""
        for parent in _ancestors(folder)[1:]:
            if parent in self.repositories:
                return parent
        if "." in self.repositories:
            return "."
        return None if folder in self.repositories else "."

    def team(self, owner: str) -> _Team:
        if owner in self.teams:
            return self.teams[owner]
        team = self.teams[owner] = _Team()
        location = self.root / owner
        if owner in self.repositories:
            remote = normalize_identity(
                _git_output(location, "config", "--get", "remote.origin.url")
            )
            if remote:
                team.identities.add(remote)
        for name in self.files.get(owner, ()):
            if name.casefold() in _MANIFESTS:
                identities, scope = _manifest_identities(name.casefold(), _read(location / name))
                team.identities.update(identities)
                if scope:
                    team.scopes.add(scope)
            elif _is_licence(name):
                text = _read(location / name)
                team.has_licence = True
                team.licence_texts.add(" ".join(text.split()))
                team.holders.update(copyright_holders(text))
        return team

    def add(self, folder: str, signal: _Signal) -> None:
        known = self.signals[folder].get(signal.id)
        if known is None or (signal.strong and not known.strong):
            self.signals[folder][signal.id] = signal

    def read_files(self) -> None:
        scopes: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
        for folder, names in self.files.items():
            owner = self.owner(folder) if folder != "." else None
            if owner is None:
                continue
            team = self.team(owner)
            for name in names:
                lowered = name.casefold()
                path = f"{folder}/{name}"
                if lowered in _MANIFESTS:
                    identities, scope = _manifest_identities(lowered, _read(self.root / path))
                    if scope:
                        scopes[owner].append((scope, folder, path))
                    if identities and all(_foreign(found, team) for found in identities):
                        # A vanity domain may still be the team's own, so it is weaker.
                        self._identity(folder, identities[0], path, f"{lowered} declares")
                elif _is_licence(name):
                    self._licence(folder, path, team)
                elif (
                    lowered in _METADATA_NAMES
                    or lowered in _VERSION_NAMES
                    or lowered.endswith("-vendor.json")
                ):
                    self._metadata(folder, path, lowered)
        for owner, rows in scopes.items():
            team = self.team(owner)
            usual = Counter(scope for scope, _, _ in rows).most_common(1)[0][0]
            known = team.scopes | {part for identity in team.identities for part in identity[1:2]}
            for scope, folder, path in rows:
                if scope not in known and (team.scopes or scope != usual):
                    self.add(
                        folder,
                        _Signal(
                            "package_scope",
                            False,
                            f"package.json uses the scope @{scope}, not the repository's own.",
                            path,
                        ),
                    )

    def _identity(self, folder: str, identity: Identity, path: str | None, source: str) -> None:
        self.add(
            folder,
            _Signal(
                "upstream_identity",
                identity[0] in _SHARED_HOSTS,
                f"{source} {_shown(identity)}, which is not this repository's owner.",
                path,
            ),
        )

    def _licence(self, folder: str, path: str, team: _Team) -> None:
        text = _read(self.root / path)
        if " ".join(text.split()) in team.licence_texts:
            return
        holders = copyright_holders(text)
        owners = {re.sub(r"\W|_", "", identity[1]) for identity in team.identities}
        if any(
            owner and owner in holder.replace(" ", "") for owner in owners for holder in holders
        ):
            return
        if any(_same_holder(mine, theirs) for mine in team.holders for theirs in holders):
            return
        if not team.has_licence:
            detail = (
                "Licence file names a copyright holder; the repository root has no licence."
                if holders
                else "Licence file in this folder; the repository root has no licence."
            )
            self.add(folder, _Signal("nested_licence", bool(holders), detail, path))
        elif holders:
            detail = (
                "Licence file names a different copyright holder than the root licence."
                if team.holders
                else "Licence file names a copyright holder; the root licence names none."
            )
            self.add(folder, _Signal("nested_licence", bool(team.holders), detail, path))

    def _metadata(self, folder: str, path: str, name: str) -> None:
        text = _read(self.root / path)
        url = _URL.search(text)
        identity = normalize_identity(url[0]) if url else None
        commit = _COMMIT.search(text)
        if name in _VERSION_NAMES and identity is None:
            return
        detail = "Vendoring metadata file"
        if identity:
            detail += f" naming {_shown(identity)}"
        if commit:
            detail += f" at upstream commit {commit[0][:12]}"
        strong = name == ".vendored-from" or identity is not None or commit is not None
        self.add(folder, _Signal("vendoring_metadata", strong, detail + ".", path))

    def read_layout(self) -> None:
        for path in self.paths:
            if "/." not in path or not is_conventional_ci_path(path):
                continue
            parts = path.split("/")
            start = next(index for index, part in enumerate(parts) if part.startswith("."))
            folder = "/".join(parts[:start])
            names = self.files.get(folder, ())
            if self.owner(folder) is not None and any(
                name.casefold() in _MANIFESTS or _is_licence(name) for name in names
            ):
                self.add(
                    folder,
                    _Signal(
                        "project_layout",
                        False,
                        "A full project with its own CI configuration and manifest or licence.",
                        path,
                    ),
                )
        for folder in self.folders:
            owner = self.owner(folder)
            if owner is None:
                continue
            # Only the presence of these two hidden names is checked, never their contents.
            if (self.root / folder / ".vendored-from").is_file():
                self.add(
                    folder,
                    _Signal(
                        "vendoring_metadata",
                        True,
                        "A .vendored-from marker file is present.",
                        f"{folder}/.vendored-from",
                    ),
                )
            if owner in self.repositories and (self.root / folder / ".git").exists():
                self.add(
                    folder,
                    _Signal("nested_git", False, "A .git marker sits inside this repository."),
                )
                remote = normalize_identity(
                    _git_output(self.root / folder, "config", "--get", "remote.origin.url")
                )
                if remote and _foreign(remote, self.team(owner)):
                    self._identity(folder, remote, None, "The nested Git remote is")

    def _git_timeout(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    def read_subtree_trailers(self) -> None:
        """``git subtree`` records the folder and upstream commit in commit messages."""
        repositories = self.with_history
        if any(
            _git_output(self.root / path, "rev-parse", "--is-shallow-repository") == "true"
            for path in repositories[:MAX_REPOSITORIES]
        ):
            self.notes.append("Git history is shallow, so import evidence may be missing.")
        if len(repositories) > MAX_REPOSITORIES:
            self.notes.append(
                f"Commit messages were read for {MAX_REPOSITORIES} of "
                f"{len(repositories)} repositories."
            )
        for repository in repositories[:MAX_REPOSITORIES]:
            args = (
                "log",
                f"--max-count={HISTORY_COMMIT_LIMIT}",
                "--fixed-strings",
                "--grep=git-subtree-dir:",
                "--format=%x01%n%B",
            )
            with GitLogStream(
                self.root / repository,
                args,
                timeout=self._git_timeout(),
                is_header=lambda _, token: token == "\x01",
            ) as stream:
                for record in stream:
                    values = {
                        key.removeprefix("git-subtree-"): value.strip()
                        for key, _, value in (token.partition(":") for token in record.tokens)
                        if key in {"git-subtree-dir", "git-subtree-split"}
                    }
                    folder = _join(repository, values.get("dir", "").strip("/"))
                    if not values.get("dir") or folder not in self.folders:
                        continue
                    commit = re.fullmatch(r"[0-9a-f]{40,64}", values.get("split", ""))
                    self.add(
                        folder,
                        _Signal(
                            "vendoring_metadata",
                            True,
                            "A git-subtree commit imported this folder"
                            + (f" from upstream commit {commit[0][:12]}" if commit else "")
                            + ".",
                        ),
                    )
            if not stream.outcome.complete:
                self.notes.append("Some commit messages could not be searched for subtree imports.")

    def read_import_history(self, lines: Mapping[str, int]) -> None:
        """Measure history only for folders another signal already points at."""
        by_repository: dict[str, list[str]] = defaultdict(list)
        for folder in sorted(self.signals, key=lambda name: (-lines.get(name, 0), name)):
            owner = self.owner(folder)
            if owner in self.with_history and lines.get(folder, 0) >= MIN_IMPORT_LINES:
                by_repository[str(owner)].append(folder)
        unmeasured = sum(
            len(selected[MAX_CANDIDATES:]) if index < MAX_REPOSITORIES else len(selected)
            for index, selected in enumerate(by_repository.values())
        )
        if unmeasured:
            self.notes.append(
                f"Import history was not measured for {unmeasured} smaller folder(s) over the "
                "limit; some may be missing or rated too low."
            )
        for repository, selected in list(by_repository.items())[:MAX_REPOSITORIES]:
            folders = set(selected[:MAX_CANDIDATES])
            prefix = "" if repository == "." else repository + "/"
            added: dict[str, list[int]] = {folder: [] for folder in folders}
            churn: Counter[str] = Counter()
            from_root: set[str] = set()
            args = (
                "log",
                f"--max-count={HISTORY_COMMIT_LIMIT}",
                "--first-parent",
                "-m",
                "--no-renames",
                "--numstat",
                "-z",
                "--format=%x01%P",
                "--",
                *(f":(literal){folder.removeprefix(prefix)}" for folder in sorted(folders)),
            )
            with GitLogStream(
                self.root / repository,
                args,
                timeout=self._git_timeout(),
                is_header=lambda _, token: token.lstrip("\n").startswith("\x01"),
                separator=b"\0",
            ) as stream:
                for record in stream:
                    commit: Counter[str] = Counter()
                    for token in record.tokens[1:]:
                        fields = token.lstrip("\n").split("\t", 2)
                        if len(fields) != 3 or not (fields[0].isdigit() and fields[1].isdigit()):
                            continue
                        for parent in _ancestors(prefix + fields[2]):
                            if parent in folders:
                                commit[parent] += int(fields[0])
                                churn[parent] += int(fields[0]) + int(fields[1])
                    for folder, count in commit.items():
                        added[folder].append(count)
                        # A repository's first commit says nothing about where code came from.
                        if not record.tokens[0].strip("\n\x01 "):
                            from_root.add(folder)
            if not stream.outcome.complete:
                self.notes.append(
                    "Import history could not be measured for some folders; "
                    "that signal may be missing."
                )
                continue
            if stream.outcome.records >= HISTORY_COMMIT_LIMIT:
                self.notes.append(
                    f"Import history covers only the newest {HISTORY_COMMIT_LIMIT:,} commits."
                )
            for folder, counts in added.items():
                largest = sum(sorted(counts, reverse=True)[:IMPORT_COMMITS])
                total = sum(counts)
                later = churn[folder] - largest
                if (
                    folder not in from_root
                    and total >= MIN_IMPORT_LINES
                    and largest >= IMPORT_SHARE * total
                    and later <= (1 - IMPORT_SHARE) * lines[folder]
                ):
                    self.add(
                        folder,
                        _Signal(
                            "import_history",
                            False,
                            f"{largest / total:.0%} of its added lines arrived in "
                            f"{min(len(counts), IMPORT_COMMITS)} of {len(counts)} commit(s).",
                        ),
                    )


def _confidence(signals: Iterable[_Signal]) -> str | None:
    """Two strong signals are high, one with support medium; a lone weak one is nothing."""
    strong = sum(signal.strong for signal in signals)
    weak = sum(not signal.strong for signal in signals)
    if strong >= 2:
        return "high"
    if strong and weak:
        return "medium"
    return "low" if strong or weak >= 2 else None


def _folder_totals(
    items: Sequence[FileInventory], folders: Iterable[str]
) -> tuple[Counter[str], Counter[str]]:
    wanted = set(folders)
    lines: Counter[str] = Counter()
    files: Counter[str] = Counter()
    for item in items:
        for parent in _ancestors(item.path)[1:]:
            if parent in wanted:
                lines[parent] += item.loc
                files[parent] += 1
    return lines, files


def find_vendored_candidates(
    root: Path,
    items: Sequence[FileInventory],
    *,
    repositories: Iterable[str] = (),
    vendored: Sequence[str] = (),
) -> VendoredSuggestions:
    """Folders among the inventoried files that look like upstream copies.

    ``repositories`` are the relative paths of the Git repositories in the scan (``.``
    for the root). Folders under a ``vendored`` glob are kept and marked as declared.
    """
    evidence = _Evidence(root, items, repositories)
    evidence.read_files()
    evidence.read_layout()
    evidence.read_subtree_trailers()
    lines, files = _folder_totals(items, evidence.signals)
    evidence.read_import_history(lines)
    confidence = {
        folder: level
        for folder, signals in evidence.signals.items()
        if (level := _confidence(signals.values()))
    }
    total = sum(item.loc for item in items)
    rows: list[dict[str, Any]] = []
    for folder, level in confidence.items():
        # A package inside a listed copy adds nothing, unless its own evidence is stronger.
        if any(
            _CONFIDENCE_RANK.get(confidence.get(parent, ""), -1) >= _CONFIDENCE_RANK[level]
            for parent in _ancestors(folder)[1:]
        ):
            continue
        signals = sorted(
            evidence.signals[folder].values(),
            key=lambda signal: (not signal.strong, list(SIGNAL_LABELS).index(signal.id)),
        )
        rows.append(
            {
                "path": folder,
                "pattern": suggested_pattern(folder),
                "files": files[folder],
                "loc": lines[folder],
                "share_of_lines": round(lines[folder] / total, 4) if total else None,
                "confidence": level,
                "decision": "declared_vendored"
                if matches_glob_subtree(folder, vendored)
                else "undecided",
                "signals": [
                    {"label": SIGNAL_LABELS[signal.id], **asdict(signal)} for signal in signals
                ],
            }
        )
    rows.sort(key=lambda row: (-row["loc"], row["path"]))
    notes = list(dict.fromkeys(evidence.notes))
    if len(rows) > MAX_CANDIDATES:
        notes.append(f"{len(rows) - MAX_CANDIDATES} smaller folder(s) are not listed.")
    return VendoredSuggestions(rows[:MAX_CANDIDATES], notes)


def suggest_for_folder(
    root: Path,
    files: Sequence[DiscoveredFile],
    discovery: SubprojectDiscovery,
    *,
    vendored: Sequence[str] = (),
) -> VendoredSuggestions:
    """The quick first pass: count lines, then look for candidates."""
    resolved = root.resolve(strict=True)
    items = []
    unreadable = 0
    for entry in files:
        try:
            # Same lockfile rule as the scan's inventory, so setup and report agree (#194).
            items.append(without_lockfile_loc(inventory_file(entry.path, resolved)))
        except OSError:
            unreadable += 1
    repositories = [item.path for item in discovery.projects if item.is_git_repository]
    if discovery.root_is_git:
        repositories.append(".")
    # Same ORM schema-snapshot LOC rule as the scan's inventory, so setup and report agree.
    items = [without_schema_snapshot_loc(item) for item in items]
    found = find_vendored_candidates(resolved, items, repositories=repositories, vendored=vendored)
    if unreadable:
        found.notes.append(f"{unreadable} file(s) could not be read and were left out.")
    return found


def signal_summary(row: Mapping[str, Any]) -> str:
    """The signal labels of one row, for a short reason."""
    return ", ".join(str(signal["label"]).lower() for signal in row["signals"])


def folder_decisions(
    vendored: Sequence[str],
    excludes: Sequence[str],
    rows: Sequence[Mapping[str, Any]],
    notes: Mapping[str, str],
) -> tuple[FolderDecision, ...]:
    """Each folder the person declared vendored or excluded, and why.

    ``notes`` says where a choice came from (guided setup, saved preferences); without
    one it was named with the flag for this scan. A key with the ``AUTOMATIC_EXCLUDE``
    prefix marks an exclude the scan added itself, which is nobody's decision.
    """
    decisions = []
    for pattern in dict.fromkeys(filter(None, vendored)):
        reason = notes.get(pattern, "Named with --vendored for this scan.")
        found = sorted(
            {
                signal_summary(row)
                for row in rows
                if matches_glob_subtree(str(row["path"]), (pattern,))
            }
        )
        reason += (
            f" Evidence found: {'; '.join(found[:3])}."
            if found
            else " No supporting evidence was found; the declaration was used as given."
        )
        decisions.append(FolderDecision(pattern, "vendored", reason))
    for pattern in dict.fromkeys(filter(None, excludes)):
        reason = notes.get(pattern, "Named with --exclude for this scan.")
        if AUTOMATIC_EXCLUDE + pattern in notes:
            continue
        decisions.append(FolderDecision(pattern, "excluded", reason))
    return tuple(decisions)


def suggestions_text(suggestions: VendoredSuggestions) -> list[str]:
    """Plain-language lines for a terminal."""
    if not suggestions.rows:
        return ["No folder shows enough signs of being a copied upstream project."]
    lines = ["Possible vendored or upstream code (suggestions only; you decide):"]
    for index, row in enumerate(suggestions.rows, 1):
        share = row["share_of_lines"]
        lines.append(
            f"  {index}. {json.dumps(row['path'], ensure_ascii=True)}: {row['loc']:,} lines"
            + (f" ({share:.1%})" if share is not None else "")
            + f", {row['confidence']} confidence"
            + (" [already declared vendored]" if row["decision"] != "undecided" else "")
        )
        lines.extend(f"       - {signal['label']}: {signal['detail']}" for signal in row["signals"])
        lines.append(f"       pattern: {shlex.quote(row['pattern'])}")
    return lines
