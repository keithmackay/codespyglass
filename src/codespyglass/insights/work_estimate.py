"""Rule-based work mix estimated from local Git history: commit types and purposes.

Every number here is an inference. Commits are typed by subject convention, then by the
kinds of files they changed, then by subject keywords; changed lines are rolled up into
purpose categories that reuse the reviewed `codespyglass delivery` vocabulary (Innovation,
KTLO, Maintenance) plus Tests, Docs, Chores & tooling and Unclassified. Output holds
counts by category and file type only: no subjects, paths, branch names or identities.
"""

from __future__ import annotations

import re
import time
from collections import Counter, defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, Protocol

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.file_classification import classify_file
from codespyglass.git_partial_clone import PARTIAL_CLONE_REASON
from codespyglass.insights.delivery import _CONVENTIONAL, _KEYWORD_TYPES, _TEST_PATH, _TYPE_ALIASES
from codespyglass.insights.path_roles import is_tooling_config
from codespyglass.languages.source_origin import DECLARED_VENDORED_REASON, is_declared_vendored

CONTRACT_VERSION = "1.0"
RULES_VERSION = "1.0"
RECENT_COMMITS = 200
REPLACEMENT_SHARE = 0.5
MAX_NAMED_TYPES = 16
OTHER_TYPES = "Other types"
LOCKFILE_TYPE = "Dependency lock file"
VENDORED_TYPE = "Vendored or generated files"

TYPES = ("feature", "fix", "revert", "refactor", "test", "docs", "chore", "other")
PURPOSES = ("innovation", "ktlo", "maintenance", "tests", "docs", "chores", "unclassified")
PURPOSE_LABELS = {
    "innovation": "Innovation",
    "ktlo": "KTLO",
    "maintenance": "Maintenance",
    "tests": "Tests",
    "docs": "Docs",
    "chores": "Chores & tooling",
    "unclassified": "Unclassified",
}
BASES = ("convention", "files", "keyword", "unclassified")
# File types the report's preset hides: vendored or generated files whatever their format, and
# markup, styles and data formats that tools often write. A convenience only; nothing is
# excluded unless the user asks.
TOOL_GENERATED_TYPES = (
    VENDORED_TYPE,
    "HTML",
    "CSS",
    "SCSS",
    "Sass",
    "Less",
    "XML",
    "JSON",
    "JSON with comments",
    "JSON5",
    "JSON Lines",
    "JSON localization catalog",
    "JSON with comments localization catalog",
    "JSON5 localization catalog",
    "SVG image",
    LOCKFILE_TYPE,
    "JavaScript/TypeScript source map",
    "CSS source map",
)
TOOL_GENERATED_KEYWORD = "tool-generated"
_REVIEWED = {"Innovation": "innovation", "KTLO": "ktlo", "Maintenance": "maintenance"}
_REVERT = re.compile(r"^revert\b", re.IGNORECASE)
_LEAD_NOISE = re.compile(
    r"^(?:(?:\[[^\]]{0,40}\]|\(?#\d+\)?|[A-Z][A-Z0-9]{1,9}-\d+|(?:ticket|task|issue)s?"
    r"[\s#\d,&-]*\d)\s*[:\-–]?\s*)+",
    re.IGNORECASE,
)
_SCOPE = re.compile(r"^[\w./@-]{1,40}:\s+")


def _verbs(kind: str, words: str) -> dict[str, str]:
    return dict.fromkeys(words.split(), kind)


# A subject's first verb, checked before keywords anywhere in the subject.
_LEADING_VERBS = {
    **_verbs(
        "fix",
        "fix fixes fixed fixing correct corrects corrected correcting restore restores restored "
        "resolve resolves resolved repair repaired patch patched hotfix prevent prevents "
        "prevented handle handles handled workaround",
    ),
    **_verbs(
        "refactor",
        "refactor refactors refactored refactoring remove removes removed removing delete "
        "deletes deleted deleting move moves moved moving rename renames renamed renaming split relocate relocated "
        "extract extracted simplify simplified simplifies clean cleaned cleanup tidy tidied "
        "reorganize reorganized reorganise reorganised restructure restructured rearrange "
        "rearranged consolidate consolidated migrate migrated migrating replace replaces "
        "replaced dedupe deduplicate drop dropped deprecate deprecated rework reworked",
    ),
    **_verbs(
        "feature",
        "add adds added adding implement implements implemented introduce introduces "
        "introduced create creates created new initial enable enables enabled allow allows "
        "allowed support supports supported build built integrate integrated stub stubbed "
        "scaffold scaffolded expose exposed",
    ),
    **_verbs("test", "test tests tested testing"),
    **_verbs("docs", "document documents documented"),
    **_verbs(
        "chore", "bump bumped upgrade upgraded release released format formatted lint rustfmt"
    ),
}
# Verbs that change existing behaviour; in conventional terms such work is feat. Checked only
# after the keyword rules, so "update X to fix Y" stays a fix.
_CHANGE_VERBS = _verbs(
    "feature",
    "update updates updated updating change changes changed changing improve improves improved "
    "improving tweak tweaks tweaked adjust adjusts adjusted enhance enhances enhanced polish "
    "polished make makes made use uses set sets reduce reduced increase increased resize "
    "resized configure configured hide hid hides show shows display displays modify modified "
    "modifies improvement improvements",
)
# Subject keywords anywhere: delivery.py's list (which the brief's fix share also uses), with
# dependency wording ahead of docs so "update libraries as per the docs" reads as a chore.
_KEYWORDS = (
    _KEYWORD_TYPES[1],
    (
        "chore",
        re.compile(r"\b(librar(y|ies)|packages?|dependenc|deps|upgrade|bump)", re.IGNORECASE),
    ),
    *_KEYWORD_TYPES[2:],
)
_DOCS_DIR = re.compile(r"(^|/)docs?/", re.IGNORECASE)
# Written specifications in a specs/ folder are documents, not test specs.
_SPEC_DIR = re.compile(r"(^|/)specs?/", re.IGNORECASE)
_BUILD_PATH = re.compile(
    r"(^|/)(?:\.github|\.circleci|\.buildkite|\.azure-pipelines|\.devcontainer|\.vscode|\.idea)/"
    r"|(^|/)(?:\.gitlab-ci\.ya?ml|[^/]*pipelines?[^/]*\.ya?ml|azure-static-web-apps[^/]*\.ya?ml"
    r"|\.travis\.ya?ml"
    r"|bitbucket-pipelines\.ya?ml|appveyor\.ya?ml|jenkinsfile|makefile|justfile"
    r"|dockerfile[^/]*|containerfile[^/]*|\.dockerignore|(?:docker-)?compose[^/]*\.ya?ml"
    r"|\.pre-commit-config\.ya?ml|\.gitignore|\.gitattributes|\.editorconfig"
    r"|renovate\.json5?|tsconfig[^/]*\.json|\.prettierrc[^/]*|\.eslintignore|\.?ruff\.toml"
    r"|mypy\.ini|tox\.ini|\.flake8|\.pylintrc|\.coveragerc|codecov\.ya?ml|\.npmrc|\.nvmrc"
    r"|\.python-version|\.tool-versions)$",
    re.IGNORECASE,
)
_LOCKFILES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
        "poetry.lock",
        "uv.lock",
        "pdm.lock",
        "pipfile.lock",
        "composer.lock",
        "gemfile.lock",
        "cargo.lock",
        "go.sum",
        "gradle.lockfile",
        "packages.lock.json",
        "package.resolved",
        "pubspec.lock",
        "mix.lock",
        "conan.lock",
    }
)

RULES = (
    (
        "Merge commits are not classified: they carry no file changes of their own. Commits that "
        "change no file are left out too."
    ),
    (
        "Commit type, in order: a subject starting with “Revert” is a revert; a conventional "
        "prefix (feat:, fix:, refactor:, test:, docs:, chore:, ci:, build:, perf:, style:) "
        "decides the type; otherwise the files changed decide it when they are all of one kind "
        "(only test files → test; only documentation → docs; only dependency manifests, lock "
        "files, CI/build/tool configuration or vendored/generated files → chore); otherwise "
        "subject words: a leading verb (fix, correct, restore → fix; remove, move, rename, "
        "split, clean up, migrate, replace → refactor; add, implement, create, enable, allow, "
        "support → feature; bump, upgrade, release → chore), then fix, dependency, test, docs, "
        "refactor, chore and feature keywords anywhere, then a leading verb that changes "
        "existing behaviour (update, change, improve, adjust, tweak, make, use…) → feature; "
        "otherwise a commit that only created files, including product code, is a feature; "
        "anything left is unclassified (“other”). A stated prefix is never overridden by the "
        "files."
    ),
    (
        "Purpose is decided per changed file and measured in changed lines (added plus deleted). "
        "Test files count as Tests, documentation as Docs, and dependency manifests, lock files, "
        "CI/build/tool configuration and vendored or generated files as Chores & tooling, "
        "whatever the commit type."
    ),
    (
        "Other (product) files follow the commit: fix and revert → KTLO; refactor → Maintenance; "
        "chore → Chores & tooling; test: and docs: prefixes → Tests and Docs; feature → "
        "Innovation, except an existing file where deletions are at least half of the changed "
        "lines, which reads as replacement → Maintenance."
    ),
    (
        "For unclassified commits (and test or docs types read from subject words alone) a "
        "product file the commit created counts as Innovation, a "
        "deletion-heavy change to an existing file as Maintenance, and anything else as "
        "Unclassified."
    ),
    (
        "A commit's own purpose (for commit counts) is the purpose with the most changed lines "
        "among its product files, or among all its files when it changed no product file."
    ),
    (
        "A reviewed label from the private `codespyglass delivery` overlay (Innovation, KTLO or "
        "Maintenance), when one exists for a commit, replaces the inferred purpose of that "
        "commit and of its product files."
    ),
)
LIMITATIONS = (
    (
        "An estimate from commit subjects, file names and line counts. It does not measure "
        "effort, hours, value or quality, and it is not a reviewed classification."
    ),
    (
        "Changed lines favour large mechanical changes: one big import or rewrite can dominate. "
        "Commit counts are shown beside lines for that reason."
    ),
    (
        "Issue kinds (bug versus feature request) are not used: hosted collection records how "
        "many pull requests link an issue, not which commits they merged or the issue kind."
    ),
    (
        "Renames count as a deletion plus a new file, so moving code reads as new work in the "
        "moved-to file."
    ),
    (
        "Repositories that share history (for example two clones of one project) are counted "
        "once per commit id in the overall figures and separately in each repository's figures."
    ),
)


class CommitLike(Protocol):
    sha: str
    parents: tuple[str, ...]
    committed: int
    subject: str
    numstat: list[tuple[str, int | None, int | None]]
    created: set[str]


class RepoLike(Protocol):
    path: str
    commits: list[Any]
    reviewed: dict[str, str]
    reviewed_status: str


@dataclass(frozen=True)
class FileChange:
    path: str
    added: int | None
    deleted: int | None
    created: bool = False

    @property
    def lines(self) -> int:
        return (self.added or 0) + (self.deleted or 0)


@dataclass
class _Row:
    """One classified commit; kept in memory only."""

    sha: str
    committed: int
    kind: str
    basis: str
    purpose: str
    reviewed: bool
    cells: dict[tuple[str, str], list[int]] = field(default_factory=dict)
    # False for partial-clone commits whose changed lines could not be read.
    lines_measured: bool = True


def _file_info(
    path: str, cache: dict[str, tuple[str, str]], repository: str = "."
) -> tuple[str, str]:
    """(file class, file type) for a changed path; class is test, docs, dependency, build,
    generated or product. ``repository`` is the repository's folder relative to the scan
    root, so folders declared with ``--vendored`` match nested repositories too."""
    norm = path.replace("\\", "/")
    scan_path = norm if repository in {"", "."} else f"{repository.rstrip('/')}/{norm}"
    known = cache.get(scan_path)
    if known is not None:
        return known
    found = classify_file(FileInventory(norm, "", 0, 0, 0, 0, False))
    if found.category != "third_party" and is_declared_vendored(scan_path):
        found = replace(found, category="third_party", basis=DECLARED_VENDORED_REASON)
    name = PurePosixPath(norm).name.casefold()
    lockfile = name in _LOCKFILES or bool(re.fullmatch(r"pnpm-lock\.[^/]*\.yaml", name))
    file_type = LOCKFILE_TYPE if lockfile or name.endswith(".lock") else found.file_format
    if found.category in {"generated_build", "third_party"}:
        kind = "generated"
    elif _DOCS_DIR.search(norm) or (found.category == "documentation" and _SPEC_DIR.search(norm)):
        kind = "docs"
    elif _TEST_PATH.search(norm):
        kind = "test"
    elif found.category == "dependency_metadata" or lockfile:
        kind = "dependency"
    elif _BUILD_PATH.search(norm) or is_tooling_config(norm):
        kind = "build"
    elif found.category == "documentation" or _DOCS_DIR.search(norm):
        kind = "docs"
    else:
        kind = "product"
    if kind == "generated":
        file_type = VENDORED_TYPE
    cache[scan_path] = (kind, file_type)
    return kind, file_type


def classify_commit(
    subject: str, changes: Sequence[FileChange], classes: Sequence[str]
) -> tuple[str, str]:
    """(commit type, basis) by the documented precedence."""
    if _REVERT.match(subject):
        return "revert", "convention"
    match = _CONVENTIONAL.match(subject)
    if match:
        kind = match.group(1).lower()
        return _TYPE_ALIASES.get(kind, kind), "convention"
    kinds = set(classes)
    if kinds == {"test"}:
        return "test", "files"
    if kinds == {"docs"}:
        return "docs", "files"
    if kinds and kinds <= {"dependency", "build", "generated"}:
        return "chore", "files"
    verb = _leading_verb(subject)
    if verb in _LEADING_VERBS:
        return _LEADING_VERBS[verb], "keyword"
    for kind, pattern in _KEYWORDS:
        if pattern.search(subject):
            return kind, "keyword"
    if verb in _CHANGE_VERBS:
        return _CHANGE_VERBS[verb], "keyword"
    if "product" in kinds and all(change.created for change in changes):
        return "feature", "files"
    return "other", "unclassified"


def _leading_verb(subject: str) -> str:
    """First word after ticket references and a bare 'scope:' prefix, lower-cased."""
    text = _SCOPE.sub("", _LEAD_NOISE.sub("", subject.strip()), count=1)
    words = text.split(maxsplit=1)
    return words[0].casefold().strip(".,:;!?'\"()[]") if words else ""


def _replacement(change: FileChange) -> bool:
    if change.created or change.added is None or change.deleted is None or not change.deleted:
        return False
    return change.deleted >= REPLACEMENT_SHARE * (change.added + change.deleted)


def file_purpose(
    file_class: str, kind: str, change: FileChange, reviewed: str | None, basis: str = "convention"
) -> str:
    """Purpose of one changed file within a commit of type `kind`. A test or docs type read
    from subject words alone does not turn product code into Tests or Docs."""
    if file_class == "test":
        return "tests"
    if file_class == "docs":
        return "docs"
    if file_class != "product":
        return "chores"
    if reviewed:
        return reviewed
    by_type = {
        "fix": "ktlo",
        "revert": "ktlo",
        "refactor": "maintenance",
        "test": "tests",
        "docs": "docs",
        "chore": "chores",
    }
    if kind in {"test", "docs"} and basis != "convention":
        kind = "other"
    if kind in by_type:
        return by_type[kind]
    if kind == "feature":
        return "maintenance" if _replacement(change) else "innovation"
    if change.created:
        return "innovation"
    return "maintenance" if _replacement(change) else "unclassified"


def _commit_purpose(weights: Mapping[str, list[int]]) -> str:
    """The purpose with the most changed lines, then the most files, in category order."""
    return max(
        PURPOSES,
        key=lambda purpose: (
            weights.get(purpose, [0, 0])[0],
            weights.get(purpose, [0, 0])[1],
            -PURPOSES.index(purpose),
        ),
    )


def classify_rows(
    commits: Iterable[CommitLike],
    reviewed: Mapping[str, str],
    cache: dict[str, tuple[str, str]],
    repository: str = ".",
) -> tuple[list[_Row], set[str], set[str]]:
    """Classified non-merge commits with file changes, plus the merge and empty commit ids."""
    rows: list[_Row] = []
    merges: set[str] = set()
    empty: set[str] = set()
    for commit in commits:
        if len(commit.parents) > 1:
            merges.add(commit.sha)
            continue
        changes = [
            FileChange(path, added, deleted, path in commit.created)
            for path, added, deleted in commit.numstat
        ]
        if not changes:
            empty.add(commit.sha)
            continue
        infos = [_file_info(change.path, cache, repository) for change in changes]
        kind, basis = classify_commit(commit.subject, changes, [info[0] for info in infos])
        label = _REVIEWED.get(reviewed.get(commit.sha, ""))
        row = _Row(commit.sha, commit.committed, kind, basis, "unclassified", label is not None)
        row.lines_measured = bool(getattr(commit, "lines_measured", True))
        product: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        every: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        for change, (file_class, file_type) in zip(changes, infos, strict=True):
            purpose = file_purpose(file_class, kind, change, label, basis)
            cell = row.cells.setdefault((purpose, file_type), [0, 0])
            cell[0] += change.lines
            cell[1] += 1
            for weights in (every, product) if file_class == "product" else (every,):
                weights[purpose][0] += change.lines
                weights[purpose][1] += 1
        row.purpose = label or _commit_purpose(product or every)
        rows.append(row)
    return rows, merges, empty


def _requested(exclude: Iterable[str]) -> set[str]:
    wanted: set[str] = set()
    for raw in exclude:
        for name in str(raw).split(","):
            name = name.strip()
            if name.casefold() == TOOL_GENERATED_KEYWORD:
                wanted.update(TOOL_GENERATED_TYPES)
            elif name:
                wanted.add(name)
    return wanted


def _quarter(stamp: int) -> str:
    moment = datetime.fromtimestamp(stamp, UTC)
    return f"{moment.year}-Q{(moment.month - 1) // 3 + 1}"


def _date(stamp: int) -> str:
    return datetime.fromtimestamp(stamp, UTC).date().isoformat()


def _window(rows: Sequence[_Row], index: Mapping[str, int]) -> dict[str, Any]:
    cells: dict[tuple[int, int], list[int]] = defaultdict(lambda: [0, 0])
    signatures: Counter[tuple[int, int, int, tuple[int, ...]]] = Counter()
    for row in rows:
        touched: set[int] = set()
        for (purpose, file_type), (lines, files) in row.cells.items():
            slot = index[file_type]
            touched.add(slot)
            cell = cells[(PURPOSES.index(purpose), slot)]
            cell[0] += lines
            cell[1] += files
        signatures[
            (
                TYPES.index(row.kind),
                PURPOSES.index(row.purpose),
                BASES.index(row.basis),
                tuple(sorted(touched)),
            )
        ] += 1
    return {
        "commits": len(rows),
        "matrix": [[p, t, lines, files] for (p, t), (lines, files) in sorted(cells.items())],
        "commit_groups": [
            [kind, purpose, basis, list(slots), count]
            for (kind, purpose, basis, slots), count in sorted(signatures.items())
        ],
    }


def build_entry(
    rows: Sequence[_Row], merges: int, empty: int, exclude: Collection[str] = ()
) -> dict[str, Any]:
    """Aggregate classified commits into the filterable estimate for one scope."""
    if not rows:
        return {
            "status": "unavailable",
            "reason": "No non-merge commit with file changes was found in the analysed history."
            if merges or empty
            else "No Git history was analysed.",
            "merge_commits_excluded": merges,
            "empty_commits_excluded": empty,
        }
    ordered = sorted(rows, key=lambda row: -row.committed)
    recent = ordered[:RECENT_COMMITS]
    lines_by_type: Counter[str] = Counter()
    files_by_type: Counter[str] = Counter()
    for row in rows:
        for (_, file_type), (lines, files) in row.cells.items():
            lines_by_type[file_type] += lines
            files_by_type[file_type] += files
    ranked = sorted(
        lines_by_type, key=lambda name: (-lines_by_type[name], -files_by_type[name], name)
    )
    wanted = {name.casefold() for name in exclude}
    pinned = {name for name in ranked if name in TOOL_GENERATED_TYPES or name.casefold() in wanted}
    named = [name for name in ranked if name in pinned or ranked.index(name) < MAX_NAMED_TYPES]
    rest = [name for name in ranked if name not in named]
    if len(rest) == 1:
        named, rest = named + rest, []
    named.sort(key=lambda name: (-lines_by_type[name], -files_by_type[name], name))
    index = {name: slot for slot, name in enumerate(named)}
    for name in rest:
        index[name] = len(named)
    file_types = [
        {"name": name, "lines": lines_by_type[name], "files": files_by_type[name]} for name in named
    ]
    if rest:
        file_types.append(
            {
                "name": OTHER_TYPES,
                "lines": sum(lines_by_type[name] for name in rest),
                "files": sum(files_by_type[name] for name in rest),
                "members": rest,
            }
        )
    quarters: dict[str, dict[str, Counter[str]]] = defaultdict(
        lambda: {"types": Counter(), "purpose_lines": Counter()}
    )
    for row in rows:
        bucket = quarters[_quarter(row.committed)]
        bucket["types"][row.kind] += 1
        for (purpose, _), (lines, _) in row.cells.items():
            bucket["purpose_lines"][purpose] += lines
    return {
        "status": "completed",
        "commits_analysed": len(rows),
        "merge_commits_excluded": merges,
        "empty_commits_excluded": empty,
        "first_commit_at": _date(ordered[-1].committed),
        "last_commit_at": _date(ordered[0].committed),
        "reviewed_commits": sum(row.reviewed for row in rows),
        "file_types": file_types,
        "default_excluded": [
            str(item["name"]) for item in file_types if str(item["name"]).casefold() in wanted
        ],
        "windows": {
            "all": {"label": "All analysed history", **_window(rows, index)},
            "recent": {
                "label": f"Most recent {len(recent):,} commits",
                "since": _date(recent[-1].committed),
                **_window(recent, index),
            },
        },
        "quarters": [
            {
                "quarter": quarter,
                "commits": sum(quarters[quarter]["types"].values()),
                "types": {kind: quarters[quarter]["types"][kind] for kind in TYPES},
                "purpose_lines": {
                    purpose: quarters[quarter]["purpose_lines"][purpose] for purpose in PURPOSES
                },
            }
            for quarter in sorted(quarters)
        ],
    }


def compute(
    entry: Mapping[str, Any], included: Collection[int], window: str = "all"
) -> dict[str, Any]:
    """Totals for the included file-type slots; the report script mirrors this exactly.

    Lines and file changes add up per (purpose, file type) cell. A commit counts when it
    changed at least one included file type; its type, purpose and basis come from all of
    its files."""
    data = (entry.get("windows") or {}).get(window) or {}
    lines = dict.fromkeys(PURPOSES, 0)
    files = dict.fromkeys(PURPOSES, 0)
    commits = dict.fromkeys(PURPOSES, 0)
    types = dict.fromkeys(TYPES, 0)
    basis = dict.fromkeys(BASES, 0)
    for purpose, slot, count, changed in data.get("matrix") or []:
        if slot in included:
            lines[PURPOSES[purpose]] += count
            files[PURPOSES[purpose]] += changed
    for kind, purpose, how, slots, count in data.get("commit_groups") or []:
        if any(slot in included for slot in slots):
            types[TYPES[kind]] += count
            commits[PURPOSES[purpose]] += count
            basis[BASES[how]] += count
    return {
        "lines": lines,
        "files": files,
        "commits": commits,
        "types": types,
        "basis": basis,
        "total_lines": sum(lines.values()),
        "total_files": sum(files.values()),
        "total_commits": sum(types.values()),
    }


def default_included(entry: Mapping[str, Any]) -> set[int]:
    excluded = set(entry.get("default_excluded") or [])
    return {
        slot
        for slot, item in enumerate(entry.get("file_types") or [])
        if item.get("name") not in excluded
    }


def _measured_entry(
    rows: Sequence[_Row], merges: int, empty: int, exclude: Collection[str]
) -> dict[str, Any]:
    """Build the line-weighted entry from commits whose line counts were measured.

    Partial-clone commits have changed paths but no line counts; they are excluded
    and counted rather than weighted as zero lines."""
    measured = [row for row in rows if row.lines_measured]
    unmeasured = len(rows) - len(measured)
    if not unmeasured:
        return build_entry(rows, merges, empty, exclude)
    if not measured:
        return {
            "status": "unavailable",
            "reason": PARTIAL_CLONE_REASON,
            "merge_commits_excluded": merges,
            "empty_commits_excluded": empty,
            "commits_without_line_counts": unmeasured,
        }
    return {
        **build_entry(measured, merges, empty, exclude),
        "line_counts": "partial",
        "commits_without_line_counts": unmeasured,
    }


def build_work_estimate(repos: Sequence[RepoLike], exclude: Sequence[str] = ()) -> dict[str, Any]:
    """The versioned `work_mix_estimate` block: aggregate plus one entry per repository."""
    wanted = _requested(exclude)
    cache: dict[str, tuple[str, str]] = {}
    # Nested clones can share history; the aggregate counts each commit id once.
    every: dict[str, _Row] = {}
    merges: set[str] = set()
    empty: set[str] = set()
    repositories = []
    for repo in repos:
        rows, repo_merges, repo_empty = classify_rows(repo.commits, repo.reviewed, cache, repo.path)
        for row in rows:
            every.setdefault(row.sha, row)
        merges |= repo_merges
        empty |= repo_empty
        repositories.append(
            {
                "path": repo.path,
                "reviewed_labels": repo.reviewed_status,
                **_measured_entry(rows, len(repo_merges), len(repo_empty), wanted),
            }
        )
    aggregate = _measured_entry(list(every.values()), len(merges), len(empty), wanted)
    statuses = {repo.reviewed_status for repo in repos}
    return {
        "version": CONTRACT_VERSION,
        "rules_version": RULES_VERSION,
        "status": aggregate["status"],
        "measure": "Changed lines (added plus deleted, per file, from git log --numstat); "
        "file changes and commits are given beside them.",
        "categories": {
            "types": list(TYPES),
            "purposes": list(PURPOSES),
            "purpose_labels": dict(PURPOSE_LABELS),
            "bases": list(BASES),
        },
        "recent_commits": RECENT_COMMITS,
        "replacement_share": REPLACEMENT_SHARE,
        "tool_generated_types": list(TOOL_GENERATED_TYPES),
        "requested_exclusions": sorted(wanted),
        "reviewed_labels": "used"
        if "used" in statuses
        else ("unavailable" if "unavailable" in statuses else "none"),
        "issue_linkage": {
            "status": "unavailable",
            "reason": "Hosted collection does not record which commits a pull request merged "
            "or the kind of issue it closes, so bug versus feature-request links are not used.",
        },
        "rules": list(RULES),
        "limitations": list(LIMITATIONS),
        "aggregate": aggregate,
        "repositories": repositories,
    }


def reviewed_labels(directory: Path) -> tuple[dict[str, str], str]:
    """Reviewed categories by commit id from the default private `codespyglass delivery` overlay.

    Read-only; only the category per commit id is kept, never reviewer names or rationales.
    Returns ({}, "none") when no overlay exists and ({}, "unavailable") when one could not be
    read safely."""
    try:
        from codespyglass.delivery_git import _repository_identity
        from codespyglass.delivery_work import latest_decisions, load_classification_overlay

        root = directory.resolve(strict=True)
        repository_id, _ = _repository_identity(root, time.monotonic() + 30)
        if repository_id is None:
            return {}, "none"
        events = load_classification_overlay(repository_id, target=root)
    except Exception:  # noqa: BLE001 - optional enrichment; the overlay stays private
        return {}, "unavailable"
    labels: dict[str, str] = {
        oid: str(event.category)
        for (_, _, oid), event in latest_decisions(events).items()
        if event.category in _REVIEWED
    }
    return labels, "used" if labels else "none"
