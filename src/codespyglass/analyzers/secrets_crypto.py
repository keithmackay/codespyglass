"""Combine the secret and cryptography reviews into report-ready, privacy-safe evidence.

The result holds rule IDs, relative paths, line numbers, categories, confidence, flags and,
for secrets, a short fingerprint keyed by a random per-scan salt that is discarded. No
matched value, fragment or source line is kept.
"""

from __future__ import annotations

import os
import subprocess
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from codespyglass.analyzers.crypto_review import (
    CATEGORIES,
    CryptoMatch,
    CryptoResult,
    CryptoRules,
    crypto_file_type,
    crypto_rules,
    scan_crypto,
)
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.review_rules import MAX_FILE_BYTES, MAX_LINE_CHARS
from codespyglass.analyzers.secret_scan import (
    DEFAULT_HISTORY_COMMITS,
    HistoryResult,
    SecretMatch,
    SecretRules,
    WorkingTreeResult,
    scan_history,
    scan_working_tree,
    secret_rules,
)
from codespyglass.discovery import path_admitted
from codespyglass.file_classification import (
    CODE_ORIGIN_LABELS,
    CODE_ORIGINS,
    code_origin,
    origin_fields,
)
from codespyglass.git_stream import git_command, git_environment
from codespyglass.models import AnalyzerState, AnalyzerStatus, Evidence, Finding

CONTRACT_VERSION = "1.6"
MAX_SECRET_ROWS = 500
MAX_LOCATIONS_PER_ROW = 20
MAX_CRYPTO_ROWS = 1_000
MAX_KEY_MATERIAL_ROWS = 200
MAX_EVIDENCE_PER_FINDING = 50
# When rows are capped, each origin present keeps at least this many rows so no origin
# disappears from a bounded table; complete per-origin counts are always reported.
ROWS_KEPT_PER_ORIGIN = 5
TRACKED_FILES_TIMEOUT_SECONDS = 30.0
# Origins whose code is an upstream or generated copy rather than the team's own source.
UPSTREAM_ORIGINS = frozenset({"vendored", "generated"})
REMEDIATION_BY_ORIGIN = {
    "vendored": (
        "Vendored code: update or replace the upstream copy with a release that fixes this "
        "(or report it upstream) rather than editing the copied file."
    ),
    "generated": (
        "Generated code: fix the generator, template or source it is built from, then "
        "regenerate; edits to generated output are overwritten."
    ),
}
ANALYZER_NAMES = ("secret_scan", "secret_history", "crypto_review")
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
REMEDIATION = {
    "live": (
        "Treat it as exposed: revoke or rotate the credential, load the new one from a secret "
        "store, then purge the old value from Git history (for example with git filter-repo), "
        "because it stays readable there after it is removed from the working tree."
    ),
    "connection_password": (
        "Confirm whether the password grants access. If it does, move it to a secret store and "
        "change it. A public host comes first; an internal host is a lower priority."
    ),
    "random_value": (
        "Check the value: some random-looking values are ordinary identifiers. If it is a real "
        "credential, rotate it and load it from a secret store."
    ),
    "history": (
        "The value is no longer in the working tree but stays exposed in history: rotate it, "
        "then purge the history and force-update every clone and fork you control."
    ),
    "development_default": (
        "A stock, local or test value that protects nothing reachable from outside. Leave it, or "
        "mark it as a default, and make sure no shared environment uses it."
    ),
    "named_like_secret": (
        "Only the name suggests a secret. Check the value; if it is a real credential, rotate it "
        "and load it from a secret store."
    ),
    "secret_name": (
        "The value reads as an identifier or the name of a secret kept elsewhere. Confirm that; "
        "nothing needs rotating if it is a name."
    ),
    "placeholder": (
        "Confirm privately that this is a test or placeholder value; keep real values out of "
        "source control and examples."
    ),
}
_HISTORY_MESSAGES = {
    "completed": (
        "Scanned the lines added in every non-merge commit reachable from HEAD ({scanned} "
        "commit(s) added or changed files)."
    ),
    "no_commits": "The repository has no commits, so there is no history to scan.",
    "limit_reached": (
        "History partly scanned: the most recent {scanned} of {available} non-merge commits "
        "(limit {limit}). Older commits were not checked; raise --secret-history-commits to "
        "scan more."
    ),
    "shallow": (
        "History partly scanned: this is a shallow clone, so only {scanned} locally available "
        "commit(s) were checked."
    ),
    "partial_clone": (
        "History not scanned: this is a partial clone and missing objects would need a network "
        "fetch, which CodeSpyglass does not make."
    ),
    "not_repository": "History not scanned: the scan root is not a Git repository.",
    "disabled": "History not scanned: disabled with --secret-history-commits 0.",
    "not_requested": "Not requested for this scan.",
    "timed_out": ("History partly scanned: the time limit was reached after {scanned} commit(s)."),
    "output_limit": (
        "History partly scanned: the output limit was reached after {scanned} commit(s)."
    ),
    "failed": "History not scanned: Git history could not be read.",
}
_SECRET_LIMITATIONS = [
    (
        "A match shows a known format or a secret-like assignment, not that a credential is valid, "
        "live or exploitable. Validity is never tested and no network request is made."
    ),
    (
        "Values are never recorded. Each row carries a 12-character fingerprint keyed by a random "
        "per-scan salt that is not stored, so it groups repeats within this report only."
    ),
    (
        "Live-looking needs evidence in the value: a documented format, a key block, a password for "
        "a host that is not local, or a random-looking value under a secret-like name. Everything "
        "else is a guess from names, paths and values, so a word-based password is listed to check, "
        "not rated; review the marked rows privately before dismissing them."
    ),
    (
        f"Files larger than {MAX_FILE_BYTES // (1024 * 1024)} MiB and binary files are not read; lines "
        f"longer than {MAX_LINE_CHARS:,} characters are skipped."
    ),
    (
        "Only the scan root's Git history is checked; nested repositories, other branches, stashes "
        "and hosted forks are not."
    ),
]
_CRYPTO_LIMITATIONS = [
    (
        "Rules match recognized API names, literals and settings line by line. Data flow, runtime "
        "configuration, library defaults and whether the use protects sensitive data are not "
        "established."
    ),
    "Quantum-vulnerable public-key use is a migration-planning item, not a weakness today.",
    (
        "TypeScript declaration files (*.d.ts, *.d.mts, *.d.cts and *.d.<ext>.ts) are checked "
        "only for hard-coded key and IV literals: their algorithm and API names are "
        "compile-time type signatures, such as the WebCrypto interfaces in lib.dom.d.ts, not "
        "runtime calls, so they add no algorithm findings or inventory. The secret scan still "
        "reads them."
    ),
    (
        "Python MD5/SHA-1 and Requests/urllib3 TLS-verification rules, and the C#, Go, Java, Kotlin "
        "and Scala weak-hash rules, stay in the source-security results and are referenced here "
        "rather than counted twice."
    ),
]


@dataclass
class SecretsCryptoReview:
    section: dict[str, Any]
    findings: list[Finding]
    analyzers: list[AnalyzerStatus]


def unavailable_review(status: AnalyzerState, reason: str) -> SecretsCryptoReview:
    """A skipped or failed review: explicit state, never an empty 'none found' result."""
    return SecretsCryptoReview(
        section={
            "contract_version": CONTRACT_VERSION,
            "status": status,
            "reason": reason,
            "secrets": None,
            "cryptography": None,
        },
        findings=[],
        analyzers=[AnalyzerStatus(name, status, reason) for name in ANALYZER_NAMES],
    )


def _history_message(result: HistoryResult) -> str:
    if result.state == "failed" and result.commits_scanned > 0:
        total = f" of {result.commits_available:,}" if result.commits_available is not None else ""
        return (
            f"History partly scanned: Git stopped after {result.commits_scanned:,} commit(s)"
            f"{total}; a partial clone that lacks objects is the usual cause."
        )
    return _HISTORY_MESSAGES[result.state].format(
        scanned=result.commits_scanned,
        available=result.commits_available if result.commits_available is not None else "unknown",
        limit=result.commit_limit,
    )


# History states the person chose or that leave nothing to scan: not a gap in the evidence.
_HISTORY_NOT_A_GAP = {"completed", "no_commits", "disabled", "not_requested", "not_repository"}


def secret_coverage_gaps(review: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """Parts of the native secret scan that did not finish, for the brief's not-measured list."""
    secrets = review.get("secrets") if isinstance(review, Mapping) else None
    if not isinstance(secrets, Mapping):
        return []
    gaps = []
    working = secrets.get("working_tree") or {}
    if working.get("status") == "partial":
        unread = [
            f"{working[key]:,} file(s) {words}"
            for key, words in (
                ("files_not_reached", "not reached before the time limit"),
                ("files_skipped_size", "over the size limit"),
                ("files_unreadable", "unreadable"),
            )
            if working.get(key)
        ]
        tip = (
            " The time limit is fixed; leave out folders that need no check with --exclude."
            if working.get("files_not_reached")
            else ""
        )
        gaps.append(
            {
                "area": "security",
                "title": "Secret scan of the working tree",
                "current": f"Partial: {working.get('files_scanned') or 0:,} file(s) were checked; "
                f"{', '.join(unread) or 'some committed files could not be listed'}. The secret "
                f"counts are a lower bound.{tip}",
                "target": "Every text file in scope is checked for secrets.",
            }
        )
    history = secrets.get("history") or {}
    if history and history.get("state") not in _HISTORY_NOT_A_GAP:
        available = history.get("commits_available")
        total = f" of {available:,}" if isinstance(available, int) else ""
        tip = (
            " Raise --secret-history-commits to check more."
            if history.get("state") == "limit_reached"
            else f" {history.get('message') or ''}".rstrip()
        )
        gaps.append(
            {
                "area": "security",
                "title": "Secret scan of the Git history",
                "current": f"{history.get('commits_scanned') or 0:,}{total} non-merge commit(s) "
                f"were checked.{tip}",
                "target": "Every reachable commit is checked for secrets.",
            }
        )
    return gaps


def _path_filter(
    excludes: tuple[str, ...], include_hidden: bool, excluded_relative: tuple[str, ...]
) -> Callable[[str], bool]:
    """The working tree's scope rules for paths that are read from Git, not the disk.

    User excludes, hidden-folder rules and the scan's own output apply exactly as in
    file discovery; vendored and generated folders (``vendor``, ``node_modules``,
    ``dist`` and so on) are not skipped, because origin is a label, not a filter.
    """
    relative = tuple(item.strip("/") for item in excluded_relative if item.strip("/"))

    def allowed(path: str) -> bool:
        return path_admitted(
            path,
            excludes=excludes,
            include_hidden=include_hidden,
            excluded_relative=relative,
            skip_ignored_directories=False,
        )

    return allowed


@dataclass(frozen=True)
class TrackedFiles:
    """Committed files in default-ignored folders that the file inventory does not walk."""

    state: str
    items: tuple[FileInventory, ...] = ()
    unreadable: tuple[str, ...] = ()

    @property
    def message(self) -> str:
        return {
            "completed": (
                f"{len(self.items)} committed file(s) in default-ignored folders such as "
                "vendor/, node_modules/, dist/ and build/ were also reviewed."
            ),
            "not_repository": (
                "The scan root is not a Git repository root, so committed files in "
                "default-ignored folders such as vendor/ and node_modules/ were not listed or "
                "reviewed."
            ),
            "timed_out": "Listing committed files timed out; default-ignored folders were not reviewed.",
            "failed": "Committed files could not be listed; default-ignored folders were not reviewed.",
        }[self.state]


def tracked_files_outside_inventory(
    root: Path,
    items: Sequence[FileInventory],
    *,
    excludes: tuple[str, ...] = (),
    include_hidden: bool = False,
    excluded_relative: tuple[str, ...] = (),
    timeout: float = TRACKED_FILES_TIMEOUT_SECONDS,
) -> TrackedFiles:
    """Committed files that discovery skipped only because of a default-ignored folder.

    Discovery prunes ``vendor``, ``node_modules``, ``dist``, ``build`` and similar
    folders for every analyzer. Committed code there is still exposed, so the secret and
    cryptography reviews read it too. Untracked installs are not listed (they are not in
    the repository); user excludes, hidden-folder rules and the scan's own output apply.
    """
    try:
        completed = subprocess.run(
            git_command(root, ["ls-files", "-z", "--cached", "--full-name", "--", "."]),
            capture_output=True,
            env=git_environment(),
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return TrackedFiles("timed_out")
    except OSError:
        return TrackedFiles("failed")
    if completed.returncode != 0:
        return TrackedFiles("failed")
    prefix_result = _git_prefix(root)
    if prefix_result is None:
        return TrackedFiles("failed")
    allowed = _path_filter(excludes, include_hidden, excluded_relative)
    inventoried = {item.path for item in items}
    resolved = root.resolve()
    found: list[FileInventory] = []
    unreadable: list[str] = []
    for raw in completed.stdout.split(b"\0"):
        if not raw:
            continue
        full = raw.decode("utf-8", errors="replace")
        if not full.startswith(prefix_result):
            continue
        relative = full[len(prefix_result) :]
        if relative in inventoried or not allowed(relative):
            continue
        path = resolved / relative
        if path.is_symlink() or not path.is_file():
            continue
        try:
            size = path.stat().st_size
        except OSError:
            unreadable.append(relative)
            continue
        # Size only: the reviews read each file once and treat NUL bytes as binary.
        found.append(FileInventory(relative, "", 0, 0, 0, size))
    return TrackedFiles("completed", tuple(found), tuple(unreadable))


def _git_prefix(root: Path) -> str | None:
    try:
        completed = subprocess.run(
            git_command(root, ["rev-parse", "--show-prefix"]),
            capture_output=True,
            env=git_environment(),
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout.decode("utf-8", errors="replace").strip()


_Row = TypeVar("_Row")


def balanced_rows(rows: Sequence[_Row], limit: int, origin_of: Callable[[_Row], str]) -> list[_Row]:
    """The first ``limit`` rows in order, keeping a few rows of every origin present.

    A bounded table never silently drops an origin: each origin keeps up to
    ``ROWS_KEPT_PER_ORIGIN`` of its first rows, and the rest of the room goes to the
    remaining rows in their original order.
    """
    if len(rows) <= limit:
        return list(rows)
    reserved: set[int] = set()
    taken: Counter[str] = Counter()
    for index, row in enumerate(rows):
        origin = origin_of(row)
        if taken[origin] < ROWS_KEPT_PER_ORIGIN:
            taken[origin] += 1
            reserved.add(index)
    room = max(limit - len(reserved), 0)
    chosen = set(sorted(reserved)[:limit])
    for index in range(len(rows)):
        if room <= 0:
            break
        if index not in chosen:
            chosen.add(index)
            room -= 1
    return [rows[index] for index in sorted(chosen)]


def origin_counts(paths: Iterable[str | None]) -> dict[str, int]:
    """Every origin, in a fixed order, with its count (zeros included)."""
    counts = Counter(code_origin(path)[0] for path in paths)
    return {origin: counts.get(origin, 0) for origin in CODE_ORIGINS}


def _origin_summary(paths: Iterable[str | None]) -> str:
    counts = origin_counts(paths)
    return ", ".join(
        f"{count} {CODE_ORIGIN_LABELS[origin].lower()}" for origin, count in counts.items() if count
    )


def _row_origin(row: dict[str, Any]) -> str:
    return str(row.get("origin", "unknown"))


def _origin_detail(path: str | None) -> str:
    origin, reason = code_origin(path)
    return f"{CODE_ORIGIN_LABELS[origin]} ({reason})"


# Team code leads a group, so a copied upstream file never hides the team's own use.
_ASSESSMENT_ORDER = (
    "credential", "development_default", "named_like_secret", "test_or_example", "placeholder",
)  # fmt: skip
_ORIGIN_ORDER = {"team": 0, "unknown": 1, "generated": 2, "vendored": 3}


def _secret_sort_key(match: SecretMatch) -> tuple[Any, ...]:
    return (
        _ASSESSMENT_ORDER.index(match.assessment),
        match.confidence != "confirmed_pattern",
        match.basis == "connection_password",
        _SEVERITY_RANK.get(match.severity, 9),
        _ORIGIN_ORDER.get(code_origin(match.path)[0], 9),
        match.source != "working_tree",
        match.path,
        match.line or 0,
        match.rule_id,
    )


def _merge_secret_matches(
    working: WorkingTreeResult, history: HistoryResult
) -> tuple[list[SecretMatch], int]:
    """History rows that repeat a working-tree value (or an earlier commit) are counted once."""
    seen = {
        (match.category, match.fingerprint)
        for match in working.matches
        if match.fingerprint is not None
    }
    merged = list(working.matches)
    repeated = 0
    for match in history.matches:
        if match.fingerprint is not None:
            key = (match.category, match.fingerprint)
            if key in seen:
                repeated += 1
                continue
            seen.add(key)
        merged.append(match)
    return sorted(merged, key=_secret_sort_key), repeated


_ASSESSMENT_WORDS = {
    "development_default": "development default",
    "named_like_secret": "named like a secret, to check",
    "test_or_example": "test or example",
    "placeholder": "placeholder",
}
BASIS_WORDS = {
    "provider_format": "matches a documented credential format",
    "key_block": "private key block",
    "connection_password": "password in a connection address",
    "random_value": "random-looking value under a secret-like name",
    "name_only": "the name only; the value shows no sign of being a credential",
}
_EXPOSURE_WORDS = {
    "local": "local host",
    "internal": "internal host name",
    "public": "public host",
}


def secret_assessment(row: Mapping[str, Any]) -> str:
    """What a secret row is taken for, in the words every report uses."""
    if row.get("live_looking") is True:
        return "live-looking"
    kind = str(row.get("assessment"))
    if kind == "named_like_secret" and row.get("secret_name") is True:
        return "name of a secret, not a value"
    return _ASSESSMENT_WORDS.get(kind, "test, example or placeholder")


def secret_basis(row: Mapping[str, Any]) -> str:
    """Why the row is listed, so a reader can judge it without opening the file."""
    words = BASIS_WORDS.get(str(row.get("basis")), "")
    where = _EXPOSURE_WORDS.get(str(row.get("exposure")))
    return f"{words} ({where})" if words and where else words


@dataclass(frozen=True)
class Credential:
    """One value, by fingerprint, with every place it was found; the first place leads."""

    places: tuple[SecretMatch, ...]

    @property
    def lead(self) -> SecretMatch:
        return self.places[0]

    @property
    def upstream_example(self) -> bool:
        return (
            self.lead.live_looking
            and self.lead.confidence == "confirmed_pattern"
            and all(code_origin(place.path)[0] == "vendored" for place in self.places)
        )


def group_credentials(matches: Sequence[SecretMatch]) -> list[Credential]:
    """Matches in report order, one entry per value. A row without a fingerprint stands alone."""
    groups: dict[tuple[str, str], list[SecretMatch]] = {}
    for index, match in enumerate(matches):
        key = (match.category, match.fingerprint or f"row {index}")
        groups.setdefault(key, []).append(match)
    return [Credential(tuple(places)) for places in groups.values()]


def _listed_places(places: Sequence[SecretMatch]) -> list[SecretMatch]:
    """The places a row names: past the cap, one per file before any repeat in a file."""
    if len(places) <= MAX_LOCATIONS_PER_ROW:
        return list(places)
    first = {place.path: index for index, place in reversed(list(enumerate(places)))}
    chosen = sorted(range(len(places)), key=lambda index: first[places[index].path] != index)
    return [places[index] for index in chosen[:MAX_LOCATIONS_PER_ROW]]


def _secret_row(credential: Credential) -> dict[str, Any]:
    match = credential.lead
    return {
        "rule_id": match.rule_id,
        "title": match.title,
        "category": match.category,
        "confidence": match.confidence,
        "severity": match.severity,
        "path": match.path,
        "line": match.line,
        "source": match.source,
        "commit": match.commit,
        "fingerprint": match.fingerprint,
        "likely_placeholder": match.likely_placeholder,
        "test_or_example": match.test_or_example,
        "secret_name": match.secret_name,
        "live_looking": match.live_looking,
        "assessment": match.assessment,
        "basis": match.basis,
        "exposure": match.exposure,
        # A provider format or key that no team file holds: most likely the library's own sample.
        "upstream_example": credential.upstream_example,
        "corroborated_by": [],
        "location_count": len(credential.places),
        "locations": [
            {
                "path": place.path,
                "line": place.line,
                "source": place.source,
                "commit": place.commit,
                "assessment": place.assessment,
                "origin": code_origin(place.path)[0],
            }
            for place in _listed_places(credential.places)
        ],
        **origin_fields(match.path),
    }


def _secret_detail(match: SecretMatch) -> str:
    where = (
        f"commit {match.commit}, line {match.line}"
        if match.source == "history"
        else (f"line {match.line}" if match.line is not None else "file name")
    )
    flags = [
        _origin_detail(match.path),
        "confirmed pattern" if match.confidence == "confirmed_pattern" else "heuristic",
        secret_assessment(_secret_row(Credential((match,)))),
        f"basis: {secret_basis({'basis': match.basis, 'exposure': match.exposure})}",
    ]
    if match.fingerprint:
        flags.append(f"fingerprint {match.fingerprint}")
    return f"{where}; " + "; ".join(flags)


def _secret_findings(matches: Sequence[SecretMatch], rules: SecretRules) -> list[Finding]:
    by_rule: dict[str, list[SecretMatch]] = defaultdict(list)
    for match in matches:
        by_rule[match.rule_id].append(match)
    sources = {rule.id: rule.source for rule in rules.rules}
    sources[rules.key_container_rule["id"]] = rules.key_container_rule["source"]
    findings = []
    for rule_id in sorted(by_rule):
        group = by_rule[rule_id]
        live = sum(match.live_looking for match in group)
        history = sum(match.source == "history" for match in group)
        first = group[0]
        findings.append(
            Finding(
                id=rule_id,
                category="secrets",
                title=first.title,
                summary=(
                    f"{len(group)} location(s) matched ({live} live-looking, "
                    f"{len(group) - live} to check or marked as a default, test or placeholder; "
                    f"{history} only in "
                    f"Git history; {_origin_summary(match.path for match in group)}). A secret "
                    "is rated the same in any origin. The value is never recorded."
                ),
                severity=first.severity if live else "low",
                confidence="high" if first.confidence == "confirmed_pattern" else "low",
                evidence=[
                    Evidence(
                        kind="secret_history_match"
                        if match.source == "history"
                        else "secret_match",
                        path=match.path,
                        detail=_secret_detail(match),
                    )
                    for match in balanced_rows(
                        group, MAX_EVIDENCE_PER_FINDING, lambda item: code_origin(item.path)[0]
                    )
                ],
                limitations=[
                    *(
                        [
                            (
                                f"{len(group) - MAX_EVIDENCE_PER_FINDING} further location(s) are in "
                                "results.json (secrets_crypto_review); every origin keeps at least "
                                f"{ROWS_KEPT_PER_ORIGIN} evidence entries here."
                            )
                        ]
                        if len(group) > MAX_EVIDENCE_PER_FINDING
                        else []
                    ),
                    _SECRET_LIMITATIONS[0],
                    f"Rule reference: {sources.get(rule_id, 'unavailable')}",
                ],
            )
        )
    return findings


def _crypto_row(match: CryptoMatch) -> dict[str, Any]:
    return {
        "rule_id": match.rule_id,
        "category": match.category,
        "algorithm": match.algorithm,
        "severity": match.severity,
        "confidence": match.confidence,
        "path": match.path,
        "line": match.line,
        "file_type": match.file_type,
        "key_bits": match.key_bits,
        "test_or_example": match.test_or_example,
        "likely_placeholder": match.likely_placeholder,
        **origin_fields(match.path),
    }


def _crypto_findings(matches: Sequence[CryptoMatch]) -> list[Finding]:
    by_rule: dict[str, list[CryptoMatch]] = defaultdict(list)
    for match in matches:
        if match.category in {"weak", "quantum_vulnerable"}:
            by_rule[match.rule_id].append(match)
    findings = []
    for rule_id in sorted(by_rule):
        group = by_rule[rule_id]
        first = group[0]
        outside_tests = sum(not match.test_or_example for match in group)
        # Weak crypto in vendored or generated copies is a lower priority (see the grading rule).
        own_outside_tests = sum(
            not match.test_or_example and code_origin(match.path)[0] not in UPSTREAM_ORIGINS
            for match in group
        )
        quantum = first.category == "quantum_vulnerable"
        upstream = len(group) - sum(
            code_origin(match.path)[0] not in UPSTREAM_ORIGINS for match in group
        )
        findings.append(
            Finding(
                id=rule_id,
                category="cryptography",
                title=first.title,
                summary=(
                    f"{len(group)} location(s) ({outside_tests} outside test and example paths; "
                    f"{_origin_summary(match.path for match in group)}). "
                    + (
                        "Matches in vendored or generated code are rated lower: update the "
                        "upstream copy or regenerate it. "
                        if upstream
                        else ""
                    )
                    + (
                        "Quantum-vulnerable public-key use to include in a post-quantum migration "
                        "plan; it is not broken today."
                        if quantum
                        else f"Suggested replacement: {first.replacement}"
                    )
                ),
                severity=first.severity if own_outside_tests else "low",
                confidence="medium" if first.confidence == "pattern" else "low",
                evidence=[
                    Evidence(
                        kind="crypto_match",
                        path=match.path,
                        detail=(
                            f"line {match.line}; {match.algorithm}"
                            + (f"; {match.key_bits}-bit key" if match.key_bits else "")
                            + ("; test or example path" if match.test_or_example else "")
                            + f"; {_origin_detail(match.path)}"
                        ),
                    )
                    for match in balanced_rows(
                        group, MAX_EVIDENCE_PER_FINDING, lambda item: code_origin(item.path)[0]
                    )
                ],
                limitations=[
                    *(
                        [
                            (
                                f"{len(group) - MAX_EVIDENCE_PER_FINDING} further location(s) are in "
                                "results.json (secrets_crypto_review)."
                            )
                        ]
                        if len(group) > MAX_EVIDENCE_PER_FINDING
                        else []
                    ),
                    _CRYPTO_LIMITATIONS[0],
                    f"Rule reference: {first.source}",
                ],
            )
        )
    return findings


def _secrets_section(
    rules: SecretRules,
    working: WorkingTreeResult,
    history: HistoryResult,
    merged: list[SecretMatch],
    repeated: int,
    include_hidden: bool,
    tracked: TrackedFiles,
) -> dict[str, Any]:
    credentials = group_credentials(merged)
    leads = [credential.lead for credential in credentials]
    live = [match for match in leads if match.live_looking]
    kinds = Counter(match.assessment for match in leads)
    by_category = Counter(match.category for match in leads)
    limitations = list(_SECRET_LIMITATIONS)
    if not include_hidden:
        limitations.append(
            "Hidden files and folders (for example .env files or .github workflows) were outside "
            "the scan scope; rerun with --include-hidden to check them."
        )
    return {
        # The key-container filename rule sits beside the line rules in the catalogue.
        "catalogue": {
            **rules.catalogue.summary(len(rules.rules) + 1),
            "rule_count": len(rules.rules) + 1,
        },
        "working_tree": {
            "status": working.status,
            "files_scanned": working.files_scanned,
            "files_skipped_binary": working.skipped_binary,
            "files_skipped_size": len(working.skipped_size),
            "files_unreadable": len(working.unreadable),
            "files_not_reached": working.files_not_reached,
            "lines_skipped_too_long": working.lines_truncated,
            "skipped_paths": sorted([*working.skipped_size, *working.unreadable])[:50],
            "max_file_bytes": MAX_FILE_BYTES,
            "max_line_chars": MAX_LINE_CHARS,
            "include_hidden": include_hidden,
            "ignored_folders": {
                "state": tracked.state,
                "files": len(tracked.items),
                "message": tracked.message,
            },
        },
        "history": {
            "state": history.state,
            "status": history.status,
            "message": _history_message(history),
            "commits_scanned": history.commits_scanned,
            "commit_limit": history.commit_limit,
            "commits_available": history.commits_available,
            "lines_skipped_too_long": history.lines_truncated,
            "repeats_of_other_rows": repeated,
        },
        "counts": {
            # One per credential: the same value in several places is counted once.
            "total": len(leads),
            "locations": len(merged),
            "confirmed_pattern": sum(m.confidence == "confirmed_pattern" for m in leads),
            "heuristic": sum(m.confidence == "heuristic" for m in leads),
            "live_looking": len(live),
            "live_looking_confirmed": sum(m.confidence == "confirmed_pattern" for m in live),
            "live_looking_confirmed_critical": sum(
                m.confidence == "confirmed_pattern" and m.severity == "critical" for m in live
            ),
            # Provider formats and private keys, apart from passwords in connection addresses.
            "credential_by_origin": origin_counts(
                m.path
                for m in live
                if m.confidence == "confirmed_pattern" and m.basis != "connection_password"
            ),
            "connection_public": sum(
                m.basis == "connection_password" and m.exposure != "internal" for m in live
            ),
            "connection_internal": sum(
                m.basis == "connection_password" and m.exposure == "internal" for m in live
            ),
            "live_looking_random": sum(m.basis == "random_value" for m in live),
            "named_like_secret": kinds["named_like_secret"],
            "secret_name": sum(
                m.secret_name and m.assessment == "named_like_secret" for m in leads
            ),
            "development_default": kinds["development_default"],
            "placeholder_or_test": kinds["placeholder"] + kinds["test_or_example"],
            "working_tree": sum(m.source == "working_tree" for m in leads),
            "history_only": sum(m.source == "history" for m in leads),
            "by_category": dict(sorted(by_category.items())),
            "by_origin": origin_counts(m.path for m in leads),
            "live_looking_by_origin": origin_counts(m.path for m in live),
        },
        "findings": balanced_rows(
            [_secret_row(credential) for credential in credentials], MAX_SECRET_ROWS, _row_origin
        ),
        "corroboration": {"sources": [], "corroborated": 0},
        "findings_truncated": max(len(leads) - MAX_SECRET_ROWS, 0)
        + working.matches_dropped
        + history.matches_dropped,
        "remediation": REMEDIATION,
        "remediation_by_origin": REMEDIATION_BY_ORIGIN,
        "limitations": limitations,
    }


def _crypto_section(
    rules: CryptoRules,
    result: CryptoResult,
    existing_findings: Sequence[Finding],
) -> dict[str, Any]:
    present = set(result.files_by_type)
    applicable = rules.applicable(present)
    category_order = {category: index for index, category in enumerate(CATEGORIES)}
    matches = sorted(
        result.matches,
        key=lambda item: (
            category_order[item.category],
            item.test_or_example,
            _SEVERITY_RANK.get(item.severity, 9),
            item.path,
            item.line,
            item.rule_id,
        ),
    )
    covered = {
        finding_id
        for rule in rules.rules
        for file_type, ids in rule.covered_by.items()
        if file_type in present
        for finding_id in ids
    }
    related = [
        {
            "finding_id": finding.id,
            "title": finding.title,
            "occurrences": len(finding.evidence),
            "counted_in": "security.source_patterns",
        }
        for finding in sorted(existing_findings, key=lambda item: item.id)
        if finding.id in covered
    ]
    quantum_types = sorted(
        {match.file_type for match in matches if match.category == "quantum_vulnerable"}
    )
    matched_rules = {match.rule_id for match in matches}
    counts = Counter(match.category for match in matches)
    return {
        "catalogue": rules.catalogue.summary(len(applicable)),
        "authorities": rules.catalogue.data.get("authorities", []),
        "status": result.status,
        "files_scanned": result.files_scanned,
        "file_types_present": [
            {"id": key, "label": rules.label(key), "files": result.files_by_type[key]}
            for key in sorted(present)
        ],
        "files_skipped_size": len(result.skipped_size),
        "files_unreadable": len(result.unreadable),
        "files_not_reached": result.files_not_reached,
        "files_skipped_type_declarations": len(result.type_declarations_skipped),
        "lines_skipped_too_long": result.lines_truncated,
        "counts": {
            "weak": counts["weak"],
            "weak_outside_tests": sum(
                m.category == "weak" and not m.test_or_example for m in matches
            ),
            "quantum_vulnerable": counts["quantum_vulnerable"],
            "post_quantum": counts["post_quantum"],
            "by_origin": origin_counts(
                m.path for m in matches if m.category in {"weak", "quantum_vulnerable"}
            ),
            "weak_outside_tests_by_origin": origin_counts(
                m.path for m in matches if m.category == "weak" and not m.test_or_example
            ),
        },
        "inventory": [
            {"algorithm": algorithm, "category": category, **values}
            for (algorithm, category), values in sorted(
                result.inventory.items(),
                key=lambda pair: (category_order[pair[0][1]], pair[0][0].casefold()),
            )
        ],
        "key_material_files": balanced_rows(
            [
                {"path": path, "kind": kind, **origin_fields(path)}
                for path, kind in sorted(result.key_material)
            ],
            MAX_KEY_MATERIAL_ROWS,
            _row_origin,
        ),
        "key_material_total": len(result.key_material),
        "rules": {
            rule.id: {
                "title": rule.title,
                "category": rule.category,
                "algorithm": rule.algorithm,
                "replacement": rule.replacement,
                "source": rule.source,
            }
            for rule in applicable
            if rule.id in matched_rules
        },
        "findings": balanced_rows(
            [_crypto_row(match) for match in matches], MAX_CRYPTO_ROWS, _row_origin
        ),
        "findings_truncated": max(len(matches) - MAX_CRYPTO_ROWS, 0) + result.matches_dropped,
        "remediation_by_origin": REMEDIATION_BY_ORIGIN,
        "related_existing_findings": related,
        "post_quantum_options": [
            {"file_type": key, "label": rules.label(key), **rules.post_quantum_options[key]}
            for key in quantum_types
            if key in rules.post_quantum_options
        ],
        "limitations": list(_CRYPTO_LIMITATIONS),
    }


def _worst(*states: AnalyzerState) -> AnalyzerState:
    for state in ("failed", "partial"):
        if state in states:
            return state
    return "completed" if "completed" in states else "skipped"


def review_secrets_and_crypto(
    root: Path,
    items: Sequence[FileInventory],
    *,
    existing_findings: Sequence[Finding] = (),
    scan_git_history: bool = True,
    history_commits: int = DEFAULT_HISTORY_COMMITS,
    excludes: tuple[str, ...] = (),
    include_hidden: bool = False,
    excluded_relative: tuple[str, ...] = (),
    history_excluded_relative: tuple[str, ...] | None = None,
    root_is_git: bool | None = None,
    salt: bytes | None = None,
) -> SecretsCryptoReview:
    """Run both local reviews over every origin in scope; never executes or uploads anything.

    ``items`` is the scan's inventory (user excludes, hidden folders and the scan's own
    output already applied). Committed files in default-ignored folders are added, and
    the history scan applies the same user excludes, so origin labels every finding
    but never removes one. ``excluded_relative`` lists scan-relative paths the scan
    leaves out (its output, a private mapping file, nested child projects).
    """
    key = salt if salt is not None else os.urandom(32)
    secrets = secret_rules()
    crypto = crypto_rules()
    is_git = scan_git_history if root_is_git is None else root_is_git
    tracked = (
        tracked_files_outside_inventory(
            root,
            items,
            excludes=excludes,
            include_hidden=include_hidden,
            excluded_relative=excluded_relative,
        )
        if is_git
        else TrackedFiles("not_repository")
    )
    reviewed = [*items, *tracked.items]
    history_excluded = (
        excluded_relative if history_excluded_relative is None else history_excluded_relative
    )
    working = scan_working_tree(root, reviewed, rules=secrets, salt=key)
    working.unreadable.extend(tracked.unreadable)
    working.listing_incomplete = tracked.state in {"timed_out", "failed"}
    if history_commits <= 0:
        history = HistoryResult("disabled", history_commits)
    elif not scan_git_history:
        history = HistoryResult("not_repository", history_commits)
    else:
        history = scan_history(
            root,
            rules=secrets,
            salt=key,
            commit_limit=history_commits,
            path_allowed=_path_filter(excludes, include_hidden, history_excluded),
        )
    merged, repeated = _merge_secret_matches(working, history)
    crypto_result = scan_crypto(root, reviewed, rules=crypto)
    crypto_result.listing_incomplete = working.listing_incomplete
    secrets_section = _secrets_section(
        secrets, working, history, merged, repeated, include_hidden, tracked
    )
    crypto_section = _crypto_section(crypto, crypto_result, existing_findings)
    counts = secrets_section["counts"]
    secret_message = (
        f"Checked {working.files_scanned} text file(s) with secret catalogue "
        f"{secrets.catalogue.version} ({secrets.catalogue.reviewed}); {counts['total']} "
        f"candidate(s): {counts['confirmed_pattern']} confirmed pattern, {counts['heuristic']} "
        f"heuristic, {counts['live_looking']} live-looking, "
        f"{counts['named_like_secret']} named like a secret, {counts['development_default']} "
        f"development default(s), {counts['placeholder_or_test']} marked test, example or "
        "placeholder."
        + (
            f" {len(working.skipped_size)} oversized and {len(working.unreadable)} unreadable "
            "file(s) were not checked."
            if working.skipped_size or working.unreadable
            else ""
        )
        + (
            f" Time limit reached; {working.files_not_reached} file(s) not checked."
            if working.files_not_reached
            else ""
        )
        + f" {tracked.message} Origin labels each finding; it never removes one."
    )
    crypto_status: AnalyzerState = crypto_result.status
    crypto_message = (
        f"Checked {crypto_result.files_scanned} source/configuration file(s) with cryptography "
        f"catalogue {crypto.catalogue.version} ({crypto.catalogue.reviewed}); "
        f"{crypto_section['counts']['weak']} weak/deprecated and "
        f"{crypto_section['counts']['quantum_vulnerable']} quantum-vulnerable use(s)."
        if crypto_result.files_scanned
        else "No source or configuration file types covered by the cryptography catalogue "
        "were found."
    )
    if crypto_result.type_declarations_skipped:
        crypto_message += (
            f" {len(crypto_result.type_declarations_skipped)} TypeScript declaration file(s) "
            "(*.d.ts) checked for hard-coded key literals only: their algorithm and API "
            "names are type signatures, not calls."
        )
    crypto_message += f" {tracked.message}" if crypto_result.listing_incomplete else ""
    analyzers = [
        AnalyzerStatus("secret_scan", working.status, secret_message),
        AnalyzerStatus("secret_history", history.status, _history_message(history)),
        AnalyzerStatus("crypto_review", crypto_status, crypto_message),
    ]
    section = {
        "contract_version": CONTRACT_VERSION,
        "status": _worst(working.status, history.status, crypto_status),
        "reason": None,
        "secrets": secrets_section,
        "cryptography": crypto_section,
    }
    findings = [*_secret_findings(merged, secrets), *_crypto_findings(crypto_result.matches)]
    return SecretsCryptoReview(section, findings, analyzers)


__all__ = [
    "ANALYZER_NAMES",
    "CONTRACT_VERSION",
    "SecretsCryptoReview",
    "crypto_file_type",
    "review_secrets_and_crypto",
    "unavailable_review",
]
