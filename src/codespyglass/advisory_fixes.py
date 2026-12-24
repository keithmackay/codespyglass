"""Whether an advisory has a fixed release, how far away it is, and what can be applied now.

The fixed version comes from the affected range that contains the installed version, for
that package only. ``fixed_versions`` on a record mixes every package and release line an
advisory covers, so it cannot name a target. A version this module cannot order is
reported as "not identified", never guessed. Nothing here contacts a registry.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from functools import lru_cache
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any, Literal

from codespyglass.analyzers.lock_graph import ecosystem_key, name_key
from codespyglass.file_classification import code_origin

if TYPE_CHECKING:
    from codespyglass.analyzers.osv_scanner import Vulnerability

FixStatus = Literal["fixed", "none", "unknown"]
BumpKind = Literal["patch", "minor", "major"]
VersionKey = tuple[tuple[int, ...], int, tuple[tuple[int, int, str], ...]]
# (introduced, end, end is itself affected); no introduced means every earlier version
# and no end means every later one.
Interval = tuple[str | None, str | None, bool]
# Added to a package's intervals when one of its ranges could not be read, or is bounded
# in a way this module does not model (a ``limit`` event, or GitHub's
# ``last_known_affected_version_range``). Any answer then is "not identified".
UNREADABLE: Interval = ("", "", False)

_SEMVER = {"npm", "crates.io", "go", "nuget", "composer", "hex", "pub"}
_SUPPORTED = _SEMVER | {"pypi", "rubygems", "maven"}
_VERSION = re.compile(r"[vV]?([0-9]+(?:\.[0-9]+){0,9})(.*)", re.DOTALL)
_SEMVER_PRE = re.compile(r"-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)")
_LABEL = re.compile(r"[._-]?([a-z]+)[._-]?([0-9]*)")
# Release-stage words for ecosystems that do not use semantic versioning, earliest first.
_STAGES = {
    "dev": 0,
    "a": 1,
    "alpha": 1,
    "b": 2,
    "beta": 2,
    "m": 3,
    "milestone": 3,
    "pre": 4,
    "preview": 4,
    "c": 4,
    "cr": 4,
    "rc": 4,
    "snapshot": 5,
}
_FINAL = {"final", "ga", "release", "jre", "android"}
_MANIFESTS = {
    "package-lock.json": "package.json",
    "npm-shrinkwrap.json": "package.json",
    "pnpm-lock.yaml": "package.json",
    "yarn.lock": "package.json",
    "cargo.lock": "Cargo.toml",
    "uv.lock": "pyproject.toml",
    "poetry.lock": "pyproject.toml",
    "composer.lock": "composer.json",
    "gemfile.lock": "Gemfile",
    "pipfile.lock": "Pipfile",
    "pubspec.lock": "pubspec.yaml",
    "gradle.lockfile": "build.gradle",
}


@lru_cache(maxsize=20_000)
def version_key(ecosystem: str, version: str) -> VersionKey | None:
    """An ordering key within one ecosystem, or None when the version is not understood."""
    system = ecosystem_key(ecosystem)
    match = _VERSION.fullmatch(version.strip()) if len(version) <= 128 else None
    if system not in _SUPPORTED or match is None:
        return None
    numbers = [int(part) for part in match[1].split(".")]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    release = tuple(numbers)
    rest = match[2].split("+", 1)[0]
    if not rest:
        return release, 0, ()
    if system == "composer" and (patch := re.fullmatch(r"-p([0-9]{1,9})", rest)):
        return release, 1, ((int(patch[1]), 0, ""),)  # Composer patch release, after the base
    if system in _SEMVER:
        pre = _SEMVER_PRE.fullmatch(rest)
        if pre is None:
            return None
        # Numeric identifiers sort by value and before words, as semver defines.
        parts = pre[1].split(".")
        return (
            release,
            -1,
            tuple((0, int(p), "") if re.fullmatch("[0-9]+", p) else (1, 0, p) for p in parts),
        )
    label = _LABEL.fullmatch(rest.lower())
    if label is None:
        return None
    word, number = label[1], int(label[2] or 0)
    if system == "maven" and word in _FINAL:
        return release, 0, ()
    if system == "pypi" and word == "post":
        return release, 1, ((number, 0, ""),)
    if word in _STAGES:
        return release, -1, ((_STAGES[word], number, ""),)
    return None


def bump_kind(ecosystem: str, installed: str, target: str) -> BumpKind | None:
    """Which of the first three version numbers changes first; None unless it is an upgrade."""
    old, new = version_key(ecosystem, installed), version_key(ecosystem, target)
    if old is None or new is None or new <= old:
        return None
    before, after = (*old[0], 0, 0)[:3], (*new[0], 0, 0)[:3]
    if before[0] != after[0]:
        return "major"
    return "minor" if before[1] != after[1] else "patch"


def _range_intervals(ecosystem: str, events: object) -> list[Interval] | None:
    """One OSV range as intervals, or None when an event cannot be ordered."""
    if not isinstance(events, list):
        return None
    ordered: list[tuple[int, VersionKey, int, str, str | None]] = []
    for event in events:
        if isinstance(event, dict) and "limit" in event:
            return None
        for rank, name in enumerate(("fixed", "introduced", "last_affected")):
            value = event.get(name) if isinstance(event, dict) else None
            if value is None:
                continue
            if name == "introduced" and value == "0":
                ordered.append((0, ((0,), 0, ()), rank, name, None))
                continue
            key = version_key(ecosystem, value) if isinstance(value, str) else None
            if key is None:
                return None
            ordered.append((1, key, rank, name, value))
    intervals: list[Interval] = []
    start: str | None = None
    is_open = False
    for _first, _key, _rank, name, value in sorted(ordered, key=lambda item: item[:3]):
        if name == "introduced":
            if not is_open:
                start, is_open = value, True
        elif is_open:
            intervals.append((start, value, name == "last_affected"))
            is_open = False
    if is_open:
        intervals.append((start, None, False))
    return intervals


def affected_intervals(
    advisory: Mapping[str, Any], ecosystem: str, package: str
) -> tuple[Interval, ...]:
    """The version ranges an OSV record gives for this package; others are left out."""
    system = ecosystem_key(ecosystem)
    found: list[Interval] = []
    affected = advisory.get("affected")
    for entry in affected if isinstance(affected, list) else []:
        subject = entry.get("package") if isinstance(entry, dict) else None
        if not isinstance(subject, dict):
            continue
        if ecosystem_key(str(subject.get("ecosystem"))) != system or name_key(
            system, str(subject.get("name"))
        ) != name_key(system, package):
            continue
        extra = entry.get("database_specific")
        if isinstance(extra, dict) and extra.get("last_known_affected_version_range"):
            found.append(UNREADABLE)
        ranges = entry.get("ranges")
        for item in ranges if isinstance(ranges, list) else []:
            if isinstance(item, dict) and item.get("type") in {"SEMVER", "ECOSYSTEM"}:
                read = _range_intervals(system, item.get("events"))
                found.extend(read if read is not None else [UNREADABLE])
    return tuple(dict.fromkeys(found))


def _contains(ecosystem: str, interval: Interval, version: str) -> bool:
    if interval == UNREADABLE:
        return False  # it bounds nothing; callers give up on the whole package instead
    key = version_key(ecosystem, version)
    start, end, inclusive = interval
    low = version_key(ecosystem, start) if start is not None else None
    high = version_key(ecosystem, end) if end is not None else None
    if key is None or (low is not None and key < low):
        return False
    return high is None or key < high or (inclusive and key == high)


def fixed_release(
    ecosystem: str, version: str, intervals: Sequence[Interval]
) -> tuple[str | None, FixStatus]:
    """The first release at or above ``version`` outside every interval.

    ``none`` needs positive evidence: the version is in a range the publisher left open.
    A range that only names the last affected version has a later release, but not which.
    """
    if UNREADABLE in intervals:
        return None, "unknown"
    target = version
    for _step in range(len(intervals) + 1):
        hits = [item for item in intervals if _contains(ecosystem, item, target)]
        if not hits:
            return (None, "unknown") if target == version else (target, "fixed")
        if target == version and all(end is None for _start, end, _inclusive in hits):
            return None, "none"
        fixes = [end for _start, end, inclusive in hits if end is not None and not inclusive]
        if len(fixes) != len(hits):
            return None, "unknown"
        target = max(fixes, key=lambda value: version_key(ecosystem, value) or ((), 0, ()))
    return None, "unknown"


def lacks_fix(records: Iterable[Vulnerability]) -> bool:
    """No record of one vulnerability names a fixed release.

    Malicious packages never get a fixed release and must be removed, so they are not
    treated as unfixable.
    """
    items = list(records)
    malicious = any(
        value.upper().startswith("MAL-")
        for item in items
        for value in (item.advisory_id, *item.aliases)
    )
    return bool(items) and not malicious and all(item.fix_status == "none" for item in items)


# Direct use and the ready-to-apply list ----------------------------------------------


def _entries(usage: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    if usage.get("status") != "completed":
        return {}
    return {str(entry["key"]): entry for entry in usage.get("packages") or []}


def _entry(entries: Mapping[str, Mapping[str, Any]], item: Vulnerability) -> Mapping[str, Any]:
    from codespyglass.insights.dependency_usage import usage_key

    return entries.get(usage_key(item.ecosystem, item.package, item.version)) or {}


def _import_use(usage: Mapping[str, Any], entry: Mapping[str, Any]) -> str | None:
    """Where project code imports the package; None when imports were not read for it."""
    imports = entry.get("imports")
    if not isinstance(imports, Mapping):
        return None
    if imports.get("production"):
        return "production"
    if imports.get("total"):
        return "test_or_tooling"
    coverage = (usage.get("coverage") or {}).get("by_ecosystem") or {}
    seen = (coverage.get(entry.get("ecosystem")) or {}).get("imports_seen")
    return "not_found" if seen else None


def with_usage(
    vulnerabilities: Sequence[Vulnerability], usage: Mapping[str, Any]
) -> list[Vulnerability]:
    """Record on each match whether it is a direct dependency and where it is imported."""
    entries = _entries(usage)
    result = []
    for item in vulnerabilities:
        entry = _entry(entries, item)
        # Direct only where this match's own lockfile declares it; elsewhere it may not be.
        places = {str(place.get("lockfile")) for place in entry.get("direct_in") or []}
        relation = str(entry.get("relation"))
        direct = True if item.source_path in places else False if relation == "transitive" else None
        result.append(replace(item, direct=direct, first_party_import=_import_use(usage, entry)))
    return result


def _manifest(lockfile: str, folder: str, inventory: set[str]) -> str:
    """The file a person edits, when the project has it; otherwise the lockfile."""
    name = _MANIFESTS.get(PurePosixPath(lockfile).name.lower())
    path = (PurePosixPath(folder) / name).as_posix() if name else lockfile
    return path if path in inventory else lockfile


def _small_step(ecosystem: str, installed: str, target: str | None) -> BumpKind | None:
    """The bump when it is a patch or minor step to a finished release."""
    if target is None:
        return None
    key = version_key(ecosystem, target)
    kind = bump_kind(ecosystem, installed, target)
    if key is None or key[1] < 0 or kind not in {"patch", "minor"}:
        return None
    # Below 1.0 a minor step (and below 0.1 a patch step) may break, as caret ranges assume.
    old = (*(version_key(ecosystem, installed) or ((0,), 0, ()))[0], 0, 0)
    if old[0] == 0 and (kind == "minor" or old[1] == 0):
        return None
    return kind


def _closing_target(items: Sequence[Vulnerability]) -> tuple[str, list[Vulnerability]] | None:
    """One small bump that closes the most of these matches, all of one package version."""
    system, installed = items[0].ecosystem, items[0].version
    left = sorted(
        (item for item in items if _small_step(system, installed, item.fixed_version)),
        key=lambda item: version_key(system, item.fixed_version or "") or ((), 0, ()),
    )
    while left:
        # The highest single fix can still be inside another advisory's range.
        intervals = [interval for item in left for interval in item.affected_intervals]
        highest = left[-1].fixed_version or ""
        moved, status = fixed_release(system, highest, intervals)
        inside = any(_contains(system, interval, highest) for interval in intervals)
        target = moved if inside and status == "fixed" else None if inside else highest
        if target is not None and _small_step(system, installed, target):
            return target, left
        left.pop()
    return None


def ready_to_apply(
    vulnerabilities: Sequence[Vulnerability],
    usage: Mapping[str, Any],
    inventory: Iterable[str],
) -> dict[str, Any] | None:
    """Advisories a patch or minor bump of a direct dependency closes, by manifest."""
    entries = _entries(usage)
    if not entries:
        return None
    paths = set(inventory)
    packages: dict[str, list[Vulnerability]] = defaultdict(list)
    for item in vulnerabilities:
        if key := _entry(entries, item).get("key"):
            packages[str(key)].append(item)
    rows: list[dict[str, Any]] = []
    elsewhere = {"transitive": 0, "unknown": 0}
    for key, items in packages.items():
        entry = entries[key]
        choice = _closing_target(items)
        if choice is None:
            continue
        target, closed = choice
        relation = str(entry.get("relation"))
        if relation != "direct":
            elsewhere["transitive" if relation == "transitive" else "unknown"] += len(closed)
            continue
        first = items[0]
        for place in entry.get("direct_in") or []:
            lockfile = str(place["lockfile"])
            if code_origin(lockfile)[0] == "vendored":
                continue  # the upstream copy is updated, not this manifest
            rows.append(
                {
                    "manifest": _manifest(lockfile, str(place["folder"]), paths),
                    "lockfile": lockfile,
                    "ecosystem": first.ecosystem,
                    "package": first.package,
                    "installed_version": first.version,
                    "target_version": target,
                    "bump_kind": bump_kind(first.ecosystem, first.version, target),
                    "closes": sorted(item.advisory_id for item in closed),
                    "still_open": len(items) - len(closed),
                    "first_party_import": _import_use(usage, entry),
                }
            )
    rows.sort(
        key=lambda row: (row["manifest"], row["package"].casefold(), row["installed_version"])
    )
    return {
        "updates": rows,
        "advisories_closed": len(
            {
                (r["ecosystem"], r["package"], r["installed_version"], i)
                for r in rows
                for i in r["closes"]
            }
        ),
        "small_fixes_not_listed": elsewhere,
    }
