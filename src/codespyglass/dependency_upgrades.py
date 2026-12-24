"""One upgrade action per vulnerable package version, from advisory data the scan holds.

The target is the lowest version outside every affected range matched for that package
version (``advisory_fixes.fixed_release`` over all of them). "Replace or remove" needs
positive evidence: a range the publisher left open, or a malicious-package record.
Otherwise a version that cannot be ordered is "no fixed version known". Nothing here
contacts a registry, so a target has not been checked for advisories that do not affect
the installed version.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, Literal

from codespyglass.advisory_fixes import (
    UNREADABLE,
    _contains,
    bump_kind,
    fixed_release,
    version_key,
)
from codespyglass.analyzers.lock_graph import ecosystem_key, name_key

if TYPE_CHECKING:
    from codespyglass.analyzers.osv_scanner import Vulnerability
    from codespyglass.models import AnalyzerStatus

Action = Literal["upgrade", "replace_or_remove", "remove", "unknown"]
LookupState = Literal["completed", "partial", "unavailable"]
SEVERITIES = ("critical", "high", "medium", "low", "unrated")
_ALIASES = {"moderate": "medium"}


def _severity(value: str | None) -> str:
    text = (value or "").strip().casefold()
    text = _ALIASES.get(text, text)
    return text if text in SEVERITIES else "unrated"


def _malicious(item: Vulnerability) -> bool:
    return any(value.upper().startswith("MAL-") for value in (item.advisory_id, *item.aliases))


def _relation(items: Sequence[Vulnerability]) -> bool | None:
    if any(item.direct for item in items):
        return True
    return False if all(item.direct is False for item in items) else None


def _plan(items: Sequence[Vulnerability]) -> dict[str, Any]:
    """The action, target and the evidence it rests on for one package version."""
    first = items[0]
    ids = sorted(item.advisory_id for item in items)
    if malicious := [item.advisory_id for item in items if _malicious(item)]:
        return {"action": "remove", "target_version": None, "basis_advisories": sorted(malicious)}
    if unfixed := [item.advisory_id for item in items if item.fix_status == "none"]:
        return {
            "action": "replace_or_remove",
            "target_version": None,
            "basis_advisories": sorted(unfixed),
        }
    intervals = [interval for item in items for interval in item.affected_intervals]
    target, status = fixed_release(first.ecosystem, first.version, intervals)
    if status != "fixed" and _fixes_lead_into_an_open_range(first, intervals):
        # Each advisory has a fix, but every fix lands in a matched range the publisher
        # left open, so no release clears them all (#154 review).
        return {"action": "replace_or_remove", "target_version": None, "basis_advisories": ids}
    if status == "fixed" and target and all(item.fix_status == "fixed" for item in items):
        key = version_key(first.ecosystem, target)
        return {
            "action": "upgrade",
            "target_version": target,
            "bump_kind": bump_kind(first.ecosystem, first.version, target),
            "prerelease": key is not None and key[1] < 0,
            "basis_advisories": ids,
        }
    return {
        "action": "unknown",
        "target_version": None,
        "basis_advisories": sorted(item.advisory_id for item in items if item.fix_status != "fixed")
        or ids,
        "published_fixed_versions": _candidates(items, intervals),
    }


def _fixes_lead_into_an_open_range(first: Vulnerability, intervals: Sequence[Any]) -> bool:
    """Following the fixes from the installed version reaches a range with no end.

    Mirrors ``fixed_release``, which reports such a chain as unknown rather than none.
    """
    if UNREADABLE in intervals:
        return False
    target = first.version
    for _step in range(len(intervals) + 1):
        hits = [item for item in intervals if _contains(first.ecosystem, item, target)]
        if not hits:
            return False
        if target != first.version and any(end is None for _start, end, _incl in hits):
            return True
        fixes = [end for _start, end, inclusive in hits if end is not None and not inclusive]
        if len(fixes) != len(hits):
            return False
        target = max(fixes, key=lambda value: version_key(first.ecosystem, value) or ((), 0, ()))
    return False


def _candidates(items: Sequence[Vulnerability], intervals: Sequence[Any]) -> list[str]:
    """Published fixed versions that are not known to be older or still affected.

    A fixed version from another package line can sit below the installed one or inside
    another matched range; listing it would invite an unsafe pick.
    """
    first = items[0]
    installed = version_key(first.ecosystem, first.version)
    published = {version for item in items for version in item.fixed_versions}
    kept = []
    for version in published:
        key = version_key(first.ecosystem, version)
        if installed is not None and key is not None and key <= installed:
            continue
        if any(_contains(first.ecosystem, interval, version) for interval in intervals):
            continue
        kept.append(version)
    return sorted(
        kept, key=lambda value: (version_key(first.ecosystem, value) or ((), 0, ()), value)
    )


def upgrade_rows(vulnerabilities: Sequence[Vulnerability]) -> list[dict[str, Any]]:
    """One row per ecosystem, package and installed version, most severe first."""
    groups: dict[tuple[str, str, str], list[Vulnerability]] = {}
    for item in vulnerabilities:
        system = ecosystem_key(item.ecosystem)
        key = (system, name_key(system, item.package), item.version)
        groups.setdefault(key, []).append(item)
    rows = []
    for items in groups.values():
        first = items[0]
        counts = Counter(_severity(item.severity) for item in items)
        paths = {path for item in items for path in (item.source_path, *item.other_source_paths)}
        rows.append(
            {
                "ecosystem": first.ecosystem,
                "package": first.package,
                "installed_version": first.version,
                "lockfiles": sorted(path for path in paths if path),
                "direct": _relation(items),
                "vendored": all(item.vendored for item in items),
                "advisories": len(items),
                "severity_counts": {name: counts[name] for name in SEVERITIES if counts[name]},
                **_plan(items),
            }
        )
    rows.sort(
        key=lambda row: (
            row["vendored"],
            next(i for i, name in enumerate(SEVERITIES) if row["severity_counts"].get(name)),
            -row["advisories"],
            row["package"].casefold(),
            row["ecosystem"],
            row["installed_version"],
        )
    )
    return rows


def lookup_state(analyzers: Sequence[AnalyzerStatus]) -> LookupState:
    """Whether the advisory lookup ran fully, in part, or not at all."""
    status = next((item.status for item in analyzers if item.name == "vulnerability_lookup"), None)
    if status in {"completed", "partial"}:
        return "completed" if status == "completed" else "partial"
    return "unavailable"
