"""Optional OSV-Scanner subprocess adapter and JSON result normalizer."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

from codespyglass.advisories import AdvisoryOverview, advisory_url, cve_ids, cve_overviews
from codespyglass.advisory_aliases import rate_from_aliases
from codespyglass.advisory_severity import advisory_severity
from codespyglass.analyzers.dependencies import (
    NON_PRODUCTION_ORIGINS,
    NON_PRODUCTION_REASONS,
    Dependency,
    manifest_origin,
)
from codespyglass.file_classification import code_origin

Mode = Literal["offline", "online"]
ScanStatus = Literal["completed", "partial", "skipped"]


@dataclass(frozen=True)
class Vulnerability:
    advisory_id: str
    aliases: list[str]
    package: str
    ecosystem: str
    version: str
    fixed_versions: list[str]
    affected_ranges: list[str]
    source_path: str | None
    summary: str | None
    severity: str | None
    modified: str | None = None
    source: str = "OSV.dev via OSV-Scanner"
    # "vendored" when the source lockfile is in a vendored folder (--vendored or conventional);
    # "fixture" or "archived" when it is in a test-fixture or archived folder (path heuristic).
    origin: str = "first_party"
    # The release that ends the affected range holding ``version``; see advisory_fixes.
    fixed_version: str | None = None
    fix_status: str = "unknown"  # fixed, none or unknown
    bump_kind: str | None = None
    # From lockfile edges and source imports after the scan; None when not determined.
    direct: bool | None = None
    first_party_import: str | None = None
    # Structured ranges for this package, kept out of results.json (see affected_ranges).
    affected_intervals: tuple[tuple[str | None, str | None, bool], ...] = ()
    cvss_score: float | None = None
    cvss_vector: str | None = None
    severity_source: str | None = None
    # Other lockfiles with this same match; the match itself is counted once.
    other_source_paths: list[str] = field(default_factory=list)
    # The shared classifier's label for the source lockfile: team, vendored, generated
    # or unknown, with its reason. Metadata only; it never removes a match.
    code_origin: str = "unknown"
    code_origin_reason: str | None = None
    # The alias record the severity came from when this advisory carries none itself.
    severity_advisory_id: str | None = None

    @property
    def vendored(self) -> bool:
        return self.origin == "vendored"

    @property
    def non_production(self) -> bool:
        """In a test-fixture or archived lockfile: listed, but not graded (path heuristic)."""
        return self.origin in NON_PRODUCTION_ORIGINS

    @property
    def origin_reason(self) -> str | None:
        return NON_PRODUCTION_REASONS.get(self.origin)

    @property
    def cve_ids(self) -> list[str]:
        return cve_ids(self.advisory_id, self.aliases)

    @property
    def cve_overviews(self) -> list[AdvisoryOverview]:
        return cve_overviews(self.advisory_id, self.aliases)

    @property
    def advisory_url(self) -> str | None:
        return advisory_url(self.advisory_id)

    def to_dict(self) -> dict[str, Any]:
        fields = asdict(self)
        del fields["affected_intervals"]
        return fields | {
            "cve_ids": self.cve_ids,
            "cve_overviews": [asdict(item) for item in self.cve_overviews],
            "cve_status": "available" if self.cve_ids else "not_supplied",
            "advisory_url": self.advisory_url,
            "origin_reason": self.origin_reason,
            "counts_in_grade": not self.non_production,
        }


VulnerabilityKey = tuple[str, str, str, str]


def vulnerability_key(item: Vulnerability) -> VulnerabilityKey:
    """The identity normalized matches are unique by."""
    return item.ecosystem, item.package, item.version, item.advisory_id


@dataclass(frozen=True)
class OsvScanResult:
    status: ScanStatus
    mode: Mode
    scanner_version: str | None = None
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    message: str | None = None
    licenses: list[PackageLicense] = field(default_factory=list)
    license_message: str | None = None
    license_status: ScanStatus | None = None
    executable_source: str | None = None
    out_of_scope_vulnerabilities: int = 0
    out_of_scope_licenses: int = 0
    license_missing: list[MissingLicenseResponse] = field(default_factory=list)
    # Every in-scope lockfile holding each match; the record itself keeps one source path.
    vulnerability_paths: dict[VulnerabilityKey, tuple[str, ...]] = field(default_factory=dict)


MissingCategory = Literal["not found in registry", "identity mismatch", "no response"]


@dataclass(frozen=True)
class MissingLicenseResponse:
    """A queried exact package version whose license metadata was not recorded.

    ``not found in registry``: deps.dev echoed the request without a version.
    ``identity mismatch``: it returned a different package/version
    (``returned_version`` holds what it returned). ``no response``: the request
    was not answered.
    """

    ecosystem: str
    package: str
    version: str
    category: MissingCategory
    source_path: str | None = None
    returned_version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


MAX_NAMED_MISSING = 5


def _missing_summary(missing: Sequence[MissingLicenseResponse]) -> str:
    """Name up to ``MAX_NAMED_MISSING`` missing responses for the status message."""
    if not missing:
        return ""
    named = "; ".join(
        f"{item.ecosystem} {item.package} {item.version} ({item.category})"
        for item in missing[:MAX_NAMED_MISSING]
    )
    more = len(missing) - MAX_NAMED_MISSING
    suffix = f"; and {more:,} more" if more > 0 else ""
    return f" Missing: {named}{suffix}. The full list is in package_license_missing."


@dataclass(frozen=True)
class PackageLicense:
    package: str
    ecosystem: str
    version: str
    licenses: list[str]
    violations: list[str]
    source_path: str | None
    source: str = "deps.dev via OSV-Scanner"
    confidence: str = "registry metadata"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_DEPS_DEV_SYSTEMS = {
    "cargo": "CARGO",
    "crates.io": "CARGO",
    "go": "GO",
    "gomod": "GO",
    "maven": "MAVEN",
    "npm": "NPM",
    "nuget": "NUGET",
    "pypi": "PYPI",
    "rubygems": "RUBYGEMS",
}
_EXACT_VERSION = re.compile(r"(?:v)?\d+(?:\.\d+){0,3}(?:[-+][0-9A-Za-z.-]+)?\Z")
_NUGET_VERSION = re.compile(
    r"(?P<release>[0-9]+(?:\.[0-9]+){0,3})"
    r"(?P<prerelease>-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z"
)


# Modelled on the PEP 440 canonical version pattern (the one ``packaging`` uses),
# matched case-insensitively after surrounding whitespace is stripped.
_PEP440_VERSION = re.compile(
    r"""
    v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?:[-_.]?(?P<pre_l>alpha|beta|preview|pre|a|b|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?:
        -(?P<post_n1>[0-9]+)
        |[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?
    )?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    """,
    re.VERBOSE | re.IGNORECASE,
)
_PEP440_PRE_LABELS = {"alpha": "a", "a": "a", "beta": "b", "b": "b"}


def _pypi_version(version: str) -> str:
    """Return the PEP 440 normal form, release zero-padded to three components.

    deps.dev reports PyPI versions that way (``3.18`` as ``3.18.0``, ``0.66b2`` as
    ``0.66.0b2``). Padding never removes components, so ``1.2.3`` and ``1.2.3.0``
    stay distinct. A version that is not PEP 440 is compared verbatim.
    """
    parsed = _PEP440_VERSION.fullmatch(version.strip())
    if parsed is None:
        return version
    release = [str(int(part)) for part in parsed["release"].split(".")]
    release.extend(["0"] * (3 - len(release)))
    normal = ".".join(release)
    epoch = int(parsed["epoch"] or 0)
    if epoch:
        normal = f"{epoch}!{normal}"
    if parsed["pre_l"]:
        label = _PEP440_PRE_LABELS.get(parsed["pre_l"].lower(), "rc")
        normal += f"{label}{int(parsed['pre_n'] or 0)}"
    if parsed["post_n1"] is not None or parsed["post_l"]:
        normal += f".post{int(parsed['post_n1'] or parsed['post_n2'] or 0)}"
    if parsed["dev_l"]:
        normal += f".dev{int(parsed['dev_n'] or 0)}"
    if parsed["local"]:
        normal += "+" + re.sub(r"[-_]", ".", parsed["local"].lower())
    return normal


DEFAULT_LOOKUP_TIMEOUT_SECONDS = 600
"""Default limit for each OSV-Scanner run (advisory and license) and each deps.dev HTTP request."""

MAX_LOOKUP_TIMEOUT_SECONDS = 86_400
"""Upper bound accepted for ``--lookup-timeout`` (one day)."""


def _deps_dev_identity(system: str, name: str, version: str) -> tuple[str, str, str]:
    """Apply only documented ecosystem aliases before verifying exact identity.

    deps.dev lowercases NuGet names and PEP 503-normalizes PyPI names. PyPI
    versions use the PEP 440 normal form with the release zero-padded to three
    components. NuGet versions omit build metadata/zero revisions and compare
    prereleases without case. Other ecosystem names and versions must still
    match verbatim.
    """
    if system == "PYPI":
        name = re.sub(r"[-_.]+", "-", name).lower()
        version = _pypi_version(version)
    elif system == "NUGET":
        name = name.lower()
        parsed = _NUGET_VERSION.fullmatch(version)
        if parsed is not None:
            release = [part.lstrip("0") or "0" for part in parsed["release"].split(".")]
            release.extend(["0"] * (3 - len(release)))
            if len(release) == 4 and release[-1] == "0":
                release.pop()
            version = ".".join(release) + (parsed["prerelease"] or "").lower()
    return system, name, version


def _deps_dev_http_batch_fallback(
    dependencies: Sequence[Dependency],
    *,
    timeout_seconds: int = DEFAULT_LOOKUP_TIMEOUT_SECONDS,
) -> tuple[list[PackageLicense], ScanStatus, str, list[MissingLicenseResponse]]:
    """Use deps.dev's HTTP batch API if OSV-Scanner's gRPC license lookup fails.

    Returns the license records, the lookup status, a status message naming up to
    ``MAX_NAMED_MISSING`` missing responses, and the full missing list.
    """
    curl = shutil.which("curl")
    if curl is None:
        return (
            [],
            "partial",
            "deps.dev gRPC license lookup failed and the HTTP fallback requires curl, which was not found.",
            [],
        )

    candidates: dict[tuple[str, str, str], Dependency] = {}
    unresolved_count = 0
    for dependency in dependencies:
        system = _DEPS_DEV_SYSTEMS.get(dependency.ecosystem.casefold())
        if system is None or dependency.version_kind == "non_registry":
            unresolved_count += 1
            continue
        lookup_version = dependency.version
        if (
            system == "PYPI"
            and dependency.version_kind == "declared"
            and lookup_version.startswith("==")
        ):
            # An exact requirements pin identifies one registry version. Keep the
            # original declaration in evidence; only the lookup drops its operator.
            # Wildcards, ranges, URLs and arbitrary === equality still fail below.
            # A trailing requirements line continuation is not part of the version.
            lookup_version = lookup_version[2:].strip().removesuffix("\\").strip()
        exact = (
            _PEP440_VERSION.fullmatch(lookup_version) is not None and "+" not in lookup_version
            if system == "PYPI"
            else _EXACT_VERSION.fullmatch(lookup_version) is not None
        )
        if dependency.version_kind != "resolved" and not exact:
            unresolved_count += 1
            continue
        key = _deps_dev_identity(system, dependency.name, lookup_version)
        candidates.setdefault(key, dependency)

    if not candidates:
        return (
            [],
            "partial",
            "deps.dev gRPC license lookup failed and no exact supported dependency versions were available for HTTP fallback.",
            [],
        )

    request_items = [
        {"versionKey": {"system": system, "name": name, "version": version}}
        for system, name, version in candidates
    ]
    records: dict[tuple[str, str, str], PackageLicense] = {}
    # Why a request did not produce a record; absent means it was never answered.
    failures: dict[tuple[str, str, str], tuple[MissingCategory, str | None]] = {}
    api_error: str | None = None
    request_chunks = [
        request_items[index : index + 5000] for index in range(0, len(request_items), 5000)
    ]
    for request_chunk in request_chunks:
        page_token: str | None = None
        seen_tokens: set[str] = set()
        for _ in range(100):
            request_body: dict[str, Any] = {"requests": request_chunk}
            if page_token:
                request_body["pageToken"] = page_token
            command = [
                curl,
                "--silent",
                "--show-error",
                "--fail-with-body",
                "--retry",
                "2",
                "--retry-all-errors",
                "--max-time",
                str(timeout_seconds),
                "-w",
                "\\n%{http_code}",
                "-H",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
                "https://api.deps.dev/v3alpha/versionbatch",
            ]
            try:
                result = subprocess.run(
                    command,
                    input=json.dumps(request_body),
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds * 2,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                api_error = "deps.dev HTTP batch fallback could not complete its request."
                break
            raw, _, status_code = result.stdout.rpartition("\n")
            if result.returncode != 0 or status_code != "200":
                api_error = (
                    f"deps.dev HTTP batch fallback returned HTTP {status_code or 'unknown'}."
                )
                break
            try:
                response = json.loads(raw)
            except json.JSONDecodeError:
                api_error = "deps.dev HTTP batch fallback returned unusable JSON."
                break
            if not isinstance(response, dict):
                api_error = "deps.dev HTTP batch fallback returned an unexpected response shape."
                break
            for entry in response.get("responses", []):
                if not isinstance(entry, dict):
                    continue
                request_info = entry.get("request")
                if not isinstance(request_info, dict):
                    continue
                request_key = request_info.get("versionKey", {})
                if not isinstance(request_key, dict):
                    continue
                system = request_key.get("system")
                package_name = request_key.get("name")
                package_version = request_key.get("version")
                if not all(
                    isinstance(value, str) for value in (system, package_name, package_version)
                ):
                    continue
                response_key = _deps_dev_identity(
                    str(system), str(package_name), str(package_version)
                )
                matched_dependency = candidates.get(response_key)
                if matched_dependency is None:
                    continue
                version_info = entry.get("version", {})
                if not isinstance(version_info, dict) or not isinstance(
                    version_info.get("versionKey"), dict
                ):
                    failures.setdefault(response_key, ("not found in registry", None))
                    continue
                returned_key = version_info["versionKey"]
                returned_values = tuple(
                    returned_key.get(field) for field in ("system", "name", "version")
                )
                if not all(isinstance(value, str) for value in returned_values) or (
                    _deps_dev_identity(*(str(value) for value in returned_values)) != response_key
                ):
                    # Never attribute a different package/version's license to the
                    # dependency echoed by the batch request.
                    returned = returned_key.get("version")
                    failures[response_key] = (
                        "identity mismatch",
                        returned if isinstance(returned, str) else None,
                    )
                    continue
                values = version_info.get("licenses", [])
                licenses = sorted(
                    {value for value in values if isinstance(value, str)}
                    if isinstance(values, list)
                    else set()
                )
                records[response_key] = PackageLicense(
                    package=matched_dependency.name,
                    ecosystem=matched_dependency.ecosystem,
                    version=matched_dependency.version,
                    licenses=licenses,
                    violations=[],
                    source_path=matched_dependency.source_path,
                    source="deps.dev v3alpha HTTP batch via CodeSpyglass",
                    confidence=(
                        "registry metadata" if licenses else "no license identifier returned"
                    ),
                )
            next_token = response.get("nextPageToken")
            if not isinstance(next_token, str) or not next_token:
                page_token = None
                break
            if next_token in seen_tokens:
                api_error = "deps.dev HTTP batch fallback repeated a pagination token."
                break
            seen_tokens.add(next_token)
            page_token = next_token
        else:
            api_error = "deps.dev HTTP batch fallback exceeded its pagination limit."
        if api_error:
            break

    missing: list[MissingLicenseResponse] = []
    for key, dependency in candidates.items():
        if key in records:
            continue
        category, returned_version = failures.get(key, ("no response", None))
        missing.append(
            MissingLicenseResponse(
                ecosystem=dependency.ecosystem,
                package=dependency.name,
                version=dependency.version,
                category=category,
                source_path=dependency.source_path,
                returned_version=returned_version,
            )
        )
    missing.sort(
        key=lambda item: (item.ecosystem.casefold(), item.package.casefold(), item.version)
    )
    missing_count = len(missing)
    identifiers_count = sum(bool(record.licenses) for record in records.values())
    no_identifier_count = len(records) - identifiers_count
    status: ScanStatus = (
        "completed"
        if not api_error and not unresolved_count and not missing_count and not no_identifier_count
        else "partial"
    )
    source_note = (
        f"Used deps.dev v3alpha HTTP batch fallback after OSV-Scanner's gRPC lookup; "
        f"{identifiers_count:,}/{len(candidates):,} exact package versions returned license identifiers, "
        f"{no_identifier_count:,} returned no identifier, {unresolved_count:,} dependency record(s) "
        "had no exact supported version, and "
        f"{missing_count:,} exact version response(s) were missing."
    )
    source_note += _missing_summary(missing)
    if api_error:
        source_note += f" {api_error}"
    if no_identifier_count:
        source_note += (
            f" Confirm the license for {no_identifier_count:,} package version(s) listed with "
            "empty license identifiers; the registry supplied no identifier, so their "
            "license remains unknown."
        )
    return (
        sorted(
            records.values(),
            key=lambda item: (item.ecosystem.casefold(), item.package.casefold(), item.version),
        ),
        status,
        source_note,
        missing,
    )


def _relative_source(source_path: Any, root: Path) -> str | None:
    if not isinstance(source_path, str) or not source_path:
        return None
    path = Path(source_path)
    try:
        if path.is_absolute():
            return path.resolve().relative_to(root.resolve()).as_posix()
        return (root / path).resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        # Do not leak an absolute path outside the scan root into the report.
        return path.name


def _fixed_versions(vulnerability: dict[str, Any]) -> list[str]:
    fixed: set[str] = set()
    for affected in vulnerability.get("affected", []):
        if not isinstance(affected, dict):
            continue
        for version_range in affected.get("ranges", []):
            if not isinstance(version_range, dict):
                continue
            for event in version_range.get("events", []):
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    fixed.add(event["fixed"])
    return sorted(fixed)


def _affected_ranges(vulnerability: dict[str, Any]) -> list[str]:
    """Preserve OSV range type and events without interpreting version semantics."""
    ranges: set[str] = set()
    for affected in vulnerability.get("affected", []):
        if not isinstance(affected, dict):
            continue
        for version_range in affected.get("ranges", []):
            if not isinstance(version_range, dict):
                continue
            range_type = version_range.get("type")
            events = version_range.get("events", [])
            if not isinstance(range_type, str) or not isinstance(events, list):
                continue
            event_descriptions: list[str] = []
            for event in events:
                if not isinstance(event, dict):
                    continue
                parts = [
                    f"{key}={event[key]}"
                    for key in ("introduced", "fixed", "last_affected", "limit")
                    if isinstance(event.get(key), str)
                ]
                if parts:
                    event_descriptions.append(", ".join(parts))
            if event_descriptions:
                ranges.add(f"{range_type}: " + "; ".join(event_descriptions))
    return sorted(ranges)


# Which duplicate of one match is kept: the team's own lockfile first.
_ORIGIN_RANK = {"team": 0, "unknown": 1, "generated": 2, "vendored": 3}


def _record_rank(record: Vulnerability) -> tuple[bool, int]:
    return record.non_production, _ORIGIN_RANK.get(record.code_origin, 9)


def normalize_osv_results(payload: dict[str, Any], root: Path) -> list[Vulnerability]:
    """Extract stable, report-ready vulnerability records from OSV-Scanner JSON."""
    from codespyglass.advisory_fixes import affected_intervals, bump_kind, fixed_release

    normalized: dict[tuple[str, str, str, str], Vulnerability] = {}
    sources: dict[tuple[str, str, str, str], set[str]] = defaultdict(set)
    for result in payload.get("results", []):
        if not isinstance(result, dict):
            continue
        source_info = result.get("source") or {}
        source_path = _relative_source(source_info.get("path"), root)
        lock_origin, lock_reason = code_origin(source_path)
        dependency_origin = manifest_origin(source_path)
        for package_group in result.get("packages", []):
            if not isinstance(package_group, dict):
                continue
            package = package_group.get("package") or {}
            name = package.get("name")
            ecosystem = package.get("ecosystem")
            version = package.get("version")
            if not (
                isinstance(name, str) and isinstance(ecosystem, str) and isinstance(version, str)
            ):
                continue
            for vulnerability in package_group.get("vulnerabilities", []):
                if not isinstance(vulnerability, dict) or not isinstance(
                    vulnerability.get("id"), str
                ):
                    continue
                advisory_id = vulnerability["id"]
                aliases = sorted(
                    alias for alias in vulnerability.get("aliases", []) if isinstance(alias, str)
                )
                resolved = advisory_severity(vulnerability, package_group.get("groups"))
                intervals = affected_intervals(vulnerability, ecosystem, name)
                fixed_version, fix_status = fixed_release(ecosystem, version, intervals)
                record = Vulnerability(
                    advisory_id=advisory_id,
                    aliases=aliases,
                    package=name,
                    ecosystem=ecosystem,
                    version=version,
                    fixed_versions=_fixed_versions(vulnerability),
                    affected_ranges=_affected_ranges(vulnerability),
                    source_path=source_path,
                    summary=vulnerability.get("summary")
                    if isinstance(vulnerability.get("summary"), str)
                    else None,
                    severity=resolved.level,
                    modified=(
                        vulnerability.get("modified")
                        if isinstance(vulnerability.get("modified"), str)
                        else None
                    ),
                    origin=dependency_origin,
                    cvss_score=resolved.cvss_score,
                    cvss_vector=resolved.cvss_vector,
                    severity_source=resolved.source,
                    fixed_version=fixed_version,
                    fix_status=fix_status,
                    bump_kind=bump_kind(ecosystem, version, fixed_version or ""),
                    affected_intervals=intervals,
                    code_origin=lock_origin,
                    code_origin_reason=lock_reason,
                )
                key = (ecosystem, name, version, advisory_id)
                if source_path:
                    sources[key].add(source_path)
                previous = normalized.get(key)
                if previous is not None and _record_rank(previous) <= _record_rank(record):
                    # A match in a team lockfile is the one the team must act on; a
                    # vendored, generated, fixture or archived duplicate must not relabel it.
                    continue
                normalized[key] = record
    return sorted(
        (
            replace(record, other_source_paths=sorted(sources[key] - {record.source_path or ""}))
            for key, record in normalized.items()
        ),
        key=lambda item: (
            item.ecosystem.casefold(),
            item.package.casefold(),
            item.version,
            item.advisory_id,
        ),
    )


def vulnerability_paths(
    payload: dict[str, Any], root: Path
) -> dict[VulnerabilityKey, tuple[str, ...]]:
    """Every lockfile each match was reported in, by the key of its normalized record."""
    found: dict[VulnerabilityKey, set[str]] = {}
    for result in payload.get("results", []):
        for item in normalize_osv_results({"results": [result]}, root):
            if item.source_path is not None:
                found.setdefault(vulnerability_key(item), set()).add(item.source_path)
    return {key: tuple(sorted(paths)) for key, paths in found.items()}


def normalize_osv_licenses(payload: dict[str, Any], root: Path) -> list[PackageLicense]:
    """Extract package license metadata returned by OSV-Scanner's optional license feature."""
    normalized: dict[tuple[str, str, str], PackageLicense] = {}

    def license_values(value: Any) -> list[str]:
        if not isinstance(value, list):
            return []
        values = {
            item if isinstance(item, str) else item.get("license") or item.get("id")
            for item in value
            if isinstance(item, str)
            or (isinstance(item, dict) and isinstance(item.get("license") or item.get("id"), str))
        }
        return sorted(item for item in values if isinstance(item, str))

    for result in payload.get("results", []):
        if not isinstance(result, dict):
            continue
        source_info = result.get("source") or {}
        source_path = _relative_source(source_info.get("path"), root)
        for package_group in result.get("packages", []):
            if not isinstance(package_group, dict):
                continue
            package = package_group.get("package") or {}
            name, ecosystem, version = (
                package.get("name"),
                package.get("ecosystem"),
                package.get("version"),
            )
            if not (
                isinstance(name, str) and isinstance(ecosystem, str) and isinstance(version, str)
            ):
                continue
            licenses = license_values(package_group.get("licenses"))
            violations = license_values(package_group.get("license_violations"))
            if not licenses and not violations:
                continue
            normalized[(ecosystem, name, version)] = PackageLicense(
                package=name,
                ecosystem=ecosystem,
                version=version,
                licenses=licenses,
                violations=violations,
                source_path=source_path,
            )
    return sorted(
        normalized.values(),
        key=lambda item: (item.ecosystem.casefold(), item.package.casefold(), item.version),
    )


_NO_SOURCES_EXIT = 128
_NO_SOURCES_TEXT = "no package sources found"
_NO_INSTALL_MESSAGE = (
    "OSV-Scanner is not installed or not found. Run `codespyglass tools prepare osv` "
    "to install the pinned, hash-verified binary, then scan again."
)


def _restrict_to_scope(
    payload: dict[str, Any], root: Path, scope_paths: frozenset[str]
) -> dict[str, Any]:
    """Keep only results whose source lockfile is a path inside the scan scope.

    A source that cannot be resolved to a relative path cannot be shown to be in
    scope, so it is dropped rather than guessed.
    """
    kept = []
    for result in payload.get("results", []):
        source = result.get("source") if isinstance(result, dict) else None
        path = _relative_source(source.get("path"), root) if isinstance(source, dict) else None
        if path is not None and path in scope_paths:
            kept.append(result)
    return payload | {"results": kept}


def _osv_command(
    executable: str,
    root: Path,
    mode: Mode,
    include_licenses: bool,
    major_version: int,
    no_ignore: bool = False,
    config: Path | None = None,
) -> list[str]:
    flags = ["--no-ignore"] if no_ignore else []
    if config is not None:
        flags.extend(["--config", str(config)])
    if major_version >= 2:
        # OSV-Scanner 2.x runs Go call analysis (govulncheck) by default, which loads and
        # builds the scanned project's packages through the Go toolchain and may download
        # modules. CodeSpyglass never builds or runs scanned code, so it is always disabled.
        # 1.x only ran call analysis behind an opt-in experimental flag.
        command = [executable, "scan", "source", "--no-call-analysis=all"]
        if mode == "offline":
            command.extend(["--offline", "--offline-vulnerabilities"])
        if include_licenses:
            command.extend(["--licenses", "--all-packages"])
        command.extend([*flags, "-r", str(root.resolve()), "--format", "json"])
        return command
    command = [executable]
    if mode == "offline":
        command.append("--offline")
    if include_licenses:
        command.append("--licenses")
    command.extend(["scan", "source", *flags, "-r", str(root.resolve()), "--format", "json"])
    return command


def run_osv_scanner(
    root: Path,
    executable: str | None = None,
    mode: Mode = "offline",
    timeout_seconds: int = DEFAULT_LOOKUP_TIMEOUT_SECONDS,
    include_licenses: bool = False,
    dependencies: Sequence[Dependency] = (),
    include_vulnerabilities: bool = True,
    scope_paths: frozenset[str] | None = None,
    config: Path | None = None,
) -> OsvScanResult:
    """Run OSV-Scanner without remediation, returning sanitized result state.

    ``config`` replaces every ``osv-scanner.toml`` in the scanned tree for this run.

    ``executable=None`` resolves PATH, then the prepared managed binary; an explicit
    value is used as given. Nothing is downloaded here.
    """
    from codespyglass.optional_tools import resolve_osv_executable

    executable, source = resolve_osv_executable(executable)
    if mode not in {"offline", "online"}:
        raise ValueError("OSV scan mode must be offline or online")
    if include_licenses and mode != "online":
        raise ValueError("license scanning currently requires explicit online mode")
    if not include_vulnerabilities:
        if not include_licenses:
            return OsvScanResult("skipped", mode, message="No dependency lookups were requested.")
        metadata_licenses, metadata_status, metadata_message, metadata_missing = (
            _deps_dev_http_batch_fallback(dependencies, timeout_seconds=timeout_seconds)
        )
        return OsvScanResult(
            "skipped",
            mode,
            message="Advisory lookup was not requested; only license metadata was queried.",
            licenses=metadata_licenses,
            license_status=metadata_status,
            license_message=metadata_message.replace("gRPC license lookup failed and ", "")
            .replace("HTTP batch fallback", "HTTP license lookup")
            .replace("HTTP fallback", "HTTP license lookup"),
            license_missing=metadata_missing,
        )
    try:
        version_result = subprocess.run(
            [executable, "--version"], capture_output=True, text=True, timeout=10, check=False
        )
        version_text = (version_result.stdout or version_result.stderr).strip()
        match = re.search(r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?", version_text)
        scanner_version = match.group(0) if match else (version_text[:128] or None)
    except FileNotFoundError:
        return OsvScanResult("skipped", mode, message=_NO_INSTALL_MESSAGE, executable_source=source)
    except (OSError, subprocess.TimeoutExpired):
        return OsvScanResult(
            "partial",
            mode,
            message="Could not determine OSV-Scanner version.",
            executable_source=source,
        )

    version_match = re.match(r"(\d+)\.", scanner_version or "")
    major_version = int(version_match.group(1)) if version_match else 1
    # Advisories and licenses run as separate OSV-Scanner calls, each with its own
    # time limit, so a slow deps.dev license lookup across thousands of transitive
    # packages can no longer discard the vulnerability results (#195).
    advisory_run = _run_scanner(
        executable,
        root,
        mode,
        False,
        major_version,
        timeout_seconds,
        dependencies,
        config=config,
    )
    status, vulnerabilities, message, dropped_vulnerabilities, locations, alias_note = (
        _advisory_outcome(advisory_run, root, scope_paths, dependencies, mode)
    )
    licenses: list[PackageLicense] = []
    license_message: str | None = None
    license_status: ScanStatus | None = None
    license_missing: list[MissingLicenseResponse] = []
    dropped_licenses = 0
    if include_licenses:
        license_run = _run_scanner(
            executable,
            root,
            mode,
            True,
            major_version,
            timeout_seconds,
            dependencies,
            no_ignore=advisory_run.retried_without_ignore,
            config=config,
        )
        licenses, license_status, license_message, license_missing, dropped_licenses = (
            _license_outcome(license_run, root, scope_paths, dependencies, timeout_seconds)
        )
    if status == "completed":
        notes = []
        if advisory_run.retried_without_ignore:
            notes.append(
                "OSV-Scanner skips paths ignored by .gitignore; it was rerun with --no-ignore so "
                "lockfiles in ignored folders were included."
            )
        if dropped_vulnerabilities or dropped_licenses:
            notes.append(
                f"Dropped {dropped_vulnerabilities:,} advisory finding(s) and "
                f"{dropped_licenses:,} license record(s) from lockfiles outside the scan scope "
                "(excluded, ignored or hidden paths, or the scan's own output)."
            )
        vendored_matches = sum(item.vendored for item in vulnerabilities)
        if vendored_matches:
            notes.append(
                f"{vendored_matches:,} advisory finding(s) come from lockfiles in vendored "
                "folders (--vendored or conventional third-party folders); they stay in the "
                "totals and are labelled as in vendored code."
            )
        non_production_matches = sum(item.non_production for item in vulnerabilities)
        if non_production_matches:
            notes.append(
                f"{non_production_matches:,} advisory finding(s) come from lockfiles in "
                "test-fixture or archived folders (a folder-name heuristic); they are listed "
                "and labelled but do not count toward the Dependencies grade."
            )
        if alias_note:
            notes.append(alias_note)
        message = " ".join(notes) or None
    return OsvScanResult(
        status,
        mode,
        scanner_version,
        vulnerabilities,
        message=message,
        licenses=licenses,
        license_message=license_message,
        license_status=license_status,
        executable_source=source,
        out_of_scope_vulnerabilities=dropped_vulnerabilities,
        out_of_scope_licenses=dropped_licenses,
        license_missing=license_missing,
        vulnerability_paths=locations,
    )


@dataclass(frozen=True)
class _ScannerRun:
    """One OSV-Scanner subprocess outcome: a completed process or a sanitized failure."""

    result: subprocess.CompletedProcess[str] | None = None
    failure_status: ScanStatus | None = None
    failure: str | None = None
    """Sanitized failure text, phrased to follow "OSV-Scanner"."""
    no_sources: bool = False
    retried_without_ignore: bool = False


def _run_scanner(
    executable: str,
    root: Path,
    mode: Mode,
    include_licenses: bool,
    major_version: int,
    timeout_seconds: int,
    dependencies: Sequence[Dependency],
    no_ignore: bool = False,
    config: Path | None = None,
) -> _ScannerRun:
    retried_without_ignore = no_ignore
    while True:
        command = _osv_command(
            executable, root, mode, include_licenses, major_version, retried_without_ignore, config
        )
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
                check=False,
            )
        except FileNotFoundError:
            return _ScannerRun(failure_status="skipped", failure="executable disappeared")
        except subprocess.TimeoutExpired:
            return _ScannerRun(
                failure_status="partial",
                failure=f"did not finish within {timeout_seconds:,} seconds",
            )
        except OSError:
            return _ScannerRun(failure_status="partial", failure="could not be started")
        no_sources = (
            result.returncode == _NO_SOURCES_EXIT and _NO_SOURCES_TEXT in result.stderr.casefold()
        )
        if no_sources and dependencies and not retried_without_ignore:
            # OSV-Scanner honours .gitignore, so a workspace repository that ignores its
            # child projects yields "no package sources" although manifests exist.
            retried_without_ignore = True
            continue
        return _ScannerRun(
            result, no_sources=no_sources, retried_without_ignore=retried_without_ignore
        )


def _parse_payload(result: subprocess.CompletedProcess[str]) -> dict[str, Any] | None:
    try:
        payload = json.loads(result.stdout)
    except (json.JSONDecodeError, ValueError, TypeError):
        return None
    return payload if isinstance(payload, dict) else None


def _advisory_outcome(
    run: _ScannerRun,
    root: Path,
    scope_paths: frozenset[str] | None,
    dependencies: Sequence[Dependency],
    mode: Mode,
) -> tuple[
    ScanStatus,
    list[Vulnerability],
    str | None,
    int,
    dict[VulnerabilityKey, tuple[str, ...]],
    str | None,
]:
    """Return status, advisories, a status message and the out-of-scope count."""
    if run.result is None:
        if run.failure_status == "skipped":
            return "skipped", [], "OSV-Scanner executable disappeared.", 0, {}, None
        suffix = (
            " (set --lookup-timeout to allow longer)"
            if "did not finish" in str(run.failure)
            else ""
        )
        return "partial", [], f"OSV-Scanner {run.failure}{suffix}.", 0, {}, None
    if run.no_sources:
        if dependencies:
            return (
                "partial",
                [],
                (
                    "OSV-Scanner reported no package sources even though CodeSpyglass detected "
                    "dependency manifests; advisories were not checked."
                ),
                0,
                {},
                None,
            )
        return (
            "skipped",
            [],
            (
                "OSV-Scanner found no supported lockfiles or manifests in the scanned path; "
                "no advisories were checked."
            ),
            0,
            {},
            None,
        )
    payload = _parse_payload(run.result)
    try:
        if payload is None:
            raise TypeError("expected JSON object")
        vulnerabilities = normalize_osv_results(payload, root)
        locations = vulnerability_paths(payload, root)
        dropped = 0
        if scope_paths is not None:
            # Filter before normalizing so an out-of-scope duplicate cannot replace the
            # source path of the same finding in an in-scope lockfile.
            scoped_payload = _restrict_to_scope(payload, root, scope_paths)
            scoped = normalize_osv_results(scoped_payload, root)
            locations = vulnerability_paths(scoped_payload, root)
            dropped = len(vulnerabilities) - len(scoped)
            vulnerabilities = scoped
    except (ValueError, TypeError, AttributeError):
        return (
            "partial",
            [],
            f"OSV-Scanner returned unusable output (exit {run.result.returncode}).",
            0,
            {},
            None,
        )
    vulnerabilities, alias_note = rate_from_aliases(vulnerabilities, online=mode == "online")
    if run.result.returncode not in {0, 1}:
        return (
            "partial",
            vulnerabilities,
            f"OSV-Scanner returned exit {run.result.returncode}; results may be incomplete."
            + (f" {alias_note}" if alias_note else ""),
            dropped,
            locations,
            None,
        )
    return "completed", vulnerabilities, None, dropped, locations, alias_note


def _license_outcome(
    run: _ScannerRun,
    root: Path,
    scope_paths: frozenset[str] | None,
    dependencies: Sequence[Dependency],
    timeout_seconds: int,
) -> tuple[list[PackageLicense], ScanStatus, str | None, list[MissingLicenseResponse], int]:
    """Return licenses, status, message, missing responses and the out-of-scope count.

    When the license run fails outright, the already-inventoried dependencies are
    looked up through the deps.dev HTTP batch API instead, so the result is either
    measured or visibly partial, never an empty "completed" lookup.
    """

    def fallback(
        reason: str,
    ) -> tuple[list[PackageLicense], ScanStatus, str, list[MissingLicenseResponse], int]:
        records, status, message, missing = _deps_dev_http_batch_fallback(
            dependencies, timeout_seconds=timeout_seconds
        )
        # The fallback covers only the inventoried dependencies, not the transitive set
        # `--all-packages` reports, so a failed license run is never a complete lookup.
        if status == "completed":
            status = "partial"
            message = (
                f"{message} Only dependencies CodeSpyglass inventoried were looked up; "
                "transitive packages are not covered."
            ).strip()
        return records, status, f"OSV-Scanner's license lookup {reason}. {message}", missing, 0

    if run.result is None:
        reason = str(run.failure)
        if reason.startswith("did not finish"):
            reason += " (set --lookup-timeout to allow longer)"
        return fallback(reason)
    if run.no_sources:
        if dependencies:
            return fallback("reported no package sources")
        return (
            [],
            "skipped",
            (
                "OSV-Scanner found no supported lockfiles or manifests in the scanned path; "
                "no package licenses were looked up."
            ),
            [],
            0,
        )
    payload = _parse_payload(run.result)
    try:
        if payload is None:
            raise TypeError("expected JSON object")
        licenses = normalize_osv_licenses(payload, root)
        dropped = 0
        if scope_paths is not None:
            scoped = normalize_osv_licenses(_restrict_to_scope(payload, root, scope_paths), root)
            dropped = len(licenses) - len(scoped)
            licenses = scoped
    except (ValueError, TypeError, AttributeError):
        return fallback(f"returned unusable output (exit {run.result.returncode})")
    for line in run.result.stderr.splitlines():
        lowered = line.casefold()
        if ("license" in lowered or "deps.dev" in lowered) and any(
            marker in lowered
            for marker in ("error", "failed", "unavailable", "timed out", "timeout")
        ):
            records, status, message, missing = _deps_dev_http_batch_fallback(
                dependencies, timeout_seconds=timeout_seconds
            )
            return records, status, message, missing, 0
    if run.result.returncode not in {0, 1}:
        return (
            licenses,
            "partial",
            (
                f"OSV-Scanner's license lookup returned exit {run.result.returncode}; "
                "license results may be incomplete."
            ),
            [],
            dropped,
        )
    return licenses, "completed", None, [], dropped
