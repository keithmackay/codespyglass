"""Versioned, evidence-based remediation priorities for the reader-facing report.

These are ordinal review priorities, not probabilities, investment grades, or proof
that a candidate is exploitable. Unknown input never earns a green result.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

from codespyglass.advisories import cve_ids
from codespyglass.advisory_fixes import lacks_fix
from codespyglass.advisory_severity import display_bucket
from codespyglass.analyzers.dependencies import Dependency
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.osv_scanner import PackageLicense, Vulnerability
from codespyglass.analyzers.package_licenses import DeclaredPackageLicense
from codespyglass.analyzers.secret_corroboration import comparison_text
from codespyglass.analyzers.secrets_crypto import secret_assessment, secret_basis
from codespyglass.file_classification import (
    aggregate_file_categories,
    counts_as_team_code,
    is_test_path,
)

# Code copied from upstream or produced by a generator (see the cryptography grading rule).
UPSTREAM_ORIGINS = frozenset({"vendored", "generated"})
NOT_REQUESTED = "Not requested for this scan."
from codespyglass.languages.registry import INFRASTRUCTURE_PACK_IDS
from codespyglass.languages.runner import SourceAnalysis
from codespyglass.models import AnalyzerStatus, Finding

PRIORITY_CONTRACT_VERSION = "1.0"
PRIORITY_LABELS = {
    1: "Must fix",
    2: "Strongly recommend fixing",
    3: "Fix opportunistically",
    4: "Improve for best practice",
    5: "Best practice",
}
PRIORITY_COLORS = {1: "red", 2: "orange", 3: "yellow", 4: "light-green", 5: "dark-green"}
# Priority level per advisory severity. An unrated advisory may be critical, so it holds
# the level a high match would get until it is rated.
_SEVERITY = {"critical": 1, "high": 2, "medium": 3, "low": 4, "unknown": 2}
# Worst first among records of one vulnerability: any rating beats a missing one.
_RATED_FIRST = ("critical", "high", "medium", "low", "unknown")
_UNAVAILABLE_LICENSES = {"", "unknown", "noassertion", "none", "not specified"}
_VALIDATED_KINDS = {"validated_security_issue", "confirmed_security_issue"}
_REVIEWED_KINDS = _VALIDATED_KINDS | {"reviewed_security_issue"}


@dataclass(frozen=True)
class PriorityCriterion:
    level: int
    criterion: str

    def __post_init__(self) -> None:
        if type(self.level) is not int or self.level not in PRIORITY_LABELS or not self.criterion:
            raise ValueError("invalid priority criterion")


@dataclass(frozen=True)
class PriorityExample:
    path: str | None
    line: int | None
    detail: str
    ref: str | None = None


@dataclass(frozen=True)
class PriorityAssessment:
    metric_id: str
    title: str
    level: int | None
    summary: str
    action: str
    next_target: str
    target_level: int | None
    evidence_refs: list[str]
    coverage: str
    confidence: str
    criteria: list[PriorityCriterion]
    kind: str = "product"
    rubric_version: str = PRIORITY_CONTRACT_VERSION
    examples: list[PriorityExample] = field(default_factory=list)
    # Why this metric does not apply to the scanned project; set only on an ungraded record.
    not_applicable_reason: str | None = None

    def __post_init__(self) -> None:
        if self.rubric_version != PRIORITY_CONTRACT_VERSION:
            raise ValueError("unsupported priority rubric")
        if self.not_applicable_reason is not None and (
            self.level is not None or not self.not_applicable_reason
        ):
            raise ValueError("a not-applicable metric must be ungraded with a reason")
        if self.level is not None and (
            type(self.level) is not int or self.level not in PRIORITY_LABELS
        ):
            raise ValueError("invalid priority level")
        if self.target_level is not None and (
            type(self.target_level) is not int
            or self.target_level not in PRIORITY_LABELS
            or self.level is None
            or self.target_level < self.level
        ):
            raise ValueError("invalid priority target")
        if self.kind not in {"product", "analysis", "context"}:
            raise ValueError("invalid priority kind")
        if self.confidence not in {"high", "medium", "low", "unknown"}:
            raise ValueError("invalid priority confidence")
        if self.kind == "context" and (
            self.level is not None or self.target_level is not None or self.criteria
        ):
            raise ValueError("descriptive context must be ungraded without risk criteria")
        if self.kind != "context" and sorted(item.level for item in self.criteria) != list(
            range(1, 6)
        ):
            raise ValueError("risk metrics require all five distinct criteria")
        if len(self.examples) > 10:
            raise ValueError("priority examples must be bounded")

    @property
    def label(self) -> str:
        if self.not_applicable_reason:
            return "Not applicable"
        return PRIORITY_LABELS[self.level] if self.level is not None else "Needs evidence"


def _criteria(*descriptions: str) -> list[PriorityCriterion]:
    return [PriorityCriterion(index, text) for index, text in enumerate(descriptions, 1)]


RUBRICS = {
    "dependencies.known_advisories": _criteria(
        "At least one published critical-severity advisory matches an inventoried package version.",
        "No critical match; at least one published high-severity or unrated advisory matches.",
        "No critical/high or unrated match; a medium/moderate-severity advisory matches.",
        "Only low-severity advisory matches remain.",
        "The advisory lookup completed and returned no matches for the inventoried scope.",
    ),
    "maintainability.branching": _criteria(
        "The highest measured project-function decision score is at least 50.",
        "The highest measured decision score is 21–49.",
        "The highest measured decision score is 11–20.",
        "All measured decision scores are 10 or lower, with at least one 6–10.",
        "Every measured decision score is 5 or lower and applicable parsing is complete.",
    ),
    "maintainability.function_length": _criteria(
        "At least one project function spans more than 1,000 physical lines.",
        "The longest project function spans 251–1,000 physical lines.",
        "The longest project function spans 101–250 physical lines.",
        "The longest project function spans 51–100 physical lines.",
        "Every measured project function spans 50 lines or fewer and parsing is complete.",
    ),
    "maintainability.nesting": _criteria(
        "Project-function control flow reaches at least 10 nested levels.",
        "The deepest measured control flow has 7–9 levels.",
        "The deepest measured control flow has 5–6 levels.",
        "The deepest measured control flow has 4 levels.",
        "Every measured project function has at most 3 levels and parsing is complete.",
    ),
    "security.source_patterns": _criteria(
        "A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level.",
        "A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy.",
        "Selected medium/unknown-severity API or syntax candidates need contextual review.",
        "Only low-severity source review candidates remain.",
        "All applicable selected source checks completed with no candidates; this is not comprehensive security clearance.",
    ),
    "dependencies.license_visibility": _criteria(
        "Returned records identify licenses for fewer than 25% of inventoried package versions.",
        "Returned records identify licenses for 25% to less than 75% of versions.",
        "At least 75%, but fewer than 100%, of versions have usable license identifiers.",
        "All inventoried versions have identifiers, but lookup freshness/completion still needs confirmation.",
        "The inventory and license lookup completed with usable identifiers for every inventoried version.",
    ),
    "testing.coverage_evidence": _criteria(
        "The lowest valid supplied line-coverage artifact reports less than 20%.",
        "The lowest artifact reports 20% to less than 50%, or conventional tests and usable coverage evidence are both absent.",
        "The lowest artifact reports 50% to less than 80%, or tests are visible but usable coverage evidence is missing.",
        "Every supplied valid artifact reports at least 80%, with a lowest value below 90%.",
        "Every supplied valid artifact reports at least 90% and all discovered supported artifacts were readable; scope/freshness still need confirmation.",
    ),
    "delivery.ci_evidence": _criteria(
        "A critical workflow issue has explicit validated/confirmed evidence; missing configuration alone cannot trigger this level.",
        "A high-confidence high-severity workflow issue is reported, or no conventional CI configuration is found in the checked scope.",
        "A selected workflow permission candidate remains, or configuration is present but cannot be fully checked.",
        "Recognized CI configuration parses with no selected permission candidates; required checks and successful execution are still unverified.",
        "Evidence verifies both required CI checks and successful test execution, beyond configuration-file presence.",
    ),
    "documentation.entry_points": _criteria(
        "A blocking documentation failure is independently confirmed; filename absence alone cannot trigger this level.",
        "Neither a README nor conventional project documentation is found in the checked scope.",
        "Only a README or an unstructured documentation set is discoverable.",
        "A README and additional project documentation are discoverable, but one or more architecture/development/operations entry points are missing.",
        "README, architecture, development/contribution and operations/runbook entry points are all discoverable; content quality remains a separate review.",
    ),
    "security.secret_files": _criteria(
        "A critical credential-exposure finding has explicit validated/confirmed evidence; filenames alone cannot trigger this level.",
        "A high-confidence high-severity credential-exposure finding is reported.",
        "One or more filenames suggest local secrets/configuration and need contents/tracking review.",
        "Only low-severity secret-handling review candidates remain.",
        "The checked scope contains no selected secret-like filenames; a content secret scan is still a separate control.",
    ),
    "security.exposed_secrets": _criteria(
        "A live-looking private key or cloud credential matches a confirmed key format in the working tree or scanned Git history; a match is not proof the credential is valid.",
        "A live-looking credential matches another confirmed token or key format.",
        "Only passwords in connection addresses or medium-severity confirmed formats, such as a JSON Web Token or an encrypted private key, remain outside test, example, placeholder and development-default use.",
        "No confirmed credential was found: only random-looking values to check, development defaults or test, example or placeholder candidates remain, or the working tree is clean but Git history was not fully scanned.",
        "The working tree and all reachable Git history were scanned with no candidate beyond values merely named like a secret; the named rules do not detect every credential format.",
    ),
    "security.cryptography": _criteria(
        "A weak cryptographic use is confirmed to protect production data or connections; a pattern match alone cannot trigger this level.",
        "In team or unknown-origin code outside tests and examples, TLS or certificate verification is disabled, a protocol older than TLS 1.2 is configured, an RSA or DH key is below 2048 bits, or a key, IV or salt is hard-coded.",
        "In team or unknown-origin code outside tests and examples, other weak or deprecated cryptography is used: MD5, SHA-1, DES/3DES, RC4, ECB mode, small curves, DSA or a non-cryptographic random source near key material.",
        "Only quantum-vulnerable public-key use (RSA, ECDSA, ECDH, EdDSA, DH) that needs a migration plan, or weak use confined to tests, examples, vendored or generated code, remains.",
        "Applicable source and configuration files were checked with no weak or quantum-vulnerable use found; this covers the catalogue's named rules only.",
    ),
    "infrastructure.configuration": _criteria(
        "A critical infrastructure issue has explicit validated/confirmed evidence; a public literal alone is not enough.",
        "A selected high-severity, high-confidence infrastructure setting needs prompt review.",
        "Selected configuration candidates need deployment-context review.",
        "Only low-severity infrastructure candidates remain.",
        "Every applicable selected static infrastructure check completed without candidates; deployed state is outside this rating.",
    ),
    "data.type_review": _criteria(
        "A critical data-loss/precision issue has explicit validated/confirmed evidence.",
        "A high-confidence high-severity data-type issue is reported.",
        "Selected monetary-looking floating-point or other defined type candidates need domain review.",
        "The flagged fields have low-severity residual review work after domain validation.",
        "All applicable fields were explicitly checked and domain-validated without unresolved candidates; current naming clues alone do not establish this.",
    ),
    "frontend.accessibility": _criteria(
        "A critical rendered accessibility barrier has explicit validated/confirmed evidence.",
        "A serious rendered barrier is confirmed and requires prompt remediation.",
        "Static source candidates need rendered-page and assistive-technology review.",
        "Automated barriers have been resolved and a documented manual review remains.",
        "Applicable automated and manual checks are verified with no unresolved barriers; static source absence alone does not establish this.",
    ),
    "analysis.source_coverage": _criteria(
        "Fewer than 25% of selected project-source files completed their supported checks.",
        "At least 25%, but fewer than 75%, completed their supported checks.",
        "At least 75%, but fewer than 95%, completed their supported checks.",
        "At least 95%, but fewer than 100%, completed their supported checks.",
        "Every selected project-source file completed its supported checks; this measures analysis coverage, not product quality.",
    ),
}

# Rules that adjust a criterion's level, printed with it in docs/GRADING_CRITERIA.md.
# A content repository (#160): documentation is at least this share of all nonblank lines and
# first-party source code is below this many lines. Missing tests are then not graded as a gap.
CONTENT_MIN_DOCUMENTATION_SHARE = 0.9
CONTENT_MAX_SOURCE_LOC = 1000

RUBRIC_NOTES = {
    "testing.coverage_evidence": (
        "Content repositories are not graded on testing. When no test-path clue and no "
        "coverage artifact is found, documentation makes up at least "
        f"{CONTENT_MIN_DOCUMENTATION_SHARE:.0%} of all nonblank lines and classified source "
        f"code is under {CONTENT_MAX_SOURCE_LOC:,} lines, this metric is not applicable: it "
        "carries no grade, states the measured shares as its reason, and the Testing area is "
        "left out of the overall grade. The commit-based test-share signals are set aside "
        "with it. A project with more source code, or any test or coverage evidence, is "
        "graded as usual however much documentation it has."
    ),
    "dependencies.known_advisories": (
        "A match whose advisory names no fixed release counts one level less severe than its "
        "severity (a critical one as high, down to low), so fixable matches left unfixed weigh "
        "more. Malicious packages, matches with no severity and matches whose fix could not be "
        "identified keep their full weight."
    ),
}


def _status(analyzers: Sequence[AnalyzerStatus], name: str) -> str | None:
    return next((item.status for item in analyzers if item.name == name), None)


def _path(path: str | None) -> str | None:
    if not path:
        return None
    normalized = path.replace("\\", "/")
    if (
        PurePosixPath(normalized).is_absolute()
        or ":" in normalized
        or ".." in PurePosixPath(normalized).parts
        or any(ord(char) < 32 for char in normalized)
    ):
        return None
    return normalized


def _origin(source: SourceAnalysis) -> str:
    return str(getattr(source, "source_origin", "project"))


def _is_project_source(source: SourceAnalysis) -> bool:
    # Priorities also set aside unknown-origin files, so they say "project" explicitly.
    return _origin(source) == "project" and counts_as_team_code(source.path, _origin(source))


def _project_sources(sources: Sequence[SourceAnalysis]) -> list[SourceAnalysis]:
    return [source for source in sources if _is_project_source(source)]


def _references(findings: Sequence[Finding], analyzers: Sequence[str] = ()) -> list[str]:
    return sorted(
        {
            *(f"finding:{finding.id}" for finding in findings),
            *(f"analyzer:{name}" for name in analyzers),
        }
    )


def _next(level: int | None, descriptions: Sequence[PriorityCriterion]) -> tuple[int | None, str]:
    if level is None:
        return None, "Complete the missing check before assigning a priority."
    target = min(5, level + 1)
    text = next(item.criterion for item in descriptions if item.level == target)
    return target, (
        "Maintain this result: " if level == 5 else f"To move from {level} to {target}: "
    ) + text


def _assessment(
    metric_id: str,
    title: str,
    level: int | None,
    summary: str,
    action: str,
    refs: list[str],
    coverage: str,
    *,
    confidence: str = "medium",
    kind: str = "product",
    examples: Sequence[PriorityExample] = (),
    target: str | None = None,
) -> PriorityAssessment:
    criteria = RUBRICS.get(metric_id, [])
    target_level, next_target = _next(level, criteria)
    return PriorityAssessment(
        metric_id,
        title,
        level,
        summary,
        action,
        target or next_target,
        target_level,
        refs,
        coverage,
        confidence,
        criteria,
        kind=kind,
        examples=list(examples)[:10],
    )


def _severity(value: str | None) -> str:
    return display_bucket(value)


def _group_severity(group: Sequence[Vulnerability]) -> str:
    """The worst rating any record of one vulnerability carries, or ``unknown``."""
    return min((_severity(item.severity) for item in group), key=_RATED_FIRST.index)


def _package_key(ecosystem: str, name: str, version: str) -> tuple[str, str, str]:
    system = ecosystem.casefold()
    if system == "nuget":
        name = name.casefold()
    elif system == "pypi":
        name = re.sub(r"[-_.]+", "-", name).casefold()
    elif system == "go" and re.match(r"v\d", version):
        # go.mod writes "v1.2.3"; OSV-Scanner and deps.dev report Go versions as "1.2.3".
        version = version[1:]
    return system, name, version


def _advisory_groups(vulnerabilities: Sequence[Vulnerability]) -> list[list[Vulnerability]]:
    # Alias union avoids inflating one package/version issue reported under CVE + GHSA IDs.
    parent: dict[str, str] = {}

    def find(value: str) -> str:
        parent.setdefault(value, value)
        while parent[value] != value:
            parent[value] = parent[parent[value]]
            value = parent[value]
        return value

    for vulnerability in vulnerabilities:
        identifiers = sorted(
            {
                value.upper()
                for value in [vulnerability.advisory_id, *vulnerability.aliases]
                if value
            }
        )
        if identifiers:
            first = find(identifiers[0])
            for value in identifiers[1:]:
                parent[find(value)] = first
    groups: dict[tuple[str, tuple[str, str, str]], list[Vulnerability]] = {}
    for vulnerability in vulnerabilities:
        key = (
            find(vulnerability.advisory_id.upper()),
            _package_key(vulnerability.ecosystem, vulnerability.package, vulnerability.version),
        )
        groups.setdefault(key, []).append(vulnerability)
    ordered_groups = [
        sorted(
            group,
            key=lambda item: (
                _RATED_FIRST.index(_severity(item.severity)),
                item.advisory_id,
                item.source_path or "",
                item.package,
                item.version,
            ),
        )
        for group in groups.values()
    ]
    return sorted(
        ordered_groups,
        key=lambda group: (
            _SEVERITY[_group_severity(group)],
            _group_severity(group) == "unknown",
            group[0].package.casefold(),
            group[0].version,
            group[0].advisory_id,
        ),
    )


_NON_PRODUCTION_WHERE = {
    "fixture": "In a test-fixture lockfile (folder-name heuristic; not graded).",
    "archived": "In an archived lockfile (folder-name heuristic; not graded).",
}


def _non_production_note(groups: list[list[Vulnerability]]) -> str:
    if not groups:
        return ""
    counts = Counter(
        min((_severity(item.severity) for item in group), key=lambda value: _SEVERITY[value])
        for group in groups
    )
    return (
        f" A further {len(groups)} match(es) ({counts['critical']} critical, {counts['high']} high) "
        "appear only in test-fixture or archived lockfiles (tests/fixtures/, testdata/, archived/ "
        "and similar folder names, a path heuristic); they are listed but do not count toward "
        "this level."
    )


# Inventory records OSV-Scanner cannot match: it skips versionless MSBuild references (their
# version is in Directory.Packages.props), reads no vcpkg.json, and needs an exact version.
_UNSCANNED_ECOSYSTEMS = frozenset({"vcpkg"})
_UNSCANNED_VERSIONS = frozenset({"unresolved", "unpinned"})


def _advisory_scan_gaps(dependencies: Sequence[Dependency]) -> list[Dependency]:
    """First-party records the advisory scan could not check and no lockfile record covers."""
    locked = {
        (item.ecosystem.casefold(), item.name.casefold())
        for item in dependencies
        if item.version_kind == "resolved"
    }
    return [
        item
        for item in dependencies
        if item.origin != "vendored"
        and (item.ecosystem.casefold(), item.name.casefold()) not in locked
        and (
            item.ecosystem.casefold() in _UNSCANNED_ECOSYSTEMS
            or item.version in _UNSCANNED_VERSIONS
            or (
                item.ecosystem.casefold() == "nuget"
                and any(
                    PurePosixPath(path).name.casefold() == "directory.packages.props"
                    for path in (item.source_path, *item.source_paths)
                )
            )
        )
    ]


def _dependencies(
    dependencies: Sequence[Dependency],
    vulnerabilities: Sequence[Vulnerability],
    analyzers: Sequence[AnalyzerStatus],
) -> PriorityAssessment:
    all_groups = _advisory_groups(vulnerabilities)
    # A group is first-party when any of its matches comes from a first-party lockfile;
    # groups found only in vendored lockfiles are counted too and labelled apart. Groups
    # found only in test-fixture or archived lockfiles (a folder-name heuristic) are
    # listed last but left out of the level: they are not the project's live dependencies.
    non_production = [group for group in all_groups if all(item.non_production for item in group)]
    graded = [group for group in all_groups if not all(item.non_production for item in group)]
    first_party = [
        group for group in graded if not all(item.vendored or item.non_production for item in group)
    ]
    vendored = [
        group for group in graded if all(item.vendored or item.non_production for item in group)
    ]
    groups = first_party + vendored
    listed = groups + non_production
    status = _status(analyzers, "vulnerability_lookup")
    complete = status == "completed" and _status(analyzers, "dependency_inventory") == "completed"

    def severity_counts(selected: list[list[Vulnerability]]) -> Counter[str]:
        return Counter(_group_severity(group) for group in selected)

    severities = severity_counts(groups)
    refs = sorted({f"advisory:{item.advisory_id}" for group in listed for item in group})
    if status is not None:
        refs.append("analyzer:vulnerability_lookup")
    examples = []
    for group in listed[:10]:
        item = min(
            group,
            key=lambda value: (
                value.non_production,
                value.vendored,
                _RATED_FIRST.index(_severity(value.severity)),
            ),
        )
        fixes = sorted({version for match in group for version in match.fixed_versions})
        fix_text = (
            "Published fixed version(s): " + ", ".join(fixes[:3])
            if fixes
            else "No fixed version was supplied; review the maintainer advisory."
        )
        identifiers = cve_ids(
            item.advisory_id,
            [value for match in group for value in (match.advisory_id, *match.aliases)],
        )
        identifier_text = (
            "CVE: " + ", ".join(identifiers) + ". "
            if identifiers
            else "No CVE ID was supplied; review the advisory. "
        )
        # One vulnerability has one rating, even when this record of it carries none.
        rating = _group_severity(group)
        rating = "unrated" if rating == "unknown" else rating
        where = (
            f" {_NON_PRODUCTION_WHERE[item.origin]}"
            if item.non_production
            else " In vendored code."
            if item.vendored
            else ""
        )
        examples.append(
            PriorityExample(
                _path(item.source_path),
                None,
                f"{item.package} {item.version}: {rating} advisory match.{where} "
                f"{identifier_text}{fix_text}",
                f"advisory:{item.advisory_id}",
            )
        )
    if groups:
        unfixable = [
            lacks_fix(group) and "unknown" not in severity_counts([group]) for group in groups
        ]
        level = min(
            min(4, _SEVERITY[value] + no_fix)
            for group, no_fix in zip(groups, unfixable, strict=True)
            for value in severity_counts([group])
        )
        versions = {
            _package_key(item.ecosystem, item.package, item.version)
            for group in groups
            for item in group
        }
        summary = (
            f"{len(groups)} distinct package-version/advisory matches affect {len(versions)} package versions: "
            f"{severities['critical']} critical, {severities['high']} high, "
            f"{severities['medium']} medium, {severities['low']} low, {severities['unknown']} unrated."
        )
        action = "Update the affected packages to suitable supported fixed releases. Start with critical/high matches; check reachability, and remove or isolate a dependency when a fix is unavailable."
        if severities["unknown"]:
            summary += (
                " An unrated advisory has no published severity, could be critical, and is "
                "graded like a high match until it is rated."
            )
            action += " Look up the severity of each unrated match."
        if vendored:

            def split(selected: list[list[Vulnerability]]) -> str:
                counts = severity_counts(selected)
                unrated = f", {counts['unknown']} unrated" if counts["unknown"] else ""
                return (
                    f"{len(selected)} ({counts['critical']} critical, "
                    f"{counts['high']} high{unrated})"
                )

            summary += (
                f" By origin: {split(first_party)} in first-party dependencies and "
                f"{split(vendored)} only in vendored code (--vendored or conventional third-party folders)."
            )
            action += " For matches in vendored code, update the vendored copy from a fixed upstream release."
        if any(unfixable):
            summary += (
                f" {sum(unfixable)} match(es) have no fixed release and are graded one level less "
                "severe than their severity."
            )
        summary += _non_production_note(non_production)
    elif complete and (unchecked := _advisory_scan_gaps(dependencies)):
        versions = {_package_key(item.ecosystem, item.name, item.version) for item in unchecked}
        level = 3
        summary = (
            "The completed advisory lookup found no known matches, but "
            f"{len(versions)} inventoried package versions were not checked: OSV-Scanner does not "
            "read versions set by NuGet Central Package Management (Directory.Packages.props), "
            "vcpkg.json ports, or references with no resolvable version."
        )
        action = "Check these dependencies another way (for example a restored packages.lock.json or an SBOM scan) before treating the dependency tree as clean."
        examples = [
            PriorityExample(
                _path(item.source_path),
                None,
                f"{item.name} {item.version} ({item.ecosystem}): not covered by the advisory lookup.",
                "analyzer:dependency_inventory",
            )
            for item in unchecked[:10]
        ]
    elif complete:
        level, summary = (
            5,
            "The completed advisory lookup found no known matches in the inventoried dependency scope"
            + (" outside test-fixture and archived lockfiles." if non_production else "."),
        )
        summary += _non_production_note(non_production)
        action = "Keep dependency updates and advisory checks running; a clean lookup does not rule out unknown or unreachable-code questions."
    else:
        level, summary = (
            None,
            "A complete dependency advisory result is unavailable. No clean security conclusion is assigned.",
        )
        summary += _non_production_note(non_production)
        action = "Run an online advisory check against supported lockfiles and resolve any inventory or scanner failures."
    return _assessment(
        "dependencies.known_advisories",
        "Known dependency vulnerabilities",
        level,
        summary,
        action,
        refs,
        f"{len({_package_key(item.ecosystem, item.name, item.version) for item in dependencies})} inventoried versions; "
        + (
            "lookup completed; affected-code reachability is unverified."
            if complete
            else "lookup/inventory coverage is incomplete or unavailable; positive matches still count and reachability is unverified."
        ),
        confidence="high" if groups or complete else "unknown",
        examples=examples,
    )


FUNCTION_CHECKS = (
    (
        "maintainability.branching",
        "Complicated functions",
        "complexity.cyclomatic.syntax",
        "cyclomatic",
        (50, 21, 11, 6),
        10,
        "decision score",
    ),
    (
        "maintainability.function_length",
        "Long functions",
        "complexity.function.physical_lines",
        "physical_lines",
        (1001, 251, 101, 51),
        50,
        "physical lines",
    ),
    (
        "maintainability.nesting",
        "Deeply nested logic",
        "complexity.nesting.syntax",
        "nesting",
        (10, 7, 5, 4),
        3,
        "nested levels",
    ),
)


def function_level(maximum: int, thresholds: Sequence[int], complete: bool) -> int | None:
    """1-5 rating of the worst function; missing measurements cannot earn a green one."""
    level = next((index for index, limit in enumerate(thresholds, 1) if maximum >= limit), 5)
    return level if complete or level < 4 else None


def _callables(
    sources: Sequence[SourceAnalysis], findings: Sequence[Finding]
) -> list[PriorityAssessment]:
    project = [
        source
        for source in _project_sources(sources)
        if source.metric_profile == "syntax-decisions-v1"
    ]
    # Test suites are long, branchy and nested by design (table-driven cases, describe blocks):
    # their functions stay in the function evidence but do not grade production code health.
    eligible = [source for source in project if not is_test_path(source.path)]
    tests_excluded = len(project) - len(eligible)
    excluded = len(sources) - len(_project_sources(sources))
    output = []
    for metric_id, title, raw_id, attribute, thresholds, review_limit, unit in FUNCTION_CHECKS:
        level: int | None
        values: list[tuple[int, str, int | None]] = []
        applicable = measured = 0
        for source in eligible:
            records = [record for record in source.metrics if record.metric_id == raw_id]
            if records and all(record.status == "not_applicable" for record in records):
                continue
            if not records and source.functions == [] and source.status == "completed":
                continue
            applicable += 1
            if records:
                measured += int(all(record.status == "completed" for record in records))
                values.extend(
                    (record.value, source.path, record.line)
                    for record in records
                    if record.value is not None
                )
            elif source.functions is not None:
                measured += int(source.status == "completed")
                values.extend(
                    (int(getattr(function, attribute)), source.path, function.line)
                    for function in source.functions
                )
        values.sort(key=lambda value: (-value[0], value[1].casefold(), value[2] or 0))
        complete = applicable > 0 and measured == applicable
        eligible_paths = {source.path for source in eligible}
        refs = _references(
            [
                finding
                for finding in findings
                if finding.id.startswith("COMPLEXITY-")
                and any(item.path in eligible_paths for item in finding.evidence)
            ]
        )
        refs.extend(sorted({f"analyzer:language.{source.language}" for source in eligible}))
        examples = [
            PriorityExample(
                _path(path), line, f"{value:,} {unit}; review target is {review_limit:,} or fewer."
            )
            for value, path, line in values[:10]
        ]
        if values:
            maximum = values[0][0]
            level = function_level(maximum, thresholds, complete)
            count = sum(value > review_limit for value, _, _ in values)
            if metric_id == "maintainability.function_length":
                summary = (
                    f"The longest function spans {maximum:,} lines; "
                    f"{count:,} of {len(values):,} measured functions exceed {review_limit:,}."
                )
            elif metric_id == "maintainability.branching":
                summary = (
                    f"{count:,} of {len(values):,} functions exceed the branching review limit "
                    f"of {review_limit:,}; worst decision score {maximum:,}."
                )
            else:
                summary = (
                    f"{count:,} of {len(values):,} functions go more than {review_limit:,} levels deep; "
                    f"deepest {maximum:,} levels."
                )
            if level is None:
                summary += " Missing measurements prevent a green rating."
            action = (
                "Split the worst functions into smaller, named steps and add focused tests before refactoring. "
                "Start with the examples below; review generated code separately."
                if maximum > review_limit
                else "Keep functions small and easy to follow; complete any missing parsing before treating this as a full-scope result."
            )
        else:
            level = None
            summary = (
                f"Only test files ({tests_excluded:,}) have function measurements; test suites "
                "do not grade production code health."
                if tests_excluded and not eligible
                else "No applicable project-function measurement is available for this check."
            )
            action = "Check language support, parser results and source scope. Files with no executable functions do not need a function-risk grade."
        output.append(
            _assessment(
                metric_id,
                title,
                level,
                summary,
                action,
                sorted(set(refs)),
                f"{measured}/{applicable} applicable project-source files; {len(values)} function measurements. "
                f"{excluded} generated/vendor/unknown-origin file(s) excluded from project-function priorities."
                + (
                    f" {tests_excluded} test file(s) are not graded here (test-suite size and "
                    "branching are not production-code health)."
                    if tests_excluded
                    else ""
                ),
                confidence="medium" if values else "unknown",
                examples=examples,
            )
        )
    return output


def _candidate_level(findings: Sequence[Finding]) -> int:
    if any(
        _severity(finding.severity) == "critical"
        and finding.confidence == "high"
        and any(evidence.kind in _VALIDATED_KINDS for evidence in finding.evidence)
        for finding in findings
    ):
        return 1
    if any(
        _severity(finding.severity) in {"critical", "high"}
        and finding.confidence == "high"
        and any(evidence.kind in _REVIEWED_KINDS for evidence in finding.evidence)
        for finding in findings
    ):
        return 2
    return (
        4 if findings and all(_severity(finding.severity) == "low" for finding in findings) else 3
    )


def _candidate_examples(
    findings: Sequence[Finding], allowed_paths: set[str] | None = None
) -> list[PriorityExample]:
    examples = []
    for finding in sorted(findings, key=lambda item: item.id):
        for evidence in finding.evidence:
            if allowed_paths is not None and evidence.path not in allowed_paths:
                continue
            line = re.search(r"\bline (\d+)\b", evidence.detail or "")
            examples.append(
                PriorityExample(
                    _path(evidence.path),
                    int(line[1]) if line else None,
                    f"Review candidate {finding.id}; confirm its context before changing the code.",
                    f"finding:{finding.id}",
                )
            )
            if len(examples) == 10:
                return examples
    return examples


def _source_patterns(
    sources: Sequence[SourceAnalysis],
    findings: Sequence[Finding],
    analyzers: Sequence[AnalyzerStatus],
    *,
    infrastructure: bool,
) -> PriorityAssessment:
    eligible = [
        source
        for source in _project_sources(sources)
        if (source.language in INFRASTRUCTURE_PACK_IDS) == infrastructure
    ]
    excluded_paths = {source.path for source in sources if not _is_project_source(source)}
    infrastructure_paths = {
        source.path for source in sources if source.language in INFRASTRUCTURE_PACK_IDS
    }
    candidates = [
        finding
        for finding in findings
        if finding.category == "security"
        and finding.id.startswith("SEC-")
        and not finding.id.endswith("-PARSE-001")
        and any(
            evidence.path not in excluded_paths
            and (evidence.path in infrastructure_paths) == infrastructure
            for evidence in finding.evidence
        )
    ]
    allowed = {source.path for source in eligible}
    eligible_records = [source for source in eligible if source.security is not None]
    complete = bool(eligible) and all(
        source.status == "completed" and source.security is not None for source in eligible
    )
    count = len(
        {
            (signal.rule_id, source.path, signal.line)
            for source in eligible_records
            for signal in source.security or []
        }
    )
    candidate_evidence = {
        (finding.id, evidence.path, evidence.detail)
        for finding in candidates
        for evidence in finding.evidence
        if evidence.path not in excluded_paths
        and (evidence.path in infrastructure_paths) == infrastructure
    }
    metric_id = "infrastructure.configuration" if infrastructure else "security.source_patterns"
    title = "Infrastructure settings to review" if infrastructure else "Risky source patterns"
    if candidates or count:
        level = _candidate_level(candidates) if candidates else 3
        summary = f"{count or len(candidate_evidence)} selected review candidate(s) need contextual checks. A syntax match is not a confirmed vulnerability."
        action = (
            "Review the flagged settings against the intended deployment; restrict access or permissions where unnecessary. Do not evaluate templates or computed values just to assign a score."
            if infrastructure
            else "Review each flagged call for outside input, reachability and safer alternatives. Keep intentional uses only with safeguards and tests."
        )
    elif complete:
        level, summary = (
            5,
            "All applicable selected checks completed without review candidates. This covers the named rules, not every possible security problem.",
        )
        action = "Keep the selected checks in CI and review coverage when languages, frameworks or deployment settings change."
    else:
        level, summary = (
            None,
            "Complete results for the selected checks are unavailable; no green rating is assigned.",
        )
        action = "Resolve unsupported or partial inputs, then run these checks again. A rendered/deployed review may still be needed."
    return _assessment(
        metric_id,
        title,
        level,
        summary,
        action,
        _references(candidates, sorted({f"language.{source.language}" for source in eligible})),
        f"{len(eligible_records)}/{len(eligible)} selected project files supplied security-pattern measurements; runtime behavior is not tested.",
        confidence="medium" if candidates or count or complete else "unknown",
        examples=(
            _candidate_examples(candidates, allowed if eligible else None)
            if candidates
            else [
                PriorityExample(
                    _path(source.path),
                    signal.line,
                    f"Review candidate {signal.rule_id}; confirm its context before changing the code.",
                    f"analyzer:language.{source.language}",
                )
                for source in sorted(eligible_records, key=lambda item: item.path)
                for signal in sorted(
                    source.security or [], key=lambda item: (item.rule_id, item.line)
                )
            ][:10]
        ),
    )


def _licenses(
    dependencies: Sequence[Dependency],
    licenses: Sequence[PackageLicense],
    analyzers: Sequence[AnalyzerStatus],
) -> PriorityAssessment:
    versions = {
        _package_key(item.ecosystem, item.name, item.version): item for item in dependencies
    }
    identified = {
        _package_key(item.ecosystem, item.package, item.version)
        for item in licenses
        if any(value.strip().casefold() not in _UNAVAILABLE_LICENSES for value in item.licenses)
    }
    missing = sorted(set(versions) - identified)
    lookup = _status(analyzers, "package_license_lookup")
    inventory_complete = _status(analyzers, "dependency_inventory") == "completed"
    complete = lookup == "completed" and inventory_complete
    examples = [
        PriorityExample(
            _path(versions[key].source_path),
            None,
            f"{versions[key].name} (unpinned): no exact version to look up a license for."
            if versions[key].version_kind == "unpinned"
            else f"{versions[key].name} {versions[key].version}: no usable license identifier was supplied.",
        )
        for key in missing[:10]
    ]
    if not versions or (not licenses and lookup != "completed"):
        level = None
        summary = (
            "Usable package-license coverage is unavailable for the selected dependency inventory."
        )
        action = "Complete the dependency inventory and registry lookup, then confirm any remaining unidentified versions."
    else:
        coverage = (len(versions) - len(missing)) / len(versions)
        level = (
            1
            if coverage < 0.25
            else 2
            if coverage < 0.75
            else 3
            if missing
            else 5
            if complete
            else 4
        )
        if level >= 4 and not inventory_complete:
            level = None
        summary = f"{len(versions) - len(missing)} of {len(versions)} inventoried package versions have usable license identifiers; {len(missing)} still need confirmation."
        action = (
            f"Confirm the licenses for the {len(missing)} unidentified version(s), retain the evidence and review your allowed-license policy. Missing metadata does not establish infringement."
            if missing
            else "Keep this license inventory current and have the applicable usage policy reviewed. Complete identifiers do not establish legal compliance."
        )
    return _assessment(
        "dependencies.license_visibility",
        "Package license visibility",
        level,
        summary,
        action,
        ["analyzer:package_license_lookup", "analyzer:dependency_inventory"],
        f"{len(versions) - len(missing)}/{len(versions)} inventoried versions identified; registry metadata is not legal clearance.",
        confidence="high" if versions and licenses else "unknown",
        examples=examples,
    )


def content_profile_reason(items: Sequence[FileInventory]) -> str | None:
    """Why the inventory is a content repository, from measured line shares; else None."""
    categories = {row["category"]: row for row in aggregate_file_categories(items)}
    total = sum(row["loc"] for row in categories.values())
    documentation = categories.get("documentation", {}).get("loc", 0)
    source = categories.get("source_code", {}).get("loc", 0)
    if (
        not total
        or documentation / total < CONTENT_MIN_DOCUMENTATION_SHARE
        or source >= CONTENT_MAX_SOURCE_LOC
    ):
        return None
    return (
        f"Content repository: documentation is {documentation / total:.1%} of {total:,} "
        f"nonblank lines and classified source code is {source:,} lines (rule: at least "
        f"{CONTENT_MIN_DOCUMENTATION_SHARE:.0%} documentation and under "
        f"{CONTENT_MAX_SOURCE_LOC:,} source lines), so test coverage is not applicable."
    )


def _testing(
    findings: Sequence[Finding],
    analyzers: Sequence[AnalyzerStatus],
    items: Sequence[FileInventory] = (),
) -> PriorityAssessment:
    tests = [finding for finding in findings if finding.id == "TESTS-DISCOVERED-001"]
    coverage_findings = [finding for finding in findings if finding.id == "COVERAGE-ARTIFACT-001"]
    level: int | None
    percentages: list[float] = []
    artifact_count = invalid = 0
    examples = []
    for finding in coverage_findings:
        for evidence in finding.evidence:
            artifact_count += 1
            match = re.search(r"\b(\d+)/(\d+) lines\b", evidence.detail or "")
            if match and int(match[2]) > 0 and 0 <= int(match[1]) <= int(match[2]):
                percentage = int(match[1]) / int(match[2]) * 100
                percentages.append(percentage)
                examples.append(
                    PriorityExample(
                        _path(evidence.path),
                        None,
                        f"Supplied artifact reports {percentage:.1f}% line coverage; freshness and whole-project scope are unverified.",
                        f"finding:{finding.id}",
                    )
                )
            else:
                invalid += 1
    checked = _status(analyzers, "tests_docs_discovery") == "completed" or bool(
        tests or coverage_findings
    )
    if percentages:
        minimum = min(percentages)
        level = (
            1
            if minimum < 20
            else 2
            if minimum < 50
            else 3
            if minimum < 80
            else 4
            if minimum < 90
            else 5
        )
        if invalid and level >= 4:
            level = None
        summary = f"The lowest supplied line-coverage result is {minimum:.1f}% across {len(percentages)} readable artifact(s). These are not combined into a whole-project percentage."
        action = "Add tests around uncovered important behavior, rerun the suites and publish current coverage artifacts with their exact scope."
    elif (
        checked
        and not tests
        and not coverage_findings
        and (reason := content_profile_reason(items))
    ):
        return PriorityAssessment(
            "testing.coverage_evidence",
            "Test coverage evidence",
            None,
            reason,
            "No testing action is needed for content. If code is added, add tests with it.",
            "Not graded: the metric does not apply to a content repository.",
            None,
            _references([], ["tests_docs_discovery"]),
            "Measured documentation and source-code line shares; no test-path clue or "
            "coverage artifact was found.",
            "medium",
            RUBRICS["testing.coverage_evidence"],
            not_applicable_reason=reason,
        )
    elif checked:
        level = 3 if tests else 2
        summary = (
            f"{sum(len(finding.evidence) for finding in tests)} test-path clues were found, but no usable line-coverage artifact was supplied."
            if tests
            else "No conventional tests or usable coverage artifacts were found in the checked scope; tests may be maintained elsewhere."
        )
        action = "Confirm the real test suites, run them with coverage and save machine-readable results. Test filenames do not show whether tests pass."
    else:
        level, summary = None, "Test discovery and usable coverage results are unavailable."
        action = "Run test discovery and provide current coverage artifacts before judging the testing gap."
    return _assessment(
        "testing.coverage_evidence",
        "Test coverage evidence",
        level,
        summary,
        action,
        _references([*tests, *coverage_findings], ["tests_docs_discovery"]),
        f"{len(percentages)}/{artifact_count} supported coverage artifacts readable; tests are not executed by CodeSpyglass.",
        confidence="medium" if checked else "unknown",
        examples=examples,
    )


# Path fragments that mark conventional CI configuration (also used by the insight builder).
CI_PATH_MARKERS = (
    ".github/workflows/",
    ".azure/",
    "azure-pipelines",
    ".gitlab-ci",
    "jenkinsfile",
    ".circleci/",
    ".buildkite/",
)


def _ci(
    sources: Sequence[SourceAnalysis],
    findings: Sequence[Finding],
    analyzers: Sequence[AnalyzerStatus],
) -> PriorityAssessment:
    sources = [source for source in sources if source.language == "ci"]
    artifacts = [finding for finding in findings if finding.id == "PROCESS-ARTIFACTS-001"]
    evidence = [
        item
        for finding in artifacts
        for item in finding.evidence
        if any(marker in (item.path or "").casefold() for marker in CI_PATH_MARKERS)
    ]
    paths = {source.path for source in sources} | {item.path for item in evidence}
    candidate_findings = [
        finding
        for finding in findings
        if finding.category == "security" and any(item.path in paths for item in finding.evidence)
    ]
    kinds = {
        item.kind
        for finding in findings
        if finding.category == "process_evidence"
        for item in finding.evidence
    }
    verified = {"ci_required_checks_verified", "ci_successful_test_run"} <= kinds
    parsed = sum(source.status == "completed" for source in sources)
    checked = _status(analyzers, "process_artifacts") == "completed" or bool(paths)
    if candidate_findings:
        level = _candidate_level(candidate_findings)
        summary = "Selected workflow permission settings need review before relying on the delivery guardrails."
        action = "Restrict workflow/token permissions to what each job needs and verify how untrusted changes are handled."
    elif verified and parsed == len(sources) and sources:
        level, summary = (
            5,
            "Recognized workflow configuration and evidence of successful required test checks are both available.",
        )
        action = "Keep required checks enforced and retain current run evidence."
    elif sources and parsed == len(sources):
        level, summary = (
            4,
            f"{parsed} CI configuration file(s) were checked. Passing runs and enforced branch checks are not verified.",
        )
        action = "Confirm tests run on every change and passing checks are required before merge."
    elif paths:
        level, summary = (
            3,
            f"{len(paths)} conventional CI configuration path(s) are visible, but the checks are incomplete.",
        )
        action = "Review unsupported workflow files and verify that build/test jobs are enabled and required."
    elif checked:
        level, summary = (
            2,
            "No conventional CI configuration was found in the checked scope. It may be managed outside this checkout.",
        )
        action = "Confirm the actual build/test pipeline, then add or link configuration and required-check evidence."
    else:
        level, summary = None, "CI configuration evidence is unavailable."
        action = (
            "Include workflow configuration in scope and verify the required build/test checks."
        )
    return _assessment(
        "delivery.ci_evidence",
        "Build and test automation",
        level,
        summary,
        action,
        _references([*artifacts, *candidate_findings], ["process_artifacts"]),
        f"{parsed}/{len(sources)} recognized workflow files checked; configuration does not prove execution.",
        confidence="medium" if checked else "unknown",
        examples=_candidate_examples(candidate_findings),
    )


def _documentation(
    findings: Sequence[Finding], analyzers: Sequence[AnalyzerStatus]
) -> PriorityAssessment:
    docs = [finding for finding in findings if finding.id == "DOCS-DISCOVERED-001"]
    paths = {item.path for finding in docs for item in finding.evidence if item.path}
    stems = {PurePosixPath(path).stem.casefold() for path in paths}
    readme = any(stem.startswith("readme") for stem in stems)
    architecture = any("architect" in stem for stem in stems)
    development = bool(
        stems & {"development", "contributing", "developer", "getting-started", "setup"}
    )
    operations = any(
        any(word in stem for word in ("runbook", "operations", "recovery", "deployment"))
        for stem in stems
    )
    checked = _status(analyzers, "tests_docs_discovery") == "completed" or bool(docs)
    if not checked:
        level, summary = None, "Documentation discovery was unavailable."
        action = "Include the README and development/operations documentation in scan scope."
    else:
        level = (
            5
            if all((readme, architecture, development, operations))
            else 4
            if readme and len(paths) > 1
            else 3
            if paths
            else 2
        )
        summary = f"{len(paths)} conventional documentation path(s) found. " + (
            "README, architecture, development and operations entry points are all discoverable."
            if level == 5
            else "One or more README, architecture, development or operations entry points still need to be made easy to find."
        )
        action = "Provide short, linked instructions for setup, architecture, deployment and recovery. Have a new maintainer follow them; filenames do not establish accuracy."
    examples = [
        PriorityExample(
            _path(path),
            None,
            "Documentation entry point; content accuracy and freshness need review.",
            "finding:DOCS-DISCOVERED-001",
        )
        for path in sorted(paths)[:10]
    ]
    return _assessment(
        "documentation.entry_points",
        "Documentation entry points",
        level,
        summary,
        action,
        _references(docs, ["tests_docs_discovery"]),
        "Conventional filenames/paths only; content quality and freshness are not graded.",
        confidence="medium" if checked else "unknown",
        examples=examples,
    )


def _secrets(
    findings: Sequence[Finding], analyzers: Sequence[AnalyzerStatus]
) -> PriorityAssessment:
    candidates = [
        finding
        for finding in findings
        if finding.id == "REPO-SECRETFILE-001" or finding.id.startswith("SEC-SECRET-")
    ]
    count = len({item.path for finding in candidates for item in finding.evidence if item.path})
    checked = _status(analyzers, "repository_hygiene") == "completed"
    if candidates:
        level = _candidate_level(candidates)
        summary = f"{count} file path(s) need secret-handling review. A secret-like filename is not proof that a credential was exposed."
        action = "Check that local secret files stay out of version control and use injected credentials. Rotate credentials if a real exposure is confirmed."
    elif checked:
        level, summary = (
            5,
            "No selected secret-like filenames were found in the checked scope; file contents were not certified secret-free.",
        )
        action = "Keep local configuration out of version control and run a dedicated content secret scanner."
    else:
        level, summary = None, "Secret-file discovery is unavailable."
        action = (
            "Run repository hygiene checks and a dedicated secret scan before judging exposure."
        )
    examples = [
        PriorityExample(
            _path(item.path),
            None,
            "Filename suggests local secret/configuration handling; contents were not inspected.",
            f"finding:{finding.id}",
        )
        for finding in candidates
        for item in finding.evidence
    ][:10]
    return _assessment(
        "security.secret_files",
        "Secret-like files",
        level,
        summary,
        action,
        _references(candidates, ["repository_hygiene"]),
        "Filename candidates only; real exposure and tracked status require confirmation.",
        confidence="medium" if candidates or checked else "unknown",
        examples=examples,
    )


def _review_part(review: Mapping[str, Any] | None, key: str) -> Mapping[str, Any] | None:
    if not isinstance(review, Mapping):
        return None
    part = review.get(key)
    return part if isinstance(part, Mapping) else None


def _review_unavailable(review: Mapping[str, Any] | None) -> str:
    reason = review.get("reason") if isinstance(review, Mapping) else None
    return str(reason) if reason else "The check did not run in this scan."


def _rows(part: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    rows = part.get("findings")
    return [row for row in rows if isinstance(row, Mapping)] if isinstance(rows, list) else []


def _row_line(row: Mapping[str, Any]) -> int | None:
    line = row.get("line")
    return line if type(line) is int and line > 0 else None


_ORIGIN_WORDS = {"vendored": "vendored", "generated": "generated", "unknown": "unknown origin"}


def _origin_note(row: Mapping[str, Any], prefix: str = ", ") -> str:
    """``, vendored`` for rows outside team code; empty for team code and older rows."""
    word = _ORIGIN_WORDS.get(str(row.get("origin")))
    return f"{prefix}{word}" if word else ""


def _origin_breakdown(counts: object, key: str) -> str:
    """`` (3 team code, 2 vendored)`` from a complete per-origin count, when any is not team."""
    values = counts.get(key) if isinstance(counts, Mapping) else None
    if not isinstance(values, Mapping) or not any(
        values.get(origin) for origin in ("vendored", "generated", "unknown")
    ):
        return ""
    labels = {
        "team": "team code",
        "vendored": "vendored",
        "generated": "generated",
        "unknown": "unknown origin",
    }
    return (
        " ("
        + ", ".join(
            f"{values[origin]} {label}" for origin, label in labels.items() if values.get(origin)
        )
        + ")"
    )


_SECRET_COUNT_KEYS = (
    "total", "live_looking", "live_looking_confirmed", "named_like_secret", "development_default",
    "placeholder_or_test",
)  # fmt: skip


def _secret_counts(part: Mapping[str, Any], rows: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """The scanner's complete counts, one per credential.

    The row list is capped, so it is counted only when the complete counts are absent or do
    not fit the rows.
    """
    counts = part.get("counts")
    if isinstance(counts, Mapping):
        found = {key: counts.get(key) for key in _SECRET_COUNT_KEYS}
        if all(type(value) is int for value in found.values()) and counts["total"] >= len(rows):
            return {key: int(counts[key]) for key in _SECRET_COUNT_KEYS}
    live = [row for row in rows if row.get("live_looking") is True]
    kinds = Counter(str(row.get("assessment")) for row in rows)
    named, default = kinds["named_like_secret"], kinds["development_default"]
    return {
        "total": len(rows),
        "live_looking": len(live),
        "live_looking_confirmed": sum(_is_confirmed(row) for row in live),
        "named_like_secret": named,
        "development_default": default,
        "placeholder_or_test": len(rows) - len(live) - named - default,
    }


def _other_places(row: Mapping[str, Any]) -> str:
    """``; also in b.yml:4, c.yml:9``: every other listed file that holds the same value."""
    total, places = row.get("location_count"), row.get("locations")
    if type(total) is not int or total < 2 or not isinstance(places, list):
        return ""
    files = {str(row.get("path")): ""}
    for item in places:
        files.setdefault(str(item.get("path")), f"{item.get('path')}:{item.get('line')}")
    named = [name for name in files.values() if name]
    more = total - 1 - len(named)
    if not named:
        return f"; also at {more} more place(s) in this file"
    return "; also in " + ", ".join(named) + (f" and {more} more" if more > 0 else "")


def _is_confirmed(row: Mapping[str, Any]) -> bool:
    return row.get("confidence") == "confirmed_pattern"


def _is_connection(row: Mapping[str, Any]) -> bool:
    return row.get("basis") == "connection_password"


def _is_provider(row: Mapping[str, Any]) -> bool:
    """A documented key format or a private key, not a password in a connection address."""
    return row.get("live_looking") is True and _is_confirmed(row) and not _is_connection(row)


def _connection_counts(
    part: Mapping[str, Any], rows: Sequence[Mapping[str, Any]]
) -> tuple[int, int]:
    """Live-looking connection passwords for (public or unknown, internal) hosts."""
    counts = part.get("counts")
    if isinstance(counts, Mapping):
        found = counts.get("connection_public"), counts.get("connection_internal")
        if type(found[0]) is int and type(found[1]) is int:
            return found[0], found[1]
    live = [row for row in rows if row.get("live_looking") is True and _is_connection(row)]
    internal = sum(row.get("exposure") == "internal" for row in live)
    return len(live) - internal, internal


def _provider_origins(part: Mapping[str, Any]) -> str:
    """``: 1 in team code, 2 only in vendored code, ...`` when any lies outside team code."""
    counts = part.get("counts")
    by_origin = counts.get("credential_by_origin") if isinstance(counts, Mapping) else None
    if not isinstance(by_origin, Mapping):
        return ""
    words = {
        "team": "in team code",
        "generated": "in generated code",
        "unknown": "in code of unknown origin",
        "vendored": "only in vendored code, probably upstream example material",
    }
    if not any(by_origin.get(origin) for origin in words if origin != "team"):
        return ""
    return ": " + ", ".join(
        f"{by_origin[origin]} {text}" for origin, text in words.items() if by_origin.get(origin)
    )


def _secret_summary(part: Mapping[str, Any], rows: Sequence[Mapping[str, Any]]) -> str:
    """Confirmed credentials first; guesses are separate figures, never one mixed total."""
    counts = _secret_counts(part, rows)
    public, internal = _connection_counts(part, rows)
    provider = max(counts["live_looking_confirmed"] - public - internal, 0)
    marked = sum(bool(row.get("corroborated_by")) for row in rows if _is_provider(row))
    random = counts["live_looking"] - counts["live_looking_confirmed"]
    if provider:
        first = (
            f"{provider} confirmed credential pattern(s)"
            + (f" ({marked} corroborated by another scanner)" if marked else "")
            + _provider_origins(part)
        )
    elif public or internal:
        first = "No confirmed provider credential was found"
    else:
        first = "No confirmed credential was found"
    found = [
        first,
        *(
            f"{count} {words}"
            for count, words in (
                (public, "password(s) in a connection address to a public host"),
                (internal, "password(s) in a connection address to an internal host"),
                (random, "random-looking value(s) under a secret-like name, to check"),
            )
            if count
        ),
    ]
    rest = [
        f"{counts[key]} {words}"
        for key, words in (
            ("named_like_secret", "value(s) named like a secret, to check"),
            ("development_default", "development default(s)"),
            ("placeholder_or_test", "in tests or examples, or a placeholder"),
        )
        if counts[key]
    ]
    return "; ".join([*found, *rest]) + (
        f" (the {len(rows)} highest-priority are listed)" if len(rows) < counts["total"] else ""
    )


# The brief lists an action that starts with this even at level 4, where only guesses remain.
SECRETS_TO_CHECK = "Confirm privately whether each listed value grants access."
_STAYS_IN_HISTORY = "it stays readable there after it is removed from the working tree"


def _rotate_action(others: bool) -> str:
    return (
        "Rotate or revoke each confirmed credential first and load the new one from a secret "
        "store. Then purge the old value from Git history, because "
        f"{_STAYS_IN_HISTORY}."
        + (
            " The other values need a check first: rotate one only if it grants access."
            if others
            else ""
        )
    )


def _check_action(live: Sequence[Mapping[str, Any]]) -> str:
    """Steps in proportion to the evidence; no history rewrite for an unconfirmed value."""
    connections = [row for row in live if _is_connection(row)]
    internal = [row for row in connections if row.get("exposure") == "internal"]
    steps = [SECRETS_TO_CHECK]
    if len(connections) > len(internal):
        steps.append("Start with the password(s) for a public host.")
    steps.append("If a value grants access, rotate it and load it from a secret store.")
    if internal:
        steps.append("For a password to an internal host, move it to a secret and change it.")
    if any(row.get("basis") == "random_value" for row in live):
        steps.append("Some random-looking values are ordinary identifiers and need nothing.")
    if any(map(_is_provider, live)):
        steps.append(
            "If a confirmed credential pattern proves valid, also purge it from Git history, "
            f"because {_STAYS_IN_HISTORY}."
        )
    steps.append("Leave a local default as it is, or mark it as one.")
    return " ".join(steps)


def _start_order(row: Mapping[str, Any]) -> tuple[Any, ...]:
    """Where to start: confirmed patterns, then guesses; team code before copied code."""
    live = row.get("live_looking") is True
    origins = ("team", "unknown", "generated", "vendored")
    origin = str(row.get("origin", "unknown"))
    return (
        not (live and _is_confirmed(row)),
        not live,
        row.get("assessment") != "development_default",
        origins.index(origin) if origin in origins else 1,
        not _is_provider(row),
        row.get("exposure") == "internal",
    )


def exposed_secrets(review: Mapping[str, Any] | None) -> PriorityAssessment:
    """Graded only from rows the native scanner produced; values are never present."""
    part = _review_part(review, "secrets")
    metric, title = "security.exposed_secrets", "Secrets in code and history"
    refs = ["analyzer:secret_history", "analyzer:secret_scan"]
    if part is None:
        return _assessment(
            metric,
            title,
            None,
            f"Secret content scan unavailable: {_review_unavailable(review)} No green rating is assigned.",
            "Run the scan with the security section selected to check file contents and Git history for credentials.",
            refs if isinstance(review, Mapping) else [],
            "Not scanned.",
            confidence="unknown",
        )
    rows = _rows(part)
    live = [row for row in rows if row.get("live_looking") is True]
    # A name alone is not evidence, so those rows are listed to check and never graded.
    graded = [row for row in rows if row.get("assessment") != "named_like_secret"]
    working = _review_part(part, "working_tree") or {}
    history = _review_part(part, "history") or {}
    history_complete = history.get("state") in {"completed", "no_commits"}
    level: int | None
    provider = {row.get("severity") for row in rows if _is_provider(row)}
    if "critical" in provider:
        level = 1
    elif "high" in provider:
        level = 2
    elif any(map(_is_confirmed, live)):
        level = 3
    elif graded:  # random-looking values are guesses to check, never a top risk on their own
        level = 4
    elif working.get("status") != "completed":
        level = None
    else:
        level = 5 if history_complete else 4
    if level is None and not rows:
        summary = "The working-tree secret scan was incomplete and found no candidate; no green rating is assigned."
    elif rows:
        summary = " ".join(
            [
                _secret_summary(part, rows)
                + _origin_breakdown(part.get("counts"), "by_origin")
                + ".",
                *comparison_text(part),
                (
                    "A value in several places is counted once, and rated the same in team, vendored, "
                    "generated or unknown-origin code. Values are never recorded; a match is not "
                    "proof a credential is valid."
                ),
                *(
                    ["The working-tree scan was partial, so these counts are a lower bound."]
                    if working.get("status") == "partial"
                    else []
                ),
            ]
        )
    else:
        summary = "No secret candidate in the working tree. " + str(history.get("message", ""))
    to_check = [
        row for row in graded if row.get("assessment") in {"credential", "development_default"}
    ]
    if level is not None and level <= 2:
        action = _rotate_action(any(not _is_provider(row) for row in live))
    elif to_check:
        action = _check_action(live)
    elif rows:
        action = "Check the listed rows privately, move any real credential to a secret store, keep real values out of examples and scan the full history before release."
    else:
        action = "Keep secret scanning in CI or push protection, and scan the full history before release."
    examples = [
        PriorityExample(
            _path(str(row.get("path") or "")),
            _row_line(row),
            f"{row.get('title')} ("
            + ("Git history" if row.get("source") == "history" else "working tree")
            + _origin_note(row)
            + "); "
            + secret_assessment(row)
            + (f", {secret_basis(row)}" if row.get("live_looking") is True else "")
            + _other_places(row)
            + "; the value is not recorded.",
            f"finding:{row.get('rule_id')}",
        )
        for row in sorted(rows, key=_start_order)[:10]
    ]
    return _assessment(
        metric,
        title,
        level,
        summary,
        action,
        sorted({*refs, *(f"finding:{row.get('rule_id')}" for row in rows)}),
        f"{working.get('files_scanned', 0)} working-tree text file(s). "
        f"{history.get('message', 'History state unknown.')}",
        confidence="medium" if level is not None else "unknown",
        examples=examples,
    )


def _cryptography(review: Mapping[str, Any] | None) -> PriorityAssessment:
    part = _review_part(review, "cryptography")
    metric, title = "security.cryptography", "Cryptography at risk"
    if part is None:
        return _assessment(
            metric,
            title,
            None,
            f"Cryptography review unavailable: {_review_unavailable(review)} No green rating is assigned.",
            "Run the scan with the security section selected to inventory cryptographic use.",
            ["analyzer:crypto_review"] if isinstance(review, Mapping) else [],
            "Not scanned.",
            confidence="unknown",
        )
    rows = _rows(part)
    risky = [row for row in rows if row.get("category") in {"weak", "quantum_vulnerable"}]
    real = [row for row in risky if row.get("test_or_example") is not True]
    # Grading rule by origin: weak crypto in team code (and in unknown-origin code, which is
    # never assumed to be someone else's) keeps the team-code levels; in vendored or
    # generated copies it is at most level 4, with an update-upstream/regenerate action.
    weak_all = [row for row in real if row.get("category") == "weak"]
    weak = [row for row in weak_all if row.get("origin") not in UPSTREAM_ORIGINS]
    weak_upstream = [row for row in weak_all if row.get("origin") in UPSTREAM_ORIGINS]
    level: int | None
    if any(row.get("severity") == "high" for row in weak):
        level = 2
    elif weak:
        level = 3
    elif risky:
        level = 4
    elif part.get("status") == "completed":
        level = 5
    else:
        level = None
    quantum = sum(row.get("category") == "quantum_vulnerable" for row in real)
    if level is None:
        summary = (
            "The cryptography review was incomplete and found no candidate; no green rating is assigned."
            if part.get("files_scanned")
            else "No applicable source or configuration file was checked; no green rating is assigned."
        )
    elif risky:
        summary = (
            f"{len(weak_all)} weak or deprecated use(s) and {quantum} quantum-vulnerable use(s) "
            f"outside tests and examples; {len(risky) - len(real)} more in test or example paths"
            + _origin_breakdown(part.get("counts"), "by_origin")
            + ". "
            + (
                f"{len(weak_upstream)} weak use(s) are in vendored or generated code and rated "
                "at most level 4. "
                if weak_upstream
                else ""
            )
            + "Quantum-vulnerable use is a migration-planning item, not broken today."
        )
    else:
        summary = (
            "No weak or quantum-vulnerable use matched the catalogue's rules in the checked files."
        )
    if weak:
        action = "Replace each weak use with the named replacement, keep TLS verification on and move keys out of code; add quantum-vulnerable uses to a post-quantum migration plan."
    elif risky:
        action = "Record quantum-vulnerable public-key uses in a cryptographic inventory and plan hybrid or post-quantum migration as platform support lands."
    else:
        action = "Keep the cryptographic inventory current as dependencies and guidance change."
    if weak_upstream:
        action += " For weak uses in vendored code, update or replace the upstream copy with a fixed release; for generated code, fix the generator or its source and regenerate."
    ordered = sorted(
        risky,
        key=lambda row: (
            row.get("test_or_example") is True,
            row.get("origin") in UPSTREAM_ORIGINS,
            row.get("category") != "weak",
            {"high": 0, "medium": 1}.get(str(row.get("severity")), 2),
        ),
    )
    examples = [
        PriorityExample(
            _path(str(row.get("path") or "")),
            _row_line(row),
            f"{row.get('algorithm')}: "
            + (
                "quantum-vulnerable, plan migration"
                if row.get("category") == "quantum_vulnerable"
                else "weak or deprecated"
            )
            + ("; test or example path" if row.get("test_or_example") is True else "")
            + _origin_note(row, prefix="; "),
            f"finding:{row.get('rule_id')}",
        )
        for row in ordered[:10]
    ]
    catalogue = _review_part(part, "catalogue") or {}
    return _assessment(
        metric,
        title,
        level,
        summary,
        action,
        sorted({"analyzer:crypto_review", *(f"finding:{row.get('rule_id')}" for row in risky)}),
        f"{part.get('files_scanned', 0)} source/configuration file(s) checked with catalogue "
        f"{catalogue.get('version', 'unknown')} ({catalogue.get('reviewed', 'unknown')}).",
        confidence="medium" if level is not None else "unknown",
        examples=examples,
    )


def _limited_candidates(
    metric_id: str, title: str, candidates: Sequence[Finding], action: str, unavailable: str
) -> PriorityAssessment:
    count = sum(len(finding.evidence) for finding in candidates)
    return _assessment(
        metric_id,
        title,
        _candidate_level(candidates) if candidates else None,
        f"{count} source review candidate(s) need confirmation in their real context."
        if candidates
        else unavailable,
        action,
        _references(candidates),
        "Selected static patterns only; a clean whole-product result is not established.",
        confidence="medium" if candidates else "unknown",
        examples=_candidate_examples(candidates),
    )


def _analysis_coverage(sources: Sequence[SourceAnalysis]) -> PriorityAssessment:
    project = _project_sources(sources)
    complete = sum(source.status == "completed" for source in project)
    total = len(project)
    if total:
        ratio = complete / total
        level = (
            1
            if ratio < 0.25
            else 2
            if ratio < 0.75
            else 3
            if ratio < 0.95
            else 4
            if ratio < 1
            else 5
        )
        summary = f"{complete}/{total} selected project-source files completed every supported check; {total - complete} need follow-up."
    else:
        level, summary = None, "No selected project-source analysis records are available."
    return _assessment(
        "analysis.source_coverage",
        "Checks still to complete",
        level,
        summary,
        "Review parser/size/dialect gaps and run missing supported checks. Keep generated/vendor code separate from project-function priorities.",
        sorted({f"analyzer:language.{source.language}" for source in project}),
        f"{len(sources) - total} generated/vendor/unknown-origin file(s) kept outside this project-source completeness rating.",
        confidence="high" if total else "unknown",
        kind="analysis",
        examples=[
            PriorityExample(
                _path(source.path),
                None,
                "One or more supported checks could not complete.",
                f"analyzer:language.{source.language}",
            )
            for source in project
            if source.status != "completed"
        ][:10],
    )


def refresh_exposed_secrets(
    assessments: Sequence[PriorityAssessment], review: Mapping[str, Any] | None
) -> list[PriorityAssessment]:
    """Rebuild the secrets row after another scanner's results were compared with it."""
    fresh = exposed_secrets(review)
    return [
        fresh if item.metric_id == fresh.metric_id and item.coverage != NOT_REQUESTED else item
        for item in assessments
    ]


def build_priority_assessments(
    *,
    items: Sequence[FileInventory] = (),
    findings: Sequence[Finding] = (),
    analyzers: Sequence[AnalyzerStatus] = (),
    dependencies: Sequence[Dependency] = (),
    vulnerabilities: Sequence[Vulnerability] = (),
    package_licenses: Sequence[PackageLicense] = (),
    declared_package_licenses: Sequence[DeclaredPackageLicense] = (),
    language_analysis: Sequence[SourceAnalysis] = (),
    secrets_crypto: Mapping[str, Any] | None = None,
) -> list[PriorityAssessment]:
    """Build deterministic priorities from measured evidence, without changing raw results."""
    assessments = [
        _dependencies(dependencies, vulnerabilities, analyzers),
        *_callables(language_analysis, findings),
        _source_patterns(language_analysis, findings, analyzers, infrastructure=False),
        _licenses(dependencies, package_licenses, analyzers),
        _testing(findings, analyzers, items),
        _ci(language_analysis, findings, analyzers),
        _documentation(findings, analyzers),
        _secrets(findings, analyzers),
        exposed_secrets(secrets_crypto),
        _cryptography(secrets_crypto),
        _source_patterns(language_analysis, findings, analyzers, infrastructure=True),
        _limited_candidates(
            "data.type_review",
            "Data types to review",
            [finding for finding in findings if finding.id == "DATA-TYPE-REVIEW-001"],
            "Confirm what the flagged fields store. Use suitable precision for monetary values and test rounding/storage behavior.",
            "No domain-validated field-type assessment is available; selected naming clues cannot establish data correctness.",
        ),
        _limited_candidates(
            "frontend.accessibility",
            "Accessibility barriers to review",
            [
                finding
                for finding in findings
                if finding.id
                in {
                    "FRONTEND-ACCESSIBILITY-HTML-IMG-ALT-001",
                    "FRONTEND-ACCESSIBILITY-HTML-FORM-NAME-001",
                    "FRONTEND-ACCESSIBILITY-HTML-IMAGE-LINK-NAME-001",
                }
            ],
            "Check the affected rendered pages, repair accessible names/alternatives and verify keyboard and assistive-technology behavior.",
            "Static source checks do not establish accessibility of the rendered application; a page-level audit is still needed.",
        ),
        _analysis_coverage(language_analysis),
        PriorityAssessment(
            "context.inventory",
            "Project size and scope",
            None,
            f"{len(items)} inventoried files and {sum(item.loc for item in items)} nonblank physical lines describe size, not risk.",
            "Use size and language mix to understand scope; do not treat LOC or resource counts as a quality grade.",
            "No five-point risk target applies to a descriptive size count.",
            None,
            [],
            "Inventory scope only.",
            "high" if items else "unknown",
            [],
            kind="context",
        ),
    ]
    if (
        _status(analyzers, "git_history") in {None, "skipped", "failed"}
        and _status(analyzers, "repository_activity") != "completed"
    ):
        assessments.append(
            PriorityAssessment(
                "context.activity",
                "Repository history",
                None,
                "Repository activity is unavailable for the selected scan root.",
                "Scan each Git repository separately to obtain scoped history; developer identity tracking requires an encryption seed.",
                "Provide repository-level history before drawing delivery/activity conclusions.",
                None,
                ["analyzer:git_history"] if _status(analyzers, "git_history") is not None else [],
                "No activity result for this root.",
                "unknown",
                [],
                kind="context",
            )
        )
    return sorted(
        assessments,
        key=lambda item: (
            {"product": 0, "analysis": 1, "context": 2}[item.kind],
            item.level or 6,
            item.metric_id,
        ),
    )
