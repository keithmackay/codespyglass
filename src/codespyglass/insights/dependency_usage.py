"""Which project files use each vulnerable package, and which direct dependency brings it in.

Level 1 joins advisory matches to the files that import the package (from the shared
import scan). Level 2 reads lockfile edges to classify each match as direct,
transitive or unknown and to name the direct dependencies through which it arrives.
Only relative paths, package names, line numbers and counts are stored.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from codespyglass.advisory_severity import display_bucket
from codespyglass.analyzers.lock_graph import LockGraph, build_lock_graph, ecosystem_key, name_key
from codespyglass.composition_graph import _project
from codespyglass.insights.delivery import _TEST_PATH
from codespyglass.insights.import_packages import (
    CONFIDENCE_LABELS,
    PackageImport,
    PackageIndex,
    map_imports,
)
from codespyglass.insights.module_graph import ImportScan
from codespyglass.insights.path_roles import is_tooling_config

CONTRACT_VERSION = "1.0"
MAX_FILES_PER_PACKAGE = 30
MAX_INTRODUCERS = 5
MAX_RESPONSIBLE = 60
SEVERITIES = ("critical", "high", "medium", "low", "unknown")
EVIDENCE_ANCHOR = "dependency-responsible"
LIMITATIONS = [
    (
        "An import shows that a file uses a package, not that it calls the vulnerable code; "
        "reachability of the affected function was not analysed."
    ),
    (
        "No importing file found is not proof of non-use: dynamic imports, dependency "
        "injection, reflection, configuration-driven loading, plugins and build-only tools "
        "are not visible to static import reading."
    ),
    (
        "Namespace-prefix matches (C#, Java/Kotlin/Scala, PHP) are likely, not certain: a "
        "namespace does not uniquely identify a package."
    ),
    (
        "The Python import-name table is a small curated list; unlisted mismatches are "
        "reported as not matched rather than guessed."
    ),
    (
        "Direct/transitive comes from lockfile edges. Formats without edges (go.mod, plain "
        "requirements.txt, pom.xml, .csproj) give 'unknown' or a path-less answer."
    ),
    (
        "A transitive match reachable through several direct dependencies is listed under "
        "each; headline totals count each advisory match once."
    ),
]


def usage_key(ecosystem: str, name: str, version: str) -> str:
    """Stable key joining an advisory row to its package-usage entry."""
    system = ecosystem_key(ecosystem)
    return f"{system}:{name_key(system, name)}@{version}"


def package_key(ecosystem: str, name: str) -> str:
    system = ecosystem_key(ecosystem)
    return f"{system}:{name_key(system, name)}"


def severity_bucket(value: object) -> str:
    return display_bucket(value)


def _match_severities(vulnerabilities: Sequence[Mapping[str, Any]]) -> dict[str, list[str]]:
    """One severity per advisory match, keyed by package version.

    Records that share an identifier through their aliases (a GHSA and a PYSEC record of
    one CVE) are one match, counted at the worst rating any of them carries: the same
    grouping the headline's distinct package-version/advisory count uses.
    """
    parent: dict[str, str] = {}

    def find(value: str) -> str:
        parent.setdefault(value, value)
        while parent[value] != value:
            parent[value] = parent[parent[value]]
            value = parent[value]
        return value

    def identifiers(row: Mapping[str, Any]) -> list[str]:
        values = [row.get("advisory_id"), *(row.get("aliases") or [])]
        return sorted({value.upper() for value in values if isinstance(value, str) and value})

    for row in vulnerabilities:
        found = identifiers(row)
        if found:
            first = find(found[0])
            for value in found[1:]:
                parent[find(value)] = first
    groups: dict[tuple[str, str], list[str]] = {}
    for row in vulnerabilities:
        key = usage_key(str(row.get("ecosystem")), str(row.get("package")), str(row.get("version")))
        advisory = str(row.get("advisory_id") or "").upper()
        groups.setdefault((find(advisory), key), []).append(severity_bucket(row.get("severity")))
    severities: dict[str, list[str]] = defaultdict(list)
    for (_, key), values in groups.items():
        severities[key].append(min(values, key=SEVERITIES.index))
    return severities


def _paths(row: Mapping[str, Any]) -> list[str]:
    values = [row.get("source_path"), *(row.get("source_paths") or [])]
    return list(dict.fromkeys(str(value) for value in values if isinstance(value, str) and value))


def _governing(path: str, directories: Iterable[str]) -> str | None:
    """The nearest lockfile directory above a file (one lockfile governs a subtree)."""
    best: str | None = None
    for directory in directories:
        inside = directory == "." or path.startswith(directory + "/")
        if inside and (best is None or len(directory) > len(best)):
            best = directory
    return best


def _import_index(
    found: Sequence[PackageImport],
    imports: ImportScan,
    lock_dirs: Mapping[str, set[str]],
    wanted: set[str],
) -> dict[str, dict[str, Any]]:
    by_package: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for item in found:
        key = f"{item.ecosystem}:{item.package}"
        if key not in wanted:
            continue
        files = by_package[key]
        record = files.get(item.path)
        if record is None:
            files[item.path] = {
                "path": item.path,
                "line": item.line,
                "test": bool(_TEST_PATH.search(item.path)),
                "tooling": not _TEST_PATH.search(item.path) and is_tooling_config(item.path),
                "module": imports.assigned.get(item.path, ("", "", ""))[0] or None,
                "confidence": item.confidence,
                "type_only": item.type_only,
                "scope": _governing(item.path, lock_dirs.get(item.ecosystem, ())),
            }
        else:
            record["line"] = min(record["line"], item.line)
            record["type_only"] = record["type_only"] and item.type_only
    index: dict[str, dict[str, Any]] = {}
    for key, files in sorted(by_package.items()):
        ordered = sorted(files.values(), key=lambda row: (row["test"], row["tooling"], row["path"]))
        confidences = {row["confidence"] for row in ordered}
        index[key] = {
            "total": len(ordered),
            "production": sum(not row["test"] and not row["tooling"] for row in ordered),
            "test": sum(row["test"] for row in ordered),
            "tooling": sum(row["tooling"] for row in ordered),
            "confidence": next(
                (
                    label
                    for label in ("namespace-prefix", "mapped", "exact")
                    if label in confidences
                ),
                "exact",
            ),
            "files": ordered[:MAX_FILES_PER_PACKAGE],
        }
    return index


def _import_summary(index: Mapping[str, Mapping[str, Any]], key: str) -> dict[str, int]:
    row = index.get(key) or {}
    return {name: int(row.get(name) or 0) for name in ("total", "production", "test", "tooling")}


def _project_of(directory: str, structure: Mapping[str, Any]) -> str:
    probe = "__codespyglass_probe__" if directory == "." else directory + "/__codespyglass_probe__"
    return _project(probe, dict(structure))[1]


def build_dependency_usage(
    root: Path,
    payload: Mapping[str, Any],
    imports: ImportScan,
) -> dict[str, Any]:
    """Join advisory matches to importing files and to the direct dependencies behind them."""
    dependencies = [row for row in payload.get("dependencies") or [] if isinstance(row, dict)]
    vulnerabilities = [row for row in payload.get("vulnerabilities") or [] if isinstance(row, dict)]
    structure: Mapping[str, Any] = payload.get("project_structure") or {}
    # The same origin-independent scope as every dependency reader (codespyglass.scope).
    inventory = [str(row.get("path")) for row in payload.get("files") or [] if row.get("path")]

    lockfiles_by_version: dict[str, set[str]] = defaultdict(set)
    lock_dirs: dict[str, set[str]] = defaultdict(set)
    for row in dependencies:
        key = usage_key(str(row.get("ecosystem")), str(row.get("name")), str(row.get("version")))
        for path in _paths(row):
            lockfiles_by_version[key].add(path)
            lock_dirs[ecosystem_key(str(row.get("ecosystem")))].add(str(PurePosixPath(path).parent))
    entries: dict[str, dict[str, Any]] = {}
    for row in vulnerabilities:
        key = usage_key(str(row.get("ecosystem")), str(row.get("package")), str(row.get("version")))
        if key not in entries:
            entries[key] = {
                "key": key,
                "ecosystem": ecosystem_key(str(row.get("ecosystem"))),
                "name": str(row.get("package")),
                "version": str(row.get("version")),
                "lockfiles": sorted(lockfiles_by_version.get(key, set()) | set(_paths(row))),
            }
        else:
            entries[key]["lockfiles"] = sorted(set(entries[key]["lockfiles"]) | set(_paths(row)))

    wanted_lockfiles = {path for entry in entries.values() for path in entry["lockfiles"]}
    wanted_lockfiles |= {
        path for path in inventory if PurePosixPath(path).name.lower() == "composer.lock"
    }
    graphs: dict[str, LockGraph] = {}
    for path in sorted(wanted_lockfiles):
        graph = build_lock_graph(root, path, inventory)
        if graph is not None:
            graphs[path] = graph

    php_namespaces = {
        prefix: key for graph in graphs.values() for prefix, key in graph.namespaces.items()
    }
    index = PackageIndex.from_inventory(
        dependencies,
        php_namespaces=php_namespaces,
        rust_renames=imports.rust_renames,
        rust_local=imports.rust_local_modules,
    )
    found, coverage = map_imports(imports.externals, index)

    # Level 2: classify each vulnerable package version in every lockfile that pins it.
    responsible_keys: set[str] = set()
    for entry in entries.values():
        _classify(entry, graphs, structure)
        responsible_keys.update(
            package_key(entry["ecosystem"], row["name"]) for row in entry["_all_introducers"]
        )
    wanted = {package_key(entry["ecosystem"], entry["name"]) for entry in entries.values()}
    import_index = _import_index(found, imports, lock_dirs, wanted | responsible_keys)

    # Level 1 + responsibility totals per advisory match.
    severity_by_key = _match_severities(vulnerabilities)
    responsible: dict[tuple[str, str, str], dict[str, Any]] = {}
    summary = {
        "advisory_matches": sum(len(values) for values in severity_by_key.values()),
        "direct": 0,
        "transitive": 0,
        "unknown": 0,
        "with_production_import": 0,
        "with_test_only_import": 0,
        "with_tooling_only_import": 0,
        "without_import": 0,
        "development_only": 0,
        "traced_to_direct": 0,
    }
    for entry in entries.values():
        own = package_key(entry["ecosystem"], entry["name"])
        imported = _import_summary(import_index, own)
        entry["imports"] = imported | {"package_key": own}
        directories = {str(PurePosixPath(path).parent) for path in entry["lockfiles"]}
        files = (import_index.get(own) or {}).get("files") or []
        entry["imports"]["same_scope"] = sum(row["scope"] in directories for row in files)
        entry["imports"]["other_scope"] = len(files) - entry["imports"]["same_scope"]
        entry["lockfile_dirs"] = sorted(directories)
        severities = severity_by_key[entry["key"]]
        count = len(severities)
        entry["advisory_matches"] = count
        summary[entry["relation"]] += count
        if imported["production"]:
            summary["with_production_import"] += count
        elif imported["test"]:
            summary["with_test_only_import"] += count
        elif imported["tooling"]:
            summary["with_tooling_only_import"] += count
        else:
            summary["without_import"] += count
        if entry["development_only"]:
            summary["development_only"] += count
        introducers = entry.pop("_all_introducers")
        if introducers:
            summary["traced_to_direct"] += count
        for row in introducers:
            group = (row["project"], entry["ecosystem"], name_key(entry["ecosystem"], row["name"]))
            target = responsible.setdefault(
                group,
                {
                    "name": row["name"],
                    "ecosystem": entry["ecosystem"],
                    "project": row["project"],
                    "kinds": set(),
                    "lockfiles": set(),
                    "matches": dict.fromkeys(SEVERITIES, 0),
                    "packages": set(),
                },
            )
            if entry["key"] in target["packages"]:
                continue  # one count per advisory match, even when several paths lead here
            target["packages"].add(entry["key"])
            target["kinds"].update(row["kinds"])
            target["lockfiles"].add(row["lockfile"])
            for severity in severities:
                target["matches"][severity] += 1
        entry["introducers"] = entry["introducers"][:MAX_INTRODUCERS]
        entry["introducer_imports"] = {
            row["name"]: _import_summary(import_index, package_key(entry["ecosystem"], row["name"]))
            for row in entry["introducers"]
            if row["path"] and len(row["path"]) > 1
        }

    rows = []
    for target in responsible.values():
        matches = target["matches"]
        imported = _import_summary(import_index, package_key(target["ecosystem"], target["name"]))
        rows.append(
            {
                "name": target["name"],
                "ecosystem": target["ecosystem"],
                "project": target["project"],
                "kinds": sorted(target["kinds"]),
                "lockfiles": sorted(target["lockfiles"]),
                "matches": matches | {"total": sum(matches.values())},
                "vulnerable_packages": len(target["packages"]),
                "imports": imported,
            }
        )
    rows.sort(
        key=lambda row: (
            -row["matches"]["critical"],
            -row["matches"]["high"],
            -row["matches"]["total"],
            row["name"].casefold(),
            row["project"],
        )
    )
    distinct = {(row["ecosystem"], name_key(row["ecosystem"], row["name"])) for row in rows}
    severe = {
        (row["ecosystem"], name_key(row["ecosystem"], row["name"]))
        for row in rows
        if row["matches"]["critical"] or row["matches"]["high"]
    }
    unrated = {
        (row["ecosystem"], name_key(row["ecosystem"], row["name"]))
        for row in rows
        if row["matches"]["unknown"]
    }
    produced = {
        (row["ecosystem"], name_key(row["ecosystem"], row["name"]))
        for row in rows
        if row["imports"]["production"]
    }
    summary |= {
        "responsible_direct_dependencies": len(distinct),
        "responsible_for_critical_or_high": len(severe),
        "responsible_for_unrated": len(unrated),
        "responsible_imported_by_production": len(produced),
    }
    lockfile_rows = [
        {
            "path": graph.lockfile,
            "format": graph.format,
            "ecosystem": graph.ecosystem,
            "edges": graph.edges_available and graph.error is None,
            "direct_known": graph.direct_known and graph.error is None,
            "note": graph.error or graph.note or None,
        }
        for graph in graphs.values()
    ]
    return {
        "version": CONTRACT_VERSION,
        "status": "completed" if vulnerabilities else "no_advisory_matches",
        "summary": summary,
        "totals_basis": (
            "Headline counts count each advisory match (package version and advisory) once. "
            "A responsible direct dependency's count includes every match reachable through "
            "it, so a match reachable through several direct dependencies appears under each."
        ),
        "packages": sorted(entries.values(), key=lambda entry: entry["key"]),
        "responsible": rows[:MAX_RESPONSIBLE],
        "responsible_total": len(rows),
        "imports": import_index,
        "confidence_labels": CONFIDENCE_LABELS,
        "coverage": {
            "source_files_read": imports.files_read,
            "external_imports_seen": sum(row["imports_seen"] for row in coverage.values()),
            "by_ecosystem": coverage,
            "lockfiles": lockfile_rows,
            "lockfiles_with_edges": sum(row["edges"] for row in lockfile_rows),
            "lockfiles_without_edges": sum(not row["edges"] for row in lockfile_rows),
        },
        "caps": {
            "files_per_package": MAX_FILES_PER_PACKAGE,
            "introducers_per_package": MAX_INTRODUCERS,
            "responsible_rows": MAX_RESPONSIBLE,
        },
        "limitations": LIMITATIONS,
    }


def _display(graph: LockGraph, node: str) -> str:
    _, name, version = graph.nodes[node]
    return f"{name}@{version}" if version not in {"declared", ""} else name


def _classify(
    entry: dict[str, Any], graphs: Mapping[str, LockGraph], structure: Mapping[str, Any]
) -> None:
    """Set relation, kinds and introducers on a vulnerable package-version entry."""
    introducers: dict[tuple[str, ...], dict[str, Any]] = {}
    responsible: list[dict[str, Any]] = []
    relations: set[str] = set()
    direct_in: set[tuple[str, str]] = set()
    notes: list[str] = []
    for lockfile in entry["lockfiles"]:
        graph = graphs.get(lockfile)
        if graph is None or graph.error:
            notes.append(f"{lockfile}: {graph.error if graph else 'not a supported graph source'}")
            continue
        targets = graph.find(entry["ecosystem"], entry["name"], entry["version"])
        if not targets:
            notes.append(f"{lockfile}: package version not located in the dependency graph")
            continue
        if not graph.direct_known and not graph.edges_available:
            notes.append(f"{lockfile}: {graph.note or 'no direct/transitive data'}")
            continue
        found = graph.trace(targets)
        is_direct = any(len(path) == 1 for _, path in found)
        for root, path in found:
            owners = sorted(graph.root_owners.get(root, {graph.directory}))
            if len(path) == 1:
                direct_in.update((lockfile, owner) for owner in owners)
            project = _project_of(owners[0], structure)
            name, version = graph.nodes[root][1], graph.nodes[root][2]
            steps = [_display(graph, node) for node in path]
            kinds = sorted(graph.roots.get(root, set()))
            record = introducers.setdefault(
                (project, name, version, *steps),
                {
                    "name": name,
                    "version": version,
                    "kinds": kinds,
                    "lockfile": lockfile,
                    "lockfiles": [],
                    "project": project,
                    "path": steps,
                },
            )
            record["lockfiles"].append(lockfile)
            record["kinds"] = sorted(set(record["kinds"]) | set(kinds))
            relations.add("direct" if len(path) == 1 else "transitive")
            # A direct package is fixed by updating it; other routes stay informational.
            if len(path) == 1 or not is_direct:
                responsible.append(
                    {"name": name, "project": project, "kinds": kinds, "lockfile": lockfile}
                )
        if not found:
            if targets & graph.indirect:
                relations.add("transitive")
                notes.append(f"{lockfile}: marked indirect; {graph.note}")
            else:
                notes.append(
                    f"{lockfile}: no direct dependency reaches this version in the recorded edges"
                )
    ordered = sorted(
        introducers.values(),
        key=lambda row: (len(row["path"]), row["name"].casefold(), row["lockfile"]),
    )
    kinds = sorted({kind for row in ordered for kind in row["kinds"]})
    entry["relation"] = (
        "direct" if "direct" in relations else "transitive" if relations else "unknown"
    )
    entry["direct_in"] = [
        {"lockfile": lockfile, "folder": folder} for lockfile, folder in sorted(direct_in)
    ]
    entry["kinds"] = kinds
    entry["development_only"] = bool(kinds) and set(kinds) <= {"development"}
    entry["introducers_total"] = len(ordered)
    entry["introducers"] = ordered
    entry["_all_introducers"] = responsible
    entry["notes"] = [re.sub(r"\s+", " ", note)[:300] for note in notes[:5]]


def usage_statement(usage: Mapping[str, Any] | None) -> str | None:
    """One actionable sentence for the brief and report, or None when nothing traces."""
    summary = (usage or {}).get("summary") or {}
    traced = int(summary.get("traced_to_direct") or 0)
    direct = int(summary.get("responsible_direct_dependencies") or 0)
    if not traced or not direct:
        return None
    total = int(summary.get("advisory_matches") or 0)
    produced = int(summary.get("responsible_imported_by_production") or 0)
    lead = f"{traced:,} of {total:,}" if traced != total else f"{total:,}"
    severe = int(summary.get("responsible_for_critical_or_high") or 0)
    unrated = int(summary.get("responsible_for_unrated") or 0)
    unrated_text = f", {unrated:,} behind unrated matches" if unrated else ""
    return (
        f"{lead} advisory matches trace to {direct:,} direct "
        f"dependenc{'y' if direct == 1 else 'ies'} ({severe:,} behind critical or high "
        f"matches{unrated_text}); {produced:,} of them {'is' if produced == 1 else 'are'} imported by "
        "production code."
    )


def responsible_examples(usage: Mapping[str, Any] | None, limit: int = 3) -> list[dict[str, Any]]:
    """Top responsible direct dependencies as brief-action examples."""
    examples = []
    for row in ((usage or {}).get("responsible") or [])[:limit]:
        matches = row["matches"]
        parts = [
            f"{matches[name]} {'unrated' if name == 'unknown' else name}"
            for name in SEVERITIES
            if matches.get(name)
        ]
        imports = row["imports"]
        examples.append(
            {
                "path": row["name"],
                "line": None,
                "detail": f"direct {row['ecosystem']} dependency"
                + (f" in {row['project']}" if row["project"] != "." else "")
                + f": {matches['total']} advisory match(es) through it ("
                + ", ".join(parts)
                + f"); imported by {imports['production']} production and "
                f"{imports['test']} test file(s)"
                + (
                    f" and {imports['tooling']} build or test tooling file(s)"
                    if imports.get("tooling")
                    else ""
                ),
            }
        )
    return examples


def usage_facts(usage: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Counts only (no paths or names) for the opt-in AI narrative."""
    summary = (usage or {}).get("summary")
    return dict(summary) if isinstance(summary, Mapping) else None
