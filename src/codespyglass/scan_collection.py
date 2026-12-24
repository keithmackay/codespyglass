"""Generate nonoverlapping subproject reports and a plain-language collection index."""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from html import escape
from pathlib import Path, PurePosixPath
from typing import Any

from codespyglass.advisory_exceptions import collection_section, inherited_exception_files
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.discovery import is_excluded_path
from codespyglass.languages.source_origin import (
    generated_bundle_paths,
    generated_bundles_scope,
    record_generated_bundles,
)
from codespyglass.path_globs import matches_glob_subtree
from codespyglass.renderers.advisory_exceptions import render_exceptions
from codespyglass.renderers.csv import render_inventory_csv
from codespyglass.renderers.line_units import format_kloc
from codespyglass.report_links import SiblingReportLink, render_sibling_links
from codespyglass.subprojects import (
    Subproject,
    SubprojectDiscovery,
    build_project_composition,
    project_for_path,
)
from codespyglass.vendored_candidates import AUTOMATIC_EXCLUDE

MAX_COLLECTION_PROJECTS = 100
COLLECTION_ARTIFACT_TYPE = "codespyglass.collection"
# Collections written before the rename keep their recorded digests, so they are read as-is.
COLLECTION_ARTIFACT_TYPES = frozenset({COLLECTION_ARTIFACT_TYPE, "codescan.collection"})
MAX_INDEX_RESULT_BYTES = 128 * 1024 * 1024
_ARTIFACT_NAMES = (
    "report.html",
    "evidence.html",
    "report.md",
    "findings.md",
    "files.csv",
    "results.json",
    "developer-identities.enc.json",
    "collection.json",
)


@dataclass(frozen=True)
class _Plan:
    project: Subproject
    root: Path
    output: Path
    items: list[FileInventory]


def _text(value: object) -> str:
    value = str(value).encode("utf-8", errors="replace").decode("utf-8")
    value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]", "\ufffd", value)
    return escape(value[:2000], quote=True)


def _relative_globs(pattern: str, prefix: str) -> tuple[str, ...]:
    """Take a path-glob derivative so child scans retain parent-relative scope."""
    normalized = pattern.replace("\\", "/").strip("/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if not normalized or prefix == ".":
        return (normalized,) if normalized else ()
    tokens = normalized.split("/")
    segments = PurePosixPath(prefix).parts
    if len(tokens) == 1:
        return ("**",) if any(fnmatchcase(part, tokens[0]) for part in segments) else (normalized,)

    def closure(states: set[int]) -> set[int]:
        result = set(states)
        pending = list(states)
        while pending:
            position = pending.pop()
            if position < len(tokens) and tokens[position] == "**" and position + 1 not in result:
                result.add(position + 1)
                pending.append(position + 1)
        return result

    states = closure({0})
    for segment in segments:
        consumed: set[int] = set()
        for position in states:
            if position == len(tokens):
                continue
            if tokens[position] == "**":
                consumed.add(position)
            elif fnmatchcase(segment, tokens[position]):
                consumed.add(position + 1)
        states = closure(consumed)
    return tuple(sorted({"/".join(tokens[index:]) for index in states if index < len(tokens)}))


def _literal_glob(path: str) -> str:
    return "".join(
        {"[": "[[]", "]": "[]]", "*": "[*]", "?": "[?]"}.get(char, char) for char in path
    )


def _mapped_globs(pattern: str, plan: _Plan, *, sql: bool = False) -> tuple[str, ...]:
    """Avoid making an anchored parent glob into a generic component glob."""
    result = []
    normalized = pattern.replace("\\", "/").strip("/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    for mapped in _relative_globs(pattern, plan.project.path):
        if plan.project.path == "." or "/" not in normalized or "/" in mapped or mapped == "**":
            result.append(mapped)
            continue
        for entry in sorted(plan.root.iterdir(), key=lambda item: item.name):
            if entry.is_symlink() or not fnmatchcase(entry.name, mapped):
                continue
            if sql and not entry.is_file():
                continue
            if "\\" in entry.name:
                raise OSError("a scoped glob cannot represent a filename containing a backslash")
            # A literal first component followed by ** matches this entry and
            # its subtree, without matching same-named entries deeper down.
            result.append(_literal_glob(entry.name) + "/**")
    return tuple(dict.fromkeys(result))


def _mapped_vendored_globs(pattern: str, plan: _Plan) -> tuple[str, ...]:
    """Re-root one ``--vendored`` glob for a child scan, keeping its subtree meaning.

    A vendored folder covers its whole subtree, so a child project at or inside it
    is vendored in full (``**``). Plain re-rooting would drop such a pattern, since
    nothing is left of it below the child root, and the child report would grade
    the upstream copy as the team's code.
    """
    if plan.project.path != "." and matches_glob_subtree(plan.project.path, (pattern,)):
        return ("**",)
    return _mapped_globs(pattern, plan)


def _excluded_boundary(path: str, excludes: tuple[str, ...], include_hidden: bool) -> bool:
    parts = PurePosixPath(path).parts
    return (not include_hidden and any(part.startswith(".") for part in parts)) or any(
        is_excluded_path("/".join(parts[:index]), excludes) for index in range(1, len(parts) + 1)
    )


def _projects(
    root: Path, discovery: SubprojectDiscovery, excludes: tuple[str, ...], include_hidden: bool
) -> list[Subproject]:
    projects = []
    identifiers: set[str] = set()
    paths: set[str] = set()
    if len(discovery.projects) > MAX_COLLECTION_PROJECTS:
        raise OSError(
            f"collection exceeds {MAX_COLLECTION_PROJECTS} subprojects; narrow the scan scope"
        )
    for project in discovery.projects:
        path = PurePosixPath(project.path)
        if (
            not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", project.id)
            or project.id == "root"
            or path.is_absolute()
            or not path.parts
            or ".." in path.parts
            or ":" in project.path
            or "\\" in project.path
            or path.as_posix() != project.path
        ):
            raise OSError("collection contains an unsafe subproject identifier or relative path")
        if project.id in identifiers or project.path in paths:
            raise OSError("collection contains duplicate subproject boundaries")
        identifiers.add(project.id)
        paths.add(project.path)
        current = root
        for part in path.parts:
            current /= part
            if current.is_symlink():
                raise OSError("collection subproject paths must not follow symbolic links")
        if not current.is_dir() or not current.resolve().is_relative_to(root):
            raise OSError("collection subprojects must be directories inside the scan root")
        if not _excluded_boundary(project.path, excludes, include_hidden):
            projects.append(project)
    return sorted(projects, key=lambda item: (item.path.casefold(), item.path))


def _preflight(output: Path, plans: Sequence[_Plan], *, force: bool) -> None:
    for destination in (output, *(plan.output for plan in plans)):
        if destination.exists() and not destination.is_dir():
            raise OSError("a planned report directory is not a directory")
        current = destination
        while current != output and current != current.parent:
            if current.is_symlink():
                raise OSError("collection report paths must not follow symbolic links")
            if current.exists() and not current.is_dir():
                raise OSError("a planned report parent is not a directory")
            current = current.parent
        for name in _ARTIFACT_NAMES:
            artifact = destination / name
            if artifact.is_symlink() or (artifact.exists() and not artifact.is_file()):
                raise OSError("planned report artifacts must be regular files, not symbolic links")
            if artifact.exists() and not force:
                raise FileExistsError(
                    "collection output already contains CodeSpyglass artifacts; use --force"
                )


def _report_summary(
    plan: _Plan, output: Path, lookups: list[tuple[bool, dict[str, Any] | None]]
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": plan.project.id,
        "path": plan.project.path,
        "name": plan.project.name,
        "report_path": (plan.output / "report.html").relative_to(output).as_posix(),
        "results_path": (plan.output / "results.json").relative_to(output).as_posix(),
        "files": len(plan.items),
        "loc": sum(item.loc for item in plan.items),
        "status": "completed",
        "analysis_coverage": "completed",
        "coverage_gaps": [],
        "missing_metrics": [],
        "priority_counts": {},
        "scope_reconciliation": "completed",
    }
    result_path = plan.output / "results.json"
    if not result_path.is_file() or not (plan.output / "report.html").is_file():
        raise OSError("child report did not produce both HTML and JSON artifacts")
    if result_path.stat().st_size > MAX_INDEX_RESULT_BYTES:
        record.update(
            analysis_coverage="partial",
            scope_reconciliation="partial",
            message="The child JSON exceeds the collection-index summary limit; open its report for full evidence.",
        )
        return record
    data = json.loads(result_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("files"), list):
        raise TypeError("child report JSON has an invalid shape")
    statuses = {row["name"]: row["status"] for row in data["analyzers"]}
    lookup = None if "advisory_exceptions" in statuses else statuses.get("vulnerability_lookup")
    checked = lookup == "completed" or (lookup == "skipped" and not data["dependencies"])
    lookups.append((checked, data.get("advisory_exceptions")))
    expected = {
        Path(item.path).relative_to(plan.project.path).as_posix()
        if plan.project.path != "."
        else item.path
        for item in plan.items
    }
    reported = {
        item.get("path")
        for item in data["files"]
        if isinstance(item, dict) and isinstance(item.get("path"), str)
    }
    reported_loc = sum(
        item.get("loc", 0)
        for item in data["files"]
        if isinstance(item, dict) and type(item.get("loc")) is int
    )
    record.update(reported_files=len(reported), reported_loc=reported_loc)
    if reported != expected or reported_loc != record["loc"]:
        record.update(
            scope_reconciliation="partial",
            analysis_coverage="partial",
            message="Collection and child inventories differ; files may have changed or scan scopes differ.",
        )
    priorities = [
        item
        for item in data.get("priority_assessments", [])
        if isinstance(item, dict) and item.get("summary") != "Not requested for this scan."
    ]
    counts = Counter(
        str(item.get("level")) if item.get("level") in (1, 2, 3, 4, 5) else "ungraded"
        for item in priorities
    )
    record["priority_counts"] = {
        **{str(level): counts[str(level)] for level in range(1, 6)},
        "ungraded": counts["ungraded"],
    }
    record["missing_metrics"] = [
        {
            "metric_id": item.get("metric_id"),
            "title": item.get("title"),
            "action": item.get("action"),
        }
        for item in priorities
        if item.get("level") is None and item.get("kind") != "context"
    ]
    record["coverage_gaps"] = [
        {"name": item.get("name"), "status": item.get("status"), "message": item.get("message")}
        for item in data.get("analyzers", [])
        if isinstance(item, dict) and item.get("status") in {"partial", "failed"}
    ]
    has_only_unrequested_priorities = bool(data.get("priority_assessments")) and not priorities
    if (
        record["missing_metrics"]
        or record["coverage_gaps"]
        or (not priorities and not has_only_unrequested_priorities)
    ):
        record["analysis_coverage"] = "partial"
    return record


def _index_html(payload: dict[str, Any], sibling_links: Sequence[SiblingReportLink] = ()) -> str:
    composition, reports = payload["composition"], payload["reports"]
    out = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="data:,">',
        f"<title>CodeSpyglass project collection — {_text(payload['root_label'])}</title>",
        "<style>body{font:16px/1.5 system-ui,sans-serif;color:#10283f;background:#f3f6f9;margin:0}main{max-width:1100px;margin:auto;padding:1.5rem}h1,h2{line-height:1.2}section{margin:2rem 0}a{color:#075985;overflow-wrap:anywhere}a:focus-visible,.tables:focus-visible{outline:3px solid #f1a82b;outline-offset:3px}.tables{overflow-x:auto;background:#fff;border:1px solid #cbd5e1;border-radius:8px}table{border-collapse:collapse;width:100%;min-width:550px}th,td{text-align:left;vertical-align:top;padding:.65rem;border-bottom:1px solid #cbd5e1}th{background:#eaf0f5}.muted{color:#40596b}code{overflow-wrap:anywhere}.grade{display:inline-block;border-radius:4px;padding:.15rem .35rem;margin:.1rem;font-size:.85rem}.p1{background:#b91c1c;color:#fff}.p2{background:#fb923c;color:#431407}.p3{background:#facc15;color:#422006}.p4{background:#bbf7d0;color:#14532d}.p5{background:#15803d;color:#fff}.notice{background:#fff7ed;border-left:4px solid #c2410c;padding:.7rem}li{overflow-wrap:anywhere}</style></head><body><main>",
        f"<h1>{_text(payload['root_label'])} · project reports</h1>",
        '<nav aria-label="Collection navigation"><a href="#what-it-is">Composition</a> · <a href="#how-it-scored">Analysis</a> · <a href="#what-is-missing">What is missing</a> · <a href="collection.json">Collection summary JSON</a> · <a href="files.csv">File inventory</a>'
        + render_sibling_links(sibling_links)
        + "</nav>",
        '<section id="what-it-is"><h2>1. Composition</h2>',
        f"<p>{composition['files']:,} files · {_text(format_kloc(composition['loc']))} nonblank lines · {len(reports)} project reports.</p>",
        '<p class="muted">Each file belongs to its deepest detected project boundary. Shared/root files have their own report. Boundaries describe checkout/package structure, not verified deployed applications.</p>',
        '<div class="tables" role="group" aria-label="System language composition" tabindex="0"><table><thead><tr><th scope="col">Language</th><th scope="col">Files</th><th scope="col">Lines</th><th scope="col">% of system</th></tr></thead><tbody>',
    ]
    for row in composition["languages"]:
        out.append(
            f'<tr><th scope="row">{_text(row["language"])}</th><td>{row["files"]:,}</td><td>{_text(format_kloc(row["loc"]))}</td><td>{row["percentage_of_system"]:.2f}%</td></tr>'
        )
    out.extend(
        [
            "</tbody></table></div>",
            "<h3>Composition by application / project</h3>",
            '<div class="tables" role="group" aria-label="Project composition" tabindex="0"><table><thead><tr><th scope="col">Project</th><th scope="col">Files / lines</th><th scope="col">Languages: lines (% of project)</th><th scope="col">% of system lines</th></tr></thead><tbody>',
        ]
    )
    for project in composition["projects"]:
        language_text = "; ".join(
            f"{row['language']}: {format_kloc(row['loc'])} ({row['percentage']:.2f}%)"
            for row in project["languages"]
        )
        out.append(
            f'<tr><th scope="row">{_text(project["name"])}</th><td>{project["files"]:,} / {_text(format_kloc(project["loc"]))}</td><td>{_text(language_text)}</td><td>{project["percentage_of_system"]:.2f}%</td></tr>'
        )
    out.extend(
        [
            "</tbody></table></div></section>",
            '<section id="how-it-scored"><h2>2. Analysis</h2>',
            "<p>Open a project report for language-specific measurements, metric priorities, evidence and fixes. Counts below keep the five priorities separate; no overall score or average is calculated.</p>",
            '<div class="tables" role="group" aria-label="Project report priorities" tabindex="0"><table><thead><tr><th scope="col">Project report</th><th scope="col">Report status</th><th scope="col">Metric priorities</th></tr></thead><tbody>',
        ]
    )
    for report in reports:
        link = (
            f'<a href="{_text(report["report_path"])}">{_text(report["name"])}</a>'
            if report["status"] == "completed"
            else _text(report["name"])
        )
        counts = report["priority_counts"]
        badges = " ".join(
            f'<span class="grade p{level}">{level}: {int(counts.get(str(level), 0))}</span>'
            for level in range(1, 6)
        )
        badges += f" · {_text(counts.get('ungraded', 'unknown'))} ungraded"
        out.append(
            f'<tr><th scope="row">{link}</th><td>{_text(report["status"])}<br>Analysis coverage: {_text(report["analysis_coverage"])}</td><td>{badges if report["status"] == "completed" else "No rating summary available"}</td></tr>'
        )
    out.extend(
        [
            "</tbody></table></div>",
            '<p class="muted">1 Red: Must fix · 2 Orange: Strongly recommend fixing · 3 Yellow: Fix opportunistically · 4 Light green: Improve for best practice · 5 Dark green: Best practice. Repository activity is included in each project report.</p></section>',
            '<section id="what-is-missing"><h2>3. What is missing</h2>',
        ]
    )
    limitations = payload["limitations"]
    if limitations:
        out.append("<ul>")
        out.extend(f"<li>{_text(value)}</li>" for value in limitations)
        out.append("</ul>")
    for report in reports:
        if report["status"] == "failed":
            out.append(
                f'<p class="notice"><strong>{_text(report["name"])}</strong>: {_text(report.get("message", "Report generation failed."))}</p>'
            )
        elif report["analysis_coverage"] != "completed":
            details = f"{len(report['coverage_gaps'])} incomplete analyzer(s); {len(report['missing_metrics'])} metric(s) need more evidence."
            out.append(
                f'<p><a href="{_text(report["report_path"])}#what-is-missing">{_text(report["name"])}</a>: {_text(details)} {_text(report.get("message", ""))}</p>'
            )
    if not limitations and all(
        report["status"] == "completed" and report["analysis_coverage"] == "completed"
        for report in reports
    ):
        out.append(
            "<p>No incomplete report or declared analyzer/metric gap was recorded. Each report still defines its measurement limits.</p>"
        )
    out.append(render_exceptions(payload.get("advisory_exceptions")))
    out.append("</section></main></body></html>")
    return "\n".join(out)


def write_scan_collection(
    root: Path,
    output: Path,
    *,
    discovery: SubprojectDiscovery,
    report_layout: str,
    activity_view: str,
    scan: Callable[..., None],
    scan_kwargs: dict[str, Any],
    sibling_links: Sequence[SiblingReportLink] = (),
) -> None:
    """Preflight, scan each disjoint scope, then write an index or overall report."""
    # The collection's own inventory records its bundles in this scope; each child
    # scan opens its own and restores this set when it returns.
    with generated_bundles_scope():
        _write_scan_collection(
            root,
            output,
            discovery=discovery,
            report_layout=report_layout,
            activity_view=activity_view,
            scan=scan,
            scan_kwargs=scan_kwargs,
            sibling_links=sibling_links,
        )


def _write_scan_collection(
    root: Path,
    output: Path,
    *,
    discovery: SubprojectDiscovery,
    report_layout: str,
    activity_view: str,
    scan: Callable[..., None],
    scan_kwargs: dict[str, Any],
    sibling_links: Sequence[SiblingReportLink] = (),
) -> None:
    from codespyglass.scan import _atomic_write_artifacts, collect_inventory

    if report_layout not in {"subprojects", "both"} or activity_view not in {
        "separate",
        "aggregate",
    }:
        raise ValueError("invalid collection reporting choice")
    root = root.resolve(strict=True)
    supplied_output = output.absolute()
    if supplied_output.is_relative_to(root):
        current = root
        for part in supplied_output.relative_to(root).parts:
            current /= part
            if current.is_symlink():
                raise OSError("collection output inside the target must not follow symbolic links")
    output = output.resolve(strict=False)
    excludes = tuple(scan_kwargs.get("excludes", ()))
    include_hidden = bool(scan_kwargs.get("include_hidden", False))
    projects = _projects(root, discovery, excludes, include_hidden)
    if output == root or any((root / project.path).is_relative_to(output) for project in projects):
        raise OSError(
            "choose a dedicated collection output directory that does not contain a project root"
        )
    excluded_paths = [output, *scan_kwargs.get("_collection_exclude_paths", ())]
    if mapping_path := scan_kwargs.get("identity_mapping_path"):
        excluded_paths.append(Path(mapping_path).resolve())
    items, unreadable = collect_inventory(
        root, excludes=excludes, include_hidden=include_hidden, exclude_paths=tuple(excluded_paths)
    )
    record_generated_bundles(
        generated_bundle_paths((item.path, item.bytes, item.total_lines) for item in items)
    )
    grouped: dict[str, list[FileInventory]] = defaultdict(list)
    for item in items:
        grouped[project_for_path(item.path, projects)].append(item)
    scopes = list(projects)
    if grouped.get("root") or not scopes:
        label = f"{root.name} · Shared / root files" if scopes else root.name
        scopes.insert(0, Subproject("root", ".", label, "scan_root", discovery.root_is_git))
    if len(scopes) > MAX_COLLECTION_PROJECTS:
        raise OSError(
            f"collection exceeds {MAX_COLLECTION_PROJECTS} reports including shared files; narrow the scope"
        )
    plans = [
        _Plan(
            project, root / project.path, output / "subprojects" / project.id, grouped[project.id]
        )
        for project in scopes
    ]
    _preflight(output, plans, force=bool(scan_kwargs.get("force", False)))
    output.mkdir(parents=True, exist_ok=True)
    started = datetime.now(UTC).isoformat()
    # Repository-wide advisory exceptions also apply inside each child project's report.
    lookups: list[tuple[bool, dict[str, Any] | None]] = []
    exceptions = inherited_exception_files(root, scan_kwargs.get("advisory_exceptions"), excludes)
    records: list[dict[str, Any]] = []
    for plan in plans:
        try:
            kwargs = dict(scan_kwargs)
            # One private decoder corresponds to the overall report namespace.
            # Child reports have their own generic labels and no decoder export.
            kwargs.update(
                developer_decoder_path=None,
                developer_handle_mapping_path=None,
                resolve_github_handles=False,
            )
            # Model interpretation runs once, on the overall report, to bound data transfer.
            if kwargs.get("insight_options") is not None:
                kwargs["insight_options"] = replace(
                    kwargs["insight_options"], llm_provider=None, llm_model=None
                )
            extra_paths = [*excluded_paths]
            for other in projects:
                boundary = root / other.path
                if boundary != plan.root and boundary.is_relative_to(plan.root):
                    extra_paths.append(boundary)
            parent_notes = scan_kwargs.get("folder_notes") or {}
            folder_notes: dict[str, str] = {}

            def mapped_patterns(
                patterns: Sequence[str],
                flag: str,
                mapping: Callable[[str, _Plan], tuple[str, ...]],
                plan: _Plan = plan,
                notes: dict[str, str] = folder_notes,
                parent_notes: dict[str, str] = parent_notes,
            ) -> list[str]:
                """Re-rooted globs, each keeping the reason its parent pattern had."""
                result = []
                for pattern in patterns:
                    reason = parent_notes.get(pattern, f"Named with {flag} for the whole scan.")
                    for mapped in mapping(pattern, plan):
                        notes.setdefault(mapped, reason)
                        result.append(mapped)
                return result

            child_excludes = mapped_patterns(excludes, "--exclude", _mapped_globs)
            for excluded in extra_paths:
                if excluded.is_relative_to(plan.root):
                    boundary_glob = (
                        _literal_glob(excluded.relative_to(plan.root).as_posix()) + "/**"
                    )
                    folder_notes[AUTOMATIC_EXCLUDE + boundary_glob] = ""
                    child_excludes.append(boundary_glob)
            kwargs.update(
                excludes=tuple(dict.fromkeys(child_excludes)),
                vendored=tuple(
                    dict.fromkeys(
                        mapped_patterns(
                            scan_kwargs.get("vendored", ()), "--vendored", _mapped_vendored_globs
                        )
                    )
                ),
                folder_notes=folder_notes,
                sql_dialect_overrides=tuple(
                    (mapped, dialect)
                    for pattern, dialect in scan_kwargs.get("sql_dialect_overrides", ())
                    for mapped in _mapped_globs(pattern, plan, sql=True)
                ),
                report_layout="overall",
                activity_view=activity_view,
                subproject_discovery=SubprojectDiscovery(
                    [], "completed", [], plan.project.is_git_repository, 1
                ),
                _collection_dispatch=False,
                advisory_exceptions=None,
                _inherited_exceptions=exceptions,
                _collection_exclude_paths=tuple(dict.fromkeys(extra_paths)),
            )
            kwargs["assess_vendored"] = tuple(
                dict.fromkeys(
                    mapped
                    for pattern in scan_kwargs.get("assess_vendored", ())
                    for mapped in _mapped_vendored_globs(pattern, plan)
                )
            )
            if kwargs.get("folder_choices") is not None:
                # Folder choices are relative to the overall root; re-root them per project.
                kwargs["folder_choices"] = kwargs["folder_choices"].rerooted(plan.project.path)
            if plan.project.id == "root":
                kwargs["_report_label"] = plan.project.name
            scan(plan.root, plan.output, **kwargs)
            record = _report_summary(plan, output, lookups)
        except Exception as exc:  # noqa: BLE001 - one child must not discard other reports
            record = {
                "id": plan.project.id,
                "path": plan.project.path,
                "name": plan.project.name,
                "report_path": (plan.output / "report.html").relative_to(output).as_posix(),
                "results_path": (plan.output / "results.json").relative_to(output).as_posix(),
                "status": "failed",
                "analysis_coverage": "partial",
                "priority_counts": {},
                "missing_metrics": [],
                "coverage_gaps": [],
                "scope_reconciliation": "partial",
                "files": len(plan.items),
                "loc": sum(item.loc for item in plan.items),
                "message": f"Report generation failed ({type(exc).__name__}); other project reports continued.",
            }
        records.append(record)
    limitations = list(discovery.limitations)
    if discovery.status == "partial" and not limitations:
        limitations.append(
            "Nested-project discovery was incomplete; additional boundaries may exist."
        )
    if unreadable:
        limitations.append(
            f"{len(unreadable)} file(s) could not be inventoried; totals exclude those files."
        )
    if any(record["status"] == "failed" for record in records):
        limitations.append(
            "One or more project reports failed. Open the successful reports and rerun the failed scopes."
        )
    composition = build_project_composition(
        items,
        projects=projects,
        root_label=f"{root.name} · Shared / root files" if projects else root.name,
        root_is_git=discovery.root_is_git,
    )
    languages = {item["id"]: item["languages"] for item in composition["projects"]}
    for record in records:
        record["languages"] = languages.get(record["id"], [])
    payload = {
        "artifact_type": COLLECTION_ARTIFACT_TYPE,
        "collection_contract_version": "1.0",
        "root_label": root.name,
        "report_layout": report_layout,
        "activity_view": activity_view,
        "started_at": started,
        "finished_at": datetime.now(UTC).isoformat(),
        "status": "partial" if limitations else "completed",
        "analysis_coverage": "partial"
        if any(record["analysis_coverage"] != "completed" for record in records)
        else "completed",
        "composition": composition,
        "reports": records,
        "failed_projects": [record["id"] for record in records if record["status"] == "failed"],
        "limitations": limitations,
        "scope": {
            "include_hidden": include_hidden,
            "exclude_patterns": excludes,
            "vendored_patterns": tuple(scan_kwargs.get("vendored", ())),
            "history_since": scan_kwargs.get("git_since"),
            "history_until": scan_kwargs.get("git_until"),
        },
    }
    if report_layout == "subprojects" and scan_kwargs.get("vulnerability_mode"):
        # A child that failed or was too large to read left no entry, so nothing is stale yet.
        lookups += [(False, None)] * (len(plans) - len(lookups))
        section = collection_section(exceptions, lookups, today=datetime.now(UTC).date())
        if section is not None:
            payload["advisory_exceptions"] = section
    if report_layout == "both":
        kwargs = dict(scan_kwargs)
        kwargs.update(
            report_layout="both",
            activity_view=activity_view,
            subproject_discovery=replace(discovery, projects=projects),
            _collection_dispatch=False,
            _subproject_reports=tuple(records),
        )
        scan(root, output, sibling_links=sibling_links, **kwargs)
        artifacts = {output / "collection.json": (json.dumps(payload, indent=2) + "\n", False)}
    else:
        artifacts = {
            output / "report.html": (_index_html(payload, sibling_links), False),
            output / "collection.json": (json.dumps(payload, indent=2) + "\n", False),
            output / "files.csv": (render_inventory_csv(items), False),
        }
    _atomic_write_artifacts(artifacts)
