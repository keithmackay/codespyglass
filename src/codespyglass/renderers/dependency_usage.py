"""Evidence-page markup for which files use each vulnerable package and why it is installed.

Every value comes from results.json and is escaped and length limited. The wording
keeps three distinctions visible: importing a package is use, not proof the vulnerable
code runs; namespace-prefix matches are only likely; and finding no importing file is
not proof the package is unused.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from html import escape
from typing import Any

from codespyglass.insights.dependency_usage import (
    EVIDENCE_ANCHOR,
    SEVERITIES,
    package_key,
    usage_key,
    usage_statement,
)
from codespyglass.insights.import_packages import CONFIDENCE_LABELS

_LIMIT = 300
MAX_ROW_FILES = 10  # per advisory row; results.json keeps up to 30 per package with totals
_SEVERITY_LABELS = {"unknown": "Unrated"}
NO_IMPORT_NOTE = (
    "No importing file found. This is not proof the package is unused: dynamic imports, "
    "dependency injection, reflection, configuration-driven loading and build-only tools "
    "are not visible to static import reading."
)
_KIND_WORDS = {
    "production": "production",
    "development": "development",
    "optional": "optional",
    "peer": "peer",
    "build": "build",
    "project": "project reference",
    "unspecified": "kind not recorded",
}

DEPENDENCY_USAGE_STYLE = """
.vuln-usage{font-size:.86rem;color:#1e3a4f}.vuln-usage code{font-size:.8rem}
.vuln-files{margin:.2rem 0 .1rem}.vuln-files summary{font-weight:600;font-size:.84rem}
.vuln-files ul{margin:.2rem 0 .3rem 1.1rem;padding:0;font-size:.82rem}.vuln-tag{display:inline-block;font-size:.74rem;padding:0 .35rem;border:1px solid #94a3b8;border-radius:8px;margin-left:.3rem;color:#334155}
.vuln-nofile{font-size:.82rem;color:#7c2d12}.dep-responsible{margin:.6rem 0 1rem}.dep-responsible table{border-collapse:collapse;width:100%;font-size:.86rem}
.dep-responsible td,.dep-responsible th{padding:.3rem .45rem;border-bottom:1px solid #dbe4ec;text-align:left;vertical-align:top}.dep-responsible .num{text-align:right;font-variant-numeric:tabular-nums}
.dep-table{overflow-x:auto}
"""


def _m(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _t(value: object, limit: int = _LIMIT) -> str:
    if value is None or isinstance(value, (dict, list)):
        return ""
    text = " ".join(str(value).split())
    return escape(text if len(text) <= limit else text[: limit - 1] + "…")


def _usage(results: Mapping[str, Any]) -> Mapping[str, Any]:
    usage = results.get("dependency_usage")
    return usage if isinstance(usage, Mapping) else {}


def usage_entries(results: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    packages = _usage(results).get("packages")
    rows = packages if isinstance(packages, list) else []
    return {str(entry.get("key")): entry for entry in rows if isinstance(entry, Mapping)}


def entry_for(
    entries: Mapping[str, Mapping[str, Any]], ecosystem: str, name: str, version: str
) -> Mapping[str, Any] | None:
    return entries.get(usage_key(ecosystem, name, version)) if entries else None


def _kinds(kinds: object) -> str:
    values = [str(kind) for kind in kinds] if isinstance(kinds, list) else []
    return ", ".join(_KIND_WORDS.get(kind, kind) for kind in values) or "kind not recorded"


def _files(files: Sequence[Mapping[str, Any]], directories: set[str], total: int) -> str:
    ordered = sorted(
        (row for row in files if isinstance(row, Mapping)),
        key=lambda row: (
            row.get("scope") not in directories,
            bool(row.get("test")),
            bool(row.get("tooling")),
            str(row.get("path")),
        ),
    )[:MAX_ROW_FILES]
    items = []
    for row in ordered:
        line = row.get("line")
        location = _t(row.get("path")) + (f":{int(line)}" if isinstance(line, int) else "")
        tags = []
        if row.get("test"):
            tags.append("test")
        elif row.get("tooling"):
            tags.append("build or test tooling")
        if row.get("type_only"):
            tags.append("type-only import")
        if row.get("confidence") == "namespace-prefix":
            tags.append(CONFIDENCE_LABELS["namespace-prefix"])
        elif row.get("confidence") == "mapped":
            tags.append(CONFIDENCE_LABELS["mapped"])
        if directories and row.get("scope") not in directories:
            tags.append("outside this lockfile's folder")
        module = f" · module {_t(row.get('module'), 120)}" if row.get("module") else ""
        items.append(
            f"<li><code>{location}</code>{module}"
            + "".join(f'<span class="vuln-tag">{escape(tag)}</span>' for tag in tags)
            + "</li>"
        )
    more = (
        f"<li>{total - len(items):,} more file(s) are counted but not listed.</li>"
        if total > len(items)
        else ""
    )
    return "<ul>" + "".join(items) + more + "</ul>"


def render_usage(
    entry: Mapping[str, Any] | None, results: Mapping[str, Any]
) -> tuple[str, list[str]]:
    """The "Used by" block for one advisory row, plus extra search terms."""
    usage = _usage(results)
    if usage.get("status") != "completed" or entry is None:
        return "", []
    imports = _m(usage.get("imports"))
    relation = str(entry.get("relation") or "unknown")
    introducers = list(
        {
            (str(row.get("name")), tuple(str(step) for step in row.get("path") or [])): row
            for row in reversed(entry.get("introducers") or [])
            if isinstance(row, Mapping)
        }.values()
    )[::-1]  # copies of one lockfile give the same route; show it once
    terms = [str(row.get("name")) for row in introducers]
    total_introducers = int(entry.get("introducers_total") or len(introducers))
    if relation == "direct":
        head = f"<strong>direct</strong> dependency ({escape(_kinds(entry.get('kinds')))})"
        others = [row for row in introducers if len(row.get("path") or []) > 1]
        if others:
            head += "; also arrives through " + ", ".join(
                f"<code>{_t(row.get('name'), 120)}</code>" for row in others
            )
    elif relation == "transitive" and introducers:
        routes = "; ".join(
            f"<code>{_t(row.get('name'), 120)}</code> ({escape(_kinds(row.get('kinds')))}): "
            + " → ".join(f"<code>{_t(step, 120)}</code>" for step in row.get("path") or [])
            for row in introducers
        )
        head = f"<strong>transitive</strong>, brought in by {routes}"
        if total_introducers > len(introducers):
            head += f" (showing {len(introducers)} of {total_introducers:,} direct dependencies)"
    elif relation == "transitive":
        head = "<strong>transitive</strong>; the introducing direct dependency is not recorded"
    else:
        head = "<strong>direct/transitive unknown</strong>"
    notes = [str(note) for note in entry.get("notes") or [] if isinstance(note, str)]
    if relation == "unknown" or (relation == "transitive" and not introducers):
        head += " — " + (_t("; ".join(notes), 600) or "no lockfile edge data was available")
    if entry.get("development_only"):
        head += '<span class="vuln-tag">development only</span>'
    own = _m(imports.get(package_key(str(entry.get("ecosystem")), str(entry.get("name")))))
    directories = {str(item) for item in entry.get("lockfile_dirs") or []}
    parts = [f'<span class="vuln-usage">Used by: {head}</span>']
    total = int(own.get("total") or 0)
    if total:
        label = CONFIDENCE_LABELS.get(str(own.get("confidence")), "")
        scope = ""
        same = int((entry.get("imports") or {}).get("same_scope") or 0)
        if directories and not same:
            scope = "; every listed importer is outside the folder of the lockfile that pins this version"
        parts.append(
            f'<details class="vuln-files"><summary>Imported by {int(own.get("production") or 0):,} '
            f"production, {int(own.get('test') or 0):,} test and {int(own.get('tooling') or 0):,} "
            f"build or test tooling file(s) · {escape(label)}{scope}"
            "</summary>" + _files(own.get("files") or [], directories, total) + "</details>"
        )
        terms.extend(
            str(row.get("path")) for row in own.get("files") or [] if isinstance(row, Mapping)
        )
    else:
        parts.append(f'<span class="vuln-nofile">{escape(NO_IMPORT_NOTE)}</span>')
    for row in introducers:
        if len(row.get("path") or []) < 2:
            continue
        theirs = imports.get(package_key(str(entry.get("ecosystem")), str(row.get("name"))))
        if isinstance(theirs, Mapping) and int(theirs.get("total") or 0):
            parts.append(
                f'<details class="vuln-files"><summary>Files importing <code>{_t(row.get("name"), 120)}</code>, '
                f"the direct dependency to upgrade ({int(theirs.get('total') or 0):,})</summary>"
                + _files(theirs.get("files") or [], directories, int(theirs.get("total") or 0))
                + "</details>"
            )
    return "".join(parts), terms


def render_responsible(results: Mapping[str, Any]) -> str:
    """Summary of the direct dependencies the advisory matches trace back to."""
    usage = _usage(results)
    status = usage.get("status")
    if status == "failed":
        return (
            f'<p class="vuln-warning" id="{EVIDENCE_ANCHOR}">Dependency usage could not be derived '
            f"for this scan ({_t(usage.get('reason'))}). Advisory rows below show lockfiles only.</p>"
        )
    if status != "completed":
        return ""
    summary = _m(usage.get("summary"))
    rows = [row for row in usage.get("responsible") or [] if isinstance(row, Mapping)]
    statement = usage_statement(usage) or (
        "No advisory match could be traced to a direct dependency from the available lockfile edges."
    )
    out = [
        f'<section class="dep-responsible" id="{EVIDENCE_ANCHOR}" aria-labelledby="{EVIDENCE_ANCHOR}-heading">',
        f'<h3 id="{EVIDENCE_ANCHOR}-heading">Direct dependencies responsible for these advisories</h3>',
        f"<p>{escape(statement)}</p>",
        "<p>Advisory matches: "  # noqa: ISC004 - one paragraph built from parts
        f"direct {int(summary.get('direct') or 0):,} · transitive {int(summary.get('transitive') or 0):,} · "
        f"unknown {int(summary.get('unknown') or 0):,} · imported by production code "
        f"{int(summary.get('with_production_import') or 0):,} · test code only "
        f"{int(summary.get('with_test_only_import') or 0):,} · build or test tooling only "
        f"{int(summary.get('with_tooling_only_import') or 0):,} · no importing file found "
        f"{int(summary.get('without_import') or 0):,} · reachable only through development "
        f"dependencies {int(summary.get('development_only') or 0):,}.</p>",
        f'<p class="vuln-usage">{_t(usage.get("totals_basis"), 600)}</p>',
    ]
    if rows:
        out.append(
            '<div class="dep-table" role="group" tabindex="0" aria-label="Responsible direct dependencies">'
            '<table><thead><tr><th scope="col">Direct dependency</th><th scope="col">Project</th>'
            '<th scope="col">Kind</th>'
            + "".join(
                f'<th scope="col" class="num">{_SEVERITY_LABELS.get(name, name.title())}</th>'
                for name in SEVERITIES
            )
            + '<th scope="col" class="num">Matches</th><th scope="col" class="num">Vulnerable packages</th>'
            '<th scope="col">Imported by</th></tr></thead><tbody>'
        )
        for row in rows:
            matches = _m(row.get("matches"))
            imported = _m(row.get("imports"))
            out.append(
                f'<tr><td><code>{_t(row.get("name"), 160)}</code> <span class="vuln-eco">{_t(row.get("ecosystem"), 40)}</span></td>'
                f"<td>{_t(row.get('project'), 160)}</td><td>{escape(_kinds(row.get('kinds')))}</td>"
                + "".join(
                    f'<td class="num">{int(matches.get(name) or 0):,}</td>' for name in SEVERITIES
                )
                + f'<td class="num">{int(matches.get("total") or 0):,}</td>'
                f'<td class="num">{int(row.get("vulnerable_packages") or 0):,}</td>'
                f"<td>{int(imported.get('production') or 0):,} production, {int(imported.get('test') or 0):,} test, {int(imported.get('tooling') or 0):,} tooling</td></tr>"
            )
        hidden = int(usage.get("responsible_total") or len(rows)) - len(rows)
        if hidden > 0:
            out.append(
                f'<tr><td colspan="11">{hidden:,} more direct dependencies are in results.json.</td></tr>'
            )
        out.append("</tbody></table></div>")
    out.append(_coverage(usage))
    out.append("</section>")
    return "\n".join(out)


def _coverage(usage: Mapping[str, Any]) -> str:
    coverage = _m(usage.get("coverage"))
    by_ecosystem = _m(coverage.get("by_ecosystem"))
    items = []
    for ecosystem, row in sorted(by_ecosystem.items()):
        if not isinstance(row, Mapping):
            continue
        matched = _m(row.get("matched"))
        reasons = _m(row.get("unmatched_reasons"))
        reason_text = "; ".join(f"{_t(key, 120)} {int(value):,}" for key, value in reasons.items())
        items.append(
            f"<li>{_t(ecosystem, 40)}: {int(row.get('imports_seen') or 0):,} external imports; matched "
            + ", ".join(
                f"{escape(CONFIDENCE_LABELS.get(str(key), str(key)))} {int(value):,}"
                for key, value in matched.items()
            )
            + f"; not matched {int(row.get('unmatched') or 0):,}"
            + (f" ({reason_text})" if reason_text else "")
            + "</li>"
        )
    lockfiles = [row for row in coverage.get("lockfiles") or [] if isinstance(row, Mapping)]
    lock_items = "".join(
        f"<li><code>{_t(row.get('path'), 200)}</code>: "
        + ("dependency edges read" if row.get("edges") else "no dependency edges")
        + ("" if row.get("direct_known") else "; direct dependencies unknown")
        + (f" — {_t(row.get('note'))}" if row.get("note") else "")
        + "</li>"
        for row in lockfiles
    )
    limitations = "".join(f"<li>{_t(item, 400)}</li>" for item in usage.get("limitations") or [])
    return (
        "<details><summary>How usage was determined, coverage and limits</summary>"
        f"<p>{int(coverage.get('source_files_read') or 0):,} source files read once for imports.</p>"
        f"<ul>{''.join(items) or '<li>No external imports were recorded.</li>'}</ul>"
        f"<p>Lockfiles and manifests read for direct/transitive edges:</p><ul>{lock_items or '<li>None.</li>'}</ul>"
        f"<ul>{limitations}</ul></details>"
    )
