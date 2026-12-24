"""The Dependency upgrade plan table in ``report.md`` and ``report.html``."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from html import escape
from typing import TYPE_CHECKING, Any

from codespyglass.advisory_fixes import version_key
from codespyglass.dependency_upgrades import lookup_state, upgrade_rows
from codespyglass.renderers.advisory_fixes import relation_text
from codespyglass.renderers.markdown_text import escape_markdown

if TYPE_CHECKING:
    from codespyglass.analyzers.osv_scanner import Vulnerability
    from codespyglass.models import AnalyzerStatus

UPGRADES_ID = "dependency-upgrade-plan"
_LIMIT = 200  # report.md
_HTML_LIMIT = 100  # the per-section bound of report.html
_TITLE = "Dependency upgrade plan"
_HEADINGS = ["Package", "Installed", "Lockfile(s)", "Scope", "Advisories", "Action", "Basis"]
_INTRO = (
    "One row per vulnerable package version. The upgrade target is the lowest version outside "
    "every affected range of the advisories matched on that version, from the advisory data "
    "only: it has not been tested with this project or checked for advisories that do not "
    "affect the installed version. Replace or remove is shown only when an advisory range has "
    "no fixed release or the package is reported as malicious."
)
_STATE = {
    "partial": (
        "The vulnerability lookup was partial (for example offline, from a local database of "
        "unknown age): this table covers only the advisories it returned, and other packages may still "
        "need upgrades."
    ),
    "incomplete": (
        "The vulnerability lookup did not finish: this table covers only the advisories it "
        "returned before it stopped, and other packages may still need upgrades."
    ),
    "unavailable": (
        "Unavailable: the vulnerability lookup did not run or did not finish, so this scan cannot "
        "say which dependencies need upgrades. It does not mean none do."
    ),
}
_EMPTY = (
    "The vulnerability lookup completed and matched no open advisory to any package version, "
    "so no upgrade is needed for known advisories."
)


def _more(count: int) -> str:
    return (
        f"{count:,} more package version(s) are not shown; every advisory match is listed in "
        "evidence.html and in results.json (vulnerabilities), from which this table is derived."
    )


def _advisories(row: Mapping[str, Any]) -> str:
    counts = row["severity_counts"]
    return f"{row['advisories']}: " + ", ".join(f"{n} {name}" for name, n in counts.items())


def _below_one(row: Mapping[str, Any]) -> bool:
    key = version_key(str(row["ecosystem"]), str(row["installed_version"]))
    return key is not None and (key[0] or (0,))[0] == 0


def _action(row: Mapping[str, Any]) -> tuple[str, str]:
    """The action and the evidence it rests on."""
    ids = ", ".join(row["basis_advisories"][:5])
    more = len(row["basis_advisories"]) - 5
    ids += f" and {more} more" if more > 0 else ""
    if row["action"] == "upgrade":
        notes = [f"{row['bump_kind']} bump"] if row.get("bump_kind") else []
        if row.get("bump_kind") == "major" or (row.get("bump_kind") == "minor" and _below_one(row)):
            # Below 1.0 a minor step may break, as in the Ready to apply table.
            notes.append("may break")
        if row.get("prerelease"):
            notes.append("pre-release")
        suffix = f" ({', '.join(notes)})" if notes else ""
        return (
            f"Upgrade to {row['target_version']}{suffix}",
            f"Advisory data: lowest version outside the affected ranges of {ids}",
        )
    if row["action"] == "remove":
        return "Remove: reported as a malicious package", f"Malicious-package record {ids}"
    if row["action"] == "replace_or_remove":
        return (
            "Replace or remove: no fixed release",
            (
                "Advisory data: no release above the installed version is outside the "
                f"affected ranges of {ids}; at least one range has no fixed release"
            ),
        )
    published = ", ".join(row.get("published_fixed_versions") or [])
    return (
        "No fixed version known",
        f"Advisory data do not identify a fixed release for this version ({ids})"
        + (f"; published fixed versions: {published}" if published else ""),
    )


def _cells(row: Mapping[str, Any]) -> list[str]:
    lockfiles = row["lockfiles"]
    where = ", ".join(lockfiles[:3]) + (
        f" and {len(lockfiles) - 3} more" if len(lockfiles) > 3 else ""
    )
    scope = relation_text(row["direct"]) + ("; in vendored code" if row["vendored"] else "")
    return [
        f"{row['package']} ({row['ecosystem']})",
        str(row["installed_version"]),
        where or "Not provided",
        scope,
        _advisories(row),
        *_action(row),
    ]


def _state(
    vulnerabilities: Sequence[Vulnerability], analyzers: Sequence[AnalyzerStatus]
) -> tuple[list[dict[str, Any]], list[str]]:
    """The rows, and what to say about lookup coverage or an empty table."""
    rows, state = upgrade_rows(vulnerabilities), lookup_state(analyzers)
    if state == "completed":
        return rows, [] if rows else [_EMPTY]
    if state == "partial":
        return rows, [_STATE["partial"]]
    return rows, [_STATE["incomplete" if rows else "unavailable"]]


def upgrades_markdown(
    vulnerabilities: Sequence[Vulnerability], analyzers: Sequence[AnalyzerStatus]
) -> list[str]:
    """Lines for ``report.md``, always present so missing data is said to be missing."""
    rows, notes = _state(vulnerabilities, analyzers)
    lines = ["", f"### {_TITLE}", ""]
    for note in notes:
        lines += [note, ""]
    if not rows:
        return lines
    lines += [_INTRO, ""]
    lines += [f"| {' | '.join(_HEADINGS)} |", "|" + "---|" * len(_HEADINGS)]
    lines += [
        f"| {' | '.join(escape_markdown(value) for value in _cells(row))} |"
        for row in rows[:_LIMIT]
    ]
    lines.append("")
    if len(rows) > _LIMIT:
        lines += [_more(len(rows) - _LIMIT), ""]
    return lines


def render_upgrades(
    vulnerabilities: Sequence[Vulnerability], analyzers: Sequence[AnalyzerStatus]
) -> str:
    """HTML for ``report.html``."""
    rows, notes = _state(vulnerabilities, analyzers)
    out = [
        f'<details id="{UPGRADES_ID}" open><summary>{_TITLE} ({len(rows):,})</summary>',
        *(f"<p>{escape(note)}</p>" for note in notes),
    ]
    if rows:
        out += [
            f"<p>{escape(_INTRO)}</p>",
            f'<div class="table-wrap" role="group" aria-label="{_TITLE}" tabindex="0"><table>',
            "<thead><tr>" + "".join(f'<th scope="col">{item}</th>' for item in _HEADINGS),
            "</tr></thead><tbody>",
        ]
        for row in rows[:_HTML_LIMIT]:
            first, *rest = _cells(row)
            cells = "".join(f"<td>{escape(value)}</td>" for value in rest)
            out.append(f'<tr><th scope="row">{escape(first)}</th>{cells}</tr>')
        out.append("</tbody></table></div>")
        if len(rows) > _HTML_LIMIT:
            out.append(f"<p>{escape(_more(len(rows) - _HTML_LIMIT))}</p>")
    out.append("</details>")
    return "\n".join(out)
