"""Human-readable advisory evidence with canonical, identifier-derived links."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Sequence

from codespyglass.advisories import advisory_url, vulnerability_sort_key
from codespyglass.analyzers.osv_scanner import Vulnerability
from codespyglass.renderers.advisory_fixes import fix_text, import_text, relation_text
from codespyglass.renderers.origin_labels import origin_badge_html


def advisory_anchor(item: Vulnerability) -> str:
    identity = "\0".join(
        (item.ecosystem, item.package, item.version, item.advisory_id, item.source_path or "")
    )
    return "advisory-" + hashlib.sha256(identity.encode("utf-8", errors="replace")).hexdigest()[:20]


_NON_PRODUCTION_LABELS = {"fixture": "Test fixture", "archived": "Archived"}


def render_advisory_preview(
    vulnerabilities: Sequence[Vulnerability], *, escape: Callable[[object], str], limit: int = 100
) -> str:
    e = escape
    # Team matches first, then those only in vendored lockfiles; every match is counted.
    # Then those only in test-fixture or archived lockfiles, listed but not graded.
    ordered = sorted(
        vulnerabilities,
        key=lambda item: (item.non_production, item.vendored, vulnerability_sort_key(item)),
    )
    vendored = sum(item.vendored for item in ordered)
    non_production = sum(item.non_production for item in ordered)
    counts = (
        f"{len(ordered) - vendored - non_production:,} first-party"
        + (f", {vendored:,} in vendored code" if vendored else "")
        + (f", {non_production:,} in test-fixture or archived lockfiles" if non_production else "")
        if vendored or non_production
        else f"{len(ordered):,}"
    )
    out = [
        '<details id="known-vulnerability-results">',
        f"<summary>Known vulnerability results ({counts})</summary>",
        (
            "<p>Critical matches appear first. CVE links open an NVD overview in a new tab. "
            "Review where the package is used before choosing a suitable fixed release.</p>"
        ),
        *(
            [
                (
                    f"<p>{vendored:,} match(es) come from lockfiles in vendored folders "
                    "(<code>--vendored</code> or a conventional third-party folder). They count in "
                    "the totals, are listed after the first-party matches and are "
                    "labelled <strong>In vendored code</strong>: upstream code copied into the "
                    "project, still shipped and still to be updated, but not written by the team. "
                    "Update or replace the upstream copy rather than editing it.</p>"
                )
            ]
            if vendored
            else []
        ),
        *(
            [
                (
                    f"<p>{non_production:,} match(es) come from lockfiles in test-fixture or "
                    "archived folders (<code>fixtures/</code>, <code>testdata/</code>, "
                    "<code>archived/</code> and similar names; a folder-name heuristic). They are "
                    "listed last and labelled <strong>Test fixture</strong> or "
                    "<strong>Archived</strong>, but do not count toward the Dependencies "
                    "grade.</p>"
                )
            ]
            if non_production
            else []
        ),
        f'<p><a href="#evidence-explorer" data-explorer-section="vulnerabilities">Browse all {len(ordered):,} advisory matches with search and filters</a></p>',
        '<div class="table-wrap" role="group" aria-label="Known vulnerability results table" tabindex="0">',
        '<table><thead><tr><th scope="col">Package / installed version</th><th scope="col">Severity</th>',
        '<th scope="col">CVE overview</th><th scope="col">Published fixed versions</th>',
        '<th scope="col">Where found / advisory details</th></tr></thead><tbody>',
    ]
    for item in ordered[:limit]:
        cves = (
            "<br>".join(
                f'<a href="{e(overview.url)}" target="_blank" rel="noopener noreferrer">{e(overview.id)}</a>'
                for overview in item.cve_overviews[:100]
            )
            or "CVE not supplied; review the advisory."
        )
        url = advisory_url(item.advisory_id)
        primary = (
            f'<a href="{e(url)}" target="_blank" rel="noopener noreferrer">{e(item.advisory_id)}</a>'
            if url
            else e(item.advisory_id)
        )
        out.extend(
            [
                f'<tr id="{advisory_anchor(item)}">',
                f'<th scope="row">{e(item.package)}@{e(item.version)}<br><small>{e(item.ecosystem)}</small></th>',
                f"<td>{e(item.severity or 'Unrated')}</td><td>{cves}</td>",
                f"<td>{e(', '.join(item.fixed_versions) or 'No fixed version supplied')}</td>",
                f'<td><span class="path">{e(item.source_path or "Source manifest not supplied")}</span>'
                + ("<br><strong>In vendored code</strong>" if item.vendored else "")
                + (
                    f'<br><strong title="{e(item.origin_reason)}">'
                    f"{_NON_PRODUCTION_LABELS[item.origin]} (not graded)</strong>"
                    if item.non_production
                    else ""
                )
                + (
                    "<br>" + origin_badge_html(item.code_origin, item.code_origin_reason, e)
                    if item.source_path and item.code_origin != "team"
                    else ""
                ),
                (
                    "<br><strong>Fix for this version:</strong> "
                    f"{e(fix_text(item.fix_status, item.fixed_version, item.bump_kind))}; "
                    f"{e(relation_text(item.direct))}"
                    + (
                        f"; imported: {e(import_text(item.first_party_import).lower())} (inferred)"
                        if item.first_party_import
                        else ""
                    )
                ),
                f"<br>{primary}<details><summary>Why flagged and affected versions</summary>",
                f"<p>{e(item.summary or 'No advisory description was supplied. Open the advisory overview for details.')}</p>",
                f"<p><strong>Reported aliases:</strong> {e(', '.join(item.aliases) or 'None supplied')}</p>",
                "<p><strong>Affected-version evidence:</strong></p><ul>",
            ]
        )
        out.extend(f"<li>{e(value)}</li>" for value in item.affected_ranges[:100])
        if not item.affected_ranges:
            out.append(
                "<li>No affected range supplied; the scanner matched the installed version.</li>"
            )
        out.extend(
            [
                "</ul>",
                f"<p><strong>Advisory updated:</strong> {e(item.modified or 'Not supplied')}</p>",
                "</details></td></tr>",
            ]
        )
    if len(ordered) > limit:
        out.append(
            f'<tr><td colspan="5">Showing {limit:,} of {len(ordered):,} matches. '
            '<a href="#evidence-explorer" data-explorer-section="vulnerabilities">Browse every match in this report</a>.</td></tr>'
        )
    out.append("</tbody></table></div></details>")
    return "\n".join(out)
