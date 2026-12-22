"""Attributable, ungraded presentation of normalized optional-tool evidence.

Adapters must redact source text, secrets and raw logs before calling this module.
Only the documented normalized display fields are rendered here.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

from codespyglass.renderers.line_units import format_kloc, format_line_prose

FINDING_PREVIEW_LIMIT = 100
RUN_PREVIEW_LIMIT = 50
METRIC_PREVIEW_LIMIT = 50

EXTERNAL_TOOLS_STYLE = """
.ext-tools{margin:1rem 0;padding:1rem;border:1px solid #94a3b8;border-radius:8px;background:#f8fafc;min-width:0}.ext-tools h3{margin:.1rem 0 .5rem}.ext-tools h4{margin:.2rem 0 .5rem}.ext-tools p,.ext-tools li,.ext-tools dd{font-size:.85rem;overflow-wrap:anywhere}.ext-tools .ext-run{margin:.8rem 0;padding:.8rem;border:1px solid #cbd5e1;border-radius:6px;background:#fff}.ext-tools .ext-status{display:inline-block;margin:.3rem 0;padding:.25rem .45rem;border:1px solid #64748b;border-radius:4px;font-weight:700;color:#334155;background:#f1f5f9}.ext-tools .ext-status-incomplete{border-color:#b45309;background:#fffbeb;color:#78350f}.ext-tools dl{display:grid;grid-template-columns:minmax(130px,auto) minmax(0,1fr);gap:.3rem .8rem;margin:.6rem 0}.ext-tools dt{font-size:.85rem;font-weight:700}.ext-tools dd{margin:0}.ext-tools .ext-table-wrap{overflow:auto;max-width:100%;border:1px solid #cbd5e1;border-radius:4px;margin:.6rem 0}.ext-tools table{width:100%;min-width:600px;font-size:.82rem}.ext-tools th,.ext-tools td{padding:.45rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}.ext-tools caption{text-align:left;font-weight:700;padding:.5rem}.ext-tools small{display:block;font-size:.78rem;color:#475569}.ext-tools details{margin:.65rem 0!important}.ext-tools :is(a,summary,[tabindex]):focus-visible{outline:3px solid #f1a82b;outline-offset:3px}.ext-tools .ext-note{border-left:3px solid #64748b;padding:.4rem .7rem;background:#f1f5f9}@media(max-width:600px){.ext-tools{padding:.65rem}.ext-tools .ext-run{padding:.6rem}.ext-tools dl{grid-template-columns:1fr;gap:.15rem}.ext-tools dd{margin-bottom:.35rem}}
"""

_TOOL_HELP = {
    "scc": "Use these independent counts to understand counting differences. Its line definitions can differ from CodeSpyglass's nonblank lines; neither set replaces the other.",
    "gitleaks": "Review flagged locations privately. Confirm whether each match is a real credential and rotate any exposed credential; removing text alone does not revoke it.",
    "ruff": "Review the listed Python rule and location. The tool's guide explains the pattern and possible changes; apply it in the context of this project.",
    "bandit": "Review whether each flagged Python pattern is reachable and unsafe in this application. A static match needs context before it is treated as a vulnerability.",
    "hadolint": "Review the Dockerfile instruction against the tool's rule. Confirm that any change suits the image and deployment requirements.",
    "osv": "Dependency advisory evidence is retained in CodeSpyglass's existing advisory section, including affected versions and CVE links. It is not duplicated or counted again here.",
    "sonarqube": "SonarQube's metrics, A to E ratings and issues are in the SonarQube section below, kept separate from CodeSpyglass's ratings.",
}
_MATCH_HELP = {
    "scc": "Independent counts for the files found in this scan.",
    "gitleaks": "Search a copy of the selected files for possible credentials.",
    "ruff": "Optional static checks for Python source files.",
    "bandit": "Optional security-pattern checks for Python source files.",
    "hadolint": "Optional instruction checks for Dockerfiles.",
    "osv": "Supported dependency manifests use the existing advisory integration.",
    "sonarqube": "Optional SonarQube Community Build analysis of a copy of the selected files.",
}
_STATUSES = {
    "completed": "Completed",
    "partial": "Partial — evidence incomplete",
    "skipped": "Not run",
    "failed": "Could not complete",
    "unsupported": "Unsupported",
    "missing": "Tool unavailable",
    "unavailable": "Tool unavailable",
}


def _records(value: object) -> list[Mapping[str, Any]]:
    return (
        [item for item in value if isinstance(item, Mapping)]
        if isinstance(value, (list, tuple))
        else []
    )


def _text(value: object, limit: int = 2_000) -> str:
    if value is None:
        return "Not supplied"
    text = str(value)
    return (
        text if len(text) <= limit else text[:limit] + "… [preview clipped; see complete evidence]"
    )


def _number(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "Not supplied"
    if isinstance(value, int):
        return f"{value:,}" if abs(value) <= 2**53 - 1 else "Outside the numeric preview range"
    if not math.isfinite(value):
        return "Not supplied"
    return f"{value:,}" if isinstance(value, int) else f"{value:,.2f}"


def _canonical_url(tool: str, value: object) -> str | None:
    """Accept only narrow, official overview locations, without credentials/queries."""
    if not isinstance(value, str) or len(value) > 1_000 or any(ord(char) < 33 for char in value):
        return None
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port not in {None, 443}
            or parsed.query
        ):
            return None
    except ValueError:
        return None
    host, path, fragment = parsed.hostname, parsed.path, parsed.fragment
    if fragment and not re.fullmatch(r"[A-Za-z0-9_-]+", fragment):
        return None
    if host == "docs.astral.sh" and tool == "ruff":
        allowed = re.fullmatch(r"/ruff/(?:rules/(?:[a-z0-9-]+/)?)?", path) is not None
    elif host == "bandit.readthedocs.io" and tool == "bandit":
        allowed = (
            re.fullmatch(
                r"/(?:en/(?:latest|stable|[0-9.]+)/(?:(?:plugins|blacklists)/[a-z0-9_.-]+\.html)?)?",
                path,
            )
            is not None
        )
    elif host in {"www.shellcheck.net", "shellcheck.net"} and tool == "hadolint":
        allowed = re.fullmatch(r"/wiki/SC[0-9]{4}", path) is not None
    elif host == "google.github.io" and tool == "osv":
        allowed = re.fullmatch(r"/osv-scanner/(?:[A-Za-z0-9_/-]+)?", path) is not None
    elif host == "github.com":
        repositories = {
            "scc": "boyter/scc",
            "gitleaks": "gitleaks/gitleaks",
            "hadolint": "hadolint/hadolint",
            "osv": "google/osv-scanner",
            "ruff": "astral-sh/ruff",
            "bandit": "PyCQA/bandit",
        }
        repository = repositories.get(tool)
        allowed = bool(repository and path.rstrip("/") == "/" + repository)
        if tool == "hadolint" and re.fullmatch(r"/hadolint/hadolint/wiki/(?:DL|SC)[0-9]{4}", path):
            allowed = True
        if tool == "gitleaks" and re.fullmatch(
            r"/gitleaks/gitleaks/blob/v[0-9.]+/config/gitleaks\.toml", path
        ):
            allowed = True
    else:
        allowed = False
    return value if allowed else None


def _link(tool: str, url: object, label: str, escape: Callable[[object], str]) -> str:
    safe = _canonical_url(tool, url)
    return (
        f'<a href="{escape(safe)}" target="_blank" rel="noopener noreferrer">{escape(label)}</a>'
        if safe
        else escape(label)
    )


def _evidence_link() -> str:
    return '<a href="#evidence-explorer" data-explorer-section="other" data-explorer-search="external_tool_runs">Browse complete tool evidence</a>'


def _limit_summary(run: Mapping[str, Any]) -> str:
    """Omissions by snapshot limit and first-party coverage, when the run recorded them."""
    limits = run.get("omitted_by_limit")
    if not isinstance(limits, Mapping):
        return ""
    labels = (
        ("files", "file-count limit"),
        ("file_bytes", "per-file size limit"),
        ("snapshot_bytes", "snapshot size limit"),
    )
    parts = [
        f"{_number(limits[key])} over the {label}"
        for key, label in labels
        if isinstance(limits.get(key), int) and limits[key]
    ]
    coverage = run.get("first_party_coverage_percent")
    if isinstance(coverage, (int, float)) and not isinstance(coverage, bool):
        parts.append(f"first-party coverage {coverage:.1f}%")
    return "; " + "; ".join(parts) if parts else ""


def render_external_tool_results(
    runs: Sequence[dict[str, Any]] | None, *, escape: Callable[[object], str]
) -> str:
    """Render bounded native disclosures; full evidence belongs to results.json."""
    out = [
        '<section class="ext-tools" id="external-tools" aria-labelledby="external-tools-heading"><h3 id="external-tools-heading">Extra checks</h3>'
    ]
    if not runs:
        return out[0] + "<p>No optional tool run data was supplied for this report.</p></section>"
    records = [run for run in runs if isinstance(run, Mapping)]
    out.extend(
        [
            "<p>These results come from the named tools. Their rules, severity labels and counting methods are kept separately from CodeSpyglass’s five-point metric ratings; no additional grade is assigned.</p>",
            "<p>"
            + _evidence_link()
            + '. Complete records are also available in <a href="results.json">results.json</a> under <code>external_tool_runs</code>.</p>',
        ]
    )
    for index, run in enumerate(records[:RUN_PREVIEW_LIMIT], 1):
        tool = str(run.get("tool_id", ""))
        label = _text(run.get("label") or tool or "Unnamed tool", 150)
        status = str(run.get("status", ""))
        status_label = _STATUSES.get(status, "Status not supplied")
        incomplete = " ext-status-incomplete" if status != "completed" else ""
        findings = _records(run.get("findings"))
        metrics = _records(run.get("metrics"))
        out.extend(
            [
                f'<article class="ext-run" id="external-tool-{index}" aria-labelledby="external-tool-{index}-heading">',
                f'<h4 id="external-tool-{index}-heading">{_link(tool, run.get("homepage"), label, escape)}</h4>',
                f'<p class="ext-status{incomplete}">{escape(status_label)}</p>',
                "<dl>",
            ]
        )
        metadata = [
            ("Tool version", _text(run.get("version"), 100)),
            ("Published tool license", _text(run.get("license"), 200)),
            (
                "Why selected",
                _text(
                    run.get("match_reason")
                    or _MATCH_HELP.get(tool)
                    or "Review the selected scope and tool description."
                ),
            ),
            (
                "Files in scope",
                f"{_number(run.get('matched_files'))} matched; {_number(run.get('scanned_files'))} supplied to tool; {_number(run.get('omitted_files'))} omitted"
                + (
                    f"; {_number(run['excluded_binary_files'])} binary files excluded"
                    if "excluded_binary_files" in run
                    else ""
                )
                + _limit_summary(run),
            ),
            ("Elapsed time", _number(run.get("elapsed_seconds")) + " seconds"),
            (
                "How this check ran",
                f"{_text({'native_process': 'Installed tool', 'local_ephemeral_server': 'Throw-away local SonarQube server'}.get(str(run.get('execution_mode')), run.get('execution_mode')), 100)} / {_text({'codespyglass_managed': 'Settings managed by CodeSpyglass', 'codescan_managed': 'Settings managed by CodeSpyglass'}.get(str(run.get('configuration_mode')), run.get('configuration_mode')), 100)}",
            ),
            (
                "Network access",
                _text(
                    {
                        "not_intended_not_os_enforced": "No network use is intended. The tool is not prevented from accessing the network.",
                        "loopback_only_not_os_enforced": "Local server on 127.0.0.1 only, telemetry and update checks off. Not OS-enforced.",
                    }.get(str(run.get("network")), run.get("network")),
                    200,
                ),
            ),
            ("CodeSpyglass integration version", _text(run.get("adapter_version"), 100)),
        ]
        out.extend(f"<dt>{escape(key)}</dt><dd>{escape(value)}</dd>" for key, value in metadata)
        out.append("</dl>")
        if run.get("coverage_limitation"):
            out.append(
                '<p class="ext-status ext-status-incomplete" role="note">'
                + escape(_text(run["coverage_limitation"]))
                + "</p>"
            )
        if run.get("reason"):
            out.append('<p class="ext-note">' + escape(_text(run["reason"])) + "</p>")
        out.append(
            "<p>"
            + escape(
                _TOOL_HELP.get(
                    tool,
                    "Review each tool rule and listed location in context before choosing a change.",
                )
            )
            + "</p>"
        )
        if metrics:
            out.extend(
                [
                    f"<details><summary>Comparison measurements ({len(metrics):,})</summary>",
                    "<p>These are tool measurements, not CodeSpyglass ratings. Compare only values with matching definitions and scope.</p>",
                    '<div class="ext-table-wrap" tabindex="0" role="group" aria-label="Tool measurements"><table><caption>Tool measurement definitions</caption><thead><tr><th scope="col">Measurement</th><th scope="col">Value</th><th scope="col">Unit</th><th scope="col">How counted</th></tr></thead><tbody>',
                ]
            )
            for metric in metrics[:METRIC_PREVIEW_LIMIT]:
                value = metric.get("value")
                unit = metric.get("unit")
                line_measurement = isinstance(unit, str) and unit.casefold() in {
                    "lines",
                    "nonblank_lines",
                    "physical_lines",
                    "loc",
                    "sloc",
                    "code_lines",
                    "lines_of_code",
                    "nonblank lines",
                    "physical lines",
                }
                rendered = (
                    format_kloc(value)
                    if line_measurement
                    else _number(value)
                    if isinstance(value, (int, float))
                    else _text(value, 200)
                    if isinstance(value, str)
                    else "Not supplied"
                )
                out.append(
                    "<tr>"
                    + "".join(
                        "<td>" + escape(_text(cell)) + "</td>"
                        for cell in (
                            metric.get("name"),
                            rendered,
                            metric.get("unit"),
                            metric.get("basis"),
                        )
                    )
                    + "</tr>"
                )
            out.append("</tbody></table></div></details>")
        out.append(f"<details><summary>Tool findings ({len(findings):,})</summary>")
        if not findings:
            out.append(
                "<p>No findings were collected. Review the check's status and scope before interpreting this result; an empty list is not proof of safety.</p>"
            )
        else:
            out.append(
                '<div class="ext-table-wrap" tabindex="0" role="group" aria-label="Tool findings"><table><caption>Findings from '
                + escape(label)
                + '</caption><thead><tr><th scope="col">Tool rule</th><th scope="col">Original tool severity</th><th scope="col">Location</th><th scope="col">What to review</th></tr></thead><tbody>'
            )
            for finding in findings[:FINDING_PREVIEW_LIMIT]:
                path = _text(finding.get("path") or "Location not supplied", 500)
                line = finding.get("line")
                location = path + (f":{line}" if type(line) is int and line > 0 else "")
                rule = _text(finding.get("rule_id") or "Rule not supplied", 150)
                out.append(
                    '<tr><th scope="row">'
                    + _link(tool, finding.get("rule_url"), rule, escape)
                    + "</th><td>"
                    + escape(_text(finding.get("severity")))
                    + "</td><td>"
                    + escape(location)
                    + "</td><td>"
                    + escape(
                        _text(
                            finding.get("message")
                            or "Review the tool's rule at the listed location."
                        )
                    )
                    + "</td></tr>"
                )
            out.append("</tbody></table></div>")
        if len(findings) > FINDING_PREVIEW_LIMIT or len(metrics) > METRIC_PREVIEW_LIMIT:
            out.append(
                f"<p>Preview shows up to {FINDING_PREVIEW_LIMIT:,} findings and {METRIC_PREVIEW_LIMIT:,} measurements per tool. "
                + _evidence_link()
                + " includes every record.</p>"
            )
        out.append("</details>")
        limitations = run.get("limitations")
        if isinstance(limitations, list) and limitations:
            out.append("<details><summary>What was covered and remaining limits</summary><ul>")
            out.extend(
                "<li>" + escape(format_line_prose(_text(value))) + "</li>"
                for value in limitations[:20]
            )
            if len(limitations) > 20:
                out.append("<li>Additional limits are in the complete tool evidence.</li>")
            out.append("</ul></details>")
        out.append("</article>")
    if len(records) > RUN_PREVIEW_LIMIT:
        out.append(
            f"<p>Showing {RUN_PREVIEW_LIMIT:,} of {len(records):,} tool runs. "
            + _evidence_link()
            + " retains all runs.</p>"
        )
    out.append("</section>")
    return "\n".join(out)
