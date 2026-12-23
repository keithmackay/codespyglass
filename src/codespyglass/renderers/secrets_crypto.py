"""Report tables for the secret and cryptography review.

Rows only ever contain rule IDs, relative paths, line numbers, flags and short keyed
fingerprints; the review never stores matched values, so none can be rendered.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from codespyglass.analyzers.secret_corroboration import SOURCE_LABELS, comparison_text
from codespyglass.analyzers.secrets_crypto import balanced_rows, secret_assessment, secret_basis
from codespyglass.file_classification import CODE_ORIGINS
from codespyglass.renderers.origin_labels import (
    ORIGIN_STYLE,
    origin_badge_html,
    origin_count_text,
    origin_label,
    origin_text,
    row_origin,
)

MAX_REPORT_ROWS = 50
_CATEGORY_LABELS = {
    "weak": "Weak or deprecated",
    "quantum_vulnerable": "Quantum-vulnerable (plan migration)",
    "post_quantum": "Post-quantum or hybrid",
    "inventory": "Inventory only",
}
_SOURCE_LABELS = {"working_tree": "Working tree", "history": "Git history only"}

SECRETS_CRYPTO_STYLE = (
    ".sc-table td{font-size:.92rem}.sc-flag{display:inline-block;border-radius:999px;"
    "padding:.1rem .5rem;font-size:.78rem;font-weight:700;background:#e9edf1;color:#34485b}"
    ".sc-flag--live{background:#fde8e6;color:#8e2b24}.sc-flag--weak{background:#fff4dc;"
    "color:#8a4b08}" + ORIGIN_STYLE
)


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _rows(part: Mapping[str, Any], key: str = "findings") -> list[Mapping[str, Any]]:
    value = part.get(key)
    return [row for row in value if isinstance(row, Mapping)] if isinstance(value, list) else []


def _location(row: Mapping[str, Any]) -> str:
    line = row.get("line")
    text = f"{row.get('path')}:{line}" if isinstance(line, int) else str(row.get("path"))
    places = row.get("location_count")
    return f"{text} (+{places - 1} more)" if type(places) is int and places > 1 else text


def _assessment(row: Mapping[str, Any]) -> str:
    text = secret_assessment(row)
    basis = secret_basis(row) if row.get("live_looking") is True else ""
    marks = [SOURCE_LABELS.get(name, str(name)) for name in row.get("corroborated_by") or []]
    text += f": {basis}" if basis else ""
    if row.get("live_looking") is True:
        text += f"; also reported by {', '.join(marks)}" if marks else ""
        if row.get("upstream_example") is True:
            text += "; only in vendored code, probably upstream example material"
    return text[:1].upper() + text[1:]


def _secret_remedy(
    row: Mapping[str, Any], remediation: Mapping[str, Any], by_origin: Mapping[str, Any]
) -> str:
    if row.get("live_looking") is not True:
        kind = str(row.get("assessment"))
        if kind == "named_like_secret" and row.get("secret_name") is True:
            kind = "secret_name"
        text = str(remediation.get(kind) or remediation.get("placeholder", ""))
    else:
        # Only a confirmed credential is worth rewriting history for (issue #100).
        kind = str(row.get("basis"))
        if kind not in {"connection_password", "random_value"}:
            kind = "history" if row.get("source") == "history" else "live"
        text = str(remediation.get(kind) or remediation.get("live", ""))
    return _with_origin_remedy(text, row, by_origin)


def _with_origin_remedy(text: str, row: Mapping[str, Any], by_origin: Mapping[str, Any]) -> str:
    extra = by_origin.get(str(row_origin(row)))
    return f"{text} {extra}".strip() if isinstance(extra, str) and extra else text


def _report_rows(rows: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """At most MAX_REPORT_ROWS rows, keeping a few of every origin present."""
    return balanced_rows(rows, MAX_REPORT_ROWS, lambda row: str(row_origin(row)))


def _origin_lines(
    counts: Mapping[str, Any], key: str, shown: Sequence[Mapping[str, Any]], total_rows: int
) -> list[str]:
    """The complete per-origin totals and, when the table is capped, what it shows."""
    totals = counts.get(key)
    if not isinstance(totals, Mapping):
        return []
    lines = ["By origin (all origins are scanned and counted): " + origin_count_text(totals) + "."]
    complete = sum(int(totals.get(origin) or 0) for origin in CODE_ORIGINS)
    if len(shown) < max(complete, total_rows):
        present = Counter(str(row_origin(row)) for row in shown)
        lines.append(
            f"This table shows {len(shown):,} of {complete:,} row(s), keeping rows from every "
            "origin: "
            + ", ".join(
                f"{present.get(origin, 0):,} of {int(totals.get(origin) or 0):,} "
                f"{origin_label(origin).lower()}"
                for origin in CODE_ORIGINS
                if totals.get(origin)
            )
            + ". The rest are in results.json and the evidence page."
        )
    return lines


def _secret_where(row: Mapping[str, Any]) -> str:
    label = _SOURCE_LABELS.get(str(row.get("source")), "Unknown")
    return f"{label} (commit {row.get('commit')})" if row.get("commit") else label


def _catalogue_text(catalogue: Mapping[str, Any]) -> str:
    applicable = catalogue.get("applicable_rule_count")
    rules = (
        f"{applicable} of {catalogue.get('rule_count')}"
        if applicable is not None
        else str(catalogue.get("rule_count"))
    )
    return (
        f"Rule catalogue {catalogue.get('id')} version {catalogue.get('version')} "
        f"(reviewed {catalogue.get('reviewed')}), {rules} rule(s) applied."
    )


def _secret_state(part: Mapping[str, Any]) -> list[str]:
    working = _mapping(part.get("working_tree"))
    history = _mapping(part.get("history"))
    skipped = int(working.get("files_skipped_size") or 0) + int(
        working.get("files_unreadable") or 0
    )
    lines = [
        f"Working tree: {working.get('status', 'unknown')}; "
        f"{working.get('files_scanned', 0)} text file(s) checked"
        + (f", {skipped} oversized or unreadable file(s) not checked" if skipped else "")
        + (
            f", {working.get('files_not_reached')} not reached before the time limit"
            if working.get("files_not_reached")
            else ""
        )
        + ".",
        f"Git history: {history.get('message', 'state unknown.')}",
        _catalogue_text(_mapping(part.get("catalogue"))),
    ]
    ignored = _mapping(working.get("ignored_folders"))
    if ignored.get("message"):
        lines.insert(1, f"Default-ignored folders: {ignored.get('message')}")
    return lines


def render_secrets_crypto_html(
    review: Mapping[str, Any] | None,
    *,
    escape: Callable[[object], str],
    finding_href: Callable[[str], str],
) -> str:
    """HTML section; empty when the review was not requested."""
    if not isinstance(review, Mapping) or review.get("reason") == "Not requested for this scan.":
        return ""
    out = [
        '<section class="section" id="secrets-crypto" aria-labelledby="secrets-crypto-heading">',
        '<h2 id="secrets-crypto-heading">Secrets and cryptography</h2>',
        (
            '<p class="section-intro">A local, rule-based review of file contents, recent Git history '
            "and cryptographic choices. A match shows a pattern, not that a credential is live or an "
            "algorithm is exploitable. Secret values are never recorded in any report file.</p>"
        ),
    ]
    secrets = review.get("secrets")
    crypto = review.get("cryptography")
    if not isinstance(secrets, Mapping) or not isinstance(crypto, Mapping):
        out.append(
            f'<p class="notice">Review {escape(review.get("status", "unavailable"))}: '
            f"{escape(review.get('reason') or 'no result is available.')} "
            "This is not a 'none found' result.</p></section>"
        )
        return "".join(out)
    out.append(_secrets_html(secrets, escape, finding_href))
    out.append(_crypto_html(crypto, escape, finding_href))
    out.append("</section>")
    return "".join(out)


def _count_lines(
    part: Mapping[str, Any], counts: Mapping[str, Any], rows: Sequence[Mapping[str, Any]]
) -> list[str]:
    """The totals, one per credential, and what other scanners reported."""
    return [
        (
            f"{counts.get('total', len(rows))} value(s), each counted once: "
            f"{counts.get('live_looking_confirmed', 0)} confirmed credential pattern(s), "
            f"{counts.get('live_looking_random', 0)} random-looking value(s) under a secret-like "
            f"name, {counts.get('named_like_secret', 0)} named like a secret, to check, "
            f"{counts.get('development_default', 0)} development default(s) and "
            f"{counts.get('placeholder_or_test', 0)} in tests or examples, or a placeholder."
        ),
        *comparison_text(part),
    ]


def _secrets_html(
    part: Mapping[str, Any], escape: Callable[[object], str], href: Callable[[str], str]
) -> str:
    rows = _rows(part)
    counts = _mapping(part.get("counts"))
    remediation = _mapping(part.get("remediation"))
    out = ['<h3 id="secrets-table-heading">Exposed secrets</h3>', "<ul>"]
    out.extend(f"<li>{escape(line)}</li>" for line in _secret_state(part))
    out.append("</ul>")
    if not rows:
        out.append(
            '<p class="muted">No secret candidate matched the rules in the checked scope. '
            "This covers the named formats only; read the history state above before treating "
            "it as clean.</p>"
        )
        return "".join(out)
    by_origin_remedy = _mapping(part.get("remediation_by_origin"))
    shown = _report_rows(rows)
    out.extend(f"<p>{escape(line)}</p>" for line in _count_lines(part, counts, rows))
    out.extend(
        f"<p>{escape(line)}</p>"
        for line in _origin_lines(
            counts, "by_origin", shown, len(rows) + int(part.get("findings_truncated") or 0)
        )
    )
    out.append(_explorer_link("secrets", "secret candidates"))
    out.append(
        '<div class="table-wrap" role="group" aria-labelledby="secrets-table-heading" tabindex="0">'
        '<table class="sc-table"><thead><tr><th scope="col">Location (starting line)</th>'
        '<th scope="col">Origin</th><th scope="col">Rule</th>'
        '<th scope="col">Confidence</th><th scope="col">Assessment</th><th scope="col">Found in</th>'
        '<th scope="col">Fingerprint</th><th scope="col">What to do</th></tr></thead><tbody>'
    )
    for row in shown:
        live = row.get("live_looking") is True
        flag = (
            f'<span class="sc-flag sc-flag--live">{escape(_assessment(row))}</span>'
            if live
            else f'<span class="sc-flag">{escape(_assessment(row))}</span>'
        )
        out.append(
            f'<tr><td><a class="path" href="{escape(href(str(row.get("rule_id"))))}">'
            f"{escape(_location(row))}</a></td>"
            f"<td>{origin_badge_html(row_origin(row), row.get('origin_reason'), escape)}</td>"
            f"<td>{escape(row.get('title'))}<br><code>{escape(row.get('rule_id'))}</code></td>"
            f"<td>{escape(str(row.get('confidence', '')).replace('_', ' '))}</td>"
            f"<td>{flag}</td><td>{escape(_secret_where(row))}</td>"
            f"<td><code>{escape(row.get('fingerprint') or 'n/a')}</code></td>"
            f"<td>{escape(_secret_remedy(row, remediation, by_origin_remedy))}</td></tr>"
        )
    out.append("</tbody></table></div>")
    hidden = len(rows) - len(shown) + int(part.get("findings_truncated") or 0)
    if hidden > 0:
        out.append(
            f'<p class="muted">{hidden} more row(s) are listed in results.json '
            "(secrets_crypto_review) and the complete evidence page.</p>"
        )
    out.append(_limitations_html(part, escape))
    return "".join(out)


def _crypto_html(
    part: Mapping[str, Any], escape: Callable[[object], str], href: Callable[[str], str]
) -> str:
    types = _rows(part, "file_types_present")
    if not types and not part.get("key_material_total"):
        # Only file types the project uses are reported; nothing applies here.
        return ""
    rows = [row for row in _rows(part) if row.get("category") in {"weak", "quantum_vulnerable"}]
    rules = _mapping(part.get("rules"))
    counts = _mapping(part.get("counts"))
    out = [
        '<h3 id="crypto-table-heading">Cryptography</h3>',
        "<ul>",
        "<li>"
        + escape(
            f"Checked {part.get('files_scanned', 0)} file(s): "
            + ", ".join(f"{row.get('label')} ({row.get('files')})" for row in types)
            + "."
        )
        + "</li>",
        f"<li>{escape(_catalogue_text(_mapping(part.get('catalogue'))))}</li>",
        "<li>"
        + escape(
            f"{counts.get('weak', 0)} weak or deprecated use(s) "
            f"({counts.get('weak_outside_tests', 0)} outside tests and examples) and "
            f"{counts.get('quantum_vulnerable', 0)} quantum-vulnerable use(s); "
            f"{counts.get('post_quantum', 0)} post-quantum reference(s)."
        )
        + "</li>",
        "</ul>",
    ]
    if rows:
        shown = _report_rows(rows)
        by_origin_remedy = _mapping(part.get("remediation_by_origin"))
        out.extend(
            f"<p>{escape(line)}</p>"
            for line in _origin_lines(
                counts, "by_origin", shown, len(rows) + int(part.get("findings_truncated") or 0)
            )
        )
        out.append(_explorer_link("crypto", "cryptography rows"))
        out.append(
            '<div class="table-wrap" role="group" aria-labelledby="crypto-table-heading" '
            'tabindex="0"><table class="sc-table"><thead><tr><th scope="col">Location (starting line)</th>'
            '<th scope="col">Origin</th>'
            '<th scope="col">Algorithm or setting</th><th scope="col">Category</th>'
            '<th scope="col">Severity</th><th scope="col">Suggested replacement</th></tr></thead><tbody>'
        )
        for row in shown:
            rule = _mapping(rules.get(str(row.get("rule_id"))))
            category = str(row.get("category"))
            flag_class = "sc-flag sc-flag--weak" if category == "weak" else "sc-flag"
            algorithm = str(row.get("algorithm"))
            if row.get("key_bits"):
                algorithm += f" ({row.get('key_bits')} bits)"
            if row.get("test_or_example") is True:
                algorithm += "; test or example path"
            out.append(
                f'<tr><td><a class="path" href="{escape(href(str(row.get("rule_id"))))}">'
                f"{escape(_location(row))}</a></td>"
                f"<td>{origin_badge_html(row_origin(row), row.get('origin_reason'), escape)}</td>"
                f"<td>{escape(algorithm)}</td>"
                f'<td><span class="{flag_class}">{escape(_CATEGORY_LABELS.get(category, category))}</span></td>'
                f"<td>{escape(row.get('severity'))}</td>"
                f"<td>{escape(_with_origin_remedy(str(rule.get('replacement', '')), row, by_origin_remedy))}</td></tr>"
            )
        out.append("</tbody></table></div>")
        hidden = len(rows) - len(shown) + int(part.get("findings_truncated") or 0)
        if hidden > 0:
            out.append(
                f'<p class="muted">{hidden} more row(s) are listed in results.json '
                "(secrets_crypto_review).</p>"
            )
    else:
        out.append(
            '<p class="muted">No weak or quantum-vulnerable use matched the catalogue in the '
            "checked files.</p>"
        )
    inventory = _rows(part, "inventory")
    if inventory:
        out.append(
            "<details><summary>Cryptographic inventory (algorithms seen)</summary>"
            '<div class="table-wrap"><table><thead><tr><th scope="col">Algorithm</th>'
            '<th scope="col">Category</th><th scope="col">Files</th><th scope="col">Occurrences</th>'
            "</tr></thead><tbody>"
        )
        for row in inventory:
            category = str(row.get("category"))
            out.append(
                f"<tr><td>{escape(row.get('algorithm'))}</td>"
                f"<td>{escape(_CATEGORY_LABELS.get(category, category))}</td>"
                f"<td>{escape(row.get('files'))}</td><td>{escape(row.get('occurrences'))}</td></tr>"
            )
        out.append("</tbody></table></div></details>")
    related = _rows(part, "related_existing_findings")
    if related:
        out.append(
            "<p>Also reported by the source-security rules and rated under Risky source "
            "patterns, so not counted again here: "
            + ", ".join(
                f'<a href="{escape(href(str(row.get("finding_id"))))}">'
                f"{escape(row.get('finding_id'))}</a> ({escape(row.get('occurrences'))})"
                for row in related
            )
            + ".</p>"
        )
    options = _rows(part, "post_quantum_options")
    if options:
        out.append(
            "<p>Post-quantum options for the languages that use quantum-vulnerable keys:</p><ul>"
        )
        out.extend(
            f"<li><strong>{escape(row.get('label'))}:</strong> {escape(row.get('text'))}</li>"
            for row in options
        )
        out.append("</ul>")
    key_files = _rows(part, "key_material_files")
    if key_files:
        out.append(
            f"<details><summary>{escape(part.get('key_material_total', len(key_files)))} key or "
            "certificate file(s) by name</summary><ul>"
        )
        out.extend(
            f'<li><span class="path">{escape(row.get("path"))}</span> ({escape(row.get("kind"))}) '
            f"{origin_badge_html(row_origin(row), row.get('origin_reason'), escape, show_team=False)}</li>"
            for row in _report_rows(key_files)
        )
        out.append("</ul></details>")
    out.append(_limitations_html(part, escape))
    return "".join(out)


def _explorer_link(section: str, noun: str) -> str:
    return (
        '<p><a href="#evidence-explorer" data-explorer-section="'
        + section
        + f'">Browse every {noun} with an origin filter</a> (the filter changes the view, '
        "not the totals).</p>"
    )


def _limitations_html(part: Mapping[str, Any], escape: Callable[[object], str]) -> str:
    items = [item for item in part.get("limitations", []) if isinstance(item, str)]
    if not items:
        return ""
    return (
        "<details><summary>Limitations</summary><ul>"
        + "".join(f"<li>{escape(item)}</li>" for item in items)
        + "</ul></details>"
    )


def render_secrets_crypto_markdown(
    review: Mapping[str, Any] | None,
    *,
    cell: Callable[[str], str],
    code: Callable[[str], str],
) -> list[str]:
    if not isinstance(review, Mapping) or review.get("reason") == "Not requested for this scan.":
        return []
    lines = ["", "## Secrets and cryptography", ""]
    secrets = review.get("secrets")
    crypto = review.get("cryptography")
    if not isinstance(secrets, Mapping) or not isinstance(crypto, Mapping):
        lines.append(
            cell(
                f"Review {review.get('status', 'unavailable')}: "
                f"{review.get('reason') or 'no result is available.'} This is not a 'none found' result."
            )
        )
        return lines
    lines.append(
        cell(
            "A local, rule-based review. A match shows a pattern, not that a credential is live "
            "or an algorithm is exploitable. Secret values are never recorded."
        )
    )
    lines.extend(["", "### Exposed secrets", ""])
    lines.extend(f"- {cell(item)}" for item in _secret_state(secrets))
    rows = _rows(secrets)
    remediation = _mapping(secrets.get("remediation"))
    by_origin_remedy = _mapping(secrets.get("remediation_by_origin"))
    lines.append("")
    if rows:
        shown = _report_rows(rows)
        for line in _count_lines(secrets, _mapping(secrets.get("counts")), rows):
            lines.extend([cell(line), ""])
        for line in _origin_lines(
            _mapping(secrets.get("counts")),
            "by_origin",
            shown,
            len(rows) + int(secrets.get("findings_truncated") or 0),
        ):
            lines.extend([cell(line), ""])
        lines.extend(
            [
                (
                    "| Location (starting line) | Origin | Rule | Confidence | Assessment "
                    "| Found in | Fingerprint | What to do |"
                ),
                "|---|---|---|---|---|---|---|---|",
            ]
        )
        for row in shown:
            lines.append(
                "| "
                + " | ".join(
                    [
                        code(_location(row)),
                        cell(origin_text(row_origin(row), row.get("origin_reason"))),
                        code(str(row.get("rule_id"))),
                        cell(str(row.get("confidence", "")).replace("_", " ")),
                        cell(_assessment(row)),
                        cell(_secret_where(row)),
                        code(str(row.get("fingerprint") or "n/a")),
                        cell(_secret_remedy(row, remediation, by_origin_remedy)),
                    ]
                )
                + " |"
            )
        hidden = len(rows) - len(shown) + int(secrets.get("findings_truncated") or 0)
        if hidden > 0:
            lines.extend(["", f"{hidden} more row(s) are listed in results.json."])
    else:
        lines.append(cell("No secret candidate matched the rules in the checked scope."))
    lines.extend(_crypto_markdown(crypto, cell, code))
    return lines


def _crypto_markdown(
    part: Mapping[str, Any], cell: Callable[[str], str], code: Callable[[str], str]
) -> list[str]:
    types = _rows(part, "file_types_present")
    if not types and not part.get("key_material_total"):
        return []
    rules = _mapping(part.get("rules"))
    lines = ["", "### Cryptography", ""]
    lines.append(
        "- "
        + cell(
            f"Checked {part.get('files_scanned', 0)} file(s): "
            + ", ".join(f"{row.get('label')} ({row.get('files')})" for row in types)
            + "."
        )
    )
    lines.append("- " + cell(_catalogue_text(_mapping(part.get("catalogue")))))
    rows: Sequence[Mapping[str, Any]] = [
        row for row in _rows(part) if row.get("category") in {"weak", "quantum_vulnerable"}
    ]
    lines.append("")
    if rows:
        shown = _report_rows(rows)
        by_origin_remedy = _mapping(part.get("remediation_by_origin"))
        for line in _origin_lines(
            _mapping(part.get("counts")),
            "by_origin",
            shown,
            len(rows) + int(part.get("findings_truncated") or 0),
        ):
            lines.extend([cell(line), ""])
        lines.extend(
            [
                (
                    "| Location (starting line) | Origin | Algorithm or setting | Category "
                    "| Severity | Suggested replacement |"
                ),
                "|---|---|---|---|---|---|",
            ]
        )
        for row in shown:
            category = str(row.get("category"))
            algorithm = str(row.get("algorithm"))
            if row.get("key_bits"):
                algorithm += f" ({row.get('key_bits')} bits)"
            if row.get("test_or_example") is True:
                algorithm += "; test or example path"
            replacement = str(_mapping(rules.get(str(row.get("rule_id")))).get("replacement", ""))
            lines.append(
                f"| {code(_location(row))} | "
                f"{cell(origin_text(row_origin(row), row.get('origin_reason')))} | {cell(algorithm)} | "
                f"{cell(_CATEGORY_LABELS.get(category, category))} | {cell(str(row.get('severity')))} | "
                f"{cell(_with_origin_remedy(replacement, row, by_origin_remedy))} |"
            )
        hidden = len(rows) - len(shown) + int(part.get("findings_truncated") or 0)
        if hidden > 0:
            lines.extend(["", f"{hidden} more row(s) are listed in results.json."])
    else:
        lines.append(cell("No weak or quantum-vulnerable use matched the catalogue."))
    related = _rows(part, "related_existing_findings")
    if related:
        lines.extend(
            [
                "",
                cell(
                    "Also reported by source-security rules (rated under Risky source patterns, "
                    "not counted again): "
                    + ", ".join(
                        f"{row.get('finding_id')} ({row.get('occurrences')})" for row in related
                    )
                    + "."
                ),
            ]
        )
    options = _rows(part, "post_quantum_options")
    if options:
        lines.extend(["", "Post-quantum options:", ""])
        lines.extend(
            f"- {cell(str(row.get('label')) + ': ' + str(row.get('text')))}" for row in options
        )
    return lines
