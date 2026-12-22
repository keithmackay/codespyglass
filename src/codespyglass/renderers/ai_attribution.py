"""The declared AI authorship section (#166) for report.html and report.md.

Every value is escaped. A ratio is shown as a range with its denominator; no
attributed change reads "0 attributable", never "0%", and unmeasured figures read
"Not available".
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from codespyglass.renderers.markdown_text import escape_markdown as _md

HEADING = "Declared AI authorship"
CAUTION = (
    "This measures declared or attributable AI authorship (trailers, footers, AI-agent "
    "accounts and, with --hosted, pull-request metadata), not true AI involvement. "
    "Assistants that leave no trace are invisible, so the real share can be higher. "
    "Trailers are claims and are counted as claimed. It feeds no grade or priority."
)
_STATE_LABELS = {
    "completed": "Complete",
    "shallow": "Shallow clone (partial)",
    "limit_reached": "Limit reached (partial)",
    "timed_out": "Timed out (partial)",
    "partial_clone": "Partial clone: lines not measured",
    "history_unavailable": "History incomplete",
    "skipped": "Not read",
}
_MEASURES = (
    ("pull_requests", "Pull requests (hosted, opt-in)"),
    ("commits", "Commits (non-merge, local Git)"),
    ("code_at_head", "Code at HEAD (surviving source lines)"),
    ("lines_added", "Source lines added in the window"),
)


def _count(value: Any) -> str:
    return f"{value:,}" if type(value) is int else "not available"


def _share(value: Any) -> str:
    if not isinstance(value, (int, float)):
        return ""
    percent = value * 100
    return f"{percent:.1f}%" if percent >= 0.1 else "<0.1%"


def lower_text(row: Mapping[str, Any]) -> str:
    """The explicit-attribution lower bound, in words."""
    result = row.get("result")
    if result == "not_available":
        return "Not available"
    denominator = _count(row.get("denominator"))
    if result == "none_attributable":
        return f"0 attributable (of {denominator}); blind spots apply"
    return f"{_share(row.get('lower_share'))} ({_count(row.get('explicit'))} of {denominator})"


def upper_text(row: Mapping[str, Any]) -> str:
    """The upper bound: explicit plus suggestive signals."""
    if row.get("result") == "not_available":
        return "Not available"
    explicit, suggestive = row.get("explicit"), row.get("suggestive")
    total = (explicit or 0) + (suggestive or 0) if type(explicit) is int else None
    if not total:
        return f"0 attributable (of {_count(row.get('denominator'))})"
    return f"{_share(row.get('upper_share'))} ({total:,} of {_count(row.get('denominator'))})"


def coverage_text(row: Mapping[str, Any]) -> str:
    """How much of what was observed could be classified at all."""
    if row.get("result") == "not_available":
        return "Not available"
    observed, classified = row.get("observed"), row.get("classified")
    if type(observed) is not int or type(classified) is not int:
        return "Not available"
    share = row.get("classified_share")
    return f"{_count(classified)} of {_count(observed)}" + (
        f" ({_share(share)})" if isinstance(share, (int, float)) and share < 1 else ""
    )


def _window(block: Mapping[str, Any]) -> str:
    since, until = block.get("since"), block.get("until")
    if not since and not until:
        return "all reachable history (no --since/--until window)"
    return f"{since or 'start of history'} to {until or 'scan date'}"


def _rows(value: Any) -> list[Mapping[str, Any]]:
    return [item for item in value if isinstance(item, Mapping)] if isinstance(value, list) else []


def _measure(block: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = block.get(key)
    if key == "pull_requests" and isinstance(value, Mapping):
        value = value.get("ratio")
    return value if isinstance(value, Mapping) else {"result": "not_available"}


def _notes(block: Mapping[str, Any]) -> list[str]:
    notes = []
    pulls = block.get("pull_requests")
    if isinstance(pulls, Mapping) and pulls.get("reason"):
        notes.append(str(pulls["reason"]))
    commits = block.get("commits") if isinstance(block.get("commits"), Mapping) else {}
    assert isinstance(commits, Mapping)
    squash = commits.get("squash_merge_like_commits")
    if type(squash) is int and squash:
        notes.append(
            f"{squash:,} commit(s) look like hosted squash merges; their trailers survive only "
            "when the host copied them into the squash message."
        )
    automation = commits.get("automation_commits")
    if type(automation) is int and automation:
        notes.append(
            f"{automation:,} commit(s) by non-AI automation (dependency or CI bots) are counted "
            "as neither AI nor human attribution."
        )
    markers = _rows(block.get("repository_markers"))
    if markers:
        notes.append(
            "AI-assistant configuration present (context only, not proof for any change): "
            + ", ".join(f"{row.get('label')} ({row.get('repositories')} repo)" for row in markers)
            + "."
        )
    if block.get("developer_breakdown") != "included":
        notes.append(
            "No per-developer breakdown: developer tracking is off (--no-developer-tracking), "
            "so only repository-level ratios are shown."
        )
    for row in _rows(block.get("repositories")):
        if row.get("state") != "completed":
            label = _STATE_LABELS.get(str(row.get("state")), str(row.get("state")))
            notes.append(
                f"Repository {row.get('path')}: {label}."
                + (f" {row.get('reason')}" if row.get("reason") else "")
            )
    return notes


def render_ai_attribution_html(
    block: Mapping[str, Any] | None, *, escape: Callable[[object], str]
) -> str:
    """The section for report.html; empty when the block was not collected."""
    if not isinstance(block, Mapping):
        return ""
    out = [
        '<section class="section" id="ai-attribution" aria-labelledby="ai-attribution-heading">',
        f'<h2 id="ai-attribution-heading">{escape(HEADING)}</h2>',
        f'<p class="section-intro">{escape(CAUTION)}</p>',
        f'<p class="muted">Status: {escape(block.get("status", "not supplied"))}. Window: '
        f"{escape(_window(block))}."
        + (f" {escape(block['reason'])}" if block.get("reason") else "")
        + "</p>",
        (
            '<div class="table-wrap" tabindex="0" role="group" aria-label="Declared AI authorship">'
            "<table><caption>Declared AI authorship (lower bound: explicit attribution; upper "
            "bound: also suggestive signals)</caption><thead><tr>"
            '<th scope="col">Measure</th><th scope="col">Lower bound (explicit)</th>'
            '<th scope="col">Upper bound</th><th scope="col">Classifiable</th></tr></thead><tbody>'
        ),
    ]
    for key, label in _MEASURES:
        row = _measure(block, key)
        out.append(
            f'<tr><th scope="row">{escape(label)}</th><td>{escape(lower_text(row))}</td>'
            f"<td>{escape(upper_text(row))}</td><td>{escape(coverage_text(row))}</td></tr>"
        )
    out.append("</tbody></table></div>")
    notes = _notes(block)
    if notes:
        out.append("<ul>" + "".join(f"<li>{escape(note)}</li>" for note in notes) + "</ul>")
    languages = _rows(block.get("languages"))
    if languages:
        out.append(f"<details><summary>By language ({len(languages):,})</summary>")
        out.append(
            '<div class="table-wrap" tabindex="0" role="group" aria-label="Declared AI authorship by language">'
            "<table><caption>Declared AI authorship by language</caption><thead><tr>"
            '<th scope="col">Language</th><th scope="col">Code at HEAD (lower)</th>'
            '<th scope="col">Code at HEAD (upper)</th><th scope="col">Lines added (lower)</th>'
            "</tr></thead><tbody>"
        )
        for row in languages:
            head = row.get("code_at_head") if isinstance(row.get("code_at_head"), Mapping) else {}
            added = row.get("lines_added") if isinstance(row.get("lines_added"), Mapping) else {}
            assert isinstance(head, Mapping) and isinstance(added, Mapping)
            out.append(
                f"<tr><td>{escape(row.get('language') or '')}</td>"
                f"<td>{escape(lower_text(head))}</td><td>{escape(upper_text(head))}</td>"
                f"<td>{escape(lower_text(added))}</td></tr>"
            )
        out.append("</tbody></table></div></details>")
    developers = _rows(block.get("developers"))
    if developers:
        out.append(f"<details><summary>By pseudonymous developer ({len(developers):,})</summary>")
        out.append(
            '<p class="muted">Shares are hidden below the small-sample thresholds used for line '
            "rework. A developer's attributed commits are commits they authored or co-authored "
            "with a declared assistant; this is not a performance measure.</p>"
        )
        out.append(
            '<div class="table-wrap" tabindex="0" role="group" aria-label="Declared AI authorship by developer">'
            "<table><caption>Declared AI authorship by developer</caption><thead><tr>"
            '<th scope="col">Developer</th><th scope="col">Commits (lower)</th>'
            '<th scope="col">Code at HEAD (lower)</th><th scope="col">Sample</th>'
            "</tr></thead><tbody>"
        )
        for row in developers:
            commits = row.get("commits") if isinstance(row.get("commits"), Mapping) else {}
            head = row.get("code_at_head") if isinstance(row.get("code_at_head"), Mapping) else {}
            assert isinstance(commits, Mapping) and isinstance(head, Mapping)
            out.append(
                f"<tr><td>{escape(row.get('label') or row.get('developer_id') or '')}</td>"
                f"<td>{escape(_small(commits))}</td><td>{escape(_small(head))}</td>"
                f"<td>{escape(str(row.get('sample', '')).replace('_', ' '))}</td></tr>"
            )
        out.append("</tbody></table></div></details>")
    out.append(_methodology_html(block, escape))
    out.append("</section>")
    return "\n".join(out)


def _small(row: Mapping[str, Any]) -> str:
    if row.get("result") == "attributed" and row.get("lower_share") is None:
        return f"{_count(row.get('explicit'))} of {_count(row.get('denominator'))} (sample too small for a share)"
    return lower_text(row)


def _methodology(block: Mapping[str, Any]) -> Mapping[str, Any]:
    value = block.get("methodology")
    return value if isinstance(value, Mapping) else {}


def _methodology_html(block: Mapping[str, Any], escape: Callable[[object], str]) -> str:
    method = _methodology(block)
    out = ["<details><summary>Methodology, signals and blind spots</summary>"]
    if method.get("measures"):
        out.append(f"<p>{escape(method['measures'])}</p>")
    signals = _rows(method.get("signals"))
    if signals:
        out.append(
            '<div class="table-wrap" tabindex="0" role="group" aria-label="Attribution signals">'
            "<table><caption>Signals</caption><thead><tr>"
            '<th scope="col">Signal</th><th scope="col">Band</th><th scope="col">Strength</th>'
            '<th scope="col">Shows</th><th scope="col">Cannot show</th></tr></thead><tbody>'
        )
        for row in signals:
            out.append(
                f"<tr><td>{escape(str(row.get('id', '')).replace('_', ' '))}</td>"
                f"<td>{escape(row.get('band', ''))}</td><td>{escape(row.get('strength', ''))}</td>"
                f"<td>{escape(row.get('shows', ''))}</td><td>{escape(row.get('cannot_show', ''))}</td></tr>"
            )
        out.append("</tbody></table></div>")
    bands = method.get("bands") if isinstance(method.get("bands"), Mapping) else {}
    assert isinstance(bands, Mapping)
    for heading, values in (
        ("Confidence of each band", [str(value) for value in bands.values()]),
        ("Known blind spots", [str(value) for value in method.get("blind_spots") or []]),
        ("Deliberately excluded", [str(value) for value in method.get("excluded_signals") or []]),
        ("Limitations", [str(value) for value in block.get("limitations") or []]),
    ):
        if values:
            out.append(f"<h4>{escape(heading)}</h4><ul>")
            out.extend(f"<li>{escape(value)}</li>" for value in values)
            out.append("</ul>")
    if method.get("update_path"):
        out.append(f'<p class="muted">{escape(method["update_path"])}</p>')
    out.append("</details>")
    return "".join(out)


def render_ai_attribution_markdown(block: Mapping[str, Any] | None) -> list[str]:
    """Markdown lines for report.md; none when the block was not collected."""
    if not isinstance(block, Mapping):
        return []
    lines = [
        f"### {HEADING}",
        "",
        _md(CAUTION),
        "",
        f"Status: {_md(str(block.get('status', 'not supplied')))}. Window: {_md(_window(block))}."
        + (f" {_md(str(block['reason']))}" if block.get("reason") else ""),
        "",
        "| Measure | Lower bound (explicit) | Upper bound | Classifiable |",
        "|---|---|---|---|",
    ]
    for key, label in _MEASURES:
        row = _measure(block, key)
        lines.append(
            f"| {_md(label)} | {_md(lower_text(row))} | {_md(upper_text(row))} | "
            f"{_md(coverage_text(row))} |"
        )
    notes = _notes(block)
    if notes:
        lines.append("")
        lines.extend(f"- {_md(note)}" for note in notes)
    method = _methodology(block)
    lines.extend(["", "#### Methodology", ""])
    if method.get("measures"):
        lines.extend([_md(str(method["measures"])), ""])
    signals = _rows(method.get("signals"))
    if signals:
        lines.extend(["| Signal | Band | Strength | Cannot show |", "|---|---|---|---|"])
        lines.extend(
            f"| {_md(str(row.get('id', '')).replace('_', ' '))} | {_md(str(row.get('band', '')))} | "
            f"{_md(str(row.get('strength', '')))} | {_md(str(row.get('cannot_show', '')))} |"
            for row in signals
        )
        lines.append("")
    bands = method.get("bands") if isinstance(method.get("bands"), Mapping) else {}
    assert isinstance(bands, Mapping)
    for value in [*bands.values(), *(method.get("blind_spots") or [])]:
        lines.append(f"- {_md(str(value))}")
    lines.extend(
        [
            "",
            (
                "Per-language and per-developer breakdowns, signal counts and the full "
                "methodology are in report.html and in results.json under ai_attribution. See "
                "docs/AI_ATTRIBUTION.md."
            ),
            "",
        ]
    )
    return lines
