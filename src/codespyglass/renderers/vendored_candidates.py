"""HTML and Markdown tables for suggested and declared upstream folders."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from codespyglass.models import FolderDecision

INTRO = (
    "These folders show signs of being copies of upstream projects. This is a suggestion from "
    "local evidence: nothing was reclassified. Rerun with --vendored for a folder to keep it out "
    "of the team's results while still checking its dependencies, or --exclude to leave it out "
    "entirely."
)
_DECISIONS = {"declared_vendored": "Declared vendored", "undecided": "Not declared"}


def _share(row: Mapping[str, Any]) -> str:
    share = row["share_of_lines"]
    return "unknown" if share is None else f"{share:.1%}"


def _signal(signal: Mapping[str, Any]) -> str:
    return f"{signal['label']}: {signal['detail']}"


def render_vendored_candidates_html(
    rows: Sequence[Mapping[str, Any]],
    decisions: Sequence[FolderDecision],
    *,
    escape: Callable[[object], str],
) -> str:
    """The section, or nothing when there is no suggestion and no declared folder."""
    if not rows and not decisions:
        return ""
    out = [
        '<section class="section" id="vendored-candidates" aria-labelledby="vendored-candidates-heading">',
        '<h2 id="vendored-candidates-heading">Possible vendored or upstream code</h2>',
    ]
    if rows:
        out.append(
            f'<p class="section-intro">{escape(INTRO)}</p>'
            '<div class="table-wrap" role="group" aria-label="Possible vendored folders table" '
            'tabindex="0"><table><thead><tr><th scope="col">Folder</th>'
            '<th scope="col">Share of lines</th><th scope="col">Signals</th>'
            '<th scope="col">Confidence</th><th scope="col">Status</th></tr></thead><tbody>'
        )
        for row in rows:
            signals = "".join(f"<li>{escape(_signal(signal))}</li>" for signal in row["signals"])
            out.append(
                f'<tr><th scope="row"><code>{escape(row["path"])}</code></th>'
                f"<td>{escape(_share(row))}</td><td><ul>{signals}</ul></td>"
                f"<td>{escape(str(row['confidence']).capitalize())}</td>"
                f"<td>{escape(_DECISIONS[row['decision']])}</td></tr>"
            )
        out.append("</tbody></table></div>")
    if decisions:
        out.append(
            "<h3>Folders declared vendored or excluded</h3>"
            '<div class="table-wrap" role="group" aria-label="Declared folders table" '
            'tabindex="0"><table><thead><tr><th scope="col">Pattern</th>'
            '<th scope="col">Decision</th><th scope="col">Why</th></tr></thead><tbody>'
        )
        out.extend(
            f'<tr><th scope="row"><code>{escape(item.pattern)}</code></th>'
            f"<td>{escape(item.decision.capitalize())}</td><td>{escape(item.reason)}</td></tr>"
            for item in decisions
        )
        out.append("</tbody></table></div>")
    out.append("</section>")
    return "".join(out)


def render_vendored_candidates_markdown(
    rows: Sequence[Mapping[str, Any]],
    decisions: Sequence[FolderDecision],
    *,
    cell: Callable[[str], str],
) -> list[str]:
    if not rows and not decisions:
        return []
    lines = ["", "## Possible vendored or upstream code", ""]
    if rows:
        lines.extend(
            [
                INTRO,
                "",
                "| Folder | Share of lines | Signals | Confidence | Status |",
                "|---|---:|---|---|---|",
            ]
        )
        lines.extend(
            f"| {cell(row['path'])} | {_share(row)} | "
            f"{cell(' '.join(_signal(signal) for signal in row['signals']))} | "
            f"{row['confidence']} | {_DECISIONS[row['decision']]} |"
            for row in rows
        )
    if decisions:
        lines.extend(
            [
                "",
                "### Folders declared vendored or excluded",
                "",
                "| Pattern | Decision | Why |",
                "|---|---|---|",
            ]
        )
        lines.extend(
            f"| {cell(item.pattern)} | {item.decision} | {cell(item.reason)} |"
            for item in decisions
        )
    return lines
