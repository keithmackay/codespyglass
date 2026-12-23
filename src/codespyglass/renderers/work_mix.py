"""Donut chart and key for the AI review's classification of recent commit subjects."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from html import escape
from typing import Any

from codespyglass.insights.llm import WORK_TYPES

# Okabe-Ito colours in a fixed order, one per WORK_TYPES entry, so a category keeps its colour
# in every report. Order checked with the dataviz validator against the AI box surface (#f7f4fd):
# lightness band, chroma floor, adjacent-pair colour-blind separation (worst deutan dE 9.6) and
# normal-vision separation (worst 20.0) all pass; "other" is a deliberate neutral gray. Three
# slots sit below 3:1 against the surface, so the key always prints counts and percentages as text.
WORK_COLORS: Mapping[str, str] = {
    "feature": "#0072B2",
    "fix": "#D55E00",
    "refactor": "#009E73",
    "test": "#E69F00",
    "docs": "#56B4E9",
    "chore": "#CC79A7",
    "other": "#8A8A8A",
}
SURFACE = "#f7f4fd"
MIN_SLICE = 0.012  # smallest share of the ring a non-zero slice is drawn with (about 4 degrees)
_SIZE = 180
_CENTER = _SIZE / 2
_OUTER = 86.0
_INNER = 54.0


def _e(value: object) -> str:
    return escape("" if value is None else str(value), quote=True)


def _count(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def clean_counts(raw: object) -> dict[str, int]:
    """Counts for known categories only; unknown names and non-integer or negative values are
    dropped, as llm.py does when it sanitises the model's reply."""
    if not isinstance(raw, Mapping):
        return {}
    out: dict[str, int] = {}
    for kind in WORK_TYPES:
        count = _count(raw.get(kind))
        if count is not None:
            out[kind] = count
    return out


def tenths(counts: Mapping[str, int]) -> dict[str, int]:
    """Percentages in tenths of a percent by largest-remainder rounding, so they sum to 1000."""
    total = sum(counts.values())
    if total <= 0:
        return {kind: 0 for kind in counts}
    exact = {kind: count * 1000 / total for kind, count in counts.items()}
    shares = {kind: math.floor(value) for kind, value in exact.items()}
    spare = 1000 - sum(shares.values())
    order = sorted(exact, key=lambda kind: (shares[kind] - exact[kind], kind))
    for kind in order[:spare]:
        shares[kind] += 1
    return shares


def _fractions(counts: Mapping[str, int]) -> dict[str, float]:
    """Slice sizes for drawing: tiny non-zero slices are widened to MIN_SLICE and the others
    shrink to make room. Only the drawing changes; the key shows the real values."""
    total = sum(counts.values())
    raw = {kind: count / total for kind, count in counts.items() if count > 0}
    small = {kind for kind, share in raw.items() if share < MIN_SLICE}
    room = 1 - MIN_SLICE * len(small)
    # A plain loop, not sum(): the report script repeats this arithmetic step for step, and
    # sum() of floats is compensated on newer Pythons.
    big_total = 0.0
    for kind, share in raw.items():
        if kind not in small:
            big_total += share
    return {
        kind: MIN_SLICE if kind in small else share * room / big_total
        for kind, share in raw.items()
    }


def _point(radius: float, turn: float) -> str:
    angle = 2 * math.pi * turn
    return f"{_CENTER + radius * math.sin(angle):.2f},{_CENTER - radius * math.cos(angle):.2f}"


def _hover(kind: str, label: str, share: str, tip: str) -> tuple[str, str]:
    """Attributes and child `<title>` that name a slice on hover, focus or click."""
    attrs = f'data-kind="{kind}" data-label="{_e(label)}" data-share="{share}" tabindex="0"'
    return attrs, f"<title>{_e(tip)}</title>"


def _segment(
    kind: str, start: float, end: float, color: str, surface: str, label: str, share: str, tip: str
) -> str:
    large = 1 if end - start > 0.5 else 0
    path = (
        f"M{_point(_OUTER, start)}A{_OUTER:g},{_OUTER:g} 0 {large} 1 {_point(_OUTER, end)}"
        f"L{_point(_INNER, end)}A{_INNER:g},{_INNER:g} 0 {large} 0 {_point(_INNER, start)}Z"
    )
    attrs, title = _hover(kind, label, share, tip)
    return (
        f'<path class="wm-seg" {attrs} d="{path}" fill="{color}" '
        f'stroke="{surface}" stroke-width="2" stroke-linejoin="round">{title}</path>'
    )


def _ring(kind: str, color: str, label: str, share: str, tip: str) -> str:
    # One category at 100%: a single arc cannot close a ring, so draw a stroked circle.
    mid = (_OUTER + _INNER) / 2
    attrs, title = _hover(kind, label, share, tip)
    return (
        f'<circle class="wm-seg wm-full" {attrs} cx="{_CENTER:g}" cy="{_CENTER:g}" '
        f'r="{mid:g}" fill="none" stroke="{color}" stroke-width="{_OUTER - _INNER:g}">{title}</circle>'
    )


def donut_svg(
    counts: Mapping[str, int],
    title: str,
    description: str,
    *,
    order: Sequence[str] = WORK_TYPES,
    colors: Mapping[str, str] = WORK_COLORS,
    labels: Mapping[str, str] | None = None,
    center: str | None = None,
    unit: str = "commits",
    surface: str = SURFACE,
) -> str:
    """Static donut for non-negative counts with a positive total; segments run clockwise from
    the top in `order`. Each slice names itself on hover (a `<title>`) and, with the donut script,
    in the centre on hover, focus or click. The work-mix estimate script draws the same markup
    in the browser."""
    fractions = _fractions(counts)
    total = sum(counts.values())
    shares = tenths(counts)

    def describe(kind: str) -> tuple[str, str, str]:
        label = labels[kind] if labels and kind in labels else kind
        share = _pct(shares[kind])
        return label, share, f"{label}: {counts[kind]:,} {unit} ({share})"

    if len(fractions) == 1:
        only = next(iter(fractions))
        body = _ring(only, colors[only], *describe(only))
    else:
        parts: list[str] = []
        turn = 0.0
        for kind in order:
            if kind in fractions:
                parts.append(
                    _segment(
                        kind, turn, turn + fractions[kind], colors[kind], surface, *describe(kind)
                    )
                )
                turn += fractions[kind]
        body = "".join(parts)
    return (
        f'<svg class="wm-donut" role="img" viewBox="0 0 {_SIZE} {_SIZE}" width="{_SIZE}" '
        f'height="{_SIZE}" aria-label="{_e(title)}"><title>{_e(title)}</title>'
        f"<desc>{_e(description)}</desc>{body}"
        f'<text class="wm-c1" x="{_CENTER:g}" y="{_CENTER - 2:g}" text-anchor="middle" font-size="26" '
        f'font-weight="700" fill="#1f2430">{_e(center or f"{total:,}")}</text>'
        f'<text class="wm-c2" x="{_CENTER:g}" y="{_CENTER + 16:g}" text-anchor="middle" font-size="12" '
        f'fill="#4a5060">{_e(unit)}</text></svg>'
    )


GEOMETRY = {
    "size": _SIZE,
    "center": _CENTER,
    "outer": _OUTER,
    "inner": _INNER,
    "min_slice": MIN_SLICE,
}


def _pct(value: int) -> str:
    return f"{value // 10}.{value % 10}%"


def _key(counts: Mapping[str, int], shares: Mapping[str, int]) -> str:
    rows = []
    for kind in WORK_TYPES:
        count = counts.get(kind)
        if count is None:
            continue
        if count:
            swatch = f'<i class="wm-sw" style="background:{WORK_COLORS[kind]}"></i>'
            cls = ""
        else:
            swatch = f'<i class="wm-sw wm-sw0" style="border-color:{WORK_COLORS[kind]}"></i>'
            cls = ' class="wm-zero"'
        rows.append(
            f"<tr{cls}><td>{swatch}</td><th scope=row>{_e(kind)}</th>"
            f'<td class="num">{count:,}</td><td class="num">{_pct(shares[kind])}</td></tr>'
        )
    return (
        '<table class="wm-key"><thead><tr><th></th><th>Type</th><th class="num">Commits</th>'
        '<th class="num">Share</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table>"
    )


def _words(counts: Mapping[str, int], shares: Mapping[str, int]) -> str:
    return "; ".join(
        f"{kind} {counts[kind]} ({_pct(shares[kind])})" for kind in WORK_TYPES if counts.get(kind)
    )


def _coverage(mix: Mapping[str, Any], label: int) -> tuple[str, str]:
    """The heading's bracketed text and the note saying which commits were classified."""
    raw = mix.get("window")
    window: Mapping[str, Any] = raw if isinstance(raw, Mapping) else {}
    days, total = _count(window.get("window_days")), _count(window.get("commits_in_window"))
    first, last = window.get("from"), window.get("to")
    notes = []
    if isinstance(first, str) and isinstance(last, str) and first and last:
        notes.append(f"Covers commits from {first} to {last}.")
    if not days or not total:
        if notes:
            notes.append(
                "Too few commits were found in the usual period, so the newest commits are used."
            )
        return f"most recent {label:,} commits", " ".join(notes)
    sampled = label < total
    if sampled:
        notes.append("The commits classified are an even sample across the period.")
    if window.get("history_covers_window") is False:
        notes.append(
            f"The Git history that was read does not cover the full {days:,} days, so this is a "
            "partial view of that period."
        )
    elif window.get("history_starts_in_window") is True:
        notes.append(
            f"The history starts less than {days:,} days ago, so this is a partial view of "
            "that period."
        )
    counted = f"{label:,} of {total:,} commits sampled" if sampled else f"{total:,} commits"
    return f"last {days:,} days: {counted}", " ".join(notes)


def render_work_mix(mix: Mapping[str, Any]) -> str:
    """The collapsible 'Recent work, classified' part of the AI box, or '' when there is none."""
    if not isinstance(mix, Mapping) or not mix:
        return ""
    sent = _count(mix.get("commits_classified"))
    counts = clean_counts(mix.get("counts"))
    classified = sum(counts.values())
    label = sent if sent else classified
    coverage, note = _coverage(mix, label) if label else ("", "")
    heading = f"Recent work, classified ({coverage})" if coverage else "Recent work, classified"
    out = [f"<details class=brief-more><summary>{_e(heading)}</summary>"]
    out.append(
        '<p class="brief-note">The model\'s own sort of recent commit subjects. It differs from '
        "the keyword-based “Fixes versus new work” tile.</p>"
    )
    if note:
        out.append(f'<p class="brief-note">{_e(note)}</p>')
    if classified <= 0:
        out.append("<p>The model returned no usable classification, so there is no chart.</p>")
    else:
        shares = tenths(counts)
        if sent is not None and sent != classified:
            relation = "more than the" if classified > sent else "fewer than the"
            out.append(
                f'<p class="brief-note"><strong>{sent:,} subjects sent; {classified:,} '
                f"classified.</strong> The model's counts add up to {relation} number sent, so "
                "the chart and percentages use the classified total.</p>"
            )
        description = f"Recent commits by type, {classified:,} classified: " + _words(
            counts, shares
        )
        out.append(
            '<div class="wm-wrap">'
            + donut_svg(counts, "Recent work by commit type", description + ".")
            + _key(counts, shares)
            + "</div>"
        )
    raw_themes = mix.get("themes")
    themes = raw_themes if isinstance(raw_themes, list) else []
    shown = [str(theme) for theme in themes if isinstance(theme, str) and theme.strip()]
    if shown:
        out.append(
            "<strong>Recent themes</strong><ul>"
            + "".join(f"<li>{_e(theme)}</li>" for theme in shown)
            + "</ul>"
        )
    out.append("</details>")
    return "".join(out)


WORK_MIX_STYLE = """
.wm-wrap{display:flex;flex-wrap:wrap;gap:1rem 1.6rem;align-items:center;margin:.4rem 0 .6rem}
.wm-donut{flex:0 0 auto;max-width:100%;height:auto}
.wm-seg{cursor:pointer}.wm-seg:hover,.wm-seg:focus{opacity:.82;outline:none}
.wm-seg.wm-pin{stroke:#1f2430}
.wm-key{flex:1 1 15rem;min-width:0;width:auto;max-width:26rem}
.wm-key th[scope=row]{font-weight:600}.wm-key td:first-child{width:1.4rem;padding-right:0}
.wm-sw{display:inline-block;width:.95rem;height:.95rem;border-radius:3px;vertical-align:-2px;print-color-adjust:exact;-webkit-print-color-adjust:exact}
.wm-sw0{background:transparent;border:2px solid;box-sizing:border-box}
.wm-zero{color:var(--muted)}
"""

# One delegated handler for every donut on the page, so charts the work-mix script redraws keep
# working. Hover, focus or a click puts the slice's name and share in the centre; a click pins it
# until the next click, and leaving a slice restores the pinned one, else the total.
DONUT_LABEL_SCRIPT = """<script id="codespyglass-donut-labels">
(function(){
  function seg(e){var t=e.target; return t&&t.closest?t.closest('.wm-seg'):null;}
  function paint(svg,s){
    var a=svg.querySelector('.wm-c1'), b=svg.querySelector('.wm-c2'); if(!a||!b) return;
    if(!svg.__wm) svg.__wm=[a.textContent,b.textContent,a.getAttribute('font-size'),b.getAttribute('font-size')];
    if(s){
      a.textContent=s.getAttribute('data-label'); b.textContent=s.getAttribute('data-share');
      a.setAttribute('font-size','13'); b.setAttribute('font-size','13');
    } else {
      a.textContent=svg.__wm[0]; b.textContent=svg.__wm[1];
      a.setAttribute('font-size',svg.__wm[2]); b.setAttribute('font-size',svg.__wm[3]);
    }
  }
  function rest(svg){paint(svg,svg.__pin||null);}
  function over(e){var s=seg(e); if(s) paint(s.ownerSVGElement,s);}
  function out(e){var s=seg(e); if(s) rest(s.ownerSVGElement);}
  function pick(s){
    var svg=s.ownerSVGElement, was=svg.__pin===s;
    Array.prototype.forEach.call(svg.querySelectorAll('.wm-pin'),function(n){n.classList.remove('wm-pin');});
    svg.__pin=was?null:s; if(!was) s.classList.add('wm-pin');
    paint(svg,s);
  }
  document.addEventListener('mouseover',over); document.addEventListener('mouseout',out);
  document.addEventListener('focusin',over); document.addEventListener('focusout',out);
  document.addEventListener('click',function(e){var s=seg(e); if(s) pick(s);});
  document.addEventListener('keydown',function(e){
    var s=seg(e); if(s&&(e.key==='Enter'||e.key===' ')){e.preventDefault(); pick(s);}
  });
})();
</script>"""
