"""Consistent display-only line counts; underlying measurements stay exact."""

from __future__ import annotations

import math
import re

LINE_UNITS_NOTE = (
    "Line counts use rounded thousands (k); positive counts below one thousand "
    "show <1k. Single-function lengths are exact. Exact measurements remain in the "
    "data files."
)


def format_kloc(value: object) -> str:
    """Render counts/rates in whole thousands, without turning unknown into zero."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return "Not measured"
    if abs(value) > 2**53 - 1 or not math.isfinite(value):
        return "Not measured"
    magnitude = abs(value)
    if not magnitude:
        return "0k"
    sign = "-" if value < 0 else ""
    if magnitude < 1000:
        return sign + "<1k"
    return sign + f"{math.floor(magnitude / 1000 + 0.5):,}k"


KLOC_JS = r"""
function formatKloc(value) {
  if (typeof value !== 'number' || !Number.isFinite(value) || Math.abs(value) > Number.MAX_SAFE_INTEGER) return 'Not measured';
  const magnitude = Math.abs(value);
  if (!magnitude) return '0k';
  const sign = value < 0 ? '-' : '';
  return sign + (magnitude < 1000 ? '<1k' : Math.floor(magnitude / 1000 + .5).toLocaleString('en-US') + 'k');
}
"""

# This applies only to raw, human-facing prose before HTML escaping. It is not an
# HTML/document rewrite: filenames, source coordinates, versions and percentages
# are not numeric line-count tokens, and rubric criteria deliberately skip it.
# The length of one function is not a size count: the review limit is 50 lines, so
# rounding it to thousands would hide the difference between 60 and 950. The
# priority wording "function spans N lines" and "N physical lines; review target
# is ..." keeps its exact count.
_NUMBER = r"[+-]?(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\.[0-9]+)?"
_LINE_COUNT = re.compile(
    rf"(?<![\w./:%-])(?<!function spans )(?<![0-9],)(?P<count>{_NUMBER}(?:\s*/\s*{_NUMBER})?)"
    r"(?P<space>\s+)(?P<unit>(?:(?:nonblank|blank|physical|source[- ]code|text|code|comment|total)\s+){0,3}lines\b|LOC\b|SLOC\b)(?![\w/\\]|\.[\w]|;\s*review target\b)",
    flags=re.IGNORECASE,
)


def format_line_prose(value: str) -> str:
    """Format explicitly unit-labeled counts in summaries, excluding criteria."""

    def replace(match: re.Match[str]) -> str:
        counts = []
        for part in match["count"].split("/"):
            token = part.replace(",", "").strip()
            shown = format_kloc(float(token))
            counts.append(
                "+" + shown if token.startswith("+") and shown != "Not measured" else shown
            )
        return "/".join(counts) + match["space"] + match["unit"]

    return _LINE_COUNT.sub(replace, value)
