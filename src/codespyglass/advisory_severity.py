"""Normalise OSV advisory severity to one level: none, low, medium, high or critical.

OSV records carry severity in several places, and ``severity[].score`` is usually a
CVSS vector string rather than a number. This module computes CVSS base scores from
vectors and applies a fixed fallback order, so a raw vector is never shown as a level:

1. the highest score computed from ``severity[]`` (``CVSS_V3``/``CVSS_V4`` vectors or
   plain numeric scores) together with OSV-Scanner's ``groups[].max_severity``;
2. a textual ``severity[]`` rating (the ``Ubuntu`` type);
3. ``database_specific.severity`` (GHSA ratings: LOW, MODERATE, HIGH, CRITICAL);
4. the highest ``affected[].ecosystem_specific.severity``;
5. otherwise unknown (``None``).

CVSS v3.x uses the standard v3.1 base-score formula. CVSS v4.0's official score needs
the macro-vector lookup table; instead a v4 vector is mapped onto the equivalent v3.1
base metrics and scored with the v3.1 formula (see :func:`cvss4_base_score`). That
approximation is conservative: it ignores Attack Requirements (never lowering the
score), treats any user interaction as Required, and treats any impact on subsequent
systems as a changed scope. Nothing here makes a network request.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

LEVELS = ("none", "low", "medium", "high", "critical")

_TEXT_LEVELS = {
    "none": "none",
    "negligible": "low",
    "low": "low",
    "moderate": "medium",
    "medium": "medium",
    "important": "high",
    "high": "high",
    "critical": "critical",
}

_V3_PREFIX = re.compile(r"^CVSS:3\.[01]/", re.ASCII)
_V4_PREFIX = re.compile(r"^CVSS:4\.0/", re.ASCII)
_NUMBER = re.compile(r"^(?:10(?:\.0+)?|[0-9](?:\.[0-9]+)?)$", re.ASCII)

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_V3_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_V4_REQUIRED = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
_IMPACT_RANK = {"N": 0, "L": 1, "H": 2}


@dataclass(frozen=True)
class AdvisorySeverity:
    """A normalised level plus the evidence it came from."""

    level: str | None
    source: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None


def level_for_score(score: float) -> str:
    """CVSS qualitative rating: 0 none, 0.1-3.9 low, 4.0-6.9 medium, 7.0-8.9 high, 9.0+ critical."""
    if score <= 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def level_for_text(value: object) -> str | None:
    """Map a publisher rating (GHSA, Ubuntu, ecosystem text) to a level, or ``None``."""
    if not isinstance(value, str):
        return None
    return _TEXT_LEVELS.get(value.strip().casefold())


def _roundup(value: float) -> float:
    """CVSS v3.1 Roundup: the smallest one-decimal number >= value, float-safe."""
    integer = round(value * 100000)
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0


def _metrics(vector: str, prefix: re.Pattern[str]) -> dict[str, str] | None:
    text = vector.strip()
    match = prefix.match(text)
    if match is None:
        return None
    metrics: dict[str, str] = {}
    for part in text[match.end() :].split("/"):
        key, separator, value = part.partition(":")
        if not separator or not key or not value or key in metrics:
            return None
        metrics[key] = value
    return metrics


def _v31_score(
    av: str, ac: str, pr: str, ui: str, changed: bool, c: str, i: str, a: str
) -> float | None:
    try:
        iss = 1 - (1 - _CIA[c]) * (1 - _CIA[i]) * (1 - _CIA[a])
        privileges = (_PR_CHANGED if changed else _PR_UNCHANGED)[pr]
        exploitability = 8.22 * _AV[av] * _AC[ac] * privileges * _UI[ui]
    except KeyError:
        return None
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    if changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))


def cvss3_base_score(vector: str) -> float | None:
    """Base score of a ``CVSS:3.0/`` or ``CVSS:3.1/`` vector; ``None`` when invalid."""
    metrics = _metrics(vector, _V3_PREFIX)
    if metrics is None or any(key not in metrics for key in _V3_REQUIRED):
        return None
    scope = metrics["S"]
    if scope not in {"U", "C"}:
        return None
    return _v31_score(
        metrics["AV"],
        metrics["AC"],
        metrics["PR"],
        metrics["UI"],
        scope == "C",
        metrics["C"],
        metrics["I"],
        metrics["A"],
    )


def _worst(*values: str) -> str:
    return max(values, key=lambda value: _IMPACT_RANK.get(value, -1))


def cvss4_base_score(vector: str) -> float | None:
    """Conservative approximation of a ``CVSS:4.0/`` base score; ``None`` when invalid.

    The v4 base metrics are mapped onto v3.1 and scored with the v3.1 formula:
    AV, AC and PR carry over; AT is ignored (never lowers the score); UI ``N`` stays
    ``N`` and ``P``/``A`` become ``R``; each of C/I/A is the worse of the vulnerable
    and subsequent system impact; any subsequent impact makes the scope changed.
    Threat, environmental and supplemental metrics are ignored. The result is not
    the official CVSS v4.0 score, but on the vectors tested it falls in the same
    qualitative level or one above it.
    """
    metrics = _metrics(vector, _V4_PREFIX)
    if metrics is None or any(key not in metrics for key in _V4_REQUIRED):
        return None
    impacts = ("VC", "VI", "VA", "SC", "SI", "SA")
    if metrics["AT"] not in {"N", "P"} or any(metrics[key] not in _CIA for key in impacts):
        return None
    ui = {"N": "N", "P": "R", "A": "R"}.get(metrics["UI"])
    if ui is None:
        return None
    changed = any(metrics[key] != "N" for key in ("SC", "SI", "SA"))
    return _v31_score(
        metrics["AV"],
        metrics["AC"],
        metrics["PR"],
        ui,
        changed,
        _worst(metrics["VC"], metrics["SC"]),
        _worst(metrics["VI"], metrics["SI"]),
        _worst(metrics["VA"], metrics["SA"]),
    )


def cvss_base_score(value: str) -> float | None:
    """Score a CVSS v3.x/v4.0 vector or a plain 0-10 number; ``None`` otherwise."""
    text = value.strip()
    if _NUMBER.match(text):
        return float(text)
    if _V3_PREFIX.match(text):
        return cvss3_base_score(text)
    if _V4_PREFIX.match(text):
        return cvss4_base_score(text)
    return None


def severity_level(value: object) -> str:
    """Normalise any stored severity text to a level or ``"unknown"``.

    Accepts a level or publisher rating, a numeric score, a CVSS vector, or the
    ``"<TYPE>: <score>"`` form earlier versions stored, so saved results that hold
    a raw vector still count in the right bucket.
    """
    if not isinstance(value, str):
        return "unknown"
    text = value.strip()
    textual = level_for_text(text)
    if textual is not None:
        return textual
    kind, separator, rest = text.partition(": ")
    candidate = rest if separator and kind.upper().startswith(("CVSS", "UBUNTU")) else text
    textual = level_for_text(candidate)
    if textual is not None:
        return textual
    score = cvss_base_score(candidate)
    return level_for_score(score) if score is not None else "unknown"


def display_bucket(value: object) -> str:
    """Report bucket for stored severity: critical, high, medium, low or unknown.

    A CVSS ``none`` (score 0.0) is classified, so it is listed with low rather than
    as unrated.
    """
    level = severity_level(value)
    return "low" if level == "none" else level


def _group_scores(groups: object, ids: set[str]) -> Iterable[float]:
    if not isinstance(groups, list):
        return
    for group in groups:
        if not isinstance(group, Mapping):
            continue
        members = {
            value
            for key in ("ids", "aliases")
            for value in (group.get(key) or [])
            if isinstance(value, str)
        }
        if not members & ids:
            continue
        raw = group.get("max_severity")
        if isinstance(raw, (int, float)) and not isinstance(raw, bool):
            raw = str(raw)
        if isinstance(raw, str) and _NUMBER.match(raw.strip()):
            yield float(raw.strip())


def _highest_text(values: Iterable[object]) -> str | None:
    levels = [level for level in (level_for_text(value) for value in values) if level]
    return max(levels, key=LEVELS.index) if levels else None


def advisory_severity(vulnerability: Mapping[str, Any], groups: object = None) -> AdvisorySeverity:
    """Resolve one OSV record's severity using the documented fallback order.

    ``groups`` is the OSV-Scanner package group's ``groups`` list; a group whose
    ``ids`` or ``aliases`` include this advisory contributes its ``max_severity``.
    """
    best_score: float | None = None
    best_vector: str | None = None
    best_source: str | None = None
    ubuntu: list[object] = []
    entries = vulnerability.get("severity")
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, Mapping) or not isinstance(entry.get("score"), str):
            continue
        raw = entry["score"].strip()
        raw_type = entry.get("type")
        kind = raw_type if isinstance(raw_type, str) else ""
        score = cvss_base_score(raw)
        if score is None:
            ubuntu.append(raw)
            continue
        if best_score is None or score > best_score:
            best_score = score
            best_vector = raw if raw.startswith("CVSS:") else None
            if raw.startswith("CVSS:4"):
                best_source = "cvss_v4"
            elif raw.startswith("CVSS:3"):
                best_source = "cvss_v3"
            else:
                best_source = f"{kind.casefold() or 'cvss'}_score"
    identifiers = {
        value
        for value in (vulnerability.get("id"), *(vulnerability.get("aliases") or []))
        if isinstance(value, str)
    }
    for score in _group_scores(groups, identifiers):
        if best_score is None or score > best_score:
            best_score, best_source = score, "osv_scanner_max_severity"
    if best_score is not None:
        return AdvisorySeverity(level_for_score(best_score), best_source, best_score, best_vector)

    textual = _highest_text(ubuntu)
    if textual is not None:
        return AdvisorySeverity(textual, "severity_rating")

    specific = vulnerability.get("database_specific")
    if isinstance(specific, Mapping):
        textual = level_for_text(specific.get("severity"))
        if textual is not None:
            return AdvisorySeverity(textual, "database_specific")

    affected = vulnerability.get("affected")
    ecosystem_values = [
        item["ecosystem_specific"].get("severity")
        for item in (affected if isinstance(affected, list) else [])
        if isinstance(item, Mapping) and isinstance(item.get("ecosystem_specific"), Mapping)
    ]
    textual = _highest_text(ecosystem_values)
    if textual is not None:
        return AdvisorySeverity(textual, "ecosystem_specific")
    return AdvisorySeverity(None)
