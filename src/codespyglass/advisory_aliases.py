"""Rate an advisory that carries no severity from its alias records.

Some advisory databases (PyPA's ``PYSEC-`` records, for example) publish no severity,
while the CVE or GHSA record for the same vulnerability has one. The rating is taken
from:

1. other matches in the same scan that name the same vulnerability (no request);
2. in online mode only, the public OSV.dev record of each remaining CVE or GHSA alias.

The highest rating found wins. An advisory with no rated alias stays unrated. Only
public advisory identifiers are sent, never package names, paths or source.
"""

from __future__ import annotations

import http.client
import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Sequence
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from codespyglass.advisory_severity import LEVELS, AdvisorySeverity, advisory_severity
from codespyglass.network_tls import urlopen_verified

if TYPE_CHECKING:
    from codespyglass.analyzers.osv_scanner import Vulnerability

OSV_RECORD_URL = "https://api.osv.dev/v1/vulns/"
REQUEST_TIMEOUT_SECONDS = 10
MAX_LOOKUP_SECONDS = 60
MAX_LOOKUPS = 200
MAX_RECORD_BYTES = 8 * 1024 * 1024
MAX_CONSECUTIVE_FAILURES = 3

_LOOKUP_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}|GHSA(?:-[0-9a-z]{4}){3}", re.ASCII | re.IGNORECASE)
_clock: Callable[[], float] = time.monotonic

Rated = tuple[str, AdvisorySeverity]
"""The advisory ID a rating came from, and the rating."""


def fetch_osv_record(identifier: str) -> dict[str, Any] | None:
    """The public OSV.dev record for one CVE or GHSA ID; ``None`` when it has none.

    Raises ``OSError``, ``http.client.HTTPException`` or ``ValueError`` when the lookup
    did not complete, so a failure is never mistaken for a missing record.
    """
    if _LOOKUP_ID.fullmatch(identifier) is None:
        raise ValueError("not a CVE or GHSA identifier")
    request = urllib.request.Request(
        OSV_RECORD_URL + identifier,
        headers={"Accept": "application/json", "User-Agent": "CodeSpyglass"},
    )
    try:
        with urlopen_verified(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            body = response.read(MAX_RECORD_BYTES + 1)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise
    if len(body) > MAX_RECORD_BYTES:
        raise ValueError("advisory record is too large")
    record = json.loads(body)
    if not isinstance(record, dict) or str(record.get("id")).upper() != identifier.upper():
        raise ValueError("unexpected advisory record")
    return record


def _identifiers(item: Vulnerability) -> set[str]:
    return {value.upper() for value in (item.advisory_id, *item.aliases) if value}


def _lookup_ids(item: Vulnerability) -> list[str]:
    own = item.advisory_id.upper()
    return sorted(
        {
            # OSV.dev identifiers are case-sensitive: CVE- is upper case, a GHSA suffix lower.
            alias.upper() if alias.upper().startswith("CVE-") else "GHSA" + alias[4:].lower()
            for alias in item.aliases
            if _LOOKUP_ID.fullmatch(alias) and alias.upper() != own
        }
    )


def _highest(candidates: Iterable[Rated]) -> Rated | None:
    return max(
        (item for item in candidates if item[1].level is not None),
        key=lambda item: (LEVELS.index(item[1].level or "none"), item[1].cvss_score or 0.0),
        default=None,
    )


def _with_rating(item: Vulnerability, rated: Rated) -> Vulnerability:
    advisory_id, severity = rated
    return replace(
        item,
        severity=severity.level,
        cvss_score=severity.cvss_score,
        cvss_vector=severity.cvss_vector,
        severity_source=severity.source,
        severity_advisory_id=advisory_id,
    )


def _lookup_ratings(identifiers: Sequence[str]) -> tuple[dict[str, Rated], int]:
    """Ratings by alias ID from OSV.dev, and how many lookups did not complete."""
    ratings: dict[str, Rated] = {}
    deadline = _clock() + MAX_LOOKUP_SECONDS
    answered = consecutive_failures = 0
    for identifier in identifiers[:MAX_LOOKUPS]:
        if consecutive_failures >= MAX_CONSECUTIVE_FAILURES or _clock() >= deadline:
            break
        try:
            record = fetch_osv_record(identifier)
            severity = (
                AdvisorySeverity(None)
                if record is None or record.get("withdrawn")
                else advisory_severity(record)
            )
        except (
            OSError,
            http.client.HTTPException,
            # A malformed record must not discard the matches already found.
            ValueError,
            TypeError,
            RecursionError,
        ):
            consecutive_failures += 1
            continue
        consecutive_failures = 0
        answered += 1
        if severity.level is not None:
            ratings[identifier] = (identifier, severity)
    return ratings, len(identifiers) - answered


def rate_from_aliases(
    vulnerabilities: Sequence[Vulnerability], *, online: bool
) -> tuple[list[Vulnerability], str | None]:
    """Fill missing severities from alias records; also return a status note, if any applies."""
    unrated = [item for item in vulnerabilities if item.severity is None]
    if not unrated:
        return list(vulnerabilities), None

    in_scan: dict[str, list[Rated]] = {}
    for item in vulnerabilities:
        if item.severity is None:
            continue
        rating = AdvisorySeverity(
            item.severity, item.severity_source, item.cvss_score, item.cvss_vector
        )
        for identifier in _identifiers(item):
            in_scan.setdefault(identifier, []).append((item.advisory_id, rating))

    ratings: dict[str, Rated] = {}
    incomplete = 0
    if online:
        # An alias a rated match already covers needs no request.
        wanted = {i for item in unrated for i in _lookup_ids(item) if i.upper() not in in_scan}
        ratings, incomplete = _lookup_ratings(sorted(wanted))

    def rating_for(item: Vulnerability) -> Rated | None:
        return _highest(
            [
                *(
                    rated
                    for identifier in sorted(_identifiers(item))
                    for rated in in_scan.get(identifier, ())
                ),
                *(ratings[identifier] for identifier in _lookup_ids(item) if identifier in ratings),
            ]
        )

    result = [
        _with_rating(item, rated)
        if item.severity is None and (rated := rating_for(item)) is not None
        else item
        for item in vulnerabilities
    ]

    remaining = sum(item.severity is None for item in result)
    note = (
        f"{len(unrated):,} advisory finding(s) carried no severity of their own: "
        f"{len(unrated) - remaining:,} took the rating of a CVE, GHSA or other alias record "
        f"and {remaining:,} remain unrated."
    )
    if incomplete:
        note += f" {incomplete:,} alias lookup(s) at OSV.dev did not complete."
    elif remaining and not online:
        note += " Offline mode does not look up alias records."
    return result, note
