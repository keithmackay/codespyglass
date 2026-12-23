"""Detect root-level project license and notice files without interpreting legal terms."""

from __future__ import annotations

import re
from pathlib import Path

from codespyglass.discovery import discover_files
from codespyglass.models import Evidence, Finding

# A license stem (American "license" or British "licence", COPYING, NOTICE), then an
# optional variant such as the Cargo dual-license "-APACHE"/"-MIT" or ".MIT", then an
# optional text extension. Code and markup files like license.py never match.
LICENSE_NAME = re.compile(
    r"(?:licen[cs]e|copying|notice)"
    r"(?:[-_][a-z0-9][\w-]{0,39}|\.(?:mit|apache|bsd|gpl|lgpl|agpl|mpl|isc))?"
    r"(?:\.(?:txt|md|rst))?",
    re.IGNORECASE,
)


def analyze_license_files(
    root: Path, excludes: tuple[str, ...] = (), exclude_paths: tuple[Path, ...] = ()
) -> list[Finding]:
    detected = sorted(
        (
            entry.path
            for entry in discover_files(
                root,
                excludes=excludes,
                include_hidden=True,
                exclude_paths=exclude_paths,
            )
            if Path(entry.relative_path).parent == Path(".")
            and entry.path.is_file()
            and LICENSE_NAME.fullmatch(entry.path.name) is not None
        ),
        key=lambda path: path.name.casefold(),
    )
    if detected:
        return [
            Finding(
                id="LICENSE-FILE-001",
                category="licensing",
                title="License files detected",
                summary=f"Detected {len(detected)} root-level license or notice file(s).",
                evidence=[Evidence(kind="license_file", path=path.name) for path in detected],
                limitations=[
                    "File presence does not determine the applicable license, completeness, compatibility, or legal risk."
                ],
            )
        ]
    return [
        Finding(
            id="LICENSE-FILE-NOTDETECTED-001",
            category="licensing",
            title="License file not detected",
            summary="No common root-level LICENSE, LICENCE, COPYING, or NOTICE file was detected.",
            limitations=[
                "License terms may be declared in another file or external policy; this is not a legal conclusion."
            ],
        )
    ]
