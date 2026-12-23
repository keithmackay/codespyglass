"""Read test run time from JUnit-style XML reports already in the repository.

CodeSpyglass never runs project tests, so the only evidence of how long a suite takes is a
report a test run left behind: JUnit XML from pytest ``--junitxml``, Gradle, Maven Surefire,
Jest or similar. Only the ``time`` attributes are read; test names, messages and output are
never copied out.
"""

from __future__ import annotations

import math
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.file_classification import TEST_FIXTURE_DIRS, counts_as_team_code

MAX_REPORT_BYTES = 10 * 1024 * 1024
MAX_REPORTS = 500
REPORT_DIRECTORIES = frozenset(
    {
        "test-results",
        "test_results",
        "testresults",
        "test-reports",
        "test_reports",
        "surefire-reports",
        "failsafe-reports",
        "junit",
        "junit-reports",
    }
)
REPORT_NAME_HINTS = ("junit", "xunit", "pytest", "test-results", "test_results", "testresults")
# Reports kept as test inputs, not left by a run of this project's own suite.
FIXTURE_DIRECTORIES = TEST_FIXTURE_DIRS | {"fixtures", "fixture", "__fixtures__", "samples"}
# Names that only a test report has; a file merely named test-*.xml may be a test config.
STRONG_NAME_HINTS = ("junit", "xunit")


class NoTimes(ValueError):
    """A JUnit report with no usable ``time`` attribute."""


@dataclass
class RunTimes:
    """Per-folder totals of the readable reports, and the hinted files that could not be read."""

    folders: dict[str, float] = field(default_factory=dict)
    reports: dict[str, list[str]] = field(default_factory=dict)
    unreadable: list[str] = field(default_factory=list)
    capped: bool = False


def _is_candidate(path: str) -> bool:
    relative = PurePosixPath(path.replace("\\", "/"))
    name = relative.name.casefold()
    if not name.endswith(".xml") or not counts_as_team_code(path):
        return False
    folders = {part.casefold() for part in relative.parts[:-1]}
    if folders & FIXTURE_DIRECTORIES:
        return False
    return (
        bool(folders & REPORT_DIRECTORIES)
        or name.startswith("test-")
        or any(hint in name for hint in REPORT_NAME_HINTS)
    )


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _seconds(value: str | None) -> float | None:
    if value is None:
        return None
    try:
        # A decimal comma or thousands separator is ambiguous, so it is not guessed at.
        seconds = float(value.strip())
    except ValueError:
        return None
    return seconds if math.isfinite(seconds) and seconds >= 0 else None


def _suite_seconds(suite: ET.Element) -> float | None:
    own = _seconds(suite.attrib.get("time"))
    if own is not None:
        return own
    cases = [
        _seconds(case.attrib.get("time")) for case in suite.iter() if _local(case.tag) == "testcase"
    ]
    timed = [case for case in cases if case is not None]
    return sum(timed) if timed else None


def report_seconds(path: Path) -> float | None:
    """Total ``time`` of a JUnit report, or None when the file is not a JUnit report.

    Raises ``NoTimes`` for a JUnit report without times, ``ValueError`` for files over the
    size cap, that declare a DTD or entities, or that are UTF-16 (so the DTD check cannot
    be bypassed), and ``ET.ParseError`` / ``OSError`` for malformed or unreadable files.
    """
    if path.stat().st_size > MAX_REPORT_BYTES:
        raise ValueError("report exceeds size limit")
    data = path.read_bytes()
    if b"\x00" in data or data.startswith((b"\xfe\xff", b"\xff\xfe")):
        raise ValueError("report is not UTF-8")
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ValueError("report declares a DTD")
    root = ET.fromstring(data)
    tag = _local(root.tag)
    if tag == "testsuite":
        seconds = _suite_seconds(root)
        if seconds is None:
            raise NoTimes("report has no times")
        return seconds
    if tag != "testsuites":
        return None
    own = _seconds(root.attrib.get("time"))
    if own is not None:
        return own
    suites = [_suite_seconds(suite) for suite in root if _local(suite.tag) == "testsuite"]
    timed = [suite for suite in suites if suite is not None]
    if not timed:
        raise NoTimes("report has no times")
    return sum(timed)


def _surely_a_report(relative: str) -> bool:
    """A file that failed to parse is reported as unreadable only when it must be a report."""
    path = PurePosixPath(relative)
    folders = {part.casefold() for part in path.parts[:-1]}
    return bool(folders & REPORT_DIRECTORIES) or any(
        hint in path.name.casefold() for hint in STRONG_NAME_HINTS
    )


def read_run_times(root: Path, items: Sequence[FileInventory]) -> RunTimes:
    """Sum report times per folder: one run often writes one report per test class."""
    result = RunTimes()
    candidates = sorted(
        item.path for item in items if not item.is_binary and _is_candidate(item.path)
    )
    if len(candidates) > MAX_REPORTS:
        candidates = candidates[:MAX_REPORTS]
        result.capped = True
    resolved_root = root.resolve()
    for relative in candidates:
        path = root / relative
        try:
            if path.is_symlink() or not path.resolve().is_relative_to(resolved_root):
                continue
            seconds = report_seconds(path)
        except NoTimes:
            result.unreadable.append(relative)
            continue
        except (OSError, ValueError, ET.ParseError):
            # A test config named test-context.xml that declares a DTD is not a report.
            if _surely_a_report(relative):
                result.unreadable.append(relative)
            continue
        if seconds is None:
            # Valid XML but not a JUnit report, such as TestNG's testng-results.xml.
            continue
        folder = str(PurePosixPath(relative).parent)
        result.folders[folder] = result.folders.get(folder, 0.0) + seconds
        result.reports.setdefault(folder, []).append(relative)
    return result


def format_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, rest = divmod(round(seconds), 60)
    if minutes < 60:
        return f"{minutes} min {rest} s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min"
