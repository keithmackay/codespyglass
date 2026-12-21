"""Recorded dependency-advisory exceptions: read them, match them, keep the rest open.

A repository may keep a reviewed record of advisories it accepts. This module reads the
common formats (``osv-scanner.toml`` ``IgnoredVulns``, ``.trivyignore``, ``.nsprc``,
``audit-ci`` configuration, and a Markdown or CSV table) and splits the advisory matches
into open ones and ones **accepted (recorded)**. An exception is applied only when it has
a reason and its re-check date has not passed; otherwise the advisory stays open and the
exception is reported. Everything here is local: files are parsed, never executed.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import tempfile
import tomllib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from codespyglass.advisories import advisory_url
from codespyglass.analyzers.osv_scanner import OsvScanResult, Vulnerability, vulnerability_key
from codespyglass.discovery import is_excluded_path
from codespyglass.priorities import PriorityAssessment, _advisory_groups

CONTRACT_VERSION = "1.0"
MAX_FILE_BYTES = 1024 * 1024
MAX_ENTRIES = 5000
MAX_REASON = 300

Format = Literal["osv-scanner", "trivyignore", "nsprc", "audit-ci", "table"]

_ID = re.compile(
    r"(?<![A-Za-z0-9-])(?:CVE-\d{4}-\d{4,}|GHSA(?:-[a-z0-9]{4}){3}"
    r"|(?:GO|GSD|OSV|PYSEC|RUSTSEC|HSEC|RSEC|PSF|MAL|BIT|DSA|DLA|DTSA|USN|RHSA|RLSA|ALSA|ALPINE"
    r"|CGA|DRUPAL|EEF|ELA|OSEC|SNYK)-[A-Za-z0-9][A-Za-z0-9._:-]*[A-Za-z0-9])(?![A-Za-z0-9])",
    re.IGNORECASE | re.ASCII,
)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
_BLANK = {"", "-", "–", "—", "n/a", "na", "none", "null", "tbd", "todo", "?"}
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")

_COLUMNS = {
    "advisory": {
        "advisory", "advisories", "advisory id", "advisory ids", "id", "cve", "cve id", "ghsa",
        "ghsa id", "vulnerability", "vulnerability id",
    },
    "package": {"package", "package name", "dependency", "module"},
    "reason": {"reason", "justification", "rationale", "why accepted", "note", "notes"},
    "recheck": {
        "re check date", "re check", "re check by", "re check on", "recheck date", "recheck",
        "recheck by", "recheck on", "review date", "review by", "next review", "expires",
        "expiry", "expiry date", "expiration", "expiration date", "until", "valid until",
    },
}  # fmt: skip
_TABLE_NAME = re.compile(
    r"(?:dependency[-_])?(?:advisory|advisories|vulnerability|security)[-_]"
    r"(?:exceptions?|ledger)\.(?:md|csv)",
    re.IGNORECASE,
)
_TABLE_FOLDERS = ("", "docs", "doc", ".github", "security")
_AUDIT_CI = re.compile(r"\.?audit-ci\.(?:json|jsonc|json5)", re.IGNORECASE)


class ExceptionFileError(ValueError):
    """A recorded-exceptions file that cannot be used, with a message safe to show."""


@dataclass(frozen=True)
class AdvisoryException:
    """One recorded decision. ``problem`` says why it can never be applied as written."""

    ids: tuple[str, ...] = ()
    package: str | None = None
    ecosystem: str | None = None
    reason: str | None = None
    recheck_on: date | None = None
    problem: str | None = None
    # What the file names when that is neither an advisory ID nor a package.
    target: str | None = None


@dataclass(frozen=True)
class ExceptionFile:
    path: Path
    label: str
    format: Format
    # Folder (relative to the scan root) whose matches the file covers; "" is everything.
    folder: str = ""
    entries: tuple[AdvisoryException, ...] = ()
    error: str | None = None
    # Read from the parent collection: unmatched entries may belong to a sibling project.
    inherited: bool = False


@dataclass(frozen=True)
class ExceptionOutcome:
    open: list[Vulnerability]
    section: dict[str, Any] | None = field(default=None)


# --- values -----------------------------------------------------------------------------


def _reason(value: object) -> str | None:
    """One bounded line; e-mail addresses and likely credentials are masked."""
    from codespyglass.insights.llm import redact

    if not isinstance(value, str):
        return None
    text = re.sub(r"\s+", " ", _CONTROL.sub(" ", value[: MAX_REASON * 20])).strip()
    if text.casefold() in _BLANK:
        return None
    text = redact(_EMAIL.sub("[email]", text))
    return text if len(text) <= MAX_REASON else text[: MAX_REASON - 1].rstrip() + "…"


def _calendar(year: str | int, month: str | int, day: str | int) -> date | None:
    try:
        return date(int(year), int(month), int(day))
    except ValueError:
        return None


def parse_recheck_date(
    value: object, *, month_first: bool = False, seconds_below: float = 0
) -> date | None:
    """Read a recorded date; ``None`` when it cannot be read with certainty.

    ``month_first`` accepts ``01/31/2027`` (the npm tools read it that way). Numbers are
    Unix milliseconds, or seconds when smaller than ``seconds_below``.
    """
    if isinstance(value, datetime):
        return (value.astimezone(UTC) if value.tzinfo else value).date()
    if isinstance(value, date):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            seconds = value if value < seconds_below else value / 1000
            return datetime.fromtimestamp(seconds, UTC).date()
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    tail = r"(?:[T ,].*)?"
    if match := re.fullmatch(rf"(\d{{4}})([-/])(\d{{1,2}})\2(\d{{1,2}}){tail}", text):
        return _calendar(match[1], match[3], match[4])
    if month_first and (match := re.fullmatch(rf"(\d{{1,2}})/(\d{{1,2}})/(\d{{4}}){tail}", text)):
        return _calendar(match[3], match[1], match[2])
    text = re.sub(r"^[A-Za-z]{3,9},\s*", "", text)
    if match := re.fullmatch(rf"(\d{{1,2}})[ -]([A-Za-z]{{3,9}})\.?,?[ -](\d{{4}}){tail}", text):
        day, name, year = match.groups()
    elif match := re.fullmatch(rf"([A-Za-z]{{3,9}})\.? (\d{{1,2}}),? (\d{{4}}){tail}", text):
        name, day, year = match.groups()
    else:
        return None
    short = name[:3].casefold()
    return _calendar(year, _MONTHS.index(short) + 1, day) if short in _MONTHS else None


def _entry(
    ids: Iterable[str],
    reason: object,
    recheck: object,
    *,
    package: str | None = None,
    ecosystem: str | None = None,
    problem: str | None = None,
    target: str | None = None,
    month_first: bool = False,
    seconds_below: float = 0,
) -> AdvisoryException:
    blank = recheck is None or (isinstance(recheck, str) and recheck.strip().casefold() in _BLANK)
    when = (
        None
        if blank
        else parse_recheck_date(recheck, month_first=month_first, seconds_below=seconds_below)
    )
    if not blank and when is None:
        problem = problem or "its re-check date could not be read; use YYYY-MM-DD"
    return AdvisoryException(
        ids=tuple(dict.fromkeys(_short(value) for value in ids)),
        package=_short(package) if package else None,
        ecosystem=ecosystem,
        reason=_reason(reason),
        recheck_on=when,
        problem=problem,
        target=target,
    )


def _short(value: str) -> str:
    return _CONTROL.sub("", value).strip()[:200]


# --- formats ----------------------------------------------------------------------------


def _parse_osv(text: str) -> list[AdvisoryException]:
    try:
        rows = tomllib.loads(text).get("IgnoredVulns", [])
    except tomllib.TOMLDecodeError as exc:
        raise ExceptionFileError("it is not valid TOML") from exc
    if not isinstance(rows, list):
        raise ExceptionFileError("IgnoredVulns is not a list")
    return [
        _entry([row["id"]], row.get("reason"), row.get("effectiveUntil", row.get("ignoreUntil")))
        for row in rows
        if isinstance(row, dict) and isinstance(row.get("id"), str) and row["id"].strip()
    ]


def _parse_trivyignore(text: str) -> list[AdvisoryException]:
    """IDs one per line; the comment block directly above, or on the line, is the reason."""
    entries = []
    comments: list[str] = []
    after_id = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            comments, after_id = [], False
            continue
        if line.startswith("#"):
            if after_id:  # a comment after an ID starts the next block
                comments, after_id = [], False
            comments.append(line.lstrip("# ").strip())
            continue
        after_id = True
        body, _, inline = line.partition("#")
        fields = body.split()
        if not fields or not _ID.fullmatch(fields[0]):
            continue  # Trivy also lists misconfiguration and secret rules here
        expiry = next((item[4:] for item in fields[1:] if item.casefold().startswith("exp:")), None)
        entries.append(_entry([fields[0]], inline.strip() or " ".join(comments), expiry))
    return entries


def _loose_json(text: str) -> Any:
    """Parse JSON, tolerating the JSONC/JSON5 parts these tools' configurations use."""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        pass
    string = r'"(?:\\.|[^"\\\n])*"'

    def token(match: re.Match[str]) -> str:
        value = match.group()
        if value.startswith(("//", "/*")):
            return " "
        if value.startswith("'"):
            return json.dumps(re.sub(r"\\(.)", r"\1", value[1:-1]))
        return value

    text = re.sub(rf"{string}|'(?:\\.|[^'\\\n])*'|//[^\n]*|/\*.*?\*/", token, text, flags=re.DOTALL)
    text = re.sub(
        rf"({string})|([A-Za-z_$][\w$]*)(?=\s*:)",
        lambda match: match[1] or json.dumps(match[2]),
        text,
    )
    text = re.sub(rf"({string})|,(?=\s*[}}\]])", lambda match: match[1] or "", text)
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ExceptionFileError("it is not valid JSON (YAML is not read)") from exc


def _npm_entry(target: str, details: object, *, seconds_below: float) -> AdvisoryException | None:
    values: Mapping[str, Any] = (
        details if isinstance(details, dict) else {"notes": details if details else None}
    )
    if values.get("active") is False:
        return None
    head, limited, _ = target.partition("|")
    ids = [match.group() for match in _ID.finditer(head)]
    package = problem = named = None
    if limited:
        named = _short(target)
        problem = "it covers only one dependency path, which this lookup does not check"
    elif not ids and head.strip().isdigit():
        named = _short(target)
        problem = "a numeric npm advisory ID cannot be matched; record the GHSA or CVE ID"
    elif not ids:
        package = head
    return _entry(
        ids,
        values.get("notes"),
        values.get("expiry"),
        package=package,
        ecosystem="npm",
        problem=problem,
        target=named,
        month_first=True,
        seconds_below=seconds_below,
    )


def _parse_nsprc(text: str) -> list[AdvisoryException]:
    data = _loose_json(text)
    if not isinstance(data, dict):
        raise ExceptionFileError("it is not a JSON object")
    if isinstance(data.get("exceptions"), list):  # the original nsp format: bare URLs
        data = dict.fromkeys(item for item in data["exceptions"] if isinstance(item, str))
    entries = (_npm_entry(key, value, seconds_below=1e11) for key, value in data.items())
    return [
        entry for entry in entries if entry and (entry.ids or entry.problem)
    ]  # .nsprc has no package-wide form


def _parse_audit_ci(text: str) -> list[AdvisoryException]:
    data = _loose_json(text)
    if not isinstance(data, dict):
        raise ExceptionFileError("it is not a JSON object")
    allowed = data.get("allowlist", [])
    if not isinstance(allowed, list):
        raise ExceptionFileError("allowlist is not a list")
    pairs: list[tuple[str, object]] = []
    for item in allowed:
        if isinstance(item, str):
            pairs.append((item, None))
        elif isinstance(item, dict):
            pairs.extend(item.items())
    entries = (_npm_entry(key, value, seconds_below=0) for key, value in pairs)
    return [entry for entry in entries if entry]


def _column(header: str) -> str | None:
    name = re.sub(r"[^a-z0-9]+", " ", header.casefold()).strip()
    return next((key for key, names in _COLUMNS.items() if name in names), None)


def _table_rows(rows: Sequence[Sequence[str]]) -> list[AdvisoryException] | None:
    """Exceptions from one table (header first), or ``None`` when it is another table."""
    columns: dict[str, int] = {}
    for index, header in enumerate(rows[0]):
        if (name := _column(header)) is not None:
            columns.setdefault(name, index)
    if "advisory" not in columns or not columns.keys() & {"reason", "recheck"}:
        return None

    def cell(row: Sequence[str], name: str) -> str:
        index = columns.get(name)
        return row[index].strip() if index is not None and index < len(row) else ""

    entries = []
    for row in rows[1:]:
        text = cell(row, "advisory")
        ids = [match.group() for match in _ID.finditer(text)]
        package = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", cell(row, "package")).strip("`* ")
        if not text and not package:
            continue
        entries.append(
            _entry(
                ids or [text],
                cell(row, "reason"),
                cell(row, "recheck"),
                package=None if package.casefold() in _BLANK else package,
                problem=None if ids else "its advisory ID was not recognised",
            )
        )
    # A register of other risks may use the same headings; it names no advisory at all.
    return entries if any(_ID.fullmatch(value) for e in entries for value in e.ids) else None


def _parse_markdown(text: str) -> list[AdvisoryException]:
    text = re.sub(r"<!--.*?(?:-->|\Z)", "", text, flags=re.DOTALL)
    tables: list[list[list[str]]] = [[]]
    fence: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        marker = line[:3] if line.startswith(("```", "~~~")) else None
        if marker and fence in (None, marker):
            fence = None if fence else marker
        if fence or marker or "|" not in line:
            if tables[-1]:
                tables.append([])
            continue
        cells = re.split(r"(?<!\\)\|", line.removeprefix("|"))
        if line.endswith("|") and not line.endswith("\\|"):
            cells.pop()
        tables[-1].append([value.replace("\\|", "|").strip() for value in cells])
    found = []
    for rows in tables:
        if len(rows) > 2 and all(re.fullmatch(r":?-+:?", value) for value in rows[1]):
            found.append(_table_rows([rows[0], *rows[2:]]))
    return _tables(found)


def _parse_csv(text: str) -> list[AdvisoryException]:
    header = text.partition("\n")[0]
    delimiter = ";" if header.count(";") > header.count(",") else ","
    try:
        rows = [row for row in csv.reader(io.StringIO(text), delimiter=delimiter) if any(row)]
    except csv.Error as exc:
        raise ExceptionFileError("it is not a readable CSV file") from exc
    return _tables([_table_rows(rows)] if rows else [])


def _tables(found: Sequence[list[AdvisoryException] | None]) -> list[AdvisoryException]:
    tables = [table for table in found if table is not None]
    if not tables:
        raise _NoTable(
            "it has no table with an advisory ID column and a reason or re-check date column"
        )
    return [entry for table in tables for entry in table]


class _NoTable(ExceptionFileError):
    """An ordinary document that merely shares a recognised file name."""


_PARSERS: dict[Format, Callable[[str], list[AdvisoryException]]] = {
    "osv-scanner": _parse_osv,
    "trivyignore": _parse_trivyignore,
    "nsprc": _parse_nsprc,
    "audit-ci": _parse_audit_ci,
}


def _format_for(name: str) -> Format | None:
    lowered = name.casefold()
    if lowered == ".nsprc":
        return "nsprc"
    if lowered.endswith(".trivyignore"):
        return "trivyignore"
    if _AUDIT_CI.fullmatch(lowered) or lowered.endswith((".json", ".jsonc", ".json5")):
        return "audit-ci"
    if lowered.endswith(".toml"):
        return "osv-scanner"
    if lowered.endswith((".md", ".markdown", ".csv")):
        return "table"
    return None


def _read(path: Path, kind: Format) -> tuple[AdvisoryException, ...]:
    try:
        if not path.is_file():
            raise ExceptionFileError("it is not a file")
        with path.open("rb") as stream:
            data = stream.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise ExceptionFileError("it could not be read") from exc
    if len(data) > MAX_FILE_BYTES:
        raise ExceptionFileError("it is larger than 1 MiB")
    try:
        text = data.decode("utf-8-sig").replace("\r\n", "\n")
    except UnicodeDecodeError as exc:
        raise ExceptionFileError("it is not UTF-8 text") from exc
    if kind == "table":
        entries = (_parse_csv if path.suffix.casefold() == ".csv" else _parse_markdown)(text)
    else:
        entries = _PARSERS[kind](text)
    if len(entries) > MAX_ENTRIES:
        raise ExceptionFileError(f"it lists more than {MAX_ENTRIES:,} exceptions")
    return tuple(entries)


# --- finding files ----------------------------------------------------------------------


def load_exception_file(path: Path, root: Path) -> ExceptionFile:
    """Read the file the user named; any problem stops the scan rather than being skipped."""
    kind = _format_for(path.name)
    if kind is None:
        raise ExceptionFileError(
            "--advisory-exceptions: unsupported file; use osv-scanner.toml, .trivyignore, "
            ".nsprc, an audit-ci JSON configuration, or a .md or .csv table"
        )
    resolved = path.resolve()
    try:
        entries = _read(resolved, kind)
    except ExceptionFileError as exc:
        raise ExceptionFileError(f"--advisory-exceptions: {path.name}: {exc}") from exc
    base = root.resolve()
    inside = resolved.is_relative_to(base)
    label = resolved.relative_to(base).as_posix() if inside else path.name
    return ExceptionFile(resolved, label, kind, entries=entries)


def detect_exception_files(
    root: Path, paths: Iterable[str] = (), excludes: tuple[str, ...] = ()
) -> list[ExceptionFile]:
    """Find conventional records at the root and beside in-scope manifests.

    ``paths`` are relative dependency manifests and ``osv-scanner.toml`` files. A record
    beside a manifest covers that folder and below. Links are not followed.
    """
    root = root.resolve()
    folders = {""} | {PurePosixPath(path).parent.as_posix() for path in paths}
    folders = {"" if folder == "." else folder for folder in folders}
    candidates: list[tuple[str, Format, str]] = []
    for folder in sorted(folders | set(_TABLE_FOLDERS)):
        directory = root / folder
        try:
            if not directory.resolve().is_relative_to(root):
                continue
            with os.scandir(directory) as entries:
                names = sorted(item.name for item in entries if item.is_file(follow_symlinks=False))
        except OSError:
            continue
        for name in names:
            relative = f"{folder}/{name}" if folder else name
            if folder in _TABLE_FOLDERS and _TABLE_NAME.fullmatch(name):
                candidates.append((relative, "table", ""))
            elif folder in folders and (
                name in {"osv-scanner.toml", ".trivyignore", ".nsprc"} or _AUDIT_CI.fullmatch(name)
            ):
                kind = _format_for(name)
                if kind is not None:
                    candidates.append((relative, kind, folder))
    found = []
    for relative, kind, covers in candidates:
        if is_excluded_path(relative, excludes):
            continue
        path = root / relative
        try:
            exceptions = _read(path, kind)
        except _NoTable:
            continue
        except ExceptionFileError as exc:
            found.append(ExceptionFile(path, relative, kind, covers, error=str(exc)))
            continue
        if exceptions:
            found.append(ExceptionFile(path, relative, kind, covers, exceptions))
    return found


def inherited_exception_files(
    root: Path, explicit: Path | None, excludes: tuple[str, ...] = ()
) -> tuple[ExceptionFile, ...]:
    """A collection's repository-wide records, for each of its child project reports."""
    files = [load_exception_file(explicit, root)] if explicit is not None else []
    files += [item for item in detect_exception_files(root, (), excludes) if not item.folder]
    return tuple(replace(item, inherited=True) for item in _distinct(files) if not item.error)


def _distinct(files: Iterable[ExceptionFile]) -> list[ExceptionFile]:
    return list({item.path: item for item in reversed(list(files))}.values())[::-1]


# --- matching ---------------------------------------------------------------------------


def _package_names(item: Vulnerability) -> set[str]:
    name = item.package.casefold()
    if item.ecosystem.casefold() == "pypi":
        name = re.sub(r"[-_.]+", "-", name)
    names = {name, f"{item.ecosystem.casefold()}:{name}"}
    return names | {f"{value}@{item.version.casefold()}" for value in names}


def _covers(entry: AdvisoryException, item: Vulnerability) -> bool:
    if entry.ecosystem is not None and entry.ecosystem != item.ecosystem.casefold():
        return False
    if entry.ids:
        known = {value.casefold() for value in (item.advisory_id, *item.aliases)}
        if not known & {value.casefold() for value in entry.ids}:
            return False
    if entry.package is not None:
        wanted = re.sub(r"\s+", "@", entry.package.casefold())
        if item.ecosystem.casefold() == "pypi":
            head, at, version = wanted.partition("@")
            wanted = re.sub(r"[-_.]+", "-", head) + at + version
        return wanted in _package_names(item)
    return bool(entry.ids)


def _inside(path: str | None, folder: str) -> bool:
    return not folder or (path is not None and path.startswith(folder + "/"))


def _hidden_matches(
    root: Path,
    result: OsvScanResult,
    files: Sequence[ExceptionFile],
    rescan: Callable[[Path], OsvScanResult],
) -> tuple[OsvScanResult, str | None, bool]:
    """Add back the matches OSV-Scanner dropped because of ``IgnoredVulns``.

    OSV-Scanner applies an ``osv-scanner.toml`` beside a lockfile itself, so those
    advisories never reach the main lookup. A second lookup with an empty configuration
    lists them. Matches hidden by other settings (such as ``PackageOverrides``) stay out,
    as before, and are counted in the note.
    """
    own = [
        item
        for item in files
        if item.format == "osv-scanner" and item.entries and item.path.is_relative_to(root)
    ]
    if not own or result.status != "completed":
        return result, None, not own
    with tempfile.TemporaryDirectory(prefix="codespyglass-osv-") as folder:
        config = Path(folder) / "osv-scanner.toml"
        config.write_text("", encoding="utf-8")
        full = rescan(config)
    if full.status != "completed":
        return (
            result,
            (
                "OSV-Scanner leaves out advisories listed in osv-scanner.toml, and the second "
                "lookup that lists them did not complete, so they are missing from this report."
            ),
            False,
        )
    known = {vulnerability_key(item) for item in result.vulnerabilities}
    restored = []
    other = 0
    for group in _advisory_groups(full.vulnerabilities):
        missing = [item for item in group if vulnerability_key(item) not in known]
        if any(_covers(entry, item) for file in own for entry in file.entries for item in group):
            restored += missing
        else:
            other += len(missing)
    paths = dict(full.vulnerability_paths)
    for key, value in result.vulnerability_paths.items():
        paths[key] = tuple(sorted({*value, *paths.get(key, ())}))
    note = (
        f"{other:,} further advisory match(es) are left out by other osv-scanner.toml settings."
        if other
        else None
    )
    merged = replace(
        result,
        vulnerabilities=[*result.vulnerabilities, *restored],
        vulnerability_paths=paths,
    )
    return merged, note, True


def _record(entry: AdvisoryException, file: ExceptionFile) -> dict[str, Any]:
    return {
        "advisory_ids": list(entry.ids),
        "package": entry.package or entry.target,
        "reason": entry.reason,
        "recheck_on": entry.recheck_on.isoformat() if entry.recheck_on else None,
        "source": file.label,
    }


def apply_exceptions(
    root: Path,
    result: OsvScanResult,
    files: Sequence[ExceptionFile],
    *,
    today: date,
    rescan: Callable[[Path], OsvScanResult],
) -> ExceptionOutcome:
    """Split matches into open and accepted, and describe every recorded exception."""
    files = _distinct(files)
    if not files:
        return ExceptionOutcome(result.vulnerabilities)
    result, note, hidden_listed = _hidden_matches(root.resolve(), result, files, rescan)
    groups = _advisory_groups(result.vulnerabilities)
    group_paths = [
        {
            path
            for item in group
            for path in result.vulnerability_paths.get(vulnerability_key(item), (item.source_path,))
        }
        for group in groups
    ]
    accepted: dict[int, dict[str, Any]] = {}
    refused: list[tuple[dict[str, Any], list[int]]] = []
    stale: list[dict[str, Any]] = []
    unchecked: list[dict[str, Any]] = []
    for file in files:
        for entry in file.entries:
            matches = [
                index
                for index, group in enumerate(groups)
                if any(_covers(entry, item) for item in group)
                and any(_inside(path, file.folder) for path in group_paths[index])
            ]
            record = _record(entry, file)
            if not matches and not entry.problem:
                if file.inherited:
                    continue
                complete = result.status == "completed" and (
                    hidden_listed or file.format != "osv-scanner"
                )
                (stale if complete else unchecked).append(record)
                continue
            status, detail = "accepted", ""
            if entry.problem:
                status, detail = "unusable", entry.problem
            elif entry.reason is None:
                status, detail = "no_reason", "it records no reason"
            elif entry.recheck_on is not None and entry.recheck_on < today:
                status = "lapsed"
                detail = f"its re-check date, {entry.recheck_on.isoformat()}, has passed"
            if status != "accepted":
                if matches or not file.inherited:
                    refused.append((record | {"status": status, "detail": detail}, matches))
                continue
            outside = []
            for index in matches:
                if all(_inside(path, file.folder) for path in group_paths[index]):
                    accepted.setdefault(index, record)
                else:
                    outside.append(index)
            if outside:
                detail = f"the package is also locked outside {file.folder}/, which it covers"
                refused.append((record | {"status": "outside_folder", "detail": detail}, outside))

    def matched(index: int) -> dict[str, Any]:
        item = groups[index][0]
        return {
            "advisory_id": item.advisory_id,
            "advisory_url": advisory_url(item.advisory_id),
            "package": item.package,
            "ecosystem": item.ecosystem,
            "version": item.version,
            "severity": item.severity,
            "source_paths": sorted(path for path in group_paths[index] if path),
        }

    not_applied = [
        record
        | {
            "matches": [
                matched(index) | {"accepted_by_another": index in accepted} for index in matches
            ]
        }
        for record, matches in refused
    ]
    accepted_rows = [
        matched(index)
        | {
            "exception": accepted[index],
            "vulnerabilities": [item.to_dict() for item in groups[index]],
        }
        for index in sorted(accepted)
    ]
    own_files = [file for file in files if not file.inherited]
    if not (own_files or accepted_rows or not_applied):
        return ExceptionOutcome(result.vulnerabilities)
    taken = {vulnerability_key(item) for index in accepted for item in groups[index]}
    section = {
        "contract_version": CONTRACT_VERSION,
        "checked_on": today.isoformat(),
        "files": [
            {
                "path": file.label,
                "format": file.format,
                "folder": file.folder or ".",
                "exceptions": len(file.entries),
                "error": file.error,
            }
            for file in files
        ],
        "open_count": len(groups) - len(accepted),
        "accepted_count": len(accepted),
        "accepted": accepted_rows,
        "not_applied": not_applied,
        "stale": stale,
        "not_checked": unchecked,
        "notes": [note] if note else [],
    }
    return ExceptionOutcome(
        [item for item in result.vulnerabilities if vulnerability_key(item) not in taken], section
    )


# --- wording ----------------------------------------------------------------------------


def exception_name(record: Mapping[str, Any]) -> str:
    """The recorded advisory IDs and package, as the file names them."""
    ids = record.get("advisory_ids")
    parts = [str(value) for value in ids] if isinstance(ids, list) else []
    package = record.get("package")
    if package:
        parts.append(f"({package})" if parts else str(package))
    return " ".join(parts) or "unnamed exception"


def exceptions_note(section: Mapping[str, Any] | None) -> str:
    """One or two sentences to state beside a count or grade; empty without a record."""
    if not section:
        return ""
    parts = []
    if count := section["accepted_count"]:
        parts.append(
            f"{count:,} more advisory match(es) are accepted (recorded) and are not counted "
            "as open or graded."
        )
    blocked = [
        row
        for row in section["not_applied"]
        if any(not match["accepted_by_another"] for match in row["matches"])
    ]
    if blocked:
        named = "; ".join(f"{exception_name(row)}: {row['detail']}" for row in blocked[:3])
        more = f"; and {len(blocked) - 3:,} more" if len(blocked) > 3 else ""
        parts.append(f"{len(blocked):,} recorded exception(s) not applied ({named}{more}).")
    return " ".join(parts)


def annotate_assessments(
    assessments: Sequence[PriorityAssessment], section: Mapping[str, Any] | None
) -> list[PriorityAssessment]:
    """State the accepted number beside the dependency grade. The level is not changed:
    it was already computed from the open matches only."""
    note = exceptions_note(section)
    result = []
    for item in assessments:
        if note and item.metric_id == "dependencies.known_advisories":
            summary = item.summary
            if section and section["accepted_count"] and item.level == 5:
                summary = "The completed advisory lookup found no open matches."
            item = replace(item, summary=f"{summary} {note}")
        result.append(item)
    return result
