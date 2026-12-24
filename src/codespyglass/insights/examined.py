"""One row per analysis: how much was examined, what was skipped, why, and what widens it.

Rows are built from the finished scan payload and insights, so they restate the counts each
section already carries. `total` is None when it is not known; it is never lower than
`examined`. A grade is partial when an analysis that feeds its area is not complete.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from codespyglass.analyzers.osv_scanner import _EXACT_VERSION, _PEP440_VERSION
from codespyglass.clone_state import PARTIAL_FIX, SHALLOW_FIX, CloneState, clone_notices

# Named here so callers need no import of the clone module.
Clones = Sequence[CloneState]

CONTRACT_VERSION = "1.0"
_OPTION = re.compile(r"--[a-z][a-z-]+[a-z]")
_TOOL_AREAS = {"scc": "code", "ruff": "code"}  # the other optional tools check security
_GROUP_AREAS = {"tests": "testing", "advanced-security": "security"}  # the rest: delivery
_HOSTS = (("GitHub", "github", "repositories"), ("Azure DevOps", "azure_devops", "projects"))


def _int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _join(parts: Iterable[object]) -> str:
    """Distinct non-empty texts, in order."""
    return " ".join(dict.fromkeys(str(part) for part in parts if part))


def _raise(options: Iterable[str]) -> str | None:
    names = list(dict.fromkeys(options))
    return f"Raise {' or '.join(names)}." if names else None


def _counts(rows: Iterable[tuple[int, str]]) -> str:
    return "; ".join(f"{count:,} {text}" for count, text in rows if count)


def _row(
    identifier: str,
    analysis: str,
    unit: str,
    areas: Sequence[str],
    examined: int | None,
    total: int | None,
    *,
    complete: bool,
    skipped: str = "",
    widen: str | None = None,
) -> dict[str, Any]:
    if examined is not None and total is not None and examined > total:
        skipped = _join([f"The reported total of {total:,} is an estimate.", skipped])
        total = None
    return {
        "id": identifier,
        "analysis": analysis,
        "unit": unit,
        "areas": list(areas),
        "examined": examined,
        "total": total,
        "status": "complete" if complete else "partial",
        "skipped": skipped or None,
        "widen": widen,
    }


def _source(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    files = (payload.get("language_analysis") or {}).get("files") or []
    if not files:
        return []
    whole = sum(row.get("status") == "completed" for row in files)
    sql = sum(row.get("language") == "sql" and row.get("status") != "completed" for row in files)
    left = len(files) - whole
    return [
        _row(
            "source", "Source and configuration parsing", "files", ["code"], whole, len(files),
            complete=not left,
            skipped=_counts([(left, "could not be parsed in full; the parts read still count")]),
            widen="Name the SQL dialect with --sql-dialect." if sql else None,
        )
    ]  # fmt: skip


def _module_map(insights: Mapping[str, Any]) -> list[dict[str, Any]]:
    coverage = (insights.get("module_graph") or {}).get("coverage") or {}
    total = _int(coverage.get("source_files"))
    if not total:
        return []
    unsupported = _int(coverage.get("files_unsupported_language"))
    unread = _int(coverage.get("files_unreadable"))
    return [
        _row(
            "modules", "Module map (imports)", "source files", ["architecture"],
            _int(coverage.get("files_read")), total, complete=not (unsupported or unread),
            skipped=_counts([
                (unsupported, "in a language without import support"),
                (unread, "unreadable or past the size limit"),
            ]),
        )
    ]  # fmt: skip


def _code_map(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    coverage = (payload.get("composition_graph") or {}).get("coverage") or {}
    total = _int(coverage.get("eligible_files"))
    if not total:
        return []
    causes = [
        (_int(coverage.get("omitted_files")), "past the file cap", "--graph-max-nodes"),
        (_int(coverage.get("unread_byte_cap_files")), "past the byte cap", "--graph-max-bytes"),
        (_int(coverage.get("unread_call_site_cap_files")), "past the call cap",
         "--graph-max-call-sites"),
        (_int(coverage.get("limited_files")), "read, but some calls left out at a cap",
         "--graph-max-call-sites" if coverage.get("call_site_cap_reached") else ""),
        (_int(coverage.get("unparsed_files")), "not parsed for calls", ""),
        (_int(coverage.get("unread_file_size_files")), "larger than the per-file limit", ""),
        (_int(coverage.get("unread_read_error_files")), "unreadable", ""),
    ]  # fmt: skip
    parsed = _int(coverage.get("parsed_files"))
    return [
        _row(
            "code-map", "Code map (calls)", "source files", ["architecture"], parsed, total,
            complete=parsed >= total and not any(count for count, _, _ in causes),
            skipped=_counts((count, text) for count, text, _ in causes),
            widen=_raise(option for count, _, option in causes if count and option),
        )
    ]  # fmt: skip


def _history(
    payload: Mapping[str, Any], insights: Mapping[str, Any], clones: Sequence[CloneState]
) -> list[dict[str, Any]]:
    activity = (payload.get("repository_activity") or {}).get("repositories") or []
    if not activity:
        return []
    delivery = (insights.get("delivery") or {}).get("repositories") or []
    partial = [row for row in [*activity, *delivery] if row.get("status") != "completed"]
    counted = [row["commits"] for row in activity if isinstance(row.get("commits"), int)]
    commits = sum(counted) if counted else None  # unread history is unknown, not zero
    fixes = [SHALLOW_FIX] * any(state.shallow for state in clones)
    fixes += [PARTIAL_FIX] * any(state.partial for state in clones)
    return [
        _row(
            "history", "Git history", "commits", ["delivery", "team"], commits,
            None if partial else commits, complete=not partial,
            skipped=_join(row.get("reason") for row in partial),
            widen=_join(fixes) or None,
        )
    ]  # fmt: skip


def _secrets(payload: Mapping[str, Any], clones: Sequence[CloneState]) -> list[dict[str, Any]]:
    review = payload.get("secrets_crypto_review") or {}
    secrets = review.get("secrets") or {}
    if not secrets and review.get("status") in {"partial", "failed"}:
        reason = str(review.get("reason") or "The review did not complete.")
        return [
            _row(
                "secrets", "Secret scan and cryptography review", "files", ["security"], None,
                None, complete=False, skipped=reason,
            )
        ]  # fmt: skip
    rows = []
    for identifier, title, block in (
        ("secrets", "Secret scan (files)", secrets.get("working_tree") or {}),
        ("cryptography", "Cryptography review", review.get("cryptography") or {}),
    ):
        if block.get("status") not in {"completed", "partial"}:
            continue
        causes = [
            (_int(block.get("files_not_reached")), "not reached before the time limit"),
            (_int(block.get("files_skipped_size")), "larger than the per-file limit"),
            (_int(block.get("files_unreadable")), "unreadable"),
        ]
        read = _int(block.get("files_scanned"))
        rows.append(
            _row(
                identifier, title, "text files", ["security"], read,
                read + sum(count for count, _ in causes),
                complete=block["status"] == "completed" and not any(n for n, _ in causes),
                skipped=_counts(causes) or ("" if block["status"] == "completed"
                                            else "The committed files could not all be listed."),
            )
        )  # fmt: skip
    history = secrets.get("history") or {}
    state = history.get("state")
    if state in {None, "not_requested", "not_repository", "no_commits"}:
        return rows
    known = state not in {"shallow", "partial_clone", "failed"}
    available = history.get("commits_available")
    root = [clone for clone in clones if clone.path == "."]
    fixes = [SHALLOW_FIX] * any(clone.shallow for clone in root)
    fixes += [PARTIAL_FIX] * (state == "partial_clone")
    if state in {"limit_reached", "disabled"}:
        fixes.append("Raise --secret-history-commits.")
    done = state == "completed"
    read = _int(history.get("commits_scanned"))
    idle = available - read if done and isinstance(available, int) else 0
    rows.append(
        _row(
            "secret-history", "Secret scan (history)", "commits", ["security"],
            read,
            available if known and isinstance(available, int) else None,
            complete=done,
            skipped=_counts([(max(0, idle), "without added or changed files, so nothing to check")])
            if done else str(history.get("message") or ""),
            widen=None if done else _join(fixes) or None,
        )
    )  # fmt: skip
    return rows


def _exact(row: Mapping[str, Any]) -> bool:
    """One known version: resolved by a lockfile or pinned, by the advisory scanner's own rule."""
    if row.get("version_kind", "resolved") == "resolved":
        return True
    if row.get("version_kind") == "non_registry":
        return False
    version = str(row.get("version") or "")
    if str(row.get("ecosystem")).casefold() == "pypi":
        version = version.removeprefix("==")
        return _PEP440_VERSION.fullmatch(version) is not None and "+" not in version
    return _EXACT_VERSION.fullmatch(version) is not None


def _advisories(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    listed = payload.get("dependencies") or []
    packages = len(listed)
    ranged = sum(not _exact(row) for row in listed)
    status = next(
        (row for row in payload.get("analyzers") or [] if row.get("name") == "vulnerability_lookup"),
        None,
    )  # fmt: skip
    if not packages or status is None:
        return []
    state = status.get("status")
    done = state == "completed"
    # The lookup reports neither what a part run covered nor which unpinned packages it matched.
    examined = (None if ranged else packages) if done else None if state == "partial" else 0
    return [
        _row(
            "advisories", "Known-vulnerability lookup", "packages", ["dependencies"],
            examined, packages, complete=done,
            skipped=_counts([(ranged, "without one exact version, which may not have been matched")])
            if done else str(status.get("message") or "The lookup did not complete."),
            widen="Scan with --vulnerability-scan online."
            if "not enabled" in str(status.get("message"))
            else None,
        )
    ]  # fmt: skip


def _tools(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for run in payload.get("external_tool_runs") or []:
        tool = str(run.get("tool_id"))
        if tool == "osv":
            continue  # the advisory row covers it
        limits = run.get("omitted_by_limit") or {}
        options = ["--tool-max-files"] * bool(limits.get("files"))
        options += ["--tool-max-bytes"] * bool(limits.get("snapshot_bytes"))
        options += ["--tool-max-file-bytes"] * bool(limits.get("file_bytes"))
        matched = run.get("matched_files")
        total = (
            matched - _int(run.get("excluded_binary_files")) if isinstance(matched, int) else None
        )
        nothing = total == 0  # no text file of the kinds this tool checks: nothing was missed
        done = nothing or run.get("status") == "completed"
        ran = run.get("status") in {"completed", "partial"}
        rows.append(
            _row(
                f"tool-{tool}", str(run.get("label") or tool), "files",
                [_TOOL_AREAS.get(tool, "security")],
                _int(run.get("scanned_files")) if ran else 0, total, complete=done,
                skipped="No text files of the kinds this tool checks." if nothing
                else "" if done else str(run.get("reason") or "The tool did not complete."),
                widen=_raise(options),
            )
        )  # fmt: skip
    return rows


def _group_row(host: str, group: str, results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    whole = [row for row in results if row.get("status") == "completed"]
    skipped = _join(row.get("reason") for row in results if row not in whole)
    examined, total, unit = len(whole), len(results), "repositories or projects"
    windows = [row["window"] for row in results if isinstance(row.get("window"), Mapping)]
    if group == "pipelines" and windows and all("runs_read" in window for window in windows):
        # A run count says more than "0 of 1 repositories"; a host that gives no total, or an
        # estimate below what was read, leaves the total unknown.
        unit = "workflow runs"
        examined = sum(_int(window.get("runs_read")) for window in windows)
        totals = [window.get("runs_total") for window in windows]
        known = len(windows) == len(results) and all(isinstance(n, int) for n in totals)
        reported = sum(_int(n) for n in totals)
        return _row(
            f"{host}-{group}", _title(host, group, results), unit, [_area(group)],
            examined or (0 if len(whole) == len(results) else None),
            reported if known else None, complete=len(whole) == len(results), skipped=skipped,
            widen=_raise(_OPTION.findall(skipped)),
        )  # fmt: skip
    return _row(
        f"{host}-{group}", _title(host, group, results), unit, [_area(group)], examined, total,
        complete=examined == total, skipped=skipped, widen=_raise(_OPTION.findall(skipped)),
    )  # fmt: skip


def _area(group: str) -> str:
    return _GROUP_AREAS.get(group, "delivery")


def _title(host: str, group: str, results: Sequence[Mapping[str, Any]]) -> str:
    named = next((row["title"] for row in results if row.get("title")), group.replace("-", " "))
    return f"{host}: {named}"


def _hosted(insights: Mapping[str, Any]) -> list[dict[str, Any]]:
    hosted = insights.get("hosted") or {}
    rows = []
    flow = [row for row in hosted.get("repositories") or [] if row.get("status")]
    if flow:
        left = [row for row in flow if row["status"] != "completed"]
        rows.append(
            _row(
                "flow", "Pull requests and issues", "repositories", ["delivery"],
                len(flow) - len(left), len(flow), complete=not left,
                skipped=_join(row.get("reason") for row in left),
            )
        )  # fmt: skip
    for host, key, scopes in _HOSTS:
        groups: dict[str, list[Mapping[str, Any]]] = {}
        for scope in (hosted.get(key) or {}).get(scopes) or []:
            for group, result in (scope.get("groups") or {}).items():
                if isinstance(result, Mapping):
                    groups.setdefault(group, []).append(result)
        rows.extend(_group_row(host, group, results) for group, results in groups.items())
    return rows


def _identifier(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")


def build_examined(
    payload: Mapping[str, Any], insights: Mapping[str, Any], clones: Sequence[CloneState] = ()
) -> dict[str, Any]:
    """The rows of "What was examined" and the clone notices shown above the grades."""
    rows = [
        *_source(payload),
        *_module_map(insights),
        *_code_map(payload),
        *_history(payload, insights, clones),
        *_secrets(payload, clones),
        *_advisories(payload),
        *_tools(payload),
        *_hosted(insights),
    ]
    for row in rows:
        row["id"] = _identifier(row["id"])
    return {"version": CONTRACT_VERSION, "clone_notices": clone_notices(clones), "rows": rows}


def tag_partial_grades(brief: Mapping[str, Any], examined: Mapping[str, Any]) -> None:
    """Record on each graded area the rows that make its grade partial."""
    for area in brief["areas"]:
        area["partial_rows"] = [
            row["id"]
            for row in examined["rows"]
            if area["grade"] is not None and row["status"] == "partial" and area["id"] in row["areas"]
        ]  # fmt: skip
