"""Hosted security alerts reported per source: Dependabot, each code-scanning tool, secrets.

GitHub's alert lists come from different scanners with different meanings: a Dependabot
alert is a known advisory on a dependency, a code-scanning alert is a static-analysis
candidate from one tool (CodeQL or another), and a secret-scanning alert is a credential
pattern with no severity. Their counts are never merged into one sentence that names one
tool; a combined figure, where one is kept, is labelled as a combined total.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.file_classification import classify_file
from codespyglass.insights.delivery import _TEST_PATH
from codespyglass.insights.path_roles import is_tooling_config
from codespyglass.insights.work_estimate import _BUILD_PATH

SEVERITIES = ("critical", "high", "medium", "low")
DEPENDABOT_LABEL = "Dependabot (dependencies)"
SECRET_LABEL = "secret scanning"

_SOURCE_ORDER = {"dependabot": 0, "code_scanning": 1, "secret_scanning": 2}
_HOW = {
    "dependabot": "for {label}, merge the Dependabot security updates or upgrade the "
    "vulnerable dependency",
    "code_scanning": "for {label}, fix the flagged code or dismiss false positives with a reason",
    "secret_scanning": "for {label}, revoke and rotate the exposed secrets",
}


def code_scanning_label(tool: str | None) -> str:
    return f"code scanning ({tool})" if tool else "code scanning"


def tool_name(row: Mapping[str, Any]) -> str | None:
    """The code-scanning tool's display name (CodeQL or another), bounded and stripped."""
    tool = row.get("tool")
    name = tool.get("name") if isinstance(tool, dict) else None
    text = str(name).strip()[:60] if isinstance(name, str) else ""
    return text or None


# GitHub's documented generic and AI-detected secret types. They are credentials even if the
# API names no provider for them, so they are never taken for an organisation's own pattern.
_GENERIC_SECRET_TYPES = frozenset(
    {
        "ec_private_key",
        "generic_private_key",
        "http_basic_authentication_header",
        "http_bearer_authentication_header",
        "mongodb_connection_string",
        "mysql_connection_url",
        "openssh_private_key",
        "password",
        "pgp_private_key",
        "postgres_connection_string",
        "rsa_private_key",
    }
)


def is_custom_pattern(row: Mapping[str, Any]) -> bool:
    """A secret-scanning alert from a pattern an organisation defined, not a credential alert.

    GitHub names no provider on these. A response without the field stays a credential alert.
    """
    return (
        "provider" in row
        and not row.get("provider")
        and not row.get("provider_slug")
        and row.get("secret_type") not in _GENERIC_SECRET_TYPES
    )


def custom_pattern_summary(rows: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Open custom-pattern alerts by pattern name (never the matched text), most common first."""
    names = Counter(
        _text(row.get("secret_type_display_name"), 80)
        or _text(row.get("secret_type"), 80)
        or "unnamed"
        for row in rows
    )
    return {"open": sum(names.values()), "by_type": dict(names.most_common())}


_TRIAGE_KEYS = ("graded", "not_graded", "by_rule", "rules_total")


def _triaged(entry: Mapping[str, Any]) -> dict[str, Any]:
    return {key: entry[key] for key in _TRIAGE_KEYS if key in entry}


def source_entries(
    tools: Mapping[str, Mapping[str, Any]], per_tool: Mapping[str, Mapping[str, Any]]
) -> list[dict[str, Any]]:
    """One entry per enabled source; code scanning is split by tool name.

    `tools` holds each scanner's summary ("dependabot", "code_scanning", "secret_scanning");
    `per_tool` holds code scanning's summary per tool name.
    """
    entries: list[dict[str, Any]] = []
    dependabot = tools.get("dependabot") or {}
    if dependabot.get("status") == "enabled":
        entries.append(
            {
                "source": "dependabot",
                "label": DEPENDABOT_LABEL,
                "open": dependabot.get("open", 0),
                "open_by_severity": dict(dependabot.get("open_by_severity") or {}),
                "oldest_open_high_days": dependabot.get("oldest_open_high_days"),
                **_triaged(dependabot),
            }
        )
    code = tools.get("code_scanning") or {}
    if code.get("status") == "enabled":
        if per_tool:
            for name in sorted(per_tool):
                entry = per_tool[name]
                entries.append(
                    {
                        "source": "code_scanning",
                        "tool": name,
                        "label": code_scanning_label(name),
                        "open": entry.get("open", 0),
                        "open_by_severity": dict(entry.get("open_by_severity") or {}),
                        "oldest_open_high_days": entry.get("oldest_open_high_days"),
                        **_triaged(entry),
                    }
                )
        else:
            entries.append(
                {
                    "source": "code_scanning",
                    "tool": None,
                    "label": code_scanning_label(None),
                    "open": code.get("open", 0),
                    "open_by_severity": dict(code.get("open_by_severity") or {}),
                    "oldest_open_high_days": code.get("oldest_open_high_days"),
                    **_triaged(code),
                }
            )
    secrets = tools.get("secret_scanning") or {}
    if secrets.get("status") == "enabled":
        entries.append(
            {
                "source": "secret_scanning",
                "label": SECRET_LABEL,
                "open": secrets.get("open", 0),
                "oldest_open_days": secrets.get("oldest_open_high_days"),
                **(
                    {"custom_pattern": secrets["custom_pattern"]}
                    if "custom_pattern" in secrets
                    else {}
                ),
            }
        )
    return entries


def high_count(entry: Mapping[str, Any]) -> int:
    """Graded critical plus high alerts of a source; every open credential alert counts.

    Facts without a triage (older reports) count every open alert.
    """
    if entry.get("source") == "secret_scanning":
        return int(entry.get("open") or 0)
    graded = entry.get("graded")
    severity = (graded if isinstance(graded, Mapping) else entry).get("open_by_severity") or {}
    return int(severity.get("critical", 0)) + int(severity.get("high", 0))


def merge_sources(groups: Iterable[Sequence[Mapping[str, Any]]]) -> list[dict[str, Any]]:
    """Add the same source (and code-scanning tool) across repositories; never across sources."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for entries in groups:
        for entry in entries:
            if not isinstance(entry, Mapping) or not isinstance(entry.get("source"), str):
                continue
            key = (entry["source"], str(entry.get("tool") or ""))
            start = {
                "source": entry["source"],
                "tool": entry.get("tool"),
                "label": entry.get("label") or entry["source"],
                "open": 0,
                "open_by_severity": Counter(),
            }
            into = merged.setdefault(key, start)
            into["open"] += int(entry.get("open") or 0)
            into["open_by_severity"].update(entry.get("open_by_severity") or {})
            _merge_triage(into, entry)
            custom = entry.get("custom_pattern")
            if isinstance(custom, Mapping):
                mine = into.setdefault("custom_pattern", {"open": 0, "by_type": Counter()})
                mine["open"] += int(custom.get("open") or 0)
                mine["by_type"].update(custom.get("by_type") or {})
            for age_key in ("oldest_open_high_days", "oldest_open_days"):
                age = entry.get(age_key)
                if isinstance(age, (int, float)):
                    into[age_key] = max(float(age), float(into.get(age_key) or 0.0))
    rows = []
    for (source, tool), entry in sorted(
        merged.items(), key=lambda item: (_SOURCE_ORDER.get(item[0][0], 9), item[0][1])
    ):
        entry["open_by_severity"] = {
            name: entry["open_by_severity"][name]
            for name in (*SEVERITIES, "unknown")
            if entry["open_by_severity"].get(name)
        }
        if source == "secret_scanning":
            entry.pop("open_by_severity")
        if "custom_pattern" in entry:
            names = entry["custom_pattern"]["by_type"]
            entry["custom_pattern"]["by_type"] = dict(names.most_common())
        if "graded" in entry:
            entry["graded"]["open_by_severity"] = _ordered(entry["graded"]["open_by_severity"])
        if "by_rule" in entry:
            entry["by_rule"] = sorted(entry["by_rule"].values(),
                                      key=lambda rule: (-rule["open"], rule["rule"]))  # fmt: skip
        rows.append(entry)
    return rows


def _ordered(severity: Mapping[str, int]) -> dict[str, int]:
    return {name: severity[name] for name in (*SEVERITIES, "unknown") if severity.get(name)}


def _merge_triage(into: dict[str, Any], entry: Mapping[str, Any]) -> None:
    graded = entry.get("graded")
    if isinstance(graded, Mapping):
        mine = into.setdefault(
            "graded", {"open": 0, "open_by_severity": Counter(), "oldest_open_high_days": None}
        )
        mine["open"] += int(graded.get("open") or 0)
        mine["open_by_severity"].update(graded.get("open_by_severity") or {})
        age = graded.get("oldest_open_high_days")
        if isinstance(age, (int, float)):
            mine["oldest_open_high_days"] = max(float(age), mine["oldest_open_high_days"] or 0.0)
    rest = entry.get("not_graded")
    if isinstance(rest, Mapping):
        mine = into.setdefault("not_graded", {"open": 0, "critical_high": 0, "by_reason": {}})
        mine["open"] += int(rest.get("open") or 0)
        mine["critical_high"] += int(rest.get("critical_high") or 0)
        for reason, count in (rest.get("by_reason") or {}).items():
            mine["by_reason"][reason] = mine["by_reason"].get(reason, 0) + int(count)
    for rule in entry.get("by_rule") or []:
        rules = into.setdefault("by_rule", {})
        mine = rules.setdefault(
            rule["rule"], {"rule": rule["rule"], "open": 0, "critical_high": 0, "application": 0}
        )
        for key in ("open", "critical_high", "application"):
            mine[key] += int(rule.get(key) or 0)
        if rule.get("low_confidence"):
            mine["low_confidence"] = True


def severity_text(severity: Mapping[str, Any]) -> str:
    """'2 critical, 146 high, 105 medium' (zero critical and high are always said)."""
    parts = [f"{int(severity.get('critical', 0))} critical", f"{int(severity.get('high', 0))} high"]
    parts += [f"{int(severity[name])} {name}" for name in ("medium", "low", "unknown")
              if severity.get(name)]  # fmt: skip
    return ", ".join(parts)


def _custom_pattern_text(entry: Mapping[str, Any]) -> str:
    custom = entry.get("custom_pattern")
    if not isinstance(custom, Mapping) or not custom.get("open"):
        return ""
    name = next(iter(custom.get("by_type") or {}), None)
    example = f' (for example "{name}")' if name else ""
    return (
        f", plus {int(custom['open'])} from custom patterns{example}, which match text an "
        "organisation defined and are not credential alerts; not graded"
    )


def describe_source(entry: Mapping[str, Any]) -> str:
    """'code scanning (CodeQL) 253 open: 2 critical, 146 high, 105 medium'.

    With a triage: '... 253 open, 43 in application code: 1 critical, 20 high'.
    """
    label = str(entry.get("label") or entry.get("source"))
    count = int(entry.get("open") or 0)
    if entry.get("source") == "secret_scanning":
        return f"{label} {count} open{_custom_pattern_text(entry)}"
    graded = entry.get("graded")
    if isinstance(graded, Mapping):
        where = (
            "in application runtime dependencies"
            if entry.get("source") == "dependabot"
            else "in application code"
        )
        return (
            f"{label} {count} open, {int(graded.get('open') or 0)} {where}: "
            f"{severity_text(graded.get('open_by_severity') or {})}"
        )
    return f"{label} {count} open: {severity_text(entry.get('open_by_severity') or {})}"


def not_graded_text(entries: Sequence[Mapping[str, Any]]) -> str | None:
    """'210 more in tests, scripts and vendored code (105 critical or high): 47 in tests, ...'."""
    total = high = 0
    reasons: Counter[str] = Counter()
    for entry in entries:
        rest = entry.get("not_graded")
        if not isinstance(rest, Mapping):
            continue
        total += int(rest.get("open") or 0)
        high += int(rest.get("critical_high") or 0)
        reasons.update(rest.get("by_reason") or {})
    if not total:
        return None
    parts = ", ".join(
        f"{reasons[name]} {words}" for name, words in NOT_GRADED_WORDS.items() if reasons.get(name)
    )
    return (
        f"{total} more in tests, scripts, generated, vendored code and development "
        f"dependencies ({high} critical or high), not graded: {parts}"
    )


def rules_text(entries: Sequence[Mapping[str, Any]], limit: int = 5) -> str | None:
    """The code-scanning rules with the most open alerts, flagged where usually dismissed."""
    parts = []
    for entry in entries:
        if entry.get("source") != "code_scanning" or not entry.get("by_rule"):
            continue
        rules = ", ".join(
            f"{rule['rule']} {rule['open']} ({rule.get('application', 0)} in application code"
            + ("; usually dismissed here as noise" if rule.get("low_confidence") else "")
            + ")"
            for rule in entry["by_rule"][:limit]
        )
        parts.append(f"{entry.get('label')}: {rules}")
    if not parts:
        return None
    return (
        "Code-scanning alerts are unverified static-analysis candidates, not confirmed "
        "vulnerabilities; the rules with the most open alerts are " + "; ".join(parts)
    )


def describe_sources(entries: Sequence[Mapping[str, Any]]) -> str:
    return "; ".join(describe_source(entry) for entry in entries)


def high_sources(entries: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Sources with critical, high or secret alerts, the most such alerts first."""
    found = [entry for entry in entries if high_count(entry) > 0]
    return sorted(found, key=lambda entry: (-high_count(entry), _SOURCE_ORDER.get(
        str(entry.get("source")), 9), str(entry.get("tool") or "")))  # fmt: skip


def _join(labels: Sequence[str]) -> str:
    return labels[0] if len(labels) == 1 else ", ".join(labels[:-1]) + " and " + labels[-1]


def action_title(entries: Sequence[Mapping[str, Any]]) -> str:
    """'Resolve open code scanning (CodeQL) alerts', naming the sources of the high alerts."""
    sources = high_sources(entries)
    if not sources:
        return "Resolve open security alerts"
    labels = [str(entry.get("label")) for entry in sources]
    if len(labels) == 1:
        return f"Resolve open {labels[0]} alerts"
    return f"Resolve open security alerts from {_join(labels)}"


def alert_how(entries: Sequence[Mapping[str, Any]]) -> str:
    """Triage advice for the sources the critical, high and secret alerts come from."""
    sources = high_sources(entries)
    if not sources:
        return "Triage open alerts by severity, and dismiss false positives with a reason."
    counts = ", ".join(f"{high_count(entry)} in {entry.get('label')}" for entry in sources)
    steps = "; ".join(
        _HOW[str(entry["source"])].format(label=entry.get("label"))
        for entry in sources
        if entry.get("source") in _HOW
    )
    return (
        f"The critical, high and secret alerts come from: {counts}. Start with the largest source: "
        f"{steps}."
    )


# --- triage by location (issue #17) ------------------------------------------------------------

# Where a flagged file (code scanning) or manifest (Dependabot) lives. Only application code
# (and an unknown location, which is never hidden) counts towards the grade and the headline.
LOCATIONS = ("application", "test", "script_tooling", "generated", "vendored", "unknown")
GRADED_LOCATIONS = frozenset({"application", "unknown"})
NOT_GRADED_WORDS = {
    "test": "in tests",
    "script_tooling": "in scripts and tooling",
    "generated": "in generated files",
    "vendored": "in vendored or third-party code",
    "development_dependency": "in development-only dependencies",
}
EXAMPLE_CAP = 10  # application-code critical and high alerts kept per repository
RULE_CAP = 10  # code-scanning rules listed per tool
PRIOR_DISMISSED_SHARE = 0.5  # rules this repository dismissed this often are low confidence
PRIOR_MIN_CLOSED = 3
_DISMISSED_AS_NOISE = frozenset({"false positive", "won't fix", "used in tests"})
_SCRIPT_PATH = re.compile(
    r"(^|/)(?:scripts?|tools|tooling|hack|devtools|\.github|\.circleci|\.buildkite)/",
    re.IGNORECASE,
)


def classify_location(path: str | None) -> str:
    """Application, test, script/tooling, generated, vendored or unknown, by path only.

    Reuses the scan's own classification: generated and third-party conventions (and any
    path the scan treats as vendored) from `classify_file`, the test-path rule of the
    delivery insights, and the build/tooling rules of the work-mix estimate.
    """
    if not isinstance(path, str) or not path.strip():
        return "unknown"
    norm = path.replace("\\", "/").lstrip("/")
    category = classify_file(FileInventory(norm, "", 0, 0, 0, 0, False)).category
    if category == "third_party":
        return "vendored"
    if category == "generated_build":
        return "generated"
    if _TEST_PATH.search(norm):
        return "test"
    if _SCRIPT_PATH.search(norm) or _BUILD_PATH.search(norm) or is_tooling_config(norm):
        return "script_tooling"
    return "application"


def _block(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: object, limit: int = 200) -> str | None:
    return value.strip()[:limit] or None if isinstance(value, str) else None


def alert_record(
    source: str, row: Mapping[str, Any], severity: str, age: float | None
) -> dict[str, Any]:
    """One Dependabot or code-scanning alert, reduced to what triage needs.

    Kept: rule id, tool, file (or manifest) path and line, package name and ecosystem,
    dependency scope, severity, age and alert number. Never kept: advisory text, alert
    messages, code snippets or the alert URL (it names the owner and repository).
    """
    record: dict[str, Any] = {"source": source, "severity": severity,
                              "age_days": round(age, 1) if age is not None else None,
                              "number": row.get("number") if isinstance(row.get("number"), int)
                              else None}  # fmt: skip
    if source == "code_scanning":
        rule = _block(row.get("rule"))
        location = _block(_block(row.get("most_recent_instance")).get("location"))
        line = location.get("start_line")
        record.update(
            tool=tool_name(row),
            rule=_text(rule.get("id"), 120),
            path=_text(location.get("path"), 400),
            line=line if isinstance(line, int) else None,
        )
        record["location"] = classify_location(record["path"])
        record["graded"] = record["location"] in GRADED_LOCATIONS
        record["reason"] = None if record["graded"] else record["location"]
    else:
        dependency = _block(row.get("dependency"))
        package = _block(dependency.get("package"))
        scope = dependency.get("scope")
        record.update(
            package=_text(package.get("name"), 200),
            ecosystem=_text(package.get("ecosystem"), 40),
            path=_text(dependency.get("manifest_path"), 400),
            scope=scope if scope in {"runtime", "development"} else None,
        )
        record["location"] = classify_location(record["path"])
        located = record["location"] in GRADED_LOCATIONS
        record["graded"] = located and record["scope"] != "development"
        record["reason"] = (
            None
            if record["graded"]
            else record["location"]
            if not located
            else "development_dependency"
        )
    return record


def _severity_counts(records: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    counts = Counter(str(record["severity"]) for record in records)
    return {name: counts[name] for name in (*SEVERITIES, "unknown") if counts.get(name)}


def _is_high(record: Mapping[str, Any]) -> bool:
    return record.get("severity") in {"critical", "high"}


def triage(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Graded (application, runtime) and not-graded counts; per-rule counts for code scanning."""
    graded = [record for record in records if record["graded"]]
    rest = [record for record in records if not record["graded"]]
    ages = [record["age_days"] for record in graded if _is_high(record)
            and isinstance(record["age_days"], (int, float))]  # fmt: skip
    reasons = Counter(str(record["reason"]) for record in rest)
    summary: dict[str, Any] = {
        "graded": {
            "open": len(graded),
            "open_by_severity": _severity_counts(graded),
            "oldest_open_high_days": max(ages) if ages else None,
        },
        "not_graded": {
            "open": len(rest),
            "critical_high": sum(1 for record in rest if _is_high(record)),
            "by_reason": {name: reasons[name] for name in NOT_GRADED_WORDS if reasons.get(name)},
        },
    }
    if any(record["source"] == "code_scanning" for record in records):
        rules: dict[str, Counter[str]] = {}
        for record in records:
            counts = rules.setdefault(str(record.get("rule") or "unknown"), Counter())
            counts["open"] += 1
            counts["critical_high"] += _is_high(record)
            counts["application"] += bool(record["graded"])
        ordered = sorted(rules.items(), key=lambda item: (-item[1]["open"], item[0]))
        summary["by_rule"] = [
            {"rule": rule, "open": counts["open"], "critical_high": counts["critical_high"],
             "application": counts["application"]}
            for rule, counts in ordered[:RULE_CAP]
        ]  # fmt: skip
        summary["rules_total"] = len(rules)
    return summary


def examples(records: Iterable[Mapping[str, Any]], label: str) -> list[dict[str, Any]]:
    """Application-code critical and high alerts, critical then oldest first, capped."""
    chosen = [record for record in records if record["graded"] and _is_high(record)]
    chosen.sort(key=lambda r: (r["severity"] != "critical", -(r.get("age_days") or 0.0)))
    rows = []
    for record in chosen[:EXAMPLE_CAP]:
        age = record.get("age_days")
        when = f"open {age:g} days" if isinstance(age, (int, float)) else "age unknown"
        number = f", alert #{record['number']}" if record.get("number") else ""
        if record["source"] == "code_scanning":
            what = (
                f"{code_scanning_label(record.get('tool'))} {record.get('rule') or 'rule unknown'}"
                f" (unverified static-analysis candidate), {record['severity']}"
            )
        else:
            package = record.get("package") or "package unknown"
            ecosystem = f" ({record['ecosystem']})" if record.get("ecosystem") else ""
            scope = f", {record['scope']} dependency" if record.get("scope") else ""
            what = f"Dependabot {package}{ecosystem}, {record['severity']}{scope}"
        rows.append(
            {
                **{key: record.get(key) for key in ("source", "tool", "rule", "package",
                   "ecosystem", "scope", "severity", "age_days", "number", "line")},
                "path": record.get("path") or "(location unknown)",
                "repository": label,
                "detail": f"{what}, {when}{number} ({label})",
            }
        )  # fmt: skip
    return rows


def top_examples(rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The capped examples of several sources: critical first, then the oldest."""
    ordered = sorted(
        rows, key=lambda r: (r.get("severity") != "critical", -(r.get("age_days") or 0.0))
    )
    return [dict(row) for row in ordered[:EXAMPLE_CAP]]


def prior_dismissals(rows: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, int]]:
    """Per rule: closed code-scanning alerts read, and those dismissed as noise.

    Noise is a dismissal as false positive, won't fix or used in tests.
    """
    by_rule: dict[str, dict[str, int]] = {}
    for row in rows:
        if row.get("state") not in {"dismissed", "fixed", "closed"}:
            continue
        name = _text(_block(row.get("rule")).get("id"), 120) or "unknown"
        entry = by_rule.setdefault(name, {"closed": 0, "dismissed_as_noise": 0})
        entry["closed"] += 1
        reason = str(row.get("dismissed_reason") or "").casefold()
        entry["dismissed_as_noise"] += row.get("state") == "dismissed" and (
            reason in _DISMISSED_AS_NOISE
        )
    return by_rule


def apply_prior(entries: Sequence[dict[str, Any]], prior: Mapping[str, Mapping[str, int]]) -> None:
    """Mark the rules this repository habitually dismisses as low confidence."""
    for entry in entries:
        for rule in entry.get("by_rule") or []:
            seen = prior.get(rule["rule"])
            if not seen:
                continue
            share = seen["dismissed_as_noise"] / seen["closed"]
            rule["prior_closed"] = seen["closed"]
            rule["prior_dismissed_share"] = round(share, 2)
            rule["low_confidence"] = (
                seen["closed"] >= PRIOR_MIN_CLOSED and share >= PRIOR_DISMISSED_SHARE
            )
