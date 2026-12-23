"""Compare the native secret rows with other scanners that ran, and say where they disagree.

Rows are matched by relative path and starting line only: no other scanner's value, message or
alert address is read here. A location one source reports and another does not is stated, never
dropped, because neither scanner proves that a credential is valid.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

GITLEAKS = "gitleaks"
HOST = "github_secret_scanning"
SOURCE_LABELS = {GITLEAKS: "Gitleaks", HOST: "GitHub secret scanning"}

Place = tuple[str, int]


def _place(row: object, prefix: str = "") -> Place | None:
    if not isinstance(row, Mapping):
        return None
    path, line = row.get("path"), row.get("line")
    if not isinstance(path, str) or type(line) is not int:
        return None
    return prefix + path, line


def gitleaks_source(runs: Iterable[Mapping[str, Any]]) -> dict[str, Any] | None:
    """What an optional Gitleaks run reported, or None when it did not finish."""
    for run in runs:
        if run.get("tool_id") == GITLEAKS and run.get("status") in {"completed", "partial"}:
            rows = run.get("findings") or []
            return {
                "source": GITLEAKS,
                "status": str(run["status"]),
                "reported": len(rows),
                "places": [place for row in rows if (place := _place(row))],
            }
    return None


def host_source(hosted: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """GitHub secret-scanning facts over the scanned repositories, or None when not read.

    `status` is `completed` when every repository's alerts were read, `partial` when some were,
    and `not_enabled` when none has secret scanning on.
    """
    states: list[str] = []
    protection: list[str] = []
    reported = 0
    complete = True
    places: list[Place] = []
    for row in (hosted or {}).get("repositories") or []:
        evidence = (row.get("pipeline_evidence") or {}).get("advanced_security")
        features = evidence.get("features") if isinstance(evidence, Mapping) else None
        if not isinstance(features, Mapping) or "secret_scanning" not in features:
            continue
        assert isinstance(evidence, Mapping)
        states.append(str(features["secret_scanning"]))
        protection.append(str(features.get("push_protection") or "unknown"))
        if states[-1] != "enabled":
            continue
        alerts = evidence.get("alerts") or {}
        reported += int(alerts.get("open_secrets") or 0)
        complete = complete and alerts.get("secrets_complete", True) is True
        folder = str(row.get("path") or "")
        prefix = "" if folder in {"", "."} else folder.rstrip("/") + "/"
        found = (_place(item, prefix) for item in alerts.get("secret_locations") or [])
        places.extend(place for place in found if place)
    if not states:
        return None
    enabled = states.count("enabled")
    if enabled:
        status = "completed" if enabled == len(states) and complete else "partial"
    else:
        status = "not_enabled" if set(states) == {"not_enabled"} else "not_read"
    known = set(protection)
    return {
        "source": HOST,
        "status": status,
        "reported": reported if enabled else None,
        "push_protection": known.pop() if len(known) == 1 else "mixed",
        "places": places,
    }


def corroborate(section: Mapping[str, Any], sources: Sequence[Mapping[str, Any] | None]) -> None:
    """Mark each row with the sources that report the same place and record the comparison."""
    secrets = section.get("secrets")
    if not isinstance(secrets, dict):
        return
    record = secrets.setdefault("corroboration", {"sources": [], "corroborated": 0})
    rows = [row for row in secrets.get("findings") or [] if isinstance(row, dict)]
    for source in sources:
        if source is None:
            continue
        name = str(source["source"])
        places = set(source["places"])
        matched: set[Place] = set()
        for row in rows:
            own = {place for item in row.get("locations") or [row] if (place := _place(item))}
            hits = own & places
            matched |= hits
            marks = [mark for mark in row.get("corroborated_by") or [] if mark != name]
            row["corroborated_by"] = sorted([*marks, name]) if hits else marks
        entry = {key: value for key, value in source.items() if key != "places"}
        entry["label"] = SOURCE_LABELS[name]
        entry["matched"] = len(matched)
        record["sources"] = [
            *(item for item in record["sources"] if item.get("source") != name),
            entry,
        ]
    record["corroborated"] = sum(
        bool(row.get("corroborated_by")) for row in rows if row.get("live_looking") is True
    )


_PUSH_PROTECTION = {
    "enabled": "push protection is on",
    "not_enabled": "push protection is off",
    "mixed": "push protection is on in only some repositories",
}


def _host_text(item: Mapping[str, Any], live: object) -> list[str]:
    """The host's own result and what it does not cover, as evidence for or against exposure."""
    label, status, reported = item.get("label"), item.get("status"), item.get("reported")
    push = _PUSH_PROTECTION.get(
        str(item.get("push_protection")), "push protection could not be read"
    )
    if status == "not_enabled":
        return [f"{label} is not enabled; {push}."]
    if type(reported) is not int:
        return []
    part = " (read in part)" if status == "partial" else ""
    text = f"{label} is on with {reported} open alert(s){part}; {push}."
    if reported:
        return [f"{text} {item.get('matched', 0)} of them at a place listed here."]
    if part:
        return [text]
    against = (
        "That is evidence against a live provider credential here"
        if live
        else "That agrees with this result"
    )
    return [
        text,
        (
            f"{against}, but it covers only the formats GitHub knows: not passwords, "
            "connection addresses, custom formats or alerts already closed. Push protection does "
            "not cover what was pushed before it was turned on."
        ),
    ]


def comparison_text(section: Mapping[str, Any]) -> list[str]:
    """One sentence per other source, saying plainly when it disagrees with the rows."""
    sentences = []
    record = section.get("corroboration")
    counts = section.get("counts")
    live = counts.get("live_looking") if isinstance(counts, Mapping) else None
    for item in (record.get("sources") if isinstance(record, Mapping) else None) or []:
        label, status, reported = item.get("label"), item.get("status"), item.get("reported")
        if item.get("source") == HOST:
            sentences.extend(_host_text(item, live))
            continue
        if type(reported) is not int:
            continue
        text = f"{label} reports {reported} candidate(s)"
        if reported:
            text += f"; {item.get('matched', 0)} at a place listed here"
        elif live:
            text += ", so it does not confirm the live-looking rows"
        sentences.append(text + (" (read in part)." if status == "partial" else "."))
    return sentences
