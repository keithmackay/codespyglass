"""Which recorded Git authors are automation rather than people, and which are AI.

A small, pluggable predicate shared by history analyses that treat bot and
AI-agent authors as their own category (excluded from per-developer figures, or
tagged). Callers accept any :data:`AuthorPredicate`, so a stricter or broader
rule can be swapped in without touching the analysis.

The default rule reads only the recorded author name and email, never commit
prose or code, and is deliberately conservative: a GitHub-style ``[bot]`` suffix,
a GitHub bot noreply address, an exact name/email from a short reviewed list of
non-AI automation, or an account in the reviewed AI-assistant table
(``data/ai-assistants-v1.json``). An unlisted automation account counts as a person.

:func:`author_kind` separates the two kinds of automation: ``ai_agent`` (an
account in the AI-assistant table, such as ``claude[bot]`` or the Copilot coding
agent) and ``automation`` (dependency updaters, CI and release bots, and unlisted
``[bot]`` accounts), so an AI-attribution measure never counts Dependabot as AI.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any, Literal

# (name, email) -> True when the author is automation.
AuthorPredicate = Callable[[str, str], bool]
AuthorKind = Literal["ai_agent", "automation", "person"]

BOT_CLASSIFIER_ID = "codespyglass.bot-author"
BOT_CLASSIFIER_VERSION = "1.1"
BOT_CLASSIFIER_BASIS = (
    "Recorded Git author name/email only: a '[bot]' suffix, a GitHub bot noreply address, "
    "or an exact match against a short reviewed list of automation accounts and the "
    "reviewed AI-assistant table. Unlisted automation counts as a person; commit prose and "
    "code are not read."
)
ASSISTANT_TABLE = "ai-assistants-v1.json"

_BOT_SUFFIX = re.compile(r"\[bot\]\Z", re.IGNORECASE)
_BOT_NOREPLY = re.compile(r"\[bot\]@users\.noreply\.github\.com\Z", re.IGNORECASE)
_NOREPLY_LOGIN = re.compile(
    r"(?:[0-9]+\+)?([a-z0-9][a-z0-9-]*)(?:\[bot\])?@users\.noreply\.github\.com\Z", re.IGNORECASE
)
# Non-AI automation: dependency updaters, CI, release and housekeeping bots.
_BOT_NAMES = frozenset(
    {
        "dependabot",
        "renovate",
        "renovate bot",
        "github actions",
        "github-actions",
        "greenkeeper",
        "snyk bot",
        "snyk-bot",
        "pre-commit-ci",
        "semantic-release-bot",
        "allcontributors",
    }
)
_BOT_EMAILS = frozenset(
    {
        "noreply@github.com",
        "actions@github.com",
        "action@github.com",
        "bot@renovateapp.com",
        "support@dependabot.com",
    }
)
_MAX_FIELD = 1_024


@dataclass(frozen=True)
class Assistant:
    """One row of the reviewed AI-assistant table, with compiled patterns."""

    id: str
    label: str
    emails: tuple[re.Pattern[str], ...]
    logins: frozenset[str]
    names: tuple[re.Pattern[str], ...]
    footers: tuple[re.Pattern[str], ...]
    branch_prefixes: tuple[str, ...]


@dataclass(frozen=True)
class AssistantTable:
    id: str
    version: str
    reviewed: str
    assistants: tuple[Assistant, ...]
    generic_labels: tuple[re.Pattern[str], ...]


def _patterns(values: Any, field: str) -> tuple[re.Pattern[str], ...]:
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise ValueError(f"AI-assistant table: {field} must be a list of strings")
    return tuple(re.compile(value, re.IGNORECASE) for value in values)


def _strings(values: Any, field: str) -> tuple[str, ...]:
    if not isinstance(values, list) or not all(
        isinstance(value, str) and value for value in values
    ):
        raise ValueError(f"AI-assistant table: {field} must be a list of non-empty strings")
    return tuple(value.casefold() for value in values)


def parse_assistant_table(document: Any) -> AssistantTable:
    """Validate and compile the assistant table; raise ValueError when malformed."""
    if not isinstance(document, dict):
        raise TypeError("AI-assistant table must be a JSON object")
    rows = document.get("assistants")
    if not isinstance(rows, list) or not rows:
        raise ValueError("AI-assistant table: assistants must be a non-empty list")
    assistants = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            raise TypeError("AI-assistant table: each assistant must be an object")
        identifier, label = row.get("id"), row.get("label")
        if not isinstance(identifier, str) or not re.fullmatch(r"[a-z0-9-]{1,40}", identifier):
            raise ValueError("AI-assistant table: id must be 1-40 lowercase letters, digits or -")
        if identifier in seen:
            raise ValueError(f"AI-assistant table: duplicate id {identifier}")
        seen.add(identifier)
        if not isinstance(label, str) or not label or len(label) > 80:
            raise ValueError("AI-assistant table: label must be 1-80 characters")
        assistants.append(
            Assistant(
                identifier,
                label,
                _patterns(row.get("emails"), "emails"),
                frozenset(_strings(row.get("logins"), "logins")),
                _patterns(row.get("names"), "names"),
                _patterns(row.get("footers"), "footers"),
                _strings(row.get("branch_prefixes"), "branch_prefixes"),
            )
        )
    for key in ("id", "version", "reviewed"):
        if not isinstance(document.get(key), str) or not document[key]:
            raise ValueError(f"AI-assistant table: {key} must be a non-empty string")
    return AssistantTable(
        document["id"],
        document["version"],
        document["reviewed"],
        tuple(assistants),
        _patterns(document.get("generic_labels"), "generic_labels"),
    )


@lru_cache(maxsize=1)
def assistant_table() -> AssistantTable:
    """The packaged, reviewed AI-assistant table."""
    text = resources.files("codespyglass").joinpath("data", ASSISTANT_TABLE).read_text("utf-8")
    return parse_assistant_table(json.loads(text))


def _fullmatch(patterns: Sequence[re.Pattern[str]], value: str) -> bool:
    return bool(value) and any(pattern.fullmatch(value) for pattern in patterns)


def login_of(name: str, email: str) -> str | None:
    """The GitHub login a ``[bot]`` name or users.noreply address names, casefolded."""
    clean_name = name.strip()
    if _BOT_SUFFIX.search(clean_name):
        return clean_name[:-5].strip().casefold() or None
    match = _NOREPLY_LOGIN.fullmatch(email.strip())
    return match.group(1).casefold() if match else None


def assistant_for_identity(name: str, email: str, *, by_name: bool = True) -> str | None:
    """The AI-assistant id a recorded name/email belongs to, or None.

    ``by_name`` allows the product-name patterns (author names and trailer names);
    addresses and bot logins always count."""
    if max(len(name), len(email)) > _MAX_FIELD:
        return None
    clean_name = " ".join(name.split())
    clean_email = email.strip()
    login = login_of(name, email)
    for assistant in assistant_table().assistants:
        if (
            _fullmatch(assistant.emails, clean_email)
            or (login is not None and login in assistant.logins)
            or (by_name and _fullmatch(assistant.names, clean_name))
        ):
            return assistant.id
    return None


def assistant_for_login(login: str) -> str | None:
    """The AI-assistant id of a hosted account login (``Copilot``, ``claude[bot]``), or None."""
    clean = login.strip()
    if _BOT_SUFFIX.search(clean):
        clean = clean[:-5]
    clean = clean.strip().casefold()
    for assistant in assistant_table().assistants:
        if clean and clean in assistant.logins:
            return assistant.id
    return None


def is_non_ai_bot(name: str, email: str) -> bool:
    """A listed non-AI automation account (Dependabot, Renovate, GitHub Actions and so on)."""
    clean_name = name.strip().casefold()
    login = login_of(name, email) or ""
    return (
        clean_name in _BOT_NAMES
        or email.strip().casefold() in _BOT_EMAILS
        or login in _BOT_NAMES
        or login.removesuffix("[bot]") in _BOT_NAMES
    )


def is_bot_author(name: str, email: str) -> bool:
    """True when the recorded author name/email marks an automation or AI-agent account."""
    clean_name = name.strip()
    clean_email = email.strip().casefold()
    return bool(
        _BOT_SUFFIX.search(clean_name)
        or _BOT_NOREPLY.search(clean_email)
        or clean_name.casefold() in _BOT_NAMES
        or clean_email in _BOT_EMAILS
        or assistant_for_identity(name, email) is not None
    )


def author_kind(name: str, email: str) -> AuthorKind:
    """``ai_agent`` for a listed AI-assistant account, ``automation`` for other bots."""
    if assistant_for_identity(name, email) is not None:
        return "ai_agent"
    return "automation" if is_bot_author(name, email) else "person"


def bot_classifier() -> dict[str, object]:
    """Versioned description of the default rule for result metadata."""
    table = assistant_table()
    return {
        "id": BOT_CLASSIFIER_ID,
        "version": BOT_CLASSIFIER_VERSION,
        "basis": BOT_CLASSIFIER_BASIS,
        "listed_names": len(_BOT_NAMES) + sum(len(row.names) for row in table.assistants),
        "listed_emails": len(_BOT_EMAILS) + sum(len(row.emails) for row in table.assistants),
    }


def assistant_classifier() -> dict[str, object]:
    """Versioned description of the AI-assistant table for result metadata."""
    table = assistant_table()
    return {
        "id": table.id,
        "version": table.version,
        "reviewed": table.reviewed,
        "assistants": [{"id": row.id, "label": row.label} for row in table.assistants],
    }
