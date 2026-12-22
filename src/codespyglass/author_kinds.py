"""Which recorded Git authors are automation rather than people.

A small, pluggable predicate shared by history analyses that treat bot and
AI-agent authors as their own category (excluded from per-developer figures, or
tagged). Callers accept any :data:`AuthorPredicate`, so a stricter or broader
rule can be swapped in without touching the analysis.

The default rule reads only the recorded author name and email, never commit
prose or code, and is deliberately conservative: a GitHub-style ``[bot]`` suffix,
a GitHub bot noreply address, or an exact name/email from a short reviewed list.
An unlisted automation account counts as a person.
"""

from __future__ import annotations

import re
from collections.abc import Callable

# (name, email) -> True when the author is automation.
AuthorPredicate = Callable[[str, str], bool]

BOT_CLASSIFIER_ID = "codespyglass.bot-author"
BOT_CLASSIFIER_VERSION = "1.0"
BOT_CLASSIFIER_BASIS = (
    "Recorded Git author name/email only: a '[bot]' suffix, a GitHub bot noreply address, "
    "or an exact match against a short reviewed list of automation and AI-agent accounts. "
    "Unlisted automation counts as a person; commit prose and code are not read."
)

_BOT_SUFFIX = re.compile(r"\[bot\]\Z", re.IGNORECASE)
_BOT_NOREPLY = re.compile(r"\[bot\]@users\.noreply\.github\.com\Z", re.IGNORECASE)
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
        "copilot swe agent",
        "devin ai",
        "claude code",
    }
)
_BOT_EMAILS = frozenset(
    {
        "noreply@github.com",
        "actions@github.com",
        "action@github.com",
        "bot@renovateapp.com",
        "support@dependabot.com",
        "copilot@github.com",
        "198982749+copilot@users.noreply.github.com",
        "223556219+copilot@users.noreply.github.com",
        "noreply@anthropic.com",
        "noreply@openai.com",
    }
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
    )


def bot_classifier() -> dict[str, object]:
    """Versioned description of the default rule for result metadata."""
    return {
        "id": BOT_CLASSIFIER_ID,
        "version": BOT_CLASSIFIER_VERSION,
        "basis": BOT_CLASSIFIER_BASIS,
        "listed_names": len(_BOT_NAMES),
        "listed_emails": len(_BOT_EMAILS),
    }
