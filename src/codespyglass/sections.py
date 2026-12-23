"""Public report choices and the local work each choice authorizes."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class ReportSection:
    id: str
    label: str
    description: str
    repository: bool = True
    scan: bool = True


SECTIONS = (
    ReportSection(
        "composition", "Composition", "Size, languages, application layout and code map."
    ),
    ReportSection("quality", "Code quality", "Supported complexity and maintainability evidence."),
    ReportSection("security", "Source security", "Supported static source security patterns."),
    ReportSection(
        "dependencies",
        "Dependencies and advisories",
        "Package inventory and optional online advisory lookup.",
    ),
    ReportSection(
        "licenses", "Licenses", "Project/dependency license evidence and optional online metadata."
    ),
    ReportSection(
        "tests",
        "Testing",
        "Static test and coverage-artifact evidence; project tests are not executed.",
    ),
    ReportSection(
        "documentation", "Documentation", "Documentation artifacts and maintenance evidence."
    ),
    ReportSection(
        "ai-readiness",
        "AI readiness",
        "How easy the code is for AI coding agents: agent guides, file sizes, docs, tests and guard rails.",
    ),
    ReportSection(
        "architecture",
        "Architecture and operations",
        "Application layers, data, observability and static frontend evidence.",
    ),
    ReportSection(
        "repository",
        "Repository activity",
        "Repository hygiene, delivery artifacts and Git activity.",
    ),
    ReportSection(
        "delivery-work",
        "Quarterly delivery work mix",
        "Local Git-based Innovation, KTLO, Maintenance and Unknown commit counts; guided report attachment is in progress.",
        True,
        False,
    ),
    ReportSection(
        "issue-tracker",
        "Issue tracker links and effort",
        "Opt-in Jira, Azure Boards and other tracker evidence; guided historical collection and report attachment are in progress.",
        True,
        False,
    ),
    ReportSection(
        "developers", "Contributors", "Pseudonymous contributor history and code changes."
    ),
    ReportSection(
        "website",
        "Website experience",
        "Selected public-site Lighthouse, accessibility and hosted checks.",
        False,
    ),
    ReportSection(
        "extras",
        "Additional static checks",
        "Matching reviewed tools, selected separately after discovery.",
    ),
    ReportSection(
        "hosted-flow",
        "Hosted pull-request flow",
        "Opt-in: sends repository names and a read credential to GitHub or Azure DevOps for "
        "pull-request and issue timing; no source code.",
        True,
        False,
    ),
    ReportSection(
        "ai-review",
        "AI review",
        "Opt-in: sends file paths, measurements and commit subjects (source excerpts only if you "
        "allow them) to Claude for written interpretation.",
        True,
        False,
    ),
)
# Opt-in online features configured by the guided flow, not report sections of a scan.
ONLINE_FEATURE_SECTIONS = ("hosted-flow", "ai-review")
SECTION_IDS = tuple(section.id for section in SECTIONS)
PROJECT_SECTIONS = tuple(section.id for section in SECTIONS if section.repository)
REPOSITORY_SECTIONS = tuple(
    section.id for section in SECTIONS if section.repository and section.scan
)
DEFAULT_SECTIONS = tuple(section for section in REPOSITORY_SECTIONS if section != "extras") + (
    "delivery-work",
)
SECTION_LABELS = {section.id: section.label for section in SECTIONS}


class SectionSelectionCancelled(Exception):
    """The user cancelled before any target discovery or analysis."""


def normalize_sections(values: Iterable[str] | None) -> tuple[str, ...]:
    if values is None:
        return REPOSITORY_SECTIONS
    if isinstance(values, str):
        raise TypeError("Report sections must be a list of section IDs.")
    chosen = tuple(values)
    if not chosen or any(
        not isinstance(value, str) or value not in SECTION_IDS for value in chosen
    ):
        raise ValueError("Choose at least one known report section.")
    return tuple(value for value in SECTION_IDS if value in chosen)


def includes(sections: Iterable[str] | None, section: str) -> bool:
    return section in normalize_sections(sections)


def needs_repository(sections: Iterable[str]) -> bool:
    return any(section in PROJECT_SECTIONS for section in normalize_sections(sections))


def needs_repository_scan(sections: Iterable[str]) -> bool:
    return any(section in REPOSITORY_SECTIONS for section in normalize_sections(sections))


def choose_sections(
    ask: Callable[[str], str], tell: Callable[[str], None], *, saved: Iterable[str] | None = None
) -> tuple[str, ...]:
    """The first scan question, shared by the installer and agent workflow."""
    default = normalize_sections(saved) if saved is not None else DEFAULT_SECTIONS
    tell("Which pieces should this assessment run and include in the report?")
    tell(
        "  all sections: All sections — select every report element and optional check; "
        "the online hosted-flow and ai-review features must be named."
    )
    for section in SECTIONS:
        tell(f"  {section.id}: {section.label} — {section.description}")
    tell(
        "Choose IDs separated by commas, code, website, or all sections. "
        "Unselected work is not requested."
    )
    while True:
        answer = ask("Report sections [" + ", ".join(default) + "]: ").strip().lower()
        if answer in {"q", "quit", "cancel"}:
            raise SectionSelectionCancelled
        if not answer:
            return default
        if answer in {"all", "all sections", "both"}:
            # Sending data to a hosted service or model provider needs its own explicit choice.
            return tuple(item for item in SECTION_IDS if item not in ONLINE_FEATURE_SECTIONS)
        if answer in {"recommended", "code", "repo"}:
            return DEFAULT_SECTIONS
        if answer == "website":
            return ("website",)
        try:
            return normalize_sections(part.strip() for part in answer.split(","))
        except ValueError:
            tell("Choose one or more section IDs from the list, or q to cancel.")
