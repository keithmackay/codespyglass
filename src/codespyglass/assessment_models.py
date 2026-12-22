"""Versioned guided-assessment contracts; serialization never guesses permissions."""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from codespyglass.run_contact import RunContact, parse_run_contact, run_contact_to_dict
from codespyglass.sections import needs_repository, normalize_sections
from codespyglass.web_targets import normalize_public_url

VERSION = "1.0"
NATIVE_TOOL_IDS = ("scc", "gitleaks", "ruff", "bandit", "hadolint", "osv")
# Tools a profile may select: the native set plus the opt-in SonarQube server run.
PROFILE_TOOL_IDS = (*NATIVE_TOOL_IDS, "sonarqube")
WEB_TOOL_IDS = ("lighthouse", "axe", "pagespeed")
STAGE_STATES = (
    "pending",
    "running",
    "succeeded",
    "partial",
    "blocked",
    "failed",
    "skipped",
    "cancelled",
)
ERROR_CODES = (
    "invalid_input",
    "component_unavailable",
    "preparation_failed",
    "interrupted",
    "input_changed",
    "credentials_required",
    "quota_unavailable",
    "network_unavailable",
    "tls_invalid",
    "timeout",
    "resource_limit",
    "stage_failed",
    "report_failed",
    "cancelled",
)
_ID = re.compile(r"[a-z][a-z0-9_-]{0,79}\Z")


def now_utc() -> str:
    return datetime.now(UTC).isoformat()


def validate_time(value: object) -> str:
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("Expected an aware assessment timestamp.")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise ValueError("Expected an aware assessment timestamp.") from None
    if parsed.utcoffset() is None:
        raise ValueError("Expected an aware assessment timestamp.")
    return parsed.astimezone(UTC).isoformat()


def object_fields(
    value: object, required: set[str], optional: set[str] | None = None
) -> dict[str, Any]:
    if (
        not isinstance(value, dict)
        or not required <= value.keys()
        or value.keys() - required - (optional or set())
    ):
        raise ValueError("Assessment data has missing or unsupported fields.")
    return value


def string_tuple(
    value: object, *, allowed: tuple[str, ...] | None = None, limit: int = 100
) -> tuple[str, ...]:
    if (
        not isinstance(value, (list, tuple))
        or len(value) > limit
        or any(
            not isinstance(item, str) or not item or len(item) > 1000 or not item.isprintable()
            for item in value
        )
    ):
        raise ValueError("Assessment data contains an invalid string list.")
    if (
        len(set(value)) != len(value)
        or allowed is not None
        and any(item not in allowed for item in value)
    ):
        raise ValueError("Assessment data contains invalid or duplicate choices.")
    return tuple(value)


def _json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate assessment field.")
        result[key] = value
    return result


def parse_document(raw: bytes, *, limit: int = 1024 * 1024) -> dict[str, Any]:
    if len(raw) > limit:
        raise ValueError("Assessment document exceeds its size limit.")
    try:
        value = json.loads(
            raw,
            object_pairs_hook=_json_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
        )
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("Assessment document is not valid bounded JSON.") from None
    if not isinstance(value, dict):
        raise TypeError("Assessment document must be an object.")
    return value


@dataclass(frozen=True)
class WebsiteTarget:
    id: str
    url: str
    devices: tuple[str, ...] = ("mobile", "desktop")
    tools: tuple[str, ...] = ("lighthouse", "axe")
    application_paths: tuple[str, ...] = (".",)

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not _ID.fullmatch(self.id):
            raise ValueError("Invalid website target identifier.")
        object.__setattr__(self, "url", normalize_public_url(self.url))
        for name, allowed in (("devices", ("mobile", "desktop")), ("tools", WEB_TOOL_IDS)):
            choices = string_tuple(getattr(self, name), allowed=allowed)
            if not choices:
                raise ValueError("Choose a website device and check.")
            object.__setattr__(self, name, choices)
        paths = string_tuple(self.application_paths)
        if not paths or any(
            path.startswith(("/", "\\"))
            or ".." in path.replace("\\", "/").split("/")
            or ":" in path
            for path in paths
        ):
            raise ValueError("Website application associations must be relative paths.")
        object.__setattr__(self, "application_paths", paths)

    @classmethod
    def from_dict(cls, value: object) -> WebsiteTarget:
        row = object_fields(value, {"id", "url", "devices", "tools", "application_paths"})
        return cls(
            row["id"],
            row["url"],
            string_tuple(row["devices"]),
            string_tuple(row["tools"]),
            string_tuple(row["application_paths"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "url": self.url,
            "devices": list(self.devices),
            "tools": list(self.tools),
            "application_paths": list(self.application_paths),
        }


@dataclass(frozen=True)
class ProjectAssessmentProfile:
    sections: tuple[str, ...]
    selected_tools: tuple[str, ...] = ()
    declined_tools: tuple[str, ...] = ()
    websites: tuple[WebsiteTarget, ...] = ()
    online_metadata: bool = False
    report_layout: str = "overall"
    activity_view: str = "aggregate"
    schema_version: str = VERSION
    # Remembered AI-review choices; never a credential.
    ai_provider: str | None = None
    ai_excerpts: bool = False

    def __post_init__(self) -> None:
        if self.schema_version != VERSION or type(self.online_metadata) is not bool:
            raise ValueError("Unsupported assessment profile version or permission.")
        if self.ai_provider not in {None, "claude-cli", "anthropic-api"} or (
            type(self.ai_excerpts) is not bool
        ):
            raise ValueError("Invalid remembered AI review choice.")
        if not isinstance(self.sections, tuple):
            raise TypeError("Assessment sections require an explicit immutable selection.")
        object.__setattr__(self, "sections", normalize_sections(self.sections))
        object.__setattr__(
            self, "selected_tools", string_tuple(self.selected_tools, allowed=PROFILE_TOOL_IDS)
        )
        object.__setattr__(
            self, "declined_tools", string_tuple(self.declined_tools, allowed=PROFILE_TOOL_IDS)
        )
        if set(self.selected_tools) & set(self.declined_tools):
            raise ValueError("A check cannot be selected and declined.")
        if self.report_layout not in {
            "overall",
            "subprojects",
            "both",
        } or self.activity_view not in {"aggregate", "separate"}:
            raise ValueError("Invalid assessment reporting choice.")
        if (
            not isinstance(self.websites, tuple)
            or len(self.websites) > 20
            or any(not isinstance(site, WebsiteTarget) for site in self.websites)
        ):
            raise TypeError("Invalid assessment website list.")
        if len({site.id for site in self.websites}) != len(self.websites):
            raise ValueError("Duplicate assessment website identifiers.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": VERSION,
            "sections": list(self.sections),
            "selected_tools": list(self.selected_tools),
            "declined_tools": list(self.declined_tools),
            "websites": [site.to_dict() for site in self.websites],
            "online_metadata": self.online_metadata,
            "report_layout": self.report_layout,
            "activity_view": self.activity_view,
            **(
                {"ai_provider": self.ai_provider, "ai_excerpts": self.ai_excerpts}
                if self.ai_provider is not None
                else {}
            ),
        }

    @classmethod
    def from_dict(cls, value: object) -> ProjectAssessmentProfile:
        row = object_fields(
            value,
            {
                "schema_version",
                "sections",
                "selected_tools",
                "declined_tools",
                "websites",
                "online_metadata",
                "report_layout",
                "activity_view",
            },
            {"ai_provider", "ai_excerpts"},
        )
        if not isinstance(row["websites"], list):
            raise TypeError("Invalid assessment website list.")
        return cls(
            string_tuple(row["sections"]),
            string_tuple(row["selected_tools"]),
            string_tuple(row["declined_tools"]),
            tuple(WebsiteTarget.from_dict(site) for site in row["websites"]),
            row["online_metadata"],
            row["report_layout"],
            row["activity_view"],
            row["schema_version"],
            row.get("ai_provider"),
            row.get("ai_excerpts", False),
        )


@dataclass(frozen=True)
class AssessmentPlan:
    root: Path | None
    output: Path
    profile: ProjectAssessmentProfile
    contact: RunContact | None = field(default=None, repr=False)
    allow_downloads: bool = False
    include_hidden: bool = False
    excludes: tuple[str, ...] = ()
    sql_dialect: str | None = None
    run_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = field(default_factory=now_utc)
    schema_version: str = VERSION

    def __post_init__(self) -> None:
        if self.schema_version != VERSION or not isinstance(self.profile, ProjectAssessmentProfile):
            raise ValueError("Unsupported assessment plan.")
        try:
            if str(uuid.UUID(self.run_id)) != self.run_id:
                raise ValueError
        except (ValueError, TypeError, AttributeError):
            raise ValueError("Invalid assessment run identifier.") from None
        object.__setattr__(self, "created_at", validate_time(self.created_at))
        if type(self.allow_downloads) is not bool or type(self.include_hidden) is not bool:
            raise ValueError("Assessment permissions must be explicit booleans.")
        if (
            not isinstance(self.output, Path)
            or not self.output.is_absolute()
            or ".." in self.output.parts
        ):
            raise ValueError("Assessment output must be an absolute path.")
        if self.root is not None and (
            not isinstance(self.root, Path)
            or not self.root.is_absolute()
            or ".." in self.root.parts
        ):
            raise ValueError("Assessment root must be an absolute path.")
        if needs_repository(self.profile.sections) and self.root is None:
            raise ValueError("A project folder is required for the selected report sections.")
        if self.root is not None and self.output.resolve().is_relative_to(self.root.resolve()):
            raise ValueError("Assessment output must be outside the project folder.")
        if self.contact is not None and not isinstance(self.contact, RunContact):
            raise ValueError("Assessment contact must be validated.")
        object.__setattr__(self, "excludes", string_tuple(self.excludes))
        if self.sql_dialect is not None and (
            not isinstance(self.sql_dialect, str) or not _ID.fullmatch(self.sql_dialect)
        ):
            raise ValueError("Invalid SQL dialect choice.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": VERSION,
            "run_id": self.run_id,
            "created_at": self.created_at,
            "root": str(self.root) if self.root else None,
            "output": str(self.output),
            "profile": self.profile.to_dict(),
            "run_contact": run_contact_to_dict(self.contact),
            "allow_downloads": self.allow_downloads,
            "include_hidden": self.include_hidden,
            "excludes": list(self.excludes),
            "sql_dialect": self.sql_dialect,
        }

    @classmethod
    def from_dict(cls, value: object) -> AssessmentPlan:
        row = object_fields(
            value,
            {
                "schema_version",
                "run_id",
                "created_at",
                "root",
                "output",
                "profile",
                "run_contact",
                "allow_downloads",
                "include_hidden",
                "excludes",
                "sql_dialect",
            },
        )
        if (
            row["root"] is not None
            and not isinstance(row["root"], str)
            or not isinstance(row["output"], str)
        ):
            raise ValueError("Invalid assessment path.")
        contact = row["run_contact"]
        if contact is not None:
            contact_fields = object_fields(contact, {"name", "email"}, {"phone"})
            if contact_fields.get("phone") is not None and not isinstance(
                contact_fields["phone"], str
            ):
                raise ValueError("Invalid assessment contact details.")
        return cls(
            Path(row["root"]) if row["root"] is not None else None,
            Path(row["output"]),
            ProjectAssessmentProfile.from_dict(row["profile"]),
            parse_run_contact(contact),
            row["allow_downloads"],
            row["include_hidden"],
            string_tuple(row["excludes"]),
            row["sql_dialect"],
            row["run_id"],
            row["created_at"],
            row["schema_version"],
        )


@dataclass(frozen=True)
class StageResult:
    id: str
    state: str
    started_at: str
    finished_at: str
    attempt: int = 1
    error_code: str | None = None
    artifact: str | None = None
    artifact_sha256: str | None = None
    input_sha256: str | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.id, str)
            or not _ID.fullmatch(self.id)
            or self.state not in STAGE_STATES
        ):
            raise ValueError("Invalid assessment stage or state.")
        object.__setattr__(self, "started_at", validate_time(self.started_at))
        object.__setattr__(self, "finished_at", validate_time(self.finished_at))
        if datetime.fromisoformat(self.finished_at) < datetime.fromisoformat(self.started_at):
            raise ValueError("Assessment stage finishes before it starts.")
        if type(self.attempt) is not int or not 1 <= self.attempt <= 100:
            raise ValueError("Invalid assessment attempt count.")
        if self.error_code is not None and self.error_code not in ERROR_CODES:
            raise ValueError("Unsupported assessment error code.")
        if self.artifact is not None and (
            not isinstance(self.artifact, str)
            or not self.artifact
            or len(self.artifact) > 1000
            or not self.artifact.isprintable()
            or self.artifact.startswith(("/", "\\"))
            or ".." in self.artifact.replace("\\", "/").split("/")
            or ":" in self.artifact
        ):
            raise ValueError("Assessment artifacts require safe relative paths.")
        for digest in (self.artifact_sha256, self.input_sha256):
            if digest is not None and (
                not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
            ):
                raise ValueError("Invalid assessment digest.")
        if self.state in {"succeeded", "partial"} and (
            self.artifact is None or self.artifact_sha256 is None
        ):
            raise ValueError("Completed assessment stages require verified output artifacts.")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: object) -> StageResult:
        row = object_fields(
            value,
            {
                "id",
                "state",
                "started_at",
                "finished_at",
                "attempt",
                "error_code",
                "artifact",
                "artifact_sha256",
                "input_sha256",
            },
        )
        return cls(**row)
