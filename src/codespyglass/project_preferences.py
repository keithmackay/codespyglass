"""Local reporting choices keyed to a canonical scan root, outside the target."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

ReportLayout = Literal["overall", "subprojects", "both"]
ActivityView = Literal["separate", "aggregate"]
AiDelivery = Literal["auto", "yes", "no"]
MAX_PREFERENCE_BYTES = 64 * 1024
MAX_FOLDER_PATTERNS = 100
MAX_PATTERN_LENGTH = 1000


class ProjectPreferencesError(ValueError):
    """A saved reporting choice could not be safely read or written."""


def _valid_patterns(value: object) -> bool:
    return (
        isinstance(value, (list, tuple))
        and len(value) <= MAX_FOLDER_PATTERNS
        and all(
            isinstance(item, str)
            and item.strip()
            and len(item) <= MAX_PATTERN_LENGTH
            and item.isprintable()
            for item in value
        )
    )


@dataclass(frozen=True)
class ProjectPreferences:
    report_layout: ReportLayout
    activity_view: ActivityView
    # Relative globs the person declared vendored or excluded for this project.
    vendored: tuple[str, ...] = ()
    excludes: tuple[str, ...] = ()
    ai_delivery: AiDelivery = "auto"

    def __post_init__(self) -> None:
        if not isinstance(self.report_layout, str) or self.report_layout not in {
            "overall",
            "subprojects",
            "both",
        }:
            raise ProjectPreferencesError("invalid report layout in project preferences")
        if not isinstance(self.activity_view, str) or self.activity_view not in {
            "separate",
            "aggregate",
        }:
            raise ProjectPreferencesError("invalid activity view in project preferences")
        if self.ai_delivery not in ("auto", "yes", "no"):
            raise ProjectPreferencesError("invalid AI delivery choice in project preferences")


def default_config_dir(
    display_name: str = "CodeSpyglass", folder_name: str = "codespyglass"
) -> Path:
    """Per-user settings folder; the names are parameters so the legacy one can be found."""
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / display_name
    if sys.platform == "win32" and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"]) / display_name
    configured = os.environ.get("XDG_CONFIG_HOME")
    base = Path(configured).expanduser() if configured else Path.home() / ".config"
    if not base.is_absolute():
        base = Path.home() / ".config"
    return base / folder_name


def _config_base() -> Path:
    override = os.environ.get("CODESPYGLASS_CONFIG_DIR")
    if override:
        base = Path(override).expanduser()
        if not base.is_absolute():
            raise ProjectPreferencesError("CODESPYGLASS_CONFIG_DIR must be an absolute directory")
        return base
    return default_config_dir()


def project_preferences_path(root: Path) -> Path:
    """Return the keyed location without creating files or storing the root path."""
    base = _config_base()
    folder = base / "project-preferences"
    canonical_root = root.resolve()
    if base.is_symlink() or folder.is_symlink():
        raise ProjectPreferencesError("project preference directories must not be symbolic links")
    # User configuration must not turn a read-only scan into a target-tree edit.
    try:
        resolved_folder = folder.resolve()
    except (OSError, RuntimeError) as exc:
        raise ProjectPreferencesError("project preference directory could not be resolved") from exc
    if resolved_folder == canonical_root or canonical_root in resolved_folder.parents:
        raise ProjectPreferencesError("project preferences must be stored outside the scan root")
    identity = os.path.normcase(str(canonical_root))
    key = hashlib.sha256(os.fsencode(identity)).hexdigest()
    return folder / f"{key}.json"


def load_project_preferences(root: Path) -> ProjectPreferences | None:
    path = project_preferences_path(root)
    if path.is_symlink():
        raise ProjectPreferencesError("saved project preferences must not be a symbolic link")
    try:
        descriptor = os.open(
            path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ProjectPreferencesError("saved project preferences could not be opened") from exc
    try:
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_PREFERENCE_BYTES:
                raise ProjectPreferencesError(
                    "saved project preferences are not a small regular file"
                )
            content = stream.read(MAX_PREFERENCE_BYTES + 1)
        if len(content) > MAX_PREFERENCE_BYTES:
            raise ProjectPreferencesError("saved project preferences exceed the size limit")
        value = json.loads(content.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ProjectPreferencesError("saved project preferences contain invalid JSON") from exc
    if (
        not isinstance(value, dict)
        or not {"schema_version", "report_layout", "activity_view"} <= set(value)
        or set(value)
        - {
            "schema_version",
            "report_layout",
            "activity_view",
            "vendored",
            "excludes",
            "ai_delivery",
        }
        or value.get("ai_delivery", "auto") not in ("auto", "yes", "no")
        or not _valid_patterns(value.get("vendored", []))
        or not _valid_patterns(value.get("excludes", []))
        or value.get("schema_version") != "1.0"
        or not isinstance(value.get("report_layout"), str)
        or not isinstance(value.get("activity_view"), str)
        or value.get("report_layout") not in {"overall", "subprojects", "both"}
        or value.get("activity_view") not in {"separate", "aggregate"}
    ):
        raise ProjectPreferencesError("saved project preferences have an unsupported format")
    return ProjectPreferences(
        value["report_layout"],
        value["activity_view"],
        tuple(value.get("vendored", ())),
        tuple(value.get("excludes", ())),
        ai_delivery=value.get("ai_delivery", "auto"),
    )


def save_project_preferences(root: Path, preferences: ProjectPreferences) -> Path:
    path = project_preferences_path(root)
    if path.is_symlink():
        raise ProjectPreferencesError("saved project preferences must not be a symbolic link")
    if path.exists() and not stat.S_ISREG(path.stat().st_mode):
        raise ProjectPreferencesError("saved project preferences must be a regular file")
    if not _valid_patterns(preferences.vendored) or not _valid_patterns(preferences.excludes):
        raise ProjectPreferencesError(
            "folder patterns cannot be saved: use at most "
            f"{MAX_FOLDER_PATTERNS} printable patterns of up to {MAX_PATTERN_LENGTH} characters"
        )
    # Folder choices and default ai_delivery are omitted when empty/default so files stay compact and readable by earlier versions.
    document = {
        "schema_version": "1.0",
        **{key: value for key, value in asdict(preferences).items() if value},
    }
    if preferences.ai_delivery == "auto":
        document.pop("ai_delivery", None)
    content = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    if len(content.encode("utf-8")) > MAX_PREFERENCE_BYTES:
        raise ProjectPreferencesError("project preferences exceed the size limit")
    temporary: str | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Check again after creation so an existing linked preference directory
        # cannot silently redirect this write into a different tree.
        if path.parent.is_symlink():
            raise ProjectPreferencesError(
                "project preference directories must not be symbolic links"
            )
        descriptor, temporary = tempfile.mkstemp(prefix=".preferences-", dir=path.parent)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    except OSError as exc:
        raise ProjectPreferencesError("project preferences could not be saved") from exc
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)
    return path
