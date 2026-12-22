"""Reviewed component readiness without implicit downloads or PATH execution.

Preparation is a separate consented adapter boundary; release acceptance stays open.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import stat
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Literal

from codespyglass import __version__, optional_tools, web_runtime

ReadinessState = Literal[
    "ready", "preparation_required", "unsupported", "needs_user_action", "failed"
]
_STATES = {"ready", "preparation_required", "unsupported", "needs_user_action", "failed"}
_COMMON = ("windows-x86_64", "macos-aarch64", "macos-x86_64", "linux-x86_64")
_NATIVE_PINS = {
    "osv": "2.7.1",
    "gitleaks": "8.30.1",
    "scc": "4.1.0",
    "ruff": "0.17.6",
    "bandit": "1.9.4",
    "hadolint": "2.15.1",
}
_WEB_PINS = {"lighthouse": "13.7.0", "axe-core": "4.14.1", "playwright": "1.65.2"}
_PUBLIC_VERSION = re.compile(r"[0-9][A-Za-z0-9.+_-]{0,95}\Z")
_DIGEST = re.compile(r"[a-f0-9]{64}\Z")
_MAX_EXECUTABLE = 256 * 1024 * 1024


@dataclass(frozen=True)
class ComponentDefinition:
    id: str
    label: str
    pins: tuple[tuple[str, str], ...]
    kind: str
    eligible_platforms: tuple[str, ...]
    dependencies: tuple[str, ...]
    preparation: str
    evidence: str
    release_acceptance: str = "not_established"

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["pins"] = dict(self.pins)
        result["eligible_platforms"] = list(self.eligible_platforms)
        result["dependencies"] = list(self.dependencies)
        return result


@dataclass(frozen=True)
class VettedExecutable:
    """A trusted caller's pinned installed identity, never an uninspected PATH result."""

    id: str
    path: Path
    sha256: str
    version: str
    npm_cli: Path | None = None
    npm_sha256: str | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.id, str)
            or self.id not in {"node", "git", "chromium"}
            or not isinstance(self.path, Path)
            or not self.path.is_absolute()
            or not isinstance(self.sha256, str)
            or not _DIGEST.fullmatch(self.sha256)
            or not isinstance(self.version, str)
            or not _PUBLIC_VERSION.fullmatch(self.version)
        ):
            raise ValueError("Expected a vetted executable identity with explicit pins.")
        if (self.npm_cli is None) != (self.npm_sha256 is None):
            raise ValueError("The vetted npm entrypoint needs both path and digest.")
        if self.npm_cli is not None and (
            self.id != "node"
            or not isinstance(self.npm_cli, Path)
            or not self.npm_cli.is_absolute()
            or not isinstance(self.npm_sha256, str)
            or not _DIGEST.fullmatch(self.npm_sha256)
        ):
            raise ValueError("The vetted npm entrypoint is invalid.")


@dataclass(frozen=True)
class ComponentReadiness:
    id: str
    status: ReadinessState
    reason_code: str
    action_code: str
    pins: tuple[tuple[str, str], ...]
    evidence_level: str
    cached: bool = False
    release_acceptance: str = "not_established"

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["pins"] = dict(self.pins)
        return result


def _native_key(platform_id: str) -> str:
    return platform_id.replace("macos-", "darwin-").replace("aarch64", "arm64")


def _release_key(native_key: str) -> str:
    return native_key.replace("darwin-", "macos-").replace("arm64", "aarch64")


def host_platform() -> str:
    machine = platform.machine().casefold()
    architecture = (
        "aarch64"
        if machine in {"arm64", "aarch64"}
        else "x86_64"
        if machine in {"amd64", "x86_64"}
        else machine
    )
    system = (
        "windows"
        if sys.platform == "win32"
        else "macos"
        if sys.platform == "darwin"
        else "linux"
        if sys.platform.startswith("linux")
        else "unsupported"
    )
    if system == "linux":
        libc = platform.libc_ver()[0].casefold()
        if libc not in {"glibc", "libc"}:
            system = "linux-musl" if "musl" in libc else "linux-unknown"
    return f"{system}-{architecture}"


def component_registry() -> tuple[ComponentDefinition, ...]:
    """Eligibility records reviewed artifacts, never a blanket OS/release promise."""
    registry = [
        ComponentDefinition(
            "core",
            "CodeSpyglass core",
            (("version", __version__), ("managed_python", "3.12.12"), ("uv", "0.13.10")),
            "core",
            _COMMON,
            (),
            "none",
            "running_core_only",
        )
    ]
    metadata = optional_tools._manifest()
    for identifier, version in _NATIVE_PINS.items():
        spec = metadata.get(identifier, {})
        platforms = (
            tuple(sorted(_release_key(key) for key in spec.get("platforms", {})))
            if spec.get("version") == version
            else ()
        )
        if identifier == "bandit":
            platforms = _COMMON  # Hashed wheel recipe on the P24 managed runtime matrix.
        registry.append(
            ComponentDefinition(
                identifier,
                optional_tools._METADATA[identifier][0],
                (("version", version),),
                "native",
                platforms,
                ("core",),
                "existing_native_api",
                "reviewed_native_asset_or_wheel_lock",
            )
        )
    from codespyglass import sonarqube

    sonar_pins = sonarqube.pins()
    registry.append(
        ComponentDefinition(
            "sonarqube",
            sonarqube.LABEL,
            (
                ("version", str(sonar_pins["server"]["version"]) if sonar_pins else "unpinned"),
                (
                    "scanner_version",
                    str(sonar_pins["scanner"]["version"]) if sonar_pins else "unpinned",
                ),
            ),
            "native",
            _COMMON if sonar_pins else (),
            ("core",),
            "existing_native_api",
            "sonarsource_published_sha256",
        )
    )
    registry.extend(
        [
            ComponentDefinition(
                "node",
                "Node.js and npm",
                (("minimum_version", "22.19.0"),),
                "runtime",
                _COMMON,
                (),
                "not_implemented",
                "vetted_installed_runtime_only",
            ),
            ComponentDefinition(
                "website-tools",
                "Lighthouse, axe and Playwright",
                tuple(_WEB_PINS.items()),
                "website",
                _COMMON,
                ("node",),
                "existing_web_api",
                "p31_locked_package_cache",
            ),
            ComponentDefinition(
                "chromium",
                "Playwright Chromium",
                (("revision", "1255"),),
                "browser",
                _COMMON,
                ("node", "website-tools"),
                "existing_web_api",
                "p31_browser_preparation_only",
            ),
            ComponentDefinition(
                "git",
                "Git history runtime",
                (),
                "history",
                _COMMON,
                (),
                "not_implemented",
                "vetted_installed_git_only",
            ),
        ]
    )
    return tuple(registry)


def _selected(component_ids: Sequence[str] | None) -> tuple[str, ...]:
    known = {item.id for item in component_registry()}
    if component_ids is None:
        return tuple(item.id for item in component_registry())
    if isinstance(component_ids, (str, bytes)) or any(
        not isinstance(item, str) or item not in known for item in component_ids
    ):
        raise ValueError("Choose reviewed component IDs only.")
    return tuple(dict.fromkeys(component_ids))


def _result(
    spec: ComponentDefinition,
    status: ReadinessState,
    reason: str,
    action: str = "none",
    *,
    cached: bool = False,
    evidence: str | None = None,
) -> ComponentReadiness:
    return ComponentReadiness(
        spec.id, status, reason, action, spec.pins, evidence or spec.evidence, cached
    )


def _vetted_file(path: Path, expected: str, target_root: Path | None) -> bool:
    try:
        if (
            not path.is_absolute()
            or path.resolve() != path
            or any(
                item.is_symlink() or getattr(item, "is_junction", lambda: False)()
                for item in (path, *path.parents)
            )
        ):
            return False
        if target_root is not None and path.is_relative_to(target_root.resolve()):
            return False
        metadata = path.stat()
        if not stat.S_ISREG(metadata.st_mode) or not 1 <= metadata.st_size <= _MAX_EXECUTABLE:
            return False
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        return digest.hexdigest() == expected
    except (OSError, RuntimeError):
        return False


def _vetted_ready(
    spec: ComponentDefinition, pin: VettedExecutable | None, target_root: Path | None
) -> ComponentReadiness:
    if pin is None:
        return _result(
            spec, "needs_user_action", "vetted_executable_required", "provide_vetted_runtime"
        )
    if not _vetted_file(pin.path, pin.sha256, target_root):
        return _result(
            spec, "needs_user_action", "vetted_executable_mismatch", "verify_runtime_identity"
        )
    if spec.id == "node":
        parsed = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", pin.version)
        if parsed is None or tuple(map(int, parsed.groups())) < (22, 19, 0):
            return _result(
                spec, "needs_user_action", "node_version_unsupported", "provide_vetted_runtime"
            )
    if spec.id == "chromium" and (
        pin.version != "1255"
        or not pin.path.is_relative_to(web_runtime.runtime_directory().resolve() / "browsers")
    ):
        return _result(spec, "needs_user_action", "browser_identity_unverified", "prepare_browser")
    return _result(
        spec,
        "ready",
        "vetted_identity_matches",
        cached=True,
        evidence="operator_vetted_executable_hash",
    )


def _web_directory(target_root: Path | None) -> Path:
    directory = web_runtime.runtime_directory()
    if any(
        item.is_symlink() or getattr(item, "is_junction", lambda: False)()
        for item in (directory, *directory.parents)
    ):
        raise ValueError("Website component storage must not follow links.")
    if target_root is not None and directory.resolve().is_relative_to(target_root.resolve()):
        raise ValueError("Website component storage must be outside the target.")
    return directory


def _web_cache(target_root: Path | None) -> bool:
    try:
        directory = _web_directory(target_root)
        if not directory.is_dir():
            return False
        for name in web_runtime.ASSET_FILES:
            path = directory / name
            if (
                path.is_symlink()
                or path.stat().st_size > 2 * 1024 * 1024
                or path.read_bytes() != (web_runtime.ASSETS / name).read_bytes()
            ):
                return False
        marker = directory / "ready.json"
        if marker.is_symlink():
            return False
        with marker.open("rb") as stream:
            value = json.loads(stream.read(65537))
        expected = {
            "schema_version": "1.0",
            "lighthouse": "13.7.0",
            "axe": "4.14.1",
            "playwright": "1.65.2",
            "chromium_revision": "1255",
        }
        if value != expected:
            return False
        for package, version in _WEB_PINS.items():
            path = directory / "node_modules" / package / "package.json"
            if path.is_symlink() or not path.resolve().is_relative_to(directory.resolve()):
                return False
            with path.open("rb") as stream:
                metadata = json.loads(stream.read(65537))
            if not isinstance(metadata, dict) or metadata.get("version") != version:
                return False
        return True
    except (OSError, ValueError, TypeError, RecursionError):
        return False


def preflight_components(
    component_ids: Sequence[str] | None = None,
    *,
    vetted_executables: Sequence[VettedExecutable] = (),
    cache_dir: Path | None = None,
    target_root: Path | None = None,
    platform_id: str | None = None,
) -> list[ComponentReadiness]:
    """Read pins/cache bytes only. No target discovery, process execution or preparation."""
    selected = _selected(component_ids)
    pins = {item.id: item for item in vetted_executables}
    if len(pins) != len(vetted_executables):
        raise ValueError("Vetted executable identities must be unique.")
    system = platform_id or host_platform()
    registry = {item.id: item for item in component_registry()}
    results = []
    for identifier in selected:
        spec = registry[identifier]
        if system not in spec.eligible_platforms:
            results.append(_result(spec, "unsupported", "platform_not_reviewed", "omit_component"))
            continue
        try:
            if identifier == "core":
                result = _result(
                    spec, "ready", "running_core_available", evidence="current_process_only"
                )
            elif identifier in _NATIVE_PINS:
                cache = optional_tools._cache_root(cache_dir, target_root)
                installation = optional_tools._spec(identifier)
                if installation is None or installation.get("version") != _NATIVE_PINS[identifier]:
                    result = _result(
                        spec, "unsupported", "reviewed_pin_unavailable", "review_component_pin"
                    )
                elif optional_tools._prepared_executable(cache, identifier) is not None:
                    result = _result(
                        spec,
                        "ready",
                        "verified_native_cache",
                        cached=True,
                        evidence="existing_native_integrity_check",
                    )
                else:
                    result = _result(
                        spec,
                        "preparation_required",
                        "native_cache_missing",
                        "prepare_selected_component",
                    )
            elif identifier == "sonarqube":
                from codespyglass import sonarqube

                cache = optional_tools._cache_root(cache_dir, target_root)
                result = (
                    _result(
                        spec,
                        "ready",
                        "verified_native_cache",
                        cached=True,
                        evidence="existing_native_integrity_check",
                    )
                    if sonarqube.verified_installation(cache) is not None
                    else _result(
                        spec,
                        "preparation_required",
                        "native_cache_missing",
                        "prepare_selected_component",
                    )
                )
            elif identifier in {"node", "git"}:
                result = _vetted_ready(spec, pins.get(identifier), target_root)
            elif identifier == "chromium" and identifier in pins:
                result = _vetted_ready(spec, pins[identifier], target_root)
            elif identifier == "website-tools" and _web_cache(target_root):
                result = _result(
                    spec,
                    "ready",
                    "locked_web_cache_present",
                    cached=True,
                    evidence="p31_cache_metadata_only",
                )
            elif identifier == "chromium" and _web_cache(target_root):
                result = _result(
                    spec, "needs_user_action", "browser_identity_unverified", "prepare_browser"
                )
            else:
                result = _result(
                    spec, "preparation_required", "web_cache_missing", "prepare_selected_component"
                )
        except Exception:  # noqa: BLE001 - optional probes expose only static diagnostics
            result = _result(spec, "failed", "component_probe_failed", "review_component_storage")
        results.append(result)
    return results


def _web_preparation_allowed(node: VettedExecutable | None, target_root: Path | None) -> bool:
    if node is None or node.npm_cli is None or node.npm_sha256 is None:
        return False
    if not _vetted_file(node.path, node.sha256, target_root) or not _vetted_file(
        node.npm_cli, node.npm_sha256, target_root
    ):
        return False
    # Existing APIs still select from PATH: refuse to call them unless it resolves
    # to the explicit vetted pair. Never mutate process-global PATH to make it fit.
    node_path, npm_path = shutil.which("node"), shutil.which("npm")
    if node_path is None or npm_path is None or Path(node_path).resolve() != node.path:
        return False
    npm = Path(npm_path).resolve()
    if npm.suffix.lower() in {".cmd", ".exe"}:
        npm = node.path.parent / "node_modules" / "npm" / "bin" / "npm-cli.js"
    return npm == node.npm_cli


def prepare_components(
    component_ids: Sequence[str],
    *,
    consent: bool,
    vetted_executables: Sequence[VettedExecutable] = (),
    cache_dir: Path | None = None,
    target_root: Path | None = None,
    uv_executable: Path | None = None,
) -> list[ComponentReadiness]:
    """Explicit per-user preparation over existing reviewed APIs, never target installs."""
    selected = _selected(component_ids)
    registry = {item.id: item for item in component_registry()}
    records = {
        item.id: item
        for item in preflight_components(
            selected,
            vetted_executables=vetted_executables,
            cache_dir=cache_dir,
            target_root=target_root,
        )
    }
    pending = [
        identifier
        for identifier in selected
        if records[identifier].status not in {"ready", "unsupported", "failed"}
    ]
    if consent is not True:
        return [
            replace(
                records[identifier],
                status="needs_user_action",
                reason_code="preparation_not_authorized",
                action_code="confirm_preparation",
            )
            if identifier in pending
            else records[identifier]
            for identifier in selected
        ]
    if os.environ.get("CODESPYGLASS_OFFLINE") == "1":
        return [
            replace(
                records[identifier],
                status="needs_user_action",
                reason_code="offline_component_missing",
                action_code="prepare_online_once",
            )
            if identifier in pending
            else records[identifier]
            for identifier in selected
        ]
    native = [
        identifier
        for identifier in pending
        if identifier in _NATIVE_PINS or identifier == "sonarqube"
    ]
    if native:
        try:
            outcomes = optional_tools.prepare_tools(
                native, cache_dir=cache_dir, target_root=target_root, uv_executable=uv_executable
            )
            by_id = {row.get("id"): row for row in outcomes if isinstance(row, dict)}
            checked = {
                item.id: item
                for item in preflight_components(
                    native, cache_dir=cache_dir, target_root=target_root
                )
            }
            for identifier in native:
                if (
                    by_id.get(identifier, {}).get("status") in {"ready", "prepared", "completed"}
                    and checked[identifier].status == "ready"
                ):
                    records[identifier] = checked[identifier]
                else:
                    records[identifier] = _result(
                        registry[identifier],
                        "failed",
                        "preparation_failed",
                        "retry_component_preparation",
                    )
        except Exception:  # noqa: BLE001 - preserve independent components on provider failure
            for identifier in native:
                records[identifier] = _result(
                    registry[identifier],
                    "failed",
                    "preparation_failed",
                    "retry_component_preparation",
                )
    website = [identifier for identifier in pending if identifier in {"website-tools", "chromium"}]
    if website:
        pins = {item.id: item for item in vetted_executables}
        node = pins.get("node")
        node_result = preflight_components(
            ["node"], vetted_executables=vetted_executables, target_root=target_root
        )[0]
        if node_result.status != "ready" or not _web_preparation_allowed(node, target_root):
            for identifier in website:
                records[identifier] = _result(
                    registry[identifier],
                    "needs_user_action",
                    "vetted_node_npm_selection_required",
                    "select_vetted_node_npm",
                )
        else:
            try:
                _web_directory(target_root)
                outcome = web_runtime.prepare_runtime()
                ready = outcome.get("prepared") is True and _web_cache(target_root)
                for identifier in website:
                    records[identifier] = _result(
                        registry[identifier],
                        "ready" if ready else "failed",
                        "reviewed_web_api_prepared" if ready else "website_preparation_failed",
                        "none" if ready else "retry_component_preparation",
                        cached=ready,
                        evidence="existing_reviewed_web_preparation_api",
                    )
            except Exception:  # noqa: BLE001 - provider details never enter readiness records
                for identifier in website:
                    records[identifier] = _result(
                        registry[identifier],
                        "failed",
                        "website_preparation_failed",
                        "retry_component_preparation",
                    )
    return [records[identifier] for identifier in selected]
