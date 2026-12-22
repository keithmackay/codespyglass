"""Deterministic development payloads and bounded verified archive extraction.

Development builds do not sign, publish, install dependencies or claim platform support.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import shutil
import stat
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from codespyglass.release import ReleaseError, ReleaseManifest, canonical_manifest_bytes

MAX_PAYLOAD_BYTES = 64 * 1024 * 1024
MAX_PAYLOAD_FILES = 4096
# The agent guide and every document it links to, so an agent working from an unzipped release
# has no dead links for anything it needs. tests/unit/test_agent_guide.py keeps this in step
# with the guide's relative links.
RELEASE_GUIDE_FILES = (
    "AGENT_GUIDE.md",
    "AGENTS.md",
    "CLAUDE.md",
    "docs/AGENT_ASSISTANTS.md",
    "docs/AGENT_BUNDLE.md",
    "docs/AGENT_INSTRUCTIONS.md",
    "docs/AI_ATTRIBUTION.md",
    "docs/CLI.md",
    "docs/DEPENDENCIES.md",
    "docs/DEVELOPER_ACTIVITY.md",
    "docs/DEVELOPER_IDENTITIES.md",
    "docs/EXECUTIVE_BRIEF.md",
    "docs/GETTING_STARTED.md",
    "docs/GRADING_CRITERIA.md",
    "docs/NATIVE_TOOLS.md",
    "docs/NESTED_PROJECTS.md",
    "docs/OSV_SCANNER.md",
    "docs/OUTPUT_SCHEMA.md",
    "docs/PRIVACY.md",
    "docs/WEBSITE_ASSESSMENT.md",
)
_ROOT_FILES = (
    "pyproject.toml",
    "uv.lock",
    "README.md",
    "CodeSpyglass.cmd",
    "CodeSpyglass.command",
    "codespyglass.sh",
    *RELEASE_GUIDE_FILES,
)
_REQUIRED = (
    *_ROOT_FILES,
    "install/bootstrap.sh",
    "install/bootstrap.ps1",
    "install/uv-pins.tsv",
    "src/codespyglass/__init__.py",
)
_CANDIDATES = ("windows-x86_64", "macos-aarch64", "macos-x86_64", "linux-x86_64")


def _safe_name(value: str) -> str:
    if len(value) > 240 or not value or value.startswith("/"):
        raise ReleaseError("Release archive contains an unsafe path.")
    parts = value.split("/")
    if any(part in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9_.-]+", part) for part in parts):
        raise ReleaseError("Release archive contains an unsafe path.")
    reserved = {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
    if any(part.endswith(".") or part.split(".")[0].upper() in reserved for part in parts):
        raise ReleaseError("Release archive contains a platform-reserved path.")
    return value


def _snapshot(source: Path) -> dict[str, bytes]:
    files = list(_ROOT_FILES)
    for optional in ("LICENSE", "LICENSE.txt", "NOTICE", "NOTICE.txt"):
        if (source / optional).exists():
            files.append(optional)
    for name in ("src/codespyglass", "install"):
        directory = source / name
        if directory.is_symlink() or not directory.is_dir():
            raise ReleaseError("Release source directories are unavailable or unsafe.")
        for current, directories, filenames in os.walk(directory, followlinks=False):
            if any((Path(current) / item).is_symlink() for item in directories):
                raise ReleaseError("Release source must not contain symbolic links.")
            directories[:] = sorted(
                item
                for item in directories
                if item not in {"__pycache__", "node_modules"} and not item.startswith(".")
            )
            files.extend(
                (Path(current) / item).relative_to(source).as_posix()
                for item in sorted(filenames)
                if not item.endswith((".pyc", ".pyo")) and not item.startswith(".")
            )
    if not set(_REQUIRED).issubset(files) or len(files) > MAX_PAYLOAD_FILES:
        raise ReleaseError("Release source is incomplete or exceeds its file budget.")
    snapshot: dict[str, bytes] = {}
    total = 0
    for name in sorted(set(files)):
        _safe_name(name)
        path = source / name
        if path.is_symlink() or not path.is_file():
            raise ReleaseError("Release source must contain regular files only.")
        before = path.stat()
        with path.open("rb") as stream:
            data = stream.read(MAX_PAYLOAD_BYTES + 1)
        after = path.stat()
        if (before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise ReleaseError("Release source changed during capture.")
        total += len(data)
        if total > MAX_PAYLOAD_BYTES:
            raise ReleaseError("Release source exceeds its byte budget.")
        snapshot[name] = data
    return snapshot


def build_development_bundle(
    source: Path,
    destination: Path,
    *,
    release_id: str,
    source_revision: str,
    created_at: datetime | None = None,
    sequence: int = 1,
) -> dict[str, Any]:
    """Build a local unpublished payload; no signing or production-channel override exists."""
    source = source.resolve(strict=True)
    destination = destination.absolute()
    if (
        destination.exists()
        or destination.is_symlink()
        or destination.resolve().is_relative_to(source)
    ):
        raise ReleaseError("Release output must be a new directory outside the source tree.")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,95}", release_id):
        raise ReleaseError("Release identifier is invalid.")
    snapshot = _snapshot(source)
    stamp = created_at or datetime.now(UTC).replace(microsecond=0)
    if stamp.tzinfo is None or stamp.utcoffset() != timedelta(0):
        raise ReleaseError("Release creation needs a UTC clock.")
    tree_digest = hashlib.sha256()
    for name, data in snapshot.items():
        tree_digest.update(
            name.encode("ascii") + b"\x00" + str(len(data)).encode("ascii") + b"\x00" + data
        )
    archive_name = f"codespyglass-{release_id}-source.zip"
    destination.mkdir(mode=0o700, parents=False)
    try:
        archive_path = destination / archive_name
        with zipfile.ZipFile(
            archive_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
        ) as archive:
            for name, data in snapshot.items():
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (
                    stat.S_IFREG | (0o755 if name.endswith((".sh", ".command")) else 0o644)
                ) << 16
                archive.writestr(info, data)
        archive_bytes = archive_path.read_bytes()
        digest = hashlib.sha256(archive_bytes).hexdigest()
        manifest = ReleaseManifest.from_dict(
            {
                "schema_version": "1.0",
                "release_id": release_id,
                "channel": "development",
                "sequence": sequence,
                "created_at": stamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "expires_at": (stamp + timedelta(days=31)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source_revision": source_revision,
                "source_tree_sha256": tree_digest.hexdigest(),
                "platforms": [
                    {
                        "id": platform,
                        "status": "candidate",
                        "profiles": ["core", "static", "website"],
                    }
                    for platform in _CANDIDATES
                ],
                "components": [
                    {
                        "schema_version": "1.0",
                        "id": "core",
                        "version": release_id,
                        "platform": "any",
                        "kind": "application",
                        "archive_format": "zip",
                        "download_url": f"https://github.com/keithmackay/codespyglass/releases/download/{release_id}/{archive_name}",
                        "sha256": digest,
                        "size_bytes": len(archive_bytes),
                        "entrypoint": "codespyglass.sh",
                        "license": "MIT",
                        "dependencies": [],
                        "network_mode": "prepare_only",
                        "readiness_probe": "codespyglass_version",
                    }
                ],
            }
        )
        manifest_bytes = canonical_manifest_bytes(manifest)
        manifest_path = destination / "release-manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        manifest_digest = hashlib.sha256(manifest_bytes).hexdigest()
        inventory = {
            "schema_version": "1.0",
            "development_only": True,
            "published": False,
            "release_id": release_id,
            "source_files": len(snapshot),
            "source_bytes": sum(map(len, snapshot.values())),
            "archive_bytes": len(archive_bytes),
            "locked_runtime_download_bytes": None,
            "locked_runtime_cache_bytes": None,
            "runtime_footprint_status": "not_measured",
            "archive_sha256": digest,
            "manifest_sha256": manifest_digest,
        }
        (destination / "build-inventory.json").write_text(
            json.dumps(inventory, indent=2) + "\n", encoding="utf-8"
        )
        return {**inventory, "archive": str(archive_path), "manifest": str(manifest_path)}
    except BaseException:
        shutil.rmtree(destination)
        raise


def extract_verified_zip(
    archive_path: Path, destination: Path, *, expected_sha256: str, expected_size: int
) -> list[str]:
    """Extract only an exact authenticated artifact into a new owned staging directory."""
    if (
        destination.exists()
        or destination.is_symlink()
        or archive_path.is_symlink()
        or type(expected_size) is not int
        or not 1 <= expected_size <= MAX_PAYLOAD_BYTES
        or not re.fullmatch(r"[a-f0-9]{64}", expected_sha256)
    ):
        raise ReleaseError("Release artifact or staging location is invalid.")
    created = False
    try:
        with archive_path.open("rb") as stream:
            raw = stream.read(MAX_PAYLOAD_BYTES + 1)
        if len(raw) != expected_size or not hmac.compare_digest(
            hashlib.sha256(raw).hexdigest(), expected_sha256
        ):
            raise ReleaseError("Release artifact digest or size verification failed.")
        destination.mkdir(mode=0o700)
        created = True
        seen: set[str] = set()
        total = 0
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_PAYLOAD_FILES:
                raise ReleaseError("Release archive exceeds its entry budget.")
            for info in entries:
                # On Windows, zipfile turns "\\" in stored names into "/";
                # validate the name as stored so both platforms reject it.
                if info.orig_filename != info.filename:
                    raise ReleaseError("Release archive contains an unsafe path.")
                name = _safe_name(info.filename.removesuffix("/"))
                if name.casefold() in seen:
                    raise ReleaseError("Release archive paths collide.")
                seen.add(name.casefold())
                mode = info.external_attr >> 16
                kind = stat.S_IFMT(mode)
                if kind not in ({0, stat.S_IFDIR} if info.is_dir() else {0, stat.S_IFREG}):
                    raise ReleaseError("Release archive contains a nonregular entry.")
                total += info.file_size
                if total > MAX_PAYLOAD_BYTES or info.flag_bits & 1:
                    raise ReleaseError("Release archive exceeds its byte budget or is encrypted.")
                target = destination / name
                if info.is_dir():
                    target.mkdir(mode=0o700, parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                descriptor = os.open(
                    target,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
                    0o700 if mode & 0o111 else 0o600,
                )
                with os.fdopen(descriptor, "wb") as output, archive.open(info) as source:
                    remaining = info.file_size
                    while remaining:
                        block = source.read(min(remaining, 1024 * 1024))
                        if not block:
                            raise ReleaseError("Release archive data is truncated.")
                        output.write(block)
                        remaining -= len(block)
                    if source.read(1):
                        raise ReleaseError("Release archive data exceeds its declared size.")
        return sorted(seen)
    except BaseException as exc:
        if created and destination.exists():
            shutil.rmtree(destination)
        if isinstance(exc, (ReleaseError, KeyboardInterrupt, SystemExit)):
            raise
        raise ReleaseError("Release archive could not be safely extracted.") from None
