"""Explicitly prepared, pinned static tools over a bounded owned source snapshot.

Native processes retain the host user's privileges. A venv, clean environment,
read-only copy and time/output limits reduce exposure; they are not an OS sandbox
and do not enforce network denial. No target packages, scripts or config execute.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from collections.abc import Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any, Literal
from urllib.parse import urlsplit

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.discovery import DiscoveredFile, detect_language, discover_files
from codespyglass.file_classification import classify_file, is_dockerfile_name, is_test_path
from codespyglass.network_tls import https_handler
from codespyglass.optional_tool_adapters import normalize_tool_output

MiB = 1024 * 1024
# Default per-file cap of the tool snapshot; --tool-max-file-bytes changes it.
MAX_FILE_BYTES = 2 * MiB
# Snapshot caps. The defaults fit a large monorepo's first-party code; --tool-max-files,
# --tool-max-bytes and --tool-max-file-bytes change them within the bounds below, which
# keep the owned copy (written to the system temporary folder) to a size a workstation
# can hold. A file is read whole into memory before it is copied, so the per-file cap
# also bounds the memory one read uses.
DEFAULT_TOOL_MAX_FILES = 50_000
DEFAULT_TOOL_MAX_BYTES = 512 * MiB
TOOL_MAX_FILES_RANGE = (1, 1_000_000)
TOOL_MAX_BYTES_RANGE = (1 * MiB, 16 * 1024 * MiB)
TOOL_MAX_FILE_BYTES_RANGE = (64 * 1024, 256 * MiB)
SECRET_SCANNING_TOOLS = frozenset({"gitleaks"})
MAX_DOWNLOAD_BYTES = 160 * 1024 * 1024
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
TOOL_TIMEOUT = 120.0
_METADATA = {
    "osv": ("OSV-Scanner", "2.7.1", "Apache-2.0", "https://github.com/google/osv-scanner"),
    "gitleaks": ("Gitleaks", "8.30.1", "MIT", "https://github.com/gitleaks/gitleaks"),
    "scc": ("scc", "4.1.0", "MIT", "https://github.com/boyter/scc"),
    "ruff": ("Ruff", "0.17.6", "MIT", "https://docs.astral.sh/ruff/"),
    "bandit": ("Bandit", "1.9.4", "Apache-2.0", "https://bandit.readthedocs.io/"),
    "hadolint": ("Hadolint", "2.15.1", "GPL-3.0", "https://github.com/hadolint/hadolint"),
}
_DOWNLOAD_HOSTS = {
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
    "releases.astral.sh",
}
_OMIT_NAMES = {
    ".gitignore",
    ".ignore",
    ".sccignore",
    ".sccconfig",
    ".gitleaksignore",
    "developer-identities.enc.json",
    "id_rsa",
    "id_dsa",
    "id_ed25519",
}


def tool_cache_root(display_name: str = "CodeSpyglass", folder_name: str = "codespyglass") -> Path:
    """Per-user tool cache; the names are parameters so the legacy one can be found."""
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / display_name
    if os.name == "nt":
        return (
            Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
            / display_name
        )
    return Path.home() / ".cache" / folder_name


def tool_cache_dir() -> Path:
    return tool_cache_root() / "native-tools"


def _platform_key() -> str:
    machine = platform.machine().lower()
    architecture = (
        "arm64"
        if machine in {"arm64", "aarch64"}
        else "x86_64"
        if machine in {"x86_64", "amd64"}
        else machine
    )
    system = (
        "windows"
        if os.name == "nt"
        else "darwin"
        if sys.platform == "darwin"
        else "linux"
        if sys.platform.startswith("linux")
        else sys.platform
    )
    return system + "-" + architecture


def _manifest() -> dict[str, dict[str, Any]]:
    try:
        raw = resources.files("codespyglass").joinpath("data/native-tools-v1.json").read_text()
        payload = json.loads(raw)
        if (
            not isinstance(payload, dict)
            or payload.get("schema_version") != "1.0"
            or not isinstance(payload.get("tools"), list)
        ):
            return {}
        return {
            row["id"]: row
            for row in payload["tools"]
            if isinstance(row, dict) and row.get("id") in _METADATA
        }
    except (OSError, ValueError, TypeError):
        return {}


def _spec(tool: str) -> dict[str, Any] | None:
    value = _manifest().get(tool)
    if value is not None and value.get("version") == _METADATA[tool][1]:
        return value
    if tool == "bandit":
        try:
            lock = (
                resources.files("codespyglass")
                .joinpath("data/bandit-1.9.4-requirements.lock")
                .read_bytes()
            )
            if b"bandit==1.9.4" not in lock or b"--hash=sha256:" not in lock:
                return None
            return {
                "id": tool,
                "version": "1.9.4",
                "install_kind": "python-venv",
                "lock_sha256": hashlib.sha256(lock).hexdigest(),
                "python_version": platform.python_version(),
                "python_sha256": _digest(Path(sys.executable).resolve()),
            }
        except OSError:
            return None
    return None


def _cache_root(cache_dir: Path | None, target_root: Path | None = None) -> Path:
    cache = (cache_dir or tool_cache_dir()).expanduser().resolve()
    if target_root is not None and cache.is_relative_to(target_root.resolve()):
        raise ValueError("Optional tool cache must be outside the scanned folder")
    return cache


def _install_dir(cache: Path, tool: str, spec: dict[str, Any]) -> Path:
    stamp = hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()[:16]
    destination = cache / f"{tool}-{_METADATA[tool][1]}-{stamp}" / _platform_key()
    if not destination.resolve().is_relative_to(cache):
        raise ValueError("Optional tool cache contains an unsafe link")
    return destination


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _environment_digest(directory: Path) -> str:
    """Cover installed packages and bytecode, not just the Python launcher."""
    digest = hashlib.sha256()
    total = count = 0
    for current, directories, filenames in os.walk(directory, followlinks=False):
        directories.sort()
        for name in [*directories, *filenames]:
            value = Path(current) / name
            if (
                value.is_symlink()
                and not value.resolve().is_relative_to(directory.resolve())
                and not (
                    value.name.startswith("python")
                    and value.resolve() == Path(sys.executable).resolve()
                )
            ):
                raise ValueError("Managed analyzer environment has an external link")
        for name in sorted(filenames):
            value = Path(current) / name
            count += 1
            total += value.stat().st_size
            if count > 100_000 or total > 512 * 1024 * 1024:
                raise ValueError("Managed analyzer environment exceeds its integrity limit")
            digest.update(value.relative_to(directory).as_posix().encode())
            digest.update(_digest(value).encode())
    return digest.hexdigest()


def _prepared_executable(cache: Path, tool: str) -> Path | None:
    spec = _spec(tool)
    if spec is None:
        return None
    directory = _install_dir(cache, tool, spec)
    marker_path = directory / "prepared.json"
    try:
        if marker_path.is_symlink():
            return None
        with marker_path.open("rb") as stream:
            marker_bytes = stream.read(65537)
        if len(marker_bytes) > 65536:
            return None
        marker = json.loads(marker_bytes)
        relative = marker.get("executable")
        if (
            not isinstance(relative, str)
            or PurePosixPath(relative).is_absolute()
            or ".." in PurePosixPath(relative).parts
        ):
            return None
        executable = directory / relative
        expected_runtime = Path(sys.executable).resolve()
        trusted_python_link = (
            tool == "bandit"
            and executable.is_symlink()
            and executable.resolve() == expected_runtime
        )
        if (
            not executable.is_file()
            or executable.stat().st_size > MAX_DOWNLOAD_BYTES
            or (
                not trusted_python_link
                and (
                    executable.is_symlink()
                    or not executable.resolve().is_relative_to(directory.resolve())
                )
            )
        ):
            return None
        if marker.get("version") != _METADATA[tool][1] or marker.get("sha256") != _digest(
            executable
        ):
            return None
        if tool == "bandit" and marker.get("environment_sha256") != _environment_digest(
            directory / "venv"
        ):
            return None
        return executable
    except (OSError, ValueError, TypeError):
        return None


def _matches(tool: str, relative: str) -> bool:
    name, suffix = PurePosixPath(relative).name.lower(), PurePosixPath(relative).suffix.lower()
    if tool in {"ruff", "bandit"}:
        return suffix in {".py", ".pyi"}
    if tool == "hadolint":
        return is_dockerfile_name(name)
    if tool == "osv":
        return (
            name
            in {
                "package-lock.json",
                "pnpm-lock.yaml",
                "yarn.lock",
                "requirements.txt",
                "poetry.lock",
                "uv.lock",
                "go.mod",
                "go.sum",
                "composer.lock",
                "gemfile.lock",
                "pom.xml",
                "packages.lock.json",
                "cargo.lock",
            }
            or suffix == ".csproj"
        )
    return True


OsvExecutableSource = Literal["path", "prepared", "explicit"]


def prepared_osv_executable(cache_dir: Path | None = None) -> Path | None:
    """Return the verified prepared OSV-Scanner for this platform; never downloads."""
    try:
        return _prepared_executable(_cache_root(cache_dir), "osv")
    except (OSError, ValueError):
        return None


def resolve_osv_executable(explicit: str | None = None) -> tuple[str, OsvExecutableSource]:
    """Pick the OSV-Scanner executable and say where it came from, without local paths.

    An explicit value always wins. Otherwise a PATH installation is preferred, then
    the prepared managed binary. If neither exists the bare name is returned so the
    caller reports the tool as unavailable.
    """
    prepared = prepared_osv_executable()
    if explicit is not None:
        try:
            if prepared is not None and Path(explicit).resolve() == prepared.resolve():
                return explicit, "prepared"
        except OSError:
            pass
        return explicit, "explicit"
    if shutil.which("osv-scanner") is not None:
        return "osv-scanner", "path"
    if prepared is not None:
        return str(prepared), "prepared"
    return "osv-scanner", "path"


def _files(
    root: Path, excludes: Sequence[str], exclude_paths: Sequence[Path], include_hidden: bool = False
) -> list[DiscoveredFile]:
    return discover_files(
        root,
        excludes=tuple(excludes),
        include_hidden=include_hidden,
        exclude_paths=tuple(exclude_paths),
    )


def recommend_tools(
    root: Path, *, excludes: Sequence[str] = (), exclude_paths: Sequence[Path] = ()
) -> list[dict[str, Any]]:
    """Recommend applicable reviewed tools without fetching or executing anything."""
    files = _files(root, excludes, exclude_paths)
    cache = _cache_root(None, root)
    result = []
    for tool, (label, version, license_id, homepage) in _METADATA.items():
        matched = sum(_matches(tool, item.relative_path) for item in files)
        if not matched:
            continue
        executable = _prepared_executable(cache, tool)
        reason = (
            "Dependency manifests were found."
            if tool == "osv"
            else "Python files were found."
            if tool in {"ruff", "bandit"}
            else "Dockerfiles were found."
            if tool == "hadolint"
            else "Repository files were found."
        )
        result.append(
            {
                "id": tool,
                "label": label,
                "reason": reason,
                "version": version,
                "matching_files": matched,
                "license": license_id,
                "homepage": homepage,
                "network": "Online advisory metadata lookup during the normal CodeSpyglass scan."
                if tool == "osv"
                else "Download during setup; scan intended offline. Native network access is not OS-blocked.",
                "install_hint": "Download the pinned reviewed tool into CodeSpyglass's private cache.",
                "prepared": executable is not None,
                "executable": str(executable) if executable else None,
            }
        )
    from codespyglass import sonarqube

    if (heavy := sonarqube.recommendation(files, cache)) is not None:
        result.append(heavy)
    return result


class _TrustedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> Any:
        _validate_download_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _validate_download_url(url: str) -> None:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.hostname not in _DOWNLOAD_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port not in {None, 443}
    ):
        raise ValueError("Tool download URL is outside the approved release hosts")


def _download_urllib(url: str, path: Path) -> None:
    _validate_download_url(url)
    deadline = time.monotonic() + 90
    size = 0
    opener = urllib.request.build_opener(https_handler(), _TrustedRedirect())
    request = urllib.request.Request(
        url, headers={"User-Agent": "CodeSpyglass-native-tool-prepare"}
    )
    with opener.open(request, timeout=30) as response, path.open("xb") as output:
        os.chmod(path, 0o600)
        while chunk := response.read(65536):
            size += len(chunk)
            if size > MAX_DOWNLOAD_BYTES or time.monotonic() > deadline:
                raise ValueError("Tool download exceeded its resource limit")
            output.write(chunk)


def _download_curl(url: str, path: Path) -> None:
    """Use only an OS-owned curl with TLS enabled; validate redirects ourselves."""
    candidates = (
        [Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "curl.exe"]
        if os.name == "nt"
        else [Path("/usr/bin/curl"), Path("/bin/curl")]
    )
    curl = next(
        (
            value
            for value in candidates
            if value.is_file()
            and (os.name == "nt" or value.stat().st_uid == 0 and not value.stat().st_mode & 0o022)
        ),
        None,
    )
    if curl is None:
        raise OSError("No trusted system TLS downloader is available")
    deadline = time.monotonic() + 90
    header_path = path.with_name(path.name + ".headers")
    environment = _environment(path.parent, curl)
    for key in (
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "https_proxy",
        "http_proxy",
        "all_proxy",
        "no_proxy",
    ):
        if key in os.environ:
            environment[key] = os.environ[key]
    for _ in range(5):
        _validate_download_url(url)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("Tool download exceeded its resource limit")
        response = subprocess.run(
            [
                str(curl),
                "--disable",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--silent",
                "--show-error",
                "--connect-timeout",
                "15",
                "--max-time",
                str(max(1, int(remaining))),
                "--max-filesize",
                str(MAX_DOWNLOAD_BYTES),
                "--dump-header",
                str(header_path),
                "--output",
                str(path),
                "--write-out",
                "%{http_code}",
                url,
            ],
            cwd=path.parent,
            env=environment,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=remaining + 1,
        )
        if response.returncode != 0:
            raise OSError("System TLS download failed")
        if path.stat().st_size > MAX_DOWNLOAD_BYTES:
            raise ValueError("Tool download exceeded its resource limit")
        status = response.stdout.decode("ascii", errors="replace").strip()
        if status == "200":
            os.chmod(path, 0o600)
            return
        if status not in {"301", "302", "303", "307", "308"}:
            raise OSError("Tool release server did not return an archive")
        with header_path.open("rb") as stream:
            headers = stream.read(65537)
        if len(headers) > 65536:
            raise ValueError("Tool download headers exceed the size limit")
        locations = [
            line.split(b":", 1)[1].strip().decode("ascii")
            for line in headers.splitlines()
            if line.lower().startswith(b"location:")
        ]
        if not locations:
            raise OSError("Tool release redirect has no destination")
        url = locations[-1]
    raise ValueError("Tool download exceeded its redirect limit")


def _download(url: str, path: Path, expected_sha256: str) -> None:
    _validate_download_url(url)
    if not re.fullmatch(r"[a-f0-9]{64}", expected_sha256):
        raise ValueError("Tool archive has no reviewed SHA256 pin")
    try:
        _download_urllib(url, path)
    except OSError:
        path.unlink(missing_ok=True)
        _download_curl(url, path)
    if _digest(path) != expected_sha256:
        raise ValueError("Tool download did not match its reviewed SHA256 pin")


def _extract_binary(archive: Path, metadata: dict[str, Any], executable: Path) -> None:
    member = metadata.get("member")
    kind = metadata.get("archive")
    if (
        not isinstance(member, str)
        or PurePosixPath(member).is_absolute()
        or ".." in PurePosixPath(member).parts
    ):
        raise ValueError("Tool archive member is invalid")
    if kind == "none":
        data = archive.read_bytes()
    elif kind == "tar.gz":
        with tarfile.open(archive, "r:gz") as source:
            matches = [item for item in source if item.name == member]
            if len(matches) != 1 or not matches[0].isfile() or matches[0].size > MAX_DOWNLOAD_BYTES:
                raise ValueError("Tool archive has no unique regular executable member")
            stream = source.extractfile(matches[0])
            if stream is None:
                raise ValueError("Tool executable cannot be read")
            with stream:
                data = stream.read(MAX_DOWNLOAD_BYTES + 1)
    elif kind == "zip":
        with zipfile.ZipFile(archive) as source:
            zip_matches = [item for item in source.infolist() if item.filename == member]
            if (
                len(zip_matches) != 1
                or zip_matches[0].is_dir()
                or stat.S_ISLNK(zip_matches[0].external_attr >> 16)
                or zip_matches[0].file_size > MAX_DOWNLOAD_BYTES
            ):
                raise ValueError("Tool archive has no unique regular executable member")
            with source.open(zip_matches[0]) as stream:
                data = stream.read(MAX_DOWNLOAD_BYTES + 1)
    else:
        raise ValueError("Tool archive format is not reviewed")
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise ValueError("Tool executable exceeds the size limit")
    executable.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    executable.write_bytes(data)
    os.chmod(executable, 0o700)


def _environment(workspace: Path, executable: Path) -> dict[str, str]:
    home, temporary = workspace / "home", workspace / "tmp"
    home.mkdir(mode=0o700, exist_ok=True)
    temporary.mkdir(mode=0o700, exist_ok=True)
    env = {
        "PATH": str(executable.parent),
        "HOME": str(home),
        "USERPROFILE": str(home),
        "XDG_CONFIG_HOME": str(home),
        "TMPDIR": str(temporary),
        "TEMP": str(temporary),
        "TMP": str(temporary),
        "LC_ALL": "C",
        "LANG": "C",
        "NO_COLOR": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONSAFEPATH": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "GOMAXPROCS": "2",
        "RAYON_NUM_THREADS": "2",
    }
    if os.name == "nt":
        for key in ("SystemRoot", "WINDIR"):
            if key in os.environ:
                env[key] = os.environ[key]
    return env


def _resource_limits() -> None:
    if sys.platform != "win32":
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (120, 121))
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT_BYTES, MAX_OUTPUT_BYTES))


def _process(
    arguments: list[str],
    workspace: Path,
    *,
    timeout: float = TOOL_TIMEOUT,
    output_limit: int = MAX_OUTPUT_BYTES,
    preparation: bool = False,
) -> tuple[int | None, str, str | None]:
    started = time.monotonic()
    options: dict[str, Any] = {
        "cwd": workspace,
        "env": _environment(workspace, Path(arguments[0])),
        "shell": False,
    }
    if sys.platform != "win32":
        options.update(start_new_session=True, preexec_fn=_resource_limits)
    if preparation:
        options["env"]["UV_SYSTEM_CERTS"] = "true"
        for key in (
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "https_proxy",
            "http_proxy",
            "all_proxy",
            "no_proxy",
        ):
            if key in os.environ:
                options["env"][key] = os.environ[key]
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:  # noqa: SIM117
        with subprocess.Popen(arguments, stdout=stdout, stderr=stderr, **options) as process:
            failure = None
            while process.poll() is None:
                if time.monotonic() - started > timeout:
                    failure = "Analyzer exceeded its time limit."
                elif (
                    os.fstat(stdout.fileno()).st_size + os.fstat(stderr.fileno()).st_size
                    > output_limit
                ):
                    failure = "Analyzer exceeded its output limit."
                if failure:
                    if sys.platform != "win32":
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        except PermissionError:
                            # Some hosts deny group signals even for an owned
                            # child; terminate that child directly instead.
                            if process.poll() is None:
                                try:
                                    process.kill()
                                except ProcessLookupError:
                                    pass
                    else:
                        process.kill()
                    process.wait()
                    return process.returncode, "", failure
                time.sleep(0.02)
            if os.fstat(stdout.fileno()).st_size + os.fstat(stderr.fileno()).st_size > output_limit:
                return process.returncode, "", "Analyzer exceeded its output limit."
            stdout.seek(0)
            return (
                process.returncode,
                stdout.read(output_limit).decode("utf-8", errors="strict"),
                None,
            )


def _version_matches(executable: Path, tool: str, workspace: Path) -> bool:
    args = (
        [str(executable), "-I", "-B", "-m", "bandit", "--version"]
        if tool == "bandit"
        else [str(executable), "--version"]
    )
    if tool == "hadolint":
        # Hadolint loads configuration before handling --version. An explicit
        # owned file avoids host/Windows-known-folder discovery during preparation.
        config = workspace / "hadolint-version.yaml"
        config.write_text("ignored: []\n", encoding="utf-8")
        args = [str(executable), "--config", str(config), "--version"]
    code, output, reason = _process(args, workspace, timeout=10, output_limit=65536)
    return (
        code == 0
        and reason is None
        and re.search(r"(?<![0-9.])v?" + re.escape(_METADATA[tool][1]) + r"(?![0-9.])", output)
        is not None
    )


def _install_bandit(directory: Path, uv_executable: Path | None, workspace: Path) -> Path:
    candidate = uv_executable or (
        Path(os.environ["CODESPYGLASS_UV_EXECUTABLE"])
        if os.environ.get("CODESPYGLASS_UV_EXECUTABLE")
        else None
    )
    if candidate is None or not candidate.is_file():
        raise ValueError("Bandit preparation requires the managed CodeSpyglass uv installer")
    candidate = candidate.resolve()
    code, output, reason = _process(
        [str(candidate), "--version"], workspace, timeout=10, output_limit=65536
    )
    if code != 0 or reason or not re.search(r"\b0\.13\.10\b", output):
        raise ValueError("Bandit preparation requires reviewed uv 0.13.10")
    lock = (
        resources.files("codespyglass").joinpath("data/bandit-1.9.4-requirements.lock").read_bytes()
    )
    lock_path = workspace / "bandit-requirements.lock"
    lock_path.write_bytes(lock)
    code, _, failure = _process(
        [
            str(candidate),
            "--no-config",
            "venv",
            "--python",
            sys.executable,
            "--no-python-downloads",
            str(directory / "venv"),
        ],
        workspace,
        preparation=True,
    )
    if code != 0 or failure:
        raise ValueError("Managed Bandit Python environment could not be created")
    python = directory / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    code, _, failure = _process(
        [
            str(candidate),
            "--no-config",
            "pip",
            "sync",
            "--python",
            str(python),
            "--require-hashes",
            "--only-binary",
            ":all:",
            "--no-python-downloads",
            str(lock_path),
        ],
        workspace,
        preparation=True,
    )
    if code != 0 or failure:
        raise ValueError(
            "Bandit locked wheel installation did not complete; no source builds were allowed"
        )
    return python


def prepare_tools(
    tool_ids: Sequence[str],
    *,
    cache_dir: Path | None = None,
    uv_executable: Path | None = None,
    target_root: Path | None = None,
) -> list[dict[str, Any]]:
    """Explicit download/install phase; this is never called by the scan runner."""
    cache = _cache_root(cache_dir, target_root)
    outcomes = []
    for tool in dict.fromkeys(tool_ids):
        if tool == "sonarqube":
            from codespyglass import sonarqube

            outcomes.append(sonarqube.prepare(cache))
            continue
        if tool not in _METADATA:
            outcomes.append(
                {
                    "id": tool,
                    "status": "failed",
                    "executable": None,
                    "reason": "Unknown or unreviewed analyzer.",
                }
            )
            continue
        result: dict[str, Any] = {
            "id": tool,
            "version": _METADATA[tool][1],
            "status": "failed",
            "executable": None,
            "reason": None,
        }
        try:
            existing = _prepared_executable(cache, tool)
            if existing is not None:
                result.update(status="ready", executable=str(existing))
                outcomes.append(result)
                continue
            if os.environ.get("CODESPYGLASS_OFFLINE") == "1":
                result["reason"] = (
                    "Offline setup requires a prepared, verified tool; no download was attempted"
                )
                outcomes.append(result)
                continue
            spec = _spec(tool)
            if spec is None:
                raise ValueError("No complete reviewed installation lock is packaged for this tool")
            if tool != "bandit" and _platform_key() not in spec.get("platforms", {}):
                raise ValueError("This operating system/architecture has no reviewed tool pin")
            destination = _install_dir(cache, tool, spec)
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".prepare-", dir=destination.parent) as work:
                workspace = Path(work)
                staged = workspace / "tool"
                staged.mkdir(mode=0o700)
                if tool == "bandit":
                    candidate_uv = uv_executable or (
                        Path(os.environ["CODESPYGLASS_UV_EXECUTABLE"])
                        if os.environ.get("CODESPYGLASS_UV_EXECUTABLE")
                        else None
                    )
                    if (
                        candidate_uv is not None
                        and target_root is not None
                        and candidate_uv.resolve().is_relative_to(target_root.resolve())
                    ):
                        raise ValueError("Managed installer cannot be inside the scanned folder")
                    executable = _install_bandit(staged, uv_executable, workspace)
                else:
                    metadata = spec["platforms"][_platform_key()]
                    archive = workspace / "download"
                    _download(metadata["url"], archive, metadata["sha256"])
                    executable = staged / "bin" / ("osv-scanner" if tool == "osv" else tool)
                    if os.name == "nt":
                        executable = executable.with_suffix(".exe")
                    _extract_binary(archive, metadata, executable)
                if not _version_matches(executable, tool, workspace):
                    raise ValueError("Prepared analyzer did not report its pinned version")
                marker = {
                    "version": _METADATA[tool][1],
                    "executable": executable.relative_to(staged).as_posix(),
                    "sha256": _digest(executable),
                }
                if tool == "bandit":
                    marker["environment_sha256"] = _environment_digest(staged / "venv")
                (staged / "prepared.json").write_text(json.dumps(marker, sort_keys=True))
                if destination.exists():
                    if destination.is_symlink():
                        raise ValueError("Prepared tool destination is an unsafe link")
                    shutil.rmtree(destination)
                staged.replace(destination)
            ready = _prepared_executable(cache, tool)
            if ready is None:
                raise ValueError("Prepared analyzer failed its integrity check")
            result.update(status="ready", executable=str(ready))
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            result["reason"] = (
                "Pinned tool preparation failed or is unsupported; no project commands were run. Check the platform, network trust and managed installer."
            )
        outcomes.append(result)
    return outcomes


def _read_file(root: Path, relative: str, max_file_bytes: int | None = None) -> bytes:
    """Read at most one byte past the per-file cap, so an oversized file is detectable."""
    limit = MAX_FILE_BYTES if max_file_bytes is None else max_file_bytes
    path = PurePosixPath(relative)
    if (
        path.is_absolute()
        or ".." in path.parts
        or "\\" in relative
        or any(ord(c) < 32 for c in relative)
    ):
        raise OSError("Unsafe snapshot path")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
        descriptor = os.open(root, flags | getattr(os, "O_DIRECTORY", 0))
        try:
            for part in path.parts[:-1]:
                child = os.open(part, flags | getattr(os, "O_DIRECTORY", 0), dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
            file_descriptor = os.open(path.parts[-1], flags, dir_fd=descriptor)
            with os.fdopen(file_descriptor, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise OSError("Snapshot input is not regular")
                return stream.read(limit + 1)
        finally:
            os.close(descriptor)
    if os.name == "nt":
        from codespyglass.windows_files import read_windows_regular_file

        return read_windows_regular_file(root, relative, limit)
    raise OSError("Safe snapshot reads are unavailable on this platform")


def validate_tool_limits(
    max_files: int, max_bytes: int, *, max_file_bytes: int | None = None
) -> None:
    """Reject snapshot caps outside the reviewed bounds, naming the bound that failed.

    ``max_file_bytes`` is the per-file cap when one was chosen; ``None`` keeps the
    default and is not compared with the total, so a small total stays valid as before.
    """
    low, high = TOOL_MAX_FILES_RANGE
    if (
        isinstance(max_files, bool)
        or not isinstance(max_files, int)
        or not low <= max_files <= high
    ):
        raise ValueError(f"tool max files must be a whole number from {low:,} to {high:,}")
    low, high = TOOL_MAX_BYTES_RANGE
    if (
        isinstance(max_bytes, bool)
        or not isinstance(max_bytes, int)
        or not low <= max_bytes <= high
    ):
        raise ValueError(
            f"tool max bytes must be from {_size(low)} to {_size(high)} ({low:,} to {high:,} bytes)"
        )
    if max_file_bytes is None:
        return
    low, high = TOOL_MAX_FILE_BYTES_RANGE
    if (
        isinstance(max_file_bytes, bool)
        or not isinstance(max_file_bytes, int)
        or not low <= max_file_bytes <= high
    ):
        raise ValueError(
            f"tool max file bytes must be from {_size(low)} to {_size(high)} "
            f"({low:,} to {high:,} bytes)"
        )
    if max_file_bytes > max_bytes:
        raise ValueError(
            f"tool max file bytes ({_size(max_file_bytes)}) must not exceed the total snapshot "
            f"size (--tool-max-bytes, {_size(max_bytes)})"
        )


def _size(value: int) -> str:
    for unit, scale in (("GiB", 1024 * MiB), ("MiB", MiB), ("KiB", 1024)):
        if value >= scale and value % scale == 0:
            return f"{value // scale:,} {unit}"
    return f"{value:,} bytes"


# Snapshot priority tiers, lowest first. Within a tier discovery order is kept.
SNAPSHOT_TIERS = ("first_party", "first_party_supporting", "generated", "third_party")
_SUPPORTING_CATEGORIES = {"documentation", "assets_binary"}


def _snapshot_tier(relative_path: str) -> int:
    """Rank a path with the shared file classifier (inventory clues only, no reads).

    First-party source, configuration and metadata come first; then first-party tests,
    documentation and assets; then generated output; then declared-vendored and
    conventional third-party files, so they never use the budget before the team's code.
    """
    category = classify_file(
        FileInventory(
            path=relative_path,
            language=detect_language(PurePosixPath(relative_path).name),
            loc=0,
            blank_lines=0,
            total_lines=0,
            bytes=0,
        )
    ).category
    if category == "third_party":
        return 3
    if category == "generated_build":
        return 2
    if category in _SUPPORTING_CATEGORIES or is_test_path(relative_path):
        return 1
    return 0


@dataclass
class _Snapshot:
    directory: Path
    files: set[str]
    matched: int
    omitted: int
    binary_files: int = 0
    max_files: int = DEFAULT_TOOL_MAX_FILES
    max_bytes: int = DEFAULT_TOOL_MAX_BYTES
    max_file_bytes: int = MAX_FILE_BYTES
    copied_bytes: int = 0
    omitted_by_limit: dict[str, int] = field(
        default_factory=lambda: {"files": 0, "file_bytes": 0, "snapshot_bytes": 0}
    )
    omitted_by_policy: int = 0
    unreadable: int = 0
    first_party_matched: int = 0
    first_party_scanned: int = 0
    first_party_binary: int = 0
    first_party_policy: int = 0
    first_party_omitted_by_limit: int = 0
    tiers: dict[str, dict[str, int]] = field(default_factory=dict)

    @property
    def eligible(self) -> int:
        """Matched text inputs CodeSpyglass meant to supply (binary and policy-omitted excluded)."""
        return self.matched - self.binary_files - self.omitted_by_policy

    @property
    def first_party_eligible(self) -> int:
        return self.first_party_matched - self.first_party_binary - self.first_party_policy

    @property
    def first_party_omitted(self) -> int:
        return self.first_party_eligible - self.first_party_scanned

    @property
    def first_party_coverage_percent(self) -> float | None:
        if self.first_party_eligible <= 0:
            return None
        return round(100 * self.first_party_scanned / self.first_party_eligible, 1)

    @property
    def limited(self) -> int:
        return sum(self.omitted_by_limit.values())

    def limit(self, cause: str, first_party: bool) -> None:
        """Record one file a snapshot cap left out."""
        self.omitted_by_limit[cause] += 1
        self.omitted += 1
        self.first_party_omitted_by_limit += first_party


def _snapshot(
    root: Path,
    tool: str,
    workspace: Path,
    files: list[DiscoveredFile],
    *,
    max_files: int = DEFAULT_TOOL_MAX_FILES,
    max_bytes: int = DEFAULT_TOOL_MAX_BYTES,
    max_file_bytes: int | None = None,
) -> _Snapshot:
    """Copy matched inputs in priority order until a cap is reached.

    Files are copied, never hard-linked: the copy is made read-only with chmod, which
    on a hard link would change the scanned file's own mode, and a native tool could
    write through a link into the target.
    """
    if max_file_bytes is None:
        max_file_bytes = MAX_FILE_BYTES
    directory = workspace / "source"
    directory.mkdir(mode=0o700)
    result = _Snapshot(
        directory,
        set(),
        0,
        0,
        max_files=max_files,
        max_bytes=max_bytes,
        max_file_bytes=max_file_bytes,
    )
    result.tiers = {name: {"matched": 0, "scanned": 0} for name in SNAPSHOT_TIERS}
    candidates = sorted(
        (
            (_snapshot_tier(item.relative_path), index, item)
            for index, item in enumerate(files)
            if _matches(tool, item.relative_path)
        ),
        key=lambda row: row[:2],
    )
    for tier, _, item in candidates:
        first_party = tier <= 1
        tier_counts = result.tiers[SNAPSHOT_TIERS[tier]]
        result.matched += 1
        tier_counts["matched"] += 1
        result.first_party_matched += first_party

        if PurePosixPath(item.relative_path).name.lower() in _OMIT_NAMES:
            result.omitted += 1
            result.omitted_by_policy += 1
            result.first_party_policy += first_party
            continue
        if len(result.files) >= max_files:
            result.limit("files", first_party)
            continue
        try:
            data = _read_file(root, item.relative_path, max_file_bytes)
        except OSError:
            result.omitted += 1
            result.unreadable += 1
            continue
        if len(data) > max_file_bytes:
            result.limit("file_bytes", first_party)
            continue
        if b"\0" in data:
            result.binary_files += 1
            result.first_party_binary += first_party
            continue
        if result.copied_bytes + len(data) > max_bytes:
            result.limit("snapshot_bytes", first_party)
            continue
        try:
            destination = directory / item.relative_path
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            destination.write_bytes(data)
            os.chmod(destination, 0o400)
        except OSError:
            result.omitted += 1
            result.unreadable += 1
            continue
        result.files.add(item.relative_path)
        result.copied_bytes += len(data)
        result.first_party_scanned += first_party
        tier_counts["scanned"] += 1
    for current, _, _ in os.walk(directory, topdown=False):
        os.chmod(current, 0o500)
    return result


def _omission_reason(snapshot: _Snapshot, analyzer_omitted: bool) -> str | None:
    """A specific reason naming each limit that was hit, with counts."""
    parts: list[str] = []
    if snapshot.limited:
        causes = []
        by_limit = snapshot.omitted_by_limit
        if by_limit["files"]:
            causes.append(
                f"{by_limit['files']:,} over the {snapshot.max_files:,}-file snapshot limit "
                "(--tool-max-files)"
            )
        if by_limit["file_bytes"]:
            causes.append(
                f"{by_limit['file_bytes']:,} larger than the {_size(snapshot.max_file_bytes)} "
                "per-file limit (--tool-max-file-bytes)"
            )
        if by_limit["snapshot_bytes"]:
            causes.append(
                f"{by_limit['snapshot_bytes']:,} over the {_size(snapshot.max_bytes)} snapshot "
                "size limit (--tool-max-bytes)"
            )
        coverage = snapshot.first_party_coverage_percent
        parts.append(
            f"Snapshot limits omitted {snapshot.limited:,} of {snapshot.eligible:,} eligible "
            f"files: {'; '.join(causes)}. {snapshot.first_party_omitted_by_limit:,} of the "
            "omitted files are first-party"
            + (f"; first-party coverage {coverage:.1f}%." if coverage is not None else ".")
        )
    if snapshot.omitted_by_policy:
        parts.append(
            f"{snapshot.omitted_by_policy:,} files were left out by CodeSpyglass's fixed input "
            "policy (ignore files, private key files and identity maps)."
        )
    if snapshot.unreadable:
        parts.append(f"{snapshot.unreadable:,} files could not be read safely and were omitted.")
    if analyzer_omitted:
        parts.append("Some analyzer records were omitted or unavailable.")
    return " ".join(parts) or None


def _secret_scan_limitation(tool: str, snapshot: _Snapshot) -> str | None:
    if tool not in SECRET_SCANNING_TOOLS or not snapshot.first_party_omitted_by_limit:
        return None
    coverage = snapshot.first_party_coverage_percent
    return (
        f"Secret scanning covered {len(snapshot.files):,} of {snapshot.eligible:,} files; "
        f"first-party coverage {coverage if coverage is not None else 0:.1f}% "
        f"({snapshot.first_party_omitted_by_limit:,} first-party files omitted by snapshot "
        "limits). Credentials in omitted files were not looked for; rerun with a higher "
        "--tool-max-files, --tool-max-bytes or --tool-max-file-bytes."
    )


@contextmanager
def _workspace() -> Any:
    with tempfile.TemporaryDirectory(prefix="codespyglass-static-") as temporary:
        workspace = Path(temporary)
        os.chmod(workspace, 0o700)
        try:
            yield workspace
        finally:
            for current, _, _ in os.walk(workspace, followlinks=False):
                if not Path(current).is_symlink():
                    os.chmod(current, 0o700)


def _command(tool: str, executable: Path, snapshot: _Snapshot, workspace: Path) -> list[str]:
    source = str(snapshot.directory)
    if tool == "ruff":
        return [
            str(executable),
            "check",
            "--isolated",
            "--no-cache",
            "--no-fix",
            "--no-respect-gitignore",
            "--select",
            "E4,E7,E9,F",
            "--output-format",
            "json",
            "--exit-zero",
            source,
        ]
    if tool == "bandit":
        config, ini = workspace / "bandit.yaml", workspace / "bandit.ini"
        config.write_text("{}\n")
        ini.write_text("[bandit]\n")
        return [
            str(executable),
            "-I",
            "-B",
            "-m",
            "bandit",
            "--ini",
            str(ini),
            "--configfile",
            str(config),
            "--ignore-nosec",
            "--format",
            "json",
            "--exit-zero",
            "--recursive",
            source,
        ]
    if tool == "gitleaks":
        config, ignore = workspace / "gitleaks.toml", workspace / "empty-ignore"
        config.write_text("[extend]\nuseDefault = true\n")
        ignore.write_text("")
        return [
            str(executable),
            "dir",
            source,
            "--config",
            str(config),
            "--gitleaks-ignore-path",
            str(ignore),
            "--ignore-gitleaks-allow",
            "--redact=100",
            "--max-decode-depth",
            "0",
            "--max-archive-depth",
            "0",
            "--timeout",
            "110",
            "--no-banner",
            "--no-color",
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--exit-code",
            "0",
        ]
    if tool == "scc":
        return [
            str(executable),
            "--no-config",
            "--no-gitignore",
            "--no-ignore",
            "--no-scc-ignore",
            "--format",
            "json",
            source,
        ]
    if tool == "hadolint":
        config = workspace / "hadolint.yaml"
        config.write_text("ignored: []\n")
        return [
            str(executable),
            "--config",
            str(config),
            "--no-fail",
            "--no-color",
            "--disable-ignore-pragma",
            "--format",
            "json",
            *[str(snapshot.directory / path) for path in sorted(snapshot.files)],
        ]
    raise ValueError("Analyzer has no reviewed static command")


def _provenance(tool: str, cache: Path | None, executable: Path | None = None) -> dict[str, Any]:
    spec = _spec(tool) or {}
    asset = spec.get("platforms", {}).get(_platform_key(), {})
    actual_sha256 = None
    if executable is not None:
        try:
            actual_sha256 = _digest(executable)
        except OSError:
            pass
    result = {
        "profile_id": "codespyglass.native-static-v1." + tool,
        "configuration_version": "1.0",
        "release_url": spec.get("release_url")
        or ("https://github.com/PyCQA/bandit/releases/tag/1.9.4" if tool == "bandit" else None),
        "expected_asset_sha256": asset.get("sha256"),
        "actual_executable_sha256": actual_sha256,
        "requirements_lock_sha256": spec.get("lock_sha256"),
        "environment_sha256": None,
        "python_version": spec.get("python_version"),
        "rules_basis": "Upstream built-in rules in the pinned release with CodeSpyglass-owned flags/configuration. No target policy or third-party plugin discovery.",
    }
    try:
        result["profile_implementation_sha256"] = hashlib.sha256(
            resources.files("codespyglass").joinpath("optional_tools.py").read_bytes()
        ).hexdigest()
        if tool == "bandit" and cache is not None and executable is not None:
            marker = _install_dir(cache, tool, spec) / "prepared.json"
            with marker.open("rb") as stream:
                value = json.loads(stream.read(65536))
            result["environment_sha256"] = value.get("environment_sha256")
    except (OSError, ValueError, TypeError):
        result["profile_implementation_sha256"] = None
    return result


def run_optional_tools(
    root: Path,
    tool_ids: Sequence[str],
    *,
    excludes: Sequence[str] = (),
    exclude_paths: Sequence[Path] = (),
    cache_dir: Path | None = None,
    include_hidden: bool = False,
    max_files: int = DEFAULT_TOOL_MAX_FILES,
    max_bytes: int = DEFAULT_TOOL_MAX_BYTES,
    max_file_bytes: int | None = None,
) -> list[dict[str, Any]]:
    """Run selected prepared tools; never install or fetch an unavailable analyzer.

    ``max_file_bytes`` is the per-file snapshot cap; ``None`` uses ``MAX_FILE_BYTES``.
    """
    validate_tool_limits(max_files, max_bytes, max_file_bytes=max_file_bytes)
    file_cap = MAX_FILE_BYTES if max_file_bytes is None else max_file_bytes
    root = root.resolve(strict=True)
    try:
        cache = _cache_root(cache_dir, root)
        files = _files(root, excludes, [*exclude_paths, cache], include_hidden)
    except (OSError, ValueError):
        cache, files = None, []
    runs = []
    for tool in dict.fromkeys(tool_ids):
        if tool == "sonarqube":
            from codespyglass import sonarqube

            runs.append(
                sonarqube.run(
                    root,
                    files if cache is not None else None,
                    cache=cache,
                    max_files=max_files,
                    max_bytes=max_bytes,
                    max_file_bytes=file_cap,
                )
            )
            continue
        if tool not in _METADATA:
            runs.append(
                {
                    "tool_id": tool if re.fullmatch(r"[a-z0-9_-]{1,64}", tool) else "unreviewed",
                    "label": "Unreviewed analyzer",
                    "version": "unavailable",
                    "license": "not_reviewed",
                    "homepage": "",
                    "status": "skipped",
                    "reason": "This analyzer has no reviewed static execution profile.",
                    "elapsed_seconds": 0.0,
                    "matched_files": None,
                    "scanned_files": 0,
                    "omitted_files": None,
                    "findings": [],
                    "metrics": [],
                    "limitations": [],
                }
            )
            continue
        label, version, license_id, homepage = _METADATA[tool]
        run: dict[str, Any] = {
            "tool_id": tool,
            "label": label,
            "version": version,
            "license": license_id,
            "homepage": homepage,
            "status": "skipped",
            "reason": None,
            "elapsed_seconds": 0.0,
            "matched_files": sum(_matches(tool, item.relative_path) for item in files)
            if cache is not None
            else None,
            "scanned_files": 0,
            "omitted_files": None,
            "findings": [],
            "metrics": [],
            "exit_code": None,
            "adapter_version": "1.0",
            "configuration_mode": "codespyglass_managed",
            "execution_mode": "native_process",
            "network": "not_intended_not_os_enforced",
            "provenance": _provenance(tool, cache),
            "limitations": [
                "Native tools run with the host user's privileges. The owned input copy, clean environment and time/output bounds are not an OS sandbox; network denial and memory limits are not enforced.",
                "Scanned files means regular text files supplied to the analyzer, not independently verified parser coverage. Resource-omitted files remain unassessed.",
                "Target configuration and ignore policy are not loaded. Source snippets, secret matches, raw logs and interpolated tool messages are excluded from normalized evidence.",
                "Upstream severities and measurements remain separate from CodeSpyglass ratings and metrics.",
            ],
        }
        runs.append(run)
        if tool == "scc":
            run["limitations"].append(
                "scc retains built-in lockfile exclusions even when project ignore files are disabled; its counts are an independent scoped comparison, not a replacement for CodeSpyglass inventory."
            )
        if tool == "osv":
            run["reason"] = (
                "OSV-Scanner is handled by CodeSpyglass's existing advisory and license adapters."
            )
            continue
        if cache is None:
            run["reason"] = "A safe external tool cache or input scope could not be established."
            continue
        try:
            executable = _prepared_executable(cache, tool)
        except (OSError, ValueError):
            executable = None
        if executable is None:
            run["reason"] = (
                "Pinned analyzer is not prepared or failed integrity checks; run setup to prepare it. No download was attempted."
            )
            continue
        run["provenance"] = _provenance(tool, cache, executable)
        started = time.monotonic()
        try:
            with _workspace() as workspace:
                snapshot = _snapshot(
                    root,
                    tool,
                    workspace,
                    files,
                    max_files=max_files,
                    max_bytes=max_bytes,
                    max_file_bytes=file_cap,
                )
                run.update(
                    matched_files=snapshot.matched,
                    scanned_files=len(snapshot.files),
                    omitted_files=snapshot.omitted,
                    excluded_binary_files=snapshot.binary_files,
                    snapshot_limits={
                        "max_files": max_files,
                        "max_file_bytes": file_cap,
                        "max_snapshot_bytes": max_bytes,
                    },
                    snapshot_bytes=snapshot.copied_bytes,
                    omitted_by_limit=dict(snapshot.omitted_by_limit),
                    omitted_by_policy=snapshot.omitted_by_policy,
                    unreadable_files=snapshot.unreadable,
                    first_party_eligible_files=snapshot.first_party_eligible,
                    first_party_scanned_files=snapshot.first_party_scanned,
                    first_party_omitted_files=snapshot.first_party_omitted,
                    first_party_omitted_by_limit=snapshot.first_party_omitted_by_limit,
                    first_party_coverage_percent=snapshot.first_party_coverage_percent,
                    snapshot_priority={
                        "order": list(SNAPSHOT_TIERS),
                        "tiers": snapshot.tiers,
                    },
                )
                if limitation := _secret_scan_limitation(tool, snapshot):
                    run["coverage_limitation"] = limitation
                    run["limitations"].insert(0, limitation)
                if not snapshot.files:
                    run["reason"] = (
                        "No eligible regular text inputs were available for this analyzer."
                    )
                    continue
                code, output, failure = _process(
                    _command(tool, executable, snapshot, workspace), workspace
                )
                run["exit_code"] = code
                if failure or code != 0:
                    run.update(
                        status="failed",
                        reason=failure
                        or "Analyzer did not complete successfully; raw output was not retained.",
                    )
                    continue
                findings, metrics, omitted = normalize_tool_output(
                    tool, output, snapshot.directory, snapshot.files
                )
                incomplete = bool(snapshot.omitted or omitted)
                run.update(
                    findings=findings,
                    metrics=metrics,
                    status="partial" if incomplete else "completed",
                    reason=_omission_reason(snapshot, bool(omitted)),
                )
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            RecursionError,
            subprocess.SubprocessError,
        ):
            run.update(
                status="failed",
                reason="Static analyzer output or execution could not be safely processed; raw data was not retained.",
            )
        finally:
            run["elapsed_seconds"] = round(time.monotonic() - started, 3)
    return runs
