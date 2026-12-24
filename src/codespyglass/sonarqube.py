"""Optional SonarQube Community Build analysis on a throw-away loopback server.

``codespyglass tools prepare sonarqube`` downloads the pinned SonarQube Community
Build and SonarScanner CLI archives from SonarSource, checks them against the
SHA-256 digests SonarSource publishes, and unpacks them into CodeSpyglass's private
tool cache. A scan never downloads anything. When ``--extra-tool sonarqube`` is
selected, the run:

1. finds Java 21 or newer (the Eclipse Temurin 21 JRE that SonarSource ships inside
   the pinned archive when one exists for this platform, otherwise ``JAVA_HOME`` or
   ``java`` on PATH) and reports a missing or too-old Java as an explicit state;
2. copies the selected files into a bounded, read-only owned snapshot (the same
   snapshot rules as the other optional tools), leaving out SonarQube/SonarScanner
   project configuration and the C#/VB.NET files that would need a build;
3. starts SonarQube bound to 127.0.0.1 on free ports, with telemetry and the update
   center disabled and its data, temporary and log folders inside a fresh owned
   workspace;
4. replaces the default administrator password with a random one-time value,
   creates an analysis token (both held in memory only, never printed, stored,
   logged or written to an artifact) and creates the snapshot project;
5. runs SonarScanner on the snapshot with SCM disabled, waits for the compute
   engine task, then reads results with GET requests only;
6. stops the server and deletes the workspace, including SonarQube's data folder.

No scanned-project build, test, script or package runs. Native processes keep the
host user's privileges: the loopback binding, clean environments and time limits
reduce exposure but are not an OS sandbox.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import math
import os
import posixpath
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any, Protocol

from codespyglass.discovery import DiscoveredFile
from codespyglass.file_classification import is_dockerfile_name
from codespyglass.network_tls import https_handler

TOOL_ID = "sonarqube"
LABEL = "SonarQube Community Build"
CONTRACT_VERSION = "1.1"
ADAPTER_VERSION = "1.0"
PROJECT_KEY = "codespyglass-snapshot"
MiB = 1024 * 1024
GiB = 1024 * MiB
ISSUE_ROW_LIMIT = 100
SKIPPED_ROW_LIMIT = 500
TOP_RULE_LIMIT = 20
STARTUP_TIMEOUT = 600.0
SCANNER_TIMEOUT = 1800.0
COMPUTE_TIMEOUT = 1200.0
SHUTDOWN_TIMEOUT = 120.0
JAVA_PROBE_TIMEOUT = 30.0
POLL_INTERVAL = 2.0
HTTP_TIMEOUT = 30.0
MAX_RESPONSE_BYTES = 8 * MiB
MAX_PROCESS_OUTPUT = 256 * MiB
MIN_FREE_RUN_BYTES = 3 * GiB
MIN_FREE_PREPARE_BYTES = 3 * GiB
MAX_UNPACKED_BYTES = 2 * GiB
MAX_ARCHIVE_ENTRIES = 20_000
DOWNLOAD_DEADLINE = 3600.0
PORT_ATTEMPTS = 3
SCANNER_HEAP = "-Xmx1536m"
_DOWNLOAD_HOSTS = frozenset({"binaries.sonarsource.com"})
# SonarQube writes only under these server folders; the run redirects them to the
# workspace, and the integrity check ignores them so a stale run cannot break it.
_RUNTIME_DIRS = frozenset({"data", "temp", "logs"})
# Project configuration SonarScanner would otherwise load from the snapshot.
_POLICY_NAMES = frozenset(
    {"sonar-project.properties", ".sonarcloud.properties", "sonar-scanner.properties"}
)
# JVM flags SonarSource's own start scripts pass to the application process.
_SERVER_JVM_FLAGS = (
    "-Xms8m",
    "-Xmx64m",
    "-Djava.awt.headless=true",
    "--add-exports=java.base/jdk.internal.ref=ALL-UNNAMED",
    "--add-opens=java.base/java.lang=ALL-UNNAMED",
    "--add-opens=java.base/sun.nio.ch=ALL-UNNAMED",
    "--add-opens=java.management/sun.management=ALL-UNNAMED",
    "--add-opens=jdk.management/com.sun.management.internal=ALL-UNNAMED",
)

# Language coverage by file extension, from the Community Build language table
# (docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/overview).
# Value: (language label, SonarQube language key or None, coverage state).
_FROM_SOURCE = "analysed_from_source"
_WITHOUT_BINARIES = "analysed_without_binaries"
_NEEDS_BUILD = "skipped_needs_build"
_NOT_IN_EDITION = "not_in_community_build"
_LANGUAGES: dict[str, tuple[str, str | None, str]] = {
    **dict.fromkeys((".py", ".pyi"), ("Python", "py", _FROM_SOURCE)),
    **dict.fromkeys((".js", ".jsx", ".mjs", ".cjs", ".vue"), ("JavaScript", "js", _FROM_SOURCE)),
    **dict.fromkeys((".ts", ".tsx", ".mts", ".cts"), ("TypeScript", "ts", _FROM_SOURCE)),
    ".go": ("Go", "go", _FROM_SOURCE),
    **dict.fromkeys((".php", ".phtml"), ("PHP", "php", _FROM_SOURCE)),
    **dict.fromkeys((".kt", ".kts"), ("Kotlin", "kotlin", _FROM_SOURCE)),
    **dict.fromkeys((".html", ".htm", ".xhtml"), ("HTML", "web", _FROM_SOURCE)),
    **dict.fromkeys((".css", ".scss", ".sass", ".less"), ("CSS", "css", _FROM_SOURCE)),
    **dict.fromkeys((".xml", ".xsd", ".xsl"), ("XML", "xml", _FROM_SOURCE)),
    ".tf": ("Terraform", "terraform", _FROM_SOURCE),
    # SonarQube's IPython analysis reads notebooks from source (language key "ipynb").
    ".ipynb": ("IPython notebook", "ipynb", _FROM_SOURCE),
    ".as": ("Flex", "flex", _FROM_SOURCE),
    ".java": ("Java", "java", _WITHOUT_BINARIES),
    **dict.fromkeys((".cs", ".razor", ".cshtml"), ("C#", "cs", _NEEDS_BUILD)),
    ".vb": ("VB.NET", "vbnet", _NEEDS_BUILD),
    ".c": ("C", None, _NOT_IN_EDITION),
    **dict.fromkeys(
        (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".h"), ("C/C++", None, _NOT_IN_EDITION)
    ),
    **dict.fromkeys((".m", ".mm"), ("Objective-C", None, _NOT_IN_EDITION)),
    ".swift": ("Swift", None, _NOT_IN_EDITION),
    ".rb": ("Ruby", None, _NOT_IN_EDITION),
    ".rs": ("Rust", None, _NOT_IN_EDITION),
    **dict.fromkeys((".scala", ".sc"), ("Scala", None, _NOT_IN_EDITION)),
    **dict.fromkeys((".sh", ".bash", ".zsh"), ("Shell", None, _NOT_IN_EDITION)),
    **dict.fromkeys(
        (".sql", ".pls", ".pks", ".pkb"), ("SQL (PL/SQL, T-SQL)", None, _NOT_IN_EDITION)
    ),
    ".dart": ("Dart", None, _NOT_IN_EDITION),
    **dict.fromkeys((".ps1", ".psm1"), ("PowerShell", None, _NOT_IN_EDITION)),
    **dict.fromkeys((".groovy", ".gradle"), ("Groovy", None, _NOT_IN_EDITION)),
    ".r": ("R", None, _NOT_IN_EDITION),
    **dict.fromkeys((".cob", ".cbl", ".cpy"), ("COBOL", None, _NOT_IN_EDITION)),
    ".abap": ("ABAP", None, _NOT_IN_EDITION),
    **dict.fromkeys((".cls", ".trigger"), ("Apex", None, _NOT_IN_EDITION)),
}
_DOCKER = ("Docker", "docker", _FROM_SOURCE)
COVERAGE_LABELS = {
    _FROM_SOURCE: "Analysed from source",
    _WITHOUT_BINARIES: "Analysed without compiled classes (reduced rules)",
    _NEEDS_BUILD: "Skipped: needs a build (SonarScanner for .NET)",
    _NOT_IN_EDITION: "Not in Community Build",
    "measured_only": "Measured by SonarQube",
}
# Why a selected file was not analysed, in report order. The snapshot-wide caps come
# last, so a run over --tool-max-files cannot push the per-file reasons off the list.
SKIP_REASONS = {
    "file_bytes": "Larger than the 2 MiB per-file limit",
    "skipped_needs_build": "Needs a build (SonarScanner for .NET)",
    "not_in_community_build": "Language not analysed by Community Build",
    "unreadable": "Could not be read safely",
    "binary": "Binary file",
    "policy": "Left out by the fixed input policy",
    "snapshot_bytes": "Over the snapshot size limit (--tool-max-bytes)",
    "files": "Over the file-count snapshot limit (--tool-max-files)",
}
# Coverage report names SonarQube can import, by the analysis property that reads them.
_COVERAGE_REPORTS = {
    "lcov.info": "sonar.javascript.lcov.reportPaths",
    "coverage.xml": "sonar.python.coverage.reportPaths",
    "jacoco.xml": "sonar.coverage.jacoco.xmlReportPaths",
    "coverage.out": "sonar.go.coverage.reportPaths",
    "clover.xml": "sonar.php.coverage.reportPaths",
}

# Measures read from SonarQube: Standard Experience keys and their Multi-Quality
# Rule (MQR) counterparts. Only keys the server reports as defined are requested.
METRIC_KEYS = (
    "alert_status",
    "bugs",
    "reliability_rating",
    "vulnerabilities",
    "security_rating",
    "security_hotspots",
    "security_review_rating",
    "security_hotspots_reviewed",
    "code_smells",
    "sqale_index",
    "sqale_debt_ratio",
    "sqale_rating",
    "software_quality_reliability_issues",
    "software_quality_reliability_rating",
    "software_quality_security_issues",
    "software_quality_security_rating",
    "software_quality_maintainability_issues",
    "software_quality_maintainability_rating",
    "software_quality_maintainability_remediation_effort",
    "software_quality_maintainability_debt_ratio",
    "coverage",
    "lines_to_cover",
    "uncovered_lines",
    "duplicated_lines_density",
    "duplicated_lines",
    "duplicated_blocks",
    "duplicated_files",
    "ncloc",
    "lines",
    "files",
    "functions",
    "classes",
    "statements",
    "complexity",
    "cognitive_complexity",
    "comment_lines_density",
    "ncloc_language_distribution",
)
_RATING_KEYS = {
    "reliability": ("software_quality_reliability_rating", "reliability_rating"),
    "security": ("software_quality_security_rating", "security_rating"),
    "maintainability": ("software_quality_maintainability_rating", "sqale_rating"),
    "security_review": ("security_review_rating", "security_review_rating"),
}
_IMPACT_SEVERITIES = ("BLOCKER", "HIGH", "MEDIUM", "LOW", "INFO")
_LEGACY_SEVERITIES = ("BLOCKER", "CRITICAL", "MAJOR", "MINOR", "INFO")
_ISSUE_TYPES = frozenset({"BUG", "VULNERABILITY", "CODE_SMELL", "SECURITY_HOTSPOT"})
_SOFTWARE_QUALITIES = frozenset({"SECURITY", "RELIABILITY", "MAINTAINABILITY"})
_GATE_STATES = frozenset({"OK", "WARN", "ERROR", "NONE"})
_RULE_KEY = re.compile(r"[A-Za-z0-9_.:+-]{1,200}\Z")
_METRIC_KEY = re.compile(r"[a-z0-9_]{1,80}\Z")
_LANGUAGE_KEY = re.compile(r"[A-Za-z0-9_+.-]{1,40}\Z")
_TASK_ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_WARNINGS = (
    (
        re.compile(r"sonar\.java\.binaries|bytecode|compiled classes|\.class files", re.IGNORECASE),
        (
            "Java was analysed without compiled classes; rules that need bytecode or full type "
            "information were reduced or skipped."
        ),
    ),
    (
        re.compile(r"C#|VB\.NET|\.NET|MSBuild", re.IGNORECASE),
        "C# or VB.NET files need SonarScanner for .NET and a build; they were not analysed.",
    ),
    (
        re.compile(r"node(\.js)?\b", re.IGNORECASE),
        (
            "The JavaScript/TypeScript analyzer reported a Node.js runtime problem; those results "
            "may be incomplete."
        ),
    ),
    (re.compile(r"encoding", re.IGNORECASE), "Some files could not be decoded as UTF-8."),
    (
        re.compile(r"pars(e|ing)", re.IGNORECASE),
        "Some files could not be parsed; their issues are missing.",
    ),
)
EDITION_LIMITS = (
    (
        "SonarQube Community Build analyses one main branch only; branch and pull-request "
        "analysis need a commercial edition."
    ),
    (
        "Injection-vulnerability (taint) detection, advanced Java rules, Advanced SAST and "
        "software composition analysis are not in Community Build. Their absence here is not "
        "a clean result."
    ),
    (
        "Languages outside Community Build (including C, C++, Objective-C, Swift, Ruby, Rust, "
        "Scala, shell, PL/SQL, T-SQL, Apex, COBOL, ABAP, Dart and PowerShell) are not analysed."
    ),
    (
        "C# and VB.NET need SonarScanner for .NET and a project build. CodeSpyglass never runs a "
        "build, so those files are listed as skipped, not as clean."
    ),
    (
        "Java is analysed from source without compiled classes; rules that need bytecode or "
        "complete type information may miss issues."
    ),
    "SCM data is disabled, so new-code periods, issue authors and blame are not available.",
)
DATA_HANDLING = (
    (
        "SonarQube and SonarScanner ran on this computer only. The server listened on "
        "127.0.0.1 with telemetry (sonar.telemetry.enable=false) and the update center "
        "(sonar.updatecenter.activate=false) disabled; no SonarQube Cloud or remote server "
        "was used."
    ),
    (
        "A one-time administrator password and analysis token were generated for this run and "
        "held in memory only; they were never printed, logged or written to any file."
    ),
    (
        "The analysis read a read-only copy of the selected files. Project build, test and "
        "package scripts were not run, and SonarQube project configuration files in the "
        "folder were not loaded."
    ),
    (
        "Results were read with GET requests after the analysis finished. The server was then "
        "stopped and its data folder deleted. Reports keep rule keys, paths and line numbers "
        "only, never source text or issue messages."
    ),
)
COMPARISON_NOTES = (
    (
        "Grades: SonarQube's A to E ratings use SonarQube's thresholds and rules. CodeSpyglass's "
        "five-point ratings are separate measurements; the two are never merged into one score."
    ),
    (
        "Complexity: SonarQube's cyclomatic and cognitive complexity come from its own parsers "
        "over the files it analysed. CodeSpyglass's complexity measures use different "
        "definitions and scope, so values can differ without either being wrong."
    ),
    (
        "Duplication: SonarQube detects duplicated blocks with its own token-based method and "
        "minimum block size; CodeSpyglass's duplication evidence, where reported, is "
        "calculated differently."
    ),
    (
        "Security: SonarQube's vulnerabilities and hotspots come from its rule set (Community "
        "Build lacks taint analysis). CodeSpyglass's security evidence (secrets, cryptography, "
        "advisories and other optional tools) uses different rules; a finding reported by one "
        "and not the other does not show which is right."
    ),
)


class SonarQubeError(Exception):
    """An owned, shareable reason; never contains server output or credentials."""

    def __init__(self, status: str, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


# --------------------------------------------------------------------------- pins


def pins() -> dict[str, Any] | None:
    """The packaged, reviewed version/digest pins, or None when malformed."""
    try:
        payload = json.loads(
            resources.files("codespyglass")
            .joinpath("data/sonarqube-v1.json")
            .read_text(encoding="utf-8")
        )
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict) or payload.get("schema_version") != "1.0":
        return None
    for part, required in (
        ("server", ("version", "url", "sha256", "size_bytes", "root", "application_jar")),
        ("scanner", ("version", "url", "sha256", "size_bytes", "root", "jar")),
    ):
        section = payload.get(part)
        if not isinstance(section, dict) or any(key not in section for key in required):
            return None
        if not re.fullmatch(r"[a-f0-9]{64}", str(section["sha256"])) or not (
            isinstance(section["size_bytes"], int)
            and 0 < section["size_bytes"] <= MAX_UNPACKED_BYTES
        ):
            return None
    java = payload.get("java")
    if not isinstance(java, dict) or not isinstance(java.get("minimum_major"), int):
        return None
    return payload


def _platform_key() -> str:
    from codespyglass.optional_tools import _platform_key as platform_key

    return platform_key()


# ------------------------------------------------------------------ process hooks


@dataclass
class ProcessResult:
    returncode: int | None
    output: str
    failure: str | None = None


class ServerHandle(Protocol):
    def poll(self) -> int | None: ...

    def stop(self, timeout: float) -> bool: ...


HttpCall = Callable[[str, int, str, Mapping[str, str], Mapping[str, str], float], tuple[int, bytes]]


@dataclass
class Hooks:
    """Process, network, clock and disk effects; replaced by fakes in tests."""

    run: Callable[[Sequence[str], Path, Mapping[str, str], float], ProcessResult]
    start: Callable[[Sequence[str], Path, Mapping[str, str], Path], ServerHandle]
    http: HttpCall
    sleep: Callable[[float], None]
    clock: Callable[[], float]
    free_port: Callable[[], int]
    port_in_use: Callable[[int], bool]
    free_disk: Callable[[Path], int]
    is_root: Callable[[], bool]
    download: Callable[[str, Path, str, int], None]
    environ: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))
    which: Callable[[str], str | None] = shutil.which


def _kill_tree(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    if sys.platform == "win32":
        taskkill = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
        if taskkill.is_file():
            subprocess.run(
                [str(taskkill), "/PID", str(process.pid), "/T", "/F"],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
            )
        if process.poll() is None:
            process.kill()
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        if process.poll() is None:
            process.kill()


def _popen_options(cwd: Path, env: Mapping[str, str]) -> dict[str, Any]:
    options: dict[str, Any] = {
        "cwd": cwd,
        "env": dict(env),
        "shell": False,
        "stdin": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        options["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        options["start_new_session"] = True
    return options


def _run_bounded(
    arguments: Sequence[str], cwd: Path, env: Mapping[str, str], timeout: float
) -> ProcessResult:
    """Run to completion within a wall-time limit; output is bounded and discarded."""
    started = time.monotonic()
    with tempfile.TemporaryFile() as output:
        with subprocess.Popen(
            list(arguments), stdout=output, stderr=subprocess.STDOUT, **_popen_options(cwd, env)
        ) as process:
            failure = None
            while process.poll() is None:
                if time.monotonic() - started > timeout:
                    failure = "time"
                elif os.fstat(output.fileno()).st_size > MAX_PROCESS_OUTPUT:
                    failure = "output"
                if failure:
                    _kill_tree(process)
                    process.wait()
                    return ProcessResult(process.returncode, "", failure)
                time.sleep(0.05)
        output.seek(0)
        text = output.read(65536).decode("utf-8", errors="replace")
    return ProcessResult(process.returncode, text)


class _ServerProcess:
    def __init__(
        self, arguments: Sequence[str], cwd: Path, env: Mapping[str, str], log: Path
    ) -> None:
        self._log = log.open("xb")
        os.chmod(log, 0o600)
        self._process = subprocess.Popen(
            list(arguments),
            stdout=self._log,
            stderr=subprocess.STDOUT,
            **_popen_options(cwd, env),
        )

    def poll(self) -> int | None:
        return self._process.poll()

    def stop(self, timeout: float) -> bool:
        try:
            if self._process.poll() is None:
                if sys.platform == "win32":
                    _kill_tree(self._process)
                else:
                    try:
                        os.killpg(self._process.pid, signal.SIGTERM)
                    except (ProcessLookupError, PermissionError):
                        self._process.terminate()
                try:
                    self._process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    _kill_tree(self._process)
                    self._process.wait(timeout=30)
        finally:
            if sys.platform != "win32":
                # The launcher has exited; make sure no child JVM in its group outlives it.
                try:
                    os.killpg(self._process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            self._log.close()
        return self._process.poll() is not None


def _http(
    method: str,
    port: int,
    path: str,
    params: Mapping[str, str],
    headers: Mapping[str, str],
    timeout: float,
) -> tuple[int, bytes]:
    """Plain HTTP to 127.0.0.1 only; proxies are never consulted."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        query = urllib.parse.urlencode(dict(params))
        sent = {"Accept": "application/json", **dict(headers)}
        body = None
        target = path
        if method == "GET":
            target = path + ("?" + query if query else "")
        else:
            body = query.encode("ascii")
            sent["Content-Type"] = "application/x-www-form-urlencoded"
        connection.request(method, target, body=body, headers=sent)
        response = connection.getresponse()
        return response.status, response.read(MAX_RESPONSE_BYTES + 1)
    finally:
        connection.close()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _port_in_use(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def _free_disk(path: Path) -> int:
    return shutil.disk_usage(path).free


def _is_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid is not None and geteuid() == 0)


class _TrustedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> Any:
        _validate_download_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _validate_download_url(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.hostname not in _DOWNLOAD_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port not in {None, 443}
    ):
        raise ValueError("SonarQube download URL is outside SonarSource's release host")


def _download(url: str, path: Path, expected_sha256: str, expected_size: int) -> None:
    """Stream one pinned archive, verifying its exact size and published SHA-256."""
    _validate_download_url(url)
    if not re.fullmatch(r"[a-f0-9]{64}", expected_sha256):
        raise ValueError("SonarQube archive has no reviewed SHA-256 pin")
    opener = urllib.request.build_opener(https_handler(), _TrustedRedirect())
    request = urllib.request.Request(url, headers={"User-Agent": "CodeSpyglass-sonarqube-prepare"})
    digest = hashlib.sha256()
    size = 0
    deadline = time.monotonic() + DOWNLOAD_DEADLINE
    with opener.open(request, timeout=60) as response, path.open("xb") as output:
        os.chmod(path, 0o600)
        while chunk := response.read(MiB):
            size += len(chunk)
            if size > expected_size or time.monotonic() > deadline:
                raise ValueError("SonarQube download exceeded its pinned size or time limit")
            digest.update(chunk)
            output.write(chunk)
    if size != expected_size or digest.hexdigest() != expected_sha256:
        raise ValueError("SonarQube download did not match its published SHA-256")


def default_hooks() -> Hooks:
    return Hooks(
        run=_run_bounded,
        start=_ServerProcess,
        http=_http,
        sleep=time.sleep,
        clock=time.monotonic,
        free_port=_free_port,
        port_in_use=_port_in_use,
        free_disk=_free_disk,
        is_root=_is_root,
        download=_download,
    )


# ------------------------------------------------------------- archive handling


def _member(name: str, root: str | None) -> PurePosixPath | None:
    """The member path below the archive's top folder; rejects escapes and odd names."""
    if (
        "\\" in name
        or name.startswith("/")
        or any(ord(character) < 32 for character in name)
        or re.match(r"[A-Za-z]:", name)
    ):
        raise ValueError("Unsafe archive member name")
    parts = PurePosixPath(name.removeprefix("./")).parts
    if not parts or ".." in parts:
        raise ValueError("Unsafe archive member name")
    if root is not None:
        if parts[0] != root:
            raise ValueError("Archive member is outside the expected folder")
        parts = parts[1:]
    return PurePosixPath(*parts) if parts else None


def _write_member(stream: Any, target: Path, size: int, executable: bool) -> None:
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    written = 0
    with target.open("xb") as output:
        while chunk := stream.read(MiB):
            written += len(chunk)
            if written > size:
                raise ValueError("Archive member is larger than declared")
            output.write(chunk)
    os.chmod(target, 0o700 if executable else 0o600)


def _single_root(names: Iterable[str]) -> str:
    tops = {PurePosixPath(name.removeprefix("./")).parts[0] for name in names if name.strip("./")}
    if len(tops) != 1:
        raise ValueError("Archive does not have one top-level folder")
    return tops.pop()


def _extract_zip(archive: Path, root: str | None, destination: Path, budget: int) -> int:
    with zipfile.ZipFile(archive) as source:
        infos = source.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            raise ValueError("Archive has too many members")
        root = root or _single_root(info.filename for info in infos)
        total = 0
        destination.mkdir(mode=0o700, parents=True, exist_ok=True)
        for info in infos:
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ValueError("Archive contains a link")
            relative = _member(info.filename, root)
            if relative is None:
                continue
            target = destination.joinpath(*relative.parts)
            if info.is_dir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            total += info.file_size
            if total > budget:
                raise ValueError("Archive exceeds its unpacked size limit")
            with source.open(info) as stream:
                _write_member(stream, target, info.file_size, bool(mode & 0o111))
    return total


def _extract_tar(archive: Path, destination: Path, budget: int) -> int:
    """Unpack a JRE tarball; in-archive links become regular copies of their target."""
    with tarfile.open(archive, "r:gz") as source:
        members = source.getmembers()
        if len(members) > MAX_ARCHIVE_ENTRIES:
            raise ValueError("Archive has too many members")
        root = _single_root(item.name for item in members)
        destination.mkdir(mode=0o700, parents=True, exist_ok=True)
        total = 0
        links: list[tuple[PurePosixPath, tarfile.TarInfo]] = []
        for item in members:
            relative = _member(item.name, root)
            if relative is None:
                continue
            target = destination.joinpath(*relative.parts)
            if item.isdir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
            elif item.isfile():
                total += item.size
                if total > budget:
                    raise ValueError("Archive exceeds its unpacked size limit")
                stream = source.extractfile(item)
                if stream is None:
                    raise ValueError("Archive member cannot be read")
                with stream:
                    _write_member(stream, target, item.size, bool(item.mode & 0o100))
            elif item.issym() or item.islnk():
                links.append((relative, item))
            else:
                raise ValueError("Archive contains a special file")
        for relative, item in links:
            if item.issym():
                pointed = posixpath.normpath(posixpath.join(str(relative.parent), item.linkname))
            else:
                hard = _member(item.linkname, root)
                pointed = str(hard) if hard is not None else ".."
            if pointed.startswith(("..", "/")):
                raise ValueError("Archive link escapes its folder")
            origin = destination.joinpath(*PurePosixPath(pointed).parts)
            if origin.is_file() and not origin.is_symlink():
                target = destination.joinpath(*relative.parts)
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                shutil.copyfile(origin, target)
                os.chmod(target, stat.S_IMODE(origin.stat().st_mode))
    return total


def _file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(MiB):
            digest.update(chunk)
    return digest.hexdigest()


def _tree_digest(directory: Path) -> tuple[str, int, int]:
    """Digest of every installed file except SonarQube's runtime folders."""
    digest = hashlib.sha256()
    count = total = 0
    for current, directories, filenames in os.walk(directory, followlinks=False):
        relative_dir = Path(current).relative_to(directory)
        if relative_dir.parts[:1] == ("server",) and len(relative_dir.parts) == 1:
            directories[:] = [name for name in directories if name not in _RUNTIME_DIRS]
        directories.sort()
        for name in [*directories, *filenames]:
            if (Path(current) / name).is_symlink():
                raise ValueError("Installed SonarQube contains a link")
        for name in sorted(filenames):
            path = Path(current) / name
            relative = path.relative_to(directory).as_posix()
            if relative == "prepared.json":
                continue
            count += 1
            total += path.stat().st_size
            if count > MAX_ARCHIVE_ENTRIES * 2 or total > MAX_UNPACKED_BYTES * 2:
                raise ValueError("Installed SonarQube exceeds its integrity limit")
            digest.update(relative.encode() + b"\0" + _file_digest(path).encode() + b"\n")
    return digest.hexdigest(), count, total


# ------------------------------------------------------------------ installation


@dataclass(frozen=True)
class Installation:
    directory: Path
    server: Path
    scanner: Path
    application_jar: Path
    scanner_jar: Path
    bundled_java: Path | None


def install_dir(cache: Path, pin: Mapping[str, Any]) -> Path:
    stamp = hashlib.sha256(
        json.dumps(
            {
                "server": pin["server"]["sha256"],
                "scanner": pin["scanner"]["sha256"],
                "platform": _platform_key(),
            },
            sort_keys=True,
        ).encode()
    ).hexdigest()[:16]
    destination = cache / f"sonarqube-{pin['server']['version']}-{stamp}"
    if not destination.resolve().is_relative_to(cache.resolve()):
        raise ValueError("Tool cache contains an unsafe link")
    return destination


def _relative(value: object) -> PurePosixPath | None:
    if not isinstance(value, str) or not value:
        return None
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "\\" in value:
        return None
    return path


def verified_installation(cache: Path, pin: Mapping[str, Any] | None = None) -> Installation | None:
    """The prepared installation if its marker and full file digest still match."""
    pin = pin or pins()
    if pin is None:
        return None
    try:
        directory = install_dir(cache, pin)
        marker_path = directory / "prepared.json"
        if directory.is_symlink() or marker_path.is_symlink():
            return None
        with marker_path.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            return None
        marker = json.loads(raw)
        if (
            not isinstance(marker, dict)
            or marker.get("server_version") != pin["server"]["version"]
            or marker.get("scanner_version") != pin["scanner"]["version"]
        ):
            return None
        server, scanner = directory / "server", directory / "scanner"
        application = server.joinpath(*PurePosixPath(pin["server"]["application_jar"]).parts)
        scanner_jar = scanner.joinpath(*PurePosixPath(pin["scanner"]["jar"]).parts)
        if not application.is_file() or not scanner_jar.is_file():
            return None
        java_relative = _relative(marker.get("java_executable"))
        java = directory.joinpath(*java_relative.parts) if java_relative else None
        if java is not None and not java.is_file():
            return None
        digest, count, total = _tree_digest(directory)
        if (
            marker.get("tree_sha256") != digest
            or marker.get("files") != count
            or marker.get("bytes") != total
        ):
            return None
        return Installation(directory, server, scanner, application, scanner_jar, java)
    except (OSError, ValueError, TypeError, KeyError):
        return None


def _java_executable_in(directory: Path) -> Path | None:
    name = "java.exe" if sys.platform == "win32" else "java"
    for candidate in (directory / "bin" / name, directory / "Contents" / "Home" / "bin" / name):
        if candidate.is_file() and not candidate.is_symlink():
            return candidate
    return None


_JAVA_VERSION = re.compile(r'version "(\d+)(?:\.(\d+))?(?:[.\d_+-]*)"')


def parse_java_version(output: str) -> tuple[int, str] | None:
    match = _JAVA_VERSION.search(output)
    if match is None:
        return None
    major = int(match.group(1))
    if major == 1 and match.group(2):
        major = int(match.group(2))
    text = match.group(0)[len('version "') : -1]
    return major, text[:40]


def _java_env(workspace: Path, java: Path) -> dict[str, str]:
    home = workspace / "home"
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = workspace / "tmp"
    temporary.mkdir(mode=0o700, parents=True, exist_ok=True)
    java_home = java.parent.parent
    system_path = (
        str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32")
        if sys.platform == "win32"
        else "/usr/bin:/bin"
    )
    env = {
        "PATH": str(java.parent) + os.pathsep + system_path,
        "HOME": str(home),
        "USERPROFILE": str(home),
        "TMPDIR": str(temporary),
        "TEMP": str(temporary),
        "TMP": str(temporary),
        "JAVA_HOME": str(java_home),
        "SONAR_JAVA_PATH": str(java),
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "NO_COLOR": "1",
    }
    if sys.platform == "win32":
        for key in ("SystemRoot", "WINDIR", "SystemDrive", "ProgramData", "LOCALAPPDATA"):
            if key in os.environ:
                env[key] = os.environ[key]
        env["LOCALAPPDATA"] = str(home)
    return env


@dataclass
class JavaChoice:
    executable: Path | None
    status: str
    major: int | None
    version: str | None
    source: str | None
    reason: str | None


def find_java(installation: Installation | None, hooks: Hooks, workspace: Path) -> JavaChoice:
    """Prefer the pinned bundled JRE, then JAVA_HOME, then java on PATH."""
    pin = pins() or {"java": {"minimum_major": 21}}
    minimum = int(pin["java"]["minimum_major"])
    candidates: list[tuple[str, Path]] = []
    if installation is not None and installation.bundled_java is not None:
        candidates.append(("bundled", installation.bundled_java))
    java_home = hooks.environ.get("JAVA_HOME")
    if java_home:
        executable = Path(java_home) / "bin" / ("java.exe" if sys.platform == "win32" else "java")
        candidates.append(("JAVA_HOME", executable))
    on_path = hooks.which("java")
    if on_path:
        candidates.append(("PATH", Path(on_path)))
    older: list[int] = []
    for source, executable in candidates:
        try:
            if not executable.is_file():
                continue
            result = hooks.run(
                [str(executable), "-version"],
                workspace,
                _java_env(workspace, executable),
                JAVA_PROBE_TIMEOUT,
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        parsed = parse_java_version(result.output) if result.returncode == 0 else None
        if parsed is None:
            continue
        major, version = parsed
        if major < minimum:
            older.append(major)
            continue
        return JavaChoice(executable, "found", major, version, source, None)
    if older:
        return JavaChoice(
            None,
            "too_old",
            max(older),
            None,
            None,
            f"SonarQube not run: Java {minimum} or newer is required; found Java {max(older)}. "
            f"Set JAVA_HOME to a Java {minimum} or 25 installation (a user-folder JDK needs no "
            "administrator access).",
        )
    return JavaChoice(
        None,
        "missing",
        None,
        None,
        None,
        f"SonarQube not run: Java {minimum} or newer not found. The prepared SonarQube "
        "has no bundled Java for this platform, and neither JAVA_HOME nor PATH provides one.",
    )


def prepare(
    cache: Path,
    *,
    hooks: Hooks | None = None,
    pin: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Explicit download/verify/unpack step; never called by a scan."""
    hooks = hooks or default_hooks()
    pin = pin or pins()
    result: dict[str, Any] = {
        "id": TOOL_ID,
        "version": pin["server"]["version"] if pin else None,
        "scanner_version": pin["scanner"]["version"] if pin else None,
        "status": "failed",
        "executable": None,
        "reason": None,
        "java": None,
        "download_bytes": (pin["server"]["size_bytes"] + pin["scanner"]["size_bytes"])
        if pin
        else None,
    }
    if pin is None:
        result["reason"] = "No reviewed SonarQube pin is packaged with this CodeSpyglass build."
        return result
    try:
        existing = verified_installation(cache, pin)
        if existing is not None:
            result.update(
                status="ready",
                executable=str(existing.directory),
                java="bundled Java 21" if existing.bundled_java else "host Java 21 or newer needed",
            )
            return result
        if hooks.environ.get("CODESPYGLASS_OFFLINE") == "1":
            result["reason"] = (
                "Offline setup requires a prepared, verified SonarQube; no download was attempted."
            )
            return result
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        if hooks.free_disk(cache) < MIN_FREE_PREPARE_BYTES:
            result["reason"] = (
                f"SonarQube preparation needs about {MIN_FREE_PREPARE_BYTES // GiB} GiB of free "
                "space in the tool cache; nothing was downloaded."
            )
            return result
        destination = install_dir(cache, pin)
        with tempfile.TemporaryDirectory(prefix=".prepare-sonarqube-", dir=cache) as work:
            workspace = Path(work)
            staged = workspace / "install"
            staged.mkdir(mode=0o700)
            server_archive = workspace / "server.zip"
            server = pin["server"]
            hooks.download(server["url"], server_archive, server["sha256"], server["size_bytes"])
            _extract_zip(server_archive, server["root"], staged / "server", MAX_UNPACKED_BYTES)
            server_archive.unlink()
            scanner = pin["scanner"]
            scanner_archive = workspace / "scanner.zip"
            hooks.download(
                scanner["url"], scanner_archive, scanner["sha256"], scanner["size_bytes"]
            )
            _extract_zip(scanner_archive, scanner["root"], staged / "scanner", 256 * MiB)
            scanner_archive.unlink()
            for required in (
                staged / "server" / PurePosixPath(server["application_jar"]),
                staged / "scanner" / PurePosixPath(scanner["jar"]),
            ):
                if not required.is_file():
                    raise ValueError("Pinned SonarQube archive is missing an expected file")
            java_relative = _prepare_bundled_java(staged, pin, hooks, workspace)
            digest, count, total = _tree_digest(staged)
            marker = {
                "server_version": server["version"],
                "scanner_version": scanner["version"],
                "tree_sha256": digest,
                "files": count,
                "bytes": total,
                "java_executable": java_relative,
            }
            (staged / "prepared.json").write_text(json.dumps(marker, sort_keys=True))
            if destination.exists():
                if destination.is_symlink():
                    raise ValueError("Prepared SonarQube destination is an unsafe link")
                shutil.rmtree(destination)
            staged.replace(destination)
        ready = verified_installation(cache, pin)
        if ready is None:
            raise ValueError("Prepared SonarQube failed its integrity check")
        result.update(
            status="ready",
            executable=str(ready.directory),
            java="bundled Java 21" if ready.bundled_java else "host Java 21 or newer needed",
            installed_bytes=total,
        )
    except (OSError, ValueError, TypeError, KeyError, tarfile.TarError, zipfile.BadZipFile):
        result["reason"] = (
            "SonarQube preparation failed or is unsupported; no project commands were run. "
            "Check disk space and HTTPS access to binaries.sonarsource.com."
        )
    return result


def _prepare_bundled_java(
    staged: Path, pin: Mapping[str, Any], hooks: Hooks, workspace: Path
) -> str | None:
    """Unpack SonarSource's bundled Temurin JRE for this platform when it has one."""
    entry = pin["server"].get("bundled_jres", {}).get(_platform_key())
    if not isinstance(entry, dict):
        return None
    member = _relative(entry.get("member"))
    if member is None:
        return None
    archive = staged / "server" / member
    target = staged / "jre"
    try:
        if not archive.is_file():
            return None
        if entry.get("archive") == "zip":
            _extract_zip(archive, None, target, 512 * MiB)
        elif entry.get("archive") == "tar.gz":
            _extract_tar(archive, target, 512 * MiB)
        else:
            return None
        java = _java_executable_in(target)
        if java is None:
            raise ValueError("Bundled Java has no launcher")
        probe = hooks.run(
            [str(java), "-version"], workspace, _java_env(workspace, java), JAVA_PROBE_TIMEOUT
        )
        parsed = parse_java_version(probe.output) if probe.returncode == 0 else None
        if parsed is None or parsed[0] < int(pin["java"]["minimum_major"]):
            raise ValueError("Bundled Java did not report a supported version")
        return java.relative_to(staged).as_posix()
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile, subprocess.SubprocessError):
        shutil.rmtree(target, ignore_errors=True)
        return None


def recommendation(files: Sequence[DiscoveredFile], cache: Path) -> dict[str, Any] | None:
    """Opt-in guided-setup entry when Community Build covers some of these files."""
    pin = pins()
    if pin is None:
        return None
    covered = sum(
        _language_of(item.relative_path)[2] in {_FROM_SOURCE, _WITHOUT_BINARIES} for item in files
    )
    if not covered:
        return None
    installation = verified_installation(cache, pin)
    return {
        "id": TOOL_ID,
        "label": LABEL,
        "reason": "Files in languages SonarQube Community Build analyses were found.",
        "version": pin["server"]["version"],
        "matching_files": covered,
        "license": pin["server"].get("license"),
        "homepage": pin["server"].get("homepage"),
        "network": "One-time download of about 0.9 GB from SonarSource during setup; the scan "
        "runs a local server on 127.0.0.1 with telemetry and update checks off.",
        "install_hint": "Download the pinned SonarQube Community Build and SonarScanner into "
        "CodeSpyglass's private cache.",
        "resources": "Opt-in and heavy: needs Java 21 (bundled for most platforms), about 4 GB "
        "of free memory, about 1 GB of disk for the tool plus up to 3 GB while it runs, and "
        "several minutes per scan.",
        "opt_in": True,
        "prepared": installation is not None,
        "executable": str(installation.directory) if installation else None,
    }


# ------------------------------------------------------------------- the run


def _language_of(relative: str) -> tuple[str | None, str | None, str | None]:
    name = PurePosixPath(relative).name
    if is_dockerfile_name(name):
        return _DOCKER
    row = _LANGUAGES.get(PurePosixPath(relative).suffix.lower())
    return row if row is not None else (None, None, None)


def _empty_block(pin: Mapping[str, Any] | None) -> dict[str, Any]:
    server = (pin or {}).get("server", {})
    scanner = (pin or {}).get("scanner", {})
    return {
        "contract_version": CONTRACT_VERSION,
        "status": "skipped",
        "reason": None,
        "tool": {
            "name": LABEL,
            "edition": "Community Build",
            "version": server.get("version"),
            "reported_version": None,
            "scanner": "SonarScanner CLI",
            "scanner_version": scanner.get("version"),
            "license": server.get("license"),
            "analyzer_license": server.get("analyzer_license"),
            "homepage": server.get("homepage"),
        },
        "java": {"status": "not_checked", "major": None, "version": None, "source": None},
        "rule_set": {
            "basis": "Built-in default quality profiles and quality gate of the pinned release; "
            "no project SonarQube configuration was loaded.",
            "quality_profiles": [],
            "quality_gate": None,
        },
        "quality_gate": {"status": "not_available", "conditions": []},
        "ratings": {
            "basis": None,
            "reliability": None,
            "security": None,
            "maintainability": None,
            "security_review": None,
        },
        "metrics": {},
        "coverage": {
            "status": "not_available",
            "percent": None,
            "report_files": 0,
            "note": "No coverage report was found in the selected files, so coverage is not "
            "available (not zero).",
        },
        "languages": [],
        "issues": {
            "total": None,
            "severity_scale": None,
            "by_severity": {},
            "by_type": {},
            "by_software_quality": {},
            "by_language": {},
            "top_rules": [],
            "rows": [],
            "row_limit": ISSUE_ROW_LIMIT,
            "rows_complete": True,
        },
        "analysis_warnings": [],
        "snapshot": {
            "matched_files": None,
            "supplied_files": 0,
            "omitted_files": None,
            "skipped_needs_build_files": 0,
            "omitted_by_policy": 0,
            "skipped": [],
            "skipped_total": 0,
            "skipped_row_limit": SKIPPED_ROW_LIMIT,
        },
        "timings": {
            "server_start_seconds": None,
            "analysis_seconds": None,
            "compute_seconds": None,
            "total_seconds": 0.0,
        },
        "cleanup": "not_started",
        "data_handling": list(DATA_HANDLING),
        "edition_limits": list(EDITION_LIMITS),
        "comparison_notes": list(COMPARISON_NOTES),
        "limitations": [],
    }


def empty_block(status: str, reason: str) -> dict[str, Any]:
    """A section record for a run that produced no SonarQube data."""
    block = _empty_block(pins())
    block.update(status=status, reason=reason)
    return block


class _Api:
    def __init__(self, hooks: Hooks, port: int, headers: Mapping[str, str]) -> None:
        self._hooks = hooks
        self._port = port
        self._headers = dict(headers)

    def get(self, path: str, params: Mapping[str, str | int] | None = None) -> Any:
        try:
            status, body = self._hooks.http(
                "GET",
                self._port,
                path,
                {key: str(value) for key, value in (params or {}).items()},
                self._headers,
                HTTP_TIMEOUT,
            )
        except (OSError, http.client.HTTPException) as exc:
            raise SonarQubeError("failed", "The local SonarQube server did not respond.") from exc
        if status != 200 or len(body) > MAX_RESPONSE_BYTES:
            raise _HttpStatus(status)
        try:
            return json.loads(body)
        except (ValueError, UnicodeDecodeError) as exc:
            raise SonarQubeError(
                "failed", "The local SonarQube server returned unreadable data."
            ) from exc

    def get_text(self, path: str) -> str:
        status, body = self._hooks.http("GET", self._port, path, {}, self._headers, HTTP_TIMEOUT)
        if status != 200:
            raise _HttpStatus(status)
        return body[:200].decode("ascii", errors="replace").strip()

    def post(
        self, path: str, params: Mapping[str, str], headers: Mapping[str, str]
    ) -> tuple[int, bytes]:
        try:
            return self._hooks.http("POST", self._port, path, params, headers, HTTP_TIMEOUT)
        except (OSError, http.client.HTTPException) as exc:
            raise SonarQubeError("failed", "The local SonarQube server did not respond.") from exc


class _HttpStatus(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


def _number(value: object) -> int | float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        try:
            number = float(value)
        except ValueError:
            return None
        if not math.isfinite(number):
            return None
        return int(number) if number.is_integer() and "." not in value else number
    return None


def rating_letter(value: object) -> str | None:
    number = _number(value)
    if number is None:
        return None
    index = round(float(number))
    return "ABCDE"[index - 1] if 1 <= index <= 5 else None


def _plain(value: object, limit: int = 120) -> str | None:
    if not isinstance(value, str):
        return None
    text = "".join(character for character in value if character.isprintable()).strip()
    return text[:limit] or None


def _counts(values: object, allowed: Callable[[str], bool]) -> dict[str, int]:
    result: dict[str, int] = {}
    if isinstance(values, list):
        for item in values:
            if not isinstance(item, dict):
                continue
            key, count = item.get("val"), item.get("count")
            if isinstance(key, str) and allowed(key) and type(count) is int and count >= 0:
                result[key] = count
    return result


@dataclass
class _Session:
    root: Path
    files: Sequence[DiscoveredFile]
    cache: Path
    max_files: int
    max_bytes: int
    hooks: Hooks
    pin: Mapping[str, Any]
    block: dict[str, Any]
    record: dict[str, Any]
    credentials: list[str] = field(default_factory=list)
    workspace: Path | None = None
    server: ServerHandle | None = None
    port: int | None = None
    auth: dict[str, str] = field(default_factory=dict)
    snapshot_files: frozenset[str] = frozenset()
    partial: list[str] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)

    # -- orchestration
    def execute(self) -> None:
        installation = verified_installation(self.cache, self.pin)
        if installation is None:
            raise SonarQubeError(
                "skipped",
                "SonarQube not run: SonarQube Community Build is not prepared or failed its "
                "integrity check. Run `codespyglass tools prepare sonarqube` (about 0.9 GB "
                "download); no download was attempted.",
            )
        if self.hooks.is_root():
            raise SonarQubeError(
                "skipped",
                "SonarQube not run: its embedded Elasticsearch refuses to run as the root user. "
                "Run CodeSpyglass as an ordinary user.",
            )
        temporary = Path(tempfile.gettempdir())
        if self.hooks.free_disk(temporary) < MIN_FREE_RUN_BYTES:
            raise SonarQubeError(
                "skipped",
                f"SonarQube not run: it needs about {MIN_FREE_RUN_BYTES // GiB} GiB free in the "
                "temporary folder for its server data and analysis files.",
            )
        eligible = self._plan_inputs()
        self.workspace = Path(tempfile.mkdtemp(prefix="codespyglass-sonarqube-"))
        os.chmod(self.workspace, 0o700)
        self.block["cleanup"] = "pending"
        java = find_java(installation, self.hooks, self.workspace)
        self.block["java"] = {
            "status": java.status,
            "major": java.major,
            "version": java.version,
            "source": java.source,
        }
        if java.executable is None:
            raise SonarQubeError("skipped", java.reason or "SonarQube not run: Java not found.")
        supported = self.pin["java"].get("supported_majors") or []
        if java.major not in supported:
            self.block["limitations"].append(
                f"Java {java.major} is newer than the versions SonarSource lists for this "
                f"release ({', '.join(str(item) for item in supported)})."
            )
        if not eligible:
            raise SonarQubeError(
                "skipped", "SonarQube not run: no eligible regular text files were selected."
            )
        snapshot = self._snapshot(eligible)
        started = self.hooks.clock()
        self._start_server(installation, java.executable)
        self.block["timings"]["server_start_seconds"] = round(self.hooks.clock() - started, 3)
        self._credentials()
        started = self.hooks.clock()
        task = self._scan(installation, java.executable, snapshot)
        self.block["timings"]["analysis_seconds"] = round(self.hooks.clock() - started, 3)
        started = self.hooks.clock()
        self._wait_for_task(task)
        self.block["timings"]["compute_seconds"] = round(self.hooks.clock() - started, 3)
        self._read_results()

    def _plan_inputs(self) -> list[DiscoveredFile]:
        languages: dict[str, dict[str, Any]] = {}
        eligible = []
        needs_build = policy = 0
        for item in self.files:
            label, key, state = _language_of(item.relative_path)
            if label is not None and state is not None:
                row = languages.setdefault(
                    label,
                    {"language": label, "key": key, "files": 0, "coverage": state, "ncloc": None},
                )
                row["files"] += 1
            if PurePosixPath(item.relative_path).name.lower() in _POLICY_NAMES:
                policy += 1
                self.skipped.append((item.relative_path, "policy"))
                continue
            if state == _NEEDS_BUILD:
                needs_build += 1
                self.skipped.append((item.relative_path, _NEEDS_BUILD))
                continue
            eligible.append(item)
        self.block["languages"] = sorted(languages.values(), key=lambda row: -row["files"])
        self._record_skipped(self.skipped)
        self.block["snapshot"].update(
            matched_files=len(self.files),
            skipped_needs_build_files=needs_build,
            omitted_by_policy=policy,
        )
        if needs_build:
            self.partial.append(
                f"{needs_build:,} C#/VB.NET files were skipped because they need a build."
            )
        not_covered = sum(
            row["files"] for row in languages.values() if row["coverage"] == _NOT_IN_EDITION
        )
        if not_covered:
            self.partial.append(
                f"{not_covered:,} files are in languages Community Build does not analyse."
            )
        return eligible

    def _snapshot(self, eligible: list[DiscoveredFile]) -> Any:
        from codespyglass.optional_tools import _omission_reason, _snapshot

        assert self.workspace is not None
        snapshot = _snapshot(
            self.root,
            TOOL_ID,
            self.workspace,
            eligible,
            max_files=self.max_files,
            max_bytes=self.max_bytes,
        )
        self.snapshot_files = frozenset(snapshot.files)
        self.block["snapshot"].update(
            supplied_files=len(snapshot.files),
            omitted_files=snapshot.omitted,
        )
        # Supplied files in a language Community Build does not analyse count as skipped too.
        unanalysed = [
            (path, _NOT_IN_EDITION)
            for path in sorted(snapshot.files)
            if _language_of(path)[2] == _NOT_IN_EDITION
        ]
        self._record_skipped([*self.skipped, *snapshot.skipped, *unanalysed])
        self.record.update(
            matched_files=len(self.files),
            scanned_files=len(snapshot.files),
            omitted_files=snapshot.omitted
            + self.block["snapshot"]["skipped_needs_build_files"]
            + self.block["snapshot"]["omitted_by_policy"],
            excluded_binary_files=snapshot.binary_files,
            snapshot_limits={
                "max_files": self.max_files,
                "max_file_bytes": 2 * MiB,
                "max_snapshot_bytes": self.max_bytes,
            },
            snapshot_bytes=snapshot.copied_bytes,
            omitted_by_limit=dict(snapshot.omitted_by_limit),
            omitted_by_policy=snapshot.omitted_by_policy
            + self.block["snapshot"]["omitted_by_policy"],
            unreadable_files=snapshot.unreadable,
            first_party_coverage_percent=snapshot.first_party_coverage_percent,
        )
        if not snapshot.files:
            raise SonarQubeError(
                "skipped", "SonarQube not run: no eligible regular text files could be copied."
            )
        if reason := _omission_reason(snapshot, False):
            self.partial.append(reason)
        return snapshot

    def _record_skipped(self, rows: list[tuple[str, str]]) -> None:
        """List skipped paths with their cause, grouped by cause, up to the row limit."""
        order = {reason: index for index, reason in enumerate(SKIP_REASONS)}
        ranked = sorted(rows, key=lambda row: (order.get(row[1], len(order)), row[0]))
        self.block["snapshot"].update(
            skipped=[
                {"path": path, "reason": reason} for path, reason in ranked[:SKIPPED_ROW_LIMIT]
            ],
            skipped_total=len(ranked),
        )

    # -- server lifecycle
    def _start_server(self, installation: Installation, java: Path) -> None:
        assert self.workspace is not None
        last = "SonarQube's server did not start."
        for attempt in range(PORT_ATTEMPTS):
            web = self._pick_port(set())
            database = self._pick_port({web})
            properties = {
                "sonar.web.host": "127.0.0.1",
                "sonar.web.port": str(web),
                "sonar.search.host": "127.0.0.1",
                "sonar.search.port": "0",
                "sonar.embeddedDatabase.port": str(database),
                # A fresh folder set per attempt, so a failed start leaves nothing behind
                # for the next one; the whole workspace is deleted afterwards.
                "sonar.path.data": str(self.workspace / f"server-data-{attempt}"),
                "sonar.path.temp": str(self.workspace / f"server-temp-{attempt}"),
                "sonar.path.logs": str(self.workspace / f"server-logs-{attempt}"),
                "sonar.telemetry.enable": "false",
                "sonar.updatecenter.activate": "false",
            }
            arguments = [
                str(java),
                *_SERVER_JVM_FLAGS,
                "-jar",
                str(installation.application_jar),
                *[f"-D{key}={value}" for key, value in properties.items()],
            ]
            log = self.workspace / f"server-{attempt}.log"
            self.server = self.hooks.start(
                arguments, installation.server, _java_env(self.workspace, java), log
            )
            self.port = web
            state = self._wait_until_up()
            if state == "up":
                return
            self.server.stop(SHUTDOWN_TIMEOUT)
            self.server = None
            if state == "timeout":
                raise SonarQubeError(
                    "failed",
                    f"SonarQube's server did not become ready within {int(STARTUP_TIMEOUT // 60)} "
                    "minutes; it was stopped. Check free memory (about 4 GB is needed).",
                )
            last = "SonarQube's server exited during startup" + (
                " (a port may have been taken); retried on new ports." if attempt else "."
            )
        raise SonarQubeError("failed", last + " The server could not be started.")

    def _pick_port(self, taken: set[int]) -> int:
        for _ in range(20):
            port = self.hooks.free_port()
            if port not in taken and 1024 <= port <= 65535 and not self.hooks.port_in_use(port):
                return port
        raise SonarQubeError("failed", "No free loopback port was found for the SonarQube server.")

    def _wait_until_up(self) -> str:
        assert self.server is not None and self.port is not None
        deadline = self.hooks.clock() + STARTUP_TIMEOUT
        api = _Api(self.hooks, self.port, {})
        expected = self.pin["server"]["version"]
        while self.hooks.clock() < deadline:
            if self.server.poll() is not None:
                return "exited"
            try:
                status = api.get("/api/system/status")
            except (SonarQubeError, _HttpStatus):
                status = None
            if (
                isinstance(status, dict)
                and status.get("status") == "UP"
                and self.server.poll() is None
            ):
                if status.get("version") != expected:
                    # Something else answered on this port; never send credentials to it.
                    raise SonarQubeError(
                        "failed",
                        "An unexpected service answered on the SonarQube port; the run stopped "
                        "before sending credentials.",
                    )
                self.block["tool"]["reported_version"] = expected
                return "up"
            self.hooks.sleep(POLL_INTERVAL)
        return "timeout"

    def _credentials(self) -> None:
        assert self.port is not None
        api = _Api(self.hooks, self.port, {})
        password = secrets.token_urlsafe(24) + "aA1!"
        self.credentials.append(password)
        default = "Basic " + base64.b64encode(b"admin:admin").decode("ascii")
        status, _ = api.post(
            "/api/users/change_password",
            {"login": "admin", "previousPassword": "admin", "password": password},
            {"Authorization": default},
        )
        if status not in {200, 204}:
            raise SonarQubeError(
                "failed",
                "The throw-away SonarQube server did not accept the one-time administrator setup.",
            )
        basic = base64.b64encode(f"admin:{password}".encode()).decode("ascii")
        self.credentials.append(basic)
        status, body = api.post(
            "/api/user_tokens/generate",
            {"name": "codespyglass-" + secrets.token_hex(4)},
            {"Authorization": "Basic " + basic},
        )
        token = None
        if status == 200:
            try:
                token = json.loads(body).get("token")
            except (ValueError, AttributeError):
                token = None
        if not isinstance(token, str) or not token:
            raise SonarQubeError("failed", "The throw-away SonarQube server did not issue a token.")
        self.credentials.append(token)
        self.auth = {"Authorization": "Bearer " + token}
        status, _ = api.post(
            "/api/projects/create",
            {"project": PROJECT_KEY, "name": "CodeSpyglass snapshot"},
            self.auth,
        )
        if status != 200:
            raise SonarQubeError("failed", "The SonarQube analysis project could not be created.")

    # -- analysis
    def _scan(self, installation: Installation, java: Path, snapshot: Any) -> str:
        assert self.workspace is not None and self.port is not None
        source = Path(snapshot.directory)
        report_task = self.workspace / "report-task.txt"
        properties = {
            "sonar.host.url": f"http://127.0.0.1:{self.port}",
            "sonar.projectKey": PROJECT_KEY,
            "sonar.projectName": "CodeSpyglass snapshot",
            "sonar.projectBaseDir": str(source),
            "sonar.sources": ".",
            "sonar.sourceEncoding": "UTF-8",
            "sonar.scm.disabled": "true",
            "sonar.scanner.skipJreProvisioning": "true",
            "sonar.scanner.javaExePath": str(java),
            "sonar.userHome": str(self.workspace / "scanner-home"),
            "sonar.working.directory": str(self.workspace / "scanner-work"),
            "sonar.scanner.metadataFilePath": str(report_task),
            "sonar.qualitygate.wait": "false",
        }
        if any(path.lower().endswith(".java") for path in snapshot.files):
            empty = self.workspace / "no-compiled-classes"
            empty.mkdir(mode=0o700, exist_ok=True)
            properties["sonar.java.binaries"] = str(empty)
            self.partial.append(
                "Java was analysed without compiled classes, so some Java rules were reduced."
            )
        reports: dict[str, list[str]] = {}
        for path in sorted(snapshot.files):
            key = _COVERAGE_REPORTS.get(PurePosixPath(path).name.lower())
            if key and len(reports.setdefault(key, [])) < 20:
                reports[key].append(path)
        for key, paths in reports.items():
            properties[key] = ",".join(paths)
        self.block["coverage"]["report_files"] = sum(len(paths) for paths in reports.values())
        arguments = [
            str(java),
            "-Djava.awt.headless=true",
            SCANNER_HEAP,
            "-classpath",
            str(installation.scanner_jar),
            f"-Dscanner.home={installation.scanner}",
            f"-Dproject.home={source}",
            "org.sonarsource.scanner.cli.Main",
            *[f"-D{key}={value}" for key, value in properties.items()],
        ]
        env = _java_env(self.workspace, java)
        env["SONAR_TOKEN"] = self.auth["Authorization"].removeprefix("Bearer ")
        env["SONAR_USER_HOME"] = str(self.workspace / "scanner-home")
        result = self.hooks.run(arguments, self.workspace, env, SCANNER_TIMEOUT)
        self.record["exit_code"] = result.returncode
        if result.failure == "time":
            raise SonarQubeError(
                "failed",
                f"SonarScanner exceeded its {int(SCANNER_TIMEOUT // 60)}-minute limit and was "
                "stopped; no SonarQube results were read.",
            )
        if result.failure or result.returncode != 0:
            raise SonarQubeError(
                "failed",
                "SonarScanner did not complete successfully"
                + (f" (exit code {result.returncode})" if result.returncode is not None else "")
                + "; its output was not retained.",
            )
        try:
            with report_task.open("rb") as stream:
                text = stream.read(65537).decode("utf-8", errors="replace")
        except OSError as exc:
            raise SonarQubeError(
                "failed", "SonarScanner finished without reporting an analysis task."
            ) from exc
        for line in text.splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "ceTaskId" and _TASK_ID.fullmatch(value.strip()):
                return value.strip()
        raise SonarQubeError("failed", "SonarScanner finished without reporting an analysis task.")

    def _wait_for_task(self, task: str) -> None:
        assert self.port is not None
        api = _Api(self.hooks, self.port, self.auth)
        deadline = self.hooks.clock() + COMPUTE_TIMEOUT
        while True:
            try:
                payload = api.get("/api/ce/task", {"id": task, "additionalFields": "warnings"})
            except _HttpStatus as exc:
                raise SonarQubeError(
                    "failed", "SonarQube's compute engine task could not be read."
                ) from exc
            details = payload.get("task") if isinstance(payload, dict) else None
            status = details.get("status") if isinstance(details, dict) else None
            if status == "SUCCESS":
                assert isinstance(details, dict)
                self._warnings(details.get("warnings"))
                return
            if status in {"FAILED", "CANCELED"}:
                raise SonarQubeError(
                    "failed",
                    f"SonarQube's compute engine reported the analysis as {str(status).lower()}; "
                    "no results were read.",
                )
            if self.hooks.clock() > deadline:
                raise SonarQubeError(
                    "failed",
                    f"SonarQube's compute engine did not finish within "
                    f"{int(COMPUTE_TIMEOUT // 60)} minutes; no results were read.",
                )
            self.hooks.sleep(POLL_INTERVAL)

    def _warnings(self, values: object) -> None:
        if not isinstance(values, list):
            return
        owned: list[str] = []
        unmatched = 0
        for value in values[:200]:
            if not isinstance(value, str):
                continue
            text = next((message for pattern, message in _WARNINGS if pattern.search(value)), None)
            if text is None:
                unmatched += 1
            elif text not in owned:
                owned.append(text)
        if unmatched:
            owned.append(
                f"SonarQube reported {unmatched:,} other analysis warning(s); their text was "
                "not retained."
            )
        self.block["analysis_warnings"] = owned

    # -- result reads (GET only)
    def _read_results(self) -> None:
        assert self.port is not None
        api = _Api(self.hooks, self.port, self.auth)
        steps: tuple[tuple[str, Callable[[_Api], None]], ...] = (
            ("version", self._read_version),
            ("measures", self._read_measures),
            ("quality gate", self._read_gate),
            ("quality profiles", self._read_profiles),
            ("issues", self._read_issues),
        )
        for name, step in steps:
            try:
                step(api)
            except (_HttpStatus, SonarQubeError, KeyError, TypeError, ValueError, AttributeError):
                self.partial.append(f"SonarQube {name} could not be read.")

    def _read_version(self, api: _Api) -> None:
        text = api.get_text("/api/server/version")
        if re.fullmatch(r"[0-9][0-9A-Za-z.+-]{0,40}", text):
            self.block["tool"]["reported_version"] = text

    def _read_measures(self, api: _Api) -> None:
        available: set[str] = set()
        for page in range(1, 5):
            payload = api.get("/api/metrics/search", {"ps": 500, "p": page})
            defined = payload.get("metrics", []) if isinstance(payload, dict) else []
            available.update(
                item["key"]
                for item in defined
                if isinstance(item, dict) and isinstance(item.get("key"), str)
            )
            total = payload.get("total") if isinstance(payload, dict) else None
            if not isinstance(total, int) or page * 500 >= total:
                break
        wanted = [key for key in METRIC_KEYS if key in available]
        values: dict[str, Any] = {}
        for start in range(0, len(wanted), 15):
            payload = api.get(
                "/api/measures/component",
                {"component": PROJECT_KEY, "metricKeys": ",".join(wanted[start : start + 15])},
            )
            for measure in payload.get("component", {}).get("measures", []):
                if not isinstance(measure, dict):
                    continue
                key = measure.get("metric")
                if key in METRIC_KEYS and "value" in measure:
                    values[key] = measure["value"]
        metrics: dict[str, Any] = {}
        for key, value in values.items():
            if key == "alert_status":
                continue
            if key == "ncloc_language_distribution":
                self._language_lines(value)
                continue
            number = _number(value)
            if number is not None:
                metrics[key] = number
        self.block["metrics"] = metrics
        mqr = any(key.startswith("software_quality_") for key in values)
        ratings = self.block["ratings"]
        ratings["basis"] = "multi_quality_rules" if mqr else "standard_experience"
        for name, (mqr_key, legacy_key) in _RATING_KEYS.items():
            ratings[name] = rating_letter(
                values.get(mqr_key if mqr else legacy_key)
            ) or rating_letter(values.get(legacy_key))
        coverage = self.block["coverage"]
        if coverage["report_files"] and _number(values.get("coverage")) is not None:
            coverage.update(
                status="measured",
                percent=_number(values["coverage"]),
                note="Coverage imported from the coverage report(s) found in the selected files.",
            )
        elif coverage["report_files"]:
            coverage["note"] = (
                "A coverage report was found but SonarQube did not import a coverage value; "
                "coverage is not available."
            )
        if coverage["status"] != "measured":
            # Without an imported report SonarQube's coverage value is not a measurement.
            for key in ("coverage", "lines_to_cover", "uncovered_lines"):
                metrics.pop(key, None)

    def _language_lines(self, value: object) -> None:
        if not isinstance(value, str):
            return
        lines: dict[str, int] = {}
        for part in value.split(";")[:100]:
            key, _, count = part.partition("=")
            number = _number(count)
            if _LANGUAGE_KEY.fullmatch(key) and isinstance(number, int):
                lines[key] = number
        rows = self.block["languages"]
        for row in rows:
            if row.get("key") in lines:
                row["ncloc"] = lines.pop(row["key"])
        for key, measured in sorted(lines.items()):
            rows.append(
                {
                    "language": key,
                    "key": key,
                    "files": None,
                    "coverage": "measured_only",
                    "ncloc": measured,
                }
            )

    def _read_gate(self, api: _Api) -> None:
        payload = api.get("/api/qualitygates/project_status", {"projectKey": PROJECT_KEY})
        project = payload.get("projectStatus", {})
        status = project.get("status")
        conditions = []
        for condition in project.get("conditions", [])[:50]:
            if not isinstance(condition, dict) or not _METRIC_KEY.fullmatch(
                str(condition.get("metricKey", ""))
            ):
                continue
            conditions.append(
                {
                    "metric": condition["metricKey"],
                    "status": condition.get("status")
                    if condition.get("status") in _GATE_STATES
                    else None,
                    "comparator": condition.get("comparator")
                    if condition.get("comparator") in {"GT", "LT"}
                    else None,
                    "threshold": _number(condition.get("errorThreshold")),
                    "actual": _number(condition.get("actualValue")),
                }
            )
        self.block["quality_gate"] = {
            "status": status if status in _GATE_STATES else "not_available",
            "conditions": conditions,
        }
        try:
            gate = api.get("/api/qualitygates/get_by_project", {"project": PROJECT_KEY})
            self.block["rule_set"]["quality_gate"] = _plain(gate.get("qualityGate", {}).get("name"))
        except (_HttpStatus, SonarQubeError, AttributeError):
            pass

    def _read_profiles(self, api: _Api) -> None:
        payload = api.get("/api/qualityprofiles/search", {"project": PROJECT_KEY})
        profiles = []
        for item in payload.get("profiles", [])[:60]:
            if not isinstance(item, dict):
                continue
            profiles.append(
                {
                    "language": _plain(item.get("languageName") or item.get("language"), 60),
                    "name": _plain(item.get("name"), 100),
                    "active_rules": item.get("activeRuleCount")
                    if type(item.get("activeRuleCount")) is int
                    else None,
                    "built_in": item.get("isBuiltIn") is True,
                }
            )
        self.block["rule_set"]["quality_profiles"] = profiles

    def _read_issues(self, api: _Api) -> None:
        base = {"components": PROJECT_KEY}
        try:
            first = api.get(
                "/api/issues/search",
                {
                    **base,
                    "ps": 1,
                    "facets": "impactSeverities,impactSoftwareQualities,severities,types,languages,rules",
                },
            )
        except _HttpStatus:
            first = api.get(
                "/api/issues/search",
                {**base, "ps": 1, "facets": "severities,types,languages,rules"},
            )
        paging = first.get("paging", {})
        total = paging.get("total", first.get("total"))
        if type(total) is not int or total < 0:
            raise ValueError("issue total")
        facets = {
            facet.get("property"): facet.get("values")
            for facet in first.get("facets", [])
            if isinstance(facet, dict)
        }
        impact = facets.get("impactSeverities") is not None
        scale = _IMPACT_SEVERITIES if impact else _LEGACY_SEVERITIES
        issues = self.block["issues"]
        issues["total"] = total
        issues["severity_scale"] = "impact" if impact else "legacy"
        issues["by_severity"] = _counts(
            facets.get("impactSeverities" if impact else "severities"), lambda key: key in scale
        )
        issues["by_type"] = _counts(facets.get("types"), lambda key: key in _ISSUE_TYPES)
        issues["by_software_quality"] = _counts(
            facets.get("impactSoftwareQualities"), lambda key: key in _SOFTWARE_QUALITIES
        )
        issues["by_language"] = _counts(
            facets.get("languages"), lambda key: _LANGUAGE_KEY.fullmatch(key) is not None
        )
        rule_counts = _counts(facets.get("rules"), lambda key: _RULE_KEY.fullmatch(key) is not None)
        top = sorted(rule_counts.items(), key=lambda item: (-item[1], item[0]))[:TOP_RULE_LIMIT]
        rows: list[dict[str, Any]] = []
        seen: set[str] = set()
        parameter = "impactSeverities" if impact else "severities"
        for severity in scale:
            need = ISSUE_ROW_LIMIT - len(rows)
            if need <= 0:
                break
            if not issues["by_severity"].get(severity):
                continue
            page = api.get(
                "/api/issues/search", {**base, "ps": min(100, need), "p": 1, parameter: severity}
            )
            for issue in page.get("issues", []):
                if len(rows) >= ISSUE_ROW_LIMIT or not isinstance(issue, dict):
                    continue
                key = issue.get("key")
                if isinstance(key, str):
                    if key in seen:
                        continue
                    seen.add(key)
                rows.append(self._issue_row(issue, severity if impact else None))
        names = self._rule_names(api, {row["rule"] for row in rows} | {key for key, _ in top})
        issues["top_rules"] = [
            {"rule": key, "name": names.get(key), "count": count} for key, count in top
        ]
        for row in rows:
            row["rule_name"] = names.get(row["rule"])
        issues["rows"] = rows
        issues["rows_complete"] = len(rows) >= total

    def _issue_row(self, issue: Mapping[str, Any], bucket: str | None) -> dict[str, Any]:
        rule = issue.get("rule")
        component = issue.get("component")
        path = None
        if isinstance(component, str) and component.startswith(PROJECT_KEY + ":"):
            candidate = component[len(PROJECT_KEY) + 1 :]
            path = candidate if candidate in self.snapshot_files else None
        line = issue.get("line")
        if type(line) is not int:
            text_range = issue.get("textRange")
            line = text_range.get("startLine") if isinstance(text_range, dict) else None
        qualities = []
        for impact in issue.get("impacts", []) if isinstance(issue.get("impacts"), list) else []:
            if (
                isinstance(impact, dict)
                and impact.get("softwareQuality") in _SOFTWARE_QUALITIES
                and impact.get("severity") in _IMPACT_SEVERITIES
            ):
                qualities.append(
                    {"software_quality": impact["softwareQuality"], "severity": impact["severity"]}
                )
        legacy = issue.get("severity") if issue.get("severity") in _LEGACY_SEVERITIES else None
        if qualities:
            severity = min((item["severity"] for item in qualities), key=_IMPACT_SEVERITIES.index)
        else:
            severity = bucket or legacy
        return {
            "rule": rule if isinstance(rule, str) and _RULE_KEY.fullmatch(rule) else "unknown",
            "rule_name": None,
            "severity": severity,
            "legacy_severity": legacy,
            "type": issue.get("type") if issue.get("type") in _ISSUE_TYPES else None,
            "software_qualities": qualities,
            "path": path,
            "line": line if type(line) is int and line > 0 else None,
        }

    def _rule_names(self, api: _Api, keys: set[str]) -> dict[str, str]:
        valid = sorted(key for key in keys if _RULE_KEY.fullmatch(key) and key != "unknown")[:100]
        if not valid:
            return {}
        try:
            payload = api.get(
                "/api/rules/search", {"rule_keys": ",".join(valid), "f": "name", "ps": 100}
            )
        except (_HttpStatus, SonarQubeError):
            return {}
        names: dict[str, str] = {}
        for rule in payload.get("rules", []) if isinstance(payload, dict) else []:
            if isinstance(rule, dict) and rule.get("key") in valid:
                name = _plain(rule.get("name"), 200)
                if name:
                    names[rule["key"]] = name
        return names

    # -- teardown
    def close(self) -> None:
        if self.server is not None:
            try:
                stopped = self.server.stop(SHUTDOWN_TIMEOUT)
            except (OSError, subprocess.SubprocessError):
                stopped = False
            if not stopped:
                self.block["limitations"].append(
                    "The SonarQube server did not confirm it stopped; it was force-stopped."
                )
            self.server = None
        if self.workspace is not None:
            self.block["cleanup"] = "deleted" if _remove_tree(self.workspace) else "failed"
            if self.block["cleanup"] == "failed":
                self.block["limitations"].append(
                    "Some temporary SonarQube files could not be deleted from the system "
                    "temporary folder."
                )


def _remove_tree(path: Path) -> bool:
    def writable(function: Any, target: str, _error: Any) -> None:
        try:
            os.chmod(target, 0o700)
            parent = os.path.dirname(target)
            os.chmod(parent, 0o700)
            function(target)
        except OSError:
            pass

    for _ in range(3):
        if not path.exists():
            return True
        for current, directories, _files in os.walk(path, followlinks=False):
            for name in directories:
                directory = Path(current) / name
                if not directory.is_symlink():
                    try:
                        os.chmod(directory, 0o700)
                    except OSError:
                        pass
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=writable)
        else:  # pragma: no cover - Python 3.11
            shutil.rmtree(path, onerror=writable)
        if not path.exists():
            return True
        time.sleep(0.2)
    return not path.exists()


def _scrub(value: Any, hidden: Sequence[str]) -> Any:
    """Defense in depth: no generated credential may survive into a record."""
    if isinstance(value, str):
        for secret in hidden:
            if secret and secret in value:
                value = value.replace(secret, "[redacted]")
        return value
    if isinstance(value, list):
        return [_scrub(item, hidden) for item in value]
    if isinstance(value, dict):
        return {key: _scrub(item, hidden) for key, item in value.items()}
    return value


def run(
    root: Path,
    files: Sequence[DiscoveredFile] | None,
    *,
    cache: Path | None,
    max_files: int,
    max_bytes: int,
    hooks: Hooks | None = None,
) -> dict[str, Any]:
    """Run SonarQube on a bounded copy and return one external-tool run record.

    The record carries the full section under ``sonarqube``; the JSON renderer lifts
    it to the top-level ``sonarqube`` block.
    """
    hooks = hooks or default_hooks()
    pin = pins()
    block = _empty_block(pin)
    server = (pin or {}).get("server", {})
    record: dict[str, Any] = {
        "tool_id": TOOL_ID,
        "label": LABEL,
        "version": server.get("version", "unavailable"),
        "license": server.get("license", "not_reviewed"),
        "homepage": server.get("homepage", ""),
        "status": "skipped",
        "reason": None,
        "elapsed_seconds": 0.0,
        "matched_files": len(files) if files is not None else None,
        "scanned_files": 0,
        "omitted_files": None,
        "findings": [],
        "metrics": [],
        "exit_code": None,
        "adapter_version": ADAPTER_VERSION,
        "configuration_mode": "codespyglass_managed",
        "execution_mode": "local_ephemeral_server",
        "network": "loopback_only_not_os_enforced",
        "match_reason": "Optional SonarQube Community Build analysis of the selected files.",
        "limitations": [
            (
                "SonarQube's results are in their own section. Its findings are not merged into "
                "CodeSpyglass findings, ratings or priorities."
            ),
            (
                "Native processes run with the host user's privileges; the loopback-only server, "
                "owned copy, clean environment and time limits are not an OS sandbox."
            ),
        ],
    }
    started = hooks.clock()
    session: _Session | None = None
    try:
        if pin is None:
            raise SonarQubeError(
                "skipped", "No reviewed SonarQube pin is packaged with this CodeSpyglass build."
            )
        if cache is None or files is None:
            raise SonarQubeError(
                "skipped", "A safe external tool cache or input scope could not be established."
            )
        session = _Session(root, files, cache, max_files, max_bytes, hooks, pin, block, record)
        session.execute()
        block["status"] = "partial" if session.partial else "completed"
        block["reason"] = " ".join(session.partial) or None
    except SonarQubeError as stop:
        block["status"] = stop.status
        block["reason"] = stop.reason
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        block["status"] = "failed"
        block["reason"] = (
            "SonarQube could not be run or its results could not be processed safely; raw "
            "output was not retained."
        )
    finally:
        if session is not None:
            session.close()
            if block["cleanup"] == "failed" and block["status"] == "completed":
                block["status"] = "partial"
        elapsed = round(hooks.clock() - started, 3)
        block["timings"]["total_seconds"] = elapsed
        record["elapsed_seconds"] = elapsed
    hidden = session.credentials if session is not None else []
    block = _scrub(block, hidden)
    record["status"] = block["status"]
    record["reason"] = (
        block["reason"]
        if block["status"] in {"skipped", "failed"}
        else "Results are in the SonarQube section."
        + (" " + block["reason"] if block["reason"] else "")
    )
    record["limitations"].extend(block["limitations"])
    record["sonarqube"] = block
    scrubbed: dict[str, Any] = _scrub(record, hidden)
    return scrubbed
