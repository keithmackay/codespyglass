"""SonarQube Community Build: pinned preparation and a throw-away local server run.

Every effect goes through ``sonarqube.Hooks``: no real Java, network, sleeping or
server processes are used, so these tests run the same on Windows, macOS and Linux.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import stat
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

from codespyglass import sonarqube
from codespyglass.renderers.sonarqube import (
    render_sonarqube_html,
    render_sonarqube_markdown,
    sonarqube_block,
    without_sonarqube_blocks,
)

SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "sonarqube-section-v1.schema.json"
VERSION = "1.0.0.1"
SCANNER_VERSION = "2.0.0.2"
TOKEN = "squ_FAKE_TOKEN_must_never_appear_0123456789"
SOURCE_SECRET = "SOURCE_TEXT_password=hunter2"
JAVA_NAME = "java.exe" if os.name == "nt" else "java"


# ----------------------------------------------------------------- fixtures


def _zip(entries: dict[str, bytes], *, links: dict[str, str] | None = None) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in entries.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (0o100755 if name.endswith(("/java", ".exe")) else 0o100644) << 16
            archive.writestr(info, data)
        for name, target in (links or {}).items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, target)
    return buffer.getvalue()


def _tar(entries: dict[str, bytes], links: dict[str, str] | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name.endswith("/java") else 0o644
            archive.addfile(info, io.BytesIO(data))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            archive.addfile(info)
    return buffer.getvalue()


def _jre() -> tuple[str, bytes]:
    if os.name == "nt":
        return "zip", _zip({f"jdk-21-jre/bin/{JAVA_NAME}": b"fake-java"})
    return "tar.gz", _tar(
        {"jdk-21-jre/bin/java": b"fake-java", "jdk-21-jre/legal/base/LICENSE": b"license"},
        links={"jdk-21-jre/legal/other/LICENSE": "../base/LICENSE"},
    )


def _archives(bundled_java: bool = True) -> tuple[dict[str, Any], dict[str, bytes]]:
    kind, jre = _jre()
    member = "jres/test-jre." + ("zip" if kind == "zip" else "tar.gz")
    server_entries = {
        "sonarqube-1.0/lib/sonar-application-1.0.jar": b"application",
        "sonarqube-1.0/conf/sonar.properties": b"# defaults\n",
        "sonarqube-1.0/extensions/plugins/README.txt": b"plugins",
    }
    if bundled_java:
        server_entries["sonarqube-1.0/" + member] = jre
    server = _zip(server_entries)
    scanner = _zip(
        {
            "sonar-scanner-2.0/lib/sonar-scanner-cli-2.0.jar": b"scanner",
            "sonar-scanner-2.0/conf/sonar-scanner.properties": b"# defaults\n",
        }
    )
    pin = {
        "schema_version": "1.0",
        "server": {
            "product": "SonarQube Community Build",
            "version": VERSION,
            "url": "https://binaries.sonarsource.com/Distribution/sonarqube/test.zip",
            "sha256": hashlib.sha256(server).hexdigest(),
            "size_bytes": len(server),
            "root": "sonarqube-1.0",
            "application_jar": "lib/sonar-application-1.0.jar",
            "license": "LGPL-3.0-only",
            "analyzer_license": "SONAR Source-Available License v1.0 (bundled language analyzers)",
            "homepage": "https://www.sonarsource.com/",
            "bundled_jres": {
                sonarqube._platform_key(): {"member": member, "archive": kind},
            },
        },
        "scanner": {
            "product": "SonarScanner CLI",
            "version": SCANNER_VERSION,
            "url": "https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/test.zip",
            "sha256": hashlib.sha256(scanner).hexdigest(),
            "size_bytes": len(scanner),
            "root": "sonar-scanner-2.0",
            "jar": "lib/sonar-scanner-cli-2.0.jar",
            "license": "LGPL-3.0-only",
        },
        "java": {"minimum_major": 21, "supported_majors": [21, 25]},
    }
    return pin, {pin["server"]["url"]: server, pin["scanner"]["url"]: scanner}


class FakeServer:
    def __init__(self, fake: Fake, exits: bool) -> None:
        self.fake = fake
        self.exit_code = 1 if exits else None
        self.stopped = False

    def poll(self) -> int | None:
        return 0 if self.stopped else self.exit_code

    def stop(self, timeout: float) -> bool:
        self.stopped = True
        return True


class Fake:
    """A scripted SonarQube Web API, scanner and process layer."""

    def __init__(self, tmp_path: Path) -> None:
        self.now = 0.0
        self.calls: list[tuple[str, str, dict[str, str], dict[str, str]]] = []
        self.runs: list[tuple[list[str], dict[str, str]]] = []
        self.starts: list[tuple[list[str], dict[str, str]]] = []
        self.servers: list[FakeServer] = []
        self.ports = iter(range(41000, 41100))
        self.busy: set[int] = set()
        self.exit_first_starts = 0
        self.never_up = False
        self.reported_version = VERSION
        self.java_output = 'openjdk version "21.0.13" 2025-10-21 LTS'
        self.scanner_rc: int | None = 0
        self.scanner_failure: str | None = None
        self.ce_status = "SUCCESS"
        self.ce_warnings: list[str] = []
        self.issue_total = 3
        self.impact = True
        self.password: str | None = None
        self.snapshot_seen: set[str] = set()
        self.scanner_properties: dict[str, str] = {}
        self.workspaces: list[Path] = []
        self.downloads: dict[str, bytes] = {}
        self.environ: dict[str, str] = {}
        self.on_path: str | None = None
        self.free = 100 * 1024**3
        self.root = False

    # -- hooks
    def hooks(self) -> sonarqube.Hooks:
        return sonarqube.Hooks(
            run=self.run,
            start=self.start,
            http=self.http,
            sleep=self.sleep,
            clock=lambda: self.now,
            free_port=lambda: next(self.ports),
            port_in_use=lambda port: port in self.busy,
            free_disk=lambda path: self.free,
            is_root=lambda: self.root,
            download=self.download,
            environ=self.environ,
            which=lambda name: self.on_path,
        )

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def download(self, url: str, path: Path, digest: str, size: int) -> None:
        data = self.downloads[url]
        path.write_bytes(data)
        if hashlib.sha256(data).hexdigest() != digest or len(data) != size:
            raise ValueError("SonarQube download did not match its published SHA-256")

    def run(self, args, cwd, env, timeout) -> sonarqube.ProcessResult:
        args = list(args)
        self.runs.append((args, dict(env)))
        if args[1:] == ["-version"]:
            return sonarqube.ProcessResult(0, self.java_output)
        assert "org.sonarsource.scanner.cli.Main" in args
        properties = dict(item[2:].split("=", 1) for item in args if item.startswith("-Dsonar."))
        self.scanner_properties = properties
        base = Path(properties["sonar.projectBaseDir"])
        self.snapshot_seen = {
            path.relative_to(base).as_posix() for path in base.rglob("*") if path.is_file()
        }
        if self.scanner_failure:
            return sonarqube.ProcessResult(None, "", self.scanner_failure)
        if self.scanner_rc == 0:
            Path(properties["sonar.scanner.metadataFilePath"]).write_text(
                "projectKey=codespyglass-snapshot\nceTaskId=AYtask-1\n"
            )
        return sonarqube.ProcessResult(self.scanner_rc, "SCANNER LOG " + SOURCE_SECRET)

    def start(self, args, cwd, env, log) -> FakeServer:
        args = list(args)
        self.starts.append((args, dict(env)))
        data = next(item for item in args if item.startswith("-Dsonar.path.data="))
        self.workspaces.append(Path(data.split("=", 1)[1]).parent)
        Path(data.split("=", 1)[1]).mkdir(parents=True)
        (Path(data.split("=", 1)[1]) / "es.dat").write_text("index")
        exits = len(self.starts) <= self.exit_first_starts
        server = FakeServer(self, exits)
        self.servers.append(server)
        return server

    def _json(self, value: Any) -> tuple[int, bytes]:
        return 200, json.dumps(value).encode()

    def http(self, method, port, path, params, headers, timeout) -> tuple[int, bytes]:
        params, headers = dict(params), dict(headers)
        self.calls.append((method, path, params, headers))
        if path == "/api/system/status":
            if self.never_up:
                return self._json({"status": "STARTING", "version": VERSION})
            return self._json({"status": "UP", "version": self.reported_version})
        if method == "POST":
            return self._post(path, params, headers)
        assert headers.get("Authorization") == "Bearer " + TOKEN
        if path == "/api/ce/task":
            task = {"status": self.ce_status, "warnings": self.ce_warnings}
            return self._json({"task": task})
        if path == "/api/server/version":
            return 200, VERSION.encode()
        if path == "/api/metrics/search":
            return self._json(
                {"metrics": [{"key": key} for key in sonarqube.METRIC_KEYS], "total": 37}
            )
        if path == "/api/measures/component":
            values = {
                "alert_status": "OK",
                "bugs": "2",
                "vulnerabilities": "1",
                "security_hotspots": "4",
                "code_smells": "12",
                "sqale_index": "95",
                "sqale_debt_ratio": "1.4",
                "software_quality_reliability_rating": "1.0",
                "software_quality_security_rating": "4.0",
                "software_quality_maintainability_rating": "2.0",
                "security_review_rating": "5.0",
                "reliability_rating": "3.0",
                "coverage": "0.0",
                "duplicated_lines_density": "3.2",
                "ncloc": "120",
                "complexity": "17",
                "cognitive_complexity": "9",
                "ncloc_language_distribution": "py=100;js=20;xml=5",
            }
            requested = params["metricKeys"].split(",")
            assert len(requested) <= 15
            return self._json(
                {
                    "component": {
                        "measures": [
                            {"metric": key, "value": values[key]}
                            for key in requested
                            if key in values
                        ]
                    }
                }
            )
        if path == "/api/qualitygates/project_status":
            return self._json(
                {
                    "projectStatus": {
                        "status": "ERROR",
                        "conditions": [
                            {
                                "status": "ERROR",
                                "metricKey": "new_coverage",
                                "comparator": "LT",
                                "errorThreshold": "80",
                                "actualValue": "0.0",
                            }
                        ],
                    }
                }
            )
        if path == "/api/qualitygates/get_by_project":
            return self._json({"qualityGate": {"name": "Sonar way"}})
        if path == "/api/qualityprofiles/search":
            return self._json(
                {
                    "profiles": [
                        {
                            "language": "py",
                            "languageName": "Python",
                            "name": "Sonar way",
                            "activeRuleCount": 250,
                            "isBuiltIn": True,
                        }
                    ]
                }
            )
        if path == "/api/issues/search":
            return self._issues(params)
        if path == "/api/rules/search":
            return self._json(
                {
                    "rules": [
                        {"key": key, "name": f"Rule {key}"}
                        for key in params["rule_keys"].split(",")
                    ]
                }
            )
        raise AssertionError("unexpected endpoint " + path)

    def _post(self, path, params, headers) -> tuple[int, bytes]:
        if path == "/api/users/change_password":
            expected = "Basic " + base64.b64encode(b"admin:admin").decode()
            assert headers["Authorization"] == expected
            assert params["login"] == "admin" and params["previousPassword"] == "admin"
            self.password = params["password"]
            assert len(self.password) >= 12
            return 204, b""
        if path == "/api/user_tokens/generate":
            expected = base64.b64encode(f"admin:{self.password}".encode()).decode()
            assert headers["Authorization"] == "Basic " + expected
            return self._json({"token": TOKEN, "login": "admin"})
        if path == "/api/projects/create":
            assert headers["Authorization"] == "Bearer " + TOKEN
            return self._json({"project": {"key": params["project"]}})
        raise AssertionError("unexpected POST " + path)

    def _issues(self, params) -> tuple[int, bytes]:
        severities = ["BLOCKER", "HIGH", "MEDIUM", "LOW", "INFO"]
        per = {
            severity: self.issue_total // 5 + (index < self.issue_total % 5)
            for index, severity in enumerate(severities)
        }
        if params.get("ps") == "1":
            if not self.impact and "impactSeverities" in params.get("facets", ""):
                return 400, b'{"errors":[{"msg":"unknown facet"}]}'
            facets = [
                {"property": "types", "values": [{"val": "CODE_SMELL", "count": self.issue_total}]},
                {"property": "languages", "values": [{"val": "py", "count": self.issue_total}]},
                {
                    "property": "rules",
                    "values": [{"val": "python:S1192", "count": self.issue_total}],
                },
            ]
            facets.append(
                {
                    "property": "impactSeverities" if self.impact else "severities",
                    "values": [{"val": key, "count": value} for key, value in per.items()],
                }
            )
            return self._json({"paging": {"total": self.issue_total}, "facets": facets})
        severity = params.get("impactSeverities") or params.get("severities")
        count = min(int(params["ps"]), per[severity])
        issues = [
            {
                "key": f"{severity}-{index}",
                "rule": "python:S1192",
                "component": "codespyglass-snapshot:app/main.py",
                "line": index + 1,
                "message": SOURCE_SECRET,
                "author": "developer@example.com",
                "flows": [{"locations": [{"msg": SOURCE_SECRET}]}],
                "impacts": [{"softwareQuality": "MAINTAINABILITY", "severity": severity}],
                "severity": "MAJOR",
                "type": "CODE_SMELL",
            }
            for index in range(count)
        ]
        return self._json({"paging": {"total": per[severity]}, "issues": issues})


@pytest.fixture
def fake(tmp_path, monkeypatch):
    pin, downloads = _archives()
    monkeypatch.setattr(sonarqube, "pins", lambda: pin)
    item = Fake(tmp_path)
    item.downloads = downloads
    item.pin = pin  # type: ignore[attr-defined]
    return item


@pytest.fixture
def cache(tmp_path, fake):
    directory = tmp_path / "cache"
    outcome = sonarqube.prepare(directory, hooks=fake.hooks(), pin=fake.pin)
    assert outcome["status"] == "ready", outcome
    fake.runs.clear()
    return directory


def _project(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "project"
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _run(
    fake: Fake, root: Path, cache: Path | None, own_states: dict[str, str] | None = None
) -> dict[str, Any]:
    from codespyglass.discovery import discover_files

    files = discover_files(root) if root.exists() else []
    return sonarqube.run(
        root,
        files,
        cache=cache,
        max_files=1000,
        max_bytes=64 * 1024 * 1024,
        hooks=fake.hooks(),
        own_states=own_states,
    )


# ------------------------------------------------------------------ pins


def test_packaged_pins_are_sonarsource_published_digests():
    pin = sonarqube.pins()
    assert pin is not None
    for part in ("server", "scanner"):
        section = pin[part]
        assert section["url"].startswith("https://binaries.sonarsource.com/Distribution/")
        assert section["checksum_url"] == section["url"] + ".sha256"
        assert len(section["sha256"]) == 64 and int(section["sha256"], 16) >= 0
        assert section["root"] in section["url"].replace("-cli", "") or part == "scanner"
    assert pin["server"]["version"] == "26.12.0.136340"
    assert pin["server"]["sha256"].startswith("a434efb0be39")
    assert pin["scanner"]["version"] == "8.3.1.16491"
    assert pin["scanner"]["sha256"].startswith("44d41d24aef3")
    assert pin["java"]["minimum_major"] == 21
    assert pin["server"]["application_jar"].endswith(pin["server"]["version"] + ".jar")
    assert set(pin["server"]["bundled_jres"]) >= {"darwin-arm64", "linux-x86_64", "windows-x86_64"}


def test_download_rejects_other_hosts_and_plain_http():
    for url in (
        "http://binaries.sonarsource.com/x.zip",
        "https://example.com/x.zip",
        "https://user@binaries.sonarsource.com/x.zip",
        "https://binaries.sonarsource.com:8443/x.zip",
    ):
        with pytest.raises(ValueError):
            sonarqube._validate_download_url(url)
    sonarqube._validate_download_url("https://binaries.sonarsource.com/Distribution/a.zip")


# --------------------------------------------------------------- prepare


def test_prepare_verifies_hash_unpacks_and_reuses_the_cache(tmp_path, fake):
    directory = tmp_path / "cache"
    outcome = sonarqube.prepare(directory, hooks=fake.hooks(), pin=fake.pin)
    assert outcome["status"] == "ready"
    assert outcome["java"] == "bundled Java 21"
    installation = sonarqube.verified_installation(directory, fake.pin)
    assert installation is not None and installation.bundled_java is not None
    if os.name != "nt":
        # In-archive links become regular copies, never links.
        copy = installation.directory / "jre" / "legal" / "other" / "LICENSE"
        assert copy.read_bytes() == b"license" and not copy.is_symlink()
    fake.downloads = {}
    again = sonarqube.prepare(directory, hooks=fake.hooks(), pin=fake.pin)
    assert again["status"] == "ready"
    # Tampering with any installed file (or adding a plugin) fails the integrity check.
    (installation.server / "extensions" / "plugins" / "extra.jar").write_bytes(b"plugin")
    assert sonarqube.verified_installation(directory, fake.pin) is None
    # Runtime folders are ignored by the integrity check.
    (installation.server / "extensions" / "plugins" / "extra.jar").unlink()
    (installation.server / "data").mkdir()
    (installation.server / "data" / "h2.db").write_bytes(b"db")
    assert sonarqube.verified_installation(directory, fake.pin) is not None


def test_prepare_rejects_hash_mismatch_and_installs_nothing(tmp_path, fake):
    fake.downloads[fake.pin["server"]["url"]] = b"tampered"
    outcome = sonarqube.prepare(tmp_path / "cache", hooks=fake.hooks(), pin=fake.pin)
    assert outcome["status"] == "failed"
    assert "binaries.sonarsource.com" in outcome["reason"]
    assert sonarqube.verified_installation(tmp_path / "cache", fake.pin) is None
    assert not list((tmp_path / "cache").glob("sonarqube-*"))


def test_prepare_offline_and_low_disk_never_download(tmp_path, fake):
    fake.downloads = {}
    fake.environ["CODESPYGLASS_OFFLINE"] = "1"
    outcome = sonarqube.prepare(tmp_path / "cache", hooks=fake.hooks(), pin=fake.pin)
    assert outcome["status"] == "failed" and "Offline" in outcome["reason"]
    fake.environ.clear()
    fake.free = 1024
    outcome = sonarqube.prepare(tmp_path / "cache", hooks=fake.hooks(), pin=fake.pin)
    assert outcome["status"] == "failed" and "GiB" in outcome["reason"]


def test_prepare_tools_dispatches_sonarqube(monkeypatch, tmp_path):
    from codespyglass import optional_tools

    seen = []
    monkeypatch.setattr(
        sonarqube,
        "prepare",
        lambda cache: seen.append(cache) or {"id": "sonarqube", "status": "ready"},
    )
    outcomes = optional_tools.prepare_tools(["sonarqube"], cache_dir=tmp_path / "cache")
    assert outcomes == [{"id": "sonarqube", "status": "ready"}] and len(seen) == 1


def test_archive_members_cannot_escape_or_link(tmp_path):
    archive = tmp_path / "bad.zip"
    archive.write_bytes(_zip({"root/../escape.txt": b"x"}))
    with pytest.raises(ValueError):
        sonarqube._extract_zip(archive, "root", tmp_path / "out1", 1024)
    archive.write_bytes(_zip({"root/a.txt": b"x"}, links={"root/link": "/etc/passwd"}))
    with pytest.raises(ValueError):
        sonarqube._extract_zip(archive, "root", tmp_path / "out2", 1024)
    archive.write_bytes(_zip({"other/a.txt": b"x"}))
    with pytest.raises(ValueError):
        sonarqube._extract_zip(archive, "root", tmp_path / "out3", 1024)
    archive.write_bytes(_zip({"root/a.txt": b"x" * 2048}))
    with pytest.raises(ValueError):
        sonarqube._extract_zip(archive, "root", tmp_path / "out4", 1024)
    tar = tmp_path / "bad.tar.gz"
    tar.write_bytes(_tar({"jre/bin/java": b"j"}, links={"jre/escape": "../../outside"}))
    with pytest.raises(ValueError):
        sonarqube._extract_tar(tar, tmp_path / "out5", 1024)
    assert not (tmp_path / "outside").exists()


@pytest.mark.parametrize(
    ("output", "major"),
    [
        ('openjdk version "21.0.13" 2025-10-21', 21),
        ('java version "1.8.0_292"', 8),
        ('openjdk version "25" 2025-09-16', 25),
        ('openjdk version "17.0.2" 2022-01-18', 17),
    ],
)
def test_java_version_parsing(output, major):
    assert sonarqube.parse_java_version(output)[0] == major
    assert sonarqube.parse_java_version("no version here") is None


# ------------------------------------------------------------------ runs


def test_ready_run_reads_metrics_with_get_only_and_deletes_the_data_folder(tmp_path, fake, cache):
    root = _project(
        tmp_path,
        {"app/main.py": f"x = '{SOURCE_SECRET}'\n", "web/app.js": "export const a = 1;\n"},
    )
    record = _run(fake, root, cache)
    block = record["sonarqube"]
    assert record["status"] == block["status"] == "completed", block["reason"]
    assert record["tool_id"] == "sonarqube" and record["findings"] == []
    assert block["tool"]["reported_version"] == VERSION
    assert block["java"] == {
        "status": "found",
        "major": 21,
        "version": "21.0.13",
        "source": "bundled",
    }
    assert block["quality_gate"]["status"] == "ERROR"
    assert block["quality_gate"]["conditions"][0]["metric"] == "new_coverage"
    assert block["rule_set"]["quality_gate"] == "Sonar way"
    assert block["rule_set"]["quality_profiles"][0]["name"] == "Sonar way"
    assert block["ratings"] == {
        "basis": "multi_quality_rules",
        "reliability": "A",
        "security": "D",
        "maintainability": "B",
        "security_review": "E",
    }
    assert block["metrics"]["ncloc"] == 120 and block["metrics"]["sqale_debt_ratio"] == 1.4
    # No coverage report was supplied, so SonarQube's 0.0 is not reported as coverage.
    assert block["coverage"]["status"] == "not_available" and "coverage" not in block["metrics"]
    languages = {row["language"]: row for row in block["languages"]}
    assert languages["Python"]["ncloc"] == 100 and languages["JavaScript"]["ncloc"] == 20
    assert languages["xml"]["coverage"] == "measured_only"
    assert block["issues"]["total"] == 3 and len(block["issues"]["rows"]) == 3
    assert block["issues"]["rows"][0] == {
        "rule": "python:S1192",
        "rule_name": "Rule python:S1192",
        "severity": "BLOCKER",
        "legacy_severity": "MAJOR",
        "type": "CODE_SMELL",
        "software_qualities": [{"software_quality": "MAINTAINABILITY", "severity": "BLOCKER"}],
        "path": "app/main.py",
        "line": 1,
    }
    assert block["cleanup"] == "deleted"
    assert fake.workspaces and not any(path.exists() for path in fake.workspaces)
    assert all(server.stopped for server in fake.servers)
    # Results are read only with GET after the compute-engine task is polled.
    first_task = next(i for i, call in enumerate(fake.calls) if call[1] == "/api/ce/task")
    assert {call[0] for call in fake.calls[first_task:]} == {"GET"}
    # The server binds loopback with telemetry and update checks off.
    server_args = fake.starts[0][0]
    for expected in (
        "-Dsonar.web.host=127.0.0.1",
        "-Dsonar.search.host=127.0.0.1",
        "-Dsonar.telemetry.enable=false",
        "-Dsonar.updatecenter.activate=false",
    ):
        assert expected in server_args
    assert fake.scanner_properties["sonar.scm.disabled"] == "true"
    assert fake.scanner_properties["sonar.scanner.skipJreProvisioning"] == "true"
    assert fake.scanner_properties["sonar.host.url"].startswith("http://127.0.0.1:")


def test_many_issues_keep_bounded_rows_and_complete_totals(tmp_path, fake, cache):
    fake.issue_total = 2_503
    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    block = _run(fake, root, cache)["sonarqube"]
    issues = block["issues"]
    assert issues["total"] == 2_503
    assert sum(issues["by_severity"].values()) == 2_503
    assert len(issues["rows"]) == sonarqube.ISSUE_ROW_LIMIT == issues["row_limit"]
    assert issues["rows_complete"] is False
    assert [row["severity"] for row in issues["rows"]] == ["BLOCKER"] * 100
    assert issues["top_rules"] == [
        {"rule": "python:S1192", "name": "Rule python:S1192", "count": 2_503}
    ]
    html = render_sonarqube_html(block, escape=lambda value: str(value))
    assert "Showing the 100 most severe of 2,503 issues" in html


def test_legacy_severity_server_falls_back_to_standard_facets(tmp_path, fake, cache):
    fake.impact = False
    fake.issue_total = 0
    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    block = _run(fake, root, cache)["sonarqube"]
    assert block["issues"]["severity_scale"] == "legacy"
    assert block["issues"]["total"] == 0 and block["issues"]["rows_complete"] is True


def test_partial_languages_skip_build_only_files_and_project_configuration(tmp_path, fake, cache):
    root = _project(
        tmp_path,
        {
            "app/main.py": "x = 1\n",
            "src/Main.java": "class Main {}\n",
            "dotnet/Program.cs": "class P {}\n",
            "native/main.c": "int main(void){return 0;}\n",
            "sonar-project.properties": "sonar.login=TARGET_TOKEN\nsonar.exclusions=**\n",
        },
    )
    record = _run(fake, root, cache)
    block = record["sonarqube"]
    assert block["status"] == "partial"
    assert "C#/VB.NET" in block["reason"] and "does not analyse" in block["reason"]
    assert "without compiled classes" in block["reason"]
    coverage = {row["language"]: row["coverage"] for row in block["languages"]}
    assert coverage["C#"] == "skipped_needs_build"
    assert coverage["C"] == "not_in_community_build"
    assert coverage["Java"] == "analysed_without_binaries"
    assert coverage["Python"] == "analysed_from_source"
    assert "dotnet/Program.cs" not in fake.snapshot_seen
    assert "sonar-project.properties" not in fake.snapshot_seen
    assert {"app/main.py", "src/Main.java", "native/main.c"} <= fake.snapshot_seen
    binaries = Path(fake.scanner_properties["sonar.java.binaries"])
    assert block["snapshot"]["skipped_needs_build_files"] == 1
    assert block["snapshot"]["omitted_by_policy"] == 1
    assert not binaries.exists()  # it lived in the deleted workspace
    assert "TARGET_TOKEN" not in json.dumps(record)


def test_skipped_files_say_what_codespyglass_own_checks_examined(tmp_path, fake, cache):
    root = _project(
        tmp_path,
        {
            "app/main.py": "x = 1\n",
            "dotnet/Program.cs": "class P {}\n",
            "native/main.c": "int main(void){return 0;}\n",
            "native/util.h": "int util(void);\n",
            "scripts/build.sh": "echo hi\n",
            "scripts/odd.sh": "if then\n",
            "db/schema.sql": "select 1;\n",
        },
    )
    states = {
        "app/main.py": "parsed",
        "dotnet/Program.cs": "parsed",
        "native/main.c": "partly_parsed",
        "scripts/build.sh": "parsed",
        "scripts/odd.sh": "not_parsed",
    }
    record = _run(fake, root, cache, own_states=states)
    block = record["sonarqube"]
    own = block["own_checks"]
    assert own["status"] == "compared" and own["path_limit"] == 100
    rows = {row["language"]: row for row in own["languages"]}
    assert set(rows) == {"C#", "C", "C/C++", "Shell", "SQL (PL/SQL, T-SQL)"}
    assert rows["C#"]["coverage"] == "skipped_needs_build" and rows["C#"]["parsed"] == 1
    assert rows["C"]["partly_parsed"] == 1 and rows["C"]["paths"]["partly_parsed"] == [
        "native/main.c"
    ]
    assert rows["C/C++"]["not_examined"] == 1  # headers CodeSpyglass never read
    assert rows["Shell"]["files"] == 2
    assert rows["Shell"]["paths"]["parsed"] == ["scripts/build.sh"]
    assert rows["Shell"]["paths"]["not_parsed"] == ["scripts/odd.sh"]
    assert rows["SQL (PL/SQL, T-SQL)"]["paths"]["not_examined"] == ["db/schema.sql"]
    assert all(row["paths_complete"] for row in rows.values())
    assert "Python" not in rows  # SonarQube analysed it
    assert (
        "Of the 6 files SonarQube did not analyse, CodeSpyglass's own checks parsed 2, "
        "partly parsed 1, read but did not parse 1 and did not examine 2."
    ) in block["reason"]
    assert "echo hi" not in json.dumps(record)  # paths and counts only
    html = render_sonarqube_html(block, escape=lambda value: str(value))
    assert "Files SonarQube did not analyse" in html and "Partly parsed (CodeSpyglass)" in html
    markdown = "\n".join(render_sonarqube_markdown(block))
    assert "| Shell | 2 | 1 | 0 | 1 | 0 |" in markdown


def test_without_own_results_the_section_says_nothing_was_compared(tmp_path, fake, cache):
    root = _project(tmp_path, {"app/main.py": "x = 1\n", "native/main.c": "int x;\n"})
    block = _run(fake, root, cache)["sonarqube"]
    assert block["own_checks"]["status"] == "not_compared"
    assert block["own_checks"]["languages"] == []
    assert "CodeSpyglass's own checks parsed" not in (block["reason"] or "")
    html = render_sonarqube_html(block, escape=lambda value: str(value))
    assert "Files SonarQube did not analyse" not in html


def test_coverage_report_is_imported_only_when_found(tmp_path, fake, cache):
    root = _project(tmp_path, {"app/main.py": "x = 1\n", "coverage.xml": "<coverage/>\n"})
    block = _run(fake, root, cache)["sonarqube"]
    assert fake.scanner_properties["sonar.python.coverage.reportPaths"] == "coverage.xml"
    assert block["coverage"]["status"] == "measured" and block["coverage"]["percent"] == 0.0


def test_tool_missing_is_an_explicit_skip_without_processes(tmp_path, fake):
    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    record = _run(fake, root, tmp_path / "empty-cache")
    assert record["status"] == "skipped"
    assert "tools prepare sonarqube" in record["reason"]
    assert record["sonarqube"]["cleanup"] == "not_started"
    assert not fake.starts and not fake.runs and not fake.calls


def test_java_missing_and_too_old_are_explicit_states(tmp_path, monkeypatch):
    pin, downloads = _archives(bundled_java=False)
    pin["server"]["bundled_jres"] = {}
    monkeypatch.setattr(sonarqube, "pins", lambda: pin)
    fake = Fake(tmp_path)
    fake.downloads = downloads
    cache = tmp_path / "cache"
    assert sonarqube.prepare(cache, hooks=fake.hooks(), pin=pin)["java"] == (
        "host Java 21 or newer needed"
    )
    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    record = _run(fake, root, cache)
    assert record["status"] == "skipped"
    assert record["reason"].startswith("SonarQube not run: Java 21 or newer not found")
    assert record["sonarqube"]["java"]["status"] == "missing"
    assert record["sonarqube"]["cleanup"] == "deleted" and not fake.starts
    java_home = tmp_path / "jdk17"
    (java_home / "bin").mkdir(parents=True)
    (java_home / "bin" / JAVA_NAME).write_bytes(b"java")
    fake.environ["JAVA_HOME"] = str(java_home)
    fake.java_output = 'openjdk version "17.0.2" 2022-01-18'
    record = _run(fake, root, cache)
    assert record["status"] == "skipped"
    assert "found Java 17" in record["reason"]
    assert record["sonarqube"]["java"] == {
        "status": "too_old",
        "major": 17,
        "version": None,
        "source": None,
    }
    # A suitable host Java on PATH is used when no bundled JRE exists.
    fake.environ.clear()
    fake.on_path = str(java_home / "bin" / JAVA_NAME)
    fake.java_output = 'openjdk version "25" 2025-09-16'
    record = _run(fake, root, cache)
    assert record["status"] == "completed", record["reason"]
    assert record["sonarqube"]["java"]["source"] == "PATH"


def test_root_user_and_low_disk_are_refused_before_starting(tmp_path, fake, cache):
    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    fake.root = True
    assert "root user" in _run(fake, root, cache)["reason"]
    fake.root = False
    fake.free = 10
    assert "GiB free" in _run(fake, root, cache)["reason"]
    assert not fake.starts


def test_startup_timeout_stops_the_server_and_cleans_up(tmp_path, fake, cache):
    fake.never_up = True
    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    record = _run(fake, root, cache)
    assert record["status"] == "failed"
    assert "did not become ready within 10 minutes" in record["reason"]
    assert fake.servers[0].stopped and record["sonarqube"]["cleanup"] == "deleted"
    assert not any(path.exists() for path in fake.workspaces)
    assert not [call for call in fake.calls if call[0] == "POST"]


def test_port_collision_and_early_exit_retry_on_new_ports(tmp_path, fake, cache):
    fake.busy = {41000, 41002}
    fake.exit_first_starts = 1
    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    record = _run(fake, root, cache)
    assert record["status"] == "completed", record["reason"]
    ports = [
        next(arg for arg in args if arg.startswith("-Dsonar.web.port=")) for args, _ in fake.starts
    ]
    assert len(ports) == 2 and len(set(ports)) == 2
    assert "-Dsonar.web.port=41000" not in ports and "-Dsonar.web.port=41002" not in ports
    assert fake.servers[0].stopped


def test_repeated_startup_exits_fail_explicitly(tmp_path, fake, cache):
    fake.exit_first_starts = sonarqube.PORT_ATTEMPTS
    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    record = _run(fake, root, cache)
    assert record["status"] == "failed" and "could not be started" in record["reason"]
    assert len(fake.starts) == sonarqube.PORT_ATTEMPTS


def test_unexpected_service_on_the_port_never_receives_credentials(tmp_path, fake, cache):
    fake.reported_version = "9.9.9"
    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    record = _run(fake, root, cache)
    assert record["status"] == "failed" and "unexpected service" in record["reason"]
    assert not [call for call in fake.calls if call[0] == "POST"]


@pytest.mark.parametrize(
    ("rc", "failure", "expected"),
    [(2, None, "exit code 2"), (None, "time", "30-minute limit"), (None, "output", "did not")],
)
def test_scanner_failure_and_timeout_are_failed_states(
    tmp_path, fake, cache, rc, failure, expected
):
    fake.scanner_rc = rc
    fake.scanner_failure = failure
    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    record = _run(fake, root, cache)
    assert record["status"] == "failed" and expected in record["reason"]
    assert "SCANNER LOG" not in json.dumps(record)
    assert record["sonarqube"]["cleanup"] == "deleted"


def test_compute_task_failure_and_timeout(tmp_path, fake, cache):
    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    fake.ce_status = "FAILED"
    record = _run(fake, root, cache)
    assert record["status"] == "failed" and "reported the analysis as failed" in record["reason"]
    fake.ce_status = "IN_PROGRESS"
    record = _run(fake, root, cache)
    assert record["status"] == "failed" and "did not finish within 20 minutes" in record["reason"]


def test_analysis_warnings_become_owned_text(tmp_path, fake, cache):
    fake.ce_warnings = [
        "Your project contains .java files, please provide compiled classes with "
        "sonar.java.binaries property " + SOURCE_SECRET,
        "Something about /secret/path/app.py " + SOURCE_SECRET,
    ]
    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    block = _run(fake, root, cache)["sonarqube"]
    assert block["analysis_warnings"][0].startswith("Java was analysed without compiled classes")
    assert "1 other analysis warning" in block["analysis_warnings"][1]
    assert SOURCE_SECRET not in json.dumps(block)


def test_privacy_no_token_password_or_source_text_in_any_artifact(tmp_path, fake, cache):
    from codespyglass.renderers.json import render_results

    root = _project(tmp_path, {"app/main.py": f"password = '{SOURCE_SECRET}'\n"})
    record = _run(fake, root, cache)
    assert record["status"] == "completed"
    secrets_used = [TOKEN, fake.password, base64.b64encode(f"admin:{fake.password}".encode())]
    payload = render_results("project", [], "scan-id", external_tool_runs=[record])
    html = render_sonarqube_html(record["sonarqube"], escape=lambda value: str(value))
    markdown = "\n".join(render_sonarqube_markdown(record["sonarqube"]))
    for artifact in (json.dumps(record), payload, html, markdown):
        for secret in secrets_used:
            text = secret.decode() if isinstance(secret, bytes) else secret
            assert text not in artifact
        assert SOURCE_SECRET not in artifact and "developer@example.com" not in artifact
    # Credentials never reach a command line; the scanner gets the token by environment.
    for args, _ in [*fake.starts, *fake.runs]:
        assert not any(TOKEN in arg or fake.password in arg for arg in args)
    scanner_env = next(env for args, env in fake.runs if "org.sonarsource.scanner.cli.Main" in args)
    assert scanner_env["SONAR_TOKEN"] == TOKEN
    assert TOKEN not in json.dumps(fake.starts)


def test_secret_scrubbing_is_applied_to_any_leaked_record_text():
    record = {"reason": "failed with " + TOKEN, "rows": [{"x": TOKEN}]}
    assert TOKEN not in json.dumps(sonarqube._scrub(record, [TOKEN]))


def test_default_process_helpers_bound_and_stop_real_children(tmp_path):
    import sys

    env = {"PATH": os.environ.get("PATH", ""), "SystemRoot": os.environ.get("SystemRoot", "")}
    result = sonarqube._run_bounded(
        [sys.executable, "-I", "-c", "print('openjdk version \"21.0.1\"')"], tmp_path, env, 60
    )
    assert result.returncode == 0 and sonarqube.parse_java_version(result.output)[0] == 21
    server = sonarqube._ServerProcess(
        [sys.executable, "-I", "-c", "import time; time.sleep(120)"],
        tmp_path,
        env,
        tmp_path / "log",
    )
    assert server.poll() is None
    assert server.stop(30) is True and server.poll() is not None


def test_workspace_removal_handles_read_only_snapshot(tmp_path):
    workspace = tmp_path / "workspace"
    (workspace / "source" / "nested").mkdir(parents=True)
    (workspace / "source" / "nested" / "file.py").write_text("x")
    os.chmod(workspace / "source" / "nested" / "file.py", 0o400)
    os.chmod(workspace / "source" / "nested", 0o500)
    os.chmod(workspace / "source", 0o500)
    assert sonarqube._remove_tree(workspace) is True
    assert not workspace.exists()


# ------------------------------------------------------- report contract


def _keys(schema: dict[str, Any], name: str) -> tuple[set[str], set[str]]:
    node = schema if not name else schema["$defs"][name]
    return set(node["required"]), set(node["properties"])


def test_section_matches_its_schema_contract(tmp_path, fake, cache):
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert schema["$schema"].endswith("2020-12/schema")
    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    block = _run(fake, root, cache)["sonarqube"]
    for name, value in (
        ("", block),
        ("Tool", block["tool"]),
        ("Issues", block["issues"]),
        ("IssueRow", block["issues"]["rows"][0]),
        ("Language", block["languages"][0]),
        ("OwnChecks", block["own_checks"]),
    ):
        required, properties = _keys(schema, name)
        assert set(value) == required == properties, name
    empty = sonarqube.empty_block("failed", "reason")
    assert set(empty) == set(schema["required"])
    assert schema["properties"]["issues"]["$ref"] == "#/$defs/Issues"
    assert (
        schema["$defs"]["Issues"]["properties"]["row_limit"]["const"] == sonarqube.ISSUE_ROW_LIMIT
    )


def test_results_json_lifts_the_section_and_strips_it_from_runs(tmp_path, fake, cache):
    from codespyglass.renderers.json import render_results

    root = _project(tmp_path, {"app/main.py": "x = 1\n"})
    record = _run(fake, root, cache)
    payload = json.loads(
        render_results("project", [], "scan", external_tool_runs=[record, {"tool_id": "ruff"}])
    )
    assert payload["sonarqube_contract_version"] == "1.1"
    assert payload["sonarqube"]["status"] == "completed"
    assert "sonarqube" not in payload["external_tool_runs"][0]
    assert payload["external_tool_runs"][0]["status"] == "completed"
    assert "sonarqube" in record  # the caller's record is not mutated
    assert without_sonarqube_blocks([{"tool_id": "x"}]) == [{"tool_id": "x"}]
    assert "sonarqube" not in json.loads(render_results("project", [], "scan"))
    # A run that failed before producing a section still yields an explicit block.
    block = sonarqube_block([{"tool_id": "sonarqube", "status": "failed", "reason": "boom"}])
    assert block is not None and block["status"] == "failed" and block["reason"] == "boom"


def test_html_and_markdown_keep_sonarqube_grades_separate():
    block = sonarqube.empty_block("completed", None)  # type: ignore[arg-type]
    block["ratings"].update(reliability="A", security="E", maintainability="B")
    block["quality_gate"]["status"] = "OK"
    block["metrics"] = {"ncloc": 1200, "sqale_index": 600, "duplicated_lines_density": 2.5}
    html = render_sonarqube_html(block, escape=lambda value: str(value))
    assert 'id="sonarqube"' in html and "never combined into one score" in html
    assert "Security rating (SonarQube A to E)</dt><dd>E" in html
    assert "Not available (no coverage report was found)" in html
    assert "10.0 hours (600 minutes)" in html
    assert "Where CodeSpyglass and SonarQube overlap" in html
    markdown = "\n".join(render_sonarqube_markdown(block))
    assert "### SonarQube Community Build metrics" in markdown
    assert "Reliability A, Security E, Maintainability B" in markdown
    skipped = sonarqube.empty_block("skipped", "SonarQube not run: Java 21 or newer not found.")
    html = render_sonarqube_html(skipped, escape=lambda value: str(value))
    assert "Not run" in html and "Java 21 or newer not found" in html
    assert "Quality gate (SonarQube)" not in html
    assert render_sonarqube_html(None, escape=str) == "" and render_sonarqube_markdown(None) == []


def test_scan_writes_the_section_into_all_reports(tmp_path, monkeypatch):
    from codespyglass.scan import write_scan

    root = _project(tmp_path, {"main.py": "print(1)\n"})
    block = sonarqube.empty_block("partial", "Java was analysed without compiled classes.")
    block["ratings"]["reliability"] = "C"

    def fake_run(path, files, **kwargs):
        return {
            "tool_id": "sonarqube",
            "label": "SonarQube Community Build",
            "version": "26.12.0.136340",
            "status": "partial",
            "reason": "Results are in the SonarQube section.",
            "findings": [],
            "metrics": [],
            "sonarqube": block,
        }

    monkeypatch.setattr(sonarqube, "run", fake_run)
    output = tmp_path / "out"
    write_scan(
        root,
        output,
        vulnerability_mode=None,
        include_package_licenses=False,
        external_tools=("sonarqube",),
    )
    result = json.loads((output / "results.json").read_text())
    assert result["sonarqube"]["ratings"]["reliability"] == "C"
    assert result["external_tool_runs"][0]["tool_id"] == "sonarqube"
    assert "sonarqube" not in result["external_tool_runs"][0]
    html = (output / "report.html").read_text()
    assert 'id="sonarqube"' in html and html.index('id="external-tools"') < html.index(
        'id="sonarqube"'
    )
    assert "### SonarQube Community Build metrics" in (output / "report.md").read_text()
    analyzers = {item["name"]: item for item in result["analyzers"]}
    assert analyzers["external.sonarqube"]["status"] == "partial"


def test_scan_passes_its_own_parse_results_to_sonarqube(tmp_path, monkeypatch):
    from codespyglass.scan import write_scan

    root = _project(tmp_path, {"main.py": "def f(x):\n    return x\n"})
    seen: dict[str, Any] = {}

    def fake_run(path, files, **kwargs):
        seen.update(kwargs)
        return {
            "tool_id": "sonarqube",
            "status": "skipped",
            "reason": "x",
            "findings": [],
            "metrics": [],
            "sonarqube": sonarqube.empty_block("skipped", "x"),
        }

    monkeypatch.setattr(sonarqube, "run", fake_run)
    write_scan(
        root,
        tmp_path / "out",
        vulnerability_mode=None,
        include_package_licenses=False,
        external_tools=("sonarqube",),
    )
    assert seen["own_states"] == {"main.py": "parsed"}
    # With the language checks not requested there is nothing to compare: the
    # section must not call every skipped file "not examined".
    seen.clear()
    write_scan(
        root,
        tmp_path / "extras-only",
        vulnerability_mode=None,
        include_package_licenses=False,
        external_tools=("sonarqube",),
        report_sections=("extras",),
    )
    assert seen["own_states"] is None


def test_default_scan_never_runs_sonarqube(tmp_path, monkeypatch):
    from codespyglass.scan import write_scan

    monkeypatch.setattr(sonarqube, "run", lambda *a, **k: pytest.fail("SonarQube must be opt-in"))
    root = _project(tmp_path, {"main.py": "print(1)\n"})
    write_scan(root, tmp_path / "out", vulnerability_mode=None, include_package_licenses=False)
    assert "sonarqube" not in json.loads((tmp_path / "out" / "results.json").read_text())


# ------------------------------------------------------- CLI and wizard


def test_cli_accepts_sonarqube_for_scan_and_prepare(monkeypatch, capsys):
    from codespyglass import optional_tools
    from codespyglass.cli import build_parser, main

    parser = build_parser()
    args = parser.parse_args(["scan", ".", "--extra-tool", "sonarqube"])
    assert args.extra_tool == ["sonarqube"]
    monkeypatch.setattr(
        optional_tools,
        "prepare_tools",
        lambda ids, **_: [{"id": tool, "version": VERSION, "status": "ready"} for tool in ids],
    )
    assert main(["tools", "prepare", "sonarqube", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["id"] == "sonarqube"


def test_wizard_never_preselects_the_heavy_opt_in_tool():
    from codespyglass.setup_preferences import SetupPreferences
    from codespyglass.setup_wizard import _choose_tools

    recommendations = [
        {"id": "ruff", "label": "Ruff", "version": "0.17.6"},
        {
            "id": "sonarqube",
            "label": "SonarQube Community Build",
            "version": "26.12.0.136340",
            "opt_in": True,
            "resources": "Opt-in and heavy: needs Java 21, about 4 GB of free memory.",
        },
    ]
    for answer, expected in (
        ("", ("ruff",)),
        ("yes", ("ruff",)),
        ("ruff,sonarqube", ("ruff", "sonarqube")),
    ):
        told: list[str] = []
        selected = _choose_tools(
            recommendations,
            SetupPreferences(),
            lambda _prompt, reply=answer: reply,
            told.append,
        )
        assert selected == expected
        assert any("Opt-in only" in line and "sonarqube" in line for line in told)
        assert any("Resources" in line and "4 GB" in line for line in told)
    remembered = SetupPreferences(selected_tools=("sonarqube",))
    answers = iter([""])
    assert _choose_tools(
        recommendations, remembered, lambda _p: next(answers), lambda _l: None
    ) == ("sonarqube",)
