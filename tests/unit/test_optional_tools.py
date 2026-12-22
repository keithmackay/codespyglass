"""Optional tools remain explicit, pinned and separate from target execution."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import stat
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

import codespyglass.optional_tools as tools
from codespyglass.optional_tool_adapters import normalize_tool_output


def _fixture_analyzer_script():
    return (
        f"#!{sys.executable}\n"
        + """
import json,os,sys
if '--version' in sys.argv:
 print('ruff 0.17.6')
else:
 root=sys.argv[-1]
 print(json.dumps([{'code':'F821','filename':os.path.join(root,'main.py'),'location':{'row':1},'message':'RAW_SOURCE_SECRET','fix':{'content':'DO_NOT_PUBLISH'},'url':'https://docs.astral.sh/ruff/rules/undefined-name/'}]))
"""
    ).encode()


def _fixture_spec(payload):
    return {
        "id": "ruff",
        "version": "0.17.6",
        "install_kind": "binary",
        "platforms": {
            tools._platform_key(): {
                "url": "https://github.com/astral-sh/ruff/releases/download/0.17.6/fixture",
                "sha256": hashlib.sha256(payload).hexdigest(),
                "archive": "none",
                "member": "ruff",
            }
        },
    }


def _prepared(monkeypatch, tmp_path):
    cache = tmp_path / "cache"
    payload = _fixture_analyzer_script()
    spec = _fixture_spec(payload)
    process = tools._process

    def run_fixture(arguments, workspace, **kwargs):
        # A Python fixture is not a Windows PE binary. Use the real subprocess
        # runner through an explicit interpreter on every OS, preserving tool
        # arguments, owned cwd/environment, bounds and output normalization.
        script = Path(arguments[0])
        assert script.resolve().is_relative_to(cache.resolve())
        assert script.name in {"ruff", "ruff.exe"}
        return process([sys.executable, "-I", "-B", *arguments], workspace, **kwargs)

    monkeypatch.setattr(tools, "_spec", lambda tool: spec if tool == "ruff" else None)
    monkeypatch.setattr(tools, "_download", lambda url, path, digest: path.write_bytes(payload))
    monkeypatch.setattr(tools, "_process", run_fixture)
    outcome = tools.prepare_tools(["ruff"], cache_dir=cache)[0]
    assert outcome["status"] == "ready"
    return cache, Path(outcome["executable"])


def test_prepare_then_run_uses_only_owned_snapshot_and_normalized_evidence(monkeypatch, tmp_path):
    root = tmp_path / "target"
    root.mkdir()
    (root / "main.py").write_text("missing_name()\n")
    (root / "conftest.py").write_text("raise RuntimeError('TARGET_MUST_NOT_EXECUTE')\n")
    before = {path.name: path.read_bytes() for path in root.iterdir()}
    cache, executable = _prepared(monkeypatch, tmp_path)
    run = tools.run_optional_tools(root, ["ruff"], cache_dir=cache)[0]
    assert run["status"] == "completed"
    assert run["scanned_files"] == run["matched_files"] == 2
    assert run["findings"][0]["path"] == "main.py"
    assert run["findings"][0]["message"] == "Undefined name."
    assert run["provenance"]["profile_id"] == "codespyglass.native-static-v1.ruff"
    assert len(run["provenance"]["expected_asset_sha256"]) == 64
    assert len(run["provenance"]["actual_executable_sha256"]) == 64
    assert len(run["provenance"]["profile_implementation_sha256"]) == 64
    encoded = json.dumps(run)
    assert "RAW_SOURCE_SECRET" not in encoded and "DO_NOT_PUBLISH" not in encoded
    assert str(root) not in encoded and str(executable) not in encoded
    assert before == {path.name: path.read_bytes() for path in root.iterdir()}


def test_scan_never_prepares_or_executes_path_binaries(monkeypatch, tmp_path):
    root = tmp_path / "target"
    root.mkdir()
    (root / "main.py").write_text("pass")
    monkeypatch.setenv("PATH", str(root))
    monkeypatch.setattr(tools, "_download", lambda *_: pytest.fail("scan downloaded a tool"))
    monkeypatch.setattr(
        tools, "_process", lambda *_args, **_kwargs: pytest.fail("unprepared executable ran")
    )
    result = tools.run_optional_tools(root, ["ruff", "osv"], cache_dir=tmp_path / "empty")
    assert result[0]["status"] == "skipped"
    assert result[0]["matched_files"] == 1 and result[0]["scanned_files"] == 0
    assert result[0]["omitted_files"] is None
    assert "No download was attempted" in result[0]["reason"]
    assert result[1]["status"] == "skipped" and "existing advisory" in result[1]["reason"]


def test_tampered_cache_is_skipped(monkeypatch, tmp_path):
    cache, executable = _prepared(monkeypatch, tmp_path)
    executable.write_bytes(executable.read_bytes() + b"# tampered")
    root = tmp_path / "target"
    root.mkdir()
    (root / "main.py").write_text("pass")
    assert tools.run_optional_tools(root, ["ruff"], cache_dir=cache)[0]["status"] == "skipped"


def test_cache_within_target_is_rejected_before_install(monkeypatch, tmp_path):
    monkeypatch.setattr(
        tools, "_download", lambda *_: pytest.fail("unsafe prepare reached network")
    )
    with pytest.raises(ValueError, match="outside"):
        tools.prepare_tools(["ruff"], cache_dir=tmp_path / "cache", target_root=tmp_path)
    run = tools.run_optional_tools(tmp_path, ["ruff"], cache_dir=tmp_path / "cache")[0]
    assert run["status"] == "skipped"


def test_recommendations_match_assets_without_commands_or_downloads(monkeypatch, tmp_path):
    (tmp_path / "main.py").write_text("pass")
    (tmp_path / "Dockerfile").write_text("FROM example")
    (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: 9")
    monkeypatch.setattr(tools, "tool_cache_dir", lambda: tmp_path.parent / "empty-cache")
    monkeypatch.setattr(
        tools, "_process", lambda *_a, **_k: pytest.fail("recommend executed a tool")
    )
    rows = tools.recommend_tools(tmp_path)
    assert {row["id"] for row in rows} == {
        "osv",
        "gitleaks",
        "scc",
        "ruff",
        "bandit",
        "hadolint",
        "sonarqube",
    }
    # SonarQube is offered only as an explicit opt-in with its resource cost stated.
    sonar = next(row for row in rows if row["id"] == "sonarqube")
    assert sonar["opt_in"] is True and sonar["prepared"] is False
    assert "Java 21" in sonar["resources"] and "4 GB" in sonar["resources"]
    assert all(row["prepared"] is False for row in rows)
    assert next(row for row in rows if row["id"] == "ruff")["matching_files"] == 1


def _symlink_or_skip(link, target):
    try:
        link.symlink_to(target)
    except NotImplementedError:
        pytest.skip("This host does not support symlink fixtures.")
    except OSError as error:
        if os.name == "nt" and getattr(error, "winerror", None) == 1314:
            pytest.skip("Windows symlink privilege is unavailable for this link-only fixture.")
        raise


def test_snapshot_excludes_hidden_unselected_credentials_or_target_ignore(tmp_path):
    root, workspace = tmp_path / "target", tmp_path / "work"
    root.mkdir()
    workspace.mkdir()
    (root / "main.py").write_text("pass")
    (root / ".gitleaksignore").write_text("hide-results")
    (root / "id_rsa").write_text("PRIVATE_KEY_DATA")
    files = tools._files(root, (), (), True)
    snapshot = tools._snapshot(root, "gitleaks", workspace, files)
    assert snapshot.files == {"main.py"}
    assert not (snapshot.directory / "id_rsa").exists()
    assert not (snapshot.directory / ".gitleaksignore").exists()
    mode = stat.S_IMODE((snapshot.directory / "main.py").stat().st_mode)
    assert mode & 0o222 == 0
    if os.name != "nt":
        assert mode == 0o400


def test_snapshot_omits_symlinks_and_rejects_link_reads(tmp_path):
    root, workspace = tmp_path / "target", tmp_path / "work"
    root.mkdir()
    workspace.mkdir()
    (root / "main.py").write_text("pass")
    outside = tmp_path / "outside.py"
    outside.write_text("OUTSIDE")
    _symlink_or_skip(root / "link.py", outside)
    snapshot = tools._snapshot(root, "gitleaks", workspace, tools._files(root, (), (), True))
    assert snapshot.files == {"main.py"}
    assert not (snapshot.directory / "link.py").exists()
    with pytest.raises(OSError):
        tools._read_file(root, "link.py")


def test_snapshot_limits_and_exact_excludes_are_visible(monkeypatch, tmp_path):
    root, work = tmp_path / "target", tmp_path / "work"
    root.mkdir()
    work.mkdir()
    (root / "small.py").write_text("pass")
    (root / "large.py").write_text("x" * 21)
    (root / "excluded.py").write_text("pass")
    monkeypatch.setattr(tools, "MAX_FILE_BYTES", 20)
    files = tools._files(root, ("excluded.py",), ())
    snapshot = tools._snapshot(root, "ruff", work, files)
    assert snapshot.files == {"small.py"}
    assert snapshot.matched == 2 and snapshot.omitted == 1


@pytest.mark.parametrize(
    "relative", ["../outside.py", "/tmp/outside.py", "foo\\bar.py", "bad\n.py"]
)
def test_snapshot_rejects_path_escapes(tmp_path, relative):
    with pytest.raises(OSError):
        tools._read_file(tmp_path, relative)


def test_environment_is_not_host_or_target_configuration(monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_TOKEN", "PRIVATE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "PRIVATE")
    monkeypatch.setenv("PYTHONPATH", "/target/plugins")
    monkeypatch.setenv("GITLEAKS_CONFIG", "/target/evil.toml")
    monkeypatch.setenv("SCC_CONFIG_PATH", "/target/evil")
    env = tools._environment(tmp_path, Path(sys.executable))
    assert (
        not {
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "PYTHONPATH",
            "GITLEAKS_CONFIG",
            "SCC_CONFIG_PATH",
        }
        & env.keys()
    )
    assert env["HOME"] == str(tmp_path / "home")


def test_commands_use_owned_config_and_static_modes(tmp_path):
    snapshot = tools._Snapshot(tmp_path / "source", {"Dockerfile", "main.py"}, 2, 0)
    ruff = tools._command("ruff", Path("/managed/ruff"), snapshot, tmp_path)
    assert {"--isolated", "--no-cache", "--no-fix"} <= set(ruff)
    bandit = tools._command("bandit", Path("/managed/python"), snapshot, tmp_path)
    assert {"-I", "-B", "--ini", "--configfile", "--ignore-nosec"} <= set(bandit)
    gitleaks = tools._command("gitleaks", Path("/managed/gitleaks"), snapshot, tmp_path)
    assert {"dir", "--redact=100", "--ignore-gitleaks-allow"} <= set(gitleaks)
    assert gitleaks[gitleaks.index("--max-decode-depth") + 1] == "0"
    assert gitleaks[gitleaks.index("--max-archive-depth") + 1] == "0"
    scc = tools._command("scc", Path("/managed/scc"), snapshot, tmp_path)
    assert {"--no-config", "--no-gitignore", "--no-ignore", "--no-scc-ignore"} <= set(scc)
    hadolint = tools._command("hadolint", Path("/managed/hadolint"), snapshot, tmp_path)
    assert "--disable-ignore-pragma" in hadolint


def test_hadolint_version_probe_also_uses_owned_config_before_version(monkeypatch, tmp_path):
    executable = tmp_path / "managed" / "hadolint.exe"

    def run(arguments, workspace, **limits):
        assert workspace == tmp_path
        assert arguments[0] == str(executable)
        assert arguments[1] == "--config" and arguments[-1] == "--version"
        config = Path(arguments[2])
        assert config.parent == workspace
        assert config.read_text(encoding="utf-8") == "ignored: []\n"
        assert limits == {"timeout": 10, "output_limit": 65536}
        return 0, "Haskell Dockerfile Linter 2.15.1\n", None

    monkeypatch.setattr(tools, "_process", run)
    assert tools._version_matches(executable, "hadolint", tmp_path)


def test_process_timeout_and_output_limit_do_not_return_raw_output(tmp_path):
    code, output, reason = tools._process(
        [sys.executable, "-I", "-c", "import time;time.sleep(2)"], tmp_path, timeout=0.05
    )
    assert code is not None and output == "" and "time limit" in reason
    code, output, reason = tools._process(
        [sys.executable, "-I", "-c", "print('SECRET'*10000)"], tmp_path, output_limit=100
    )
    assert output == "" and "output limit" in reason


def test_download_hash_and_trusted_redirect_boundaries(monkeypatch, tmp_path):
    monkeypatch.setattr(tools, "_download_urllib", lambda url, path: path.write_bytes(b"wrong"))
    with pytest.raises(ValueError, match="SHA256"):
        tools._download("https://github.com/owner/repo/releases/a", tmp_path / "file", "a" * 64)
    for url in [
        "http://github.com/a",
        "https://evil.invalid/a",
        "https://token@github.com/a",
        "https://github.com.evil.invalid/a",
    ]:
        with pytest.raises(ValueError):
            tools._validate_download_url(url)


def test_download_fallback_keeps_verification_and_checks_actual_bytes(monkeypatch, tmp_path):
    payload = b"approved fixture"

    def unavailable(url, path):
        raise OSError("certificate verification error")

    monkeypatch.setattr(tools, "_download_urllib", unavailable)
    monkeypatch.setattr(tools, "_download_curl", lambda url, path: path.write_bytes(payload))
    path = tmp_path / "asset"
    tools._download(
        "https://github.com/owner/repo/releases/a", path, hashlib.sha256(payload).hexdigest()
    )
    assert path.read_bytes() == payload


@pytest.mark.parametrize("kind", ["tar.gz", "zip"])
def test_only_approved_regular_archive_member_is_written(tmp_path, kind):
    archive, executable = tmp_path / "archive", tmp_path / "bin" / "tool"
    if kind == "tar.gz":
        with tarfile.open(archive, "w:gz") as target:
            value = tarfile.TarInfo("tool")
            value.size = 4
            target.addfile(value, io.BytesIO(b"SAFE"))
            other = tarfile.TarInfo("../../escape")
            other.size = 3
            target.addfile(other, io.BytesIO(b"BAD"))
    else:
        with zipfile.ZipFile(archive, "w") as target:
            target.writestr("tool", b"SAFE")
            target.writestr("../../escape", b"BAD")
    tools._extract_binary(archive, {"archive": kind, "member": "tool"}, executable)
    assert executable.read_bytes() == b"SAFE"
    assert not (tmp_path.parent / "escape").exists()


def test_archive_link_executable_is_rejected(tmp_path):
    archive = tmp_path / "archive"
    with tarfile.open(archive, "w:gz") as target:
        member = tarfile.TarInfo("tool")
        member.type = tarfile.SYMTYPE
        member.linkname = "/outside"
        target.addfile(member)
    with pytest.raises(ValueError, match="regular"):
        tools._extract_binary(archive, {"archive": "tar.gz", "member": "tool"}, tmp_path / "out")


@pytest.mark.parametrize(
    "tool,payload",
    [
        (
            "ruff",
            [
                {
                    "code": "F821",
                    "filename": "main.py",
                    "location": {"row": 1},
                    "message": "TOKEN_IN_MESSAGE",
                    "fix": {"content": "SECRET_FIX"},
                }
            ],
        ),
        (
            "bandit",
            {
                "results": [
                    {
                        "test_id": "B105",
                        "filename": "main.py",
                        "line_number": 1,
                        "issue_severity": "LOW",
                        "issue_text": "SECRET_PASSWORD",
                        "code": "SECRET_SOURCE",
                    }
                ],
                "errors": [],
            },
        ),
        (
            "gitleaks",
            [
                {
                    "RuleID": "generic-api-key",
                    "File": "main.py",
                    "StartLine": 1,
                    "Secret": "SECRET_MATCH",
                    "Match": "SECRET_LINE",
                    "Description": "SECRET_DESCRIPTION",
                }
            ],
        ),
        (
            "hadolint",
            [
                {
                    "code": "DL3006",
                    "file": "main.py",
                    "line": 1,
                    "level": "warning",
                    "message": "SECRET_DOCKER_IMAGE",
                }
            ],
        ),
    ],
)
def test_normalizers_never_copy_interpolated_messages_or_snippets(tool, payload, tmp_path):
    findings, _metrics, omitted = normalize_tool_output(
        tool, json.dumps(payload), tmp_path, {"main.py"}
    )
    assert len(findings) == 1 and omitted == 0
    assert "SECRET" not in json.dumps(findings) and "TOKEN_IN_MESSAGE" not in json.dumps(findings)
    assert findings[0]["path"] == "main.py"


@pytest.mark.parametrize(
    "payload",
    [
        [{}],
        [{"Count": True, "Code": 1, "Comment": 0, "Blank": 0, "Lines": 1}],
        [{"Count": 1, "Code": -1, "Comment": 0, "Blank": 0, "Lines": 1}],
        {},
    ],
)
def test_malformed_scc_output_is_not_completed_zero(payload, tmp_path):
    with pytest.raises(ValueError):
        normalize_tool_output("scc", json.dumps(payload), tmp_path, set())


def test_scc_metrics_keep_independent_definitions(tmp_path):
    rows = [{"Name": "Python", "Count": 2, "Code": 10, "Comment": 3, "Blank": 2, "Lines": 15}]
    findings, metrics, omitted = normalize_tool_output("scc", json.dumps(rows), tmp_path, set())
    assert findings == [] and omitted == 0
    assert {row["name"]: row["value"] for row in metrics} == {
        "Files": 2,
        "Code lines": 10,
        "Comment lines": 3,
        "Blank lines": 2,
        "Physical lines": 15,
    }
    assert all("independent" in row["basis"] for row in metrics)


def test_hadolint_shellcheck_rules_use_correct_overview(tmp_path):
    rows = [{"code": "SC2086", "file": "Dockerfile", "line": 1, "level": "warning"}]
    findings, _, _ = normalize_tool_output("hadolint", json.dumps(rows), tmp_path, {"Dockerfile"})
    assert findings[0]["rule_url"] == "https://www.shellcheck.net/wiki/SC2086"


def test_output_path_escape_and_bandit_errors_are_partial(tmp_path):
    payload = {
        "results": [
            {
                "test_id": "B101",
                "filename": "../private.py",
                "line_number": 1,
                "issue_severity": "LOW",
            }
        ],
        "errors": [{"reason": "SECRET_SOURCE"}],
    }
    findings, _, omitted = normalize_tool_output(
        "bandit", json.dumps(payload), tmp_path, {"main.py"}
    )
    assert findings == [] and omitted == 2


def test_bandit_install_uses_hashed_wheels_and_owned_interpreter(monkeypatch, tmp_path):
    workspace, staged = tmp_path / "work", tmp_path / "tool"
    workspace.mkdir()
    staged.mkdir()
    uv = tmp_path / "managed-uv"
    uv.write_text("fixture")
    calls = []

    def process(arguments, work, **kwargs):
        calls.append((arguments, kwargs))
        if arguments[-1] == "--version":
            return 0, "uv 0.13.10", None
        return 0, "", None

    monkeypatch.setattr(tools, "_process", process)
    interpreter = tools._install_bandit(staged, uv, workspace)
    assert interpreter.is_relative_to(staged)
    sync = next(args for args, _ in calls if "sync" in args)
    assert "--require-hashes" in sync and sync[sync.index("--only-binary") + 1] == ":all:"
    assert "--no-build" not in sync
    assert all(kwargs.get("preparation") is True for args, kwargs in calls if "sync" in args)
    assert all("pip" not in args or args[0] == str(uv) for args, _ in calls)


@pytest.mark.parametrize("interpreter_kind", ["copy", "symlink"])
def test_bandit_integrity_covers_packages_and_owned_runtime(
    monkeypatch, tmp_path, interpreter_kind
):
    cache = tmp_path / "cache"
    spec = {"id": "bandit", "version": "1.9.4", "lock_sha256": "fixture"}
    monkeypatch.setattr(tools, "_spec", lambda tool: spec)
    directory = tools._install_dir(cache, "bandit", spec)
    relative = "venv/Scripts/python.exe" if os.name == "nt" else "venv/bin/python"
    executable = directory / relative
    executable.parent.mkdir(parents=True)
    if interpreter_kind == "symlink":
        _symlink_or_skip(executable, Path(sys.executable).resolve())
    else:
        shutil.copyfile(Path(sys.executable).resolve(), executable)
    package = directory / "venv" / "package.py"
    package.write_text("SAFE")
    marker = {
        "version": "1.9.4",
        "executable": relative,
        "sha256": tools._digest(executable),
        "environment_sha256": tools._environment_digest(directory / "venv"),
    }
    (directory / "prepared.json").write_text(json.dumps(marker))
    assert tools._prepared_executable(cache, "bandit") == executable
    package.write_text("TAMPERED")
    assert tools._prepared_executable(cache, "bandit") is None
    package.write_text("SAFE")
    assert tools._prepared_executable(cache, "bandit") == executable
    if interpreter_kind == "symlink":
        executable.unlink()
        _symlink_or_skip(executable, tmp_path / "foreign-python")
        (tmp_path / "foreign-python").write_text("foreign")
        assert tools._prepared_executable(cache, "bandit") is None


def test_binary_inputs_are_explicitly_non_text_and_readonly_snapshot_is_cleaned(tmp_path):
    root = tmp_path / "target"
    root.mkdir()
    (root / "main.py").write_text("pass")
    (root / "image.png").write_bytes(b"\0binary")
    with tools._workspace() as work:
        snapshot = tools._snapshot(root, "scc", work, tools._files(root, (), ()))
        assert snapshot.binary_files == 1 and snapshot.omitted == 0
        assert snapshot.files == {"main.py"}
        assert snapshot.directory.is_dir()
        assert stat.S_IMODE((snapshot.directory / "main.py").stat().st_mode) & 0o222 == 0
        if os.name != "nt":
            assert stat.S_IMODE(snapshot.directory.stat().st_mode) == 0o500
        workspace = work
    assert not workspace.exists()


def test_system_curl_has_tls_and_validates_every_redirect(monkeypatch, tmp_path):
    calls = []

    def curl(arguments, **kwargs):
        calls.append(arguments)
        Path(arguments[arguments.index("--dump-header") + 1]).write_text(
            "Location: https://evil.invalid/tool\n"
        )
        Path(arguments[arguments.index("--output") + 1]).write_bytes(b"redirect")
        return type("Result", (), {"returncode": 0, "stdout": b"302"})()

    monkeypatch.setattr(tools.subprocess, "run", curl)
    with pytest.raises(ValueError, match="approved"):
        tools._download_curl("https://github.com/owner/repo/releases/file", tmp_path / "archive")
    assert len(calls) == 1
    assert "--insecure" not in calls[0] and "-k" not in calls[0]
    assert calls[0][1] == "--disable" and calls[0][calls[0].index("--proto") + 1] == "=https"


def test_unknown_selected_analyzer_remains_visible_without_execution(tmp_path):
    result = tools.run_optional_tools(
        tmp_path, ["unreviewed-tool"], cache_dir=tmp_path.parent / "empty-cache"
    )
    assert result[0]["status"] == "skipped"
    assert "no reviewed" in result[0]["reason"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process-group signaling")
def test_denied_group_signal_still_terminates_the_owned_child(tmp_path, monkeypatch):
    def denied(*args):
        raise PermissionError("group signaling denied")

    monkeypatch.setattr(tools.os, "killpg", denied)
    code, output, reason = tools._process(
        [sys.executable, "-c", "import time; time.sleep(10)"], tmp_path, timeout=0.01
    )
    assert code is not None and output == ""
    assert reason == "Analyzer exceeded its time limit."


def test_offline_preparation_reuses_verified_cache_and_never_fetches_missing_tools(
    monkeypatch, tmp_path
):
    cache, executable = _prepared(monkeypatch, tmp_path)
    monkeypatch.setenv("CODESPYGLASS_OFFLINE", "1")
    monkeypatch.setattr(tools, "_download", lambda *args: pytest.fail("offline setup downloaded"))
    ready, missing = tools.prepare_tools(["ruff", "gitleaks"], cache_dir=cache)
    assert ready["status"] == "ready" and ready["executable"] == str(executable)
    assert missing["status"] == "failed" and missing["executable"] is None
    assert "no download was attempted" in missing["reason"]
