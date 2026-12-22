"""Component preflight cannot execute target tools, fetch or prepare implicitly."""

import hashlib
import json
import os
import shutil

import pytest

from codespyglass import assessment_components as components
from codespyglass import optional_tools, web_runtime


@pytest.fixture
def no_effects(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Preflight must not prepare, download or execute")

    monkeypatch.setattr(optional_tools, "prepare_tools", forbidden)
    monkeypatch.setattr(optional_tools, "_download", forbidden)
    monkeypatch.setattr(web_runtime, "prepare_runtime", forbidden)
    monkeypatch.setattr(web_runtime, "runtime_status", forbidden)
    monkeypatch.setattr(web_runtime.subprocess, "run", forbidden)


def test_registry_has_fixed_reviewed_component_ids_and_explicit_pins():
    registry = {item.id: item for item in components.component_registry()}
    assert {
        "core",
        "node",
        "website-tools",
        "chromium",
        "git",
        "sonarqube",
        *optional_tools._METADATA,
    } == set(registry)
    assert dict(registry["sonarqube"].pins)["version"] == "26.12.0.136340"
    assert dict(registry["sonarqube"].pins)["scanner_version"] == "8.3.1.16491"
    assert dict(registry["node"].pins)["minimum_version"] == "22.19.0"
    assert dict(registry["chromium"].pins)["revision"] == "1255"
    assert all(item.release_acceptance == "not_established" for item in registry.values())
    for tool, row in optional_tools._METADATA.items():
        assert dict(registry[tool].pins)["version"] == row[1]


def test_preflight_absent_components_never_prepares_or_searches_target(
    no_effects, monkeypatch, tmp_path
):
    cache = tmp_path / "cache"
    target = tmp_path / "project"
    target.mkdir()
    monkeypatch.setattr(optional_tools, "_prepared_executable", lambda *args: None)
    monkeypatch.setattr(web_runtime, "runtime_directory", lambda: tmp_path / "web")
    results = components.preflight_components(
        ["core", "ruff", "node", "git", "chromium"], cache_dir=cache, target_root=target
    )
    by_id = {item.id: item for item in results}
    assert by_id["core"].status == "ready"
    assert by_id["ruff"].status == "preparation_required"
    assert by_id["node"].status == "needs_user_action"
    assert by_id["git"].status == "needs_user_action"
    assert by_id["chromium"].status == "preparation_required"
    assert not cache.exists()
    assert not list(target.iterdir())


def test_unknown_ids_and_platforms_cannot_trigger_a_fallback(no_effects):
    with pytest.raises(ValueError, match="reviewed component"):
        components.preflight_components(["https://example.invalid/tool"])
    records = components.preflight_components(["core", "ruff", "node"], platform_id="other-mips")
    assert all(item.status == "unsupported" for item in records)


def test_ready_native_cache_reuses_integrity_check_without_install(
    no_effects, monkeypatch, tmp_path
):
    binary = tmp_path / "ruff"
    binary.write_bytes(b"inert cached fixture")
    monkeypatch.setattr(optional_tools, "_prepared_executable", lambda cache, tool: binary)
    result = components.preflight_components(["ruff"], cache_dir=tmp_path / "cache")[0]
    assert result.status == "ready"
    assert result.evidence_level == "existing_native_integrity_check"
    assert result.cached is True
    assert str(tmp_path) not in json.dumps(result.to_dict())


def test_vetted_node_git_and_browser_require_matching_regular_bytes(
    no_effects, monkeypatch, tmp_path
):
    web = tmp_path / "website"
    (web / "browsers").mkdir(parents=True)
    monkeypatch.setattr(web_runtime, "runtime_directory", lambda: web)
    pins = []
    for component, version, path in [
        ("node", "22.19.0", tmp_path / "node"),
        ("git", "2.47.0", tmp_path / "git"),
        ("chromium", "1255", web / "browsers" / "browser"),
    ]:
        path.write_bytes(component.encode())
        pins.append(
            components.VettedExecutable(
                component, path, hashlib.sha256(path.read_bytes()).hexdigest(), version
            )
        )
    results = components.preflight_components(["node", "git", "chromium"], vetted_executables=pins)
    assert all(item.status == "ready" for item in results)
    pins[0].path.write_bytes(b"changed")
    assert (
        components.preflight_components(["node"], vetted_executables=pins)[0].status
        == "needs_user_action"
    )


def test_vetted_executable_inside_target_is_not_accepted(no_effects, tmp_path):
    binary = tmp_path / "node"
    binary.write_bytes(b"target content")
    pin = components.VettedExecutable(
        "node", binary, hashlib.sha256(binary.read_bytes()).hexdigest(), "22.19.0"
    )
    result = components.preflight_components(
        ["node"], vetted_executables=[pin], target_root=tmp_path
    )[0]
    assert result.status == "needs_user_action"


def test_prepare_requires_explicit_consent_even_for_selected_ids(no_effects, monkeypatch, tmp_path):
    monkeypatch.setattr(optional_tools, "_prepared_executable", lambda *args: None)
    records = components.prepare_components(["ruff"], consent=False, cache_dir=tmp_path / "cache")
    assert records[0].status == "needs_user_action"
    assert records[0].reason_code == "preparation_not_authorized"
    assert not (tmp_path / "cache").exists()


def test_native_preparation_delegates_only_selected_reviewed_ids(monkeypatch, tmp_path):
    ready = set()
    calls = []
    monkeypatch.setattr(
        optional_tools,
        "_prepared_executable",
        lambda cache, tool: tmp_path / tool if tool in ready else None,
    )

    def prepare(ids, **kwargs):
        calls.append((tuple(ids), kwargs))
        ready.add("ruff")
        return [
            {"id": "ruff", "status": "ready"},
            {"id": "scc", "status": "failed", "reason": "PRIVATE_MARKER"},
        ]

    monkeypatch.setattr(optional_tools, "prepare_tools", prepare)
    records = components.prepare_components(
        ["ruff", "scc"], consent=True, cache_dir=tmp_path / "cache"
    )
    assert calls[0][0] == ("ruff", "scc")
    assert records[0].status == "ready"
    assert records[1].status == "failed"
    assert "PRIVATE_MARKER" not in json.dumps([item.to_dict() for item in records])


def test_managed_node_git_unavailability_does_not_download_arbitrary_assets(no_effects):
    results = components.prepare_components(["node", "git"], consent=True)
    assert all(item.status == "needs_user_action" for item in results)


def test_website_preparation_without_vetted_node_cannot_invoke_existing_backend(
    no_effects, monkeypatch, tmp_path
):
    monkeypatch.setattr(web_runtime, "runtime_directory", lambda: tmp_path / "web")
    result = components.prepare_components(["website-tools", "chromium"], consent=True)
    assert all(item.status == "needs_user_action" for item in result)


def _write_web_cache(directory):
    directory.mkdir(parents=True, exist_ok=True)
    for name in web_runtime.ASSET_FILES:
        shutil.copyfile(web_runtime.ASSETS / name, directory / name)
    marker = {
        "schema_version": "1.0",
        "lighthouse": "13.7.0",
        "axe": "4.14.1",
        "playwright": "1.65.2",
        "chromium_revision": "1255",
    }
    (directory / "ready.json").write_text(json.dumps(marker))
    for package, version in [
        ("lighthouse", "13.7.0"),
        ("axe-core", "4.14.1"),
        ("playwright", "1.65.2"),
    ]:
        path = directory / "node_modules" / package
        path.mkdir(parents=True)
        (path / "package.json").write_text(json.dumps({"version": version}))


def test_cached_website_metadata_is_distinct_from_vetted_browser_identity(
    no_effects, monkeypatch, tmp_path
):
    directory = tmp_path / "website"
    _write_web_cache(directory)
    monkeypatch.setattr(web_runtime, "runtime_directory", lambda: directory)
    result = components.preflight_components(["website-tools", "chromium"])
    assert result[0].status == "ready"
    assert result[0].evidence_level == "p31_cache_metadata_only"
    assert result[1].status == "needs_user_action"
    assert result[1].reason_code == "browser_identity_unverified"


def _vetted_node_with_npm(tmp_path, monkeypatch):
    node, npm = tmp_path / "node", tmp_path / "npm"
    node.write_bytes(b"authored inert Node fixture")
    npm.write_bytes(b"authored inert npm fixture")
    pin = components.VettedExecutable(
        "node",
        node,
        hashlib.sha256(node.read_bytes()).hexdigest(),
        "22.19.0",
        npm,
        hashlib.sha256(npm.read_bytes()).hexdigest(),
    )
    monkeypatch.setattr(
        components.shutil, "which", lambda name: str(node if name == "node" else npm)
    )
    return pin


def test_explicit_web_preparation_delegates_once_with_vetted_pair_and_no_env_changes(
    monkeypatch, tmp_path
):
    pin = _vetted_node_with_npm(tmp_path, monkeypatch)
    directory = tmp_path / "website"
    monkeypatch.setattr(web_runtime, "runtime_directory", lambda: directory)
    calls = []

    def prepare():
        calls.append(True)
        _write_web_cache(directory)
        return {"prepared": True}

    monkeypatch.setattr(web_runtime, "prepare_runtime", prepare)
    before = dict(os.environ)
    records = components.prepare_components(
        ["website-tools", "chromium"], consent=True, vetted_executables=[pin]
    )
    assert len(calls) == 1
    assert all(item.status == "ready" for item in records)
    assert dict(os.environ) == before


def test_unsafe_web_cache_blocks_preparation_before_existing_api(no_effects, monkeypatch, tmp_path):
    pin = _vetted_node_with_npm(tmp_path, monkeypatch)
    real = tmp_path / "real"
    real.mkdir()
    linked = tmp_path / "website"
    try:
        linked.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("Host cannot create directory links")
    monkeypatch.setattr(web_runtime, "runtime_directory", lambda: linked)
    records = components.prepare_components(
        ["website-tools"], consent=True, vetted_executables=[pin]
    )
    assert records[0].status == "failed"
    assert not list(real.iterdir())


def test_offline_and_optional_probe_failures_are_static_and_independent(
    no_effects, monkeypatch, tmp_path
):
    monkeypatch.setattr(optional_tools, "_prepared_executable", lambda *args: None)
    monkeypatch.setenv("CODESPYGLASS_OFFLINE", "1")
    assert (
        components.prepare_components(["ruff"], consent=True, cache_dir=tmp_path / "cache")[
            0
        ].reason_code
        == "offline_component_missing"
    )

    def broken(*args):
        raise RuntimeError("PRIVATE_MARKER " + str(tmp_path))

    monkeypatch.setattr(optional_tools, "_prepared_executable", broken)
    records = components.preflight_components(["core", "ruff"], cache_dir=tmp_path / "cache")
    assert [item.status for item in records] == ["ready", "failed"]
    output = json.dumps([item.to_dict() for item in records])
    assert "PRIVATE_MARKER" not in output and str(tmp_path) not in output
