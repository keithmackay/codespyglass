"""deps.dev identity normalisation, missing-response reporting and non-registry inputs."""

from __future__ import annotations

import json
import subprocess

import pytest

from codespyglass.analyzers.dependencies import Dependency, discover_dependencies
from codespyglass.analyzers.osv_scanner import (
    _deps_dev_http_batch_fallback,
    _deps_dev_identity,
    _pypi_version,
)


@pytest.mark.parametrize(
    "spelling,normal",
    [
        ("3.18", "3.18.0"),
        ("2026.6", "2026.6.0"),
        ("1.33", "1.33.0"),
        ("1", "1.0.0"),
        ("1.2.3", "1.2.3"),
        ("1.2.3.4", "1.2.3.4"),
        ("1.2.3.0", "1.2.3.0"),
        ("v1.2", "1.2.0"),
        ("01.002.0003", "1.2.3"),
        ("0.66b2", "0.66.0b2"),
        ("0.66B2", "0.66.0b2"),
        ("0.66.beta.2", "0.66.0b2"),
        ("1.0alpha1", "1.0.0a1"),
        ("1.0-a", "1.0.0a0"),
        ("1.0c1", "1.0.0rc1"),
        ("1.0pre2", "1.0.0rc2"),
        ("1.0preview3", "1.0.0rc3"),
        ("1.0RC1", "1.0.0rc1"),
        ("1.0-1", "1.0.0.post1"),
        ("1.0.post", "1.0.0.post0"),
        ("1.0rev2", "1.0.0.post2"),
        ("1.0-r3", "1.0.0.post3"),
        ("1.0_post_04", "1.0.0.post4"),
        ("1.0dev", "1.0.0.dev0"),
        ("1.0.DEV5", "1.0.0.dev5"),
        ("1.0rc1.post2.dev3", "1.0.0rc1.post2.dev3"),
        ("0!1.0", "1.0.0"),
        ("2!1.0", "2!1.0.0"),
        ("1.0+Local-Build_7", "1.0.0+local.build.7"),
        (" 1.0 ", "1.0.0"),
    ],
)
def test_pypi_version_normal_form(spelling, normal):
    assert _pypi_version(spelling) == normal


@pytest.mark.parametrize("spelling", ["1.0.*", "not-a-version", "1.0.0-foo", "==1.0", ""])
def test_pypi_version_falls_back_to_verbatim_when_not_pep440(spelling):
    assert _pypi_version(spelling) == spelling


@pytest.mark.parametrize(
    "requested,returned",
    [
        ("3.18", "3.18.0"),
        ("2026.6", "2026.6.0"),
        ("0.66b2", "0.66.0b2"),
        ("1.0.post1", "1.0.0.post1"),
    ],
)
def test_pypi_identity_matches_deps_dev_padding(requested, returned):
    assert _deps_dev_identity("PYPI", "Pkg_Name", requested) == _deps_dev_identity(
        "PYPI", "pkg-name", returned
    )


@pytest.mark.parametrize(
    "requested,returned",
    [
        ("3.18", "3.18.1"),
        ("3.18.1", "3.18.0"),
        ("1.2.3", "1.2.3.0"),
        ("0.66b2", "0.66.0b3"),
        ("0.66b2", "0.66.0rc2"),
        ("1.0", "1.0.0.post0"),
        ("1.0", "1.0.0.dev0"),
        ("1.0", "1!1.0.0"),
    ],
)
def test_pypi_identity_never_matches_another_version(requested, returned):
    assert _deps_dev_identity("PYPI", "pkg", requested) != _deps_dev_identity(
        "PYPI", "pkg", returned
    )


def _stub_curl(monkeypatch, respond):
    """Answer each versionbatch request with ``respond(versionKey)`` (or ``None``)."""

    def fake_run(command, **kwargs):
        requests = json.loads(kwargs["input"])["requests"]
        responses = []
        for item in requests:
            answer = respond(item["versionKey"])
            if answer is not None:
                responses.append(answer)
        return subprocess.CompletedProcess(
            command, 0, json.dumps({"responses": responses}) + "\n200", ""
        )

    monkeypatch.setattr("codespyglass.analyzers.osv_scanner.shutil.which", lambda _: "curl")
    monkeypatch.setattr(subprocess, "run", fake_run)


def test_batch_fallback_records_licenses_for_padded_pypi_versions(monkeypatch):
    padded = {"idna": "3.18.0", "pytz": "2026.6.0", "jsonpatch": "1.33.0", "pre": "0.66.0b2"}

    def respond(key):
        return {
            "request": {"versionKey": key},
            "version": {
                "versionKey": key | {"version": padded[key["name"]]},
                "licenses": ["MIT"],
            },
        }

    _stub_curl(monkeypatch, respond)
    dependencies = [
        Dependency("pypi", "idna", "3.18", "uv.lock"),
        Dependency("pypi", "pytz", "2026.6", "uv.lock"),
        Dependency("pypi", "jsonpatch", "1.33", "uv.lock"),
        Dependency("pypi", "pre", "==0.66b2", "requirements.txt", "declared"),
    ]
    licenses, status, message, missing = _deps_dev_http_batch_fallback(dependencies)

    assert status == "completed"
    assert missing == []
    assert "0 exact version response(s) were missing" in message
    # The dependency's own spelling is reported, not deps.dev's padded form.
    assert {(item.package, item.version, tuple(item.licenses)) for item in licenses} == {
        ("idna", "3.18", ("MIT",)),
        ("pytz", "2026.6", ("MIT",)),
        ("jsonpatch", "1.33", ("MIT",)),
        ("pre", "==0.66b2", ("MIT",)),
    }


def test_batch_fallback_names_missing_packages_by_category(monkeypatch):
    def respond(key):
        if key["name"] == "absent":
            return {"request": {"versionKey": key}}
        if key["name"] == "drifted":
            return {
                "request": {"versionKey": key},
                "version": {"versionKey": key | {"version": "9.9.9"}, "licenses": ["MIT"]},
            }
        if key["name"] == "silent":
            return None
        return {
            "request": {"versionKey": key},
            "version": {"versionKey": key, "licenses": ["MIT"]},
        }

    _stub_curl(monkeypatch, respond)
    dependencies = [
        Dependency("npm", "absent", "1.0.0", "package-lock.json"),
        Dependency("npm", "drifted", "1.0.0", "package-lock.json"),
        Dependency("npm", "silent", "2.0.0", "package-lock.json"),
        Dependency("npm", "present", "1.0.0", "package-lock.json"),
    ]
    licenses, status, message, missing = _deps_dev_http_batch_fallback(dependencies)

    assert status == "partial"
    assert [item.package for item in licenses] == ["present"]
    assert "3 exact version response(s) were missing" in message
    assert "npm absent 1.0.0 (not found in registry)" in message
    assert "npm drifted 1.0.0 (identity mismatch)" in message
    assert "npm silent 2.0.0 (no response)" in message
    assert {(item.package, item.category, item.returned_version) for item in missing} == {
        ("absent", "not found in registry", None),
        ("drifted", "identity mismatch", "9.9.9"),
        ("silent", "no response", None),
    }
    assert all(item.source_path == "package-lock.json" for item in missing)


def test_batch_fallback_message_names_at_most_five_missing(monkeypatch):
    _stub_curl(monkeypatch, lambda key: {"request": {"versionKey": key}})
    dependencies = [Dependency("npm", f"pkg-{index}", "1.0.0", "a.json") for index in range(7)]
    _, _, message, missing = _deps_dev_http_batch_fallback(dependencies)

    assert len(missing) == 7
    assert message.count("(not found in registry)") == 5
    assert "and 2 more" in message


def test_npm_alias_records_real_package_and_keeps_alias(tmp_path):
    content = {
        "name": "sample",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "sample"},
            "node_modules/string-width-cjs": {
                "name": "string-width",
                "version": "4.2.3",
                "resolved": "https://registry.npmjs.org/string-width/-/string-width-4.2.3.tgz",
            },
            "node_modules/@scope/react-is-18": {
                "version": "18.2.0",
                "resolved": "https://registry.npmjs.org/react-is/-/react-is-18.2.0.tgz",
            },
            "node_modules/@scope/scoped-alias": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/@other/real/-/real-1.0.0.tgz",
            },
            "node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
            },
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(content), encoding="utf-8")
    dependencies = discover_dependencies(tmp_path)

    assert {(item.name, item.version, item.aliases) for item in dependencies} == {
        ("string-width", "4.2.3", ("string-width-cjs",)),
        ("react-is", "18.2.0", ("@scope/react-is-18",)),
        ("@other/real", "1.0.0", ("@scope/scoped-alias",)),
        ("left-pad", "1.3.0", ()),
    }
    assert dependencies[0].to_dict()["aliases"] is not None


def test_npm_alias_lookup_queries_real_name(tmp_path, monkeypatch):
    content = {
        "lockfileVersion": 3,
        "packages": {
            "node_modules/string-width-cjs": {"name": "string-width", "version": "4.2.3"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(content), encoding="utf-8")
    queried = []

    def respond(key):
        queried.append(key)
        return {"request": {"versionKey": key}, "version": {"versionKey": key, "licenses": ["MIT"]}}

    _stub_curl(monkeypatch, respond)
    licenses, status, _, _ = _deps_dev_http_batch_fallback(discover_dependencies(tmp_path))

    assert queried == [{"system": "NPM", "name": "string-width", "version": "4.2.3"}]
    assert status == "completed"
    assert [(item.package, item.licenses) for item in licenses] == [("string-width", ["MIT"])]


def test_legacy_npm_lock_alias_spelling_records_real_package(tmp_path):
    content = {
        "lockfileVersion": 1,
        "dependencies": {"string-width-cjs": {"version": "npm:string-width@4.2.3"}},
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(content), encoding="utf-8")
    dependencies = discover_dependencies(tmp_path)
    assert [(item.name, item.version, item.aliases) for item in dependencies] == [
        ("string-width", "4.2.3", ("string-width-cjs",))
    ]


def test_go_local_replace_and_zero_pseudo_version_are_non_registry(tmp_path, monkeypatch):
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n\ngo 1.23\n"
        "require (\n"
        " example.com/lib v1.2.3\n"
        " example.com/local v0.0.0\n"
        " example.com/sibling v1.0.0\n"
        " example.com/zero v0.0.0-00010101000000-000000000000\n"
        " example.com/forked v1.1.0\n"
        " example.com/pinned v2.0.0\n"
        ")\n"
        "replace example.com/local => ./local\n"
        "replace (\n"
        " example.com/sibling v1.0.0 => ../sibling\n"
        " example.com/pinned v1.0.0 => ./old\n"
        ")\n"
        "replace example.com/forked => example.com/fork v1.1.1\n",
        encoding="utf-8",
    )
    dependencies = discover_dependencies(tmp_path)
    assert {(item.name, item.version_kind) for item in dependencies} == {
        ("example.com/lib", "resolved"),
        ("example.com/local", "non_registry"),
        ("example.com/sibling", "non_registry"),
        ("example.com/zero", "non_registry"),
        ("example.com/forked", "resolved"),
        ("example.com/pinned", "resolved"),
    }

    queried = []

    def respond(key):
        queried.append(key["name"])
        return {"request": {"versionKey": key}, "version": {"versionKey": key, "licenses": ["MIT"]}}

    _stub_curl(monkeypatch, respond)
    _deps_dev_http_batch_fallback(dependencies)
    assert sorted(queried) == ["example.com/forked", "example.com/lib", "example.com/pinned"]


def test_batch_fallback_looks_up_requirements_pins_with_line_continuations(monkeypatch):
    # Issue #159: "attrs ==26.1.0 \" keeps its continuation in the stored declaration.
    requested = []

    def respond(key):
        requested.append(key["version"])
        return {"request": {"versionKey": key}, "version": {"versionKey": key, "licenses": ["MIT"]}}

    _stub_curl(monkeypatch, respond)
    dependencies = [
        Dependency("pypi", "attrs", "==26.1.0 \\", "requirements.txt", "declared"),
        Dependency("pypi", "ranged", ">=1.0 \\", "requirements.txt", "declared"),
    ]
    licenses, status, _, _ = _deps_dev_http_batch_fallback(dependencies)

    assert requested == ["26.1.0"]
    assert [(item.package, item.version) for item in licenses] == [("attrs", "==26.1.0 \\")]
    assert status == "partial"  # The range is never looked up as an exact release.
