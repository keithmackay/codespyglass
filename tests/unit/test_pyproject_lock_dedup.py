"""pyproject.toml declarations beside a Python lockfile are not counted twice (#183)."""

from codespyglass.analyzers.dependencies import (
    Dependency,
    discover_dependencies,
    without_lock_resolved_declarations,
)
from codespyglass.analyzers.osv_scanner import PackageLicense
from codespyglass.models import AnalyzerStatus
from codespyglass.priorities import build_priority_assessments

_PYPROJECT = """\
[project]
name = "demo"
dependencies = [
    "brotli==1.2.1; implementation_name == 'cpython' and sys_platform != 'ios'",
    "certifi>=2026.10.19",
]

[project.optional-dependencies]
default = [
    "certifi==2026.11.20 ; implementation_name == 'cpython'",
    "certifi==2026.11.20",
]
"""

_UV_LOCK = """\
version = 1

[[package]]
name = "brotli"
version = "1.2.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "certifi"
version = "2026.11.20"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "demo"
version = "0.1.0"
source = { editable = "." }
"""

_COMPLETE = [
    AnalyzerStatus("dependency_inventory", "completed"),
    AnalyzerStatus("vulnerability_lookup", "completed"),
    AnalyzerStatus("package_license_lookup", "completed"),
]


def _licenses():
    return [
        PackageLicense("brotli", "PyPI", "1.2.1", ["MIT"], [], "uv.lock"),
        PackageLicense("certifi", "PyPI", "2026.11.20", ["MPL-2.0"], [], "uv.lock"),
    ]


def _visibility(dependencies):
    return next(
        row
        for row in build_priority_assessments(
            dependencies=dependencies, package_licenses=_licenses(), analyzers=_COMPLETE
        )
        if row.metric_id == "dependencies.license_visibility"
    )


def test_pyproject_markers_are_not_stored_in_the_version(tmp_path):
    (tmp_path / "pyproject.toml").write_text(_PYPROJECT, encoding="utf-8")
    declared = {
        (item.name, item.version)
        for item in discover_dependencies(tmp_path)
        if isinstance(item, Dependency)
    }
    assert declared == {
        ("brotli", "==1.2.1"),
        ("certifi", ">=2026.10.19"),
        ("certifi", "==2026.11.20"),
    }


def test_declarations_resolved_by_a_sibling_uv_lock_do_not_lower_license_visibility(tmp_path):
    (tmp_path / "pyproject.toml").write_text(_PYPROJECT, encoding="utf-8")
    (tmp_path / "uv.lock").write_text(_UV_LOCK, encoding="utf-8")
    dependencies = discover_dependencies(tmp_path)
    assert isinstance(dependencies, list)
    # The inventory keeps every record; only the per-version license measure dedupes.
    assert {item.source_path for item in dependencies} == {"pyproject.toml", "uv.lock"}
    row = _visibility(dependencies)
    assert row.level == 5
    assert "2 of 2" in row.summary


def test_poetry_lock_resolves_its_pyproject_too():
    dependencies = [
        Dependency("pypi", "Certifi", ">=2026.10.19", "app/pyproject.toml", "declared"),
        Dependency("pypi", "certifi", "2026.11.20", "app/poetry.lock"),
    ]
    assert without_lock_resolved_declarations(dependencies) == dependencies[1:]


def test_declarations_without_a_resolving_lockfile_still_count():
    dependencies = [
        # Lockfile in another directory: it does not resolve this pyproject.toml.
        Dependency("pypi", "certifi", ">=2026.10.19", "pyproject.toml", "declared"),
        Dependency("pypi", "certifi", "2026.11.20", "tools/uv.lock"),
        # The lockfile beside it does not list this package.
        Dependency("pypi", "idna", ">=3", "tools/pyproject.toml", "declared"),
        # Also declared in a requirements file, which the lockfile does not resolve.
        Dependency(
            "pypi",
            "certifi",
            "==2026.11.20",
            "tools/pyproject.toml",
            "declared",
            ("tools/pyproject.toml", "tools/requirements.txt"),
        ),
    ]
    assert without_lock_resolved_declarations(dependencies) == dependencies
    row = _visibility(dependencies)
    # #159 normalizes the exact pin "==2026.11.20" to "2026.11.20", deduplicating it
    # with the tools/uv.lock record while keeping the two >= declarations separate.
    assert "1 of 3" in row.summary


def test_other_ecosystems_are_untouched():
    dependencies = [
        Dependency("npm", "left-pad", "^1.0.0", "pyproject.toml", "declared"),
        Dependency("npm", "left-pad", "1.3.0", "uv.lock"),
    ]
    assert without_lock_resolved_declarations(dependencies) == dependencies


def test_uv_workspace_root_lockfile_resolves_member_declarations():
    dependencies = [
        Dependency("pypi", "certifi", ">=2026.10.19", "packages/api/pyproject.toml", "declared"),
        Dependency("pypi", "certifi", "2026.11.20", "uv.lock"),
        # A lockfile in a sibling member's folder is not above this member.
        Dependency("pypi", "idna", ">=3", "packages/api/pyproject.toml", "declared"),
        Dependency("pypi", "idna", "3.10", "packages/web/uv.lock"),
    ]
    assert without_lock_resolved_declarations(dependencies) == dependencies[1:]


def test_the_nearest_lockfile_decides():
    dependencies = [
        Dependency("pypi", "certifi", "==2023.7.22", "sub/pyproject.toml", "declared"),
        Dependency("pypi", "certifi", "2026.11.20", "uv.lock"),
        # sub/ has its own lockfile, which does not list certifi.
        Dependency("pypi", "idna", "3.10", "sub/uv.lock"),
    ]
    assert without_lock_resolved_declarations(dependencies) == dependencies
