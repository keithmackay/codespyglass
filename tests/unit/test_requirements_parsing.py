"""requirements.txt parsing keeps every declared package (#222)."""

from __future__ import annotations

from pathlib import Path

from codespyglass.analyzers.dependencies import Dependency, discover_dependencies
from codespyglass.analyzers.osv_scanner import _deps_dev_http_batch_fallback
from codespyglass.scan import _dependency_inventory_message


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _read(root: Path) -> tuple[set[tuple[str, str, str]], list[str], list[str]]:
    notes: list[str] = []
    dependencies, errors = discover_dependencies(root, include_errors=True, notes=notes)
    return {(d.name, d.version, d.version_kind) for d in dependencies}, errors, notes


def test_manim_style_unpinned_requirements_are_all_inventoried(tmp_path):
    _write(
        tmp_path,
        "requirements.txt",
        "addict\nappdirs\naudioop-lts; python_version>='3.13'\nipython>=8.18.0\n"
        'numpy\nPillow\ntyping-extensions; python_version < "3.11"\n',
    )
    records, errors, notes = _read(tmp_path)
    assert records == {
        ("addict", "", "unpinned"),
        ("appdirs", "", "unpinned"),
        ("audioop-lts", "", "unpinned"),
        ("ipython", ">=8.18.0", "declared"),
        ("numpy", "", "unpinned"),
        ("Pillow", "", "unpinned"),
        ("typing-extensions", "", "unpinned"),
    }
    assert errors == [] and notes == []


def test_specifiers_extras_and_markers(tmp_path):
    _write(
        tmp_path,
        "requirements.txt",
        "a>=1\nb~=2.4\nc!=1.0\nd<3\ne>=1, <2\nf===1.0-custom\n"
        "g[extra1,extra2]>=1 ; python_version<'3.8'\nh [x] == 2.0\ni (>=1.0)\n"
        "j==1.0 --hash=sha256:abc --hash=sha256:def\n",
    )
    records, _, _ = _read(tmp_path)
    assert records == {
        ("a", ">=1", "declared"),
        ("b", "~=2.4", "declared"),
        ("c", "!=1.0", "declared"),
        ("d", "<3", "declared"),
        ("e", ">=1,<2", "declared"),
        ("f", "===1.0-custom", "declared"),
        ("g", ">=1", "declared"),
        ("h", "==2.0", "declared"),
        ("i", ">=1.0", "declared"),
        ("j", "==1.0", "declared"),
    }


def test_comments_blank_lines_and_continuations(tmp_path):
    _write(
        tmp_path,
        "requirements.txt",
        "# full-line comment\n\n   \nalpha  # inline comment\n"
        "beta>=1.0 \\\n    ,<2.0\ngamma==1.0 \\\n    --hash=sha256:abc\n#skipped==1.0\n",
    )
    records, _, _ = _read(tmp_path)
    assert records == {
        ("alpha", "", "unpinned"),
        ("beta", ">=1.0,<2.0", "declared"),
        ("gamma", "==1.0", "declared"),
    }


def test_option_lines_are_not_packages(tmp_path):
    _write(
        tmp_path,
        "requirements.txt",
        "--index-url https://user:secret@pypi.example.invalid/simple\n"
        "-i https://pypi.example.invalid/simple\n--extra-index-url https://x.invalid\n"
        "--find-links ./wheels\n--pre\n--trusted-host x.invalid\n-c constraints.txt\n"
        "-e .\n-e ./libs/local\n--editable=../sibling\nreal\n",
    )
    _write(tmp_path, "constraints.txt", "pinned-by-constraint==1.0\n")
    records, errors, notes = _read(tmp_path)
    assert records == {("real", "", "unpinned")}
    assert errors == [] and notes == []


def test_url_and_vcs_requirements_never_keep_the_url_or_credentials(tmp_path):
    _write(
        tmp_path,
        "requirements.txt",
        "pkg @ https://user:secret@files.example.invalid/pkg-1.0.whl\n"
        "-e git+https://token@github.example.invalid/o/repo.git@v1#egg=vcspkg\n"
        "git+ssh://git@example.invalid/o/other.git#egg=Other_Pkg\n"
        "https://user:secret@example.invalid/anonymous.tar.gz\n"
        "./dist/local-1.0-py3-none-any.whl\nlocal-1.0-py3-none-any.whl\n",
    )
    notes: list[str] = []
    dependencies = discover_dependencies(tmp_path, notes=notes)
    assert {(d.name, d.version, d.version_kind) for d in dependencies} == {
        ("pkg", "url:non-registry", "non_registry"),
        ("vcspkg", "vcs:non-registry", "non_registry"),
        ("Other_Pkg", "vcs:non-registry", "non_registry"),
    }
    text = repr([d.to_dict() for d in dependencies]) + repr(notes)
    for secret in ("secret", "token", "example.invalid", "https://"):
        assert secret not in text


def test_malformed_lines_are_skipped_without_inventing_versions(tmp_path):
    _write(
        tmp_path,
        "requirements.txt",
        "<<>>\n==1.0\nname garbage words\nweird>=\nok\n-\n@ https://x.invalid\n",
    )
    records, errors, _ = _read(tmp_path)
    assert records == {("ok", "", "unpinned")}
    assert errors == []


def test_pep503_names_merge_across_manifests(tmp_path):
    _write(tmp_path, "requirements.txt", "Typing_Extensions\nPyYAML\n")
    _write(tmp_path, "sub/requirements.txt", "typing-extensions\npyyaml\n")
    dependencies = discover_dependencies(tmp_path)
    assert len(dependencies) == 2
    assert all(len(d.source_paths) == 2 for d in dependencies)


def test_includes_follow_in_scope_files_once_without_loops(tmp_path):
    _write(tmp_path, "requirements.txt", "-r requirements/base.txt\n--requirement=dev.txt\ntop\n")
    _write(tmp_path, "requirements/base.txt", "-r ../requirements.txt\n-rshared.txt\nbase-pkg\n")
    _write(tmp_path, "requirements/shared.txt", "-r base.txt\nshared-pkg>=1\n")
    _write(tmp_path, "dev.txt", "dev-pkg\n")
    notes: list[str] = []
    dependencies = discover_dependencies(tmp_path, notes=notes)
    by_name = {d.name: d for d in dependencies}
    assert set(by_name) == {"top", "base-pkg", "shared-pkg", "dev-pkg"}
    assert by_name["base-pkg"].source_path == "requirements/base.txt"
    assert by_name["shared-pkg"].source_path == "requirements/shared.txt"
    assert notes == []


def test_includes_outside_scope_or_root_are_recorded_not_followed(tmp_path):
    root = tmp_path / "project"
    _write(tmp_path, "outside.txt", "outside-pkg\n")
    _write(root, "legacy/old.txt", "legacy-pkg\n")
    _write(
        root,
        "requirements.txt",
        "-r ../outside.txt\n-r /etc/passwd\n-r missing.txt\n-r legacy/old.txt\n"
        "-r https://user:secret@example.invalid/reqs.txt\nkept\n",
    )
    notes: list[str] = []
    dependencies, errors = discover_dependencies(
        root, include_errors=True, excludes=("legacy",), notes=notes
    )
    assert {d.name for d in dependencies} == {"kept"}
    assert errors == []
    assert notes == [
        "requirements.txt: requirements include not followed (outside the scan root)",
        "requirements.txt: requirements include not followed (outside the scan root)",
        "requirements.txt: requirements include not followed (missing or outside the scan scope)",
        "requirements.txt: requirements include not followed (missing or outside the scan scope)",
        "requirements.txt: requirements include not followed (remote)",
    ]
    assert "secret" not in repr(notes) and "passwd" not in repr(notes)


def test_symlinked_include_escaping_the_root_is_not_followed(tmp_path):
    root = tmp_path / "project"
    _write(tmp_path, "secret.txt", "secret-pkg\n")
    _write(root, "requirements.txt", "-r link.txt\nkept\n")
    try:
        (root / "link.txt").symlink_to(tmp_path / "secret.txt")
    except OSError:
        return
    notes: list[str] = []
    dependencies = discover_dependencies(root, notes=notes)
    assert {d.name for d in dependencies} == {"kept"}
    assert len(notes) == 1


def test_unpinned_requirements_are_never_queried_as_exact_versions(monkeypatch):
    from codespyglass.analyzers import osv_scanner

    def no_request(*_args, **_kwargs):
        raise AssertionError("no deps.dev request may be sent for inexact versions")

    monkeypatch.setattr(osv_scanner.shutil, "which", lambda _name: "/usr/bin/curl")
    monkeypatch.setattr(osv_scanner.subprocess, "run", no_request)
    dependencies = [
        Dependency("pypi", "numpy", "", "requirements.txt", "unpinned"),
        Dependency("pypi", "scipy", ">=1.0", "requirements.txt", "declared"),
        Dependency("pypi", "pkg", "url:non-registry", "requirements.txt", "non_registry"),
    ]
    records, status, message, missing = _deps_dev_http_batch_fallback(dependencies)
    # No candidate has an exact version, so nothing is sent and coverage is partial.
    assert records == [] and missing == []
    assert status == "partial"
    assert "no exact supported dependency versions" in message


def test_inventory_message_states_unpinned_and_unfollowed_counts():
    message = _dependency_inventory_message(1, 0, 0, 0, unpinned=28, includes_not_followed=2)
    assert message is not None
    assert "28 declared requirement(s) name no version (unpinned)" in message
    assert "2 requirements include(s) not followed" in message


def test_license_visibility_names_unpinned_packages_as_coverage_gaps():
    from codespyglass.models import AnalyzerStatus
    from codespyglass.priorities import _licenses

    assessment = _licenses(
        [Dependency("pypi", "numpy", "", "requirements.txt", "unpinned")],
        [],
        [
            AnalyzerStatus(name="dependency_inventory", status="completed"),
            AnalyzerStatus(name="package_license_lookup", status="completed"),
        ],
    )
    details = [example.detail for example in assessment.examples]
    assert details == ["numpy (unpinned): no exact version to look up a license for."]


def test_a_byte_order_mark_does_not_drop_the_first_requirement(tmp_path):
    (tmp_path / "requirements.txt").write_bytes("numpy\nrequests==2.0\n".encode("utf-8-sig"))
    records, errors, _notes = _read(tmp_path)
    assert records == {("numpy", "", "unpinned"), ("requests", "==2.0", "declared")}
    assert errors == []


def test_include_limit_reads_at_most_the_documented_number_of_files(tmp_path, monkeypatch):
    monkeypatch.setattr("codespyglass.analyzers.dependencies.MAX_REQUIREMENT_INCLUDES", 2)
    _write(tmp_path, "requirements.txt", "-r a.txt\n-r b.txt\n-r c.txt\n")
    for name in ("a", "b", "c"):
        _write(tmp_path, f"{name}.txt", f"pkg-{name}\n")
    records, _errors, notes = _read(tmp_path)
    assert {name for name, _v, _k in records} == {"pkg-a", "pkg-b"}
    assert len(notes) == 1
