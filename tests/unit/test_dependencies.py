import json

from codespyglass.analyzers.dependencies import discover_dependencies


def test_reads_pinned_requirements_and_ignores_comments(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "requests==2.32.1\n# skip==1.0\nflask>=3.0\n", encoding="utf-8"
    )
    dependencies = discover_dependencies(tmp_path)
    assert {(item.name, item.version, item.version_kind) for item in dependencies} == {
        ("requests", "==2.32.1", "declared"),
        ("flask", ">=3.0", "declared"),
    }
    assert dependencies[0].ecosystem == "pypi"


def test_requirement_ranges_are_preserved_without_resolution(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "alpha!=1.0\nbeta~=2.4\ngamma<=3.0; python_version < '3.12'\n"
        "unbounded\nnot-a-requirement @ https://example.invalid/archive.whl\n",
        encoding="utf-8",
    )

    dependencies = discover_dependencies(tmp_path)

    # Unpinned names and URL requirements are inventoried, never dropped (#222).
    assert {(item.name, item.version, item.version_kind) for item in dependencies} == {
        ("alpha", "!=1.0", "declared"),
        ("beta", "~=2.4", "declared"),
        ("gamma", "<=3.0", "declared"),
        ("unbounded", "", "unpinned"),
        ("not-a-requirement", "url:non-registry", "non_registry"),
    }


def test_reads_package_lock_resolved_versions(tmp_path):
    content = {
        "name": "sample",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "sample"},
            "node_modules/left-pad": {"version": "1.3.0"},
            "node_modules/@scope/lib": {"version": "2.1.0"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(content), encoding="utf-8")
    dependencies = discover_dependencies(tmp_path)
    assert {(item.name, item.version) for item in dependencies} == {
        ("left-pad", "1.3.0"),
        ("@scope/lib", "2.1.0"),
    }


def test_reads_go_mod_requirements(tmp_path):
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n\ngo 1.23\nrequire (\n example.com/lib v1.2.3\n example.com/other v0.9.0 // indirect\n)\n",
        encoding="utf-8",
    )
    dependencies = discover_dependencies(tmp_path)
    assert {(item.name, item.version) for item in dependencies} == {
        ("example.com/lib", "v1.2.3"),
        ("example.com/other", "v0.9.0"),
    }


def test_malformed_manifest_is_reported_without_aborting_other_manifests(tmp_path):
    (tmp_path / "package-lock.json").write_text("not-json", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("idna==3.7\n", encoding="utf-8")
    dependencies, errors = discover_dependencies(tmp_path, include_errors=True)
    assert [item.name for item in dependencies] == ["idna"]
    assert len(errors) == 1
    assert "package-lock.json" in errors[0]


def test_malformed_manifest_shapes_are_partial_not_empty_successes(tmp_path):
    (tmp_path / "package-lock.json").write_text('{"packages":[]}', encoding="utf-8")
    (tmp_path / "packages.lock.json").write_text('{"dependencies":[]}', encoding="utf-8")
    (tmp_path / "composer.lock").write_text('{"packages":"not-an-array"}', encoding="utf-8")

    dependencies, errors = discover_dependencies(tmp_path, include_errors=True)

    assert dependencies == []
    assert len(errors) == 3
    assert {error.split(":", 1)[0] for error in errors} == {
        "package-lock.json",
        "packages.lock.json",
        "composer.lock",
    }


def test_duplicate_package_coordinates_merge_all_source_paths(tmp_path):
    (tmp_path / "requirements.txt").write_text("Requests==2.0.0\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["requests==2.0.0"]\n', encoding="utf-8"
    )

    dependencies = discover_dependencies(tmp_path)

    assert len(dependencies) == 1
    assert dependencies[0].source_paths == ("pyproject.toml", "requirements.txt")
    assert dependencies[0].name == "Requests"


def test_dependency_paths_are_relative_and_no_package_manager_is_run(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("urllib3==2.2.1\n", encoding="utf-8")
    dependency = discover_dependencies(tmp_path)[0]
    assert dependency.source_path == "requirements.txt"
    assert str(tmp_path) not in dependency.source_path


def test_dependency_inventory_is_written_to_json_and_markdown(tmp_path):
    from codespyglass.scan import write_scan

    (tmp_path / "requirements.txt").write_text("requests==2.32.1\n", encoding="utf-8")
    output = tmp_path / "report-output"
    write_scan(tmp_path, output)
    results = json.loads((output / "results.json").read_text(encoding="utf-8"))
    report = (output / "report.md").read_text(encoding="utf-8")
    assert results["dependencies"][0]["name"] == "requests"
    assert "Dependency inventory" in report
    assert "No vulnerability results are available" in report
    status = next(item for item in results["analyzers"] if item["name"] == "vulnerability_lookup")
    assert status["status"] == "skipped"
    assert "disabled" in report.lower()


def test_reads_legacy_npm_package_lock_nested_dependencies(tmp_path):
    content = {
        "name": "root",
        "lockfileVersion": 1,
        "dependencies": {
            "left-pad": {"version": "1.3.0", "dependencies": {"nested": {"version": "2.0.0"}}}
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(content), encoding="utf-8")
    dependencies = discover_dependencies(tmp_path)
    assert {(item.name, item.version) for item in dependencies} == {
        ("left-pad", "1.3.0"),
        ("nested", "2.0.0"),
    }


def test_reads_pyproject_optional_dependencies(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["requests>=2.30"]\n'
        '[project.optional-dependencies]\ntest = ["pytest==8.0"]\n',
        encoding="utf-8",
    )
    dependencies = discover_dependencies(tmp_path)
    assert {(item.name, item.version) for item in dependencies} == {
        ("requests", ">=2.30"),
        ("pytest", "==8.0"),
    }


def test_reads_nuget_packages_lock_resolved_versions(tmp_path):
    content = {
        "version": 1,
        "dependencies": {
            "net8.0": {
                "Newtonsoft.Json": {"type": "Direct", "requested": "13.0.1", "resolved": "13.0.1"}
            }
        },
    }
    (tmp_path / "packages.lock.json").write_text(json.dumps(content), encoding="utf-8")
    dependencies = discover_dependencies(tmp_path)
    assert [(item.name, item.version, item.ecosystem) for item in dependencies] == [
        ("Newtonsoft.Json", "13.0.1", "nuget")
    ]


def test_reads_maven_and_nuget_project_declarations(tmp_path):
    (tmp_path / "pom.xml").write_text(
        "<project xmlns='http://maven.apache.org/POM/4.0.0'><dependencies>"
        "<dependency><groupId>org.example</groupId><artifactId>sample</artifactId><version>1.2</version></dependency>"
        "</dependencies></project>",
        encoding="utf-8",
    )
    (tmp_path / "App.csproj").write_text(
        "<Project><ItemGroup><PackageReference Include='Example.Package' Version='2.4.0' /></ItemGroup></Project>",
        encoding="utf-8",
    )
    dependencies = discover_dependencies(tmp_path)
    assert {(item.ecosystem, item.name, item.version) for item in dependencies} == {
        ("maven", "org.example:sample", "1.2"),
        ("nuget", "Example.Package", "2.4.0"),
    }


def test_reads_composer_lock_and_gemfile_lock(tmp_path):
    (tmp_path / "composer.lock").write_text(
        json.dumps({"packages": [{"name": "vendor/library", "version": "1.2.3"}]}),
        encoding="utf-8",
    )
    (tmp_path / "Gemfile.lock").write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n"
        "    rack (3.0.8)\n    rake (13.2.1)\n\nDEPENDENCIES\n  rack\n",
        encoding="utf-8",
    )
    dependencies = discover_dependencies(tmp_path)
    assert {(item.ecosystem, item.name, item.version) for item in dependencies} == {
        ("composer", "vendor/library", "1.2.3"),
        ("rubygems", "rack", "3.0.8"),
        ("rubygems", "rake", "13.2.1"),
    }


def test_reads_poetry_lock_package_records(tmp_path):
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "requests"\nversion = "2.32.1"\n', encoding="utf-8"
    )
    dependencies = discover_dependencies(tmp_path)
    assert [(item.name, item.version) for item in dependencies] == [("requests", "2.32.1")]


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_nuget_central_package_management_joins_versionless_project_references(tmp_path):
    _write(
        tmp_path / "Directory.Packages.props",
        "<Project><ItemGroup>"
        "<PackageVersion Include='CommunityToolkit.Mvvm' Version='8.2.2' />"
        "<PackageVersion Include='Moq' Version='4.20.70' />"
        "<PackageVersion Include='Unused.Package' Version='1.0.0' />"
        "<GlobalPackageReference Include='Analyzers.Global' Version='3.3.4' />"
        "</ItemGroup></Project>",
    )
    _write(
        tmp_path / "src/nested/Directory.Packages.props",
        '<Project><Import Project="$([MSBuild]::GetPathOfFileAbove(Directory.Packages.props, '
        '$(MSBuildThisFileDirectory)..))" />'
        "<ItemGroup><PackageVersion Include='Moq' Version='4.18.0' /></ItemGroup></Project>",
    )
    _write(
        tmp_path / "src/App/App.csproj",
        "<Project xmlns='http://schemas.microsoft.com/developer/msbuild/2003'><ItemGroup>"
        "<PackageReference Include='communitytoolkit.mvvm' />"
        "<PackageReference Include='Moq' />"
        "<PackageReference Include='Pinned.Here' VersionOverride='2.0.0' />"
        "<PackageReference Include='Not.Central' />"
        "<PackageReference Update='Only.Updated' />"
        "</ItemGroup></Project>",
    )
    _write(
        tmp_path / "src/nested/Tests/Tests.csproj",
        "<Project><ItemGroup><PackageReference Include='Moq' />"
        "<PackageReference Include='CommunityToolkit.Mvvm' /></ItemGroup></Project>",
    )

    dependencies, errors = discover_dependencies(tmp_path, include_errors=True)

    assert errors == []
    rows = {(item.name.casefold(), item.version): item.source_paths for item in dependencies}
    assert set(rows) == {
        ("communitytoolkit.mvvm", "8.2.2"),
        ("moq", "4.20.70"),
        ("moq", "4.18.0"),
        ("pinned.here", "2.0.0"),
        ("not.central", "unresolved"),
        ("analyzers.global", "3.3.4"),
    }
    assert all(item.ecosystem == "nuget" for item in dependencies)
    # The nearest central file decides; one it imports supplies the packages it lacks.
    assert rows[("moq", "4.18.0")] == (
        "src/nested/Directory.Packages.props",
        "src/nested/Tests/Tests.csproj",
    )
    assert rows[("communitytoolkit.mvvm", "8.2.2")] == (
        "Directory.Packages.props",
        "src/App/App.csproj",
        "src/nested/Tests/Tests.csproj",
    )
    assert rows[("moq", "4.20.70")] == ("Directory.Packages.props", "src/App/App.csproj")


def test_directory_build_props_package_references_join_central_versions(tmp_path):
    _write(
        tmp_path / "Directory.Packages.props",
        "<Project><ItemGroup><PackageVersion Include='StyleCop.Analyzers' Version='1.1.118' />"
        "</ItemGroup></Project>",
    )
    _write(
        tmp_path / "Directory.Build.props",
        "<Project><ItemGroup><PackageReference Include='StyleCop.Analyzers' />"
        "</ItemGroup></Project>",
    )

    dependencies = discover_dependencies(tmp_path)

    assert [(item.name, item.version, item.source_paths) for item in dependencies] == [
        (
            "StyleCop.Analyzers",
            "1.1.118",
            ("Directory.Build.props", "Directory.Packages.props"),
        )
    ]


def test_reads_packages_config_entries(tmp_path):
    _write(
        tmp_path / "src/ZoomIt/packages.config",
        "<?xml version='1.0' encoding='utf-8'?><packages>"
        "<package id='Microsoft.Windows.CppWinRT' version='2.0.240111.5' targetFramework='native' />"
        "<package id='NoVersion' />"
        "</packages>",
    )

    dependencies = discover_dependencies(tmp_path)

    assert [(i.ecosystem, i.name, i.version, i.version_kind) for i in dependencies] == [
        ("nuget", "Microsoft.Windows.CppWinRT", "2.0.240111.5", "declared")
    ]


def test_reads_vcpkg_manifest_dependencies_with_overrides_and_minimums(tmp_path):
    _write(
        tmp_path / "vcpkg.json",
        json.dumps(
            {
                "name": "app",
                "builtin-baseline": "abc123",
                "dependencies": [
                    "fmt",
                    {"name": "spdlog", "version>=": "1.12.0"},
                    {"name": "zlib", "features": ["x"]},
                    {"features": ["no-name"]},
                    7,
                ],
                "overrides": [
                    {"name": "zlib", "version": "1.3.1"},
                    {"name": "not-a-dependency", "version": "9"},
                ],
            }
        ),
    )

    dependencies = discover_dependencies(tmp_path)

    assert {(i.ecosystem, i.name, i.version) for i in dependencies} == {
        ("vcpkg", "fmt", "unpinned"),
        ("vcpkg", "spdlog", ">=1.12.0"),
        ("vcpkg", "zlib", "1.3.1"),
    }


def test_malformed_new_nuget_and_vcpkg_manifests_are_reported(tmp_path):
    _write(tmp_path / "Directory.Packages.props", "<Project><ItemGroup>")
    _write(tmp_path / "packages.config", "not xml")
    _write(tmp_path / "vcpkg.json", '{"dependencies": "fmt"}')

    dependencies, errors = discover_dependencies(tmp_path, include_errors=True)

    assert dependencies == []
    assert {error.split(":", 1)[0] for error in errors} == {
        "Directory.Packages.props",
        "packages.config",
        "vcpkg.json",
    }


def test_nuget_central_lookup_stops_at_nearest_file_that_does_not_import_its_parent(tmp_path):
    _write(
        tmp_path / "Directory.Packages.props",
        "<Project><ItemGroup><PackageVersion Include='Moq' Version='4.20.70' />"
        "</ItemGroup></Project>",
    )
    _write(
        tmp_path / "template/Directory.Packages.props",
        "<Project><ItemGroup><PackageVersion Include='Other' Version='1.0.0' />"
        "</ItemGroup></Project>",
    )
    _write(
        tmp_path / "template/App/App.csproj",
        "<Project><ItemGroup><PackageReference Include='Moq' /></ItemGroup></Project>",
    )

    dependencies = discover_dependencies(tmp_path)

    assert [(item.name, item.version, item.source_paths) for item in dependencies] == [
        ("Moq", "unresolved", ("template/App/App.csproj",))
    ]


def test_vcpkg_output_and_port_trees_are_not_read_as_project_manifests(tmp_path):
    port = json.dumps({"name": "x", "dependencies": ["zlib"]})
    for folder in (
        "vcpkg_installed/x64-windows/share/fmt",
        "vcpkg/buildtrees/fmt",
        "vcpkg/ports/fmt",
    ):
        _write(tmp_path / folder / "vcpkg.json", port)
    _write(tmp_path / "deps/vcpkg-overlays/spdlog/vcpkg.json", port)
    # A project folder that happens to be called "packages" is still the project's own.
    _write(tmp_path / "packages/net/vcpkg.json", port)

    dependencies = discover_dependencies(tmp_path)

    assert [(item.name, item.source_paths) for item in dependencies] == [
        ("zlib", ("deps/vcpkg-overlays/spdlog/vcpkg.json", "packages/net/vcpkg.json"))
    ]
