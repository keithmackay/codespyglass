import io
import json
import os
import stat

import pytest

from codespyglass.cli import main
from codespyglass.project_preferences import (
    ProjectPreferences,
    ProjectPreferencesError,
    load_project_preferences,
    project_preferences_path,
    save_project_preferences,
)
from codespyglass.subprojects import Subproject, SubprojectDiscovery


def _symlink(path, target, *, directory=False):
    try:
        path.symlink_to(target, target_is_directory=directory)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"symlinks are unavailable: {exc}")


@pytest.fixture(autouse=True)
def preference_home(tmp_path, monkeypatch):
    base = tmp_path / "user-config"
    monkeypatch.setenv("CODESPYGLASS_CONFIG_DIR", str(base))
    return base


def test_preferences_roundtrip_is_private_outside_target_and_contains_no_paths(tmp_path):
    root = tmp_path / "sensitive-target"
    root.mkdir()
    preferences = ProjectPreferences("both", "aggregate")
    path = save_project_preferences(root, preferences)

    assert load_project_preferences(root) == preferences
    assert path.name.endswith(".json") and len(path.stem) == 64
    assert root not in path.parents
    value = json.loads(path.read_text())
    assert value == {"schema_version": "1.0", "report_layout": "both", "activity_view": "aggregate"}
    assert str(root) not in path.read_text()
    assert root.name not in path.read_text()
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert list(root.iterdir()) == []


def test_missing_preferences_do_not_create_a_configuration_directory(tmp_path, preference_home):
    root = tmp_path / "target"
    root.mkdir()
    assert load_project_preferences(root) is None
    assert not preference_home.exists()


def test_canonical_root_aliases_share_preferences_but_other_projects_do_not(tmp_path):
    root = tmp_path / "target"
    root.mkdir()
    alias = tmp_path / "alias"
    _symlink(alias, root, directory=True)
    other = tmp_path / "other"
    other.mkdir()
    save_project_preferences(root, ProjectPreferences("overall", "aggregate"))

    assert project_preferences_path(alias) == project_preferences_path(root)
    assert load_project_preferences(alias) == ProjectPreferences("overall", "aggregate")
    assert project_preferences_path(other) != project_preferences_path(root)
    assert load_project_preferences(other) is None


@pytest.mark.parametrize(
    "content",
    [
        "not-json",
        "[]",
        '{"schema_version":"2.0","report_layout":"overall","activity_view":"separate"}',
        '{"schema_version":"1.0","report_layout":"unknown","activity_view":"separate"}',
        '{"schema_version":"1.0","report_layout":[],"activity_view":"separate"}',
        '{"schema_version":"1.0","report_layout":"overall","activity_view":{}}',
        '{"schema_version":"1.0","report_layout":"overall","activity_view":"separate","root":"secret"}',
        " " * 8193,
        "[" * 2000 + "]" * 2000,
    ],
)
def test_malformed_saved_preferences_are_rejected_without_using_their_content(tmp_path, content):
    root = tmp_path / "target"
    root.mkdir()
    path = project_preferences_path(root)
    path.parent.mkdir(parents=True)
    path.write_text(content)
    with pytest.raises(ProjectPreferencesError):
        load_project_preferences(root)


def test_symlinked_preference_file_is_not_read_or_overwritten(tmp_path):
    root = tmp_path / "target"
    root.mkdir()
    path = project_preferences_path(root)
    path.parent.mkdir(parents=True)
    protected = tmp_path / "protected.json"
    protected.write_text("PRIVATE_SAVED_CONTENT")
    _symlink(path, protected)

    with pytest.raises(ProjectPreferencesError, match="symbolic link"):
        load_project_preferences(root)
    with pytest.raises(ProjectPreferencesError, match="symbolic link"):
        save_project_preferences(root, ProjectPreferences("overall", "separate"))
    assert protected.read_text() == "PRIVATE_SAVED_CONTENT"


def test_symlinked_preference_directory_is_not_followed(tmp_path, preference_home):
    root = tmp_path / "target"
    root.mkdir()
    preference_home.mkdir()
    other = tmp_path / "elsewhere"
    other.mkdir()
    _symlink(preference_home / "project-preferences", other, directory=True)
    with pytest.raises(ProjectPreferencesError, match="symbolic links"):
        save_project_preferences(root, ProjectPreferences("overall", "separate"))
    assert list(other.iterdir()) == []


def test_configuration_inside_scanned_tree_is_rejected(tmp_path, monkeypatch):
    root = tmp_path / "target"
    root.mkdir()
    monkeypatch.setenv("CODESPYGLASS_CONFIG_DIR", str(root / ".codespyglass"))
    with pytest.raises(ProjectPreferencesError, match="outside the scan root"):
        save_project_preferences(root, ProjectPreferences("overall", "separate"))
    assert list(root.iterdir()) == []


def test_relative_configuration_override_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("CODESPYGLASS_CONFIG_DIR", "relative-config")
    with pytest.raises(ProjectPreferencesError, match="absolute"):
        load_project_preferences(tmp_path)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFO support is unavailable")
def test_special_preference_file_is_rejected_without_blocking_or_overwriting(tmp_path):
    root = tmp_path / "target"
    root.mkdir()
    path = project_preferences_path(root)
    path.parent.mkdir(parents=True)
    os.mkfifo(path)
    with pytest.raises(ProjectPreferencesError, match="regular file"):
        load_project_preferences(root)
    with pytest.raises(ProjectPreferencesError, match="regular file"):
        save_project_preferences(root, ProjectPreferences("overall", "separate"))
    assert stat.S_ISFIFO(path.stat().st_mode)


class _InteractiveInput(io.StringIO):
    def isatty(self):
        return True


def _mock_nested_scan(tmp_path, monkeypatch, *, nested=True):
    root = tmp_path / "project"
    root.mkdir()
    output = tmp_path / "reports"
    discovery = SubprojectDiscovery(
        [Subproject("service-a", "service-a", "service-a", "git_repository", True)]
        if nested
        else [],
        "completed",
        [],
        False,
        2,
    )
    observed = {}

    def discover(*args, **kwargs):
        observed["discovery_kwargs"] = kwargs
        return discovery

    def scan(*args, **kwargs):
        observed["scan_args"] = args
        observed["scan_kwargs"] = kwargs

    monkeypatch.setattr("codespyglass.cli.discover_subprojects", discover)
    monkeypatch.setattr("codespyglass.cli.write_scan", scan)
    monkeypatch.setattr("codespyglass.cli.sys.stdin", io.StringIO())
    return root, output, discovery, observed


def _arguments(root, output):
    return [
        "scan",
        str(root),
        "--minimal",
        "--output",
        str(output),
        "--contact-name",
        "Report Contact",
        "--contact-email",
        "contact@example.com",
    ]


def test_nested_noninteractive_scan_defaults_to_overall_aggregate_and_says_so(
    tmp_path, monkeypatch, capsys
):
    root, output, _, observed = _mock_nested_scan(tmp_path, monkeypatch)
    assert main(_arguments(root, output)) == 0
    assert observed["scan_kwargs"]["report_layout"] == "overall"
    assert observed["scan_kwargs"]["activity_view"] == "aggregate"
    message = capsys.readouterr().err
    assert "Detected 1 nested project" in message
    assert "using --report-layout overall" in message
    assert "using --activity-view aggregate" in message
    assert load_project_preferences(root) is None


def test_nested_explicit_choices_are_forwarded_without_persisting(tmp_path, monkeypatch):
    root, output, discovery, observed = _mock_nested_scan(tmp_path, monkeypatch)
    assert (
        main(
            _arguments(root, output)
            + ["--report-layout", "overall", "--activity-view", "aggregate"]
        )
        == 0
    )
    assert observed["scan_kwargs"]["report_layout"] == "overall"
    assert observed["scan_kwargs"]["activity_view"] == "aggregate"
    assert observed["scan_kwargs"]["subproject_discovery"] is discovery
    assert observed["discovery_kwargs"]["exclude_paths"] == (output.resolve(),)
    assert load_project_preferences(root) is None


def test_nested_unattended_activity_default_applies_only_to_overall_reports(
    tmp_path, monkeypatch, capsys
):
    root, output, _, observed = _mock_nested_scan(tmp_path, monkeypatch)
    assert main(_arguments(root, output) + ["--report-layout", "overall"]) == 0
    assert observed["scan_kwargs"]["activity_view"] == "aggregate"
    message = capsys.readouterr().err
    assert "using --report-layout" not in message
    assert "using --activity-view aggregate" in message
    assert main(_arguments(root, output) + ["--report-layout", "both"]) == 0
    assert observed["scan_kwargs"]["activity_view"] == "aggregate"
    capsys.readouterr()
    assert main(_arguments(root, output) + ["--report-layout", "subprojects"]) == 0
    assert observed["scan_kwargs"]["activity_view"] == "separate"
    assert "using --activity-view" not in capsys.readouterr().err


def test_interactive_choices_are_asked_and_remembered_for_the_project(
    tmp_path, monkeypatch, capsys
):
    root, output, _, observed = _mock_nested_scan(tmp_path, monkeypatch)
    monkeypatch.setattr("codespyglass.cli.sys.stdin", _InteractiveInput())
    answers = iter(["wrong", "3", "2"])
    monkeypatch.setattr("builtins.input", lambda: next(answers))

    assert main(_arguments(root, output)) == 0
    assert observed["scan_kwargs"]["report_layout"] == "both"
    assert observed["scan_kwargs"]["activity_view"] == "aggregate"
    assert load_project_preferences(root) == ProjectPreferences("both", "aggregate")
    prompts = capsys.readouterr().err
    assert "How should reports be written?" in prompts
    assert "How should repository activity appear" in prompts
    assert "Choose one of the listed" in prompts

    monkeypatch.setattr("codespyglass.cli.sys.stdin", io.StringIO())
    monkeypatch.setattr(
        "builtins.input", lambda: pytest.fail("Saved preferences must avoid prompting")
    )
    assert main(_arguments(root, output)) == 0
    assert observed["scan_kwargs"]["report_layout"] == "both"


def test_explicit_flags_override_saved_preferences_and_save_only_when_requested(
    tmp_path, monkeypatch
):
    root, output, _, observed = _mock_nested_scan(tmp_path, monkeypatch)
    save_project_preferences(root, ProjectPreferences("subprojects", "separate"))
    arguments = _arguments(root, output) + [
        "--report-layout",
        "overall",
        "--activity-view",
        "aggregate",
    ]
    assert main(arguments) == 0
    assert observed["scan_kwargs"]["activity_view"] == "aggregate"
    assert load_project_preferences(root) == ProjectPreferences("subprojects", "separate")
    assert main(arguments + ["--save-project-preferences"]) == 0
    assert load_project_preferences(root) == ProjectPreferences("overall", "aggregate")


def test_simple_scan_does_not_prompt_or_write_preferences(tmp_path, monkeypatch):
    root, output, _, observed = _mock_nested_scan(tmp_path, monkeypatch, nested=False)
    monkeypatch.setattr("builtins.input", lambda: pytest.fail("No nested choice is needed"))
    assert main(_arguments(root, output)) == 0
    assert observed["scan_kwargs"]["report_layout"] == "overall"
    assert observed["scan_kwargs"]["activity_view"] == "separate"
    assert load_project_preferences(root) is None


def test_malformed_saved_preferences_do_not_override_explicit_choices(
    tmp_path, monkeypatch, capsys
):
    root, output, _, observed = _mock_nested_scan(tmp_path, monkeypatch)
    path = project_preferences_path(root)
    path.parent.mkdir(parents=True)
    path.write_text('{"report_layout":"PRIVATE_INVALID_CHOICE"}')
    assert (
        main(_arguments(root, output) + ["--report-layout", "both", "--activity-view", "separate"])
        == 0
    )
    assert observed["scan_kwargs"]["report_layout"] == "both"
    warning = capsys.readouterr().err
    assert "ignoring saved reporting preferences" in warning
    assert "PRIVATE_INVALID_CHOICE" not in warning


def test_interactive_eof_has_an_actionable_error_without_starting_scan(
    tmp_path, monkeypatch, capsys
):
    root, output, _, observed = _mock_nested_scan(tmp_path, monkeypatch)
    monkeypatch.setattr("codespyglass.cli.sys.stdin", _InteractiveInput())

    def cancel():
        raise EOFError

    monkeypatch.setattr("builtins.input", cancel)
    assert main(_arguments(root, output)) == 2
    assert "scan_kwargs" not in observed
    assert "report selection was cancelled" in capsys.readouterr().err


def test_failed_automatic_preference_save_does_not_cancel_selected_scan(
    tmp_path, monkeypatch, capsys
):
    root, output, _, observed = _mock_nested_scan(tmp_path, monkeypatch)
    monkeypatch.setattr("codespyglass.cli.sys.stdin", _InteractiveInput())
    answers = iter(["1", "2"])
    monkeypatch.setattr("builtins.input", lambda: next(answers))

    def cannot_save(*args):
        raise ProjectPreferencesError("project preferences could not be saved")

    monkeypatch.setattr("codespyglass.cli.save_project_preferences", cannot_save)
    assert main(_arguments(root, output)) == 0
    assert observed["scan_kwargs"]["activity_view"] == "aggregate"
    assert "using the selected choices for this scan" in capsys.readouterr().err


def test_explicit_save_failure_is_reported_before_scanning(tmp_path, monkeypatch, capsys):
    root, output, _, observed = _mock_nested_scan(tmp_path, monkeypatch)

    def cannot_save(*args):
        raise ProjectPreferencesError("project preferences could not be saved")

    monkeypatch.setattr("codespyglass.cli.save_project_preferences", cannot_save)
    arguments = _arguments(root, output) + [
        "--report-layout",
        "both",
        "--activity-view",
        "aggregate",
        "--save-project-preferences",
    ]
    assert main(arguments) == 2
    assert "scan_kwargs" not in observed
    assert "project preferences could not be saved" in capsys.readouterr().err


def test_exclusions_and_hidden_scope_are_forwarded_to_boundary_discovery(tmp_path, monkeypatch):
    root, output, _, observed = _mock_nested_scan(tmp_path, monkeypatch, nested=False)
    assert main(_arguments(root, output) + ["--include-hidden", "--exclude", "archive"]) == 0
    assert observed["discovery_kwargs"]["include_hidden"] is True
    assert observed["discovery_kwargs"]["excludes"] == ("archive",)


def test_ai_delivery_answer_roundtrips_and_the_default_is_not_written(tmp_path):
    root = tmp_path / "target"
    root.mkdir()
    chosen = ProjectPreferences("overall", "separate", ai_delivery="yes")
    path = save_project_preferences(root, chosen)
    assert load_project_preferences(root) == chosen
    save_project_preferences(root, ProjectPreferences("overall", "separate"))
    assert "ai_delivery" not in json.loads(path.read_text())
    path.write_text(
        '{"schema_version":"1.0","report_layout":"both","activity_view":"separate",'
        '"ai_delivery":["yes"]}'
    )
    with pytest.raises(ProjectPreferencesError):
        load_project_preferences(root)
