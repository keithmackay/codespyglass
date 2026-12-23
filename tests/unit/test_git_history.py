import os
import subprocess
from pathlib import Path

from codespyglass.analyzers.git_history import analyze_git_history
from codespyglass.analyzers.process_artifacts import analyze_process_artifacts


def make_repo(path: Path) -> None:
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test Dev"], check=True)
    subprocess.run(
        ["git", "-C", str(path), "config", "user.email", "test@example.invalid"], check=True
    )


def commit(path: Path, filename: str, content: str) -> None:
    (path / filename).write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", filename], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-qm", f"update {filename}"], check=True)


def test_history_reports_concentration_without_names_or_emails(tmp_path):
    make_repo(tmp_path)
    commit(tmp_path, "one.py", "x = 1\n")
    commit(tmp_path, "two.py", "x = 2\n")
    findings, status = analyze_git_history(tmp_path)
    assert status == "completed"
    concentration = next(item for item in findings if item.category == "contributor_concentration")
    assert "100%" in concentration.summary
    assert "Test Dev" not in concentration.summary
    assert "test@example.invalid" not in str(concentration)


def test_history_unavailable_is_partial_not_a_negative_finding(tmp_path):
    findings, status = analyze_git_history(tmp_path)
    assert status == "skipped"
    assert findings == []


def test_history_respects_explicit_since_and_until_dates(tmp_path):
    make_repo(tmp_path)
    dates = (
        "2023-01-01T12:00:00+00:00",
        "2023-06-01T12:00:00+00:00",
        "2023-12-31T23:59:00+00:00",
        "2024-01-01T00:00:00+00:00",
    )
    for index, date in enumerate(dates):
        source = tmp_path / f"file-{index}.py"
        source.write_text(f"value = {index}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(tmp_path), "add", source.name], check=True)
        environment = os.environ.copy()
        environment["GIT_AUTHOR_DATE"] = date
        environment["GIT_COMMITTER_DATE"] = date
        subprocess.run(
            ["git", "-C", str(tmp_path), "commit", "-qm", f"change {index}"],
            check=True,
            env=environment,
        )

    findings, status = analyze_git_history(tmp_path, since="2023-05-01", until="2023-12-31")

    concentration = next(item for item in findings if item.category == "contributor_concentration")
    assert status == "completed"
    assert "of 2 locally available commit(s)" in concentration.summary
    yearly = next(
        evidence for evidence in concentration.evidence if evidence.kind == "git_activity_by_year"
    )
    assert (
        yearly.detail
        == "2023: 2 commit(s), 2 numstat file-change entry/entries, 1 author account(s), top account share 100%"
    )
    assert "test@example.invalid" not in str(concentration.evidence)


def test_history_counts_merge_commits_but_marks_numstat_merge_coverage(tmp_path):
    make_repo(tmp_path)
    commit(tmp_path, "base.py", "base = True\n")
    main_branch = subprocess.run(
        ["git", "-C", str(tmp_path), "branch", "--show-current"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    subprocess.run(["git", "-C", str(tmp_path), "switch", "-qc", "feature"], check=True)
    commit(tmp_path, "feature.py", "feature = True\n")
    subprocess.run(["git", "-C", str(tmp_path), "switch", "-q", main_branch], check=True)
    commit(tmp_path, "main.py", "main = True\n")
    subprocess.run(
        ["git", "-C", str(tmp_path), "merge", "--no-ff", "-qm", "merge feature", "feature"],
        check=True,
    )

    findings, status = analyze_git_history(tmp_path)

    concentration = next(item for item in findings if item.category == "contributor_concentration")
    yearly = next(
        evidence for evidence in concentration.evidence if evidence.kind == "git_activity_by_year"
    )
    assert status == "completed"
    assert "of 4 locally available commit(s)" in concentration.summary
    assert yearly.detail is not None and "4 commit(s)" in yearly.detail
    assert "3 numstat file-change" in yearly.detail
    assert any("merge commits can omit" in item for item in concentration.limitations)


def test_history_counts_rename_numstat_record_as_one_file_change(tmp_path):
    make_repo(tmp_path)
    commit(tmp_path, "old.py", "value = 1\n")
    subprocess.run(["git", "-C", str(tmp_path), "mv", "old.py", "new.py"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-qm", "rename file"], check=True)

    findings, status = analyze_git_history(tmp_path)

    concentration = next(item for item in findings if item.category == "contributor_concentration")
    yearly = next(
        evidence for evidence in concentration.evidence if evidence.kind == "git_activity_by_year"
    )
    assert status == "completed"
    assert yearly.detail is not None and "2 numstat file-change" in yearly.detail


def test_shallow_clone_is_partial_and_explained(tmp_path):
    origin = tmp_path / "origin"
    origin.mkdir()
    make_repo(origin)
    commit(origin, "one.py", "one = 1\n")
    commit(origin, "two.py", "two = 2\n")
    shallow = tmp_path / "shallow"
    subprocess.run(["git", "clone", "-q", "--depth=1", origin.as_uri(), str(shallow)], check=True)

    findings, status = analyze_git_history(shallow)

    assert status == "partial"
    assert any(item.id == "GIT-SHALLOW-001" for item in findings)


def test_git_timeout_returns_partial_status(tmp_path, monkeypatch):
    def timed_out(_root, *_args):
        raise subprocess.TimeoutExpired("git", timeout=20)

    monkeypatch.setattr("codespyglass.analyzers.git_history._git", timed_out)

    findings, status = analyze_git_history(tmp_path)

    assert findings == []
    assert status == "partial"


def test_git_history_commit_limit_is_partial_and_reported(monkeypatch, tmp_path):
    from codespyglass.analyzers.git_history import HISTORY_COMMIT_LIMIT

    author_line = "Test Dev\x1ftest@example.invalid\x1f2025-01-01T00:00:00+00:00"

    def bounded_git(_root, *args, **_kwargs):
        if args == ("rev-parse", "--is-inside-work-tree"):
            return subprocess.CompletedProcess(args, 0, "true\n", "")
        if args == ("rev-parse", "--is-shallow-repository"):
            return subprocess.CompletedProcess(args, 0, "false\n", "")
        assert f"--max-count={HISTORY_COMMIT_LIMIT}" in args
        return subprocess.CompletedProcess(args, 0, (author_line + "\n") * HISTORY_COMMIT_LIMIT, "")

    monkeypatch.setattr("codespyglass.analyzers.git_history._git", bounded_git)

    findings, status = analyze_git_history(tmp_path)

    assert status == "partial"
    concentration = next(item for item in findings if item.category == "contributor_concentration")
    assert "at least 10000 locally available commit(s)" in concentration.summary
    assert any(item.id == "GIT-HISTORY-LIMIT-001" for item in findings)


def test_process_artifact_detection_is_descriptive(tmp_path):
    workflow = tmp_path / ".github" / "workflows"
    workflow.mkdir(parents=True)
    (workflow / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    (tmp_path / "CODEOWNERS").write_text("* @team\n", encoding="utf-8")
    (tmp_path / "BRANCH_PROTECTION.md").write_text("Require reviews\n", encoding="utf-8")
    (tmp_path / "Makefile").write_text("test:\n\tpytest\n", encoding="utf-8")
    findings = analyze_process_artifacts(tmp_path)
    assert {item.title for item in findings} == {"Process configuration artifacts detected"}
    finding = findings[0]
    assert "CI/CD" in finding.summary
    assert "followed" in finding.limitations[0]
    assert {evidence.path for evidence in finding.evidence} >= {
        "CODEOWNERS",
        "BRANCH_PROTECTION.md",
        "Makefile",
    }


def test_git_activity_years_are_normalized_to_utc(tmp_path):
    make_repo(tmp_path)
    source = tmp_path / "dated.py"
    source.write_text("pass\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", source.name], check=True)
    environment = os.environ.copy()
    environment["GIT_AUTHOR_DATE"] = "2023-12-31T23:30:00-02:00"
    environment["GIT_COMMITTER_DATE"] = "2023-12-31T23:30:00-02:00"
    subprocess.run(
        ["git", "-C", str(tmp_path), "commit", "-qm", "utc year boundary"],
        check=True,
        env=environment,
    )

    findings, status = analyze_git_history(tmp_path)

    concentration = next(item for item in findings if item.category == "contributor_concentration")
    yearly = next(
        evidence for evidence in concentration.evidence if evidence.kind == "git_activity_by_year"
    )
    assert status == "completed"
    assert yearly.detail is not None and yearly.detail.startswith("2024:")


def test_process_artifact_unknown_names_do_not_produce_findings(tmp_path):
    (tmp_path / "my-build-process.txt").write_text("run the build\n", encoding="utf-8")

    assert analyze_process_artifacts(tmp_path) == []


def test_history_read_gets_the_activity_budget_and_a_timeout_names_what_is_missing(
    tmp_path, monkeypatch
):
    from codespyglass import repository_activity
    from codespyglass.analyzers import git_history

    assert git_history.HISTORY_TIMEOUT_SECONDS == repository_activity.HISTORY_TIMEOUT_SECONDS
    make_repo(tmp_path)
    commit(tmp_path, "one.py", "x = 1\n")
    real_run = subprocess.run
    timeouts: list[float] = []

    def slow_log(command, *args, **kwargs):
        timeouts.append(kwargs["timeout"])
        if "log" in command:
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        return real_run(command, *args, **kwargs)

    monkeypatch.setattr(git_history.subprocess, "run", slow_log)
    findings, status, message = git_history.analyze_git_history_detail(tmp_path)

    assert (findings, status) == ([], "partial")
    assert timeouts == [git_history.GIT_TIMEOUT_SECONDS, git_history.HISTORY_TIMEOUT_SECONDS]
    assert message is not None
    assert "timed out after 60 s" in message
    assert "contributor concentration" in message
    assert "history was not read" not in message
