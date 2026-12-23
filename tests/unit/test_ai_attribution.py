"""Declared AI authorship (#166) on real, synthetic local Git repositories.

Every repository is built here with fixed author/committer names and dates, LF line
endings and no network. Clones use ``file://`` URLs of a local origin. Hosted pull
requests are fake evidence records; no hosting service is contacted.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import UTC, datetime
from html import escape as _html_escape
from pathlib import Path
from typing import Any

import pytest

from codespyglass import ai_attribution as ai
from codespyglass.ai_attribution import (
    RepositoryTarget,
    classify_commit,
    classify_pull_request,
    collect_ai_attribution,
    collect_for_scan,
    failed_ai_attribution,
    ratio,
    source_classifier,
    summarize_pull_request_attribution,
    with_pull_requests,
)
from codespyglass.author_kinds import (
    assistant_for_login,
    assistant_table,
    author_kind,
    is_bot_author,
    parse_assistant_table,
)
from codespyglass.cli import main
from codespyglass.folder_selection import FolderChoices
from codespyglass.insights.hosted import normalize_azure_pull_request, summarize_pull_requests
from codespyglass.renderers.ai_attribution import (
    render_ai_attribution_html,
    render_ai_attribution_markdown,
)
from codespyglass.repository_activity import _git
from codespyglass.scan import write_scan

SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "ai-attribution-v1.schema.json"
CLAUDE = "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
FOOTER = "\N{ROBOT FACE} Generated with [Claude Code](https://claude.com/claude-code)"
PEOPLE = {
    "Alice": "alice@example.invalid",
    "Bob": "bob@example.invalid",
    "Copilot": "198982749+Copilot@users.noreply.github.com",
    "dependabot[bot]": "49699333+dependabot[bot]@users.noreply.github.com",
    "acme-ai-agent[bot]": "7+acme-ai-agent[bot]@users.noreply.github.com",
}


# --- synthetic repositories ---------------------------------------------------------------


def _git_ok(repo: Path, *args: str, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args], check=False, capture_output=True, text=True, env=env
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def _identity(author: str, date: str, email: str | None = None) -> dict[str, str]:
    address = email or PEOPLE.get(author) or f"{author.lower()}@example.invalid"
    return os.environ | {
        "GIT_AUTHOR_NAME": author,
        "GIT_AUTHOR_EMAIL": address,
        "GIT_COMMITTER_NAME": author,
        "GIT_COMMITTER_EMAIL": address,
        "GIT_AUTHOR_DATE": date,
        "GIT_COMMITTER_DATE": date,
    }


def _init(repo: Path) -> Path:
    repo.mkdir(parents=True)
    _git_ok(repo, "init", "-q", "-b", "main")
    _git_ok(repo, "config", "core.autocrlf", "false")
    _git_ok(repo, "config", "commit.gpgsign", "false")
    _git_ok(repo, "config", "user.name", "Setup")
    _git_ok(repo, "config", "user.email", "setup@example.invalid")
    return repo


def _write(repo: Path, files: dict[str, list[str]]) -> None:
    for path, lines in files.items():
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
        _git_ok(repo, "add", "--", path)


def _commit(
    repo: Path,
    files: dict[str, list[str]],
    *,
    author: str,
    date: str,
    message: str = "change",
    email: str | None = None,
) -> None:
    _write(repo, files)
    _git_ok(
        repo, "commit", "-q", "--allow-empty", "-m", message, env=_identity(author, date, email)
    )


def _lines(prefix: str, count: int) -> list[str]:
    return [f"{prefix}_{index} = compute_{prefix}({index})" for index in range(count)]


def _day(day: int) -> str:
    return f"2025-01-{day:02d}T12:00:00Z"


def _clone(origin: Path, target: Path, *options: str) -> Path:
    result = subprocess.run(
        ["git", "clone", "-q", "--no-local", *options, origin.resolve().as_uri(), str(target)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    return target


def _collect(repo: Path, **options: Any) -> dict[str, Any]:
    classify = options.pop("classify", None) or source_classifier()
    return collect_for_scan(
        repo,
        ["."],
        classify=classify,
        identify=options.pop("identify", None),
        since=options.pop("since", None),
        until=options.pop("until", None),
        folder_selection=False,
    )


@pytest.fixture(scope="module")
def mixed(tmp_path_factory) -> Path:
    """Human, AI-trailer, AI-agent, non-AI bot, suggestive bot and merge commits."""
    repo = _init(tmp_path_factory.mktemp("mixed") / "repo")
    _git_ok(repo, "config", "uploadpack.allowFilter", "true")
    _commit(repo, {"src/app.py": _lines("human", 10)}, author="Alice", date=_day(1))
    _commit(
        repo,
        {"src/ai.py": _lines("claude", 6)},
        author="Bob",
        date=_day(2),
        message=f"Add helper\n\nBody text.\n\n{FOOTER}\n\n{CLAUDE}",
    )
    _commit(
        repo,
        {"web/ui.js": [f"const v{index} = {index};" for index in range(4)]},
        author="Copilot",
        date=_day(3),
        message="Add UI",
    )
    _commit(
        repo,
        {"requirements.txt": ["requests==2.0"]},
        author="dependabot[bot]",
        date=_day(4),
        message="Bump requests",
    )
    _commit(
        repo,
        {"src/agent.py": _lines("agent", 3)},
        author="acme-ai-agent[bot]",
        date=_day(5),
        message="Automated change",
    )
    _git_ok(repo, "checkout", "-q", "-b", "side")
    _commit(repo, {"src/side.py": _lines("side", 2)}, author="Alice", date=_day(6))
    _git_ok(repo, "checkout", "-q", "main")
    _commit(repo, {"src/main2.py": _lines("main", 2)}, author="Alice", date=_day(7))
    _git_ok(
        repo,
        "merge",
        "-q",
        "--no-ff",
        "side",
        "-m",
        "Merge side",
        env=_identity("Alice", _day(8)),
    )
    return repo


# --- classification -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "email", "message", "band", "signal", "assistant"),
    [
        ("Bob", "bob@example.invalid", f"x\n\n{CLAUDE}", "explicit", "co_author_trailer", "claude"),
        (
            "Bob",
            "bob@example.invalid",
            "x\n\nAssisted-by: GitHub Copilot",
            "explicit",
            "assistant_trailer",
            "copilot",
        ),
        ("Bob", "bob@example.invalid", f"x\n\n{FOOTER}", "explicit", "generated_footer", "claude"),
        (
            "Copilot",
            PEOPLE["Copilot"],
            "Fix",
            "explicit",
            "ai_agent_author",
            "copilot",
        ),
        (
            "claude[bot]",
            "1+claude[bot]@users.noreply.github.com",
            "x",
            "explicit",
            "ai_agent_author",
            "claude",
        ),
        (
            "devin-ai-integration[bot]",
            "158243242+devin-ai-integration[bot]@users.noreply.github.com",
            "x",
            "explicit",
            "ai_agent_author",
            "devin",
        ),
        ("Alice (aider)", "alice@example.invalid", "x", "explicit", "ai_agent_author", "aider"),
        (
            "Bob",
            "bob@example.invalid",
            "x\n\nCo-authored-by: Cursor Agent <cursoragent@cursor.com>",
            "explicit",
            "co_author_trailer",
            "cursor",
        ),
        (
            "Bob",
            "bob@example.invalid",
            "x\n\nCo-authored-by: Codex <noreply@openai.com>",
            "explicit",
            "co_author_trailer",
            "codex",
        ),
        (
            "Bob",
            "bob@example.invalid",
            "x\n\nCo-authored-by: aider (gpt-5) <noreply@aider.chat>",
            "explicit",
            "co_author_trailer",
            "aider",
        ),
        (
            "acme-ai-agent[bot]",
            PEOPLE["acme-ai-agent[bot]"],
            "x",
            "suggestive",
            "unlisted_bot_author",
            None,
        ),
        (
            "Bob",
            "bob@example.invalid",
            "x\n\nCo-authored-by: helper-agent[bot] <9+helper-agent[bot]@users.noreply.github.com>",
            "suggestive",
            "unlisted_bot_co_author",
            None,
        ),
        (
            "Bob",
            "bob@example.invalid",
            "x\n\n\N{ROBOT FACE} Generated by SomeTool",
            "suggestive",
            "unnamed_ai_footer",
            None,
        ),
    ],
)
def test_each_signal_is_classified_with_its_band(name, email, message, band, signal, assistant):
    found = classify_commit(name, email, message)
    assert found.band == band
    assert signal in found.signals
    if assistant:
        assert assistant in found.assistants


@pytest.mark.parametrize(
    ("name", "email", "message"),
    [
        ("dependabot[bot]", PEOPLE["dependabot[bot]"], "Bump x"),
        ("renovate[bot]", "29139614+renovate[bot]@users.noreply.github.com", "Update"),
        ("github-actions[bot]", "41898282+github-actions[bot]@users.noreply.github.com", "CI"),
        ("acme-ci[bot]", "5+acme-ci[bot]@users.noreply.github.com", "Release"),
    ],
)
def test_non_ai_bots_are_automation_never_ai(name, email, message):
    found = classify_commit(name, email, message)
    assert found.band == "automation"
    assert author_kind(name, email) == "automation"
    assert is_bot_author(name, email)


@pytest.mark.parametrize(
    ("name", "email", "message"),
    [
        ("Claude Monet", "claude@example.invalid", "Paint"),
        ("Devin Smith", "devin@example.invalid", "Fix"),
        ("Jules Verne", "jules@example.invalid", "Write"),
        (
            "Bob",
            "bob@example.invalid",
            "x\n\nCo-authored-by: Claude Monet <claude@example.invalid>",
        ),
        ("Bob", "bob@example.invalid", "Generated by protoc"),
        ("Bob", "bob@example.invalid", "Mention claude and copilot in prose only"),
    ],
)
def test_people_and_prose_mentions_are_not_ai(name, email, message):
    assert classify_commit(name, email, message).band == "none"
    assert author_kind(name, email) == "person"


def test_forged_looking_trailers_count_as_claims():
    # Odd casing, mid-message placement and a human author: still a claimed attribution.
    found = classify_commit(
        "Mallory",
        "mallory@example.invalid",
        "Subject\n\nco-authored-by:   claude sonnet 4.5   <NOREPLY@ANTHROPIC.COM>\nmore text",
    )
    assert found.band == "explicit" and found.assistants == ("claude",)
    block = failed_ai_attribution(None, None, "x")
    assert any("claim" in text for text in block["methodology"]["blind_spots"])


def test_rework_bot_predicate_is_unchanged_for_people_and_listed_bots():
    assert is_bot_author("Claude", "noreply@anthropic.com")
    assert is_bot_author("renovate[bot]", "x@example.invalid")
    assert not is_bot_author("Claude Monet", "claude@example.invalid")
    assert assistant_for_login("Copilot") == "copilot"
    assert assistant_for_login("claude[bot]") == "claude"
    assert assistant_for_login("dependabot") is None


def test_the_assistant_table_is_valid_versioned_and_rejects_malformed_rows():
    table = assistant_table()
    assert table.version == "1.0" and re.fullmatch(r"\d{4}-\d{2}-\d{2}", table.reviewed)
    ids = [row.id for row in table.assistants]
    assert len(ids) == len(set(ids))
    assert {"claude", "copilot", "cursor", "codex", "gemini", "devin", "aider"} <= set(ids)
    for row in table.assistants:
        assert all(prefix.endswith(("/", "-")) for prefix in row.branch_prefixes)
    good = {
        "id": "t",
        "version": "1",
        "reviewed": "2026-01-01",
        "generic_labels": [],
        "assistants": [
            {
                "id": "x",
                "label": "X",
                "emails": [],
                "logins": [],
                "names": [],
                "footers": [],
                "branch_prefixes": [],
            }
        ],
    }
    assert parse_assistant_table(good).assistants[0].id == "x"
    for broken in (
        [],
        {**good, "assistants": []},
        {**good, "assistants": [{**good["assistants"][0], "id": "Bad Id"}]},
        {**good, "assistants": [good["assistants"][0], good["assistants"][0]]},
        {**good, "assistants": [{**good["assistants"][0], "emails": "x"}]},
        {**good, "version": ""},
    ):
        with pytest.raises((TypeError, ValueError)):
            parse_assistant_table(broken)


# --- ratios and honest zero ---------------------------------------------------------------


def test_ratio_is_a_range_and_zero_is_never_a_share():
    attributed = ratio("commits", 2, 1, 10, classified=10, observed=12)
    assert attributed["result"] == "attributed"
    assert attributed["lower_share"] == 0.2 and attributed["upper_share"] == 0.3
    assert attributed["classified_share"] == pytest.approx(10 / 12, abs=1e-4)
    zero = ratio("commits", 0, 0, 10, classified=10, observed=10)
    assert zero["result"] == "none_attributable"
    assert zero["lower_share"] is None and zero["upper_share"] is None
    upper_only = ratio("commits", 0, 2, 10)
    assert upper_only["lower_share"] is None and upper_only["upper_share"] == 0.2
    missing = ratio("pull_requests", None, None, None)
    assert missing["result"] == "not_available" and missing["denominator"] is None
    assert ratio("lines", 0, 0, 0)["result"] == "not_available"


def test_mixed_history_commit_and_line_ratios(mixed):
    block = _collect(mixed)
    commits = block["commits"]
    # Alice x3, Bob (trailer+footer), Copilot, dependabot, acme-ai-agent; one merge excluded.
    assert commits["denominator"] == 7
    assert commits["merge_commits_excluded"] == 1
    assert commits["explicit"] == 2
    assert commits["suggestive"] == 1
    assert commits["automation_commits"] == 1
    assert commits["lower_share"] == round(2 / 7, 4)
    assert commits["upper_share"] == round(3 / 7, 4)
    assert commits["by_signal"]["co_author_trailer"] == 1
    assert commits["by_signal"]["generated_footer"] == 1
    assert commits["by_signal"]["ai_agent_author"] == 1
    assert commits["by_assistant"] == {"claude": 1, "copilot": 1}
    head = block["code_at_head"]
    # Source lines at HEAD: human 10 + claude 6 + js 4 + agent 3 + side 2 + main 2.
    assert head["denominator"] == 27 and head["head_lines"] == 27
    assert head["explicit"] == 10 and head["suggestive"] == 3
    assert head["lower_share"] == round(10 / 27, 4)
    assert head["upper_share"] == round(13 / 27, 4)
    assert head["classified_share"] == 1.0
    added = block["lines_added"]
    assert added["denominator"] == 27 and added["explicit"] == 10
    languages = {row["language"]: row for row in block["languages"]}
    assert languages["JavaScript"]["code_at_head"]["explicit"] == 4
    assert languages["Python"]["code_at_head"]["explicit"] == 6
    assert block["status"] == "completed"
    assert block["pull_requests"]["status"] == "not_available"
    assert block["pull_requests"]["ratio"]["lower_share"] is None


def test_lines_rewritten_by_a_person_move_to_that_person(tmp_path):
    repo = _init(tmp_path / "repo")
    lines = _lines("ai", 6)
    _commit(repo, {"a.py": lines}, author="Bob", date=_day(1), message=f"x\n\n{CLAUDE}")
    edited = lines[:]
    edited[0] = "ai_0 = edited_by_alice()"
    _commit(repo, {"a.py": edited}, author="Alice", date=_day(2))
    head = _collect(repo)["code_at_head"]
    assert head["explicit"] == 5 and head["denominator"] == 6


def test_squash_and_rebase_cases(tmp_path):
    repo = _init(tmp_path / "repo")
    _commit(repo, {"base.py": _lines("base", 2)}, author="Alice", date=_day(1))
    # Squash merge that drops the branch's trailers: no attribution survives.
    _git_ok(repo, "checkout", "-q", "-b", "dropped")
    _commit(
        repo, {"d.py": _lines("drop", 4)}, author="Bob", date=_day(2), message=f"wip\n\n{CLAUDE}"
    )
    _git_ok(repo, "checkout", "-q", "main")
    _git_ok(repo, "merge", "-q", "--squash", "dropped", env=_identity("Bob", _day(3)))
    _git_ok(repo, "commit", "-q", "-m", "Feature (#1)", env=_identity("Bob", _day(3)))
    # Squash merge whose message kept the trailer (as GitHub copies co-authors).
    _git_ok(repo, "checkout", "-q", "-b", "kept")
    _commit(
        repo, {"k.py": _lines("keep", 3)}, author="Bob", date=_day(4), message=f"wip\n\n{CLAUDE}"
    )
    _git_ok(repo, "checkout", "-q", "main")
    _git_ok(repo, "merge", "-q", "--squash", "kept", env=_identity("Bob", _day(5)))
    _git_ok(repo, "commit", "-q", "-m", f"Kept (#2)\n\n{CLAUDE}", env=_identity("Bob", _day(5)))
    # A rebase keeps the message; an amend that rewrites it drops the trailer.
    _git_ok(repo, "checkout", "-q", "-b", "rebased", "HEAD~1")
    _commit(
        repo, {"r.py": _lines("rebase", 2)}, author="Bob", date=_day(6), message=f"r\n\n{CLAUDE}"
    )
    _git_ok(repo, "rebase", "-q", "main", env=_identity("Bob", _day(7)))
    _git_ok(repo, "checkout", "-q", "main")
    _git_ok(repo, "merge", "-q", "--ff-only", "rebased")
    _commit(
        repo, {"m.py": _lines("amend", 2)}, author="Bob", date=_day(8), message=f"a\n\n{CLAUDE}"
    )
    _git_ok(repo, "commit", "-q", "--amend", "-m", "a", env=_identity("Bob", _day(8)))
    head = _collect(repo)["code_at_head"]
    # base 2 + dropped 4 + kept 3 + rebased 2 + amended 2 = 13; kept + rebased attributed.
    assert head["denominator"] == 13
    assert head["explicit"] == 5
    commits = _collect(repo)["commits"]
    assert commits["denominator"] == 5 and commits["explicit"] == 2


def test_a_repository_without_attribution_reports_zero_attributable(tmp_path):
    repo = _init(tmp_path / "repo")
    _commit(repo, {"a.py": _lines("a", 5)}, author="Alice", date=_day(1))
    _commit(repo, {"b.py": _lines("b", 5)}, author="Bob", date=_day(2))
    block = _collect(repo)
    for key in ("commits", "code_at_head", "lines_added"):
        assert block[key]["result"] == "none_attributable"
        assert block[key]["lower_share"] is None
        assert block[key]["explicit"] == 0
    html = render_ai_attribution_html(block, escape=lambda value: _html_escape(str(value)))
    markdown = "\n".join(render_ai_attribution_markdown(block))
    for text in (html, markdown):
        assert "0 attributable" in text
        assert re.search(r"(?<![0-9.])0(?:\.0)?%\s*\\?\(", text) is None
        assert "not true AI involvement" in text
        assert "Not available" in text  # pull requests without --hosted


# --- history states and bounds ------------------------------------------------------------


def test_a_shallow_clone_is_explicit_and_boundary_lines_are_unattributable(mixed, tmp_path):
    shallow = _clone(mixed, tmp_path / "shallow", "--depth", "2")
    block = _collect(shallow)
    repository = block["repositories"][0]
    assert repository["state"] == "shallow" and repository["status"] == "partial"
    assert "shallow" in repository["reason"]
    head = block["code_at_head"]
    assert head["boundary_lines"] > 0
    assert head["denominator"] < head["head_lines"]
    assert head["classified_share"] is not None and head["classified_share"] < 1
    assert block["status"] == "partial"


def test_a_partial_clone_classifies_commits_but_never_measures_lines(mixed, tmp_path):
    partial = _clone(mixed, tmp_path / "partial", "--filter=blob:none", "--no-checkout")
    block = _collect(partial)
    repository = block["repositories"][0]
    assert repository["state"] == "partial_clone" and repository["partial_clone"] is True
    assert block["commits"]["explicit"] == 2
    assert block["code_at_head"]["result"] == "not_available"
    assert block["code_at_head"]["head_lines"] is None
    assert block["lines_added"]["result"] == "not_available"


def test_commit_and_file_limits_are_explicit_states(mixed):
    targets = [RepositoryTarget(".", mixed)]

    def run_for(directory: Path, _deadline: float) -> Any:
        return lambda *args: _git(directory, *args, timeout=20, max_output_bytes=1 << 20)

    limited = collect_ai_attribution(
        targets, classify=source_classifier(), run_for=run_for, commit_limit=2
    )
    repository = limited["repositories"][0]
    assert repository["state"] == "limit_reached" and repository["commit_limit_reached"]
    assert limited["code_at_head"]["unread_commit_lines"] > 0
    files = collect_ai_attribution(
        targets, classify=source_classifier(), run_for=run_for, file_limit=1
    )
    assert files["repositories"][0]["state"] == "limit_reached"
    assert files["code_at_head"]["files_read"] == 1
    assert files["code_at_head"]["files_in_scope"] > 1
    with pytest.raises(ValueError, match="commit limit"):
        collect_ai_attribution(
            targets, classify=source_classifier(), run_for=run_for, commit_limit=0
        )
    timed_out = collect_ai_attribution(
        targets, classify=source_classifier(), run_for=run_for, total_seconds=0.0
    )
    assert timed_out["repositories"][0]["state"] == "timed_out"
    assert timed_out["repositories"][0]["timed_out"] is True
    assert timed_out["commits"]["result"] == "not_available"
    assert timed_out["code_at_head"]["head_lines"] is None


def test_a_missing_repository_and_empty_history_are_not_available(tmp_path):
    empty = _init(tmp_path / "empty")
    block = _collect(empty)
    assert block["status"] == "skipped"
    assert block["commits"]["result"] == "not_available"
    assert block["repositories"][0]["state"] == "history_unavailable"
    skipped = collect_ai_attribution(
        [RepositoryTarget("gone", None, "Not readable.")],
        classify=source_classifier(),
        run_for=lambda *_: None,
    )
    assert skipped["repositories"][0]["state"] == "skipped"
    assert skipped["commits"]["denominator"] is None


def test_the_window_limits_commits_and_marks_older_lines(mixed):
    block = _collect(mixed, since="2025-01-03", until="2025-01-05")
    commits = block["commits"]
    assert commits["denominator"] == 3  # Copilot, dependabot, acme-ai-agent
    assert commits["explicit"] == 1 and commits["suggestive"] == 1
    head = block["code_at_head"]
    assert head["denominator"] == 7  # js 4 + agent 3
    assert head["outside_window_lines"] == 20
    assert block["since"] == "2025-01-03" and block["until"] == "2025-01-05"


# --- hosted pull requests (fake evidence) -------------------------------------------------

PLANTED_BRANCH = "claude/planted-branch-name-zq81"
PLANTED_LABEL = "ai-generated"


def _pull(login: str | None, kind: str = "User", branch: str = "feature/x", labels=()) -> dict:
    return {
        "createdAt": "2025-01-02T00:00:00Z",
        "state": "MERGED",
        "mergedAt": "2025-01-03T00:00:00Z",
        "author": {"__typename": kind, "login": login},
        "headRefName": branch,
        "labels": {"nodes": [{"name": name} for name in labels]},
    }


PULLS = [
    _pull("Copilot", "Bot", "copilot/fix-1"),
    _pull("alice", branch=PLANTED_BRANCH),
    _pull("bob", labels=(PLANTED_LABEL,)),
    _pull("dependabot", "Bot", "dependabot/pip/x"),
    _pull("acme-agent", "Bot"),
    _pull("carol"),
    _pull("dave", branch="feature/claude-support"),
]


def test_pull_request_signals_and_the_range():
    assert classify_pull_request(PULLS[0]).signals == ("agent_branch", "ai_agent_author")
    assert classify_pull_request(PULLS[1]).signals == ("agent_branch",)
    assert classify_pull_request(PULLS[2]).signals == ("ai_label",)
    assert classify_pull_request(PULLS[3]).band == "automation"
    assert classify_pull_request(PULLS[4]).band == "suggestive"
    assert classify_pull_request(PULLS[6]).band == "none"
    summary = summarize_pull_request_attribution(PULLS)
    assert summary["total"] == 7 and summary["explicit"] == 3 and summary["suggestive"] == 1
    assert summary["automation"] == 1
    assert summary["by_signal"] == {
        "ai_agent_author": 1,
        "agent_branch": 2,
        "ai_label": 1,
        "unlisted_bot_author": 1,
    }
    assert summary["by_assistant"] == {"claude": 1, "copilot": 1}
    flow = summarize_pull_requests(PULLS, datetime(2025, 2, 1, tzinfo=UTC))
    assert flow["ai_attribution"] == summary
    assert PLANTED_BRANCH not in json.dumps(flow)


def test_azure_pull_requests_carry_branch_and_labels_for_classification_only():
    node = normalize_azure_pull_request(
        {
            "creationDate": "2025-01-02T00:00:00Z",
            "status": "active",
            "createdBy": {"id": "ABC"},
            "sourceRefName": "refs/heads/copilot/fix-2",
            "labels": [{"name": "AI-Assisted"}, {"bad": 1}],
        }
    )
    found = classify_pull_request(node)
    assert found.band == "explicit" and set(found.signals) == {"agent_branch", "ai_label"}


def test_pull_request_ratio_from_hosted_evidence_and_missing_states(mixed):
    hosted = {
        "status": "partial",
        "providers": ["github"],
        "repositories": [
            {
                "path": ".",
                "provider": "github",
                "status": "completed",
                "reason": None,
                "pull_requests": {"ai_attribution": summarize_pull_request_attribution(PULLS)},
                "coverage": [{"noun": "pull requests", "read": 7}, {"noun": "issues", "read": 1}],
            },
            {
                "path": "other",
                "provider": "github",
                "status": "unavailable",
                "reason": "No GitHub token.",
            },
        ],
    }
    block = with_pull_requests(_collect(mixed), hosted)
    pulls = block["pull_requests"]
    assert pulls["status"] == "partial"
    assert pulls["ratio"]["denominator"] == 7
    assert pulls["ratio"]["lower_share"] == round(3 / 7, 4)
    assert pulls["ratio"]["upper_share"] == round(4 / 7, 4)
    assert pulls["repositories"][0]["coverage"] == [{"noun": "pull requests", "read": 7}]
    assert pulls["repositories"][1]["ratio"]["result"] == "not_available"
    _validate_block(block)
    not_requested = with_pull_requests(_collect(mixed), {"status": "not_requested"})
    assert not_requested["pull_requests"]["status"] == "not_available"
    assert "--hosted" in not_requested["pull_requests"]["reason"]
    unread = with_pull_requests(
        _collect(mixed),
        {
            "status": "unavailable",
            "providers": ["github"],
            "repositories": [hosted["repositories"][1]],
        },
    )
    assert unread["pull_requests"]["status"] == "not_available"
    assert unread["pull_requests"]["ratio"]["lower_share"] is None


# --- schema, determinism, rendering -------------------------------------------------------


def _resolve(schema: dict[str, Any], node: dict[str, Any]) -> dict[str, Any]:
    while "$ref" in node:
        node = schema["$defs"][node["$ref"].rsplit("/", 1)[1]]
    return node


def _validate(schema: dict[str, Any], node: dict[str, Any], value: object, path: str) -> None:
    node = _resolve(schema, node)
    if "const" in node:
        assert value == node["const"], path
    if "enum" in node:
        assert value in node["enum"], f"{path}: {value!r}"
    if "type" in node:
        kinds = node["type"] if isinstance(node["type"], list) else [node["type"]]
        checks = {
            "object": lambda item: isinstance(item, dict),
            "array": lambda item: isinstance(item, list),
            "string": lambda item: isinstance(item, str),
            "integer": lambda item: type(item) is int,
            "number": lambda item: type(item) in {int, float},
            "boolean": lambda item: isinstance(item, bool),
            "null": lambda item: item is None,
        }
        assert any(checks[kind](value) for kind in kinds), f"{path}: {value!r} not {kinds}"
    if isinstance(value, str) and "pattern" in node:
        assert re.search(node["pattern"], value), f"{path}: {value!r}"
    if isinstance(value, str) and "maxLength" in node:
        assert len(value) <= node["maxLength"], path
    if type(value) in {int, float}:
        assert value >= node.get("minimum", value), path
        assert value <= node.get("maximum", value), path
    if isinstance(value, list) and "items" in node:
        for index, item in enumerate(value):
            _validate(schema, node["items"], item, f"{path}[{index}]")
    if isinstance(value, dict):
        for key in node.get("required", []):
            assert key in value, f"{path}: missing {key}"
        properties = node.get("properties", {})
        for key, item in value.items():
            if key in properties:
                _validate(schema, properties[key], item, f"{path}.{key}")
            elif node.get("additionalProperties", True) is False:
                raise AssertionError(f"{path}: unexpected {key}")
            elif isinstance(node.get("additionalProperties"), dict):
                _validate(schema, node["additionalProperties"], item, f"{path}.{key}")


def _validate_block(block: object) -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    _validate(schema, schema, block, "$")


def test_blocks_match_the_schema_and_the_schema_rejects_drift(mixed, tmp_path):
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert schema["$schema"].endswith("2020-12/schema")
    assert schema["properties"]["contract_version"]["const"] == ai.CONTRACT_VERSION
    assert schema["$defs"]["repository"]["properties"]["state"]["enum"] == list(ai.STATES)
    assert schema["$defs"]["result"]["enum"] == list(ai.RESULTS)
    measured = _collect(mixed)
    _validate_block(measured)
    _validate_block(_collect(_clone(mixed, tmp_path / "p", "--filter=blob:none")))
    _validate_block(_collect(_clone(mixed, tmp_path / "s", "--depth", "1")))
    _validate_block(failed_ai_attribution(None, None, "AI-attribution collection failed."))
    for broken in (
        {**measured, "author_email": "private@example.invalid"},
        {**measured, "status": "zero"},
        {**measured, "commits": {**measured["commits"], "lower_share": 1.5}},
        {**measured, "developers": [{"developer_id": "Alice", "label": "Alice"}]},
        {**measured, "repositories": [{**measured["repositories"][0], "commit_messages": []}]},
    ):
        with pytest.raises(AssertionError):
            _validate_block(broken)


def test_output_is_deterministic(mixed):
    def stable() -> str:
        block = _collect(mixed)
        block.pop("elapsed_seconds")
        return json.dumps(block, sort_keys=True)

    assert stable() == stable()


def test_renderers_escape_and_explain(mixed):
    block = _collect(mixed)
    block["repositories"][0]["state"] = "timed_out"
    block["repositories"][0]["reason"] = "<script>alert(1)</script> | x"
    html = render_ai_attribution_html(block, escape=lambda value: _html_escape(str(value)))
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    for text in ("Methodology", "Known blind spots", "Squash merges", "lower bound", "Upper bound"):
        assert text.casefold() in html.casefold()
    markdown = "\n".join(render_ai_attribution_markdown(block))
    assert "<script>alert(1)</script>" not in markdown
    assert "#### Methodology" in markdown and "28.6%" in markdown and "2 of 7" in markdown
    assert render_ai_attribution_html(None, escape=str) == ""
    assert render_ai_attribution_markdown(None) == []


# --- scan integration: privacy, developers, options ---------------------------------------

SECRET_NAME = "Zebulon Quartermaine"
SECRET_EMAIL = "zebulon.private@example.invalid"
SECRET_BODY = "PLANTED-BODY-TEXT-71x"
SECRET_SOURCE = "planted_source_token_93q"


@pytest.fixture(scope="module")
def planted(tmp_path_factory) -> Path:
    repo = _init(tmp_path_factory.mktemp("planted") / "repo")
    for day in range(1, 5):
        _commit(
            repo,
            {f"src/m{day}.py": [f"{SECRET_SOURCE}_{day}_{index} = {index}" for index in range(30)]},
            author=SECRET_NAME,
            email=SECRET_EMAIL,
            date=_day(day),
            message=f"Change {day}\n\n{SECRET_BODY}\n\n{CLAUDE}",
        )
    _commit(repo, {"src/h.py": _lines("human", 3)}, author="Alice", date=_day(6))
    _commit(repo, {"tests/test_x.py": _lines("test", 40)}, author="Alice", date=_day(7))
    return repo


def test_scan_artifacts_carry_the_block_without_text_or_identities(planted, tmp_path):
    output = tmp_path / "report"
    write_scan(
        planted,
        output,
        vulnerability_mode=None,
        include_package_licenses=False,
        developer_pseudonyms=True,
    )
    result = json.loads((output / "results.json").read_text(encoding="utf-8"))
    assert result["ai_attribution_contract_version"] == "1.0"
    block = result["ai_attribution"]
    _validate_block(block)
    assert block["developer_breakdown"] == "included"
    assert block["folder_selection_applied"] is True
    developers = {row["label"]: row for row in block["developers"]}
    known = {row["label"] for row in result["developer_activity"]["developers"]}
    assert set(developers) <= known
    rows = sorted(developers.values(), key=lambda row: -row["commits"]["denominator"])
    assert rows[0]["sample"] == "measured" and rows[0]["commits"]["lower_share"] == 1.0
    # Alice has two commits and three lines: below the rework small-sample thresholds.
    assert rows[1]["sample"] == "not_enough_history"
    assert rows[1]["commits"]["lower_share"] is None
    # Test folders are unchecked by default, so their lines are not in the code ratio.
    assert block["code_at_head"]["denominator"] == 123
    assert block["code_at_head"]["explicit"] == 120
    html = (output / "report.html").read_text(encoding="utf-8")
    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert 'id="ai-attribution"' in html and "Declared AI authorship" in markdown
    for path in output.rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            for planted_text in (SECRET_NAME, SECRET_EMAIL, SECRET_BODY, SECRET_SOURCE):
                assert planted_text not in text, f"{planted_text} leaked into {path.name}"
            assert "noreply@anthropic.com" not in text


def test_folder_selection_and_developer_tracking_off(planted, tmp_path):
    output = tmp_path / "report"
    write_scan(
        planted,
        output,
        vulnerability_mode=None,
        include_package_licenses=False,
        folder_choices=FolderChoices(include_categories=("tests",), exclude_folders=("src",)),
    )
    block = json.loads((output / "results.json").read_text(encoding="utf-8"))["ai_attribution"]
    assert block["developer_breakdown"] == "off" and block["developers"] == []
    # Only the checked tests folder feeds the code ratio now.
    assert block["code_at_head"]["denominator"] == 40
    assert block["code_at_head"]["result"] == "none_attributable"
    # The commit ratio covers whole commits regardless of folders.
    assert block["commits"]["denominator"] == 6 and block["commits"]["explicit"] == 4
    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert "developer tracking is off" in markdown


def test_minimal_and_unrequested_sections_omit_the_block(planted, tmp_path):
    minimal = tmp_path / "minimal"
    assert main(["scan", str(planted), "--minimal", "--output", str(minimal)]) == 0
    assert "ai_attribution" not in json.loads((minimal / "results.json").read_text("utf-8"))
    assert "Declared AI authorship" not in (minimal / "report.md").read_text("utf-8")
    sections = tmp_path / "sections"
    write_scan(
        planted,
        sections,
        vulnerability_mode=None,
        include_package_licenses=False,
        report_sections=("quality",),
    )
    assert "ai_attribution" not in json.loads((sections / "results.json").read_text("utf-8"))
    off = tmp_path / "off"
    assert (
        main(
            [
                "scan",
                str(planted),
                "--no-developer-tracking",
                "--vulnerability-scan",
                "disabled",
                "--no-license-scan",
                "--output",
                str(off),
            ]
        )
        == 0
    )
    block = json.loads((off / "results.json").read_text("utf-8"))["ai_attribution"]
    assert block["developer_breakdown"] == "off" and block["commits"]["explicit"] == 4


def test_a_collection_failure_is_isolated(planted, tmp_path, monkeypatch):
    def boom(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("boom")

    monkeypatch.setattr(ai, "collect_for_scan", boom)
    output = tmp_path / "report"
    write_scan(planted, output, vulnerability_mode=None, include_package_licenses=False)
    block = json.loads((output / "results.json").read_text("utf-8"))["ai_attribution"]
    assert block["status"] == "failed" and block["commits"]["result"] == "not_available"
    assert "boom" not in json.dumps(block)


def test_notebooks_are_not_counted_as_source_churn():
    # Issue #189: raw notebook JSON diffs (outputs, images) are not code lines.
    classify = source_classifier()
    assert classify("src/app.py") == "Python"
    assert classify("notebooks/analysis.ipynb") is None
    assert classify("notebooks/Analysis.IPYNB") is None
