"""AI software-factory delivery: detection, override and the Team & knowledge reading."""

import json
import os
import subprocess
from datetime import UTC, datetime, timedelta

import pytest

from codespyglass.cli import main
from codespyglass.insights.ai_delivery import (
    AiDeliveryEvidence,
    assess_ai_delivery,
    document_kinds,
    find_agent_rules,
    knowledge_signals,
    readiness_link,
)
from codespyglass.insights.brief import build_brief
from codespyglass.insights.delivery import collect_delivery_insights, is_automated_integration
from codespyglass.insights.enrich import InsightOptions, build_insights
from codespyglass.insights.github_signals import summarize_rules
from codespyglass.insights.hosted import summarize_pull_requests
from codespyglass.insights.thresholds import default_thresholds
from codespyglass.languages.source_origin import declared_vendored_paths
from codespyglass.renderers.ai_readiness import (
    history_link,
    render_ai_readiness_html,
    render_ai_readiness_markdown,
)

T = default_thresholds()
NOW = datetime(2026, 6, 10, tzinfo=UTC)
DOCS = ("README.md", "docs/ARCHITECTURE.md", "docs/adr/0001-queue.md", "docs/RUNBOOK.md")
SPREAD_ADVICE = {
    "Reduce single-person dependency",
    "Broaden ownership of the code",
    "Add a second maintainer to single-author modules",
}


def _factory(root, *, per_day, days, rules=True, subject="#{n}: change", email="ops@example.com"):
    """Build a history with `git fast-import`: one busy account and one occasional one."""
    root.mkdir()
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True, env=env)
    start = datetime(2026, 6, 1, tzinfo=UTC)
    stream = []

    def commit(who, when, message, files):
        stamp = int(when.timestamp())
        stream.append(
            f"commit refs/heads/main\ncommitter Private Person <{who}> {stamp} +0000\n"
            f"data {len(message)}\n{message}\n"
        )
        for path, text in files:
            stream.append(f"M 100644 inline {path}\ndata {len(text)}\n{text}\n")

    setup = [(name, "# Notes\n") for name in DOCS]
    if rules:
        setup.append(("AGENTS.md", "Rules\n"))
    commit("human@example.com", start, "#1: set up", setup)
    for n in range(per_day * days):
        when = start + timedelta(days=n // per_day, minutes=(n % per_day) * (1430 // per_day))
        files = [("app/core.py", f"x = {n}\n" * 400)]
        if n % 3 == 0:
            files.append(("docs/ARCHITECTURE.md", f"# Notes {n}\n"))
        commit(email, when, subject.format(n=n), files)
    subprocess.run(
        ["git", "-C", str(root), "fast-import", "--quiet"],
        input="".join(stream).encode(), check=True, env=env,
    )  # fmt: skip
    subprocess.run(["git", "-C", str(root), "reset", "-q", "--hard"], check=True, env=env)
    return root


def _insights(root, **options):
    payload = {
        "files": [
            {"path": "app/core.py", "file_category": "source_code", "loc": 400, "is_binary": False},
            *({"path": name, "file_category": "documentation"} for name in DOCS),
        ]
    }
    return build_insights(root, payload, ["."], InsightOptions(**options))


def _team(result):
    return next(area for area in result["brief"]["areas"] if area["id"] == "team")


def _tile(brief, identifier):
    return next(tile for tile in brief["shop_profile"] if tile["id"] == identifier)


def test_machine_rate_repository_is_likely_and_graded_on_knowledge(tmp_path):
    result = _insights(_factory(tmp_path / "p", per_day=120, days=3))
    assessment, brief = result["ai_delivery"], result["brief"]

    assert (assessment["status"], assessment["reading"]) == ("likely", "ai_delivery")
    assert assessment["set_by"] == "detection"
    assert _team(result)["grade"] == "A"
    assert not SPREAD_ADVICE & {action["title"] for action in brief["actions"]}
    text = json.dumps(brief)
    assert "One person carries" not in text and "effectively one author" not in text
    tile = _tile(brief, "ai-delivery")
    assert tile["value"] == "Likely" and tile["basis"] == "heuristic"
    assert "AGENTS.md" in tile["detail"] and "--ai-delivery no" in tile["detail"]
    # Concentration stays visible as a fact, and nobody is called overworked.
    assert "is not graded" in _tile(brief, "people")["detail"]
    assert _tile(brief, "people")["tone"] == "neutral"
    assert "not when people worked" in _tile(brief, "cadence")["detail"]
    assert "was not measured" in _team(result)["limitations"][0]
    # Nothing hosted was read, so operators are unmeasured rather than assumed healthy.
    assert any(line.startswith("People who can operate") for line in brief["unmeasured"])
    assert "example.com" not in json.dumps(result) and "Private Person" not in json.dumps(result)


def test_same_concentration_at_human_rate_without_markers_is_graded_as_before(tmp_path):
    root = _factory(tmp_path / "p", per_day=5, days=8, rules=False)
    result = _insights(root)

    assert result["ai_delivery"]["status"] == "not_seen"
    assert result["ai_delivery"]["reading"] == "people"
    assert _team(result)["grade"] == "D"
    assert "Reduce single-person dependency" in {a["title"] for a in result["brief"]["actions"]}
    assert _team(result)["limitations"] == []


def test_a_fast_human_account_without_other_signals_keeps_the_standard_reading(tmp_path):
    root = _factory(tmp_path / "p", per_day=120, days=3, rules=False)
    result = _insights(root)

    assert result["ai_delivery"]["status"] == "possible"
    assert any(
        r["title"] == "One person carries most of the work" for r in result["brief"]["risks"]
    )


@pytest.mark.parametrize(("choice", "reading"), [("yes", "ai_delivery"), ("no", "people")])
def test_override_forces_either_reading_and_is_recorded(tmp_path, choice, reading):
    # Each choice contradicts what detection would have said.
    fast = choice == "no"
    root = _factory(tmp_path / "p", per_day=120 if fast else 5, days=3, rules=fast)
    result = _insights(root, ai_delivery=choice, ai_delivery_saved=True)

    assessment = result["ai_delivery"]
    assert (assessment["reading"], assessment["set_by"]) == (reading, "user")
    assert "saved for this project" in assessment["summary"]
    assert "set by the user" in _tile(result["brief"], "ai-delivery")["value"]
    assert "set by the user" in _team(result)["limitations"][0]
    titles = {action["title"] for action in result["brief"]["actions"]}
    assert ("Reduce single-person dependency" in titles) is (choice == "no")


def _pull(author, merger, *, approver=None, kind="User", merged="2026-06-02T01:00:00Z"):
    reviews = [{"state": "APPROVED", "author": {"__typename": "User", "login": approver}}]
    return {
        "createdAt": "2026-06-02T00:00:00Z", "mergedAt": merged, "state": "MERGED",
        "additions": 5, "deletions": 1, "author": {"__typename": kind, "login": author},
        "mergedBy": {"__typename": "Bot" if merger.endswith("queue") else "User", "login": merger},
        "reviews": {"nodes": reviews if approver else []},
    }  # fmt: skip


def test_operators_are_distinct_recent_non_bot_accounts():
    pulls = [
        _pull("ops", "ops"),
        _pull("agent", "github-merge-queue", approver="Lee", kind="Bot"),
        _pull("dependabot", "ops", kind="Bot"),
        _pull("old", "departed", merged="2024-01-01T00:00:00Z"),
    ]
    summary = summarize_pull_requests(pulls, NOW, T)

    assert summary["operator_accounts"] == 2
    assert (summary["approving_accounts"], summary["merging_accounts"]) == (1, 1)
    assert (summary["bot_authored"], summary["automation_authored"]) == (2, 1)
    assert "departed" not in json.dumps(summary) and "Lee" not in json.dumps(summary)
    only_queue = summarize_pull_requests([_pull("a", "github-merge-queue")], NOW, T)
    assert only_queue["operator_accounts"] == 0
    unknown = {**_pull("a", "a"), "mergedBy": None}
    assert summarize_pull_requests([unknown], NOW, T)["operator_accounts"] is None


def _hosted_brief(operators, gates=None):
    pulls = summarize_pull_requests([_pull("ops", "ops") for _ in range(10)], NOW, T)
    pulls["operator_accounts"] = operators
    row = {"provider": "github", "path": ".", "pull_requests": pulls, "issues": {}}
    if gates:
        row["pipeline_evidence"] = {"status": "completed", "has_content": True, **gates}
    hosted = {"repositories": [row]}
    evidence = AiDeliveryEvidence({".": ("AGENTS.md",)}, ("entry_points", "runbooks"))
    assessment = assess_ai_delivery(None, hosted, evidence, T, choice="yes")
    return build_brief([], hosted=hosted, ai_delivery=assessment)


@pytest.mark.parametrize(
    ("operators", "level"), [(0, 2), (1, 2), (2, None), (3, None)]
)  # fmt: skip
def test_a_single_operator_is_named_as_its_own_risk(operators, level):
    brief = _hosted_brief(operators)
    risk = next(
        (r for r in brief["risks"] if "operat" in r["title"].lower() and r["level"] == 2), None
    )
    assert (risk["level"] if risk else None) == level
    if operators == 1:
        assert risk["title"] == "One person operates the system"
        assert "separate from who wrote the commits" in risk["detail"]


def test_review_signal_names_the_automation_account_and_the_gate_but_no_review():
    gates = {
        "merge_gates": {"build": True, "reviewers": False, "merge_queue": True},
        "pr_checks": {"into_default": 40, "passed": 38},
    }
    brief = _hosted_brief(1, gates)
    risk = next(r for r in brief["risks"] if r["title"].startswith("Changes merge without"))

    assert "opened and merged by the same account with no review" in risk["detail"]
    assert "which are not a review" in risk["detail"]
    assert "merge queue in 1" in risk["detail"] and "38 of 40" in risk["detail"]
    assert "was not measured" in _tile(_hosted_brief(1), "pr-review")["detail"]


def test_merge_queue_rule_is_recorded():
    assert summarize_rules([{"type": "merge_queue"}])["merge_queue"] is True
    assert summarize_rules([{"type": "deletion"}])["merge_queue"] is False


@pytest.mark.parametrize(
    ("subject", "expected"),
    [
        ("Merge pull request #63 from someone/fix/34-hosted-time-budget", True),
        ("Merge branch 'feature/issue-12'", True),
        ("Merge branch 'claude/tidy-up'", True),
        ("Merge train: 4 branches", True),
        ("Merge branch 'release/2026-01'", False),
        ("Merge branch 'feature/2024-redesign'", False),
        ("Explain the merge queue", False),
        ("Merge pull request #7 from someone/patch-1", False),
        ("#12: explain the merge", False),
    ],
)
def test_automated_integration_subjects(subject, expected):
    assert is_automated_integration(subject) is expected


def test_rule_files_honour_excludes_and_symlinks(tmp_path):
    (tmp_path / "AGENTS.md").write_text("x")
    (tmp_path / ".cursor" / "rules").mkdir(parents=True)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "CLAUDE.md").write_text("x")
    try:
        (tmp_path / "GEMINI.md").symlink_to(tmp_path / "AGENTS.md")
    except OSError:
        pass

    assert find_agent_rules(tmp_path, [".", "sub"]) == {
        ".": ("AGENTS.md", ".cursor/rules"),
        "sub": ("sub/CLAUDE.md",),
    }
    assert find_agent_rules(tmp_path, [".", "sub"], ["sub", "AGENTS.md"]) == {
        ".": (".cursor/rules",),
        "sub": (),
    }


def test_a_scanned_subfolder_uses_the_rules_of_its_checkout(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "AGENTS.md").write_text("x")
    child = tmp_path / "packages" / "a"
    child.mkdir(parents=True)
    assert find_agent_rules(child, ["."]) == {".": ("../../AGENTS.md",)}
    # A repository of its own does not inherit its neighbour's rules.
    (child / ".git").mkdir()
    assert find_agent_rules(child, ["."]) == {".": ()}


def _knowledge(rules, repositories=(), hosted=None):
    delivery = {"repositories": [{"summary": {"automation": row}} for row in repositories]}
    assessment = assess_ai_delivery(delivery, hosted, AiDeliveryEvidence(rules), T, choice="yes")
    return {s.title: s for s in knowledge_signals(assessment, delivery, hosted, T)}


def test_vendored_repositories_need_no_agent_rules(tmp_path):
    (tmp_path / "AGENTS.md").write_text("x")
    (tmp_path / "libs" / "up").mkdir(parents=True)
    with declared_vendored_paths(("libs/up",)):
        assert find_agent_rules(tmp_path, [".", "libs/up"]) == {".": ("AGENTS.md",)}
    assert find_agent_rules(tmp_path, [".", "libs/up"])["libs/up"] == ()


def test_one_repository_with_rules_does_not_speak_for_the_others():
    signal = _knowledge({"r1": ("r1/AGENTS.md",), "r2": ()})[
        "Some repositories have no written agent rules"
    ]
    assert signal.level == 3 and "r2" in signal.detail


@pytest.mark.parametrize(
    ("rows", "level", "words"),
    [
        ([(3, 400)], 5, "no change in the 3 days"),
        ([(3, 400), (200, 400)], 3, "no change in the 200 days"),
        ([(None, 400)], 3, "no change in the 400 days"),
        ([(None, 10)], 4, "does not show"),
        # One repository of unknown age keeps the others from being called current.
        ([(20, 400), (None, 10)], 4, "does not show"),
        ([(20, 400), (None, None)], 4, "does not show"),
        ([(200, 400), (None, 10)], 3, "no change in the 200 days"),
    ],
)
def test_rule_age_uses_the_stalest_repository(rows, level, words):
    facts = [{"agent_rules_age_days": age, "history_days": span} for age, span in rows]
    signal = next(
        s for t, s in _knowledge({".": ("AGENTS.md",)}, facts).items() if "operating rules" in t
    )
    assert signal.level == level and words in signal.detail


def test_operator_claim_states_its_coverage_and_needs_known_mergers():
    pulls = summarize_pull_requests([_pull("ops", "ops") for _ in range(8)], NOW, T)
    hosted = {"repositories": [{"provider": "github", "pull_requests": pulls}]}
    detail = _knowledge({}, hosted=hosted)["One person operates the system"].detail
    assert "8 merged pull requests read, which go back to 2026-06-02" in detail
    # Approvals alone, with nobody known to have merged, do not prove a single operator.
    nodes = [{**_pull("ops", "x", approver="lee"), "mergedBy": None} for _ in range(8)]
    pulls = summarize_pull_requests(nodes, NOW, T)
    assert (pulls["operator_accounts"], pulls["merging_accounts"]) == (1, None)
    hosted = {"repositories": [{"provider": "azure-devops", "pull_requests": pulls}]}
    assert "One person operates the system" not in _knowledge({}, hosted=hosted)


def test_only_real_issue_links_make_a_merged_branch_traceable(tmp_path):
    def share(name, merge, subject="wip"):
        root = _factory(tmp_path / name, per_day=1, days=1, rules=False)
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
        for role in ("AUTHOR", "COMMITTER"):
            env |= {f"GIT_{role}_NAME": "x", f"GIT_{role}_EMAIL": "ops@example.com"}
        git = ["git", "-C", str(root)]
        subprocess.run([*git, "checkout", "-q", "-b", "side"], check=True, env=env)
        for _ in range(8):
            subprocess.run([*git, "commit", "-qm", subject, "--allow-empty"], check=True, env=env)
        subprocess.run([*git, "checkout", "-q", "main"], check=True, env=env)
        subprocess.run([*git, "merge", "-q", "--no-ff", "side", "-m", merge], check=True, env=env)
        report = collect_delivery_insights(root, ["."]).report
        return report["aggregate"]["automation"]["traceable_share"]

    # The two set-up commits reference an issue; the eight on the branch do not.
    assert share("agent", "Merge branch 'claude/tidy-up'") == 0.2
    assert share("term", "Merge branch 'side'", "Fix UTF-8 bug") == 0.2
    assert share("issue", "Merge branch 'fix/12-tidy-up'") == 1.0


def test_one_busy_day_is_not_a_delivery_pattern(tmp_path):
    result = _insights(_factory(tmp_path / "p", per_day=120, days=1))
    assert result["ai_delivery"]["reading"] == "people"


def test_document_kinds_ignore_third_party_folders():
    rows = [{"path": p, "file_category": "documentation"} for p in DOCS]
    assert len(document_kinds(rows)) == 4
    vendored = [{**row, "path": f"node_modules/x/{row['path']}"} for row in rows]
    assert document_kinds(vendored) == ()


def test_cli_saves_reuses_and_clears_the_answer(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CODESPYGLASS_CONFIG_DIR", str(tmp_path / "config"))
    root = _factory(tmp_path / "p", per_day=5, days=2, rules=False)

    def scan(name, *extra):
        output = tmp_path / name
        arguments = ["scan", str(root), "--output", str(output), "--no-developer-tracking",
                     "--vulnerability-scan", "disabled", "--no-license-scan", *extra]  # fmt: skip
        assert main(arguments) == 0
        results = json.loads((output / "results.json").read_text("utf-8"))
        return results["insights"]["ai_delivery"], (output / "report.html").read_text("utf-8")

    first, page = scan("one", "--ai-delivery", "yes", "--save-project-preferences")
    assert (first["choice"], first["choice_saved"]) == ("yes", False)
    assert "set by the user" in page
    capsys.readouterr()
    again, _ = scan("two")
    assert (again["reading"], again["choice_saved"]) == ("ai_delivery", True)
    assert "using the saved --ai-delivery yes" in capsys.readouterr().err
    once, _ = scan("three", "--ai-delivery", "no")
    assert once["reading"] == "people"
    assert scan("four")[0]["reading"] == "ai_delivery"
    scan("five", "--ai-delivery", "auto", "--save-project-preferences")
    assert scan("six")[0]["set_by"] == "detection"


def _readiness(guidance, docs=None):
    """An AI readiness block with the two rows the knowledge cross-reference cites."""
    rows = [("agent_guidance", "Agent guidance", 20, guidance)]
    if docs is not None:
        rows.append(("module_docs", "Module documentation", 10, docs))
    return {
        "score": 50,
        "grade": "D",
        "signals": [
            {
                "id": identifier,
                "label": label,
                "weight": weight,
                "points": points,
                "status": "not_assessed"
                if points is None
                else "met"
                if points == weight
                else "partial"
                if points
                else "not_met",
            }
            for identifier, label, weight, points in rows
        ],
    }


def _readiness_insights(root, readiness):
    payload = {
        "files": [
            {"path": "app/core.py", "file_category": "source_code", "loc": 400, "is_binary": False},
            *({"path": name, "file_category": "documentation"} for name in DOCS),
        ],
        "ai_readiness": readiness,
    }
    return build_insights(root, payload, ["."], InsightOptions())


def _team_signal(result, title):
    return next(
        (row for row in result["brief"]["risks"] + result["brief"]["strengths"]
         if row["title"] == title),
        None,
    )  # fmt: skip


def _rendered(result, readiness):
    markdown = "\n".join(
        render_ai_readiness_markdown(readiness, cell=str, history=history_link(result))
    )
    html = render_ai_readiness_html(readiness, escape=str, history=history_link(result))
    return markdown, html


def test_agent_history_with_strong_guidance_softens_the_knowledge_risk(tmp_path):
    readiness = _readiness(20, 10)
    result = _readiness_insights(_factory(tmp_path / "p", per_day=120, days=3), readiness)

    link = result["ai_delivery"]["readiness_link"]
    assert link["level"] == 5
    assert [row["id"] for row in link["rows"]] == ["agent_guidance", "module_docs"]
    assert isinstance(link["recent_commits"], int) and link["top_account_share"] > 0.9
    title = "Agent guidance keeps knowledge in the repository"
    assert _team_signal(result, title) is not None
    assert title not in {row["title"] for row in result["brief"]["risks"]}
    assert _team(result)["grade"] == "A"
    markdown, html = _rendered(result, readiness)
    for text in (markdown, html):
        assert "Commit history: One account wrote" in text
        assert "Agent guidance met (20 of 20 points)" in text
        assert "Module documentation met (10 of 10 points)" in text
        assert title in text
    dumped = json.dumps(result) + markdown + html
    assert "example.com" not in dumped and "Private Person" not in dumped


def test_agent_history_without_guidance_raises_the_knowledge_risk(tmp_path):
    strong = _readiness_insights(_factory(tmp_path / "a", per_day=120, days=3), _readiness(20, 10))
    readiness = _readiness(0, 0)
    result = _readiness_insights(_factory(tmp_path / "b", per_day=120, days=3), readiness)

    title = "Knowledge behind agent-written history is not kept in the repository"
    assert result["ai_delivery"]["readiness_link"]["level"] == 2
    risk = next(row for row in result["brief"]["risks"] if row["title"] == title)
    assert "Agent guidance not met (0 of 20 points)" in risk["detail"]
    assert "Module documentation not met (0 of 10 points)" in risk["detail"]
    action = next(
        row
        for row in result["brief"]["actions"]
        if row["title"] == "Write down what the agents and the people directing them need to know"
    )
    assert action["anchor"] == "ai-readiness"
    assert _team(result)["level"] < _team(strong)["level"]
    markdown, html = _rendered(result, readiness)
    assert title in markdown and title in html
    assert "example.com" not in json.dumps(result) + markdown + html


def test_people_history_gets_no_cross_reference(tmp_path):
    readiness = _readiness(0, 0)
    root = _factory(tmp_path / "p", per_day=5, days=8, rules=False)
    result = _readiness_insights(root, readiness)

    assert result["ai_delivery"]["reading"] == "people"
    assert "readiness_link" not in result["ai_delivery"]
    assert "agent-written history" not in json.dumps(result["brief"])
    markdown, html = _rendered(result, readiness)
    assert "Commit history" not in markdown and "Commit history" not in html


def _history(share, commits=400):
    return {"aggregate": {"automation": {"top_account_share": share, "recent_commits": commits}}}


@pytest.mark.parametrize(
    ("guidance", "docs", "level"),
    [
        (20, 10, 5),
        (20, 4, 4),  # 24 of 30 points
        (14, 4, 3),  # 18 of 30 points
        (9, 10, 2),  # weak guidance is not rescued by module docs
        (20, None, 5),  # module docs not assessed: guidance alone
        (16, None, 4),
    ],
)
def test_readiness_link_levels(guidance, docs, level):
    assessment = assess_ai_delivery(None, None, AiDeliveryEvidence({}), T, choice="yes")
    link = readiness_link(assessment, _readiness(guidance, docs), _history(0.95), T)

    assert link is not None and link["level"] == level
    assert "set by the user" in link["summary"]
    assert [row["id"] for row in link["rows"]] == (
        ["agent_guidance"] if docs is None else ["agent_guidance", "module_docs"]
    )


def test_readiness_link_needs_the_ai_reading_and_assessed_guidance():
    automated = assess_ai_delivery(None, None, AiDeliveryEvidence({}), T, choice="yes")
    people = assess_ai_delivery(None, None, AiDeliveryEvidence({}), T, choice="no")

    history = _history(0.95)
    assert readiness_link(people, _readiness(0, 0), history, T) is None
    assert readiness_link(automated, None, history, T) is None
    assert readiness_link(automated, _readiness(None, 10), history, T) is None
    assert readiness_link(automated, {"signals": "broken"}, history, T) is None


@pytest.mark.parametrize("history", [None, {"aggregate": None}, _history(0.18), _history(0.95, 0)])
def test_a_user_set_reading_needs_agent_dominated_history_for_the_link(history):
    """--ai-delivery yes alone is not evidence that one automated account wrote most commits."""
    automated = assess_ai_delivery(history, None, AiDeliveryEvidence({}), T, choice="yes")

    assert readiness_link(automated, _readiness(0, 0), history, T) is None
    assert "agent-written history" not in json.dumps(
        build_brief([], delivery=history, ai_delivery=automated, thresholds=T)
    )
