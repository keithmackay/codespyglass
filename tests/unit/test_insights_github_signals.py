"""GitHub delivery evidence: collectors, degradation, privacy and provider-neutral brief use.

Fixtures follow the response shapes seen in a read-only probe of a public repository on
2026-12-17 (REST lists and objects, GitHub's short error messages, GraphQL statusCheckRollup
contexts, INSUFFICIENT_SCOPES errors with HTTP 200, `updated_at` moved months after old runs),
with synthetic values. No test makes a network call.
"""

import copy
import io
import json
import re
import subprocess
import urllib.error
import urllib.parse
from datetime import UTC, datetime, timedelta

import pytest

from codespyglass.cli import build_parser
from codespyglass.insights.ado_pipelines import summarize_liveness
from codespyglass.insights.brief import build_brief
from codespyglass.insights.brief_pipelines import (
    annotate_ci_evidence,
    pipeline_signals,
    pipeline_tiles,
    unmeasured_notes,
)
from codespyglass.insights.github_signals import (
    ALL_GROUPS,
    GROUPS,
    _Session,
    classify_pull_checks,
    collect_github_signals,
    summarize_protection,
    summarize_pull_checks,
    summarize_rules,
)
from codespyglass.insights.hosted import (
    GITHUB_LIMIT,
    GITHUB_NEXT,
    GITHUB_REMAINING,
    HostedHttpError,
    HostedMalformedResponse,
    HostedRateLimited,
    _github_request,
    collect_hosted_activity,
    summarize_issues,
)
from codespyglass.insights.security_alerts import merge_sources
from codespyglass.insights.thresholds import ThresholdsError, merge_overrides
from codespyglass.renderers.brief import render_brief


@pytest.fixture(autouse=True)
def _no_tls_retry_sleep(monkeypatch):
    """Transport retries of transient TLS failures (network_tls) back off without waiting."""
    monkeypatch.setattr("codespyglass.network_tls._sleep", lambda _seconds: None)


NOW = datetime(2026, 12, 17, 12, tzinfo=UTC)
TOKEN = "ghp-secret-token-123"
OWNER, NAME = "acme", "widget"
BASE = f"https://api.github.com/repos/{OWNER}/{NAME}"
PLANTED = (
    "secret-login",
    "secret-reviewer",
    "Secret Pull Request Title",
    "secret-feature-branch",
    "SECRET-WORKFLOW",
    "SECRET test job",
    "secret-production",
    "Secret Project Board",
    "Secret Milestone",
    "SECRET-STATUS custom",
    "secret-package",
    "Secret advisory summary",
    "SECRET-VALUE-xyz",
    "src/secret/path.py",
    "SECRET-junit-results",
    "Secret Release Name",
    "secret-label",
)


def _iso(days_ago: float) -> str:
    return (NOW - timedelta(days=days_ago)).isoformat().replace("+00:00", "Z")


def _run(identifier, workflow, event, branch, conclusion, days_ago, *, updated=None, head=None):
    return {
        "id": identifier, "workflow_id": workflow, "event": event, "head_branch": branch,
        "status": "completed", "conclusion": conclusion, "name": PLANTED[4],
        "display_title": PLANTED[2], "actor": {"login": PLANTED[0]}, "run_attempt": 1,
        "created_at": _iso(days_ago), "run_started_at": _iso(days_ago - 0.001),
        "updated_at": updated or _iso(days_ago - 0.005),
        "head_repository": {"full_name": head or f"{OWNER}/{NAME}"},
        "pull_requests": [],
    }  # fmt: skip


RUNS = [
    *[_run(100 + day, 1, "push", "main", "failure" if day == 3 else "success", 17 - day)
      for day in range(1, 13)],
    _run(200, 1, "pull_request", PLANTED[3], "success", 2),
    _run(201, 1, "pull_request", PLANTED[3], "failure", 2.5),
    # A fork pull request whose head branch is also called main is not a default-branch run.
    _run(202, 1, "pull_request", "main", "failure", 3, head="someone/widget"),
    _run(203, 2, "push", "v1.0", "success", 20),
    _run(204, 5, "dynamic", "main", "success", 200),
    # GitHub moved this run's updated_at months later (seen live): not a duration.
    _run(205, 2, "push", "v0.9", "success", 300, updated=_iso(1)),
]  # fmt: skip
WORKFLOWS = [
    {"id": 1, "name": PLANTED[4], "path": ".github/workflows/ci.yml", "state": "active"},
    {"id": 2, "name": "release", "path": ".github/workflows/release.yml", "state": "active"},
    {"id": 3, "name": "old", "path": ".github/workflows/old.yml", "state": "active"},
    {"id": 4, "name": "off", "path": ".github/workflows/off.yml", "state": "disabled_manually"},
    {"id": 5, "name": "Copilot", "path": "dynamic/copilot-pull-request-reviewer/x", "state": "active"},
]  # fmt: skip


def _check(conclusion, completed_days_ago, name=PLANTED[5], event="pull_request"):
    return {"__typename": "CheckRun", "name": name, "status": "COMPLETED", "conclusion": conclusion,
            "completedAt": _iso(completed_days_ago),
            "checkSuite": {"app": {"slug": "github-actions"}, "workflowRun": {"event": event}}}  # fmt: skip


def _pull(merged_days_ago, contexts, *, base="main", fork=False, reviews=(), threads=(), bot=False):
    rollup = {"contexts": {"nodes": list(contexts)}} if contexts is not None else None
    return {
        "createdAt": _iso(merged_days_ago + 1), "mergedAt": _iso(merged_days_ago),
        "isCrossRepository": fork, "baseRefName": base, "authorAssociation": "CONTRIBUTOR",
        "title": PLANTED[2], "headRefName": PLANTED[3],
        "author": {"__typename": "Bot" if bot else "User", "login": PLANTED[0]},
        "commits": {"nodes": [{"commit": {"statusCheckRollup": rollup}}]},
        "reviews": {"nodes": list(reviews)},
        "reviewThreads": {"totalCount": len(threads), "nodes": [{"isResolved": r} for r in threads]},
    }  # fmt: skip


def _review(state, days_ago, login=PLANTED[1]):
    return {"state": state, "submittedAt": _iso(days_ago), "author": {"login": login}}


PULLS = [
    *[_pull(10 + i, [_check("SUCCESS", 10.5 + i)]) for i in range(7)],
    _pull(30, [_check("SUCCESS", 30.5)], reviews=[_review("CHANGES_REQUESTED", 30.2)]),
    _pull(31, [_check("FAILURE", 31.5)]),
    _pull(32, None),
    _pull(33, [_check("SUCCESS", 32.5)]),  # finished after the merge
    _pull(34, None, fork=True, threads=[False]),
    _pull(35, [_check("SUCCESS", 35.5)], base="develop"),
    _pull(200, [_check("SUCCESS", 200.5)]),  # outside the window
]  # fmt: skip
COMMITS = [
    {"statusCheckRollup": {"contexts": {"nodes": [_check("SUCCESS", 5, event="push")]}}},
    {"statusCheckRollup": {"contexts": {"nodes": [_check("FAILURE", 6)]}}},  # a pull-request run
    {"statusCheckRollup": {"contexts": {"nodes": [
        {"__typename": "StatusContext", "context": "ci/test", "state": "FAILURE"}]}}},
    {"statusCheckRollup": None},
]  # fmt: skip


def _alert(severity, days_ago):
    return {"state": "open", "created_at": _iso(days_ago),
            "security_advisory": {"severity": severity, "summary": PLANTED[11]},
            "dependency": {"package": {"name": PLANTED[10]}, "manifest_path": PLANTED[13]}}  # fmt: skip


class FakeGitHub:
    """Routes REST paths and GraphQL queries to synthetic responses; records every call."""

    def __init__(self, overrides=None, remaining=4000, low_after=None):
        self.calls: list[tuple[str, str]] = []
        self.overrides = overrides or {}
        self._remaining, self.low_after = remaining, low_after

    @property
    def remaining(self):
        low = self.low_after is not None and len(self.calls) >= self.low_after
        return 50 if low else self._remaining

    def hits(self, fragment):
        return [url for _, url in self.calls if fragment in url]

    def __call__(self, method, url, body, token):
        assert token == TOKEN and url.startswith("https://api.github.com/")
        self.calls.append((method, url + (" " + body["query"][:60] if body else "")))
        if url.endswith("/graphql"):
            return self._graphql(body["query"], body.get("variables"))
        for fragment, response in self.overrides.items():
            if fragment in url:
                if isinstance(response, Exception):
                    raise response
                return {**copy.deepcopy(response), GITHUB_REMAINING: self.remaining}
        return {**self._rest(url), GITHUB_REMAINING: self.remaining}

    def _graphql(self, query, variables=None):
        for fragment, response in self.overrides.items():
            if fragment in query:
                if isinstance(response, Exception):
                    raise response
                return copy.deepcopy(response)
        limit = {"rateLimit": {"cost": 1, "remaining": self.remaining}}
        if "pullRequests(" in query:
            return {
                "data": {
                    **limit,
                    "repository": {
                        "pullRequests": {
                            "pageInfo": {"hasNextPage": False},
                            "nodes": copy.deepcopy(PULLS),
                        }
                    },
                }
            }
        if "history(" in query:
            return {
                "data": {
                    **limit,
                    "repository": {
                        "ref": {
                            "target": {
                                "history": {
                                    "totalCount": 4,
                                    "pageInfo": {"hasNextPage": False},
                                    "nodes": COMMITS,
                                }
                            }
                        }
                    },
                }
            }
        if "milestones(" in query:
            return {
                "data": {
                    **limit,
                    "repository": {
                        "hasProjectsEnabled": True,
                        "milestones": {
                            "totalCount": 2,
                            "nodes": [
                                {
                                    "state": "CLOSED",
                                    "dueOn": _iso(10),
                                    "closedAt": _iso(11),
                                    "title": PLANTED[8],
                                },
                                {
                                    "state": "OPEN",
                                    "dueOn": _iso(3),
                                    "closedAt": None,
                                    "title": PLANTED[8],
                                },
                            ],
                        },
                        "issues": {
                            "totalCount": 4,
                            "nodes": [
                                {"projectItems": {"totalCount": 1}, "milestone": {"state": "OPEN"}},
                                {"projectItems": {"totalCount": 1}, "milestone": None},
                                {"projectItems": {"totalCount": 0}, "milestone": None},
                                {"projectItems": {"totalCount": 0}, "milestone": None},
                            ],
                        },
                        "openIssues": {
                            "totalCount": 3,
                            "nodes": [
                                {"projectItems": {"totalCount": 1}},
                                {"projectItems": {"totalCount": 0}},
                                {"projectItems": {"totalCount": 0}},
                                {"projectItems": {"totalCount": 0}},
                            ],
                        },
                    },
                }
            }
        if "projectsV2" in query or "$board" in query:
            item = lambda status, days, kind="ISSUE", state="OPEN", archived=False: {
                "isArchived": archived,
                "type": kind,
                "createdAt": _iso(days + 30),
                "updatedAt": _iso(days),
                "fieldValueByName": (
                    {"__typename": "ProjectV2ItemFieldSingleSelectValue", "name": status}
                    if status
                    else None
                ),
                "content": {"__typename": "Issue", "state": state, "closedAt": _iso(days)}
                if kind == "ISSUE"
                else {"__typename": "DraftIssue"},
            }
            if "$board" in query:
                self.board_pages = getattr(self, "board_pages", 0) + 1
                assert variables == {"board": "PVT_1", "after": "cursor-1"}
                return {"data": {**limit, "node": {"items": {
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                    "nodes": [item("Done", 5, state="CLOSED")]}}}}  # fmt: skip
            return {
                "data": {
                    **limit,
                    "repository": {
                        "projectsV2": {
                            "totalCount": 2,
                            "nodes": [
                                {
                                    "id": "PVT_1",
                                    "closed": False,
                                    "title": PLANTED[7],
                                    "items": {
                                        "totalCount": 6,
                                        "pageInfo": {"hasNextPage": True, "endCursor": "cursor-1"},
                                        "nodes": [
                                            item("Done", 1, state="CLOSED"),
                                            item("In Progress", 400),
                                            item(None, 2, "DRAFT_ISSUE"),
                                            item(PLANTED[9], 1),
                                            item("Done", 1, archived=True),
                                        ],
                                    },
                                }
                            ],
                        }
                    },
                }
            }
        if "isSecurityPolicyEnabled" in query:
            return {"data": {**limit, "repository": {"isSecurityPolicyEnabled": True}}}
        raise AssertionError(f"unexpected query {query[:80]}")  # fmt: skip

    def _rest(self, url):
        path = url.removeprefix(BASE)
        if path == "":
            return {"default_branch": "main", "private": False, "fork": False, "archived": False,
                    "size": 900, "description": PLANTED[2], "allow_merge_commit": False,
                    "allow_squash_merge": True, "allow_rebase_merge": False,
                    "delete_branch_on_merge": True, "has_discussions": False,
                    "security_and_analysis": {
                        "secret_scanning": {"status": "enabled"},
                        "secret_scanning_push_protection": {"status": "enabled"},
                        "dependabot_security_updates": {"status": "disabled"}}}  # fmt: skip
        if path == "/branches/main":
            return {"name": "main", "protected": True, "protection": {"enabled": True,
                    "required_status_checks": {"contexts": [PLANTED[5]], "checks": []}}}  # fmt: skip
        if path.startswith("/rules/branches/main"):
            return {"value": [
                {"type": "pull_request", "ruleset_id": 7, "parameters": {
                    "required_approving_review_count": 2, "require_code_owner_review": True,
                    "required_review_thread_resolution": False}},
                {"type": "non_fast_forward", "ruleset_id": 7}]}  # fmt: skip
        if path == "/branches/main/protection":
            return {"required_status_checks": {"contexts": [PLANTED[5]], "checks": []},
                    "enforce_admins": {"enabled": False}, "required_pull_request_reviews": {
                        "required_approving_review_count": 1},
                    "required_linear_history": {"enabled": True}}  # fmt: skip
        if path.startswith("/actions/workflows?"):
            return {"total_count": len(WORKFLOWS), "workflows": WORKFLOWS}
        if path.startswith("/actions/workflows/3/runs"):
            return {"total_count": 1, "workflow_runs": [_run(1, 3, "push", "main", "success", 500)]}
        if path.startswith("/actions/runs?status=waiting"):
            return {"total_count": 1, "workflow_runs": [_run(300, 2, "push", "main", None, 5)]}
        if path.startswith("/actions/runs?"):
            return {"total_count": len(RUNS), "workflow_runs": RUNS}
        if path.startswith("/actions/permissions/artifact-and-log-retention"):
            return {"days": 90, "maximum_allowed_days": 90}
        if path.startswith("/actions/artifacts"):
            return {"total_count": 2, "artifacts": [{"name": PLANTED[14]}, {"name": "dist"}]}
        if path.startswith("/environments"):
            return {"total_count": 2, "environments": [
                {"name": PLANTED[6], "protection_rules": [{"type": "required_reviewers",
                                                           "reviewers": [{"login": PLANTED[1]}]}]},
                {"name": "staging", "protection_rules": [{"type": "wait_timer", "wait_timer": 5}]}]}  # fmt: skip
        if path.startswith("/deployments"):
            return {
                "value": [{"environment": PLANTED[6], "created_at": _iso(d)} for d in (1, 1, 20)]
            }
        if path.startswith("/releases"):
            return {"value": [
                {"name": PLANTED[15], "draft": False, "prerelease": False, "published_at": _iso(10)},
                {"name": PLANTED[15], "draft": True, "prerelease": False, "published_at": None}]}  # fmt: skip
        if path.startswith("/dependabot/alerts"):
            return {"value": [_alert("critical", 40), _alert("high", 5), _alert("moderate", 2)]}
        if path.startswith("/code-scanning/alerts"):
            raise HostedHttpError("GitHub refused the request.", 404, "no_analysis")
        if path.startswith("/secret-scanning/alerts"):
            return {"value": [{"state": "open", "created_at": _iso(3), "secret": PLANTED[12],
                               "secret_type": "github_personal_access_token"}]}  # fmt: skip
        if path.startswith("/community/profile"):
            return {"health_percentage": 71, "files": {"readme": {"url": "x"}, "license": {"key": "mit"},
                    "contributing": None, "code_of_conduct": None, "issue_template": None,
                    "pull_request_template": {"url": "x"}}}  # fmt: skip
        if path.startswith("/codeowners/errors"):
            return {"errors": []}
        if path == "/automated-security-fixes":
            return {"enabled": False, "paused": False}
        if path.startswith("/pulls?state=open"):
            return {"value": [{"title": PLANTED[2], "user": {"login": PLANTED[0]},
                               "head": {"ref": PLANTED[3]}}]}  # fmt: skip
        if path == "/code-scanning/default-setup":
            return {"state": "not-configured", "languages": [], "query_suite": None,
                    "schedule": None}  # fmt: skip
        raise AssertionError(f"unexpected path {path}")


def _git(path, remote):
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "remote", "add", "origin", remote], check=True)


def _flow(query, variables, token):
    assert token == TOKEN
    return {"data": {"repository": {"pullRequests": {"nodes": []}, "issues": {"nodes": []}}}}


def _hosted(tmp_path, fake, *, groups=GROUPS, local=None):
    _git(tmp_path / "widget", f"git@github.com:{OWNER}/{NAME}.git")
    report = collect_hosted_activity(
        tmp_path, ["widget"], providers=["github"], token=TOKEN, transport=_flow,
        github_transport=fake, now=NOW, github_signals=groups,
    )  # fmt: skip
    for row in report["repositories"]:
        row["local"] = local or {"source_files": 5, "ci_configuration": True}
    return report


def _group(report, group):
    return report["github"]["repositories"][0]["groups"][group]


def _facts(report):
    return report["repositories"][0]["pipeline_evidence"]


# --- collectors ------------------------------------------------------------------------------


def test_every_group_reduces_to_aggregates(tmp_path):
    fake = FakeGitHub()
    report = _hosted(tmp_path, fake)
    section = report["github"]
    assert section["status"] == "completed"  # code scanning not set up is a state, not a gap
    gates = _group(report, "branch-policies")
    assert gates["classic_protection"] == "protected" and gates["ruleset_rules"] == 2
    assert gates["merge_gates"]["build"] and gates["merge_gates"]["reviewers"]
    assert (
        gates["merge_gates"]["minimum_approvers"] == 2
        and gates["merge_gates"]["admins_enforced"] is False
    )
    pipelines = _group(report, "pipelines")
    assert pipelines["liveness"] == {
        "definitions": 4, "enabled": 3, "disabled": 1, "ran_within_30_days": 2,
        "ran_within_90_days": 2, "ran_within_365_days": 2, "never_ran": 0, "silent_days": 90,
        "silent": 1,
    }  # fmt: skip
    assert pipelines["github_managed_workflows"] == 1 and len(fake.hits("/workflows/3/runs")) == 1
    health = pipelines["default_branch"]
    assert (health["runs"], health["failed"], health["recovery_days"]["median"]) == (12, 1, 1.0)
    assert pipelines["run_seconds"]["count"] == len(RUNS) - 1  # the moved run is dropped
    assert pipelines["pull_request_runs"] == 3 and pipelines["log_retention_days"] == 90
    checks = _group(report, "pr-checks")
    assert (checks["into_default"], checks["passed"], checks["failing"], checks["no_checks"],
            checks["not_completed_at_merge"], checks["fork_merged"]) == (12, 8, 1, 2, 1, 1)  # fmt: skip
    assert checks["with_passing_test_check"] == 8
    reviews = _group(report, "reviews")
    assert reviews["merged_with_changes_requested"] == 1 and reviews["open_concern"] == 2
    tests = _group(report, "tests")
    assert (
        tests["commits_with_test_check"],
        tests["test_checks"],
        tests["test_checks_failed"],
    ) == (2, 2, 1)
    assert tests["pass_share"] is None and tests["report_artifacts"] == 1
    approvals = _group(report, "approvals")
    assert approvals["environments_with_required_reviewers"] == 1 and approvals["pending"] == 1
    deploys = _group(report, "deploys")
    assert deploys["windows"]["last_30_days"] == {"runs": 3, "days": 2}
    assert deploys["releases"]["total"] == 1 and deploys["production_like_share"] == 1.0
    security = _group(report, "advanced-security")
    assert security["features"] == {
        "dependabot_alerts": "enabled", "code_scanning": "not_configured",
        "secret_scanning": "enabled", "push_protection": "enabled",
        "dependabot_security_updates": "not_enabled",
    }  # fmt: skip
    assert security["alerts"]["open_by_severity"] == {"critical": 1, "high": 1, "medium": 1}
    assert (
        security["alerts"]["open_secrets"] == 1
        and security["alerts"]["oldest_open_high_days"] == 40.0
    )
    projects = _group(report, "projects")
    assert (
        projects["issues_in_project_share"] == 0.5 and projects["milestones"]["open_overdue"] == 1
    )
    boards = projects["project_boards"]
    assert boards["by_status"] == {"done": 2, "in_progress": 1, "no_status": 1, "other": 1}
    assert boards["by_type"] == {"draft": 1, "issue": 4}
    assert boards["items_read"] == 5 and boards["items_archived"] == 1  # second page merged
    assert boards["stale_open_items"] == 1 and boards["no_status_share"] == 0.2
    assert boards["oldest_not_done_days"] == 430.0 and boards["linked_total"] == 2
    assert boards["done_last_90_days"] == 2 and boards["closed_but_not_done"] == 0
    assert projects["open_issues_in_project_share"] == 0.25
    governance = _group(report, "governance")
    assert governance["codeowners"] == "present" and governance["security_policy"] is True
    assert section["requests"]["total"] == len(fake.calls)
    assert section["requests"]["all_github"] == len(fake.calls) + 2  # plus the flow queries
    assert section["hosts"] == ["api.github.com"]
    facts = _facts(report)
    assert facts["pipelines"] == {"definitions": 4, "enabled": 3, "ran_recently": 2, "never_ran": 0}
    assert facts["advanced_security"]["state"] == "enabled" and facts["pr_checks"]["passed"] == 8


def test_planted_names_never_reach_the_report_or_the_brief(tmp_path):
    report = _hosted(tmp_path, FakeGitHub())
    brief = build_brief([], hosted=report)
    rendered = render_brief({"brief": brief, "hosted": report})
    # Application-code critical and high alerts keep their package and manifest path, and only
    # in their examples (issue #17); everything else planted stays out.
    kept = (PLANTED[10], PLANTED[13])
    alerts = _group(report, "advanced-security")["alerts"]
    assert {(e["package"], e["path"]) for e in alerts["examples"]} == {kept}
    without = copy.deepcopy(report)
    for entry in (_group(without, "advanced-security"), _facts(without)["advanced_security"]):
        entry["alerts"].pop("examples", None)
    for text in (json.dumps(without), json.dumps(brief), rendered):
        for secret in (*PLANTED, TOKEN, "ci/test", "staging", "release.yml"):
            if secret not in kept:
                assert secret.casefold() not in text.casefold(), secret
    assert not any(secret in json.dumps(without) for secret in kept)


def test_feature_states_are_distinct_from_zero_alerts(tmp_path):
    fake = FakeGitHub({
        "/dependabot/alerts": HostedHttpError("refused", 403, "disabled"),
        "/secret-scanning/alerts": HostedHttpError("refused", 404, None),
    })  # fmt: skip
    report = _hosted(tmp_path, fake)
    security = _group(report, "advanced-security")
    assert security["features"]["dependabot_alerts"] == "not_enabled"
    assert security["features"]["code_scanning"] == "not_configured"
    assert security["features"]["secret_scanning"] == "not_permitted"
    assert security["state"] == "unknown" and security["alerts"] is None
    assert security["status"] == "partial" and "Secret scanning alerts (Read)" in security["reason"]
    signals = {s.title: s.level for s in pipeline_signals(report)}
    assert not any("alerts" in title for title in signals)
    # Public repository: Dependabot alerts off and code scanning not set up are judged; the
    # unreadable secret scanning is not.
    assert signals["GitHub security features are off"] == 2


def test_classic_protection_needs_admin_and_degrades_to_rulesets(tmp_path):
    fake = FakeGitHub({"/branches/main/protection": HostedHttpError("refused", 403, None),
                       "/rules/branches/main": {"value": []}})  # fmt: skip
    report = _hosted(tmp_path, fake, groups=("branch-policies",))
    gates = _group(report, "branch-policies")
    assert gates["classic_protection"] == "not_permitted" and gates["status"] == "partial"
    assert "Administration (Read)" in gates["reason"]
    # The branch object still shows the required status check; reviews are unknown -> not required.
    assert gates["merge_gates"]["build"] and not gates["merge_gates"]["reviewers"]
    assert gates["merge_gates"]["admins_enforced"] is None
    assert gates["merge_gates"]["classic_not_permitted"] is True


def test_unprotected_branch_skips_the_admin_call(tmp_path):
    fake = FakeGitHub({"/rules/branches/main": {"value": []},
                       "/branches/main": {"name": "main", "protected": False}})  # fmt: skip
    report = _hosted(tmp_path, fake, groups=("branch-policies",))
    assert not fake.hits("/protection")
    assert _group(report, "branch-policies")["merge_gates"]["build"] is False
    signal = next(s for s in pipeline_signals(report) if s.area == "delivery")
    assert signal.level == 2 and "ruleset" in signal.how and "Build validation" not in signal.how


def test_missing_project_scope_is_partial_and_names_the_grant(tmp_path):
    error = {"data": {"repository": None}, "errors": [{"type": "INSUFFICIENT_SCOPES", "message":
             "The 'projectsV2' field requires one of the following scopes: ['read:project'], but your token has only been granted the: ['repo'] scopes."}]}  # fmt: skip
    report = _hosted(tmp_path, FakeGitHub({"projectsV2": error}), groups=("projects",))
    projects = _group(report, "projects")
    assert projects["status"] == "partial" and projects["project_boards"]["status"] == "unavailable"
    assert projects["issues_in_project_share"] == 0.5
    notes = unmeasured_notes(report)
    assert any("gh auth refresh -s read:project" in note for note in notes)


def test_denied_group_names_its_permission_and_others_continue(tmp_path):
    fake = FakeGitHub({"/actions/workflows": HostedHttpError("refused", 404, None)})
    report = _hosted(tmp_path, fake, groups=("pipelines", "governance"))
    pipelines = _group(report, "pipelines")
    assert pipelines["status"] == "unavailable" and pipelines["missing_scope"] == "Actions (Read)"
    assert _group(report, "governance")["status"] == "completed"
    assert _facts(report)["pipelines"] is None
    assert not [s for s in pipeline_signals(report) if "pipeline" in s.title.casefold()]
    assert any("Grant Actions (Read)" in note for note in unmeasured_notes(report))


def test_refused_repository_read_is_not_reported_as_a_missing_permission(tmp_path):
    fake = FakeGitHub()

    def refuse(method, url, body, token):
        if url == BASE:
            raise HostedHttpError("GitHub denied access; the token is invalid or expired.", 401)
        return fake(method, url, body, token)

    report = _hosted(tmp_path, refuse)
    entry = report["github"]["repositories"][0]
    assert entry["status"] == "unavailable"
    assert all("missing_scope" not in group for group in entry["groups"].values())
    assert _facts(report)["status"] == "unavailable"


def test_low_rate_limit_stops_with_partial_results(tmp_path):
    # The fourth request (classic protection) reports 50 left: it is used, then nothing more.
    # branch-policies needed no further request, so it is completed (issue #8: a group is
    # partial only when a stop actually cost it data; before, it was marked partial).
    fake = FakeGitHub(low_after=4)
    report = _hosted(tmp_path, fake)
    groups = report["github"]["repositories"][0]["groups"]
    assert groups["branch-policies"]["status"] == "completed"
    assert groups["branch-policies"]["classic_protection"] == "protected"
    assert all(groups[g]["status"] == "unavailable" for g in GROUPS[1:])
    assert "rate-limit reserve" in groups["pipelines"]["reason"]
    assert report["github"]["lowest_rate_limit_remaining"] == 50 and len(fake.calls) == 4
    assert report["github"]["request_budget"]["stopped_by"] == "reserve"
    everything = FakeGitHub(remaining=50)
    stopped = _hosted(tmp_path / "early", everything)
    assert all(
        g["status"] == "unavailable"
        for g in stopped["github"]["repositories"][0]["groups"].values()
    )


def test_rate_limited_request_stops_collection(tmp_path):
    fake = FakeGitHub({"/actions/workflows": HostedRateLimited("limit")})
    report = _hosted(tmp_path, fake, groups=("branch-policies", "pipelines", "governance"))
    assert _group(report, "branch-policies")["status"] == "completed"
    assert _group(report, "pipelines")["status"] == "unavailable"
    assert _group(report, "governance")["status"] == "unavailable"
    assert not fake.hits("/community")


def test_selected_groups_limit_the_requests(tmp_path):
    fake = FakeGitHub()
    report = _hosted(tmp_path, fake, groups=("governance",))
    assert set(report["github"]["repositories"][0]["groups"]) == {"governance"}
    assert not fake.hits("/actions/") and not fake.hits("/alerts")
    none = _hosted(tmp_path / "none", FakeGitHub(), groups=())
    assert none["github"]["status"] == "not_requested" and none["github"]["requests"]["total"] == 0
    assert _facts(none)["status"] == "not_requested"


def test_each_provider_runs_only_its_own_group_names():
    from codespyglass.insights.ado_pipelines import collect_azure_pipelines

    section, _ = collect_github_signals(
        {"x": (OWNER, NAME)}, TOKEN, FakeGitHub(), groups=("governance", "unknown"), now=NOW
    )
    assert section["groups_requested"] == ["governance"]
    azure, _ = collect_azure_pipelines([], "Basic x", FakeGitHub(), groups=("pr-checks",), now=NOW)
    assert azure["groups_requested"] == [] and azure["status"] == "not_requested"
    assert set(ALL_GROUPS) >= set(GROUPS) and "pr-checks" in ALL_GROUPS


@pytest.mark.parametrize(
    ("argv", "expected"),
    [([], ALL_GROUPS), (["--hosted-signals", "governance,pr-checks"], ("pr-checks", "governance")),
     (["--hosted-signals", "pipelines,tests"], ("pipelines", "tests"))],
)  # fmt: skip
def test_cli_hosted_signals_accept_github_groups(argv, expected):
    assert build_parser().parse_args(["scan", ".", *argv]).hosted_signals == expected


# --- pull-request checks join -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("contexts", "outcome"),
    [
        (None, "no_checks"),
        ([], "no_checks"),
        ([_check("SUCCESS", 1.5)], "passed"),
        ([_check("SUCCESS", 1.5), _check("FAILURE", 1.6)], "failing"),
        ([_check("SUCCESS", 0.5)], "not_completed_at_merge"),
        ([_check("SKIPPED", 1.5)], "no_checks"),
        ([{"__typename": "CheckRun", "status": "IN_PROGRESS", "conclusion": None}], "not_completed_at_merge"),
        ([{"__typename": "StatusContext", "context": "ci", "state": "PENDING", "createdAt": _iso(1.5)}], "not_completed_at_merge"),
        ([{"__typename": "StatusContext", "context": "ci", "state": "ERROR", "createdAt": _iso(1.5)}], "failing"),
        ([_check("TIMED_OUT", 1.5)], "failing"),
    ],
)  # fmt: skip
def test_pull_request_check_classification(contexts, outcome):
    assert classify_pull_checks(_pull(1, contexts)) == outcome


def test_squash_and_fork_pulls_are_judged_on_their_last_commit():
    # A squash or rebase merge creates a new commit on the default branch; the pull request's
    # own last commit (commits(last:1)) carries its checks and is what is judged.
    pulls = [_pull(1, [_check("SUCCESS", 1.5)], fork=True), _pull(2, None, fork=True),
             _pull(3, [_check("SUCCESS", 3.5)], base="release")]  # fmt: skip
    summary = summarize_pull_checks(pulls, "main")
    assert (summary["into_default"], summary["passed"], summary["fork_merged"]) == (2, 1, 2)
    assert summary["fork_without_passing_checks"] == 1 and summary["unchecked_share"] == 0.5


def test_rulesets_and_classic_protection_reduce_alike():
    rules = summarize_rules([
        {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "x"}]}},
        {"type": "pull_request", "parameters": {"required_approving_review_count": 0}},
        {"type": "required_signatures"},
    ])  # fmt: skip
    assert rules["build"] and not rules["reviewers"] and rules["signed_commits"]
    classic = summarize_protection({
        "required_status_checks": {"contexts": [], "checks": [{"context": "x"}]},
        "required_pull_request_reviews": {"required_approving_review_count": 1},
        "enforce_admins": {"enabled": True}, "allow_force_pushes": {"enabled": True},
    })  # fmt: skip
    assert classic["build"] and classic["reviewers"] and classic["admins_enforced"]
    assert classic["force_push_blocked"] is False


# --- brief: provider-neutral signals ----------------------------------------------------------------


def _github(
    passed=9,
    total=10,
    concern=0,
    features=None,
    alerts=None,
    failed_share=0.05,
    visibility="public",
):
    """A minimal hosted report with one GitHub repository, for threshold-boundary tests."""
    evidence = {
        "project": "repository 1", "status": "completed", "has_content": True,
        "merge_gates": {"build": True, "reviewers": True, "minimum_approvers": 1},
        "pipelines": {"definitions": 1, "enabled": 1, "ran_recently": 1, "never_ran": 0},
        "pr_checks": {"into_default": total, "passed": passed, "failing": total - passed,
                      "no_checks": 0, "not_completed_at_merge": 0,
                      "unchecked_share": round((total - passed) / total, 4), "window_days": 90},
        "reviews": {"merged": total, "open_concern": concern, "merged_with_changes_requested": concern},
        "advanced_security": {
            "state": "enabled" if alerts is not None else "not_enabled", "visibility": visibility,
            "features": features or {"dependabot_alerts": "enabled", "secret_scanning": "enabled",
                                     "code_scanning": "enabled"},
            "alerts": alerts,
        },
    }  # fmt: skip
    groups = {
        "pipelines": {"status": "completed", "source": "actions",
                      "window": {"from": "2026-01-01", "to": "2026-12-17", "long_window": True},
                      "liveness": {"enabled": 2, "silent": 0, "never_ran": 0, "disabled": 0, "silent_days": 90},
                      "default_branch": {"runs": 100, "pipelines": 1, "failed": round(failed_share * 100),
                                         "canceled": 0, "failed_share": failed_share,
                                         "recovery_days": {"median": 0.5}}},
    }  # fmt: skip
    return {
        "repositories": [{"path": "widget", "provider": "github", "status": "completed",
                          "local": {"source_files": 3}, "pipeline_evidence": evidence}],
        "github": {"repositories": [{"label": "repository 1", "groups": groups}]},
    }  # fmt: skip


def _azure(failed_share):
    """One Azure DevOps project in the same shape, built like the Azure DevOps test fixture."""
    rows = [
        {
            "path": f"ado-{i}",
            "provider": "azure-devops",
            "status": "completed",
            "local": {"source_files": 3},
            "pipeline_evidence": {
                "project": "project 1",
                "status": "completed",
                "has_content": True,
                "merge_gates": {"build": True, "reviewers": False, "minimum_approvers": None},
                "pipelines": {"definitions": 1, "enabled": 1, "ran_recently": 1, "never_ran": 0},
            },
        }
        for i in range(10)
    ]
    groups = {
        "pipelines": {
            "status": "completed",
            "source": "analytics",
            "window": {"from": "2026-01-01", "to": "2026-12-17", "long_window": True},
            "liveness": {
                "enabled": 4,
                "silent": 0,
                "never_ran": 0,
                "disabled": 0,
                "silent_days": 90,
            },
            "default_branch": {
                "runs": 100,
                "pipelines": 4,
                "failed": 30,
                "canceled": 0,
                "failed_share": failed_share,
                "recovery_days": {"median": 0.5},
            },
        }
    }
    return {"repositories": rows, "azure_devops": {"projects": [{"label": "project 1", "groups": groups}]}}  # fmt: skip


def _levels(hosted, thresholds=None):
    return {signal.title: signal.level for signal in pipeline_signals(hosted, thresholds)}


@pytest.mark.parametrize(
    ("passed", "title", "level"),
    [(90, "Merged pull requests passed their checks", 5),
     (89, "Pull requests merge without passing checks", 3),
     (70, "Pull requests merge without passing checks", 3),
     (69, "Pull requests merge without passing checks", 2)],
)  # fmt: skip
def test_pull_request_check_boundaries(passed, title, level):
    assert _levels(_github(passed=passed, total=100))[title] == level


def test_too_few_merged_pull_requests_are_not_graded():
    levels = _levels(_github(passed=0, total=9, concern=9))
    assert not any("pull requests" in title.casefold() for title in levels)


def test_pull_request_groups_measure_the_share_of_changes_that_use_pull_requests(tmp_path):
    from codespyglass.insights.github_signals import _PULLS_QUERY

    assert "mergeCommit{oid}" in _PULLS_QUERY and "totalCount nodes{commit" in _PULLS_QUERY
    report = _hosted(tmp_path, FakeGitHub())
    for group in ("pr-checks", "reviews"):  # the fixture checkout has no commits
        assert _group(report, group)["change_path"] == {
            "status": "unavailable", "window_days": 90,
            "reason": "the default branch is not in the scanned checkout",
        }  # fmt: skip
    assert _facts(report)["pr_checks"]["change_path"]["status"] == "unavailable"
    tile = next(t for t in pipeline_tiles(report) if t["id"] == "gh-pr-checks")
    assert "share of changes that use pull requests is unknown" in tile["detail"]
    facts = _facts(report)["pr_checks"]["change_path"]
    facts.update(status="measured", mainline_commits=400, through_pull_requests=12, share=0.03)
    _facts(report)["pr_checks"].update(into_default=12, passed=6, unchecked_share=0.5)
    signal = next(s for s in pipeline_signals(report) if "without passing checks" in s.title)
    assert "12 of 400 first-parent commits" in signal.detail and "minority" in signal.detail


def test_review_concern_boundary_and_override():
    title = "Pull requests merge with open review concerns"
    assert title not in _levels(_github(total=100, passed=100, concern=10))
    assert _levels(_github(total=100, passed=100, concern=11))[title] == 3
    looser = merge_overrides({"review_concerns.share_warn": 0.2})
    assert title not in _levels(_github(total=100, passed=100, concern=11), looser)


@pytest.mark.parametrize(
    ("features", "visibility", "title", "level"),
    [({"dependabot_alerts": "enabled", "secret_scanning": "enabled", "code_scanning": "enabled"},
      "public", "Free GitHub security features are on", 5),
     ({"dependabot_alerts": "enabled", "secret_scanning": "not_enabled", "code_scanning": "not_configured"},
      "public", "Some free GitHub security features are off", 3),
     ({"dependabot_alerts": "not_enabled", "secret_scanning": "not_enabled", "code_scanning": "not_configured"},
      "public", "GitHub security features are off", 2),
     # Private: secret and code scanning need paid products, so only Dependabot alerts count.
     ({"dependabot_alerts": "enabled", "secret_scanning": "not_enabled", "code_scanning": "not_enabled"},
      "private", "Free GitHub security features are on", 5)],
)  # fmt: skip
def test_security_feature_levels(features, visibility, title, level):
    assert _levels(_github(features=features, visibility=visibility))[title] == level


def test_not_permitted_features_are_never_judged():
    features = {"dependabot_alerts": "not_permitted", "secret_scanning": "unknown",
                "code_scanning": "not_permitted"}  # fmt: skip
    assert not any("security" in t.casefold() for t in _levels(_github(features=features)))


@pytest.mark.parametrize(
    ("severity", "secrets", "age", "level"),
    [({}, 0, None, 4), ({"high": 1}, 0, 30.0, 3), ({"high": 1}, 0, 30.1, 2),
     ({"critical": 1}, 0, 1.0, 2), ({"medium": 3}, 1, 2.0, 2)],
)  # fmt: skip
def test_alert_levels_with_age(severity, secrets, age, level):
    alerts = {"status": "completed", "open_by_severity": severity, "open_secrets": secrets,
              "oldest_open_high_days": age}  # fmt: skip
    signal = next(
        s for s in pipeline_signals(_github(alerts=alerts)) if "alerts" in s.title.casefold()
    )
    assert signal.level == level and "GitHub repositories" in signal.detail


def test_default_branch_health_uses_the_shared_thresholds_for_github():
    assert _levels(_github(failed_share=0.1))["The default branch stays green"] == 5
    levels = _levels(_github(failed_share=0.1001))
    assert levels["The default branch often fails its pipeline"] == 3
    signal = next(
        s for s in pipeline_signals(_github(failed_share=0.3)) if "often fails" in s.title
    )
    assert signal.level == 2 and "GitHub Actions" in signal.detail and "ruleset" in signal.how
    stricter = merge_overrides({"ci_runs.failed_share_warn": 0.01})
    assert (
        _levels(_github(failed_share=0.05), stricter)["The default branch often fails its pipeline"]
        == 3
    )


def test_both_providers_share_one_signal_and_the_worst_level_wins():
    ado = _azure(failed_share=0.3)
    github = _github(failed_share=0.05)
    combined = {
        "repositories": ado["repositories"] + github["repositories"],
        "azure_devops": ado["azure_devops"],
        "github": github["github"],
    }
    levels = _levels(combined)
    assert levels["The default branch often fails its pipeline"] == 2
    gate = next(s for s in pipeline_signals(combined) if s.title.startswith("Merge gates"))
    assert "Azure DevOps and GitHub" in gate.detail and "11 scanned" in gate.detail
    tiles = {tile["id"] for tile in pipeline_tiles(combined)}
    assert {"ado-ci-liveness", "gh-default-branch", "ado-default-branch"} <= tiles


def test_unavailable_github_groups_produce_no_grade_and_are_listed():
    hosted = _github()
    for group in hosted["github"]["repositories"][0]["groups"].values():
        group.update(status="unavailable", reason="Not collected.", missing_scope="Actions (Read)")
    evidence = hosted["repositories"][0]["pipeline_evidence"]
    for key in ("merge_gates", "pipelines", "pr_checks", "reviews", "advanced_security"):
        evidence[key] = None
    assert pipeline_signals(hosted) == [] and pipeline_tiles(hosted) == []
    brief = build_brief([], hosted=hosted)
    assert all(area["grade"] is None for area in brief["areas"])
    assert any(
        "(GitHub)" in note and "Grant Actions (Read)" in note for note in brief["unmeasured"]
    )


def test_static_ci_finding_carries_github_run_evidence():
    from codespyglass.insights.brief import Signal
    from codespyglass.renderers.priority_dashboard import priority_anchor

    static = Signal("delivery", 4, "Build and test automation", "1 CI file.",
                    anchor=priority_anchor("delivery.ci_evidence"))  # fmt: skip
    annotate_ci_evidence([static], _github(), None)
    assert "GitHub shows workflows that ran in the last 90 days for 1 of 1" in static.detail


def test_full_report_renders_github_tiles(tmp_path):
    report = _hosted(tmp_path, FakeGitHub())
    tiles = {tile["id"]: tile for tile in pipeline_tiles(report)}
    assert {"gh-merge-gates", "gh-ci-liveness", "gh-default-branch", "gh-pr-checks", "gh-tests",
            "gh-approvals", "gh-deploys", "gh-security", "gh-projects", "gh-governance"} <= set(tiles)  # fmt: skip
    assert "no pass rate" in tiles["gh-tests"]["detail"]
    titles = {s.title for s in pipeline_signals(report)}
    assert "Deployment approvals hold releases for days" in titles  # 5 days > 3
    assert "Pull requests merge without passing checks" in titles


def test_thresholds_are_validated():
    with pytest.raises(ThresholdsError, match="pr_checks.unchecked_share_warn"):
        merge_overrides(
            {"pr_checks.unchecked_share_warn": 0.5, "pr_checks.unchecked_share_high": 0.4}
        )
    with pytest.raises(ThresholdsError, match="unknown threshold"):
        merge_overrides({"ado_pipelines.failed_share_warn": 0.2})


# --- transport and issue extras ---------------------------------------------------------------------


class _Response:
    def __init__(self, body, headers=None, status=200):
        self.body, self.headers, self.status = body, headers or {}, status

    def read(self, _limit):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def _http_error(code, message, headers=None):
    body = json.dumps({"message": message, "documentation_url": "https://docs.github.com/x"})
    return urllib.error.HTTPError("u", code, "x", headers or {}, io.BytesIO(body.encode()))


def test_transport_classifies_messages_without_keeping_bodies(monkeypatch):
    import urllib.request

    def respond(error):
        def fake(request, timeout, **_kwargs):
            raise error

        return fake

    cases = [
        (403, "Dependabot alerts are disabled for this repository.", "disabled"),
        (404, "Secret scanning is disabled on this repository.", "disabled"),
        (404, "no analysis found", "no_analysis"),
        (404, "Branch not protected", "not_protected"),
        (403, "Resource not accessible by personal access token", "not_permitted"),
        (404, "Not Found", None),
    ]
    for code, message, key in cases:
        monkeypatch.setattr(urllib.request, "urlopen", respond(_http_error(code, message)))
        with pytest.raises(HostedHttpError) as caught:
            _github_request("GET", BASE, None, TOKEN)
        assert (caught.value.status, caught.value.type_key) == (code, key)
        assert message not in str(caught.value)
    monkeypatch.setattr(urllib.request, "urlopen", respond(
        _http_error(403, "API rate limit exceeded", {"X-RateLimit-Remaining": "0"})))  # fmt: skip
    with pytest.raises(HostedRateLimited):
        _github_request("GET", BASE, None, TOKEN)
    headers = {"Link": f'<{BASE}/releases?page=2>; rel="next", <https://evil.example/x>; rel="last"',
               "X-RateLimit-Remaining": "4321", "X-RateLimit-Limit": "5000"}  # fmt: skip
    monkeypatch.setattr(urllib.request, "urlopen",
                        lambda request, timeout, **_kwargs: _Response(b'[{"a": 1}]', headers))  # fmt: skip
    payload = _github_request("GET", BASE + "/releases", None, TOKEN)
    assert payload["value"] == [{"a": 1}] and payload[GITHUB_REMAINING] == 4321
    assert payload[GITHUB_LIMIT] == 5000  # the hourly limit sizes the rate-limit reserve
    assert payload[GITHUB_NEXT] == f"{BASE}/releases?page=2"
    monkeypatch.setattr(urllib.request, "urlopen",
                        lambda request, timeout, **_kwargs: _Response(b"", {}, 204))  # fmt: skip
    assert "value" not in _github_request("GET", BASE + "/vulnerability-alerts", None, TOKEN)


def test_issue_reopens_and_first_response_from_other_accounts_only():
    def issue(created, comments, reopened=0, author="a"):
        return {"createdAt": created, "closedAt": None, "state": "OPEN", "author": {"login": author},
                "reopened": {"totalCount": reopened},
                "comments": {"totalCount": len(comments), "nodes": comments}, "labels": {"nodes": []}}  # fmt: skip

    nodes = [
        issue("2026-12-01T00:00:00Z", [{"createdAt": "2026-12-01T01:00:00Z", "author": {"login": "a"}},
                                       {"createdAt": "2026-12-01T05:00:00Z", "author": {"login": "b"}}]),
        issue("2026-12-02T00:00:00Z", [], reopened=2),
    ]  # fmt: skip
    summary = summarize_issues(nodes, NOW)
    assert summary["reopened_share"] == 0.5
    assert (
        summary["first_response_hours"]["count"] == 1
        and summary["first_response_hours"]["median"] == 5.0
    )
    work_item = {
        "createdAt": "2026-12-01T00:00:00Z",
        "comments": {"totalCount": 0},
        "labels": {"nodes": []},
    }
    ado = summarize_issues([work_item], NOW)
    assert ado["reopened_share"] is None and ado["first_response_hours"] is None


def test_board_status_names_map_to_categories_without_keeping_names():
    from codespyglass.insights.github_signals import _status_kind

    names = {"To triage": "to_do", "Backlog": "to_do", "Ready": "to_do", "In progress": "in_progress",
             "In review": "in_progress", "Done": "done", "Shipped": "done", "Parked": "other",
             "Renewal": "other", " ": "no_status"}  # fmt: skip
    for name, kind in names.items():
        assert _status_kind({"name": name}) == kind, name
    assert _status_kind(None) == "no_status"


def test_board_summary_counts_closed_items_not_marked_done_and_caps_nothing_silently():
    from codespyglass.insights.github_signals import summarize_boards

    row = {"isArchived": False, "type": "PULL_REQUEST", "createdAt": _iso(10), "updatedAt": _iso(1),
           "fieldValueByName": {"name": "In progress"},
           "content": {"state": "MERGED", "closedAt": _iso(1)}}  # fmt: skip
    board = {"closed": False, "items": {"totalCount": 250, "nodes": [row]}}
    summary = summarize_boards([board], NOW, 90)
    assert summary["closed_but_not_done"] == 1 and summary["by_type"] == {"pull_request": 1}
    assert summary["items_total"] == 250 and summary["items_read"] == 1
    assert summarize_boards([{"items": None}], NOW, 90)["items_read"] == 0


# --- request budget (issue #8) ---------------------------------------------------------------
# An active repository was reported partial after 63 requests with 4,679 of the hourly limit
# left, because fixed page caps (4 pages of merged pull requests, 3 of commits, 10 of runs, 20
# quiet-workflow lookups) cut each list. Lists are now read to the end of their window within
# one request budget per run, a rate-limit reserve and a high safety bound.


def _runs_page(url, runs):
    """GitHub's filtered run list: `created=A..B` (dates, or UTC timestamps to the second, both
    ends inclusive) and `branch=` applied, newest first, with the true total_count but at most
    1,000 rows reachable by paging. Run times compare at GitHub's one-second resolution."""
    query = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()}
    low, _, high = query.get("created", "..").partition("..")
    width = 19 if "T" in low else 10  # YYYY-MM-DDTHH:MM:SS or YYYY-MM-DD
    matched = [
        run for run in runs
        if (not low or low[:width] <= run["created_at"][:width] <= high[:width])
        and ("branch" not in query or run["head_branch"] == query["branch"])
    ]  # fmt: skip
    reachable = matched[:1000]
    size, page = int(query.get("per_page", 30)), int(query.get("page", 1))
    payload = {"total_count": len(matched),
               "workflow_runs": reachable[(page - 1) * size:page * size]}  # fmt: skip
    if page * size < len(reachable):
        payload[GITHUB_NEXT] = url.split("&page=")[0] + f"&page={page + 1}"
    return payload


class BusyGitHub(FakeGitHub):
    """A busy repository: every list spans more pages than the old caps allowed."""

    def __init__(self, *, pull_pages=6, run_pages=12, commit_pages=5, quiet=25, limit=None,
                 low_value=50, runs=None, **kwargs):  # fmt: skip
        super().__init__(**kwargs)
        self.pull_pages, self.run_pages, self.commit_pages = pull_pages, run_pages, commit_pages
        self.quiet, self.limit, self.low_value = quiet, limit, low_value
        # Ten runs a day, newest first, unless a test gives its own.
        self.all_runs = sorted(
            runs if runs is not None else [
                _run(1000 + k, 1, "push", "main", "success", 1 + k / 10)
                for k in range(run_pages * 100)
            ],
            key=lambda run: run["created_at"], reverse=True,
        )  # fmt: skip

    @property
    def remaining(self):
        low = self.low_after is not None and len(self.calls) >= self.low_after
        return self.low_value if low else self._remaining

    def _meta(self):
        meta = {GITHUB_REMAINING: self.remaining}
        if self.limit is not None:
            meta[GITHUB_LIMIT] = self.limit
        return meta

    def _limit(self):
        block = {"cost": 1, "remaining": self.remaining}
        if self.limit is not None:
            block["limit"] = self.limit
        return block

    def __call__(self, method, url, body, token):
        assert token == TOKEN
        if url.endswith("/graphql"):
            query, variables = body["query"], body.get("variables") or {}
            if "pullRequests(" in query or "history(" in query:
                self.calls.append((method, url + " " + query[:60]))
                page = int((variables.get("cursor") or "c0")[1:])
                if "pullRequests(" in query:
                    return self._pull_page(page)
                return self._commit_page(page)
            return super().__call__(method, url, body, token)
        path = url.removeprefix(BASE)
        if path.startswith("/actions/workflows?"):
            self.calls.append((method, url))
            quiet = [{"id": 10 + i, "name": "q", "path": f".github/workflows/q{i}.yml",
                      "state": "active"} for i in range(self.quiet)]  # fmt: skip
            return {"workflows": [*WORKFLOWS, *quiet], **self._meta()}
        if path.startswith("/actions/workflows/") and "/runs" in path and "/3/" not in path:
            self.calls.append((method, url))
            return {"workflow_runs": [], **self._meta()}
        if path.startswith("/actions/runs?") and "status=waiting" not in path:
            self.calls.append((method, url))
            return {**_runs_page(url, self.all_runs), **self._meta()}
        return super().__call__(method, url, body, token)

    def _pull_page(self, page):
        nodes = [_pull(1 + (page * 50 + i) * 0.25, [_check("SUCCESS", 1.5 + (page * 50 + i) * 0.25)])
                 for i in range(50)]  # fmt: skip
        more = page + 1 < self.pull_pages
        return {"data": {"rateLimit": self._limit(), "repository": {"pullRequests": {
            "pageInfo": {"hasNextPage": more, "endCursor": f"c{page + 1}"}, "nodes": nodes}}}}  # fmt: skip

    def _commit_page(self, page):
        nodes = [{"committedDate": _iso(1 + (page * 100 + i) * 0.1), **COMMITS[0]}
                 for i in range(100)]  # fmt: skip
        more = page + 1 < self.commit_pages
        history = {"totalCount": 100 * self.commit_pages, "nodes": nodes,
                   "pageInfo": {"hasNextPage": more, "endCursor": f"c{page + 1}"}}  # fmt: skip
        return {"data": {"rateLimit": self._limit(),
                         "repository": {"ref": {"target": {"history": history}}}}}  # fmt: skip


DELIVERY = ("pipelines", "pr-checks", "reviews", "tests")


def _budgeted(tmp_path, fake, groups=DELIVERY, max_requests=2000):
    _git(tmp_path / "widget", f"git@github.com:{OWNER}/{NAME}.git")
    return collect_hosted_activity(
        tmp_path, ["widget"], providers=["github"], token=TOKEN, transport=_flow,
        github_transport=fake, now=NOW, github_signals=groups, max_requests=max_requests,
    )  # fmt: skip


def test_window_beyond_the_old_page_caps_is_read_completely(tmp_path):
    fake = BusyGitHub()
    report = _budgeted(tmp_path, fake)
    groups = report["github"]["repositories"][0]["groups"]
    assert {name: group["status"] for name, group in groups.items()} == dict.fromkeys(
        DELIVERY, "completed"
    )
    assert all(group["reason"] is None for group in groups.values())
    assert groups["pipelines"]["runs"] == 1200  # 12 pages; the old cap stopped at 1,000
    # Every quiet workflow's last run is looked up (25 added, plus two of the fixture's);
    # the old cap looked up 20.
    assert sum("/actions/workflows/" in u and "/runs" in u for _, u in fake.calls) == 27
    assert groups["pr-checks"]["into_default"] == 300  # 6 pages of 50; the old cap was 200
    assert groups["tests"]["default_branch_commits"] == 500  # 5 pages; the old cap was 300
    budget = report["github"]["request_budget"]
    assert budget["stopped_by"] is None and budget["max_requests"] == 2000
    assert budget["used"] == len(fake.calls) + 2  # the two flow queries draw from it too


def test_request_budget_stops_a_group_and_the_reason_says_so(tmp_path):
    # Flow (2) + repository (1) + three pages of merged pull requests = 6.
    fake = BusyGitHub()
    report = _budgeted(tmp_path, fake, groups=("pr-checks", "governance"), max_requests=6)
    groups = report["github"]["repositories"][0]["groups"]
    checks = groups["pr-checks"]
    assert checks["status"] == "partial" and checks["into_default"] == 150
    assert checks["reason"] == (
        "Merged pull requests created from 2026-11-08 to 2026-12-17 of the 90-day window were "
        "read; stopped by the request budget (6 requests, --hosted-max-requests)."
    )
    assert groups["governance"]["status"] == "unavailable"
    assert "request budget (6 requests" in groups["governance"]["reason"]
    budget = report["github"]["request_budget"]
    assert (budget["used"], budget["stopped_by"]) == (6, "budget") and len(fake.calls) == 4


def test_budget_reached_on_the_last_needed_request_is_not_partial(tmp_path):
    # Flow (2) + repository (1) + both pages of merged pull requests = exactly 5.
    report = _budgeted(tmp_path, BusyGitHub(pull_pages=2), groups=("pr-checks",), max_requests=5)
    checks = report["github"]["repositories"][0]["groups"]["pr-checks"]
    assert checks["status"] == "completed" and checks["reason"] is None
    assert report["github"]["request_budget"]["stopped_by"] == "budget"


def test_rate_limit_reserve_stops_collection_at_ten_percent(tmp_path):
    # 450 left of 5,000 is above the old floor of 100 but below the 10% reserve of 500.
    fake = BusyGitHub(limit=5000, low_after=3, low_value=450)
    report = _budgeted(tmp_path, fake, groups=("pr-checks",))
    checks = report["github"]["repositories"][0]["groups"]["pr-checks"]
    assert checks["status"] == "partial" and checks["into_default"] == 100
    assert "stopped by the rate-limit reserve (GitHub reported 450 left in the hour; CodeSpyglass " \
        "leaves 500 unused)." in checks["reason"]  # fmt: skip
    budget = report["github"]["request_budget"]
    assert budget["stopped_by"] == "reserve" and budget["rate_limit_reserve"] == 500
    assert budget["lowest_rate_limit_remaining"] == 450 and len(fake.calls) == 3


def test_safety_bound_stops_a_list_but_not_the_run(tmp_path, monkeypatch):
    from codespyglass.insights import github_signals

    monkeypatch.setattr(github_signals, "MAX_LISTING_PAGES", 3)
    fake = BusyGitHub(run_pages=5, quiet=0)
    report = _budgeted(tmp_path, fake, groups=("pipelines", "governance"))
    groups = report["github"]["repositories"][0]["groups"]
    pipelines = groups["pipelines"]
    # 300 of 500 runs (ten a day, newest first) were read; the oldest day read is partial, so
    # the span read in full starts the day after it and holds 296 runs.
    assert pipelines["status"] == "partial" and pipelines["runs"] == 296
    assert pipelines["window"]["from"] == "2026-11-17"
    assert pipelines["reason"] == (
        "Workflow runs created from 2026-11-17 to 2026-12-17 were read in full (31 of the "
        "365-day window; 296 runs of the 500 GitHub reported for the window); stopped by the "
        "safety bound of 300 rows per list (3 pages of 100; 300 rows read in 3 pages). Run "
        "statistics and default-branch health cover 2026-11-17 to 2026-12-17 only."
    )
    assert groups["governance"]["status"] == "completed"
    assert report["github"]["request_budget"]["stopped_by"] is None


def test_quiet_workflow_lookups_draw_from_the_budget(tmp_path):
    # Flow (2) + repository (1) + workflows (1) + 16 run requests (the window and its newer
    # half are each over 1,000 runs, one page apiece; then 9 + 4 + 1 pages) + 4 lookups = 24.
    fake = BusyGitHub(quiet=25)
    report = _budgeted(tmp_path, fake, groups=("pipelines",), max_requests=24)
    pipelines = report["github"]["repositories"][0]["groups"]["pipelines"]
    assert pipelines["status"] == "partial" and pipelines["runs"] == 1200
    assert pipelines["reason"] == (
        "Lookup incomplete: the last run was looked up for 4 of 27 workflows with no run among "
        "those read; stopped by the request budget (24 requests, --hosted-max-requests)."
    )
    assert pipelines["log_retention_days"] is None  # optional, not requested once stopped
    # The 23 workflows never looked up are unknown: not silent, not "never ran".
    live = pipelines["liveness"]
    assert live["unchecked"] == 23 and live["never_ran"] == 3
    assert _facts(report)["pipelines"]["never_ran"] == 3
    signal = next(s for s in pipeline_signals(report) if "no longer run" in s.title)
    assert (
        "The last run of 23 more workflow(s) could not be looked up before collection stopped, "
        "so they are not counted either way." in signal.detail
    )


def test_unchecked_workflows_never_read_as_every_pipeline_ran_recently():
    today = NOW.date()
    files = {1: True, 2: True, 3: True, 4: False}
    live = summarize_liveness(files, {1: today}, today, 90, unchecked=2)
    assert (live["silent"], live["never_ran"], live["unchecked"]) == (0, 0, 2)
    whole = summarize_liveness(files, {1: today}, today, 90)
    assert whole["never_ran"] == 2 and "unchecked" not in whole
    hosted = _github()
    repository = hosted["github"]["repositories"][0]
    repository.setdefault("groups", {})["pipelines"] = {"status": "partial", "liveness": live}
    assert not any("pipeline" in s.title for s in pipeline_signals(hosted))


def test_flow_requests_share_the_budget(tmp_path):
    report = _budgeted(tmp_path, BusyGitHub(), groups=("governance",), max_requests=1)
    repository = report["repositories"][0]
    assert repository["status"] == "unavailable" and "request budget" in repository["reason"]
    governance = report["github"]["repositories"][0]["groups"]["governance"]
    assert (
        governance["status"] == "unavailable"
        and "request budget (1 request" in (governance["reason"])
    )
    assert report["github"]["requests"]["all_github"] == 1


@pytest.mark.parametrize("value", ["0", "-5", "50001", "many", "1.5"])
def test_cli_request_budget_rejects_bad_values(value, capsys):
    with pytest.raises(SystemExit):
        build_parser().parse_args(["scan", ".", "--hosted-max-requests", value])
    assert "--hosted-max-requests" in capsys.readouterr().err


def test_cli_request_budget_default_and_value(tmp_path):
    parse = build_parser().parse_args
    assert parse(["scan", "."]).hosted_max_requests == 2000
    assert parse(["scan", ".", "--hosted-max-requests", "500"]).hosted_max_requests == 500
    with pytest.raises(ValueError, match="between 1 and 50,000"):
        collect_hosted_activity(tmp_path, [], max_requests=0)


def test_request_budget_reaches_the_hosted_collector(tmp_path, monkeypatch):
    from codespyglass.insights import enrich

    seen = {}

    class Captured(Exception):
        pass

    def capture(*args, **kwargs):
        seen.update(kwargs)
        raise Captured

    monkeypatch.setattr(enrich, "collect_hosted_activity", capture)
    options = enrich.InsightOptions(delivery=False, hosted=("github",), hosted_max_requests=77)
    with pytest.raises(Captured):
        enrich.build_insights(tmp_path, {}, [], options)
    assert seen["max_requests"] == 77


# --- alerts per source (issue #16) -----------------------------------------------------------


def _code_alert(severity, days_ago, tool="CodeQL", rule="js/polynomial-redos", path="src/app.js"):
    return {"number": 1, "state": "open", "created_at": _iso(days_ago),
            "rule": {"id": rule, "security_severity_level": severity, "tags": ["security"]},
            "tool": {"name": tool},
            "most_recent_instance": {"location": {"path": path, "start_line": 7}}}  # fmt: skip


def _per_source_report(tmp_path):
    code = [_code_alert("critical", 50), *[_code_alert("high", 10) for _ in range(4)],
            _code_alert("medium", 3), _code_alert("high", 2, tool="Semgrep", rule="py/x")]  # fmt: skip
    return _hosted(tmp_path, FakeGitHub({"/code-scanning/alerts": {"value": code}}))


def test_alerts_are_reported_per_source_and_code_scanning_per_tool(tmp_path):
    report = _per_source_report(tmp_path)
    alerts = _group(report, "advanced-security")["alerts"]
    keys = ("source", "tool", "label", "open", "open_by_severity", "oldest_open_high_days",
            "oldest_open_days")  # fmt: skip
    by_source = [{k: entry[k] for k in keys if k in entry} for entry in alerts["open_by_source"]]
    assert by_source == [
        {"source": "dependabot", "label": "Dependabot (dependencies)", "open": 3,
         "open_by_severity": {"critical": 1, "high": 1, "medium": 1},
         "oldest_open_high_days": 40.0},
        {"source": "code_scanning", "tool": "CodeQL", "label": "code scanning (CodeQL)",
         "open": 6, "open_by_severity": {"critical": 1, "high": 4, "medium": 1},
         "oldest_open_high_days": 50.0},
        {"source": "code_scanning", "tool": "Semgrep", "label": "code scanning (Semgrep)",
         "open": 1, "open_by_severity": {"high": 1}, "oldest_open_high_days": 2.0},
        {"source": "secret_scanning", "label": "secret scanning", "open": 1,
         "oldest_open_days": 3.0},
    ]  # fmt: skip
    # The combined figure stays, documented as the Dependabot plus code-scanning total.
    assert alerts["open_by_severity"] == {"critical": 2, "high": 6, "medium": 2}
    assert (
        "combined Dependabot and code-scanning total"
        in _group(report, "advanced-security")["basis"]
    )
    assert _facts(report)["advanced_security"]["alerts"]["open_by_source"][0]["open"] == 3


def test_tile_and_recommendation_name_each_source_never_a_merged_total(tmp_path):
    report = _per_source_report(tmp_path)
    tile = next(t for t in pipeline_tiles(report) if t["id"] == "gh-security")
    assert (
        "Open alerts by source: Dependabot (dependencies) 3 open, 3 in application runtime "
        "dependencies: 1 critical, 1 high, 1 medium; code scanning (CodeQL) 6 open, 6 in "
        "application code: 1 critical, 4 high, 1 medium; code scanning (Semgrep) 1 open, 1 in "
        "application code: 0 critical, 1 high; secret scanning 1 open." in tile["detail"]
    )
    assert "in all" not in tile["detail"]
    signal = next(s for s in pipeline_signals(report) if s.title.startswith("Open critical"))
    assert "code scanning (CodeQL) 6 open" in signal.detail and "in all" not in signal.detail
    # The high alerts come mostly from CodeQL: the advice says so, before Dependabot's.
    assert signal.action == (
        "Resolve open security alerts from code scanning (CodeQL), Dependabot (dependencies), "
        "code scanning (Semgrep) and secret scanning"
    )
    assert signal.how.startswith(
        "The critical, high and secret alerts come from: 5 in code scanning (CodeQL), 2 in "
        "Dependabot (dependencies), 1 in code scanning (Semgrep), 1 in secret scanning."
    )
    assert signal.how.index("fix the flagged code") < signal.how.index(
        "Dependabot security updates"
    )
    brief = build_brief([], hosted=report)
    action = next(a for a in brief["actions"] if a["title"] == signal.action)
    assert "code scanning (CodeQL)" in action["why"] and "code scanning (CodeQL)" in action["how"]


def test_only_dependabot_high_alerts_name_dependabot_alone(tmp_path):
    code = [_code_alert("medium", 3)]
    secrets = {"value": []}
    fake = FakeGitHub(
        {"/code-scanning/alerts": {"value": code}, "/secret-scanning/alerts": secrets}
    )
    signal = next(
        s for s in pipeline_signals(_hosted(tmp_path, fake)) if s.title.startswith("Open critical")
    )
    assert signal.action == "Resolve open Dependabot (dependencies) alerts"
    assert "fix the flagged code" not in signal.how and "merge the Dependabot" in signal.how


def _secret_alert(days_ago, secret_type, **fields):
    return {"state": "open", "created_at": _iso(days_ago), "secret": PLANTED[12],
            "secret_type": secret_type, **fields}  # fmt: skip


def _custom_alert(days_ago, name="PII (e-mail address)"):
    return _secret_alert(days_ago, "pii_email", secret_type_display_name=name,
                         provider="", provider_slug=None)  # fmt: skip


def _secrets_report(tmp_path, secrets):
    return _hosted(
        tmp_path,
        FakeGitHub({"/secret-scanning/alerts": {"value": secrets},
                    "/dependabot/alerts": {"value": []}}),
    )  # fmt: skip


def test_custom_pattern_secret_alerts_are_counted_apart_from_credentials(tmp_path):
    token = _secret_alert(3, "github_personal_access_token", provider="GitHub",
                          provider_slug="github")  # fmt: skip
    report = _secrets_report(tmp_path, [token, _custom_alert(90), _custom_alert(80)])
    alerts = _facts(report)["advanced_security"]["alerts"]
    assert alerts["open_secrets"] == 1 and alerts["oldest_graded_high_days"] == 3.0
    source = next(s for s in alerts["open_by_source"] if s["source"] == "secret_scanning")
    assert source["open"] == 1 and source["oldest_open_days"] == 3.0
    assert source["custom_pattern"] == {"open": 2, "by_type": {"PII (e-mail address)": 2}}
    signal = next(s for s in pipeline_signals(report) if s.title.startswith("Open critical"))
    assert (
        'secret scanning 1 open, plus 2 from custom patterns (for example "PII (e-mail '
        'address)"), which match text an organisation defined and are not credential alerts; '
        "not graded" in signal.detail
    )
    assert "revoke and rotate" in signal.how
    assert PLANTED[12] not in json.dumps(report)


def test_only_custom_pattern_alerts_are_not_graded_as_exposed_credentials(tmp_path):
    report = _secrets_report(tmp_path, [_custom_alert(90)])
    signals = pipeline_signals(report)
    assert not any(s.title.startswith("Open critical") for s in signals)
    signal = next(s for s in signals if s.title == "No open high-severity security alerts")
    assert "secret scanning 0 open, plus 1 from custom patterns" in signal.detail
    assert not any("revoke and rotate" in (s.how or "") for s in signals)


@pytest.mark.parametrize("fields", [{}, {"provider": "", "provider_slug": None}])
def test_generic_private_keys_and_missing_provider_stay_credentials(tmp_path, fields):
    report = _secrets_report(tmp_path, [_secret_alert(3, "rsa_private_key", **fields)])
    alerts = _facts(report)["advanced_security"]["alerts"]
    assert alerts["open_secrets"] == 1
    assert all("custom_pattern" not in source for source in alerts["open_by_source"])


def test_custom_pattern_counts_merge_across_repositories():
    def entry(opened, names):
        return [{"source": "secret_scanning", "label": "secret scanning", "open": opened,
                 "custom_pattern": {"open": sum(names.values()), "by_type": names}}]  # fmt: skip

    merged = merge_sources([entry(1, {"A": 1}), entry(0, {"B": 3, "A": 1})])
    assert merged[0]["open"] == 1
    assert merged[0]["custom_pattern"] == {"open": 5, "by_type": {"B": 3, "A": 2}}
    assert list(merged[0]["custom_pattern"]["by_type"]) == ["B", "A"]


def test_older_alert_facts_without_sources_keep_a_labelled_combined_total():
    alerts = {"status": "completed", "open_by_severity": {"high": 2, "low": 1}, "open_secrets": 0,
              "oldest_open_high_days": 3.0}  # fmt: skip
    hosted = _github(alerts=alerts)
    signal = next(s for s in pipeline_signals(hosted) if s.title.startswith("Open critical"))
    assert "Dependabot and code-scanning alerts combined" in signal.detail
    assert signal.action == "Resolve open security alerts"


# --- triage by location (issue #17) ----------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "location"),
    [("src/app/server.js", "application"), ("tests/helpers/fixture.js", "test"),
     ("web/src/thing.test.ts", "test"), ("scripts/release.sh", "script_tooling"),
     ("tools/gen.py", "script_tooling"), (".github/workflows/ci.yml", "script_tooling"),
     ("webpack.config.js", "script_tooling"), ("dist/bundle.min.js", "generated"),
     ("node_modules/lodash/index.js", "vendored"), ("third_party/upstream/package.json", "vendored"),
     ("", "unknown"), (None, "unknown")],
)  # fmt: skip
def test_alert_locations_reuse_the_scan_path_rules(path, location):
    from codespyglass.insights.security_alerts import classify_location

    assert classify_location(path) == location


def _dep_alert(severity, days_ago, manifest, scope="runtime", number=1, package="left-pad"):
    return {"number": number, "state": "open", "created_at": _iso(days_ago),
            "html_url": f"https://github.com/{OWNER}/{NAME}/security/dependabot/{number}",
            "security_advisory": {"severity": severity, "summary": PLANTED[11]},
            "dependency": {"package": {"name": package, "ecosystem": "npm"},
                           "manifest_path": manifest, "scope": scope}}  # fmt: skip


def _triage_alert(severity, days_ago, path, rule, number):
    row = _code_alert(severity, days_ago, rule=rule, path=path)
    row["number"] = number
    row["html_url"] = f"https://github.com/{OWNER}/{NAME}/security/code-scanning/{number}"
    row["most_recent_instance"]["message"] = {"text": PLANTED[11]}
    return row


TRIAGE_CODE = [
    _triage_alert("critical", 60, "src/api/handler.js", "js/sql-injection", 11),
    _triage_alert("high", 20, "src/api/parse.js", "js/polynomial-redos", 12),
    _triage_alert("high", 30, "tests/helpers/fake.js", "js/polynomial-redos", 13),
    _triage_alert("high", 30, "scripts/build.js", "js/file-system-race", 14),
    _triage_alert("critical", 5, "node_modules/x/index.js", "js/polynomial-redos", 15),
    _triage_alert("medium", 2, "src/web/view.js", "js/incomplete-sanitization", 16),
]
TRIAGE_DEPENDABOT = [
    _dep_alert("high", 10, "package-lock.json", number=1),
    _dep_alert("critical", 9, "package-lock.json", scope="development", number=2),
    _dep_alert("critical", 8, "third_party/upstream/package-lock.json", number=3),
    _dep_alert("medium", 7, "package-lock.json", scope=None, number=4),
]
CLOSED = [
    *[{"state": "dismissed", "dismissed_reason": "false positive",
       "rule": {"id": "js/polynomial-redos"}} for _ in range(3)],
    {"state": "fixed", "dismissed_reason": None, "rule": {"id": "js/polynomial-redos"}},
    {"state": "fixed", "dismissed_reason": None, "rule": {"id": "js/sql-injection"}},
    {"state": "dismissed", "dismissed_reason": "won't fix", "rule": {"id": "js/sql-injection"}},
    {"state": "fixed", "dismissed_reason": None, "rule": {"id": "js/sql-injection"}},
]  # fmt: skip


def _triage_report(tmp_path, **kwargs):
    fake = FakeGitHub({"code-scanning/alerts?state=closed": {"value": CLOSED},
                       "/code-scanning/alerts": {"value": TRIAGE_CODE},
                       "/dependabot/alerts": {"value": TRIAGE_DEPENDABOT}})  # fmt: skip
    return _hosted(tmp_path, fake, **kwargs), fake


def test_only_application_and_runtime_alerts_are_graded(tmp_path):
    report, fake = _triage_report(tmp_path)
    alerts = _group(report, "advanced-security")["alerts"]
    # Graded: two code-scanning alerts in src/ (critical, high; the medium too) and the
    # runtime and unknown-scope Dependabot alerts in the application lockfile.
    assert alerts["graded_by_severity"] == {"critical": 1, "high": 2, "medium": 2}
    assert alerts["oldest_graded_high_days"] == 60.0
    assert alerts["not_graded"] == {
        "open": 5, "critical_high": 5,
        "by_reason": {"test": 1, "script_tooling": 1, "vendored": 2, "development_dependency": 1},
    }  # fmt: skip
    code = next(e for e in alerts["open_by_source"] if e["source"] == "code_scanning")
    assert code["graded"]["open"] == 3 and code["not_graded"]["open"] == 3
    redos = next(rule for rule in code["by_rule"] if rule["rule"] == "js/polynomial-redos")
    assert (redos["open"], redos["critical_high"], redos["application"]) == (3, 3, 1)
    assert redos["low_confidence"] is True and redos["prior_dismissed_share"] == 0.75
    injection = next(rule for rule in code["by_rule"] if rule["rule"] == "js/sql-injection")
    assert injection["low_confidence"] is False and injection["prior_closed"] == 3
    assert alerts["prior_dismissals"] == {"status": "completed", "closed_read": 7}
    # One extra request for the triage history, inside the group's budget accounting.
    assert len(fake.hits("state=closed")) == 1
    # Issue #31 adds three: the default setup, the security-update state and one page of open
    # pull requests; the branch reads are shared with the branch-policies group.
    assert report["github"]["requests"]["advanced-security"] == 7
    dependabot = alerts["open_by_source"][0]
    assert dependabot["graded"]["open_by_severity"] == {"high": 1, "medium": 1}


def test_examples_list_application_critical_and_high_alerts_without_urls(tmp_path):
    report, _ = _triage_report(tmp_path)
    examples = _group(report, "advanced-security")["alerts"]["examples"]
    assert [(e["source"], e["path"], e.get("line"), e["severity"]) for e in examples] == [
        ("code_scanning", "src/api/handler.js", 7, "critical"),
        ("code_scanning", "src/api/parse.js", 7, "high"),
        ("dependabot", "package-lock.json", None, "high"),
    ]
    first = examples[0]
    assert (first["rule"], first["tool"], first["age_days"], first["number"]) == (
        "js/sql-injection",
        "CodeQL",
        60.0,
        11,
    )
    assert "unverified static-analysis candidate" in first["detail"]
    assert "repository 1" in first["detail"]
    text = json.dumps(report)
    assert "github.com/acme" not in text and PLANTED[11] not in text


def test_grade_and_headline_ignore_alerts_outside_application_code(tmp_path):
    report, _ = _triage_report(tmp_path)
    signal = next(s for s in pipeline_signals(report) if s.title.startswith("Open critical"))
    assert signal.level == 2  # the graded critical
    assert "code scanning (CodeQL) 6 open, 3 in application code: 1 critical, 1 high" in (
        signal.detail
    )
    assert (
        "5 more in tests, scripts, generated, vendored code and development dependencies (5 "
        in (signal.detail)
    )
    assert (
        "1 in tests, 1 in scripts and tooling, 2 in vendored or third-party code" in signal.detail
    )
    assert "unverified static-analysis candidates" in signal.detail
    assert "js/polynomial-redos 3 (1 in application code; usually dismissed here" in signal.detail
    # The advice counts graded alerts: 2 graded critical/high from CodeQL, 1 from Dependabot.
    assert "2 in code scanning (CodeQL), 1 in Dependabot (dependencies), 1 in secret" in signal.how
    assert [e["path"] for e in signal.examples] == [
        "src/api/handler.js",
        "src/api/parse.js",
        "package-lock.json",
    ]
    brief = build_brief([], hosted=report)
    action = next(a for a in brief["actions"] if a["title"] == signal.action)
    assert action["examples"][0]["rule"] == "js/sql-injection"
    tile = next(t for t in pipeline_tiles(report) if t["id"] == "gh-security")
    assert "5 more in tests, scripts" in tile["detail"]


def test_high_alerts_only_in_tests_and_vendored_code_do_not_lower_the_grade(tmp_path):
    code = [_triage_alert("critical", 90, "tests/x.test.js", "js/polynomial-redos", 1),
            _triage_alert("high", 90, "vendor/lib/a.js", "js/file-system-race", 2)]  # fmt: skip
    dependabot = [_dep_alert("critical", 90, "package-lock.json", scope="development")]
    fake = FakeGitHub({"code-scanning/alerts?state=closed": {"value": []},
                       "/code-scanning/alerts": {"value": code},
                       "/dependabot/alerts": {"value": dependabot},
                       "/secret-scanning/alerts": {"value": []}})  # fmt: skip
    report = _hosted(tmp_path, fake)
    signal = next(s for s in pipeline_signals(report) if "security alerts" in s.title)
    assert signal.title == "No open high-severity security alerts" and signal.level == 4
    assert "3 more in tests" in signal.detail and not signal.examples
    assert _group(report, "advanced-security")["alerts"]["prior_dismissals"] == {
        "status": "completed",
        "closed_read": 0,
    }


def test_triage_history_is_skipped_when_the_budget_runs_out(tmp_path):
    routes = {"code-scanning/alerts?state=closed": {"value": CLOSED},
              "/code-scanning/alerts": {"value": TRIAGE_CODE},
              "/dependabot/alerts": {"value": TRIAGE_DEPENDABOT}}  # fmt: skip
    groups = ("advanced-security",)
    full = _budgeted(tmp_path / "full", FakeGitHub(routes), groups=groups)
    used = full["github"]["request_budget"]["used"]
    fake = FakeGitHub(routes)
    # The last request of a full run is the triage history; a budget one short skips it.
    report = _budgeted(tmp_path / "short", fake, groups=groups, max_requests=used - 1)
    security = _group(report, "advanced-security")
    assert not fake.hits("state=closed")
    assert security["alerts"]["prior_dismissals"] == {"status": "not_read"}
    assert security["status"] == "partial"
    code = next(e for e in security["alerts"]["open_by_source"] if e["source"] == "code_scanning")
    assert all("low_confidence" not in rule for rule in code["by_rule"])


# --- security-feature wording (issue #20) ----------------------------------------------------


def _feature_detail(features, visibility):
    signal = next(
        s for s in pipeline_signals(_github(features=features, visibility=visibility))
        if "security features" in s.title
    )  # fmt: skip
    return signal


def test_private_repository_reports_adoption_apart_from_judging():
    features = {"dependabot_alerts": "enabled", "secret_scanning": "enabled",
                "code_scanning": "enabled"}  # fmt: skip
    signal = _feature_detail(features, "private")
    assert signal.title == "Free GitHub security features are on" and signal.level == 5
    assert (
        "where the setting is readable, Dependabot alerts are on in 1 of 1, secret scanning in "
        "1 of 1 and code scanning in 1 of 1." in signal.detail
    )
    assert (
        "Secret scanning is not graded here (private repositories need GitHub Secret "
        "Protection); code scanning is not graded here" in signal.detail
    )
    assert " of 0" not in signal.detail


def test_private_repository_with_paid_features_off_is_still_graded_on_dependabot_only():
    features = {"dependabot_alerts": "enabled", "secret_scanning": "not_enabled",
                "code_scanning": "not_enabled"}  # fmt: skip
    signal = _feature_detail(features, "private")
    assert signal.level == 5  # the grading rule is unchanged
    assert "secret scanning in 0 of 1 and code scanning in 0 of 1." in signal.detail
    assert " of 0" not in signal.detail


def test_unreadable_features_never_print_a_ratio_over_zero():
    features = {"dependabot_alerts": "enabled", "secret_scanning": "not_permitted",
                "code_scanning": "enabled"}  # fmt: skip
    signal = _feature_detail(features, "public")
    assert "secret scanning is not readable with this token" in signal.detail
    assert " of 0" not in signal.detail and "code scanning in 1 of 1." in signal.detail


def test_mixed_visibility_says_where_paid_features_are_graded():
    hosted = _github(features={"dependabot_alerts": "enabled", "secret_scanning": "enabled",
                               "code_scanning": "not_configured"})  # fmt: skip
    private = copy.deepcopy(hosted["repositories"][0])
    private["path"] = "other"
    private["pipeline_evidence"]["project"] = "repository 2"
    security = private["pipeline_evidence"]["advanced_security"]
    security["visibility"] = "private"
    security["features"] = {"dependabot_alerts": "enabled", "secret_scanning": "enabled",
                            "code_scanning": "enabled"}  # fmt: skip
    hosted["repositories"].append(private)
    signal = next(s for s in pipeline_signals(hosted) if "security features" in s.title)
    assert signal.level == 3  # public code scanning not set up: unchanged rule
    assert "secret scanning in 2 of 2 and code scanning in 1 of 2." in signal.detail
    assert "secret scanning is graded in the 1 public repositories only, on in 1" in (
        signal.detail.casefold()
    )


# --- the configuration behind open alerts (issue #31) ------------------------------------------

DEFAULT_SETUP = {"state": "configured", "languages": ["javascript-typescript", "python"],
                 "query_suite": "extended", "schedule": "weekly", "updated_at": _iso(30)}  # fmt: skip
CODE_SCANNING_RULE = {"type": "code_scanning", "ruleset_id": 9, "parameters": {
    "code_scanning_tools": [{"tool": "CodeQL", "security_alerts_threshold": "high_or_higher",
                             "alerts_threshold": "errors"}]}}  # fmt: skip


def _context_report(tmp_path, config=None, **routes):
    if config is not None:
        (tmp_path / "widget" / ".github").mkdir(parents=True)
        (tmp_path / "widget" / ".github" / "dependabot.yml").write_text(config)
    fake = FakeGitHub({"/code-scanning/default-setup": DEFAULT_SETUP,
                       "/code-scanning/alerts": {"value": TRIAGE_CODE},
                       "/dependabot/alerts": {"value": TRIAGE_DEPENDABOT}, **routes})  # fmt: skip
    report = _hosted(tmp_path, fake)
    return report, _group(report, "advanced-security")["alert_context"], fake


def _security_text(report):
    return next(s.detail for s in pipeline_signals(report) if s.area == "security"
                and "alerts" in s.title)  # fmt: skip


def test_code_scanning_that_runs_but_is_not_required_says_so(tmp_path):
    report, context, fake = _context_report(tmp_path)
    enforcement = context["code_scanning_enforcement"]
    assert enforcement["required"] is False
    assert enforcement["required_status_check"] == {
        "status": "completed",
        "required": False,
        "analysis_checks": 0,
        "required_checks": 1,
    }
    assert enforcement["ruleset"]["code_scanning_rule"] is False
    assert enforcement["admin_bypass"] == {
        "status": "completed",
        "admins_enforced": False,
        "admins_can_bypass": True,
    }
    assert enforcement["setup"] == {
        "status": "completed", "type": "default", "query_suite": "extended",
        "schedule": "weekly", "languages": ["javascript-typescript", "python"]}  # fmt: skip
    # The branch reads are shared with the branch-policies group, never repeated.
    assert len(fake.hits("/branches/main/protection")) == 1
    assert len(fake.hits("/rules/branches/main")) == 1
    text = _security_text(report)
    assert ("Code scanning runs on every push and pull request to the default branch, but no "
            "branch rule requires its results") in text  # fmt: skip
    assert "Code scanning runs on every push" in _facts_tile(report)


def _facts_tile(report):
    return next(t["detail"] for t in pipeline_tiles(report) if t["id"] == "gh-security")


def test_a_ruleset_code_scanning_rule_is_enforcement(tmp_path):
    rules = {"value": [CODE_SCANNING_RULE, {"type": "non_fast_forward", "ruleset_id": 7}]}
    report, context, _ = _context_report(tmp_path, **{"/rules/branches/main": rules})
    enforcement = context["code_scanning_enforcement"]
    assert enforcement["required"] is True
    assert enforcement["ruleset"]["tools"] == [
        {
            "tool": "CodeQL",
            "security_alerts_threshold": "high_or_higher",
            "alerts_threshold": "errors",
        }
    ]
    text = _security_text(report)
    assert "A branch rule requires code-scanning results before merging" in text
    assert "no branch rule requires" not in text


def test_a_required_analysis_check_is_enforcement_but_admins_may_bypass(tmp_path):
    branch = {"name": "main", "protected": True, "protection": {"enabled": True,
              "required_status_checks": {"contexts": ["Analyze (python)"]}}}  # fmt: skip
    protection = {"required_status_checks": {"contexts": [], "checks": [
        {"context": "CodeQL", "app_id": 1}]}, "enforce_admins": {"enabled": False}}  # fmt: skip
    report, context, _ = _context_report(
        tmp_path, **{"/branches/main/protection": protection, "/branches/main": branch}
    )
    assert context["code_scanning_enforcement"]["required_status_check"]["required"] is True
    assert "but administrators can bypass it" in _security_text(report)


def test_refused_enforcement_reads_are_unavailable_never_guessed(tmp_path):
    refused = HostedHttpError("refused", 403, None)
    report, context, _ = _context_report(
        tmp_path, **{"/branches/main/protection": refused, "/code-scanning/default-setup":
                     HostedHttpError("refused", 404, None), "/rules/branches/main": refused},
    )  # fmt: skip
    enforcement = context["code_scanning_enforcement"]
    assert enforcement["ruleset"]["status"] == "unavailable"
    assert "HTTP 403" in enforcement["ruleset"]["reason"]
    assert enforcement["admin_bypass"]["status"] == "unavailable"
    assert "Administration (Read)" in enforcement["admin_bypass"]["reason"]
    assert enforcement["setup"]["status"] == "unavailable"
    assert "HTTP 404" in enforcement["setup"]["reason"]
    # The branch object still names the required checks, but the rulesets are unknown.
    assert enforcement["required_status_check"]["status"] == "completed"
    assert enforcement["required"] is None
    assert "not readable with this token" in _security_text(report)


def test_security_updates_off_and_alerts_outside_the_update_configuration(tmp_path):
    config = "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n"
    _, context, _ = _context_report(tmp_path, config=config)
    automation = context["dependabot_automation"]
    assert automation["security_updates"] == {
        "status": "completed",
        "enabled": False,
        "paused": False,
        "source": "api",
    }
    assert automation["version_updates"]["configured"] is True
    assert automation["version_updates"]["directories"] == ["/"]
    assert automation["coverage"] == {
        "status": "completed", "open": 4, "covered": 3, "uncovered": 1,
        "uncovered_by_directory": {"/third_party/upstream": 1}, "uncovered_directories_total": 1,
    }  # fmt: skip


def test_no_update_configuration_leaves_most_alerts_uncovered(tmp_path):
    report, context, _ = _context_report(tmp_path)
    automation = context["dependabot_automation"]
    assert automation["version_updates"]["configured"] is False
    assert automation["coverage"]["uncovered"] == 4
    assert (
        "Dependabot security updates are disabled; no Dependabot version-update configuration "
        "is present; most open Dependabot alerts (4 of 4) are in manifests no update "
        "configuration covers"
    ) in _security_text(report)


def test_security_updates_fall_back_to_settings_and_open_pulls_are_matched(tmp_path):
    pulls = {"value": [
        {"title": "Bump left-pad from 1.0.0 to 1.3.0", "user": {"login": "dependabot[bot]"},
         "head": {"ref": "dependabot/npm_and_yarn/left-pad-1.3.0"}},
        {"title": PLANTED[2], "user": {"login": PLANTED[0]}, "head": {"ref": PLANTED[3]}}]}  # fmt: skip
    report, context, _ = _context_report(
        tmp_path, **{"/automated-security-fixes": HostedHttpError("refused", 403, None),
                     "/pulls?state=open": pulls},
    )  # fmt: skip
    automation = context["dependabot_automation"]
    assert automation["security_updates"]["source"] == "settings"
    assert automation["security_updates"]["enabled"] is False
    assert automation["open_pull_requests"]["open"] == 1
    assert automation["open_pull_requests"]["alerts_with_pull_request"] == 4
    assert "Bump left-pad" not in json.dumps(report)


def test_alert_age_per_source_and_severity(tmp_path):
    report, context, _ = _context_report(tmp_path)
    ages = {(row["source"], row["tool"]): row["by_severity"]
            for row in context["alert_age"]["by_source"]}  # fmt: skip
    assert ages[("code_scanning", "CodeQL")]["high"] == {
        "open": 3,
        "oldest_days": 30.0,
        "median_days": 30.0,
    }
    assert ages[("dependabot", None)]["critical"] == {
        "open": 2,
        "oldest_days": 9.0,
        "median_days": 8.5,
    }
    assert ages[("secret_scanning", None)]["secret"]["open"] == 1
    assert "code scanning (CodeQL) critical oldest 60 days, median 32.5" in _security_text(report)
    # The facts carry the same context for the brief.
    assert _facts(report)["advanced_security"]["alert_context"] == context


def test_alert_context_reads_stop_with_the_budget(tmp_path):
    routes = {"/code-scanning/default-setup": DEFAULT_SETUP,
              "/code-scanning/alerts": {"value": TRIAGE_CODE},
              "/dependabot/alerts": {"value": TRIAGE_DEPENDABOT}}  # fmt: skip
    groups = ("advanced-security",)
    full = _budgeted(tmp_path / "full", FakeGitHub(routes), groups=groups)
    used = full["github"]["request_budget"]["used"]
    report = _budgeted(tmp_path / "short", FakeGitHub(routes), groups=groups,
                       max_requests=used - 4)  # fmt: skip
    context = _group(report, "advanced-security")["alert_context"]
    reasons = json.dumps(context)
    assert "stopped by the request budget" in reasons
    assert context["dependabot_automation"]["open_pull_requests"]["status"] == "unavailable"


# --- GitHub timeouts: smaller pages instead of a lost group (#15) ------------------------------
# GitHub ends a query that runs past its time limit with HTTP 502/503/504 (or a GraphQL error
# body reporting a timeout). The page is asked for again at half the size, down to a floor, and
# pages already read are kept.

_GRAPHQL_TIMEOUT_BODY = {
    "data": None,
    "errors": [{"message": "Something went wrong while executing your query. This may be the "
                           "result of a timeout, or it could be a GitHub bug."}],
}  # fmt: skip


def _network_failures():
    import socket
    import ssl

    return {
        "eof": urllib.error.URLError(ssl.SSLEOFError(8, "EOF occurred in violation of protocol")),
        "reset": ConnectionResetError(54, "Connection reset by peer"),
        "handshake": urllib.error.URLError(ssl.SSLError(1, "handshake failure")),
        "slow": TimeoutError("The read operation timed out"),
        "dns": urllib.error.URLError(socket.gaierror(8, "nodename nor servname provided")),
        "refused": urllib.error.URLError(ConnectionRefusedError(61, "Connection refused")),
        "certificate": urllib.error.URLError(
            ssl.SSLCertVerificationError(1, "certificate verify failed")
        ),
    }


_NETWORK_FAILURES = _network_failures()


class TimingOutGitHub(BusyGitHub):
    """Merged pull requests whose pages time out above `max_size` from row `fail_from` on.

    Cursors are row offsets, so any page size reads the same rows in the same order.
    """

    def __init__(self, *, total=150, max_size=25, fail_from=0, failure=504, **kwargs):
        super().__init__(**kwargs)
        self.total, self.max_size, self.fail_from, self.failure = (
            total,
            max_size,
            fail_from,
            failure,
        )
        self.sizes = []

    @staticmethod
    def malformed():
        """What the real transport makes of a gateway's HTML page served with status 200."""
        import urllib.request
        from unittest import mock

        page = _Response(b"<html><body><h1>504 Gateway Time-out</h1></body></html>")
        with mock.patch.object(urllib.request, "urlopen", lambda request, timeout, **_kwargs: page):
            return _github_request("POST", "https://api.github.com/graphql", {}, TOKEN)

    @staticmethod
    def unanswered(error):
        """What the real transport makes of a request that got no HTTP response."""
        import urllib.request
        from unittest import mock

        def fail(request, timeout, **_kwargs):
            raise error

        with mock.patch.object(urllib.request, "urlopen", fail):
            return _github_request("POST", "https://api.github.com/graphql", {}, TOKEN)

    def __call__(self, method, url, body, token):
        query = (body or {}).get("query") or ""
        if not url.endswith("/graphql") or "pullRequests(" not in query:
            return super().__call__(method, url, body, token)
        self.calls.append((method, url + " pullRequests"))
        size = int(query.split("pullRequests(first:", 1)[1].split(",", 1)[0])
        self.sizes.append(size)
        offset = int((body["variables"].get("cursor") or "o0")[1:])
        if offset >= self.fail_from and size > self.max_size:
            if self.failure == "graphql":
                return {**copy.deepcopy(_GRAPHQL_TIMEOUT_BODY), GITHUB_REMAINING: 4000}
            if self.failure == "html":
                return self.malformed()
            if self.failure in _NETWORK_FAILURES:
                return self.unanswered(_NETWORK_FAILURES[self.failure])
            raise HostedHttpError(f"GitHub API request failed with HTTP {self.failure}.",
                                  self.failure)  # fmt: skip
        end = min(offset + size, self.total)
        nodes = [
            _pull(1 + i * 0.25, [_check("SUCCESS", 1.5 + i * 0.25)]) for i in range(offset, end)
        ]
        return {"data": {"rateLimit": self._limit(), "repository": {"pullRequests": {
            "pageInfo": {"hasNextPage": end < self.total, "endCursor": f"o{end}"},
            "nodes": nodes}}}}  # fmt: skip


def test_timeout_is_retried_at_half_the_page_size_and_the_size_is_kept(tmp_path):
    fake = TimingOutGitHub(total=150, max_size=25)
    report = _budgeted(tmp_path, fake, groups=("pr-checks", "reviews"))
    groups = report["github"]["repositories"][0]["groups"]
    checks = groups["pr-checks"]
    assert checks["status"] == "completed" and checks["reason"] is None
    assert checks["into_default"] == 150  # every row once: nothing lost, nothing doubled
    assert fake.sizes == [50, 25, 25, 25, 25, 25, 25]  # one retry, then 25 for the rest
    reduction = {"listing": "merged pull requests", "initial_page_size": 50,
                 "final_page_size": 25, "page_size_reductions": 1, "timeouts": 1,
                 "floor_reached": False, "last_cause": "HTTP 504"}  # fmt: skip
    assert checks["page_size_reductions"] == [reduction]
    assert groups["reviews"]["page_size_reductions"] == [reduction]  # same list, read once
    budget = report["github"]["request_budget"]
    assert budget["used"] == len(fake.calls) + 2 == 10  # the timed-out request counts
    assert report["github"]["requests"]["pr-checks"] == 7
    notes = unmeasured_notes(report)
    assert (
        "Checks on merged pull requests (GitHub) was read with smaller pages after GitHub "
        "timed out: merged pull requests 50 to 25 per page." in notes
    )


@pytest.mark.parametrize(
    ("failure", "cause"),
    [(504, "HTTP 504"), (502, "HTTP 502"), ("graphql", "a GraphQL timeout error")],
)
def test_timeouts_down_to_the_floor_keep_earlier_pages_and_make_the_group_partial(
    tmp_path, failure, cause
):
    fake = TimingOutGitHub(total=300, max_size=0, fail_from=100, failure=failure)
    report = _budgeted(tmp_path, fake, groups=("pr-checks", "governance"))
    groups = report["github"]["repositories"][0]["groups"]
    checks = groups["pr-checks"]
    assert checks["status"] == "partial" and checks["into_default"] == 100  # two pages kept
    assert fake.sizes == [50, 50, 50, 25, 12, 6, 5]
    assert checks["reason"] == (
        "Merged pull requests created from 2026-11-20 to 2026-12-17 of the 90-day window were "
        f"read; stopped by GitHub timing out ({cause}) even at 5 per page (reduced from 50; "
        "GitHub ends queries that run past its time limit)."
    )
    assert checks["page_size_reductions"] == [
        {"listing": "merged pull requests", "initial_page_size": 50, "final_page_size": 5,
         "page_size_reductions": 4, "timeouts": 5, "floor_reached": True,
         "last_cause": cause}
    ]  # fmt: skip
    assert groups["governance"]["status"] == "completed"  # the run carries on
    assert report["github"]["request_budget"]["stopped_by"] is None
    notes = unmeasured_notes(report)
    assert any(note.startswith("Checks on merged pull requests (GitHub) is partial: ") and
               "GitHub timing out" in note for note in notes)  # fmt: skip
    assert any("50 to 5 per page (still timing out at that size)" in note for note in notes)


def test_timeout_retries_draw_from_the_request_budget(tmp_path):
    # Flow (2) + repository (1) + one page (1) + two timed-out attempts at row 50 = 6.
    fake = TimingOutGitHub(total=300, max_size=0, fail_from=50)
    report = _budgeted(tmp_path, fake, groups=("pr-checks",), max_requests=6)
    checks = report["github"]["repositories"][0]["groups"]["pr-checks"]
    assert fake.sizes == [50, 50, 25]  # the budget ends the retries before the floor
    assert checks["status"] == "partial" and checks["into_default"] == 50
    assert checks["reason"].endswith(
        "stopped by the request budget (6 requests, --hosted-max-requests)."
    )
    assert checks["page_size_reductions"][0]["timeouts"] == 2
    budget = report["github"]["request_budget"]
    assert (budget["used"], budget["stopped_by"]) == (6, "budget")
    assert report["github"]["requests"]["pr-checks"] == 3


@pytest.mark.parametrize("status", [400, 422, 500])
def test_errors_other_than_timeouts_fail_once_without_retry(tmp_path, status):
    fake = TimingOutGitHub(total=150, max_size=0, failure=status)
    report = _budgeted(tmp_path, fake, groups=("pr-checks",))
    checks = report["github"]["repositories"][0]["groups"]["pr-checks"]
    assert fake.sizes == [50]
    assert checks["status"] == "unavailable"
    assert checks["reason"] == f"GitHub API request failed with HTTP {status}."
    assert "page_size_reductions" not in checks


def test_rest_list_timeout_resumes_from_the_same_row_at_half_the_page_size():
    from codespyglass.insights.github_signals import _resize, _Session

    rows = [{"id": i} for i in range(23)]
    sizes = []

    def transport(method, url, body, token):
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        size, page = int(query["per_page"]), int(query.get("page", "1"))
        sizes.append((size, page))
        if size > 5 and page > 1:
            raise HostedHttpError("GitHub API request failed with HTTP 503.", 503)
        chunk = rows[(page - 1) * size : page * size]
        payload = {"value": chunk, GITHUB_REMAINING: 4000}
        if page * size < len(rows):
            payload[GITHUB_NEXT] = f"{BASE}/deployments?per_page={size}&page={page + 1}"
        return payload

    session = _Session(TOKEN, transport)
    found, cut = session.pages("deploys", f"/repos/{OWNER}/{NAME}/deployments?per_page=12")
    assert cut is None and found == rows  # every row once, in order
    # 12 per page; page 2 (row 12) times out; 6 per page from row 12 is page 3 and times out;
    # 5 per page from row 12 starts at page 3 (row 10) and skips the two rows already read.
    assert sizes == [(12, 1), (12, 2), (6, 3), (5, 3), (5, 4), (5, 5)]
    assert session.reduced_pages() == [
        {"listing": "deployments", "initial_page_size": 12, "final_page_size": 5,
         "page_size_reductions": 2, "timeouts": 2, "floor_reached": False,
         "last_cause": "HTTP 503"}
    ]  # fmt: skip
    assert session.total == 6
    assert _resize(f"{BASE}/actions/runs?per_page=100&created=%3E%3D2026-01-01&page=3", 50) == (
        f"{BASE}/actions/runs?per_page=50&created=%3E%3D2026-01-01&page=5",
        0,
    )


def test_gateway_html_with_status_200_is_retried_at_half_the_page_size(tmp_path):
    fake = TimingOutGitHub(total=150, max_size=25, failure="html")
    report = _budgeted(tmp_path, fake, groups=("pr-checks",))
    checks = report["github"]["repositories"][0]["groups"]["pr-checks"]
    assert checks["status"] == "completed" and checks["into_default"] == 150
    assert fake.sizes == [50, 25, 25, 25, 25, 25, 25]
    assert checks["page_size_reductions"][0]["last_cause"] == "a malformed response"
    assert report["github"]["request_budget"]["used"] == len(fake.calls) + 2 == 10
    assert (
        "Checks on merged pull requests (GitHub) was read with smaller pages after GitHub "
        "returned malformed responses: merged pull requests 50 to 25 per page."
        in unmeasured_notes(report)
    )


def test_malformed_bodies_down_to_the_floor_keep_earlier_pages(tmp_path):
    fake = TimingOutGitHub(total=300, max_size=0, fail_from=100, failure="html")
    report = _budgeted(tmp_path, fake, groups=("pr-checks",))
    checks = report["github"]["repositories"][0]["groups"]["pr-checks"]
    assert checks["status"] == "partial" and checks["into_default"] == 100
    assert fake.sizes == [50, 50, 50, 25, 12, 6, 5]
    assert checks["reason"] == (
        "Merged pull requests created from 2026-11-20 to 2026-12-17 of the 90-day window were "
        "read; stopped by malformed responses: GitHub returned a malformed response (not valid "
        "JSON) even at 5 per page (reduced from 50; a gateway answers that way when a query "
        "runs past GitHub's time limit)."
    )
    assert checks["page_size_reductions"][0]["floor_reached"] is True


def test_malformed_rest_page_is_retried_from_the_same_row():
    from codespyglass.insights.github_signals import _Session

    rows = [{"id": i} for i in range(20)]
    sizes = []

    def transport(method, url, body, token):
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        size, page = int(query["per_page"]), int(query.get("page", "1"))
        sizes.append((size, page))
        if size > 5 and page > 1:
            raise HostedMalformedResponse("GitHub returned invalid JSON.")
        payload = {"value": rows[(page - 1) * size : page * size], GITHUB_REMAINING: 4000}
        if page * size < len(rows):
            payload[GITHUB_NEXT] = f"{BASE}/releases?per_page={size}&page={page + 1}"
        return payload

    session = _Session(TOKEN, transport)
    found, cut = session.pages("deploys", f"/repos/{OWNER}/{NAME}/releases?per_page=10")
    assert cut is None and found == rows
    assert sizes == [(10, 1), (10, 2), (5, 3), (5, 4)]


def test_safety_bound_counts_rows_so_a_reduced_page_size_still_reaches_the_end(
    tmp_path, monkeypatch
):
    from codespyglass.insights import github_signals

    # The bound is 3 pages of 50 = 150 rows. The first page times out and the list is read
    # at 25 per page: six pages, which a page-count bound would have stopped after three.
    monkeypatch.setattr(github_signals, "MAX_LISTING_PAGES", 3)
    fake = TimingOutGitHub(total=150, max_size=25)
    report = _budgeted(tmp_path, fake, groups=("pr-checks",))
    checks = report["github"]["repositories"][0]["groups"]["pr-checks"]
    assert fake.sizes == [50, 25, 25, 25, 25, 25, 25]
    assert checks["status"] == "completed" and checks["reason"] is None
    assert checks["into_default"] == 150


def test_safety_bound_reached_at_a_reduced_page_size_gives_rows_and_pages(tmp_path, monkeypatch):
    from codespyglass.insights import github_signals

    monkeypatch.setattr(github_signals, "MAX_LISTING_PAGES", 3)
    fake = TimingOutGitHub(total=300, max_size=25)
    report = _budgeted(tmp_path, fake, groups=("pr-checks",))
    checks = report["github"]["repositories"][0]["groups"]["pr-checks"]
    assert checks["status"] == "partial" and checks["into_default"] == 150
    assert checks["reason"].endswith(
        "stopped by the safety bound of 150 rows per list (3 pages of 50; 150 rows read in 6 "
        "pages)."
    )


# --- Connection failures: smaller pages, and the rows already read are kept (#32) -------------
# A heavy page can fail at the connection (a handshake failure, a reset or an early close, as an
# intermediary does when it ends a long request) instead of with an HTTP status.


@pytest.mark.parametrize("failure", ["eof", "reset", "handshake"])
def test_connection_failure_is_retried_at_a_smaller_page_size_and_completes(tmp_path, failure):
    fake = TimingOutGitHub(total=150, max_size=25, failure=failure)
    report = _budgeted(tmp_path, fake, groups=("pr-checks",))
    checks = report["github"]["repositories"][0]["groups"]["pr-checks"]
    assert checks["status"] == "completed" and checks["reason"] is None
    assert checks["into_default"] == 150  # every row once: nothing lost, nothing doubled
    assert fake.sizes == [50, 25, 25, 25, 25, 25, 25]
    assert checks["page_size_reductions"] == [
        {"listing": "merged pull requests", "initial_page_size": 50, "final_page_size": 25,
         "page_size_reductions": 1, "timeouts": 1, "floor_reached": False,
         "last_cause": "a connection failure"}
    ]  # fmt: skip
    assert report["github"]["request_budget"]["used"] == len(fake.calls) + 2 == 10
    assert (
        "Checks on merged pull requests (GitHub) was read with smaller pages after GitHub "
        "dropped the connection: merged pull requests 50 to 25 per page."
        in unmeasured_notes(report)
    )


def test_connection_failures_down_to_the_floor_keep_earlier_pages_and_make_the_group_partial(
    tmp_path,
):
    fake = TimingOutGitHub(total=300, max_size=0, fail_from=100, failure="eof")
    report = _budgeted(tmp_path, fake, groups=("pr-checks", "governance"))
    groups = report["github"]["repositories"][0]["groups"]
    checks = groups["pr-checks"]
    assert checks["status"] == "partial" and checks["into_default"] == 100  # two pages kept
    assert fake.sizes == [50, 50, 50, 25, 12, 6, 5]
    assert checks["reason"] == (
        "Merged pull requests created from 2026-11-20 to 2026-12-17 of the 90-day window were "
        "read; stopped by connection failures: the connection to GitHub failed (a handshake "
        "failure, a reset or an early close) even at 5 per page (reduced from 50; an "
        "intermediary may end long requests that way)."
    )
    reduction = checks["page_size_reductions"][0]
    assert (reduction["floor_reached"], reduction["last_cause"]) == (True, "a connection failure")
    assert groups["governance"]["status"] == "completed"  # the run carries on
    assert any(
        "50 to 5 per page (the connection still failing at that size)" in note
        for note in unmeasured_notes(report)
    )


def test_request_timeout_without_a_response_is_retried_at_a_smaller_page_size(tmp_path):
    fake = TimingOutGitHub(total=300, max_size=0, fail_from=100, failure="slow")
    report = _budgeted(tmp_path, fake, groups=("pr-checks",))
    checks = report["github"]["repositories"][0]["groups"]["pr-checks"]
    assert checks["status"] == "partial" and checks["into_default"] == 100
    assert fake.sizes == [50, 50, 50, 25, 12, 6, 5]
    assert checks["page_size_reductions"][0]["last_cause"] == (
        "no response within the request timeout"
    )
    assert "GitHub timing out (no response within the request timeout)" in checks["reason"]


@pytest.mark.parametrize("failure", ["dns", "refused", "certificate"])
def test_network_failures_a_smaller_page_cannot_help_fail_once(tmp_path, failure):
    fake = TimingOutGitHub(total=150, max_size=0, failure=failure)
    report = _budgeted(tmp_path, fake, groups=("pr-checks",))
    checks = report["github"]["repositories"][0]["groups"]["pr-checks"]
    assert fake.sizes == [50]
    assert checks["status"] == "unavailable"
    # A refused certificate carries the trust-store explanation from network_tls (#4).
    assert checks["reason"] == (
        "GitHub API request failed or timed out."
        if failure != "certificate"
        else "GitHub API request failed: the server's TLS certificate could not be verified "
        "against this computer's trusted roots (a TLS-inspection proxy may need its root "
        "certificate installed in the system trust store)."
    )
    assert "page_size_reductions" not in checks


def test_rest_list_connection_failure_resumes_from_the_same_row():
    from codespyglass.insights.github_signals import _Session

    rows = [{"id": i} for i in range(20)]
    sizes = []

    def transport(method, url, body, token):
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        size, page = int(query["per_page"]), int(query.get("page", "1"))
        sizes.append((size, page))
        if size > 5 and page > 1:
            raise HostedHttpError("GitHub API request failed or timed out.", network="connection")
        payload = {"value": rows[(page - 1) * size : page * size], GITHUB_REMAINING: 4000}
        if page * size < len(rows):
            payload[GITHUB_NEXT] = f"{BASE}/releases?per_page={size}&page={page + 1}"
        return payload

    session = _Session(TOKEN, transport)
    found, cut = session.pages("deploys", f"/repos/{OWNER}/{NAME}/releases?per_page=10")
    assert cut is None and found == rows
    assert sizes == [(10, 1), (10, 2), (5, 3), (5, 4)]
    assert session.reduced_pages()[0]["last_cause"] == "a connection failure"


def test_unclassified_network_errors_are_not_retried():
    from codespyglass.insights.github_signals import _timeout_cause

    assert _timeout_cause(HostedHttpError("Azure DevOps API request failed or timed out.")) is None
    assert _timeout_cause(HostedHttpError("x", network="connection")) == "a connection failure"


@pytest.mark.parametrize(
    ("failure", "kind"),
    [("eof", "connection"), ("reset", "connection"), ("handshake", "connection"),
     ("slow", "timeout"), ("dns", "name resolution"), ("refused", "refused"),
     ("certificate", "certificate")],
)  # fmt: skip
def test_network_failure_classification(failure, kind):
    from codespyglass.insights.hosted import network_failure

    assert network_failure(_NETWORK_FAILURES[failure]) == kind


# --- GitHub's 1,000-result limit on filtered workflow-run queries (#29) ----------------------


def _spread(count, first_days_ago, per_day, *, failed_every=10, pr_every=4):
    """`count` runs newest first, `per_day` a day from `first_days_ago` back; every
    `pr_every`-th is a pull-request run on a feature branch, every `failed_every`-th failed."""
    return [
        _run(5000 + k, 1, "pull_request" if k % pr_every == 0 else "push",
             PLANTED[3] if k % pr_every == 0 else "main",
             "failure" if k % failed_every == 0 else "success", first_days_ago + k / per_day)
        for k in range(count)
    ]  # fmt: skip


def _created_ranges(fake):
    ranges = []
    for url in fake.hits("/actions/runs?per_page"):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        ranges.append(query["created"][0])
    return ranges


def test_a_window_over_the_result_limit_is_read_in_date_slices(tmp_path):
    # 2,500 runs over about 250 days: GitHub would return only the newest 1,000 of them.
    fake = BusyGitHub(quiet=0, runs=_spread(2500, 1, 10))
    report = _budgeted(tmp_path, fake, groups=("pipelines",))
    pipelines = report["github"]["repositories"][0]["groups"]["pipelines"]
    assert pipelines["status"] == "completed" and pipelines["reason"] is None
    assert pipelines["runs"] == 2500
    assert pipelines["window"] == {
        "from": "2026-04-10", "to": "2026-12-17", "requested_days": 365, "covered_days": 365,
        "long_window": True, "complete": True, "runs_total": 2500, "runs_read": 2500,
        "truncated_days": [], "run_cap": 5000, "run_cap_reached": False,
        "incomplete_reason": None,
    }  # fmt: skip
    assert sum(pipelines["events"].values()) == 2500  # each run counted once
    ranges = list(dict.fromkeys(_created_ranges(fake)))
    # The whole window first, then halves, newest first; no slice is over the limit.
    assert ranges == ["2025-12-17..2026-12-17", "2026-06-18..2026-12-17",
                      "2026-09-18..2026-12-17", "2026-06-18..2026-09-17",
                      "2025-12-17..2026-06-17"]  # fmt: skip
    assert not fake.hits("&branch=")  # nothing was hidden, so no default-branch query


def _busy_minute(count, first=9000):
    """`count` pull-request runs between 11:59:11 and 11:59:59 UTC on 2026-12-15."""
    return [_run(first + i, 1, "pull_request", PLANTED[3], "success", 2 + (1 + i % 49) / 86400)
            for i in range(count)]  # fmt: skip


def test_a_minute_over_the_result_limit_is_reported_truncated(tmp_path):
    # 1,300 pull-request runs in one minute (11:59 UTC on 2026-12-15) hide 30 older
    # default-branch runs of the same minute from the all-runs query, even after the day was
    # split into hours and minutes; the default-branch query reads them. (#35: a busy day is
    # no longer truncated as a whole, so the busy period is one minute here.)
    busy_minute = _busy_minute(1300)
    main_runs = [_run(8000 + i, 1, "push", "main", "failure" if i < 3 else "success",
                      2 + (51 + i % 8) / 86400) for i in range(30)]  # fmt: skip
    others = [_run(7000 + i, 1, "push", "main", "success", 5 + i) for i in range(20)]
    fake = BusyGitHub(quiet=0, runs=[*busy_minute, *main_runs, *others])
    report = _budgeted(tmp_path, fake, groups=("pipelines",))
    pipelines = report["github"]["repositories"][0]["groups"]["pipelines"]
    window = pipelines["window"]
    assert window["truncated_days"] == [
        {"day": "2026-12-15", "from": "2026-12-15T11:59:00Z", "to": "2026-12-15T11:59:59Z",
         "runs_read": 1000, "runs_total": 1330}
    ]  # fmt: skip
    assert window["complete"] is False and window["covered_days"] == 365
    assert window["long_window"] is True and window["runs_total"] == 1350
    assert window["runs_read"] <= window["runs_total"]
    assert pipelines["status"] == "partial"
    assert pipelines["reason"] == (
        "GitHub returns at most 1,000 workflow runs for one filtered query, and 1 minute(s) "
        "still had more after busy days were split into hours and minutes, so only the newest "
        "1,000 of each were read: 2026-12-15 11:59 UTC (1,000 of 1,330)."
    )
    assert fake.hits("&branch=main&created=")
    assert pipelines["default_branch"]["runs"] == 50  # the 30 hidden runs are counted
    assert pipelines["default_branch"]["failed"] == 3


def test_budget_stop_keeps_the_newest_span_read_in_full(tmp_path):
    # Flow (2) + repository (1) + workflows (1) + two probes over the limit + 3 pages of the
    # newest slice = 9: 300 of its runs were read, ten a day.
    fake = BusyGitHub(quiet=0, runs=_spread(2490, 1, 10))  # off GitHub's 2,500 count ceiling (#180)
    report = _budgeted(tmp_path, fake, groups=("pipelines",), max_requests=9)
    pipelines = report["github"]["repositories"][0]["groups"]["pipelines"]
    assert pipelines["status"] == "partial"
    # The oldest day read (2026-11-16) is incomplete, so the span starts the day after it.
    assert pipelines["reason"].startswith(
        "Workflow runs created from 2026-11-17 to 2026-12-17 were read in full (31 of the "
        "365-day window; 296 runs of the 2,490 GitHub reported for the window); stopped by the "
        "request budget (9 requests, --hosted-max-requests). Run statistics and default-branch "
        "health cover 2026-11-17 to 2026-12-17 only."
    )
    window = pipelines["window"]
    assert window["from"] == "2026-11-17" and window["covered_days"] == 31
    assert window["long_window"] is False and window["complete"] is False
    assert (window["runs_total"], window["runs_read"], pipelines["runs"]) == (2490, 296, 296)
    # Every statistic is computed on the 296 runs of the span, not the 300 read.
    assert pipelines["events"] == {"pull_request": 74, "push": 222}
    assert pipelines["queue_seconds"]["count"] == 296
    assert pipelines["default_branch"]["runs"] == 222
    assert min(month["month"] for month in pipelines["default_branch"]["months"]) == "2026-11"


def test_brief_does_not_grade_a_year_from_a_one_day_span(tmp_path):
    # Two hundred runs a day from early today: after six probes over the limit the budget
    # (11 requests) stops after one page of the newest slice, so only today (40 runs, half of
    # them failed) was read in full.
    runs = _spread(2500, 0.3, 200, failed_every=2, pr_every=1000)
    fake = BusyGitHub(quiet=0, runs=runs)
    report = _budgeted(tmp_path, fake, groups=("pipelines",), max_requests=11)
    pipelines = report["github"]["repositories"][0]["groups"]["pipelines"]
    window = pipelines["window"]
    assert (window["from"], window["covered_days"], window["long_window"]) == (
        "2026-12-17",
        1,
        False,
    )
    assert pipelines["default_branch"]["runs"] >= 10
    assert pipelines["default_branch"]["failed_share"] > 0.25
    assert not [s for s in pipeline_signals(report) if "default branch" in s.title.casefold()]
    tile = next(t for t in pipeline_tiles(report) if t["id"] == "gh-default-branch")
    assert tile["value"] == "Not graded (short span)" and tile["tone"] == "neutral"
    assert (
        "read in full only from 2026-12-17 to 2026-12-17 (1 of the 365 requested days)"
        in (tile["detail"])
    )
    assert "A span shorter than 90 days is not graded" in tile["detail"]


def test_brief_names_the_covered_span_of_a_long_partial_window():
    hosted = _github(failed_share=0.3)
    result = hosted["github"]["repositories"][0]["groups"]["pipelines"]
    result["status"] = "partial"
    result["window"].update(
        {"from": "2026-08-10", "requested_days": 365, "covered_days": 130, "complete": False}
    )
    signal = next(s for s in pipeline_signals(hosted) if "often fails" in s.title)
    assert signal.detail.endswith(
        "Partial: these figures cover 2026-08-10 to 2026-12-17 (130 of the 365 requested days "
        "read in full)."
    )
    tile = next(t for t in pipeline_tiles(hosted) if t["id"] == "gh-default-branch")
    assert "Partial: these figures cover 2026-08-10 to 2026-12-17" in tile["detail"]


def test_total_count_above_the_rows_read_is_detected(tmp_path):
    fragment = "actions/runs?per_page=100&created="
    fake = FakeGitHub({fragment: {"total_count": 30, "workflow_runs": RUNS}})
    report = _hosted(tmp_path, fake, groups=("pipelines",))
    pipelines = report["github"]["repositories"][0]["groups"]["pipelines"]
    assert pipelines["status"] == "partial"
    assert pipelines["reason"] == (
        f"GitHub reported 30 workflow runs for the 365-day window but returned {len(RUNS)}."
    )
    assert pipelines["window"]["complete"] is False
    assert (pipelines["window"]["runs_total"], pipelines["window"]["runs_read"]) == (30, len(RUNS))


def test_waiting_runs_over_the_result_limit_are_counted_from_total_count(tmp_path):
    waiting = [_run(300 + i, 2, "push", "main", None, 5) for i in range(3)]
    fake = FakeGitHub({"status=waiting": {"total_count": 1500, "workflow_runs": waiting}})
    report = _hosted(tmp_path, fake, groups=("approvals",))
    approvals = report["github"]["repositories"][0]["groups"]["approvals"]
    assert approvals["status"] == "partial" and approvals["pending"] == 1500
    assert approvals["reason"] == (
        "3 of the 1,500 runs waiting now were read: GitHub returns at most 1,000 runs for a "
        "status-filtered query. The pending count is GitHub's total; the pending ages cover "
        "the newest runs read."
    )


# --- run cap, time budget and progress for long hosted reads (#34) ---------------------------


class _Clock:
    """A fake monotonic clock that moves only when the transport is called."""

    def __init__(self, step=0.0):
        self.now, self.step = 1000.0, step

    def __call__(self):
        return self.now


def _ticking(fake, clock):
    def transport(method, url, body, token):
        clock.now += clock.step
        return fake(method, url, body, token)

    return transport


def _limited(tmp_path, fake, *, groups=DELIVERY, clock=None, lines=None, **limits):
    _git(tmp_path / "widget", f"git@github.com:{OWNER}/{NAME}.git")
    clock = clock or _Clock()
    return collect_hosted_activity(
        tmp_path, ["widget"], providers=["github"], token=TOKEN, transport=_flow,
        github_transport=_ticking(fake, clock), now=NOW, github_signals=groups, clock=clock,
        progress=None if lines is None else lines.append, **limits,
    )  # fmt: skip


def test_run_cap_stops_at_the_newest_runs_and_reports_the_covered_span(tmp_path):
    # 12,000 runs, forty a day: far past the cap of 500, which the newest 13 days hold.
    fake = BusyGitHub(quiet=0, runs=_spread(12000, 1, 40))
    report = _limited(tmp_path, fake, groups=("pipelines",), max_runs=500)
    pipelines = report["github"]["repositories"][0]["groups"]["pipelines"]
    window = pipelines["window"]
    assert pipelines["status"] == "partial"
    assert window["run_cap"] == 500 and window["run_cap_reached"] is True
    assert window["complete"] is False and window["runs_total"] == 12000
    # The oldest day read is incomplete, so the span ends the day after it.
    assert window["runs_read"] == pipelines["runs"] == 461
    assert (window["from"], window["to"], window["covered_days"]) == (
        "2026-12-05", "2026-12-17", 13,
    )  # fmt: skip
    assert (
        pipelines["reason"]
        == window["incomplete_reason"]
        == (
            "Run statistics and default-branch health cover the newest 461 workflow runs over 13 "
            "days (2026-12-05 to 2026-12-17) of the 12,000 GitHub reported for the 365-day window; "
            "stopped by the run cap (500 runs, --hosted-max-runs)."
        )
    )
    # Four probes over the result limit, then five pages of the newest slice (500 runs):
    # paging stopped at the cap and no older slice was asked for.
    assert _created_ranges(fake) == [
        "2025-12-17..2026-12-17", "2026-06-18..2026-12-17", "2026-09-18..2026-12-17",
        "2026-11-03..2026-12-17", *["2026-11-26..2026-12-17"] * 5,
    ]  # fmt: skip
    assert sum(pipelines["events"].values()) == 461
    signal_text = _partial_span_text(report)
    assert "the newest 461 runs over 13 days (2026-12-05 to 2026-12-17; run cap 500" in (
        signal_text
    )
    assert report["github"]["request_budget"]["stopped_by"] is None


def _partial_span_text(report):
    from codespyglass.insights.brief_pipelines import _partial_span

    return _partial_span(report["github"]["repositories"][0]["groups"]["pipelines"])


def test_run_cap_below_the_total_is_not_reached_when_the_window_fits(tmp_path):
    fake = BusyGitHub(quiet=0, runs=_spread(2500, 1, 10))
    report = _limited(tmp_path, fake, groups=("pipelines",), max_runs=2500)
    window = report["github"]["repositories"][0]["groups"]["pipelines"]["window"]
    assert window["complete"] is True and window["run_cap_reached"] is False
    assert window["runs_read"] == 2500


def test_a_slow_group_stops_at_its_share_and_later_groups_still_run(tmp_path):
    # Every GitHub request takes 10 seconds and the workflow runs alone need over 160 seconds.
    report = _limited(
        tmp_path, BusyGitHub(quiet=0), groups=("pipelines", "deploys", "governance"),
        clock=_Clock(step=10.0), max_seconds=300,
    )  # fmt: skip
    groups = report["github"]["repositories"][0]["groups"]
    assert groups["pipelines"]["status"] == "partial"
    # The reason gives the time really used against the share, not only the whole budget.
    assert re.search(
        r"stopped by this group's share of the time budget \(used \d+ of its \d+ seconds; "
        r"\d+ of 300 seconds used overall, --hosted-max-seconds\)",
        groups["pipelines"]["reason"],
    )
    assert groups["deploys"]["status"] == groups["governance"]["status"] == "completed"
    # Collection as a whole was not stopped: the budget had time left.
    assert report["github"]["request_budget"]["stopped_by"] is None


def test_unused_time_passes_to_the_groups_after_it():
    clock = _Clock()
    session = _Session(TOKEN, lambda *_: {}, max_seconds=300, clock=clock)
    session.begin_group(3)
    assert session.limit_seconds == 100
    clock.now += 20
    session.end_group()
    session.begin_group(2)
    assert session.limit_seconds == 160  # 20 used, then half of the 280 left
    clock.now += 140
    assert session.time_up() and session.share_spent()
    session.end_group()
    assert not session.stopped
    session.begin_group(1)
    assert session.limit_seconds == 300
    clock.now += 140
    assert session.time_up() and not session.share_spent()
    session.end_group()
    assert session.stop == "time"  # a spent budget stays stopped


def test_shared_pull_request_list_names_the_group_whose_share_ran_out(tmp_path):
    report = _limited(
        tmp_path, BusyGitHub(quiet=0, pull_pages=6), groups=("pr-checks", "reviews"),
        clock=_Clock(step=10.0), max_seconds=60,
    )  # fmt: skip
    groups = report["github"]["repositories"][0]["groups"]
    for name in ("pr-checks", "reviews"):
        assert "the pr-checks group's share of the time budget" in groups[name]["reason"]


def test_time_budget_keeps_read_groups_and_skips_the_rest_with_reasons(tmp_path):
    # Every GitHub request takes 10 seconds, until one slow answer while the workflow runs are
    # read uses up the whole budget.
    clock = _Clock(step=2.0)
    lines = []

    class SlowRuns(BusyGitHub):
        def _meta(self):
            if len(self.calls) == 20:
                clock.now += 300
            return super()._meta()

    fake = SlowRuns(quiet=0)
    report = _limited(
        tmp_path, fake, groups=("branch-policies", "pipelines", "pr-checks", "governance"),
        clock=clock, lines=lines, max_seconds=200,
    )  # fmt: skip
    repository = report["github"]["repositories"][0]
    groups = repository["groups"]
    assert groups["branch-policies"]["status"] == "completed"
    pipelines = groups["pipelines"]
    assert pipelines["status"] == "partial"
    assert pipelines["reason"].startswith(
        "Workflow runs created from 2026-06-18 to 2026-12-17 were read in full (183 of the "
        "365-day window; 1,200 runs of the 1,200 GitHub reported for the window); stopped by "
        "the time budget (200 seconds, --hosted-max-seconds)."
    )
    assert pipelines["runs"] == 1200  # the group in progress keeps what it read
    skipped = (
        "Not collected: stopped by the time budget (200 seconds, --hosted-max-seconds) before "
        "this group was started."
    )
    for name in ("pr-checks", "governance"):
        assert groups[name]["status"] == "skipped" and groups[name]["reason"] == skipped
    assert repository["status"] == "partial"
    budget = report["github"]["request_budget"]
    assert budget["stopped_by"] == "time" and budget["max_seconds"] == 200
    # Progress: at most one line per 30 seconds, naming the group and the requests used.
    assert 1 <= len(lines) <= 200 // 30
    assert all("requests used" in line for line in lines)
    assert any("repository 1, pipelines;" in line for line in lines)
    notes = unmeasured_notes(report)
    assert any(
        note.startswith("Checks on merged pull requests (GitHub) was skipped:") for note in notes
    )


def test_time_budget_spent_before_a_repository_skips_all_its_groups(tmp_path):
    clock = _Clock()
    fake = BusyGitHub(quiet=0)

    def slow_flow(query, variables, token):
        clock.now += 500
        return _flow(query, variables, token)

    _git(tmp_path / "widget", f"git@github.com:{OWNER}/{NAME}.git")
    report = collect_hosted_activity(
        tmp_path, ["widget"], providers=["github"], token=TOKEN, transport=slow_flow,
        github_transport=fake, now=NOW, github_signals=("pipelines", "governance"),
        clock=clock, max_seconds=400,
    )  # fmt: skip
    repository = report["github"]["repositories"][0]
    assert repository["status"] == "skipped"
    assert {group["status"] for group in repository["groups"].values()} == {"skipped"}
    assert not fake.calls  # no delivery-evidence request was made
    assert report["repositories"][0]["status"] == "unavailable"  # flow stopped too
    assert "time budget (400 seconds" in report["repositories"][0]["reason"]


def test_defaults_leave_a_small_repository_report_unchanged(tmp_path):
    def stripped(report):
        report = copy.deepcopy(report)
        report.pop("elapsed_seconds", None)
        report["github"].pop("elapsed_seconds", None)
        return report

    baseline = _hosted(tmp_path / "a", FakeGitHub())
    lines = []
    frozen = _limited(tmp_path / "b", FakeGitHub(), groups=GROUPS, lines=lines)
    for row in frozen["repositories"]:
        row["local"] = baseline["repositories"][0]["local"]
    assert stripped(frozen) == stripped(baseline)
    assert not lines  # a fast read prints no progress
    budget = baseline["github"]["request_budget"]
    assert (budget["max_runs"], budget["max_seconds"], budget["stopped_by"]) == (5000, 900, None)
    statuses = {g["status"] for g in baseline["github"]["repositories"][0]["groups"].values()}
    assert "skipped" not in statuses
    window = _group(baseline, "pipelines")["window"]
    assert window["run_cap_reached"] is False and window["incomplete_reason"] is None


@pytest.mark.parametrize(
    ("flag", "value"),
    [("--hosted-max-runs", "0"), ("--hosted-max-runs", "x"), ("--hosted-max-seconds", "0"),
     ("--hosted-max-seconds", "86401")],
)  # fmt: skip
def test_cli_run_cap_and_time_budget_reject_bad_values(flag, value, capsys):
    with pytest.raises(SystemExit):
        build_parser().parse_args(["scan", ".", flag, value])
    assert flag in capsys.readouterr().err


def test_cli_run_cap_and_time_budget_defaults_reach_the_collector(tmp_path, monkeypatch):
    from codespyglass.insights import enrich

    parse = build_parser().parse_args
    args = parse(["scan", "."])
    assert (args.hosted_max_runs, args.hosted_max_seconds) == (5000, 900)
    args = parse(["scan", ".", "--hosted-max-runs", "800", "--hosted-max-seconds", "60"])
    assert (args.hosted_max_runs, args.hosted_max_seconds) == (800, 60)
    with pytest.raises(ValueError, match="run cap must be between 1"):
        collect_hosted_activity(tmp_path, [], max_runs=0)
    with pytest.raises(ValueError, match="time budget"):
        collect_hosted_activity(tmp_path, [], max_seconds=0)
    seen = {}

    class Captured(Exception):
        pass

    def capture(*args, **kwargs):
        seen.update(kwargs)
        raise Captured

    monkeypatch.setattr(enrich, "collect_hosted_activity", capture)
    options = enrich.InsightOptions(
        delivery=False, hosted=("github",), hosted_max_runs=800, hosted_max_seconds=60
    )
    with pytest.raises(Captured):
        enrich.build_insights(tmp_path, {}, [], options)
    assert (seen["max_runs"], seen["max_seconds"]) == (800, 60)
    assert callable(seen["progress"])


# --- window coverage (#105): an additive record next to GitHub's own window fields -----------


def _run_record(report):
    pipelines = report["github"]["repositories"][0]["groups"]["pipelines"]
    (record,) = pipelines["coverage"]
    assert record["noun"] == "workflow runs"
    assert record["window"] == {"from": "2025-12-17", "to": "2026-12-17", "days": 365}
    return pipelines, record


def test_run_coverage_of_a_whole_window_is_complete(tmp_path):
    report = _budgeted(tmp_path, BusyGitHub(quiet=0, runs=_spread(2500, 1, 10)),
                       groups=("pipelines",))  # fmt: skip
    pipelines, record = _run_record(report)
    assert (record["state"], record["matched"], record["read"], record["stop"]) == (
        "complete", 2500, 2500, None,
    )  # fmt: skip
    assert (record["covered_from"], record["covered_to"], record["covered_days"]) == (
        "2025-12-17", "2026-12-17", 365,
    )  # fmt: skip
    assert pipelines["window"]["complete"] is True  # GitHub's own field agrees


def test_run_coverage_of_a_budget_stop_names_the_span_and_the_budget(tmp_path):
    fake = BusyGitHub(quiet=0, runs=_spread(2490, 1, 10))  # off the 2,500 count ceiling (#180)
    pipelines, record = _run_record(
        _budgeted(tmp_path, fake, groups=("pipelines",), max_requests=9)
    )
    assert (record["state"], record["stop"], record["limit"]) == ("partial", "budget", 9)
    assert record["sentence"] == (
        "Read 296 of 2,490 workflow runs over 31 of 365 days (2026-11-17 to 2026-12-17); "
        "stopped by the request budget (9 requests, --hosted-max-requests)."
    )
    # GitHub's reason keeps its own wording.
    assert pipelines["reason"].startswith("Workflow runs created from 2026-11-17 to 2026-12-17")


def test_run_coverage_of_the_run_cap_and_of_a_truncated_day(tmp_path):
    fake = BusyGitHub(quiet=0, runs=_spread(12000, 1, 40))
    _, record = _run_record(_limited(tmp_path, fake, groups=("pipelines",), max_runs=500))
    assert (record["state"], record["stop"], record["limit"], record["read"]) == (
        "partial", "row_limit", 500, 461,
    )  # fmt: skip
    assert record["sentence"].endswith(
        "over 13 of 365 days (2026-12-05 to 2026-12-17); stopped by the result cap of 500 "
        "workflow runs."
    )
    report = _budgeted(tmp_path / "busy", BusyGitHub(quiet=0, runs=_busy_minute(1300)),
                       groups=("pipelines",))  # fmt: skip
    _, truncated = _run_record(report)
    # A minute above GitHub's per-query limit (#35: a busy day is split into hours and
    # minutes first): nothing stopped the read, but fewer were read.
    assert (truncated["state"], truncated["stop"]) == ("partial", None)
    assert truncated["read"] < truncated["matched"]
    assert truncated["sentence"].endswith("; the provider returned fewer than it reported.")


def test_run_coverage_of_a_time_stop(tmp_path):
    report = _limited(tmp_path, BusyGitHub(quiet=0), groups=("branch-policies", "pipelines"),
                      clock=_Clock(step=10.0), max_seconds=200)  # fmt: skip
    _, record = _run_record(report)
    assert (record["state"], record["stop"], record["limit"]) == ("partial", "time", 200)
    assert record["sentence"].endswith(
        "stopped by the time budget (200 seconds, --hosted-max-seconds)."
    )


# --- busy days split into hours and minutes; consistent window totals (#35) -----------------


def _at(identifier, stamp):
    """A push run on main created at the UTC time `stamp` (YYYY-MM-DDTHH:MM:SS)."""
    run = _run(identifier, 1, "push", "main", "success", 1)
    run["created_at"] = run["run_started_at"] = run["updated_at"] = stamp + "Z"
    return run


def _busy_day(count, first=20000):
    """`count` runs spread over 2026-12-15 (UTC) on whole seconds, newest at 23:59:59."""
    step = 85000 // count
    return [_run(first + k, 1, "push", "main", "success", 1.5 + (1 + k * step) / 86400)
            for k in range(count)]  # fmt: skip


def _busy_hour(count=1500):
    """`count` runs two seconds apart from 11:55 UTC on 2026-12-15 (1,350 of them from 12:00
    to 12:44:58, more than GitHub returns for one query)."""
    return [_run(30000 + k, 1, "push", "main", "success", 2 + (5 * 60 - 2 * k) / 86400)
            for k in range(count)]  # fmt: skip


def _read_window(fake, **limits):
    from codespyglass.insights.github_signals import _read_runs, _Repository, _Session
    from codespyglass.insights.thresholds import default_thresholds

    session = _Session(TOKEN, fake, **limits)
    state = _Repository(OWNER, NAME, "repository 1", session, NOW, default_thresholds())
    return _read_runs(state, "", NOW.date() - timedelta(days=365), NOW.date())


def _sub_day(fake):
    return [part for part in dict.fromkeys(_created_ranges(fake)) if "T" in part]


def _consistent(window):
    """The window block agrees with itself (#35)."""
    assert window["runs_total"] is None or window["runs_read"] <= window["runs_total"]
    if window["covered_days"] < window["requested_days"] and window["from"] is not None:
        start, end = (datetime.fromisoformat(window[key]) for key in ("from", "to"))
        assert window["covered_days"] == (end - start).days + 1


def test_a_busy_day_is_read_in_full_through_hourly_slices(tmp_path):
    fake = BusyGitHub(quiet=0, runs=_busy_day(2500))
    pipelines = _group(_budgeted(tmp_path, fake, groups=("pipelines",)), "pipelines")
    assert pipelines["status"] == "completed" and pipelines["reason"] is None
    assert pipelines["runs"] == sum(pipelines["events"].values()) == 2500
    assert pipelines["window"] == {
        "from": "2026-12-15", "to": "2026-12-17", "requested_days": 365, "covered_days": 365,
        "long_window": True, "complete": True, "runs_total": 2500, "runs_read": 2500,
        "truncated_days": [], "run_cap": 5000, "run_cap_reached": False,
        "incomplete_reason": None,
    }  # fmt: skip
    _consistent(pipelines["window"])
    # The day (2,500 runs) is halved by hours: 12-hour probes, then 6-hour slices of ~625.
    assert _sub_day(fake) == [
        "2026-12-15T12:00:00Z..2026-12-15T23:59:59Z", "2026-12-15T18:00:00Z..2026-12-15T23:59:59Z",
        "2026-12-15T12:00:00Z..2026-12-15T17:59:59Z", "2026-12-15T00:00:00Z..2026-12-15T11:59:59Z",
        "2026-12-15T06:00:00Z..2026-12-15T11:59:59Z", "2026-12-15T00:00:00Z..2026-12-15T05:59:59Z",
    ]  # fmt: skip
    # Seventeen whole-day requests (probes and quiet slices), two 12-hour probes, then the
    # 27 pages of the four 6-hour slices (7 + 7 + 7 + 6).
    assert len(fake.hits("/actions/runs?per_page")) == 17 + 2 + 27
    assert pipelines["coverage"][0]["matched"] == 2500
    assert pipelines["coverage"][0]["state"] == "complete"
    assert not fake.hits("&branch=")


def test_busy_day_requests_are_deterministic(tmp_path):
    first = BusyGitHub(quiet=0, runs=_busy_day(2500))
    second = BusyGitHub(quiet=0, runs=_busy_day(2500))
    _budgeted(tmp_path / "a", first, groups=("pipelines",))
    _budgeted(tmp_path / "b", second, groups=("pipelines",))
    assert first.calls == second.calls


def test_an_hour_over_the_result_limit_is_split_into_minutes(tmp_path):
    fake = BusyGitHub(quiet=0, runs=_busy_hour())
    pipelines = _group(_budgeted(tmp_path, fake, groups=("pipelines",)), "pipelines")
    window = pipelines["window"]
    assert pipelines["runs"] == window["runs_read"] == window["runs_total"] == 1500
    assert window["complete"] is True and window["truncated_days"] == []
    ranges = _sub_day(fake)
    assert ranges[-4:] == [
        "2026-12-15T12:00:00Z..2026-12-15T12:59:59Z",
        "2026-12-15T12:30:00Z..2026-12-15T12:59:59Z",
        "2026-12-15T12:00:00Z..2026-12-15T12:29:59Z",
        "2026-12-15T00:00:00Z..2026-12-15T11:59:59Z",
    ]
    # Slices of an hour or more are whole hours; only the busy hour is cut into minutes.
    for part in [*ranges[:-3], ranges[-1]]:
        low, high = part.split("..")
        assert low.endswith(":00:00Z") and high.endswith(":59:59Z")


def test_a_minute_over_the_result_limit_stops_splitting_at_the_floor(tmp_path):
    fake = BusyGitHub(quiet=0, runs=_busy_minute(1300))
    pipelines = _group(_budgeted(tmp_path, fake, groups=("pipelines",)), "pipelines")
    window = pipelines["window"]
    assert window["truncated_days"] == [
        {"day": "2026-12-15", "from": "2026-12-15T11:59:00Z", "to": "2026-12-15T11:59:59Z",
         "runs_read": 1000, "runs_total": 1300}
    ]  # fmt: skip
    assert (window["runs_read"], window["runs_total"], window["complete"]) == (1000, 1300, False)
    _consistent(window)
    ranges = _sub_day(fake)
    assert "2026-12-15T11:59:00Z..2026-12-15T11:59:59Z" in ranges
    # Never below a minute: every range starts on a whole minute and ends on its last second.
    assert all(low.endswith(":00Z") and high.endswith(":59Z")
               for low, high in (part.split("..") for part in ranges))  # fmt: skip
    assert pipelines["status"] == "partial"


def test_runs_on_slice_boundaries_are_read_exactly_once(tmp_path):
    from codespyglass.insights.github_signals import RESULT_CAP

    edges = [_at(40000 + i, stamp) for i, stamp in enumerate((
        "2026-12-14T23:59:59", "2026-12-15T00:00:00", "2026-12-15T05:59:59",
        "2026-12-15T06:00:00", "2026-12-15T11:59:59", "2026-12-15T12:00:00",
        "2026-12-15T17:59:59", "2026-12-15T18:00:00", "2026-12-15T23:59:59",
        "2026-12-16T00:00:00",
    ))]  # fmt: skip
    fake = BusyGitHub(quiet=0, runs=[*_busy_day(2500), *edges])
    pipelines = _group(_budgeted(tmp_path, fake, groups=("pipelines",)), "pipelines")
    assert pipelines["runs"] == pipelines["window"]["runs_total"] == 2510
    assert sum(pipelines["events"].values()) == 2510
    leaves = [url for url in dict.fromkeys(fake.hits("/actions/runs?per_page"))
              if "&page=" not in url
              and _runs_page(url, fake.all_runs)["total_count"] <= RESULT_CAP]  # fmt: skip
    for run in edges:  # each boundary second falls in exactly one slice read
        assert sum(_runs_page(url, [run])["total_count"] for url in leaves) == 1
    # The slices read cover every run once: no overlap and no gap.
    assert sum(_runs_page(url, fake.all_runs)["total_count"] for url in leaves) == 2510


def test_an_undercounted_total_is_not_trusted_and_never_below_the_runs_read(tmp_path):
    # GitHub's total_count below the runs it returns (#35): the count is not trusted, a
    # slice that returned 1,000 runs is split, and nothing is lost.
    class Undercounting(BusyGitHub):
        def __call__(self, method, url, body, token):
            payload = super().__call__(method, url, body, token)
            if "/actions/runs?per_page" in url:
                payload["total_count"] = min(payload["total_count"], 900)
            return payload

    fake = Undercounting(quiet=0, runs=_spread(2500, 1, 10))
    pipelines = _group(_budgeted(tmp_path, fake, groups=("pipelines",)), "pipelines")
    window = pipelines["window"]
    assert pipelines["runs"] == window["runs_read"] == 2500
    assert window["runs_total"] is None
    assert window["runs_total_reason"] == (
        "GitHub's total_count for a slice was below the runs it returned, so the window's "
        "total is not known."
    )
    assert pipelines["coverage"][0]["matched"] is None


def test_a_budget_stop_mid_hour_keeps_rows_and_lists_the_unread_slices(tmp_path):
    from codespyglass.insights.github_signals import RUN_SLICE_FLOOR

    # Ten whole-day requests and nine sub-day probes reach the 12:30-12:59 slice; the budget
    # stops it after its second page (200 runs).
    read = _read_window(BusyGitHub(quiet=0, runs=_busy_hour()), max_requests=21)
    assert read.cut == "the request budget (21 requests, --hosted-max-requests)"
    assert len(read.seen) >= 200  # every run read is kept for last-run dates
    first = read.unread[0]
    assert first.start.isoformat() == "2026-12-15T12:30:00+00:00"
    assert timedelta(0) < first.length < timedelta(minutes=30)
    assert first.length % RUN_SLICE_FLOOR == timedelta(0)  # the minutes after it stay read
    assert [part.start.isoformat() for part in read.unread[1:3]] == [
        "2026-12-15T12:00:00+00:00", "2026-12-15T00:00:00+00:00",
    ]  # fmt: skip
    # Statistics use whole days only: 2026-12-15 was not read in full.
    assert read.covered_from.isoformat() == "2026-12-16" and read.runs == []
    assert read.total == 1500  # the hour's own count stands for its unread part
    fake = BusyGitHub(quiet=0, runs=_busy_hour())
    pipelines = _group(_budgeted(tmp_path, fake, groups=("pipelines",), max_requests=25),
                       "pipelines")  # fmt: skip
    window = pipelines["window"]
    assert (window["from"], window["to"], window["covered_days"]) == (
        "2026-12-16", "2026-12-17", 2,
    )  # fmt: skip
    assert (window["runs_read"], window["runs_total"], window["complete"]) == (0, 1500, False)
    _consistent(window)
    record = pipelines["coverage"][0]
    assert (record["covered_from"], record["covered_days"], record["matched"]) == (
        "2026-12-16", 2, 1500,
    )  # fmt: skip


def test_a_quiet_window_is_one_date_range_request_as_before(tmp_path):
    fake = BusyGitHub(quiet=0, runs=_spread(300, 1, 10))
    pipelines = _group(_budgeted(tmp_path, fake, groups=("pipelines",)), "pipelines")
    assert _created_ranges(fake) == ["2025-12-17..2026-12-17"] * 3
    assert pipelines["window"] == {
        "from": "2026-11-16", "to": "2026-12-17", "requested_days": 365, "covered_days": 365,
        "long_window": True, "complete": True, "runs_total": 300, "runs_read": 300,
        "truncated_days": [], "run_cap": 5000, "run_cap_reached": False,
        "incomplete_reason": None,
    }  # fmt: skip


def _external_ci(no_checks=0, total=1021, tested=None):
    """kubernetes/kubernetes: Prow posts statuses, GitHub knows no workflow (#200)."""
    hosted = _github(passed=total - no_checks, total=total)
    evidence = hosted["repositories"][0]["pipeline_evidence"]
    evidence["pipelines"] = {"definitions": 0, "enabled": 0, "ran_recently": 0, "never_ran": 0}
    evidence["pr_checks"]["no_checks"] = no_checks
    evidence["pr_checks"]["failing"] = 0
    evidence["pr_checks"]["with_passing_test_check"] = (
        total - no_checks if tested is None else tested
    )
    return hosted


def test_a_cla_status_alone_is_not_ci():
    """Every merged pull request has a passing `license/cla` status, none a test check."""
    from codespyglass.insights.brief import Signal
    from codespyglass.insights.brief_pipelines import NO_CI_CONFIG
    from codespyglass.renderers.priority_dashboard import priority_anchor

    hosted = _external_ci(tested=0)
    assert "Pipelines do not run for every repository with code" in {
        s.title for s in pipeline_signals(hosted)
    }
    static = Signal("delivery", 2, "Build and test automation", NO_CI_CONFIG,
                    anchor=priority_anchor("delivery.ci_evidence"))  # fmt: skip
    annotate_ci_evidence([static], hosted, None)
    assert static.level == 2 and "outside GitHub Actions" not in static.detail


def test_one_external_and_one_silent_repository_do_not_lift_build_automation():
    from codespyglass.insights.brief import Signal
    from codespyglass.insights.brief_pipelines import NO_CI_CONFIG
    from codespyglass.renderers.priority_dashboard import priority_anchor

    hosted = _external_ci()
    quiet = copy.deepcopy(hosted["repositories"][0])
    quiet["path"] = "other"
    quiet["pipeline_evidence"]["pr_checks"]["with_passing_test_check"] = 0
    hosted["repositories"].append(quiet)
    static = Signal("delivery", 2, "Build and test automation", NO_CI_CONFIG,
                    anchor=priority_anchor("delivery.ci_evidence"))  # fmt: skip
    annotate_ci_evidence([static], hosted, None)
    assert static.level == 2
    gap = next(s for s in pipeline_signals(hosted) if s.title.startswith("Pipelines do not"))
    assert "0 of 2" in gap.detail and "1 have no workflow" in gap.detail
    assert "1 more have no workflow but run CI outside GitHub Actions" in gap.detail
    assert gap.basis == "heuristic"


def test_checks_on_merged_pull_requests_count_as_ci_run_outside_actions():
    signals = {s.title: s for s in pipeline_signals(_external_ci())}
    assert "Pipelines do not run for every repository with code" not in signals
    ran = signals["Pipelines run for every repository with code"]
    assert ran.level == 5
    assert "1 more have no workflow but run CI outside GitHub Actions" in ran.detail
    assert "1021 of 1021 pull requests merged into them in the last 90 days" in ran.detail
    assert ran.basis == "heuristic"


def test_no_ci_file_is_not_graded_d_when_external_ci_ran():
    from codespyglass.insights.brief import Signal
    from codespyglass.insights.brief_pipelines import NO_CI_CONFIG
    from codespyglass.renderers.priority_dashboard import priority_anchor

    static = Signal("delivery", 2, "Build and test automation",
                    NO_CI_CONFIG + " It may be managed outside this checkout.",
                    anchor=priority_anchor("delivery.ci_evidence"))  # fmt: skip
    annotate_ci_evidence([static], _external_ci(), None)
    assert static.level == 4
    assert "CI runs outside it" in static.detail
    assert "run CI outside GitHub Actions" in static.detail


def test_too_few_checked_pull_requests_are_not_external_ci():
    from codespyglass.insights.brief import Signal
    from codespyglass.insights.brief_pipelines import NO_CI_CONFIG
    from codespyglass.renderers.priority_dashboard import priority_anchor

    hosted = _external_ci(no_checks=500)  # half merged with no check at all
    signals = {s.title for s in pipeline_signals(hosted)}
    assert "Pipelines do not run for every repository with code" in signals
    static = Signal("delivery", 2, "Build and test automation", NO_CI_CONFIG,
                    anchor=priority_anchor("delivery.ci_evidence"))  # fmt: skip
    annotate_ci_evidence([static], hosted, None)
    assert static.level == 2
    few = _external_ci(total=5)  # below pr_checks.min_merged
    assert "Pipelines do not run for every repository with code" in {
        s.title for s in pipeline_signals(few)
    }


def test_no_ci_config_text_matches_the_priority_summary():
    import inspect

    from codespyglass import priorities
    from codespyglass.insights.brief_pipelines import NO_CI_CONFIG

    assert NO_CI_CONFIG in inspect.getsource(priorities)


class _CappedCount(BusyGitHub):
    """GitHub's total_count stopping at 2,500 for one query, as seen on react/react (#180)."""

    def __call__(self, method, url, body, token):
        payload = super().__call__(method, url, body, token)
        if "/actions/runs?per_page" in url and isinstance(payload.get("total_count"), int):
            payload["total_count"] = min(payload["total_count"], 2500)
        return payload


def test_a_capped_total_count_is_a_lower_bound_never_an_exact_denominator(tmp_path):
    fake = _CappedCount(quiet=0, runs=_spread(20000, 1, 400))
    report = _limited(tmp_path, fake, groups=("pipelines",), max_runs=5000)
    pipelines = report["github"]["repositories"][0]["groups"]["pipelines"]
    window = pipelines["window"]
    assert window["runs_total_at_least"] is True
    assert (window["runs_total"], window["runs_read"]) == (6301, 5001)
    assert "GitHub reported" not in pipelines["reason"]
    assert f"of at least {window['runs_total']:,} GitHub counted" in pipelines["reason"]
    assert pipelines["reason"].endswith(
        "That total is a lower bound: a GitHub total_count it rests on was capped (counts "
        "appear to stop at 2,500 for one query)."
    )
    record = pipelines["coverage"][0]
    assert record["matched_at_least"] is True and record["matched"] == 6301
    assert record["sentence"].startswith("Read 5,001 of at least 6,301 workflow runs")
    from codespyglass.hosted_coverage import sentence_of

    assert sentence_of(record | {"sentence": None}) == record["sentence"]
    from test_hosted_coverage import _validate_schema

    _validate_schema([record])


def test_an_uncapped_total_stays_exact(tmp_path):
    fake = BusyGitHub(quiet=0, runs=_spread(12000, 1, 40))
    report = _limited(tmp_path, fake, groups=("pipelines",), max_runs=500)
    window = report["github"]["repositories"][0]["groups"]["pipelines"]["window"]
    assert "runs_total_at_least" not in window and window["runs_total"] == 12000


def test_a_truncated_minute_at_the_count_ceiling_reads_as_a_lower_bound():
    from codespyglass.insights.github_signals import _truncated_note

    note = _truncated_note(
        "workflow runs",
        [
            {"from": "2026-12-19T10:00:00Z", "runs_read": 1000, "runs_total": 2500},
            {"from": "2026-12-18T10:00:00Z", "runs_read": 1000, "runs_total": 1472},
            {"from": "2026-12-17T10:00:00Z", "runs_read": 1000, "runs_total": None},
        ],
    )
    assert "(1,000 of 2,500+)" in note and "(1,000 of 1,472)" in note
    assert "(1,000 of more)" in note


def test_an_exact_count_of_2500_errs_towards_at_least(tmp_path):
    """#180: a count of exactly 2,500 cannot be told from GitHub's ceiling, so it reads as a
    lower bound; that understates nothing ("at least 2,500" stays true)."""
    fake = BusyGitHub(quiet=0, runs=_spread(2500, 1, 10))
    pipelines, record = _run_record(
        _budgeted(tmp_path, fake, groups=("pipelines",), max_requests=9)
    )
    assert pipelines["window"]["runs_total_at_least"] is True
    assert record["sentence"].startswith("Read 296 of at least 2,500 workflow runs")
