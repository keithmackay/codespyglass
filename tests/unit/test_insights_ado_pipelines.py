"""Azure DevOps pipeline and policy evidence: collectors, degradation, privacy and brief use.

Fixtures follow the response shapes seen in a read-only probe of a live organization on
2026-12-17 (field names, string build ids in test runs, DateSK integers, offsets on
Analytics times, seven-digit fractions on Build times, x-ms-continuationtoken paging),
with synthetic values. No test makes a network call.
"""

import copy
import json
import subprocess
from datetime import UTC, datetime

import pytest

from codespyglass.cli import build_parser
from codespyglass.insights.ado_pipelines import (
    AZURE_CONTINUATION,
    GROUPS,
    ProjectTarget,
    _denied_reason,
    collect_azure_pipelines,
    policy_scope_covers,
    summarize_default_branch,
)
from codespyglass.insights.brief import Signal, build_brief
from codespyglass.insights.brief_pipelines import (
    annotate_ci_evidence,
    pipeline_signals,
    pipeline_tiles,
    unmeasured_notes,
)
from codespyglass.insights.github_signals import ALL_GROUPS
from codespyglass.insights.hosted import (
    _AZURE_THROTTLED,
    HostedHttpError,
    HostedRateLimited,
    collect_hosted_activity,
)
from codespyglass.insights.thresholds import ThresholdsError, merge_overrides
from codespyglass.renderers.brief import render_brief
from codespyglass.renderers.priority_dashboard import priority_anchor

NOW = datetime(2026, 12, 17, 12, tzinfo=UTC)
TOKEN = "pat-secret-123"
ORG, PROJECT = "fabrikam", "Fiber Project"
WEB, API, EMPTY, OTHER = (
    "11111111-0000-0000-0000-00000000000a",
    "22222222-0000-0000-0000-00000000000b",
    "33333333-0000-0000-0000-00000000000c",
    "44444444-0000-0000-0000-00000000000d",
)
PLANTED = (
    "SECRET-PIPELINE",
    "secret-branch",
    "Secret Test Run",
    "Secret Person",
    "secret.person@example.com",
    "Secret Stage",
    "Secret alert",
    "src/secret/path.py",
    "secret-other-repo",
    "secret-empty-repo",
    "SECRET_VARIABLE",
    "SecretCustomTask",
    WEB,
    OTHER,
)


def _person():
    return {"displayName": PLANTED[3], "uniqueName": PLANTED[4], "id": "person-1"}


REPOSITORIES = [
    {"id": WEB, "name": "web-app", "defaultBranch": "refs/heads/main", "size": 500_000},
    # A default branch without refs/heads/, as seen in some definitions and repositories.
    {"id": API, "name": "api", "defaultBranch": "master", "size": 900_000},
    {"id": EMPTY, "name": PLANTED[9], "defaultBranch": "refs/heads/main", "size": 1024},
    {"id": OTHER, "name": PLANTED[8], "defaultBranch": "refs/heads/develop", "size": 200_000},
]
BUILD_TYPE = {"id": "0609b952-1397-4640-95ec-e00a01b2c241", "displayName": "Build"}
REVIEW_TYPE = {"id": "fa4e907d-c16b-4a4c-9dfa-4906e5d171dd", "displayName": "Minimum number of reviewers"}  # fmt: skip


def _policy(kind, scope, *, enabled=True, blocking=True, **settings):
    return {"isEnabled": enabled, "isBlocking": blocking, "isDeleted": False, "type": kind,
            "createdBy": _person(),
            "settings": {"scope": scope, "displayName": PLANTED[0], **settings}}  # fmt: skip


POLICIES = [
    _policy(BUILD_TYPE, [{"repositoryId": WEB, "refName": "refs/heads/main", "matchKind": "Exact"}],
            buildDefinitionId=1, filenamePatterns=[PLANTED[7]]),
    _policy(REVIEW_TYPE, [{"repositoryId": API, "refName": "refs/heads/master", "matchKind": "exact"}],
            minimumApproverCount=2),
    # Only a release prefix: does not protect master.
    _policy(BUILD_TYPE, [{"repositoryId": API, "refName": "refs/heads/release/", "matchKind": "Prefix"}]),
    _policy(BUILD_TYPE, [{"repositoryId": None}], enabled=False),  # disabled, project-wide
    _policy(REVIEW_TYPE, [{"repositoryId": WEB}], blocking=False, minimumApproverCount=1),
    _policy(BUILD_TYPE, [{"repositoryId": EMPTY, "refName": "refs/heads/main", "matchKind": "Exact"}]),
]  # fmt: skip


def _definition(identifier, status="enabled", latest=None):
    row = {"id": identifier, "name": f"{PLANTED[0]}-{identifier}", "queueStatus": status,
           "type": "build", "path": "\\", "variables": {PLANTED[10]: {"value": "x"}}}  # fmt: skip
    if latest:
        row["latestBuild"] = {
            "id": 900 + identifier,
            "finishTime": latest,
            "requestedFor": _person(),
        }
    return row


DEFINITIONS = [
    _definition(1, latest="2026-12-16T10:00:00.1234567Z"),
    _definition(2, latest="2026-01-01T10:00:00Z"),  # silent: no run in 90 days
    _definition(3, status="disabled"),
    _definition(4),  # enabled, never ran
    _definition(5, latest="2026-12-10T10:00:00Z"),
]
DEFINITIONS_BY_REPO = {WEB: [1, 2], API: [3, 4], OTHER: [5], EMPTY: []}


def _run(run, pipeline, outcome, day, branch="refs/heads/main", hour=8, seconds=600):
    return {"PipelineRunId": run, "PipelineId": pipeline, "RunReason": "IndividualCI",
            "RunOutcome": outcome, "CompletedDateSK": day,
            "CompletedDate": f"{str(day)[:4]}-{str(day)[4:6]}-{str(day)[6:]}T{hour:02d}:00:00-04:00",
            "TotalDurationSeconds": seconds, "Branch": {"BranchName": branch}}  # fmt: skip


ANALYTICS_RUNS = [
    *[_run(200 + n, 1, "Succeed", 20261200 + n) for n in (1, 2, 3, 4, 7, 9, 10)],
    _run(205, 1, "Failed", 20261205),  # recovered by 206 a day later
    _run(206, 1, "Succeed", 20261206),
    _run(208, 1, "Canceled", 20261208, seconds=100_000),  # waited on an approval
    _run(211, 1, "Failed", 20261211, branch=f"refs/heads/{PLANTED[1]}"),  # not the default
    _run(301, 5, "Succeed", 20261210, branch="refs/heads/develop"),
    _run(302, 5, "Succeed", 20261209, branch="refs/heads/develop"),
]
ANALYTICS_LAST = [{"PipelineId": 1, "LastSK": 20261216}, {"PipelineId": 5, "LastSK": 20261210}]
PROCESS_TYPES = [{"PipelineId": n, "PipelineProcessType": "Yaml" if n != 3 else "Designer",
                  "PipelineName": PLANTED[0]} for n in range(1, 6)]  # fmt: skip


def _build(identifier, definition, result, finish, repo=WEB, branch="refs/heads/main"):
    return {"id": identifier, "status": "completed", "result": result, "reason": "individualCI",
            "definition": {"id": definition, "name": PLANTED[0]},
            "repository": {"id": repo, "name": "web-app", "type": "TfsGit"},
            "sourceBranch": branch, "startTime": "2026-12-15T00:00:00.1234567Z",
            "finishTime": finish, "requestedFor": _person()}  # fmt: skip


BUILD_RUNS = [
    _build(206, 1, "succeeded", "2026-12-16T12:00:00.1234567Z"),
    _build(301, 5, "succeeded", "2026-12-10T12:00:00Z", repo=OTHER, branch="refs/heads/develop"),
    _build(208, 1, "canceled", "2026-12-08T12:00:00Z"),
]
TIMELINES = {
    206: [{"type": "Checkpoint.Approval", "name": PLANTED[5], "startTime": "2026-12-15T00:00:00Z",
           "finishTime": "2026-12-16T12:00:00.9999999Z", "state": "completed", "result": "succeeded"},
          {"type": "Stage", "name": PLANTED[5], "startTime": "2026-12-14T00:00:00Z",
           "finishTime": "2026-12-16T12:00:00Z"}],
    301: [{"type": "Task", "name": PLANTED[5], "task": {"name": "CmdLine"}}],
}  # fmt: skip
PENDING = [
    {"id": "a1", "status": "pending", "createdOn": "2026-12-16T12:00:00Z", "minRequiredApprovers": 1,
     "pipeline": {"id": 1, "name": PLANTED[0]}, "steps": [{"assignedApprover": _person()}]},
    {"id": "a2", "status": "pending", "createdOn": "2026-12-12T12:00:00Z", "minRequiredApprovers": 1,
     "pipeline": {"id": 5, "name": PLANTED[0]}, "steps": []},
]  # fmt: skip


def _test_run(build, total, passed, day="2026-12-10", **extra):
    return {"id": hash((build, total)) % 9999, "name": PLANTED[2], "state": "Completed",
            "isAutomated": True, "build": {"id": str(build), "name": PLANTED[0]},
            "buildConfiguration": {"buildDefinitionId": None, "branchName": PLANTED[1]},
            "totalTests": total, "passedTests": passed, "notApplicableTests": 0,
            "startedDate": f"{day}T10:00:00Z", "completedDate": f"{day}T10:05:00Z",
            "owner": _person(), **extra}  # fmt: skip


TEST_RUNS = [
    _test_run(201, 100, 40),  # pipeline 1, run succeeded: 60% not passed yet green
    _test_run(301, 50, 50),  # pipeline 5, all pass
    _test_run(999, 10, 10, state="255"),  # a build neither Analytics nor the Build API knows
    _test_run(206, 30, 30, day="2024-01-01"),  # outside the one-year window
]
DEPLOYS = [
    {"PipelineRunId": 201, "PipelineRunCompletedDateSK": 20261210,
     "PipelineTask": {"TaskDefinitionName": "AzureWebApp"}},
    {"PipelineRunId": 202, "PipelineRunCompletedDateSK": 20261101,
     "PipelineTask": {"TaskDefinitionName": "AzureFunctionApp"}},
    {"PipelineRunId": 203, "PipelineRunCompletedDateSK": 20260301,
     "PipelineTask": {"TaskDefinitionName": "HelmDeploy"}},
    {"PipelineRunId": 204, "PipelineRunCompletedDateSK": 20261210,
     "PipelineTask": {"TaskDefinitionName": PLANTED[11]}},
]  # fmt: skip
ENABLEMENT = {"enableOnCreate": False, "reposEnablementStatus": [
    {"repositoryId": WEB, "advSecEnabled": True}, {"repositoryId": API, "advSecEnabled": False},
    {"repositoryId": OTHER, "advSecEnabled": False}]}  # fmt: skip
ALERTS = [
    {"alertId": 1, "state": "active", "severity": "critical", "alertType": "secret",
     "title": PLANTED[6], "physicalLocations": [{"filePath": PLANTED[7]}]},
    {"alertId": 2, "state": "active", "severity": "medium", "alertType": "dependency",
     "title": PLANTED[6]},
    {"alertId": 3, "state": "fixed", "severity": "high", "alertType": "code", "title": PLANTED[6]},
]  # fmt: skip


def denied():
    return HostedHttpError("Azure DevOps denied access; check the credential's scopes.", 401)


class FakeAdo:
    """Routes the read-only requests the collectors make; `fail` maps a URL marker to an error."""

    def __init__(self, fail=None, data=None, project="Fiber%20Project"):
        self.fail = dict(fail or {})
        self.data = data or {}
        self.project = project
        self.calls = []

    def get(self, key, default):
        return copy.deepcopy(self.data.get(key, default))

    def __call__(self, method, url, body, authorization):
        self.calls.append(url)
        for marker, error in list(self.fail.items()):
            if marker in url:
                if isinstance(error, list):  # a sequence of outcomes: errors, then success
                    if error:
                        raise error.pop(0)
                    continue
                raise error
        if "/pullrequests?" in url:
            return {"value": []}
        if "/wit/wiql?" in url:
            return {"workItems": []}
        if "/git/repositories?" in url:
            return {"value": self.get("repositories", REPOSITORIES)}
        if "/policy/configurations?" in url:
            policies = self.get("policies", POLICIES)
            if "continuationToken=" in url:
                return {"value": policies[3:]}
            return {"value": policies[:3], AZURE_CONTINUATION: "page-2"}
        if "/build/definitions?" in url:
            if "repositoryId=" in url:
                repo = url.split("repositoryId=")[1].split("&")[0]
                ids = self.get("by_repo", DEFINITIONS_BY_REPO).get(repo, [])
                return {
                    "value": [d for d in self.get("definitions", DEFINITIONS) if d["id"] in ids]
                }
            return {"value": self.get("definitions", DEFINITIONS)}
        if "/timeline?" in url:
            return {"records": TIMELINES.get(int(url.split("/builds/")[1].split("/")[0]), [])}
        if "/build/builds?" in url:
            return {"value": self.get("builds", BUILD_RUNS)}
        if "/test/runs?" in url:
            return {"value": self.get("tests", TEST_RUNS)}
        if "/pipelines/approvals?" in url:
            return {"value": self.get("pending", PENDING)}
        if "/PipelineRuns?$apply=" in url:
            return {"value": self.get("last", ANALYTICS_LAST)}
        if "/PipelineRuns?" in url:
            return {"@odata.context": "x", "value": self.get("runs", ANALYTICS_RUNS)}
        if "/Pipelines?" in url:
            return {"value": PROCESS_TYPES}
        if "/TestResultsDaily?" in url:
            return {
                "value": [{"Pipeline": {"PipelineId": 1}, "R": 80, "P": 60, "LastSK": 20261210}]
            }
        if "/PipelineRunActivityResults?" in url:
            return {"value": self.get("deploys", DEPLOYS)}
        if "/management/enablement?" in url:
            return self.get("enablement", ENABLEMENT)
        if "/alerts?" in url:
            return {"value": self.get("alerts", ALERTS)}
        raise AssertionError(url)

    def hits(self, marker):
        return [url for url in self.calls if marker in url]


def _git(path, remote):
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "remote", "add", "origin", remote], check=True)


def _remote(repo, project="Fiber%20Project"):
    return f"https://{ORG}@dev.azure.com/{ORG}/{project}/_git/{repo}"


def _hosted(tmp_path, fake, *, groups=GROUPS, repos=("web-app", "api"), local=None, **kwargs):
    for name in repos:
        _git(tmp_path / name, _remote(name))
    report = collect_hosted_activity(
        tmp_path, list(repos), providers=["azure-devops"], azure_token=TOKEN,
        azure_transport=fake, now=NOW, azure_signals=groups, **kwargs,
    )  # fmt: skip
    for row in report["repositories"]:
        row["local"] = (local or {}).get(row["path"], {"source_files": 5, "ci_configuration": True})
    return report


def _group(report, group, project=0):
    return report["azure_devops"]["projects"][project]["groups"][group]


def _facts(report, path):
    return next(r for r in report["repositories"] if r["path"] == path)["pipeline_evidence"]


# --- policy scope matching -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("scope", "repository", "default", "covered"),
    [
        ({"repositoryId": WEB, "refName": "refs/heads/main", "matchKind": "Exact"}, WEB, "refs/heads/main", True),
        ({"repositoryId": WEB.upper(), "refName": "refs/heads/main", "matchKind": "exact"}, WEB, "refs/heads/main", True),
        ({"repositoryId": WEB, "refName": "main", "matchKind": "Exact"}, WEB, "refs/heads/main", True),
        ({"repositoryId": WEB, "refName": "refs/heads/master", "matchKind": "Exact"}, WEB, "refs/heads/main", False),
        ({"repositoryId": API, "refName": "refs/heads/main", "matchKind": "Exact"}, WEB, "refs/heads/main", False),
        ({"repositoryId": WEB, "refName": "refs/heads/", "matchKind": "Prefix"}, WEB, "refs/heads/main", True),
        ({"repositoryId": WEB, "refName": "refs/heads/release/", "matchKind": "Prefix"}, WEB, "refs/heads/main", False),
        ({"repositoryId": None}, WEB, "refs/heads/main", True),  # project-wide, every branch
        ({"refName": "refs/heads/main", "matchKind": "Exact"}, API, "refs/heads/main", True),
        ({"repositoryId": None, "matchKind": "DefaultBranch"}, API, "refs/heads/trunk", True),
        ({"repositoryId": WEB}, WEB, None, False),  # an empty repository has no default branch
        ({"repositoryId": WEB, "refName": "refs/heads/Main", "matchKind": "Exact"}, WEB, "refs/heads/main", True),
    ],
)  # fmt: skip
def test_policy_scope_matching(scope, repository, default, covered):
    assert policy_scope_covers(scope, repository, default) is covered


# --- end to end ----------------------------------------------------------------------------


def test_every_group_reduces_to_aggregates(tmp_path):
    fake = FakeAdo()
    report = _hosted(tmp_path, fake)
    section = report["azure_devops"]
    assert section["status"] == "completed" and section["groups_requested"] == list(GROUPS)
    assert section["hosts"] == ["advsec.dev.azure.com", "analytics.dev.azure.com", "dev.azure.com"]
    assert section["projects"][0]["label"] == "project 1"
    assert section["projects"][0]["repositories"] == ["api", "web-app"]

    gates = _group(report, "branch-policies")
    # web-app: blocking build on main; api: two-approver review on master. The release-prefix
    # build, the disabled project-wide build and the optional review policy do not count.
    assert (gates["build_required"], gates["reviewers_required"]) == (1, 1)
    assert gates["repositories_with_content"] == 3  # the 1 KB repository is near empty
    assert (gates["build_required_any_size"], gates["repositories_with_default_branch"]) == (2, 4)
    assert gates["configurations"] == len(POLICIES)  # both continuation pages were read
    assert _facts(report, "web-app")["merge_gates"] == {"build": True, "reviewers": False,
                                                        "minimum_approvers": None}  # fmt: skip
    assert _facts(report, "api")["merge_gates"]["minimum_approvers"] == 2

    pipes = _group(report, "pipelines")
    assert pipes["source"] == "analytics" and pipes["window"]["long_window"] is True
    assert pipes["liveness"] == {"definitions": 5, "enabled": 4, "disabled": 1,
                                 "ran_within_30_days": 2, "ran_within_90_days": 2,
                                 "ran_within_365_days": 3, "never_ran": 1, "silent_days": 90,
                                 "silent": 2}  # fmt: skip
    assert pipes["process_types"] == {"classic": 1, "yaml": 4}
    health = pipes["default_branch"]
    assert (health["runs"], health["failed"], health["canceled"]) == (12, 1, 1)
    assert health["failed_share"] == round(1 / 12, 4)
    assert health["recovery_days"] == {"count": 1, "median": 1.0, "max": 1.0}
    assert pipes["runs_over_24_hours"] == 1
    assert _facts(report, "api")["pipelines"] == {"definitions": 2, "enabled": 1,
                                                  "ran_recently": 0, "never_ran": 1}  # fmt: skip

    tests = _group(report, "tests")
    assert tests["pipelines_publishing"] == 2 and tests["results"] == 160
    assert tests["results_with_unknown_pipeline"] == 10
    assert tests["green_run_pipelines"] == [{"results": 100, "not_passed_share": 0.6},
                                            {"results": 50, "not_passed_share": 0.0}]  # fmt: skip
    approvals = _group(report, "approvals")
    assert approvals["pending"] == 2 and approvals["pending_age_days"]["max"] == 5.0
    assert approvals["runs_with_approval"] == 1 and approvals["gate_wait_hours"]["median"] == 36.0
    deploys = _group(report, "deploys")
    assert deploys["windows"]["last_90_days"] == {"runs": 2, "days": 2}
    assert deploys["windows"]["last_365_days"]["runs"] == 3
    assert deploys["tasks"] == {"AzureFunctionApp": 1, "AzureWebApp": 1, "HelmDeploy": 1}
    security = _facts(report, "web-app")["advanced_security"]
    assert security["state"] == "enabled"
    assert security["alerts"]["open_by_severity"] == {"critical": 1, "medium": 1}
    assert _facts(report, "api")["advanced_security"] == {"state": "not_enabled", "alerts": None}
    assert len(fake.hits("/alerts?")) == 1  # only the enabled repository's alerts are read

    requests = section["requests"]
    assert requests["total"] == len(fake.calls) - requests["pull_requests_and_work_items"]
    assert requests["branch-policies"] == 2 and requests["deploys"] == 1
    assert "analytics.dev.azure.com" in report["data_transfer"]
    assert all(url.startswith(("https://dev.azure.com/fabrikam/Fiber%20Project/",
                               "https://analytics.dev.azure.com/fabrikam/Fiber%20Project/_odata/",
                               "https://advsec.dev.azure.com/fabrikam/Fiber%20Project/"))
               for url in fake.calls)  # fmt: skip
    # Never: logs, test-result names, file contents or coverage.
    forbidden = ("/logs", "resultsbybuild", "/results?", "codecoverage", "/items?")
    assert not any(marker in url for url in fake.calls for marker in forbidden)


def test_planted_names_never_reach_the_report_or_the_brief(tmp_path):
    report = _hosted(tmp_path, FakeAdo())
    brief = build_brief([], hosted=report)
    rendered = render_brief({"brief": brief, "hosted": report})
    for text in (json.dumps(report), json.dumps(brief), rendered):
        for secret in (*PLANTED, TOKEN, API):
            assert secret.casefold() not in text.casefold(), secret


# --- degradation ---------------------------------------------------------------------------


def test_missing_analytics_after_a_successful_call_falls_back_and_names_the_scope(tmp_path):
    fake = FakeAdo(fail={"analytics.dev.azure.com": denied()})
    report = _hosted(tmp_path, fake)
    pipes = _group(report, "pipelines")
    assert pipes["status"] == "partial" and pipes["source"] == "build-api"
    assert pipes["window"]["long_window"] is False and pipes["window"]["requested_days"] is None
    assert (
        "Recent runs only" in pipes["basis"]
        and "Analytics (Read) was not granted" in pipes["reason"]
    )
    # The Build API lost the failed run, so its share is not a long-window pass rate.
    assert pipes["default_branch"]["failed"] == 0
    deploys = _group(report, "deploys")
    assert deploys["status"] == "unavailable" and deploys["missing_scope"] == "Analytics (Read)"
    assert "does not grant Analytics (Read)" in deploys["reason"]
    # Test runs still come from Test Management; run outcomes from the Build API.
    assert _group(report, "tests")["green_run_pipelines"][0]["not_passed_share"] == 0.0

    brief = build_brief([], hosted=report)
    titles = {signal["title"] for signal in [*brief["strengths"], *brief["risks"]]}
    assert "The default branch stays green" not in titles
    tile = next(t for t in brief["shop_profile"] if t["id"] == "ado-default-branch")
    assert tile["value"] == "3 retained runs" and tile["tone"] == "neutral"
    assert "this is not a pass rate" in tile["detail"] and "since" not in tile["detail"]
    assert any("Grant Analytics (Read)" in note for note in brief["unmeasured"])
    assert not any(t["id"] == "ado-deploys" for t in brief["shop_profile"])


def test_tests_fall_back_to_analytics_without_test_management(tmp_path):
    report = _hosted(tmp_path, FakeAdo(fail={"/test/runs?": denied()}))
    tests = _group(report, "tests")
    assert tests["status"] == "partial" and tests["source"] == "analytics"
    assert tests["results"] == 80 and tests["green_run_pipelines"] is None
    assert not any(
        s.title == "Failing tests do not fail the pipeline" for s in pipeline_signals(report)
    )


def test_a_refused_credential_is_never_reported_as_a_missing_optional_scope(tmp_path):
    report = _hosted(tmp_path, FakeAdo(fail={"dev.azure.com": denied()}))
    project = report["azure_devops"]["projects"][0]
    assert project["status"] == "unavailable"
    for group in GROUPS:
        result = project["groups"][group]
        assert result["status"] == "unavailable" and "missing_scope" not in result
        assert "does not grant" not in result["reason"]
    reason, scope = _denied_reason("Build (Read)", verified=False)
    assert scope is None and "cannot be told apart from an invalid or expired token" in reason
    assert not pipeline_signals(report) and not pipeline_tiles(report)


def test_missing_build_scope_is_named_after_the_code_read_succeeded(tmp_path):
    report = _hosted(tmp_path, FakeAdo(fail={"/build/": denied()}))
    assert _group(report, "branch-policies")["status"] == "completed"
    for group in ("pipelines", "approvals"):
        assert _group(report, group)["missing_scope"] == "Build (Read)"
    notes = unmeasured_notes(report)
    assert any(n.startswith("Pipeline liveness") and "Grant Build (Read)" in n for n in notes)


def test_advanced_security_not_enabled_is_a_state_not_zero_alerts(tmp_path):
    not_enabled = HostedHttpError("Azure DevOps API request failed with HTTP 400.", 400,
                                  "AdvSecNotEnabledException")  # fmt: skip
    report = _hosted(tmp_path, FakeAdo(fail={"/alerts?": not_enabled}))
    assert _facts(report, "web-app")["advanced_security"]["alerts"] == {"status": "not_enabled"}
    assert not any(s.area == "security" for s in pipeline_signals(report))

    off = {"enableOnCreate": False, "reposEnablementStatus": [
        {"repositoryId": r["id"], "advSecEnabled": False} for r in REPOSITORIES]}  # fmt: skip
    report = _hosted(tmp_path / "off", FakeAdo(data={"enablement": off}))
    assert _group(report, "advanced-security")["enabled"] == 0
    tile = next(t for t in pipeline_tiles(report) if t["id"] == "ado-advanced-security")
    assert tile["value"] == "Not enabled" and "not the same as zero findings" in tile["detail"]
    assert not any(s.area == "security" for s in pipeline_signals(report))

    report = _hosted(tmp_path / "denied", FakeAdo(fail={"advsec.dev.azure.com": denied()}))
    assert _group(report, "advanced-security")["missing_scope"] == "Advanced Security (Read)"
    assert _facts(report, "web-app")["advanced_security"] is None


def test_rate_limit_stops_collection_with_partial_results(tmp_path):
    fake = FakeAdo(
        fail={"analytics.dev.azure.com": HostedRateLimited("Azure DevOps rate limit was reached.")}
    )
    waits = []
    report = _hosted(tmp_path, fake, sleep=waits.append)
    assert _group(report, "branch-policies")["status"] == "completed"
    for group in ("pipelines", "tests", "approvals", "deploys", "advanced-security"):
        assert _group(report, group)["status"] == "unavailable"
        assert "rate-limited" in _group(report, group)["reason"]
    assert report["azure_devops"]["status"] == "partial"
    assert not fake.hits("advsec.dev.azure.com")  # nothing after the 429 was given up
    # The 429 was waited out three times (1, 2, 4 s) before collection stopped.
    assert waits == [1.0, 2.0, 4.0] and len(fake.hits("analytics.dev.azure.com")) == 4


class _Slow(FakeAdo):
    """Policy pages carry Retry-After: `seconds`, or a header with no number."""

    def __init__(self, seconds=None, **kwargs):
        super().__init__(**kwargs)
        self.seconds = seconds

    def __call__(self, method, url, body, authorization):
        payload = super().__call__(method, url, body, authorization)
        if "/policy/" not in url:
            return payload
        extra = {_AZURE_THROTTLED: True}
        if self.seconds is not None:
            extra["_codespyglass_retry_after_seconds"] = self.seconds
        return {**payload, **extra}


def test_retry_after_on_a_success_is_waited_out_before_the_next_request(tmp_path):
    waits = []
    report = _hosted(tmp_path, _Slow(seconds=3.0), sleep=waits.append)
    gates = _group(report, "branch-policies")
    assert gates["status"] == "completed" and gates["configurations"] == len(POLICIES)
    assert _group(report, "pipelines")["status"] == "completed"
    assert waits == [3.0, 3.0]  # after each of the two policy pages


def test_retry_after_on_a_success_beyond_the_cap_uses_that_page_then_stops(tmp_path):
    waits = []
    report = _hosted(tmp_path, _Slow(seconds=600.0), sleep=waits.append)
    gates = _group(report, "branch-policies")
    assert gates["status"] == "partial" and gates["configurations"] == 3
    assert _group(report, "pipelines")["status"] == "unavailable"
    assert waits == []


def test_one_transient_failure_is_retried_and_repeated_item_failures_are_skipped(tmp_path):
    busy = HostedHttpError("Azure DevOps API request failed with HTTP 503.", 503)
    fake = FakeAdo(fail={"/policy/configurations?": [busy]})
    report = _hosted(tmp_path, fake)
    assert _group(report, "branch-policies")["status"] == "completed"
    assert report["azure_devops"]["requests"]["branch-policies"] == 3  # one retry, two pages

    fake = FakeAdo(fail={f"repositoryId={WEB}": [busy, busy]})
    pipes = _group(_hosted(tmp_path / "skip", fake), "pipelines")
    assert (
        pipes["status"] == "partial"
        and "1 pipeline-to-repository lookup(s) failed" in pipes["reason"]
    )


def test_projects_are_collected_separately_and_never_pooled(tmp_path):
    _git(tmp_path / "web-app", _remote("web-app"))
    _git(tmp_path / "other", _remote("other", "Second"))

    class TwoProjects(FakeAdo):
        def __call__(self, method, url, body, authorization):
            if "/Second/" in url and "/git/repositories?" in url:
                self.calls.append(url)
                return {"value": [{"id": "55555555-0000-0000-0000-00000000000e", "name": "other",
                                   "defaultBranch": "refs/heads/main", "size": 100_000}]}  # fmt: skip
            if "/Second/" in url and "/PipelineRuns?" in url and "$apply" not in url:
                self.calls.append(url)
                failed = [_run(400 + n, 9, "Failed", 20261201 + n) for n in range(12)]
                return {"value": failed}
            return super().__call__(method, url, body, authorization)

    report = collect_hosted_activity(
        tmp_path, ["web-app", "other"], providers=["azure-devops"], azure_token=TOKEN,
        azure_transport=TwoProjects(), now=NOW, azure_signals=("branch-policies", "pipelines"),
    )  # fmt: skip
    projects = report["azure_devops"]["projects"]
    assert [p["label"] for p in projects] == ["project 1", "project 2"]
    assert [p["repositories"] for p in projects] == [["web-app"], ["other"]]
    assert _group(report, "pipelines", 0)["default_branch"]["runs"] == 12
    # Project 2 maps no pipeline to its repository, so its runs are not default-branch runs.
    assert _group(report, "pipelines", 1)["default_branch"]["runs"] == 0
    assert _group(report, "branch-policies", 1)["repositories"] == 1
    assert _facts(report, "other")["project"] == "project 2"


# --- brief ---------------------------------------------------------------------------------


def _synthetic(failed_share=0.05, green_share=0.0, pending_age=1.0, wait=10.0, either=1, both=1):
    """A minimal hosted report with one project, for threshold-boundary tests."""
    rows = []
    for index in range(10):
        gates = {
            "build": index < either * 10,
            "reviewers": index < both * 10,
            "minimum_approvers": 1,
        }
        rows.append({"path": f"repo-{index}", "provider": "azure-devops", "status": "completed",
                     "local": {"source_files": 3, "ci_configuration": True},
                     "pipeline_evidence": {"project": "project 1", "status": "completed",
                                           "has_content": True, "merge_gates": gates,
                                           "pipelines": {"definitions": 1, "enabled": 1,
                                                         "ran_recently": 1, "never_ran": 0}}})  # fmt: skip
    groups = {
        "pipelines": {"status": "completed", "source": "analytics",
                      "window": {"from": "2026-01-01", "to": "2026-12-17"},
                      "liveness": {"enabled": 4, "silent": 0, "never_ran": 0, "disabled": 0,
                                   "silent_days": 90},
                      "default_branch": {"runs": 100, "pipelines": 4, "failed": round(failed_share * 100),
                                         "canceled": 0, "failed_share": failed_share,
                                         "recovery_days": {"median": 0.5}}},
        "tests": {"status": "completed",
                  "green_run_pipelines": [{"results": 500, "not_passed_share": green_share}]},
        "approvals": {"status": "completed", "pending": 1, "pending_age_days": {"max": pending_age},
                      "gate_wait_hours": {"median": wait, "count": 1}, "sampled_runs": 1,
                      "runs_with_approval": 1},
    }  # fmt: skip
    return {
        "repositories": rows,
        "azure_devops": {"projects": [{"label": "project 1", "groups": groups}]},
    }


def _levels(hosted, thresholds=None):
    return {signal.title: signal.level for signal in pipeline_signals(hosted, thresholds)}


@pytest.mark.parametrize(
    ("share", "title", "level"),
    [(0.1, "The default branch stays green", 5), (0.1001, "The default branch often fails its pipeline", 3),
     (0.25, "The default branch often fails its pipeline", 3), (0.2501, "The default branch often fails its pipeline", 2)],
)  # fmt: skip
def test_default_branch_failed_share_boundaries(share, title, level):
    assert _levels(_synthetic(failed_share=share))[title] == level


@pytest.mark.parametrize(("share", "level"), [(0.1, 4), (0.1001, 3), (0.5, 3), (0.5001, 2)])
def test_green_but_failing_test_boundaries(share, level):
    levels = _levels(_synthetic(green_share=share))
    title = (
        "Published tests pass in successful pipeline runs"
        if level == 4
        else "Failing tests do not fail the pipeline"
    )
    assert levels[title] == level


@pytest.mark.parametrize(
    ("either", "both", "title", "level"),
    [(0.4, 0.0, "Default branches can be changed without a required build or review", 2),
     (0.5, 0.4, "Merge gates on default branches are incomplete", 3),
     (0.5, 0.5, "Most default branches require a build and a reviewer", 4),
     (1.0, 1.0, "Every default branch requires a build and a reviewer", 5)],
)  # fmt: skip
def test_merge_gate_boundaries(either, both, title, level):
    assert _levels(_synthetic(either=either, both=both))[title] == level


def test_approval_boundaries_and_overrides():
    title = "Deployment approvals hold releases for days"
    assert title not in _levels(_synthetic(pending_age=3.0, wait=24.0))
    assert _levels(_synthetic(pending_age=3.01))[title] == 3
    assert _levels(_synthetic(wait=24.1))[title] == 3
    stricter = merge_overrides(
        {"deploy_approvals.pending_days_warn": 1, "ci_runs.failed_share_warn": 0.01}
    )
    levels = _levels(_synthetic(pending_age=2.0), stricter)
    assert levels[title] == 3 and levels["The default branch often fails its pipeline"] == 3
    with pytest.raises(ThresholdsError, match="ci_runs.failed_share_warn"):
        merge_overrides({"ci_runs.failed_share_warn": 0.5, "ci_runs.failed_share_high": 0.2})


def test_repositories_without_code_are_not_in_the_denominator():
    hosted = _synthetic(either=0.4, both=0.4)
    assert next(s for s in pipeline_signals(hosted) if s.area == "delivery").level == 2
    for row in hosted["repositories"][4:]:  # the six ungated repositories hold no source files
        row["local"]["source_files"] = 0
    signal = next(s for s in pipeline_signals(hosted) if s.title.startswith("Every default"))
    assert signal.level == 5 and "in 4 of 4 scanned" in signal.detail


def test_unavailable_groups_produce_no_grade_and_are_listed():
    hosted = _synthetic()
    for group in hosted["azure_devops"]["projects"][0]["groups"].values():
        group.update(status="unavailable", reason="Not collected.", missing_scope="Build (Read)")
    for row in hosted["repositories"]:
        row["pipeline_evidence"].update(merge_gates=None, pipelines=None)
    assert pipeline_signals(hosted) == [] and pipeline_tiles(hosted) == []
    brief = build_brief([], hosted=hosted)
    assert all(area["grade"] is None for area in brief["areas"])
    assert sum("Grant Build (Read)" in note for note in brief["unmeasured"]) == 3


def test_static_ci_finding_carries_the_hosted_run_evidence():
    hosted = _synthetic()
    hosted["repositories"][0]["pipeline_evidence"]["pipelines"]["ran_recently"] = 0
    static = Signal("delivery", 4, "Build and test automation", "2 CI configuration file(s) were checked.",
                    anchor=priority_anchor("delivery.ci_evidence"))  # fmt: skip
    annotate_ci_evidence([static], hosted, None)
    assert static.detail.startswith("2 CI configuration file(s) were checked.")
    assert (
        "pipelines that ran in the last 90 days for 9 of 10 scanned repositories" in static.detail
    )


def test_coverage_signal_names_repositories_with_ci_files_but_no_pipeline():
    hosted = _synthetic()
    facts = hosted["repositories"][0]["pipeline_evidence"]["pipelines"]
    facts.update(definitions=0, enabled=0, ran_recently=0)
    signal = next(s for s in pipeline_signals(hosted) if s.title.startswith("Pipelines do not run"))
    assert signal.level == 3 and "CI configuration files exist in 1 of them" in signal.detail
    assert signal.examples[0] == {
        "path": "repo-0",
        "detail": "CI configuration files but no pipeline definition",
    }


def test_github_signals_not_requested_are_not_a_gap(tmp_path):
    _git(tmp_path / "gh", "https://github.com/owner/repo.git")
    report = collect_hosted_activity(
        tmp_path, ["gh"], providers=["github"], token="t",
        transport=lambda *_: {"data": {"repository": {"pullRequests": {"nodes": []}, "issues": {"nodes": []}}}},
    )  # fmt: skip
    evidence = report["repositories"][0]["pipeline_evidence"]
    assert evidence["status"] == "not_requested" and "not a gap" in evidence["reason"]
    assert "azure_devops" not in report and report["github"]["status"] == "not_requested"
    notes = unmeasured_notes(report)
    assert len(notes) == 1 and "not requested" in notes[0] and "Grant" not in notes[0]


def test_selected_groups_limit_the_requests(tmp_path):
    fake = FakeAdo()
    report = _hosted(tmp_path, fake, groups=("branch-policies",))
    assert report["azure_devops"]["groups_requested"] == ["branch-policies"]
    assert set(report["azure_devops"]["projects"][0]["groups"]) == {"branch-policies"}
    assert not fake.hits("analytics.") and not fake.hits("/build/")
    none = _hosted(tmp_path / "none", FakeAdo(), groups=())
    assert none["azure_devops"]["status"] == "not_requested"
    assert none["azure_devops"]["requests"]["total"] == 0


@pytest.mark.parametrize(
    ("argv", "expected"),
    [([], ALL_GROUPS), (["--hosted-signals", "none"], ()), (["--hosted-signals", "all"], ALL_GROUPS),
     (["--hosted-signals", "tests,pipelines"], ("pipelines", "tests"))],
)  # fmt: skip
def test_cli_hosted_signals(argv, expected):
    assert build_parser().parse_args(["scan", ".", *argv]).hosted_signals == expected


def test_cli_rejects_unknown_signal_groups():
    with pytest.raises(SystemExit):
        build_parser().parse_args(["scan", ".", "--hosted-signals", "logs"])


def test_recovery_counts_a_failure_streak_once_and_reports_unrecovered():
    def run(n, outcome, day):
        return {"pipeline": 1, "run": n, "outcome": outcome, "branch": "refs/heads/main",
                "day": datetime(2026, 12, day, tzinfo=UTC).date(),
                "completed": datetime(2026, 12, day, tzinfo=UTC)}  # fmt: skip

    runs = [run(1, "failed", 1), run(2, "failed", 2), run(3, "succeeded", 4), run(4, "failed", 9)]
    summary = summarize_default_branch(runs, {1: "refs/heads/main"})
    assert summary["recovery_days"]["median"] == 3.0
    assert summary["unrecovered_failures"] == 1 and summary["oldest_unrecovered"] == "2026-12-09"


def test_collect_azure_pipelines_without_projects_or_groups():
    section, facts = collect_azure_pipelines([], "Basic x", FakeAdo(), groups=GROUPS, now=NOW)
    assert section["status"] == "unavailable" and facts == {}
    section, _ = collect_azure_pipelines(
        [ProjectTarget(ORG, PROJECT, {"web-app": "web-app"})],
        "Basic x",
        FakeAdo(),
        groups=(),
        now=NOW,
    )
    assert section["status"] == "not_requested"


class _Response:
    def __init__(self, body, headers=None):
        self.body, self.headers = body, headers or {}

    def read(self, _limit):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def test_transport_keeps_the_error_type_and_continuation_but_no_body(monkeypatch):
    import io
    import urllib.error

    from codespyglass.insights.hosted import _azure_request

    body = b'{"message": "secret detail", "typeKey": "AdvSecNotEnabledException"}'

    def fail(*_args, **_kwargs):
        raise urllib.error.HTTPError(
            "https://advsec.dev.azure.com/x", 400, "x", {}, io.BytesIO(body)
        )

    monkeypatch.setattr("codespyglass.insights.hosted.urllib.request.urlopen", fail)
    with pytest.raises(HostedHttpError) as raised:
        _azure_request("GET", "https://advsec.dev.azure.com/o/p/_apis/x", None, "Basic x")
    assert raised.value.status == 400 and raised.value.type_key == "AdvSecNotEnabledException"
    assert "secret" not in str(raised.value)

    monkeypatch.setattr(
        "codespyglass.insights.hosted.urllib.request.urlopen",
        lambda *_a, **_k: _Response(b'{"value": []}', {"x-ms-continuationtoken": "abc"}),
    )
    assert (
        _azure_request("GET", "https://dev.azure.com/o/p/_apis/x", None, "Basic x")[
            AZURE_CONTINUATION
        ]
        == "abc"
    )


def test_local_repository_facts_count_source_files_and_ci_configuration():
    from codespyglass.insights.enrich import _local_repository_facts

    files = [
        {"path": "web/src/app.py", "file_category": "source_code"},
        {"path": "web/azure-pipelines.yml", "file_category": "configuration"},
        {"path": "web/nested/lib.py", "file_category": "source_code"},
        {"path": "web/nested/README.md", "file_category": "documentation"},
        {"path": "top.py", "file_category": "source_code"},
        {"path": "web/logo.png", "file_category": "source_code", "is_binary": True},
    ]
    facts = _local_repository_facts(files, [".", "web", "web/nested"])
    assert facts == {
        ".": {"source_files": 1, "ci_configuration": False},
        "web": {"source_files": 1, "ci_configuration": True},
        "web/nested": {"source_files": 1, "ci_configuration": False},
    }


# --- window coverage (#105) ----------------------------------------------------------------


def test_pipeline_runs_coverage_complete_and_cut_by_the_page_cap(tmp_path, monkeypatch):
    # The safety bound is 200 pages; five keep the endless fake short.
    monkeypatch.setattr("codespyglass.insights.ado_pipelines.MAX_PAGES", 5)
    whole = _group(_hosted(tmp_path / "whole", FakeAdo()), "pipelines")
    (record,) = whole["coverage"]
    assert (record["noun"], record["state"], record["stop"]) == ("pipeline runs", "complete", None)
    assert record["window"] == {"from": "2025-12-17", "to": "2026-12-17", "days": 365}

    class Endless(FakeAdo):
        def __call__(self, method, url, body, authorization):
            payload = super().__call__(method, url, body, authorization)
            if "/PipelineRuns?" in url and "$apply" not in url:
                return {**payload, "@odata.nextLink": url}  # always another page
            return payload

    fake = Endless()
    pipelines = _group(_hosted(tmp_path / "endless", fake), "pipelines")
    (record,) = pipelines["coverage"]
    assert (record["state"], record["stop"], record["limit"]) == ("partial", "page_cap", 5)
    # Analytics pages come in no requested order, so no span is claimed.
    assert record["covered_from"] is None and record["matched"] is None
    sentence = (
        f"Read {record['read']:,} pipeline runs in the 365-day window (2025-12-17 to "
        "2026-12-17); the provider did not report a total; stopped by the configured 5-page "
        "limit."
    )
    assert record["sentence"] == sentence and pipelines["reason"].endswith(sentence)
    assert pipelines["status"] == "partial"


def _merge_gate_signals(hosted):
    return [s for s in pipeline_signals(hosted) if "default branch" in s.title.lower()
            and ("build" in s.title or "gate" in s.title.lower())]  # fmt: skip


def test_unreadable_classic_protection_is_not_graded_as_ungated():
    """#138: a protected GitHub branch whose classic settings need admin is unknown, not D."""
    hosted = _synthetic(either=0.0, both=0.0)
    for row in hosted["repositories"]:
        row["pipeline_evidence"]["merge_gates"]["classic_not_permitted"] = True
    assert _merge_gate_signals(hosted) == []
    # Rulesets that look complete do not bring an unreadable branch back into the share:
    # keeping only those would grade one gated branch out of ten as an A.
    hosted["repositories"][0]["pipeline_evidence"]["merge_gates"].update(build=True, reviewers=True)
    assert _merge_gate_signals(hosted) == []
    # Readable branches are still graded, and the unreadable ones are named in the detail.
    for row in hosted["repositories"][:4]:
        row["pipeline_evidence"]["merge_gates"].update(
            build=True, reviewers=True, classic_not_permitted=False
        )
    (signal,) = _merge_gate_signals(hosted)
    assert signal.level == 5 and "in 4 of 4 scanned" in signal.detail
    assert "6 more protected GitHub default branch(es) are not counted" in signal.detail


def test_readable_but_ungated_branches_still_grade_low():
    hosted = _synthetic(either=0.0, both=0.0)
    for row in hosted["repositories"]:
        row["pipeline_evidence"]["merge_gates"]["classic_not_permitted"] = False
    (signal,) = _merge_gate_signals(hosted)
    assert signal.level == 2 and "not counted" not in signal.detail


def test_unreadable_github_protection_tile_is_neutral_not_ungated():
    from codespyglass.insights.brief_pipelines import Found, _github_gate_tile

    result = {"ruleset_rules": 0, "classic_protection": "not_permitted",
              "merge_gates": {"build": False, "reviewers": False, "classic_not_permitted": True}}  # fmt: skip
    tile = _github_gate_tile(Found("repo", result, "github"), many=False)
    assert tile["value"] == "Protected; settings not readable"
    assert tile["tone"] == "neutral" and "need repository admin" in tile["detail"]
    result["merge_gates"]["build"] = True
    detail = _github_gate_tile(Found("repo", result, "github"), many=False)["detail"]
    assert "0 active ruleset rule(s); visible requirements: status checks" in detail
    result["merge_gates"]["build"] = False
    result["merge_gates"]["classic_not_permitted"] = False
    assert _github_gate_tile(Found("repo", result, "github"), many=False)["tone"] == "bad"
