"""Executive-brief signals and tiles from hosted delivery evidence (Azure DevOps and GitHub).

Reads `hosted["azure_devops"]` (project-level aggregates from
`codespyglass.insights.ado_pipelines`), `hosted["github"]` (repository-level aggregates from
`codespyglass.insights.github_signals`) and each repository's `pipeline_evidence`, which both
providers fill in the same shape (`merge_gates`, `pipelines`, `advanced_security`). One
signal serves both providers; only the wording differs where the facts differ. A group that
was not collected produces no signal and no tile, only a line under "What this scan did not
measure"; it is never treated as healthy or as zero.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from typing import Any

from codespyglass.coverage_wording import unchecked_text
from codespyglass.insights.alert_context import context_sentences
from codespyglass.insights.brief import Signal, _days, _num, _pct, _share
from codespyglass.insights.github_signals import LONG_WINDOW_DAYS
from codespyglass.insights.security_alerts import (
    action_title,
    alert_how,
    describe_sources,
    merge_sources,
    not_graded_text,
    rules_text,
    severity_text,
    top_examples,
)
from codespyglass.insights.thresholds import Thresholds, default_thresholds

ANCHOR = "shop-profile"
CI_EVIDENCE = "delivery.ci_evidence"
# The start of priorities' "Build and test automation" summary when no CI file is in scope.
NO_CI_CONFIG = "No conventional CI configuration was found in the checked scope."
NAMES = {"azure-devops": "Azure DevOps", "github": "GitHub"}
_SECTIONS = (("azure-devops", "azure_devops", "projects"), ("github", "github", "repositories"))
_GROUP_NAMES = {
    "branch-policies": "Default-branch merge gates",
    "pipelines": "Pipeline liveness and default-branch health",
    "tests": "Published test results",
    "approvals": "Approval gate waits",
    "deploys": "Deploy cadence estimate",
    "advanced-security": "Advanced Security enablement and alerts",
}
# (pipeline, pipeline definition) per provider.
_TERMS = {
    "azure-devops": ("pipeline", "pipeline definition"),
    "github": ("workflow", "workflow file GitHub knows of"),
    "mixed": ("pipeline or workflow", "pipeline definition or workflow"),
}


@dataclass(frozen=True)
class Found:
    label: str
    result: Mapping[str, Any]
    provider: str


def _scopes(hosted: Mapping[str, Any] | None) -> list[tuple[str, Mapping[str, Any]]]:
    """(provider, project or repository entry) across both providers' sections."""
    found: list[tuple[str, Mapping[str, Any]]] = []
    for provider, key, rows in _SECTIONS:
        section = (hosted or {}).get(key)
        if isinstance(section, dict):
            found.extend(
                (provider, entry) for entry in section.get(rows) or [] if isinstance(entry, dict)
            )
    return found


def _has_section(hosted: Mapping[str, Any] | None) -> bool:
    return any(isinstance((hosted or {}).get(key), dict) for _, key, _ in _SECTIONS)


def _groups(hosted: Mapping[str, Any] | None, group: str) -> list[Found]:
    """Every project or repository where the group returned data."""
    found: list[Found] = []
    for provider, scope in _scopes(hosted):
        result = (scope.get("groups") or {}).get(group)
        if isinstance(result, dict) and result.get("status") in {"completed", "partial"}:
            found.append(Found(str(scope.get("label")), result, provider))
    return found


def code_repositories(
    hosted: Mapping[str, Any] | None, provider: str | None = None
) -> list[Mapping[str, Any]]:
    """Scanned hosted repositories that contain code, optionally of one provider.

    The local scan decides (`local.source_files`, added by the insight builder); without it,
    the hosting service's own size information does.
    """
    rows = []
    for row in (hosted or {}).get("repositories") or []:
        evidence = row.get("pipeline_evidence")
        if row.get("provider") not in NAMES or not isinstance(evidence, dict):
            continue
        if (provider and row.get("provider") != provider) or evidence.get("status") != "completed":
            continue
        local = row.get("local")
        has_code = (
            (local.get("source_files") or 0) > 0
            if isinstance(local, dict)
            else bool(evidence.get("has_content"))
        )
        if has_code:
            rows.append(row)
    return rows


def _provider(rows: Sequence[Mapping[str, Any]]) -> str:
    providers = {str(row.get("provider")) for row in rows}
    return next(iter(providers)) if len(providers) == 1 else "mixed"


def _who(provider: str) -> str:
    return NAMES.get(provider, "Azure DevOps and GitHub")


def _how(provider: str, texts: Mapping[str, str]) -> str:
    if provider in texts:
        return texts[provider]
    return " ".join(f"{NAMES[name]}: {text}" for name, text in texts.items())


def _prefix(label: str, many: bool) -> str:
    return f"In {label}: " if many else ""


def _many(hosted: Mapping[str, Any] | None) -> bool:
    return len(_scopes(hosted)) > 1


def _worst(signals: Sequence[Signal]) -> list[Signal]:
    """One signal per title across projects and repositories: the worst level wins."""
    kept: dict[str, Signal] = {}
    for signal in signals:
        if signal.title not in kept or signal.level < kept[signal.title].level:
            kept[signal.title] = signal
    return list(kept.values())


def _evidence(
    hosted: Mapping[str, Any] | None, key: str, provider: str | None = None
) -> list[tuple[Mapping[str, Any], Mapping[str, Any]]]:
    return [
        (row, row["pipeline_evidence"][key])
        for row in code_repositories(hosted, provider)
        if isinstance(row["pipeline_evidence"].get(key), dict)
    ]


_GATE_HOW = {
    "azure-devops": "On each repository's default branch, add a required Build validation policy "
    "for its main pipeline and a Minimum number of reviewers policy (at least 1, without "
    "letting authors approve their own changes); a project-level default-branch policy "
    "covers all repositories at once.",
    "github": "On each repository's default branch, add a branch ruleset (or classic branch "
    "protection) that requires a pull request with at least one approving review and the CI "
    "workflow's status checks, with no bypass for administrators; an organization ruleset "
    "covers all repositories at once.",
}
_GATE_SETTINGS = {
    "azure-devops": "branch policy settings",
    "github": "ruleset and branch-protection settings",
    "mixed": "branch policy, ruleset and branch-protection settings",
}


def _merge_gate_signal(hosted: Mapping[str, Any] | None, t: Thresholds) -> list[Signal]:
    measured = _evidence(hosted, "merge_gates")
    # GitHub marks a protected branch whose classic protection needs admin to read: its
    # settings are unknown, so it is left out of the grade, whether its rulesets look
    # complete or not (keeping only complete ones would bias the share upward).
    rows = [(row, gates) for row, gates in measured if not gates.get("classic_not_permitted")]
    unreadable = len(measured) - len(rows)
    if not rows:
        return []
    provider = _provider([row for row, _ in rows])
    total = len(rows)
    build = sum(bool(gates["build"]) for _, gates in rows)
    reviewers = sum(bool(gates["reviewers"]) for _, gates in rows)
    either = sum(bool(gates["build"] or gates["reviewers"]) for _, gates in rows)
    both = sum(bool(gates["build"] and gates["reviewers"]) for _, gates in rows)
    low, best = t.number("merge_gates.gated_share_low"), t.number("merge_gates.gated_share_best")
    detail = (
        f"Merging to the default branch requires a passing build in {build} of {total} scanned "
        f"{_who(provider)} repositories with code and a reviewer in {reviewers}. These are "
        f"{_GATE_SETTINGS[provider]}; they show what {_who(provider)} enforces, not how people "
        "behave."
        + (
            f" {unreadable} more protected GitHub default branch(es) are not counted: their "
            "classic branch-protection settings need repository admin to read."
            if unreadable
            else ""
        )
    )
    target = (
        f"At least {_share(best)} of repositories with code require both a passing build and "
        "at least one reviewer to merge to the default branch."
    )
    if both / total >= best:
        return [Signal("delivery", 5, "Every default branch requires a build and a reviewer",
                       detail, anchor=ANCHOR, target=target)]  # fmt: skip
    if either / total >= low and both / total >= low:
        return [Signal("delivery", 4, "Most default branches require a build and a reviewer",
                       detail, anchor=ANCHOR, target=target)]  # fmt: skip
    ungated = either / total < low
    gaps = tuple(
        gap for gap, count in (("checks", build), ("review", reviewers)) if count / total < best
    ) or ("checks", "review")
    return [
        Signal(
            "delivery",
            2 if ungated else 3,
            "Default branches can be changed without a required build or review"
            if ungated
            else "Merge gates on default branches are incomplete",
            detail,
            action="Require a passing build and a reviewer to merge",
            how=_how(provider, _GATE_HOW),
            effort="S",
            anchor=ANCHOR,
            target=target,
            remedy="merge-gate",
            gaps=gaps,
            provider=provider,
            examples=[
                {
                    "path": row["path"],
                    "detail": "no required build or reviewer on the default branch",
                }
                for row, gates in rows
                if not (gates["build"] or gates["reviewers"])
            ][:4],
        )
    ]


_COVERAGE_HOW = {
    "azure-devops": "Create or re-enable an Azure Pipelines definition for each listed "
    "repository, trigger it on pushes and pull requests to the default branch, and make it "
    "the required build in branch policy. Archive repositories that are no longer used.",
    "github": "Add or re-enable a GitHub Actions workflow for each listed repository that runs "
    "on pushes and pull requests to the default branch, and make its checks required in a "
    "ruleset. Archive repositories that are no longer used.",
}


def _external_checks(row: Mapping[str, Any], t: Thresholds) -> tuple[int, int] | None:
    """(merged pull requests with a passing test check, merged pull requests) when a
    repository with no workflow GitHub knows of still tested its merged pull requests (#200).

    Commit statuses and check runs posted by an outside CI system (Prow, Buildkite,
    Jenkins, CircleCI) show on pull requests but not as workflow runs. Only a check whose
    name reads as a test counts (``pull-kubernetes-e2e-gce``, ``ci/jenkins: integration``), so a CLA,
    DCO or deploy-preview status alone is not taken for CI. This is a heuristic on names.
    It needs at least ``pr_checks.min_merged`` merged pull requests, and at most
    ``pr_checks.unchecked_share_warn`` of them without a passing test check at merge."""
    evidence = row.get("pipeline_evidence") or {}
    pipelines, checks = evidence.get("pipelines"), evidence.get("pr_checks")
    if not isinstance(pipelines, dict) or not isinstance(checks, dict):
        return None
    if pipelines.get("definitions") or pipelines.get("ran_recently"):
        return None
    total = int(checks.get("into_default") or 0)
    tested = checks.get("with_passing_test_check")
    if not isinstance(tested, int) or tested <= 0 or total < t.integer("pr_checks.min_merged"):
        return None
    if (total - tested) / total > t.number("pr_checks.unchecked_share_warn"):
        return None
    return tested, total


def _external_text(rows: Sequence[Mapping[str, Any]], t: Thresholds) -> str:
    found = [pair for row in rows if (pair := _external_checks(row, t))]
    if not found:
        return ""
    checked, total = sum(c for c, _ in found), sum(n for _, n in found)
    days = t.integer("pr_checks.window_days")
    return (
        f" {len(found)} more have no workflow but run CI outside GitHub Actions: {checked} of "
        f"{total} pull requests merged into them in the last {days} days had a passing check "
        "named as a test (a commit status or check run, judged by its name), counted here as "
        "a pipeline that ran."
    )


def _coverage_signal(hosted: Mapping[str, Any] | None, t: Thresholds) -> list[Signal]:
    found = _evidence(hosted, "pipelines")
    # No known recent run and an incomplete lookup: unknown, so not judged either way.
    rows = [pair for pair in found if pair[1]["ran_recently"] or not pair[1].get("unchecked")]
    if not rows:
        return []
    unknown = len(found) - len(rows)
    provider = _provider([row for row, _ in rows])
    pipeline, definition = _TERMS[provider]
    days = t.integer("ci_runs.silent_days")
    total = len(rows)
    external = [row for row, _ in rows if _external_checks(row, t)]
    active = [row for row, facts in rows if facts["ran_recently"] > 0]
    undefined = [row for row, facts in rows if facts["definitions"] == 0 and row not in external]
    configured = [row for row in undefined if (row.get("local") or {}).get("ci_configuration")]
    quiet = [row for row, facts in rows if facts["definitions"] and not facts["ran_recently"]]
    share = (len(active) + len(external)) / total
    basis = "heuristic" if external else "measured"
    detail = (
        f"{len(active)} of {total} scanned {_who(provider)} repositories with code have a "
        f"{pipeline} that ran in the last {days} days. {len(undefined)} have no {definition}"
        + (f" (CI configuration files exist in {len(configured)} of them)" if configured else "")
        + f", and {len(quiet)} have only {pipeline}s that are disabled or have not run."
        + _external_text(external, t)
        + f" A CI file in the repository proves nothing about runs; this is what "
        f"{_who(provider)} ran."
        + (
            f" Not judged because their last-run lookup was incomplete: {unknown} more."
            if unknown
            else ""
        )
    )
    low = t.number("ci_runs.repo_active_share_low")
    best = t.number("ci_runs.repo_active_share_best")
    target = (
        f"At least {_share(best)} of repositories with code have a pipeline that ran in the last "
        f"{days} days."
    )
    if share >= best and unknown:  # not all are known, so "every repository" is not claimed
        return []
    if share >= best:
        return [Signal("delivery", 5, "Pipelines run for every repository with code", detail,
                       basis=basis, anchor=ANCHOR, target=target)]  # fmt: skip
    examples = [
        {"path": row["path"], "detail": f"CI configuration files but no {definition}"}
        for row in configured
    ] + [
        {"path": row["path"], "detail": f"{pipeline} defined but no run in {days} days"}
        for row in quiet
    ]
    return [
        Signal(
            "delivery",
            2 if share < low else 3,
            "Pipelines do not run for every repository with code",
            detail,
            basis=basis,
            action="Run CI for every repository with code",
            how=_how(provider, _COVERAGE_HOW),
            effort="M",
            anchor=ANCHOR,
            examples=(
                examples
                + [
                    {"path": r["path"], "detail": f"no {definition}"}
                    for r in undefined
                    if r not in configured
                ]
            )[:4],
            target=target,
        )
    ]


_LIVENESS_HOW = {
    "azure-devops": "For each enabled pipeline with no recent run, either disable it or fix its "
    "trigger (branch filters after a master-to-main rename, path filters, a moved YAML file) "
    "so it guards its repository again.",
    "github": "For each active workflow with no recent run, either disable or delete it, or fix "
    "its trigger (branch filters after a master-to-main rename, path filters, a schedule GitHub "
    "disabled after 60 days without repository activity) so it guards its repository again.",
}


def _unchecked_text(unchecked: int) -> str:
    if not unchecked:
        return ""
    return (
        f" The last run of {unchecked} more workflow(s) could not be looked up before collection "
        "stopped, so they are not counted either way."
    )


def _liveness_signals(hosted: Mapping[str, Any] | None, t: Thresholds) -> list[Signal]:
    many = _many(hosted)
    signals = []
    for found in _groups(hosted, "pipelines"):
        live = found.result.get("liveness") or {}
        enabled, silent = live.get("enabled") or 0, live.get("silent") or 0
        if not enabled:
            continue
        days = live.get("silent_days")
        if found.provider == "github":
            detail = _prefix(found.label, many) + (
                f"{silent} of {enabled} active workflow files have not run in {days} days "
                f"({live.get('never_ran', 0)} never ran). Disabled workflows "
                f"({live.get('disabled', 0)}) and GitHub-managed workflows "
                f"({found.result.get('github_managed_workflows', 0)}) are not counted."
            )
        else:
            detail = _prefix(found.label, many) + (
                f"{silent} of {enabled} enabled pipelines have not run in {days} days "
                f"({live.get('never_ran', 0)} never ran). Disabled pipelines "
                f"({live.get('disabled', 0)}) are not counted."
            )
        unchecked = live.get("unchecked") or 0
        detail += _unchecked_text(unchecked)
        if unchecked and not silent:  # nothing known to be silent, and not all are known
            continue
        target = f"Every enabled pipeline has run in the last {days} days."
        if not silent:
            signals.append(Signal("delivery", 5, "Every enabled pipeline has run recently",
                                  detail, anchor=ANCHOR, target=target))  # fmt: skip
            continue
        signals.append(
            Signal(
                "delivery",
                3 if silent / enabled >= t.number("ci_runs.silent_share_warn") else 4,
                "Some enabled pipelines no longer run",
                detail,
                basis="heuristic",
                action="Retire or revive silent pipelines",
                how=_LIVENESS_HOW[found.provider],
                effort="S",
                anchor=ANCHOR,
                target=target,
            )
        )
    return _worst(signals)


_HEALTH_SOURCE = {
    "azure-devops": "From Analytics, so failures deleted from the Build API are still counted.",
    "github": "From GitHub Actions run history: completed non-pull-request runs on the default "
    "branch.",
}
_GREEN_HOW = {
    "azure-devops": "Require the pipeline to pass before merge, run the same checks on pull "
    "requests, and fix or revert a red default branch before other work.",
    "github": "Make the workflow's checks required in a ruleset, run the same workflow on pull "
    "requests, and fix or revert a red default branch before other work.",
}


def _health_signals(hosted: Mapping[str, Any] | None, t: Thresholds) -> list[Signal]:
    found_all = [found for found in _groups(hosted, "pipelines") if _long_window(found.result)]
    many = _many(hosted)
    signals = []
    warn, high = (
        t.number("ci_runs.failed_share_warn"),
        t.number("ci_runs.failed_share_high"),
    )
    recovery_warn = t.number("ci_runs.recovery_days_warn")
    for found in found_all:
        label, result = found.label, found.result
        health = result.get("default_branch") or {}
        runs = health.get("runs") or 0
        if runs < t.integer("ci_runs.min_runs"):
            continue
        failed = health.get("failed_share") or 0.0
        since = (result.get("window") or {}).get("from")
        pipelines = "pipelines" if found.provider == "azure-devops" else "workflows"
        detail = _prefix(label, many) + (
            f"{runs} runs on default branches across {health.get('pipelines')} {pipelines} since "
            f"{since}: {health.get('failed')} failed ({_pct(failed)}) and "
            f"{health.get('canceled')} were canceled. {_HEALTH_SOURCE[found.provider]}"
            + _partial_span(result)
        )
        target = f"No more than {_share(warn)} of default-branch runs fail."
        if failed > warn:
            signals.append(
                Signal(
                    "delivery",
                    2 if failed > high else 3,
                    "The default branch often fails its pipeline",
                    detail,
                    action="Keep the default branch green",
                    how=_GREEN_HOW[found.provider],
                    effort="M",
                    anchor=ANCHOR,
                    target=target,
                )
            )
        else:
            signals.append(Signal("delivery", 5, "The default branch stays green", detail,
                                  anchor=ANCHOR, target=target))  # fmt: skip
        recovery = (health.get("recovery_days") or {}).get("median")
        stale = _days_since(
            health.get("oldest_unrecovered"), (result.get("window") or {}).get("to")
        )
        slow = isinstance(recovery, (int, float)) and recovery > recovery_warn
        if slow or (stale is not None and stale > recovery_warn):
            signals.append(
                Signal(
                    "delivery",
                    3,
                    "Broken default-branch builds stay broken",
                    _prefix(label, many)
                    + f"After a failed default-branch run, the median time to the pipeline's next "
                    f"success is {_days(recovery)}; {health.get('unrecovered_failures', 0)} "
                    "pipeline(s) are still failing"
                    + (f" (oldest since {health.get('oldest_unrecovered')})." if stale else "."),
                    action="Fix a red default branch the same day",
                    how="Alert the committer when the default branch fails, and fix or revert "
                    "within a working day instead of letting failures accumulate.",
                    effort="S",
                    anchor=ANCHOR,
                    target=f"A failed default-branch run is followed by a success within "
                    f"{_num(recovery_warn)} days.",
                )
            )
    return _worst(signals)


def _long_window(result: Mapping[str, Any]) -> bool:
    """Runs over a long window (Analytics or Actions history), not short Build API retention.

    GitHub sets `window.long_window` only when the span read in full is at least
    LONG_WINDOW_DAYS long, so a read that the request budget cut to a few days is not graded
    as the year's default-branch health.
    """
    return (
        bool((result.get("window") or {}).get("long_window")) or result.get("source") == "analytics"
    )


def _partial_span(result: Mapping[str, Any]) -> str:
    """The " Partial: ..." suffix naming the span a GitHub run window covers, or "" if whole."""
    window = result.get("window") or {}
    if window.get("complete") is not False:
        return ""
    truncated = window.get("truncated_days") or []
    hidden = (
        f"; in {len(truncated)} minute(s) GitHub returned only the newest 1,000 runs"
        if truncated
        else ""
    )
    if window.get("run_cap_reached"):
        return (
            f" Partial: these figures cover the newest {window.get('runs_read') or 0:,} runs over "
            f"{window.get('covered_days')} days ({window.get('from') or 'no day'} to "
            f"{window.get('to')}; run cap {window.get('run_cap') or 0:,}, --hosted-max-runs"
            f"{hidden})."
        )
    return (
        f" Partial: these figures cover {window.get('from') or 'no day'} to {window.get('to')} "
        f"({window.get('covered_days')} of the {window.get('requested_days')} requested days "
        f"read in full{hidden})."
    )


def _days_since(start: object, end: object) -> int | None:
    if not isinstance(start, str) or not isinstance(end, str):
        return None
    try:
        return (date.fromisoformat(end) - date.fromisoformat(start)).days
    except ValueError:
        return None


def _test_signals(hosted: Mapping[str, Any] | None, t: Thresholds) -> list[Signal]:
    many = _many(hosted)
    warn, high = (
        t.number("published_tests.green_fail_share_warn"),
        t.number("published_tests.green_fail_share_high"),
    )
    signals = []
    for found in _groups(hosted, "tests"):
        label, result = found.label, found.result
        rows = result.get("green_run_pipelines")
        if not isinstance(rows, list) or not rows:
            continue  # GitHub has no test-result API, so it never reaches this point
        bad = [row for row in rows if (row.get("not_passed_share") or 0) > warn]
        target = (
            f"No pipeline's successful runs carry more than {_share(warn)} of tests that did not "
            "pass."
        )
        if not bad:
            signals.append(
                Signal(
                    "testing",
                    4,
                    "Published tests pass in successful pipeline runs",
                    _prefix(label, many)
                    + f"{len(rows)} pipelines publish enough test results to judge, and none "
                    f"ran green with more than {_share(warn)} of tests not passing.",
                    anchor=ANCHOR,
                    target=target,
                )
            )
            continue
        worst = bad[0]
        signals.append(
            Signal(
                "testing",
                2 if (worst.get("not_passed_share") or 0) > high else 3,
                "Failing tests do not fail the pipeline",
                _prefix(label, many) + f"{len(bad)} of {len(rows)} pipelines with at least "
                f"{t.integer('published_tests.min_results')} test results in successful runs "
                f"reported success while more than {_share(warn)} of their tests did not pass "
                f"(worst: {_pct(worst.get('not_passed_share'))} of {worst.get('results'):,} "
                "results). Those tests are not enforced.",
                action="Make failing tests fail the pipeline",
                how="Set failTaskOnFailedTests on PublishTestResults (or remove continueOnError "
                "from the test step), fix or quarantine the failing tests, and require the "
                "pipeline in branch policy.",
                effort="M",
                anchor=ANCHOR,
                target=target,
            )
        )
    return _worst(signals)


def _approval_signals(hosted: Mapping[str, Any] | None, t: Thresholds) -> list[Signal]:
    many = _many(hosted)
    pending_warn = t.number("deploy_approvals.pending_days_warn")
    wait_warn = t.number("deploy_approvals.wait_hours_warn")
    signals = []
    for found in _groups(hosted, "approvals"):
        label, result = found.label, found.result
        oldest = (result.get("pending_age_days") or {}).get("max")
        wait = (result.get("gate_wait_hours") or {}).get("median")
        old = isinstance(oldest, (int, float)) and oldest > pending_warn
        slow = isinstance(wait, (int, float)) and wait > wait_warn
        if not (old or slow):
            continue
        if found.provider == "github":
            detail = (
                f"{result.get('pending', 0)} workflow runs are waiting for an environment "
                f"approval (oldest {_days(oldest)}); {result.get('environments_with_required_reviewers', 0)} "
                f"of {result.get('environments', 0)} environments require a reviewer. Past "
                "approval waits are not read."
            )
            how = (
                "Name at least two required reviewers (or a team) per protected environment, "
                "and replace manual approval on low-risk environments with deployment branch "
                "policies and automated checks."
            )
            target = f"No approval stays pending more than {_num(pending_warn)} days."
        else:
            detail = (
                f"{result.get('pending', 0)} approvals are pending (oldest {_days(oldest)}); "
                f"in {result.get('runs_with_approval', 0)} of {result.get('sampled_runs', 0)} "
                f"sampled runs an approval gate waited a median {_days((wait or 0) / 24)}. Run "
                "durations include these waits, so they are not build speed."
            )
            how = (
                "Name a backup approver for each environment, set an approval timeout, and "
                "replace approvals on low-risk environments with automated checks."
            )
            target = (
                f"No approval stays pending more than {_num(pending_warn)} days and the "
                f"median gate wait is {_num(wait_warn)} hours or less."
            )
        signals.append(
            Signal(
                "delivery",
                3,
                "Deployment approvals hold releases for days",
                _prefix(label, many) + detail,
                action="Shorten approval waits",
                how=how,
                effort="S",
                anchor=ANCHOR,
                target=target,
            )
        )
    return _worst(signals)


_ALERT_HOW = {
    "azure-devops": "Triage critical and high alerts first: rotate exposed secrets, upgrade "
    "vulnerable dependencies and fix flagged code, then dismiss false positives with a reason.",
    "github": "Triage critical, high and secret-scanning alerts first: revoke and rotate exposed "
    "secrets, merge Dependabot security updates or upgrade the vulnerable dependency, and fix "
    "flagged code; dismiss false positives with a reason.",
}


def _security_signals(hosted: Mapping[str, Any] | None, t: Thresholds) -> list[Signal]:
    signals = []
    for provider in NAMES:
        enabled = [
            (row, evidence)
            for row, evidence in _evidence(hosted, "advanced_security", provider)
            if evidence.get("state") == "enabled"
            and isinstance(evidence.get("alerts"), dict)
            and evidence["alerts"].get("status") in {"completed", "partial"}
        ]
        if enabled:
            signals.append(_alert_signal(provider, enabled, t))
    return _worst(signals)


def _context_text(enabled: Sequence[tuple[Mapping[str, Any], Mapping[str, Any]]]) -> str:
    """Why the alerts stay open: enforcement, Dependabot automation and age (issue #31)."""
    parts = []
    for row, evidence in enabled:
        sentences = context_sentences(evidence.get("alert_context"), evidence.get("features") or {})
        if sentences:
            label = str(row["pipeline_evidence"].get("project") or "a repository")
            parts.append(_prefix(label, len(enabled) > 1) + ". ".join(sentences) + ".")
    return "".join(" " + part for part in parts)


def _alert_signal(
    provider: str, enabled: Sequence[tuple[Mapping[str, Any], Mapping[str, Any]]], t: Thresholds
) -> Signal:
    severity: dict[str, int] = {}
    secrets = 0
    ages: list[float] = []
    examples: list[dict[str, Any]] = []
    for _, evidence in enabled:
        alerts = evidence["alerts"]
        # Triaged facts grade application code only; older facts grade every open alert.
        triaged = isinstance(alerts.get("graded_by_severity"), dict)
        counted = alerts.get("graded_by_severity" if triaged else "open_by_severity") or {}
        for name, count in counted.items():
            severity[name] = severity.get(name, 0) + int(count)
        secrets += int(alerts.get("open_secrets") or 0)
        age = alerts.get("oldest_graded_high_days" if triaged else "oldest_open_high_days")
        if isinstance(age, (int, float)):
            ages.append(float(age))
        examples.extend(alerts.get("examples") or [])
    critical, high = severity.get("critical", 0), severity.get("high", 0)
    age_warn = t.number("security_alerts.open_age_days_warn")
    oldest = max(ages) if ages else None
    sources = merge_sources(
        evidence["alerts"].get("open_by_source") or [] for _, evidence in enabled
    )
    if provider == "github":
        counts = (
            f"open alerts by source: {describe_sources(sources)}"
            if sources
            else f"{critical} open critical and {high} open high-severity Dependabot and "
            f"code-scanning alerts combined ({sum(severity.values())} open in all) and "
            f"{secrets} open secret-scanning alerts"
        )
        rest, rules = not_graded_text(sources), rules_text(sources)
        detail = (
            f"Dependabot, code scanning or secret scanning is enabled on {len(enabled)} scanned "
            f"GitHub repositories with code; {counts}"
            + (
                f". The oldest graded high-severity or secret-scanning alert is {_days(oldest)} "
                "old."
                if oldest is not None
                else "."
            )
            + (f" {rest}." if rest else "")
            + (f" {rules}." if rules else "")
            + _context_text(enabled)
        )
    else:
        detail = (
            f"Advanced Security is enabled on {len(enabled)} scanned repositories with code; they "
            f"have {critical} open critical and {high} open high-severity alerts "
            f"({sum(severity.values())} open in all)."
        )
    target = "No open critical or high-severity security alerts" + (
        ", and no open secret-scanning alerts." if provider == "github" else "."
    )
    if not (critical or high or secrets):
        return Signal("security", 4, "No open high-severity security alerts", detail,
                      anchor=ANCHOR, target=target)  # fmt: skip
    stale = oldest is not None and oldest > age_warn
    return Signal(
        "security",
        2 if critical or secrets or stale else 3,
        "Open critical or high-severity security alerts",
        detail,
        action=action_title(sources) if sources else "Resolve open security alerts",
        how=alert_how(sources) if sources else _ALERT_HOW[provider],
        effort="M",
        anchor=ANCHOR,
        target=target,
        examples=top_examples(examples)[:4],
    )


_FEATURE_LABELS = {
    "dependabot_alerts": "Dependabot alerts",
    "secret_scanning": "secret scanning",
    "code_scanning": "code scanning",
}


def _feature_adoption_text(
    adoption: Mapping[str, Sequence[int]], judged: Mapping[str, Sequence[int]]
) -> str:
    """Where each feature is on (every readable repository), apart from where it is graded.

    Never an "N of 0": a feature no repository is judged on is said to be not graded, and why;
    one no repository could read is said to be not readable.
    """
    on_text = []
    for index, (name, label) in enumerate(_FEATURE_LABELS.items()):
        on, readable = adoption[name]
        verb = "are" if name == "dependabot_alerts" else "is"
        if not readable:
            on_text.append(f"{label} {verb} not readable with this token")
        else:
            on_text.append(f"{label} {verb + ' on ' if index == 0 else ''}in {on} of {readable}")
    notes = []
    for name, label in _FEATURE_LABELS.items():
        on, count = judged[name]
        readable = adoption[name][1]
        if not readable or count == readable:
            continue
        notes.append(
            f"{label} is not graded here (private repositories need GitHub "
            f"{'Secret Protection' if name == 'secret_scanning' else 'Code Security'})"
            if count == 0
            else f"{label} is graded in the {count} public repositories only, on in {on}"
        )
    text = "where the setting is readable, " + ", ".join(on_text[:-1]) + " and " + on_text[-1] + "."
    return text + (" " + _sentence_case("; ".join(notes)) + "." if notes else "")


def _sentence_case(text: str) -> str:
    return text[:1].upper() + text[1:]


def _github_feature_signal(hosted: Mapping[str, Any] | None) -> list[Signal]:
    """GitHub's free scanners: all three on public repositories, Dependabot alerts on private."""
    rows = [
        (row, evidence)
        for row, evidence in _evidence(hosted, "advanced_security", "github")
        if isinstance(evidence.get("features"), dict)
    ]
    judged = on = 0
    # Per feature: [on, readable] over every repository (adoption) and over the judged ones.
    adoption = {name: [0, 0] for name in _FEATURE_LABELS}
    counts = {name: [0, 0] for name in _FEATURE_LABELS}
    examples = []
    for row, evidence in rows:
        features = evidence["features"]
        names = (
            ("dependabot_alerts",)
            if evidence.get("visibility") == "private"
            else ("dependabot_alerts", "secret_scanning", "code_scanning")
        )
        off_here = []
        for name in _FEATURE_LABELS:
            status = features.get(name)
            if status not in {"enabled", "not_enabled", "not_configured"}:
                continue  # not permitted or unknown: never judged, adoption not known
            adoption[name][1] += 1
            adoption[name][0] += status == "enabled"
            if name not in names:
                continue  # private repositories are not judged on the paid features
            judged += 1
            counts[name][1] += 1
            if status == "enabled":
                on += 1
                counts[name][0] += 1
            else:
                off_here.append(name.replace("_", " "))
        if off_here:
            examples.append({"path": row["path"], "detail": "off: " + ", ".join(off_here)})
    if not judged:
        return []
    detail = (
        f"Across {len(rows)} scanned GitHub repositories with code, "
        + _feature_adoption_text(adoption, counts)
        + " All three are free for public repositories; private repositories are judged on "
        "Dependabot alerts only, because the other two need GitHub Secret Protection or Code "
        "Security. Off means GitHub reports the feature disabled or not set up, which is not "
        "the same as zero alerts."
    )
    target = (
        "Dependabot alerts, secret scanning and code scanning are on for every public repository "
        "with code, and Dependabot alerts for every private one."
    )
    if on == judged:
        return [Signal("security", 5, "Free GitHub security features are on", detail,
                       anchor=ANCHOR, target=target)]  # fmt: skip
    return [
        Signal(
            "security",
            2 if on == 0 else 3,
            "GitHub security features are off"
            if on == 0
            else "Some free GitHub security features are off",
            detail,
            action="Turn on GitHub's free security features",
            how="In each repository's Settings > Code security, enable Dependabot alerts and "
            "security updates, secret scanning with push protection, and code scanning default "
            "setup (CodeQL); an organization can apply one security configuration to every "
            "repository.",
            effort="S",
            anchor=ANCHOR,
            target=target,
            examples=examples[:4],
        )
    ]


def change_path_text(hosted: Mapping[str, Any] | None, t: Thresholds) -> str:
    """Says what share of default-branch changes the pull-request figures describe.

    Empty when no repository could be measured.
    """
    rows = []
    for row in code_repositories(hosted, "github"):
        evidence = row["pipeline_evidence"]
        for key in ("pr_checks", "reviews"):
            path = (evidence.get(key) or {}).get("change_path") or {}
            if path.get("status") == "measured":
                rows.append((path, evidence.get("merge_gates")))
                break
    if not rows:
        return ""
    total = sum(path["mainline_commits"] for path, _ in rows)
    through = sum(path["through_pull_requests"] for path, _ in rows)
    share = through / total
    text = (
        f" {through:,} of {total:,} first-parent commits on the default branch in the last "
        f"{rows[0][0]['window_days']} days ({_pct(share)}) arrived through a merged pull request"
    )
    if share >= t.number("pr_checks.pull_request_share_low"):
        return text + "."
    text += (
        ", so the pull-request figures describe a minority path: most changes reach the default "
        "branch without a pull request, and neither review nor pull-request checks apply to them."
    )
    gates = [found for _, found in rows if isinstance(found, dict)]
    if not gates:
        return text
    bypass = [gate["admins_enforced"] for gate in gates if gate.get("admins_enforced") is not None]
    return (
        text + f" Branch protection requires checks in {sum(bool(g.get('build')) for g in gates)} "
        f"and reviewers in {sum(bool(g.get('reviewers')) for g in gates)} of {len(gates)} "
        "repositories; "
        + (
            f"administrators can bypass it in {sum(not on for on in bypass)} of the {len(bypass)} "
            "where that is readable."
            if bypass
            else "whether administrators can bypass it is not readable with this token."
        )
    )


def _pr_check_signal(hosted: Mapping[str, Any] | None, t: Thresholds) -> list[Signal]:
    rows = _evidence(hosted, "pr_checks", "github")
    total = sum(int(facts.get("into_default") or 0) for _, facts in rows)
    if not rows or total < t.integer("pr_checks.min_merged"):
        return []
    passed = sum(int(facts.get("passed") or 0) for _, facts in rows)
    failing = sum(int(facts.get("failing") or 0) for _, facts in rows)
    none = sum(int(facts.get("no_checks") or 0) for _, facts in rows)
    pending = sum(int(facts.get("not_completed_at_merge") or 0) for _, facts in rows)
    share = (total - passed) / total
    warn, high = (
        t.number("pr_checks.unchecked_share_warn"),
        t.number("pr_checks.unchecked_share_high"),
    )
    days = t.integer("pr_checks.window_days")
    detail = (
        f"Of {total} pull requests merged into default branches in the last {days} days, "
        f"{passed} had passing checks at merge, {failing} merged with failing checks, {none} had "
        f"no checks and {pending} merged before their checks finished ({_pct(share)} without "
        "passing checks). Judged on each pull request's last commit at the merge time."
        + change_path_text(hosted, t)
    )
    target = f"No more than {_share(warn)} of merged pull requests lack passing checks at merge."
    if share <= warn:
        return [Signal("delivery", 5, "Merged pull requests passed their checks", detail,
                       anchor=ANCHOR, target=target)]  # fmt: skip
    return [
        Signal(
            "delivery",
            2 if share > high else 3,
            "Pull requests merge without passing checks",
            detail,
            action="Require passing checks before merge",
            how="Add the CI workflow's jobs as required status checks in a ruleset on the "
            "default branch, so a pull request cannot merge while checks fail, are missing or "
            "are still running; approve workflow runs for fork pull requests before merging.",
            effort="S",
            anchor=ANCHOR,
            target=target,
            remedy="merge-gate",
            gaps=("checks",),
            provider="github",
            examples=[
                {
                    "path": row["path"],
                    "detail": f"{_pct(facts.get('unchecked_share'))} of merged pull requests "
                    "without passing checks",
                }
                for row, facts in rows
                if (facts.get("unchecked_share") or 0) > warn
            ][:4],
        )
    ]


def _review_concern_signal(hosted: Mapping[str, Any] | None, t: Thresholds) -> list[Signal]:
    rows = _evidence(hosted, "reviews", "github")
    merged = sum(int(facts.get("merged") or 0) for _, facts in rows)
    if not rows or merged < t.integer("pr_checks.min_merged"):
        return []
    concern = sum(int(facts.get("open_concern") or 0) for _, facts in rows)
    requested = sum(int(facts.get("merged_with_changes_requested") or 0) for _, facts in rows)
    warn = t.number("review_concerns.share_warn")
    if concern / merged <= warn:
        return []  # settled concerns say nothing about review depth; no positive grade
    return [
        Signal(
            "delivery",
            3,
            "Pull requests merge with open review concerns",
            f"{concern} of {merged} pull requests merged into default branches in the last "
            f"{t.integer('pr_checks.window_days')} days ({_pct(concern / merged)}) merged while "
            f"a reviewer's last review requested changes ({requested}) or a review thread was "
            "unresolved." + change_path_text(hosted, t),
            action="Settle review concerns before merging",
            how="Turn on 'Require conversation resolution before merging' and 'Dismiss stale "
            "pull request approvals' in the default-branch ruleset, and ask for a re-review "
            "instead of merging past a change request.",
            effort="S",
            anchor=ANCHOR,
            target=f"No more than {_share(warn)} of merged pull requests merge with a change "
            "request or an unresolved thread.",
        )
    ]


def pipeline_signals(
    hosted: Mapping[str, Any] | None, thresholds: Thresholds | None = None
) -> list[Signal]:
    """Graded signals from the Azure DevOps and GitHub groups that returned data."""
    if not _has_section(hosted):
        return []
    t = thresholds or default_thresholds()
    builders: tuple[Callable[[], list[Signal]], ...] = (
        lambda: _merge_gate_signal(hosted, t),
        lambda: _coverage_signal(hosted, t),
        lambda: _liveness_signals(hosted, t),
        lambda: _health_signals(hosted, t),
        lambda: _pr_check_signal(hosted, t),
        lambda: _review_concern_signal(hosted, t),
        lambda: _test_signals(hosted, t),
        lambda: _approval_signals(hosted, t),
        lambda: _security_signals(hosted, t),
        lambda: _github_feature_signal(hosted),
    )
    return [signal for build in builders for signal in build()]


def annotate_ci_evidence(
    signals: Sequence[Signal], hosted: Mapping[str, Any] | None, thresholds: Thresholds | None
) -> None:
    """Put the hosted run evidence next to the static CI-configuration finding."""
    from codespyglass.renderers.priority_dashboard import priority_anchor

    rows = _evidence(hosted, "pipelines")
    if not rows:
        return
    provider = _provider([row for row, _ in rows])
    pipeline = _TERMS[provider][0]
    t = thresholds or default_thresholds()
    days = t.integer("ci_runs.silent_days")
    active = sum(facts["ran_recently"] > 0 for _, facts in rows)
    external = [row for row, _ in rows if _external_checks(row, t)]
    shows = "shows" if provider != "mixed" else "show"
    note = (
        f" {_who(provider)} {shows} {pipeline}s that ran in the last {days} days for {active} of "
        f"{len(rows)} scanned repositories with code; see the pipeline evidence under How the "
        "team works." + _external_text(external, t)
    )
    # Every repository with code shows CI that ran, some of it outside GitHub Actions, so
    # "no CI configuration was found" is not evidence of missing automation (#200).
    all_run = bool(external) and active + len(external) == len(rows)
    anchor = priority_anchor(CI_EVIDENCE)
    for signal in signals:
        if signal.anchor == anchor and all_run and signal.detail.startswith(NO_CI_CONFIG):
            signal.level = max(signal.level, 4)
            signal.basis = "heuristic"
            signal.detail = (
                "No CI configuration was found in the checked scope, but CI runs outside it: "
                "the evidence below shows passing checks named as tests on merged pull "
                "requests. Pass rates and "
                "enforced branch checks are judged under the pull-request and merge-gate "
                "signals."
            )
        if signal.anchor == anchor and note not in signal.detail:
            signal.detail += note


def _grant(provider: str, scope: str) -> str:
    if provider == "github" and "read:project" in scope:
        return f" Grant {scope} to collect it (classic token: gh auth refresh -s read:project)."
    return f" Grant {scope} to collect it."


def _reduced_pages(result: Mapping[str, Any]) -> str:
    """The lists a group read with a smaller page size, e.g. "merged pull requests 50 to 12
    per page", or "" when none was reduced."""
    rows = result.get("page_size_reductions")
    parts = [
        f"{row.get('listing')} {row.get('initial_page_size')} to {row.get('final_page_size')} "
        "per page" + (_still(row.get("last_cause")) if row.get("floor_reached") else "")
        for row in (rows if isinstance(rows, list) else [])
        if isinstance(row, dict)
    ]
    return "; ".join(parts)


_CONNECTION_CAUSE = "a connection failure"
_MALFORMED_CAUSE = "a malformed response"


def _still(cause: object) -> str:
    """What a list was still doing at its smallest page size."""
    if cause == _CONNECTION_CAUSE:
        return " (the connection still failing at that size)"
    return " (still timing out at that size)"


def _reduction_causes(rows: Sequence[Any]) -> str:
    """What made GitHub's lists shrink, e.g. "timed out or returned malformed responses"."""
    causes = {row.get("last_cause") for row in rows if isinstance(row, dict)}
    words = []
    if causes - {_CONNECTION_CAUSE, _MALFORMED_CAUSE}:
        words.append("timed out")
    if _CONNECTION_CAUSE in causes:
        words.append("dropped the connection")
    if _MALFORMED_CAUSE in causes:
        words.append("returned malformed responses")
    return " or ".join(words) or "timed out"


def unmeasured_notes(hosted: Mapping[str, Any] | None) -> list[str]:
    """Delivery-evidence groups that were not collected, with the permission that would enable them."""
    notes: dict[str, None] = {}
    for provider, scope in _scopes(hosted):
        for group, result in (scope.get("groups") or {}).items():
            if not isinstance(result, dict):
                continue
            title = (
                _GROUP_NAMES.get(group, group)
                if provider == "azure-devops"
                else str(result.get("title") or group)
            )
            name = NAMES[provider]
            missing = result.get("missing_scope")
            if result.get("status") == "unavailable":
                notes[
                    f"{title} ({name}): {result.get('reason')}"
                    + (_grant(provider, missing) if missing else "")
                ] = None
            elif result.get("status") == "skipped":
                notes[f"{title} ({name}) was skipped: {result.get('reason')}"] = None
            elif result.get("status") == "partial" and result.get("reason"):
                notes[
                    f"{title} ({name}) is partial: {result['reason']}"
                    + (_grant(provider, missing) if missing and provider == "github" else "")
                ] = None
            reduced = _reduced_pages(result)
            if reduced and result.get("status") in {"completed", "partial"}:
                what = _reduction_causes(result["page_size_reductions"])
                notes[f"{title} ({name}) was read with smaller pages after {name} {what}: "
                      f"{reduced}."] = None  # fmt: skip
    if any(
        isinstance(row.get("pipeline_evidence"), dict)
        and row["pipeline_evidence"].get("status") == "not_requested"
        for row in (hosted or {}).get("repositories") or []
    ):
        notes[
            "Merge gates, workflow runs, checks at merge and security features (GitHub): not "
            "requested (--hosted-signals none)."
        ] = None
    return list(notes)


def pipeline_tiles(
    hosted: Mapping[str, Any] | None, thresholds: Thresholds | None = None
) -> list[dict[str, Any]]:
    """Informational tiles for How the team works; one project's or repository's numbers each."""
    t = thresholds or default_thresholds()
    tiles: list[dict[str, Any]] = []
    many = _many(hosted)
    for found in _groups(hosted, "branch-policies"):
        tiles.append(
            _ado_gate_tile(found, hosted, many)
            if found.provider == "azure-devops"
            else _github_gate_tile(found, many)
        )
    for found in _groups(hosted, "pipelines"):
        tiles.append(
            _ado_liveness_tile(found, many)
            if found.provider == "azure-devops"
            else _github_liveness_tile(found, many)
        )
        tiles.append(_health_tile(found, many, t))
    for found in _groups(hosted, "pr-checks"):
        tiles.append(_github_checks_tile(found, many))
    for found in _groups(hosted, "tests"):
        tiles.append(
            _ado_tests_tile(found, many, t)
            if found.provider == "azure-devops"
            else _github_tests_tile(found, many)
        )
    for found in _groups(hosted, "approvals"):
        if found.provider == "azure-devops":
            tiles.append(_ado_approvals_tile(found, hosted, many, t))
        elif found.result.get("applicable") or found.result.get("pending"):
            tiles.append(_github_approvals_tile(found, many))
    for found in _groups(hosted, "deploys"):
        tiles.append(
            _ado_deploys_tile(found, many)
            if found.provider == "azure-devops"
            else _github_deploys_tile(found, many)
        )
    for found in _groups(hosted, "advanced-security"):
        tiles.append(
            _ado_security_tile(found, many)
            if found.provider == "azure-devops"
            else _github_security_tile(found, many)
        )
    for found in _groups(hosted, "projects"):
        tiles.append(_github_projects_tile(found, many))
    for found in _groups(hosted, "governance"):
        tiles.append(_github_governance_tile(found, many))
    return tiles


def _tile(
    identifier: str, title: str, value: str, detail: str, tone: str, basis: str
) -> dict[str, Any]:
    return {"id": identifier, "title": title, "value": value, "detail": detail, "tone": tone,
            "basis": basis}  # fmt: skip


def _ado_gate_tile(found: Found, hosted: Mapping[str, Any] | None, many: bool) -> dict[str, Any]:
    label, result = found.label, found.result
    gates = [
        row["pipeline_evidence"]["merge_gates"]
        for row in code_repositories(hosted, "azure-devops")
        if row["pipeline_evidence"].get("project") == label
        and isinstance(row["pipeline_evidence"].get("merge_gates"), dict)
    ]
    build = sum(bool(g["build"]) for g in gates)
    approvers = [g["minimum_approvers"] for g in gates if g.get("minimum_approvers")]
    return _tile(
        "ado-merge-gates",
        "Merge gates",
        f"{build} of {len(gates)} require a build",
        _prefix(label, many)
        + f"{sum(bool(g['reviewers']) for g in gates)} of {len(gates)} scanned repositories "
        "with code require a reviewer"
        + (f" (at least {min(approvers)} approver(s))" if approvers else "")
        + f". Project-wide, builds are required on {result.get('build_required_any_size')} of "
        f"{result.get('repositories_with_default_branch')} default branches and on "
        f"{result.get('build_required')} of {result.get('repositories_with_content')} "
        f"repositories with content; reviewers on {result.get('reviewers_required_any_size')}.",
        "good" if gates and build == len(gates) else "warn" if build else "bad",
        "measured",
    )


def _github_gate_tile(found: Found, many: bool) -> dict[str, Any]:
    result = found.result
    gates = result.get("merge_gates") or {}
    required = [
        text
        for key, text in (("build", "status checks"), ("reviewers", "an approving review"),
                          ("code_owner_review", "code-owner review"),
                          ("conversation_resolution", "resolved conversations"),
                          ("signed_commits", "signed commits"), ("linear_history", "linear history"))
        if gates.get(key)
    ]  # fmt: skip
    classic = {
        "protected": "classic branch protection is on",
        "not_protected": "no classic branch protection",
        "not_permitted": "classic protection details need repository admin",
    }.get(str(result.get("classic_protection")), "classic protection unknown")
    admins = gates.get("admins_enforced")
    if gates.get("classic_not_permitted"):
        return _tile(
            "gh-merge-gates",
            "Merge gates",
            "Protected; settings not readable",
            _prefix(found.label, many)
            + f"The default branch is protected, with {result.get('ruleset_rules', 0)} active "
            "ruleset rule(s)"
            + (f"; visible requirements: {', '.join(required)}" if required else "")
            + ". Its classic branch-protection settings need repository admin to read, so "
            "the full set of required checks and reviews is unknown and not graded.",
            "neutral",
            "measured",
        )
    return _tile(
        "gh-merge-gates",
        "Merge gates",
        "Requires " + " and ".join(required[:2]) if required else "No required checks or reviews",
        _prefix(found.label, many)
        + f"{result.get('ruleset_rules', 0)} active ruleset rule(s) and {classic} on the default "
        "branch"
        + (f"; it requires {', '.join(required)}" if required else "")
        + (
            f" (at least {gates['minimum_approvers']} approval(s))"
            if gates.get("minimum_approvers")
            else ""
        )
        + (
            "; administrators are included"
            if admins is True
            else "; administrators may bypass"
            if admins is False
            else ""
        )
        + ". Configuration, not proof that every merge was checked.",
        "good" if gates.get("build") and gates.get("reviewers") else "warn" if required else "bad",
        "measured",
    )


def _ado_liveness_tile(found: Found, many: bool) -> dict[str, Any]:
    result = found.result
    live = result.get("liveness") or {}
    kinds = result.get("process_types") or {}
    kind_text = (
        f" ({kinds.get('yaml', 0)} YAML, {kinds.get('classic', 0)} classic)" if kinds else ""
    )
    return _tile(
        "ado-ci-liveness",
        "CI pipelines",
        f"{live.get('ran_within_90_days', 0)} of {live.get('enabled', 0)} ran in 90 days",
        _prefix(found.label, many)
        + f"{live.get('definitions', 0)} pipeline definitions{kind_text} on "
        f"{result.get('repositories_with_pipelines', 0)} repositories; "
        f"{live.get('ran_within_30_days', 0)} enabled pipelines ran in the last 30 days and "
        f"{live.get('never_ran', 0)} never ran; disabled: {live.get('disabled', 0)}. "
        f"{result.get('pull_request_runs', 0)} of {result.get('runs', 0)} runs in the window "
        "were pull-request validation runs.",
        "good" if not live.get("silent") else "warn",
        "measured",
    )


def _github_liveness_tile(found: Found, many: bool) -> dict[str, Any]:
    result = found.result
    live = result.get("liveness") or {}
    queue = (result.get("queue_seconds") or {}).get("median")
    duration = (result.get("run_seconds") or {}).get("median")
    retention = result.get("log_retention_days")
    return _tile(
        "gh-ci-liveness",
        "CI workflows",
        f"{live.get('ran_within_90_days', 0)} of {live.get('enabled', 0)} ran in 90 days",
        _prefix(found.label, many)
        + f"{live.get('definitions', 0)} workflow files ({live.get('disabled', 0)} disabled, "
        f"{live.get('never_ran', 0)} never ran{unchecked_text(live.get('unchecked') or 0)}) and "
        f"{result.get('github_managed_workflows', 0)} "
        f"GitHub-managed workflow(s). {result.get('runs', 0)} runs since "
        f"{(result.get('window') or {}).get('from') or 'the window start'}, "
        f"{result.get('pull_request_runs', 0)} of them for pull requests; median queue "
        f"{_seconds(queue)} and run {_seconds(duration)}"
        + (f"; logs are kept {retention} days" if retention else "")
        + ".",
        "warn" if live.get("silent") else "neutral" if live.get("unchecked") else "good",
        "measured",
    )


def _seconds(value: object) -> str:
    if not isinstance(value, (int, float)):
        return "unknown"
    return f"{round(value)} s" if value < 120 else f"{round(value / 60)} min"


def _health_tile(found: Found, many: bool, t: Thresholds) -> dict[str, Any]:
    label, result = found.label, found.result
    identifier = "ado-default-branch" if found.provider == "azure-devops" else "gh-default-branch"
    health = result.get("default_branch") or {}
    runs = health.get("runs") or 0
    failed = health.get("failed_share")
    counts = f"{health.get('failed', 0)} failed, {health.get('canceled', 0)} canceled"
    if not _long_window(result) and found.provider == "github":
        # Collection stopped after a short span: a share over a few days is not the year's
        # default-branch health, so it is reported without a grade.
        window = result.get("window") or {}
        flag = "--hosted-max-runs" if window.get("run_cap_reached") else "--hosted-max-requests"
        return {
            "id": identifier,
            "title": "Default branch health",
            "value": "Not graded (short span)",
            "detail": _prefix(label, many)
            + f"Workflow runs were read in full only from {window.get('from') or 'no day'} to "
            f"{window.get('to')} ({window.get('covered_days', 0)} of the "
            f"{window.get('requested_days')} requested days) before collection stopped: {runs} "
            f"default-branch runs, {counts}. A span shorter than {LONG_WINDOW_DAYS} days is not "
            f"graded as default-branch health; rerun with a larger {flag}.",
            "tone": "neutral",
            "basis": "measured",
        }
    if not _long_window(result):
        # The Build API deletes most runs after 10 to 30 days but keeps a few per branch for
        # longer, so neither a window start nor a share would mean anything.
        return {
            "id": identifier,
            "title": "Default branch health",
            "value": f"{runs} retained runs" if runs else "No retained default-branch runs",
            "detail": _prefix(label, many)
            + f"Analytics was not available, so only the default-branch runs the Build API still "
            f"keeps were read ({counts}). It deletes most runs after 10 to 30 days, failures "
            "included, so this is not a pass rate.",
            "tone": "neutral",
            "basis": "measured",
        }
    window = result.get("window") or {}
    months = health.get("months") or []
    per_month = round(runs / len(months)) if months else 0
    recovery = (health.get("recovery_days") or {}).get("median")
    source = (
        "From Analytics, which keeps runs the Build API deletes."
        if found.provider == "azure-devops"
        else "From GitHub Actions run history (non-pull-request runs)."
    )
    return {
        "id": identifier,
        "title": "Default branch health",
        "value": f"{_pct(failed)} of runs failed" if runs else "No default-branch runs",
        "detail": _prefix(label, many)
        + f"{runs} runs on default branches since {window.get('from') or 'the window start'} "
        f"(about {per_month} a month in active months): {counts}"
        + (
            f"; median time from a failure to the next success {_days(recovery)}"
            if recovery is not None
            else ""
        )
        + f". {source}"
        + _partial_span(result),
        "tone": "neutral"
        if not runs
        else "warn"
        if (failed or 0) > t.number("ci_runs.failed_share_warn")
        else "good",
        "basis": "measured",
    }


def _change_path_note(path: Mapping[str, Any]) -> str:
    if path.get("status") == "measured":
        return (
            f" {path['through_pull_requests']:,} of {path['mainline_commits']:,} default-branch "
            f"commits ({_pct(path['share'])}) arrived through a merged pull request."
        )
    if path.get("reason"):
        return f" The share of changes that use pull requests is unknown: {path['reason']}."
    return ""


def _github_checks_tile(found: Found, many: bool) -> dict[str, Any]:
    result = found.result
    total = result.get("into_default") or 0
    apps = ", ".join(result.get("check_apps") or {}) or "none"
    return _tile(
        "gh-pr-checks",
        "Checks at merge",
        f"{result.get('passed', 0)} of {total} merged with passing checks"
        if total
        else "No merged pull requests",
        _prefix(found.label, many)
        + f"In the last {result.get('window_days')} days: {result.get('failing', 0)} merged with "
        f"failing checks, {result.get('no_checks', 0)} with no checks and "
        f"{result.get('not_completed_at_merge', 0)} before checks finished; "
        f"{result.get('fork_merged', 0)} came from forks. Check apps seen: {apps}."
        + _change_path_note(result.get("change_path") or {}),
        "neutral" if not total else "good" if result.get("passed") == total else "warn",
        "measured",
    )


def _ado_tests_tile(found: Found, many: bool, t: Thresholds) -> dict[str, Any]:
    result = found.result
    rows = result.get("green_run_pipelines")
    warn = t.number("published_tests.green_fail_share_warn")
    bad = (
        sum((row.get("not_passed_share") or 0) > warn for row in rows)
        if isinstance(rows, list)
        else None
    )
    return _tile(
        "ado-tests",
        "Published test results",
        f"{result.get('pipelines_publishing', 0)} pipelines publish tests",
        _prefix(found.label, many) + f"{result.get('results', 0):,} results in the last year, "
        f"{_pct(result.get('pass_share'))} passed; last published "
        f"{result.get('last_publish') or 'never'}. "
        + (
            f"{bad} pipeline(s) ran green with more than {_share(warn)} of tests not passing."
            if bad is not None
            else "Whether failing tests ran in green runs needs Test Management (Read)."
        ),
        "bad" if bad else "neutral" if bad is None else "good",
        "measured",
    )


def _github_tests_tile(found: Found, many: bool) -> dict[str, Any]:
    result = found.result
    commits = result.get("default_branch_commits") or 0
    apps = ", ".join(result.get("coverage_apps") or []) or "none"
    return _tile(
        "gh-tests",
        "Test evidence in checks",
        f"{result.get('commits_with_test_check', 0)} of {commits} commits ran a test check",
        _prefix(found.label, many)
        + f"Default-branch commits of the last {result.get('window_days')} days with a check "
        f"named like a test: {result.get('commits_with_test_check', 0)} of {commits}; "
        f"{result.get('test_checks_failed', 0)} of {result.get('test_checks', 0)} such checks "
        f"failed. {result.get('merged_with_passing_test_check', 0)} of "
        f"{result.get('merged_pull_requests', 0)} merged pull requests passed a test check. "
        f"Coverage apps: {apps}; test or coverage report artifacts: "
        f"{result.get('report_artifacts', 0)}. GitHub has no test-result API, so no pass rate.",
        "neutral",
        "heuristic",
    )


def _ado_approvals_tile(
    found: Found, hosted: Mapping[str, Any] | None, many: bool, t: Thresholds
) -> dict[str, Any]:
    result = found.result
    wait = result.get("gate_wait_hours") or {}
    runs = next((f.result for f in _groups(hosted, "pipelines") if f.label == found.label), {})
    return _tile(
        "ado-approvals",
        "Deployment approvals",
        f"{result.get('pending', 0)} pending",
        _prefix(found.label, many)
        + f"Oldest pending {_days((result.get('pending_age_days') or {}).get('max'))}. "
        f"Approval gates appeared in {result.get('runs_with_approval', 0)} of "
        f"{result.get('sampled_runs', 0)} sampled runs and waited a median "
        f"{_days((wait.get('median') or 0) / 24) if wait.get('count') else 'unknown'}. "
        + (
            f"{runs.get('runs_over_24_hours', 0)} of {runs.get('runs', 0)} runs took over 24 "
            "hours including these waits, so run duration is not build speed."
            if runs
            else "Run durations include these waits and are not build speed."
        ),
        "warn"
        if (wait.get("median") or 0) > t.number("deploy_approvals.wait_hours_warn")
        else "neutral",
        "measured",
    )


def _github_approvals_tile(found: Found, many: bool) -> dict[str, Any]:
    result = found.result
    return _tile(
        "gh-approvals",
        "Deployment approvals",
        f"{result.get('pending', 0)} waiting",
        _prefix(found.label, many) + f"{result.get('environments', 0)} environments; "
        f"{result.get('environments_with_required_reviewers', 0)} require a reviewer and "
        f"{result.get('environments_with_wait_timer', 0)} have a wait timer. Oldest run waiting "
        f"for approval: {_days((result.get('pending_age_days') or {}).get('max'))}.",
        "neutral",
        "measured",
    )


def _ado_deploys_tile(found: Found, many: bool) -> dict[str, Any]:
    result = found.result
    windows = result.get("windows") or {}
    ninety = windows.get("last_90_days") or {}
    return _tile(
        "ado-deploys",
        "Deploy cadence (estimate)",
        f"about {result.get('deploy_days_per_week_90_days', 0)} deploy days a week",
        _prefix(found.label, many)
        + f"{ninety.get('runs', 0)} runs with a succeeded deploy task on {ninety.get('days', 0)} "
        f"days in the last 90 days; {(windows.get('last_365_days') or {}).get('runs', 0)} in "
        "a year. Based on Microsoft deploy task names; script deploys are missed and the "
        "target environment is unknown.",
        "neutral",
        "heuristic",
    )


def _github_deploys_tile(found: Found, many: bool) -> dict[str, Any]:
    result = found.result
    windows = result.get("windows") or {}
    ninety = windows.get("last_90_days") or {}
    releases = result.get("releases") or {}
    if result.get("deployments"):
        value = f"about {result.get('deploy_days_per_week_90_days', 0)} deploy days a week"
        text = (
            f"{ninety.get('runs', 0)} deployment records on {ninety.get('days', 0)} days in the "
            f"last 90 days across {result.get('environments', 0)} environments "
            f"({_pct(result.get('production_like_share'))} to production-like ones). "
        )
    else:
        value = "No deployment records"
        text = "GitHub holds no deployment records, so deploys (if any) happen outside it. "
    return _tile(
        "gh-deploys",
        "Deploy and release cadence (estimate)",
        value,
        _prefix(found.label, many)
        + text
        + f"Published releases: {releases.get('last_90_days', 0)} in 90 days, "
        f"{releases.get('last_365_days', 0)} in a year; latest {releases.get('latest') or 'none'}. "
        "A deployment record is a request, not a confirmed success.",
        "neutral",
        "heuristic",
    )


def _ado_security_tile(found: Found, many: bool) -> dict[str, Any]:
    result = found.result
    enabled = result.get("enabled") or 0
    return _tile(
        "ado-advanced-security",
        "Advanced Security",
        f"Enabled on {enabled} of {result.get('repositories_known', 0)}"
        if enabled
        else "Not enabled",
        _prefix(found.label, many)
        + (
            "Secret, dependency and code-scanning alerts are counted for enabled repositories only."
            if enabled
            else "GitHub Advanced Security for Azure DevOps is off for every repository in "
            "the project, so it reports no alerts. That is not the same as zero findings."
        ),
        "neutral",
        "measured",
    )


_FEATURE_WORDS = {
    "enabled": "on",
    "not_enabled": "off",
    "not_configured": "not set up",
    "not_permitted": "not readable with this token",
    "unknown": "not visible (admin only)",
    "not_read": "not read (collection stopped)",
}


def _github_security_tile(found: Found, many: bool) -> dict[str, Any]:
    result = found.result
    features = result.get("features") or {}
    alerts = result.get("alerts") or {}
    on = [name for name, state in features.items() if state == "enabled"]
    text = "; ".join(
        f"{name.replace('_', ' ')} {_FEATURE_WORDS.get(str(state), str(state))}"
        for name, state in features.items()
    )
    return _tile(
        "gh-security",
        "GitHub security features",
        f"{len(on)} of {len(features)} on" if features else "Unknown",
        _prefix(found.label, many)
        + f"{text}."
        + (_open_alerts_text(alerts) if alerts else " Off is not the same as zero alerts.")
        + "".join(f" {text}." for text in context_sentences(result.get("alert_context"), features)),
        "neutral",
        "measured",
    )


def _open_alerts_text(alerts: Mapping[str, Any]) -> str:
    """Open alerts per source; a combined count is only ever given as a labelled total."""
    sources = alerts.get("open_by_source")
    if isinstance(sources, list) and sources:
        rest = not_graded_text(sources)
        return f" Open alerts by source: {describe_sources(sources)}." + (
            f" {rest}." if rest else ""
        )
    severity = alerts.get("open_by_severity") or {}
    return (
        f" Open Dependabot and code-scanning alerts combined: {severity_text(severity)} "
        f"({sum(severity.values())} in all); {alerts.get('open_secrets') or 0} open "
        "secret-scanning alerts."
    )


def _github_projects_tile(found: Found, many: bool) -> dict[str, Any]:
    result = found.result
    milestones = result.get("milestones") or {}
    boards = result.get("project_boards") or {}
    if boards.get("status") == "completed":
        statuses = boards.get("by_status") or {}
        board_text = (
            f"{boards.get('linked', 0)} linked project(s), {boards.get('items_read', 0)} items"
            + (
                f" of {boards['items_total']}"
                if (boards.get("items_total") or 0)
                > boards.get("items_read", 0) + boards.get("items_archived", 0)
                else ""
            )
            + f": {statuses.get('to_do', 0)} to do, {statuses.get('in_progress', 0)} in "
            f"progress, {statuses.get('done', 0)} done, {statuses.get('other', 0)} other, "
            f"{statuses.get('no_status', 0)} without a status; "
            f"{boards.get('stale_open_items', 0)} not-done items untouched for a while"
            + (
                f", oldest not-done item {boards['oldest_not_done_days']:.0f} days old"
                if boards.get("oldest_not_done_days") is not None
                else ""
            )
            + f"; {boards.get('done_last_90_days', 0)} done in the last 90 days."
            + (
                f" {_pct(result.get('open_issues_in_project_share'))} of recent open issues "
                "are on a board."
                if result.get("open_issues_total")
                else ""
            )
        )
    elif boards.get("status") == "not_enabled":
        board_text = "Projects are turned off for this repository."
    else:
        board_text = "Project boards were not read (needs read:project)."
    return _tile(
        "gh-projects",
        "Projects and milestones",
        f"{_pct(result.get('issues_in_project_share'))} of recent issues in a project",
        _prefix(found.label, many) + f"Of the newest {result.get('issues_sampled', 0)} issues, "
        f"{_pct(result.get('issues_with_milestone_share'))} have a milestone. "
        f"{milestones.get('total', 0)} milestones ({milestones.get('open', 0)} open, "
        f"{milestones.get('open_overdue', 0)} overdue)"
        + (
            f"; {_pct(milestones['closed_on_time_share'])} of closed ones with a due date closed "
            "on time"
            if milestones.get("closed_on_time_share") is not None
            else ""
        )
        + f". {board_text}",
        "neutral",
        "measured",
    )


def _github_governance_tile(found: Found, many: bool) -> dict[str, Any]:
    result = found.result
    files = result.get("community_files") or {}
    missing = [name.replace("_", " ") for name, present in files.items() if not present]
    methods = [
        name.replace("_", " ") for name, on in (result.get("merge_methods") or {}).items() if on
    ]
    return _tile(
        "gh-governance",
        "Repository governance",
        f"community profile {result.get('community_health_percentage')}%"
        if result.get("community_health_percentage") is not None
        else "Community profile unknown",
        _prefix(found.label, many)
        + f"CODEOWNERS {str(result.get('codeowners') or 'unknown').replace('_', ' ')}; security "
        f"policy {'present' if result.get('security_policy') else 'absent'}; merge methods: "
        f"{', '.join(methods) or 'none'}; head branches "
        f"{'deleted' if result.get('delete_branch_on_merge') else 'kept'} after merge. Missing "
        f"from the community profile: {', '.join(missing) or 'nothing'} (YAML issue forms are "
        "not counted by GitHub).",
        "neutral",
        "measured",
    )
