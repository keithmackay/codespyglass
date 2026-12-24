"""Generate `docs/GRADING_CRITERIA.md`: what a grade from A to F means for every metric.

Metric criteria are read from `codespyglass.priorities.RUBRICS`, language facts from the
bundle manifests and security rule sets, and derived-signal numbers from the
thresholds catalog, so the document cannot drift from the code. A unit test fails
when the committed file differs from this module's output.

Regenerate with:

    uv run python -m codespyglass.insights.grading_doc > docs/GRADING_CRITERIA.md
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from codespyglass.insights.brief import AREAS, GRADE_LABELS, GRADES, _area_for, _num, _share
from codespyglass.insights.thresholds import Thresholds, default_thresholds
from codespyglass.languages.profiles import (
    CALLABLE_METRICS,
    INFRASTRUCTURE_METRICS,
    PROFILE_METRICS,
    SQL_METRICS,
)
from codespyglass.languages.registry import (
    INFRASTRUCTURE_PACK_IDS,
    LANGUAGE_PACK_IDS,
    manifest,
)
from codespyglass.languages.runner import rules
from codespyglass.priorities import RUBRIC_NOTES, RUBRICS, build_priority_assessments

REGENERATE = "uv run python -m codespyglass.insights.grading_doc > docs/GRADING_CRITERIA.md"
# Metrics computed from per-language function measurements (syntax-decisions-v1 only).
CODE_METRICS = (
    "maintainability.branching",
    "maintainability.function_length",
    "maintainability.nesting",
)
SOURCE_PATTERNS = "security.source_patterns"
INFRASTRUCTURE_CONFIGURATION = "infrastructure.configuration"
_LANGUAGE_METRICS = (*CODE_METRICS, SOURCE_PATTERNS, INFRASTRUCTURE_CONFIGURATION)
_CALLABLE_BY_RUBRIC = dict(zip(CODE_METRICS, CALLABLE_METRICS[1:], strict=True))
_PROFILE_NOTES = {
    "syntax-decisions-v1": (
        "Each callable starts at a decision score of 1 and adds 1 for each supported branch, "
        "loop, handler, conditional or short-circuit construct. Length is the inclusive "
        "physical span of the callable, and nesting is the deepest level of control flow. "
        "Nested callables do not inflate their parents. This is a syntax count, not a "
        "control-flow graph."
    ),
    "sql-static-v1": (
        "Counts statements, joins, subqueries, tables, constraints and routines. It does not "
        "measure callable complexity, length or nesting."
    ),
    "infrastructure-static-v1": (
        "Counts documents, resources, commands and dependencies in declarative configuration. "
        "It does not measure callable complexity, length or nesting."
    ),
}
_PROFILE_COUNTS = {
    "sql-static-v1": SQL_METRICS,
    "infrastructure-static-v1": INFRASTRUCTURE_METRICS,
}


_INLINE_TESTS_NOTE = (
    "Heuristic. Needs `tests.min_source_commits` source-changing commits. Not raised when at "
    "least `tests.inline_language_share` of them change Rust source, whose unit tests sit "
    "inline in the same file."
)


def _letter(level: int) -> str:
    return GRADES[level]


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _table(header: Sequence[str], rows: Sequence[Sequence[object]]) -> list[str]:
    lines = [
        "| " + " | ".join(header) + " |",
        "|" + "|".join("---" for _ in header) + "|",
    ]
    lines += ["| " + " | ".join(_cell(item) for item in row) + " |" for row in rows]
    return [*lines, ""]


def _titles() -> dict[str, str]:
    return {item.metric_id: item.title for item in build_priority_assessments()}


def _criteria(metric_id: str) -> dict[int, str]:
    return {item.level: item.criterion for item in RUBRICS[metric_id]}


def _rubric_table(metric_id: str, titles: dict[str, str], depth: str = "####") -> list[str]:
    criteria = _criteria(metric_id)
    return [
        f"{depth} {titles[metric_id]} (`{metric_id}`)",
        "",
        *_table(
            ["Grade", "Criterion"],
            [[_letter(level), criteria[level]] for level in range(5, 0, -1)],
        ),
        *([RUBRIC_NOTES[metric_id], ""] if metric_id in RUBRIC_NOTES else []),
    ]


def _combined_table(metric_ids: Sequence[str], titles: dict[str, str]) -> list[str]:
    columns = [_criteria(metric_id) for metric_id in metric_ids]
    return _table(
        ["Grade", *(f"{titles[metric_id]} (`{metric_id}`)" for metric_id in metric_ids)],
        [[_letter(level), *(column[level] for column in columns)] for level in range(5, 0, -1)],
    )


def _language_ids() -> list[str]:
    def key(identifier: str) -> str:
        return str(manifest(identifier)["name"]).casefold()

    return [*sorted(LANGUAGE_PACK_IDS, key=key), *sorted(INFRASTRUCTURE_PACK_IDS, key=key)]


def _statuses(config: dict[str, Any]) -> dict[str, str]:
    return {item["id"]: item["status"] for item in config["metrics"]}


def _code_metrics_apply(config: dict[str, Any]) -> bool:
    status = _statuses(config)
    return config["metric_profile"] == "syntax-decisions-v1" and all(
        status.get(raw) == "supported" for raw in _CALLABLE_BY_RUBRIC.values()
    )


def _reason(config: dict[str, Any], metric_id: str) -> str:
    for item in config["metrics"]:
        if item["id"] == metric_id:
            return str(item.get("reason") or item["status"])
    return "not declared"


def _security_outcome(language_rules: Sequence[Any]) -> str:
    if all(rule.severity == "low" for rule in language_rules):
        return (
            "Every rule here is low severity, so a match alone gives B (low-severity review "
            "candidates remain)."
        )
    return (
        "A match on a medium-severity rule gives C (candidates need contextual review). "
        f"A syntax match cannot reach {GRADES[2]} or {GRADES[1]} on its own: those need concrete "
        "high-confidence or validated evidence from a reviewer."
    )


def _language_section(identifier: str, titles: dict[str, str]) -> list[str]:
    config = manifest(identifier)
    infrastructure = identifier in INFRASTRUCTURE_PACK_IDS
    profile = str(config["metric_profile"])
    extensions = ", ".join(f"`{item}`" for item in config["extensions"]) or "none"
    detection = (
        "path context (the file name or location, not the extension alone)"
        if config["detection"] == "path_context"
        else "file extension"
    )
    lines = [
        f"### {config['name']} (`{identifier}`)",
        "",
        f"- Detected by: {detection}. Extensions: {extensions}.",
        f"- Parser: {config['parser']['name']}. Metric profile: `{profile}`.",
        f"- Details and limits: `src/codespyglass/languages/{identifier}/README.md`.",
    ]
    counts = _PROFILE_COUNTS.get(profile)
    if counts:
        status = _statuses(config)
        supported = [metric for metric in counts if status.get(metric) == "supported"]
        lines.append(
            "- Counted but not graded: " + (", ".join(f"`{m}`" for m in supported) or "none") + "."
        )
    unsupported = ", ".join(f"`{item}`" for item in config.get("unsupported_metrics", []))
    lines += [f"- Not measured for this language: {unsupported or 'nothing declared'}.", ""]

    lines += ["#### Graded metrics", ""]
    if _code_metrics_apply(config):
        lines += [
            (
                "Function metrics are graded from the highest value found in project source "
                "(generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs "
                "complete parsing of every applicable file."
            ),
            "",
            *_combined_table(CODE_METRICS, titles),
        ]
    else:
        reason = _reason(config, "complexity.cyclomatic.syntax")
        lines += [
            (
                "Complicated functions, Long functions and Deeply nested logic are not graded for "
                f"this language. Reason declared by the bundle: {reason}"
            ),
            "",
        ]

    metric_id = INFRASTRUCTURE_CONFIGURATION if infrastructure else SOURCE_PATTERNS
    language_rules = rules(identifier)
    lines += [
        *_rubric_table(metric_id, titles),
        "Review rules that feed this metric:",
        "",
    ]
    if language_rules:
        lines += _table(
            ["Rule", "Title", "Severity", "Confidence"],
            [[f"`{r.id}`", r.title, r.severity, r.confidence] for r in language_rules],
        )
        lines += [_security_outcome(language_rules), ""]
    else:
        lines += ["No review rules are defined for this language, so none feed this metric.", ""]
    return lines


def _profile_section() -> list[str]:
    lines = [
        "### Metric profiles",
        "",
        *_table(
            ["Profile", "Counts", "What it measures"],
            [
                [
                    f"`{name}`",
                    ", ".join(f"`{metric}`" for metric in metrics),
                    _PROFILE_NOTES[name],
                ]
                for name, metrics in sorted(PROFILE_METRICS.items())
            ],
        ),
    ]
    return lines


@dataclass(frozen=True)
class SignalRule:
    """One grade a derived signal can produce, with its condition."""

    area: str
    signal: str
    level: int
    condition: Callable[[Thresholds], str]
    note: str = ""


_AI_READING = "Heuristic. Only under the AI-assisted delivery reading."
_PEOPLE_READING = "Not graded under the AI-assisted delivery reading."


def _history(t: Thresholds) -> str:
    days = t.integer("history.recent_days")
    return "the last year" if days == 365 else f"the last {days:,} days"


def _pipeline_rules() -> list[SignalRule]:
    """Hosted delivery-evidence signals (`--hosted azure-devops` and `--hosted github`)."""
    repos = (
        "Azure DevOps branch policies (Code Read) or GitHub rulesets and branch protection "
        "(Metadata Read; classic-protection details need Administration Read). Share of scanned "
        "hosted repositories in which the local scan found source files; only enabled, blocking "
        "policies or active rules covering the default branch count. A protected GitHub "
        "default branch whose classic-protection details the token cannot read is left out "
        "of the share: its settings are unknown, not missing."
    )
    runs = (
        "Azure DevOps pipelines (Build Read) or GitHub Actions workflows (Actions Read). Share "
        "of scanned hosted repositories with source files that have a pipeline or workflow "
        "whose last run is within `ci_runs.silent_days`."
    )
    health = (
        "Needs at least `ci_runs.min_runs` default-branch runs from Azure DevOps Analytics "
        "(Read) or GitHub Actions run history; not graded from the Build API's recent runs, "
        "nor from a GitHub run window read in full for fewer than 90 days (a partial window of "
        "90 days or more is graded and names the span it covers)."
    )
    checks = (
        "GitHub only (Pull requests, Checks and Commit statuses Read). Pull requests merged into "
        "the default branch within `pr_checks.window_days`, judged on their last commit's checks "
        "at the merge time; needs at least `pr_checks.min_merged` of them."
    )
    features = (
        "GitHub only. Public repositories are judged on Dependabot alerts, secret scanning and "
        "code scanning (all free); private ones on Dependabot alerts only. A feature that the "
        "token cannot read is never judged."
    )
    tests = (
        "Azure DevOps Test Management (Read). Judged per pipeline with at least "
        "`published_tests.min_results` results in successful runs."
    )

    def gate(t: Thresholds) -> tuple[str, str]:
        return _share(t.number("merge_gates.gated_share_low")), _share(
            t.number("merge_gates.gated_share_best")
        )

    def active(t: Thresholds) -> tuple[str, str]:
        return _share(t.number("ci_runs.repo_active_share_low")), _share(
            t.number("ci_runs.repo_active_share_best")
        )

    return [
        SignalRule(
            "delivery",
            "Default branches can be changed without a required build or review",
            2,
            lambda t: f"Fewer than {gate(t)[0]} require a passing build or a reviewer to merge.",
            repos,
        ),
        SignalRule(
            "delivery",
            "Merge gates on default branches are incomplete",
            3,
            lambda t: (
                f"At least {gate(t)[0]} require a build or a reviewer, but fewer than "
                f"{gate(t)[0]} require both."
            ),
            repos,
        ),
        SignalRule(
            "delivery",
            "Most default branches require a build and a reviewer",
            4,
            lambda t: f"At least {gate(t)[0]} and below {gate(t)[1]} require both.",
            repos,
        ),
        SignalRule(
            "delivery",
            "Every default branch requires a build and a reviewer",
            5,
            lambda t: f"At least {gate(t)[1]} require both a build and a reviewer.",
            repos,
        ),
        SignalRule(
            "delivery",
            "Pipelines do not run for every repository with code",
            2,
            lambda t: f"The share is below {active(t)[0]}.",
            runs,
        ),
        SignalRule(
            "delivery",
            "Pipelines do not run for every repository with code",
            3,
            lambda t: f"The share is at least {active(t)[0]} and below {active(t)[1]}.",
            runs,
        ),
        SignalRule(
            "delivery",
            "Pipelines run for every repository with code",
            5,
            lambda t: f"The share is at least {active(t)[1]}.",
            runs,
        ),
        SignalRule(
            "delivery",
            "Some enabled pipelines no longer run",
            3,
            lambda t: (
                f"At least {_share(t.number('ci_runs.silent_share_warn'))} of enabled "
                f"pipelines have no run in {t.integer('ci_runs.silent_days')} days or never ran."
            ),
            "Heuristic. Per Azure DevOps project or GitHub repository; a silent pipeline may be "
            "retired on purpose. GitHub-managed workflows are not counted.",
        ),
        SignalRule(
            "delivery",
            "Some enabled pipelines no longer run",
            4,
            lambda t: (
                "At least one enabled pipeline is silent, but fewer than "
                f"{_share(t.number('ci_runs.silent_share_warn'))} of them."
            ),
            "Heuristic. Per Azure DevOps project or GitHub repository; a silent pipeline may be "
            "retired on purpose.",
        ),
        SignalRule(
            "delivery",
            "Every enabled pipeline has run recently",
            5,
            lambda t: f"Every enabled pipeline ran within {t.integer('ci_runs.silent_days')} days.",
            "Per Azure DevOps project or GitHub repository.",
        ),
        SignalRule(
            "delivery",
            "The default branch often fails its pipeline",
            3,
            lambda t: (
                f"More than {_share(t.number('ci_runs.failed_share_warn'))} and at most "
                f"{_share(t.number('ci_runs.failed_share_high'))} of default-branch runs failed."
            ),
            health,
        ),
        SignalRule(
            "delivery",
            "The default branch often fails its pipeline",
            2,
            lambda t: (
                f"More than {_share(t.number('ci_runs.failed_share_high'))} of "
                "default-branch runs failed."
            ),
            health,
        ),
        SignalRule(
            "delivery",
            "The default branch stays green",
            5,
            lambda t: (
                f"At most {_share(t.number('ci_runs.failed_share_warn'))} of "
                "default-branch runs failed (canceled runs are not failures)."
            ),
            health,
        ),
        SignalRule(
            "delivery",
            "Broken default-branch builds stay broken",
            3,
            lambda t: (
                "The median time from a failed default-branch run to the pipeline's next success "
                f"is above {_num(t.number('ci_runs.recovery_days_warn'))} days, or a "
                "failure has gone unrecovered for longer."
            ),
            health,
        ),
        SignalRule(
            "delivery",
            "Deployment approvals hold releases for days",
            3,
            lambda t: (
                "A pending approval is older than "
                f"{_num(t.number('deploy_approvals.pending_days_warn'))} days, or the median "
                "approval-gate wait in the sampled runs is above "
                f"{_num(t.number('deploy_approvals.wait_hours_warn'))} hours."
            ),
            "Azure DevOps (Build Read): pending approvals and waits sampled from the latest run "
            "of up to 10 pipelines. GitHub (Actions Read): workflow runs waiting for an "
            "environment approval now; past waits are not read.",
        ),
        SignalRule(
            "delivery",
            "Pull requests merge without passing checks",
            2,
            lambda t: (
                f"More than {_share(t.number('pr_checks.unchecked_share_high'))} of merged pull "
                "requests had failing, missing or unfinished checks at merge."
            ),
            checks,
        ),
        SignalRule(
            "delivery",
            "Pull requests merge without passing checks",
            3,
            lambda t: (
                f"More than {_share(t.number('pr_checks.unchecked_share_warn'))} and at most "
                f"{_share(t.number('pr_checks.unchecked_share_high'))} of merged pull requests "
                "had failing, missing or unfinished checks at merge."
            ),
            checks,
        ),
        SignalRule(
            "delivery",
            "Merged pull requests passed their checks",
            5,
            lambda t: (
                f"At most {_share(t.number('pr_checks.unchecked_share_warn'))} of merged pull "
                "requests lacked passing checks at merge."
            ),
            checks,
        ),
        SignalRule(
            "delivery",
            "Pull requests merge with open review concerns",
            3,
            lambda t: (
                f"More than {_share(t.number('review_concerns.share_warn'))} of merged pull "
                "requests merged while a reviewer's last review requested changes or a review "
                "thread was unresolved."
            ),
            checks + " No positive grade: settled concerns say nothing about review depth.",
        ),
        SignalRule(
            "testing",
            "Failing tests do not fail the pipeline",
            3,
            lambda t: (
                "A pipeline's successful runs carry more than "
                f"{_share(t.number('published_tests.green_fail_share_warn'))} and at most "
                f"{_share(t.number('published_tests.green_fail_share_high'))} of tests that did not pass."
            ),
            tests,
        ),
        SignalRule(
            "testing",
            "Failing tests do not fail the pipeline",
            2,
            lambda t: (
                "A pipeline's successful runs carry more than "
                f"{_share(t.number('published_tests.green_fail_share_high'))} of tests that did not pass."
            ),
            tests,
        ),
        SignalRule(
            "testing",
            "Published tests pass in successful pipeline runs",
            4,
            lambda t: (
                "No judged pipeline's successful runs carry more than "
                f"{_share(t.number('published_tests.green_fail_share_warn'))} of tests that did not pass."
            ),
            tests,
        ),
        SignalRule(
            "security",
            "Open critical or high-severity security alerts",
            2,
            lambda t: (
                "At least one open critical alert or open secret-scanning alert, or an open "
                "high-severity alert older than "
                f"{_num(t.number('security_alerts.open_age_days_warn'))} days (GitHub only; Azure "
                "DevOps alert age is not read)."
            ),
            "Azure DevOps Advanced Security (Read), or GitHub Dependabot, code scanning and "
            "secret scanning alerts (Read), only where the scanner is enabled; not enabled is "
            "never graded here. On GitHub only alerts in application code count (Dependabot: "
            "runtime or unknown scope); alerts in tests, scripts and tooling, generated and "
            "vendored or third-party code are reported separately and never graded. "
            "Secret-scanning alerts from custom patterns, which match text an organisation "
            "defined, are counted separately and never graded.",
        ),
        SignalRule(
            "security",
            "Open critical or high-severity security alerts",
            3,
            lambda t: "Open high-severity alerts, none critical, secret or older than the limit.",
            "Only where a scanner is enabled.",
        ),
        SignalRule(
            "security",
            "No open high-severity security alerts",
            4,
            lambda t: "A scanner is enabled and no critical, high or secret alert is open.",
            "Only where a scanner is enabled.",
        ),
        SignalRule(
            "security",
            "GitHub security features are off",
            2,
            lambda t: "Every judged feature is off or not set up in every judged repository.",
            features,
        ),
        SignalRule(
            "security",
            "Some free GitHub security features are off",
            3,
            lambda t: "At least one judged feature is on and at least one is off.",
            features,
        ),
        SignalRule(
            "security",
            "Free GitHub security features are on",
            5,
            lambda t: "Every judged feature is on.",
            features,
        ),
    ]


def _rules() -> list[SignalRule]:
    return [*_flow_rules(), *_pipeline_rules()]


def _flow_rules() -> list[SignalRule]:
    review = "Needs at least {n} merged pull requests (hosted data)."
    return [
        SignalRule(
            "delivery",
            "Changes merge without independent review",
            2,
            lambda t: (
                "Share of merged pull requests with an independent review is below "
                f"{_share(t.number('review.independent_share_low'))}."
            ),
            review,
        ),
        SignalRule(
            "delivery",
            "Code review is inconsistent",
            3,
            lambda t: (
                "Independent review share is at least "
                f"{_share(t.number('review.independent_share_low'))} and below "
                f"{_share(t.number('review.independent_share_consistent'))}."
            ),
            review,
        ),
        SignalRule(
            "delivery",
            "Changes are independently reviewed",
            4,
            lambda t: (
                "Independent review share is at least "
                f"{_share(t.number('review.independent_share_consistent'))} and below "
                f"{_share(t.number('review.independent_share_best'))}."
            ),
            review,
        ),
        SignalRule(
            "delivery",
            "Changes are independently reviewed",
            5,
            lambda t: (
                "Independent review share is at least "
                f"{_share(t.number('review.independent_share_best'))}."
            ),
            review,
        ),
        SignalRule(
            "delivery",
            "Pull requests are often very large",
            3,
            lambda t: (
                f"More than {_share(t.number('pull_requests.large_share_warn'))} of merged "
                f"pull requests change more than {_num(t.integer('pull_requests.large_lines'))} "
                "lines. No better grade is given for this signal."
            ),
            review,
        ),
        SignalRule(
            "delivery",
            "Reviewed changes merge quickly",
            5,
            lambda t: (
                "Median open-to-merge time is at most "
                f"{_num(t.number('pull_requests.fast_cycle_hours'))} hours and the independent "
                f"review share is at least {_share(t.number('review.independent_share_consistent'))}."
            ),
            review,
        ),
        SignalRule(
            "delivery",
            "The issue backlog is going stale",
            3,
            lambda t: (
                f"At least {_num(t.integer('issues.stale_backlog_min_open'))} issues are "
                f"open and more than {_share(t.number('issues.stale_share_warn'))} of them have had "
                f"no update for more than {_num(t.integer('issues.stale_days'))} days."
            ),
            "Needs at least the minimum issue count (`issues.min_total`) from hosted data.",
        ),
        SignalRule(
            "delivery",
            "Issues are tracked and closed promptly",
            5,
            lambda t: (
                "The backlog is not stale, the median time to close is at most "
                f"{_num(t.number('issues.prompt_resolution_days'))} days, and no more than "
                f"{_num(t.integer('issues.prompt_max_open'))} issues are open."
            ),
            "Needs at least the minimum issue count (`issues.min_total`) from hosted data.",
        ),
        SignalRule(
            "delivery",
            "No visible review flow in Git history",
            3,
            lambda t: (
                "Fewer than the minimum merged pull requests are known, Git history "
                f"shows changes landing directly on the main branch (fewer than "
                f"{_share(t.number('integration.direct_marker_share'))} of mainline commits carry "
                f"a merge or pull-request marker), and there are at least "
                f"{_num(t.integer('integration.direct_min_commits'))} commits."
            ),
            "Heuristic, from Git history.",
        ),
        SignalRule(
            "delivery",
            "Some branches live for weeks before merging",
            3,
            lambda t: (
                "The 90th-percentile branch lifetime is above "
                f"{_num(t.number('branches.long_tail_p90_days'))} days."
            ),
            "Needs `branches.min_measured` merged branches with a measurable lifetime.",
        ),
        SignalRule(
            "delivery",
            "Work is integrated in small, short-lived branches",
            5,
            lambda t: (
                "The 90th-percentile lifetime is not above the long-tail limit and the "
                f"median lifetime is at most {_num(t.number('branches.short_median_days'))} days."
            ),
            "Needs `branches.min_measured` merged branches with a measurable lifetime.",
        ),
        SignalRule(
            "delivery",
            "Stale unmerged branches are accumulating",
            4,
            lambda t: (
                f"At least {t.integer('branches.stale_count_warn')} unmerged branches "
                f"have had no commit for more than {t.integer('branches.stale_days')} days, and "
                f"fewer than {t.integer('branches.stale_count_high')}."
            ),
        ),
        SignalRule(
            "delivery",
            "Stale unmerged branches are accumulating",
            3,
            lambda t: (
                f"At least {t.integer('branches.stale_count_high')} unmerged branches "
                f"have had no commit for more than {t.integer('branches.stale_days')} days."
            ),
        ),
        SignalRule(
            "delivery",
            "Changes are reverted unusually often",
            3,
            lambda t: (
                f"More than {_share(t.number('work.revert_share_warn'))} of commits are reverts."
            ),
            "Heuristic, from Git history.",
        ),
        SignalRule(
            "testing",
            "Code changes rarely come with tests",
            2,
            lambda t: (
                "Share of source-changing commits that also change a test is below "
                f"{_share(t.number('tests.share_rare'))}."
            ),
            _INLINE_TESTS_NOTE,
        ),
        SignalRule(
            "testing",
            "Tests accompany only some changes",
            3,
            lambda t: (
                f"Share is at least {_share(t.number('tests.share_rare'))} and below "
                f"{_share(t.number('tests.share_some'))}."
            ),
            _INLINE_TESTS_NOTE,
        ),
        SignalRule(
            "testing",
            "Tests change alongside code",
            4,
            lambda t: (
                f"Share is at least {_share(t.number('tests.share_good'))} and below "
                f"{_share(t.number('tests.share_best'))}. Shares between the 'some' and 'good' "
                "limits produce no signal."
            ),
            "Heuristic. Needs `tests.min_source_commits` source-changing commits.",
        ),
        SignalRule(
            "testing",
            "Tests change alongside code",
            5,
            lambda t: f"Share is at least {_share(t.number('tests.share_best'))}.",
            "Heuristic. Needs `tests.min_source_commits` source-changing commits.",
        ),
        SignalRule(
            "team",
            "One person carries most of the work",
            2,
            lambda t: f"One account covers half of the commits in {_history(t)} (bus factor 1).",
            "Shown as 'A single maintainer carries all of the work' when only one account "
            "committed. " + _PEOPLE_READING,
        ),
        SignalRule(
            "team",
            "Knowledge is concentrated in two people",
            3,
            lambda t: f"Two accounts cover half of the commits in {_history(t)}.",
            _PEOPLE_READING,
        ),
        SignalRule(
            "team",
            "Work is spread across several contributors",
            4,
            lambda t: (
                f"At least 3 and fewer than {t.integer('team.bus_factor_best')} accounts are "
                f"needed to cover half of the commits in {_history(t)}."
            ),
            _PEOPLE_READING,
        ),
        SignalRule(
            "team",
            "Work is spread across several contributors",
            5,
            lambda t: (
                f"At least {t.integer('team.bus_factor_best')} accounts are needed to "
                f"cover half of the commits in {_history(t)}."
            ),
            _PEOPLE_READING,
        ),
        SignalRule(
            "team",
            "Most of the code was written by people who are no longer active",
            2,
            lambda t: (
                f"At least {_share(t.number('team.inactive_line_share_warn'))} of "
                f"changed lines came from accounts with no commit in the last "
                f"{t.integer('team.inactive_days')} days of history."
            ),
            "Heuristic. Aliases are not merged. " + _PEOPLE_READING,
        ),
        SignalRule(
            "team",
            "Whole modules have effectively one author",
            3,
            lambda t: (
                "At least one module is single-author (one account made "
                f"{_share(t.number('knowledge.single_author_share'))} or more of its changes; "
                f"at least {_num(t.integer('knowledge.module_min_lines'))} lines and "
                f"{_share(t.number('knowledge.module_min_share'))} of source lines), and those "
                "modules hold less than "
                f"{_share(t.number('knowledge.solo_line_share_high'))} of source lines."
            ),
            _PEOPLE_READING,
        ),
        SignalRule(
            "team",
            "Whole modules have effectively one author",
            2,
            lambda t: (
                "Single-author modules hold at least "
                f"{_share(t.number('knowledge.solo_line_share_high'))} of source lines."
            ),
            _PEOPLE_READING,
        ),
        SignalRule(
            "team",
            "Operating knowledge is documented",
            5,
            lambda t: "Entry points, architecture, decision records and runbooks are all found.",
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Operating knowledge is documented",
            4,
            lambda t: "Three of those four kinds of document are found.",
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Operating knowledge has documentation gaps",
            3,
            lambda t: "Two of the four kinds are found.",
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Operating knowledge has documentation gaps",
            2,
            lambda t: "One or none of the four kinds is found.",
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Documentation changes alongside code",
            5,
            lambda t: (
                f"At least {_share(t.number('ai_delivery.docs_share_best'))} of recent source-changing commits also change documentation."
            ),
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Documentation changes alongside code",
            4,
            lambda t: f"The share is at least {_share(t.number('ai_delivery.docs_share_ok'))}.",
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Documentation rarely changes with the code",
            3,
            lambda t: f"The share is below {_share(t.number('ai_delivery.docs_share_ok'))}.",
            _AI_READING,
        ),
        SignalRule(
            "team",
            "The agents' operating rules are written down and current",
            5,
            lambda t: (
                f"Agent instruction files exist and changed within {t.integer('ai_delivery.rules_stale_days')} days of the latest commit."
            ),
            _AI_READING,
        ),
        SignalRule(
            "team",
            "The agents' operating rules are written down",
            4,
            lambda t: (
                "Agent instruction files exist, but the history read does not show the age of all of them."
            ),
            _AI_READING,
        ),
        SignalRule(
            "team",
            "The agents' operating rules may be out of date",
            3,
            lambda t: (
                f"The least recently updated ones changed more than {t.integer('ai_delivery.rules_stale_days')} days before the latest commit."
            ),
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Some repositories have no written agent rules",
            3,
            lambda t: (
                "At least one scanned repository has agent instruction files and one has none."
            ),
            _AI_READING,
        ),
        SignalRule(
            "team",
            "The agents' operating rules are not written down",
            2,
            lambda t: "No agent instruction file is found at a repository root.",
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Agent guidance keeps knowledge in the repository",
            5,
            lambda t: (
                "One account wrote most recent commits, and the AI readiness agent-guidance and module-documentation rows together earn at least 90% of their points (agent guidance alone when module documentation was not assessed)."
            ),
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Agent guidance keeps most knowledge in the repository",
            4,
            lambda t: "The two rows together earn at least 70% of their points.",
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Agent guidance keeps only part of the knowledge in the repository",
            3,
            lambda t: "The two rows together earn less than 70% of their points.",
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Knowledge behind agent-written history is not kept in the repository",
            2,
            lambda t: (
                "The agent-guidance row earns less than half of its points, whatever the module-documentation row earns."
            ),
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Changes trace back to an issue or pull request",
            5,
            lambda t: (
                f"At least {_share(t.number('ai_delivery.traceable_share_best'))} of recent commits reference an issue or pull request, directly or through their merge."
            ),
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Changes trace back to an issue or pull request",
            4,
            lambda t: (
                f"The share is at least {_share(t.number('ai_delivery.traceable_share_ok'))}."
            ),
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Many changes cannot be traced to an issue or pull request",
            3,
            lambda t: (
                f"The share is at least {_share(t.number('ai_delivery.traceable_share_low'))}."
            ),
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Many changes cannot be traced to an issue or pull request",
            2,
            lambda t: f"The share is below {_share(t.number('ai_delivery.traceable_share_low'))}.",
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Several people can operate the system",
            5,
            lambda t: (
                f"At least {t.integer('ai_delivery.operators_best')} accounts not marked as bots approved or merged pull requests."
            ),
            _AI_READING,
        ),
        SignalRule(
            "team",
            "Several people can operate the system",
            4,
            lambda t: "More than one, and fewer than that.",
            _AI_READING,
        ),
        SignalRule(
            "team",
            "One person operates the system",
            2,
            lambda t: (
                f"Exactly one such account, with the merging account known for at least {t.integer('review.min_merged_pull_requests')} pull requests."
            ),
            _AI_READING,
        ),
        SignalRule(
            "team",
            "No human operator is visible",
            2,
            lambda t: "Only accounts marked as bots approved or merged.",
            _AI_READING,
        ),
        SignalRule(
            "architecture",
            "Modules depend on each other in a cycle",
            3,
            lambda t: (
                "A dependency cycle exists and the largest links fewer than "
                f"{t.integer('architecture.large_cycle_modules')} modules."
            ),
            "Needs at least one production import relationship between modules; imports from "
            "tests, build configuration and scripts/ or tools/ folders never close a cycle.",
        ),
        SignalRule(
            "architecture",
            "Modules depend on each other in a cycle",
            2,
            lambda t: (
                "The largest dependency cycle links at least "
                f"{t.integer('architecture.large_cycle_modules')} modules."
            ),
            "Needs at least one production import relationship between modules; imports from "
            "tests, build configuration and scripts/ or tools/ folders never close a cycle.",
        ),
        SignalRule(
            "architecture",
            "Module dependencies flow one way",
            5,
            lambda t: (
                "Production import relationships exist between modules and contain no cycles."
            ),
        ),
        SignalRule(
            "architecture",
            "Files in separate modules always change together",
            3,
            lambda t: (
                f"At least {t.integer('coupling.min_hidden_pairs')} file pairs in "
                "different modules without an import link change together in at least "
                f"{t.integer('coupling.min_commits_together')} commits and "
                f"{_share(t.number('coupling.min_strength'))} of the less-changed file's commits."
            ),
            "Heuristic, from Git history.",
        ),
        SignalRule(
            "code",
            "Complex files are also the most frequently changed",
            3,
            lambda t: (
                "At least one hotspot file (test files are not counted): "
                f"{t.integer('hotspots.min_recent_commits')} or more commits in {_history(t)} "
                f"and a function decision score of {t.integer('hotspots.min_decision_score')} or "
                f"more. Fewer than {t.integer('hotspots.many_files')} such files."
            ),
        ),
        SignalRule(
            "code",
            "Complex files are also the most frequently changed",
            2,
            lambda t: f"{t.integer('hotspots.many_files')} or more hotspot files.",
        ),
    ]


def _derived_section(t: Thresholds) -> list[str]:
    areas = dict(AREAS)
    lines = [
        "## Derived signals in the executive brief",
        "",
        (
            "These signals come from Git history, hosted pull-request and issue data, Azure "
            "DevOps and GitHub delivery evidence, and the module map, not from the metric "
            "rubrics above. Numbers are the defaults from "
            "`src/codespyglass/data/insight-thresholds-v1.json`. Any of them can be changed with "
            "`--thresholds FILE`; the report lists the values it used. A signal that does not "
            "meet any row below produces no grade."
        ),
        "",
    ]
    by_area: dict[str, list[SignalRule]] = {}
    for item in _rules():
        by_area.setdefault(item.area, []).append(item)
    for area, _ in AREAS:
        rows = by_area.get(area)
        if not rows:
            continue
        lines += [f"### {areas[area]}", ""]
        lines += _table(
            ["Signal", "Grade", "Condition", "Notes"],
            [
                [row.signal, _letter(row.level), row.condition(t), _signal_note(row, t)]
                for row in rows
            ],
        )
    return lines


def _signal_note(row: SignalRule, t: Thresholds) -> str:
    return row.note.replace("{n}", str(t.integer("review.min_merged_pull_requests")))


def _rollup_section(t: Thresholds) -> list[str]:
    areas = []
    for area, title in AREAS:
        metrics = [metric for metric in RUBRICS if _area_for(metric) == area]
        derived = sorted({row.signal for row in _rules() if row.area == area})
        areas.append(
            [
                title,
                ", ".join(f"`{metric}`" for metric in metrics) or "none",
                "; ".join(derived) or "none",
            ]
        )
    spread = t.integer("grade.overall_max_above_weakest")
    return [
        "## How grades roll up",
        "",
        (
            f"Each signal has a level from 1 ({GRADES[1]}) to 5 ({GRADES[5]}). An area takes the level of its worst "
            "signal. If the area has at least "
            f"{t.integer('grade.credit_min_signals')} graded signals and at least "
            f"{_share(t.number('grade.credit_healthy_share'))} of them are level 4 or 5, it earns "
            "one level above its worst signal, up to A. An area with no graded signal shows `?` "
            "and is left out, never assumed healthy."
        ),
        "",
        (
            "The overall grade is the average level of the graded areas, rounded to the nearest "
            f"level and held to at most {spread} level{'' if spread == 1 else 's'} above the "
            "weakest graded area."
        ),
        "",
        *_table(["Area", "Metric rubrics that feed it", "Derived signals that feed it"], areas),
    ]


def _intro(t: Thresholds) -> list[str]:
    del t
    mapping = ", ".join(f"{GRADES[level]} = {level}" for level in range(5, 0, -1))
    labels = _table(
        ["Grade", "Level", "Meaning"],
        [[GRADES[level], level, GRADE_LABELS[GRADES[level]]] for level in range(5, 0, -1)],
    )
    return [
        "# Grading criteria",
        "",
        (
            "Generated file. Do not edit by hand; a test fails if it differs from the code. "
            "Regenerate with:"
        ),
        "",
        "```shell",
        REGENERATE,
        "```",
        "",
        (
            "Every metric is graded on a five-point level, 1 (worst) to 5 (best), shown as a "
            f"letter ({mapping}). The scale skips E: there is no E grade."
        ),
        "",
        *labels,
        (
            "The criteria are review prompts with stated limits, not industry benchmarks or "
            "proof of quality. A syntax match is a candidate for review, not a confirmed "
            "defect. Missing or partial evidence never earns a green grade: the metric is "
            "left ungraded or capped."
        ),
        "",
        (
            "Sections: [metrics graded the same way for every language]"
            "(#metrics-graded-the-same-way-for-every-language), [by language](#by-language), "
            "[derived signals](#derived-signals-in-the-executive-brief) and "
            "[how grades roll up](#how-grades-roll-up)."
        ),
        "",
    ]


def render_grading_criteria(thresholds: Thresholds | None = None) -> str:
    t = thresholds or default_thresholds()
    titles = _titles()
    shared = [metric for metric in RUBRICS if metric not in _LANGUAGE_METRICS]
    lines = [
        *_intro(t),
        "## Metrics graded the same way for every language",
        "",
        (
            "These grade repository-level evidence (dependencies, tests, CI, documentation, "
            "secrets, data types, accessibility and analysis coverage). The criteria do not "
            "depend on the language."
        ),
        "",
    ]
    for metric_id in shared:
        lines += _rubric_table(metric_id, titles, "###")
    lines += [
        "## By language",
        "",
        (
            "Four metrics depend on the language: complicated functions, long functions and "
            "deeply nested logic (from function measurements), and the review rules that feed "
            "risky source patterns (or infrastructure settings for declarative configuration). "
            "The numbers in each table come from the same rubric for every language that "
            "supports the metric. Every other metric above applies to every language."
        ),
        "",
        *_profile_section(),
    ]
    for identifier in _language_ids():
        lines += _language_section(identifier, titles)
    lines += _derived_section(t)
    lines += _rollup_section(t)
    return "\n".join(lines).rstrip("\n") + "\n"


if __name__ == "__main__":
    print(render_grading_criteria(), end="")
