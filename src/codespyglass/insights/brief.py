"""Executive brief: what is good, what is risky, and what to fix first.

The brief is a roll-up of evidence that already exists elsewhere in the scan.
Every statement carries a basis (`measured`, `heuristic` or `model`) so a
reader can tell a count from an inference. Thresholds come from
`codespyglass.insights.thresholds`; they are review prompts chosen for
readability, not industry benchmarks.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

from codespyglass.insights.activity_period import bracketed
from codespyglass.insights.thresholds import Thresholds, default_thresholds
from codespyglass.priorities import SECRETS_TO_CHECK

CONTRACT_VERSION = "1.0"
GRADES = {1: "F", 2: "D", 3: "C", 4: "B", 5: "A"}
GRADE_ORDER = tuple(GRADES[level] for level in sorted(GRADES, reverse=True))
# Results written before the owner's 2026-12-18 decision (A, B, C, D, F) used "E" for level 1.
# Readers accept it as an alias for the lowest grade; nothing ever emits it.
LEGACY_GRADE_ALIASES = {"E": GRADES[1]}
GRADE_SCALE_NOTE = f"Grades run {GRADES[5]} (healthy) to {GRADES[1]} (critical)."
GRADE_LEVEL_MAP = ", ".join(f"{level}={GRADES[level]}" for level in sorted(GRADES))
GRADE_LABELS = {
    "A": "Healthy",
    "B": "Good, with minor gaps",
    "C": "Workable; needs targeted fixes",
    "D": "Significant risks to address",
    "F": "Critical issues come first",
}


def canonical_grade(grade: object) -> object:
    """Map a stored grade letter to the current scale (legacy "E" becomes the lowest grade)."""
    return LEGACY_GRADE_ALIASES.get(grade, grade) if isinstance(grade, str) else grade


AREAS: tuple[tuple[str, str], ...] = (
    ("security", "Security"),
    ("testing", "Testing"),
    ("code", "Code health"),
    ("architecture", "Architecture"),
    ("delivery", "Delivery process"),
    ("team", "Team & knowledge"),
    ("dependencies", "Dependencies"),
    ("docs", "Documentation"),
)
# Areas whose tile shows its measured content without a letter grade, and lists last. They still
# count toward the overall grade (see `grade_note`).
UNGRADED_TILE_AREAS = frozenset({"code", "dependencies"})
UNGRADED_TILE_NOTE = (
    "No letter is shown for this area; its measured findings still count toward the overall grade."
)
_AREA_ORDER = {area: index for index, (area, _) in enumerate(AREAS)}
_METRIC_AREAS = {
    "maintainability.": "code",
    "code.complexity.": "code",
    "security.": "security",
    "code.security.": "security",
    "infrastructure.": "security",
    "dependencies.": "dependencies",
    "testing.": "testing",
    "documentation.": "docs",
    "delivery.": "delivery",
    "data.": "architecture",
    "frontend.": "code",
    "accessibility.": "code",
}
_ACTION_TITLES = {
    "maintainability.branching": "Break up the most complex functions",
    "maintainability.function_length": "Split the longest functions",
    "maintainability.nesting": "Flatten deeply nested logic",
    "data.type_review": "Confirm numeric precision for flagged data fields",
    "delivery.ci_evidence": "Make build and test automation complete and required",
    "frontend.accessibility": "Fix accessibility barriers in the flagged pages",
    "security.secret_files": "Review secret-like files and rotate anything exposed",
    "security.exposed_secrets": "Rotate exposed credentials and purge them from Git history",
    "security.cryptography": "Replace weak cryptography and plan the post-quantum migration",
    "security.source_patterns": "Review risky source patterns",
    "testing.coverage_evidence": "Measure test coverage and publish the result",
    "documentation.entry_points": "Fill the documentation entry-point gaps",
    "dependencies.known_advisories": "Fix known-vulnerable dependencies",
    "dependencies.license_visibility": "Resolve unidentified dependency licenses",
    "infrastructure.configuration": "Fix flagged infrastructure settings",
}
# Levels 1 and 2 need a confirmed credential pattern; below that nothing is known to be exposed.
_UNCONFIRMED_SECRETS_TITLE = "Check the possible secrets and move any real one to a secret store"
# What has to be measured before an area with no evidence can be graded.
_MEASURE_TO_GRADE = {
    "security": "Run the secret-file, source-pattern and infrastructure checks over the project "
    "source. A needs each check to complete with no candidates.",
    "testing": "Supply a line-coverage report, or scan with Git history so the share of changes "
    "that include tests can be measured. A needs coverage of at least 90% on every report.",
    "code": "Scan project source in a supported language so function complexity, length and "
    "nesting can be measured.",
    "architecture": "Scan source in a language with import resolution so module dependencies "
    "can be mapped. A needs one-way module dependencies with no cycles.",
    "delivery": "Scan with Git history, or add pull-request data with --hosted github or "
    "--hosted azure-devops. A needs "
    "independent review on most changes, short-lived branches and verified CI checks.",
    "team": "Scan with Git history so author concentration and recent activity can be measured.",
    "dependencies": "Run the dependency inventory with the online vulnerability and license "
    "lookups. A needs no known advisories and identified licenses for every package.",
    "docs": "Scan the full project, including its documentation folders. A needs README, "
    "architecture, development and operations entry points.",
}
_EFFORT = {
    "maintainability.": "L",
    "security.secret_files": "S",
    "documentation.": "S",
    "dependencies.": "M",
}


@dataclass
class Signal:
    """One graded observation that can become a strength, a risk or an action."""

    area: str
    level: int  # 1 worst .. 5 best, the same scale as metric priorities
    title: str
    detail: str
    basis: str = "measured"
    action: str | None = None
    how: str | None = None
    effort: str = "M"
    anchor: str | None = None
    examples: list[dict[str, Any]] = field(default_factory=list)
    target: str | None = None  # what the best-practice (level 5, grade A) state looks like
    # Findings with one remedy share a key; only the action list merges them (see
    # `_merge_duplicate_actions`), grading, risks' evidence and "Best practices" stay per signal.
    remedy: str | None = None
    gaps: tuple[str, ...] = ()  # for remedy "merge-gate": the missing parts, "review" / "checks"
    provider: str | None = None  # "github", "azure-devops", "mixed" or None when unknown


def _pct(value: object) -> str:
    return f"{round(float(value) * 100)}%" if isinstance(value, (int, float)) else "unknown"


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:]


def _automated(ai_delivery: Mapping[str, Any] | None) -> bool:
    return (ai_delivery or {}).get("reading") == "ai_delivery"


def _self_merged_clause(pulls: Mapping[str, Any], automated: bool = False) -> str:
    share = pulls.get("self_merged_without_review_share")
    if not isinstance(share, (int, float)):
        return "who merged each pull request was not measured"
    measured = pulls.get("self_merged_measured")
    scope = f" of {measured} measured" if isinstance(measured, int) else ""
    if automated:
        return (
            f"{_pct(share)}{scope} were opened and merged by the same account with no review, "
            "read here as the automation account"
        )
    return f"{_pct(share)}{scope} were merged by their own author with no review"


def _days(value: object) -> str:
    if not isinstance(value, (int, float)):
        return "unknown"
    if value < 1:
        return f"{round(value * 24)} h" if value * 24 >= 1 else "under an hour"
    return f"{value:.1f} days" if value < 10 else f"{round(value)} days"


def _hours(value: object) -> str:
    return _days(value / 24) if isinstance(value, (int, float)) else "unknown"


def _num(value: float) -> str:
    """A threshold as plain text: 1000 -> '1,000', 2.5 -> '2.5'."""
    return f"{value:,.0f}" if float(value).is_integer() else f"{value:,.2f}".rstrip("0")


def _share(value: float) -> str:
    """A share threshold as a percentage without false rounding (0.025 -> '2.5%')."""
    return f"{_num(round(value * 100, 2))}%"


def _window(days: int) -> str:
    return "the last year" if days == 365 else f"the last {days:,} days"


def _area_for(metric_id: str) -> str | None:
    for prefix, area in _METRIC_AREAS.items():
        if metric_id.startswith(prefix):
            return area
    return None


def primary_hosted(hosted: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    """The pooled multi-repository summary, else the repository with the most pull requests."""
    combined = (hosted or {}).get("combined")
    if isinstance(combined, dict) and isinstance(combined.get("pull_requests"), dict):
        return combined
    rows = [
        row
        for row in (hosted or {}).get("repositories", [])
        if isinstance(row.get("pull_requests"), dict)
    ]
    return max(rows, key=lambda row: row["pull_requests"].get("total", 0), default=None)


def _inline_tests_hidden(tests: Mapping[str, Any], t: Thresholds) -> bool:
    """True when most source commits change Rust, whose inline tests a file list cannot see."""
    source = tests.get("source_commits") or 0
    rust = tests.get("rust_source_commits") or 0
    return bool(source) and rust / source >= t.number("tests.inline_language_share")


def delivery_signals(
    delivery: Mapping[str, Any] | None,
    hosted: Mapping[str, Any] | None,
    thresholds: Thresholds | None = None,
    ai_delivery: Mapping[str, Any] | None = None,
) -> list[Signal]:
    from codespyglass.insights.brief_pipelines import change_path_text

    t = thresholds or default_thresholds()
    automated = _automated(ai_delivery)
    review_low = t.number("review.independent_share_low")
    review_ok = t.number("review.independent_share_consistent")
    review_best = t.number("review.independent_share_best")
    review_target = (
        f"At least {_share(review_best)} of merged pull requests have a review from someone "
        "other than the author."
    )
    signals: list[Signal] = []
    aggregate = (delivery or {}).get("aggregate") or {}
    host = primary_hosted(hosted)
    pulls = (host or {}).get("pull_requests") or {}
    issues = (host or {}).get("issues") or {}
    anchor = "shop-profile"
    providers = {
        str(row.get("provider"))
        for row in (hosted or {}).get("repositories", [])
        if isinstance(row, dict) and row.get("provider")
    }
    provider = next(iter(providers)) if len(providers) == 1 else ("mixed" if providers else None)

    merged = (pulls.get("cycle_time_hours") or {}).get("count") or 0
    if merged >= t.integer("review.min_merged_pull_requests"):
        reviewed = pulls.get("independent_review_share") or 0.0
        detail = (
            f"{_pct(reviewed)} of {merged} merged pull requests had a review from someone other "
            f"than the author; {_self_merged_clause(pulls)}." + change_path_text(hosted, t)
        )
        if automated:
            from codespyglass.insights.ai_delivery import gate_clause

            detail = detail.replace(
                _self_merged_clause(pulls), _self_merged_clause(pulls, automated=True)
            )
            detail += f" {gate_clause(hosted)}."
        if reviewed < review_low:
            signals.append(
                Signal(
                    "delivery",
                    2,
                    "Changes merge without independent review",
                    detail,
                    action="Require an approving review before merge",
                    how="Turn on branch protection for the main branch with at least one required "
                    "approval, and route high-risk areas to a named reviewer.",
                    effort="S",
                    anchor=anchor,
                    target=review_target,
                    remedy="merge-gate",
                    gaps=("review",),
                    provider=provider,
                )
            )
        elif reviewed < review_ok:
            signals.append(
                Signal(
                    "delivery",
                    3,
                    "Code review is inconsistent",
                    detail,
                    action="Make review the default for every change",
                    how="Require an approval on the main branch and track the share of unreviewed "
                    "merges until it stays near zero.",
                    effort="S",
                    anchor=anchor,
                    target=review_target,
                    remedy="merge-gate",
                    gaps=("review",),
                    provider=provider,
                )
            )
        else:
            signals.append(
                Signal(
                    "delivery",
                    5 if reviewed >= review_best else 4,
                    "Changes are independently reviewed",
                    detail,
                    anchor=anchor,
                    target=review_target,
                )
            )
        large = pulls.get("over_1000_lines_share") or 0.0
        size = (pulls.get("merged_size_lines") or {}).get("median")
        large_lines = _num(t.integer("pull_requests.large_lines"))
        large_share = t.number("pull_requests.large_share_warn")
        if large > large_share:
            signals.append(
                Signal(
                    "delivery",
                    3,
                    "Pull requests are often very large",
                    f"{_pct(large)} of merged pull requests change more than {large_lines} lines "
                    f"(median {size or 0:,.0f}). Large changes are hard to review and risky to "
                    "revert.",
                    action="Ship smaller pull requests",
                    how="Agree a soft size limit (for example 400 changed lines), split work "
                    "behind feature flags, and keep generated files out of review diffs.",
                    effort="M",
                    anchor=anchor,
                    target=f"No more than {_share(large_share)} of merged pull requests change "
                    f"more than {large_lines} lines.",
                )
            )
        cycle = (pulls.get("cycle_time_hours") or {}).get("median")
        if (
            isinstance(cycle, (int, float))
            and cycle <= t.number("pull_requests.fast_cycle_hours")
            and reviewed >= review_ok
        ):
            signals.append(
                Signal(
                    "delivery",
                    5,
                    "Reviewed changes merge quickly",
                    f"Median time from opening a pull request to merge is {_hours(cycle)}.",
                    anchor=anchor,
                )
            )
    if issues.get("total", 0) >= t.integer("issues.min_total"):
        stale = issues.get("open_stale_share")
        open_count = issues.get("open", 0)
        resolution = (issues.get("resolution_days") or {}).get("median")
        stale_days = t.integer("issues.stale_days")
        stale_share = t.number("issues.stale_share_warn")
        prompt_days = t.number("issues.prompt_resolution_days")
        prompt_open = t.integer("issues.prompt_max_open")
        if (
            open_count >= t.integer("issues.stale_backlog_min_open")
            and isinstance(stale, (int, float))
            and stale > stale_share
        ):
            signals.append(
                Signal(
                    "delivery",
                    3,
                    "The issue backlog is going stale",
                    f"{open_count} issues are open and {_pct(stale)} have had no update in "
                    f"{stale_days} days.",
                    action="Triage the stale issue backlog",
                    how=f"Close or re-confirm every issue with no update in {stale_days} days, "
                    "label bugs separately from requests, and review the backlog on a fixed "
                    "cadence.",
                    effort="S",
                    anchor=anchor,
                    target=f"No more than {_share(stale_share)} of open issues go {stale_days} "
                    f"days without an update, with a median time to close of {_num(prompt_days)} "
                    "days or less.",
                )
            )
        elif (
            isinstance(resolution, (int, float))
            and resolution <= prompt_days
            and open_count <= prompt_open
        ):
            signals.append(
                Signal(
                    "delivery",
                    5,
                    "Issues are tracked and closed promptly",
                    f"{issues.get('closed', 0)} of {issues['total']} issues are closed; median "
                    f"time to close is {_days(resolution)}.",
                    anchor=anchor,
                )
            )
    if not aggregate:
        return signals

    integration = aggregate.get("integration") or {}
    if (
        merged < t.integer("review.min_merged_pull_requests")
        and integration.get("style") == "direct"
        and aggregate.get("commits", 0) >= t.integer("integration.direct_min_commits")
    ):
        signals.append(
            Signal(
                "delivery",
                3,
                "No visible review flow in Git history",
                "Most mainline commits carry no merge or pull-request marker, so changes appear "
                "to land directly on the main branch.",
                basis="heuristic",
                action="Introduce pull requests with a required review",
                how="Protect the main branch, merge through pull requests and require one "
                "approval. Hosted pull-request data would confirm current practice.",
                effort="S",
                anchor=anchor,
                remedy="merge-gate",
                gaps=("review",),
                target="Changes land through pull requests, and at least "
                f"{_share(review_best)} of them have a review from someone other than the author.",
            )
        )
    lifetime = aggregate.get("branch_lifetime") or {}
    long_tail = t.number("branches.long_tail_p90_days")
    short_median = t.number("branches.short_median_days")
    if (lifetime.get("measured_branches") or 0) >= t.integer("branches.min_measured"):
        median_days, p90 = lifetime.get("median_days"), lifetime.get("p90_days")
        detail = (
            f"Across {lifetime['measured_branches']} merged branches the median lifetime is "
            f"{_days(median_days)} and 90% merge within {_days(p90)}."
        )
        if isinstance(p90, (int, float)) and p90 > long_tail:
            signals.append(
                Signal(
                    "delivery",
                    3,
                    "Some branches live for weeks before merging",
                    detail,
                    action="Shorten branch lifetime",
                    how="Merge to the main branch at least every few days, using feature flags "
                    "for unfinished work, so integration problems surface early.",
                    effort="M",
                    anchor=anchor,
                    target=f"90% of branches merge within {_num(long_tail)} days and the median "
                    f"branch lives {_num(short_median)} days or less.",
                )
            )
        elif isinstance(median_days, (int, float)) and median_days <= short_median:
            signals.append(
                Signal(
                    "delivery",
                    5,
                    "Work is integrated in small, short-lived branches",
                    detail,
                    anchor=anchor,
                )
            )
    branches = aggregate.get("open_branches") or {}
    stale_branches = branches.get("unmerged_over_90_days") or 0
    branch_days = t.integer("branches.stale_days")
    stale_warn = t.integer("branches.stale_count_warn")
    if stale_branches >= stale_warn:
        signals.append(
            Signal(
                "delivery",
                3 if stale_branches >= t.integer("branches.stale_count_high") else 4,
                "Stale unmerged branches are accumulating",
                f"{stale_branches} unmerged branches have had no commit for more than "
                f"{branch_days} days (oldest {_days(branches.get('oldest_unmerged_days'))}).",
                action="Clean up stale branches",
                how=f"Review each unmerged branch older than {branch_days} days: merge, turn into "
                "an issue, or delete. Enable automatic branch deletion after merge.",
                effort="S",
                anchor=anchor,
                target=f"Fewer than {stale_warn} unmerged branches have gone more than "
                f"{branch_days} days without a commit.",
            )
        )
    tests = aggregate.get("test_discipline") or {}
    tests_best = t.number("tests.share_best")
    tests_target = (
        f"At least {_share(tests_best)} of commits that change source code also change a test file."
    )
    if (tests.get("source_commits") or 0) >= t.integer("tests.min_source_commits"):
        share = tests.get("share") or 0.0
        detail = (
            f"{_pct(share)} of {tests['source_commits']} commits that change source code also "
            "change a test file."
        )
        # Rust unit tests live inline in the source file (#225), so a low share there
        # says nothing about testing: only the strength below is still raised.
        hidden = _inline_tests_hidden(tests, t)
        if share < t.number("tests.share_rare") and not hidden:
            signals.append(
                Signal(
                    "testing",
                    2,
                    "Code changes rarely come with tests",
                    detail,
                    basis="heuristic",
                    action="Make tests part of every change",
                    how="Add a test for each bug fix first, run the suite in CI on every pull "
                    "request, and ask reviewers to check for tests.",
                    effort="L",
                    anchor=anchor,
                    target=tests_target,
                )
            )
        elif share < t.number("tests.share_some") and not hidden:
            signals.append(
                Signal(
                    "testing",
                    3,
                    "Tests accompany only some changes",
                    detail,
                    basis="heuristic",
                    action="Raise the share of changes that include tests",
                    how="Start with the most frequently changed files and require a test with "
                    "each fix there.",
                    effort="M",
                    anchor=anchor,
                    target=tests_target,
                )
            )
        elif share >= t.number("tests.share_good"):
            signals.append(
                Signal(
                    "testing",
                    5 if share >= tests_best else 4,
                    "Tests change alongside code",
                    detail,
                    basis="heuristic",
                    anchor=anchor,
                    target=tests_target,
                )
            )
    mix = aggregate.get("work_mix") or {}
    revert_share = t.number("work.revert_share_warn")
    if (mix.get("revert_share") or 0) > revert_share:
        signals.append(
            Signal(
                "delivery",
                3,
                "Changes are reverted unusually often",
                f"{_pct(mix['revert_share'])} of commits are reverts, which points to problems "
                "found after merge.",
                basis="heuristic",
                action="Catch failures before merge",
                how="Review what the reverted changes had in common and add the missing check "
                "(test, review or staged rollout) to the merge path.",
                effort="M",
                anchor=anchor,
                target=f"No more than {_share(revert_share)} of commits are reverts.",
            )
        )
    people = aggregate.get("people") or {}
    recent = people.get("recent") or {}
    accounts, bus_factor = recent.get("author_accounts"), recent.get("bus_factor")
    window = _window(t.integer("history.recent_days"))
    periods = (delivery or {}).get("activity_periods") or {}
    bus_best = t.integer("team.bus_factor_best")
    team_target = (
        f"At least {bus_best} author accounts are needed to cover half of the commits in {window}."
    )
    # Under the AI-delivery reading, concentration is a fact on a tile and never a grade.
    if accounts and not automated:
        detail = (
            f"In {window}{bracketed(periods.get('contributors'))} {accounts} author account(s) "
            "committed; the top account wrote "
            f"{_pct(recent.get('top_author_share'))} of commits, and "
            f"{people.get('active_last_90_days', 0)} were active in the final "
            f"{t.integer('team.active_days')} days{bracketed(periods.get('active_accounts'))}."
        )
        if bus_factor == 1:
            signals.append(
                Signal(
                    "team",
                    2,
                    "One person carries most of the work"
                    if accounts > 1
                    else "A single maintainer carries all of the work",
                    detail,
                    action="Reduce single-person dependency",
                    how="Pair a second engineer on the busiest areas, rotate ownership of "
                    "releases and on-call, and write down the operational knowledge that only "
                    "one person holds.",
                    effort="L",
                    anchor=anchor,
                    target=team_target,
                )
            )
        elif bus_factor == 2:
            signals.append(
                Signal(
                    "team",
                    3,
                    "Knowledge is concentrated in two people",
                    detail,
                    action="Broaden ownership of the code",
                    how="Give a third engineer review duty and a share of changes in the areas "
                    "the top two contributors dominate.",
                    effort="M",
                    anchor=anchor,
                    target=team_target,
                )
            )
        else:
            signals.append(
                Signal(
                    "team",
                    4 if (bus_factor or 0) < bus_best else 5,
                    "Work is spread across several contributors",
                    detail,
                    anchor=anchor,
                    target=team_target,
                )
            )
    inactive = people.get("inactive_author_line_share")
    inactive_share = t.number("team.inactive_line_share_warn")
    inactive_days = t.integer("team.inactive_days")
    # An agent account that stopped committing is not a person who left.
    if isinstance(inactive, (int, float)) and inactive >= inactive_share and not automated:
        signals.append(
            Signal(
                "team",
                2,
                "Most of the code was written by people who are no longer active",
                f"{_pct(inactive)} of changed lines came from accounts with no commit in the last "
                f"{inactive_days} days of history{bracketed(periods.get('inactive_accounts'))}. "
                f"Lines are counted over all history read{bracketed(periods.get('history'))}. "
                "Aliases are not merged, so a changed e-mail can inflate this.",
                basis="heuristic",
                action="Recover knowledge of inherited code",
                how="Identify the areas the current team has not touched, schedule walkthroughs "
                "or characterization tests there, and document how they are deployed.",
                effort="L",
                anchor=anchor,
                target=f"Less than {_share(inactive_share)} of changed lines come from accounts "
                f"with no commit in the last {inactive_days} days.",
            )
        )
    return signals


def _module_graph_notes(non_production: int, layering: Sequence[Mapping[str, Any]]) -> str:
    """Informational sentences about edges kept out of the cycle grade."""
    notes = ""
    if non_production:
        notes += (
            f" {non_production} further edge{'s' if non_production != 1 else ''} from tests, "
            "build configuration and tooling scripts join these modules; not graded."
        )
    if layering:
        first = layering[0]
        notes += (
            f" {len(layering)} production module dependenc{'ies' if len(layering) != 1 else 'y'}"
            f" reach into a scripts or tools folder (for example {first['source']} → "
            f"{first['target']}); a layering note, not graded."
        )
    return notes


def structure_signals(
    graph: Mapping[str, Any] | None,
    hotspots: Sequence[Mapping[str, Any]],
    knowledge: Mapping[str, Any] | None,
    hidden: Sequence[Mapping[str, Any]],
    thresholds: Thresholds | None = None,
    ai_delivery: Mapping[str, Any] | None = None,
) -> list[Signal]:
    t = thresholds or default_thresholds()
    signals: list[Signal] = []
    modules = (graph or {}).get("modules") or []
    edges = (graph or {}).get("edges") or []
    cycles = (graph or {}).get("cycles") or []
    non_production = int(((graph or {}).get("non_production_edges") or {}).get("count") or 0)
    layering = (graph or {}).get("layering_notes") or []
    notes = _module_graph_notes(non_production, layering)
    layering_examples = [
        {
            "path": f"{note['source']} → {note['target']}",
            "detail": f"layering note, not graded: {note['imports']} production import(s) of a "
            "tooling folder"
            + (f", e.g. {note['examples'][0]['from']}" if note.get("examples") else ""),
        }
        for note in layering[:2]
    ]
    # Graphs written before edges carried a role count every edge as production.
    production_edges = [edge for edge in edges if edge.get("production", True)]
    if production_edges:
        if cycles:
            largest = cycles[0]
            involved = sum(len(cycle) for cycle in cycles)
            signals.append(
                Signal(
                    "architecture",
                    2 if len(largest) >= t.integer("architecture.large_cycle_modules") else 3,
                    "Modules depend on each other in a cycle",
                    f"{involved} of {len(modules)} modules sit in {len(cycles)} dependency "
                    f"cycle(s); the largest links {len(largest)} modules "
                    f"({', '.join(largest[:4])}{'…' if len(largest) > 4 else ''}). Cyclic modules "
                    "cannot be understood, tested or replaced on their own." + notes,
                    action="Break the module dependency cycles",
                    how="Pick the weakest back-reference in the cycle (the edge with the fewest "
                    "imports), move the shared types into a lower-level module, and add a check "
                    "that keeps the dependency one-way.",
                    effort="L",
                    anchor="module-map",
                    examples=[
                        {
                            "path": f"{edge['source']} → {edge['target']}",
                            "detail": f"{edge['imports'] + edge['calls']} reference(s) against "
                            "the main direction"
                            + (
                                f", e.g. {edge['examples'][0]['from']}"
                                if edge.get("examples")
                                else ""
                            ),
                        }
                        for edge in sorted(
                            (e for e in edges if e.get("feedback")),
                            key=lambda e: e["imports"] + e["calls"],
                        )[:4]
                    ]
                    + layering_examples,
                    target="Module dependencies flow one way, with no dependency cycles.",
                )
            )
        else:
            signals.append(
                Signal(
                    "architecture",
                    5,
                    "Module dependencies flow one way",
                    f"{len(production_edges)} import relationships between "
                    f"{len(modules)} modules contain no cycles." + notes,
                    anchor="module-map",
                    examples=layering_examples,
                )
            )
    window = _window(t.integer("history.recent_days"))
    if hotspots:
        worst = hotspots[0]
        signals.append(
            Signal(
                "code",
                2 if len(hotspots) >= t.integer("hotspots.many_files") else 3,
                "Complex files are also the most frequently changed",
                f"{len(hotspots)} file(s) combine high complexity with frequent change; "
                f"{worst['path']} changed {worst['recent_commits']} times in {window}"
                f"{bracketed(worst.get('period'))} with a decision score of {worst['max_decision_score']}. This is where defects are "
                "most likely.",
                action="Stabilize the high-churn, high-complexity files first",
                how="Before refactoring, pin current behaviour with tests; then extract the "
                "most-edited branches into small functions. Work down the hotspot list.",
                effort="L",
                anchor="hotspots",
                examples=[
                    {
                        "path": row["path"],
                        "detail": f"{row['recent_commits']} changes; decision score "
                        f"{row['max_decision_score']}",
                    }
                    for row in hotspots[:3]
                ],
                target=f"No file combines {t.integer('hotspots.min_recent_commits')} or more "
                f"changes in {window} with a decision score of "
                f"{t.integer('hotspots.min_decision_score')} or more.",
            )
        )
    solo = (knowledge or {}).get("single_author_modules") or []
    solo_share = t.number("knowledge.single_author_share")
    if solo and not _automated(ai_delivery):
        share = (knowledge or {}).get("single_author_loc_share") or 0.0
        signals.append(
            Signal(
                "team",
                2 if share >= t.number("knowledge.solo_line_share_high") else 3,
                "Whole modules have effectively one author",
                f"{len(solo)} module(s) holding {_pct(share)} of source lines have "
                f"{_share(solo_share)} or more of their changes from a single account (for "
                f"example {solo[0]['id']}).",
                action="Add a second maintainer to single-author modules",
                how="For each listed module, assign a reviewer who then makes the next few "
                "changes there.",
                effort="M",
                anchor="module-map",
                examples=[
                    {"path": row["id"], "detail": f"{_pct(row['top_author_share'])} one author"}
                    for row in solo[:3]
                ],
                target=f"No listed module gets {_share(solo_share)} or more of its changes from a "
                "single account.",
            )
        )
    hidden_pairs = t.integer("coupling.min_hidden_pairs")
    if len(hidden) >= hidden_pairs:
        signals.append(
            Signal(
                "architecture",
                3,
                "Files in separate modules always change together",
                f"{len(hidden)} file pairs in different modules change together but have no "
                f"import link (for example {hidden[0]['left']} with {hidden[0]['right']}). This "
                "hints at duplicated logic or an implicit contract.",
                basis="heuristic",
                action="Make hidden couplings explicit",
                how="For each pair, check whether logic is duplicated or a shared schema is "
                "being edited by hand in two places; extract it or add a contract test.",
                effort="M",
                anchor="hotspots",
                target=f"Fewer than {hidden_pairs} file pairs in different modules change "
                "together without an import link.",
            )
        )
    return signals


def _best_practice(item: Mapping[str, Any]) -> str | None:
    """The level-5 rubric criterion, which is the metric's best-practice definition."""
    for row in item.get("criteria") or []:
        if isinstance(row, Mapping) and row.get("level") == 5 and row.get("criterion"):
            return str(row["criterion"])
    return None


def _priority_signals(
    priorities: Sequence[Mapping[str, Any]],
) -> tuple[list[Signal], list[str], list[dict[str, Any]], dict[str, str]]:
    from codespyglass.renderers.priority_dashboard import priority_anchor

    signals: list[Signal] = []
    unmeasured: list[str] = []
    unmeasured_by_area: list[dict[str, Any]] = []
    not_applicable: dict[str, str] = {}
    for item in priorities:
        metric_id = str(item.get("metric_id"))
        area = _area_for(metric_id)
        level = item.get("level")
        if item.get("kind") not in {None, "product"} or area is None:
            continue
        if item.get("not_applicable_reason") and level is None:
            not_applicable[area] = str(item["not_applicable_reason"])
            continue
        if not isinstance(level, int):
            unmeasured.append(f"{item.get('title')}: {item.get('summary')}")
            unmeasured_by_area.append(
                {
                    "area": area,
                    "title": str(item.get("title")),
                    "current": str(item.get("summary")),
                    "target": _best_practice(item),
                }
            )
            continue
        effort = next((e for prefix, e in _EFFORT.items() if metric_id.startswith(prefix)), "M")
        signals.append(
            Signal(
                area,
                level,
                str(item.get("title")),
                str(item.get("summary")),
                action=_UNCONFIRMED_SECRETS_TITLE
                if metric_id == "security.exposed_secrets" and level >= 3
                else _ACTION_TITLES.get(metric_id, str(item.get("title"))),
                how=str(item.get("action") or ""),
                effort=effort,
                anchor=priority_anchor(metric_id),
                examples=[
                    {key: example.get(key) for key in ("path", "line", "detail")}
                    for example in (item.get("examples") or [])[:3]
                    if isinstance(example, dict)
                ],
                target=_best_practice(item),
            )
        )
    return signals, unmeasured, unmeasured_by_area, not_applicable


_GATE_PARTS = {
    "github": {
        "review": "a pull request with at least one approving review",
        "checks": "the CI workflow's jobs as required status checks (so a pull request "
        "cannot merge while checks fail, are missing or are still running)",
    },
    "azure-devops": {
        "review": "a Minimum number of reviewers policy (at least 1, without letting authors "
        "approve their own changes)",
        "checks": "a required Build validation policy for the main pipeline",
    },
    None: {
        "review": "at least one approving review",
        "checks": "a passing build or status check",
    },
}
_GATE_WHERE = {
    "github": "On the default branch, add a branch ruleset (or classic branch protection) that "
    "requires {parts}, with no bypass for administrators; an organization ruleset covers all "
    "repositories at once.",
    "azure-devops": "On the default branch, add {parts}; a project-level default-branch policy "
    "covers all repositories at once.",
    None: "Protect the default branch in the hosting settings and require {parts}.",
}
_GATE_NAMES = {"github": "GitHub", "azure-devops": "Azure DevOps"}
_GATE_ACTIONS = {
    ("review",): "Require an approving review before merge",
    ("checks",): "Require passing checks before merge",
    ("checks", "review"): "Require passing checks and an approving review before merge",
}
_EFFORTS = ("S", "M", "L")


def _gate_how(provider: str | None, gaps: Sequence[str]) -> str:
    def one(key: str | None) -> str:
        parts = " and ".join(_GATE_PARTS[key][gap] for gap in ("review", "checks") if gap in gaps)
        return _GATE_WHERE[key].format(parts=parts)

    if provider == "mixed":
        return " ".join(f"{name}: {one(key)}" for key, name in _GATE_NAMES.items())
    return one(provider if provider in _GATE_NAMES else None)


def _merge_remedy_group(group: Sequence[Signal]) -> Signal:
    """One action for findings that all ask for the same merge gate."""
    worst = min(group, key=lambda signal: signal.level)
    merged = Signal(**{**asdict(worst), "examples": []})
    if len(group) == 1:
        merged.examples = list(worst.examples)
        return merged
    providers = {signal.provider for signal in group if signal.provider}
    provider = next(iter(providers)) if len(providers) == 1 else ("mixed" if providers else None)
    gaps = tuple(sorted({gap for signal in group for gap in signal.gaps})) or ("checks", "review")
    merged.detail = " ".join(signal.detail for signal in group)
    merged.provider, merged.gaps = provider, gaps
    merged.action = _GATE_ACTIONS[gaps]
    merged.how = _gate_how(provider, gaps)
    merged.effort = max((signal.effort for signal in group), key=_EFFORTS.index)
    if any(signal.basis != "measured" for signal in group):
        merged.basis = "heuristic"
    if len(gaps) == 2:
        merged.title = "Changes can merge without passing checks or an independent review"
    merged.examples = [e for signal in group for e in signal.examples][:4]
    return merged


def _merge_duplicate_actions(signals: Sequence[Signal]) -> list[Signal]:
    """Findings that prescribe one fix become one action.

    Signals sharing a `remedy` key merge by that key; others merge when their area and fix text
    are identical.
    """
    groups: dict[tuple[str, str], list[Signal]] = {}
    for signal in signals:
        key = (
            signal.area,
            f"remedy:{signal.remedy}" if signal.remedy else signal.how or signal.title,
        )
        groups.setdefault(key, []).append(signal)
    result: list[Signal] = []
    for (_, group_key), group in groups.items():
        if group_key.startswith("remedy:"):
            result.append(_merge_remedy_group(group))
            continue
        kept = Signal(**{**asdict(group[0]), "examples": list(group[0].examples)})
        for signal in group[1:]:
            if signal.level < kept.level:
                kept.level, kept.anchor = signal.level, signal.anchor
            kept.detail = f"{kept.detail} {signal.detail}"
            if kept.area == "code" and kept.anchor and kept.anchor.startswith("priority-maintain"):
                kept.title = "Functions are too complex, too long or too deeply nested"
                kept.action = "Simplify the most complex and longest functions"
        result.append(kept)
    return result


def shop_profile(
    delivery: Mapping[str, Any] | None,
    hosted: Mapping[str, Any] | None,
    thresholds: Thresholds | None = None,
    ai_delivery: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Plain-language tiles describing how the team appears to work."""
    from codespyglass.insights.ai_delivery import gate_clause, tile_value

    t = thresholds or default_thresholds()
    automated = _automated(ai_delivery)
    aggregate = (delivery or {}).get("aggregate") or {}
    host = primary_hosted(hosted)
    pulls = (host or {}).get("pull_requests") or {}
    issues = (host or {}).get("issues") or {}
    tiles: list[dict[str, Any]] = []

    def tile(
        identifier: str,
        title: str,
        value: str,
        detail: str,
        tone: str = "neutral",
        basis: str = "measured",
    ) -> None:
        tiles.append(
            {
                "id": identifier,
                "title": title,
                "value": value,
                "detail": detail,
                "tone": tone,
                "basis": basis,
            }
        )

    integration = aggregate.get("integration") or {}
    if integration:
        labels = {
            "merge": "Branch and merge",
            "squash": "Squash-merge pull requests",
            "direct": "Direct to main",
            "mixed": "Mixed",
            "unknown": "Unknown",
        }
        tile(
            "integration",
            "How changes land",
            labels.get(str(integration.get("style")), "Unknown"),
            f"{integration.get('detail')} {_pct(integration.get('merge_share'))} of mainline "
            "commits are merges.",
            "warn" if integration.get("style") == "direct" else "neutral",
            "heuristic",
        )
    lifetime = aggregate.get("branch_lifetime") or {}
    if lifetime.get("measured_branches"):
        median_days, p90 = lifetime.get("median_days"), lifetime.get("p90_days")
        short = isinstance(median_days, (int, float)) and median_days <= t.number(
            "branches.short_median_days"
        )
        long_tail = isinstance(p90, (int, float)) and p90 > t.number("branches.long_tail_p90_days")
        tile(
            "branch-lifetime",
            "Feature branch lifetime",
            f"{_days(median_days)} median",
            f"90% merge within {_days(p90)}; longest {_days(lifetime.get('longest_days'))}, over "
            f"{lifetime['measured_branches']} merged branches. "
            + (
                "Short branches mean work is integrated continuously in small steps."
                if short and not long_tail
                else "Long-lived branches mean big-batch integration and late surprises."
                if long_tail
                else "Most work integrates within days."
            ),
            "warn" if long_tail else "good" if short else "ok",
        )
    if (pulls.get("cycle_time_hours") or {}).get("count"):
        cycle = pulls["cycle_time_hours"]
        tile(
            "pr-cycle",
            "Pull request cycle time",
            f"{_hours(cycle.get('median'))} median",
            f"From opening to merge across {cycle['count']} merged pull requests; 90% within "
            f"{_hours(cycle.get('p90'))}.",
            "neutral",
        )
        reviewed = pulls.get("independent_review_share")
        review_low = t.number("review.independent_share_low")
        review_ok = t.number("review.independent_share_consistent")
        tile(
            "pr-review",
            "Independent review",
            f"{_pct(reviewed)} reviewed",
            f"{_sentence(_self_merged_clause(pulls, automated))}. "
            + (f"{gate_clause(hosted)}. " if automated else "")
            + (
                "Pull requests are used as a merge mechanism, not a review gate."
                if isinstance(reviewed, (int, float)) and reviewed < review_low
                else ""
            ),
            "bad"
            if isinstance(reviewed, (int, float)) and reviewed < review_low
            else "warn"
            if isinstance(reviewed, (int, float)) and reviewed < review_ok
            else "good",
        )
        size = pulls.get("merged_size_lines") or {}
        large = pulls.get("over_1000_lines_share")
        if isinstance(size.get("median"), (int, float)):
            tile(
                "pr-size",
                "Pull request size",
                f"{size['median']:,.0f} lines median",
                f"{_pct(large)} of merged pull requests change more than "
                f"{_num(t.integer('pull_requests.large_lines'))} lines.",
                "warn"
                if isinstance(large, (int, float))
                and large > t.number("pull_requests.large_share_warn")
                else "ok",
            )
        else:
            reason = str(
                (pulls.get("unavailable") or {}).get("merged_size_lines")
                or "Changed line counts were not available for merged pull requests."
            )
            azure = (host or {}).get("provider") == "azure-devops"
            tile(
                "pr-size",
                "Pull request size",
                reason if azure else "Not measured",
                "The large pull-request signal cannot fire without line counts."
                if azure
                else reason,
            )
    if issues.get("total"):
        resolution = issues.get("resolution_days") or {}
        kinds = issues.get("by_kind") or {}
        typed = issues.get("kind_source") == "work_item_type"
        flow = (
            f"Median time to close {_days(resolution.get('median'))}. "
            + ("Bugs by work-item type: " if typed else "Labelled bugs: ")
            + f"{kinds.get('bug', 0)}; features: {kinds.get('feature', 0)}."
        )
        tile(
            "issues",
            "Work-item flow" if typed else "Issue flow",
            f"{issues.get('open', 0)} open / {issues['total']} total",
            f"{flow} {_pct(issues.get('open_stale_share'))} of open "
            + ("work items" if typed else "issues")
            + " are stale."
            if issues.get("open")
            else flow,
            "ok",
        )
    cadence = aggregate.get("cadence") or {}
    if cadence:
        weekend, late = cadence.get("weekend_share") or 0.0, cadence.get("after_hours_share") or 0.0
        off_hours = weekend + late
        off_warn = t.number("cadence.off_hours_share_warn")
        start = t.integer("cadence.workday_start_hour")
        end = t.integer("cadence.workday_end_hour")
        tile(
            "cadence",
            "Working rhythm",
            f"{_pct(cadence.get('active_week_share'))} of weeks active",
            f"{cadence.get('commits_per_active_week')} commits per active week; longest quiet gap "
            f"{_days(cadence.get('longest_gap_days'))}. {_pct(weekend)} of commits are on weekends "
            f"and {_pct(late)} outside {start:02d}:00–{end:02d}:00. "
            + (
                "Commit times show when automation ran, not when people worked."
                if automated
                else "That much off-hours work suggests a side project, a distributed team or "
                "sustained crunch."
                if off_hours > off_warn
                else ""
            ),
            "warn" if off_hours > off_warn and not automated else "neutral",
            "heuristic",
        )
    size = aggregate.get("commit_size") or {}
    if size.get("median_lines") is not None:
        tile(
            "commit-size",
            "Commit size",
            f"{size['median_lines']:,.0f} lines median",
            f"{_pct(size.get('over_500_lines_share'))} of commits change more than "
            f"{_num(t.integer('commits.large_lines'))} lines.",
            "warn"
            if (size.get("over_500_lines_share") or 0) > t.number("commits.large_share_warn")
            else "ok",
        )
    mix = aggregate.get("work_mix") or {}
    if mix:
        fix = mix.get("fix_share") or 0.0
        tile(
            "work-mix",
            "Fixes versus new work",
            f"{_pct(fix)} fixes",
            f"Share of commits whose subject reads as a fix; {_pct(mix.get('revert_share'))} are "
            f"reverts. {_pct(mix.get('conventional_subject_share'))} of subjects follow a "
            f"structured convention and {_pct(mix.get('issue_reference_share'))} reference an "
            "issue or pull request.",
            "warn" if fix > t.number("work.fix_share_warn") else "neutral",
            "heuristic",
        )
    tests = aggregate.get("test_discipline") or {}
    if tests.get("source_commits"):
        share = tests.get("share") or 0.0
        hidden = _inline_tests_hidden(tests, t)
        tile(
            "tests",
            "Tests change with code",
            _pct(share),
            f"Of {tests['source_commits']} commits that change source code, this share also "
            "changes a test file."
            + (
                f" {tests.get('rust_source_commits')} of them change Rust source, whose unit "
                "tests usually sit inline in the same file under #[cfg(test)], so this share "
                "undercounts them and is not graded."
                if hidden
                else ""
            ),
            "neutral"
            if hidden
            else "bad"
            if share < t.number("tests.share_rare")
            else "warn"
            if share < t.number("tests.share_some")
            else "good"
            if share >= t.number("tests.share_good")
            else "ok",
            "heuristic",
        )
    ai = aggregate.get("ai_assistance") or {}
    if ai.get("ai_coauthored_commits"):
        tile(
            "ai",
            "AI-assisted commits",
            _pct(ai.get("share")),
            f"{ai['ai_coauthored_commits']} commits name an AI assistant as co-author. Review "
            "and test discipline matter more as this share grows.",
            "neutral",
        )
    if ai_delivery and (aggregate or ai_delivery.get("set_by") == "user"):
        tile(
            "ai-delivery",
            "AI-assisted delivery",
            tile_value(ai_delivery),
            str(ai_delivery.get("summary") or ""),
            "neutral",
            "heuristic",
        )
    people = aggregate.get("people") or {}
    recent = people.get("recent") or {}
    periods = (delivery or {}).get("activity_periods") or {}
    if recent.get("author_accounts"):
        bus = recent.get("bus_factor")
        tile(
            "people",
            "Who does the work",
            f"{bus} account(s) make half of commits" if bus else "Unknown",
            f"{recent['author_accounts']} author accounts in "
            f"{_window(t.integer('history.recent_days'))}"
            f"{bracketed(periods.get('contributors'))}; "
            f"{people.get('active_last_90_days', 0)} active"
            f"{bracketed(periods.get('active_accounts'))} in the final "
            f"{t.integer('team.active_days')} days. Top account: "
            f"{_pct(recent.get('top_author_share'))} of commits."
            + (
                " Under automated delivery this is expected and is not graded." if automated else ""
            ),
            "neutral" if automated else "bad" if bus == 1 else "warn" if bus == 2 else "good",
        )
    releases = aggregate.get("releases") or {}
    if releases:
        tags = releases.get("tags") or 0
        tile(
            "releases",
            "Release cadence",
            f"{tags} tagged release(s)" if tags else "No release tags",
            (
                f"Median {_days(releases.get('median_days_between_tags'))} between tags; last tag "
                f"{_days(releases.get('days_since_last_tag'))} ago."
                if tags > 1
                else "Releases are not marked with Git tags, so cadence is not visible "
                "from history."
            ),
            "neutral",
            "measured",
        )
    from codespyglass.insights.brief_pipelines import pipeline_tiles

    tiles.extend(pipeline_tiles(hosted, t))
    branches = aggregate.get("open_branches") or {}
    if branches.get("total_branches") is not None:
        stale = branches.get("unmerged_over_90_days") or 0
        tile(
            "branches",
            "Unmerged branches",
            f"{branches.get('unmerged', 0)} unmerged",
            f"{stale} have had no commit in over {t.integer('branches.stale_days')} days. Based "
            "on refs present in this clone.",
            "warn" if stale >= t.integer("branches.stale_count_warn") else "ok",
        )
    return tiles


def _area_path_to_a(
    area: str, mine: Sequence[Signal], unmeasured: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    """Each signal below best practice, its current state and the best-practice target."""
    steps: list[dict[str, Any]] = [
        {
            "title": signal.title,
            "current": signal.detail,
            "level": signal.level,
            "grade": GRADES[signal.level],
            "basis": signal.basis,
            "target": signal.target
            or "No best-practice definition is recorded for this signal; resolve the finding so it no "
            "longer applies.",
            "anchor": signal.anchor,
        }
        for signal in mine
        if signal.level < 5
    ]
    steps += [
        {
            "title": row["title"],
            "current": row["current"],
            "level": None,
            "grade": None,
            "basis": "unavailable",
            "target": row["target"] or "Measure this check so it can be graded.",
            "anchor": None,
        }
        for row in unmeasured
        if row["area"] == area
    ]
    return {
        "status": "graded" if mine else "not_measured",
        "measure": None if mine else _MEASURE_TO_GRADE[area],
        "steps": steps,
    }


def _overall_path_to_a(
    areas: Sequence[Mapping[str, Any]], graded: bool, spread: int
) -> dict[str, Any]:
    floor = 5 - spread
    rule = "Overall A needs the graded areas to average above 4.5 on the 1–5 scale (B is 4, A is 5)"
    rule += f" and no graded area below {GRADES[floor]}." if floor > 1 else "."
    below = sorted(
        (area for area in areas if area["level"] is not None and area["level"] < 5),
        key=lambda area: (area["level"], _AREA_ORDER[area["id"]]),
    )
    missing = [
        area["title"]
        for area in areas
        if area["level"] is None and not area.get("not_applicable_reason")
    ]
    not_applicable = [area["title"] for area in areas if area.get("not_applicable_reason")]
    return {
        "summary": rule
        if graded
        else "No area had enough evidence to grade. Measure at least one area first.",
        "raise": [
            {
                "id": area["id"],
                "title": area["title"],
                "grade": area["grade"],
                "blocking": area["level"] < floor,
            }
            for area in below
        ],
        "unmeasured_areas": missing,
        "not_applicable_areas": not_applicable,
        "note": "Unmeasured areas are left out of the grade, so measuring them can change it."
        if missing
        else None,
    }


def external_tool_coverage_limits(
    runs: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Coverage gaps an optional tool recorded that a reader of an area must see.

    Today that is a secret scan whose input snapshot omitted first-party files: its
    clean result covers only part of the team's code.
    """
    rows = []
    for run in runs:
        if not isinstance(run, Mapping) or not isinstance(run.get("coverage_limitation"), str):
            continue
        rows.append(
            {
                "area": "security",
                "title": f"Partial secret scan ({run.get('label') or run.get('tool_id')})",
                "current": str(run["coverage_limitation"]),
                "target": "Scan every first-party file: raise --tool-max-files or "
                "--tool-max-bytes until no first-party file is omitted.",
            }
        )
    return rows


def build_brief(
    priorities: Sequence[Mapping[str, Any]],
    *,
    delivery: Mapping[str, Any] | None = None,
    hosted: Mapping[str, Any] | None = None,
    module_graph: Mapping[str, Any] | None = None,
    hotspots: Sequence[Mapping[str, Any]] = (),
    knowledge: Mapping[str, Any] | None = None,
    hidden_coupling: Sequence[Mapping[str, Any]] = (),
    thresholds: Thresholds | None = None,
    external_tool_runs: Sequence[Mapping[str, Any]] = (),
    coverage_gaps: Sequence[Mapping[str, Any]] = (),
    ai_delivery: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Roll graded evidence up into areas, strengths, risks and ordered actions.

    ``coverage_gaps`` are checks that could not run (``area``, ``title``, ``current``,
    ``target``); they appear under the area's path to A and in the unmeasured list.
    ``ai_delivery`` is the assessment from `codespyglass.insights.ai_delivery`; its reading
    decides whether Team & knowledge grades commit concentration or knowledge preservation.
    """
    from codespyglass.insights.ai_delivery import knowledge_signals, operator_gap, reading_note
    from codespyglass.insights.brief_pipelines import (
        annotate_ci_evidence,
        pipeline_signals,
        unmeasured_notes,
    )

    t = thresholds or default_thresholds()
    metric_signals, unmeasured, unmeasured_by_area, not_applicable = _priority_signals(priorities)
    operator_rows = operator_gap(ai_delivery, hosted, t)
    coverage_gaps = [*coverage_gaps, *operator_rows]
    unmeasured_by_area = [*unmeasured_by_area, *(dict(gap) for gap in coverage_gaps)]
    unmeasured = [*unmeasured, *(f"{gap['title']}: {gap['current']}" for gap in coverage_gaps)]
    signals = [
        *metric_signals,
        *delivery_signals(delivery, hosted, t, ai_delivery),
        *knowledge_signals(ai_delivery, delivery, hosted, t),
        *pipeline_signals(hosted, t),
        *structure_signals(module_graph, hotspots, knowledge, hidden_coupling, t, ai_delivery),
    ]
    # A not-applicable metric (#160) also sets aside the area's commit-based heuristics; a
    # measured signal, such as published pipeline test results, still grades the area.
    signals = [
        signal
        for signal in signals
        if not (signal.area in not_applicable and signal.basis == "heuristic")
    ]
    annotate_ci_evidence(signals, hosted, t)
    coverage_limits = external_tool_coverage_limits(external_tool_runs)
    unmeasured = [*unmeasured, *unmeasured_notes(hosted)]
    unmeasured += [f"{row['title']}: {row['current']}" for row in coverage_limits]
    unmeasured_by_area = [*unmeasured_by_area, *coverage_limits]
    area_limitations: dict[str, list[str]] = defaultdict(list)
    for row in coverage_limits:
        area_limitations[row["area"]].append(row["current"])
    reading = reading_note(ai_delivery, not operator_rows) if ai_delivery else None
    if reading:
        area_limitations["team"].append(reading)
    credit_signals = t.integer("grade.credit_min_signals")
    credit_share = t.number("grade.credit_healthy_share")
    spread = t.integer("grade.overall_max_above_weakest")
    areas = []
    levels: list[int] = []
    for area, title in AREAS:
        mine = sorted((s for s in signals if s.area == area), key=lambda s: s.level)
        if not mine:
            reason = not_applicable.get(area)
            areas.append(
                {
                    "id": area,
                    "title": title,
                    "grade": None,
                    "level": None,
                    "headline": reason or "Not measured in this scan",
                    "signals": 0,
                    "to_reach_a": None
                    if reason
                    else _area_path_to_a(area, mine, unmeasured_by_area),
                    "limitations": area_limitations.get(area, []),
                    "show_grade": area not in UNGRADED_TILE_AREAS,
                    **({"not_applicable_reason": reason} if reason else {}),
                }
            )
            continue
        # The worst signal sets the grade; one more level of credit if most others are healthy.
        level = mine[0].level
        healthy = sum(s.level >= 4 for s in mine)
        credit: dict[str, Any] = {}
        if len(mine) >= credit_signals and healthy / len(mine) >= credit_share and level < 5:
            level += 1
            credit = {
                "credit": {
                    "worst_grade": GRADES[mine[0].level],
                    "healthy_signals": healthy,
                    "graded_signals": len(mine),
                },
                "credit_note": f"One step above its worst signal ({GRADES[mine[0].level]}): "
                f"{healthy} of {len(mine)} graded signals are {GRADES[4]} or better.",
            }
        levels.append(level)
        areas.append(
            {
                "id": area,
                "title": title,
                "grade": GRADES[level],
                "level": level,
                "headline": mine[0].title if mine[0].level <= 3 else mine[-1].title,
                "signals": len(mine),
                "to_reach_a": None
                if level == 5
                else _area_path_to_a(area, mine, unmeasured_by_area),
                "limitations": area_limitations.get(area, []),
                "show_grade": area not in UNGRADED_TILE_AREAS,
                **credit,
                **({"grade_note": UNGRADED_TILE_NOTE} if area in UNGRADED_TILE_AREAS else {}),
            }
        )
    # Tile order only: the ungraded-tile areas go last. Grading and tie-breaks keep AREAS order.
    areas.sort(key=lambda row: row["id"] in UNGRADED_TILE_AREAS)
    overall = None
    if levels:
        overall_level = max(1, min(round(sum(levels) / len(levels)), min(levels) + spread))
        overall = GRADES[overall_level]

    def order(signal: Signal) -> tuple[int, int, str]:
        return signal.level, _AREA_ORDER[signal.area], signal.title

    def public(signal: Signal) -> dict[str, Any]:
        return {
            "area": signal.area,
            "title": signal.title,
            "detail": signal.detail,
            "level": signal.level,
            "basis": signal.basis,
            "anchor": signal.anchor,
        }

    merged = _merge_duplicate_actions(signals)
    risks = sorted((s for s in merged if s.level <= 2), key=order)
    if len(risks) < 3:
        risks += sorted((s for s in merged if s.level == 3), key=order)[: 3 - len(risks)]
    strengths = sorted((s for s in signals if s.level >= 5), key=lambda s: _AREA_ORDER[s.area])
    if len(strengths) < 3:
        strengths += [s for s in signals if s.level == 4 and s.basis != "heuristic"][
            : 3 - len(strengths)
        ]
    # Unconfirmed secrets are level 4, so never a top risk, but someone still has to check them.
    actions = sorted(
        (
            s
            for s in merged
            if s.action and (s.level <= 3 or (s.how or "").startswith(SECRETS_TO_CHECK))
        ),
        key=order,
    )
    return {
        "version": CONTRACT_VERSION,
        "overall": {
            "grade": overall,
            "label": GRADE_LABELS.get(overall or "", "Not enough evidence to grade"),
            "areas_graded": len(levels),
            "areas_total": len(AREAS),
            "basis": "Heuristic roll-up: each area takes its worst graded signal, raised one "
            f"step (up to {GRADES[5]}) when it has at least {credit_signals} graded "
            f"signal{'' if credit_signals == 1 else 's'} and at least "
            f"{_share(credit_share)} of them are {GRADES[4]} or better. The overall "
            "grade is the average of graded areas, held to within "
            f"{spread} step{'' if spread == 1 else 's'} of the weakest. "
            "Unmeasured areas are excluded, not assumed healthy."
            + (
                " Areas that do not apply to this project are excluded too."
                if any(row.get("not_applicable_reason") for row in areas)
                else ""
            ),
            "to_reach_a": None
            if overall == "A"
            else _overall_path_to_a(areas, bool(levels), spread),
        },
        "areas": areas,
        "strengths": [public(s) for s in strengths[:6]],
        "risks": [public(s) for s in risks[:6]],
        "actions": [
            {
                "rank": rank,
                "title": signal.action,
                "why": signal.detail,
                "how": signal.how,
                "effort": signal.effort,
                "level": signal.level,
                "area": signal.area,
                "basis": signal.basis,
                "anchor": signal.anchor,
                "examples": signal.examples,
            }
            for rank, signal in enumerate(actions, 1)
        ],
        "shop_profile": shop_profile(delivery, hosted, t, ai_delivery),
        "unmeasured": unmeasured,
    }
