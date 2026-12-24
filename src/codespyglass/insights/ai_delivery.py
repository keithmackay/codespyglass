"""Recognise AI software-factory delivery and grade knowledge preservation for it.

When agents write, test and land changes under one account, commit concentration says
nothing about staffing risk. This module infers that pattern from aggregate evidence (no
identity is read from or written to a report), lets the user override the inference, and
supplies the Team & knowledge signals that replace commit concentration under that reading.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from codespyglass.file_classification import counts_as_team_code
from codespyglass.insights.brief import Signal, _num, _pct, _share, _window
from codespyglass.insights.thresholds import Thresholds
from codespyglass.path_globs import matches_glob_subtree

CONTRACT_VERSION = "1.0"
AiDeliveryChoice = Literal["auto", "yes", "no"]
STATUS_LABELS = {
    "likely": "Likely",
    "possible": "Possible",
    "not_seen": "Not seen",
    "unavailable": "Not measured",
}
# Checked by name at each repository root. Contents are never read.
AGENT_RULE_PATHS = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".github/copilot-instructions.md",
)
AGENT_RULE_FOLDERS = (".cursor/rules", ".github/instructions")
_DECISION = re.compile(
    r"(^|/)(adrs?|decisions?|decision-records?)/|(^|/)adr[-_]?\d+", re.IGNORECASE
)
_DOCUMENT_KINDS = {
    "entry_points": "README, setup or contribution guide",
    "architecture": "architecture description",
    "decisions": "decision records",
    "runbooks": "runbook, operations, deployment or recovery guide",
}
_ANCHOR = "shop-profile"


@dataclass(frozen=True)
class AiDeliveryEvidence:
    """File-name evidence gathered from the scanned tree."""

    # Repository path -> instruction files that apply to it (empty when it has none).
    rules: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    document_kinds: tuple[str, ...] = ()

    @property
    def rule_files(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(path for paths in self.rules.values() for path in paths))


def is_agent_rule_path(path: str) -> bool:
    """Whether a repository-relative path is a recognised agent instruction file."""
    return path in AGENT_RULE_PATHS or path.startswith(
        tuple(f"{folder}/" for folder in AGENT_RULE_FOLDERS)
    )


def _team_repository(path: str) -> bool:
    """Vendored and third-party checkouts are not expected to carry the team's agent rules."""
    return path == "." or counts_as_team_code(f"{path.rstrip('/')}/AGENTS.md")


def _rules_in(folder: Path) -> list[str]:
    found = []
    for name in (*AGENT_RULE_PATHS, *AGENT_RULE_FOLDERS):
        target = folder / name
        # Symlinks are skipped as everywhere else in a scan, including a linked parent.
        if target.is_symlink() or target.parent.is_symlink():
            continue
        if target.is_dir() if name in AGENT_RULE_FOLDERS else target.is_file():
            found.append(name)
    return found


def _enclosing_rules(folder: Path) -> list[str]:
    """Rules at the root of the Git checkout around a scanned subfolder; agents read those too."""
    if (folder / ".git").exists():
        return []
    for depth, parent in enumerate(folder.resolve().parents, 1):
        if (parent / ".git").exists():
            return ["../" * depth + name for name in _rules_in(parent)]
    return []


def find_agent_rules(
    root: Path, repository_paths: Sequence[str], excludes: Sequence[str] = ()
) -> dict[str, tuple[str, ...]]:
    """Agent instruction files that apply to each repository, honouring ``--exclude``."""
    found = {}
    for repository in filter(_team_repository, repository_paths):
        prefix = "" if repository == "." else repository.rstrip("/") + "/"
        folder = root / repository
        own = [prefix + name for name in _rules_in(folder)]
        kept = [path for path in own if not matches_glob_subtree(path, excludes)]
        enclosing = [
            path
            for path in _enclosing_rules(folder)
            if not matches_glob_subtree(path.replace("../", ""), excludes)
        ]
        found[repository] = tuple(kept or enclosing)
    return found


def document_kinds(files: Iterable[Mapping[str, Any]]) -> tuple[str, ...]:
    """Which kinds of knowledge document the team's own files include, by name only."""
    kinds = set()
    for row in files:
        path = str(row.get("path") or "")
        if row.get("file_category") != "documentation" or not counts_as_team_code(path):
            continue
        stem = PurePosixPath(path).stem.casefold()
        if stem.startswith("readme") or stem in {
            "development", "contributing", "developer", "getting-started", "setup",
        }:  # fmt: skip
            kinds.add("entry_points")
        if "architect" in stem:
            kinds.add("architecture")
        if _DECISION.search(path):
            kinds.add("decisions")
        if any(word in stem for word in ("runbook", "operations", "recovery", "deployment")):
            kinds.add("runbooks")
    return tuple(kind for kind in _DOCUMENT_KINDS if kind in kinds)


def _facts(delivery: Mapping[str, Any] | None) -> Mapping[str, Any]:
    facts = ((delivery or {}).get("aggregate") or {}).get("automation")
    return facts if isinstance(facts, Mapping) else {}


def _pulls(hosted: Mapping[str, Any] | None) -> Mapping[str, Any]:
    from codespyglass.insights.brief import primary_hosted

    return (primary_hosted(hosted) or {}).get("pull_requests") or {}


def _detect(
    facts: Mapping[str, Any],
    pulls: Mapping[str, Any],
    evidence: AiDeliveryEvidence,
    t: Thresholds,
) -> list[dict[str, Any]]:
    """Every signal looked for, whether it was found, and the numbers behind it."""
    top, rate = facts.get("top_account_share"), facts.get("median_commits_per_active_day")
    markers, subjects = facts.get("ai_marker_share"), facts.get("automation_subject_share")
    bots, total = pulls.get("automation_authored"), pulls.get("total")
    share_limit = t.number("ai_delivery.automation_share")
    window = _window(t.integer("history.recent_days"))

    def row(identifier: str, found: bool | None, detail: str) -> dict[str, Any]:
        return {"id": identifier, "found": found, "detail": detail}

    rows = [
        row(
            "one_account_machine_rate",
            None
            if top is None or rate is None
            else top >= t.number("ai_delivery.top_account_share")
            and rate >= t.number("ai_delivery.commits_per_day")
            and (facts.get("active_days") or 0) >= t.integer("ai_delivery.min_active_days"),
            "Commit rate was not measured."
            if top is None or rate is None
            else f"one account wrote {_pct(top)} of commits in {window}, a median of "
            f"{_num(rate)} on each of the {facts.get('active_days')} days it was active, across "
            f"{facts.get('hours_of_day_covered')} of 24 hours of the day and with "
            f"{_pct(facts.get('weekend_share'))} at weekends",
        ),
        row(
            "ai_commit_markers",
            None if markers is None else markers >= t.number("ai_delivery.marker_share"),
            "AI commit markers were not measured."
            if markers is None
            else f"{_pct(markers)} of commits name an AI assistant as author or co-author",
        ),
        row(
            "agent_instructions",
            bool(evidence.rule_files),
            f"agent instruction files are present ({', '.join(evidence.rule_files[:4])})"
            if evidence.rule_files
            else "no agent instruction file was found",
        ),
        row(
            "automated_integration",
            None if subjects is None else subjects >= share_limit,
            "Integration commits were not measured."
            if subjects is None
            else f"{_pct(subjects)} of main-branch commits name a merge queue, a merge train "
            "or an issue-numbered or agent branch",
        ),
    ]
    if isinstance(bots, int) and total:
        rows.append(
            row(
                "automation_pull_requests",
                bots / total >= share_limit,
                f"{bots} of {total} pull requests were opened by automation accounts other "
                "than dependency updaters",
            )
        )
    return rows


def assess_ai_delivery(
    delivery: Mapping[str, Any] | None,
    hosted: Mapping[str, Any] | None,
    evidence: AiDeliveryEvidence,
    thresholds: Thresholds,
    *,
    choice: AiDeliveryChoice = "auto",
    saved: bool = False,
) -> dict[str, Any]:
    """The inference, the evidence for it, and the reading the report uses."""
    facts = _facts(delivery)
    signals = _detect(facts, _pulls(hosted), evidence, thresholds)
    found = [row["id"] for row in signals if row["found"]]
    fast = "one_account_machine_rate" in found
    if not facts:
        status = "unavailable"
    elif fast and len(found) > 1:
        status = "likely"
    elif fast or "ai_commit_markers" in found or len(found) > 1:
        status = "possible"
    else:
        status = "not_seen"
    automated = choice == "yes" or (choice == "auto" and status == "likely")
    details = "; ".join(row["detail"] for row in signals if row["found"])
    seen = f"Signals found: {details}." if details else "No signal of it was found."
    if choice == "auto":
        used = {
            "likely": "Team & knowledge therefore grades whether knowledge is written down and "
            "who can operate the system, not how commits are spread across accounts.",
            "possible": "That is not enough to change the reading, so commits are read as "
            "people's work.",
            "not_seen": "Commits are read as people's work.",
            "unavailable": "Git history was not read, so the pattern could not be checked.",
        }[status]
        used += " If that is wrong, use --ai-delivery " + ("no." if automated else "yes.")
    else:
        used = (
            f"The reading was set by the user (--ai-delivery {choice}"
            + (", saved for this project" if saved else "")
            + "): commits are read as "
            + ("automated delivery." if automated else "people's work.")
        )
    return {
        "version": CONTRACT_VERSION,
        "status": status,
        "reading": "ai_delivery" if automated else "people",
        "set_by": "detection" if choice == "auto" else "user",
        "choice": choice,
        "choice_saved": bool(saved and choice != "auto"),
        "signals": signals,
        "agent_rule_files": list(evidence.rule_files),
        "repositories_without_agent_rules": [
            path for path, files in evidence.rules.items() if not files
        ],
        "document_kinds": list(evidence.document_kinds),
        "summary": f"{seen} {used}",
        "basis": "Heuristic: likely needs one account at a commit rate no person sustains plus "
        "at least one other signal. No account is identified.",
    }


def is_automated(assessment: Mapping[str, Any] | None) -> bool:
    return (assessment or {}).get("reading") == "ai_delivery"


def reading_note(assessment: Mapping[str, Any], operators_measured: bool) -> str | None:
    """A line for the Team & knowledge scorecard when the reading is not the default one."""
    by = "set by the user" if assessment.get("set_by") == "user" else "inferred"
    if is_automated(assessment):
        return f"Read as AI-assisted delivery ({by})." + (
            "" if operators_measured else " How many people can operate it was not measured."
        )
    return f"Read as people's work ({by})." if assessment.get("set_by") == "user" else None


def tile_value(assessment: Mapping[str, Any]) -> str:
    label = STATUS_LABELS[str(assessment["status"])]
    if assessment.get("set_by") != "user":
        return label
    return f"{'Yes' if is_automated(assessment) else 'No'}, set by the user (detected: {label})"


def gate_clause(hosted: Mapping[str, Any] | None) -> str:
    """What stood in for review when one automation account opens and merges changes."""
    from codespyglass.insights.brief_pipelines import _evidence

    gates = _evidence(hosted, "merge_gates")
    checks = _evidence(hosted, "pr_checks", "github")
    merged = sum(int(row.get("into_default") or 0) for _, row in checks)
    passed = sum(int(row.get("passed") or 0) for _, row in checks)
    parts = []
    if gates:
        required = sum(bool(row.get("build")) for _, row in gates)
        queues = [row["merge_queue"] for _, row in gates if "merge_queue" in row]
        parts.append(
            f"the default branch requires passing checks in {required} of {len(gates)} "
            "repositories" + (f" and a merge queue in {sum(queues)}" if queues else "")
        )
    if merged:
        parts.append(f"{passed} of {merged} recent merged pull requests had passing checks")
    if not parts:
        return (
            "What gate stood in for review was not measured (--hosted-signals branch-policies "
            "and pr-checks show it)"
        )
    return f"Automated gates, which are not a review: {'; '.join(parts)}"


def _graded(
    value: float, steps: Sequence[tuple[float, int]], otherwise: int
) -> int:  # steps run from the best level down
    return next((level for limit, level in steps if value >= limit), otherwise)


def _document_signal(assessment: Mapping[str, Any]) -> Signal:
    kinds = assessment.get("document_kinds") or []
    missing = [text for kind, text in _DOCUMENT_KINDS.items() if kind not in kinds]
    level = {4: 5, 3: 4, 2: 3}.get(len(kinds), 2)
    return Signal(
        "team",
        level,
        "Operating knowledge is documented"
        if level >= 4
        else "Operating knowledge has documentation gaps",
        f"{len(kinds)} of {len(_DOCUMENT_KINDS)} kinds of knowledge document were found by file "
        "name"
        + (f"; not found: {', '.join(missing)}." if missing else ".")
        + " Whether they are accurate was not checked.",
        basis="heuristic",
        action="Write down the knowledge the agents and operators rely on",
        how=f"Add what is missing ({', '.join(missing)}), then have someone who has not worked "
        "on the system follow it.",
        effort="M",
        anchor=_ANCHOR,
        target="Entry points, architecture, decision records and runbooks are all present.",
    )


def _upkeep_signal(facts: Mapping[str, Any], t: Thresholds) -> list[Signal]:
    share = facts.get("documentation_with_code_share")
    if share is None or facts.get("source_commits", 0) < t.integer("tests.min_source_commits"):
        return []
    best = t.number("ai_delivery.docs_share_best")
    level = _graded(share, ((best, 5), (t.number("ai_delivery.docs_share_ok"), 4)), 3)
    return [
        Signal(
            "team",
            level,
            "Documentation changes alongside code"
            if level >= 4
            else "Documentation rarely changes with the code",
            f"{_pct(share)} of {facts['source_commits']} recent commits that change source code "
            "also change a documentation file.",
            basis="heuristic",
            action="Update documentation in the same change as the code",
            how="Make the documentation update part of the agents' definition of done, and have "
            "the merge gate flag behaviour changes that touch no documentation.",
            effort="S",
            anchor=_ANCHOR,
            target=f"At least {_share(best)} of commits that change source code also change "
            "documentation.",
        )
    ]


def _rules_age(delivery: Mapping[str, Any] | None) -> tuple[float | None, bool]:
    """(days since the stalest known rules changed, whether every repository's age is known).

    Rules that never change in the history read are at least as old as that history.
    """
    ages: list[float] = []
    exact = True
    for row in (delivery or {}).get("repositories") or []:
        if not _team_repository(str(row.get("path") or ".")):
            continue
        facts = (row.get("summary") or {}).get("automation") or {}
        age = facts.get("agent_rules_age_days")
        exact = exact and age is not None
        known = facts.get("history_days") if age is None else age
        if known is not None:
            ages.append(known)
    return max(ages, default=None), exact


def _rules_signal(
    assessment: Mapping[str, Any], delivery: Mapping[str, Any] | None, t: Thresholds
) -> Signal:
    files = assessment.get("agent_rule_files") or []
    without = assessment.get("repositories_without_agent_rules") or []
    stale_days = t.integer("ai_delivery.rules_stale_days")
    age, exact = _rules_age(delivery)
    stale = age is not None and age > stale_days
    named = ", ".join(files[:4]) + ("…" if len(files) > 4 else "")
    if not files:
        level, title = 2, "The agents' operating rules are not written down"
        detail = "No agent instruction file (such as AGENTS.md or CLAUDE.md) was found."
    elif without:
        level, title = 3, "Some repositories have no written agent rules"
        names = ["the root repository" if path == "." else path for path in without[:4]]
        detail = f"Found {named}, but none in {', '.join(names)}"
        detail += f" and {len(without) - 4} more." if len(without) > 4 else "."
    elif age is None or not (stale or exact):
        level, title = 4, "The agents' operating rules are written down"
        detail = f"Found {named}. The history read does not show how old all of them are."
    else:
        level = 3 if stale else 5
        title = (
            "The agents' operating rules are written down and current"
            if level == 5
            else "The agents' operating rules may be out of date"
        )
        detail = (
            f"Found {named}; the least recently updated had no change in the "
            f"{_num(round(age))} days before the latest commit."
        )
    return Signal(
        "team",
        level,
        title,
        detail,
        basis="heuristic",
        action="Keep the agents' operating rules in the repository and current",
        how="Record how agents plan, test, review and land changes in AGENTS.md or its "
        "equivalent, and review it whenever that process changes.",
        effort="S",
        anchor=_ANCHOR,
        target="Every repository has agent operating rules that changed within "
        f"{stale_days} days of its latest commit.",
    )


def _trace_signal(facts: Mapping[str, Any], t: Thresholds) -> list[Signal]:
    share = facts.get("traceable_share")
    if share is None:
        return []
    best = t.number("ai_delivery.traceable_share_best")
    level = _graded(
        share,
        (
            (best, 5),
            (t.number("ai_delivery.traceable_share_ok"), 4),
            (t.number("ai_delivery.traceable_share_low"), 3),
        ),
        2,
    )
    return [
        Signal(
            "team",
            level,
            "Changes trace back to an issue or pull request"
            if level >= 4
            else "Many changes cannot be traced to an issue or pull request",
            f"{_pct(share)} of {facts.get('recent_commits')} recent commits reference an issue or "
            "pull request in their subject, or arrived in a merge that does. Commit bodies are "
            "not read.",
            basis="heuristic",
            action="Link every change to the issue or pull request that asked for it",
            how="Have the agents put the issue or pull-request number in each commit subject, and "
            "reject changes without one at the merge gate.",
            effort="S",
            anchor=_ANCHOR,
            target=f"At least {_share(best)} of commits reference an issue or pull request.",
        )
    ]


def _operators_measured(pulls: Mapping[str, Any], t: Thresholds) -> bool:
    """One or no operator is a claim only when enough merges name who merged them."""
    count = pulls.get("operator_accounts")
    if not isinstance(count, int):
        return False
    known = pulls.get("operator_mergers_known") or 0
    return count > 1 or known >= t.integer("review.min_merged_pull_requests")


def _operator_signal(pulls: Mapping[str, Any], t: Thresholds) -> list[Signal]:
    if not _operators_measured(pulls, t):
        return []
    count = int(pulls["operator_accounts"])
    best = t.integer("ai_delivery.operators_best")
    level = 5 if count >= best else 4 if count > 1 else 2
    title = (
        "Several people can operate the system"
        if count > 1
        else "One person operates the system"
        if count
        else "No human operator is visible"
    )
    return [
        Signal(
            "team",
            level,
            title,
            f"{count} account(s) not marked as bots approved or merged the "
            f"{pulls.get('operator_pull_requests')} merged pull requests read, which go back to "
            f"{pulls.get('operator_since')}; who merged is known for "
            f"{pulls.get('operator_mergers_known')} of them. This is separate from who wrote the "
            "commits. A service account not marked as a bot counts here, and release and "
            "administrator rights are not read.",
            basis="heuristic",
            action="Give a second person the access and practice to operate the system",
            how="Name a backup operator with approval, release and administrator rights, and have "
            "them land a change, release and recover the system from the runbook alone.",
            effort="M",
            anchor=_ANCHOR,
            target=f"At least {best} people approve or merge changes.",
        )
    ]


# The AI readiness rows that show whether knowledge is written where agents and people read it.
READINESS_ROWS = ("agent_guidance", "module_docs")
# Below this share of the agent-guidance points, guidance is weak whatever the other row says.
_GUIDANCE_WEAK = 0.5
# Combined share of both rows' points for level 5 and level 4; below the second, level 3.
_READINESS_STEPS = ((0.9, 5), (0.7, 4))
_STATUS_WORDS = {"met": "met", "partial": "partly met", "not_met": "not met"}


def _readiness_rows(ai_readiness: Mapping[str, Any] | None) -> dict[str, Mapping[str, Any]]:
    signals = (ai_readiness or {}).get("signals")
    if not isinstance(signals, list):
        return {}
    return {
        str(row["id"]): row
        for row in signals
        if isinstance(row, Mapping)
        and row.get("id") in READINESS_ROWS
        and isinstance(row.get("points"), (int, float))
        and isinstance(row.get("weight"), (int, float))
        and row["weight"] > 0
    }


def _history_clause(assessment: Mapping[str, Any], facts: Mapping[str, Any], t: Thresholds) -> str:
    top, commits = facts.get("top_account_share"), facts.get("recent_commits")
    by = "set by the user" if assessment.get("set_by") == "user" else "inferred from the history"
    if isinstance(top, (int, float)) and isinstance(commits, int) and commits:
        return (
            f"One account wrote {_pct(top)} of the {_num(commits)} commits in "
            f"{_window(t.integer('history.recent_days'))}, and the history is read as AI-assisted "
            f"delivery ({by})"
        )
    return f"The history is read as AI-assisted delivery ({by})"


def readiness_link(
    assessment: Mapping[str, Any] | None,
    ai_readiness: Mapping[str, Any] | None,
    delivery: Mapping[str, Any] | None,
    t: Thresholds,
) -> dict[str, Any] | None:
    """Join agent-dominated history to the AI readiness rows that say where knowledge lives.

    Present only under the AI-assisted delivery reading, when the history read shows one
    account (agent bots included) writing at least `ai_delivery.top_account_share` of recent
    commits, and when AI readiness assessed agent guidance. A user's ``--ai-delivery yes`` alone
    is not history evidence. Counts only: no account is identified.
    """
    if assessment is None or not is_automated(assessment):
        return None
    facts = _facts(delivery)
    top, commits = facts.get("top_account_share"), facts.get("recent_commits")
    if not (
        isinstance(top, (int, float))
        and isinstance(commits, int)
        and commits > 0
        and top >= t.number("ai_delivery.top_account_share")
    ):
        return None
    rows = _readiness_rows(ai_readiness)
    guidance = rows.get("agent_guidance")
    if guidance is None:
        return None
    assessed = [rows[key] for key in READINESS_ROWS if key in rows]
    combined = sum(float(row["points"]) for row in assessed) / sum(
        float(row["weight"]) for row in assessed
    )
    weak = float(guidance["points"]) / float(guidance["weight"]) < _GUIDANCE_WEAK
    level = 2 if weak else _graded(combined, _READINESS_STEPS, 3)
    title = {
        5: "Agent guidance keeps knowledge in the repository",
        4: "Agent guidance keeps most knowledge in the repository",
        3: "Agent guidance keeps only part of the knowledge in the repository",
        2: "Knowledge behind agent-written history is not kept in the repository",
    }[level]
    cited = "; ".join(
        f"{row.get('label')} {_STATUS_WORDS.get(str(row.get('status')), str(row.get('status')))} "
        f"({float(row['points']):g} of {float(row['weight']):g} points)"
        for row in assessed
    )
    return {
        "level": level,
        "title": title,
        "rows": [
            {key: row.get(key) for key in ("id", "label", "status", "points", "weight")}
            for row in assessed
        ],
        "recent_commits": facts.get("recent_commits"),
        "top_account_share": facts.get("top_account_share"),
        "summary": f"{_history_clause(assessment, facts, t)}, so the agent guide and module "
        f"documentation are where knowledge is kept. AI readiness rates {cited}.",
    }


def _readiness_signal(assessment: Mapping[str, Any]) -> list[Signal]:
    link = assessment.get("readiness_link")
    if not isinstance(link, Mapping):
        return []
    level = int(link["level"])
    return [
        Signal(
            "team",
            level,
            str(link["title"]),
            f"{link['summary']} With most commits from one automated account, knowledge that is "
            "not written down is held by whoever directs the agents. Whether the guidance is "
            "accurate was not checked.",
            basis="heuristic",
            action="Write down what the agents and the people directing them need to know",
            how='Work through the agent guidance and module documentation items under "What '
            'would raise the grade" in AI readiness, then have someone new follow the guide to '
            "make a change.",
            effort="S" if level >= 4 else "M",
            anchor="ai-readiness",
            target="AI readiness rates agent guidance and module documentation as met.",
        )
    ]


def knowledge_signals(
    assessment: Mapping[str, Any] | None,
    delivery: Mapping[str, Any] | None,
    hosted: Mapping[str, Any] | None,
    t: Thresholds,
) -> list[Signal]:
    """Team & knowledge signals that replace commit concentration under the AI reading."""
    if assessment is None or not is_automated(assessment):
        return []
    facts = _facts(delivery)
    return [
        _document_signal(assessment),
        *_upkeep_signal(facts, t),
        _rules_signal(assessment, delivery, t),
        *_readiness_signal(assessment),
        *_trace_signal(facts, t),
        *_operator_signal(_pulls(hosted), t),
    ]


def operator_gap(
    assessment: Mapping[str, Any] | None, hosted: Mapping[str, Any] | None, t: Thresholds
) -> list[dict[str, Any]]:
    """The unmeasured row shown when nothing says how many people can operate the system."""
    if not is_automated(assessment) or _operators_measured(_pulls(hosted), t):
        return []
    return [
        {
            "area": "team",
            "title": "People who can operate the system",
            "current": "Not measured: hosted records do not show who approved or merged enough "
            "changes. Having one operator is a risk whoever writes the commits.",
            "target": f"At least {t.integer('ai_delivery.operators_best')} people approve or "
            "merge changes (add --hosted github or --hosted azure-devops to measure it).",
        }
    ]
