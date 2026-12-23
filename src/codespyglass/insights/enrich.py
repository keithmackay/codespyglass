"""Assemble derived insights from a completed scan payload."""

from __future__ import annotations

import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from codespyglass.analyzers.ai_readiness import agent_guide_paths, read_agent_guide
from codespyglass.analyzers.secret_corroboration import corroborate, host_source
from codespyglass.analyzers.secrets_crypto import secret_coverage_gaps
from codespyglass.discovery import is_excluded_path
from codespyglass.file_classification import counts_as_team_code, is_test_path
from codespyglass.insights import llm
from codespyglass.insights.ai_delivery import (
    AiDeliveryChoice,
    AiDeliveryEvidence,
    assess_ai_delivery,
    document_kinds,
    find_agent_rules,
)
from codespyglass.insights.brief import build_brief
from codespyglass.insights.delivery import (
    _TEST_PATH,
    DeliveryCollection,
    FileStat,
    collect_delivery_insights,
)
from codespyglass.insights.dependency_usage import (
    build_dependency_usage,
    responsible_examples,
    usage_facts,
    usage_statement,
)
from codespyglass.insights.examined import Clones, build_examined, tag_partial_grades
from codespyglass.insights.github_signals import ALL_GROUPS as HOSTED_SIGNAL_GROUPS
from codespyglass.insights.hosted import (
    DEFAULT_MAX_REQUESTS,
    DEFAULT_MAX_RUNS,
    DEFAULT_MAX_SECONDS,
    DEFAULT_REVIEW_THREAD_LIMIT,
    collect_hosted_activity,
)
from codespyglass.insights.module_graph import (
    ImportScan,
    assign_modules,
    build_module_graph,
    collect_imports,
)
from codespyglass.insights.thresholds import Thresholds, default_thresholds
from codespyglass.priorities import CI_PATH_MARKERS, NOT_REQUESTED, exposed_secrets
from codespyglass.sql_dialect_inference import brief_coverage_gaps

CONTRACT_VERSION = "1.0"


@dataclass(frozen=True)
class InsightOptions:
    """What the user selected; only `delivery` runs without an explicit opt-in."""

    delivery: bool = True
    hosted: tuple[str, ...] = ()
    hosted_review_threads: int = DEFAULT_REVIEW_THREAD_LIMIT
    hosted_signals: tuple[str, ...] = HOSTED_SIGNAL_GROUPS
    hosted_max_requests: int = DEFAULT_MAX_REQUESTS
    hosted_max_runs: int = DEFAULT_MAX_RUNS
    hosted_max_seconds: int = DEFAULT_MAX_SECONDS
    llm_provider: str | None = None
    llm_model: str | None = None
    llm_excerpts: bool = False
    thresholds: Thresholds | None = None
    # Vendored trees (relative globs) that also get their own section; set by the scan.
    assess_vendored: tuple[str, ...] = ()
    # Their files the folder selection leaves out, with language rows read for that section
    # alone: kept out of results.json's ``files`` and ``language_analysis`` (#127, decision B).
    assessed_paths: tuple[str, ...] = ()
    assessed_sources: tuple[Mapping[str, Any], ...] = ()
    # File types left out of the work-mix estimate's default view (report filters still list them).
    work_mix_exclude: tuple[str, ...] = ()
    # "auto" uses the inference; "yes" and "no" are the user's own answer.
    ai_delivery: AiDeliveryChoice = "auto"
    ai_delivery_saved: bool = False


def _hosted_progress(message: str) -> None:
    """Progress of a long hosted read, on standard error so the report output stays clean."""
    print(f"codespyglass: {message}", file=sys.stderr, flush=True)


def _function_metrics(language_files: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    worst: dict[str, int] = {}
    for row in language_files:
        if row.get("source_origin") != "project" or not counts_as_team_code(
            str(row.get("path") or ""), "project"
        ):
            continue
        scores = [
            int(function.get("cyclomatic") or 0)
            for function in row.get("functions") or []
            if isinstance(function, dict)
        ]
        if scores:
            worst[str(row.get("path"))] = max(scores)
    return worst


def _hotspots(
    metrics: Mapping[str, int], stats: Mapping[str, FileStat], thresholds: Thresholds
) -> list[dict[str, Any]]:
    min_commits = thresholds.integer("hotspots.min_recent_commits")
    min_score = thresholds.integer("hotspots.min_decision_score")
    rows: list[dict[str, Any]] = [
        {
            "path": path,
            "recent_commits": stat.recent_commits,
            "max_decision_score": metrics[path],
            "author_accounts": len(stat.author_lines),
            "period": stat.period,
            "score": stat.recent_commits * metrics[path],
        }
        for path, stat in stats.items()
        if stat.recent_commits >= min_commits
        and metrics.get(path, 0) >= min_score
        and not is_test_path(path)  # an often-edited test suite is not a production hotspot
    ]
    return sorted(rows, key=lambda row: (-row["score"], row["path"]))[:12]


def _knowledge(graph: Mapping[str, Any], thresholds: Thresholds) -> dict[str, Any]:
    share = thresholds.number("knowledge.single_author_share")
    min_lines = thresholds.integer("knowledge.module_min_lines")
    min_share = thresholds.number("knowledge.module_min_share")
    modules = [m for m in graph.get("modules", []) if not m.get("is_test")]
    total = sum(int(m.get("loc") or 0) for m in modules)
    solo = [
        {key: module.get(key) for key in ("id", "loc", "top_author_share", "author_accounts")}
        for module in modules
        if (module.get("top_author_share") or 0) >= share
        and int(module.get("loc") or 0) >= max(min_lines, total * min_share)
    ]
    solo.sort(key=lambda row: -int(row["loc"] or 0))
    return {
        "single_author_modules": solo,
        "single_author_loc_share": round(sum(int(r["loc"] or 0) for r in solo) / total, 4)
        if total
        else None,
        "basis": f"Modules where one author account made at least {share:.0%} of "
        "recorded line changes. Accounts are counted in memory and not identified.",
    }


def _hidden_coupling(
    co_change: Sequence[Mapping[str, Any]],
    assignments: Mapping[str, str],
    graph: Mapping[str, Any],
) -> list[dict[str, Any]]:
    linked = {
        frozenset((edge["source"], edge["target"])) for edge in graph.get("edges", [])
    }  # either direction counts as a visible relationship
    hidden = []
    for pair in co_change:
        left, right = assignments.get(pair["left"]), assignments.get(pair["right"])
        if _TEST_PATH.search(pair["left"]) or _TEST_PATH.search(pair["right"]):
            continue  # a test changing with its subject is expected, not hidden
        if left and right and left != right and frozenset((left, right)) not in linked:
            hidden.append(dict(pair))
    return hidden[:10]


def _local_repository_facts(
    files: Sequence[Mapping[str, Any]], repository_paths: Sequence[str]
) -> dict[str, dict[str, Any]]:
    """Per scanned repository: source-file count and whether CI configuration is present."""
    facts = {path: {"source_files": 0, "ci_configuration": False} for path in repository_paths}
    ordered = sorted(repository_paths, key=len, reverse=True)
    for row in files:
        path = str(row.get("path") or "")
        owner = next(
            (repo for repo in ordered if repo == "." or path.startswith(repo.rstrip("/") + "/")),
            None,
        )
        if owner is None:
            continue
        if row.get("file_category") == "source_code" and not row.get("is_binary"):
            facts[owner]["source_files"] += 1
        if any(marker in path.casefold() for marker in CI_PATH_MARKERS):
            facts[owner]["ci_configuration"] = True
    return facts


def _dependency_usage(root: Path, payload: Mapping[str, Any], scan: ImportScan) -> dict[str, Any]:
    """Usage evidence never fails the insights block; a failure is recorded instead."""
    try:
        return build_dependency_usage(root, payload, scan)
    except Exception as exc:  # noqa: BLE001 - isolate optional enrichment
        return {
            "version": "1.0",
            "status": "failed",
            "reason": f"Dependency usage could not be derived ({type(exc).__name__}).",
        }


def _annotate_advisory_action(brief: dict[str, Any], usage: Mapping[str, Any]) -> None:
    """Point the known-advisory action at the direct dependencies responsible for it."""
    from codespyglass.renderers.priority_dashboard import priority_anchor

    statement = usage_statement(usage)
    if statement is None:
        return
    anchor = priority_anchor("dependencies.known_advisories")
    for row in [*(brief.get("actions") or []), *(brief.get("risks") or [])]:
        if row.get("anchor") != anchor:
            continue
        key = "why" if "why" in row else "detail"
        row[key] = f"{row[key]} {statement}".strip()
        if key == "why":
            row["evidence_url"] = "evidence.html#dependency-responsible"
            row["examples"] = responsible_examples(usage) or row.get("examples") or []


def _priorities_with_host_evidence(
    payload: Mapping[str, Any], hosted: Mapping[str, Any]
) -> list[Mapping[str, Any]]:
    """The rated metrics, with the secrets row restated once the host's alerts are known."""
    rows: list[Mapping[str, Any]] = list(payload.get("priority_assessments") or [])
    section, host = payload.get("secrets_crypto_review"), host_source(hosted)
    if host is None or not isinstance(section, Mapping):
        return rows
    corroborate(section, [host])
    fresh = exposed_secrets(section)
    return [
        asdict(fresh)
        if row.get("metric_id") == fresh.metric_id and row.get("coverage") != NOT_REQUESTED
        else row
        for row in rows
    ]


def build_insights(
    root: Path,
    payload: Mapping[str, Any],
    repository_paths: Sequence[str],
    options: InsightOptions,
    *,
    since: str | None = None,
    until: str | None = None,
    llm_provider: llm.LlmProvider | None = None,
    llm_cache_dir: Path | None = None,
    clones: Clones = (),
) -> dict[str, Any]:
    """Build the insight block stored under `insights` in results.json."""
    files: list[Mapping[str, Any]] = list(payload.get("files") or [])
    structure: Mapping[str, Any] = payload.get("project_structure") or {}
    language_files: list[Mapping[str, Any]] = list(
        (payload.get("language_analysis") or {}).get("files") or []
    )
    source = [row for row in files if row.get("file_category") == "source_code"]
    source_paths = [str(row["path"]) for row in source if not row.get("is_binary")]
    thresholds = options.thresholds or default_thresholds()
    from codespyglass.insights.vendored_assessment import (
        AssessedTrees,
        build_vendored_assessment,
    )

    assessed = AssessedTrees(
        payload,
        options.assess_vendored,
        extra_paths=options.assessed_paths,
        extra_sources=options.assessed_sources,
    )
    separate_stats: dict[str, FileStat] = {}

    collection = (
        collect_delivery_insights(
            root,
            repository_paths,
            source_paths,
            since=since,
            until=until,
            thresholds=thresholds,
            work_mix_exclude=options.work_mix_exclude,
            separate_paths=assessed.source_paths(),
            separate_stats=separate_stats,
        )
        if options.delivery and repository_paths
        else DeliveryCollection({"status": "not_requested", "aggregate": None, "repositories": []})
    )
    hosted = collect_hosted_activity(
        root,
        repository_paths,
        providers=options.hosted,
        review_thread_limit=options.hosted_review_threads,
        thresholds=thresholds,
        azure_signals=options.hosted_signals,
        github_signals=options.hosted_signals,
        max_requests=options.hosted_max_requests,
        max_runs=options.hosted_max_runs,
        max_seconds=options.hosted_max_seconds,
        progress=_hosted_progress,
    )
    local = _local_repository_facts(files, repository_paths)
    for row in hosted.get("repositories") or []:
        if row.get("path") in local:
            row["local"] = local[row["path"]]
    metrics = _function_metrics(language_files)
    # One bounded read of the source files feeds both the module map and dependency usage.
    import_scan = collect_imports(root, files, structure)
    graph = build_module_graph(
        root,
        files,
        structure,
        call_links=(payload.get("composition_graph") or {}).get("links") or (),
        function_metrics=metrics,
        file_stats=collection.file_stats if options.delivery and repository_paths else None,
        imports=import_scan,
    )
    usage = _dependency_usage(root, payload, import_scan)
    del import_scan
    assignments = {
        path: module
        for path, (module, _, _) in assign_modules(
            [row for row in source if not row.get("is_binary")], structure
        ).items()
    }
    hotspots = _hotspots(metrics, collection.file_stats, thresholds)
    payload = {
        **payload,
        "priority_assessments": _priorities_with_host_evidence(payload, hosted),
    }
    knowledge = _knowledge(graph, thresholds)
    hidden = _hidden_coupling(collection.report.get("co_change") or [], assignments, graph)
    excludes = (payload.get("scope") or {}).get("exclude_patterns") or ()
    ai_delivery = assess_ai_delivery(
        collection.report,
        hosted,
        AiDeliveryEvidence(
            find_agent_rules(root, repository_paths or ["."], tuple(map(str, excludes))),
            document_kinds(files),
        ),
        thresholds,
        choice=options.ai_delivery,
        saved=options.ai_delivery_saved,
    )
    brief = build_brief(
        payload.get("priority_assessments") or [],
        ai_delivery=ai_delivery,
        delivery=collection.report,
        hosted=hosted,
        module_graph=graph,
        hotspots=hotspots,
        knowledge=knowledge,
        hidden_coupling=hidden,
        thresholds=thresholds,
        external_tool_runs=payload.get("external_tool_runs") or (),
        coverage_gaps=[
            *brief_coverage_gaps(payload.get("scope") or {}),
            *secret_coverage_gaps(payload.get("secrets_crypto_review")),
        ],
    )
    _annotate_advisory_action(brief, usage)
    examined = build_examined(
        payload,
        {"delivery": collection.report, "hosted": hosted, "module_graph": graph},
        clones,
    )
    tag_partial_grades(brief, examined)
    model = llm.not_requested()
    provider = llm_provider or (
        llm.create_provider(options.llm_provider, options.llm_model)
        if options.llm_provider
        else None
    )
    if provider is not None:

        def facts(partial: Mapping[str, Any]) -> Mapping[str, Any]:
            return {
                "project": payload.get("root_label"),
                "size": {"files": len(files), "source_files": len(source)},
                "overall": brief["overall"],
                "areas": brief["areas"],
                "strengths": brief["strengths"],
                "risks": brief["risks"],
                "actions": [
                    {key: action[key] for key in ("rank", "title", "why", "effort")}
                    for action in brief["actions"][:10]
                ],
                "how_the_team_works": [
                    {key: tile[key] for key in ("title", "value", "detail")}
                    for tile in brief["shop_profile"]
                ],
                "not_measured": brief["unmeasured"],
                "module_summaries": partial.get("modules"),
                "hotspot_reviews": partial.get("hotspots"),
                "security_triage": partial.get("security_triage"),
                "dependency_advisory_usage": usage_facts(usage),
            }

        model = llm.run_llm_analysis(
            root,
            provider,
            module_graph=graph,
            module_assignments=assignments,
            files=files,
            language_files=language_files,
            commit_subjects=collection.recent_subjects,
            commit_window=collection.subject_window,
            facts=facts,
            cache_dir=llm_cache_dir or llm.default_cache_dir(),
            send_excerpts=options.llm_excerpts,
        )
        for module in graph["modules"]:
            summary = (model.get("modules") or {}).get(module["id"])
            if summary:
                module["model_summary"] = summary
    guide_review = (
        _agent_guide_review(root, files, provider, llm_cache_dir, options.llm_excerpts, excludes)
        if provider is not None and isinstance(payload.get("ai_readiness"), Mapping)
        else None
    )
    result = {
        "version": CONTRACT_VERSION,
        "status": "completed",
        "brief": brief,
        "examined": examined,
        "delivery": collection.report,
        "hosted": hosted,
        "module_graph": graph,
        "dependency_usage": usage,
        "hotspots": hotspots,
        "knowledge": knowledge,
        "ai_delivery": ai_delivery,
        "hidden_coupling": hidden,
        "llm": model,
        "thresholds": thresholds.report(),
        **(
            {
                "vendored_assessment": build_vendored_assessment(
                    payload,
                    assessed,
                    changed=separate_stats,
                    rank_hotspots=lambda scores: _hotspots(scores, separate_stats, thresholds),
                )
            }
            if options.assess_vendored
            else {}
        ),
    }
    if guide_review is not None:
        # Moved into the ai_readiness block by the scan; never left in `insights`.
        result["ai_readiness_guide_review"] = guide_review
    return result


def _agent_guide_review(
    root: Path,
    files: Sequence[Mapping[str, Any]],
    provider: llm.LlmProvider,
    cache_dir: Path | None,
    send_text: bool,
    excludes: Iterable[object] = (),
) -> dict[str, Any]:
    """The model's commentary on the agent guides the AI readiness section already read.

    A guide matching an ``--exclude`` pattern is never sent, even a root guide such as
    ``.github/copilot-instructions.md`` that the signal finds outside the inventory.
    """
    patterns = tuple(map(str, excludes))
    paths = [
        path
        for path in agent_guide_paths(root, (str(row.get("path") or "") for row in files))
        if not is_excluded_path(path, patterns)
    ]
    return llm.review_agent_guides(
        provider,
        [(path, read_agent_guide(root, path) if send_text else None) for path in paths],
        root=root,
        cache_dir=cache_dir or llm.default_cache_dir(),
        send_text=send_text,
    )
