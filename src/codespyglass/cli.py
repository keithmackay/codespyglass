"""Command-line interface for CodeSpyglass."""

from __future__ import annotations

import argparse
import csv
import getpass
import io
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, date, datetime, time
from importlib import resources
from pathlib import Path
from typing import Literal, cast

from codespyglass import TAGLINE, __version__, program_name
from codespyglass.agent_bundle import DEFAULT_MAX_BYTES as DEFAULT_BUNDLE_MAX_BYTES
from codespyglass.agent_bundle import DEFAULT_MAX_EXAMPLES as DEFAULT_BUNDLE_MAX_EXAMPLES
from codespyglass.agent_bundle import SECTIONS as BUNDLE_SECTIONS
from codespyglass.agent_bundle import AgentBundleError, create_agent_bundle
from codespyglass.agent_commentary import AgentCommentaryError, create_agent_commentary
from codespyglass.analyzers.osv_scanner import (
    DEFAULT_LOOKUP_TIMEOUT_SECONDS,
    MAX_LOOKUP_TIMEOUT_SECONDS,
)
from codespyglass.analyzers.secret_scan import DEFAULT_HISTORY_COMMITS
from codespyglass.composition_graph import (
    MAX_CALL_SITES,
    MAX_GRAPH_CALL_SITES_LIMIT,
    MAX_GRAPH_FILES,
    MAX_GRAPH_NODES_LIMIT,
    MAX_TOTAL_BYTES,
    MIN_GRAPH_NODES,
)
from codespyglass.contact_prompt import (
    ContactPromptCancelled,
    collect_run_contact,
    require_saved_run_contact,
)
from codespyglass.container_runtime import check_container_runtimes, render_preflight_text
from codespyglass.credential_prompts import add_credentials_command
from codespyglass.developer_rework import DEFAULT_WINDOW_DAYS as DEFAULT_REWORK_WINDOW_DAYS
from codespyglass.developer_rework import MAX_WINDOW_DAYS as MAX_REWORK_WINDOW_DAYS
from codespyglass.discovery import discover_files
from codespyglass.env_file import EnvFileError, env_file_path, load_saved_credentials
from codespyglass.folder_cli import (
    add_folder_arguments,
    folder_choices_from_args,
    list_folders,
    remember_folder_choices,
)
from codespyglass.folder_selection import FolderSelectionError
from codespyglass.hosted_budget import Budget
from codespyglass.identity_crypto import decrypt_identity_map, encrypt_identity_map
from codespyglass.identity_mapping import load_identity_mapping
from codespyglass.insights.enrich import InsightOptions
from codespyglass.insights.github_signals import ALL_GROUPS as HOSTED_SIGNAL_GROUPS
from codespyglass.insights.hosted import (
    DEFAULT_MAX_REQUESTS,
    DEFAULT_MAX_RUNS,
    DEFAULT_MAX_SECONDS,
    DEFAULT_REVIEW_THREAD_LIMIT,
    MAX_REQUESTS_CEILING,
    MAX_RUNS_CEILING,
    MAX_SECONDS_CEILING,
)
from codespyglass.insights.hosted import PROVIDERS as HOSTED_PROVIDERS
from codespyglass.insights.llm import PROVIDERS as LLM_PROVIDERS
from codespyglass.insights.llm import missing_credentials_message as llm_credentials_problem
from codespyglass.insights.thresholds import ThresholdsError, load_thresholds
from codespyglass.integrations.azure_boards import collect_azure_boards
from codespyglass.integrations.azure_devops_git import collect_azure_devops_git
from codespyglass.integrations.azure_devops_tfvc import collect_azure_devops_tfvc
from codespyglass.integrations.azure_token import azure_devops_token
from codespyglass.integrations.base import IntegrationResult
from codespyglass.integrations.bitbucket import collect_bitbucket_cloud
from codespyglass.integrations.github import collect_github
from codespyglass.integrations.gitlab import collect_gitlab
from codespyglass.integrations.jira import collect_jira_cloud
from codespyglass.integrations.privacy import protect_integration_identities
from codespyglass.integrations.youtrack import collect_youtrack
from codespyglass.integrations.zendesk import ROUTES as ZENDESK_ROUTES
from codespyglass.integrations.zendesk import collect_zendesk, zendesk_host
from codespyglass.integrations.zendesk import data_transfer as zendesk_data_transfer
from codespyglass.languages.registry import PACK_IDS, manifest
from codespyglass.languages.validation import validate_packs
from codespyglass.optional_tools import (
    DEFAULT_TOOL_MAX_BYTES,
    DEFAULT_TOOL_MAX_FILES,
    MAX_FILE_BYTES,
    TOOL_MAX_BYTES_RANGE,
    TOOL_MAX_FILE_BYTES_RANGE,
    TOOL_MAX_FILES_RANGE,
    validate_tool_limits,
)
from codespyglass.project_preferences import (
    ActivityView,
    AiDelivery,
    ProjectPreferences,
    ProjectPreferencesError,
    ReportLayout,
    load_project_preferences,
    save_project_preferences,
)
from codespyglass.run_contact import RunContact
from codespyglass.scan import _atomic_write_artifacts, write_scan
from codespyglass.sections import ONLINE_FEATURE_SECTIONS, SECTION_IDS
from codespyglass.subprojects import SubprojectDiscovery, discover_subprojects
from codespyglass.tool_catalog import ToolCatalogError, create_tool_list, render_tool_list_text
from codespyglass.tool_recommendations import RecommendationError, create_recommendation_plan
from codespyglass.vendored_candidates import suggest_for_folder, suggestions_text


def _iso_date(value: str) -> str:
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("date must use YYYY-MM-DD") from exc
    if parsed.isoformat() != value:
        raise argparse.ArgumentTypeError("date must use YYYY-MM-DD")
    return value


def _hosted_providers(value: str) -> list[str]:
    names = [name.strip().casefold() for name in value.split(",") if name.strip()]
    unknown = [name for name in names if name not in HOSTED_PROVIDERS]
    if not names or unknown:
        raise argparse.ArgumentTypeError(
            f"choose from {', '.join(HOSTED_PROVIDERS)} (repeat the flag or use a comma list)"
        )
    return names


def _hosted_signals(value: str) -> tuple[str, ...]:
    names = [name.strip().casefold() for name in value.split(",") if name.strip()]
    if names in (["all"], ["none"]):
        return HOSTED_SIGNAL_GROUPS if names == ["all"] else ()
    unknown = [name for name in names if name not in HOSTED_SIGNAL_GROUPS]
    if not names or unknown:
        raise argparse.ArgumentTypeError(
            f"choose all, none, or a comma list of {', '.join(HOSTED_SIGNAL_GROUPS)}"
        )
    return tuple(name for name in HOSTED_SIGNAL_GROUPS if name in names)


def _non_negative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a whole number") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be zero or more")
    return parsed


def _bounded_int(value: str, ceiling: int) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a whole number") from exc
    if not 1 <= parsed <= ceiling:
        raise argparse.ArgumentTypeError(f"must be between 1 and {ceiling}")
    return parsed


def _rework_window_days(value: str) -> int:
    return _bounded_int(value, MAX_REWORK_WINDOW_DAYS)


def _request_budget(value: str) -> int:
    return _bounded_int(value, MAX_REQUESTS_CEILING)


def _run_cap(value: str) -> int:
    return _bounded_int(value, MAX_RUNS_CEILING)


def _time_budget(value: str) -> int:
    return _bounded_int(value, MAX_SECONDS_CEILING)


def _integration_budget(args: argparse.Namespace, label: str) -> Budget | None:
    """The `integrate` request and time budget, or None when neither flag was given."""
    requests = getattr(args, "max_requests", None)
    seconds = getattr(args, "max_seconds", None)
    if requests is None and seconds is None:
        return None
    return Budget(
        requests or MAX_REQUESTS_CEILING,
        seconds or MAX_SECONDS_CEILING,
        progress=lambda line: print(f"codespyglass: {line}", file=sys.stderr, flush=True),
        label=label,
    )


def _tool_max_files(value: str) -> int:
    try:
        parsed = int(value.replace(",", "").replace("_", ""))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a whole number") from exc
    try:
        validate_tool_limits(parsed, DEFAULT_TOOL_MAX_BYTES)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc).removeprefix("tool max files ")) from exc
    return parsed


_SIZE_UNITS = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}


def _parse_size(value: str, example: str) -> int:
    match = re.fullmatch(
        r"\s*(\d+)\s*(?:([kmg])(?:i?b)?|b)?\s*", value.replace(",", ""), re.IGNORECASE
    )
    if match is None:
        raise argparse.ArgumentTypeError(
            f"must be a byte count, optionally with a KiB, MiB or GiB suffix (for example {example})"
        )
    return int(match.group(1)) * _SIZE_UNITS[(match.group(2) or "").lower()]


def _tool_max_bytes(value: str) -> int:
    parsed = _parse_size(value, "512MiB")
    try:
        validate_tool_limits(DEFAULT_TOOL_MAX_FILES, parsed)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc).removeprefix("tool max bytes ")) from exc
    return parsed


def _tool_max_file_bytes(value: str) -> int:
    parsed = _parse_size(value, "20MiB")
    try:
        # Bounds only; the comparison with --tool-max-bytes runs once both are parsed.
        validate_tool_limits(DEFAULT_TOOL_MAX_FILES, TOOL_MAX_BYTES_RANGE[1], max_file_bytes=parsed)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc).removeprefix("tool max file bytes ")) from exc
    return parsed


def _lookup_timeout(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a whole number of seconds") from exc
    if not 1 <= parsed <= MAX_LOOKUP_TIMEOUT_SECONDS:
        raise argparse.ArgumentTypeError(
            f"must be between 1 and {MAX_LOOKUP_TIMEOUT_SECONDS} seconds"
        )
    return parsed


def _graph_max_nodes(value: str) -> int:
    from codespyglass.composition_graph import validate_graph_max_nodes

    try:
        return validate_graph_max_nodes(int(value))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"must be a whole number from {MIN_GRAPH_NODES} to {MAX_GRAPH_NODES_LIMIT:,}"
        ) from exc


def _graph_max_bytes(value: str) -> int:
    from codespyglass.composition_graph import parse_byte_size, validate_graph_max_bytes

    try:
        return validate_graph_max_bytes(parse_byte_size(value))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "must be a byte size from 1 byte to 16G, such as 1073741824, 512M or 2G"
        ) from exc


def _graph_max_call_sites(value: str) -> int:
    from codespyglass.composition_graph import validate_graph_max_call_sites

    try:
        return validate_graph_max_call_sites(int(value))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"must be a whole number from 1 to {MAX_GRAPH_CALL_SITES_LIMIT:,}"
        ) from exc


def _iso_datetime(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timestamp must be ISO 8601 with a timezone") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise argparse.ArgumentTypeError("timestamp must include a timezone")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=program_name("codespyglass"),
        description=f"CodeSpyglass: {TAGLINE}. Assess a software project.",
        epilog="The short command spyglass is the same program as codespyglass.",
    )
    parser.add_argument("--version", action="version", version=f"codespyglass {__version__}")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("web", help="assess a public website; use codespyglass web --help")
    from codespyglass.support_cli import add_support_commands

    add_support_commands(commands)
    add_credentials_command(commands)
    start = commands.add_parser("start", help="choose a working folder and run the guided setup")
    start.add_argument("path", metavar="PATH", type=Path, nargs="?", help="optional working folder")
    scan = commands.add_parser("scan", help="scan a local project folder")
    scan.add_argument("path", metavar="PATH", type=Path, help="project folder to scan")
    scan.add_argument(
        "--section",
        action="append",
        choices=tuple(
            section
            for section in SECTION_IDS
            if section != "website" and section not in ONLINE_FEATURE_SECTIONS
        ),
        help="include only this report section; repeat for a composed repository report (default: all legacy sections)",
    )
    contact = scan.add_argument_group(
        "report contact",
        "Interactive scans confirm saved contact details or ask for a contact. For unattended scans, provide name and email or explicitly use the saved contact.",
    )
    contact.add_argument("--contact-name", help="contact name for this report")
    contact.add_argument("--contact-email", help="contact email for this report")
    contact.add_argument("--contact-phone", help="optional contact phone for this report")
    contact.add_argument(
        "--use-saved-contact",
        action="store_true",
        help="use the locally saved contact; unattended runs do not prompt",
    )
    scan.add_argument(
        "--extra-tool",
        action="append",
        default=[],
        choices=("scc", "gitleaks", "ruff", "bandit", "hadolint", "osv", "sonarqube"),
        help="run a prepared optional static tool; use guided setup or tools prepare to install it "
        "(repeatable). sonarqube is opt-in and heavy: it starts a throw-away local SonarQube "
        "server (Java 21, about 4 GB of memory, several minutes)",
    )
    scan.add_argument(
        "--tool-max-files",
        type=_tool_max_files,
        default=DEFAULT_TOOL_MAX_FILES,
        metavar="N",
        help="most files copied into each --extra-tool's input snapshot (default "
        f"{DEFAULT_TOOL_MAX_FILES:,}; {TOOL_MAX_FILES_RANGE[0]:,} to "
        f"{TOOL_MAX_FILES_RANGE[1]:,}). First-party source and configuration are copied first, "
        "then tests and documentation, then generated, then vendored and third-party files",
    )
    scan.add_argument(
        "--tool-max-bytes",
        type=_tool_max_bytes,
        default=DEFAULT_TOOL_MAX_BYTES,
        metavar="SIZE",
        help="total size of each --extra-tool's input snapshot, in bytes or with a KiB, MiB or "
        f"GiB suffix (default {DEFAULT_TOOL_MAX_BYTES // 1024**2} MiB; 1 MiB to "
        f"{TOOL_MAX_BYTES_RANGE[1] // 1024**3} GiB). The copy is written to the system "
        "temporary folder; files over the --tool-max-file-bytes cap are never copied",
    )
    scan.add_argument(
        "--tool-max-file-bytes",
        type=_tool_max_file_bytes,
        default=None,
        metavar="SIZE",
        help="largest single file copied into each --extra-tool's input snapshot, in bytes or "
        f"with a KiB, MiB or GiB suffix (default {MAX_FILE_BYTES // 1024**2} MiB; "
        f"{TOOL_MAX_FILE_BYTES_RANGE[0] // 1024} KiB to "
        f"{TOOL_MAX_FILE_BYTES_RANGE[1] // 1024**2} MiB, and no more than --tool-max-bytes). "
        "Each file is read into memory whole before it is copied, so a larger cap uses more "
        "memory and temporary disk",
    )
    scan.add_argument("--output", type=Path, help="directory for generated report artifacts")
    scan.add_argument(
        "--report-layout",
        choices=("overall", "subprojects", "both"),
        help="nested projects: overall report, separate subproject reports, or both (asks when needed)",
    )
    scan.add_argument(
        "--activity-view",
        choices=("separate", "aggregate"),
        help="show repository activity separately or aggregate it with repository drilldowns",
    )
    scan.add_argument(
        "--save-project-preferences",
        action="store_true",
        help="remember report/activity choices and the --vendored/--exclude folders locally for "
        "this scan root; interactive report choices are remembered automatically",
    )
    scan.add_argument(
        "--no-saved-folders",
        action="store_true",
        help="do not reuse saved --vendored/--exclude folders (with --save-project-preferences, "
        "forget those not named in this command)",
    )
    scan.add_argument(
        "--ai-delivery",
        choices=("auto", "yes", "no"),
        help="whether AI agents deliver this project's changes under a shared account: auto "
        "(default) infers it and shows the evidence; yes grades Team & knowledge on written "
        "knowledge and operators instead of commit concentration; no reads commits as people's "
        "work. --save-project-preferences remembers the answer",
    )
    scan.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="relative glob pattern to exclude; ** spans directories and backslashes are normalized (repeatable)",
    )
    scan.add_argument(
        "--vendored",
        action="append",
        default=[],
        metavar="GLOB",
        help="relative glob for a vendored copy of an upstream project (same syntax as "
        "--exclude; repeatable). Matching files count as third-party, not as the team's code, "
        "in quality, security-pattern, contributor and Git-insight results; their dependency "
        "manifests are still inventoried and checked for known advisories, which are reported "
        "separately as in vendored code",
    )
    scan.add_argument(
        "--assess-vendored",
        action="append",
        default=[],
        metavar="GLOB",
        help="like --vendored, and also give the matching tree its own report section with size, "
        "complexity, change hotspots, code patterns, dependencies, advisories and secrets "
        "(repeatable). First-party grades and totals are the same as with --vendored",
    )
    scan.add_argument(
        "--include-hidden", action="store_true", help="include files in hidden folders"
    )
    add_folder_arguments(scan)
    scan.add_argument(
        "--force", action="store_true", help="overwrite existing CodeSpyglass artifacts"
    )
    scan.add_argument(
        "--hosted",
        action="append",
        type=_hosted_providers,
        metavar="PROVIDER",
        help="opt in to pull-request and issue flow metrics from github and/or azure-devops "
        "(repeat the flag or use a comma list); only selected providers are contacted. github "
        "sends the repository name and a read token (GITHUB_TOKEN or the gh CLI login) to "
        "api.github.com, and for delivery evidence (see --hosted-signals) the default branch "
        "name, workflow ids and fixed read queries; azure-devops sends the organization, project and repository names, "
        "pull-request ids, a work-item query and a credential (ADO_TOKEN or the az CLI login) "
        "to dev.azure.com, and for pipeline and policy evidence (see --hosted-signals) "
        "repository, pipeline and run ids and fixed queries to dev.azure.com, "
        "analytics.dev.azure.com and advsec.dev.azure.com",
    )
    scan.add_argument(
        "--hosted-review-threads",
        type=_non_negative_int,
        default=DEFAULT_REVIEW_THREAD_LIMIT,
        metavar="N",
        help="with --hosted azure-devops, read comment threads of at most N newest merged pull "
        "requests to estimate time to first review (one request each; 0 skips it; default "
        f"{DEFAULT_REVIEW_THREAD_LIMIT})",
    )
    scan.add_argument(
        "--hosted-max-requests",
        type=_request_budget,
        default=DEFAULT_MAX_REQUESTS,
        metavar="N",
        help="with --hosted, the most API requests one scan makes per provider (github and "
        "azure-devops each get their own budget, reported separately; pull requests, issues or "
        f"work items and delivery evidence together; default {DEFAULT_MAX_REQUESTS}, at most "
        f"{MAX_REQUESTS_CEILING}). Each delivery-evidence group reads its whole window unless "
        "this budget (or, for GitHub, its remaining rate limit falling below 10%% of the "
        "hourly limit) stops it; a stopped group is partial and says what it covered",
    )
    scan.add_argument(
        "--hosted-max-runs",
        type=_run_cap,
        default=DEFAULT_MAX_RUNS,
        metavar="N",
        help="with --hosted github, the most workflow runs read for pipeline statistics, "
        f"newest first (default {DEFAULT_MAX_RUNS}, at most {MAX_RUNS_CEILING}); once reached, "
        "the statistics cover the newest runs and the days they span, and the window says so",
    )
    scan.add_argument(
        "--hosted-max-seconds",
        type=_time_budget,
        default=DEFAULT_MAX_SECONDS,
        metavar="N",
        help="with --hosted, the most seconds the hosted stage spends, for each provider "
        "(github and azure-devops; counted from when the hosted stage starts; default "
        f"{DEFAULT_MAX_SECONDS}, at most {MAX_SECONDS_CEILING}). When it runs out, "
        "groups already read are kept, the group in progress is partial and groups not "
        "started are skipped, each with the reason; progress is printed to standard error "
        "at most every 30 seconds",
    )
    scan.add_argument(
        "--hosted-signals",
        type=_hosted_signals,
        default=HOSTED_SIGNAL_GROUPS,
        metavar="GROUPS",
        help="with --hosted, which delivery-evidence groups to collect (once per Azure DevOps "
        "project or GitHub repository): all (default), none, or a comma list of "
        f"{', '.join(HOSTED_SIGNAL_GROUPS)}. pr-checks, reviews, projects and governance are "
        "GitHub only. Each needs its own read permission; one the token lacks is reported as "
        "not collected",
    )
    scan.add_argument(
        "--llm",
        choices=list(LLM_PROVIDERS),
        help="opt in to AI interpretation of modules, hotspots and findings; sends file paths, "
        "measured values and commit subjects to the selected provider (no source text unless "
        "--llm-excerpts is also given)",
    )
    scan.add_argument(
        "--llm-excerpts",
        action="store_true",
        help="with --llm, also send bounded, credential-masked source excerpts to the provider; "
        "without it no source text is sent and security triage is skipped",
    )
    scan.add_argument(
        "--llm-model",
        help="model passed to the --llm provider; claude-cli accepts names or aliases (default: "
        "sonnet), anthropic-api needs a full model id (default: claude-sonnet-5-5)",
    )
    scan.add_argument(
        "--no-insights",
        action="store_true",
        help="omit Git working-practice insights from the executive brief",
    )
    scan.add_argument(
        "--work-mix-exclude",
        action="append",
        default=[],
        metavar="TYPES",
        help="file types to leave out of the estimated work mix's default view, as named in the "
        "report (for example HTML,CSS; repeat or use a comma list; tool-generated selects the "
        "report's markup-and-data preset). The report's checkboxes can still include them",
    )
    scan.add_argument(
        "--thresholds",
        type=Path,
        metavar="FILE",
        help="JSON object of {threshold id: value} overriding the executive-brief thresholds; "
        "the report lists every threshold and flags changed ones",
    )
    scan.add_argument(
        "--minimal",
        action="store_true",
        help="run a minimized scan without online OSV/license lookups or developer activity tracking",
    )
    scan.add_argument(
        "--secret-history-commits",
        type=_non_negative_int,
        default=DEFAULT_HISTORY_COMMITS,
        metavar="N",
        help="check lines added in the N most recent non-merge commits for secrets "
        f"(default {DEFAULT_HISTORY_COMMITS}; 0 skips the history scan; local only)",
    )
    scan.add_argument(
        "--since", type=_iso_date, help="include Git activity on or after this date (YYYY-MM-DD)"
    )
    scan.add_argument(
        "--until", type=_iso_date, help="include Git activity on or before this date (YYYY-MM-DD)"
    )
    scan.add_argument(
        "--encrypt-developer-identities",
        action="store_true",
        help="retain seed-protected stable IDs and encrypted identity map (prompts for a seed)",
    )
    scan.add_argument(
        "--no-developer-tracking",
        action="store_true",
        help="omit developer activity tracking (default prompts for an encryption seed; --minimal also omits it)",
    )
    scan.add_argument(
        "--rework-window-days",
        type=_rework_window_days,
        default=DEFAULT_REWORK_WINDOW_DAYS,
        metavar="DAYS",
        help="days within which a rewrite or removal of a developer's line counts as rework "
        f"(default {DEFAULT_REWORK_WINDOW_DAYS}; part of developer tracking)",
    )
    scan.add_argument(
        "--developer-mapping",
        type=Path,
        help="optional JSON file that explicitly maps Git author aliases before pseudonymization",
    )
    scan.add_argument(
        "--developer-pseudonyms",
        action="store_true",
        help="collect nested developer activity with scan-local generic labels, without a seed or retained identity map",
    )
    scan.add_argument(
        "--developer-decoder",
        type=Path,
        help="explicit private CSV decoder export outside the scanned root and report output (overall/both layouts)",
    )
    scan.add_argument(
        "--developer-handle-mapping",
        type=Path,
        help="private exact Git-name/email to GitHub-handle JSON mapping for decoder export; generic dev numbers are scan-local",
    )
    scan.add_argument(
        "--resolve-github-handles",
        action="store_true",
        help="opt in to bounded GitHub commit-author lookup for the private decoder; sends repository names and sample commit IDs",
    )
    scan.add_argument(
        "--vulnerability-scan",
        choices=("disabled", "offline", "online"),
        default="online",
        help="use OSV-Scanner (default: online; sends dependency metadata to OSV.dev)",
    )
    scan.add_argument(
        "--osv-scanner",
        default=None,
        help="OSV-Scanner executable name or path (default: osv-scanner on PATH, otherwise the binary from `codespyglass tools prepare osv`)",
    )
    scan.add_argument(
        "--lookup-timeout",
        type=_lookup_timeout,
        default=DEFAULT_LOOKUP_TIMEOUT_SECONDS,
        metavar="SECONDS",
        help="time limit for the OSV-Scanner run and each deps.dev license request "
        f"(default: {DEFAULT_LOOKUP_TIMEOUT_SECONDS}; at most {MAX_LOOKUP_TIMEOUT_SECONDS})",
    )
    scan.add_argument(
        "--advisory-exceptions",
        type=Path,
        metavar="PATH",
        help="reviewed record of accepted advisories (osv-scanner.toml, .trivyignore, .nsprc, "
        "audit-ci JSON, or a .md/.csv table); used with the records found in the repository",
    )
    scan.add_argument(
        "--license-scan",
        dest="license_scan",
        action="store_true",
        help="use OSV-Scanner license metadata from deps.dev (default)",
    )
    scan.add_argument(
        "--no-license-scan",
        dest="license_scan",
        action="store_false",
        help="omit package license lookup",
    )
    scan.set_defaults(license_scan=True)
    scan.add_argument(
        "--sql-dialect",
        choices=tuple(manifest("sql")["dialects"]),
        help="explicit SQL dialect; wins over the dialect CodeSpyglass infers from drivers, "
        "server images and dialect-only syntax (.sql alone never selects one)",
    )
    scan.add_argument(
        "--sql-dialect-for",
        action="append",
        default=[],
        metavar="GLOB=DIALECT",
        help="override SQL dialect for a relative path glob; repeatable, last match wins",
    )
    scan.add_argument(
        "--c-header-language",
        choices=("c", "cpp"),
        help="explicitly parse ambiguous .h headers as C or C++",
    )
    scan.add_argument(
        "--graph-max-nodes",
        type=_graph_max_nodes,
        default=MAX_GRAPH_FILES,
        metavar="N",
        help=(
            f"most source files in the composition graph (default {MAX_GRAPH_FILES:,}, "
            f"{MIN_GRAPH_NODES}-{MAX_GRAPH_NODES_LIMIT:,}); generated and third-party files are "
            "left out first, then tests"
        ),
    )
    scan.add_argument(
        "--graph-max-bytes",
        type=_graph_max_bytes,
        default=None,
        metavar="SIZE",
        help=(
            "most source bytes the composition graph reads, e.g. 512M or 2G "
            f"(default {MAX_TOTAL_BYTES // (1024 * 1024):,}M); files past it are graphed "
            "without call links"
        ),
    )
    scan.add_argument(
        "--graph-max-call-sites",
        type=_graph_max_call_sites,
        default=None,
        metavar="N",
        help=(
            f"most call sites the composition graph keeps (default {MAX_CALL_SITES:,}, "
            f"1-{MAX_GRAPH_CALL_SITES_LIMIT:,}); files past it are graphed without call links"
        ),
    )
    suggest = commands.add_parser(
        "suggest-vendored",
        help="list folders that look like copies of upstream projects; local, changes nothing",
    )
    suggest.add_argument("path", metavar="PATH", type=Path, help="project folder to inspect")
    for flag in ("--exclude", "--vendored"):
        suggest.add_argument(
            flag,
            action="append",
            default=[],
            metavar="GLOB",
            help=f"as in scan {flag} (repeatable)",
        )
    suggest.add_argument(
        "--include-hidden", action="store_true", help="include files in hidden folders"
    )
    suggest.add_argument("--format", choices=("text", "json"), default="text")
    languages = commands.add_parser(
        "languages",
        aliases=["packs"],
        help="inspect and validate reviewed language/infrastructure packs",
    )
    language_commands = languages.add_subparsers(dest="languages_command", required=True)
    language_list = language_commands.add_parser("list", help="list language and metric support")
    language_list.add_argument("--format", choices=("text", "json"), default="text")
    validate = language_commands.add_parser(
        "validate", help="run offline contributor conformance checks"
    )
    validate.add_argument("language", nargs="?", choices=PACK_IDS, help="pack ID (default: all)")
    validate.add_argument(
        "--fixtures-root", type=Path, help="directory containing language fixture directories"
    )
    validate.add_argument("--format", choices=("text", "json"), default="text")
    tools = commands.add_parser("tools", help="inspect optional analysis tooling")
    tool_commands = tools.add_subparsers(dest="tools_command", required=True)
    preflight = tool_commands.add_parser(
        "preflight", help="check local Docker/Podman availability without pulling images"
    )
    preflight.add_argument(
        "--format", choices=("text", "json"), default="text", help="output format"
    )
    preflight.add_argument(
        "--timeout-seconds",
        type=int,
        default=5,
        help="timeout per runtime probe, from 1 to 30 seconds (default: 5)",
    )
    list_tools = tool_commands.add_parser(
        "list", help="list declared optional analyzer bundles without running them"
    )
    list_tools.add_argument(
        "--catalog",
        type=Path,
        help="optional analyzer catalog JSON (default: bundled diligence proposal)",
    )
    list_tools.add_argument(
        "--format", choices=("text", "json"), default="text", help="output format"
    )
    recommend = tool_commands.add_parser(
        "recommend", help="create a local-only optional analyzer recommendation plan"
    )
    recommend.add_argument("path", metavar="PATH", type=Path, help="project folder to inventory")
    recommend.add_argument(
        "--exclude", action="append", default=[], help="relative glob to omit (repeatable)"
    )
    recommend.add_argument(
        "--include-hidden", action="store_true", help="include files in hidden folders"
    )
    recommend.add_argument("--format", choices=("json",), default="json", help="output format")
    prepare = tool_commands.add_parser(
        "prepare", help="download and verify selected reviewed native tools"
    )
    prepare.add_argument(
        "tool_ids",
        nargs="+",
        choices=("scc", "gitleaks", "ruff", "bandit", "hadolint", "osv", "sonarqube"),
        help="tools to prepare; sonarqube downloads about 0.9 GB from SonarSource",
    )
    prepare.add_argument("--format", choices=("text", "json"), default="text")
    available = tool_commands.add_parser(
        "available", help="show reviewed optional checks matching a working folder"
    )
    available.add_argument("path", type=Path)
    available.add_argument("--format", choices=("text", "json"), default="text")
    benchmarks = commands.add_parser(
        "benchmarks", help="preview optional benchmark sharing locally; never uploads"
    )
    benchmark_commands = benchmarks.add_subparsers(dest="benchmarks_command", required=True)
    preview = benchmark_commands.add_parser(
        "preview", help="write the exact proposed fields and a readable local consent preview"
    )
    preview.add_argument("results", type=Path, help="CodeSpyglass results.json input")
    preview.add_argument(
        "--output", type=Path, required=True, help="new preview .json and sibling .html"
    )
    preview.add_argument(
        "--include-libraries",
        action="store_true",
        help="explicitly include catalog-approved public library versions",
    )
    preview.add_argument(
        "--library-catalog",
        type=Path,
        help="reviewed public package/version and current-reference catalog JSON",
    )
    preview.add_argument("--force", action="store_true", help="replace existing preview outputs")
    decrypt = commands.add_parser(
        "decrypt-identities", help="decrypt an encrypted developer identity map to CSV on stdout"
    )
    decrypt.add_argument("file", type=Path, help="developer-identities.enc.json file")
    guide = commands.add_parser(
        "agent-guide",
        help="print the guide an AI agent follows to run an assessment for a user",
    )
    guide.add_argument("--output", type=Path, help="write the guide to this file, not stdout")
    guide.add_argument("--force", action="store_true", help="replace an existing output file")
    bundle = commands.add_parser(
        "agent-bundle", help="create a selective, redacted bundle from results.json"
    )
    bundle.add_argument("results", type=Path, help="CodeSpyglass results.json input")
    bundle.add_argument(
        "--output", type=Path, required=True, help="path for the separate bundle JSON"
    )
    bundle.add_argument(
        "--section",
        choices=BUNDLE_SECTIONS,
        action="append",
        help="include only this section; repeat for several (default: all sections)",
    )
    bundle.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_BUNDLE_MAX_BYTES,
        help=(
            "size budget for the bundle in bytes; examples are reduced to fit "
            f"(default: {DEFAULT_BUNDLE_MAX_BYTES})"
        ),
    )
    bundle.add_argument(
        "--max-examples",
        type=int,
        default=DEFAULT_BUNDLE_MAX_EXAMPLES,
        help=(
            "examples kept per finding, priority and vulnerability package before budget "
            f"reductions (default: {DEFAULT_BUNDLE_MAX_EXAMPLES})"
        ),
    )
    bundle.add_argument(
        "--finding-id",
        action="append",
        default=[],
        help="include this finding ID only; repeat for multiple IDs",
    )
    bundle.add_argument(
        "--include-developer-ids",
        action="store_true",
        help="include pseudonymous DEV IDs instead of redacting them",
    )
    bundle.add_argument("--force", action="store_true", help="overwrite an existing bundle")
    commentary = commands.add_parser(
        "agent-commentary", help="store an attributed assistant response separately"
    )
    commentary.add_argument("bundle", type=Path, help="CodeSpyglass agent bundle JSON input")
    commentary.add_argument("response", type=Path, help="assistant response Markdown input")
    commentary.add_argument("--output", type=Path, required=True, help="commentary artifact JSON")
    commentary.add_argument("--assistant", required=True, help="assistant/provider name")
    commentary.add_argument("--model", default="unknown", help="model identifier, or unknown")
    commentary.add_argument("--prompt-version", required=True, help="instruction/prompt version")
    commentary.add_argument("--created-at", help="ISO 8601 timestamp with timezone (default: now)")
    commentary.add_argument(
        "--review-status",
        choices=("not_reviewed", "reviewed", "rejected"),
        default="not_reviewed",
        help="human review state (default: not_reviewed)",
    )
    commentary.add_argument("--reviewer", help="reviewer name or pseudonymous ID")
    commentary.add_argument("--reviewed-at", help="ISO 8601 timestamp with timezone")
    commentary.add_argument("--force", action="store_true", help="overwrite existing artifact")
    integrate = commands.add_parser("integrate", help="collect optional hosted-service evidence")
    integrations = integrate.add_subparsers(dest="provider")
    github = integrations.add_parser("github", help="collect read-only GitHub repository evidence")
    github.add_argument("repository", help="explicit GitHub owner/repository")
    github.add_argument(
        "--output", type=Path, required=True, help="path for separate integration JSON"
    )
    github.add_argument(
        "--since", type=_iso_date, help="include hosted activity on or after this date"
    )
    github.add_argument("--until", type=_iso_date, help="include hosted activity through this date")
    gitlab = integrations.add_parser("gitlab", help="collect read-only GitLab project evidence")
    gitlab.add_argument(
        "project", help="explicit GitLab project path, such as group/subgroup/project"
    )
    gitlab.add_argument("--host", default="https://gitlab.com", help="GitLab HTTPS origin")
    gitlab.add_argument(
        "--output", type=Path, required=True, help="path for separate integration JSON"
    )
    gitlab.add_argument(
        "--since", type=_iso_date, help="include hosted activity on or after this date"
    )
    gitlab.add_argument("--until", type=_iso_date, help="include hosted activity through this date")
    azdo = integrations.add_parser(
        "azure-devops-git", help="collect read-only Azure DevOps Git pull request evidence"
    )
    azdo.add_argument("organization")
    azdo.add_argument("project")
    azdo.add_argument("repository")
    azdo.add_argument(
        "--output", type=Path, required=True, help="path for separate integration JSON"
    )
    azdo.add_argument(
        "--since", type=_iso_date, help="include hosted activity on or after this date"
    )
    azdo.add_argument("--until", type=_iso_date, help="include hosted activity through this date")
    boards = integrations.add_parser(
        "azure-boards", help="collect read-only Azure Boards work-item evidence"
    )
    boards.add_argument("organization")
    boards.add_argument("project")
    boards.add_argument(
        "--output", type=Path, required=True, help="path for separate integration JSON"
    )
    boards.add_argument(
        "--since", type=_iso_date, help="include work items created on or after this date"
    )
    boards.add_argument(
        "--until", type=_iso_date, help="include work items created through this date"
    )
    jira = integrations.add_parser("jira", help="collect read-only Jira Cloud issue evidence")
    jira.add_argument("site", help="Jira Cloud HTTPS origin, such as https://example.atlassian.net")
    jira.add_argument("project", help="explicit Jira project key")
    jira.add_argument(
        "--output", type=Path, required=True, help="path for separate integration JSON"
    )
    jira.add_argument(
        "--since", type=_iso_date, help="include issues created on or after this date"
    )
    jira.add_argument("--until", type=_iso_date, help="include issues created through this date")
    bitbucket = integrations.add_parser(
        "bitbucket-cloud", help="collect read-only Bitbucket Cloud pull request evidence"
    )
    bitbucket.add_argument("workspace")
    bitbucket.add_argument("repository")
    bitbucket.add_argument(
        "--output", type=Path, required=True, help="path for separate integration JSON"
    )
    bitbucket.add_argument(
        "--since", type=_iso_date, help="include pull requests created on or after this date"
    )
    bitbucket.add_argument(
        "--until", type=_iso_date, help="include pull requests created through this date"
    )
    tfvc = integrations.add_parser(
        "azure-devops-tfvc", help="collect read-only Azure DevOps TFVC changeset evidence"
    )
    tfvc.add_argument("organization", help="Azure DevOps organization; use '-' with --host")
    tfvc.add_argument("project", help="explicit Azure DevOps project containing TFVC")
    tfvc.add_argument(
        "--host",
        help="optional HTTPS Azure DevOps Server collection URL (API 7.1 / Server 2022.1+)",
    )
    tfvc.add_argument(
        "--output", type=Path, required=True, help="path for separate integration JSON"
    )
    tfvc.add_argument("--since", type=_iso_date, help="include changesets from this date")
    tfvc.add_argument("--until", type=_iso_date, help="include changesets through this date")
    youtrack = integrations.add_parser("youtrack", help="collect read-only YouTrack issue evidence")
    youtrack.add_argument("site", help="YouTrack HTTPS base URL, including deployment path if any")
    youtrack.add_argument("project", help="explicit YouTrack project short name")
    youtrack.add_argument(
        "--output", type=Path, required=True, help="path for separate integration JSON"
    )
    youtrack.add_argument(
        "--since", type=_iso_date, help="include issues created on or after this date"
    )
    youtrack.add_argument(
        "--until", type=_iso_date, help="include issues created through this date"
    )
    zendesk = integrations.add_parser(
        "zendesk",
        help="collect read-only Zendesk Support ticket-flow counts and durations",
        description="Read ticket counts, status groups, first-reply and resolution times and "
        "backlog age from <subdomain>.zendesk.com with read-only HTTPS GET requests. The API "
        "token is read from ZENDESK_API_TOKEN (codespyglass credentials set ZENDESK_API_TOKEN), "
        "never from the command line; no ticket text, ids or identities are kept.",
    )
    zendesk.add_argument(
        "subdomain", help="Zendesk subdomain only, such as acme for acme.zendesk.com"
    )
    zendesk.add_argument(
        "--email",
        help="email of the Zendesk user the API token is used as (default: ZENDESK_EMAIL)",
    )
    zendesk.add_argument(
        "--route",
        choices=ZENDESK_ROUTES,
        default="auto",
        help="auto (default): Search for windows of at most 1,000 tickets, else the "
        "incremental export (admins), falling back to sliced Search when it is refused; "
        "export or search to force one",
    )
    zendesk.add_argument(
        "--output", type=Path, required=True, help="path for separate integration JSON"
    )
    zendesk.add_argument(
        "--since", type=_iso_date, help="include tickets created on or after this date"
    )
    zendesk.add_argument(
        "--until", type=_iso_date, help="include tickets created through this date"
    )
    zendesk.set_defaults(encrypt_developer_identities=False)
    for provider_parser in (github, gitlab, azdo, boards, jira, bitbucket, tfvc, youtrack, zendesk):
        provider_parser.add_argument(
            "--hosted-max-requests",
            dest="max_requests",
            type=_request_budget,
            metavar="N",
            help="the most API requests this collection makes (at most "
            f"{MAX_REQUESTS_CEILING}; default: no budget, only the page cap); once spent the "
            "result is partial, keeps what was read and says why",
        )
        provider_parser.add_argument(
            "--hosted-max-seconds",
            dest="max_seconds",
            type=_time_budget,
            metavar="N",
            help=f"the most seconds this collection spends (at most {MAX_SECONDS_CEILING}; "
            "default: no limit beyond each request's timeout); once spent the result is "
            "partial, keeps what was read and says why",
        )
    for provider_parser in (github, gitlab, azdo, boards, jira, bitbucket, tfvc, youtrack):
        provider_parser.add_argument(
            "--encrypt-developer-identities",
            action="store_true",
            help="replace hosted reviewer/author names with seed-scoped IDs and write an encrypted identity map",
        )
    delivery = commands.add_parser(
        "delivery", help="classify committed work into quarterly purpose categories"
    )
    delivery_commands = delivery.add_subparsers(dest="delivery_command")
    delivery_commits = delivery_commands.add_parser(
        "commits", help="list local eligible commits by object ID for review"
    )
    delivery_commits.add_argument("path", type=Path, help="exact local Git worktree root")
    delivery_commits.add_argument(
        "--overlay", type=Path, help="use a separate private overlay file"
    )
    delivery_classify = delivery_commands.add_parser(
        "classify", help="append a reviewed work-purpose decision for one commit"
    )
    delivery_classify.add_argument("path", type=Path, help="exact local Git worktree root")
    delivery_classify.add_argument("--commit", required=True, help="full Git commit object ID")
    delivery_classify.add_argument(
        "--category",
        required=True,
        choices=("Innovation", "KTLO", "Maintenance", "Unknown"),
        help="reviewed category; Unknown withdraws a previous classification",
    )
    delivery_classify.add_argument("--reviewer", required=True, help="reviewer name or ID")
    delivery_classify.add_argument("--rationale", required=True, help="short decision rationale")
    delivery_classify.add_argument(
        "--overlay", type=Path, help="use a separate private overlay file"
    )
    delivery_report = delivery_commands.add_parser(
        "report", help="create an offline quarterly stacked-bar report"
    )
    delivery_report.add_argument("path", type=Path, help="exact local Git worktree root")
    delivery_report.add_argument(
        "--repository",
        type=Path,
        action="append",
        default=[],
        help="include another explicitly selected local Git repository (repeatable)",
    )
    delivery_report.add_argument(
        "--output", type=Path, required=True, help="separate output folder"
    )
    delivery_report.add_argument(
        "--overlay",
        type=Path,
        action="append",
        help="private classification overlay, in repository order; repeat for multi-repository reports",
    )
    delivery_report.add_argument(
        "--as-of", type=_iso_datetime, help="fixed timezone-aware report cutoff"
    )
    delivery_report.add_argument(
        "--force", action="store_true", help="replace existing report artifacts"
    )
    delivery_validate = delivery_commands.add_parser(
        "validate", help="validate a normalized tracker evidence pack locally"
    )
    delivery_validate.add_argument(
        "pack", type=Path, help="local delivery-tracker-evidence-v1 JSON pack"
    )
    return parser


def _prompt_seed(prompt: str) -> str:
    if not sys.stdin.isatty():
        raise RuntimeError("seed entry requires an interactive terminal")
    return getpass.getpass(prompt)


def _scan_contact(args: argparse.Namespace) -> RunContact | None:
    """Collect once, before any discovery, without changing unattended defaults."""
    values = (args.contact_name, args.contact_email, args.contact_phone)
    if args.use_saved_contact and any(value is not None for value in values):
        raise ValueError(
            "--use-saved-contact cannot be combined with --contact-name, --contact-email or --contact-phone"
        )
    if sys.stdin.isatty():

        def ask(prompt: str) -> str:
            print(prompt, end="", file=sys.stderr, flush=True)
            return input()

        return collect_run_contact(
            ask,
            lambda message: print(message, file=sys.stderr),
            name=args.contact_name,
            email=args.contact_email,
            phone=args.contact_phone,
            require_saved=args.use_saved_contact,
            target_root=args.path,
        )
    if args.use_saved_contact:
        return require_saved_run_contact(target_root=args.path)
    if all(value is None for value in values):
        return None
    if args.contact_name is None or args.contact_email is None:
        raise ValueError(
            "unattended contact details require both --contact-name and --contact-email; --contact-phone is optional"
        )
    return RunContact(args.contact_name, args.contact_email, args.contact_phone)


def _write_integration_output(output: Path, result: IntegrationResult, seed: str | None) -> bool:
    private_map_path: Path | None = None
    if seed is not None:
        result, identities = protect_integration_identities(result, seed)
        if identities:
            private_map_path = output.with_name(f"{output.stem}.identities.enc.json")
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        if seed is not None and private_map_path is not None:
            private_map_path.write_text(encrypt_identity_map(identities, seed), encoding="utf-8")
        output.write_text(
            json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    except OSError as exc:
        print(
            f"codespyglass: unable to write integration output: {type(exc).__name__}",
            file=sys.stderr,
        )
        return False
    if private_map_path is not None:
        print(f"Encrypted developer identity map written to {private_map_path}")
    return True


def _prompt_reporting_choice(
    question: str, choices: tuple[tuple[str, str], ...], default: str
) -> str:
    print(question, file=sys.stderr)
    for index, (_, label) in enumerate(choices, 1):
        print(f"  {index}. {label}", file=sys.stderr)
    default_number = next(index for index, (key, _) in enumerate(choices, 1) if key == default)
    while True:
        print(f"Choose 1–{len(choices)} [{default_number}]: ", end="", file=sys.stderr, flush=True)
        try:
            answer = input().strip().lower()
        except (EOFError, KeyboardInterrupt) as exc:
            raise ProjectPreferencesError(
                "report selection was cancelled; use --report-layout and --activity-view for unattended scans"
            ) from exc
        if not answer:
            return default
        for index, (key, _) in enumerate(choices, 1):
            if answer in {key, str(index)}:
                return key
        print("Choose one of the listed numbers or option names.", file=sys.stderr)


def _suggest_vendored(args: argparse.Namespace) -> int:
    try:
        if not args.path.is_dir():
            raise NotADirectoryError("choose an existing project folder")
        excludes = tuple(args.exclude)
        suggestions = suggest_for_folder(
            args.path,
            discover_files(args.path, excludes=excludes, include_hidden=args.include_hidden),
            discover_subprojects(args.path, excludes=excludes, include_hidden=args.include_hidden),
            vendored=tuple(args.vendored),
        )
    except (OSError, ValueError) as exc:
        print(f"codespyglass: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(
            json.dumps(
                {"vendored_candidates": suggestions.rows, "notes": suggestions.notes}, indent=2
            )
        )
    else:
        print("\n".join([*suggestions_text(suggestions), *suggestions.notes]))
    return 0


def _resolve_project_reporting(
    root: Path,
    output: Path,
    *,
    excludes: tuple[str, ...],
    vendored: tuple[str, ...] = (),
    use_saved_folders: bool = True,
    include_hidden: bool,
    report_layout: ReportLayout | None,
    activity_view: ActivityView | None,
    save_preferences: bool,
    ai_delivery: AiDelivery | None = None,
) -> tuple[ProjectPreferences, SubprojectDiscovery]:
    """The choices for this scan: flags first, then what was saved for this folder."""
    try:
        saved = load_project_preferences(root)
    except ProjectPreferencesError as exc:
        print(f"codespyglass: ignoring saved reporting preferences: {exc}", file=sys.stderr)
        saved = None
    if saved and use_saved_folders:
        for flag, named, remembered in (
            ("--vendored", vendored, saved.vendored),
            ("--exclude", excludes, saved.excludes),
        ):
            if remembered:
                print(
                    f"Saved {flag} folders for this project "
                    + ("replaced by this command's: " if named else "reused: ")
                    + ", ".join(json.dumps(item, ensure_ascii=True) for item in remembered)
                    + ("" if named else " (--no-saved-folders ignores them)"),
                    file=sys.stderr,
                )
        vendored = vendored or saved.vendored
        excludes = excludes or saved.excludes
    discovery = discover_subprojects(
        root,
        excludes=excludes,
        include_hidden=include_hidden,
        exclude_paths=(output.resolve(),),
    )
    selected_layout = report_layout or (saved.report_layout if saved else None)
    selected_activity = activity_view or (saved.activity_view if saved else None)
    prompted = False
    if discovery.status == "partial":
        print(
            "codespyglass: nested-project discovery is partial; known boundaries and limitations will be reported",
            file=sys.stderr,
        )
    if discovery.projects:
        print(f"Detected {len(discovery.projects)} nested project(s):", file=sys.stderr)
        for project in discovery.projects[:20]:
            print(f"  {json.dumps(project.path, ensure_ascii=True)}", file=sys.stderr)
        if len(discovery.projects) > 20:
            print(f"  … and {len(discovery.projects) - 20} more", file=sys.stderr)
        unattended = not sys.stdin.isatty()
        if selected_layout is None and unattended:
            selected_layout = "overall"
            print(
                "codespyglass: no report layout chosen for an unattended scan; using "
                "--report-layout overall (pass --report-layout overall|subprojects|both to choose)",
                file=sys.stderr,
            )
        if selected_activity is None and selected_layout != "subprojects" and unattended:
            selected_activity = "aggregate"
            print(
                "codespyglass: no activity view chosen for an unattended scan; using "
                "--activity-view aggregate (pass --activity-view separate|aggregate to choose)",
                file=sys.stderr,
            )
        if selected_layout is None:
            selected_layout = cast(
                ReportLayout,
                _prompt_reporting_choice(
                    "How should reports be written?",
                    (
                        ("overall", "One overall report with per-project breakdowns"),
                        ("subprojects", "A separate report for each subproject"),
                        ("both", "Both overall and separate reports"),
                    ),
                    "overall",
                ),
            )
            prompted = True
        if selected_activity is None and selected_layout != "subprojects":
            selected_activity = cast(
                ActivityView,
                _prompt_reporting_choice(
                    "How should repository activity appear in the overall report?",
                    (
                        ("separate", "Separate activity for each repository"),
                        ("aggregate", "Aggregate activity with per-repository drilldowns"),
                    ),
                    "separate",
                ),
            )
            prompted = True
    saved_answer = saved.ai_delivery if saved else "auto"
    preferences = ProjectPreferences(
        selected_layout or "overall",
        selected_activity or "separate",
        tuple(pattern for pattern in vendored if pattern.strip()),
        tuple(pattern for pattern in excludes if pattern.strip()),
        ai_delivery=ai_delivery or saved_answer,
    )
    if ai_delivery is None and saved_answer != "auto":
        print(f"codespyglass: using the saved --ai-delivery {saved_answer}", file=sys.stderr)
    if prompted or save_preferences:
        # Answering a layout question must not change the remembered folders or --ai-delivery answer.
        remembered_preferences = (
            preferences
            if save_preferences
            else replace(
                preferences,
                vendored=saved.vendored if saved else (),
                excludes=saved.excludes if saved else (),
                ai_delivery=saved_answer,
            )
        )
        try:
            save_project_preferences(root, remembered_preferences)
        except ProjectPreferencesError:
            if save_preferences:
                raise
            print(
                "codespyglass: preferences could not be saved; using the selected choices for this scan",
                file=sys.stderr,
            )
        else:
            print("Saved reporting preferences locally for this project.", file=sys.stderr)
    return preferences, discovery


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments[:1] == ["web"]:
        from codespyglass.web_cli import main as web_main

        return web_main(arguments[1:])
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 1
    if args.command == "support":
        from codespyglass.support_cli import run_support

        return run_support(args)
    if args.command == "delivery":
        from codespyglass.delivery_cli import run_delivery_command

        return run_delivery_command(args)
    if args.command == "credentials":
        from codespyglass.credential_prompts import run_credentials_command

        return run_credentials_command(args)
    if args.command != "start":
        # The guided flow loads these after the project folder is chosen.
        scan_root = getattr(args, "path", None)
        for warning in load_saved_credentials(scan_root if isinstance(scan_root, Path) else None):
            print(f"codespyglass: {warning}", file=sys.stderr)
    if args.command == "start" or (args.command is None and sys.stdin.isatty()):
        if not sys.stdin.isatty():
            print(
                "codespyglass: guided setup needs an interactive terminal; use codespyglass scan PATH --output DIR for unattended scans",
                file=sys.stderr,
            )
            return 2
        from codespyglass.setup_wizard import run_setup_wizard

        return run_setup_wizard(getattr(args, "path", None))
    if args.command == "benchmarks":
        from codespyglass.benchmark_preview import (
            BenchmarkPreviewError,
            create_benchmark_preview,
            render_benchmark_preview,
        )

        output = args.output
        html_output = output.with_suffix(".html")
        inputs = {args.results.resolve()}
        if args.library_catalog is not None:
            inputs.add(args.library_catalog.resolve())
        if output.suffix.lower() != ".json" or any(
            path.resolve() in inputs for path in (output, html_output)
        ):
            print(
                "codespyglass: use a separate .json output; input files cannot be overwritten",
                file=sys.stderr,
            )
            return 2
        if not args.force and any(path.exists() for path in (output, html_output)):
            print("codespyglass: benchmark preview already exists; use --force", file=sys.stderr)
            return 2

        def bounded_text(path: Path, limit: int) -> str:
            with path.open("rb") as stream:
                data = stream.read(limit + 1)
            if len(data) > limit:
                raise BenchmarkPreviewError("preview input exceeds its size limit")
            return data.decode("utf-8")

        try:
            preview_data = create_benchmark_preview(
                bounded_text(args.results, 100 * 1024 * 1024),
                include_libraries=args.include_libraries,
                library_catalog=bounded_text(args.library_catalog, 5 * 1024 * 1024)
                if args.library_catalog is not None
                else None,
            )
            preview_json = (
                json.dumps(
                    preview_data, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False
                )
                + "\n"
            )
            preview_html = render_benchmark_preview(preview_data)
        except (OSError, UnicodeError, BenchmarkPreviewError) as exc:
            message = str(exc) if isinstance(exc, BenchmarkPreviewError) else type(exc).__name__
            print(f"codespyglass: unable to create benchmark preview: {message}", file=sys.stderr)
            return 2
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write_artifacts(
                {output: (preview_json, True), html_output: (preview_html, True)}
            )
        except OSError as exc:
            print(
                f"codespyglass: unable to write benchmark preview: {type(exc).__name__}",
                file=sys.stderr,
            )
            return 1
        print(f"Local benchmark preview written to {html_output.resolve()}")
        print("Nothing was uploaded. Review every field before any future publication.")
        return 0
    if args.command == "tools" and args.tools_command in {"prepare", "available"}:
        from codespyglass.optional_tools import prepare_tools, recommend_tools

        try:
            outcomes = (
                prepare_tools(args.tool_ids)
                if args.tools_command == "prepare"
                else recommend_tools(args.path)
            )
        except (ValueError, OSError) as exc:
            print(
                f"codespyglass: optional tool setup failed ({type(exc).__name__})", file=sys.stderr
            )
            return 2
        if args.format == "json":
            print(json.dumps(outcomes, indent=2, sort_keys=True))
        else:
            for item in outcomes:
                print(
                    f"{item.get('id', 'tool')} {item.get('version', '')}: {item.get('status') or item.get('reason', '')}"
                )
        return (
            0
            if args.tools_command == "available"
            or all(item.get("status") == "ready" for item in outcomes)
            else 1
        )
    if args.command in {"languages", "packs"}:
        if args.languages_command == "list":
            packs = [manifest(key) for key in PACK_IDS]
            if args.format == "json":
                print(
                    json.dumps(
                        {"contract_version": "2.0", "packs": packs}, indent=2, sort_keys=True
                    )
                )
            else:
                for pack in packs:
                    print(
                        f"{pack['id']}: {pack['name']} ({', '.join(pack['extensions'])}); "
                        f"{pack['metric_profile']}; {len(pack['metrics'])} metric definitions"
                    )
            return 0
        verification = validate_packs(
            (args.language,) if args.language else PACK_IDS, args.fixtures_root
        )
        if args.format == "json":
            print(json.dumps(verification, indent=2, sort_keys=True))
        else:
            for pack_result in cast(list[dict[str, object]], verification["packs"]):
                print(
                    f"{pack_result['id']}: {'PASS' if pack_result['passed'] else 'FAIL'} "
                    f"({pack_result['cases_checked']} fixtures)"
                )
                for error in cast(list[str], pack_result["errors"]):
                    print(f"  {error}")
        return 0 if verification["passed"] else 1
    if args.command == "tools" and args.tools_command == "preflight":
        try:
            preflight_result = check_container_runtimes(args.timeout_seconds)
        except ValueError as exc:
            print(f"codespyglass: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            print(json.dumps(preflight_result, indent=2, sort_keys=True))
        else:
            print(render_preflight_text(preflight_result))
        return 0
    if args.command == "tools" and args.tools_command == "recommend":
        try:
            plan = create_recommendation_plan(
                args.path,
                excludes=tuple(args.exclude),
                include_hidden=args.include_hidden,
            )
        except RecommendationError as exc:
            print(f"codespyglass: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(plan, indent=2, sort_keys=True))
        return 0
    if args.command == "tools" and args.tools_command == "list":
        try:
            tool_list_result = create_tool_list(args.catalog)
        except ToolCatalogError as exc:
            print(f"codespyglass: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            print(json.dumps(tool_list_result, indent=2, sort_keys=True))
        else:
            print(render_tool_list_text(tool_list_result))
        return 0
    integration_seed = None
    if args.command == "integrate" and args.encrypt_developer_identities:
        try:
            integration_seed = _prompt_seed("Encryption seed: ")
            confirmation = _prompt_seed("Confirm encryption seed: ")
        except RuntimeError as exc:
            print(f"codespyglass: {exc}", file=sys.stderr)
            return 2
        if not integration_seed.strip():
            print("codespyglass: encryption seed must not be empty", file=sys.stderr)
            return 2
        if integration_seed != confirmation:
            print("codespyglass: seeds did not match", file=sys.stderr)
            return 2
    if args.command == "scan":
        if args.since and args.until and args.since > args.until:
            print("codespyglass: --since must be on or before --until", file=sys.stderr)
            return 2
        dialect_overrides: list[tuple[str, str]] = []
        for specification in args.sql_dialect_for:
            pattern, separator, dialect = specification.rpartition("=")
            if (
                not separator
                or not pattern
                or dialect not in manifest("sql")["dialects"]
                or Path(pattern).is_absolute()
                or pattern.replace("\\", "/").startswith("/")
                or ":" in pattern
                or ".." in Path(pattern.replace("\\", "/")).parts
            ):
                print(
                    "codespyglass: --sql-dialect-for requires a relative GLOB=known-dialect",
                    file=sys.stderr,
                )
                return 2
            dialect_overrides.append((pattern.replace("\\", "/"), dialect))
        if args.no_developer_tracking and (args.developer_pseudonyms or args.developer_decoder):
            print(
                "codespyglass: developer exports/pseudonyms cannot be combined with --no-developer-tracking",
                file=sys.stderr,
            )
            return 2
        if args.llm_excerpts and not args.llm:
            print("codespyglass: --llm-excerpts requires --llm", file=sys.stderr)
            return 2
        try:
            validate_tool_limits(
                args.tool_max_files, args.tool_max_bytes, max_file_bytes=args.tool_max_file_bytes
            )
        except ValueError as exc:
            message = str(exc)
            if message.startswith("tool max file bytes "):
                message = "--tool-max-file-bytes " + message.removeprefix("tool max file bytes ")
            print(f"codespyglass: {message}", file=sys.stderr)
            return 2
        credentials_problem = llm_credentials_problem(args.llm)
        if credentials_problem:
            try:
                saved_in = f" or save it in {env_file_path()} (codespyglass credentials set ANTHROPIC_API_KEY)"
            except EnvFileError:
                saved_in = ""
            print(f"codespyglass: {credentials_problem}{saved_in}", file=sys.stderr)
            return 2
        hosted_requested = {name for group in args.hosted or () for name in group}
        if "azure-devops" in hosted_requested and azure_devops_token() is None:
            try:
                saved_file = f" or {env_file_path()}"
            except EnvFileError:
                saved_file = ""
            print(
                f"codespyglass: ADO_TOKEN was not found in the environment{saved_file}; "
                "the Azure CLI sign-in will be tried instead",
                file=sys.stderr,
            )
        if (
            args.resolve_github_handles or args.developer_handle_mapping
        ) and not args.developer_decoder:
            print(
                "codespyglass: GitHub handle resolution requires --developer-decoder",
                file=sys.stderr,
            )
            return 2
        developer_tracking = bool(args.developer_pseudonyms or args.developer_decoder) or (
            not args.minimal and not args.no_developer_tracking
        )
        if args.developer_mapping and not developer_tracking:
            print(
                "codespyglass: --developer-mapping requires developer tracking",
                file=sys.stderr,
            )
            return 2
        if not args.path.exists():
            print(f"codespyglass: path does not exist: {args.path}", file=sys.stderr)
            return 2
        if not args.path.is_dir():
            print(f"codespyglass: path is not a directory: {args.path}", file=sys.stderr)
            return 2
        try:
            thresholds = load_thresholds(args.thresholds) if args.thresholds else None
        except ThresholdsError as exc:
            print(f"codespyglass: --thresholds: {exc}; no analysis was started", file=sys.stderr)
            return 2
        output = args.output or (args.path / "codespyglass-output")
        try:
            folder_choices = folder_choices_from_args(args, args.path)
            if args.list_folders:
                return list_folders(args, args.path, output, folder_choices)
        except (FolderSelectionError, OSError) as exc:
            print(f"codespyglass: {exc}", file=sys.stderr)
            return 2
        vulnerability_mode: Literal["disabled", "offline", "online"] = (
            "disabled" if args.minimal else args.vulnerability_scan
        )
        if args.advisory_exceptions is not None and vulnerability_mode == "disabled":
            print(
                "codespyglass: --advisory-exceptions needs the advisory lookup; remove --minimal "
                "or --vulnerability-scan disabled",
                file=sys.stderr,
            )
            return 2
        if args.advisory_exceptions and args.section and "dependencies" not in args.section:
            print(
                "codespyglass: --advisory-exceptions needs --section dependencies",
                file=sys.stderr,
            )
            return 2
        include_package_licenses = not args.minimal and args.license_scan
        if include_package_licenses and vulnerability_mode != "online":
            print(
                "codespyglass: --license-scan requires --vulnerability-scan online because OSV-Scanner retrieves license metadata from deps.dev",
                file=sys.stderr,
            )
            return 2
        try:
            contact = _scan_contact(args)
        except (EOFError, KeyboardInterrupt, ContactPromptCancelled):
            print(
                "codespyglass: contact entry was cancelled; no analysis was started",
                file=sys.stderr,
            )
            return 2
        except ValueError as exc:
            print(f"codespyglass: {exc}", file=sys.stderr)
            return 2
        try:
            reporting, subproject_discovery = _resolve_project_reporting(
                args.path,
                output,
                excludes=tuple(args.exclude),
                vendored=tuple(args.vendored),
                use_saved_folders=not args.no_saved_folders,
                include_hidden=args.include_hidden,
                report_layout=args.report_layout,
                activity_view=args.activity_view,
                save_preferences=args.save_project_preferences,
                ai_delivery=args.ai_delivery,
            )
            if args.save_project_preferences:
                remember_folder_choices(args, args.path, output, folder_choices)
        except (ProjectPreferencesError, FolderSelectionError, OSError) as exc:
            print(f"codespyglass: {exc}", file=sys.stderr)
            return 2
        identity_seed = None
        identity_mapping = None
        if args.developer_mapping:
            try:
                identity_mapping = load_identity_mapping(args.developer_mapping)
            except ValueError as exc:
                print(f"codespyglass: {exc}", file=sys.stderr)
                return 2
        if developer_tracking and (
            args.encrypt_developer_identities
            or (not args.developer_pseudonyms and not args.developer_decoder)
        ):
            try:
                identity_seed = _prompt_seed("Encryption seed: ")
                confirmation = _prompt_seed("Confirm encryption seed: ")
            except RuntimeError as exc:
                print(f"codespyglass: {exc}", file=sys.stderr)
                return 2
            if not identity_seed.strip():
                print("codespyglass: encryption seed must not be empty", file=sys.stderr)
                return 2
            if identity_seed != confirmation:
                print("codespyglass: seeds did not match", file=sys.stderr)
                return 2
        if vulnerability_mode == "online":
            print(
                "Online vulnerability scanning sends package names, versions, and ecosystems, "
                "and the public IDs of advisories that carry no severity, to OSV.dev. "
                + (
                    "License lookup sends package metadata to deps.dev. "
                    if include_package_licenses
                    else ""
                )
                + "No source files are intentionally sent.",
                file=sys.stderr,
            )
        if include_package_licenses:
            print(
                "Package license metadata is retrieved through deps.dev; review identifiers with appropriate legal counsel.",
                file=sys.stderr,
            )
        try:
            write_scan(
                args.path,
                output,
                reporting.excludes,
                args.include_hidden,
                args.force,
                identity_seed,
                None if vulnerability_mode == "disabled" else vulnerability_mode,
                args.osv_scanner,
                include_package_licenses,
                args.since,
                args.until,
                identity_mapping,
                args.developer_mapping,
                (
                    "minimal"
                    if args.minimal and not developer_tracking
                    else "custom"
                    if (
                        args.no_developer_tracking
                        or args.developer_pseudonyms
                        or args.developer_decoder
                        or args.minimal
                        or not include_package_licenses
                        or vulnerability_mode != "online"
                    )
                    else "full"
                ),
                sql_dialect=args.sql_dialect,
                sql_dialect_overrides=tuple(dialect_overrides),
                c_header_language=args.c_header_language,
                graph_max_nodes=args.graph_max_nodes,
                graph_max_bytes=args.graph_max_bytes,
                graph_max_call_sites=args.graph_max_call_sites,
                report_layout=reporting.report_layout,
                activity_view=reporting.activity_view,
                subproject_discovery=subproject_discovery,
                assess_vendored=tuple(args.assess_vendored),
                developer_pseudonyms=bool(args.developer_pseudonyms or args.developer_decoder),
                developer_decoder_path=args.developer_decoder,
                developer_handle_mapping_path=args.developer_handle_mapping,
                resolve_github_handles=args.resolve_github_handles,
                external_tools=tuple(dict.fromkeys(args.extra_tool)),
                tool_max_files=args.tool_max_files,
                tool_max_bytes=args.tool_max_bytes,
                tool_max_file_bytes=args.tool_max_file_bytes,
                run_contact=contact,
                report_sections=tuple(args.section) if args.section else None,
                secret_history_commits=args.secret_history_commits,
                advisory_exceptions=args.advisory_exceptions,
                rework_window_days=args.rework_window_days,
                insight_options=InsightOptions(
                    delivery=not (args.minimal or args.no_insights),
                    hosted=tuple(
                        dict.fromkeys(name for group in args.hosted or () for name in group)
                    ),
                    hosted_review_threads=args.hosted_review_threads,
                    hosted_signals=args.hosted_signals,
                    hosted_max_requests=args.hosted_max_requests,
                    hosted_max_runs=args.hosted_max_runs,
                    hosted_max_seconds=args.hosted_max_seconds,
                    llm_provider=args.llm,
                    llm_model=args.llm_model,
                    llm_excerpts=args.llm_excerpts,
                    thresholds=thresholds,
                    work_mix_exclude=tuple(args.work_mix_exclude),
                    ai_delivery=reporting.ai_delivery,
                    ai_delivery_saved=args.ai_delivery is None and reporting.ai_delivery != "auto",
                ),
                vendored=reporting.vendored,
                folder_notes={
                    pattern: "Reused from the choices saved for this project."
                    for pattern in (
                        *(() if args.vendored else reporting.vendored),
                        *(() if args.exclude else reporting.excludes),
                    )
                },
                lookup_timeout=args.lookup_timeout,
                folder_choices=folder_choices,
                ai_attribution=not args.minimal,
            )
        except FileExistsError as exc:
            print(f"codespyglass: {exc}", file=sys.stderr)
            return 2
        except ValueError as exc:
            print(f"codespyglass: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"codespyglass: unable to write scan output: {exc}", file=sys.stderr)
            return 1
        print(f"CodeSpyglass report written to {output.resolve()}")
        if args.developer_decoder:
            print(f"Private developer decoder written to {args.developer_decoder.resolve()}")
        return 0
    if args.command == "suggest-vendored":
        return _suggest_vendored(args)
    if args.command == "decrypt-identities":
        try:
            seed = _prompt_seed("Decryption seed: ")
        except RuntimeError as exc:
            print(f"codespyglass: {exc}", file=sys.stderr)
            return 2
        try:
            encrypted = args.file.read_text(encoding="utf-8")
            identities = decrypt_identity_map(encrypted, seed)
        except (OSError, ValueError) as exc:
            print(f"codespyglass: {exc}", file=sys.stderr)
            return 2
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(
            [
                "developer_id",
                "name",
                "email",
                "commits",
                "files_changed",
                "additions",
                "deletions",
                "activity_by_year",
                "aliases",
            ]
        )
        for identifier, identity in sorted(identities.items()):
            writer.writerow(
                [
                    identifier,
                    identity.get("name", ""),
                    identity.get("email", ""),
                    identity.get("commits", ""),
                    identity.get("files_changed", ""),
                    identity.get("additions", ""),
                    identity.get("deletions", ""),
                    identity.get("activity_by_year", ""),
                    identity.get("aliases", ""),
                ]
            )
        sys.stdout.write(buffer.getvalue())
        return 0
    if args.command == "agent-guide":
        guide_text = (
            resources.files("codespyglass")
            .joinpath("data/AGENT_GUIDE.md")
            .read_text(encoding="utf-8")
        )
        if args.output is None:
            sys.stdout.write(guide_text)
            return 0
        if args.output.exists() and not args.force:
            print("codespyglass: guide output already exists; use --force", file=sys.stderr)
            return 2
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(guide_text, encoding="utf-8", newline="\n")
        except OSError as exc:
            print(f"codespyglass: unable to write guide: {type(exc).__name__}", file=sys.stderr)
            return 1
        print(f"Agent guide written to {args.output}")
        return 0
    if args.command == "agent-bundle":
        if args.results.resolve() == args.output.resolve():
            print(
                "codespyglass: input results and output bundle must be different files",
                file=sys.stderr,
            )
            return 2
        if args.output.exists() and not args.force:
            print("codespyglass: agent bundle output already exists; use --force", file=sys.stderr)
            return 2
        try:
            source = args.results.read_text(encoding="utf-8")
            bundle_text = create_agent_bundle(
                source,
                finding_ids=args.finding_id,
                sections=args.section or BUNDLE_SECTIONS,
                include_developer_ids=args.include_developer_ids,
                max_bytes=args.max_bytes,
                max_examples=args.max_examples,
            )
        except (OSError, AgentBundleError) as exc:
            print(f"codespyglass: unable to create agent bundle: {exc}", file=sys.stderr)
            return 2
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(bundle_text, encoding="utf-8")
        except OSError as exc:
            print(
                f"codespyglass: unable to write agent bundle: {type(exc).__name__}", file=sys.stderr
            )
            return 1
        budget = json.loads(bundle_text).get("budget", {})
        if not budget.get("within_budget", True):
            print(
                f"codespyglass: warning: the agent bundle is larger than --max-bytes "
                f"{args.max_bytes}; narrow it with --section or --finding-id",
                file=sys.stderr,
            )
        print(f"Redacted agent bundle written to {args.output}")
        return 0
    if args.command == "agent-commentary":
        input_paths = {args.bundle.resolve(), args.response.resolve()}
        if args.output.resolve() in input_paths:
            print(
                "codespyglass: commentary output must not overwrite an input file", file=sys.stderr
            )
            return 2
        if args.output.exists() and not args.force:
            print("codespyglass: commentary output already exists; use --force", file=sys.stderr)
            return 2
        try:
            bundle_source = args.bundle.read_text(encoding="utf-8")
            response = args.response.read_text(encoding="utf-8")
            artifact = create_agent_commentary(
                bundle_source,
                response,
                assistant=args.assistant,
                model=args.model,
                prompt_version=args.prompt_version,
                created_at=args.created_at,
                review_status=args.review_status,
                reviewer=args.reviewer,
                reviewed_at=args.reviewed_at,
            )
        except (OSError, AgentCommentaryError) as exc:
            print(f"codespyglass: unable to create agent commentary: {exc}", file=sys.stderr)
            return 2
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(artifact, encoding="utf-8")
        except OSError as exc:
            print(
                f"codespyglass: unable to write agent commentary: {type(exc).__name__}",
                file=sys.stderr,
            )
            return 1
        print(f"Attributed agent commentary written to {args.output}")
        return 0
    if args.command == "integrate" and args.provider == "github":
        if args.since and args.until and args.since > args.until:
            print("codespyglass: --since must be on or before --until", file=sys.stderr)
            return 2
        since = (
            datetime.combine(date.fromisoformat(args.since), time.min, UTC) if args.since else None
        )
        until = (
            datetime.combine(date.fromisoformat(args.until), time.max, UTC) if args.until else None
        )
        result = collect_github(
            args.repository,
            since=since,
            until=until,
            budget=_integration_budget(args, "GitHub"),
        )
        if not _write_integration_output(args.output, result, integration_seed):
            return 1
        print(f"GitHub integration {result.status}; evidence written to {args.output}")
        return 0 if result.status in {"completed", "skipped"} else 1
    if args.command == "integrate" and args.provider == "gitlab":
        if args.since and args.until and args.since > args.until:
            print("codespyglass: --since must be on or before --until", file=sys.stderr)
            return 2
        since = (
            datetime.combine(date.fromisoformat(args.since), time.min, UTC) if args.since else None
        )
        until = (
            datetime.combine(date.fromisoformat(args.until), time.max, UTC) if args.until else None
        )
        try:
            result = collect_gitlab(
                args.project,
                since=since,
                until=until,
                host=args.host,
                budget=_integration_budget(args, "GitLab"),
            )
        except ValueError as exc:
            print(f"codespyglass: {exc}", file=sys.stderr)
            return 2
        if not _write_integration_output(args.output, result, integration_seed):
            return 1
        print(f"GitLab integration {result.status}; evidence written to {args.output}")
        return 0 if result.status in {"completed", "skipped"} else 1
    if args.command == "integrate" and args.provider == "azure-devops-git":
        if args.since and args.until and args.since > args.until:
            print("codespyglass: --since must be on or before --until", file=sys.stderr)
            return 2
        since = (
            datetime.combine(date.fromisoformat(args.since), time.min, UTC) if args.since else None
        )
        until = (
            datetime.combine(date.fromisoformat(args.until), time.max, UTC) if args.until else None
        )
        result = collect_azure_devops_git(
            args.organization,
            args.project,
            args.repository,
            since=since,
            until=until,
            budget=_integration_budget(args, "Azure DevOps Git"),
        )
        if not _write_integration_output(args.output, result, integration_seed):
            return 1
        print(f"Azure DevOps Git integration {result.status}; evidence written to {args.output}")
        return 0 if result.status in {"completed", "skipped"} else 1
    if args.command == "integrate" and args.provider == "azure-boards":
        if args.since and args.until and args.since > args.until:
            print("codespyglass: --since must be on or before --until", file=sys.stderr)
            return 2
        since = (
            datetime.combine(date.fromisoformat(args.since), time.min, UTC) if args.since else None
        )
        until = (
            datetime.combine(date.fromisoformat(args.until), time.max, UTC) if args.until else None
        )
        result = collect_azure_boards(
            args.organization,
            args.project,
            since=since,
            until=until,
            budget=_integration_budget(args, "Azure Boards"),
        )
        if not _write_integration_output(args.output, result, integration_seed):
            return 1
        print(f"Azure Boards integration {result.status}; evidence written to {args.output}")
        return 0 if result.status in {"completed", "skipped"} else 1
    if args.command == "integrate" and args.provider == "jira":
        if args.since and args.until and args.since > args.until:
            print("codespyglass: --since must be on or before --until", file=sys.stderr)
            return 2
        since = (
            datetime.combine(date.fromisoformat(args.since), time.min, UTC) if args.since else None
        )
        until = (
            datetime.combine(date.fromisoformat(args.until), time.max, UTC) if args.until else None
        )
        result = collect_jira_cloud(
            args.site,
            args.project,
            since=since,
            until=until,
            budget=_integration_budget(args, "Jira Cloud"),
        )
        if not _write_integration_output(args.output, result, integration_seed):
            return 1
        print(f"Jira Cloud integration {result.status}; evidence written to {args.output}")
        return 0 if result.status in {"completed", "skipped"} else 1
    if args.command == "integrate" and args.provider == "bitbucket-cloud":
        if args.since and args.until and args.since > args.until:
            print("codespyglass: --since must be on or before --until", file=sys.stderr)
            return 2
        since = (
            datetime.combine(date.fromisoformat(args.since), time.min, UTC) if args.since else None
        )
        until = (
            datetime.combine(date.fromisoformat(args.until), time.max, UTC) if args.until else None
        )
        result = collect_bitbucket_cloud(
            args.workspace,
            args.repository,
            since=since,
            until=until,
            budget=_integration_budget(args, "Bitbucket Cloud"),
        )
        if not _write_integration_output(args.output, result, integration_seed):
            return 1
        print(f"Bitbucket Cloud integration {result.status}; evidence written to {args.output}")
        return 0 if result.status in {"completed", "skipped"} else 1
    if args.command == "integrate" and args.provider == "youtrack":
        if args.since and args.until and args.since > args.until:
            print("codespyglass: --since must be on or before --until", file=sys.stderr)
            return 2
        since = (
            datetime.combine(date.fromisoformat(args.since), time.min, UTC) if args.since else None
        )
        until = (
            datetime.combine(date.fromisoformat(args.until), time.max, UTC) if args.until else None
        )
        result = collect_youtrack(
            args.site,
            args.project,
            since=since,
            until=until,
            budget=_integration_budget(args, "YouTrack"),
        )
        if not _write_integration_output(args.output, result, integration_seed):
            return 1
        print(f"YouTrack integration {result.status}; evidence written to {args.output}")
        return 0 if result.status in {"completed", "skipped"} else 1
    if args.command == "integrate" and args.provider == "zendesk":
        if args.since and args.until and args.since > args.until:
            print("codespyglass: --since must be on or before --until", file=sys.stderr)
            return 2
        since = (
            datetime.combine(date.fromisoformat(args.since), time.min, UTC) if args.since else None
        )
        until = (
            datetime.combine(date.fromisoformat(args.until), time.max, UTC) if args.until else None
        )
        if zendesk_host(args.subdomain) is not None:
            print(
                f"codespyglass: Zendesk: {zendesk_data_transfer(args.subdomain)}", file=sys.stderr
            )
        result = collect_zendesk(
            args.subdomain,
            since=since,
            until=until,
            email=args.email,
            budget=_integration_budget(args, "Zendesk"),
            route=args.route,
        )
        if not _write_integration_output(args.output, result, integration_seed):
            return 1
        print(f"Zendesk integration {result.status}; evidence written to {args.output}")
        return 0 if result.status in {"completed", "skipped"} else 1
    if args.command == "integrate" and args.provider == "azure-devops-tfvc":
        if args.since and args.until and args.since > args.until:
            print("codespyglass: --since must be on or before --until", file=sys.stderr)
            return 2
        since = (
            datetime.combine(date.fromisoformat(args.since), time.min, UTC) if args.since else None
        )
        until = (
            datetime.combine(date.fromisoformat(args.until), time.max, UTC) if args.until else None
        )
        organization = "" if args.organization == "-" else args.organization
        result = collect_azure_devops_tfvc(
            organization,
            args.project,
            since=since,
            until=until,
            host=args.host,
            budget=_integration_budget(args, "Azure DevOps TFVC"),
        )
        if not _write_integration_output(args.output, result, integration_seed):
            return 1
        print(f"Azure DevOps TFVC integration {result.status}; evidence written to {args.output}")
        return 0 if result.status in {"completed", "skipped"} else 1
    parser.print_help()
    return 0


def entrypoint() -> None:
    from codespyglass import legacy_names

    legacy_names.startup()
    raise SystemExit(main())
