"""A short interactive path from a local working folder to an opened report."""

from __future__ import annotations

import getpass
import json
import os
import shlex
import shutil
import webbrowser
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

from codespyglass import TAGLINE
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.assessment_models import ProjectAssessmentProfile, WebsiteTarget
from codespyglass.assessment_store import (
    AssessmentStoreError,
    load_assessment_profile,
    save_assessment_profile,
)
from codespyglass.contact_prompt import ContactPromptCancelled, collect_run_contact
from codespyglass.credential_checks import (
    CredentialCheck,
    check_anthropic_api_key,
    check_azure_devops_token,
)
from codespyglass.discovery import DiscoveredFile, detect_language, discover_files
from codespyglass.env_file import credential, load_saved_credentials
from codespyglass.file_classification import classify_file
from codespyglass.insights.enrich import InsightOptions
from codespyglass.languages.registry import manifest
from codespyglass.path_globs import matches_glob_subtree
from codespyglass.project_preferences import (
    ProjectPreferences,
    ProjectPreferencesError,
    ReportLayout,
    load_project_preferences,
    save_project_preferences,
)
from codespyglass.scan import write_scan
from codespyglass.sections import (
    REPOSITORY_SECTIONS,
    SectionSelectionCancelled,
    choose_sections,
    needs_repository,
    needs_repository_scan,
    normalize_sections,
)
from codespyglass.setup_preferences import (
    SetupPreferences,
    SetupPreferencesError,
    create_report_directory,
    create_standalone_report_directory,
    load_setup_preferences,
    save_setup_preferences,
    setup_preferences_path,
)
from codespyglass.subprojects import SubprojectDiscovery, discover_subprojects
from codespyglass.vendored_candidates import (
    signal_summary,
    suggest_for_folder,
    suggested_pattern,
)

Input = Callable[[str], str]
Output = Callable[[str], None]


class _Cancelled(Exception):
    pass


def _answer(ask: Input, prompt: str) -> str:
    answer = ask(prompt).strip()
    if answer.casefold() in {"q", "quit", "cancel"}:
        raise _Cancelled
    return answer


def _folder_text(value: str) -> str:
    """Accept pasted quotes/terminal drag-and-drop escaping without a shell."""
    value = value.strip()
    if Path(value).expanduser().exists():
        return value
    quoted = len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}
    if quoted and (os.name == "nt" or Path(value[1:-1]).expanduser().exists()):
        return value[1:-1]
    if os.name != "nt" and ("\\" in value or quoted):
        try:
            words = shlex.split(value)
        except ValueError:
            return value
        if len(words) == 1:
            return words[0]
    return value[1:-1] if quoted else value


def _browse_folder() -> str | None:
    # Tk is optional, including on Python installations without GUI libraries.
    import tkinter
    from tkinter import filedialog

    window = None
    try:
        window = tkinter.Tk()
        window.withdraw()
        selected = filedialog.askdirectory(title="Choose the project folder", mustexist=True)
        return str(selected) if selected else None
    except tkinter.TclError as exc:
        raise RuntimeError("folder chooser is unavailable") from exc
    finally:
        if window is not None:
            try:
                window.destroy()
            except tkinter.TclError:
                pass


def _choose_website_targets(
    saved_profile: ProjectAssessmentProfile | None, ask: Input, tell: Output
) -> tuple[WebsiteTarget, ...]:
    saved_sites = saved_profile.websites if saved_profile is not None else ()
    if saved_sites:
        tell("Saved public website targets for this project:")
        for site in saved_sites:
            tell(f"  {site.id}: {site.url}")
        if _yes_no(ask, tell, "Use these website targets?", True):
            return tuple(
                WebsiteTarget(
                    site.id, site.url, site.devices, ("lighthouse", "axe"), site.application_paths
                )
                for site in saved_sites
            )
    while True:
        url = _answer(ask, "Public website URL (https://...), or q to cancel: ")
        try:
            return (WebsiteTarget("website-01", url),)
        except ValueError:
            tell("That URL is not an eligible public website. Check it and try again.")


def _with_pagespeed(
    sites: tuple[WebsiteTarget, ...], ask: Input, tell: Output
) -> tuple[WebsiteTarget, ...]:
    if not _yes_no(
        ask,
        tell,
        "Also send each selected public URL to Google PageSpeed Insights? This shares those URLs with Google.",
        False,
    ):
        return sites
    return tuple(
        WebsiteTarget(
            site.id,
            site.url,
            site.devices,
            (*site.tools, "pagespeed"),
            site.application_paths,
        )
        for site in sites
    )


def _choose_folder(
    initial: Path | None,
    saved: SetupPreferences,
    ask: Input,
    tell: Output,
    browse: Callable[[], str | None],
) -> Path:
    candidate = str(initial) if initial is not None else None
    while True:
        if candidate is None:
            default = f" [{saved.last_folder}]" if saved.last_folder else ""
            candidate = _answer(ask, f"Project folder{default} (b = Browse, q = cancel): ")
            if candidate.casefold() == "b":
                try:
                    candidate = browse()
                except Exception:  # noqa: BLE001 - optional GUI failures always use the path fallback
                    # Browse is an optional desktop integration. Any GUI failure
                    # should leave the ordinary path prompt usable.
                    tell("Browse is unavailable here. Paste the folder path instead.")
                    candidate = None
                if not candidate:
                    candidate = None
                    continue
            elif not candidate:
                candidate = saved.last_folder
        if not candidate:
            tell("Choose a folder to continue.")
            continue
        try:
            folder = Path(_folder_text(candidate)).expanduser().resolve(strict=True)
            if not folder.is_dir():
                raise NotADirectoryError
            setup_preferences_path(folder)
            return folder
        except SetupPreferencesError:
            # A bad storage override cannot be fixed by repeatedly asking for
            # the same valid project path. Fail once before any installation.
            raise
        except (OSError, RuntimeError, ValueError):
            tell("That folder could not be opened. Check the path and try again.")
            candidate = None


def _yes_no(ask: Input, tell: Output, prompt: str, default: bool) -> bool:
    while True:
        answer = _answer(ask, prompt + (" [Y/n]: " if default else " [y/N]: ")).casefold()
        if not answer:
            return default
        if answer in {"y", "yes"}:
            return True
        if answer in {"n", "no"}:
            return False
        tell("Enter yes or no.")


def _reporting(
    root: Path, discovery: SubprojectDiscovery, ask: Input, tell: Output
) -> ProjectPreferences:
    saved = None
    try:
        saved = load_project_preferences(root)
    except ProjectPreferencesError:
        tell("Saved report choices could not be read; using the usual defaults.")
    if not discovery.projects:
        return saved or ProjectPreferences("overall", "aggregate")
    layout = saved.report_layout if saved else "overall"
    while True:
        answer = (
            _answer(ask, f"Reports: overall, separate, or both [{layout}]: ").casefold() or layout
        )
        answer = "subprojects" if answer == "separate" else answer
        if answer in {"overall", "subprojects", "both"}:
            break
        tell("Enter overall, separate, or both.")
    activity = saved.activity_view if saved else "aggregate"
    if answer != "subprojects":
        activity = (
            "aggregate"
            if _yes_no(
                ask,
                tell,
                "Combine repository activity with a breakdown for each repository?",
                activity == "aggregate",
            )
            else "separate"
        )
    return ProjectPreferences(cast(ReportLayout, answer), activity)


def _folder_patterns(
    answer: str, rows: Sequence[dict[str, Any]], files: Sequence[DiscoveredFile]
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Vendored and excluded patterns from one answer; raise ValueError naming a bad entry."""
    chosen: dict[bool, list[str]] = {False: [], True: []}
    for part in (text.strip() for text in answer.split(",")):
        if not part:
            continue
        excluded = part.startswith("-")
        name = part.removeprefix("-").strip()
        if name.isdecimal() and 1 <= int(name) <= len(rows):
            pattern = str(rows[int(name) - 1]["pattern"])
        else:
            folder = name.replace("\\", "/").removeprefix("./").strip("/")
            if folder and any(item.relative_path.startswith(folder + "/") for item in files):
                pattern = suggested_pattern(folder)
            elif folder and any(
                matches_glob_subtree(item.relative_path, (folder,)) for item in files
            ):
                pattern = folder
            else:
                raise ValueError(name or part)
        chosen[excluded].append(pattern)
    if both := set(chosen[False]) & set(chosen[True]):
        raise ValueError(min(both))
    return tuple(dict.fromkeys(chosen[False])), tuple(dict.fromkeys(chosen[True]))


def _choose_upstream_folders(
    root: Path,
    files: Sequence[DiscoveredFile],
    discovery: SubprojectDiscovery,
    ask: Input,
    tell: Output,
) -> tuple[tuple[str, ...], tuple[str, ...], dict[str, str]]:
    """Show likely upstream copies and ask once; nothing is applied without an answer."""
    try:
        saved = load_project_preferences(root)
    except ProjectPreferencesError:
        saved = None  # _reporting says so
    vendored, excludes = (saved.vendored, saved.excludes) if saved else ((), ())
    suggestions = suggest_for_folder(root, files, discovery)
    rows = suggestions.rows[:_SHOWN_FOLDERS]
    for note in suggestions.notes:
        tell(note)
    if not rows and not vendored and not excludes:
        return (), (), {}
    if rows:
        tell("These folders look like copies of upstream projects (local evidence only):")
        for index, row in enumerate(rows, 1):
            share = row["share_of_lines"]
            tell(
                f"  {index}. {json.dumps(row['path'], ensure_ascii=False)}: {row['loc']:,} lines"
                + (f" ({share:.1%})" if share is not None else "")
                + f", {row['confidence']} confidence: {signal_summary(row)}"
            )
        if len(suggestions.rows) > len(rows):
            tell(
                f"  … and {len(suggestions.rows) - len(rows)} smaller; "
                "codespyglass suggest-vendored PATH lists them."
            )
    tell(
        "Vendored folders stay out of the team's results but are still checked for advisories. "
        "Put - before a folder to leave it out entirely."
    )
    shown = ", ".join([*vendored, *(f"-{pattern}" for pattern in excludes)])
    while True:
        answer = _answer(
            ask,
            "Vendored folders, as numbers or paths separated by commas, or none "
            f"[{shown or 'none'}]: ",
        )
        if not answer:
            note = "Chosen in guided setup (saved choice kept)."
            break
        note = "Chosen in guided setup."
        if answer.casefold() in {"none", "no", "n", "skip"}:
            vendored, excludes = (), ()
            break
        try:
            vendored, excludes = _folder_patterns(answer, rows, files)
            break
        except ValueError as exc:
            tell(f"No scanned folder matches {exc}, or it was given twice. Try again.")
    notes = {}
    for pattern in (*vendored, *excludes):
        found = [
            signal_summary(row) for row in rows if matches_glob_subtree(row["path"], (pattern,))
        ]
        # Excluded folders are not read by the scan, so their evidence is kept here.
        evidence = f" Evidence found: {'; '.join(found[:3])}." if found else ""
        notes[pattern] = note + (evidence if pattern in excludes else "")
    return vendored, excludes, notes


def _choose_tools(
    recommendations: Sequence[dict[str, Any]],
    saved: SetupPreferences,
    ask: Input,
    tell: Output,
) -> tuple[str, ...]:
    tools = {str(item["id"]): item for item in recommendations if item.get("id") != "osv"}
    if not tools:
        tell("No additional reviewed tools match this folder. Built-in analysis is ready.")
        return ()
    tell("Optional extra checks (project packages are not installed):")
    for tool_id, item in tools.items():
        version = f" {item['version']}" if item.get("version") else ""
        tell(
            f"  {tool_id}: {item.get('label', tool_id)}{version} — {item.get('reason', 'Matches these files.')}"
        )
    for field, label, fallback in (
        ("install_hint", "Setup", "Download once; reuse on later scans."),
        ("network", "Network", ""),
    ):
        notes: dict[str, list[str]] = {}
        for tool_id, item in tools.items():
            note = str(item.get(field, fallback)).strip()
            if note:
                notes.setdefault(note, []).append(tool_id)
        for note, tool_ids in notes.items():
            scope = f" ({', '.join(tool_ids)})" if len(notes) > 1 else ""
            tell(f"  {label}{scope}: {note}")
    default = tuple(
        tool_id
        for tool_id in tools
        if saved.selected_tools is None or tool_id in saved.selected_tools
    )
    shown = ", ".join(default) or "skip"
    while True:
        answer = _answer(
            ask, f"Install/run recommended tools? yes, comma-separated IDs, or skip [{shown}]: "
        ).casefold()
        if not answer:
            return default
        if answer in {"y", "yes", "all", "recommended"}:
            return tuple(tools)
        if answer in {"n", "no", "none", "skip"}:
            return ()
        selected = tuple(dict.fromkeys(part.strip() for part in answer.split(",") if part.strip()))
        if selected and all(tool in tools for tool in selected):
            return selected
        tell("Choose IDs from the list, or enter skip.")


def _sql_choice(files: Sequence[DiscoveredFile], ask: Input, tell: Output) -> str | None:
    if not any(Path(item.relative_path).suffix.casefold() == ".sql" for item in files):
        return None
    dialects = tuple(str(value) for value in manifest("sql")["dialects"])
    tell("SQL files found. Choose a dialect only if you know it: " + ", ".join(dialects) + ".")
    while True:
        selected = _answer(ask, "SQL dialect [skip]: ").casefold()
        if selected in {"", "skip", "none"}:
            tell(
                "SQL dialect left unselected; CodeSpyglass infers one only when drivers, server "
                "images or dialect-only syntax clearly point to a single dialect, and otherwise "
                "reports the gap."
            )
            return None
        if selected in dialects:
            return selected
        tell("Enter a dialect from the list, or skip.")


def _file_types(files: Sequence[DiscoveredFile]) -> Counter[str]:
    """Reuse the filename classifier without reading source before setup finishes."""
    result: Counter[str] = Counter()
    for item in files:
        metadata = FileInventory(
            item.relative_path, detect_language(item.relative_path), 0, 0, 0, 0
        )
        result[classify_file(metadata).file_format] += 1
    return result


def _prepare(tool_ids: tuple[str, ...], root: Path) -> list[dict[str, Any]]:
    from codespyglass.optional_tools import prepare_tools

    return prepare_tools(tool_ids, target_root=root)


def _recommend(root: Path) -> list[dict[str, Any]]:
    from codespyglass.optional_tools import recommend_tools

    return recommend_tools(root)


def _hosted_remotes(
    root: Path, discovery: SubprojectDiscovery
) -> dict[str, tuple[str, str, str] | None]:
    """Supported providers among the repository remotes; ADO maps to its first target."""
    from codespyglass.insights.hosted import (
        PROVIDERS,
        azure_devops_target,
        discover_remote,
        provider_name,
    )

    found: dict[str, tuple[str, str, str] | None] = {}
    for path in (".", *(project.path for project in discovery.projects)):
        remote = discover_remote(root, path)
        provider = provider_name(remote)
        if provider in PROVIDERS and remote:
            target = azure_devops_target(remote) if provider == "azure-devops" else None
            found[provider] = found.get(provider) or target
    return found


def _azure_cli_signed_in() -> bool:
    from codespyglass.insights.hosted import azure_cli_authorization

    return azure_cli_authorization() is not None


def _github_token_available() -> bool:
    from codespyglass.insights.hosted import resolve_github_token

    return resolve_github_token() is not None


def _claude_installed() -> bool:
    return shutil.which("claude") is not None


def _check_azure(target: tuple[str, str, str], token: str) -> CredentialCheck:
    return check_azure_devops_token(target, token)


def _check_anthropic(key: str) -> CredentialCheck:
    return check_anthropic_api_key(key)


_SHOWN_FOLDERS = 15
_AI_PROVIDERS = {
    "claude-cli": "claude-cli",
    "cli": "claude-cli",
    "claude": "claude-cli",
    "1": "claude-cli",
    "anthropic-api": "anthropic-api",
    "api": "anthropic-api",
    "2": "anthropic-api",
}


def _choose_hosted(
    root: Path,
    discovery: SubprojectDiscovery,
    tell: Output,
    secret: Input,
) -> tuple[tuple[str, ...], tuple[str, str, str] | None]:
    from codespyglass.credential_prompts import ensure_azure_devops_token

    remotes = _hosted_remotes(root, discovery)
    if not remotes:
        tell(
            "Hosted pull-request flow: no GitHub or Azure DevOps remote was found here, so it "
            "is skipped."
        )
        return (), None
    if "github" in remotes:
        tell(
            "Hosted flow (GitHub): sends owner/repository names and a read token to "
            "api.github.com. It also reads merge rules, workflow runs, checks on merged pull "
            "requests, deployments and security-scanner status (the default branch name, "
            "workflow ids and fixed read queries), reduced to counts. Project boards need the "
            "read:project scope: `gh auth refresh -s read:project` (optional). No source code "
            "is sent."
        )
        if not _github_token_available():
            tell(
                "No GitHub token was found: run `gh auth login`, or save one with "
                "`codespyglass credentials set GITHUB_TOKEN`. GitHub flow will be reported "
                "as unavailable."
            )
    target = remotes.get("azure-devops")
    if "azure-devops" in remotes:
        tell(
            "Hosted flow (Azure DevOps): sends organization, project and repository names, "
            "pull-request ids, a work-item query and your Azure DevOps credential to "
            "dev.azure.com. Where the token allows, it also reads pipeline, branch-policy, test, "
            "approval and Advanced Security data (repository ids and fixed queries to "
            "dev.azure.com, analytics.dev.azure.com and advsec.dev.azure.com), reduced to "
            "counts. No source code is sent."
        )
        if target is None:
            tell("The Azure DevOps remote is not in a supported form; it will be reported.")
        else:
            ensure_azure_devops_token(
                target[0],
                tell,
                secret,
                check=lambda token: _check_azure(target, token),
                azure_cli_signed_in=_azure_cli_signed_in,
                scan_root=root,
            )
    return tuple(name for name in ("github", "azure-devops") if name in remotes), target


def _choose_ai_review(
    root: Path,
    saved_profile: ProjectAssessmentProfile | None,
    ask: Input,
    tell: Output,
    secret: Input,
) -> tuple[str | None, bool]:
    from codespyglass.credential_prompts import CLAUDE_CLI_INSTRUCTIONS, ensure_anthropic_api_key

    tell(
        "AI review sends relative file paths, module names, sizes, measured values and up to "
        "200 recent commit subjects to the provider you choose. Measured results are unchanged."
    )
    default = (saved_profile.ai_provider if saved_profile else None) or "claude-cli"
    while True:
        answer = _answer(
            ask,
            "AI provider: claude-cli (your Claude Code sign-in), anthropic-api (an API key), "
            f"or skip [{default}]: ",
        ).casefold()
        if answer in {"skip", "none", "no", "n"}:
            tell("AI review skipped for this scan.")
            return None, False
        provider = _AI_PROVIDERS.get(answer or default)
        if provider:
            break
        tell("Enter claude-cli, anthropic-api, or skip.")
    if provider == "claude-cli":
        while not _claude_installed():
            for line in CLAUDE_CLI_INSTRUCTIONS:
                tell(line)
            if _answer(
                ask, "Press Enter after installing to check again, or type skip: "
            ).casefold() in {"skip", "s", "n", "no"}:
                tell("AI review skipped for this scan.")
                return None, False
    elif not ensure_anthropic_api_key(tell, secret, check=_check_anthropic, scan_root=root):
        return None, False
    excerpts = _yes_no(
        ask,
        tell,
        "Also send short source excerpts (likely credentials masked) so the AI can triage "
        "security findings? This sends some source text.",
        bool(saved_profile and saved_profile.ai_provider and saved_profile.ai_excerpts),
    )
    return provider, excerpts


def _results_documents(output: Path) -> list[dict[str, Any]]:
    documents = []
    for path in (output / "results.json", *sorted(output.glob("*/results.json"))):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            continue
        if isinstance(value, dict):
            documents.append(value)
    return documents


def _rejected_credentials(output: Path) -> set[str]:
    """Credential names whose use the finished scan recorded as refused."""
    from codespyglass.insights.hosted import AZURE_CREDENTIAL_REJECTED
    from codespyglass.insights.llm import CREDENTIAL_REJECTED

    rejected: set[str] = set()
    for document in _results_documents(output):
        insights = document.get("insights")
        if not isinstance(insights, dict):
            continue
        hosted = insights.get("hosted")
        rows = hosted.get("repositories") if isinstance(hosted, dict) else None
        for row in rows if isinstance(rows, list) else []:
            reason = row.get("reason") if isinstance(row, dict) else None
            if (
                isinstance(reason, str)
                and row.get("provider") == "azure-devops"
                and any(marker in reason for marker in AZURE_CREDENTIAL_REJECTED)
            ):
                rejected.add("ADO_TOKEN")
        model = insights.get("llm")
        if isinstance(model, dict) and model.get("provider") == "anthropic-api":
            failures = model.get("failures")
            if any(
                isinstance(item, str) and any(marker in item for marker in CREDENTIAL_REJECTED)
                for item in (failures if isinstance(failures, list) else [])
            ):
                rejected.add("ANTHROPIC_API_KEY")
    return rejected


def _after_scan_credentials(
    output: Path,
    root: Path,
    ado_target: tuple[str, str, str] | None,
    tell: Output,
    secret: Input,
) -> None:
    from codespyglass.credential_prompts import offer_replacement

    rejected = _rejected_credentials(output)
    if "ADO_TOKEN" in rejected:
        if credential("ADO_TOKEN") is None:
            tell(
                "Azure DevOps refused the Azure CLI sign-in. Run `az login` again before the "
                "next scan."
            )
        elif ado_target is not None:
            target = ado_target
            offer_replacement(
                "ADO_TOKEN",
                tell,
                secret,
                check=lambda token: _check_azure(target, token),
                scan_root=root,
                organization=target[0],
            )
    if "ANTHROPIC_API_KEY" in rejected:
        offer_replacement("ANTHROPIC_API_KEY", tell, secret, check=_check_anthropic, scan_root=root)


def _run_website_only(
    ask: Input,
    tell: Output,
    open_fn: Callable[[str], bool] | None,
) -> int:
    from codespyglass.assessment_models import AssessmentPlan
    from codespyglass.assessment_runner import run_composed_assessment

    contact = collect_run_contact(ask, tell)
    sites = _choose_website_targets(None, ask, tell)
    sites = _with_pagespeed(sites, ask, tell)
    allow_downloads = _yes_no(
        ask,
        tell,
        "May CodeSpyglass download the selected pinned website tools and browser if they are missing?",
        False,
    )
    output = create_standalone_report_directory()
    profile = ProjectAssessmentProfile(sections=("website",), websites=sites, online_metadata=False)
    plan = AssessmentPlan(
        root=None,
        output=output,
        profile=profile,
        contact=contact,
        allow_downloads=allow_downloads,
    )
    try:
        report = run_composed_assessment(
            plan,
            prepare_website_tools=allow_downloads,
            pagespeed_key=os.environ.get("PAGESPEED_API_KEY"),
        )
    except ValueError as exc:
        from codespyglass.assessment_runner import AssessmentRunnerError

        if isinstance(exc, AssessmentRunnerError):
            return _runner_failure(tell, plan, exc)
        raise
    tell(f"Report: {report}")
    try:
        opened = (open_fn or webbrowser.open)(report.resolve().as_uri())
    except (OSError, webbrowser.Error):
        opened = False
    if not opened:
        tell("Open the report path above in your browser.")
    return 0


def _runner_failure(tell: Output, plan: Any, error: ValueError) -> int:
    from codespyglass.assessment_sessions import AssessmentSessionError, load_session

    try:
        load_session(plan.run_id)
    except AssessmentSessionError:
        tell(f"CodeSpyglass could not finish: {error}")
        return 1
    tell(f"CodeSpyglass could not finish: {error}")
    tell(f"Run reference: {plan.run_id}")
    tell(f"Preview deidentified support details: codespyglass support preview {plan.run_id}")
    tell(
        "To create a local package for you to review and share manually: codespyglass support export "
        f"{plan.run_id} --output /absolute/path/to/new-support-folder"
    )
    return 1


def run_setup_wizard(
    initial_path: Path | None = None,
    *,
    input_fn: Input | None = None,
    output_fn: Output | None = None,
    browse_fn: Callable[[], str | None] | None = None,
    open_fn: Callable[[str], bool] | None = None,
    secret_fn: Input | None = None,
) -> int:
    """Run the same short setup on every platform; return a normal CLI exit code."""
    ask, tell = input_fn or input, output_fn or print
    secret = secret_fn or getpass.getpass
    tell(
        f"CodeSpyglass — {TAGLINE}. Choose report sections, then run analysis and open the report. Enter q to cancel."
    )
    try:
        sections = choose_sections(ask, tell)
        if "hosted-flow" in sections and "repository" not in sections:
            # Hosted collection runs for the Git repositories that section discovers.
            sections = normalize_sections((*sections, "repository"))
            tell("Hosted pull-request flow uses the repository activity section; it is included.")
        if "website" in sections and not needs_repository(sections):
            return _run_website_only(ask, tell, open_fn)
        if not needs_repository_scan(sections):
            tell("Choose at least one repository section, or use codespyglass web --interactive.")
            return 2
        try:
            saved = load_setup_preferences()
        except SetupPreferencesError:
            tell("Saved setup choices could not be read; starting with fresh choices.")
            saved = SetupPreferences()
        root = _choose_folder(initial_path, saved, ask, tell, browse_fn or _browse_folder)
        # Never from a .env inside the chosen project; values stay in this process.
        for warning in load_saved_credentials(root):
            tell(warning)
        try:
            saved_profile = load_assessment_profile(root)
        except AssessmentStoreError:
            tell("Saved project assessment choices could not be read; using fresh defaults.")
            saved_profile = None
        if saved_profile is not None:
            tell(
                "Saved choices for this project will set defaults where applicable; the sections you selected above take precedence."
            )
            project_saved = SetupPreferences(
                str(root), saved_profile.selected_tools, saved_profile.online_metadata
            )
        else:
            project_saved = saved
        websites = (
            _choose_website_targets(saved_profile, ask, tell) if "website" in sections else ()
        )
        if websites:
            websites = _with_pagespeed(websites, ask, tell)
        contact = collect_run_contact(ask, tell, target_root=root)
        files = discover_files(root)
        discovery = discover_subprojects(root)
        formats = _file_types(files)
        common_formats = sorted(formats.items(), key=lambda item: (-item[1], item[0]))
        summary = ", ".join(
            f"{file_format}: {count:,}" for file_format, count in common_formats[:6]
        )
        if len(common_formats) > 6:
            summary += f"; {len(common_formats) - 6} other file types"
        tell(f"{root}\n{len(files):,} files" + (f" — {summary}" if summary else "") + ".")
        if discovery.projects:
            names = ", ".join(project.path for project in discovery.projects[:8])
            tell(
                f"{len(discovery.projects):,} nested projects: {names}"
                + (", …" if len(discovery.projects) > 8 else "")
                + "."
            )
        vendored, excludes, folder_notes = _choose_upstream_folders(
            root, files, discovery, ask, tell
        )
        if excludes:
            files = discover_files(root, excludes=excludes)
            discovery = discover_subprojects(root, excludes=excludes)
        reporting = replace(
            _reporting(root, discovery, ask, tell), vendored=vendored, excludes=excludes
        )
        prepare_website_tools = False
        if websites:
            prepare_website_tools = _yes_no(
                ask,
                tell,
                "May CodeSpyglass download the selected pinned website tools and browser if they are missing?",
                False,
            )
        if "extras" in sections:
            try:
                recommendations = _recommend(root)
            except (OSError, ValueError, RuntimeError):
                tell("Optional-tool suggestions are unavailable. Built-in analysis can continue.")
                recommendations = []
            selected = _choose_tools(recommendations, project_saved, ask, tell)
        else:
            recommendations, selected = [], ()
        metadata_sections = {"dependencies", "licenses"} & set(sections)
        online = False
        if metadata_sections:
            tell(
                "OSV-Scanner adds the selected advisory and package-license checks (download once)."
            )
            tell(
                "Online checks share package names/versions with OSV.dev and deps.dev, not source files."
            )
            online = _yes_no(
                ask,
                tell,
                "Include selected online dependency and license checks?",
                project_saved.online_metadata,
            )
        hosted: tuple[str, ...] = ()
        ado_target: tuple[str, str, str] | None = None
        if "hosted-flow" in sections:
            hosted, ado_target = _choose_hosted(root, discovery, tell, secret)
        ai_provider: str | None = None
        ai_excerpts = False
        if "ai-review" in sections:
            ai_provider, ai_excerpts = _choose_ai_review(root, saved_profile, ask, tell, secret)
        insight_options = (
            InsightOptions(hosted=hosted, llm_provider=ai_provider, llm_excerpts=ai_excerpts)
            if hosted or ai_provider
            else None
        )
        remembered_ai = (
            (ai_provider, ai_excerpts)
            if ai_provider
            else (saved_profile.ai_provider, saved_profile.ai_excerpts)
            if saved_profile
            else (None, False)
        )
        dialect = _sql_choice(files, ask, tell)
        prepared: list[dict[str, Any]] = []
        requested = (*selected, *(("osv",) if online and metadata_sections else ()))
        if requested:
            from codespyglass.assessment_components import preflight_components

            try:
                readiness = preflight_components(requested, target_root=root)
            except (OSError, ValueError, RuntimeError):
                readiness = []
                tell(
                    "Component readiness could not be checked safely; those checks remain unavailable."
                )
            runnable = tuple(
                item.id for item in readiness if item.status in {"ready", "preparation_required"}
            )
            prepared.extend(
                {
                    "id": item.id,
                    "status": "failed",
                    "reason": "Component is not supported or requires a different verified installation.",
                    "reason_code": item.reason_code,
                    "action_code": item.action_code,
                }
                for item in readiness
                if item.status not in {"ready", "preparation_required"}
            )
            if not readiness:
                prepared.extend(
                    {
                        "id": tool_id,
                        "status": "failed",
                        "reason": "Component readiness could not be confirmed.",
                    }
                    for tool_id in requested
                )
            if runnable:
                tell("Preparing selected tools…")
                try:
                    prepared.extend(_prepare(runnable, root))
                except (OSError, ValueError, RuntimeError):
                    prepared.extend(
                        {
                            "id": tool_id,
                            "status": "failed",
                            "reason": "Selected tool preparation failed.",
                        }
                        for tool_id in runnable
                    )
                    tell(
                        "Extra tools could not be prepared. Continuing with built-in analysis; missing checks remain visible."
                    )
            for item in prepared:
                if item.get("status") not in {"ready", "prepared", "completed"}:
                    tell(
                        f"{item.get('id', 'Tool')}: {item.get('reason', 'Not ready; the scan will continue.')} "
                    )
        osv = next(
            (
                item
                for item in prepared
                if item.get("id") == "osv"
                and item.get("status") in {"ready", "prepared", "completed"}
                and item.get("executable")
            ),
            None,
        )
        if metadata_sections and online and osv is None:
            tell(
                "OSV-Scanner is unavailable. Vulnerability and package-license checks will be shown as not assessed."
            )
        elif metadata_sections and not online:
            tell("Online vulnerability and package-license checks are off for this scan.")
        effective_online = online if metadata_sections else project_saved.online_metadata
        applicable = {str(item["id"]) for item in recommendations if item.get("id") != "osv"}
        remembered = set(saved.selected_tools or ()) - applicable
        preferences = SetupPreferences(
            str(root), tuple(sorted(remembered | set(selected))), effective_online
        )
        applicable_ids = {str(item["id"]) for item in recommendations if item.get("id") != "osv"}
        previously_declined = set(saved_profile.declined_tools) if saved_profile else set()
        declined = (previously_declined - applicable_ids) | (applicable_ids - set(selected))
        saved_tool_preferences = (
            tuple(selected)
            if "extras" in sections
            else saved_profile.selected_tools
            if saved_profile is not None
            else tuple(saved.selected_tools or ())
        )
        try:
            save_setup_preferences(root, preferences)
            save_project_preferences(root, reporting)
            save_assessment_profile(
                root,
                ProjectAssessmentProfile(
                    sections=sections,
                    selected_tools=saved_tool_preferences,
                    declined_tools=tuple(sorted(declined)),
                    websites=tuple(
                        WebsiteTarget(
                            site.id,
                            site.url,
                            site.devices,
                            ("lighthouse", "axe"),
                            site.application_paths,
                        )
                        for site in websites
                    )
                    if websites
                    else saved_profile.websites
                    if saved_profile
                    else (),
                    online_metadata=effective_online,
                    report_layout=reporting.report_layout,
                    activity_view=reporting.activity_view,
                    ai_provider=remembered_ai[0],
                    ai_excerpts=remembered_ai[1],
                ),
            )
        except (SetupPreferencesError, ProjectPreferencesError, AssessmentStoreError):
            tell("Choices could not be saved. This scan can still continue.")
        output = create_report_directory(root)
        tell(f"Scanning… Reports will be saved in {output}")
        # Caller-owned options; the composed runner accepts exactly these keys and
        # derives everything else (layout, sections, tools, online lookups, SQL
        # dialect, contact) from the frozen plan.
        repository_options: dict[str, Any] = {
            "developer_pseudonyms": True,
            "subproject_discovery": discovery,
            "osv_scanner": str(osv["executable"]) if osv else "osv-scanner",
            "analysis_profile": "custom",
            "external_tool_preparations": tuple(prepared),
            "insight_options": insight_options,
            "vendored": vendored,
            "folder_notes": folder_notes,
        }
        online_lookups = bool(osv) and bool(metadata_sections)
        if websites:
            from codespyglass.assessment_models import AssessmentPlan
            from codespyglass.assessment_runner import run_composed_assessment

            plan = AssessmentPlan(
                root=root,
                output=output,
                profile=ProjectAssessmentProfile(
                    sections=sections,
                    selected_tools=tuple(selected),
                    declined_tools=tuple(sorted(declined)),
                    websites=websites,
                    online_metadata=online_lookups,
                    report_layout=reporting.report_layout,
                    activity_view=reporting.activity_view,
                ),
                contact=contact,
                allow_downloads=prepare_website_tools,
                excludes=excludes,
                sql_dialect=dialect,
            )
            try:
                report = run_composed_assessment(
                    plan,
                    repository_options=repository_options,
                    prepare_website_tools=prepare_website_tools,
                    pagespeed_key=os.environ.get("PAGESPEED_API_KEY"),
                )
            except ValueError as exc:
                from codespyglass.assessment_runner import AssessmentRunnerError

                if isinstance(exc, AssessmentRunnerError):
                    return _runner_failure(tell, plan, exc)
                raise
        else:
            write_scan(
                root=root,
                output=output,
                report_sections=tuple(
                    section for section in sections if section in REPOSITORY_SECTIONS
                ),
                report_layout=reporting.report_layout,
                activity_view=reporting.activity_view,
                vulnerability_mode="online" if online_lookups else None,
                include_package_licenses=online_lookups and "licenses" in sections,
                sql_dialect=dialect,
                excludes=excludes,
                external_tools=tuple(selected),
                run_contact=contact,
                **repository_options,
            )
            report = output / "report.html"
            if not report.is_file():
                report = output / "index.html"
        tell(f"Report: {report}")
        try:
            opened = (open_fn or webbrowser.open)(report.resolve().as_uri())
        except (OSError, webbrowser.Error):
            opened = False
        if not opened:
            tell("Open the report path above in your browser.")
        if insight_options:
            _after_scan_credentials(output, root, ado_target, tell, secret)
        return 0
    except (
        EOFError,
        KeyboardInterrupt,
        _Cancelled,
        ContactPromptCancelled,
        SectionSelectionCancelled,
    ):
        tell("CodeSpyglass cancelled.")
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        tell(f"CodeSpyglass could not finish: {exc}")
        return 1
