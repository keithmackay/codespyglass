"""Declared AI authorship: how many commits, pull requests and surviving lines carry it (#166).

This measures **declared or attributable** AI authorship, never true AI involvement.
Each commit is classified once from its recorded author name/email and its message,
which is read transiently and never stored:

- **explicit** (the lower bound): a ``Co-authored-by`` / ``Assisted-by`` /
  ``Generated-by`` trailer naming a listed AI assistant, a "Generated with <assistant>"
  footer, or an author account in the reviewed AI-assistant table
  (``data/ai-assistants-v1.json``, via :mod:`codespyglass.author_kinds`);
- **suggestive** (added for the upper bound only): an unlisted bot account, or bot
  co-author, whose name looks like an AI agent, and an unnamed robot-emoji
  "generated" footer;
- **automation**: listed non-AI bots (Dependabot, Renovate, CI), never counted as AI;
- **none**: no trace. Absence of a trace is not evidence that AI was not used.

Trailers are claims: a forged-looking trailer still counts as claimed attribution.

Three local measures, all repository-level aggregates:

- the commit ratio: non-merge commits in the window with explicit attribution;
- code at HEAD: non-blank lines of in-scope source files at HEAD, attributed to their
  introducing commit with ``git blame --porcelain`` (bounded per file and overall);
- lines added in the window: ``git log --numstat`` additions to in-scope source files.

Hosted pull-request data (only with ``--hosted``) adds the pull-request ratio; it is
reduced to counts in :func:`summarize_pull_request_attribution` while the hosted
records are read. Statistical style or burstiness detectors are deliberately not
implemented: they are unreliable and would mix guesses into the ratio.

Git runs read-only with argument arrays, deadlines and no lazy fetch. Nothing from
here contains commit messages, names, emails, commit ids or source text; per-developer
rows use the developer report's pseudonymous aliases and only when developer tracking
is on.
"""

from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from codespyglass.author_kinds import (
    assistant_classifier,
    assistant_for_identity,
    assistant_for_login,
    assistant_table,
    author_kind,
    is_non_ai_bot,
    login_of,
)
from codespyglass.developer_rework import (
    MIN_AUTHORING_COMMITS,
    MIN_CLASSIFIED_LINES,
    _shallow_boundary,
)
from codespyglass.git_history_bounds import covered_window
from codespyglass.git_partial_clone import is_partial_clone, unreadable_reason
from codespyglass.git_stream import GitLogStream, StreamOutcome, stream_notes

CONTRACT_VERSION = "1.0"
COMMIT_LIMIT = 20_000
MAX_MESSAGE_BYTES = 256 * 1024
MAX_MESSAGE_LINES = 4_000
FILE_LIMIT = 3_000
LINE_LIMIT = 3_000_000
LOG_SECONDS = 60.0
FILE_SECONDS = 30.0
TOTAL_SECONDS = 180.0
WORKERS = 4
STATES = (
    "completed",
    "shallow",
    "limit_reached",
    "timed_out",
    "partial_clone",
    "history_unavailable",
    "skipped",
)
BANDS = ("explicit", "suggestive", "automation", "none")
RESULTS = ("attributed", "none_attributable", "not_available")
EXPLICIT_SIGNALS = (
    "co_author_trailer",
    "assistant_trailer",
    "generated_footer",
    "ai_agent_author",
)
SUGGESTIVE_SIGNALS = ("unlisted_bot_author", "unlisted_bot_co_author", "unnamed_ai_footer")
PULL_SIGNALS = ("ai_agent_author", "agent_branch", "ai_label", "unlisted_bot_author")
# Repository markers: context only, never proof that a given change used AI.
MARKERS = (
    ("claude", "CLAUDE.md", ("CLAUDE.md", ".claude/")),
    ("agents", "AGENTS.md", ("AGENTS.md",)),
    ("cursor", ".cursor/rules or .cursorrules", (".cursor/rules", ".cursorrules")),
    (
        "copilot",
        ".github/copilot-instructions.md",
        (".github/copilot-instructions.md", ".github/instructions/"),
    ),
    ("gemini", "GEMINI.md", ("GEMINI.md", ".gemini/")),
    ("aider", ".aider.conf.yml", (".aider.conf.yml",)),
    ("windsurf", ".windsurfrules", (".windsurfrules", ".windsurf/rules")),
)

Band = Literal["explicit", "suggestive", "automation", "none"]
# path (relative to the scan root) -> language label when in scope for code ratios, else None.
PathClassifier = Callable[[str], str | None]
# (name, email) -> (developer id, label) on the developer report's roster, else None.
Identify = Callable[[str, str], tuple[str, str] | None]
GitRunner = Callable[..., Any]

_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_BLAME_HEADER = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64}) [0-9]+ [0-9]+(?: [0-9]+)?\Z")
_NUMSTAT = re.compile(r"([0-9]+|-)\t([0-9]+|-)\t(.*)\Z", re.DOTALL)
_TRAILER = re.compile(
    r"\s*(co-authored-by|co-developed-by|assisted-by|generated-by|ai-assisted-by)\s*:\s*(.*?)\s*\Z",
    re.IGNORECASE,
)
_IDENTITY = re.compile(r"(.*?)\s*<([^<>]*)>\s*\Z")
_ROBOT_FOOTER = re.compile(r"\s*\N{ROBOT FACE}.*\bgenerated\b.*", re.IGNORECASE)
_AI_LOOKING = re.compile(
    r"(?:^|[^a-z0-9])(?:ai|agent|agents|gpt|llm|copilot|claude|codex|gemini|devin|"
    r"assistant|autocoder|autopilot|coder)(?:[^a-z0-9]|$)",
    re.IGNORECASE,
)
_SQUASH_SUBJECT = re.compile(r".*\(#[0-9]+\)\s*\Z")
_HOSTED_COMMITTERS = frozenset({"noreply@github.com", "web-flow@github.com"})


# --- classification ----------------------------------------------------------------------


@dataclass(frozen=True)
class CommitClass:
    """How one commit is attributed; carries no identity or message text."""

    band: Band
    signals: tuple[str, ...] = ()
    assistants: tuple[str, ...] = ()


def _ai_looking(value: str) -> bool:
    return bool(_AI_LOOKING.search(value.replace("_", " ")))


def _footer_assistant(line: str) -> str | None:
    text = line.strip()
    for assistant in assistant_table().assistants:
        if any(pattern.fullmatch(text) for pattern in assistant.footers):
            return assistant.id
    return None


def classify_commit(name: str, email: str, message: str) -> CommitClass:
    """Classify one commit from its recorded author and message (a claim, not a fact)."""
    explicit: set[str] = set()
    suggestive: set[str] = set()
    assistants: set[str] = set()
    kind = author_kind(name, email)
    automation = False
    if kind == "ai_agent":
        explicit.add("ai_agent_author")
        found = assistant_for_identity(name, email)
        if found:
            assistants.add(found)
    elif kind == "automation":
        if not is_non_ai_bot(name, email) and _ai_looking(login_of(name, email) or name):
            suggestive.add("unlisted_bot_author")
        else:
            automation = True
    for index, line in enumerate(message.splitlines()):
        if index >= MAX_MESSAGE_LINES:
            break
        trailer = _TRAILER.fullmatch(line)
        if trailer is not None:
            key, value = trailer.group(1).casefold(), trailer.group(2)
            identity = _IDENTITY.fullmatch(value)
            who, address = (identity.group(1), identity.group(2)) if identity else (value, "")
            found = assistant_for_identity(who, address)
            if found is not None:
                explicit.add(
                    "co_author_trailer"
                    if key in {"co-authored-by", "co-developed-by"}
                    else "assistant_trailer"
                )
                assistants.add(found)
            elif (
                login_of(who, address) is not None
                and address.casefold().find("[bot]") >= 0
                and not is_non_ai_bot(who, address)
                and _ai_looking(login_of(who, address) or who)
            ):
                suggestive.add("unlisted_bot_co_author")
            continue
        footer = _footer_assistant(line)
        if footer is not None:
            explicit.add("generated_footer")
            assistants.add(footer)
        elif _ROBOT_FOOTER.fullmatch(line):
            suggestive.add("unnamed_ai_footer")
    if explicit:
        return CommitClass("explicit", tuple(sorted(explicit)), tuple(sorted(assistants)))
    if suggestive:
        return CommitClass("suggestive", tuple(sorted(suggestive)), ())
    return CommitClass("automation" if automation else "none")


def classify_pull_request(node: Mapping[str, Any]) -> CommitClass:
    """Classify one hosted pull-request record (author, branch name, labels); keep no text."""
    explicit: set[str] = set()
    suggestive: set[str] = set()
    assistants: set[str] = set()
    author = node.get("author")
    login = author.get("login") if isinstance(author, Mapping) else None
    bot = isinstance(author, Mapping) and author.get("__typename") == "Bot"
    automation = False
    if isinstance(login, str) and login:
        found = assistant_for_login(login)
        if found is not None:
            explicit.add("ai_agent_author")
            assistants.add(found)
        elif bot or login.casefold().endswith("[bot]"):
            if is_non_ai_bot(login, "") or not _ai_looking(login.removesuffix("[bot]")):
                automation = True
            else:
                suggestive.add("unlisted_bot_author")
    branch = node.get("headRefName")
    if isinstance(branch, str) and branch:
        clean = branch.removeprefix("refs/heads/").casefold()
        for assistant in assistant_table().assistants:
            if any(clean.startswith(prefix) for prefix in assistant.branch_prefixes):
                explicit.add("agent_branch")
                assistants.add(assistant.id)
                break
    labels = node.get("labels")
    nodes = labels.get("nodes") if isinstance(labels, Mapping) else None
    generic = assistant_table().generic_labels
    for label in nodes if isinstance(nodes, list) else []:
        name = label.get("name") if isinstance(label, Mapping) else None
        if isinstance(name, str) and any(pattern.fullmatch(name.strip()) for pattern in generic):
            explicit.add("ai_label")
    if explicit:
        return CommitClass("explicit", tuple(sorted(explicit)), tuple(sorted(assistants)))
    if suggestive:
        return CommitClass("suggestive", tuple(sorted(suggestive)), ())
    return CommitClass("automation" if automation else "none")


def summarize_pull_request_attribution(nodes: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Counts of AI-attributed pull requests; called while hosted records are in memory."""
    bands: Counter[str] = Counter()
    signals: Counter[str] = Counter()
    assistants: Counter[str] = Counter()
    total = 0
    for node in nodes:
        if not isinstance(node, Mapping) or node.get("createdAt") is None:
            continue
        total += 1
        found = classify_pull_request(node)
        bands[found.band] += 1
        signals.update(found.signals)
        assistants.update(found.assistants)
    return {
        "total": total,
        "explicit": bands["explicit"],
        "suggestive": bands["suggestive"],
        "automation": bands["automation"],
        "by_signal": {name: signals[name] for name in PULL_SIGNALS},
        "by_assistant": dict(sorted(assistants.items())),
    }


# --- ratios ------------------------------------------------------------------------------


def ratio(
    unit: str,
    explicit: int | None,
    suggestive: int | None,
    denominator: int | None,
    *,
    classified: int | None = None,
    observed: int | None = None,
) -> dict[str, Any]:
    """A lower/upper range over one denominator; zero is never presented as a share.

    ``lower_share`` is explicit attribution only; ``upper_share`` adds suggestive
    signals. A share is null when its count is zero ("0 attributable") or nothing was
    measured ("not available")."""
    measured = denominator is not None and explicit is not None and suggestive is not None
    upper = (explicit or 0) + (suggestive or 0)
    if not measured or not denominator:
        result = "not_available"
    elif explicit:
        result = "attributed"
    else:
        result = "none_attributable"

    def share(count: int) -> float | None:
        return round(count / denominator, 4) if measured and denominator and count else None

    return {
        "unit": unit,
        "result": result,
        "denominator": denominator,
        "explicit": explicit,
        "suggestive": suggestive,
        "lower_share": share(explicit or 0),
        "upper_share": share(upper),
        "classified": classified,
        "observed": observed,
        "classified_share": (
            round(classified / observed, 4) if classified is not None and observed else None
        ),
    }


# --- per-repository collection -----------------------------------------------------------


@dataclass
class _Commit:
    band: Band
    at: float
    in_window: bool
    merge: bool
    developer: str | None


@dataclass
class _Tally:
    """Integer counts for one scope (total, repository, language or developer)."""

    counts: Counter[str] = field(default_factory=Counter)

    def add(self, key: str, value: int = 1) -> None:
        if value:
            self.counts[key] += value


@dataclass
class _Repository:
    path: str
    state: str = "completed"
    reasons: list[str] = field(default_factory=list)
    commits_read: int | None = None
    first: float | None = None
    last: float | None = None
    shallow: bool | None = None
    partial_clone: bool = False
    commit_limit_reached: bool = False
    file_limit_reached: bool = False
    line_limit_reached: bool = False
    timed_out: bool = False
    lines_measured: bool = False
    tally: _Tally = field(default_factory=_Tally)
    markers: set[str] = field(default_factory=set)


def _iso(value: float | None) -> str | None:
    if value is None:
        return None
    return datetime.fromtimestamp(value, UTC).isoformat().replace("+00:00", "Z")


def _in_window(stamp: float, since: str | None, until: str | None) -> bool:
    day = datetime.fromtimestamp(stamp, UTC).date().isoformat()
    return not ((since and day < since) or (until and day > until))


def _log_args(limit: int) -> list[str]:
    return [
        "-c",
        "log.mailmap=false",
        "log",
        f"--max-count={limit}",
        "-z",
        "--format=%H%x1f%P%x1f%an%x1f%ae%x1f%ce%x1f%cI%x1f%B",
        "--no-color",
        "--no-notes",
        "--no-decorate",
    ]


def _numstat_args(since: str | None, until: str | None, limit: int) -> list[str]:
    window = [f"--since-as-filter={since}T00:00:00Z"] if since else []
    if until:
        window.append(f"--until={until}T23:59:59Z")
    return [
        "-c",
        "log.mailmap=false",
        "log",
        "--no-merges",
        *window,
        f"--max-count={limit}",
        "-z",
        "--format=%x00%H",
        "--numstat",
        "--find-renames",
        "-l1000",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--no-notes",
        "--no-decorate",
    ]


def _blame_args(path: str) -> list[str]:
    return ["blame", "--porcelain", "-w", "--root", "HEAD", "--", path]


def _every_token(_previous: str | None, _token: str) -> bool:
    return True


def _numstat_header(previous: str | None, token: str) -> bool:
    return not previous and _SHA.fullmatch(token) is not None


def _blame_header(_previous: str | None, token: str) -> bool:
    return _BLAME_HEADER.fullmatch(token) is not None


class _Reader:
    """Read one repository's history, then its blame, into aggregate tallies."""

    def __init__(
        self,
        directory: Path,
        repository: str,
        *,
        classify: PathClassifier,
        identify: Identify | None,
        since: str | None,
        until: str | None,
        commit_limit: int,
        file_limit: int,
        deadline: float,
        run: GitRunner,
        developers: dict[str, _Tally],
        labels: dict[str, str],
        languages: dict[str, _Tally],
    ) -> None:
        self.directory = directory
        self.repository = repository
        self.classify = classify
        self.identify = identify
        self.since = since
        self.until = until
        self.commit_limit = commit_limit
        self.file_limit = file_limit
        self.deadline = deadline
        self.run = run
        self.developers = developers
        self.labels = labels
        self.languages = languages
        self.result = _Repository(repository)
        self.commits: dict[str, _Commit] = {}
        self._identities: dict[tuple[str, str], str | None] = {}

    # -- helpers ----------------------------------------------------------------------

    def _full(self, path: str) -> str:
        return path if self.repository == "." else f"{self.repository}/{path}"

    def _remaining(self, cap: float) -> float:
        return max(0.0, min(cap, self.deadline - time.monotonic()))

    def _developer(self, name: str, email: str) -> str | None:
        if self.identify is None:
            return None
        pair = (name, email)
        if pair not in self._identities:
            if len(self._identities) >= 20_000:
                self._identities.clear()
            found = self.identify(name, email)
            if found is not None:
                self.labels[found[0]] = found[1]
            self._identities[pair] = found[0] if found else None
        return self._identities[pair]

    def _language(self, language: str) -> _Tally:
        return self.languages.setdefault(language, _Tally())

    def _developer_tally(self, developer: str) -> _Tally:
        return self.developers.setdefault(developer, _Tally())

    # -- commits ----------------------------------------------------------------------

    def read_commits(self) -> StreamOutcome:
        tally = self.result.tally
        malformed = 0
        with GitLogStream(
            self.directory,
            _log_args(self.commit_limit),
            timeout=self._remaining(LOG_SECONDS),
            is_header=_every_token,
            separator=b"\0",
            max_token_bytes=MAX_MESSAGE_BYTES,
        ) as stream:
            for record in stream:
                token = record.tokens[0] if record.tokens else ""
                parts = token.split("\x1f", 6)
                if len(parts) != 7 or not _SHA.fullmatch(parts[0]):
                    malformed += 1
                    continue
                sha, parents, name, email, committer, stamp, message = parts
                try:
                    moment = datetime.fromisoformat(stamp)
                    if moment.tzinfo is None:
                        raise ValueError
                    at = moment.timestamp()
                except (ValueError, OverflowError):
                    malformed += 1
                    continue
                merge = len(parents.split()) > 1
                in_window = _in_window(at, self.since, self.until)
                found = classify_commit(name, email, message)
                developer = self._developer(name, email) if in_window and not merge else None
                self.commits[sha] = _Commit(found.band, at, in_window, merge, developer)
                if not in_window:
                    continue
                result = self.result
                result.first = at if result.first is None else min(result.first, at)
                result.last = at if result.last is None else max(result.last, at)
                if merge:
                    tally.add("merge_commits")
                    continue
                tally.add("commits")
                tally.add(f"commits_{found.band}")
                for signal in found.signals:
                    tally.add(f"signal_{signal}")
                for assistant in found.assistants:
                    tally.add(f"assistant_{assistant}")
                subject = message.split("\n", 1)[0]
                if committer.strip().casefold() in _HOSTED_COMMITTERS and _SQUASH_SUBJECT.match(
                    subject
                ):
                    tally.add("squash_merge_like_commits")
                if developer is not None:
                    row = self._developer_tally(developer)
                    row.add("commits")
                    row.add(f"commits_{found.band}")
        outcome = stream.outcome
        unclassifiable = malformed + outcome.overlong_tokens
        tally.add("unclassifiable_commits", unclassifiable)
        self.result.commits_read = len(self.commits) + unclassifiable if self.commits else None
        return outcome

    # -- lines added in the window ----------------------------------------------------

    def read_numstat(self) -> StreamOutcome | None:
        timeout = self._remaining(LOG_SECONDS)
        if timeout <= 0:
            return None
        # Collected apart and merged only when Git finished, so a cut-short read never
        # leaves partial line counts in any language or developer row.
        pending: dict[tuple[str, str], _Tally] = {}
        tally = pending.setdefault(("total", ""), _Tally())
        with GitLogStream(
            self.directory,
            _numstat_args(self.since, self.until, self.commit_limit),
            timeout=timeout,
            is_header=_numstat_header,
            separator=b"\0",
        ) as stream:
            for record in stream:
                tokens = record.tokens
                commit = self.commits.get(tokens[0]) if tokens else None
                band = commit.band if commit is not None else None
                index = 1
                while index < len(tokens):
                    token = tokens[index].lstrip("\n")
                    index += 1
                    match = _NUMSTAT.fullmatch(token)
                    if match is None:
                        continue
                    path = match.group(3)
                    if not path:
                        # A rename: the old and the new path follow as their own tokens.
                        path = tokens[index + 1] if index + 1 < len(tokens) else ""
                        index += 2
                    if match.group(1) == "-" or not path:
                        continue
                    language = self.classify(self._full(path))
                    if language is None:
                        continue
                    added = int(match.group(1))
                    scopes = [tally, pending.setdefault(("language", language), _Tally())]
                    if commit is not None and commit.developer is not None:
                        scopes.append(pending.setdefault(("developer", commit.developer), _Tally()))
                    for scope in scopes:
                        scope.add("added_lines", added)
                        if band is None:
                            scope.add("added_unclassified_lines", added)
                        else:
                            scope.add("added_classified_lines", added)
                            scope.add(f"added_{band}_lines", added)
        if stream.outcome.complete:
            for (kind, key), counts in pending.items():
                target = (
                    self.result.tally
                    if kind == "total"
                    else self._language(key)
                    if kind == "language"
                    else self._developer_tally(key)
                )
                target.counts.update(counts.counts)
        return stream.outcome

    # -- code at HEAD ----------------------------------------------------------------

    def list_files(self) -> tuple[list[tuple[str, str]], StreamOutcome]:
        files: list[tuple[str, str]] = []
        markers = self.result.markers
        with GitLogStream(
            self.directory,
            ["ls-tree", "-r", "-z", "--name-only", "--full-tree", "HEAD"],
            timeout=self._remaining(LOG_SECONDS),
            is_header=_every_token,
            separator=b"\0",
        ) as stream:
            for record in stream:
                path = record.tokens[0] if record.tokens else ""
                if not path:
                    continue
                for marker, _label, names in MARKERS:
                    if any(
                        path == name or (name.endswith("/") and path.startswith(name))
                        for name in names
                    ):
                        markers.add(marker)
                language = self.classify(self._full(path))
                if language is not None:
                    files.append((path, language))
        files.sort()
        return files, stream.outcome

    def _blame(self, path: str, stop: list[bool]) -> tuple[str, Counter[str], dict[str, float]]:
        """('ok' | 'timed_out' | 'failed' | 'not_started', lines per commit, commit times)."""
        lines: Counter[str] = Counter()
        times: dict[str, float] = {}
        timeout = self._remaining(FILE_SECONDS)
        if stop[0] or timeout <= 0:
            return "not_started", lines, times
        boundary: set[str] = set()
        with GitLogStream(
            self.directory,
            _blame_args(path),
            timeout=timeout,
            is_header=_blame_header,
        ) as stream:
            for record in stream:
                sha = record.tokens[0].split(" ", 1)[0]
                for token in record.tokens[1:]:
                    if token.startswith("\t"):
                        if token[1:].strip():
                            lines[sha] += 1
                    elif token == "boundary":
                        boundary.add(sha)
                    elif token.startswith("committer-time "):
                        try:
                            times[sha] = float(token[15:])
                        except ValueError:
                            pass
        outcome = stream.outcome
        if not outcome.complete:
            return ("timed_out" if outcome.timed_out else "failed"), Counter(), {}
        for sha in boundary:
            lines["boundary:" + sha] += lines.pop(sha, 0)
        return "ok", lines, times

    def read_code(self, shallow_boundary: frozenset[str]) -> None:
        files, listing = self.list_files()
        tally = self.result.tally
        if not listing.complete:
            self.result.reasons.append(
                "The files at HEAD could not be listed"
                + (" before the time limit" if listing.timed_out else "")
                + "; code at HEAD was not measured."
            )
            if listing.timed_out:
                self.result.timed_out = True
            return
        tally.add("files_in_scope", len(files))
        if len(files) > self.file_limit:
            self.result.file_limit_reached = True
            files = files[: self.file_limit]
        stop = [False]
        lines_seen = 0
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            outcomes = pool.map(lambda item: (item, self._blame(item[0], stop)), files)
            for (_path, language), (state, lines, times) in outcomes:
                if state != "ok":
                    tally.add(f"files_{state}")
                    continue
                if stop[0]:
                    tally.add("files_not_started")
                    continue
                tally.add("files_read")
                self._attribute(lines, times, language, shallow_boundary)
                lines_seen += sum(lines.values())
                if lines_seen >= LINE_LIMIT:
                    stop[0] = True
                    self.result.line_limit_reached = True
        self.result.lines_measured = True

    def _attribute(
        self,
        lines: Counter[str],
        times: Mapping[str, float],
        language: str,
        shallow_boundary: frozenset[str],
    ) -> None:
        scopes = [self.result.tally, self._language(language)]
        for key, count in sorted(lines.items()):
            sha = key.removeprefix("boundary:")
            commit = self.commits.get(sha)
            developer = commit.developer if commit is not None else None
            targets = scopes + ([self._developer_tally(developer)] if developer is not None else [])
            for scope in targets:
                scope.add("head_lines", count)
            if key.startswith("boundary:") or sha in shallow_boundary:
                category = "head_boundary_lines"
            elif commit is not None:
                if commit.in_window:
                    for scope in targets:
                        scope.add("head_attributable_lines", count)
                        scope.add(f"head_{commit.band}_lines", count)
                    continue
                category = "head_outside_window_lines"
            elif sha in times and not _in_window(times[sha], self.since, self.until):
                category = "head_outside_window_lines"
            else:
                category = "head_unread_commit_lines"
            for scope in targets:
                scope.add(category, count)

    # -- orchestration ----------------------------------------------------------------

    def read(self) -> _Repository:
        result = self.result
        shallow = self.run("rev-parse", "--is-shallow-repository")
        value = str(getattr(shallow, "stdout", "")).strip()
        result.shallow = (
            value == "true"
            if getattr(shallow, "returncode", None) == 0 and value in {"true", "false"}
            else None
        )
        head = self.run("rev-parse", "--verify", "--quiet", "HEAD")
        if getattr(head, "returncode", None) != 0:
            result.state = "history_unavailable"
            result.reasons.append(
                getattr(head, "reason", None) or "The repository has no readable HEAD commit."
            )
            return result
        result.partial_clone = is_partial_clone(self.run)
        if self._remaining(LOG_SECONDS) <= 0:
            result.state, result.timed_out = "timed_out", True
            result.reasons.append(
                "The AI-attribution time budget was exhausted before this repository."
            )
            return result
        outcome = self.read_commits()
        if not self.commits:
            result.commits_read = None
            result.state = "timed_out" if outcome.timed_out else "history_unavailable"
            result.timed_out = outcome.timed_out
            result.reasons.append(
                "The time limit was reached before any commit was read."
                if outcome.timed_out
                else outcome.reason or unreadable_reason(outcome.category)
            )
            return result
        total = len(self.commits)
        result.commit_limit_reached = total >= self.commit_limit
        if not outcome.complete:
            result.state = "timed_out" if outcome.timed_out else "history_unavailable"
            result.timed_out = outcome.timed_out
            result.reasons.append(
                f"Only the newest {total:,} commit(s) were classified before "
                + (
                    "the time limit was reached."
                    if outcome.timed_out
                    else "Git stopped with an error."
                )
            )
        elif result.commit_limit_reached:
            result.state = "limit_reached"
            stamps = [commit.at for commit in self.commits.values()]
            window = covered_window(total, _iso(min(stamps)), _iso(max(stamps)))
            result.reasons.append(
                f"The {self.commit_limit:,}-commit limit was reached: the newest {window} were "
                "classified; lines from older commits are unattributable."
            )
        result.reasons.extend(stream_notes(outcome))
        if result.tally.counts["unclassifiable_commits"]:
            result.reasons.append(
                "Some commit records were too large or malformed to classify; they are counted "
                "as unclassifiable, not as human."
            )
        if result.partial_clone:
            if result.state == "completed":
                result.state = "partial_clone"
            result.reasons.append(
                "Partial clone without local file contents: commits were classified, but lines "
                "at HEAD and lines added need file contents and were not measured. CodeSpyglass "
                "never fetches them; use a full clone or `git fetch --refetch`."
            )
            return result
        numstat = self.read_numstat()
        if numstat is None or not numstat.complete:
            result.reasons.append(
                "Lines added in the window could not be read completely; that measure is "
                "not available."
            )
            result.tally.add("added_lines_unavailable")
            if numstat is not None and numstat.timed_out:
                result.timed_out = True
        boundary: frozenset[str] = frozenset()
        if result.shallow:
            boundary = _shallow_boundary(self.directory, self.run)
        self.read_code(boundary)
        counts = result.tally.counts
        if result.file_limit_reached:
            result.reasons.append(
                f"Only the first {self.file_limit:,} of {counts['files_in_scope']:,} in-scope "
                "source files (sorted by path) were attributed at HEAD."
            )
        if result.line_limit_reached:
            result.reasons.append(
                f"The {LINE_LIMIT:,}-line attribution limit was reached; later files were not read."
            )
        not_read = counts["files_timed_out"] + counts["files_failed"] + counts["files_not_started"]
        if not_read:
            result.reasons.append(
                f"{not_read:,} in-scope file(s) could not be attributed at HEAD within the "
                "time limits or because Git could not read them."
            )
            if counts["files_timed_out"] or counts["files_not_started"]:
                result.timed_out = True
        if result.state == "completed":
            if result.file_limit_reached or result.line_limit_reached:
                result.state = "limit_reached"
            elif result.timed_out:
                result.state = "timed_out"
            elif result.shallow:
                result.state = "shallow"
            elif not_read or counts["added_lines_unavailable"] or not result.lines_measured:
                result.state = "history_unavailable"
        if result.shallow:
            result.reasons.append(
                "The local clone is shallow: lines from the shallow boundary commit are "
                "unattributable and earlier history is unavailable."
            )
        elif result.shallow is None:
            result.reasons.append("The shallow-history state could not be established.")
        return result


# --- block assembly ----------------------------------------------------------------------


def _commit_ratio(counts: Counter[str]) -> dict[str, Any]:
    commits = counts["commits"]
    unclassifiable = counts["unclassifiable_commits"]
    return ratio(
        "commits",
        counts["commits_explicit"],
        counts["commits_suggestive"],
        commits,
        classified=commits,
        observed=commits + unclassifiable,
    )


def _head_ratio(counts: Counter[str], measured: bool) -> dict[str, Any]:
    if not measured:
        return ratio("lines", None, None, None)
    attributable = counts["head_attributable_lines"]
    outside = counts["head_outside_window_lines"]
    return ratio(
        "lines",
        counts["head_explicit_lines"],
        counts["head_suggestive_lines"],
        attributable,
        classified=attributable,
        observed=counts["head_lines"] - outside,
    )


def _added_ratio(counts: Counter[str], measured: bool) -> dict[str, Any]:
    if not measured or counts["added_lines_unavailable"]:
        return ratio("lines", None, None, None)
    return ratio(
        "lines",
        counts["added_explicit_lines"],
        counts["added_suggestive_lines"],
        counts["added_lines"],
        classified=counts["added_classified_lines"],
        observed=counts["added_lines"],
    )


def _commit_extras(counts: Counter[str]) -> dict[str, Any]:
    return {
        "automation_commits": counts["commits_automation"],
        "merge_commits_excluded": counts["merge_commits"],
        "unclassifiable_commits": counts["unclassifiable_commits"],
        "squash_merge_like_commits": counts["squash_merge_like_commits"],
        "by_signal": {
            name: counts[f"signal_{name}"] for name in (*EXPLICIT_SIGNALS, *SUGGESTIVE_SIGNALS)
        },
        "by_assistant": {
            row.id: counts[f"assistant_{row.id}"]
            for row in assistant_table().assistants
            if counts[f"assistant_{row.id}"]
        },
    }


def _head_extras(counts: Counter[str], measured: bool) -> dict[str, Any]:
    def value(key: str) -> int | None:
        return counts[key] if measured else None

    return {
        "head_lines": value("head_lines"),
        "outside_window_lines": value("head_outside_window_lines"),
        "boundary_lines": value("head_boundary_lines"),
        "unread_commit_lines": value("head_unread_commit_lines"),
        "automation_lines": value("head_automation_lines"),
        "files_in_scope": value("files_in_scope"),
        "files_read": value("files_read"),
        "files_not_read": (
            counts["files_timed_out"] + counts["files_failed"] + counts["files_not_started"]
            if measured
            else None
        ),
    }


def _sample(commits: int, lines: int) -> str:
    return (
        "measured"
        if commits >= MIN_AUTHORING_COMMITS and lines >= MIN_CLASSIFIED_LINES
        else "not_enough_history"
    )


def _developer_rows(
    developers: Mapping[str, _Tally], labels: Mapping[str, str], measured: bool
) -> list[dict[str, Any]]:
    rows = []
    for identifier in sorted(developers):
        counts = developers[identifier].counts
        commits = counts["commits"]
        sample = _sample(commits, counts["head_attributable_lines"] if measured else 0)
        commit_ratio = _commit_ratio(counts)
        head = _head_ratio(counts, measured)
        if commits < MIN_AUTHORING_COMMITS:
            commit_ratio.update(lower_share=None, upper_share=None)
        if sample != "measured":
            head.update(lower_share=None, upper_share=None)
        rows.append(
            {
                "developer_id": identifier,
                "label": labels.get(identifier, identifier),
                "sample": sample,
                "commits": commit_ratio,
                "code_at_head": head,
            }
        )
    return rows


def _methodology() -> dict[str, Any]:
    return {
        "measures": "Declared or attributable AI authorship recorded in Git history and, with --hosted, in pull-request metadata. It is not a measure of true AI involvement.",
        "signals": [
            {
                "id": "co_author_trailer",
                "band": "explicit",
                "strength": "strong claim",
                "shows": "A Co-authored-by (or Co-developed-by) trailer names a listed AI assistant by its published address, bot account or product name.",
                "cannot_show": "Which lines the assistant wrote, how much a person edited them, or whether the trailer is genuine: it is a claim and is counted as claimed.",
            },
            {
                "id": "assistant_trailer",
                "band": "explicit",
                "strength": "strong claim",
                "shows": "An Assisted-by, Generated-by or AI-assisted-by trailer names a listed AI assistant.",
                "cannot_show": "The extent of assistance; the trailer is a claim.",
            },
            {
                "id": "generated_footer",
                "band": "explicit",
                "strength": "strong claim",
                "shows": "A 'Generated with <assistant>' footer (often with a robot emoji) names a listed assistant.",
                "cannot_show": "Which parts were generated; a footer is a claim.",
            },
            {
                "id": "ai_agent_author",
                "band": "explicit",
                "strength": "strong",
                "shows": "The commit or pull request was authored by a listed AI-agent account (for example the Copilot coding agent or claude[bot]).",
                "cannot_show": "Human edits made before merge; an agent account can also be used for non-AI changes.",
            },
            {
                "id": "agent_branch",
                "band": "explicit",
                "strength": "convention",
                "shows": "A hosted pull request comes from an agent branch-name convention (copilot/, claude/, codex/ and others in the table).",
                "cannot_show": "Anything if a person reused the naming convention; hosted data only.",
            },
            {
                "id": "ai_label",
                "band": "explicit",
                "strength": "declaration",
                "shows": "A hosted pull request carries a label such as ai-generated or ai-assisted.",
                "cannot_show": "How labels are applied in this team; hosted data only.",
            },
            {
                "id": "unlisted_bot_author",
                "band": "suggestive",
                "strength": "weak",
                "shows": "An unlisted bot account whose name looks like an AI agent authored the change.",
                "cannot_show": "That the bot uses AI; counted only in the upper bound.",
            },
            {
                "id": "unlisted_bot_co_author",
                "band": "suggestive",
                "strength": "weak",
                "shows": "A co-author trailer names an unlisted bot account that looks like an AI agent.",
                "cannot_show": "That the bot uses AI; counted only in the upper bound.",
            },
            {
                "id": "unnamed_ai_footer",
                "band": "suggestive",
                "strength": "weak",
                "shows": "A robot-emoji 'generated' footer that names no listed assistant.",
                "cannot_show": "Which tool, or that it was AI; counted only in the upper bound.",
            },
            {
                "id": "repository_markers",
                "band": "context",
                "strength": "context only",
                "shows": "AI-assistant configuration files (CLAUDE.md, AGENTS.md, .cursor/rules, .github/copilot-instructions.md and others) are present at HEAD.",
                "cannot_show": "That any given change used AI; never counted in a ratio.",
            },
        ],
        "excluded_signals": [
            "Statistical style, burstiness or 'AI-looking code' detectors are deliberately not implemented: they are unreliable and would mix guesses into the ratio.",
            "Pull-request titles, descriptions and commit prose beyond the trailer and footer lines are not interpreted.",
        ],
        "bands": {
            "lower_bound": "Explicit attribution only: what the history itself declares. High confidence that the claim was made; the claim itself is not verified.",
            "upper_bound": "Adds suggestive signals (AI-looking unlisted bots, unnamed robot footers). Lower confidence; it is still not an estimate of undeclared AI use.",
            "zero": "'0 attributable' means no change carried a recognised declaration. It is not '0% AI': assistants that leave no trace are invisible.",
        },
        "blind_spots": [
            "Assistants and editors that leave no trace (inline completions, chat copy-paste, local agents without trailers) are invisible.",
            "Squash merges can drop co-author trailers and footers unless the host copies them; rebases and amends can drop or rewrite them.",
            "Copy-paste from an AI chat, and human edits to AI output, are not distinguishable from human code.",
            "AI used only for review, planning or tests outside the repository is not visible in authorship.",
            "Lines at HEAD are attributed to the commit that last changed them (blame); a later human edit moves a line to that person, and whitespace-only edits are ignored.",
            "Trailers are claims: a forged or mistaken trailer counts as claimed attribution.",
        ],
        "assistant_table": assistant_classifier(),
        "update_path": "Add or correct an assistant in src/codespyglass/data/ai-assistants-v1.json (addresses, bot logins, product names, footer and branch patterns), bump its version and reviewed date, and add a test; see docs/AI_ATTRIBUTION.md.",
    }


def _limitations(since: str | None, until: str | None) -> list[str]:
    window = (
        f"from {since or 'the start of history'} to {until or 'the scan date'}"
        if since or until
        else "over all reachable history (no --since/--until window)"
    )
    return [
        "This measures declared or attributable AI authorship, not true AI involvement. It feeds no grade or priority.",
        f"Commit and line-added ratios cover non-merge commits {window}, using UTC committer dates. Code at HEAD counts non-blank lines of in-scope source files whose introducing commit falls in that window.",
        "Only source-code files in checked folders count for the line ratios; generated, vendored, excluded, documentation and configuration files are skipped. The commit ratio covers whole commits.",
        "Lines added in the window are Git numstat additions (blank lines included) and also count lines later removed or rewritten.",
        "Per-developer rows appear only when developer tracking is on, under the same pseudonymous labels and small-sample thresholds as line rework. No names, emails, commit ids, commit messages or source text are stored.",
        "Shallow and partial clones, commit, file and line limits and timeouts are explicit repository states; unmeasured figures are null, never zero.",
    ]


def _pull_requests(hosted: Mapping[str, Any] | None) -> dict[str, Any]:
    """The pull-request ratio from hosted evidence already collected, else not available."""
    empty: dict[str, Any] = {
        "status": "not_available",
        "reason": "Pull-request data needs the --hosted github or --hosted azure-devops opt-in; "
        "without it the pull-request ratio is not available (it is not 0%).",
        "providers": [],
        "ratio": ratio("pull_requests", None, None, None),
        "automation": None,
        "by_signal": dict.fromkeys(PULL_SIGNALS, 0),
        "by_assistant": {},
        "repositories": [],
    }
    if not isinstance(hosted, Mapping) or hosted.get("status") in {None, "not_requested"}:
        return empty
    rows: list[dict[str, Any]] = []
    totals: Counter[str] = Counter()
    signals: Counter[str] = Counter()
    assistants: Counter[str] = Counter()
    for entry in hosted.get("repositories") or []:
        if not isinstance(entry, Mapping):
            continue
        pulls = entry.get("pull_requests")
        summary = pulls.get("ai_attribution") if isinstance(pulls, Mapping) else None
        coverage = [
            record
            for record in entry.get("coverage") or []
            if isinstance(record, Mapping) and record.get("noun") == "pull requests"
        ]
        if not isinstance(summary, Mapping):
            rows.append(
                {
                    "path": str(entry.get("path", "")),
                    "provider": str(entry.get("provider", "")),
                    "status": "not_available",
                    "reason": str(entry.get("reason") or "No pull-request data was collected."),
                    "ratio": ratio("pull_requests", None, None, None),
                    "coverage": coverage,
                }
            )
            continue
        total = int(summary.get("total") or 0)
        explicit = int(summary.get("explicit") or 0)
        suggestive = int(summary.get("suggestive") or 0)
        totals.update(total=total, explicit=explicit, suggestive=suggestive)
        totals["automation"] += int(summary.get("automation") or 0)
        signals.update({k: int(v) for k, v in (summary.get("by_signal") or {}).items()})
        assistants.update({k: int(v) for k, v in (summary.get("by_assistant") or {}).items()})
        rows.append(
            {
                "path": str(entry.get("path", "")),
                "provider": str(entry.get("provider", "")),
                "status": str(entry.get("status") or "partial"),
                "reason": entry.get("reason"),
                "ratio": ratio(
                    "pull_requests", explicit, suggestive, total, classified=total, observed=total
                ),
                "coverage": coverage,
            }
        )
    read = [row for row in rows if row["status"] != "not_available"]
    if not read:
        return {
            **empty,
            "reason": "Hosted pull-request data was requested but none could be read; the "
            "pull-request ratio is not available (it is not 0%).",
            "providers": list(hosted.get("providers") or []),
            "repositories": rows,
        }
    complete = all(row["status"] == "completed" for row in rows)
    return {
        "status": "completed" if complete else "partial",
        "reason": None
        if complete
        else "Some repositories' pull requests were not read completely; see each repository's coverage.",
        "providers": list(hosted.get("providers") or []),
        "ratio": ratio(
            "pull_requests",
            totals["explicit"],
            totals["suggestive"],
            totals["total"],
            classified=totals["total"],
            observed=totals["total"],
        ),
        "automation": totals["automation"],
        "by_signal": {name: signals[name] for name in PULL_SIGNALS},
        "by_assistant": dict(sorted(assistants.items())),
        "repositories": rows,
    }


@dataclass(frozen=True)
class RepositoryTarget:
    """One repository to read (``directory``), or why it is skipped."""

    path: str
    directory: Path | None
    reason: str | None = None


def collect_ai_attribution(
    targets: Sequence[RepositoryTarget],
    *,
    classify: PathClassifier,
    run_for: Callable[[Path, float], GitRunner],
    identify: Identify | None = None,
    since: str | None = None,
    until: str | None = None,
    commit_limit: int = COMMIT_LIMIT,
    file_limit: int = FILE_LIMIT,
    total_seconds: float = TOTAL_SECONDS,
    folder_selection: bool = False,
) -> dict[str, Any]:
    """Measure declared AI authorship locally; return the public ``ai_attribution`` block.

    ``identify`` maps an author to the developer report's (id, label) and is given only
    when developer tracking is on. Hosted pull-request figures are merged later by
    :func:`with_pull_requests`."""
    if type(commit_limit) is not int or commit_limit < 1:
        raise ValueError("AI-attribution commit limit must be a positive integer")
    if type(file_limit) is not int or file_limit < 1:
        raise ValueError("AI-attribution file limit must be a positive integer")
    started = time.monotonic()
    deadline = started + total_seconds
    developers: dict[str, _Tally] = {}
    labels: dict[str, str] = {}
    languages: dict[str, _Tally] = {}
    results: list[_Repository] = []
    for target in targets:
        if target.directory is None:
            results.append(
                _Repository(
                    target.path,
                    state="skipped",
                    reasons=[target.reason or "This repository's history was not read."],
                )
            )
            continue
        reader = _Reader(
            target.directory,
            target.path,
            classify=classify,
            identify=identify,
            since=since,
            until=until,
            commit_limit=commit_limit,
            file_limit=file_limit,
            deadline=deadline,
            run=run_for(target.directory, deadline),
            developers=developers,
            labels=labels,
            languages=languages,
        )
        results.append(reader.read())
    return _block(
        results,
        developers,
        labels,
        languages,
        since=since,
        until=until,
        identify=identify is not None,
        commit_limit=commit_limit,
        file_limit=file_limit,
        total_seconds=total_seconds,
        folder_selection=folder_selection,
        elapsed=time.monotonic() - started,
    )


def _block(
    results: Sequence[_Repository],
    developers: Mapping[str, _Tally],
    labels: Mapping[str, str],
    languages: Mapping[str, _Tally],
    *,
    since: str | None,
    until: str | None,
    identify: bool,
    commit_limit: int,
    file_limit: int,
    total_seconds: float,
    folder_selection: bool,
    elapsed: float,
) -> dict[str, Any]:
    totals: Counter[str] = Counter()
    repositories = []
    for result in sorted(results, key=lambda item: (item.path != ".", item.path)):
        counts = result.tally.counts
        totals.update(counts)
        commits_measured = result.commits_read is not None
        repositories.append(
            {
                "path": result.path,
                "state": result.state,
                "status": result.state if result.state in {"completed", "skipped"} else "partial",
                "reason": " ".join(result.reasons) or None,
                "commits_read": result.commits_read,
                "first_commit_at": _iso(result.first),
                "last_commit_at": _iso(result.last),
                "shallow": result.shallow,
                "partial_clone": result.partial_clone,
                "commit_limit_reached": result.commit_limit_reached,
                "file_limit_reached": result.file_limit_reached,
                "line_limit_reached": result.line_limit_reached,
                "timed_out": result.timed_out,
                "lines_measured": result.lines_measured,
                "commits": _commit_ratio(counts)
                if commits_measured
                else ratio("commits", None, None, None),
                "code_at_head": _head_ratio(counts, result.lines_measured),
                "lines_added": _added_ratio(counts, result.lines_measured),
            }
        )
    commits_any = any(result.commits_read is not None for result in results)
    lines_any = any(result.lines_measured for result in results)
    added_any = any(
        result.lines_measured and not result.tally.counts["added_lines_unavailable"]
        for result in results
    )
    status = (
        "skipped"
        if not commits_any
        else "completed"
        if all(result.state == "completed" for result in results)
        else "partial"
    )
    markers = Counter(marker for result in results for marker in result.markers)
    return {
        "contract_version": CONTRACT_VERSION,
        "status": status,
        "reason": None
        if commits_any
        else "No repository history could be read; every AI-attribution figure is not available.",
        "since": since,
        "until": until,
        "time_basis": "UTC committer timestamps; merge commits excluded from the commit ratio.",
        "elapsed_seconds": round(elapsed, 1),
        "folder_selection_applied": folder_selection,
        "developer_breakdown": "included" if identify else "off",
        "commits": {
            **(_commit_ratio(totals) if commits_any else ratio("commits", None, None, None)),
            **_commit_extras(totals),
        },
        "code_at_head": {
            **_head_ratio(totals, lines_any),
            **_head_extras(totals, lines_any),
        },
        "lines_added": _added_ratio(totals, added_any),
        "pull_requests": _pull_requests(None),
        "languages": [
            {
                "language": language,
                "code_at_head": _head_ratio(languages[language].counts, lines_any),
                "lines_added": _added_ratio(languages[language].counts, added_any),
            }
            for language in sorted(languages)
        ],
        "developers": _developer_rows(developers, labels, lines_any) if identify else [],
        "repositories": repositories,
        "repository_markers": [
            {"id": marker, "label": label, "repositories": markers[marker]}
            for marker, label, _names in MARKERS
            if markers[marker]
        ],
        "thresholds": {
            "minimum_classified_lines": MIN_CLASSIFIED_LINES,
            "minimum_authoring_commits": MIN_AUTHORING_COMMITS,
        },
        "limits": {
            "commits_per_repository": commit_limit,
            "files_per_repository": file_limit,
            "lines_per_repository": LINE_LIMIT,
            "seconds_per_git_read": LOG_SECONDS,
            "seconds_per_file": FILE_SECONDS,
            "seconds_total": total_seconds,
        },
        "methodology": _methodology(),
        "limitations": _limitations(since, until),
    }


def with_pull_requests(block: dict[str, Any], hosted: Mapping[str, Any] | None) -> dict[str, Any]:
    """Merge the pull-request ratio from the hosted evidence (``insights.hosted``)."""
    block["pull_requests"] = _pull_requests(hosted)
    return block


def failed_ai_attribution(since: str | None, until: str | None, reason: str) -> dict[str, Any]:
    """The block when collection itself failed: every figure is unavailable."""
    block = _block(
        [],
        {},
        {},
        {},
        since=since,
        until=until,
        identify=False,
        commit_limit=COMMIT_LIMIT,
        file_limit=FILE_LIMIT,
        total_seconds=TOTAL_SECONDS,
        folder_selection=False,
        elapsed=0.0,
    )
    block["status"] = "failed"
    block["reason"] = reason
    return block


def relative_posix(path: str) -> str | None:
    """A portable relative path, or None for anything unusual."""
    if not path or len(path) > 4_096 or "\\" in path or "\0" in path:
        return None
    pure = PurePosixPath(path)
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in path.split("/")):
        return None
    return pure.as_posix()


def source_classifier(
    excludes: Sequence[str] = (),
    excluded_paths: Sequence[str] = (),
    metric_file: Callable[[str], bool] | None = None,
) -> PathClassifier:
    """In-scope team source code only: the same rules as line rework, plus checked folders."""
    from codespyglass.analyzers.inventory import FileInventory
    from codespyglass.analyzers.notebook import is_notebook_path
    from codespyglass.discovery import detect_language, is_excluded_path
    from codespyglass.file_classification import classify_file, counts_as_team_code
    from codespyglass.languages.source_origin import is_declared_vendored

    patterns = tuple(excludes)
    cache: dict[str, str | None] = {}

    def classify(path: str) -> str | None:
        if path in cache:
            return cache[path]
        if len(cache) >= 65_536:
            cache.clear()
        safe = relative_posix(path)
        language = None
        if (
            safe is not None
            and not is_excluded_path(safe, patterns)
            and not any(
                parent == "." or safe == parent or safe.startswith(parent + "/")
                for parent in excluded_paths
            )
            and not is_declared_vendored(safe)
            and counts_as_team_code(safe)
            and (metric_file is None or metric_file(safe))
        ):
            selected = classify_file(FileInventory(safe, detect_language(safe), 0, 0, 0, 0))
            if selected.category == "source_code" and not is_notebook_path(safe):
                language = selected.file_format
        cache[path] = language
        return language

    return classify


def roster_identify(records: Sequence[Mapping[str, Any]]) -> Identify:
    """Map recorded author pairs to the developer report's (id, label), in memory only."""
    roster: dict[tuple[str, str], tuple[str, str]] = {}
    for record in records:
        identifier, label = record.get("id"), record.get("label")
        if not isinstance(identifier, str) or not isinstance(label, str):
            continue
        pairs = [(record.get("name"), record.get("email"))]
        pairs.extend(
            (alias.get("name"), alias.get("email"))
            for alias in record.get("aliases") or []
            if isinstance(alias, Mapping)
        )
        for name, email in pairs:
            if isinstance(name, str) and isinstance(email, str):
                roster[(name.strip().casefold(), email.strip().casefold())] = (identifier, label)

    def identify(name: str, email: str) -> tuple[str, str] | None:
        return roster.get((name.strip().casefold(), email.strip().casefold()))

    return identify


def collect_for_scan(
    root: Path,
    repositories: Sequence[str],
    *,
    classify: PathClassifier,
    identify: Identify | None,
    since: str | None,
    until: str | None,
    folder_selection: bool,
) -> dict[str, Any]:
    """Scan glue: resolve repositories inside ``root`` and run the bounded collection."""
    from codespyglass.repository_activity import (
        GIT_TIMEOUT_SECONDS,
        MAX_GIT_OUTPUT_BYTES,
        _git,
        _GitResult,
        _repository_path,
    )

    root = root.resolve()
    targets = []
    for index, requested in enumerate(sorted(set(repositories)), 1):
        directory, relative = _repository_path(root, requested, index)
        if directory is None or relative_posix(relative) is None and relative != ".":
            targets.append(
                RepositoryTarget(
                    relative if relative_posix(relative) else f"unavailable-{index}",
                    None,
                    "The repository is unavailable or outside the scan boundary.",
                )
            )
            continue
        marker = directory / ".git"
        if marker.is_symlink() or not (marker.is_dir() or marker.is_file()):
            targets.append(
                RepositoryTarget(relative, None, "No Git worktree marker exists at this folder.")
            )
            continue
        targets.append(RepositoryTarget(relative, directory))

    def run_for(directory: Path, deadline: float) -> GitRunner:
        def run(*args: str) -> Any:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return _GitResult(None, reason="The AI-attribution time budget was exhausted.")
            return _git(
                directory,
                *args,
                timeout=min(GIT_TIMEOUT_SECONDS, remaining),
                max_output_bytes=MAX_GIT_OUTPUT_BYTES,
            )

        return run

    return collect_ai_attribution(
        targets,
        classify=classify,
        run_for=run_for,
        identify=identify,
        since=since,
        until=until,
        folder_selection=folder_selection,
    )
