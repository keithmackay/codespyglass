"""History readers stream ``git log``: output size never caps history, and a bound says
exactly what stopped a read and which window it covered.

Real temporary repositories for unchanged small-repository behaviour, and a fake Git
(see ``fake_git_log`` in conftest) for outputs far larger than the old 16 MiB capture
cap, deadlines and mid-stream failures. Nothing touches the network.
"""

import os
import subprocess
import time
import tracemalloc
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from codespyglass import developer_report, repository_activity, scan
from codespyglass.analyzers.git_history import analyze_git_history, history_window_message
from codespyglass.developer_report import _is_commit_header, collect_developer_report
from codespyglass.git_history_bounds import (
    analyzer_window,
    commit_limit_reason,
    deadline_label,
    stopped_reason,
)
from codespyglass.git_partial_clone import PARTIAL_CLONE_REASON
from codespyglass.git_stream import GitLogStream, StreamOutcome, stream_notes
from codespyglass.insights import delivery
from codespyglass.insights.delivery import collect_delivery_insights
from codespyglass.repository_activity import MAX_GIT_OUTPUT_BYTES, collect_repository_activity

COMMITS = 24
START = date(2025, 1, 1)
NEWEST = datetime(2026, 12, 18, 12, tzinfo=UTC)


def _git_ok(repo: Path, *args: str, env: dict[str, str] | None = None) -> None:
    completed = subprocess.run(
        ["git", "-C", str(repo), *args], check=False, capture_output=True, text=True, env=env
    )
    assert completed.returncode == 0, completed.stderr


def _day(index: int) -> str:
    return (START + timedelta(days=index)).isoformat()


@pytest.fixture(scope="module")
def repos(tmp_path_factory) -> SimpleNamespace:
    base = tmp_path_factory.mktemp("bounded-history")
    origin = base / "origin"
    origin.mkdir()
    _git_ok(origin, "init", "-q")
    _git_ok(origin, "config", "uploadpack.allowFilter", "true")
    for index in range(COMMITS):
        for slot in range(3):
            path = origin / f"src/module_{slot}/long_component_file_name_{slot}.py"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"value = {index}\n" * (index + 1))
        _git_ok(origin, "add", "-A")
        author = "Alice" if index % 2 else "Bob"
        stamp = f"{_day(index)}T12:00:00+00:00"
        environment = os.environ | {
            "GIT_AUTHOR_NAME": author,
            "GIT_AUTHOR_EMAIL": f"{author.lower()}@example.invalid",
            "GIT_COMMITTER_NAME": author,
            "GIT_COMMITTER_EMAIL": f"{author.lower()}@example.invalid",
            "GIT_AUTHOR_DATE": stamp,
            "GIT_COMMITTER_DATE": stamp,
        }
        _git_ok(origin, "commit", "-qm", f"feat: step {index}", env=environment)
    partial = base / "partial"
    subprocess.run(
        [
            "git",
            "clone",
            "-q",
            "--filter=blob:none",
            "--no-local",
            origin.resolve().as_uri(),
            str(partial),
        ],
        check=True,
        capture_output=True,
    )
    return SimpleNamespace(origin=origin.resolve(), partial=partial.resolve())


@pytest.fixture
def git_repo(tmp_path) -> Path:
    """A real one-commit worktree, so the short Git queries around the fake log pass."""
    _git_ok(tmp_path, "init", "-q")
    (tmp_path / "a.py").write_text("x = 1\n")
    _git_ok(tmp_path, "add", "a.py")
    environment = os.environ | {
        "GIT_AUTHOR_NAME": "Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "Fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
    }
    _git_ok(tmp_path, "commit", "-qm", "init", env=environment)
    return tmp_path.resolve()


def _stamp(index: int) -> str:
    return (NEWEST - timedelta(minutes=10 * index)).isoformat()


def _activity_record(index: int, files: int = 3) -> str:
    """One ``repository_activity`` record, as Git writes it."""
    header = (
        f"\0{index:040x}\x1fDev {index % 7}\x1fdev{index % 7}@example.invalid\x1f{_stamp(index)}"
    )
    lines = "".join(f"{slot + 1}\t0\tsrc/file_{slot}.py\n" for slot in range(files))
    return f"{header}\n\n{lines}\n"


# Generates many more bytes than the old 16 MiB capture cap, honouring --max-count as Git
# does, and records how many bytes it wrote.
_GENERATOR = """
import datetime
limit = next(int(a.split("=", 1)[1]) for a in args if a.startswith("--max-count="))
newest = datetime.datetime(2026, 12, 18, 12, tzinfo=datetime.timezone.utc)
out, written = sys.stdout.buffer, 0
body = "".join(LINE.format(i=i) for i in range(FILES)).encode()
for n in range(min(limit, AVAILABLE)):
    stamp = (newest - datetime.timedelta(minutes=10 * n)).isoformat()
    chunk = HEADER.format(n=n, m=n % 7, stamp=stamp).encode() + body + TAIL
    out.write(chunk)
    written += len(chunk)
open(SIZE_FILE, "w").write(str(written))
"""


def _generator(size_file: Path, *, header: str, line: str, tail: bytes, files: int) -> str:
    return (
        f"HEADER = {header!r}\nLINE = {line!r}\nTAIL = {tail!r}\nFILES = {files}\n"
        f"AVAILABLE = 10_500\nSIZE_FILE = {str(size_file)!r}\n" + _GENERATOR
    )


def _limit_reason(commits: int) -> str:
    first = (NEWEST - timedelta(minutes=10 * (commits - 1))).date().isoformat()
    return (
        f"The 10,000-commit limit was reached: the newest {commits:,} commit(s) "
        f"({first} to {NEWEST.date().isoformat()}) were read and older history was not; "
        "counts cover the observed sample."
    )


# --- wording -------------------------------------------------------------------------


def test_reasons_name_the_bound_and_the_window_covered():
    timed_out = StreamOutcome(timed_out=True)
    assert stopped_reason(
        timed_out,
        2500,
        "2026-09-01T10:00:00Z",
        "2026-12-18T09:00:00Z",
        commit_limit=10_000,
        deadline="the 60-second Git command time limit",
        since="2026-01-01",
    ) == (
        "Only the newest 2,500 commit(s) (2026-09-01 to 2026-12-18) were read; the 60-second "
        "Git command time limit was reached before the requested history (up to 10,000 "
        "commits since 2026-01-01) was read."
    )
    failed = StreamOutcome(returncode=128, category="Git reported corrupt objects")
    assert stopped_reason(failed, 0, None, None, commit_limit=10, deadline="x") == (
        "No complete commit could be read; Git stopped with an error (Git reported corrupt "
        "objects) before the requested history (up to 10 commits) was read."
    )
    assert (
        stopped_reason(StreamOutcome(returncode=0), 5, None, None, commit_limit=10, deadline="x")
        is None
    )
    assert commit_limit_reason(
        10_000,
        "2026-11-23T00:00:00Z",
        "2026-12-18T00:00:00Z",
        commit_limit=10_000,
        until="2026-12-18",
    ) == (
        "The 10,000-commit limit was reached: the newest 10,000 commit(s) (2026-11-23 to "
        "2026-12-18) were read and older history in the requested window was not; counts "
        "cover the observed sample."
    )
    assert deadline_label(60.0, 60.0, 120.0) == "the 60-second Git command time limit"
    assert deadline_label(12.5, 60.0, 120.0) == "the 120-second total collection time budget"
    assert analyzer_window(None, None, None, commit_limit=10) == "No history window was measured."
    assert (
        analyzer_window(10_000, "2026-11-23", "2026-12-18", commit_limit=10_000, limit_reached=True)
        == "History read: 10,000 commit(s) (2026-11-23 to 2026-12-18), stopped at the 10,000-commit limit."
    )


def test_developer_header_ignores_object_id_shaped_paths():
    sha, other = "a" * 40, "b" * 40
    meta = f":100644 100644 {'1' * 40} {'2' * 40} M"
    text = (
        f"\x00{sha}\x00n\x00e\x002025-01-01T00:00:00+00:00\x00\x00\n{meta}\x00{other}\x00"
        f"\x00{other}\x00n\x00e\x002025"
    )
    tokens = text.split("\0")
    previous = [None, *tokens[:-1]]
    starts = [
        index for index, token in enumerate(tokens) if _is_commit_header(previous[index], token)
    ]
    assert [tokens[index] for index in starts] == [sha, other]
    assert starts[1] == len(tokens) - 4


# --- small repositories are unchanged ---------------------------------------------------


@pytest.mark.parametrize("which", ["origin", "partial"])
def test_small_repositories_still_read_their_whole_history(repos, which):
    root = getattr(repos, which)
    (record,) = collect_repository_activity(root, ["."]).repositories
    assert record.commits == COMMITS and record.file_change_entries == 3 * COMMITS
    assert record.first_commit_at.startswith(_day(0))
    assert record.last_commit_at.startswith(_day(COMMITS - 1))
    if which == "origin":
        assert record.status == "completed" and record.reason is None
    else:
        assert record.reason == PARTIAL_CLONE_REASON
    report = collect_developer_report(root, ["."]).report
    (developer_record,) = report["repositories"]
    assert developer_record["commits"] == report["totals"]["commits"] == COMMITS
    assert developer_record["file_change_entries"] == 3 * COMMITS
    assert developer_record["first_commit_at"].startswith(_day(0))
    assert developer_record["last_commit_at"].startswith(_day(COMMITS - 1))
    assert (developer_record["reason"] is None) is (which == "origin")
    insights = collect_delivery_insights(root, ["."]).report
    assert insights["aggregate"]["commits"] == COMMITS
    assert (insights["repositories"][0]["status"] == "completed") is (which == "origin")


def test_analyzer_statuses_report_comparable_windows(repos):
    window = f"{COMMITS} commit(s) ({_day(0)} to {_day(COMMITS - 1)})"
    findings, _ = analyze_git_history(repos.origin)
    assert history_window_message(findings) == f"History read: {window}."
    activity = collect_repository_activity(repos.origin, ["."])
    assert scan._activity_window(activity) == f" Root repository history read: {window}."
    developers = collect_developer_report(repos.origin, ["."]).report
    assert scan._developer_window(developers) == f" Root repository history read: {window}."


# --- far more than 16 MiB of numstat output -----------------------------------------


def test_repository_activity_aggregates_more_than_16_mib_up_to_the_commit_limit(
    git_repo, fake_git_log, tmp_path
):
    size = tmp_path / "written"
    calls = fake_git_log(
        script=_generator(
            size,
            header="\0{n:040x}\x1fDev {n}\x1fdev@example.invalid\x1f{stamp}\n\n",
            line="{i}\t1\tsrc/module_{i:02d}/component_file_{i:04d}.py\n",
            tail=b"\n",
            files=60,
        )
    )
    (record,) = collect_repository_activity(git_repo, ["."]).repositories
    assert int(size.read_text()) > MAX_GIT_OUTPUT_BYTES
    assert "--max-count=10000" in calls[0] and "--numstat" in calls[0]
    assert record.commits == 10_000 and record.file_change_entries == 600_000
    assert record.commit_limit_reached and record.status == "partial"
    assert record.reason == _limit_reason(10_000)
    assert record.last_commit_at == NEWEST.isoformat().replace("+00:00", "Z")


def test_developer_report_aggregates_more_than_16_mib_up_to_the_commit_limit(
    git_repo, fake_git_log, tmp_path
):
    size = tmp_path / "written"
    fake_git_log(
        script=_generator(
            size,
            header="\0{n:040x}\0Dev {m}\0dev{m}@example.invalid\0{stamp}\0\0\n",
            line="{i}\t1\tsrc/module_{i:02d}/a_much_longer_component_file_name_{i:04d}.py\0",
            tail=b"",
            files=30,
        )
    )
    # The fake Git serves this numstat stream to every log call; rework reads its own.
    report = collect_developer_report(git_repo, ["."], rework=False).report
    (record,) = report["repositories"]
    assert int(size.read_text()) > MAX_GIT_OUTPUT_BYTES
    assert record["commits"] == report["totals"]["commits"] == 10_000
    assert record["file_change_entries"] == 300_000
    assert record["commit_limit_reached"] is True
    assert record["reason"] == _limit_reason(10_000)


# --- the deadline stops the read with a precise reason --------------------------------


def test_deadline_keeps_whole_commits_and_names_the_limit(git_repo, fake_git_log, monkeypatch):
    monkeypatch.setattr(repository_activity, "HISTORY_TIMEOUT_SECONDS", 1.0)
    fake_git_log("".join(_activity_record(index) for index in range(5)), linger=30)
    started = time.monotonic()
    (record,) = collect_repository_activity(git_repo, ["."]).repositories
    assert time.monotonic() - started < 15  # Git was killed, not waited for.
    # The fifth record is not proven complete until Git writes more or exits.
    assert record.commits == 4 and record.file_change_entries == 12
    assert record.status == "partial"
    assert record.reason == (
        f"Only the newest 4 commit(s) ({_stamp(3)[:10]} to {_stamp(0)[:10]}) were read; "
        "the 1-second Git command time limit was reached before the requested history "
        "(up to 10,000 commits) was read."
    )


def test_deadline_before_any_whole_commit_is_unavailable(git_repo, fake_git_log, monkeypatch):
    monkeypatch.setattr(repository_activity, "HISTORY_TIMEOUT_SECONDS", 1.0)
    fake_git_log(_activity_record(0), linger=30)
    (record,) = collect_repository_activity(git_repo, ["."], since="2026-01-01").repositories
    assert record.commits is None
    assert record.reason == (
        "No complete commit could be read; the 1-second Git command time limit was reached "
        "before the requested history (up to 10,000 commits since 2026-01-01) was read."
    )


def test_developer_and_delivery_deadlines_name_the_window(git_repo, fake_git_log, monkeypatch):
    monkeypatch.setattr(developer_report, "HISTORY_TIMEOUT_SECONDS", 1.0)
    header = "\0{sha}\0Dev\0dev@example.invalid\0{stamp}\0\0\n1\t0\ta.py\0"
    fake_git_log(
        "".join(header.format(sha=f"{n:040x}", stamp=_stamp(n)) for n in range(3)), linger=30
    )
    # The fake Git lingers for every log call; rework's own read is not under test here.
    (record,) = collect_developer_report(git_repo, ["."], rework=False).report["repositories"]
    assert record["commits"] == 2
    assert record["reason"].startswith(
        f"Only the newest 2 commit(s) ({_stamp(1)[:10]} to {_stamp(0)[:10]}) were read; "
        "the 1-second Git command time limit was reached"
    )

    monkeypatch.setattr(delivery, "GIT_TIMEOUT_SECONDS", 1.0)
    line = "\x1e{sha}\x1f\x1f{stamp}\x1f{epoch}\x1fdev@example.invalid\x1ffix: thing\x1f\n\n1\t0\ta.py\n"
    fake_git_log(
        "".join(
            line.format(
                sha=f"{n:040x}",
                stamp=_stamp(n),
                epoch=int((NEWEST - timedelta(minutes=10 * n)).timestamp()),
            )
            for n in range(3)
        ),
        linger=30,
    )
    (repository,) = collect_delivery_insights(git_repo, ["."]).report["repositories"]
    assert repository["status"] == "partial"
    assert repository["reason"].startswith(
        f"Only the newest 2 commit(s) ({_stamp(1)[:10]} to {_stamp(0)[:10]}) were read; "
        "the 1-second Git command time limit was reached"
    )


def test_git_error_mid_stream_keeps_the_whole_commits_read(git_repo, fake_git_log):
    fake_git_log(
        "".join(_activity_record(index) for index in range(3)),
        returncode=128,
        stderr="fatal: corrupt loose object\n",
    )
    (record,) = collect_repository_activity(git_repo, ["."]).repositories
    assert record.commits == 2
    assert record.reason == (
        f"Only the newest 2 commit(s) ({_stamp(1)[:10]} to {_stamp(0)[:10]}) were read; Git "
        "stopped with an error (Git reported corrupt objects) before the requested history "
        "(up to 10,000 commits) was read."
    )


# --- memory stays bounded -------------------------------------------------------------

_LARGE_STREAM = """
line = b"12\\t3\\tsrc/module/some_component_file_name.py\\n"
block = (b"\\0header\\n" + line * 99) * 40
for _ in range(24 * 1024 * 1024 // len(block) + 1):
    sys.stdout.buffer.write(block)
sys.stdout.buffer.write(b"x" * (3 * 1024 * 1024) + b"\\n")
sys.stdout.buffer.write(b"\\0header\\n" + line * 5_000)
"""


def test_stream_memory_is_bounded_by_record_not_output(tmp_path, fake_git_log):
    fake_git_log(script=_LARGE_STREAM)
    records = lines = 0
    last = None
    tracemalloc.start()
    try:
        with GitLogStream(
            tmp_path,
            ["log"],
            timeout=120,
            is_header=lambda _previous, token: token.startswith("\0"),
            max_record_tokens=1_000,
        ) as stream:
            for record in stream:
                records += 1
                lines += len(record.tokens)
                last = record
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    outcome = stream.outcome
    assert outcome.complete and records == outcome.records > 5_000
    assert lines > 500_000  # more than 24 MiB of lines streamed through
    # No whole-output buffer: peak traced memory is a few chunks and one record.
    assert peak < 4 * 1024 * 1024, peak
    # The 3 MiB line exceeded the line-size limit and was skipped, not buffered.
    assert outcome.overlong_tokens == 1
    # The last record kept 1,000 of its 5,001 lines and counted the rest.
    assert last is not None and len(last.tokens) == 1_000 and last.dropped_tokens == 4_001
    assert outcome.oversized_records == 1
    assert "1 very large commit(s) exceeded the per-commit detail limit (1,000 entries)" in (
        " ".join(stream_notes(outcome))
    )


def test_reader_that_stops_early_kills_git(tmp_path, fake_git_log):
    fake_git_log(_activity_record(0) * 3, linger=30)
    started = time.monotonic()
    with GitLogStream(
        tmp_path, ["log"], timeout=60, is_header=lambda _p, token: token.startswith("\0")
    ) as stream:
        for _record in stream:
            break
    assert time.monotonic() - started < 15
    assert stream.outcome.stopped_by_reader and stream.outcome.returncode is None
