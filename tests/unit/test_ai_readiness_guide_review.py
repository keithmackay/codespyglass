"""Opt-in LLM commentary on the agent guide, under the ai-review consent.

Every provider here is a stub: nothing in this file makes a network call or runs `claude`.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codespyglass.analyzers.ai_readiness import (
    analyze_ai_readiness,
    with_guide_review,
)
from codespyglass.analyzers.inventory import FileInventory, inventory_file
from codespyglass.discovery import discover_files
from codespyglass.insights import llm
from codespyglass.insights.enrich import InsightOptions
from codespyglass.insights.llm import LlmError, review_agent_guides
from codespyglass.renderers.ai_readiness import (
    render_ai_readiness_html,
    render_ai_readiness_markdown,
)
from codespyglass.renderers.markdown import _table_cell
from codespyglass.scan import write_scan

GUIDE_MARKER = "agent guide files of a repository"
PLANTED = "sk-live-PLANTED0123456789abcdefghijklmnopqrstuvwxyz"
CLARITY = "Clarity of the agent guide's prose"
GOOD_REVIEW = {
    "ratings": {"clarity": "Good", "currency": "adequate", "completeness": "poor"},
    "findings": ["The guide names the test command but not how to set up the environment."],
    "suggestions": ["Add a setup section that lists the install command."],
}
GUIDE = """# Agent guide

## Layout

- `src/app/` holds the application; `tests/` holds the tests.

## Commands

```
uv run pytest -q
uv run ruff check .
```
"""


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _items(root: Path) -> list[FileInventory]:
    return [
        inventory_file(entry.path, root)
        for entry in discover_files(root, include_hidden=True)
        if ".git" not in Path(entry.relative_path).parts
    ]


def _good_repo(root: Path) -> None:
    _write(root, "AGENTS.md", GUIDE)
    _write(root, "README.md", "# Demo\n\nRun `make test`.\n")
    for name in ("core", "api"):
        _write(root, f"src/app/{name}.py", "def run():\n    return 1\n")
        _write(root, f"tests/test_{name}.py", "def test_run():\n    assert True\n")
    _write(root, "uv.lock", "version = 1\n")


class StubProvider:
    name = "stub"
    model = "stub-model"

    def __init__(self, reply=None):
        self.reply = GOOD_REVIEW if reply is None else reply
        self.prompts: list[str] = []
        self.systems: list[str] = []

    def complete(self, system, prompt):
        self.systems.append(system)
        self.prompts.append(prompt)
        if GUIDE_MARKER not in prompt:
            return "{}"
        if isinstance(self.reply, BaseException):
            raise self.reply
        return self.reply if isinstance(self.reply, str) else json.dumps(self.reply)

    @property
    def guide_prompts(self):
        return [prompt for prompt in self.prompts if GUIDE_MARKER in prompt]


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "source"
    _good_repo(root)
    _write(root, "AGENTS.md", (root / "AGENTS.md").read_text() + f'\napi_key = "{PLANTED}"\n')
    return root


def _scan(tmp_path, root, monkeypatch, provider=None, name="report", excerpts=True, excludes=()):
    """A scan with ai-review on (stub provider) or off (provider None)."""

    def create(*_args, **_kwargs):
        assert provider is not None, "ai-review is off: no provider may be created"
        return provider

    def refuse(*_args, **_kwargs):
        raise AssertionError("ai-review is off: the guide review must not run")

    monkeypatch.setattr(llm, "create_provider", create)
    monkeypatch.setattr(
        llm, "review_agent_guides", refuse if provider is None else review_agent_guides
    )
    output = tmp_path / name
    write_scan(
        root,
        output,
        report_sections=("ai-readiness",),
        excludes=excludes,
        vulnerability_mode=None,
        insight_options=InsightOptions(
            delivery=False,
            llm_provider="claude-cli" if provider else None,
            llm_excerpts=excerpts,
        ),
    )
    return output, json.loads((output / "results.json").read_text())


def _scored(section):
    return {key: section[key] for key in ("score", "grade", "signals")} | {
        "improvements": [row for row in section["improvements"] if row.get("source") != "llm"]
    }


def test_ai_review_off_sends_nothing_and_leaves_the_block_as_before(tmp_path, monkeypatch):
    import codespyglass.scan as scan_module

    produced = []

    def spy(*args, **kwargs):
        produced.append(json.loads(json.dumps(analyze_ai_readiness(*args, **kwargs))))
        return produced[-1]

    monkeypatch.setattr(scan_module, "analyze_ai_readiness", spy)
    root = _repo(tmp_path)
    output, data = _scan(tmp_path, root, monkeypatch)

    # The stored block is exactly the deterministic analyzer's output, key for key.
    assert data["ai_readiness"] == produced[0]
    assert set(produced[0]) == {
        "contract_version", "score", "grade", "grade_scale", "signals", "improvements",
        "not_measured", "excluded_files", "limitations",
    }  # fmt: skip
    assert data["ai_readiness_contract_version"] == "1.0"
    assert "guide_review" not in data["ai_readiness"]
    assert "ai_readiness_guide_review" not in data["insights"]
    assert CLARITY in data["ai_readiness"]["not_measured"][-1]
    assert "LLM commentary" not in (output / "report.md").read_text()
    assert "LLM commentary" not in (output / "report.html").read_text()


def test_ai_review_on_adds_attributed_commentary_without_moving_the_grade(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    _, off = _scan(tmp_path, root, monkeypatch, name="off")
    provider = StubProvider()
    output, on = _scan(tmp_path, root, monkeypatch, provider, name="on")

    section = on["ai_readiness"]
    assert _scored(section) == _scored(off["ai_readiness"])
    assert on["ai_readiness_contract_version"] == section["contract_version"] == "1.1"
    review = section["guide_review"]
    assert review["status"] == "completed" and review["reason"] is None
    assert review["ratings"] == {"clarity": "good", "currency": "adequate", "completeness": "poor"}
    assert (review["provider"], review["model"]) == ("stub", "stub-model")
    assert review["prompt_version"] == llm.GUIDE_PROMPT_VERSION
    assert review["guides"] == review["guides_sent"] == ["AGENTS.md"]
    assert review["calls"] == 1 and review["characters_sent"] > 0
    assert "agent guide file(s)" in review["data_transfer"]
    assert not any(CLARITY in entry for entry in section["not_measured"])
    assert len(section["not_measured"]) == len(off["ai_readiness"]["not_measured"]) - 1
    suggestion = section["improvements"][-1]
    assert suggestion["source"] == "llm" and suggestion["points_available"] == 0
    assert suggestion["attribution"] == review["attribution"]
    assert "ai_readiness_guide_review" not in on["insights"]

    # Only the guide text is sent, under its own untrusted-data system prompt.
    (prompt,) = provider.guide_prompts
    assert "=== GUIDE: AGENTS.md ===" in prompt and "uv run pytest -q" in prompt
    assert "README" not in prompt and "def run" not in prompt
    assert llm.GUIDE_SYSTEM_PROMPT in provider.systems
    # The guide text itself is never stored or rendered.
    results = (output / "results.json").read_text()
    assert "uv run pytest -q" not in json.dumps(review)
    assert "holds the application" not in results

    markdown = (output / "report.md").read_text()
    html = (output / "report.html").read_text()
    for text in (markdown.replace("\\", ""), html):
        assert "Agent guidance: LLM commentary" in text
        assert "LLM commentary from stub (stub-model), prompt agent-guide-clarity/1" in text
        assert "Add a setup section" in text
    assert "Not scored" in markdown and "Clarity good; Currency adequate" in markdown


def test_planted_credential_in_agents_md_never_reaches_the_provider(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    provider = StubProvider()
    output, _ = _scan(tmp_path, root, monkeypatch, provider)

    (prompt,) = provider.guide_prompts
    assert "api_key = [redacted]" in prompt
    assert all(PLANTED not in sent for sent in provider.prompts)
    for artifact in ("results.json", "report.md", "report.html"):
        assert PLANTED not in (output / artifact).read_text()


def test_no_guide_file_sends_nothing_and_says_why(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    (root / "AGENTS.md").unlink()
    provider = StubProvider()
    _, data = _scan(tmp_path, root, monkeypatch, provider)

    review = data["ai_readiness"]["guide_review"]
    assert review["status"] == "no_input" and "No agent guide file was found" in review["reason"]
    assert provider.guide_prompts == [] and review["calls"] == 0
    assert "Nothing was sent" in review["data_transfer"]
    assert CLARITY in data["ai_readiness"]["not_measured"][-1]


def test_unreadable_guides_send_nothing(tmp_path):
    provider = StubProvider()
    review = review_agent_guides(
        provider, [("AGENTS.md", None), ("CLAUDE.md", " \n")], root=tmp_path, send_text=True
    )
    assert review["status"] == "no_input" and "could be read" in review["reason"]
    assert provider.prompts == []


@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        ("I would rather not.", "The model response was not a JSON object."),
        ("{not json}", "The model response was not valid JSON."),
        ({"ratings": {"clarity": "great"}}, "did not rate clarity, currency and completeness"),
        ({"verdict": "fine"}, "did not rate clarity, currency and completeness"),
        (LlmError("The model declined to answer this request."), "The model declined"),
        (LlmError("The model request timed out."), "The model request timed out."),
        (RuntimeError(f"socket said {PLANTED}"), "The model request failed (RuntimeError)."),
    ],
)
def test_malformed_refused_and_timed_out_replies_fail_with_a_sanitized_reason(
    tmp_path, reply, reason
):
    review = review_agent_guides(
        StubProvider(reply), [("AGENTS.md", "# Guide\n")], root=tmp_path, send_text=True
    )
    assert review["status"] == "failed" and reason in review["reason"]
    assert review["ratings"] is None and review["findings"] == review["suggestions"] == []
    assert PLANTED not in json.dumps(review)

    section = {"score": 80, "grade": "B", "signals": [], "improvements": [], "not_measured": []}
    section["not_measured"] = [f"{CLARITY} (needs an optional LLM pass)"]
    updated = with_guide_review(section, review)
    assert updated is not None and updated["not_measured"] == section["not_measured"]
    assert updated["improvements"] == [] and updated["score"] == 80


def test_failing_provider_does_not_crash_the_scan(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    provider = StubProvider(LlmError("The model request timed out."))
    output, data = _scan(tmp_path, root, monkeypatch, provider)

    assert data["insights"]["status"] == "completed"
    review = data["ai_readiness"]["guide_review"]
    assert review["status"] == "failed" and review["reason"] == "The model request timed out."
    assert "Not available: The model request timed out." in (output / "report.md").read_text()


def test_guide_text_is_capped_per_file_and_in_total(tmp_path):
    provider = StubProvider()
    big = "word " * 10_000
    review = review_agent_guides(
        provider,
        [(f"g{index}/AGENTS.md", big) for index in range(5)],
        root=tmp_path,
        send_text=True,
    )
    (prompt,) = provider.prompts
    assert (
        review["truncated"]
        == review["guides_sent"]
        == ["g0/AGENTS.md", "g1/AGENTS.md", "g2/AGENTS.md"]
    )
    assert len(prompt) < llm.GUIDE_TOTAL_CHARS + 3_000 <= llm.MAX_PROMPT_CHARS


def test_notes_that_copy_guide_text_are_dropped(tmp_path):
    guide = "Always run the full regression suite with make check before you open a pull request."
    reply = {**GOOD_REVIEW, "findings": [f"The guide says: {guide}", "Commands are clear."]}
    review = review_agent_guides(
        StubProvider(reply), [("AGENTS.md", guide)], root=tmp_path, send_text=True
    )
    assert review["findings"] == ["Commands are clear."]


def test_hostile_reply_is_escaped_in_html_and_markdown(tmp_path):
    hostile = '<script>alert("x")</script> | broken | ![img](http://evil)'
    reply = {**GOOD_REVIEW, "findings": [hostile], "suggestions": [hostile + " again"]}
    review = review_agent_guides(
        StubProvider(reply), [("AGENTS.md", "# Guide\n")], root=tmp_path, send_text=True
    )
    root = tmp_path / "repo"
    _good_repo(root)
    section = with_guide_review(analyze_ai_readiness(root, _items(root)), review)

    from codespyglass.renderers.html import _e

    html = render_ai_readiness_html(section, escape=_e)
    assert "<script>" not in html and "&lt;script&gt;" in html
    markdown = "\n".join(render_ai_readiness_markdown(section, cell=_table_cell))
    assert "<script>" not in markdown and "\\| broken \\|" in markdown
    # The unscored suggestion is shown in the commentary, not in the graded list.
    graded = markdown.split("### What would raise the grade")[1]
    assert "again" not in graded


def test_without_llm_excerpts_no_guide_text_is_sent(tmp_path, monkeypatch):
    # --llm alone has never sent file text; the guide review must not change that.
    root = _repo(tmp_path)
    provider = StubProvider()
    _, data = _scan(tmp_path, root, monkeypatch, provider=provider, excerpts=False)
    review = data["ai_readiness"]["guide_review"]
    assert review["status"] == "skipped_needs_excerpts"
    assert "--llm-excerpts" in review["reason"]
    assert review["guides_sent"] == [] and review["characters_sent"] == 0
    assert provider.guide_prompts == []
    assert all(PLANTED not in prompt for prompt in provider.prompts)
    assert not any(row.get("source") == "llm" for row in data["ai_readiness"]["improvements"])


def test_markdown_stripped_copies_of_guide_text_are_dropped(tmp_path):
    guide = (
        "Use `uv` for *every* install; run `make lint` then `make test`; keep **all** "
        "changes in `src/` and never edit `vendor/` by hand."
    )
    stripped = (
        "Use uv for every install; run make lint then make test; keep all changes in src/ "
        "and never edit vendor/ by hand."
    )
    reply = {**GOOD_REVIEW, "findings": [stripped, "Commands are clear."]}
    review = review_agent_guides(
        StubProvider(reply), [("AGENTS.md", guide)], root=tmp_path, send_text=True
    )
    assert review["findings"] == ["Commands are clear."]


def test_excluded_guides_are_never_sent(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    _write(root, ".github/copilot-instructions.md", "# Copilot\nSECRET_HIDDEN_GUIDE_MARKER\n")
    _write(root, ".cursorrules", "CURSOR_RULES_MARKER\n")
    provider = StubProvider()
    _, data = _scan(
        tmp_path,
        root,
        monkeypatch,
        provider=provider,
        excludes=(".github/**", ".cursorrules"),
    )
    review = data["ai_readiness"]["guide_review"]
    assert ".github/copilot-instructions.md" not in review["guides_sent"]
    assert ".cursorrules" not in review["guides_sent"]
    for prompt in provider.prompts:
        assert "SECRET_HIDDEN_GUIDE_MARKER" not in prompt
        assert "CURSOR_RULES_MARKER" not in prompt


def test_without_excludes_root_guides_are_sent(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    _write(root, ".github/copilot-instructions.md", "# Copilot\nHIDDEN_GUIDE_MARKER\n")
    provider = StubProvider()
    _, data = _scan(tmp_path, root, monkeypatch, provider=provider)
    assert ".github/copilot-instructions.md" in data["ai_readiness"]["guide_review"]["guides_sent"]
    assert any("HIDDEN_GUIDE_MARKER" in prompt for prompt in provider.guide_prompts)
