"""AI readiness: each signal on small fixture repositories, rendering, and scan wiring."""

from __future__ import annotations

import json
from pathlib import Path

from codespyglass.analyzers.ai_readiness import analyze_ai_readiness, grade_for
from codespyglass.analyzers.inventory import FileInventory, inventory_file
from codespyglass.discovery import discover_files
from codespyglass.languages.base import FunctionMetric
from codespyglass.languages.runner import SourceAnalysis
from codespyglass.renderers.ai_readiness import (
    render_ai_readiness_html,
    render_ai_readiness_markdown,
)
from codespyglass.scan import write_scan

GOOD_GUIDE = """# Agent guide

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
    _write(root, "AGENTS.md", GOOD_GUIDE)
    _write(root, "README.md", "# Demo\n\nRun `uv run pytest`.\n")
    _write(root, "docs/adr/0001-record.md", "# Decision\n")
    _write(root, "src/README.md", "# Source\n")
    for name in ("core", "api", "cli"):
        _write(root, f"src/app/{name}.py", "def run():\n    return 1\n")
        _write(root, f"tests/test_{name}.py", "def test_run():\n    assert True\n")
    _write(root, "uv.lock", "version = 1\n")
    _write(root, ".python-version", "3.12\n")
    _write(root, "Makefile", "test:\n\tuv run pytest\n")
    _write(root, ".github/workflows/ci.yml", "on: pull_request\n")
    _write(root, ".pre-commit-config.yaml", "repos: []\n")
    _write(root, "pyproject.toml", "[project]\nname = 'demo'\n\n[tool.ruff]\nline-length = 100\n")


def _poor_repo(root: Path) -> None:
    big = "x = 1\n" * 12_000  # ~72 KB, about 18k estimated tokens
    huge = "y = 2\n" * 40_000  # ~240 KB, about 60k estimated tokens
    _write(root, "big.py", big)
    _write(root, "huge.py", huge)
    _write(root, "small.py", "z = 3\n")


def _signals(section):
    return {signal["id"]: signal for signal in section["signals"]}


def test_good_repository_scores_high_with_every_guide_check(tmp_path):
    _good_repo(tmp_path)
    section = analyze_ai_readiness(tmp_path, _items(tmp_path))
    signals = _signals(section)
    assert signals["agent_guidance"]["status"] == "met"
    assert signals["file_size"]["status"] == "met"
    assert signals["tests"]["status"] == "met"
    assert signals["deterministic_setup"]["status"] == "met"
    assert signals["guard_rails"]["status"] == "met"
    assert signals["module_docs"]["status"] == "met"
    # No parsed functions were supplied: the signal is left out, not scored as zero.
    assert signals["function_size"]["status"] == "not_assessed"
    assert signals["function_size"]["points"] is None
    assert section["score"] == 100
    assert section["grade"] == "A"
    assert section["improvements"] == []


def test_poor_repository_grades_low_and_lists_files_to_split_first(tmp_path):
    _poor_repo(tmp_path)
    section = analyze_ai_readiness(tmp_path, _items(tmp_path))
    signals = _signals(section)
    assert signals["agent_guidance"]["status"] == "not_met"
    assert signals["file_size"]["status"] == "not_met"
    assert "1 over 50k tokens" in signals["file_size"]["measurement"]
    assert signals["guard_rails"]["points"] == 0
    assert section["grade"] == "F"
    actions = [row["action"] for row in section["improvements"]]
    assert (
        actions[0]
        == "Add an AGENTS.md that states the test, lint and build commands and the layout."
    )
    split = next(action for action in actions if action.startswith("Split"))
    assert split.index("huge.py") < split.index("big.py")
    assert "small.py" not in split
    points = [row["points_available"] for row in section["improvements"]]
    assert points == sorted(points, reverse=True)


def test_generated_and_vendored_files_are_left_out_of_size_and_layout(tmp_path):
    # Inventory rows as a scan with default-ignored folders admitted would record them.
    def row(path: str, size: int) -> FileInventory:
        return FileInventory(path, "Python", size // 6, 0, size // 6, size)

    items = [
        row("app.py", 6),
        row("vendor/lib/huge.py", 240_000),
        row("node_modules/pkg/index.js", 240_000),
        row("dist/bundle.min.js", 240_000),
        *(row(f"vendor/flat/m{index}.py", 6) for index in range(60)),
    ]
    section = analyze_ai_readiness(tmp_path, items)
    signals = _signals(section)
    assert signals["file_size"]["status"] == "met"
    assert "1 first-party source file(s)" in signals["file_size"]["measurement"]
    assert "vendor" not in signals["file_size"]["measurement"]
    assert signals["directory_layout"]["status"] == "met"
    assert section["excluded_files"] == 63


def test_guide_checks_flag_missing_paths_size_and_missing_commands(tmp_path):
    guide = "See `src/missing.py` and `src/app.py` and `GONE.md` and `os.path` and `origin/main`.\n"
    _write(tmp_path, "CLAUDE.md", guide + "filler " * 6_000)
    _write(tmp_path, "src/app.py", "a = 1\n")
    _write(tmp_path, "docs/elsewhere/NOTES.md", "notes\n")
    _write(tmp_path, "AGENTS.md", "Also read `NOTES.md`.\n")
    signal = _signals(analyze_ai_readiness(tmp_path, _items(tmp_path)))["agent_guidance"]
    assert signal["status"] == "partial"
    assert "2 referenced path(s) not found" in signal["measurement"]
    actions = " ".join(signal["actions"])
    assert "src/missing.py" in actions and "GONE.md" in actions
    # Module names, Git refs and bare names found elsewhere in the tree are not flagged.
    for not_a_path in ("os.path", "origin/main", "NOTES.md", "src/app.py"):
        assert not_a_path not in actions
    assert "Trim or split oversized agent guides: CLAUDE.md." in signal["actions"]
    assert "State the single test command in AGENTS.md." in signal["actions"]
    # The guide's own prose never reaches the result.
    assert "filler" not in json.dumps(signal)


def test_hidden_guides_are_found_without_hidden_file_inventory(tmp_path):
    _write(tmp_path, ".github/copilot-instructions.md", GOOD_GUIDE)
    _write(tmp_path, "src/app/main.py", "a = 1\n")
    items = [item for item in _items(tmp_path) if not item.path.startswith(".")]
    signal = _signals(analyze_ai_readiness(tmp_path, items))["agent_guidance"]
    assert ".github/copilot-instructions.md" in signal["measurement"]
    assert signal["status"] == "met"


def test_unreadable_or_binary_guides_do_not_fail_the_signal(tmp_path):
    (tmp_path / "AGENTS.md").write_bytes(b"\xff\xfe\x00 not text" * 10)
    _write(tmp_path, "a.py", "a = 1\n")
    _write(tmp_path, "CLAUDE.md", "x" * (600 * 1024))  # Over the read limit.
    signal = _signals(analyze_ai_readiness(tmp_path, _items(tmp_path)))["agent_guidance"]
    assert signal["status"] in {"partial", "not_met"}
    assert signal["points"] is not None
    assert "Trim or split oversized agent guides: CLAUDE.md." in signal["actions"]


def test_function_size_uses_first_party_parsed_functions_only(tmp_path):
    _write(tmp_path, "app.py", "a = 1\n")
    long_function = FunctionMetric(line=1, end_line=150, cyclomatic=3, nesting=1)
    short_function = FunctionMetric(line=1, end_line=10, cyclomatic=1, nesting=1)
    analyses = [
        SourceAnalysis(
            "app.py", "Python", "completed", "p", "1", [long_function, short_function], []
        ),
        SourceAnalysis(
            "vendor/x.py",
            "Python",
            "completed",
            "p",
            "1",
            [long_function] * 50,
            [],
            source_origin="vendor",
        ),
    ]
    signal = _signals(analyze_ai_readiness(tmp_path, _items(tmp_path), analyses))["function_size"]
    assert signal["measurement"].startswith("1 of 2 parsed function(s)")
    assert signal["status"] == "not_met"
    assert "app.py" in signal["actions"][0]


def test_empty_repository_is_not_graded_on_missing_evidence(tmp_path):
    section = analyze_ai_readiness(tmp_path, [])
    signals = _signals(section)
    assert signals["file_size"]["status"] == "not_assessed"
    assert signals["directory_layout"]["status"] == "not_assessed"
    assert section["score"] is not None  # Presence signals still apply.


def test_grade_boundaries():
    assert [grade_for(value) for value in (100, 85, 84.9, 70, 55, 40, 39)] == [
        "A",
        "A",
        "B",
        "B",
        "C",
        "D",
        "F",
    ]


def test_renderers_show_grade_breakdown_and_ranked_list(tmp_path):
    _poor_repo(tmp_path)
    section = analyze_ai_readiness(tmp_path, _items(tmp_path))
    markdown = "\n".join(render_ai_readiness_markdown(section, cell=lambda value: value))
    assert "## AI readiness" in markdown
    assert f"AI readiness grade {section['grade']} ({section['score']}/100)." in markdown
    assert "| Files fit in context | Not met |" in markdown
    assert "### What would raise the grade" in markdown
    assert "1. Add an AGENTS.md" in markdown
    html = render_ai_readiness_html(section, escape=lambda value: str(value))
    assert 'id="ai-readiness"' in html and "<ol><li>Add an AGENTS.md" in html
    assert render_ai_readiness_markdown(None, cell=str) == []
    assert render_ai_readiness_html({"signals": "bad"}, escape=str) == ""


def test_scan_writes_section_to_json_markdown_and_html(tmp_path):
    root = tmp_path / "source"
    _good_repo(root)
    output = tmp_path / "report"
    write_scan(root, output, report_sections=("ai-readiness",), vulnerability_mode=None)
    data = json.loads((output / "results.json").read_text())
    assert data["ai_readiness_contract_version"] == "1.1"
    assert data["ai_readiness"]["grade"] == "A"
    status = {row["name"]: row for row in data["analyzers"]}["ai_readiness"]
    assert status["status"] == "completed" and "grade A" in status["message"]
    # Function metrics come from the code-quality section, which was not selected.
    function_size = _signals(data["ai_readiness"])["function_size"]
    assert function_size["status"] == "not_assessed"
    assert "code-quality section" in function_size["measurement"]
    assert "## AI readiness" in (output / "report.md").read_text()
    assert 'id="ai-readiness"' in (output / "report.html").read_text()


def test_unselected_section_is_skipped(tmp_path):
    root = tmp_path / "source"
    _good_repo(root)
    output = tmp_path / "report"
    write_scan(root, output, report_sections=("documentation",), vulnerability_mode=None)
    data = json.loads((output / "results.json").read_text())
    assert "ai_readiness" not in data
    status = {row["name"]: row for row in data["analyzers"]}["ai_readiness"]
    assert status["status"] == "skipped"
    assert "## AI readiness" not in (output / "report.md").read_text()


def test_full_scan_feeds_parsed_functions_to_the_signal(tmp_path):
    root = tmp_path / "source"
    _good_repo(root)
    output = tmp_path / "report"
    write_scan(root, output, report_sections=("quality", "ai-readiness"), vulnerability_mode=None)
    data = json.loads((output / "results.json").read_text())
    function_size = _signals(data["ai_readiness"])["function_size"]
    assert function_size["status"] == "met"
    assert function_size["measurement"].startswith("0 of ")


def test_unchecked_folders_do_not_feed_the_signals(tmp_path):
    from codespyglass.folder_selection import FolderChoices

    root = tmp_path / "source"
    _good_repo(root)
    tangled = "def tangled(value):\n" + "    value += 1\n" * 120 + "    return value\n"
    _write(root, "src/legacy/old.py", tangled)

    def function_size(**kwargs):
        output = tmp_path / f"report-{len(kwargs)}"
        write_scan(
            root,
            output,
            report_sections=("quality", "ai-readiness"),
            vulnerability_mode=None,
            **kwargs,
        )
        data = json.loads((output / "results.json").read_text())
        return _signals(data["ai_readiness"])["function_size"]["measurement"]

    assert function_size().startswith("1 of ")
    unchecked = function_size(folder_choices=FolderChoices(exclude_folders=("src/legacy",)))
    assert unchecked.startswith("0 of ")


ANNOTATED = """class Box:
    def __init__(self, size: int) -> None:
        self.size = size

    @classmethod
    def make(cls, size: int) -> "Box":
        return cls(size)

    @staticmethod
    def zero(*values: int, **named: str) -> int:
        return 0


def area(width: float, height: float) -> float:
    return width * height
"""
UNANNOTATED = (
    "def area(width, height):\n    return width * height\n\n\ndef half(x: int):\n    return x / 2\n"
)


def _python_analysis(path: str) -> SourceAnalysis:
    function = FunctionMetric(line=1, end_line=2, cyclomatic=1, nesting=0)
    return SourceAnalysis(path, "python", "completed", "p", "1", [function], [])


def _typed(root: Path, paths=()):
    analyses = [_python_analysis(path) for path in paths]
    return _signals(analyze_ai_readiness(root, _items(root), analyses))["typed_code"]


def test_typed_code_counts_fully_annotated_python_functions(tmp_path):
    _write(tmp_path, "src/app/box.py", ANNOTATED)
    _write(tmp_path, "pyproject.toml", "[tool.mypy]\nstrict = true\n")
    signal = _typed(tmp_path, ["src/app/box.py"])
    assert signal["status"] == "met"
    assert "Python 100% (4 of 4 function(s) fully annotated)" in signal["measurement"]
    assert "mypy strict (pyproject.toml)" in signal["measurement"]
    assert signal["actions"] == []


def test_typed_code_ranks_unannotated_python_modules_and_asks_for_strict(tmp_path):
    _write(tmp_path, "src/app/box.py", ANNOTATED)
    _write(tmp_path, "src/app/math.py", UNANNOTATED)
    _write(tmp_path, "tests/test_math.py", UNANNOTATED)  # Test files are not counted.
    _write(tmp_path, "mypy.ini", "[mypy]\nwarn_unused_ignores = True\n")
    signal = _typed(tmp_path, ["src/app/box.py", "src/app/math.py", "tests/test_math.py"])
    assert signal["status"] == "partial"
    assert "Python 67% (4 of 6 function(s) fully annotated)" in signal["measurement"]
    assert "mypy not strict (mypy.ini)" in signal["measurement"]
    assert signal["actions"][0] == (
        "Add types in the modules with the lowest typed share: src/app/math.py (0%)."
    )
    assert "Run mypy or pyright in strict mode (strict = true)." in signal["actions"]
    section = analyze_ai_readiness(
        tmp_path, _items(tmp_path), [_python_analysis("src/app/math.py")]
    )
    assert any(row["signal"] == "typed_code" for row in section["improvements"])


def test_typed_code_is_not_assessed_without_parsed_python(tmp_path):
    _write(tmp_path, "src/app/math.py", UNANNOTATED)
    signal = _typed(tmp_path)
    assert signal["status"] == "not_assessed" and signal["points"] is None
    assert "code-quality section" in signal["measurement"]


def test_typed_code_measures_typescript_share_and_strictness(tmp_path):
    _write(tmp_path, "web/src/app.ts", "export const a: number = 1;\n")
    _write(tmp_path, "web/src/view.tsx", "export const b = 2;\n")
    _write(tmp_path, "web/legacy/old.js", "module.exports = 3;\n")
    _write(
        tmp_path, "web/tsconfig.json", '{\n  // comments are allowed\n  "compilerOptions": {}\n}\n'
    )
    loose = _typed(tmp_path)
    assert "JavaScript/TypeScript 67% (2 of 3 file(s) TypeScript)" in loose["measurement"]
    assert "not strict (web/tsconfig.json)" in loose["measurement"]
    assert 'Set "strict": true in tsconfig.json.' in loose["actions"]
    assert "web/legacy/ (0%)" in loose["actions"][0]
    assert "Python not assessed" not in loose["measurement"]
    _write(tmp_path, "web/tsconfig.json", '{"compilerOptions": {"strict": true}}\n')
    strict = _typed(tmp_path)
    assert "strict: true (web/tsconfig.json)" in strict["measurement"]
    assert not any("tsconfig" in action for action in strict["actions"])
    assert strict["points"] > loose["points"]


def test_typed_code_counts_static_languages_and_skips_vendored_code(tmp_path):
    _write(tmp_path, "cmd/main.go", "package main\n")
    _write(tmp_path, "node_modules/lib/index.js", "module.exports = 1;\n")
    signal = _typed(tmp_path)
    assert signal["status"] == "met"
    assert "Go 100% (1 of 1 file(s), statically typed)" in signal["measurement"]
    assert "JavaScript" not in signal["measurement"]


def test_typed_code_is_no_longer_listed_as_not_measured(tmp_path):
    section = analyze_ai_readiness(tmp_path, [])
    assert not any("typed code" in row.casefold() for row in section["not_measured"])
    assert section["contract_version"] == "1.1"


def test_untyped_javascript_earns_no_strictness_credit(tmp_path):
    _write(tmp_path, "web/app.js", "module.exports = 1;\n")
    _write(tmp_path, "web/types/app.d.ts", "export declare const a: number;\n")
    signal = _typed(tmp_path)
    assert signal["status"] == "not_met" and signal["points"] == 0
    assert "(0 of 1 file(s) TypeScript)" in signal["measurement"]  # The .d.ts stub is left out.
    assert 'Adopt TypeScript with "strict": true in tsconfig.json.' in signal["actions"]


def test_constructor_without_return_type_counts_as_annotated(tmp_path):
    _write(
        tmp_path,
        "src/app/box.py",
        "class Box:\n    def __init__(self, size: int):\n        self.size = size\n\n"
        "    def __init_subclass__(cls):\n        pass\n",
    )
    signal = _typed(tmp_path, ["src/app/box.py"])
    assert "Python 50% (1 of 2 function(s) fully annotated)" in signal["measurement"]


def test_strict_flags_ignore_override_tables_and_commented_options(tmp_path):
    _write(
        tmp_path,
        "pyproject.toml",
        "[tool.mypy]\nwarn_unused_ignores = true\n\n"
        '[[tool.mypy.overrides]]\nmodule = "x"\nstrict = true\n',
    )
    _write(tmp_path, "src/app/box.py", ANNOTATED)
    _write(tmp_path, "web/app.ts", "export const a: number = 1;\n")
    _write(tmp_path, "tsconfig.json", '{\n  "compilerOptions": {\n    // "strict": true,\n  }\n}\n')
    signal = _typed(tmp_path, ["src/app/box.py"])
    assert "mypy not strict (pyproject.toml)" in signal["measurement"]
    assert "not strict (tsconfig.json)" in signal["measurement"]
    assert signal["status"] == "partial"


def test_tsconfig_comment_stripping_keeps_strings_with_comment_markers(tmp_path):
    _write(tmp_path, "web/app.ts", "export const a: number = 1;\n")
    _write(
        tmp_path,
        "tsconfig.json",
        '{\n  "compilerOptions": {\n    "paths": { "@/*": ["./src/*"] },\n    "strict": true,\n'
        '    /* Bundler mode */\n    "outDir": "a//b", // "strict": false\n  }\n}\n',
    )
    signal = _typed(tmp_path)
    assert "strict: true (tsconfig.json)" in signal["measurement"]
    assert signal["status"] == "met"


def test_strictness_credit_is_weighted_by_file_count(tmp_path):
    for index in range(9):
        _write(tmp_path, f"src/app/m{index}.py", ANNOTATED)
    _write(tmp_path, "pyproject.toml", "[tool.mypy]\nstrict = true\n")
    _write(tmp_path, "web/tool.js", "module.exports = 1;\n")
    signal = _typed(tmp_path, [f"src/app/m{index}.py" for index in range(9)])
    # 9 Python files strict, 1 JavaScript file not: 0.8 * 0.9 + 0.2 * 0.9 of 10 points.
    assert signal["points"] == 9.0


def test_hostile_tsconfig_is_stripped_in_linear_time(tmp_path):
    import time

    from codespyglass.analyzers.typed_code import _strip_jsonc_comments

    for hostile in ('\\"' * 100_000, "/*" * 100_000):
        started = time.perf_counter()
        _strip_jsonc_comments(hostile)
        assert time.perf_counter() - started < 2  # Quadratic matching took minutes here.
