"""Cross-language syntax boundaries and JS/TS security false-positive fixtures."""

import json
from dataclasses import asdict
from importlib import import_module
from pathlib import Path

import pytest

from codespyglass.languages.treesitter import parse_source

FIXTURES = Path(__file__).parents[1] / "fixtures" / "languages"


@pytest.mark.parametrize("language", ["javascript", "typescript"])
def test_javascript_typescript_conformance(language):
    directory = FIXTURES / language
    contract = json.loads((directory / "conformance.json").read_text(encoding="utf-8"))
    complexity = import_module(f"codespyglass.languages.{language}.complexity")
    security = import_module(f"codespyglass.languages.{language}.security")
    for case in contract["cases"]:
        fixture = directory / case["path"]
        source = fixture.read_bytes()
        if case["status"] == "partial":
            with pytest.raises(ValueError, match="source syntax unavailable"):
                parse_source(language, source, fixture.suffix)
            continue
        root = parse_source(language, source, fixture.suffix)
        functions = complexity.measure_functions(root, source)
        signals = security.find_signals(root, source)
        assert [asdict(value) for value in functions] == case["functions"], case["name"]
        assert [asdict(value) for value in signals] == case["security"], case["name"]
        assert "PRIVATE_SAMPLE" not in repr(functions) + repr(signals)


@pytest.mark.parametrize("language", ["javascript", "typescript"])
def test_nested_functions_and_class_initializers_are_separate(language):
    source = b"""function outer(a) {
  const inner = (b) => b ? 1 : 0;
  class Nested { field = a ? 1 : 0; method(b) { if (b) return 1; } }
  return inner(a);
}
"""
    root = parse_source(language, source)
    complexity = import_module(f"codespyglass.languages.{language}.complexity")
    functions = complexity.measure_functions(root, source)
    assert [(item.line, item.cyclomatic, item.nesting) for item in functions] == [
        (1, 1, 0),
        (2, 2, 1),
        (3, 2, 1),
    ]


@pytest.mark.parametrize("language", ["javascript", "typescript"])
def test_switch_else_if_logical_and_nullish_profile(language):
    source = b"""function choose(a, b) {
  if (a) return 1;
  else if (b) return 2;
  switch (a) { case 1: break; case 2: break; default: break; }
  return (a && b || a) ?? b?.value;
}
"""
    root = parse_source(language, source)
    complexity = import_module(f"codespyglass.languages.{language}.complexity")
    functions = complexity.measure_functions(root, source)
    assert len(functions) == 1
    assert functions[0].cyclomatic == 7
    assert functions[0].nesting == 1


@pytest.mark.parametrize("language,prefix", [("javascript", "JS"), ("typescript", "TS")])
def test_static_child_process_bindings_and_false_positives(language, prefix):
    source = b"""import * as ns from 'node:child_process';
import cp from 'child_process';
import { execSync as execute } from 'child_process';
const tools = require('child_process');
const {exec: run, execSync} = require('node:child_process');
ns.exec(value);
cp.execSync(value);
execute(value);
tools.exec(value);
run(value);
execSync(value);
unrelated.exec(value);
const literal = 'eval(value); cp.exec(value)';
// eval(value); cp.exec(value);
obj.eval(value);
obj.Function(value);
"""
    root = parse_source(language, source)
    security = import_module(f"codespyglass.languages.{language}.security")
    signals = security.find_signals(root, source)
    assert [(item.rule_id, item.line) for item in signals] == [
        (f"SEC-{prefix}-SHELL-001", line) for line in range(6, 12)
    ]


def test_typescript_declarations_and_conditional_types_are_not_executable():
    source = b"""declare function abstracted(value: string): number;
interface Shape { decide(value: boolean): number; }
type Maybe<T> = T extends string ? string : number;
const plain = (value: number): number => value;
"""
    root = parse_source("typescript", source)
    complexity = import_module("codespyglass.languages.typescript.complexity")
    functions = complexity.measure_functions(root, source)
    assert [asdict(item) for item in functions] == [
        {"line": 4, "end_line": 4, "cyclomatic": 1, "nesting": 0}
    ]


@pytest.mark.parametrize("language", ["javascript", "typescript"])
def test_suite_containers_are_not_measured_but_their_contents_are(language):
    source = b"""describe("x", () => {
  it("a", () => { if (a) b(); });
  function helper() { return 1; }
});
describe.only("x", function () {
  test("b", () => {});
});
describe.each(rows)("x", () => {
  it("c", () => {});
});
describe.skip.each(rows)("x", () => {
  context("y", () => {
    it("d", () => {});
  });
});
register("x", () => {
  run();
});
describe.custom("x", () => {});
api.describe("x", () => {});
"""
    root = parse_source(language, source)
    complexity = import_module(f"codespyglass.languages.{language}.complexity")
    functions = complexity.measure_functions(root, source)
    assert [(item.line, item.cyclomatic) for item in functions] == [
        (2, 2), (3, 1), (6, 1), (9, 1), (13, 1), (16, 1), (19, 1), (20, 1),
    ]  # fmt: skip
