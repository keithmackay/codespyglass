"""Rust inline `#[cfg(test)]` modules count as test code (#225)."""

from __future__ import annotations

import time

from codespyglass.analyzers.rust_tests import rust_test_lines
from codespyglass.analyzers.secret_scan import SecretMatch, scan_secret_lines, secret_rules
from codespyglass.insights.brief import delivery_signals, shop_profile
from codespyglass.insights.thresholds import default_thresholds

SALT = b"fixed-test-salt"
# Built at run time so the test source holds no credential-shaped URL.
PROXY = "http://" + "alice" + ":" + "s3cret" + "@corp.proxy:3128"


def _scan(source: str, path: str = "crates/http_proxy/src/proxy/upstream.rs") -> list[SecretMatch]:
    return scan_secret_lines(source.split("\n"), path, rules=secret_rules(), salt=SALT)


def _url_matches(source: str, path: str = "crates/http_proxy/src/proxy/upstream.rs") -> list:
    return [m for m in _scan(source, path) if m.rule_id == "SECRET-URL-CREDENTIALS-001"]


PRODUCTION = f'pub fn default_proxy() -> &\'static str {{\n    "{PROXY}"\n}}\n'

MODULE = f"""pub fn parse(url: &str) -> Proxy {{
    let close = '}}';
    let open = "{{ not a brace";
    Proxy::new(url)
}}

#[cfg(test)]
mod tests {{
    use super::*;

    // a stray }} in a comment
    #[test]
    fn parses_credentials() {{
        let raw = r#"{{"x": "}}"}}"#;
        let p = parse("{PROXY}");
        assert_eq!(p.user(), "alice");
    }}
}}
"""


def test_credentials_inside_cfg_test_module_are_test_fixtures() -> None:
    [match] = _url_matches(MODULE)
    assert match.test_or_example is True
    assert match.live_looking is False


def test_credentials_in_production_rust_code_stay_live() -> None:
    [match] = _url_matches(PRODUCTION)
    assert match.test_or_example is False
    assert match.live_looking is True


def test_code_after_the_test_module_is_production_again() -> None:
    source = MODULE + "\n" + PRODUCTION
    first, second = _url_matches(source)
    assert first.test_or_example is True
    assert second.test_or_example is False


def test_lone_test_function_and_tokio_test() -> None:
    source = (
        "fn real() {}\n"
        "#[tokio::test]\n"
        "async fn connects() {\n"
        f'    connect("{PROXY}").await;\n'
        "}\n"
        f'const URL: &str = "{PROXY}";\n'
    )
    inside, outside = _url_matches(source)
    assert inside.test_or_example is True
    assert outside.test_or_example is False


def test_cfg_not_test_is_production() -> None:
    source = f'#[cfg(not(test))]\nmod live {{\n    const URL: &str = "{PROXY}";\n}}\n'
    [match] = _url_matches(source)
    assert match.test_or_example is False


def test_cfg_any_test_counts_and_external_module_marks_one_line() -> None:
    lines = [
        "#[cfg(test)]",
        "mod tests;",
        "pub fn real() {}",
        '#[cfg(any(test, feature = "fixtures"))]',
        "pub mod fixtures {",
        "    pub const A: u8 = 1;",
        "}",
    ]
    assert rust_test_lines(lines) == frozenset({0, 1, 3, 4, 5, 6})


def test_attribute_in_a_string_or_comment_is_ignored() -> None:
    lines = [
        'const DOC: &str = "#[cfg(test)] mod tests {";',
        "// #[test] fn shown_in_docs() {",
        "pub fn real() {",
        "}",
    ]
    assert rust_test_lines(lines) == frozenset()


def test_lifetimes_do_not_open_char_literals() -> None:
    lines = [
        "#[cfg(test)]",
        "mod tests {",
        "    fn f<'a>(x: &'a str) -> &'a str { x }",
        "}",
        "pub fn real() {}",
    ]
    assert rust_test_lines(lines) == frozenset({0, 1, 2, 3})


def test_non_rust_files_are_unchanged() -> None:
    source = f'# #[cfg(test)]\nmod tests {{\nURL = "{PROXY}"\n}}\n'
    [match] = _url_matches(source, "src/app.py")
    assert match.test_or_example is False


def test_history_hunks_are_not_judged_inline() -> None:
    lines = MODULE.split("\n")
    numbers = list(range(1, len(lines) + 1))
    matches = scan_secret_lines(
        lines,
        "src/lib.rs",
        rules=secret_rules(),
        salt=SALT,
        source="history",
        line_numbers=numbers,
    )
    assert all(m.test_or_example is False for m in matches)


def test_scan_is_linear_on_many_test_attributes() -> None:
    lines = ["#[test]", "fn t() {", "    let x = '{';", "}"] * 5000
    started = time.monotonic()
    marked = rust_test_lines(lines)
    assert time.monotonic() - started < 5
    assert len(marked) == len(lines)


def _testing_levels(rust: int, share: float = 0.08) -> list[int]:
    tests = {"source_commits": 100, "share": share, "rust_source_commits": rust}
    signals = delivery_signals({"aggregate": {"test_discipline": tests}}, None)
    return [s.level for s in signals if s.area == "testing"]


def test_rust_dominant_history_is_not_graded_down_for_low_test_share() -> None:
    assert _testing_levels(rust=90) == []
    assert _testing_levels(rust=90, share=0.2) == []
    assert _testing_levels(rust=90, share=0.7) == [5]


def test_mostly_non_rust_history_keeps_the_low_share_grades() -> None:
    assert _testing_levels(rust=10) == [2]
    assert _testing_levels(rust=0, share=0.2) == [3]
    limit = default_thresholds().number("tests.inline_language_share")
    assert _testing_levels(rust=int(limit * 100) - 1) == [2]
    assert _testing_levels(rust=int(limit * 100)) == []


def test_tile_explains_the_inline_test_caveat() -> None:
    tests = {"source_commits": 100, "share": 0.08, "rust_source_commits": 90}
    tiles = shop_profile({"aggregate": {"test_discipline": tests}}, None)
    [tile] = [t for t in tiles if t.get("id") == "tests" or t.get("identifier") == "tests"]
    text = " ".join(str(value) for value in tile.values())
    assert "#[cfg(test)]" in text
    assert "neutral" in tile.values()


def test_attribute_on_a_field_arm_or_parameter_marks_nothing() -> None:
    lines = [
        "fn url(env: Env) -> &'static str {",
        "    match env {",
        "        #[cfg(test)]",
        '        Env::Test => "memory",',
        '        Env::Prod => "live",',
        "    }",
        "}",
        "fn config() -> Config {",
        "    Config {",
        "        #[cfg(test)]",
        "        mock: true,",
        '        url: "live",',
        "    }",
        "}",
        "pub fn connect(#[cfg(test)] _m: Mock, pool: Pool) {",
        '    pool.open("live");',
        "}",
    ]
    assert rust_test_lines(lines) == frozenset()


def test_unbalanced_or_unterminated_items_are_linear_and_mark_nothing() -> None:
    started = time.monotonic()
    assert rust_test_lines(["#[test]"] * 20000) == frozenset()
    assert rust_test_lines(["#[test]", "fn t() {"] * 10000) == frozenset()
    assert time.monotonic() - started < 5
    lines = ["#[cfg(test)]", "mod t {", "    fn a() {", "}", 'fn prod() { "live" }']
    assert rust_test_lines(lines) == frozenset()


def test_quoted_feature_names_are_not_test_cfgs() -> None:
    lines = [
        '#[cfg(all(feature = "test-utils", unix))]',
        "pub mod utils {",
        "}",
        '#[cfg(any(feature = "integration-test"))]',
        "pub fn shipped() {}",
    ]
    assert rust_test_lines(lines) == frozenset()


def test_file_level_cfg_test_marks_the_whole_file() -> None:
    lines = ["//! Test helpers.", "#![cfg(test)]", "", "pub fn helper() {}"]
    assert rust_test_lines(lines) == frozenset(range(4))


def test_c_raw_strings_are_skipped() -> None:
    lines = ["#[test]", "fn t() {", '    let s = cr#"}"#;', "}", "fn prod() {}"]
    assert rust_test_lines(lines) == frozenset({0, 1, 2, 3})


def test_blank_runs_after_item_modifiers_stay_linear() -> None:
    started = time.monotonic()
    for modifier in ("extern", "pub", "async", 'extern "C"', "unsafe"):
        rust_test_lines(["#[test]", modifier + " " * 40000])
    assert time.monotonic() - started < 5


def test_union_field_is_not_an_item_but_items_still_are() -> None:
    lines = ["let c = Config {", "    #[cfg(test)]", "    union: true,", '    url: "live",', "};"]
    assert rust_test_lines(lines) == frozenset()
    items = [
        "#[cfg(test)]",
        "const fn helper() -> u8 { 1 }",
        "#[cfg(test)]",
        "union Bits { a: u8 }",
        "#[cfg(test)]",
        'pub(crate) unsafe extern "C" fn shim() {}',
        "fn prod() {}",
    ]
    assert rust_test_lines(items) == frozenset(range(6))


def test_crate_path_match_arm_does_not_hide_later_arms() -> None:
    lines = [
        "fn f(e: E) -> &'static str { match e {",
        "    #[cfg(test)]",
        '    crate::Env::Test => "x",',
        '    crate::Env::Prod => "live",',
        "} }",
        "fn g() {}",
    ]
    assert rust_test_lines(lines) == frozenset()
