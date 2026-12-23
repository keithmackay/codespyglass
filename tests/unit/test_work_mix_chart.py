import re
from html.parser import HTMLParser

import pytest

from codespyglass.insights.llm import WORK_TYPES
from codespyglass.renderers.brief import render_brief
from codespyglass.renderers.work_mix import WORK_COLORS, clean_counts, render_work_mix, tenths

COUNTS = {"feature": 94, "fix": 23, "refactor": 0, "test": 5, "docs": 52, "chore": 16, "other": 9}


class _Audit(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack = []
        self.tags = []

    def handle_startendtag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag not in {"td", "th", "tr", "br", "meta", "p", "li", "i"}:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag in {"td", "th", "tr", "p", "li", "i"}:
            return
        assert self.stack and self.stack[-1] == tag
        self.stack.pop()


def _mix(**overrides):
    mix = {"commits_classified": 199, "counts": dict(COUNTS), "themes": ["Billing", "Search"]}
    mix.update(overrides)
    return mix


def _segments(html):
    audit = _Audit()
    audit.feed(html)
    return [a for t, a in audit.tags if t in {"path", "circle"} and "wm-seg" in a["class"]]


def _text(html):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


def test_palette_has_one_distinct_colour_per_work_type():
    assert list(WORK_COLORS) == list(WORK_TYPES)
    assert len(set(WORK_COLORS.values())) == len(WORK_TYPES)


def test_heading_uses_real_count_and_themes_are_relabelled():
    html = render_work_mix(_mix(commits_classified=200, counts={"fix": 200}))
    assert "Recent work, classified (most recent 200 commits)" in html
    assert "Recent themes" in html and "Themes:" not in html
    assert "<li>Billing</li>" in html


def test_one_segment_per_non_zero_category_with_fixed_colour():
    segs = _segments(render_work_mix(_mix()))
    assert [s["data-kind"] for s in segs] == [k for k in WORK_TYPES if COUNTS[k]]
    assert all(s["fill"] == WORK_COLORS[s["data-kind"]] for s in segs)
    # Same colour for a category whichever others are present.
    other = _segments(render_work_mix(_mix(counts={"fix": 3, "docs": 1})))
    assert {s["data-kind"]: s["fill"] for s in other} == {
        "fix": WORK_COLORS["fix"],
        "docs": WORK_COLORS["docs"],
    }


def test_single_category_draws_a_full_ring():
    html = render_work_mix(_mix(commits_classified=5, counts={"docs": 5}))
    segs = _segments(html)
    assert len(segs) == 1 and "wm-full" in segs[0]["class"]
    assert segs[0]["stroke"] == WORK_COLORS["docs"] and "<circle" in html
    assert "100.0%" in html


def test_zero_categories_are_listed_muted_in_the_key():
    html = render_work_mix(_mix())
    assert re.search(r'<tr class="wm-zero">.*?refactor.*?0.*?0\.0%', html)
    assert 'class="wm-sw wm-sw0"' in html


def test_key_counts_and_percentages_match_and_sum_to_100():
    html = render_work_mix(_mix(commits_classified=199))
    pcts = [float(p) for p in re.findall(r'class="num">([\d.]+)%', html)]
    assert round(sum(pcts), 1) == 100.0
    assert "47.2%" in html and ">94<" in html
    assert "199" in html.split("<svg")[1].split("</svg>")[0]


@pytest.mark.parametrize(
    "counts", [{"a": 1, "b": 1, "c": 1}, {"feature": 1, "fix": 1, "docs": 1}, {"fix": 7, "test": 3}]
)
def test_largest_remainder_rounding_sums_to_exactly_100(counts):
    clean = {k: v for k, v in counts.items()}
    assert sum(tenths(clean).values()) == 1000


def test_discrepancy_is_stated_and_chart_uses_classified_total():
    html = render_work_mix(_mix(commits_classified=200))
    assert "200 subjects sent; 199 classified." in html
    assert "(most recent 200 commits)" in html
    assert ">199<" in html
    assert "subjects sent" not in render_work_mix(_mix(commits_classified=199))
    assert "more than the" in render_work_mix(_mix(commits_classified=150))


def test_hostile_text_is_escaped_and_unknown_categories_ignored():
    mix = _mix(
        counts={**COUNTS, "<script>alert(1)</script>": 50},
        themes=["<img src=x onerror=1>", 5, ""],
    )
    html = render_work_mix(mix)
    assert "<script>" not in html and "<img" not in html
    assert "&lt;img src=x onerror=1&gt;" in html
    assert "alert" not in html
    assert ">199<" in html  # unknown category not counted
    _Audit().feed(html)


@pytest.mark.parametrize(
    "mix",
    [
        {"commits_classified": 10},
        {"commits_classified": 10, "counts": "nope"},
        {"commits_classified": 10, "counts": {}},
        {"commits_classified": 10, "counts": {k: 0 for k in WORK_TYPES}},
        {"commits_classified": 10, "counts": {"fix": -3, "docs": 1.5, "test": True, "x": 4}},
        {"commits_classified": "ten", "counts": None, "themes": "text"},
    ],
)
def test_malformed_data_gives_message_and_no_chart(mix):
    html = render_work_mix(mix)
    assert "<svg" not in html and "no usable classification" in html
    _Audit().feed(html)


def test_missing_or_empty_mix_renders_nothing():
    assert render_work_mix({}) == ""
    assert render_work_mix(None) == ""  # type: ignore[arg-type]


def test_tiny_slices_stay_visible_without_changing_key_values():
    html = render_work_mix(_mix(commits_classified=1001, counts={"feature": 1000, "fix": 1}))
    assert len(_segments(html)) == 2
    assert "0.1%" in html and "99.9%" in html


def test_svg_is_accessible_and_describes_breakdown_in_words():
    html = render_work_mix(_mix())
    assert 'role="img"' in html and 'aria-label="Recent work by commit type"' in html
    desc = re.search(r"<desc>(.*?)</desc>", html).group(1)
    assert "feature 94 (47.2%)" in desc and "refactor" not in desc
    assert "<table" in html and "<script" not in html


def test_clean_counts_keeps_only_known_non_negative_ints():
    assert clean_counts({"fix": 2, "docs": -1, "test": 1.0, "zzz": 3, "chore": True}) == {"fix": 2}


def test_brief_embeds_donut_in_ai_box_and_still_parses():
    insights = {
        "brief": {"status": "ok"},
        "llm": {"status": "completed", "provider": "p", "model": "m", "work_mix": _mix()},
    }
    rendered = render_brief(insights)
    assert "Recent work, classified (most recent 199 commits)" in rendered
    assert "wm-donut" in rendered
    HTMLParser().feed(rendered)


def test_each_slice_names_itself_for_hover_focus_and_click():
    html = render_work_mix(_mix(counts={"feature": 3, "fix": 1}))
    segs = _segments(html)
    assert [(s["data-label"], s["data-share"], s["tabindex"]) for s in segs] == [
        ("feature", "75.0%", "0"),
        ("fix", "25.0%", "0"),
    ]
    assert "<title>feature: 3 commits (75.0%)</title>" in html
    assert 'class="wm-c1"' in html and 'class="wm-c2"' in html


def test_single_category_ring_is_named_too():
    html = render_work_mix(_mix(commits_classified=5, counts={"docs": 5}))
    assert "<title>docs: 5 commits (100.0%)</title>" in html
    assert _segments(html)[0]["data-label"] == "docs"


def test_report_script_ships_the_donut_label_handler_once():
    from codespyglass.renderers.brief import BRIEF_SCRIPT

    assert BRIEF_SCRIPT.count('id="codespyglass-donut-labels"') == 1


def _window(**overrides):
    window = {
        "window_days": 90,
        "commits_in_window": 9400,
        "history_covers_window": True,
        "from": "2026-03-03",
        "to": "2026-06-01",
    }
    return {**window, **overrides}


def test_heading_names_the_period_and_sample_size():
    text = _text(render_work_mix(_mix(commits_classified=1000, window=_window())))
    assert "Recent work, classified (last 90 days: 1,000 of 9,400 commits sampled)" in text
    assert "Covers commits from 2026-03-03 to 2026-06-01." in text
    assert "even sample across the period" in text and "partial view" not in text

    whole = _text(render_work_mix(_mix(window=_window(commits_in_window=199))))
    assert "(last 90 days: 199 commits)" in whole and "sample" not in whole


def test_history_shorter_than_the_period_is_marked_partial():
    text = _text(render_work_mix(_mix(window=_window(history_covers_window=False))))
    assert "does not cover the full 90 days" in text and "partial view" in text


def test_fallback_window_keeps_the_newest_commits_heading():
    window = {"window_days": None, "commits_in_window": 199, "from": "2025-01-01", "to": "<b>"}
    html = render_work_mix(_mix(window=window))
    assert "(most recent 199 commits)" in html and "Too few commits" in html
    assert "&lt;b&gt;" in html and "<b>" not in html
    assert "(most recent 199 commits)" in render_work_mix(_mix(window="nope"))


def test_history_that_starts_inside_the_period_is_marked_partial():
    text = _text(render_work_mix(_mix(window=_window(history_starts_in_window=True))))
    assert "The history starts less than 90 days ago" in text and "partial view" in text
