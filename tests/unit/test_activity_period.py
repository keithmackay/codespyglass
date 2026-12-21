from datetime import UTC, datetime

import pytest

from codespyglass.insights import brief as brief_module
from codespyglass.insights.activity_period import (
    DAY,
    HistorySpan,
    bracketed,
    measure_period,
    period_dates,
)
from codespyglass.insights.thresholds import default_thresholds
from codespyglass.renderers import brief as brief_renderer

END = int(datetime(2026, 6, 1, 12, tzinfo=UTC).timestamp())


def _span(oldest_days, newest_days=0, cut=False):
    return HistorySpan(END - oldest_days * DAY, END - newest_days * DAY, cut)


def test_full_period_states_its_dates_even_when_older_history_was_cut():
    for cut in (False, True):
        period = measure_period([_span(400, cut=cut)], 365)
        assert period["status"] == "completed" and period["reason"] is None
        assert period_dates(period) == "2025-06-01 to 2026-06-01"


@pytest.mark.parametrize(
    ("span", "since", "why"),
    [
        (_span(30, cut=True), None, "older history was not read"),
        (_span(30), END - 31 * DAY, "older history was not read"),
        (_span(30), None, "the history starts later than the period"),
        (_span(30), END - 900 * DAY, "the history starts later than the period"),
    ],
)
def test_shorter_history_is_partial_with_its_reason(span, since, why):
    period = measure_period([span], 90, since=since)
    assert period["status"] == "partial"
    assert bracketed(period) == f" (partial: 2026-05-02 to 2026-06-01; {why})"


def test_repositories_with_a_shared_end():
    # A new repository beside one that spans the period leaves nothing out.
    assert measure_period([_span(400), _span(30)], 365)["status"] == "completed"
    # One that was cut short, or whose read produced nothing, does.
    for short in (_span(30, cut=True), HistorySpan(None, None, True)):
        period = measure_period([_span(400), short], 365)
        assert period_dates(period).endswith("older history was not read in 1 of 2 repositories")


def test_nothing_read_or_recorded_gives_no_dates():
    assert measure_period([HistorySpan(None, None, False)], 90) is None
    assert period_dates(None) == "" and bracketed({}) == "" and period_dates("x") == ""


def _delivery():
    period = measure_period([_span(30, cut=True)], 365)
    active = measure_period([_span(30, cut=True)], 90)
    people = {
        "recent": {"author_accounts": 2, "bus_factor": 1, "top_author_share": 0.9},
        "active_last_90_days": 2,
        "inactive_author_line_share": 0.95,
    }
    return {
        "aggregate": {"people": people},
        "activity_periods": {
            "contributors": period,
            "active_accounts": active,
            "inactive_accounts": active,
            "history": {"from": "2026-05-02", "to": "2026-06-01"},
        },
    }


SHORT = "(partial: 2026-05-02 to 2026-06-01; older history was not read)"


def test_contributor_tile_and_findings_state_their_dates():
    tiles = brief_module.shop_profile(_delivery(), None)
    people = next(tile["detail"] for tile in tiles if tile["title"] == "Who does the work")
    assert (
        f"2 author accounts in the last year {SHORT}; 2 active {SHORT} in the final 90 days."
        in people
    )
    assert people.count(SHORT) == 2

    signals = brief_module.delivery_signals(_delivery(), None)
    details = {signal.title: signal.detail for signal in signals}
    assert details["One person carries most of the work"].count(SHORT) == 2
    inactive = details["Most of the code was written by people who are no longer active"]
    assert SHORT in inactive and "all history read (2026-05-02 to 2026-06-01)" in inactive

    # Results saved before the dates were recorded keep the plain wording.
    old = {"aggregate": _delivery()["aggregate"]}
    assert "(" not in brief_module.shop_profile(old, None)[0]["detail"].replace("(s)", "")


def test_change_frequency_states_its_dates_and_per_file_dates_when_they_differ():
    delivery = _delivery()
    row = {
        "path": "a.py",
        "recent_commits": 9,
        "max_decision_score": 30,
        "author_accounts": 1,
        "period": delivery["activity_periods"]["contributors"],
    }
    signal = brief_module.structure_signals(None, [row], None, [], default_thresholds())[0]
    assert f"a.py changed 9 times in the last year {SHORT} with" in signal.detail

    html = brief_renderer._hotspots({"delivery": delivery, "hotspots": [row]})
    assert f"frequently changed in the last year {SHORT}" in html
    assert "Dates covered" not in html
    other = {**row, "path": "b.py", "period": measure_period([_span(400)], 365)}
    html = brief_renderer._hotspots({"delivery": delivery, "hotspots": [row, other]})
    assert "Dates covered" in html and "<td>2025-06-01 to 2026-06-01</td>" in html
    assert f"last year {SHORT}" not in html and "in the last year — the most" in html


def test_module_map_gives_each_module_its_own_dates():
    modules = [
        {"id": name, "files": 1, "loc": 9, "languages": ["Python"], "recent_commits": 3, **extra}
        for name, extra in (
            ("old", {"change_periods": [measure_period([_span(1000, 500)], 365)]}),
            ("new", {"change_periods": [measure_period([_span(30, cut=True)], 365)]}),
        )
    ]
    html = brief_renderer._module_map({"modules": modules, "edges": []}, "last year")
    assert '"changes_label": "Changes, last year"' in html
    assert '"changes_dates": "2024-01-18 to 2025-01-17"' in html
    assert f'"changes_dates": "{SHORT[1:-1]}"' in html
