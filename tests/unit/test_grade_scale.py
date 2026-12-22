"""The grade scale is A, B, C, D, F: level 1 is F and "E" is never emitted."""

import copy
import json
import re

from codespyglass.insights.brief import (
    GRADE_LABELS,
    GRADE_ORDER,
    GRADES,
    build_brief,
    canonical_grade,
)
from codespyglass.renderers.brief import BRIEF_STYLE, _grade_class, render_brief


def _priority(metric_id, level, title="Title", action="Do the fix"):
    return {"metric_id": metric_id, "level": level, "kind": "product", "title": title,
            "summary": f"{title} summary", "action": action,
            "examples": [{"path": "a.py", "line": 3, "detail": "why", "ref": None}]}  # fmt: skip


LOW = [
    _priority("documentation.entry_points", 5, "Docs"),
    _priority("maintainability.branching", 1, "Complicated functions", "Split functions"),
    _priority("security.secret_files", 3, "Secret-like files", "Rotate"),
]


def test_level_one_is_f_and_the_scale_skips_e():
    assert [GRADES[level] for level in range(5, 0, -1)] == ["A", "B", "C", "D", "F"]
    assert GRADE_ORDER == ("A", "B", "C", "D", "F")
    assert set(GRADE_LABELS) == set(GRADE_ORDER)


def test_a_level_one_scan_never_emits_e_anywhere():
    brief = build_brief(LOW)
    areas = {area["id"]: area for area in brief["areas"]}
    assert areas["code"]["grade"] == "F"
    assert brief["overall"]["grade"] in GRADE_ORDER

    payload = json.dumps(brief)
    assert not re.search(r'"grade": "E"', payload)

    html = render_brief({"brief": brief})
    # The Code health tile (the only F here) shows no letter since #162; a graded tile does.
    assert 'aria-label="Code health' not in html
    graded = render_brief({"brief": build_brief([*LOW[:2], _priority("security.secret_files", 1)])})
    assert 'class="score-letter g-F"' in graded
    assert "g-E" not in html
    assert "Overall grade E" not in html
    assert not re.search(r"Now E\b|now E\b|>E<", html)
    assert "to E (critical)" not in html
    assert "to F (critical)" in html


def test_every_emittable_letter_has_a_css_rule():
    for letter in GRADE_ORDER:
        assert f".g-{letter}{{" in BRIEF_STYLE
        assert _grade_class(letter) == f"g-{letter}"
    assert _grade_class(None) == "g-none"


def test_old_e_in_stored_results_renders_as_f():
    brief = build_brief(LOW)
    old = copy.deepcopy(brief)

    def revert(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "grade" and value == "F":
                    node[key] = "E"
                else:
                    revert(value)
        elif isinstance(node, list):
            for item in node:
                revert(item)

    revert(old)
    assert '"grade": "E"' in json.dumps(old)

    html = render_brief({"brief": old})
    assert html == render_brief({"brief": brief})
    assert "g-E" not in html
    assert canonical_grade("E") == "F" and canonical_grade("B") == "B"
    assert canonical_grade(None) is None
