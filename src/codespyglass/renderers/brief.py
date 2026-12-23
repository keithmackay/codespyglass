"""Executive brief: the first screen of the assessment, with detail on demand."""

from __future__ import annotations

import json
import math
from collections import defaultdict
from collections.abc import Mapping, Sequence
from html import escape
from typing import Any

from codespyglass.hosted_coverage import INCOMPLETE_STATES, STATE_LABELS
from codespyglass.hosted_coverage import records as coverage_records
from codespyglass.hosted_coverage import sentence_of as coverage_sentence
from codespyglass.insights.activity_period import bracketed, period_dates
from codespyglass.insights.brief import GRADE_ORDER, GRADE_SCALE_NOTE, canonical_grade
from codespyglass.renderers.examined import (
    EXAMINED_STYLE,
    partial_tag,
    render_clone_notices,
    render_examined,
)
from codespyglass.renderers.work_estimate import (
    ESTIMATE_SCRIPT,
    WORK_ESTIMATE_STYLE,
    render_work_estimate,
)
from codespyglass.renderers.work_mix import (
    DONUT_LABEL_SCRIPT,
    WORK_MIX_STYLE,
    clean_counts,
    render_work_mix,
)

AREA_TITLES = {
    "security": "Security",
    "testing": "Testing",
    "code": "Code health",
    "architecture": "Architecture",
    "delivery": "Delivery process",
    "team": "Team & knowledge",
    "dependencies": "Dependencies",
    "docs": "Documentation",
}
_LEVEL_WORDS = {
    1: "Must fix",
    2: "Strongly recommended",
    3: "Fix when nearby",
    4: "Minor",
    5: "Good",
}
_EFFORT_WORDS = {"S": "Small effort", "M": "Medium effort", "L": "Large effort"}
_BASIS_WORDS = {
    "measured": "Measured",
    "heuristic": "Inferred",
    "model": "AI-written",
}
_PROJECT_COLORS = (
    "#2f6f8f",
    "#8a6d1f",
    "#6b5aa6",
    "#3f7d4e",
    "#a4563b",
    "#4f6d8f",
    "#8f4a7a",
    "#5d7a2c",
    "#b0672a",
    "#3d7f7f",
    "#7a5c48",
    "#6274b8",
)
MAX_MAP_NODES = 44
ROW_WIDTH = 7
VISIBLE_ACTIONS = 5

BRIEF_STYLE = (
    """
.brief{margin:0 0 1.6rem}.brief h2{margin:.1rem 0 .3rem;font-size:1.55rem;line-height:1.2}
.brief h3{margin:1.7rem 0 .6rem;font-size:1.12rem}
.brief-hero{display:flex;gap:1.2rem;align-items:center;padding:1.2rem 1.3rem;background:var(--paper);border:1px solid var(--line);border-radius:14px;box-shadow:var(--shadow)}
.grade-badge{flex:0 0 auto;width:6.2rem;height:6.2rem;border-radius:50%;display:flex;flex-direction:column;align-items:center;justify-content:center;color:#fff;font-weight:700}
.grade-badge .grade-letter{font-size:2.9rem;line-height:1}.grade-badge small{font-size:.72rem;letter-spacing:.06em;text-transform:uppercase;font-weight:600}
.g-A{background:#176b52}.g-B{background:#4c8a3a}.g-C{background:#a87a06}.g-D{background:#b9601a}.g-F{background:#8e2b24}.g-none{background:#6b7785}
.brief-lede{margin:.2rem 0;font-size:1.02rem;max-width:70ch}.brief-note{margin:.35rem 0 0;color:var(--muted);font-size:.84rem;max-width:80ch}
.tag{display:inline-block;padding:.08rem .45rem;border-radius:999px;border:1px solid var(--line);background:var(--wash);color:var(--muted);font-size:.72rem;font-weight:600;white-space:nowrap;vertical-align:middle}
.tag-model{background:#efe9fb;border-color:#cdbdf0;color:#4b3492}.tag-heuristic{background:var(--amberwash);border-color:#ecd49a;color:var(--amber)}
.scorecard{list-style:none;margin:1rem 0 0;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(11.5rem,1fr));gap:.6rem}
.scorecard>li{background:var(--paper);border:1px solid var(--line);border-radius:10px;display:flex;flex-direction:column}
.score-row{display:flex;gap:.65rem;align-items:center;padding:.6rem .7rem}
.scorecard summary{display:flex;flex-direction:column;cursor:pointer;list-style:none}.scorecard summary::-webkit-details-marker{display:none}
.scorecard summary:focus-visible{outline:2px solid var(--blue);outline-offset:2px;border-radius:10px}
.scorecard>li>.score-row-wrap,.scorecard>li>details{flex:1 1 auto}.scorecard details{display:flex;flex-direction:column}
.scorecard details:not([open])>summary{flex:1 1 auto}.scorecard details[open]>summary{flex:0 0 auto}
.brief summary .lbl-closed{display:inline}.brief summary .lbl-open,.brief details[open]>summary .lbl-closed{display:none}
.brief details[open]>summary .lbl-open{display:inline}
.scorecard>li:has(details[open]){grid-column:1/-1}
.scorecard .score-more{display:block;margin-top:auto;padding:0 .7rem .45rem;color:var(--blue);font-size:.7rem;font-weight:600}
.score-text span.score-limit{color:var(--amber);font-weight:600}
.to-reach-a{padding:0 .8rem .75rem;font-size:.86rem}.to-reach-a p{margin:.3rem 0}
.to-reach-a ul{margin:.3rem 0 0;padding:0;list-style:none}.to-reach-a li{padding:.4rem 0;border-top:1px solid var(--line)}
.to-reach-a li span.now,.to-reach-a li span.goal{display:block;color:var(--muted)}.to-reach-a li span.goal{color:var(--ink)}
.brief details.to-a-overall{margin-top:.6rem}.to-a-overall>summary{cursor:pointer;color:var(--blue);font-weight:600}
.to-a-overall p,.to-a-overall ul{margin:.3rem 0;font-size:.88rem}
.thresholds .table-wrap{margin-top:.5rem}.thresholds tr.modified td{background:var(--amberwash)}
.thresholds td.value{white-space:nowrap;font-variant-numeric:tabular-nums}
.score-letter{flex:0 0 auto;width:2.3rem;height:2.3rem;border-radius:8px;display:flex;align-items:center;justify-content:center;color:#fff;font-weight:700;font-size:1.2rem}
.score-text strong{display:block;font-size:.92rem}.score-text span{display:block;color:var(--muted);font-size:.78rem;line-height:1.25}
.brief-columns{display:grid;grid-template-columns:repeat(auto-fit,minmax(19rem,1fr));gap:1rem;margin-top:1rem}
.brief-panel{padding:.9rem 1.1rem;background:var(--paper);border:1px solid var(--line);border-radius:12px;border-top:4px solid var(--line)}
.brief-panel h3{margin:.1rem 0 .5rem}.brief-panel.good{border-top-color:#176b52}.brief-panel.risk{border-top-color:#8e2b24}
.brief-panel ul{margin:0;padding:0;list-style:none}.brief-panel li{padding:.45rem 0;border-top:1px solid var(--line)}.brief-panel li:first-child{border-top:0}
.brief-panel li strong{display:block}.brief-panel li span.why{display:block;color:var(--muted);font-size:.86rem;margin-top:.1rem}
.actions{list-style:none;margin:0;padding:0;counter-reset:none}
.action{margin:.45rem 0;background:var(--paper);border:1px solid var(--line);border-left:6px solid var(--line);border-radius:10px}
.action.l1{border-left-color:#8e2b24}.action.l2{border-left-color:#b9601a}.action.l3{border-left-color:#c79a12}
.action>details>summary{display:flex;gap:.75rem;align-items:center;padding:.65rem .9rem;cursor:pointer;list-style:none}
.action>details>summary::-webkit-details-marker{display:none}
.action-rank{flex:0 0 auto;width:1.9rem;height:1.9rem;border-radius:50%;background:var(--ink);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:.9rem}
.action-title{flex:1 1 auto;font-weight:650}.action-tags{display:flex;gap:.3rem;flex-wrap:wrap;justify-content:flex-end}
.action-body{padding:0 .9rem .8rem 3.55rem;font-size:.92rem}.action-body p{margin:.35rem 0}.action-body ul{margin:.3rem 0 .3rem 1.1rem;padding:0}
.action-body code{font-size:.82rem;word-break:break-all}
.action>details{border:0;background:none;padding:0;margin:0;box-shadow:none}
.more-actions>summary,.brief-more>summary{cursor:pointer;color:var(--blue);font-weight:600;margin:.6rem 0}
.shop{display:grid;grid-template-columns:repeat(auto-fit,minmax(15rem,1fr));gap:.6rem}
.shop-tile{background:var(--paper);border:1px solid var(--line);border-radius:10px;border-top:4px solid #9aa7b4}
.shop-tile.t-good{border-top-color:#176b52}.shop-tile.t-ok{border-top-color:#4c8a3a}.shop-tile.t-warn{border-top-color:#c79a12}.shop-tile.t-bad{border-top-color:#8e2b24}
.shop-head{padding:.6rem .8rem .3rem}
.shop-head span{display:block;color:var(--muted);font-size:.78rem}.shop-head strong{display:block;font-size:1.08rem;margin-top:.1rem}
.shop-tile p{margin:0;padding:0 .8rem .7rem;font-size:.85rem;color:var(--ink)}
.module-map{background:var(--paper);border:1px solid var(--line);border-radius:12px;padding:.8rem}
.module-map svg{width:100%;height:auto;display:block}
.mm-layout{display:grid;grid-template-columns:minmax(0,3fr) minmax(15rem,1fr);gap:.8rem}
@media(max-width:900px){.mm-layout{grid-template-columns:1fr}.brief-hero{flex-direction:column;align-items:flex-start}.action-body{padding-left:.9rem}}
.mm-edge{fill:none;stroke:#7b8a99;opacity:.38}.mm-edge.cycle{stroke:#b3261e;opacity:.6}
.mm-node circle{stroke:#fff;stroke-width:2;cursor:pointer}.mm-node.cycle circle{stroke:#b3261e;stroke-width:3}
.mm-node.test circle{fill-opacity:.45}.mm-node text{font-size:11px;fill:var(--ink);text-anchor:middle;pointer-events:none}
.mm-node:focus{outline:none}.mm-node:focus circle,.mm-node.selected circle{stroke:var(--ink);stroke-width:3.5}
.module-map.focused .mm-node{opacity:.22}.module-map.focused .mm-edge{opacity:.05}
.module-map.focused .mm-node.near,.module-map.focused .mm-node.selected{opacity:1}
.module-map.focused .mm-edge.out{opacity:.95;stroke:#155e75}.module-map.focused .mm-edge.in{opacity:.95;stroke:#8a4b08}
.mm-band{font-size:10.5px;fill:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.mm-panel{font-size:.88rem;border-left:1px solid var(--line);padding-left:.8rem;min-width:0}.mm-panel h4{margin:.2rem 0 .3rem;font-size:1rem;word-break:break-all}
.mm-panel dl{display:grid;grid-template-columns:auto 1fr;gap:.15rem .6rem;margin:.4rem 0}.mm-panel dt{color:var(--muted)}.mm-panel dd{margin:0}
.mm-panel ul{margin:.2rem 0 .5rem 1rem;padding:0}.mm-legend{display:flex;gap:.9rem;flex-wrap:wrap;font-size:.8rem;color:var(--muted);margin:.2rem 0 .5rem}
.mm-legend i{display:inline-block;width:.75rem;height:.75rem;border-radius:50%;margin-right:.3rem;vertical-align:-1px}
.brief table{border-collapse:collapse;width:100%;font-size:.86rem}.brief th,.brief td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid var(--line);vertical-align:top}
.brief td.num,.brief th.num{text-align:right;font-variant-numeric:tabular-nums}
.model-box{margin-top:1rem;padding:.9rem 1.1rem;background:#f7f4fd;border:1px solid #cdbdf0;border-radius:12px}
.model-box h3{margin:.1rem 0 .4rem}.model-box ul{margin:.3rem 0 .3rem 1.1rem;padding:0}
.full-detail{margin-top:2rem;border-top:3px solid var(--ink);padding-top:.4rem}
.full-detail>summary{cursor:pointer;font-size:1.15rem;font-weight:700;padding:.7rem 0}
.full-detail>summary span{display:block;font-size:.85rem;font-weight:400;color:var(--muted)}
"""
    + WORK_MIX_STYLE
    + EXAMINED_STYLE
    + WORK_ESTIMATE_STYLE
)

BRIEF_SCRIPT = (
    """<script id="codespyglass-brief-controller">
(function(){
  function reveal(id){
    var target=id&&document.getElementById(id); if(!target) return;
    for(var node=target;node;node=node.parentElement){ if(node.tagName==='DETAILS') node.open=true; }
    target.scrollIntoView({block:'start'});
  }
  document.addEventListener('click',function(event){
    var link=event.target.closest&&event.target.closest('a[href^="#"]');
    if(link&&link.getAttribute('href').length>1) setTimeout(function(){reveal(decodeURIComponent(link.getAttribute('href').slice(1)));},0);
  });
  window.addEventListener('hashchange',function(){reveal(decodeURIComponent(location.hash.slice(1)));});
  if(location.hash) reveal(decodeURIComponent(location.hash.slice(1)));
  var map=document.querySelector('.module-map'), dataNode=document.getElementById('codespyglass-module-data');
  if(!map||!dataNode) return;
  var data=JSON.parse(dataNode.textContent), panel=map.querySelector('.mm-panel'), initial=panel.innerHTML, selected=null;
  var byId={}; data.modules.forEach(function(m){byId[m.id]=m;});
  function el(tag,text){var node=document.createElement(tag); if(text!==undefined) node.textContent=text; return node;}
  function list(title,items){
    var box=document.createDocumentFragment(); box.appendChild(el('strong',title+' ('+items.length+')'));
    var ul=el('ul'); items.slice(0,12).forEach(function(item){ul.appendChild(el('li',item));});
    if(!items.length) ul.appendChild(el('li','none resolved')); box.appendChild(ul); return box;
  }
  function select(id){
    selected=id; map.classList.toggle('focused',!!id);
    map.querySelectorAll('.mm-node').forEach(function(node){node.classList.remove('selected','near');});
    map.querySelectorAll('.mm-edge').forEach(function(edge){edge.classList.remove('in','out');});
    if(!id){panel.innerHTML=initial; return;}
    var uses=[], usedBy=[];
    map.querySelectorAll('.mm-edge').forEach(function(edge){
      var s=edge.getAttribute('data-source'), t=edge.getAttribute('data-target'), n=edge.getAttribute('data-weight');
      if(s===id){edge.classList.add('out'); uses.push(t+' ('+n+')');}
      if(t===id){edge.classList.add('in'); usedBy.push(s+' ('+n+')');}
    });
    map.querySelectorAll('.mm-node').forEach(function(node){
      var other=node.getAttribute('data-id');
      if(other===id) node.classList.add('selected');
      else if(uses.concat(usedBy).some(function(text){return text.lastIndexOf(other+' (',0)===0;})) node.classList.add('near');
    });
    var m=byId[id]; panel.textContent=''; panel.appendChild(el('h4',m.id));
    if(m.purpose){var p=el('p',m.purpose+' '); var tag=el('span','AI-written'); tag.className='tag tag-model'; p.appendChild(tag); panel.appendChild(p);}
    var dl=el('dl');
    [['Size',m.files+' files · '+m.loc.toLocaleString()+' lines'],['Languages',m.languages.join(', ')],
     ['Used by',m.fan_in+' module(s)'],['Depends on',m.fan_out+' module(s)'],
     [data.changes_label||'Changes',m.recent_commits===null?'not collected':String(m.recent_commits)+(m.changes_dates?' ('+m.changes_dates+')':'')],
     ['Top author share',m.top_author_share===null?'not collected':Math.round(m.top_author_share*100)+'%'],
     ['Worst decision score',m.max_decision_score===null?'not measured':String(m.max_decision_score)]
    ].forEach(function(row){dl.appendChild(el('dt',row[0])); dl.appendChild(el('dd',row[1]));});
    panel.appendChild(dl);
    if(m.in_cycle){var warn=el('p','Part of a dependency cycle.'); warn.style.color='#8e2b24'; warn.style.fontWeight='600'; panel.appendChild(warn);}
    panel.appendChild(list('Depends on',uses)); panel.appendChild(list('Used by',usedBy));
    var clear=el('button','Clear selection'); clear.type='button'; clear.addEventListener('click',function(){select(null);}); panel.appendChild(clear);
  }
  map.querySelectorAll('.mm-node').forEach(function(node){
    function toggle(){var id=node.getAttribute('data-id'); select(selected===id?null:id);}
    node.addEventListener('click',toggle);
    node.addEventListener('keydown',function(event){if(event.key==='Enter'||event.key===' '){event.preventDefault(); toggle();}});
  });
})();
</script>"""
    + ESTIMATE_SCRIPT
    + DONUT_LABEL_SCRIPT
)


def _e(value: object) -> str:
    return escape("" if value is None else str(value), quote=True)


def _basis_tag(basis: object) -> str:
    if basis not in {"heuristic", "model"}:
        return ""
    return f' <span class="tag tag-{_e(basis)}">{_BASIS_WORDS[str(basis)]}</span>'


def _grade_class(grade: object) -> str:
    grade = canonical_grade(grade)
    return f"g-{grade}" if grade in GRADE_ORDER else "g-none"


def brief_lede(brief: Mapping[str, Any]) -> str:
    """The rule-based one-line verdict shown when no AI narrative was written (plain text)."""
    risks, strengths, actions = (brief.get(key) or [] for key in ("risks", "strengths", "actions"))
    parts = []
    if risks:
        parts.append(f"Biggest risk: {str(risks[0]['title']).lower()}.")
    if strengths:
        parts.append(f"Strongest point: {str(strengths[0]['title']).lower()}.")
    if actions:
        parts.append(f"Start with: {str(actions[0]['title']).lower()}.")
    return " ".join(parts) or "No graded evidence was available for this scan."


def action_labels(action: Mapping[str, Any]) -> tuple[str, str, str]:
    """Area title, severity words and effort words for one action (plain text)."""
    level = action.get("level")
    return (
        str(AREA_TITLES.get(str(action.get("area")), action.get("area")) or ""),
        _LEVEL_WORDS.get(level if isinstance(level, int) else 0, ""),
        _EFFORT_WORDS.get(str(action.get("effort")), ""),
    )


_HOSTED_NAMES = {"github": "GitHub", "azure-devops": "Azure DevOps"}
_COVERAGE_SCOPES = (
    ("azure-devops", "azure_devops", "projects"),
    ("github", "github", "repositories"),
)


def hosted_coverage_notes(hosted: Mapping[str, Any]) -> list[str]:
    """One line per hosted list that was not read in full: what it is, where, its state and
    its coverage sentence (plain text). Results written before `coverage` give none."""
    notes: dict[str, None] = {}

    def add(entries: object, provider: object, where: object) -> None:
        for entry in coverage_records(entries):
            state = entry.get("state")
            sentence = coverage_sentence(entry)
            if state not in INCOMPLETE_STATES or sentence is None:
                continue
            noun = str(entry.get("noun") or "records")
            name = _HOSTED_NAMES.get(str(provider), str(provider))
            label = f"{noun[:1].upper()}{noun[1:]} ({name}, {where})"
            notes[f"{label} {STATE_LABELS[str(state)]}: {sentence}"] = None

    for row in hosted.get("repositories") or []:
        if isinstance(row, Mapping):
            add(row.get("coverage"), row.get("provider"), row.get("path"))
    for provider, key, rows in _COVERAGE_SCOPES:
        section = hosted.get(key)
        scopes = section.get(rows) if isinstance(section, Mapping) else None
        for scope in scopes if isinstance(scopes, list) else []:
            groups = scope.get("groups") if isinstance(scope, Mapping) else None
            for result in (groups or {}).values() if isinstance(groups, Mapping) else []:
                if isinstance(result, Mapping):
                    add(result.get("coverage"), provider, scope.get("label"))
    return list(notes)


def brief_limitations(insights: Mapping[str, Any]) -> list[str]:
    """Hosted and AI evidence the brief could not use, with reasons (plain text)."""
    model: Mapping[str, Any] = insights.get("llm") or {}
    hosted: Mapping[str, Any] = insights.get("hosted") or {}
    reasons: dict[str, int] = defaultdict(int)
    for row in hosted.get("repositories") or []:
        if row.get("status") == "unavailable":
            reasons[str(row.get("reason"))] += 1
    notes = [
        f"Pull requests and issues, {count} repositor{'y' if count == 1 else 'ies'}: {reason}"
        for reason, count in reasons.items()
    ]
    metric_names = {
        "merged_size_lines": "Pull-request size",
        "linked_issue_share": "Pull requests linked to issues",
        "bot_authored": "Bot-authored pull requests",
        "time_to_first_review_hours": "Time to first review",
        "self_merged_without_review_share": "Self-merged pull requests",
    }
    gaps: dict[str, None] = {}
    for row in hosted.get("repositories") or []:
        for metric, reason in ((row.get("pull_requests") or {}).get("unavailable") or {}).items():
            if metric in metric_names:
                gaps[f"{metric_names[metric]} ({row.get('provider')}): {reason}"] = None
    notes.extend(gaps)
    notes.extend(hosted_coverage_notes(hosted))
    if hosted.get("status") == "not_requested":
        notes.append(
            "Pull requests and issues were not requested "
            "(use --hosted github or --hosted azure-devops)."
        )
    if model.get("status") in {None, "not_requested"}:
        notes.append("AI review was not requested (use --llm claude-cli or --llm anthropic-api).")
    return notes


def _hero(brief: Mapping[str, Any], narrative: Mapping[str, Any] | None) -> str:
    overall = brief.get("overall") or {}
    grade = canonical_grade(overall.get("grade"))
    if narrative and narrative.get("summary"):
        headline = _e(narrative.get("headline") or overall.get("label"))
        lede = f'{_e(narrative["summary"])} <span class="tag tag-model">AI-written</span>'
    else:
        headline = _e(overall.get("label"))
        lede = _e(brief_lede(brief))
    return (
        '<div class="brief-hero">'
        f'<div class="grade-badge {_grade_class(grade)}" role="img" '
        f'aria-label="Overall grade {_e(grade or "not graded")}">'
        f'<span class="grade-letter">{_e(grade or "–")}</span><small>Overall</small></div>'
        f'<div><h2 id="brief-heading">{headline}</h2><p class="brief-lede">{lede}</p>'
        f'<p class="brief-note">{_e(GRADE_SCALE_NOTE)} '
        f"{_e(overall.get('areas_graded'))} of {_e(overall.get('areas_total'))} areas had enough "
        f'evidence to grade. <span class="tag tag-heuristic">Inferred</span> {_e(overall.get("basis"))}</p>'
        "</div></div>"
    )


def _toggle_label(closed: str, cls: str = "") -> str:
    """Two CSS-switched labels so the summary reads right open or closed without JS."""
    attr = f' class="{cls}"' if cls else ""
    return (
        f'<span{attr}><span class="lbl-closed">{_e(closed)}</span>'
        '<span class="lbl-open">Collapse section</span></span>'
    )


def _path_to_a(path: Mapping[str, Any], show_grade: bool = True) -> str:
    steps = "".join(
        f"<li><strong>{_e(step.get('title'))}</strong>"
        + (
            f' <span class="tag">Now {_e(canonical_grade(step["grade"]))}</span>'
            if step.get("grade") and show_grade
            else ""
            if step.get("grade")
            else ' <span class="tag">Not measured</span>'
        )
        + _basis_tag(step.get("basis"))
        + f'<span class="now">Now: {_e(step.get("current"))}</span>'
        f'<span class="goal">Best practices: {_e(step.get("target"))}</span></li>'
        for step in path.get("steps") or []
    )
    measure = (
        f"<p><strong>Measure first:</strong> {_e(path['measure'])}</p>"
        if path.get("measure")
        else ""
    )
    return (
        f'<div class="to-reach-a"><p><strong>Best practices</strong></p>{measure}'
        + (f"<ul>{steps}</ul>" if steps else "")
        + "</div>"
    )


def _overall_path_to_a(brief: Mapping[str, Any]) -> str:
    path = (brief.get("overall") or {}).get("to_reach_a")
    if not isinstance(path, Mapping):
        return ""
    rows = "".join(
        f"<li>{_e(row.get('title'))}: now {_e(canonical_grade(row.get('grade')))}"
        + (" (holds the overall grade down)" if row.get("blocking") else "")
        + "</li>"
        for row in path.get("raise") or []
    )
    missing = path.get("unmeasured_areas") or []
    not_applicable = path.get("not_applicable_areas") or []
    return (
        '<details class="to-a-overall"><summary>'
        + _toggle_label("To reach A overall")
        + "</summary>"
        f"<p>{_e(path.get('summary'))} Open an area above for its own steps.</p>"
        + (f"<p>Raise these areas to A:</p><ul>{rows}</ul>" if rows else "")
        + (
            f"<p>Not measured: {_e(', '.join(str(item) for item in missing))}. "
            f"{_e(path.get('note') or '')}</p>"
            if missing
            else ""
        )
        + (
            "<p>Not applicable to this project, so left out of the grade: "
            f"{_e(', '.join(str(item) for item in not_applicable))}.</p>"
            if not_applicable
            else ""
        )
        + "</details>"
    )


def _scorecard(brief: Mapping[str, Any]) -> str:
    items = []
    for area in brief.get("areas") or []:
        grade = canonical_grade(area.get("grade"))
        path = area.get("to_reach_a")
        title = str(area.get("title") or "")
        show_grade = area.get("show_grade", True) is not False
        if show_grade:
            na = bool(area.get("not_applicable_reason")) and not grade
            spoken = f"grade {grade}" if grade else "not applicable" if na else "not graded"
            shown = grade or ("N/A" if na else "?")
            letter = (
                f'<span class="score-letter {_grade_class(grade)}" role="img" '
                f'aria-label="{_e(title)}: {_e(spoken)}">{_e(shown)}</span>'
            )
        else:
            letter = ""
        note = (
            f'<span class="score-limit">{_e(area["grade_note"])}</span>'
            if area.get("grade_note") and grade
            else ""
        )
        if show_grade and area.get("credit_note"):
            note += f'<span class="score-limit">{_e(area["credit_note"])}</span>'
        row = (
            f'<span class="score-row">{letter}'
            f'<span class="score-text"><strong>{_e(area.get("title"))}</strong>'
            f"<span>{_e(area.get('headline'))}</span>{partial_tag(area)}"
            + note
            + "".join(
                f'<span class="score-limit">{_e(limit)}</span>'
                for limit in area.get("limitations") or []
            )
            + "</span></span>"
        )
        css = "" if show_grade else ' class="tile-nograde"'
        if isinstance(path, Mapping):
            items.append(
                f"<li{css}><details><summary>{row}"
                f'<span class="score-more">{_toggle_label("Click for details")}</span>'
                f"</summary>{_path_to_a(path, show_grade)}</details></li>"
            )
        else:
            items.append(f'<li{css}><div class="score-row-wrap">{row}</div></li>')
    return (
        f'<ol class="scorecard" aria-label="Grades by area">{"".join(items)}</ol>'
        + _overall_path_to_a(brief)
    )


def _panel(kind: str, title: str, rows: Sequence[Mapping[str, Any]], empty: str) -> str:
    items = "".join(
        f"<li><strong>{_e(row.get('title'))}{_basis_tag(row.get('basis'))}</strong>"
        f'<span class="why">{_e(row.get("detail"))}</span></li>'
        for row in rows
    )
    return (
        f'<section class="brief-panel {kind}"><h3>{_e(title)}</h3>'
        f"<ul>{items or f'<li><span class=why>{_e(empty)}</span></li>'}</ul></section>"
    )


def _action(action: Mapping[str, Any]) -> str:
    level = action.get("level")
    area_words, level_words, effort_words = action_labels(action)
    examples = "".join(
        f"<li><code>{_e(example.get('path'))}"
        f"{':' + _e(example['line']) if example.get('line') else ''}</code>"
        f"{' — ' + _e(example['detail']) if example.get('detail') else ''}</li>"
        for example in action.get("examples") or []
    )
    anchor = action.get("anchor")
    return (
        f'<li class="action l{_e(level)}"><details><summary>'
        f'<span class="action-rank">{_e(action.get("rank"))}</span>'
        f'<span class="action-title">{_e(action.get("title"))}</span>'
        '<span class="action-tags">'
        f'<span class="tag">{_e(area_words)}</span>'
        f'<span class="tag">{_e(level_words)}</span>'
        f'<span class="tag">{_e(effort_words)}</span>'
        "</span></summary>"
        f'<div class="action-body"><p><strong>Why:</strong> {_e(action.get("why"))}'
        f"{_basis_tag(action.get('basis'))}</p>"
        f"<p><strong>How:</strong> {_e(action.get('how'))}</p>"
        + (f"<p><strong>Start here:</strong></p><ul>{examples}</ul>" if examples else "")
        + (f'<p><a href="#{_e(anchor)}">See the evidence</a></p>' if anchor else "")
        + (
            f'<p><a href="{_e(action["evidence_url"])}">See which direct dependencies '
            "bring these advisories in, and the files that import them</a></p>"
            if str(action.get("evidence_url") or "").startswith("evidence.html#")
            else ""
        )
        + "</div></details></li>"
    )


def _actions(brief: Mapping[str, Any]) -> str:
    actions = brief.get("actions") or []
    if not actions:
        return '<p class="muted">No graded finding currently calls for action.</p>'
    first = "".join(_action(action) for action in actions[:VISIBLE_ACTIONS])
    rest = actions[VISIBLE_ACTIONS:]
    more = (
        f'<details class="more-actions"><summary>Show {len(rest)} more action(s)</summary>'
        f'<ol class="actions">{"".join(_action(action) for action in rest)}</ol></details>'
        if rest
        else ""
    )
    return f'<ol class="actions">{first}</ol>{more}'


def _shop(brief: Mapping[str, Any], work_mix_section: bool = False) -> str:
    tiles = brief.get("shop_profile") or []
    if not tiles:
        return ""
    more = ' <a href="#work-mix">Estimated work mix</a>' if work_mix_section else ""
    cards = "".join(
        f'<div class="shop-tile t-{_e(tile.get("tone"))}"><div class="shop-head">'
        f"<span>{_e(tile.get('title'))}</span><strong>{_e(tile.get('value'))}</strong></div>"
        f"<p>{_e(tile.get('detail'))}{_basis_tag(tile.get('basis'))}"
        f"{more if tile.get('id') == 'work-mix' else ''}</p></div>"
        for tile in tiles
    )
    return (
        '<section id="shop-profile" aria-labelledby="shop-heading">'
        '<h3 id="shop-heading">How the team works</h3>'
        '<p class="brief-note">Read from Git history and, where selected, pull requests and '
        "issues. Each tile shows the numbers behind it. These describe working patterns, not "
        "individual performance.</p>"
        f'<div class="shop">{cards}</div></section>'
    )


def _label(identifier: str) -> str:
    parts = identifier.split("/")
    text = "/".join(parts[-2:]) if len(parts) > 1 else identifier
    return text if len(text) <= 17 else "…" + text[-16:]


def _layers(nodes: Sequence[str], edges: Sequence[tuple[str, str]]) -> dict[str, int]:
    """Longest-path layering of an acyclic edge set; consumers sit on top."""
    group = {node: node for node in nodes}
    successors: dict[str, set[str]] = defaultdict(set)
    indegree: dict[str, int] = dict.fromkeys(set(group.values()), 0)
    for source, target in edges:
        left, right = group.get(source), group.get(target)
        if left and right and left != right and right not in successors[left]:
            successors[left].add(right)
            indegree[right] += 1
    depth = dict.fromkeys(indegree, 0)
    ready = sorted(node for node, count in indegree.items() if count == 0)
    while ready:
        node = ready.pop()
        for target in sorted(successors[node]):
            depth[target] = max(depth[target], depth[node] + 1)
            indegree[target] -= 1
            if indegree[target] == 0:
                ready.append(target)
    return {node: depth[group[node]] for node in nodes}


def _module_map(graph: Mapping[str, Any], changes: str = "last year") -> str:
    modules = list(graph.get("modules") or [])
    all_edges = list(graph.get("edges") or [])
    if not modules:
        return ""
    connected = {edge["source"] for edge in all_edges} | {edge["target"] for edge in all_edges}
    ranked = sorted(modules, key=lambda m: (m["id"] not in connected, -int(m.get("loc") or 0)))
    shown = ranked[:MAX_MAP_NODES]
    shown_ids = {module["id"] for module in shown}
    edges = [e for e in all_edges if e["source"] in shown_ids and e["target"] in shown_ids]
    cycles = [[m for m in cycle if m in shown_ids] for cycle in graph.get("cycles") or []]
    cyclic = {member for cycle in cycles for member in cycle}
    linked = [m["id"] for m in shown if m["id"] in connected]
    loose = [m["id"] for m in shown if m["id"] not in connected]
    # Cut-candidate edges are left out of layering so even cyclic modules get a direction.
    layer = _layers(linked, [(e["source"], e["target"]) for e in edges if not e.get("feedback")])

    rows: list[list[str]] = []
    position: dict[str, float] = {}
    neighbours: dict[str, list[str]] = defaultdict(list)
    for edge in edges:
        neighbours[edge["target"]].append(edge["source"])
        neighbours[edge["source"]].append(edge["target"])
    row_layer: list[int | None] = []
    for depth in sorted(set(layer.values())):
        members = sorted(
            (node for node in linked if layer[node] == depth),
            key=lambda node: (
                sum(position.get(n, 0.5) for n in neighbours[node] if n in position)
                / max(1, sum(n in position for n in neighbours[node])),
                node,
            ),
        )
        for start in range(0, len(members), ROW_WIDTH):
            chunk = members[start : start + ROW_WIDTH]
            for index, node in enumerate(chunk):
                position[node] = (index + 1) / (len(chunk) + 1)
            rows.append(chunk)
            row_layer.append(depth)
    for start in range(0, len(loose), ROW_WIDTH):
        rows.append(loose[start : start + ROW_WIDTH])
        row_layer.append(None)

    width, row_height, top = 1000, 118, 46
    height = top + row_height * len(rows) + 10
    biggest = max(int(m.get("loc") or 1) for m in shown) or 1
    by_id = {module["id"]: module for module in shown}
    projects = sorted({str(m.get("project_path")) for m in shown})
    colour = {
        project: _PROJECT_COLORS[i % len(_PROJECT_COLORS)] for i, project in enumerate(projects)
    }
    xy: dict[str, tuple[float, float, float]] = {}
    for row_index, row in enumerate(rows):
        for index, node in enumerate(row):
            radius = 9 + 25 * math.sqrt(int(by_id[node].get("loc") or 0) / biggest)
            xy[node] = (
                width * (index + 1) / (len(row) + 1),
                top + row_height * row_index + 34,
                radius,
            )

    heaviest = max((e["imports"] + e["calls"] for e in edges), default=1) or 1
    out = [
        (
            f'<svg viewBox="0 0 {width} {height}" role="img" aria-labelledby="mm-title mm-desc">'
            '<title id="mm-title">Module dependency map</title>'
            '<desc id="mm-desc">Modules as circles sized by lines of code. Arrows point from a module '
            "to the modules it imports. Modules nothing depends on are at the top; shared foundations "
            "are at the bottom. Red arrows point against the main direction and close a dependency "
            "cycle.</desc>"
            '<defs><marker id="mm-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" '
            'markerHeight="6" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="context-stroke"/>'
            "</marker></defs>"
        )
    ]
    seen_layers: set[int | None] = set()
    for row_index, band in enumerate(row_layer):
        if band in seen_layers:
            continue
        seen_layers.add(band)
        text = (
            "No resolved links"
            if band is None
            else "Entry points — nothing depends on these"
            if band == 0
            else "Foundations — most depended on"
            if band == max(layer.values(), default=0)
            else ""
        )
        if text:
            out.append(
                f'<text class="mm-band" x="8" y="{top + row_height * row_index - 22}">{_e(text)}</text>'
            )
    for edge in edges:
        (x1, y1, r1), (x2, y2, r2) = xy[edge["source"]], xy[edge["target"]]
        weight = edge["imports"] + edge["calls"]
        distance = math.hypot(x2 - x1, y2 - y1) or 1
        sx, sy = x1 + (x2 - x1) * r1 / distance, y1 + (y2 - y1) * r1 / distance
        ex, ey = x2 - (x2 - x1) * (r2 + 3) / distance, y2 - (y2 - y1) * (r2 + 3) / distance
        # Bow each edge sideways so opposite directions in a cycle stay distinguishable.
        bend = 0.16 * distance
        cx = (sx + ex) / 2 - (ey - sy) / distance * bend
        cy = (sy + ey) / 2 + (ex - sx) / distance * bend
        out.append(
            f'<path class="mm-edge{" cycle" if edge.get("feedback") else ""}" '
            f'data-source="{_e(edge["source"])}" data-target="{_e(edge["target"])}" '
            f'data-weight="{weight}" stroke-width="{1 + 3.2 * math.sqrt(weight / heaviest):.1f}" '
            f'marker-end="url(#mm-arrow)" d="M{sx:.1f} {sy:.1f}Q{cx:.1f} {cy:.1f} {ex:.1f} {ey:.1f}"/>'
        )
    for node, (x, y, radius) in xy.items():
        module = by_id[node]
        classes = (
            "mm-node"
            + (" cycle" if node in cyclic else "")
            + (" test" if module.get("is_test") else "")
        )
        out.append(
            f'<g class="{classes}" data-id="{_e(node)}" tabindex="0" role="button" '
            f'aria-label="{_e(node)}: {int(module.get("loc") or 0):,} lines, used by '
            f'{module.get("fan_in")} and depends on {module.get("fan_out")} modules">'
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{radius:.1f}" '
            f'fill="{colour[str(module.get("project_path"))]}"/>'
            f'<text x="{x:.1f}" y="{y + radius + 13:.1f}">{_e(_label(node))}</text></g>'
        )
    out.append("</svg>")

    hubs = sorted(modules, key=lambda m: -int(m.get("fan_in") or 0))[:5]
    panel = ["<h4>Reading the map</h4>"]
    if graph.get("cycles"):
        panel.append(
            f"<p><strong>{len(graph['cycles'])} dependency cycle(s)</strong>; the largest links "
            f"{len(graph['cycles'][0])} modules (red outline). The "
            f"{sum(bool(e.get('feedback')) for e in all_edges)} red arrows run against the main "
            "direction — removing them would break the cycles.</p>"
        )
    else:
        panel.append("<p>No dependency cycles between modules.</p>")
    skipped = int((graph.get("non_production_edges") or {}).get("count") or 0)
    if skipped:
        panel.append(
            f"<p>{skipped} further edge{'s' if skipped != 1 else ''} from tests, build "
            "configuration and tooling scripts join these modules; not graded.</p>"
        )
    layering = graph.get("layering_notes") or []
    if layering:
        panel.append(
            "<strong>Production code using a scripts or tools folder</strong><ul>"
            + "".join(
                f"<li>{_e(note['source'])} → {_e(note['target'])} ({_e(note['imports'])})</li>"
                for note in layering[:5]
            )
            + "</ul>"
        )
    if hubs and hubs[0].get("fan_in"):
        panel.append(
            "<strong>Most depended on</strong><ul>"
            + "".join(
                f"<li>{_e(m['id'])} — used by {m['fan_in']}</li>" for m in hubs if m.get("fan_in")
            )
            + "</ul><p>A change in these reaches the most code.</p>"
        )
    panel.append("<p>Select a module to see what it depends on and what depends on it.</p>")
    legend = "".join(
        f'<span><i style="background:{colour[p]}"></i>{_e("Root" if p == "." else p)}</span>'
        for p in projects[:12]
    )
    coverage = graph.get("coverage") or {}
    data = {
        "modules": [
            {
                **{
                    key: module.get(key)
                    for key in (
                        "id",
                        "files",
                        "loc",
                        "languages",
                        "fan_in",
                        "fan_out",
                        "recent_commits",
                        "top_author_share",
                        "max_decision_score",
                    )
                },
                "in_cycle": module["id"] in cyclic,
                "changes_dates": "; also ".join(
                    period_dates(period) for period in module.get("change_periods") or []
                ),
                "purpose": (module.get("model_summary") or {}).get("purpose"),
            }
            for module in shown
        ],
        "changes_label": f"Changes, {changes}",
    }
    inert = (
        json.dumps(data, ensure_ascii=True)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    table_rows = "".join(
        f"<tr><td>{_e(m['id'])}</td><td>{_e((m.get('model_summary') or {}).get('purpose') or '')}"
        + (
            " <em>(inferred from names)</em>"
            if (m.get("model_summary") or {}).get("basis") == "names and structure"
            else ""
        )
        + "</td>"
        f"<td class=num>{m.get('files')}</td>"
        f"<td class=num>{int(m.get('loc') or 0):,}</td><td class=num>{m.get('fan_in')}</td>"
        f"<td class=num>{m.get('fan_out')}</td>"
        f"<td>{'yes' if m['id'] in {x for c in graph.get('cycles') or [] for x in c} else ''}</td>"
        f"<td class=num>{'' if m.get('top_author_share') is None else format(m['top_author_share'], '.0%')}</td></tr>"
        for m in sorted(modules, key=lambda m: -int(m.get("loc") or 0))
    )
    has_model = any(m.get("model_summary") for m in modules)
    return (
        '<section id="module-map" aria-labelledby="module-map-heading">'
        '<h3 id="module-map-heading">How the modules connect</h3>'
        f'<p class="brief-note">{len(modules)} modules, {len(all_edges)} dependencies, from '
        f"{_e(coverage.get('imports_resolved_in_project'))} resolved import statements across "
        f"{_e(coverage.get('files_read'))} files. Arrows point from a module to what it uses; "
        "thicker means more imports. Circle size is lines of code.</p>"
        f'<div class="module-map"><div class="mm-legend">{legend}'
        '<span><i style="background:#fff;border:2px solid #b3261e"></i>In a cycle</span>'
        '<span><i style="background:#b3261e;border-radius:0;height:.2rem"></i>Dependency that '
        "closes a cycle</span></div>"
        f'<div class="mm-layout"><div>{"".join(out)}</div>'
        f'<aside class="mm-panel" aria-live="polite">{"".join(panel)}</aside></div>'
        f'<script type="application/json" id="codespyglass-module-data">{inert}</script>'
        '<details class="brief-more"><summary>All modules as a table</summary>'
        "<table><thead><tr><th>Module</th><th>Purpose"
        + (' <span class="tag tag-model">AI-written</span>' if has_model else "")
        + "</th><th class=num>Files</th><th class=num>Lines</th>"
        "<th class=num>Used by</th><th class=num>Depends on</th><th>In cycle</th>"
        "<th class=num>Top author</th></tr></thead>"
        f"<tbody>{table_rows}</tbody></table></details>"
        '<details class="brief-more"><summary>What this map can and cannot show</summary><ul>'
        + "".join(f"<li>{_e(item)}</li>" for item in graph.get("limitations") or [])
        + f"<li>{_e(coverage.get('imports_external_or_unresolved'))} imports pointed outside the "
        f"project or could not be resolved; {_e(coverage.get('files_unsupported_language'))} "
        "source files are in languages without import resolution.</li></ul></details>"
        "</div></section>"
    )


def _change_window(insights: Mapping[str, Any]) -> str:
    """The period change counts look back over: ``last year`` or ``last 180 days``."""
    periods = (insights.get("delivery") or {}).get("activity_periods") or {}
    days = (periods.get("contributors") or {}).get("stated_days") or 365
    return "last year" if days == 365 else f"last {days:,} days"


def _hotspots(insights: Mapping[str, Any]) -> str:
    hotspots = insights.get("hotspots") or []
    hidden = insights.get("hidden_coupling") or []
    solo = (insights.get("knowledge") or {}).get("single_author_modules") or []
    if not (hotspots or hidden or solo):
        return ""
    out = ['<section id="hotspots"><h3>Where change and risk meet</h3>']
    if hotspots:
        # Files in repositories with different histories each show their own dates.
        dates = [period_dates(row.get("period")) for row in hotspots]
        own_dates = len(set(dates)) > 1
        rows = "".join(
            f"<tr><td><code>{_e(row['path'])}</code></td><td class=num>{row['recent_commits']}</td>"
            + (f"<td>{_e(covered)}</td>" if own_dates else "")
            + f"<td class=num>{row['max_decision_score']}</td><td class=num>{row['author_accounts']}</td></tr>"
            for row, covered in zip(hotspots, dates, strict=True)
        )
        out.append(
            f"<details class=brief-more open><summary>Change hotspots ({len(hotspots)})</summary>"
            '<p class="brief-note">Files that are both complex and frequently changed in the '
            f"{_e(_change_window(insights))}"
            f"{'' if own_dates else _e(bracketed(hotspots[0].get('period')))} — the most likely place for the next "
            "defect.</p><table><thead><tr><th>File</th><th class=num>Changes</th>"
            + ("<th>Dates covered</th>" if own_dates else "")
            + "<th class=num>Worst decision score</th><th class=num>Authors</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></details>"
        )
    if solo:
        periods = (insights.get("delivery") or {}).get("activity_periods") or {}
        read = period_dates(periods.get("history"))
        rows = "".join(
            f"<tr><td>{_e(row['id'])}</td><td class=num>{int(row['loc'] or 0):,}</td>"
            f"<td class=num>{row['top_author_share']:.0%}</td></tr>"
            for row in solo
        )
        out.append(
            f"<details class=brief-more><summary>Single-author modules ({len(solo)})</summary>"
            + (
                f'<p class="brief-note">Counted over all history read ({_e(read)}).</p>'
                if read
                else ""
            )
            + "<table><thead><tr><th>Module</th><th class=num>Lines</th>"
            f"<th class=num>Top author share</th></tr></thead><tbody>{rows}</tbody></table></details>"
        )
    if hidden:
        rows = "".join(
            f"<tr><td><code>{_e(row['left'])}</code></td><td><code>{_e(row['right'])}</code></td>"
            f"<td class=num>{row['commits_together']}</td></tr>"
            for row in hidden
        )
        out.append(
            f"<details class=brief-more><summary>Files that change together without an import "
            f'link ({len(hidden)}) <span class="tag tag-heuristic">Inferred</span></summary>'
            "<table><thead><tr><th>File</th><th>Also changes</th>"
            f"<th class=num>Commits together</th></tr></thead><tbody>{rows}</tbody></table></details>"
        )
    out.append("</section>")
    return "".join(out)


def _model(model: Mapping[str, Any]) -> str:
    if model.get("status") in {None, "not_requested"}:
        return ""
    # Reports from before the excerpt opt-in always sent excerpts.
    excerpts = model.get("excerpts_sent", True) is not False
    mode = (
        "Mode: source excerpts included."
        if excerpts
        else "Mode: no source text sent; module purposes are inferred from names and "
        "structure, and hotspot advice is generic to the measurements."
    )
    out = [
        (
            '<section class="model-box" id="model-review"><h3>AI review '
            '<span class="tag tag-model">AI-written</span></h3>'
            f'<p class="brief-note">{_e(model.get("provider"))} · {_e(model.get("model"))}. '
            f"{_e(mode)} {_e(model.get('data_transfer'))} Interpretation, not measurement.</p>"
        )
    ]
    if (model.get("task_status") or {}).get("security_triage") == "skipped_needs_excerpts":
        out.append(
            "<p class=brief-note><strong>Security triage skipped:</strong> it needs source "
            "excerpts, so this is not a finding of no issues. Re-run with "
            f"<code>--llm {_e(model.get('provider') or 'claude-cli')} --llm-excerpts</code> to "
            "enable it and send bounded, "
            "credential-masked excerpts.</p>"
        )
    if not excerpts and model.get("modules"):
        out.append(
            "<p class=brief-note>Module purposes below were inferred from names and structure, "
            "not from reading the code. Lower confidence.</p>"
        )
    narrative = model.get("narrative") or {}
    if narrative.get("watch"):
        out.append(
            "<strong>Questions to ask</strong><ul>"
            + "".join(f"<li>{_e(item)}</li>" for item in narrative["watch"])
            + "</ul>"
        )
    if narrative.get("plan"):
        out.append(
            "<strong>Suggested plan</strong><ul>"
            + "".join(
                f"<li><strong>{_e(row.get('horizon'))}:</strong> {_e(row.get('focus'))}</li>"
                for row in narrative["plan"]
            )
            + "</ul>"
        )
    if model.get("hotspots"):
        rows = "".join(
            f"<tr><td><code>{_e(row['path'])}:{_e(row['line'])}</code>"
            + (f"<br>{_e(row['what_it_does'])}" if row.get("what_it_does") else "")
            + "</td>"
            f"<td>{_e(row['why_risky'])}</td><td>{_e(row['refactor'])}</td>"
            f"<td>{_e(row.get('effort') or '')}</td></tr>"
            for row in model["hotspots"]
        )
        out.append(
            "<details class=brief-more><summary>Most complex functions, "
            f"{'explained' if excerpts else 'generic advice from measurements'} "
            f"({len(model['hotspots'])})</summary><table><thead><tr><th>Function</th>"
            f"<th>Why it is risky</th><th>First step</th><th>Effort</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></details>"
        )
    if model.get("security_triage"):
        rows = "".join(
            f"<tr><td><code>{_e(row['path'])}:{_e(row['line'])}</code></td><td>{_e(row['rule_id'])}</td>"
            f"<td>{_e(row['verdict'])}</td><td>{_e(row['reason'])}</td></tr>"
            for row in model["security_triage"]
        )
        out.append(
            "<details class=brief-more><summary>Security candidates, triaged "
            f"({len(model['security_triage'])})</summary><table><thead><tr><th>Location</th>"
            f"<th>Rule</th><th>Verdict</th><th>Reason</th></tr></thead><tbody>{rows}</tbody>"
            "</table></details>"
        )
    out.append(render_work_mix(model.get("work_mix") or {}))
    if model.get("failures"):
        out.append(
            "<p class=brief-note>Some AI steps did not complete: "
            + "; ".join(_e(failure) for failure in model["failures"])
            + "</p>"
        )
    out.append("</section>")
    return "".join(out)


def render_brief(insights: Mapping[str, Any]) -> str:
    """Render the opening brief; returns an empty string when no brief exists."""
    brief = insights.get("brief")
    if not isinstance(brief, Mapping):
        return ""
    model: Mapping[str, Any] = insights.get("llm") or {}
    unmeasured = brief.get("unmeasured") or []
    hosted_notes = brief_limitations(insights)
    missing = "".join(f"<li>{_e(item)}</li>" for item in [*unmeasured, *hosted_notes])
    # The AI's commit-type donut replaces the rule-based one; the purpose estimate stays.
    ai_types = sum(clean_counts((model.get("work_mix") or {}).get("counts")).values()) > 0
    work_mix = render_work_estimate(
        (insights.get("delivery") or {}).get("work_mix_estimate"), ai_types=ai_types
    )
    return (
        '<section class="brief" id="brief" aria-labelledby="brief-heading">'
        + render_clone_notices(insights)
        + _hero(brief, model.get("narrative"))
        + _scorecard(brief)
        + render_examined(insights)
        + '<div class="brief-columns">'
        + _panel(
            "good",
            "What is good",
            brief.get("strengths") or [],
            "No strength reached the evidence bar in this scan.",
        )
        + _panel(
            "risk", "Biggest risks", brief.get("risks") or [], "No high-severity risk was measured."
        )
        + "</div>"
        + '<section id="fix-first" aria-labelledby="fix-heading">'
        '<h3 id="fix-heading">Fix in this order</h3>'
        '<p class="brief-note">Ordered by severity, then by area. Open an item for why it '
        "matters, how to fix it and where to start.</p>"
        + _actions(brief)
        + "</section>"
        + _model(model)
        + _shop(brief, bool(work_mix))
        + work_mix
        + _module_map(insights.get("module_graph") or {}, _change_window(insights))
        + _hotspots(insights)
        + (
            '<details class="brief-more" id="not-measured"><summary>What this scan did not measure '
            f"({len(unmeasured) + len(hosted_notes)})</summary><ul>{missing}</ul></details>"
            if missing
            else ""
        )
        + "</section>"
    )


def _threshold_value(value: object, unit: object) -> str:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return _e(value)
    if unit == "share":
        return f"{round(value * 100, 2):g}%"
    text = f"{value:,}" if isinstance(value, int) else f"{value:g}"
    return f"{text} {_e(unit)}"


def render_thresholds(insights: Mapping[str, Any]) -> str:
    """The closing section listing every judgement threshold, flagging changed ones."""
    block = insights.get("thresholds")
    rows = block.get("thresholds") if isinstance(block, Mapping) else None
    if not isinstance(rows, list) or not rows:
        return ""
    entries = [row for row in rows if isinstance(row, Mapping)]
    changed = [row for row in entries if row.get("modified")]
    body = "".join(
        f"<tr{' class=modified' if row.get('modified') else ''}>"
        f"<td><code>{_e(row.get('id'))}</code></td>"
        f'<td class="value">{_threshold_value(row.get("value"), row.get("unit"))}</td>'
        + (
            f"<td><strong>Changed</strong> (default "
            f"{_threshold_value(row.get('default'), row.get('unit'))})</td>"
            if row.get("modified")
            else "<td>Default</td>"
        )
        + f"<td>{_e(row.get('description'))}</td><td>{_e(row.get('drives'))}</td></tr>"
        for row in entries
    )
    changed_note = (
        "<p><strong>Changed for this report:</strong></p><ul>"
        + "".join(
            f"<li><code>{_e(row.get('id'))}</code>: "
            f"{_threshold_value(row.get('value'), row.get('unit'))} (default "
            f"{_threshold_value(row.get('default'), row.get('unit'))})</li>"
            for row in changed
        )
        + "</ul>"
        if changed
        else "<p>Every threshold is at its default value.</p>"
    )
    return (
        '<section class="section thresholds" id="thresholds" aria-labelledby="thresholds-heading">'
        '<h2 id="thresholds-heading">Thresholds used in this report</h2>'
        '<p class="section-intro">These values turn measurements into the grades, signals and '
        "tile colours in the brief. They are review prompts chosen for readability, not industry "
        "benchmarks. The grade criteria for each metric and language are in "
        "<code>GRADING_CRITERIA.md</code> in the CodeSpyglass repository. To change them, pass <code>--thresholds FILE</code> to "
        "<code>codespyglass scan</code>, where FILE is a JSON object of threshold ids and values, "
        'for example <code>{"review.independent_share_best": 0.8}</code>.</p>'
        f"{changed_note}"
        f"<details><summary>All {len(entries)} thresholds ({len(changed)} changed)</summary>"
        '<div class="table-wrap"><table><thead><tr><th>Threshold</th><th>Value</th>'
        "<th>Status</th><th>What it means</th><th>What it drives</th></tr></thead>"
        f"<tbody>{body}</tbody></table></div></details></section>"
    )


FULL_DETAIL_OPEN = (
    '<details class="full-detail" id="full-detail"><summary>Show the full assessment'
    "<span>Composition, contributor activity, every metric with its criteria, and the technical "
    "evidence behind this summary.</span></summary>"
)
FULL_DETAIL_CLOSE = "</details>"
