"""Pseudonymous contributor activity with offline SVG and complete native evidence."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Callable, Mapping, Sequence
from html import escape as escape_html
from typing import Any

from codespyglass.renderers.developer_rework import render_rework_html
from codespyglass.renderers.line_units import KLOC_JS, LINE_UNITS_NOTE, format_kloc

STATIC_TABLE_ROWS = 1_000

_DETAIL_COLUMNS = (
    ("developer_label", "Contributor", "text"),
    ("language", "Language / file format", "text"),
    ("year", "Year (UTC)", "number"),
    ("additions", "Added", "number"),
    ("deletions", "Removed", "number"),
    ("average_additions", "Added rate", "number"),
    ("average_deletions", "Removed rate", "number"),
    ("observed_days", "Observed span", "number"),
)
_AVERAGE_COLUMNS = (
    ("developer_label", "Contributor", "text"),
    ("language", "Language / file format", "text"),
    ("average_additions", "Added rate", "number"),
    ("average_deletions", "Removed rate", "number"),
    ("observed_days", "Observed span", "number"),
    ("additions", "Added total", "number"),
    ("deletions", "Removed total", "number"),
)

DEVELOPER_STYLE = """
.dev-section{margin:1rem 0;padding:.85rem;border:1px solid #cbd5e1;border-radius:8px;background:#fff;min-width:0}.dev-section [hidden]{display:none!important}.dev-section h3{font-size:1.15rem;margin:.1rem 0 .5rem}.dev-section h4{font-size:1rem;margin:.3rem 0}.dev-help,.dev-status{font-size:.83rem;color:#40556a;overflow-wrap:anywhere}.dev-context{border-left:3px solid #075985;background:#eff6ff;padding:.55rem .7rem}.dev-kpis{display:flex;gap:.55rem;flex-wrap:wrap;margin:.7rem 0}.dev-kpis span{font-size:.85rem;border:1px solid #cbd5e1;border-radius:5px;padding:.4rem .6rem}.dev-controls{display:flex;flex-wrap:wrap;gap:.65rem;align-items:end;margin:.75rem 0}.dev-controls label{display:flex;flex-direction:column;gap:.25rem;font-size:.83rem;font-weight:650;min-width:0;flex:1 1 190px}.dev-controls select,.dev-section button{font:inherit;color:#10283f;padding:.4rem .5rem;border:1px solid #94a3b8;border-radius:4px;background:#fff;min-width:0;max-width:100%}.dev-controls select[multiple]{min-height:100px}.dev-section button{cursor:pointer;font-size:.82rem;background:#f1f5f9}.dev-section :is(button,select,[tabindex],summary):focus-visible{outline:3px solid #f1a82b;outline-offset:3px}.dev-chart-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.8rem}.dev-chart-panel{min-width:0;border:1px solid #cbd5e1;border-radius:6px;padding:.6rem;background:#f8fafc}.dev-chart{display:block;width:100%;height:300px}.dev-chart text{font:11px system-ui,sans-serif;fill:#34485b}.dev-legend{display:flex;flex-wrap:wrap;gap:.35rem .8rem;font-size:.8rem;margin:.55rem 0}.dev-legend span{display:inline-flex;align-items:center;gap:.3rem}.dev-swatch{display:inline-block;width:12px;height:12px;border-radius:3px;border:1px solid #34485b;flex-shrink:0}.dev-table-wrap{overflow:auto;max-width:100%;border:1px solid #cbd5e1;border-radius:5px;margin:.5rem 0}.dev-table{width:100%;min-width:570px;font-size:.8rem}.dev-table caption{text-align:left;font-weight:750;padding:.5rem}.dev-table th,.dev-table td{padding:.4rem .45rem;text-align:left;overflow-wrap:anywhere;vertical-align:top}.dev-table th{font-weight:700}.dev-complete{white-space:pre;overflow:auto;max-height:400px;padding:.65rem;border:1px solid #cbd5e1;background:#f8fafc;font-size:.78rem}.dev-section details{margin:.65rem 0!important}.dev-error{color:#991b1b;font-weight:650}
@media(max-width:950px){.dev-chart-grid{grid-template-columns:1fr}}@media(max-width:600px){.dev-section{padding:.6rem}.dev-controls label{flex-basis:100%}.dev-chart-panel{padding:.45rem}}
.dev-language-table th button{display:flex;align-items:center;justify-content:space-between;gap:.4rem;width:100%;font-weight:700;text-align:left;background:#f8fafc}.dev-language-table th[aria-sort="ascending"] button,.dev-language-table th[aria-sort="descending"] button{background:#e0f2fe}.dev-pagination{display:flex;flex-wrap:wrap;gap:.6rem;align-items:center;margin:.5rem 0}.dev-language-help{max-width:95ch}
.dev-kind{display:block;font-size:.73rem;color:#40556a;max-width:24ch}.dev-short{display:inline-block;margin:.2rem 0;padding:.1rem .3rem;background:#fef3c7;color:#78350f;border:1px solid #b45309;border-radius:3px;font-size:.72rem}.dev-info-trigger{display:inline-block;min-height:24px;min-width:24px;padding:.1rem 0;border-bottom:1px dotted currentColor;cursor:help}.dev-info-popup[hidden]{display:none!important}.dev-info-popup{position:fixed;z-index:1000;max-width:min(24rem,90vw);max-height:240px;overflow:auto;padding:.6rem .8rem;border:1px solid #64748b;border-radius:5px;background:#fff;color:#182536;box-shadow:0 4px 18px #18253633;font-size:.8rem;overflow-wrap:anywhere}.dev-info-popup ul{padding-left:1.2rem;margin:.3rem 0}.dev-sparkline{display:block;width:180px;height:48px}.dev-spark-caption{display:block;font-size:.7rem;color:#40556a}.dev-spark-legend{display:inline-flex;gap:.7rem;flex-wrap:wrap}.dev-spark-added{color:#166534}.dev-spark-removed{color:#991b1b}
.dev-language-table{min-width:900px}.dev-sparkline{width:160px;height:36px;margin:.15rem 0}.dev-contributor-line{white-space:nowrap;font-weight:650}.dev-spark-totals{display:inline;font-size:.75rem;white-space:nowrap}.dev-spark-unmeasured{display:inline;font-size:.75rem;color:#536477;margin:.3rem 0}
"""

_AGGREGATION = r"""
function buildDeveloperActivityView(report, product = '', selectedIds = null, mode = 'aggregate') {
  const list = value => Array.isArray(value) ? value : [], count = value => Number.isFinite(value) && value >= 0 ? value : 0;
  const compare = (a,b) => a < b ? -1 : a > b ? 1 : 0;
  const developers = list(report.developers), known = new Map(developers.map((developer,index) => [developer.id,{...developer,index,color:`hsl(${index * 137 % 360}, 62%, 36%)`}]));
  const selected = new Set(selectedIds === null ? developers.map(developer => developer.id) : selectedIds.filter(id => known.has(id)));
  const matches = record => !product || record.repository === product;
  const scopedRepositories = list(report.repositories).filter(repository => !product || repository.path === product);
  const measuredRepositories = scopedRepositories.filter(repository => Number.isFinite(repository.commits)).length;
  const measurementAvailable = Boolean(report.totals && Number.isFinite(report.totals.commits) && measuredRepositories);
  const unavailableRepositories = scopedRepositories.filter(repository => !Number.isFinite(repository.commits)).map(repository => ({path:repository.path,status:repository.status,reason:repository.reason || 'Repository history was not measured.'}));
  const scopedRepositoryRecords = list(report.repository_developers).filter(matches);
  const repositoryRecords = scopedRepositoryRecords.filter(record => selected.has(record.developer_id));
  const productTimeline = list(report.timeline).filter(matches);
  const timeline = productTimeline.filter(record => selected.has(record.developer_id));
  const totals = {commits:0,file_change_entries:0,additions:0,deletions:0,binary_file_entries:0};
  const perDeveloper = new Map(developers.map(developer => [developer.id,0]));
  repositoryRecords.forEach(record => { for (const key of Object.keys(totals)) { if (totals[key] === null) continue; if (['additions','deletions'].includes(key) && record[key] === null) totals[key] = null; else totals[key] += count(record[key]); } });
  scopedRepositoryRecords.forEach(record => perDeveloper.set(record.developer_id,(perDeveloper.get(record.developer_id) || 0) + count(record.commits)));
  if (!measurementAvailable) for (const key of Object.keys(totals)) totals[key] = null;
  const monthlyPerDeveloper = new Map(); productTimeline.forEach(record => monthlyPerDeveloper.set(record.developer_id,(monthlyPerDeveloper.get(record.developer_id) || 0) + count(record.commits)));
  const activityCount = id => Math.max(perDeveloper.get(id) || 0,monthlyPerDeveloper.get(id) || 0);
  const recorded = new Set([...scopedRepositoryRecords,...productTimeline].map(record => record.developer_id));
  const rankingCount = id => !product && !recorded.has(id) ? count(known.get(id).commits) : activityCount(id);
  const contributorOrder = developers.map(developer => developer.id).sort((a,b) => rankingCount(b) - rankingCount(a) || known.get(a).index - known.get(b).index);
  const active = contributorOrder.filter(id => selected.has(id) && activityCount(id) > 0);
  const top = new Set(active.slice(0,8)), remainder = active.filter(id => !top.has(id));
  const series = mode === 'developer'
    ? active.slice(0,8).map(id => ({id,label:known.get(id).label || id,color:known.get(id).color,ids:[id]})).concat(remainder.length ? [{id:'activity-other',label:`Other ${remainder.length} contributors`,color:'#64748b',ids:remainder}] : [])
    : [{id:'activity-aggregate',label:'Selected contributors',color:'#075985',ids:[...selected]}];
  const segments = counts => series.map(group => ({id:group.id,label:group.label,color:group.color,commits:group.ids.reduce((total,id) => total + (counts.get(id) || 0),0)}));
  const monthIndex = value => { const match = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(String(value || '').slice(0,7)); return match ? Number(match[1]) * 12 + Number(match[2]) - 1 : null; };
  const monthName = value => String(Math.floor(value / 12)).padStart(4,'0') + '-' + String(value % 12 + 1).padStart(2,'0');
  const observed = productTimeline.map(record => monthIndex(record.month)).filter(value => value !== null);
  const requestedStart = monthIndex(report.since), requestedEnd = monthIndex(report.until);
  let start = requestedStart === null ? observed.length ? observed.reduce((minimum,value) => Math.min(minimum,value),Infinity) : null : requestedStart;
  let end = requestedEnd === null ? observed.length ? observed.reduce((maximum,value) => Math.max(maximum,value),-Infinity) : null : requestedEnd;
  const originalStart = start;
  if (start !== null && end !== null && end - start + 1 > 1200) start = end - 1198;
  const byMonth = new Map();
  timeline.forEach(record => { if (!byMonth.has(record.month)) byMonth.set(record.month,new Map()); const values = byMonth.get(record.month); values.set(record.developer_id,(values.get(record.developer_id) || 0) + count(record.commits)); });
  const monthly = [];
  if (start !== null && end !== null && start <= end) for (let index = start; index <= end; index++) { const month = monthName(index), values = byMonth.get(month) || new Map(); monthly.push({month,display_month:month,total:measurementAvailable ? [...values.values()].reduce((a,b) => a+b,0) : null,segments:segments(values)}); }
  if (start !== originalStart) { const values = new Map(); timeline.forEach(record => { const index = monthIndex(record.month); if (index !== null && index >= originalStart && index < start) values.set(record.developer_id,(values.get(record.developer_id) || 0) + count(record.commits)); }); const period = `${monthName(originalStart)} to ${monthName(start-1)}`; monthly.unshift({month:'Earlier',display_month:`Earlier (${period})`,total:measurementAvailable ? [...values.values()].reduce((a,b) => a+b,0) : null,segments:segments(values)}); }
  const byRepository = new Map();
  repositoryRecords.forEach(record => { if (!byRepository.has(record.repository)) byRepository.set(record.repository,new Map()); const values = byRepository.get(record.repository); values.set(record.developer_id,(values.get(record.developer_id) || 0) + count(record.commits)); });
  const repositories = scopedRepositories.map(repository => { const values = byRepository.get(repository.path) || new Map(), available = measurementAvailable && Number.isFinite(repository.commits); return {repository:repository.path,label:repository.name || repository.path,total:available ? [...values.values()].reduce((a,b) => a+b,0) : null,status:repository.status,segments:segments(values)}; }).sort((a,b) => (b.total || 0) - (a.total || 0) || compare(a.repository,b.repository));
  let repositoryBars = repositories;
  if (repositories.length > 24) { const rest = repositories.slice(23), sums = new Map(series.map(group => [group.id,0])); rest.forEach(repository => repository.segments.forEach(segment => sums.set(segment.id,sums.get(segment.id) + segment.commits))); repositoryBars = repositories.slice(0,23).concat([{repository:'activity-other-repositories',label:`Other ${rest.length} repositories`,total:rest.reduce((total,repository) => total + (repository.total || 0),0),status:rest.some(repository => repository.total === null || repository.status !== 'completed') ? 'partial' : 'completed',segments:series.map(group => ({id:group.id,label:group.label,color:group.color,commits:sums.get(group.id)}))}]); }
  const areasByDeveloper = new Map();
  list(report.areas).filter(record => matches(record) && selected.has(record.developer_id)).forEach(record => { if (!areasByDeveloper.has(record.developer_id)) areasByDeveloper.set(record.developer_id,[]); areasByDeveloper.get(record.developer_id).push(record); });
  const areas = [];
  contributorOrder.filter(id => selected.has(id)).forEach(id => { const entries = (areasByDeveloper.get(id) || []).slice().sort((a,b) => count(b.file_change_entries) - count(a.file_change_entries) || count(b.additions) + count(b.deletions) - count(a.additions) - count(a.deletions) || compare(String(a.repository),String(b.repository)) || compare(String(a.area),String(b.area))); areas.push(...entries.slice(0,5)); });
  return {selected:contributorOrder.filter(id => selected.has(id)),contributorOrder,series,totals,monthly,repositories,repositoryBars,measurementAvailable,measuredRepositories,repositoriesTotal:scopedRepositories.length,unavailableRepositories,areas:areas.slice(0,1000),areasOmitted:Math.max(0,areas.length-1000),topContributors:top.size,otherContributors:remainder.length,range:{start:originalStart === null ? null : monthName(originalStart),end:end === null ? null : monthName(end),limited:start !== originalStart,requested:requestedStart !== null || requestedEnd !== null}};
}
"""

_LANGUAGE_AGGREGATION = r"""
function buildDeveloperLanguageActivity(report, product = '', selectedIds = null, language = '') {
  const list = value => Array.isArray(value) ? value : [], compare = (a,b) => a < b ? -1 : a > b ? 1 : 0;
  const developers = list(report.developers), names = new Map(developers.map((developer,index) => [developer.id,{label:developer.label || developer.id,index}]));
  const selected = new Set(selectedIds === null ? names.keys() : selectedIds.filter(id => names.has(id)));
  const records = list(report.language_activity), coverage = report.language_activity_coverage || {};
  const groups = new Map(), counts = ['additions','deletions','file_change_entries','binary_file_entries'];
  for (const record of records) {
    if ((product && record.repository !== product) || !selected.has(record.developer_id) || (language && record.language !== language)) continue;
    const year = Number.isInteger(record.year) ? record.year : null;
    const label = typeof record.language === 'string' && record.language ? record.language : 'unknown';
    const key = JSON.stringify([record.developer_id,label,year]);
    if (!groups.has(key)) groups.set(key,{developer_id:record.developer_id,developer_label:names.get(record.developer_id).label,language:label,year,additions:0,deletions:0,file_change_entries:0,binary_file_entries:0});
    const row = groups.get(key);
    for (const field of counts) {
      const total = row[field] + record[field];
      row[field] = !Number.isSafeInteger(row[field]) || !Number.isSafeInteger(record[field]) || record[field] < 0 || !Number.isSafeInteger(total) ? null : total;
    }
  }
  const rows = [...groups.values()].sort((a,b) => names.get(a.developer_id).index - names.get(b.developer_id).index || compare(a.language,b.language) || (a.year === null) - (b.year === null) || (a.year || 0) - (b.year || 0));
  for (const row of rows) {
    row.binary_only = row.binary_file_entries > 0 && row.file_change_entries === row.binary_file_entries;
    if (row.binary_only) row.additions = row.deletions = null;
  }
  const repository = list(report.repositories).find(item => item.path === product);
  const available = Array.isArray(report.language_activity) && ['completed','partial'].includes(coverage.status) && (!product || !repository || Number.isFinite(repository.commits) || rows.length > 0);
  return {rows,available,coverageStatus:coverage.status || 'not collected'};
}

function buildDeveloperContributionView(report, product = '', selectedIds = null, options = {}) {
  const list=value=>Array.isArray(value)?value:[], compare=(a,b)=>a<b?-1:a>b?1:0;
  const counts=['additions','deletions','file_change_entries','binary_file_entries'];
  const names=new Map(list(report.developers).map((developer,index)=>[developer.id,{...developer,index,label:developer.label || developer.id}]));
  const selected=new Set(selectedIds===null?names.keys():selectedIds.filter(id=>names.has(id)));
  const scoped=list(report.language_activity).filter(row=>(!product || row.repository===product) && selected.has(row.developer_id));
  const historyRepositories=list(report.repositories).filter(repository=>!product || repository.path===product);
  const historyComplete=historyRepositories.length>0?historyRepositories.every(repository=>repository.status==='completed' && Number.isFinite(repository.commits)):report.status==='completed';
  const detail=options.view==='detail', separate=options.languageDisplay==='separate';
  const chosen=Array.isArray(options.languages)?new Set(options.languages):null;
  const day=value=>{const parsed=typeof value==='string'?Date.parse(value):NaN;return Number.isFinite(parsed)?Math.floor(parsed/86400000):null;};
  const year=value=>Number.isInteger(value) && value>=1 && value<=9999?value:null;
  const yearDay=(value,end=false)=>Math.floor(Date.parse(`${String(value).padStart(4,'0')}-${end?'12-31':'01-01'}T00:00:00Z`)/86400000);
  const dayText=value=>Number.isFinite(value)?new Date(value*86400000).toISOString().slice(0,10):null;
  const spans=new Map([...selected].map(id=>[id,{first:Infinity,last:-Infinity,firstKnown:false,lastKnown:false,minYear:Infinity,maxYear:-Infinity,rowsComplete:true,rowCount:0,repositories:new Set(),datedRepositories:new Set(),repositoryDatesComplete:true,repositoryCount:0,repositoryFirst:Infinity,repositoryLast:-Infinity,rosterDatesComplete:false,rosterFirst:null,rosterLast:null}]));
  const bounds=row=>{const first=day(row.first_commit_at),last=day(row.last_commit_at);return {first,last,valid:first!==null && last!==null && last>=first};};
  const note=(id,row)=>{
    const span=spans.get(id);if(!span)return;
    const {first,last,valid}=bounds(row),observedYear=year(row.year);
    if(valid){span.first=Math.min(span.first,first);span.firstKnown=true;span.last=Math.max(span.last,last);span.lastKnown=true;}
    if(observedYear!==null){span.minYear=Math.min(span.minYear,observedYear);span.maxYear=Math.max(span.maxYear,observedYear);}
  };
  scoped.forEach(row=>{const span=spans.get(row.developer_id),range=bounds(row),observedYear=year(row.year);span.rowCount++;span.repositories.add(row.repository);span.rowsComplete=span.rowsComplete && range.valid && observedYear!==null && Number(dayText(range.first).slice(0,4))===observedYear && Number(dayText(range.last).slice(0,4))===observedYear;note(row.developer_id,row);});
  list(report.repository_developers).filter(row=>(!product || row.repository===product) && selected.has(row.developer_id)).forEach(row=>{const span=spans.get(row.developer_id),range=bounds(row);span.repositoryCount++;span.repositoryDatesComplete=span.repositoryDatesComplete && range.valid;if(range.valid){span.datedRepositories.add(row.repository);span.repositoryFirst=Math.min(span.repositoryFirst,range.first);span.repositoryLast=Math.max(span.repositoryLast,range.last);}});
  if(!product) for(const [id,developer] of names)if(selected.has(id)){const span=spans.get(id),range=bounds(developer);span.rosterDatesComplete=range.valid;span.rosterFirst=range.first;span.rosterLast=range.last;}
  const sum=(target,row)=>{for(const field of counts){const total=target[field]+row[field];target[field]=!Number.isSafeInteger(target[field]) || !Number.isSafeInteger(row[field]) || row[field]<0 || !Number.isSafeInteger(total)?null:total;}};
  const empty=()=>({additions:0,deletions:0,file_change_entries:0,binary_file_entries:0});
  const groups=new Map();
  for(const record of scoped){
    const label=typeof record.language==='string' && record.language?record.language:'unknown';
    const included=chosen===null || chosen.has(label);
    if(options.languageMode==='exclude'?included:!included)continue;
    const kind=['ai_coauthored','no_ai_coauthor_recorded'].includes(record.contribution_kind)?record.contribution_kind:'unknown';
    const observedYear=year(record.year),language=separate?label:'all',key=JSON.stringify([record.developer_id,kind,language,detail?observedYear:null]);
    if(!groups.has(key))groups.set(key,{...empty(),developer_id:record.developer_id,developer_label:names.get(record.developer_id).label,contribution_kind:kind,language,year:detail?observedYear:null,languages:new Set(),annual:new Map(),monthly:new Map(),monthlyComplete:true});
    const row=groups.get(key);row.languages.add(label);sum(row,record);
    if(observedYear!==null){if(!row.annual.has(observedYear))row.annual.set(observedYear,{...empty(),year:observedYear});sum(row.annual.get(observedYear),record);}
    const months=list(record.monthly_changes),monthSum=empty();
    if(!Array.isArray(record.monthly_changes))row.monthlyComplete=false;
    for(const item of months){
      if(typeof item.month!=='string' || !/^\d{4}-(0[1-9]|1[0-2])$/.test(item.month) || Number(item.month.slice(0,4))!==observedYear){row.monthlyComplete=false;continue;}
      if(!row.monthly.has(item.month))row.monthly.set(item.month,{...empty(),month:item.month});
      sum(row.monthly.get(item.month),item);sum(monthSum,item);
    }
    if(counts.some(field=>monthSum[field]!==record[field]))row.monthlyComplete=false;
  }
  const binaryUnknown=row=>{row.binary_only=row.binary_file_entries>0 && row.file_change_entries===row.binary_file_entries;if(row.binary_only)row.additions=row.deletions=null;return row;};
  const rows=[];
  for(const row of groups.values()){
    row.scope_history_complete=historyComplete;
    const span=spans.get(row.developer_id),completeRepositories=span.repositoryCount>0 && span.repositoryDatesComplete && [...span.repositories].every(repository=>span.datedRepositories.has(repository));
    const covers=(first,last)=>Number.isFinite(first) && Number.isFinite(last) && last>=first && (!Number.isFinite(span.minYear) || Number(dayText(first).slice(0,4))<=span.minYear && Number(dayText(last).slice(0,4))>=span.maxYear);
    let first=span.first,last=span.last,exact=false;
    if(span.rosterDatesComplete && covers(span.rosterFirst,span.rosterLast)){first=span.rosterFirst;last=span.rosterLast;exact=true;}
    else if(completeRepositories && covers(span.repositoryFirst,span.repositoryLast)){first=span.repositoryFirst;last=span.repositoryLast;exact=true;}
    else exact=span.rowCount>0 && span.rowsComplete && covers(first,last);
    const fallback=Number.isFinite(span.minYear) && Number.isFinite(span.maxYear);
    let start=exact?first:fallback?yearDay(span.minYear):null,end=exact?last:fallback?yearDay(span.maxYear,true):null;
    const fullStart=start,fullEnd=end;
    if(detail && row.year!==null && start!==null){start=Math.max(start,yearDay(row.year));end=Math.min(end,yearDay(row.year,true));}
    if(start!==null && end<start){exact=false;start=fallback?yearDay(detail && row.year!==null?row.year:span.minYear):null;end=fallback?yearDay(detail && row.year!==null?row.year:span.maxYear,true):null;}
    const days=start!==null && end>=start?end-start+1:null;
    const denominator=exact && days!==null?Math.max(30,days)/365.25:fallback?detail?1:span.maxYear-span.minYear+1:null;
    row.span_basis=exact?'observed_commit_days':fallback?'calendar_year_fallback':'unavailable';
    row.observed_days=exact?days:null;row.rate_days=exact && days!==null?Math.max(30,days):null;
    row.span_start=dayText(start);row.span_end=dayText(end);row.full_span_start=dayText(fullStart);row.full_span_end=dayText(fullEnd);
    row.span_years=exact?Number(dayText(fullEnd).slice(0,4))-Number(dayText(fullStart).slice(0,4))+1:fallback?span.maxYear-span.minYear+1:null;
    row.active_years=row.annual.size;row.short_history=exact && days!==null && days<90;
    row.included_languages=[...row.languages].sort(compare);delete row.languages;
    row.annual=[...row.annual.values()].sort((a,b)=>a.year-b.year).map(binaryUnknown);
    row.monthly_available=row.monthlyComplete;
    row.monthly=row.monthlyComplete?[...row.monthly.values()].sort((a,b)=>compare(a.month,b.month)).map(binaryUnknown):[];
    delete row.monthlyComplete;binaryUnknown(row);
    row.average_additions=row.additions!==null && denominator?row.additions/denominator:null;
    row.average_deletions=row.deletions!==null && denominator?row.deletions/denominator:null;
    row.total_changes=row.additions!==null && row.deletions!==null && Number.isSafeInteger(row.additions+row.deletions)?row.additions+row.deletions:null;
    rows.push(row);
  }
  rows.sort((a,b)=>names.get(a.developer_id).index-names.get(b.developer_id).index || compare(a.contribution_kind,b.contribution_kind) || compare(a.language,b.language) || (a.year===null)-(b.year===null) || (a.year || 0)-(b.year || 0));
  const coverage=report.language_activity_coverage || {},repository=list(report.repositories).find(item=>item.path===product);
  return {rows,available:Array.isArray(report.language_activity) && ['completed','partial'].includes(coverage.status) && (!product || !repository || Number.isFinite(repository.commits) || rows.length>0),coverageStatus:coverage.status || 'not collected'};
}

function developerSparklineWindow(report) {
  const index=value=>{if(typeof value!=='string' || !/^\d{4}-\d{2}-\d{2}/.test(value))return null;const date=new Date(value);return Number.isFinite(date.getTime())?date.getUTCFullYear()*12+date.getUTCMonth():null;};
  const collected=index(report.collected_at),until=index(report.until);
  const last=collected!==null && until!==null?Math.min(collected,until):collected!==null?collected:until;
  const name=value=>`${Math.floor(value/12)}-${String(value%12+1).padStart(2,'0')}`;
  return last===null || last<23?null:{first:last-23,last,start:name(last-23),end:name(last)};
}

function developerLanguageSourceIncomplete(report) {
  const coverage=report.language_activity_coverage || {};
  const omitted=['omitted_file_change_entries','omitted_additions','omitted_deletions','omitted_binary_file_entries'];
  return coverage.row_limit_reached===true || omitted.some(key=>Number.isFinite(coverage[key]) && coverage[key]>0) || Number.isFinite(coverage.reported_file_change_entries) && Number.isFinite(coverage.file_change_entries) && coverage.reported_file_change_entries<coverage.file_change_entries;
}

function developerSparklineHistoryComplete(record, report) {
  if(typeof record.scope_history_complete==='boolean')return record.scope_history_complete;
  const repositories=Array.isArray(report.repositories)?report.repositories:[];
  return repositories.length>0?repositories.every(repository=>repository.status==='completed' && Number.isFinite(repository.commits)):report.status==='completed';
}

function buildDeveloperSparkline(record, report, window = developerSparklineWindow(report)) {
  const empty={months:[],status:'not_measured',maximum:0,additions:null,deletions:null,start:window?.start || null,end:window?.end || null};
  if(!window)return developerLanguageSourceIncomplete(report)?{...empty,status:'incomplete_source'}:empty;
  const name=value=>`${Math.floor(value/12)}-${String(value%12+1).padStart(2,'0')}`;
  const months=Array.from({length:24},(_,i)=>({month:name(window.first+i),additions:null,deletions:null,observed:false}));
  if(developerLanguageSourceIncomplete(report))return {...empty,months,status:'incomplete_source'};
  const entries=Array.isArray(record.monthly)?record.monthly:[];
  if(record.binary_only || record.monthly_available===false || record.monthly_available!==true && !entries.length)return {...empty,months};
  const index=value=>typeof value==='string' && /^\d{4}-(0[1-9]|1[0-2])/.test(value)?Number(value.slice(0,4))*12+Number(value.slice(5,7))-1:null;
  const actual=record.span_basis==='observed_commit_days';
  const positions=entries.map(entry=>index(entry.month)).filter(value=>value!==null);
  const first=actual?index(record.span_start):positions.length?positions.reduce((a,b)=>Math.min(a,b)):null;
  const last=actual?index(record.span_end):positions.length?positions.reduce((a,b)=>Math.max(a,b)):null;
  if(first===null || last===null || last<first || positions.some(value=>value<first || value>last))return {...empty,months};
  const byMonth=new Map(entries.map(entry=>[entry.month,entry]));
  let measured=0,maximum=0,additions=0,deletions=0;
  for(let offset=0;offset<months.length;offset++){
    const position=window.first+offset,point=months[offset];
    if(position<first || position>last)continue;
    point.observed=true;measured++;
    const entry=byMonth.get(point.month);
    for(const field of ['additions','deletions'])point[field]=entry?Number.isSafeInteger(entry[field]) && entry[field]>=0?entry[field]:null:0;
    if(point.additions===null || !Number.isSafeInteger(additions+point.additions))additions=null;else if(additions!==null)additions+=point.additions;
    if(point.deletions===null || !Number.isSafeInteger(deletions+point.deletions))deletions=null;else if(deletions!==null)deletions+=point.deletions;
    if(point.additions!==null)maximum=Math.max(maximum,point.additions);if(point.deletions!==null)maximum=Math.max(maximum,point.deletions);
  }
  const recordedZero=measured===0 && developerSparklineHistoryComplete(record,report);
  return {months,status:measured?additions===null || deletions===null?'partial':'measured':'outside_observed_span',recorded_zero:recordedZero,maximum,additions:measured?additions:recordedZero?0:null,deletions:measured?deletions:recordedZero?0:null,start:window.start,end:window.end};
}

function developerSparklineScale(rows, report, window = developerSparklineWindow(report)) {
  return rows.reduce((maximum,row)=>Math.max(maximum,buildDeveloperSparkline(row,report,window).maximum),1);
}

function developerSparklinePath(months, field, maximum) {
  let result='',connected=false;
  months.forEach((point,index)=>{const value=point[field];if(!Number.isFinite(value)){connected=false;return;}const x=4+152*index/23,y=18+(field==='deletions'?1:-1)*14*value/Math.max(1,maximum);result+=(connected?'L':'M')+x.toFixed(2)+','+y.toFixed(2);connected=true;});
  return result;
}

function developerPageState(total, page, size = 100) {
  const pages=Math.max(1,Math.ceil(total/size)),current=Math.max(0,Math.min(page,pages-1));
  return {page:current,pages,hidden:pages<=1,previousDisabled:current===0,nextDisabled:current>=pages-1};
}

function developerContributorRows(sortedRows, expanded = false, limit = 3) {
  const contributors=[...new Set(sortedRows.map(row=>row.developer_id))];
  const shown=new Set(expanded?contributors:contributors.slice(0,limit));
  return {rows:expanded?sortedRows.slice():sortedRows.filter(row=>shown.has(row.developer_id)),contributorCount:contributors.length,shownContributorCount:shown.size,collapsible:contributors.length>limit,expanded};
}

function sortDeveloperLanguageRows(rows, field = 'additions', direction = 'descending') {
  const numeric = new Set(['year','additions','deletions','file_change_entries','binary_file_entries','average_additions','average_deletions','observed_days','active_years','total_changes']);
  const compare = (a,b) => a < b ? -1 : a > b ? 1 : 0, sign = direction === 'ascending' ? 1 : -1;
  return rows.map((row,index) => ({row,index})).sort((a,b) => {
    const left = a.row[field], right = b.row[field];
    const leftMissing = left === null || left === undefined || (numeric.has(field) && !Number.isFinite(left));
    const rightMissing = right === null || right === undefined || (numeric.has(field) && !Number.isFinite(right));
    if (leftMissing !== rightMissing) return leftMissing ? 1 : -1;
    if (leftMissing) return a.index - b.index;
    const order = numeric.has(field) ? left - right : compare(String(left).toLowerCase(),String(right).toLowerCase());
    return sign * order || a.index - b.index;
  }).map(entry => entry.row);
}
"""

_CONTROLLER = (
    r"""
(() => {
  'use strict';
  /*AGGREGATION*/
  /*LANGUAGE_AGGREGATION*/
  /*LINE_UNITS*/
  const get = id => document.getElementById(id), host = get('developer-activity'), payload = get('codespyglass-developer-data');
  if (!host || !payload) return;
  try {
    const report = JSON.parse(payload.textContent), developers = Array.isArray(report.developers) ? report.developers : [], names = new Map(developers.map(developer => [developer.id,developer.label || developer.id]));
    const number = value => Number.isFinite(value) ? value.toLocaleString('en-US') : 'Not measured';
    const text = (tag,value) => { const element = document.createElement(tag); element.textContent = String(value); return element; };
    const svgElement = (tag,attributes={}) => { const element = document.createElementNS('http://www.w3.org/2000/svg',tag); for (const [key,value] of Object.entries(attributes)) element.setAttribute(key,String(value)); return element; };
    const product = get('dev-product'), selected = get('dev-contributors'), mode = get('dev-mode');
    const cellValue = (record,key) => key === 'developer_id' ? names.get(record[key]) || record[key] : ['additions','deletions'].includes(key) ? formatKloc(record[key]) : record[key] === null || record[key] === undefined ? 'Not measured' : typeof record[key] === 'number' ? number(record[key]) : record[key];
    const table = (target,caption,columns,records) => {
      const container = get(target); container.replaceChildren(); const element = text('table',''); element.className = 'dev-table'; element.append(text('caption',caption));
      const head = document.createElement('thead'), heading = document.createElement('tr'); columns.forEach(([_,label]) => { const cell = text('th',label); cell.scope='col'; heading.append(cell); }); head.append(heading); element.append(head);
      const body = document.createElement('tbody'); records.slice(0,1000).forEach(record => { const row = document.createElement('tr'); columns.forEach(([key]) => row.append(text('td',cellValue(record,key)))); body.append(row); });
      if (!records.length) { const row = document.createElement('tr'), cell = text('td','No collected records match these filters.'); cell.colSpan=columns.length; row.append(cell); body.append(row); }
      element.append(body); container.append(element);
      if (records.length > 1000) container.append(text('p',`Showing 1,000 of ${number(records.length)} rows. Complete native evidence below retains every collected record.`));
    };
    const language=get('dev-language'),languageBody=get('dev-language-rows'),languageView=get('dev-language-view'),languageDisplay=get('dev-language-display'),languageMode=get('dev-language-mode');
    const languageConfigs=/*LANGUAGE_COLUMNS*/;
    let languageHeaders=[],languageColumns=[],languageHeaderMode='';
    let languageSort='average_additions',languageDirection='descending',languagePage=0,languageScope='',languageExpanded=false;
    const languagePageSize = 100;
    const availableLanguages = [...new Set((Array.isArray(report.language_activity) ? report.language_activity : []).map(row => row.language).filter(value => typeof value === 'string' && value))].sort((a,b) => a < b ? -1 : a > b ? 1 : 0);
    for (const value of availableLanguages) { const option=text('option',value); option.value=value; option.selected=true; language.append(option); }
    const decimal=value=>Number.isFinite(value)?value.toLocaleString('en-US',{maximumFractionDigits:2}):'Not measured';
    const kindLabel=value=>value==='no_ai_coauthor_recorded'?'':value==='ai_coauthored'?'AI coauthor recorded':'AI coauthorship not assessed';
    const rateK=value=>{const shown=formatKloc(value);return shown==='Not measured'?shown:shown+'/year';};
    const rowTooltip=text('div','');rowTooltip.id='dev-row-tooltip';rowTooltip.className='dev-info-popup';rowTooltip.setAttribute('role','region');rowTooltip.setAttribute('aria-label','Contributor row details');rowTooltip.tabIndex=0;rowTooltip.hidden=true;
    const tooltipContent=text('div','');tooltipContent.id='dev-row-tooltip-content';tooltipContent.setAttribute('role','tooltip');rowTooltip.append(tooltipContent);host.append(rowTooltip);
    let tooltipTrigger=null,tooltipPinned=false,restoringTooltipFocus=false;
    const hideTooltip=()=>{if(tooltipTrigger){tooltipTrigger.setAttribute('aria-expanded','false');tooltipTrigger.removeAttribute('aria-describedby');}tooltipTrigger=null;tooltipPinned=false;rowTooltip.hidden=true;tooltipContent.replaceChildren();};
    const positionTooltip=()=>{if(!tooltipTrigger)return;rowTooltip.style.maxHeight=Math.min(240,Math.max(24,window.innerHeight-16))+'px';const rect=tooltipTrigger.getBoundingClientRect(),size=rowTooltip.getBoundingClientRect();rowTooltip.style.left=Math.max(8,Math.min(rect.left,window.innerWidth-size.width-8))+'px';rowTooltip.style.top=Math.max(8,Math.min(rect.bottom+5,window.innerHeight-size.height-8))+'px';};
    const infoTooltip=(label,description,contents)=>{
      const trigger=text('span',label);trigger.className='dev-info-trigger';trigger.tabIndex=0;trigger.setAttribute('role','button');trigger.setAttribute('aria-label',label+'. '+description);trigger.setAttribute('aria-expanded','false');trigger.setAttribute('aria-controls',rowTooltip.id);
      const show=()=>{if(tooltipTrigger!==trigger){hideTooltip();tooltipTrigger=trigger;}tooltipContent.replaceChildren(...contents());rowTooltip.hidden=false;trigger.setAttribute('aria-expanded','true');trigger.setAttribute('aria-describedby',tooltipContent.id);positionTooltip();};
      trigger.addEventListener('mouseenter',show);trigger.addEventListener('focus',()=>{if(!restoringTooltipFocus)show();});
      trigger.addEventListener('click',()=>{if(tooltipTrigger===trigger && tooltipPinned)hideTooltip();else{show();tooltipPinned=true;}});
      trigger.addEventListener('keydown',event=>{if(event.key==='Enter' || event.key===' '){event.preventDefault();trigger.click();}else if(tooltipTrigger===trigger && ['ArrowDown','ArrowUp','PageDown','PageUp'].includes(event.key)){event.preventDefault();rowTooltip.scrollTop+=(event.key==='ArrowDown'?40:event.key==='ArrowUp'?-40:event.key==='PageDown'?180:-180);}});
      return trigger;
    };
    document.addEventListener('pointerdown',event=>{if(tooltipTrigger && !tooltipTrigger.contains(event.target) && !rowTooltip.contains(event.target))hideTooltip();});
    document.addEventListener('focusin',event=>{if(tooltipTrigger && !tooltipTrigger.contains(event.target) && !rowTooltip.contains(event.target))hideTooltip();});
    document.addEventListener('keydown',event=>{if(event.key==='Escape' && tooltipTrigger){const trigger=tooltipTrigger,restore=rowTooltip.contains(document.activeElement);hideTooltip();if(restore){restoringTooltipFocus=true;trigger.focus({preventScroll:true});restoringTooltipFocus=false;}event.stopPropagation();}});
    window.addEventListener('scroll',positionTooltip,true);window.addEventListener('resize',positionTooltip);
    const sparklineWindow=developerSparklineWindow(report);
    const sparkline=(record,maximum)=>{
      const history=buildDeveloperSparkline(record,report,sparklineWindow),wrap=text('span','');
      if(history.status==='not_measured' || history.status==='incomplete_source'){wrap.className='dev-spark-unmeasured';wrap.textContent=history.status==='incomplete_source'?'Not fully measured':'Not measured';if(history.status==='incomplete_source')wrap.title='Language/year records were omitted by a collection limit; the 24-month timeline and totals are unknown.';return {chart:null,totals:wrap};}
      const description=(history.recorded_zero?'Complete scoped history: no recorded text-line changes in this window. ':'')+history.months.map(point=>`${point.month}: ${!point.observed?'outside observed history':point.additions===null || point.deletions===null?'line counts not measured':`+${formatKloc(point.additions)} added / -${formatKloc(point.deletions)} removed`}`).join('; ');
      const svg=svgElement('svg',{viewBox:'0 0 160 36',role:'img','aria-label':`Past 24 months, ${history.start} to ${history.end}. Shared scale ${formatKloc(maximum)}. Green added above zero, red removed below zero. ${description}`});svg.classList.add('dev-sparkline');const title=svgElement('title');title.textContent=description;svg.append(title);
      svg.append(svgElement('line',{x1:4,x2:156,y1:18,y2:18,stroke:'#e2e8f0'}));
      for(const [field,color] of [['deletions','#b91c1c'],['additions','#15803d']]){
        svg.append(svgElement('path',{d:developerSparklinePath(history.months,field,maximum),fill:'none',stroke:color,'stroke-width':1.6,'stroke-linecap':'round','stroke-linejoin':'round'}));
        history.months.forEach((point,index)=>{if(Number.isFinite(point[field]) && !Number.isFinite(history.months[index-1]?.[field]) && !Number.isFinite(history.months[index+1]?.[field]))svg.append(svgElement('circle',{cx:4+152*index/23,cy:18+(field==='deletions'?1:-1)*14*point[field]/maximum,r:1.6,fill:color}));});
      }
      wrap.append(svg);const totals=text('span','');totals.className='dev-spark-totals';totals.setAttribute('role','group');totals.setAttribute('aria-label','Totals within the displayed 24-month window');
      if(history.additions===null && history.deletions===null)totals.textContent='Not measured';
      else{const added=text('span',history.additions===null?'Not measured':'+'+formatKloc(history.additions)),removed=text('span',history.deletions===null?'Not measured':'-'+formatKloc(history.deletions));added.className='dev-spark-added';removed.className='dev-spark-removed';totals.append(added,document.createTextNode(' / '),removed);}
      totals.title=`${history.start} to ${history.end}; text-line changes only`;return {chart:wrap,totals};
    };
    const renderLanguageTable = () => {
      hideTooltip();
      const chosen = Array.from(selected.options).filter(option=>option.selected).map(option=>option.value);
      const languages=Array.from(language.options).filter(option=>option.selected).map(option=>option.value);
      const scope = JSON.stringify([product.value,chosen,languages,languageView.value,languageDisplay.value,languageMode.value]);
      if (scope !== languageScope) { languageScope=scope; languagePage=0; }
      if(languageHeaderMode!==languageView.value){
        languageHeaderMode=languageView.value;languageColumns=languageConfigs[languageHeaderMode].map(([field,label,type])=>({field,label,type}));languageHeaders=[];
        const heading=get('dev-language-head');heading.replaceChildren();languageSort=languageHeaderMode==='average'?'average_additions':'additions';languageDirection='descending';
        for(const {field,label,type} of languageColumns){const header=text('th',''),button=text('button',label+' '),indicator=text('span','↕');header.scope='col';header.dataset.languageSort=field;header.dataset.languageLabel=label;header.dataset.sortType=type;indicator.className='dev-sort-indicator';indicator.setAttribute('aria-hidden','true');button.type='button';button.append(indicator);button.addEventListener('click',()=>{languageDirection=field===languageSort&&languageDirection==='ascending'?'descending':'ascending';languageSort=field;languagePage=0;renderLanguageTable();});header.append(button);heading.append(header);languageHeaders.push(header);}
      }
      const view = buildDeveloperContributionView(report,product.value,chosen,{view:languageView.value,languages,languageMode:languageMode.value,languageDisplay:languageDisplay.value});
      const rows = sortDeveloperLanguageRows(view.rows,languageSort,languageDirection);
      const contributorRows=developerContributorRows(rows,languageExpanded);
      const pagination=developerPageState(contributorRows.rows.length,languagePage,languagePageSize);
      languagePage=pagination.page;
      const maximum=developerSparklineScale(rows,report,sparklineWindow);
      const start=languagePage*languagePageSize, visible=contributorRows.rows.slice(start,start+languagePageSize);
      languageBody.replaceChildren();
      for (const record of visible) {
        const row=document.createElement('tr');
        for (const {field} of languageColumns) {
          const raw=record[field],cell=text('td','');
          if(field==='developer_label'){const history=sparkline(record,maximum),line=text('span','');line.className='dev-contributor-line';line.append(document.createTextNode(record.developer_label),document.createTextNode(' · '),history.totals);cell.append(line);if(kindLabel(record.contribution_kind)){const kind=text('small',kindLabel(record.contribution_kind));kind.className='dev-kind';cell.append(kind);}if(history.chart)cell.append(history.chart);}
          else if(field==='language'){if(raw==='all')cell.append(infoTooltip('all','Included languages / file formats',()=>{const heading=text('strong','Included languages / file formats'),list=text('ul','');record.included_languages.forEach(value=>list.append(text('li',value)));return [heading,list];}));else cell.textContent=raw;}
          else if(field==='observed_days'){
            const label=raw===null?record.span_years!==null?`${record.span_years} calendar year(s)`:'Not measured':`${number(raw)} days · ${decimal(raw/(raw<365?30.4375:365.25))} ${raw<365?'months':'years'}`;
            cell.append(infoTooltip(label,'Observed period and rate calculation',()=>[text('span',`${record.span_start || '?'} to ${record.span_end || '?'}; ${record.active_years} active calendar year(s). ${record.span_basis==='calendar_year_fallback'?'Exact dates unavailable; rate uses whole calendar years.':record.rate_days>raw?'Rate uses the 30-day minimum.':'Inclusive observed UTC days.'}`)]));
            if(record.short_history){const badge=text('span',languageView.value==='detail'?'Short period':'Short history');badge.className='dev-short';cell.append(badge);}
          } else if(raw===null || raw===undefined)cell.textContent=record.binary_only?'Not measured (binary only)':'Not measured';
          else if(['average_additions','average_deletions'].includes(field)){cell.textContent=rateK(raw);cell.title=`${formatKloc(record[field==='average_additions'?'additions':'deletions'])} recorded text lines; ${record.span_basis==='calendar_year_fallback'?'whole-calendar-year fallback':`${number(record.rate_days)} denominator days / 365.25`}.`;}
          else if(['additions','deletions'].includes(field)){cell.textContent=formatKloc(raw);cell.title=formatKloc(raw)+' text lines in the selected period';}
          else cell.textContent=field==='year'?String(raw):number(raw);
          row.append(cell);
        }
        languageBody.append(row);
      }
      if (!visible.length) {
        const row=document.createElement('tr'), cell=text('td',view.available ? 'No collected line-change records match these filters.' : 'Language/year line changes were not measured for this selection.');
        cell.colSpan=languageColumns.length; row.append(cell); languageBody.append(row);
      }
      for (const header of languageHeaders) {
        const active=header.dataset.languageSort===languageSort, button=header.querySelector('button');
        header.setAttribute('aria-sort',active ? languageDirection : 'none');
        button.disabled=false;
        button.setAttribute('aria-label',`${header.dataset.languageLabel}, sort ${active && languageDirection==='ascending' ? 'descending' : 'ascending'}`);
        header.querySelector('.dev-sort-indicator').textContent=active ? languageDirection==='ascending' ? '▲' : '▼' : '↕';
      }
      get('dev-language-pagination').hidden=pagination.hidden;
      get('dev-language-prev').disabled=pagination.previousDisabled;
      get('dev-language-next').disabled=pagination.nextDisabled;
      const expand=get('dev-language-expand');expand.hidden=!contributorRows.collapsible;expand.textContent=languageExpanded?'Show top 3':`Show all ${number(contributorRows.contributorCount)} contributors`;expand.setAttribute('aria-expanded',String(languageExpanded));
      get('dev-language-window').textContent=(sparklineWindow?`Sparklines: ${sparklineWindow.start}–${sparklineWindow.end} (24 months). Totals beside contributor names cover these months; table totals cover the full selected period.`:'Sparklines: report month not recorded.')+(developerLanguageSourceIncomplete(report)?' Source rows were capped or omitted: timelines and 24-month totals are unknown. Table totals show retained observations only.':'');
      get('dev-language-count').textContent=view.available ? `${languageView.value==='average'?'Average':'Annual detail'}: ${contributorRows.shownContributorCount} of ${contributorRows.contributorCount} matching contributors shown${contributorRows.collapsible && !languageExpanded?' (top 3 in the current table order)':''}; ${contributorRows.rows.length ? `rows ${number(start+1)}–${number(start+visible.length)} of ${number(contributorRows.rows.length)}` : '0 matching rows'}. Collection coverage: ${view.coverageStatus}. ${languageMode.value==='exclude'?'Excluding':'Including'} ${languages.length} selected language(s)/format(s). Binary line changes are not measured.` : 'Language/year line changes were not measured for this selection. Older saved scans need to be rerun to collect this evidence.';
    };
    language.addEventListener('change',renderLanguageTable);
    languageView.addEventListener('change',renderLanguageTable);languageDisplay.addEventListener('change',renderLanguageTable);languageMode.addEventListener('change',renderLanguageTable);
    get('dev-languages-all').addEventListener('click',()=>{for(const option of language.options)option.selected=true;renderLanguageTable();});get('dev-languages-clear').addEventListener('click',()=>{for(const option of language.options)option.selected=false;renderLanguageTable();});
    get('dev-language-prev').addEventListener('click',()=>{languagePage=Math.max(0,languagePage-1);renderLanguageTable();});
    get('dev-language-next').addEventListener('click',()=>{languagePage+=1;renderLanguageTable();});
    get('dev-language-expand').addEventListener('click',()=>{languageExpanded=!languageExpanded;languagePage=0;renderLanguageTable();});
    const chartFrame = (id,label,height=300) => {
      const svg = get(id), width = Math.max(320,svg.clientWidth || 800); svg.replaceChildren(); svg.style.height=height+'px'; svg.setAttribute('viewBox',`0 0 ${width} ${height}`); svg.setAttribute('aria-label',label);
      return {svg,width,height};
    };
    const chartText = (svg,value,x,y,anchor='middle') => { const label = svgElement('text',{x,y,'text-anchor':anchor}); label.textContent=String(value); svg.append(label); return label; };
    const title = (element,value) => { const child = svgElement('title'); child.textContent=String(value); element.append(child); };
    const monthlyChart = view => {
      const {svg,width,height} = chartFrame('dev-month-chart','Monthly observed commits for the selected products and contributors');
      const left=48,top=18,bottom=50,plotWidth=width-left-16,plotHeight=height-top-bottom, maximum=Math.max(1,...view.monthly.map(row=>row.total));
      if (!view.measurementAvailable) { chartText(svg,'History was not measured for this selection.',width/2,height/2); return; }
      if (!view.monthly.length) { chartText(svg,'No observed monthly range is available.',width/2,height/2); return; }
      [0,.5,1].forEach(fraction => { const y=top+plotHeight*(1-fraction), line=svgElement('line',{x1:left,x2:width-16,y1:y,y2:y,stroke:'#cbd5e1'}); svg.append(line); chartText(svg,number(Math.round(maximum*fraction)),left-6,y+4,'end'); });
      const band=plotWidth/view.monthly.length, step=Math.max(1,Math.ceil(view.monthly.length/Math.max(2,Math.floor(plotWidth/70))));
      view.monthly.forEach((row,index) => { let y=top+plotHeight; row.segments.forEach(segment => { if (!segment.commits) return; const size=plotHeight*segment.commits/maximum; y-=size; const rectangle=svgElement('rect',{x:left+index*band+.5,y,width:Math.max(0,band-Math.min(2,band*.1)),height:size,fill:segment.color}); title(rectangle,`${row.display_month || row.month}: ${segment.label}: ${number(segment.commits)} observed commits; monthly total ${number(row.total)}`); svg.append(rectangle); }); if (index%step===0 || index===view.monthly.length-1) chartText(svg,row.month,left+(index+.5)*band,height-20,index===0?'start':index===view.monthly.length-1?'end':'middle'); });
    };
    const repositoryChart = view => {
      const height=Math.max(170,view.repositoryBars.length*29+38), {svg,width}=chartFrame('dev-repo-chart','Observed commits by repository and selected contributor',height);
      const left=Math.min(155,width*.42), right=44, plotWidth=width-left-right, maximum=Math.max(1,...view.repositoryBars.map(row=>row.total || 0));
      if (!view.measurementAvailable) { chartText(svg,'History was not measured for this selection.',width/2,80); return; }
      if (!view.repositoryBars.length) { chartText(svg,'No repository observations are available.',width/2,80); return; }
      view.repositoryBars.forEach((row,index) => { const y=20+index*29; const label=chartText(svg,String(row.label).length>23?String(row.label).slice(0,20)+'…':row.label,left-7,y+13,'end'); title(label,row.repository); let x=left; row.segments.forEach(segment=>{ if(!segment.commits)return; const size=plotWidth*segment.commits/maximum, rectangle=svgElement('rect',{x,y,width:size,height:18,fill:segment.color}); title(rectangle,`${row.label}: ${segment.label}: ${number(segment.commits)} observed commits${row.status!=='completed'?'; incomplete history coverage':''}`); svg.append(rectangle); x+=size; }); chartText(svg,row.total===null?'—':number(row.total),Math.min(width-4,x+6),y+13,'start'); });
    };
    const render = () => {
      const chosen = Array.from(selected.options).filter(option=>option.selected).map(option=>option.value), view=buildDeveloperActivityView(report,product.value,chosen,mode.value);
      if(view.contributorOrder.some((id,index)=>selected.options[index]?.value!==id)){const options=new Map(Array.from(selected.options).map(option=>[option.value,option]));view.contributorOrder.forEach(id=>selected.append(options.get(id)));}
      get('dev-filtered-commits').textContent=number(view.totals.commits); get('dev-filtered-touches').textContent=view.totals.commits===null?'Not measured':number(view.totals.file_change_entries);
      const legend=get('dev-chart-legend'); legend.replaceChildren(); view.series.forEach(series=>{ const item=text('span',''), swatch=text('i',''); swatch.className='dev-swatch'; swatch.style.backgroundColor=series.color; swatch.setAttribute('aria-hidden','true'); item.append(swatch,document.createTextNode(series.label)); legend.append(item); });
      get('dev-status').textContent =  `Contributors selected: ${number(view.selected.length)}. Repository history measured: ${view.measuredRepositories}/${view.repositoriesTotal}. ${!view.measurementAvailable?'Contributor totals are not measured for this selection. ':''}${view.unavailableRepositories.slice(0,3).map(repository=>repository.path+': '+repository.reason).join(' ')} ${view.range.start?`Monthly range ${view.range.start} to ${view.range.end} (${view.range.requested?'requested bounds where supplied; otherwise observed history':'observed history'}). `:'No dated monthly range was collected. '}${mode.value==='developer'&&view.otherContributors?`Charts show the ${number(view.topContributors)} highest-commit selected contributors separately and combine ${number(view.otherContributors)} into Other; counts are preserved. `:''}${view.range.limited?'Earlier months are combined into the Earlier bar; the remaining bars show the last 1,199 months. Complete evidence below retains every original month. ':''}${view.measurementAvailable?'Zero means no collected commits for that month, not verified inactivity when history is partial.':'Unavailable history is kept separate from measured zero activity.'}`;
      monthlyChart(view); repositoryChart(view);
      table('dev-month-table','Monthly totals for these filters',[['display_month','Month / period (UTC)'],['total','Observed commits']],view.monthly);
      table('dev-repo-table','Repository totals for these filters',[['label','Repository / product'],['total','Observed commits'],['status','History coverage']],view.repositories);
      table('dev-area-table','Top five changed areas per selected contributor',[['developer_id','Contributor'],['repository','Repository / product'],['area','Code area'],['commits','Observed commits'],['file_change_entries','File touches'],['additions','Text lines added'],['deletions','Text lines removed']],view.areas);
      get('dev-area-count').textContent=(view.areasOmitted?`${number(view.areasOmitted)} additional top-area rows are outside this preview; complete area evidence is below. `:'')+'Contributor groups follow observed commit totals, highest first. Each contributor’s areas are ranked by file touches. Areas are folder/path groupings; repeated changes can count again, and line counts exclude binary changes.';
      renderLanguageTable();
    };
    product.addEventListener('change',render); selected.addEventListener('change',render); mode.addEventListener('change',render);
    get('dev-all').addEventListener('click',()=>{ for(const option of selected.options)option.selected=true; render(); });
    get('dev-clear').addEventListener('click',()=>{ for(const option of selected.options)option.selected=false; render(); });
    get('dev-controls').hidden=false; get('dev-language-interactive').hidden=false; render();
    let timer; const resize=()=>{clearTimeout(timer);timer=setTimeout(render,150);}; window.addEventListener('resize',resize); if(window.ResizeObserver)new ResizeObserver(resize).observe(get('dev-charts'));
  } catch (_) { const status=get('dev-status'); if(status){status.textContent='Interactive charts could not be loaded. The complete readable contributor evidence below is still available.';status.classList.add('dev-error');} }
})();
""".replace("/*AGGREGATION*/", _AGGREGATION)
    .replace("/*LANGUAGE_AGGREGATION*/", _LANGUAGE_AGGREGATION)
    .replace("/*LINE_UNITS*/", KLOC_JS)
    .replace(
        "/*LANGUAGE_COLUMNS*/", json.dumps({"average": _AVERAGE_COLUMNS, "detail": _DETAIL_COLUMNS})
    )
)


def _number(value: Any) -> str:
    return (
        f"{value:,}" if isinstance(value, int) and not isinstance(value, bool) else "Not measured"
    )


def _color(index: int) -> str:
    return f"hsl({index * 137 % 360}, 62%, 36%)"


def _records(value: Any) -> list[dict[str, Any]]:
    return (
        [record for record in value if isinstance(record, dict)] if isinstance(value, list) else []
    )


def _safe_json(report: Mapping[str, Any]) -> str:
    return (
        json.dumps(report, ensure_ascii=False, separators=(",", ":"))
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _native_table(
    caption: str,
    columns: Sequence[tuple[str, str]],
    records: Sequence[dict[str, Any]],
    escape: Callable[[object], str],
    names: Mapping[str, str],
    *,
    colors: Mapping[str, str] | None = None,
) -> str:
    def value(record: Mapping[str, Any], key: str) -> str:
        raw = record.get(key)
        if key == "contribution_kind":
            return {
                "ai_coauthored": "AI coauthor recorded",
                "no_ai_coauthor_recorded": "—",
            }.get(str(raw), "AI coauthorship not assessed")
        if (
            "language" in record
            and key in {"additions", "deletions"}
            and type(record.get("binary_file_entries")) is int
            and record["binary_file_entries"] > 0
            and record.get("file_change_entries") == record["binary_file_entries"]
        ):
            return "Not measured (binary only)"
        if key in {"additions", "deletions"}:
            return format_kloc(raw)
        if key in {"developer_id", "id"}:
            return names.get(str(raw), str(raw or "Not supplied"))
        if raw is None:
            return "Not measured"
        if key == "year" and type(raw) is int:
            return str(raw)
        if isinstance(raw, bool):
            return "Yes" if raw else "No"
        return _number(raw) if isinstance(raw, int) and not isinstance(raw, bool) else str(raw)

    out = [
        f'<div class="dev-table-wrap" tabindex="0" role="group" aria-label="{escape(caption)}"><table class="dev-table"><caption>{escape(caption)}</caption><thead><tr>'
    ]
    out.extend(f'<th scope="col">{escape(label)}</th>' for _, label in columns)
    out.append("</tr></thead><tbody>")
    for record in records[:STATIC_TABLE_ROWS]:
        out.append("<tr>")
        for key, _ in columns:
            swatch = ""
            if colors is not None and key == "id" and str(record.get("id")) in colors:
                swatch = f'<span class="dev-swatch" aria-hidden="true" style="background:{colors[str(record["id"])]}"></span> '
            out.append(f"<td>{swatch}{escape(value(record, key))}</td>")
        out.append("</tr>")
    if not records:
        out.append(
            f'<tr><td colspan="{len(columns)}">No collected records in this dataset.</td></tr>'
        )
    out.append("</tbody></table></div>")
    if len(records) > STATIC_TABLE_ROWS:
        out.append(
            f'<p class="dev-help">Preview: {STATIC_TABLE_ROWS:,} of {len(records):,} rows. The compact text table below contains every collected row and can be copied into a spreadsheet.</p><details><summary>Read all {len(records):,} rows as a compact text table</summary>'
        )
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer, delimiter="\t", lineterminator="\n")
        writer.writerow([label for _, label in columns])
        writer.writerows([[value(record, key) for key, _ in columns] for record in records])
        # A single escaped text node keeps the complete no-JS evidence readable
        # without constructing hundreds of thousands of table cells.
        out.append(
            f'<pre class="dev-complete" tabindex="0" role="group" aria-label="{escape(caption + ": all records")}">{escape_html(buffer.getvalue(), quote=True)}</pre></details>'
        )
    return "\n".join(out)


def _language_section(report: Mapping[str, Any], escape: Callable[[object], str]) -> str:
    raw_coverage = report.get("language_activity_coverage")
    coverage = raw_coverage if isinstance(raw_coverage, dict) else {}
    out = [
        '<section id="developer-language-activity" aria-labelledby="dev-language-heading"><h4 id="dev-language-heading">Contributor line changes</h4>',
        "<details><summary>How rates, AI labels and totals are calculated</summary>",
        '<p class="dev-help dev-language-help">Added and removed text lines come from collected commits. Repeated edits count again. These counts do not measure productivity or current code ownership. Binary file changes have no measured line count; binary-only rows show Not measured.</p>',
        '<p class="dev-help dev-language-help">Product and contributor selections above apply here. The language selector changes only this table. Languages and file formats come from recorded filenames, including renamed and deleted files; they do not imply analyzer support.</p>',
        '<p class="dev-help dev-language-help">Average rates use the contributor’s first-to-last observed commit span in the selected products, inclusive UTC days / 365.25, with a 30-day minimum denominator. The same span applies across languages and coauthor classifications. Detail keeps annual totals and uses each year’s portion of that span for its rate, with the same minimum. Short history means fewer than 90 observed days; neither the span nor the rate establishes employment or time worked. Older evidence without dates uses whole calendar years, labelled in the row.</p>',
        '<p class="dev-help dev-language-help">AI labels describe recorded commit coauthors, not proof of AI-generated code. Absence of an AI label does not prove that AI was not used. Table totals cover the full selected period; signed totals beside contributor names cover the fixed 24-month sparkline window. Text changes include blank/comment lines and repeated edits. Annualized rates are not added together.</p>',
        "</details>",
        '<p class="dev-help dev-spark-legend"><span class="dev-spark-added">Green: added (+)</span><span class="dev-spark-removed">Red: removed (−)</span><span>Blank segments are outside observed history or not measured.</span></p>',
    ]
    if coverage:
        omitted_keys = (
            "omitted_file_change_entries",
            "omitted_additions",
            "omitted_deletions",
            "omitted_binary_file_entries",
        )
        total, retained = (
            coverage.get("file_change_entries"),
            coverage.get("reported_file_change_entries"),
        )
        if (
            coverage.get("row_limit_reached") is True
            or any(type(coverage.get(key)) is int and coverage[key] > 0 for key in omitted_keys)
            or type(total) is int
            and type(retained) is int
            and retained < total
        ):
            out.append(
                '<p class="dev-help">Language/year source rows were capped or omitted. Timelines and 24-month totals are not fully measured; table totals describe retained observations only.</p>'
            )
        out.append(
            f'<p class="dev-help">Language/year coverage for the full collection: {escape(coverage.get("status", "not supplied"))}. '
            f"File touches in reported rows: {_number(coverage.get('reported_file_change_entries'))} of {_number(coverage.get('file_change_entries'))}. "
            f"Unclassified file touches: {_number(coverage.get('unclassified_file_change_entries'))}.</p>"
        )
        limits = coverage.get("limitations")
        if isinstance(limits, list) and limits:
            out.append("<details><summary>Language/year collection limits</summary><ul>")
            out.extend("<li>" + escape(value) + "</li>" for value in limits)
            out.append("</ul></details>")
    else:
        out.append(
            '<p class="dev-help">Language/year line changes were not collected in this saved scan. Rerun the scan to add this evidence.</p>'
        )
    out.extend(
        [
            '<div id="dev-language-interactive" hidden><div class="dev-controls"><label for="dev-language-view">View<select id="dev-language-view"><option value="average" selected>Average</option><option value="detail">Detail by year</option></select></label><label for="dev-language-display">Language rows<select id="dev-language-display"><option value="all" selected>Consolidated — all</option><option value="separate">Separate languages / formats</option></select></label><label for="dev-language-mode">Use selected languages<select id="dev-language-mode"><option value="include" selected>Include</option><option value="exclude">Exclude</option></select></label><label for="dev-language">Languages / file formats (this table)<select id="dev-language" multiple size="5" aria-describedby="dev-language-help"></select></label><button type="button" id="dev-languages-all">Select all languages</button><button type="button" id="dev-languages-clear">Clear language selection</button></div><p id="dev-language-help" class="dev-help">All languages start selected. Use Control/Command or Shift to select several. In Exclude mode, Clear includes every language. Focus, hover over or tap all to see the included languages; use the observed span for period details.</p>',
            '<p id="dev-language-count" class="dev-status" role="status" aria-live="polite"></p>',
            '<p id="dev-language-window" class="dev-help"></p>',
            '<button type="button" id="dev-language-expand" aria-controls="dev-language-rows" aria-expanded="false" hidden>Show all contributors</button>',
            '<div class="dev-table-wrap" tabindex="0" role="group" aria-label="Contributor language and year line changes"><table id="dev-language-table" class="dev-table dev-language-table"><caption>Recorded text-line changes — selected products and contributors</caption><thead><tr id="dev-language-head">',
        ]
    )
    for key, label, kind in _AVERAGE_COLUMNS:
        active = key == "average_additions"
        out.append(
            f'<th scope="col" data-language-sort="{key}" data-language-label="{escape(label)}" data-sort-type="{kind}" aria-sort="{"descending" if active else "none"}">'
            f'<button type="button" disabled aria-label="{escape(label)}, sort ascending">{escape(label)} <span class="dev-sort-indicator" aria-hidden="true">{"▼" if active else "↕"}</span></button></th>'
        )
    out.extend(
        [
            '</tr></thead><tbody id="dev-language-rows"></tbody></table></div>',
            '<div id="dev-language-pagination" class="dev-pagination" hidden><button type="button" id="dev-language-prev" aria-controls="dev-language-rows" disabled>Previous 100 rows</button><button type="button" id="dev-language-next" aria-controls="dev-language-rows" disabled>Next 100 rows</button></div></div>',
            '<noscript><p class="dev-help">Filtering and sorting need JavaScript. Complete language/year records remain readable in the collected activity evidence below.</p></noscript></section>',
        ]
    )
    return "\n".join(out)


def render_developer_activity(
    report: dict[str, Any] | None, *, escape: Callable[[object], str]
) -> str:
    """Render public pseudonyms and changes; never embed the private decoder."""
    out = [
        '<section class="dev-section" id="developer-activity" aria-labelledby="developer-activity-heading"><h3 id="developer-activity-heading">Contributor activity</h3>'
    ]
    if report is None:
        return (
            out[0]
            + '<p class="dev-help">Pseudonymous contributor activity was not collected for this scan. Run a scan with contributor activity enabled to show the roster, monthly history and changed areas.</p></section>'
        )
    developers = _records(report.get("developers"))
    repositories = _records(report.get("repositories"))
    names = {
        str(record.get("id")): str(record.get("label") or record.get("id")) for record in developers
    }
    colors = {str(record.get("id")): _color(index) for index, record in enumerate(developers)}
    ranked_developers = sorted(
        developers,
        key=lambda record: (
            -(
                record["commits"]
                if type(record.get("commits")) is int and record["commits"] >= 0
                else 0
            )
        ),
    )
    raw_totals = report.get("totals")
    totals = raw_totals if isinstance(raw_totals, dict) else {}
    if report.get("collected_at"):
        out.append(
            f'<p class="dev-help">Contributor history collected: {escape(report["collected_at"])}.</p>'
        )

    out.extend(
        [
            '<p class="dev-help dev-context">Contributor aliases, such as dev 01, stay fixed within this report. Do not match dev numbers across separate child or overall reports. The author-to-alias decoder is a separate private CSV generated through the CLI; it is not embedded or downloadable here.</p>',
            f'<p class="dev-help">Collection status: {escape(report.get("status", "not supplied"))}. {escape(report.get("time_basis", "UTC committer timestamps; attributed to the commit author."))}</p>',
            f'<p class="dev-help">Requested UTC range: {escape(report.get("since") or "unbounded")} to {escape(report.get("until") or "unbounded")}. Observed commit dates: {escape(report.get("first_commit_at") or "none collected")} to {escape(report.get("last_commit_at") or "none collected")}.</p>',
            '<div class="dev-kpis">',
            f"<span><strong>{_number(totals.get('commits'))}</strong> observed commits across repositories</span>",
            f"<span><strong>{len(developers):,}</strong> contributor aliases</span>",
            f"<span><strong>{len(repositories):,}</strong> repositories in scope</span></div>",
            '<p class="dev-help">Counts describe recorded changes, not working hours, productivity, expertise or current ownership. Shared history can be counted in more than one repository. Shallow histories, collection limits and unavailable repositories can hide activity.</p>',
            f'<p class="dev-help">{escape(LINE_UNITS_NOTE)}</p>',
            '<div id="dev-controls" class="dev-controls" hidden><label for="dev-product">Product / repository<select id="dev-product"><option value="">All products / repositories</option>',
        ]
    )
    for repository in repositories:
        out.append(
            f'<option value="{escape(repository.get("path", "."))}">{escape(repository.get("name") or repository.get("path", "."))}</option>'
        )
    out.append(
        '</select></label><label for="dev-contributors">Contributors (select one or more)<select id="dev-contributors" multiple size="4" aria-describedby="dev-selection-help">'
    )
    for developer in ranked_developers:
        out.append(
            f'<option value="{escape(developer.get("id", ""))}" selected>{escape(developer.get("label") or developer.get("id", "Contributor"))}</option>'
        )
    out.extend(
        [
            '</select></label><label for="dev-mode">Chart display<select id="dev-mode"><option value="aggregate">Aggregate selected contributors</option><option value="developer">By contributor</option></select></label><button type="button" id="dev-all">Select all contributors</button><button type="button" id="dev-clear">Clear contributor selection</button></div>',
            '<p id="dev-selection-help" class="dev-help">Contributors are ordered by observed commits, highest first, for the selected product / repository. Ties keep the original alias order. The line-change table keeps its own column sort. Use Control/Command or Shift to select several aliases; select all or clear to start again. Filters keep each alias and color unchanged.</p>',
            '<noscript><p class="dev-help">Interactive charts need JavaScript. Every collected record remains readable in the complete native evidence disclosures below.</p></noscript>',
            '<p id="dev-status" class="dev-status" role="status" aria-live="polite"></p>',
            '<p class="dev-help">Filtered totals: <strong id="dev-filtered-commits">Not selected</strong> observed commits · <strong id="dev-filtered-touches">Not selected</strong> file touches.</p>',
            '<div id="dev-chart-legend" class="dev-legend" role="group" aria-label="Contributors in charts"></div>',
            '<div id="dev-charts" class="dev-chart-grid"><section class="dev-chart-panel" aria-labelledby="dev-month-heading"><h4 id="dev-month-heading">Monthly commits</h4><svg id="dev-month-chart" class="dev-chart" role="img" aria-label="Monthly contributor activity"></svg><p class="dev-help">Empty months have zero collected commits. Exact monthly totals are in the filtered table below.</p></section><section class="dev-chart-panel" aria-labelledby="dev-repo-heading"><h4 id="dev-repo-heading">Commits by repository</h4><svg id="dev-repo-chart" class="dev-chart" role="img" aria-label="Contributor activity by repository"></svg><p class="dev-help">Colors identify contributors in the By contributor view. Large repository lists combine the smallest repositories into Other; the filtered table retains every repository.</p></section></div>',
            _language_section(report, escape),
            render_rework_html(report.get("rework"), escape=escape),
            '<details><summary>Exact monthly and repository totals for these filters</summary><div id="dev-month-table" class="dev-table-wrap" tabindex="0" role="group" aria-label="Filtered monthly commits"></div><div id="dev-repo-table" class="dev-table-wrap" tabindex="0" role="group" aria-label="Filtered repository commits"></div></details>',
            '<details><summary>Most changed code areas for the selected contributors</summary><p id="dev-area-count" class="dev-help"></p><div id="dev-area-table" class="dev-table-wrap" tabindex="0" role="group" aria-label="Filtered changed areas"></div></details>',
            "<details><summary>Complete contributor roster and collected activity evidence</summary>",
        ]
    )
    roster_columns = [
        ("id", "Contributor"),
        ("commits", "Observed commits"),
        ("repository_count", "Repositories"),
        ("file_change_entries", "File touches"),
        ("additions", "Text lines added"),
        ("deletions", "Text lines removed"),
        ("first_commit_at", "First observed commit (UTC)"),
        ("last_commit_at", "Last observed commit (UTC)"),
    ]
    datasets = [
        ("Contributor roster", roster_columns, ranked_developers),
        (
            "Repository collection coverage",
            [
                ("path", "Repository"),
                ("status", "Status"),
                ("commits", "Observed commits"),
                ("first_commit_at", "First commit read (UTC)"),
                ("last_commit_at", "Last commit read (UTC)"),
                ("shallow", "Shallow history"),
                ("commit_limit_reached", "Commit cap reached"),
                ("reason", "Coverage detail"),
            ],
            repositories,
        ),
        (
            "Complete monthly commit records",
            [
                ("repository", "Repository"),
                ("developer_id", "Contributor"),
                ("month", "Month (UTC)"),
                ("commits", "Observed commits"),
            ],
            _records(report.get("timeline")),
        ),
        (
            "Complete repository / contributor records",
            [
                ("repository", "Repository"),
                ("developer_id", "Contributor"),
                ("commits", "Observed commits"),
                ("file_change_entries", "File touches"),
                ("additions", "Text lines added"),
                ("deletions", "Text lines removed"),
                ("binary_file_entries", "Binary file touches"),
            ],
            _records(report.get("repository_developers")),
        ),
        (
            "Complete contributor / language / year records",
            [
                ("repository", "Repository"),
                ("developer_id", "Contributor"),
                ("language", "Language / file format"),
                ("year", "Year (UTC)"),
                ("contribution_kind", "AI coauthorship classification"),
                ("first_commit_at", "First contributing commit (UTC)"),
                ("last_commit_at", "Last contributing commit (UTC)"),
                ("additions", "Text lines added"),
                ("deletions", "Text lines removed"),
                ("file_change_entries", "File touches"),
                ("binary_file_entries", "Binary file touches"),
            ],
            _records(report.get("language_activity")),
        ),
        (
            "Complete changed-area records",
            [
                ("repository", "Repository"),
                ("developer_id", "Contributor"),
                ("area", "Code area / path group"),
                ("commits", "Observed commits"),
                ("file_change_entries", "File touches"),
                ("additions", "Text lines added"),
                ("deletions", "Text lines removed"),
                ("binary_file_entries", "Binary file touches"),
            ],
            _records(report.get("areas")),
        ),
    ]
    for caption, columns, records in datasets:
        out.append(f"<details><summary>{escape(caption)} ({len(records):,} records)</summary>")
        out.append(
            _native_table(
                caption,
                columns,
                records,
                escape,
                names,
                colors=colors if caption == "Contributor roster" else None,
            )
        )
        out.append("</details>")
    out.append("</details>")
    limitations = report.get("limitations", [])
    if isinstance(limitations, list) and limitations:
        out.append("<details><summary>Collection method and limits</summary><ul>")
        out.extend("<li>" + escape(value) + "</li>" for value in limitations)
        out.append("</ul></details>")
    out.extend(
        [
            '<script type="application/json" id="codespyglass-developer-data">'
            + _safe_json(report)
            + "</script>",
            "<script>" + _CONTROLLER + "</script>",
            "</section>",
        ]
    )
    return "\n".join(out)
