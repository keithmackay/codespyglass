"""Self-contained browser for the complete normalized scan evidence.

The payload is inert JSON, escaped for an HTML script-data context. The controller
uses DOM text nodes and canonical advisory routes, never project-controlled HTML.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from html import escape
from html.parser import HTMLParser
from urllib.parse import quote, urlencode

from codespyglass.renderers.line_units import KLOC_JS, LINE_UNITS_NOTE
from codespyglass.renderers.nearby_details import NEARBY_CONTROLLER, NEARBY_STYLE
from codespyglass.renderers.report_header import (
    REPORT_HEADER_STYLE,
    render_report_header,
    source_scan_date_label,
)
from codespyglass.renderers.vulnerability_evidence import (
    VULNERABILITY_SCRIPT,
    VULNERABILITY_STYLE,
    render_vulnerability_evidence,
    vulnerability_section_url,
)
from codespyglass.report_links import SiblingReportLink

MAX_IMPORTED_JSON_BYTES = 100 * 1024 * 1024
_FILTER_KEYS = (
    "section",
    "project",
    "search",
    "severity",
    "status",
    "language",
    "category",
    "origin",
    "family",
    "metric",
    "license",
    "level",
    "size",
)


def evidence_url(section: str = "vulnerabilities", **filters: object) -> str:
    """Build a relative, inert evidence-page route from explicit filter fields."""
    state = {"section": section}
    for key, value in filters.items():
        if key in _FILTER_KEYS and isinstance(value, str) and len(value) <= 2_000:
            state[key] = value
    if filters.get("infrastructure") in ("true", "false"):
        state["family"] = "infrastructure" if filters["infrastructure"] == "true" else "source"
    return "evidence.html#" + urlencode(state, quote_via=quote)


class _EvidenceLinkAdapter(HTMLParser):
    """Change trusted generated anchors without touching text or script data."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        raw = self.get_starttag_text()
        assert raw is not None  # HTMLParser supplies the original opening tag here.
        values = dict(attrs)
        if tag == "a" and (
            values.get("href") == "#evidence-explorer" or "data-explorer-section" in values
        ):
            filters = {
                key.removeprefix("data-explorer-"): value
                for key, value in attrs
                if key.startswith("data-explorer-") and value is not None
            }
            section = filters.pop("section", "vulnerabilities")
            route = None
            if section == "vulnerabilities" and set(filters) <= {"severity"}:
                route = vulnerability_section_url(filters.get("severity"))
            href = escape(route or evidence_url(section, **filters), quote=True)
            if "href" in values:
                raw = re.sub(
                    r"\bhref\s*=\s*(['\"]).*?\1",
                    'href="' + href + '"',
                    raw,
                    count=1,
                    flags=re.IGNORECASE,
                )
            else:
                raw = raw[:-1] + ' href="' + href + '">'
        self.parts.append(raw)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        raw = self.get_starttag_text()
        assert raw is not None
        self.parts.append(raw)

    def handle_endtag(self, tag: str) -> None:
        self.parts.append("</" + tag + ">")

    def handle_data(self, data: str) -> None:
        self.parts.append(data)

    def handle_entityref(self, name: str) -> None:
        self.parts.append("&" + name + ";")

    def handle_charref(self, name: str) -> None:
        self.parts.append("&#" + name + ";")

    def handle_comment(self, data: str) -> None:
        self.parts.append("<!--" + data + "-->")

    def handle_decl(self, decl: str) -> None:
        self.parts.append("<!" + decl + ">")


def link_separate_evidence(markup: str) -> str:
    """Keep legacy renderer fragments usable with a separate evidence page."""
    adapter = _EvidenceLinkAdapter()
    adapter.feed(markup)
    adapter.close()
    return "".join(adapter.parts)


EXPLORER_STYLE = (
    """
.evidence-explorer{margin:1rem 0;padding:.85rem 1rem;border:1px solid var(--line,#cbd5e1);border-radius:10px;background:#fff;overflow-wrap:anywhere}
.evidence-explorer>summary{font-size:1.05rem}.evx-content h2{font-size:1.45rem;margin:1rem 0 .4rem}
.evx-intro,.evx-context{margin:.5rem 0;color:#34485b}.evx-context{padding:.7rem;border-left:4px solid #075985;background:#eff6ff}
.evx-context.is-imported{border-color:#9a3412;background:#fff7ed;color:#7c2d12}
.evx-load{display:flex;align-items:end;flex-wrap:wrap;gap:.65rem;margin:.8rem 0}
.evx-import{margin:.6rem 0!important;padding-top:.5rem!important}.evx-import>summary{font-size:.9rem;color:#075985}
.evx-load label{max-width:100%}.evx-load input{max-width:100%;font-size:.9rem}
.evx-controls{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,195px),1fr));gap:.7rem;margin:.8rem 0}
.evx-controls label,.evx-load label{display:flex;flex-direction:column;gap:.2rem;font-size:.85rem;font-weight:650;color:#253f53}
.evx-controls input,.evx-controls select{width:100%;min-width:0;padding:.45rem;border:1px solid #94a3b8;border-radius:5px;background:#fff;color:#10283f;font:inherit}
.evx-controls [hidden]{display:none!important}.evidence-explorer button{font:inherit;font-size:.85rem;cursor:pointer;border:1px solid #94a3b8;border-radius:5px;padding:.4rem .65rem;background:#f1f5f9;color:#10283f}
.evidence-explorer button:hover{background:#e2e8f0}.evidence-explorer button:disabled{cursor:default;color:#64748b;background:#f8fafc}
.evidence-explorer button:focus-visible,.evidence-explorer input:focus-visible,.evidence-explorer select:focus-visible,.evx-record:focus-visible{outline:3px solid #f1a82b;outline-offset:3px}
.evx-status{font-size:.9rem;margin:.6rem 0;color:#253f53}.evx-error{color:#991b1b;font-weight:650}
.evx-table-wrap{overflow:auto;border:1px solid #cbd5e1;border-radius:7px}.evx-table{min-width:0;width:100%;table-layout:fixed;font-size:.84rem}
.evx-table th,.evx-table td{padding:.5rem;overflow-wrap:anywhere;vertical-align:top}.evx-table th:first-child{width:92px}.evx-table th{font-size:.78rem}
.evx-table td p{margin:.2rem 0}.evx-mobile-label{display:none}.evx-value-muted{color:#526579}
.evx-severity{display:inline-block;padding:.15rem .4rem;border-radius:4px;font-size:.78rem;font-weight:750;background:#e9edf1;color:#34485b}
.evx-severity-critical{background:#b91c1c;color:#fff}.evx-severity-high{background:#fb923c;color:#431407}.evx-severity-medium{background:#facc15;color:#422006}.evx-severity-low{background:#bbf7d0;color:#14532d}
.evx-pagination{display:flex;align-items:center;flex-wrap:wrap;gap:.7rem;margin:.65rem 0}
.evx-record{border:1px solid #94a3b8;border-radius:8px;padding:.85rem;margin:1rem 0;background:#f8fafc}
.evx-record h3{margin:.2rem 0 .6rem;font-size:1.2rem}.evx-record h4{margin:.65rem 0 .25rem}.evx-record-toolbar{display:flex;justify-content:space-between;gap:.6rem;align-items:start}
.evx-structured{margin:.4rem 0}.evx-structured>dt{font-weight:700;margin:.5rem 0 .15rem;font-size:.9rem}.evx-structured>dd{margin:0 0 .5rem;padding:0 0 0 .6rem;border-left:2px solid #dbe4ec;font-size:.9rem;overflow-wrap:anywhere}
.evx-structured details{margin:.35rem 0!important;padding-top:.35rem!important}.evx-structured summary{font-size:.9rem}
.evx-structured-list{padding-left:1.5rem;margin:.5rem 0}.evx-structured-list>li{padding:.3rem 0;border-bottom:1px solid #dbe4ec}.evx-structured-list>li:last-child{border:0}
.evx-raw pre,.evx-long-text{max-height:28rem;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;font:.8rem/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;background:#f1f5f9;padding:.75rem;border-radius:5px}
.evx-related{background:#eff6ff;padding:.6rem;border-radius:5px}.evx-small{font-size:.82rem;color:#526579}.evx-busy{font-size:.9rem}
@media(max-width:700px){.evx-table,.evx-table tbody,.evx-table tr,.evx-table td{display:block;width:100%}.evx-table thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap}.evx-table tr{padding:.45rem;border-bottom:1px solid #94a3b8}.evx-table td{display:grid;grid-template-columns:30% minmax(0,1fr);gap:.45rem;padding:.3rem 0;border:0}.evx-table td:first-child{display:block}.evx-mobile-label{display:block;font-weight:700;color:#34485b;font-size:.78rem}.evx-record{padding:.6rem}.evx-load{align-items:start;flex-direction:column}}
"""
    + NEARBY_STYLE
)

_MARKUP = """
<details class="evidence-explorer" id="evidence-explorer">
<summary>Browse complete evidence and load a saved report</summary>
<div class="evx-content">
<h2 id="evx-heading" tabindex="-1">Complete evidence browser</h2>
<p class="evx-intro">Search every record, open readable details, and follow the evidence behind a metric. The full scan data is included in this report and works offline.</p>
<p id="evx-context" class="evx-context"></p>
<details class="evx-import"><summary>Load a different saved scan</summary>
<div class="evx-load">
<label for="evx-file">Load a saved CodeSpyglass results.json<input id="evx-file" type="file" accept=".json,application/json" aria-describedby="evx-file-help"></label>
<button type="button" id="evx-reset">Restore this report’s evidence</button>
<button type="button" id="evx-download">Download shown scan JSON</button>
</div>
<p id="evx-file-help" class="evx-small">Files stay in your browser; nothing is uploaded. Maximum file size: 100 MiB. Loading another scan changes only this browser, not the overview above.</p>
</details>
<p id="evx-error" class="evx-error" role="alert" hidden></p>
<noscript><p>Enable JavaScript to search and expand the complete evidence. The priority overview, static findings and linked CVE overviews remain readable without it. <a href="results.json">Download the normalized JSON</a>.</p></noscript>
<div id="evx-app" hidden>
<div class="evx-controls">
<label for="evx-section">Evidence section<select id="evx-section"></select></label>
<label for="evx-project" id="evx-project-label">Project / application scope<select id="evx-project"><option value="">Whole scan / all projects</option></select></label>
<label for="evx-search">Search all fields<input id="evx-search" type="search" placeholder="Package, CVE, path, rule, or other text"></label>
<label for="evx-severity" id="evx-severity-label">Advisory / finding severity<select id="evx-severity"><option value="">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium / moderate</option><option value="low">Low</option><option value="unknown">Unrated</option></select></label>
<label for="evx-status" id="evx-status-label">Result status<select id="evx-status"><option value="">All results</option><option value="completed">Completed</option><option value="partial">Partial</option><option value="failed">Failed</option><option value="skipped">Skipped</option><option value="unsupported">Unsupported</option><option value="not_applicable">Not applicable</option></select></label>
<label for="evx-language" id="evx-language-label">Language<select id="evx-language"><option value="">All languages</option></select></label>
<label for="evx-category" id="evx-category-label">File purpose / origin<select id="evx-category"><option value="">All file purposes</option></select></label>
<label for="evx-origin" id="evx-origin-label">Source origin<select id="evx-origin"><option value="">All origins</option><option value="project">Project source</option><option value="generated">Generated artifacts</option><option value="vendor">Third-party / vendor</option><option value="unknown">Unknown origin</option></select></label>
<label for="evx-family" id="evx-family-label">Source check family<select id="evx-family"><option value="">Application and infrastructure</option><option value="source">Application / SQL code</option><option value="infrastructure">Infrastructure configuration</option></select></label>
<label for="evx-metric" id="evx-metric-label">Function review<select id="evx-metric"><option value="">All measured functions</option><option value="maintainability.branching">Decision score above 10</option><option value="maintainability.function_length">Length above 50 lines</option><option value="maintainability.nesting">Nesting above 3 levels</option></select></label>
<label for="evx-license" id="evx-license-label">License identifiers<select id="evx-license"><option value="">All package versions</option><option value="unknown">Missing identifiers</option><option value="identified">Identifiers supplied</option></select></label>
<label for="evx-level" id="evx-level-label">Metric priority<select id="evx-level"><option value="">All priorities</option><option value="1">1 · Must fix</option><option value="2">2 · Strongly recommend fixing</option><option value="3">3 · Fix opportunistically</option><option value="4">4 · Improve for best practice</option><option value="5">5 · Best practice</option><option value="unknown">Needs evidence / context</option></select></label>
<label for="evx-size">Rows per page<select id="evx-size"><option>25</option><option>50</option><option>100</option></select></label>
</div>
<div class="evx-pagination"><button type="button" id="evx-clear">Clear filters</button><button type="button" id="evx-prev">Previous page</button><span id="evx-page"></span><button type="button" id="evx-next">Next page</button></div>
<p id="evx-count" class="evx-status" role="status" aria-live="polite"></p>
<div class="evx-table-wrap" role="group" aria-label="Complete evidence records" tabindex="0"><table class="evx-table"><caption id="evx-caption">Evidence records</caption><thead id="evx-head"></thead><tbody id="evx-body"></tbody></table></div>
<section id="evx-record" class="evx-record" aria-labelledby="evx-record-title" tabindex="-1" hidden></section>
<details id="evx-raw" class="evx-raw"><summary>Read the full JSON text (technical format)</summary><pre id="evx-raw-text" tabindex="0" aria-label="Complete normalized JSON"></pre></details>
</div></div></details>
"""

_PROJECT_FILTERS = r"""
  const projectRows = () => arr(data.project_structure && data.project_structure.projects);
  const normalizeProjectPath = value => { if (typeof value !== 'string' || !value) return null; const path=value.replace(/\\/g,'/'); if (path.startsWith('/') || /^[A-Za-z]:/.test(path)) return null; const parts=path.split('/').filter(part => part && part !== '.'); if (parts.includes('..')) return null; return parts.join('/') || '.'; };
  const projectForPath = (value, projects=projectRows()) => { const path=normalizeProjectPath(value); if (path === null) return null; let selected='root', depth=-1; for (const project of projects) { const boundary=normalizeProjectPath(project.path); if (boundary === null || typeof project.id !== 'string') continue; const distance=boundary === '.' ? 0 : boundary.split('/').length; if ((boundary === '.' || path === boundary || path.startsWith(boundary + '/')) && distance > depth) { selected=project.id; depth=distance; } } return selected; };
  const recordPaths = record => [...new Set([record.path,record.source_path,...arr(record.source_paths),...arr(record.evidence).filter(obj).flatMap(item => [item.path,item.source_path,...arr(item.source_paths)])].filter(path => typeof path === 'string' && normalizeProjectPath(path) !== null))];
  const recordMatchesProject = (record,key,id) => key === 'projects' ? record.id === id : recordPaths(record).some(path => projectForPath(path) === id);
  const setProjectOptions = () => { const selected=controls.project.value; controls.project.replaceChildren(); const empty=text('option','Whole scan / all projects'); empty.value=''; controls.project.append(empty); for (const project of projectRows()) { const option=text('option',project.name || project.path); option.value=project.id; controls.project.append(option); } if (projectRows().some(project => project.id === selected)) controls.project.value=selected; };
"""

_INVENTORY_HELPERS = r"""
  const inventoryCategoryNames = {source_code:'Source code',configuration_data:'Configuration and data',dependency_metadata:'Dependency and project metadata',documentation:'Documentation',generated_build:'Generated and build artifacts',third_party:'Third-party and vendored files',test_fixture:'Test fixture data',assets_binary:'Assets and binaries',unknown:'Unrecognized files',classification_unavailable:'Classification not supplied'};
  const inventoryCategory = record => typeof record.file_category === 'string' && record.file_category ? record.file_category : 'classification_unavailable';
  const inventoryCategoryLabel = record => typeof record.file_category_label === 'string' && record.file_category_label ? record.file_category_label : Object.hasOwn(inventoryCategoryNames,inventoryCategory(record)) ? inventoryCategoryNames[inventoryCategory(record)] : humanize(inventoryCategory(record));
  const inventoryFormat = record => typeof record.file_format === 'string' && record.file_format ? record.file_format : typeof record.language === 'string' && record.language !== 'unknown' ? record.language : 'Format not supplied';
  const inventoryLoc = record => typeof record.loc === 'number' && Number.isFinite(record.loc) ? record.loc : 0;
  const inventoryOrder = records => records.slice().sort((a,b) => inventoryLoc(b) - inventoryLoc(a) || (String(a.path) < String(b.path) ? -1 : String(a.path) > String(b.path) ? 1 : 0));
"""

_FILTER_STATE = r"""
  const readEvidenceFilters = hash => {
    const state=Object.create(null), allowed=new Set(['section','project','search','severity','status','language','category','origin','family','metric','license','level','size']);
    if (typeof hash !== 'string' || hash.length > 8192) return state;
    const params=new URLSearchParams(hash.replace(/^#/,'')), seen=new Set();
    for (const [key,value] of params) { if (!allowed.has(key)) continue; if (seen.has(key) || value.length > 2000) return Object.create(null); seen.add(key); state[key]=value; }
    return state;
  };
  const applyEvidenceFilters = state => {
    clearFilters();
    const requested=state.section || 'vulnerabilities', key=sectionAliases[requested] || requested;
    controls.section.value=sections.some(item => item[0] === key) ? key : 'vulnerabilities';
    const select=(name,value) => { if (typeof value === 'string' && [...controls[name].options].some(option => option.value === value)) controls[name].value=value; };
    if (['security','functions'].includes(controls.section.value)) controls.origin.value='project';
    if (controls.section.value === 'security') controls.family.value='source';
    if (state.metric && [...controls.metric.options].some(option => option.value === state.metric)) { controls.section.value='functions'; controls.metric.value=state.metric; controls.origin.value='project'; }
    for (const name of ['origin','family','status','level','size']) select(name,state[name]);
    if (state.severity) select('severity',severity(state.severity));
    select('license',state.license === 'missing' ? 'unknown' : state.license);
    if (typeof state.search === 'string') controls.search.value=state.search;
    changeSection();
    for (const name of ['category','project']) select(name,state[name]);
    if (typeof state.language === 'string') { const pack=arr(data.language_analysis && data.language_analysis.packs).find(item => item.id === state.language); const option=[...controls.language.options].find(item => item.value === state.language || (pack && item.value === pack.name) || item.value.toLowerCase() === state.language.toLowerCase()); if (option) controls.language.value=option.value; }
    render();
  };
"""

_CONTROLLER = r"""
(() => {
  'use strict';
  const byId = id => document.getElementById(id);
  const container = byId('evidence-explorer');
  const payload = byId('codespyglass-evidence-data');
  if (!container || !payload) return;
  const standalone=container.dataset.standalone === 'true';
  /*LINE_UNITS*/
  const controls = Object.fromEntries(['section','project','search','severity','status','language','category','origin','family','metric','license','level','size'].map(name => [name, byId('evx-' + name)]));
  const labelNodes = Object.fromEntries(['project','severity','status','language','category','origin','family','metric','license','level'].map(name => [name, byId('evx-' + name + '-label')]));
  const severityRank = {critical:0, high:1, medium:2, low:3, unknown:4};
  const cvePattern = /^CVE-[0-9]{4}-[0-9]{4,}$/i;
  const ghsaPattern = /^GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$/i;
  const advisoryPattern = /^[A-Za-z][A-Za-z0-9_.-]{1,199}$/;
  const unavailableLicenses = new Set(['', 'unknown', 'noassertion', 'none', 'not specified']);
  const priorityNames = {1:'Must fix',2:'Strongly recommend fixing',3:'Fix opportunistically',4:'Improve for best practice',5:'Best practice'};
  let original, originalText = payload.textContent, data, dataText, imported = false, page = 0, cached = new Map(), searchCache = new Map(), timer, importRequest = 0, provenanceCache;
  const labels = {cve_ids:'CVE identifiers',cve_overviews:'CVE overview links',cve_status:'CVE availability',advisory_id:'Advisory identifier',advisory_url:'Advisory overview URL',loc:'Nonblank lines of code',bytes:'File size in bytes',cyclomatic:'Decision score',physical_lines:'Function length in lines',decision_score:'Decision score',nested_levels:'Nested control-flow levels',source_origin:'Source origin',source_origin_reason:'Why this origin was assigned',evidence_refs:'Evidence references',fixed_versions:'Published fixed versions',affected_ranges:'Affected version ranges',source_path:'Source manifest',source_paths:'Source manifests',line:'Start line',end_line:'End line',metric_id:'Metric identifier',rule_id:'Rule identifier',next_target:'Next improvement target',target_level:'Target priority level',criteria:'Five-level criteria',rubric_version:'Rubric version',id:'Identifier'};
  const humanize = key => Object.hasOwn(labels,key) ? labels[key] : String(key).replace(/_/g,' ').replace(/\b\w/g, letter => letter.toUpperCase());
  Object.assign(labels,{file_format:'File format',file_category:'File purpose / origin identifier',file_category_label:'File purpose / origin',classification_basis:'Why this file was classified',source_loc:'Classified source-code lines',category_classifier:'File classification method',categories:'File purposes / origins'});
  /*INVENTORY_HELPERS*/
  const arr = value => Array.isArray(value) ? value : [];
  const obj = value => value !== null && typeof value === 'object' && !Array.isArray(value);
  const scalar = value => { if (value === null || value === undefined) return 'Not supplied'; if (typeof value === 'boolean') return value ? 'Yes' : 'No'; if (typeof value === 'object') { try { return JSON.stringify(value); } catch (_) { return '[Nested data — open details]'; } } return String(value); };
  const text = (tag, value, className) => { const node = document.createElement(tag); node.textContent = scalar(value); if (className) node.className = className; return node; };
  const button = (label, action) => { const node = text('button', label); node.type = 'button'; node.addEventListener('click', action); return node; };
  /*NEARBY_HELPERS*/
  const severity = value => { const normalized = scalar(value || '').trim().toLowerCase(); return normalized === 'moderate' ? 'medium' : normalized === 'none' ? 'low' : Object.hasOwn(severityRank, normalized) ? normalized : 'unknown'; };
  const origin = record => ['project','generated','vendor'].includes(record.source_origin) ? record.source_origin : 'unknown';
  const findingOrigins = {team:'project',vendored:'vendor',generated:'generated',unknown:'unknown'};
  const originNames = {project:'Team code',vendor:'Vendored',generated:'Generated',unknown:'Unknown origin'};
  const withOrigin = (record,value,reason) => ({...record,source_origin:findingOrigins[value] || 'unknown',source_origin_reason:typeof reason === 'string' ? reason : 'Origin not recorded in this result.'});
  const reviewRows = part => arr(data.secrets_crypto_review && obj(data.secrets_crypto_review[part]) ? data.secrets_crypto_review[part].findings : []).filter(obj);
  const licenseKnown = record => arr(record.licenses).some(value => typeof value === 'string' && !unavailableLicenses.has(value.trim().toLowerCase()));
  const cves = record => [...new Set([record.advisory_id, ...arr(record.aliases), ...arr(record.cve_ids)].filter(value => typeof value === 'string' && cvePattern.test(value)).map(value => value.toUpperCase()))].sort();
  const canonicalUrl = id => { if (typeof id !== 'string') return null; if (cvePattern.test(id)) return 'https://nvd.nist.gov/vuln/detail/' + id.toUpperCase(); if (/^(CVE|GHSA)-/i.test(id)) return ghsaPattern.test(id) ? 'https://github.com/advisories/' + id.toUpperCase().slice(0,4) + id.toLowerCase().slice(4) : null; return advisoryPattern.test(id) ? 'https://osv.dev/vulnerability/' + encodeURIComponent(id) : null; };
  const overviewLink = id => { const href = canonicalUrl(id); if (!href) return text('span', id); const link = text('a', id); link.href = href; link.target = '_blank'; link.rel = 'noopener noreferrer'; link.setAttribute('aria-label', id + ' overview (opens a new tab)'); return link; };
  /*PROJECT_FILTER_HELPERS*/
  const sourceFiles = () => arr(data.language_analysis && data.language_analysis.files);
  const friendlyTime = value => { if (typeof value !== 'string') return scalar(value); const date=new Date(value); return Number.isNaN(date.getTime()) ? value : new Intl.DateTimeFormat('en-US',{year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',hour12:false,timeZone:'UTC'}).format(date) + ' UTC'; };
  const metricSettings = {
    'maintainability.branching': ['decision_score',10],
    'maintainability.function_length': ['physical_lines',50],
    'maintainability.nesting': ['nested_levels',3]
  };
  const sectionAliases = {folder_selection:'folders',language_analysis:'source',package_licenses:'licenses',priority_assessments:'priorities',files:'inventory',analyzer_statuses:'analyzers',security_patterns:'security',subprojects:'projects',project_structure:'projects',repository_activity:'repositories',secrets_crypto_review:'secrets',cryptography:'crypto'};
  const sections = [
    ['projects','Project / application composition'],['language_metrics','Overall metrics by language'],['repositories','Repository activity'],['vulnerabilities','Known dependency advisories'],['secrets','Secrets in code and history'],['crypto','Cryptography at risk'],['priorities','Metric ratings and actions'],['functions','Functions to review'],['security','Source security review candidates'],['findings','Findings and review evidence'],['licenses','Package license identifiers'],['declarations','Project license declarations'],['source','Source checks by file'],['inventory','Complete file inventory'],['dependencies','Dependency versions'],['analyzers','Analyzer results'],['layers','Application-layer clues'],['folders','Folder selection tree'],['other','Scan metadata and other evidence']
  ];
  const sectionTitle = key => (sections.find(item => item[0] === key) || [key,key])[1];
  const error = message => { const node = byId('evx-error'); node.textContent = message || ''; node.hidden = !message; };
  const validate = value => {
    if (!obj(value) || value.schema_version !== '1.0') throw new Error('Choose a CodeSpyglass results.json with supported schema_version 1.0.');
    for (const name of ['files','findings','analyzers']) if (!Array.isArray(value[name]) || !value[name].every(obj)) throw new Error('The saved scan must contain valid ' + name + ' records.');
    for (const name of ['vulnerabilities','dependencies','package_licenses','declared_package_licenses','priority_assessments','application_layers']) if (value[name] !== undefined && (!Array.isArray(value[name]) || !value[name].every(obj))) throw new Error('The saved scan has invalid ' + name + ' records.');
    if (value.language_analysis !== undefined && (!obj(value.language_analysis) || !Array.isArray(value.language_analysis.files) || !value.language_analysis.files.every(obj))) throw new Error('The saved scan has invalid source-analysis records.');
    const stringFields = (records,fields) => records.every(record => fields.every(field => record[field] === undefined || record[field] === null || typeof record[field] === 'string'));
    for (const [name,fields] of [['files',['path','language','file_format','file_category','file_category_label','classification_basis']],['findings',['id','title','summary','category','severity']],['analyzers',['name','status','message']],['vulnerabilities',['advisory_id','package','version','ecosystem','severity']],['dependencies',['name','version','ecosystem','source_path']],['package_licenses',['package','version','ecosystem','source_path']]]) if (!stringFields(arr(value[name]),fields)) throw new Error('The saved scan has invalid text fields in ' + name + '.');
    if (!stringFields(arr(value.language_analysis && value.language_analysis.files),['path','language','status','source_origin'])) throw new Error('The saved scan has invalid source-analysis text fields.');
    for (const source of arr(value.language_analysis && value.language_analysis.files)) {
      for (const key of ['functions','security']) if (source[key] !== undefined && source[key] !== null && (!Array.isArray(source[key]) || !source[key].every(obj))) throw new Error('The saved scan has invalid nested source records.');
      for (const fn of arr(source.functions)) for (const key of ['line','end_line','cyclomatic','nesting']) if (fn[key] !== undefined && (typeof fn[key] !== 'number' || !Number.isInteger(fn[key]) || fn[key] < 0)) throw new Error('The saved scan has invalid function measurements.');
      if (!stringFields(arr(source.security),['rule_id'])) throw new Error('The saved scan has invalid security-rule identifiers.');
    }
    if (!arr(value.priority_assessments).every(record => record.level === undefined || record.level === null || (Number.isInteger(record.level) && record.level >= 1 && record.level <= 5))) throw new Error('The saved scan has invalid metric priority levels.');
    if (value.project_structure !== undefined && value.project_structure !== null) {
      const structure=value.project_structure; if (!obj(structure)) throw new Error('The saved scan has invalid project composition.');
      for (const name of ['projects','language_metrics','languages']) if (structure[name] !== undefined && (!Array.isArray(structure[name]) || !structure[name].every(obj))) throw new Error('The saved scan has invalid project composition records.');
      const ids=new Set(), paths=new Set(); for (const project of arr(structure.projects)) { if (typeof project.id !== 'string' || typeof project.path !== 'string' || normalizeProjectPath(project.path) === null || ids.has(project.id) || paths.has(normalizeProjectPath(project.path)) || (project.name !== undefined && typeof project.name !== 'string')) throw new Error('The saved scan has invalid or ambiguous project boundaries.'); ids.add(project.id); paths.add(normalizeProjectPath(project.path)); }
    }
    if (value.repository_activity !== undefined && value.repository_activity !== null && (!obj(value.repository_activity) || !Array.isArray(value.repository_activity.repositories) || !value.repository_activity.repositories.every(obj) || !stringFields(value.repository_activity.repositories,['path','name','status']))) throw new Error('The saved scan has invalid repository activity.');
    return value;
  };
  const packageKey = (system,name,version) => { system=scalar(system || '').toLowerCase(); name=scalar(name || ''); if (system === 'nuget') name=name.toLowerCase(); if (system === 'pypi') name=name.toLowerCase().replace(/[-_.]+/g,'-'); if (system === 'go' && typeof version === 'string' && /^v\d/.test(version)) version=version.slice(1); return JSON.stringify([system,name,version]); };
  const packagePaths = () => { if (provenanceCache) return provenanceCache; provenanceCache=new Map(); for (const item of arr(data.dependencies)) { const key=packageKey(item.ecosystem,item.name,item.version), paths=provenanceCache.get(key) || new Set(); for (const path of recordPaths(item)) paths.add(path); provenanceCache.set(key,paths); } return provenanceCache; };
  const withPackagePaths = record => { const supplied=recordPaths(record), indexed=packagePaths().get(packageKey(record.ecosystem,record.package || record.name,record.version)) || []; const paths=[...new Set([...supplied,...indexed])]; return paths.length > supplied.length ? {...record,source_paths:paths,provenance_basis:'Supplied manifest paths plus exact ecosystem/package/version locations in the dependency inventory; no source values were changed.'} : record; };
  // License-visibility join only (#159), matching priorities._package_key: an exact PyPI "==" pin and
  // its release agree (trailing zeros ignored), and a Go "v" prefix is dropped. Ranges never match.
  const licenseKey = (system,name,version) => { const lower=scalar(system || '').toLowerCase(); let text=scalar(version || ''); if (lower === 'pypi') { const pin=text.trim().replace(/\\$/,'').trim().replace(/^==(?!=)\s*/,''); if (/^[0-9]+(\.[0-9]+)*$/.test(pin)) text=pin.replace(/(\.0+)+$/,''); } else if (lower === 'go' && /^v[0-9]/.test(text)) text=text.slice(1); return packageKey(system,name,text); };
  const gemBase = version => { const match=/^([0-9]+(?:\.[0-9A-Za-z]+)*)-(?:x86_64|x86|x64|i[3-6]86|aarch64|arm64|arm|universal|java|jruby|mingw|mswin|darwin|linux)(?:[-_][A-Za-z0-9_.]+)*$/.exec(scalar(version || '')); return match ? match[1] : null; };
  const dataset = key => {
    if (cached.has(key)) return cached.get(key);
    let records;
    switch (key) {
      case 'projects': records=projectRows(); break;
      case 'language_metrics': records=arr(data.project_structure && data.project_structure.language_metrics); break;
      case 'repositories': records=arr(data.repository_activity && data.repository_activity.repositories); break;
      case 'secrets': records = reviewRows('secrets').map(row => withOrigin(row,row.origin,row.origin_reason)); break;
      case 'crypto': records = reviewRows('cryptography').filter(row => ['weak','quantum_vulnerable'].includes(row.category)).map(row => withOrigin(row,row.origin,row.origin_reason)); break;
      case 'vulnerabilities': records = arr(data.vulnerabilities).map(withPackagePaths).map(row => withOrigin(row,row.code_origin,row.code_origin_reason)).sort((a,b) => severityRank[severity(a.severity)] - severityRank[severity(b.severity)] || scalar(a.package).localeCompare(scalar(b.package)) || scalar(a.advisory_id).localeCompare(scalar(b.advisory_id))); break;
      case 'priorities': records = [...arr(data.priority_assessments)].sort((a,b) => (a.level || 6) - (b.level || 6) || scalar(a.title).localeCompare(scalar(b.title))); break;
      case 'source': records = sourceFiles(); break;
      case 'inventory': records = inventoryOrder(arr(data.files)); break;
      case 'licenses': {
        records = arr(data.package_licenses).map(withPackagePaths); const returned = new Set(records.map(record => licenseKey(record.ecosystem,record.package,record.version)));
        for (const dependency of arr(data.dependencies)) { if (dependency.version_kind === 'non_registry') continue; const key=licenseKey(dependency.ecosystem,dependency.name,dependency.version), base=scalar(dependency.ecosystem).toLowerCase() === 'rubygems' ? gemBase(dependency.version) : null; if (base !== null && returned.has(licenseKey(dependency.ecosystem,dependency.name,base))) continue; if (!returned.has(key)) { records.push({package:dependency.name,version:dependency.version,ecosystem:dependency.ecosystem,source_path:dependency.source_path,source_paths:dependency.source_paths,licenses:[],evidence_origin:'Inventory visibility gap: no registry license response was supplied for this package version.',version_kind:dependency.version_kind}); returned.add(key); } }
        break;
      }
      case 'declarations': records = arr(data.declared_package_licenses); break;
      case 'layers': records = arr(data.application_layers); break;
      case 'folders': records = arr(data.folder_selection && data.folder_selection.entries).filter(obj); break;
      case 'functions': records = sourceFiles().flatMap(source => arr(source.functions).filter(obj).map(fn => ({path:source.path,language:source.language,source_origin:origin(source),status:source.status,line:fn.line,end_line:fn.end_line,physical_lines:Number.isFinite(fn.end_line) && Number.isFinite(fn.line) ? fn.end_line-fn.line+1 : null,decision_score:fn.cyclomatic,nested_levels:fn.nesting}))); break;
      case 'security': {
        const findings = new Map(arr(data.findings).map(finding => [finding.id,finding]));
        records = sourceFiles().flatMap(source => arr(source.security).filter(obj).map(signal => { const finding = findings.get(signal.rule_id); return {path:source.path,line:signal.line,language:source.language,source_origin:origin(source),infrastructure:source.metric_profile === 'infrastructure-static-v1',rule_id:signal.rule_id,title:finding && finding.title,summary:finding && finding.summary,severity:finding && finding.severity,confidence:finding && finding.confidence,limitations:finding && finding.limitations}; }));
        break;
      }
      case 'other': {
        const covered = new Set(['vulnerabilities','priority_assessments','findings','package_licenses','declared_package_licenses','files','dependencies','analyzers','application_layers']);
        records = Object.entries(data).filter(([key]) => !covered.has(key)).map(([key,value]) => ({field:key,value:key === 'language_analysis' && obj(value) ? Object.fromEntries(Object.entries(value).filter(([child]) => child !== 'files')) : key === 'folder_selection' && obj(value) ? Object.fromEntries(Object.entries(value).filter(([child]) => child !== 'entries')) : value}));
        break;
      }
      default: records = arr(data[key]);
    }
    cached.set(key, records); return records;
  };
  const setOptions = (node, options, emptyLabel, display = value => value) => { const saved = node.value; node.replaceChildren(); const empty = text('option', emptyLabel); empty.value = ''; node.append(empty); for (const value of options) { const option = text('option', display(value)); option.value = value; node.append(option); } if (options.includes(saved)) node.value = saved; };
  const refreshContext = () => {
    const node = byId('evx-context');
    const name = scalar(data.root_label);
    const stamp = data.finished_at ? ' · completed ' + friendlyTime(data.finished_at) : '';
    node.classList.toggle('is-imported', imported);
    node.textContent = imported ? 'Loaded saved scan: ' + name + stamp + '. The ' + (standalone ? 'linked assessment' : 'overview and metric ratings above') + ' still belongs to the embedded report (' + scalar(original.root_label) + (original.finished_at ? ' · ' + friendlyTime(original.finished_at) : '') + '). Opening an assessment evidence link restores that report’s evidence.' : 'Showing this report’s complete evidence: ' + name + stamp + '.';
    byId('evx-reset').disabled = !imported;
  };
  const clearFilters = () => { clearTimeout(timer); for (const key of ['project','search','severity','status','language','category','origin','family','metric','license','level']) controls[key].value = ''; page = 0; };
  const closeRecord = () => { const host=byId('evx-record'); nearby.restore(host); host.replaceChildren(); host.hidden = true; };
  const renderStructured = (value, title, compactLines=true) => {
    if (value === null || typeof value !== 'object') {
      if (typeof value === 'string' && value.length > 700) { const details = document.createElement('details'); details.append(text('summary', 'Read complete text (' + value.length.toLocaleString() + ' characters)')); details.addEventListener('toggle', () => { if (details.open && details.children.length === 1) details.append(text('pre', value, 'evx-long-text')); }); return details; }
      return text('span', compactLines && (value === null || typeof value === 'number') && ['loc','source_loc','physical_lines','function_length_max','lines','additions','deletions','code','comments','blank'].includes(title) ? formatKloc(value) : scalar(value));
    }
    if (Array.isArray(value)) {
      if (!value.length) return text('span','No records supplied','evx-value-muted');
      const wrapper = document.createElement('div'), list = document.createElement('ol'); list.className = 'evx-structured-list'; wrapper.append(list);
      let shown = 0;
      const more = button('Show next 25 items', () => append());
      const progress = text('p','', 'evx-small');
      const append = () => { const end = Math.min(shown + 25, value.length); for (; shown < end; shown++) { const item = document.createElement('li'); const entry = value[shown]; if (entry && typeof entry === 'object') { const detail = document.createElement('details'); const description = obj(entry) ? entry.title || entry.path || entry.metric_id || entry.rule_id || entry.id || 'Item ' + (shown+1) : 'Item ' + (shown+1); detail.append(text('summary', description)); detail.addEventListener('toggle', () => { if (detail.open && detail.children.length === 1) detail.append(renderStructured(entry, description, compactLines)); }); item.append(detail); } else item.append(renderStructured(entry, title, compactLines)); list.append(item); } progress.textContent = 'Showing ' + shown.toLocaleString() + ' of ' + value.length.toLocaleString() + ' items.'; more.hidden = shown >= value.length; };
      wrapper.append(progress,more); append(); return wrapper;
    }
    const list = document.createElement('dl'); list.className = 'evx-structured';
    for (const [key, child] of Object.entries(value)) {
      const term = text('dt',humanize(key)), definition = document.createElement('dd');
      if (child && typeof child === 'object') {
        const detail = document.createElement('details'); const size = Array.isArray(child) ? child.length + ' items' : Object.keys(child).length + ' fields'; detail.append(text('summary','Open ' + humanize(key).toLowerCase() + ' (' + size + ')'));
        detail.addEventListener('toggle', () => { if (detail.open && detail.children.length === 1) detail.append(renderStructured(child, key, compactLines && !['criteria','rubric','thresholds','rules'].includes(key))); }); definition.append(detail);
      } else if ((key === 'advisory_id' || key === 'id') && typeof child === 'string' && (cvePattern.test(child) || ghsaPattern.test(child))) definition.append(overviewLink(child));
      else definition.append(renderStructured(child,key === 'value' && value.unit === 'lines' ? 'loc' : key,compactLines));
      list.append(term,definition);
    }
    return list;
  };
  const recordTitle = (record,key) => key === 'vulnerabilities' ? scalar(record.package) + ' ' + scalar(record.version) + ' — ' + scalar(record.advisory_id) : record.title || record.path || record.name || record.package || record.field || record.metric_id || record.id || 'Evidence record';
  const openRecord = (record,key,sourceButton) => {
    closeRecord();
    const host = byId('evx-record'); host.replaceChildren(); host.hidden = false;
    const toolbar = document.createElement('div'); toolbar.className = 'evx-record-toolbar'; const heading = text('h3',recordTitle(record,key)); heading.id = 'evx-record-title'; toolbar.append(heading,button('Close details', () => { closeRecord(); if (sourceButton && sourceButton.isConnected) sourceButton.focus({preventScroll:true}); })); host.append(toolbar);
    if (key === 'vulnerabilities') {
      host.append(text('h4','What to fix'));
      host.append(text('p',arr(record.fixed_versions).length ? 'Published fixed version(s): ' + record.fixed_versions.join(', ') + '. Choose a compatible supported release and verify the affected code path.' : 'No fixed version was supplied. Review the maintainer advisory; remove, replace or isolate the dependency when a suitable fix is unavailable.'));
      const refs = document.createElement('p'); refs.append(text('strong','CVE overviews: ')); const ids = cves(record);
      if (ids.length) ids.forEach((id,index) => { if (index) refs.append(document.createTextNode(' · ')); refs.append(overviewLink(id)); }); else refs.append(document.createTextNode('No CVE identifier was supplied for this advisory. '));
      if (record.advisory_id && !ids.includes(record.advisory_id)) { refs.append(document.createTextNode(' · Advisory overview: ')); refs.append(overviewLink(record.advisory_id)); }
      host.append(refs,text('p','An advisory match identifies an affected package version. Confirm deployment and reachability before deciding the remedy.','evx-small'));
    }
    if (key === 'functions') host.append(text('p','Review this function at the path and lines below. Add tests around its behavior before splitting the code into smaller steps. Generated/vendor functions are shown only when included by the origin filter.','evx-related'));
    if (key === 'licenses' && !licenseKnown(record)) host.append(text('p','Confirm the license for this exact package version and retain the evidence. Missing registry metadata does not establish infringement.','evx-related'));
    if (key === 'security') host.append(text('p','Review this selected API or syntax use in context. Check outside input, reachability, safeguards and safer alternatives; the match alone is not a confirmed vulnerability.','evx-related'));
    if (key === 'inventory') host.append(text('p',inventoryCategory(record) === 'classification_unavailable' ? 'This saved record has no file-purpose classification. Rerun CodeSpyglass to classify it; absence is not an unrecognized-file result.' : 'Recorded format and purpose describe inventory; the classification basis is included below. They do not establish parser coverage, source quality or verified authorship.','evx-related'));
    if (controls.project.value && ['findings','dependencies','vulnerabilities','licenses'].includes(key) && new Set(recordPaths(record).map(path => projectForPath(path))).size > 1) host.append(text('p','This shared record matches the selected project and also references other scopes. The full record below retains every supplied location.','evx-related'));
    host.append(renderStructured(record,recordTitle(record,key)));
    nearby.show(host,sourceButton,recordTitle(record,key),() => { host.replaceChildren(); host.hidden=true; });
  };
  const join = value => { const result = Array.isArray(value) ? value.map(scalar).join(', ') : scalar(value); return result || 'Not supplied'; };
  const columns = key => {
    switch (key) {
      case 'projects': return [['Project / scope',r => r.name || r.path],['Path / boundary',r => scalar(r.path) + ' · ' + scalar(r.detection)],['Files',r => r.files],['Nonblank lines',r => formatKloc(r.loc)],['Share of system lines',r => typeof r.percentage_of_system === 'number' ? r.percentage_of_system.toFixed(1) + '%' : 'Not supplied']];
      case 'language_metrics': return [['Language',r => r.name || r.language],['Project files complete / selected',r => scalar(r.project_files_completed) + '/' + scalar(r.project_files_total)],['Functions',r => r.project_functions],['Max branching / lines / nesting',r => [scalar(r.branching_max),formatKloc(r.function_length_max),scalar(r.nesting_max)].join(' / ')],['Source candidates',r => r.project_security_candidates]];
      case 'repositories': return [['Repository',r => r.path],['Result',r => r.status],['Observed commits',r => r.commits],['Author accounts',r => r.author_accounts],['Latest commit / coverage',r => scalar(r.last_commit_at) + (r.reason ? ' · ' + scalar(r.reason) : '')]];
      case 'vulnerabilities': return [['Package / version',r => scalar(r.package) + ' @ ' + scalar(r.version)],['Severity',r => ({severity:severity(r.severity)})],['CVE / advisory',r => ({advisory:r})],['Published fixed versions',r => join(r.fixed_versions)],['Source manifest',r => join(r.source_paths && r.source_paths.length ? r.source_paths : r.source_path)],['Origin',r => originNames[origin(r)]]];
      case 'secrets': return [['Location (starting line)',r => scalar(r.path) + (Number.isInteger(r.line) ? ':' + r.line : '') + (r.location_count > 1 ? ' (+' + (r.location_count - 1) + ' more)' : '')],['Origin',r => originNames[origin(r)]],['Rule',r => scalar(r.title) + ' (' + scalar(r.rule_id) + ')'],['Assessment',r => (r.live_looking ? 'Live-looking' + (r.upstream_example ? ', probably upstream example material' : '') : r.assessment === 'named_like_secret' ? (r.secret_name ? 'Name of a secret, not a value' : 'Named like a secret, to check') : r.assessment === 'development_default' ? 'Development default' : 'Test, example or placeholder') + ' · ' + String(r.confidence || '').replace(/_/g,' ')],['Found in',r => r.source === 'history' ? 'Git history (commit ' + scalar(r.commit) + ')' : 'Working tree']];
      case 'crypto': return [['Location (starting line)',r => scalar(r.path) + ':' + scalar(r.line)],['Origin',r => originNames[origin(r)]],['Algorithm or setting',r => scalar(r.algorithm) + (r.test_or_example ? '; test or example path' : '')],['Category',r => r.category === 'weak' ? 'Weak or deprecated' : 'Quantum-vulnerable (plan migration)'],['Severity',r => ({severity:severity(r.severity)})]];
      case 'priorities': return [['Metric',r => r.title],['Priority',r => r.level ? r.level + ' · ' + priorityNames[r.level] : 'Needs evidence / context'],['What was found',r => r.summary],['Recommended action',r => r.action]];
      case 'functions': return [['Location',r => scalar(r.path) + ':' + scalar(r.line)],['Language / origin',r => scalar(r.language) + ' · ' + origin(r)],['Length (lines)',r => formatKloc(r.physical_lines)],['Decision score',r => r.decision_score],['Nested levels',r => r.nested_levels]];
      case 'security': return [['Location',r => scalar(r.path) + ':' + scalar(r.line)],['Review candidate',r => r.title || r.rule_id],['Language / origin',r => scalar(r.language) + ' · ' + origin(r)],['Why review',r => r.summary]];
      case 'licenses': return [['Package / version',r => scalar(r.package) + ' @ ' + scalar(r.version)],['Ecosystem',r => r.ecosystem],['License identifiers',r => licenseKnown(r) ? join(r.licenses) : 'Missing — confirm this version'],['Source manifest',r => join(r.source_paths && r.source_paths.length ? r.source_paths : r.source_path)]];
      case 'declarations': return [['Package / version',r => scalar(r.package) + ' @ ' + scalar(r.version)],['Declared license',r => r.license],['Source manifest',r => r.source_path]];
      case 'source': return [['File',r => r.path],['Language',r => r.language],['Result',r => r.status],['Origin',r => origin(r)],['Reason / coverage',r => r.reason || 'Open details for supported metrics and rules.']];
      case 'inventory': return [['File',r => r.path],['Language / format',inventoryFormat],['File purpose / origin',inventoryCategoryLabel],['Nonblank lines',r => formatKloc(r.loc)],['Bytes',r => r.bytes]];
      case 'dependencies': return [['Package / version',r => scalar(r.name) + (r.version ? ' @ ' + scalar(r.version) : ' (no exact version)')],['Ecosystem',r => r.ecosystem],['Version evidence',r => r.version_kind],['Source manifest',r => join(r.source_paths && r.source_paths.length ? r.source_paths : r.source_path)]];
      case 'analyzers': return [['Check',r => r.name],['Result',r => r.status],['Explanation',r => r.message]];
      case 'findings': return [['Finding',r => r.title],['Identifier',r => r.id],['Area',r => r.category],['What was found',r => r.summary],['Evidence records',r => controls.project.value ? arr(r.evidence).filter(item => obj(item) && recordMatchesProject(item,'evidence',controls.project.value)).length + '/' + arr(r.evidence).length + ' entries in scope' : arr(r.evidence).length]];
      case 'layers': return [['File',r => r.path],['Suggested layer',r => r.layer],['Confidence',r => r.confidence],['Basis',r => r.basis]];
      default: return [['Field',r => humanize(r.field)],['Contents',r => Array.isArray(r.value) ? r.value.length + ' records — open details' : obj(r.value) ? Object.keys(r.value).length + ' fields — open details' : scalar(r.value)]];
    }
  };
  const cellContent = (cell,value) => {
    if (obj(value) && value.severity) { cell.append(text('span',value.severity === 'unknown' ? 'Unrated' : humanize(value.severity),'evx-severity evx-severity-' + value.severity)); return; }
    if (obj(value) && value.advisory) { const record = value.advisory, ids = cves(record); if (!ids.length) cell.append(text('p','No CVE supplied','evx-value-muted')); for (const id of ids) { const line = document.createElement('p'); line.append(overviewLink(id)); cell.append(line); } if (record.advisory_id && !ids.includes(record.advisory_id)) { const line = document.createElement('p'); line.append(overviewLink(record.advisory_id)); cell.append(line); } return; }
    const content = scalar(value); if (content.length <= 240) cell.append(document.createTextNode(content)); else { cell.append(document.createTextNode(content.slice(0,237) + '…')); cell.append(text('span',' Open details for the full text.','evx-small')); }
  };
  const filteredRecords = () => {
    const key = controls.section.value, records = dataset(key), query = controls.search.value.trim().toLocaleLowerCase();
    if (!searchCache.has(key)) searchCache.set(key,new WeakMap()); const index = searchCache.get(key);
    let selected = records.filter(record => {
      if (!labelNodes.project.hidden && controls.project.value && !recordMatchesProject(record,key,controls.project.value)) return false;
      if (!labelNodes.severity.hidden && controls.severity.value && severity(record.severity) !== controls.severity.value) return false;
      if (!labelNodes.status.hidden && controls.status.value && record.status !== controls.status.value) return false;
      if (!labelNodes.language.hidden && controls.language.value && (key === 'inventory' ? inventoryFormat(record) : record.language) !== controls.language.value) return false;
      if (!labelNodes.category.hidden && controls.category.value && inventoryCategory(record) !== controls.category.value) return false;
      if (!labelNodes.origin.hidden && controls.origin.value && origin(record) !== controls.origin.value) return false;
      if (!labelNodes.family.hidden && controls.family.value && Boolean(record.infrastructure) !== (controls.family.value === 'infrastructure')) return false;
      if (!labelNodes.license.hidden && controls.license.value && licenseKnown(record) !== (controls.license.value === 'identified')) return false;
      if (!labelNodes.level.hidden && controls.level.value && String(record.level || 'unknown') !== controls.level.value) return false;
      if (!labelNodes.metric.hidden && controls.metric.value) { const settings = metricSettings[controls.metric.value]; if (settings && !(Number(record[settings[0]]) > settings[1])) return false; }
      if (query) { let haystack = index.get(record); if (haystack === undefined) { try { haystack = JSON.stringify(record).toLocaleLowerCase(); } catch (_) { haystack = Object.values(record).filter(value => typeof value === 'string').join(' ').toLocaleLowerCase(); } index.set(record,haystack); } if (!haystack.includes(query)) return false; }
      return true;
    });
    if (key === 'functions') { const settings = metricSettings[controls.metric.value] || ['physical_lines',0]; selected = [...selected].sort((a,b) => (Number(b[settings[0]]) || 0) - (Number(a[settings[0]]) || 0) || scalar(a.path).localeCompare(scalar(b.path)) || (Number(a.line)||0)-(Number(b.line)||0)); }
    return selected;
  };
  const render = () => {
    const key = controls.section.value, definitions = columns(key), all = dataset(key), records = filteredRecords(), size = Number(controls.size.value) || 25, pages = Math.max(1,Math.ceil(records.length/size));
    page = Math.max(0,Math.min(page,pages-1)); const start = page*size, end = Math.min(start+size,records.length);
    const head = byId('evx-head'), body = byId('evx-body'); head.replaceChildren(); body.replaceChildren(); const heading = document.createElement('tr');
    for (const title of ['Details',...definitions.map(item => item[0])]) { const cell = text('th',title); cell.scope = 'col'; heading.append(cell); } head.append(heading);
    records.slice(start,end).forEach((record,index) => { const row = document.createElement('tr'), control = document.createElement('td'); const open = button('Open details',() => openRecord(record,key,open)); open.setAttribute('aria-label','Open details: ' + recordTitle(record,key)); control.append(open); row.append(control); for (const [name,read] of definitions) { const cell = document.createElement('td'), mobile = text('span',name,'evx-mobile-label'), value = document.createElement('span'); mobile.setAttribute('aria-hidden','true'); cellContent(value,read(record)); cell.append(mobile,value); row.append(cell); } body.append(row); });
    if (!records.length) { const row = document.createElement('tr'), cell = text('td',all.length ? 'No records match these filters. Clear filters or choose another evidence section.' : 'No records were supplied for this section. Check analyzer coverage before interpreting this as a clean result.'); cell.colSpan = definitions.length + 1; row.append(cell); body.append(row); }
    byId('evx-caption').textContent = sectionTitle(key);
    byId('evx-count').textContent = records.length ? 'Showing ' + (start+1).toLocaleString() + '–' + end.toLocaleString() + ' of ' + records.length.toLocaleString() + ' matching records (' + all.length.toLocaleString() + ' total in this section).' : '0 matching records (' + all.length.toLocaleString() + ' total in this section).';
    if (key === 'inventory') byId('evx-count').textContent += ' Files are ordered by nonblank LOC, largest first; classification does not imply analyzer support.';
    if (controls.project.value && ['findings','dependencies','vulnerabilities','licenses'].includes(key) && records.some(record => new Set(recordPaths(record).map(path => projectForPath(path))).size > 1)) byId('evx-count').textContent += ' Shared records retain all source locations; project filtering does not split a global summary into project-specific facts.';
    byId('evx-page').textContent = 'Page ' + (page+1) + ' of ' + pages.toLocaleString(); byId('evx-prev').disabled = page === 0; byId('evx-next').disabled = page >= pages-1;
  };
  const changeSection = () => {
    const key = controls.section.value;
    const visible = {project:projectRows().length > 0 && !['priorities','analyzers','language_metrics','other'].includes(key),severity:['vulnerabilities','findings','security','secrets','crypto'].includes(key),status:['source','analyzers','repositories'].includes(key),language:['source','inventory','functions','security'].includes(key),category:key === 'inventory',origin:['source','functions','security','secrets','crypto','vulnerabilities'].includes(key),family:key === 'security',metric:key === 'functions',license:key === 'licenses',level:key === 'priorities'};
    for (const [name,node] of Object.entries(labelNodes)) node.hidden = !visible[name];
    setProjectOptions();
    labelNodes.language.firstChild.textContent = key === 'inventory' ? 'Language / file format' : 'Language';
    setOptions(controls.language,[...new Set(dataset(key).map(record => key === 'inventory' ? inventoryFormat(record) : record.language).filter(value => typeof value === 'string'))].sort(),key === 'inventory' ? 'All languages / formats' : 'All languages');
    if (key === 'inventory') { const categoryLabels = new Map(dataset(key).map(record => [inventoryCategory(record),inventoryCategoryLabel(record)])); setOptions(controls.category,[...categoryLabels.keys()].sort(),'All file purposes',value => categoryLabels.get(value)); }
    page = 0; closeRecord(); render();
  };
  const activate = (value,raw,isImport) => { importRequest++; if (!isImport) byId('evx-file').value=''; data = value; dataText = raw; imported = isImport; page = 0; cached = new Map(); searchCache = new Map(); provenanceCache=null; clearFilters(); closeRecord(); byId('evx-raw').open = false; byId('evx-raw-text').textContent = ''; refreshContext(); changeSection(); };
  /*FILTER_STATE*/
  try { original = validate(JSON.parse(originalText)); data = original; dataText = originalText; }
  catch (_) { error('The embedded evidence could not be read. The static report remains available; load a valid CodeSpyglass results.json to browse its records.'); return; }
  for (const [key,label] of sections) { const option = text('option',label); option.value = key; controls.section.append(option); }
  controls.section.value = 'vulnerabilities';
  controls.section.addEventListener('change',() => { clearFilters(); if (['functions','security'].includes(controls.section.value)) controls.origin.value='project'; if (controls.section.value === 'security') controls.family.value='source'; changeSection(); });
  controls.search.addEventListener('input',() => { clearTimeout(timer); timer = setTimeout(() => { page=0; closeRecord(); render(); },150); });
  for (const key of ['project','severity','status','language','category','origin','family','metric','license','level','size']) controls[key].addEventListener('change',() => { page=0; closeRecord(); render(); });
  byId('evx-prev').addEventListener('click',() => { page--; closeRecord(); render(); });
  byId('evx-next').addEventListener('click',() => { page++; closeRecord(); render(); });
  byId('evx-clear').addEventListener('click',() => { clearFilters(); closeRecord(); render(); });
  byId('evx-reset').addEventListener('click',() => { activate(original,originalText,false); error(''); byId('evx-file').value=''; });
  byId('evx-raw').addEventListener('toggle',() => { if (byId('evx-raw').open && !byId('evx-raw-text').textContent) byId('evx-raw-text').textContent = dataText; });
  byId('evx-download').addEventListener('click',() => { const url=URL.createObjectURL(new Blob([dataText],{type:'application/json'})), link=document.createElement('a'); link.href=url; link.download='codespyglass-results.json'; link.click(); setTimeout(() => URL.revokeObjectURL(url),0); });
  byId('evx-file').addEventListener('change',async event => {
    const request = ++importRequest;
    const file = event.target.files && event.target.files[0]; if (!file) return; error('');
    if (file.size > 104857600) { error('This file exceeds the 100 MiB browser limit. Choose a smaller CodeSpyglass results.json.'); return; }
    byId('evx-count').textContent = 'Reading the local file…';
    try { const raw = await file.text(); if (request !== importRequest) return; const value = validate(JSON.parse(raw)); activate(value,raw,true); }
    catch (_) { if (request !== importRequest) return; error('The file could not be read as a supported CodeSpyglass results.json. Check that it is valid JSON with schema_version 1.0 and valid scan record arrays. Your current evidence is unchanged.'); render(); }
  });
  document.addEventListener('click',event => {
    const trigger = event.target instanceof Element && event.target.closest('[data-explorer-section],a[href="#evidence-explorer"]'); if (!trigger) return;
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const requested = trigger.dataset.explorerSection || 'vulnerabilities', key = sectionAliases[requested] || requested;
    if (!sections.some(item => item[0] === key)) return; event.preventDefault();
    if (imported) activate(original,originalText,false); else { importRequest++; byId('evx-file').value=''; } clearFilters(); controls.section.value = key;
    if (['security','functions'].includes(key)) controls.origin.value='project';
    if (key === 'security') controls.family.value=trigger.dataset.explorerInfrastructure === 'true' ? 'infrastructure' : 'source';
    if (trigger.dataset.explorerMetric) { controls.section.value='functions'; controls.metric.value=trigger.dataset.explorerMetric; controls.origin.value='project'; }
    if (trigger.dataset.explorerOrigin) controls.origin.value=trigger.dataset.explorerOrigin;
    if (trigger.dataset.explorerSeverity) controls.severity.value=severity(trigger.dataset.explorerSeverity);
    if (trigger.dataset.explorerStatus) controls.status.value=trigger.dataset.explorerStatus;
    if (trigger.dataset.explorerLicense) controls.license.value=['unknown','missing'].includes(trigger.dataset.explorerLicense) ? 'unknown' : trigger.dataset.explorerLicense;
    if (trigger.dataset.explorerLevel) controls.level.value=trigger.dataset.explorerLevel;
    if (trigger.dataset.explorerSearch) controls.search.value=trigger.dataset.explorerSearch;
    error(''); changeSection();
    if (trigger.dataset.explorerCategory && [...controls.category.options].some(option => option.value === trigger.dataset.explorerCategory)) controls.category.value=trigger.dataset.explorerCategory;
    if (trigger.dataset.explorerProject && projectRows().some(project => project.id === trigger.dataset.explorerProject)) controls.project.value=trigger.dataset.explorerProject;
    if (trigger.dataset.explorerLanguage) { const requestedLanguage=trigger.dataset.explorerLanguage, pack=arr(data.language_analysis && data.language_analysis.packs).find(item => item.id === requestedLanguage); const selected=[...controls.language.options].find(option => option.value === requestedLanguage || (pack && option.value === pack.name) || option.value.toLowerCase() === requestedLanguage.toLowerCase()); if (selected) controls.language.value=selected.value; }
    render();
    if (trigger.closest('nav')) { nearby.restore(container); container.open=true; container.scrollIntoView({block:'start',behavior:matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth'}); }
    else { if (!nearby.show(container,trigger,'Supporting evidence — ' + sectionTitle(controls.section.value))) return; container.open=true; }
    controls.section.focus({preventScroll:true});
  });
  byId('evx-app').hidden=false; activate(original,originalText,false);
  if (standalone) {
    applyEvidenceFilters(readEvidenceFilters(window.location.hash));
    window.addEventListener('hashchange',() => { if (/^#vulnerabilities(-|$)/.test(window.location.hash)) return; if (imported) activate(original,originalText,false); else { importRequest++; byId('evx-file').value=''; } error(''); container.open=true; applyEvidenceFilters(readEvidenceFilters(window.location.hash)); });
  }
})();
"""


def render_evidence_explorer(results_json: str, *, standalone: bool = False) -> str:
    """Embed all normalized evidence without interpolating data into executable code."""
    value = json.loads(results_json, parse_constant=_invalid_constant)
    if not isinstance(value, dict):
        raise TypeError("evidence explorer requires a JSON object")
    # HTML's script parser recognizes closing tags before JSON decoding. Escaping
    # delimiters here prevents a repository string from terminating the inert tag.
    payload = json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    payload = payload.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    markup = _MARKUP
    if standalone:
        markup = markup.replace(
            'id="evidence-explorer">', 'id="evidence-explorer" data-standalone="true" open>'
        )
        markup = markup.replace("not the overview above", "not the linked assessment")
    markup = markup.replace(
        '<p id="evx-context"',
        '<p class="evx-small">' + escape(LINE_UNITS_NOTE) + '</p><p id="evx-context"',
    )
    return (
        markup
        + '<script type="application/json" id="codespyglass-evidence-data">'
        + payload
        + "</script>\n"
        + '<script id="codespyglass-evidence-controller">'
        + _CONTROLLER.replace("/*PROJECT_FILTER_HELPERS*/", _PROJECT_FILTERS)
        .replace("/*INVENTORY_HELPERS*/", _INVENTORY_HELPERS)
        .replace("/*NEARBY_HELPERS*/", NEARBY_CONTROLLER)
        .replace("/*LINE_UNITS*/", KLOC_JS)
        .replace("/*FILTER_STATE*/", _FILTER_STATE)
        + "</script>\n"
    )


def render_evidence_report(
    results_json: str, sibling_links: Sequence[SiblingReportLink] = ()
) -> str:
    """Render the complete, offline evidence artifact for one normalized scan."""
    value = json.loads(results_json, parse_constant=_invalid_constant)
    if not isinstance(value, dict):
        raise TypeError("evidence report requires a JSON object")
    root_label = str(value.get("root_label", "CodeSpyglass scan"))
    title = escape(root_label)
    action = '<a href="remediation.html">Action plan</a>' if value.get("remediation_plan") else ""
    style = """
    *{box-sizing:border-box}body{margin:0;background:#f5f7fa;color:#10283f;font:16px/1.55 system-ui,sans-serif}main{max-width:1160px;margin:auto;padding:1.25rem 1rem 4rem}a{color:#075985}nav{display:flex;gap:1rem;flex-wrap:wrap}table{border-collapse:collapse}th{background:#edf2f5;text-align:left}td,th{border-bottom:1px solid #cbd5e1}summary{cursor:pointer;font-weight:650}.skip-link:focus{position:static}.skip-link{position:absolute;left:-10000px}.evidence-explorer>summary{font-size:1.1rem}code{overflow-wrap:anywhere}
    """
    return "\n".join(
        [
            '<!doctype html><html lang="en"><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1"><link rel="icon" href="data:,">',
            "<title>Complete evidence — "
            + title
            + "</title><style>"
            + style
            + REPORT_HEADER_STYLE
            + EXPLORER_STYLE
            + VULNERABILITY_STYLE
            + "</style></head><body>",
            '<a class="skip-link" href="#evx-heading">Skip to complete evidence</a>',
            render_report_header(
                root_label,
                source_scan_date_label(value.get("finished_at"), value.get("started_at")),
                "Complete evidence",
                value.get("run_contact"),
                "evidence",
                sibling_links,
            ),
            '<main><nav aria-label="Evidence downloads">'
            + action
            + '<a href="#vulnerabilities">Dependency advisories by severity</a>'
            + '<a href="#evidence-explorer">Complete evidence browser</a>'
            + '<a href="results.json" download>Download original JSON</a></nav>',
            "<p>Search the complete scan records or load another saved scan locally. The linked assessment stays unchanged.</p>",
            render_vulnerability_evidence(value),
            render_evidence_explorer(results_json, standalone=True),
            "<script>" + VULNERABILITY_SCRIPT + "</script>",
            "</main></body></html>",
        ]
    )


def _invalid_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")
