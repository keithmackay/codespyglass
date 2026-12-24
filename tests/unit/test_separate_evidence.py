"""Offline evidence artifacts retain the complete data and safe native routes."""

import json
import shutil
import subprocess
from html import escape
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from codespyglass.renderers.evidence_explorer import (
    _CONTROLLER,
    _FILTER_STATE,
    evidence_url,
    link_separate_evidence,
    render_evidence_report,
)
from codespyglass.renderers.html import render_html_report
from codespyglass.renderers.line_units import KLOC_JS
from codespyglass.scan import write_scan


class PageAudit(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.links = []
        self.scripts = {}
        self.script = None

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if fields.get("id"):
            self.ids.append(fields["id"])
        if tag == "a":
            self.links.append(fields)
        if tag == "script":
            self.script = fields.get("id")
            self.scripts[self.script] = ""

    def handle_endtag(self, tag):
        if tag == "script":
            self.script = None

    def handle_data(self, data):
        if self.script:
            self.scripts[self.script] += data


def _audit(markup):
    audit = PageAudit()
    audit.feed(markup)
    return audit


def test_separate_page_retains_lossless_payload_and_return_links_without_main_duplication():
    hostile = '</script><img onerror="FAIL()"> & \u2028\u2029'
    payload = {
        "schema_version": "1.0",
        "root_label": hostile,
        "files": [],
        "findings": [],
        "analyzers": [],
        "remediation_plan": {"schema_version": "1.0"},
        "extra": [hostile] * 10000,
    }
    raw = json.dumps(payload)
    page = render_evidence_report(raw)
    audit = _audit(page)
    assert json.loads(audit.scripts["codespyglass-evidence-data"]) == payload
    assert len(audit.ids) == len(set(audit.ids))
    assert all("src" not in link for link in audit.links)
    assert {"report.html", "remediation.html", "results.json"} <= {
        link.get("href") for link in audit.links
    }
    assert 'data-standalone="true" open' in page
    assert "<noscript>" in page and 'href="results.json"' in page
    assert "Download shown scan JSON" in page
    assert "<img" not in page
    main = render_html_report("sample", [], results_json=raw, separate_evidence_page=True)
    assert "codespyglass-evidence-data" not in main
    assert "codespyglass-evidence-controller" not in main
    assert 'id="evidence-explorer"' not in main
    assert 'id="codespyglass-nearby-controller"' in main
    assert 'href="evidence.html"' in main
    assert len(main) < len(page)
    assert json.loads(raw) == payload
    legacy = render_html_report("sample", [], results_json=raw)
    assert json.loads(_audit(legacy).scripts["codespyglass-evidence-data"]) == payload
    assert 'href="#evidence-explorer"' in legacy


def test_native_filtered_routes_preserve_project_text_and_script_data():
    path = 'app/a & b#?"<script>/ü'
    markup = (
        '<p><a href="#evidence-explorer" data-explorer-section="inventory" '
        'data-explorer-project="app01" data-explorer-category="unknown" '
        'data-explorer-search="' + escape(path, quote=True) + '">Open files</a></p>'
        '<a href="#finding-example">Local evidence</a>'
        "<script>const x='<a href=\"#evidence-explorer\">script text</a>';</script>"
        '<p>&lt;a href="#evidence-explorer"&gt;text&lt;/a&gt;</p>'
    )
    rendered = link_separate_evidence(markup)
    links = _audit(rendered).links
    route = urlsplit(links[0]["href"])
    assert route.path == "evidence.html" and not route.netloc and not route.query
    assert parse_qs(route.fragment) == {
        "section": ["inventory"],
        "project": ["app01"],
        "category": ["unknown"],
        "search": [path],
    }
    assert links[1]["href"] == "#finding-example"
    assert "<script>const x='<a href=\"#evidence-explorer\">script text</a>';</script>" in rendered
    assert '<p>&lt;a href="#evidence-explorer"&gt;text&lt;/a&gt;</p>' in rendered
    assert parse_qs(
        urlsplit(evidence_url("security", infrastructure="true", ignored="x")).fragment
    ) == {"section": ["security"], "family": ["infrastructure"]}


def test_actual_filter_controller_applies_only_known_routes_and_options():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js required for offline filter-controller execution")
    setup = r"""
    const names=['section','project','search','severity','status','language','category','origin','family','metric','license','level','size'];
    const values={section:['inventory','functions','security','vulnerabilities'],project:['app01'],language:['JavaScript'],category:['unknown'],origin:['project','generated','vendor'],family:['source','infrastructure'],metric:['maintainability.function_length'],severity:['critical','medium','unknown'],status:['partial'],license:['unknown'],level:['2'],size:['25','50','100']};
    const controls=Object.fromEntries(names.map(name=>[name,{value:'',options:['',...(values[name]||[])].map(value=>({value}))}]));
    const sections=values.section.map(value=>[value,value]),sectionAliases={files:'inventory'},data={language_analysis:{packs:[{id:'javascript',name:'JavaScript'}]}};
    const arr=value=>Array.isArray(value)?value:[];
    const severity=value=>value==='moderate'?'medium':values.severity.includes(value)?value:'unknown';
    const clearFilters=()=>{for(const item of Object.values(controls))item.value='';};
    let renders=0;const changeSection=()=>{renders++;},render=()=>{renders++;};
    const snapshot=()=>Object.fromEntries(Object.entries(controls).map(([key,value])=>[key,value.value]));
    """
    cases = [
        evidence_url(
            "files",
            project="app01",
            language="javascript",
            category="unknown",
            search="<script>&?ü",
        ),
        evidence_url("source", metric="maintainability.function_length", origin="vendor"),
        evidence_url("security", infrastructure="true", severity="moderate"),
        "evidence.html#section=inventory&project=bogus&category=bogus&size=999&__proto__=evil",
        "evidence.html#section=inventory&section=security",
        "evidence.html#" + "search=x" * 2000,
    ]
    script = setup + _FILTER_STATE + "\nconst routes=" + json.dumps(cases) + ";\n"
    script += "console.log(JSON.stringify(routes.map(route=>{applyEvidenceFilters(readEvidenceFilters(route.slice(route.indexOf('#'))));return snapshot();})));"
    result = subprocess.run(
        [node, "-e", script], capture_output=True, text=True, check=True, timeout=10
    )
    rows = json.loads(result.stdout)
    assert {
        key: rows[0][key] for key in ["section", "project", "language", "category", "search"]
    } == {
        "section": "inventory",
        "project": "app01",
        "language": "JavaScript",
        "category": "unknown",
        "search": "<script>&?ü",
    }
    assert rows[1]["section"] == "functions" and rows[1]["origin"] == "vendor"
    assert rows[1]["metric"] == "maintainability.function_length"
    assert rows[2]["family"] == "infrastructure" and rows[2]["severity"] == "medium"
    assert rows[3]["project"] == rows[3]["category"] == rows[3]["size"] == ""
    assert rows[4]["section"] == rows[5]["section"] == "vulnerabilities"
    controller = _audit(render_evidence_report(json.dumps({"schema_version": "1.0"}))).scripts[
        "codespyglass-evidence-controller"
    ]
    subprocess.run(
        [node, "--check"], input=controller, text=True, capture_output=True, check=True, timeout=10
    )


def test_scan_reserves_and_excludes_evidence_artifact_even_when_output_is_target(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    source = root / "main.py"
    source.write_bytes(b"value = 1\n")
    (root / "evidence.html").write_text("old evidence")
    with pytest.raises(FileExistsError, match="evidence.html"):
        write_scan(root, root, analysis_profile="minimal", include_package_licenses=False)
    write_scan(root, root, force=True, analysis_profile="minimal", include_package_licenses=False)
    saved = json.loads((root / "results.json").read_text())
    assert [row["path"] for row in saved["files"]] == ["main.py"]
    assert (
        json.loads(
            _audit((root / "evidence.html").read_text()).scripts["codespyglass-evidence-data"]
        )
        == saved
    )
    assert "codespyglass-evidence-data" not in (root / "report.html").read_text()
    assert source.read_bytes() == b"value = 1\n"


def test_friendly_structured_units_preserve_coordinates_criteria_and_raw_data():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js required for structured evidence display execution")
    fixture = (Path(__file__).parents[1] / "fixtures" / "nearby_dom.js").read_text()
    function = _CONTROLLER.split("  const renderStructured =", 1)[1].split(
        "  const recordTitle =", 1
    )[0]
    script = (
        fixture
        + KLOC_JS
        + "\nconst scalar=value=>value===null?'Not supplied':String(value);const obj=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);const humanize=value=>value;\n"
    )
    script += "const renderStructured =" + function
    script += """
    const raw={loc:1500,line:1500,end_line:2345,source_loc:null,criteria:[{lines:50}],metrics:{unit:'lines',value:2500}};
    const before=JSON.stringify(raw),tree=renderStructured(raw,'record');
    for(let i=0;i<5;i++)for(const detail of tree.querySelectorAll('details'))if(detail.children.length===1){detail.open=true;for(const callback of detail.listeners.toggle||[])callback();}
    const flatten=node=>[node.textContent||'',...node.children.map(flatten)].join(' ');
    const field=name=>tree.children[tree.children.findIndex(item=>item.textContent===name)+1];
    console.log(JSON.stringify({loc:flatten(field('loc')),line:flatten(field('line')),end:flatten(field('end_line')),unknown:flatten(field('source_loc')),criteria:flatten(field('criteria')),metric:flatten(field('metrics')),same:before===JSON.stringify(raw)}));
    """
    result = subprocess.run(
        [node, "-e", script], capture_output=True, text=True, check=True, timeout=10
    )
    values = json.loads(result.stdout)
    assert values["loc"].strip() == "2k"
    assert values["line"].strip() == "1500"
    assert values["end"].strip() == "2345"
    assert values["unknown"].strip() == "Not measured"
    assert "50" in values["criteria"] and "<1k" not in values["criteria"]
    assert "3k" in values["metric"]
    assert values["same"]
