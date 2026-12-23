import json
from html.parser import HTMLParser

import pytest

from codespyglass.renderers.evidence_explorer import render_evidence_explorer


class ExplorerAudit(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = {}
        self.current_script = None
        self.ids = []
        self.labels = []
        self.inputs = []
        self.external_scripts = []
        self.elements = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.elements.append(tag)
        if attrs.get("id"):
            self.ids.append(attrs["id"])
        if tag == "script":
            self.current_script = attrs.get("id")
            self.scripts[self.current_script] = ""
            if attrs.get("src"):
                self.external_scripts.append(attrs["src"])
        if tag == "label":
            self.labels.append(attrs.get("for"))
        if tag in {"input", "select"}:
            self.inputs.append(attrs.get("id"))

    def handle_endtag(self, tag):
        if tag == "script":
            self.current_script = None

    def handle_data(self, data):
        if self.current_script:
            self.scripts[self.current_script] += data


def audit_report(payload):
    rendered = render_evidence_explorer(json.dumps(payload, ensure_ascii=False))
    audit = ExplorerAudit()
    audit.feed(rendered)
    return rendered, audit


def test_complete_payload_is_lossless_and_cannot_terminate_inert_script():
    hostile = '</ScRiPt><img src="x" onerror="alert(1)"><script>alert(2)</script>&\u2028\u2029'
    payload = {
        "schema_version": "1.0",
        "root_label": hostile,
        "findings": [{"id": "HOSTILE", "summary": hostile, "evidence": [hostile] * 150}],
        "files": [{"path": f"src/{i}.py"} for i in range(501)],
        "arbitrary_extra": {"__proto__": {"constructor": hostile}},
        "language_analysis": {"files": [{"functions": [{"line": i} for i in range(200)]}]},
    }
    rendered, audit = audit_report(payload)

    assert json.loads(audit.scripts["codespyglass-evidence-data"]) == payload
    assert "<" not in audit.scripts["codespyglass-evidence-data"]
    assert "&" not in audit.scripts["codespyglass-evidence-data"]
    assert "\\u003c" in audit.scripts["codespyglass-evidence-data"]
    assert "img" not in audit.elements
    assert len(audit.scripts) == 2
    assert hostile not in rendered
    assert len(audit.ids) == len(set(audit.ids))


def test_license_join_keys_match_exact_pins_and_platform_gems_but_never_ranges():
    # Issue #159: the explorer's license tab must agree with priorities._package_key.
    import shutil
    import subprocess

    from codespyglass.renderers.evidence_explorer import _CONTROLLER

    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is optional; the Python license join is tested in test_priorities.")
    lines = [
        line
        for line in _CONTROLLER.splitlines()
        if line.lstrip().startswith(("const packageKey =", "const licenseKey =", "const gemBase ="))
    ]
    assert len(lines) == 3
    code = (
        "const scalar = value => value === undefined || value === null ? '' : String(value);\n"
        + "\n".join(lines)
        + r"""
const same = (a, b) => licenseKey('PyPI', 'attrs', a) === licenseKey('PyPI', 'attrs', b);
console.log(JSON.stringify({
  pin: same('==26.1.0 \\', '26.1.0'),
  short: same('==1.1', '1.1.0'),
  range: same('>=1.0', '1.0'),
  wildcard: same('==1.0.*', '1.0'),
  arbitrary: same('===1.0', '1.0'),
  other: same('==1.1', '1.0'),
  go: licenseKey('Go', 'm', 'v1.2.3') === licenseKey('Go', 'm', '1.2.3'),
  gem: gemBase('1.19.4-x86_64-linux-gnu'),
  java: gemBase('9.4.3.0-java'),
  beta: gemBase('1.0.0-beta'),
  rc: gemBase('2.0.0-rc1')
}));"""
    )
    result = subprocess.run([node, "-e", code], capture_output=True, text=True, check=True)
    assert json.loads(result.stdout) == {
        "pin": True,
        "short": True,
        "range": False,
        "wildcard": False,
        "arbitrary": False,
        "other": False,
        "go": True,
        "gem": "1.19.4",
        "java": "9.4.3.0",
        "beta": None,
        "rc": None,
    }


def test_project_data_is_never_interpolated_into_controller_or_external_resources():
    _, first = audit_report({"schema_version": "1.0", "root_label": "one"})
    _, second = audit_report({"schema_version": "1.0", "root_label": "</script>two"})
    controller = first.scripts["codespyglass-evidence-controller"]

    assert controller == second.scripts["codespyglass-evidence-controller"]
    assert not first.external_scripts
    assert "textContent" in controller
    for forbidden in ("innerHTML", "outerHTML", "eval(", "fetch(", "XMLHttpRequest", "WebSocket"):
        assert forbidden not in controller


def test_explorer_has_labeled_controls_and_no_javascript_fallback():
    rendered, audit = audit_report({"schema_version": "1.0"})

    assert set(audit.inputs) <= set(audit.labels)
    assert '<details class="evidence-explorer" id="evidence-explorer">' in rendered
    assert "<noscript>" in rendered
    assert 'role="status" aria-live="polite"' in rendered
    assert 'role="alert"' in rendered
    assert "Show next 25 items" in rendered
    assert "Open details for the full text" in rendered
    assert "Maximum file size: 100 MiB" in rendered
    assert "Restore this report’s evidence" in rendered
    assert "Read the full JSON text (technical format)" in rendered
    assert "evx-category" in audit.inputs
    assert "evx-category" in audit.labels
    assert "File purpose / origin" in rendered


@pytest.mark.parametrize("payload", ["[]", '"string"', "null", "1"])
def test_explorer_requires_object_root(payload):
    with pytest.raises(TypeError, match="JSON object"):
        render_evidence_explorer(payload)


@pytest.mark.parametrize("payload", ['{"value": NaN}', '{"value": Infinity}', "{"])
def test_explorer_rejects_non_json_input(payload):
    with pytest.raises(ValueError):
        render_evidence_explorer(payload)


def test_nested_project_controls_and_complete_datasets_are_present_and_lossless():
    payload = {
        "schema_version": "1.0",
        "project_structure": {
            "projects": [{"id": "app", "path": "app", "name": "<script>App</script>"}],
            "language_metrics": [{"language": "python", "project_functions": 2}],
        },
        "repository_activity": {"repositories": [{"path": "app", "commits": 5}]},
    }
    _, audit = audit_report(payload)
    assert json.loads(audit.scripts["codespyglass-evidence-data"]) == payload
    assert "evx-project" in audit.inputs
    assert "evx-project" in audit.labels
    controller = audit.scripts["codespyglass-evidence-controller"]
    assert "['projects','Project / application composition']" in controller
    assert "['language_metrics','Overall metrics by language']" in controller
    assert "['repositories','Repository activity']" in controller
    assert "explorerProject" in controller
    assert "explorerLanguage" in controller
    assert "source_paths:paths,provenance_basis:" in controller
    assert "provenanceCache=null" in controller
    assert "innerHTML" not in controller


def test_project_scope_matching_is_deepest_exact_and_multi_path_without_dom():
    import shutil
    import subprocess

    from codespyglass.renderers.evidence_explorer import _PROJECT_FILTERS

    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is optional; browser runtime checks cover project filters.")
    value = {
        "project_structure": {
            "projects": [
                {"id": "root", "path": "."},
                {"id": "app", "path": "app"},
                {"id": "app2", "path": "app2"},
                {"id": "child", "path": "app/plugins/child"},
            ]
        }
    }
    code = (
        "const data=JSON.parse(" + json.dumps(json.dumps(value)) + ");\n"
        'const arr=value=>Array.isArray(value)?value:[];const obj=value=>value!==null&&typeof value==="object"&&!Array.isArray(value);\n'
        + _PROJECT_FILTERS
        + """\nconsole.log(JSON.stringify({
        paths:['app/main.py','app2/main.py','app/plugins/child/main.py','app/plugins/childish/main.py','app-other/main.py','../app/main.py','/app/main.py','/','C:\\\\app\\\\main.py',''].map(value=>projectForPath(value)),
        multi:recordMatchesProject({source_path:'app/a.lock',source_paths:['app/a.lock','app2/b.lock']},'dependencies','app2'),
        nested:recordMatchesProject({evidence:[{path:'app/plugins/child/main.py'}]},'findings','child'),
        notParent:recordMatchesProject({path:'app/plugins/child/main.py'},'source','app'),
        projectRow:recordMatchesProject({id:'app2',path:'app2'},'projects','app2')
        }));"""
    )
    result = subprocess.run([node, "-e", code], capture_output=True, text=True, check=True)
    actual = json.loads(result.stdout)
    assert actual["paths"] == ["app", "app2", "child", "app", "root", None, None, None, None, None]
    assert actual["multi"] and actual["nested"] and actual["projectRow"]
    assert not actual["notParent"]


def test_inventory_helpers_keep_classification_unknowns_distinct_and_largest_files_first():
    import shutil
    import subprocess

    from codespyglass.renderers.evidence_explorer import _INVENTORY_HELPERS

    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is optional; browser runtime checks cover inventory filters.")
    files = [
        {"path": "app/main.py", "language": "Python", "loc": 10},
        {
            "path": "app/pnpm-lock.yaml",
            "language": "unknown",
            "loc": 120,
            "file_format": "YAML",
            "file_category": "dependency_metadata",
            "file_category_label": "Dependency metadata",
        },
        {"path": "app/z.mystery", "language": "unknown", "loc": 500, "file_category": "unknown"},
        {"path": "app/a.mystery", "language": "unknown", "loc": 500, "file_category": "unknown"},
        {"path": "legacy.json", "language": "unknown", "loc": 5},
    ]
    code = (
        "const files=JSON.parse(" + json.dumps(json.dumps(files)) + ");\n"
        "const before=JSON.stringify(files);const humanize=value=>String(value).replace(/_/g,' ');\n"
        + _INVENTORY_HELPERS
        + """\nconsole.log(JSON.stringify({
          order:inventoryOrder(files).map(record=>record.path),
          categories:files.map(inventoryCategory),
          labels:files.map(inventoryCategoryLabel),
          formats:files.map(inventoryFormat),
          prototypeLabelType:typeof inventoryCategoryLabel({file_category:'__proto__'}),
          unchanged:before===JSON.stringify(files)
        }));"""
    )
    result = subprocess.run([node, "-e", code], capture_output=True, text=True, check=True)
    actual = json.loads(result.stdout)
    assert actual["order"] == [
        "app/a.mystery",
        "app/z.mystery",
        "app/pnpm-lock.yaml",
        "app/main.py",
        "legacy.json",
    ]
    assert actual["categories"] == [
        "classification_unavailable",
        "dependency_metadata",
        "unknown",
        "unknown",
        "classification_unavailable",
    ]
    assert actual["labels"][0] == "Classification not supplied"
    assert actual["labels"][2] == "Unrecognized files"
    assert actual["formats"] == [
        "Python",
        "YAML",
        "Format not supplied",
        "Format not supplied",
        "Format not supplied",
    ]
    assert actual["prototypeLabelType"] == "string"
    assert actual["unchanged"]


def test_package_key_joins_go_versions_across_v_prefix_only_for_go():
    # The license view adds a visibility-gap row per inventory version with no license
    # record; go.mod "v1.2.3" must match OSV-Scanner's "Go" "1.2.3" (#137).
    import re
    import shutil
    import subprocess

    from codespyglass.renderers.evidence_explorer import _CONTROLLER

    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is optional; browser runtime checks cover package keys.")
    line = re.search(r"const packageKey = .*?\};", _CONTROLLER)
    assert line is not None
    code = (
        "const scalar=value=>value===null||value===undefined?'':String(value);\n"
        + line.group(0)
        + """\nconsole.log(JSON.stringify({
          go:packageKey('go','example.com/mod','v1.2.3')===packageKey('Go','example.com/mod','1.2.3'),
          npm:packageKey('npm','pkg','v1.2.3')===packageKey('npm','pkg','1.2.3'),
          nonNumeric:packageKey('go','m','vfoo')===packageKey('go','m','foo')
        }));"""
    )
    result = subprocess.run([node, "-e", code], capture_output=True, text=True, check=True)
    assert json.loads(result.stdout) == {"go": True, "npm": False, "nonNumeric": False}
