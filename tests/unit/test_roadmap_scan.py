"""Offline end-to-end checks for the language/dialect/infrastructure roadmap."""

import json
import shutil
from html.parser import HTMLParser
from pathlib import Path

import pytest

from codespyglass.cli import main
from codespyglass.languages.profiles import CALLABLE_METRICS
from codespyglass.languages.registry import LANGUAGE_PACK_IDS, manifest

FIXTURES = Path(__file__).parents[1] / "fixtures" / "languages"


@pytest.mark.parametrize(
    "assignment",
    [
        "/absolute/*.sql=postgres",
        r"C:\private\*.sql=postgres",
        r"\private\*.sql=postgres",
        "../private/*.sql=postgres",
    ],
)
def test_sql_dialect_overrides_reject_absolute_or_escaping_globs(tmp_path, capsys, assignment):
    project = tmp_path / "project"
    project.mkdir()
    assert main(["scan", str(project), "--minimal", "--sql-dialect-for", assignment]) == 2
    assert "relative GLOB" in capsys.readouterr().err


def _scan(project, output, *options):
    assert main(["scan", str(project), "--minimal", "--output", str(output), *options]) == 0
    return json.loads((output / "results.json").read_text(encoding="utf-8"))


def _copy_portable(pack_id, destination):
    cases = json.loads((FIXTURES / pack_id / "conformance.json").read_text(encoding="utf-8"))
    case = next(case for case in cases["cases"] if case["kind"] == "portable")
    shutil.copyfile(FIXTURES / pack_id / case["path"], destination)


def _files(payload):
    return {record["path"]: record for record in payload["language_analysis"]["files"]}


def _metric_values(record):
    return {value["metric_id"]: value for value in record["metrics"]}


class _LanguageRows(HTMLParser):
    def __init__(self):
        super().__init__()
        self.active = False
        self.cell = None
        self.row = []
        self.rows = []

    def handle_starttag(self, tag, attrs):
        if tag == "div" and dict(attrs).get("aria-label") == "Language pack metrics table":
            self.active = True
        if self.active and tag == "tr":
            self.row = []
        if self.active and tag == "td":
            self.cell = ""

    def handle_data(self, data):
        if self.cell is not None:
            self.cell += data

    def handle_endtag(self, tag):
        if self.active and tag == "td":
            self.row.append(self.cell)
            self.cell = None
        if self.active and tag == "tr" and self.row:
            self.rows.append(self.row)
        if self.active and tag == "table":
            self.active = False


def test_all_sixteen_language_families_reach_cli_json_and_reports(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    assert len(LANGUAGE_PACK_IDS) == 16
    for pack_id in LANGUAGE_PACK_IDS:
        extension = manifest(pack_id)["extensions"][0]
        _copy_portable(pack_id, project / (pack_id + extension))
    output = tmp_path / "output"
    payload = _scan(project, output, "--sql-dialect", "postgres")
    analysis = payload["language_analysis"]
    assert analysis["contract_version"] == "2.1"
    assert {record["language"] for record in analysis["files"]} == set(LANGUAGE_PACK_IDS)
    assert len(analysis["files"]) == 16
    assert "sql-static-v1" in analysis["metric_profiles"]
    for record in analysis["files"]:
        assert record["status"] == "completed", (record["language"], record["reason"])
        assert record["parser_version"] not in {"", "unavailable"}
        assert record["security"] == []
        metrics = _metric_values(record)
        if record["language"] == "sql":
            assert record["functions"] is None
            assert record["dialect"] == "postgres"
            assert record["metric_profile"] == "sql-static-v1"
            assert metrics["sql.statements.count"]["value"] == 2
            assert metrics["sql.query.joins.count"]["value"] == 1
            assert all(metrics[key]["status"] == "not_applicable" for key in CALLABLE_METRICS)
        else:
            assert len(record["functions"]) == 1
            assert record["functions"][0]["cyclomatic"] == 5
            assert record["functions"][0]["nesting"] == 3
            assert record["metric_profile"] == "syntax-decisions-v1"
    rows = {row["language"]: row for row in analysis["summary"]}
    assert all(
        rows[key]["files_analyzed"] == rows[key]["files_total"] == 1 for key in LANGUAGE_PACK_IDS
    )
    assert rows["sql"]["functions"] is None
    assert rows["sql"]["capabilities"]["complexity.functions.count"] == "not_applicable"
    assert payload["scope"]["sql_dialect"] == "postgres"
    html = (output / "report.html").read_text(encoding="utf-8")
    markdown = (output / "report.md").read_text(encoding="utf-8")
    parser = _LanguageRows()
    parser.feed(html)
    sql_row = next(row for row in parser.rows if row[0] == "SQL")
    assert "not applicable" in " ".join(sql_row).lower()
    assert "1/1" in sql_row
    assert "sql-static-v1" in html and "sql-static-v1" in markdown
    assert "sql.statements.count" in html and "sql.statements.count" in markdown


def test_explicit_sql_dialect_and_path_overrides_are_recorded(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "common.sql").write_text("SELECT 1;\n", encoding="utf-8")
    (project / "warehouse.sql").write_text(
        "SELECT `id` FROM `dataset.records`;\n", encoding="utf-8"
    )
    migrations = project / "migrations"
    migrations.mkdir()
    (migrations / "001.sql").write_text("SELECT TOP (1) [id] FROM [records];\n", encoding="utf-8")
    payload = _scan(
        project,
        tmp_path / "output",
        "--sql-dialect",
        "postgres",
        "--sql-dialect-for",
        "migrations/*.sql=tsql",
        "--sql-dialect-for",
        "warehouse.sql=bigquery",
    )
    records = _files(payload)
    assert records["common.sql"]["dialect"] == "postgres"
    assert records["migrations/001.sql"]["dialect"] == "tsql"
    assert records["warehouse.sql"]["dialect"] == "bigquery"
    assert all(record["status"] == "completed" for record in records.values())
    assert payload["scope"]["sql_dialect_overrides"] == [
        ["migrations/*.sql", "tsql"],
        ["warehouse.sql", "bigquery"],
    ]


@pytest.mark.parametrize("dialect", [None, "hana", "sybase"])
def test_unknown_or_unreviewed_sql_dialect_is_unavailable_not_zero(tmp_path, dialect):
    project = tmp_path / "project"
    project.mkdir()
    (project / "query.sql").write_text("SELECT 1;\n", encoding="utf-8")
    options = ("--sql-dialect", dialect) if dialect else ()
    payload = _scan(project, tmp_path / "output", *options)
    record = _files(payload)["query.sql"]
    assert record["status"] == "partial"
    assert record["functions"] is None and record["security"] is None
    values = _metric_values(record)
    assert values["sql.statements.count"]["status"] == (
        "partial" if dialect is None else "unsupported"
    )
    assert values["sql.statements.count"]["value"] is None
    if dialect is not None:
        reason = manifest("sql")["dialects"][dialect]["reason"]
        assert values["sql.statements.count"]["reason"] == reason
        assert record["reason"] == reason
        assert values["security.code.candidates"]["status"] == "unsupported"
    else:
        assert "--sql-dialect" in record["reason"]
    assert values["complexity.functions.count"]["status"] == "not_applicable"
    assert values["complexity.functions.count"]["value"] is None
    sql_row = next(
        row for row in payload["language_analysis"]["summary"] if row["language"] == "sql"
    )
    assert sql_row["files_analyzed"] == 0
    assert sql_row["functions"] is None


def test_procedural_sql_retains_envelope_counts_without_claiming_body_coverage(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    shutil.copyfile(FIXTURES / "sql" / "postgres_routine.sql", project / "routine.sql")
    output = tmp_path / "output"
    payload = _scan(project, output, "--sql-dialect", "postgres")
    record = _files(payload)["routine.sql"]
    values = _metric_values(record)
    assert record["status"] == "partial"
    assert values["sql.routines.count"]["value"] == 1
    assert values["sql.statements.count"]["value"] == 1
    assert values["sql.query.joins.count"]["value"] is None
    assert values["security.code.candidates"]["value"] is None
    assert values["complexity.cyclomatic.syntax"]["status"] == "not_applicable"
    sql_row = next(
        row for row in payload["language_analysis"]["summary"] if row["language"] == "sql"
    )
    assert sql_row["files_analyzed"] == 1
    assert sql_row["files_completed"] == 0
    assert "SYNTHETIC_LITERAL_MUST_STAY_PRIVATE" not in json.dumps(payload)
    assert "SYNTHETIC_LITERAL_MUST_STAY_PRIVATE" not in (output / "report.html").read_text()


def test_c_header_selection_is_explicit_and_uppercase_c_is_cpp(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    _copy_portable("c", project / "ambiguous.h")
    _copy_portable("cpp", project / "upper.C")
    first = _scan(project, tmp_path / "default")
    assert "ambiguous.h" not in _files(first)
    assert _files(first)["upper.C"]["language"] == "cpp"
    inventory = {record["path"]: record for record in first["files"]}
    assert inventory["ambiguous.h"]["language"] == "C/C++"
    assert inventory["upper.C"]["language"] == "C++"
    selected = _scan(project, tmp_path / "selected", "--c-header-language", "c")
    assert _files(selected)["ambiguous.h"]["language"] == "c"
    assert _files(selected)["ambiguous.h"]["status"] == "completed"
    assert selected["scope"]["c_header_language"] == "c"


def test_source_read_error_preserves_profile_and_declared_unavailable_values(tmp_path, monkeypatch):
    from codespyglass.languages import runner

    project = tmp_path / "project"
    project.mkdir()
    (project / "query.sql").write_text("SELECT 1;\n", encoding="utf-8")

    def unreadable(_root, _path):
        raise PermissionError("private absolute path and source must not leak")

    monkeypatch.setattr(runner, "_read_source", unreadable)
    payload = _scan(project, tmp_path / "output", "--sql-dialect", "postgres")
    record = _files(payload)["query.sql"]
    assert record["status"] == "partial"
    assert record["metric_profile"] == "sql-static-v1"
    assert record["dialect"] == "postgres"
    values = _metric_values(record)
    assert values["sql.statements.count"]["value"] is None
    assert values["sql.statements.count"]["status"] == "partial"
    assert values["complexity.functions.count"]["status"] == "not_applicable"
    assert "private absolute" not in json.dumps(payload)


def test_infrastructure_packs_are_detected_counted_and_never_execute_source(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    marker = tmp_path / "SOURCE_MUST_NOT_EXECUTE"
    sources = {
        "main.tf": 'resource "aws_instance" "private_resource_name" {\n  ami = "PRIVATE_SOURCE_VALUE"\n}\n',
        "k8s/pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: private-pod\nspec:\n  containers:\n    - name: app\n      image: private-image\n      securityContext:\n        privileged: true\n",
        "charts/demo/Chart.yaml": "apiVersion: v2\nname: demo\nversion: 0.1.0\ndependencies:\n  - name: private-chart\n    version: 1.0.0\n    repository: http://PRIVATE_SOURCE_VALUE.invalid\n",
        "charts/demo/templates/pod.yaml": '{{ fail "PRIVATE_SOURCE_VALUE" }}\n',
        "Dockerfile": f"FROM alpine:3.20\nRUN touch '{marker}'\nUSER 1000\nCMD [\"true\"]\n",
        "cfn/bucket.template": "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  PrivateBucket:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: !Sub '${AWS::StackName}-PRIVATE_SOURCE_VALUE'\n",
        "main.bicep": "resource account 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n  name: 'private-resource'\n  location: 'eastus'\n}\n",
        ".github/workflows/build.yml": "name: build\non: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo PRIVATE_SOURCE_VALUE\n",
    }
    for relative, source in sources.items():
        path = project / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    output = tmp_path / "output"
    payload = _scan(project, output, "--include-hidden")
    records = _files(payload)
    expected = {
        "main.tf": "terraform",
        "k8s/pod.yaml": "kubernetes",
        "charts/demo/Chart.yaml": "helm",
        "charts/demo/templates/pod.yaml": "helm",
        "Dockerfile": "dockerfile",
        "cfn/bucket.template": "cloudformation",
        "main.bicep": "bicep",
        ".github/workflows/build.yml": "ci",
    }
    assert {path: record["language"] for path, record in records.items()} == expected
    for path, record in records.items():
        assert record["metric_profile"] == "infrastructure-static-v1"
        assert record["functions"] is None
        values = _metric_values(record)
        assert all(values[key]["status"] == "not_applicable" for key in CALLABLE_METRICS)
        if path == "charts/demo/templates/pod.yaml":
            assert record["status"] == "partial"
            assert values["infrastructure.documents.count"]["value"] is None
        else:
            assert record["status"] == "completed", (path, record["reason"])
            assert values["infrastructure.documents.count"]["value"] == 1
    assert _metric_values(records["main.tf"])["infrastructure.resources.count"]["value"] == 1
    assert _metric_values(records["k8s/pod.yaml"])["infrastructure.resources.count"]["value"] == 1
    assert (
        _metric_values(records["cfn/bucket.template"])["infrastructure.resources.count"]["value"]
        == 1
    )
    assert _metric_values(records["main.bicep"])["infrastructure.resources.count"]["value"] == 1
    assert _metric_values(records["Dockerfile"])["infrastructure.commands.count"]["value"] == 2
    assert (
        _metric_values(records[".github/workflows/build.yml"])["infrastructure.commands.count"][
            "value"
        ]
        == 1
    )
    assert records["k8s/pod.yaml"]["security"]
    assert records["charts/demo/Chart.yaml"]["security"]
    assert records[".github/workflows/build.yml"]["security"]
    assert not marker.exists()
    for artifact in ("results.json", "report.md", "report.html"):
        content = (output / artifact).read_text(encoding="utf-8")
        assert "PRIVATE_SOURCE_VALUE" not in content
        assert "private_resource_name" not in content
        assert str(marker) not in content


def test_infrastructure_yaml_tags_are_never_constructed(tmp_path):
    project = tmp_path / "project"
    (project / "k8s").mkdir(parents=True)
    marker = tmp_path / "YAML_MUST_NOT_EXECUTE"
    (project / "k8s" / "unsafe.yaml").write_text(
        f'apiVersion: v1\nkind: Pod\nunsafe: !!python/object/apply:os.system ["touch {marker}"]\n',
        encoding="utf-8",
    )
    payload = _scan(project, tmp_path / "output")
    record = _files(payload)["k8s/unsafe.yaml"]
    assert record["language"] == "kubernetes"
    assert record["status"] == "partial"
    assert record["security"] is None
    assert not marker.exists()
    assert str(marker) not in json.dumps(payload)
