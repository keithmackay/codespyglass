"""Composed runs obey selections, retain independent evidence and retry publication only."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import uuid
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from codespyglass import assessment_runner as runner
from codespyglass.assessment_inputs import (
    AssessmentInputError,
    AssessmentInputSnapshot,
)
from codespyglass.assessment_inputs import (
    create_input_snapshot as real_create_input_snapshot,
)
from codespyglass.assessment_models import AssessmentPlan, ProjectAssessmentProfile, WebsiteTarget
from codespyglass.assessment_report import publish_assessment_report as real_publish
from codespyglass.assessment_sessions import load_session, record_stage
from codespyglass.run_contact import RunContact, run_contact_to_dict
from codespyglass.web_assessment import write_website_report as real_write_website_report


def _plan(
    tmp_path,
    *,
    sections=("composition", "website"),
    tools=("lighthouse", "axe"),
    selected_tools=("ruff",),
    devices=("mobile",),
    online=False,
    downloads=False,
    saved_site=True,
):
    source = tmp_path / "source project"
    source.mkdir(exist_ok=True)
    (source / "main.py").write_text("print('source content')\n")
    (source / "README.md").write_text("Synthetic source project\n")
    targets = (
        (WebsiteTarget("public-site", "https://example.com/", devices, tools),)
        if saved_site
        else ()
    )
    root = source if any(section != "website" for section in sections) else None
    return AssessmentPlan(
        root,
        tmp_path / "assessment output",
        ProjectAssessmentProfile(
            sections,
            selected_tools=selected_tools,
            websites=targets,
            online_metadata=online,
            report_layout="overall",
            activity_view="aggregate",
        ),
        RunContact("Example Reviewer", "reviewer@example.test", "+1 202 555 0188"),
        allow_downloads=downloads,
        excludes=("generated/**",),
        sql_dialect="postgres",
    )


def _repository_payload(root, kwargs):
    return {
        "schema_version": "1.0",
        "root_label": root.name,
        "started_at": "2025-01-02T03:00:00+00:00",
        "finished_at": "2025-01-02T03:01:00+00:00",
        "files": [{"path": "main.py", "language": "Python", "loc": 1, "is_binary": False}],
        "analyzers": [{"name": "inventory", "status": "completed"}],
        "priority_assessments": [],
        "run_contact": run_contact_to_dict(kwargs.get("run_contact")),
    }


@pytest.fixture
def backend(monkeypatch):
    state = SimpleNamespace(
        calls=[],
        ready=True,
        scan_error=False,
        website_error=False,
        prepare_error=False,
        leak_key=False,
        collection_partial=False,
        on_scan=None,
        publication_failures=0,
    )

    def scan(root, output, **kwargs):
        state.calls.append(("scan", {"root": root, "output": output, **kwargs}))
        if state.scan_error:
            raise RuntimeError("RAW_REPOSITORY_EXCEPTION_SENTINEL")
        if state.on_scan is not None:
            state.on_scan(root)
        output.mkdir(parents=True, exist_ok=True)
        if kwargs.get("report_layout") in {"subprojects", "both"}:
            child = output / "subprojects" / "app"
            child.mkdir(parents=True)
            (child / "results.json").write_text(json.dumps(_repository_payload(root, kwargs)))
            (child / "report.html").write_text("<!doctype html><title>Application</title>")
            collection = {
                "artifact_type": "codespyglass.collection",
                "collection_contract_version": "1.0",
                "root_label": root.name,
                "report_layout": kwargs["report_layout"],
                "activity_view": kwargs["activity_view"],
                "started_at": "2025-01-02T03:00:00+00:00",
                "finished_at": "2025-01-02T03:01:00+00:00",
                "status": "completed",
                "analysis_coverage": "partial" if state.collection_partial else "completed",
                "composition": {"files": 1, "loc": 1},
                "reports": [
                    {
                        "id": "app",
                        "name": "Application",
                        "path": "app",
                        "report_path": "subprojects/app/report.html",
                        "results_path": "subprojects/app/results.json",
                        "status": "completed",
                        "analysis_coverage": "partial" if state.collection_partial else "completed",
                    }
                ],
                "failed_projects": [],
                "limitations": [],
            }
            (output / "collection.json").write_text(json.dumps(collection))
        if kwargs.get("report_layout") != "subprojects":
            (output / "results.json").write_text(json.dumps(_repository_payload(root, kwargs)))
        (output / "report.html").write_text("<!doctype html><title>Repository</title>")

    def status():
        state.calls.append(("status", {}))
        return {"prepared": state.ready}

    def prepare():
        state.calls.append(("prepare", {}))
        if state.prepare_error:
            raise RuntimeError("RAW_PREPARATION_EXCEPTION_SENTINEL")
        state.ready = True
        return {"prepared": True}

    def assess(url, tools, **kwargs):
        state.calls.append(("website", {"url": url, "tools": tools, **kwargs}))
        if state.website_error:
            raise RuntimeError("RAW_WEBSITE_EXCEPTION_SENTINEL")
        runs = []
        for tool in tools:
            complete = state.ready or tool == "pagespeed"
            runs.append(
                {
                    "tool_id": tool,
                    "label": tool,
                    "version": "1.0",
                    "mode": "hosted_lab" if tool == "pagespeed" else "local_lab",
                    "status": "completed" if complete else "unavailable",
                    "scores": {"performance": 84} if complete and tool != "axe" else {},
                    "metrics": {},
                    "findings": [],
                    "manual_checks": [],
                    "coverage": {},
                    "limitations": [],
                }
            )
        usable = any(row["status"] == "completed" for row in runs)
        payload = {
            "schema_version": "1.0",
            "target": {"url": url},
            "device": kwargs["device"],
            "started_at": "2025-02-03T04:00:00+00:00",
            "finished_at": "2025-02-03T04:01:00+00:00",
            "status": "completed"
            if all(row["status"] == "completed" for row in runs)
            else "partial"
            if usable
            else "unavailable",
            "run_contact": run_contact_to_dict(kwargs.get("contact")),
            "runs": runs,
            "limitations": [],
        }
        if state.leak_key:
            payload["unexpected_provider_metadata"] = {"key": kwargs["pagespeed_key"]}
        return payload

    def write_website(payload, output, sibling_links=()):
        state.calls.append(("write_website", {"output": output, "sibling_links": sibling_links}))
        return real_write_website_report(payload, output, sibling_links)

    def publish(*args, **kwargs):
        state.calls.append(("publication", kwargs))
        if state.publication_failures:
            state.publication_failures -= 1
            raise RuntimeError("RAW_PUBLICATION_EXCEPTION_SENTINEL")
        return real_publish(*args, **kwargs)

    def forbidden_native_preparation(*args, **kwargs):
        raise AssertionError("The composed runner must not install native tools")

    monkeypatch.setattr(runner, "write_scan", scan)
    monkeypatch.setattr(runner, "runtime_status", status)
    monkeypatch.setattr(runner, "prepare_runtime", prepare)
    monkeypatch.setattr(runner, "assess_website", assess)
    monkeypatch.setattr(runner, "write_website_report", write_website)
    monkeypatch.setattr(runner, "publish_assessment_report", publish)
    monkeypatch.setattr("codespyglass.optional_tools.prepare_tools", forbidden_native_preparation)
    return state


def _calls(backend, name):
    return [detail for kind, detail in backend.calls if kind == name]


def _latest(plan, stage):
    return next(
        event for event in reversed(load_session(plan.run_id).events) if event.stage_id == stage
    )


def _persisted_bytes(plan):
    roots = (plan.output, Path(os.environ["CODESPYGLASS_CONFIG_DIR"]))
    return b"\n".join(
        path.read_bytes()
        for root in roots
        if root.exists()
        for path in root.rglob("*")
        if path.is_file()
    )


def _repository_receipt(plan):
    event = _latest(plan, "repository")
    return json.loads((plan.output / event.artifact).read_text())


def _assert_input_flag(plan, flag, before_hash):
    events = [event for event in load_session(plan.run_id).events if event.stage_id == "repository"]
    assert events[-1].state == "partial"
    assert all(event.input_sha256 == before_hash for event in events)
    receipt = _repository_receipt(plan)
    assert receipt["reference"]["provenance"] == flag
    if "collection_reference" in receipt:
        assert receipt["collection_reference"]["provenance"] == flag
    data = json.loads((plan.output / "assessment.json").read_text())
    for kind in ("repository", "collection"):
        if data.get(kind) is not None:
            assert data[kind]["status"] == "partial"
            assert data[kind]["artifacts"]["provenance"] == flag
    assert data["coverage"] == {"selected": 1, "completed": 0, "with_gaps": 1}
    assert "input_sha256" not in json.dumps(data)
    report = plan.output / data["publication"]["report_html"]
    text = report.read_text()
    notice = (
        "Repository inputs changed during the scan"
        if flag == "input_changed"
        else "Repository input identity could not be verified"
    )
    for section in ("analysis", "missing"):
        assert notice in text.split(f'id="{section}"', 1)[1].split("</section>", 1)[0]


class _LeakyInputError(AssessmentInputError):
    def __str__(self):
        return "RAW_SNAPSHOT_ERROR_SENTINEL /private/SNAPSHOT_PATH_SENTINEL"


def test_selected_components_run_sequentially_with_contact_and_verified_receipts(tmp_path, backend):
    plan = _plan(
        tmp_path, sections=("composition", "website", "extras"), devices=("mobile", "desktop")
    )
    before = {
        path: (path.read_bytes(), path.stat().st_mode, path.stat().st_mtime_ns)
        for path in plan.root.rglob("*")
        if path.is_file()
    }
    input_before = real_create_input_snapshot(
        plan.root, excludes=plan.excludes, include_hidden=plan.include_hidden
    )
    report = runner.run_composed_assessment(plan)
    assert report.is_file()
    scan = _calls(backend, "scan")[0]
    assert scan["root"] == plan.root and scan["output"] == plan.output / "code"
    assert scan["report_sections"] == ("composition", "extras")
    assert scan["external_tools"] == ("ruff",)
    assert scan["run_contact"] == plan.contact
    assert scan["excludes"] == plan.excludes and scan["sql_dialect"] == plan.sql_dialect
    assert scan["report_layout"] == "overall" and scan["activity_view"] == "aggregate"
    assert scan["force"] is False and scan["developer_pseudonyms"] is True
    websites = _calls(backend, "website")
    assert [row["device"] for row in websites] == ["mobile", "desktop"]
    assert all(
        row["tools"] == ["lighthouse", "axe"] and row["contact"] == plan.contact for row in websites
    )
    assert [row["output"] for row in _calls(backend, "write_website")] == [
        plan.output / "websites/public-site/mobile",
        plan.output / "websites/public-site/desktop",
    ]
    names = [name for name, _ in backend.calls]
    assert names.index("scan") < names.index("website") < names.index("publication")
    assert _calls(backend, "publication")[0]["contact"] == plan.contact
    session = load_session(plan.run_id)
    assert all(
        event.input_sha256 == input_before.sha256
        for event in session.events
        if event.stage_id == "repository"
    )
    for stage in ("repository", "website-001-mobile", "website-001-desktop", "publication"):
        assert session.latest_states[stage] == "succeeded"
        assert [event.state for event in session.events if event.stage_id == stage] == [
            "pending",
            "running",
            "succeeded",
        ]
    for stage in ("repository", "website-001-mobile", "website-001-desktop"):
        event = _latest(plan, stage)
        receipt_path = plan.output / event.artifact
        content = receipt_path.read_bytes()
        assert hashlib.sha256(content).hexdigest() == event.artifact_sha256
        receipt = json.loads(content)
        assert set(receipt) == {"schema_version", "reference", "child_status"}
        assert receipt["child_status"] == "completed"
        for path, digest in (("results_json", "results_sha256"), ("report_html", "report_sha256")):
            child = plan.output / receipt["reference"][path]
            assert hashlib.sha256(child.read_bytes()).hexdigest() == receipt["reference"][digest]
        assert b"run_contact" not in content and str(plan.root).encode() not in content
        if os.name != "nt":
            assert stat.S_IMODE(receipt_path.stat().st_mode) == 0o600
    for path, signature in before.items():
        assert (path.read_bytes(), path.stat().st_mode, path.stat().st_mtime_ns) == signature


@pytest.mark.parametrize("layout", ["overall", "subprojects", "both"])
@pytest.mark.parametrize("change", ["edit", "add", "delete"])
def test_real_source_changes_during_scan_flag_every_layout_without_rewriting_children(
    tmp_path, backend, layout, change
):
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    plan = replace(plan, profile=replace(plan.profile, report_layout=layout))
    before = real_create_input_snapshot(plan.root, excludes=plan.excludes)

    def mutate(root):
        if change == "edit":
            (root / "main.py").write_text("print('changed during analysis')\n")
        elif change == "add":
            (root / "added.py").write_text("added = True\n")
        else:
            (root / "README.md").unlink()

    backend.on_scan = mutate
    runner.run_composed_assessment(plan)
    _assert_input_flag(plan, "input_changed", before.sha256)
    assert len(_calls(backend, "scan")) == 1
    if layout != "subprojects":
        child = json.loads((plan.output / "code/results.json").read_text())
        assert child["analyzers"][0]["status"] == "completed"
    if layout != "overall":
        child = json.loads((plan.output / "code/collection.json").read_text())
        assert child["status"] == child["analysis_coverage"] == "completed"


@pytest.mark.parametrize("include_hidden", [False, True])
def test_snapshot_calls_share_excludes_and_hidden_scope_with_scan(
    tmp_path, backend, monkeypatch, include_hidden
):
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    plan = replace(plan, include_hidden=include_hidden)
    (plan.root / "generated").mkdir()
    (plan.root / "generated/excluded.py").write_text("before\n")
    (plan.root / ".hidden.py").write_text("before\n")
    before = real_create_input_snapshot(
        plan.root, excludes=plan.excludes, include_hidden=include_hidden
    )
    captures = []

    def capture(root, **kwargs):
        captures.append((root, kwargs))
        return real_create_input_snapshot(root, **kwargs)

    def mutate(root):
        (root / "generated/excluded.py").write_text("excluded update\n")
        (root / ".hidden.py").write_text("hidden update\n")

    backend.on_scan = mutate
    monkeypatch.setattr(runner, "create_input_snapshot", capture)
    runner.run_composed_assessment(plan)
    assert (
        captures == [(plan.root, {"excludes": plan.excludes, "include_hidden": include_hidden})] * 2
    )
    assert _calls(backend, "scan")[0]["include_hidden"] is include_hidden
    if include_hidden:
        _assert_input_flag(plan, "input_changed", before.sha256)
    else:
        assert _latest(plan, "repository").state == "succeeded"
        assert _repository_receipt(plan)["reference"]["provenance"] == "recorded_child"


@pytest.mark.parametrize("code", ["file_limit", "byte_limit", "read_failed", "unsafe_file"])
@pytest.mark.parametrize("failure_at", [1, 2])
def test_typed_snapshot_failures_retain_partial_evidence_without_raw_error_or_path(
    tmp_path, backend, monkeypatch, code, failure_at
):
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    before = real_create_input_snapshot(plan.root, excludes=plan.excludes)
    count = 0

    def capture(root, **kwargs):
        nonlocal count
        count += 1
        if count == failure_at:
            raise _LeakyInputError(code)
        return real_create_input_snapshot(root, **kwargs)

    monkeypatch.setattr(runner, "create_input_snapshot", capture)
    runner.run_composed_assessment(plan)
    assert count == 2 and len(_calls(backend, "scan")) == 1
    _assert_input_flag(plan, "input_unverified", before.sha256 if failure_at == 2 else None)
    assert b"RAW_SNAPSHOT_ERROR_SENTINEL" not in _persisted_bytes(plan)
    assert b"SNAPSHOT_PATH_SENTINEL" not in _persisted_bytes(plan)


@pytest.mark.parametrize("kind", ["mapping", "duck_type", "mutated_typed"])
def test_fake_or_malformed_snapshot_objects_are_never_trusted(tmp_path, backend, monkeypatch, kind):
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    values = {"file_count": 2, "total_bytes": 20, "sha256": "a" * 64}
    if kind == "mapping":
        fake = values
    elif kind == "duck_type":
        fake = SimpleNamespace(**values)
    else:
        fake = AssessmentInputSnapshot(**values)
        object.__setattr__(fake, "sha256", "UNTRUSTED_SNAPSHOT_PRIVATE_SENTINEL")
    monkeypatch.setattr(runner, "create_input_snapshot", lambda *args, **kwargs: fake)
    runner.run_composed_assessment(plan)
    _assert_input_flag(plan, "input_unverified", None)
    assert b"UNTRUSTED_SNAPSHOT_PRIVATE_SENTINEL" not in _persisted_bytes(plan)


def test_website_only_never_captures_repository_input_snapshot(tmp_path, backend, monkeypatch):
    plan = _plan(tmp_path, sections=("website",), tools=("pagespeed",))

    def forbidden(*args, **kwargs):
        raise AssertionError("A website-only run attempted a repository snapshot")

    monkeypatch.setattr(runner, "create_input_snapshot", forbidden)
    assert runner.run_composed_assessment(plan).is_file()
    assert not _calls(backend, "scan")


def test_omitted_website_and_extras_suppress_saved_preferences_and_preparations(tmp_path, backend):
    plan = _plan(tmp_path, sections=("composition",), downloads=True)
    preparations = ({"tool_id": "ruff", "status": "prepared"},)
    options = {"external_tool_preparations": preparations}
    runner.run_composed_assessment(plan, repository_options=options, prepare_website_tools=True)
    assert plan.profile.websites and plan.profile.selected_tools == ("ruff",)
    scan = _calls(backend, "scan")[0]
    assert scan["report_sections"] == ("composition",)
    assert scan["external_tools"] == ()
    assert scan.get("external_tool_preparations", ()) == ()
    assert not _calls(backend, "status") and not _calls(backend, "prepare")
    assert not _calls(backend, "website") and not _calls(backend, "write_website")
    assert options == {"external_tool_preparations": preparations}
    assert "prepare-website" not in load_session(plan.run_id).latest_states


@pytest.mark.parametrize(
    "name,message,not_applicable",
    [
        ("language.go", "Parsed 0/0 file(s).", True),
        (
            "complexity",
            "No Python source files detected for the legacy Python complexity check; no Python-specific metric was assessed.",
            True,
        ),
        ("vulnerability_lookup", "No credentials were available for this lookup.", False),
        ("external_tools", "No executable was available for this selected analyzer.", False),
        ("language.go", "No output was produced by a requested analyzer.", False),
    ],
)
def test_absent_input_is_distinct_from_missing_credentials_tools_or_output(
    tmp_path, backend, monkeypatch, name, message, not_applicable
):
    plan = _plan(
        tmp_path,
        sections=("composition", "quality", "dependencies", "extras"),
        saved_site=False,
        online=True,
    )
    scan = runner.write_scan

    def add_status(root, output, **kwargs):
        scan(root, output, **kwargs)
        path = output / "results.json"
        value = json.loads(path.read_text())
        value["analyzers"].append({"name": name, "status": "skipped", "message": message})
        path.write_text(json.dumps(value))

    monkeypatch.setattr(runner, "write_scan", add_status)
    runner.run_composed_assessment(plan)
    assert _latest(plan, "repository").state == ("succeeded" if not_applicable else "partial")
    data = json.loads((plan.output / "assessment.json").read_text())
    assert data["repository"]["status"] == ("completed" if not_applicable else "partial")
    assert data["repository"]["analyzer_counts"]["not_applicable"] == int(not_applicable)
    assert data["coverage"]["with_gaps"] == (0 if not_applicable else 1)


def test_active_extras_forward_prepared_records_without_installing_native_tools(tmp_path, backend):
    plan = _plan(tmp_path, sections=("extras",), saved_site=False)
    preparations = ({"tool_id": "ruff", "status": "prepared"},)
    runner.run_composed_assessment(
        plan, repository_options={"external_tool_preparations": preparations}
    )
    scan = _calls(backend, "scan")[0]
    assert scan["external_tools"] == ("ruff",)
    assert scan["external_tool_preparations"] == preparations
    assert not _calls(backend, "prepare")


def test_subprojects_only_output_retains_collection_without_inventing_whole_repository_data(
    tmp_path, backend
):
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    plan = replace(plan, profile=replace(plan.profile, report_layout="subprojects"))
    report = runner.run_composed_assessment(plan)
    assert report.is_file() and not (plan.output / "code/results.json").exists()
    assert (plan.output / "code/collection.json").is_file()
    event = _latest(plan, "repository")
    assert event.state == "succeeded"
    receipt = json.loads((plan.output / event.artifact).read_text())
    reference = receipt["reference"]
    assert set(reference) == {
        "collection_json",
        "report_html",
        "collection_sha256",
        "report_sha256",
        "provenance",
    }
    assert reference["collection_json"] == "code/collection.json"
    data = json.loads((plan.output / "assessment.json").read_text())
    assert data["repository"] is None
    assert data["collection"]["composition"] == {"files": 1, "loc": 1}
    assert data["coverage"] == {"selected": 1, "completed": 1, "with_gaps": 0}


def test_subproject_analysis_gaps_remain_partial_in_session_and_public_index(tmp_path, backend):
    backend.collection_partial = True
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    plan = replace(plan, profile=replace(plan.profile, report_layout="subprojects"))
    runner.run_composed_assessment(plan)
    assert _latest(plan, "repository").state == "partial"
    data = json.loads((plan.output / "assessment.json").read_text())
    assert data["collection"]["status"] == "partial"
    assert data["coverage"] == {"selected": 1, "completed": 0, "with_gaps": 1}


@pytest.mark.parametrize("tamper", [None, "collection.json", "report.html"])
def test_collection_publication_retry_verifies_both_artifacts_without_rescanning(
    tmp_path, backend, tamper
):
    backend.publication_failures = 1
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    plan = replace(plan, profile=replace(plan.profile, report_layout="subprojects"))
    with pytest.raises(runner.AssessmentRunnerError) as caught:
        runner.run_composed_assessment(plan)
    assert caught.value.code == "publication_failed"
    if tamper is not None:
        path = plan.output / "code" / tamper
        path.write_bytes(path.read_bytes() + b" ")
        before = len(backend.calls)
        with pytest.raises(runner.AssessmentRunnerError):
            runner.run_composed_assessment(plan)
        assert len(backend.calls) == before
    else:
        assert runner.run_composed_assessment(plan).is_file()
        assert _latest(plan, "publication").attempt == 2
        assert len(_calls(backend, "publication")) == 2
    assert len(_calls(backend, "scan")) == 1


@pytest.mark.parametrize("partial", [False, True])
def test_both_layouts_preserve_both_references_and_count_one_repository_scope(
    tmp_path, backend, partial
):
    backend.collection_partial = partial
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    plan = replace(plan, profile=replace(plan.profile, report_layout="both"))
    report = runner.run_composed_assessment(plan)
    assert report.is_file()
    event = _latest(plan, "repository")
    assert event.state == ("partial" if partial else "succeeded")
    content = (plan.output / event.artifact).read_bytes()
    assert hashlib.sha256(content).hexdigest() == event.artifact_sha256
    receipt = json.loads(content)
    assert set(receipt) == {"schema_version", "reference", "collection_reference", "child_status"}
    reference = receipt["reference"]
    collection = receipt["collection_reference"]
    assert reference["results_json"] == "code/results.json"
    assert collection["collection_json"] == "code/collection.json"
    assert reference["report_html"] == collection["report_html"] == "code/report.html"
    assert reference["report_sha256"] == collection["report_sha256"]
    for path, digest in (
        (reference["results_json"], reference["results_sha256"]),
        (collection["collection_json"], collection["collection_sha256"]),
        (reference["report_html"], reference["report_sha256"]),
    ):
        assert hashlib.sha256((plan.output / path).read_bytes()).hexdigest() == digest
    data = json.loads((plan.output / "assessment.json").read_text())
    assert data["repository"] is not None and data["collection"] is not None
    assert data["coverage"] == {
        "selected": 1,
        "completed": int(not partial),
        "with_gaps": int(partial),
    }


@pytest.mark.parametrize("tamper", [None, "results.json", "collection.json", "report.html"])
def test_both_layouts_publication_retry_preserves_and_verifies_all_child_artifacts(
    tmp_path, backend, tamper
):
    backend.publication_failures = 1
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    plan = replace(plan, profile=replace(plan.profile, report_layout="both"))
    with pytest.raises(runner.AssessmentRunnerError) as caught:
        runner.run_composed_assessment(plan)
    assert caught.value.code == "publication_failed"
    if tamper is not None:
        child = plan.output / "code" / tamper
        child.write_bytes(child.read_bytes() + b" ")
        before = len(backend.calls)
        with pytest.raises(runner.AssessmentRunnerError) as caught:
            runner.run_composed_assessment(plan)
        assert caught.value.code == "recovery_unavailable"
        assert len(backend.calls) == before
    else:
        assert runner.run_composed_assessment(plan).is_file()
        publication = _calls(backend, "publication")[-1]
        assert publication["repository"] is not None
        assert publication["collection"] is not None
        data = json.loads((plan.output / "assessment.json").read_text())
        assert data["repository"] is not None and data["collection"] is not None
        assert _latest(plan, "publication").attempt == 2
        assert len(_calls(backend, "publication")) == 2
    assert len(_calls(backend, "scan")) == 1


def test_skipped_terminal_analysis_stage_refuses_automatic_publication_recovery(tmp_path, backend):
    backend.publication_failures = 1
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    with pytest.raises(runner.AssessmentRunnerError) as caught:
        runner.run_composed_assessment(plan)
    assert caught.value.code == "publication_failed"
    record_stage(plan.run_id, "repository", "pending")
    record_stage(plan.run_id, "repository", "skipped", error_code="component_unavailable")
    assert _latest(plan, "repository").state == "skipped"
    before = len(backend.calls)
    with pytest.raises(runner.AssessmentRunnerError) as caught:
        runner.run_composed_assessment(plan)
    assert caught.value.code == "recovery_unavailable"
    assert len(backend.calls) == before
    assert not (plan.output / "assessment.json").exists()


@pytest.mark.parametrize(
    "sections,online,vulnerability,licenses",
    [
        (("composition",), False, None, False),
        (("composition",), True, None, False),
        (("dependencies",), False, None, False),
        (("dependencies",), True, "online", False),
        # The shared metadata route needs an online transport for licenses;
        # write_scan independently suppresses advisory collection in this mode.
        (("licenses",), True, "online", True),
        (("dependencies", "licenses"), True, "online", True),
    ],
)
def test_online_options_require_both_permission_and_applicable_sections(
    tmp_path, backend, sections, online, vulnerability, licenses
):
    plan = _plan(tmp_path, sections=sections, online=online, saved_site=False)
    runner.run_composed_assessment(plan)
    scan = _calls(backend, "scan")[0]
    assert scan["vulnerability_mode"] == vulnerability
    assert scan["include_package_licenses"] is licenses


def test_website_only_has_no_repository_root_or_scan(tmp_path, backend):
    plan = _plan(tmp_path, sections=("website",), tools=("pagespeed",))
    assert plan.root is None
    report = runner.run_composed_assessment(plan, pagespeed_key="PAGESPEED_MEMORY_ONLY_SENTINEL")
    assert report.is_file()
    assert (
        not _calls(backend, "scan")
        and not _calls(backend, "status")
        and not _calls(backend, "prepare")
    )
    assert _calls(backend, "website")[0]["pagespeed_key"] == "PAGESPEED_MEMORY_ONLY_SENTINEL"
    assert b"PAGESPEED_MEMORY_ONLY_SENTINEL" not in _persisted_bytes(plan)
    assert "repository" not in load_session(plan.run_id).latest_states


@pytest.mark.parametrize(
    "ready,downloads,requested,tools,prepared",
    [
        (True, True, True, ("lighthouse",), False),
        (False, False, True, ("lighthouse",), False),
        (False, True, False, ("lighthouse",), False),
        (False, True, True, ("lighthouse",), True),
        (False, True, True, ("pagespeed",), False),
    ],
)
def test_website_preparation_requires_local_need_and_both_consent_flags(
    tmp_path, backend, ready, downloads, requested, tools, prepared
):
    backend.ready = ready
    plan = _plan(tmp_path, sections=("website",), tools=tools, downloads=downloads)
    runner.run_composed_assessment(plan, prepare_website_tools=requested)
    assert bool(_calls(backend, "prepare")) is prepared
    assert len(_calls(backend, "website")) == 1
    if tools == ("pagespeed",):
        assert not _calls(backend, "status")
    if prepared:
        names = [name for name, _ in backend.calls]
        assert names.index("prepare") < names.index("website")


def test_unavailable_local_runtime_preserves_hosted_and_repository_results(tmp_path, backend):
    backend.ready = False
    plan = _plan(tmp_path, tools=("lighthouse", "pagespeed"))
    report = runner.run_composed_assessment(plan)
    assert report.is_file()
    session = load_session(plan.run_id)
    assert session.latest_states["prepare-website"] == "blocked"
    assert session.latest_states["repository"] == "succeeded"
    assert session.latest_states["website-001-mobile"] == "partial"
    assert session.latest_states["publication"] == "succeeded"
    data = json.loads((plan.output / "assessment.json").read_text())
    assert data["websites"][0]["status"] == "partial"
    assert data["websites"][0]["runs"][0]["status"] == "unavailable"
    assert data["websites"][0]["runs"][1]["status"] == "completed"


def test_unavailable_website_retains_child_receipt_without_success(tmp_path, backend):
    backend.ready = False
    plan = _plan(tmp_path, sections=("website",), tools=("lighthouse",))
    runner.run_composed_assessment(plan)
    event = _latest(plan, "website-001-mobile")
    assert event.state == "failed" and event.error_code == "component_unavailable"
    assert event.artifact is not None
    receipt = json.loads((plan.output / event.artifact).read_text())
    assert receipt["child_status"] == "unavailable"
    assert (plan.output / receipt["reference"]["results_json"]).is_file()
    data = json.loads((plan.output / "assessment.json").read_text())
    assert data["coverage"] == {"selected": 1, "completed": 0, "with_gaps": 1}


@pytest.mark.parametrize("failing", ["scan", "website", "prepare"])
def test_independent_stages_continue_without_persisting_exception_text(tmp_path, backend, failing):
    setattr(backend, failing + "_error", True)
    if failing == "prepare":
        backend.ready = False
    plan = _plan(tmp_path, tools=("lighthouse", "pagespeed"), downloads=True)
    report = runner.run_composed_assessment(plan, prepare_website_tools=True)
    assert report.is_file()
    session = load_session(plan.run_id)
    assert session.latest_states["publication"] == "succeeded"
    if failing == "scan":
        assert session.latest_states["repository"] == "failed"
        assert session.latest_states["website-001-mobile"] == "succeeded"
    elif failing == "website":
        assert session.latest_states["repository"] == "succeeded"
        assert session.latest_states["website-001-mobile"] == "failed"
    else:
        assert session.latest_states["prepare-website"] == "failed"
        assert session.latest_states["repository"] == "succeeded"
        assert session.latest_states["website-001-mobile"] == "partial"
    assert b"RAW_" not in _persisted_bytes(plan)


@pytest.mark.parametrize(
    "key", ["PAGESPEED_EXACT_SECRET_SENTINEL", 'PAGESPEED_"QUOTED"\\SECRET_SENTINEL']
)
def test_provider_key_literal_is_rejected_before_child_writer(tmp_path, backend, key):
    backend.leak_key = True
    plan = _plan(tmp_path, tools=("pagespeed",))
    report = runner.run_composed_assessment(plan, pagespeed_key=key)
    assert report.is_file() and _latest(plan, "repository").state == "succeeded"
    assert _latest(plan, "website-001-mobile").state == "failed"
    # The leaking payload is never written; only the key-free unavailable stub that keeps the
    # repository report's website link valid may be.
    stored = (plan.output / "websites/public-site/mobile/results.json").read_text()
    assert json.loads(stored)["runs"] == [] and "unexpected_provider_metadata" not in stored
    assert key.encode() not in _persisted_bytes(plan)
    assert json.dumps(key)[1:-1].encode() not in _persisted_bytes(plan)


@pytest.mark.parametrize("field", ["url", "contact", "target_id"])
def test_given_hosted_key_cannot_be_persisted_in_a_frozen_plan(tmp_path, backend, field):
    key = "saved-credential-sentinel"
    plan = _plan(tmp_path, sections=("website",), tools=("pagespeed",))
    if field == "contact":
        plan = replace(plan, contact=RunContact("Example " + key, "reviewer@example.test"))
    else:
        site = plan.profile.websites[0]
        site = (
            replace(site, url="https://example.com/" + key)
            if field == "url"
            else replace(site, id=key)
        )
        plan = replace(plan, profile=replace(plan.profile, websites=(site,)))
    with pytest.raises(runner.AssessmentRunnerError) as caught:
        runner.run_composed_assessment(plan, pagespeed_key=key)
    assert caught.value.code == "invalid_input"
    assert key not in str(caught.value)
    assert not plan.output.exists() and not backend.calls
    assert not Path(os.environ["CODESPYGLASS_CONFIG_DIR"]).exists()


@pytest.mark.parametrize("source_changed", [False, True])
def test_failed_publication_retries_only_publication_from_verified_children(
    tmp_path, backend, source_changed
):
    backend.publication_failures = 1
    backend.ready = False
    plan = _plan(tmp_path, downloads=True)
    with pytest.raises(runner.AssessmentRunnerError) as caught:
        runner.run_composed_assessment(plan, prepare_website_tools=True)
    assert caught.value.code == "publication_failed"
    failed = _latest(plan, "publication")
    assert failed.state == "failed" and failed.error_code == "report_failed"
    assert b"RAW_PUBLICATION_EXCEPTION_SENTINEL" not in _persisted_bytes(plan)
    if source_changed:
        (plan.root / "main.py").write_text("print('edited after completed analysis')\n")
        calls = len(backend.calls)
        with pytest.raises(runner.AssessmentRunnerError) as caught:
            runner.run_composed_assessment(plan)
        assert caught.value.code == "recovery_unavailable"
        assert len(backend.calls) == calls
        assert _latest(plan, "publication").attempt == 1
        assert _latest(plan, "publication").state == "failed"
        return
    report = runner.run_composed_assessment(plan)
    assert report.is_file()
    assert len(_calls(backend, "scan")) == len(_calls(backend, "website")) == 1
    assert len(_calls(backend, "prepare")) == 1 and len(_calls(backend, "publication")) == 2
    assert _latest(plan, "publication").state == "succeeded"
    assert _latest(plan, "publication").attempt == 2
    assert _latest(plan, "repository").attempt == 1
    data = json.loads((plan.output / "assessment.json").read_text())
    assert data["repository"]["finished_at"].startswith("2025-01-02")


@pytest.mark.parametrize("flag", ["input_changed", "input_unverified"])
def test_flagged_historical_observation_may_republish_without_becoming_stable(
    tmp_path, backend, monkeypatch, flag
):
    backend.publication_failures = 1
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    captures = []
    unavailable = flag == "input_unverified"

    def capture(root, **kwargs):
        captures.append((root, kwargs))
        if unavailable:
            raise _LeakyInputError("read_failed")
        return real_create_input_snapshot(root, **kwargs)

    if flag == "input_changed":
        backend.on_scan = lambda root: (root / "main.py").write_text("first change\n")
    monkeypatch.setattr(runner, "create_input_snapshot", capture)
    with pytest.raises(runner.AssessmentRunnerError) as caught:
        runner.run_composed_assessment(plan)
    assert caught.value.code == "publication_failed"
    original_input = _latest(plan, "repository").input_sha256
    assert _latest(plan, "repository").state == "partial"
    assert _repository_receipt(plan)["reference"]["provenance"] == flag
    (plan.root / "main.py").write_text("a later independent change\n")
    unavailable = False
    assert runner.run_composed_assessment(plan).is_file()
    assert len(captures) == 3
    assert len(_calls(backend, "scan")) == 1
    assert len(_calls(backend, "publication")) == 2
    assert _latest(plan, "publication").attempt == 2
    _assert_input_flag(plan, flag, original_input)
    assert b"RAW_SNAPSHOT_ERROR_SENTINEL" not in _persisted_bytes(plan)


def test_publication_retry_refuses_unverified_current_input_for_stable_child(
    tmp_path, backend, monkeypatch
):
    backend.publication_failures = 1
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    with pytest.raises(runner.AssessmentRunnerError):
        runner.run_composed_assessment(plan)
    assert _repository_receipt(plan)["reference"]["provenance"] == "recorded_child"
    assert _latest(plan, "repository").input_sha256 is not None

    def unavailable(*args, **kwargs):
        raise _LeakyInputError("read_failed")

    monkeypatch.setattr(runner, "create_input_snapshot", unavailable)
    calls = len(backend.calls)
    with pytest.raises(runner.AssessmentRunnerError) as caught:
        runner.run_composed_assessment(plan)
    assert caught.value.code == "recovery_unavailable"
    assert len(backend.calls) == calls
    assert not (plan.output / "assessment.json").exists()
    assert b"RAW_SNAPSHOT_ERROR_SENTINEL" not in _persisted_bytes(plan)


class _SimulatedProcessDeath(BaseException):
    """Fault injection bypasses exception isolation like an actual process exit."""


def _crash_after_pointer_before_journal_finish(plan, monkeypatch):
    actual_finish = runner._finish

    def stop_before_success(current, stage, state, **kwargs):
        if stage == "publication" and state == "succeeded":
            raise _SimulatedProcessDeath
        return actual_finish(current, stage, state, **kwargs)

    with monkeypatch.context() as scoped:
        scoped.setattr(runner, "_finish", stop_before_success)
        with pytest.raises(_SimulatedProcessDeath):
            runner.run_composed_assessment(plan, prepare_website_tools=True)
    pointer = plan.output / "assessment.json"
    assert pointer.is_file()
    assert _latest(plan, "publication").state == "running"
    return pointer.read_bytes()


@pytest.mark.parametrize("close_before_retry", [False, True])
def test_crash_after_pointer_commit_recovers_publication_only_as_new_generation(
    tmp_path, backend, monkeypatch, close_before_retry
):
    backend.ready = False
    plan = _plan(tmp_path, downloads=True)
    prior_pointer = _crash_after_pointer_before_journal_finish(plan, monkeypatch)
    if close_before_retry:
        # A second process exit can occur after closing the abandoned attempt
        # but before recording the next pending publication attempt.
        record_stage(plan.run_id, "publication", "failed", error_code="interrupted")
    prior = json.loads(prior_pointer)
    first_report = plan.output / prior["publication"]["report_html"]
    first_evidence = plan.output / prior["publication"]["evidence_html"]
    retained = {
        path: path.read_bytes()
        for path in (first_report, first_evidence, first_report.with_name("assessment.json"))
    }
    before = {name: len(_calls(backend, name)) for name in ("scan", "website", "prepare", "status")}
    second_report = runner.run_composed_assessment(plan)
    assert second_report.is_file() and second_report != first_report
    current = json.loads((plan.output / "assessment.json").read_text())
    assert current["generation_id"] != prior["generation_id"]
    assert _calls(backend, "publication")[-1]["overwrite"] is True
    assert len(_calls(backend, "publication")) == 2
    assert all(len(_calls(backend, name)) == count for name, count in before.items())
    assert all(path.read_bytes() == content for path, content in retained.items())
    events = [
        event for event in load_session(plan.run_id).events if event.stage_id == "publication"
    ]
    assert [(event.attempt, event.state) for event in events] == [
        (1, "pending"),
        (1, "running"),
        (1, "failed"),
        (2, "pending"),
        (2, "running"),
        (2, "succeeded"),
    ]
    assert events[2].error_code == "interrupted"


def test_crash_after_pointer_commit_does_not_trust_pointer_when_child_was_tampered(
    tmp_path, backend, monkeypatch
):
    plan = _plan(tmp_path)
    prior_pointer = _crash_after_pointer_before_journal_finish(plan, monkeypatch)
    child = plan.output / "code/results.json"
    child.write_bytes(child.read_bytes() + b" ")
    calls = len(backend.calls)
    events = load_session(plan.run_id).events
    with pytest.raises(runner.AssessmentRunnerError) as caught:
        runner.run_composed_assessment(plan)
    assert caught.value.code == "recovery_unavailable"
    assert len(backend.calls) == calls
    assert (plan.output / "assessment.json").read_bytes() == prior_pointer
    assert load_session(plan.run_id).events == events
    assert _latest(plan, "publication").state == "running"


@pytest.mark.parametrize(
    "tamper",
    ["repository-json", "repository-html", "website-json", "website-html", "receipt", "owner"],
)
def test_publication_retry_rejects_tampered_ownership_receipts_or_children(
    tmp_path, backend, tamper
):
    backend.publication_failures = 1
    plan = _plan(tmp_path)
    with pytest.raises(runner.AssessmentRunnerError):
        runner.run_composed_assessment(plan)
    if tamper == "receipt":
        path = plan.output / _latest(plan, "repository").artifact
        path.write_bytes(path.read_bytes() + b" ")
    elif tamper == "owner":
        path = plan.output / "assessment-owner.json"
        value = json.loads(path.read_text())
        value["run_id"] = str(uuid.uuid4())
        path.write_text(json.dumps(value))
    else:
        component, suffix = tamper.split("-")
        directory = "code" if component == "repository" else "websites/public-site/mobile"
        path = plan.output / directory / ("results.json" if suffix == "json" else "report.html")
        path.write_bytes(path.read_bytes() + b" ")
    before = len(backend.calls)
    with pytest.raises(runner.AssessmentRunnerError):
        runner.run_composed_assessment(plan)
    assert len(backend.calls) == before
    assert not (plan.output / "assessment.json").exists()


@pytest.mark.parametrize("change", ["plan", "options"])
def test_failed_publication_reentry_rejects_changed_plan_or_analysis_options(
    tmp_path, backend, change
):
    backend.publication_failures = 1
    plan = _plan(tmp_path)
    with pytest.raises(runner.AssessmentRunnerError):
        runner.run_composed_assessment(plan)
    current = replace(plan, include_hidden=True) if change == "plan" else plan
    options = {"git_since": "2020-01-01"} if change == "options" else None
    before = len(backend.calls)
    with pytest.raises(runner.AssessmentRunnerError):
        runner.run_composed_assessment(current, repository_options=options)
    assert len(backend.calls) == before


def test_completed_or_other_run_reentry_never_restarts_analyzers(tmp_path, backend):
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    runner.run_composed_assessment(plan)
    before = len(backend.calls)
    for current in (plan, replace(plan, run_id=str(uuid.uuid4()))):
        with pytest.raises(runner.AssessmentRunnerError):
            runner.run_composed_assessment(current)
    assert len(backend.calls) == before


def test_existing_empty_private_output_is_accepted(tmp_path, backend):
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    plan.output.mkdir(mode=0o700)
    assert runner.run_composed_assessment(plan).is_file()


@pytest.mark.skipif(os.name == "nt", reason="POSIX privacy permissions")
def test_existing_nonprivate_output_is_rejected_without_chmod(tmp_path, backend):
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    plan.output.mkdir(mode=0o755)
    plan.output.chmod(0o755)
    with pytest.raises(runner.AssessmentRunnerError):
        runner.run_composed_assessment(plan)
    assert stat.S_IMODE(plan.output.stat().st_mode) == 0o755
    assert not backend.calls


@pytest.mark.parametrize(
    "option",
    [
        "root",
        "output",
        "report_sections",
        "external_tools",
        "run_contact",
        "force",
        "vulnerability_mode",
        "include_package_licenses",
        "excludes",
        "include_hidden",
    ],
)
def test_reserved_repository_options_cannot_override_frozen_permissions(tmp_path, backend, option):
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    with pytest.raises(runner.AssessmentRunnerError) as caught:
        runner.run_composed_assessment(plan, repository_options={option: "RESERVED_VALUE_SENTINEL"})
    assert caught.value.code == "invalid_input"
    assert "RESERVED_VALUE_SENTINEL" not in str(caught.value)
    assert not backend.calls and not plan.output.exists()


def _every_option(tmp_path):
    from codespyglass.folder_selection import FolderChoices
    from codespyglass.insights.enrich import InsightOptions
    from codespyglass.subprojects import SubprojectDiscovery

    return {
        "identity_seed": "SEED_SENTINEL",
        "osv_scanner": "OSV_PATH_SENTINEL",
        "git_since": "GIT_SINCE_SENTINEL",
        "git_until": "GIT_UNTIL_SENTINEL",
        "identity_mapping": {},
        "identity_mapping_path": tmp_path / "IDENTITY_PATH_SENTINEL",
        "analysis_profile": "custom",
        "vendored": ("VENDORED_PATH_SENTINEL",),
        "folder_notes": {"VENDORED_PATH_SENTINEL": "Chosen in guided setup."},
        "sql_dialect_overrides": (("SQL_PATH_SENTINEL", "postgres"),),
        "c_header_language": "c",
        "subproject_discovery": SubprojectDiscovery(
            projects=[],
            status="completed",
            limitations=[],
            root_is_git=False,
            visited_directories=1,
        ),
        "developer_pseudonyms": False,
        "developer_decoder_path": tmp_path / "DECODER_PATH_SENTINEL",
        "developer_handle_mapping_path": tmp_path / "HANDLE_PATH_SENTINEL",
        "resolve_github_handles": True,
        "external_tool_preparations": ({"tool_id": "ruff", "status": "prepared"},),
        "insight_options": InsightOptions(hosted=("github",), llm_provider="anthropic"),
        "folder_choices": FolderChoices(include_folders=("FOLDER_SENTINEL",)),
    }


def test_every_accepted_option_reaches_the_scan_and_none_is_journaled(tmp_path, backend):
    plan = _plan(tmp_path, sections=("composition", "extras", "website"))
    options = _every_option(tmp_path)
    assert set(options) == runner._OPTIONS
    runner.run_composed_assessment(plan, repository_options=options)
    scan = _calls(backend, "scan")[0]
    for key, value in options.items():
        assert scan[key] == value, key
    persisted = _persisted_bytes(plan)
    for sentinel in (
        b"SEED_SENTINEL",
        b"OSV_PATH_SENTINEL",
        b"GIT_SINCE_SENTINEL",
        b"PATH_SENTINEL",
        b"FOLDER_SENTINEL",
    ):
        assert sentinel not in persisted
    assert b"anthropic" not in persisted.replace(b"claude", b"")  # no provider choice journaled


@pytest.mark.parametrize(
    "key,value",
    [
        ("UNKNOWN_OPTION_SENTINEL", True),
        ("developer_pseudonyms", "yes"),
        ("git_since", 20200101),
        ("osv_scanner", ["osv-scanner"]),
        ("analysis_profile", None),
        ("identity_mapping_path", "relative/path"),
        ("sql_dialect_overrides", ("not-a-pair",)),
        ("external_tool_preparations", ({"id": "x"}, "y")),
        ("insight_options", {"hosted": ("github",)}),
        ("subproject_discovery", "x"),
        ("folder_choices", {"include_folders": ("tests",)}),
    ],
)
def test_unknown_keys_and_wrongly_typed_values_are_rejected_before_any_work(
    tmp_path, backend, key, value
):
    plan = _plan(tmp_path, sections=("composition",), saved_site=False)
    with pytest.raises(runner.AssessmentRunnerError) as caught:
        runner.run_composed_assessment(plan, repository_options={key: value})
    assert caught.value.code == "invalid_input"
    assert "SENTINEL" not in str(caught.value)
    assert not backend.calls and not plan.output.exists()
