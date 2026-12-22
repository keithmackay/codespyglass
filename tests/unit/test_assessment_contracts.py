"""Golden workflow contracts and parity with the packaged contributor schema."""

from __future__ import annotations

import copy
import json
from dataclasses import fields
from importlib.resources import files
from pathlib import Path

import pytest

from codespyglass.assessment_models import (
    ERROR_CODES,
    NATIVE_TOOL_IDS,
    PROFILE_TOOL_IDS,
    STAGE_STATES,
    WEB_TOOL_IDS,
    AssessmentPlan,
    ProjectAssessmentProfile,
    StageResult,
    WebsiteTarget,
    parse_document,
)
from codespyglass.sections import (
    SECTION_IDS,
    SectionSelectionCancelled,
    choose_sections,
    needs_repository,
    normalize_sections,
)

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "assessments"


def _example(name: str, tmp_path: Path) -> dict:
    value = json.loads((EXAMPLES / f"{name}.json").read_text())
    if value["plan"]["root"] is not None:
        value["plan"]["root"] = str(tmp_path / "project")
    value["plan"]["output"] = str(tmp_path / "reports" / name)
    return value


@pytest.mark.parametrize(
    "name", ["success", "partial", "cancelled", "input-change", "bootstrap-failure"]
)
def test_contract_scenario_roundtrips_and_preserves_outcomes(name, tmp_path):
    example = _example(name, tmp_path)
    document = parse_document(json.dumps(example).encode())
    plan = AssessmentPlan.from_dict(document["plan"])
    assert plan.to_dict() == example["plan"]
    stages = [StageResult.from_dict(row) for row in example["stages"]]
    assert [stage.to_dict() for stage in stages] == example["stages"]
    expected = {
        "success": ("succeeded", None),
        "partial": ("failed", "quota_unavailable"),
        "cancelled": ("cancelled", "cancelled"),
        "input-change": ("failed", "input_changed"),
        "bootstrap-failure": ("failed", "preparation_failed"),
    }
    assert (stages[-1].state, stages[-1].error_code) == expected[name]
    if name == "bootstrap-failure":
        assert plan.root is None and not needs_repository(plan.profile.sections)


@pytest.mark.parametrize("location", ["plan", "profile", "website", "contact", "stage"])
def test_contract_rejects_unknown_or_secret_fields_without_echo(location, tmp_path):
    example = _example("success", tmp_path)
    plan = example["plan"]
    target, parser = {
        "plan": (plan, AssessmentPlan.from_dict),
        "profile": (plan["profile"], ProjectAssessmentProfile.from_dict),
        "website": (plan["profile"]["websites"][0], WebsiteTarget.from_dict),
        "contact": (plan["run_contact"], lambda _: AssessmentPlan.from_dict(plan)),
        "stage": (example["stages"][0], StageResult.from_dict),
    }[location]
    target["api_token"] = "PRIVATE_SENTINEL_DO_NOT_EXPORT"
    with pytest.raises((ValueError, TypeError)) as caught:
        parser(target)
    assert "PRIVATE_SENTINEL" not in str(caught.value)


@pytest.mark.parametrize("field", ["allow_downloads", "include_hidden", "online_metadata"])
@pytest.mark.parametrize("value", ["true", "false", 1, 0, None, [], {}])
def test_permissions_require_actual_booleans(field, value, tmp_path):
    plan = _example("success", tmp_path)["plan"]
    if field == "online_metadata":
        plan["profile"][field] = value
    else:
        plan[field] = value
    with pytest.raises((ValueError, TypeError)):
        AssessmentPlan.from_dict(plan)


@pytest.mark.parametrize(
    "change",
    [
        "selected_declined",
        "duplicate_site",
        "unknown_section",
        "unknown_tool",
        "duplicate_tools",
    ],
)
def test_profile_choices_cannot_expand_or_conflict_silently(change, tmp_path):
    plan = _example("success", tmp_path)["plan"]
    profile = plan["profile"]
    if change == "selected_declined":
        profile["declined_tools"] = ["ruff"]
    elif change == "duplicate_site":
        profile["websites"].append(copy.deepcopy(profile["websites"][0]))
    elif change == "unknown_section":
        profile["sections"].append("execute-project-tests")
    elif change == "unknown_tool":
        profile["selected_tools"] = ["execute-project-tests"]
    else:
        profile["selected_tools"] = ["ruff", "ruff"]
    with pytest.raises((ValueError, TypeError)):
        AssessmentPlan.from_dict(plan)


@pytest.mark.parametrize("sections", [("composition",), ("website",)])
def test_saved_tool_preferences_roundtrip_without_authorizing_extras(sections, tmp_path):
    document = _example("success", tmp_path)["plan"]
    document["profile"]["sections"] = list(sections)
    document["profile"]["declined_tools"] = ["bandit"]
    if not needs_repository(sections):
        document["root"] = None
    plan = AssessmentPlan.from_dict(document)
    restored = AssessmentPlan.from_dict(plan.to_dict())
    assert restored.profile.sections == sections
    assert restored.profile.selected_tools == ("ruff",)
    assert restored.profile.declined_tools == ("bandit",)
    assert restored.profile.websites
    assert "extras" not in restored.profile.sections
    assert restored.root is None if sections == ("website",) else restored.root is not None

    # Explicitly re-enable the section; neither selected nor declined defaults
    # should be lost while it is temporarily omitted from a scan.
    profile = restored.profile.to_dict()
    profile["sections"].append("extras")
    enabled = ProjectAssessmentProfile.from_dict(profile)
    assert "extras" in enabled.sections
    assert needs_repository(enabled.sections)
    assert enabled.selected_tools == restored.profile.selected_tools
    assert enabled.declined_tools == restored.profile.declined_tools


def test_saved_website_preferences_survive_code_only_run_and_explicit_reenable(tmp_path):
    document = _example("success", tmp_path)["plan"]
    document["profile"]["sections"] = ["composition"]
    plan = AssessmentPlan.from_dict(document)
    restored = AssessmentPlan.from_dict(plan.to_dict())
    assert "website" not in restored.profile.sections
    assert restored.profile.websites == plan.profile.websites
    profile = restored.profile.to_dict()
    profile["sections"].append("website")
    enabled = ProjectAssessmentProfile.from_dict(profile)
    assert enabled.websites == restored.profile.websites
    assert "website" in enabled.sections


@pytest.mark.parametrize(
    "field,value",
    [
        ("attempt", True),
        ("attempt", 0),
        ("attempt", 101),
        ("error_code", "secret-provider-response"),
        ("state", "passed"),
        ("artifact", "../target/secret.json"),
        ("artifact", "/absolute/results.json"),
        ("artifact", "code/secret\n.json"),
        ("artifact", "code/secret\x00.json"),
        ("artifact", "x" * 1001),
        ("artifact_sha256", "not-a-digest"),
        ("input_sha256", "A" * 64),
        ("artifact", None),
        ("finished_at", "2026-12-10T11:00:00+00:00"),
        ("started_at", "2026-12-10T12:00:00"),
    ],
)
def test_stage_contract_rejects_unsafe_or_unverified_results(field, value, tmp_path):
    row = _example("success", tmp_path)["stages"][0]
    row[field] = value
    with pytest.raises((ValueError, TypeError)):
        StageResult.from_dict(row)


def test_plan_requires_repository_only_for_repository_sections_and_safe_output(tmp_path):
    plan = _example("success", tmp_path)["plan"]
    plan["root"] = None
    with pytest.raises(ValueError):
        AssessmentPlan.from_dict(plan)
    plan = _example("success", tmp_path)["plan"]
    plan["output"] = str(tmp_path / "project" / "nested-output")
    with pytest.raises(ValueError):
        AssessmentPlan.from_dict(plan)


@pytest.mark.parametrize(
    "raw", [b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}', b"[]", b'"secret"', b"\xff"]
)
def test_document_parser_rejects_ambiguous_nonobject_or_nonfinite_json(raw):
    with pytest.raises((ValueError, TypeError)):
        parse_document(raw)
    with pytest.raises(ValueError):
        parse_document(b'{"long":"value"}', limit=4)


def test_packaged_schema_matches_model_fields_and_public_registries(tmp_path):
    schema = json.loads(
        files("codespyglass").joinpath("data/assessment-contracts-v1.schema.json").read_text()
    )
    definitions = schema["$defs"]
    assert schema["$schema"].endswith("2020-12/schema")
    assert definitions["Profile"]["properties"]["sections"]["items"]["enum"] == list(SECTION_IDS)
    assert definitions["Profile"]["properties"]["selected_tools"]["items"]["enum"] == list(
        PROFILE_TOOL_IDS
    )
    assert PROFILE_TOOL_IDS == (*NATIVE_TOOL_IDS, "sonarqube")
    assert definitions["WebsiteTarget"]["properties"]["tools"]["items"]["enum"] == list(
        WEB_TOOL_IDS
    )
    assert definitions["StageResult"]["properties"]["state"]["enum"] == list(STAGE_STATES)
    assert definitions["StageResult"]["properties"]["error_code"]["anyOf"][0]["enum"] == list(
        ERROR_CODES
    )
    example = _example("success", tmp_path)
    for name, value in (
        ("Plan", example["plan"]),
        ("Profile", example["plan"]["profile"]),
        ("WebsiteTarget", example["plan"]["profile"]["websites"][0]),
        ("StageResult", example["stages"][0]),
    ):
        assert definitions[name]["additionalProperties"] is False
        assert set(value) == set(definitions[name]["required"])
        # Only the remembered AI-review choices are optional, written once chosen.
        optional = {"ai_provider", "ai_excerpts"} if name == "Profile" else set()
        assert set(value) | optional == set(definitions[name]["properties"])
    for model, name in ((WebsiteTarget, "WebsiteTarget"), (StageResult, "StageResult")):
        assert {field.name for field in fields(model)} == set(definitions[name]["properties"])
    assert definitions["RunContact"]["additionalProperties"] is False
    # Preferences can outlive current run authorization. Other cross-field
    # safety constraints (known IDs and disjoint choices) remain.
    implications = definitions["Profile"]["allOf"]
    assert not any(
        rule.get("then", {}).get("properties", {}).get("sections", {}).get("contains")
        in ({"const": "extras"}, {"const": "website"})
        for rule in implications
    )
    assert len(implications) == len(PROFILE_TOOL_IDS)


def test_section_chooser_cancels_and_does_not_require_repository_for_website():
    lines = []
    assert choose_sections(lambda _: "website", lines.append) == ("website",)
    assert not needs_repository(("website",))
    assert needs_repository(("extras",))
    assert normalize_sections(("quality", "composition")) == ("composition", "quality")
    with pytest.raises(SectionSelectionCancelled):
        choose_sections(lambda _: "cancel", lines.append)
