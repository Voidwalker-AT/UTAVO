"""UTAVO v1.5.0 Phase 1 — Strict Semantic Scenario Validation tests."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

from utavo.persistence.database import Database
from utavo.dogfood.models import DogfoodVerdict, validate_scenario_dict
from utavo.dogfood.service import DogfoodService


def _base_desktop_scenario(**overrides: Any) -> Dict[str, Any]:
    s: Dict[str, Any] = {
        "schema_version": 1,
        "id": "v150.p1.base",
        "name": "Phase 1 Base Desktop Scenario",
        "target": {
            "kind": "desktop_application",
            "product": "WorkCtl",
            "executable": "workctl-terminal.exe",
            "executable_sha256": "a" * 64,
        },
        "execution": {
            "provider": "desktop",
            "runtime_provider": "native",
            "session_mode": "qualification",
        },
        "steps": [
            {"id": "launch_app", "action": "launch_application"},
            {"id": "shot_1", "action": "capture_screenshot"},
            {"id": "click_btn", "action": "click", "selector": {"name": "OK"}},
            {"id": "shot_2", "action": "capture_screenshot"},
        ],
        "assertions": [
            {"id": "a_shot_1", "type": "screenshot_valid", "target": "shot_1", "meaningful": True},
        ],
    }
    s.update(overrides)
    return s


def test_01_duplicate_step_ids_across_setup_and_steps():
    s = _base_desktop_scenario(
        setup_steps=[{"id": "dup_step", "action": "sleep", "params": {"seconds": 0.1}}],
        steps=[
            {"id": "dup_step", "action": "capture_screenshot"},
        ],
        assertions=[{"id": "a1", "type": "window_exists", "meaningful": True}],
    )
    sc, val = validate_scenario_dict(s)
    assert sc is None and not val.valid
    assert any(i.code == "duplicate_step_id" for i in val.issues)


def test_02_duplicate_assertion_ids():
    s = _base_desktop_scenario(
        assertions=[
            {"id": "a_dup", "type": "screenshot_valid", "target": "shot_1"},
            {"id": "a_dup", "type": "screenshot_valid", "target": "shot_2"},
        ]
    )
    sc, val = validate_scenario_dict(s)
    assert sc is None and not val.valid
    assert any(i.code == "duplicate_assertion_id" for i in val.issues)


def test_03_empty_step_and_assertion_ids_rejected():
    s = _base_desktop_scenario(
        steps=[{"id": "   ", "action": "capture_screenshot"}],
        assertions=[{"id": "", "type": "window_exists"}],
    )
    sc, val = validate_scenario_dict(s)
    assert sc is None and not val.valid
    codes = {i.code for i in val.issues}
    assert "empty_step_id" in codes
    assert "empty_assertion_id" in codes


def test_04_screenshot_valid_unknown_step_reference():
    s = _base_desktop_scenario(
        assertions=[{"id": "a_bad", "type": "screenshot_valid", "target": "nonexistent_shot"}]
    )
    sc, val = validate_scenario_dict(s)
    assert sc is None and not val.valid
    assert any(i.code == "unknown_step_reference" for i in val.issues)


def test_05_screenshot_valid_incompatible_step_action_workctl_repro():
    s = _base_desktop_scenario(
        assertions=[{"id": "a_bad", "type": "screenshot_valid", "target": "click_btn"}]
    )
    sc, val = validate_scenario_dict(s)
    assert sc is None and not val.valid
    assert any(i.code == "incompatible_step_action_type" for i in val.issues)


def test_06_screenshot_valid_missing_step_reference():
    s = _base_desktop_scenario(
        assertions=[{"id": "a_bad", "type": "screenshot_valid"}]
    )
    sc, val = validate_scenario_dict(s)
    assert sc is None and not val.valid
    assert any(i.code == "missing_step_reference" for i in val.issues)


def test_07_visual_changed_missing_pair_references():
    s = _base_desktop_scenario(
        assertions=[{"id": "a_vis", "type": "visual_changed", "params": {"before_step": "shot_1"}}]
    )
    sc, val = validate_scenario_dict(s)
    assert sc is None and not val.valid
    assert any(i.code == "missing_step_reference" for i in val.issues)


def test_08_visual_changed_reversed_and_equal_step_order():
    s_rev = _base_desktop_scenario(
        assertions=[{
            "id": "a_vis_rev",
            "type": "visual_changed",
            "params": {"before_step": "shot_2", "after_step": "shot_1"},
        }]
    )
    _, val_rev = validate_scenario_dict(s_rev)
    assert not val_rev.valid
    assert any(i.code == "invalid_step_reference_order" for i in val_rev.issues)

    s_eq = _base_desktop_scenario(
        assertions=[{
            "id": "a_vis_eq",
            "type": "visual_unchanged",
            "params": {"before_step": "shot_1", "after_step": "shot_1"},
        }]
    )
    _, val_eq = validate_scenario_dict(s_eq)
    assert not val_eq.valid
    assert any(i.code == "invalid_step_reference_order" for i in val_eq.issues)


def test_09_visual_changed_incompatible_action_type():
    s = _base_desktop_scenario(
        assertions=[{
            "id": "a_vis_bad",
            "type": "visual_changed",
            "params": {"before_step": "click_btn", "after_step": "shot_2"},
        }]
    )
    _, val = validate_scenario_dict(s)
    assert not val.valid
    assert any(i.code == "incompatible_step_action_type" for i in val.issues)


def test_10_typed_assertion_action_mismatches():
    cases = [
        ("control_state_equals", "shot_1", {"field": "value"}, "x"),
        ("clipboard_equals", "click_btn", {}, "hello"),
        ("scrollback_lines_observed", "click_btn", {}, ["line1"]),
        ("window_bounds_changed", "click_btn", {}, True),
        ("http_status_equals", "click_btn", {}, 200),
    ]
    for atype, ref_id, params, exp in cases:
        s = _base_desktop_scenario(
            assertions=[{"id": f"a_{atype}", "type": atype, "target": ref_id, "params": params, "expected": exp}]
        )
        _, val = validate_scenario_dict(s)
        assert not val.valid, f"Expected {atype} -> {ref_id} to fail validation"
        assert any(i.code == "incompatible_step_action_type" for i in val.issues), (atype, val.issues)


def test_11_provider_action_capability_matrix():
    # cli + desktop action
    s_cli_desk = {
        "schema_version": 1, "id": "p1.cli.desk", "name": "CLI with desktop action",
        "target": {"kind": "cli_application", "product": "test"},
        "execution": {"provider": "cli", "session_mode": "qualification"},
        "steps": [{"id": "s1", "action": "launch_application"}],
        "assertions": [{"id": "a1", "type": "process_exists"}],
    }
    _, v1 = validate_scenario_dict(s_cli_desk)
    assert not v1.valid and any(i.code == "provider_action_incompatible" for i in v1.issues)

    # cli + http action
    s_cli_http = {
        "schema_version": 1, "id": "p1.cli.http", "name": "CLI with http action",
        "target": {"kind": "cli_application", "product": "test"},
        "execution": {"provider": "cli", "session_mode": "qualification"},
        "steps": [{"id": "s1", "action": "http_request", "params": {"url": "http://127.0.0.1:8000"}}],
        "assertions": [{"id": "a1", "type": "http_status_equals", "target": "s1", "expected": 200}],
    }
    _, v2 = validate_scenario_dict(s_cli_http)
    assert not v2.valid and any(i.code == "provider_action_incompatible" for i in v2.issues)

    # http + desktop action
    s_http_desk = {
        "schema_version": 1, "id": "p1.http.desk", "name": "HTTP with desktop action",
        "target": {"kind": "http_service", "product": "test", "base_url": "http://127.0.0.1:8000"},
        "execution": {"provider": "http", "session_mode": "qualification"},
        "steps": [{"id": "s1", "action": "click", "selector": {"name": "Go"}}],
        "assertions": [{"id": "a1", "type": "window_exists"}],
    }
    _, v3 = validate_scenario_dict(s_http_desk)
    assert not v3.valid and any(i.code == "provider_action_incompatible" for i in v3.issues)

    # desktop + http_request on desktop_application
    s_desk_http = _base_desktop_scenario(
        steps=[{"id": "s1", "action": "http_request", "params": {"url": "http://127.0.0.1:8000"}}],
        assertions=[{"id": "a1", "type": "http_status_equals", "target": "s1", "expected": 200}],
    )
    _, v4 = validate_scenario_dict(s_desk_http)
    assert not v4.valid and any(i.code == "provider_action_incompatible" for i in v4.issues)


def test_12_required_assertion_params_and_expected_types():
    # template_matches missing template_path
    s1 = _base_desktop_scenario(
        assertions=[{"id": "a1", "type": "template_matches", "target": "shot_1"}]
    )
    _, v1 = validate_scenario_dict(s1)
    assert not v1.valid and any(i.code == "missing_required_param" for i in v1.issues)

    # file_exists missing path
    s2 = _base_desktop_scenario(assertions=[{"id": "a2", "type": "file_exists"}])
    _, v2 = validate_scenario_dict(s2)
    assert not v2.valid and any(i.code == "missing_required_param" for i in v2.issues)

    # file_hash_equals missing expected
    s3 = _base_desktop_scenario(assertions=[{"id": "a3", "type": "file_hash_equals", "target": "foo.txt"}])
    _, v3 = validate_scenario_dict(s3)
    assert not v3.valid and any(i.code == "missing_expected_value" for i in v3.issues)

    # control_exists missing both step ref and selector
    s4 = _base_desktop_scenario(assertions=[{"id": "a4", "type": "control_exists"}])
    _, v4 = validate_scenario_dict(s4)
    assert not v4.valid and any(i.code == "missing_required_param" for i in v4.issues)

    # exit_code_equals rejects bool expected
    s5 = {
        "schema_version": 1, "id": "p1.bool.rc", "name": "Bool RC",
        "target": {"kind": "cli_application", "product": "test"},
        "execution": {"provider": "cli", "session_mode": "qualification"},
        "steps": [{"id": "s1", "action": "run_command", "command": [sys.executable, "-c", "print(1)"]}],
        "assertions": [{"id": "a1", "type": "exit_code_equals", "target": "s1", "expected": True}],
    }
    _, v5 = validate_scenario_dict(s5)
    assert not v5.valid and any(i.code == "invalid_expected_type" for i in v5.issues)


def test_13_qualification_vs_observation_only_semantics():
    # qualification without meaningful assertions rejected
    s_q = _base_desktop_scenario(
        assertions=[{"id": "a1", "type": "screenshot_valid", "target": "shot_1", "meaningful": False}]
    )
    _, v_q = validate_scenario_dict(s_q)
    assert not v_q.valid and any(i.code == "no_meaningful_assertions" for i in v_q.issues)

    # observation_only without assertions and without pinned sha256 allowed
    s_obs = _base_desktop_scenario(
        target={"kind": "desktop_application", "product": "WorkCtl", "executable": "workctl-terminal.exe"},
        execution={"provider": "desktop", "runtime_provider": "native", "session_mode": "observation_only"},
        assertions=[],
    )
    sc_obs, v_obs = validate_scenario_dict(s_obs)
    assert sc_obs is not None and v_obs.valid


def test_14_executable_sha256_validation():
    s_bad_sha = _base_desktop_scenario(
        target={
            "kind": "desktop_application",
            "product": "WorkCtl",
            "executable": "workctl-terminal.exe",
            "executable_sha256": "not-a-valid-sha",
        }
    )
    _, v = validate_scenario_dict(s_bad_sha)
    assert not v.valid and any(i.code == "invalid_executable_sha256" for i in v.issues)


def test_15_approval_invalidation_on_content_change(tmp_path: Path):
    db = Database(tmp_path / "p1_approval.db")
    svc = DogfoodService(db)
    s1 = {
        "schema_version": 1, "id": "p1.approval.inv", "name": "Approval Invalidation Test",
        "target": {"kind": "cli_application", "product": "test"},
        "execution": {"provider": "cli", "session_mode": "qualification"},
        "steps": [{"id": "s1", "action": "run_command", "command": [sys.executable, "-c", "print('v1')"]}],
        "assertions": [{"id": "a1", "type": "exit_code_equals", "target": "s1", "expected": 0}],
    }
    svc.register_scenario(s1)
    svc.approve_scenario("p1.approval.inv", approved_by="tester")
    r1 = svc.run_scenario("p1.approval.inv")
    assert r1.verdict == DogfoodVerdict.PASSED

    # Mutate scenario content and re-register without re-approving
    s2 = json.loads(json.dumps(s1))
    s2["steps"][0]["command"] = [sys.executable, "-c", "print('v2')"]
    svc.register_scenario(s2)
    r2 = svc.run_scenario("p1.approval.inv")
    assert r2.verdict == DogfoodVerdict.BLOCKED


def test_16_existing_qualification_packs_validate_cleanly():
    local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    qp_dir = Path(local_app) / "UTAVO" / "qualification_packs"
    if not qp_dir.exists():
        pytest.skip("Local qualification_packs directory not present")
    checked = 0
    for p in sorted(qp_dir.rglob("*.json")):
        data = json.loads(p.read_text(encoding="utf-8"))
        if "schema_version" in data and "steps" in data and "target" in data:
            sc, val = validate_scenario_dict(data)
            assert val.valid, f"Pack {p.name} failed semantic validation: {val.issues}"
            assert sc is not None
            checked += 1
    assert checked >= 1
