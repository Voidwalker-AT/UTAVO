"""UTAVO v1.5.0 Round 7C ? Targeted Safety Blocker Tests (U01, U02, U03, U04, U05)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.desktop_provider import WindowsDesktopProvider
from utavo.dogfood.durable_store import DurableDogfoodStore
from utavo.dogfood.models import (
    ActionJournalState,
    AssertionResult,
    CleanupReceipt,
    CleanupState,
    DogfoodExecutionConfig,
    DogfoodRun,
    DogfoodScenario,
    DogfoodScope,
    DogfoodStep,
    DogfoodTarget,
    DogfoodVerdict,
    InteractionAuthorityLevel,
    RunLifecycleState,
    StepResult,
)
from utavo.dogfood.process_tree import OwnedProcessIdentity
from utavo.dogfood.safety import ProcessIdentityBinding
from utavo.dogfood.verdicts import DimensionVerdict, compute_four_dimension_verdict
from utavo.dogfood.windows_uia import (
    DECLARED_GLOBAL_ACTIVATION,
    OPERATOR_AUTHORIZED_SYSTEM_ACTION,
    TARGET_LOCAL_INPUT,
    UNAUTHORIZED_GLOBAL_ACTION,
    classify_shortcut_authority,
    parse_canonical_chord,
    translate_chord_to_sendkeys,
)


# === U01: Strict Canonical Keyboard Authority ===

@pytest.mark.parametrize("raw_expr", [
    "%{TAB 1}",
    "{PRTSC 1}",
    "^{ESC}",
    "^+{ESC}",
    "{ENTER}",
    "PrintScreen",
    "Alt+Tab",
    "Win+Shift+S",
    "Ctrl+Esc",
    "Ctrl+Shift+Esc",
    "Ctrl+Alt+Del",
    "Win+D",
])
def test_u01_raw_sendkeys_and_system_shortcuts_rejected(raw_expr: str):
    cls, reason = classify_shortcut_authority(raw_expr)
    assert cls == UNAUTHORIZED_GLOBAL_ACTION, f"Expected UNAUTHORIZED for {raw_expr!r}, got {cls}: {reason}"


def test_u01_scenario_declared_hotkey_cannot_grant_system_authority():
    # Scenario declaring PrintScreen or Win+Shift+S as activation_hotkey MUST still be rejected
    for sys_key in ("PrintScreen", "Alt+Tab", "Win+Shift+S", "Ctrl+Shift+Esc"):
        cls, _ = classify_shortcut_authority(sys_key, declared_activation_hotkey=sys_key)
        assert cls == UNAUTHORIZED_GLOBAL_ACTION

    # Only explicit operator approval boundary grants OPERATOR_AUTHORIZED_SYSTEM_ACTION
    cls_op, _ = classify_shortcut_authority("PrintScreen", operator_authorized_system_actions={"PrintScreen"})
    assert cls_op == OPERATOR_AUTHORIZED_SYSTEM_ACTION

    # Legitimate non-system activation hotkey works
    cls_act, _ = classify_shortcut_authority("Ctrl+Alt+Space", declared_activation_hotkey="Ctrl+Alt+Space")
    assert cls_act == DECLARED_GLOBAL_ACTIVATION

    # Normal target-local chords work and translate cleanly
    assert classify_shortcut_authority("Ctrl+A")[0] == TARGET_LOCAL_INPUT
    assert translate_chord_to_sendkeys("Ctrl+A") == "^a"
    assert translate_chord_to_sendkeys("Shift+PageUp") == "+{PGUP}"
    assert translate_chord_to_sendkeys("Enter") == "{ENTER}"

    # Raw SendKeys rejected by translator too
    for bad in ("%{TAB 1}", "{PRTSC 1}", "^{ESC}", "^+{ESC}", "{ENTER}", "Win+Shift+S"):
        with pytest.raises(ValueError):
            translate_chord_to_sendkeys(bad)


# === U02: Reachable Action Payload Construction Separated from Containment ===

def test_u02_click_scroll_select_payloads_reachable_with_containment(tmp_path: Path):
    prov = WindowsDesktopProvider()
    prov.active_backend = "uia"
    prov._window_hwnd = 123456
    prov._allowed_pids = [4242]
    prov._binding = ProcessIdentityBinding(pid=4242, executable_path="C:/fake/app.exe", creation_time_100ns=999999)

    sc = DogfoodScenario(
        id="U02-SC",
        name="U02 Payload Check",
        target=DogfoodTarget(kind="desktop_application", product="Fake", executable="C:/fake/app.exe"),
        scope=DogfoodScope(authority_level=InteractionAuthorityLevel.DISPOSABLE_STATE_MUTATION),
        execution=DogfoodExecutionConfig(provider="desktop"),
        steps=[],
    )

    captured_payloads = []

    def fake_uia(payload, timeout=15.0):
        captured_payloads.append(dict(payload))
        return {"ok": True, "foreground_hwnd": 123456, "foreground_pid": 4242}

    fake_prov_dict = {
        "requested_action": "test",
        "provenance_status": "PENDING",
        "authorized_target": {"pid": 4242, "hwnd": 123456, "allowed_pids": [4242], "creation_time": 100.0},
        "intended_dispatch_target": {"hwnd": 123456, "pid": 4242},
        "actual_dispatch_target": None,
        "foreground_hwnd_before": 123456,
        "foreground_pid_before": 4242,
        "foreground_creation_time_before": 100.0,
        "dispatch_timestamp_utc": "2026-12-19T12:00:00+00:00",
        "completion_timestamp_utc": None,
        "cancellation_state": "NONE",
        "focus_loss_event": False,
        "recovery_decision": "NONE",
        "observable_outcome": "PENDING",
    }

    with patch.object(prov, "_verify_still_bound", return_value=None),          patch.object(prov, "_preflight_input_containment", side_effect=lambda **kw: (True, None, None, dict(fake_prov_dict))),          patch("utavo.dogfood.desktop_provider._run_uia_ps", side_effect=fake_uia):
        r_click = prov.execute_action(
            DogfoodStep(id="s_click", action="click", params={"force_mouse": True, "rel_x": 45, "rel_y": 65}),
            sc, {}, tmp_path, tmp_path, 10.0,
        )
        r_scroll = prov.execute_action(
            DogfoodStep(id="s_scroll", action="scroll", params={"direction": "up", "amount": 5, "mode": "wheel"}),
            sc, {}, tmp_path, tmp_path, 10.0,
        )
        r_select = prov.execute_action(
            DogfoodStep(id="s_sel", action="select", params={"start_x": 10, "start_y": 15, "end_x": 150, "end_y": 15}),
            sc, {}, tmp_path, tmp_path, 10.0,
        )

    assert r_click.verdict == DogfoodVerdict.PASSED
    assert r_scroll.verdict == DogfoodVerdict.PASSED
    assert r_select.verdict == DogfoodVerdict.PASSED
    assert captured_payloads[0]["force_mouse"] is True
    assert captured_payloads[0]["rel_x"] == 45 and captured_payloads[0]["rel_y"] == 65
    assert captured_payloads[1]["direction"] == "up" and captured_payloads[1]["amount"] == 5 and captured_payloads[1]["mode"] == "wheel"
    assert captured_payloads[2]["start_x"] == 10 and captured_payloads[2]["end_x"] == 150
    # U04 check: observed actual_dispatch_target populated from backend response
    assert r_click.observation["input_dispatch_provenance"]["actual_dispatch_target"]["pid"] == 4242
    assert r_click.observation["input_dispatch_provenance"]["provenance_status"] == "VERIFIED"


# === U03: Durable Cleanup Ownership Preservation & 3-State Restart Reconciliation ===

def test_u03_close_preserves_unresolved_ownership_until_confirmed_exit():
    prov = WindowsDesktopProvider()
    prov._owned_identities = {
        1111: OwnedProcessIdentity(pid=1111, creation_time=100.0, role="root"),
        2222: OwnedProcessIdentity(pid=2222, creation_time=101.0, role="child"),
        3333: OwnedProcessIdentity(pid=3333, creation_time=102.0, role="child_unknown"),
    }

    first_res = {
        "terminated_pids": [1111],
        "residual_pids": [2222],
        "unverified_pids": [3333],
        "pid_reused_skipped": [],
        "cleanup_state": "CLEANUP_UNCONFIRMED",
        "errors": [],
    }
    second_res = {
        "terminated_pids": [2222, 3333],
        "residual_pids": [],
        "unverified_pids": [],
        "pid_reused_skipped": [],
        "cleanup_state": "CLEANUP_CONFIRMED",
        "errors": [],
    }
    with patch("utavo.dogfood.provider_base.terminate_owned_process_tree", side_effect=[first_res, second_res]):
        r1 = prov.close()
        assert r1["cleanup_state"] == "CLEANUP_UNCONFIRMED"
        assert set(prov._owned_identities.keys()) == {2222, 3333}  # 1111 removed, 2222 & 3333 preserved!
        r2 = prov.close()
        assert r2["cleanup_state"] == "CLEANUP_CONFIRMED"
        assert prov._owned_identities == {}


def test_u03_durable_reconcile_3_state_liveness_and_no_auto_replay(tmp_path: Path):
    store = DurableDogfoodStore(tmp_path / "durable.db")
    store.create_lifecycle(run_id="run-u03", scenario_id="sc-u03", evidence_dir=str(tmp_path), worker_pid=999999)
    store.update_lifecycle("run-u03", owned_pids=[1001, 1002, 1003])
    store.update_lifecycle(
        "run-u03",
        reconciliation={
            "owned_process_identities": [
                {"pid": 1001, "creation_time": 10.0, "role": "root"},
                {"pid": 1002, "creation_time": 20.0, "role": "child"},
                {"pid": 1003, "creation_time": 30.0, "role": "helper"},
            ]
        },
    )
    store.record_action_intent(run_id="run-u03", action_id="act-u03", step_id="s1", step_index=0, action="type_text", intent={"text": "hi"})
    store.record_action_dispatched("run-u03", "act-u03")

    def fake_liveness(pid: int, **kw):
        return {1001: "EXITED", 1002: "PID_REUSED", 1003: "UNKNOWN_ACCESS_DENIED"}[pid]

    with patch("utavo.dogfood.durable_store.is_process_alive_with_identity", return_value=False),          patch("utavo.dogfood.process_tree.verify_process_liveness", side_effect=fake_liveness):
        rec = store.reconcile_interrupted_run("run-u03")

    assert rec["auto_replayed"] is False
    assert rec["residual_pids"] == []
    assert rec["pid_reused_skipped"] == [1002]
    assert rec["unverified_pids"] == [1003]
    assert rec["cleanup_state"] == CleanupState.CLEANUP_UNCONFIRMED.value
    assert rec["new_lifecycle_state"] == RunLifecycleState.RECONCILIATION_REQUIRED.value


# === U04: Mandatory Input Provenance Validation ===

def test_u04_auditor_rejects_missing_malformed_and_contradictory_provenance(tmp_path: Path):
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "run.json").write_text(json.dumps({"run_id": "r1", "scenario_id": "s1", "verdict": "PASSED", "evidence_dir": str(ev)}), encoding="utf-8")
    (ev / "scenario.json").write_text(json.dumps({"id": "s1", "name": "n"}), encoding="utf-8")
    (ev / "approval.json").write_text(json.dumps({"approved": True}), encoding="utf-8")
    (ev / "timeline.jsonl").write_text(json.dumps({"event": "start"}) + "\n", encoding="utf-8")
    (ev / "cleanup_receipt.json").write_text(json.dumps({"succeeded": True, "residual_pids": [], "residual_paths": []}), encoding="utf-8")
    (ev / "steps.json").write_text(json.dumps([
        {"step_id": "s_missing", "action": "type_text", "verdict": "PASSED", "observation": {"backend": "uia"}},
        {
            "step_id": "s_bad_ts_and_hwnd",
            "action": "click",
            "verdict": "PASSED",
            "observation": {
                "backend": "uia",
                "input_dispatch_provenance": {
                    "authorized_target": {"pid": 100, "hwnd": 555, "allowed_pids": [100], "creation_time": None},
                    "actual_dispatch_target": {"pid": 100, "hwnd": 999},
                    "dispatch_timestamp_utc": "2026-12-19T12:05:00Z",
                    "completion_timestamp_utc": "2026-12-19T12:04:00Z",
                    "cancellation_state": "CANCELLED",
                },
            },
        },
    ]), encoding="utf-8")

    rep = audit_run_evidence(ev)
    codes = {i["code"] for i in rep["issues"]}
    assert rep["complete"] is False
    assert "missing_input_dispatch_provenance" in codes
    assert "missing_process_creation_identity" in codes
    assert "unauthorized_dispatch_hwnd" in codes
    assert "invalid_provenance_timestamps" in codes
    assert "passed_despite_cancellation" in codes


# === U05: Capability-Specific Evidence ===

def _mk_run(assertions):
    return DogfoodRun(
        run_id="r-u05",
        scenario_id="sc-u05",
        scenario_name="U05 Capability Check",
        scenario_hash="deadbeef",
        target_product="FakeApp",
        provider_identity={"interaction_provider": "desktop", "runtime_provider": "native", "backend": "uia"},
        verdict=DogfoodVerdict.PASSED,
        step_results=[StepResult(step_id="s1", action="type_text", verdict=DogfoodVerdict.PASSED)],
        assertion_results=assertions,
        cleanup_receipt=CleanupReceipt(attempted=True, succeeded=True, cleanup_state=CleanupState.CLEANUP_CONFIRMED),
        evidence_dir="dummy",
    )


def test_u05_capability_specific_evidence_controls_e01_to_e04():
    audit_ok = {"complete": True, "status": "COMPLETE"}

    # E01: Empty claimed capabilities in operational qualification -> INCONCLUSIVE
    r_e01 = _mk_run([AssertionResult(assertion_id="a1", type="text_contains", channel="uia", verdict=DogfoodVerdict.PASSED, meaningful=True)])
    v_e01 = compute_four_dimension_verdict(r_e01, audit_report=audit_ok, claimed_capabilities=[])
    assert v_e01.behavior == DimensionVerdict.INCONCLUSIVE
    assert v_e01.overall_qualification_status != DimensionVerdict.VERIFIED_PASS

    # E03 & E04: One verified capability + one unverified capability claim -> INCONCLUSIVE
    r_e04 = _mk_run([
        AssertionResult(assertion_id="a1", type="text_contains", channel="uia", verdict=DogfoodVerdict.PASSED, meaningful=True, capability="terminal_exec"),
    ])
    v_e04 = compute_four_dimension_verdict(r_e04, audit_report=audit_ok, claimed_capabilities=["terminal_exec", "settings_persist"])
    assert v_e04.behavior == DimensionVerdict.INCONCLUSIVE

    # Both claimed capabilities backed by passing non-smoke assertions -> VERIFIED_PASS
    r_ok = _mk_run([
        AssertionResult(assertion_id="a1", type="text_contains", channel="uia", verdict=DogfoodVerdict.PASSED, meaningful=True, capability="terminal_exec"),
        AssertionResult(assertion_id="a2", type="file_contains", channel="file", verdict=DogfoodVerdict.PASSED, meaningful=True, capability="settings_persist"),
    ])
    v_ok = compute_four_dimension_verdict(r_ok, audit_report=audit_ok, claimed_capabilities=["terminal_exec", "settings_persist"])
    assert v_ok.behavior == DimensionVerdict.VERIFIED_PASS
    assert v_ok.overall_qualification_status == DimensionVerdict.VERIFIED_PASS
