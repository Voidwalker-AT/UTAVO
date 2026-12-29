"""UTAVO v1.5.0 Phases 2, 3, 4, 5, 6, 7, 10, and 12 verification and negative-control suite."""

from __future__ import annotations

import hashlib
import json
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict

import pytest

from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.deadline import DeadlineBudget
from utavo.dogfood.durable_store import DurableDogfoodStore, probe_process_liveness
from utavo.dogfood.models import (
    ActionJournalState,
    AssertionResult,
    CleanupReceipt,
    CleanupState,
    DogfoodRun,
    DogfoodVerdict,
    LaunchLane,
    ProviderIdentity,
    RunLifecycleState,
    StepResult,
)
from utavo.dogfood.preflight import run_execution_preflight
from utavo.dogfood.provenance import ProcessIdentityRecord, compute_file_sha256, verify_application_provenance
from utavo.dogfood.service import DogfoodService
from utavo.dogfood.verdicts import DimensionVerdict, compute_four_dimension_verdict
from utavo.dogfood.windows_pointer import (
    UTAVO_INPUT_TAG,
    InputOrigin,
    StopController,
    classify_input_origin,
    verify_no_focus_theft,
)
from utavo.persistence.database import Database


# =========================================================================
# PHASE 2: Monotonic Deadline Budgeting & Launch Diagnostics
# =========================================================================

def test_p2_deadline_monotonic_and_child_clamping():
    now = [100.0]
    parent = DeadlineBudget(10.0, clock=lambda: now[0], label="scenario")
    assert parent.remaining() == pytest.approx(10.0)
    assert not parent.is_expired()

    now[0] = 107.0
    assert parent.remaining() == pytest.approx(3.0)
    assert parent.clamp_timeout(20.0) == pytest.approx(3.0)

    child = parent.child_budget(15.0, label="launch")
    assert child.remaining() == pytest.approx(3.0)
    assert child.deadline_monotonic <= parent.deadline_monotonic

    now[0] = 111.0
    assert parent.is_expired()
    assert child.is_expired()
    assert parent.clamp_timeout(5.0) == 0.0


def test_p2_launch_phase_diagnostics_synthetic_matrix():
    now = [0.0]
    b = DeadlineBudget(5.0, clock=lambda: now[0], label="synthetic_launch")
    with b.phase_span("process_creation"):
        now[0] += 0.5
    with b.phase_span("launcher_child_handoff"):
        now[0] += 1.0
    with pytest.raises(TimeoutError):
        with b.phase_span("window_discovery"):
            now[0] += 4.0
            raise TimeoutError("window not discovered within budget")

    diag = b.to_launch_diagnostics(launcher_pid=101, window_owner_pid=None, discovered_hwnds=[])
    assert diag.budget_exceeded is True
    assert diag.timed_out_phase == "window_discovery"
    assert len(diag.phases) == 3
    assert diag.phases[2].status == "timeout"
    assert diag.launcher_pid == 101


# =========================================================================
# PHASE 3: Execution Context Preflight (12 Negative Controls + Surface Parity)
# =========================================================================

def _valid_cli_raw(exe: Path, sha: str) -> Dict[str, Any]:
    return {
        "schema_version": 1,
        "id": "p3.preflight.cli",
        "name": "Preflight CLI",
        "target": {"kind": "cli_application", "product": "TestCLI", "executable": str(exe), "executable_sha256": sha},
        "execution": {"provider": "cli", "runtime_provider": "native", "session_mode": "qualification"},
        "steps": [{"id": "s1", "action": "run_command", "command": [sys.executable, "-c", "print(1)"]}],
        "assertions": [{"id": "a1", "type": "exit_code_equals", "target": "s1", "expected": 0}],
    }


def test_p3_preflight_12_negative_controls_and_surfaces(tmp_path: Path):
    exe = tmp_path / "dummy.exe"
    exe.write_bytes(b"UTAVO-DUMMY-BINARY")
    sha = compute_file_sha256(exe)
    assert sha is not None
    wd = tmp_path / "work"
    wd.mkdir()
    ev = tmp_path / "evidence"
    ev.mkdir()
    prot = tmp_path / "protected"
    prot.mkdir()

    # Clean READY across all 4 surfaces
    raw = _valid_cli_raw(exe, sha)
    for surf in ("cli", "mcp", "gateway", "workbench"):
        rep = run_execution_preflight(raw, surface=surf, working_dir=wd, evidence_dir=ev, protected_paths=[prot], approval_check_fn=lambda _: True)
        assert rep.ready and rep.status == "READY" and rep.surface == surf

    # 1. Semantic validation failure
    bad_sem = dict(raw, assertions=[])
    r1 = run_execution_preflight(bad_sem)
    assert not r1.ready and r1.status == "BLOCKED_CONFIGURATION"

    # 2. Missing executable
    bad_exe = json.loads(json.dumps(raw))
    bad_exe["target"]["executable"] = str(tmp_path / "missing.exe")
    r2 = run_execution_preflight(bad_exe)
    assert not r2.ready and r2.status == "BLOCKED_ENVIRONMENT"

    # 3. Executable SHA-256 mismatch
    bad_sha = json.loads(json.dumps(raw))
    bad_sha["target"]["executable_sha256"] = "0" * 64
    r3 = run_execution_preflight(bad_sha)
    assert not r3.ready and r3.status == "BLOCKED_ENVIRONMENT"

    # 4. Missing working directory
    r4 = run_execution_preflight(raw, working_dir=tmp_path / "no_such_dir")
    assert not r4.ready and r4.status == "BLOCKED_ENVIRONMENT"

    # 5. Protected path collision
    r5 = run_execution_preflight(raw, working_dir=prot, protected_paths=[prot])
    assert not r5.ready and r5.status == "BLOCKED_CONFIGURATION"

    # 6 & 7. Desktop session / backend unavailable
    desk_raw = {
        "schema_version": 1, "id": "p3.desk", "name": "Desk",
        "target": {"kind": "desktop_application", "product": "WorkCtl", "executable": str(exe), "executable_sha256": sha},
        "execution": {"provider": "desktop", "runtime_provider": "native", "session_mode": "qualification"},
        "steps": [{"id": "s1", "action": "launch_application"}, {"id": "s2", "action": "capture_screenshot"}],
        "assertions": [{"id": "a1", "type": "screenshot_valid", "target": "s2"}],
    }
    r6 = run_execution_preflight(desk_raw, desktop_available_fn=lambda: False, uia_available_fn=lambda: True)
    assert not r6.ready and r6.status == "BLOCKED_ENVIRONMENT"
    r7 = run_execution_preflight(desk_raw, desktop_available_fn=lambda: True, uia_available_fn=lambda: False)
    assert not r7.ready and r7.status == "BLOCKED_ENVIRONMENT"

    # 8. ULVO runtime unavailable
    ulvo_raw = json.loads(json.dumps(raw))
    ulvo_raw["execution"]["runtime_provider"] = "ulvo"
    r8 = run_execution_preflight(ulvo_raw, ulvo_available_fn=lambda: False)
    assert not r8.ready and r8.status == "BLOCKED_ENVIRONMENT"

    # 9. Missing/invalidated approval
    r9 = run_execution_preflight(raw, approval_check_fn=lambda _: False)
    assert not r9.ready and r9.status == "BLOCKED_CONFIGURATION"

    # 10. HTTP step with network disabled
    http_raw = {
        "schema_version": 1, "id": "p3.http", "name": "HTTP",
        "target": {"kind": "http_service", "product": "API", "base_url": "http://127.0.0.1:8080"},
        "execution": {"provider": "http", "session_mode": "qualification"},
        "scope": {"network": "disabled"},
        "steps": [{"id": "s1", "action": "http_request", "params": {"url": "http://127.0.0.1:8080/health"}}],
        "assertions": [{"id": "a1", "type": "http_status_equals", "target": "s1", "expected": 200}],
    }
    r10 = run_execution_preflight(http_raw)
    assert not r10.ready and r10.status == "BLOCKED_CONFIGURATION"

    # 11. Insufficient disk space
    r11 = run_execution_preflight(raw, disk_free_mb_fn=lambda _: 5.0, min_disk_space_mb=50.0)
    assert not r11.ready and r11.status == "BLOCKED_ENVIRONMENT"

    # 12. Evidence path is a file instead of directory
    bad_ev = tmp_path / "not_a_dir.txt"
    bad_ev.write_text("x", encoding="utf-8")
    r12 = run_execution_preflight(raw, evidence_dir=bad_ev)
    assert not r12.ready and r12.status == "BLOCKED_ENVIRONMENT"


# =========================================================================
# PHASE 4: Actual Application Identity & Provenance (8 Adversarial Controls)
# =========================================================================

def test_p4_application_provenance_8_adversarial_controls():
    good_sha = "a" * 64
    wrong_sha = "b" * 64
    launcher = ProcessIdentityRecord(pid=1000, creation_time="t1", executable_path="C:/app/workctl.exe", executable_sha256=good_sha)
    owner = ProcessIdentityRecord(pid=1000, creation_time="t1", executable_path="C:/app/workctl.exe", executable_sha256=good_sha)

    # 1. Valid direct launch
    p1 = verify_application_provenance(
        expected_executable="workctl.exe", expected_sha256=good_sha,
        expected_lane=LaunchLane.DIRECT_NATIVE_LAUNCH, actual_lane=LaunchLane.DIRECT_NATIVE_LAUNCH,
        launcher=launcher, window_owner=owner, hwnd=12345, window_title="WorkCtl", authorized_pids=[1000],
    )
    assert p1.provenance_valid and p1.sha256_verified and p1.launcher_matches_window_owner

    # 2. Wrong executable SHA-256
    bad_owner = ProcessIdentityRecord(pid=1000, creation_time="t1", executable_path="C:/app/workctl.exe", executable_sha256=wrong_sha)
    p2 = verify_application_provenance(expected_executable="workctl.exe", expected_sha256=good_sha, launcher=launcher, window_owner=bad_owner)
    assert not p2.provenance_valid and any("sha256_mismatch" in r for r in p2.mismatch_reasons)

    # 3. Launcher-to-child handoff to unverified binary
    child_bad = ProcessIdentityRecord(pid=2000, parent_pid=1000, creation_time="t2", executable_path="C:/app/other.exe", executable_sha256=wrong_sha)
    p3 = verify_application_provenance(expected_executable="workctl.exe", expected_sha256=good_sha, launcher=launcher, window_owner=child_bad, parent_child_chain=[1000, 2000])
    assert not p3.provenance_valid and any("launcher_handoff_binary_unverified" in r for r in p3.mismatch_reasons)

    # 4. Launch lane mismatch
    p4 = verify_application_provenance(
        expected_executable="workctl.exe", expected_sha256=good_sha,
        expected_lane=LaunchLane.FROZEN_PACKAGED_LAUNCH, actual_lane=LaunchLane.ULVO_SOURCE_LAUNCH,
        launcher=launcher, window_owner=owner,
    )
    assert not p4.provenance_valid and any("launch_lane_mismatch" in r for r in p4.mismatch_reasons)

    # 5. Missing/zero launcher PID
    p5 = verify_application_provenance(expected_executable="workctl.exe", expected_sha256=good_sha, launcher=ProcessIdentityRecord(pid=0))
    assert not p5.provenance_valid and "missing_or_invalid_launcher_pid" in p5.mismatch_reasons

    # 6. Unrelated window owner process (broken lineage)
    rogue_owner = ProcessIdentityRecord(pid=9999, parent_pid=5555, creation_time="t9", executable_path="C:/app/workctl.exe", executable_sha256=good_sha)
    p6 = verify_application_provenance(expected_executable="workctl.exe", expected_sha256=good_sha, launcher=launcher, window_owner=rogue_owner)
    assert not p6.provenance_valid and any("unrelated_window_owner_process" in r for r in p6.mismatch_reasons)

    # 7. Foreign HWND owner not in authorized PIDs
    p7 = verify_application_provenance(expected_executable="workctl.exe", expected_sha256=good_sha, launcher=launcher, window_owner=owner, authorized_pids=[2222])
    assert not p7.provenance_valid and any("foreign_window_owner_pid" in r for r in p7.mismatch_reasons)

    # 8. Missing SHA-256 in qualification mode
    p8 = verify_application_provenance(expected_executable="workctl.exe", expected_sha256=None, launcher=launcher, window_owner=owner, session_mode="qualification")
    assert not p8.provenance_valid and "missing_or_invalid_expected_sha256_in_qualification" in p8.mismatch_reasons


# =========================================================================
# PHASE 5: Durable Execution, Reconnect, PID-Safe Liveness & No-Auto-Replay (10 Tests)
# =========================================================================

def test_p5_pid_liveness_and_reconnect_no_auto_replay(tmp_path: Path):
    # 1-6: PID-safe liveness states
    assert probe_process_liveness(1234, "ct1", pid_exists_fn=lambda _: True, creation_time_fn=lambda _: "ct1") == "ALIVE"
    assert probe_process_liveness(1234, "ct1", pid_exists_fn=lambda _: False) == "EXITED"
    assert probe_process_liveness(1234, "ct1", pid_exists_fn=lambda _: True, creation_time_fn=lambda _: "ct2_reused") == "EXITED"
    assert probe_process_liveness(1234, "ct1", pid_exists_fn=lambda _: (_ for _ in ()).throw(RuntimeError("os err"))) == "UNKNOWN"
    assert probe_process_liveness(1234, "ct1", pid_exists_fn=lambda _: True, creation_time_fn=lambda _: None) == "UNKNOWN"
    assert probe_process_liveness(0, "ct1") == "EXITED"

    # 7-10: Durable store reconnect plan (NEVER auto-replays)
    db_path = tmp_path / "p5_durable.db"
    store = DurableDogfoodStore(db_path)
    store.ensure_tables()

    ev_dir = tmp_path / "ev_p5"
    ev_dir.mkdir()
    store.create_lifecycle(
        run_id="run-inflight", scenario_id="sc1", evidence_dir=ev_dir,
        worker_pid=4444, worker_pid_creation_time="ct4444",
    )
    store.update_lifecycle("run-inflight", ulvo_session_id="ulvo-sess-1")
    store.record_action_intent(run_id="run-inflight", action_id="act-1", step_id="s1", step_index=0, action="click", intent={"target": "btn"})
    store.record_action_dispatched(run_id="run-inflight", action_id="act-1")

    plan1 = store.build_reconnect_plan("run-inflight", pid_exists_fn=lambda _: True, creation_time_fn=lambda _: "ct4444")
    assert plan1["found"] is True
    assert plan1["liveness"] == "ALIVE"
    assert plan1["auto_replay_permitted"] is False
    assert plan1["requires_reconciliation"] is True
    assert len(plan1["in_flight_actions"]) == 1

    # Completed clean run with exited process
    store.create_lifecycle(
        run_id="run-clean", scenario_id="sc1", evidence_dir=ev_dir,
        worker_pid=5555, worker_pid_creation_time="ct5555",
    )
    store.update_lifecycle("run-clean", lifecycle_state=RunLifecycleState.COMPLETED, cleanup_state=CleanupState.CLEANUP_CONFIRMED)
    plan2 = store.build_reconnect_plan("run-clean", pid_exists_fn=lambda _: False)
    assert plan2["requires_reconciliation"] is False and plan2["auto_replay_permitted"] is False

    # Terminal run whose process is STILL ALIVE -> requires reconciliation
    plan3 = store.build_reconnect_plan("run-clean", pid_exists_fn=lambda _: True, creation_time_fn=lambda _: "ct5555")
    assert plan3["liveness"] == "ALIVE" and plan3["requires_reconciliation"] is True

    # Nonexistent run
    plan4 = store.build_reconnect_plan("run-missing")
    assert plan4["found"] is False and plan4["auto_replay_permitted"] is False


# =========================================================================
# PHASE 6: Input Attribution, Stop-While-Blocked & No-Focus Contract (11 Controls)
# =========================================================================

def test_p6_input_attribution_stop_and_no_focus_11_controls():
    # 1-5: Input origin classification
    assert classify_input_origin(extra_info=0, flags=0) == InputOrigin.PHYSICAL
    assert classify_input_origin(extra_info=UTAVO_INPUT_TAG, flags=1) == InputOrigin.UTAVO
    assert classify_input_origin(extra_info=0, flags=1, is_assistive=True) == InputOrigin.ASSISTIVE
    assert classify_input_origin(extra_info=0, flags=1, source_pid=777, target_pids={777}) == InputOrigin.TARGET
    assert classify_input_origin(extra_info=99999, flags=1, source_pid=888, target_pids={777}) == InputOrigin.UNKNOWN

    # 6-7: Independent Stop while blocked + single release_all invocation
    released = []
    ctrl = StopController(on_stop=lambda: released.append("released") or {"released": True})
    t0 = time.monotonic()

    def _trigger():
        time.sleep(0.03)
        ctrl.trigger_stop("operator_esc")

    th = threading.Thread(target=_trigger)
    th.start()
    was_stopped = ctrl.wait_interruptible(5.0)
    elapsed = time.monotonic() - t0
    th.join(timeout=1.0)
    assert was_stopped is True
    assert elapsed < 1.0
    assert ctrl.reason == "operator_esc"
    res_dup = ctrl.trigger_stop("second_call")
    assert res_dup["already_stopped"] is True
    assert len(released) == 1

    # 8-11: No-focus contract
    assert verify_no_focus_theft(foreground_before_hwnd=100, foreground_after_hwnd=100)["focus_preserved"] is True
    assert verify_no_focus_theft(foreground_before_hwnd=100, foreground_after_hwnd=200, foreground_after_pid=50, allowed_pids={50})["focus_preserved"] is True
    stolen = verify_no_focus_theft(foreground_before_hwnd=100, foreground_after_hwnd=200, foreground_after_pid=99, allowed_pids={50})
    assert stolen["focus_preserved"] is False and stolen["violation"] is True
    assert verify_no_focus_theft(foreground_before_hwnd=None, foreground_after_hwnd=200)["focus_preserved"] is True


# =========================================================================
# PHASE 7: 4-Dimension Verdicts & False-Green Controls
# =========================================================================

def _sample_run(verdict=DogfoodVerdict.PASSED, cleanup_ok=True, residual_pids=None, meaningful=True) -> DogfoodRun:
    return DogfoodRun(
        run_id="r-v150", scenario_id="sc1", scenario_name="SC1", scenario_hash="h1",
        target_product="WorkCtl",
        provider_identity=ProviderIdentity(interaction_provider="desktop", runtime_provider="native"),
        verdict=verdict,
        evidence_dir="C:/tmp/ev",
        step_results=[StepResult(step_id="s1", action="capture_screenshot", verdict=DogfoodVerdict.PASSED)],
        assertion_results=[AssertionResult(assertion_id="a1", type="visible_text_contains", channel="independent", meaningful=meaningful, verdict=DogfoodVerdict.PASSED)],
        cleanup_receipt=CleanupReceipt(
            attempted=True, succeeded=cleanup_ok,
            residual_pids=list(residual_pids or []),
            cleanup_state=CleanupState.CLEANUP_CONFIRMED if cleanup_ok else CleanupState.CLEANUP_FAILED,
        ),
    )


def test_p7_four_dimension_verdicts_block_false_greens():
    r_ok = _sample_run()
    v1 = compute_four_dimension_verdict(r_ok, audit_report={"complete": True, "status": "COMPLETE"})
    assert v1.overall_qualification_status == DimensionVerdict.VERIFIED_PASS

    # Cleanup failed -> overall VERIFIED_FAIL
    v2 = compute_four_dimension_verdict(_sample_run(cleanup_ok=False, residual_pids=[4321]))
    assert v2.behavior == DimensionVerdict.VERIFIED_PASS
    assert v2.cleanup == DimensionVerdict.VERIFIED_FAIL
    assert v2.overall_qualification_status == DimensionVerdict.VERIFIED_FAIL

    # Evidence audit failed -> overall VERIFIED_FAIL
    v3 = compute_four_dimension_verdict(r_ok, audit_report={"complete": False, "status": "INVALID", "error_count": 2})
    assert v3.evidence == DimensionVerdict.VERIFIED_FAIL
    assert v3.overall_qualification_status == DimensionVerdict.VERIFIED_FAIL

    # Provenance invalid -> environment VERIFIED_FAIL -> overall VERIFIED_FAIL
    v4 = compute_four_dimension_verdict(r_ok, provenance={"provenance_valid": False, "mismatch_reasons": ["sha256_mismatch"]})
    assert v4.environment == DimensionVerdict.VERIFIED_FAIL
    assert v4.overall_qualification_status == DimensionVerdict.VERIFIED_FAIL

    # Focus theft -> environment VERIFIED_FAIL -> overall VERIFIED_FAIL
    v5 = compute_four_dimension_verdict(r_ok, focus_theft_detected=True)
    assert v5.environment == DimensionVerdict.VERIFIED_FAIL
    assert v5.overall_qualification_status == DimensionVerdict.VERIFIED_FAIL

    # No meaningful assertions in qualification mode -> INCONCLUSIVE (never VERIFIED_PASS)
    v6 = compute_four_dimension_verdict(_sample_run(meaningful=False))
    assert v6.behavior == DimensionVerdict.INCONCLUSIVE
    assert v6.overall_qualification_status == DimensionVerdict.INCONCLUSIVE


# =========================================================================
# PHASE 10 & 12: Auditor Hardening & NOT_COMPARABLE Guard
# =========================================================================

def test_p10_auditor_v150_anti_fabrication_controls(tmp_path: Path):
    ev = tmp_path / "ev_tamper"
    ev.mkdir()
    run_meta = {
        "run_id": "r-bad", "scenario_id": "sc1", "verdict": "PASSED",
        "cleanup_receipt": {"succeeded": True, "residual_pids": [9999]},
        "four_dimension_verdict": {
            "behavior": "VERIFIED_PASS", "environment": "VERIFIED_FAIL",
            "evidence": "VERIFIED_PASS", "cleanup": "VERIFIED_PASS",
            "overall_qualification_status": "VERIFIED_PASS",
        },
        "application_provenance": {"provenance_valid": False, "mismatch_reasons": ["sha256_mismatch"]},
        "step_results": [
            {"step_id": "s1", "started_at": "2026-12-18T10:00:05+00:00"},
            {"step_id": "s2", "started_at": "2026-12-18T10:00:01+00:00"},
        ],
    }
    (ev / "run.json").write_text(json.dumps(run_meta), encoding="utf-8")
    (ev / "action_journal.json").write_text(json.dumps([{"action_id": "a1", "state": "DISPATCHED"}]), encoding="utf-8")

    rep = audit_run_evidence(ev)
    codes = {i["code"] for i in rep["issues"]}
    assert not rep["complete"]
    assert "cleanup_receipt_inconsistent" in codes
    assert "verdict_dimension_contradiction" in codes
    assert "provenance_mismatch_on_pass" in codes
    assert "unacknowledged_dispatched_action" in codes
    assert "non_monotonic_step_timestamps" in codes


def test_p12_compare_runs_not_comparable_guard(tmp_path: Path):
    db = Database(tmp_path / "p12_cmp.db")
    svc = DogfoodService(db)
    s1 = {
        "schema_version": 1, "id": "p12.cmp.a", "name": "CMP A",
        "target": {"kind": "cli_application", "product": "TestCLI"},
        "execution": {"provider": "cli", "session_mode": "qualification"},
        "steps": [{"id": "s1", "action": "run_command", "command": [sys.executable, "-c", "print('a')"]}],
        "assertions": [{"id": "a1", "type": "exit_code_equals", "target": "s1", "expected": 0}],
    }
    svc.register_scenario(s1)
    svc.approve_scenario("p12.cmp.a", approved_by="tester")
    ra = svc.run_scenario("p12.cmp.a")
    rb = svc.run_scenario("p12.cmp.a")
    cmp_ok = svc.compare_runs(ra.run_id, rb.run_id)
    assert cmp_ok.comparable is True and cmp_ok.comparability_status == "COMPARABLE"

    # Mutate scenario hash -> NOT_COMPARABLE
    s2 = json.loads(json.dumps(s1))
    s2["steps"][0]["command"] = [sys.executable, "-c", "print('b')"]
    svc.register_scenario(s2)
    svc.approve_scenario("p12.cmp.a", approved_by="tester")
    rc = svc.run_scenario("p12.cmp.a")
    cmp_bad = svc.compare_runs(ra.run_id, rc.run_id)
    assert cmp_bad.comparable is False and cmp_bad.comparability_status == "NOT_COMPARABLE"
    assert "scenario_hash_mismatch" in cmp_bad.incomparability_reasons
