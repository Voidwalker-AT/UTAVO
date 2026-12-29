"""Regression & negative-control suite for UTAVO 1.5.0 dogfood ownership,
keep-alive, daemon/worker handoff, cleanup receipt truth, timeout reconciliation,
UIA dispatch provenance, and behavioral/observation verification (14 mandatory cases)."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from utavo.dogfood.assertions import evaluate_assertion
from utavo.dogfood.desktop_provider import WindowsDesktopProvider
from utavo.dogfood.durable_store import DurableDogfoodStore
from utavo.dogfood.models import (
    AssertionResult,
    CleanupReceipt,
    CleanupState,
    DogfoodAssertion,
    DogfoodCleanupPolicy,
    DogfoodExecutionConfig,
    DogfoodRun,
    DogfoodScenario,
    DogfoodScope,
    DogfoodStep,
    DogfoodTarget,
    DogfoodVerdict,
    InteractionAuthorityLevel,
    ProcessOwnershipKind,
    ProviderIdentity,
    RunLifecycleState,
    StepResult,
)
from utavo.dogfood.process_tree import (
    OwnedProcessIdentity,
    terminate_owned_process_tree,
    verify_process_liveness,
)
from utavo.dogfood.provenance import get_process_creation_time
from utavo.dogfood.safety import ProcessIdentityBinding
from utavo.dogfood.provider_base import CliInteractionProvider, ManagedProcessHandle
from utavo.dogfood.verdicts import DimensionVerdict, compute_four_dimension_verdict


def _spawn_sleeper() -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])


def _kill_proc(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


def _base_scenario(*, close_owned: bool = True, terminate_desc: bool = True) -> DogfoodScenario:
    return DogfoodScenario(
        id="sc-ownership-test",
        name="Ownership Test Scenario",
        target=DogfoodTarget(kind="desktop_application", product="TestApp", executable=sys.executable),
        execution=DogfoodExecutionConfig(provider="desktop", desktop_backend="uia", timeout_seconds=30.0),
        scope=DogfoodScope(authority_level=InteractionAuthorityLevel.DISPOSABLE_STATE_MUTATION),
        steps=[],
        assertions=[],
        cleanup=DogfoodCleanupPolicy(
            close_owned_application=close_owned,
            terminate_descendants=terminate_desc,
        ),
        approval_required=False,
    )


# 1. Owned + close allowed -> terminated cleanly, CLEANUP_CONFIRMED
def test_01_owned_close_allowed_terminates_cleanly(tmp_path: Path):
    h = ManagedProcessHandle([sys.executable, "-c", "import time; time.sleep(30)"], cwd=tmp_path)
    pid = int(h.pid)
    ctime = get_process_creation_time(pid)
    prov = CliInteractionProvider()
    prov.set_cleanup_policy(close_owned_application=True, terminate_descendants=True)
    prov._managed_handles.append(h)
    prov.register_owned_pid(pid, creation_time=ctime, role="root", ownership="UTAVO_CREATED", termination_authorized=True)

    res = prov.cleanup(tmp_path / "disp", remove_disposable=False, close_owned_application=True, terminate_descendants=True)
    assert res["succeeded"] is True
    assert res["cleanup_state"] == CleanupState.CLEANUP_CONFIRMED.value
    assert pid in res["owned_pids_terminated"]
    assert res["residual_pids"] == []
    assert verify_process_liveness(pid, ctime) == "EXITED"


# 2. Owned + keep alive -> KEPT_ALIVE, never terminated
def test_02_owned_keep_alive_preserves_process(tmp_path: Path):
    h = ManagedProcessHandle([sys.executable, "-c", "import time; time.sleep(30)"], cwd=tmp_path)
    pid = int(h.pid)
    ctime = get_process_creation_time(pid)
    try:
        prov = CliInteractionProvider()
        prov.set_cleanup_policy(close_owned_application=False, terminate_descendants=False)
        prov._managed_handles.append(h)
        prov.register_owned_pid(pid, creation_time=ctime, role="root", ownership="UTAVO_CREATED", termination_authorized=True)

        res = prov.cleanup(tmp_path / "disp", remove_disposable=False, close_owned_application=False, terminate_descendants=False)
        assert res["succeeded"] is True
        assert res["cleanup_state"] == CleanupState.KEPT_ALIVE.value
        assert res["kept_alive_pids"] == [pid]
        assert res["owned_pids_terminated"] == []
        assert verify_process_liveness(pid, ctime) == "ALIVE_VERIFIED"
    finally:
        h.terminate(timeout_s=3.0)


# 3. Borrowed + keep alive -> DETACHED, never terminated
def test_03_borrowed_keep_alive_detaches_without_termination(tmp_path: Path):
    proc = _spawn_sleeper()
    try:
        pid = proc.pid
        ctime = get_process_creation_time(pid)
        prov = CliInteractionProvider()
        prov.set_cleanup_policy(close_owned_application=False, terminate_descendants=False)
        ok, _ = prov.attach(pid)
        assert ok is True
        assert pid not in prov.get_owned_pids()
        assert pid in prov.get_attached_pids()

        res = prov.cleanup(tmp_path / "disp", remove_disposable=False, close_owned_application=False, terminate_descendants=False)
        assert res["succeeded"] is True
        assert res["cleanup_state"] == CleanupState.DETACHED.value
        assert res["detached_pids"] == [pid]
        assert res["owned_pids_terminated"] == []
        assert verify_process_liveness(pid, ctime) == "ALIVE_VERIFIED"
    finally:
        _kill_proc(proc)


# 4. Borrowed + close requested without authority -> NEVER terminated, close_application & restart_application BLOCKED
def test_04_borrowed_close_requested_without_authority_blocked_and_preserved(tmp_path: Path):
    proc = _spawn_sleeper()
    try:
        pid = proc.pid
        ctime = get_process_creation_time(pid)
        prov = WindowsDesktopProvider()
        prov.set_cleanup_policy(close_owned_application=True, terminate_descendants=True)
        ok, _ = prov.attach(pid)
        assert ok is True
        assert prov.is_pid_owned(pid) is False

        sc = _base_scenario(close_owned=True, terminate_desc=True)
        with patch.object(WindowsDesktopProvider, "capabilities") as mcap, patch.object(WindowsDesktopProvider, "_verify_still_bound", return_value=None):
            mcap.return_value.available = True
            sr_close = prov.execute_action(DogfoodStep(id="s_close", action="close_application"), sc, {}, tmp_path, tmp_path, 10.0)
            assert sr_close.verdict == DogfoodVerdict.BLOCKED
            assert "borrowed/attached" in (sr_close.error or "").lower()

            sr_restart = prov.execute_action(DogfoodStep(id="s_restart", action="restart_application"), sc, {}, tmp_path, tmp_path, 10.0)
            assert sr_restart.verdict == DogfoodVerdict.BLOCKED

        # Even cleanup(close_owned_application=True) MUST detach, NEVER kill borrowed process
        res = prov.cleanup(tmp_path / "disp", remove_disposable=False, close_owned_application=True, terminate_descendants=True)
        assert res["cleanup_state"] == CleanupState.DETACHED.value
        assert res["detached_pids"] == [pid]
        assert res["owned_pids_terminated"] == []
        assert verify_process_liveness(pid, ctime) == "ALIVE_VERIFIED"
    finally:
        _kill_proc(proc)


# 5. PID reuse -> skipped safely, NEVER terminated
def test_05_pid_reuse_skipped_never_terminated():
    proc = _spawn_sleeper()
    try:
        pid = proc.pid
        real_ctime = get_process_creation_time(pid)
        fake_old_ctime = "1999-01-01T00:00:00+00:00"
        ident = OwnedProcessIdentity(pid=pid, creation_time=fake_old_ctime, role="root", ownership="UTAVO_CREATED", termination_authorized=True)
        res = terminate_owned_process_tree({pid: ident}, close_owned_application=True, terminate_descendants=True)
        assert pid in res["pid_reused_skipped"]
        assert pid not in res["owned_pids_terminated"]
        assert verify_process_liveness(pid, real_ctime) == "ALIVE_VERIFIED"
    finally:
        _kill_proc(proc)


# 6. Worker replacement / single-instance reused app -> REUSED_APPLICATION never terminated
def test_06_reused_application_never_terminated():
    proc = _spawn_sleeper()
    try:
        pid = proc.pid
        ctime = get_process_creation_time(pid)
        reused = OwnedProcessIdentity(
            pid=pid,
            creation_time=ctime,
            role="reused_window_owner",
            ownership=ProcessOwnershipKind.REUSED_APPLICATION.value,
            termination_authorized=False,
        )
        res = terminate_owned_process_tree({pid: reused}, close_owned_application=True, terminate_descendants=True)
        assert res["cleanup_state"] == CleanupState.DETACHED.value
        assert res["detached_pids"] == [pid]
        assert res["owned_pids_terminated"] == []
        assert verify_process_liveness(pid, ctime) == "ALIVE_VERIFIED"
    finally:
        _kill_proc(proc)


# 7. Daemon handoff -> daemon PID tracked separately from UI worker PID, neither killed when attached
def test_07_daemon_and_worker_handoff_tracked_separately(tmp_path: Path):
    daemon_p = _spawn_sleeper()
    worker_p = _spawn_sleeper()
    try:
        dpid, wpid = daemon_p.pid, worker_p.pid
        prov = WindowsDesktopProvider()
        prov.set_cleanup_policy(close_owned_application=False, terminate_descendants=False)
        sc = _base_scenario(close_owned=False, terminate_desc=False)
        with patch.object(WindowsDesktopProvider, "capabilities") as mcap, patch("utavo.dogfood.desktop_provider._run_uia_ps") as muia:
            mcap.return_value.available = True
            muia.return_value = {"ok": True, "windows": [{"hwnd": 12345, "title": "HUD", "pid": wpid}]}
            sr = prov.execute_action(
                DogfoodStep(id="s_att", action="attach_application", params={"pid": wpid, "daemon_pid": dpid}),
                sc, {}, tmp_path, tmp_path, 10.0,
            )
            assert sr.verdict == DogfoodVerdict.PASSED
            assert sr.observation["pid"] == wpid
            assert sr.observation["daemon_pid"] == dpid
            assert dpid in prov.get_attached_pids()
            assert wpid in prov.get_attached_pids()
            assert prov.get_owned_pids() == []

        res = prov.cleanup(tmp_path / "disp", remove_disposable=False, close_owned_application=True, terminate_descendants=True)
        assert sorted(res["detached_pids"]) == sorted([dpid, wpid])
        assert res["owned_pids_terminated"] == []
        assert verify_process_liveness(dpid, get_process_creation_time(dpid)) == "ALIVE_VERIFIED"
        assert verify_process_liveness(wpid, get_process_creation_time(wpid)) == "ALIVE_VERIFIED"
    finally:
        _kill_proc(daemon_p)
        _kill_proc(worker_p)


# 8. Timeout / crash reconciliation -> preserves kept-alive & attached processes without auto-killing or replaying
def test_08_timeout_reconciliation_preserves_keepalive_and_attached(tmp_path: Path):
    proc = _spawn_sleeper()
    try:
        pid = proc.pid
        ctime = get_process_creation_time(pid)
        store = DurableDogfoodStore(tmp_path / "recon.db")
        store.create_lifecycle(
            run_id="r-timeout-1",
            scenario_id="sc-t",
            evidence_dir=tmp_path / "ev",
            disposable_dir=tmp_path / "disp",
            worker_pid=99999999,  # dead worker
            worker_pid_creation_time="1999-01-01T00:00:00+00:00",
        )
        store.update_lifecycle(
            "r-timeout-1",
            lifecycle_state=RunLifecycleState.RUNNING,
            owned_pids=[pid],
            reconciliation={
                "close_owned_application": False,
                "owned_process_identities": [{"pid": pid, "creation_time": ctime, "ownership": "UTAVO_CREATED", "termination_authorized": True}],
                "attached_process_identities": [],
            },
        )
        rec = store.reconcile_interrupted_run("r-timeout-1")
        assert rec["reconciled"] is True
        assert rec["auto_replayed"] is False
        assert rec["cleanup_state"] == CleanupState.KEPT_ALIVE.value
        assert rec["kept_alive_pids"] == [pid]
        assert rec["residual_pids"] == []
        assert verify_process_liveness(pid, ctime) == "ALIVE_VERIFIED"
    finally:
        _kill_proc(proc)


# 9. Cancellation -> honors keep-alive / attached policy, NEVER kills kept-alive or attached processes
def test_09_cancellation_honors_keepalive_and_attached(tmp_path: Path):
    proc = _spawn_sleeper()
    try:
        pid = proc.pid
        ctime = get_process_creation_time(pid)
        prov = CliInteractionProvider()
        prov.set_cleanup_policy(close_owned_application=False, terminate_descendants=False)
        prov.attach(pid)
        prov.cancel()
        assert verify_process_liveness(pid, ctime) == "ALIVE_VERIFIED"
        assert prov._last_cleanup_result is not None
        assert prov._last_cleanup_result["cleanup_state"] == CleanupState.DETACHED.value
        assert prov._last_cleanup_result["owned_pids_terminated"] == []
    finally:
        _kill_proc(proc)


# 10. Cleanup failure -> residual PID produces CLEANUP_FAILED and verdict cleanup=VERIFIED_FAIL
def test_10_cleanup_failure_reports_failed_truthfully():
    ident = OwnedProcessIdentity(pid=55555, creation_time="2026-01-01T00:00:00+00:00", role="root", ownership="UTAVO_CREATED", termination_authorized=True)
    with patch("utavo.dogfood.process_tree.verify_process_liveness", return_value="ALIVE_VERIFIED"),          patch("utavo.dogfood.process_tree.snapshot_process_table", return_value={}),          patch("utavo.dogfood.process_tree._terminate_single_verified_process", return_value=("FAILED", "Access denied")):
        res = terminate_owned_process_tree({55555: ident}, close_owned_application=True, terminate_descendants=False, terminate_timeout_s=0.1)
    assert res["cleanup_state"] == CleanupState.CLEANUP_FAILED.value
    assert res["residual_pids"] == [55555]

    run = DogfoodRun(
        run_id="r-cln-fail", scenario_id="s", scenario_name="S", scenario_hash="h", target_product="P",
        provider_identity=ProviderIdentity(interaction_provider="desktop"),
        verdict=DogfoodVerdict.PASSED,
        evidence_dir="C:/tmp/ev",
        step_results=[StepResult(step_id="s1", action="observe_text", verdict=DogfoodVerdict.PASSED)],
        assertion_results=[AssertionResult(assertion_id="a1", type="ocr_text_contains", channel="independent", meaningful=True, verdict=DogfoodVerdict.PASSED)],
        cleanup_receipt=CleanupReceipt(attempted=True, succeeded=False, residual_pids=[55555], cleanup_state=CleanupState.CLEANUP_FAILED),
    )
    v = compute_four_dimension_verdict(run, audit_report={"complete": True, "status": "COMPLETE"})
    assert v.cleanup == DimensionVerdict.VERIFIED_FAIL
    assert v.overall_qualification_status == DimensionVerdict.VERIFIED_FAIL


# 11. Missing target provenance vs verified UIA target provenance
def test_11_uia_dispatch_provenance_truthful_and_verified(tmp_path: Path):
    prov = WindowsDesktopProvider()
    prov.active_backend = "uia"
    prov._window_hwnd = 9001
    prov._window_title = "MockHUD"
    prov._allowed_pids = [4242]
    prov._binding = ProcessIdentityBinding(pid=4242, executable_path=sys.executable, creation_time="2026-01-01T00:00:00+00:00", window_handle=9001, window_title="MockHUD")
    sc = _base_scenario()

    with patch.object(WindowsDesktopProvider, "capabilities") as mcap,          patch.object(WindowsDesktopProvider, "_verify_still_bound", return_value=None), \
         patch.object(WindowsDesktopProvider, "_preflight_input_containment", side_effect=lambda **kw: (True, None, None, {"authorized_target": {"allowed_pids": [4242], "hwnd": 9001}, "provenance_status": "PENDING"})),          patch("utavo.dogfood.desktop_provider._run_uia_ps") as muia,          patch("utavo.dogfood.desktop_provider.get_process_creation_time", return_value="2026-01-01T00:00:00+00:00"):
        mcap.return_value.available = True
        # Case 11a: Missing UIA target identity -> MUST report UNVERIFIED_DISPATCH_TARGET (never DISPATCHED_TO_AUTHORIZED_TARGET)
        muia.return_value = {"ok": True, "method": "InvokePattern", "dispatch_channel": "uia_pattern"}
        sr_unv = prov.execute_action(DogfoodStep(id="s_unv", action="activate_control", selector={"name": "Send"}), sc, {}, tmp_path, tmp_path, 10.0)
        p_unv = sr_unv.observation["input_dispatch_provenance"]
        assert p_unv["provenance_status"] == "UNKNOWN"
        assert p_unv["observable_outcome"] == "UNVERIFIED_DISPATCH_TARGET"
        assert p_unv.get("actual_dispatch_target") is None

        # Case 11b: Real UIA target PID + HWND -> VERIFIED + DISPATCHED_TO_AUTHORIZED_TARGET
        muia.return_value = {"ok": True, "method": "InvokePattern", "dispatch_channel": "uia_pattern", "uia_target_pid": 4242, "uia_target_hwnd": 9001}
        sr_ver = prov.execute_action(DogfoodStep(id="s_ver", action="activate_control", selector={"name": "Send"}), sc, {}, tmp_path, tmp_path, 10.0)
        p_ver = sr_ver.observation["input_dispatch_provenance"]
        assert p_ver["provenance_status"] == "VERIFIED"
        assert p_ver["observable_outcome"] == "DISPATCHED_TO_AUTHORIZED_TARGET"
        assert p_ver["actual_dispatch_target"]["pid"] == 4242
        assert p_ver["actual_dispatch_target"]["hwnd"] == 9001


# 12. Valid screenshot of failed product -> screenshot_valid alone MUST NOT produce operational VERIFIED_PASS
def test_12_valid_screenshot_alone_never_operational_verified_pass():
    run = DogfoodRun(
        run_id="r-shot-only", scenario_id="obj-c", scenario_name="OBJ-C", scenario_hash="h", target_product="AstraRun",
        provider_identity=ProviderIdentity(interaction_provider="desktop"),
        verdict=DogfoodVerdict.PASSED,
        evidence_dir="C:/tmp/ev",
        step_results=[StepResult(step_id="s1", action="capture_screenshot", verdict=DogfoodVerdict.PASSED)],
        assertion_results=[AssertionResult(assertion_id="a1", type="screenshot_valid", channel="independent", meaningful=True, verdict=DogfoodVerdict.PASSED)],
        cleanup_receipt=CleanupReceipt(attempted=True, succeeded=True, cleanup_state=CleanupState.DETACHED, detached_pids=[1234]),
    )
    v = compute_four_dimension_verdict(run, audit_report={"complete": True, "status": "COMPLETE"}, qualification_scope="operational")
    assert v.behavior == DimensionVerdict.INCONCLUSIVE
    assert v.cleanup == DimensionVerdict.VERIFIED_PASS
    assert v.overall_qualification_status == DimensionVerdict.INCONCLUSIVE


# 13. Empty UIA text with visible OCR -> OCR passes, UIA fails, never conflated
def test_13_empty_uia_with_visible_ocr_separated(tmp_path: Path):
    prov = CliInteractionProvider()
    prov._last_observation = {"visible_text": "", "ocr_text": "ANSWER: DEHRADUN_OK"}
    sc = _base_scenario()
    ar_ocr = evaluate_assertion(
        DogfoodAssertion(id="a_ocr", type="ocr_text_contains", expected="DEHRADUN_OK"),
        scenario=sc, provider=prov, step_results=[], variables={}, disposable_dir=tmp_path, before_snapshots={},
    )
    ar_uia = evaluate_assertion(
        DogfoodAssertion(id="a_uia", type="visible_text_contains", expected="DEHRADUN_OK"),
        scenario=sc, provider=prov, step_results=[], variables={}, disposable_dir=tmp_path, before_snapshots={},
    )
    assert ar_ocr.verdict == DogfoodVerdict.PASSED
    assert ar_uia.verdict == DogfoodVerdict.FAILED


# 14. Prompt text matching response assertion -> exclude_prompt_text blocks false positive
def test_14_prompt_echo_excluded_from_response_assertion(tmp_path: Path):
    prov = CliInteractionProvider()
    prompt_str = "Reply with ONLY the exact token: READY_ALPHA_99"
    # Case 14a: Screen only shows the echoed prompt (model failed/timed out!)
    prov._last_observation = {"ocr_text": f"User: {prompt_str}\nAssistant: [error]"}
    sc = _base_scenario()
    ar_false = evaluate_assertion(
        DogfoodAssertion(
            id="a_echo",
            type="ocr_text_contains",
            expected="READY_ALPHA_99",
            params={"exclude_prompt_text": prompt_str},
        ),
        scenario=sc, provider=prov, step_results=[], variables={}, disposable_dir=tmp_path, before_snapshots={},
    )
    assert ar_false.verdict == DogfoodVerdict.FAILED

    # Case 14b: Screen shows prompt AND genuine assistant response containing token
    prov._last_observation = {"ocr_text": f"User: {prompt_str}\nAssistant: READY_ALPHA_99"}
    ar_true = evaluate_assertion(
        DogfoodAssertion(
            id="a_real",
            type="ocr_text_contains",
            expected="READY_ALPHA_99",
            params={"exclude_prompt_text": prompt_str},
        ),
        scenario=sc, provider=prov, step_results=[], variables={}, disposable_dir=tmp_path, before_snapshots={},
    )
    assert ar_true.verdict == DogfoodVerdict.PASSED
