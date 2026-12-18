"""Phase 5: Process ownership, PID-reuse protection, grandchild cancellation, and liveness hardening tests (Scenarios A-J)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest import mock

import pytest

from utavo.persistence.database import Database
from utavo.release_qualification.profiles import build_standard_windows_x64_profile
from utavo.release_qualification.runner import ReleasePipelineService, terminate_verified_process_tree
from utavo.release_qualification.store import _probe_pid_info


def _make_profile(pid_name: str, cmd: list[str], timeout_s: float = 20.0) -> dict:
    prof = build_standard_windows_x64_profile("UTAVO-ProcTest", revision="v1.5.0-test")
    prof["id"] = pid_name
    prof["name"] = f"Process Ownership {pid_name}"
    prof["stages"] = [
        {
            "id": "s1",
            "kind": "unit_tests",
            "command": cmd,
            "timeout_seconds": timeout_s,
            "required": True,
        },
        {
            "id": "clean",
            "kind": "cleanup",
            "command": [sys.executable, "-c", "print('clean')"],
            "depends_on": ["s1"],
            "timeout_seconds": 10.0,
            "required": True,
        },
        {
            "id": "audit",
            "kind": "independent_audit",
            "depends_on": ["clean"],
            "timeout_seconds": 10.0,
            "required": True,
        },
    ]
    return prof


def _start_control_process() -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])


def test_scenario_a_normal_completion_and_cleanup_verification(tmp_path: Path) -> None:
    db = Database(tmp_path / "utavo.db")
    svc = ReleasePipelineService(db, evidence_root=tmp_path / "ev")
    prof = _make_profile("proc-a", [sys.executable, "-c", "print('ok-a')"])
    plan, _ = svc.resolve_and_save_plan(prof, working_dir=str(tmp_path))
    svc.approve_plan(plan.plan_id, approved_by="pytest")
    res = svc.execute_plan(plan.plan_id)
    assert res["status"] == "PASSED"
    assert res["cleanup_receipt"]["succeeded"] is True
    assert res["cleanup_receipt"]["residual_pids"] == []


def test_scenario_b_and_f_cancel_active_stage_and_control_survives(tmp_path: Path) -> None:
    db = Database(tmp_path / "utavo.db")
    svc = ReleasePipelineService(db, evidence_root=tmp_path / "ev")
    ctrl = _start_control_process()
    try:
        marker = tmp_path / "started_b.txt"
        cmd = [sys.executable, "-c", f"import pathlib, time; pathlib.Path({str(marker)!r}).write_text('up'); time.sleep(30)"]
        prof = _make_profile("proc-b", cmd, timeout_s=30.0)
        plan, _ = svc.resolve_and_save_plan(prof, working_dir=str(tmp_path))
        svc.approve_plan(plan.plan_id, approved_by="pytest")

        out = {}
        db_path = tmp_path / "utavo.db"
        ev_root = tmp_path / "ev"
        def _worker():
            w_svc = ReleasePipelineService(Database(db_path), evidence_root=ev_root)
            out["res"] = w_svc.execute_plan(plan.plan_id, run_id="RUN-PROC-B")

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        for _ in range(100):
            if marker.exists():
                break
            time.sleep(0.05)
        assert marker.exists(), "Stage did not start"
        cancel_res = svc.cancel_run("RUN-PROC-B")
        assert cancel_res["cancel_requested"] is True
        t.join(timeout=15)
        assert not t.is_alive()
        assert out["res"]["status"] == "CANCELLED"
        assert out["res"]["cleanup_receipt"]["succeeded"] is True
        # Scenario F: Independent unrelated control process MUST survive!
        assert ctrl.poll() is None, "Unrelated control process was killed!"
        assert _probe_pid_info(ctrl.pid)['state'] == 'ALIVE'
    finally:
        ctrl.terminate()
        ctrl.wait(timeout=5)


def test_scenario_c_cancel_nested_grandchild_process_tree(tmp_path: Path) -> None:
    db = Database(tmp_path / "utavo.db")
    svc = ReleasePipelineService(db, evidence_root=tmp_path / "ev")
    ctrl = _start_control_process()
    gc_pid_file = tmp_path / "gc_pid.txt"
    child_code = (
        f"import subprocess, sys, time, pathlib; "
        f"gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(45)']); "
        f"pathlib.Path({str(gc_pid_file)!r}).write_text(str(gc.pid)); "
        f"time.sleep(45)"
    )
    try:
        prof = _make_profile("proc-c", [sys.executable, "-c", child_code], timeout_s=30.0)
        plan, _ = svc.resolve_and_save_plan(prof, working_dir=str(tmp_path))
        svc.approve_plan(plan.plan_id, approved_by="pytest")
        out = {}
        db_path = tmp_path / "utavo.db"
        ev_root = tmp_path / "ev"
        def _worker_c():
            w_svc = ReleasePipelineService(Database(db_path), evidence_root=ev_root)
            out["res"] = w_svc.execute_plan(plan.plan_id, run_id="RUN-PROC-C")
        t = threading.Thread(target=_worker_c, daemon=True)
        t.start()
        for _ in range(120):
            if gc_pid_file.exists():
                break
            time.sleep(0.05)
        assert gc_pid_file.exists(), "Grandchild did not spawn"
        gc_pid = int(gc_pid_file.read_text().strip())
        assert _probe_pid_info(gc_pid)['state'] == 'ALIVE'

        svc.cancel_run("RUN-PROC-C")
        t.join(timeout=15)
        assert not t.is_alive()
        assert out["res"]["status"] == "CANCELLED"
        # Grandchild MUST be terminated!
        time.sleep(0.2)
        gc_probe = _probe_pid_info(gc_pid)
        assert gc_probe["state"] == "EXITED", f"Grandchild {gc_pid} leaked: {gc_probe}"
        # Control process MUST survive!
        assert ctrl.poll() is None
    finally:
        ctrl.terminate()
        ctrl.wait(timeout=5)


def test_scenario_d_pid_reuse_and_exe_mismatch_refuses_termination() -> None:
    ctrl = _start_control_process()
    try:
        info = _probe_pid_info(ctrl.pid)
        assert info["state"] == "ALIVE"
        # Wrong create_time (simulating PID reuse) -> MUST REFUSE to kill!
        res_ctime = terminate_verified_process_tree(
            ctrl.pid,
            expected_create_time=float(info["create_time"]) - 100.0,
            expected_exe=info["exe"],
            run_id="RUN-PROC-D1",
        )
        assert res_ctime["status"] == "REFUSED_IDENTITY_MISMATCH"
        assert res_ctime["terminated"] is False
        assert ctrl.poll() is None, "Process with mismatched create_time was killed!"

        # Wrong exe -> MUST REFUSE to kill!
        res_exe = terminate_verified_process_tree(
            ctrl.pid,
            expected_create_time=info["create_time"],
            expected_exe="totally_different_binary.exe",
            run_id="RUN-PROC-D2",
        )
        assert res_exe["status"] == "REFUSED_IDENTITY_MISMATCH"
        assert res_exe["terminated"] is False
        assert ctrl.poll() is None, "Process with mismatched exe was killed!"
    finally:
        ctrl.terminate()
        ctrl.wait(timeout=5)


def test_scenario_e_unknown_liveness_not_treated_as_exited(tmp_path: Path) -> None:
    ctrl = _start_control_process()
    try:
        # 1. Direct termination refusal when liveness is UNKNOWN
        with mock.patch("utavo.release_qualification.runner._probe_pid_info", return_value={
            "pid": ctrl.pid, "state": "UNKNOWN", "alive": False, "liveness_unknown": True,
            "create_time": None, "exe": None, "ppid": None, "pid_reused": False, "exe_mismatch": False,
            "identity_verified": False, "raw_status": "UNKNOWN",
        }):
            tres = terminate_verified_process_tree(ctrl.pid, run_id="RUN-PROC-E1")
            assert tres["status"] == "REFUSED_LIVENESS_UNKNOWN"
            assert tres["terminated"] is False
            assert tres["verified"] is False
            assert ctrl.pid in tres["residual_pids"]
            assert ctrl.poll() is None

        # 2. Store reconciliation MUST NOT treat UNKNOWN as EXITED
        db = Database(tmp_path / "utavo.db")
        svc = ReleasePipelineService(db, evidence_root=tmp_path / "ev")
        prof = _make_profile("proc-e", [sys.executable, "-c", "print('e')"])
        plan, _ = svc.resolve_and_save_plan(prof, working_dir=str(tmp_path))
        ev_dir = tmp_path / "ev" / "RUN-PROC-E2"
        ev_dir.mkdir(parents=True)
        svc.store.create_run(run_id="RUN-PROC-E2", plan=plan, evidence_dir=ev_dir)
        svc.store.update_run("RUN-PROC-E2", status="RUNNING")
        with db.connect() as conn:
            conn.execute("UPDATE release_runs SET worker_pid = ?, worker_create_time = ? WHERE run_id = ?", (ctrl.pid, 123.0, "RUN-PROC-E2"))

        with mock.patch("utavo.release_qualification.store._probe_pid_info", return_value={
            "pid": ctrl.pid, "state": "UNKNOWN", "alive": False, "liveness_unknown": True,
            "create_time": None, "exe": None, "ppid": None, "pid_reused": False, "exe_mismatch": False,
            "identity_verified": False, "raw_status": "UNKNOWN",
        }):
            rec = svc.store.reconcile_run("RUN-PROC-E2")
            assert rec["action"] == "LIVENESS_UNKNOWN_MANUAL_CHECK_REQUIRED"
            assert rec["status"] == "RECONCILIATION_REQUIRED"
            assert rec["liveness_unknown"] is True
            assert rec["replayed_side_effects"] is False
    finally:
        ctrl.terminate()
        ctrl.wait(timeout=5)


def test_scenario_g_timeout_cancellation_terminates_hanging_stage(tmp_path: Path) -> None:
    db = Database(tmp_path / "utavo.db")
    svc = ReleasePipelineService(db, evidence_root=tmp_path / "ev")
    prof = _make_profile("proc-g", [sys.executable, "-c", "import time; time.sleep(30)"], timeout_s=1.0)
    plan, _ = svc.resolve_and_save_plan(prof, working_dir=str(tmp_path))
    svc.approve_plan(plan.plan_id, approved_by="pytest")
    res = svc.execute_plan(plan.plan_id)
    assert res["status"] == "FAILED"
    assert res["stages"][0]["timed_out"] is True
    assert res["stages"][0]["status"] == "FAILED"
    assert res["cleanup_receipt"]["succeeded"] is True


def test_scenario_h_reattach_does_not_replay_side_effects(tmp_path: Path) -> None:
    db = Database(tmp_path / "utavo.db")
    svc = ReleasePipelineService(db, evidence_root=tmp_path / "ev")
    counter = tmp_path / "counter.txt"
    cmd = [sys.executable, "-c", f"import pathlib; p=pathlib.Path({str(counter)!r}); p.write_text(str(int(p.read_text())+1 if p.exists() else 1))"]
    prof = _make_profile("proc-h", cmd)
    plan, _ = svc.resolve_and_save_plan(prof, working_dir=str(tmp_path))
    svc.approve_plan(plan.plan_id, approved_by="pytest")
    res = svc.execute_plan(plan.plan_id, run_id="RUN-PROC-H")
    assert res["status"] == "PASSED"
    assert counter.read_text() == "1"

    reatt = svc.store.reattach_run("RUN-PROC-H")
    assert reatt["replayed_side_effects"] is False
    assert reatt["mode"] == "READ_ONLY_REATTACH"
    assert counter.read_text() == "1"


def test_scenario_i_conservative_reconciliation_dead_owner(tmp_path: Path) -> None:
    db = Database(tmp_path / "utavo.db")
    svc = ReleasePipelineService(db, evidence_root=tmp_path / "ev")
    prof = _make_profile("proc-i", [sys.executable, "-c", "print('i')"])
    plan, _ = svc.resolve_and_save_plan(prof, working_dir=str(tmp_path))
    ev_dir = tmp_path / "ev" / "RUN-PROC-I"
    ev_dir.mkdir(parents=True)
    svc.store.create_run(run_id="RUN-PROC-I", plan=plan, evidence_dir=ev_dir)
    # Use a definitely non-existent PID
    svc.store.update_run("RUN-PROC-I", status="RUNNING")
    with db.connect() as conn:
        conn.execute("UPDATE release_runs SET worker_pid = ?, worker_create_time = ? WHERE run_id = ?", (999999, 1.0, "RUN-PROC-I"))
    rec = svc.store.reconcile_run("RUN-PROC-I")
    assert rec["action"] == "RECONCILED_CONSERVATIVELY"
    assert rec["status"] == "INCONCLUSIVE"
    assert rec["replayed_side_effects"] is False


def test_scenario_j_idempotent_cancel_on_terminal_run(tmp_path: Path) -> None:
    db = Database(tmp_path / "utavo.db")
    svc = ReleasePipelineService(db, evidence_root=tmp_path / "ev")
    prof = _make_profile("proc-j", [sys.executable, "-c", "print('j')"])
    plan, _ = svc.resolve_and_save_plan(prof, working_dir=str(tmp_path))
    svc.approve_plan(plan.plan_id, approved_by="pytest")
    res = svc.execute_plan(plan.plan_id, run_id="RUN-PROC-J")
    assert res["status"] == "PASSED"

    c1 = svc.cancel_run("RUN-PROC-J")
    assert c1["already_terminal"] is True
    assert c1["cancel_requested"] is False
    assert c1["status"] == "PASSED"
