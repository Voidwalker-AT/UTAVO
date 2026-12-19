"""Round 8 regression tests for independent component review findings (U02-U05)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from utavo.dogfood import process_tree as pt
from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.models import (
    AssertionResult,
    CleanupReceipt,
    CleanupState,
    DogfoodRun,
    DogfoodVerdict,
    ProviderIdentity,
)
from utavo.dogfood.verdicts import DimensionVerdict, compute_four_dimension_verdict


def _mk_run(
    assertions=None,
    cleanup_receipt=None,
    evidence_dir="/tmp/ev",
    verdict=DogfoodVerdict.PASSED,
) -> DogfoodRun:
    return DogfoodRun(
        run_id="r8-run",
        scenario_id="r8-sc",
        scenario_name="R8 Test",
        scenario_hash="hash-r8",
        target_product="test-app",
        provider_identity=ProviderIdentity(interaction_provider="cli", execution_backend="cli"),
        verdict=verdict,
        evidence_dir=evidence_dir,
        assertion_results=assertions or [],
        cleanup_receipt=cleanup_receipt
        or CleanupReceipt(attempted=True, succeeded=True, cleanup_state=CleanupState.CLEANUP_CONFIRMED),
    )


def test_u02_reused_root_never_adopts_or_kills_unrelated_descendants():
    killed: list[int] = []
    fake_table = {
        101: {"pid": 101, "ppid": 1, "name": "reused.exe"},
        202: {"pid": 202, "ppid": 101, "name": "unrelated_child.exe"},
    }
    fake_ctimes = {101: "2026-12-19T10:00:00Z", 202: "2026-12-19T10:00:05Z"}

    def fake_live(pid: int, expected_creation_time=None):
        if pid in killed or pid not in fake_table:
            return "EXITED"
        if not expected_creation_time:
            return "UNKNOWN_IDENTITY"
        if fake_ctimes.get(pid) != expected_creation_time:
            return "PID_REUSED"
        return "ALIVE_VERIFIED"

    def fake_term(pid: int, expected_creation_time=None):
        st = fake_live(pid, expected_creation_time)
        if st == "ALIVE_VERIFIED":
            killed.append(pid)
            return "TERMINATED", None
        return ("SKIPPED_PID_REUSED" if st == "PID_REUSED" else "UNVERIFIED_IDENTITY"), None

    owned = {101: pt.OwnedProcessIdentity(pid=101, creation_time="2026-12-19T09:00:00Z", depth=0, role="root")}
    with (
        patch.object(pt, "snapshot_process_table", return_value=fake_table),
        patch.object(pt, "get_process_creation_time", side_effect=lambda p: fake_ctimes.get(p)),
        patch.object(pt, "verify_process_liveness", side_effect=fake_live),
        patch.object(pt, "_terminate_single_verified_process", side_effect=fake_term),
    ):
        res = pt.terminate_owned_process_tree(owned, graceful_wait_s=0.0, terminate_timeout_s=0.1)

    assert 202 not in killed
    assert 101 not in killed
    assert 101 in res["pid_reused_skipped"]


def test_u02_unknown_identity_and_snapshot_failure_fail_closed_unconfirmed():
    killed: list[int] = []
    fake_table = {303: {"pid": 303, "ppid": 1, "name": "unknown.exe"}}

    def fake_live(pid: int, expected_creation_time=None):
        if not expected_creation_time:
            return "UNKNOWN_IDENTITY"
        return "ALIVE_VERIFIED"

    owned = {303: pt.OwnedProcessIdentity(pid=303, creation_time=None, depth=0, role="root")}
    with (
        patch.object(pt, "snapshot_process_table", return_value=fake_table),
        patch.object(pt, "verify_process_liveness", side_effect=fake_live),
        patch.object(pt, "_terminate_single_verified_process", side_effect=lambda p, c: (killed.append(p), None)),
    ):
        res = pt.terminate_owned_process_tree(owned, graceful_wait_s=0.0, terminate_timeout_s=0.1)

    assert killed == []
    assert 303 in res["unverified_pids"]
    assert res["cleanup_state"] == "CLEANUP_UNCONFIRMED"

    # Snapshot failure on a verified alive root must not claim CLEANUP_CONFIRMED
    owned_v = {404: pt.OwnedProcessIdentity(pid=404, creation_time="2026-12-19T09:00:00Z", depth=0, role="root")}
    with (
        patch.object(pt, "snapshot_process_table", side_effect=RuntimeError("snapshot failed")),
        patch.object(pt, "verify_process_liveness", side_effect=["ALIVE_VERIFIED", "EXITED", "EXITED"]),
        patch.object(pt, "_terminate_single_verified_process", return_value=("ALREADY_EXITED", None)),
    ):
        res2 = pt.terminate_owned_process_tree(owned_v, graceful_wait_s=0.0, terminate_timeout_s=0.1)
    assert res2["cleanup_state"] == "CLEANUP_UNCONFIRMED"


def test_u02_real_disposable_owned_process_teardown():
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        ctime = pt.get_process_creation_time(proc.pid)
        assert ctime is not None
        owned = {proc.pid: pt.OwnedProcessIdentity(pid=proc.pid, creation_time=ctime, depth=0, role="root")}
        res = pt.terminate_owned_process_tree(owned, graceful_wait_s=0.0, terminate_timeout_s=2.0)
        assert res["cleanup_state"] == "CLEANUP_CONFIRMED"
        assert proc.pid in res["owned_pids_terminated"]
        assert res["residual_pids"] == []
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_u03_auditor_catches_contradictions_in_canonical_action_trace_and_step_files(tmp_path: Path):
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "scenario.json").write_text(json.dumps({
        "scenario_id": "sc1", "revision": "rev-1", "steps": [{"step_id": "s1", "action": "click"}]
    }), encoding="utf-8")
    (ev / "summary.json").write_text(json.dumps({"run_id": "run-1", "scenario_revision": "rev-1"}), encoding="utf-8")
    (ev / "timeline.json").write_text(json.dumps({"run_id": "run-1", "events": []}), encoding="utf-8")
    (ev / "provider_identity.json").write_text(json.dumps({"interaction_provider": "desktop", "execution_backend": "uia"}), encoding="utf-8")
    (ev / "process_observations.json").write_text(json.dumps({"snapshots": []}), encoding="utf-8")
    (ev / "cleanup_receipt.json").write_text(json.dumps({"succeeded": True, "cleanup_state": "CLEANUP_CONFIRMED", "residual_pids": [], "residual_paths": []}), encoding="utf-8")

    # Contradictory dispatch in action_trace.json + contradictory duplicate in steps/s1/action.json
    bad_trace = [{
        "step_id": "s1",
        "action": "click",
        "verdict": "PASSED",
        "observation": {
            "input_dispatch_provenance": {
                "authorized_target": {"pid": 100, "allowed_pids": [100], "hwnd": 555, "creation_time": "2026-12-19T09:00:00Z"},
                "actual_dispatch_target": {"pid": 999, "hwnd": 888},
                "focus_loss_event": True,
                "dispatch_timestamp_utc": "2026-12-19T09:00:02Z",
                "completion_timestamp_utc": "2026-12-19T09:00:01Z",
            }
        },
    }]
    (ev / "action_trace.json").write_text(json.dumps(bad_trace), encoding="utf-8")
    sdir = ev / "steps" / "s1"
    sdir.mkdir(parents=True)
    (sdir / "action.json").write_text(json.dumps({
        "step_id": "s1",
        "action": "click",
        "verdict": "PASSED",
        "run_id": "wrong-run-id",
        "observation": {
            "input_dispatch_provenance": {
                "authorized_target": {"pid": 100, "allowed_pids": [100], "hwnd": 555},
                "actual_dispatch_target": {"pid": 100, "hwnd": 555},
            }
        },
    }), encoding="utf-8")

    audit = audit_run_evidence(ev)
    assert audit["complete"] is False
    codes = {i["code"] for i in audit["issues"]}
    assert "unauthorized_dispatch_target" in codes
    assert "unauthorized_dispatch_hwnd" in codes
    assert "passed_despite_focus_loss" in codes
    assert "invalid_provenance_timestamps" in codes
    assert "contradictory_action_records" in codes
    assert "mismatched_run_identity" in codes


def test_u05_false_green_paths_closed():
    audit_ok = {"complete": True, "status": "COMPLETE"}

    # A: Untagged file_exists must NOT establish terminal_output
    r_a = _mk_run([AssertionResult(assertion_id="a1", channel="filesystem", type="file_exists", meaningful=True, verdict=DogfoodVerdict.PASSED)])
    v_a = compute_four_dimension_verdict(r_a, audit_report=audit_ok, qualification_scope="operational", claimed_capabilities=["terminal_output"])
    assert v_a.overall_qualification_status == DimensionVerdict.INCONCLUSIVE

    # B: evidence_dir without audit_report must NOT produce VERIFIED_PASS
    r_b = _mk_run([AssertionResult(assertion_id="a1", channel="cli", type="cli_stdout", meaningful=True, verdict=DogfoodVerdict.PASSED, capability="cli_exec")])
    v_b = compute_four_dimension_verdict(r_b, audit_report=None, qualification_scope="operational", claimed_capabilities=["cli_exec"])
    assert v_b.evidence == DimensionVerdict.INCONCLUSIVE
    assert v_b.overall_qualification_status == DimensionVerdict.INCONCLUSIVE

    # C: Pending/unattempted/unverified cleanup must NOT produce VERIFIED_PASS
    r_c = _mk_run(
        [AssertionResult(assertion_id="a1", channel="cli", type="cli_stdout", meaningful=True, verdict=DogfoodVerdict.PASSED, capability="cli_exec")],
        cleanup_receipt=CleanupReceipt(attempted=False, succeeded=True, unverified_pids=[123], cleanup_state=CleanupState.PENDING),
    )
    v_c = compute_four_dimension_verdict(r_c, audit_report=audit_ok, qualification_scope="operational", claimed_capabilities=["cli_exec"])
    assert v_c.cleanup == DimensionVerdict.INCONCLUSIVE
    assert v_c.overall_qualification_status == DimensionVerdict.INCONCLUSIVE

    # D: observation_only must NOT produce operational VERIFIED_PASS
    v_obs = compute_four_dimension_verdict(r_b, audit_report=audit_ok, session_mode="observation_only")
    assert v_obs.overall_qualification_status == DimensionVerdict.INCONCLUSIVE
