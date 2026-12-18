"""UTAVO v1.5.0 Phases 1-6 ? Real Operational Release Pipeline Execution, Durable Recovery, Disk Auditor & Authority Tests."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from utavo.cli.main import app
from utavo.gateway.service import AgentGateway
from utavo.mcp.server import UtavoMcpServer
from utavo.persistence.database import Database
from utavo.release_qualification import (
    PlanState,
    ReleasePipelineService,
    approve_execution_plan,
    audit_release_run_from_disk,
    build_standard_windows_x64_profile,
    resolve_execution_plan,
    verify_plan_approval,
)


def _make_disposable_project(root: Path, *, fail_test: bool = False, skip_all: bool = False, produce_artifact: bool = True, version: str = "1.2.3") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "build_tool.py").write_text(
        f"""from pathlib import Path
import sys
dist = Path("dist")
dist.mkdir(exist_ok=True)
if {produce_artifact!r}:
    # Minimal valid PE x64 header + version tag
    hdr = bytearray(128)
    hdr[0:2] = b"MZ"
    hdr[0x3C:0x40] = (64).to_bytes(4, "little")
    hdr[64:68] = b"PE" + bytes(2)
    hdr[68:70] = (0x8664).to_bytes(2, "little")
    (dist / "demo_app.exe").write_bytes(bytes(hdr) + b"VERSION={version}")
print("BUILT version={version}")
""",
        encoding="utf-8",
    )
    (root / "run_tests.py").write_text(
        f"""import sys
if {skip_all!r}:
    print("0 passed, 5 skipped in 0.01s")
    sys.exit(0)
if {fail_test!r}:
    print("0 passed, 1 failed in 0.01s")
    sys.exit(1)
print("4 passed, 0 failed in 0.01s")
""",
        encoding="utf-8",
    )
    (root / "smoke.py").write_text(
        f"""from pathlib import Path
data = Path("dist/demo_app.exe").read_bytes()
assert b"VERSION={version}" in data
print("SMOKE_OK version={version}")
""",
        encoding="utf-8",
    )
    return root


def _build_profile_for_project(proj: Path, *, expected_arch: str = "x64", expected_version: str = "1.2.3"):
    py = sys.executable
    return {
        "schema_version": 1,
        "id": "demo-win-x64",
        "name": "Demo Windows x64 Release",
        "target_project": "DemoApp",
        "target_revision": "rev-001",
        "platform": "windows",
        "architecture": "x86_64",
        "execution_environment": "WINDOWS_NATIVE",
        "stages": [
            {"id": "build", "kind": "build", "command": [py, "build_tool.py"], "depends_on": []},
            {"id": "unit_tests", "kind": "unit_tests", "command": [py, "run_tests.py"], "depends_on": ["build"]},
            {"id": "smoke", "kind": "integration_tests", "command": [py, "smoke.py"], "depends_on": ["unit_tests"]},
            {"id": "cleanup", "kind": "cleanup", "depends_on": ["smoke"]},
            {"id": "audit", "kind": "independent_audit", "depends_on": ["cleanup"]},
        ],
    }, {
        "build": {
            "expected_artifacts": [{"id": "demo_exe", "path_pattern": "dist/demo_app.exe"}],
            "assertions": [{"name": "check_arch", "type": "artifact_arch", "artifact_id": "demo_exe", "expected": expected_arch}],
        },
        "unit_tests": {
            "assertions": [{"name": "min_tests", "type": "min_passed_tests", "min": 1}],
        },
        "smoke": {
            "assertions": [{"name": "smoke_ver", "type": "artifact_version", "expected": f"SMOKE_OK version={expected_version}"}],
        },
    }


# ---------------------------------------------------------------------------
# Phase 1: Executable Plan Resolution & Cryptographic Approval Controls
# ---------------------------------------------------------------------------

def test_p1_plan_resolution_and_approval_invalidation(tmp_path: Path):
    # Template with command=None must be rejected as non-executable
    tmpl = build_standard_windows_x64_profile("UTAVO", revision="v1.5.0")
    plan_none, rep_none = resolve_execution_plan(tmpl, working_dir=str(tmp_path))
    assert plan_none is None
    assert rep_none["valid"] is False
    assert any(i["code"] == "missing_required_command" for i in rep_none["issues"])

    # Unknown adapter & unsupported mandatory stage rejected
    proj = _make_disposable_project(tmp_path / "p1")
    prof, ov = _build_profile_for_project(proj)
    _, rep_bad_ad = resolve_execution_plan(prof, working_dir=str(proj), stage_overrides={"build": {"adapter": "magic_shell"}})
    assert rep_bad_ad["valid"] is False
    assert any(i["code"] == "unknown_adapter" for i in rep_bad_ad["issues"])

    _, rep_unsup = resolve_execution_plan(prof, working_dir=str(proj), stage_overrides={"build": {"unsupported": True}})
    assert rep_unsup["valid"] is False
    assert any(i["code"] == "unsupported_mandatory_stage" for i in rep_unsup["issues"])

    # Valid resolution + approval + mutation invalidation
    plan, rep = resolve_execution_plan(prof, working_dir=str(proj), stage_overrides=ov)
    assert rep["valid"] is True and plan is not None
    assert plan.state == PlanState.RESOLVED_EXECUTION_PLAN

    plan, appr = approve_execution_plan(plan, approved_by="operator")
    assert plan.state == PlanState.APPROVED_EXECUTION_PLAN
    assert verify_plan_approval(plan, appr)["approved"] is True

    # Mutating command invalidates approval
    plan_cmd = plan.model_copy(deep=True)
    plan_cmd.stages[0].command.append("--tampered")
    assert verify_plan_approval(plan_cmd, appr)["approved"] is False

    # Mutating target_revision invalidates approval
    plan_rev = plan.model_copy(deep=True)
    plan_rev.target_revision = "rev-002"
    assert verify_plan_approval(plan_rev, appr)["approved"] is False

    # Mutating execution_environment invalidates approval
    plan_env = plan.model_copy(deep=True)
    plan_env.execution_environment = "WSL_LINUX"
    assert verify_plan_approval(plan_env, appr)["approved"] is False


# ---------------------------------------------------------------------------
# Phase 2 & 6: Real End-to-End Pipeline Execution + Failure Variants
# ---------------------------------------------------------------------------

def test_p2_p6_live_windows_pipeline_pass_and_real_failure_variants(tmp_path: Path):
    db = Database(tmp_path / "utavo.db")
    svc = ReleasePipelineService(db, evidence_root=tmp_path / "evidence")

    # 1. Passing real reference project
    proj = _make_disposable_project(tmp_path / "proj_ok")
    prof, ov = _build_profile_for_project(proj)
    plan, _ = svc.resolve_and_save_plan(prof, working_dir=str(proj), stage_overrides=ov)
    assert plan is not None

    # Unapproved execution MUST fail
    with pytest.raises(PermissionError):
        svc.execute_plan(plan.plan_id)

    svc.approve_plan(plan.plan_id, approved_by="operator", notes="Phase 2 test")
    res = svc.execute_plan(plan.plan_id)
    assert res["status"] == "PASSED"
    assert res["audit"]["audit_verdict"] == "VERIFIED_PASS"
    assert res["audit"]["verdicts"] == {
        "behavior": "VERIFIED_PASS",
        "environment": "VERIFIED_PASS",
        "evidence": "VERIFIED_PASS",
        "cleanup": "VERIFIED_PASS",
    }
    # Verify Flight Recorder events persisted
    tl = svc.store.get_timeline(res["run_id"])
    ev_types = {e["event_type"] for e in tl}
    assert {"COMMAND_DISPATCHED", "PROCESS_OBSERVED", "COMMAND_COMPLETED", "ARTIFACT_PRODUCED", "ARTIFACT_VERIFIED", "BEHAVIOR_VERIFIED", "CLEANUP_CONFIRMED"} <= ev_types

    # 2. Exit 0 without producing artifact MUST FAIL and block dependent stages
    proj_no_art = _make_disposable_project(tmp_path / "proj_no_art", produce_artifact=False)
    prof2, ov2 = _build_profile_for_project(proj_no_art)
    p2, _ = svc.resolve_and_save_plan(prof2, working_dir=str(proj_no_art), stage_overrides=ov2)
    svc.approve_plan(p2.plan_id, approved_by="operator")
    r2 = svc.execute_plan(p2.plan_id)
    assert r2["status"] == "FAILED"
    assert r2["stages"][0]["status"] == "FAILED"
    assert r2["stages"][1]["status"] == "BLOCKED"

    # 3. Skipped-only test suite MUST FAIL
    proj_skip = _make_disposable_project(tmp_path / "proj_skip", skip_all=True)
    prof3, ov3 = _build_profile_for_project(proj_skip)
    p3, _ = svc.resolve_and_save_plan(prof3, working_dir=str(proj_skip), stage_overrides=ov3)
    svc.approve_plan(p3.plan_id, approved_by="operator")
    r3 = svc.execute_plan(p3.plan_id)
    assert r3["status"] == "FAILED"
    assert r3["stages"][1]["status"] == "FAILED"

    # 4. Wrong architecture assertion (expect arm64 when binary is x64) MUST FAIL
    proj_arch = _make_disposable_project(tmp_path / "proj_arch")
    prof4, ov4 = _build_profile_for_project(proj_arch, expected_arch="arm64")
    p4, _ = svc.resolve_and_save_plan(prof4, working_dir=str(proj_arch), stage_overrides=ov4)
    svc.approve_plan(p4.plan_id, approved_by="operator")
    r4 = svc.execute_plan(p4.plan_id)
    assert r4["status"] == "FAILED"

    # 5. Stale artifact from earlier build (mtime in the past, build does not recreate) MUST FAIL
    proj_stale = _make_disposable_project(tmp_path / "proj_stale", produce_artifact=False)
    (proj_stale / "dist").mkdir(exist_ok=True)
    stale_exe = proj_stale / "dist" / "demo_app.exe"
    stale_exe.write_bytes(b"MZ" + b"\x00" * 100)
    old_t = time.time() - 3600
    os.utime(stale_exe, (old_t, old_t))
    prof5, ov5 = _build_profile_for_project(proj_stale)
    p5, _ = svc.resolve_and_save_plan(prof5, working_dir=str(proj_stale), stage_overrides=ov5)
    svc.approve_plan(p5.plan_id, approved_by="operator")
    r5 = svc.execute_plan(p5.plan_id)
    assert r5["status"] == "FAILED"


# ---------------------------------------------------------------------------
# Phase 3: Durable Execution, Real Cancellation & Conservative Reconciliation
# ---------------------------------------------------------------------------

def test_p3_live_cancellation_and_conservative_reconciliation(tmp_path: Path):
    db = Database(tmp_path / "cancel.db")
    svc = ReleasePipelineService(db, evidence_root=tmp_path / "ev_cancel")
    prof = {
        "schema_version": 1,
        "id": "sleep-plan",
        "name": "Cancel Test",
        "target_project": "SleepDemo",
        "target_revision": "rev-sleep",
        "platform": "windows",
        "architecture": "x86_64",
        "execution_environment": "WINDOWS_NATIVE",
        "stages": [
            {"id": "long_step", "kind": "build", "command": [sys.executable, "-c", "import time; time.sleep(30)"], "depends_on": []},
            {"id": "cleanup", "kind": "cleanup", "depends_on": ["long_step"]},
            {"id": "audit", "kind": "independent_audit", "depends_on": ["cleanup"]},
        ],
    }
    plan, _ = svc.resolve_and_save_plan(prof, working_dir=str(tmp_path))
    svc.approve_plan(plan.plan_id, approved_by="operator")

    rid = "rprun_cancel_test"
    def trigger_cancel():
        time.sleep(0.5)
        svc.cancel_run(rid)

    t = threading.Thread(target=trigger_cancel, daemon=True)
    t.start()
    t0 = time.monotonic()
    res = svc.execute_plan(plan.plan_id, run_id=rid)
    elapsed = time.monotonic() - t0
    t.join(timeout=3.0)

    assert res["status"] == "CANCELLED"
    assert elapsed < 10.0
    assert res["cleanup_receipt"]["succeeded"] is True
    assert res["cleanup_receipt"]["residual_pids"] == []

    # Simulate interrupted/orphaned run (dead PID) -> reconcile conservatively without replay
    orphan_id = "rprun_orphan_01"
    svc.store.create_run(run_id=orphan_id, plan=plan, evidence_dir=tmp_path / "ev_orphan")
    with db.connect() as conn:
        conn.execute("UPDATE release_runs SET status = 'RUNNING', worker_pid = 999999, worker_create_time = 1.0 WHERE run_id = ?", (orphan_id,))
    active = svc.store.list_active_runs()
    assert any(r["run_id"] == orphan_id for r in active)
    reatt = svc.store.reattach_run(orphan_id)
    assert reatt["replayed_side_effects"] is False
    rec = svc.store.reconcile_run(orphan_id)
    assert rec["status"] == "INCONCLUSIVE"
    assert rec["replayed_side_effects"] is False


# ---------------------------------------------------------------------------
# Phase 4: Independent Disk Auditor Corruption Controls
# ---------------------------------------------------------------------------

def test_p4_disk_auditor_catches_tampering_and_corruption(tmp_path: Path):
    db = Database(tmp_path / "audit.db")
    svc = ReleasePipelineService(db, evidence_root=tmp_path / "ev_audit")
    proj = _make_disposable_project(tmp_path / "proj_audit")
    prof, ov = _build_profile_for_project(proj)
    plan, _ = svc.resolve_and_save_plan(prof, working_dir=str(proj), stage_overrides=ov)
    svc.approve_plan(plan.plan_id, approved_by="operator")
    res = svc.execute_plan(plan.plan_id)
    ev_dir = Path(res["evidence_dir"])
    assert audit_release_run_from_disk(ev_dir)["audit_verdict"] == "VERIFIED_PASS"

    # Tamper 1: corrupt artifact bytes on disk -> incorrect_artifact_hash
    exe = proj / "dist" / "demo_app.exe"
    exe.write_bytes(b"TAMPERED")
    a1 = audit_release_run_from_disk(ev_dir)
    assert a1["audit_verdict"] == "VERIFIED_FAIL"
    assert any(v["code"] == "incorrect_artifact_hash" for v in a1["violations"])

    # Tamper 2: claim external certification without receipt & remove cleanup receipt
    rp = ev_dir / "run_receipt.json"
    data = json.loads(rp.read_text(encoding="utf-8"))
    data["cleanup_receipt"] = None
    data["external_certification"] = {"claimed_certified": True}
    rp.write_text(json.dumps(data), encoding="utf-8")
    a2 = audit_release_run_from_disk(ev_dir)
    codes = {v["code"] for v in a2["violations"]}
    assert "missing_cleanup_receipt" in codes
    assert "missing_external_verification_receipt" in codes


# ---------------------------------------------------------------------------
# Phase 5: CLI + MCP + AgentGateway Parity & Read-Only MCP Authority Enforcement
# ---------------------------------------------------------------------------

def test_p5_authority_enforcement_and_full_cli_mcp_parity(tmp_path: Path):
    db_path = tmp_path / "p5.db"
    db = Database(db_path)
    gw = AgentGateway(db)
    mcp_ro = UtavoMcpServer(gw, allow_execution=False)
    mcp_rw = UtavoMcpServer(gw, allow_execution=True)

    proj = _make_disposable_project(tmp_path / "proj_p5")
    prof, ov = _build_profile_for_project(proj)

    # Read-only MCP MUST block execution/mutating release tools
    ro_res = mcp_ro.call_tool("release_resolve_plan", {"profile": prof, "working_dir": str(proj), "stage_overrides": ov})
    assert ro_res.get("isError") is True

    # Execution-enabled MCP resolves, preflights, blocks unapproved run, approves, runs, audits, exports
    r_plan = mcp_rw.call_tool("release_resolve_plan", {"profile": prof, "working_dir": str(proj), "stage_overrides": ov})
    assert r_plan.get("isError") is not True
    plan_id = json.loads(r_plan["content"][0]["text"])["result"]["plan_id"]

    # Unapproved run via MCP MUST be denied
    r_unappr = mcp_rw.call_tool("release_run_plan", {"plan_id": plan_id})
    assert r_unappr.get("isError") is True

    # Read-only MCP CAN inspect preflight & show_plan
    assert mcp_ro.call_tool("release_preflight_plan", {"plan_id": plan_id}).get("isError") is not True
    assert mcp_ro.call_tool("release_show_plan", {"plan_id": plan_id}).get("isError") is not True

    # Approve and execute via CLI
    runner = CliRunner()
    c_ap = runner.invoke(app, ["--db-path", str(db_path), "release-qual", "approve-plan", plan_id, "--approved-by", "operator"])
    assert c_ap.exit_code == 0, c_ap.output
    c_run = runner.invoke(app, ["--db-path", str(db_path), "release-qual", "run", plan_id])
    assert c_run.exit_code == 0, c_run.output
    run_id = json.loads(c_run.output)["run_id"]

    # Read-only MCP CAN inspect status, timeline, audit
    assert mcp_ro.call_tool("release_run_status", {"run_id": run_id}).get("isError") is not True
    assert mcp_ro.call_tool("release_get_timeline", {"run_id": run_id}).get("isError") is not True
    assert mcp_ro.call_tool("release_audit_run", {"run_id": run_id}).get("isError") is not True

    # Export evidence via CLI
    out_zip = tmp_path / "exported_run.zip"
    c_exp = runner.invoke(app, ["--db-path", str(db_path), "release-qual", "export-evidence", run_id, "--output", str(out_zip)])
    assert c_exp.exit_code == 0, c_exp.output
    assert out_zip.exists()
