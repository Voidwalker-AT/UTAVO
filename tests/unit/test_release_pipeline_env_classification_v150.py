"""Phase 1 ? Environment vs Target Application Verdict Classification Controls."""

from __future__ import annotations

import sys
from pathlib import Path

from utavo.persistence.database import Database
from utavo.release_qualification.profiles import PipelineStage, ReleaseQualificationProfile
from utavo.release_qualification.runner import ReleasePipelineService, classify_environment_failure


def _single_stage_run(tmp_path: Path, stage_id: str, cmd: list[str], *, adapter: str = "command", timeout: int = 15):
    db = Database(tmp_path / f"{stage_id}.db")
    svc = ReleasePipelineService(db, evidence_root=tmp_path / f"ev_{stage_id}")
    prof = ReleaseQualificationProfile(
        schema_version=1,
        id=f"env_cls_{stage_id}",
        name=f"Env Classification {stage_id}",
        target_project="EnvClsTest",
        target_revision="rev-p1",
        platform="windows",
        architecture="x86_64",
        stages=[
            PipelineStage(id=stage_id, kind="integration_tests", timeout_seconds=timeout),
            PipelineStage(id="cleanup", kind="cleanup", depends_on=[stage_id]),
            PipelineStage(id="audit", kind="independent_audit", depends_on=["cleanup"]),
        ],
    ).model_dump(mode="json")
    plan, errs = svc.resolve_and_save_plan(
        prof,
        working_dir=str(tmp_path),
        stage_overrides={stage_id: {"adapter": adapter, "command": cmd}},
    )
    assert plan is not None, errs
    svc.approve_plan(plan.plan_id, approved_by="tester")
    return svc.execute_plan(plan.plan_id)


def test_classifier_distinguishes_all_eight_environment_and_target_controls():
    # 1. Missing WSL distribution
    c1 = classify_environment_failure(
        adapter="wsl_command", actual_cmd=["wsl.exe", "--", "uname"], exit_code=1,
        stdout_bytes="There is no distribution with the supplied name.\r\nError code: Wsl/Service/WSL_E_DISTRO_NOT_FOUND".encode("utf-16-le"),
    )
    assert c1["failure_domain"] == "ENVIRONMENT" and c1["environment_error_code"] == "wsl_distro_missing"

    # 2. Missing WSL virtual disk
    c2 = classify_environment_failure(
        adapter="wsl_command", actual_cmd=["wsl.exe", "--", "uname"], exit_code=-1,
        stdout_bytes="Failed to attach disk 'E:\\WSL\\ext4.vhdx' to WSL2\r\nWsl/Service/CreateInstance/MountDisk/ERROR_PATH_NOT_FOUND".encode("utf-16-le"),
    )
    assert c2["failure_domain"] == "ENVIRONMENT" and c2["environment_error_code"] == "wsl_disk_missing"

    # 3. Docker daemon unavailable
    c3 = classify_environment_failure(
        adapter="command", actual_cmd=["docker", "run", "ubuntu"], exit_code=1,
        stderr_bytes=b"failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine",
    )
    assert c3["failure_domain"] == "ENVIRONMENT" and c3["environment_error_code"] == "docker_daemon_unavailable"

    # 4. Missing executable
    c4 = classify_environment_failure(
        adapter="command", actual_cmd=["nonexistent_bin_xyz_999"], exit_code=-1,
        spawn_error=FileNotFoundError("not found"),
    )
    assert c4["failure_domain"] == "ENVIRONMENT" and c4["environment_error_code"] == "executable_not_found"

    # 5. Runtime startup failure
    c5 = classify_environment_failure(
        adapter="command", actual_cmd=["custom_runtime"], exit_code=1,
        stderr_bytes=b"ERROR: failed to initialize runtime environment",
    )
    assert c5["failure_domain"] == "ENVIRONMENT" and c5["environment_error_code"] == "runtime_startup_failure"

    # 6. Interrupted environment initialization
    c6 = classify_environment_failure(
        adapter="wsl_command", actual_cmd=["wsl.exe", "--", "uname"], exit_code=-9,
        timed_out=True,
    )
    assert c6["failure_domain"] == "ENVIRONMENT" and c6["environment_error_code"] == "environment_init_interrupted"

    # 7. Actual target test failure -> TARGET_APPLICATION
    c7 = classify_environment_failure(
        adapter="command", actual_cmd=[sys.executable, "-m", "pytest"], exit_code=1,
        stdout_bytes=b"1 failed, 3 passed in 0.12s",
    )
    assert c7["failure_domain"] == "TARGET_APPLICATION" and c7["environment_error_code"] is None

    # 8. Actual compilation failure -> TARGET_APPLICATION
    c8 = classify_environment_failure(
        adapter="command", actual_cmd=["rustc", "main.rs"], exit_code=1,
        stderr_bytes=b"error[E0425]: cannot find value `x` in this scope",
    )
    assert c8["failure_domain"] == "TARGET_APPLICATION" and c8["environment_error_code"] is None


def test_end_to_end_pipeline_verdicts_separate_env_blocked_from_target_failure(tmp_path: Path):
    # A. Runtime startup failure -> Environment=BLOCKED_ENVIRONMENT, Behavior=NOT_EXECUTED, Evidence=VERIFIED_PASS, Cleanup=VERIFIED_PASS
    res_env = _single_stage_run(tmp_path, "runtime_startup", [sys.executable, "-c", "import sys; sys.stderr.write('ERROR: failed to initialize runtime environment\n'); sys.exit(1)"])
    assert res_env["status"] == "BLOCKED_ENVIRONMENT"
    assert res_env["audit"]["audit_verdict"] == "BLOCKED_ENVIRONMENT"
    assert res_env["audit"]["verdicts"] == {
        "behavior": "NOT_EXECUTED",
        "environment": "BLOCKED_ENVIRONMENT",
        "evidence": "VERIFIED_PASS",
        "cleanup": "VERIFIED_PASS",
    }

    # B. Actual target test failure -> Behavior=VERIFIED_FAIL, Environment=VERIFIED_PASS, Evidence=VERIFIED_PASS, Cleanup=VERIFIED_PASS
    res_tgt = _single_stage_run(tmp_path, "target_fail", [sys.executable, "-c", "import sys; print('1 failed'); sys.exit(1)"])
    assert res_tgt["status"] == "FAILED"
    assert res_tgt["audit"]["audit_verdict"] == "VERIFIED_FAIL"
    assert res_tgt["audit"]["verdicts"] == {
        "behavior": "VERIFIED_FAIL",
        "environment": "VERIFIED_PASS",
        "evidence": "VERIFIED_PASS",
        "cleanup": "VERIFIED_PASS",
    }
