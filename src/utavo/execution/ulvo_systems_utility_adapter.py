"""Qualification adapter for system utilities and runtime orchestrators (`systems.utility`)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

from ..models.qualification import (
    ProductClassification,
    QualificationObservation,
    QualificationPlan,
    QualificationProvenance,
    QualificationRun,
    QualificationVerdict,
    RequirementResult,
    RequirementVerdict,
)
from ..models.testing import RuntimeIdentity
from .constants import DEFAULT_SEED, PROTOCOL_VERSION
from .qualification_evaluator import aggregate_qualification_verdict
from .systems_utility_reference import evaluate_systems_utility_observations
from .ulvo_runner import capture_source_identity, scoped_ulvo_session, ulvo_active_session_flags


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        handle = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return code.value == STILL_ACTIVE
            return False
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


class UlvoSystemsUtilityAdapter:
    """Runs system utility qualification checks inside a disposable working directory via ULVO."""

    def __init__(
        self,
        evidence_root: Path,
        ulvo_bin: Optional[str] = None,
        timeout_seconds: float = 15.0,
        seed: int = DEFAULT_SEED,
    ):
        self.evidence_root = evidence_root
        self.ulvo_bin = ulvo_bin
        self.timeout_seconds = timeout_seconds
        self.seed = seed

    def _run_ulvo(
        self,
        ulvo_exe: str,
        root_resolved: Path,
        cmd_template: List[str],
        work_dir: Path,
    ) -> Any:
        from ..models.policy import ExecutionPolicy
        from .process_control import run_bounded_command

        cmd = [str(arg).replace("{work_dir}", str(work_dir)) for arg in cmd_template]
        env = dict(os.environ)
        env["UTAVO_DISPOSABLE_DIR"] = str(work_dir)
        pol = ExecutionPolicy(
            timeout_seconds=self.timeout_seconds,
            max_stdout_bytes=262_144,
            max_stderr_bytes=262_144,
            allowed_working_dir=str(root_resolved),
            enforce_process_tree_cleanup=True,
        )
        from .ulvo_runner import ulvo_keep_env_flags

        bres = run_bounded_command(
            [ulvo_exe, "run", *ulvo_active_session_flags(root_resolved), *ulvo_keep_env_flags(root_resolved), str(root_resolved)] + cmd,
            cwd=root_resolved,
            policy=pol,
            env=env,
        )

        class _CompatProc:
            returncode = bres.exit_code
            stdout = bres.stdout
            stderr = bres.stderr
            timed_out = bres.timed_out
            stdout_truncated = bres.stdout_truncated
            stderr_truncated = bres.stderr_truncated

        return _CompatProc()

    def execute_plan(
        self,
        project_root: Path,
        classification: ProductClassification,
        plan: QualificationPlan,
        approved: bool = False,
        expected_plan_id: Optional[str] = None,
        project_name: Optional[str] = None,
    ) -> QualificationRun:
        run_id = uuid4()
        started_at = datetime.now()
        t0 = time.monotonic()
        ev_dir = self.evidence_root / f"qual_{run_id}"
        ev_dir.mkdir(parents=True, exist_ok=True)
        root_resolved = project_root.resolve()
        source_id = capture_source_identity(root_resolved)
        binding = (classification.contract or {}).get("utility_binding") or {}

        prov = QualificationProvenance(
            project_name=project_name,
            project_root=str(root_resolved),
            source_identity=source_id,
            classification={
                "domains": classification.domains,
                "categories": classification.categories,
                "capabilities": classification.capabilities,
                "profile_ids": classification.profile_ids,
            },
            profile_versions=dict(plan.profile_versions),
            qualification_scope=plan.qualification_scope,
            plan_id=plan.plan_id,
            seed=self.seed,
            adapter_name="ulvo_systems_utility",
            protocol_version=PROTOCOL_VERSION,
            binding_summary={"command": binding.get("command")},
            prerequisite_requirement_ids=list(plan.prerequisite_requirement_ids),
            resolved_requirements=[
                {"id": r.requirement_id, "version": r.requirement_version, "adapter": r.adapter_type}
                for r in plan.applicable_requirements
            ],
        )

        if not approved or (expected_plan_id and expected_plan_id != plan.plan_id):
            return QualificationRun(
                id=run_id,
                project_id=plan.project_id,
                plan_id=plan.plan_id,
                catalog_version=plan.catalog_version,
                catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids),
                verdict=QualificationVerdict.BLOCKED,
                approved=approved,
                started_at=started_at,
                finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                provenance=prov,
                evidence_dir=str(ev_dir),
                notes="Systems utility qualification blocked: explicit approval and exact plan_id required.",
            )

        ulvo_exe = self.ulvo_bin or shutil.which("ulvo")
        if not ulvo_exe:
            return QualificationRun(
                id=run_id,
                project_id=plan.project_id,
                plan_id=plan.plan_id,
                catalog_version=plan.catalog_version,
                catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids),
                verdict=QualificationVerdict.BLOCKED,
                approved=True,
                started_at=started_at,
                finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                provenance=prov,
                evidence_dir=str(ev_dir),
                notes="Blocked: ULVO CLI binary not found.",
            )

        valid_cmd: List[str] = list(binding.get("command") or [])
        invalid_cmd: List[str] = list(binding.get("invalid_command") or [])
        child_cmd: List[str] = list(binding.get("child_command") or valid_cmd)
        expected_rel = str(binding.get("expected_output", "output.txt"))
        child_pid_rel = str(binding.get("child_pid_file", "child.pid"))

        work_dir = (ev_dir / "disposable_work").resolve()
        work_dir.mkdir(parents=True, exist_ok=True)
        expected_out = (work_dir / expected_rel).resolve()
        if not expected_out.is_relative_to(work_dir):
            return QualificationRun(
                id=run_id,
                project_id=plan.project_id,
                plan_id=plan.plan_id,
                catalog_version=plan.catalog_version,
                catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids),
                verdict=QualificationVerdict.BLOCKED,
                approved=True,
                started_at=started_at,
                finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                provenance=prov,
                evidence_dir=str(ev_dir),
                notes="Blocked: expected_output path escapes disposable working directory.",
            )

        observations: List[QualificationObservation] = []
        results: List[RequirementResult] = []

        with scoped_ulvo_session(
            ulvo_bin=ulvo_exe,
            ulvo_env=None,
            project_root=root_resolved,
            evidence_dir=ev_dir,
            timeout_seconds=max(self.timeout_seconds * 2.0, 30.0),
        ):
            for r in plan.applicable_requirements:
                rt0 = time.monotonic()
                if r.adapter_type == "ulvo_runtime":
                    dur = (time.monotonic() - rt0) * 1000.0
                    results.append(
                        RequirementResult(
                            requirement_id=r.requirement_id,
                            requirement_version=r.requirement_version,
                            level=r.level,
                            mandatory=r.mandatory,
                            adapter_type=r.adapter_type,
                            check_kind=r.check_kind,
                            verdict=RequirementVerdict.PASSED,
                            exit_code=0,
                            duration_ms=dur,
                            message="ULVO runtime available for systems utility qualification.",
                        )
                    )
                    continue

                raw_obs: Dict[str, Any]
                if r.check_kind == "systems.disposable_fs_safety":
                    if expected_out.exists():
                        expected_out.unlink()
                    p = self._run_ulvo(ulvo_exe, root_resolved, valid_cmd, work_dir)
                    raw_obs = {
                        "exit_code": p.returncode,
                        "within_boundary": expected_out.is_relative_to(work_dir),
                        "output_exists": expected_out.is_file(),
                        "stdout": (p.stdout or "")[:1024],
                        "stderr": (p.stderr or "")[:1024],
                    }
                elif r.check_kind == "systems.deterministic_exit_codes":
                    pv = self._run_ulvo(ulvo_exe, root_resolved, valid_cmd, work_dir)
                    pi = self._run_ulvo(ulvo_exe, root_resolved, invalid_cmd, work_dir)
                    raw_obs = {
                        "valid_exit_code": pv.returncode,
                        "invalid_exit_code": pi.returncode,
                        "invalid_stderr": (pi.stderr or "")[:2048],
                    }
                elif r.check_kind == "systems.idempotent_repeat_execution":
                    p1 = self._run_ulvo(ulvo_exe, root_resolved, valid_cmd, work_dir)
                    d1 = (
                        hashlib.sha256(expected_out.read_bytes()).hexdigest()
                        if expected_out.is_file()
                        else hashlib.sha256((p1.stdout or "").encode("utf-8")).hexdigest()
                    )
                    p2 = self._run_ulvo(ulvo_exe, root_resolved, valid_cmd, work_dir)
                    d2 = (
                        hashlib.sha256(expected_out.read_bytes()).hexdigest()
                        if expected_out.is_file()
                        else hashlib.sha256((p2.stdout or "").encode("utf-8")).hexdigest()
                    )
                    raw_obs = {
                        "first_exit_code": p1.returncode,
                        "second_exit_code": p2.returncode,
                        "first_digest": d1,
                        "second_digest": d2,
                        "digests_match": d1 == d2,
                    }
                elif r.check_kind == "systems.owned_child_cleanup":
                    pid_file = (work_dir / child_pid_rel).resolve()
                    if pid_file.is_relative_to(work_dir) and pid_file.exists():
                        pid_file.unlink()
                    pc = self._run_ulvo(ulvo_exe, root_resolved, child_cmd, work_dir)
                    child_pid: Optional[int] = None
                    lingering = False
                    if pid_file.is_relative_to(work_dir) and pid_file.is_file():
                        try:
                            child_pid = int(pid_file.read_text(encoding="utf-8").strip())
                            lingering = _is_pid_alive(child_pid)
                        except (ValueError, OSError):
                            child_pid = None
                    raw_obs = {
                        "exit_code": pc.returncode,
                        "tracked_child_pid": child_pid,
                        "lingering_child_alive": lingering,
                    }
                else:
                    raw_obs = {"error": f"Unknown systems utility check_kind {r.check_kind!r}"}

                ev_file = ev_dir / f"{r.requirement_id.replace('.', '_')}_utility.json"
                ev_file.write_text(json.dumps(raw_obs, indent=2), encoding="utf-8")
                verdict, msg, details = evaluate_systems_utility_observations(r.check_kind, raw_obs)
                details = dict(details)
                details["cases_file"] = str(ev_file)
                dur = (time.monotonic() - rt0) * 1000.0
                observations.append(
                    QualificationObservation(
                        requirement_id=r.requirement_id,
                        requirement_version=r.requirement_version,
                        level=r.level,
                        mandatory=r.mandatory,
                        adapter_type=r.adapter_type,
                        check_kind=r.check_kind,
                        exit_code=0 if verdict == RequirementVerdict.PASSED else 1,
                        stdout_path=str(ev_file),
                        duration_ms=dur,
                        extra=raw_obs,
                    )
                )
                results.append(
                    RequirementResult(
                        requirement_id=r.requirement_id,
                        requirement_version=r.requirement_version,
                        level=r.level,
                        mandatory=r.mandatory,
                        adapter_type=r.adapter_type,
                        check_kind=r.check_kind,
                        verdict=verdict,
                        exit_code=0 if verdict == RequirementVerdict.PASSED else 1,
                        duration_ms=dur,
                        message=msg,
                        stdout_path=str(ev_file),
                        details=details,
                    )
                )

        agg = aggregate_qualification_verdict(results, plan.conflicts)
        qrun = QualificationRun(
            id=run_id,
            project_id=plan.project_id,
            plan_id=plan.plan_id,
            catalog_version=plan.catalog_version,
            catalog_hash=plan.catalog_hash,
            profile_ids=list(plan.resolved_profile_ids),
            verdict=agg,
            approved=True,
            started_at=started_at,
            finished_at=datetime.now(),
            duration_ms=(time.monotonic() - t0) * 1000.0,
            runtime_identity=RuntimeIdentity(working_dir=str(root_resolved)),
            provenance=prov,
            observations=observations,
            results=results,
            evidence_dir=str(ev_dir),
        )
        (ev_dir / "qualification_receipt.json").write_text(
            qrun.model_dump_json(indent=2), encoding="utf-8"
        )
        return qrun
