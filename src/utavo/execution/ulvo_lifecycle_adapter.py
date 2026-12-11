"""Reusable lifecycle qualification adapter (setup -> start -> readiness -> observe -> teardown -> verify cleanup)."""

from __future__ import annotations

import json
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
from .lifecycle_reference import evaluate_lifecycle_observations
from .qualification_evaluator import aggregate_qualification_verdict
from .ulvo_runner import capture_source_identity, scoped_ulvo_session, ulvo_active_session_flags


class UlvoLifecycleAdapter:
    """Executes observable desktop-app and background-service lifecycle checks via ULVO."""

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

    def _terminate_owned(self, handle: Any, timeout_s: float = 5.0) -> Tuple_ok_code:
        if handle is None:
            return True, None
        return handle.terminate(timeout_s=timeout_s)

    def _start_and_wait_ready(
        self,
        ulvo_exe: str,
        root_resolved: Path,
        start_cmd: List[str],
        ready_file: Path,
        ready_marker: str,
        timeout_s: float,
    ) -> Dict[str, Any]:
        from .process_control import ManagedProcessHandle
        from .ulvo_runner import ulvo_keep_env_flags

        if ready_file.exists():
            ready_file.unlink()
        handle = ManagedProcessHandle(
            [ulvo_exe, "run", *ulvo_active_session_flags(root_resolved), *ulvo_keep_env_flags(root_resolved), str(root_resolved)] + list(start_cmd),
            cwd=root_resolved,
            allowed_working_dir=str(root_resolved),
        )
        proc = handle.proc
        deadline = time.monotonic() + timeout_s
        ready = False
        content = ""
        while time.monotonic() < deadline:
            if ready_file.is_file():
                try:
                    content = ready_file.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    content = ""
                if any(ln.strip() == ready_marker for ln in content.splitlines()):
                    ready = True
                    break
            if handle.poll() is not None:
                break
            time.sleep(0.1)
        err_msg = ""
        if not ready and handle.poll() is not None:
            try:
                _out, _err = proc.communicate(timeout=1.0)
                err_msg = f"exited early rc={proc.returncode} stderr={(_err or '').strip()[:300]} stdout={(_out or '').strip()[:300]}"
            except Exception:
                err_msg = f"exited early rc={proc.returncode}"
        return {
            "proc": handle,
            "pid": handle.pid,
            "ready": ready,
            "content": content,
            "error": err_msg,
            "cleanup_mechanism": handle.cleanup_mechanism,
        }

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
        binding = (classification.contract or {}).get("lifecycle_binding") or {}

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
            adapter_name="ulvo_lifecycle",
            protocol_version=PROTOCOL_VERSION,
            binding_summary={"start_command": binding.get("start_command")},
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
                notes="Lifecycle qualification blocked: explicit approval and exact plan_id required.",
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

        start_cmd: List[str] = list(binding.get("start_command") or [])
        invalid_cmd: List[str] = list(binding.get("invalid_config_command") or [])
        ready_rel = str(binding.get("readiness_file", ".utavo_ready"))
        ready_file = (root_resolved / ready_rel).resolve()
        if not ready_file.is_relative_to(root_resolved):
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
                notes="Blocked: readiness_file escapes project root.",
            )
        ready_marker = str(binding.get("readiness_marker", "READY"))
        health_marker = str(binding.get("health_marker", "HEALTHY"))
        wait_s = float(binding.get("readiness_timeout_s", min(self.timeout_seconds, 8.0)))

        observations: List[QualificationObservation] = []
        results: List[RequirementResult] = []
        active_proc: Optional[subprocess.Popen[str]] = None
        startup_obs: Dict[str, Any] = {}

        phase_order = {
            "ulvo_runtime": 0,
            "lifecycle.startup_and_readiness": 1,
            "lifecycle.health_observation": 2,
            "lifecycle.controlled_shutdown": 3,
            "lifecycle.invalid_config": 4,
            "lifecycle.restart_recovery": 5,
        }
        ordered_reqs = sorted(
            plan.applicable_requirements,
            key=lambda req: (
                0 if req.adapter_type == "ulvo_runtime" else phase_order.get(req.check_kind, 99),
                req.requirement_id,
            ),
        )

        with scoped_ulvo_session(
            ulvo_bin=ulvo_exe,
            ulvo_env=None,
            project_root=root_resolved,
            evidence_dir=ev_dir,
            timeout_seconds=max(self.timeout_seconds * 2.0, 30.0),
        ):
            try:
                for r in ordered_reqs:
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
                                message="ULVO runtime available for lifecycle qualification.",
                            )
                        )
                        continue

                    raw_obs: Dict[str, Any]
                    if r.check_kind == "lifecycle.startup_and_readiness":
                        info = self._start_and_wait_ready(ulvo_exe, root_resolved, start_cmd, ready_file, ready_marker, wait_s)
                        active_proc = info["proc"]
                        startup_obs = {
                            "pid": info["pid"],
                            "ready": info["ready"],
                            "content": info["content"],
                            "error": info.get("error", ""),
                        }
                        raw_obs = dict(startup_obs)
                    elif r.check_kind == "lifecycle.health_observation":
                        h_txt = ready_file.read_text(encoding="utf-8", errors="replace") if ready_file.is_file() else ""
                        alive = active_proc is not None and active_proc.poll() is None
                        h_lines = [ln.strip() for ln in h_txt.splitlines()]
                        raw_obs = {
                            "alive": alive,
                            "health_content": h_txt,
                            "healthy": alive and (health_marker in h_lines),
                        }
                    elif r.check_kind == "lifecycle.controlled_shutdown":
                        cleaned, rc = self._terminate_owned(active_proc, timeout_s=5.0)
                        active_proc = None
                        raw_obs = {"cleaned_up": cleaned, "shutdown_ok": cleaned, "exit_code": rc}
                    elif r.check_kind == "lifecycle.invalid_config":
                        from ..models.policy import ExecutionPolicy
                        from .process_control import run_bounded_command
                        from .ulvo_runner import ulvo_keep_env_flags

                        pol_inv = ExecutionPolicy(
                            timeout_seconds=wait_s,
                            max_stdout_bytes=65_536,
                            max_stderr_bytes=65_536,
                            allowed_working_dir=str(root_resolved),
                            enforce_process_tree_cleanup=True,
                        )
                        p_inv = run_bounded_command(
                            [ulvo_exe, "run", *ulvo_active_session_flags(root_resolved), *ulvo_keep_env_flags(root_resolved), str(root_resolved)] + invalid_cmd,
                            cwd=root_resolved,
                            policy=pol_inv,
                        )
                        raw_obs = {
                            "exit_code": p_inv.exit_code,
                            "timed_out": p_inv.timed_out,
                            "stdout": (p_inv.stdout or "")[:2048],
                            "stderr": (p_inv.stderr or "")[:2048],
                            "stdout_truncated": p_inv.stdout_truncated,
                            "stderr_truncated": p_inv.stderr_truncated,
                        }
                    elif r.check_kind == "lifecycle.restart_recovery":
                        if active_proc is not None:
                            self._terminate_owned(active_proc, timeout_s=5.0)
                            active_proc = None
                        info2 = self._start_and_wait_ready(ulvo_exe, root_resolved, start_cmd, ready_file, ready_marker, wait_s)
                        cleaned2, rc2 = self._terminate_owned(info2["proc"], timeout_s=5.0)
                        raw_obs = {
                            "restarted_pid": info2["pid"],
                            "restarted_ready": info2["ready"],
                            "cleaned_up": cleaned2,
                            "exit_code": rc2,
                        }
                    else:
                        raw_obs = {"error": f"Unknown lifecycle check_kind {r.check_kind!r}"}

                    ev_file = ev_dir / f"{r.requirement_id.replace('.', '_')}_lifecycle.json"
                    ev_file.write_text(json.dumps(raw_obs, indent=2), encoding="utf-8")
                    verdict, msg, details = evaluate_lifecycle_observations(r.check_kind, raw_obs)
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
            finally:
                self._terminate_owned(active_proc, timeout_s=5.0)
                if ready_file.exists():
                    try:
                        ready_file.unlink()
                    except OSError:
                        pass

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


Tuple_ok_code = tuple[bool, Optional[int]]
