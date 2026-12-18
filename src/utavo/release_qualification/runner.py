"""UTAVO v1.5.0 Phases 2-4 ? Operational Release Pipeline Executor & Flight Recorder."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..dogfood.deadline import DeadlineBudget
from .store import _list_process_descendants, DurableReleaseStore, _probe_pid_info
from ..persistence.database import Database
from .auditor import audit_release_run_from_disk, compute_file_sha256, export_run_evidence_zip, inspect_binary_architecture
from .plan import (
    ApprovalRecord,
    PlanState,
    ResolvedExecutionPlan,
    ResolvedStage,
    approve_execution_plan,
    resolve_execution_plan,
    verify_plan_approval,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _terminate_single_pid(pid: int) -> bool:
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        PROCESS_TERMINATE = 0x0001
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateProcess.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        h = kernel32.OpenProcess(PROCESS_TERMINATE, False, int(pid))
        if not h:
            return False
        try:
            return bool(kernel32.TerminateProcess(h, 1))
        finally:
            kernel32.CloseHandle(h)
    else:
        try:
            os.kill(pid, 9)
            return True
        except OSError:
            return False


def terminate_verified_process_tree(
    pid: int,
    *,
    expected_create_time: Optional[float] = None,
    expected_exe: Optional[str] = None,
    expected_ppid: Optional[int] = None,
    run_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Safely terminate a mission-owned process tree ONLY after verifying identity and liveness.

    Zero-dependency: uses Win32 Toolhelp32 + TerminateProcess on Windows and os.kill on POSIX.
    Never kills an unverified PID, never kills on PID reuse/exe mismatch, and never treats UNKNOWN as EXITED.
    """
    probe = _probe_pid_info(
        pid,
        expected_create_time=expected_create_time,
        expected_exe=expected_exe,
        expected_ppid=expected_ppid,
    )
    if probe["state"] == "EXITED":
        return {
            "pid": pid,
            "run_id": run_id,
            "status": "ALREADY_EXITED",
            "terminated": False,
            "killed_pids": [],
            "residual_pids": [],
            "verified": True,
            "probe": probe,
        }
    if probe["liveness_unknown"] or probe["state"] == "UNKNOWN":
        return {
            "pid": pid,
            "run_id": run_id,
            "status": "REFUSED_LIVENESS_UNKNOWN",
            "terminated": False,
            "killed_pids": [],
            "residual_pids": [pid],
            "verified": False,
            "probe": probe,
        }
    if probe["pid_reused"] or probe["exe_mismatch"]:
        return {
            "pid": pid,
            "run_id": run_id,
            "status": "REFUSED_IDENTITY_MISMATCH",
            "terminated": False,
            "killed_pids": [],
            "residual_pids": [],
            "verified": False,
            "probe": probe,
        }

    descendants = _list_process_descendants(pid)
    targets = descendants + [pid]
    killed_pids: List[int] = []
    for tpid in targets:
        if _terminate_single_pid(tpid):
            killed_pids.append(tpid)

    # Brief wait for kernel process teardown
    deadline = time.monotonic() + 2.0
    residual: List[int] = []
    while True:
        residual = []
        for cpid in targets:
            post = _probe_pid_info(cpid, expected_create_time=expected_create_time if cpid == pid else None)
            if (post["state"] == "ALIVE" and not post["pid_reused"]) or post["state"] == "UNKNOWN":
                residual.append(cpid)
        if not residual or time.monotonic() >= deadline:
            break
        time.sleep(0.05)

    return {
        "pid": pid,
        "run_id": run_id,
        "status": "TERMINATED_VERIFIED" if not residual else "TERMINATION_INCOMPLETE",
        "terminated": True,
        "killed_pids": sorted(set(killed_pids)),
        "residual_pids": residual,
        "verified": len(residual) == 0,
        "probe": probe,
    }


def _terminate_process_tree(
    pid: int,
    *,
    expected_create_time: Optional[float] = None,
    expected_exe: Optional[str] = None,
    expected_ppid: Optional[int] = None,
    run_id: Optional[str] = None,
) -> Dict[str, Any]:
    return terminate_verified_process_tree(
        pid,
        expected_create_time=expected_create_time,
        expected_exe=expected_exe,
        expected_ppid=expected_ppid,
        run_id=run_id,
    )



def _decode_provider_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    if b"\x00" in raw:
        try:
            return raw.decode("utf-16-le", errors="ignore")
        except Exception:
            pass
    return raw.decode("utf-8", errors="replace")


def classify_environment_failure(
    *,
    adapter: str,
    actual_cmd: List[str],
    exit_code: int,
    stdout_bytes: bytes = b"",
    stderr_bytes: bytes = b"",
    spawn_error: Optional[Exception] = None,
    timed_out: bool = False,
    cancelled: bool = False,
) -> Dict[str, Any]:
    """Classify whether a stage failure is an execution-environment startup failure vs target-application failure."""
    if spawn_error is not None:
        if isinstance(spawn_error, FileNotFoundError):
            return {"failure_domain": "ENVIRONMENT", "environment_error_code": "executable_not_found", "detail": str(spawn_error)}
        return {"failure_domain": "ENVIRONMENT", "environment_error_code": "runtime_startup_failure", "detail": str(spawn_error)}

    combined = (_decode_provider_bytes(stdout_bytes) + "\n" + _decode_provider_bytes(stderr_bytes)).strip()
    low = combined.lower()
    exe0 = Path(actual_cmd[0]).name.lower() if actual_cmd else ""

    if adapter == "wsl_command" or exe0 in ("wsl", "wsl.exe"):
        if "mountdisk/error_path_not_found" in low or "failed to attach disk" in low or ".vhdx" in low:
            return {"failure_domain": "ENVIRONMENT", "environment_error_code": "wsl_disk_missing", "detail": combined[:400]}
        if "wsl_e_distro_not_found" in low or "no distribution with the supplied name" in low or "has no installed distributions" in low:
            return {"failure_domain": "ENVIRONMENT", "environment_error_code": "wsl_distro_missing", "detail": combined[:400]}
        if "wsl/service/" in low or "hcs_e_" in low or "catastrophic failure" in low:
            return {"failure_domain": "ENVIRONMENT", "environment_error_code": "wsl_runtime_startup_failure", "detail": combined[:400]}
        if (timed_out or cancelled) and not combined:
            return {"failure_domain": "ENVIRONMENT", "environment_error_code": "environment_init_interrupted", "detail": "WSL initialization interrupted before target output"}

    if exe0 in ("docker", "docker.exe") or "docker" in adapter:
        if (
            "dockerdesktoplinuxengine" in low
            or "cannot connect to the docker daemon" in low
            or "failed to connect to the docker api" in low
            or "error during connect" in low
        ):
            return {"failure_domain": "ENVIRONMENT", "environment_error_code": "docker_daemon_unavailable", "detail": combined[:400]}
        if (timed_out or cancelled) and not combined:
            return {"failure_domain": "ENVIRONMENT", "environment_error_code": "environment_init_interrupted", "detail": "Container runtime initialization interrupted before target output"}

    if exit_code != 0 and ("runtime_startup_failure" in low or "failed to initialize runtime" in low):
        return {"failure_domain": "ENVIRONMENT", "environment_error_code": "runtime_startup_failure", "detail": combined[:400]}

    return {"failure_domain": "TARGET_APPLICATION", "environment_error_code": None, "detail": None}


class ReleasePipelineService:
    """Operational release qualification service reusing UTAVO's SQLite database and process/deadline primitives."""

    def __init__(self, db: Database, evidence_root: Optional[Path] = None) -> None:
        self._db = db
        self.store = DurableReleaseStore(db)
        self._evidence_root = Path(evidence_root) if evidence_root else (db.db_path.parent / "release_evidence")
        self._evidence_root.mkdir(parents=True, exist_ok=True)
        self._active_cancel_events: Dict[str, threading.Event] = {}

    def resolve_and_save_plan(
        self,
        profile_raw: Dict[str, Any],
        *,
        working_dir: str,
        target_revision: Optional[str] = None,
        execution_environment: Optional[str] = None,
        stage_overrides: Optional[Dict[str, Dict[str, Any]]] = None,
        protected_paths: Optional[List[str]] = None,
        total_timeout_seconds: float = 900.0,
    ) -> Tuple[Optional[ResolvedExecutionPlan], Dict[str, Any]]:
        plan, report = resolve_execution_plan(
            profile_raw,
            working_dir=working_dir,
            target_revision=target_revision,
            execution_environment=execution_environment,
            stage_overrides=stage_overrides,
            protected_paths=protected_paths,
            total_timeout_seconds=total_timeout_seconds,
        )
        if plan is not None and report.get("valid"):
            self.store.save_plan(plan)
        return plan, report

    def get_plan(self, plan_id: str) -> Optional[ResolvedExecutionPlan]:
        return self.store.get_plan(plan_id)

    def preflight_plan(self, plan_id: str) -> Dict[str, Any]:
        plan = self.store.get_plan(plan_id)
        if plan is None:
            return {"ready": False, "issues": [{"code": "plan_not_found", "message": f"Plan not found: {plan_id}"}]}
        issues: List[Dict[str, str]] = []
        checks: List[Dict[str, Any]] = []

        wd = Path(plan.working_dir)
        if not wd.exists():
            issues.append({"code": "working_dir_missing", "message": f"Working directory does not exist: {wd}"})
        checks.append({"check": "working_dir", "path": str(wd), "exists": wd.exists()})

        # Ensure working_dir is not inside a protected path
        for prot in plan.side_effect_policy.get("protected_paths") or []:
            try:
                if wd.resolve().is_relative_to(Path(prot).resolve()):
                    issues.append({"code": "protected_path_violation", "message": f"Working dir {wd} overlaps protected path {prot}"})
            except Exception:
                pass

        for st in plan.stages:
            if st.adapter == "builtin":
                checks.append({"stage_id": st.id, "adapter": "builtin", "resolved": "utavo.builtin"})
                continue
            if not st.command:
                if st.required:
                    issues.append({"code": "missing_required_command", "message": f"Stage {st.id!r} missing command"})
                continue
            exe = "wsl.exe" if st.adapter == "wsl_command" else st.command[0]
            resolved = shutil.which(exe) or (exe if Path(exe).exists() else None)
            checks.append({"stage_id": st.id, "executable": exe, "resolved": resolved})
            if resolved is None and st.required:
                issues.append({"code": "missing_dependency", "message": f"Executable {exe!r} not found for required stage {st.id!r}"})

        return {
            "ready": len(issues) == 0,
            "plan_id": plan.plan_id,
            "plan_hash": plan.plan_hash,
            "execution_environment": plan.execution_environment,
            "checks": checks,
            "issues": issues,
        }

    def approve_plan(self, plan_id: str, *, approved_by: str, notes: str = "") -> Dict[str, Any]:
        plan = self.store.get_plan(plan_id)
        if plan is None:
            raise KeyError(f"Plan not found: {plan_id}")
        plan, record = approve_execution_plan(plan, approved_by=approved_by, notes=notes)
        self.store.save_plan(plan)
        self.store.save_approval(record)
        return record.model_dump(mode="json")

    def cancel_run(self, run_id: str) -> Dict[str, Any]:
        ev = self._active_cancel_events.get(run_id)
        if ev is not None:
            ev.set()
            ok = False
            try:
                ok = self.store.request_cancel(run_id)
            except Exception:
                pass
            return {
                "run_id": run_id,
                "cancel_requested": True,
                "already_terminal": False,
                "status": "RUNNING",
            }
        existing = self.store.get_run(run_id)
        if existing is not None and existing.get("status") not in ("PENDING", "RUNNING", "RECONCILIATION_REQUIRED"):
            return {
                "run_id": run_id,
                "cancel_requested": False,
                "already_terminal": True,
                "status": existing.get("status"),
            }
        ok = self.store.request_cancel(run_id)
        return {
            "run_id": run_id,
            "cancel_requested": ok,
            "already_terminal": False,
            "status": existing.get("status") if existing else "UNKNOWN",
        }

    def _emit_event(self, evidence_dir: Path, *, run_id: str, event_type: str, payload: Dict[str, Any], stage_id: Optional[str] = None) -> Dict[str, Any]:
        ev = self.store.append_event(run_id=run_id, event_type=event_type, payload=payload, stage_id=stage_id)
        with (evidence_dir / "timeline.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=True) + "\n")
        return ev

    def _evaluate_assertions(
        self,
        stage: ResolvedStage,
        *,
        exit_code: int,
        stdout_text: str,
        stderr_text: str,
        artifact_records: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        # Default exit_code == 0 assertion
        results.append({
            "name": "exit_code_zero",
            "kind": "exit_code",
            "passed": exit_code == 0,
            "observed": exit_code,
            "expected": 0,
        })
        # Check skipped-only pytest output on test stages
        if stage.kind in ("unit_tests", "integration_tests"):
            m_pass = re.search(r"(\d+)\s+passed", stdout_text)
            m_skip = re.search(r"(\d+)\s+skipped", stdout_text)
            passed_n = int(m_pass.group(1)) if m_pass else 0
            skipped_n = int(m_skip.group(1)) if m_skip else 0
            if passed_n == 0 and skipped_n > 0:
                results.append({
                    "name": "no_skipped_only_tests",
                    "kind": "test_count",
                    "passed": False,
                    "observed": {"passed": passed_n, "skipped": skipped_n},
                    "expected": "passed > 0",
                })

        for a in stage.assertions:
            atype = a.get("type")
            name = a.get("name") or str(atype)
            if atype == "stdout_contains":
                needle = str(a.get("value", ""))
                results.append({"name": name, "kind": atype, "passed": needle in stdout_text, "expected": needle})
            elif atype == "stderr_not_contains":
                needle = str(a.get("value", ""))
                results.append({"name": name, "kind": atype, "passed": needle not in stderr_text, "expected_absent": needle})
            elif atype == "artifact_arch":
                expected_arch = str(a.get("expected", "x64"))
                art_id = a.get("artifact_id")
                matched = [r for r in artifact_records if (art_id is None or r.get("id") == art_id)]
                ok = bool(matched) and all(r.get("architecture") == expected_arch for r in matched)
                results.append({"name": name, "kind": atype, "passed": ok, "expected": expected_arch, "observed": [r.get("architecture") for r in matched]})
            elif atype == "artifact_version":
                expected_ver = str(a.get("expected", ""))
                results.append({"name": name, "kind": atype, "passed": expected_ver in stdout_text, "expected": expected_ver})
            elif atype == "min_passed_tests":
                min_n = int(a.get("min", 1))
                m_pass = re.search(r"(\d+)\s+passed", stdout_text)
                obs = int(m_pass.group(1)) if m_pass else 0
                results.append({"name": name, "kind": atype, "passed": obs >= min_n, "observed": obs, "expected_min": min_n})
        return results

    def execute_plan(
        self,
        plan_id: str,
        *,
        run_id: Optional[str] = None,
        cancel_event: Optional[threading.Event] = None,
        external_certification: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Execute an explicitly approved release qualification plan end-to-end with durable Flight Recorder & disk audit."""
        plan = self.store.get_plan(plan_id)
        if plan is None:
            raise KeyError(f"Plan not found: {plan_id}")

        approval = self.store.get_latest_approval(plan_id)
        approval_check = verify_plan_approval(plan, approval)
        if not approval_check["approved"]:
            raise PermissionError(f"Release plan execution denied: {approval_check['reason']}")

        pf = self.preflight_plan(plan_id)
        if not pf["ready"]:
            raise RuntimeError(f"Release plan preflight failed: {pf['issues']}")

        rid = run_id or f"rprun_{uuid.uuid4().hex[:12]}"
        ev_dir = self._evidence_root / rid
        (ev_dir / "stages").mkdir(parents=True, exist_ok=True)
        (ev_dir / "logs").mkdir(parents=True, exist_ok=True)

        # Persist run identity BEFORE dispatching stage 1
        self.store.create_run(run_id=rid, plan=plan, evidence_dir=ev_dir)
        self.store.update_run(rid, status="RUNNING")
        started_at = _utc_now()

        ce = cancel_event or threading.Event()
        self._active_cancel_events[rid] = ce

        budget = DeadlineBudget(total_seconds=float(plan.total_timeout_seconds), label="release_pipeline")
        stage_receipts: List[Dict[str, Any]] = []
        failed_or_cancelled = False
        env_blocked_run = False
        cancelled = False
        spawned_pids: List[int] = []
        spawned_records: List[Dict[str, Any]] = []

        try:
            self._emit_event(ev_dir, run_id=rid, event_type="RUN_STARTED", payload={"plan_id": plan.plan_id, "plan_hash": plan.plan_hash, "target_revision": plan.target_revision, "execution_environment": plan.execution_environment})

            for st in plan.stages:
                if ce.is_set() or self.store.is_cancel_requested(rid):
                    cancelled = True
                    failed_or_cancelled = True
                    rec = {"stage_id": st.id, "status": "CANCELLED", "reason": "run_cancelled_before_stage"}
                    stage_receipts.append(rec)
                    self.store.upsert_stage_run(run_id=rid, stage_id=st.id, status="CANCELLED", receipt=rec)
                    (ev_dir / "stages" / f"{st.id}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
                    continue

                if failed_or_cancelled:
                    rec = {"stage_id": st.id, "status": "BLOCKED", "reason": "prior_required_stage_failed"}
                    stage_receipts.append(rec)
                    self.store.upsert_stage_run(run_id=rid, stage_id=st.id, status="BLOCKED", receipt=rec)
                    (ev_dir / "stages" / f"{st.id}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
                    self._emit_event(ev_dir, run_id=rid, stage_id=st.id, event_type="STAGE_BLOCKED", payload={"reason": "prior_required_stage_failed"})
                    continue

                self.store.update_run(rid, current_stage=st.id)
                st_start_epoch = time.time()
                st_start_iso = _utc_now()

                if st.adapter == "builtin":
                    self._emit_event(ev_dir, run_id=rid, stage_id=st.id, event_type="COMMAND_DISPATCHED", payload={"adapter": "builtin", "kind": st.kind})
                    self._emit_event(ev_dir, run_id=rid, stage_id=st.id, event_type="COMMAND_COMPLETED", payload={"adapter": "builtin", "exit_code": 0})
                    rec = {
                        "stage_id": st.id,
                        "kind": st.kind,
                        "status": "PASSED",
                        "requested_command": [],
                        "actual_command": ["utavo.builtin", st.kind],
                        "resolved_executable": "utavo.builtin",
                        "working_dir": st.working_dir,
                        "adapter": "builtin",
                        "started_at": st_start_iso,
                        "finished_at": _utc_now(),
                        "pid": os.getpid(),
                        "process_create_time": _probe_pid_info(os.getpid()).get("create_time"),
                        "exit_code": 0,
                        "timed_out": False,
                        "cancelled": False,
                        "artifacts": [],
                        "required_assertion_count": 1,
                        "assertions": [{"name": "builtin_stage_ok", "kind": "builtin", "passed": True}],
                    }
                    stage_receipts.append(rec)
                    self.store.upsert_stage_run(run_id=rid, stage_id=st.id, status="PASSED", pid=rec["pid"], process_create_time=rec["process_create_time"], exit_code=0, receipt=rec, started_at=st_start_iso, finished_at=rec["finished_at"])
                    (ev_dir / "stages" / f"{st.id}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
                    continue

                actual_cmd = (["wsl.exe", "--", *st.command] if st.adapter == "wsl_command" else list(st.command))
                resolved_exe = shutil.which(actual_cmd[0]) or actual_cmd[0]

                self._emit_event(ev_dir, run_id=rid, stage_id=st.id, event_type="COMMAND_DISPATCHED", payload={"requested_command": st.command, "actual_command": actual_cmd, "resolved_executable": resolved_exe, "working_dir": st.working_dir, "adapter": st.adapter})
                self.store.upsert_stage_run(run_id=rid, stage_id=st.id, status="RUNNING", started_at=st_start_iso)

                stdout_path = ev_dir / "logs" / f"{st.id}_stdout.log"
                stderr_path = ev_dir / "logs" / f"{st.id}_stderr.log"

                stage_timeout = min(st.timeout_seconds, max(1.0, budget.remaining()))
                timed_out = False
                stage_cancelled = False
                pid = None
                create_time = None
                exit_code = -1

                spawn_error: Optional[Exception] = None
                with stdout_path.open("wb") as fout, stderr_path.open("wb") as ferr:
                    try:
                        proc = subprocess.Popen(
                            actual_cmd,
                            cwd=st.working_dir,
                            stdout=fout,
                            stderr=ferr,
                        )
                    except OSError as exc:
                        spawn_error = exc
                        ferr.write(f"SPAWN_ERROR: {exc}\n".encode("utf-8"))
                        proc = None
                    if proc is not None:
                        pid = proc.pid
                        spawned_pids.append(pid)
                        liveness = _probe_pid_info(pid)
                        create_time = liveness.get("create_time")
                        proc_exe = liveness.get("exe")
                        proc_ppid = os.getpid()
                        spawned_records.append({
                            "pid": pid,
                            "create_time": create_time,
                            "exe": proc_exe,
                            "ppid": proc_ppid,
                            "stage_id": st.id,
                            "run_id": rid,
                        })
                        self.store.upsert_stage_run(run_id=rid, stage_id=st.id, status="RUNNING", pid=pid, process_create_time=create_time, started_at=st_start_iso)
                        self._emit_event(ev_dir, run_id=rid, stage_id=st.id, event_type="PROCESS_OBSERVED", payload={"pid": pid, "create_time": create_time, "exe": proc_exe, "ppid": proc_ppid})

                        deadline_at = time.monotonic() + stage_timeout
                        while proc.poll() is None:
                            if ce.is_set() or self.store.is_cancel_requested(rid):
                                stage_cancelled = True
                                cancelled = True
                                term_res = terminate_verified_process_tree(pid, expected_create_time=create_time, expected_exe=proc_exe, expected_ppid=proc_ppid, run_id=rid)
                                self._emit_event(ev_dir, run_id=rid, stage_id=st.id, event_type="PROCESS_TERMINATED", payload=term_res)
                                break
                            if time.monotonic() >= deadline_at:
                                timed_out = True
                                term_res = terminate_verified_process_tree(pid, expected_create_time=create_time, expected_exe=proc_exe, expected_ppid=proc_ppid, run_id=rid)
                                self._emit_event(ev_dir, run_id=rid, stage_id=st.id, event_type="PROCESS_TERMINATED", payload=term_res)
                                break
                            time.sleep(0.05)
                        try:
                            exit_code = proc.wait(timeout=5.0)
                        except subprocess.TimeoutExpired:
                            term_res = terminate_verified_process_tree(pid, expected_create_time=create_time, expected_exe=proc_exe, expected_ppid=proc_ppid, run_id=rid)
                            self._emit_event(ev_dir, run_id=rid, stage_id=st.id, event_type="PROCESS_TERMINATED", payload=term_res)
                            exit_code = -9

                st_end_iso = _utc_now()
                stdout_raw = stdout_path.read_bytes()
                stderr_raw = stderr_path.read_bytes()
                stdout_text = _decode_provider_bytes(stdout_raw)
                stderr_text = _decode_provider_bytes(stderr_raw)
                env_cls = classify_environment_failure(
                    adapter=st.adapter,
                    actual_cmd=actual_cmd,
                    exit_code=exit_code,
                    stdout_bytes=stdout_raw,
                    stderr_bytes=stderr_raw,
                    spawn_error=spawn_error,
                    timed_out=timed_out,
                    cancelled=stage_cancelled,
                )

                self._emit_event(ev_dir, run_id=rid, stage_id=st.id, event_type="COMMAND_COMPLETED", payload={"pid": pid, "exit_code": exit_code, "timed_out": timed_out, "cancelled": stage_cancelled})

                # Inspect expected artifacts independently on disk
                artifact_records: List[Dict[str, Any]] = []
                artifact_ok = True
                for exp in st.expected_artifacts:
                    ap = Path(exp.path_pattern)
                    if not ap.is_absolute():
                        ap = Path(st.working_dir) / ap
                    exists = ap.exists() and ap.is_file()
                    if not exists:
                        artifact_ok = False
                        artifact_records.append({"id": exp.id, "path": str(ap), "exists": False})
                        continue
                    stat = ap.stat()
                    sha = compute_file_sha256(ap)
                    arch = inspect_binary_architecture(ap)
                    fresh = stat.st_mtime >= (st_start_epoch - 1.0)
                    if not fresh:
                        artifact_ok = False
                    if exp.expected_sha256 and sha.lower() != exp.expected_sha256.lower():
                        artifact_ok = False
                    rec_art = {
                        "id": exp.id,
                        "path": str(ap),
                        "exists": True,
                        "size_bytes": stat.st_size,
                        "sha256": sha,
                        "architecture": arch,
                        "mtime_epoch": stat.st_mtime,
                        "fresh_for_current_build": fresh,
                    }
                    artifact_records.append(rec_art)
                    self._emit_event(ev_dir, run_id=rid, stage_id=st.id, event_type="ARTIFACT_PRODUCED", payload=rec_art)
                    if fresh and (not exp.expected_sha256 or sha.lower() == exp.expected_sha256.lower()):
                        self._emit_event(ev_dir, run_id=rid, stage_id=st.id, event_type="ARTIFACT_VERIFIED", payload={"id": exp.id, "sha256": sha, "architecture": arch})

                assertions = self._evaluate_assertions(
                    st,
                    exit_code=exit_code,
                    stdout_text=stdout_text,
                    stderr_text=stderr_text,
                    artifact_records=artifact_records,
                )
                assertions_ok = all(a["passed"] for a in assertions)

                if env_cls["failure_domain"] == "ENVIRONMENT":
                    st_status = "BLOCKED_ENVIRONMENT"
                    env_blocked_run = True
                    self._emit_event(ev_dir, run_id=rid, stage_id=st.id, event_type="ENVIRONMENT_BLOCKED", payload=env_cls)
                elif stage_cancelled:
                    st_status = "CANCELLED"
                elif timed_out or not assertions_ok or not artifact_ok:
                    st_status = "FAILED"
                else:
                    st_status = "PASSED"
                    self._emit_event(ev_dir, run_id=rid, stage_id=st.id, event_type="BEHAVIOR_VERIFIED", payload={"stage_id": st.id, "assertion_count": len(assertions)})

                if st_status != "PASSED" and st.required:
                    failed_or_cancelled = True

                rec = {
                    "stage_id": st.id,
                    "kind": st.kind,
                    "status": st_status,
                    "failure_domain": env_cls["failure_domain"] if st_status != "PASSED" else None,
                    "environment_error_code": env_cls["environment_error_code"],
                    "requested_command": st.command,
                    "actual_command": actual_cmd,
                    "resolved_executable": resolved_exe,
                    "working_dir": st.working_dir,
                    "adapter": st.adapter,
                    "started_at": st_start_iso,
                    "finished_at": st_end_iso,
                    "pid": pid,
                    "process_create_time": create_time,
                    "exit_code": exit_code,
                    "timed_out": timed_out,
                    "cancelled": stage_cancelled,
                    "stdout_log": str(stdout_path),
                    "stderr_log": str(stderr_path),
                    "artifacts": artifact_records,
                    "required_assertion_count": len(assertions),
                    "assertions": assertions,
                }
                stage_receipts.append(rec)
                self.store.upsert_stage_run(run_id=rid, stage_id=st.id, status=st_status, pid=pid, process_create_time=create_time, exit_code=exit_code, receipt=rec, started_at=st_start_iso, finished_at=st_end_iso)
                (ev_dir / "stages" / f"{st.id}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")

            # Cleanup verification: confirm zero residual mission-owned processes using verified identity
            residual_pids: List[int] = []
            cleanup_details: List[Dict[str, Any]] = []
            for srec in spawned_records:
                spid = srec["pid"]
                lv = _probe_pid_info(spid, expected_create_time=srec.get("create_time"), expected_exe=srec.get("exe"), expected_ppid=srec.get("ppid"))
                if lv.get("state") == "UNKNOWN":
                    residual_pids.append(spid)
                    cleanup_details.append({"pid": spid, "status": "LIVENESS_UNKNOWN"})
                elif lv.get("alive") and not lv.get("pid_reused") and not lv.get("exe_mismatch"):
                    tres = terminate_verified_process_tree(
                        spid,
                        expected_create_time=srec.get("create_time"),
                        expected_exe=srec.get("exe"),
                        expected_ppid=srec.get("ppid"),
                        run_id=rid,
                    )
                    cleanup_details.append(tres)
                    if not tres.get("verified"):
                        residual_pids.append(spid)
                else:
                    cleanup_details.append({"pid": spid, "status": "EXITED_OR_REUSED", "pid_reused": lv.get("pid_reused", False)})

            cleanup_receipt = {
                "recorded": True,
                "succeeded": len(residual_pids) == 0,
                "residual_pids": residual_pids,
                "checked_pids": spawned_pids,
                "timestamp": _utc_now(),
            }
            self._emit_event(ev_dir, run_id=rid, event_type="CLEANUP_CONFIRMED", payload=cleanup_receipt)

            final_status = "BLOCKED_ENVIRONMENT" if (env_blocked_run and not cancelled and not residual_pids) else ("CANCELLED" if cancelled else ("FAILED" if (failed_or_cancelled or residual_pids) else "PASSED"))
            finished_at = _utc_now()

            run_receipt = {
                "run_id": rid,
                "plan_id": plan.plan_id,
                "plan_hash": plan.plan_hash,
                "target_project": plan.target_project,
                "target_revision": plan.target_revision,
                "execution_environment": plan.execution_environment,
                "approved_by": approval.approved_by if approval else None,
                "status": final_status,
                "started_at": started_at,
                "finished_at": finished_at,
                "planned_stage_ids": [s.id for s in plan.stages],
                "stages": stage_receipts,
                "cleanup_receipt": cleanup_receipt,
                "external_certification": external_certification or {"claimed_certified": False, "status": "NOT_EXECUTED"},
            }
            (ev_dir / "run_receipt.json").write_text(json.dumps(run_receipt, indent=2), encoding="utf-8")

            # Independent disk audit
            audit = audit_release_run_from_disk(ev_dir)
            (ev_dir / "audit_result.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")

            self.store.update_run(
                rid,
                status=final_status,
                cleanup_status="CLEAN" if cleanup_receipt["succeeded"] else "RESIDUAL_PROCESSES",
                verdict=audit,
                finished=True,
            )
            return {
                "run_id": rid,
                "plan_id": plan.plan_id,
                "status": final_status,
                "evidence_dir": str(ev_dir),
                "cleanup_receipt": cleanup_receipt,
                "audit": audit,
                "stages": stage_receipts,
            }
        finally:
            self._active_cancel_events.pop(rid, None)

    def audit_run(self, run_id: str) -> Dict[str, Any]:
        run = self.store.get_run(run_id)
        if run is None:
            raise KeyError(f"Release pipeline run not found: {run_id}")
        return audit_release_run_from_disk(Path(run["evidence_dir"]))

    def export_evidence(self, run_id: str, output_zip: Path) -> Dict[str, Any]:
        run = self.store.get_run(run_id)
        if run is None:
            raise KeyError(f"Release pipeline run not found: {run_id}")
        return export_run_evidence_zip(Path(run["evidence_dir"]), Path(output_zip))
