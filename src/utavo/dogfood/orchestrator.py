"""Deterministic bounded Dogfood Orchestrator with Flight Recorder, cancellation, timeouts, and guaranteed cleanup."""

from __future__ import annotations

import os
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from .assertions import evaluate_assertion, snapshot_directory
from .auditor import audit_run_evidence
from .evidence import get_run_evidence_dir, persist_run_evidence, record_screenshot_provenance
from .models import (
    AssertionResult,
    CleanupReceipt,
    DogfoodRun,
    DogfoodScenario,
    DogfoodVerdict,
    ProviderIdentity,
    ScenarioApproval,
    StepResult,
    utc_now_iso,
    validate_scenario_dict,
)
from .providers import DogfoodInteractionProvider, create_interaction_provider
from .recorder import FlightRecorder, MATERIAL_GUI_ACTIONS
from .safety import evaluate_scenario_safety, sha256_file

MAX_SELF_DOGFOOD_DEPTH = 1

_ACTIVE_LOCK = threading.Lock()
_ACTIVE_PROVIDERS: Dict[str, DogfoodInteractionProvider] = {}
_CANCEL_FLAGS: Dict[str, threading.Event] = {}


def request_run_cancellation(run_id: str) -> bool:
    """Signal an active dogfood run to cancel cooperatively and close owned handles."""
    with _ACTIVE_LOCK:
        ev = _CANCEL_FLAGS.get(run_id)
        prov = _ACTIVE_PROVIDERS.get(run_id)
    if ev is not None:
        ev.set()
    if prov is not None:
        try:
            prov.cancel()
        except Exception:
            pass
    return ev is not None or prov is not None


class DogfoodOrchestrator:
    """Executes validated, approved DogfoodScenarios deterministically with Flight Recorder and guaranteed cleanup."""

    def __init__(self, db_path: Path, protected_paths: Sequence[Path] = ()) -> None:
        self.db_path = db_path
        self.protected_paths = list(protected_paths)

    def execute(
        self,
        scenario: DogfoodScenario,
        *,
        approval: Optional[ScenarioApproval] = None,
        run_id: Optional[str] = None,
        disposable_base: Optional[Path] = None,
        progress_callback: Optional[Callable[[str, Dict[str, Any]], None]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> DogfoodRun:
        t_start = time.monotonic()
        run_id = run_id or f"dfrun-{uuid.uuid4().hex[:12]}"
        evidence_dir = get_run_evidence_dir(self.db_path, run_id)
        cancel_ev = cancel_event or threading.Event()

        depth = int(os.environ.get("UTAVO_DOGFOOD_DEPTH", "0") or "0")
        provider = create_interaction_provider(
            scenario.execution.provider,
            runtime_provider=scenario.execution.runtime_provider,
            desktop_backend=scenario.execution.desktop_backend,
        )
        prov_identity: ProviderIdentity = provider.identity()

        run = DogfoodRun(
            run_id=run_id,
            scenario_id=scenario.id,
            scenario_name=scenario.name,
            scenario_hash=scenario.compute_hash(),
            project_id=scenario.target.project_id,
            module_id=scenario.target.module_id,
            target_product=scenario.target.product,
            target_version=scenario.target.version,
            target_executable=scenario.target.executable,
            target_executable_sha256=sha256_file(Path(scenario.target.executable)) if scenario.target.executable and Path(scenario.target.executable).is_file() else None,
            expected_executable_sha256=scenario.target.executable_sha256.strip().lower() if scenario.target.executable_sha256 else None,
            actual_executable_sha256=sha256_file(Path(scenario.target.executable)) if scenario.target.executable and Path(scenario.target.executable).is_file() else None,
            provider_identity=prov_identity,
            approval_id=approval.approval_id if approval else None,
            authority_level=scenario.scope.authority_level,
            evidence_dir=str(evidence_dir),
            session_mode=scenario.execution.session_mode,
            recording_level=scenario.evidence.recording_level,
        )

        recorder = FlightRecorder(evidence_dir, scenario, run_id, prov_identity)
        recorder.emit(
            "RUN_STARTED",
            details={
                "session_mode": scenario.execution.session_mode,
                "recording_level": scenario.evidence.recording_level,
                "authority_level": scenario.scope.authority_level.value,
            },
        )
        recorder.emit(
            "TARGET_IDENTIFIED",
            details={
                "product": scenario.target.product,
                "version": scenario.target.version,
                "executable": scenario.target.executable,
                "executable_sha256": run.target_executable_sha256,
            },
        )

        def _finish_early(verdict: DogfoodVerdict, err_cls: str) -> DogfoodRun:
            run.verdict = verdict
            run.finished_at = utc_now_iso()
            run.duration_ms = (time.monotonic() - t_start) * 1000.0
            recorder.record_assertions(run.assertion_results)
            recorder.emit("RUN_COMPLETED", error_classification=err_cls, details={"verdict": verdict.value})
            recorder.finalize(run)
            persist_run_evidence(evidence_dir, scenario, run, {}, {})
            run.evidence_audit = audit_run_evidence(evidence_dir)
            return run

        if depth > MAX_SELF_DOGFOOD_DEPTH:
            run.errors.append(f"Self-dogfood recursion depth limit exceeded (depth={depth} > {MAX_SELF_DOGFOOD_DEPTH})")
            return _finish_early(DogfoodVerdict.BLOCKED, "RECURSION_DEPTH_EXCEEDED")

        # 1. Validate
        _, val_res = validate_scenario_dict(scenario.canonical_dict())
        if not val_res.valid:
            run.errors.extend([f"{i.code}: {i.message}" for i in val_res.issues])
            return _finish_early(DogfoodVerdict.ERROR, "VALIDATION_FAILED")

        # 2. Disposable state directory
        if disposable_base is not None:
            disposable_dir = disposable_base / run_id
            disposable_dir.mkdir(parents=True, exist_ok=True)
        else:
            disposable_dir = Path(tempfile.mkdtemp(prefix=f"utavo_df_{run_id}_"))

        # 3. Safety & Approval Verification
        safety_res = evaluate_scenario_safety(
            scenario,
            approval=approval,
            provider_fingerprint=prov_identity.fingerprint(),
            disposable_root=disposable_dir,
            protected_paths=self.protected_paths,
        )
        recorder.emit(
            "PRECONDITION_CHECKED",
            details={"check": "safety_and_approval", "allowed": safety_res.allowed, "violations": safety_res.violations},
            error_classification=None if safety_res.allowed else "SAFETY_OR_APPROVAL_BLOCKED",
        )
        if not safety_res.allowed:
            run.errors.extend(safety_res.violations)
            provider.cleanup(disposable_dir, remove_disposable=scenario.cleanup.remove_owned_disposable_state)
            return _finish_early(DogfoodVerdict.BLOCKED, "SAFETY_OR_APPROVAL_BLOCKED")

        # 4. Preflight
        ok_pre, pre_msg = provider.preflight(scenario)
        recorder.emit(
            "PRECONDITION_CHECKED",
            details={"check": "provider_preflight", "ok": ok_pre, "message": pre_msg},
            error_classification=None if ok_pre else "PREFLIGHT_BLOCKED",
        )
        if not ok_pre:
            run.errors.append(pre_msg)
            provider.cleanup(disposable_dir, remove_disposable=scenario.cleanup.remove_owned_disposable_state)
            return _finish_early(DogfoodVerdict.BLOCKED, "PREFLIGHT_BLOCKED")

        with _ACTIVE_LOCK:
            _ACTIVE_PROVIDERS[run_id] = provider
            _CANCEL_FLAGS[run_id] = cancel_ev

        variables: Dict[str, str] = {
            "disposable_dir": str(disposable_dir),
            "evidence_dir": str(evidence_dir),
            "run_id": run_id,
            "target_executable": scenario.target.executable or "",
            "target_repository": scenario.target.repository_path or "",
        }

        before_snapshots: Dict[str, Any] = {"files": {}, "dirs": {}}
        for a in scenario.assertions:
            raw_t = str(a.target or (a.params or {}).get("path") or "")
            if not raw_t:
                continue
            exp_t = raw_t
            for k, v in variables.items():
                exp_t = exp_t.replace("{" + k + "}", v)
            if a.type == "file_unchanged":
                before_snapshots["files"][exp_t] = sha256_file(Path(exp_t))
            elif a.type in {"directory_unchanged", "no_unauthorized_fs_changes"}:
                before_snapshots["dirs"][exp_t] = snapshot_directory(Path(exp_t))

        all_steps = list(scenario.setup_steps) + list(scenario.steps)
        overall_deadline = t_start + scenario.execution.timeout_seconds
        aborted_verdict: Optional[DogfoodVerdict] = None
        screenshot_count = 0
        is_desktop = scenario.execution.provider == "desktop"
        auto_before_after = (
            is_desktop
            and scenario.evidence.capture_screenshots
            and scenario.evidence.capture_before_after_screenshots
            and scenario.evidence.recording_level in {"standard", "detailed", "diagnostic"}
        )

        if scenario.evidence.capture_process_observations:
            recorder.record_process_observation("run_start", provider.get_owned_pids())

        try:
            for idx, step in enumerate(all_steps):
                idx1 = idx + 1
                action_id = f"{run_id}-act-{idx1:03d}"

                if cancel_ev.is_set():
                    aborted_verdict = DogfoodVerdict.CANCELLED
                    run.cancelled = True
                    recorder.emit("CANCELLATION_REQUESTED", step_id=step.id, action_id=action_id)
                    for rem in all_steps[idx:]:
                        run.step_results.append(StepResult(step_id=rem.id, action=rem.action, phase=rem.phase, verdict=DogfoodVerdict.NOT_EXECUTED))
                    break

                remaining_s = overall_deadline - time.monotonic()
                if remaining_s <= 0:
                    aborted_verdict = DogfoodVerdict.TIMEOUT
                    run.errors.append(f"Overall scenario timeout ({scenario.execution.timeout_seconds}s) exceeded before step '{step.id}'")
                    recorder.emit("TIMEOUT", step_id=step.id, action_id=action_id, error_classification="SCENARIO_TIMEOUT")
                    for rem in all_steps[idx:]:
                        run.step_results.append(StepResult(step_id=rem.id, action=rem.action, phase=rem.phase, verdict=DogfoodVerdict.NOT_EXECUTED))
                    break

                step_timeout = min(step.timeout_seconds or scenario.execution.step_timeout_seconds, remaining_s)
                sdir = recorder.step_dir_for(idx1, step.id)
                recorder.emit("STEP_STARTED", step_id=step.id, action_id=action_id, details={"action": step.action, "index": idx1, "total": len(all_steps)})
                if progress_callback:
                    progress_callback("step_started", {"step_id": step.id, "index": idx, "total": len(all_steps)})

                # Before-state observation & automatic before.png for material GUI actions (when window exists)
                before_state: Dict[str, Any] = {}
                is_material_gui = is_desktop and step.action in MATERIAL_GUI_ACTIONS
                if is_material_gui and step.action not in {"launch_application", "attach_application"}:
                    try:
                        before_state = provider.capture_state_snapshot(recording_level=scenario.evidence.recording_level)
                        recorder.emit("BEFORE_STATE_CAPTURED", step_id=step.id, action_id=action_id, details={"window_title": before_state.get("window_title")})
                    except Exception:
                        before_state = {}
                    if auto_before_after and screenshot_count < scenario.evidence.max_screenshots and getattr(provider, "_binding", None) is not None:
                        try:
                            b_meta = provider.capture_evidence(sdir / "before.png", f"{step.id}_before")
                            if b_meta and b_meta.get("file_path"):
                                prov = recorder.register_screenshot(idx1, step.id, action_id, "before", b_meta, copy_to_step=False)
                                run.screenshots.append(prov)
                                if prov.validity_status == "valid":
                                    screenshot_count += 1
                        except Exception:
                            pass

                recorder.emit("ACTION_PLANNED", step_id=step.id, action_id=action_id, details={"action": step.action, "description": step.description})
                recorder.emit("ACTION_DISPATCHED", step_id=step.id, action_id=action_id, details={"action": step.action})

                if step.action == "capture_screenshot" and screenshot_count >= scenario.evidence.max_screenshots:
                    sr = StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.BLOCKED, error=f"Screenshot retention limit ({scenario.evidence.max_screenshots}) reached")
                else:
                    sr = provider.execute_action(step, scenario, variables, disposable_dir, evidence_dir, step_timeout)

                recorder.emit(
                    "ACTION_COMPLETED",
                    step_id=step.id,
                    action_id=action_id,
                    error_classification=None if sr.verdict == DogfoodVerdict.PASSED else sr.verdict.value,
                    details={"verdict": sr.verdict.value, "duration_ms": round(sr.duration_ms, 2)},
                )

                # Explicit screenshot registration
                if sr.screenshot_id and sr.verdict == DogfoodVerdict.PASSED:
                    shot_meta = sr.observation.get("screenshot") if isinstance(sr.observation.get("screenshot"), dict) else sr.observation
                    prov = recorder.register_screenshot(idx1, step.id, action_id, "after", shot_meta, copy_to_step=True)
                    run.screenshots.append(prov)
                    if prov.validity_status == "valid":
                        screenshot_count += 1

                # Record step action.json / command.json / terminal_output.json
                act_path = recorder.record_step_action(idx1, step, sr, action_id=action_id)
                recorder.emit(
                    "TARGET_RESPONSE_OBSERVED",
                    step_id=step.id,
                    action_id=action_id,
                    evidence_ref=str(act_path.relative_to(evidence_dir).as_posix()),
                    details={"verdict": sr.verdict.value},
                )

                # Capture launched & launcher process identity from launch_application
                if step.action == "launch_application" and isinstance(sr.observation, dict):
                    obs = sr.observation
                    if obs.get("pid") is not None:
                        run.launched_pid = int(obs["pid"])
                    if obs.get("launcher_pid") is not None:
                        run.launcher_pid = int(obs["launcher_pid"])
                    if obs.get("launcher_executable"):
                        run.launcher_executable = str(obs["launcher_executable"])
                    if obs.get("launcher_executable_sha256"):
                        run.launcher_executable_sha256 = str(obs["launcher_executable_sha256"])
                    if obs.get("child_pids"):
                        run.child_pids = [int(x) for x in obs["child_pids"]]
                    if obs.get("executable_sha256"):
                        run.actual_executable_sha256 = str(obs["executable_sha256"]).lower()
                        run.target_executable_sha256 = run.actual_executable_sha256

                # After-state observation, state_diff.json, and automatic after.png / failure.png
                after_state: Dict[str, Any] = {}
                if is_material_gui and step.action == "close_application":
                    diff = recorder.record_close_transition(idx1, step, before_state, sr)
                    recorder.emit(
                        "LIFECYCLE_TRANSITION_OBSERVED",
                        step_id=step.id,
                        action_id=action_id,
                        evidence_ref=f"steps/{sdir.name}/state_diff.json",
                        details={"classification": diff.get("classification"), "transition_type": diff.get("transition_type")},
                    )
                elif is_material_gui and step.action != "close_application":
                    try:
                        after_state = provider.capture_state_snapshot(recording_level=scenario.evidence.recording_level)
                        recorder.emit("AFTER_STATE_CAPTURED", step_id=step.id, action_id=action_id, details={"window_title": after_state.get("window_title")})
                    except Exception:
                        after_state = {}
                    diff = recorder.record_step_state_and_diff(idx1, step, before_state, after_state)
                    recorder.emit(
                        "STATE_CHANGE_DETECTED",
                        step_id=step.id,
                        action_id=action_id,
                        evidence_ref=f"steps/{sdir.name}/state_diff.json",
                        details={"classification": diff.get("classification"), "changed_count": diff.get("changed_count", 0)},
                    )
                    if auto_before_after and not (sdir / "after.png").is_file() and screenshot_count < scenario.evidence.max_screenshots and getattr(provider, "_binding", None) is not None:
                        try:
                            a_meta = provider.capture_evidence(sdir / "after.png", f"{step.id}_after")
                            if a_meta and a_meta.get("file_path"):
                                prov = recorder.register_screenshot(idx1, step.id, action_id, "after", a_meta, copy_to_step=False)
                                run.screenshots.append(prov)
                                if prov.validity_status == "valid":
                                    screenshot_count += 1
                        except Exception:
                            pass

                if sr.verdict != DogfoodVerdict.PASSED and is_desktop and scenario.evidence.capture_failure_screenshot and getattr(provider, "_binding", None) is not None:
                    try:
                        f_meta = provider.capture_evidence(sdir / "failure.png", f"{step.id}_failure")
                        if f_meta and f_meta.get("file_path"):
                            prov = recorder.register_screenshot(idx1, step.id, action_id, "failure", f_meta, copy_to_step=False)
                            run.screenshots.append(prov)
                    except Exception:
                        pass

                if scenario.evidence.capture_process_observations and (scenario.evidence.recording_level in {"detailed", "diagnostic"} or step.action in {"launch_application", "close_application", "run_command"}):
                    recorder.record_process_observation(f"after_{step.id}", provider.get_owned_pids())

                run.step_results.append(sr)
                step_end_ev = "STEP_COMPLETED" if sr.verdict == DogfoodVerdict.PASSED else ("STEP_BLOCKED" if sr.verdict == DogfoodVerdict.BLOCKED else "STEP_FAILED")
                recorder.emit(step_end_ev, step_id=step.id, action_id=action_id, error_classification=None if sr.verdict == DogfoodVerdict.PASSED else sr.verdict.value)
                if progress_callback:
                    progress_callback("step_finished", {"step_id": step.id, "verdict": sr.verdict.value})

                if sr.verdict != DogfoodVerdict.PASSED and not step.continue_on_error:
                    aborted_verdict = sr.verdict
                    if sr.error:
                        run.errors.append(f"Step '{step.id}' ({sr.verdict.value}): {sr.error}")
                    for rem in all_steps[idx + 1:]:
                        run.step_results.append(StepResult(step_id=rem.id, action=rem.action, phase=rem.phase, verdict=DogfoodVerdict.NOT_EXECUTED))
                    break

            if scenario.scope.network == "disabled" and scenario.execution.provider in {"cli", "desktop"}:
                run.limitations.append("scope.network='disabled' governs UTAVO HTTP actions; native child processes are not OS-firewall-sandboxed.")
            run.provider_identity = provider.identity()
            recorder.provider_identity = run.provider_identity
            run.observations = provider.observe()

            if aborted_verdict not in {DogfoodVerdict.CANCELLED}:
                for assertion in scenario.assertions:
                    ar = evaluate_assertion(
                        assertion,
                        scenario=scenario,
                        provider=provider,
                        step_results=run.step_results,
                        variables=variables,
                        disposable_dir=disposable_dir,
                        before_snapshots=before_snapshots,
                    )
                    run.assertion_results.append(ar)
                    recorder.emit(
                        "ASSERTION_EVALUATED",
                        details={
                            "assertion_id": ar.assertion_id,
                            "type": ar.type,
                            "verdict": ar.verdict.value,
                            "meaningful": ar.meaningful,
                            "message": ar.message,
                        },
                        error_classification=None if ar.verdict == DogfoodVerdict.PASSED else ar.verdict.value,
                    )
            recorder.record_assertions(run.assertion_results)

        except Exception as exc:
            aborted_verdict = DogfoodVerdict.ERROR
            run.errors.append(f"Unhandled orchestrator error: {exc}")
        finally:
            recorder.emit("CLEANUP_STARTED")
            clean_res = provider.cleanup(
                disposable_dir,
                remove_disposable=scenario.cleanup.remove_owned_disposable_state,
            )
            run.cleanup_receipt = CleanupReceipt(
                attempted=True,
                succeeded=bool(clean_res.get("succeeded", False)),
                owned_pids_terminated=list(clean_res.get("owned_pids_terminated") or []),
                residual_pids=list(clean_res.get("residual_pids") or []),
                disposable_paths_removed=list(clean_res.get("disposable_paths_removed") or []),
                residual_paths=list(clean_res.get("residual_paths") or []),
                cleanup_mechanism=str(clean_res.get("cleanup_mechanism", "none")),
                errors=list(clean_res.get("errors") or []),
            )
            if scenario.evidence.capture_process_observations:
                recorder.record_process_observation("after_cleanup", run.cleanup_receipt.residual_pids)
            recorder.emit(
                "CLEANUP_COMPLETED" if run.cleanup_receipt.succeeded else "CLEANUP_FAILED",
                error_classification=None if run.cleanup_receipt.succeeded else "CLEANUP_FAILED",
                details={
                    "terminated_pids": run.cleanup_receipt.owned_pids_terminated,
                    "residual_pids": run.cleanup_receipt.residual_pids,
                },
            )
            with _ACTIVE_LOCK:
                _ACTIVE_PROVIDERS.pop(run_id, None)
                _CANCEL_FLAGS.pop(run_id, None)

        # 8. Strict final verdict determination
        meaningful_assertions = [a for a in run.assertion_results if a.meaningful]
        passed_meaningful = [a for a in meaningful_assertions if a.verdict == DogfoodVerdict.PASSED]
        failed_assertions = [a for a in run.assertion_results if a.verdict == DogfoodVerdict.FAILED]
        error_assertions = [a for a in run.assertion_results if a.verdict == DogfoodVerdict.ERROR]
        blocked_assertions = [a for a in run.assertion_results if a.verdict == DogfoodVerdict.BLOCKED]

        if aborted_verdict == DogfoodVerdict.CANCELLED or run.cancelled:
            run.verdict = DogfoodVerdict.CANCELLED
        elif aborted_verdict == DogfoodVerdict.TIMEOUT:
            run.verdict = DogfoodVerdict.TIMEOUT
        elif aborted_verdict == DogfoodVerdict.BLOCKED:
            run.verdict = DogfoodVerdict.BLOCKED
        elif aborted_verdict == DogfoodVerdict.ERROR or error_assertions:
            run.verdict = DogfoodVerdict.ERROR
        elif aborted_verdict == DogfoodVerdict.FAILED or failed_assertions:
            run.verdict = DogfoodVerdict.FAILED
        elif scenario.execution.session_mode == "observation_only":
            run.verdict = DogfoodVerdict.INCONCLUSIVE
            run.limitations.append("Observation-only session cannot produce a qualification PASS verdict.")
        elif blocked_assertions and not passed_meaningful:
            run.verdict = DogfoodVerdict.BLOCKED
        elif len(passed_meaningful) == 0:
            run.verdict = DogfoodVerdict.INCONCLUSIVE
            run.limitations.append("Zero meaningful assertions passed; run cannot be reported as PASSED.")
        else:
            run.verdict = DogfoodVerdict.PASSED

        # Required screenshots check
        if scenario.evidence.require_screenshots:
            valid_shots = [s for s in run.screenshots if s.validity_status == "valid"]
            if len(valid_shots) == 0:
                run.errors.append("Required screenshots missing or invalid; qualification cannot PASS.")
                if run.verdict == DogfoodVerdict.PASSED:
                    run.verdict = DogfoodVerdict.FAILED

        # Evidence budget check
        if recorder.budget_exhausted:
            run.errors.append(f"Evidence storage budget ({scenario.evidence.max_evidence_bytes} bytes) exhausted.")
            if run.verdict == DogfoodVerdict.PASSED:
                run.verdict = DogfoodVerdict.INCONCLUSIVE

        # Cleanup failure prevents unconditional PASSED
        if not run.cleanup_receipt.succeeded:
            run.errors.append(f"Cleanup failed: {run.cleanup_receipt.errors or run.cleanup_receipt.residual_pids or run.cleanup_receipt.residual_paths}")
            if run.verdict == DogfoodVerdict.PASSED:
                run.verdict = DogfoodVerdict.FAILED

        run.finished_at = utc_now_iso()
        run.duration_ms = (time.monotonic() - t_start) * 1000.0
        recorder.emit("RUN_COMPLETED", details={"verdict": run.verdict.value, "duration_ms": round(run.duration_ms, 2)})
        recorder.finalize(run)
        persist_run_evidence(evidence_dir, scenario, run, before_snapshots, {"cleanup": run.cleanup_receipt.model_dump(mode="json")})
        # Independent evidence audit persisted alongside run
        run.evidence_audit = audit_run_evidence(evidence_dir)
        return run
