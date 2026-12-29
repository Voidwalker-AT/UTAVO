"""Deterministic bounded Dogfood Orchestrator with Flight Recorder, cancellation, timeouts, and guaranteed cleanup."""

from __future__ import annotations

import os
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from .assertions import POST_CLEANUP_ASSERTION_TYPES, evaluate_assertion, snapshot_directory
from .auditor import audit_run_evidence
from .durable_store import DurableDogfoodStore, get_process_creation_time
from .evidence import get_run_evidence_dir, persist_run_evidence, record_screenshot_provenance
from .models import (
    AssertionResult,
    CleanupReceipt,
    CleanupState,
    RunLifecycleState,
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
from .deadline import DeadlineBudget, LaunchDiagnostics
from .preflight import run_execution_preflight
from .provenance import ProcessIdentityRecord, compute_file_sha256, verify_application_provenance
from .recorder import FlightRecorder, MATERIAL_GUI_ACTIONS
from .verdicts import compute_four_dimension_verdict
from .windows_pointer import StopController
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
        budget = DeadlineBudget(max(0.5, float(scenario.execution.timeout_seconds)), label=scenario.id)
        stop_ctrl = StopController(on_stop=lambda: provider.cancel() if hasattr(provider, "cancel") else None)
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

        store = DurableDogfoodStore(self.db_path)
        worker_pid = os.getpid()
        worker_ct = get_process_creation_time(worker_pid)
        provider.set_cancel_event(cancel_ev)

        run = DogfoodRun(
            run_id=run_id,
            lifecycle_state=RunLifecycleState.STARTING,
            cleanup_state=CleanupState.PENDING,
            launch_lane=scenario.execution.launch_lane.value if scenario.execution.launch_lane else None,
            worker_pid=worker_pid,
            worker_pid_creation_time=worker_ct,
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

        if hasattr(provider, "set_cleanup_policy"):
            provider.set_cleanup_policy(
                close_owned_application=scenario.cleanup.close_owned_application,
                terminate_descendants=scenario.cleanup.terminate_descendants,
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
            run.lifecycle_state = RunLifecycleState.BLOCKED if verdict == DogfoodVerdict.BLOCKED else RunLifecycleState.FAILED
            run.cleanup_state = CleanupState.CLEANUP_CONFIRMED
            run.cleanup_receipt.cleanup_state = CleanupState.CLEANUP_CONFIRMED
            run.finished_at = utc_now_iso()
            run.duration_ms = (time.monotonic() - t_start) * 1000.0
            recorder.record_assertions(run.assertion_results)
            recorder.emit("RUN_COMPLETED", error_classification=err_cls, details={"verdict": verdict.value})
            recorder.finalize(run)
            persist_run_evidence(evidence_dir, scenario, run, {}, {})
            run.evidence_audit = audit_run_evidence(evidence_dir)
            store.update_lifecycle(run_id, lifecycle_state=run.lifecycle_state, cleanup_state=run.cleanup_state)
            store.upsert_run_snapshot(run)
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

        # Persist run + lifecycle record BEFORE any preflight/target side effects (U-02)
        store.create_lifecycle(
            run_id=run_id,
            scenario_id=scenario.id,
            evidence_dir=evidence_dir,
            disposable_dir=disposable_dir,
            worker_pid=worker_pid,
            worker_pid_creation_time=worker_ct,
        )
        store.upsert_run_snapshot(run)

        # 4. Preflight (provider + target/scenario-specific capability preflight U-05)
        ok_pre, pre_msg = provider.preflight(scenario)
        cap_pre = provider.preflight_scenario_capabilities(scenario)
        exec_pre = run_execution_preflight(
            scenario,
            surface="orchestrator",
            working_dir=disposable_dir,
            evidence_dir=evidence_dir,
            protected_paths=self.protected_paths,
        ).model_dump()
        cap_pre = dict(cap_pre) if isinstance(cap_pre, dict) else {}
        cap_pre["execution_preflight"] = exec_pre
        run.preflight_report = cap_pre
        if ok_pre and not cap_pre.get("allowed", True):
            ok_pre = False
            reasons = cap_pre.get("blocked_reasons") or ["Scenario capability preflight blocked"]
            pre_msg = "; ".join(str(r) for r in reasons)
        recorder.emit(
            "PRECONDITION_CHECKED",
            details={"check": "provider_preflight", "ok": ok_pre, "message": pre_msg, "capability_preflight": cap_pre},
            error_classification=None if ok_pre else "PREFLIGHT_BLOCKED",
        )
        if not ok_pre:
            run.errors.append(pre_msg)
            provider.cleanup(disposable_dir, remove_disposable=scenario.cleanup.remove_owned_disposable_state)
            return _finish_early(DogfoodVerdict.BLOCKED, "PREFLIGHT_BLOCKED")

        with _ACTIVE_LOCK:
            _ACTIVE_PROVIDERS[run_id] = provider
            _CANCEL_FLAGS[run_id] = cancel_ev

        # Transition lifecycle to RUNNING and start durable cross-process cancellation watcher (U-01)
        run.lifecycle_state = RunLifecycleState.RUNNING
        store.update_lifecycle(run_id, lifecycle_state=RunLifecycleState.RUNNING, disposable_dir=disposable_dir)
        store.upsert_run_snapshot(run)

        _stop_watcher = threading.Event()

        def _watch_durable_cancel() -> None:
            while not _stop_watcher.wait(0.1):
                try:
                    req, req_at = store.is_cancel_requested(run_id)
                    if req:
                        run.cancel_requested_at = req_at or utc_now_iso()
                        if not cancel_ev.is_set():
                            cancel_ev.set()
                            stop_ctrl.trigger_stop("durable_cancel")
                            try:
                                provider.cancel()
                            except Exception:
                                pass
                        return
                except Exception:
                    pass

        _watcher_thread = threading.Thread(target=_watch_durable_cancel, name=f"utavo-cancel-{run_id}", daemon=True)
        _watcher_thread.start()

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

                store.record_action_intent(
                    run_id=run_id,
                    action_id=action_id,
                    step_id=step.id,
                    step_index=idx1,
                    action=step.action,
                    intent={"action": step.action, "description": step.description, "phase": step.phase},
                )
                store.update_lifecycle(
                    run_id,
                    current_step_id=step.id,
                    current_action_id=action_id,
                    owned_pids=provider.get_owned_pids(),
                    ulvo_session_id=provider.get_ulvo_session_id(),
                )
                recorder.emit("ACTION_PLANNED", step_id=step.id, action_id=action_id, details={"action": step.action, "description": step.description})
                store.record_action_dispatched(run_id, action_id)
                recorder.emit("ACTION_DISPATCHED", step_id=step.id, action_id=action_id, details={"action": step.action})

                if step.action == "capture_screenshot" and screenshot_count >= scenario.evidence.max_screenshots:
                    sr = StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.BLOCKED, error=f"Screenshot retention limit ({scenario.evidence.max_screenshots}) reached")
                else:
                    sr = provider.execute_action(step, scenario, variables, disposable_dir, evidence_dir, step_timeout)

                if sr.verdict == DogfoodVerdict.CANCELLED or cancel_ev.is_set():
                    run.cancelled = True
                store.record_action_receipt(
                    run_id=run_id,
                    action_id=action_id,
                    receipt={"verdict": sr.verdict.value, "duration_ms": round(sr.duration_ms, 2), "exit_code": sr.exit_code},
                    verdict=sr.verdict.value,
                    error=sr.error,
                    cancelled=(sr.verdict == DogfoodVerdict.CANCELLED),
                )
                ulvo_sid_now = provider.get_ulvo_session_id()
                if ulvo_sid_now:
                    run.ulvo_session_id = ulvo_sid_now
                store.update_lifecycle(
                    run_id,
                    owned_pids=provider.get_owned_pids(),
                    ulvo_session_id=ulvo_sid_now,
                )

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
                    if assertion.type in POST_CLEANUP_ASSERTION_TYPES:
                        continue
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
                            "phase": "pre_cleanup",
                        },
                        error_classification=None if ar.verdict == DogfoodVerdict.PASSED else ar.verdict.value,
                    )
            recorder.record_assertions(run.assertion_results)

        except Exception as exc:
            aborted_verdict = DogfoodVerdict.ERROR
            run.errors.append(f"Unhandled orchestrator error: {exc}")
        finally:
            _stop_watcher.set()
            _watcher_thread.join(timeout=1.0)
            if hasattr(provider, "collect_crash_and_dialog_events"):
                try:
                    detected_crashes = provider.collect_crash_and_dialog_events() or []
                    if detected_crashes:
                        run.crash_events.extend(detected_crashes)
                        recorder.emit("CRASH_OR_DIALOG_DETECTED", error_classification="TARGET_CRASH_OR_DIALOG", details={"count": len(detected_crashes), "events": detected_crashes})
                except Exception:
                    pass
            store.update_lifecycle(
                run_id,
                cleanup_state=CleanupState.IN_PROGRESS,
                reconciliation={
                    "close_owned_application": scenario.cleanup.close_owned_application,
                    "terminate_descendants": scenario.cleanup.terminate_descendants,
                    "owned_process_identities": provider.get_owned_identities_snapshot() if hasattr(provider, "get_owned_identities_snapshot") else [],
                    "attached_process_identities": provider.get_attached_identities_snapshot() if hasattr(provider, "get_attached_identities_snapshot") else [],
                },
            )
            recorder.emit("CLEANUP_STARTED")
            clean_res = provider.cleanup(
                disposable_dir,
                remove_disposable=scenario.cleanup.remove_owned_disposable_state,
                close_owned_application=scenario.cleanup.close_owned_application,
                terminate_descendants=scenario.cleanup.terminate_descendants,
            )
            raw_cstate = clean_res.get("cleanup_state")
            if raw_cstate and raw_cstate in {c.value for c in CleanupState}:
                cstate = CleanupState(raw_cstate)
            elif bool(clean_res.get("succeeded", False)):
                cstate = CleanupState.CLEANUP_CONFIRMED
            else:
                cstate = CleanupState.CLEANUP_FAILED
            valid_terminal_cleanup = {
                CleanupState.CLEANUP_CONFIRMED,
                CleanupState.KEPT_ALIVE,
                CleanupState.DETACHED,
            }
            clean_ok = bool(clean_res.get("succeeded", False)) and cstate in valid_terminal_cleanup
            run.cleanup_state = cstate
            if clean_res.get("ulvo_session_id"):
                run.ulvo_session_id = str(clean_res["ulvo_session_id"])
            run.cleanup_receipt = CleanupReceipt(
                attempted=True,
                succeeded=clean_ok,
                cleanup_state=cstate,
                owned_pids_terminated=list(clean_res.get("owned_pids_terminated") or []),
                gracefully_closed_pids=list(clean_res.get("gracefully_closed_pids") or []),
                kept_alive_pids=list(clean_res.get("kept_alive_pids") or []),
                detached_pids=list(clean_res.get("detached_pids") or []),
                residual_pids=list(clean_res.get("residual_pids") or []),
                unverified_pids=list(clean_res.get("unverified_pids") or []),
                pid_reused_skipped=list(clean_res.get("pid_reused_skipped") or []),
                process_dispositions=list(clean_res.get("process_dispositions") or []),
                owned_tree_snapshot=list(clean_res.get("owned_tree_snapshot") or []),
                disposable_paths_removed=list(clean_res.get("disposable_paths_removed") or []),
                residual_paths=list(clean_res.get("residual_paths") or []),
                cleanup_mechanism=str(clean_res.get("cleanup_mechanism", "none")),
                close_owned_application_policy=scenario.cleanup.close_owned_application,
                terminate_descendants_policy=scenario.cleanup.terminate_descendants,
                errors=list(clean_res.get("errors") or []),
                ulvo_session_id=clean_res.get("ulvo_session_id"),
                ulvo_cleanup_verdict=clean_res.get("ulvo_cleanup_verdict"),
                ulvo_post_close_verified=clean_res.get("ulvo_post_close_verified"),
                ulvo_close_report=clean_res.get("ulvo_close_report"),
            )
            if scenario.evidence.capture_process_observations:
                recorder.record_process_observation("after_cleanup", run.cleanup_receipt.residual_pids)
            if cstate == CleanupState.KEPT_ALIVE and run.cleanup_receipt.succeeded:
                cleanup_ev = "CLEANUP_KEPT_ALIVE"
                cleanup_err_cls = None
            elif cstate == CleanupState.DETACHED and run.cleanup_receipt.succeeded:
                cleanup_ev = "CLEANUP_DETACHED"
                cleanup_err_cls = None
            elif run.cleanup_receipt.succeeded:
                cleanup_ev = "CLEANUP_COMPLETED"
                cleanup_err_cls = None
            elif cstate == CleanupState.CLEANUP_UNCONFIRMED:
                cleanup_ev = "CLEANUP_UNCONFIRMED"
                cleanup_err_cls = "CLEANUP_UNCONFIRMED"
            else:
                cleanup_ev = "CLEANUP_FAILED"
                cleanup_err_cls = "CLEANUP_FAILED"
            recorder.emit(
                cleanup_ev,
                error_classification=cleanup_err_cls,
                details={
                    "cleanup_state": cstate.value,
                    "terminated_pids": run.cleanup_receipt.owned_pids_terminated,
                    "gracefully_closed_pids": run.cleanup_receipt.gracefully_closed_pids,
                    "kept_alive_pids": run.cleanup_receipt.kept_alive_pids,
                    "detached_pids": run.cleanup_receipt.detached_pids,
                    "residual_pids": run.cleanup_receipt.residual_pids,
                    "unverified_pids": run.cleanup_receipt.unverified_pids,
                    "pid_reused_skipped": run.cleanup_receipt.pid_reused_skipped,
                },
            )
            if aborted_verdict not in {DogfoodVerdict.CANCELLED}:
                post_cleanup_ran = False
                for assertion in scenario.assertions:
                    if assertion.type not in POST_CLEANUP_ASSERTION_TYPES:
                        continue
                    post_cleanup_ran = True
                    ar = evaluate_assertion(
                        assertion,
                        scenario=scenario,
                        provider=provider,
                        step_results=run.step_results,
                        variables=variables,
                        disposable_dir=disposable_dir,
                        before_snapshots=before_snapshots,
                        cleanup_receipt=run.cleanup_receipt,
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
                            "phase": "post_cleanup",
                        },
                        error_classification=None if ar.verdict == DogfoodVerdict.PASSED else ar.verdict.value,
                    )
                if post_cleanup_ran:
                    recorder.record_assertions(run.assertion_results)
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

        # Target/child crash or owned error dialog prevents unconditional PASSED
        if run.crash_events:
            run.errors.append(f"Detected {len(run.crash_events)} target/child crash or owned error dialog event(s); qualification cannot PASS.")
            if run.verdict == DogfoodVerdict.PASSED:
                run.verdict = DogfoodVerdict.FAILED

        # Cleanup failure prevents unconditional PASSED
        if not run.cleanup_receipt.succeeded:
            run.errors.append(f"Cleanup failed: {run.cleanup_receipt.errors or run.cleanup_receipt.residual_pids or run.cleanup_receipt.residual_paths}")
            if run.verdict == DogfoodVerdict.PASSED:
                run.verdict = DogfoodVerdict.FAILED

        verdict_to_lifecycle = {
            DogfoodVerdict.PASSED: RunLifecycleState.COMPLETED,
            DogfoodVerdict.CANCELLED: RunLifecycleState.CANCELLED,
            DogfoodVerdict.TIMEOUT: RunLifecycleState.TIMED_OUT,
            DogfoodVerdict.BLOCKED: RunLifecycleState.BLOCKED,
            DogfoodVerdict.FAILED: RunLifecycleState.FAILED,
            DogfoodVerdict.ERROR: RunLifecycleState.FAILED,
            DogfoodVerdict.INCONCLUSIVE: RunLifecycleState.COMPLETED,
            DogfoodVerdict.NOT_EXECUTED: RunLifecycleState.FAILED,
        }
        run.lifecycle_state = verdict_to_lifecycle.get(run.verdict, RunLifecycleState.COMPLETED)
        if run.cleanup_state == CleanupState.CLEANUP_UNCONFIRMED:
            run.reconciliation_required = True
        run.finished_at = utc_now_iso()
        run.duration_ms = (time.monotonic() - t_start) * 1000.0
        recorder.emit("RUN_COMPLETED", details={"verdict": run.verdict.value, "lifecycle_state": run.lifecycle_state.value, "cleanup_state": run.cleanup_state.value, "duration_ms": round(run.duration_ms, 2)})
        recorder.finalize(run)
        # Populate launch diagnostics & application provenance (v1.5.0)
        b_pid = getattr(getattr(provider, "_binding", None), "pid", None)
        b_hwnd = getattr(getattr(provider, "_binding", None), "hwnd", None)
        b_exe = getattr(getattr(provider, "_binding", None), "executable_path", None) or scenario.target.executable
        run.launch_diagnostics = budget.to_launch_diagnostics(
            launcher_pid=b_pid,
            window_owner_pid=b_pid,
            discovered_hwnds=[b_hwnd] if isinstance(b_hwnd, int) and b_hwnd > 0 else [],
        ).model_dump(mode="json")
        if b_pid or scenario.target.executable:
            rec = ProcessIdentityRecord(
                pid=int(b_pid or 0),
                executable_path=str(b_exe) if b_exe else None,
                executable_sha256=compute_file_sha256(Path(b_exe)) if b_exe and Path(b_exe).is_file() else None,
            )
            exp_sha_norm = (scenario.target.executable_sha256 or "").strip().lower()
            launcher_sha_norm = (run.launcher_executable_sha256 or "").strip().lower()
            same_basename_child_handoff = bool(
                run.launcher_pid
                and run.launcher_executable
                and launcher_sha_norm
                and exp_sha_norm
                and launcher_sha_norm == exp_sha_norm
                and b_pid
                and int(b_pid) in (run.child_pids or [])
                and b_exe
                and Path(str(b_exe)).name.lower() == Path(str(run.launcher_executable)).name.lower()
            )
            if same_basename_child_handoff:
                prov_launcher = ProcessIdentityRecord(
                    pid=int(run.launcher_pid or 0),
                    executable_path=str(run.launcher_executable),
                    executable_sha256=run.launcher_executable_sha256,
                )
                prov_chain = [int(run.launcher_pid or 0), int(b_pid or 0)]
                prov_window_owner = None
            else:
                prov_launcher = rec if b_pid else None
                prov_chain = []
                prov_window_owner = rec if b_hwnd else None
            run.application_provenance = verify_application_provenance(
                expected_executable=scenario.target.executable,
                expected_sha256=scenario.target.executable_sha256,
                launcher=prov_launcher,
                window_owner=prov_window_owner,
                hwnd=b_hwnd,
                parent_child_chain=prov_chain,
                session_mode=scenario.execution.session_mode,
            ).model_dump(mode="json")
        persist_run_evidence(evidence_dir, scenario, run, before_snapshots, {"cleanup": run.cleanup_receipt.model_dump(mode="json")})
        # Independent evidence audit persisted alongside run
        run.evidence_audit = audit_run_evidence(evidence_dir)
        fdv = compute_four_dimension_verdict(
            run,
            audit_report=run.evidence_audit,
            preflight_report=exec_pre,
            provenance=run.application_provenance if b_pid else None,
            session_mode=scenario.execution.session_mode,
            qualification_scope=getattr(scenario, "qualification_scope", "operational"),
            claimed_capabilities=getattr(scenario, "claimed_capabilities", None),
        )
        run.four_dimension_verdict = fdv.model_dump(mode="json")
        # Phase U04: Establish one authoritative qualification verdict while preserving raw behavioral outcome
        run.raw_behavioral_verdict = run.verdict
        if run.verdict == DogfoodVerdict.PASSED:
            _overall = fdv.overall_qualification_status.value
            if _overall == "VERIFIED_FAIL":
                run.verdict = DogfoodVerdict.FAILED
                run.lifecycle_state = RunLifecycleState.FAILED
            elif _overall in ("BLOCKED_ENVIRONMENT", "BLOCKED_EXTERNAL"):
                run.verdict = DogfoodVerdict.BLOCKED
                run.lifecycle_state = RunLifecycleState.BLOCKED
            elif _overall == "NOT_EXECUTED":
                run.verdict = DogfoodVerdict.NOT_EXECUTED
                run.lifecycle_state = RunLifecycleState.FAILED
            elif _overall in ("INCONCLUSIVE", "UNSUPPORTED"):
                run.verdict = DogfoodVerdict.INCONCLUSIVE
                run.lifecycle_state = RunLifecycleState.COMPLETED
        # Persist immutable post-audit qualification receipts alongside evidence bundle
        try:
            (evidence_dir / "evidence_audit.json").write_text(
                json.dumps(run.evidence_audit, indent=2, ensure_ascii=True, default=str),
                encoding="utf-8",
            )
            (evidence_dir / "qualification_verdict.json").write_text(
                json.dumps(
                    {
                        "run_id": run.run_id,
                        "authoritative_verdict": run.verdict.value,
                        "raw_behavioral_verdict": run.raw_behavioral_verdict.value if run.raw_behavioral_verdict else None,
                        "four_dimension_verdict": run.four_dimension_verdict,
                    },
                    indent=2,
                    ensure_ascii=True,
                    default=str,
                ),
                encoding="utf-8",
            )
        except Exception:
            pass
        _retained_pids = sorted(
            set(int(p) for p in (run.cleanup_receipt.residual_pids or []) if p)
            | set(int(p) for p in (run.cleanup_receipt.unverified_pids or []) if p)
        )
        _owned_idents_payload = [
            i.to_dict() if hasattr(i, "to_dict") else i
            for i in getattr(provider, "_owned_process_identities", {}).values()
        ] if hasattr(provider, "_owned_process_identities") else []
        store.update_lifecycle(
            run_id,
            lifecycle_state=run.lifecycle_state,
            cleanup_state=run.cleanup_state,
            owned_pids=_retained_pids,
            ulvo_session_id=run.ulvo_session_id,
            ulvo_session_status=run.cleanup_receipt.ulvo_cleanup_verdict,
            reconciliation={
                "owned_process_identities": _owned_idents_payload,
                "residual_pids": list(run.cleanup_receipt.residual_pids or []),
                "unverified_pids": list(run.cleanup_receipt.unverified_pids or []),
                "cleanup_state": run.cleanup_state.value,
            } if (_retained_pids or _owned_idents_payload) else None,
        )
        store.upsert_run_snapshot(run)
        return run
