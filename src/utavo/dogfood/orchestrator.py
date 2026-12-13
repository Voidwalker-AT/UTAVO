"""Deterministic bounded Dogfood Orchestrator with cancellation, timeouts, and guaranteed cleanup."""

from __future__ import annotations

import os
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from .assertions import evaluate_assertion, snapshot_directory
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
    """Executes validated, approved DogfoodScenarios deterministically with guaranteed cleanup."""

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

        # Prevent unbounded recursive self-dogfooding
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
            target_executable_sha256=sha256_file(Path(scenario.target.executable)) if scenario.target.executable and Path(scenario.target.executable).is_file() else scenario.target.executable_sha256,
            provider_identity=prov_identity,
            approval_id=approval.approval_id if approval else None,
            authority_level=scenario.scope.authority_level,
            evidence_dir=str(evidence_dir),
        )

        if depth > MAX_SELF_DOGFOOD_DEPTH:
            run.verdict = DogfoodVerdict.BLOCKED
            run.errors.append(f"Self-dogfood recursion depth limit exceeded (depth={depth} > {MAX_SELF_DOGFOOD_DEPTH})")
            run.finished_at = utc_now_iso()
            run.duration_ms = (time.monotonic() - t_start) * 1000.0
            persist_run_evidence(evidence_dir, scenario, run, {}, {})
            return run

        # 1. Validate
        _, val_res = validate_scenario_dict(scenario.canonical_dict())
        if not val_res.valid:
            run.verdict = DogfoodVerdict.ERROR
            run.errors.extend([f"{i.code}: {i.message}" for i in val_res.issues])
            run.finished_at = utc_now_iso()
            run.duration_ms = (time.monotonic() - t_start) * 1000.0
            persist_run_evidence(evidence_dir, scenario, run, {}, {})
            return run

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
        if not safety_res.allowed:
            run.verdict = DogfoodVerdict.BLOCKED
            run.errors.extend(safety_res.violations)
            provider.cleanup(disposable_dir, remove_disposable=scenario.cleanup.remove_owned_disposable_state)
            run.finished_at = utc_now_iso()
            run.duration_ms = (time.monotonic() - t_start) * 1000.0
            persist_run_evidence(evidence_dir, scenario, run, {}, {})
            return run

        # 4. Preflight
        ok_pre, pre_msg = provider.preflight(scenario)
        if not ok_pre:
            run.verdict = DogfoodVerdict.BLOCKED
            run.errors.append(pre_msg)
            provider.cleanup(disposable_dir, remove_disposable=scenario.cleanup.remove_owned_disposable_state)
            run.finished_at = utc_now_iso()
            run.duration_ms = (time.monotonic() - t_start) * 1000.0
            persist_run_evidence(evidence_dir, scenario, run, {}, {})
            return run

        # Register active run for cancellation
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

        # Capture before snapshots for unchanged-file / unchanged-dir assertions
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

        try:
            # 5. Execute steps deterministically
            for idx, step in enumerate(all_steps):
                if cancel_ev.is_set():
                    aborted_verdict = DogfoodVerdict.CANCELLED
                    run.cancelled = True
                    for rem in all_steps[idx:]:
                        run.step_results.append(StepResult(step_id=rem.id, action=rem.action, phase=rem.phase, verdict=DogfoodVerdict.NOT_EXECUTED))
                    break

                remaining_s = overall_deadline - time.monotonic()
                if remaining_s <= 0:
                    aborted_verdict = DogfoodVerdict.TIMEOUT
                    run.errors.append(f"Overall scenario timeout ({scenario.execution.timeout_seconds}s) exceeded before step '{step.id}'")
                    for rem in all_steps[idx:]:
                        run.step_results.append(StepResult(step_id=rem.id, action=rem.action, phase=rem.phase, verdict=DogfoodVerdict.NOT_EXECUTED))
                    break

                step_timeout = min(step.timeout_seconds or scenario.execution.step_timeout_seconds, remaining_s)
                if progress_callback:
                    progress_callback("step_started", {"step_id": step.id, "index": idx, "total": len(all_steps)})

                # Enforce bounded screenshot count
                if step.action == "capture_screenshot" and screenshot_count >= scenario.evidence.max_screenshots:
                    sr = StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.BLOCKED, error=f"Screenshot retention limit ({scenario.evidence.max_screenshots}) reached")
                else:
                    sr = provider.execute_action(step, scenario, variables, disposable_dir, evidence_dir, step_timeout)

                if sr.screenshot_id and sr.verdict == DogfoodVerdict.PASSED:
                    screenshot_count += 1
                    shot_meta = sr.observation.get("screenshot") if isinstance(sr.observation.get("screenshot"), dict) else sr.observation
                    run.screenshots.append(record_screenshot_provenance(run_id, step.id, shot_meta, scenario_id=scenario.id))

                run.step_results.append(sr)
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
        # Refresh provider identity after launch/backend selection
            run.provider_identity = provider.identity()
            run.observations = provider.observe()

            # 6. Evaluate independent assertions (unless cancelled/blocked before any step)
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

        except Exception as exc:
            aborted_verdict = DogfoodVerdict.ERROR
            run.errors.append(f"Unhandled orchestrator error: {exc}")
        finally:
            # 7. Guaranteed cleanup attempt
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
            with _ACTIVE_LOCK:
                _ACTIVE_PROVIDERS.pop(run_id, None)
                _CANCEL_FLAGS.pop(run_id, None)

        # 8. Determine final verdict strictly (false-green prevention + cleanup escalation)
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
        elif blocked_assertions and not passed_meaningful:
            run.verdict = DogfoodVerdict.BLOCKED
        elif len(passed_meaningful) == 0:
            run.verdict = DogfoodVerdict.INCONCLUSIVE
            run.limitations.append("Zero meaningful assertions passed; run cannot be reported as PASSED.")
        else:
            run.verdict = DogfoodVerdict.PASSED

        # Cleanup failure prevents unconditional PASSED
        if not run.cleanup_receipt.succeeded:
            run.errors.append(f"Cleanup failed: {run.cleanup_receipt.errors or run.cleanup_receipt.residual_pids or run.cleanup_receipt.residual_paths}")
            if run.verdict == DogfoodVerdict.PASSED:
                run.verdict = DogfoodVerdict.FAILED

        run.finished_at = utc_now_iso()
        run.duration_ms = (time.monotonic() - t_start) * 1000.0
        persist_run_evidence(evidence_dir, scenario, run, before_snapshots, {"cleanup": run.cleanup_receipt.model_dump(mode="json")})
        return run
