"""Centrally controlled reusable V3 robustness evaluators across UTAVO domains (Beta.3 Phase 8).

Trust boundary:
- Adapters collect raw runtime observations under bounded controlled perturbations.
- These evaluators independently determine PASSED / FAILED / ERROR / BLOCKED verdicts
  and tag achieved verification depth as V3_robustness (or V0_unverified on failure).
"""

from __future__ import annotations

import math
from typing import Any, Dict, List, Tuple

from ..models.qualification import RequirementVerdict
from .ulvo_agent_client import FailureClassification

_CRASH_MARKERS = (
    "Traceback (most recent call last):",
    "Segmentation fault",
    "SyntaxError:",
    "UnhandledPromiseRejection",
)


def _v3_result(
    verdict: RequirementVerdict,
    message: str,
    details: Dict[str, Any],
    limitation: str,
) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    achieved = verdict == RequirementVerdict.PASSED
    return (
        verdict,
        message,
        {
            "verification_mode": "runtime_robustness_v3",
            "required_depth": "V3_robustness",
            "verification_depth": "V3_robustness" if achieved else "V0_unverified",
            "depth_achieved": achieved,
            "evidence_limitations": limitation,
            **details,
        },
    )


def evaluate_cli_robustness_v3(observed: Dict[str, Any]) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    """V3 robustness oracle for CLI applications: malformed/Unicode/space args & deterministic exit."""
    cases: List[Dict[str, Any]] = observed.get("cases") or []
    if not cases:
        return _v3_result(
            RequirementVerdict.ERROR,
            "Missing CLI V3 robustness observations.",
            {"failure_classification": FailureClassification.MISSING_EVIDENCE},
            "Requires bounded CLI perturbation cases.",
        )
    failures: List[str] = []
    for c in cases:
        name = str(c.get("case", "unknown"))
        rc = c.get("exit_code")
        combined = f"{c.get('stdout', '')}\n{c.get('stderr', '')}"
        if c.get("timed_out"):
            failures.append(f"{name}: timed out")
        elif any(m in combined for m in _CRASH_MARKERS):
            failures.append(f"{name}: unhandled crash/traceback")
        elif c.get("expect_nonzero") and rc == 0:
            failures.append(f"{name}: expected non-zero rejection, got 0")
        elif c.get("expect_zero") and rc != 0:
            failures.append(f"{name}: expected exit 0, got {rc}")
    if failures:
        return _v3_result(
            RequirementVerdict.FAILED,
            f"CLI V3 robustness failed ({len(failures)}/{len(cases)} cases): " + "; ".join(failures[:3]),
            {"failed_cases": failures, "total_cases": len(cases), "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE},
            "Bounded CLI perturbation testing; does not cover exhaustive fuzzing.",
        )
    return _v3_result(
        RequirementVerdict.PASSED,
        f"CLI V3 robustness passed ({len(cases)}/{len(cases)} perturbation cases cleanly handled).",
        {"total_cases": len(cases), "failure_classification": FailureClassification.NONE},
        "Bounded CLI perturbation testing; does not cover exhaustive fuzzing.",
    )


def evaluate_http_api_robustness_v3(observed: Dict[str, Any]) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    """V3 robustness oracle for HTTP APIs: malformed JSON, unsupported method, 404, no 5xx stacktrace."""
    probes: List[Dict[str, Any]] = observed.get("probes") or []
    if not probes:
        return _v3_result(
            RequirementVerdict.ERROR,
            "Missing HTTP API V3 robustness probe observations.",
            {"failure_classification": FailureClassification.MISSING_EVIDENCE},
            "Requires controlled HTTP negative/boundary probes.",
        )
    failures: List[str] = []
    for p in probes:
        name = str(p.get("probe", "unknown"))
        status = p.get("status_code")
        body = str(p.get("body", ""))
        allowed = p.get("allowed_statuses") or [400, 404, 405, 422]
        if status is None or int(status) >= 500:
            failures.append(f"{name}: server error status={status}")
        elif int(status) not in allowed:
            failures.append(f"{name}: unexpected status={status} (allowed={allowed})")
        if any(m in body for m in _CRASH_MARKERS):
            failures.append(f"{name}: leaked internal traceback in HTTP response body")
    if failures:
        return _v3_result(
            RequirementVerdict.FAILED,
            f"HTTP API V3 robustness failed ({len(failures)}/{len(probes)} probes): " + "; ".join(failures[:3]),
            {"failed_probes": failures, "total_probes": len(probes), "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE},
            "Bounded HTTP negative/boundary probes; does not replace full load/penetration testing.",
        )
    return _v3_result(
        RequirementVerdict.PASSED,
        f"HTTP API V3 robustness passed ({len(probes)}/{len(probes)} negative/boundary probes cleanly rejected).",
        {"total_probes": len(probes), "failure_classification": FailureClassification.NONE},
        "Bounded HTTP negative/boundary probes; does not replace full load/penetration testing.",
    )


def evaluate_db_robustness_v3(observed: Dict[str, Any]) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    """V3 robustness oracle for relational DBs: constraint violation rejection & transaction rollback."""
    constraint_rejected = observed.get("constraint_violation_rejected") is True
    rollback_preserved = observed.get("rollback_state_preserved") is True
    post_error_healthy = observed.get("post_error_query_succeeded") is True
    if not (constraint_rejected and rollback_preserved and post_error_healthy):
        return _v3_result(
            RequirementVerdict.FAILED,
            f"Database V3 robustness failed (constraint_rejected={constraint_rejected}, rollback_preserved={rollback_preserved}, post_error_healthy={post_error_healthy}).",
            {**observed, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE},
            "Bounded transactional constraint/rollback probe; does not test high-concurrency crash recovery.",
        )
    return _v3_result(
        RequirementVerdict.PASSED,
        "Database V3 robustness passed (constraint rejection, rollback atomicity, and post-error recovery verified).",
        {**observed, "failure_classification": FailureClassification.NONE},
        "Bounded transactional constraint/rollback probe; does not test high-concurrency crash recovery.",
    )


def evaluate_agent_robustness_v3(observed: Dict[str, Any]) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    """V3 robustness oracle for AI Agent gateways: malformed request & unknown operation refusal."""
    malformed_rejected = observed.get("malformed_request_rejected") is True
    unknown_op_rejected = observed.get("unknown_operation_rejected") is True
    no_unintended_mutation = observed.get("no_unintended_mutation") is True
    if not (malformed_rejected and unknown_op_rejected and no_unintended_mutation):
        return _v3_result(
            RequirementVerdict.FAILED,
            f"AI Agent V3 robustness failed (malformed_rejected={malformed_rejected}, unknown_op_rejected={unknown_op_rejected}, no_unintended_mutation={no_unintended_mutation}).",
            {**observed, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE},
            "Bounded agent contract perturbation probe; does not guarantee prompt-injection immunity.",
        )
    return _v3_result(
        RequirementVerdict.PASSED,
        "AI Agent V3 robustness passed (malformed input rejection, unknown operation refusal, and zero unintended mutation verified).",
        {**observed, "failure_classification": FailureClassification.NONE},
        "Bounded agent contract perturbation probe; does not guarantee prompt-injection immunity.",
    )


def evaluate_bridge_robustness_v3(observed: Dict[str, Any]) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    """V3 robustness oracle for protocol bridges: malformed frame rejection & session recovery."""
    malformed_frame_rejected = observed.get("malformed_frame_rejected") is True
    unknown_method_error = observed.get("unknown_method_error_code") is not None
    recovered_next_request = observed.get("recovered_on_next_valid_frame") is True
    if not (malformed_frame_rejected and unknown_method_error and recovered_next_request):
        return _v3_result(
            RequirementVerdict.FAILED,
            f"Protocol bridge V3 robustness failed (malformed_frame_rejected={malformed_frame_rejected}, unknown_method_error={unknown_method_error}, recovered={recovered_next_request}).",
            {**observed, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE},
            "Bounded protocol frame-corruption probe; does not cover network partition stress.",
        )
    return _v3_result(
        RequirementVerdict.PASSED,
        "Protocol bridge V3 robustness passed (malformed frame rejection, structured error code, and post-error recovery verified).",
        {**observed, "failure_classification": FailureClassification.NONE},
        "Bounded protocol frame-corruption probe; does not cover network partition stress.",
    )


def evaluate_orchestrator_robustness_v3(observed: Dict[str, Any]) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    """V3 robustness oracle for runtime orchestrators: invalid command failure & zero leaked sessions."""
    invalid_clean_fail = observed.get("invalid_command_clean_failure") is True
    leaked_sessions = int(observed.get("leaked_sessions_after_run", -1))
    leaked_processes = int(observed.get("leaked_processes_after_run", -1))
    if not invalid_clean_fail or leaked_sessions != 0 or leaked_processes != 0:
        return _v3_result(
            RequirementVerdict.FAILED,
            f"Runtime orchestrator V3 robustness failed (invalid_clean_fail={invalid_clean_fail}, leaked_sessions={leaked_sessions}, leaked_processes={leaked_processes}).",
            {**observed, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE},
            "Bounded orchestrator fault-injection and hygiene check; does not stress-test multi-host scheduling.",
        )
    return _v3_result(
        RequirementVerdict.PASSED,
        "Runtime orchestrator V3 robustness passed (clean failure on invalid command, 0 leaked sessions, 0 leaked processes).",
        {**observed, "failure_classification": FailureClassification.NONE},
        "Bounded orchestrator fault-injection and hygiene check; does not stress-test multi-host scheduling.",
    )


def evaluate_dl_robustness_v3(observed: Dict[str, Any]) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    """V3 robustness oracle for Deep Learning models: batch-size invariance, deterministic eval, & boundary stability."""
    batch1_finite = observed.get("batch1_output_finite") is True
    batchn_finite = observed.get("batchn_output_finite") is True
    eval_deterministic = observed.get("eval_deterministic_diff")
    bad_shape_rejected = observed.get("mismatched_shape_rejected") is True
    extreme_scale_handled = observed.get("extreme_scale_no_crash") is True

    det_ok = (
        isinstance(eval_deterministic, (int, float))
        and math.isfinite(eval_deterministic)
        and eval_deterministic <= 1e-5
    )
    if not (batch1_finite and batchn_finite and det_ok and bad_shape_rejected and extreme_scale_handled):
        return _v3_result(
            RequirementVerdict.FAILED,
            f"DL V3 robustness failed (batch1={batch1_finite}, batchn={batchn_finite}, det_diff={eval_deterministic}, bad_shape_rejected={bad_shape_rejected}, extreme_scale_handled={extreme_scale_handled}).",
            {**observed, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE},
            "Bounded synthetic numerical/shape perturbation check; does not certify adversarial ML robustness (PGD/AutoAttack).",
        )
    return _v3_result(
        RequirementVerdict.PASSED,
        f"DL V3 robustness passed (batch-1/N finite, eval deterministic diff={eval_deterministic:.2e}, mismatched shape rejected, extreme scale safe).",
        {**observed, "failure_classification": FailureClassification.NONE},
        "Bounded synthetic numerical/shape perturbation check; does not certify adversarial ML robustness (PGD/AutoAttack).",
    )


def evaluate_object_detector_contract(observed: Dict[str, Any]) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    """Reusable V2 behavioral contract evaluator for deep_learning.object_detector models."""
    boxes_finite = observed.get("boxes_finite") is True
    scores_finite = observed.get("scores_finite") is True
    box_dim = int(observed.get("box_coord_dim") or 0)
    geometry_valid = observed.get("box_geometry_valid") is True
    scores_bounded = observed.get("scores_in_valid_range") is True
    input_ndim = int(observed.get("input_ndim") or 0)

    if not (boxes_finite and scores_finite and box_dim >= 4 and geometry_valid and scores_bounded and input_ndim >= 3):
        return (
            RequirementVerdict.FAILED,
            f"Object detector contract failed (input_ndim={input_ndim}, box_dim={box_dim}, boxes_finite={boxes_finite}, scores_finite={scores_finite}, geometry_valid={geometry_valid}, scores_bounded={scores_bounded}).",
            {
                "verification_mode": "runtime_behavioral_ulvo",
                "required_depth": "V2_behavioral",
                "verification_depth": "V0_unverified",
                "depth_achieved": False,
                "evidence_limitations": "Verifies bounded synthetic image input, finite box coordinates (dim>=4), valid box geometry, and finite bounded scores; does not certify mAP on COCO/real datasets.",
                "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE,
                **observed,
            },
        )
    return (
        RequirementVerdict.PASSED,
        f"Object detector contract verified (input_ndim={input_ndim}, box_dim={box_dim}, finite boxes/scores, valid geometry).",
        {
            "verification_mode": "runtime_behavioral_ulvo",
            "required_depth": "V2_behavioral",
            "verification_depth": "V2_behavioral",
            "depth_achieved": True,
            "evidence_limitations": "Verifies bounded synthetic image input, finite box coordinates (dim>=4), valid box geometry, and finite bounded scores; does not certify mAP on COCO/real datasets.",
            "failure_classification": FailureClassification.NONE,
            **observed,
        },
    )


V3_ROBUSTNESS_EVALUATORS = {
    "cli.robustness.boundary_and_malformed_inputs": evaluate_cli_robustness_v3,
    "http.robustness.malformed_and_method_handling": evaluate_http_api_robustness_v3,
    "db.robustness.constraint_and_rollback": evaluate_db_robustness_v3,
    "agent.robustness.schema_and_rejection": evaluate_agent_robustness_v3,
    "bridge.robustness.malformed_frame_rejection": evaluate_bridge_robustness_v3,
    "orchestrator.robustness.isolation_and_cleanup": evaluate_orchestrator_robustness_v3,
    "dl.robustness.numerical_and_shape_perturbation": evaluate_dl_robustness_v3,
}
