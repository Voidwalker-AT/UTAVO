"""UTAVO v1.5.0 Phase 7 — Independent 4-dimension behavioral qualification verdicts."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from .models import CleanupState, DogfoodRun, DogfoodVerdict


class DimensionVerdict(str, Enum):
    VERIFIED_PASS = "VERIFIED_PASS"
    VERIFIED_FAIL = "VERIFIED_FAIL"
    BLOCKED_ENVIRONMENT = "BLOCKED_ENVIRONMENT"
    BLOCKED_EXTERNAL = "BLOCKED_EXTERNAL"
    UNSUPPORTED = "UNSUPPORTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_EXECUTED = "NOT_EXECUTED"
    COMPLETE_WITH_WARNINGS = "COMPLETE_WITH_WARNINGS"


class FourDimensionVerdict(BaseModel):
    behavior: DimensionVerdict
    environment: DimensionVerdict
    evidence: DimensionVerdict
    cleanup: DimensionVerdict
    overall_qualification_status: DimensionVerdict
    reasons: List[str] = Field(default_factory=list)


def compute_four_dimension_verdict(
    run: DogfoodRun,
    *,
    audit_report: Optional[Dict[str, Any]] = None,
    preflight_report: Optional[Dict[str, Any]] = None,
    provenance: Optional[Dict[str, Any]] = None,
    session_mode: str = "qualification",
    focus_theft_detected: bool = False,
    qualification_scope: str = "operational",
    claimed_capabilities: Optional[List[str]] = None,
) -> FourDimensionVerdict:
    """Compute fail-closed 4-dimension verdict (Behavior, Environment, Evidence, Cleanup).

    Guards strictly against false greens: overall_qualification_status is NEVER
    VERIFIED_PASS if any dimension failed/blocked/inconclusive, if meaningful
    assertions are absent in qualification mode, if provenance failed, if evidence
    audit failed, or if cleanup is unconfirmed/failed.
    """
    reasons: List[str] = []

    # 1. ENVIRONMENT dimension
    env_v = DimensionVerdict.VERIFIED_PASS
    if preflight_report is not None and not preflight_report.get("ready", True):
        st = str(preflight_report.get("status", "BLOCKED_ENVIRONMENT"))
        env_v = DimensionVerdict.BLOCKED_ENVIRONMENT
        reasons.append(f"environment: preflight={st}")
    elif run.verdict == DogfoodVerdict.BLOCKED:
        env_v = DimensionVerdict.BLOCKED_ENVIRONMENT
        reasons.append("environment: run verdict BLOCKED")
    elif run.verdict == DogfoodVerdict.NOT_EXECUTED:
        env_v = DimensionVerdict.NOT_EXECUTED
        reasons.append("environment: run NOT_EXECUTED")
    elif provenance is not None and not provenance.get("provenance_valid", True):
        env_v = DimensionVerdict.VERIFIED_FAIL
        reasons.append(f"environment: provenance invalid ({'; '.join(provenance.get('mismatch_reasons') or [])})")
    elif focus_theft_detected:
        env_v = DimensionVerdict.VERIFIED_FAIL
        reasons.append("environment: unauthorized focus theft detected")

    # 2. BEHAVIOR dimension
    meaningful_asserts = [a for a in run.assertion_results if a.meaningful]
    if run.verdict == DogfoodVerdict.NOT_EXECUTED or env_v in (DimensionVerdict.BLOCKED_ENVIRONMENT, DimensionVerdict.NOT_EXECUTED):
        beh_v = DimensionVerdict.NOT_EXECUTED
        reasons.append("behavior: not executed due to environment/block")
    elif run.cancelled or run.verdict == DogfoodVerdict.CANCELLED:
        beh_v = DimensionVerdict.INCONCLUSIVE
        reasons.append("behavior: run cancelled before completion")
    elif run.verdict == DogfoodVerdict.TIMEOUT:
        beh_v = DimensionVerdict.VERIFIED_FAIL
        reasons.append("behavior: run timed out")
    elif getattr(run, "crash_events", None):
        beh_v = DimensionVerdict.VERIFIED_FAIL
        reasons.append(f"behavior: {len(run.crash_events)} target/child crash or owned error dialog event(s) detected")
    elif run.verdict == DogfoodVerdict.ERROR:
        beh_v = DimensionVerdict.VERIFIED_FAIL
        reasons.append("behavior: execution error")
    elif session_mode == "observation_only":
        beh_v = DimensionVerdict.INCONCLUSIVE
        reasons.append("behavior: observation_only session does not constitute operational qualification")
    elif session_mode == "qualification" and not meaningful_asserts:
        beh_v = DimensionVerdict.INCONCLUSIVE
        reasons.append("behavior: no meaningful assertions evaluated in qualification mode")
    else:
        failed_asserts = [a for a in meaningful_asserts if a.verdict != DogfoodVerdict.PASSED]
        failed_steps = [s for s in run.step_results if s.verdict not in (DogfoodVerdict.PASSED,)]
        if failed_asserts:
            beh_v = DimensionVerdict.VERIFIED_FAIL
            reasons.append(f"behavior: {len(failed_asserts)} meaningful assertion(s) failed")
        elif failed_steps:
            beh_v = DimensionVerdict.VERIFIED_FAIL
            reasons.append(f"behavior: {len(failed_steps)} step(s) failed")
        elif run.verdict == DogfoodVerdict.PASSED:
            smoke_only_types = frozenset({"screenshot_valid", "no_residual_owned_session", "cleanup_confirmed", "window_present", "process_running"})
            non_smoke_asserts = [a for a in meaningful_asserts if getattr(a, "type", "") not in smoke_only_types]
            if (
                session_mode == "qualification"
                and qualification_scope == "operational"
                and claimed_capabilities is not None
                and len(claimed_capabilities) == 0
            ):
                beh_v = DimensionVerdict.INCONCLUSIVE
                reasons.append("behavior: operational qualification requires non-empty claimed_capabilities")
            elif (
                session_mode == "qualification"
                and qualification_scope == "operational"
                and claimed_capabilities
                and not non_smoke_asserts
            ):
                beh_v = DimensionVerdict.INCONCLUSIVE
                reasons.append("behavior: operational qualification with claimed capabilities requires independent behavioral assertions beyond launch/screenshot/cleanup smoke")
            elif (
                session_mode == "qualification"
                and qualification_scope == "operational"
                and claimed_capabilities
            ):
                # Capability-specific evidence check: if any assertion declares a capability tag,
                # or multiple capabilities are claimed, verify every claimed capability has a passing non-smoke assertion.
                tagged_caps = {
                    str(getattr(a, "capability", "") or (getattr(a, "detail", None) or {}).get("capability", "")).strip()
                    for a in non_smoke_asserts
                    if getattr(a, "verdict", None) == DogfoodVerdict.PASSED
                }
                tagged_caps.discard("")
                missing_caps = [c for c in claimed_capabilities if c not in tagged_caps]
                if missing_caps:
                    beh_v = DimensionVerdict.INCONCLUSIVE
                    reasons.append(f"behavior: claimed capability/capabilities lack capability-specific passing non-smoke evidence: {missing_caps}")
                else:
                    beh_v = DimensionVerdict.VERIFIED_PASS
            else:
                beh_v = DimensionVerdict.VERIFIED_PASS
        else:
            beh_v = DimensionVerdict.INCONCLUSIVE
            reasons.append(f"behavior: unexpected run verdict {run.verdict.value}")

    # 3. EVIDENCE dimension
    ev_v = DimensionVerdict.VERIFIED_PASS
    if audit_report is not None:
        if not audit_report.get("complete", False):
            ev_v = DimensionVerdict.VERIFIED_FAIL
            reasons.append(f"evidence: audit failed ({audit_report.get('status')}, errors={audit_report.get('error_count')})")
        elif audit_report.get("status") == "COMPLETE_WITH_WARNINGS":
            ev_v = DimensionVerdict.COMPLETE_WITH_WARNINGS
            reasons.append(f"evidence: audit complete with {audit_report.get('warning_count', 0)} warning(s)")
    elif session_mode == "qualification":
        ev_v = DimensionVerdict.INCONCLUSIVE
        if not run.evidence_dir:
            reasons.append("evidence: no evidence_dir recorded")
        else:
            reasons.append("evidence: audit_report missing for recorded evidence_dir")

    # 4. CLEANUP dimension
    cr = run.cleanup_receipt
    if cr is None:
        cln_v = DimensionVerdict.INCONCLUSIVE
        reasons.append("cleanup: missing cleanup receipt")
    elif not cr.succeeded or cr.residual_pids or cr.residual_paths or cr.cleanup_state == CleanupState.CLEANUP_FAILED:
        cln_v = DimensionVerdict.VERIFIED_FAIL
        reasons.append(f"cleanup: failed or residual state present (residual_pids={len(cr.residual_pids)}, residual_paths={len(cr.residual_paths)})")
    elif (
        cr.cleanup_state in (CleanupState.CLEANUP_UNCONFIRMED, CleanupState.PENDING)
        or not cr.attempted
        or getattr(cr, "unverified_pids", None)
        or (cr.ulvo_session_id and cr.ulvo_post_close_verified is False)
    ):
        cln_v = DimensionVerdict.INCONCLUSIVE
        reasons.append(
            f"cleanup: post-close cleanup unconfirmed or pending (attempted={cr.attempted}, state={cr.cleanup_state.value}, unverified_pids={len(getattr(cr, 'unverified_pids', []) or [])})"
        )
    else:
        cln_v = DimensionVerdict.VERIFIED_PASS

    # Fail-closed overall rollup
    dims = (beh_v, env_v, ev_v, cln_v)
    if any(d == DimensionVerdict.VERIFIED_FAIL for d in dims):
        overall = DimensionVerdict.VERIFIED_FAIL
    elif any(d == DimensionVerdict.BLOCKED_ENVIRONMENT for d in dims):
        overall = DimensionVerdict.BLOCKED_ENVIRONMENT
    elif any(d == DimensionVerdict.BLOCKED_EXTERNAL for d in dims):
        overall = DimensionVerdict.BLOCKED_EXTERNAL
    elif any(d == DimensionVerdict.NOT_EXECUTED for d in dims):
        overall = DimensionVerdict.NOT_EXECUTED
    elif any(d == DimensionVerdict.INCONCLUSIVE for d in dims):
        overall = DimensionVerdict.INCONCLUSIVE
    elif any(d == DimensionVerdict.COMPLETE_WITH_WARNINGS for d in dims):
        overall = DimensionVerdict.COMPLETE_WITH_WARNINGS
    else:
        overall = DimensionVerdict.VERIFIED_PASS

    return FourDimensionVerdict(
        behavior=beh_v,
        environment=env_v,
        evidence=ev_v,
        cleanup=cln_v,
        overall_qualification_status=overall,
        reasons=reasons,
    )
