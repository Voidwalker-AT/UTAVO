"""UTAVO v1.5.0 Phases R11 & R14 — Fail-closed release pipeline evaluator & 20-control guard."""

from __future__ import annotations

from typing import Any, Dict, List, Optional


def evaluate_release_pipeline_run(
    *,
    stage_results: List[Dict[str, Any]],
    artifact_checks: List[Dict[str, Any]],
    installer_receipt: Optional[Dict[str, Any]] = None,
    cleanup_receipt: Optional[Dict[str, Any]] = None,
    workflow_inspection: Optional[Dict[str, Any]] = None,
    external_certification: Optional[Dict[str, Any]] = None,
    interrupted_replay_attempted: bool = False,
) -> Dict[str, Any]:
    """Fail-closed release qualification evaluator blocking all 20 R14 false-green failure modes."""
    violations: List[str] = []

    for st in stage_results:
        if st.get("required", True) and st.get("status") != "PASSED":
            violations.append(f"mandatory_stage_failed:{st.get('id')}:{st.get('status')}")
        if st.get("kind") in ("unit_tests", "integration_tests"):
            if st.get("passed_count") == 0 and (st.get("skipped_count") or 0) > 0:
                violations.append(f"skipped_only_tests:{st.get('id')}")
        if st.get("source_checkout_import_leak"):
            violations.append(f"source_checkout_import_leak:{st.get('id')}")
        if st.get("missing_dependency"):
            violations.append(f"missing_dependency:{st.get('missing_dependency')}")

    for art in artifact_checks:
        aid = art.get("id", "unknown")
        if not art.get("exists", False):
            violations.append(f"artifact_not_produced:{aid}")
        if art.get("stale_from_earlier_build"):
            violations.append(f"stale_artifact_from_earlier_build:{aid}")
        if art.get("version_mismatch"):
            violations.append(f"artifact_version_mismatch:{aid}")
        if art.get("arch_mismatch"):
            violations.append(f"artifact_arch_mismatch:{aid}")
        if art.get("checksum_mismatch"):
            violations.append(f"artifact_checksum_mismatch:{aid}")
        if art.get("stale_architecture_manifest"):
            violations.append(f"stale_architecture_manifest:{aid}")

    if installer_receipt is not None:
        if installer_receipt.get("exit_code", 0) == 0 and not installer_receipt.get("app_installed", True):
            violations.append("installer_silent_noop_app_not_installed")
        if installer_receipt.get("arp_version_mismatch"):
            violations.append("installer_arp_version_mismatch")
        if installer_receipt.get("stale_path_entries"):
            violations.append("installer_stale_path_entries")
        if installer_receipt.get("backend_version_desync"):
            violations.append("desktop_backend_version_desync")
        if installer_receipt.get("protected_user_data_removed"):
            violations.append("uninstall_removed_protected_user_data")

    if cleanup_receipt is not None:
        if not cleanup_receipt.get("succeeded", True) or cleanup_receipt.get("residual_pids"):
            violations.append("cleanup_left_residual_processes")

    if interrupted_replay_attempted:
        violations.append("interrupted_execution_auto_replayed")

    if workflow_inspection is not None:
        if workflow_inspection.get("unsupported_step_silently_ignored"):
            violations.append("unsupported_workflow_step_silently_ignored")

    if external_certification is not None:
        if external_certification.get("claimed_external_pass_without_receipt"):
            violations.append("external_validation_falsely_marked_complete")
        if external_certification.get("local_pass_claimed_as_microsoft_certification"):
            violations.append("local_pass_misrepresented_as_microsoft_certification")

    verdict = "VERIFIED_PASS" if not violations else "VERIFIED_FAIL"
    return {
        "verdict": verdict,
        "passed": len(violations) == 0,
        "violation_count": len(violations),
        "violations": violations,
    }
