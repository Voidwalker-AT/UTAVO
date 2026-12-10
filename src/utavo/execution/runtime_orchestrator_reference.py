"""Independent central reference evaluator for runtime orchestrator qualification (`systems.runtime_orchestrator`)."""

from __future__ import annotations

import json
from typing import Any, Dict, Tuple

from ..models.qualification import RequirementVerdict


def evaluate_runtime_orchestrator_observations(
    check_kind: str,
    observed: Dict[str, Any],
) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    if not isinstance(observed, dict):
        return RequirementVerdict.ERROR, "Malformed orchestrator observation payload.", {}
    if observed.get("blocked_reason"):
        return RequirementVerdict.BLOCKED, str(observed["blocked_reason"]), observed

    if check_kind == "orchestrator.binary_and_version_identity":
        if (
            observed.get("binary_exists") is True
            and observed.get("exit_code") == 0
            and bool(str(observed.get("version_output", "")).strip())
        ):
            return (
                RequirementVerdict.PASSED,
                f"Orchestrator binary verified: {str(observed.get('version_output')).strip()}",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Binary/version check failed: rc={observed.get('exit_code')}, err={observed.get('stderr', '')[:160]}",
            observed,
        )

    if check_kind == "orchestrator.exit_code_fidelity":
        ok_rc = observed.get("zero_exit_code")
        fail_rc = observed.get("nonzero_exit_code")
        marker = observed.get("zero_stdout_marker_present")
        if ok_rc == 0 and marker is True and fail_rc is not None and fail_rc != 0:
            return (
                RequirementVerdict.PASSED,
                f"Exit-code fidelity verified (ok=0, failing={fail_rc}).",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Exit-code fidelity violated: ok_rc={ok_rc}, marker={marker}, nonzero_rc={fail_rc}",
            observed,
        )

    if check_kind == "orchestrator.missing_manifest_fail_closed":
        rc = observed.get("exit_code")
        diag = (str(observed.get("stdout", "")) + str(observed.get("stderr", ""))).strip()
        if rc is not None and rc != 0 and bool(diag):
            return (
                RequirementVerdict.PASSED,
                f"Missing manifest failed closed with rc={rc}.",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Missing manifest did not fail closed: rc={rc}, diag_len={len(diag)}",
            observed,
        )

    if check_kind == "orchestrator.structured_json_receipt":
        rc = observed.get("exit_code")
        raw_out = str(observed.get("stdout", "")).strip()
        if rc != 0:
            return RequirementVerdict.FAILED, f"JSON status command exited with rc={rc}.", observed
        try:
            parsed = json.loads(raw_out)
        except Exception as exc:
            return RequirementVerdict.FAILED, f"Invalid JSON output: {exc}", observed
        if not isinstance(parsed, dict):
            return RequirementVerdict.FAILED, "JSON output is not a JSON object.", observed
        return RequirementVerdict.PASSED, "Valid structured JSON output verified.", observed

    if check_kind == "orchestrator.reclamation_plan_readonly_safety":
        rc = observed.get("exit_code")
        preserved = observed.get("sentinel_preserved")
        if rc == 0 and preserved is True:
            return (
                RequirementVerdict.PASSED,
                "Read-only reclamation dry-run exited 0 and preserved isolated vault sentinel.",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Reclamation dry-run safety failed: rc={rc}, sentinel_preserved={preserved}",
            observed,
        )

    if check_kind == "orchestrator.dynamic_session_zero_accumulation":
        if (
            observed.get("exit_code") == 0
            and observed.get("marker_present") is True
            and observed.get("permanent_envs_created") == 0
            and observed.get("residual_scratch_sessions") == 0
        ):
            return (
                RequirementVerdict.PASSED,
                "Dynamic session execution succeeded with 0 permanent vault environments and 0 residual scratch sessions.",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Dynamic zero-accumulation violated: {observed}",
            observed,
        )

    if check_kind == "orchestrator.session_concurrency_and_isolation":
        if (
            observed.get("distinct_sessions") is True
            and observed.get("close_s1_rc") == 0
            and observed.get("exec_s2_after_s1_close_rc") == 0
            and observed.get("exec_s2_marker") is True
            and observed.get("close_s2_rc") == 0
        ):
            return (
                RequirementVerdict.PASSED,
                "Concurrent sessions remained isolated and session 2 executed cleanly after session 1 closed.",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Concurrent session isolation failed: {observed}",
            observed,
        )

    if check_kind == "orchestrator.native_receipt_execution_id_binding":
        if (
            observed.get("process_exit_code") == 9
            and observed.get("receipt_exists") is True
            and observed.get("schema_version") == "ulvo.execution_receipt.v1"
            and observed.get("actual_execution_id") == observed.get("expected_execution_id")
            and observed.get("native_exit_code") == 9
            and observed.get("cleanup_verdict") == "RECLAIMED_SUCCESS"
        ):
            return (
                RequirementVerdict.PASSED,
                "Native out-of-band receipt bound execution_id nonce and preserved native exit code 9 against stdout spoofing.",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Native receipt authority check failed: {observed}",
            observed,
        )


    if check_kind == "orchestrator.runtime_only_no_dep_bloat":
        if (
            observed.get("exit_code") == 0
            and observed.get("materialization_ms") == 0
            and observed.get("node_modules_created") is False
        ):
            return (
                RequirementVerdict.PASSED,
                "Runtime-only inspection skipped dependency materialization (materialization_ms=0, node_modules=absent).",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Runtime-only anti-bloat violated: {observed}",
            observed,
        )

    if check_kind == "orchestrator.structured_agent_protocol":
        if (
            observed.get("caps_ok") is True
            and observed.get("request_id_echoed") is True
            and observed.get("unknown_action_structured_error") is True
        ):
            return (
                RequirementVerdict.PASSED,
                "Agent protocol supports capability discovery, request_id correlation, and structured error responses.",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Structured agent protocol check failed: {observed}",
            observed,
        )

    if check_kind == "orchestrator.no_permanent_project_envs_under_legacy_flags":
        if (
            observed.get("exit_code") == 0
            and observed.get("marker_present") is True
            and observed.get("permanent_envs_created") == 0
            and observed.get("session_reclaimed") is True
        ):
            return (
                RequirementVerdict.PASSED,
                "Legacy persistence flags routed to temporary sessions with 0 permanent project environments created.",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Permanent project-specific environment retirement violated: {observed}",
            observed,
        )

    if check_kind == "orchestrator.canonical_resource_mutation_isolation":
        if (
            observed.get("mutation_exit_code") == 0
            and observed.get("canonical_store_intact") is True
            and observed.get("peer_session_intact") is True
        ):
            return (
                RequirementVerdict.PASSED,
                "Session-local file mutation and replacement did not corrupt canonical vault resources or peer session.",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Canonical resource mutation isolation violated: {observed}",
            observed,
        )

    return RequirementVerdict.UNSUPPORTED, f"Unsupported orchestrator check_kind: {check_kind!r}", observed
