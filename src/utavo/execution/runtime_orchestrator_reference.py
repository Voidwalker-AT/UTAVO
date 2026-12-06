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

    return RequirementVerdict.UNSUPPORTED, f"Unsupported orchestrator check_kind: {check_kind!r}", observed
