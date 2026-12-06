"""Independent central evaluator for desktop application and background service lifecycle checks."""

from typing import Any, Dict, Tuple

from ..models.qualification import RequirementVerdict


def evaluate_lifecycle_observations(
    check_kind: str,
    observed: Dict[str, Any],
) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    if not isinstance(observed, dict):
        return RequirementVerdict.ERROR, "Malformed lifecycle observation payload.", {}
    if observed.get("blocked_reason"):
        return RequirementVerdict.BLOCKED, str(observed["blocked_reason"]), observed

    if check_kind == "lifecycle.startup_and_readiness":
        if observed.get("pid") and observed.get("ready") is True:
            return RequirementVerdict.PASSED, f"Process (PID {observed['pid']}) reached readiness.", observed
        return (
            RequirementVerdict.FAILED,
            f"Process failed to reach readiness: {observed.get('error') or 'readiness signal not observed'}",
            observed,
        )

    if check_kind == "lifecycle.health_observation":
        if observed.get("healthy") is True:
            return RequirementVerdict.PASSED, "Background service health check observed healthy state.", observed
        return (
            RequirementVerdict.FAILED,
            f"Health check failed: {observed.get('error') or observed.get('health_content') or 'unhealthy'}",
            observed,
        )

    if check_kind == "lifecycle.controlled_shutdown":
        if observed.get("cleaned_up") is True and observed.get("shutdown_ok") is True:
            return RequirementVerdict.PASSED, "Owned process shut down cleanly and cleanup verified.", observed
        return (
            RequirementVerdict.FAILED,
            f"Shutdown or cleanup failed: {observed.get('error') or 'process did not exit cleanly'}",
            observed,
        )

    if check_kind == "lifecycle.invalid_config":
        ec = observed.get("exit_code")
        stderr = str(observed.get("stderr", ""))
        if ec is None or ec == 0:
            return RequirementVerdict.FAILED, f"Invalid config should exit non-zero, observed exit_code={ec}.", observed
        if "Traceback (most recent call last):" in stderr:
            return RequirementVerdict.FAILED, "Invalid config caused an unhandled Python traceback.", observed
        return RequirementVerdict.PASSED, f"Invalid config cleanly rejected with exit_code={ec}.", observed

    if check_kind == "lifecycle.restart_recovery":
        if observed.get("restarted_ready") is True and observed.get("cleaned_up") is True:
            return RequirementVerdict.PASSED, "Service restarted cleanly and reached readiness again.", observed
        return (
            RequirementVerdict.FAILED,
            f"Restart recovery failed: {observed.get('error') or 'second startup did not reach readiness'}",
            observed,
        )

    return RequirementVerdict.UNSUPPORTED, f"Unsupported lifecycle check_kind: {check_kind!r}", observed
