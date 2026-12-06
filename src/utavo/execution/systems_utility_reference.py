"""Independent central evaluator for system utility & runtime orchestrator qualification."""

from typing import Any, Dict, Tuple

from ..models.qualification import RequirementVerdict


def evaluate_systems_utility_observations(
    check_kind: str,
    observed: Dict[str, Any],
) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    if not isinstance(observed, dict):
        return RequirementVerdict.ERROR, "Malformed systems utility observation payload.", {}
    if observed.get("blocked_reason"):
        return RequirementVerdict.BLOCKED, str(observed["blocked_reason"]), observed

    if check_kind == "systems.disposable_fs_safety":
        if (
            observed.get("exit_code") == 0
            and observed.get("within_boundary") is True
            and observed.get("output_exists") is True
        ):
            return (
                RequirementVerdict.PASSED,
                "Utility operated strictly inside disposable working directory and created expected output.",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Disposable FS safety check failed: {observed.get('error') or 'output missing or boundary violated'}",
            observed,
        )

    if check_kind == "systems.deterministic_exit_codes":
        valid_rc = observed.get("valid_exit_code")
        invalid_rc = observed.get("invalid_exit_code")
        stderr = str(observed.get("invalid_stderr", ""))
        if valid_rc != 0:
            return (
                RequirementVerdict.FAILED,
                f"Valid invocation exited with {valid_rc} instead of 0.",
                observed,
            )
        if invalid_rc is None or invalid_rc == 0:
            return (
                RequirementVerdict.FAILED,
                f"Invalid invocation should exit non-zero, observed {invalid_rc}.",
                observed,
            )
        if "Traceback (most recent call last):" in stderr:
            return (
                RequirementVerdict.FAILED,
                "Invalid invocation produced an unhandled Python traceback.",
                observed,
            )
        return (
            RequirementVerdict.PASSED,
            f"Deterministic exit codes verified (valid=0, invalid={invalid_rc}).",
            observed,
        )

    if check_kind == "systems.idempotent_repeat_execution":
        if (
            observed.get("first_exit_code") == 0
            and observed.get("second_exit_code") == 0
            and observed.get("digests_match") is True
        ):
            return (
                RequirementVerdict.PASSED,
                "Repeated utility execution is deterministic and idempotent.",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Idempotency check failed: {observed.get('error') or 'output digests differed across runs'}",
            observed,
        )

    if check_kind == "systems.owned_child_cleanup":
        if observed.get("exit_code") == 0 and observed.get("lingering_child_alive") is False:
            return (
                RequirementVerdict.PASSED,
                "Utility completed cleanly with no lingering owned child processes.",
                observed,
            )
        return (
            RequirementVerdict.FAILED,
            f"Owned child cleanup check failed: {observed.get('error') or 'child process still alive or non-zero exit'}",
            observed,
        )

    return RequirementVerdict.UNSUPPORTED, f"Unsupported systems utility check_kind: {check_kind!r}", observed
