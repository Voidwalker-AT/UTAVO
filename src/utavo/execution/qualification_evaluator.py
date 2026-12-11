"""Centrally controlled evaluation logic separated from adapter observation collection.

Trust model boundary:
- Execution adapters collect raw `QualificationObservation` records (argv, exit codes,
  stdout/stderr paths and excerpts, timeout/launch flags, runtime identity).
- This evaluator independently applies centrally maintained acceptance criteria to
  produce `RequirementResult` and aggregated `QualificationVerdict` values.
- Target products never control final acceptance criteria or assign their own verdict.
"""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..models.qualification import (
    QualificationObservation,
    QualificationVerdict,
    RequirementResult,
    RequirementVerdict,
)
from .db_relational_reference import evaluate_db_case_observations
from .dl_gradient_reference import evaluate_gradient_case_observations
from .dl_numerical_reference import PROTOCOL_VERSION, evaluate_dl_case_observations
from .dl_model_experiment_reference import evaluate_dl_model_experiment_observations
from .dl_training_reference import evaluate_training_case_observations
from .multi_domain_reference import (
    evaluate_agent_case_observations,
    evaluate_bridge_case_observations,
    evaluate_observability_case_observations,
)

# Explicit static prefix-to-evaluator dispatch (zero arbitrary plugin loading).
CHECK_PREFIX_EVALUATORS = (
    ("dl.tensor.", evaluate_dl_case_observations),
    ("dl.inference.", evaluate_dl_case_observations),
    ("dl.gradient.", evaluate_gradient_case_observations),
    ("dl.training.", evaluate_training_case_observations),
    ("dl.model.", evaluate_dl_model_experiment_observations),
    ("dl.capability.", evaluate_dl_model_experiment_observations),
    ("db.relational.", evaluate_db_case_observations),
    ("agent.", evaluate_agent_case_observations),
    ("observability.", evaluate_observability_case_observations),
    ("bridge.", evaluate_bridge_case_observations),
)

_HELP_KEYWORDS = (
    "usage",
    "options",
    "commands",
    "arguments",
    "flags",
    "subcommands",
    "help",
    "synopsis",
    "description",
)
_FLAG_PATTERN = re.compile(r"(?:^|\s)--?[A-Za-z][A-Za-z0-9_-]*")
_CRASH_MARKERS = (
    "Traceback (most recent call last):",
    "SyntaxError:",
    "ImportError:",
    "ModuleNotFoundError:",
    "Segmentation fault",
)


def _read_full_stdout(obs: QualificationObservation) -> str:
    if obs.stdout_path:
        p = Path(obs.stdout_path)
        if p.exists():
            return p.read_text(encoding="utf-8", errors="replace")
    return obs.stdout_excerpt


def _read_full_stderr(obs: QualificationObservation) -> str:
    if obs.stderr_path:
        p = Path(obs.stderr_path)
        if p.exists():
            return p.read_text(encoding="utf-8", errors="replace")
    return obs.stderr_excerpt


def _looks_like_meaningful_help(text: str) -> bool:
    stripped = text.strip()
    if len(stripped) < 15:
        return False
    lower = stripped.lower()
    if any(kw in lower for kw in _HELP_KEYWORDS):
        return True
    if _FLAG_PATTERN.search(stripped):
        return True
    # Allow non-English structured multi-line help with option/command tables
    lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
    if len(lines) >= 2 and any(":" in ln or "|" in ln for ln in lines):
        return True
    return False


def evaluate_observation(
    obs: QualificationObservation,
    *,
    expected_seed: Optional[int] = None,
) -> RequirementResult:
    """Independently evaluate a single collected observation against central criteria."""

    def _make(
        verdict: RequirementVerdict,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> RequirementResult:
        return RequirementResult(
            requirement_id=obs.requirement_id,
            requirement_version=obs.requirement_version,
            level=obs.level,
            mandatory=obs.mandatory,
            adapter_type=obs.adapter_type,
            check_kind=obs.check_kind,
            verdict=verdict,
            exit_code=obs.exit_code,
            duration_ms=obs.duration_ms,
            message=message,
            command_argv=obs.command_argv,
            stdout_path=obs.stdout_path,
            stderr_path=obs.stderr_path,
            ulvo_meta_path=obs.ulvo_meta_path,
            details=details or {},
        )

    # 1. Pre-execution / infrastructure states (never pass)
    if obs.unsupported_reason:
        return _make(RequirementVerdict.UNSUPPORTED, obs.unsupported_reason)
    if obs.blocked_reason:
        return _make(RequirementVerdict.BLOCKED, obs.blocked_reason)
    if obs.not_executed_reason:
        return _make(RequirementVerdict.NOT_EXECUTED, obs.not_executed_reason)
    if obs.timed_out:
        return _make(
            RequirementVerdict.ERROR,
            obs.launch_error or "Target invocation timed out; child process terminated.",
        )
    if obs.launch_error:
        return _make(RequirementVerdict.ERROR, f"Execution/infrastructure error: {obs.launch_error}")

    # 2. Check-kind specific central acceptance criteria
    if obs.check_kind == "ulvo.runtime_resolve":
        provider = obs.extra.get("provider", "ulvo")
        if provider == "native":
            if obs.exit_code == 0:
                return _make(
                    RequirementVerdict.PASSED,
                    "Execution runtime resolved cleanly via native provider (ULVO optional).",
                )
            return _make(RequirementVerdict.BLOCKED, "Native execution runtime could not be resolved.")
        if obs.exit_code == 0:
            return _make(RequirementVerdict.PASSED, "ULVO runtime connector resolved cleanly.")
        return _make(RequirementVerdict.BLOCKED, "ULVO runtime connector could not be resolved.")

    if obs.check_kind == "software.root_exists":
        if obs.exit_code == 0:
            return _make(RequirementVerdict.PASSED, "Project root exists and is a directory.")
        return _make(RequirementVerdict.FAILED, "Project root does not exist or is not a directory.")

    stdout = _read_full_stdout(obs)
    stderr = _read_full_stderr(obs)
    combined = (stdout + "\n" + stderr).strip()

    if obs.check_kind == "cli.entrypoint":
        provider = obs.extra.get("provider", "ulvo")
        resolved_path = obs.extra.get("resolved_entrypoint") or stdout.strip()
        if provider == "native":
            in_env = obs.extra.get("within_selected_env", True)
            if obs.exit_code == 0 and resolved_path and in_env:
                return _make(
                    RequirementVerdict.PASSED,
                    f"Entrypoint resolved via native provider: {resolved_path}",
                )
            return _make(
                RequirementVerdict.FAILED,
                f"Declared entrypoint not resolvable via native provider (exit={obs.exit_code}).",
            )
        in_ulvo_env = obs.extra.get("within_ulvo_env", True)
        if obs.exit_code == 0 and resolved_path and in_ulvo_env:
            return _make(RequirementVerdict.PASSED, f"Entrypoint resolved inside ULVO environment: {resolved_path}")
        if obs.exit_code == 0 and resolved_path and not in_ulvo_env:
            return _make(
                RequirementVerdict.FAILED,
                f"Entrypoint '{resolved_path}' resolves outside the approved ULVO environment.",
            )
        return _make(
            RequirementVerdict.FAILED,
            f"Declared entrypoint not resolvable inside ULVO environment (exit={obs.exit_code}).",
        )

    if obs.check_kind == "cli.benign_invocation":
        if obs.exit_code == 0 and bool(combined):
            return _make(RequirementVerdict.PASSED, "Benign invocation exited 0 with non-empty output.")
        return _make(
            RequirementVerdict.FAILED,
            f"Expected exit 0 with non-empty output; got exit={obs.exit_code}, output_len={len(combined)}.",
        )

    if obs.check_kind == "cli.help_output":
        if obs.exit_code != 0:
            return _make(
                RequirementVerdict.FAILED,
                f"Help invocation exited non-zero ({obs.exit_code}).",
            )
        if _looks_like_meaningful_help(combined):
            return _make(RequirementVerdict.PASSED, "Help invocation exited 0 with structured usage/help text.")
        return _make(
            RequirementVerdict.FAILED,
            "Help invocation exited 0 but output does not contain recognizable usage/help structure.",
        )

    if obs.check_kind == "cli.invalid_invocation":
        if obs.exit_code is None:
            return _make(RequirementVerdict.ERROR, "No process exit code observed for invalid invocation.")
        if obs.exit_code == 0:
            return _make(RequirementVerdict.FAILED, "Invalid invocation unexpectedly exited 0.")
        for marker in _CRASH_MARKERS:
            if marker in combined:
                return _make(
                    RequirementVerdict.FAILED,
                    f"Invalid invocation terminated with crash/import error ({marker}) instead of clean CLI rejection.",
                )
        return _make(
            RequirementVerdict.PASSED,
            f"Invalid invocation rejected cleanly with non-zero exit code ({obs.exit_code}).",
        )

    if obs.check_kind == "cli.json_output":
        if obs.exit_code != 0:
            return _make(RequirementVerdict.FAILED, f"JSON invocation exited non-zero ({obs.exit_code}).")
        try:
            json.loads(stdout)
        except json.JSONDecodeError as exc:
            return _make(
                RequirementVerdict.FAILED,
                f"JSON invocation stdout is not syntactically valid JSON: {exc.msg}.",
            )
        return _make(
            RequirementVerdict.PASSED,
            "JSON invocation exited 0 with syntactically valid JSON stdout (semantic schema not asserted by generic CLI profile).",
        )

    if obs.check_kind == "dl.root_exists":
        if obs.exit_code == 0:
            return _make(RequirementVerdict.PASSED, "Deep learning product root exists and is a directory.")
        return _make(RequirementVerdict.FAILED, "Deep learning product root does not exist or is not a directory.")

    if obs.check_kind == "db.root_exists":
        if obs.exit_code == 0:
            return _make(RequirementVerdict.PASSED, "Database product root exists and is a directory.")
        return _make(RequirementVerdict.FAILED, "Database product root does not exist or is not a directory.")

    for prefix, evaluator_fn in CHECK_PREFIX_EVALUATORS:
        if obs.check_kind.startswith(prefix):
            case_obs = obs.extra.get("case_observations", [])
            authoritative_seed = expected_seed if expected_seed is not None else obs.extra.get("seed")
            status_str, summary_msg, evaluated_cases = evaluator_fn(
                obs.check_kind, case_obs, seed=authoritative_seed
            )
            verdict_map = {
                "passed": RequirementVerdict.PASSED,
                "failed": RequirementVerdict.FAILED,
                "error": RequirementVerdict.ERROR,
            }
            return _make(
                verdict_map.get(status_str, RequirementVerdict.ERROR),
                summary_msg,
                details={
                    "protocol_version": PROTOCOL_VERSION,
                    "seed": authoritative_seed,
                    "cases_file": obs.extra.get("cases_file"),
                    "cases": evaluated_cases,
                },
            )

    return _make(RequirementVerdict.UNSUPPORTED, f"Unsupported check_kind '{obs.check_kind}'.")


def aggregate_qualification_verdict(
    results: List[RequirementResult],
    conflicts: List[str],
) -> QualificationVerdict:
    """Aggregate per-requirement verdicts into an overall QualificationVerdict.

    Only QUALIFIED is green. A product never qualifies if there are conflicts,
    no mandatory requirements evaluated, or any mandatory requirement is
    FAILED, ERROR, BLOCKED, UNSUPPORTED, or NOT_EXECUTED.
    """
    if conflicts:
        return QualificationVerdict.BLOCKED
    mandatory = [r for r in results if r.mandatory]
    if not mandatory:
        return QualificationVerdict.BLOCKED
    verdicts = {r.verdict for r in mandatory}
    if RequirementVerdict.FAILED in verdicts:
        return QualificationVerdict.NOT_QUALIFIED
    if RequirementVerdict.ERROR in verdicts:
        return QualificationVerdict.ERROR
    if verdicts.intersection(
        {
            RequirementVerdict.BLOCKED,
            RequirementVerdict.UNSUPPORTED,
            RequirementVerdict.NOT_EXECUTED,
        }
    ):
        return QualificationVerdict.BLOCKED
    if all(r.verdict == RequirementVerdict.PASSED for r in mandatory):
        return QualificationVerdict.QUALIFIED
    return QualificationVerdict.BLOCKED
