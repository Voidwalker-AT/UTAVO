"""Centrally controlled evaluation logic for real-world deep learning model & experiment checks.

Separates raw observation collection (in UlvoDlModelExperimentAdapter) from independent
acceptance criteria evaluation so target projects can never self-certify.
"""

from __future__ import annotations

import math
from typing import Any, Dict, Tuple

from ..models.qualification import RequirementVerdict


_CHECK_VERIFICATION_DEPTH = {
    "dl.model.dependency_manifest_valid": ("V1_structural", "V1_structural", "Verifies manifest presence/parseability only; does not prove full dependency resolution."),
    "dl.model.source_syntax_integrity": ("V1_structural", "V1_structural", "Verifies Python AST syntax only; does not execute target modules."),
    "dl.model.framework_runtime_probe": ("V2_behavioral", "V2_behavioral", "Verifies ULVO environment DL framework readiness (autograd/numpy), not target model inference or generalization."),
    "dl.model.reproducibility_controls": ("V1_structural", "V1_structural", "Static AST check of seed/determinism declarations; does not prove runtime bit-for-bit reproducibility."),
    "dl.model.finite_artifact_metrics": ("V1_structural", "V1_structural", "Verifies persisted JSON metric artifacts are parseable and finite; does not independently recompute dataset accuracy."),
    "dl.capability.checkpoint_integrity": ("V2_behavioral", "V2_behavioral", "Deserializes checkpoints inside ULVO and checks finite tensor weights; does not establish model generalization."),
    "dl.capability.training_pipeline_structure": ("V1_structural", "V1_structural", "Static AST structural check of loss/backward/optimizer constructs; does not execute training."),
    "dl.capability.data_leakage_guard": ("V1_structural", "V1_structural", "Static AST check of split-isolation/leakage-guard constructs; does not audit raw external datasets."),
    "dl.capability.device_portability": ("V1_structural", "V1_structural", "Static AST check of device/CPU-fallback constructs; does not benchmark multi-GPU hardware."),
    "dl.capability.verification_entrypoint_present": ("V1_structural", "V1_structural", "Verifies presence of L4 verification entrypoint; L4 execution is reported separately."),
    "dl.capability.model_forward_behavior": ("V2_behavioral", "V2_behavioral", "Executes actual target model on bounded synthetic input inside ULVO; does not establish empirical dataset generalization."),
    "dl.capability.training_step_behavior": ("V2_behavioral", "V2_behavioral", "Executes bounded synthetic forward/backward/optimizer step on target model inside ULVO; does not prove full training convergence."),
    "dl.capability.checkpoint_roundtrip_behavior": ("V2_behavioral", "V2_behavioral", "Verifies save/reload state_dict equivalence on bounded synthetic input inside ULVO; does not certify downstream task accuracy."),
}

_CHECK_VERIFICATION_MODES = {
    "dl.model.dependency_manifest_valid": "static_manifest_inspection",
    "dl.model.source_syntax_integrity": "static_ast_syntax",
    "dl.model.framework_runtime_probe": "runtime_behavioral_ulvo",
    "dl.model.reproducibility_controls": "static_ast_structural",
    "dl.model.finite_artifact_metrics": "static_artifact_inspection",
    "dl.capability.checkpoint_integrity": "runtime_behavioral_ulvo",
    "dl.capability.training_pipeline_structure": "static_ast_structural",
    "dl.capability.data_leakage_guard": "static_ast_structural",
    "dl.capability.device_portability": "static_ast_structural",
    "dl.capability.verification_entrypoint_present": "static_filesystem_inspection",
    "dl.capability.model_forward_behavior": "runtime_behavioral_ulvo",
    "dl.capability.training_step_behavior": "runtime_behavioral_ulvo",
    "dl.capability.checkpoint_roundtrip_behavior": "runtime_behavioral_ulvo",
}


def evaluate_dl_model_experiment_observations(
    check_kind: str,
    observed: Dict[str, Any],
) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    verdict, msg, details = _evaluate_dl_model_experiment_observations_inner(check_kind, observed)
    if check_kind in _CHECK_VERIFICATION_MODES:
        req_d, act_d, lim = _CHECK_VERIFICATION_DEPTH.get(check_kind, ("V1_structural", "V1_structural", ""))
        achieved = verdict == RequirementVerdict.PASSED and req_d == act_d
        details = {
            "verification_mode": _CHECK_VERIFICATION_MODES[check_kind],
            "required_depth": req_d,
            "verification_depth": act_d,
            "depth_achieved": achieved,
            "evidence_limitations": lim,
            **details,
        }
    return verdict, msg, details


def _evaluate_dl_model_experiment_observations_inner(
    check_kind: str,
    observed: Dict[str, Any],
) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    """Apply central acceptance criteria to raw DL model/experiment observations."""

    if check_kind == "dl.model.dependency_manifest_valid":
        manifests = list(observed.get("manifests_found") or [])
        parse_errors = list(observed.get("parse_errors") or [])
        if not manifests:
            return (
                RequirementVerdict.FAILED,
                "No recognized dependency or ULVO runtime manifest found in project root.",
                {"manifests_found": [], "parse_errors": parse_errors},
            )
        if parse_errors:
            return (
                RequirementVerdict.FAILED,
                f"Manifest parse errors detected: {'; '.join(parse_errors[:3])}",
                {"manifests_found": manifests, "parse_errors": parse_errors},
            )
        return (
            RequirementVerdict.PASSED,
            f"Valid dependency/runtime manifest(s) verified: {', '.join(manifests)}.",
            {"manifests_found": manifests},
        )

    if check_kind == "dl.model.source_syntax_integrity":
        py_count = int(observed.get("python_files_scanned", 0))
        syntax_errors = list(observed.get("syntax_errors") or [])
        if py_count <= 0:
            return (
                RequirementVerdict.FAILED,
                "No Python source files found in deep learning project.",
                {"python_files_scanned": 0},
            )
        if syntax_errors:
            return (
                RequirementVerdict.FAILED,
                f"AST syntax errors in {len(syntax_errors)} file(s): {syntax_errors[0]}",
                {"python_files_scanned": py_count, "syntax_errors": syntax_errors[:5]},
            )
        return (
            RequirementVerdict.PASSED,
            f"All {py_count} Python source file(s) parsed cleanly with zero syntax errors.",
            {"python_files_scanned": py_count},
        )

    if check_kind == "dl.model.framework_runtime_probe":
        if observed.get("probe_timed_out"):
            return (
                RequirementVerdict.ERROR,
                "ULVO framework runtime probe timed out.",
                dict(observed),
            )
        rc = observed.get("exit_code")
        probe_data = observed.get("probe_json")
        if rc != 0 or not isinstance(probe_data, dict):
            return (
                RequirementVerdict.FAILED,
                f"ULVO framework runtime probe failed (exit_code={rc}): {str(observed.get('stderr_excerpt', ''))[:240]}",
                {"exit_code": rc, "stderr_excerpt": str(observed.get("stderr_excerpt", ""))[:300]},
            )
        if probe_data.get("ok") is not True:
            return (
                RequirementVerdict.FAILED,
                f"Framework numerical/autograd sanity probe reported failure: {probe_data.get('error', 'unknown')}",
                probe_data,
            )
        fws = probe_data.get("frameworks_verified") or []
        if not fws:
            return (
                RequirementVerdict.FAILED,
                "No recognized ML/DL numerical framework (torch, numpy, PIL, tensorflow) could be imported in the ULVO runtime.",
                probe_data,
            )
        return (
            RequirementVerdict.PASSED,
            f"ULVO environment framework probe passed ({', '.join(fws)}); finite numerical/autograd checks verified (environment readiness only).",
            probe_data,
        )

    if check_kind == "dl.model.reproducibility_controls":
        matches = list(observed.get("seed_control_files") or [])
        if not matches:
            return (
                RequirementVerdict.FAILED,
                "No explicit reproducibility or deterministic seeding controls (manual_seed, np.random.seed, random.seed, deterministic) found in project source.",
                {"seed_control_files": []},
            )
        return (
            RequirementVerdict.PASSED,
            f"Static AST seeding/determinism declarations detected in {len(matches)} file(s): {', '.join(matches[:5])} (static declaration check, not runtime determinism proof).",
            {"seed_control_files": matches[:10]},
        )

    if check_kind == "dl.model.finite_artifact_metrics":
        files_checked = list(observed.get("metric_files_checked") or [])
        corrupt_files = list(observed.get("corrupt_files") or [])
        non_finite = list(observed.get("non_finite_entries") or [])
        if corrupt_files:
            return (
                RequirementVerdict.FAILED,
                f"Corrupt JSON metric artifact(s) detected: {', '.join(corrupt_files[:3])}",
                {"metric_files_checked": files_checked, "corrupt_files": corrupt_files},
            )
        if non_finite:
            return (
                RequirementVerdict.FAILED,
                f"Non-finite (NaN/Inf) metric values detected: {non_finite[0]}",
                {"metric_files_checked": files_checked, "non_finite_entries": non_finite[:5]},
            )
        if not files_checked:
            return (
                RequirementVerdict.PASSED,
                "No corrupt or non-finite persisted metric artifacts present (0 metric JSON files inspected).",
                {"metric_files_checked": []},
            )
        return (
            RequirementVerdict.PASSED,
            f"Verified {len(files_checked)} persisted metric artifact(s): all numeric values are finite and valid.",
            {"metric_files_checked": files_checked[:10], "numeric_values_checked": observed.get("numeric_values_checked", 0)},
        )

    if check_kind == "dl.capability.checkpoint_integrity":
        ckpts = list(observed.get("checkpoints_found") or [])
        if not ckpts:
            return (
                RequirementVerdict.FAILED,
                "Capability dl.checkpoint_artifact declared, but no model checkpoint files were found.",
                {"checkpoints_found": []},
            )
        probe_data = observed.get("checkpoint_probe_json")
        if observed.get("exit_code") != 0 or not isinstance(probe_data, dict):
            return (
                RequirementVerdict.FAILED,
                f"Checkpoint integrity probe failed inside ULVO runtime (exit_code={observed.get('exit_code')}): {str(observed.get('stderr_excerpt', ''))[:240]}",
                {"checkpoints_found": ckpts[:5], "exit_code": observed.get("exit_code")},
            )
        failures = list(probe_data.get("failures") or [])
        checked = list(probe_data.get("checked") or [])
        if failures:
            return (
                RequirementVerdict.FAILED,
                f"Checkpoint integrity failure(s): {failures[0]}",
                {"checked": checked, "failures": failures},
            )
        if not checked:
            return (
                RequirementVerdict.FAILED,
                "No checkpoints were successfully verified by the integrity probe.",
                probe_data,
            )
        return (
            RequirementVerdict.PASSED,
            f"Verified {len(checked)} checkpoint artifact(s) inside ULVO runtime: loadable with finite non-NaN/non-Inf parameters.",
            {"checked_count": len(checked), "total_checkpoints_found": len(ckpts), "sample": checked[:5]},
        )

    if check_kind == "dl.capability.training_pipeline_structure":
        files = list(observed.get("training_files") or [])
        signals = list(observed.get("training_signals") or [])
        if not files or not signals:
            return (
                RequirementVerdict.FAILED,
                "Capability dl.training_pipeline declared, but no structured loss/optimizer/backward training constructs were detected.",
                {"training_files": files, "training_signals": signals},
            )
        return (
            RequirementVerdict.PASSED,
            f"Training pipeline structure verified across {len(files)} file(s) ({', '.join(signals[:5])}).",
            {"training_files": files[:10], "training_signals": signals},
        )

    if check_kind == "dl.capability.data_leakage_guard":
        guards = list(observed.get("leakage_guard_files") or [])
        signals = list(observed.get("leakage_signals") or [])
        if not guards:
            return (
                RequirementVerdict.FAILED,
                "Capability dl.data_leakage_guard declared, but no explicit split-isolation, duplicate-audit, or leakage-guard constructs were found.",
                {"leakage_guard_files": []},
            )
        return (
            RequirementVerdict.PASSED,
            f"Data-leakage / split-isolation controls verified in {len(guards)} file(s) ({', '.join(signals[:5])}).",
            {"leakage_guard_files": guards[:10], "leakage_signals": signals},
        )

    if check_kind == "dl.capability.device_portability":
        files = list(observed.get("device_portability_files") or [])
        signals = list(observed.get("device_signals") or [])
        if not files:
            return (
                RequirementVerdict.FAILED,
                "Capability dl.gpu_acceleration declared, but no device-resolution or CPU-fallback controls (torch.cuda.is_available, torch.device, map_location) were found.",
                {"device_portability_files": []},
            )
        return (
            RequirementVerdict.PASSED,
            f"GPU/CPU device portability controls verified in {len(files)} file(s) ({', '.join(signals[:5])}).",
            {"device_portability_files": files[:10], "device_signals": signals},
        )

    if check_kind == "dl.capability.verification_entrypoint_present":
        eps = list(observed.get("verification_entrypoints") or [])
        if not eps:
            return (
                RequirementVerdict.FAILED,
                "Capability dl.verification_entrypoint declared, but no verify/validate/test harness entrypoint was found.",
                {"verification_entrypoints": []},
            )
        return (
            RequirementVerdict.PASSED,
            f"Dedicated verification entrypoint(s) present: {', '.join(eps[:5])}.",
            {"verification_entrypoints": eps[:10]},
        )


    if check_kind == "dl.capability.model_forward_behavior":
        if not observed.get("binding_provided"):
            return (
                RequirementVerdict.BLOCKED,
                "Behavioral capability dl.behavioral_model_binding declared, but no declarative dl_model_binding was provided in project contract.",
                {"binding_provided": False},
            )
        bdata = observed.get("behavioral_probe_json")
        if observed.get("exit_code") != 0 or not isinstance(bdata, dict):
            return (
                RequirementVerdict.FAILED,
                f"Behavioral model forward probe failed inside ULVO (exit_code={observed.get('exit_code')}): {str(observed.get('stderr_excerpt', ''))[:240]}",
                {"exit_code": observed.get("exit_code"), "stderr_excerpt": str(observed.get("stderr_excerpt", ""))[:300]},
            )
        fwd = bdata.get("forward")
        if not isinstance(fwd, dict) or fwd.get("ok") is not True:
            err = (fwd or {}).get("error") if isinstance(fwd, dict) else bdata.get("error", "forward probe did not execute")
            return (
                RequirementVerdict.FAILED,
                f"Target model forward behavior check failed: {err}",
                {"forward": fwd, "error": bdata.get("error")},
            )
        return (
            RequirementVerdict.PASSED,
            f"Target model constructed and executed bounded synthetic forward pass cleanly (output_shape={fwd.get('output_shape')}, params={fwd.get('param_count')}, eval_repeatable={fwd.get('eval_repeatable')}).",
            fwd,
        )

    if check_kind == "dl.capability.training_step_behavior":
        if not observed.get("binding_provided"):
            return (
                RequirementVerdict.BLOCKED,
                "Behavioral capability dl.behavioral_training_binding declared, but no declarative dl_model_binding was provided in project contract.",
                {"binding_provided": False},
            )
        bdata = observed.get("behavioral_probe_json")
        if observed.get("exit_code") != 0 or not isinstance(bdata, dict):
            return (
                RequirementVerdict.FAILED,
                f"Behavioral training step probe failed inside ULVO (exit_code={observed.get('exit_code')}): {str(observed.get('stderr_excerpt', ''))[:240]}",
                {"exit_code": observed.get("exit_code")},
            )
        trn = bdata.get("training_step")
        if not isinstance(trn, dict) or trn.get("ok") is not True:
            err = (trn or {}).get("error") if isinstance(trn, dict) else bdata.get("error", "training step probe did not execute")
            return (
                RequirementVerdict.FAILED,
                f"Target model training step behavior check failed: {err}",
                {"training_step": trn, "error": bdata.get("error")},
            )
        return (
            RequirementVerdict.PASSED,
            f"Target model gradient propagation and optimizer step verified (finite_grads={trn.get('grads_with_norm')}, max_param_delta={trn.get('max_param_delta'):.3e}).",
            trn,
        )

    if check_kind == "dl.capability.checkpoint_roundtrip_behavior":
        if not observed.get("binding_provided"):
            return (
                RequirementVerdict.BLOCKED,
                "Behavioral capability dl.behavioral_checkpoint_binding declared, but no declarative dl_model_binding was provided in project contract.",
                {"binding_provided": False},
            )
        bdata = observed.get("behavioral_probe_json")
        if observed.get("exit_code") != 0 or not isinstance(bdata, dict):
            return (
                RequirementVerdict.FAILED,
                f"Behavioral checkpoint round-trip probe failed inside ULVO (exit_code={observed.get('exit_code')}): {str(observed.get('stderr_excerpt', ''))[:240]}",
                {"exit_code": observed.get("exit_code")},
            )
        rt = bdata.get("checkpoint_roundtrip")
        if not isinstance(rt, dict) or rt.get("ok") is not True:
            err = (rt or {}).get("error") if isinstance(rt, dict) else bdata.get("error", "checkpoint round-trip probe did not execute")
            return (
                RequirementVerdict.FAILED,
                f"Target model checkpoint round-trip check failed: {err}",
                {"checkpoint_roundtrip": rt, "error": bdata.get("error")},
            )
        return (
            RequirementVerdict.PASSED,
            f"Target model state_dict save/reload round-trip verified (max_abs_diff={rt.get('max_abs_diff'):.3e}).",
            rt,
        )

    return (
        RequirementVerdict.UNSUPPORTED,
        f"Unsupported deep learning model experiment check_kind: {check_kind!r}",
        {},
    )
