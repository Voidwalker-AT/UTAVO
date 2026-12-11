"""Centrally controlled evaluation logic for real-world deep learning model & experiment checks."""

from __future__ import annotations

import math
import re
from typing import Any, Dict, Optional, Tuple

from ..models.qualification import RequirementVerdict
from .ulvo_agent_client import FailureClassification

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_ALLOWED_DEVICES = frozenset({"cpu", "cuda", "auto"})
_ALLOWED_LOSS_FNS = frozenset({"mse", "cross_entropy", "l1", "bce_with_logits"})
_ALLOWED_OPTIMIZERS = frozenset({"sgd", "adam", "adamw"})
_ALLOWED_CKPT_FORMATS = frozenset({"state_dict_pt", "full_pt"})
_ALLOWED_DTYPES = frozenset({"float32", "float64", "float16", "int64", "long", "int32"})


def _validate_tensor_spec(spec: Any, label: str) -> Optional[str]:
    if not isinstance(spec, dict):
        return f"{label} must be a dict with 'shape'"
    shape = spec.get("shape")
    if not isinstance(shape, list) or not shape or not all(isinstance(d, int) and 0 < d <= 4096 for d in shape):
        return f"{label}.shape must be a non-empty list of positive integers <= 4096"
    dtype = str(spec.get("dtype", "float32")).lower()
    if dtype not in _ALLOWED_DTYPES:
        return f"{label}.dtype {dtype!r} is not supported"
    return None


def validate_dl_model_binding(binding: Any) -> Tuple[bool, Optional[str]]:
    """Validate declarative dl_model_binding before execution; reject malformed or unsafe inputs."""
    if not isinstance(binding, dict):
        return False, "dl_model_binding must be a JSON object."
    mod = binding.get("module_path")
    if not isinstance(mod, str) or not _DOTTED_IDENT_RE.match(mod):
        return False, f"Invalid module_path {mod!r}: must be a safe dotted Python module identifier."
    factory = binding.get("factory_callable") or binding.get("model_class")
    if not isinstance(factory, str) or not _IDENT_RE.match(factory):
        return False, f"Invalid factory_callable {factory!r}: must be a safe Python identifier."
    fkwargs = binding.get("factory_kwargs")
    if fkwargs is not None and not isinstance(fkwargs, dict):
        return False, "factory_kwargs must be a dict if provided."

    if "input_spec" in binding and binding["input_spec"] is not None:
        ispec = binding["input_spec"]
        if isinstance(ispec, dict) and "shape" in ispec:
            err = _validate_tensor_spec(ispec, "input_spec")
            if err:
                return False, err
        elif isinstance(ispec, list) and ispec:
            for idx, item in enumerate(ispec):
                err = _validate_tensor_spec(item, f"input_spec[{idx}]")
                if err:
                    return False, err
        elif isinstance(ispec, dict) and ispec:
            for k, item in ispec.items():
                if not isinstance(k, str) or not _IDENT_RE.match(k):
                    return False, f"Invalid input_spec key {k!r}"
                err = _validate_tensor_spec(item, f"input_spec[{k!r}]")
                if err:
                    return False, err
        else:
            return False, "input_spec must be a tensor spec dict, non-empty list of specs, or dict of named specs."
    elif "input_shape" in binding and binding["input_shape"] is not None:
        shape = binding["input_shape"]
        if not isinstance(shape, list) or not shape or not all(isinstance(d, int) and 0 < d <= 4096 for d in shape):
            return False, "input_shape must be a non-empty list of positive integers <= 4096."
        dtype = str(binding.get("input_dtype", "float32")).lower()
        if dtype not in _ALLOWED_DTYPES:
            return False, f"input_dtype {dtype!r} is not supported."

    if "expected_output_shape" in binding and binding["expected_output_shape"] is not None:
        eos = binding["expected_output_shape"]
        if not isinstance(eos, list) or not eos or not all(isinstance(d, int) and d > 0 for d in eos):
            return False, "expected_output_shape must be a non-empty list of positive integers."

    if str(binding.get("device", "cpu")).lower() not in _ALLOWED_DEVICES:
        return False, f"Unsupported device {binding.get('device')!r}."
    if str(binding.get("loss_fn", "mse")).lower() not in _ALLOWED_LOSS_FNS:
        return False, f"Unsupported loss_fn {binding.get('loss_fn')!r}."
    if str(binding.get("optimizer", "sgd")).lower() not in _ALLOWED_OPTIMIZERS:
        return False, f"Unsupported optimizer {binding.get('optimizer')!r}."
    opt_cb = binding.get("optimizer_callable")
    if opt_cb is not None and (not isinstance(opt_cb, str) or not _IDENT_RE.match(opt_cb)):
        return False, f"Invalid optimizer_callable {opt_cb!r}."
    if str(binding.get("checkpoint_format", "state_dict_pt")).lower() not in _ALLOWED_CKPT_FORMATS:
        return False, f"Unsupported checkpoint_format {binding.get('checkpoint_format')!r}."
    return True, None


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
    "dl.category.image_classifier_contract": ("V2_behavioral", "V2_behavioral", "Verifies image input shape, 2D class-logit output [B, C>=2], finite softmax probabilities, and batch consistency; does not certify dataset accuracy."),
    "dl.category.sequence_model_contract": ("V2_behavioral", "V2_behavioral", "Verifies sequence input dimensionality, finite temporal output, and sensitivity across distinct synthetic sequences; does not certify language/sequence accuracy."),
    "dl.category.generative_model_contract": ("V2_behavioral", "V2_behavioral", "Verifies finite generated outputs and non-degenerate output variation across distinct latent draws; does not certify perceptual fidelity (FID/IS)."),
    "dl.category.vision_multimodal_contract": ("V2_behavioral", "V2_behavioral", "Verifies explicit multi-modality input contract and finite fused output; does not certify cross-modal semantic alignment."),
    "dl.category.object_detector_contract": ("V2_behavioral", "V2_behavioral", "Verifies bounded synthetic image input, finite box coordinates (dim>=4), valid box geometry, and finite bounded scores; does not certify mAP on COCO/real datasets."),
    "dl.robustness.numerical_and_shape_perturbation": ("V3_robustness", "V3_robustness", "Bounded synthetic numerical/shape perturbation check; does not certify adversarial ML robustness (PGD/AutoAttack)."),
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
    "dl.category.image_classifier_contract": "runtime_behavioral_ulvo",
    "dl.category.sequence_model_contract": "runtime_behavioral_ulvo",
    "dl.category.generative_model_contract": "runtime_behavioral_ulvo",
    "dl.category.vision_multimodal_contract": "runtime_behavioral_ulvo",
    "dl.category.object_detector_contract": "runtime_behavioral_ulvo",
    "dl.robustness.numerical_and_shape_perturbation": "runtime_robustness_v3",
}


def _check_infra_failure(observed: Dict[str, Any], label: str) -> Optional[Tuple[RequirementVerdict, str, Dict[str, Any]]]:
    """Ensure infrastructure/runtime/preparation failures are NEVER misclassified as target model defects."""
    fc = str(observed.get("failure_classification") or FailureClassification.NONE)
    if observed.get("probe_timed_out") or fc == FailureClassification.INFRASTRUCTURE_TIMEOUT:
        tsrc = observed.get("timeout_source") or "session_preparation"
        if tsrc == "target_execution" or fc == FailureClassification.TARGET_EXECUTION_TIMEOUT:
            return (
                RequirementVerdict.ERROR,
                f"{label} timed out during target execution inside ULVO.",
                {"failure_classification": FailureClassification.TARGET_EXECUTION_TIMEOUT, "timeout_source": "target_execution", "stderr_excerpt": str(observed.get("stderr_excerpt", ""))[:300]},
            )
        return (
            RequirementVerdict.ERROR,
            f"{label} could not complete because ULVO verification infrastructure timed out during {tsrc}.",
            {"failure_classification": FailureClassification.INFRASTRUCTURE_TIMEOUT, "timeout_source": tsrc, "stderr_excerpt": str(observed.get("stderr_excerpt", ""))[:300]},
        )
    if fc == FailureClassification.RUNTIME_UNAVAILABLE:
        return (
            RequirementVerdict.BLOCKED,
            f"{label} blocked: required ULVO runtime is unavailable.",
            {"failure_classification": fc, "stderr_excerpt": str(observed.get("stderr_excerpt", ""))[:300]},
        )
    if fc in (FailureClassification.ENVIRONMENT_PREPARATION_FAILURE, FailureClassification.DEPENDENCY_ACQUISITION_FAILURE, FailureClassification.SESSION_ISOLATION_VIOLATION):
        return (
            RequirementVerdict.ERROR,
            f"{label} could not execute due to {fc}: {str(observed.get('stderr_excerpt', ''))[:240]}",
            {"failure_classification": fc, "stderr_excerpt": str(observed.get("stderr_excerpt", ""))[:300]},
        )
    return None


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
            "verification_depth": act_d if verdict == RequirementVerdict.PASSED else "V0_unverified",
            "depth_achieved": achieved,
            "evidence_limitations": lim,
            **details,
        }
    return verdict, msg, details


def _evaluate_dl_model_experiment_observations_inner(
    check_kind: str,
    observed: Dict[str, Any],
) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    if check_kind == "dl.model.dependency_manifest_valid":
        manifests = list(observed.get("manifests_found") or [])
        parse_errors = list(observed.get("parse_errors") or [])
        if not manifests:
            return RequirementVerdict.FAILED, "No recognized dependency or ULVO runtime manifest found in project root.", {"manifests_found": [], "parse_errors": parse_errors, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
        if parse_errors:
            return RequirementVerdict.FAILED, f"Manifest parse errors detected: {'; '.join(parse_errors[:3])}", {"manifests_found": manifests, "parse_errors": parse_errors, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
        return RequirementVerdict.PASSED, f"Valid dependency/runtime manifest(s) verified: {', '.join(manifests)}.", {"manifests_found": manifests, "failure_classification": FailureClassification.NONE}

    if check_kind == "dl.model.source_syntax_integrity":
        py_count = int(observed.get("python_files_scanned", 0))
        syntax_errors = list(observed.get("syntax_errors") or [])
        if py_count <= 0:
            return RequirementVerdict.FAILED, "No Python source files found in deep learning project.", {"python_files_scanned": 0, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
        if syntax_errors:
            return RequirementVerdict.FAILED, f"AST syntax errors in {len(syntax_errors)} file(s): {syntax_errors[0]}", {"python_files_scanned": py_count, "syntax_errors": syntax_errors[:5], "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
        return RequirementVerdict.PASSED, f"All {py_count} Python source file(s) parsed cleanly with zero syntax errors.", {"python_files_scanned": py_count, "failure_classification": FailureClassification.NONE}

    if check_kind == "dl.model.framework_runtime_probe":
        infra = _check_infra_failure(observed, "ULVO framework runtime probe")
        if infra is not None:
            return infra
        rc = observed.get("exit_code")
        probe_data = observed.get("probe_json")
        if rc != 0 or not isinstance(probe_data, dict):
            return RequirementVerdict.ERROR, f"ULVO framework runtime probe failed (exit_code={rc}): {str(observed.get('stderr_excerpt', ''))[:240]}", {"exit_code": rc, "stderr_excerpt": str(observed.get("stderr_excerpt", ""))[:300], "failure_classification": FailureClassification.MISSING_EVIDENCE}
        if probe_data.get("ok") is not True:
            return RequirementVerdict.FAILED, f"Framework numerical/autograd sanity probe reported failure: {probe_data.get('error', 'unknown')}", {**probe_data, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
        fws = probe_data.get("frameworks_verified") or []
        if not fws:
            return RequirementVerdict.FAILED, "No recognized ML/DL numerical framework (torch, numpy, PIL, tensorflow) could be imported in the ULVO runtime.", {**probe_data, "failure_classification": FailureClassification.RUNTIME_UNAVAILABLE}
        return RequirementVerdict.PASSED, f"ULVO runtime verified ML/DL framework readiness: {', '.join(fws)}.", {**probe_data, "failure_classification": FailureClassification.NONE}

    if check_kind == "dl.model.reproducibility_controls":
        seed_files = list(observed.get("seed_control_files") or [])
        if not seed_files:
            return RequirementVerdict.FAILED, "No deterministic seeding or reproducibility controls detected in Python sources.", {"seed_control_files": [], "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
        return RequirementVerdict.PASSED, f"Static AST seeding/determinism declarations detected in {len(seed_files)} file(s): {', '.join(seed_files[:5])} (static declaration only; does not prove empirical bit-for-bit repeatability).", {"seed_control_files": seed_files[:10], "failure_classification": FailureClassification.NONE}

    if check_kind == "dl.model.finite_artifact_metrics":
        checked = list(observed.get("metric_files_checked") or [])
        corrupt = list(observed.get("corrupt_files") or [])
        non_finite = list(observed.get("non_finite_entries") or [])
        num_vals = int(observed.get("numeric_values_checked", 0))
        if corrupt:
            return RequirementVerdict.FAILED, f"Corrupt or unparseable JSON metric artifact(s): {corrupt[0]}", {"metric_files_checked": checked[:10], "corrupt_files": corrupt[:5], "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
        if non_finite:
            return RequirementVerdict.FAILED, f"Non-finite (NaN/Inf) metric values detected in persisted artifacts: {', '.join(non_finite[:5])}", {"metric_files_checked": checked[:10], "non_finite_entries": non_finite[:10], "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
        if not checked:
            return RequirementVerdict.PASSED, "No corrupt or non-finite persisted metric artifacts present (0 metric JSON files inspected).", {"metric_files_checked": [], "numeric_values_checked": 0, "failure_classification": FailureClassification.NONE}
        return RequirementVerdict.PASSED, f"All {len(checked)} persisted metric JSON file(s) ({num_vals} numeric values) are parseable and finite (structural check only).", {"metric_files_checked": checked[:10], "numeric_values_checked": num_vals, "failure_classification": FailureClassification.NONE}


    if check_kind == "dl.capability.checkpoint_integrity":
        infra = _check_infra_failure(observed, "Checkpoint integrity probe")
        if infra is not None:
            return infra
        found = list(observed.get("checkpoints_found") or [])
        if not found:
            return RequirementVerdict.BLOCKED, "Capability dl.checkpoint_artifacts declared, but no checkpoint files exist in project.", {"checkpoints_found": [], "failure_classification": FailureClassification.MISSING_EVIDENCE}
        rc = observed.get("exit_code")
        cprobe = observed.get("checkpoint_probe_json")
        if rc != 0 or not isinstance(cprobe, dict):
            return RequirementVerdict.ERROR, f"Checkpoint deserialization probe failed inside ULVO (exit_code={rc}): {str(observed.get('stderr_excerpt', ''))[:240]}", {"checkpoints_found": found[:10], "exit_code": rc, "failure_classification": FailureClassification.MISSING_EVIDENCE}
        failures = list(cprobe.get("failures") or [])
        checked = list(cprobe.get("checked") or [])
        if failures:
            return RequirementVerdict.FAILED, f"Checkpoint integrity failures: {'; '.join(failures[:3])}", {"checked": checked, "failures": failures, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
        if not checked:
            return RequirementVerdict.ERROR, "Checkpoint probe did not verify any checkpoint file.", {"checkpoints_found": found[:10], "failure_classification": FailureClassification.MISSING_EVIDENCE}
        return RequirementVerdict.PASSED, f"Verified {len(checked)} persisted checkpoint artifact(s) cleanly inside ULVO with finite tensor weights.", {"checked": checked, "total_checkpoints_found": len(found), "failure_classification": FailureClassification.NONE}

    if check_kind == "dl.capability.training_pipeline_structure":
        files = list(observed.get("training_files") or [])
        signals = list(observed.get("training_signals") or [])
        if not files or not signals:
            return RequirementVerdict.FAILED, "Capability dl.training_pipeline declared, but no training loop/loss/optimizer constructs were detected.", {"training_files": [], "training_signals": [], "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
        return RequirementVerdict.PASSED, f"Training pipeline structure verified across {len(files)} file(s) ({', '.join(signals[:5])}).", {"training_files": files[:10], "training_signals": signals, "failure_classification": FailureClassification.NONE}

    if check_kind == "dl.capability.data_leakage_guard":
        guards = list(observed.get("leakage_guard_files") or [])
        signals = list(observed.get("leakage_signals") or [])
        if not guards:
            return RequirementVerdict.FAILED, "Capability dl.data_leakage_controls declared, but no split-isolation or leakage-audit constructs were detected.", {"leakage_guard_files": [], "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
        return RequirementVerdict.PASSED, f"Data-leakage / split-isolation controls verified in {len(guards)} file(s) ({', '.join(signals[:5])}).", {"leakage_guard_files": guards[:10], "leakage_signals": signals, "failure_classification": FailureClassification.NONE}

    if check_kind == "dl.capability.device_portability":
        files = list(observed.get("device_portability_files") or [])
        signals = list(observed.get("device_signals") or [])
        if not files:
            return RequirementVerdict.FAILED, "Capability dl.gpu_acceleration declared, but no device-resolution or CPU-fallback controls were found.", {"device_portability_files": [], "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
        return RequirementVerdict.PASSED, f"GPU/CPU device portability controls verified in {len(files)} file(s) ({', '.join(signals[:5])}).", {"device_portability_files": files[:10], "device_signals": signals, "failure_classification": FailureClassification.NONE}

    if check_kind == "dl.capability.verification_entrypoint_present":
        eps = list(observed.get("verification_entrypoints") or [])
        if not eps:
            return RequirementVerdict.FAILED, "Capability dl.verification_entrypoint declared, but no verify/validate/test harness entrypoint was found.", {"verification_entrypoints": [], "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
        return RequirementVerdict.PASSED, f"Dedicated verification entrypoint(s) present: {', '.join(eps[:5])}.", {"verification_entrypoints": eps[:10], "failure_classification": FailureClassification.NONE}

    if check_kind in (
        "dl.capability.model_forward_behavior",
        "dl.capability.training_step_behavior",
        "dl.capability.checkpoint_roundtrip_behavior",
        "dl.category.image_classifier_contract",
        "dl.category.sequence_model_contract",
        "dl.category.generative_model_contract",
        "dl.category.vision_multimodal_contract",
        "dl.category.object_detector_contract",
        "dl.robustness.numerical_and_shape_perturbation",
    ):
        if observed.get("binding_validation_error"):
            return RequirementVerdict.UNSUPPORTED, f"Invalid or unsupported dl_model_binding: {observed['binding_validation_error']}", {"binding_validation_error": observed["binding_validation_error"], "failure_classification": FailureClassification.UNSUPPORTED_BINDING}
        if not observed.get("binding_provided"):
            return RequirementVerdict.BLOCKED, f"Behavioral requirement {check_kind} requires a declarative dl_model_binding in project contract.", {"binding_provided": False, "failure_classification": FailureClassification.UNSUPPORTED_BINDING}
        infra = _check_infra_failure(observed, f"Behavioral probe ({check_kind})")
        if infra is not None:
            return infra
        bdata = observed.get("behavioral_probe_json")
        if observed.get("exit_code") != 0 or not isinstance(bdata, dict):
            return RequirementVerdict.ERROR, f"Behavioral probe ({check_kind}) did not produce structured observations (exit_code={observed.get('exit_code')}): {str(observed.get('stderr_excerpt', ''))[:240]}", {"exit_code": observed.get("exit_code"), "stderr_excerpt": str(observed.get("stderr_excerpt", ""))[:300], "failure_classification": FailureClassification.MISSING_EVIDENCE}
        if bdata.get("error"):
            err_s = str(bdata["error"])
            if "torch not available" in err_s.lower():
                return RequirementVerdict.BLOCKED, f"Behavioral probe blocked: {err_s}", {"error": err_s, "failure_classification": FailureClassification.RUNTIME_UNAVAILABLE}
            return RequirementVerdict.FAILED, f"Target model behavioral probe failed during setup/execution: {err_s}", {"error": err_s, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}

        if check_kind == "dl.capability.model_forward_behavior":
            fwd = bdata.get("forward")
            if not isinstance(fwd, dict):
                return RequirementVerdict.ERROR, "Missing independent forward observations in behavioral probe output.", {"failure_classification": FailureClassification.MISSING_EVIDENCE}
            if fwd.get("error"):
                return RequirementVerdict.FAILED, f"Target model forward behavior check failed: {fwd['error']}", {**fwd, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
            p_count = fwd.get("param_count")
            out_shape = fwd.get("output_shape")
            out_fin = fwd.get("output_finite")
            shape_ok = fwd.get("shape_matches_expected")
            dev_ok = fwd.get("device_consistent")
            rep_diff = fwd.get("eval_max_abs_diff")
            if (
                not isinstance(p_count, int) or p_count <= 0
                or not isinstance(out_shape, list) or not out_shape
                or out_fin is not True
                or shape_ok is not True
                or dev_ok is not True
                or not isinstance(rep_diff, (int, float)) or not math.isfinite(rep_diff) or rep_diff >= 1e-5
            ):
                return RequirementVerdict.FAILED, "Target model forward observations failed independent acceptance criteria (missing numeric evidence, non-finite output, shape mismatch, or non-repeatable eval).", {**fwd, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
            return RequirementVerdict.PASSED, f"Target model constructed and executed bounded synthetic forward pass cleanly (output_shape={out_shape}, params={p_count}, eval_max_abs_diff={rep_diff:.2e}).", {**fwd, "failure_classification": FailureClassification.NONE}

        if check_kind == "dl.capability.training_step_behavior":
            trn = bdata.get("training_step")
            if not isinstance(trn, dict):
                return RequirementVerdict.ERROR, "Missing independent training_step observations in behavioral probe output.", {"failure_classification": FailureClassification.MISSING_EVIDENCE}
            if trn.get("error"):
                return RequirementVerdict.FAILED, f"Target model training step behavior check failed: {trn['error']}", {**trn, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
            loss_fin = trn.get("loss_finite")
            loss_rg = trn.get("loss_requires_grad")
            grads_fin = trn.get("grads_finite")
            grads_nz = trn.get("grads_with_norm")
            delta = trn.get("max_param_delta")
            p_fin = trn.get("params_finite_after_step")
            frozen_cnt = int(trn.get("frozen_param_count") or 0)
            frozen_delta = trn.get("frozen_max_delta", 0.0)
            if (
                loss_fin is not True
                or loss_rg is not True
                or grads_fin is not True
                or not isinstance(grads_nz, int) or grads_nz <= 0
                or not isinstance(delta, (int, float)) or not math.isfinite(delta) or delta <= 0.0
                or p_fin is not True
                or (frozen_cnt > 0 and (not isinstance(frozen_delta, (int, float)) or frozen_delta > 0.0))
            ):
                return RequirementVerdict.FAILED, "Target model training step observations failed independent acceptance criteria (detached loss, missing/non-finite gradients, zero parameter update, or frozen parameter mutation).", {**trn, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
            return RequirementVerdict.PASSED, f"Target model gradient propagation and optimizer step verified (finite_grads={grads_nz}, max_param_delta={delta:.3e}, frozen_preserved={frozen_cnt == 0 or frozen_delta == 0.0}).", {**trn, "failure_classification": FailureClassification.NONE}

        if check_kind == "dl.capability.checkpoint_roundtrip_behavior":
            rt = bdata.get("checkpoint_roundtrip")
            if not isinstance(rt, dict):
                return RequirementVerdict.ERROR, "Missing independent checkpoint_roundtrip observations in behavioral probe output.", {"failure_classification": FailureClassification.MISSING_EVIDENCE}
            if rt.get("error"):
                return RequirementVerdict.FAILED, f"Target model checkpoint round-trip check failed: {rt['error']}", {**rt, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
            ck_bytes = rt.get("checkpoint_bytes")
            fresh_ok = rt.get("reloaded_into_fresh_instance")
            p_diff = rt.get("param_max_abs_diff")
            inf_diff = rt.get("max_abs_diff")
            if (
                not isinstance(ck_bytes, int) or ck_bytes <= 0
                or fresh_ok is not True
                or not isinstance(p_diff, (int, float)) or not math.isfinite(p_diff) or p_diff >= 1e-6
                or not isinstance(inf_diff, (int, float)) or not math.isfinite(inf_diff) or inf_diff >= 1e-5
            ):
                return RequirementVerdict.FAILED, "Target model checkpoint round-trip observations failed independent equivalence criteria.", {**rt, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
            return RequirementVerdict.PASSED, f"Target model checkpoint save/reload round-trip verified (bytes={ck_bytes}, param_diff={p_diff:.2e}, inference_diff={inf_diff:.2e}).", {**rt, "failure_classification": FailureClassification.NONE}

        if check_kind == "dl.category.image_classifier_contract":
            fwd = bdata.get("forward")
            if not isinstance(fwd, dict):
                return RequirementVerdict.ERROR, "Missing forward observations for image_classifier_contract.", {"failure_classification": FailureClassification.MISSING_EVIDENCE}
            out_shape = fwd.get("output_shape")
            finite_ok = fwd.get("output_finite")
            sm_err = fwd.get("softmax_sum_max_err")
            batch_ok = fwd.get("batch_dim_consistent")
            if (
                finite_ok is not True
                or batch_ok is not True
                or not isinstance(out_shape, list) or len(out_shape) != 2 or int(out_shape[1]) < 2
                or not isinstance(sm_err, (int, float)) or not math.isfinite(sm_err) or sm_err >= 1e-3
            ):
                return RequirementVerdict.FAILED, f"Image classifier contract failed (output_shape={out_shape}, finite={finite_ok}, softmax_err={sm_err}).", {**fwd, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
            return RequirementVerdict.PASSED, f"Image classifier contract verified (logits_shape={out_shape}, classes={out_shape[1]}, softmax_err={sm_err:.2e}).", {**fwd, "failure_classification": FailureClassification.NONE}

        if check_kind == "dl.category.sequence_model_contract":
            fwd = bdata.get("forward")
            if not isinstance(fwd, dict):
                return RequirementVerdict.ERROR, "Missing forward observations for sequence_model_contract.", {"failure_classification": FailureClassification.MISSING_EVIDENCE}
            finite_ok = fwd.get("output_finite")
            in_ndim = int(fwd.get("input_ndim") or 0)
            var_diff = fwd.get("input_variation_max_abs_diff")
            if finite_ok is not True or in_ndim < 2 or not isinstance(var_diff, (int, float)) or not math.isfinite(var_diff) or var_diff <= 0.0:
                return RequirementVerdict.FAILED, f"Sequence model contract failed (input_ndim={in_ndim}, finite={finite_ok}, seq_sensitivity={var_diff}).", {**fwd, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
            return RequirementVerdict.PASSED, f"Sequence model contract verified (input_ndim={in_ndim}, seq_sensitivity={var_diff:.3e}).", {**fwd, "failure_classification": FailureClassification.NONE}

        if check_kind == "dl.category.generative_model_contract":
            fwd = bdata.get("forward")
            if not isinstance(fwd, dict):
                return RequirementVerdict.ERROR, "Missing forward observations for generative_model_contract.", {"failure_classification": FailureClassification.MISSING_EVIDENCE}
            finite_ok = fwd.get("output_finite")
            var_diff = fwd.get("input_variation_max_abs_diff")
            if finite_ok is not True or not isinstance(var_diff, (int, float)) or not math.isfinite(var_diff) or var_diff <= 0.0:
                return RequirementVerdict.FAILED, f"Generative model contract failed (finite={finite_ok}, latent_variation={var_diff}).", {**fwd, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
            return RequirementVerdict.PASSED, f"Generative model synthesis & latent variation verified (latent_variation={var_diff:.3e}).", {**fwd, "failure_classification": FailureClassification.NONE}

        if check_kind == "dl.category.vision_multimodal_contract":
            fwd = bdata.get("forward")
            if not isinstance(fwd, dict):
                return RequirementVerdict.ERROR, "Missing forward observations for vision_multimodal_contract.", {"failure_classification": FailureClassification.MISSING_EVIDENCE}
            mod_cnt = int(fwd.get("input_modality_count") or 1)
            if mod_cnt < 2:
                return RequirementVerdict.BLOCKED, f"Vision-multimodal contract requires >=2 input modalities in binding (observed {mod_cnt}; single-modality baseline does not qualify full multimodal fusion).", {**fwd, "failure_classification": FailureClassification.UNSUPPORTED_BINDING}
            finite_ok = fwd.get("output_finite")
            var_diff = fwd.get("input_variation_max_abs_diff")
            if finite_ok is not True or not isinstance(var_diff, (int, float)) or not math.isfinite(var_diff) or var_diff <= 0.0:
                return RequirementVerdict.FAILED, f"Vision-multimodal fusion contract failed (modalities={mod_cnt}, finite={finite_ok}, variation={var_diff}).", {**fwd, "failure_classification": FailureClassification.TARGET_BEHAVIORAL_FAILURE}
            return RequirementVerdict.PASSED, f"Vision-multimodal fusion contract verified (modalities={mod_cnt}, variation={var_diff:.3e}).", {**fwd, "failure_classification": FailureClassification.NONE}

        if check_kind == "dl.category.object_detector_contract":
            from .robustness_v3 import evaluate_object_detector_contract
            det_obs = bdata.get("object_detector") or bdata.get("forward")
            if not isinstance(det_obs, dict):
                return RequirementVerdict.ERROR, "Missing object_detector observations in behavioral probe output.", {"failure_classification": FailureClassification.MISSING_EVIDENCE}
            return evaluate_object_detector_contract(det_obs)

        if check_kind == "dl.robustness.numerical_and_shape_perturbation":
            from .robustness_v3 import evaluate_dl_robustness_v3
            rob_obs = bdata.get("robustness_v3")
            if not isinstance(rob_obs, dict):
                return RequirementVerdict.ERROR, "Missing robustness_v3 observations in behavioral probe output.", {"failure_classification": FailureClassification.MISSING_EVIDENCE}
            return evaluate_dl_robustness_v3(rob_obs)

    return RequirementVerdict.UNSUPPORTED, f"Unsupported deep learning model experiment check_kind: {check_kind!r}", {"failure_classification": FailureClassification.UNSUPPORTED_BINDING}
