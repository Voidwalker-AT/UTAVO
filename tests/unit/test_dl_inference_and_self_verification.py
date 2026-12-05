"""Unit tests for Phase 2 defect repairs, Phase 3 inference reference evaluator, and catalog self-verification."""

import copy
import json
from uuid import uuid4

import pytest

from utavo.catalog.loader import load_default_catalog
from utavo.catalog.resolver import resolve_qualification_plan
from utavo.execution.dl_numerical_reference import (
    DEFAULT_SEED,
    PROTOCOL_VERSION,
    evaluate_dl_case_observations,
    generate_reference_cases,
    ref_dense_forward,
    validate_tensor_2d,
)
from utavo.models.qualification import ProductClassification


def _make_conforming_obs(check_kind: str, seed: int = DEFAULT_SEED) -> list:
    cases = generate_reference_cases(check_kind, seed=seed)
    obs = []
    for c in cases:
        if c["expect_error"]:
            payload = {
                "protocol_version": PROTOCOL_VERSION,
                "case_id": c["case_id"],
                "status": "error",
                "error": {"code": "invalid_input", "message": "Dimension mismatch"},
            }
        else:
            payload = {
                "protocol_version": PROTOCOL_VERSION,
                "case_id": c["case_id"],
                "status": "ok",
                "output": c["expected_output"],
            }
        obs.append(
            {
                "case_id": c["case_id"],
                "seed": seed,
                "operation": c["operation"],
                "model": c.get("model"),
                "inputs": c["inputs"],
                "expect_error": c["expect_error"],
                "exit_code": 0,
                "timed_out": False,
                "launch_error": None,
                "raw_stdout": json.dumps(payload),
                "raw_stderr": "",
            }
        )
    return obs


# --- 1. Independently Reproduced Phase 2 Defect Repairs ---


def test_defect_a_incomplete_duplicate_unexpected_and_substituted_coverage_fail() -> None:
    full_obs = _make_conforming_obs("dl.tensor.matmul")
    assert evaluate_dl_case_observations("dl.tensor.matmul", full_obs)[0] == "passed"

    # Missing mandatory cases (only 1 of 3 supplied)
    st_inc, msg_inc, _ = evaluate_dl_case_observations("dl.tensor.matmul", [full_obs[0]])
    assert st_inc == "failed"
    assert "Missing mandatory reference case" in msg_inc

    # Duplicate case_id
    st_dup, msg_dup, _ = evaluate_dl_case_observations("dl.tensor.matmul", full_obs + [full_obs[0]])
    assert st_dup == "failed"
    assert "Duplicate case_id" in msg_dup

    # Unexpected case_id
    extra = copy.deepcopy(full_obs[0])
    extra["case_id"] = "bogus-case-999"
    st_unexp, msg_unexp, _ = evaluate_dl_case_observations("dl.tensor.matmul", full_obs + [extra])
    assert st_unexp == "failed"
    assert "Unexpected case_id" in msg_unexp

    # Substituted inputs
    sub = copy.deepcopy(full_obs)
    sub[0]["inputs"] = {"a": [[1.0]], "b": [[1.0]]}
    sub[0]["raw_stdout"] = json.dumps(
        {"protocol_version": PROTOCOL_VERSION, "case_id": sub[0]["case_id"], "status": "ok", "output": [[1.0]]}
    )
    st_sub, _, evals_sub = evaluate_dl_case_observations("dl.tensor.matmul", sub)
    assert st_sub == "failed"
    assert "does not match centrally generated" in evals_sub[0]["reason"]


def test_defect_b_oversized_and_invalid_numeric_values_do_not_crash() -> None:
    # Oversized positive and negative integers must not raise OverflowError
    assert validate_tensor_2d([[10**400]])[0] is None
    assert validate_tensor_2d([[-(10**400)]])[0] is None
    assert validate_tensor_2d([[float("nan")]])[0] is None
    assert validate_tensor_2d([[float("inf")]])[0] is None
    assert validate_tensor_2d([[float("-inf")]])[0] is None
    assert validate_tensor_2d([[True]])[0] is None
    assert validate_tensor_2d([["1.0"]])[0] is None
    # Valid ordinary integers and floats still pass
    assert validate_tensor_2d([[1, -2.5, 0], [3.125, 4, -0.0]]) == ((2, 3), None)


def test_defect_c_strict_status_field_and_rejection_exit_code_contract() -> None:
    # Missing status field on success MUST fail
    obs = _make_conforming_obs("dl.tensor.matmul")
    parsed = json.loads(obs[0]["raw_stdout"])
    del parsed["status"]
    obs[0]["raw_stdout"] = json.dumps(parsed)
    st_missing, _, evals_m = evaluate_dl_case_observations("dl.tensor.matmul", obs)
    assert st_missing == "failed"
    assert "status='ok'" in evals_m[0]["reason"]

    # Structured rejection: exit_code 0 and 2 pass; exit_code 99 and 1 fail
    rej_obs = _make_conforming_obs("dl.tensor.invalid_shape_rejection")
    assert evaluate_dl_case_observations("dl.tensor.invalid_shape_rejection", rej_obs)[0] == "passed"

    rej_exit2 = copy.deepcopy(rej_obs)
    rej_exit2[0]["exit_code"] = 2
    assert evaluate_dl_case_observations("dl.tensor.invalid_shape_rejection", rej_exit2)[0] == "passed"

    rej_exit99 = copy.deepcopy(rej_obs)
    rej_exit99[0]["exit_code"] = 99
    st99, _, evals99 = evaluate_dl_case_observations("dl.tensor.invalid_shape_rejection", rej_exit99)
    assert st99 == "failed"
    assert "Disallowed exit code 99" in evals99[0]["reason"]


# --- 2. Multi-Domain 3-Profile Catalog & Seed Provenance ---


def test_three_profiles_coexist_with_strict_isolation_and_seed_plan_binding() -> None:
    cat = load_default_catalog()
    prof_ids = {p.id for p in cat.list_profiles()}
    assert {
        "software.cli_application",
        "deep_learning.tensor_computation_library",
        "deep_learning.inference_engine",
    }.issubset(prof_ids)

    inf_cls = ProductClassification(
        project_id=uuid4(),
        domains=["deep_learning"],
        categories=["deep_learning.inference_engine"],
        contract={"entrypoint": "python -m inf_engine"},
    )
    p1 = resolve_qualification_plan(cat, inf_cls, seed=101)
    p2 = resolve_qualification_plan(cat, inf_cls, seed=202)
    assert p1.plan_id != p2.plan_id
    assert p1.seed == 101 and p2.seed == 202

    app_ids = {r.requirement_id for r in p1.applicable_requirements}
    assert "universal.ulvo_runtime_resolvable" in app_ids
    assert "deep_learning.project_root_valid" in app_ids
    assert "dl.inference.forward_correctness" in app_ids
    assert not any(rid.startswith("dl.tensor.") for rid in app_ids)
    assert not any(rid.startswith("cli.") for rid in app_ids)


# --- 3. Independent Dense-Network Reference Evaluator Hand-Calculated Cases ---


def test_reference_dense_forward_hand_calculated_and_multilayer() -> None:
    # Prompt hand-calculated example: W=[[1,2],[-1,1]], x=[[2,3]], b=[1,-2] => Wx+b=[9,-1] => ReLU=[9,0]
    m1 = {
        "layers": [
            {"type": "dense", "weights": [[1, 2], [-1, 1]], "bias": [1, -2], "activation": "relu"}
        ]
    }
    assert ref_dense_forward(m1, [[2, 3]]) == [[9.0, 0.0]]

    # Identity preserves negative pre-activations
    m_id = {
        "layers": [
            {"type": "dense", "weights": [[1, 2], [-1, 1]], "bias": [1, -2], "activation": "identity"}
        ]
    }
    assert ref_dense_forward(m_id, [[2, 3]]) == [[9.0, -1.0]]

    # 2-layer sequential dense network with batch size 2
    m2 = {
        "layers": [
            {"type": "dense", "weights": [[1, 2], [-1, 1]], "bias": [1, -2], "activation": "relu"},
            {"type": "dense", "weights": [[0.5, 3.0]], "bias": [-1.5], "activation": "identity"},
        ]
    }
    # Sample 0: [9,0] -> 0.5*9 + 3*0 - 1.5 = 3.0
    # Sample 1: x=[0,0] -> [1,-2] -> relu=[1,0] -> 0.5*1 - 1.5 = -1.0
    assert ref_dense_forward(m2, [[2, 3], [0, 0]]) == [[3.0], [-1.0]]


# --- 4. Central Catalog Self-Verification (All Tensor + Inference Requirements) ---


@pytest.mark.parametrize(
    "check_kind",
    [
        "dl.tensor.shape_correctness",
        "dl.tensor.elementwise_add",
        "dl.tensor.elementwise_multiply",
        "dl.tensor.matmul",
        "dl.tensor.finite_output",
        "dl.tensor.repeatability",
        "dl.tensor.invalid_shape_rejection",
        "dl.inference.forward_correctness",
        "dl.inference.output_shape",
        "dl.inference.activation_correctness",
        "dl.inference.batch_consistency",
        "dl.inference.parameter_sensitivity",
        "dl.inference.input_sensitivity",
        "dl.inference.finite_output",
        "dl.inference.repeatability",
        "dl.inference.invalid_input_rejection",
    ],
)
def test_catalog_self_verification_conforming_passes_and_defective_fails(check_kind: str) -> None:
    """Verify every central numerical/inference requirement passes on conforming obs and fails on defective obs."""
    good_obs = _make_conforming_obs(check_kind)
    st_good, msg_good, _ = evaluate_dl_case_observations(check_kind, good_obs)
    assert st_good == "passed", f"{check_kind} failed on conforming obs: {msg_good}"

    # Construct targeted defect for this requirement
    bad_obs = copy.deepcopy(good_obs)
    if check_kind in ("dl.tensor.invalid_shape_rejection", "dl.inference.invalid_input_rejection"):
        # Defect: returns status='ok' with output instead of structured error
        bad_obs[0]["raw_stdout"] = json.dumps(
            {"protocol_version": PROTOCOL_VERSION, "case_id": bad_obs[0]["case_id"], "status": "ok", "output": [[0.0]]}
        )
    elif check_kind in ("dl.tensor.shape_correctness", "dl.inference.output_shape"):
        # Defect: wrong output shape
        bad_obs[0]["raw_stdout"] = json.dumps(
            {"protocol_version": PROTOCOL_VERSION, "case_id": bad_obs[0]["case_id"], "status": "ok", "output": [[1.0]]}
        )
    elif check_kind in ("dl.tensor.finite_output", "dl.inference.finite_output"):
        # Defect: oversized / non-finite value
        bad_obs[0]["raw_stdout"] = json.dumps(
            {"protocol_version": PROTOCOL_VERSION, "case_id": bad_obs[0]["case_id"], "status": "ok", "output": [[10**400]]}
        )
    else:
        # Numerical defect: corrupt first output element by +1.0
        parsed = json.loads(bad_obs[0]["raw_stdout"])
        parsed["output"][0][0] = float(parsed["output"][0][0]) + 1.0
        bad_obs[0]["raw_stdout"] = json.dumps(parsed)

    st_bad, _, _ = evaluate_dl_case_observations(check_kind, bad_obs)
    assert st_bad == "failed", f"{check_kind} failed to detect deliberate defect!"


def test_seed_authority_approved_plan_seed_cannot_be_overridden_by_observation() -> None:
    """Approved plan.seed must remain authoritative even if an observation carries a different or missing seed."""
    from utavo.execution.qualification_evaluator import evaluate_observation
    from utavo.models.qualification import (
        QualificationObservation,
        RequirementLevel,
        RequirementVerdict,
    )

    obs_777 = QualificationObservation(
        requirement_id="dl.tensor.matmul",
        requirement_version="1.0.0",
        level=RequirementLevel.L2_CATEGORY,
        mandatory=True,
        adapter_type="ulvo_dl_numerical",
        check_kind="dl.tensor.matmul",
        extra={"seed": 777, "case_observations": _make_conforming_obs("dl.tensor.matmul", seed=777)},
    )
    assert evaluate_observation(obs_777, expected_seed=777).verdict == RequirementVerdict.PASSED

    # Observation carrying a different seed (999) MUST FAIL against approved plan seed 777
    obs_999 = QualificationObservation(
        requirement_id="dl.tensor.matmul",
        requirement_version="1.0.0",
        level=RequirementLevel.L2_CATEGORY,
        mandatory=True,
        adapter_type="ulvo_dl_numerical",
        check_kind="dl.tensor.matmul",
        extra={"seed": 999, "case_observations": _make_conforming_obs("dl.tensor.matmul", seed=999)},
    )
    res_mismatch = evaluate_observation(obs_999, expected_seed=777)
    assert res_mismatch.verdict == RequirementVerdict.FAILED

    # Observation with missing seed metadata MUST ALSO FAIL against approved plan seed 777
    missing_seed_cases = _make_conforming_obs("dl.tensor.matmul", seed=999)
    for c in missing_seed_cases:
        c.pop("seed", None)
    obs_missing = QualificationObservation(
        requirement_id="dl.tensor.matmul",
        requirement_version="1.0.0",
        level=RequirementLevel.L2_CATEGORY,
        mandatory=True,
        adapter_type="ulvo_dl_numerical",
        check_kind="dl.tensor.matmul",
        extra={"case_observations": missing_seed_cases},
    )
    res_missing = evaluate_observation(obs_missing, expected_seed=777)
    assert res_missing.verdict == RequirementVerdict.FAILED
