"""Unit tests for Phase 5 gradient reference evaluation, catalog isolation, and binding hardening."""

import json
import math
from uuid import uuid4

import pytest

from utavo.catalog.loader import load_default_catalog
from utavo.catalog.resolver import resolve_qualification_plan
from utavo.execution.bindings import (
    DEFAULT_EXPECTED_INPUT_ERROR_TYPES,
    PROFILE_REQUIRED_OPERATIONS,
    validate_binding_contract,
)
from utavo.execution.dl_gradient_reference import (
    FD_CROSSCHECK_ATOL,
    FD_CROSSCHECK_RTOL,
    GRAD_ATOL,
    GRAD_RTOL,
    eval_expression_analytical,
    eval_expression_central_fd,
    evaluate_gradient_case_observations,
    generate_gradient_reference_cases,
)
from utavo.models.qualification import ProductClassification


# ---------------------------------------------------------------------------
# 1. Phase 4 Binding Validator Defect Regression (unhashable / malformed JSON)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_binding",
    [
        {"binding_type": [], "binding_version": "1.0", "operations": {}},
        {"binding_type": {}, "binding_version": "1.0", "operations": {}},
        {"binding_type": 123, "binding_version": "1.0", "operations": {}},
        {"binding_type": True, "binding_version": "1.0", "operations": {}},
        {"binding_type": None, "binding_version": "1.0", "operations": {}},
        {"binding_type": "python_callable", "binding_version": [], "operations": {}},
        {"binding_type": "python_callable", "binding_version": {}, "operations": {}},
        {
            "binding_type": "python_callable",
            "binding_version": "1.0",
            "operations": {
                "differentiate": {
                    "module": "my_ad",
                    "callable": "diff",
                    "arg_mode": [],
                }
            },
        },
        {
            "binding_type": "python_callable",
            "binding_version": "1.0",
            "operations": {
                "differentiate": {
                    "module": "my_ad",
                    "callable": "diff",
                    "arg_mode": {},
                }
            },
        },
        {
            "binding_type": "python_callable",
            "binding_version": "1.0",
            "operations": {
                "differentiate": {
                    "module": ["bad"],
                    "callable": {"bad": 1},
                    "arg_mode": "positional",
                }
            },
        },
        {
            "binding_type": "python_callable",
            "binding_version": "1.0",
            "expected_input_error_types": [[]],
            "operations": {
                "differentiate": {
                    "module": "my_ad",
                    "callable": "diff",
                    "arg_mode": "positional",
                }
            },
        },
        {
            "binding_type": "python_callable",
            "binding_version": "1.0",
            "expected_input_error_types": "ValueError",
            "operations": {
                "differentiate": {
                    "module": "my_ad",
                    "callable": "diff",
                    "arg_mode": "positional",
                }
            },
        },
    ],
)
def test_validate_binding_contract_malformed_json_types_never_raise(bad_binding):
    normalized, issues = validate_binding_contract(bad_binding)
    assert normalized is None
    assert len(issues) >= 1
    assert all(isinstance(msg, str) and msg for msg in issues)


def test_default_expected_input_error_types_narrowed_to_value_error():
    assert DEFAULT_EXPECTED_INPUT_ERROR_TYPES == ["ValueError"]
    assert "differentiate" in PROFILE_REQUIRED_OPERATIONS["deep_learning.automatic_differentiation_engine"]
    norm, issues = validate_binding_contract(
        {
            "binding_type": "python_callable",
            "binding_version": "1.0",
            "operations": {
                "differentiate": {
                    "module": "my_ad",
                    "callable": "differentiate",
                }
            },
        },
        required_operations=["differentiate"],
    )
    assert issues == []
    assert norm is not None
    assert norm["expected_input_error_types"] == ["ValueError"]


# ---------------------------------------------------------------------------
# 2. Multi-Resource Catalog & 4-Profile Isolation
# ---------------------------------------------------------------------------

def test_four_profile_catalog_isolation():
    catalog = load_default_catalog()
    profile_ids = {p.id for p in catalog.list_profiles()}
    assert {
        "software.cli_application",
        "deep_learning.tensor_computation_library",
        "deep_learning.inference_engine",
        "deep_learning.automatic_differentiation_engine",
    }.issubset(profile_ids)

    ad_cls = ProductClassification(
        project_id=uuid4(),
        domains=["deep_learning"],
        categories=["deep_learning.automatic_differentiation_engine"],
        contract={"entrypoint": "python", "adapter_args": ["ad_adapter.py"]},
    )
    ad_plan = resolve_qualification_plan(catalog, ad_cls)
    assert ad_plan.resolved_profile_ids == ["deep_learning.automatic_differentiation_engine"]
    ad_req_ids = {r.requirement_id for r in ad_plan.applicable_requirements}
    assert "universal.ulvo_runtime_resolvable" in ad_req_ids
    assert "deep_learning.project_root_valid" in ad_req_ids
    grad_reqs = {r for r in ad_req_ids if r.startswith("dl.gradient.")}
    assert len(grad_reqs) == 8
    # Must NOT leak tensor, inference, or CLI requirements
    assert not any(r.startswith(("dl.tensor.", "dl.inference.", "cli.")) for r in ad_req_ids)

    # Inference profile must NOT pull gradient requirements
    inf_cls = ProductClassification(
        project_id=uuid4(),
        domains=["deep_learning"],
        categories=["deep_learning.inference_engine"],
        contract={"entrypoint": "python", "adapter_args": ["inf_adapter.py"]},
    )
    inf_plan = resolve_qualification_plan(catalog, inf_cls)
    assert not any(
        r.requirement_id.startswith("dl.gradient.") for r in inf_plan.applicable_requirements
    )


# ---------------------------------------------------------------------------
# 3. Hand-Calculated Analytical & Central Finite-Difference Reference Checks
# ---------------------------------------------------------------------------

def test_hand_calculated_scalar_expression():
    # f(x) = x^2 + 3*x at x = 2.0 => f = 10.0, df/dx = 7.0
    expr = {
        "op": "add",
        "args": [
            {"op": "multiply", "args": [{"var": "x"}, {"var": "x"}]},
            {"op": "multiply", "args": [{"const": 3.0}, {"var": "x"}]},
        ],
    }
    val, grads = eval_expression_analytical(expr, {"x": 2.0}, ["x"])
    fd = eval_expression_central_fd(expr, {"x": 2.0}, ["x"])
    assert math.isclose(val, 10.0, abs_tol=1e-12)
    assert math.isclose(grads["x"], 7.0, abs_tol=1e-12)
    assert math.isclose(fd["x"], 7.0, abs_tol=1e-6)


def test_hand_calculated_multivariable_expression():
    # f(x, y) = x^2 * y + 3 * y at x = 2.0, y = 4.0 => f = 28.0, df/dx = 16.0, df/dy = 7.0
    expr = {
        "op": "add",
        "args": [
            {
                "op": "multiply",
                "args": [
                    {"op": "pow", "args": [{"var": "x"}, {"const": 2}]},
                    {"var": "y"},
                ],
            },
            {"op": "multiply", "args": [{"const": 3.0}, {"var": "y"}]},
        ],
    }
    val, grads = eval_expression_analytical(expr, {"x": 2.0, "y": 4.0}, ["x", "y"])
    fd = eval_expression_central_fd(expr, {"x": 2.0, "y": 4.0}, ["x", "y"])
    assert math.isclose(val, 28.0, abs_tol=1e-12)
    assert math.isclose(grads["x"], 16.0, abs_tol=1e-12)
    assert math.isclose(grads["y"], 7.0, abs_tol=1e-12)
    assert math.isclose(fd["x"], 16.0, abs_tol=1e-6)
    assert math.isclose(fd["y"], 7.0, abs_tol=1e-6)


def test_out_of_bounds_pow_exponent_rejected():
    bad_expr = {"op": "pow", "args": [{"var": "x"}, {"const": 5}]}
    with pytest.raises(ValueError):
        eval_expression_analytical(bad_expr, {"x": 2.0}, ["x"])


# ---------------------------------------------------------------------------
# 4. Evaluator Hardening & Catalog Self-Verification for All 8 Requirements
# ---------------------------------------------------------------------------

ALL_EIGHT_GRADIENT_CHECK_KINDS = [
    "dl.gradient.scalar_correctness",
    "dl.gradient.vector_correctness",
    "dl.gradient.chain_rule",
    "dl.gradient.accumulation",
    "dl.gradient.shape_correctness",
    "dl.gradient.finite_output",
    "dl.gradient.zero_derivative",
    "dl.gradient.repeatability",
]


def _make_oracle_obs(cases):
    out = []
    for c in cases:
        payload = {
            "protocol_version": "1.0",
            "case_id": c["case_id"],
            "status": "ok",
            "value": c["expected_value"],
            "gradients": c["expected_gradients"],
        }
        out.append(
            {
                "case_id": c["case_id"],
                "seed": c["seed"],
                "operation": c["operation"],
                "expression": c["expression"],
                "inputs": c["inputs"],
                "differentiate_with_respect_to": c["differentiate_with_respect_to"],
                "expect_error": False,
                "exit_code": 0,
                "timed_out": False,
                "launch_error": None,
                "raw_stdout": json.dumps(payload),
                "raw_stderr": "",
            }
        )
    return out


@pytest.mark.parametrize("check_kind", ALL_EIGHT_GRADIENT_CHECK_KINDS)
def test_gradient_catalog_self_verification(check_kind):
    seed = 20260412
    cases = generate_gradient_reference_cases(check_kind, seed=seed)
    assert len(cases) >= 1

    # 1. Verify analytical vs central finite-difference internal agreement on every case
    for c in cases:
        for k in c["differentiate_with_respect_to"]:
            an = c["expected_gradients"][k]
            fd = c["fd_gradients"][k]
            assert abs(an - fd) <= FD_CROSSCHECK_ATOL + FD_CROSSCHECK_RTOL * abs(an)

    # 2. Conforming oracle passes
    oracle_obs = _make_oracle_obs(cases)
    status, _msg, evals = evaluate_gradient_case_observations(check_kind, oracle_obs, seed=seed)
    assert status == "passed"
    assert len(evals) == len(cases)

    # 3. Targeted defect fails (for shape/finite, corrupt keys or inject NaN; for numerical, shift gradient)
    bad_obs = _make_oracle_obs(cases)
    parsed = json.loads(bad_obs[0]["raw_stdout"])
    if check_kind == "dl.gradient.shape_correctness":
        parsed["gradients"]["__extra_key__"] = 0.0
    elif check_kind == "dl.gradient.finite_output":
        first_k = next(iter(parsed["gradients"]))
        parsed["gradients"][first_k] = float("nan")
        bad_obs[0]["raw_stdout"] = json.dumps(parsed, allow_nan=True)
    elif check_kind == "dl.gradient.repeatability":
        # Perturb second run only
        parsed2 = json.loads(bad_obs[1]["raw_stdout"])
        first_k = next(iter(parsed2["gradients"]))
        parsed2["gradients"][first_k] = parsed2["gradients"][first_k] + 5.0
        bad_obs[1]["raw_stdout"] = json.dumps(parsed2)
    else:
        first_k = next(iter(parsed["gradients"]))
        parsed["gradients"][first_k] = parsed["gradients"][first_k] + 5.0
        bad_obs[0]["raw_stdout"] = json.dumps(parsed)

    if check_kind not in ("dl.gradient.finite_output", "dl.gradient.repeatability"):
        bad_obs[0]["raw_stdout"] = json.dumps(parsed)

    bad_status, _bad_msg, _bad_evals = evaluate_gradient_case_observations(
        check_kind, bad_obs, seed=seed
    )
    assert bad_status == "failed"


def test_gradient_evaluator_rejects_incomplete_coverage_and_oversized_and_self_report():
    seed = 777
    cases = generate_gradient_reference_cases("dl.gradient.scalar_correctness", seed=seed)

    # Incomplete coverage
    partial = _make_oracle_obs(cases[:1])
    st, msg, _ = evaluate_gradient_case_observations("dl.gradient.scalar_correctness", partial, seed=seed)
    assert st == "failed"
    assert "Missing mandatory gradient reference case" in msg

    # Oversized integer (10**400) without OverflowError crash
    oversized = _make_oracle_obs(cases)
    oversized[0]["raw_stdout"] = (
        f'{{"protocol_version":"1.0","case_id":"{cases[0]["case_id"]}","status":"ok",'
        f'"value":{10**400},"gradients":{{"x":1.0}}}}'
    )
    st_ov, _, _ = evaluate_gradient_case_observations("dl.gradient.scalar_correctness", oversized, seed=seed)
    assert st_ov == "failed"

    # Self-reported passed=true with wrong gradient
    spoofed = _make_oracle_obs(cases)
    p = json.loads(spoofed[0]["raw_stdout"])
    p["passed"] = True
    p["gradients"]["x"] = -9999.0
    spoofed[0]["raw_stdout"] = json.dumps(p)
    st_sp, _, _ = evaluate_gradient_case_observations("dl.gradient.scalar_correctness", spoofed, seed=seed)
    assert st_sp == "failed"

    # Approved seed authority: observations generated for seed 777 evaluated under seed 999 fail
    oracle_777 = _make_oracle_obs(cases)
    st_seed, _, _ = evaluate_gradient_case_observations(
        "dl.gradient.scalar_correctness", oracle_777, seed=999
    )
    assert st_seed == "failed"
