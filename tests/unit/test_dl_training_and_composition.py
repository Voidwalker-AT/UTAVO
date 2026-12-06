"""Unit tests for Phase 6 training reference evaluation, profile composition, and bridge_error robustness."""

import json
import math
from uuid import uuid4

import pytest

from utavo.catalog.loader import load_default_catalog
from utavo.catalog.resolver import resolve_qualification_plan
from utavo.execution.dl_gradient_reference import (
    evaluate_gradient_case_observations,
    generate_gradient_reference_cases,
)
from utavo.execution.dl_numerical_reference import (
    evaluate_dl_case_observations,
    generate_reference_cases,
)
from utavo.execution.dl_training_reference import (
    compute_mse_gradients_analytical,
    compute_mse_gradients_central_fd,
    compute_mse_loss,
    evaluate_training_case_observations,
    generate_training_reference_cases,
    simulate_sgd_training,
)
from utavo.models.qualification import ProductClassification


# ---------------------------------------------------------------------------
# 1. Phase 5 Robustness Regression: Non-Object `bridge_error` `error` Fields
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "err_payload",
    [
        "plain string error",
        ["list", "error"],
        12345,
        None,
        {"code": "import_error", "message": "valid error object"},
    ],
)
def test_non_object_bridge_error_never_crashes_any_evaluator(err_payload):
    seed = 20260412

    # Gradient evaluator
    g_cases = generate_gradient_reference_cases("dl.gradient.scalar_correctness", seed=seed)
    g_obs = [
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
            "raw_stdout": json.dumps(
                {
                    "protocol_version": "1.0",
                    "case_id": c["case_id"],
                    "status": "bridge_error",
                    "error": err_payload,
                }
            ),
            "raw_stderr": "",
        }
        for c in g_cases
    ]
    st_g, _, ev_g = evaluate_gradient_case_observations("dl.gradient.scalar_correctness", g_obs, seed=seed)
    assert st_g == "failed"
    assert all(e["status"] == "failed" for e in ev_g)

    # Numerical evaluator
    n_cases = generate_reference_cases("dl.tensor.elementwise_add", seed=seed)
    n_obs = [
        {
            "case_id": c["case_id"],
            "seed": c["seed"],
            "operation": c["operation"],
            "model": c.get("model"),
            "inputs": c["inputs"],
            "expect_error": c["expect_error"],
            "exit_code": 0,
            "timed_out": False,
            "launch_error": None,
            "raw_stdout": json.dumps(
                {
                    "protocol_version": "1.0",
                    "case_id": c["case_id"],
                    "status": "bridge_error",
                    "error": err_payload,
                }
            ),
            "raw_stderr": "",
        }
        for c in n_cases
    ]
    st_n, _, ev_n = evaluate_dl_case_observations("dl.tensor.elementwise_add", n_obs, seed=seed)
    assert st_n == "failed"
    assert all(e["status"] == "failed" for e in ev_n)

    # Training evaluator
    t_cases = generate_training_reference_cases("dl.training.sgd_update", seed=seed)
    t_obs = [
        {
            "case_id": c["case_id"],
            "seed": c["seed"],
            "operation": "train",
            "model": c["model"],
            "dataset": c["dataset"],
            "loss": c["loss"],
            "optimizer": c["optimizer"],
            "steps": c["steps"],
            "frozen_parameters": c["frozen_parameters"],
            "expect_error": False,
            "exit_code": 0,
            "timed_out": False,
            "launch_error": None,
            "raw_stdout": json.dumps(
                {
                    "protocol_version": "1.0",
                    "case_id": c["case_id"],
                    "status": "bridge_error",
                    "error": err_payload,
                }
            ),
            "raw_stderr": "",
        }
        for c in t_cases
    ]
    st_t, _, ev_t = evaluate_training_case_observations("dl.training.sgd_update", t_obs, seed=seed)
    assert st_t == "failed"
    assert all(e["status"] == "failed" for e in ev_t)


# ---------------------------------------------------------------------------
# 2. Bounded Profile Composition & Five-Profile Isolation
# ---------------------------------------------------------------------------

def test_training_profile_bounded_composition_and_isolation():
    catalog = load_default_catalog()
    profile_ids = {p.id for p in catalog.list_profiles()}
    assert {
        "software.cli_application",
        "deep_learning.tensor_computation_library",
        "deep_learning.inference_engine",
        "deep_learning.automatic_differentiation_engine",
        "deep_learning.training_framework",
    }.issubset(profile_ids)

    train_cls = ProductClassification(
        project_id=uuid4(),
        domains=["deep_learning"],
        categories=["deep_learning.training_framework"],
        contract={"entrypoint": "python", "adapter_args": ["train_adapter.py"]},
    )
    plan = resolve_qualification_plan(catalog, train_cls)
    assert plan.resolved_profile_ids == ["deep_learning.training_framework"]
    assert plan.prerequisite_requirement_ids == [
        "dl.gradient.chain_rule",
        "dl.gradient.scalar_correctness",
        "dl.inference.forward_correctness",
    ]
    req_ids = {r.requirement_id for r in plan.applicable_requirements}
    assert len(req_ids) == 15  # L0 + L1 + 3 prerequisites + 10 L2 training
    assert all(r.mandatory for r in plan.applicable_requirements)
    # Must NOT automatically inherit tensor-library or CLI requirements
    assert not any(r.startswith(("dl.tensor.", "cli.")) for r in req_ids)

    # Standalone inference profile must NOT inherit training requirements
    inf_cls = ProductClassification(
        project_id=uuid4(),
        domains=["deep_learning"],
        categories=["deep_learning.inference_engine"],
        contract={"entrypoint": "python", "adapter_args": ["inf.py"]},
    )
    inf_plan = resolve_qualification_plan(catalog, inf_cls)
    assert inf_plan.prerequisite_requirement_ids == []
    assert not any(r.requirement_id.startswith("dl.training.") for r in inf_plan.applicable_requirements)

    # Combined autodiff + training deduplicates shared prerequisites cleanly
    combo_cls = ProductClassification(
        project_id=uuid4(),
        domains=["deep_learning"],
        categories=[
            "deep_learning.automatic_differentiation_engine",
            "deep_learning.training_framework",
        ],
        contract={"entrypoint": "python", "adapter_args": ["combo.py"]},
    )
    combo_plan = resolve_qualification_plan(catalog, combo_cls)
    assert "dl.gradient.scalar_correctness" in combo_plan.deduplicated_requirement_ids
    assert "dl.gradient.chain_rule" in combo_plan.deduplicated_requirement_ids

    # Binding missing prerequisite operation ('forward') fails closed
    incomplete_bind_cls = ProductClassification(
        project_id=uuid4(),
        domains=["deep_learning"],
        categories=["deep_learning.training_framework"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {
                    "train": {"module": "m", "callable": "train"},
                    "differentiate": {"module": "m", "callable": "diff"},
                },
            }
        },
    )
    bad_plan = resolve_qualification_plan(catalog, incomplete_bind_cls)
    assert any("forward" in issue for issue in bad_plan.contract_issues)


# ---------------------------------------------------------------------------
# 3. Hand-Calculated Reference Verification (Including Required Known Example)
# ---------------------------------------------------------------------------

def test_required_hand_calculated_sgd_example():
    # y_hat = w*x, x=2, y=6, initial w=1, loss=(w*x-y)^2, lr=0.1
    # Expected: initial_loss=16, gradient=-16, updated w=2.6, updated loss=0.64
    sim = simulate_sgd_training(
        initial_parameters={"w": 1.0},
        dataset={"x": [2.0], "y": [6.0]},
        learning_rate=0.1,
        steps=1,
    )
    assert sim["fd_agreement_ok"] is True
    assert math.isclose(sim["initial_loss"], 16.0, abs_tol=1e-12)
    assert math.isclose(sim["expected_gradients"]["w"], -16.0, abs_tol=1e-12)
    assert math.isclose(sim["fd_gradients"]["w"], -16.0, abs_tol=1e-6)
    assert math.isclose(sim["expected_updated_parameters"]["w"], 2.6, abs_tol=1e-12)
    assert math.isclose(sim["expected_final_parameters"]["w"], 2.6, abs_tol=1e-12)
    assert math.isclose(sim["expected_final_loss"], 0.64, abs_tol=1e-12)
    assert len(sim["expected_step_losses"]) == 2
    assert len(sim["expected_step_parameters"]) == 1


def test_hand_calculated_multiparam_frozen_and_zero_grad():
    # Exact fit: y = 2*x + 1 -> loss=0, grad=0
    ds = {"x": [-1.0, 0.0, 2.0], "y": [-1.0, 1.0, 5.0]}
    assert math.isclose(compute_mse_loss({"w": 2.0, "b": 1.0}, ds), 0.0, abs_tol=1e-12)
    g = compute_mse_gradients_analytical({"w": 2.0, "b": 1.0}, ds)
    fd = compute_mse_gradients_central_fd({"w": 2.0, "b": 1.0}, ds)
    assert math.isclose(g["w"], 0.0, abs_tol=1e-12)
    assert math.isclose(g["b"], 0.0, abs_tol=1e-12)
    assert math.isclose(fd["w"], 0.0, abs_tol=1e-8)

    # Frozen parameter stays exact across 3 steps
    sim_f = simulate_sgd_training(
        initial_parameters={"w": 0.5, "b": 2.0},
        dataset={"x": [1.0, 2.0], "y": [5.0, 8.0]},
        learning_rate=0.05,
        steps=3,
        frozen_parameters=["b"],
    )
    assert all(sp["b"] == 2.0 for sp in sim_f["expected_step_parameters"])
    assert sim_f["expected_final_parameters"]["w"] != 0.5


# ---------------------------------------------------------------------------
# 4. Catalog Self-Verification for All 10 Mandatory Training Requirements
# ---------------------------------------------------------------------------

ALL_TEN_TRAINING_CHECK_KINDS = [
    "dl.training.loss_correctness",
    "dl.training.gradient_correctness",
    "dl.training.sgd_update",
    "dl.training.learning_rate_effect",
    "dl.training.zero_gradient_behavior",
    "dl.training.frozen_parameter_behavior",
    "dl.training.multistep_correctness",
    "dl.training.controlled_convergence",
    "dl.training.finite_state",
    "dl.training.repeatability",
]


def _make_oracle_train_obs(cases):
    out = []
    for c in cases:
        payload = {
            "protocol_version": "1.0",
            "case_id": c["case_id"],
            "status": "ok",
            "initial_loss": c["initial_loss"],
            "gradients": c["expected_gradients"],
            "updated_parameters": c["expected_updated_parameters"],
            "step_losses": c["expected_step_losses"],
            "step_parameters": c["expected_step_parameters"],
            "final_parameters": c["expected_final_parameters"],
            "final_loss": c["expected_final_loss"],
        }
        out.append(
            {
                "case_id": c["case_id"],
                "seed": c["seed"],
                "operation": "train",
                "model": c["model"],
                "dataset": c["dataset"],
                "loss": c["loss"],
                "optimizer": c["optimizer"],
                "steps": c["steps"],
                "frozen_parameters": c["frozen_parameters"],
                "expect_error": False,
                "exit_code": 0,
                "timed_out": False,
                "launch_error": None,
                "raw_stdout": json.dumps(payload),
                "raw_stderr": "",
            }
        )
    return out


@pytest.mark.parametrize("check_kind", ALL_TEN_TRAINING_CHECK_KINDS)
def test_training_catalog_self_verification(check_kind):
    seed = 20260412
    cases = generate_training_reference_cases(check_kind, seed=seed)
    assert len(cases) >= 1
    assert all(c["fd_agreement_ok"] for c in cases)

    # 1. Conforming oracle passes
    oracle_obs = _make_oracle_train_obs(cases)
    st, _, evals = evaluate_training_case_observations(check_kind, oracle_obs, seed=seed)
    assert st == "passed"
    assert len(evals) == len(cases)

    # 2. Targeted defect fails
    bad_obs = _make_oracle_train_obs(cases)
    p0 = json.loads(bad_obs[0]["raw_stdout"])
    if check_kind == "dl.training.finite_state":
        p0["final_loss"] = float("nan")
        bad_obs[0]["raw_stdout"] = json.dumps(p0, allow_nan=True)
    elif check_kind == "dl.training.repeatability":
        p1 = json.loads(bad_obs[1]["raw_stdout"])
        p1["final_loss"] = p1["final_loss"] + 3.0
        bad_obs[1]["raw_stdout"] = json.dumps(p1)
    elif check_kind == "dl.training.frozen_parameter_behavior":
        fk = cases[0]["frozen_parameters"][0]
        p0["step_parameters"][0][fk] = p0["step_parameters"][0][fk] + 1.0
        bad_obs[0]["raw_stdout"] = json.dumps(p0)
    else:
        first_k = next(iter(p0["gradients"]))
        p0["gradients"][first_k] = p0["gradients"][first_k] + 5.0
        p0["final_loss"] = p0["final_loss"] + 5.0
        bad_obs[0]["raw_stdout"] = json.dumps(p0)

    bad_st, _, _ = evaluate_training_case_observations(check_kind, bad_obs, seed=seed)
    assert bad_st == "failed"


def test_training_anti_gaming_checks():
    seed = 20260412
    cases = generate_training_reference_cases("dl.training.multistep_correctness", seed=seed)

    # 1. Correct final parameters but corrupted intermediate step_parameters -> FAILED
    corrupt_mid = _make_oracle_train_obs(cases)
    p = json.loads(corrupt_mid[0]["raw_stdout"])
    p["step_parameters"][0]["w"] = p["step_parameters"][0]["w"] + 2.0
    corrupt_mid[0]["raw_stdout"] = json.dumps(p)
    st1, _, _ = evaluate_training_case_observations("dl.training.multistep_correctness", corrupt_mid, seed=seed)
    assert st1 == "failed"

    # 2. Omitted training steps (truncated step_losses) -> FAILED
    short_steps = _make_oracle_train_obs(cases)
    p2 = json.loads(short_steps[0]["raw_stdout"])
    p2["step_losses"] = p2["step_losses"][:-1]
    short_steps[0]["raw_stdout"] = json.dumps(p2)
    st2, _, _ = evaluate_training_case_observations("dl.training.multistep_correctness", short_steps, seed=seed)
    assert st2 == "failed"

    # 3. Fabricated decreasing losses on controlled_convergence -> FAILED
    conv_cases = generate_training_reference_cases("dl.training.controlled_convergence", seed=seed)
    fab = _make_oracle_train_obs(conv_cases)
    p3 = json.loads(fab[0]["raw_stdout"])
    p3["step_losses"] = [100.0, 50.0, 25.0, 10.0, 5.0, 2.0, 1.0]
    p3["initial_loss"] = 100.0
    p3["final_loss"] = 1.0
    p3["passed"] = True
    p3["tolerance"] = 999.0
    fab[0]["raw_stdout"] = json.dumps(p3)
    st3, _, _ = evaluate_training_case_observations("dl.training.controlled_convergence", fab, seed=seed)
    assert st3 == "failed"

    # 4. Substituted reference dataset -> FAILED
    sub = _make_oracle_train_obs(cases)
    sub[0]["dataset"] = {"x": [999.0], "y": [999.0]}
    st4, _, _ = evaluate_training_case_observations("dl.training.multistep_correctness", sub, seed=seed)
    assert st4 == "failed"

    # 5. Overridden approved seed -> FAILED
    oracle = _make_oracle_train_obs(cases)
    st5, _, _ = evaluate_training_case_observations("dl.training.multistep_correctness", oracle, seed=99999)
    assert st5 == "failed"

    # 6. Oversized integer (10**400) -> FAILED without OverflowError
    ov = _make_oracle_train_obs(cases)
    ov[0]["raw_stdout"] = (
        f'{{"protocol_version":"1.0","case_id":"{cases[0]["case_id"]}","status":"ok",'
        f'"initial_loss":{10**400},"gradients":{{"w":1.0}},"updated_parameters":{{"w":1.0}},'
        f'"step_losses":[1.0,1.0,1.0,1.0],"step_parameters":[{{"w":1.0}},{{"w":1.0}},{{"w":1.0}}],'
        f'"final_parameters":{{"w":1.0}},"final_loss":1.0}}'
    )
    st6, _, _ = evaluate_training_case_observations("dl.training.multistep_correctness", ov, seed=seed)
    assert st6 == "failed"


def test_training_repeatability_detects_intermediate_trajectory_divergence():
    """Two runs that agree on final state and stay within individual ref tolerance must still fail if intermediate steps diverge beyond TRAIN_ATOL."""
    seed = 20260412
    cases = generate_training_reference_cases("dl.training.repeatability", seed=seed)
    obs = _make_oracle_train_obs(cases)

    p1 = json.loads(obs[0]["raw_stdout"])
    p2 = json.loads(obs[1]["raw_stdout"])
    # Shift step_losses[1] in opposite directions by 2e-5 (still within rtol=1e-4 of reference,
    # but diverging from each other by 4e-5 > TRAIN_ATOL=1e-5) while keeping final_loss identical.
    p1["step_losses"][1] = float(p1["step_losses"][1]) + 2e-5
    p2["step_losses"][1] = float(p2["step_losses"][1]) - 2e-5
    obs[0]["raw_stdout"] = json.dumps(p1)
    obs[1]["raw_stdout"] = json.dumps(p2)

    st, msg, evals = evaluate_training_case_observations("dl.training.repeatability", obs, seed=seed)
    assert st == "failed"
    assert any(
        e.get("case_id") == "training-repeatability" and "step_losses[1]" in str(e.get("reason", ""))
        for e in evals
    ), (msg, evals)

