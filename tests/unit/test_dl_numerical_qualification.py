"""Unit tests for UTAVO Phase 2 multi-domain catalog, protocol v1.0, and independent DL reference evaluator."""

import json
from uuid import uuid4

import pytest

from utavo.catalog.loader import load_default_catalog
from utavo.catalog.resolver import resolve_qualification_plan
from utavo.execution.dl_numerical_reference import (
    DEFAULT_ATOL,
    DEFAULT_RTOL,
    PROTOCOL_VERSION,
    compare_tensors_2d,
    compute_reference_output,
    evaluate_dl_case_observations,
    generate_reference_cases,
    parse_protocol_response,
    ref_elementwise_add,
    ref_elementwise_multiply,
    ref_matmul,
)
from utavo.execution.qualification_evaluator import evaluate_observation
from utavo.models.qualification import (
    ProductClassification,
    QualificationObservation,
    RequirementLevel,
    RequirementVerdict,
)


def test_multi_domain_catalog_coexistence_and_strict_category_isolation() -> None:
    cat = load_default_catalog()
    profile_ids = {p.id for p in cat.list_profiles()}
    assert "software.cli_application" in profile_ids
    assert "deep_learning.tensor_computation_library" in profile_ids
    assert {"software", "deep_learning"}.issubset(cat.known_domains)
    assert "dl.gpu_acceleration" in cat.known_capabilities

    # CLI product must NOT get any dl.tensor.* requirements
    cli_cls = ProductClassification(
        project_id=uuid4(),
        domains=["software"],
        categories=["software.cli_application"],
        contract={"entrypoint": "python -m demo"},
    )
    cli_plan = resolve_qualification_plan(cat, cli_cls)
    cli_app_ids = {r.requirement_id for r in cli_plan.applicable_requirements}
    assert "universal.ulvo_runtime_resolvable" in cli_app_ids
    assert "cli.entrypoint_available" in cli_app_ids
    assert not any(rid.startswith("dl.tensor.") for rid in cli_app_ids)

    # DL tensor library must NOT get any cli.* requirements
    dl_cls = ProductClassification(
        project_id=uuid4(),
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={"entrypoint": "python -m tensor_target"},
    )
    dl_plan = resolve_qualification_plan(cat, dl_cls)
    dl_app_ids = {r.requirement_id for r in dl_plan.applicable_requirements}
    assert "universal.ulvo_runtime_resolvable" in dl_app_ids
    assert "deep_learning.project_root_valid" in dl_app_ids
    assert {
        "dl.tensor.shape_correctness",
        "dl.tensor.elementwise_add",
        "dl.tensor.elementwise_multiply",
        "dl.tensor.matmul",
        "dl.tensor.finite_output",
        "dl.tensor.repeatability",
        "dl.tensor.invalid_shape_rejection",
    }.issubset(dl_app_ids)
    assert not any(rid.startswith("cli.") for rid in dl_app_ids)
    assert "dl.tensor.gpu_execution_contract" in {
        r.requirement_id for r in dl_plan.non_applicable_requirements
    }


def test_independent_stdlib_reference_math_and_seeded_reproducibility() -> None:
    assert ref_elementwise_add([[1, -2], [0, 3.5]], [[4, 2], [1, -0.5]]) == [[5.0, 0.0], [1.0, 3.0]]
    assert ref_elementwise_multiply([[2, -3], [0, 4]], [[5, 2], [9, -0.5]]) == [[10.0, -6.0], [0.0, -2.0]]
    assert ref_matmul([[1, 2], [3, 4]], [[5, 6], [7, 8]]) == [[19.0, 22.0], [43.0, 50.0]]

    c1 = generate_reference_cases("dl.tensor.matmul", seed=12345)
    c2 = generate_reference_cases("dl.tensor.matmul", seed=12345)
    c3 = generate_reference_cases("dl.tensor.matmul", seed=99999)
    assert c1 == c2
    assert c1[-1]["inputs"] != c3[-1]["inputs"]
    for case in c1:
        assert case["expected_output"] == compute_reference_output(case["operation"], case["inputs"])


def test_protocol_v1_strict_validation_and_self_report_rejection() -> None:
    # Malformed JSON
    assert parse_protocol_response("{bad", "", "c1")[0] is None
    # Version mismatch
    assert (
        parse_protocol_response(json.dumps({"protocol_version": "2.0", "case_id": "c1", "output": [[1]]}), "", "c1")[0]
        is None
    )
    # Case ID mismatch
    assert (
        parse_protocol_response(json.dumps({"protocol_version": PROTOCOL_VERSION, "case_id": "other", "output": [[1]]}), "", "c1")[0]
        is None
    )
    # Crash marker rejected
    assert parse_protocol_response("", "Traceback (most recent call last):\nValueError", "c1")[0] is None

    # Self-reported passed=True without output MUST FAIL
    matmul_cases = generate_reference_cases("dl.tensor.matmul", seed=1)
    bad_obs = [
        {
            "case_id": c["case_id"],
            "seed": 1,
            "operation": c["operation"],
            "inputs": c["inputs"],
            "expect_error": False,
            "exit_code": 0,
            "timed_out": False,
            "launch_error": None,
            "raw_stdout": json.dumps(
                {
                    "protocol_version": PROTOCOL_VERSION,
                    "case_id": c["case_id"],
                    "status": "ok",
                    "passed": True,
                    "tolerance": 100.0,
                }
            ),
            "raw_stderr": "",
        }
        for c in matmul_cases
    ]
    status, msg, evals = evaluate_dl_case_observations("dl.tensor.matmul", bad_obs, seed=1)
    assert status == "failed"
    assert "passed" in evals[0]["ignored_target_fields"]
    assert "Missing 'output'" in evals[0]["reason"]


def test_compare_tensors_rejects_booleans_nans_and_wrong_shapes() -> None:
    assert compare_tensors_2d([[True, False]], [[1.0, 0.0]])["ok"] is False
    assert compare_tensors_2d([[float("nan")]], [[0.0]])["finite_ok"] is False
    assert compare_tensors_2d([[1.0, 2.0]], [[1.0], [2.0]])["shape_ok"] is False
    ok_cmp = compare_tensors_2d([[19.0 + 1e-8, 22.0], [43.0, 50.0]], [[19.0, 22.0], [43.0, 50.0]], atol=DEFAULT_ATOL, rtol=DEFAULT_RTOL)
    assert ok_cmp["ok"] is True
    assert ok_cmp["max_abs_diff"] < DEFAULT_ATOL


def test_central_evaluator_handles_dl_tensor_observation_end_to_end() -> None:
    cases = generate_reference_cases("dl.tensor.elementwise_add", seed=42)
    case_obs = [
        {
            "case_id": c["case_id"],
            "seed": c["seed"],
            "operation": c["operation"],
            "inputs": c["inputs"],
            "expect_error": False,
            "exit_code": 0,
            "timed_out": False,
            "launch_error": None,
            "raw_stdout": json.dumps(
                {
                    "protocol_version": PROTOCOL_VERSION,
                    "case_id": c["case_id"],
                    "status": "ok",
                    "output": c["expected_output"],
                }
            ),
            "raw_stderr": "",
        }
        for c in cases
    ]
    obs = QualificationObservation(
        requirement_id="dl.tensor.elementwise_add",
        requirement_version="1.0.0",
        level=RequirementLevel.L2_CATEGORY,
        mandatory=True,
        adapter_type="ulvo_dl_numerical",
        check_kind="dl.tensor.elementwise_add",
        extra={"seed": 42, "case_observations": case_obs},
    )
    res = evaluate_observation(obs)
    assert res.verdict == RequirementVerdict.PASSED
    assert res.details["protocol_version"] == PROTOCOL_VERSION
    assert len(res.details["cases"]) == len(cases)
