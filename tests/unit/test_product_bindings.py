"""Unit tests for UTAVO Phase 4 declarative product bindings, plan-ID binding, and bridge error handling."""

import json
from pathlib import Path
from uuid import uuid4

from utavo.catalog.loader import load_default_catalog
from utavo.catalog.resolver import resolve_qualification_plan
from utavo.execution.bindings import (
    BRIDGE_VERSION,
    load_python_callable_bridge,
    validate_binding_contract,
)
from utavo.execution.dl_numerical_reference import (
    DEFAULT_SEED,
    PROTOCOL_VERSION,
    evaluate_dl_case_observations,
    generate_reference_cases,
)
from utavo.models.qualification import ProductClassification


def _valid_tensor_binding(module: str = "my_lib", matmul_fn: str = "matmul") -> dict:
    return {
        "binding_type": "python_callable",
        "binding_version": "1.0",
        "operations": {
            "matmul": {"module": module, "callable": matmul_fn},
            "elementwise_add": {"module": module, "callable": "add"},
            "elementwise_multiply": {"module": module, "callable": "multiply"},
        },
        "expected_input_error_types": ["ValueError", "TypeError"],
    }


def test_binding_schema_validation_accepts_valid_and_rejects_unsafe_or_incomplete() -> None:
    norm, issues = validate_binding_contract(
        _valid_tensor_binding(),
        required_operations=["elementwise_add", "elementwise_multiply", "matmul"],
    )
    assert issues == []
    assert norm is not None
    assert norm["operations"]["matmul"]["arg_mode"] == "positional"

    # Missing mandatory operation
    _, miss_issues = validate_binding_contract(
        {
            "binding_type": "python_callable",
            "binding_version": "1.0",
            "operations": {"matmul": {"module": "m", "callable": "mm"}},
        },
        required_operations=["matmul", "elementwise_add"],
    )
    assert any("elementwise_add" in i for i in miss_issues)

    # Unsafe expression / code injection rejected
    _, inj_issues = validate_binding_contract(
        {
            "binding_type": "python_callable",
            "binding_version": "1.0",
            "operations": {"matmul": {"module": "os; rm -rf /", "callable": "eval('1')"}},
        }
    )
    assert len(inj_issues) >= 2

    # Broad / infrastructure exception names forbidden as expected_input_error_types
    bad_exc = _valid_tensor_binding()
    bad_exc["expected_input_error_types"] = ["Exception", "ImportError", "RuntimeError"]
    _, exc_issues = validate_binding_contract(bad_exc)
    assert len(exc_issues) == 3

    # Unsupported binding type & version
    _, type_issues = validate_binding_contract(
        {"binding_type": "arbitrary_eval", "binding_version": "9.9", "operations": {"matmul": {"module": "m", "callable": "f"}}}
    )
    assert len(type_issues) == 2


def test_packaged_bridge_loads_with_deterministic_hash_and_binds_plan_id(tmp_path: Path) -> None:
    src, ver, h = load_python_callable_bridge()
    assert ver == BRIDGE_VERSION
    assert len(h) == 64
    assert "importlib.import_module" in src

    cat = load_default_catalog()
    pid = uuid4()
    cls1 = ProductClassification(
        project_id=pid,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={"binding": _valid_tensor_binding("lib_a", "matmul")},
    )
    cls2 = ProductClassification(
        project_id=pid,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={"binding": _valid_tensor_binding("lib_a", "matmul_v2")},
    )
    p1 = resolve_qualification_plan(cat, cls1, project_root=tmp_path)
    p1_again = resolve_qualification_plan(cat, cls1, project_root=tmp_path)
    p2 = resolve_qualification_plan(cat, cls2, project_root=tmp_path)
    assert p1.missing_contract_fields == []
    assert p1.contract_issues == []
    assert p1.plan_id == p1_again.plan_id
    assert p1.plan_id != p2.plan_id


def test_bridge_error_never_passes_as_valid_input_rejection() -> None:
    cases = generate_reference_cases("dl.tensor.invalid_shape_rejection", seed=DEFAULT_SEED)
    obs = [
        {
            "case_id": c["case_id"],
            "seed": DEFAULT_SEED,
            "operation": c["operation"],
            "model": None,
            "inputs": c["inputs"],
            "expect_error": True,
            "exit_code": 0,
            "timed_out": False,
            "launch_error": None,
            "raw_stdout": json.dumps(
                {
                    "protocol_version": PROTOCOL_VERSION,
                    "case_id": c["case_id"],
                    "status": "bridge_error",
                    "error": {"code": "invocation_exception:ZeroDivisionError", "message": "division by zero"},
                    "bridge_meta": {"bridge_version": BRIDGE_VERSION, "module_origin_kind": "project_local"},
                }
            ),
            "raw_stderr": "",
        }
        for c in cases
    ]
    status, _, evals = evaluate_dl_case_observations("dl.tensor.invalid_shape_rejection", obs, seed=DEFAULT_SEED)
    assert status == "failed"
    assert "ZeroDivisionError" in evals[0]["reason"]
    assert evals[0]["bridge_meta"]["module_origin_kind"] == "project_local"
