"""Declarative product-binding validation and packaged bridge loader for UTAVO Phase 4.

Separates:
1. Central requirement (what must be demonstrated).
2. Declarative product binding (which existing product interface is invoked).
3. Execution adapter + UTAVO-owned bridge (how invocation occurs through ULVO).
4. Independent evaluator (whether observed output satisfies the central requirement).

Strictly declarative: zero eval, zero arbitrary expressions, zero shell strings.
"""

import hashlib
import re
from importlib import resources
from typing import Any, Dict, List, Optional, Tuple

SUPPORTED_BINDING_TYPES = frozenset({"python_callable"})
BINDING_VERSION = "1.0"
BRIDGE_VERSION = "1.0.0"

_SAFE_MODULE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_SAFE_CALLABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ALLOWED_ARG_MODES = frozenset({"positional", "keyword"})
_FORBIDDEN_INPUT_ERROR_TYPES = frozenset(
    {
        "Exception",
        "BaseException",
        "ImportError",
        "ModuleNotFoundError",
        "SyntaxError",
        "NameError",
        "AttributeError",
        "ZeroDivisionError",
        "RuntimeError",
        "SystemExit",
        "KeyboardInterrupt",
        "MemoryError",
        "OSError",
    }
)
DEFAULT_EXPECTED_INPUT_ERROR_TYPES = ["ValueError"]

# Operations required by each structured numerical/inference/autodiff profile
PROFILE_REQUIRED_OPERATIONS: Dict[str, List[str]] = {
    "deep_learning.tensor_computation_library": [
        "elementwise_add",
        "elementwise_multiply",
        "matmul",
    ],
    "deep_learning.inference_engine": [
        "forward",
    ],
    "deep_learning.automatic_differentiation_engine": [
        "differentiate",
    ],
    "deep_learning.training_framework": [
        "forward",
        "differentiate",
        "train",
    ],
    "database.relational_database": [
        "db_session",
    ],
}


def load_python_callable_bridge() -> Tuple[str, str, str]:
    """Return (source_text, bridge_version, sha256_hash) of the packaged Python-callable bridge."""
    bridge_res = resources.files("utavo.execution.bridges").joinpath("python_callable_bridge.py")
    source_text = bridge_res.read_text(encoding="utf-8")
    bridge_hash = hashlib.sha256(source_text.encode("utf-8")).hexdigest()
    return source_text, BRIDGE_VERSION, bridge_hash


def validate_binding_contract(
    binding: Any,
    required_operations: Optional[List[str]] = None,
) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Validate a declarative product binding against strict safety and completeness rules.

    Returns (normalized_binding_or_None, list_of_issues).
    """
    issues: List[str] = []
    if not isinstance(binding, dict):
        return None, ["Product 'binding' must be a JSON object."]

    btype = binding.get("binding_type")
    if not isinstance(btype, str) or btype not in SUPPORTED_BINDING_TYPES:
        issues.append(
            f"Unsupported binding_type {btype!r}; supported: {sorted(SUPPORTED_BINDING_TYPES)}."
        )

    bver = binding.get("binding_version")
    if not isinstance(bver, str) or bver != BINDING_VERSION:
        issues.append(
            f"Unsupported binding_version {bver!r}; expected {BINDING_VERSION!r}."
        )

    ops = binding.get("operations")
    if not isinstance(ops, dict) or not ops:
        issues.append("Binding 'operations' must be a non-empty mapping of operation -> {module, callable}.")
        return None, issues

    err_types = binding.get("expected_input_error_types", DEFAULT_EXPECTED_INPUT_ERROR_TYPES)
    if not isinstance(err_types, list) or not err_types:
        issues.append("Binding 'expected_input_error_types' must be a non-empty list of exception names.")
        cleaned_err_types = list(DEFAULT_EXPECTED_INPUT_ERROR_TYPES)
    else:
        cleaned_err_types = []
        for et in err_types:
            if not isinstance(et, str) or not _SAFE_IDENT_RE.match(et):
                issues.append(f"Invalid exception type name in expected_input_error_types: {et!r}.")
            elif et in _FORBIDDEN_INPUT_ERROR_TYPES:
                issues.append(
                    f"Exception type {et!r} is too broad or represents an infrastructure/code error "
                    "and cannot be declared as expected input rejection."
                )
            else:
                cleaned_err_types.append(et)

    normalized_ops: Dict[str, Dict[str, Any]] = {}
    for op_name, spec in sorted(ops.items()):
        if not isinstance(op_name, str) or not _SAFE_IDENT_RE.match(op_name):
            issues.append(f"Invalid operation name in binding: {op_name!r}.")
            continue
        if not isinstance(spec, dict):
            issues.append(f"Operation '{op_name}' mapping must be an object with 'module' and 'callable'.")
            continue
        mod = spec.get("module")
        cal = spec.get("callable")
        arg_mode = spec.get("arg_mode", "positional")
        if not isinstance(mod, str) or not _SAFE_MODULE_RE.match(mod):
            issues.append(f"Invalid Python module name for operation '{op_name}': {mod!r}.")
        if not isinstance(cal, str) or not _SAFE_CALLABLE_RE.match(cal):
            issues.append(f"Invalid Python callable name for operation '{op_name}': {cal!r}.")
        if not isinstance(arg_mode, str) or arg_mode not in _ALLOWED_ARG_MODES:
            issues.append(
                f"Invalid arg_mode {arg_mode!r} for operation '{op_name}'; allowed: {sorted(_ALLOWED_ARG_MODES)}."
            )
        normalized_ops[op_name] = {
            "module": mod,
            "callable": cal,
            "arg_mode": arg_mode,
        }

    for req_op in required_operations or []:
        if req_op not in normalized_ops:
            issues.append(
                f"Missing mandatory operation mapping '{req_op}' in product binding."
            )

    if issues:
        return None, issues

    return (
        {
            "binding_type": btype,
            "binding_version": bver,
            "operations": normalized_ops,
            "expected_input_error_types": sorted(set(cleaned_err_types)),
        },
        [],
    )
