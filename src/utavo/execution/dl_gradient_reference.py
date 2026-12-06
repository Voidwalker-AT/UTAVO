"""Independent stdlib analytical & central finite-difference gradient evaluator for UTAVO Phase 5.

Key trust invariants:
- Pure Python standard library only (`json`, `math`, `random`) — zero heavyweight deps,
  zero target imports, zero `eval` or arbitrary code execution.
- Bounded declarative expression AST:
  - `{"var": "<name>"}`
  - `{"const": <float>}`
  - `{"op": "add" | "subtract" | "multiply" | "pow", "args": [...]}`
    (where `pow` takes `[base_expr, {"const": int_exponent}]` with `0 <= exponent <= 4`).
- Dual independent reference calculation:
  1. Exact analytical value and first-order partial derivatives (`eval_expression_analytical`).
  2. Independent central finite-difference cross-check `(f(x+h) - f(x-h)) / (2h)` with
     `h = 1e-6`, perturbing one variable at a time (`eval_expression_central_fd`).
  If analytical and finite-difference references disagree beyond `FD_CROSSCHECK_TOL`, the
  reference case is marked `error`/inconclusive rather than blaming the target.
- Enforces complete mandatory reference-case coverage, approved `plan.seed` authority,
  strict `status == "ok"`, `exit_code == 0`, finite non-boolean numeric validation
  (including `10**400` without `OverflowError`), and ignores target self-report fields.
"""

import json
import math
import random
from typing import Any, Dict, List, Optional, Tuple

from .dl_numerical_reference import DEFAULT_SEED, PROTOCOL_VERSION, parse_protocol_response

GRAD_ATOL = 1e-5
GRAD_RTOL = 1e-4
FD_STEP_H = 1e-6
FD_CROSSCHECK_ATOL = 1e-4
FD_CROSSCHECK_RTOL = 1e-4


def _is_finite_scalar(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if not isinstance(val, (int, float)):
        return False
    try:
        return math.isfinite(float(val))
    except (OverflowError, ValueError, TypeError):
        return False


def eval_expression_value(expr: Dict[str, Any], inputs: Dict[str, float]) -> float:
    """Evaluate a bounded declarative expression AST to a scalar float."""
    if "const" in expr:
        return float(expr["const"])
    if "var" in expr:
        name = expr["var"]
        if name not in inputs:
            raise ValueError(f"Unknown variable {name!r} in expression.")
        return float(inputs[name])
    op = expr.get("op")
    args = expr.get("args")
    if not isinstance(args, list) or len(args) != 2:
        raise ValueError(f"Operation {op!r} requires exactly 2 args.")
    lv = eval_expression_value(args[0], inputs)
    rv = eval_expression_value(args[1], inputs)
    if op == "add":
        return lv + rv
    if op == "subtract":
        return lv - rv
    if op == "multiply":
        return lv * rv
    if op == "pow":
        if "const" not in args[1] or not isinstance(args[1]["const"], int) or not (0 <= args[1]["const"] <= 4):
            raise ValueError("pow requires bounded integer constant exponent in [0, 4].")
        return lv ** int(args[1]["const"])
    raise ValueError(f"Unsupported expression op: {op!r}")


def _eval_and_diff_wrt(expr: Dict[str, Any], inputs: Dict[str, float], target_var: str) -> Tuple[float, float]:
    """Exact recursive analytical (value, d/d(target_var)) for a bounded AST."""
    if "const" in expr:
        return float(expr["const"]), 0.0
    if "var" in expr:
        name = expr["var"]
        return float(inputs[name]), (1.0 if name == target_var else 0.0)
    op = expr.get("op")
    args = expr["args"]
    lv, ld = _eval_and_diff_wrt(args[0], inputs, target_var)
    if op == "pow":
        exp = int(args[1]["const"])
        if exp == 0:
            return 1.0, 0.0
        return lv ** exp, float(exp) * (lv ** (exp - 1)) * ld
    rv, rd = _eval_and_diff_wrt(args[1], inputs, target_var)
    if op == "add":
        return lv + rv, ld + rd
    if op == "subtract":
        return lv - rv, ld - rd
    if op == "multiply":
        return lv * rv, ld * rv + lv * rd
    raise ValueError(f"Unsupported expression op: {op!r}")


def eval_expression_analytical(
    expr: Dict[str, Any], inputs: Dict[str, float], wrt: List[str]
) -> Tuple[float, Dict[str, float]]:
    val = eval_expression_value(expr, inputs)
    grads: Dict[str, float] = {}
    for v in wrt:
        _, dv = _eval_and_diff_wrt(expr, inputs, v)
        grads[v] = dv
    return val, grads


def eval_expression_central_fd(
    expr: Dict[str, Any],
    inputs: Dict[str, float],
    wrt: List[str],
    h: float = FD_STEP_H,
) -> Dict[str, float]:
    """Independent central finite-difference gradient check: (f(x+h) - f(x-h)) / (2h)."""
    grads: Dict[str, float] = {}
    for v in wrt:
        plus = dict(inputs)
        minus = dict(inputs)
        plus[v] = float(inputs[v]) + h
        minus[v] = float(inputs[v]) - h
        fp = eval_expression_value(expr, plus)
        fm = eval_expression_value(expr, minus)
        grads[v] = (fp - fm) / (2.0 * h)
    return grads


def _add(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    return {"op": "add", "args": [a, b]}


def _sub(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    return {"op": "subtract", "args": [a, b]}


def _mul(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    return {"op": "multiply", "args": [a, b]}


def _pow(a: Dict[str, Any], n: int) -> Dict[str, Any]:
    return {"op": "pow", "args": [a, {"const": n}]}


def _var(name: str) -> Dict[str, Any]:
    return {"var": name}


def _const(val: float) -> Dict[str, Any]:
    return {"const": float(val)}


def generate_gradient_reference_cases(check_kind: str, seed: int = DEFAULT_SEED) -> List[Dict[str, Any]]:
    """Generate deterministic + seeded bounded gradient reference cases."""
    rng = random.Random(seed)
    sx = round(rng.uniform(-3.0, 3.0), 3)
    sy = round(rng.uniform(-3.0, 3.0), 3)
    sz = round(rng.uniform(-2.0, 2.0), 3)
    sc = round(rng.uniform(0.5, 3.5), 3)

    if check_kind == "dl.gradient.scalar_correctness":
        # f(x) = x*x + 3*x at x=2 => f=10, df/dx=7
        cases = [
            {
                "case_id": "grad-scalar-det-001",
                "seed": seed,
                "operation": "differentiate",
                "expression": _add(_mul(_var("x"), _var("x")), _mul(_const(3.0), _var("x"))),
                "inputs": {"x": 2.0},
                "differentiate_with_respect_to": ["x"],
            },
            {
                "case_id": "grad-scalar-neg-002",
                "seed": seed,
                "operation": "differentiate",
                "expression": _sub(_pow(_var("x"), 3), _mul(_const(2.5), _var("x"))),
                "inputs": {"x": -1.5},
                "differentiate_with_respect_to": ["x"],
            },
            {
                "case_id": "grad-scalar-seeded-003",
                "seed": seed,
                "operation": "differentiate",
                "expression": _add(_mul(_const(sc), _pow(_var("x"), 2)), _mul(_const(-1.25), _var("x"))),
                "inputs": {"x": sx},
                "differentiate_with_respect_to": ["x"],
            },
        ]
    elif check_kind == "dl.gradient.vector_correctness":
        # f(x,y) = x*x*y + 3*y at x=2, y=4 => f=28, df/dx=16, df/dy=7
        cases = [
            {
                "case_id": "grad-vec-det-001",
                "seed": seed,
                "operation": "differentiate",
                "expression": _add(_mul(_mul(_var("x"), _var("x")), _var("y")), _mul(_const(3.0), _var("y"))),
                "inputs": {"x": 2.0, "y": 4.0},
                "differentiate_with_respect_to": ["x", "y"],
            },
            {
                "case_id": "grad-vec-seeded-002",
                "seed": seed,
                "operation": "differentiate",
                "expression": _add(
                    _mul(_var("x"), _var("y")),
                    _sub(_mul(_const(sc), _var("z")), _mul(_var("y"), _var("z"))),
                ),
                "inputs": {"x": sx, "y": sy, "z": sz},
                "differentiate_with_respect_to": ["x", "y", "z"],
            },
        ]
    elif check_kind == "dl.gradient.chain_rule":
        # f(x) = (2x + 1)^2 - 3*(x - 1) and f(x,y) = (x*y + 2)^2
        cases = [
            {
                "case_id": "grad-chain-det-001",
                "seed": seed,
                "operation": "differentiate",
                "expression": _sub(
                    _pow(_add(_mul(_const(2.0), _var("x")), _const(1.0)), 2),
                    _mul(_const(3.0), _sub(_var("x"), _const(1.0))),
                ),
                "inputs": {"x": 1.5},
                "differentiate_with_respect_to": ["x"],
            },
            {
                "case_id": "grad-chain-seeded-002",
                "seed": seed,
                "operation": "differentiate",
                "expression": _pow(_add(_mul(_var("x"), _var("y")), _const(2.0)), 2),
                "inputs": {"x": sx, "y": sy},
                "differentiate_with_respect_to": ["x", "y"],
            },
        ]
    elif check_kind == "dl.gradient.accumulation":
        # Multi-path fan-out: x appears in 3 distinct additive/multiplicative branches
        cases = [
            {
                "case_id": "grad-accum-det-001",
                "seed": seed,
                "operation": "differentiate",
                "expression": _add(
                    _add(_mul(_var("x"), _var("x")), _mul(_var("x"), _var("y"))),
                    _mul(_const(2.0), _var("x")),
                ),
                "inputs": {"x": 3.0, "y": -2.0},
                "differentiate_with_respect_to": ["x", "y"],
            },
            {
                "case_id": "grad-accum-seeded-002",
                "seed": seed,
                "operation": "differentiate",
                "expression": _add(
                    _mul(_add(_var("x"), _var("y")), _sub(_var("x"), _const(1.0))),
                    _mul(_var("x"), _const(sc)),
                ),
                "inputs": {"x": sx, "y": sy},
                "differentiate_with_respect_to": ["x", "y"],
            },
        ]
    elif check_kind == "dl.gradient.shape_correctness":
        cases = [
            {
                "case_id": "grad-shape-1var-001",
                "seed": seed,
                "operation": "differentiate",
                "expression": _add(_var("x"), _const(1.0)),
                "inputs": {"x": sx},
                "differentiate_with_respect_to": ["x"],
            },
            {
                "case_id": "grad-shape-3var-002",
                "seed": seed,
                "operation": "differentiate",
                "expression": _add(_mul(_var("x"), _var("y")), _var("z")),
                "inputs": {"x": sx, "y": sy, "z": sz},
                "differentiate_with_respect_to": ["x", "y", "z"],
            },
        ]
    elif check_kind == "dl.gradient.finite_output":
        cases = [
            {
                "case_id": "grad-finite-seeded-001",
                "seed": seed,
                "operation": "differentiate",
                "expression": _add(_pow(_var("x"), 3), _mul(_var("x"), _var("y"))),
                "inputs": {"x": sx, "y": sy},
                "differentiate_with_respect_to": ["x", "y"],
            },
        ]
    elif check_kind == "dl.gradient.zero_derivative":
        cases = [
            {
                "case_id": "grad-zero-const-001",
                "seed": seed,
                "operation": "differentiate",
                "expression": _const(5.0),
                "inputs": {"x": 2.0, "y": -3.0},
                "differentiate_with_respect_to": ["x", "y"],
            },
            {
                "case_id": "grad-zero-indep-002",
                "seed": seed,
                "operation": "differentiate",
                "expression": _add(_pow(_var("x"), 2), _mul(_const(3.0), _var("x"))),
                "inputs": {"x": 2.0, "y": 4.0},
                "differentiate_with_respect_to": ["x", "y"],
            },
        ]
    elif check_kind == "dl.gradient.repeatability":
        expr = _add(_mul(_pow(_var("x"), 2), _var("y")), _mul(_const(sc), _var("y")))
        inp = {"x": sx, "y": sy}
        cases = [
            {
                "case_id": "grad-repeat-run1",
                "seed": seed,
                "operation": "differentiate",
                "expression": expr,
                "inputs": inp,
                "differentiate_with_respect_to": ["x", "y"],
            },
            {
                "case_id": "grad-repeat-run2",
                "seed": seed,
                "operation": "differentiate",
                "expression": expr,
                "inputs": inp,
                "differentiate_with_respect_to": ["x", "y"],
            },
        ]
    else:
        return []

    for c in cases:
        c["protocol_version"] = PROTOCOL_VERSION
        c["expect_error"] = False
        c["atol"] = GRAD_ATOL
        c["rtol"] = GRAD_RTOL
        exp_val, exp_grads = eval_expression_analytical(
            c["expression"], c["inputs"], c["differentiate_with_respect_to"]
        )
        fd_grads = eval_expression_central_fd(
            c["expression"], c["inputs"], c["differentiate_with_respect_to"]
        )
        c["expected_value"] = exp_val
        c["expected_gradients"] = exp_grads
        c["fd_gradients"] = fd_grads
    return cases


def evaluate_gradient_case_observations(
    check_kind: str,
    case_observations: List[Dict[str, Any]],
    *,
    seed: Optional[int] = None,
) -> Tuple[str, str, List[Dict[str, Any]]]:
    """Independently evaluate gradient observations with complete coverage & analytical/FD cross-check."""
    resolved_seed = seed
    if resolved_seed is None and case_observations and isinstance(case_observations[0].get("seed"), int):
        resolved_seed = int(case_observations[0]["seed"])
    if resolved_seed is None:
        resolved_seed = DEFAULT_SEED

    expected_cases = generate_gradient_reference_cases(check_kind, seed=resolved_seed)
    if not expected_cases:
        return "error", f"No central gradient reference cases defined for check_kind '{check_kind}'.", []

    if not case_observations:
        return "failed", f"Incomplete execution: 0/{len(expected_cases)} mandatory gradient cases observed.", []

    expected_by_id = {c["case_id"]: c for c in expected_cases}
    seen_ids: Dict[str, int] = {}
    coverage_errors: List[str] = []

    for cobs in case_observations:
        cid = str(cobs.get("case_id", ""))
        seen_ids[cid] = seen_ids.get(cid, 0) + 1
        if seen_ids[cid] > 1:
            coverage_errors.append(f"Duplicate case_id '{cid}' observed.")
        if cid not in expected_by_id:
            coverage_errors.append(f"Unexpected case_id '{cid}' not in central reference set.")

    missing_ids = [cid for cid in expected_by_id if cid not in seen_ids]
    if missing_ids:
        coverage_errors.append(
            f"Missing mandatory gradient reference case(s): {', '.join(missing_ids)} "
            f"(observed {len(seen_ids)}/{len(expected_by_id)})."
        )

    evaluated: List[Dict[str, Any]] = []
    any_error = False
    any_failed = bool(coverage_errors)
    observed_by_id: Dict[str, Tuple[float, Dict[str, float]]] = {}

    for cobs in case_observations:
        case_id = str(cobs.get("case_id", ""))
        ref_case = expected_by_id.get(case_id)
        raw_stdout = str(cobs.get("raw_stdout", ""))
        raw_stderr = str(cobs.get("raw_stderr", ""))
        exit_code = cobs.get("exit_code")
        timed_out = bool(cobs.get("timed_out", False))
        launch_error = cobs.get("launch_error")

        base_eval: Dict[str, Any] = {
            "case_id": case_id,
            "seed": resolved_seed,
            "operation": cobs.get("operation"),
            "protocol_version": PROTOCOL_VERSION,
            "expression": cobs.get("expression"),
            "inputs": cobs.get("inputs"),
            "differentiate_with_respect_to": cobs.get("differentiate_with_respect_to"),
            "expected_value": ref_case["expected_value"] if ref_case else None,
            "expected_gradients": ref_case["expected_gradients"] if ref_case else None,
            "fd_gradients": ref_case["fd_gradients"] if ref_case else None,
            "observed_value": None,
            "observed_gradients": None,
            "atol": GRAD_ATOL,
            "rtol": GRAD_RTOL,
            "max_abs_diff": None,
            "exit_code": exit_code,
        }

        if ref_case is None:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = f"Unexpected case_id '{case_id}' not in central reference set."
            evaluated.append(base_eval)
            continue

        # Verify analytical vs central finite-difference internal agreement first
        ref_disagreement = False
        for v in ref_case["differentiate_with_respect_to"]:
            an = ref_case["expected_gradients"][v]
            fd = ref_case["fd_gradients"][v]
            if abs(an - fd) > FD_CROSSCHECK_ATOL + FD_CROSSCHECK_RTOL * abs(an):
                ref_disagreement = True
                break
        if ref_disagreement:
            any_error = True
            base_eval["status"] = "error"
            base_eval["reason"] = "Reference case inconclusive: analytical and central finite-difference gradients disagreed."
            evaluated.append(base_eval)
            continue

        # Verify exact match against centrally generated case (prevent substitution / seed override)
        if (
            cobs.get("operation") != ref_case["operation"]
            or cobs.get("expression") != ref_case["expression"]
            or cobs.get("inputs") != ref_case["inputs"]
            or cobs.get("differentiate_with_respect_to") != ref_case["differentiate_with_respect_to"]
            or (seed is not None and cobs.get("seed") != resolved_seed)
        ):
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = (
                f"Observation for '{case_id}' does not match centrally generated "
                f"expression/inputs/wrt/seed (expected seed={resolved_seed}, got {cobs.get('seed')!r})."
            )
            evaluated.append(base_eval)
            continue

        if timed_out or launch_error:
            any_error = True
            base_eval["status"] = "error"
            base_eval["reason"] = launch_error or "Target invocation timed out."
            evaluated.append(base_eval)
            continue

        parsed, parse_err = parse_protocol_response(raw_stdout, raw_stderr, case_id)
        if parse_err is not None or parsed is None:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = parse_err or "Invalid protocol response."
            evaluated.append(base_eval)
            continue

        ignored_fields = [
            k for k in ("passed", "verdict", "expected_value", "expected_gradients", "tolerance", "atol", "rtol") if k in parsed
        ]
        if ignored_fields:
            base_eval["ignored_target_fields"] = ignored_fields
        if isinstance(parsed.get("bridge_meta"), dict):
            base_eval["bridge_meta"] = parsed["bridge_meta"]

        if parsed.get("status") == "bridge_error":
            any_failed = True
            raw_err = parsed.get("error")
            base_eval["status"] = "failed"
            if isinstance(raw_err, dict):
                base_eval["observed_error"] = raw_err
                base_eval["reason"] = (
                    f"Bridge/invocation failure ({raw_err.get('code', 'bridge_error')}): "
                    f"{raw_err.get('message', 'Target binding failed to execute cleanly.')}"
                )
            elif raw_err is None:
                base_eval["reason"] = "Bridge/invocation failure (bridge_error): missing error details."
            else:
                base_eval["observed_error"] = raw_err
                base_eval["reason"] = (
                    f"Malformed bridge_error 'error' field (expected object, got {type(raw_err).__name__})."
                )
            evaluated.append(base_eval)
            continue

        if exit_code != 0 or parsed.get("status") != "ok" or "error" in parsed:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = f"Expected status='ok' and exit_code=0; got status={parsed.get('status')!r}, exit_code={exit_code!r}."
            evaluated.append(base_eval)
            continue

        if "value" not in parsed or "gradients" not in parsed:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = "Missing required 'value' or 'gradients' field (self-reported verdicts are never trusted)."
            evaluated.append(base_eval)
            continue

        obs_val = parsed["value"]
        obs_grads = parsed["gradients"]
        base_eval["observed_value"] = obs_val
        base_eval["observed_gradients"] = obs_grads

        if not _is_finite_scalar(obs_val):
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = f"Observed function value is non-finite, oversized, or non-numeric: {obs_val!r}."
            evaluated.append(base_eval)
            continue

        if not isinstance(obs_grads, dict):
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = f"Observed 'gradients' must be an object mapping variable -> scalar; got {type(obs_grads).__name__}."
            evaluated.append(base_eval)
            continue

        expected_keys = set(ref_case["differentiate_with_respect_to"])
        if set(obs_grads.keys()) != expected_keys:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = f"Gradient key mismatch: observed {sorted(obs_grads.keys())}, expected {sorted(expected_keys)}."
            evaluated.append(base_eval)
            continue

        non_finite_keys = [k for k, v in obs_grads.items() if not _is_finite_scalar(v)]
        if non_finite_keys:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = f"Non-finite, oversized, or non-numeric gradient(s) for key(s): {', '.join(sorted(non_finite_keys))}."
            evaluated.append(base_eval)
            continue

        # Compute numerical discrepancies
        max_abs = abs(float(obs_val) - float(ref_case["expected_value"]))
        mismatch_reason: Optional[str] = None
        if max_abs > GRAD_ATOL + GRAD_RTOL * abs(float(ref_case["expected_value"])):
            mismatch_reason = (
                f"Function value out of tolerance: observed={obs_val}, expected={ref_case['expected_value']}."
            )

        for k in sorted(expected_keys):
            og = float(obs_grads[k])
            eg = float(ref_case["expected_gradients"][k])
            diff = abs(og - eg)
            if diff > max_abs:
                max_abs = diff
            if diff > GRAD_ATOL + GRAD_RTOL * abs(eg) and mismatch_reason is None:
                mismatch_reason = (
                    f"Gradient d/d({k}) out of tolerance: observed={og}, expected={eg}, abs_diff={diff:.3e}."
                )

        base_eval["max_abs_diff"] = max_abs

        if check_kind in ("dl.gradient.shape_correctness", "dl.gradient.finite_output"):
            base_eval["status"] = "passed"
            base_eval["reason"] = "Gradient keys and finite scalar types validated."
            observed_by_id[case_id] = (float(obs_val), {k: float(v) for k, v in obs_grads.items()})
        elif mismatch_reason is None:
            base_eval["status"] = "passed"
            base_eval["reason"] = "Observed value and gradients matched independent analytical & FD references."
            observed_by_id[case_id] = (float(obs_val), {k: float(v) for k, v in obs_grads.items()})
        else:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = mismatch_reason

        evaluated.append(base_eval)

    if check_kind == "dl.gradient.repeatability" and not any_error and not any_failed:
        vals = list(observed_by_id.values())
        v1, g1 = vals[0]
        v2, g2 = vals[1]
        if abs(v1 - v2) > GRAD_ATOL or any(abs(g1[k] - g2[k]) > GRAD_ATOL for k in g1):
            any_failed = True
            evaluated.append({"case_id": "gradient-repeatability", "status": "failed", "reason": "Repeated gradient runs diverged."})

    if coverage_errors:
        evaluated.append({"case_id": "__coverage__", "status": "failed", "reason": "; ".join(coverage_errors)})

    if any_failed:
        if coverage_errors:
            return "failed", "; ".join(coverage_errors), evaluated
        failed_ids = [c["case_id"] for c in evaluated if c.get("status") == "failed"]
        return "failed", f"Failed {len(failed_ids)}/{len(evaluated)} gradient case(s): {', '.join(failed_ids)}.", evaluated
    if any_error:
        return "error", "One or more gradient cases timed out, failed to launch, or had inconclusive references.", evaluated
    return "passed", f"All {len(evaluated)}/{len(expected_cases)} gradient case(s) passed independent evaluation.", evaluated
