"""Independent stdlib reference case generator and numerical/inference evaluator for UTAVO.

Key trust invariants (Phase 2 + Phase 3):
- Pure Python standard library only (`json`, `math`, `random`) — zero heavyweight ML
  dependencies in UTAVO and zero imports of target implementations.
- UTAVO centrally owns reference inputs, models, seeds, expected outputs, and tolerances
  (`DEFAULT_ATOL`, `DEFAULT_RTOL`).
- Complete reference-case coverage enforcement: `evaluate_dl_case_observations` independently
  regenerates the mandatory expected case set from `(check_kind, seed)` and rejects missing
  cases, duplicate case IDs, unexpected case IDs, or substituted operations/inputs/models.
- Controlled numeric validation: oversized integers (`10**400`, `-10**400`), `NaN`, `Inf`,
  booleans, and non-numeric values return invalid-observation results without raising OverflowError.
- Strict protocol v1.0 and process-exit contract:
  - Success responses MUST have `status == "ok"`, `"output"` present, and `exit_code == 0`.
  - Structured rejection responses MUST have `status == "error"`, non-empty `error.code` and
    `error.message`, no `"output"` field, and `exit_code in ALLOWED_REJECTION_EXIT_CODES` (`{0, 2}`).
  - Target-provided `passed`, `verdict`, `expected_output`, `tolerance`, `atol`, or `rtol`
    fields are NEVER trusted.
- Explicit dense-network orientation convention:
  - `inputs["x"]` has shape `[batch_size, in_features]`.
  - Each dense layer has `weights` of shape `[out_features, in_features]` and `bias` of
    length `out_features`, computing `y[n][j] = act(bias[j] + sum_k weights[j][k] * x[n][k])`
    (i.e. `act(W x + b)` per sample, or `act(X W^T + b)` in batched form).
"""

import json
import math
import random
from typing import Any, Dict, List, Optional, Tuple

PROTOCOL_VERSION = "1.0"
DEFAULT_ATOL = 1e-6
DEFAULT_RTOL = 1e-5
DEFAULT_SEED = 20260412
ALLOWED_REJECTION_EXIT_CODES = frozenset({0, 2})
SUPPORTED_ACTIVATIONS = frozenset({"identity", "relu"})

_CRASH_MARKERS = (
    "Traceback (most recent call last):",
    "SyntaxError:",
    "ImportError:",
    "ModuleNotFoundError:",
    "Segmentation fault",
)


def _is_finite_number(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if not isinstance(val, (int, float)):
        return False
    try:
        fval = float(val)
    except (OverflowError, ValueError, TypeError):
        return False
    return math.isfinite(fval)


def validate_tensor_2d(data: Any) -> Tuple[Optional[Tuple[int, int]], Optional[str]]:
    """Validate that `data` is a non-empty rectangular 2D list of finite non-bool numbers."""
    if not isinstance(data, list) or not data:
        return None, "Expected non-empty 2D list."
    cols: Optional[int] = None
    for r_idx, row in enumerate(data):
        if not isinstance(row, list) or not row:
            return None, f"Row {r_idx} is not a non-empty list."
        if cols is None:
            cols = len(row)
        elif len(row) != cols:
            return None, f"Ragged 2D tensor: row {r_idx} has length {len(row)}, expected {cols}."
        for c_idx, val in enumerate(row):
            if not _is_finite_number(val):
                return (
                    None,
                    f"Non-finite, oversized, or non-numeric value at [{r_idx}][{c_idx}]: {val!r}",
                )
    return (len(data), cols or 0), None


# --- Independent Tensor Reference Calculations ---


def ref_elementwise_add(a: List[List[float]], b: List[List[float]]) -> List[List[float]]:
    return [[float(a[i][j]) + float(b[i][j]) for j in range(len(a[0]))] for i in range(len(a))]


def ref_elementwise_multiply(a: List[List[float]], b: List[List[float]]) -> List[List[float]]:
    return [[float(a[i][j]) * float(b[i][j]) for j in range(len(a[0]))] for i in range(len(a))]


def ref_matmul(a: List[List[float]], b: List[List[float]]) -> List[List[float]]:
    rows = len(a)
    inner = len(a[0])
    cols = len(b[0])
    out: List[List[float]] = []
    for i in range(rows):
        row: List[float] = []
        for j in range(cols):
            acc = 0.0
            for k in range(inner):
                acc += float(a[i][k]) * float(b[k][j])
            row.append(acc)
        out.append(row)
    return out


# --- Independent Dense-Network Inference Reference Calculations ---


def _apply_activation(val: float, activation: str) -> float:
    if activation == "identity":
        return val
    if activation == "relu":
        return val if val > 0.0 else 0.0
    raise ValueError(f"Unsupported activation: {activation!r}")


def ref_dense_forward(model: Dict[str, Any], x: List[List[float]]) -> List[List[float]]:
    """Compute sequential dense-layer forward pass: y[n][j] = act(b[j] + sum_k W[j][k] * x[n][k])."""
    layers = model.get("layers")
    if not isinstance(layers, list) or not layers:
        raise ValueError("Model must contain a non-empty 'layers' list.")

    cur = [[float(v) for v in row] for row in x]
    for idx, layer in enumerate(layers):
        if layer.get("type") != "dense":
            raise ValueError(f"Unsupported layer type at index {idx}: {layer.get('type')!r}")
        weights = layer["weights"]  # [out_features, in_features]
        bias = layer["bias"]        # [out_features]
        act = layer.get("activation", "identity")
        if act not in SUPPORTED_ACTIVATIONS:
            raise ValueError(f"Unsupported activation at layer {idx}: {act!r}")

        out_features = len(weights)
        in_features = len(weights[0])
        if len(bias) != out_features:
            raise ValueError(f"Bias length {len(bias)} != out_features {out_features} at layer {idx}")
        if len(cur[0]) != in_features:
            raise ValueError(f"Input dim {len(cur[0])} != layer {idx} in_features {in_features}")

        next_cur: List[List[float]] = []
        for sample in cur:
            out_row: List[float] = []
            for j in range(out_features):
                acc = float(bias[j])
                w_row = weights[j]
                for k in range(in_features):
                    acc += float(w_row[k]) * sample[k]
                out_row.append(_apply_activation(acc, act))
            next_cur.append(out_row)
        cur = next_cur
    return cur


def compute_reference_output(
    operation: str,
    inputs: Dict[str, Any],
    model: Optional[Dict[str, Any]] = None,
) -> List[List[float]]:
    if operation == "elementwise_add":
        return ref_elementwise_add(inputs["a"], inputs["b"])
    if operation == "elementwise_multiply":
        return ref_elementwise_multiply(inputs["a"], inputs["b"])
    if operation == "matmul":
        return ref_matmul(inputs["a"], inputs["b"])
    if operation == "forward":
        if model is None:
            raise ValueError("Forward inference operation requires 'model'.")
        return ref_dense_forward(model, inputs["x"])
    raise ValueError(f"Unsupported reference operation: {operation!r}")


def compare_tensors_2d(
    observed: Any,
    expected: List[List[float]],
    *,
    atol: float = DEFAULT_ATOL,
    rtol: float = DEFAULT_RTOL,
) -> Dict[str, Any]:
    """Compare observed 2D tensor against independent reference tensor."""
    obs_shape, shape_err = validate_tensor_2d(observed)
    exp_shape = (len(expected), len(expected[0]))
    if shape_err is not None or obs_shape is None:
        return {
            "ok": False,
            "shape_ok": False,
            "finite_ok": False,
            "observed_shape": list(obs_shape) if obs_shape else None,
            "expected_shape": list(exp_shape),
            "max_abs_diff": None,
            "max_rel_diff": None,
            "reason": shape_err or "Invalid observed tensor structure.",
        }
    if obs_shape != exp_shape:
        return {
            "ok": False,
            "shape_ok": False,
            "finite_ok": True,
            "observed_shape": list(obs_shape),
            "expected_shape": list(exp_shape),
            "max_abs_diff": None,
            "max_rel_diff": None,
            "reason": f"Shape mismatch: observed {list(obs_shape)}, expected {list(exp_shape)}.",
        }

    max_abs = 0.0
    max_rel = 0.0
    first_mismatch: Optional[str] = None
    for i in range(exp_shape[0]):
        for j in range(exp_shape[1]):
            ov = float(observed[i][j])
            ev = float(expected[i][j])
            diff = abs(ov - ev)
            rel = diff / max(abs(ev), 1e-12)
            if diff > max_abs:
                max_abs = diff
            if rel > max_rel:
                max_rel = rel
            if diff > atol + rtol * abs(ev) and first_mismatch is None:
                first_mismatch = (
                    f"Element [{i}][{j}] out of tolerance: observed={ov}, expected={ev}, "
                    f"abs_diff={diff:.3e} > atol({atol:.1e}) + rtol({rtol:.1e})*|expected|"
                )

    return {
        "ok": first_mismatch is None,
        "shape_ok": True,
        "finite_ok": True,
        "observed_shape": list(obs_shape),
        "expected_shape": list(exp_shape),
        "max_abs_diff": max_abs,
        "max_rel_diff": max_rel,
        "reason": first_mismatch or "Matched reference within central tolerance.",
    }


def _seeded_matrix(rng: random.Random, rows: int, cols: int) -> List[List[float]]:
    return [[round(rng.uniform(-3.0, 3.0), 3) for _ in range(cols)] for _ in range(rows)]


def _seeded_vector(rng: random.Random, length: int) -> List[float]:
    return [round(rng.uniform(-2.0, 2.0), 3) for _ in range(length)]


def generate_reference_cases(check_kind: str, seed: int = DEFAULT_SEED) -> List[Dict[str, Any]]:
    """Generate deterministic + seeded reference cases for tensor and inference check_kinds."""
    rng = random.Random(seed)

    # --- Phase 2 Tensor Computation Library Cases ---
    if check_kind == "dl.tensor.shape_correctness":
        cases = [
            {
                "case_id": "shape-add-rect-001",
                "seed": seed,
                "operation": "elementwise_add",
                "inputs": {"a": [[1.0, 2.0, 3.0], [4.0, 5.0, 6.0]], "b": [[0.5, -1.0, 2.0], [0.0, 1.5, -3.0]]},
                "expect_error": False,
            },
            {
                "case_id": "shape-matmul-rect-002",
                "seed": seed,
                "operation": "matmul",
                "inputs": {
                    "a": [[1.0, 2.0, 3.0], [4.0, 5.0, 6.0]],
                    "b": [[1.0, 0.0, -1.0, 2.0], [0.5, 2.0, 1.0, 0.0], [-1.0, 1.0, 0.5, 3.0]],
                },
                "expect_error": False,
            },
            {
                "case_id": "shape-matmul-seeded-003",
                "seed": seed,
                "operation": "matmul",
                "inputs": {"a": _seeded_matrix(rng, 3, 2), "b": _seeded_matrix(rng, 2, 4)},
                "expect_error": False,
            },
        ]
    elif check_kind == "dl.tensor.elementwise_add":
        cases = [
            {
                "case_id": "add-det-zero-neg-001",
                "seed": seed,
                "operation": "elementwise_add",
                "inputs": {"a": [[0.0, -2.5, 3.25], [1.0, -1.0, 4.5]], "b": [[0.0, 2.5, -1.25], [-3.0, 0.5, 0.5]]},
                "expect_error": False,
            },
            {
                "case_id": "add-seeded-002",
                "seed": seed,
                "operation": "elementwise_add",
                "inputs": {"a": _seeded_matrix(rng, 2, 3), "b": _seeded_matrix(rng, 2, 3)},
                "expect_error": False,
            },
        ]
    elif check_kind == "dl.tensor.elementwise_multiply":
        cases = [
            {
                "case_id": "mul-det-zero-neg-001",
                "seed": seed,
                "operation": "elementwise_multiply",
                "inputs": {"a": [[0.0, -2.0, 1.5], [3.0, -4.0, 0.5]], "b": [[7.0, -3.0, 2.0], [0.0, 0.25, -8.0]]},
                "expect_error": False,
            },
            {
                "case_id": "mul-seeded-002",
                "seed": seed,
                "operation": "elementwise_multiply",
                "inputs": {"a": _seeded_matrix(rng, 3, 2), "b": _seeded_matrix(rng, 3, 2)},
                "expect_error": False,
            },
        ]
    elif check_kind == "dl.tensor.matmul":
        cases = [
            {
                "case_id": "matmul-det-square-001",
                "seed": seed,
                "operation": "matmul",
                "inputs": {"a": [[1.0, 2.0], [3.0, 4.0]], "b": [[5.0, 6.0], [7.0, 8.0]]},
                "expect_error": False,
            },
            {
                "case_id": "matmul-det-rect-zero-neg-002",
                "seed": seed,
                "operation": "matmul",
                "inputs": {
                    "a": [[0.0, -1.5, 2.0], [3.0, 0.0, -4.0]],
                    "b": [[2.0, -1.0], [0.0, 4.0], [-0.5, 1.5]],
                },
                "expect_error": False,
            },
            {
                "case_id": "matmul-seeded-003",
                "seed": seed,
                "operation": "matmul",
                "inputs": {"a": _seeded_matrix(rng, 2, 3), "b": _seeded_matrix(rng, 3, 2)},
                "expect_error": False,
            },
        ]
    elif check_kind == "dl.tensor.finite_output":
        cases = [
            {
                "case_id": "finite-matmul-seeded-001",
                "seed": seed,
                "operation": "matmul",
                "inputs": {"a": _seeded_matrix(rng, 2, 3), "b": _seeded_matrix(rng, 3, 2)},
                "expect_error": False,
            },
            {
                "case_id": "finite-mul-det-002",
                "seed": seed,
                "operation": "elementwise_multiply",
                "inputs": {"a": [[0.0, -1e-3], [1e3, -2.5]], "b": [[1e-3, 0.0], [-0.5, 4.0]]},
                "expect_error": False,
            },
        ]
    elif check_kind == "dl.tensor.repeatability":
        a = _seeded_matrix(rng, 2, 3)
        b = _seeded_matrix(rng, 3, 2)
        cases = [
            {"case_id": "repeat-matmul-run1", "seed": seed, "operation": "matmul", "inputs": {"a": a, "b": b}, "expect_error": False},
            {"case_id": "repeat-matmul-run2", "seed": seed, "operation": "matmul", "inputs": {"a": a, "b": b}, "expect_error": False},
        ]
    elif check_kind == "dl.tensor.invalid_shape_rejection":
        cases = [
            {
                "case_id": "invalid-matmul-shape-001",
                "seed": seed,
                "operation": "matmul",
                "inputs": {"a": [[1.0, 2.0, 3.0], [4.0, 5.0, 6.0]], "b": [[1.0, 2.0], [3.0, 4.0]]},
                "expect_error": True,
            },
            {
                "case_id": "invalid-add-shape-002",
                "seed": seed,
                "operation": "elementwise_add",
                "inputs": {"a": [[1.0, 2.0], [3.0, 4.0]], "b": [[1.0, 2.0, 3.0], [4.0, 5.0, 6.0]]},
                "expect_error": True,
            },
        ]

    # --- Phase 3 Deep Learning Inference Engine Cases ---
    elif check_kind == "dl.inference.forward_correctness":
        cases = [
            {
                "case_id": "inf-fwd-hand-001",
                "seed": seed,
                "operation": "forward",
                "model": {
                    "layers": [
                        {"type": "dense", "weights": [[1.0, 2.0], [-1.0, 1.0]], "bias": [1.0, -2.0], "activation": "relu"}
                    ]
                },
                "inputs": {"x": [[2.0, 3.0]]},
                "expect_error": False,
            },
            {
                "case_id": "inf-fwd-multilayer-002",
                "seed": seed,
                "operation": "forward",
                "model": {
                    "layers": [
                        {"type": "dense", "weights": [[1.0, -2.0, 0.5], [0.0, 1.5, -1.0]], "bias": [0.5, -0.5], "activation": "relu"},
                        {"type": "dense", "weights": [[2.0, -1.0], [-0.5, 3.0], [1.0, 1.0]], "bias": [-1.0, 0.25, 0.0], "activation": "identity"},
                    ]
                },
                "inputs": {"x": [[2.0, 1.0, -2.0], [0.0, 0.0, 0.0]]},
                "expect_error": False,
            },
            {
                "case_id": "inf-fwd-seeded-003",
                "seed": seed,
                "operation": "forward",
                "model": {
                    "layers": [
                        {"type": "dense", "weights": _seeded_matrix(rng, 3, 2), "bias": _seeded_vector(rng, 3), "activation": "relu"},
                        {"type": "dense", "weights": _seeded_matrix(rng, 2, 3), "bias": _seeded_vector(rng, 2), "activation": "identity"},
                    ]
                },
                "inputs": {"x": _seeded_matrix(rng, 2, 2)},
                "expect_error": False,
            },
        ]
    elif check_kind == "dl.inference.output_shape":
        cases = [
            {
                "case_id": "inf-shape-nonsquare-001",
                "seed": seed,
                "operation": "forward",
                "model": {
                    "layers": [
                        {"type": "dense", "weights": _seeded_matrix(rng, 4, 3), "bias": _seeded_vector(rng, 4), "activation": "relu"}
                    ]
                },
                "inputs": {"x": _seeded_matrix(rng, 2, 3)},
                "expect_error": False,
            },
            {
                "case_id": "inf-shape-single-out-002",
                "seed": seed,
                "operation": "forward",
                "model": {
                    "layers": [
                        {"type": "dense", "weights": _seeded_matrix(rng, 1, 4), "bias": _seeded_vector(rng, 1), "activation": "identity"}
                    ]
                },
                "inputs": {"x": _seeded_matrix(rng, 3, 4)},
                "expect_error": False,
            },
        ]
    elif check_kind == "dl.inference.activation_correctness":
        cases = [
            {
                "case_id": "inf-act-relu-001",
                "seed": seed,
                "operation": "forward",
                "model": {
                    "layers": [
                        {"type": "dense", "weights": [[1.0, 0.0], [0.0, -2.0], [1.0, -1.0]], "bias": [0.0, 1.0, 0.0], "activation": "relu"}
                    ]
                },
                "inputs": {"x": [[-3.0, 2.0], [2.0, 2.0]]},
                "expect_error": False,
            },
            {
                "case_id": "inf-act-identity-002",
                "seed": seed,
                "operation": "forward",
                "model": {
                    "layers": [
                        {"type": "dense", "weights": [[1.0, 0.0], [0.0, -2.0]], "bias": [-5.0, -1.0], "activation": "identity"}
                    ]
                },
                "inputs": {"x": [[1.0, 2.0], [-2.0, 3.0]]},
                "expect_error": False,
            },
        ]
    elif check_kind == "dl.inference.batch_consistency":
        w = _seeded_matrix(rng, 2, 3)
        b = _seeded_vector(rng, 2)
        x_batch = _seeded_matrix(rng, 3, 3)
        model = {"layers": [{"type": "dense", "weights": w, "bias": b, "activation": "relu"}]}
        cases = [
            {"case_id": "inf-batch-all-001", "seed": seed, "operation": "forward", "model": model, "inputs": {"x": x_batch}, "expect_error": False},
            {"case_id": "inf-batch-row0-002", "seed": seed, "operation": "forward", "model": model, "inputs": {"x": [x_batch[0]]}, "expect_error": False},
            {"case_id": "inf-batch-row2-003", "seed": seed, "operation": "forward", "model": model, "inputs": {"x": [x_batch[2]]}, "expect_error": False},
        ]
    elif check_kind == "dl.inference.parameter_sensitivity":
        x_fixed = [[1.5, -0.5]]
        cases = [
            {
                "case_id": "inf-param-base-001",
                "seed": seed,
                "operation": "forward",
                "model": {"layers": [{"type": "dense", "weights": [[1.0, 1.0], [0.5, -1.0]], "bias": [0.0, 0.0], "activation": "identity"}]},
                "inputs": {"x": x_fixed},
                "expect_error": False,
            },
            {
                "case_id": "inf-param-weights-002",
                "seed": seed,
                "operation": "forward",
                "model": {"layers": [{"type": "dense", "weights": [[3.0, -1.0], [-0.5, 2.0]], "bias": [0.0, 0.0], "activation": "identity"}]},
                "inputs": {"x": x_fixed},
                "expect_error": False,
            },
            {
                "case_id": "inf-param-bias-003",
                "seed": seed,
                "operation": "forward",
                "model": {"layers": [{"type": "dense", "weights": [[1.0, 1.0], [0.5, -1.0]], "bias": [2.5, -1.5], "activation": "identity"}]},
                "inputs": {"x": x_fixed},
                "expect_error": False,
            },
        ]
    elif check_kind == "dl.inference.input_sensitivity":
        model = {"layers": [{"type": "dense", "weights": [[2.0, -1.0], [0.5, 1.5]], "bias": [0.25, -0.25], "activation": "identity"}]}
        cases = [
            {"case_id": "inf-inp-a-001", "seed": seed, "operation": "forward", "model": model, "inputs": {"x": [[1.0, 2.0]]}, "expect_error": False},
            {"case_id": "inf-inp-b-002", "seed": seed, "operation": "forward", "model": model, "inputs": {"x": [[-2.0, 4.0]]}, "expect_error": False},
        ]
    elif check_kind == "dl.inference.finite_output":
        cases = [
            {
                "case_id": "inf-finite-seeded-001",
                "seed": seed,
                "operation": "forward",
                "model": {"layers": [{"type": "dense", "weights": _seeded_matrix(rng, 2, 3), "bias": _seeded_vector(rng, 2), "activation": "relu"}]},
                "inputs": {"x": _seeded_matrix(rng, 2, 3)},
                "expect_error": False,
            },
        ]
    elif check_kind == "dl.inference.repeatability":
        model = {
            "layers": [
                {"type": "dense", "weights": _seeded_matrix(rng, 3, 2), "bias": _seeded_vector(rng, 3), "activation": "relu"},
                {"type": "dense", "weights": _seeded_matrix(rng, 2, 3), "bias": _seeded_vector(rng, 2), "activation": "identity"},
            ]
        }
        x_in = _seeded_matrix(rng, 2, 2)
        cases = [
            {"case_id": "inf-repeat-run1", "seed": seed, "operation": "forward", "model": model, "inputs": {"x": x_in}, "expect_error": False},
            {"case_id": "inf-repeat-run2", "seed": seed, "operation": "forward", "model": model, "inputs": {"x": x_in}, "expect_error": False},
        ]
    elif check_kind == "dl.inference.invalid_input_rejection":
        cases = [
            {
                "case_id": "inf-invalid-dim-001",
                "seed": seed,
                "operation": "forward",
                "model": {"layers": [{"type": "dense", "weights": [[1.0, 2.0], [-1.0, 1.0]], "bias": [0.0, 0.0], "activation": "relu"}]},
                "inputs": {"x": [[1.0, 2.0, 3.0]]},
                "expect_error": True,
            },
            {
                "case_id": "inf-invalid-bias-002",
                "seed": seed,
                "operation": "forward",
                "model": {"layers": [{"type": "dense", "weights": [[1.0, 2.0], [-1.0, 1.0]], "bias": [0.0], "activation": "relu"}]},
                "inputs": {"x": [[1.0, 2.0]]},
                "expect_error": True,
            },
        ]
    else:
        return []

    for c in cases:
        c["protocol_version"] = PROTOCOL_VERSION
        c["atol"] = DEFAULT_ATOL
        c["rtol"] = DEFAULT_RTOL
        if not c["expect_error"]:
            c["expected_output"] = compute_reference_output(
                c["operation"], c["inputs"], model=c.get("model")
            )
        else:
            c["expected_output"] = None
    return cases


def parse_protocol_response(
    raw_stdout: str,
    raw_stderr: str,
    expected_case_id: str,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Strictly parse and validate a protocol v1.0 JSON response from target stdout."""
    combined = (raw_stdout + "\n" + raw_stderr).strip()
    for marker in _CRASH_MARKERS:
        if marker in combined:
            return None, f"Target emitted crash/import marker ({marker}) instead of a clean protocol response."

    text = raw_stdout.strip()
    if not text:
        return None, "Target produced empty stdout; expected protocol v1.0 JSON response."

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, f"Malformed protocol JSON response: {exc.msg}."

    if not isinstance(parsed, dict):
        return None, f"Protocol response must be a JSON object, got {type(parsed).__name__}."

    if parsed.get("protocol_version") != PROTOCOL_VERSION:
        return (
            None,
            f"Protocol version mismatch: got {parsed.get('protocol_version')!r}, expected {PROTOCOL_VERSION!r}.",
        )

    if parsed.get("case_id") != expected_case_id:
        return (
            None,
            f"Case ID mismatch: got {parsed.get('case_id')!r}, expected {expected_case_id!r}.",
        )

    return parsed, None


def evaluate_dl_case_observations(
    check_kind: str,
    case_observations: List[Dict[str, Any]],
    *,
    seed: Optional[int] = None,
) -> Tuple[str, str, List[Dict[str, Any]]]:
    """Independently evaluate collected case observations with complete reference-case coverage enforcement."""
    resolved_seed = seed
    if resolved_seed is None and case_observations and isinstance(case_observations[0].get("seed"), int):
        resolved_seed = int(case_observations[0]["seed"])
    if resolved_seed is None:
        resolved_seed = DEFAULT_SEED

    expected_cases = generate_reference_cases(check_kind, seed=resolved_seed)
    if not expected_cases:
        return "error", f"No central reference case set defined for check_kind '{check_kind}'.", []

    if not case_observations:
        return "failed", f"Incomplete execution: 0/{len(expected_cases)} mandatory reference cases observed.", []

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
            f"Missing mandatory reference case(s): {', '.join(missing_ids)} "
            f"(observed {len(seen_ids)}/{len(expected_by_id)})."
        )

    evaluated: List[Dict[str, Any]] = []
    any_error = False
    any_failed = bool(coverage_errors)
    observed_by_id: Dict[str, Any] = {}

    for cobs in case_observations:
        case_id = str(cobs.get("case_id", ""))
        ref_case = expected_by_id.get(case_id)
        operation = str(cobs.get("operation", ""))
        inputs = cobs.get("inputs") or {}
        model = cobs.get("model")
        expect_error = bool(ref_case["expect_error"]) if ref_case else bool(cobs.get("expect_error", False))
        raw_stdout = str(cobs.get("raw_stdout", ""))
        raw_stderr = str(cobs.get("raw_stderr", ""))
        exit_code = cobs.get("exit_code")
        timed_out = bool(cobs.get("timed_out", False))
        launch_error = cobs.get("launch_error")

        expected_output = ref_case["expected_output"] if ref_case else None

        base_eval: Dict[str, Any] = {
            "case_id": case_id,
            "seed": resolved_seed,
            "operation": operation,
            "protocol_version": PROTOCOL_VERSION,
            "model": model,
            "inputs": inputs,
            "expect_error": expect_error,
            "expected_output": expected_output,
            "observed_output": None,
            "atol": DEFAULT_ATOL,
            "rtol": DEFAULT_RTOL,
            "max_abs_diff": None,
            "max_rel_diff": None,
            "exit_code": exit_code,
            "raw_stdout": raw_stdout[:1000],
            "raw_stderr": raw_stderr[:500],
        }

        if ref_case is None:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = f"Unexpected case_id '{case_id}' not in central reference set."
            evaluated.append(base_eval)
            continue

        # Verify operation, inputs, model, and seed match the centrally generated case
        if (
            operation != ref_case["operation"]
            or inputs != ref_case["inputs"]
            or model != ref_case.get("model")
            or (seed is not None and cobs.get("seed") != resolved_seed)
        ):
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = (
                f"Observation for '{case_id}' does not match centrally generated "
                f"operation/inputs/model/seed (expected seed={resolved_seed}, got {cobs.get('seed')!r})."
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

        ignored_self_report = [
            k for k in ("passed", "verdict", "expected_output", "tolerance", "atol", "rtol") if k in parsed
        ]
        if ignored_self_report:
            base_eval["ignored_target_fields"] = ignored_self_report
        if isinstance(parsed.get("bridge_meta"), dict):
            base_eval["bridge_meta"] = parsed["bridge_meta"]

        status_field = parsed.get("status")
        if status_field == "bridge_error":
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

        if expect_error:
            err_obj = parsed.get("error")
            if exit_code not in ALLOWED_REJECTION_EXIT_CODES:
                any_failed = True
                base_eval["status"] = "failed"
                base_eval["reason"] = (
                    f"Disallowed exit code {exit_code!r} for structured input rejection; "
                    f"protocol v1.0 permits only exit code in {sorted(ALLOWED_REJECTION_EXIT_CODES)}."
                )
            elif (
                status_field == "error"
                and isinstance(err_obj, dict)
                and isinstance(err_obj.get("code"), str)
                and err_obj.get("code").strip()
                and isinstance(err_obj.get("message"), str)
                and err_obj.get("message").strip()
                and "output" not in parsed
            ):
                base_eval["status"] = "passed"
                base_eval["observed_error"] = err_obj
                base_eval["reason"] = f"Clean structured error rejection: {err_obj['code']} (exit={exit_code})."
            else:
                any_failed = True
                base_eval["status"] = "failed"
                base_eval["observed_output"] = parsed.get("output")
                base_eval["reason"] = (
                    "Expected structured protocol v1.0 rejection (status='error' with error.code "
                    "and error.message, no output)."
                )
            evaluated.append(base_eval)
            continue

        # Expect valid numerical output: MUST have exit_code == 0 and explicit status == "ok"
        if exit_code != 0:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = f"Target exited non-zero ({exit_code}) on valid reference case."
            evaluated.append(base_eval)
            continue

        if status_field != "ok" or "error" in parsed:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = (
                f"Protocol v1.0 requires explicit status='ok' with no error field on success; "
                f"got status={status_field!r}."
            )
            evaluated.append(base_eval)
            continue

        if "output" not in parsed:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = (
                "Missing 'output' field in protocol response (target-supplied self-report fields are never trusted)."
            )
            evaluated.append(base_eval)
            continue

        observed = parsed["output"]
        base_eval["observed_output"] = observed
        assert expected_output is not None
        cmp = compare_tensors_2d(observed, expected_output, atol=DEFAULT_ATOL, rtol=DEFAULT_RTOL)
        base_eval["observed_shape"] = cmp["observed_shape"]
        base_eval["expected_shape"] = cmp["expected_shape"]
        base_eval["max_abs_diff"] = cmp["max_abs_diff"]
        base_eval["max_rel_diff"] = cmp["max_rel_diff"]

        if check_kind in ("dl.tensor.shape_correctness", "dl.inference.output_shape"):
            case_ok = bool(cmp["shape_ok"])
            case_reason = (
                f"Shape matched {cmp['expected_shape']}." if case_ok else str(cmp["reason"])
            )
        elif check_kind in ("dl.tensor.finite_output", "dl.inference.finite_output"):
            case_ok = bool(cmp["finite_ok"] and cmp["shape_ok"])
            case_reason = "All observed outputs are finite numbers." if case_ok else str(cmp["reason"])
        else:
            case_ok = bool(cmp["ok"])
            case_reason = str(cmp["reason"])

        if case_ok:
            base_eval["status"] = "passed"
            base_eval["reason"] = case_reason
            observed_by_id[case_id] = observed
        else:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = case_reason
        evaluated.append(base_eval)

    # Cross-case relational invariants (only when coverage & individual cases passed)
    if not any_error and not any_failed:
        if check_kind in ("dl.tensor.repeatability", "dl.inference.repeatability"):
            vals = list(observed_by_id.values())
            rep_cmp = compare_tensors_2d(vals[0], vals[1], atol=DEFAULT_ATOL, rtol=DEFAULT_RTOL)
            if not rep_cmp["ok"]:
                any_failed = True
                evaluated.append(
                    {"case_id": "repeatability-comparison", "status": "failed", "reason": rep_cmp["reason"]}
                )
        elif check_kind == "dl.inference.batch_consistency":
            batch_out = observed_by_id["inf-batch-all-001"]
            row0_out = observed_by_id["inf-batch-row0-002"]
            row2_out = observed_by_id["inf-batch-row2-003"]
            c0 = compare_tensors_2d([batch_out[0]], row0_out, atol=DEFAULT_ATOL, rtol=DEFAULT_RTOL)
            c2 = compare_tensors_2d([batch_out[2]], row2_out, atol=DEFAULT_ATOL, rtol=DEFAULT_RTOL)
            if not (c0["ok"] and c2["ok"]):
                any_failed = True
                evaluated.append(
                    {"case_id": "batch-row-consistency", "status": "failed", "reason": "Batched rows diverged from single-sample outputs."}
                )
        elif check_kind == "dl.inference.parameter_sensitivity":
            base_o = observed_by_id["inf-param-base-001"]
            w_o = observed_by_id["inf-param-weights-002"]
            b_o = observed_by_id["inf-param-bias-003"]
            if compare_tensors_2d(base_o, w_o)["ok"] or compare_tensors_2d(base_o, b_o)["ok"]:
                any_failed = True
                evaluated.append(
                    {"case_id": "parameter-sensitivity-check", "status": "failed", "reason": "Observed output did not change when weights/biases changed."}
                )
        elif check_kind == "dl.inference.input_sensitivity":
            a_o = observed_by_id["inf-inp-a-001"]
            b_o = observed_by_id["inf-inp-b-002"]
            if compare_tensors_2d(a_o, b_o)["ok"]:
                any_failed = True
                evaluated.append(
                    {"case_id": "input-sensitivity-check", "status": "failed", "reason": "Observed output did not change when inputs changed."}
                )

    if coverage_errors:
        evaluated.append(
            {
                "case_id": "__coverage__",
                "status": "failed",
                "reason": "; ".join(coverage_errors),
            }
        )

    if any_failed:
        failed_ids = [c["case_id"] for c in evaluated if c.get("status") == "failed"]
        if coverage_errors:
            return "failed", "; ".join(coverage_errors), evaluated
        return "failed", f"Failed {len(failed_ids)}/{len(evaluated)} case(s): {', '.join(failed_ids)}.", evaluated
    if any_error:
        return "error", "One or more reference cases timed out or failed to launch.", evaluated
    return "passed", f"All {len(evaluated)}/{len(expected_cases)} reference case(s) passed independent evaluation.", evaluated
