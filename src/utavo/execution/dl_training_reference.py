"""Independent stdlib deterministic training & SGD reference evaluator for UTAVO Phase 6.

Key trust invariants:
- Pure Python standard library only (`math`, `random`) — zero heavyweight deps,
  zero target imports, zero `eval()`.
- Bounded deterministic linear/affine MSE + vanilla SGD model:
  - Single weight `{"w": float}` with 1D `x`: y_hat_i = w * x_i
  - Weight + bias `{"w": float, "b": float}` with 1D `x`: y_hat_i = w * x_i + b
  - Multi-parameter `{"w0": float, "w1": float, ...}` (optional `"b"`) with 2D `x`:
    y_hat_i = sum_j w_j * x_{i,j} (+ b)
- Exact mean-reduction MSE loss: L = (1/N) * sum_i (y_hat_i - y_i)^2.
- Independent analytical gradients cross-checked with central finite differences
  `(L(theta + h) - L(theta - h)) / (2h)` with `h = 1e-6`.
- Enforces complete mandatory case coverage, approved `plan.seed` authority,
  exact trajectory length (`len(step_losses) == steps + 1`, `len(step_parameters) == steps`),
  finite non-boolean scalars (safe against `10**400`), safe handling of malformed
  non-object `bridge_error` fields, and ignores target self-report fields.
"""

import math
import random
from typing import Any, Dict, List, Optional, Tuple

from .dl_numerical_reference import DEFAULT_SEED, PROTOCOL_VERSION, parse_protocol_response

TRAIN_ATOL = 1e-5
TRAIN_RTOL = 1e-4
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


def _within_tol(obs: float, exp: float, atol: float = TRAIN_ATOL, rtol: float = TRAIN_RTOL) -> bool:
    return abs(obs - exp) <= atol + rtol * abs(exp)


def _predict_sample(params: Dict[str, float], x_i: Any) -> float:
    if isinstance(x_i, (int, float)):
        w = float(params["w"])
        b = float(params.get("b", 0.0))
        return w * float(x_i) + b
    if isinstance(x_i, list):
        total = float(params.get("b", 0.0))
        for j, x_ij in enumerate(x_i):
            total += float(params[f"w{j}"]) * float(x_ij)
        return total
    raise ValueError(f"Unsupported sample input type: {type(x_i).__name__}")


def compute_mse_loss(params: Dict[str, float], dataset: Dict[str, Any]) -> float:
    """Compute exact mean-reduction MSE: (1/N) * sum((y_hat_i - y_i)^2)."""
    xs = dataset["x"]
    ys = dataset["y"]
    if not xs or len(xs) != len(ys):
        raise ValueError("Dataset x and y must be non-empty and have equal length.")
    n = len(xs)
    sq_sum = 0.0
    for x_i, y_i in zip(xs, ys):
        err = _predict_sample(params, x_i) - float(y_i)
        sq_sum += err * err
    return sq_sum / float(n)


def compute_mse_gradients_analytical(
    params: Dict[str, float], dataset: Dict[str, Any]
) -> Dict[str, float]:
    """Exact analytical gradients of mean-reduction MSE wrt every parameter in params."""
    xs = dataset["x"]
    ys = dataset["y"]
    n = float(len(xs))
    grads: Dict[str, float] = {k: 0.0 for k in params}
    for x_i, y_i in zip(xs, ys):
        diff = _predict_sample(params, x_i) - float(y_i)
        coeff = (2.0 / n) * diff
        if isinstance(x_i, (int, float)):
            grads["w"] += coeff * float(x_i)
        else:
            for j, x_ij in enumerate(x_i):
                grads[f"w{j}"] += coeff * float(x_ij)
        if "b" in grads:
            grads["b"] += coeff
    return grads


def compute_mse_gradients_central_fd(
    params: Dict[str, float], dataset: Dict[str, Any], h: float = FD_STEP_H
) -> Dict[str, float]:
    """Independent central finite-difference gradient check: (L(p+h) - L(p-h)) / (2h)."""
    grads: Dict[str, float] = {}
    for k in params:
        p_plus = dict(params)
        p_minus = dict(params)
        p_plus[k] = float(params[k]) + h
        p_minus[k] = float(params[k]) - h
        grads[k] = (compute_mse_loss(p_plus, dataset) - compute_mse_loss(p_minus, dataset)) / (2.0 * h)
    return grads


def simulate_sgd_training(
    *,
    initial_parameters: Dict[str, float],
    dataset: Dict[str, Any],
    learning_rate: float,
    steps: int,
    frozen_parameters: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Independently simulate deterministic vanilla SGD for `steps` iterations."""
    frozen = set(frozen_parameters or [])
    cur = {k: float(v) for k, v in initial_parameters.items()}
    initial_loss = compute_mse_loss(cur, dataset)
    step_losses: List[float] = [initial_loss]
    step_parameters: List[Dict[str, float]] = []
    first_gradients: Dict[str, float] = {}
    first_fd_gradients: Dict[str, float] = {}
    first_updated: Dict[str, float] = {}
    fd_agreement_ok = True

    for step_idx in range(1, steps + 1):
        an_g = compute_mse_gradients_analytical(cur, dataset)
        fd_g = compute_mse_gradients_central_fd(cur, dataset)
        for k in an_g:
            if abs(an_g[k] - fd_g[k]) > FD_CROSSCHECK_ATOL + FD_CROSSCHECK_RTOL * abs(an_g[k]):
                fd_agreement_ok = False
        nxt: Dict[str, float] = {}
        for k, v in cur.items():
            if k in frozen:
                nxt[k] = v
            else:
                nxt[k] = v - float(learning_rate) * an_g[k]
        loss_after = compute_mse_loss(nxt, dataset)
        if step_idx == 1:
            first_gradients = dict(an_g)
            first_fd_gradients = dict(fd_g)
            first_updated = dict(nxt)
        step_parameters.append(dict(nxt))
        step_losses.append(loss_after)
        cur = nxt

    return {
        "initial_loss": initial_loss,
        "expected_gradients": first_gradients,
        "fd_gradients": first_fd_gradients,
        "fd_agreement_ok": fd_agreement_ok,
        "expected_updated_parameters": first_updated,
        "expected_step_losses": step_losses,
        "expected_step_parameters": step_parameters,
        "expected_final_parameters": dict(cur),
        "expected_final_loss": step_losses[-1],
    }


def _make_case(
    *,
    case_id: str,
    seed: int,
    parameters: Dict[str, float],
    dataset: Dict[str, Any],
    learning_rate: float,
    steps: int,
    frozen_parameters: Optional[List[str]] = None,
) -> Dict[str, Any]:
    frozen = sorted(set(frozen_parameters or []))
    ref = simulate_sgd_training(
        initial_parameters=parameters,
        dataset=dataset,
        learning_rate=learning_rate,
        steps=steps,
        frozen_parameters=frozen,
    )
    return {
        "case_id": case_id,
        "seed": seed,
        "operation": "train",
        "protocol_version": PROTOCOL_VERSION,
        "model": {"type": "linear", "parameters": dict(parameters)},
        "dataset": dataset,
        "loss": "mean_squared_error",
        "optimizer": {"type": "sgd", "learning_rate": float(learning_rate)},
        "steps": int(steps),
        "frozen_parameters": frozen,
        "expect_error": False,
        "atol": TRAIN_ATOL,
        "rtol": TRAIN_RTOL,
        **ref,
    }


def _rfloat(rng: random.Random, lo: float = -2.5, hi: float = 2.5) -> float:
    val = round(rng.uniform(lo, hi), 2)
    return 0.75 if abs(val) < 0.25 else val


def generate_training_reference_cases(check_kind: str, seed: int = DEFAULT_SEED) -> List[Dict[str, Any]]:
    """Deterministically generate centrally controlled training cases for a check_kind."""
    rng = random.Random(f"{seed}:{check_kind}")

    if check_kind == "dl.training.loss_correctness":
        w_s = _rfloat(rng, -2.0, 2.0)
        b_s = _rfloat(rng, -1.5, 1.5)
        return [
            # Required known hand-calculated example: y_hat=w*x, x=2, y=6, w=1, lr=0.1 -> L0=16, g=-16, w1=2.6, L1=0.64
            _make_case(
                case_id="train-loss-known-001",
                seed=seed,
                parameters={"w": 1.0},
                dataset={"x": [2.0], "y": [6.0]},
                learning_rate=0.1,
                steps=1,
            ),
            # Multi-sample with negative inputs and bias
            _make_case(
                case_id="train-loss-multisample-002",
                seed=seed,
                parameters={"w": 0.5, "b": -1.0},
                dataset={"x": [-2.0, 0.0, 2.0, 4.0], "y": [-3.0, 1.0, 5.0, 9.0]},
                learning_rate=0.05,
                steps=1,
            ),
            # Seeded case
            _make_case(
                case_id="train-loss-seeded-003",
                seed=seed,
                parameters={"w": w_s, "b": b_s},
                dataset={"x": [-1.5, 1.0, 2.5], "y": [0.5, 2.0, -1.0]},
                learning_rate=0.05,
                steps=1,
            ),
        ]

    if check_kind == "dl.training.gradient_correctness":
        w0_s = _rfloat(rng, -2.0, 2.0)
        w1_s = _rfloat(rng, -2.0, 2.0)
        b_s = _rfloat(rng, -1.5, 1.5)
        return [
            _make_case(
                case_id="train-grad-known-001",
                seed=seed,
                parameters={"w": 1.0},
                dataset={"x": [2.0], "y": [6.0]},
                learning_rate=0.1,
                steps=1,
            ),
            # Multi-parameter + bias
            _make_case(
                case_id="train-grad-multiparam-002",
                seed=seed,
                parameters={"w0": 1.0, "w1": -0.5, "b": 0.25},
                dataset={"x": [[1.0, 2.0], [-1.0, 3.0], [2.0, -1.0]], "y": [4.0, -2.0, 5.0]},
                learning_rate=0.05,
                steps=1,
            ),
            _make_case(
                case_id="train-grad-seeded-003",
                seed=seed,
                parameters={"w0": w0_s, "w1": w1_s, "b": b_s},
                dataset={"x": [[1.5, -0.5], [-2.0, 1.0]], "y": [2.5, -1.5]},
                learning_rate=0.05,
                steps=1,
            ),
        ]

    if check_kind == "dl.training.sgd_update":
        w_s = _rfloat(rng, -2.0, 2.0)
        b_s = _rfloat(rng, -2.0, 2.0)
        return [
            _make_case(
                case_id="train-sgd-known-001",
                seed=seed,
                parameters={"w": 1.0},
                dataset={"x": [2.0], "y": [6.0]},
                learning_rate=0.1,
                steps=1,
            ),
            _make_case(
                case_id="train-sgd-seeded-002",
                seed=seed,
                parameters={"w": w_s, "b": b_s},
                dataset={"x": [-2.0, 1.0, 3.0], "y": [-4.0, 2.0, 6.0]},
                learning_rate=0.05,
                steps=1,
            ),
        ]

    if check_kind == "dl.training.learning_rate_effect":
        w_s = _rfloat(rng, -1.5, 1.5)
        ds = {"x": [-1.0, 1.0, 2.0], "y": [-3.0, 3.0, 6.0]}
        return [
            _make_case(
                case_id="train-lr-small-001",
                seed=seed,
                parameters={"w": w_s, "b": 0.5},
                dataset=ds,
                learning_rate=0.02,
                steps=1,
            ),
            _make_case(
                case_id="train-lr-large-002",
                seed=seed,
                parameters={"w": w_s, "b": 0.5},
                dataset=ds,
                learning_rate=0.12,
                steps=1,
            ),
        ]

    if check_kind == "dl.training.zero_gradient_behavior":
        return [
            # Exact fit: y = 3*x + 1 -> loss = 0, grad = 0, params unchanged
            _make_case(
                case_id="train-zero-grad-001",
                seed=seed,
                parameters={"w": 3.0, "b": 1.0},
                dataset={"x": [-2.0, 0.0, 2.0], "y": [-5.0, 1.0, 7.0]},
                learning_rate=0.1,
                steps=2,
            ),
            # Exact fit multi-parameter: y = 2*x0 - x1
            _make_case(
                case_id="train-zero-grad-002",
                seed=seed,
                parameters={"w0": 2.0, "w1": -1.0},
                dataset={"x": [[1.0, 2.0], [-1.0, 1.0]], "y": [0.0, -3.0]},
                learning_rate=0.1,
                steps=1,
            ),
        ]

    if check_kind == "dl.training.frozen_parameter_behavior":
        return [
            # Freeze b, update w
            _make_case(
                case_id="train-frozen-bias-001",
                seed=seed,
                parameters={"w": 0.5, "b": 2.0},
                dataset={"x": [1.0, 2.0, 3.0], "y": [5.0, 8.0, 11.0]},
                learning_rate=0.05,
                steps=2,
                frozen_parameters=["b"],
            ),
            # Freeze w0, update w1 and b
            _make_case(
                case_id="train-frozen-w0-002",
                seed=seed,
                parameters={"w0": 1.5, "w1": -0.5, "b": 0.0},
                dataset={"x": [[1.0, 2.0], [2.0, -1.0]], "y": [4.0, 1.0]},
                learning_rate=0.05,
                steps=2,
                frozen_parameters=["w0"],
            ),
        ]

    if check_kind == "dl.training.multistep_correctness":
        w_s = _rfloat(rng, -1.5, 1.5)
        b_s = _rfloat(rng, -1.5, 1.5)
        return [
            _make_case(
                case_id="train-multistep-known-001",
                seed=seed,
                parameters={"w": 1.0},
                dataset={"x": [2.0], "y": [6.0]},
                learning_rate=0.1,
                steps=3,
            ),
            _make_case(
                case_id="train-multistep-seeded-002",
                seed=seed,
                parameters={"w": w_s, "b": b_s},
                dataset={"x": [-1.0, 0.5, 2.0], "y": [-2.0, 1.0, 4.0]},
                learning_rate=0.05,
                steps=4,
            ),
        ]

    if check_kind == "dl.training.controlled_convergence":
        # Strictly convex quadratic MSE objectives with bounded stable lr (guaranteed monotonic descent)
        w_s = _rfloat(rng, -2.0, 0.0)
        return [
            _make_case(
                case_id="train-converge-1d-001",
                seed=seed,
                parameters={"w": w_s, "b": -1.0},
                dataset={"x": [-1.0, 0.0, 1.0, 2.0], "y": [-1.0, 1.0, 3.0, 5.0]},
                learning_rate=0.1,
                steps=6,
            ),
            _make_case(
                case_id="train-converge-2d-002",
                seed=seed,
                parameters={"w0": -1.0, "w1": 0.0, "b": 0.0},
                dataset={"x": [[1.0, 0.0], [0.0, 1.0], [1.0, 1.0]], "y": [2.0, -1.0, 1.0]},
                learning_rate=0.1,
                steps=6,
            ),
        ]

    if check_kind == "dl.training.finite_state":
        w_s = _rfloat(rng, -2.0, 2.0)
        return [
            _make_case(
                case_id="train-finite-seeded-001",
                seed=seed,
                parameters={"w": w_s, "b": 0.5},
                dataset={"x": [-2.0, 1.0, 2.0], "y": [-3.0, 2.0, 4.0]},
                learning_rate=0.05,
                steps=2,
            ),
        ]

    if check_kind == "dl.training.repeatability":
        w_s = _rfloat(rng, -2.0, 2.0)
        b_s = _rfloat(rng, -1.5, 1.5)
        ds = {"x": [-1.5, 0.5, 2.0], "y": [-2.5, 1.5, 4.5]}
        return [
            _make_case(
                case_id="train-repeat-run1",
                seed=seed,
                parameters={"w": w_s, "b": b_s},
                dataset=ds,
                learning_rate=0.05,
                steps=3,
            ),
            _make_case(
                case_id="train-repeat-run2",
                seed=seed,
                parameters={"w": w_s, "b": b_s},
                dataset=ds,
                learning_rate=0.05,
                steps=3,
            ),
        ]

    return []


def _validate_param_dict(obj: Any, expected_keys: set, label: str) -> Optional[str]:
    if not isinstance(obj, dict):
        return f"Observed '{label}' must be an object; got {type(obj).__name__}."
    if set(obj.keys()) != expected_keys:
        return f"Key mismatch in '{label}': observed {sorted(obj.keys())}, expected {sorted(expected_keys)}."
    bad = [k for k, v in obj.items() if not _is_finite_scalar(v)]
    if bad:
        return f"Non-finite, oversized, or non-numeric value(s) in '{label}' for key(s): {', '.join(sorted(bad))}."
    return None


def evaluate_training_case_observations(
    check_kind: str,
    case_observations: List[Dict[str, Any]],
    seed: Optional[int] = None,
) -> Tuple[str, str, List[Dict[str, Any]]]:
    """Independently evaluate collected training observations against central references."""
    resolved_seed = seed if seed is not None else DEFAULT_SEED
    expected_cases = generate_training_reference_cases(check_kind, seed=resolved_seed)
    if not expected_cases:
        return "error", f"No central training reference generator for '{check_kind}'.", []

    expected_by_id = {c["case_id"]: c for c in expected_cases}
    seen_ids: set = set()
    coverage_errors: List[str] = []

    for cobs in case_observations:
        cid = str(cobs.get("case_id", ""))
        if cid in seen_ids:
            coverage_errors.append(f"Duplicate case_id '{cid}' observed.")
        seen_ids.add(cid)
        if cid not in expected_by_id:
            coverage_errors.append(f"Unexpected case_id '{cid}' not in central reference set.")

    missing_ids = [cid for cid in expected_by_id if cid not in seen_ids]
    if missing_ids:
        coverage_errors.append(
            f"Missing mandatory training reference case(s): {', '.join(missing_ids)} "
            f"(observed {len(seen_ids)}/{len(expected_by_id)})."
        )

    evaluated: List[Dict[str, Any]] = []
    any_error = False
    any_failed = bool(coverage_errors)
    observed_by_id: Dict[str, Dict[str, Any]] = {}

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
            "model": cobs.get("model"),
            "dataset": cobs.get("dataset"),
            "loss": cobs.get("loss"),
            "optimizer": cobs.get("optimizer"),
            "steps": cobs.get("steps"),
            "frozen_parameters": cobs.get("frozen_parameters"),
            "expected_initial_loss": ref_case["initial_loss"] if ref_case else None,
            "expected_gradients": ref_case["expected_gradients"] if ref_case else None,
            "fd_gradients": ref_case["fd_gradients"] if ref_case else None,
            "expected_updated_parameters": ref_case["expected_updated_parameters"] if ref_case else None,
            "expected_step_losses": ref_case["expected_step_losses"] if ref_case else None,
            "expected_step_parameters": ref_case["expected_step_parameters"] if ref_case else None,
            "expected_final_parameters": ref_case["expected_final_parameters"] if ref_case else None,
            "expected_final_loss": ref_case["expected_final_loss"] if ref_case else None,
            "observed_initial_loss": None,
            "observed_gradients": None,
            "observed_updated_parameters": None,
            "observed_step_losses": None,
            "observed_step_parameters": None,
            "observed_final_parameters": None,
            "observed_final_loss": None,
            "atol": TRAIN_ATOL,
            "rtol": TRAIN_RTOL,
            "max_abs_diff": None,
            "exit_code": exit_code,
        }

        if ref_case is None:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = f"Unexpected case_id '{case_id}' not in central reference set."
            evaluated.append(base_eval)
            continue

        if not ref_case["fd_agreement_ok"]:
            any_error = True
            base_eval["status"] = "error"
            base_eval["reason"] = "Internal reference disagreement between analytical and central finite-difference gradients."
            evaluated.append(base_eval)
            continue

        # Verify observed request metadata matches centrally generated case & approved seed
        if (
            cobs.get("operation") != "train"
            or cobs.get("model") != ref_case["model"]
            or cobs.get("dataset") != ref_case["dataset"]
            or cobs.get("loss") != ref_case["loss"]
            or cobs.get("optimizer") != ref_case["optimizer"]
            or cobs.get("steps") != ref_case["steps"]
            or (cobs.get("frozen_parameters") or []) != ref_case["frozen_parameters"]
            or (seed is not None and cobs.get("seed") != resolved_seed)
        ):
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = (
                f"Observation for '{case_id}' does not match centrally generated "
                f"training config/dataset/steps/seed (expected seed={resolved_seed}, got {cobs.get('seed')!r})."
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
            k
            for k in (
                "passed",
                "verdict",
                "expected_loss",
                "expected_gradients",
                "expected_parameters",
                "tolerance",
                "atol",
                "rtol",
            )
            if k in parsed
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
            base_eval["reason"] = (
                f"Expected status='ok' and exit_code=0; got status={parsed.get('status')!r}, exit_code={exit_code!r}."
            )
            evaluated.append(base_eval)
            continue

        required_fields = (
            "initial_loss",
            "gradients",
            "updated_parameters",
            "step_losses",
            "step_parameters",
            "final_parameters",
            "final_loss",
        )
        missing_fields = [f for f in required_fields if f not in parsed]
        if missing_fields:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = (
                f"Missing required training observation field(s): {', '.join(missing_fields)} "
                "(self-reported verdicts are never trusted)."
            )
            evaluated.append(base_eval)
            continue

        obs_init_loss = parsed["initial_loss"]
        obs_grads = parsed["gradients"]
        obs_upd = parsed["updated_parameters"]
        obs_step_losses = parsed["step_losses"]
        obs_step_params = parsed["step_parameters"]
        obs_final_params = parsed["final_parameters"]
        obs_final_loss = parsed["final_loss"]

        base_eval["observed_initial_loss"] = obs_init_loss
        base_eval["observed_gradients"] = obs_grads
        base_eval["observed_updated_parameters"] = obs_upd
        base_eval["observed_step_losses"] = obs_step_losses
        base_eval["observed_step_parameters"] = obs_step_params
        base_eval["observed_final_parameters"] = obs_final_params
        base_eval["observed_final_loss"] = obs_final_loss

        param_keys = set(ref_case["model"]["parameters"].keys())
        steps_n = int(ref_case["steps"])

        # Structural & finiteness validation
        struct_err: Optional[str] = None
        if not _is_finite_scalar(obs_init_loss):
            struct_err = f"Non-finite, oversized, or non-numeric initial_loss: {obs_init_loss!r}."
        elif not _is_finite_scalar(obs_final_loss):
            struct_err = f"Non-finite, oversized, or non-numeric final_loss: {obs_final_loss!r}."
        else:
            struct_err = (
                _validate_param_dict(obs_grads, param_keys, "gradients")
                or _validate_param_dict(obs_upd, param_keys, "updated_parameters")
                or _validate_param_dict(obs_final_params, param_keys, "final_parameters")
            )
        if struct_err is None:
            if not isinstance(obs_step_losses, list) or len(obs_step_losses) != steps_n + 1:
                struct_err = (
                    f"step_losses must be a list of length {steps_n + 1} (initial + {steps_n} step(s)); "
                    f"got {type(obs_step_losses).__name__} len={len(obs_step_losses) if isinstance(obs_step_losses, list) else 'N/A'}."
                )
            elif any(not _is_finite_scalar(v) for v in obs_step_losses):
                struct_err = "Non-finite, oversized, or non-numeric value in step_losses."
            elif not isinstance(obs_step_params, list) or len(obs_step_params) != steps_n:
                struct_err = (
                    f"step_parameters must be a list of length {steps_n}; "
                    f"got {type(obs_step_params).__name__} len={len(obs_step_params) if isinstance(obs_step_params, list) else 'N/A'}."
                )
            else:
                for idx, sp in enumerate(obs_step_params):
                    err = _validate_param_dict(sp, param_keys, f"step_parameters[{idx}]")
                    if err is not None:
                        struct_err = err
                        break

        if struct_err is not None:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = struct_err
            evaluated.append(base_eval)
            continue

        # Compute numerical discrepancies across the full trajectory
        max_abs = 0.0
        mismatch_reason: Optional[str] = None

        def _check_scalar(obs_v: float, exp_v: float, label: str) -> None:
            nonlocal max_abs, mismatch_reason
            diff = abs(float(obs_v) - float(exp_v))
            if diff > max_abs:
                max_abs = diff
            if not _within_tol(float(obs_v), float(exp_v)) and mismatch_reason is None:
                mismatch_reason = f"{label} out of tolerance: observed={obs_v}, expected={exp_v}, abs_diff={diff:.3e}."

        _check_scalar(obs_init_loss, ref_case["initial_loss"], "initial_loss")
        _check_scalar(obs_final_loss, ref_case["expected_final_loss"], "final_loss")
        for k in sorted(param_keys):
            _check_scalar(obs_grads[k], ref_case["expected_gradients"][k], f"gradients[{k}]")
            _check_scalar(obs_upd[k], ref_case["expected_updated_parameters"][k], f"updated_parameters[{k}]")
            _check_scalar(obs_final_params[k], ref_case["expected_final_parameters"][k], f"final_parameters[{k}]")
        for i, (ol, el) in enumerate(zip(obs_step_losses, ref_case["expected_step_losses"])):
            _check_scalar(ol, el, f"step_losses[{i}]")
        for i, (op, ep) in enumerate(zip(obs_step_params, ref_case["expected_step_parameters"])):
            for k in sorted(param_keys):
                _check_scalar(op[k], ep[k], f"step_parameters[{i}][{k}]")

        # Additional semantic assertions for controlled_convergence and frozen_parameter_behavior
        if check_kind == "dl.training.controlled_convergence" and mismatch_reason is None:
            if not (float(obs_final_loss) < float(obs_init_loss)):
                mismatch_reason = (
                    f"Controlled convergence failed: final_loss ({obs_final_loss}) is not strictly less "
                    f"than initial_loss ({obs_init_loss})."
                )
            else:
                for i in range(len(obs_step_losses) - 1):
                    if float(obs_step_losses[i + 1]) > float(obs_step_losses[i]) + TRAIN_ATOL:
                        mismatch_reason = (
                            f"Non-monotonic loss at step {i + 1}: {obs_step_losses[i]} -> {obs_step_losses[i + 1]}."
                        )
                        break

        if check_kind == "dl.training.frozen_parameter_behavior" and mismatch_reason is None:
            init_params = ref_case["model"]["parameters"]
            for fk in ref_case["frozen_parameters"]:
                for i, sp in enumerate(obs_step_params):
                    if abs(float(sp[fk]) - float(init_params[fk])) > TRAIN_ATOL:
                        mismatch_reason = (
                            f"Frozen parameter '{fk}' mutated at step {i + 1}: "
                            f"initial={init_params[fk]}, observed={sp[fk]}."
                        )
                        break

        base_eval["max_abs_diff"] = max_abs

        if check_kind == "dl.training.finite_state":
            base_eval["status"] = "passed"
            base_eval["reason"] = "All training losses, gradients, and parameter states are finite non-boolean scalars."
            observed_by_id[case_id] = parsed
        elif mismatch_reason is None:
            base_eval["status"] = "passed"
            base_eval["reason"] = "Observed training trajectory matched independent MSE/SGD & FD references."
            observed_by_id[case_id] = parsed
        else:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = mismatch_reason

        evaluated.append(base_eval)

    # Cross-case checks for repeatability and learning_rate_effect
    if check_kind == "dl.training.repeatability" and not any_error and not any_failed:
        r1 = observed_by_id["train-repeat-run1"]
        r2 = observed_by_id["train-repeat-run2"]
        div_reason: Optional[str] = None
        if abs(float(r1["initial_loss"]) - float(r2["initial_loss"])) > TRAIN_ATOL:
            div_reason = "Repeated training runs diverged on initial_loss."
        elif abs(float(r1["final_loss"]) - float(r2["final_loss"])) > TRAIN_ATOL:
            div_reason = "Repeated training runs diverged on final_loss."
        elif any(
            abs(float(r1["gradients"][k]) - float(r2["gradients"][k])) > TRAIN_ATOL
            for k in r1["gradients"]
        ):
            div_reason = "Repeated training runs diverged on gradients."
        elif any(
            abs(float(r1["updated_parameters"][k]) - float(r2["updated_parameters"][k])) > TRAIN_ATOL
            for k in r1["updated_parameters"]
        ):
            div_reason = "Repeated training runs diverged on updated_parameters."
        elif any(
            abs(float(r1["final_parameters"][k]) - float(r2["final_parameters"][k])) > TRAIN_ATOL
            for k in r1["final_parameters"]
        ):
            div_reason = "Repeated training runs diverged on final_parameters."
        else:
            for i, (l1, l2) in enumerate(zip(r1["step_losses"], r2["step_losses"])):
                if abs(float(l1) - float(l2)) > TRAIN_ATOL:
                    div_reason = f"Repeated training runs diverged on step_losses[{i}] ({l1} vs {l2})."
                    break
            if div_reason is None:
                for i, (p1, p2) in enumerate(zip(r1["step_parameters"], r2["step_parameters"])):
                    for k in p1:
                        if abs(float(p1[k]) - float(p2[k])) > TRAIN_ATOL:
                            div_reason = (
                                f"Repeated training runs diverged on step_parameters[{i}][{k}] "
                                f"({p1[k]} vs {p2[k]})."
                            )
                            break
                    if div_reason is not None:
                        break
        if div_reason is not None:
            any_failed = True
            evaluated.append(
                {"case_id": "training-repeatability", "status": "failed", "reason": div_reason}
            )

    if check_kind == "dl.training.learning_rate_effect" and not any_error and not any_failed:
        c_small = expected_by_id["train-lr-small-001"]
        c_large = expected_by_id["train-lr-large-002"]
        o_small = observed_by_id["train-lr-small-001"]
        o_large = observed_by_id["train-lr-large-002"]
        init_w = float(c_small["model"]["parameters"]["w"])
        delta_small = abs(float(o_small["updated_parameters"]["w"]) - init_w)
        delta_large = abs(float(o_large["updated_parameters"]["w"]) - init_w)
        if not (delta_large > delta_small + TRAIN_ATOL):
            any_failed = True
            evaluated.append(
                {
                    "case_id": "learning-rate-scaling",
                    "status": "failed",
                    "reason": f"Larger learning rate did not produce larger parameter update ({delta_large} vs {delta_small}).",
                }
            )

    if coverage_errors:
        evaluated.append({"case_id": "__coverage__", "status": "failed", "reason": "; ".join(coverage_errors)})

    if any_failed:
        if coverage_errors:
            return "failed", "; ".join(coverage_errors), evaluated
        failed_ids = [c["case_id"] for c in evaluated if c.get("status") == "failed"]
        return "failed", f"Failed {len(failed_ids)}/{len(evaluated)} training case(s): {', '.join(failed_ids)}.", evaluated
    if any_error:
        return "error", "One or more training cases timed out, failed to launch, or had inconclusive references.", evaluated
    return "passed", f"All {len(evaluated)}/{len(expected_cases)} training case(s) passed independent evaluation.", evaluated
