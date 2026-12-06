# 009 — Deep Learning Training and Optimization Qualification

## 1. Objective and Scoped Boundary

Phase 6 introduces centralized **training and optimization qualification** (`deep_learning.training_framework`, profile version `1.0.0`) as a fifth packaged catalog resource (`deep_learning_training.json`) coexisting with:

- `software.cli_application` (`1.0.0`)
- `deep_learning.tensor_computation_library` (`1.0.0`)
- `deep_learning.inference_engine` (`1.0.0`)
- `deep_learning.automatic_differentiation_engine` (`1.0.0`)

**Scope statement**: This profile qualifies deterministic CPU-based training on small controlled linear/affine mathematical models with explicitly supplied initial parameters, mean-reduction MSE loss, first-order gradients, and vanilla SGD across single-step and multi-step trajectories. It is **not** a claim of comprehensive qualification for arbitrary deep learning training frameworks, large-scale neural training, or external industry certification.

Standalone inference engines and automatic differentiation engines remain eligible for their existing profiles without inheriting any training requirements.

## 2. Bounded Prerequisite Profile Composition

A training framework must not qualify merely by implementing an isolated optimizer step while lacking valid forward computation or first-order differentiation. Rather than introducing a generalized dependency language or implicit profile inheritance, UTAVO uses **explicit, versioned prerequisite requirement lists** on `QualificationProfile`:

- Added `prerequisite_requirement_ids: List[str]` to `QualificationProfile`, `QualificationPlan`, and `QualificationProvenance`.
- `deep_learning.training_framework` (`v1.0.0`) explicitly composes three mandatory prerequisites:
  1. `dl.inference.forward_correctness` (requires `"forward"`)
  2. `dl.gradient.scalar_correctness` (requires `"differentiate"`)
  3. `dl.gradient.chain_rule` (requires `"differentiate"`)
- `catalog/loader.py` validates that every prerequisite ID exists in the catalog at load time.
- `catalog/resolver.py` adds all `prerequisite_requirement_ids` as mandatory (`mandatory=True`), deduplicates deterministically when combined with other profiles (mandatory overrides optional), and binds them into `plan_id`.
- `PROFILE_REQUIRED_OPERATIONS["deep_learning.training_framework"] = ["forward", "differentiate", "train"]` ensures `python_callable` bindings missing any prerequisite operation fail closed prior to execution.
- **Trade-off**: Explicit prerequisite IDs avoid transitive graph cycles, accidental inheritance of unrelated tensor-library requirements, and opaque resolution behavior, at the cost of explicitly enumerating prerequisite IDs in each composed profile JSON.

## 3. Central Training Requirements (L2)

| Requirement ID | Check Kind | Verification Focus |
| :--- | :--- | :--- |
| `dl.training.loss_correctness` | `dl.training.loss_correctness` | Exact mean-reduction MSE loss on known (`w*x`, `x=2, y=6, w=1 -> L=16`), multi-sample, and seeded problems |
| `dl.training.gradient_correctness` | `dl.training.gradient_correctness` | First-order MSE gradients for single-param, bias, and multi-param models cross-checked with central FD |
| `dl.training.sgd_update` | `dl.training.sgd_update` | Vanilla SGD descent `theta_new = theta - lr * grad` (rejects ascent and no-op updates) |
| `dl.training.learning_rate_effect` | `dl.training.learning_rate_effect` | Proportional step scaling across distinct learning rates (`0.02` vs `0.12`) |
| `dl.training.zero_gradient_behavior` | `dl.training.zero_gradient_behavior` | Exact-fit datasets yield zero loss, zero gradients, and stationary parameters |
| `dl.training.frozen_parameter_behavior` | `dl.training.frozen_parameter_behavior` | Parameters in `frozen_parameters` remain unchanged across every step while unfrozen parameters update |
| `dl.training.multistep_correctness` | `dl.training.multistep_correctness` | Exact multi-step state propagation for every intermediate step in `step_parameters` and `step_losses` |
| `dl.training.controlled_convergence` | `dl.training.controlled_convergence` | Strict monotonic loss reduction and exact trajectory match on convex MSE problems under stable lr |
| `dl.training.finite_state` | `dl.training.finite_state` | Finite non-boolean numeric validation across all losses, gradients, and parameter states |
| `dl.training.repeatability` | `dl.training.repeatability` | Deterministic repeatability across identical multi-step runs |

## 4. Training Observation Contract (Protocol v1.0 `"train"`)

### Request Schema (UTAVO -> Target)

```json
{
  "protocol_version": "1.0",
  "case_id": "train-sgd-known-001",
  "operation": "train",
  "model": {"type": "linear", "parameters": {"w": 1.0}},
  "dataset": {"x": [2.0], "y": [6.0]},
  "loss": "mean_squared_error",
  "optimizer": {"type": "sgd", "learning_rate": 0.1},
  "steps": 1,
  "frozen_parameters": []
}
```

- **Model conventions**:
  - 1D `x` with `{"w": float}` (or `{"w": float, "b": float}`): `y_hat_i = w * x_i (+ b)`.
  - 2D `x` with `{"w0": float, "w1": float, ...}` (optional `"b"`): `y_hat_i = sum_j w_j * x_{i,j} (+ b)`.
- **Loss reduction**: Exact mean squared error `L = (1/N) * sum_i (y_hat_i - y_i)^2`.
- **Update rule**: Vanilla SGD `theta[k] <- theta[k] - lr * dL/d(theta[k])` for `k not in frozen_parameters`.
- UTAVO never sends expected losses, expected gradients, expected parameters, or tolerances to the target.

### Response Schema (Target -> UTAVO)

```json
{
  "protocol_version": "1.0",
  "case_id": "train-sgd-known-001",
  "status": "ok",
  "initial_loss": 16.0,
  "gradients": {"w": -16.0},
  "updated_parameters": {"w": 2.6},
  "step_losses": [16.0, 0.64],
  "step_parameters": [{"w": 2.6}],
  "final_parameters": {"w": 2.6},
  "final_loss": 0.64
}
```

For `python_callable` bindings, the `"train"` callable receives `(model, dataset, loss, optimizer, steps, frozen_parameters)` (positional or matching keyword arguments) and returns a `dict` with those 7 keys.

## 5. Independent Reference Evaluator (`dl_training_reference.py`)

Implemented in pure Python standard library (`math`, `random`) without importing target code:
- Independently simulates exact predictions, mean-reduction MSE, exact analytical gradients, independent central finite-difference gradient cross-check (`h = 1e-6`, cross-check tolerance `1e-4`), SGD updates, and complete per-step trajectories.
- Acceptance tolerances: `TRAIN_ATOL = 1e-5`, `TRAIN_RTOL = 1e-4`.
- Enforces complete mandatory case coverage, approved `plan.seed` authority, exact `len(step_losses) == steps + 1` and `len(step_parameters) == steps`, finite non-boolean numeric checks (safe against `10**400`), safe handling of malformed non-object `bridge_error` fields, and ignores target self-report fields (`passed`, `verdict`, `expected_*`, `tolerance`).

### Limitations of Controlled Convergence Tests

Loss decrease is **not** assumed for arbitrary learning rates or non-convex objectives. `dl.training.controlled_convergence` strictly uses mathematically well-conditioned convex quadratic MSE problems with bounded stable learning rates (`lr = 0.1` well below stability limits) where monotonic descent is analytically guaranteed.

## 6. Real-Framework Environment Policy

As established in Phase 5, existing PyTorch environments in the local ULVO vault belong to unrelated user projects and must not be modified or repurposed. A dedicated disposable framework-verification ULVO environment should be provisioned explicitly in a future phase before claiming real PyTorch/TensorFlow execution evidence.

## 7. Implemented vs. Not Yet Implemented Capabilities

- **Implemented (Phases 1–6)**:
  - Centralized multi-resource qualification catalogs (`cli_application.json`, `deep_learning_tensor.json`, `deep_learning_inference.json`, `deep_learning_autodiff.json`, `deep_learning_training.json`).
  - CLI qualification, tensor computation qualification, deterministic dense CPU inference qualification, first-order bounded-AST automatic differentiation qualification, and bounded linear/affine MSE + vanilla SGD training qualification.
  - Declarative ordinary `python_callable` bindings (with hardened pre-import origin and signature validation) and structured protocol v1.0 bindings.
  - Explicit, versioned mandatory prerequisite composition (`prerequisite_requirement_ids`).
  - Project-specific L4 testing via ULVO (separate from centralized qualification).
- **Not Yet Implemented (Deferred Beyond Phase 6)**:
  - Comprehensive neural-network training qualification.
  - PyTorch/TensorFlow-specific framework bindings.
  - Trained-model generalization / classifier evaluation qualification.
  - GPU/CUDA execution.
  - Additional optimizers (Adam, AdamW, momentum).
  - Consolidated product verification and qualification history comparison.
  - OS-level sandboxing beyond ULVO environment isolation.

UTAVO qualification is a scoped, evidence-backed internal verification verdict and is **not** external industry certification.

## 8. Software Requirements Specification (Phase 6)

- **TRAINQUAL-FR-01**: Catalog shall provide `deep_learning.training_framework` (`v1.0.0`) as an independent packaged JSON resource with 10 mandatory L2 training requirements and 3 explicit prerequisite requirements (`dl.inference.forward_correctness`, `dl.gradient.scalar_correctness`, `dl.gradient.chain_rule`).
- **TRAINQUAL-FR-02**: Standalone inference, autodiff, tensor, and CLI profiles shall not inherit training requirements.
- **TRAINQUAL-FR-03**: Training qualification shall reuse `UlvoStructuredNumericalAdapter`, `qualification_evaluator.py`, `bindings.py`, and `python_callable_bridge.py` without creating a separate execution engine.
- **TRAINQUAL-FR-04**: `dl_training_reference.py` shall independently compute exact MSE losses, analytical gradients cross-checked with central finite differences, and full multi-step SGD trajectories using stdlib only.
- **TRAINQUAL-FR-05**: Evaluator shall reject incorrect losses, incorrect gradients, ascent/no-op updates, wrong learning-rate scaling, mutated frozen parameters, missing/corrupted intermediate steps, fabricated decreasing losses, overridden seeds, and malformed observations.
- **TRAINQUAL-FR-06**: All numerical, gradient, and training evaluators shall safely reject malformed non-object `bridge_error` `error` fields (`str`, `list`, `int`, `None`) without raising `AttributeError`.
- **TRAINQUAL-FR-07**: Every training qualification run shall persist full historical provenance including `prerequisite_requirement_ids`, `plan_id`, `catalog_hash`, `profile_versions`, `seed`, `binding_summary`, `bridge_version`, `bridge_hash`, and complete expected/observed trajectories.
