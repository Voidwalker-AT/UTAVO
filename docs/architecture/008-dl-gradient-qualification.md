# 008 — Deep Learning Automatic Differentiation and Gradient Qualification

## 1. Objective and Architectural Boundary

Phase 5 introduces centralized **automatic differentiation (AD) and gradient qualification** (`deep_learning.automatic_differentiation_engine`, profile version `1.0.0`) as a peer deep learning product category alongside:

- `software.cli_application` (`1.0.0`)
- `deep_learning.tensor_computation_library` (`1.0.0`)
- `deep_learning.inference_engine` (`1.0.0`)

An automatic differentiation engine is evaluated independently of project-specific pytest suites (L4) and independently of tensor-only or inference-only profiles. The existing responsibility separation is strictly preserved:

- **Central Catalog (`utavo.catalog.data`)**: Owns declarative requirements, profiles, and L0–L3 applicability rules (`deep_learning_autodiff.json` is packaged as a fourth catalog resource).
- **Product Bindings (`utavo.execution.bindings`)**: Declare how UTAVO invokes an existing product's Python callable or structured protocol adapter without modifying product internals.
- **Execution Adapter (`UlvoStructuredNumericalAdapter`)**: Reused directly — no separate gradient execution engine or parallel orchestrator is created.
- **Independent Reference Evaluator (`utavo.execution.dl_gradient_reference`)**: Pure Python standard-library analytical and central finite-difference reference engine. Never imports target product code, never uses `eval()`, and never trusts target-reported `passed`, `expected_value`, or `expected_gradients` fields.
- **ULVO**: Remains the sole runtime/environment manager.

## 2. Profile Scope and Mandatory Requirements

Profile ID: `deep_learning.automatic_differentiation_engine` (`v1.0.0`)
Domain: `deep_learning` | Category: `deep_learning.automatic_differentiation_engine`

| Level | Requirement ID | Check Kind | Purpose |
| :--- | :--- | :--- | :--- |
| L0 | `universal.ulvo_runtime_resolvable` | `ulvo.runtime_resolve` | Approved ULVO runtime environment resolves cleanly |
| L1 | `deep_learning.project_root_valid` | `dl.root_exists` | Product root directory exists |
| L2 | `dl.gradient.scalar_correctness` | `dl.gradient.scalar_correctness` | Scalar function value and first derivative correctness (including hand-calculated `x^2 + 3x` and seeded polynomials) |
| L2 | `dl.gradient.vector_correctness` | `dl.gradient.vector_correctness` | Multi-variable partial derivatives (including hand-calculated `x^2*y + 3y` and seeded multi-variable polynomials) |
| L2 | `dl.gradient.chain_rule` | `dl.gradient.chain_rule` | Composed nested expressions verifying chain-rule propagation |
| L2 | `dl.gradient.accumulation` | `dl.gradient.accumulation` | Fan-out/diamond expressions where a variable appears along multiple additive/multiplicative paths |
| L2 | `dl.gradient.shape_correctness` | `dl.gradient.shape_correctness` | Exact gradient key-set match against `differentiate_with_respect_to` and scalar numeric types |
| L2 | `dl.gradient.finite_output` | `dl.gradient.finite_output` | Finite non-boolean numeric value and gradients (rejects `NaN`, `Inf`, booleans, oversized integers) |
| L2 | `dl.gradient.zero_derivative` | `dl.gradient.zero_derivative` | Constant expressions and unused variables yield exact zero derivatives |
| L2 | `dl.gradient.repeatability` | `dl.gradient.repeatability` | Identical repeated gradient requests yield repeatable outputs within tolerance |

## 3. Structured Protocol v1.0 `"differentiate"` Contract

UTAVO sends a JSON request over `stdin` (or translates it via the packaged `python_callable_bridge.py` for `python_callable` bindings):

```json
{
  "protocol_version": "1.0",
  "case_id": "grad-scalar-ref-1",
  "operation": "differentiate",
  "expression": {
    "op": "add",
    "args": [
      {"op": "multiply", "args": [{"var": "x"}, {"var": "x"}]},
      {"op": "multiply", "args": [{"const": 3.0}, {"var": "x"}]}
    ]
  },
  "inputs": {"x": 2.0},
  "differentiate_with_respect_to": ["x"]
}
```

### Bounded Declarative Expression AST

No arbitrary Python code strings or `eval()` expressions are permitted. Supported AST nodes:

- `{"var": "<name>"}` — scalar input variable
- `{"const": <float>}` — scalar numeric constant
- `{"op": "add" | "subtract" | "multiply", "args": [<expr>, <expr>]}` — binary arithmetic
- `{"op": "pow", "args": [<expr>, {"const": <int>}]}` — integer exponent bounded to `[0, 4]`

### Observed Response

```json
{
  "protocol_version": "1.0",
  "case_id": "grad-scalar-ref-1",
  "status": "ok",
  "value": 10.0,
  "gradients": {"x": 7.0}
}
```

For `python_callable` bindings, the target callable receives `(expression, inputs, differentiate_with_respect_to)` in `positional` mode (or matching keyword arguments in `keyword` mode) and returns `{"value": <float>, "gradients": {<var>: <float>, ...}}`.

## 4. Independent Dual Reference Evaluation, Tolerances, and Limitations

UTAVO computes two independent references in `dl_gradient_reference.py`:

1. **Exact Analytical Reference (`eval_expression_analytical`)**: Recursive symbolic-rule evaluation of `(value, d/d(var))` over the bounded polynomial AST.
2. **Central Finite-Difference Cross-Check (`eval_expression_central_fd`)**: Independent perturbation `(f(x + h) - f(x - h)) / (2h)` with `h = 1e-6`, perturbing one variable at a time.

Constants:
- Target acceptance tolerances: `GRAD_ATOL = 1e-5`, `GRAD_RTOL = 1e-4`.
- Internal analytical vs. FD cross-check tolerances: `FD_CROSSCHECK_ATOL = 1e-4`, `FD_CROSSCHECK_RTOL = 1e-4`.
- If the analytical and central finite-difference references disagree beyond the cross-check tolerance, the case is marked `error` (inconclusive reference) rather than blaming the target product.

### Known Scope Limitations

- Phase 5 evaluates scalar-output, first-order partial derivatives over bounded polynomial ASTs (`add`, `subtract`, `multiply`, integer `pow` in `[0, 4]`).
- Higher-order derivatives (Hessians), non-smooth activations (e.g., `ReLU` at `0`), stochastic control flow, matrix-valued Jacobians, and GPU/CUDA execution are outside Phase 5 scope.
- Complete mandatory case coverage, approved `plan.seed` authority, non-zero exit rejection, oversized-integer safety (`10**400`), and self-report rejection are enforced identically to tensor and inference qualification.

## 5. Phase 4 Defect Fixes and Binding Trust-Boundary Hardening

### Fixed Phase 4 Validation Defects (`bindings.py`)

In Phase 4, malformed JSON types such as `binding_type=[]`, `binding_type={}`, or `arg_mode=[]` raised `TypeError: unhashable type` inside `validate_binding_contract()` because membership checks against `frozenset`s occurred before `isinstance(..., str)` guards. Phase 5 adds strict type checks before all membership/equality comparisons so malformed JSON types (lists, dicts, booleans, numbers, nulls) always return structured validation issues instead of crashing.

### Hardened Binding Trust Boundaries (`python_callable_bridge.py` & `bindings.py`)

1. **Pre-import origin check for top-level modules**: Before calling `importlib.import_module(mod_name)` on a top-level (non-dotted) module, the bridge calls `importlib.util.find_spec(mod_name)` and classifies `spec.origin`. If the module resolves outside the target project root, ULVO environment, and Python stdlib (`external_unexpected`), it is rejected with `bridge_error:pre_import_isolation_violation` before executing top-level import side effects.
   - *Honest limitation*: For dotted module paths (e.g., `pkg.sub`), Python's `importlib.util.find_spec` must import parent package `pkg` first; therefore `pre_import_origin_checked` is recorded as `False` for dotted names and post-import origin classification remains the authoritative check.
2. **Signature-mismatch vs. domain-input-rejection separation**:
   - `DEFAULT_EXPECTED_INPUT_ERROR_TYPES` is narrowed to `["ValueError"]` (previously included `TypeError` and `IndexError`).
   - Prior to invocation, the bridge validates call binding via `inspect.signature(target_obj).bind(*call_args, **call_kwargs)`. Any binding mismatch immediately returns `bridge_error:signature_mismatch` and is never misclassified as a valid domain-input rejection (`status: "error"`), even if `TypeError` is explicitly configured in `expected_input_error_types`.

## 6. Real-Framework (PyTorch) Investigation

A read-only inspection of `E:\Workspace\Active\ULVO\vault\environments\python` was performed without modifying any environment or installing packages:

- `torch` was found installed **only** inside unrelated user-project environments (`env_crossmodallab_*`, `env_deeptrace_*`, `env_exp1..10_*`, `env_pbl_*`, `env_vgg_resnet_exp_*`).
- No authorized disposable PyTorch ULVO environment exists for UTAVO.
- Per safety policy, UTAVO neither modifies/repurposes unrelated user projects nor downloads/installs PyTorch without authorization.
- Phase 5 therefore demonstrates gradient qualification against two independent lightweight AD implementations (dual-number forward-mode AD and reverse-mode tape AD) plus an ordinary Python callable binding. Once an authorized disposable PyTorch ULVO environment is provisioned, binding `torch` requires only a declarative `python_callable` binding with zero UTAVO core changes.

## 7. Catalog Self-Verification and Future Composition

Every gradient requirement in `deep_learning_autodiff.json` is self-verified in unit tests:
- Reference case generation produces non-empty deterministic cases for a fixed seed.
- Analytical and central finite-difference references agree within cross-check tolerance.
- A conforming oracle passes; targeted numerical or structural perturbations fail.

Future **training framework** qualification (`deep_learning.training_framework`, deferred beyond Phase 5) will compose the tensor computation, inference, and automatic differentiation profiles with optimizer step and loss-reduction requirements without duplicating these L2 checks.

## 8. Software Requirements Specification (Phase 5)

- **GRADQUAL-FR-01**: Catalog shall provide `deep_learning.automatic_differentiation_engine` (`v1.0.0`) as an independent packaged JSON resource coexisting with CLI, tensor, and inference profiles without cross-profile leakage.
- **GRADQUAL-FR-02**: Catalog shall define 8 mandatory L2 gradient requirements (`scalar_correctness`, `vector_correctness`, `chain_rule`, `accumulation`, `shape_correctness`, `finite_output`, `zero_derivative`, `repeatability`).
- **GRADQUAL-FR-03**: Reference evaluation shall compute both exact analytical derivatives and independent central finite-difference cross-checks over a bounded declarative AST using pure Python stdlib without `eval()`.
- **GRADQUAL-FR-04**: Gradient execution shall reuse `UlvoStructuredNumericalAdapter` and support both structured protocol v1.0 `"differentiate"` and `python_callable` bindings.
- **GRADQUAL-FR-05**: Evaluator shall enforce complete mandatory case coverage, approved `plan.seed` authority, finite non-boolean scalar outputs, oversized-integer safety, and target self-report rejection.
- **GRADQUAL-FR-06**: `validate_binding_contract` shall handle any malformed JSON type without raising `TypeError`.
- **GRADQUAL-FR-07**: `python_callable_bridge` shall reject external top-level modules pre-import via `find_spec` and distinguish callable `signature_mismatch` from domain-input `ValueError` rejections.
- **GRADQUAL-FR-08**: Every qualification run shall persist full provenance (`plan_id`, `catalog_version`, `catalog_hash`, `profile_versions`, `seed`, `protocol_version`, `binding_summary`, `bridge_version`, `bridge_hash`, `resolved_requirements`).
