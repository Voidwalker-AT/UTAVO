# 006: Centralized Deep Learning Inference Qualification (Phase 3)

## 1. Bounded Profile Scope (`deep_learning.inference_engine` v1.0.0)
- **Implemented scope:** CPU-based deterministic forward inference for small, explicitly specified sequential dense neural networks (`type: "dense"`, activations `"identity"` and `"relu"`), executed inside the target's ULVO-managed environment via UTAVO structured verification protocol v1.0.
- **Category isolation:** A product classified as `deep_learning.inference_engine` receives L0 `universal.ulvo_runtime_resolvable`, L1 `deep_learning.project_root_valid`, and L2 `dl.inference.*` requirements. It does **not** automatically inherit `dl.tensor.*` or `software.cli_application` requirements.
- **Planned (NOT implemented in Phase 3):** Convolutional/attention/recurrent graph operators, ONNX/PyTorch/TensorFlow runtimes, GPU/CUDA execution, training/backpropagation/gradient checks, and performance benchmarking.

## 2. Centralized Inference Requirements (v1.0.0)
All 9 mandatory L2 requirements have executable, independent stdlib evaluation logic:
| Requirement ID | Check Kind | What It Verifies |
|---|---|---|
| `dl.inference.forward_correctness` | `dl.inference.forward_correctness` | Hand-calculated single-layer, 2-layer sequential (`relu -> identity`), zero/negative, and seeded dense forward passes within `atol=1e-6, rtol=1e-5`. |
| `dl.inference.output_shape` | `dl.inference.output_shape` | Rectangular `[batch_size, out_features]` output shape across non-square weight matrices and varying dimensions. |
| `dl.inference.activation_correctness` | `dl.inference.activation_correctness` | `relu` zeroes negative pre-activations while `identity` preserves negative pre-activations. |
| `dl.inference.batch_consistency` | `dl.inference.batch_consistency` | Multi-sample batch rows match independent single-sample forward passes without batch dropping or cross-sample leakage. |
| `dl.inference.parameter_sensitivity` | `dl.inference.parameter_sensitivity` | Changing weights or biases on the same input matches perturbed references and changes observed output. |
| `dl.inference.input_sensitivity` | `dl.inference.input_sensitivity` | Changing inputs on the same model matches distinct references and changes observed output. |
| `dl.inference.finite_output` | `dl.inference.finite_output` | All observed outputs are finite non-boolean numeric values (oversized ints like `10**400`, `NaN`, and `Inf` fail cleanly without `OverflowError`). |
| `dl.inference.repeatability` | `dl.inference.repeatability` | Two distinct invocations on identical seeded multi-layer networks match reference and each other within tolerance. |
| `dl.inference.invalid_input_rejection` | `dl.inference.invalid_input_rejection` | Incompatible input feature dimension or mismatched bias length returns protocol v1.0 `status="error"` with `error.code`, `error.message`, no `output`, and exit code in `{0, 2}`. |

## 3. Structured Model Specification & Orientation Convention (Protocol v1.0)
- **Request (`operation: "forward"`):**
  ```json
  {
    "protocol_version": "1.0",
    "case_id": "inf-fwd-hand-001",
    "operation": "forward",
    "model": {
      "layers": [
        {
          "type": "dense",
          "weights": [[1.0, 2.0], [-1.0, 1.0]],
          "bias": [1.0, -2.0],
          "activation": "relu"
        }
      ]
    },
    "inputs": {
      "x": [[2.0, 3.0]]
    }
  }
  ```
- **Orientation convention:** `inputs["x"]` has shape `[batch_size, in_features]`. Each dense layer has `weights` $W$ of shape `[out_features, in_features]` and `bias` $b$ of length `out_features`, computing $y_{n,j} = \text{act}\left(b_j + \sum_{k=0}^{\text{in}-1} W_{j,k} x_{n,k}\right)$ (equivalently $\text{act}(X W^T + b)$). For $W=[[1,2],[-1,1]]$, $x=[[2,3]]$, $b=[1,-2]$, $W x + b = [[9,-1]]$ and $\text{ReLU}(W x + b) = [[9, 0]]$.
- **Strict status & process-exit contract:**
  - Success responses MUST include `"status": "ok"`, `"output"`, no `"error"`, and OS exit code `0`.
  - Structured rejection responses MUST include `"status": "error"`, non-empty `"error": {"code": ..., "message": ...}`, no `"output"`, and OS exit code in `{0, 2}`. Arbitrary non-zero exit codes (e.g., `99`), crashes, timeouts, and launch errors fail closed.

## 4. Complete Reference-Case Coverage & Seed Provenance
- **Complete coverage enforcement:** `evaluate_dl_case_observations()` independently regenerates the mandatory case set from `(check_kind, seed)` and rejects missing mandatory cases, duplicate `case_id`s, unexpected `case_id`s, or substituted `operation`/`inputs`/`model` payloads.
- **Seed provenance:** `utavo qualify plan` supports both the deterministic default seed (`20260412`) and explicit `--seed <int>` or fresh `--random-seed`. The chosen seed is bound into `QualificationPlan.plan_id` and recorded in `QualificationProvenance.seed` and per-case evidence. A per-run seed improves unpredictability for casual hardcoding while preserving exact reproducibility from receipts, though it does not constitute cryptographic anti-cheat against a hostile target.

## 5. Four-Tier Testing & Catalog Self-Verification Distinction
1. **UTAVO engine tests:** Unit/integration tests verifying loader, resolver, approval binding, SQLite persistence, and ULVO runner mechanics.
2. **Central catalog self-verification tests:** Tests in `tests/unit/test_dl_inference_and_self_verification.py` verifying that every tensor and inference requirement passes on a conforming observation set and **fails** on a deliberately defective observation matching the defect it claims to detect.
3. **External product qualification runs:** Real ULVO-executed qualification of independent products (positive and deliberately defective fixtures) producing immutable receipts.
4. **L4 project-specific tests:** Project-owned `pytest` suites executed via `UlvoPytestAdapter`.

## 6. SRS — Phase 3 Deep Learning Inference Qualification
| ID | Functional Requirement | Acceptance Criteria |
|---|---|---|
| `INFQUAL-FR-01` | Enforce complete reference-case coverage in the central evaluator. | Missing mandatory cases, duplicate/unexpected `case_id`s, or substituted inputs/models fail evaluation. |
| `INFQUAL-FR-02` | Handle oversized numeric values without crashing the evaluator. | `validate_tensor_2d([[10**400]])` and `[[-10**400]]` return controlled invalid results without `OverflowError`. |
| `INFQUAL-FR-03` | Enforce strict protocol v1.0 `status` and process-exit contract. | Missing `status` on success fails; structured rejection allows only exit codes `{0, 2}` (exit `99` fails). |
| `INFQUAL-FR-04` | Coexist `deep_learning.inference_engine` with CLI and tensor profiles in one central catalog. | Built wheel packages all 3 catalog JSON files; inference profile receives zero `dl.tensor.*` or `cli.*` requirements. |
| `INFQUAL-FR-05` | Independently evaluate sequential dense networks (`dense`, `identity`, `relu`) using stdlib reference math. | Hand-calculated, multi-layer, batched, sensitivity, repeatability, and invalid-input cases are evaluated independently with `atol=1e-6, rtol=1e-5`. |
| `INFQUAL-FR-06` | Reject deliberately defective inference engines (wrong orientation, missing bias, missing activation, constant output, broken batching, self-reported `passed=true`). | All 6 negative fixtures produce `NOT_QUALIFIED`; 2 independent positive fixtures produce `QUALIFIED`. |
| `INFQUAL-FR-07` | Bind verification seed into `plan_id` and historical provenance. | Explicit `--seed` or `--random-seed` changes `plan_id`, binds approval, and is preserved in `QualificationRun.provenance`. |
| `INFQUAL-FR-08` | Maintain catalog self-verification tests for all tensor and inference requirements. | Each requirement has verified conforming-pass and defective-fail test coverage. |
