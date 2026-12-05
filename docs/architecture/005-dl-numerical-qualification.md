# 005: Centralized Deep Learning Numerical Qualification (Phase 2)

## 1. Field-Centric Qualification vs. Project-Specific Testing
- **Field-centric qualification (L0–L3):** UTAVO maintains a centralized, versioned catalog of domain, product-category, and capability requirements. A product registering as `deep_learning.tensor_computation_library` is evaluated against centrally owned reference inputs, expected outputs, tolerances, and acceptance criteria — independently of the project's own test suite.
- **Project-specific testing (L4):** Project-owned `pytest` suites remain separate (`TestDefinition`, `ProjectSuite`, `TestRun`, JUnit XML) and are preserved untouched.
- **Product category vs. testing mechanism:** A tensor computation library is classified under domain `deep_learning` and category `deep_learning.tensor_computation_library`. Even though its verification adapter exchanges structured JSON over a subprocess interface inside ULVO, it does **not** inherit `software.cli_application` requirements, and a CLI application does **not** inherit `dl.tensor.*` requirements.

## 2. Deep Learning Domain Taxonomy
- **Implemented in Phase 2:**
  - Domain: `deep_learning`
  - Category / Profile: `deep_learning.tensor_computation_library` (`v1.0.0`, packaged at `src/utavo/catalog/data/deep_learning_tensor.json`)
  - Capability (fail-closed unsupported demonstration): `dl.gpu_acceleration` -> `dl.tensor.gpu_execution_contract` (`adapter_type="ulvo_gpu"`)
- **Planned (NOT implemented in Phase 2):**
  - `deep_learning.inference_engine` (forward-pass graph/model execution, batching, determinism)
  - `deep_learning.training_framework` (autodiff/gradient verification, optimizer step invariants)
  - `deep_learning.trained_classifier` (label/probability simplex invariants, calibration/evaluation packs)

## 3. Tensor Computation Library Requirement Pack (v1.0.0)
All mandatory requirements are executable and independently evaluated (zero placeholder pass-throughs):
| Requirement ID | Level | Check Kind | Mandatory | Acceptance Criteria |
|---|---|---|---|---|
| `universal.ulvo_runtime_resolvable` | L0 | `ulvo.runtime_resolve` | Yes | ULVO resolves target environment without system-Python fallback (`adapter_type="ulvo_runtime"`). |
| `deep_learning.project_root_valid` | L1 | `dl.root_exists` | Yes | Target project root exists and is a readable directory. |
| `dl.tensor.shape_correctness` | L2 | `dl.tensor.shape_correctness` | Yes | Rectangular 2D nested numeric arrays match expected shapes across deterministic and seeded cases. |
| `dl.tensor.elementwise_add` | L2 | `dl.tensor.elementwise_add` | Yes | Observed sums match stdlib reference within `atol=1e-6, rtol=1e-5`. |
| `dl.tensor.elementwise_multiply` | L2 | `dl.tensor.elementwise_multiply` | Yes | Observed products match stdlib reference within `atol=1e-6, rtol=1e-5`. |
| `dl.tensor.matmul` | L2 | `dl.tensor.matmul` | Yes | Observed 2D matrix products match stdlib reference across square, rectangular, zero, negative, and seeded cases within `atol=1e-6, rtol=1e-5`. |
| `dl.tensor.finite_output` | L2 | `dl.tensor.finite_output` | Yes | All observed outputs are finite non-boolean numeric values (no `NaN`, `+Inf`, `-Inf`). |
| `dl.tensor.repeatability` | L2 | `dl.tensor.repeatability` | Yes | Two independent invocations on identical seeded inputs match reference and each other within tolerance. |
| `dl.tensor.invalid_shape_rejection` | L2 | `dl.tensor.invalid_shape_rejection` | Yes | Incompatible shapes return structured protocol v1.0 `status="error"` (`error.code`, `error.message`) without crash tracebacks. |
| `dl.tensor.gpu_execution_contract` | L3 | `dl.tensor.gpu_execution` | Capability (`dl.gpu_acceleration`) | Fail-closed `UNSUPPORTED` -> `BLOCKED` until a GPU adapter exists. |

## 4. Structured Target Verification Protocol (`v1.0`)
Language-independent JSON-over-stdio protocol executed inside the target's ULVO environment (`shell=False`):
- **Request (UTAVO -> target stdin):**
  ```json
  {
    "protocol_version": "1.0",
    "case_id": "matmul-det-square-001",
    "operation": "matmul",
    "inputs": {"a": [[1.0, 2.0], [3.0, 4.0]], "b": [[5.0, 6.0], [7.0, 8.0]]}
  }
  ```
- **Success response (target stdout -> UTAVO):**
  ```json
  {
    "protocol_version": "1.0",
    "case_id": "matmul-det-square-001",
    "status": "ok",
    "output": [[19.0, 22.0], [43.0, 50.0]]
  }
  ```
- **Structured rejection response (incompatible shapes):**
  ```json
  {
    "protocol_version": "1.0",
    "case_id": "invalid-matmul-shape-001",
    "status": "error",
    "error": {"code": "shape_mismatch", "message": "Incompatible dimensions (2, 3) and (2, 2)"}
  }
  ```
- **Trust rules:** Target-supplied `passed`, `verdict`, `expected_output`, `tolerance`, `atol`, or `rtol` fields are ignored. Success responses MUST include explicit `"status": "ok"`, `"output"`, and process exit code `0`. Structured rejection responses MUST include `"status": "error"`, non-empty `error.code` and `error.message`, no `"output"`, and process exit code in `{0, 2}`. Missing mandatory reference cases, duplicate/unexpected `case_id`s, substituted inputs, oversized integers (`10**400`), malformed JSON, `protocol_version` mismatch, `case_id` mismatch, non-finite values, boolean elements, or crash tracebacks fail closed.

## 5. Reference-Case Generation & Independent Evaluation
- `src/utavo/execution/dl_numerical_reference.py` uses Python stdlib (`math`, `random`, `json`) exclusively — zero PyTorch, TensorFlow, NumPy, or target imports inside UTAVO.
- Each requirement runs deterministic edge cases (square, rectangular, zeros, negatives, mixed floats, incompatible shapes) plus seeded random matrices (`DEFAULT_SEED=20260412`, recorded in every receipt so cases are reproducible).
- Acceptance tolerances (`DEFAULT_ATOL=1e-6`, `DEFAULT_RTOL=1e-5`) are centrally owned by UTAVO.

## 6. Approval Binding, Process-Tree Cleanup & Honest Limitations
- **Mandatory plan-ID approval binding:** Approved execution (`--approve`) requires `--plan-id <sha256>` matching the current resolved `QualificationPlan.plan_id`. Missing or stale plan IDs block execution with zero target commands run.
- **Bounded timeout process-tree cleanup:** `ulvo_runner.terminate_process_tree()` terminates `proc.pid` and its descendants (`taskkill /PID <pid> /T /F` on Windows; `os.killpg(SIGKILL)` on POSIX) without affecting unrelated processes.
- **Honest limitations:** Passing a finite numerical test set does **not** prove universal mathematical correctness across all inputs or hardware. ULVO provides runtime/dependency isolation, **not** OS-level security sandboxing. UTAVO qualification is observed evidence against a versioned catalog profile, not external industry certification.

## 7. SRS — Phase 2 Deep Learning Numerical Qualification
| ID | Functional Requirement | Acceptance Criteria |
|---|---|---|
| `DLQUAL-FR-01` | Coexist multiple packaged catalog JSON resources in one central catalog. | Built wheel includes both `cli_application.json` and `deep_learning_tensor.json`; `load_default_catalog()` validates uniqueness and SHA-256 provenance. |
| `DLQUAL-FR-02` | Enforce domain/category separation between CLI and DL profiles. | CLI targets receive zero `dl.tensor.*` requirements; tensor libraries receive zero `cli.*` requirements. |
| `DLQUAL-FR-03` | Bind every approved qualification run to an explicit current `plan_id`. | Unapproved, missing `--plan-id`, and stale `--plan-id` runs all block with zero target invocations. |
| `DLQUAL-FR-04` | Clean up timed-out target child/descendant process trees cleanly. | Timed-out fixture spawning a child process yields `ERROR` and leaves child PID dead (verified via OS liveness check). |
| `DLQUAL-FR-05` | Exchange structured protocol v1.0 JSON requests/responses through ULVO without trusting self-reported verdicts. | `passed=true` without valid `output`, malformed JSON, version/case mismatch, or ULVO-envelope spoofing all fail closed. |
| `DLQUAL-FR-06` | Evaluate numerical outputs independently using stdlib reference math and central tolerances. | Correct positive implementations qualify; wrong numerical values, wrong shapes, and hardcoded-example implementations fail with recorded `max_abs_diff`. |
| `DLQUAL-FR-07` | Record reproducible seeded case provenance and numerical discrepancies in SQLite and receipts. | Saved runs retain `protocol_version`, `seed`, `inputs`, `expected_output`, `observed_output`, `atol`, `rtol`, `max_abs_diff`, and raw evidence paths across later classification changes. |
