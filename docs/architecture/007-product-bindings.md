# 007: Real-Product Bindings and Interoperability (Phase 4)

## 1. Four-Layer Binding Architecture
To evaluate existing real-world products without forcing them to redesign their public interfaces around UTAVO's JSON-over-stdio protocol, Phase 4 separates four responsibilities:
1. **Central requirement** (`utavo.catalog.data/*.json`): *What* mathematical or behavioral invariant must hold (e.g., `dl.tensor.matmul`). Unchanged across product interfaces.
2. **Declarative product binding** (`ProductClassification.contract["binding"]`): *Which* existing product interface is invoked (module, callable, argument mode, expected input-error types).
3. **Execution adapter + UTAVO-owned bridge** (`UlvoStructuredNumericalAdapter` + packaged `python_callable_bridge.py`): *How* invocation occurs inside the target project's ULVO-managed environment without requiring UTAVO to be installed in the target environment.
4. **Independent evaluator** (`qualification_evaluator.py` + `dl_numerical_reference.py`): *Whether* observed results satisfy centrally owned reference outputs, tolerances, complete case coverage, and approved seed authority.

## 2. Supported vs. Planned Product Interfaces
- **Implemented in Phase 4:**
  - `python_callable` (`binding_version: "1.0"`): Ordinary Python functions or dotted class/object methods (`module` + `callable`), positional (`fn(a, b)`) or keyword (`fn(**inputs)`), executed via UTAVO's packaged stdlib bridge inside the target's ULVO environment.
  - Structured JSON-over-stdio protocol v1.0 (`entrypoint`): Preserved unchanged for conformance fixtures and language-agnostic targets.
  - CLI qualification (`software.cli_application`) and L4 project-specific `pytest` execution: Preserved unchanged.
- **Planned (NOT implemented in Phase 4):**
  - Framework-specific bindings for NumPy, PyTorch, and TensorFlow (will map tensor conversion/device placement inside dedicated bridges without duplicating central mathematical requirements).
  - Native C/C++ shared-library bindings and HTTP inference service adapters.

## 3. Declarative `python_callable` Binding Schema (v1.0)
```json
{
  "binding_type": "python_callable",
  "binding_version": "1.0",
  "operations": {
    "matmul": {"module": "ordinary_tensor", "callable": "matmul", "arg_mode": "positional"},
    "elementwise_add": {"module": "ordinary_tensor", "callable": "add", "arg_mode": "positional"},
    "elementwise_multiply": {"module": "ordinary_tensor", "callable": "multiply", "arg_mode": "positional"}
  },
  "expected_input_error_types": ["ValueError", "TypeError"]
}
```
- **Strict safety rules:** Zero `eval`, zero arbitrary Python expressions, zero shell strings. `module` and `callable` must match strict dotted-identifier patterns. Missing mandatory operations for the declared profile are surfaced in `plan.contract_issues` and block execution fail-closed.
- **Execution trust disclosure:** Importing a Python module executes module top-level code. Bindings are treated as explicitly approved target-code execution inside ULVO, never as safe passive inspection, and Python import checks are **not** OS-level security sandboxing.

## 4. UTAVO-Owned Packaged Bridge & Import Provenance
- Packaged at `src/utavo/execution/bridges/python_callable_bridge.py` (`BRIDGE_VERSION = "1.0.0"`), loaded via `importlib.resources` and hashed with SHA-256 (`bridge_hash`).
- Written to UTAVO-owned `evidence/qualification/<run_id>/_utavo_python_callable_bridge.py` and executed inside the target's ULVO environment (`ulvo run --json --keep-env <project_root> python <bridge_path>`).
- Records `resolved_module_file` and `module_origin_kind` (`project_local`, `ulvo_env_package`, `stdlib`, or `external_unexpected`). Any module resolving outside `project_root` and `sys.prefix` (`external_unexpected`) fails closed with `import_isolation_violation`.

## 5. Observation Handling & Exception Distinction
The bridge distinguishes:
- `status="ok"`: JSON-serializable numeric output returned cleanly.
- `status="error"`: Raised exception matches `expected_input_error_types` (never allowed to include `Exception`, `ImportError`, `ModuleNotFoundError`, `SyntaxError`, `NameError`, `AttributeError`, `ZeroDivisionError`, `RuntimeError`, or `OSError`). Accepted **only** on `expect_error=True` cases.
- `status="bridge_error"`: Import failures, missing/non-callable attributes, unexpected invocation exceptions, unsupported return types, or import isolation violations. **Always** fails closed — never accepted as valid invalid-input rejection.

## 6. Plan Approval & Provenance
`QualificationPlan.plan_id` hashes the normalized `binding`, `bridge_version`, `bridge_hash`, `project_root`, `profile_versions`, `seed`, and ordered requirements. Changing any module, callable, argument mode, or error-type mapping invalidates prior approval. `QualificationProvenance` persists `binding_summary`, `bridge_version`, and `bridge_hash`; per-case `details` record `bridge_meta` (including `resolved_module_file` and `module_origin_kind`).

## 7. Development Dependency Reproducibility Findings
- **Observed ULVO 1.2.0 gap:** `.ulvo/manifest.toml` (`schema_version = 1`) declares `requirements = ["pyproject.toml"]`, which installs runtime dependencies only — not `[project.optional-dependencies] dev` (`pytest`). `ulvo run --help` exposes `--vault-root` and `--config-root`, but no `--extra` or `--group` flag.
- **Reproducible disposable workflow today (without mutating global ULVO state or ULVO source):**
  1. Provision a disposable venv outside the checkout: `uv venv <disposable_venv>` and `uv pip install --python <disposable_venv>/Scripts/python.exe "<wheel_or_checkout>[dev]"` (or `pytest` + wheel), OR
  2. Use a disposable ULVO vault via `ulvo run --vault-root <disposable_vault> ...` if testing ULVO vault isolation.
  Full native dev-extra provisioning in ULVO requires a future ULVO manifest feature (`extras = ["dev"]` or `dev_requirements`) and is documented as an explicit ULVO integration gap rather than worked around by mutating shared environments.

## 8. SRS — Phase 4 Product Bindings
| ID | Functional Requirement | Acceptance Criteria |
|---|---|---|
| `BIND-FR-01` | Validate declarative `python_callable` v1.0 bindings strictly without `eval` or arbitrary code. | Unsafe module/callable strings, forbidden broad exception names, and missing mandatory operation mappings fail closed in `plan.contract_issues`. |
| `BIND-FR-02` | Bind all material binding details and bridge SHA-256 hash into `plan_id`. | Changing module, callable, arg mode, or error types invalidates prior plan approval. |
| `BIND-FR-03` | Execute target Python callables via packaged UTAVO-owned bridge inside target ULVO env. | Target libraries require zero UTAVO imports or protocol handlers; UTAVO evaluator remains outside target process. |
| `BIND-FR-04` | Enforce and record target import provenance. | `resolved_module_file` and `module_origin_kind` are recorded per case; two projects with identically named modules resolve strictly to their own paths and ULVO envs. |
| `BIND-FR-05` | Distinguish expected input-rejection exceptions from bridge/code failures. | Import errors, missing callables, `ZeroDivisionError`, and non-serializable returns emit `bridge_error` and never pass. |
| `BIND-FR-06` | Reuse central tensor catalog across both structured-protocol and `python_callable` interfaces. | Both interfaces produce identical qualification verdicts under the same central requirements and seed. |
| `BIND-FR-07` | Expose declarative binding registration in `utavo qualify classify`. | `--binding-file` and `--binding-json` work from an isolated installed wheel outside the checkout. |
| `BIND-FR-08` | Preserve existing CLI, tensor structured-protocol, inference, and L4 pytest workflows. | Full single-invocation regression suite passes with zero regressions. |
