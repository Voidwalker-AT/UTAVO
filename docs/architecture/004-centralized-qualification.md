# 004: Centralized Domain and Product Qualification

## 1. Revised Product Vision
UTAVO (Universal Test and Verification Orchestrator) is a centralized testing and independent qualification module. Rather than acting only as a runner for project-specific tests, UTAVO maintains a versioned central catalog of reusable verification requirements organized across five conceptual levels:

- **L0 — Universal Requirements:** Baseline invariants applicable to all registered products (e.g., `universal.ulvo_runtime_resolvable`).
- **L1 — Technical Domain Requirements:** Domain-wide invariants selected from declared domains (e.g., `software.project_root_valid` for domain `software`).
- **L2 — Product-Category Requirements:** Fundamental invariants for a product category (e.g., `software.cli_application`). Mandatory L2 requirements cannot be bypassed by omitting capability declarations.
- **L3 — Capability-Specific Requirements:** Requirements activated only when a product advertises a capability (e.g., `cli.machine_readable_output` -> `cli.json_output_valid`).
- **L4 — Project-Specific Requirements:** Existing project-owned `TestDefinition` and `ProjectSuite` workflows executed through `UlvoPytestAdapter`, preserved untouched.

## 2. Responsibility Boundary: UTAVO vs. ULVO
- **UTAVO owns:** Central catalog, qualification profiles, product classifications, applicability resolution, fixed safe execution adapters, raw evidence capture, verdicts, and run history/comparisons.
- **ULVO owns:** Environments, runtimes, compilers, SDKs, dependency management, and `.ulvo/manifest.toml` resolution.
- **Fail-closed rule:** Deterministic qualification never requires an LLM and never silently falls back to system Python when ULVO or `.ulvo/manifest.toml` is missing.

## 3. Versioned Central Catalog Storage (Trade-off Analysis)
Two storage options were evaluated:
1. *SQLite-only catalog tables:* Mutable per-install state that requires explicit seeding on fresh databases and weakens Git-tracked immutability.
2. *Packaged declarative JSON resources (`utavo.catalog.data/*.json`) + SQLite for classifications and receipts (Chosen):* Zero additional dependencies (Python stdlib `json` + `importlib.resources`), packaged directly into the UTAVO wheel, immutable per release, and hashed with SHA-256 (`catalog_version` + `catalog_hash`) on every `QualificationPlan` and `QualificationRun`.

## 4. Requirement vs. Execution Adapter Separation
Each `VerificationRequirement` describes *what* is verified (`check_kind`, `acceptance_criteria`, `level`, `mandatory`, `conflicts_with`) independently of *how* a specific ecosystem executes it (`adapter_type`). Future domain adapters (such as deep learning inference/training adapters) can implement new `adapter_type` handlers without altering catalog requirement definitions or the applicability resolver.

## 5. Deterministic Applicability Resolution
`resolve_qualification_plan(catalog, classification)`:
- Fails clearly (`CatalogError`) on unknown profile IDs or broken catalog references.
- Selects L0 universal requirements, L1 domain requirements, L2 product-category requirements (from declared categories or profiles), and L3 capability requirements (only when advertised).
- Deduplicates repeated selections deterministically (mandatory overrides optional).
- Explicitly records both `applicable_requirements` and `non_applicable_requirements` with human-readable reasons.
- Surfaces `conflicts_with` collisions explicitly in `plan.conflicts` and blocks execution rather than silently ignoring them.

## 6. First Functional Profile: `software.cli_application` (v1.0.0)
Mandatory requirements:
- `universal.ulvo_runtime_resolvable` (L0)
- `software.project_root_valid` (L1)
- `cli.entrypoint_available` (L2)
- `cli.benign_invocation_succeeds` (L2)
- `cli.help_documented` (L2)
- `cli.invalid_invocation_nonzero` (L2)

Capability-gated requirements:
- `cli.machine_readable_output` -> `cli.json_output_valid` (L3, adapter `ulvo_cli`)
- `cli.interactive_tty` -> `cli.interactive_tty_protocol` (L3, adapter `ulvo_pty`, intentionally unimplemented in Phase 1 to verify unsupported-mechanism handling)

The profile does **not** assume `--version`, `--help`, or `--json` flags; each product declares its own `entrypoint`, `benign_args`, `help_args`, `invalid_args`, and optional `json_args` in its classification contract. All arguments are validated against strict safe-token rules and executed with `shell=False` through ULVO.

## 7. Qualification Verdict Semantics & Evidence Separation
- Per-requirement verdicts (`RequirementVerdict`): `passed`, `failed`, `error`, `blocked`, `unsupported`, `not_applicable`, `not_executed`.
- Aggregate verdicts (`QualificationVerdict`): `qualified`, `not_qualified`, `blocked`, `error`.
- **Strict aggregation rule:** A run is `qualified` **only** when there are zero conflicts, at least one mandatory requirement was evaluated, and every mandatory requirement is `passed`. Any mandatory `failed` yields `not_qualified`; any mandatory `blocked`, `unsupported`, or `not_executed` yields `blocked`; any mandatory `error` yields `error`.
- **Evidence separation:** Qualification receipts are persisted in `qualification_runs` (`run_kind="qualification"`) with per-requirement evidence under `evidence/qualification/<run_id>/`, separate from L4 `test_runs` (`evidence/<run_id>/junit.xml`). Qualification reflects observed evidence against the declared profile version and is not a claim of complete product correctness or external certification.

## 8. Qualification Trust Model (Phase 1B Hardening)
To prevent qualification from collapsing into self-attestation, UTAVO enforces a strict seven-part trust boundary:

1. **What the target product declares:** Its product classification (`domains`, `categories`, `capabilities`, `profile_ids`) and a minimal invocation contract (`entrypoint`, `benign_args`, `help_args`, `invalid_args`, optional `json_args`).
2. **What UTAVO decides centrally:** Catalog validity, strict rejection of unknown domains/categories/capabilities/profiles or empty classifications, deterministic applicability resolution across L0–L3, deterministic `plan_id` (SHA-256 of meaningful execution inputs), contract sanity checks (e.g., rejecting `benign_args == invalid_args`), and all final acceptance criteria and verdict aggregation.
3. **What ULVO controls:** Provisioning and resolving the target project's isolated runtime environment from `.ulvo/manifest.toml` (Python executable, virtual environment directory, and dependencies). UTAVO strips outer `VIRTUAL_ENV`, `PYTHONPATH`, `PYTHONHOME`, `CONDA_PREFIX`, and outer `ULVO\vault\environments` `PATH` entries in production so nested ULVO invocations never inherit UTAVO's own environment.
4. **What the execution adapter observes:** Raw execution facts only (`QualificationObservation`): exact `command_argv`, OS/effective `exit_code`, duration, `stdout.log`/`stderr.log`/`ulvo_meta.json` paths, `timed_out`, `launch_error`, and bounded entrypoint resolution metadata (`resolved_entrypoint`, `within_ulvo_env`).
5. **What the central evaluator decides:** `utavo.execution.qualification_evaluator.evaluate_observation` independently evaluates each `QualificationObservation` against centrally maintained acceptance rules (prerequisite gating, structured help verification, crash-traceback rejection on invalid invocations, bounded ULVO entrypoint containment, syntactic JSON parsing) and aggregates `QualificationVerdict`. Target products never assign their own verdict or supply acceptance logic.
6. **What `qualified` means:** Every mandatory requirement in the resolved profile version passed against observed evidence inside the target's ULVO environment with zero conflicts and zero contract issues.
7. **What `qualified` does NOT mean:** It does **not** certify complete functional correctness, semantic business logic, security/sandbox safety, or production readiness beyond the declared profile version and catalog hash.

## 9. False-Positive Hardening & Honest Profile-Scope Limitations
Phase 1B separates confirmed trust defects (fixed) from honest profile-scope limitations (explicitly documented):

- **Fixed false positives:**
  - *Broken entrypoint masking `cli.invalid_invocation_nonzero`:* Downstream CLI checks are now prerequisite-gated on `cli.entrypoint_available`; if entrypoint resolution fails, downstream checks are `BLOCKED` instead of falsely passing with exit code 1.
  - *Crash-as-rejection:* `cli.invalid_invocation_nonzero` now fails when stdout/stderr contains Python crash/import markers (`Traceback (most recent call last):`, `SyntaxError:`, `ImportError:`, `ModuleNotFoundError:`, `Segmentation fault`).
  - *Arbitrary-text help:* `cli.help_documented` now requires recognizable usage/help structure (help keywords, CLI flags, or multi-line structured entries) rather than any 10-character string.
  - *Identical benign/invalid args:* `resolve_qualification_plan` surfaces `benign_args == invalid_args` in `plan.contract_issues` and blocks execution.
  - *Unbounded `shutil.which` & ULVO envelope spoofing:* Console-script entrypoints must resolve strictly inside the target's ULVO environment directory; a parsed JSON envelope can never override a non-zero OS exit code to `0`.
- **Honest profile-scope limitations (generic `software.cli_application`):**
  - `cli.json_output_valid` asserts syntactic JSON validity (`json.loads`), not product-specific semantic schema.
  - `cli.benign_invocation_succeeds` asserts exit `0` with non-empty output, not internal side effects or business logic.
  - Recorded `source_identity` captures Git HEAD SHA + working-tree dirty state (or `non_git_directory` with `git_head=None` for non-Git directories); it does not cryptographically prove every untracked/unstaged byte remained unchanged.

## 10. Execution Policy & Security Isolation Limitations
- **Enforced execution controls:** Fixed safe `argv` vectors (`shell=False`), strict forbidden-character and path-traversal rejection, mandatory approval bound to the current `plan_id` (`--approve --plan-id <sha256>`; missing or stale plan IDs block execution with zero target invocations), bounded per-invocation timeout (`--timeout`, default 30s) with targeted process-tree termination (`taskkill /PID <pid> /T /F` on Windows; `os.killpg` on POSIX), and production ULVO environment scrubbing.
- **Explicit non-sandbox disclosure:** ULVO provides **runtime and dependency isolation**, not OS-level security sandboxing. On Windows (and standard local hosts), target processes executed during qualification are **not** isolated from host filesystem access, network access, child subprocess creation, or inherited non-Python environment variables/secrets. Qualification must only be approved for trusted or appropriately isolated targets.

## 11. Future Domain Adapter Contract (Deep Learning Preparation)
Before introducing deep learning qualification profiles, domain adapters must follow the Phase 1B observation/evaluation split:
- **Adapter boundary:** A future `ulvo_dl_inference` adapter runs inside the target's ULVO environment, loads a target-declared inference entrypoint contract (e.g., module/function accepting tensor inputs), executes **UTAVO-supplied** deterministic test inputs (e.g., fixed small matrix multiplication or reference forward-pass tensors), and emits a structured `QualificationObservation` containing raw numerical outputs, shapes, dtypes, NaN/Inf flags, and timings.
- **Central evaluator boundary:** UTAVO's central evaluator independently compares observed outputs against centrally owned reference values and numerical tolerances (e.g., `max_abs_diff <= atol + rtol * |ref|`, finite values, exact output shape), ensuring the target inference engine cannot self-grade or substitute its own expected outputs.

## 12. SRS — Phase 1 & Phase 1B Qualification Subsystem
| ID | Functional Requirement | Acceptance Criteria |
|---|---|---|
| `QUAL-FR-01` | Load versioned packaged central catalog with SHA-256 provenance. | `load_default_catalog()` works from an isolated wheel install and rejects duplicate IDs or broken references. |
| `QUAL-FR-02` | Store product domains, categories, capabilities, profiles, and CLI contract in SQLite. | Additive tables `project_classifications` and `qualification_runs` preserve all existing/legacy tables and UUIDs. |
| `QUAL-FR-03` | Resolve applicable requirements deterministically across L0-L3. | Identical inputs yield identical ordered plans; non-applicable requirements carry explicit reasons. |
| `QUAL-FR-04` | Enforce mandatory L2 product-category requirements. | Omitting capabilities never bypasses mandatory L2 requirements. |
| `QUAL-FR-05` | Deduplicate requirements and surface conflicts. | Duplicate selections keep mandatory precedence; conflicting selections populate `plan.conflicts` and block execution. |
| `QUAL-FR-06` | Require explicit plan inspection and approval prior to execution. | Unapproved execution runs zero target commands and records `QualificationVerdict.BLOCKED`. |
| `QUAL-FR-07` | Execute `software.cli_application` strictly through ULVO with fixed safe argv. | Shell metacharacters/path escapes are rejected; missing ULVO or `.ulvo/manifest.toml` blocks without system-Python fallback. |
| `QUAL-FR-08` | Handle unsupported adapters fail-closed. | Advertising `cli.interactive_tty` produces `RequirementVerdict.UNSUPPORTED` and `QualificationVerdict.BLOCKED`. |
| `QUAL-FR-09` | Persist raw per-requirement evidence and immutable receipts. | `stdout.log`, `stderr.log`, `ulvo_meta.json`, and `qualification_receipt.json` are written under UTAVO-owned `evidence/qualification/<run_id>/`. |
| `QUAL-FR-10` | Provide minimal CLI inspection, planning, execution, and review commands. | `utavo qualify {catalog,profiles,classify,plan,run,list,show}` work end-to-end from an installed wheel outside the checkout. |
| `QUAL-FR-11` | Reject unknown domains, categories, capabilities, profiles, empty classifications, and mismatched profile/category declarations. | `classify_project` and `resolve_qualification_plan` fail clearly with `CatalogError`; `plan` surfaces missing contract fields and invalid contracts (`benign_args == invalid_args`). |
| `QUAL-FR-12` | Bind execution approval to deterministic `plan_id`. | `QualificationPlan.plan_id` is stable across identical inputs and changes on meaningful input changes; `--plan-id` mismatch blocks execution. |
| `QUAL-FR-13` | Separate observation collection from central acceptance evaluation. | `UlvoCliQualificationAdapter` collects `QualificationObservation` records; `qualification_evaluator.evaluate_observation` assigns all verdicts and blocks false positives. |
| `QUAL-FR-14` | Preserve immutable historical provenance across classification changes and additive DB migrations. | `QualificationRun` snapshots `plan_id`, `provenance` (`project_root`, `source_identity`, `classification`, `profile_versions`, `qualification_scope`), and `observations`; pre-Phase-1B SQLite DBs migrate idempotently via `ALTER TABLE`. |
| `QUAL-FR-15` | Enforce production ULVO environment scrubbing, bounded entrypoint containment, and execution timeouts. | Nested ULVO runs resolve target ULVO environments without test-side PATH workarounds; console scripts outside target ULVO env fail; hanging targets terminate cleanly with `ERROR`. |

## 13. Known Limitations
- Only one executable qualification adapter (`ulvo_cli`) and one product-category profile (`software.cli_application`) are implemented.
- No deep learning adapters, security packs, PTY adapters, OS security sandboxing, remote catalog sync, plugins, dashboard, or MCP server are implemented.
- Qualification runs do not yet have a dedicated `qualify compare` command (run-to-run comparison currently applies to L4 `TestRun` records).
