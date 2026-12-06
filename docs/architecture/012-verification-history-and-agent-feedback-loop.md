# 012 — Verification History, Comparison, Targeted Retests, and Agent Feedback Loop

## 1. Objective

UTAVO Phase 9 evolves the UTAVO Agent Gateway (UAG) into an independent, deterministic verification feedback loop:

`Implement -> Full Verify -> Inspect Classified Failures -> Repair -> Targeted Retest -> Full Verify -> Compare -> Receipt`

UTAVO retains independent authority over requirements, evidence, comparability, and verdicts. No LLM dependency is introduced into verification, comparison, or failure triage.

## 2. Agent Gateway Hardening (Phase 9 Fixes)

1. **Genuinely Bounded Evidence Retrieval (`get_evidence`)**:
   - Replaced whole-file `Path.read_bytes()` with `stat().st_size` + `open(path, "rb")` + `seek(offset)` + `read(max_bytes)`.
   - Preserves artifact ID validation, run-directory containment (`_is_within_dir`), `offset >= 0`, `max_bytes in [1, 65536]`, `truncated`, `next_offset`, and structured errors on missing files or OS read errors.
2. **Lossless Evidence Pagination (`encoding="utf-8" | "base64"`)**:
   - Default `utf-8` mode returns `content`, `chunk_sha256`, `lossless: false`, and `boundary_warning: true` if replacement characters (`U+FFFD`) indicate a split multibyte UTF-8 sequence.
   - Explicit `base64` mode returns `content_base64`, `chunk_sha256`, `text_preview`, and `lossless: true`. Concatenating decoded `content_base64` across consecutive chunks reconstructs the exact original byte stream losslessly.
3. **Accurate Failure Classification (`get_failures`)**:
   - Excludes `RequirementVerdict.NOT_APPLICABLE` from failures and reports `not_applicable_excluded` separately.
   - Classifies each failure into `requirement_failure`, `execution_error`, `blocked_prerequisite`, `unsupported_requirement`, `unexecuted_requirement`, `l4_test_failure`, or `l4_run_level_failure`.
   - Emits `l4_run_failure` whenever an L4 `TestRun` ends with `failed`, `error`, `blocked`, or `no_tests` without producing individual failed test items (e.g., runner crash or missing JUnit XML).
4. **Deterministic Failure Pagination**:
   - Supports `offset` (`>= 0`) and `limit` (`[1, 200]`) over a deterministically sorted failure list, returning `has_more` and `next_offset`.

## 3. Historical Comparison Architecture (`ComparisonService`)

- **Shared Persistence**: Reads existing `qualification_runs`, `test_runs`, and `verification_runs` tables directly from SQLite (no separate history DB).
- **Qualification Comparison (`compare_qualification_runs`)**:
  - Compares requirements by stable `requirement_id`, checking `requirement_version`, `adapter_type`, and `seed`.
  - Classifies per-requirement transitions into `passed_to_failed`, `failed_to_passed`, `unchanged_pass`, `unchanged_failure`, `newly_applicable`, `removed_requirement`, `blocked_or_unsupported_transition`, and `execution_error_transition`.
- **Comparability Semantics**:
  - Distinguishes four categories of findings:
    1. `expected_product_revision` (Git commit / working tree changes — expected during repair/regression analysis; yields `comparable_with_revision_change`, NOT rejection).
    2. `verification_criteria_change` (different product, catalog version/hash, profiles/versions, seed, capabilities, policy, or selected L4 suites).
    3. `runtime_or_env_change` (binding identity, bridge version/hash, adapter, Python version, ULVO version, environment ID, specification hash).
    4. `insufficient_provenance` (missing `QualificationProvenance`).
  - Explicitly partitions `comparable_requirement_ids` vs `incomparable_requirement_ids` when runs are `partially_comparable`.
- **Consolidated Verification Comparison (`compare_consolidated_runs`)**:
  - Combines qualification comparison with existing `TestingService.compare_runs` per matched L4 `suite_id`, reporting overall/qualification/L4 verdict transitions, changed selected suites, newly failed/repaired requirements and L4 tests, and blocked/incomparable items.

## 4. Targeted Retest Planning & Partial Verification Semantics

- **Retest Planning (`resolve_retest_plan`)**:
  - Selects failed requirements/suites from a source verification run (or explicit `requirement_ids` / `suite_ids`), automatically computes **mandatory prerequisite closure** (`prerequisite_closure_ids`) from the central catalog plan, and computes `untested_requirement_ids`.
  - Binds all material inputs (source run, catalog identity, profiles, classification, binding, effective/untested requirement sets, selected suites, policy, seed) into a deterministic SHA-256 `retest_plan_id`.
- **Partial Execution (`execute_retest`) & Separate Persistence (`retest_runs`)**:
  - Persists targeted retests in the additive `retest_runs` table and tags underlying `QualificationRun` records with `run_kind="targeted_retest"`.
  - Emits `PartialVerificationVerdict` values only (`targeted_passed_full_verification_required`, `targeted_failed`, `targeted_blocked`, `targeted_error`). A targeted retest can **never** produce `accepted` or `qualified`.
  - `get_verification_status` reports `product_accepted: false` and `full_verification_required: true` whenever the latest activity is a targeted retest or current source differs from the latest accepted full verification.

## 5. Approval & Concurrency Guarantees (Honest Boundaries)

- `TestingService.execute_suite` accepts an optional `expected_snapshot` and verifies `(target_path, approved, definition_id, adapter, version)` directly on the loaded `ProjectSuite` and `TestDefinition` objects immediately before invoking the adapter, closing the reload window between `VerificationService` and `TestingService`.
- **Explicit Limitation**: Local SQLite checks do not constitute distributed locking and cannot prevent external processes from mutating target source files on disk while a subprocess is running.

## 6. Supported vs. Unsupported Capabilities

- **Supported**: Bounded seek/read evidence, lossless Base64 pagination, classified & paginated failures, qualification/consolidated/L4 run comparison, targeted retest planning & execution with mandatory prerequisite closure, partial-vs-full status tracking, deterministic next-action hints.
- **Not Implemented (Out of Scope)**: MCP server transport, automated code repair, AI-generated acceptance criteria, cross-revision evidence merging into full acceptance, distributed workers, or arbitrary shell execution.
