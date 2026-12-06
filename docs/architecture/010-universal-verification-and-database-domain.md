# 010 — Universal Product Verification Pipeline and Relational Database Domain

## 1. Universal Centralized Testing Vision

UTAVO (**Universal Test and Verification Orchestrator**) is a domain-agnostic centralized testing and verification unit — not a deep learning testing framework. Deep learning was the first substantial domain used to prove independent evaluation; Phase 7 generalizes UTAVO's orchestration, adapter/evaluator dispatch, and product verification workflow across fundamentally different technical domains without duplicating registries, databases, or execution engines.

### Five-Level Verification Taxonomy

- **L0 — Universal**: Runtime and environment readiness (`universal.ulvo_runtime_resolvable`).
- **L1 — Technical Domain**: Domain-level structural readiness (e.g., `software.project_root_valid`, `deep_learning.project_root_valid`, `database.project_root_valid`).
- **L2 — Product Category**: Mandatory centralized requirements defining what a product of a declared category must satisfy.
- **L3 — Advertised Capability**: Optional capability-gated requirements activated when declared.
- **L4 — Project-Specific Verification**: Reusable specialized test definitions (`TestDefinition`) instantiated as approved product-specific suites (`ProjectSuite`). Project-specific tests never override mandatory L0–L3 qualification.

### Supported vs. Planned Technical Domains

- **Implemented & Executable (Phases 1–7)**:
  - `software`: `software.cli_application` (`v1.0.0`)
  - `deep_learning`: `deep_learning.tensor_computation_library` (`v1.0.0`), `deep_learning.inference_engine` (`v1.0.0`), `deep_learning.automatic_differentiation_engine` (`v1.0.0`), `deep_learning.training_framework` (`v1.0.0`)
  - `database`: `database.relational_database` (`v1.0.0`) — bounded disposable SQL baseline
  - Consolidated product verification (`utavo verify`) combining centralized qualification (L0–L3) and approved L4 suites under explicit execution policies.
- **Planned Expansion Targets (Not Yet Implemented — No Empty Catalog Entries)**:
  - Web applications, HTTP/gRPC APIs, networking, operating systems, background services, cybersecurity, AI agents, compilers, data engineering, distributed systems, embedded systems, GPU/CUDA execution, PyTorch/TensorFlow-specific bindings, trained-model generalization qualification, qualification history comparison, and OS-level sandboxing.

UTAVO verification verdicts are scoped, evidence-backed internal engineering verdicts and are **not** external industry certification.

## 2. Domain-Independent Adapter & Evaluator Dispatch

To accommodate non-DL domains cleanly without arbitrary executable plugin loading:
- **Static Prefix Evaluator Registry (`qualification_evaluator.py`)**: `CHECK_PREFIX_EVALUATORS` maps check-kind prefixes (`dl.tensor.`, `dl.inference.`, `dl.gradient.`, `dl.training.`, `db.relational.`) to domain-owned pure-stdlib reference evaluators.
- **Static Adapter Registry & Multi-Domain Partitioning (`qualification_service.py`)**: Explicitly maps `ulvo_cli`, `ulvo_dl_numerical`, and `ulvo_db_relational` to their respective ULVO-backed adapters. When a multi-domain classification spans multiple adapters, `QualificationService` partitions requirements per adapter under the same approved `plan_id` and merges observations and verdicts cleanly — a product qualifies only if **all** mandatory requirements across all declared profiles pass.

## 3. Consolidated Product Verification Pipeline (`utavo verify`)

`VerificationService` composes existing `ProjectService`, `QualificationService`, and `TestingService` without duplicating test execution:
- **Consolidated Plan (`ConsolidatedVerificationPlan`)**: Deterministically hashes `qualification_plan.plan_id`, selected `ProjectSuite` IDs/targets/definition versions/approval states, `policy`, and `seed` into `consolidated_plan_id`. Any material change invalidates prior approval.
- **Reusable Specialized Test Packs (`SpecializedTestPackRef`)**: Links existing `TestDefinition` (reusable identity/version/adapter) and `ProjectSuite` (product-specific target & approval) without introducing a redundant registry.
- **Execution Policies**:
  - `qualification_first` (default): Executes L0–L3 qualification first. If qualification fails or blocks, selected L4 suites are blocked (`l4_verdict=blocked`, `l4_run_ids=[]`).
  - `diagnostic_continue`: Explicitly approved diagnostic mode that runs selected L4 suites after a `not_qualified` verdict for engineering triage while strictly preserving `qualification_verdict=not_qualified` and `overall_verdict=not_accepted`.
- **Consolidated Verdict Semantics (`OverallVerificationVerdict`)**:
  - Preserves separate `qualification_verdict`, `capability_verdict`, `l4_verdict`, and `overall_verdict`, linking underlying `qualification_run_id`, `l4_run_ids`, and `evidence_refs`.
  - `accepted` is emitted **only** when `qualification_verdict == qualified` and all selected L4 suites executed and `passed` (or none were selected).
- **Additive Persistence**: Stored in `verification_runs` inside the existing SQLite database; existing `qualification_runs` and `test_runs` records remain untouched.

## 4. First Additional Non-DL Domain: `database.relational_database` (`v1.0.0`)

Bounded disposable relational database baseline (`database_relational.json`, `db_relational_reference.py`, `ulvo_db_relational_adapter.py`) with zero DL dependencies:
- **6 Mandatory L2 Requirements**:
  1. `db.relational.schema_and_insert`: Table creation, known + seeded inserts, exact row retrieval.
  2. `db.relational.update_and_delete`: Row update and delete, exact post-mutation state.
  3. `db.relational.constraint_enforcement`: Duplicate primary-key rejection with intact existing rows.
  4. `db.relational.transaction_commit`: Explicit transaction modification + commit visibility.
  5. `db.relational.transaction_rollback`: Explicit transaction modification + rollback preserving prior state.
  6. `db.relational.reconnect_persistence`: Committed record persistence across closing and reopening the disposable scratch DB file.
- **Safety Boundary**: Executes strictly against disposable scratch database files inside UTAVO's run evidence directory (`evidence_dir/scratch_dbs/`). Never touches production or user databases and never permits unrestricted arbitrary SQL against user databases.

## 5. ULVO Ownership & Execution Isolation Limitations

ULVO remains the sole runtime/environment manager (`shell=False`, sanitized environment, bounded timeout, process-tree cleanup, no system-Python fallback). ULVO provides runtime environment isolation rather than full OS/kernel-level sandboxing (containers/VMs).

## 6. Software Requirements Specification (Phase 7)

- **UNIV-FR-01**: Core qualification orchestration shall dispatch domain adapters and domain evaluators through explicit static registries supporting single-domain and multi-domain classifications without arbitrary plugin loading.
- **UNIV-FR-02**: Multi-domain products shall qualify only when all mandatory requirements across all declared profiles pass.
- **UNIV-FR-03**: `VerificationService` shall produce an inspectable, approval-bound `ConsolidatedVerificationPlan` whose `consolidated_plan_id` changes whenever qualification requirements, bindings, selected suites, or policy change.
- **UNIV-FR-04**: Default `qualification_first` policy shall block L4 execution when centralized qualification fails or blocks.
- **UNIV-FR-05**: Explicit `diagnostic_continue` policy shall allow L4 execution after qualification failure while preserving `qualification_verdict=not_qualified` and `overall_verdict=not_accepted`.
- **UNIV-FR-06**: Consolidated verification runs shall be persisted additively in `verification_runs` linking `qualification_run_id`, `l4_run_ids`, and `evidence_refs`, and exposed via `utavo verify {plan,run,list,show}`.
- **DBQUAL-FR-01**: Catalog shall provide `database.relational_database` (`v1.0.0`) with 6 mandatory L2 requirements and zero DL dependencies.
- **DBQUAL-FR-02**: `db_relational_reference.py` shall independently evaluate disposable SQL session observations with complete coverage, seed authority, safe non-object `bridge_error` handling, and self-report rejection.
- **DBQUAL-FR-03**: `UlvoDbRelationalAdapter` shall execute strictly against disposable scratch database files inside `evidence_dir/scratch_dbs/` via both structured protocol and `python_callable` (`db_session`) bindings.
