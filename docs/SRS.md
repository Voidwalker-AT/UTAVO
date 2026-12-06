# UTAVO Software Requirements Specification (SRS)

## 1. Purpose & Product Identity
**UTAVO (Universal Test and Verification Orchestrator)** is a centralized, domain-independent testing and verification unit. It evaluates whether software and technical products satisfy the fundamental requirements of their declared technical categories through independent reference evaluators, explicit approval-bound plans, ULVO-managed execution, immutable historical receipts, and AI-agent interoperability.

UTAVO is **not** a domain-specific framework (such as a deep-learning-only harness) and **not** a wrapper around a single project's test suite. Project-specific L4 tests remain secondary and cannot weaken or override mandatory centralized qualification requirements.

## 2. Architecture & System Boundaries
- **Central Catalog (`src/utavo/catalog/`)**: Declarative JSON requirement and profile definitions across multiple technical domains, plus reusable specialized test-pack authoring (`packs.py`) with validation, positive/negative self-verification, and applicability preview.
- **Supported Qualification Profiles**:
  - `software.cli_application` — CLI executable behavior, help/version/error codes, ULVO runtime resolvability.
  - `networking.http_api` — Loopback-only HTTP API lifecycle, status codes, schema/state persistence, error handling, redirect safety.
  - `database.relational` — SQLite/relational CRUD, transactions, rollback, schema/constraint integrity.
  - `software.desktop_application` — Bounded observable desktop process startup, readiness signal, controlled shutdown, invalid config rejection.
  - `software.background_service` — Disposable background process startup, readiness, observable health, graceful shutdown cleanup, restart recovery.
  - `systems.utility` — Disposable working directory filesystem boundary safety, deterministic exit codes, idempotent repeat execution, owned child process cleanup.
  - `deep_learning.tensor_engine`, `deep_learning.inference_engine`, `deep_learning.autodiff_engine`, `deep_learning.training_engine` — Deterministic seeded numerical, gradient, and training trajectory reference evaluators via real-product bindings.
- **ULVO Runtime Boundary**: Environment provisioning and execution delegate cleanly to ULVO (`ulvo run --keep-env ...`). UTAVO never modifies ULVO source or global configuration.
- **Execution Policy & Process Control (`src/utavo/execution/process_control.py`)**: Enforces working-directory scope validation, bounded streaming stdout/stderr capture with explicit truncation flags, timeouts, and owned process-tree termination (Windows Job Objects `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` on Windows; process groups on POSIX). **Honest isolation boundary**: this provides process-tree and resource bounds, not OS container or VM sandboxing.
- **Agent Gateway & Native MCP Transport (`src/utavo/gateway/`, `src/utavo/mcp/`)**:
  - Unified structured JSON gateway (`AgentGateway`) with compact/standard/full detail levels, failure pagination, byte-ranged evidence retrieval, run comparison, targeted retesting, claim verification, onboarding inspection, and consolidated reporting.
  - Native local stdio JSON-RPC 2.0 MCP server (`utavo mcp serve`) with explicit local authority boundary: read-only/planning by default (`allow_execution=False`), requiring `--allow-execution` to permit plan-bound execution.
- **Independent AI-Agent Claim Verification (`src/utavo/services/claim_verification_service.py`)**:
  - Evaluates 6 claim types (`product_qualified`, `requirement_passed`, `failure_resolved`, `no_regressions`, `full_verification_accepted`, `evidence_fresh_for_source`) strictly against persisted receipts and live source identity.
  - Emits 5 deterministic verdicts (`supported`, `contradicted`, `insufficient_evidence`, `incomparable_evidence`, `stale_evidence`) and strictly rejects targeted-retest-only evidence for full acceptance or non-regression claims.
- **Evidence-Backed Onboarding (`src/utavo/discovery/onboarding.py`)**: Read-only static inspection producing ranked classification and binding suggestions with concrete file evidence; never auto-applied.
- **Consolidated Reporting & Receipt Bundles (`src/utavo/services/reporting_service.py`)**: Renders JSON, Markdown, and static HTML reports and exports self-verifying ZIP receipt bundles with `SHA256SUMS.txt`.

## 3. Security & Governance Invariants
1. No verification execution without explicit approval bound to an exact deterministic plan ID.
2. Targeted retests are explicitly partial and never equivalent to full product acceptance.
3. Reusable test packs cannot override or weaken mandatory central requirements.
4. Network HTTP API qualification is strictly restricted to loopback addresses (`127.0.0.1`, `localhost`, `::1`).
5. System utility qualification operates strictly within disposable working directories and blocks path traversal.
