# 011 — UTAVO Agent Gateway (UAG) Architecture and Integration Guide

## 1. Guiding Principle

**Built with AI, optimized for AI, independently evaluated by deterministic verification.**

The **UTAVO Agent Gateway (UAG)** (`utavo.gateway`) provides a transport-independent, machine-readable interaction layer enabling AI coding agents (e.g., Gemini, Codex, Antigravity, local agents) to discover capabilities, inspect projects and catalogs, resolve approval-bound verification plans, execute explicitly approved runs, and retrieve targeted failures and bounded evidence — without reading the entire repository or consuming excessive context.

UAG strictly reuses existing core services (`ProjectService`, `QualificationService`, `VerificationService`, `TestingService`), the central catalog, and SQLite persistence. It introduces **no** parallel verification engine, registry, database, or LLM-based acceptance logic.

## 2. Three-Layer Separation

1. **Core UTAVO Application Services**: Own catalog loading, applicability, deterministic reference evaluation, ULVO execution orchestration, evidence capture, verdict aggregation, and SQLite persistence.
2. **Agent-Facing Structured Contracts (`utavo.gateway.contracts` & `utavo.gateway.service`)**: Own the versioned `GatewayResponse` envelope (`protocol_version = "1.0"`), `DetailLevel` (`compact`, `standard`, `full`), predictable `GatewayErrorCode` values, deterministic failure extraction, and path-traversal-safe bounded evidence retrieval.
3. **Transport Interfaces**:
   - **Structured CLI Transport (`utavo agent ...`)**: Implemented in Phase 8; outputs uncorrupted JSON to `stdout` with predictable exit codes (`0` for `ok=true`, `1` for structured error).
   - **Local Python SDK**: `utavo.gateway.AgentGateway` serves directly as a minimal typed Python SDK with zero redundant wrapper layer.
   - **Future MCP Transport**: A thin MCP server can map each of the 10 `AgentGateway` operations 1-to-1 to MCP tools without duplicating validation, approval, or evidence-safety logic. **No MCP server is implemented or claimed in Phase 8.**

## 3. Structured Response Contract (`GatewayResponse` v1.0)

Every UAG operation returns:
- `protocol_version`: `"1.0"`
- `operation`: operation name
- `ok`: `bool`
- `error_code`: `ok | not_found | invalid_input | approval_required | plan_mismatch | execution_blocked | path_traversal_rejected | evidence_not_found | unsupported_operation | internal_error`
- `message`: human-readable explanation
- `catalog_version`, `catalog_hash`: allows agents to verify whether cached catalog knowledge is still valid
- `plan_id`, `run_id`: relevant deterministic identities
- `detail_level`: `compact | standard | full`
- `omitted_fields`, `retrieval_hint`: explicit disclosure of omitted fields and how to retrieve them (never silently truncating verdict meaning)
- `result`: structured payload

## 4. Implemented Agent Operations (10)

| Operation | CLI Command | Access | Approval Required |
| :--- | :--- | :--- | :--- |
| `discover_capabilities` | `utavo agent capabilities` | Read-only | No |
| `find_project` | `utavo agent find-project` | Read-only | No |
| `inspect_project` | `utavo agent inspect-project` | Read-only | No |
| `search_catalog` | `utavo agent search-catalog` | Read-only | No |
| `resolve_verification_plan` | `utavo agent plan` | Read-only | No |
| `inspect_plan` | `utavo agent inspect-plan` | Read-only | No |
| `execute_approved_plan` | `utavo agent execute` | Execute | **Yes (`--approve --plan-id <exact>`)** |
| `get_run` | `utavo agent get-run` | Read-only | No |
| `get_failures` | `utavo agent get-failures` | Read-only | No |
| `get_evidence` | `utavo agent get-evidence` | Read-only | No |

## 5. Approval, Authority, and Trust Model

- Read-only discovery, planning, failure extraction, and bounded evidence retrieval require no execution approval.
- Execution (`execute_approved_plan`) requires BOTH `approved=True` AND `plan_id == consolidated_plan_id`, plus persisted L4 suite approval and pre-execution TOCTOU verification (`target_path`, `approved`, `definition_id`, `adapter`, `version`).
- **Honest trust boundary**: Passing `approved=True` over a local CLI/SDK call confirms explicit plan-ID binding; it is **not** cryptographic proof of human identity, nor does a plan hash guarantee immutable filesystem contents outside UTAVO's persistence layer.
- UAG exposes **no** arbitrary shell execution, arbitrary Python execution, or unrestricted filesystem access. `get_evidence` strictly validates `(run_id, artifact_id)` against the run's persisted `evidence_dir` and rejects `..`, `/`, `\`, and NUL characters with `path_traversal_rejected`.

## 6. Agent Interaction vs. Future Agent Verification

- **UTAVO Agent Gateway (Implemented — Phase 8)**: Agents using UTAVO to plan, run, and inspect deterministic verification.
- **Future UTAVO Agent Verification (Not Implemented)**: UTAVO independently verifying coding agents' claims by reusing `source_identity`, Git diffs, centralized qualification, L4 suites, execution receipts, and historical comparisons. The agent whose work is verified must never act as the authority deciding whether its work passed.

## 7. Quick-Start Agent Workflow

```bash
utavo agent capabilities
utavo agent find-project --query my-app
utavo agent inspect-plan <project_id>
utavo agent execute <project_id> --approve --plan-id <consolidated_plan_id> --detail compact
utavo agent get-failures <run_id>
utavo agent get-evidence <qual_run_id> --artifact-id list
utavo agent get-evidence <qual_run_id> --artifact-id cases:<req_id> --max-bytes 4096
```

## 8. Software Requirements Specification (Phase 8)

- **UAG-FR-01**: All agent operations shall return valid JSON conforming to `GatewayResponse` v1.0 with predictable `GatewayErrorCode` values.
- **UAG-FR-02**: `discover_capabilities` shall accurately report supported protocol versions, operations, schemas, implemented profiles, binding types, execution mechanisms, approval rules, and unsupported capabilities.
- **UAG-FR-03**: Compact responses shall preserve full verdict meaning (`overall_verdict`, `qualification_verdict`, `l4_verdict`, counts, failed/blocked requirement IDs) and explicitly list `omitted_fields` and `retrieval_hint`.
- **UAG-FR-04**: `get_failures` shall deterministically extract only failed/blocked/errored requirements and L4 test items from persisted evidence without inventing fields.
- **UAG-FR-05**: `get_evidence` shall provide bounded offset/max_bytes retrieval strictly within a persisted run's `evidence_dir` and reject path traversal with `path_traversal_rejected`.
- **UAG-FR-06**: `execute_approved_plan` shall reject missing or stale approval (`approval_required` / `plan_mismatch`) and `VerificationService` shall block L4 execution on post-approval suite/definition TOCTOU drift.
