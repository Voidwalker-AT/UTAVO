# AGENTS.md — Using UTAVO via the Agent Gateway

UTAVO is a centralized, domain-independent verification orchestrator. Coding agents should interact with UTAVO through the native local stdio MCP server (`utavo mcp serve`), the structured `utavo agent` JSON CLI, or `utavo.gateway.AgentGateway` in Python rather than parsing human text output or scanning the repository.

## MCP Server (Local Stdio)
- Read-only + planning mode (default): `utavo mcp serve`
- Plan-bound execution enabled: `utavo mcp serve --allow-execution`
- Machine-readable capability manifest: `utavo mcp manifest`
See `docs/architecture/013-mcp-server-and-interoperability.md` for JSON-RPC 2.0 details and local authority rules.

## Fast Start

1. **Discover capabilities & schemas**:
   `utavo agent capabilities`
2. **Locate and inspect a registered project**:
   `utavo agent find-project --query <name>`
   `utavo agent inspect-project <project_id> --detail compact`
3. **Resolve and inspect a consolidated plan**:
   `utavo agent inspect-plan <project_id>`
4. **Execute only with explicit approval and exact `consolidated_plan_id`**:
   `utavo agent execute <project_id> --approve --plan-id <consolidated_plan_id> --detail compact`
5. **Inspect classified failures (paginated) and bounded evidence**:
   `utavo agent get-failures <run_id> --offset 0 --limit 25`
   `utavo agent get-evidence <qual_run_id> --artifact-id list`
   `utavo agent get-evidence <qual_run_id> --artifact-id <artifact_id> --offset 0 --max-bytes 4096 --encoding utf-8`
   For lossless raw-byte reconstruction across multibyte UTF-8 chunk boundaries, pass `--encoding base64` and concatenate decoded `content_base64` chunks.
6. **Targeted retest after repair (partial scope only — never full acceptance)**:
   `utavo agent retest-plan <project_id> --source-run-id <failed_run_id> --detail compact`
   `utavo agent retest-execute <project_id> --retest-plan-id <retest_plan_id> --approve --source-run-id <failed_run_id> --detail compact`
7. **Full verification, historical comparison & status**:
   Re-run `utavo agent plan` + `utavo agent execute --approve` for full verification, then:
   `utavo agent compare-runs <baseline_run_id> <candidate_run_id> --run-kind verification --detail compact`
   `utavo agent status <project_id>`

## Rules
- Never assume approval; always inspect `consolidated_plan_id` / `retest_plan_id` and `blocking_issues` first.
- A passing targeted retest returns `targeted_passed_full_verification_required` and never replaces full verification.
- Use `--detail compact` by default to minimize context usage; escalate to `get-failures`, `compare-runs`, or `get-evidence` only as needed.
- UTAVO retains independent authority over verification requirements, execution via ULVO, and verdicts. See `docs/architecture/011-agent-gateway-and-integration.md` and `docs/architecture/012-verification-history-and-agent-feedback-loop.md` for full contracts.

## Agent-Native Onboarding & ULVO Interoperability
- **Register & classify via MCP / AgentGateway**:
  - `register_project(path, name)` -> returns `project_id`
  - `classify_project(project_id, domains, categories, capabilities, contract)`
- **ULVO Agent (`ulvo-agent.exe` Protocol 2 TCP IPC)**:
  - Supports `capabilities`, `status`, `ping`, `reconcile_leases`, `enforce_cache_budget`, `maintenance_run`, `inspect_project`, `session_start`, `session_exec`, `session_list`, `session_close`, `job_submit`, `job_status`, `job_cancel`, `check_updates`, `shutdown` with `request_id` correlation and structured error codes.
  - Automatic maintenance runs on agent startup, periodic background ticks (60s), session completion, storage pressure, and graceful shutdown.
- **ULVO CLI (`ulvo.exe`) Execution Modes & Retention Classes**:
  - Use `--mode runtime-only` (or `Auto` for `node --version`, `dotnet --version`) to skip dependency materialization.
  - Use `ulvo session start/exec/close` to reuse a single materialized environment across related commands.
  - Retention Classes A–H govern `ActiveLeased`, `RequiredCanonical`, `ReusableCold`, `DisposableExecution`, `IncompleteAcquisition`, `DisposableBuildOutput`, `PersistentProjectData`, and `UnknownOrProtected` (fail-closed).

## Resource Hygiene & Non-Interactive Execution
- **No Orphaned Console Windows**: On Windows, when launching background or detached Python/CLI verification tasks from an agent, pass `CREATE_NO_WINDOW` (`0x08000000`) and redirect stdout/stderr to log files rather than spawning interactive console windows.
- **Session & Service Closure**: Reuse a single scoped ULVO session (`ulvo session start/exec/close`) across related checks and explicitly close any temporary `ulvo-agent` or `utavo mcp serve` instances before finishing a mission.
- **Evidence Persistence & Temp Cleanup**: Copy permanent release/qualification evidence archives out of OS temp directories (`%TEMP%`) into a dedicated audit directory with SHA-256 verification before removing verified disposable temp workspaces and temporary git worktrees (using normal `git worktree remove`, never `--force`).
- **Canonical Vault & Bounded Build Storage Governance**:
  - Always configure `ULVO_VAULT_ROOT=E:\Workspace\Active\ULVO\vault` (and `ULVO_CONFIG_ROOT` when isolating tests) — never rely on `ULVO_VAULT` alone or allow worktree binaries to silently fall back to `%LOCALAPPDATA%\ULVO\vault`.
  - All Rust/Cargo builds and tests MUST set `CARGO_HOME=E:\Workspace\Active\ULVO\vault\runtimes\rust\cargo`, `RUSTUP_HOME=E:\Workspace\Active\ULVO\vault\runtimes\rust\rustup`, and a single shared bounded `CARGO_TARGET_DIR` (never create project-local `.cargo-local` registries or leave multi-GiB `target/` directories inside `UTAVO` or `TempBuild`).
  - Prune disposable debug build outputs after staging verified release binaries, close all ephemeral ULVO sessions, and preserve active builds, canonical offline caches, and unknown-ownership files.
- **Verification Mode Honesty**: Distinguish static AST/manifest/artifact checks (`static_ast_structural`, `static_manifest_inspection`, `static_artifact_inspection`) from ULVO runtime behavioral checks (`runtime_behavioral_ulvo`) in reports and never treat static declarations as runtime proof.

## Complete MCP Tool Surface (`36` Tools)
`discover_capabilities`, `register_project`, `classify_project`, `find_project`, `inspect_project`, `search_catalog`, `resolve_verification_plan`, `inspect_plan`, `execute_approved_plan`, `get_run`, `get_failures`, `get_evidence`, `compare_runs`, `resolve_retest_plan`, `execute_retest`, `get_verification_status`, `validate_test_pack`, `self_verify_test_pack`, `verify_agent_claim`, `suggest_product_onboarding`, `get_verification_report`, `list_security_profiles`, `run_security_assessment`, `run_loopback_resilience_lab`, `discover_architecture`, `get_architecture`, `mutate_architecture_module`, `create_custom_test`, `list_custom_tests`, `validate_custom_test`, `approve_custom_test`, `resolve_scoped_plan`, `get_automation_policy`, `set_automation_policy`, `generate_improvement_backlog`, `execute_custom_test`, `execute_scoped_plan`.

## Minimal JSON-RPC 2.0 MCP Request Example
```json
{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "discover_capabilities", "arguments": {}}}
```
- **Verification Depth & Provenance**: Always inspect `verification_depth` (`V1_structural` vs `V2_behavioral`) and `depth_achieved` before making behavioral claims. Both clean Git repositories and non-Git directories (via deterministic `non_git_content_manifest`) support evidence freshness checks in `verify_agent_claim`.
