# AGENTS.md — Using UTAVO via MCP and AgentGateway

UTAVO is a centralized, domain-independent verification orchestrator. Coding agents should interact with UTAVO through the native local stdio MCP server (`utavo mcp serve`), the structured `utavo agent` JSON CLI, or `utavo.gateway.AgentGateway` in Python rather than scraping human-formatted output.

## MCP Server (Local Stdio)

- **Read-only + planning mode (default)**: `utavo mcp serve`
- **Plan-bound execution enabled**: `utavo mcp serve --allow-execution`
- **Machine-readable capability manifest**: `utavo mcp manifest`

Minimal JSON-RPC 2.0 request:

```json
{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "discover_capabilities", "arguments": {}}}
```

## Standard Agent Workflow

1. **Discover capabilities & schemas**:
   `utavo agent capabilities`
2. **Register or locate a project**:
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
   For lossless raw-byte reconstruction across multibyte UTF-8 boundaries, pass `--encoding base64` and concatenate decoded `content_base64` chunks.
6. **Targeted retest after repair (partial scope only — never full acceptance)**:
   `utavo agent retest-plan <project_id> --source-run-id <failed_run_id> --detail compact`
   `utavo agent retest-execute <project_id> --retest-plan-id <retest_plan_id> --approve --source-run-id <failed_run_id> --detail compact`
7. **Full verification & run comparison**:
   Re-run `utavo agent plan` + `utavo agent execute --approve`, then:
   `utavo agent compare-runs <baseline_run_id> <candidate_run_id> --run-kind verification --detail compact`
   `utavo agent status <project_id>`

## Operating Rules

- Never assume approval; always inspect `consolidated_plan_id` / `retest_plan_id` and `blocking_issues` before execution.
- A passing targeted retest returns `targeted_passed_full_verification_required` and never replaces full whole-product qualification.
- Use `--detail compact` by default to keep context bounded; escalate to `get-failures`, `compare-runs`, or `get-evidence` only as needed.
- Always check `verification_depth` (`V1_structural` vs `V2_behavioral`) and `depth_achieved` before making behavioral claims. Distinguish static AST/manifest checks from runtime ULVO behavioral execution.
- Both Git repositories and non-Git directories (via deterministic `non_git_content_manifest`) support evidence freshness checks in `verify_agent_claim`.

## Execution Providers & Resource Hygiene

- UTAVO works standalone without ULVO using `NativeExecutionProvider` (discovering and reusing existing project `.venv` / conventional runtimes). ULVO (`v1.4.0+`) is an optional preferred execution provider selectable via `--provider auto|native|ulvo` or `UTAVO_EXECUTION_PROVIDER`.
- When using ULVO, set `ULVO_VAULT_ROOT=<your-ulvo-vault-root>` (and `ULVO_CONFIG_ROOT` when isolating tests) so all runtimes and caches resolve through one canonical vault.
- Reuse scoped ULVO sessions (`ulvo session start` / `exec` / `close`) across related verification commands and close temporary `ulvo-agent` or `utavo mcp serve` instances when finished.
- On Windows, launch non-interactive background verification jobs with `CREATE_NO_WINDOW` (`0x08000000`) and redirected log files rather than spawning stray console windows.

## Complete MCP Tool Surface (`41` Tools)

`discover_capabilities`, `inspect_providers`, `discover_environments`, `register_project`, `classify_project`, `find_project`, `inspect_project`, `search_catalog`, `resolve_verification_plan`, `inspect_plan`, `execute_approved_plan`, `get_run`, `get_failures`, `get_evidence`, `compare_runs`, `resolve_retest_plan`, `execute_retest`, `get_verification_status`, `validate_test_pack`, `self_verify_test_pack`, `verify_agent_claim`, `suggest_product_onboarding`, `get_verification_report`, `list_security_profiles`, `run_security_assessment`, `run_loopback_resilience_lab`, `discover_architecture`, `get_architecture`, `mutate_architecture_module`, `create_custom_test`, `list_custom_tests`, `validate_custom_test`, `approve_custom_test`, `resolve_scoped_plan`, `get_automation_policy`, `set_automation_policy`, `generate_improvement_backlog`, `execute_custom_test`, `execute_scoped_plan`, `get_workbench_run`, `list_workbench_runs`, `compare_workbench_runs`.
