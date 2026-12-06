# 013 — Native Local Stdio MCP Server and Agent Interoperability

## 1. Architecture
`utavo mcp serve` exposes UTAVO's `AgentGateway` directly over newline-delimited JSON-RPC 2.0 stdio (`protocolVersion: "2024-11-05"`), with zero heavyweight third-party MCP server dependencies and zero duplication of qualification, verification, comparison, or persistence engines.

- **Transport**: Local stdio only. No HTTP ports are opened. Stdout emits strictly valid JSON-RPC 2.0 messages; diagnostics are never written to stdout.
- **Tools Exposed**: All verified `AgentGateway` operations (`discover_capabilities`, `find_project`, `inspect_project`, `search_catalog`, `resolve_verification_plan`, `inspect_plan`, `execute_approved_plan`, `get_run`, `get_failures`, `get_evidence`, `compare_runs`, `resolve_retest_plan`, `execute_retest`, `get_verification_status`).

## 2. Local Authority & Approval Boundary
An MCP client sending `approved=true` is **not** independent proof of local human authorization. Therefore:
- `utavo mcp serve` starts in **read-only + planning mode** by default (`allow_execution=False`).
- Calling `execute_approved_plan` or `execute_retest` without `--allow-execution` fails closed with `GatewayErrorCode.APPROVAL_REQUIRED`.
- Launching `utavo mcp serve --allow-execution` enables plan-bound execution, which still requires `approved=true` and an exact `consolidated_plan_id` / `retest_plan_id` match.
- Arbitrary shell execution and unrestricted filesystem access are never exposed.

## 3. MCP Client Configuration Example
Standard stdio MCP client configuration (tested directly against a real subprocess stdio JSON-RPC 2.0 client; live third-party IDE/agent UI integration is not claimed unless separately verified):

```json
{
  "mcpServers": {
    "utavo": {
      "command": "utavo",
      "args": ["mcp", "serve"]
    }
  }
}
```

Pass `"args": ["mcp", "serve", "--allow-execution"]` only when local plan-bound execution is explicitly authorized.
