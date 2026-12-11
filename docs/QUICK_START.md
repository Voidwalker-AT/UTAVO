# UTAVO Quick Start Guide

This guide walks through verifying your installation, inspecting a software project, running a scoped workbench check, and connecting an AI agent via MCP.

## 1. Verify Environment Health

```powershell
utavo --version
utavo doctor --json
```

Confirm `"ok": true` in `utavo doctor --json`. A healthy output reports:
- Python `3.12+` runtime
- Ready SQLite database
- Central catalog loaded (`catalog v1.0.0: 20 profiles, 109 requirements`)
- Reachable ULVO runtime (`ulvo 1.4.0+`) for managed execution

> Read-only commands (`utavo inspect`, `utavo suggest`, `utavo mcp manifest`) work even if ULVO is not installed yet.

## 2. Inspect a Project (Read-Only)

Run AST and manifest inspection on any repository or directory without executing target code:

```powershell
utavo inspect .\path\to\project
utavo suggest .\path\to\project --json
```

`utavo suggest` proposes candidate domain profiles, detected entrypoints, and starter test bindings.

## 3. Register and Discover Architecture

```powershell
utavo register .\path\to\project --name my-project
utavo workbench arch-discover <project-uuid>
utavo workbench arch-show <project-uuid>
```

## 4. Plan and Run a Scoped Verification

Resolve a scoped plan before executing anything:

```powershell
utavo workbench scope-plan <project-uuid> --scope single_module --module <module-id>
```

Inspect the returned `plan_id` and any `blocking_issues`, then execute with explicit approval:

```powershell
utavo workbench run-plan <project-uuid> --plan-id <plan-id> --approve
```

## 5. Inspect Conclusions and Compare Runs

```powershell
utavo conclude <run-uuid> --format human
utavo conclude <run-uuid> --format agent
utavo workbench run-list <project-uuid>
```

## 6. Connect an AI Agent via MCP

Point your MCP-compatible client at UTAVO's local stdio server:

```powershell
# Read-only + planning mode (safe default)
utavo mcp serve

# Plan-bound execution mode (still requires explicit approval + matching plan hash)
utavo mcp serve --allow-execution
```
