# UTAVO Desktop Architecture (Beta.3 Phase 16)

## Technology Selection
UTAVO Desktop (`apps/utavo-desktop`) uses a **minimal Tauri v2 + React 19 + TypeScript thin shell** delegating all discovery, classification, planning, execution, reporting, and claim verification to UTAVO's existing Python `AgentGateway` and CLI (`utavo.cli.main`).

### Rationale
- **Architectural Consistency**: Matches ULVO Desktop (`apps/ulvo-desktop`, Tauri v2 + React 19 + TypeScript) and shares the exact same engineering CSS design system (`design-system.css`).
- **Zero Logic Duplication**: All qualification catalog rules, AST onboarding, plan-ID hashing, stale-plan enforcement, ULVO scoped-session orchestration, and V0–V4 depth conclusions remain in a single authoritative Python implementation.
- **Process Safety & Responsiveness**: All Python/ULVO invocations execute on Tauri's `async_runtime::spawn_blocking` thread pool with bounded 64 KiB stdout/stderr capture and explicit PID-tracked cancellation (`cancel_utavo_task`).
- **Low Resource Footprint**: Native WebView2 window without bundling a separate Chromium binary.

## Views & Contracts
1. **Overview & Health**: Calls `utavo doctor --json` to display live Python, SQLite DB, Central Catalog (20+ profiles), and ULVO runtime health.
2. **Project Intelligence**: Calls `utavo inspect <path> --json` (read-only AST discovery, evidence-backed suggestions, candidate binding readiness statuses, and ignored weak signals).
3. **Qualification Planning**: Invokes `utavo agent` structured JSON gateway (`discover_capabilities`, `list_profiles`, `resolve_verification_plan`) showing authoritative `plan_id`.
4. **Live Verification**: Executes approved plans asynchronously with bounded logs, cancellation control, and receipt display.
5. **Results & Evidence**: Calls `utavo conclude <run_id> --format json` displaying L0–L4 requirement levels separately from V0–V4 achieved verification depths, exact denominators, and next actions.
