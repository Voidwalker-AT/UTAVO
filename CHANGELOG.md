# Changelog

All notable changes to UTAVO are documented in this file.

## [1.1.0] - 2026-12-11

### Added
- **Standalone Execution Architecture (`src/utavo/execution/providers.py`)**:
  - `NativeExecutionProvider` executing bounded, `shell=False` commands with Windows Job Object process-tree cleanup, `SafetyAuthority` enforcement, and structured `utavo.native_execution_receipt.v1` receipts without requiring ULVO.
  - `UlvoExecutionProvider` preserving optional ULVO v1.4.0+ canonical vault acceleration, scoped sessions, and ULVO-native receipts.
  - Deterministic `auto | native | ulvo` mode resolution with explicit precedence (`invocation > plan > project_config > environment > global_settings > default(auto)`), fail-closed behavior in explicit `ulvo` mode, and provider-change approval fingerprint invalidation.
  - Read-only `discover_runtimes()` (Python, Node/TS, Rust, C/C++, Java, .NET, Go) and `discover_project_environments()` without modifying user repositories or executing activation scripts.
  - Protected user-owned environment guard (`safe_cleanup_disposable_env`) refusing to touch `.venv`, `venv`, `node_modules`, Conda, or unmarked directories, while safely cleaning UTAVO-owned disposable environments marked with `.utavo_disposable_env.json`.
- **CLI & Diagnostics**:
  - Redesigned `utavo doctor` to pass cleanly in standalone mode without ULVO (`ulvo_optional: true`), failing closed only when `--provider ulvo` is explicitly requested and ULVO is absent.
  - Added `utavo provider status | runtimes | envs | set-default`.
  - Added `--provider` and `--python` options to `utavo run execute` and `utavo qualify run`.
- **AgentGateway & MCP Parity (`41` operations)**:
  - Added read-only `inspect_providers` and `discover_environments` tools across `AgentGateway`, `OPERATION_SCHEMAS`, and `UtavoMcpServer`.
- **Desktop Workbench**:
  - Updated Tauri backend (`BackendHealth`) and React Settings panel with standalone health reporting, `auto | native | ulvo` provider selector, and runtime discovery controls.
- **Dual-Job CI (`.github/workflows/release.yml`)**:
  - Added `standalone-verify` (Windows runner with zero ULVO installed) gating release publication alongside `build-and-verify` (ULVO-integrated verification).

## [1.0.0] - 2026-12-10

### Added
- Initial public stable release of UTAVO (Centralized L0–L3 catalog, L4 suites, Modular Workbench, Security & Loopback Resilience Lab, AgentGateway, MCP server, and Tauri v2 Desktop Workbench).
