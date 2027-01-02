# Changelog

All notable changes to UTAVO are documented in this file.

## [1.6.0] - 2027-01-02

### Added
- **Unified Quiet Graphite / Light Graphite Design System**: Cohesive WorkCtl-aligned visual tokens, typography, theme toggle, and refined layout hierarchy across UTAVO Qualification Workbench (`utavo-desktop.exe`).
- **Commercial-Grade Distribution & Upgrade Documentation**: Updated README with verified desktop screenshots, direct installer/wheel/portable/Scoop upgrade paths, and honest platform support matrix.

### Fixed
- **Release Metadata & Distribution Parity**: Aligned `pyproject.toml`, `utavo.__version__`, Tauri desktop, Inno Setup installer (`AppVersion 1.6.0`), Scoop bucket, and WinGet (`VoidwalkerAT.UTAVO`) manifests to `1.6.0` while preserving historical Inno Setup `AppId` and `%LOCALAPPDATA%\UTAVO\utavo.db`.

## [1.5.2] - 2026-12-30

### Fixed
- **Evidence Auditor (`auditor.py`)**: Fail closed with structured `malformed_actual_dispatch_target` errors when `actual_dispatch_target` is missing or non-mapping instead of raising `AttributeError`.
- **Desktop Provider Teardown (`desktop_provider.py`, `provider_base.py`)**: Safely validate `_binding.pid` as a positive non-bool, non-float integer, report accurate `binding_status` (`missing`, `invalid_pid`, `bound_owned`, `bound_unowned`) across clean termination, and never promote unknown bindings to owned status.
- **Release & CI Preflight Gates**: Align release metadata to `1.5.2`, derive canonical version checks dynamically from `pyproject.toml` while preserving spoofed-tag negative controls, and enforce locked-viewport scroll preconditions.

### Known Limitations
- Desktop GUI/UIA/OCR dogfooding targets Windows x64 (`utavo[dogfood]` optional dependencies: `pillow`, `numpy`, `PyYAML`); Linux supports native CLI execution.
- User-mode desktop automation remains subject to standard OS focus/TOCTOU boundaries and elevated-window UIPI isolation.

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
