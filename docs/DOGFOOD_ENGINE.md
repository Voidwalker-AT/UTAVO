# UTAVO Dogfood Engine Foundation

UTAVO includes a governed, deterministic operational dogfooding and qualification engine (`src/utavo/dogfood/`) capable of interacting with real CLI, Desktop (Windows UI Automation + scoped WebView2 CDP), and Local HTTP applications without mutating target repositories or production user state.

## Architecture
- **Models & Validation (`models.py`)**: Strict Pydantic v2 scenario schema (`schema_version=1`), 21 supported actions, 25 assertion types, 8 explicit verdicts (`PASSED`, `FAILED`, `BLOCKED`, `ERROR`, `TIMEOUT`, `CANCELLED`, `INCONCLUSIVE`, `NOT_EXECUTED`), 4 interaction authority levels (`READ_ONLY`, `APPROVED_INTERACTION`, `DISPOSABLE_MUTATION`, `EXPLICIT_LIVE_MUTATION`), and SHA-256 approval binding.
- **Safety & Governance (`safety.py`)**: Reuses `SafetyAuthority`, `process_control`, PID + Win32 creation-time + executable SHA-256 identity binding, disposable state path guards, forbidden host-mutation guards, secret redaction, and prompt-injection data isolation.
- **Interaction Providers (`provider_base.py`, `desktop_provider.py`, `windows_uia.py`, `cdp_client.py`, `providers.py`)**:
  - `CliInteractionProvider`: Reuses `NativeExecutionProvider` / `UlvoExecutionProvider` and `run_bounded_command`.
  - `WindowsDesktopProvider`: Zero-dependency `.NET UIAutomationClient` + Win32 `PrintWindow`/`BM_CLICK`/`WM_SETTEXT` and scoped loopback-only RFC-6455 WebView2 CDP (`WEBVIEW2_USER_DATA_FOLDER` isolated to disposable run dir).
  - `LocalHttpInteractionProvider`: Loopback-only HTTP interaction.
- **Independent Assertions (`assertions.py`)**: Verifies outcomes through independent channels (filesystem, JSON, SQLite, CLI cross-check, HTTP, process tree) rather than trusting UI text alone.
- **Evidence & Persistence (`evidence.py`, `service.py`)**: Additive SQLite tables (`dogfood_scenarios`, `dogfood_approvals`, `dogfood_runs`), bounded evidence directories, screenshot provenance, and CRC/SHA-256 verified ZIP export.

## CLI, Gateway, MCP & Desktop UI
- **CLI**: `utavo dogfood capabilities|providers|scenario (validate|register|list|show|approve)|run|run-list|run-show|cancel|evidence|compare|export` (all supporting `--json`).
- **Gateway & MCP**: 13 `dogfood_*` methods in `AgentGateway` and 13 `dogfood_*` MCP tools in `UtavoMcpServer` (56 total MCP tools; execution/mutation tools gated by execution approval).
- **Desktop UI**: `Dogfood Workbench` tab (`apps/utavo-desktop/src/DogfoodPanel.tsx`) invoking `utavo dogfood ... --json` via existing Tauri `run_utavo_cli` / `cancel_utavo_task`.

## Durable Execution, Multi-Lane Launch & Privacy Export (`v1.4.0`)
- **Durable Store (`durable_store.py`)**: Multi-process-safe WAL SQLite persistence (`dogfood_run_lifecycle`, `dogfood_action_journal`) with native Win32 PID + creation-time liveness inspection, cross-process cancel signaling (100ms watcher polling + interruptible waits), and conservative interrupted-run reconciliation (`auto_replayed=False`, emits `reconciliation_report.json`).
- **Three Desktop Launch Lanes (`desktop_provider.py`, `windows_uia.py`)**: `ULVO_SOURCE_LAUNCH` (real `UlvoExecutionSession` + materialized venv resolution + BFS descendant window discovery), `FROZEN_PACKAGED_LAUNCH`, and `INSTALLED_APPLICATION_LAUNCH`.
- **Fail-Closed ULVO Cleanup (`ulvo_runner.py`)**: Verifies `RECLAIMED_SUCCESS`, zero `retained_instances`, and post-close `ulvo --json session ls` absence before marking `CLEANUP_CONFIRMED`.
- **Scenario Capability Preflight (`desktop_provider.py`)**: `preflight_scenario_capabilities(scenario)` checks target/scenario-specific binaries, ULVO availability, and desktop surface prerequisites before side effects.
- **Privacy-Aware Allowlist Export (`evidence.py`)**: Excludes `.db`/`.sqlite`/`.env`/secret patterns/model weights/reparse escapes/wrong-run artifacts, records every omission in `EXPORT_OMISSIONS.json`, generates `SHA256SUMS.txt`, and performs independent reopen CRC + SHA-256 verification.
- **New Durable Surfaces**: CLI `utavo dogfood run-status|active-runs|reattach|reconcile`, corresponding `AgentGateway` and `UtavoMcpServer` (`dogfood_run_status`, `dogfood_active_runs`, `dogfood_reattach_run`, `dogfood_reconcile_run` ? with `dogfood_reconcile_run` gated in `_EXECUTION_TOOLS`), and Desktop `Dogfood Workbench` controls.


## Multi-Window Topology, Overlay Observation & Async State Polling (v1.4.0)

To qualify desktop agents and applications that render floating/non-activating overlays (e.g., guide HUDs, confirmation pills, status popovers) or emit asynchronous multi-process state transitions, UTAVO v1.4.0 adds generic desktop observation capabilities:

- **`observe_windows` step action**: Fast native Win32 ctypes enumeration (`enumerate_windows_topology`) of owned visible top-level windows with extended window styles (`WS_EX_NOACTIVATE`, `WS_EX_TRANSPARENT`, `WS_EX_TOPMOST`, `WS_EX_TOOLWINDOW`, `WS_EX_LAYERED`), `DWMWA_CLOAKED` filtering, `DWMWA_EXTENDED_FRAME_BOUNDS`, per-window DPI scale, and foreground ownership classification.
- **`wait_for_state` bounded file/JSON polling**: In addition to UIA/OCR text polling, `wait_for_state` accepts `file_path` or `json_path` + `field` + `expected` with bounded `timeout_seconds` and `poll_interval_seconds` for deterministic async state synchronization.
- **Generic topology & focus assertions**:
  - `overlay_window_present`: verifies an owned non-cloaked overlay window matching optional title and Win32 extended-style constraints (`require_noactivate`, `require_topmost`, `require_transparent`).
  - `focus_preserved`: verifies foreground focus remained owned by the target application and was not stolen by a non-activating overlay or foreign process.
  - `window_topology_matches`: verifies owned visible window count bounds, positive per-window DPI scale, and absence of foreign foreground activation.


## Target-Scoped Desktop Pointer Input (v1.4.0)

- **Actions**: `observe_pointer`, `move_pointer`, `click` (native pointer mode), `right_click`, `double_click`, `mouse_down`, `mouse_up`, `drag`, `hover`, and `scroll` (vertical `dy` + horizontal `dx`).
- **Coordinate Spaces**: `window_relative`, `client_relative`, `physical_screen`, `logical_display`, and `normalized_target` with per-monitor DPI v2 awareness and virtual-screen normalization (`MOUSEEVENTF_VIRTUALDESK`).
- **Pre-Dispatch Safety Gate**: Verifies target process identity (`pid`, creation time, executable), HWND liveness, foreground ownership, fresh geometry, bounds, and `WindowFromPoint` occlusion before dispatching Win32 `SendInput` tagged with `UTAVO_INPUT_TAG` (`0x55544156`).
- **Input-Origin Attribution & Cleanup**: Distinguishes `UTAVO_TEST_INPUT`, `TARGET_APPLICATION_INPUT`, `OPERATOR_INPUT`, and `UNKNOWN_INPUT_ORIGIN`, and releases all mission-owned held buttons via `release_all()` on cancellation or failure.
- **Independent Pointer Assertions**: `pointer_in_region`, `pointer_origin_matches`, `no_stuck_input_state`, `scroll_position_changed`, `drag_effect_observed`, and `hover_effect_observed` (movement alone never counts as interaction success).
