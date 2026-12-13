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
