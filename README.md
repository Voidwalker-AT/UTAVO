# UTAVO — Universal Test and Verification Orchestrator

[![Release](https://img.shields.io/badge/release-v1.3.0-blue.svg)](https://github.com/Voidwalker-AT/UTAVO/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)](docs/INSTALLATION.md)
[![Python](https://img.shields.io/badge/python-3.12%2B-3776AB.svg)](pyproject.toml)

A standalone universal software understanding, testing, and qualification workbench for humans and AI agents. Works out of the box with no external runtime platform required, and optionally accelerates isolated runs with [ULVO](https://github.com/Voidwalker-AT/ULVO) when installed.

---

## Architecture Overview

```mermaid
flowchart LR
    U[Human / AI Agent] --> I[CLI · MCP · Desktop Workbench]
    I --> O[AST Onboarding & Architecture Discovery]
    I --> W[Modular Workbench & Central Catalog]
    I --> S[Security Profiles & Loopback Resilience Lab]
    W --> G[SafetyAuthority & Approval Gate]
    S --> G
    G --> P[Execution Provider: Native (Default) | Optional ULVO v1.4.0+]
    P --> E[SQLite Run History · Receipts · Artifacts · Verdicts]
```

UTAVO separates **who defines requirements** from **what is being tested**:
- **Centralized Qualification Catalog (`L0–L3`)**: `20` domain profiles and `109` versioned, content-hashed requirements maintained independently of target repositories.
- **Project-Owned Suites (`L4`)**: Target repositories keep their own unit/integration tests (`pytest`, `cargo test`, custom scripts), executed and reported separately from central qualification verdicts.
- **Explicit Verification Depth (`V0–V4`)**: Every requirement distinguishes applicability level (`L0–L4`) from achieved depth (`V0_unverified` through `V4_real_world`), reporting exact denominators rather than opaque scores.

---

## Key Capabilities

- **Software Understanding & Onboarding (`utavo inspect`, `utavo suggest`)**: Static AST and manifest inspection across Python (`pyproject.toml`), Rust (`Cargo.toml`), JavaScript/TypeScript (`package.json`, `tauri.conf.json`), SQL schemas, and read-only PE/CLI-help inspection.
- **Modular Testing Workbench (`utavo workbench`)**: Discover and edit subsystem architecture, scope plans (`whole_product`, `single_module`, `selected_modules`, `cross_module_integration`, `selected_features`, `selected_tests`), enforce source-bound approval invalidation, and compare persisted SQLite runs.
- **Security & Loopback Resilience Lab (`utavo security`)**: Four authorization-gated profiles (`safe-external`, `authorized-active`, `internal-repository`, `approved-resilience`), 8-class read-only source security analysis with secret redaction, scope-validated scanner parsers (Nmap XML, HTTPX, Nuclei, Subfinder), and a `127.0.0.1`-only loopback resilience lab.
- **Execution-Boundary Safety**: `SafetyAuthority`, path/reparse-point containment, and argument validation run before any subprocess is spawned.
- **Standalone Native Execution + Optional ULVO Acceleration (`utavo provider`)**: Runs out of the box using `NativeExecutionProvider` (bounded subprocess control, process-tree cleanup, read-only runtime/environment discovery, and `utavo.native_execution_receipt.v1` receipts) with deterministic `auto | native | ulvo` selection. When [ULVO v1.4.0+](https://github.com/Voidwalker-AT/ULVO) is installed, UTAVO optionally accelerates runs with canonical vault deduplication and ULVO-native receipts.
- **AI Agent Gateway & MCP (`utavo agent`, `utavo mcp serve`)**: `56` unified operations (including `inspect_providers` and `discover_environments`) exposed with schema parity across CLI, Python `AgentGateway`, and local stdio JSON-RPC 2.0 MCP.
- **Desktop Workbench (`utavo-desktop.exe`)**: Tauri v2 + React 19 + TypeScript shell over UTAVO's validated backend with standalone health diagnostics, execution provider selection (`auto` / `native` / `ulvo`), runtime discovery, project/module views, verdicts, approval controls, run history comparison, and Security views.

---

## Supported Qualification Domains (`20` Profiles)

- **Deep Learning**: `deep_learning.model_experiment`, `deep_learning.image_classifier`, `deep_learning.sequence_model`, `deep_learning.vision_multimodal`, `deep_learning.generative_model`, `deep_learning.object_detector`, `deep_learning.tensor_computation_library`, `deep_learning.automatic_differentiation_engine`, `deep_learning.inference_engine`, `deep_learning.training_framework`
- **Systems & Infrastructure**: `systems.runtime_orchestrator`, `systems.utility`, `observability.tracing_system`, `interoperability.protocol_bridge`
- **Software & Services**: `software.cli_application`, `software.desktop_application`, `software.background_service`, `networking.http_api`, `database.relational_database`, `ai.agent_execution_system`

---

## Quick Start

```powershell
# Verify installation, database, catalog (20 profiles / 109 requirements), and ULVO runtime
utavo --version
utavo doctor --json

# Read-only architecture and onboarding inspection
utavo inspect .\my-project
utavo suggest .\my-project --json

# Modular workbench workflow
utavo workbench arch-discover <project-uuid>
utavo workbench scope-plan <project-uuid> --scope single_module --module <module-id>
utavo workbench run-list <project-uuid>

# Universal conclusions (human, JSON, or compact agent format)
utavo conclude <run-uuid> --format human
utavo conclude <run-uuid> --format agent

# AI Agent Gateway & MCP Server (read-only + planning by default)
utavo agent capabilities
utavo mcp serve
```

See [docs/QUICK_START.md](docs/QUICK_START.md) for a complete walkthrough.

---

## Installation & Distribution Status

- **Supported Platform**: Windows 10/11 x64 (`x86_64`) with Python `3.12+` (64-bit). UTAVO runs **standalone without ULVO** using native local/project environments (`.venv`, Poetry, Conda, or explicit `--python`), with [ULVO v1.4.1+](https://github.com/Voidwalker-AT/ULVO) as an optional preferred execution provider. **Windows x86 (32-bit) is unsupported.**
- **Windows x64 Installer & Portable ZIP (`v1.3.0`)**: Built with Inno Setup 6 (`UTAVO-v1.3.0-windows-x64-setup.exe`, unsigned per-user installer) and complete portable archive (`UTAVO-v1.3.0-windows-x64-portable.zip` containing `utavo-desktop.exe`, `WebView2Loader.dll`, and `utavo.cmd`), plus Python wheel (`utavo-1.3.0-py3-none-any.whl`), sdist (`utavo-1.3.0.tar.gz`), and `SHA256SUMS.txt`.
- **Desktop Backend Identity & Compatibility (`v1.3.0`)**: `utavo-desktop.exe` enforces semver compatibility (`>=1.1.3, <2.0.0`), rejects older/incompatible `utavo` binaries on `PATH` with actionable recovery instructions, pins the verified backend executable by SHA-256 identity in Tauri state so health checks and executions use the exact same binary, and exposes full backend identity diagnostics in Settings.
- **Package Managers (Current Status)**:
  - **GitHub Releases**: Published at `https://github.com/Voidwalker-AT/UTAVO/releases` with verified `SHA256SUMS.txt`.
  - **Scoop**: Published in `Voidwalker-AT/scoop-bucket` (`scoop bucket add voidwalker https://github.com/Voidwalker-AT/scoop-bucket && scoop install utavo`).
  - **WinGet (`VoidwalkerAT.UTAVO`)**: Submitted to `microsoft/winget-pkgs` (PR `#503311`, pending upstream review/CLA).
  - **PyPI (`utavo`)**: Wheel and sdist metadata are validated locally; not yet published to PyPI (`pip install utavo` is not yet live — install from the GitHub Release `.whl`).

See [docs/INSTALLATION.md](docs/INSTALLATION.md) for full install, upgrade, and uninstall instructions.

---

## Verdict Semantics & Pytest Run Outcomes

UTAVO preserves raw runner exit codes, counts, and individual skip/xfail reasons without conflating exit code `0` with positive verification:

| Run Status / Verdict | CLI Exit | Meaning |
| --- | --- | --- |
| `passed` (`VERIFIED_PASS`) | `0` | Raw exit `0`, valid JUnit XML, `passed > 0` or non-strict `xpassed > 0`, `failed == 0`, `errors == 0`. Mixed pass+skip and non-strict XPASS (reconciled from real pytest `-v -rX` stdout) preserve exact counts and reasons in notes. |
| `failed` (`VERIFIED_FAIL`) | `1` | One or more test failures (including `strict=True` xpass) or raw exit code `1`. |
| `inconclusive` | `1` | Raw exit `0` with `passed == 0` and all collected tests `skipped` or `xfailed`. Never classified as green (`is_green: false`); individual skip/xfail reasons are preserved. |
| `no_tests` | `1` | Pytest collected zero tests (raw exit `5` or empty JUnit XML). Distinct from `inconclusive`. |
| `error` | `1` | Collection/import error (`exit 2`), internal error (`exit 3`), usage/config error (`exit 4`), fixture setup/teardown error, missing/malformed JUnit XML, timeout, or cancellation. |
| `blocked` | `1` | Execution prevented by safety authority, path containment, missing approval, stale plan hash, or policy. |

### Equivalent End-to-End Pytest Benchmarks (`v1.1.4`, 2-test suite, 5 warm trials)

| Execution Mode | Median (ms) | Mean (ms) | Scope |
| --- | --- | --- | --- |
| Direct `pytest` (target `.venv`) | 1,006.38 | 1,011.87 | Completed pytest run |
| UTAVO CLI Native (target `.venv`, no ULVO) | 3,002.32 | 3,011.89 | Completed pytest run + JUnit parse + SQLite receipt |
| UTAVO CLI ULVO (per-command, `v1.4.0`) | 9,587.98 | 9,173.74 | Completed pytest run + ULVO dispatch + receipt |
| `utavo doctor --json` (metadata-only, not pytest) | 1,872.18 | 1,915.93 | Health/metadata check only |

---

## Documentation

- [Installation Guide](docs/INSTALLATION.md)
- [Quick Start Guide](docs/QUICK_START.md)
- [Desktop Workbench Guide](docs/DESKTOP_GUIDE.md)
- [CLI Reference](docs/CLI_REFERENCE.md)
- [Benchmarks & Verification Evidence](docs/BENCHMARKS.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Qualification, Depth & Bindings](docs/QUALIFICATION_AND_BINDINGS.md)
- [AI Agent & MCP Guide](AGENTS.md)
- [Companion Runtime: ULVO](https://github.com/Voidwalker-AT/ULVO)

## License

UTAVO is licensed under the [MIT License](LICENSE). Security assessment modules in `src/utavo/security/` incorporate and adapt components from SecurityWorkbench under the Apache License, Version 2.0 — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full attribution and license terms.

## Standalone Python Wheel Installation (GitHub Releases)

UTAVO operates independently without ULVO on Windows and Linux (Ubuntu x64 CLI):

```bash
python -m pip install https://github.com/Voidwalker-AT/UTAVO/releases/download/v1.3.0/utavo-1.3.0-py3-none-any.whl
utavo --version
utavo doctor --json
```

## Legal, Privacy & Optional Diagnostics

UTAVO operates **100% locally by default** with optional diagnostic reporting set to **`off`** (independent of ULVO).

- [MIT License](./LICENSE)
- [Terms of Use](./TERMS_OF_USE.md)
- [Privacy Policy](./PRIVACY_POLICY.md)
- [Telemetry Overview](./TELEMETRY.md) & [Data Inventory](./docs/privacy/DATA_INVENTORY.md)
- [Security Policy](./SECURITY.md)
- [Third-Party Notices](./THIRD_PARTY_NOTICES.md)


## Operational Dogfood Engine (`v1.3.0`)

UTAVO provides governed, non-invasive software dogfooding across **CLI**, **Windows Desktop** (`.NET UIA` + scoped `WebView2 CDP`), and **Local HTTP** targets with independent multi-channel verification, disposable-state isolation, and SHA-256 verified evidence bundles. See [`docs/DOGFOOD_ENGINE.md`](docs/DOGFOOD_ENGINE.md) for architecture, CLI (`utavo dogfood ... --json`), MCP tools (`dogfood_*`), and Desktop `Dogfood Workbench` usage.

![UTAVO Dogfood Workbench - Providers and Scenarios](docs/assets/dogfood_workbench_list.png)

![UTAVO Dogfood Workbench - Verified Run Trace](docs/assets/dogfood_pass_run.png)

### Safety Boundaries & Honest Platform Limits

- **Non-Invasive Target Contract**: UTAVO never modifies target source code, build configs, or UI hooks (no `AutomationPeer` injection, no target test hooks, no OCR).
- **Focus & Capture Safety**: Windows UIA input verifies foreground HWND/PID before sending input and refuses minimized/mismatched targets; screenshots use scoped `PrintWindow` or `WebView2 CDP` with zero full-desktop fallback.
- **Governance & Determinism**: Scenarios require explicit approval bound to `scenario_hash` (any edit invalidates approval), enforce monotonic deadlines and process-tree cleanup, and block mutating/execution `dogfood_*` tools in read-only MCP mode.
- **Custom Terminal Buffer Limitation (`UNSUPPORTED_CUSTOM_TERMINAL_BUFFER`)**: Custom-rendered terminal canvases (such as WorkCtl Terminal's WPF `Pane` without UIA `TextPattern`/`ValuePattern`) do not expose their rendered text buffer to UIA; UTAVO reports `UNSUPPORTED_CUSTOM_TERMINAL_BUFFER` rather than fabricating terminal output checks.
