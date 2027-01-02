<p align="left"><img src="docs/branding/utavo-icon-128.png" alt="UTAVO" width="72" height="72" /></p>

# UTAVO

[![Release](https://img.shields.io/github/v/release/Voidwalker-AT/UTAVO?color=7c3aed)](https://github.com/Voidwalker-AT/UTAVO/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-7c3aed.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64%20%7C%20Linux%20x64%20CLI-lightgrey.svg)](docs/INSTALLATION.md)
[![Python](https://img.shields.io/badge/python-3.12%2B-3776AB.svg)](pyproject.toml)
[![M8ven Score](https://m8ven.ai/badge/mcp/voidwalker-at/utavo)](https://m8ven.ai/mcp/voidwalker-at/utavo?s=readme)

UTAVO analyzes software projects, structures module-aware verification plans, executes bounded test runs with strict verdict honesty (never marking all-skipped or empty runs as passed), and packages reproducible qualification evidence. It runs completely standalone using your standard Python environment and optionally accelerates execution when [ULVO](https://github.com/Voidwalker-AT/ULVO) is installed.

---

## Key Capabilities

- **Software Understanding & Onboarding (`utavo inspect`, `utavo suggest`)**: Static AST and manifest inspection across Python (`pyproject.toml`), Rust (`Cargo.toml`), JavaScript/TypeScript (`package.json`, `tauri.conf.json`), SQL schemas, and read-only PE/CLI-help inspection.
- **Modular Testing Workbench (`utavo workbench`)**: Discover and edit subsystem architecture, scope plans (`whole_product`, `single_module`, `selected_modules`, `cross_module_integration`, `selected_features`, `selected_tests`), enforce source-bound approval invalidation, and compare persisted SQLite runs.
- **Security & Loopback Resilience Lab (`utavo security`)**: Four authorization-gated profiles (`safe-external`, `authorized-active`, `internal-repository`, `approved-resilience`), 8-class read-only source security analysis with secret redaction, scope-validated scanner parsers (Nmap XML, HTTPX, Nuclei, Subfinder), and a `127.0.0.1`-only loopback resilience lab.
- **Execution-Boundary Safety**: `SafetyAuthority`, path/reparse-point containment, and argument validation run before any subprocess is spawned.
- **Standalone Native Execution + Optional ULVO Acceleration (`utavo provider`)**: Runs out of the box using `NativeExecutionProvider` (bounded subprocess control, process-tree cleanup, read-only runtime/environment discovery, and `utavo.native_execution_receipt.v1` receipts) with deterministic `auto | native | ulvo` selection. When [ULVO v1.4.0+](https://github.com/Voidwalker-AT/ULVO) is installed, UTAVO optionally accelerates runs with canonical vault deduplication and ULVO-native receipts.
- **AI Agent Gateway & MCP (`utavo agent`, `utavo mcp serve`)**: `62` MCP tools (including `inspect_providers`, `discover_environments`, and 19 Durable Dogfood Engine tools) exposed with schema parity across CLI, Python `AgentGateway`, and local stdio JSON-RPC 2.0 MCP.
- **Desktop Workbench (`utavo-desktop.exe`)**: Tauri v2 + React 19 + TypeScript shell over UTAVO's validated backend with standalone health diagnostics, execution provider selection (`auto` / `native` / `ulvo`), runtime discovery, project/module views, verdicts, approval controls, run history comparison, and Security views.

---

## Desktop Qualification Workbench

| Overview & Backend Health | Modular Workbench |
| :---: | :---: |
| ![UTAVO Overview](docs/assets/screenshots/utavo-overview.png) | ![UTAVO Workbench](docs/assets/screenshots/utavo-workbench.png) |

| Qualification Catalog | Settings, Providers & Privacy |
| :---: | :---: |
| ![UTAVO Catalog](docs/assets/screenshots/utavo-catalog.png) | ![UTAVO Settings](docs/assets/screenshots/utavo-settings.png) |

---

## Installation

### Windows Installer (Recommended — Full Desktop + CLI + Dogfood, No Scoop or Git Required)

Download and run the standalone per-user Windows x64 installer from [GitHub Releases (`v1.5.2`)](https://github.com/Voidwalker-AT/UTAVO/releases/tag/v1.5.2):

- **Direct Download**: [`UTAVO-v1.5.2-windows-x64-setup.exe`](https://github.com/Voidwalker-AT/UTAVO/releases/download/v1.5.2/UTAVO-v1.5.2-windows-x64-setup.exe)
- **Checksums**: [`SHA256SUMS.txt`](https://github.com/Voidwalker-AT/UTAVO/releases/download/v1.5.2/SHA256SUMS.txt)

The installer provisions `utavo-desktop.exe` (UTAVO Workbench), an app-owned Python `3.12+` virtual environment (`.venv`) containing the hash-verified `utavo-1.5.2` CLI and `[dogfood]` dependencies (automatically bootstrapping an isolated private Python `3.12.10` runtime if Python `3.12+` is not installed), sibling `utavo.exe` + `utavo.cmd`, Start Menu shortcuts, optional Desktop icon, and deduplicated user `PATH` integration without requiring administrator privileges. Upgrading and uninstalling preserve your existing SQLite database at `%LOCALAPPDATA%\UTAVO\utavo.db`.

> **Unsigned Installer Notice**: `UTAVO-v1.5.2-windows-x64-setup.exe` is an unsigned open-source installer. Windows SmartScreen may show a prompt on first run; verify the SHA-256 hash against `SHA256SUMS.txt` before proceeding.

### Scoop (Windows x64 CLI + Desktop)

```powershell
scoop bucket add voidwalker-at https://github.com/Voidwalker-AT/scoop-bucket
scoop install voidwalker-at/utavo
```

### Python Wheel (Windows & Linux x64 CLI)

Install directly from the verified GitHub Release wheel (PyPI publication is currently out of scope):

```bash
# Recommended isolated install with uv tool (includes Dogfood dependencies)
uv tool install "utavo[dogfood] @ https://github.com/Voidwalker-AT/UTAVO/releases/download/v1.5.2/utavo-1.5.2-py3-none-any.whl"

# Or inside a standard Python 3.12+ virtual environment
python -m venv .venv
.venv/Scripts/python -m pip install "utavo[dogfood] @ https://github.com/Voidwalker-AT/UTAVO/releases/download/v1.5.2/utavo-1.5.2-py3-none-any.whl"
```

### Portable ZIP & Distribution Files

Download from [GitHub Releases (`v1.5.2`)](https://github.com/Voidwalker-AT/UTAVO/releases/tag/v1.5.2) and verify against `SHA256SUMS.txt`:

- **Portable Archive**: [`UTAVO-v1.5.2-windows-x64-portable.zip`](https://github.com/Voidwalker-AT/UTAVO/releases/download/v1.5.2/UTAVO-v1.5.2-windows-x64-portable.zip)
- **Python Distribution**: [`utavo-1.5.2-py3-none-any.whl`](https://github.com/Voidwalker-AT/UTAVO/releases/download/v1.5.2/utavo-1.5.2-py3-none-any.whl) and [`utavo-1.5.2.tar.gz`](https://github.com/Voidwalker-AT/UTAVO/releases/download/v1.5.2/utavo-1.5.2.tar.gz)

### WinGet & Chocolatey Status

- **WinGet (`VoidwalkerAT.UTAVO`)**: Submission PR [`microsoft/winget-pkgs#503311`](https://github.com/microsoft/winget-pkgs/pull/503311) is being updated to `v1.5.2` with schema `1.28.0` (CLA signed) and is pending upstream community review/merge.
- **Chocolatey**: A thin package definition wrapping `UTAVO-v1.5.2-windows-x64-setup.exe` is prepared; public publication on Chocolatey Community Repository requires operator submission.

### Upgrading & Troubleshooting

- **Scoop upgrade**: Run `scoop update && scoop update utavo`. Your SQLite database (`%LOCALAPPDATA%\UTAVO\utavo.db`), registered projects, approvals, and Dogfood runs are preserved.
- **Installer upgrade**: Run the new `UTAVO-v*-windows-x64-setup.exe`; the preserved Inno Setup `AppId` upgrades in place while keeping your database intact.
- **Verification**: Run `utavo --version` and `utavo doctor --json` after upgrading to confirm CLI and provider health.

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
- **Windows x64 Installer & Portable ZIP (`v1.4.1`)**: Built with Inno Setup 6 (`UTAVO-v1.4.1-windows-x64-setup.exe`, unsigned per-user installer provisioning Desktop + app-owned Python `.venv` + `[dogfood]` dependencies) and portable archive (`UTAVO-v1.4.1-windows-x64-portable.zip`), plus Python wheel (`utavo-1.4.1-py3-none-any.whl`), sdist (`utavo-1.4.1.tar.gz`), and `SHA256SUMS.txt`.
- **Desktop Backend Identity & Compatibility (`v1.4.1`)**: `utavo-desktop.exe` enforces semver compatibility (`>=1.1.3, <2.0.0`), rejects older/incompatible `utavo` binaries on `PATH` with actionable recovery instructions, pins the verified backend executable by SHA-256 identity in Tauri state so health checks and executions use the exact same binary, and exposes full backend identity diagnostics in Settings.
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
utavo provider status --provider native

# Run bounded pytest verification standalone (no ULVO required)
utavo verify pytest tests/ --provider native --json

# Optional: inspect provider status with ULVO auto-detection
utavo provider status --provider auto

# Inspect privacy defaults and legal docs offline
utavo telemetry status
utavo legal privacy
```

---

## Platform Support Matrix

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

## Branding & CLI Logo

Canonical UTAVO vector and raster icons live in `docs/branding/` (`utavo-icon.svg`, `utavo-icon-mono.svg`, PNGs `16..512`, and multi-resolution `utavo-icon.ico`) and are packaged into the Tauri desktop app and Windows installer (`apps/utavo-desktop/src-tauri/icons/`).

Inspect the adaptive 5-tier terminal logo (TrueColor, ANSI 256, ANSI 16, Monochrome Unicode, and 7-bit ASCII) via:

```bash
utavo logo
utavo logo --tier unicode_mono
utavo logo --ascii
utavo logo --json
```
