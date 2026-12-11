# UTAVO — Universal Test and Verification Orchestrator

[![Release](https://img.shields.io/badge/release-v1.1.0-blue.svg)](https://github.com/Voidwalker-AT/UTAVO/releases)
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
- **AI Agent Gateway & MCP (`utavo agent`, `utavo mcp serve`)**: `41` unified operations (including `inspect_providers` and `discover_environments`) exposed with schema parity across CLI, Python `AgentGateway`, and local stdio JSON-RPC 2.0 MCP.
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

- **Supported Platform**: Windows 10/11 x64 (`x86_64`) with Python `3.12+` (64-bit) and [ULVO v1.4.0+](https://github.com/Voidwalker-AT/ULVO) for managed execution (read-only inspection works without ULVO). **Windows x86 (32-bit) is unsupported.**
- **Windows x64 Installer & Portable ZIP**: Built with Inno Setup 6 (`UTAVO-v1.0.0-windows-x64-setup.exe`, unsigned per-user installer) and portable archive (`UTAVO-v1.0.0-windows-x64-portable.zip`), plus Python wheel (`utavo-1.0.0-py3-none-any.whl`) and sdist (`utavo-1.0.0.tar.gz`).
- **Package Managers (Current Status)**:
  - **GitHub Releases**: Release assets and checksums are staged and locally verified; public release publication depends on authenticated GitHub release upload.
  - **PyPI (`utavo`)**: Wheel and sdist metadata are validated locally; not yet published to PyPI (`pip install utavo` is not yet live).
  - **WinGet (`VoidwalkerAT.UTAVO`)**: Manifests validated with `winget validate`; not yet submitted to `microsoft/winget-pkgs`.
  - **Scoop**: Manifest prepared; not yet published to a public Scoop bucket.

See [docs/INSTALLATION.md](docs/INSTALLATION.md) for full install, upgrade, and uninstall instructions.

---

## Verdict Semantics

| Verdict | Meaning |
| --- | --- |
| `VERIFIED_PASS` | Executed assertions and observations passed independently within the exercised scope. |
| `VERIFIED_FAIL` | Target failed one or more independent behavioral, structural, or observation assertions. |
| `BLOCKED` | Execution prevented by safety authority, path containment, missing approval, stale plan hash, or policy. |
| `ERROR` / `TIMEOUT` | Infrastructure error or bounded timeout (never promoted to a passing verdict). |
| `NOT_VERIFIED` | Scope or mandatory whole-product requirements were not fully exercised (`whole_product_qualified: false`). |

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
