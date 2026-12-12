# UTAVO

**Standalone software understanding, modular test planning, verification, and qualification workbench — works independently without ULVO, with optional ULVO acceleration.**

[![Release](https://img.shields.io/github/v/release/Voidwalker-AT/UTAVO?color=7c3aed)](https://github.com/Voidwalker-AT/UTAVO/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-7c3aed.svg)](LICENSE)
[![M8ven Verified](https://m8ven.ai/badge/mcp/voidwalker-at/utavo?variant=verified)](https://m8ven.ai/mcp/voidwalker-at/utavo?s=readme)

UTAVO analyzes software projects, structures module-aware verification plans, executes bounded test runs with strict verdict honesty (never marking all-skipped or empty runs as passed), and packages reproducible qualification evidence. It runs completely standalone using your standard Python environment and optionally accelerates execution when [ULVO](https://github.com/Voidwalker-AT/ULVO) is installed.

---

## Key Capabilities

- **100% Standalone Native Execution**: Run full discovery, planning, pytest verification, and qualification with zero dependency on ULVO (`--provider native` or automatic fallback in `--provider auto`).
- **Optional ULVO Acceleration**: Automatically detects ULVO when present for isolated session-scoped execution, or stays fail-closed when `--provider ulvo` is explicitly requested.
- **Strict Verdict Truthfulness**: Distinguishes `passed`, `failed`, `inconclusive`, `blocked`, `xfailed`, and `xpassed` outcomes; all-skipped or zero-executed suites never report false-green pass verdicts.
- **Process-Tree & Scope Safety**: Enforces working-directory containment, symlink/junction escape rejection, bounded timeouts, and full descendant process cleanup (Windows Job Objects and POSIX process groups).
- **UTAVO Desktop Workbench**: Native Tauri desktop application for Windows x64 with backend semver + SHA-256 identity pinning, structured result views, modular workbench, and offline privacy controls.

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

### Python Wheel (Windows & Linux x64)

Install directly from the verified GitHub Release wheel (PyPI publication is currently out of scope):

```bash
pip install https://github.com/Voidwalker-AT/UTAVO/releases/download/v1.2.2/utavo-1.2.2-py3-none-any.whl
```

### Scoop (Windows x64 CLI + Desktop)

```powershell
scoop bucket add ulvo-utavo https://github.com/Voidwalker-AT/scoop-bucket
scoop install ulvo-utavo/utavo
```

### Windows Installer & Portable ZIP

Download from [GitHub Releases](https://github.com/Voidwalker-AT/UTAVO/releases/tag/v1.2.2) and verify against `SHA256SUMS.txt`:

- **Installer (per-user, unsigned)**: `UTAVO-v1.2.2-windows-x64-setup.exe`
- **Portable Archive**: `UTAVO-v1.2.2-windows-x64-portable.zip` (`utavo-desktop.exe`, `WebView2Loader.dll`, `utavo.cmd`)
- **Python Distribution**: `utavo-1.2.2-py3-none-any.whl` and `utavo-1.2.2.tar.gz`

> **WinGet**: Submission PR [`microsoft/winget-pkgs#503311`](https://github.com/microsoft/winget-pkgs/pull/503311) has passed automated validation and is awaiting community review.

---

## Quick Start

```bash
# Verify installation and execution provider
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

| Surface | Status | Notes |
| :--- | :--- | :--- |
| **Windows x64 CLI (Standalone & ULVO-Integrated)** | **Supported** | Non-editable wheel, Scoop, Inno Setup installer, and portable ZIP verified |
| **Windows x64 Desktop GUI** | **Supported** | Native Tauri + WebView2 workbench (`utavo-desktop.exe`) with semver & SHA-256 backend pinning |
| **Linux x64 Native CLI (Standalone)** | **Supported** | Verified on Ubuntu x64 via non-editable wheel, symlinked venv preservation, and all 7 POSIX process-group descendant-cleanup cases (A–G) |
| **Linux Desktop GUI** | **Out of Scope** | Not targeted in this release series |
| **macOS** | **Not Supported** | Not targeted in this release series |

---

## Privacy, Telemetry & Legal

UTAVO operates **100% locally**. Optional diagnostic reporting is **disabled (`off`) by default** and never collects source code, custom tests, pytest output, secrets, or security findings.

- [Privacy Policy](PRIVACY_POLICY.md)
- [Terms of Use](TERMS_OF_USE.md)
- [Telemetry Specification](TELEMETRY.md)
- [Security Policy](SECURITY.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)
- [MIT License](LICENSE)
