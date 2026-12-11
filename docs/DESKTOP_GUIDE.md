# UTAVO Desktop Workbench Guide

`utavo-desktop.exe` is a Tauri v2 + React 19 + TypeScript desktop shell over UTAVO's validated CLI and ULVO-managed execution backend.

## Prerequisites

- Windows 10 or Windows 11 (x64)
- Microsoft Edge WebView2 Runtime (pre-installed on Windows 11)
- [ULVO v1.4.0+](https://github.com/Voidwalker-AT/ULVO) for managed runtime execution

## Launching the Desktop Workbench

- **Installed build**: Open **UTAVO Desktop** from the Start Menu or Desktop shortcut, or run `utavo-desktop.exe` from your install directory.
- **Portable build**: Extract `UTAVO-v1.0.0-windows-x64-portable.zip` and run `utavo-desktop.exe` alongside `WebView2Loader.dll` and `bin\utavo.cmd`.

## Primary Workspace Views

1. **Startup Health & Environment Banner**: Runs `utavo doctor --json` on launch to verify database readiness, central catalog status (`20` profiles, `109` requirements), and ULVO connectivity.
2. **Project Onboarding & Architecture Map**: Select or register target projects, inspect detected subsystems/modules, and edit architecture boundaries without mutating the target repository.
3. **Qualification & Scoped Workbench**: Choose verification scope (`whole_product`, `single_module`, `selected_modules`, `cross_module_integration`, `selected_features`, `selected_tests`), review resolved requirements (`L0–L4`) and depth (`V0–V4`), approve plans, and inspect independent verdicts.
4. **Run History & Comparison**: Browse persisted SQLite runs, inspect bounded failure logs/evidence, and compare baseline vs. candidate runs.
5. **Security & Loopback Resilience**: Run read-only repository security scans (`internal-repository`) or strictly `127.0.0.1` loopback resilience profiles (`approved-resilience`) with explicit scope validation.

## Screenshots & Interactive GUI Verification Status

Real interactive desktop screenshots are **not** bundled yet because automated release verification runs in a non-interactive CLI session without fabricating or mocking GUI renders. Before publishing desktop screenshots to `docs/assets/screenshots/`, an interactive operator should verify:

- [ ] `utavo-desktop.exe` launches cleanly with zero blank-screen or WebView2 errors.
- [ ] Startup health banner shows `ok: true` with ULVO `v1.4.0+` detected.
- [ ] Project registration and architecture discovery populate module cards.
- [ ] Scoped plan resolution and approval gates display exact `plan_id` and verdicts.
- [ ] Run history comparison and Security views render cleanly at 1280×720 and 1920×1080.
