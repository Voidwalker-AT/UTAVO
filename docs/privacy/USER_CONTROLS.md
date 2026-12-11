# UTAVO User Privacy Controls
- **CLI:** `utavo legal license|terms|privacy`, `utavo telemetry status|enable|disable|preview|export|clear`.
- **Desktop GUI:** `Settings -> Privacy & Diagnostics` panel (independent of ULVO).
- **MCP:** Read-only `telemetry_status` tool; agents cannot silently enable telemetry.
- **Non-Interactive Safety:** Never prompts in non-interactive mode and never pollutes `--json` stdout.
