# UTAVO Optional Diagnostic Reporting & Telemetry

UTAVO is **local-first** and defaults to **`off`**.

- **CLI controls:**
  - `utavo legal license | terms | privacy`
  - `utavo telemetry status [--json]`
  - `utavo telemetry enable --level basic|extended`
  - `utavo telemetry disable`
  - `utavo telemetry preview [--json]`
  - `utavo telemetry export --output <path>`
  - `utavo telemetry clear`
- **Desktop GUI controls:** `Settings -> Privacy & Diagnostics` (independent of ULVO, defaulting to Disabled).
- **MCP / Agent boundary:** Read-only status & manual local export preview; agents cannot silently enable telemetry.
- **Detailed docs:** [`DATA_INVENTORY.md`](./docs/privacy/DATA_INVENTORY.md), [`RETENTION_POLICY.md`](./docs/privacy/RETENTION_POLICY.md), [`TELEMETRY_ARCHITECTURE.md`](./docs/privacy/TELEMETRY_ARCHITECTURE.md), [`USER_CONTROLS.md`](./docs/privacy/USER_CONTROLS.md).
