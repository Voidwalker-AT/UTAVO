# UTAVO Session-Scoped ULVO Execution & Native Receipts

## Overview
UTAVO integrates with ULVO's three-layer dynamic execution architecture via `utavo.execution.ulvo_runner`:

- **Capability Probing (`probe_ulvo_capabilities`)**: Detects whether the configured `ulvo` binary supports `--session` and `--receipt-file`.
- **Scoped Multi-Command Sessions (`UlvoExecutionSession`)**: Context manager calling `ulvo --json session start`, reusing the materialized scratch environment across multiple compatible qualification checks (`--session <session_id>`), and closing cleanly via `ulvo --json session close` with zero permanent accumulation in `vault/environments/`.
- **Authoritative Native Receipt Consumption**: When ULVO emits `ulvo.execution_receipt.v1` out-of-band via `--receipt-file`, UTAVO records `receipt_source = "native_ulvo_receipt_v1"`, `session_id`, `instance_id`, `portable_spec_hash`, `native_exit_code`, and phase timing breakdown (`materialization_ms`, `execution_ms`, `cleanup_ms`), clearly distinguished from `"utavo_legacy_stdout_normalization"`.
- **Active-Process Environment Guard**: When running against a legacy ULVO binary that lacks isolated scratch sessions, `resolve_ulvo_lifecycle` refuses to apply a global `UTAVO_ULVO_LIFECYCLE=disposable` teardown against the currently executing Python interpreter's own project (`"active_process_env_guard"`).
