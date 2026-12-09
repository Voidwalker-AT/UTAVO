# UTAVO CLI Reference (`v0.1.0-beta.1`)

Global options: `--db-path, -d <PATH>`, `--version, -v`, `--help`.

## Top-Level Commands
- `utavo doctor [--json]` ? Verify Python version, SQLite DB, central catalog integrity, and ULVO executable availability.
- `utavo info` ? Print UTAVO version and active SQLite database path.
- `utavo project ...` ? Register, list, inspect, and statically discover projects (`register`, `list`, `inspect`, `discover`).
- `utavo qualify ...` ? Inspect central catalog, classify projects, resolve qualification plans, and execute approved qualification runs.
- `utavo verify ...` ? Run consolidated verification combining centralized L0?L3 qualification with L4 project-specific suites.
- `utavo def ...` / `utavo suite ...` / `utavo run ...` ? Manage reusable L4 test definitions, project suites, and run comparisons.
- `utavo agent ...` ? Structured machine-readable JSON gateway (`capabilities`, `find-project`, `inspect-project`, `inspect-plan`, `execute`, `get-failures`, `get-evidence`, `retest-plan`, `retest-execute`, `compare-runs`, `status`).
- `utavo mcp ...` ? Start the local stdio MCP server (`utavo mcp serve` read-only default; `utavo mcp serve --allow-execution` for plan-bound execution; `utavo mcp manifest`).

## Exit Codes
- `0`: Command succeeded (or doctor healthy).
- `1`: Operational/verification failure or unhealthy doctor check.
- `2`: Invalid CLI arguments or usage error.
