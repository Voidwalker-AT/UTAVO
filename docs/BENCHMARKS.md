# UTAVO Benchmarks & Verification Evidence

All metrics below come directly from recorded local verification runs on Windows x64 with UTAVO `v1.0.0` and ULVO `v1.4.0`. No metrics are extrapolated or estimated.

## 1. Software Understanding Benchmark (22-Target Independent Review)

Evaluated across `22` heterogeneous repositories spanning Python, Rust, TypeScript/React, Go, C/C++, and multi-language workspaces:

| Metric | Measured Result |
| --- | --- |
| Macro Language F1 | `0.8319` |
| Micro Language Precision | `0.6389` |
| Micro Language Recall | `0.9200` |
| Micro Language F1 | `0.7541` |

### Known Classification Limitations (Honest Failure Modes)

Static onboarding heuristics remain intentionally conservative and inspectable rather than opaque:
- Multi-surface CLI + workbench repositories can be classified as `software.cli_application` when CLI entrypoints outweigh secondary surfaces.
- Research repositories combining training scripts and tracing/analysis code can be classified under `deep_learning.model_experiment` instead of an observability profile.
- Storage/graph prototypes with SQL schemas can be classified as `database.relational_database`.

Users and agents should review `utavo suggest --json` output and override classifications explicitly via `classify_project` when needed.

## 2. Full Zero-Skip Regression & Adversarial Workbench Verification

- **Complete Zero-Skip Regression Suite (`pytest -v`, real ULVO `v1.4.0` backend)**: `278` collected, **`278` passed, `0` failed, `0` errors, `0` skipped** (`RC=0`, `1399.76s`).
- **Adversarial Workbench Suite (`tests/test_final_adversarial_workbench.py`)**: `5` passed, `0` failed in `8.88s` (covers stale-plan rejection, approval invalidation on source mutation, execution-boundary safety blocking, and independent observation evaluation).
- **Central Catalog Integrity**: `20` profiles, `109` versioned requirements loaded and verified via `utavo doctor --json`.
- **MCP & AgentGateway Parity**: `39` tools verified with identical schemas across `utavo mcp manifest`, `utavo agent`, and `utavo.gateway.AgentGateway`.

## 3. Installed CLI & Zero-Leak ULVO Delegation

Verified on the staged installed Windows x64 distribution (`bin\utavo.cmd` delegating through `ulvo exec -- uv run --python ">=3.12" --no-project --with <wheel> utavo`):
- `utavo --version`: `RC=0` (`UTAVO version 1.0.0`)
- `utavo doctor --json`: `RC=0`, `"ok": true`, `database_ready: true`, `ulvo_runtime: ulvo 1.4.0`
- `utavo mcp manifest`: `RC=0`
- Unmanaged `%LOCALAPPDATA%\utavo` virtual environment created: `false`
- OS-drive `%LOCALAPPDATA%\uv\cache` modified: `false` (all wheel materialization routed through ULVO's canonical `UV_CACHE_DIR`).
