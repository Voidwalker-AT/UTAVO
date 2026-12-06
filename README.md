# UTAVO (Universal Test and Verification Orchestrator)

> Centralized, domain-independent testing and verification unit paired with ULVO for managed runtime and environment execution.

UTAVO is a **universal centralized testing and verification product** supporting multiple technical domains, product categories, capability requirements, reusable product bindings, specialized test packs, project-specific L4 verification, historical comparison, targeted retesting, and structured AI-agent interaction. It is not a deep-learning-only framework.

*(Historically originated as ProofStack. The legacy `proofstack` Python import shim and `proofstack` CLI alias have been intentionally retired; `utavo` is now the sole public package and executable.)*

## Implemented Capabilities

- **Centralized Qualification Catalogs (L0–L3)**:
  - CLI applications (`software.cli_application`)
  - Relational databases (`database.relational_database`)
  - Bounded deep learning numerical, inference, automatic differentiation, and training qualification (`dl.*`)
- **Reusable Product Bindings**: Structured protocol and Python-callable bridge execution isolated inside ULVO-managed runtimes.
- **Consolidated Product Verification (`utavo verify`)**: Combines centralized qualification with project-specific L4 test suites under explicit approval-bound plans (`qualification_first` and `diagnostic_continue` policies).
- **Historical Comparison (`utavo agent compare-runs`)**: Qualification, consolidated, and L4 run comparison with explicit comparability semantics (`expected_product_revision`, `verification_criteria_change`, `runtime_or_env_change`, `insufficient_provenance`).
- **Targeted Retesting (`utavo agent retest-plan` / `retest-execute`)**: Mandatory prerequisite closure (including L0 runtime checks) with strict partial-verification semantics (`targeted_passed_full_verification_required`; never auto-upgraded to full product acceptance).
- **UTAVO Agent Gateway (`utavo agent`)**: Structured JSON CLI and Python SDK (`utavo.gateway.AgentGateway`) with bounded seek/read evidence retrieval, lossless Base64 pagination, classified & paginated failure extraction, and verification status tracking.
- **ULVO-Managed Execution**: UTAVO owns requirements, plans, evidence, and verdicts; ULVO owns runtimes, dependencies, and isolated project environments.

## Planned Capabilities (Not Yet Implemented)

- Model Context Protocol (MCP) server transport over `AgentGateway`
- Additional technical domain catalogs (APIs, networking, systems/OS, desktop, web)
- Stronger OS-level container/sandbox execution isolation
- GPU/CUDA qualification and framework-specific DL bindings

## Installation

```bash
# Materialize the project environment with ULVO or uv, then install
uv pip install .
# Or editable for development:
uv pip install -e ".[dev]"
```

This installs the `utavo` CLI and `utavo` Python package exclusively.

## Usage

### Project Registry & Read-Only Discovery

```bash
utavo project add /path/to/your/project --name "My Project"
utavo project list
utavo project analyze <project-id>
utavo project show <project-id> --snapshots
```

### Consolidated Verification & Qualification

```bash
utavo qualify profiles
utavo qualify catalog
utavo verify plan <project-id>
utavo verify run <project-id> --approve --plan-id <consolidated_plan_id>
```

### AI-Native Agent Gateway (`utavo agent`)

See `AGENTS.md` and `docs/architecture/011-agent-gateway-and-integration.md` / `012-verification-history-and-agent-feedback-loop.md`:

```bash
utavo agent capabilities
utavo agent find-project --query <name>
utavo agent plan <project-id> --detail compact
utavo agent execute <project-id> --plan-id <plan_id> --approve --detail compact
utavo agent get-failures <run_id> --offset 0 --limit 25
utavo agent get-evidence <qual_run_id> --artifact-id <ref> --max-bytes 4096 --encoding base64
utavo agent retest-plan <project-id> --source-run-id <run_id>
utavo agent compare-runs <baseline_run_id> <candidate_run_id> --detail compact
utavo agent status <project-id>
```

### Centralized L4 Project-Specific Testing via ULVO

```bash
utavo def add pytest-unit --adapter pytest --target tests
utavo suite add <project-id> <def-id> --name unit-pass --target tests/test_pass.py --approve
utavo run execute <suite-id>
utavo run compare <baseline-run-id> <candidate-run-id>
```

## Database & Legacy Preservation

Default SQLite database location:
- **Windows**: `%LOCALAPPDATA%\UTAVO\utavo.db`
- **macOS**: `~/Library/Application Support/UTAVO/utavo.db`
- **Linux**: `~/.local/share/utavo/utavo.db`

To avoid stranding existing user data, if a legacy `ProofStack\proofstack.db` exists and no `UTAVO\utavo.db` exists yet, UTAVO preserves and opens that database in place without requiring any `proofstack` Python package or CLI. Override via `UTAVO_DB_PATH` (or legacy `PROOFSTACK_DB_PATH`) or `--db-path`.

## Development

```bash
ulvo run --keep-env . python -m pytest -v
ruff check src/utavo tests/
mypy src/utavo
```

Historical Phase 0 records are preserved in `PHASE_0_IMPLEMENTATION_REPORT.md`.

## License

MIT License.
