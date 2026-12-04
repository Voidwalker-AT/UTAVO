# UTAVO (Universal Test and Verification Orchestrator)

> Centralized local-first testing module paired with ULVO for runtime and environment management.

*(Formerly ProofStack; temporary `proofstack` CLI and Python import aliases are retained for backward compatibility.)*

## Module Boundary

- **UTAVO** owns the shared test library, project suites, run history, evidence, and comparisons.
- **ULVO** owns language runtimes, dependencies, and project environments.
- Development clients (such as Gemini Web and LocalBridge) are optional development tools, not runtime dependencies of UTAVO.

## Installation

```bash
# Materialize the project environment with ULVO or uv, then install editable
uv pip install -e ".[dev]"
```

This installs:
- `utavo` (primary CLI)
- `proofstack` (temporary compatibility alias)

## Usage

### Project Registry & Read-Only Discovery

```bash
utavo project add /path/to/your/project --name "My Project"
utavo project list
utavo project analyze <project-id>
utavo project show <project-id> --snapshots
```

### Centralized Testing via ULVO

```bash
utavo def add pytest-unit --adapter pytest --target tests
utavo def list
utavo suite add <project-id> <def-id> --name unit-pass --target tests/test_pass.py --approve
utavo suite list
utavo run execute <suite-id>
utavo run list
utavo run show <run-id>
utavo run compare <baseline-run-id> <candidate-run-id>
```

## Database & Legacy Preservation

Default SQLite database location:
- **Windows**: `%LOCALAPPDATA%\UTAVO\utavo.db`
- **macOS**: `~/Library/Application Support/UTAVO/utavo.db`
- **Linux**: `~/.local/share/utavo/utavo.db`

If a legacy ProofStack database already exists at the previous default location (`ProofStack\proofstack.db` / `proofstack/proofstack.db`) and no `utavo.db` exists yet, UTAVO automatically opens and preserves the existing database in place rather than starting an empty database.

Override via:
- `UTAVO_DB_PATH` (or legacy `PROOFSTACK_DB_PATH`)
- `--db-path /path/to/custom.db`

## Development

```bash
pytest -v
ruff check src/utavo tests/
mypy src/utavo
```

Historical Phase 0 records are preserved in `PHASE_0_IMPLEMENTATION_REPORT.md`.

## License

MIT License.
