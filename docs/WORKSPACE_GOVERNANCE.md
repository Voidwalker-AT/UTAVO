# Workspace Retention & Organization Policy

## 1. Directory Ownership & Placement
- **Active Repositories**: Primary actively developed repositories (such as `ULVO` and `UTAVO`). Do not relocate active repositories while IDE handles, worktrees, or ULVO/UTAVO registrations reference them.
- **Protected User Projects & Datasets**: Academic coursework, research evaluations, datasets, and model checkpoints are strictly read-only and protected; never auto-archive, modify, or prune them.
- **Prototypes & Exploratory Work**: Never delete without checking dirty status and unpublished commits.
- **Backups & Audit Records**: Retain unless explicitly approved for archival/removal after verifying no unique uncommitted work exists.
- **Transient Scratch Directories** (`.tmp/`, temporary test sandboxes): Eligible for reviewed cleanup plans only after confirming zero active consumers.

## 2. Explicit Resource Retention Categories
- **Essential / Protected**: Active source repositories, uncommitted user work, protected user projects, research experiments, datasets, model weights, SQLite databases, and unknown-ownership resources.
- **Regenerable**: `target/`, `build/`, `dist/`, `__pycache__/`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `*.egg-info/`. Only prune with an approved plan after weighing offline rebuild cost.
- **Disposable**: Explicitly marked test fixtures (`.utavo_lifecycle.json` with `{"lifecycle_mode": "disposable"}`) and temporary verification sandboxes under system temp directories.
- **Unknown**: Any directory or ULVO environment lacking verified ownership metadata is **protected by default** until investigated.

## 3. ULVO-UTAVO Environment Lifecycle & Isolation Contract
- Every project or fixture declares its intended ULVO environment lifecycle explicitly via `UlvoLifecycleMode` (`persistent`, `reusable`, or `disposable`) or `.utavo_lifecycle.json`, rather than relying on directory-name heuristics.
- Scoped ULVO sessions are strictly bound to a single canonical `project_root` and runtime specification hash; cross-project session reuse is rejected with `SESSION_ISOLATION_VIOLATION`.
- Reusable/disposable verification runs must never silently accumulate persistent environments in `<ULVO_ROOT>/vault/environments/python/`.
- Live reclamation requires an exact, reviewed plan with a deterministic `plan_id` and revalidation before execution.
