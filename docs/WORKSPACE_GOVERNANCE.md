# Workspace Retention & Organization Policy (`E:\Workspace`)

## 1. Directory Ownership & Placement
- **`E:\Workspace\Active\`**: Primary actively developed repositories (`ULVO`, `UTAVO`, `AstraRun`, `DeepTrace`, `SecurityWorkbench`, `LS-NativQA`, `NexusNode`, `UGM`, `AI-Bridge`, etc.). Do not relocate active repositories while IDE handles, worktrees, or ULVO/UTAVO registrations reference them.
- **`E:\Workspace\Academic\`**: Coursework and university submissions (`sem1`–`sem5`, `100_Days_Of_Code`). Strictly protected; never auto-archived or pruned.
- **`E:\Workspace\Research\`**: Research evaluations and datasets (`Antigravity-Agent-Evaluation`). Strictly protected.
- **`E:\Workspace\Experiments\`**: Prototypes and exploratory code (`CrazyOffice`, `hintflow`, `LLM`, `Testing`). Never delete without checking dirty status and unpublished commits.
- **`E:\Workspace\Tools\`**: Third-party open-source tools and utilities (`camofox-browser`, `OmenCore`, `OmniRoute`, `pdfcraft`, `pinchtab`, `torlink`, `whichllm`, etc.).
- **`E:\Workspace\Backups\` & `E:\Workspace\Audits\`**: Historical snapshots and audit records (`Backups\AstraRun-20261010-213629`). Retain unless explicitly approved for archival/removal after verifying no unique uncommitted work exists.
- **`E:\Workspace\temp\`, `.tmp\`, `.tmp.driveupload\`, `TempTarget\`**: Scratch/transient directories. Eligible for reviewed cleanup plans only after confirming zero active consumers.

## 2. Explicit Resource Retention Categories
- **Essential / Protected**: Active source repositories, uncommitted user work, academic projects, research experiments, datasets, model weights, legacy SQLite databases, and unknown-ownership resources.
- **Regenerable**: `target/`, `build/`, `dist/`, `__pycache__/`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `*.egg-info/`. Only prune with an approved plan after weighing offline rebuild cost.
- **Disposable**: Explicitly marked test fixtures (`.utavo_lifecycle.json` with `{"lifecycle_mode": "disposable"}`) and temporary verification sandboxes under `%TEMP%`.
- **Unknown**: Any directory or ULVO environment lacking verified ownership metadata (e.g., `env_crossmodallab_a4872f01b9da`) is **protected by default** until investigated.

## 3. ULVO–UTAVO Environment Lifecycle Contract
- Every project or fixture declares its intended ULVO environment lifecycle explicitly via `UlvoLifecycleMode` (`persistent`, `reusable`, or `disposable`) or `.utavo_lifecycle.json`, rather than relying on directory-name heuristics.
- Reusable/disposable verification runs must never silently accumulate persistent environments in `E:\Workspace\Active\ULVO\vault\environments\python\`.
- Live reclamation requires an exact, reviewed plan with a deterministic `plan_id` and revalidation before execution.
