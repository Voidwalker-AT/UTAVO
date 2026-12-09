# UTAVO Troubleshooting Guide

- **ULVO not found (`utavo doctor` fails `ulvo_runtime`)**: Install ULVO `v1.2.0` on `PATH` or set `UTAVO_CANDIDATE_ULVO=/path/to/ulvo.exe`.
- **Behavioral check returns `blocked`**: Declare a valid `dl_model_binding` in the project contract or remove the behavioral capability if only structural + environment checks are intended.
- **`verify_agent_claim` returns `stale_evidence`**: For Git repos, ensure a clean working tree matching the run's `git_head`. For non-Git directories, re-run verification after modifying source or dependency files (`requirements.txt`, `pyproject.toml`, `.ulvo/manifest.toml`).
- **Plan execution rejected**: Explicit approval (`--approve` / `approved=true`) and the exact `consolidated_plan_id` / `plan_id` are required.


## ULVO Session Preparation vs. Target Execution Timeouts

UTAVO separates ULVO environment materialization (`prep_timeout_seconds`, default 180s) from target probe execution (`timeout_seconds`, default 150s). On Windows, first-time imports of large native libraries such as PyTorch in a newly materialized scratch session can take longer due to cold DLL and filesystem loading. If a run reports `infrastructure_timeout`, verify ULVO health (`utavo doctor --json`) and increase `UTAVO_DL_PREP_TIMEOUT_SECONDS` or `UTAVO_DL_EXEC_TIMEOUT_SECONDS` rather than treating the result as a model defect.

## Safe Session & Environment Cleanup

UTAVO closes its ULVO scoped sessions automatically upon completion. If a run is interrupted externally, inspect active sessions with `ulvo --json session ls` and close any orphaned session with `ulvo --json session close <session_id>`. Do not manually delete canonical environments under ULVO's vault directory.
