# UTAVO Troubleshooting Guide

- **ULVO not found (`utavo doctor` fails `ulvo_runtime`)**: Install ULVO `v1.2.0` on `PATH` or set `UTAVO_CANDIDATE_ULVO=/path/to/ulvo.exe`.
- **Behavioral check returns `blocked`**: Declare a valid `dl_model_binding` in the project contract or remove the behavioral capability if only structural + environment checks are intended.
- **`verify_agent_claim` returns `stale_evidence`**: For Git repos, ensure a clean working tree matching the run's `git_head`. For non-Git directories, re-run verification after modifying source or dependency files (`requirements.txt`, `pyproject.toml`, `.ulvo/manifest.toml`).
- **Plan execution rejected**: Explicit approval (`--approve` / `approved=true`) and the exact `consolidated_plan_id` / `plan_id` are required.
