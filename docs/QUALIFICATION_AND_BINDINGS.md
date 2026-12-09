# UTAVO Qualification, Verification Depth & Declarative Bindings

## Applicability Hierarchy (L0?L4)
- **L0 (Universal)**: Runtime/orchestrator resolvability (`universal.ulvo_runtime_resolvable`).
- **L1 (Domain)**: Domain root validity and baseline invariants.
- **L2 (Product Category)**: Category-specific mandatory requirements (e.g., `deep_learning.image_classifier`, `systems.runtime_orchestrator`, `database.relational_database`).
- **L3 (Capability)**: Requirements activated only when a project declares a specific capability (e.g., `dl.checkpoint_artifact`, `dl.behavioral_model_binding`).
- **L4 (Project-Specific)**: Repository-owned test suites (`pytest`, `verify.py`), executed and reported separately from central L0?L3 verdicts.

## Verification Depth (V0?V4)
Every requirement records `verification_mode`, `required_depth`, `verification_depth`, `depth_achieved`, and `evidence_limitations`:
- **V0 (`V0_identified`)**: Capability or artifact detected without verification.
- **V1 (`V1_structural`)**: Static AST, manifest, or persisted artifact inspection (ignores comments/docstrings). Cannot satisfy behavioral requirements.
- **V2 (`V2_behavioral`)**: Runtime execution inside ULVO (e.g., DL framework autograd probe, checkpoint tensor loading, target model forward/backward/optimizer/checkpoint round-trip, CLI/HTTP/DB behavioral checks).
- **V3 (`V3_robustness`) / V4 (`V4_empirical`)**: Reserved for robustness stress and empirical dataset benchmarks (never claimed by V1/V2 checks).

## Deterministic Provenance (Git & Non-Git)
- **Git repositories**: Clean `git HEAD` + `git_dirty == False` required for fresh claim verification.
- **Non-Git directories**: Deterministic SHA-256 content manifest (`source_identity_kind: "non_git_content_manifest"`) over relevant source and dependency files, excluding datasets, checkpoints, build outputs, and evidence folders. Unchanged source stays fresh (`supported`); modifying relevant source or dependencies invalidates evidence (`stale_evidence`).

## Declarative `dl_model_binding` Contract (V2 Behavioral DL)
To enable `dl.capability.model_forward_behavior`, `dl.capability.training_step_behavior`, and `dl.capability.checkpoint_roundtrip_behavior`, pass `dl_model_binding` in the project contract:
```json
{
  "dl_model_binding": {
    "module_path": "my_model",
    "factory_callable": "build_model",
    "factory_kwargs": {"num_classes": 10},
    "input_shape": [2, 3, 32, 32],
    "input_dtype": "float32",
    "expected_output_shape": [2, 10]
  }
}
```
If a behavioral capability is declared without `dl_model_binding`, UTAVO reports `blocked` rather than silently passing.
