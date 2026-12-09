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

## Mandatory vs. Optional Requirements & Targeted Retesting
- **Mandatory (`mandatory=true`)**: Any failing mandatory requirement causes the qualification run verdict to be `NOT_QUALIFIED`.
- **Optional (`mandatory=false`)**: Optional requirements (such as advisory category contracts) are evaluated and persisted with explicit `passed`/`failed`/`blocked` outcomes. A failing optional requirement does not force `NOT_QUALIFIED`, and must never be reported as satisfied.
- **Targeted Retesting**: After fixing a failure, `utavo agent retest-plan` and `utavo agent retest-execute` re-run only the affected scope and return `targeted_passed_full_verification_required`. Full qualification + L4 verification is always required for final acceptance.

## Declarative `dl_model_binding` Contract (`V2_behavioral` DL)
Deep learning behavioral requirements (`dl.capability.model_forward_behavior`, `dl.capability.training_step_behavior`, `dl.capability.checkpoint_roundtrip_behavior`) achieve `V2_behavioral` depth only when an explicit `dl_model_binding` is supplied in the project contract:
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
Supported binding fields:
- `module_path` (relative path inside the project root; path traversal is rejected)
- `model_class` or `factory_callable` (plus optional `factory_kwargs`)
- `input_shape` or `input_spec` (supports single tensor, list/tuple of tensors, or dict of named tensors)
- `expected_output_shape` (optional strict shape check)
- `device` (`"cpu"` by default), optional `loss_fn` / `optimizer` / `optimizer_callable`

If a behavioral capability is declared without `dl_model_binding`, UTAVO reports `blocked` rather than silently passing. UTAVO executes the behavioral probe inside an isolated ULVO scoped session (`ulvo session start/exec/close` with native `ulvo.execution_receipt.v1` out-of-band receipts) and independently validates raw numeric observations (finite outputs, exact shape match, repeatable eval, autograd loss, finite non-zero gradients, positive parameter update, frozen parameter preservation, and fresh-instance checkpoint round-trip equivalence). Infrastructure timeouts or environment preparation failures are classified as `ERROR` / `BLOCKED` and are never reported as target model defects.
