# UTAVO ? Universal Test and Verification Orchestrator (`v0.1.0-beta.2`)

UTAVO is a centralized, domain-independent product qualification and independent evidence verification orchestrator for humans and AI agents.

## Why UTAVO Differs from Conventional Test Runners
- **Centralized Field-Centric Requirements (L0?L3)**: UTAVO maintains a versioned, content-hashed central catalog (`19` product profiles, `101` reusable requirements) owned independently of target projects. Projects cannot self-certify or weaken mandatory central requirements.
- **Project-Specific Tests Kept Separate (L4)**: Individual repositories still own their unit/integration suites (`pytest`, `verify.py`, etc.). UTAVO executes and reports L4 tests separately from central qualification verdicts.
- **Explicit Verification Depth (V0?V4)**: Every requirement reports both applicability level (`L0`?`L4`) and evidence strength (`V1_structural` vs `V2_behavioral`), plus explicit limitations?so static AST checks are never misreported as runtime behavioral proof.
- **Deterministic Provenance (Git & Non-Git)**: Supports clean Git HEAD provenance as well as deterministic non-Git content manifests over relevant source and dependency files.
- **ULVO Execution Backend**: Target execution runs through [ULVO (`v1.2.0`)](https://github.com/Voidwalker-AT/ULVO/releases/tag/v1.2.0) rather than silently falling back to host Python.

## Supported Domains & Profiles (`19` Profiles)
- **Deep Learning**: `deep_learning.model_experiment`, `deep_learning.image_classifier`, `deep_learning.sequence_model`, `deep_learning.vision_multimodal`, `deep_learning.generative_model`, `deep_learning.tensor_computation_library`, `deep_learning.automatic_differentiation_engine`, `deep_learning.inference_engine`, `deep_learning.training_framework`
- **Systems & Infrastructure**: `systems.runtime_orchestrator`, `systems.utility`, `observability.tracing_system`, `interoperability.protocol_bridge`
- **Software & Services**: `software.cli_application`, `software.desktop_application`, `software.background_service`, `networking.http_api`, `database.relational_database`, `ai.agent_execution_system`

## Quick Start
```bash
# Install wheel from GitHub Releases (Python >= 3.12 + ULVO v1.2.0 required)
pip install utavo-0.1.0b2-py3-none-any.whl

# Verify environment, database, catalog, and ULVO binary
utavo --version
utavo doctor
utavo doctor --json

# Register, inspect, plan, and execute qualification
utavo project register ./my-project --name my-project
utavo qualify catalog
utavo agent capabilities
utavo mcp serve
```

## Documentation
- **Installation & Configuration**: [docs/INSTALLATION.md](docs/INSTALLATION.md)
- **CLI Reference**: [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md)
- **Qualification, Depth & Bindings**: [docs/QUALIFICATION_AND_BINDINGS.md](docs/QUALIFICATION_AND_BINDINGS.md)
- **Troubleshooting**: [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)
- **AI Agent & MCP Guide**: [AGENTS.md](AGENTS.md)
- **Releases**: [GitHub Releases](https://github.com/Voidwalker-AT/UTAVO/releases)

## Known Beta Limitations (`v0.1.0-beta.2`)
- Public beta prerelease (`0.1.0b2`); not an industry certification authority.
- Behavioral DL model checks (`V2_behavioral`) require an explicit declarative `dl_model_binding` in the project contract; projects without one are evaluated structurally (`V1_structural`) plus environment/checkpoint probes (`V2_behavioral`) and report behavioral model checks as `blocked` if requested.
- Object detection (`deep_learning.object_detector`, e.g., YOLO-family models) is not yet a dedicated category profile in `v0.1.0-beta.2`; such projects are evaluated under the generic `deep_learning.model_experiment` profile.
- `dl.data_leakage_guard` is currently a `V1_structural` static code observation, not a runtime data-split proof. `V3_robustness` and `V4_empirical` depths are reserved and never claimed by Beta.2 checks.
- Mandatory requirement failures always produce `NOT_QUALIFIED`; optional requirement failures remain explicitly observable in requirement results without silently masking defects.
- Targeted retests (`utavo agent retest-plan` / `retest-execute`) return `targeted_passed_full_verification_required` and never replace full verification.
- Target execution uses process supervision and path containment via ULVO, not OS-level VM/container sandboxing.
- **Safe Cleanup**: ULVO scoped sessions clean up disposable scratch environments automatically; inspect active sessions with `ulvo --json session ls` and never manually delete canonical environments in ULVO's vault.
