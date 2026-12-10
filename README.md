# UTAVO — Universal Test and Verification Orchestrator (`v1.0.0`)

UTAVO is a centralized, domain-independent product qualification, security assessment, and independent evidence verification platform for humans, AI agents, and desktop operators.

## Why UTAVO Differs from Conventional Test Runners
- **Centralized Field-Centric Requirements (`L0–L3`)**: UTAVO maintains a versioned, content-hashed central catalog (`20` product profiles, `103` reusable requirements) owned independently of target projects. Projects cannot self-certify or weaken mandatory central requirements.
- **Project-Specific Tests Kept Separate (`L4`)**: Individual repositories still own their unit/integration suites (`pytest`, `verify.py`, etc.). UTAVO executes and reports L4 tests separately from central qualification verdicts.
- **Explicit Verification Depth (`V0–V4`) & Universal Conclusions**: Every requirement and conclusion separates applicability level (`L0–L4`) from achieved verification depth (`V0_unverified`, `V1_structural`, `V2_behavioral`, `V3_robustness`, `V4_real_world`), reporting exact denominators without invented universal scores.
- **AST-Based Universal Onboarding, Product Boundary Reasoning & Black-Box Inspection**: `utavo inspect` analyzes Python ASTs (separating primary product surfaces from embedded internal models/storage) plus `pyproject.toml`, `Cargo.toml`, `package.json`, `tauri.conf.json`, and SQL schemas, and supports strictly read-only PE/help-taxonomy black-box inspection and host Windows service queries.
- **Integrated Security Profiles, Evidence-Backed Assessments & Loopback Resilience Lab (`utavo security`)**: Consolidates 4 authorization-gated security profiles (`safe-external`, `authorized-active`, `internal-repository`, `approved-resilience`), 8-class read-only source security analysis with mandatory secret redaction, scope-validated scanner parsers (Nmap XML, HTTPX, Nuclei, Subfinder), and a strictly `127.0.0.1`-only loopback resilience lab (`BASELINE`, `BURST`, `DEFENSE_COMPARISON`).
- **Execution-Boundary Safety Enforcement**: `SafetyAuthority`, path/reparse-point scope validation, and argument validation are enforced directly before any subprocess is spawned; denied operations never create a child process.
- **ULVO Execution Backend & Zero-Leak Scoped Sessions**: Target execution runs through [ULVO (`v1.3.0+`)](https://github.com/Voidwalker-AT/ULVO/releases/tag/v1.3.0) using canonical zero-permanent-environment runtime materialization and automatic cleanup.
- **UTAVO Desktop Workbench (`apps/utavo-desktop`)**: Tauri v2 + React 19 + TypeScript thin shell over UTAVO's validated CLI/ULVO-managed backend with startup health checks, actionable recovery guidance, and integrated Security & Resilience views.

## Supported Domains & Profiles (`20` Profiles)
- **Deep Learning**: `deep_learning.model_experiment`, `deep_learning.image_classifier`, `deep_learning.sequence_model`, `deep_learning.vision_multimodal`, `deep_learning.generative_model`, `deep_learning.object_detector`, `deep_learning.tensor_computation_library`, `deep_learning.automatic_differentiation_engine`, `deep_learning.inference_engine`, `deep_learning.training_framework`
- **Systems & Infrastructure**: `systems.runtime_orchestrator`, `systems.utility`, `observability.tracing_system`, `interoperability.protocol_bridge`
- **Software & Services**: `software.cli_application`, `software.desktop_application`, `software.background_service`, `networking.http_api`, `database.relational_database`, `ai.agent_execution_system`

## Quick Start
```bash
# Install wheel from GitHub Releases (Python >= 3.12 + ULVO v1.2.0 required)
pip install utavo-0.1.0b3-py3-none-any.whl

# Verify environment, database, catalog, and ULVO binary
utavo --version
utavo doctor --json

# Read-only AST onboarding inspection & binding discovery
utavo inspect ./my-project
utavo suggest ./my-project --json

# Universal conclusions (human, JSON, or compact agent format)
utavo conclude <run-uuid> --format human
utavo conclude <run-uuid> --format agent

# AI Agent Gateway (21 unified operations) & MCP server
utavo agent discover
utavo mcp serve
```

## Documentation
- **Desktop Architecture**: [docs/UTAVO_DESKTOP_ARCHITECTURE.md](docs/UTAVO_DESKTOP_ARCHITECTURE.md)
- **Installation & Configuration**: [docs/INSTALLATION.md](docs/INSTALLATION.md)
- **CLI Reference**: [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md)
- **Qualification, Depth & Bindings**: [docs/QUALIFICATION_AND_BINDINGS.md](docs/QUALIFICATION_AND_BINDINGS.md)
- **Troubleshooting**: [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)
- **AI Agent & MCP Guide**: [AGENTS.md](AGENTS.md)
- **Releases**: [GitHub Releases](https://github.com/Voidwalker-AT/UTAVO/releases)
