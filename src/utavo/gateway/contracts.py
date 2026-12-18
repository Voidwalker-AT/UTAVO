"""Versioned structured interaction contracts for the UTAVO Agent Gateway (UAG)."""

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

GATEWAY_PROTOCOL_VERSION = "1.0"


class DetailLevel(str, Enum):
    """Response verbosity levels optimized for AI-agent context efficiency."""

    COMPACT = "compact"
    STANDARD = "standard"
    FULL = "full"


class GatewayErrorCode(str, Enum):
    """Predictable machine-readable error codes for agent consumers."""

    OK = "ok"
    NOT_FOUND = "not_found"
    INVALID_INPUT = "invalid_input"
    APPROVAL_REQUIRED = "approval_required"
    PLAN_MISMATCH = "plan_mismatch"
    EXECUTION_BLOCKED = "execution_blocked"
    PATH_TRAVERSAL_REJECTED = "path_traversal_rejected"
    EVIDENCE_NOT_FOUND = "evidence_not_found"
    UNSUPPORTED_OPERATION = "unsupported_operation"
    INTERNAL_ERROR = "internal_error"


class GatewayResponse(BaseModel):
    """Consistent structured envelope returned by every UAG operation."""

    protocol_version: str = GATEWAY_PROTOCOL_VERSION
    operation: str
    ok: bool
    error_code: GatewayErrorCode = GatewayErrorCode.OK
    message: str = ""
    catalog_version: Optional[str] = None
    catalog_hash: Optional[str] = None
    plan_id: Optional[str] = None
    run_id: Optional[str] = None
    detail_level: Optional[DetailLevel] = None
    omitted_fields: List[str] = Field(default_factory=list)
    retrieval_hint: Optional[str] = None
    result: Optional[Any] = None


# Machine-readable input/authority contracts exposed via discover_capabilities.
OPERATION_SCHEMAS: Dict[str, Dict[str, Any]] = {
    "discover_capabilities": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Discover supported protocol versions, operations, profiles, bindings, and approval rules.",
        "inputs": {},
    },
    "register_project": {
        "access": "write_metadata",
        "requires_approval": False,
        "summary": "Register a project directory in UTAVO persistence.",
        "inputs": {"path": "str", "name": "optional str"},
    },
    "classify_project": {
        "access": "write_metadata",
        "requires_approval": False,
        "summary": "Classify a registered project with domains, categories, capabilities, and binding contract.",
        "inputs": {
            "project_id": "uuid str",
            "domains": "list[str]",
            "categories": "list[str]",
            "capabilities": "optional list[str]",
            "contract": "optional dict",
        },
    },
    "find_project": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Find registered UTAVO projects by name/path substring or exact path.",
        "inputs": {"query": "optional str", "path": "optional str", "limit": "int (default 25)"},
    },
    "inspect_project": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Inspect project classification, applicable profiles, registered L4 suites, and recent runs.",
        "inputs": {"project_id": "uuid str", "detail": "compact|standard|full"},
    },
    "search_catalog": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Search central qualification profiles and requirements by domain, category, level, or keyword.",
        "inputs": {
            "domain": "optional str",
            "category": "optional str",
            "level": "optional L0|L1|L2|L3",
            "query": "optional str",
            "limit": "int (default 50)",
        },
    },
    "resolve_verification_plan": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Resolve an approval-bound consolidated verification plan (qualification + L4 suites).",
        "inputs": {
            "project_id": "uuid str",
            "suite_ids": "optional list[uuid str]",
            "policy": "qualification_first|diagnostic_continue",
            "seed": "int (default 20260412)",
            "detail": "compact|standard|full",
        },
    },
    "inspect_plan": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Inspect approval requirements, blocking issues, prerequisites, and exact plan_id before execution.",
        "inputs": {
            "project_id": "uuid str",
            "suite_ids": "optional list[uuid str]",
            "policy": "qualification_first|diagnostic_continue",
            "seed": "int (default 20260412)",
        },
    },
    "execute_approved_plan": {
        "access": "execute",
        "requires_approval": True,
        "summary": "Execute an explicitly approved consolidated verification plan bound to an exact consolidated_plan_id.",
        "inputs": {
            "project_id": "uuid str",
            "plan_id": "exact consolidated_plan_id str",
            "approved": "bool (must be true)",
            "suite_ids": "optional list[uuid str]",
            "policy": "qualification_first|diagnostic_continue",
            "timeout_seconds": "float (default 30.0)",
            "seed": "int (default 20260412)",
            "detail": "compact|standard|full",
        },
    },
    "get_run": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Retrieve a persisted verification, qualification, or L4 run at compact, standard, or full detail.",
        "inputs": {
            "run_id": "uuid str",
            "run_kind": "verification|qualification|l4 (default verification)",
            "detail": "compact|standard|full",
        },
    },
    "get_failures": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Deterministically extract classified failures (excluding non-applicable requirements) with bounded pagination and L4 run-level failure visibility.",
        "inputs": {
            "run_id": "uuid str",
            "run_kind": "verification|qualification|l4|retest (default verification)",
            "offset": "int >= 0 (default 0)",
            "limit": "int in [1, 200] (default 50)",
        },
    },
    "get_evidence": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Safely retrieve bounded evidence excerpts via seek/read with optional lossless Base64 pagination or list valid artifact IDs for a persisted run.",
        "inputs": {
            "run_id": "uuid str",
            "artifact_id": "list|receipt|cases:<req_id>|stdout:<req_id>|stderr:<req_id>|ulvo_meta:<req_id>|l4_stdout|l4_stderr|l4_junit",
            "run_kind": "qualification|l4|verification|retest (default qualification)",
            "offset": "int >= 0 (default 0)",
            "max_bytes": "int in [1, 65536] (default 4096)",
            "encoding": "utf-8|base64 (default utf-8; use base64 for lossless raw-byte reconstruction across chunk boundaries)",
        },
    },
    "compare_runs": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Compare two historical verification, qualification, or L4 runs with explicit comparability semantics and verdict transitions.",
        "inputs": {
            "baseline_run_id": "uuid str",
            "candidate_run_id": "uuid str",
            "run_kind": "verification|qualification|l4 (default verification)",
            "detail": "compact|standard|full",
        },
    },
    "resolve_retest_plan": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Resolve an approval-bound targeted retest plan for failed or explicitly selected requirements/suites with mandatory prerequisite closure.",
        "inputs": {
            "project_id": "uuid str",
            "source_run_id": "optional verification run uuid str",
            "requirement_ids": "optional list[str]",
            "suite_ids": "optional list[uuid str]",
            "failed_only": "bool (default true)",
            "policy": "qualification_first|diagnostic_continue",
            "seed": "int (default 20260412)",
            "detail": "compact|standard|full",
        },
    },
    "execute_retest": {
        "access": "execute",
        "requires_approval": True,
        "summary": "Execute an explicitly approved targeted retest plan. Produces partial verification verdicts only; never auto-upgrades to full acceptance.",
        "inputs": {
            "project_id": "uuid str",
            "retest_plan_id": "exact retest_plan_id str",
            "approved": "bool (must be true)",
            "source_run_id": "optional verification run uuid str",
            "requirement_ids": "optional list[str]",
            "suite_ids": "optional list[uuid str]",
            "failed_only": "bool (default true)",
            "policy": "qualification_first|diagnostic_continue",
            "timeout_seconds": "float (default 30.0)",
            "seed": "int (default 20260412)",
            "detail": "compact|standard|full",
        },
    },
    "get_verification_status": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Inspect latest full verification vs latest targeted retest, source revision alignment, and deterministic next-action hint.",
        "inputs": {"project_id": "uuid str"},
    },
    "validate_test_pack": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Validate a qualification test pack schema, requirement applicability, and binding contract definitions without executing target code.",
        "inputs": {"pack_path": "optional path str", "pack_data": "optional dict"},
    },
    "self_verify_test_pack": {
        "access": "execute",
        "requires_approval": True,
        "summary": "Execute positive and defective self-verification controls for a test pack.",
        "inputs": {"pack_id": "str", "approved": "bool (must be true)"},
    },
    "verify_agent_claim": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Independently verify an agent or user claim against persisted qualification/verification evidence and source provenance freshness.",
        "inputs": {
            "project_id": "uuid str",
            "claim_type": "str",
            "run_id": "optional uuid str",
            "requirement_ids": "optional list[str]",
        },
    },
    "suggest_product_onboarding": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Inspect a project directory read-only and suggest multi-domain classifications, capabilities, bindings, and verification limitations.",
        "inputs": {"project_path": "path str"},
    },
    "get_verification_report": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Retrieve a structured human-readable, machine-readable, or compact verification conclusion report from persisted evidence.",
        "inputs": {
            "project_id": "uuid str",
            "run_id": "optional uuid str",
            "format": "json|markdown|compact",
        },
    },
    "list_security_profiles": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "List UTAVO integrated security profiles and their authorization/scope gates.",
        "inputs": {},
    },
    "run_security_assessment": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Run a read-only evidence-backed security assessment with secret redaction.",
        "inputs": {"target": "path str", "mode": "INTERNAL|EXTERNAL|COMBINED", "profile_id": "str"},
    },
    "run_loopback_resilience_lab": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Run the strictly loopback-only (127.0.0.1) resilience lab (requires local --allow-execution and approved=true).",
        "inputs": {"mode": "BASELINE|BURST|DEFENSE_COMPARISON", "approved": "bool"},
    },
    "discover_architecture": {
        "access": "write_metadata",
        "requires_approval": False,
        "summary": "Discover or refresh a versioned editable product architecture map while preserving user-locked manual overrides.",
        "inputs": {"project_id": "uuid str"},
    },
    "get_architecture": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Retrieve the latest persisted product architecture map (modules, dependencies, conflicts, stale bindings).",
        "inputs": {"project_id": "uuid str"},
    },
    "create_module": {
        "access": "write_metadata",
        "requires_approval": False,
        "summary": "Create a user-owned logical module node in the project's editable architecture map.",
        "inputs": {
            "project_id": "uuid str",
            "id": "str",
            "name": "str",
            "kind": "optional module kind str",
            "description": "optional str",
            "source_bindings": "optional list[str]",
            "domains": "optional list[str]",
            "dependencies": "optional list[str]",
        },
    },
    "create_custom_test": {
        "access": "write_metadata",
        "requires_approval": False,
        "summary": "Create a structured, versioned custom test specification in draft state (requires validation and approval before execution).",
        "inputs": {
            "project_id": "uuid str",
            "name": "str",
            "description": "optional str",
            "test_type": "optional catalog|project_native|declarative|executable_script|imported_pack|manual_procedure|agent_proposed",
            "target_scope": "optional whole_product|module",
            "module_ids": "optional list[str]",
            "command_or_script": "optional str",
            "expected_observations": "optional dict",
            "evaluation_method": "optional str",
        },
    },
    "validate_custom_test": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Validate a custom test specification for target binding, safety boundaries, and reproducibility without executing target code.",
        "inputs": {"test_id": "str"},
    },
    "approve_custom_test": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Approve a validated custom test specification, cryptographically binding approval to spec/architecture/policy hashes.",
        "inputs": {"test_id": "str", "approved_by": "str"},
    },
    "resolve_scoped_plan": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Resolve a scoped test plan (whole product, single module, selected modules, cross-module integration, custom test, or retest).",
        "inputs": {
            "project_id": "uuid str",
            "scope_kind": "whole_product|selected_modules|single_module|selected_features|cross_module_integration|selected_requirements|selected_tests|regression|security|performance|custom",
            "module_ids": "optional list[str]",
            "requirement_ids": "optional list[str]",
            "test_ids": "optional list[str]",
        },
    },
    "get_automation_policy": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Retrieve the project's active automation policy preset, granular permissions, and hard safety boundaries.",
        "inputs": {"project_id": "uuid str"},
    },
    "set_automation_policy": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Configure the project's automation preset (manual|assisted|automatic) and safe permission overrides.",
        "inputs": {
            "project_id": "uuid str",
            "preset": "manual|assisted|automatic",
            "overrides": "optional dict[str, bool]",
            "preapproved_scope_kinds": "optional list[str]",
        },
    },
    "generate_improvement_backlog": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Generate an evidence-backed engineering improvement backlog (confirmed defects, coverage gaps, stale bindings, invalidated approvals).",
        "inputs": {"project_id": "uuid str"},
    },
    "execute_custom_test": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Execute a validated and approved custom test via authoritative ULVO/bounded process control with independent evaluation and durable SQLite persistence.",
        "inputs": {
            "project_id": "uuid str",
            "test_id": "str",
            "timeout_seconds": "optional int",
            "automatic": "optional bool",
            "explicit_authorization": "optional bool",
        },
    },
    "execute_scoped_plan": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Resolve and execute a scoped modular or whole-product plan with honest coverage accounting and durable SQLite persistence.",
        "inputs": {
            "project_id": "uuid str",
            "scope_kind": "whole_product|single_module|selected_modules|cross_module_integration|selected_features|selected_tests",
            "module_ids": "optional list[str]",
            "test_ids": "optional list[str]",
            "timeout_seconds": "optional int",
            "approved_plan_hash": "optional str",
            "automatic": "optional bool",
            "explicit_authorization": "optional bool",
        },
    },
    "get_workbench_run": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Retrieve a persisted custom-test or scoped-plan run record and evidence by run_id.",
        "inputs": {"run_id": "str"},
    },
    "list_workbench_runs": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "List persisted workbench runs for a project ordered newest first.",
        "inputs": {"project_id": "uuid str", "limit": "optional int"},
    },
    "compare_workbench_runs": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Compare two persisted workbench runs by run_id.",
        "inputs": {"run_id_a": "str", "run_id_b": "str"},
    },
    "inspect_providers": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Inspect active execution provider selection (native / optional ULVO), precedence, and discovered local runtimes.",
        "inputs": {
            "project_id": "optional uuid str",
            "execution_mode": "optional auto|native|ulvo",
        },
    },
    "discover_environments": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Read-only discovery of existing project environments and dependency manifests without modifying the project.",
        "inputs": {
            "project_id": "uuid str",
            "python_executable": "optional path str",
        },
    },
    "get_telemetry_status": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Read-only inspection of optional diagnostic telemetry policy, queue size, and local store.",
        "inputs": {},
    },
    "export_diagnostic_bundle_preview": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Generate a local redacted diagnostic bundle preview without transmitting externally.",
        "inputs": {},
    },
    "dogfood_capabilities": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Inspect supported dogfood target kinds, providers, actions, assertions, and desktop backends.",
        "inputs": {},
    },
    "dogfood_providers": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "List available dogfood interaction providers and live capability checks.",
        "inputs": {},
    },
    "dogfood_validate_scenario": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Strictly validate a DogfoodScenario payload without executing or persisting it.",
        "inputs": {"scenario": "dict"},
    },
    "dogfood_register_scenario": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Validate and persist a DogfoodScenario definition in the UTAVO database.",
        "inputs": {"scenario": "dict"},
    },
    "dogfood_list_scenarios": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "List registered dogfood scenarios filtered optionally by project_id or target_product.",
        "inputs": {"project_id": "optional str", "target_product": "optional str"},
    },
    "dogfood_show_scenario": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Inspect a registered dogfood scenario and its approval status by scenario_id.",
        "inputs": {"scenario_id": "str"},
    },
    "dogfood_approve_scenario": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Record a content-bound approval for a registered dogfood scenario.",
        "inputs": {"scenario_id": "str", "approved_by": "str", "notes": "optional str"},
    },
    "dogfood_run_scenario": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Execute an explicitly approved dogfood scenario with bounded timeouts and cleanup.",
        "inputs": {"scenario_id": "str", "disposable_base": "optional path str"},
    },
    "dogfood_cancel_run": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Request cooperative cancellation of an active dogfood run.",
        "inputs": {"run_id": "str"},
    },
    "dogfood_list_runs": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "List persisted dogfood runs ordered newest first.",
        "inputs": {"scenario_id": "optional str", "project_id": "optional str", "limit": "optional int"},
    },
    "dogfood_show_run": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Inspect a persisted dogfood run, step results, assertions, and screenshots.",
        "inputs": {"run_id": "str"},
    },
    "dogfood_get_evidence": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Retrieve evidence artifacts and screenshot provenance for a dogfood run.",
        "inputs": {"run_id": "str"},
    },
    "dogfood_compare_runs": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Compare two persisted dogfood runs for verdict, step, and assertion deltas.",
        "inputs": {"run_id_a": "str", "run_id_b": "str"},
    },
    "dogfood_get_timeline": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Retrieve Flight Recorder event timeline, step actions, terminal output, state diffs, and process observations.",
        "inputs": {"run_id": "str"},
    },
    "dogfood_audit_run": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Run the independent evidence completeness auditor on a persisted dogfood run.",
        "inputs": {"run_id": "str"},
    },
    "dogfood_run_status": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Return durable lifecycle state, owner PID liveness, and cancel flag for a dogfood run.",
        "inputs": {"run_id": "str"},
    },
    "dogfood_list_active_runs": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "List non-terminal durable dogfood runs across processes.",
        "inputs": {},
    },
    "dogfood_reattach_run": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Inspect and reattach read-only status/journal view for an existing dogfood run.",
        "inputs": {"run_id": "str"},
    },
    "dogfood_reconcile_run": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Conservatively reconcile an interrupted dogfood run without replaying side effects.",
        "inputs": {"run_id": "str"},
    },
    "release_validate_profile": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Validate a UTAVO ReleaseQualificationProfile JSON definition and its stage DAG.",
        "inputs": {"profile": "dict"},
    },
    "release_inspect_workflows": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Inspect .github/workflows/*.yml|yaml read-only without executing untrusted YAML or exposing secret values.",
        "inputs": {"repo_root": "str"},
    },
    "release_resolve_plan": {
        "access": "execution",
        "requires_approval": False,
        "summary": "Resolve and persist an executable ReleaseQualificationPlan.",
        "inputs": {"profile": "dict", "working_dir": "str", "target_revision": "str", "execution_environment": "str", "stage_overrides": "dict"},
    },
    "release_show_plan": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Inspect a persisted ResolvedExecutionPlan.",
        "inputs": {"plan_id": "str"},
    },
    "release_preflight_plan": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Run read-only environment preflight for a resolved release qualification plan.",
        "inputs": {"plan_id": "str"},
    },
    "release_approve_plan": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Cryptographically approve a resolved release plan bound to its exact hash.",
        "inputs": {"plan_id": "str", "approved_by": "str", "notes": "str"},
    },
    "release_run_plan": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Execute an explicitly approved release qualification plan.",
        "inputs": {"plan_id": "str"},
    },
    "release_run_status": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Inspect durable status and worker liveness of a release pipeline run.",
        "inputs": {"run_id": "str"},
    },
    "release_list_active_runs": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "List currently active or reconciliation-required release pipeline runs.",
        "inputs": {},
    },
    "release_cancel_run": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Cancel an active release pipeline run and terminate owned processes.",
        "inputs": {"run_id": "str"},
    },
    "release_reattach_run": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Reattach read-only to a persisted release pipeline run without replaying side effects.",
        "inputs": {"run_id": "str"},
    },
    "release_reconcile_run": {
        "access": "execution",
        "requires_approval": True,
        "summary": "Conservatively reconcile an interrupted release pipeline run without auto-replay.",
        "inputs": {"run_id": "str"},
    },
    "release_get_timeline": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Retrieve Pipeline Flight Recorder events for a release pipeline run.",
        "inputs": {"run_id": "str"},
    },
    "release_audit_run": {
        "access": "read_only",
        "requires_approval": False,
        "summary": "Independently audit release pipeline evidence from disk.",
        "inputs": {"run_id": "str"},
    },
    "release_export_evidence": {
        "access": "execution",
        "requires_approval": False,
        "summary": "Create a compact verified release pipeline evidence ZIP with SHA256SUMS.txt.",
        "inputs": {"run_id": "str", "output_zip": "str"},
    },
}
