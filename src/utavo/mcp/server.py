"""Standards-compliant local stdio JSON-RPC 2.0 MCP server over UTAVO Agent Gateway.

Design invariants:
- Zero parallel testing engine: every tool call dispatches directly to `AgentGateway`.
- Local stdio only (no public HTTP ports, no arbitrary shell, no unrestricted filesystem access).
- Local authority boundary: `allow_execution` defaults to False (read-only + planning mode).
  Even when an MCP client passes `approved=True`, execution is rejected unless the local user
  explicitly launched the server with `allow_execution=True` (`utavo mcp serve --allow-execution`)
  AND the exact `consolidated_plan_id` / `retest_plan_id` matches.
- Strict stdout purity: only newline-delimited JSON-RPC 2.0 frames are written to stdout.
"""

import json
import sys
from typing import Any, Callable, Dict, List, Optional, TextIO

from ..execution.constants import DEFAULT_SEED
from ..gateway.contracts import DetailLevel, GatewayErrorCode, GatewayResponse
from ..gateway.service import AgentGateway
from ..models.verification import VerificationPolicy

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "utavo-mcp"
from .. import __version__ as SERVER_VERSION

_EXECUTION_TOOLS = {
    "execute_approved_plan",
    "execute_retest",
    "run_loopback_resilience_lab",
    "approve_custom_test",
    "set_automation_policy",
    "dogfood_register_scenario",
    "dogfood_approve_scenario",
    "dogfood_run_scenario",
    "dogfood_cancel_run",
    "dogfood_reconcile_run",
    "release_resolve_plan",
    "release_approve_plan",
    "release_run_plan",
    "release_cancel_run",
    "release_reconcile_run",
    "release_export_evidence",
}


def _tool_definitions() -> List[Dict[str, Any]]:
    """Machine-readable MCP tool definitions with JSON Schema input validation."""
    detail_prop = {"type": "string", "enum": ["compact", "standard", "full"], "default": "compact"}
    policy_prop = {
        "type": "string",
        "enum": ["qualification_first", "diagnostic_continue"],
        "default": "qualification_first",
    }
    return [
        {
            "name": "discover_capabilities",
            "description": "Discover UTAVO protocol versions, operations, profiles, bindings, execution providers, and approval rules.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "inspect_providers",
            "description": "Inspect active execution provider selection (native / optional ULVO), precedence, and discovered local runtimes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "execution_mode": {"type": "string", "enum": ["auto", "native", "ulvo"]},
                },
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "discover_environments",
            "description": "Read-only discovery of existing project environments and dependency manifests without modifying the project.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "python_executable": {"type": "string"},
                },
                "required": ["project_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "register_project",
            "description": "Register a project directory in UTAVO persistence.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "name": {"type": "string"},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "classify_project",
            "description": "Classify a registered project with domains, categories, capabilities, and declarative contract.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "domains": {"type": "array", "items": {"type": "string"}},
                    "categories": {"type": "array", "items": {"type": "string"}},
                    "capabilities": {"type": "array", "items": {"type": "string"}},
                    "contract": {"type": "object"},
                },
                "required": ["project_id", "domains", "categories"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "find_project",
            "description": "Find registered UTAVO projects by name/path substring or exact path.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "path": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 25},
                },
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "inspect_project",
            "description": "Inspect a registered project's classification, suites, and recent runs.",
            "inputSchema": {
                "type": "object",
                "properties": {"project_id": {"type": "string"}, "detail": detail_prop},
                "required": ["project_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "search_catalog",
            "description": "Search central qualification profiles and requirements by domain, category, level, or keyword.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string"},
                    "category": {"type": "string"},
                    "level": {"type": "string", "enum": ["L0", "L1", "L2", "L3"]},
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                },
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "resolve_verification_plan",
            "description": "Resolve an approval-bound consolidated verification plan (qualification + L4 suites).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "suite_ids": {"type": "array", "items": {"type": "string"}},
                    "policy": policy_prop,
                    "seed": {"type": "integer", "default": DEFAULT_SEED},
                    "detail": detail_prop,
                },
                "required": ["project_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "inspect_plan",
            "description": "Inspect approval requirements, blocking issues, and exact consolidated_plan_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "suite_ids": {"type": "array", "items": {"type": "string"}},
                    "policy": policy_prop,
                    "seed": {"type": "integer", "default": DEFAULT_SEED},
                },
                "required": ["project_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "execute_approved_plan",
            "description": "Execute an explicitly approved consolidated verification plan (requires local --allow-execution and exact plan_id).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "plan_id": {"type": "string"},
                    "approved": {"type": "boolean"},
                    "suite_ids": {"type": "array", "items": {"type": "string"}},
                    "policy": policy_prop,
                    "timeout_seconds": {"type": "number", "default": 30.0},
                    "seed": {"type": "integer", "default": DEFAULT_SEED},
                    "detail": detail_prop,
                },
                "required": ["project_id", "plan_id", "approved"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "get_run",
            "description": "Retrieve a persisted verification, qualification, L4, or retest run.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id": {"type": "string"},
                    "run_kind": {"type": "string", "enum": ["verification", "qualification", "l4", "retest"], "default": "verification"},
                    "detail": detail_prop,
                },
                "required": ["run_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "get_failures",
            "description": "Deterministically retrieve classified failed/blocked requirements and L4 failures with pagination.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id": {"type": "string"},
                    "run_kind": {"type": "string", "enum": ["verification", "qualification", "l4", "retest"], "default": "verification"},
                    "offset": {"type": "integer", "minimum": 0, "default": 0},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                },
                "required": ["run_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "get_evidence",
            "description": "Retrieve bounded evidence excerpts via seek/read (utf-8 or lossless base64) or list valid artifacts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id": {"type": "string"},
                    "artifact_id": {"type": "string", "default": "list"},
                    "run_kind": {"type": "string", "enum": ["qualification", "l4", "verification", "retest"], "default": "qualification"},
                    "offset": {"type": "integer", "minimum": 0, "default": 0},
                    "max_bytes": {"type": "integer", "minimum": 1, "maximum": 65536, "default": 4096},
                    "encoding": {"type": "string", "enum": ["utf-8", "base64"], "default": "utf-8"},
                },
                "required": ["run_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "compare_runs",
            "description": "Compare two historical verification, qualification, or L4 runs with explicit comparability semantics.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "baseline_run_id": {"type": "string"},
                    "candidate_run_id": {"type": "string"},
                    "run_kind": {"type": "string", "enum": ["verification", "qualification", "l4"], "default": "verification"},
                    "detail": detail_prop,
                },
                "required": ["baseline_run_id", "candidate_run_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "resolve_retest_plan",
            "description": "Resolve an approval-bound targeted retest plan with mandatory prerequisite closure.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "source_run_id": {"type": "string"},
                    "requirement_ids": {"type": "array", "items": {"type": "string"}},
                    "suite_ids": {"type": "array", "items": {"type": "string"}},
                    "failed_only": {"type": "boolean", "default": True},
                    "policy": policy_prop,
                    "seed": {"type": "integer", "default": DEFAULT_SEED},
                    "detail": detail_prop,
                },
                "required": ["project_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "execute_retest",
            "description": "Execute an approved targeted retest (partial verdict only; requires local --allow-execution and exact retest_plan_id).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "retest_plan_id": {"type": "string"},
                    "approved": {"type": "boolean"},
                    "source_run_id": {"type": "string"},
                    "requirement_ids": {"type": "array", "items": {"type": "string"}},
                    "suite_ids": {"type": "array", "items": {"type": "string"}},
                    "failed_only": {"type": "boolean", "default": True},
                    "policy": policy_prop,
                    "timeout_seconds": {"type": "number", "default": 30.0},
                    "seed": {"type": "integer", "default": DEFAULT_SEED},
                    "detail": detail_prop,
                },
                "required": ["project_id", "retest_plan_id", "approved"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "get_verification_status",
            "description": "Inspect latest full verification vs latest targeted retest and deterministic next-action hint.",
            "inputSchema": {
                "type": "object",
                "properties": {"project_id": {"type": "string"}},
                "required": ["project_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "validate_test_pack",
            "description": "Validate a reusable specialized test pack JSON against the central catalog without modifying state.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pack_path": {"type": "string"},
                    "require_self_checks": {"type": "boolean"},
                },
                "required": ["pack_path"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "self_verify_test_pack",
            "description": "Run positive and negative reference self-verification cases bundled inside a specialized test pack.",
            "inputSchema": {
                "type": "object",
                "properties": {"pack_path": {"type": "string"}},
                "required": ["pack_path"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "verify_agent_claim",
            "description": "Independently verify an AI coding agent's completion, fix, non-regression, or freshness claim against persisted UTAVO evidence.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "claim_type": {
                        "type": "string",
                        "enum": [
                            "product_qualified",
                            "requirement_passed",
                            "failure_resolved",
                            "no_regressions",
                            "full_verification_accepted",
                            "evidence_fresh_for_source",
                        ],
                    },
                    "run_id": {"type": "string"},
                    "baseline_run_id": {"type": "string"},
                    "requirement_ids": {"type": "array", "items": {"type": "string"}},
                    "agent_statement": {"type": "string"},
                    "check_source_freshness": {"type": "boolean"},
                },
                "required": ["project_id", "claim_type"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "suggest_product_onboarding",
            "description": "Read-only static inspection of a project directory producing evidence-backed UTAVO classification and binding suggestions (never auto-applied).",
            "inputSchema": {
                "type": "object",
                "properties": {"project_path": {"type": "string"}},
                "required": ["project_path"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "get_verification_report",
            "description": "Generate a consolidated verification report for a run in json, markdown, or html format.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id": {"type": "string"},
                    "format": {"type": "string", "enum": ["json", "markdown", "html"]},
                },
                "required": ["run_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "list_security_profiles",
            "description": "List UTAVO integrated security profiles and their authorization/scope gates.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "run_security_assessment",
            "description": "Run a read-only evidence-backed security assessment (secret redaction, unsafe execution, path traversal, lockfile/config audit).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "mode": {"type": "string", "enum": ["INTERNAL", "EXTERNAL", "COMBINED"], "default": "INTERNAL"},
                    "profile_id": {"type": "string", "default": "internal-repository"},
                },
                "required": ["target"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "run_loopback_resilience_lab",
            "description": "Run the strictly loopback-only (127.0.0.1) resilience lab (requires local --allow-execution and approved=true).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "enum": ["BASELINE", "BURST", "DEFENSE_COMPARISON"], "default": "BASELINE"},
                    "target_url": {"type": "string"},
                    "request_count": {"type": "integer", "minimum": 1, "maximum": 100, "default": 12},
                    "concurrency": {"type": "integer", "minimum": 1, "maximum": 16, "default": 4},
                    "approved": {"type": "boolean"},
                },
                "required": ["approved"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "discover_architecture",
            "description": "Discover or refresh a versioned editable product architecture map while preserving user-locked manual overrides.",
            "inputSchema": {
                "type": "object",
                "properties": {"project_id": {"type": "string"}},
                "required": ["project_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "get_architecture",
            "description": "Retrieve the latest persisted product architecture map (modules, dependencies, conflicts, stale bindings).",
            "inputSchema": {
                "type": "object",
                "properties": {"project_id": {"type": "string"}},
                "required": ["project_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "create_module",
            "description": "Create a user-owned logical module node in the project's editable architecture map.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "id": {"type": "string"},
                    "name": {"type": "string"},
                    "kind": {"type": "string", "default": "service"},
                    "description": {"type": "string", "default": ""},
                    "source_bindings": {"type": "array", "items": {"type": "string"}},
                    "domains": {"type": "array", "items": {"type": "string"}},
                    "dependencies": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["project_id", "id", "name"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "create_custom_test",
            "description": "Create a structured, versioned custom test specification in draft state (requires validation and approval before execution).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "name": {"type": "string"},
                    "description": {"type": "string", "default": ""},
                    "test_type": {
                        "type": "string",
                        "enum": [
                            "catalog",
                            "project_native",
                            "declarative",
                            "executable_script",
                            "imported_pack",
                            "manual_procedure",
                            "agent_proposed",
                        ],
                        "default": "agent_proposed",
                    },
                    "target_scope": {"type": "string", "enum": ["whole_product", "module"], "default": "module"},
                    "module_ids": {"type": "array", "items": {"type": "string"}},
                    "command_or_script": {"type": "string"},
                    "expected_observations": {"type": "object"},
                    "evaluation_method": {"type": "string", "default": "independent_evaluator"},
                },
                "required": ["project_id", "name"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "validate_custom_test",
            "description": "Validate a custom test specification for target binding, safety boundaries, and reproducibility without executing target code.",
            "inputSchema": {
                "type": "object",
                "properties": {"test_id": {"type": "string"}},
                "required": ["test_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "approve_custom_test",
            "description": "Approve a validated custom test specification (requires local --allow-execution).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "test_id": {"type": "string"},
                    "approved_by": {"type": "string"},
                },
                "required": ["test_id", "approved_by"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "resolve_scoped_plan",
            "description": "Resolve a scoped test plan (whole product, single module, selected modules, cross-module integration, custom test, or retest).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "scope_kind": {
                        "type": "string",
                        "enum": [
                            "whole_product",
                            "selected_modules",
                            "single_module",
                            "selected_features",
                            "cross_module_integration",
                            "selected_requirements",
                            "selected_tests",
                            "regression",
                            "security",
                            "performance",
                            "custom",
                        ],
                    },
                    "module_ids": {"type": "array", "items": {"type": "string"}},
                    "requirement_ids": {"type": "array", "items": {"type": "string"}},
                    "test_ids": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["project_id", "scope_kind"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "get_automation_policy",
            "description": "Retrieve the project's active automation policy preset, granular permissions, and hard safety boundaries.",
            "inputSchema": {
                "type": "object",
                "properties": {"project_id": {"type": "string"}},
                "required": ["project_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "set_automation_policy",
            "description": "Configure the project's automation preset and safe permission overrides (requires local --allow-execution).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "preset": {
                        "type": "string",
                        "enum": ["manual", "assisted", "automatic"],
                    },
                    "overrides": {"type": "object"},
                    "preapproved_scope_kinds": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["project_id", "preset"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "generate_improvement_backlog",
            "description": "Generate an evidence-backed engineering improvement backlog (confirmed defects, coverage gaps, stale bindings, invalidated approvals).",
            "inputSchema": {
                "type": "object",
                "properties": {"project_id": {"type": "string"}},
                "required": ["project_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "execute_custom_test",
            "description": "Execute a validated and approved custom test via authoritative ULVO/bounded process control with independent evaluation and durable SQLite persistence.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "test_id": {"type": "string"},
                    "timeout_seconds": {"type": "integer"},
                    "automatic": {"type": "boolean"},
                    "explicit_authorization": {"type": "boolean"},
                },
                "required": ["project_id", "test_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "execute_scoped_plan",
            "description": "Resolve and execute a scoped modular or whole-product plan with honest coverage accounting and durable SQLite persistence.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "scope_kind": {"type": "string"},
                    "module_ids": {"type": "array", "items": {"type": "string"}},
                    "test_ids": {"type": "array", "items": {"type": "string"}},
                    "timeout_seconds": {"type": "integer"},
                    "approved_plan_hash": {"type": "string"},
                    "automatic": {"type": "boolean"},
                    "explicit_authorization": {"type": "boolean"},
                },
                "required": ["project_id", "scope_kind"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "get_workbench_run",
            "description": "Retrieve a persisted workbench run and evidence record by run_id.",
            "inputSchema": {
                "type": "object",
                "properties": {"run_id": {"type": "string"}},
                "required": ["run_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "list_workbench_runs",
            "description": "List persisted workbench runs for a project ordered newest first.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "limit": {"type": "integer"},
                },
                "required": ["project_id"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "compare_workbench_runs",
            "description": "Compare two persisted workbench runs by run_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id_a": {"type": "string"},
                    "run_id_b": {"type": "string"},
                },
                "required": ["run_id_a", "run_id_b"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "get_telemetry_status",
            "description": "Read-only inspection of UTAVO optional diagnostic reporting policy, queue size, and policy version. Agents cannot enable or modify telemetry consent.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "export_diagnostic_bundle_preview",
            "description": "Generate a sanitized local diagnostic bundle preview with SHA-256 bundle_sha256 without transmitting it.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_capabilities",
            "description": "Discover UTAVO Dogfood Engine schema version, supported actions, assertions, and providers (read-only).",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_providers",
            "description": "Inspect available UTAVO dogfood interaction providers (CLI, Windows Desktop, Local HTTP) and their honest capabilities.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_validate_scenario",
            "description": "Validate a versioned dogfood scenario definition without registering or executing it.",
            "inputSchema": {"type": "object", "properties": {"scenario": {"type": "object"}}, "required": ["scenario"], "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_register_scenario",
            "description": "Register a validated dogfood scenario in UTAVO persistence (requires --allow-execution).",
            "inputSchema": {"type": "object", "properties": {"scenario": {"type": "object"}}, "required": ["scenario"], "additionalProperties": False},
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "dogfood_list_scenarios",
            "description": "List registered dogfood scenarios and their approval states.",
            "inputSchema": {"type": "object", "properties": {"project_id": {"type": "string"}, "target_product": {"type": "string"}}, "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_show_scenario",
            "description": "Inspect a registered dogfood scenario definition and approval binding.",
            "inputSchema": {"type": "object", "properties": {"scenario_id": {"type": "string"}}, "required": ["scenario_id"], "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_approve_scenario",
            "description": "Approve a registered dogfood scenario bound to its exact hash, target, and provider (requires --allow-execution).",
            "inputSchema": {"type": "object", "properties": {"scenario_id": {"type": "string"}, "approved_by": {"type": "string"}, "notes": {"type": "string"}}, "required": ["scenario_id", "approved_by"], "additionalProperties": False},
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "dogfood_run_scenario",
            "description": "Execute an explicitly approved dogfood scenario with bounded timeouts and cleanup (requires --allow-execution).",
            "inputSchema": {"type": "object", "properties": {"scenario_id": {"type": "string"}, "disposable_base": {"type": "string"}}, "required": ["scenario_id"], "additionalProperties": False},
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "dogfood_cancel_run",
            "description": "Cancel an active dogfood run and terminate owned processes (requires --allow-execution).",
            "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"], "additionalProperties": False},
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "dogfood_list_runs",
            "description": "List historical dogfood runs.",
            "inputSchema": {"type": "object", "properties": {"scenario_id": {"type": "string"}, "project_id": {"type": "string"}, "limit": {"type": "integer", "default": 50}}, "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_show_run",
            "description": "Retrieve full step results, assertion results, cleanup receipt, and verdict for a dogfood run.",
            "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"], "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_get_evidence",
            "description": "Retrieve evidence artifact inventory and screenshot provenance for a dogfood run.",
            "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"], "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_compare_runs",
            "description": "Compare two persisted dogfood runs across steps, assertions, verdicts, and durations.",
            "inputSchema": {"type": "object", "properties": {"run_id_a": {"type": "string"}, "run_id_b": {"type": "string"}}, "required": ["run_id_a", "run_id_b"], "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_get_timeline",
            "description": "Retrieve Flight Recorder event stream, step actions, terminal output, state diffs, and process observations for a dogfood run.",
            "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"], "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_run_status",
            "description": "Inspect durable lifecycle state, worker liveness, and action journal for a dogfood run (read-only).",
            "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"], "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_list_active_runs",
            "description": "List currently active or reconciliation-required dogfood runs (read-only).",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_reattach_run",
            "description": "Reattach read-only to an active or persisted dogfood run without replaying side effects.",
            "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"], "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "dogfood_reconcile_run",
            "description": "Conservatively reconcile an interrupted dogfood run without replaying side effects (requires --allow-execution).",
            "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"], "additionalProperties": False},
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "release_validate_profile",
            "description": "Validate a UTAVO ReleaseQualificationProfile JSON definition and its stage DAG (read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "object", "description": "ReleaseQualificationProfile JSON object."}
                },
                "required": ["profile"],
            },
        },
        {
            "name": "release_inspect_workflows",
            "description": "Inspect .github/workflows/*.yml|yaml read-only without executing untrusted YAML or exposing secret values.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_root": {"type": "string", "description": "Path to repository root."}
                },
                "required": ["repo_root"],
            },
        },
        {"name": "release_resolve_plan", "description": "Resolve and persist an executable ReleaseQualificationPlan (requires --allow-execution).", "inputSchema": {"type": "object", "properties": {"profile": {"type": "object"}, "working_dir": {"type": "string"}, "target_revision": {"type": "string"}, "execution_environment": {"type": "string"}, "stage_overrides": {"type": "object"}}, "required": ["profile", "working_dir"]}},
        {"name": "release_show_plan", "description": "Inspect a persisted ResolvedExecutionPlan (read-only).", "inputSchema": {"type": "object", "properties": {"plan_id": {"type": "string"}}, "required": ["plan_id"]}},
        {"name": "release_preflight_plan", "description": "Run read-only environment preflight for a resolved release qualification plan.", "inputSchema": {"type": "object", "properties": {"plan_id": {"type": "string"}}, "required": ["plan_id"]}},
        {"name": "release_approve_plan", "description": "Cryptographically approve a resolved release plan bound to its exact hash (requires --allow-execution).", "inputSchema": {"type": "object", "properties": {"plan_id": {"type": "string"}, "approved_by": {"type": "string"}, "notes": {"type": "string"}}, "required": ["plan_id", "approved_by"]}},
        {"name": "release_run_plan", "description": "Execute an explicitly approved release qualification plan (requires --allow-execution).", "inputSchema": {"type": "object", "properties": {"plan_id": {"type": "string"}}, "required": ["plan_id"]}},
        {"name": "release_run_status", "description": "Inspect durable status and worker liveness of a release pipeline run (read-only).", "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"]}},
        {"name": "release_list_active_runs", "description": "List currently active or reconciliation-required release pipeline runs (read-only).", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "release_cancel_run", "description": "Cancel an active release pipeline run and terminate owned processes (requires --allow-execution).", "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"]}},
        {"name": "release_reattach_run", "description": "Reattach read-only to a persisted release pipeline run without replaying side effects.", "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"]}},
        {"name": "release_reconcile_run", "description": "Conservatively reconcile an interrupted release pipeline run without auto-replay (requires --allow-execution).", "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"]}},
        {"name": "release_get_timeline", "description": "Retrieve Pipeline Flight Recorder events for a release pipeline run (read-only).", "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"]}},
        {"name": "release_audit_run", "description": "Independently audit release pipeline evidence from disk (read-only).", "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"]}},
        {"name": "release_export_evidence", "description": "Create a compact verified release pipeline evidence ZIP with SHA256SUMS.txt (requires --allow-execution).", "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}, "output_zip": {"type": "string"}}, "required": ["run_id", "output_zip"]}},
        {
            "name": "dogfood_audit_run",
            "description": "Independently audit persisted Flight Recorder evidence completeness and verdict consistency for a dogfood run.",
            "inputSchema": {"type": "object", "properties": {"run_id": {"type": "string"}}, "required": ["run_id"], "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
    ]


class UtavoMcpServer:
    """Local stdio JSON-RPC 2.0 MCP server delegating exclusively to `AgentGateway`."""

    def __init__(self, gateway: AgentGateway, allow_execution: bool = False):
        self.gateway = gateway
        self.allow_execution = allow_execution
        self._tools: Dict[str, Dict[str, Any]] = {t["name"]: t for t in _tool_definitions()}

    def register_extra_tool(
        self,
        definition: Dict[str, Any],
        handler: Callable[[Dict[str, Any]], GatewayResponse],
        *,
        is_execution: bool = False,
    ) -> None:
        """Allow later milestones (packs, claims, onboarding, reporting) to expose tools cleanly."""
        name = definition["name"]
        self._tools[name] = definition
        self._extra_handlers[name] = (handler, is_execution)

    @property
    def _extra_handlers(self) -> Dict[str, Any]:
        if not hasattr(self, "_extra_map"):
            self._extra_map: Dict[str, Any] = {}
        return self._extra_map

    def list_tools(self) -> List[Dict[str, Any]]:
        return list(self._tools.values())

    def capability_manifest(self) -> Dict[str, Any]:
        return {
            "server_name": SERVER_NAME,
            "server_version": SERVER_VERSION,
            "mcp_protocol_version": MCP_PROTOCOL_VERSION,
            "transport": "stdio",
            "allow_execution": self.allow_execution,
            "tool_count": len(self._tools),
            "tools": [t["name"] for t in self.list_tools()],
        }

    def _parse_detail(self, raw: Any) -> DetailLevel:
        if raw is None:
            return DetailLevel.COMPACT
        return DetailLevel(str(raw))

    def _parse_policy(self, raw: Any) -> VerificationPolicy:
        if raw is None:
            return VerificationPolicy.QUALIFICATION_FIRST
        return VerificationPolicy(str(raw))

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        args = arguments if isinstance(arguments, dict) else {}
        if name not in self._tools:
            resp = self.gateway._err(
                name, GatewayErrorCode.UNSUPPORTED_OPERATION, f"Unknown MCP tool: {name!r}"
            )
            return self._wrap_tool_result(resp)

        # Enforce local authority boundary for mutating/executing tools
        is_exec = name in _EXECUTION_TOOLS or (
            name in self._extra_handlers and self._extra_handlers[name][1]
        )
        if is_exec and not self.allow_execution:
            resp = self.gateway._err(
                name,
                GatewayErrorCode.APPROVAL_REQUIRED,
                (
                    "Local MCP execution is disabled (read-only/planning mode). "
                    "An MCP client passing approved=true is not independent proof of local authorization. "
                    "Restart with 'utavo mcp serve --allow-execution' to permit plan-bound execution."
                ),
            )
            return self._wrap_tool_result(resp)

        try:
            resp = self._dispatch(name, args)
        except (KeyError, TypeError, ValueError) as exc:
            resp = self.gateway._err(
                name, GatewayErrorCode.INVALID_INPUT, f"Invalid tool arguments for {name!r}: {exc}"
            )
        except Exception as exc:
            resp = self.gateway._err(
                name, GatewayErrorCode.INTERNAL_ERROR, f"Unexpected tool failure in {name!r}: {exc}"
            )
        return self._wrap_tool_result(resp)

    def _dispatch(self, name: str, a: Dict[str, Any]) -> GatewayResponse:
        if name in self._extra_handlers:
            return self._extra_handlers[name][0](a)
        gw = self.gateway
        if name == "discover_capabilities":
            return gw.discover_capabilities()
        if name == "register_project":
            return gw.register_project(str(a["path"]), name=a.get("name"))
        if name == "classify_project":
            return gw.classify_project(
                str(a["project_id"]),
                domains=list(a["domains"]),
                categories=list(a["categories"]),
                capabilities=a.get("capabilities"),
                contract=a.get("contract"),
            )
        if name == "find_project":
            return gw.find_project(query=a.get("query"), path=a.get("path"), limit=int(a.get("limit", 25)))
        if name == "inspect_project":
            return gw.inspect_project(str(a["project_id"]), detail=self._parse_detail(a.get("detail")))
        if name == "search_catalog":
            return gw.search_catalog(
                domain=a.get("domain"),
                category=a.get("category"),
                level=a.get("level"),
                query=a.get("query"),
                limit=int(a.get("limit", 50)),
            )
        if name == "resolve_verification_plan":
            return gw.resolve_verification_plan(
                str(a["project_id"]),
                suite_ids=a.get("suite_ids"),
                policy=self._parse_policy(a.get("policy")),
                seed=int(a.get("seed", DEFAULT_SEED)),
                detail=self._parse_detail(a.get("detail")),
            )
        if name == "inspect_plan":
            return gw.inspect_plan(
                str(a["project_id"]),
                suite_ids=a.get("suite_ids"),
                policy=self._parse_policy(a.get("policy")),
                seed=int(a.get("seed", DEFAULT_SEED)),
            )
        if name == "execute_approved_plan":
            return gw.execute_approved_plan(
                str(a["project_id"]),
                plan_id=a.get("plan_id"),
                approved=bool(a.get("approved", False)),
                suite_ids=a.get("suite_ids"),
                policy=self._parse_policy(a.get("policy")),
                timeout_seconds=float(a.get("timeout_seconds", 30.0)),
                seed=int(a.get("seed", DEFAULT_SEED)),
                detail=self._parse_detail(a.get("detail")),
            )
        if name == "get_run":
            return gw.get_run(
                str(a["run_id"]),
                run_kind=str(a.get("run_kind", "verification")),
                detail=self._parse_detail(a.get("detail")),
            )
        if name == "get_failures":
            return gw.get_failures(
                str(a["run_id"]),
                run_kind=str(a.get("run_kind", "verification")),
                offset=int(a.get("offset", 0)),
                limit=int(a.get("limit", 50)),
            )
        if name == "get_evidence":
            return gw.get_evidence(
                str(a["run_id"]),
                artifact_id=str(a.get("artifact_id", "list")),
                run_kind=str(a.get("run_kind", "qualification")),
                offset=int(a.get("offset", 0)),
                max_bytes=int(a.get("max_bytes", 4096)),
                encoding=str(a.get("encoding", "utf-8")),
            )
        if name == "compare_runs":
            return gw.compare_runs(
                str(a["baseline_run_id"]),
                str(a["candidate_run_id"]),
                run_kind=str(a.get("run_kind", "verification")),
                detail=self._parse_detail(a.get("detail")),
            )
        if name == "resolve_retest_plan":
            return gw.resolve_retest_plan(
                str(a["project_id"]),
                source_run_id=a.get("source_run_id"),
                requirement_ids=a.get("requirement_ids"),
                suite_ids=a.get("suite_ids"),
                failed_only=bool(a.get("failed_only", True)),
                policy=self._parse_policy(a.get("policy")),
                seed=int(a.get("seed", DEFAULT_SEED)),
                detail=self._parse_detail(a.get("detail")),
            )
        if name == "execute_retest":
            return gw.execute_retest(
                str(a["project_id"]),
                retest_plan_id=a.get("retest_plan_id"),
                approved=bool(a.get("approved", False)),
                source_run_id=a.get("source_run_id"),
                requirement_ids=a.get("requirement_ids"),
                suite_ids=a.get("suite_ids"),
                failed_only=bool(a.get("failed_only", True)),
                policy=self._parse_policy(a.get("policy")),
                timeout_seconds=float(a.get("timeout_seconds", 30.0)),
                seed=int(a.get("seed", DEFAULT_SEED)),
                detail=self._parse_detail(a.get("detail")),
            )
        if name == "get_verification_status":
            return gw.get_verification_status(str(a["project_id"]))
        if name == "validate_test_pack":
            return gw.validate_pack(
                str(a["pack_path"]),
                require_self_checks=bool(a.get("require_self_checks", True)),
            )
        if name == "self_verify_test_pack":
            return gw.self_verify_pack(str(a["pack_path"]))
        if name == "verify_agent_claim":
            return gw.verify_agent_claim(
                str(a["project_id"]),
                str(a["claim_type"]),
                run_id=a.get("run_id"),
                baseline_run_id=a.get("baseline_run_id"),
                requirement_ids=a.get("requirement_ids"),
                agent_statement=str(a.get("agent_statement", "")),
                check_source_freshness=bool(a.get("check_source_freshness", True)),
            )
        if name == "suggest_product_onboarding":
            return gw.suggest_onboarding(str(a["project_path"]))
        if name == "get_verification_report":
            return gw.generate_verification_report(str(a["run_id"]), fmt=str(a.get("format", "json")))
        if name == "list_security_profiles":
            from ..security import list_security_profiles

            return gw._ok(name, {"profiles": [p.model_dump(mode="json") for p in list_security_profiles()]})
        if name == "run_security_assessment":
            from ..security import AssessmentMode, evaluate_profile_readiness, run_security_assessment

            target = str(a["target"])
            profile_id = str(a.get("profile_id", "internal-repository"))
            mode_enum = AssessmentMode(str(a.get("mode", "INTERNAL")).upper())
            readiness = evaluate_profile_readiness(profile_id, target, approved=False)
            if not readiness.ready:
                return gw._err(
                    name,
                    GatewayErrorCode.APPROVAL_REQUIRED,
                    f"Profile readiness blocked ({readiness.decision}): {'; '.join(readiness.reasons)}",
                )
            report = run_security_assessment(target, mode=mode_enum, profile_id=profile_id)
            return gw._ok(name, report.model_dump(mode="json"))
        if name == "run_loopback_resilience_lab":
            from ..security import ResilienceMode, run_loopback_resilience_lab

            try:
                report = run_loopback_resilience_lab(
                    mode=ResilienceMode(str(a.get("mode", "BASELINE")).upper()),
                    target_url=a.get("target_url"),
                    request_count=int(a.get("request_count", 12)),
                    concurrency=int(a.get("concurrency", 4)),
                    approved=bool(a.get("approved", False)),
                )
            except (PermissionError, ValueError) as exc:
                return gw._err(name, GatewayErrorCode.APPROVAL_REQUIRED, str(exc))
            return gw._ok(name, report.model_dump(mode="json"))
        if name == "discover_architecture":
            return gw.discover_architecture(str(a["project_id"]))
        if name == "get_architecture":
            return gw.get_architecture(str(a["project_id"]))
        if name == "create_module":
            return gw.create_module(
                str(a["project_id"]),
                id=str(a["id"]),
                name=str(a["name"]),
                kind=str(a.get("kind", "service")),
                description=str(a.get("description", "")),
                source_bindings=a.get("source_bindings"),
                domains=a.get("domains"),
                dependencies=a.get("dependencies"),
            )
        if name == "create_custom_test":
            return gw.create_custom_test(
                str(a["project_id"]),
                name=str(a["name"]),
                description=str(a.get("description", "")),
                test_type=str(a.get("test_type", "agent_proposed")),
                target_scope=str(a.get("target_scope", "module")),
                module_ids=a.get("module_ids"),
                command_or_script=a.get("command_or_script"),
                expected_observations=a.get("expected_observations"),
                evaluation_method=str(a.get("evaluation_method", "independent_evaluator")),
            )
        if name == "validate_custom_test":
            return gw.validate_custom_test(str(a["test_id"]))
        if name == "approve_custom_test":
            return gw.approve_custom_test(str(a["test_id"]), approved_by=str(a["approved_by"]))
        if name == "resolve_scoped_plan":
            return gw.resolve_scoped_plan(
                str(a["project_id"]),
                str(a["scope_kind"]),
                module_ids=a.get("module_ids"),
                requirement_ids=a.get("requirement_ids"),
                test_ids=a.get("test_ids"),
            )
        if name == "get_automation_policy":
            return gw.get_automation_policy(str(a["project_id"]))
        if name == "set_automation_policy":
            return gw.set_automation_policy(
                str(a["project_id"]),
                str(a["preset"]),
                overrides=a.get("overrides"),
                preapproved_scope_kinds=a.get("preapproved_scope_kinds"),
            )
        if name == "generate_improvement_backlog":
            return gw.generate_improvement_backlog(str(a["project_id"]))
        if name == "execute_custom_test":
            return gw.execute_custom_test(
                str(a["project_id"]),
                str(a["test_id"]),
                timeout_seconds=int(a.get("timeout_seconds", 60)),
                automatic=bool(a.get("automatic", False)),
                explicit_authorization=bool(a.get("explicit_authorization", False)),
            )
        if name == "execute_scoped_plan":
            return gw.execute_scoped_plan(
                str(a["project_id"]),
                str(a["scope_kind"]),
                module_ids=a.get("module_ids"),
                test_ids=a.get("test_ids"),
                timeout_seconds=int(a.get("timeout_seconds", 60)),
                approved_plan_hash=a.get("approved_plan_hash"),
                automatic=bool(a.get("automatic", False)),
                explicit_authorization=bool(a.get("explicit_authorization", False)),
            )
        if name == "get_workbench_run":
            return gw.get_workbench_run(str(a["run_id"]))
        if name == "list_workbench_runs":
            return gw.list_workbench_runs(str(a["project_id"]), limit=int(a.get("limit", 50)))
        elif name == "get_telemetry_status":
            return gw.get_telemetry_status()
        elif name == "export_diagnostic_bundle_preview":
            return gw.export_diagnostic_bundle_preview()
        if name == "compare_workbench_runs":
            return gw.compare_workbench_runs(str(a["run_id_a"]), str(a["run_id_b"]))
        if name == "inspect_providers":
            return gw.inspect_providers(
                project_id=a.get("project_id"),
                execution_mode=a.get("execution_mode"),
            )
        if name == "discover_environments":
            return gw.discover_environments(
                str(a["project_id"]),
                python_executable=a.get("python_executable"),
            )
        if name == "dogfood_capabilities":
            return gw.dogfood_capabilities()
        if name == "dogfood_providers":
            return gw.dogfood_providers()
        if name == "dogfood_validate_scenario":
            return gw.dogfood_validate_scenario(dict(a["scenario"]))
        if name == "dogfood_register_scenario":
            return gw.dogfood_register_scenario(dict(a["scenario"]))
        if name == "dogfood_list_scenarios":
            return gw.dogfood_list_scenarios(project_id=a.get("project_id"), target_product=a.get("target_product"))
        if name == "dogfood_show_scenario":
            return gw.dogfood_show_scenario(str(a["scenario_id"]))
        if name == "dogfood_approve_scenario":
            return gw.dogfood_approve_scenario(str(a["scenario_id"]), approved_by=str(a["approved_by"]), notes=str(a.get("notes", "")))
        if name == "dogfood_run_scenario":
            return gw.dogfood_run_scenario(str(a["scenario_id"]), disposable_base=a.get("disposable_base"))
        if name == "dogfood_cancel_run":
            return gw.dogfood_cancel_run(str(a["run_id"]))
        if name == "dogfood_list_runs":
            return gw.dogfood_list_runs(scenario_id=a.get("scenario_id"), project_id=a.get("project_id"), limit=int(a.get("limit", 50)))
        if name == "dogfood_show_run":
            return gw.dogfood_show_run(str(a["run_id"]))
        if name == "dogfood_get_evidence":
            return gw.dogfood_get_evidence(str(a["run_id"]))
        if name == "dogfood_compare_runs":
            return gw.dogfood_compare_runs(str(a["run_id_a"]), str(a["run_id_b"]))
        if name == "dogfood_get_timeline":
            return gw.dogfood_get_timeline(str(a["run_id"]))
        if name == "dogfood_audit_run":
            return gw.dogfood_audit_run(str(a["run_id"]))
        if name == "dogfood_run_status":
            return gw.dogfood_run_status(str(a["run_id"]))
        if name == "dogfood_list_active_runs":
            return gw.dogfood_list_active_runs()
        if name == "dogfood_reattach_run":
            return gw.dogfood_reattach_run(str(a["run_id"]))
        if name == "release_validate_profile":
            return gw.release_validate_profile(dict(a["profile"]))
        if name == "release_inspect_workflows":
            return gw.release_inspect_workflows(str(a["repo_root"]))
        if name == "release_resolve_plan":
            return gw.release_resolve_plan(dict(a["profile"]), working_dir=str(a["working_dir"]), target_revision=a.get("target_revision"), execution_environment=a.get("execution_environment"), stage_overrides=a.get("stage_overrides"))
        if name == "release_show_plan":
            return gw.release_show_plan(str(a["plan_id"]))
        if name == "release_preflight_plan":
            return gw.release_preflight_plan(str(a["plan_id"]))
        if name == "release_approve_plan":
            return gw.release_approve_plan(str(a["plan_id"]), approved_by=str(a["approved_by"]), notes=str(a.get("notes", "")))
        if name == "release_run_plan":
            return gw.release_run_plan(str(a["plan_id"]))
        if name == "release_run_status":
            return gw.release_run_status(str(a["run_id"]))
        if name == "release_list_active_runs":
            return gw.release_list_active_runs()
        if name == "release_cancel_run":
            return gw.release_cancel_run(str(a["run_id"]))
        if name == "release_reattach_run":
            return gw.release_reattach_run(str(a["run_id"]))
        if name == "release_reconcile_run":
            return gw.release_reconcile_run(str(a["run_id"]))
        if name == "release_get_timeline":
            return gw.release_get_timeline(str(a["run_id"]))
        if name == "release_audit_run":
            return gw.release_audit_run(str(a["run_id"]))
        if name == "release_export_evidence":
            return gw.release_export_evidence(str(a["run_id"]), str(a["output_zip"]))
        if name == "dogfood_reconcile_run":
            return gw.dogfood_reconcile_run(str(a["run_id"]))
        return gw._err(name, GatewayErrorCode.UNSUPPORTED_OPERATION, f"Unhandled tool: {name!r}")

    def _wrap_tool_result(self, resp: GatewayResponse) -> Dict[str, Any]:
        dumped = resp.model_dump(mode="json")
        return {
            "content": [{"type": "text", "text": json.dumps(dumped, separators=(",", ":"))}],
            "structuredContent": dumped,
            "isError": not resp.ok,
        }

    def handle_message(self, raw_line: str) -> Optional[Dict[str, Any]]:
        """Process one JSON-RPC 2.0 request/notification line; return response dict or None."""
        try:
            msg = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id") if isinstance(msg, dict) else None,
                "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request."},
            }

        req_id = msg.get("id")
        method = msg["method"]
        params = msg.get("params") or {}

        # Notifications have no 'id' and MUST NOT produce a response
        if req_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.list_tools()}}
        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params: 'name' string is required."},
                }
            res = self.call_tool(params["name"], params.get("arguments"))
            return {"jsonrpc": "2.0", "id": req_id, "result": res}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method!r}"},
        }

    def serve_stdio(
        self,
        stdin: Optional[TextIO] = None,
        stdout: Optional[TextIO] = None,
    ) -> None:
        """Run the newline-delimited JSON-RPC 2.0 stdio loop until EOF."""
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        if stdin is None:
            reconf_in = getattr(in_stream, "reconfigure", None)
            if callable(reconf_in):
                try:
                    reconf_in(encoding="utf-8", errors="replace")
                except Exception:
                    pass
        if stdout is None:
            reconf_out = getattr(out_stream, "reconfigure", None)
            if callable(reconf_out):
                try:
                    reconf_out(encoding="utf-8", errors="replace")
                except Exception:
                    pass
        for line in in_stream:
            stripped = line.strip()
            if not stripped:
                continue
            response = self.handle_message(stripped)
            if response is not None:
                out_stream.write(json.dumps(response, separators=(",", ":"), ensure_ascii=True) + "\n")
                out_stream.flush()
