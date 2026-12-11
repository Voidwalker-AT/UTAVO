"""Universal Testing Workbench models (Phases 4-9, 11-12): editable architecture, custom tests, compatibility, scope, automation policy, and backlog."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field

from ..models.policy import ExecutionPolicy


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_hash(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class MappingOrigin(str, Enum):
    AUTO = "auto"
    ASSISTED = "assisted"
    MANUAL = "manual"
    IMPORTED = "imported"


class ModuleKind(str, Enum):
    PACKAGE = "package"
    SUBSYSTEM = "subsystem"
    SERVICE = "service"
    FEATURE_GROUP = "feature_group"
    PUBLIC_INTERFACE = "public_interface"
    CROSS_CUTTING = "cross_cutting"
    LOGICAL_COMPONENT = "logical_component"


class ModuleNode(BaseModel):
    id: str = Field(default_factory=lambda: f"mod-{uuid4().hex[:10]}")
    name: str
    description: str = ""
    kind: ModuleKind = ModuleKind.SUBSYSTEM
    source_bindings: List[str] = Field(default_factory=list)
    interface_bindings: List[str] = Field(default_factory=list)
    parent_module_id: Optional[str] = None
    dependencies: List[str] = Field(default_factory=list)
    domains: List[str] = Field(default_factory=list)
    capabilities: List[str] = Field(default_factory=list)
    requirement_ids: List[str] = Field(default_factory=list)
    test_ids: List[str] = Field(default_factory=list)
    discovery_evidence: List[str] = Field(default_factory=list)
    confidence: str = "medium"  # high | medium | low | unknown
    uncertainty: Optional[str] = None
    origin: MappingOrigin = MappingOrigin.AUTO
    user_locked: bool = False


class ArchitectureConflict(BaseModel):
    module_id: str
    field: str
    manual_value: Any
    discovered_value: Any
    message: str


class StaleBinding(BaseModel):
    module_id: str
    module_name: str
    binding_path: str
    reason: str


class ProductArchitectureRevision(BaseModel):
    id: str = Field(default_factory=lambda: f"arch-{uuid4().hex[:12]}")
    project_id: str
    revision_number: int = 1
    origin: MappingOrigin = MappingOrigin.AUTO
    product_purpose: str = "unknown"
    languages: List[str] = Field(default_factory=list)
    frameworks: List[str] = Field(default_factory=list)
    domains: List[str] = Field(default_factory=list)
    interface_types: List[str] = Field(default_factory=list)
    entry_points: List[str] = Field(default_factory=list)
    data_stores: List[str] = Field(default_factory=list)
    external_services: List[str] = Field(default_factory=list)
    security_boundaries: List[str] = Field(default_factory=list)
    unsupported_capabilities: List[str] = Field(default_factory=list)
    uncertainty_notes: List[str] = Field(default_factory=list)
    whole_product_requirement_ids: List[str] = Field(default_factory=list)
    modules: List[ModuleNode] = Field(default_factory=list)
    conflicts: List[ArchitectureConflict] = Field(default_factory=list)
    stale_bindings: List[StaleBinding] = Field(default_factory=list)
    architecture_hash: str = ""
    created_at: str = Field(default_factory=_utc_now_iso)

    def compute_hash(self) -> str:
        payload = {
            "product_purpose": self.product_purpose,
            "domains": sorted(self.domains),
            "whole_product_requirement_ids": sorted(self.whole_product_requirement_ids),
            "modules": [
                {
                    "id": m.id,
                    "name": m.name,
                    "kind": m.kind.value,
                    "source_bindings": sorted(m.source_bindings),
                    "interface_bindings": sorted(m.interface_bindings),
                    "dependencies": sorted(m.dependencies),
                    "requirement_ids": sorted(m.requirement_ids),
                    "test_ids": sorted(m.test_ids),
                    "user_locked": m.user_locked,
                }
                for m in sorted(self.modules, key=lambda x: x.id)
            ],
        }
        return stable_hash(payload)


class CustomTestType(str, Enum):
    CATALOG = "catalog"
    PROJECT_NATIVE = "project_native"
    DECLARATIVE = "declarative"
    EXECUTABLE_SCRIPT = "executable_script"
    IMPORTED_PACK = "imported_pack"
    MANUAL_PROCEDURE = "manual_procedure"
    AGENT_PROPOSED = "agent_proposed"


class ApprovalState(str, Enum):
    DRAFT = "draft"
    APPROVED = "approved"
    INVALIDATED = "invalidated"
    REJECTED = "rejected"


class CustomTestSpec(BaseModel):
    id: str = Field(default_factory=lambda: f"ctest-{uuid4().hex[:10]}")
    project_id: str
    name: str
    version: str = "1.0.0"
    description: str = ""
    test_type: CustomTestType = CustomTestType.DECLARATIVE
    target_scope: str = "module"  # whole_product | module
    module_ids: List[str] = Field(default_factory=list)
    requirement_ids: List[str] = Field(default_factory=list)
    overrides_mandatory_central_requirement: bool = False
    preconditions: List[str] = Field(default_factory=list)
    inputs: Dict[str, Any] = Field(default_factory=dict)
    expected_observations: Dict[str, Any] = Field(default_factory=dict)
    evaluation_method: str = "independent_evaluator"  # independent_evaluator | target_native_adapter | manual_checklist
    evaluator_independently_verified: bool = False
    runtime_requirements: List[str] = Field(default_factory=list)
    dependencies: List[str] = Field(default_factory=list)
    command_or_script: Optional[str] = None
    command_argv: Optional[List[str]] = None
    execution_policy: ExecutionPolicy = Field(default_factory=ExecutionPolicy)
    cleanup_requirements: List[str] = Field(default_factory=list)
    evidence_requirements: List[str] = Field(default_factory=lambda: ["stdout", "stderr", "exit_code"])
    approval_state: ApprovalState = ApprovalState.DRAFT
    approval_binding_hash: Optional[str] = None
    approved_by: Optional[str] = None
    approved_at: Optional[str] = None
    spec_hash: str = ""
    created_at: str = Field(default_factory=_utc_now_iso)
    updated_at: str = Field(default_factory=_utc_now_iso)

    def compute_spec_hash(self) -> str:
        payload = {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "test_type": self.test_type.value,
            "target_scope": self.target_scope,
            "module_ids": sorted(self.module_ids),
            "requirement_ids": sorted(self.requirement_ids),
            "inputs": self.inputs,
            "expected_observations": self.expected_observations,
            "evaluation_method": self.evaluation_method,
            "runtime_requirements": sorted(self.runtime_requirements),
            "dependencies": sorted(self.dependencies),
            "command_or_script": self.command_or_script,
            "command_argv": list(self.command_argv) if self.command_argv is not None else None,
            "execution_policy": self.execution_policy.model_dump(mode="json"),
        }
        return stable_hash(payload)


class CompatibilityStatus(str, Enum):
    STRUCTURALLY_VALID = "structurally_valid"
    COMPATIBLE = "compatible"
    INCOMPATIBLE = "incompatible"
    BLOCKED = "blocked"
    UNSUPPORTED = "unsupported"
    UNSAFE = "unsafe"
    EVALUATOR_NOT_INDEPENDENTLY_VERIFIED = "evaluator_not_independently_verified"
    READY_FOR_APPROVAL = "ready_for_approval"


class TestCompatibilityReport(BaseModel):
    test_id: str
    project_id: str
    statuses: List[CompatibilityStatus] = Field(default_factory=list)
    ready_for_approval: bool = False
    issues: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    evidence_distinction: str = "independent_utavo_qualification"
    checked_at: str = Field(default_factory=_utc_now_iso)


class ScopeKind(str, Enum):
    WHOLE_PRODUCT = "whole_product"
    SELECTED_MODULES = "selected_modules"
    SINGLE_MODULE = "single_module"
    SELECTED_FEATURES = "selected_features"
    CROSS_MODULE_INTEGRATION = "cross_module_integration"
    SELECTED_REQUIREMENTS = "selected_requirements"
    SELECTED_TESTS = "selected_tests"
    REGRESSION = "regression"
    SECURITY = "security"
    PERFORMANCE = "performance"
    CUSTOM = "custom"


SCOPE_KIND_ALIASES: Dict[str, ScopeKind] = {
    "whole_product": ScopeKind.WHOLE_PRODUCT,
    "single_module": ScopeKind.SINGLE_MODULE,
    "selected_modules": ScopeKind.SELECTED_MODULES,
    "module_set": ScopeKind.SELECTED_MODULES,
    "cross_module_integration": ScopeKind.CROSS_MODULE_INTEGRATION,
    "integration_boundary": ScopeKind.CROSS_MODULE_INTEGRATION,
    "selected_features": ScopeKind.SELECTED_FEATURES,
    "feature_flow": ScopeKind.SELECTED_FEATURES,
    "selected_requirements": ScopeKind.SELECTED_REQUIREMENTS,
    "selected_tests": ScopeKind.SELECTED_TESTS,
    "custom_test_set": ScopeKind.SELECTED_TESTS,
    "regression": ScopeKind.REGRESSION,
    "security": ScopeKind.SECURITY,
    "performance": ScopeKind.PERFORMANCE,
    "custom": ScopeKind.CUSTOM,
}


def normalize_scope_kind(value: Any) -> ScopeKind:
    """Resolve canonical ScopeKind from enum value or documented compatibility alias."""
    if isinstance(value, ScopeKind):
        return value
    key = str(value or "").strip().lower()
    if key in SCOPE_KIND_ALIASES:
        return SCOPE_KIND_ALIASES[key]
    raise ValueError(f"Unsupported scope_kind: {value!r}. Canonical values: {[s.value for s in ScopeKind]}")


class ScopedPlanProposal(BaseModel):
    plan_id: str = Field(default_factory=lambda: f"splan-{uuid4().hex[:10]}")
    project_id: str
    architecture_revision_id: Optional[str] = None
    scope_kind: ScopeKind
    selected_module_ids: List[str] = Field(default_factory=list)
    suggested_prerequisite_module_ids: List[str] = Field(default_factory=list)
    untested_module_ids: List[str] = Field(default_factory=list)
    unsupported_areas: List[str] = Field(default_factory=list)
    mandatory_requirement_ids: List[str] = Field(default_factory=list)
    selected_test_ids: List[str] = Field(default_factory=list)
    module_pass_implies_whole_product_pass: bool = False
    plan_hash: str = ""
    created_at: str = Field(default_factory=_utc_now_iso)


class AutomationPreset(str, Enum):
    MANUAL = "manual"
    ASSISTED = "assisted"
    AUTOMATIC = "automatic"


class AutomationPermissions(BaseModel):
    auto_discover: bool = False
    auto_classify: bool = False
    auto_suggest_modules: bool = False
    auto_update_mappings: bool = False
    auto_discover_tests: bool = False
    auto_suggest_tests: bool = False
    auto_validate_tests: bool = False
    auto_resolve_plans: bool = False
    auto_execute_approved: bool = False
    auto_evaluate: bool = False
    auto_generate_reports: bool = False
    auto_suggest_improvements: bool = False
    auto_propose_retests: bool = False
    # Hard safety invariants (never enabled by any preset)
    allow_target_source_mutation: bool = False
    allow_unrestricted_host_mutation: bool = False


class AutomationPolicy(BaseModel):
    project_id: str
    preset: AutomationPreset = AutomationPreset.ASSISTED
    permissions: AutomationPermissions = Field(default_factory=AutomationPermissions)
    preapproved_scope_kinds: List[ScopeKind] = Field(default_factory=list)
    policy_hash: str = ""
    updated_at: str = Field(default_factory=_utc_now_iso)

    def compute_hash(self) -> str:
        return stable_hash({
            "preset": self.preset.value,
            "permissions": self.permissions.model_dump(mode="json"),
            "preapproved_scope_kinds": sorted(s.value for s in self.preapproved_scope_kinds),
        })


class AutomationDecisionRecord(BaseModel):
    id: str = Field(default_factory=lambda: f"adec-{uuid4().hex[:10]}")
    project_id: str
    action: str
    origin: str
    allowed: bool
    requires_approval: bool
    reason: str
    policy_hash: str
    created_at: str = Field(default_factory=_utc_now_iso)


class BacklogItemKind(str, Enum):
    CONFIRMED_DEFECT = "confirmed_defect"
    SUSPECTED_DEFECT = "suspected_defect"
    MISSING_TEST = "missing_test"
    UNSUPPORTED_FUNCTIONALITY = "unsupported_functionality"
    INFRASTRUCTURE_PROBLEM = "infrastructure_problem"
    PERFORMANCE_OPPORTUNITY = "performance_opportunity"


class ImprovementBacklogItem(BaseModel):
    id: str = Field(default_factory=lambda: f"bklg-{uuid4().hex[:10]}")
    kind: BacklogItemKind
    severity: str  # critical | high | medium | low | info
    title: str
    detail: str
    module_ids: List[str] = Field(default_factory=list)
    requirement_ids: List[str] = Field(default_factory=list)
    test_ids: List[str] = Field(default_factory=list)
    evidence_refs: List[str] = Field(default_factory=list)
    suggested_retest: Optional[str] = None
