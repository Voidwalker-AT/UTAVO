"""Domain models for centralized domain/product qualification (L0-L4)."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from .testing import RuntimeIdentity


class RequirementLevel(str, Enum):
    """Five-level UTAVO verification taxonomy."""

    L0_UNIVERSAL = "L0"
    L1_DOMAIN = "L1"
    L2_CATEGORY = "L2"
    L3_CAPABILITY = "L3"
    L4_PROJECT = "L4"


class RequirementVerdict(str, Enum):
    """Per-requirement evaluation verdict."""

    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    BLOCKED = "blocked"
    UNSUPPORTED = "unsupported"
    NOT_APPLICABLE = "not_applicable"
    NOT_EXECUTED = "not_executed"


class QualificationVerdict(str, Enum):
    """Aggregated qualification verdict. Only QUALIFIED is green."""

    QUALIFIED = "qualified"
    NOT_QUALIFIED = "not_qualified"
    BLOCKED = "blocked"
    ERROR = "error"


class VerificationRequirement(BaseModel):
    """Framework-independent verification requirement in the central catalog."""

    id: str
    version: str = "1.0.0"
    level: RequirementLevel
    title: str
    description: str
    mandatory: bool = True
    domains: List[str] = Field(default_factory=list)
    categories: List[str] = Field(default_factory=list)
    capabilities: List[str] = Field(default_factory=list)
    check_kind: str
    acceptance_criteria: str
    adapter_type: str
    conflicts_with: List[str] = Field(default_factory=list)
    test_definition_ref: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class QualificationProfile(BaseModel):
    """Versioned product-category qualification profile."""

    id: str
    version: str = "1.0.0"
    domain: str
    category: str
    title: str
    description: str
    mandatory_requirement_ids: List[str] = Field(default_factory=list)
    prerequisite_requirement_ids: List[str] = Field(default_factory=list)
    optional_requirement_ids: List[str] = Field(default_factory=list)
    capability_requirement_ids: Dict[str, List[str]] = Field(default_factory=dict)
    required_contract_fields: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ProductClassification(BaseModel):
    """Declared domains, categories, capabilities, profiles, and invocation contract."""

    project_id: UUID
    domains: List[str] = Field(default_factory=list)
    categories: List[str] = Field(default_factory=list)
    capabilities: List[str] = Field(default_factory=list)
    profile_ids: List[str] = Field(default_factory=list)
    contract: Dict[str, Any] = Field(default_factory=dict)
    updated_at: datetime = Field(default_factory=datetime.now)


class PlannedRequirement(BaseModel):
    """Resolved requirement entry in a qualification plan."""

    requirement_id: str
    requirement_version: str
    level: RequirementLevel
    title: str
    mandatory: bool
    adapter_type: str
    check_kind: str
    reason: str
    applicable: bool = True
    source_profile_id: Optional[str] = None
    test_definition_ref: Optional[str] = None


class QualificationPlan(BaseModel):
    """Deterministic applicability resolution output inspected prior to approval."""

    plan_id: str = ""
    project_id: UUID
    project_root: Optional[str] = None
    seed: int = 20260412
    catalog_version: str
    catalog_hash: str
    resolved_profile_ids: List[str] = Field(default_factory=list)
    profile_versions: Dict[str, str] = Field(default_factory=dict)
    qualification_scope: str = ""
    applicable_requirements: List[PlannedRequirement] = Field(default_factory=list)
    prerequisite_requirement_ids: List[str] = Field(default_factory=list)
    non_applicable_requirements: List[PlannedRequirement] = Field(default_factory=list)
    deduplicated_requirement_ids: List[str] = Field(default_factory=list)
    missing_contract_fields: List[str] = Field(default_factory=list)
    contract_issues: List[str] = Field(default_factory=list)
    conflicts: List[str] = Field(default_factory=list)


class QualificationObservation(BaseModel):
    """Raw structured observation collected by an execution adapter prior to central evaluation."""

    requirement_id: str
    requirement_version: str
    level: RequirementLevel
    mandatory: bool
    adapter_type: str
    check_kind: str
    command_argv: List[str] = Field(default_factory=list)
    exit_code: Optional[int] = None
    process_exit_code: Optional[int] = None
    envelope_exit_code: Optional[int] = None
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""
    timed_out: bool = False
    launch_error: Optional[str] = None
    blocked_reason: Optional[str] = None
    unsupported_reason: Optional[str] = None
    not_executed_reason: Optional[str] = None
    ulvo_envelope_present: bool = False
    stdout_path: Optional[str] = None
    stderr_path: Optional[str] = None
    ulvo_meta_path: Optional[str] = None
    duration_ms: float = 0.0
    extra: Dict[str, Any] = Field(default_factory=dict)


class RequirementResult(BaseModel):
    """Centrally evaluated verdict and raw evidence paths for one requirement."""

    requirement_id: str
    requirement_version: str
    level: RequirementLevel
    mandatory: bool
    adapter_type: str
    check_kind: str
    verdict: RequirementVerdict
    exit_code: Optional[int] = None
    duration_ms: float = 0.0
    message: Optional[str] = None
    command_argv: List[str] = Field(default_factory=list)
    stdout_path: Optional[str] = None
    stderr_path: Optional[str] = None
    ulvo_meta_path: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class QualificationProvenance(BaseModel):
    """Immutable historical snapshot recorded on every qualification run."""

    project_name: Optional[str] = None
    project_root: str
    source_identity: Dict[str, Any] = Field(default_factory=dict)
    classification: Dict[str, Any] = Field(default_factory=dict)
    profile_versions: Dict[str, str] = Field(default_factory=dict)
    qualification_scope: str = ""
    plan_id: str = ""
    seed: Optional[int] = None
    adapter_name: str = "ulvo_cli"
    protocol_version: Optional[str] = None
    binding_summary: Optional[Dict[str, Any]] = None
    bridge_version: Optional[str] = None
    bridge_hash: Optional[str] = None
    prerequisite_requirement_ids: List[str] = Field(default_factory=list)
    resolved_requirements: List[Dict[str, Any]] = Field(default_factory=list)


class QualificationRun(BaseModel):
    """Immutable central qualification receipt (distinct from L4 TestRun)."""

    id: UUID = Field(default_factory=uuid4)
    run_kind: str = "qualification"
    project_id: UUID
    plan_id: Optional[str] = None
    catalog_version: str
    catalog_hash: str
    profile_ids: List[str] = Field(default_factory=list)
    verdict: QualificationVerdict
    approved: bool = False
    started_at: datetime = Field(default_factory=datetime.now)
    finished_at: datetime = Field(default_factory=datetime.now)
    duration_ms: float = 0.0
    runtime_identity: RuntimeIdentity = Field(default_factory=RuntimeIdentity)
    provenance: Optional[QualificationProvenance] = None
    observations: List[QualificationObservation] = Field(default_factory=list)
    results: List[RequirementResult] = Field(default_factory=list)
    conflicts: List[str] = Field(default_factory=list)
    evidence_dir: Optional[str] = None
    ulvo_meta: Dict[str, Any] = Field(default_factory=dict)
    notes: Optional[str] = None

    @property
    def is_qualified(self) -> bool:
        return self.verdict == QualificationVerdict.QUALIFIED
