"""Domain models for UTAVO Phase 7 consolidated product verification pipeline."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from .qualification import QualificationPlan, QualificationVerdict


class VerificationPolicy(str, Enum):
    """Execution policy governing how centralized qualification and L4 tests interact."""

    QUALIFICATION_FIRST = "qualification_first"
    DIAGNOSTIC_CONTINUE = "diagnostic_continue"


class OverallVerificationVerdict(str, Enum):
    """Consolidated product verification verdict. Only ACCEPTED is green."""

    ACCEPTED = "accepted"
    NOT_ACCEPTED = "not_accepted"
    BLOCKED = "blocked"
    ERROR = "error"


class L4VerificationVerdict(str, Enum):
    """Aggregated verdict for selected L4 specialized / project-specific suites."""

    PASSED = "passed"
    FAILED = "failed"
    BLOCKED = "blocked"
    NOT_EXECUTED = "not_executed"
    ERROR = "error"
    NONE_SELECTED = "none_selected"


class SpecializedTestPackRef(BaseModel):
    """Minimal view linking an existing reusable TestDefinition and registered ProjectSuite."""

    suite_id: UUID
    suite_name: str
    definition_id: UUID
    definition_name: str
    definition_version: str = "1.0.0"
    adapter: str
    target_path: str
    approved: bool = False
    domain_tags: List[str] = Field(default_factory=list)


class ConsolidatedVerificationPlan(BaseModel):
    """Inspectable, approval-bound consolidated verification plan (qualification + L4 suites)."""

    consolidated_plan_id: str = ""
    project_id: UUID
    project_name: Optional[str] = None
    project_root: str
    policy: VerificationPolicy = VerificationPolicy.QUALIFICATION_FIRST
    seed: int = 20260412
    qualification_plan: QualificationPlan
    selected_suites: List[SpecializedTestPackRef] = Field(default_factory=list)
    required_bindings: List[str] = Field(default_factory=list)
    prerequisites: List[str] = Field(default_factory=list)
    blocking_issues: List[str] = Field(default_factory=list)
    verification_scope: str = ""


class ConsolidatedVerificationRun(BaseModel):
    """Immutable historical receipt for a consolidated product verification run."""

    id: UUID = Field(default_factory=uuid4)
    project_id: UUID
    project_name: Optional[str] = None
    source_identity: Dict[str, Any] = Field(default_factory=dict)
    consolidated_plan_id: str
    policy: VerificationPolicy = VerificationPolicy.QUALIFICATION_FIRST
    approved: bool = False
    seed: int = 20260412
    profile_ids: List[str] = Field(default_factory=list)
    catalog_version: str = ""
    catalog_hash: str = ""
    selected_suite_ids: List[str] = Field(default_factory=list)
    qualification_verdict: QualificationVerdict
    qualification_run_id: Optional[UUID] = None
    capability_verdict: str = "not_applicable"
    l4_verdict: L4VerificationVerdict = L4VerificationVerdict.NONE_SELECTED
    l4_run_ids: List[str] = Field(default_factory=list)
    overall_verdict: OverallVerificationVerdict
    started_at: datetime = Field(default_factory=datetime.now)
    finished_at: datetime = Field(default_factory=datetime.now)
    duration_ms: float = 0.0
    evidence_refs: Dict[str, Any] = Field(default_factory=dict)
    notes: Optional[str] = None


class PartialVerificationVerdict(str, Enum):
    """Verdict for targeted partial retests. Never equivalent to full product acceptance."""

    TARGETED_PASSED_FULL_VERIFICATION_REQUIRED = "targeted_passed_full_verification_required"
    TARGETED_FAILED = "targeted_failed"
    TARGETED_BLOCKED = "targeted_blocked"
    TARGETED_ERROR = "targeted_error"


class RetestPlan(BaseModel):
    """Approval-bound plan for targeted re-verification of selected/failed scope."""

    retest_plan_id: str = ""
    project_id: UUID
    project_name: Optional[str] = None
    project_root: str
    source_verification_run_id: Optional[UUID] = None
    policy: VerificationPolicy = VerificationPolicy.QUALIFICATION_FIRST
    seed: int = 20260412
    catalog_version: str = ""
    catalog_hash: str = ""
    profile_ids: List[str] = Field(default_factory=list)
    classification_summary: Dict[str, Any] = Field(default_factory=dict)
    binding_summary: Optional[Dict[str, Any]] = None
    requested_requirement_ids: List[str] = Field(default_factory=list)
    prerequisite_closure_ids: List[str] = Field(default_factory=list)
    effective_requirement_ids: List[str] = Field(default_factory=list)
    untested_requirement_ids: List[str] = Field(default_factory=list)
    selected_suites: List[SpecializedTestPackRef] = Field(default_factory=list)
    blocking_issues: List[str] = Field(default_factory=list)
    full_verification_still_required: bool = True
    execution_scope: str = ""


class RetestRun(BaseModel):
    """Immutable historical receipt for a partial targeted retest (distinct from full acceptance)."""

    id: UUID = Field(default_factory=uuid4)
    project_id: UUID
    project_name: Optional[str] = None
    source_verification_run_id: Optional[UUID] = None
    retest_plan_id: str
    source_identity: Dict[str, Any] = Field(default_factory=dict)
    policy: VerificationPolicy = VerificationPolicy.QUALIFICATION_FIRST
    approved: bool = False
    seed: int = 20260412
    catalog_version: str = ""
    catalog_hash: str = ""
    profile_ids: List[str] = Field(default_factory=list)
    tested_requirement_ids: List[str] = Field(default_factory=list)
    prerequisite_closure_ids: List[str] = Field(default_factory=list)
    untested_requirement_ids: List[str] = Field(default_factory=list)
    selected_suite_ids: List[str] = Field(default_factory=list)
    qualification_run_id: Optional[UUID] = None
    l4_run_ids: List[str] = Field(default_factory=list)
    partial_verdict: PartialVerificationVerdict
    full_verification_required: bool = True
    started_at: datetime = Field(default_factory=datetime.now)
    finished_at: datetime = Field(default_factory=datetime.now)
    duration_ms: float = 0.0
    evidence_refs: Dict[str, Any] = Field(default_factory=dict)
    notes: Optional[str] = None

