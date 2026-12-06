"""Domain models for historical qualification and consolidated verification comparison."""

from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, Field


class ComparabilityStatus(str, Enum):
    """Explicit comparability assessment between two historical runs."""

    COMPARABLE = "comparable"
    COMPARABLE_WITH_REVISION_CHANGE = "comparable_with_revision_change"
    PARTIALLY_COMPARABLE = "partially_comparable"
    INCOMPARABLE = "incomparable"
    INSUFFICIENT_PROVENANCE = "insufficient_provenance"


class ComparabilityIssueCategory(str, Enum):
    """Distinguishes expected product changes from criteria, runtime, or provenance drift."""

    EXPECTED_PRODUCT_REVISION = "expected_product_revision"
    VERIFICATION_CRITERIA_CHANGE = "verification_criteria_change"
    RUNTIME_OR_ENV_CHANGE = "runtime_or_env_change"
    INSUFFICIENT_PROVENANCE = "insufficient_provenance"


class ComparabilityFinding(BaseModel):
    """One recorded difference or missing provenance item affecting run comparison."""

    category: ComparabilityIssueCategory
    field: str
    baseline_value: Any = None
    candidate_value: Any = None
    detail: str


class RequirementTransitionKind(str, Enum):
    """Deterministic classification of per-requirement verdict transitions."""

    PASSED_TO_FAILED = "passed_to_failed"
    FAILED_TO_PASSED = "failed_to_passed"
    UNCHANGED_PASS = "unchanged_pass"
    UNCHANGED_FAILURE = "unchanged_failure"
    NEWLY_APPLICABLE = "newly_applicable"
    REMOVED_REQUIREMENT = "removed_requirement"
    BLOCKED_OR_UNSUPPORTED_TRANSITION = "blocked_or_unsupported_transition"
    EXECUTION_ERROR_TRANSITION = "execution_error_transition"
    OTHER_TRANSITION = "other_transition"


class RequirementDiff(BaseModel):
    """Comparison record for a single requirement across two qualification runs."""

    requirement_id: str
    baseline_version: Optional[str] = None
    candidate_version: Optional[str] = None
    baseline_adapter: Optional[str] = None
    candidate_adapter: Optional[str] = None
    baseline_verdict: Optional[str] = None
    candidate_verdict: Optional[str] = None
    transition: RequirementTransitionKind
    comparable: bool = True
    incomparability_reason: Optional[str] = None
    baseline_message: Optional[str] = None
    candidate_message: Optional[str] = None


class QualificationComparison(BaseModel):
    """Structured comparison between two historical qualification runs."""

    baseline_run_id: UUID
    candidate_run_id: UUID
    comparability: ComparabilityStatus
    findings: List[ComparabilityFinding] = Field(default_factory=list)
    baseline_verdict: str
    candidate_verdict: str
    comparable_requirement_ids: List[str] = Field(default_factory=list)
    incomparable_requirement_ids: List[str] = Field(default_factory=list)
    newly_failed: List[str] = Field(default_factory=list)
    repaired: List[str] = Field(default_factory=list)
    unchanged_pass: List[str] = Field(default_factory=list)
    unchanged_failure: List[str] = Field(default_factory=list)
    newly_applicable: List[str] = Field(default_factory=list)
    removed: List[str] = Field(default_factory=list)
    blocked_or_unsupported: List[str] = Field(default_factory=list)
    execution_errors: List[str] = Field(default_factory=list)
    requirement_diffs: List[RequirementDiff] = Field(default_factory=list)


class ConsolidatedComparison(BaseModel):
    """Structured comparison between two consolidated product verification runs."""

    baseline_run_id: UUID
    candidate_run_id: UUID
    comparability: ComparabilityStatus
    findings: List[ComparabilityFinding] = Field(default_factory=list)
    overall_verdict_transition: str
    qualification_verdict_transition: str
    l4_verdict_transition: str
    policy_changed: bool = False
    changed_selected_suites: Dict[str, List[str]] = Field(default_factory=dict)
    qualification_comparison: Optional[QualificationComparison] = None
    l4_comparisons: List[Dict[str, Any]] = Field(default_factory=list)
    newly_failed_requirements: List[str] = Field(default_factory=list)
    repaired_requirements: List[str] = Field(default_factory=list)
    newly_failed_l4_tests: List[str] = Field(default_factory=list)
    repaired_l4_tests: List[str] = Field(default_factory=list)
    blocked_or_incomparable_items: List[str] = Field(default_factory=list)
