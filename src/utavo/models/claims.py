"""Data models for independent AI-agent claim verification (Milestone 6)."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class ClaimType(str, Enum):
    PRODUCT_QUALIFIED = "product_qualified"
    REQUIREMENT_PASSED = "requirement_passed"
    FAILURE_RESOLVED = "failure_resolved"
    NO_REGRESSIONS = "no_regressions"
    FULL_VERIFICATION_ACCEPTED = "full_verification_accepted"
    EVIDENCE_FRESH_FOR_SOURCE = "evidence_fresh_for_source"


class ClaimVerdict(str, Enum):
    SUPPORTED = "supported"
    CONTRADICTED = "contradicted"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    INCOMPARABLE_EVIDENCE = "incomparable_evidence"
    STALE_EVIDENCE = "stale_evidence"


class AgentClaimRequest(BaseModel):
    project_id: str
    claim_type: ClaimType
    run_id: Optional[str] = None
    baseline_run_id: Optional[str] = None
    requirement_ids: List[str] = Field(default_factory=list)
    agent_statement: str = ""
    check_source_freshness: bool = True


class ClaimVerificationResult(BaseModel):
    claim_type: ClaimType
    verdict: ClaimVerdict
    summary: str
    reasons: List[str] = Field(default_factory=list)
    project_id: str
    evidence_run_id: Optional[str] = None
    baseline_run_id: Optional[str] = None
    checked_requirement_ids: List[str] = Field(default_factory=list)
    source_identity_match: Optional[bool] = None
    run_kind_observed: Optional[str] = None
    retest_only_rejected: bool = False
    details: Dict[str, Any] = Field(default_factory=dict)
