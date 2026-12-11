"""Security profiles and authorization/readiness gates migrated from SecurityWorkbench."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class SecurityProfile(BaseModel):
    id: str
    name: str
    description: str
    mode: str  # passive | active | internal | loopback_resilience
    requires_explicit_approval: bool = False
    requires_scope_lock: bool = True
    loopback_only: bool = False
    allowed_operations: List[str] = Field(default_factory=list)
    blocked_operations: List[str] = Field(default_factory=list)


class ProfileReadinessResult(BaseModel):
    profile_id: str
    ready: bool
    decision: str  # READY | BLOCKED_APPROVAL_REQUIRED | BLOCKED_APPROVAL_EXPIRED | BLOCKED_SCOPE | BLOCKED_UNKNOWN_PROFILE
    reasons: List[str] = Field(default_factory=list)
    checked_at: str


SECURITY_PROFILES: Dict[str, SecurityProfile] = {
    "safe-external": SecurityProfile(
        id="safe-external",
        name="Safe External Passive Posture",
        description="Read-only passive reconnaissance and external artifact normalization without active probing.",
        mode="passive",
        requires_explicit_approval=False,
        requires_scope_lock=True,
        loopback_only=False,
        allowed_operations=["parse_artifacts", "passive_inventory", "evidence_review"],
        blocked_operations=["active_scan", "exploit", "mutation", "external_burst"],
    ),
    "authorized-active": SecurityProfile(
        id="authorized-active",
        name="Authorized Active Assessment",
        description="Scoped active verification requiring explicit non-expired authorization and locked target scope.",
        mode="active",
        requires_explicit_approval=True,
        requires_scope_lock=True,
        loopback_only=False,
        allowed_operations=["parse_artifacts", "authorized_probe", "evidence_review"],
        blocked_operations=["unscoped_scan", "exploit", "destructive_mutation"],
    ),
    "internal-repository": SecurityProfile(
        id="internal-repository",
        name="Internal Repository Security Audit",
        description="Read-only static security analysis of source code, configuration, lockfiles, and secrets with redaction.",
        mode="internal",
        requires_explicit_approval=False,
        requires_scope_lock=True,
        loopback_only=False,
        allowed_operations=["static_source_scan", "lockfile_audit", "config_audit", "secret_redaction_check"],
        blocked_operations=["code_execution", "network_egress", "file_mutation"],
    ),
    "approved-resilience": SecurityProfile(
        id="approved-resilience",
        name="Approved Loopback Resilience Lab",
        description="Strictly loopback-only (127.0.0.1) local HTTP resilience benchmarking (BASELINE, BURST, DEFENSE_COMPARISON).",
        mode="loopback_resilience",
        requires_explicit_approval=True,
        requires_scope_lock=True,
        loopback_only=True,
        allowed_operations=["loopback_baseline", "loopback_burst", "loopback_defense_comparison"],
        blocked_operations=["non_loopback_target", "external_network_traffic", "host_service_mutation"],
    ),
}


def list_security_profiles() -> List[SecurityProfile]:
    return [SECURITY_PROFILES[k] for k in sorted(SECURITY_PROFILES.keys())]


def get_security_profile(profile_id: str) -> Optional[SecurityProfile]:
    return SECURITY_PROFILES.get(profile_id.strip().lower())


def evaluate_profile_readiness(
    profile_id: str,
    target: str,
    *,
    approved: bool = False,
    approval_expires_at: Optional[str] = None,
    allowed_scope: Optional[str] = None,
    now_utc: Optional[datetime] = None,
) -> ProfileReadinessResult:
    """Deterministically evaluate whether a security profile may execute against a target."""
    now = now_utc or datetime.now(timezone.utc)
    checked_at = now.isoformat()
    profile = get_security_profile(profile_id)
    if profile is None:
        return ProfileReadinessResult(
            profile_id=profile_id,
            ready=False,
            decision="BLOCKED_UNKNOWN_PROFILE",
            reasons=[f"Unknown security profile: {profile_id}"],
            checked_at=checked_at,
        )

    reasons: List[str] = []
    target_clean = (target or "").strip()
    if not target_clean:
        return ProfileReadinessResult(
            profile_id=profile.id,
            ready=False,
            decision="BLOCKED_SCOPE",
            reasons=["Target cannot be empty."],
            checked_at=checked_at,
        )

    if profile.loopback_only:
        low = target_clean.lower()
        if not (
            low == "127.0.0.1"
            or low.startswith("http://127.0.0.1")
            or low.startswith("https://127.0.0.1")
            or low == "ephemeral_loopback"
        ):
            return ProfileReadinessResult(
                profile_id=profile.id,
                ready=False,
                decision="BLOCKED_SCOPE",
                reasons=[
                    f"Profile '{profile.id}' is strictly loopback-only (127.0.0.1); rejected target '{target_clean}'."
                ],
                checked_at=checked_at,
            )

    if allowed_scope:
        scope_clean = allowed_scope.strip().lower()
        if scope_clean and scope_clean not in target_clean.lower():
            return ProfileReadinessResult(
                profile_id=profile.id,
                ready=False,
                decision="BLOCKED_SCOPE",
                reasons=[f"Target '{target_clean}' is outside locked scope '{allowed_scope}'."],
                checked_at=checked_at,
            )

    if profile.requires_explicit_approval:
        if not approved:
            return ProfileReadinessResult(
                profile_id=profile.id,
                ready=False,
                decision="BLOCKED_APPROVAL_REQUIRED",
                reasons=[f"Profile '{profile.id}' requires explicit user approval."],
                checked_at=checked_at,
            )
        if approval_expires_at:
            try:
                exp = datetime.fromisoformat(approval_expires_at.replace("Z", "+00:00"))
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
                if exp <= now:
                    return ProfileReadinessResult(
                        profile_id=profile.id,
                        ready=False,
                        decision="BLOCKED_APPROVAL_EXPIRED",
                        reasons=[f"Approval expired at {approval_expires_at}."],
                        checked_at=checked_at,
                    )
            except ValueError:
                return ProfileReadinessResult(
                    profile_id=profile.id,
                    ready=False,
                    decision="BLOCKED_APPROVAL_EXPIRED",
                    reasons=[f"Malformed approval_expires_at timestamp: {approval_expires_at}"],
                    checked_at=checked_at,
                )

    reasons.append(f"Profile '{profile.id}' validated for target '{target_clean}'.")
    return ProfileReadinessResult(
        profile_id=profile.id,
        ready=True,
        decision="READY",
        reasons=reasons,
        checked_at=checked_at,
    )
