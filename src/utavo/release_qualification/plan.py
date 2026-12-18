"""UTAVO v1.5.0 Phase 1 ? Executable Release Qualification Plans & Cryptographic Approval Binding."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from .profiles import ArtifactExpectation, ReleaseQualificationProfile, validate_release_profile

APPROVED_ADAPTERS = frozenset({"command", "wsl_command", "builtin"})
BUILTIN_STAGE_KINDS = frozenset({"environment_preflight", "artifact_verification", "cleanup", "independent_audit"})


class PlanState(str, Enum):
    PROFILE_TEMPLATE = "PROFILE_TEMPLATE"
    RESOLVED_EXECUTION_PLAN = "RESOLVED_EXECUTION_PLAN"
    APPROVED_EXECUTION_PLAN = "APPROVED_EXECUTION_PLAN"


class ResolvedStage(BaseModel):
    id: str
    kind: str
    name: str
    adapter: str = "command"
    command: List[str] = Field(default_factory=list)
    working_dir: str
    required_env: List[str] = Field(default_factory=list)
    toolchain: Dict[str, str] = Field(default_factory=dict)
    depends_on: List[str] = Field(default_factory=list)
    timeout_seconds: float = Field(default=300.0, gt=0.0)
    expected_artifacts: List[ArtifactExpectation] = Field(default_factory=list)
    assertions: List[Dict[str, Any]] = Field(default_factory=list)
    allowed_side_effects: List[str] = Field(default_factory=lambda: ["temp_build_write"])
    cleanup_required: bool = True
    required: bool = True
    unsupported: bool = False


class ResolvedExecutionPlan(BaseModel):
    schema_version: str = "1.5.0"
    plan_id: str = Field(default_factory=lambda: f"rplan_{uuid.uuid4().hex[:12]}")
    state: PlanState = PlanState.RESOLVED_EXECUTION_PLAN
    profile_id: str
    target_project: str
    target_revision: str
    platform: str
    architecture: str
    execution_environment: str
    working_dir: str
    stages: List[ResolvedStage] = Field(default_factory=list)
    expected_artifacts: List[ArtifactExpectation] = Field(default_factory=list)
    side_effect_policy: Dict[str, Any] = Field(
        default_factory=lambda: {
            "allow_network": False,
            "allow_external_publish": False,
            "allow_production_mutation": False,
            "protected_paths": [],
        }
    )
    total_timeout_seconds: float = Field(default=900.0, gt=0.0)
    plan_hash: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def canonical_payload(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "profile_id": self.profile_id,
            "target_project": self.target_project,
            "target_revision": self.target_revision,
            "platform": self.platform,
            "architecture": self.architecture,
            "execution_environment": self.execution_environment,
            "working_dir": self.working_dir,
            "stages": [s.model_dump(mode="json") for s in self.stages],
            "expected_artifacts": [a.model_dump(mode="json") for a in self.expected_artifacts],
            "side_effect_policy": self.side_effect_policy,
            "total_timeout_seconds": self.total_timeout_seconds,
        }

    def compute_hash(self) -> str:
        raw = json.dumps(self.canonical_payload(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


class ApprovalRecord(BaseModel):
    approval_id: str = Field(default_factory=lambda: f"rappr_{uuid.uuid4().hex[:12]}")
    plan_id: str
    plan_hash: str
    target_revision: str
    execution_environment: str
    approved_by: str
    approved_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    notes: str = ""


def _topological_order(stages: List[ResolvedStage]) -> Tuple[List[str], List[Dict[str, str]]]:
    issues: List[Dict[str, str]] = []
    by_id = {s.id: s for s in stages}
    for s in stages:
        for dep in s.depends_on:
            if dep not in by_id:
                issues.append({"code": "missing_stage_dependency", "message": f"Stage {s.id!r} depends on unknown stage {dep!r}"})
    if issues:
        return [], issues

    state: Dict[str, int] = {}
    order: List[str] = []

    def dfs(sid: str) -> None:
        st = state.get(sid, 0)
        if st == 1:
            issues.append({"code": "dependency_cycle", "message": f"Dependency cycle detected at stage {sid!r}"})
            return
        if st == 2:
            return
        state[sid] = 1
        for dep in by_id[sid].depends_on:
            dfs(dep)
        state[sid] = 2
        order.append(sid)

    for s in stages:
        if state.get(s.id, 0) == 0:
            dfs(s.id)
    return (order if not issues else []), issues


def resolve_execution_plan(
    profile_raw: Dict[str, Any],
    *,
    working_dir: str,
    target_revision: Optional[str] = None,
    execution_environment: Optional[str] = None,
    stage_overrides: Optional[Dict[str, Dict[str, Any]]] = None,
    protected_paths: Optional[List[str]] = None,
    total_timeout_seconds: float = 900.0,
) -> Tuple[Optional[ResolvedExecutionPlan], Dict[str, Any]]:
    """Resolve a ReleaseQualificationProfile template into a concrete, hash-bound ResolvedExecutionPlan."""
    profile, prof_rep = validate_release_profile(profile_raw)
    if profile is None or not prof_rep.get("valid"):
        return None, {"valid": False, "state": PlanState.PROFILE_TEMPLATE.value, "issues": prof_rep.get("issues", [])}

    overrides = stage_overrides or {}
    issues: List[Dict[str, str]] = []
    resolved_stages: List[ResolvedStage] = []

    for st in profile.stages:
        ov = overrides.get(st.id, {})
        cmd = ov.get("command", st.command)
        default_adapter = "builtin" if (st.kind in BUILTIN_STAGE_KINDS and not cmd) else ("wsl_command" if (execution_environment or profile.execution_environment) == "WSL_LINUX" else "command")
        adapter = ov.get("adapter", default_adapter)
        stage_wd = ov.get("working_dir", working_dir)
        unsupported = bool(ov.get("unsupported", False))
        required = bool(ov.get("required", st.required))

        if adapter not in APPROVED_ADAPTERS:
            issues.append({"code": "unknown_adapter", "message": f"Stage {st.id!r} uses unknown adapter {adapter!r}"})
        if unsupported and required:
            issues.append({"code": "unsupported_mandatory_stage", "message": f"Mandatory stage {st.id!r} is marked unsupported"})
        if required and adapter != "builtin" and (not cmd or not isinstance(cmd, list) or not all(isinstance(x, str) and x.strip() for x in cmd)):
            issues.append({"code": "missing_required_command", "message": f"Mandatory stage {st.id!r} has no resolved command"})

        exp_arts = [
            ArtifactExpectation.model_validate(a) if isinstance(a, dict) else a
            for a in ov.get("expected_artifacts", [])
        ]
        resolved_stages.append(
            ResolvedStage(
                id=st.id,
                kind=st.kind,
                name=getattr(st, "name", None) or getattr(st, "title", None) or st.id,
                adapter=adapter,
                command=list(cmd) if isinstance(cmd, list) else [],
                working_dir=str(stage_wd),
                required_env=list(ov.get("required_env", [])),
                toolchain=dict(ov.get("toolchain", {})),
                depends_on=list(ov.get("depends_on", st.depends_on)),
                timeout_seconds=float(ov.get("timeout_seconds", st.timeout_seconds)),
                expected_artifacts=exp_arts,
                assertions=list(ov.get("assertions", [])),
                allowed_side_effects=list(ov.get("allowed_side_effects", ["temp_build_write"])),
                cleanup_required=bool(ov.get("cleanup_required", True)),
                required=required,
                unsupported=unsupported,
            )
        )

    order, dag_issues = _topological_order(resolved_stages)
    issues.extend(dag_issues)

    rev = (target_revision or profile.target_revision or "").strip()
    if not rev:
        issues.append({"code": "missing_target_revision", "message": "Executable plan must bind a non-empty target_revision"})

    if issues:
        return None, {"valid": False, "state": PlanState.PROFILE_TEMPLATE.value, "issues": issues}

    stage_by_id = {s.id: s for s in resolved_stages}
    ordered_stages = [stage_by_id[sid] for sid in order]

    plan = ResolvedExecutionPlan(
        state=PlanState.RESOLVED_EXECUTION_PLAN,
        profile_id=profile.id,
        target_project=profile.target_project,
        target_revision=rev,
        platform=profile.platform,
        architecture=profile.architecture,
        execution_environment=execution_environment or profile.execution_environment,
        working_dir=str(working_dir),
        stages=ordered_stages,
        expected_artifacts=list(profile.expected_artifacts),
        side_effect_policy={
            "allow_network": False,
            "allow_external_publish": False,
            "allow_production_mutation": False,
            "protected_paths": list(protected_paths or profile.protected_paths),
        },
        total_timeout_seconds=float(total_timeout_seconds),
    )
    plan.plan_hash = plan.compute_hash()
    return plan, {
        "valid": True,
        "state": plan.state.value,
        "plan_id": plan.plan_id,
        "plan_hash": plan.plan_hash,
        "execution_order": order,
        "issues": [],
    }


def approve_execution_plan(
    plan: ResolvedExecutionPlan,
    *,
    approved_by: str,
    notes: str = "",
) -> Tuple[ResolvedExecutionPlan, ApprovalRecord]:
    if not approved_by.strip():
        raise ValueError("approved_by must be non-empty")
    current_hash = plan.compute_hash()
    plan.plan_hash = current_hash
    plan.state = PlanState.APPROVED_EXECUTION_PLAN
    record = ApprovalRecord(
        plan_id=plan.plan_id,
        plan_hash=current_hash,
        target_revision=plan.target_revision,
        execution_environment=plan.execution_environment,
        approved_by=approved_by.strip(),
        notes=notes.strip(),
    )
    return plan, record


def verify_plan_approval(
    plan: ResolvedExecutionPlan,
    approval: Optional[ApprovalRecord],
) -> Dict[str, Any]:
    if approval is None:
        return {"approved": False, "reason": "missing_approval_record"}
    live_hash = plan.compute_hash()
    if approval.plan_id != plan.plan_id:
        return {"approved": False, "reason": "plan_id_mismatch"}
    if approval.target_revision != plan.target_revision:
        return {"approved": False, "reason": "target_revision_changed_after_approval"}
    if approval.execution_environment != plan.execution_environment:
        return {"approved": False, "reason": "execution_environment_changed_after_approval"}
    if approval.plan_hash != live_hash:
        return {"approved": False, "reason": "plan_hash_changed_after_approval", "expected_hash": approval.plan_hash, "live_hash": live_hash}
    return {"approved": True, "reason": "valid", "plan_hash": live_hash, "approved_by": approval.approved_by}
