"""UTAVO v1.5.0 — Reusable Release Qualification Profiles & Schema Validation."""

from __future__ import annotations

import hashlib
import json
import re
from enum import Enum
from typing import Any, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, ValidationError

RELEASE_PROFILE_SCHEMA_VERSION = 1

SUPPORTED_PLATFORMS = frozenset({"windows", "linux", "macos"})
SUPPORTED_ARCHITECTURES = frozenset({"x86_64", "arm64", "any"})
SUPPORTED_ENV_CLASSES = frozenset({
    "WINDOWS_NATIVE", "ISOLATED_HOST_INSTALLATION", "CLEAN_MACHINE_VM",
    "WINDOWS_SANDBOX", "ULVO_MANAGED", "WSL_LINUX", "LINUX_CONTAINER", "LINUX_NATIVE_RUNNER",
})


class StageEvidenceLevel(str, Enum):
    COMMAND_DISPATCHED = "COMMAND_DISPATCHED"
    COMMAND_COMPLETED = "COMMAND_COMPLETED"
    ARTIFACT_PRODUCED = "ARTIFACT_PRODUCED"
    ARTIFACT_VERIFIED = "ARTIFACT_VERIFIED"
    BEHAVIOR_VERIFIED = "BEHAVIOR_VERIFIED"


class CertificationDimension(BaseModel):
    local_schema_validation: str = "NOT_EXECUTED"
    local_installer_qualification: str = "NOT_EXECUTED"
    microsoft_external_validation: str = "NOT_EXECUTED"
    microsoft_moderator_approval: str = "NOT_EXECUTED"
    public_index_availability: str = "NOT_EXECUTED"


class ArtifactExpectation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    path_pattern: str
    expected_version: Optional[str] = None
    expected_arch: Optional[str] = None
    require_sha256: bool = True
    expected_sha256: Optional[str] = None
    must_be_fresh: bool = True


class PipelineStage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    kind: Literal[
        "environment_preflight", "source_identity", "dependency_verification",
        "build", "unit_tests", "integration_tests", "artifact_validation",
        "installer_qualification", "package_manager_validation", "application_smoke",
        "dogfood_gui", "cleanup", "independent_audit",
    ]
    required: bool = True
    depends_on: List[str] = Field(default_factory=list)
    command: Optional[List[str]] = None
    timeout_seconds: float = 300.0
    expected_side_effects: List[str] = Field(default_factory=list)
    dogfood_scenario_id: Optional[str] = None
    params: Dict[str, Any] = Field(default_factory=dict)


class ReleaseQualificationProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: int = RELEASE_PROFILE_SCHEMA_VERSION
    id: str
    name: str
    target_project: str
    target_revision: Optional[str] = None
    platform: str = "windows"
    architecture: str = "x86_64"
    execution_environment: str = "WINDOWS_NATIVE"
    required_runtimes: Dict[str, str] = Field(default_factory=dict)
    stages: List[PipelineStage] = Field(default_factory=list)
    expected_artifacts: List[ArtifactExpectation] = Field(default_factory=list)
    approval_required: bool = True
    cleanup_required: bool = True
    evidence_required: bool = True
    protected_paths: List[str] = Field(default_factory=list)
    unsupported_features: List[str] = Field(default_factory=list)

    def compute_hash(self) -> str:
        payload = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def validate_release_profile(raw: Dict[str, Any]) -> Tuple[Optional[ReleaseQualificationProfile], Dict[str, Any]]:
    issues: List[Dict[str, str]] = []
    if not isinstance(raw, dict):
        return None, {"valid": False, "issues": [{"code": "invalid_root", "message": "Profile must be a dict"}]}
    if raw.get("schema_version") != RELEASE_PROFILE_SCHEMA_VERSION:
        issues.append({"code": "unsupported_schema_version", "message": f"Expected schema_version={RELEASE_PROFILE_SCHEMA_VERSION}"})
    try:
        prof = ReleaseQualificationProfile.model_validate(raw)
    except ValidationError as exc:
        return None, {"valid": False, "issues": [{"code": "schema_error", "message": str(exc)}]}

    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,127}$", prof.id):
        issues.append({"code": "invalid_profile_id", "message": f"Invalid profile id: {prof.id!r}"})
    if prof.platform not in SUPPORTED_PLATFORMS:
        issues.append({"code": "unsupported_platform", "message": f"Unsupported platform: {prof.platform!r}"})
    if prof.architecture not in SUPPORTED_ARCHITECTURES:
        issues.append({"code": "unsupported_architecture", "message": f"Unsupported architecture: {prof.architecture!r}"})
    if prof.execution_environment not in SUPPORTED_ENV_CLASSES:
        issues.append({"code": "unsupported_environment", "message": f"Unsupported execution_environment: {prof.execution_environment!r}"})
    if not prof.stages:
        issues.append({"code": "empty_stages", "message": "Profile must define at least one stage"})

    stage_ids = set()
    for st in prof.stages:
        if not st.id.strip():
            issues.append({"code": "empty_stage_id", "message": "Stage id cannot be empty"})
        elif st.id in stage_ids:
            issues.append({"code": "duplicate_stage_id", "message": f"Duplicate stage id: {st.id}"})
        stage_ids.add(st.id)
        if st.timeout_seconds <= 0:
            issues.append({"code": "invalid_timeout", "message": f"Stage {st.id} timeout must be > 0"})

    adj: Dict[str, List[str]] = {st.id: list(st.depends_on) for st in prof.stages}
    for st in prof.stages:
        for dep in st.depends_on:
            if dep not in stage_ids:
                issues.append({"code": "unknown_stage_dependency", "message": f"Stage {st.id} depends on unknown stage {dep}"})
    visiting, visited = set(), set()
    def _dfs(node: str) -> bool:
        if node in visiting:
            return True
        if node in visited:
            return False
        visiting.add(node)
        for nxt in adj.get(node, []):
            if nxt in stage_ids and _dfs(nxt):
                return True
        visiting.remove(node)
        visited.add(node)
        return False
    for sid in list(stage_ids):
        if _dfs(sid):
            issues.append({"code": "stage_dependency_cycle", "message": f"Cycle detected involving stage {sid}"})
            break

    if prof.cleanup_required and not any(s.kind == "cleanup" for s in prof.stages):
        issues.append({"code": "missing_cleanup_stage", "message": "cleanup_required=True requires a cleanup stage"})
    if prof.evidence_required and not any(s.kind == "independent_audit" for s in prof.stages):
        issues.append({"code": "missing_audit_stage", "message": "evidence_required=True requires an independent_audit stage"})

    valid = len(issues) == 0
    return (prof if valid else None, {"valid": valid, "profile_id": prof.id, "profile_hash": prof.compute_hash() if valid else None, "issues": issues})


def build_standard_windows_x64_profile(target_project: str, *, revision: Optional[str] = None, build_cmd: Optional[List[str]] = None, test_cmd: Optional[List[str]] = None) -> Dict[str, Any]:
    return {
        "schema_version": 1,
        "id": f"{target_project.lower().replace(' ', '-')}-windows-x64-release",
        "name": f"{target_project} Windows x64 Release Qualification",
        "target_project": target_project,
        "target_revision": revision,
        "platform": "windows",
        "architecture": "x86_64",
        "execution_environment": "WINDOWS_NATIVE",
        "stages": [
            {"id": "preflight", "kind": "environment_preflight", "required": True},
            {"id": "source_id", "kind": "source_identity", "required": True, "depends_on": ["preflight"]},
            {"id": "deps", "kind": "dependency_verification", "required": True, "depends_on": ["source_id"]},
            {"id": "build", "kind": "build", "required": True, "depends_on": ["deps"], "command": build_cmd},
            {"id": "unit_tests", "kind": "unit_tests", "required": True, "depends_on": ["build"], "command": test_cmd},
            {"id": "artifacts", "kind": "artifact_validation", "required": True, "depends_on": ["unit_tests"]},
            {"id": "smoke", "kind": "application_smoke", "required": True, "depends_on": ["artifacts"]},
            {"id": "cleanup", "kind": "cleanup", "required": True, "depends_on": ["smoke"]},
            {"id": "audit", "kind": "independent_audit", "required": True, "depends_on": ["cleanup"]},
        ],
    }


def build_standard_linux_x64_profile(target_project: str, *, env_class: str = "WSL_LINUX", revision: Optional[str] = None) -> Dict[str, Any]:
    return {
        "schema_version": 1,
        "id": f"{target_project.lower().replace(' ', '-')}-linux-x64-release",
        "name": f"{target_project} Linux x64 Release Qualification",
        "target_project": target_project,
        "target_revision": revision,
        "platform": "linux",
        "architecture": "x86_64",
        "execution_environment": env_class,
        "stages": [
            {"id": "preflight", "kind": "environment_preflight", "required": True},
            {"id": "source_id", "kind": "source_identity", "required": True, "depends_on": ["preflight"]},
            {"id": "build", "kind": "build", "required": True, "depends_on": ["source_id"]},
            {"id": "unit_tests", "kind": "unit_tests", "required": True, "depends_on": ["build"]},
            {"id": "posix_checks", "kind": "integration_tests", "required": True, "depends_on": ["unit_tests"], "params": {"verify_case_sensitivity": True, "verify_symlinks": True, "verify_process_groups": True}},
            {"id": "artifacts", "kind": "artifact_validation", "required": True, "depends_on": ["posix_checks"]},
            {"id": "cleanup", "kind": "cleanup", "required": True, "depends_on": ["artifacts"]},
            {"id": "audit", "kind": "independent_audit", "required": True, "depends_on": ["cleanup"]},
        ],
    }
