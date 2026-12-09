"""Reusable specialized test-pack authoring, validation, self-verification, and applicability preview."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from ..execution.dl_model_experiment_reference import evaluate_dl_model_experiment_observations
from ..execution.http_api_reference import evaluate_http_api_observations
from ..execution.lifecycle_reference import evaluate_lifecycle_observations
from ..execution.systems_utility_reference import evaluate_systems_utility_observations
from ..models.qualification import QualificationProfile, RequirementVerdict, VerificationRequirement
from .loader import CentralCatalog, load_default_catalog

KNOWN_ADAPTER_TYPES = frozenset(
    {
        "ulvo_runtime",
        "ulvo_cli",
        "ulvo_dl_numerical",
        "ulvo_dl_model_experiment",
        "ulvo_db_relational",
        "ulvo_http_api",
        "ulvo_lifecycle",
        "ulvo_systems_utility",
        "ulvo_pytest",
    }
)


class PackSelfCheckCase(BaseModel):
    case_id: str
    requirement_id: str
    check_kind: str
    observed: Dict[str, Any] = Field(default_factory=dict)
    expected_verdict: str  # "passed" or "failed"


class TestPackDefinition(BaseModel):
    __test__ = False

    pack_id: str
    version: str = "1.0.0"
    title: str
    description: str = ""
    domains: List[str] = Field(default_factory=list)
    categories: List[str] = Field(default_factory=list)
    requirements: List[VerificationRequirement] = Field(default_factory=list)
    profiles: List[QualificationProfile] = Field(default_factory=list)
    self_checks: List[PackSelfCheckCase] = Field(default_factory=list)


class PackValidationReport(BaseModel):
    pack_id: str
    version: str
    valid: bool
    content_hash: str
    errors: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    requirement_count: int = 0
    profile_count: int = 0
    self_check_count: int = 0


class PackSelfVerifyCaseResult(BaseModel):
    case_id: str
    requirement_id: str
    check_kind: str
    expected_verdict: str
    actual_verdict: str
    matched: bool
    message: str


class PackSelfVerifyReport(BaseModel):
    pack_id: str
    version: str
    passed: bool
    total_cases: int
    passed_cases: int
    failed_cases: int
    has_positive_case: bool
    has_negative_case: bool
    results: List[PackSelfVerifyCaseResult] = Field(default_factory=list)


def load_pack(path: Path) -> TestPackDefinition:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return TestPackDefinition.model_validate(raw)


def _compute_pack_hash(pack: TestPackDefinition) -> str:
    payload = pack.model_dump_json(exclude_none=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def validate_pack(
    pack: TestPackDefinition,
    base_catalog: Optional[CentralCatalog] = None,
    require_self_checks: bool = True,
) -> PackValidationReport:
    cat = base_catalog or load_default_catalog()
    errors: List[str] = []
    warnings: List[str] = []

    seen_req_ids: set[str] = set()
    for req in pack.requirements:
        if req.id in seen_req_ids:
            errors.append(f"Duplicate requirement ID inside pack: {req.id}")
        seen_req_ids.add(req.id)

        if req.id in cat.requirements:
            existing = cat.requirements[req.id]
            if existing.mandatory:
                errors.append(
                    f"Pack cannot override or weaken mandatory central requirement: {req.id}"
                )
            else:
                errors.append(f"Pack requirement ID collides with central catalog: {req.id}")

        if req.adapter_type not in KNOWN_ADAPTER_TYPES:
            errors.append(
                f"Requirement {req.id} references unsupported adapter_type: {req.adapter_type}"
            )

    all_req_ids = set(cat.requirements.keys()) | seen_req_ids
    seen_prof_ids: set[str] = set()
    for prof in pack.profiles:
        if prof.id in seen_prof_ids:
            errors.append(f"Duplicate profile ID inside pack: {prof.id}")
        seen_prof_ids.add(prof.id)
        if prof.id in cat.profiles:
            errors.append(
                f"Pack cannot override existing central profile: {prof.id}"
            )

        for rid in (
            list(prof.mandatory_requirement_ids)
            + list(prof.optional_requirement_ids)
            + list(prof.prerequisite_requirement_ids)
        ):
            if rid not in all_req_ids:
                errors.append(f"Profile {prof.id} references unknown requirement ID: {rid}")

        for cap, rids in prof.capability_requirement_ids.items():
            for rid in rids:
                if rid not in all_req_ids:
                    errors.append(
                        f"Profile {prof.id} capability {cap!r} references unknown requirement ID: {rid}"
                    )

        # Check conflicts within mandatory requirements of the same profile
        mand_set = set(prof.mandatory_requirement_ids)
        pack_req_map = {r.id: r for r in pack.requirements}
        for rid in mand_set:
            req_obj = pack_req_map.get(rid) or cat.requirements.get(rid)
            if req_obj:
                for conflict_id in req_obj.conflicts_with:
                    if conflict_id in mand_set:
                        errors.append(
                            f"Profile {prof.id} includes conflicting mandatory requirements: {rid} vs {conflict_id}"
                        )

    # Validate self-checks
    if require_self_checks:
        pos = any(c.expected_verdict == "passed" for c in pack.self_checks)
        neg = any(c.expected_verdict == "failed" for c in pack.self_checks)
        if not pos:
            errors.append("Pack must include at least one positive ('passed') self-verification case.")
        if not neg:
            errors.append("Pack must include at least one negative ('failed') self-verification case.")

    for case in pack.self_checks:
        if case.requirement_id not in all_req_ids:
            errors.append(f"Self-check {case.case_id} references unknown requirement: {case.requirement_id}")
        if case.expected_verdict not in ("passed", "failed"):
            errors.append(f"Self-check {case.case_id} has invalid expected_verdict: {case.expected_verdict}")

    if not pack.requirements and not pack.profiles:
        warnings.append("Pack defines neither requirements nor profiles.")

    return PackValidationReport(
        pack_id=pack.pack_id,
        version=pack.version,
        valid=len(errors) == 0,
        content_hash=_compute_pack_hash(pack),
        errors=errors,
        warnings=warnings,
        requirement_count=len(pack.requirements),
        profile_count=len(pack.profiles),
        self_check_count=len(pack.self_checks),
    )


def _evaluate_self_check_case(case: PackSelfCheckCase) -> Tuple[RequirementVerdict, str]:
    ck = case.check_kind
    if ck.startswith("dl.model.") or ck.startswith("dl.capability."):
        v, msg, _ = evaluate_dl_model_experiment_observations(ck, case.observed)
        return v, msg
    if ck.startswith("http."):
        v, msg, _ = evaluate_http_api_observations(ck, case.observed)
        return v, msg
    if ck.startswith("lifecycle."):
        v, msg, _ = evaluate_lifecycle_observations(ck, case.observed)
        return v, msg
    if ck.startswith("systems."):
        v, msg, _ = evaluate_systems_utility_observations(ck, case.observed)
        return v, msg
    if ck.startswith("pack.custom."):
        if case.observed.get("ok") is True:
            return RequirementVerdict.PASSED, str(case.observed.get("message", "Custom pack check passed."))
        return RequirementVerdict.FAILED, str(case.observed.get("error", "Custom pack check failed."))
    return RequirementVerdict.UNSUPPORTED, f"Unknown or unregistered evaluator for check_kind: {ck!r}"


def self_verify_pack(pack: TestPackDefinition) -> PackSelfVerifyReport:
    results: List[PackSelfVerifyCaseResult] = []
    passed_cnt = 0
    for case in pack.self_checks:
        actual_v, msg = _evaluate_self_check_case(case)
        matched = actual_v.value == case.expected_verdict
        if matched:
            passed_cnt += 1
        results.append(
            PackSelfVerifyCaseResult(
                case_id=case.case_id,
                requirement_id=case.requirement_id,
                check_kind=case.check_kind,
                expected_verdict=case.expected_verdict,
                actual_verdict=actual_v.value,
                matched=matched,
                message=msg,
            )
        )
    has_pos = any(c.expected_verdict == "passed" for c in pack.self_checks)
    has_neg = any(c.expected_verdict == "failed" for c in pack.self_checks)
    overall = len(results) > 0 and passed_cnt == len(results) and has_pos and has_neg
    return PackSelfVerifyReport(
        pack_id=pack.pack_id,
        version=pack.version,
        passed=overall,
        total_cases=len(results),
        passed_cases=passed_cnt,
        failed_cases=len(results) - passed_cnt,
        has_positive_case=has_pos,
        has_negative_case=has_neg,
        results=results,
    )


def merge_pack_into_catalog(
    pack: TestPackDefinition,
    base_catalog: Optional[CentralCatalog] = None,
) -> CentralCatalog:
    cat = base_catalog or load_default_catalog()
    report = validate_pack(pack, base_catalog=cat, require_self_checks=False)
    if not report.valid:
        raise ValueError("Cannot merge invalid test pack: " + "; ".join(report.errors))
    merged_reqs = dict(cat.requirements)
    for r in pack.requirements:
        merged_reqs[r.id] = r
    merged_profs = dict(cat.profiles)
    for p in pack.profiles:
        merged_profs[p.id] = p
    combined_hash = hashlib.sha256(
        f"{cat.content_hash}:{report.content_hash}".encode("utf-8")
    ).hexdigest()
    return CentralCatalog(
        version=cat.version,
        content_hash=combined_hash,
        requirements=merged_reqs,
        profiles=merged_profs,
    )


def preview_pack_applicability(
    pack: TestPackDefinition,
    products: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Preview which products would receive requirements/profiles from this reusable pack."""
    pack_domains = set(pack.domains) | {p.domain for p in pack.profiles}
    pack_cats = set(pack.categories) | {p.category for p in pack.profiles}
    matches: List[Dict[str, Any]] = []
    for prod in products:
        p_domains = set(prod.get("domains") or [])
        p_cats = set(prod.get("categories") or [])
        matched_profs = [
            p.id for p in pack.profiles if p.category in p_cats or p.domain in p_domains
        ]
        matched_reqs = [
            r.id
            for r in pack.requirements
            if (set(r.categories) & p_cats) or (set(r.domains) & p_domains)
        ]
        if matched_profs or matched_reqs or (pack_cats & p_cats) or (pack_domains & p_domains):
            matches.append(
                {
                    "project_id": str(prod.get("project_id", "")),
                    "name": prod.get("name", ""),
                    "matched_profiles": sorted(set(matched_profs)),
                    "matched_requirements": sorted(set(matched_reqs)),
                }
            )
    return {
        "pack_id": pack.pack_id,
        "version": pack.version,
        "matched_product_count": len(matches),
        "matches": matches,
    }
