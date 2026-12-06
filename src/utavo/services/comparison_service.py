"""Historical comparison service for qualification runs and consolidated verifications.

Reuses existing `TestingService.compare_runs` for L4 suite comparisons and reads
persisted `QualificationRun` and `ConsolidatedVerificationRun` receipts directly
from the shared SQLite database (no separate history DB).
"""

from typing import Any, Dict, List, Optional
from uuid import UUID

from ..models.comparison import (
    ComparabilityFinding,
    ComparabilityIssueCategory,
    ComparabilityStatus,
    ConsolidatedComparison,
    QualificationComparison,
    RequirementDiff,
    RequirementTransitionKind,
)
from ..models.qualification import QualificationRun, RequirementResult, RequirementVerdict
from ..models.verification import ConsolidatedVerificationRun
from .qualification_service import QualificationService
from .testing_service import TestingService
from .verification_service import VerificationService

_BLOCKED_OR_UNSUPPORTED = {
    RequirementVerdict.BLOCKED,
    RequirementVerdict.UNSUPPORTED,
    RequirementVerdict.NOT_EXECUTED,
}


def _classify_transition(
    base_v: Optional[RequirementVerdict],
    cand_v: Optional[RequirementVerdict],
) -> RequirementTransitionKind:
    if base_v is None and cand_v is not None:
        return RequirementTransitionKind.NEWLY_APPLICABLE
    if base_v is not None and cand_v is None:
        return RequirementTransitionKind.REMOVED_REQUIREMENT
    assert base_v is not None and cand_v is not None

    if base_v == RequirementVerdict.ERROR or cand_v == RequirementVerdict.ERROR:
        return RequirementTransitionKind.EXECUTION_ERROR_TRANSITION
    if base_v in _BLOCKED_OR_UNSUPPORTED or cand_v in _BLOCKED_OR_UNSUPPORTED:
        return RequirementTransitionKind.BLOCKED_OR_UNSUPPORTED_TRANSITION
    if base_v == RequirementVerdict.PASSED and cand_v == RequirementVerdict.FAILED:
        return RequirementTransitionKind.PASSED_TO_FAILED
    if base_v == RequirementVerdict.FAILED and cand_v == RequirementVerdict.PASSED:
        return RequirementTransitionKind.FAILED_TO_PASSED
    if base_v == RequirementVerdict.PASSED and cand_v == RequirementVerdict.PASSED:
        return RequirementTransitionKind.UNCHANGED_PASS
    if base_v == RequirementVerdict.FAILED and cand_v == RequirementVerdict.FAILED:
        return RequirementTransitionKind.UNCHANGED_FAILURE
    return RequirementTransitionKind.OTHER_TRANSITION


def _compare_qualification_runs(
    baseline: QualificationRun,
    candidate: QualificationRun,
) -> QualificationComparison:
    findings: List[ComparabilityFinding] = []
    has_criteria_change = False
    has_runtime_change = False
    has_insufficient_prov = False
    has_revision_change = False

    if baseline.project_id != candidate.project_id:
        has_criteria_change = True
        findings.append(
            ComparabilityFinding(
                category=ComparabilityIssueCategory.VERIFICATION_CRITERIA_CHANGE,
                field="project_id",
                baseline_value=str(baseline.project_id),
                candidate_value=str(candidate.project_id),
                detail="Runs belong to different registered products.",
            )
        )

    if baseline.catalog_version != candidate.catalog_version or baseline.catalog_hash != candidate.catalog_hash:
        has_criteria_change = True
        findings.append(
            ComparabilityFinding(
                category=ComparabilityIssueCategory.VERIFICATION_CRITERIA_CHANGE,
                field="catalog_identity",
                baseline_value=f"{baseline.catalog_version}:{baseline.catalog_hash[:12]}",
                candidate_value=f"{candidate.catalog_version}:{candidate.catalog_hash[:12]}",
                detail="Central catalog version or content hash changed between runs.",
            )
        )

    if sorted(baseline.profile_ids) != sorted(candidate.profile_ids):
        has_criteria_change = True
        findings.append(
            ComparabilityFinding(
                category=ComparabilityIssueCategory.VERIFICATION_CRITERIA_CHANGE,
                field="profile_ids",
                baseline_value=sorted(baseline.profile_ids),
                candidate_value=sorted(candidate.profile_ids),
                detail="Resolved qualification profiles changed between runs.",
            )
        )

    bp = baseline.provenance
    cp = candidate.provenance
    if bp is None or cp is None:
        has_insufficient_prov = True
        findings.append(
            ComparabilityFinding(
                category=ComparabilityIssueCategory.INSUFFICIENT_PROVENANCE,
                field="provenance",
                baseline_value=bp is not None,
                candidate_value=cp is not None,
                detail="One or both runs lack recorded QualificationProvenance.",
            )
        )
    else:
        if bp.profile_versions != cp.profile_versions:
            has_criteria_change = True
            findings.append(
                ComparabilityFinding(
                    category=ComparabilityIssueCategory.VERIFICATION_CRITERIA_CHANGE,
                    field="profile_versions",
                    baseline_value=bp.profile_versions,
                    candidate_value=cp.profile_versions,
                    detail="Qualification profile versions changed between runs.",
                )
            )
        if bp.seed != cp.seed:
            has_criteria_change = True
            findings.append(
                ComparabilityFinding(
                    category=ComparabilityIssueCategory.VERIFICATION_CRITERIA_CHANGE,
                    field="seed",
                    baseline_value=bp.seed,
                    candidate_value=cp.seed,
                    detail="Deterministic reference-case seed changed between runs.",
                )
            )
        b_caps = sorted((bp.classification or {}).get("capabilities", []))
        c_caps = sorted((cp.classification or {}).get("capabilities", []))
        if b_caps != c_caps:
            has_criteria_change = True
            findings.append(
                ComparabilityFinding(
                    category=ComparabilityIssueCategory.VERIFICATION_CRITERIA_CHANGE,
                    field="capabilities",
                    baseline_value=b_caps,
                    candidate_value=c_caps,
                    detail="Selected product capabilities changed between runs.",
                )
            )
        if bp.binding_summary != cp.binding_summary:
            has_runtime_change = True
            findings.append(
                ComparabilityFinding(
                    category=ComparabilityIssueCategory.RUNTIME_OR_ENV_CHANGE,
                    field="binding_summary",
                    baseline_value=bp.binding_summary,
                    candidate_value=cp.binding_summary,
                    detail="Product binding identity changed between runs.",
                )
            )
        if bp.bridge_version != cp.bridge_version or bp.bridge_hash != cp.bridge_hash:
            has_runtime_change = True
            findings.append(
                ComparabilityFinding(
                    category=ComparabilityIssueCategory.RUNTIME_OR_ENV_CHANGE,
                    field="bridge_identity",
                    baseline_value=f"{bp.bridge_version}:{bp.bridge_hash}",
                    candidate_value=f"{cp.bridge_version}:{cp.bridge_hash}",
                    detail="Execution bridge version or hash changed between runs.",
                )
            )
        if bp.adapter_name != cp.adapter_name:
            has_runtime_change = True
            findings.append(
                ComparabilityFinding(
                    category=ComparabilityIssueCategory.RUNTIME_OR_ENV_CHANGE,
                    field="adapter_name",
                    baseline_value=bp.adapter_name,
                    candidate_value=cp.adapter_name,
                    detail="Qualification execution adapter changed between runs.",
                )
            )
        if bp.source_identity != cp.source_identity:
            has_revision_change = True
            findings.append(
                ComparabilityFinding(
                    category=ComparabilityIssueCategory.EXPECTED_PRODUCT_REVISION,
                    field="source_identity",
                    baseline_value=bp.source_identity,
                    candidate_value=cp.source_identity,
                    detail="Product source revision or working-tree state changed between runs (expected during repair/regression investigation).",
                )
            )

    br = baseline.runtime_identity
    cr = candidate.runtime_identity
    for fld in ("python_version", "ulvo_version", "environment_id", "specification_hash"):
        bv = getattr(br, fld, None)
        cv = getattr(cr, fld, None)
        if bv != cv:
            has_runtime_change = True
            findings.append(
                ComparabilityFinding(
                    category=ComparabilityIssueCategory.RUNTIME_OR_ENV_CHANGE,
                    field=f"runtime_identity.{fld}",
                    baseline_value=bv,
                    candidate_value=cv,
                    detail=f"Execution runtime field '{fld}' changed between runs.",
                )
            )

    base_map: Dict[str, RequirementResult] = {r.requirement_id: r for r in baseline.results}
    cand_map: Dict[str, RequirementResult] = {r.requirement_id: r for r in candidate.results}
    all_req_ids = sorted(set(base_map.keys()) | set(cand_map.keys()))

    diffs: List[RequirementDiff] = []
    comparable_ids: List[str] = []
    incomparable_ids: List[str] = []
    newly_failed: List[str] = []
    repaired: List[str] = []
    unchanged_pass: List[str] = []
    unchanged_failure: List[str] = []
    newly_applicable: List[str] = []
    removed: List[str] = []
    blocked_or_unsupported: List[str] = []
    execution_errors: List[str] = []

    for rid in all_req_ids:
        b_res = base_map.get(rid)
        c_res = cand_map.get(rid)
        trans = _classify_transition(
            b_res.verdict if b_res else None,
            c_res.verdict if c_res else None,
        )
        req_comparable = True
        incomp_reason: Optional[str] = None
        if baseline.project_id != candidate.project_id:
            req_comparable = False
            incomp_reason = "Different product identity."
        elif b_res is not None and c_res is not None:
            if b_res.requirement_version != c_res.requirement_version:
                req_comparable = False
                incomp_reason = f"Requirement version changed ({b_res.requirement_version} -> {c_res.requirement_version})."
            elif b_res.adapter_type != c_res.adapter_type:
                req_comparable = False
                incomp_reason = f"Adapter changed ({b_res.adapter_type} -> {c_res.adapter_type})."
            elif bp is not None and cp is not None and bp.seed != cp.seed:
                req_comparable = False
                incomp_reason = f"Reference-case seed changed ({bp.seed} -> {cp.seed})."
        else:
            req_comparable = False
            incomp_reason = "Requirement present in only one run."

        if req_comparable and not has_insufficient_prov:
            comparable_ids.append(rid)
        else:
            incomparable_ids.append(rid)

        if trans == RequirementTransitionKind.PASSED_TO_FAILED:
            newly_failed.append(rid)
        elif trans == RequirementTransitionKind.FAILED_TO_PASSED:
            repaired.append(rid)
        elif trans == RequirementTransitionKind.UNCHANGED_PASS:
            unchanged_pass.append(rid)
        elif trans == RequirementTransitionKind.UNCHANGED_FAILURE:
            unchanged_failure.append(rid)
        elif trans == RequirementTransitionKind.NEWLY_APPLICABLE:
            newly_applicable.append(rid)
        elif trans == RequirementTransitionKind.REMOVED_REQUIREMENT:
            removed.append(rid)
        elif trans == RequirementTransitionKind.BLOCKED_OR_UNSUPPORTED_TRANSITION:
            blocked_or_unsupported.append(rid)
        elif trans == RequirementTransitionKind.EXECUTION_ERROR_TRANSITION:
            execution_errors.append(rid)

        diffs.append(
            RequirementDiff(
                requirement_id=rid,
                baseline_version=b_res.requirement_version if b_res else None,
                candidate_version=c_res.requirement_version if c_res else None,
                baseline_adapter=b_res.adapter_type if b_res else None,
                candidate_adapter=c_res.adapter_type if c_res else None,
                baseline_verdict=b_res.verdict.value if b_res else None,
                candidate_verdict=c_res.verdict.value if c_res else None,
                transition=trans,
                comparable=req_comparable and not has_insufficient_prov,
                incomparability_reason=incomp_reason,
                baseline_message=b_res.message if b_res else None,
                candidate_message=c_res.message if c_res else None,
            )
        )

    if baseline.project_id != candidate.project_id:
        status = ComparabilityStatus.INCOMPARABLE
    elif has_insufficient_prov:
        status = ComparabilityStatus.INSUFFICIENT_PROVENANCE
    elif has_criteria_change or has_runtime_change:
        status = (
            ComparabilityStatus.PARTIALLY_COMPARABLE
            if comparable_ids
            else ComparabilityStatus.INCOMPARABLE
        )
    elif has_revision_change:
        status = ComparabilityStatus.COMPARABLE_WITH_REVISION_CHANGE
    else:
        status = ComparabilityStatus.COMPARABLE

    return QualificationComparison(
        baseline_run_id=baseline.id,
        candidate_run_id=candidate.id,
        comparability=status,
        findings=findings,
        baseline_verdict=baseline.verdict.value,
        candidate_verdict=candidate.verdict.value,
        comparable_requirement_ids=comparable_ids,
        incomparable_requirement_ids=incomparable_ids,
        newly_failed=newly_failed,
        repaired=repaired,
        unchanged_pass=unchanged_pass,
        unchanged_failure=unchanged_failure,
        newly_applicable=newly_applicable,
        removed=removed,
        blocked_or_unsupported=blocked_or_unsupported,
        execution_errors=execution_errors,
        requirement_diffs=diffs,
    )


class ComparisonService:
    """Historical comparison orchestrator across qualification, L4, and consolidated runs."""

    def __init__(
        self,
        qualification_service: QualificationService,
        testing_service: TestingService,
        verification_service: VerificationService,
    ):
        self.qualification_service = qualification_service
        self.testing_service = testing_service
        self.verification_service = verification_service

    def compare_qualification_runs(
        self, baseline_id: UUID, candidate_id: UUID
    ) -> QualificationComparison:
        base = self.qualification_service.get_run(baseline_id)
        cand = self.qualification_service.get_run(candidate_id)
        return _compare_qualification_runs(base, cand)

    def compare_consolidated_runs(
        self, baseline_id: UUID, candidate_id: UUID
    ) -> ConsolidatedComparison:
        base: ConsolidatedVerificationRun = self.verification_service.get_run(baseline_id)
        cand: ConsolidatedVerificationRun = self.verification_service.get_run(candidate_id)

        findings: List[ComparabilityFinding] = []
        policy_changed = base.policy != cand.policy
        if policy_changed:
            findings.append(
                ComparabilityFinding(
                    category=ComparabilityIssueCategory.VERIFICATION_CRITERIA_CHANGE,
                    field="policy",
                    baseline_value=base.policy.value,
                    candidate_value=cand.policy.value,
                    detail="Consolidated verification policy changed between runs.",
                )
            )
        if base.project_id != cand.project_id:
            findings.append(
                ComparabilityFinding(
                    category=ComparabilityIssueCategory.VERIFICATION_CRITERIA_CHANGE,
                    field="project_id",
                    baseline_value=str(base.project_id),
                    candidate_value=str(cand.project_id),
                    detail="Consolidated verification runs belong to different projects.",
                )
            )
        if base.source_identity != cand.source_identity:
            findings.append(
                ComparabilityFinding(
                    category=ComparabilityIssueCategory.EXPECTED_PRODUCT_REVISION,
                    field="source_identity",
                    baseline_value=base.source_identity,
                    candidate_value=cand.source_identity,
                    detail="Product source revision changed between consolidated runs.",
                )
            )

        base_suites = set(base.selected_suite_ids)
        cand_suites = set(cand.selected_suite_ids)
        changed_suites = {
            "added": sorted(cand_suites - base_suites),
            "removed": sorted(base_suites - cand_suites),
            "unchanged": sorted(base_suites & cand_suites),
        }
        if changed_suites["added"] or changed_suites["removed"]:
            findings.append(
                ComparabilityFinding(
                    category=ComparabilityIssueCategory.VERIFICATION_CRITERIA_CHANGE,
                    field="selected_suite_ids",
                    baseline_value=sorted(base_suites),
                    candidate_value=sorted(cand_suites),
                    detail="Selected L4 suites changed between consolidated runs.",
                )
            )

        q_comp: Optional[QualificationComparison] = None
        if base.qualification_run_id and cand.qualification_run_id:
            q_comp = self.compare_qualification_runs(
                base.qualification_run_id, cand.qualification_run_id
            )
            seen_keys = {(f.category, f.field) for f in findings}
            for f in q_comp.findings:
                if (f.category, f.field) not in seen_keys:
                    findings.append(f)
                    seen_keys.add((f.category, f.field))

        base_l4_by_suite: Dict[str, UUID] = {}
        for rid_str in base.l4_run_ids:
            tr = self.testing_service.get_run(UUID(rid_str))
            base_l4_by_suite[str(tr.suite_id)] = tr.id
        cand_l4_by_suite: Dict[str, UUID] = {}
        for rid_str in cand.l4_run_ids:
            tr = self.testing_service.get_run(UUID(rid_str))
            cand_l4_by_suite[str(tr.suite_id)] = tr.id

        l4_comparisons: List[Dict[str, Any]] = []
        newly_failed_l4: List[str] = []
        repaired_l4: List[str] = []
        blocked_or_incomp: List[str] = []

        for sid in sorted(set(base_l4_by_suite.keys()) | set(cand_l4_by_suite.keys())):
            if sid in base_l4_by_suite and sid in cand_l4_by_suite:
                rc = self.testing_service.compare_runs(base_l4_by_suite[sid], cand_l4_by_suite[sid])
                l4_comparisons.append(
                    {
                        "suite_id": sid,
                        "comparable": rc.comparable,
                        "warnings": rc.comparability_warnings,
                        "status_transition": f"{rc.baseline_status.value}->{rc.candidate_status.value}",
                        "regressions": rc.regressions,
                        "fixes": rc.fixes,
                        "unchanged_failures": rc.unchanged_failures,
                        "added_tests": rc.added_tests,
                        "removed_tests": rc.removed_tests,
                    }
                )
                newly_failed_l4.extend(rc.regressions)
                repaired_l4.extend(rc.fixes)
                if not rc.comparable:
                    blocked_or_incomp.append(f"l4_suite:{sid} ({'; '.join(rc.comparability_warnings)})")
            else:
                blocked_or_incomp.append(f"l4_suite:{sid} (executed in only one run)")

        if q_comp:
            blocked_or_incomp.extend(q_comp.blocked_or_unsupported)
            blocked_or_incomp.extend(
                [f"incomparable:{r}" for r in q_comp.incomparable_requirement_ids if r not in q_comp.blocked_or_unsupported]
            )

        if base.project_id != cand.project_id:
            comp_status = ComparabilityStatus.INCOMPARABLE
        elif q_comp and q_comp.comparability == ComparabilityStatus.INSUFFICIENT_PROVENANCE:
            comp_status = ComparabilityStatus.INSUFFICIENT_PROVENANCE
        elif any(
            f.category in (ComparabilityIssueCategory.VERIFICATION_CRITERIA_CHANGE, ComparabilityIssueCategory.RUNTIME_OR_ENV_CHANGE)
            for f in findings
        ):
            has_any_comp = bool(q_comp and q_comp.comparable_requirement_ids) or any(
                c["comparable"] for c in l4_comparisons
            )
            comp_status = (
                ComparabilityStatus.PARTIALLY_COMPARABLE if has_any_comp else ComparabilityStatus.INCOMPARABLE
            )
        elif any(f.category == ComparabilityIssueCategory.EXPECTED_PRODUCT_REVISION for f in findings):
            comp_status = ComparabilityStatus.COMPARABLE_WITH_REVISION_CHANGE
        else:
            comp_status = ComparabilityStatus.COMPARABLE

        return ConsolidatedComparison(
            baseline_run_id=base.id,
            candidate_run_id=cand.id,
            comparability=comp_status,
            findings=findings,
            overall_verdict_transition=f"{base.overall_verdict.value}->{cand.overall_verdict.value}",
            qualification_verdict_transition=f"{base.qualification_verdict.value}->{cand.qualification_verdict.value}",
            l4_verdict_transition=f"{base.l4_verdict.value}->{cand.l4_verdict.value}",
            policy_changed=policy_changed,
            changed_selected_suites=changed_suites,
            qualification_comparison=q_comp,
            l4_comparisons=l4_comparisons,
            newly_failed_requirements=list(q_comp.newly_failed) if q_comp else [],
            repaired_requirements=list(q_comp.repaired) if q_comp else [],
            newly_failed_l4_tests=sorted(set(newly_failed_l4)),
            repaired_l4_tests=sorted(set(repaired_l4)),
            blocked_or_incomparable_items=blocked_or_incomp,
        )
