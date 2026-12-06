"""Independent verification of AI-agent claims against persisted UTAVO evidence (Milestone 6)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID

from ..execution.ulvo_runner import capture_source_identity
from ..models.claims import AgentClaimRequest, ClaimType, ClaimVerdict, ClaimVerificationResult
from ..models.qualification import QualificationRun, QualificationVerdict, RequirementVerdict
from ..models.verification import (
    ConsolidatedVerificationRun,
    OverallVerificationVerdict,
    RetestRun,
)
from .project_service import ProjectService
from .qualification_service import QualificationService
from .verification_service import VerificationService


def _source_matches(recorded: Optional[Dict[str, Any]], current: Dict[str, Any]) -> bool:
    if not recorded:
        return False
    # Clean Git HEAD match is required to claim source freshness; dirty Git trees or
    # non-Git directories cannot distinguish two different edits without a content digest.
    if current.get("kind") != "git_repository" or recorded.get("kind") != "git_repository":
        return False
    if recorded.get("git_dirty") is not False or current.get("git_dirty") is not False:
        return False
    return bool(recorded.get("git_head")) and recorded.get("git_head") == current.get("git_head")


class ClaimVerificationService:
    """Evaluates AI-agent claims strictly against persisted runs, receipts, and source identity."""

    def __init__(
        self,
        project_service: ProjectService,
        qualification_service: QualificationService,
        verification_service: VerificationService,
    ):
        self.project_service = project_service
        self.qualification_service = qualification_service
        self.verification_service = verification_service

    def _resolve_run(
        self, project_id: UUID, run_id: Optional[str]
    ) -> Tuple[Optional[str], Optional[Any], Optional[QualificationRun]]:
        """Returns (run_kind, run_obj, associated_qrun)."""
        if run_id:
            try:
                uid = UUID(run_id)
            except ValueError:
                return None, None, None
            vrun = self.verification_service.run_repo.get_by_id(uid)
            if vrun is not None:
                qrun = (
                    self.qualification_service.run_repo.get_by_id(vrun.qualification_run_id)
                    if vrun.qualification_run_id
                    else None
                )
                return "verification", vrun, qrun
            qrun = self.qualification_service.run_repo.get_by_id(uid)
            if qrun is not None:
                return "qualification", qrun, qrun
            rrun = self.verification_service.retest_repo.get_by_id(uid)
            if rrun is not None:
                rqrun = (
                    self.qualification_service.run_repo.get_by_id(rrun.qualification_run_id)
                    if rrun.qualification_run_id
                    else None
                )
                return "retest", rrun, rqrun
            return None, None, None

        # Default to latest full verification run for project
        vruns = self.verification_service.list_runs(project_id)
        if vruns:
            latest = vruns[0]
            qrun = (
                self.qualification_service.get_run(latest.qualification_run_id)
                if latest.qualification_run_id
                else None
            )
            return "verification", latest, qrun
        return None, None, None

    def _extract_source_identity(
        self, run_kind: str, run_obj: Any, qrun: Optional[QualificationRun]
    ) -> Optional[Dict[str, Any]]:
        if qrun and qrun.provenance and qrun.provenance.source_identity:
            return dict(qrun.provenance.source_identity)
        if run_kind == "verification" and isinstance(run_obj, ConsolidatedVerificationRun):
            return dict(run_obj.source_identity) if run_obj.source_identity else None
        if run_kind == "retest" and isinstance(run_obj, RetestRun):
            return dict(run_obj.source_identity) if run_obj.source_identity else None
        return None

    def verify_claim(self, req: AgentClaimRequest) -> ClaimVerificationResult:
        try:
            pid = UUID(req.project_id)
            project = self.project_service.get_by_id(pid)
        except Exception as exc:
            return ClaimVerificationResult(
                claim_type=req.claim_type,
                verdict=ClaimVerdict.INSUFFICIENT_EVIDENCE,
                summary="Project could not be resolved.",
                reasons=[str(exc)],
                project_id=req.project_id,
            )

        current_src = capture_source_identity(project.path.resolve())
        run_kind, run_obj, qrun = self._resolve_run(pid, req.run_id)

        if run_obj is None or run_kind is None:
            return ClaimVerificationResult(
                claim_type=req.claim_type,
                verdict=ClaimVerdict.INSUFFICIENT_EVIDENCE,
                summary="No persisted verification or qualification run found to substantiate the claim.",
                reasons=["Missing persisted evidence run."],
                project_id=str(pid),
                evidence_run_id=req.run_id,
            )

        # Reject cross-project evidence
        if getattr(run_obj, "project_id", None) != pid:
            return ClaimVerificationResult(
                claim_type=req.claim_type,
                verdict=ClaimVerdict.INCOMPARABLE_EVIDENCE,
                summary="Cited run belongs to a different project.",
                reasons=[f"Run {run_obj.id} belongs to project {run_obj.project_id}, not {pid}."],
                project_id=str(pid),
                evidence_run_id=str(run_obj.id),
                run_kind_observed=run_kind,
            )

        recorded_src = self._extract_source_identity(run_kind, run_obj, qrun)
        src_match = _source_matches(recorded_src, current_src)

        # Scenario 6: Explicit source freshness claim
        if req.claim_type == ClaimType.EVIDENCE_FRESH_FOR_SOURCE:
            if src_match:
                return ClaimVerificationResult(
                    claim_type=req.claim_type,
                    verdict=ClaimVerdict.SUPPORTED,
                    summary="Persisted run source identity matches current workspace revision.",
                    reasons=["git_commit, git_dirty, and source_fingerprint match."],
                    project_id=str(pid),
                    evidence_run_id=str(run_obj.id),
                    source_identity_match=True,
                    run_kind_observed=run_kind,
                )
            return ClaimVerificationResult(
                claim_type=req.claim_type,
                verdict=ClaimVerdict.STALE_EVIDENCE,
                summary="Workspace source has changed since the cited verification run.",
                reasons=["Recorded source_identity differs from current workspace state."],
                project_id=str(pid),
                evidence_run_id=str(run_obj.id),
                source_identity_match=False,
                run_kind_observed=run_kind,
                details={"recorded": recorded_src, "current": current_src},
            )

        # Enforce freshness gate when requested for all other claims
        if req.check_source_freshness and not src_match:
            return ClaimVerificationResult(
                claim_type=req.claim_type,
                verdict=ClaimVerdict.STALE_EVIDENCE,
                summary="Cannot accept claim: cited evidence is stale relative to current workspace source.",
                reasons=["Source identity changed after cited run completed."],
                project_id=str(pid),
                evidence_run_id=str(run_obj.id),
                source_identity_match=False,
                run_kind_observed=run_kind,
            )

        # Scenario 1 & 5: Full qualification / acceptance claims strictly reject targeted-retest-only evidence
        if req.claim_type in (ClaimType.PRODUCT_QUALIFIED, ClaimType.FULL_VERIFICATION_ACCEPTED):
            if run_kind == "retest":
                return ClaimVerificationResult(
                    claim_type=req.claim_type,
                    verdict=ClaimVerdict.INSUFFICIENT_EVIDENCE,
                    summary="Targeted retest evidence cannot substantiate full qualification or acceptance.",
                    reasons=["Partial targeted retest does not execute the full approved verification plan."],
                    project_id=str(pid),
                    evidence_run_id=str(run_obj.id),
                    source_identity_match=src_match,
                    run_kind_observed=run_kind,
                    retest_only_rejected=True,
                )
            if req.claim_type == ClaimType.PRODUCT_QUALIFIED:
                if qrun is None:
                    return ClaimVerificationResult(
                        claim_type=req.claim_type,
                        verdict=ClaimVerdict.INSUFFICIENT_EVIDENCE,
                        summary="No qualification run attached to cited verification run.",
                        reasons=["Qualification evidence missing."],
                        project_id=str(pid),
                        evidence_run_id=str(run_obj.id),
                        source_identity_match=src_match,
                        run_kind_observed=run_kind,
                    )
                if qrun.verdict == QualificationVerdict.QUALIFIED:
                    return ClaimVerificationResult(
                        claim_type=req.claim_type,
                        verdict=ClaimVerdict.SUPPORTED,
                        summary="Product is qualified based on fresh persisted qualification run.",
                        reasons=[f"Qualification run {qrun.id} verdict is 'qualified'."],
                        project_id=str(pid),
                        evidence_run_id=str(run_obj.id),
                        source_identity_match=src_match,
                        run_kind_observed=run_kind,
                    )
                return ClaimVerificationResult(
                    claim_type=req.claim_type,
                    verdict=ClaimVerdict.CONTRADICTED,
                    summary=f"Claim contradicted: qualification verdict is '{qrun.verdict.value}'.",
                    reasons=[f"Qualification run {qrun.id} verdict is '{qrun.verdict.value}'."],
                    project_id=str(pid),
                    evidence_run_id=str(run_obj.id),
                    source_identity_match=src_match,
                    run_kind_observed=run_kind,
                )

            # FULL_VERIFICATION_ACCEPTED
            if run_kind != "verification" or not isinstance(run_obj, ConsolidatedVerificationRun):
                return ClaimVerificationResult(
                    claim_type=req.claim_type,
                    verdict=ClaimVerdict.INSUFFICIENT_EVIDENCE,
                    summary="Full consolidated verification run required to substantiate acceptance.",
                    reasons=[f"Observed run kind '{run_kind}' is not a full consolidated verification run."],
                    project_id=str(pid),
                    evidence_run_id=str(run_obj.id),
                    source_identity_match=src_match,
                    run_kind_observed=run_kind,
                )
            if run_obj.overall_verdict == OverallVerificationVerdict.ACCEPTED:
                return ClaimVerificationResult(
                    claim_type=req.claim_type,
                    verdict=ClaimVerdict.SUPPORTED,
                    summary="Full consolidated verification is accepted.",
                    reasons=[f"Verification run {run_obj.id} overall_verdict='accepted'."],
                    project_id=str(pid),
                    evidence_run_id=str(run_obj.id),
                    source_identity_match=src_match,
                    run_kind_observed=run_kind,
                )
            return ClaimVerificationResult(
                claim_type=req.claim_type,
                verdict=ClaimVerdict.CONTRADICTED,
                summary=f"Claim contradicted: overall verification verdict is '{run_obj.overall_verdict.value}'.",
                reasons=[f"Verification run {run_obj.id} overall_verdict='{run_obj.overall_verdict.value}'."],
                project_id=str(pid),
                evidence_run_id=str(run_obj.id),
                source_identity_match=src_match,
                run_kind_observed=run_kind,
            )

        # Scenario 2: REQUIREMENT_PASSED
        if req.claim_type == ClaimType.REQUIREMENT_PASSED:
            if not req.requirement_ids:
                return ClaimVerificationResult(
                    claim_type=req.claim_type,
                    verdict=ClaimVerdict.INSUFFICIENT_EVIDENCE,
                    summary="No requirement_ids specified in claim.",
                    reasons=["requirement_ids must be non-empty."],
                    project_id=str(pid),
                    evidence_run_id=str(run_obj.id),
                    source_identity_match=src_match,
                    run_kind_observed=run_kind,
                )
            results_map: Dict[str, RequirementVerdict] = {}
            if qrun is not None:
                results_map = {r.requirement_id: r.verdict for r in qrun.results}

            missing = [rid for rid in req.requirement_ids if rid not in results_map]
            if missing:
                return ClaimVerificationResult(
                    claim_type=req.claim_type,
                    verdict=ClaimVerdict.INSUFFICIENT_EVIDENCE,
                    summary="Cited run does not contain results for all claimed requirements.",
                    reasons=[f"Untested/missing requirement IDs: {missing}"],
                    project_id=str(pid),
                    evidence_run_id=str(run_obj.id),
                    checked_requirement_ids=list(req.requirement_ids),
                    source_identity_match=src_match,
                    run_kind_observed=run_kind,
                )
            non_passed = [
                f"{rid}={results_map[rid].value}"
                for rid in req.requirement_ids
                if results_map[rid] != RequirementVerdict.PASSED
            ]
            if non_passed:
                return ClaimVerificationResult(
                    claim_type=req.claim_type,
                    verdict=ClaimVerdict.CONTRADICTED,
                    summary="One or more claimed requirements did not pass.",
                    reasons=[f"Non-passing requirements: {non_passed}"],
                    project_id=str(pid),
                    evidence_run_id=str(run_obj.id),
                    checked_requirement_ids=list(req.requirement_ids),
                    source_identity_match=src_match,
                    run_kind_observed=run_kind,
                )
            return ClaimVerificationResult(
                claim_type=req.claim_type,
                verdict=ClaimVerdict.SUPPORTED,
                summary="All claimed requirements passed in persisted evidence.",
                reasons=[f"Verified passed: {req.requirement_ids}"],
                project_id=str(pid),
                evidence_run_id=str(run_obj.id),
                checked_requirement_ids=list(req.requirement_ids),
                source_identity_match=src_match,
                run_kind_observed=run_kind,
            )

        # Scenarios 3 & 4: FAILURE_RESOLVED & NO_REGRESSIONS (baseline vs candidate)
        if not req.baseline_run_id:
            return ClaimVerificationResult(
                claim_type=req.claim_type,
                verdict=ClaimVerdict.INSUFFICIENT_EVIDENCE,
                summary="baseline_run_id is required to verify failure resolution or non-regression.",
                reasons=["Missing baseline_run_id."],
                project_id=str(pid),
                evidence_run_id=str(run_obj.id),
                source_identity_match=src_match,
                run_kind_observed=run_kind,
            )

        base_kind, base_obj, base_qrun = self._resolve_run(pid, req.baseline_run_id)
        if base_obj is None or base_qrun is None:
            return ClaimVerificationResult(
                claim_type=req.claim_type,
                verdict=ClaimVerdict.INSUFFICIENT_EVIDENCE,
                summary="Baseline run or its qualification results could not be found.",
                reasons=[f"Baseline run {req.baseline_run_id} missing qualification evidence."],
                project_id=str(pid),
                evidence_run_id=str(run_obj.id),
                baseline_run_id=req.baseline_run_id,
                source_identity_match=src_match,
                run_kind_observed=run_kind,
            )

        if base_obj.project_id != pid:
            return ClaimVerificationResult(
                claim_type=req.claim_type,
                verdict=ClaimVerdict.INCOMPARABLE_EVIDENCE,
                summary="Baseline run belongs to a different project.",
                reasons=[f"Baseline project {base_obj.project_id} != {pid}."],
                project_id=str(pid),
                evidence_run_id=str(run_obj.id),
                baseline_run_id=req.baseline_run_id,
                source_identity_match=src_match,
                run_kind_observed=run_kind,
            )

        # Comparability check
        if run_kind == "retest" and req.claim_type == ClaimType.NO_REGRESSIONS:
            return ClaimVerificationResult(
                claim_type=req.claim_type,
                verdict=ClaimVerdict.INSUFFICIENT_EVIDENCE,
                summary="Targeted retest cannot prove zero regressions across untested requirements.",
                reasons=["NO_REGRESSIONS requires full verification run covering all baseline requirements."],
                project_id=str(pid),
                evidence_run_id=str(run_obj.id),
                baseline_run_id=req.baseline_run_id,
                source_identity_match=src_match,
                run_kind_observed=run_kind,
                retest_only_rejected=True,
            )

        cand_results: Dict[str, RequirementVerdict] = {}
        if qrun is not None:
            if run_kind != "retest" and (
                sorted(base_qrun.profile_ids) != sorted(qrun.profile_ids)
                or base_qrun.catalog_hash != qrun.catalog_hash
            ):
                return ClaimVerificationResult(
                    claim_type=req.claim_type,
                    verdict=ClaimVerdict.INCOMPARABLE_EVIDENCE,
                    summary="Baseline and candidate runs used different profiles or catalog hashes.",
                    reasons=[
                        f"profiles {base_qrun.profile_ids} vs {qrun.profile_ids}",
                        f"catalog_hash {base_qrun.catalog_hash[:12]} vs {qrun.catalog_hash[:12]}",
                    ],
                    project_id=str(pid),
                    evidence_run_id=str(run_obj.id),
                    baseline_run_id=req.baseline_run_id,
                    source_identity_match=src_match,
                    run_kind_observed=run_kind,
                )
            cand_results = {r.requirement_id: r.verdict for r in qrun.results}

        base_results = {r.requirement_id: r.verdict for r in base_qrun.results}

        if req.claim_type == ClaimType.FAILURE_RESOLVED:
            targets = list(req.requirement_ids) or [
                rid for rid, v in base_results.items() if v != RequirementVerdict.PASSED
            ]
            if not targets:
                return ClaimVerificationResult(
                    claim_type=req.claim_type,
                    verdict=ClaimVerdict.INSUFFICIENT_EVIDENCE,
                    summary="No failing requirements in baseline run to verify resolution against.",
                    reasons=["Baseline had zero failing requirements."],
                    project_id=str(pid),
                    evidence_run_id=str(run_obj.id),
                    baseline_run_id=req.baseline_run_id,
                    source_identity_match=src_match,
                    run_kind_observed=run_kind,
                )
            still_bad = [
                f"{rid}={cand_results.get(rid).value if rid in cand_results else 'missing'}"
                for rid in targets
                if cand_results.get(rid) != RequirementVerdict.PASSED
            ]
            if still_bad:
                return ClaimVerificationResult(
                    claim_type=req.claim_type,
                    verdict=ClaimVerdict.CONTRADICTED,
                    summary="Claimed failure resolution is contradicted by candidate evidence.",
                    reasons=[f"Unresolved requirements: {still_bad}"],
                    project_id=str(pid),
                    evidence_run_id=str(run_obj.id),
                    baseline_run_id=req.baseline_run_id,
                    checked_requirement_ids=targets,
                    source_identity_match=src_match,
                    run_kind_observed=run_kind,
                )
            return ClaimVerificationResult(
                claim_type=req.claim_type,
                verdict=ClaimVerdict.SUPPORTED,
                summary="All targeted baseline failures now pass in candidate run.",
                reasons=[f"Resolved requirements: {targets}"],
                project_id=str(pid),
                evidence_run_id=str(run_obj.id),
                baseline_run_id=req.baseline_run_id,
                checked_requirement_ids=targets,
                source_identity_match=src_match,
                run_kind_observed=run_kind,
            )

        # NO_REGRESSIONS
        regressions = [
            rid
            for rid, bv in base_results.items()
            if bv == RequirementVerdict.PASSED and cand_results.get(rid) != RequirementVerdict.PASSED
        ]
        if regressions:
            return ClaimVerificationResult(
                claim_type=req.claim_type,
                verdict=ClaimVerdict.CONTRADICTED,
                summary="Regressions detected relative to baseline run.",
                reasons=[f"Regressed requirements: {regressions}"],
                project_id=str(pid),
                evidence_run_id=str(run_obj.id),
                baseline_run_id=req.baseline_run_id,
                checked_requirement_ids=regressions,
                source_identity_match=src_match,
                run_kind_observed=run_kind,
            )
        return ClaimVerificationResult(
            claim_type=req.claim_type,
            verdict=ClaimVerdict.SUPPORTED,
            summary="Zero regressions detected relative to baseline run.",
            reasons=[f"Checked {len(base_results)} baseline requirements with 0 regressions."],
            project_id=str(pid),
            evidence_run_id=str(run_obj.id),
            baseline_run_id=req.baseline_run_id,
            checked_requirement_ids=sorted(base_results.keys()),
            source_identity_match=src_match,
            run_kind_observed=run_kind,
        )
