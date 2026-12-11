"""Consolidated product verification service combining centralized qualification and L4 testing.

Design invariants:
- Zero duplicate execution engines: delegates L0-L3 qualification to `QualificationService`
  and L4 specialized/project-specific suites to `TestingService`.
- Deterministic approval-bound `consolidated_plan_id` hashing qualification plan_id,
  selected suite identities/targets/approval flags, execution policy, and seed.
- Default policy is `qualification_first`: if mandatory qualification fails or blocks,
  L4 suites do not run and the product is not accepted.
- Optional explicit `diagnostic_continue` policy allows L4 suites to execute for diagnostic
  visibility after a qualification failure while strictly preserving `qualification_verdict=NOT_QUALIFIED`
  and `overall_verdict=NOT_ACCEPTED`.
"""

import hashlib
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from ..execution.constants import DEFAULT_SEED
from ..execution.ulvo_runner import capture_source_identity
from ..models.qualification import QualificationVerdict, RequirementLevel, RequirementVerdict
from ..models.testing import RunStatus
from ..models.verification import (
    ConsolidatedVerificationPlan,
    ConsolidatedVerificationRun,
    L4VerificationVerdict,
    OverallVerificationVerdict,
    PartialVerificationVerdict,
    RetestPlan,
    RetestRun,
    SpecializedTestPackRef,
    VerificationPolicy,
)
from ..persistence.database import Database
from ..persistence.repositories.verification_repository import (
    RetestRunRepository,
    VerificationRunRepository,
)
from .project_service import ProjectService
from .qualification_service import QualificationService
from .testing_service import TestingService


def _compute_consolidated_plan_id(
    *,
    project_root: str,
    qualification_plan_id: str,
    policy: VerificationPolicy,
    seed: int,
    selected_suites: List[SpecializedTestPackRef],
) -> str:
    payload = {
        "project_root": project_root,
        "qualification_plan_id": qualification_plan_id,
        "policy": policy.value,
        "seed": seed,
        "selected_suites": [
            {
                "suite_id": str(s.suite_id),
                "suite_name": s.suite_name,
                "definition_id": str(s.definition_id),
                "definition_name": s.definition_name,
                "definition_version": s.definition_version,
                "adapter": s.adapter,
                "target_path": s.target_path,
                "approved": s.approved,
            }
            for s in sorted(selected_suites, key=lambda x: str(x.suite_id))
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _summarize_capability_verdict(qrun_results: list) -> str:
    cap_res = [r for r in qrun_results if r.level == RequirementLevel.L3_CAPABILITY]
    if not cap_res:
        return "not_applicable"
    verdicts = {r.verdict for r in cap_res}
    if RequirementVerdict.FAILED in verdicts:
        return "failed"
    if RequirementVerdict.ERROR in verdicts:
        return "error"
    if verdicts.intersection(
        {RequirementVerdict.BLOCKED, RequirementVerdict.UNSUPPORTED, RequirementVerdict.NOT_EXECUTED}
    ):
        return "blocked"
    if all(r.verdict == RequirementVerdict.PASSED for r in cap_res):
        return "passed"
    return "blocked"


class VerificationService:
    """Domain-independent consolidated product verification orchestrator."""

    def __init__(
        self,
        database: Database,
        project_service: Optional[ProjectService] = None,
        qualification_service: Optional[QualificationService] = None,
        testing_service: Optional[TestingService] = None,
        evidence_root: Optional[Path] = None,
        ulvo_bin: Optional[str] = None,
    ):
        self.db = database
        self.project_service = project_service or ProjectService(database)
        self.qualification_service = qualification_service or QualificationService(
            database,
            project_service=self.project_service,
            evidence_root=evidence_root,
            ulvo_bin=ulvo_bin,
        )
        self.testing_service = testing_service or TestingService(
            database,
            project_service=self.project_service,
            evidence_root=evidence_root,
        )
        self.run_repo = VerificationRunRepository(database)
        self.retest_repo = RetestRunRepository(database)

    def _select_suites(
        self, project_id: UUID, suite_ids: Optional[List[UUID]] = None
    ) -> List[SpecializedTestPackRef]:
        all_suites = self.testing_service.list_suites(project_id=project_id)
        if suite_ids is not None:
            by_id = {s.id: s for s in all_suites}
            chosen = []
            for sid in suite_ids:
                if sid not in by_id:
                    raise ValueError(f"Project suite {sid} not found for project {project_id}.")
                chosen.append(by_id[sid])
        else:
            chosen = sorted(all_suites, key=lambda s: (s.name, str(s.id)))

        refs: List[SpecializedTestPackRef] = []
        for s in chosen:
            defn = self.testing_service.get_definition(s.definition_id)
            refs.append(
                SpecializedTestPackRef(
                    suite_id=s.id,
                    suite_name=s.name,
                    definition_id=defn.id,
                    definition_name=defn.name,
                    definition_version=defn.version,
                    adapter=defn.adapter,
                    target_path=s.target_path,
                    approved=s.approved,
                    domain_tags=list((defn.metadata or {}).get("domains", [])),
                )
            )
        return refs

    def resolve_consolidated_plan(
        self,
        project_id: UUID,
        suite_ids: Optional[List[UUID]] = None,
        policy: VerificationPolicy = VerificationPolicy.QUALIFICATION_FIRST,
        seed: int = DEFAULT_SEED,
        pack_paths: Optional[List[str]] = None,
    ) -> ConsolidatedVerificationPlan:
        project = self.project_service.get_by_id(project_id)
        qplan = self.qualification_service.resolve_plan(project_id, seed=seed, pack_paths=pack_paths)
        suites = self._select_suites(project_id, suite_ids=suite_ids)

        blocking: List[str] = []
        blocking.extend(qplan.conflicts)
        blocking.extend(qplan.contract_issues)
        if qplan.missing_contract_fields:
            blocking.append(
                f"Missing required contract fields: {', '.join(qplan.missing_contract_fields)}"
            )
        for s in suites:
            if not s.approved:
                blocking.append(f"Selected L4 suite '{s.suite_name}' ({s.suite_id}) is not approved.")

        root_str = str(project.path.resolve())
        cplan_id = _compute_consolidated_plan_id(
            project_root=root_str,
            qualification_plan_id=qplan.plan_id,
            policy=policy,
            seed=seed,
            selected_suites=suites,
        )

        required_bindings = sorted(
            {r.adapter_type for r in qplan.applicable_requirements if r.adapter_type != "ulvo_runtime"}
        )
        scope = (
            f"Consolidated verification (policy={policy.value}): "
            f"{qplan.qualification_scope} + {len(suites)} selected L4 suite(s)."
        )
        return ConsolidatedVerificationPlan(
            consolidated_plan_id=cplan_id,
            project_id=project.id,
            project_name=project.name,
            project_root=root_str,
            policy=policy,
            seed=seed,
            qualification_plan=qplan,
            selected_suites=suites,
            required_bindings=required_bindings,
            prerequisites=list(qplan.prerequisite_requirement_ids),
            blocking_issues=blocking,
            verification_scope=scope,
        )

    def execute_verification(
        self,
        project_id: UUID,
        approved: bool = False,
        expected_plan_id: Optional[str] = None,
        suite_ids: Optional[List[UUID]] = None,
        policy: VerificationPolicy = VerificationPolicy.QUALIFICATION_FIRST,
        timeout_seconds: float = 30.0,
        seed: int = DEFAULT_SEED,
        pack_paths: Optional[List[str]] = None,
    ) -> ConsolidatedVerificationRun:
        run_uuid = uuid4()
        started_at = datetime.now()
        t0 = time.monotonic()
        project = self.project_service.get_by_id(project_id)
        source_id = capture_source_identity(project.path.resolve())
        cplan = self.resolve_consolidated_plan(
            project_id, suite_ids=suite_ids, policy=policy, seed=seed, pack_paths=pack_paths
        )
        qplan = cplan.qualification_plan
        selected_ids = [str(s.suite_id) for s in cplan.selected_suites]

        def _persist(
            *,
            q_verdict: QualificationVerdict,
            q_run_id: Optional[UUID],
            cap_verdict: str,
            l4_verdict: L4VerificationVerdict,
            l4_run_ids: List[str],
            overall: OverallVerificationVerdict,
            evidence_refs: Dict[str, Any],
            notes: Optional[str] = None,
        ) -> ConsolidatedVerificationRun:
            vrun = ConsolidatedVerificationRun(
                id=run_uuid,
                project_id=project.id,
                project_name=project.name,
                source_identity=source_id,
                consolidated_plan_id=cplan.consolidated_plan_id,
                policy=policy,
                approved=approved,
                seed=seed,
                profile_ids=list(qplan.resolved_profile_ids),
                catalog_version=qplan.catalog_version,
                catalog_hash=qplan.catalog_hash,
                selected_suite_ids=selected_ids,
                qualification_verdict=q_verdict,
                qualification_run_id=q_run_id,
                capability_verdict=cap_verdict,
                l4_verdict=l4_verdict,
                l4_run_ids=l4_run_ids,
                overall_verdict=overall,
                started_at=started_at,
                finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                evidence_refs=evidence_refs,
                notes=notes,
            )
            return self.run_repo.create(vrun)

        # 1. Strict consolidated plan approval & exact plan-ID binding
        if not approved:
            return _persist(
                q_verdict=QualificationVerdict.BLOCKED,
                q_run_id=None,
                cap_verdict="not_executed",
                l4_verdict=L4VerificationVerdict.NOT_EXECUTED if selected_ids else L4VerificationVerdict.NONE_SELECTED,
                l4_run_ids=[],
                overall=OverallVerificationVerdict.BLOCKED,
                evidence_refs={},
                notes="Consolidated verification blocked: plan not approved.",
            )

        if not expected_plan_id or expected_plan_id != cplan.consolidated_plan_id:
            return _persist(
                q_verdict=QualificationVerdict.BLOCKED,
                q_run_id=None,
                cap_verdict="not_executed",
                l4_verdict=L4VerificationVerdict.NOT_EXECUTED if selected_ids else L4VerificationVerdict.NONE_SELECTED,
                l4_run_ids=[],
                overall=OverallVerificationVerdict.BLOCKED,
                evidence_refs={},
                notes=(
                    f"Consolidated plan mismatch: expected plan_id={expected_plan_id!r}, "
                    f"current resolved plan_id={cplan.consolidated_plan_id}. Re-inspect plan before approving."
                ),
            )

        if cplan.blocking_issues:
            reason = "; ".join(cplan.blocking_issues)
            return _persist(
                q_verdict=QualificationVerdict.BLOCKED,
                q_run_id=None,
                cap_verdict="blocked",
                l4_verdict=L4VerificationVerdict.BLOCKED if selected_ids else L4VerificationVerdict.NONE_SELECTED,
                l4_run_ids=[],
                overall=OverallVerificationVerdict.BLOCKED,
                evidence_refs={},
                notes=f"Blocked by unresolved prerequisites or contract/approval issues: {reason}",
            )

        # 2. Execute centralized qualification (L0-L3) first
        qrun = self.qualification_service.execute_qualification(
            project_id=project.id,
            approved=True,
            expected_plan_id=qplan.plan_id,
            timeout_seconds=timeout_seconds,
            seed=seed,
            pack_paths=pack_paths,
        )
        cap_verdict = _summarize_capability_verdict(qrun.results)
        evidence_refs: Dict[str, Any] = {
            "qualification_run_id": str(qrun.id),
            "qualification_evidence_dir": qrun.evidence_dir,
            "l4_evidence_dirs": {},
        }

        # 3. Determine whether L4 suites are permitted to run under the active policy
        should_run_l4 = False
        if selected_ids:
            if qrun.verdict == QualificationVerdict.QUALIFIED:
                should_run_l4 = True
            elif (
                policy == VerificationPolicy.DIAGNOSTIC_CONTINUE
                and qrun.verdict == QualificationVerdict.NOT_QUALIFIED
            ):
                should_run_l4 = True

        l4_run_ids: List[str] = []
        l4_verdict: L4VerificationVerdict
        if not selected_ids:
            l4_verdict = L4VerificationVerdict.NONE_SELECTED
        elif not should_run_l4:
            l4_verdict = L4VerificationVerdict.BLOCKED
        else:
            statuses = []
            toctou_reason: Optional[str] = None
            for sref in cplan.selected_suites:
                # Re-verify persisted suite and definition inside execute_suite on the exact
                # loaded objects immediately prior to adapter invocation.
                expected_snap = {
                    "target_path": sref.target_path,
                    "approved": sref.approved,
                    "definition_id": str(sref.definition_id),
                    "adapter": sref.adapter,
                    "definition_version": sref.definition_version,
                }
                try:
                    trun = self.testing_service.execute_suite(
                        sref.suite_id, expected_snapshot=expected_snap
                    )
                except ValueError as exc:
                    toctou_reason = str(exc)
                    break
                l4_run_ids.append(str(trun.id))
                evidence_refs["l4_evidence_dirs"][str(trun.id)] = trun.evidence_dir
                statuses.append(trun.status)
            if toctou_reason is not None:
                l4_verdict = L4VerificationVerdict.BLOCKED
                evidence_refs["toctou_block"] = toctou_reason
            elif any(st == RunStatus.FAILED for st in statuses):
                l4_verdict = L4VerificationVerdict.FAILED
            elif any(st == RunStatus.ERROR for st in statuses):
                l4_verdict = L4VerificationVerdict.ERROR
            elif any(
                st in (RunStatus.BLOCKED, RunStatus.NO_TESTS, RunStatus.INCONCLUSIVE)
                for st in statuses
            ):
                l4_verdict = L4VerificationVerdict.BLOCKED
            elif all(st == RunStatus.PASSED for st in statuses):
                l4_verdict = L4VerificationVerdict.PASSED
            else:
                l4_verdict = L4VerificationVerdict.ERROR

        # 4. Aggregate overall consolidated verdict (never erases underlying verdicts)
        notes: Optional[str] = None
        if qrun.verdict == QualificationVerdict.BLOCKED:
            overall = OverallVerificationVerdict.BLOCKED
            notes = "Centralized qualification blocked; L4 suites skipped."
        elif qrun.verdict == QualificationVerdict.ERROR:
            overall = OverallVerificationVerdict.ERROR
            notes = "Centralized qualification encountered an execution error."
        elif qrun.verdict == QualificationVerdict.NOT_QUALIFIED:
            overall = OverallVerificationVerdict.NOT_ACCEPTED
            if policy == VerificationPolicy.DIAGNOSTIC_CONTINUE and l4_run_ids:
                notes = (
                    "Centralized qualification FAILED; L4 suites executed under diagnostic_continue "
                    "policy only. Product remains NOT_ACCEPTED."
                )
            else:
                notes = "Centralized qualification FAILED; L4 suites blocked under qualification_first policy."
        else:
            # Qualification QUALIFIED -> overall depends on L4 verdict
            if l4_verdict in (L4VerificationVerdict.PASSED, L4VerificationVerdict.NONE_SELECTED):
                overall = OverallVerificationVerdict.ACCEPTED
            elif l4_verdict == L4VerificationVerdict.FAILED:
                overall = OverallVerificationVerdict.NOT_ACCEPTED
                notes = "Centralized qualification passed, but one or more selected L4 suites failed."
            elif l4_verdict == L4VerificationVerdict.ERROR:
                overall = OverallVerificationVerdict.ERROR
                notes = "Centralized qualification passed, but an L4 suite encountered an execution error."
            else:
                overall = OverallVerificationVerdict.BLOCKED
                notes = "Centralized qualification passed, but one or more selected L4 suites were blocked or produced no tests."

        return _persist(
            q_verdict=qrun.verdict,
            q_run_id=qrun.id,
            cap_verdict=cap_verdict,
            l4_verdict=l4_verdict,
            l4_run_ids=l4_run_ids,
            overall=overall,
            evidence_refs=evidence_refs,
            notes=notes,
        )

    def list_runs(self, project_id: Optional[UUID] = None) -> List[ConsolidatedVerificationRun]:
        return self.run_repo.list_all(project_id=project_id)

    def get_run(self, run_id: UUID) -> ConsolidatedVerificationRun:
        vrun = self.run_repo.get_by_id(run_id)
        if vrun is None:
            raise ValueError(f"Consolidated verification run not found: {run_id}")
        return vrun

    # --- Targeted Retest Planning & Execution (Partial Verification Semantics) ---

    def _compute_retest_plan_id(
        self,
        *,
        project_root: str,
        source_run_id: Optional[UUID],
        catalog_version: str,
        catalog_hash: str,
        profile_ids: List[str],
        classification_summary: Dict[str, Any],
        binding_summary: Optional[Dict[str, Any]],
        effective_req_ids: List[str],
        prereq_ids: List[str],
        untested_req_ids: List[str],
        selected_suites: List[SpecializedTestPackRef],
        policy: VerificationPolicy,
        seed: int,
    ) -> str:
        payload = {
            "kind": "targeted_retest_plan_v1",
            "project_root": project_root,
            "source_verification_run_id": str(source_run_id) if source_run_id else None,
            "catalog_version": catalog_version,
            "catalog_hash": catalog_hash,
            "profile_ids": sorted(profile_ids),
            "classification_summary": classification_summary,
            "binding_summary": binding_summary,
            "effective_requirement_ids": effective_req_ids,
            "prerequisite_closure_ids": prereq_ids,
            "untested_requirement_ids": untested_req_ids,
            "policy": policy.value,
            "seed": seed,
            "selected_suites": [
                {
                    "suite_id": str(s.suite_id),
                    "suite_name": s.suite_name,
                    "definition_id": str(s.definition_id),
                    "definition_name": s.definition_name,
                    "definition_version": s.definition_version,
                    "adapter": s.adapter,
                    "target_path": s.target_path,
                    "approved": s.approved,
                }
                for s in sorted(selected_suites, key=lambda x: str(x.suite_id))
            ],
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def resolve_retest_plan(
        self,
        project_id: UUID,
        source_run_id: Optional[UUID] = None,
        requirement_ids: Optional[List[str]] = None,
        suite_ids: Optional[List[UUID]] = None,
        failed_only: bool = True,
        policy: VerificationPolicy = VerificationPolicy.QUALIFICATION_FIRST,
        seed: int = DEFAULT_SEED,
    ) -> RetestPlan:
        project = self.project_service.get_by_id(project_id)
        cls = self.qualification_service.get_classification(project_id)
        full_qplan = self.qualification_service.resolve_plan(project_id, seed=seed)
        applicable_ordered = [r.requirement_id for r in full_qplan.applicable_requirements]
        applicable_set = set(applicable_ordered)

        blocking: List[str] = []
        blocking.extend(full_qplan.conflicts)
        blocking.extend(full_qplan.contract_issues)
        if full_qplan.missing_contract_fields:
            blocking.append(
                f"Missing required contract fields: {', '.join(full_qplan.missing_contract_fields)}"
            )

        # Resolve source verification run if needed
        src_vrun: Optional[ConsolidatedVerificationRun] = None
        if source_run_id is not None:
            src_vrun = self.get_run(source_run_id)
            if src_vrun.project_id != project_id:
                blocking.append("source_run_id belongs to a different project.")
        elif failed_only and requirement_ids is None and suite_ids is None:
            recent = self.list_runs(project_id=project_id)
            if recent:
                src_vrun = recent[0]
                source_run_id = src_vrun.id

        requested_reqs: List[str] = []
        inferred_failed_suites: List[UUID] = []

        if requirement_ids is not None:
            for rid in requirement_ids:
                if rid not in applicable_set:
                    blocking.append(f"Requested requirement '{rid}' is not applicable to current project plan.")
                elif rid not in requested_reqs:
                    requested_reqs.append(rid)
        elif src_vrun is not None:
            if src_vrun.qualification_run_id is not None:
                sqrun = self.qualification_service.get_run(src_vrun.qualification_run_id)
                for res in sqrun.results:
                    if res.verdict not in (
                        RequirementVerdict.PASSED,
                        RequirementVerdict.NOT_APPLICABLE,
                    ):
                        if res.requirement_id in applicable_set and res.requirement_id not in requested_reqs:
                            requested_reqs.append(res.requirement_id)
            for l4_id_str in src_vrun.l4_run_ids:
                tr = self.testing_service.get_run(UUID(l4_id_str))
                if tr.status != RunStatus.PASSED and tr.suite_id not in inferred_failed_suites:
                    inferred_failed_suites.append(tr.suite_id)

        # Selected L4 suites
        if suite_ids is not None:
            suites = self._select_suites(project_id, suite_ids=suite_ids)
        elif inferred_failed_suites:
            suites = self._select_suites(project_id, suite_ids=inferred_failed_suites)
        else:
            suites = []

        for s in suites:
            if not s.approved:
                blocking.append(f"Selected L4 suite '{s.suite_name}' ({s.suite_id}) is not approved.")

        if not requested_reqs and not suites:
            blocking.append(
                "No failed or explicitly selected requirements or L4 suites found for targeted retest."
            )

        # Mandatory prerequisite closure: targeted selection can NEVER bypass
        # declared prerequisites OR universal L0 runtime availability checks.
        l0_ids = [
            r.requirement_id
            for r in full_qplan.applicable_requirements
            if r.level == RequirementLevel.L0_UNIVERSAL
        ]
        prereq_set = set(l0_ids) | {
            rid for rid in full_qplan.prerequisite_requirement_ids if rid in applicable_set
        }
        prereq_closure = [rid for rid in applicable_ordered if rid in prereq_set]
        eff_set = set(prereq_closure) | set(requested_reqs)
        effective_ordered = [rid for rid in applicable_ordered if rid in eff_set]
        untested_ordered = [rid for rid in applicable_ordered if rid not in eff_set]

        cls_summary = {
            "domains": cls.domains,
            "categories": cls.categories,
            "capabilities": cls.capabilities,
            "profile_ids": cls.profile_ids,
        }
        binding_summary = (cls.contract or {}).get("binding")
        root_str = str(project.path.resolve())
        rplan_id = self._compute_retest_plan_id(
            project_root=root_str,
            source_run_id=source_run_id,
            catalog_version=full_qplan.catalog_version,
            catalog_hash=full_qplan.catalog_hash,
            profile_ids=list(full_qplan.resolved_profile_ids),
            classification_summary=cls_summary,
            binding_summary=binding_summary,
            effective_req_ids=effective_ordered,
            prereq_ids=prereq_closure,
            untested_req_ids=untested_ordered,
            selected_suites=suites,
            policy=policy,
            seed=seed,
        )
        scope = (
            f"PARTIAL targeted retest ({len(effective_ordered)}/{len(applicable_ordered)} "
            f"requirements including {len(prereq_closure)} prerequisite(s), "
            f"{len(untested_ordered)} untested, {len(suites)} selected L4 suite(s)). "
            "Full verification remains required for product acceptance."
        )
        return RetestPlan(
            retest_plan_id=rplan_id,
            project_id=project.id,
            project_name=project.name,
            project_root=root_str,
            source_verification_run_id=source_run_id,
            policy=policy,
            seed=seed,
            catalog_version=full_qplan.catalog_version,
            catalog_hash=full_qplan.catalog_hash,
            profile_ids=list(full_qplan.resolved_profile_ids),
            classification_summary=cls_summary,
            binding_summary=binding_summary,
            requested_requirement_ids=requested_reqs,
            prerequisite_closure_ids=prereq_closure,
            effective_requirement_ids=effective_ordered,
            untested_requirement_ids=untested_ordered,
            selected_suites=suites,
            blocking_issues=blocking,
            full_verification_still_required=True,
            execution_scope=scope,
        )

    def execute_retest(
        self,
        project_id: UUID,
        approved: bool = False,
        expected_retest_plan_id: Optional[str] = None,
        source_run_id: Optional[UUID] = None,
        requirement_ids: Optional[List[str]] = None,
        suite_ids: Optional[List[UUID]] = None,
        failed_only: bool = True,
        policy: VerificationPolicy = VerificationPolicy.QUALIFICATION_FIRST,
        timeout_seconds: float = 30.0,
        seed: int = DEFAULT_SEED,
    ) -> RetestRun:
        run_uuid = uuid4()
        started_at = datetime.now()
        t0 = time.monotonic()
        project = self.project_service.get_by_id(project_id)
        source_id = capture_source_identity(project.path.resolve())
        rplan = self.resolve_retest_plan(
            project_id,
            source_run_id=source_run_id,
            requirement_ids=requirement_ids,
            suite_ids=suite_ids,
            failed_only=failed_only,
            policy=policy,
            seed=seed,
        )
        selected_suite_ids = [str(s.suite_id) for s in rplan.selected_suites]

        def _persist(
            *,
            verdict: PartialVerificationVerdict,
            q_run_id: Optional[UUID],
            l4_run_ids: List[str],
            evidence_refs: Dict[str, Any],
            notes: str,
        ) -> RetestRun:
            rrun = RetestRun(
                id=run_uuid,
                project_id=project.id,
                project_name=project.name,
                source_verification_run_id=rplan.source_verification_run_id,
                retest_plan_id=rplan.retest_plan_id,
                source_identity=source_id,
                policy=policy,
                approved=approved,
                seed=seed,
                catalog_version=rplan.catalog_version,
                catalog_hash=rplan.catalog_hash,
                profile_ids=list(rplan.profile_ids),
                tested_requirement_ids=list(rplan.effective_requirement_ids),
                prerequisite_closure_ids=list(rplan.prerequisite_closure_ids),
                untested_requirement_ids=list(rplan.untested_requirement_ids),
                selected_suite_ids=selected_suite_ids,
                qualification_run_id=q_run_id,
                l4_run_ids=l4_run_ids,
                partial_verdict=verdict,
                full_verification_required=True,
                started_at=started_at,
                finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                evidence_refs=evidence_refs,
                notes=notes,
            )
            return self.retest_repo.create(rrun)

        if not approved:
            return _persist(
                verdict=PartialVerificationVerdict.TARGETED_BLOCKED,
                q_run_id=None,
                l4_run_ids=[],
                evidence_refs={},
                notes="Targeted retest blocked: explicit approval is required.",
            )
        if not expected_retest_plan_id or expected_retest_plan_id != rplan.retest_plan_id:
            return _persist(
                verdict=PartialVerificationVerdict.TARGETED_BLOCKED,
                q_run_id=None,
                l4_run_ids=[],
                evidence_refs={},
                notes=(
                    f"Retest plan mismatch: expected {expected_retest_plan_id!r}, "
                    f"current resolved retest_plan_id={rplan.retest_plan_id!r}."
                ),
            )
        if rplan.blocking_issues:
            return _persist(
                verdict=PartialVerificationVerdict.TARGETED_BLOCKED,
                q_run_id=None,
                l4_run_ids=[],
                evidence_refs={},
                notes=f"Targeted retest blocked: {'; '.join(rplan.blocking_issues)}",
            )

        q_run_id: Optional[UUID] = None
        q_verdict = QualificationVerdict.QUALIFIED
        ev_refs: Dict[str, Any] = {"l4_evidence_dirs": {}}
        if rplan.effective_requirement_ids:
            qrun = self.qualification_service.execute_targeted_subset(
                project_id=project.id,
                effective_requirement_ids=rplan.effective_requirement_ids,
                approved=True,
                timeout_seconds=timeout_seconds,
                seed=seed,
            )
            q_run_id = qrun.id
            q_verdict = qrun.verdict
            ev_refs["qualification_run_id"] = str(qrun.id)
            ev_refs["qualification_evidence_dir"] = qrun.evidence_dir

        l4_run_ids: List[str] = []
        l4_statuses: List[RunStatus] = []
        toctou_reason: Optional[str] = None
        should_run_l4 = bool(rplan.selected_suites) and (
            q_verdict == QualificationVerdict.QUALIFIED
            or (
                policy == VerificationPolicy.DIAGNOSTIC_CONTINUE
                and q_verdict == QualificationVerdict.NOT_QUALIFIED
            )
        )
        if should_run_l4:
            for sref in rplan.selected_suites:
                expected_snap = {
                    "target_path": sref.target_path,
                    "approved": sref.approved,
                    "definition_id": str(sref.definition_id),
                    "adapter": sref.adapter,
                    "definition_version": sref.definition_version,
                }
                try:
                    trun = self.testing_service.execute_suite(
                        sref.suite_id, expected_snapshot=expected_snap
                    )
                except ValueError as exc:
                    toctou_reason = str(exc)
                    break
                l4_run_ids.append(str(trun.id))
                ev_refs["l4_evidence_dirs"][str(trun.id)] = trun.evidence_dir
                l4_statuses.append(trun.status)

        if toctou_reason is not None:
            ev_refs["toctou_block"] = toctou_reason
            verdict = PartialVerificationVerdict.TARGETED_BLOCKED
            notes = f"Targeted retest blocked by post-approval drift: {toctou_reason}"
        elif q_verdict == QualificationVerdict.ERROR or any(s == RunStatus.ERROR for s in l4_statuses):
            verdict = PartialVerificationVerdict.TARGETED_ERROR
            notes = "Targeted retest encountered an execution error. Full verification required."
        elif q_verdict == QualificationVerdict.BLOCKED or any(
            s in (RunStatus.BLOCKED, RunStatus.NO_TESTS, RunStatus.INCONCLUSIVE)
            for s in l4_statuses
        ):
            verdict = PartialVerificationVerdict.TARGETED_BLOCKED
            notes = "Targeted retest blocked by prerequisite, inconclusive, or runner failure. Full verification required."
        elif q_verdict == QualificationVerdict.NOT_QUALIFIED or any(s == RunStatus.FAILED for s in l4_statuses):
            verdict = PartialVerificationVerdict.TARGETED_FAILED
            notes = "Targeted retest FAILED on selected scope. Inspect failures before full verification."
        else:
            verdict = PartialVerificationVerdict.TARGETED_PASSED_FULL_VERIFICATION_REQUIRED
            notes = (
                f"Targeted retest passed on {len(rplan.effective_requirement_ids)} requirement(s) "
                f"and {len(l4_run_ids)} L4 suite(s), with {len(rplan.untested_requirement_ids)} "
                "requirement(s) untested. Full verification is still required for product acceptance."
            )

        return _persist(
            verdict=verdict,
            q_run_id=q_run_id,
            l4_run_ids=l4_run_ids,
            evidence_refs=ev_refs,
            notes=notes,
        )

    def list_retest_runs(self, project_id: Optional[UUID] = None) -> List[RetestRun]:
        return self.retest_repo.list_all(project_id=project_id)

    def get_retest_run(self, run_id: UUID) -> RetestRun:
        rrun = self.retest_repo.get_by_id(run_id)
        if rrun is None:
            raise ValueError(f"Targeted retest run not found: {run_id}")
        return rrun
