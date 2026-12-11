"""Centralized qualification service coordinating catalog, classifications, plans, and ULVO execution."""

from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import UUID

from ..catalog.loader import CentralCatalog, load_default_catalog
from ..catalog.resolver import resolve_qualification_plan
from ..execution.constants import DEFAULT_SEED
from ..execution.qualification_evaluator import aggregate_qualification_verdict
from ..execution.ulvo_cli_adapter import UlvoCliQualificationAdapter
from ..execution.ulvo_db_relational_adapter import UlvoDbRelationalAdapter
from ..execution.ulvo_dl_model_experiment_adapter import UlvoDlModelExperimentAdapter
from ..execution.ulvo_dl_numerical_adapter import UlvoStructuredNumericalAdapter
from ..execution.ulvo_http_api_adapter import UlvoHttpApiAdapter
from ..execution.ulvo_lifecycle_adapter import UlvoLifecycleAdapter
from ..execution.multi_domain_adapter import MultiDomainQualificationAdapter
from ..execution.native_runtime_orchestrator_adapter import NativeRuntimeOrchestratorAdapter
from ..execution.ulvo_systems_utility_adapter import UlvoSystemsUtilityAdapter
from ..models.qualification import (
    ProductClassification,
    QualificationPlan,
    QualificationProfile,
    QualificationRun,
    VerificationRequirement,
)
from ..persistence.database import Database
from ..persistence.repositories.qualification_repository import (
    ProductClassificationRepository,
    QualificationRunRepository,
)
from .project_service import ProjectService


class QualificationService:
    """Coordinates centralized L0-L3 qualification without duplicating L4 project testing."""

    def __init__(
        self,
        database: Database,
        project_service: Optional[ProjectService] = None,
        catalog: Optional[CentralCatalog] = None,
        evidence_root: Optional[Path] = None,
        ulvo_bin: Optional[str] = None,
    ):
        self.db = database
        self.project_service = project_service or ProjectService(database)
        self.catalog = catalog or load_default_catalog()
        self.classification_repo = ProductClassificationRepository(database)
        self.run_repo = QualificationRunRepository(database)
        self.ulvo_bin = ulvo_bin
        if evidence_root is not None:
            self.evidence_root = evidence_root
        elif str(database.db_path) != ":memory:":
            self.evidence_root = database.db_path.parent / "evidence"
        else:
            self.evidence_root = Path.cwd() / ".utavo_evidence"

    # --- Catalog & Profiles ---

    def list_requirements(
        self,
        level: Optional[str] = None,
        domain: Optional[str] = None,
        category: Optional[str] = None,
    ) -> List[VerificationRequirement]:
        return self.catalog.list_requirements(level=level, domain=domain, category=category)

    def list_profiles(self) -> List[QualificationProfile]:
        return self.catalog.list_profiles()

    def get_profile(self, profile_id: str) -> QualificationProfile:
        return self.catalog.get_profile(profile_id)

    # --- Product Classification ---

    def classify_project(
        self,
        project_id: UUID,
        domains: Optional[List[str]] = None,
        categories: Optional[List[str]] = None,
        capabilities: Optional[List[str]] = None,
        profile_ids: Optional[List[str]] = None,
        contract: Optional[Dict[str, Any]] = None,
    ) -> ProductClassification:
        project = self.project_service.get_by_id(project_id)
        classification = ProductClassification(
            project_id=project_id,
            domains=sorted(set(domains or [])),
            categories=sorted(set(categories or [])),
            capabilities=sorted(set(capabilities or [])),
            profile_ids=sorted(set(profile_ids or [])),
            contract=contract or {},
        )
        # Validate classification strictly against the central catalog before persisting
        resolve_qualification_plan(self.catalog, classification, project_root=project.path)
        return self.classification_repo.upsert(classification)

    def get_classification(self, project_id: UUID) -> ProductClassification:
        cls = self.classification_repo.get_by_project_id(project_id)
        if cls is None:
            raise ValueError(f"No product classification registered for project: {project_id}")
        return cls

    # --- Planning & Execution ---

    def _effective_catalog(self, pack_paths: Optional[List[str]] = None) -> CentralCatalog:
        cat = self.catalog
        if not pack_paths:
            return cat
        from ..catalog.packs import load_pack, merge_pack_into_catalog, self_verify_pack, validate_pack

        for raw_p in pack_paths:
            pack = load_pack(Path(raw_p))
            vrep = validate_pack(pack, base_catalog=cat, require_self_checks=True)
            if not vrep.valid:
                raise ValueError(f"Specialized pack {raw_p!r} failed validation: {'; '.join(vrep.errors)}")
            srep = self_verify_pack(pack)
            if not srep.passed:
                raise ValueError(f"Specialized pack {raw_p!r} failed self-verification.")
            cat = merge_pack_into_catalog(pack, base_catalog=cat)
        return cat

    def resolve_plan(
        self,
        project_id: UUID,
        seed: int = DEFAULT_SEED,
        pack_paths: Optional[List[str]] = None,
    ) -> QualificationPlan:
        project = self.project_service.get_by_id(project_id)
        classification = self.get_classification(project_id)
        eff_cat = self._effective_catalog(pack_paths)
        return resolve_qualification_plan(
            eff_cat, classification, project_root=project.path, seed=seed
        )

    def execute_qualification(
        self,
        project_id: UUID,
        approved: bool = False,
        expected_plan_id: Optional[str] = None,
        timeout_seconds: float = 30.0,
        seed: int = DEFAULT_SEED,
        pack_paths: Optional[List[str]] = None,
        execution_mode: Optional[str] = None,
        python_executable: Optional[str] = None,
    ) -> QualificationRun:
        project = self.project_service.get_by_id(project_id)
        classification = self.get_classification(project_id)
        eff_cat = self._effective_catalog(pack_paths)
        plan = resolve_qualification_plan(
            eff_cat, classification, project_root=project.path, seed=seed
        )

        from ..execution.providers import resolve_execution_mode

        resolved_mode, _ = resolve_execution_mode(
            invocation_mode=execution_mode,
            project_root=project.path,
        )
        effective_mode_str = resolved_mode.value

        # Explicit static adapter dispatch (supports single-domain and multi-domain plans)
        adapter_factories = {
            "ulvo_cli": lambda: UlvoCliQualificationAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                execution_mode=effective_mode_str,
                python_executable=python_executable,
            ),
            "ulvo_dl_numerical": lambda: UlvoStructuredNumericalAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_dl_model_experiment": lambda: UlvoDlModelExperimentAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_db_relational": lambda: UlvoDbRelationalAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_http_api": lambda: UlvoHttpApiAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_lifecycle": lambda: UlvoLifecycleAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_systems_utility": lambda: UlvoSystemsUtilityAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "native_runtime_orchestrator": lambda: NativeRuntimeOrchestratorAdapter(
                evidence_root=self.evidence_root,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_agent_execution": lambda: MultiDomainQualificationAdapter(
                evidence_root=self.evidence_root,
                adapter_type="ulvo_agent_execution",
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_observability_tracing": lambda: MultiDomainQualificationAdapter(
                evidence_root=self.evidence_root,
                adapter_type="ulvo_observability_tracing",
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_protocol_bridge": lambda: MultiDomainQualificationAdapter(
                evidence_root=self.evidence_root,
                adapter_type="ulvo_protocol_bridge",
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
        }
        domain_adapters = sorted(
            {r.adapter_type for r in plan.applicable_requirements if r.adapter_type != "ulvo_runtime"}
        )
        known_domain_adapters = [a for a in domain_adapters if a in adapter_factories]

        from ..execution.ulvo_runner import scoped_ulvo_session

        use_session = (
            approved
            and effective_mode_str != "native"
            and (project.path / ".ulvo" / "manifest.toml").is_file()
            and (not expected_plan_id or expected_plan_id == plan.plan_id)
            and not any(a in known_domain_adapters for a in ("native_runtime_orchestrator", "ulvo_agent_execution", "ulvo_observability_tracing", "ulvo_protocol_bridge"))
        )

        if len(known_domain_adapters) <= 1:
            primary_key = known_domain_adapters[0] if known_domain_adapters else "ulvo_cli"
            adapter: Any = adapter_factories[primary_key]()
            if use_session:
                with scoped_ulvo_session(
                    ulvo_bin=self.ulvo_bin,
                    ulvo_env=None,
                    project_root=project.path,
                    evidence_dir=self.evidence_root,
                ):
                    qrun = adapter.execute_plan(
                        project_root=project.path,
                        classification=classification,
                        plan=plan,
                        approved=approved,
                        expected_plan_id=expected_plan_id,
                        project_name=project.name,
                    )
            else:
                qrun = adapter.execute_plan(
                    project_root=project.path,
                    classification=classification,
                    plan=plan,
                    approved=approved,
                    expected_plan_id=expected_plan_id,
                    project_name=project.name,
                )
            return self.run_repo.create(qrun)

        # Multi-domain plan spanning 2+ adapters: execute each adapter on its slice
        # within ONE shared scoped ULVO session while preserving the exact approved plan_id.
        merged_obs = []
        merged_results = []
        primary_run: Optional[QualificationRun] = None
        seen_runtime = False
        session_cm = (
            scoped_ulvo_session(
                ulvo_bin=self.ulvo_bin,
                ulvo_env=None,
                project_root=project.path,
                evidence_dir=self.evidence_root,
            )
            if use_session
            else None
        )
        if session_cm is not None:
            session_cm.__enter__()
        try:
            for idx, adapter_key in enumerate(known_domain_adapters):
                sub_reqs = [
                    r
                    for r in plan.applicable_requirements
                    if r.adapter_type == adapter_key
                    or (r.adapter_type == "ulvo_runtime" and not seen_runtime)
                    or (idx == 0 and r.adapter_type not in adapter_factories and r.adapter_type != "ulvo_runtime")
                ]
                if any(r.adapter_type == "ulvo_runtime" for r in sub_reqs):
                    seen_runtime = True
                sub_plan = plan.model_copy(update={"applicable_requirements": sub_reqs})
                sub_run = adapter_factories[adapter_key]().execute_plan(
                    project_root=project.path,
                    classification=classification,
                    plan=sub_plan,
                    approved=approved,
                    expected_plan_id=expected_plan_id,
                    project_name=project.name,
                )
                if primary_run is None:
                    primary_run = sub_run
                merged_obs.extend(sub_run.observations)
                merged_results.extend(sub_run.results)
        finally:
            if session_cm is not None:
                session_cm.__exit__(None, None, None)

        assert primary_run is not None
        merged_verdict = aggregate_qualification_verdict(merged_results, plan.conflicts)
        combined = primary_run.model_copy(
            update={
                "verdict": merged_verdict,
                "observations": merged_obs,
                "results": merged_results,
            }
        )
        return self.run_repo.create(combined)

    def execute_targeted_subset(
        self,
        project_id: UUID,
        effective_requirement_ids: List[str],
        approved: bool = False,
        timeout_seconds: float = 30.0,
        seed: int = DEFAULT_SEED,
    ) -> QualificationRun:
        """Execute a targeted subset of requirements (with mandatory prerequisites already closed).

        Always records `run_kind='targeted_retest'` and never claims full product qualification.
        """
        project = self.project_service.get_by_id(project_id)
        classification = self.get_classification(project_id)
        full_plan = resolve_qualification_plan(
            self.catalog, classification, project_root=project.path, seed=seed
        )
        eff_set = set(effective_requirement_ids)
        subset_reqs = [r for r in full_plan.applicable_requirements if r.requirement_id in eff_set]
        sub_plan = full_plan.model_copy(update={"applicable_requirements": subset_reqs})

        adapter_factories = {
            "ulvo_cli": lambda: UlvoCliQualificationAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
            ),
            "ulvo_dl_numerical": lambda: UlvoStructuredNumericalAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_dl_model_experiment": lambda: UlvoDlModelExperimentAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_db_relational": lambda: UlvoDbRelationalAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_http_api": lambda: UlvoHttpApiAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_lifecycle": lambda: UlvoLifecycleAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_systems_utility": lambda: UlvoSystemsUtilityAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "native_runtime_orchestrator": lambda: NativeRuntimeOrchestratorAdapter(
                evidence_root=self.evidence_root,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_agent_execution": lambda: MultiDomainQualificationAdapter(
                evidence_root=self.evidence_root,
                adapter_type="ulvo_agent_execution",
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_observability_tracing": lambda: MultiDomainQualificationAdapter(
                evidence_root=self.evidence_root,
                adapter_type="ulvo_observability_tracing",
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
            "ulvo_protocol_bridge": lambda: MultiDomainQualificationAdapter(
                evidence_root=self.evidence_root,
                adapter_type="ulvo_protocol_bridge",
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            ),
        }
        domain_adapters = sorted(
            {r.adapter_type for r in subset_reqs if r.adapter_type != "ulvo_runtime"}
        )
        known_domain_adapters = [a for a in domain_adapters if a in adapter_factories]

        if len(known_domain_adapters) <= 1:
            primary_key = known_domain_adapters[0] if known_domain_adapters else "ulvo_cli"
            qrun = adapter_factories[primary_key]().execute_plan(
                project_root=project.path,
                classification=classification,
                plan=sub_plan,
                approved=approved,
                expected_plan_id=sub_plan.plan_id,
                project_name=project.name,
            )
        else:
            merged_obs = []
            merged_results = []
            primary_run: Optional[QualificationRun] = None
            seen_runtime = False
            for idx, adapter_key in enumerate(known_domain_adapters):
                slice_reqs = [
                    r
                    for r in subset_reqs
                    if r.adapter_type == adapter_key
                    or (r.adapter_type == "ulvo_runtime" and not seen_runtime)
                    or (idx == 0 and r.adapter_type not in adapter_factories and r.adapter_type != "ulvo_runtime")
                ]
                if any(r.adapter_type == "ulvo_runtime" for r in slice_reqs):
                    seen_runtime = True
                slice_plan = sub_plan.model_copy(update={"applicable_requirements": slice_reqs})
                srun = adapter_factories[adapter_key]().execute_plan(
                    project_root=project.path,
                    classification=classification,
                    plan=slice_plan,
                    approved=approved,
                    expected_plan_id=slice_plan.plan_id,
                    project_name=project.name,
                )
                if primary_run is None:
                    primary_run = srun
                merged_obs.extend(srun.observations)
                merged_results.extend(srun.results)
            assert primary_run is not None
            qrun = primary_run.model_copy(
                update={
                    "verdict": aggregate_qualification_verdict(merged_results, sub_plan.conflicts),
                    "observations": merged_obs,
                    "results": merged_results,
                }
            )

        tagged = qrun.model_copy(
            update={
                "run_kind": "targeted_retest",
                "notes": (
                    (qrun.notes + " | " if qrun.notes else "")
                    + "PARTIAL TARGETED RETEST — NOT A FULL QUALIFICATION. Full verification is still required."
                ),
            }
        )
        return self.run_repo.create(tagged)

    # --- Qualification History ---

    def list_runs(self, project_id: Optional[UUID] = None) -> List[QualificationRun]:
        return self.run_repo.list_all(project_id=project_id)

    def get_run(self, run_id: UUID) -> QualificationRun:
        qrun = self.run_repo.get_by_id(run_id)
        if qrun is None:
            raise ValueError(f"Qualification run not found: {run_id}")
        return qrun
