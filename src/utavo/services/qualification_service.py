"""Centralized qualification service coordinating catalog, classifications, plans, and ULVO execution."""

from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import UUID

from ..catalog.loader import CentralCatalog, load_default_catalog
from ..catalog.resolver import resolve_qualification_plan
from ..execution.dl_numerical_reference import DEFAULT_SEED
from ..execution.ulvo_cli_adapter import UlvoCliQualificationAdapter
from ..execution.ulvo_dl_numerical_adapter import UlvoStructuredNumericalAdapter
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

    def resolve_plan(self, project_id: UUID, seed: int = DEFAULT_SEED) -> QualificationPlan:
        project = self.project_service.get_by_id(project_id)
        classification = self.get_classification(project_id)
        return resolve_qualification_plan(
            self.catalog, classification, project_root=project.path, seed=seed
        )

    def execute_qualification(
        self,
        project_id: UUID,
        approved: bool = False,
        expected_plan_id: Optional[str] = None,
        timeout_seconds: float = 30.0,
        seed: int = DEFAULT_SEED,
    ) -> QualificationRun:
        project = self.project_service.get_by_id(project_id)
        classification = self.get_classification(project_id)
        plan = resolve_qualification_plan(
            self.catalog, classification, project_root=project.path, seed=seed
        )

        adapter_types = {r.adapter_type for r in plan.applicable_requirements}
        if "ulvo_dl_numerical" in adapter_types:
            adapter: Any = UlvoStructuredNumericalAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
                seed=seed,
            )
        else:
            adapter = UlvoCliQualificationAdapter(
                evidence_root=self.evidence_root,
                ulvo_bin=self.ulvo_bin,
                timeout_seconds=timeout_seconds,
            )
        qrun = adapter.execute_plan(
            project_root=project.path,
            classification=classification,
            plan=plan,
            approved=approved,
            expected_plan_id=expected_plan_id,
            project_name=project.name,
        )
        return self.run_repo.create(qrun)

    # --- Qualification History ---

    def list_runs(self, project_id: Optional[UUID] = None) -> List[QualificationRun]:
        return self.run_repo.list_all(project_id=project_id)

    def get_run(self, run_id: UUID) -> QualificationRun:
        qrun = self.run_repo.get_by_id(run_id)
        if qrun is None:
            raise ValueError(f"Qualification run not found: {run_id}")
        return qrun
