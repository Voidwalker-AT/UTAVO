"""Discovery service for analyzing projects."""

from pathlib import Path
from typing import List, Optional
from uuid import UUID

from ..discovery.engine import DiscoveryEngine
from ..models.discovery import DiscoverySnapshot
from ..persistence.database import Database
from ..persistence.repositories.discovery_repository import DiscoveryRepository
from .project_service import ProjectService


class DiscoveryService:
    """Service for performing read-only project discovery and storing snapshots."""

    def __init__(
        self,
        database: Database,
        project_service: Optional[ProjectService] = None,
        engine: Optional[DiscoveryEngine] = None,
    ):
        self.db = database
        self.repo = DiscoveryRepository(database)
        self.project_service = project_service
        self.engine = engine or DiscoveryEngine()

    def analyze_project(self, project_id: UUID) -> DiscoverySnapshot:
        if self.project_service is None:
            raise ValueError("Project service not configured")
        project = self.project_service.get_by_id(project_id)
        snapshot = self.engine.analyze_with_project_id(project_id, project.path)
        return self.repo.create(snapshot)

    def analyze_path(
        self,
        path: Path,
        project_id: Optional[UUID] = None,
    ) -> DiscoverySnapshot:
        if not path.exists():
            raise ValueError(f"Path does not exist: {path}")
        if not path.is_dir():
            raise ValueError(f"Path is not a directory: {path}")

        if project_id:
            snapshot = self.engine.analyze_with_project_id(project_id, path)
        else:
            snapshot = self.engine.analyze(path)
        return self.repo.create(snapshot)

    def get_snapshots(self, project_id: UUID) -> List[DiscoverySnapshot]:
        return self.repo.get_by_project(project_id)

    def get_latest_snapshot(self, project_id: UUID) -> Optional[DiscoverySnapshot]:
        return self.repo.get_latest_by_project(project_id)

    def get_snapshot(self, snapshot_id: UUID) -> Optional[DiscoverySnapshot]:
        return self.repo.get_by_id(snapshot_id)

    def delete_snapshots(self, project_id: UUID) -> int:
        return self.repo.delete_by_project(project_id)
