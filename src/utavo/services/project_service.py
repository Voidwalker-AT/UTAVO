"""Project service for managing registered projects."""

from pathlib import Path
from typing import List, Optional
from uuid import UUID

from ..models.project import Project
from ..persistence.database import Database
from ..persistence.repositories.project_repository import ProjectRepository


class ProjectAlreadyExistsError(Exception):
    """Raised when trying to register a project that already exists."""

    def __init__(self, path: Path):
        self.path = path
        super().__init__(f"Project already registered: {path}")


class ProjectNotFoundError(Exception):
    """Raised when a project is not found."""

    def __init__(self, project_id: UUID):
        self.project_id = project_id
        super().__init__(f"Project not found: {project_id}")


class ProjectService:
    """Service for project registration, retrieval, and management."""

    def __init__(self, database: Database):
        self.repo = ProjectRepository(database)

    def register(self, path: Path, name: Optional[str] = None) -> Project:
        if not path.exists():
            raise ValueError(f"Path does not exist: {path}")
        if not path.is_dir():
            raise ValueError(f"Path is not a directory: {path}")

        resolved = path.resolve()
        existing = self.repo.get_by_path(resolved)
        if existing is not None:
            raise ProjectAlreadyExistsError(resolved)

        project = Project(path=resolved, name=name)
        return self.repo.create(project)

    def get_by_id(self, project_id: UUID) -> Project:
        project = self.repo.get_by_id(project_id)
        if project is None:
            raise ProjectNotFoundError(project_id)
        return project

    def get_by_path(self, path: Path) -> Optional[Project]:
        return self.repo.get_by_path(path)

    def list_all(self) -> List[Project]:
        return self.repo.list_all()

    def update(self, project_id: UUID, name: Optional[str] = None) -> Project:
        project = self.get_by_id(project_id)
        if name is not None:
            project.name = name
        return self.repo.update(project)

    def delete(self, project_id: UUID) -> None:
        self.get_by_id(project_id)
        self.repo.delete(project_id)
