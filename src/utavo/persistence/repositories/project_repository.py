"""Project repository for SQLite persistence."""

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import List, Optional
from uuid import UUID

from ...models.project import Project
from ..database import Database, QueryError


class ProjectRepository:
    """Repository for managing Project entities in SQLite."""

    def __init__(self, database: Database):
        self.db = database

    def get_by_id(self, project_id: UUID) -> Optional[Project]:
        try:
            conn = self.db.connect()
            cursor = conn.execute(
                "SELECT * FROM projects WHERE id = ?",
                (str(project_id),),
            )
            row = cursor.fetchone()
            return self._row_to_project(row) if row is not None else None
        except sqlite3.Error as e:
            raise QueryError(f"Failed to get project by ID: {e}")

    def get_by_path(self, path: Path) -> Optional[Project]:
        try:
            normalized_path = str(path.resolve())
            conn = self.db.connect()
            cursor = conn.execute(
                "SELECT * FROM projects WHERE path = ?",
                (normalized_path,),
            )
            row = cursor.fetchone()
            return self._row_to_project(row) if row is not None else None
        except sqlite3.Error as e:
            raise QueryError(f"Failed to get project by path: {e}")

    def list_all(self) -> List[Project]:
        try:
            conn = self.db.connect()
            cursor = conn.execute(
                "SELECT * FROM projects ORDER BY registered_at DESC"
            )
            return [self._row_to_project(row) for row in cursor.fetchall()]
        except sqlite3.Error as e:
            raise QueryError(f"Failed to list projects: {e}")

    def create(self, project: Project) -> Project:
        try:
            conn = self.db.connect()
            now = project.registered_at.isoformat()
            conn.execute(
                """INSERT INTO projects (id, path, name, registered_at, updated_at, metadata)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    str(project.id),
                    str(project.path),
                    project.name,
                    now,
                    now,
                    self._serialize_metadata(project.metadata),
                ),
            )
            conn.commit()
            return project
        except sqlite3.IntegrityError as e:
            raise QueryError(f"Project already exists: {e}")
        except sqlite3.Error as e:
            conn.rollback()
            raise QueryError(f"Failed to create project: {e}")

    def update(self, project: Project) -> Project:
        try:
            conn = self.db.connect()
            now = project.updated_at.isoformat()
            cursor = conn.execute(
                """UPDATE projects
                   SET name = ?, updated_at = ?, metadata = ?
                   WHERE id = ?""",
                (
                    project.name,
                    now,
                    self._serialize_metadata(project.metadata),
                    str(project.id),
                ),
            )
            if cursor.rowcount == 0:
                raise QueryError(f"Project not found: {project.id}")
            conn.commit()
            return project
        except sqlite3.Error as e:
            conn.rollback()
            raise QueryError(f"Failed to update project: {e}")

    def delete(self, project_id: UUID) -> None:
        try:
            conn = self.db.connect()
            cursor = conn.execute(
                "DELETE FROM projects WHERE id = ?",
                (str(project_id),),
            )
            if cursor.rowcount == 0:
                raise QueryError(f"Project not found: {project_id}")
            conn.commit()
        except sqlite3.Error as e:
            conn.rollback()
            raise QueryError(f"Failed to delete project: {e}")

    def _row_to_project(self, row: sqlite3.Row) -> Project:
        metadata = self._deserialize_metadata(row["metadata"]) if row["metadata"] else {}
        return Project(
            id=UUID(row["id"]),
            path=Path(row["path"]),
            name=row["name"],
            registered_at=datetime.fromisoformat(row["registered_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            metadata=metadata,
        )

    @staticmethod
    def _serialize_metadata(metadata: dict) -> str:
        return json.dumps(metadata or {})

    @staticmethod
    def _deserialize_metadata(json_str: str) -> dict:
        try:
            return json.loads(json_str) if json_str else {}
        except (json.JSONDecodeError, TypeError):
            return {}
