"""Discovery repository for SQLite persistence."""

import json
import sqlite3
from datetime import datetime
from typing import List, Optional
from uuid import UUID

from ...models.discovery import (
    DetectionFinding,
    DiscoverySnapshot,
    DiscoveryStats,
    DiscoveryWarning,
    ScannerConfig,
)
from ..database import Database, QueryError


class DiscoveryRepository:
    """Repository for managing DiscoverySnapshot entities in SQLite."""

    def __init__(self, database: Database):
        self.db = database

    def get_by_id(self, snapshot_id: UUID) -> Optional[DiscoverySnapshot]:
        try:
            conn = self.db.connect()
            cursor = conn.execute(
                "SELECT * FROM discovery_snapshots WHERE id = ?",
                (str(snapshot_id),),
            )
            row = cursor.fetchone()
            return self._row_to_snapshot(row) if row is not None else None
        except sqlite3.Error as e:
            raise QueryError(f"Failed to get snapshot by ID: {e}")

    def get_by_project(self, project_id: UUID) -> List[DiscoverySnapshot]:
        try:
            conn = self.db.connect()
            cursor = conn.execute(
                "SELECT * FROM discovery_snapshots WHERE project_id = ? ORDER BY created_at DESC",
                (str(project_id),),
            )
            return [self._row_to_snapshot(row) for row in cursor.fetchall()]
        except sqlite3.Error as e:
            raise QueryError(f"Failed to get snapshots by project: {e}")

    def get_latest_by_project(self, project_id: UUID) -> Optional[DiscoverySnapshot]:
        try:
            conn = self.db.connect()
            cursor = conn.execute(
                "SELECT * FROM discovery_snapshots WHERE project_id = ? ORDER BY created_at DESC LIMIT 1",
                (str(project_id),),
            )
            row = cursor.fetchone()
            return self._row_to_snapshot(row) if row is not None else None
        except sqlite3.Error as e:
            raise QueryError(f"Failed to get latest snapshot: {e}")

    def create(self, snapshot: DiscoverySnapshot) -> DiscoverySnapshot:
        try:
            conn = self.db.connect()
            conn.execute(
                """INSERT INTO discovery_snapshots
                   (id, project_id, created_at, scanner_config, findings, warnings, stats, incomplete)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    str(snapshot.id),
                    str(snapshot.project_id),
                    snapshot.created_at.isoformat(),
                    snapshot.scanner_config.model_dump_json(),
                    self._serialize_findings(snapshot.findings),
                    self._serialize_warnings(snapshot.warnings),
                    snapshot.stats.model_dump_json(),
                    1 if snapshot.incomplete else 0,
                ),
            )
            conn.commit()
            return snapshot
        except sqlite3.Error as e:
            conn.rollback()
            raise QueryError(f"Failed to create snapshot: {e}")

    def delete(self, snapshot_id: UUID) -> None:
        try:
            conn = self.db.connect()
            cursor = conn.execute(
                "DELETE FROM discovery_snapshots WHERE id = ?",
                (str(snapshot_id),),
            )
            if cursor.rowcount == 0:
                raise QueryError(f"Snapshot not found: {snapshot_id}")
            conn.commit()
        except sqlite3.Error as e:
            conn.rollback()
            raise QueryError(f"Failed to delete snapshot: {e}")

    def delete_by_project(self, project_id: UUID) -> int:
        try:
            conn = self.db.connect()
            cursor = conn.execute(
                "DELETE FROM discovery_snapshots WHERE project_id = ?",
                (str(project_id),),
            )
            count = cursor.rowcount
            conn.commit()
            return count
        except sqlite3.Error as e:
            conn.rollback()
            raise QueryError(f"Failed to delete snapshots by project: {e}")

    def _row_to_snapshot(self, row: sqlite3.Row) -> DiscoverySnapshot:
        return DiscoverySnapshot(
            id=UUID(row["id"]),
            project_id=UUID(row["project_id"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            scanner_config=ScannerConfig(**json.loads(row["scanner_config"])),
            findings=[DetectionFinding(**item) for item in json.loads(row["findings"])],
            warnings=[DiscoveryWarning(**item) for item in json.loads(row["warnings"])],
            stats=DiscoveryStats(**json.loads(row["stats"])),
            incomplete=bool(row["incomplete"]),
        )

    @staticmethod
    def _serialize_findings(findings: List[DetectionFinding]) -> str:
        return json.dumps([f.model_dump(mode="json") for f in findings])

    @staticmethod
    def _serialize_warnings(warnings: List[DiscoveryWarning]) -> str:
        return json.dumps([w.model_dump(mode="json") for w in warnings])
