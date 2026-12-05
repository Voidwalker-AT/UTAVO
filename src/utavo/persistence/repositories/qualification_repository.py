"""SQLite repositories for product classifications and centralized qualification runs."""

import json
import sqlite3
from datetime import datetime
from typing import List, Optional
from uuid import UUID

from ...models.qualification import (
    ProductClassification,
    QualificationObservation,
    QualificationProvenance,
    QualificationRun,
    QualificationVerdict,
    RequirementResult,
)
from ...models.testing import RuntimeIdentity
from ..database import Database, QueryError


class ProductClassificationRepository:
    """Stores declared domains, categories, capabilities, profiles, and CLI contracts per project."""

    def __init__(self, database: Database):
        self.db = database

    def upsert(self, classification: ProductClassification) -> ProductClassification:
        conn = self.db.connect()
        try:
            conn.execute(
                """
                INSERT INTO project_classifications
                    (project_id, domains, categories, capabilities, profile_ids, contract, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id) DO UPDATE SET
                    domains = excluded.domains,
                    categories = excluded.categories,
                    capabilities = excluded.capabilities,
                    profile_ids = excluded.profile_ids,
                    contract = excluded.contract,
                    updated_at = excluded.updated_at
                """,
                (
                    str(classification.project_id),
                    json.dumps(classification.domains),
                    json.dumps(classification.categories),
                    json.dumps(classification.capabilities),
                    json.dumps(classification.profile_ids),
                    json.dumps(classification.contract),
                    classification.updated_at.isoformat(),
                ),
            )
            return classification
        except sqlite3.Error as e:
            raise QueryError(f"Failed to save product classification: {e}") from e

    def get_by_project_id(self, project_id: UUID) -> Optional[ProductClassification]:
        conn = self.db.connect()
        try:
            row = conn.execute(
                "SELECT * FROM project_classifications WHERE project_id = ?",
                (str(project_id),),
            ).fetchone()
            if not row:
                return None
            return ProductClassification(
                project_id=UUID(row["project_id"]),
                domains=json.loads(row["domains"]),
                categories=json.loads(row["categories"]),
                capabilities=json.loads(row["capabilities"]),
                profile_ids=json.loads(row["profile_ids"]),
                contract=json.loads(row["contract"]),
                updated_at=datetime.fromisoformat(row["updated_at"]),
            )
        except sqlite3.Error as e:
            raise QueryError(f"Failed to load product classification: {e}") from e


class QualificationRunRepository:
    """Stores immutable centralized qualification receipts."""

    def __init__(self, database: Database):
        self.db = database

    def create(self, run: QualificationRun) -> QualificationRun:
        conn = self.db.connect()
        try:
            conn.execute(
                """
                INSERT INTO qualification_runs (
                    id, run_kind, project_id, plan_id, catalog_version, catalog_hash, profile_ids,
                    verdict, approved, started_at, finished_at, duration_ms,
                    runtime_identity, provenance, observations, results, conflicts,
                    evidence_dir, ulvo_meta, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(run.id),
                    run.run_kind,
                    str(run.project_id),
                    run.plan_id,
                    run.catalog_version,
                    run.catalog_hash,
                    json.dumps(run.profile_ids),
                    run.verdict.value,
                    1 if run.approved else 0,
                    run.started_at.isoformat(),
                    run.finished_at.isoformat(),
                    run.duration_ms,
                    run.runtime_identity.model_dump_json(),
                    run.provenance.model_dump_json() if run.provenance else None,
                    json.dumps([o.model_dump(mode="json") for o in run.observations]),
                    json.dumps([r.model_dump(mode="json") for r in run.results]),
                    json.dumps(run.conflicts),
                    run.evidence_dir,
                    json.dumps(run.ulvo_meta),
                    run.notes,
                ),
            )
            return run
        except sqlite3.Error as e:
            raise QueryError(f"Failed to save qualification run: {e}") from e

    def get_by_id(self, run_id: UUID) -> Optional[QualificationRun]:
        conn = self.db.connect()
        try:
            row = conn.execute(
                "SELECT * FROM qualification_runs WHERE id = ?",
                (str(run_id),),
            ).fetchone()
            return self._row_to_run(row) if row else None
        except sqlite3.Error as e:
            raise QueryError(f"Failed to load qualification run: {e}") from e

    def list_all(self, project_id: Optional[UUID] = None) -> List[QualificationRun]:
        conn = self.db.connect()
        try:
            if project_id is not None:
                rows = conn.execute(
                    "SELECT * FROM qualification_runs WHERE project_id = ? ORDER BY started_at DESC",
                    (str(project_id),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM qualification_runs ORDER BY started_at DESC"
                ).fetchall()
            return [self._row_to_run(r) for r in rows]
        except sqlite3.Error as e:
            raise QueryError(f"Failed to list qualification runs: {e}") from e

    @staticmethod
    def _row_to_run(row: sqlite3.Row) -> QualificationRun:
        keys = set(row.keys())
        raw_prov = row["provenance"] if "provenance" in keys else None
        raw_obs = row["observations"] if "observations" in keys else None
        return QualificationRun(
            id=UUID(row["id"]),
            run_kind=row["run_kind"],
            project_id=UUID(row["project_id"]),
            plan_id=row["plan_id"] if "plan_id" in keys else None,
            catalog_version=row["catalog_version"],
            catalog_hash=row["catalog_hash"],
            profile_ids=json.loads(row["profile_ids"]),
            verdict=QualificationVerdict(row["verdict"]),
            approved=bool(row["approved"]),
            started_at=datetime.fromisoformat(row["started_at"]),
            finished_at=datetime.fromisoformat(row["finished_at"]),
            duration_ms=float(row["duration_ms"]),
            runtime_identity=RuntimeIdentity.model_validate_json(row["runtime_identity"]),
            provenance=(
                QualificationProvenance.model_validate_json(raw_prov) if raw_prov else None
            ),
            observations=(
                [QualificationObservation.model_validate(item) for item in json.loads(raw_obs)]
                if raw_obs
                else []
            ),
            results=[RequirementResult.model_validate(item) for item in json.loads(row["results"])],
            conflicts=json.loads(row["conflicts"]),
            evidence_dir=row["evidence_dir"],
            ulvo_meta=json.loads(row["ulvo_meta"]),
            notes=row["notes"],
        )
