"""Additive SQLite repository for consolidated product verification runs."""

import json
import sqlite3
from datetime import datetime
from typing import List, Optional
from uuid import UUID

from ...models.qualification import QualificationVerdict
from ...models.verification import (
    ConsolidatedVerificationRun,
    L4VerificationVerdict,
    OverallVerificationVerdict,
    PartialVerificationVerdict,
    RetestRun,
    VerificationPolicy,
)
from ..database import Database, QueryError


class VerificationRunRepository:
    """Persists immutable consolidated verification receipts linking qualification & L4 runs."""

    def __init__(self, database: Database):
        self.db = database

    def create(self, vrun: ConsolidatedVerificationRun) -> ConsolidatedVerificationRun:
        conn = self.db.connect()
        try:
            conn.execute(
                """
                INSERT INTO verification_runs (
                    id, project_id, project_name, source_identity,
                    consolidated_plan_id, policy, approved, seed,
                    profile_ids, catalog_version, catalog_hash, selected_suite_ids,
                    qualification_verdict, qualification_run_id, capability_verdict,
                    l4_verdict, l4_run_ids, overall_verdict,
                    started_at, finished_at, duration_ms, evidence_refs, notes
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(vrun.id),
                    str(vrun.project_id),
                    vrun.project_name,
                    json.dumps(vrun.source_identity),
                    vrun.consolidated_plan_id,
                    vrun.policy.value,
                    1 if vrun.approved else 0,
                    int(vrun.seed),
                    json.dumps(vrun.profile_ids),
                    vrun.catalog_version,
                    vrun.catalog_hash,
                    json.dumps(vrun.selected_suite_ids),
                    vrun.qualification_verdict.value,
                    str(vrun.qualification_run_id) if vrun.qualification_run_id else None,
                    vrun.capability_verdict,
                    vrun.l4_verdict.value,
                    json.dumps(vrun.l4_run_ids),
                    vrun.overall_verdict.value,
                    vrun.started_at.isoformat(),
                    vrun.finished_at.isoformat(),
                    float(vrun.duration_ms),
                    json.dumps(vrun.evidence_refs),
                    vrun.notes,
                ),
            )
            return vrun
        except sqlite3.Error as e:
            raise QueryError(f"Failed to persist verification run: {e}") from e

    def _row_to_model(self, row: sqlite3.Row) -> ConsolidatedVerificationRun:
        return ConsolidatedVerificationRun(
            id=UUID(row["id"]),
            project_id=UUID(row["project_id"]),
            project_name=row["project_name"],
            source_identity=json.loads(row["source_identity"]),
            consolidated_plan_id=row["consolidated_plan_id"],
            policy=VerificationPolicy(row["policy"]),
            approved=bool(row["approved"]),
            seed=int(row["seed"]),
            profile_ids=json.loads(row["profile_ids"]),
            catalog_version=row["catalog_version"],
            catalog_hash=row["catalog_hash"],
            selected_suite_ids=json.loads(row["selected_suite_ids"]),
            qualification_verdict=QualificationVerdict(row["qualification_verdict"]),
            qualification_run_id=UUID(row["qualification_run_id"]) if row["qualification_run_id"] else None,
            capability_verdict=row["capability_verdict"],
            l4_verdict=L4VerificationVerdict(row["l4_verdict"]),
            l4_run_ids=json.loads(row["l4_run_ids"]),
            overall_verdict=OverallVerificationVerdict(row["overall_verdict"]),
            started_at=datetime.fromisoformat(row["started_at"]),
            finished_at=datetime.fromisoformat(row["finished_at"]),
            duration_ms=float(row["duration_ms"]),
            evidence_refs=json.loads(row["evidence_refs"]),
            notes=row["notes"],
        )

    def get_by_id(self, run_id: UUID) -> Optional[ConsolidatedVerificationRun]:
        conn = self.db.connect()
        try:
            row = conn.execute(
                "SELECT * FROM verification_runs WHERE id = ?",
                (str(run_id),),
            ).fetchone()
            return self._row_to_model(row) if row else None
        except sqlite3.Error as e:
            raise QueryError(f"Failed to load verification run: {e}") from e

    def list_all(self, project_id: Optional[UUID] = None) -> List[ConsolidatedVerificationRun]:
        conn = self.db.connect()
        try:
            if project_id is not None:
                rows = conn.execute(
                    "SELECT * FROM verification_runs WHERE project_id = ? ORDER BY started_at DESC",
                    (str(project_id),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM verification_runs ORDER BY started_at DESC"
                ).fetchall()
            return [self._row_to_model(r) for r in rows]
        except sqlite3.Error as e:
            raise QueryError(f"Failed to list verification runs: {e}") from e


class RetestRunRepository:
    """Persists immutable targeted partial retest receipts (kept distinct from full verification runs)."""

    def __init__(self, database: Database):
        self.db = database

    def create(self, rrun: RetestRun) -> RetestRun:
        conn = self.db.connect()
        try:
            conn.execute(
                """
                INSERT INTO retest_runs (
                    id, project_id, project_name, source_verification_run_id,
                    retest_plan_id, source_identity, policy, approved, seed,
                    catalog_version, catalog_hash, profile_ids,
                    tested_requirement_ids, prerequisite_closure_ids, untested_requirement_ids,
                    selected_suite_ids, qualification_run_id, l4_run_ids,
                    partial_verdict, full_verification_required,
                    started_at, finished_at, duration_ms, evidence_refs, notes
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(rrun.id),
                    str(rrun.project_id),
                    rrun.project_name,
                    str(rrun.source_verification_run_id) if rrun.source_verification_run_id else None,
                    rrun.retest_plan_id,
                    json.dumps(rrun.source_identity),
                    rrun.policy.value,
                    1 if rrun.approved else 0,
                    int(rrun.seed),
                    rrun.catalog_version,
                    rrun.catalog_hash,
                    json.dumps(rrun.profile_ids),
                    json.dumps(rrun.tested_requirement_ids),
                    json.dumps(rrun.prerequisite_closure_ids),
                    json.dumps(rrun.untested_requirement_ids),
                    json.dumps(rrun.selected_suite_ids),
                    str(rrun.qualification_run_id) if rrun.qualification_run_id else None,
                    json.dumps(rrun.l4_run_ids),
                    rrun.partial_verdict.value,
                    1 if rrun.full_verification_required else 0,
                    rrun.started_at.isoformat(),
                    rrun.finished_at.isoformat(),
                    float(rrun.duration_ms),
                    json.dumps(rrun.evidence_refs),
                    rrun.notes,
                ),
            )
            return rrun
        except sqlite3.Error as e:
            raise QueryError(f"Failed to persist retest run: {e}") from e

    def _row_to_model(self, row: sqlite3.Row) -> RetestRun:
        return RetestRun(
            id=UUID(row["id"]),
            project_id=UUID(row["project_id"]),
            project_name=row["project_name"],
            source_verification_run_id=(
                UUID(row["source_verification_run_id"]) if row["source_verification_run_id"] else None
            ),
            retest_plan_id=row["retest_plan_id"],
            source_identity=json.loads(row["source_identity"]),
            policy=VerificationPolicy(row["policy"]),
            approved=bool(row["approved"]),
            seed=int(row["seed"]),
            catalog_version=row["catalog_version"],
            catalog_hash=row["catalog_hash"],
            profile_ids=json.loads(row["profile_ids"]),
            tested_requirement_ids=json.loads(row["tested_requirement_ids"]),
            prerequisite_closure_ids=json.loads(row["prerequisite_closure_ids"]),
            untested_requirement_ids=json.loads(row["untested_requirement_ids"]),
            selected_suite_ids=json.loads(row["selected_suite_ids"]),
            qualification_run_id=UUID(row["qualification_run_id"]) if row["qualification_run_id"] else None,
            l4_run_ids=json.loads(row["l4_run_ids"]),
            partial_verdict=PartialVerificationVerdict(row["partial_verdict"]),
            full_verification_required=bool(row["full_verification_required"]),
            started_at=datetime.fromisoformat(row["started_at"]),
            finished_at=datetime.fromisoformat(row["finished_at"]),
            duration_ms=float(row["duration_ms"]),
            evidence_refs=json.loads(row["evidence_refs"]),
            notes=row["notes"],
        )

    def get_by_id(self, run_id: UUID) -> Optional[RetestRun]:
        conn = self.db.connect()
        try:
            row = conn.execute(
                "SELECT * FROM retest_runs WHERE id = ?",
                (str(run_id),),
            ).fetchone()
            return self._row_to_model(row) if row else None
        except sqlite3.Error as e:
            raise QueryError(f"Failed to load retest run: {e}") from e

    def list_all(self, project_id: Optional[UUID] = None) -> List[RetestRun]:
        conn = self.db.connect()
        try:
            if project_id is not None:
                rows = conn.execute(
                    "SELECT * FROM retest_runs WHERE project_id = ? ORDER BY started_at DESC",
                    (str(project_id),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM retest_runs ORDER BY started_at DESC"
                ).fetchall()
            return [self._row_to_model(r) for r in rows]
        except sqlite3.Error as e:
            raise QueryError(f"Failed to list retest runs: {e}") from e
