"""SQLite repositories for test definitions, project suites, and test runs."""

import json
import sqlite3
from datetime import datetime
from typing import List, Optional
from uuid import UUID

from ...models.testing import (
    ProjectSuite,
    RunStatus,
    RuntimeIdentity,
    TestDefinition,
    TestItemResult,
    TestItemStatus,
    TestRun,
)
from ..database import Database, QueryError


class TestDefinitionRepository:
    """SQLite repository for reusable TestDefinition entities."""

    def __init__(self, database: Database):
        self.db = database

    def create(self, definition: TestDefinition) -> TestDefinition:
        try:
            conn = self.db.connect()
            conn.execute(
                """INSERT INTO test_definitions
                   (id, name, adapter, target_pattern, description, version, created_at, metadata)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    str(definition.id),
                    definition.name,
                    definition.adapter,
                    definition.target_pattern,
                    definition.description,
                    definition.version,
                    definition.created_at.isoformat(),
                    json.dumps(definition.metadata or {}),
                ),
            )
            conn.commit()
            return definition
        except sqlite3.IntegrityError as e:
            raise QueryError(f"Test definition already exists: {e}")
        except sqlite3.Error as e:
            conn.rollback()
            raise QueryError(f"Failed to create test definition: {e}")

    def get_by_id(self, definition_id: UUID) -> Optional[TestDefinition]:
        try:
            conn = self.db.connect()
            row = conn.execute(
                "SELECT * FROM test_definitions WHERE id = ?",
                (str(definition_id),),
            ).fetchone()
            return self._row_to_definition(row) if row is not None else None
        except sqlite3.Error as e:
            raise QueryError(f"Failed to get test definition: {e}")

    def get_by_name(self, name: str) -> Optional[TestDefinition]:
        try:
            conn = self.db.connect()
            row = conn.execute(
                "SELECT * FROM test_definitions WHERE name = ?",
                (name,),
            ).fetchone()
            return self._row_to_definition(row) if row is not None else None
        except sqlite3.Error as e:
            raise QueryError(f"Failed to get test definition by name: {e}")

    def list_all(self) -> List[TestDefinition]:
        try:
            conn = self.db.connect()
            rows = conn.execute(
                "SELECT * FROM test_definitions ORDER BY created_at DESC"
            ).fetchall()
            return [self._row_to_definition(r) for r in rows]
        except sqlite3.Error as e:
            raise QueryError(f"Failed to list test definitions: {e}")

    @staticmethod
    def _row_to_definition(row: sqlite3.Row) -> TestDefinition:
        return TestDefinition(
            id=UUID(row["id"]),
            name=row["name"],
            adapter=row["adapter"],
            target_pattern=row["target_pattern"],
            description=row["description"],
            version=row["version"],
            created_at=datetime.fromisoformat(row["created_at"]),
            metadata=json.loads(row["metadata"]) if row["metadata"] else {},
        )


class ProjectSuiteRepository:
    """SQLite repository for registered ProjectSuite entities."""

    def __init__(self, database: Database):
        self.db = database

    def create(self, suite: ProjectSuite) -> ProjectSuite:
        try:
            conn = self.db.connect()
            conn.execute(
                """INSERT INTO project_suites
                   (id, project_id, definition_id, name, target_path, approved, created_at, metadata)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    str(suite.id),
                    str(suite.project_id),
                    str(suite.definition_id),
                    suite.name,
                    suite.target_path,
                    1 if suite.approved else 0,
                    suite.created_at.isoformat(),
                    json.dumps(suite.metadata or {}),
                ),
            )
            conn.commit()
            return suite
        except sqlite3.IntegrityError as e:
            raise QueryError(f"Project suite already exists or invalid reference: {e}")
        except sqlite3.Error as e:
            conn.rollback()
            raise QueryError(f"Failed to create project suite: {e}")

    def get_by_id(self, suite_id: UUID) -> Optional[ProjectSuite]:
        try:
            conn = self.db.connect()
            row = conn.execute(
                "SELECT * FROM project_suites WHERE id = ?",
                (str(suite_id),),
            ).fetchone()
            return self._row_to_suite(row) if row is not None else None
        except sqlite3.Error as e:
            raise QueryError(f"Failed to get project suite: {e}")

    def list_all(self, project_id: Optional[UUID] = None) -> List[ProjectSuite]:
        try:
            conn = self.db.connect()
            if project_id is not None:
                rows = conn.execute(
                    "SELECT * FROM project_suites WHERE project_id = ? ORDER BY created_at DESC",
                    (str(project_id),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM project_suites ORDER BY created_at DESC"
                ).fetchall()
            return [self._row_to_suite(r) for r in rows]
        except sqlite3.Error as e:
            raise QueryError(f"Failed to list project suites: {e}")

    @staticmethod
    def _row_to_suite(row: sqlite3.Row) -> ProjectSuite:
        return ProjectSuite(
            id=UUID(row["id"]),
            project_id=UUID(row["project_id"]),
            definition_id=UUID(row["definition_id"]),
            name=row["name"],
            target_path=row["target_path"],
            approved=bool(row["approved"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            metadata=json.loads(row["metadata"]) if row["metadata"] else {},
        )


class TestRunRepository:
    """SQLite repository for persisted TestRun receipts."""

    def __init__(self, database: Database):
        self.db = database

    def create(self, run: TestRun) -> TestRun:
        try:
            conn = self.db.connect()
            conn.execute(
                """INSERT INTO test_runs
                   (id, project_id, suite_id, definition_id, status, exit_code,
                    started_at, finished_at, duration_ms, total, passed, failed,
                    errors, skipped, runtime_identity, items, evidence_dir,
                    stdout_path, stderr_path, junit_xml_path, ulvo_meta, notes)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    str(run.id),
                    str(run.project_id),
                    str(run.suite_id),
                    str(run.definition_id),
                    run.status.value,
                    run.exit_code,
                    run.started_at.isoformat(),
                    run.finished_at.isoformat(),
                    run.duration_ms,
                    run.total,
                    run.passed,
                    run.failed,
                    run.errors,
                    run.skipped,
                    run.runtime_identity.model_dump_json(),
                    json.dumps([item.model_dump(mode="json") for item in run.items]),
                    run.evidence_dir,
                    run.stdout_path,
                    run.stderr_path,
                    run.junit_xml_path,
                    json.dumps(run.ulvo_meta or {}),
                    run.notes,
                ),
            )
            conn.commit()
            return run
        except sqlite3.Error as e:
            conn.rollback()
            raise QueryError(f"Failed to save test run: {e}")

    def get_by_id(self, run_id: UUID) -> Optional[TestRun]:
        try:
            conn = self.db.connect()
            row = conn.execute(
                "SELECT * FROM test_runs WHERE id = ?",
                (str(run_id),),
            ).fetchone()
            return self._row_to_run(row) if row is not None else None
        except sqlite3.Error as e:
            raise QueryError(f"Failed to get test run: {e}")

    def list_all(
        self,
        project_id: Optional[UUID] = None,
        suite_id: Optional[UUID] = None,
    ) -> List[TestRun]:
        try:
            conn = self.db.connect()
            clauses: List[str] = []
            params: List[str] = []
            if project_id is not None:
                clauses.append("project_id = ?")
                params.append(str(project_id))
            if suite_id is not None:
                clauses.append("suite_id = ?")
                params.append(str(suite_id))
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                f"SELECT * FROM test_runs {where} ORDER BY started_at DESC",
                tuple(params),
            ).fetchall()
            return [self._row_to_run(r) for r in rows]
        except sqlite3.Error as e:
            raise QueryError(f"Failed to list test runs: {e}")

    @staticmethod
    def _row_to_run(row: sqlite3.Row) -> TestRun:
        items = [TestItemResult(**i) for i in json.loads(row["items"])]
        xfailed = sum(1 for i in items if i.status == TestItemStatus.XFAILED)
        xpassed = sum(1 for i in items if i.status == TestItemStatus.XPASS)
        return TestRun(
            id=UUID(row["id"]),
            project_id=UUID(row["project_id"]),
            suite_id=UUID(row["suite_id"]),
            definition_id=UUID(row["definition_id"]),
            status=RunStatus(row["status"]),
            exit_code=row["exit_code"],
            started_at=datetime.fromisoformat(row["started_at"]),
            finished_at=datetime.fromisoformat(row["finished_at"]),
            duration_ms=row["duration_ms"],
            total=row["total"],
            passed=row["passed"],
            failed=row["failed"],
            errors=row["errors"],
            skipped=row["skipped"],
            xfailed=xfailed,
            xpassed=xpassed,
            runtime_identity=RuntimeIdentity(**json.loads(row["runtime_identity"])),
            items=items,
            evidence_dir=row["evidence_dir"],
            stdout_path=row["stdout_path"],
            stderr_path=row["stderr_path"],
            junit_xml_path=row["junit_xml_path"],
            ulvo_meta=json.loads(row["ulvo_meta"]) if row["ulvo_meta"] else {},
            notes=row["notes"],
        )
