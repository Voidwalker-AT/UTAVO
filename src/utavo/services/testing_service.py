"""Centralized testing service: definitions, project suites, ULVO runs, and run comparisons."""

from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import UUID

from ..execution.ulvo_pytest_adapter import UlvoPytestAdapter
from ..models.testing import (
    ProjectSuite,
    RunComparison,
    TestDefinition,
    TestItemStatus,
    TestRun,
)
from ..persistence.database import Database
from ..persistence.repositories.testing_repository import (
    ProjectSuiteRepository,
    TestDefinitionRepository,
    TestRunRepository,
)
from .project_service import ProjectService


class TestingService:
    """Coordinates test definitions, project suites, execution via ULVO, and run comparisons."""

    __test__ = False

    def __init__(
        self,
        database: Database,
        project_service: Optional[ProjectService] = None,
        evidence_root: Optional[Path] = None,
    ):
        self.db = database
        self.project_service = project_service or ProjectService(database)
        self.def_repo = TestDefinitionRepository(database)
        self.suite_repo = ProjectSuiteRepository(database)
        self.run_repo = TestRunRepository(database)
        if evidence_root is not None:
            self.evidence_root = evidence_root
        elif str(database.db_path) != ":memory:":
            self.evidence_root = database.db_path.parent / "evidence"
        else:
            self.evidence_root = Path.cwd() / ".utavo_evidence"

    # --- Test Definitions ---

    def create_definition(
        self,
        name: str,
        adapter: str = "pytest",
        target_pattern: str = "tests",
        description: Optional[str] = None,
        version: str = "1.0.0",
    ) -> TestDefinition:
        if adapter != "pytest":
            raise ValueError(f"Unsupported adapter '{adapter}'. Currently supported: pytest")
        definition = TestDefinition(
            name=name,
            adapter=adapter,
            target_pattern=target_pattern,
            description=description,
            version=version,
        )
        return self.def_repo.create(definition)

    def list_definitions(self) -> List[TestDefinition]:
        return self.def_repo.list_all()

    def get_definition(self, definition_id: UUID) -> TestDefinition:
        defn = self.def_repo.get_by_id(definition_id)
        if defn is None:
            raise ValueError(f"Test definition not found: {definition_id}")
        return defn

    # --- Project Suites ---

    def register_suite(
        self,
        project_id: UUID,
        definition_id: UUID,
        name: str,
        target_path: Optional[str] = None,
        approved: bool = False,
    ) -> ProjectSuite:
        project = self.project_service.get_by_id(project_id)
        defn = self.get_definition(definition_id)
        rel_target = target_path or defn.target_pattern

        resolved_target = (project.path / rel_target).resolve()
        if not resolved_target.is_relative_to(project.path.resolve()):
            raise ValueError(f"Target path '{rel_target}' escapes project root")

        suite = ProjectSuite(
            project_id=project.id,
            definition_id=defn.id,
            name=name,
            target_path=rel_target,
            approved=approved,
        )
        return self.suite_repo.create(suite)

    def list_suites(self, project_id: Optional[UUID] = None) -> List[ProjectSuite]:
        return self.suite_repo.list_all(project_id=project_id)

    def get_suite(self, suite_id: UUID) -> ProjectSuite:
        suite = self.suite_repo.get_by_id(suite_id)
        if suite is None:
            raise ValueError(f"Project suite not found: {suite_id}")
        return suite

    # --- Execution & Run History ---

    def execute_suite(
        self,
        suite_id: UUID,
        expected_snapshot: Optional[Dict[str, Any]] = None,
        execution_mode: Optional[str] = None,
        python_executable: Optional[str] = None,
    ) -> TestRun:
        suite = self.get_suite(suite_id)
        project = self.project_service.get_by_id(suite.project_id)
        defn = self.get_definition(suite.definition_id)

        if expected_snapshot is not None:
            if (
                suite.target_path != expected_snapshot.get("target_path")
                or not suite.approved
                or suite.approved != expected_snapshot.get("approved")
                or str(suite.definition_id) != str(expected_snapshot.get("definition_id"))
                or defn.adapter != expected_snapshot.get("adapter")
                or defn.version != expected_snapshot.get("definition_version")
            ):
                raise ValueError(
                    f"TOCTOU approval mismatch: suite '{suite.name}' ({suite.id}) "
                    "or its test definition changed after plan approval."
                )
            if (
                expected_snapshot.get("execution_provider") is not None
                and execution_mode is not None
                and execution_mode != "auto"
                and execution_mode != expected_snapshot.get("execution_provider")
            ):
                raise ValueError(
                    f"Approval invalidated: execution provider changed from "
                    f"{expected_snapshot.get('execution_provider')!r} to {execution_mode!r}."
                )

        adapter = UlvoPytestAdapter(
            evidence_root=self.evidence_root,
            execution_mode=execution_mode or "auto",
            python_executable=python_executable,
        )
        run = adapter.execute(project_root=project.path, suite=suite, definition=defn)
        return self.run_repo.create(run)

    def list_runs(
        self,
        project_id: Optional[UUID] = None,
        suite_id: Optional[UUID] = None,
    ) -> List[TestRun]:
        return self.run_repo.list_all(project_id=project_id, suite_id=suite_id)

    def get_run(self, run_id: UUID) -> TestRun:
        run = self.run_repo.get_by_id(run_id)
        if run is None:
            raise ValueError(f"Test run not found: {run_id}")
        return run

    # --- Like-for-Like Run Comparison ---

    def compare_runs(self, baseline_id: UUID, candidate_id: UUID) -> RunComparison:
        baseline = self.get_run(baseline_id)
        candidate = self.get_run(candidate_id)

        warnings: List[str] = []
        if baseline.project_id != candidate.project_id:
            warnings.append("Runs belong to different projects.")
        if baseline.suite_id != candidate.suite_id:
            warnings.append("Runs belong to different suites.")
        if baseline.definition_id != candidate.definition_id:
            warnings.append("Runs used different test definitions.")
        if baseline.status.value in ("blocked", "error") or candidate.status.value in ("blocked", "error"):
            warnings.append(
                f"Non-comparable execution status: baseline={baseline.status.value}, candidate={candidate.status.value}."
            )
        if baseline.status.value == "inconclusive" or candidate.status.value == "inconclusive":
            warnings.append(
                f"Inconclusive run status (0 passed tests): baseline={baseline.status.value}, candidate={candidate.status.value}."
            )
        if baseline.runtime_identity.environment_id != candidate.runtime_identity.environment_id:
            warnings.append("ULVO environment ID changed between runs.")
        if baseline.runtime_identity.specification_hash != candidate.runtime_identity.specification_hash:
            warnings.append("ULVO environment specification hash changed between runs.")
        if baseline.runtime_identity.python_version != candidate.runtime_identity.python_version:
            warnings.append("Python runtime version changed between runs.")
        if baseline.runtime_identity.runner_version != candidate.runtime_identity.runner_version:
            warnings.append("Test runner version changed between runs.")
        if baseline.runtime_identity.working_dir != candidate.runtime_identity.working_dir:
            warnings.append("Working directory / project root changed between runs.")

        base_map: Dict[str, TestItemStatus] = {i.nodeid: i.status for i in baseline.items}
        cand_map: Dict[str, TestItemStatus] = {i.nodeid: i.status for i in candidate.items}

        failing_states = {TestItemStatus.FAILED, TestItemStatus.ERROR}
        regressions: List[str] = []
        fixes: List[str] = []
        unchanged_failures: List[str] = []
        added_tests: List[str] = []
        removed_tests: List[str] = []

        for nodeid, cand_status in sorted(cand_map.items()):
            if nodeid not in base_map:
                added_tests.append(nodeid)
            else:
                base_status = base_map[nodeid]
                if base_status == TestItemStatus.PASSED and cand_status in failing_states:
                    regressions.append(nodeid)
                elif base_status in failing_states and cand_status == TestItemStatus.PASSED:
                    fixes.append(nodeid)
                elif base_status in failing_states and cand_status in failing_states:
                    unchanged_failures.append(nodeid)

        for nodeid in sorted(base_map):
            if nodeid not in cand_map:
                removed_tests.append(nodeid)

        count_deltas = {
            "total": candidate.total - baseline.total,
            "passed": candidate.passed - baseline.passed,
            "failed": candidate.failed - baseline.failed,
            "errors": candidate.errors - baseline.errors,
            "skipped": candidate.skipped - baseline.skipped,
        }
        if baseline.xfailed or candidate.xfailed:
            count_deltas["xfailed"] = candidate.xfailed - baseline.xfailed

        return RunComparison(
            baseline_run_id=baseline.id,
            candidate_run_id=candidate.id,
            comparable=len(warnings) == 0,
            comparability_warnings=warnings,
            baseline_status=baseline.status,
            candidate_status=candidate.status,
            count_deltas=count_deltas,
            regressions=regressions,
            fixes=fixes,
            unchanged_failures=unchanged_failures,
            added_tests=added_tests,
            removed_tests=removed_tests,
        )
