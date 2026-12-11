"""Domain models for centralized test definitions, suites, runs, and comparisons."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


class RunStatus(str, Enum):
    """Distinct execution verdicts. Only PASSED is green."""

    PASSED = "passed"
    FAILED = "failed"
    INCONCLUSIVE = "inconclusive"
    NO_TESTS = "no_tests"
    ERROR = "error"
    BLOCKED = "blocked"


class TestItemStatus(str, Enum):
    """Per-test-case verdict parsed from runner evidence."""

    __test__ = False

    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    SKIPPED = "skipped"
    XFAILED = "xfailed"
    XPASS = "xpass"


class TestDefinition(BaseModel):
    """Reusable test definition (inspired by Testkube workflow templates)."""

    id: UUID = Field(default_factory=uuid4)
    name: str
    adapter: str = "pytest"
    target_pattern: str = "tests"
    description: Optional[str] = None
    version: str = "1.0.0"
    created_at: datetime = Field(default_factory=datetime.now)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ProjectSuite(BaseModel):
    """Project-specific test suite binding a project to a reusable definition."""

    id: UUID = Field(default_factory=uuid4)
    project_id: UUID
    definition_id: UUID
    name: str
    target_path: str
    approved: bool = False
    created_at: datetime = Field(default_factory=datetime.now)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class RuntimeIdentity(BaseModel):
    """Captured execution runtime and runner identity for a test run (native or ULVO)."""

    provider: str = "ulvo"
    environment_ownership: Optional[str] = None
    ulvo_version: Optional[str] = None
    environment_id: Optional[str] = None
    environment_path: Optional[str] = None
    python_executable: Optional[str] = None
    python_version: Optional[str] = None
    specification_hash: Optional[str] = None
    runner_name: str = "pytest"
    runner_version: Optional[str] = None
    working_dir: Optional[str] = None


class TestItemResult(BaseModel):
    """Individual test item result (inspired by ReportPortal test items)."""

    nodeid: str
    classname: str = ""
    name: str
    status: TestItemStatus
    duration_ms: float = 0.0
    message: Optional[str] = None
    traceback: Optional[str] = None


class TestRun(BaseModel):
    """Immutable run receipt with separate verdict, runtime identity, and evidence paths."""

    id: UUID = Field(default_factory=uuid4)
    project_id: UUID
    suite_id: UUID
    definition_id: UUID
    status: RunStatus
    exit_code: Optional[int] = None
    started_at: datetime = Field(default_factory=datetime.now)
    finished_at: datetime = Field(default_factory=datetime.now)
    duration_ms: float = 0.0
    total: int = 0
    passed: int = 0
    failed: int = 0
    errors: int = 0
    skipped: int = 0
    xfailed: int = 0
    xpassed: int = 0
    runtime_identity: RuntimeIdentity = Field(default_factory=RuntimeIdentity)
    items: List[TestItemResult] = Field(default_factory=list)
    evidence_dir: Optional[str] = None
    stdout_path: Optional[str] = None
    stderr_path: Optional[str] = None
    junit_xml_path: Optional[str] = None
    ulvo_meta: Dict[str, Any] = Field(default_factory=dict)
    notes: Optional[str] = None

    @property
    def is_green(self) -> bool:
        return (
            self.status == RunStatus.PASSED
            and (self.passed > 0 or self.xpassed > 0)
            and self.failed == 0
            and self.errors == 0
        )


class RunComparison(BaseModel):
    """Like-for-like comparison between two saved runs."""

    baseline_run_id: UUID
    candidate_run_id: UUID
    comparable: bool
    comparability_warnings: List[str] = Field(default_factory=list)
    baseline_status: RunStatus
    candidate_status: RunStatus
    count_deltas: Dict[str, int] = Field(default_factory=dict)
    regressions: List[str] = Field(default_factory=list)
    fixes: List[str] = Field(default_factory=list)
    unchanged_failures: List[str] = Field(default_factory=list)
    added_tests: List[str] = Field(default_factory=list)
    removed_tests: List[str] = Field(default_factory=list)
