"""Database connection, legacy DB preservation, and schema initialization for UTAVO."""

import os
import sqlite3
import sys
from pathlib import Path
from typing import Optional


class DatabaseError(Exception):
    """Base class for database errors."""


class ConnectionError(DatabaseError):
    """Failed to connect to database."""


class QueryError(DatabaseError):
    """Failed to execute query."""


class ConstraintError(DatabaseError):
    """Database constraint violation."""


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    name TEXT,
    registered_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    metadata TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS discovery_snapshots (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    scanner_config TEXT NOT NULL,
    findings TEXT NOT NULL,
    warnings TEXT NOT NULL,
    stats TEXT NOT NULL,
    incomplete INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS test_definitions (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    adapter TEXT NOT NULL,
    target_pattern TEXT NOT NULL,
    description TEXT,
    version TEXT NOT NULL DEFAULT '1.0.0',
    created_at TEXT NOT NULL,
    metadata TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS project_suites (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    definition_id TEXT NOT NULL,
    name TEXT NOT NULL,
    target_path TEXT NOT NULL,
    approved INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    metadata TEXT NOT NULL DEFAULT '{}',
    UNIQUE (project_id, name),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (definition_id) REFERENCES test_definitions(id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS test_runs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    suite_id TEXT NOT NULL,
    definition_id TEXT NOT NULL,
    status TEXT NOT NULL,
    exit_code INTEGER,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    duration_ms REAL NOT NULL DEFAULT 0.0,
    total INTEGER NOT NULL DEFAULT 0,
    passed INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    skipped INTEGER NOT NULL DEFAULT 0,
    runtime_identity TEXT NOT NULL,
    items TEXT NOT NULL DEFAULT '[]',
    evidence_dir TEXT,
    stdout_path TEXT,
    stderr_path TEXT,
    junit_xml_path TEXT,
    ulvo_meta TEXT NOT NULL DEFAULT '{}',
    notes TEXT,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (suite_id) REFERENCES project_suites(id) ON DELETE CASCADE,
    FOREIGN KEY (definition_id) REFERENCES test_definitions(id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS project_classifications (
    project_id TEXT PRIMARY KEY,
    domains TEXT NOT NULL DEFAULT '[]',
    categories TEXT NOT NULL DEFAULT '[]',
    capabilities TEXT NOT NULL DEFAULT '[]',
    profile_ids TEXT NOT NULL DEFAULT '[]',
    contract TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS qualification_runs (
    id TEXT PRIMARY KEY,
    run_kind TEXT NOT NULL DEFAULT 'qualification',
    project_id TEXT NOT NULL,
    plan_id TEXT,
    catalog_version TEXT NOT NULL,
    catalog_hash TEXT NOT NULL,
    profile_ids TEXT NOT NULL DEFAULT '[]',
    verdict TEXT NOT NULL,
    approved INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    duration_ms REAL NOT NULL DEFAULT 0.0,
    runtime_identity TEXT NOT NULL,
    provenance TEXT,
    observations TEXT NOT NULL DEFAULT '[]',
    results TEXT NOT NULL DEFAULT '[]',
    conflicts TEXT NOT NULL DEFAULT '[]',
    evidence_dir TEXT,
    ulvo_meta TEXT NOT NULL DEFAULT '{}',
    notes TEXT,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS verification_runs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    project_name TEXT,
    source_identity TEXT NOT NULL DEFAULT '{}',
    consolidated_plan_id TEXT NOT NULL,
    policy TEXT NOT NULL DEFAULT 'qualification_first',
    approved INTEGER NOT NULL DEFAULT 0,
    seed INTEGER NOT NULL DEFAULT 20260412,
    profile_ids TEXT NOT NULL DEFAULT '[]',
    catalog_version TEXT NOT NULL DEFAULT '',
    catalog_hash TEXT NOT NULL DEFAULT '',
    selected_suite_ids TEXT NOT NULL DEFAULT '[]',
    qualification_verdict TEXT NOT NULL,
    qualification_run_id TEXT,
    capability_verdict TEXT NOT NULL DEFAULT 'not_applicable',
    l4_verdict TEXT NOT NULL DEFAULT 'none_selected',
    l4_run_ids TEXT NOT NULL DEFAULT '[]',
    overall_verdict TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    duration_ms REAL NOT NULL DEFAULT 0.0,
    evidence_refs TEXT NOT NULL DEFAULT '{}',
    notes TEXT,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS retest_runs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    project_name TEXT,
    source_verification_run_id TEXT,
    retest_plan_id TEXT NOT NULL,
    source_identity TEXT NOT NULL DEFAULT '{}',
    policy TEXT NOT NULL DEFAULT 'qualification_first',
    approved INTEGER NOT NULL DEFAULT 0,
    seed INTEGER NOT NULL DEFAULT 20260412,
    catalog_version TEXT NOT NULL DEFAULT '',
    catalog_hash TEXT NOT NULL DEFAULT '',
    profile_ids TEXT NOT NULL DEFAULT '[]',
    tested_requirement_ids TEXT NOT NULL DEFAULT '[]',
    prerequisite_closure_ids TEXT NOT NULL DEFAULT '[]',
    untested_requirement_ids TEXT NOT NULL DEFAULT '[]',
    selected_suite_ids TEXT NOT NULL DEFAULT '[]',
    qualification_run_id TEXT,
    l4_run_ids TEXT NOT NULL DEFAULT '[]',
    partial_verdict TEXT NOT NULL,
    full_verification_required INTEGER NOT NULL DEFAULT 1,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    duration_ms REAL NOT NULL DEFAULT 0.0,
    evidence_refs TEXT NOT NULL DEFAULT '{}',
    notes TEXT,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS architecture_revisions (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    revision_number INTEGER NOT NULL,
    origin TEXT NOT NULL,
    architecture_hash TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS custom_tests (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '1.0.0',
    spec_hash TEXT NOT NULL,
    approval_state TEXT NOT NULL DEFAULT 'draft',
    approval_binding_hash TEXT,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (project_id, name),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS automation_policies (
    project_id TEXT PRIMARY KEY,
    preset TEXT NOT NULL,
    policy_hash TEXT NOT NULL,
    payload TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS automation_decisions (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    action TEXT NOT NULL,
    origin TEXT NOT NULL,
    allowed INTEGER NOT NULL,
    requires_approval INTEGER NOT NULL,
    reason TEXT NOT NULL,
    policy_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS workbench_runs (
    run_id TEXT PRIMARY KEY,
    run_kind TEXT NOT NULL,
    project_id TEXT NOT NULL,
    source_identity TEXT,
    architecture_revision_id TEXT,
    test_id TEXT,
    approval_binding_hash TEXT,
    plan_hash TEXT,
    scope_kind TEXT,
    runtime_identity TEXT,
    verdict TEXT NOT NULL,
    cleanup_outcome TEXT,
    duration_ms REAL NOT NULL DEFAULT 0.0,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dogfood_scenarios (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    project_id TEXT,
    module_id TEXT,
    target_product TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    interaction_provider TEXT NOT NULL,
    runtime_provider TEXT NOT NULL DEFAULT 'native',
    authority_level TEXT NOT NULL DEFAULT 'READ_ONLY',
    scenario_hash TEXT NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1,
    source_origin TEXT NOT NULL DEFAULT 'manual',
    scenario_json TEXT NOT NULL,
    stored_path TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dogfood_approvals (
    approval_id TEXT PRIMARY KEY,
    scenario_id TEXT NOT NULL,
    scenario_hash TEXT NOT NULL,
    target_fingerprint TEXT NOT NULL,
    provider_fingerprint TEXT NOT NULL,
    authority_level TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    approved_at TEXT NOT NULL,
    approval_binding TEXT NOT NULL,
    valid INTEGER NOT NULL DEFAULT 1,
    notes TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (scenario_id) REFERENCES dogfood_scenarios(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dogfood_runs (
    run_id TEXT PRIMARY KEY,
    scenario_id TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    scenario_hash TEXT NOT NULL,
    project_id TEXT,
    module_id TEXT,
    target_product TEXT NOT NULL,
    target_version TEXT,
    interaction_provider TEXT NOT NULL,
    runtime_provider TEXT NOT NULL DEFAULT 'native',
    verdict TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    duration_ms REAL NOT NULL DEFAULT 0.0,
    evidence_dir TEXT,
    cleanup_succeeded INTEGER NOT NULL DEFAULT 1,
    cancelled INTEGER NOT NULL DEFAULT 0,
    run_json TEXT NOT NULL
);
"""

INDEXES_SQL = """
CREATE INDEX IF NOT EXISTS idx_projects_path ON projects(path);
CREATE INDEX IF NOT EXISTS idx_discovery_snapshots_project_id ON discovery_snapshots(project_id);
CREATE INDEX IF NOT EXISTS idx_discovery_snapshots_created_at ON discovery_snapshots(created_at);
CREATE INDEX IF NOT EXISTS idx_project_suites_project_id ON project_suites(project_id);
CREATE INDEX IF NOT EXISTS idx_test_runs_suite_id ON test_runs(suite_id);
CREATE INDEX IF NOT EXISTS idx_test_runs_project_id ON test_runs(project_id);
CREATE INDEX IF NOT EXISTS idx_test_runs_started_at ON test_runs(started_at);
CREATE INDEX IF NOT EXISTS idx_qualification_runs_project_id ON qualification_runs(project_id);
CREATE INDEX IF NOT EXISTS idx_workbench_runs_project_created ON workbench_runs(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_qualification_runs_started_at ON qualification_runs(started_at);
CREATE INDEX IF NOT EXISTS idx_verification_runs_project_id ON verification_runs(project_id);
CREATE INDEX IF NOT EXISTS idx_verification_runs_started_at ON verification_runs(started_at);
CREATE INDEX IF NOT EXISTS idx_retest_runs_project_id ON retest_runs(project_id);
CREATE INDEX IF NOT EXISTS idx_retest_runs_started_at ON retest_runs(started_at);
CREATE INDEX IF NOT EXISTS idx_arch_rev_project_id ON architecture_revisions(project_id);
CREATE INDEX IF NOT EXISTS idx_custom_tests_project_id ON custom_tests(project_id);
CREATE INDEX IF NOT EXISTS idx_auto_decisions_project_id ON automation_decisions(project_id);
CREATE INDEX IF NOT EXISTS idx_dogfood_scenarios_project_id ON dogfood_scenarios(project_id);
CREATE INDEX IF NOT EXISTS idx_dogfood_approvals_scenario_id ON dogfood_approvals(scenario_id);
CREATE INDEX IF NOT EXISTS idx_dogfood_runs_scenario_id ON dogfood_runs(scenario_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_dogfood_runs_project_id ON dogfood_runs(project_id, started_at DESC);
"""


def get_legacy_db_path() -> Path:
    """Return the historical ProofStack default database path."""
    if sys.platform == "win32":
        local_app_data = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        return local_app_data / "ProofStack" / "proofstack.db"
    elif sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "ProofStack" / "proofstack.db"
    return Path.home() / ".local" / "share" / "proofstack" / "proofstack.db"


def get_new_default_db_path() -> Path:
    """Return the primary UTAVO default database path."""
    if sys.platform == "win32":
        local_app_data = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        return local_app_data / "UTAVO" / "utavo.db"
    elif sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "UTAVO" / "utavo.db"
    return Path.home() / ".local" / "share" / "utavo" / "utavo.db"


def get_default_db_path() -> Path:
    """Resolve the default database path without silently abandoning legacy data.

    Precedence:
    1. New UTAVO DB if it already exists.
    2. Legacy ProofStack DB if it already exists (preserved in place).
    3. New UTAVO DB path (parent directory created on demand).
    """
    new_path = get_new_default_db_path()
    if new_path.exists():
        return new_path

    legacy_path = get_legacy_db_path()
    if legacy_path.exists():
        return legacy_path

    new_path.parent.mkdir(parents=True, exist_ok=True)
    return new_path


def get_db_path_from_env() -> Optional[Path]:
    """Get database path from UTAVO_DB_PATH, UTAVO_HOME, or legacy PROOFSTACK_DB_PATH."""
    db_path_str = os.environ.get("UTAVO_DB_PATH") or os.environ.get("PROOFSTACK_DB_PATH")
    if db_path_str:
        return Path(db_path_str)
    utavo_home = os.environ.get("UTAVO_HOME")
    if utavo_home:
        return Path(utavo_home) / "utavo.db"
    return None


class Database:
    """SQLite database connection manager for UTAVO."""

    def __init__(self, db_path: Optional[Path] = None):
        if db_path is None:
            env_path = get_db_path_from_env()
            if env_path is not None:
                db_path = env_path
            else:
                if os.environ.get("UTAVO_DISALLOW_DEFAULT_DB", "").strip().lower() in {"1", "true", "yes"}:
                    raise RuntimeError(
                        "Default production database resolution is blocked by UTAVO_DISALLOW_DEFAULT_DB; "
                        "pass db_path explicitly or set UTAVO_DB_PATH / UTAVO_HOME."
                    )
                db_path = get_default_db_path()

        self.db_path = Path(db_path) if not isinstance(db_path, Path) else db_path
        self._connection: Optional[sqlite3.Connection] = None
        self._initialized = False

    def connect(self) -> sqlite3.Connection:
        """Get or create a SQLite database connection."""
        if self._connection is None:
            try:
                if str(self.db_path) != ":memory:":
                    self.db_path.parent.mkdir(parents=True, exist_ok=True)

                self._connection = sqlite3.connect(
                    str(self.db_path),
                    isolation_level=None,
                    timeout=30.0,
                )
                if str(self.db_path) != ":memory:":
                    self._connection.execute("PRAGMA journal_mode=WAL")
                self._connection.execute("PRAGMA foreign_keys=ON")
                self._connection.row_factory = sqlite3.Row

                if not self._initialized:
                    self._initialize_schema()
                    self._initialized = True
            except sqlite3.Error as e:
                raise ConnectionError(f"Failed to connect to database: {e}")

        return self._connection

    def _initialize_schema(self) -> None:
        conn = self._connection
        if conn is None:
            raise ConnectionError("Database connection not established")
        try:
            conn.executescript(SCHEMA_SQL)
            self._apply_additive_migrations(conn)
            conn.executescript(INDEXES_SQL)
            conn.commit()
        except sqlite3.Error as e:
            raise QueryError(f"Failed to initialize schema: {e}")

    @staticmethod
    def _apply_additive_migrations(conn: sqlite3.Connection) -> None:
        """Apply idempotent additive column migrations for pre-Phase-1B databases."""
        existing_cols = {
            row[1]
            for row in conn.execute("PRAGMA table_info(qualification_runs)").fetchall()
        }
        additive_columns = (
            ("plan_id", "TEXT"),
            ("provenance", "TEXT"),
            ("observations", "TEXT NOT NULL DEFAULT '[]'"),
        )
        for col_name, col_def in additive_columns:
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE qualification_runs ADD COLUMN {col_name} {col_def}")

    def close(self) -> None:
        if self._connection is not None:
            try:
                self._connection.close()
            except sqlite3.Error:
                pass
            finally:
                self._connection = None
                self._initialized = False

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        conn = self.connect()
        try:
            return conn.execute(sql, params)
        except sqlite3.Error as e:
            raise QueryError(f"Query execution failed: {e}")

    def executemany(self, sql: str, params_list: list) -> None:
        conn = self.connect()
        try:
            conn.executemany(sql, params_list)
        except sqlite3.Error as e:
            raise QueryError(f"Query execution failed: {e}")

    def executescript(self, sql: str) -> None:
        conn = self.connect()
        try:
            conn.executescript(sql)
        except sqlite3.Error as e:
            raise QueryError(f"Script execution failed: {e}")

    def commit(self) -> None:
        conn = self.connect()
        try:
            conn.commit()
        except sqlite3.Error as e:
            raise QueryError(f"Commit failed: {e}")

    def rollback(self) -> None:
        conn = self.connect()
        try:
            conn.rollback()
        except sqlite3.Error:
            pass

    @property
    def exists(self) -> bool:
        return self.db_path.exists()

    def __enter__(self) -> "Database":
        self.connect()
        return self

    def __exit__(self, exc_type: type, exc_val: Exception, exc_tb: object) -> None:
        if exc_type is not None:
            self.rollback()
        self.close()
