# ADR-003: SQLite Persistence

## Status

✅ Accepted

## Context

ProofStack needs persistent storage for:

- Registered projects
- Discovery snapshots
- Analysis history

We considered several persistence options:

1. **SQLite**: File-based, embedded SQL database
2. **PostgreSQL/MySQL**: Full-featured relational databases
3. **SQLAlchemy ORM**: Abstraction layer over multiple databases
4. **Direct Files**: JSON/YAML files for each project
5. **NoSQL (MongoDB, etc.)**: Document-oriented databases

## Decision

We choose **SQLite** as the persistence layer for ProofStack.

## Consequences

### Positive

1. **Zero Configuration**: No server setup required
2. **Portability**: Single file, easy to backup and transfer
3. **Embedded**: No external dependencies for database
4. **ACID Compliant**: Full transaction support
5. **Python Standard Library**: No additional dependencies needed
6. **Local-First**: Aligns with ProofStack's local-first philosophy
7. **Cross-Platform**: Works on Windows, macOS, Linux
8. **Simple Deployment**: Database is just a file in the user's data directory

### Negative

1. **Single-Writer**: SQLite allows only one writer at a time
2. **No User Management**: SQLite has no built-in authentication
3. **Limited Scalability**: Not designed for high-concurrency applications
4. **No Client-Server**: Cannot be accessed remotely without additional tooling
5. **File System Dependent**: Performance depends on underlying file system

### Mitigations

The negative consequences are mitigated by:

1. **Usage Pattern**: ProofStack is primarily a CLI tool used by a single user at a time
2. **WAL Mode**: Write-Ahead Logging improves concurrent read performance
3. **Connection Management**: Proper connection handling with timeouts
4. **File Location**: Database stored in secure user-local directory
5. **Backup**: Users can easily backup the single database file
6. **Future Migration**: Can migrate to PostgreSQL if needed (SQLite is compatible with most SQL)

## Implementation

### Database Location

The database is stored in the user's local application data directory:

- **Windows**: `%LOCALAPPDATA%\ProofStack\proofstack.db`
- **macOS**: `~/Library/Application Support/ProofStack/proofstack.db`
- **Linux**: `~/.local/share/proofstack/proofstack.db`

The location can be overridden via:

1. Environment variable: `PROOFSTACK_DB_PATH`
2. CLI option: `--db-path PATH`
3. Configuration file: `~/.proofstack/config.toml`

### Connection Setup

```python
import sqlite3
from pathlib import Path

class Database:
    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = self._resolve_db_path(db_path)
        self._connection: Optional[sqlite3.Connection] = None
        
    def _resolve_db_path(self, db_path: Optional[Path]) -> Path:
        # Check environment variable
        # Check CLI option
        # Check config file
        # Default to user data directory
        pass
    
    def connect(self) -> sqlite3.Connection:
        if self._connection is None:
            self._connection = sqlite3.connect(
                str(self.db_path),
                isolation_level=None,  # Autocommit mode
                timeout=30.0,  # Wait up to 30 seconds for lock
            )
            # Enable WAL mode for better concurrent reads
            self._connection.execute("PRAGMA journal_mode=WAL")
            # Enable foreign key constraints
            self._connection.execute("PRAGMA foreign_keys=ON")
            # Return rows as dictionaries
            self._connection.row_factory = sqlite3.Row
        return self._connection
    
    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None
```

### Schema Initialization

```python
class Database:
    # ...
    
    def initialize(self) -> None:
        conn = self.connect()
        cursor = conn.cursor()
        
        # Create tables
        cursor.executescript(SCHEMA_SQL)
        
        # Create indexes
        cursor.executescript(INDEXES_SQL)
        
        conn.commit()
```

### ORM Layer

We use **Pydantic models** for data validation and **custom serialization** for SQLite storage:

```python
from pydantic import BaseModel
import json
import sqlite3
from typing import Type, TypeVar

T = TypeVar('T', bound=BaseModel)

class SQLiteRepository:
    def _serialize(self, model: BaseModel) -> str:
        """Serialize Pydantic model to JSON string."""
        return model.model_dump_json()
    
    def _deserialize(self, json_str: str, model_type: Type[T]) -> T:
        """Deserialize JSON string to Pydantic model."""
        return model_type.model_validate_json(json_str)
    
    def insert(self, table: str, data: dict) -> None:
        """Insert a row into the database."""
        columns = ', '.join(data.keys())
        placeholders = ', '.join(['?'] * len(data))
        sql = f"INSERT INTO {table} ({columns}) VALUES ({placeholders})"
        conn = self.db.connect()
        conn.execute(sql, tuple(data.values()))
        conn.commit()
    
    def select_one(self, table: str, where: str, params: tuple) -> Optional[sqlite3.Row]:
        """Select a single row from the database."""
        sql = f"SELECT * FROM {table} WHERE {where}"
        conn = self.db.connect()
        cursor = conn.execute(sql, params)
        return cursor.fetchone()
```

## Schema Design

### Tables

```sql
CREATE TABLE projects (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    name TEXT,
    registered_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    metadata TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE discovery_snapshots (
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
```

### Indexes

```sql
CREATE INDEX idx_projects_path ON projects(path);
CREATE INDEX idx_discovery_snapshots_project_id ON discovery_snapshots(project_id);
CREATE INDEX idx_discovery_snapshots_created_at ON discovery_snapshots(created_at);
```

## Query Patterns

### Project Queries

```python
class ProjectRepository:
    def get_by_id(self, project_id: UUID) -> Optional[Project]:
        row = self.db.select_one(
            "projects",
            "id = ?",
            (str(project_id),)
        )
        if row is None:
            return None
        return self._deserialize(row['data'], Project)
    
    def get_by_path(self, path: Path) -> Optional[Project]:
        row = self.db.select_one(
            "projects",
            "path = ?",
            (str(path),)
        )
        if row is None:
            return None
        return self._deserialize(row['data'], Project)
    
    def list_all(self) -> List[Project]:
        rows = self.db.select_all("projects", "", ())
        return [self._deserialize(row['data'], Project) for row in rows]
```

### Snapshot Queries

```python
class DiscoveryRepository:
    def get_by_id(self, snapshot_id: UUID) -> Optional[DiscoverySnapshot]:
        row = self.db.select_one(
            "discovery_snapshots",
            "id = ?",
            (str(snapshot_id),)
        )
        if row is None:
            return None
        return self._deserialize(row['data'], DiscoverySnapshot)
    
    def get_by_project(self, project_id: UUID) -> List[DiscoverySnapshot]:
        rows = self.db.select_all(
            "discovery_snapshots",
            "project_id = ? ORDER BY created_at DESC",
            (str(project_id),)
        )
        return [self._deserialize(row['data'], DiscoverySnapshot) for row in rows]
    
    def get_latest_by_project(self, project_id: UUID) -> Optional[DiscoverySnapshot]:
        row = self.db.select_one(
            "discovery_snapshots",
            "project_id = ? ORDER BY created_at DESC LIMIT 1",
            (str(project_id),)
        )
        if row is None:
            return None
        return self._deserialize(row['data'], DiscoverySnapshot)
```

## Transaction Management

### Atomic Operations

```python
class ProjectService:
    def register_project(self, path: Path, name: Optional[str] = None) -> Project:
        # Start transaction
        conn = self.db.connect()
        try:
            # Check if project already exists
            existing = self.project_repo.get_by_path(path)
            if existing is not None:
                raise ProjectAlreadyExistsError(path)
            
            # Create project
            project = Project(
                id=uuid.uuid4(),
                path=path,
                name=name,
                registered_at=datetime.now(),
                updated_at=datetime.now(),
            )
            
            # Insert into database
            self.project_repo.create(project)
            
            # Commit transaction
            conn.commit()
            
            return project
        except Exception as e:
            # Rollback on error
            conn.rollback()
            raise
```

### Batch Operations

```python
class DiscoveryService:
    def analyze_project(self, project_id: UUID) -> DiscoverySnapshot:
        conn = self.db.connect()
        try:
            # Get project
            project = self.project_repo.get_by_id(project_id)
            if project is None:
                raise ProjectNotFoundError(project_id)
            
            # Perform discovery
            snapshot = self.discovery_engine.scan(project.path)
            snapshot.project_id = project_id
            
            # Insert snapshot
            self.discovery_repo.create(snapshot)
            
            # Commit transaction
            conn.commit()
            
            return snapshot
        except Exception as e:
            # Rollback on error
            conn.rollback()
            raise
```

## Error Handling

### Database Errors

```python
class DatabaseError(Exception):
    """Base class for database errors."""
    pass

class ConnectionError(DatabaseError):
    """Failed to connect to database."""
    pass

class QueryError(DatabaseError):
    """Failed to execute query."""
    pass

class ConstraintError(DatabaseError):
    """Database constraint violation."""
    pass

# Handle SQLite specific errors
import sqlite3

def handle_sqlite_error(e: sqlite3.Error) -> DatabaseError:
    if isinstance(e, sqlite3.OperationalError):
        return ConnectionError(f"Database connection error: {e}")
    elif isinstance(e, sqlite3.IntegrityError):
        return ConstraintError(f"Constraint violation: {e}")
    else:
        return QueryError(f"Database query error: {e}")
```

## Migration Strategy

For Phase 0, the schema is simple and stable. Future changes will use migrations:

### Phase 0: No Migrations Needed

The initial schema is finalized and will not change during Phase 0.

### Future: Alembic Migrations

When schema changes are needed:

1. Add Alembic as a development dependency
2. Create `alembic.ini` and `alembic/` directory
3. Generate migration scripts with `alembic revision --autogenerate`
4. Apply migrations with `alembic upgrade head`
5. Embed migration checking in application startup

```python
class Database:
    def initialize(self) -> None:
        # Check if database exists
        if not self.db_path.exists():
            self._create_schema()
            return
        
        # Check schema version
        version = self._get_schema_version()
        if version < CURRENT_SCHEMA_VERSION:
            self._run_migrations(version)
```

## Performance Considerations

### WAL Mode

SQLite's Write-Ahead Logging mode improves performance:

- Multiple readers can access the database while a writer is active
- Better concurrent read performance
- Required for applications with multiple connections

```python
conn.execute("PRAGMA journal_mode=WAL")
```

### Connection Pooling

For CLI applications, connection pooling is not typically needed. However, for future server components:

```python
from contextlib import contextmanager

class Database:
    def __init__(self, db_path: Path, pool_size: int = 5):
        self.db_path = db_path
        self.pool = [self._create_connection() for _ in range(pool_size)]
    
    @contextmanager
    def get_connection(self) -> sqlite3.Connection:
        conn = self.pool.pop(0)
        try:
            yield conn
        finally:
            self.pool.append(conn)
```

### Indexes

Indexes are created for frequently queried columns:

- `projects.path` - Unique constraint, used for lookups
- `discovery_snapshots.project_id` - Used for querying snapshots by project
- `discovery_snapshots.created_at` - Used for ordering snapshots

### JSON Fields

Complex data structures are stored as JSON:

- Pydantic models are serialized to JSON
- SQLite's TEXT type is used
- JSON parsing is handled by Python's `json` module

## Testing Strategy

### In-Memory Database

Tests use an in-memory SQLite database:

```python
@pytest.fixture
def db():
    db = Database(db_path=:memory:)
    db.initialize()
    yield db
    db.close()
```

### Temporary Files

Tests use temporary directories for database files:

```python
@pytest.fixture
def temp_db_path(tmp_path):
    return tmp_path / "test.db"
```

### Test Data

Tests use realistic but synthetic data:

```python
@pytest.fixture
def sample_project(db):
    project = Project(
        id=uuid.uuid4(),
        path=Path("/sample/project"),
        name="Sample Project",
        registered_at=datetime.now(),
        updated_at=datetime.now(),
    )
    db.project_repo.create(project)
    return project
```

## References

- [Data Model](003-data-model.md)
- [SQLite Documentation](https://www.sqlite.org/docs.html)
- [Pydantic v2 Documentation](https://docs.pydantic.dev/latest/)
