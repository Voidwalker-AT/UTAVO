# 003: Data Model

## Purpose

This document describes the data models used by ProofStack for project registration, discovery results, and persistence.

## Overview

ProofStack uses **Pydantic v2** models for:

- Request/response validation
- Domain object representation
- Data serialization/deserialization
- SQLite ORM mapping (via SQLModel or custom layer)

## Core Entities

### 1. Project

Represents a registered project in the system.

```python
class Project(BaseModel):
    id: UUID  # Stable identifier
    path: Path  # Absolute path to project directory
    name: str  # Optional human-readable name
    registered_at: datetime
    updated_at: datetime
    metadata: Dict[str, Any] = {}  # Additional user-provided metadata
```

**Storage**: SQLite table `projects`

**Fields:**

| Field | Type | Description | Index |
|-------|------|-------------|-------|
| id | UUID | Primary key | YES |
| path | TEXT | Absolute path, normalized | YES (unique) |
| name | TEXT | Optional display name | NO |
| registered_at | TEXT (ISO datetime) | Creation timestamp | NO |
| updated_at | TEXT (ISO datetime) | Last update timestamp | NO |
| metadata | TEXT (JSON) | Additional metadata | NO |

**Constraints:**

- `path` must be unique (one project per directory)
- `path` must be absolute and normalized
- `path` must exist and be a directory at registration time

### 2. DiscoverySnapshot

Represents a single discovery analysis of a project.

```python
class DiscoverySnapshot(BaseModel):
    id: UUID  # Snapshot identifier
    project_id: UUID  # Reference to Project
    created_at: datetime
    scanner_config: ScannerConfig  # Configuration used for this scan
    findings: List[DetectionFinding]
    warnings: List[DiscoveryWarning]
    stats: DiscoveryStats
    incomplete: bool = False  # True if scan was truncated
```

**Storage**: SQLite table `discovery_snapshots`

**Fields:**

| Field | Type | Description | Index |
|-------|------|-------------|-------|
| id | UUID | Primary key | YES |
| project_id | UUID | Foreign key to projects | YES |
| created_at | TEXT (ISO datetime) | Snapshot timestamp | YES |
| scanner_config | TEXT (JSON) | Serialized ScannerConfig | NO |
| findings | TEXT (JSON) | Serialized list of DetectionFinding | NO |
| warnings | TEXT (JSON) | Serialized list of DiscoveryWarning | NO |
| stats | TEXT (JSON) | Serialized DiscoveryStats | NO |
| incomplete | INTEGER (boolean) | Whether scan was truncated | NO |

**Relationships:**

- Each `DiscoverySnapshot` belongs to one `Project`
- A `Project` can have multiple `DiscoverySnapshot`s (history)

### 3. DetectionFinding

Represents a single detection result (language, framework, or test tool).

```python
class DetectionCategory(str, Enum):
    LANGUAGE = "language"
    FRAMEWORK = "framework"
    TEST_TOOL = "test_tool"

class ConfidenceLevel(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

class DetectionFinding(BaseModel):
    category: DetectionCategory
    name: str  # e.g., "Python", "FastAPI", "pytest"
    version: Optional[str] = None  # Extracted version if available
    confidence: ConfidenceLevel = ConfidenceLevel.HIGH
    evidence: List[EvidenceReference]
```

**Note**: `DetectionFinding` is embedded in `DiscoverySnapshot` and not stored as a separate table.

### 4. EvidenceReference

Represents evidence supporting a detection finding.

```python
class EvidenceType(str, Enum):
    FILE = "file"  # File existence
    DIRECTORY = "directory"  # Directory existence
    MANIFEST_ENTRY = "manifest_entry"  # Entry in a manifest file
    DEPENDENCY = "dependency"  # Declared dependency
    CONTENT_PATTERN = "content_pattern"  # Pattern in file content
    FILE_PATTERN = "file_pattern"  # File naming pattern

class EvidenceReference(BaseModel):
    type: EvidenceType
    path: str  # File path or manifest identifier
    description: str  # Human-readable explanation
    content_snippet: Optional[str] = None  # Short excerpt (max 200 chars)
```

**Note**: `EvidenceReference` is embedded in `DetectionFinding` and not stored as a separate table.

### 5. DiscoveryWarning

Represents a warning encountered during discovery.

```python
class WarningCode(str, Enum):
    UNREADABLE_FILE = "unreadable_file"
    INVALID_MANIFEST = "invalid_manifest"
    SYMLINK_ENCOUNTERED = "symlink_encountered"
    PATH_ERROR = "path_error"
    LIMIT_EXCEEDED = "limit_exceeded"
    UNKNOWN_LANGUAGE = "unknown_language"

class DiscoveryWarning(BaseModel):
    code: WarningCode
    message: str  # Human-readable description
    path: Optional[str] = None  # Relevant path if applicable
    details: Optional[str] = None  # Additional context
```

**Note**: `DiscoveryWarning` is embedded in `DiscoverySnapshot` and not stored as a separate table.

### 6. DiscoveryStats

Statistics about a discovery run.

```python
class DiscoveryStats(BaseModel):
    files_scanned: int  # Total files encountered
    files_analyzed: int  # Files actually processed
    bytes_read: int  # Total bytes read from files
    directories_skipped: int  # Excluded directories
    files_skipped: int  # Excluded files
    duration_ms: float  # Total time in milliseconds
```

**Note**: `DiscoveryStats` is embedded in `DiscoverySnapshot` and not stored as a separate table.

### 7. ScannerConfig

Configuration used for a discovery scan.

```python
class ScannerConfig(BaseModel):
    max_depth: int = 20
    max_files: int = 10000
    max_file_size: int = 10_000_000  # 10 MB
    max_total_bytes: int = 100_000_000  # 100 MB
    follow_symlinks: bool = False
    excluded_patterns: List[str] = [
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
        "__pycache__",
        ".pytest_cache",
        ".vscode",
        ".idea",
        "*~",
        "*.pyc",
        "*.pyo",
        "*.pyd",
        "Thumbs.db",
        ".DS_Store",
    ]
```

**Note**: `ScannerConfig` is embedded in `DiscoverySnapshot` and not stored as a separate table.

## Database Schema

```sql
-- Projects table
CREATE TABLE projects (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    name TEXT,
    registered_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    metadata TEXT NOT NULL DEFAULT '{}'
);

-- Discovery snapshots table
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

-- Indexes
CREATE INDEX idx_projects_path ON projects(path);
CREATE INDEX idx_discovery_snapshots_project_id ON discovery_snapshots(project_id);
CREATE INDEX idx_discovery_snapshots_created_at ON discovery_snapshots(created_at);
```

## SQLite Persistence

Per ADR-003 (SQLite Persistence):

- Database is stored in the user's local application data directory
- Default path: `%LOCALAPPDATA%\ProofStack\proofstack.db` (Windows)
- Database location can be overridden via:
  - Environment variable: `PROOFSTACK_DB_PATH`
  - CLI option: `--db-path`
  - Configuration file: `~/.proofstack/config.toml`

**Connection Management:**

- Single database connection per session
- WAL mode enabled for better concurrent read performance
- Timeout configured for busy database handling
- Proper transaction management

**Serialization:**

- Pydantic models are serialized to JSON for storage
- Custom JSON encoder handles UUID, Path, datetime, Enum types
- Deserialization validates data against Pydantic models

## Data Integrity

### Validation

All data is validated through Pydantic models:

- Type checking
- Value constraints (min/max, regex patterns)
- Enum validation
- Custom validators where needed

### Transactions

Database operations use transactions:

- Project registration: Single transaction
- Discovery snapshot creation: Single transaction
- Multiple operations: Batched in transactions where appropriate

### Error Handling

- Database errors are caught and converted to domain errors
- Foreign key constraints are enforced
- Unique constraints are enforced
- Invalid JSON is handled gracefully

## Query Patterns

### Common Queries

```python
# Get project by ID
SELECT * FROM projects WHERE id = ?

# Get project by path
SELECT * FROM projects WHERE path = ?

# List all projects
SELECT * FROM projects ORDER BY registered_at DESC

# Get latest snapshot for a project
SELECT * FROM discovery_snapshots 
WHERE project_id = ? 
ORDER BY created_at DESC 
LIMIT 1

# Get all snapshots for a project
SELECT * FROM discovery_snapshots 
WHERE project_id = ? 
ORDER BY created_at DESC

# Search projects by name or path
SELECT * FROM projects 
WHERE name LIKE ? OR path LIKE ?
ORDER BY registered_at DESC
```

### Repository Pattern

The persistence layer uses a repository pattern:

```python
class ProjectRepository:
    def get_by_id(self, project_id: UUID) -> Optional[Project]: ...
    def get_by_path(self, path: Path) -> Optional[Project]: ...
    def list_all(self) -> List[Project]: ...
    def create(self, project: Project) -> Project: ...
    def update(self, project: Project) -> Project: ...
    def delete(self, project_id: UUID) -> None: ...

class DiscoveryRepository:
    def get_by_id(self, snapshot_id: UUID) -> Optional[DiscoverySnapshot]: ...
    def get_by_project(self, project_id: UUID) -> List[DiscoverySnapshot]: ...
    def get_latest_by_project(self, project_id: UUID) -> Optional[DiscoverySnapshot]: ...
    def create(self, snapshot: DiscoverySnapshot) -> DiscoverySnapshot: ...
```

## Migration Strategy

For Phase 0, migrations are not needed as the schema is simple and stable.

Future phases will use Alembic for database migrations:

- Migration scripts stored in `alembic/versions/`
- Alembic configuration in `alembic.ini`
- Migration tooling as a development dependency

## Data Retention

- Projects are never automatically deleted
- Discovery snapshots are never automatically deleted
- Users must explicitly delete projects/snapshots
- Soft deletion may be added in future phases

## Backup Considerations

- SQLite database is a single file, easy to backup
- Database can be copied while the application is not running
- WAL mode allows hot backups of the database file
- Users are responsible for their own backups

## Performance Considerations

- Indexes are created for frequently queried columns
- JSON fields are used for variable-length data
- Text fields are used for potentially large content
- Query performance is monitored and optimized as needed
