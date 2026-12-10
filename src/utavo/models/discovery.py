"""Discovery domain models."""

from datetime import datetime
from enum import Enum
from typing import Any, List, Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from ._serialization import model_dump_json_with_extras, model_validate_json_with_extras


class DetectionCategory(str, Enum):
    """Category of a detection finding."""

    LANGUAGE = "language"
    FRAMEWORK = "framework"
    TEST_TOOL = "test_tool"


class ConfidenceLevel(str, Enum):
    """Confidence level for a detection finding."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class EvidenceType(str, Enum):
    """Type of evidence supporting a detection."""

    FILE = "file"
    DIRECTORY = "directory"
    MANIFEST_ENTRY = "manifest_entry"
    DEPENDENCY = "dependency"
    CONTENT_PATTERN = "content_pattern"
    FILE_PATTERN = "file_pattern"


class WarningCode(str, Enum):
    """Code for discovery warnings."""

    UNREADABLE_FILE = "unreadable_file"
    INVALID_MANIFEST = "invalid_manifest"
    SYMLINK_ENCOUNTERED = "symlink_encountered"
    JUNCTION_ENCOUNTERED = "junction_encountered"
    PATH_ERROR = "path_error"
    LIMIT_EXCEEDED = "limit_exceeded"
    UNKNOWN_LANGUAGE = "unknown_language"
    PERMISSION_DENIED = "permission_denied"


class EvidenceReference(BaseModel):
    """Evidence supporting a detection finding."""

    type: EvidenceType
    path: str
    description: str
    content_snippet: Optional[str] = Field(default=None, max_length=200)

    def model_dump_json(self, **kwargs: Any) -> str:
        return model_dump_json_with_extras(self, **kwargs)

    @classmethod
    def model_validate_json(cls, json_data: str, **kwargs: Any) -> "EvidenceReference":
        return model_validate_json_with_extras(cls, json_data, **kwargs)


class DetectionFinding(BaseModel):
    """A single detection result (language, framework, or test tool)."""

    category: DetectionCategory
    name: str
    version: Optional[str] = None
    confidence: ConfidenceLevel = ConfidenceLevel.HIGH
    evidence: List[EvidenceReference] = Field(default_factory=list)

    def model_dump_json(self, **kwargs: Any) -> str:
        return model_dump_json_with_extras(self, **kwargs)

    @classmethod
    def model_validate_json(cls, json_data: str, **kwargs: Any) -> "DetectionFinding":
        return model_validate_json_with_extras(cls, json_data, **kwargs)


class DiscoveryWarning(BaseModel):
    """A warning encountered during discovery."""

    code: WarningCode
    message: str
    path: Optional[str] = None
    details: Optional[str] = None

    def model_dump_json(self, **kwargs: Any) -> str:
        return model_dump_json_with_extras(self, **kwargs)

    @classmethod
    def model_validate_json(cls, json_data: str, **kwargs: Any) -> "DiscoveryWarning":
        return model_validate_json_with_extras(cls, json_data, **kwargs)


class DiscoveryStats(BaseModel):
    """Statistics about a discovery run."""

    files_scanned: int = 0
    files_analyzed: int = 0
    bytes_read: int = 0
    directories_skipped: int = 0
    files_skipped: int = 0
    duration_ms: float = 0.0

    def model_dump_json(self, **kwargs: Any) -> str:
        return model_dump_json_with_extras(self, **kwargs)

    @classmethod
    def model_validate_json(cls, json_data: str, **kwargs: Any) -> "DiscoveryStats":
        return model_validate_json_with_extras(cls, json_data, **kwargs)


class ScannerConfig(BaseModel):
    """Configuration used for a discovery scan."""

    max_depth: int = 20
    max_files: int = 10000
    max_file_size: int = 10_000_000  # 10 MB
    max_total_bytes: int = 100_000_000  # 100 MB
    follow_symlinks: bool = False
    excluded_patterns: List[str] = Field(
        default_factory=lambda: [
            ".git",
            ".git*",
            ".venv",
            "venv",
            "ENV",
            ".env",
            ".ulvo",
            ".utavo",
            ".cargo",
            ".cargo-local",
            "node_modules",
            "target",
            "vault",
            "dist",
            "build",
            "out",
            ".next",
            "bin",
            "obj",
            "vendor",
            "third_party",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            ".vscode",
            ".idea",
            ".settings",
            "*~",
            "*.pyc",
            "*.pyo",
            "*.pyd",
            "Thumbs.db",
            ".DS_Store",
            ".coverage",
            "htmlcov",
        ]
    )

    def model_dump_json(self, **kwargs: Any) -> str:
        return model_dump_json_with_extras(self, **kwargs)

    @classmethod
    def model_validate_json(cls, json_data: str, **kwargs: Any) -> "ScannerConfig":
        return model_validate_json_with_extras(cls, json_data, **kwargs)


class DiscoverySnapshot(BaseModel):
    """Represents a single discovery analysis of a project."""

    id: UUID = Field(default_factory=uuid4)
    project_id: UUID
    created_at: datetime = Field(default_factory=datetime.now)
    scanner_config: ScannerConfig = Field(default_factory=ScannerConfig)
    findings: List[DetectionFinding] = Field(default_factory=list)
    warnings: List[DiscoveryWarning] = Field(default_factory=list)
    stats: DiscoveryStats = Field(default_factory=DiscoveryStats)
    incomplete: bool = False

    def model_dump_json(self, **kwargs: Any) -> str:
        return model_dump_json_with_extras(self, **kwargs)

    @classmethod
    def model_validate_json(cls, json_data: str, **kwargs: Any) -> "DiscoverySnapshot":
        return model_validate_json_with_extras(cls, json_data, **kwargs)

    @property
    def languages(self) -> List[DetectionFinding]:
        return [f for f in self.findings if f.category == DetectionCategory.LANGUAGE]

    @property
    def frameworks(self) -> List[DetectionFinding]:
        return [f for f in self.findings if f.category == DetectionCategory.FRAMEWORK]

    @property
    def test_tools(self) -> List[DetectionFinding]:
        return [f for f in self.findings if f.category == DetectionCategory.TEST_TOOL]

    @property
    def language_names(self) -> List[str]:
        return sorted(set(f.name for f in self.languages))

    @property
    def framework_names(self) -> List[str]:
        return sorted(set(f.name for f in self.frameworks))

    @property
    def test_tool_names(self) -> List[str]:
        return sorted(set(f.name for f in self.test_tools))
