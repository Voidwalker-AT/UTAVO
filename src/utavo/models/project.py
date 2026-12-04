"""Project domain model."""

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, field_validator


class Project(BaseModel):
    """Represents a registered project."""

    id: UUID = Field(default_factory=uuid4)
    path: Path
    name: Optional[str] = None
    registered_at: datetime = Field(default_factory=datetime.now)
    updated_at: datetime = Field(default_factory=datetime.now)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("path")
    @classmethod
    def path_must_be_absolute(cls, v: Path) -> Path:
        """Ensure path is absolute."""
        if not v.is_absolute():
            raise ValueError("Project path must be absolute")
        return v.resolve()

    @property
    def display_name(self) -> str:
        """Return the display name (name if set, otherwise path name)."""
        return self.name or self.path.name

    def model_dump_json(self, **kwargs: Any) -> str:
        """Serialize model to JSON, handling Path types."""
        from ._serialization import model_dump_json_with_extras

        return model_dump_json_with_extras(self, **kwargs)

    @classmethod
    def model_validate_json(cls, json_data: str, **kwargs: Any) -> "Project":
        """Deserialize model from JSON, handling Path types."""
        from ._serialization import model_validate_json_with_extras

        return model_validate_json_with_extras(cls, json_data, **kwargs)
