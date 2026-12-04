"""Serialization utilities for Pydantic models with custom types."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Type, TypeVar
from uuid import UUID

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)


class UtavoJSONEncoder(json.JSONEncoder):
    """Custom JSON encoder for UTAVO types."""

    def default(self, obj: Any) -> Any:
        if isinstance(obj, UUID):
            return str(obj)
        if isinstance(obj, Path):
            return str(obj)
        if isinstance(obj, datetime):
            return obj.isoformat()
        if hasattr(obj, "model_dump"):
            return obj.model_dump()
        return super().default(obj)


# Backward-compatible alias
ProofStackJSONEncoder = UtavoJSONEncoder


def model_dump_json_with_extras(model: BaseModel, **kwargs: Any) -> str:
    """Serialize a Pydantic model to JSON, handling custom types."""
    data = model.model_dump(**kwargs)
    return json.dumps(data, cls=UtavoJSONEncoder)


def model_validate_json_with_extras(
    model_class: Type[T],
    json_data: str,
    **kwargs: Any,
) -> T:
    """Deserialize JSON to a Pydantic model, handling custom types."""

    def object_hook(pairs: Dict[str, Any]) -> Any:
        result: Dict[str, Any] = {}
        for key, value in pairs.items():
            if isinstance(value, str):
                try:
                    if len(value) == 36 and value.count("-") == 4:
                        result[key] = UUID(value)
                        continue
                except ValueError:
                    pass
                try:
                    result[key] = datetime.fromisoformat(value)
                    continue
                except (ValueError, TypeError):
                    pass
                if value and ("/" in value or "\\" in value):
                    result[key] = Path(value)
                    continue
            result[key] = value
        return result

    parsed_data = json.loads(json_data, object_hook=object_hook)
    return model_class.model_validate(parsed_data, **kwargs)
