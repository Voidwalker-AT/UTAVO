"""UTAVO - Universal Test and Verification Orchestrator."""

from typing import Any

__version__ = "1.5.2rc1"


def __getattr__(name: str) -> Any:
    if name == "cli":
        from . import cli
        return cli
    elif name == "discovery":
        from . import discovery
        return discovery
    elif name == "execution":
        from . import execution
        return execution
    elif name == "models":
        from . import models
        return models
    elif name == "persistence":
        from . import persistence
        return persistence
    elif name == "services":
        from . import services
        return services
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "__version__",
    "cli",
    "discovery",
    "execution",
    "models",
    "persistence",
    "services",
]
