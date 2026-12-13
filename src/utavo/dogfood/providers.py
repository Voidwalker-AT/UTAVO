"""Dogfood provider factory and capability discovery."""

from __future__ import annotations

from typing import List

from .desktop_provider import WindowsDesktopProvider
from .models import ProviderCapabilityReport
from .provider_base import CliInteractionProvider, DogfoodInteractionProvider, LocalHttpInteractionProvider


def create_interaction_provider(
    name: str,
    *,
    runtime_provider: str = "native",
    desktop_backend: str = "auto",
) -> DogfoodInteractionProvider:
    if name == "cli":
        return CliInteractionProvider(runtime_provider=runtime_provider)
    if name == "desktop":
        return WindowsDesktopProvider(runtime_provider=runtime_provider, backend=desktop_backend)
    if name == "http":
        return LocalHttpInteractionProvider(runtime_provider=runtime_provider)
    raise ValueError(f"Unsupported dogfood interaction provider: {name!r}")


def discover_dogfood_providers() -> List[ProviderCapabilityReport]:
    return [
        CliInteractionProvider().capabilities(),
        WindowsDesktopProvider().capabilities(),
        LocalHttpInteractionProvider().capabilities(),
    ]
