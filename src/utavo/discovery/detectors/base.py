"""Base classes for detectors."""

from dataclasses import dataclass, field
from typing import List, Optional, Protocol, runtime_checkable

from ...models.discovery import (
    ConfidenceLevel,
    DetectionCategory,
    DetectionFinding,
    EvidenceReference,
)
from ..scanner import FileInventory


@runtime_checkable
class Detector(Protocol):
    """Protocol for all detectors."""

    name: str
    category: DetectionCategory

    def detect(self, inventory: FileInventory) -> List[DetectionFinding]:
        ...


@dataclass
class DetectorResult:
    """Result from a detector."""

    detector_name: str
    findings: List[DetectionFinding] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    duration_ms: float = 0.0

    def merge(self, other: "DetectorResult") -> "DetectorResult":
        self.findings.extend(other.findings)
        self.warnings.extend(other.warnings)
        self.duration_ms += other.duration_ms
        return self


@dataclass
class BaseDetector:
    """Base class for concrete detectors."""

    name: str
    category: DetectionCategory

    def detect(self, inventory: FileInventory) -> List[DetectionFinding]:
        return self._detect_impl(inventory)

    def _detect_impl(self, inventory: FileInventory) -> List[DetectionFinding]:
        raise NotImplementedError(f"Detector {self.name} must implement _detect_impl")

    def create_finding(
        self,
        name: str,
        version: Optional[str] = None,
        confidence: ConfidenceLevel = ConfidenceLevel.HIGH,
        evidence: Optional[List[EvidenceReference]] = None,
    ) -> DetectionFinding:
        return DetectionFinding(
            category=self.category,
            name=name,
            version=version,
            confidence=confidence,
            evidence=evidence or [],
        )
