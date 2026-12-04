"""Evidence collection utilities for discovery."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from ..models.discovery import EvidenceReference, EvidenceType


@dataclass
class EvidenceCollector:
    """Collects and manages evidence for detection findings."""

    evidence: List[EvidenceReference] = field(default_factory=list)

    def add_file_evidence(
        self,
        path: Path,
        description: str,
        snippet: Optional[str] = None,
    ) -> EvidenceReference:
        ev = EvidenceReference(
            type=EvidenceType.FILE,
            path=str(path),
            description=description,
            content_snippet=snippet[:200] if snippet else None,
        )
        self.evidence.append(ev)
        return ev

    def add_directory_evidence(
        self,
        path: Path,
        description: str,
    ) -> EvidenceReference:
        ev = EvidenceReference(
            type=EvidenceType.DIRECTORY,
            path=str(path),
            description=description,
        )
        self.evidence.append(ev)
        return ev

    def add_manifest_evidence(
        self,
        manifest_path: Path,
        entry: str,
        description: str,
        snippet: Optional[str] = None,
    ) -> EvidenceReference:
        ev = EvidenceReference(
            type=EvidenceType.MANIFEST_ENTRY,
            path=f"{manifest_path}:{entry}",
            description=description,
            content_snippet=snippet[:200] if snippet else None,
        )
        self.evidence.append(ev)
        return ev

    def add_dependency_evidence(
        self,
        manifest_path: Path,
        dependency: str,
        version: Optional[str] = None,
        description: Optional[str] = None,
    ) -> EvidenceReference:
        if description is None:
            description = f"Dependency '{dependency}' declared"
            if version:
                description += f" ({version})"
        snippet = f"{dependency} {version}".strip() if version else dependency
        ev = EvidenceReference(
            type=EvidenceType.DEPENDENCY,
            path=str(manifest_path),
            description=description,
            content_snippet=snippet[:200],
        )
        self.evidence.append(ev)
        return ev

    def add_content_pattern_evidence(
        self,
        path: Path,
        pattern: str,
        description: str,
    ) -> EvidenceReference:
        ev = EvidenceReference(
            type=EvidenceType.CONTENT_PATTERN,
            path=str(path),
            description=description,
            content_snippet=pattern[:200],
        )
        self.evidence.append(ev)
        return ev

    def add_file_pattern_evidence(
        self,
        path: Path,
        pattern: str,
        description: str,
    ) -> EvidenceReference:
        ev = EvidenceReference(
            type=EvidenceType.FILE_PATTERN,
            path=str(path),
            description=description,
            content_snippet=pattern[:200],
        )
        self.evidence.append(ev)
        return ev

    def get_evidence(self) -> List[EvidenceReference]:
        return self.evidence.copy()

    def clear(self) -> None:
        self.evidence.clear()

    def has_evidence(self) -> bool:
        return len(self.evidence) > 0
