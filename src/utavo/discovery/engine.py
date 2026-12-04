"""Discovery engine for analyzing projects."""

import time
from pathlib import Path
from typing import List, Optional
from uuid import UUID

from ..models.discovery import (
    DetectionFinding,
    DiscoverySnapshot,
    DiscoveryStats,
    DiscoveryWarning,
    ScannerConfig,
    WarningCode,
)
from .detectors import detector_registry
from .scanner import Scanner


class DiscoveryEngine:
    """Engine for performing read-only static project discovery."""

    def __init__(self, scanner_config: Optional[ScannerConfig] = None):
        self.scanner_config = scanner_config or ScannerConfig()
        self.scanner = Scanner(self.scanner_config)

    def analyze(self, project_path: Path) -> DiscoverySnapshot:
        """Analyze a project read-only and return a discovery snapshot."""
        if not project_path.exists():
            raise ValueError(f"Project path does not exist: {project_path}")
        if not project_path.is_dir():
            raise ValueError(f"Project path is not a directory: {project_path}")

        start_time = time.time()

        snapshot = DiscoverySnapshot(
            project_id=UUID(int=0),
            scanner_config=self.scanner_config,
            stats=DiscoveryStats(),
        )

        try:
            inventory = self.scanner.scan(project_path)

            snapshot.stats.files_scanned = self.scanner.files_scanned
            snapshot.stats.bytes_read = self.scanner.bytes_read
            snapshot.stats.files_analyzed = len(inventory.files)
            snapshot.stats.directories_skipped = inventory.directories_skipped
            snapshot.stats.files_skipped = inventory.files_skipped

            for error in inventory.errors:
                code = WarningCode.PATH_ERROR
                lower = error.lower()
                if "permission denied" in lower:
                    code = WarningCode.PERMISSION_DENIED
                elif "junction" in lower or "reparse point" in lower:
                    code = WarningCode.JUNCTION_ENCOUNTERED
                elif "symlink" in lower:
                    code = WarningCode.SYMLINK_ENCOUNTERED
                snapshot.warnings.append(
                    DiscoveryWarning(code=code, message=error)
                )

            all_findings: List[DetectionFinding] = []
            detector_order = [
                "language_detector",
                "framework_detector",
                "test_tool_detector",
            ]

            for detector_name in detector_order:
                if detector_name in detector_registry:
                    detector = detector_registry[detector_name]
                    try:
                        findings = detector.detect(inventory)
                        all_findings.extend(findings)
                    except Exception as e:
                        snapshot.warnings.append(
                            DiscoveryWarning(
                                code=WarningCode.UNKNOWN_LANGUAGE,
                                message=f"Detector '{detector_name}' failed: {e}",
                            )
                        )

            snapshot.findings = all_findings

            if inventory.truncated:
                snapshot.incomplete = True
                reasons = ", ".join(inventory.truncation_reasons) or "scanner limits"
                snapshot.warnings.append(
                    DiscoveryWarning(
                        code=WarningCode.LIMIT_EXCEEDED,
                        message=f"Discovery truncated due to limits: {reasons}",
                    )
                )

        except Exception as e:
            snapshot.warnings.append(
                DiscoveryWarning(
                    code=WarningCode.PATH_ERROR,
                    message=f"Discovery failed: {e}",
                )
            )
            snapshot.incomplete = True

        snapshot.stats.duration_ms = (time.time() - start_time) * 1000
        return snapshot

    def analyze_with_project_id(
        self,
        project_id: UUID,
        project_path: Path,
    ) -> DiscoverySnapshot:
        """Analyze a project with a specific project ID."""
        snapshot = self.analyze(project_path)
        snapshot.project_id = project_id
        return snapshot
