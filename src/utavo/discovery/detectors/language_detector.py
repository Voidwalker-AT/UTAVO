"""Language detector for the discovery engine."""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from ...models.discovery import (
    ConfidenceLevel,
    DetectionCategory,
    DetectionFinding,
)
from ..evidence import EvidenceCollector
from ..scanner import FileInventory, FileItem
from .base import BaseDetector

LANGUAGE_DEFINITIONS: Dict[str, Dict[str, Any]] = {
    "Python": {
        "extensions": [".py", ".pyw", ".pyx", ".pyi"],
        "manifests": ["pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "Pipfile"],
    },
    "JavaScript": {
        "extensions": [".js", ".jsx", ".mjs", ".cjs"],
        "manifests": ["package.json"],
    },
    "TypeScript": {
        "extensions": [".ts", ".tsx"],
        "manifests": ["tsconfig.json"],
    },
    "Java": {
        "extensions": [".java"],
        "manifests": ["pom.xml", "build.gradle", "settings.gradle"],
    },
    "C": {
        "extensions": [".c"],
        "manifests": [],
    },
    "C++": {
        "extensions": [".cpp", ".cc", ".cxx", ".hpp", ".hh"],
        "manifests": [],
    },
    "Rust": {
        "extensions": [".rs"],
        "manifests": ["Cargo.toml"],
    },
    "Go": {
        "extensions": [".go"],
        "manifests": ["go.mod"],
    },
    "C#": {
        "extensions": [".cs"],
        "manifests": ["Directory.Build.props"],
    },
}


class LanguageDetector(BaseDetector):
    """Detects programming languages from source files and unambiguous manifests."""

    def __init__(self) -> None:
        super().__init__(
            name="language_detector",
            category=DetectionCategory.LANGUAGE,
        )

    def _detect_impl(self, inventory: FileInventory) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        files = inventory.files
        detected_languages: Set[str] = set()

        for lang_name, lang_def in LANGUAGE_DEFINITIONS.items():
            extensions = lang_def["extensions"]
            files_with_ext = [
                f for f in files
                if f.path.suffix.lower() in extensions
            ]
            if files_with_ext:
                detected_languages.add(lang_name)
                findings.append(self._create_language_finding(lang_name, files_with_ext))

        all_file_paths = {f.path for f in files}
        for lang_name, lang_def in LANGUAGE_DEFINITIONS.items():
            if lang_name in detected_languages:
                continue

            for manifest in lang_def["manifests"]:
                manifest_path = inventory.root / manifest
                if manifest_path not in all_file_paths:
                    continue

                if manifest == "package.json":
                    data = self._parse_json_file(manifest_path)
                    if data is None:
                        continue
                elif manifest == "pyproject.toml":
                    if not self._is_valid_toml(manifest_path):
                        continue

                detected_languages.add(lang_name)
                collector = EvidenceCollector()
                collector.add_file_evidence(
                    manifest_path,
                    f"Manifest file '{manifest}' indicates {lang_name} project",
                )
                findings.append(
                    DetectionFinding(
                        category=DetectionCategory.LANGUAGE,
                        name=lang_name,
                        confidence=ConfidenceLevel.MEDIUM,
                        evidence=collector.get_evidence(),
                    )
                )
                break

        # Detect TypeScript via explicit dependency in package.json if not already detected
        if "TypeScript" not in detected_languages:
            pkg_json = inventory.root / "package.json"
            if pkg_json in all_file_paths:
                data = self._parse_json_file(pkg_json)
                if data and self._has_npm_dep(data, "typescript"):
                    collector = EvidenceCollector()
                    collector.add_dependency_evidence(
                        pkg_json,
                        "typescript",
                        self._get_npm_dep_version(data, "typescript"),
                        "TypeScript declared in package.json",
                    )
                    findings.append(
                        DetectionFinding(
                            category=DetectionCategory.LANGUAGE,
                            name="TypeScript",
                            confidence=ConfidenceLevel.MEDIUM,
                            evidence=collector.get_evidence(),
                        )
                    )

        return findings

    @staticmethod
    def _create_language_finding(
        lang_name: str,
        files: List[FileItem],
    ) -> DetectionFinding:
        collector = EvidenceCollector()
        for file_item in files[:10]:
            collector.add_file_evidence(
                file_item.path,
                f"{lang_name} source file",
            )
        if len(files) > 10:
            collector.add_file_evidence(
                files[0].path,
                f"And {len(files) - 10} more {lang_name} files",
            )
        return DetectionFinding(
            category=DetectionCategory.LANGUAGE,
            name=lang_name,
            confidence=ConfidenceLevel.HIGH,
            evidence=collector.get_evidence(),
        )

    @staticmethod
    def _parse_json_file(path: Path) -> Optional[Dict[str, Any]]:
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            return None

    @staticmethod
    def _is_valid_toml(path: Path) -> bool:
        try:
            import tomllib

            with open(path, "rb") as f:
                tomllib.load(f)
            return True
        except Exception:
            return False

    @staticmethod
    def _has_npm_dep(data: Dict[str, Any], dep: str) -> bool:
        for sec in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            section = data.get(sec)
            if isinstance(section, dict) and dep in section:
                return True
        return False

    @staticmethod
    def _get_npm_dep_version(data: Dict[str, Any], dep: str) -> Optional[str]:
        for sec in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            section = data.get(sec)
            if isinstance(section, dict) and dep in section:
                val = section.get(dep)
                return str(val) if val is not None else None
        return None
