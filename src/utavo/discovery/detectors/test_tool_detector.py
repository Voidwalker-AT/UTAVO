"""Evidence-backed test tool detector for the discovery engine.

Never infers a test runner from a generic tests/ or test/ folder, a generic
pyproject.toml or setup.cfg without pytest sections, or generic test_*.py /
*.test.* filenames alone. Every positive finding requires an explicit declared
dependency, runner-specific configuration file/section, or explicit runner import.
"""

import configparser
import fnmatch
import json
import re
import tomllib
from pathlib import Path
from typing import Any, Dict, List, Optional

from ...models.discovery import (
    ConfidenceLevel,
    DetectionCategory,
    DetectionFinding,
)
from ..evidence import EvidenceCollector
from ..scanner import FileInventory
from .base import BaseDetector
from .framework_detector import _normalize_pkg, extract_python_dependencies


class TestToolDetector(BaseDetector):
    """Detects test tools strictly from verified dependencies, configs, or imports."""

    def __init__(self) -> None:
        super().__init__(
            name="test_tool_detector",
            category=DetectionCategory.TEST_TOOL,
        )

    def _detect_impl(self, inventory: FileInventory) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        all_paths = [f.path for f in inventory.files]
        all_path_set = set(all_paths)

        for detector_fn in (
            self._detect_pytest,
            self._detect_unittest,
            self._detect_vitest,
            self._detect_jest,
            self._detect_playwright,
            self._detect_junit,
        ):
            finding = detector_fn(inventory, all_paths, all_path_set)
            if finding is not None:
                findings.append(finding)

        return findings

    def _detect_pytest(
        self,
        inventory: FileInventory,
        all_paths: List[Path],
        all_path_set: set[Path],
    ) -> Optional[DetectionFinding]:
        collector = EvidenceCollector()
        confidence = ConfidenceLevel.HIGH

        # 1. Explicit dependency in parsed Python manifests
        for manifest_name in ("pyproject.toml", "requirements.txt"):
            manifest_path = inventory.root / manifest_name
            if manifest_path not in all_path_set:
                continue
            for pkg, spec in extract_python_dependencies(manifest_path):
                if pkg == "pytest":
                    collector.add_dependency_evidence(
                        manifest_path,
                        "pytest",
                        spec,
                        f"pytest dependency declared in {manifest_name}",
                    )

        # 2. Explicit pytest config sections/files
        pyproject = inventory.root / "pyproject.toml"
        if pyproject in all_path_set:
            try:
                with open(pyproject, "rb") as f:
                    data = tomllib.load(f)
                tool_section = data.get("tool", {})
                if isinstance(tool_section, dict) and "pytest" in tool_section:
                    collector.add_manifest_evidence(
                        pyproject,
                        "tool.pytest",
                        "pytest configuration section [tool.pytest] in pyproject.toml",
                    )
            except Exception:
                pass

        setup_cfg = inventory.root / "setup.cfg"
        if setup_cfg in all_path_set:
            parser = configparser.ConfigParser()
            try:
                parser.read(setup_cfg, encoding="utf-8")
                if parser.has_section("tool:pytest") or parser.has_section("pytest"):
                    sec = "tool:pytest" if parser.has_section("tool:pytest") else "pytest"
                    collector.add_manifest_evidence(
                        setup_cfg,
                        sec,
                        f"pytest configuration section [{sec}] in setup.cfg",
                    )
            except Exception:
                pass

        for cfg_name in ("pytest.ini", ".pytest.ini"):
            cfg_path = inventory.root / cfg_name
            if cfg_path in all_path_set:
                collector.add_file_evidence(
                    cfg_path,
                    f"pytest configuration file: {cfg_name}",
                )

        for path in all_paths:
            if path.name == "conftest.py":
                collector.add_file_evidence(
                    path,
                    f"pytest fixture configuration file: {path.relative_to(inventory.root)}",
                )
                break

        # 3. Explicit `import pytest` / `from pytest import` in Python test files
        if not collector.has_evidence():
            confidence = ConfidenceLevel.MEDIUM
            pat = re.compile(r"^\s*(?:import\s+pytest\b|from\s+pytest\b)", re.MULTILINE)
            for path in all_paths:
                if path.suffix.lower() != ".py":
                    continue
                content = self._read_snippet(path)
                if content:
                    match = pat.search(content)
                    if match:
                        collector.add_content_pattern_evidence(
                            path,
                            match.group(0).strip(),
                            f"pytest import in {path.name}",
                        )
                        break

        if collector.has_evidence():
            return DetectionFinding(
                category=DetectionCategory.TEST_TOOL,
                name="pytest",
                confidence=confidence,
                evidence=collector.get_evidence(),
            )
        return None

    def _detect_unittest(
        self,
        inventory: FileInventory,
        all_paths: List[Path],
        all_path_set: set[Path],
    ) -> Optional[DetectionFinding]:
        collector = EvidenceCollector()
        pat = re.compile(r"^\s*(?:import\s+unittest\b|from\s+unittest\b)", re.MULTILINE)

        for path in all_paths:
            if path.suffix.lower() != ".py":
                continue
            content = self._read_snippet(path)
            if not content:
                continue
            match = pat.search(content)
            if match:
                collector.add_content_pattern_evidence(
                    path,
                    match.group(0).strip(),
                    f"unittest import in {path.name}",
                )
                if len(collector.evidence) >= 5:
                    break

        if collector.has_evidence():
            return DetectionFinding(
                category=DetectionCategory.TEST_TOOL,
                name="unittest",
                confidence=ConfidenceLevel.HIGH,
                evidence=collector.get_evidence(),
            )
        return None

    def _detect_js_runner(
        self,
        tool_name: str,
        npm_deps: List[str],
        config_globs: List[str],
        import_patterns: List[str],
        inventory: FileInventory,
        all_paths: List[Path],
        all_path_set: set[Path],
    ) -> Optional[DetectionFinding]:
        collector = EvidenceCollector()
        confidence = ConfidenceLevel.HIGH
        wanted = {_normalize_pkg(d) for d in npm_deps}

        # 1. package.json dependency
        pkg_json = inventory.root / "package.json"
        if pkg_json in all_path_set:
            data = self._parse_json_file(pkg_json)
            if data:
                for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                    sec_data = data.get(section)
                    if not isinstance(sec_data, dict):
                        continue
                    for dep_name, version in sec_data.items():
                        if _normalize_pkg(dep_name) in wanted:
                            collector.add_dependency_evidence(
                                pkg_json,
                                dep_name,
                                str(version) if version is not None else None,
                                f"{tool_name} dependency '{dep_name}' declared in package.json ({section})",
                            )

        # 2. Dedicated runner config file at root
        for path in all_paths:
            if path.parent != inventory.root:
                continue
            for glob_pat in config_globs:
                if fnmatch.fnmatch(path.name, glob_pat):
                    collector.add_file_evidence(
                        path,
                        f"{tool_name} configuration file: {path.name}",
                    )
                    break

        # 3. Explicit runner import in JS/TS files
        if not collector.has_evidence() and import_patterns:
            confidence = ConfidenceLevel.MEDIUM
            compiled = [re.compile(p, re.MULTILINE) for p in import_patterns]
            for path in all_paths:
                if path.suffix.lower() not in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
                    continue
                content = self._read_snippet(path)
                if not content:
                    continue
                for pat in compiled:
                    match = pat.search(content)
                    if match:
                        collector.add_content_pattern_evidence(
                            path,
                            match.group(0).strip(),
                            f"{tool_name} import in {path.name}",
                        )
                        break
                if collector.has_evidence():
                    break

        if collector.has_evidence():
            return DetectionFinding(
                category=DetectionCategory.TEST_TOOL,
                name=tool_name,
                confidence=confidence,
                evidence=collector.get_evidence(),
            )
        return None

    def _detect_vitest(
        self,
        inventory: FileInventory,
        all_paths: List[Path],
        all_path_set: set[Path],
    ) -> Optional[DetectionFinding]:
        return self._detect_js_runner(
            tool_name="Vitest",
            npm_deps=["vitest"],
            config_globs=["vitest.config.*"],
            import_patterns=[r"""from\s+['"]vitest['"]"""],
            inventory=inventory,
            all_paths=all_paths,
            all_path_set=all_path_set,
        )

    def _detect_jest(
        self,
        inventory: FileInventory,
        all_paths: List[Path],
        all_path_set: set[Path],
    ) -> Optional[DetectionFinding]:
        return self._detect_js_runner(
            tool_name="Jest",
            npm_deps=["jest", "@jest/globals"],
            config_globs=["jest.config.*"],
            import_patterns=[r"""from\s+['"]@jest/globals['"]"""],
            inventory=inventory,
            all_paths=all_paths,
            all_path_set=all_path_set,
        )

    def _detect_playwright(
        self,
        inventory: FileInventory,
        all_paths: List[Path],
        all_path_set: set[Path],
    ) -> Optional[DetectionFinding]:
        return self._detect_js_runner(
            tool_name="Playwright",
            npm_deps=["@playwright/test", "playwright"],
            config_globs=["playwright.config.*"],
            import_patterns=[r"""from\s+['"]@playwright/test['"]"""],
            inventory=inventory,
            all_paths=all_paths,
            all_path_set=all_path_set,
        )

    def _detect_junit(
        self,
        inventory: FileInventory,
        all_paths: List[Path],
        all_path_set: set[Path],
    ) -> Optional[DetectionFinding]:
        collector = EvidenceCollector()
        confidence = ConfidenceLevel.HIGH

        for manifest_name in ("pom.xml", "build.gradle", "build.gradle.kts"):
            manifest_path = inventory.root / manifest_name
            if manifest_path not in all_path_set:
                continue
            content = self._read_snippet(manifest_path, max_bytes=32768)
            if content and re.search(r"\bjunit\b", content, re.IGNORECASE):
                collector.add_dependency_evidence(
                    manifest_path,
                    "junit",
                    description=f"JUnit dependency declared in {manifest_name}",
                )

        if not collector.has_evidence():
            confidence = ConfidenceLevel.MEDIUM
            pat = re.compile(r"^\s*import\s+org\.junit\.", re.MULTILINE)
            for path in all_paths:
                if path.suffix.lower() != ".java":
                    continue
                content = self._read_snippet(path)
                if content:
                    match = pat.search(content)
                    if match:
                        collector.add_content_pattern_evidence(
                            path,
                            match.group(0).strip(),
                            f"JUnit import in {path.name}",
                        )
                        break

        if collector.has_evidence():
            return DetectionFinding(
                category=DetectionCategory.TEST_TOOL,
                name="JUnit",
                confidence=confidence,
                evidence=collector.get_evidence(),
            )
        return None

    @staticmethod
    def _parse_json_file(path: Path) -> Optional[Dict[str, Any]]:
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            return None

    @staticmethod
    def _read_snippet(path: Path, max_bytes: int = 8192) -> Optional[str]:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                return f.read(max_bytes)
        except OSError:
            return None
