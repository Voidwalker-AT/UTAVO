"""Framework detector for the discovery engine.

Requires explicit dependency declarations in parsed manifests or explicit
framework imports/markers in source files. Never infers frameworks from
generic filenames like main.py, app.py, index.js, or server.js alone.
"""

import json
import re
import tomllib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ...models.discovery import (
    ConfidenceLevel,
    DetectionCategory,
    DetectionFinding,
)
from ..evidence import EvidenceCollector
from ..scanner import FileInventory
from .base import BaseDetector

FRAMEWORK_DEFINITIONS: Dict[str, Dict[str, Any]] = {
    "FastAPI": {
        "ecosystem": "python",
        "dependencies": ["fastapi"],
        "import_patterns": [r"^\s*(?:from\s+fastapi\b|import\s+fastapi\b)"],
        "extensions": {".py"},
    },
    "Django": {
        "ecosystem": "python",
        "dependencies": ["django"],
        "import_patterns": [r"^\s*(?:from\s+django\b|import\s+django\b)"],
        "extensions": {".py"},
    },
    "Flask": {
        "ecosystem": "python",
        "dependencies": ["flask"],
        "import_patterns": [r"^\s*(?:from\s+flask\b|import\s+flask\b)"],
        "extensions": {".py"},
    },
    "React": {
        "ecosystem": "js",
        "dependencies": ["react", "react-dom"],
        "import_patterns": [
            r"""from\s+['"]react['"]""",
            r"""require\(\s*['"]react['"]\s*\)""",
        ],
        "extensions": {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"},
    },
    "Vue": {
        "ecosystem": "js",
        "dependencies": ["vue"],
        "import_patterns": [
            r"""from\s+['"]vue['"]""",
            r"""require\(\s*['"]vue['"]\s*\)""",
        ],
        "unique_extensions": {".vue"},
        "extensions": {".js", ".ts", ".mjs", ".cjs", ".vue"},
    },
    "Express": {
        "ecosystem": "js",
        "dependencies": ["express"],
        "import_patterns": [
            r"""from\s+['"]express['"]""",
            r"""require\(\s*['"]express['"]\s*\)""",
        ],
        "extensions": {".js", ".ts", ".mjs", ".cjs"},
    },
}


def extract_python_dependencies(manifest_path: Path) -> List[Tuple[str, Optional[str]]]:
    """Extract normalized (package_name, raw_spec) pairs from Python manifests."""
    name = manifest_path.name
    deps: List[Tuple[str, Optional[str]]] = []

    if name == "pyproject.toml":
        try:
            with open(manifest_path, "rb") as f:
                data = tomllib.load(f)
        except Exception:
            return deps

        raw_specs: List[str] = []
        project = data.get("project", {})
        if isinstance(project, dict):
            for spec in project.get("dependencies", []) or []:
                if isinstance(spec, str):
                    raw_specs.append(spec)
            opt = project.get("optional-dependencies", {}) or {}
            if isinstance(opt, dict):
                for group_specs in opt.values():
                    if isinstance(group_specs, list):
                        for spec in group_specs:
                            if isinstance(spec, str):
                                raw_specs.append(spec)

        dep_groups = data.get("dependency-groups", {}) or {}
        if isinstance(dep_groups, dict):
            for group_specs in dep_groups.values():
                if isinstance(group_specs, list):
                    for spec in group_specs:
                        if isinstance(spec, str):
                            raw_specs.append(spec)

        poetry = data.get("tool", {}).get("poetry", {})
        if isinstance(poetry, dict):
            for sec in ("dependencies", "dev-dependencies"):
                p_deps = poetry.get(sec, {})
                if isinstance(p_deps, dict):
                    for pkg, ver in p_deps.items():
                        deps.append((_normalize_pkg(pkg), str(ver) if isinstance(ver, str) else None))
            groups = poetry.get("group", {})
            if isinstance(groups, dict):
                for grp in groups.values():
                    if isinstance(grp, dict) and isinstance(grp.get("dependencies"), dict):
                        for pkg, ver in grp["dependencies"].items():
                            deps.append((_normalize_pkg(pkg), str(ver) if isinstance(ver, str) else None))

        for spec in raw_specs:
            parsed = _parse_pep508_name(spec)
            if parsed:
                deps.append(parsed)

    elif name == "requirements.txt":
        try:
            text = manifest_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return deps
        for line in text.splitlines():
            clean = line.split("#", 1)[0].strip()
            if not clean or clean.startswith("-"):
                continue
            parsed = _parse_pep508_name(clean)
            if parsed:
                deps.append(parsed)

    return deps


def _normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _parse_pep508_name(spec: str) -> Optional[Tuple[str, Optional[str]]]:
    match = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(.*)$", spec)
    if not match:
        return None
    pkg = _normalize_pkg(match.group(1))
    rest = match.group(2).strip() or None
    return (pkg, rest)


class FrameworkDetector(BaseDetector):
    """Detects frameworks from parsed dependencies or explicit source imports."""

    def __init__(self) -> None:
        super().__init__(
            name="framework_detector",
            category=DetectionCategory.FRAMEWORK,
        )

    def _detect_impl(self, inventory: FileInventory) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        all_paths = [f.path for f in inventory.files]
        all_path_set = set(all_paths)

        for fw_name, fw_def in FRAMEWORK_DEFINITIONS.items():
            finding = self._detect_from_dependencies(fw_name, fw_def, inventory, all_path_set)
            if finding:
                findings.append(finding)
                continue

            finding = self._detect_from_source_imports(fw_name, fw_def, all_paths)
            if finding:
                findings.append(finding)

        return findings

    def _detect_from_dependencies(
        self,
        fw_name: str,
        fw_def: Dict[str, Any],
        inventory: FileInventory,
        all_path_set: set[Path],
    ) -> Optional[DetectionFinding]:
        collector = EvidenceCollector()
        wanted = {_normalize_pkg(d) for d in fw_def["dependencies"]}
        ecosystem = fw_def["ecosystem"]

        if ecosystem == "js":
            pkg_json = inventory.root / "package.json"
            if pkg_json in all_path_set:
                data = self._parse_package_json(pkg_json)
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
                                    f"{fw_name} dependency '{dep_name}' declared in package.json ({section})",
                                )
        elif ecosystem == "python":
            for manifest_name in ("pyproject.toml", "requirements.txt"):
                manifest_path = inventory.root / manifest_name
                if manifest_path not in all_path_set:
                    continue
                for pkg, spec in extract_python_dependencies(manifest_path):
                    if pkg in wanted:
                        collector.add_dependency_evidence(
                            manifest_path,
                            pkg,
                            spec,
                            f"{fw_name} dependency '{pkg}' declared in {manifest_name}",
                        )

        if collector.has_evidence():
            return DetectionFinding(
                category=DetectionCategory.FRAMEWORK,
                name=fw_name,
                confidence=ConfidenceLevel.HIGH,
                evidence=collector.get_evidence(),
            )
        return None

    def _detect_from_source_imports(
        self,
        fw_name: str,
        fw_def: Dict[str, Any],
        all_paths: List[Path],
    ) -> Optional[DetectionFinding]:
        collector = EvidenceCollector()
        unique_exts = fw_def.get("unique_extensions", set())
        if unique_exts:
            for path in all_paths:
                if path.suffix.lower() in unique_exts:
                    collector.add_file_evidence(
                        path,
                        f"{fw_name} single-file component: {path.name}",
                    )
                    if len(collector.evidence) >= 5:
                        break

        extensions = fw_def.get("extensions", set())
        patterns = [re.compile(p, re.MULTILINE) for p in fw_def.get("import_patterns", [])]
        if patterns and not collector.has_evidence():
            for path in all_paths:
                if path.suffix.lower() not in extensions:
                    continue
                content = self._read_snippet(path)
                if not content:
                    continue
                for pat in patterns:
                    match = pat.search(content)
                    if match:
                        collector.add_content_pattern_evidence(
                            path,
                            match.group(0).strip(),
                            f"{fw_name} import found in {path.name}",
                        )
                        break
                if len(collector.evidence) >= 5:
                    break

        if collector.has_evidence():
            return DetectionFinding(
                category=DetectionCategory.FRAMEWORK,
                name=fw_name,
                confidence=ConfidenceLevel.MEDIUM,
                evidence=collector.get_evidence(),
            )
        return None

    @staticmethod
    def _parse_package_json(path: Path) -> Optional[Dict[str, Any]]:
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
