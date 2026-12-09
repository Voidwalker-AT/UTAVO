"""Evidence-backed read-only universal product discovery and onboarding suggestions (Milestone 8)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from pydantic import BaseModel, Field

_IGNORED_DIRS = frozenset(
    {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build"}
)
_MAX_FILES_SCANNED = 200
_MAX_FILE_BYTES = 65_536


class OnboardingEvidence(BaseModel):
    signal: str
    file_path: str
    detail: str


class ClassificationSuggestion(BaseModel):
    domain: str
    category: str
    confidence: str  # "high" | "medium" | "low"
    evidence: List[OnboardingEvidence] = Field(default_factory=list)
    suggested_binding_template: Dict[str, Any] = Field(default_factory=dict)


class OnboardingReport(BaseModel):
    project_root: str
    auto_applied: bool = False
    requires_explicit_classification: bool = True
    ulvo_manifest_present: bool = False
    l4_tests_detected: bool = False
    files_scanned: int = 0
    ambiguous_or_insufficient: bool = False
    suggestions: List[ClassificationSuggestion] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


def _iter_source_files(root: Path) -> List[Path]:
    found: List[Path] = []
    for p in sorted(root.rglob("*")):
        if len(found) >= _MAX_FILES_SCANNED:
            break
        if any(part in _IGNORED_DIRS for part in p.relative_to(root).parts):
            continue
        if p.is_file() and p.suffix.lower() in {".py", ".toml", ".json", ".sql", ".js", ".ts", ".rs", ".go"}:
            found.append(p)
    return found


def _read_bounded_text(p: Path) -> str:
    try:
        raw = p.read_bytes()[:_MAX_FILE_BYTES]
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def _binding_template(category: str) -> Dict[str, Any]:
    if category == "software.cli_application":
        return {"cli_entrypoint": ["<executable_or_python_cmd>"]}
    if category == "networking.http_api":
        return {
            "http_binding": {
                "base_url": "http://127.0.0.1:<port>",
                "health_path": "/health",
                "items_path": "/items",
            }
        }
    if category == "database.relational":
        return {"db_binding": {"engine": "sqlite", "dsn": ":memory:"}}
    if category == "software.background_service":
        return {
            "lifecycle_binding": {
                "start_command": ["python", "<service_script.py>"],
                "readiness_file": ".utavo_ready",
                "readiness_marker": "READY",
                "health_marker": "HEALTHY",
            }
        }
    if category == "software.desktop_application":
        return {
            "lifecycle_binding": {
                "start_command": ["python", "<app_script.py>"],
                "invalid_config_command": ["python", "<app_script.py>", "--bad-config"],
                "readiness_file": ".utavo_ready",
                "readiness_marker": "READY",
            }
        }
    if category == "systems.utility":
        return {
            "utility_binding": {
                "command": ["python", "<utility.py>"],
                "invalid_command": ["python", "<utility.py>", "--bad-arg"],
                "expected_output": "output.txt",
            }
        }
    if category.startswith("deep_learning."):
        return {"binding_type": "python_callable", "module": "<module>", "callable": "<fn>"}
    return {}


def inspect_project_for_onboarding(project_root: Path) -> OnboardingReport:
    """Inspect a project directory read-only and emit evidence-backed classification suggestions."""
    root = project_root.resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Project directory does not exist: {root}")

    ulvo_present = (root / ".ulvo" / "manifest.toml").is_file()
    files = _iter_source_files(root)
    l4_tests = any(
        ("tests" in f.relative_to(root).parts or f.name.startswith("test_") or f.name in ("verify.py", "verify_ulvo.py") or f.name.startswith("verify_") or f.name.startswith("validate_")) and f.suffix == ".py"
        for f in files
    )

    ev_by_cat: Dict[str, List[OnboardingEvidence]] = {}
    domain_by_cat: Dict[str, str] = {
        "software.cli_application": "software",
        "networking.http_api": "networking",
        "database.relational": "database",
        "software.background_service": "software",
        "software.desktop_application": "software",
        "systems.utility": "systems",
        "deep_learning.model_experiment": "deep_learning",
        "deep_learning.automatic_differentiation_engine": "deep_learning",
    }

    def _add(cat: str, signal: str, rel: str, detail: str) -> None:
        ev_by_cat.setdefault(cat, []).append(
            OnboardingEvidence(signal=signal, file_path=rel, detail=detail)
        )

    for f in files:
        rel = str(f.relative_to(root)).replace("\\", "/")
        # Skip test files when inferring product category so test mocks don't mislead classification
        if "tests/" in rel or f.name.startswith("test_") or f.name in ("verify.py", "verify_ulvo.py") or f.name.startswith("verify_") or f.name.startswith("validate_"):
            continue
        text = _read_bounded_text(f)
        if not text.strip():
            continue

        if f.name == "pyproject.toml":
            if "[project.scripts]" in text:
                _add("software.cli_application", "pyproject_scripts", rel, "Declares [project.scripts] console entrypoints")

        if f.suffix == ".py":
            if any(tok in text for tok in ("typer.Typer", "click.command", "argparse.ArgumentParser")):
                _add("software.cli_application", "cli_framework", rel, "Uses Python CLI argument parsing framework")
            if any(tok in text for tok in ("FastAPI(", "Flask(", "BaseHTTPRequestHandler", "ThreadingHTTPServer", "HTTPServer(")):
                _add("networking.http_api", "http_server_code", rel, "Defines HTTP server or web API handler")
            if any(tok in text for tok in ("sqlite3.connect", "psycopg", "sqlalchemy", "CREATE TABLE")):
                _add("database.relational", "sql_database_code", rel, "Uses relational SQL database driver or DDL")
            if "serve_forever" in text and "SIGTERM" in text:
                _add("software.background_service", "service_signal_loop", rel, "Implements long-running service loop with SIGTERM handling")
            if any(tok in text for tok in ("import tkinter", "from PyQt", "from PySide")):
                _add("software.desktop_application", "gui_toolkit", rel, "Imports desktop GUI toolkit")
            if "UTAVO_DISPOSABLE_DIR" in text or ("subprocess.Popen" in text and "argparse" in text):
                _add("systems.utility", "system_process_utility", rel, "Implements subprocess/filesystem system utility")
            if any(tok in text for tok in ("import torch", "from torch", "import torchvision", "import tensorflow", "import keras", "import ultralytics", "import timm", "import transformers")):
                _add("deep_learning.model_experiment", "dl_framework_import", rel, "Imports a deep learning framework for model training, inference, or experimentation")
            if any(tok in text for tok in ("def backward(", "class Tensor")):
                _add("deep_learning.automatic_differentiation_engine", "tensor_autodiff_code", rel, "Defines custom tensor or automatic differentiation constructs")

        if f.suffix == ".sql" and "CREATE TABLE" in text.upper():
            _add("database.relational", "sql_schema_file", rel, "Contains SQL DDL CREATE TABLE statements")

    suggestions: List[ClassificationSuggestion] = []
    for cat, evs in ev_by_cat.items():
        # Deduplicate signals
        distinct_signals = {e.signal for e in evs}
        confidence = "high" if len(distinct_signals) >= 2 else "medium"
        suggestions.append(
            ClassificationSuggestion(
                domain=domain_by_cat[cat],
                category=cat,
                confidence=confidence,
                evidence=evs[:10],
                suggested_binding_template=_binding_template(cat),
            )
        )

    suggestions.sort(key=lambda s: (0 if s.confidence == "high" else 1, -len(s.evidence), s.category))

    warnings: List[str] = []
    if not ulvo_present:
        warnings.append("Missing .ulvo/manifest.toml; run 'ulvo migrate apply' before ULVO-managed verification.")
    ambiguous = len(suggestions) == 0
    if ambiguous:
        warnings.append(
            "No concrete executable/code signals matched a known UTAVO profile; inspect manually and classify explicitly."
        )

    return OnboardingReport(
        project_root=str(root),
        auto_applied=False,
        requires_explicit_classification=True,
        ulvo_manifest_present=ulvo_present,
        l4_tests_detected=l4_tests,
        files_scanned=len(files),
        ambiguous_or_insufficient=ambiguous,
        suggestions=suggestions,
        warnings=warnings,
    )
