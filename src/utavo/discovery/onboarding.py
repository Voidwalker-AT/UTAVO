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
    suggested_capabilities: List[str] = Field(default_factory=list)
    capability_evidence: Dict[str, List[str]] = Field(default_factory=dict)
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
    if category in {
        "deep_learning.model_experiment",
        "deep_learning.image_classifier",
        "deep_learning.sequence_model",
        "deep_learning.generative_model",
        "deep_learning.vision_multimodal",
    }:
        return {
            "dl_model_binding": {
                "module_path": "<relative_module.py>",
                "model_class": "<NnModuleClassName>",
                "input_shape": [2, 3, 32, 32],
                "expected_output_shape": [2, 10],
                "device": "cpu",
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
    dl_files_scanned: List[tuple[str, str]] = []
    dl_cap_ev: Dict[str, List[str]] = {}
    domain_by_cat: Dict[str, str] = {
        "software.cli_application": "software",
        "networking.http_api": "networking",
        "database.relational": "database",
        "software.background_service": "software",
        "software.desktop_application": "software",
        "systems.utility": "systems",
        "deep_learning.model_experiment": "deep_learning",
        "deep_learning.image_classifier": "deep_learning",
        "deep_learning.sequence_model": "deep_learning",
        "deep_learning.generative_model": "deep_learning",
        "deep_learning.vision_multimodal": "deep_learning",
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
                dl_files_scanned.append((rel, text))
            if any(tok in text for tok in ("def backward(", "class Tensor")):
                _add("deep_learning.automatic_differentiation_engine", "tensor_autodiff_code", rel, "Defines custom tensor or automatic differentiation constructs")

        if f.suffix == ".sql" and "CREATE TABLE" in text.upper():
            _add("database.relational", "sql_schema_file", rel, "Contains SQL DDL CREATE TABLE statements")
        if f.name in ("requirements.lock", "requirements.txt") and any(k in text.lower() for k in ("torch==", "torchvision==", "tensorflow==")):
            if "deep_learning.model_experiment" not in ev_by_cat:
                _add("deep_learning.model_experiment", "dl_dependency_manifest", rel, "Declares deep learning framework dependencies in manifest/lockfile")


    # Evidence-based deep learning category refinement and capability discovery (general-purpose signals only)
    if dl_files_scanned:
        ckpt_files = [
            str(cp.relative_to(root)).replace("\\", "/")
            for cp in sorted(root.rglob("*"))
            if cp.is_file()
            and cp.suffix.lower() in {".pt", ".pth", ".ckpt", ".safetensors"}
            and not any(part in _IGNORED_DIRS for part in cp.relative_to(root).parts)
        ]
        if ckpt_files:
            dl_cap_ev["dl.checkpoint_artifact"] = ckpt_files[:5]
        if (root / "verify.py").is_file():
            dl_cap_ev["dl.verification_entrypoint"] = ["verify.py"]

        vision_ev: List[OnboardingEvidence] = []
        cls_head_ev: List[OnboardingEvidence] = []
        seq_ev: List[OnboardingEvidence] = []
        gen_ev: List[OnboardingEvidence] = []
        text_modal_ev: List[OnboardingEvidence] = []
        detect_ev: List[OnboardingEvidence] = []

        for rel, text in dl_files_scanned:
            low = text.lower()
            if "nn.module" in low or "module):" in low:
                dl_cap_ev.setdefault("dl.behavioral_model_binding", []).append(rel)
                dl_cap_ev.setdefault("dl.behavioral_training_binding", []).append(rel)
                dl_cap_ev.setdefault("dl.behavioral_checkpoint_binding", []).append(rel)
            if (".backward(" in text and ".step(" in text) or "optimizer" in low:
                dl_cap_ev.setdefault("dl.training_pipeline", []).append(rel)
            if any(k in low for k in ("train_test_split", "random_split", "val_loader", "test_loader", "stratified", "validation")):
                dl_cap_ev.setdefault("dl.data_leakage_guard", []).append(rel)
            if any(k in low for k in ("torch.cuda", ".to(device)", ".to(self.device)", "mps")):
                dl_cap_ev.setdefault("dl.gpu_acceleration", []).append(rel)

            if any(k in text for k in ("Conv2d", "torchvision", "resnet", "vgg", "ImageFolder", "MNIST", "CIFAR", "ResNet")):
                vision_ev.append(OnboardingEvidence(signal="dl_vision_architecture", file_path=rel, detail="Uses convolutional/vision layers or image backbones"))
            if any(k in text for k in ("CrossEntropyLoss", "num_classes")) or ("logits" in low and ("class" in low or "label" in low)):
                cls_head_ev.append(OnboardingEvidence(signal="dl_classification_head", file_path=rel, detail="Implements multi-class classification logits or CrossEntropyLoss"))
            if any(k in text for k in ("nn.LSTM", "nn.GRU", "nn.RNN", "pack_padded_sequence", "Attention", "Seq2Seq", "TransformerEncoder", "TransformerDecoder")):
                seq_ev.append(OnboardingEvidence(signal="dl_sequence_architecture", file_path=rel, detail="Uses recurrent, attention, or sequence modeling layers"))
            if any(k in text for k in ("nn.Embedding", "vocab_size", "captions", "tokenizer")) or ("caption" in low and "vocab" in low):
                text_modal_ev.append(OnboardingEvidence(signal="dl_text_token_modality", file_path=rel, detail="Processes discrete token/vocabulary or caption sequences"))
            if any(k in text for k in ("ConvTranspose2d", "reparameterize", "latent_dim", "class Discriminator", "class Generator", "kl_divergence", "class VAE")):
                gen_ev.append(OnboardingEvidence(signal="dl_generative_architecture", file_path=rel, detail="Implements generative latent sampling, VAE, or GAN architecture"))
            if any(k in low for k in ("ultralytics", "yolo", "objectdetector", "bounding box", "nms")):
                detect_ev.append(OnboardingEvidence(signal="dl_object_detection", file_path=rel, detail="Implements object detection pipeline"))

        base_dl_ev = ev_by_cat.get("deep_learning.model_experiment", [])
        if vision_ev and text_modal_ev and seq_ev and not detect_ev:
            ev_by_cat["deep_learning.vision_multimodal"] = base_dl_ev[:2] + vision_ev[:2] + text_modal_ev[:2] + seq_ev[:2]
        elif gen_ev and not detect_ev:
            ev_by_cat["deep_learning.generative_model"] = base_dl_ev[:2] + gen_ev[:4]
        elif seq_ev and not vision_ev and not detect_ev:
            ev_by_cat["deep_learning.sequence_model"] = base_dl_ev[:2] + seq_ev[:3] + text_modal_ev[:2]
        elif vision_ev and cls_head_ev and not seq_ev and not gen_ev and not detect_ev:
            ev_by_cat["deep_learning.image_classifier"] = base_dl_ev[:2] + vision_ev[:2] + cls_head_ev[:2]

    suggestions: List[ClassificationSuggestion] = []
    for cat, evs in ev_by_cat.items():
        # Deduplicate signals
        distinct_signals = {e.signal for e in evs}
        confidence = "high" if len(distinct_signals) >= 2 else "medium"
        is_dl_model_cat = cat in {
            "deep_learning.model_experiment",
            "deep_learning.image_classifier",
            "deep_learning.sequence_model",
            "deep_learning.generative_model",
            "deep_learning.vision_multimodal",
        }
        suggestions.append(
            ClassificationSuggestion(
                domain=domain_by_cat[cat],
                category=cat,
                confidence=confidence,
                evidence=evs[:10],
                suggested_capabilities=sorted(dl_cap_ev.keys()) if is_dl_model_cat else [],
                capability_evidence={k: sorted(set(v))[:5] for k, v in dl_cap_ev.items()} if is_dl_model_cat else {},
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
