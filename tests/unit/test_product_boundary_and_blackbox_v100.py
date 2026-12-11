"""Phase 11 (Product Boundary Reasoning) & Phase 12 (Black-Box Functional Understanding) tests."""

from __future__ import annotations

from pathlib import Path

from utavo.discovery.blackbox import _infer_functional_domain_from_help, inspect_blackbox_executable
from utavo.discovery.onboarding import inspect_project_for_onboarding


def test_ai_agent_with_embedded_vision_model_classifies_as_agent_primary(tmp_path: Path) -> None:
    """General control: AI agent using an embedded YOLO/torch vision model for perception."""
    (tmp_path / "src" / "agent").mkdir(parents=True)
    (tmp_path / "src" / "perception").mkdir(parents=True)
    (tmp_path / "src" / "agent" / "planner.py").write_text(
        "class TaskPlanner:\n    def plan(self, goal):\n        return [goal]\n\n"
        "def discover_capabilities():\n    return ['click', 'type']\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "perception" / "grounder.py").write_text(
        "import torch\nfrom ultralytics import YOLO\n"
        "class ScreenGrounder:\n    def locate(self):\n        return YOLO('ui.pt')\n",
        encoding="utf-8",
    )
    rep = inspect_project_for_onboarding(tmp_path)
    assert rep.suggestions, "Expected suggestions"
    assert rep.suggestions[0].category == "ai.agent_execution"
    assert rep.suggestions[0].confidence == "high"
    assert any("embedded_ml_subsystem" in c for c in rep.internal_components)


def test_standalone_object_detector_remains_object_detector_primary(tmp_path: Path) -> None:
    """General control: standalone YOLO/PyTorch object detector with no agent planner."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "detector.py").write_text(
        "import torch\nimport torch.nn as nn\nfrom ultralytics import YOLO\n"
        "class CustomDetector(nn.Module):\n"
        "    def forward(self, x):\n        return x\n"
        "def run():\n    m = YOLO('best.pt')\n    return m\n",
        encoding="utf-8",
    )
    rep = inspect_project_for_onboarding(tmp_path)
    assert rep.suggestions
    assert rep.suggestions[0].category == "deep_learning.object_detector"


def test_blackbox_help_taxonomy_distinguishes_interface_from_functional_domain() -> None:
    dom, cat, conf, ev = _infer_functional_domain_from_help(
        "Universal runtime orchestrator with canonical vault, toolchain, manifest, isolate, and session commands",
        "software.cli_application",
    )
    assert dom == "systems"
    assert cat == "systems.runtime_orchestrator"
    assert conf == "high"
    assert ev

    # Live check on production ULVO binary if present
    ulvo_bin = Path(r"E:\Workspace\Active\ULVO\bin\ulvo.exe")
    if ulvo_bin.is_file():
        rep = inspect_blackbox_executable(ulvo_bin, run_safe_version_probe=True)
        assert rep.interface_category == "software.cli_application"
        assert rep.inferred_domain == "systems"
        assert rep.inferred_category == "systems.runtime_orchestrator"
        assert rep.read_only_verified is True
