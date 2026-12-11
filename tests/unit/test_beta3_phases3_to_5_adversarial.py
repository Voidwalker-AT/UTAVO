"""Adversarial regression tests for Phases 3, 4, and 5 (multi-language discovery, mandatory category contracts, end-to-end V3 robustness)."""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from uuid import uuid4

import pytest

from utavo.catalog.loader import load_default_catalog
from utavo.discovery.onboarding import inspect_project_for_onboarding
from utavo.execution.ulvo_dl_model_experiment_adapter import UlvoDlModelExperimentAdapter
from utavo.models.qualification import ProductClassification, QualificationVerdict, RequirementVerdict
from utavo.catalog.resolver import resolve_qualification_plan


def test_phase3_multilanguage_discovery_and_internal_storage_separation(tmp_path: Path) -> None:
    # 1. TypeScript CLI + Protocol Bridge + AI Interpreter (like AI-Bridge)
    ts_proj = tmp_path / "ts_bridge"
    (ts_proj / "src" / "protocol").mkdir(parents=True)
    (ts_proj / "src" / "interpreter").mkdir(parents=True)
    (ts_proj / "package.json").write_text('{"name":"bridge","dependencies":{"zod":"^4.0.0"}}', encoding="utf-8")
    (ts_proj / "src" / "index.ts").write_text(
        'const input = process.argv.slice(2);\nif (!input.length) { console.error("Usage: bridge <cmd>"); process.exit(1); }\n',
        encoding="utf-8",
    )
    (ts_proj / "src" / "protocol" / "control.ts").write_text(
        "export function parseControlCommand(x: string) { return x; }\n", encoding="utf-8"
    )
    (ts_proj / "src" / "interpreter" / "ollama.ts").write_text(
        "export async function interpret(s: string) { return { action: s }; }\n", encoding="utf-8"
    )
    rep_ts = inspect_project_for_onboarding(ts_proj)
    ts_cats = {s.category for s in rep_ts.suggestions}
    assert "software.cli_application" in ts_cats
    assert "networking.protocol_bridge" in ts_cats
    assert "ai.agent_execution" in ts_cats
    assert rep_ts.scan_truncated is False

    # 2. C#/.NET CLI + Process/Terminal Utility (like WorkCtlNext)
    cs_proj = tmp_path / "cs_tool"
    (cs_proj / "src" / "Terminal").mkdir(parents=True)
    (cs_proj / "src" / "Tool.csproj").write_text(
        "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><OutputType>Exe</OutputType><AssemblyName>my-tool</AssemblyName></PropertyGroup></Project>",
        encoding="utf-8",
    )
    (cs_proj / "src" / "Program.cs").write_text("class Program { static void Main(string[] args) {} }", encoding="utf-8")
    (cs_proj / "src" / "Terminal" / "Runner.cs").write_text("var psi = new ProcessStartInfo();", encoding="utf-8")
    rep_cs = inspect_project_for_onboarding(cs_proj)
    cs_cats = {s.category for s in rep_cs.suggestions}
    assert "software.cli_application" in cs_cats
    assert "systems.utility" in cs_cats

    # 3. Internal SQLite storage WITHOUT .sql schema DDL must NOT be classified as database.relational product
    app_sqlite = tmp_path / "cli_with_internal_sqlite"
    app_sqlite.mkdir()
    (app_sqlite / "app.py").write_text(
        "import argparse, sqlite3\n"
        "p = argparse.ArgumentParser()\n"
        "conn = sqlite3.connect(':memory:')\n",
        encoding="utf-8",
    )
    rep_sq = inspect_project_for_onboarding(app_sqlite)
    sq_cats = {s.category for s in rep_sq.suggestions}
    assert "software.cli_application" in sq_cats
    assert "database.relational" not in sq_cats
    assert any("internal_storage:sqlite" in ic for ic in rep_sq.internal_components)


def test_phase4_category_defining_requirement_never_silently_disappears() -> None:
    cat = load_default_catalog()
    # Even WITHOUT dl.behavioral_model_binding capability, deep_learning.object_detector MUST resolve dl.category.object_detector_contract!
    cls = ProductClassification(
        project_id=uuid4(),
        domains=["deep_learning"],
        categories=["deep_learning.object_detector"],
        capabilities=[],
        contract={},
    )
    plan = resolve_qualification_plan(cat, cls)
    req_ids = {r.requirement_id for r in plan.applicable_requirements}
    assert "dl.category.object_detector_contract" in req_ids


@pytest.mark.skipif(not (os.environ.get("UTAVO_CANDIDATE_ULVO") or shutil.which("ulvo")), reason="ULVO CLI required")
def test_phase5_end_to_end_v3_robustness_and_object_detector_via_ulvo(tmp_path: Path) -> None:
    ulvo_exe = os.environ.get("UTAVO_CANDIDATE_ULVO") or shutil.which("ulvo")
    assert ulvo_exe
    cat = load_default_catalog()
    adapter = UlvoDlModelExperimentAdapter(evidence_root=tmp_path / "ev", ulvo_bin=ulvo_exe, timeout_seconds=150.0)

    def _make_detector(root: Path, defective: bool) -> Path:
        root.mkdir(parents=True, exist_ok=True)
        (root / ".ulvo").mkdir(exist_ok=True)
        (root / ".ulvo" / "manifest.toml").write_text(
            'schema_version = 1\n\n[project]\nname = "det_ctrl"\nversion = "0.1.0"\necosystem = "python"\n\n'
            '[runtimes]\npython = ">=3.12"\n\n[package_manager]\nname = "uv"\nrequirements = ["requirements.txt"]\n',
            encoding="utf-8",
        )
        (root / "requirements.txt").write_text("torch>=2.0\n", encoding="utf-8")
        if not defective:
            code = (
                "import random, torch, torch.nn as nn\n"
                "torch.manual_seed(42)\n"
                "random.seed(42)\n"
                "class GoodDetector(nn.Module):\n"
                "    def __init__(self):\n"
                "        super().__init__()\n"
                "        self.conv = nn.Conv2d(3, 8, kernel_size=3, padding=1)\n"
                "        self.head = nn.Linear(8, 5)\n"
                "    def forward(self, x):\n"
                "        h = self.conv(x).mean(dim=(2, 3))\n"
                "        raw = self.head(h)\n"
                "        x1 = torch.sigmoid(raw[:, 0:1]) * 0.4\n"
                "        y1 = torch.sigmoid(raw[:, 1:2]) * 0.4\n"
                "        x2 = x1 + torch.sigmoid(raw[:, 2:3]) * 0.5\n"
                "        y2 = y1 + torch.sigmoid(raw[:, 3:4]) * 0.5\n"
                "        boxes = torch.cat([x1, y1, x2, y2], dim=1)\n"
                "        scores = torch.sigmoid(raw[:, 4:5])\n"
                "        return {'boxes': boxes, 'scores': scores}\n"
            )
            cls_name = "GoodDetector"
        else:
            code = (
                "import random, torch, torch.nn as nn\n"
                "torch.manual_seed(42)\n"
                "random.seed(42)\n"
                "class BadDetector(nn.Module):\n"
                "    def __init__(self):\n"
                "        super().__init__()\n"
                "        self.w = nn.Parameter(torch.ones(1))\n"
                "    def forward(self, x):\n"
                "        # Defective: inverted boxes (x2 < x1) AND ignores input shape AND explodes on 1e3 scale\n"
                "        b = x.shape[0]\n"
                "        boxes = torch.tensor([[0.9, 0.9, 0.1, 0.1]], dtype=torch.float32).repeat(b, 1) * self.w\n"
                "        scores = torch.full((b, 1), float('nan'))\n"
                "        return {'boxes': boxes, 'scores': scores}\n"
            )
            cls_name = "BadDetector"
        (root / "detector.py").write_text(code, encoding="utf-8")
        return root, cls_name

    # 1. Positive end-to-end V2 object detector + V3 robustness (reuse one validated scoped session for pos_dir)
    from utavo.execution.ulvo_agent_client import UlvoNativeAgentClient
    pos_dir, pos_cls_name = _make_detector(tmp_path / "pos_det", defective=False)
    pos_client = UlvoNativeAgentClient(ulvo_bin=ulvo_exe)
    pos_sess = pos_client.start_session(pos_dir, prep_timeout_seconds=180.0)
    pos_sid = pos_sess["session_id"] if pos_sess.get("ok") else None
    try:
        cls_pos = ProductClassification(
            project_id=uuid4(),
            domains=["deep_learning"],
            categories=["deep_learning.object_detector"],
            capabilities=["dl.behavioral_model_binding", "dl.robustness_v3"],
            contract={
                "dl_model_binding": {
                    "module_path": "detector",
                    "model_class": pos_cls_name,
                    "input_shape": [2, 3, 16, 16],
                    "output_key": "boxes",
                    "device": "cpu",
                }
            },
        )
        plan_pos = resolve_qualification_plan(cat, cls_pos)
        run_pos = adapter.execute_plan(pos_dir, cls_pos, plan_pos, approved=True, expected_plan_id=plan_pos.plan_id, project_name="pos_det", reuse_session_id=pos_sid)
        rmap_pos = {r.requirement_id: r for r in run_pos.results}
        assert rmap_pos["dl.category.object_detector_contract"].verdict == RequirementVerdict.PASSED, rmap_pos["dl.category.object_detector_contract"].message
        assert rmap_pos["dl.robustness.numerical_and_shape_perturbation"].verdict == RequirementVerdict.PASSED, rmap_pos["dl.robustness.numerical_and_shape_perturbation"].message
        assert rmap_pos["dl.robustness.numerical_and_shape_perturbation"].details.get("verification_depth") == "V3_robustness"

        # 2. Defective end-to-end V2 object detector + V3 robustness -> MUST FAIL!
        bad_dir, bad_cls_name = _make_detector(tmp_path / "bad_det", defective=True)
        cls_bad = ProductClassification(
            project_id=uuid4(),
            domains=["deep_learning"],
            categories=["deep_learning.object_detector"],
            capabilities=["dl.behavioral_model_binding", "dl.robustness_v3"],
            contract={
                "dl_model_binding": {
                    "module_path": "detector",
                    "model_class": bad_cls_name,
                    "input_shape": [2, 3, 16, 16],
                    "output_key": "boxes",
                    "device": "cpu",
                }
            },
        )
        plan_bad = resolve_qualification_plan(cat, cls_bad)
        run_bad = adapter.execute_plan(bad_dir, cls_bad, plan_bad, approved=True, expected_plan_id=plan_bad.plan_id, project_name="bad_det")
        rmap_bad = {r.requirement_id: r for r in run_bad.results}
        assert rmap_bad["dl.category.object_detector_contract"].verdict == RequirementVerdict.FAILED
        assert rmap_bad["dl.robustness.numerical_and_shape_perturbation"].verdict == RequirementVerdict.FAILED
        assert run_bad.verdict == QualificationVerdict.NOT_QUALIFIED

        # 3. Missing binding on object_detector -> dl.category.object_detector_contract MUST be BLOCKED (never passed or omitted!)
        cls_nobind = ProductClassification(
            project_id=uuid4(),
            domains=["deep_learning"],
            categories=["deep_learning.object_detector"],
            capabilities=[],
            contract={},
        )
        plan_nobind = resolve_qualification_plan(cat, cls_nobind)
        run_nobind = adapter.execute_plan(pos_dir, cls_nobind, plan_nobind, approved=True, expected_plan_id=plan_nobind.plan_id, project_name="nobind_det", reuse_session_id=pos_sid)
        rmap_nb = {r.requirement_id: r for r in run_nobind.results}
        assert "dl.category.object_detector_contract" in rmap_nb
        assert rmap_nb["dl.category.object_detector_contract"].verdict == RequirementVerdict.BLOCKED
    finally:
        if pos_sid:
            pos_client.close_session(pos_sid)
