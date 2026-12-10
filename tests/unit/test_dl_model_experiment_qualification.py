"""Unit & disposable positive/negative control tests for reusable DL model & experiment qualification."""

from __future__ import annotations

import json
import os
import shutil
import struct
import zipfile
from pathlib import Path
from uuid import uuid4

import pytest

from utavo.catalog.loader import load_default_catalog
from utavo.catalog.resolver import resolve_qualification_plan
from utavo.discovery.onboarding import inspect_project_for_onboarding
from utavo.execution.dl_model_experiment_reference import evaluate_dl_model_experiment_observations
from utavo.execution.ulvo_dl_model_experiment_adapter import UlvoDlModelExperimentAdapter
from utavo.models.qualification import (
    ProductClassification,
    QualificationVerdict,
    RequirementVerdict,
)


def _write_minimal_npz(path: Path, values: list[float]) -> None:
    """Write a standard NumPy .npz archive using only Python stdlib (no numpy dependency in UTAVO)."""
    header_dict = f"{{'descr': '<f8', 'fortran_order': False, 'shape': ({len(values)},), }}"
    header_bytes = header_dict.encode("latin1")
    # Pad header so magic(6)+ver(2)+hlen(2)+header+newline is multiple of 64
    pad_len = (64 - ((10 + len(header_bytes) + 1) % 64)) % 64
    header = header_bytes + (b" " * pad_len) + b"\n"
    npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header + struct.pack(f"<{len(values)}d", *values)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("w.npy", npy)


def _create_clean_dl_control(root: Path, include_nan_ckpt: bool = False) -> None:
    (root / ".ulvo").mkdir(parents=True, exist_ok=True)
    (root / ".ulvo" / "manifest.toml").write_text(
        'schema_version = 1\nname = "dl-control"\n[runtimes]\npython = ">=3.11"\n',
        encoding="utf-8",
    )
    (root / "requirements.txt").write_text("numpy\n", encoding="utf-8")
    (root / "train.py").write_text(
        "import random\n"
        "SEED = 42\n"
        "random.seed(SEED)\n"
        "def train_step(model, optimizer, x, y, torch_mod=None):\n"
        "    if torch_mod is not None:\n"
        "        device = torch_mod.device('cuda' if torch_mod.cuda.is_available() else 'cpu')\n"
        "        x = x.to(device)\n"
        "        optimizer.zero_grad()\n"
        "        loss = ((x - y) ** 2).mean()\n"
        "        loss.backward()\n"
        "        optimizer.step()\n"
        "        return float(loss)\n"
        "    return 0.0\n",
        encoding="utf-8",
    )
    (root / "split_guard.py").write_text(
        "def check_leakage(train_ids, test_ids):\n"
        "    assert set(train_ids).isdisjoint(set(test_ids))\n",
        encoding="utf-8",
    )
    (root / "verify.py").write_text("print('L4_CONTROL_OK')\n", encoding="utf-8")
    (root / "outputs").mkdir(exist_ok=True)
    (root / "outputs" / "metrics_summary.json").write_text(
        json.dumps({"accuracy": 0.95, "loss": 0.12}),
        encoding="utf-8",
    )
    vals = [1.0, float("nan"), 3.0] if include_nan_ckpt else [1.0, 2.0, 3.0]
    _write_minimal_npz(root / "outputs" / "model_weights.npz", vals)


def test_catalog_contains_reusable_dl_model_experiment_profiles_and_deduplicates():
    cat = load_default_catalog()
    expected_profiles = {
        "deep_learning.model_experiment",
        "deep_learning.image_classifier",
        "deep_learning.sequence_model",
        "deep_learning.vision_multimodal",
        "deep_learning.generative_model",
    }
    assert expected_profiles.issubset(set(cat.profiles.keys()))

    cls = ProductClassification(
        project_id=uuid4(),
        domains=["deep_learning"],
        categories=["deep_learning.model_experiment", "deep_learning.image_classifier"],
        capabilities=["dl.checkpoint_artifact", "dl.training_pipeline"],
    )
    plan = resolve_qualification_plan(cat, cls)
    req_ids = [r.requirement_id for r in plan.applicable_requirements]
    assert len(req_ids) == len(set(req_ids)), "Duplicate requirement IDs in multi-profile plan!"
    assert "universal.ulvo_runtime_resolvable" in req_ids
    assert "dl.model.framework_runtime_probe" in req_ids
    assert "dl.capability.checkpoint_integrity" in req_ids
    assert "dl.capability.training_pipeline_structure" in req_ids


def test_reference_evaluator_positive_and_negative_controls():
    v, _, _ = evaluate_dl_model_experiment_observations(
        "dl.model.source_syntax_integrity", {"python_files_scanned": 3, "syntax_errors": []}
    )
    assert v == RequirementVerdict.PASSED

    v, _, _ = evaluate_dl_model_experiment_observations(
        "dl.model.source_syntax_integrity", {"python_files_scanned": 3, "syntax_errors": ["bad.py:1: invalid syntax"]}
    )
    assert v == RequirementVerdict.FAILED

    v, _, _ = evaluate_dl_model_experiment_observations(
        "dl.model.finite_artifact_metrics",
        {"metric_files_checked": ["metrics.json"], "corrupt_files": [], "non_finite_entries": ["metrics.json.loss=nan"]},
    )
    assert v == RequirementVerdict.FAILED

    v, _, _ = evaluate_dl_model_experiment_observations(
        "dl.model.reproducibility_controls", {"seed_control_files": []}
    )
    assert v == RequirementVerdict.FAILED


def test_onboarding_suggests_valid_dl_profile_and_detects_verify_py(tmp_path: Path):
    proj = tmp_path / "dl_proj"
    proj.mkdir()
    (proj / "model.py").write_text(
        "import torch\n"
        "import torch.nn as nn\n\n"
        "class TinyNet(nn.Module):\n"
        "    def __init__(self):\n"
        "        super().__init__()\n"
        "        self.fc = nn.Linear(4, 2)\n"
        "    def forward(self, x):\n"
        "        return self.fc(x)\n",
        encoding="utf-8",
    )
    (proj / "verify.py").write_text("print('ok')\n", encoding="utf-8")

    rep = inspect_project_for_onboarding(proj)
    cats = [s.category for s in rep.suggestions]
    assert "deep_learning.model_experiment" in cats
    assert "deep_learning.tensor_engine" not in cats
    assert rep.l4_tests_detected is True

    # Negative: unused framework imports alone must NOT trigger DL classification
    weak_dl = tmp_path / "weak_dl_proj"
    weak_dl.mkdir()
    (weak_dl / "model.py").write_text("import torch\nimport torch.nn as nn\n", encoding="utf-8")
    rep_weak = inspect_project_for_onboarding(weak_dl)
    assert "deep_learning.model_experiment" not in [s.category for s in rep_weak.suggestions]
    assert any("unused import" in w for w in rep_weak.ignored_weak_signals)

    non_dl = tmp_path / "cli_proj"
    non_dl.mkdir()
    (non_dl / "cli.py").write_text("import argparse\nparser = argparse.ArgumentParser()\n", encoding="utf-8")
    rep_cli = inspect_project_for_onboarding(non_dl)
    assert "deep_learning.model_experiment" not in [s.category for s in rep_cli.suggestions]


def test_live_ulvo_positive_and_defective_dl_controls(tmp_path: Path):
    ulvo_exe = os.environ.get("UTAVO_CANDIDATE_ULVO") or shutil.which("ulvo")
    if not ulvo_exe or not Path(ulvo_exe).is_file():
        pytest.skip("ulvo binary not installed")

    cat = load_default_catalog()
    cls = ProductClassification(
        project_id=uuid4(),
        domains=["deep_learning"],
        categories=["deep_learning.model_experiment"],
        capabilities=[
            "dl.checkpoint_artifact",
            "dl.training_pipeline",
            "dl.data_leakage_guard",
            "dl.gpu_acceleration",
            "dl.verification_entrypoint",
        ],
    )
    adapter = UlvoDlModelExperimentAdapter(
        evidence_root=tmp_path / "ev",
        ulvo_bin=ulvo_exe,
        timeout_seconds=60.0,
    )

    pos_dir = tmp_path / "pos_dl"
    _create_clean_dl_control(pos_dir, include_nan_ckpt=False)
    plan_pos = resolve_qualification_plan(cat, cls)
    run_pos = adapter.execute_plan(pos_dir, cls, plan_pos, approved=True, expected_plan_id=plan_pos.plan_id, project_name="pos_dl")
    assert run_pos.verdict == QualificationVerdict.QUALIFIED, [(r.requirement_id, r.verdict, r.message) for r in run_pos.results]

    bad_syn = tmp_path / "bad_syntax"
    _create_clean_dl_control(bad_syn)
    (bad_syn / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    plan_syn = resolve_qualification_plan(cat, cls)
    run_syn = adapter.execute_plan(bad_syn, cls, plan_syn, approved=True, expected_plan_id=plan_syn.plan_id, project_name="bad_syntax")
    assert run_syn.verdict == QualificationVerdict.NOT_QUALIFIED
    syn_map = {r.requirement_id: r.verdict for r in run_syn.results}
    assert syn_map["dl.model.source_syntax_integrity"] == RequirementVerdict.FAILED

    bad_met = tmp_path / "bad_metric"
    _create_clean_dl_control(bad_met)
    (bad_met / "outputs" / "metrics_summary.json").write_text('{"accuracy": NaN}', encoding="utf-8")
    plan_met = resolve_qualification_plan(cat, cls)
    run_met = adapter.execute_plan(bad_met, cls, plan_met, approved=True, expected_plan_id=plan_met.plan_id, project_name="bad_metric")
    assert run_met.verdict == QualificationVerdict.NOT_QUALIFIED
    met_map = {r.requirement_id: r.verdict for r in run_met.results}
    assert met_map["dl.model.finite_artifact_metrics"] == RequirementVerdict.FAILED

    bad_ckpt = tmp_path / "bad_ckpt"
    _create_clean_dl_control(bad_ckpt, include_nan_ckpt=True)
    plan_ckpt = resolve_qualification_plan(cat, cls)
    run_ckpt = adapter.execute_plan(bad_ckpt, cls, plan_ckpt, approved=True, expected_plan_id=plan_ckpt.plan_id, project_name="bad_ckpt")
    assert run_ckpt.verdict == QualificationVerdict.NOT_QUALIFIED
    ckpt_map = {r.requirement_id: r.verdict for r in run_ckpt.results}
    assert ckpt_map["dl.capability.checkpoint_integrity"] == RequirementVerdict.FAILED


def test_ast_checks_reject_comments_and_docstrings_only(tmp_path: Path):
    """Adversarial negative control: keywords inside comments/docstrings must NOT pass AST structural checks."""
    ulvo_exe = os.environ.get("UTAVO_CANDIDATE_ULVO") or shutil.which("ulvo")
    if not ulvo_exe or not Path(ulvo_exe).is_file():
        pytest.skip("ulvo binary not installed")

    proj = tmp_path / "comment_spoof_dl"
    (proj / ".ulvo").mkdir(parents=True)
    (proj / ".ulvo" / "manifest.toml").write_text(
        'schema_version = 1\nname = "comment-spoof"\n[runtimes]\npython = ">=3.11"\n',
        encoding="utf-8",
    )
    (proj / "requirements.txt").write_text("numpy\n", encoding="utf-8")
    (proj / "spoof.py").write_text(
        '"""\n'
        'torch.manual_seed(42)\n'
        'optimizer.zero_grad(); loss.backward(); optimizer.step()\n'
        'torch.cuda.is_available() torch.device("cpu") map_location="cpu"\n'
        'train_test_split leakage duplicate_audit isdisjoint\n'
        '"""\n'
        '# SEED = 42\n'
        '# random.seed(0); np.random.seed(0); torch.backends.cudnn.deterministic = True\n'
        '# loss.backward(); optimizer.step(); torch.cuda.is_available()\n'
        'def noop():\n'
        '    return 1\n',
        encoding="utf-8",
    )
    cat = load_default_catalog()
    cls = ProductClassification(
        project_id=uuid4(),
        domains=["deep_learning"],
        categories=["deep_learning.model_experiment"],
        capabilities=[
            "dl.training_pipeline",
            "dl.data_leakage_guard",
            "dl.gpu_acceleration",
        ],
    )
    plan = resolve_qualification_plan(cat, cls)
    adapter = UlvoDlModelExperimentAdapter(evidence_root=tmp_path / "ev", ulvo_bin=ulvo_exe, timeout_seconds=60.0)
    run = adapter.execute_plan(proj, cls, plan, approved=True, expected_plan_id=plan.plan_id, project_name="spoof")
    assert run.verdict == QualificationVerdict.NOT_QUALIFIED
    rmap = {r.requirement_id: r for r in run.results}
    assert rmap["dl.model.reproducibility_controls"].verdict == RequirementVerdict.FAILED
    assert rmap["dl.capability.training_pipeline_structure"].verdict == RequirementVerdict.FAILED
    assert rmap["dl.capability.data_leakage_guard"].verdict == RequirementVerdict.FAILED
    assert rmap["dl.capability.device_portability"].verdict == RequirementVerdict.FAILED
    assert rmap["dl.model.reproducibility_controls"].details.get("verification_mode") == "static_ast_structural"
    assert rmap["dl.model.framework_runtime_probe"].details.get("verification_mode") == "runtime_behavioral_ulvo"
