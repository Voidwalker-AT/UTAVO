"""Beta acceptance unit tests: non-Git deterministic provenance, V0-V4 verification depth, behavioral DL controls, and CLI doctor."""

from __future__ import annotations

import json
import os
import shutil
from datetime import datetime
from pathlib import Path
from uuid import uuid4

import pytest
from typer.testing import CliRunner

from utavo import __version__
from utavo.catalog.loader import load_default_catalog
from utavo.catalog.resolver import resolve_qualification_plan
from utavo.cli.main import app
from utavo.execution.dl_model_experiment_reference import evaluate_dl_model_experiment_observations
from utavo.execution.ulvo_dl_model_experiment_adapter import UlvoDlModelExperimentAdapter
from utavo.execution.ulvo_runner import capture_source_identity, source_identities_match
from utavo.gateway.service import AgentGateway
from utavo.models.qualification import (
    ProductClassification,
    QualificationProvenance,
    QualificationRun,
    QualificationVerdict,
    RequirementVerdict,
)
from utavo.models.verification import (
    ConsolidatedVerificationRun,
    OverallVerificationVerdict,
    VerificationPolicy,
)
from utavo.persistence.database import Database


def test_non_git_content_manifest_freshness_and_invalidation(tmp_path: Path):
    proj = tmp_path / "non_git_dl_proj"
    proj.mkdir()
    (proj / "model.py").write_text("x = 1\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("numpy>=1.26\n", encoding="utf-8")

    src1 = capture_source_identity(proj.resolve())
    assert src1["kind"] == "non_git_directory"
    assert src1["source_identity_kind"] == "non_git_content_manifest"
    assert src1["manifest_hash"]
    assert "requirements.txt" in src1["dependency_files"]

    # Generated outputs/evidence must NOT invalidate source identity
    (proj / "outputs").mkdir()
    (proj / "outputs" / "metrics.json").write_text('{"loss": 0.1}', encoding="utf-8")
    src2 = capture_source_identity(proj.resolve())
    assert source_identities_match(src1, src2) is True

    # Register and verify claim is supported while unchanged
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    p = gw.project_service.register(name="non-git-proj", path=proj)
    now = datetime.now()
    qrun = QualificationRun(
        id=uuid4(),
        project_id=p.id,
        plan_id="p1",
        catalog_version="1.0.0",
        catalog_hash="h1",
        profile_ids=["deep_learning.model_experiment"],
        verdict=QualificationVerdict.QUALIFIED,
        approved=True,
        started_at=now,
        finished_at=now,
        duration_ms=1.0,
        provenance=QualificationProvenance(project_root=str(proj.resolve()), source_identity=src1, plan_id="p1"),
    )
    gw.qualification_service.run_repo.create(qrun)
    vrun = ConsolidatedVerificationRun(
        id=uuid4(),
        project_id=p.id,
        consolidated_plan_id="cp1",
        policy=VerificationPolicy.QUALIFICATION_FIRST,
        approved=True,
        qualification_run_id=qrun.id,
        qualification_verdict=QualificationVerdict.QUALIFIED,
        overall_verdict=OverallVerificationVerdict.ACCEPTED,
        started_at=now,
        finished_at=now,
        duration_ms=1.0,
        source_identity=src1,
    )
    gw.verification_service.run_repo.create(vrun)

    c_fresh = gw.verify_agent_claim(str(p.id), "product_qualified", run_id=str(vrun.id))
    assert c_fresh.ok and c_fresh.result["verdict"] == "supported"
    assert c_fresh.result["source_identity_match"] is True

    # Modifying relevant Python source invalidates evidence
    (proj / "model.py").write_text("x = 2\n", encoding="utf-8")
    c_stale_src = gw.verify_agent_claim(str(p.id), "product_qualified", run_id=str(vrun.id))
    assert c_stale_src.ok and c_stale_src.result["verdict"] == "stale_evidence"
    assert c_stale_src.result["source_identity_match"] is False

    # Restoring source and mutating dependency manifest also invalidates
    (proj / "model.py").write_text("x = 1\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("torch>=2.5\n", encoding="utf-8")
    c_stale_dep = gw.verify_agent_claim(str(p.id), "product_qualified", run_id=str(vrun.id))
    assert c_stale_dep.ok and c_stale_dep.result["verdict"] == "stale_evidence"

    # Nonexistent root -> unreadable, never matches
    missing = capture_source_identity(tmp_path / "does_not_exist")
    assert missing["kind"] == "source_unreadable"
    assert source_identities_match(src1, missing) is False


def test_behavioral_dl_evaluators_positive_and_defective_controls():
    # Missing binding -> BLOCKED
    v, _, d = evaluate_dl_model_experiment_observations(
        "dl.capability.model_forward_behavior", {"binding_provided": False}
    )
    assert v == RequirementVerdict.BLOCKED
    assert d["verification_depth"] == "V0_unverified"
    assert d["depth_achieved"] is False

    # Wrong output shape -> FAILED
    v, _, d = evaluate_dl_model_experiment_observations(
        "dl.capability.model_forward_behavior",
        {"binding_provided": True, "exit_code": 0, "behavioral_probe_json": {"forward": {"ok": False, "error": "Output shape [2, 5] != expected [2, 10]"}}},
    )
    assert v == RequirementVerdict.FAILED

    # Detached gradient -> FAILED
    v, _, _ = evaluate_dl_model_experiment_observations(
        "dl.capability.training_step_behavior",
        {"binding_provided": True, "exit_code": 0, "behavioral_probe_json": {"training_step": {"ok": False, "error": "Detached loss: requires_grad is False"}}},
    )
    assert v == RequirementVerdict.FAILED

    # Broken checkpoint reload -> FAILED
    v, _, _ = evaluate_dl_model_experiment_observations(
        "dl.capability.checkpoint_roundtrip_behavior",
        {"binding_provided": True, "exit_code": 0, "behavioral_probe_json": {"checkpoint_roundtrip": {"ok": False, "error": "Reloaded output diverged"}}},
    )
    assert v == RequirementVerdict.FAILED

    # Conforming behavioral checks -> PASSED with V2_behavioral depth achieved
    v1, _, d1 = evaluate_dl_model_experiment_observations(
        "dl.capability.model_forward_behavior",
        {
            "binding_provided": True,
            "exit_code": 0,
            "behavioral_probe_json": {
                "forward": {
                    "ok": True,
                    "output_shape": [2, 4],
                    "shape_matches_expected": True,
                    "output_finite": True,
                    "param_count": 36,
                    "eval_repeatable": True,
                    "eval_max_abs_diff": 0.0,
                    "device_consistent": True,
                }
            },
        },
    )
    assert v1 == RequirementVerdict.PASSED and d1["verification_depth"] == "V2_behavioral" and d1["depth_achieved"] is True

    v2, _, d2 = evaluate_dl_model_experiment_observations(
        "dl.capability.training_step_behavior",
        {
            "binding_provided": True,
            "exit_code": 0,
            "behavioral_probe_json": {
                "training_step": {
                    "ok": True,
                    "loss_value": 0.72,
                    "loss_finite": True,
                    "loss_requires_grad": True,
                    "grads_with_norm": 2,
                    "grad_norm_total": 0.45,
                    "grads_finite": True,
                    "max_param_delta": 1e-3,
                    "params_finite_after_step": True,
                    "frozen_params_preserved": True,
                }
            },
        },
    )
    assert v2 == RequirementVerdict.PASSED and d2["depth_achieved"] is True

    v3, _, d3 = evaluate_dl_model_experiment_observations(
        "dl.capability.checkpoint_roundtrip_behavior",
        {
            "binding_provided": True,
            "exit_code": 0,
            "behavioral_probe_json": {
                "checkpoint_roundtrip": {
                    "ok": True,
                    "checkpoint_bytes": 1024,
                    "checkpoint_sha256": "a" * 64,
                    "reloaded_into_fresh_instance": True, "param_max_abs_diff": 0.0,
                    "max_abs_diff": 0.0,
                    "reloaded_output_finite": True,
                }
            },
        },
    )
    assert v3 == RequirementVerdict.PASSED and d3["depth_achieved"] is True


def test_cli_doctor_json_and_version(tmp_path: Path):
    runner = CliRunner()
    res_v = runner.invoke(app, ["--version"])
    assert res_v.exit_code == 0
    assert __version__ in res_v.stdout

    res_d = runner.invoke(app, ["--db-path", str(tmp_path / "doc.db"), "doctor", "--json"])
    payload = json.loads(res_d.stdout)
    assert payload["utavo_version"] == __version__
    names = {c["name"] for c in payload["checks"]}
    assert {"python_version", "database_ready", "central_catalog", "ulvo_runtime"}.issubset(names)
    by_name = {c["name"]: c["ok"] for c in payload["checks"]}
    assert by_name["python_version"] is True and by_name["database_ready"] is True and by_name["central_catalog"] is True
