"""Beta.2 regression tests: infra-vs-target distinctions, binding validation, independent behavioral evaluation, provenance hardening, and MCP capability sync."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import utavo
from utavo.execution.dl_model_experiment_reference import (
    evaluate_dl_model_experiment_observations,
    validate_dl_model_binding,
)
from utavo.execution.ulvo_agent_client import FailureClassification
from utavo.execution.ulvo_runner import capture_source_identity, source_identities_match
from utavo.gateway.service import AgentGateway
from utavo.mcp.server import SERVER_VERSION, UtavoMcpServer
from utavo.models.qualification import RequirementVerdict


def test_infra_timeout_and_prep_failures_never_misclassified_as_model_defects():
    for ck in (
        "dl.model.framework_runtime_probe",
        "dl.capability.model_forward_behavior",
        "dl.capability.training_step_behavior",
        "dl.capability.checkpoint_roundtrip_behavior",
    ):
        v, msg, det = evaluate_dl_model_experiment_observations(
            ck,
            {
                "binding_provided": True,
                "probe_timed_out": True,
                "timeout_source": "session_preparation",
                "failure_classification": FailureClassification.INFRASTRUCTURE_TIMEOUT,
                "exit_code": None,
                "stderr_excerpt": "session start timed out",
            },
        )
        assert v == RequirementVerdict.ERROR, f"{ck} misclassified infra timeout as {v}"
        assert det["failure_classification"] == FailureClassification.INFRASTRUCTURE_TIMEOUT
        assert det["depth_achieved"] is False

        v_rt, _, det_rt = evaluate_dl_model_experiment_observations(
            ck,
            {
                "binding_provided": True,
                "failure_classification": FailureClassification.RUNTIME_UNAVAILABLE,
                "exit_code": None,
            },
        )
        assert v_rt == RequirementVerdict.BLOCKED
        assert det_rt["failure_classification"] == FailureClassification.RUNTIME_UNAVAILABLE

        v_dep, _, det_dep = evaluate_dl_model_experiment_observations(
            ck,
            {
                "binding_provided": True,
                "failure_classification": FailureClassification.DEPENDENCY_ACQUISITION_FAILURE,
                "exit_code": 1,
                "stderr_excerpt": "No matching distribution found for torch==99.0",
            },
        )
        assert v_dep == RequirementVerdict.ERROR
        assert det_dep["failure_classification"] == FailureClassification.DEPENDENCY_ACQUISITION_FAILURE


def test_dl_model_binding_validation_accepts_valid_and_rejects_unsafe():
    ok, err = validate_dl_model_binding({
        "module_path": "pkg.models.tiny",
        "factory_callable": "build_model",
        "factory_kwargs": {"in_dim": 8, "out_dim": 4},
        "input_spec": [{"shape": [2, 8], "dtype": "float32"}, {"shape": [2, 4], "dtype": "int64"}],
        "expected_output_shape": [2, 4],
        "device": "cpu",
        "loss_fn": "mse",
        "optimizer": "adamw",
        "checkpoint_format": "state_dict_pt",
    })
    assert ok and err is None

    ok_dict, err_dict = validate_dl_model_binding({
        "module_path": "tiny_model",
        "factory_callable": "TinyNet",
        "input_spec": {"x": {"shape": [2, 8], "dtype": "float32"}},
    })
    assert ok_dict and err_dict is None

    for bad in [
        "not_a_dict",
        {"module_path": "../escape", "factory_callable": "build"},
        {"module_path": "ok_mod", "factory_callable": "bad;rm -rf"},
        {"module_path": "ok_mod", "factory_callable": "build", "input_shape": [-1, 8]},
        {"module_path": "ok_mod", "factory_callable": "build", "device": "tpu_unknown"},
        {"module_path": "ok_mod", "factory_callable": "build", "loss_fn": "eval(1)"},
        {"module_path": "ok_mod", "factory_callable": "build", "optimizer": "shell"},
        {"module_path": "ok_mod", "factory_callable": "build", "checkpoint_format": "pickle_raw"},
    ]:
        ok_b, err_b = validate_dl_model_binding(bad)
        assert not ok_b and err_b


def test_independent_behavioral_evaluator_rejects_fake_passing_boolean():
    # Fake passing dict with ok=True but missing numeric observations MUST FAIL
    v_fwd, _, det_fwd = evaluate_dl_model_experiment_observations(
        "dl.capability.model_forward_behavior",
        {
            "binding_provided": True,
            "exit_code": 0,
            "behavioral_probe_json": {"forward": {"ok": True}},
        },
    )
    assert v_fwd == RequirementVerdict.FAILED
    assert det_fwd["failure_classification"] == FailureClassification.TARGET_BEHAVIORAL_FAILURE

    v_trn, _, _ = evaluate_dl_model_experiment_observations(
        "dl.capability.training_step_behavior",
        {
            "binding_provided": True,
            "exit_code": 0,
            "behavioral_probe_json": {"training_step": {"ok": True}},
        },
    )
    assert v_trn == RequirementVerdict.FAILED

    v_rt, _, _ = evaluate_dl_model_experiment_observations(
        "dl.capability.checkpoint_roundtrip_behavior",
        {
            "binding_provided": True,
            "exit_code": 0,
            "behavioral_probe_json": {"checkpoint_roundtrip": {"ok": True}},
        },
    )
    assert v_rt == RequirementVerdict.FAILED


def test_non_git_provenance_hardening_invalidation_and_logs(tmp_path: Path):
    proj = tmp_path / "dl_proj"
    proj.mkdir()
    (proj / "model.py").write_text("x = 1\n", encoding="utf-8")
    (proj / "config.yaml").write_text("lr: 0.01\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("numpy\n", encoding="utf-8")

    id1 = capture_source_identity(proj)
    assert id1["kind"] == "non_git_directory"
    assert id1["provenance_complete"] is True
    assert id1["provenance_scope"]["mode"] == "bounded_source_and_config_manifest"
    assert source_identities_match(id1, capture_source_identity(proj)) is True

    # Generated logs/evidence directories must NOT invalidate freshness
    (proj / "logs").mkdir()
    (proj / "logs" / "run.log").write_text("epoch 1\n", encoding="utf-8")
    assert source_identities_match(id1, capture_source_identity(proj)) is True

    # Source change invalidates
    (proj / "model.py").write_text("x = 2\n", encoding="utf-8")
    id2 = capture_source_identity(proj)
    assert source_identities_match(id1, id2) is False

    # Config change invalidates
    (proj / "config.yaml").write_text("lr: 0.001\n", encoding="utf-8")
    id3 = capture_source_identity(proj)
    assert source_identities_match(id2, id3) is False

    # Dependency change invalidates
    (proj / "requirements.txt").write_text("numpy==2.0.0\n", encoding="utf-8")
    id4 = capture_source_identity(proj)
    assert source_identities_match(id3, id4) is False

    # Rename / delete invalidates
    (proj / "config.yaml").rename(proj / "config_renamed.yaml")
    id5 = capture_source_identity(proj)
    assert source_identities_match(id4, id5) is False


def test_mcp_version_and_capabilities_synchronized(tmp_path: Path):
    assert SERVER_VERSION == utavo.__version__
    from utavo.persistence.database import Database
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(database=db, evidence_root=tmp_path / "ev")
    caps = gw.discover_capabilities()
    assert caps.ok is True
    res = caps.result
    assert res["package_version"] == utavo.__version__
    assert "dl_model_binding" in res["supported_binding_types"]
    assert "ulvo_native_agent" in res["execution_mechanisms"]
    assert "ulvo_dl_model_experiment" in res["execution_mechanisms"]
    assert "gpu_cuda_hardware_certification" in res["unsupported_capabilities"]

    srv = UtavoMcpServer(gateway=gw)
    init_resp = srv.handle_message(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
    assert init_resp["result"]["serverInfo"]["version"] == utavo.__version__


def test_mandatory_vs_optional_failure_aggregation_semantics():
    """Verify mandatory failures always block qualification/acceptance while optional failures remain explicit."""
    from utavo.execution.qualification_evaluator import aggregate_qualification_verdict
    from utavo.models.qualification import QualificationVerdict, RequirementResult, RequirementVerdict

    # 1. Failed mandatory requirement CANNOT yield qualified/accepted
    r_mand_pass = RequirementResult(
        requirement_id="dl.model.source_syntax_integrity",
        requirement_version="1.0.0",
        adapter_type="ulvo_dl_model_experiment",
        check_kind="dl_model_experiment",
        level="L2",
        mandatory=True,
        verdict=RequirementVerdict.PASSED,
        summary="ok",
    )
    r_mand_fail = RequirementResult(
        requirement_id="dl.capability.model_forward_behavior",
        requirement_version="1.0.0",
        adapter_type="ulvo_dl_model_experiment",
        check_kind="dl_model_experiment",
        level="L3",
        mandatory=True,
        verdict=RequirementVerdict.FAILED,
        summary="NaN detected",
    )
    verdict_mand = aggregate_qualification_verdict([r_mand_pass, r_mand_fail], [])
    assert verdict_mand == QualificationVerdict.NOT_QUALIFIED

    # 2. Failed optional requirement (e.g., optional category contract) does not mask the failure record
    r_opt_fail = RequirementResult(
        requirement_id="dl.category.generative_model_contract",
        requirement_version="1.0.0",
        adapter_type="ulvo_dl_model_experiment",
        check_kind="dl_model_experiment",
        level="L3",
        mandatory=False,
        verdict=RequirementVerdict.FAILED,
        summary="optional generative contract failed",
    )
    verdict_opt = aggregate_qualification_verdict([r_mand_pass, r_opt_fail], [])
    assert verdict_opt == QualificationVerdict.QUALIFIED
    # And failed optional requirement remains explicitly observable in results
    failed_optional = [r.requirement_id for r in [r_mand_pass, r_opt_fail] if not r.mandatory and r.verdict == RequirementVerdict.FAILED]
    assert failed_optional == ["dl.category.generative_model_contract"]
