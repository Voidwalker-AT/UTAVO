"""Unit and adversarial tests for UTAVO Beta.3 Part B (Phases 4-10)."""

from __future__ import annotations

from pathlib import Path

from utavo.catalog.loader import load_default_catalog
from utavo.catalog.resolver import resolve_qualification_plan
from utavo.discovery.onboarding import inspect_project_for_onboarding, validate_candidate_binding
from utavo.execution.robustness_v3 import (
    V3_ROBUSTNESS_EVALUATORS,
    evaluate_agent_robustness_v3,
    evaluate_bridge_robustness_v3,
    evaluate_cli_robustness_v3,
    evaluate_db_robustness_v3,
    evaluate_dl_robustness_v3,
    evaluate_http_api_robustness_v3,
    evaluate_object_detector_contract,
    evaluate_orchestrator_robustness_v3,
)
from utavo.models.qualification import ProductClassification, RequirementVerdict
from utavo.services.conclusions import (
    build_universal_conclusion,
    render_conclusion_agent_compact,
    render_conclusion_human,
)


def test_phase4_ast_ignores_comments_docstrings_and_unused_imports(tmp_path: Path) -> None:
    """Adversarial fixture: misleading comments, docstrings, and unused imports must NOT trigger false suggestions."""
    (tmp_path / "misleading.py").write_text(
        '"""\nimport torch\nFastAPI()\nsqlite3.connect(":memory:")\n"""\n'
        "# import torch\n"
        "# from ultralytics import YOLO\n"
        "# typer.Typer()\n"
        "import torch  # unused import\n"
        "import sqlite3  # unused import\n"
        "def add(a: int, b: int) -> int:\n"
        "    return a + b\n",
        encoding="utf-8",
    )
    report = inspect_project_for_onboarding(tmp_path)
    assert report.auto_applied is False
    assert report.requires_explicit_classification is True
    assert report.ambiguous_or_insufficient is True
    assert report.suggestions == []
    assert any("unused import 'torch'" in s for s in report.ignored_weak_signals)
    assert any("unused import 'sqlite3'" in s for s in report.ignored_weak_signals)


def test_phase4_empty_scaffold_is_explicitly_ambiguous(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# Empty project\n", encoding="utf-8")
    report = inspect_project_for_onboarding(tmp_path)
    assert report.ambiguous_or_insufficient is True
    assert report.suggestions == []
    assert any("inspect manually" in w for w in report.warnings)


def test_phase4_object_detector_and_tauri_desktop_detection(tmp_path: Path) -> None:
    (tmp_path / "detect.py").write_text(
        "import torch\n"
        "from ultralytics import YOLO\n"
        "def run(img):\n"
        "    m = YOLO('yolov8n.pt')\n"
        "    return m(img), torch.zeros(1)\n",
        encoding="utf-8",
    )
    (tmp_path / "src-tauri").mkdir()
    (tmp_path / "src-tauri" / "tauri.conf.json").write_text('{"productName": "App"}', encoding="utf-8")
    report = inspect_project_for_onboarding(tmp_path)
    cats = {s.category for s in report.suggestions}
    assert "deep_learning.object_detector" in cats
    assert "software.desktop_application" in cats


def test_phase5_candidate_binding_validation_statuses(tmp_path: Path) -> None:
    (tmp_path / "my_model.py").write_text("class Net: pass\n", encoding="utf-8")

    valid_cli = validate_candidate_binding("software.cli_application", {"cli_entrypoint": ["utavo", "--help"]}, tmp_path)
    assert valid_cli.status == "valid"

    unsafe_cli = validate_candidate_binding("software.cli_application", {"cli_entrypoint": ["utavo; rm -rf /"]}, tmp_path)
    assert unsafe_cli.status == "unsafe"

    missing_cli = validate_candidate_binding("software.cli_application", {"cli_entrypoint": ["<executable>"]}, tmp_path)
    assert missing_cli.status == "missing"

    incompat_cli = validate_candidate_binding("software.cli_application", {"cli_entrypoint": "not_a_list"}, tmp_path)
    assert incompat_cli.status == "incompatible"

    unsup_db = validate_candidate_binding("database.relational", {"db_binding": {"engine": "oracle", "dsn": "x"}}, tmp_path)
    assert unsup_db.status == "unsupported"

    valid_dl = validate_candidate_binding(
        "deep_learning.object_detector",
        {"dl_model_binding": {"module_path": "my_model", "model_class": "Net"}},
        tmp_path,
    )
    assert valid_dl.status == "valid"

    unsafe_dl = validate_candidate_binding(
        "deep_learning.object_detector",
        {"dl_model_binding": {"module_path": "../evil", "model_class": "Net"}},
        tmp_path,
    )
    assert unsafe_dl.status == "unsafe"


def test_phase6_and_phase9_object_detector_profile_no_category_leakage() -> None:
    from uuid import uuid4
    cat = load_default_catalog()
    assert "deep_learning.object_detector" in cat.known_categories
    assert len(cat.profiles) >= 20

    det_plan = resolve_qualification_plan(
        cat,
        ProductClassification(
            project_id=uuid4(),
            domains=["deep_learning"],
            categories=["deep_learning.object_detector"],
            capabilities=["dl.behavioral_model_binding", "dl.robustness_v3"],
        ),
    )
    det_req_ids = {r.requirement_id for r in det_plan.applicable_requirements}
    assert "dl.category.object_detector_contract" in det_req_ids
    assert "dl.robustness.numerical_and_shape_perturbation" in det_req_ids
    assert "dl.category.image_classifier_contract" not in det_req_ids
    assert "dl.category.sequence_model_contract" not in det_req_ids

    cls_plan = resolve_qualification_plan(
        cat,
        ProductClassification(
            project_id=uuid4(),
            domains=["deep_learning"],
            categories=["deep_learning.image_classifier"],
            capabilities=["dl.behavioral_model_binding"],
        ),
    )
    cls_req_ids = {r.requirement_id for r in cls_plan.applicable_requirements}
    assert "dl.category.image_classifier_contract" in cls_req_ids
    assert "dl.category.object_detector_contract" not in cls_req_ids


def test_phase8_reusable_v3_robustness_positive_and_defective_controls() -> None:
    assert len(V3_ROBUSTNESS_EVALUATORS) == 7

    # CLI
    v, _, d = evaluate_cli_robustness_v3({"cases": [{"case": "unicode", "exit_code": 0, "expect_zero": True, "stdout": "ok"}]})
    assert v == RequirementVerdict.PASSED and d["verification_depth"] == "V3_robustness"
    v_bad, _, d_bad = evaluate_cli_robustness_v3({"cases": [{"case": "bad", "exit_code": 1, "stderr": "Traceback (most recent call last):"}]})
    assert v_bad == RequirementVerdict.FAILED and d_bad["verification_depth"] == "V0_unverified"

    # HTTP
    v, _, _ = evaluate_http_api_robustness_v3({"probes": [{"probe": "bad_json", "status_code": 400, "body": "bad"}]})
    assert v == RequirementVerdict.PASSED
    v_bad, _, _ = evaluate_http_api_robustness_v3({"probes": [{"probe": "bad_json", "status_code": 500, "body": "err"}]})
    assert v_bad == RequirementVerdict.FAILED

    # DB
    v, _, _ = evaluate_db_robustness_v3({"constraint_violation_rejected": True, "rollback_state_preserved": True, "post_error_query_succeeded": True})
    assert v == RequirementVerdict.PASSED
    v_bad, _, _ = evaluate_db_robustness_v3({"constraint_violation_rejected": False, "rollback_state_preserved": True, "post_error_query_succeeded": True})
    assert v_bad == RequirementVerdict.FAILED

    # Agent
    v, _, _ = evaluate_agent_robustness_v3({"malformed_request_rejected": True, "unknown_operation_rejected": True, "no_unintended_mutation": True})
    assert v == RequirementVerdict.PASSED
    v_bad, _, _ = evaluate_agent_robustness_v3({"malformed_request_rejected": True, "unknown_operation_rejected": False, "no_unintended_mutation": True})
    assert v_bad == RequirementVerdict.FAILED

    # Bridge
    v, _, _ = evaluate_bridge_robustness_v3({"malformed_frame_rejected": True, "unknown_method_error_code": -32601, "recovered_on_next_valid_frame": True})
    assert v == RequirementVerdict.PASSED
    v_bad, _, _ = evaluate_bridge_robustness_v3({"malformed_frame_rejected": False, "unknown_method_error_code": None, "recovered_on_next_valid_frame": False})
    assert v_bad == RequirementVerdict.FAILED

    # Orchestrator
    v, _, _ = evaluate_orchestrator_robustness_v3({"invalid_command_clean_failure": True, "leaked_sessions_after_run": 0, "leaked_processes_after_run": 0})
    assert v == RequirementVerdict.PASSED
    v_bad, _, _ = evaluate_orchestrator_robustness_v3({"invalid_command_clean_failure": True, "leaked_sessions_after_run": 2, "leaked_processes_after_run": 0})
    assert v_bad == RequirementVerdict.FAILED

    # DL Robustness
    v, _, _ = evaluate_dl_robustness_v3({
        "batch1_output_finite": True,
        "batchn_output_finite": True,
        "eval_deterministic_diff": 0.0,
        "mismatched_shape_rejected": True,
        "extreme_scale_no_crash": True,
    })
    assert v == RequirementVerdict.PASSED
    v_bad, _, _ = evaluate_dl_robustness_v3({
        "batch1_output_finite": True,
        "batchn_output_finite": False,
        "eval_deterministic_diff": 0.1,
        "mismatched_shape_rejected": False,
        "extreme_scale_no_crash": True,
    })
    assert v_bad == RequirementVerdict.FAILED

    # Object Detector Contract
    v_det, _, d_det = evaluate_object_detector_contract({
        "input_ndim": 4,
        "box_coord_dim": 4,
        "boxes_finite": True,
        "scores_finite": True,
        "box_geometry_valid": True,
        "scores_in_valid_range": True,
    })
    assert v_det == RequirementVerdict.PASSED and d_det["verification_depth"] == "V2_behavioral"
    v_det_bad, _, _ = evaluate_object_detector_contract({
        "input_ndim": 4,
        "box_coord_dim": 4,
        "boxes_finite": False,
        "scores_finite": True,
        "box_geometry_valid": False,
        "scores_in_valid_range": True,
    })
    assert v_det_bad == RequirementVerdict.FAILED


def test_phase7_and_phase10_universal_conclusion_separates_levels_and_depth() -> None:
    sample_report = {
        "project": {"id": "p1", "name": "DemoDetector", "path": "/tmp/demo"},
        "run": {
            "run_id": "r1",
            "consolidated_plan_id": "plan123",
            "profile_ids": ["deep_learning.object_detector"],
            "overall_verdict": "qualified",
            "qualification_verdict": "qualified",
            "l4_verdict": "not_configured",
        },
        "counts": {"total_requirements": 3, "passed": 3, "failed": 0, "blocked": 0, "other": 0},
        "requirements": [
            {"requirement_id": "universal.ulvo_runtime_resolvable", "level": "L0", "check_kind": "ulvo.runtime_resolve", "verdict": "passed", "details": {}},
            {"requirement_id": "dl.category.object_detector_contract", "level": "L3", "check_kind": "dl.category.object_detector_contract", "verdict": "passed", "details": {"verification_depth": "V2_behavioral"}},
            {"requirement_id": "dl.robustness.numerical_and_shape_perturbation", "level": "L3", "check_kind": "dl.robustness.numerical_and_shape_perturbation", "verdict": "passed", "details": {"verification_depth": "V3_robustness"}},
        ],
        "failures": [],
    }
    conc = build_universal_conclusion(sample_report)
    assert "score" not in conc
    assert conc["denominators"] == {"passed": 3, "failed": 0, "blocked": 0, "other": 0, "total": 3}
    assert conc["verification_depth_summary"]["highest_achieved_depth"] == "V3_robustness"
    assert conc["requirement_levels"]["L0"]["passed"] == 1
    assert conc["requirement_levels"]["L3"]["passed"] == 2

    human = render_conclusion_human(conc)
    assert "DemoDetector" in human and "3/3 passed" in human and "V3_robustness" in human

    compact = render_conclusion_agent_compact(conc)
    assert compact["depth"] == "V3_robustness" and compact["counts"].startswith("3/3 passed")
