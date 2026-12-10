"""Adversarial acceptance tests for Phases 1, 7, 8, 9, 10, 11, 13, 14, 15, 22."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from utavo.execution.ulvo_agent_client import resolve_authoritative_vault_root
from utavo.persistence.database import Database
from utavo.services.project_service import ProjectService
from utavo.workbench.models import (
    AutomationPreset,
    CustomTestSpec,
    CustomTestType,
    ModuleKind,
    ModuleNode,
    ScopeKind,
    normalize_scope_kind,
)
from utavo.workbench.service import WorkbenchService


def _setup_project(tmp_path: Path, name: str = "demo"):
    proj_dir = tmp_path / name
    proj_dir.mkdir(parents=True, exist_ok=True)
    (proj_dir / "README.md").write_text("# Demo\n", encoding="utf-8")
    db_path = tmp_path / "utavo.db"
    db = Database(db_path)
    ps = ProjectService(db)
    proj = ps.register(path=proj_dir, name=name)
    wb = WorkbenchService(db)
    wb.import_architecture(
        str(proj.id),
        [
            ModuleNode(id="mod-a", name="alpha", kind=ModuleKind.SUBSYSTEM, source_bindings=["alpha"]),
            ModuleNode(id="mod-b", name="beta", kind=ModuleKind.SUBSYSTEM, source_bindings=["beta"]),
        ],
        product_purpose="test_fixture",
    )
    return db_path, db, wb, proj, proj_dir


def test_authoritative_vault_env_reconciliation_and_conflict(monkeypatch, tmp_path):
    va = tmp_path / "vault_a"
    vb = tmp_path / "vault_b"
    monkeypatch.setenv("ULVO_VAULT_ROOT", str(va))
    monkeypatch.setenv("ULVO_VAULT", str(va).replace("\\", "/") + "/")
    monkeypatch.delenv("ULVO_VAULT_PATH", raising=False)
    assert resolve_authoritative_vault_root() == va

    monkeypatch.setenv("ULVO_VAULT", str(vb))
    with pytest.raises(ValueError, match="Conflicting ULVO vault"):
        resolve_authoritative_vault_root()


def test_sibling_prefix_path_escape_blocked(tmp_path):
    _, _, wb, proj, proj_dir = _setup_project(tmp_path, "proj")
    sibling = tmp_path / "proj_evil"
    sibling.mkdir()
    spec = wb.create_custom_test(
        CustomTestSpec(
            project_id=str(proj.id),
            name="sibling_escape",
            test_type=CustomTestType.DECLARATIVE,
            target_scope="module",
            module_ids=["mod-a"],
            command_argv=[sys.executable, "-c", "print('ok')"],
            inputs={"working_dir": "../proj_evil"},
            expected_observations={"stdout_contains": "ok"},
        )
    )
    wb.approve_custom_test(spec.id, approved_by="tester")
    res = wb.execute_custom_test(str(proj.id), spec.id)
    assert res["verdict"] == "BLOCKED"
    assert res["failure_classification"] == "path_escape_blocked"


def test_independent_evaluator_rejects_exit_zero_wrong_output_and_fake_json(tmp_path):
    _, _, wb, proj, _ = _setup_project(tmp_path, "eval_proj")
    # Exit 0 but wrong stdout + fake passing JSON envelope
    fake_json = json.dumps({"status": "PASS", "value": 99.5})
    spec = wb.create_custom_test(
        CustomTestSpec(
            project_id=str(proj.id),
            name="fake_pass_control",
            test_type=CustomTestType.DECLARATIVE,
            target_scope="module",
            module_ids=["mod-a"],
            command_argv=[sys.executable, "-c", f"print({fake_json!r})"],
            expected_observations={
                "json_assertions": {"value": 42.0},
                "numeric_assertions": [{"path": "value", "expected": 42.0, "abs_tol": 0.1}],
                "required_artifacts": ["expected_out.txt"],
            },
        )
    )
    wb.approve_custom_test(spec.id, approved_by="tester")
    res = wb.execute_custom_test(str(proj.id), spec.id)
    assert res["exit_code"] == 0
    assert res["verdict"] == "VERIFIED_FAIL"
    assert res["evaluation"]["requirements_satisfied"] is False
    assert res["evaluation"]["failed_assertions"] == 3


def test_timeout_not_labeled_target_defect_and_untrusted_script_blocked(tmp_path):
    _, _, wb, proj, _ = _setup_project(tmp_path, "timeout_proj")
    # 1. Untrusted executable script blocked without explicit_authorization
    script_spec = wb.create_custom_test(
        CustomTestSpec(
            project_id=str(proj.id),
            name="untrusted_script",
            test_type=CustomTestType.EXECUTABLE_SCRIPT,
            target_scope="module",
            module_ids=["mod-a"],
            command_argv=[sys.executable, "-c", "print('hi')"],
            expected_observations={"stdout_contains": "hi"},
        )
    )
    wb.approve_custom_test(script_spec.id, approved_by="tester")
    res_block = wb.execute_custom_test(str(proj.id), script_spec.id)
    assert res_block["verdict"] == "BLOCKED"
    assert res_block["failure_classification"] == "untrusted_containment_required"

    # 2. Timeout classified as TIMEOUT, not VERIFIED_FAIL
    hang_spec = wb.create_custom_test(
        CustomTestSpec(
            project_id=str(proj.id),
            name="hang_cmd",
            test_type=CustomTestType.DECLARATIVE,
            target_scope="module",
            module_ids=["mod-a"],
            command_argv=[sys.executable, "-c", "import time; time.sleep(10)"],
            expected_observations={"expected_exit_code": 0},
        )
    )
    wb.approve_custom_test(hang_spec.id, approved_by="tester")
    res_to = wb.execute_custom_test(str(proj.id), hang_spec.id, timeout_seconds=1)
    assert res_to["verdict"] == "TIMEOUT"
    assert res_to["failure_classification"] == "execution_timeout"


def test_approval_invalidation_plan_hash_binding_and_durable_persistence_across_restart(tmp_path):
    db_path, _, wb, proj, _ = _setup_project(tmp_path, "persist_proj")
    spec = wb.create_custom_test(
        CustomTestSpec(
            project_id=str(proj.id),
            name="good_cmd",
            test_type=CustomTestType.DECLARATIVE,
            target_scope="module",
            module_ids=["mod-a"],
            command_argv=[sys.executable, "-c", "print('{\"score\": 1.0}')"],
            expected_observations={"numeric_assertions": [{"path": "score", "expected": 1.0, "abs_tol": 0.01}]},
        )
    )
    # Unapproved blocked
    unapp = wb.execute_custom_test(str(proj.id), spec.id)
    assert unapp["verdict"] == "BLOCKED"

    # Approve and run
    wb.approve_custom_test(spec.id, approved_by="tester")
    plan = wb.resolve_scoped_plan(str(proj.id), "whole_product")

    # Whole product with only 1 of 2 modules covered MUST NOT qualify whole product
    wp = wb.execute_scoped_plan(str(proj.id), "whole_product", approved_plan_hash=plan.plan_hash)
    assert wp["test_run_verdict"] == "VERIFIED_PASS"
    assert wp["whole_product_qualified"] is False
    assert wp["overall_verdict"] == "NOT_VERIFIED"
    assert "mod-b" in wp["untested_in_scope_module_ids"]

    # Stale plan hash rejected
    stale = wb.execute_scoped_plan(str(proj.id), "whole_product", approved_plan_hash="deadbeef")
    assert stale["overall_verdict"] == "BLOCKED"

    # Automation policy MANUAL blocks automatic execution
    wb.set_automation_policy(str(proj.id), AutomationPreset.MANUAL)
    auto_blk = wb.execute_custom_test(str(proj.id), spec.id, automatic=True)
    assert auto_blk["verdict"] == "BLOCKED"
    assert auto_blk["failure_classification"] == "policy_blocked"

    # Material edit invalidates approval
    spec_loaded = wb.get_custom_test(spec.id)
    assert spec_loaded is not None
    spec_loaded.command_argv = [sys.executable, "-c", "print('{\"score\": 2.0}')"]
    wb.update_custom_test(spec_loaded)
    assert wb.is_approval_valid(spec.id)["valid"] is False

    # Durable persistence across fresh Database/WorkbenchService restart
    wb_restarted = WorkbenchService(Database(db_path))
    persisted = wb_restarted.get_workbench_run(wp["run_id"])
    assert persisted is not None
    assert persisted["run_id"] == wp["run_id"]
    assert persisted["whole_product_qualified"] is False
    assert len(wb_restarted.list_workbench_runs(str(proj.id))) >= 3

    # Canonical scope alias reconciliation
    assert normalize_scope_kind("module_set") == ScopeKind.SELECTED_MODULES
    assert normalize_scope_kind("integration_boundary") == ScopeKind.CROSS_MODULE_INTEGRATION
    assert normalize_scope_kind("feature_flow") == ScopeKind.SELECTED_FEATURES
    assert normalize_scope_kind("custom_test_set") == ScopeKind.SELECTED_TESTS
