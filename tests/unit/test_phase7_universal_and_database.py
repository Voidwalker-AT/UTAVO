"""Unit tests for Phase 7 universal multi-domain catalog, database self-verification, and consolidated plan binding."""

import json
from pathlib import Path
from uuid import uuid4

import pytest

from utavo.catalog.loader import CatalogError, load_default_catalog
from utavo.catalog.resolver import resolve_qualification_plan
from utavo.execution.db_relational_reference import (
    evaluate_db_case_observations,
    generate_db_reference_cases,
)
from utavo.models.qualification import ProductClassification
from utavo.models.verification import VerificationPolicy
from utavo.persistence.database import Database
from utavo.services.project_service import ProjectService
from utavo.services.qualification_service import QualificationService
from utavo.services.testing_service import TestingService
from utavo.services.verification_service import VerificationService


# ---------------------------------------------------------------------------
# 1. Six-Profile Catalog Isolation & Multi-Domain Classification
# ---------------------------------------------------------------------------

def test_six_profile_catalog_isolation_and_multi_domain_composition():
    catalog = load_default_catalog()
    profile_ids = {p.id for p in catalog.list_profiles()}
    assert {
        "software.cli_application",
        "deep_learning.tensor_computation_library",
        "deep_learning.inference_engine",
        "deep_learning.automatic_differentiation_engine",
        "deep_learning.training_framework",
        "database.relational_database",
    }.issubset(profile_ids)

    # Standalone database profile must NOT pull any DL or CLI requirements
    db_cls = ProductClassification(
        project_id=uuid4(),
        domains=["database"],
        categories=["database.relational_database"],
        contract={"entrypoint": "python", "adapter_args": ["db_adapter.py"]},
    )
    db_plan = resolve_qualification_plan(catalog, db_cls)
    db_req_ids = {r.requirement_id for r in db_plan.applicable_requirements}
    assert db_plan.resolved_profile_ids == ["database.relational_database"]
    assert len(db_req_ids) == 8  # L0 + L1 + 6 L2 db.relational.*
    assert not any(r.startswith(("dl.", "cli.", "deep_learning.")) for r in db_req_ids)

    # Multi-domain product: deep_learning.inference_engine + database.relational_database
    multi_cls = ProductClassification(
        project_id=uuid4(),
        domains=["deep_learning", "database"],
        categories=["deep_learning.inference_engine", "database.relational_database"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {
                    "forward": {"module": "m", "callable": "fwd"},
                    "db_session": {"module": "m", "callable": "db_run"},
                },
            }
        },
    )
    multi_plan = resolve_qualification_plan(catalog, multi_cls)
    assert multi_plan.resolved_profile_ids == [
        "database.relational_database",
        "deep_learning.inference_engine",
    ]
    assert "universal.ulvo_runtime_resolvable" in multi_plan.deduplicated_requirement_ids
    multi_ids = {r.requirement_id for r in multi_plan.applicable_requirements}
    assert "dl.inference.forward_correctness" in multi_ids
    assert "db.relational.transaction_rollback" in multi_ids
    assert multi_plan.contract_issues == []

    # Unknown category fails clearly
    with pytest.raises(CatalogError):
        resolve_qualification_plan(
            catalog,
            ProductClassification(
                project_id=uuid4(),
                domains=["database"],
                categories=["database.nonexistent_engine"],
            ),
        )


# ---------------------------------------------------------------------------
# 2. Database Catalog Self-Verification (All 6 Mandatory Requirements)
# ---------------------------------------------------------------------------

ALL_SIX_DB_CHECK_KINDS = [
    "db.relational.schema_and_insert",
    "db.relational.update_and_delete",
    "db.relational.constraint_enforcement",
    "db.relational.transaction_commit",
    "db.relational.transaction_rollback",
    "db.relational.reconnect_persistence",
]


def _make_oracle_db_obs(cases):
    out = []
    for c in cases:
        payload = {
            "protocol_version": "1.0",
            "case_id": c["case_id"],
            "status": "ok",
            "results": c["expected_steps"],
        }
        out.append(
            {
                "case_id": c["case_id"],
                "seed": c["seed"],
                "operation": "db_session",
                "operations": c["operations"],
                "exit_code": 0,
                "timed_out": False,
                "launch_error": None,
                "raw_stdout": json.dumps(payload),
                "raw_stderr": "",
            }
        )
    return out


@pytest.mark.parametrize("check_kind", ALL_SIX_DB_CHECK_KINDS)
def test_database_catalog_self_verification(check_kind):
    seed = 20260412
    cases = generate_db_reference_cases(check_kind, seed=seed)
    assert len(cases) >= 1

    # 1. Conforming oracle passes
    oracle = _make_oracle_db_obs(cases)
    st, _, evals = evaluate_db_case_observations(check_kind, oracle, seed=seed)
    assert st == "passed"
    assert len(evals) == len(cases)

    # 2. Targeted defect fails
    bad = _make_oracle_db_obs(cases)
    p = json.loads(bad[0]["raw_stdout"])
    if check_kind == "db.relational.constraint_enforcement":
        # Pretend duplicate PK succeeded instead of constraint error
        p["results"][2] = {"status": "ok"}
    else:
        # Corrupt the final SELECT rows
        p["results"][-1]["rows"] = [[999, "corrupted", -1]]
    bad[0]["raw_stdout"] = json.dumps(p)
    st_bad, _, _ = evaluate_db_case_observations(check_kind, bad, seed=seed)
    assert st_bad == "failed"


@pytest.mark.parametrize("err_payload", ["str_err", ["list"], 42, None, {"code": "c", "message": "m"}])
def test_db_evaluator_handles_malformed_bridge_error_and_self_report(err_payload):
    seed = 20260412
    cases = generate_db_reference_cases("db.relational.transaction_rollback", seed=seed)

    # Malformed bridge_error never crashes
    obs = _make_oracle_db_obs(cases)
    obs[0]["raw_stdout"] = json.dumps(
        {"protocol_version": "1.0", "case_id": cases[0]["case_id"], "status": "bridge_error", "error": err_payload}
    )
    st, _, _ = evaluate_db_case_observations("db.relational.transaction_rollback", obs, seed=seed)
    assert st == "failed"

    # Self-reported passed=true without results fails
    spoof = _make_oracle_db_obs(cases)
    spoof[0]["raw_stdout"] = json.dumps(
        {"protocol_version": "1.0", "case_id": cases[0]["case_id"], "status": "ok", "passed": True}
    )
    st_sp, _, _ = evaluate_db_case_observations("db.relational.transaction_rollback", spoof, seed=seed)
    assert st_sp == "failed"


# ---------------------------------------------------------------------------
# 3. Consolidated Plan Identity & Approval Invalidation
# ---------------------------------------------------------------------------

def test_consolidated_plan_id_invalidated_on_policy_suite_or_binding_change(tmp_path: Path):
    proj_dir = tmp_path / "demo_proj"
    proj_dir.mkdir()
    (proj_dir / "tests").mkdir()

    db = Database(tmp_path / "utavo.db")
    psvc = ProjectService(db)
    qsvc = QualificationService(db, project_service=psvc, evidence_root=tmp_path / "ev")
    tsvc = TestingService(db, project_service=psvc, evidence_root=tmp_path / "ev")
    vsvc = VerificationService(
        db, project_service=psvc, qualification_service=qsvc, testing_service=tsvc
    )

    proj = psvc.register(name="plan-inval-demo", path=proj_dir)
    qsvc.classify_project(
        project_id=proj.id,
        domains=["database"],
        categories=["database.relational_database"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {"db_session": {"module": "db_mod", "callable": "run_session"}},
            }
        },
    )
    defn = tsvc.create_definition(name="l4-def", adapter="pytest", target_pattern="tests")
    suite = tsvc.register_suite(proj.id, defn.id, name="l4-suite", approved=True)

    p_default = vsvc.resolve_consolidated_plan(proj.id, policy=VerificationPolicy.QUALIFICATION_FIRST)
    p_diag = vsvc.resolve_consolidated_plan(proj.id, policy=VerificationPolicy.DIAGNOSTIC_CONTINUE)
    p_no_suites = vsvc.resolve_consolidated_plan(proj.id, suite_ids=[], policy=VerificationPolicy.QUALIFICATION_FIRST)
    assert p_default.consolidated_plan_id != p_diag.consolidated_plan_id
    assert p_default.consolidated_plan_id != p_no_suites.consolidated_plan_id
    assert p_default.selected_suites[0].suite_id == suite.id

    # Changing binding invalidates plan_id
    qsvc.classify_project(
        project_id=proj.id,
        domains=["database"],
        categories=["database.relational_database"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {"db_session": {"module": "db_mod", "callable": "other_session"}},
            }
        },
    )
    p_rebound = vsvc.resolve_consolidated_plan(proj.id, policy=VerificationPolicy.QUALIFICATION_FIRST)
    assert p_rebound.consolidated_plan_id != p_default.consolidated_plan_id
