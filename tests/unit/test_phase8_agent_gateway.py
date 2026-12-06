"""Unit tests for Phase 8 UTAVO Agent Gateway (UAG) and Phase 7 correctness fixes."""

import inspect
from pathlib import Path
from unittest.mock import patch

import pytest

from utavo.execution.constants import DEFAULT_SEED, PROTOCOL_VERSION
from utavo.gateway.contracts import DetailLevel, GatewayErrorCode
from utavo.gateway.service import AgentGateway
from utavo.models.qualification import (
    QualificationRun,
    QualificationVerdict,
    RequirementLevel,
    RequirementResult,
    RequirementVerdict,
)
from utavo.models.verification import (
    L4VerificationVerdict,
    OverallVerificationVerdict,
    VerificationPolicy,
)
from utavo.persistence.database import Database
from utavo.services import verification_service as vs_mod
from utavo.services.project_service import ProjectService
from utavo.services.qualification_service import QualificationService
from utavo.services.testing_service import TestingService
from utavo.services.verification_service import VerificationService


# ---------------------------------------------------------------------------
# 1. Phase 7 Correctness Fixes: Generic Constants & Consolidated TOCTOU Guard
# ---------------------------------------------------------------------------

def test_verification_service_uses_domain_independent_constants():
    src = inspect.getsource(vs_mod)
    assert "dl_numerical_reference" not in src
    assert DEFAULT_SEED == 20260412
    assert PROTOCOL_VERSION == "1.0"


def test_consolidated_execution_blocks_on_post_approval_suite_toctou_drift(tmp_path: Path):
    """If a persisted suite's target_path mutates after qualification but before L4 execution, UTAVO must block L4."""
    proj_dir = tmp_path / "toctou_proj"
    proj_dir.mkdir()
    (proj_dir / "tests").mkdir()

    db = Database(tmp_path / "utavo.db")
    psvc = ProjectService(db)
    qsvc = QualificationService(db, project_service=psvc, evidence_root=tmp_path / "ev")
    tsvc = TestingService(db, project_service=psvc, evidence_root=tmp_path / "ev")
    vsvc = VerificationService(db, project_service=psvc, qualification_service=qsvc, testing_service=tsvc)

    proj = psvc.register(name="toctou-demo", path=proj_dir)
    qsvc.classify_project(
        proj.id,
        domains=["database"],
        categories=["database.relational_database"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {"db_session": {"module": "m", "callable": "f"}},
            }
        },
    )
    defn = tsvc.create_definition("d1", adapter="pytest", target_pattern="tests/a.py")
    suite = tsvc.register_suite(proj.id, defn.id, name="s1", approved=True)

    cplan = vsvc.resolve_consolidated_plan(proj.id, suite_ids=[suite.id])

    def _fake_qual_that_mutates_suite(*args, **kwargs):
        # Simulate external TOCTOU mutation of the suite target_path in SQLite mid-run
        conn = db.connect()
        conn.execute(
            "UPDATE project_suites SET target_path = ? WHERE id = ?",
            ("tests/mutated.py", str(suite.id)),
        )
        return QualificationRun(
            project_id=proj.id,
            plan_id=cplan.qualification_plan.plan_id,
            catalog_version=cplan.qualification_plan.catalog_version,
            catalog_hash=cplan.qualification_plan.catalog_hash,
            profile_ids=cplan.qualification_plan.resolved_profile_ids,
            verdict=QualificationVerdict.QUALIFIED,
            approved=True,
            results=[],
        )

    with patch.object(qsvc, "execute_qualification", side_effect=_fake_qual_that_mutates_suite):
        vrun = vsvc.execute_verification(
            proj.id,
            approved=True,
            expected_plan_id=cplan.consolidated_plan_id,
            suite_ids=[suite.id],
        )

    assert vrun.l4_verdict == L4VerificationVerdict.BLOCKED
    assert vrun.overall_verdict == OverallVerificationVerdict.BLOCKED
    assert "toctou_block" in vrun.evidence_refs


# ---------------------------------------------------------------------------
# 2. Agent Gateway Capability Discovery, Search, Approval & Evidence Safety
# ---------------------------------------------------------------------------

def test_agent_gateway_capabilities_search_and_approval_enforcement(tmp_path: Path):
    proj_dir = tmp_path / "gw_proj"
    proj_dir.mkdir()
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")

    # 1. Capability discovery
    cap = gw.discover_capabilities()
    assert cap.ok is True
    assert cap.protocol_version == "1.0"
    assert cap.catalog_hash is not None
    assert len(cap.result["profiles"]) == 6
    assert len(cap.result["operations"]) >= 10
    assert "mcp_server_transport_not_yet_implemented" in cap.result["unsupported_capabilities"]
    assert cap.result["approval_requirements"]["execution_requires_exact_consolidated_plan_id"] is True

    # 2. Catalog search
    cat_db = gw.search_catalog(domain="database")
    assert cat_db.ok is True
    assert [p["id"] for p in cat_db.result["profiles"]] == ["database.relational_database"]
    assert cat_db.result["total_requirements"] >= 6

    # 3. Project find & inspect
    proj = gw.project_service.register(name="gw-db-app", path=proj_dir)
    gw.qualification_service.classify_project(
        proj.id,
        domains=["database"],
        categories=["database.relational_database"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {"db_session": {"module": "m", "callable": "f"}},
            }
        },
    )
    found = gw.find_project(query="gw-db")
    assert found.ok is True and found.result["total_matches"] == 1
    insp = gw.inspect_project(str(proj.id), detail=DetailLevel.COMPACT)
    assert insp.ok is True
    assert "classification.contract" in insp.omitted_fields

    # 4. Plan & approval enforcement
    plan_resp = gw.inspect_plan(str(proj.id))
    assert plan_resp.ok is True and plan_resp.plan_id is not None

    no_app = gw.execute_approved_plan(str(proj.id), plan_id=plan_resp.plan_id, approved=False)
    assert no_app.ok is False and no_app.error_code == GatewayErrorCode.APPROVAL_REQUIRED

    stale = gw.execute_approved_plan(str(proj.id), plan_id="wrong_plan_id", approved=True)
    assert stale.ok is False and stale.error_code == GatewayErrorCode.PLAN_MISMATCH


@pytest.mark.parametrize(
    "bad_artifact",
    [
        "../secret.txt",
        "..\\secret.txt",
        "C:\\Windows\\win.ini",
        "/etc/passwd",
        "cases:../escape",
    ],
)
def test_agent_gateway_evidence_rejects_path_traversal_and_bounds_reads(tmp_path: Path, bad_artifact: str):
    proj_dir = tmp_path / "ev_proj"
    proj_dir.mkdir()
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="ev-proj", path=proj_dir)

    ev_dir = tmp_path / "ev" / "qualification" / "sample_run"
    ev_dir.mkdir(parents=True)
    receipt_p = ev_dir / "qualification_receipt.json"
    receipt_p.write_text('{"verdict":"not_qualified","payload":"' + ("A" * 500) + '"}', encoding="utf-8")

    qrun = QualificationRun(
        project_id=proj.id,
        plan_id="p1",
        catalog_version="1.0.0",
        catalog_hash="h1",
        profile_ids=["database.relational_database"],
        verdict=QualificationVerdict.NOT_QUALIFIED,
        approved=True,
        evidence_dir=str(ev_dir),
        results=[
            RequirementResult(
                requirement_id="db.relational.transaction_rollback",
                requirement_version="1.0.0",
                level=RequirementLevel.L2_CATEGORY,
                mandatory=True,
                adapter_type="ulvo_db_relational",
                check_kind="db.relational.transaction_rollback",
                verdict=RequirementVerdict.FAILED,
                message="Rollback failed",
            )
        ],
    )
    gw.qualification_service.run_repo.create(qrun)

    # Path traversal rejected
    trav = gw.get_evidence(str(qrun.id), artifact_id=bad_artifact, run_kind="qualification")
    assert trav.ok is False
    assert trav.error_code == GatewayErrorCode.PATH_TRAVERSAL_REJECTED

    # Valid bounded chunked read preserves file on disk
    lst = gw.get_evidence(str(qrun.id), artifact_id="list", run_kind="qualification")
    assert lst.ok is True
    assert any(a["artifact_id"] == "receipt" for a in lst.result["available_artifacts"])

    chunk1 = gw.get_evidence(str(qrun.id), artifact_id="receipt", run_kind="qualification", offset=0, max_bytes=100)
    assert chunk1.ok is True
    assert chunk1.result["bytes_returned"] == 100
    assert chunk1.result["truncated"] is True
    assert chunk1.result["next_offset"] == 100
    assert receipt_p.exists()

    # Targeted failure extraction
    fails = gw.get_failures(str(qrun.id), run_kind="qualification")
    assert fails.ok is True
    assert fails.result["total_failures"] == 1
    assert fails.result["failures"][0]["requirement_id"] == "db.relational.transaction_rollback"
