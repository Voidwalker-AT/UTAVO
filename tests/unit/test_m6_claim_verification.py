"""Milestone 6 tests for independent AI-agent claim verification across all 6 scenarios and 5 verdicts."""

from datetime import datetime
from pathlib import Path
from uuid import uuid4

from utavo.execution.ulvo_runner import capture_source_identity
from utavo.gateway.service import AgentGateway
from utavo.mcp.server import UtavoMcpServer
from utavo.models.qualification import (
    QualificationProvenance,
    QualificationRun,
    QualificationVerdict,
    RequirementResult,
    RequirementVerdict,
)
from utavo.models.verification import (
    ConsolidatedVerificationRun,
    OverallVerificationVerdict,
    PartialVerificationVerdict,
    RetestRun,
    VerificationPolicy,
)
from utavo.persistence.database import Database


def _make_qrun(
    project_id,
    project_root: Path,
    verdict: QualificationVerdict,
    req_verdicts: dict[str, RequirementVerdict],
    profile_ids=None,
    catalog_hash="cat-hash-1",
    source_identity=None,
) -> QualificationRun:
    now = datetime.now()
    src = source_identity if source_identity is not None else capture_source_identity(project_root.resolve())
    return QualificationRun(
        id=uuid4(),
        project_id=project_id,
        plan_id="plan-1",
        catalog_version="1.0.0",
        catalog_hash=catalog_hash,
        profile_ids=profile_ids or ["software.cli_application"],
        verdict=verdict,
        approved=True,
        started_at=now,
        finished_at=now,
        duration_ms=10.0,
        provenance=QualificationProvenance(
            project_root=str(project_root.resolve()),
            source_identity=src,
            plan_id="plan-1",
        ),
        results=[
            RequirementResult(
                requirement_id=rid,
                requirement_version="1.0.0",
                level="L2",
                mandatory=True,
                adapter_type="ulvo_cli",
                check_kind="cli.help",
                verdict=v,
                exit_code=0 if v == RequirementVerdict.PASSED else 1,
                duration_ms=5.0,
                message=f"{rid} -> {v.value}",
            )
            for rid, v in req_verdicts.items()
        ],
    )


def _make_vrun(project_id, qrun: QualificationRun, overall: OverallVerificationVerdict) -> ConsolidatedVerificationRun:
    now = datetime.now()
    return ConsolidatedVerificationRun(
        id=uuid4(),
        project_id=project_id,
        consolidated_plan_id="cplan-1",
        policy=VerificationPolicy.QUALIFICATION_FIRST,
        approved=True,
        qualification_run_id=qrun.id,
        qualification_verdict=qrun.verdict,
        overall_verdict=overall,
        started_at=now,
        finished_at=now,
        duration_ms=15.0,
        source_identity=dict(qrun.provenance.source_identity),
    )


def test_claim_verification_all_six_scenarios_and_five_verdicts(tmp_path: Path):
    import subprocess

    proj_dir = tmp_path / "demo_proj"
    proj_dir.mkdir()
    (proj_dir / "app.py").write_text("print('v1')\n", encoding="utf-8")
    subprocess.check_call(["git", "init"], cwd=str(proj_dir), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call(["git", "add", "app.py"], cwd=str(proj_dir), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "init"],
        cwd=str(proj_dir),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="claim-demo", path=proj_dir)

    # 1. No runs yet -> INSUFFICIENT_EVIDENCE
    r0 = gw.verify_agent_claim(str(proj.id), "product_qualified", agent_statement="All done!")
    assert r0.ok and r0.result["verdict"] == "insufficient_evidence"

    # Persist baseline FAILED full run
    q_base = _make_qrun(
        proj.id,
        proj_dir,
        QualificationVerdict.NOT_QUALIFIED,
        {"req.a": RequirementVerdict.PASSED, "req.b": RequirementVerdict.FAILED},
    )
    gw.qualification_service.run_repo.create(q_base)
    v_base = _make_vrun(proj.id, q_base, OverallVerificationVerdict.NOT_ACCEPTED)
    gw.verification_service.run_repo.create(v_base)

    # False agent claim "product_qualified" against failed run -> CONTRADICTED
    r_false = gw.verify_agent_claim(str(proj.id), "product_qualified", run_id=str(v_base.id))
    assert r_false.ok and r_false.result["verdict"] == "contradicted"

    # Targeted retest that passes req.b ONLY
    now = datetime.now()
    q_retest = _make_qrun(
        proj.id,
        proj_dir,
        QualificationVerdict.QUALIFIED,
        {"req.b": RequirementVerdict.PASSED},
    )
    gw.qualification_service.run_repo.create(q_retest)
    retest = RetestRun(
        id=uuid4(),
        project_id=proj.id,
        retest_plan_id="rplan-1",
        source_verification_run_id=v_base.id,
        approved=True,
        partial_verdict=PartialVerificationVerdict.TARGETED_PASSED_FULL_VERIFICATION_REQUIRED,
        tested_requirement_ids=["req.b"],
        untested_requirement_ids=["req.a"],
        qualification_run_id=q_retest.id,
        started_at=now,
        finished_at=now,
        duration_ms=5.0,
        source_identity=capture_source_identity(proj_dir.resolve()),
    )
    gw.verification_service.retest_repo.create(retest)

    # Retest-only claim of full acceptance or no regressions -> INSUFFICIENT_EVIDENCE & retest_only_rejected=True
    r_retest_full = gw.verify_agent_claim(str(proj.id), "full_verification_accepted", run_id=str(retest.id))
    assert r_retest_full.ok
    assert r_retest_full.result["verdict"] == "insufficient_evidence"
    assert r_retest_full.result["retest_only_rejected"] is True

    r_retest_noreg = gw.verify_agent_claim(
        str(proj.id), "no_regressions", run_id=str(retest.id), baseline_run_id=str(v_base.id)
    )
    assert r_retest_noreg.ok
    assert r_retest_noreg.result["verdict"] == "insufficient_evidence"
    assert r_retest_noreg.result["retest_only_rejected"] is True

    # Retest CAN substantiate specific requirement_passed & failure_resolved for req.b
    r_req_ok = gw.verify_agent_claim(
        str(proj.id), "requirement_passed", run_id=str(retest.id), requirement_ids=["req.b"]
    )
    assert r_req_ok.ok and r_req_ok.result["verdict"] == "supported"

    r_fix_ok = gw.verify_agent_claim(
        str(proj.id),
        "failure_resolved",
        run_id=str(retest.id),
        baseline_run_id=str(v_base.id),
        requirement_ids=["req.b"],
    )
    assert r_fix_ok.ok and r_fix_ok.result["verdict"] == "supported"

    # Full passing candidate run -> SUPPORTED for qualified, accepted, no_regressions, freshness
    q_good = _make_qrun(
        proj.id,
        proj_dir,
        QualificationVerdict.QUALIFIED,
        {"req.a": RequirementVerdict.PASSED, "req.b": RequirementVerdict.PASSED},
    )
    gw.qualification_service.run_repo.create(q_good)
    v_good = _make_vrun(proj.id, q_good, OverallVerificationVerdict.ACCEPTED)
    gw.verification_service.run_repo.create(v_good)

    assert gw.verify_agent_claim(str(proj.id), "product_qualified", run_id=str(v_good.id)).result["verdict"] == "supported"
    assert gw.verify_agent_claim(str(proj.id), "full_verification_accepted", run_id=str(v_good.id)).result["verdict"] == "supported"
    assert gw.verify_agent_claim(str(proj.id), "no_regressions", run_id=str(v_good.id), baseline_run_id=str(v_base.id)).result["verdict"] == "supported"
    assert gw.verify_agent_claim(str(proj.id), "evidence_fresh_for_source", run_id=str(v_good.id)).result["verdict"] == "supported"

    # Incomparable baseline (different catalog_hash / profiles) -> INCOMPARABLE_EVIDENCE
    q_other = _make_qrun(
        proj.id,
        proj_dir,
        QualificationVerdict.QUALIFIED,
        {"req.a": RequirementVerdict.PASSED},
        profile_ids=["networking.http_api"],
        catalog_hash="different-hash",
    )
    gw.qualification_service.run_repo.create(q_other)
    v_other = _make_vrun(proj.id, q_other, OverallVerificationVerdict.ACCEPTED)
    gw.verification_service.run_repo.create(v_other)
    r_incomp = gw.verify_agent_claim(
        str(proj.id), "no_regressions", run_id=str(v_good.id), baseline_run_id=str(v_other.id)
    )
    assert r_incomp.ok and r_incomp.result["verdict"] == "incomparable_evidence"

    # Mutate workspace source -> STALE_EVIDENCE
    (proj_dir / "app.py").write_text("print('v2-modified')\n", encoding="utf-8")
    r_stale = gw.verify_agent_claim(str(proj.id), "product_qualified", run_id=str(v_good.id))
    assert r_stale.ok and r_stale.result["verdict"] == "stale_evidence"

    # MCP read-only exposure works
    mcp = UtavoMcpServer(gw, allow_execution=False)
    mr = mcp.call_tool(
        "verify_agent_claim",
        {"project_id": str(proj.id), "claim_type": "evidence_fresh_for_source", "run_id": str(v_good.id)},
    )
    assert mr["isError"] is False and mr["structuredContent"]["result"]["verdict"] == "stale_evidence"
