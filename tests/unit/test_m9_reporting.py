"""Milestone 9 tests for consolidated reporting (JSON/Markdown/HTML) and self-verifying receipt ZIP bundles."""

import zipfile
from datetime import datetime
from pathlib import Path
from uuid import uuid4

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
    VerificationPolicy,
)
from utavo.persistence.database import Database
from utavo.services.reporting_service import ReportingService


def test_consolidated_reporting_formats_and_self_verifying_bundle(tmp_path: Path):
    proj_dir = tmp_path / "demo_rep"
    proj_dir.mkdir()
    ev_dir = tmp_path / "ev" / "qual_sample"
    ev_dir.mkdir(parents=True)
    (ev_dir / "sample_obs.json").write_text('{"ok": true}\n', encoding="utf-8")

    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="report-demo", path=proj_dir)

    now = datetime.now()
    qrun = QualificationRun(
        id=uuid4(),
        project_id=proj.id,
        plan_id="plan-rep",
        catalog_version="1.0.0",
        catalog_hash="hash-rep",
        profile_ids=["software.cli_application"],
        verdict=QualificationVerdict.QUALIFIED,
        approved=True,
        started_at=now,
        finished_at=now,
        duration_ms=12.5,
        provenance=QualificationProvenance(project_root=str(proj_dir), plan_id="plan-rep"),
        evidence_dir=str(ev_dir),
        results=[
            RequirementResult(
                requirement_id="universal.ulvo_runtime_resolvable",
                requirement_version="1.0.0",
                level="L0",
                mandatory=True,
                adapter_type="ulvo_runtime",
                check_kind="runtime.resolvable",
                verdict=RequirementVerdict.PASSED,
                exit_code=0,
                duration_ms=4.0,
                message="ULVO runtime verified.",
            )
        ],
    )
    gw.qualification_service.run_repo.create(qrun)

    vrun = ConsolidatedVerificationRun(
        id=uuid4(),
        project_id=proj.id,
        consolidated_plan_id="cplan-rep",
        policy=VerificationPolicy.QUALIFICATION_FIRST,
        approved=True,
        catalog_version="1.0.0",
        catalog_hash="hash-rep",
        profile_ids=["software.cli_application"],
        qualification_run_id=qrun.id,
        qualification_verdict=QualificationVerdict.QUALIFIED,
        overall_verdict=OverallVerificationVerdict.ACCEPTED,
        started_at=now,
        finished_at=now,
        duration_ms=20.0,
    )
    gw.verification_service.run_repo.create(vrun)

    # JSON, Markdown, HTML reports
    r_json = gw.generate_verification_report(str(vrun.id), fmt="json")
    assert r_json.ok and r_json.result["run"]["overall_verdict"] == "accepted"

    r_md = gw.generate_verification_report(str(vrun.id), fmt="markdown")
    assert r_md.ok and "# UTAVO Consolidated Verification Report: report-demo" in r_md.result["content"]

    r_html = gw.generate_verification_report(str(vrun.id), fmt="html")
    assert r_html.ok and "<!DOCTYPE html>" in r_html.result["content"]

    # MCP exposure
    mcp = UtavoMcpServer(gw, allow_execution=False)
    mr = mcp.call_tool("get_verification_report", {"run_id": str(vrun.id), "format": "markdown"})
    assert mr["isError"] is False and "report-demo" in mr["structuredContent"]["result"]["content"]

    # Export self-verifying ZIP bundle
    bundle_zip = tmp_path / "receipt_bundle.zip"
    exp = gw.export_receipt_bundle(str(vrun.id), str(bundle_zip))
    assert exp.ok and bundle_zip.is_file()
    assert exp.result["manifest_entries"] >= 4

    ver = ReportingService.verify_receipt_bundle(bundle_zip)
    assert ver["verified"] is True
    assert ver["mismatches"] == []

    # Tamper detection
    tampered = tmp_path / "tampered.zip"
    with zipfile.ZipFile(bundle_zip, "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "report.md":
                data += b"\nTAMPERED\n"
            zout.writestr(item, data)
    ver_bad = ReportingService.verify_receipt_bundle(tampered)
    assert ver_bad["verified"] is False
    assert any("Hash mismatch" in m for m in ver_bad["mismatches"])
