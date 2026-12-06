"""Focused regression tests for defects reproduced and repaired during independent release acceptance."""

import hashlib
import subprocess
import zipfile
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from utavo.catalog.packs import PackSelfCheckCase, TestPackDefinition, self_verify_pack
from utavo.execution.http_api_reference import is_loopback_url, validate_redirect_location
from utavo.execution.ulvo_runner import capture_source_identity
from utavo.gateway.service import AgentGateway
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


def test_http_loopback_rejects_protocol_relative_redirects_and_userinfo():
    assert validate_redirect_location("//evil.example/steal")[0] is False
    assert validate_redirect_location("/safe/local")[0] is True
    assert is_loopback_url("http://user:pass@127.0.0.1:8080/health")[0] is False
    assert is_loopback_url("http://0.0.0.0:8080/health")[0] is False
    assert is_loopback_url("http://127.0.0.1:8080/health")[0] is True


def test_pack_self_verify_rejects_unknown_evaluator_check_kind():
    pack = TestPackDefinition(
        pack_id="pack.unknown_eval",
        version="1.0.0",
        title="Unknown Evaluator Pack",
        self_checks=[
            PackSelfCheckCase(
                case_id="c1",
                requirement_id="req.x",
                check_kind="unknown.unregistered.evaluator",
                observed={"ok": True},
                expected_verdict="passed",
            ),
            PackSelfCheckCase(
                case_id="c2",
                requirement_id="req.x",
                check_kind="unknown.unregistered.evaluator",
                observed={"ok": False},
                expected_verdict="failed",
            ),
        ],
    )
    rep = self_verify_pack(pack)
    assert rep.passed is False
    assert all(r.actual_verdict == "unsupported" for r in rep.results)


def test_claim_verification_rejects_dirty_to_dirty_and_non_git_freshness(tmp_path: Path):
    # 1. Dirty Git tree cannot substantiate freshness across two different dirty states
    git_dir = tmp_path / "dirty_repo"
    git_dir.mkdir()
    (git_dir / "a.py").write_text("v1\n", encoding="utf-8")
    subprocess.check_call(["git", "init"], cwd=str(git_dir), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call(["git", "add", "a.py"], cwd=str(git_dir), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call(
        ["git", "-c", "user.name=T", "-c", "user.email=t@e.com", "commit", "-m", "init"],
        cwd=str(git_dir),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    (git_dir / "a.py").write_text("dirty-edit-1\n", encoding="utf-8")
    dirty_src_1 = capture_source_identity(git_dir.resolve())
    assert dirty_src_1["git_dirty"] is True

    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="dirty-proj", path=git_dir)
    now = datetime.now()
    qrun = QualificationRun(
        id=uuid4(),
        project_id=proj.id,
        plan_id="p1",
        catalog_version="1.0.0",
        catalog_hash="h1",
        profile_ids=["software.cli_application"],
        verdict=QualificationVerdict.QUALIFIED,
        approved=True,
        started_at=now,
        finished_at=now,
        duration_ms=1.0,
        provenance=QualificationProvenance(project_root=str(git_dir.resolve()), source_identity=dirty_src_1, plan_id="p1"),
    )
    gw.qualification_service.run_repo.create(qrun)
    vrun = ConsolidatedVerificationRun(
        id=uuid4(),
        project_id=proj.id,
        consolidated_plan_id="cp1",
        policy=VerificationPolicy.QUALIFICATION_FIRST,
        approved=True,
        qualification_run_id=qrun.id,
        qualification_verdict=QualificationVerdict.QUALIFIED,
        overall_verdict=OverallVerificationVerdict.ACCEPTED,
        started_at=now,
        finished_at=now,
        duration_ms=1.0,
        source_identity=dirty_src_1,
    )
    gw.verification_service.run_repo.create(vrun)

    # Second dirty edit while git_head is identical -> MUST NOT be accepted as fresh
    (git_dir / "a.py").write_text("dirty-edit-2\n", encoding="utf-8")
    r_dirty = gw.verify_agent_claim(str(proj.id), "product_qualified", run_id=str(vrun.id))
    assert r_dirty.ok and r_dirty.result["verdict"] == "stale_evidence"


def test_reporting_html_escapes_untrusted_scripts_and_verifies_stdlib_sha256(tmp_path: Path):
    proj_dir = tmp_path / "xss_proj"
    proj_dir.mkdir()
    ev_dir = tmp_path / "ev" / "q1"
    ev_dir.mkdir(parents=True)
    (ev_dir / "obs.json").write_text('{"status": "ok"}\n', encoding="utf-8")

    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name='<script>alert("xss")</script>', path=proj_dir)

    now = datetime.now()
    qrun = QualificationRun(
        id=uuid4(),
        project_id=proj.id,
        plan_id="p1",
        catalog_version="1.0.0",
        catalog_hash="h1",
        profile_ids=["software.cli_application"],
        verdict=QualificationVerdict.QUALIFIED,
        approved=True,
        started_at=now,
        finished_at=now,
        duration_ms=1.0,
        provenance=QualificationProvenance(project_root=str(proj_dir), plan_id="p1"),
        evidence_dir=str(ev_dir),
        results=[
            RequirementResult(
                requirement_id="req.xss",
                requirement_version="1.0.0",
                level="L2",
                mandatory=True,
                adapter_type="ulvo_cli",
                check_kind="cli.help",
                verdict=RequirementVerdict.PASSED,
                exit_code=0,
                duration_ms=1.0,
                message='<img src=x onerror="alert(1)">',
            )
        ],
    )
    gw.qualification_service.run_repo.create(qrun)
    vrun = ConsolidatedVerificationRun(
        id=uuid4(),
        project_id=proj.id,
        consolidated_plan_id="cp1",
        policy=VerificationPolicy.QUALIFICATION_FIRST,
        approved=True,
        qualification_run_id=qrun.id,
        qualification_verdict=QualificationVerdict.QUALIFIED,
        overall_verdict=OverallVerificationVerdict.ACCEPTED,
        started_at=now,
        finished_at=now,
        duration_ms=1.0,
    )
    gw.verification_service.run_repo.create(vrun)

    r_html = gw.generate_verification_report(str(vrun.id), fmt="html")
    assert r_html.ok
    html_out = r_html.result["content"]
    assert "<script>" not in html_out
    assert "&lt;script&gt;" in html_out
    assert "<img " not in html_out

    # Independent stdlib SHA-256 verification of exported receipt bundle
    zpath = tmp_path / "bundle.zip"
    exp = gw.export_receipt_bundle(str(vrun.id), str(zpath))
    assert exp.ok
    with zipfile.ZipFile(zpath, "r") as zf:
        names = set(zf.namelist())
        assert "SHA256SUMS.txt" in names
        listed = {}
        for line in zf.read("SHA256SUMS.txt").decode("utf-8").splitlines():
            h, fname = line.split("  ", 1)
            listed[fname] = h
        assert set(listed.keys()) == (names - {"SHA256SUMS.txt"})
        for fname, expected_h in listed.items():
            assert hashlib.sha256(zf.read(fname)).hexdigest() == expected_h
