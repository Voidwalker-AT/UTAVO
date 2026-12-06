"""Unit tests for UTAVO Phase 9: gateway fixes, comparison semantics, and retest approval/TOCTOU."""

import base64
import hashlib
from pathlib import Path
from uuid import uuid4

import pytest

from utavo.gateway.contracts import DetailLevel, GatewayErrorCode
from utavo.gateway.service import AgentGateway
from utavo.models.comparison import (
    ComparabilityIssueCategory,
    ComparabilityStatus,
    RequirementTransitionKind,
)
from utavo.models.qualification import (
    QualificationProvenance,
    QualificationRun,
    QualificationVerdict,
    RequirementLevel,
    RequirementResult,
    RequirementVerdict,
)
from utavo.models.testing import RunStatus, RuntimeIdentity
from utavo.models.testing import TestRun as L4TestRun
from utavo.persistence.database import Database


def _make_qrun(
    project_id,
    *,
    results,
    verdict=QualificationVerdict.NOT_QUALIFIED,
    evidence_dir=None,
    catalog_hash="cat_hash_v1",
    seed=20260412,
    python_version="3.13.0",
    source_commit="abc111",
    include_provenance=True,
):
    prov = (
        QualificationProvenance(
            project_name="demo",
            project_root="/tmp/demo",
            source_identity={"git_commit": source_commit, "git_dirty": False},
            classification={"domains": ["database"], "categories": ["database.relational_database"], "capabilities": []},
            profile_versions={"database.relational_database": "1.0.0"},
            qualification_scope="test",
            plan_id="plan-1",
            seed=seed,
            adapter_name="ulvo_db_relational",
        )
        if include_provenance
        else None
    )
    return QualificationRun(
        project_id=project_id,
        plan_id="plan-1",
        catalog_version="1.0.0",
        catalog_hash=catalog_hash,
        profile_ids=["database.relational_database"],
        verdict=verdict,
        approved=True,
        runtime_identity=RuntimeIdentity(python_version=python_version, ulvo_version="0.1.0"),
        provenance=prov,
        results=results,
        evidence_dir=str(evidence_dir) if evidence_dir else None,
    )


def _req_res(rid: str, verdict: RequirementVerdict, version: str = "1.0.0", adapter: str = "ulvo_db_relational", stdout_path=None):
    return RequirementResult(
        requirement_id=rid,
        requirement_version=version,
        level=RequirementLevel.L2_CATEGORY,
        mandatory=True,
        adapter_type=adapter,
        check_kind="db_relational_check",
        verdict=verdict,
        message=f"{rid} -> {verdict.value}",
        stdout_path=str(stdout_path) if stdout_path else None,
    )


def test_bounded_evidence_seek_read_does_not_read_whole_file(tmp_path: Path, monkeypatch):
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj_dir = tmp_path / "p"
    proj_dir.mkdir()
    proj = gw.project_service.register(name="bounded-ev", path=proj_dir)

    ev_dir = tmp_path / "ev" / "q1"
    ev_dir.mkdir(parents=True)
    big_file = ev_dir / "big_stdout.log"
    # Disposable 1 MiB artifact with known marker at offset 500,000
    data = bytearray(b"A" * (1024 * 1024))
    marker = b"MARKER_AT_500K_EXACT_SLICE"
    data[500000 : 500000 + len(marker)] = marker
    big_file.write_bytes(bytes(data))

    qrun = _make_qrun(
        proj.id,
        results=[_req_res("req.big", RequirementVerdict.FAILED, stdout_path=big_file)],
        evidence_dir=ev_dir,
    )
    gw.qualification_service.run_repo.create(qrun)

    # Prove Path.read_bytes is never called
    def _forbid_read_bytes(self):
        raise AssertionError("get_evidence must not call Path.read_bytes() on the entire artifact!")

    monkeypatch.setattr(Path, "read_bytes", _forbid_read_bytes)

    resp = gw.get_evidence(
        str(qrun.id), artifact_id="stdout:req.big", run_kind="qualification", offset=500000, max_bytes=64
    )
    assert resp.ok
    assert resp.result["total_bytes"] == 1024 * 1024
    assert resp.result["bytes_returned"] == 64
    assert resp.result["truncated"] is True
    assert resp.result["next_offset"] == 500064
    assert resp.result["content"].startswith(marker.decode("ascii"))

    # Missing file returns structured EVIDENCE_NOT_FOUND
    big_file.unlink()
    miss = gw.get_evidence(str(qrun.id), artifact_id="stdout:req.big", run_kind="qualification")
    assert not miss.ok and miss.error_code == GatewayErrorCode.EVIDENCE_NOT_FOUND


def test_lossless_base64_evidence_pagination_across_multibyte_utf8_boundaries(tmp_path: Path):
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj_dir = tmp_path / "p2"
    proj_dir.mkdir()
    proj = gw.project_service.register(name="utf8-ev", path=proj_dir)

    ev_dir = tmp_path / "ev" / "q2"
    ev_dir.mkdir(parents=True)
    utf8_file = ev_dir / "utf8.log"
    original_text = "AB₹🚀日本語éZ"
    original_bytes = original_text.encode("utf-8")
    utf8_file.write_bytes(original_bytes)

    qrun = _make_qrun(
        proj.id,
        results=[_req_res("req.utf8", RequirementVerdict.FAILED, stdout_path=utf8_file)],
        evidence_dir=ev_dir,
    )
    gw.qualification_service.run_repo.create(qrun)

    # 1. Reproduce boundary corruption in utf-8 text mode (offset=0, max_bytes=3 splits 3-byte '₹' at byte 2)
    text_chunk = gw.get_evidence(
        str(qrun.id), artifact_id="stdout:req.utf8", run_kind="qualification", offset=0, max_bytes=3, encoding="utf-8"
    )
    assert text_chunk.ok
    assert text_chunk.result["lossless"] is False
    assert text_chunk.result["boundary_warning"] is True
    assert "\ufffd" in text_chunk.result["content"]

    # 2. Lossless reconstruction in base64 mode across 3-byte chunk boundaries
    reconstructed = bytearray()
    offset = 0
    while True:
        page = gw.get_evidence(
            str(qrun.id),
            artifact_id="stdout:req.utf8",
            run_kind="qualification",
            offset=offset,
            max_bytes=3,
            encoding="base64",
        )
        assert page.ok
        assert page.result["lossless"] is True
        raw_chunk = base64.b64decode(page.result["content_base64"])
        assert hashlib.sha256(raw_chunk).hexdigest() == page.result["chunk_sha256"]
        reconstructed.extend(raw_chunk)
        if not page.result["truncated"]:
            break
        offset = page.result["next_offset"]

    assert bytes(reconstructed) == original_bytes
    assert bytes(reconstructed).decode("utf-8") == original_text

    # Invalid encoding rejected
    bad_enc = gw.get_evidence(
        str(qrun.id), artifact_id="stdout:req.utf8", run_kind="qualification", encoding="latin1"
    )
    assert not bad_enc.ok and bad_enc.error_code == GatewayErrorCode.INVALID_INPUT


def test_failure_classification_excludes_not_applicable_includes_l4_run_failure_and_paginates(tmp_path: Path):
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj_dir = tmp_path / "p3"
    proj_dir.mkdir()
    proj = gw.project_service.register(name="fail-cls", path=proj_dir)

    qrun = _make_qrun(
        proj.id,
        results=[
            _req_res("r.pass", RequirementVerdict.PASSED),
            _req_res("r.na", RequirementVerdict.NOT_APPLICABLE),
            _req_res("r.fail", RequirementVerdict.FAILED),
            _req_res("r.err", RequirementVerdict.ERROR),
            _req_res("r.block", RequirementVerdict.BLOCKED),
            _req_res("r.unsup", RequirementVerdict.UNSUPPORTED),
            _req_res("r.noexec", RequirementVerdict.NOT_EXECUTED),
        ],
    )
    gw.qualification_service.run_repo.create(qrun)

    # Also test L4 run-level failure with ZERO individual test items
    defn = gw.testing_service.create_definition("d1", adapter="pytest", target_pattern="tests/")
    suite = gw.testing_service.register_suite(proj.id, defn.id, name="s1", approved=True)
    trun = L4TestRun(
        project_id=proj.id,
        suite_id=suite.id,
        definition_id=defn.id,
        status=RunStatus.ERROR,
        notes="pytest crashed before emitting JUnit XML",
        items=[],
    )
    gw.testing_service.run_repo.create(trun)

    l4_fail = gw.get_failures(str(trun.id), run_kind="l4")
    assert l4_fail.ok
    assert l4_fail.result["total_failures"] == 1
    assert l4_fail.result["failures"][0]["kind"] == "l4_run_failure"
    assert l4_fail.result["failures"][0]["category"] == "l4_run_level_failure"

    # Qualification failure classification & pagination (5 non-passing non-NA items)
    p1 = gw.get_failures(str(qrun.id), run_kind="qualification", offset=0, limit=2)
    p2 = gw.get_failures(str(qrun.id), run_kind="qualification", offset=2, limit=2)
    p3 = gw.get_failures(str(qrun.id), run_kind="qualification", offset=4, limit=2)
    p4 = gw.get_failures(str(qrun.id), run_kind="qualification", offset=6, limit=2)

    assert p1.ok and p1.result["total_failures"] == 5 and p1.result["not_applicable_excluded"] == 1
    assert p1.result["returned"] == 2 and p1.result["has_more"] is True and p1.result["next_offset"] == 2
    assert p2.result["returned"] == 2 and p2.result["has_more"] is True and p2.result["next_offset"] == 4
    assert p3.result["returned"] == 1 and p3.result["has_more"] is False and p3.result["next_offset"] is None
    assert p4.result["returned"] == 0 and p4.result["failures"] == [] and p4.result["has_more"] is False

    all_items = p1.result["failures"] + p2.result["failures"] + p3.result["failures"]
    by_id = {f["requirement_id"]: f["category"] for f in all_items}
    assert "r.na" not in by_id and "r.pass" not in by_id
    assert by_id == {
        "r.fail": "requirement_failure",
        "r.err": "execution_error",
        "r.block": "blocked_prerequisite",
        "r.unsup": "unsupported_requirement",
        "r.noexec": "unexecuted_requirement",
    }

    # Invalid pagination parameters rejected
    assert gw.get_failures(str(qrun.id), run_kind="qualification", offset=-1).error_code == GatewayErrorCode.INVALID_INPUT
    assert gw.get_failures(str(qrun.id), run_kind="qualification", limit=0).error_code == GatewayErrorCode.INVALID_INPUT


def test_qualification_comparison_semantics_and_transitions(tmp_path: Path):
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj_dir = tmp_path / "p4"
    proj_dir.mkdir()
    proj = gw.project_service.register(name="comp-demo", path=proj_dir)

    q1 = _make_qrun(
        proj.id,
        source_commit="rev1",
        results=[
            _req_res("r.fixed", RequirementVerdict.FAILED),
            _req_res("r.regressed", RequirementVerdict.PASSED),
            _req_res("r.same_pass", RequirementVerdict.PASSED),
            _req_res("r.same_fail", RequirementVerdict.FAILED),
            _req_res("r.removed", RequirementVerdict.PASSED),
            _req_res("r.blocked", RequirementVerdict.PASSED),
            _req_res("r.err", RequirementVerdict.PASSED),
        ],
    )
    q2 = _make_qrun(
        proj.id,
        source_commit="rev2",
        results=[
            _req_res("r.fixed", RequirementVerdict.PASSED),
            _req_res("r.regressed", RequirementVerdict.FAILED),
            _req_res("r.same_pass", RequirementVerdict.PASSED),
            _req_res("r.same_fail", RequirementVerdict.FAILED),
            _req_res("r.added", RequirementVerdict.PASSED),
            _req_res("r.blocked", RequirementVerdict.BLOCKED),
            _req_res("r.err", RequirementVerdict.ERROR),
        ],
    )
    gw.qualification_service.run_repo.create(q1)
    gw.qualification_service.run_repo.create(q2)

    comp = gw.comparison_service.compare_qualification_runs(q1.id, q2.id)
    assert comp.comparability == ComparabilityStatus.COMPARABLE_WITH_REVISION_CHANGE
    assert comp.repaired == ["r.fixed"]
    assert comp.newly_failed == ["r.regressed"]
    assert comp.unchanged_pass == ["r.same_pass"]
    assert comp.unchanged_failure == ["r.same_fail"]
    assert comp.newly_applicable == ["r.added"]
    assert comp.removed == ["r.removed"]
    assert comp.blocked_or_unsupported == ["r.blocked"]
    assert comp.execution_errors == ["r.err"]
    assert any(f.category == ComparabilityIssueCategory.EXPECTED_PRODUCT_REVISION for f in comp.findings)

    # Criteria change (seed) + runtime change (python_version)
    q3 = _make_qrun(proj.id, source_commit="rev2", seed=999, python_version="3.12.0", results=[_req_res("r.fixed", RequirementVerdict.PASSED)])
    gw.qualification_service.run_repo.create(q3)
    comp_drift = gw.comparison_service.compare_qualification_runs(q2.id, q3.id)
    cats = {f.category for f in comp_drift.findings}
    assert ComparabilityIssueCategory.VERIFICATION_CRITERIA_CHANGE in cats
    assert ComparabilityIssueCategory.RUNTIME_OR_ENV_CHANGE in cats
    assert comp_drift.comparability == ComparabilityStatus.INCOMPARABLE

    # Missing provenance
    q4 = _make_qrun(proj.id, include_provenance=False, results=[_req_res("r.fixed", RequirementVerdict.PASSED)])
    gw.qualification_service.run_repo.create(q4)
    comp_noprov = gw.comparison_service.compare_qualification_runs(q2.id, q4.id)
    assert comp_noprov.comparability == ComparabilityStatus.INSUFFICIENT_PROVENANCE


def test_retest_plan_prerequisite_closure_approval_and_suite_snapshot_toctou(tmp_path: Path):
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj_dir = tmp_path / "p5"
    proj_dir.mkdir()
    proj = gw.project_service.register(name="retest-unit", path=proj_dir)
    defn = gw.testing_service.create_definition("d1", adapter="pytest", target_pattern="tests/test_a.py")
    suite = gw.testing_service.register_suite(proj.id, defn.id, name="s1", approved=True)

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
    # Request ONLY a single downstream requirement; UTAVO must pull in mandatory prerequisite closure
    rp = gw.resolve_retest_plan(
        str(proj.id), requirement_ids=["db.relational.transaction_rollback"], detail=DetailLevel.FULL
    )
    assert rp.ok
    eff = rp.result["effective_requirement_ids"]
    prereqs = rp.result["prerequisite_closure_ids"]
    assert len(prereqs) >= 1
    for pr in prereqs:
        assert pr in eff
    assert "db.relational.transaction_rollback" in eff
    assert len(rp.result["untested_requirement_ids"]) >= 1
    assert rp.result["full_verification_still_required"] is True

    # Approval enforcement
    unapp = gw.execute_retest(str(proj.id), retest_plan_id=rp.plan_id, approved=False)
    assert not unapp.ok and unapp.error_code == GatewayErrorCode.APPROVAL_REQUIRED
    wrong_id = gw.execute_retest(str(proj.id), retest_plan_id="bad_plan_id", approved=True)
    assert not wrong_id.ok and wrong_id.error_code == GatewayErrorCode.PLAN_MISMATCH

    # TestingService.execute_suite direct snapshot TOCTOU rejection
    with pytest.raises(ValueError, match="TOCTOU approval mismatch"):
        gw.testing_service.execute_suite(
            suite.id,
            expected_snapshot={
                "target_path": "tests/DIFFERENT.py",
                "approved": True,
                "definition_id": str(defn.id),
                "adapter": "pytest",
                "definition_version": defn.version,
            },
        )
