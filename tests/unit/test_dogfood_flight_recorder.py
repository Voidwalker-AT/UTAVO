"""Tests for Phase 1 qualification correctness, Flight Recorder, and Independent Evidence Auditor."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from utavo.persistence.database import Database
from utavo.dogfood.safety import sha256_file
from utavo.dogfood.models import DogfoodVerdict, validate_scenario_dict
from utavo.dogfood.service import DogfoodService


def _base_cli_scenario(scenario_id: str = "FR-TEST-01", **overrides) -> dict:
    data = {
        "schema_version": 1,
        "id": scenario_id,
        "name": "Flight Recorder CLI Test",
        "target": {
            "kind": "cli_application",
            "product": "python-demo",
            "executable": sys.executable, "executable_sha256": sha256_file(Path(sys.executable)),
        },
        "execution": {
            "provider": "cli",
            "runtime_provider": "native",
            "timeout_seconds": 30.0,
            "step_timeout_seconds": 15.0,
        },
        "scope": {
            "authority_level": "READ_ONLY",
            "target_source_mutation": False,
            "disposable_state_required": True,
            "network": "disabled",
        },
        "steps": [
            {
                "id": "echo-step",
                "action": "run_command",
                "description": "Echo a deterministic marker",
                "command": [sys.executable, "-c", "print('FR_MARKER_OK')"],
                "expected_exit_code": 0,
            }
        ],
        "assertions": [
            {
                "id": "exit-ok",
                "type": "exit_code_equals",
                "expected": 0,
                "meaningful": True,
            },
            {
                "id": "marker-seen",
                "type": "visible_text_contains",
                "expected": "FR_MARKER_OK",
                "meaningful": True,
            },
        ],
        "evidence": {
            "recording_level": "detailed",
            "capture_screenshots": False,
        },
    }
    data.update(overrides)
    return data


def test_zero_assertion_qualification_rejected():
    raw = _base_cli_scenario("WORKCTL-NEG-NO-ASSERT", assertions=[])
    sc, res = validate_scenario_dict(raw)
    assert not res.valid
    assert sc is None
    assert any(i.code == "no_assertions_defined" for i in res.issues)


def test_all_optional_assertions_rejected():
    raw = _base_cli_scenario(
        "FR-ALL-OPT",
        assertions=[{"id": "opt-1", "type": "exit_code_equals", "expected": 0, "meaningful": False}],
    )
    sc, res = validate_scenario_dict(raw)
    assert not res.valid
    assert any(i.code == "no_meaningful_assertions" for i in res.issues)


def test_observation_only_session_never_passes(tmp_path: Path):
    db = Database(tmp_path / "utavo.db")
    svc = DogfoodService(db)
    raw = _base_cli_scenario("FR-OBS-ONLY", assertions=[])
    raw["execution"]["session_mode"] = "observation_only"
    sc, res = validate_scenario_dict(raw)
    assert res.valid, f"observation_only should validate: {res.issues}"
    svc.register_scenario(raw)
    svc.approve_scenario("FR-OBS-ONLY", approved_by="tester")
    run = svc.run_scenario("FR-OBS-ONLY")
    assert run.verdict != DogfoodVerdict.PASSED
    assert run.verdict == DogfoodVerdict.INCONCLUSIVE


def test_approval_invalidated_on_recording_policy_or_assertion_change(tmp_path: Path):
    db = Database(tmp_path / "utavo.db")
    svc = DogfoodService(db)
    raw = _base_cli_scenario("FR-APPROVAL-INV")
    svc.register_scenario(raw)
    svc.approve_scenario("FR-APPROVAL-INV", approved_by="tester")
    # Mutate recording_level without re-approving
    raw2 = _base_cli_scenario("FR-APPROVAL-INV")
    raw2["evidence"]["recording_level"] = "diagnostic"
    svc.register_scenario(raw2)
    run = svc.run_scenario("FR-APPROVAL-INV")
    assert run.verdict == DogfoodVerdict.BLOCKED


def test_flight_recorder_artifacts_and_auditor_pass(tmp_path: Path):
    from utavo.dogfood.auditor import audit_run_evidence

    db = Database(tmp_path / "utavo.db")
    svc = DogfoodService(db)
    raw = _base_cli_scenario("FR-FULL-CLI")
    svc.register_scenario(raw)
    svc.approve_scenario("FR-FULL-CLI", approved_by="tester")
    run = svc.run_scenario("FR-FULL-CLI")
    assert run.verdict == DogfoodVerdict.PASSED
    ev_dir = Path(run.evidence_dir)
    for fname in (
        "scenario.json",
        "run_metadata.json",
        "timeline.jsonl",
        "report.md",
        "assertions.json",
        "process_observations.json",
        "cleanup_receipt.json",
        "evidence_governance.json",
    ):
        assert (ev_dir / fname).is_file(), f"Missing {fname}"
    step_dirs = list((ev_dir / "steps").iterdir())
    assert len(step_dirs) == 1
    assert (step_dirs[0] / "action.json").is_file()
    assert (step_dirs[0] / "command.json").is_file()
    audit = audit_run_evidence(ev_dir)
    assert audit["complete"] is True
    assert audit["status"] == "COMPLETE"


def test_auditor_detects_adversarial_evidence_defects(tmp_path: Path):
    from utavo.dogfood.auditor import audit_run_evidence

    db = Database(tmp_path / "utavo.db")
    svc = DogfoodService(db)
    raw = _base_cli_scenario("FR-ADV-AUDIT")
    svc.register_scenario(raw)
    svc.approve_scenario("FR-ADV-AUDIT", approved_by="tester")
    run = svc.run_scenario("FR-ADV-AUDIT")
    ev_dir = Path(run.evidence_dir)

    # 1. Duplicate event seq
    tl = ev_dir / "timeline.jsonl"
    orig_tl = tl.read_text(encoding="utf-8")
    lines = orig_tl.strip().splitlines()
    tl.write_text(orig_tl + lines[0] + "\n", encoding="utf-8")
    a1 = audit_run_evidence(ev_dir)
    assert a1["complete"] is False
    assert any("duplicate" in i["code"] or "sequence" in i["code"] for i in a1["issues"])
    tl.write_text(orig_tl, encoding="utf-8")

    # 2. Interrupted run marked PASSED
    no_end = "\n".join([l for l in lines if '"RUN_COMPLETED"' not in l]) + "\n"
    tl.write_text(no_end, encoding="utf-8")
    a2 = audit_run_evidence(ev_dir)
    assert a2["complete"] is False
    assert any("interrupted" in i["code"] or "missing_run_completed" in i["code"] for i in a2["issues"])
    tl.write_text(orig_tl, encoding="utf-8")

    # 3. Missing cleanup receipt
    cr = ev_dir / "cleanup_receipt.json"
    orig_cr = cr.read_text(encoding="utf-8")
    cr.unlink()
    a3 = audit_run_evidence(ev_dir)
    assert a3["complete"] is False
    assert any("cleanup" in i["code"] for i in a3["issues"])
    cr.write_text(orig_cr, encoding="utf-8")

    # 4. Corrupted screenshot hash
    sp = ev_dir / "screenshot_provenance.json"
    bad_png = ev_dir / "screenshots" / "fake.png"
    bad_png.write_bytes(b"NOT_A_PNG")
    sp.write_text(json.dumps([{
        "artifact_id": "screenshot:fake",
        "run_id": run.run_id,
        "scenario_id": run.scenario_id,
        "step_id": "echo-step",
        "capture_stage": "after",
        "timestamp": "2026-12-14T00:00:00+00:00",
        "capture_method": "PrintWindow",
        "capture_scope": "target_window",
        "width": 100,
        "height": 100,
        "success": True,
        "validity_status": "valid",
        "file_path": str(bad_png),
        "size_bytes": 9,
        "sha256": "0" * 64,
    }]), encoding="utf-8")
    a4 = audit_run_evidence(ev_dir)
    assert a4["complete"] is False
    assert any("hash" in i["code"] or "png" in i["code"] for i in a4["issues"])


def test_database_isolation_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """UTAVO_HOME redirects DB resolution and UTAVO_DISALLOW_DEFAULT_DB blocks accidental prod DB fallback."""
    from utavo.persistence.database import Database, get_db_path_from_env

    monkeypatch.delenv("UTAVO_DB_PATH", raising=False)
    monkeypatch.delenv("PROOFSTACK_DB_PATH", raising=False)
    monkeypatch.setenv("UTAVO_HOME", str(tmp_path / "isolated_home"))
    monkeypatch.setenv("UTAVO_DISALLOW_DEFAULT_DB", "1")
    resolved = get_db_path_from_env()
    assert resolved == (tmp_path / "isolated_home" / "utavo.db")
    db = Database()
    assert db.db_path == resolved

    monkeypatch.delenv("UTAVO_HOME", raising=False)
    with pytest.raises(RuntimeError, match="UTAVO_DISALLOW_DEFAULT_DB"):
        Database()


def test_desktop_provider_reports_missing_visual_deps_honestly(monkeypatch: pytest.MonkeyPatch) -> None:
    """Desktop capability probe must not advertise visual_observation when Pillow or numpy is absent."""
    from utavo.dogfood import visual_obs
    from utavo.dogfood.desktop_provider import WindowsDesktopProvider

    monkeypatch.setattr(visual_obs, "Image", None)
    monkeypatch.setattr(visual_obs, "np", None)
    prov = WindowsDesktopProvider()
    rep = prov.capabilities()
    assert "visual_observation" not in rep.backends
    assert rep.details.get("visual_observation_available") is False
    assert any("utavo[dogfood]" in lim for lim in rep.limitations)
