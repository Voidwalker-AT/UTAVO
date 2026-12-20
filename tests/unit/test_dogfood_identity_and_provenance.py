"""Adversarial regression tests for UTAVO v1.3.0 executable identity, closed-window lifecycle transitions, and WebView2 screenshot provenance."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict

import pytest
from PIL import Image

from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.models import (
    DOGFOOD_SCHEMA_VERSION,
    DogfoodScenario,
    DogfoodStep,
    DogfoodVerdict,
    ProviderIdentity,
    ScenarioApproval,
    StepResult,
    InteractionAuthorityLevel,
    compute_approval_binding,
    compute_target_fingerprint,
    validate_scenario_dict,
)
from utavo.dogfood.orchestrator import DogfoodOrchestrator
from utavo.dogfood.recorder import FlightRecorder
from utavo.dogfood.safety import evaluate_scenario_safety, sha256_file


def _make_fake_exe(tmp_path: Path, name: str = "target_app.exe", content: bytes = b"MZ-FAKE-TARGET-V1") -> tuple[Path, str]:
    p = tmp_path / name
    p.write_bytes(content)
    return p, hashlib.sha256(content).hexdigest()


def _make_valid_png(path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    img = Image.new("RGB", (64, 64), (30, 30, 30))
    for x in range(0, 64, 2):
        for y in range(0, 64, 2):
            img.putpixel((x, y), ((x * 4) % 255, (y * 4) % 255, 180))
    img.save(path, "PNG")
    return sha256_file(path) or ""


def _base_scenario(
    exe_path: str | None,
    exe_sha: str | None,
    *,
    session_mode: str = "qualification",
    provider: str = "cli",
    require_screenshots: bool = False,
    required_screenshot_scope: str = "target_window",
) -> Dict[str, Any]:
    target: Dict[str, Any] = {
        "kind": "cli_application" if provider == "cli" else "desktop_application",
        "product": "TargetApp",
    }
    if exe_path is not None:
        target["executable"] = exe_path
    if exe_sha is not None:
        target["executable_sha256"] = exe_sha
    assertions = (
        [{"id": "a1", "type": "no_residual_owned_session", "meaningful": True}]
        if session_mode == "qualification"
        else []
    )
    return {
        "schema_version": DOGFOOD_SCHEMA_VERSION,
        "id": "ID-ADV-01",
        "name": "Executable Identity Adversarial Test",
        "target": target,
        "execution": {"provider": provider, "session_mode": session_mode},
        "scope": {"authority_level": "READ_ONLY"},
        "evidence": {
            "recording_level": "detailed",
            "require_screenshots": require_screenshots,
            "required_screenshot_scope": required_screenshot_scope,
        },
        "steps": [{"id": "s1", "action": "sleep", "params": {"seconds": 0.01}}],
        "assertions": assertions,
    }


def _write_minimal_bundle(
    ev_dir: Path,
    sc_dict: Dict[str, Any],
    run_meta_overrides: Dict[str, Any] | None = None,
    *,
    verdict: str = "PASSED",
    launch_obs: Dict[str, Any] | None = None,
    screenshots: list[Dict[str, Any]] | None = None,
    step_files: Dict[str, Dict[str, Any]] | None = None,
) -> None:
    ev_dir.mkdir(parents=True, exist_ok=True)
    (ev_dir / "scenario.json").write_text(json.dumps(sc_dict, indent=2), encoding="utf-8")
    target = sc_dict.get("target") or {}
    meta: Dict[str, Any] = {
        "run_id": "dfrun-test",
        "scenario_id": sc_dict["id"],
        "session_mode": sc_dict["execution"]["session_mode"],
        "recording_level": sc_dict.get("evidence", {}).get("recording_level", "detailed"),
        "target_executable": target.get("executable"),
        "target_executable_sha256": target.get("executable_sha256"),
        "expected_executable_sha256": target.get("executable_sha256"),
        "actual_executable_sha256": target.get("executable_sha256"),
        "provider_identity": {"provider": sc_dict["execution"]["provider"]},
        "verdict": verdict,
        "step_count": 1 if (launch_obs or step_files) else 0,
    }
    if run_meta_overrides:
        for k, v in run_meta_overrides.items():
            if v is None:
                meta.pop(k, None)
            else:
                meta[k] = v
    (ev_dir / "run_metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (ev_dir / "timeline.jsonl").write_text(
        json.dumps({"event_id": "ev-1", "seq": 1, "event_type": "RUN_STARTED"}) + "\n"
        + json.dumps({"event_id": "ev-2", "seq": 2, "event_type": "RUN_COMPLETED", "details": {"verdict": verdict}}) + "\n",
        encoding="utf-8",
    )
    (ev_dir / "assertions.json").write_text(
        json.dumps([{"id": "a1", "meaningful": True, "verdict": "PASSED"}]),
        encoding="utf-8",
    )
    (ev_dir / "process_observations.json").write_text("[]", encoding="utf-8")
    (ev_dir / "cleanup_receipt.json").write_text(json.dumps({"succeeded": True, "residual_pids": []}), encoding="utf-8")
    (ev_dir / "report.md").write_text("# report\n", encoding="utf-8")

    if launch_obs is not None:
        sdir = ev_dir / "steps" / "001-launch"
        sdir.mkdir(parents=True, exist_ok=True)
        (sdir / "action.json").write_text(
            json.dumps({"intended_action": "launch_application", "verdict": "PASSED", "observed_response": launch_obs}),
            encoding="utf-8",
        )
        (sdir / "state_diff.json").write_text(json.dumps({"classification": "changed", "changed_count": 1}), encoding="utf-8")

    if step_files:
        for sname, files_map in step_files.items():
            sdir = ev_dir / "steps" / sname
            sdir.mkdir(parents=True, exist_ok=True)
            for fname, content in files_map.items():
                (sdir / fname).write_text(json.dumps(content, indent=2), encoding="utf-8")

    if screenshots is not None:
        (ev_dir / "screenshot_provenance.json").write_text(json.dumps(screenshots, indent=2), encoding="utf-8")


# --- PHASE 3: EXECUTABLE IDENTITY ADVERSARIAL CASES A through Q ---

def test_case_A_correct_pinned_executable_hash(tmp_path: Path):
    exe, sha = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), sha)
    sc, val = validate_scenario_dict(sc_dict)
    assert val.valid and sc is not None
    prov_fp = "prov-fp-1"
    approval = ScenarioApproval(
        approval_id="apr-1",
        scenario_id=sc.id,
        scenario_hash=sc.compute_hash(),
        target_fingerprint=compute_target_fingerprint(sc.target),
        provider_fingerprint=prov_fp,
        authority_level=sc.scope.authority_level,
        approved_by="tester",
        approval_binding=compute_approval_binding(sc, prov_fp),
    )
    safety = evaluate_scenario_safety(sc, approval=approval, provider_fingerprint=prov_fp, disposable_root=tmp_path)
    assert safety.allowed, safety.violations
    ev_dir = tmp_path / "ev_A"
    _write_minimal_bundle(ev_dir, sc_dict)
    audit = audit_run_evidence(ev_dir)
    assert audit["status"] == "COMPLETE"
    assert audit["error_count"] == 0


def test_case_B_incorrect_pinned_executable_hash(tmp_path: Path):
    exe, _ = _make_fake_exe(tmp_path)
    wrong_sha = "f" * 64
    sc_dict = _base_scenario(str(exe), wrong_sha)
    sc, val = validate_scenario_dict(sc_dict)
    assert val.valid and sc is not None
    prov_fp = "prov-fp-1"
    approval = ScenarioApproval(
        approval_id="apr-1",
        scenario_id=sc.id,
        scenario_hash=sc.compute_hash(),
        target_fingerprint=compute_target_fingerprint(sc.target),
        provider_fingerprint=prov_fp,
        authority_level=sc.scope.authority_level,
        approved_by="tester",
        approval_binding=compute_approval_binding(sc, prov_fp),
    )
    safety = evaluate_scenario_safety(sc, approval=approval, provider_fingerprint=prov_fp, disposable_root=tmp_path)
    assert not safety.allowed
    assert any("identity mismatch before launch" in v.lower() for v in safety.violations)


def test_case_C_missing_pinned_hash_in_qualification_mode(tmp_path: Path):
    exe, _ = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), None, session_mode="qualification")
    sc, val = validate_scenario_dict(sc_dict)
    assert not val.valid and sc is None
    assert any(i.code == "missing_pinned_executable_sha256" for i in val.issues)


def test_case_D_missing_pinned_hash_in_observation_only_mode(tmp_path: Path):
    exe, _ = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), None, session_mode="observation_only")
    sc, val = validate_scenario_dict(sc_dict)
    assert val.valid and sc is not None
    ev_dir = tmp_path / "ev_D"
    _write_minimal_bundle(ev_dir, sc_dict, verdict="OBSERVED")
    audit = audit_run_evidence(ev_dir)
    assert audit["checks"]["target_identity"] == "OBSERVATION_UNPINNED"
    assert audit["status"] == "COMPLETE"


def test_case_E_malformed_hash(tmp_path: Path):
    exe, _ = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), "not-a-valid-sha256")
    sc, val = validate_scenario_dict(sc_dict)
    assert not val.valid and sc is None
    assert any(i.code == "invalid_executable_sha256" for i in val.issues)


def test_case_F_and_G_executable_changed_after_approval_and_before_launch(tmp_path: Path):
    exe, sha_v1 = _make_fake_exe(tmp_path, content=b"V1-BINARY")
    sc_dict = _base_scenario(str(exe), sha_v1)
    sc, val = validate_scenario_dict(sc_dict)
    assert val.valid and sc is not None
    prov_fp = "prov-fp-1"
    approval = ScenarioApproval(
        approval_id="apr-1",
        scenario_id=sc.id,
        scenario_hash=sc.compute_hash(),
        target_fingerprint=compute_target_fingerprint(sc.target),
        provider_fingerprint=prov_fp,
        authority_level=sc.scope.authority_level,
        approved_by="tester",
        approval_binding=compute_approval_binding(sc, prov_fp),
    )
    # Mutate binary after approval, before launch
    exe.write_bytes(b"V2-TAMPERED-BINARY")
    safety = evaluate_scenario_safety(sc, approval=approval, provider_fingerprint=prov_fp, disposable_root=tmp_path)
    assert not safety.allowed
    assert any("identity mismatch before launch" in v.lower() for v in safety.violations)


def test_case_H_recorded_executable_hash_changed_in_archived_evidence(tmp_path: Path):
    exe, sha = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), sha)
    ev_dir = tmp_path / "ev_H"
    _write_minimal_bundle(
        ev_dir,
        sc_dict,
        run_meta_overrides={
            "target_executable_sha256": "b" * 64,
            "actual_executable_sha256": "b" * 64,
        },
    )
    audit = audit_run_evidence(ev_dir)
    assert audit["status"] == "INVALID"
    codes = {i["code"] for i in audit["issues"]}
    assert "target_identity_mismatch" in codes
    assert "false_green_identity_mismatch" in codes


def test_case_I_expected_identity_removed_from_archived_evidence(tmp_path: Path):
    exe, sha = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), sha)
    del sc_dict["target"]["executable_sha256"]
    ev_dir = tmp_path / "ev_I"
    _write_minimal_bundle(
        ev_dir,
        sc_dict,
        run_meta_overrides={"expected_executable_sha256": None, "target_executable_sha256": sha, "actual_executable_sha256": sha},
    )
    audit = audit_run_evidence(ev_dir)
    assert audit["status"] != "COMPLETE"
    assert any(i["code"] == "missing_expected_executable_identity" for i in audit["issues"])


def test_case_J_actual_identity_removed_from_archived_evidence(tmp_path: Path):
    exe, sha = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), sha)
    ev_dir = tmp_path / "ev_J"
    _write_minimal_bundle(
        ev_dir,
        sc_dict,
        run_meta_overrides={"target_executable_sha256": None, "actual_executable_sha256": None},
    )
    audit = audit_run_evidence(ev_dir)
    assert audit["status"] != "COMPLETE"
    assert any(i["code"] == "missing_actual_executable_identity" for i in audit["issues"])


def test_case_K_conflicting_legacy_and_canonical_identity_fields(tmp_path: Path):
    exe, sha = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), sha)
    ev_dir = tmp_path / "ev_K"
    _write_minimal_bundle(
        ev_dir,
        sc_dict,
        run_meta_overrides={
            "actual_executable_sha256": sha,
            "target_executable_sha256": "c" * 64,
        },
    )
    audit = audit_run_evidence(ev_dir)
    assert audit["status"] == "INVALID"
    assert any(i["code"] == "conflicting_executable_identity" for i in audit["issues"])


def test_case_L_correct_legacy_evidence_field_reconciliation(tmp_path: Path):
    exe, sha = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), sha)
    ev_dir = tmp_path / "ev_L"
    _write_minimal_bundle(
        ev_dir,
        sc_dict,
        run_meta_overrides={
            "actual_executable_sha256": None,
            "expected_executable_sha256": None,
            "target_executable_sha256": sha,
        },
    )
    audit = audit_run_evidence(ev_dir)
    assert audit["status"] == "COMPLETE"
    assert audit["checks"]["target_identity"] == "COMPLETE"


def test_case_M_evidence_substituted_from_different_executable(tmp_path: Path):
    exe, sha = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), sha)
    ev_dir = tmp_path / "ev_M"
    _write_minimal_bundle(
        ev_dir,
        sc_dict,
        launch_obs={"pid": 1234, "executable_path": "C:/other/imp.exe", "executable_sha256": "d" * 64},
    )
    audit = audit_run_evidence(ev_dir)
    assert audit["status"] == "INVALID"
    assert any(i["code"] == "target_identity_mismatch" for i in audit["issues"])


def test_case_N_launcher_differs_without_valid_child_relationship(tmp_path: Path):
    exe, sha = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), sha)
    ev_dir = tmp_path / "ev_N"
    _write_minimal_bundle(
        ev_dir,
        sc_dict,
        run_meta_overrides={
            "actual_executable_sha256": "e" * 64,
            "target_executable_sha256": "e" * 64,
            "executable_identity": {
                "expected_executable": str(exe),
                "expected_sha256": sha,
                "actual_sha256": "e" * 64,
                "launcher_sha256": "9" * 64,
                "child_pids": [],
            },
        },
    )
    audit = audit_run_evidence(ev_dir)
    assert audit["status"] == "INVALID"
    assert any(i["code"] == "target_identity_mismatch" for i in audit["issues"])


def test_case_O_valid_launcher_child_process_relationship(tmp_path: Path):
    exe, sha = _make_fake_exe(tmp_path)
    child_sha = "1" * 64
    sc_dict = _base_scenario(str(exe), sha)
    ev_dir = tmp_path / "ev_O"
    _write_minimal_bundle(
        ev_dir,
        sc_dict,
        run_meta_overrides={
            "actual_executable_sha256": child_sha,
            "target_executable_sha256": child_sha,
            "executable_identity": {
                "expected_executable": str(exe),
                "expected_sha256": sha,
                "actual_sha256": child_sha,
                "launcher_executable": str(exe),
                "launcher_sha256": sha,
                "launcher_pid": 100,
                "launched_pid": 200,
                "child_pids": [200],
                "pinned": True,
            },
        },
        launch_obs={
            "pid": 200,
            "executable_sha256": child_sha,
            "launcher_pid": 100,
            "launcher_executable_sha256": sha,
            "child_pids": [200],
        },
    )
    audit = audit_run_evidence(ev_dir)
    assert audit["status"] == "COMPLETE", audit["issues"]
    assert audit["checks"]["target_identity"] == "COMPLETE"


def test_case_P_scenario_executable_identity_changed_after_approval(tmp_path: Path):
    exe, sha1 = _make_fake_exe(tmp_path, content=b"BIN-1")
    sc1_dict = _base_scenario(str(exe), sha1)
    sc1, _ = validate_scenario_dict(sc1_dict)
    assert sc1 is not None
    prov_fp = "prov-fp-1"
    approval = ScenarioApproval(
        approval_id="apr-1",
        scenario_id=sc1.id,
        scenario_hash=sc1.compute_hash(),
        target_fingerprint=compute_target_fingerprint(sc1.target),
        provider_fingerprint=prov_fp,
        authority_level=sc1.scope.authority_level,
        approved_by="tester",
        approval_binding=compute_approval_binding(sc1, prov_fp),
    )
    exe.write_bytes(b"BIN-2")
    sha2 = sha256_file(exe)
    sc2_dict = _base_scenario(str(exe), sha2)
    sc2, _ = validate_scenario_dict(sc2_dict)
    assert sc2 is not None
    safety = evaluate_scenario_safety(sc2, approval=approval, provider_fingerprint=prov_fp, disposable_root=tmp_path)
    assert not safety.allowed
    assert any("stale approval" in v.lower() for v in safety.violations)


def test_case_Q_run_incorrectly_marked_passed_despite_identity_mismatch(tmp_path: Path):
    exe, sha = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), sha)
    ev_dir = tmp_path / "ev_Q"
    _write_minimal_bundle(
        ev_dir,
        sc_dict,
        verdict="PASSED",
        run_meta_overrides={"actual_executable_sha256": "a" * 64, "target_executable_sha256": "a" * 64},
    )
    audit = audit_run_evidence(ev_dir)
    assert audit["status"] == "INVALID"
    assert any(i["code"] == "false_green_identity_mismatch" for i in audit["issues"])


# --- PHASE 4: EVIDENCE WARNINGS & CLOSED-WINDOW LIFECYCLE TRANSITION ---

def test_phase4_expected_clean_closure_zero_warnings(tmp_path: Path):
    exe, sha = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), sha, provider="desktop")
    sc, val = validate_scenario_dict(sc_dict)
    assert val.valid and sc is not None
    ev_dir = tmp_path / "ev_close_ok"
    rec = FlightRecorder(ev_dir, sc, "dfrun-close", ProviderIdentity(interaction_provider="desktop", desktop_backend="uia"))
    step = DogfoodStep(id="close-app", action="close_application")
    sr = StepResult(step_id="close-app", action="close_application", verdict=DogfoodVerdict.PASSED, observation={"owned_pids_terminated": [999], "residual_pids": []})
    diff = rec.record_close_transition(1, step, {"window_title": "WorkCtl", "bound_pid": 999}, sr)
    assert diff["classification"] == "expected_terminal_closure"
    assert not (ev_dir / "steps" / "001-close-app" / "state_after.json").exists()
    _write_minimal_bundle(
        ev_dir,
        sc_dict,
        screenshots=[],
        step_files={
            "001-close-app": {
                "action.json": {"intended_action": "close_application", "verdict": "PASSED", "observed_response": {"residual_pids": []}},
                "state_diff.json": diff,
            }
        },
    )
    audit = audit_run_evidence(ev_dir)
    assert audit["status"] == "COMPLETE", audit["issues"]
    assert audit["warning_count"] == 0


def test_phase4_unexpected_disappearance_and_missing_state_warnings(tmp_path: Path):
    exe, sha = _make_fake_exe(tmp_path)
    sc_dict = _base_scenario(str(exe), sha, provider="desktop")
    # 1. Missing state_diff on legacy GUI step -> COMPLETE_WITH_WARNINGS
    ev_warn = tmp_path / "ev_warn"
    _write_minimal_bundle(
        ev_warn,
        sc_dict,
        screenshots=[],
        step_files={"001-click": {"action.json": {"intended_action": "click", "verdict": "PASSED", "input_dispatch_provenance": {"provenance_status": "VERIFIED", "authorized_target": {"pid": 100, "hwnd": 200, "creation_time": 1700000000.0}, "actual_dispatch_target": {"pid": 100, "hwnd": 200, "creation_time": 1700000000.0}, "dispatch_timestamp_utc": "2026-12-20T00:00:01+00:00", "completion_timestamp_utc": "2026-12-20T00:00:02+00:00"}}}},
    )
    a_warn = audit_run_evidence(ev_warn)
    assert a_warn["status"] == "COMPLETE_WITH_WARNINGS"
    assert a_warn["warning_count"] == 1

    # 2. Unexpected window disappearance on ordinary GUI step -> INVALID
    ev_crash = tmp_path / "ev_crash"
    _write_minimal_bundle(
        ev_crash,
        sc_dict,
        screenshots=[],
        step_files={
            "001-click": {
                "action.json": {"intended_action": "click", "verdict": "PASSED"},
                "state_diff.json": {"classification": "unexpected_target_disappearance", "changed_count": 1},
            }
        },
    )
    a_crash = audit_run_evidence(ev_crash)
    assert a_crash["status"] == "INVALID"
    assert any(i["code"] == "unexpected_target_disappearance" for i in a_crash["issues"])


# --- PHASE 5: WEBVIEW2 SCREENSHOT PROVENANCE ---

def test_phase5_webview2_scope_cannot_bypass_full_window_requirement(tmp_path: Path):
    exe, sha = _make_fake_exe(tmp_path, name="ulvo-desktop.exe")
    sc_dict = _base_scenario(
        str(exe),
        sha,
        provider="desktop",
        require_screenshots=True,
        required_screenshot_scope="target_window",
    )
    ev_dir = tmp_path / "ev_wv2_bypass"
    shot_path = ev_dir / "screenshots" / "content.png"
    shot_sha = _make_valid_png(shot_path)
    _write_minimal_bundle(
        ev_dir,
        sc_dict,
        screenshots=[{
            "file_path": str(shot_path),
            "sha256": shot_sha,
            "validity_status": "valid",
            "capture_scope": "webview2_content",
            "process_executable": str(exe),
        }],
    )
    audit = audit_run_evidence(ev_dir)
    assert audit["status"] == "INVALID"
    assert any(i["code"] == "missing_required_screenshot_scope" for i in audit["issues"])

    # Now explicitly request webview2_content scope -> COMPLETE
    sc_dict_wv2 = _base_scenario(
        str(exe),
        sha,
        provider="desktop",
        require_screenshots=True,
        required_screenshot_scope="webview2_content",
    )
    ev_dir2 = tmp_path / "ev_wv2_ok"
    shot_path2 = ev_dir2 / "screenshots" / "content.png"
    shot_sha2 = _make_valid_png(shot_path2)
    _write_minimal_bundle(
        ev_dir2,
        sc_dict_wv2,
        screenshots=[{
            "file_path": str(shot_path2),
            "sha256": shot_sha2,
            "validity_status": "valid",
            "capture_scope": "webview2_content",
            "process_executable": str(exe),
        }],
    )
    audit2 = audit_run_evidence(ev_dir2)
    assert audit2["status"] == "COMPLETE", audit2["issues"]

    # Unrelated / substituted screenshot executable -> INVALID
    ev_dir3 = tmp_path / "ev_wv2_sub"
    shot_path3 = ev_dir3 / "screenshots" / "other.png"
    shot_sha3 = _make_valid_png(shot_path3)
    _write_minimal_bundle(
        ev_dir3,
        sc_dict_wv2,
        screenshots=[{
            "file_path": str(shot_path3),
            "sha256": shot_sha3,
            "validity_status": "valid",
            "capture_scope": "webview2_content",
            "process_executable": "C:/Windows/notepad.exe",
        }],
    )
    audit3 = audit_run_evidence(ev_dir3)
    assert audit3["status"] == "INVALID"
    assert any(i["code"] == "screenshot_target_mismatch" for i in audit3["issues"])
