"""Round-5 Visual Evidence Integrity (R5-03) and Crash Attribution (R5-05) negative controls."""

from __future__ import annotations

import hashlib
import json
import struct
import zlib
from pathlib import Path
from typing import Any, Dict, List

import pytest

from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.models import (
    AssertionResult,
    CleanupReceipt,
    CleanupState,
    DogfoodRun,
    DogfoodScenario,
    DogfoodVerdict,
    DogfoodEvidencePolicy,
    DogfoodExecutionConfig,
    ProviderIdentity,
    RunLifecycleState,
    ScreenshotProvenance,
    StepResult,
    DogfoodTarget,
    utc_now_iso,
)
from utavo.dogfood.recorder import FlightRecorder
from utavo.dogfood.verdicts import DimensionVerdict, compute_four_dimension_verdict


def _make_png(path: Path, width: int = 32, height: int = 32, solid: bool = False, seed: int = 1) -> str:
    """Create a valid minimal RGB PNG (either non-uniform or uniform solid color) and return its SHA-256."""
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        for x in range(width):
            if solid:
                raw.extend((12, 12, 12))
            else:
                raw.extend(((x * 7 + seed * 13) % 256, (y * 11 + seed * 5) % 256, ((x + y + seed) * 17) % 256))

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack("!I", len(data)) + ctype + data + struct.pack("!I", crc)

    ihdr = struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(bytes(raw))) + _chunk(b"IEND", b"")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(png)
    return hashlib.sha256(png).hexdigest()


def _build_minimal_bundle(
    base_dir: Path,
    *,
    run_id: str = "run-r5-001",
    verdict: str = "PASSED",
    target_exe: str = "C:/Apps/TargetApp.exe",
    expected_sha256: str | None = None,
    screenshots: List[Dict[str, Any]] | None = None,
    require_screenshots: bool = True,
    crash_events: List[Dict[str, Any]] | None = None,
) -> Path:
    ev = base_dir / run_id
    (ev / "screenshots").mkdir(parents=True, exist_ok=True)
    (ev / "steps" / "001_step1").mkdir(parents=True, exist_ok=True)
    (ev / "run_metadata.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "scenario_id": "scen-r5",
                "verdict": verdict,
                "provider": "desktop",
                "session_mode": "qualification",
                "recording_level": "standard",
                "target_executable": target_exe,
                "executable_sha256": expected_sha256 or ("a" * 64),
            }
        ),
        encoding="utf-8",
    )
    (ev / "scenario.json").write_text(
        json.dumps(
            {
                "id": "scen-r5",
                "target": {"executable": target_exe, "executable_sha256": expected_sha256},
                "evidence": {"require_screenshots": require_screenshots, "required_screenshot_scope": "target_window"},
            }
        ),
        encoding="utf-8",
    )
    (ev / "timeline.jsonl").write_text(
        json.dumps({"seq": 1, "event_id": "ev-1", "event_type": "RUN_STARTED", "timestamp_utc": utc_now_iso()}) + "\n" + json.dumps({"seq": 2, "event_id": "ev-2", "event_type": "RUN_COMPLETED", "timestamp_utc": utc_now_iso()}) + "\n",
        encoding="utf-8",
    )
    (ev / "steps" / "001_step1" / "action.json").write_text(
        json.dumps({"step_id": "step1", "intended_action": "click", "verdict": "PASSED", "input_dispatch_provenance": {"provenance_status": "VERIFIED", "authorized_target": {"pid": 100, "hwnd": 200, "creation_time": 1700000000.0}, "actual_dispatch_target": {"pid": 100, "hwnd": 200, "creation_time": 1700000000.0}, "dispatch_timestamp_utc": "2026-12-20T00:00:01+00:00", "completion_timestamp_utc": "2026-12-20T00:00:02+00:00"}}),
        encoding="utf-8",
    )
    (ev / "assertions.json").write_text(
        json.dumps([{"assertion_id": "a1", "type": "custom", "meaningful": True, "verdict": "PASSED"}]),
        encoding="utf-8",
    )
    (ev / "process_observations.json").write_text(json.dumps([{"label": "after_cleanup", "processes": []}]), encoding="utf-8")
    (ev / "report.md").write_text("# Report\n", encoding="utf-8")
    (ev / "cleanup_receipt.json").write_text(
        json.dumps({"attempted": True, "succeeded": True, "residual_pids": [], "residual_paths": []}),
        encoding="utf-8",
    )
    if screenshots is not None:
        (ev / "screenshot_provenance.json").write_text(json.dumps(screenshots), encoding="utf-8")
    if crash_events is not None:
        (ev / "crash_events.json").write_text(json.dumps(crash_events), encoding="utf-8")
    return ev


def _shot_entry(path: Path, sha: str, **overrides: Any) -> Dict[str, Any]:
    base = {
        "artifact_id": "screenshot:step1",
        "run_id": "run-r5-001",
        "scenario_id": "scen-r5",
        "step_id": "step1",
        "timestamp": utc_now_iso(),
        "pid": 4242,
        "owner_pid": 4242,
        "hwnd": 123456,
        "process_executable": "C:/Apps/TargetApp.exe",
        "target_executable_sha256": "a" * 64,
        "window_bounds": {"left": 0, "top": 0, "right": 800, "bottom": 600, "width": 800, "height": 600},
        "client_bounds": {"left": 0, "top": 0, "right": 784, "bottom": 561, "width": 784, "height": 561},
        "dpi_scale": 1.25,
        "occlusion_state": "unoccluded",
        "capture_method": "win32_print_window",
        "capture_scope": "target_window",
        "capture_stage": "explicit",
        "validity_status": "valid",
        "width": 32,
        "height": 32,
        "success": True,
        "file_path": str(path),
        "size_bytes": path.stat().st_size if path.is_file() else 0,
        "sha256": sha,
    }
    base.update(overrides)
    return base


def test_r5_valid_target_bound_screenshot_passes_audit(tmp_path: Path) -> None:
    ev = tmp_path / "run-r5-001"
    shot = ev / "screenshots" / "s1.png"
    sha = _make_png(shot)
    _build_minimal_bundle(tmp_path, expected_sha256="a" * 64, screenshots=[_shot_entry(shot, sha)])
    rep = audit_run_evidence(ev)
    assert rep["complete"] is True, rep["issues"]


def test_r5_negative_control_occluded_desktop_crop_rejected(tmp_path: Path) -> None:
    ev = tmp_path / "run-r5-001"
    shot = ev / "screenshots" / "occ.png"
    sha = _make_png(shot)
    _build_minimal_bundle(
        tmp_path,
        screenshots=[_shot_entry(shot, sha, capture_method="desktop_screen_crop", occlusion_state="occluded")],
    )
    rep = audit_run_evidence(ev)
    assert rep["complete"] is False
    assert any(i["code"] == "screenshot_occluded" for i in rep["issues"])


def test_r5_negative_control_recorder_marks_occluded_desktop_crop_invalid(tmp_path: Path) -> None:
    scen = DogfoodScenario(
        id="scen-rec",
        name="rec",
        target=DogfoodTarget(product="TargetApp", executable="C:/Apps/TargetApp.exe"),
        execution=DogfoodExecutionConfig(provider="desktop"),
        evidence=DogfoodEvidencePolicy(require_screenshots=True),
    )
    rec = FlightRecorder(tmp_path / "ev", scen, "run-rec-1", ProviderIdentity(interaction_provider="desktop", backend="windows_uia"))
    shot = tmp_path / "raw.png"
    sha = _make_png(shot)
    prov = rec.register_screenshot(
        1,
        "s1",
        "act-1",
        "explicit",
        {
            "file_path": str(shot),
            "sha256": sha,
            "capture_method": "pil_imagegrab",
            "capture_scope": "target_window",
            "occlusion_state": "partially_occluded",
            "success": True,
        },
    )
    assert prov.validity_status == "occluded"
    assert prov.success is False


def test_r5_negative_control_wrong_scope_rejected(tmp_path: Path) -> None:
    ev = tmp_path / "run-r5-001"
    shot = ev / "screenshots" / "desk.png"
    sha = _make_png(shot)
    _build_minimal_bundle(tmp_path, screenshots=[_shot_entry(shot, sha, capture_scope="full_desktop")])
    rep = audit_run_evidence(ev)
    assert rep["complete"] is False
    assert any(i["code"] == "invalid_screenshot_scope" for i in rep["issues"])


def test_r5_negative_control_wrong_target_executable_rejected(tmp_path: Path) -> None:
    ev = tmp_path / "run-r5-001"
    shot = ev / "screenshots" / "wrong.png"
    sha = _make_png(shot)
    _build_minimal_bundle(tmp_path, screenshots=[_shot_entry(shot, sha, process_executable="C:/Windows/notepad.exe")])
    rep = audit_run_evidence(ev)
    assert rep["complete"] is False
    assert any(i["code"] == "screenshot_target_mismatch" for i in rep["issues"])


def test_r5_negative_control_executable_sha256_mismatch_rejected(tmp_path: Path) -> None:
    ev = tmp_path / "run-r5-001"
    shot = ev / "screenshots" / "sha.png"
    sha = _make_png(shot)
    _build_minimal_bundle(
        tmp_path,
        expected_sha256="a" * 64,
        screenshots=[_shot_entry(shot, sha, target_executable_sha256="b" * 64)],
    )
    rep = audit_run_evidence(ev)
    assert rep["complete"] is False
    assert any(i["code"] == "screenshot_executable_sha256_mismatch" for i in rep["issues"])


def test_r5_negative_control_unrelated_run_id_rejected(tmp_path: Path) -> None:
    ev = tmp_path / "run-r5-001"
    shot = ev / "screenshots" / "other.png"
    sha = _make_png(shot)
    _build_minimal_bundle(tmp_path, screenshots=[_shot_entry(shot, sha, run_id="run-OTHER-999")])
    rep = audit_run_evidence(ev)
    assert rep["complete"] is False
    assert any(i["code"] == "screenshot_run_id_mismatch" for i in rep["issues"])


def test_r5_negative_control_stale_reuse_across_steps_rejected(tmp_path: Path) -> None:
    ev = tmp_path / "run-r5-001"
    shot1 = ev / "screenshots" / "s1.png"
    shot2 = ev / "screenshots" / "s2.png"
    sha = _make_png(shot1, seed=7)
    shot2.write_bytes(shot1.read_bytes())
    _build_minimal_bundle(
        tmp_path,
        screenshots=[
            _shot_entry(shot1, sha, step_id="step1", deduplicated_from=None),
            _shot_entry(shot2, sha, step_id="step2", deduplicated_from=None),
        ],
    )
    rep = audit_run_evidence(ev)
    assert rep["complete"] is False
    assert any(i["code"] == "screenshot_stale_reuse" for i in rep["issues"])


def test_r5_negative_control_blank_solid_png_rejected(tmp_path: Path) -> None:
    ev = tmp_path / "run-r5-001"
    shot = ev / "screenshots" / "blank.png"
    sha = _make_png(shot, solid=True)
    _build_minimal_bundle(tmp_path, screenshots=[_shot_entry(shot, sha)])
    rep = audit_run_evidence(ev)
    assert rep["complete"] is False
    assert any(i["code"].startswith("screenshot_png_") for i in rep["issues"])


def test_r5_negative_control_corrupt_png_rejected(tmp_path: Path) -> None:
    ev = tmp_path / "run-r5-001"
    shot = ev / "screenshots" / "corrupt.png"
    shot.parent.mkdir(parents=True, exist_ok=True)
    shot.write_bytes(b"NOT_A_PNG_AT_ALL")
    sha = hashlib.sha256(shot.read_bytes()).hexdigest()
    _build_minimal_bundle(tmp_path, screenshots=[_shot_entry(shot, sha)])
    rep = audit_run_evidence(ev)
    assert rep["complete"] is False
    assert any(i["code"].startswith("screenshot_png_") for i in rep["issues"])


def test_r5_negative_control_missing_screenshot_file_and_required_missing(tmp_path: Path) -> None:
    ev = tmp_path / "run-r5-001"
    missing = ev / "screenshots" / "gone.png"
    _build_minimal_bundle(tmp_path, screenshots=[_shot_entry(missing, "0" * 64, validity_status="failed")])
    rep = audit_run_evidence(ev)
    assert rep["complete"] is False
    codes = {i["code"] for i in rep["issues"]}
    assert "missing_screenshot_file" in codes
    assert "missing_required_screenshots" in codes


def test_r5_negative_control_crash_dialog_forces_fail_in_verdict_and_auditor(tmp_path: Path) -> None:
    # 1. Four-dimension verdict must fail behavior & overall when crash_events is non-empty
    run = DogfoodRun(
        run_id="run-crash-1",
        scenario_id="scen-crash",
        scenario_name="Crash control",
        scenario_hash="h1",
        target_product="TargetApp", provider_identity=ProviderIdentity(interaction_provider="desktop", backend="windows_uia"),
        verdict=DogfoodVerdict.PASSED,
        lifecycle_state=RunLifecycleState.COMPLETED,
        cleanup_state=CleanupState.CLEANUP_CONFIRMED,
        step_results=[StepResult(step_id="s1", action="click", verdict=DogfoodVerdict.PASSED)],
        assertion_results=[AssertionResult(assertion_id="a1", type="custom", channel="ui", meaningful=True, verdict=DogfoodVerdict.PASSED)],
        cleanup_receipt=CleanupReceipt(attempted=True, succeeded=True, cleanup_state=CleanupState.CLEANUP_CONFIRMED),
        crash_events=[
            {
                "kind": "owned_error_dialog",
                "pid": 9999,
                "hwnd": 77777,
                "class_name": "#32770",
                "title": "Unhandled exception in script",
                "dialog_text": "Failed to execute script 'entrypoint' due to unhandled exception: [Errno 22] Invalid argument",
            }
        ],
    )
    fdv = compute_four_dimension_verdict(run, session_mode="qualification")
    assert fdv.behavior == DimensionVerdict.VERIFIED_FAIL
    assert fdv.overall_qualification_status == DimensionVerdict.VERIFIED_FAIL

    # 2. Auditor must reject false-green PASSED bundle when crash_events.json is non-empty
    ev = tmp_path / "run-r5-001"
    shot = ev / "screenshots" / "ok.png"
    sha = _make_png(shot)
    _build_minimal_bundle(
        tmp_path,
        verdict="PASSED",
        screenshots=[_shot_entry(shot, sha)],
        crash_events=[{"kind": "unexpected_process_exit", "pid": 9999, "exit_code": -1}],
    )
    rep = audit_run_evidence(ev)
    assert rep["complete"] is False
    assert any(i["code"] == "false_green_with_crash_events" for i in rep["issues"])



def test_r5_auditor_accepts_verified_launcher_child_screenshot_sha_and_rejects_unrelated(tmp_path: Path) -> None:
    """Verified venv launcher -> child interpreter SHA-256 is accepted; unrelated binary SHA-256 still fails."""
    launcher_sha = "a" * 64
    child_sha = "b" * 64
    bogus_sha = "c" * 64
    img_p = tmp_path / "run-r5-lc" / "screenshots" / "s1.png"
    img_sha = _make_png(img_p)
    shot = _shot_entry(img_p, img_sha, run_id="run-r5-lc", target_executable_sha256=child_sha)
    ev_dir = _build_minimal_bundle(
        tmp_path,
        run_id="run-r5-lc",
        expected_sha256=launcher_sha,
        screenshots=[shot],
    )
    meta_p = ev_dir / "run_metadata.json"
    meta = json.loads(meta_p.read_text(encoding="utf-8"))
    meta["executable_identity"] = {
        "expected_sha256": launcher_sha,
        "actual_sha256": child_sha,
        "launcher_sha256": launcher_sha,
        "child_pids": [4242],
    }
    meta["actual_executable_sha256"] = child_sha
    meta_p.write_text(json.dumps(meta), encoding="utf-8")

    rep_ok = audit_run_evidence(ev_dir)
    codes_ok = {i["code"] for i in rep_ok["issues"]}
    assert "screenshot_executable_sha256_mismatch" not in codes_ok

    sp_p = ev_dir / "screenshot_provenance.json"
    sp = json.loads(sp_p.read_text(encoding="utf-8"))
    sp[0]["target_executable_sha256"] = bogus_sha
    sp_p.write_text(json.dumps(sp), encoding="utf-8")

    rep_bad = audit_run_evidence(ev_dir)
    codes_bad = {i["code"] for i in rep_bad["issues"]}
    assert "screenshot_executable_sha256_mismatch" in codes_bad
    assert rep_bad["complete"] is False
