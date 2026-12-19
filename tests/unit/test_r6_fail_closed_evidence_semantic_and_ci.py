"""Round-6 Fail-Closed Visual Evidence (R6-01), Semantic Qualification (R6-03),
Process Identity (R6-05), Crash Attribution (R6-06), and CI Gate (R6-10) controls."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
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
    DogfoodVerdict,
    ProviderIdentity,
    RunLifecycleState,
)
from utavo.dogfood.provenance import get_process_creation_time
from utavo.dogfood.verdicts import DimensionVerdict, compute_four_dimension_verdict
from utavo.dogfood.visual_obs import validate_screenshot_file


def _make_png_bytes(width: int = 32, height: int = 32, solid_rgb: tuple[int, int, int] | None = None) -> bytes:
    sig = bytes([137, 80, 78, 71, 13, 10, 26, 10])
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF)
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        for x in range(width):
            if solid_rgb is not None:
                raw.extend(solid_rgb)
            else:
                raw.extend(((x * 7 + y * 3) % 256, (x * 5 + y * 11) % 256, (x * 13 + y * 2) % 256))
    comp = zlib.compress(bytes(raw))
    idat = struct.pack(">I", len(comp)) + b"IDAT" + comp + struct.pack(">I", zlib.crc32(b"IDAT" + comp) & 0xFFFFFFFF)
    iend = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
    return sig + ihdr + idat + iend


def _make_corrupt_idat_png(path: Path, width: int = 640, height: int = 480) -> str:
    sig = bytes([137, 80, 78, 71, 13, 10, 26, 10])
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF)
    bad_idat = struct.pack(">I", 8) + b"IDAT" + bytes([0, 255, 0, 255]) + b"CORR" + struct.pack(">I", 0)
    data = sig + ihdr + bad_idat
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def _build_bundle(
    tmp_path: Path,
    *,
    run_id: str = "run-r6-001",
    verdict: str = "PASSED",
    require_screenshots: bool = True,
    assertions: List[Dict[str, Any]] | None = None,
    screenshots: List[Dict[str, Any]] | None = None,
    crash_events: List[Dict[str, Any]] | None = None,
) -> Path:
    ev = tmp_path / run_id
    (ev / "screenshots").mkdir(parents=True, exist_ok=True)
    (ev / "steps" / "001-step").mkdir(parents=True, exist_ok=True)
    (ev / "scenario.json").write_text(json.dumps({
        "id": "SC-R6",
        "name": "R6 Test",
        "target": {"kind": "desktop_application", "product": "app", "executable": "C:/Apps/App.exe", "executable_sha256": "a" * 64},
        "execution": {"provider": "windows_desktop", "session_mode": "qualification"},
        "evidence": {"recording_level": "standard", "require_screenshots": require_screenshots},
        "assertions": assertions if assertions is not None else [{"id": "a1", "type": "screenshot_valid"}],
        "steps": [{"id": "s1", "action": "launch_application"}],
    }), encoding="utf-8")
    (ev / "run_metadata.json").write_text(json.dumps({
        "run_id": run_id,
        "scenario_id": "SC-R6",
        "verdict": verdict,
        "session_mode": "qualification",
        "recording_level": "standard",
        "target_executable": "C:/Apps/App.exe",
        "target_executable_sha256": "a" * 64,
        "provider_identity": {"interaction_provider": "windows_desktop"},
        "cleanup_receipt": {"succeeded": True, "cleanup_state": "CLEANUP_CONFIRMED", "residual_pids": [], "residual_paths": []},
    }), encoding="utf-8")
    (ev / "timeline.jsonl").write_text(
        json.dumps({"event_id": "e1", "seq": 1, "event_type": "RUN_STARTED", "timestamp": "2026-12-19T00:00:00Z"}) + "\n" + json.dumps({"event_id": "e2", "seq": 2, "event_type": "RUN_COMPLETED", "timestamp": "2026-12-19T00:00:01Z"}) + "\n",
        encoding="utf-8",
    )
    (ev / "steps" / "001-step" / "action.json").write_text(json.dumps({"step_id": "s1", "action": "launch_application", "status": "ok"}), encoding="utf-8")
    (ev / "cleanup_receipt.json").write_text(json.dumps({"succeeded": True, "cleanup_state": "CLEANUP_CONFIRMED", "residual_pids": [], "residual_paths": []}), encoding="utf-8")
    (ev / "process_observations.json").write_text(json.dumps([{"pid": 1234, "executable": "C:/Apps/App.exe", "executable_sha256": "a" * 64}]), encoding="utf-8")
    (ev / "report.md").write_text("# R6 Test Report\n", encoding="utf-8")
    (ev / "action_journal.json").write_text("[]", encoding="utf-8")
    (ev / "assertions.json").write_text(json.dumps([{"assertion_id": "a1", "verdict": "PASSED", "meaningful": True}]), encoding="utf-8")
    (ev / "screenshot_provenance.json").write_text(json.dumps(screenshots or []), encoding="utf-8")
    if crash_events is not None:
        (ev / "crash_events.json").write_text(json.dumps(crash_events), encoding="utf-8")
    return ev


def test_r6_01_missing_decoder_never_claims_valid_on_corrupt_or_valid_png(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import utavo.dogfood.visual_obs as vobs
    corrupt_p = tmp_path / "corrupt.png"
    _make_corrupt_idat_png(corrupt_p)
    good_p = tmp_path / "good.png"
    good_p.write_bytes(_make_png_bytes(40, 30))

    monkeypatch.setattr(vobs, "Image", None)
    monkeypatch.setattr(vobs, "ImageStat", None)

    r_corrupt = validate_screenshot_file(corrupt_p)
    assert r_corrupt["status"] == "decoder_unavailable"
    assert r_corrupt["valid"] is False
    assert r_corrupt["pixel_decoded"] is False
    assert r_corrupt["decoder_available"] is False
    assert r_corrupt["reason_code"] == "VISUAL_DECODER_UNAVAILABLE"

    r_good = validate_screenshot_file(good_p)
    assert r_good["status"] == "decoder_unavailable"
    assert r_good["valid"] is False
    assert r_good["header_valid"] is True
    assert r_good["pixel_decoded"] is False


def test_r6_01_auditor_mandatory_vs_optional_screenshot_without_decoder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import utavo.dogfood.visual_obs as vobs
    shot_p = tmp_path / "s1.png"
    data = _make_png_bytes(64, 48)
    shot_p.write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    shot_meta = {
        "artifact_id": "s1", "run_id": "run-r6-mand", "step_id": "s1", "pid": 1234, "owner_pid": 1234,
        "process_executable": "C:/Apps/App.exe", "process_creation_time": 1700000000.0,
        "capture_method": "win32_print_window", "capture_scope": "target_window",
        "width": 64, "height": 48, "validity_status": "valid", "file_path": str(shot_p), "sha256": sha,
    }
    ev_mand = _build_bundle(tmp_path, run_id="run-r6-mand", require_screenshots=True, screenshots=[shot_meta])
    shot_opt = dict(shot_meta, run_id="run-r6-opt")
    ev_opt = _build_bundle(tmp_path, run_id="run-r6-opt", require_screenshots=False, assertions=[{"id": "a1", "type": "exit_code"}], screenshots=[shot_opt])

    monkeypatch.setattr(vobs, "Image", None)
    monkeypatch.setattr(vobs, "ImageStat", None)

    rep_mand = audit_run_evidence(ev_mand)
    assert rep_mand["complete"] is False
    assert "screenshot_decoder_unavailable" in {i["code"] for i in rep_mand["issues"]}

    rep_opt = audit_run_evidence(ev_opt)
    assert rep_opt["complete"] is True
    assert rep_opt["status"] == "COMPLETE_WITH_WARNINGS"
    assert "screenshot_decoder_unavailable_optional" in {i["code"] for i in rep_opt["issues"]}


def test_r6_01_dimension_mismatch_and_missing_process_creation_time(tmp_path: Path) -> None:
    shot_p = tmp_path / "dim.png"
    data = _make_png_bytes(64, 48)
    shot_p.write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    shot_meta = {
        "artifact_id": "s1", "run_id": "run-r6-dim", "step_id": "s1", "pid": 1234, "owner_pid": 1234,
        "process_executable": "C:/Apps/App.exe", "process_creation_time": None,
        "capture_method": "win32_print_window", "capture_scope": "target_window",
        "width": 800, "height": 600, "validity_status": "valid", "file_path": str(shot_p), "sha256": sha,
    }
    ev = _build_bundle(tmp_path, run_id="run-r6-dim", require_screenshots=True, screenshots=[shot_meta])
    rep = audit_run_evidence(ev)
    codes = {i["code"] for i in rep["issues"]}
    assert "screenshot_dimensions_mismatch" in codes
    assert "screenshot_missing_process_creation_time" in codes
    assert rep["complete"] is False


def test_r6_03_semantic_qualification_scope_blocks_smoke_masquerading_as_operational() -> None:
    smoke_run = DogfoodRun(run_id="run-smoke", scenario_id="SC-WB", scenario_hash="a" * 16, target_product="demo",
        scenario_name="Workbench",
        verdict=DogfoodVerdict.PASSED,
        lifecycle_state=RunLifecycleState.COMPLETED,
        provider_identity=ProviderIdentity(interaction_provider="windows_desktop"),
        assertion_results=[
            AssertionResult(assertion_id="a1", type="screenshot_valid", channel="cli_output", verdict=DogfoodVerdict.PASSED, meaningful=True),
            AssertionResult(assertion_id="a2", type="no_residual_owned_session", channel="cli_output", verdict=DogfoodVerdict.PASSED, meaningful=True),
        ],
        cleanup_receipt=CleanupReceipt(attempted=True, succeeded=True, cleanup_state=CleanupState.CLEANUP_CONFIRMED),
    )
    fdv_op = compute_four_dimension_verdict(
        smoke_run,
        audit_report={"complete": True, "status": "COMPLETE"},
        session_mode="qualification",
        qualification_scope="operational",
        claimed_capabilities=["backend_connected", "doctor_healthy"],
    )
    assert fdv_op.behavior == DimensionVerdict.INCONCLUSIVE
    assert fdv_op.overall_qualification_status != DimensionVerdict.VERIFIED_PASS

    fdv_smoke = compute_four_dimension_verdict(
        smoke_run,
        audit_report={"complete": True, "status": "COMPLETE"},
        session_mode="qualification",
        qualification_scope="smoke",
        claimed_capabilities=["launch_and_capture"],
    )
    assert fdv_smoke.behavior == DimensionVerdict.VERIFIED_PASS
    assert fdv_smoke.overall_qualification_status == DimensionVerdict.VERIFIED_PASS

    op_run = smoke_run.model_copy(deep=True)
    op_run.assertion_results.extend([
        AssertionResult(assertion_id="a3", type="json_field", channel="cli_output", verdict=DogfoodVerdict.PASSED, meaningful=True, capability="backend_connected"),
        AssertionResult(assertion_id="a4", type="json_field", channel="cli_output", verdict=DogfoodVerdict.PASSED, meaningful=True, capability="doctor_healthy"),
    ])
    fdv_op_ok = compute_four_dimension_verdict(
        op_run,
        audit_report={"complete": True, "status": "COMPLETE"},
        session_mode="qualification",
        qualification_scope="operational",
        claimed_capabilities=["backend_connected", "doctor_healthy"],
    )
    assert fdv_op_ok.behavior == DimensionVerdict.VERIFIED_PASS


def test_r6_05_zero_dependency_process_creation_time() -> None:
    ct = get_process_creation_time(os.getpid())
    assert ct is not None and ct > 1_600_000_000.0
    assert get_process_creation_time(0) is None


def test_r6_06_crash_attribution_controls() -> None:
    base_run = DogfoodRun(run_id="run-crash", scenario_id="SC-CR", scenario_hash="a" * 16, target_product="demo",
        scenario_name="CrashCtrl",
        verdict=DogfoodVerdict.PASSED,
        lifecycle_state=RunLifecycleState.COMPLETED,
        provider_identity=ProviderIdentity(interaction_provider="windows_desktop"),
        assertion_results=[
            AssertionResult(assertion_id="a1", type="json_field", channel="cli_output", verdict=DogfoodVerdict.PASSED, meaningful=True),
        ],
        cleanup_receipt=CleanupReceipt(attempted=True, succeeded=True, cleanup_state=CleanupState.CLEANUP_CONFIRMED),
    )
    for kind in [
        "child_worker_crash",
        "nonzero_worker_exit",
        "error_dialog_parent_alive",
        "error_dialog_after_parent_exit",
        "shutdown_crash",
        "silent_crash_no_dialog",
    ]:
        r = base_run.model_copy(deep=True)
        r.crash_events = [{"kind": kind, "pid": 9999, "owned": True}]
        fdv = compute_four_dimension_verdict(r, audit_report={"complete": True, "status": "COMPLETE"})
        assert fdv.behavior == DimensionVerdict.VERIFIED_FAIL
        assert fdv.overall_qualification_status == DimensionVerdict.VERIFIED_FAIL

    fdv_clean = compute_four_dimension_verdict(base_run, audit_report={"complete": True, "status": "COMPLETE"})
    assert fdv_clean.overall_qualification_status == DimensionVerdict.VERIFIED_PASS


def _load_ci_gate():
    repo_root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("verify_ci_junit_gate", repo_root / "scripts" / "verify_ci_junit_gate.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def test_r6_10_ci_gate_negative_controls_and_workflow_exit_enforcement(tmp_path: Path) -> None:
    gate = _load_ci_gate()
    repo_root = Path(__file__).resolve().parents[2]

    wf = (repo_root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    for cmd in ["npm run build", "npm test", "cargo test -- --nocapture", "cargo build --release"]:
        idx = wf.index(cmd)
        snippet = wf[idx:idx + 180]
        assert "$LASTEXITCODE -ne 0" in snippet, f"Missing $LASTEXITCODE enforcement after {cmd}"

    xml_sub = tmp_path / "sub.xml"
    xml_sub.write_text(
        '<testsuite tests="1" failures="0" errors="0" skipped="0">'
        '<testcase classname="tests.unit.test_foo" name="test_bar_extra"/>'
        '</testsuite>',
        encoding="utf-8",
    )
    ok, rep = gate.validate_junit(xml_sub, pytest_exit_code=0, require_tests=["tests.unit.test_foo::test_bar"])
    assert ok is False and any("missing_required_test" in r for r in rep["reasons"])

    xml_skip = tmp_path / "skip.xml"
    xml_skip.write_text(
        '<testsuite tests="2" failures="0" errors="0" skipped="1">'
        '<testcase classname="tests.unit.test_foo" name="test_ok"/>'
        '<testcase classname="tests.unit.test_foo" name="test_req"><skipped message="no env"/></testcase>'
        '</testsuite>',
        encoding="utf-8",
    )
    ok, rep = gate.validate_junit(xml_skip, pytest_exit_code=0, require_tests=["tests.unit.test_foo::test_req"])
    assert ok is False and any("required_test_not_passed" in r for r in rep["reasons"])

    xml_forged = tmp_path / "forged.xml"
    xml_forged.write_text(
        '<testsuite tests="10" failures="0" errors="0" skipped="0">'
        '<testcase classname="tests.unit.test_foo" name="test_only_one"/>'
        '</testsuite>',
        encoding="utf-8",
    )
    ok, rep = gate.validate_junit(xml_forged, pytest_exit_code=0)
    assert ok is False and any("suite_total_mismatch" in r for r in rep["reasons"])

    xml_empty = tmp_path / "empty.xml"
    xml_empty.write_text('<testsuite tests="0" failures="0" errors="0" skipped="0"></testsuite>', encoding="utf-8")
    ok, _ = gate.validate_junit(xml_empty, pytest_exit_code=0)
    assert ok is False

    xml_bad = tmp_path / "bad.xml"
    xml_bad.write_text("<testsuite><broken", encoding="utf-8")
    ok, _ = gate.validate_junit(xml_bad, pytest_exit_code=0)
    assert ok is False

    art = tmp_path / "utavo.whl"
    art.write_bytes(b"wheel-bytes")
    sha = hashlib.sha256(b"wheel-bytes").hexdigest()
    man = tmp_path / "SHA256SUMS.txt"
    man.write_text(f"{sha}  utavo.whl\n", encoding="utf-8")
    ok_stale, rep_stale = gate.validate_sha256sums(man, expected_entries={"utavo.whl": "0" * 64})
    assert ok_stale is False and any("candidate_artifact_mismatch" in r for r in rep_stale["reasons"])
    ok_miss, rep_miss = gate.validate_sha256sums(man, expected_entries={"missing.exe": ""})
    assert ok_miss is False and any("missing_expected_artifact" in r for r in rep_miss["reasons"])
