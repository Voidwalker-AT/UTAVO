from __future__ import annotations
import json, struct, zlib
from pathlib import Path
from types import SimpleNamespace
from typer.testing import CliRunner

from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.models import DogfoodVerdict
from utavo.cli.main import app


def _make_valid_png_bytes(width: int = 8, height: int = 8) -> bytes:
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    raw = b"".join(b"\x00" + bytes([30, 80, 160, 255] * width) for _ in range(height))
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")


def _write_valid_desktop_bundle(base: Path) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    (base / "screenshots").mkdir(exist_ok=True)
    (base / "screenshots" / "step1.png").write_bytes(_make_valid_png_bytes())

    (base / "scenario.json").write_text(json.dumps({
        "scenario_id": "sc_valid_u06",
        "name": "Valid Desktop Baseline",
        "target_product": "SyntheticApp",
        "execution": {"provider": "windows_desktop"},
        "steps": [{"step_id": "s1", "action": "type_text"}],
    }), encoding="utf-8")
    (base / "provider_identity.json").write_text(json.dumps({
        "interaction_provider": "windows_desktop",
        "runtime_provider": "local_process",
    }), encoding="utf-8")
    (base / "run_metadata.json").write_text(json.dumps({
        "run_id": "run_u06_001",
        "scenario_id": "sc_valid_u06",
        "started_at": "2026-12-20T10:00:00+00:00",
        "finished_at": "2026-12-20T10:01:00+00:00",
        "provider_identity": {"interaction_provider": "windows_desktop", "runtime_provider": "local_process"},
        "executable_identity": {
            "launched_pid": 4242,
            "creation_time": 1766224800.0,
            "executable_path": "C:\\Synthetic\\app.exe",
        },
        "verdict": "PASSED",
    }), encoding="utf-8")
    (base / "process_observations.json").write_text(json.dumps([
        {"pid": 4242, "creation_time": 1766224800.0, "status": "running", "timestamp_utc": "2026-12-20T10:00:15+00:00"}
    ]), encoding="utf-8")
    (base / "assertions.json").write_text(json.dumps([
        {"assertion_id": "a1", "kind": "window_visible", "verdict": "PASSED", "detail": "Window verified"}
    ]), encoding="utf-8")
    (base / "cleanup_receipt.json").write_text(json.dumps({
        "succeeded": True,
        "residual_processes": [],
        "cleaned_paths": [],
    }), encoding="utf-8")
    (base / "summary.json").write_text(json.dumps({"run_id": "run_u06_001", "verdict": "PASSED"}), encoding="utf-8")
    (base / "timeline.jsonl").write_text(
        "\n".join([
            json.dumps({"seq": 1, "event_id": "e1", "event_type": "RUN_STARTED", "timestamp_utc": "2026-12-20T10:00:00+00:00"}),
            json.dumps({"seq": 2, "event_id": "e2", "event_type": "STEP_PASSED", "timestamp_utc": "2026-12-20T10:00:15+00:00"}),
            json.dumps({"seq": 3, "event_id": "e3", "event_type": "RUN_COMPLETED", "timestamp_utc": "2026-12-20T10:00:30+00:00"}),
        ]) + "\n",
        encoding="utf-8",
    )
    (base / "report.md").write_text("# Run Report\n\nVerified desktop run.\n", encoding="utf-8")
    step_rec = {
        "step_id": "s1",
        "action": "type_text",
        "verdict": "PASSED",
        "run_id": "run_u06_001",
        "timestamp_utc": "2026-12-20T10:00:15+00:00",
        "observation": {
            "screenshot": "screenshots/step1.png",
            "input_dispatch_provenance": {
                "provenance_status": "VERIFIED",
                "dispatch_timestamp_utc": "2026-12-20T10:00:14+00:00",
                "completion_timestamp_utc": "2026-12-20T10:00:15+00:00",
                "authorized_target": {"pid": 4242, "hwnd": 1001, "creation_time": 1766224800.0, "allowed_pids": [4242]},
                "actual_dispatch_target": {"pid": 4242, "hwnd": 1001, "creation_time": 1766224800.0},
                "focus_loss_event": False,
                "cancellation_state": "NONE",
            },
        },
    }
    (base / "timeline.json").write_text(json.dumps({"run_id": "run_u06_001", "steps": [step_rec]}), encoding="utf-8")
    s1_dir = base / "steps" / "s1"
    s1_dir.mkdir(parents=True, exist_ok=True)
    (s1_dir / "action.json").write_text(json.dumps(step_rec), encoding="utf-8")
    return base


def _mutate_step(base: Path, fn) -> None:
    tl = json.loads((base / "timeline.json").read_text(encoding="utf-8"))
    fn(tl["steps"][0])
    (base / "timeline.json").write_text(json.dumps(tl), encoding="utf-8")
    (base / "steps" / "s1" / "action.json").write_text(json.dumps(tl["steps"][0]), encoding="utf-8")


def test_u06_untouched_valid_baseline_passes(tmp_path: Path):
    b = _write_valid_desktop_bundle(tmp_path / "u06_base")
    res = audit_run_evidence(b)
    err_codes = [i["code"] for i in res.get("issues", []) if i.get("severity") == "error"]
    assert err_codes == [], f"Untouched valid baseline must have zero errors, got: {err_codes}"


def test_u01_canonical_timestamp_outside_run_rejected(tmp_path: Path):
    b = _write_valid_desktop_bundle(tmp_path / "u01")
    def _m(st):
        st["observation"]["input_dispatch_provenance"]["dispatch_timestamp_utc"] = "2026-12-20T12:00:00+00:00"
        st["observation"]["input_dispatch_provenance"]["completion_timestamp_utc"] = "2026-12-20T12:00:01+00:00"
    _mutate_step(b, _m)
    res = audit_run_evidence(b)
    codes = {i["code"] for i in res.get("issues", [])}
    assert "dispatch_outside_run_interval" in codes


def test_u02_hwnd_alone_without_pid_is_rejected(tmp_path: Path):
    b = _write_valid_desktop_bundle(tmp_path / "u02")
    def _m(st):
        st["observation"]["input_dispatch_provenance"]["actual_dispatch_target"] = {"hwnd": 1001, "creation_time": 1766224800.0}
    _mutate_step(b, _m)
    res = audit_run_evidence(b)
    codes = {i["code"] for i in res.get("issues", [])}
    assert "missing_actual_dispatch_target" in codes


def test_u03_forging_both_action_creation_times_against_run_authority_rejected(tmp_path: Path):
    b = _write_valid_desktop_bundle(tmp_path / "u03")
    def _m(st):
        st["observation"]["input_dispatch_provenance"]["authorized_target"]["creation_time"] = 9999999999.0
        st["observation"]["input_dispatch_provenance"]["actual_dispatch_target"]["creation_time"] = 9999999999.0
    _mutate_step(b, _m)
    res = audit_run_evidence(b)
    codes = {i["code"] for i in res.get("issues", [])}
    assert "independent_process_authority_mismatch" in codes


def test_u04_malformed_nonnumeric_pid_does_not_crash_auditor(tmp_path: Path):
    b = _write_valid_desktop_bundle(tmp_path / "u04")
    def _m(st):
        st["observation"]["input_dispatch_provenance"]["authorized_target"]["pid"] = "not-a-pid"
        st["observation"]["input_dispatch_provenance"]["actual_dispatch_target"]["pid"] = True
    _mutate_step(b, _m)
    res = audit_run_evidence(b)
    codes = {i["code"] for i in res.get("issues", [])}
    assert "invalid_process_id" in codes


def test_u05_cli_rejects_conflicting_cleanup_aliases_and_failed_receipt(monkeypatch):
    from utavo.cli.commands import dogfood as df_mod
    fake_run = SimpleNamespace(
        run_id="r_u05",
        scenario_id="sc_u05",
        scenario_name="Conflict",
        target_product="App",
        target_version="1.0",
        provider_identity=SimpleNamespace(interaction_provider="cli", runtime_provider="local"),
        assertion_results=[],
        step_results=[],
        evidence_dir=".",
        cleanup_receipt=SimpleNamespace(succeeded=False),
        verdict=DogfoodVerdict.PASSED,
        errors=[],
        four_dimension_verdict={
            "overall_qualification_status": "VERIFIED_PASS",
            "dimensions": {
                "behavior": "VERIFIED_PASS",
                "environment": "VERIFIED_PASS",
                "evidence": "VERIFIED_PASS",
                "cleanup": "VERIFIED_PASS",
                "cleanup_verdict": "FAILED",
            },
        },
    )
    monkeypatch.setattr(df_mod, "_svc", lambda ctx: SimpleNamespace(run_scenario=lambda *a, **kw: fake_run))
    runner = CliRunner()
    out = runner.invoke(app, ["dogfood", "run", "sc_u05"])
    assert out.exit_code == 1
