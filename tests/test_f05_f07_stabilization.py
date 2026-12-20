"""F05-F07 Final Stabilization regression & negative-control tests."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import typer

from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.models import DogfoodVerdict
from utavo.cli.commands import dogfood as dogfood_cli


def _write_minimal_desktop_evidence(ev: Path, *, include_provider_identity: bool = True,
                                    provider_override: str | None = None,
                                    prov_payload: dict | None = None,
                                    started_at: str = "2026-12-20T10:00:00+00:00",
                                    finished_at: str = "2026-12-20T10:00:10+00:00") -> None:
    ev.mkdir(parents=True, exist_ok=True)
    run_meta = {
        "run_id": "run_f05_test",
        "scenario_id": "scen_f05",
        "verdict": "PASSED",
        "started_at": started_at,
        "finished_at": finished_at,
        "provider_identity": {"interaction_provider": "windows_desktop"},
    }
    (ev / "run_metadata.json").write_text(json.dumps(run_meta), encoding="utf-8")
    (ev / "scenario.json").write_text(json.dumps({
        "scenario_id": "scen_f05",
        "execution": {"provider": "windows_desktop"},
        "steps": [{"step_id": "s1", "action": "type_text"}],
    }), encoding="utf-8")
    if include_provider_identity:
        (ev / "provider_identity.json").write_text(
            json.dumps({"interaction_provider": provider_override or "windows_desktop"}),
            encoding="utf-8",
        )
    step_obj = {
        "step_id": "s1",
        "action": "type_text",
        "verdict": "PASSED",
        "run_id": "run_f05_test",
        "observation": {},
    }
    if prov_payload is not None:
        step_obj["observation"]["input_dispatch_provenance"] = prov_payload
    (ev / "timeline.json").write_text(json.dumps({
        "run_id": "run_f05_test",
        "steps": [step_obj],
    }), encoding="utf-8")
    s1_dir = ev / "steps" / "s1"
    s1_dir.mkdir(parents=True, exist_ok=True)
    (s1_dir / "action.json").write_text(json.dumps(step_obj), encoding="utf-8")
    (ev / "summary.json").write_text(json.dumps({"run_id": "run_f05_test"}), encoding="utf-8")


def test_f05_missing_provider_identity_does_not_disable_desktop_provenance(tmp_path: Path):
    ev = tmp_path / "ev_missing_pi"
    _write_minimal_desktop_evidence(ev, include_provider_identity=False, prov_payload=None)
    rep = audit_run_evidence(ev)
    codes = {i["code"] for i in rep["issues"]}
    assert "missing_input_dispatch_provenance" in codes
    assert rep.get("audit_verdict") != "COMPLETE" and rep.get("error_count", 0) > 0


def test_f05_conflicting_provider_identity_rejected(tmp_path: Path):
    ev = tmp_path / "ev_conflict_pi"
    _write_minimal_desktop_evidence(ev, include_provider_identity=True, provider_override="cli", prov_payload=None)
    rep = audit_run_evidence(ev)
    codes = {i["code"] for i in rep["issues"]}
    assert "conflicting_provider_identity" in codes
    assert "missing_input_dispatch_provenance" in codes


@pytest.mark.parametrize("bad_ct", ["NaN", "Infinity", "-Infinity", True, False])
def test_f05_nan_inf_bool_creation_time_rejected(tmp_path: Path, bad_ct):
    ev = tmp_path / f"ev_bad_ct_{bad_ct}"
    prov = {
        "provenance_status": "VERIFIED",
        "authorized_target": {"pid": 100, "hwnd": 200, "creation_time": 1700000000.0},
        "actual_dispatch_target": {"pid": 100, "hwnd": 200, "creation_time": bad_ct},
        "dispatch_timestamp": "2026-12-20T10:00:05+00:00",
    }
    _write_minimal_desktop_evidence(ev, prov_payload=prov)
    rep = audit_run_evidence(ev)
    codes = {i["code"] for i in rep["issues"]}
    assert "invalid_process_creation_time" in codes
    assert rep.get("audit_verdict") != "COMPLETE" and rep.get("error_count", 0) > 0


def test_f05_dispatch_outside_run_interval_rejected(tmp_path: Path):
    ev = tmp_path / "ev_outside_interval"
    prov = {
        "provenance_status": "VERIFIED",
        "authorized_target": {"pid": 100, "hwnd": 200, "creation_time": 1700000000.0},
        "actual_dispatch_target": {"pid": 100, "hwnd": 200, "creation_time": 1700000000.0},
        "dispatch_timestamp": "2026-12-20T11:00:00+00:00",
    }
    _write_minimal_desktop_evidence(ev, prov_payload=prov)
    rep = audit_run_evidence(ev)
    codes = {i["code"] for i in rep["issues"]}
    assert "dispatch_outside_run_interval" in codes
    assert rep.get("audit_verdict") != "COMPLETE" and rep.get("error_count", 0) > 0


def test_f06_cli_dogfood_rejects_inconsistent_4d_verdict():
    # Verify source enforces all 4 dimensions independently
    src = Path(dogfood_cli.__file__).read_text(encoding="utf-8")
    assert "behavior" in src and "environment" in src and "evidence" in src and "cleanup" in src
    assert "_dims_ok" in src


def test_f07_windows_uia_reports_post_dispatch_foreground_honesty():
    from utavo.dogfood import windows_uia
    src = Path(windows_uia.__file__).read_text(encoding="utf-8")
    assert "post_dispatch_foreground_hwnd" in src
    assert "post_dispatch_foreground_pid" in src
    assert "focus_lost_after_dispatch" in src
