"""Hardening tests for UTAVO Dogfood Engine (Phases 1-5)."""
from __future__ import annotations
from pathlib import Path

import pytest
from utavo.dogfood.safety import sha256_file
from utavo.dogfood.models import validate_scenario_dict


def _base_scen(**overrides):
    d = {
        "schema_version": 1,
        "id": "hardening.test",
        "name": "Hardening Test",
        "target": {"kind": "cli_application", "product": "UTAVO", "executable": __import__("sys").executable, "executable_sha256": sha256_file(Path(__import__("sys").executable))},
        "execution": {"provider": "cli", "runtime_provider": "native", "timeout_seconds": 15.0, "step_timeout_seconds": 5.0},
        "scope": {"authority_level": "READ_ONLY", "target_source_mutation": False, "disposable_state_required": True, "network": "disabled"},
        "steps": [{"id": "s1", "action": "run_command", "command": ["python.exe", "--version"]}],
        "assertions": [{"id": "a1", "type": "exit_code_equals", "target": "s1", "expected": 0}],
    }
    d.update(overrides)
    return d


def test_phase1_unknown_timeout_field_rejected():
    sc = _base_scen()
    sc["execution"] = {"provider": "cli", "timeout_s": 1.0}
    parsed, val = validate_scenario_dict(sc)
    assert not val.valid
    assert parsed is None
    assert any("timeout_s" in i.path or "timeout_s" in i.message for i in val.issues)


def test_phase1_unknown_fields_rejected_across_nested_models():
    sc = _base_scen()
    sc["target"]["unknown_target"] = 1
    sc["scope"]["unknown_scope"] = 2
    sc["evidence"] = {"unknown_ev": True}
    sc["cleanup"] = {"unknown_cl": True}
    sc["steps"][0]["unknown_step"] = "x"
    sc["assertions"][0]["unknown_assert"] = "y"
    sc["unknown_root"] = "z"
    parsed, val = validate_scenario_dict(sc)
    assert not val.valid
    assert parsed is None
    assert len(val.issues) >= 1


def test_phase1_invalid_values_rejected():
    for mut in [
        lambda s: s.update({"schema_version": 99}),
        lambda s: s["execution"].update({"provider": "bogus_provider"}),
        lambda s: s["execution"].update({"timeout_seconds": -5.0}),
        lambda s: s["scope"].update({"authority_level": "GOD_MODE"}),
        lambda s: s["steps"][0].update({"action": "bogus_action"}),
        lambda s: s["assertions"][0].update({"type": "bogus_assertion"}),
        lambda s: s["steps"][0].update({"selector": {"bogus_key": "x"}}),
    ]:
        sc = _base_scen()
        mut(sc)
        parsed, val = validate_scenario_dict(sc)
        assert not val.valid
        assert parsed is None


def test_phase1_valid_scenario_still_passes():
    sc = _base_scen()
    parsed, val = validate_scenario_dict(sc)
    assert val.valid
    assert parsed is not None


def test_phase3_screenshot_provenance_fields():
    from utavo.dogfood.evidence import record_screenshot_provenance
    prov = record_screenshot_provenance(
        "dfrun-1", "shot1",
        {"pid": 123, "hwnd": 456, "capture_method": "win32_print_window", "capture_scope": "target_window", "width": 800, "height": 600, "success": True, "degraded": False, "file_path": "a.png", "size_bytes": 100, "sha256": "abc"},
        scenario_id="scen-1",
    )
    assert prov.scenario_id == "scen-1"
    assert prov.hwnd == 456
    assert prov.capture_scope == "target_window"
    assert prov.width == 800 and prov.height == 600
    assert prov.success is True and prov.degraded is False


def test_phase5_network_disabled_honest_limitation(tmp_path):
    from utavo.persistence.database import Database
    from utavo.dogfood.service import DogfoodService
    db = Database(tmp_path / "p5.db")
    svc = DogfoodService(db)
    sc = _base_scen()
    sc["steps"] = [{"id": "s1", "action": "run_command", "command": [__import__("sys").executable, "-c", "print('ok')"]}]
    svc.register_scenario(sc)
    svc.approve_scenario(sc["id"], approved_by="p5")
    run = svc.run_scenario(sc["id"])
    assert run.verdict.value == "PASSED"
    assert any("not OS-firewall-sandboxed" in l for l in run.limitations)
